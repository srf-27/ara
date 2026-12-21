#!/usr/bin/env python3
"""Independent S2-3B mixed game/file/redundancy evaluator.

Implements docs/architecture/acceptance.md#s2-3b-游戏文件与冗余,
docs/architecture/evidence.md#s2-3b / #配对与反事实 / #最小反例集.

Exit codes:
  0: REVIEW_REQUIRED (complete dual-physical authenticated-relay matrix, all hard checks satisfied)
  1: FAIL (any throughput, fairness, P99, rescue, outage, breaker, step, or denominator failure)
  2: INVALID (malformed, duplicate, missing, non-separated frozen/formal, or unregistered evidence)
  3: BLOCKED (valid checks so far, but non-physical / missing authenticated relay)

Priority: FAIL (1) > INVALID (2) > BLOCKED (3) > REVIEW_REQUIRED (0).
"""

from __future__ import annotations

from array import array
import json
import sys
from pathlib import Path
from typing import Any, Iterable

NATIVE_SEEDS = (36053030, 36053031, 36053032)
DURATIONS_S = (6, 60)
DIRECTIONS = ("a_to_b", "b_to_a")
POLICY_MODES = ("aligned_layout", "product_policy")
TASK_COUNTS = (1, 4)

SCENARIO_ARMS: dict[str, tuple[str, ...]] = {
    "normal": ("game_only", "single", "dual", "file_reference", "file_only"),
    "weak": ("game_only", "single", "dual", "file_reference", "file_only"),
    "independent_timely_15_30": ("game_only", "file_reference", "file_only", "dual", "duplicate"),
    "independent_unreachable_22_5_timely": ("game_only", "file_reference", "file_only", "dual", "duplicate"),
    "independent_unreachable_22_5_delivery": ("game_only", "file_reference", "file_only", "dual", "duplicate"),
    "shared_outage": ("game_only", "file_reference", "file_only", "dual", "duplicate"),
    "step": ("game_only", "file_reference", "file_only", "dual"),
}
DUAL_PATH_SCENARIOS = (
    "independent_timely_15_30",
    "independent_unreachable_22_5_timely",
    "independent_unreachable_22_5_delivery",
)
BREAKER_TRIGGERS = (
    "queue_growth_15ms",
    "correlated_congestion",
    "relay_overload",
    "two_windows_zero_gain",
)
VALID_ENVS = (
    "dual_physical_authenticated_relay",
    "linux_netns",
    "single_host_echo",
    "windows_local",
    "cloud_wan",
)

NS = 1_000_000_000
HZ = 60
DEADLINE_NS = 20_000_000
OBS_WINDOW_NS = NS
WARMUP_MIN_NS = 10 * NS
LOW_MIN_NS = 2 * NS
STEP_MAX_BYTES_PER_SEC = 1_250_000
MAX_INPUT_BYTES = 1024 * 1024 * 1024  # 1 GiB streaming JSONL ceiling for full 336-cell 60s matrices.

REF_FLOOR_MBPS_X10 = {
    "normal": 850,
    "weak": 400,
    "independent_timely_15_30": 200,
    "independent_unreachable_22_5_timely": 200,
    "independent_unreachable_22_5_delivery": 200,
    "shared_outage": 680,  # 85 Mbps * 80% available time
}


def due_ns(seq: int) -> int:
    return (seq * NS) // HZ


def _expected_outage_seqs(n: int) -> set[int]:
    return {i for i in range(n) if 400_000_000 <= (due_ns(i) % NS) < 600_000_000}


def _no_dup_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for k, v in pairs:
        if k in obj:
            raise ValueError(f"duplicate JSON key: {k!r}")
        obj[k] = v
    return obj


def _reject_const(token: str) -> Any:
    raise ValueError(f"non-standard JSON constant: {token}")


def _is_nonneg_int(v: Any) -> bool:
    return type(v) is int and v >= 0


def _is_pos_int(v: Any) -> bool:
    return type(v) is int and v > 0


def _is_exact_int_in(v: Any, allowed: tuple[int, ...]) -> bool:
    return type(v) is int and v in allowed


def _is_nonempty_str(v: Any) -> bool:
    return isinstance(v, str) and bool(v.strip())


def _median_x2(values: list[int]) -> int:
    s = sorted(values)
    k = len(s)
    mid = k // 2
    if k % 2 == 1:
        return 2 * s[mid]
    return s[mid - 1] + s[mid]


def _nearest_rank_p99(latencies: list[int]) -> int | None:
    if not latencies:
        return None
    s = sorted(latencies)
    return s[(99 * len(s) - 1) // 100]


def _rate_meets_mbps_x10(verified_bytes: int, window_ns: int, floor_mbps_x10: int) -> bool:
    return verified_bytes * 80_000 >= floor_mbps_x10 * window_ns


def _check_game_arm(
    rec: dict[str, Any],
    scenario: str,
    arm: str,
    duration_s: int,
    label: str,
    fails: list[str],
    invalids: list[str],
) -> dict[str, Any] | None:
    n = duration_s * HZ
    # Always check intentional_slow_drops before any early exit (FAIL > INVALID).
    intentional = rec.get("intentional_slow_drops")
    if not _is_nonneg_int(intentional):
        invalids.append(f"{label}: missing/invalid int intentional_slow_drops={intentional!r}")
    elif intentional != 0:
        fails.append(f"{label}: intentional_slow_drops={intentional} != 0")

    games = rec.get("games")
    if not isinstance(games, list):
        invalids.append(f"{label}: missing/invalid games array")
        return None
    if len(games) != n:
        fails.append(f"{label}: games length {len(games)} != planned {n}")

    # Steady-state unreachable_22_5_timely must emit zero business duplicates.
    allow_backup = arm == "duplicate" and scenario in (
        "independent_timely_15_30",
        "independent_unreachable_22_5_delivery",
        "shared_outage",
    )
    first_lats = array("q", [-1] * n)
    on_time_mask = bytearray(n)
    delivered_mask = bytearray(n)
    primary_on_time_mask = bytearray(n)
    primary_delivered_mask = bytearray(n)
    backup_on_time_mask = bytearray(n)
    backup_delivered_mask = bytearray(n)
    primary_sent_count = 0
    backup_sent_count = 0
    bad_row = False

    for i, row in enumerate(games):
        if not isinstance(row, list) or len(row) != 5:
            invalids.append(f"{label}: seq {i} expected [seq, p_sent, p_rx, b_sent, b_rx]")
            bad_row = True
            continue
        seq, p_sent, p_rx, b_sent, b_rx = row
        if type(seq) is not int or seq != i:
            invalids.append(f"{label}: seq index mismatch at {i}: got {seq!r}")
            bad_row = True
            continue
        if type(p_sent) is not bool or type(b_sent) is not bool:
            invalids.append(f"{label}: seq {i} p_sent/b_sent must be bool")
            bad_row = True
            continue
        due = due_ns(i)
        if b_sent and not allow_backup:
            fails.append(f"{label}: seq {i} unexpected backup transmission on {scenario}/{arm}")
        if p_rx is not None:
            if not _is_nonneg_int(p_rx) or p_rx < due:
                invalids.append(f"{label}: seq {i} invalid p_rx={p_rx!r} (< due {due})")
                bad_row = True
                continue
            if not p_sent:
                fails.append(f"{label}: seq {i} primary received without primary send")
        if b_rx is not None:
            if not _is_nonneg_int(b_rx) or b_rx < due:
                invalids.append(f"{label}: seq {i} invalid b_rx={b_rx!r} (< due {due})")
                bad_row = True
                continue
            if not b_sent:
                fails.append(f"{label}: seq {i} backup received without backup send")
        if i >= n:
            continue

        if p_sent:
            primary_sent_count += 1
        if b_sent:
            backup_sent_count += 1

        p_deliv = p_sent and p_rx is not None and p_rx <= due + OBS_WINDOW_NS
        b_deliv = b_sent and b_rx is not None and b_rx <= due + OBS_WINDOW_NS
        if p_deliv:
            primary_delivered_mask[i] = 1
            if p_rx - due <= DEADLINE_NS:
                primary_on_time_mask[i] = 1
        if b_deliv:
            backup_delivered_mask[i] = 1
            if b_rx - due <= DEADLINE_NS:
                backup_on_time_mask[i] = 1

        # Business delivery requires primary submission (0 <= A <= U <= S <= N).
        if not p_sent:
            continue
        arrivals: list[int] = []
        if p_deliv:
            arrivals.append(p_rx)
        if b_deliv:
            arrivals.append(b_rx)
        if arrivals:
            at = min(arrivals)
            lat = at - due
            delivered_mask[i] = 1
            first_lats[i] = lat
            if lat <= DEADLINE_NS:
                on_time_mask[i] = 1

    if bad_row and len(games) != n:
        return None

    s_count = primary_sent_count
    u_count = sum(delivered_mask)
    a_count = sum(on_time_mask)
    if not (0 <= a_count <= u_count <= s_count <= n):
        fails.append(f"{label}: invariant broken 0<={a_count}<={u_count}<={s_count}<={n}")
    if s_count == 0:
        fails.append(f"{label}: zero primary packets sent (S=0)")
    elif s_count != n:
        fails.append(f"{label}: incomplete primary send S={s_count} < planned N={n}")

    planned_loss_raw = rec.get("planned_loss_seqs", [])
    if not isinstance(planned_loss_raw, list) or not all(_is_nonneg_int(x) for x in planned_loss_raw):
        invalids.append(f"{label}: invalid planned_loss_seqs")
        planned_loss: set[int] = set()
    else:
        planned_loss = set(planned_loss_raw)
        if len(planned_loss) != len(planned_loss_raw) or any(x >= n for x in planned_loss):
            invalids.append(f"{label}: duplicate or out-of-range planned_loss_seqs")

    if scenario in ("normal", "step"):
        if u_count != n:
            fails.append(f"{label}: unexpected primary loss in {scenario} (U={u_count} != N={n})")
    elif scenario == "weak":
        if len(planned_loss) >= n:
            fails.append(f"{label}: planned_loss_seqs covers all {n} packets in weak scenario")
        for i in range(n):
            if not delivered_mask[i] and i not in planned_loss:
                fails.append(f"{label}: unexplained loss seq {i} outside planned_loss_seqs")
                break

    if scenario == "shared_outage":
        expected = _expected_outage_seqs(n)
        for i in sorted(expected):
            if i < len(games) and isinstance(games[i], list) and len(games[i]) == 5:
                _, p_sent, p_rx, b_sent, b_rx = games[i]
                if p_sent is not True:
                    fails.append(f"{label}: outage seq {i} not primary-sent")
                    break
                if p_rx is not None or b_rx is not None:
                    fails.append(f"{label}: outage seq {i} delivered during mandatory shared outage")
                    break

    return {
        "n": n,
        "s": s_count,
        "u": u_count,
        "a": a_count,
        "missed": n - a_count,
        "backup_sent": backup_sent_count,
        "first_lats": first_lats,
        "on_time": on_time_mask,
        "delivered": delivered_mask,
        "primary_on_time": primary_on_time_mask,
        "primary_delivered": primary_delivered_mask,
        "backup_on_time": backup_on_time_mask,
        "backup_delivered": backup_delivered_mask,
        "planned_loss": frozenset(planned_loss),
    }


def _check_file_floor_bytes(
    verified_bytes: int | None,
    window_ns: int,
    task_count: int,
    rec: dict[str, Any],
    label: str,
    fails: list[str],
    invalids: list[str],
    *,
    prefix: str = "",
) -> dict[str, Any]:
    backup_key = f"{prefix}file_bytes_on_backup"
    bb = rec.get(backup_key)
    if prefix == "" or bb is not None:
        if not _is_nonneg_int(bb):
            invalids.append(f"{label}: missing/invalid int {backup_key}={bb!r}")
        elif bb != 0:
            fails.append(f"{label}: {backup_key}={bb} != 0 (file must stay on primary)")

    if task_count == 4:
        active_min = rec.get(f"{prefix}active_tasks_min")
        if not _is_nonneg_int(active_min):
            invalids.append(f"{label}: missing/invalid int {prefix}active_tasks_min={active_min!r}")
        elif active_min < 4:
            fails.append(f"{label}: {prefix}active_tasks_min={active_min} < 4 (task stopped)")
        tb = rec.get(f"{prefix}task_verified_bytes")
        if not isinstance(tb, list) or len(tb) != 4 or not all(_is_nonneg_int(x) for x in tb):
            invalids.append(f"{label}: missing/invalid 4-element {prefix}task_verified_bytes")
        else:
            if verified_bytes is not None and sum(tb) != verified_bytes:
                fails.append(f"{label}: sum({prefix}task_verified_bytes)={sum(tb)} != {verified_bytes}")
            if any(x == 0 for x in tb):
                fails.append(f"{label}: zero-progress task in {prefix}task_verified_bytes={tb}")
            s = sum(tb)
            s2 = sum(x * x for x in tb)
            if s == 0 or 5 * s * s < 18 * s2:
                fails.append(f"{label}: Jain fairness < 0.90 for {prefix}task_verified_bytes={tb}")

    return {"bytes": verified_bytes, "window_ns": window_ns}


def _check_file_arm(
    rec: dict[str, Any],
    scenario: str,
    arm: str,
    duration_s: int,
    task_count: int,
    label: str,
    fails: list[str],
    invalids: list[str],
) -> dict[str, Any] | None:
    expected_window = duration_s * NS
    warmup = rec.get("warmup_ns")
    window = rec.get("window_ns")
    vbytes_raw = rec.get("verified_unique_bytes")
    vbytes: int | None = vbytes_raw if _is_nonneg_int(vbytes_raw) else None
    streams = rec.get("streams_per_file")

    if not _is_nonneg_int(warmup):
        invalids.append(f"{label}: missing/invalid int warmup_ns={warmup!r}")
    elif warmup < WARMUP_MIN_NS:
        fails.append(f"{label}: warmup_ns={warmup} < {WARMUP_MIN_NS}")
    if not _is_nonneg_int(window):
        invalids.append(f"{label}: missing/invalid int window_ns={window!r}")
    elif window != expected_window:
        fails.append(f"{label}: window_ns={window} != expected {expected_window}")
    if vbytes is None:
        invalids.append(f"{label}: missing/invalid int verified_unique_bytes={vbytes_raw!r}")
    if not _is_nonneg_int(streams):
        invalids.append(f"{label}: missing/invalid int streams_per_file={streams!r}")
    elif streams < 1:
        fails.append(f"{label}: streams_per_file={streams} < 1")

    win_eff = window if _is_pos_int(window) else expected_window
    # Never short-circuit on missing verified_unique_bytes (FAIL > INVALID).
    res = _check_file_floor_bytes(vbytes, win_eff, task_count, rec, label, fails, invalids)
    res["streams"] = streams if _is_pos_int(streams) else None

    if scenario == "step":
        t_start = rec.get("t_low_start_ns")
        t_end = rec.get("t_low_end_ns")
        if not (_is_pos_int(t_start) and _is_pos_int(t_end) and t_start < t_end and t_end + NS < win_eff):
            invalids.append(
                f"{label}: invalid step bounds (all 3 stable segments must be > 0): "
                f"t_low_start_ns={t_start!r} t_low_end_ns={t_end!r} window_ns={win_eff!r}"
            )
        else:
            res["t_low_start_ns"] = t_start
            res["t_low_end_ns"] = t_end
            low_dur = t_end - t_start
            if low_dur < LOW_MIN_NS:
                fails.append(f"{label}: step low_duration_ns={low_dur} < {LOW_MIN_NS}")
            sup_lat = rec.get("suppression_latency_ns")
            if not _is_nonneg_int(sup_lat):
                invalids.append(f"{label}: missing/invalid int suppression_latency_ns={sup_lat!r}")
            elif sup_lat > NS:
                fails.append(f"{label}: step suppression_latency_ns={sup_lat} > {NS}")

            seg_defs = (
                ("pre", t_start, 850),
                ("low", t_end - (t_start + NS), 85),
                ("post", win_eff - (t_end + NS), 850),
            )
            segs: dict[str, int] = {}
            seg_sum = 0
            all_segs_valid = True
            for name, dur, ref_floor in seg_defs:
                sb = rec.get(f"seg_{name}_bytes")
                if not _is_nonneg_int(sb):
                    invalids.append(f"{label}: missing/invalid int seg_{name}_bytes={sb!r}")
                    all_segs_valid = False
                    _check_file_floor_bytes(None, dur, task_count, rec, f"{label} seg={name}", fails, invalids, prefix=f"seg_{name}_")
                    continue
                if dur <= 0:
                    invalids.append(f"{label}: missing stable segment {name} (dur={dur})")
                    all_segs_valid = False
                    continue
                segs[name] = sb
                seg_sum += sb
                _check_file_floor_bytes(sb, dur, task_count, rec, f"{label} seg={name}", fails, invalids, prefix=f"seg_{name}_")
                if arm == "file_reference" and not _rate_meets_mbps_x10(sb, dur, ref_floor):
                    fails.append(f"{label}: step file_reference seg_{name} below {ref_floor / 10:.1f} Mbps")
            if vbytes is not None and all_segs_valid and seg_sum > vbytes:
                fails.append(f"{label}: sum(seg bytes)={seg_sum} > verified_unique_bytes={vbytes}")

            # Verify every half-open 1s sliding window [c, c + NS) in [t_start + 1s, t_end] <= 1,250,000 B.
            tx = rec.get("tx_events")
            if arm != "file_reference" or tx is not None:
                if not isinstance(tx, list):
                    invalids.append(f"{label}: missing/invalid step tx_events")
                else:
                    events: list[tuple[int, int]] = []
                    prev_t = -1
                    bad_tx = False
                    for ev in tx:
                        if not isinstance(ev, list) or len(ev) != 2 or not _is_nonneg_int(ev[0]) or not _is_pos_int(ev[1]):
                            invalids.append(f"{label}: invalid tx_event {ev!r}")
                            bad_tx = True
                            break
                        if ev[0] < prev_t:
                            invalids.append(f"{label}: non-monotonic tx_events at {ev[0]} < {prev_t}")
                            bad_tx = True
                            break
                        prev_t = ev[0]
                        events.append((ev[0], ev[1]))
                    if not bad_tx:
                        low_win_start = t_start + NS
                        low_tx_sum = sum(b for et, b in events if low_win_start <= et < t_end)
                        if "low" in segs and low_tx_sum < segs["low"]:
                            fails.append(
                                f"{label}: step tx_events in low segment ({low_tx_sum} B) < seg_low_bytes ({segs['low']} B)"
                            )
                        candidates: set[int] = {low_win_start}
                        if t_end - NS >= low_win_start:
                            candidates.add(t_end - NS)
                        if _is_nonneg_int(sup_lat) and sup_lat <= NS and t_start + sup_lat + NS <= t_end:
                            candidates.add(t_start + sup_lat)
                        for et, _ in events:
                            if low_win_start <= et and et + NS <= t_end:
                                candidates.add(et)
                        left = 0
                        right = 0
                        running = 0
                        n_ev = len(events)
                        for c in sorted(candidates):
                            end_c = c + NS
                            while right < n_ev and events[right][0] < end_c:
                                running += events[right][1]
                                right += 1
                            while left < right and events[left][0] < c:
                                running -= events[left][1]
                                left += 1
                            if running > STEP_MAX_BYTES_PER_SEC:
                                fails.append(
                                    f"{label}: step sliding 1s window [{c}, {end_c}) sent {running} B > {STEP_MAX_BYTES_PER_SEC} B"
                                )
                                break

            res["step_segs"] = segs
            res["step_durs"] = {name: dur for name, dur, _ in seg_defs}
            if arm == "file_reference" and vbytes is not None:
                integral_x85 = 85 * (1_000_000 * (t_start + (win_eff - t_end)) + 100_000 * (t_end - t_start))
                if vbytes * 8 * NS < integral_x85:
                    fails.append(f"{label}: step full-window file_reference below 85% rate-time integral")
    else:
        if arm == "file_reference" and vbytes is not None:
            floor_x10 = REF_FLOOR_MBPS_X10[scenario]
            if not _rate_meets_mbps_x10(vbytes, win_eff, floor_x10):
                fails.append(f"{label}: file_reference below {floor_x10 / 10:.1f} Mbps")

    return res if vbytes is not None else None


def _check_loss_rates(g: dict[str, Any], label: str, fails: list[str]) -> None:
    n, s, u = g["n"], g["s"], g["u"]
    if (n - u) * 100 > n:
        fails.append(f"{label}: final loss (N-U)/N = {n - u}/{n} > 1%")
    if s > 0 and (s - u) * 100 > s:
        fails.append(f"{label}: final loss (S-U)/S = {s - u}/{s} > 1%")


def _check_p99_pair(
    cand: dict[str, Any],
    same_go: dict[str, Any],
    frozen_gos: list[dict[str, Any]],
    scenario: str,
    label: str,
    fails: list[str],
    *,
    seq_range: tuple[int, int] | None = None,
) -> None:
    if scenario not in ("normal", "weak", "step"):
        return
    delta_limit = 30_000_000 if scenario == "weak" else 15_000_000
    abs_limit = 20_000_000 if scenario in ("normal", "step") else None
    n = cand["n"]
    if seq_range is None:
        indices = range(n)
    else:
        lo, hi = seq_range
        indices = range(lo, hi)

    cd, sd = cand["delivered"], same_go["delivered"]
    c_lats, s_lats = cand["first_lats"], same_go["first_lats"]

    cand_all = _nearest_rank_p99([c_lats[i] for i in indices if cd[i]])
    same_all = _nearest_rank_p99([s_lats[i] for i in indices if sd[i]])
    if cand_all is None or same_all is None:
        fails.append(f"{label}: empty arrival set for all-arrivals P99")
        return
    if abs_limit is not None and cand_all > abs_limit:
        fails.append(f"{label}: all-arrivals P99 {cand_all} ns > {abs_limit} ns")
    base_all_x2 = 2 * same_all
    if frozen_gos:
        f_alls = []
        for fg in frozen_gos:
            fp = _nearest_rank_p99([fg["first_lats"][i] for i in indices if fg["delivered"][i]])
            if fp is None:
                fails.append(f"{label}: frozen game_only has empty arrivals")
                return
            f_alls.append(fp)
        base_all_x2 = min(base_all_x2, _median_x2(f_alls))
    if 2 * cand_all - base_all_x2 > 2 * delta_limit:
        fails.append(f"{label}: all-arrivals added P99 exceeds {delta_limit} ns")

    common_c = [c_lats[i] for i in indices if cd[i] and sd[i]]
    common_s = [s_lats[i] for i in indices if cd[i] and sd[i]]
    if not common_c:
        fails.append(f"{label}: empty common-sequence intersection vs same-round game_only")
    else:
        pc, ps = _nearest_rank_p99(common_c), _nearest_rank_p99(common_s)
        assert pc is not None and ps is not None
        if abs_limit is not None and pc > abs_limit:
            fails.append(f"{label}: intersection P99 {pc} ns > {abs_limit} ns")
        if pc - ps > delta_limit:
            fails.append(f"{label}: intersection added P99 vs same-round ({pc - ps} ns) > {delta_limit} ns")

    if frozen_gos:
        common_all_idx = [i for i in indices if cd[i] and sd[i] and all(fg["delivered"][i] for fg in frozen_gos)]
        for fg in frozen_gos:
            fd = fg["delivered"]
            fc = [c_lats[i] for i in indices if cd[i] and fd[i]]
            fs = [fg["first_lats"][i] for i in indices if cd[i] and fd[i]]
            if not fc:
                fails.append(f"{label}: empty common-sequence intersection vs frozen game_only")
            else:
                pc, pf = _nearest_rank_p99(fc), _nearest_rank_p99(fs)
                assert pc is not None and pf is not None
                if pc - pf > delta_limit:
                    fails.append(f"{label}: intersection added P99 vs frozen ({pc - pf} ns) > {delta_limit} ns")
        if not common_all_idx:
            fails.append(f"{label}: empty common intersection across candidate, same-round, and frozen game_only")
        else:
            pc_all = _nearest_rank_p99([c_lats[i] for i in common_all_idx])
            ps_all = _nearest_rank_p99([s_lats[i] for i in common_all_idx])
            f_common_p99 = [_nearest_rank_p99([fg["first_lats"][i] for i in common_all_idx]) for fg in frozen_gos]
            assert pc_all is not None and ps_all is not None and all(v is not None for v in f_common_p99)
            base_common_x2 = min(2 * ps_all, _median_x2([int(v) for v in f_common_p99 if v is not None]))
            if 2 * pc_all - base_common_x2 > 2 * delta_limit:
                fails.append(f"{label}: common-all intersection added P99 > {delta_limit} ns")


def _validate_meta(
    meta: dict[str, Any],
    fails: list[str],
    invalids: list[str],
    blocked: list[str],
) -> None:
    if meta.get("schema") != "s2-3b-v1":
        invalids.append(f"meta: unsupported schema {meta.get('schema')!r}")
    env = meta.get("env")
    if env not in VALID_ENVS:
        invalids.append(f"meta: invalid env {env!r}")
    elif env != "dual_physical_authenticated_relay":
        blocked.append(f"meta: non-physical env={env!r} cannot satisfy S2-3B Gate 2")

    auth_ok = meta.get("authenticated_relay_verified")
    if type(auth_ok) is not bool:
        invalids.append(f"meta: missing/invalid bool authenticated_relay_verified={auth_ok!r}")
    elif not auth_ok:
        if env == "dual_physical_authenticated_relay":
            fails.append("meta: authenticated_relay_verified=false on physical run")
        else:
            blocked.append("meta: authenticated_relay_verified=false")

    seeds = meta.get("seeds")
    if not isinstance(seeds, list) or not all(_is_nonneg_int(x) for x in seeds) or set(seeds) != set(NATIVE_SEEDS) or len(seeds) != len(NATIVE_SEEDS):
        invalids.append(f"meta: seeds must match exact native set {NATIVE_SEEDS} (got {seeds!r})")

    rounds = meta.get("rounds_per_seed")
    if not _is_pos_int(rounds):
        invalids.append(f"meta: invalid rounds_per_seed={rounds!r}")
    elif rounds < 3:
        fails.append(f"meta: rounds_per_seed={rounds} < 3")

    for field_name, expected in (
        ("durations_s", set(DURATIONS_S)),
        ("task_counts", set(TASK_COUNTS)),
    ):
        val = meta.get(field_name)
        if not isinstance(val, list) or not all(_is_nonneg_int(x) for x in val) or set(val) != expected or len(val) != len(expected):
            invalids.append(f"meta: {field_name} must equal exact ints {sorted(expected)} (got {val!r})")

    for field_name, expected in (
        ("directions", set(DIRECTIONS)),
        ("policy_modes", set(POLICY_MODES)),
    ):
        val = meta.get(field_name)
        if not isinstance(val, list) or not all(isinstance(x, str) for x in val) or set(val) != expected or len(val) != len(expected):
            invalids.append(f"meta: {field_name} must equal {sorted(expected)} (got {val!r})")

    for hash_field in ("artifact_sha256", "reference_artifact_sha256"):
        if not _is_nonempty_str(meta.get(hash_field)):
            invalids.append(f"meta: missing/blank {hash_field}")

    if not _is_nonneg_int(meta.get("clock_error_bound_ns")):
        invalids.append(f"meta: missing/invalid int clock_error_bound_ns={meta.get('clock_error_bound_ns')!r}")


def _check_breaker_events(
    breakers: dict[str, dict[str, Any]],
    fails: list[str],
    invalids: list[str],
) -> None:
    for trig in BREAKER_TRIGGERS:
        rec = breakers.get(trig)
        if rec is None:
            invalids.append(f"missing breaker_event for trigger={trig}")
            continue
        label = f"breaker {trig}"
        if rec.get("active_duplication_confirmed") is not True:
            fails.append(f"{label}: active_duplication_confirmed must be true before trip")
        if rec.get("triggered") is not True:
            fails.append(f"{label}: triggered must be true")
        post = rec.get("post_trip_business_duplicates")
        if not _is_nonneg_int(post):
            invalids.append(f"{label}: missing/invalid int post_trip_business_duplicates={post!r}")
        elif post != 0:
            fails.append(f"{label}: post_trip_business_duplicates={post} != 0")
        last_copy = rec.get("last_copy_ns")
        trig_ns = rec.get("triggered_ns")
        if not _is_nonneg_int(last_copy):
            invalids.append(f"{label}: missing/invalid int last_copy_ns={last_copy!r}")
        if not _is_nonneg_int(trig_ns):
            invalids.append(f"{label}: missing/invalid int triggered_ns={trig_ns!r}")
        if _is_nonneg_int(last_copy) and _is_nonneg_int(trig_ns) and last_copy > trig_ns:
            fails.append(f"{label}: copy sent after trip ({last_copy} > {trig_ns})")
        rec_ok = rec.get("recovery_verified")
        if type(rec_ok) is not bool:
            invalids.append(f"{label}: missing/invalid bool recovery_verified={rec_ok!r}")
        elif not rec_ok:
            fails.append(f"{label}: recovery_verified=false")
        if rec.get("probe_continued") is not True:
            fails.append(f"{label}: probe_continued must be true after trip")


def evaluate_records(records: Iterable[dict[str, Any]]) -> dict[str, Any]:
    fails: list[str] = []
    invalids: list[str] = []
    blocked: list[str] = []

    meta: dict[str, Any] | None = None
    seen_sample_ids: set[str] = set()
    breakers: dict[str, dict[str, Any]] = {}
    all_run_entries: list[tuple[str, str, str, dict[str, Any]]] = []

    frozen_refs: dict[tuple[Any, ...], dict[int, dict[str, Any]]] = {}
    frozen_games: dict[tuple[Any, ...], dict[int, dict[str, Any]]] = {}
    formal: dict[tuple[Any, ...], dict[int, dict[str, dict[str, Any]]]] = {}

    for idx, rec in enumerate(records):
        if not isinstance(rec, dict):
            invalids.append(f"record {idx}: expected JSON object")
            continue
        kind = rec.get("kind")
        if kind == "meta":
            if meta is not None:
                invalids.append("duplicate meta record")
            else:
                meta = rec
                _validate_meta(meta, fails, invalids, blocked)
            continue
        if kind == "breaker_event":
            trig = rec.get("trigger")
            if trig not in BREAKER_TRIGGERS:
                invalids.append(f"breaker_event {idx}: unknown trigger {trig!r}")
            elif trig in breakers:
                invalids.append(f"breaker_event: duplicate trigger {trig!r}")
            else:
                breakers[trig] = rec
            continue
        if kind != "run":
            invalids.append(f"record {idx}: unknown kind {kind!r}")
            continue

        sid = rec.get("sample_id")
        if not _is_nonempty_str(sid):
            invalids.append(f"run {idx}: missing/blank sample_id")
        else:
            sid_norm = sid.strip()
            if sid_norm in seen_sample_ids:
                invalids.append(f"run {idx}: duplicate/reused sample_id={sid_norm!r}")
            else:
                seen_sample_ids.add(sid_norm)

        phase = rec.get("phase")
        scenario = rec.get("scenario")
        arm = rec.get("arm")
        seed = rec.get("seed")
        direction = rec.get("direction")
        duration_s = rec.get("duration_s")
        policy_mode = rec.get("policy_mode")
        task_count = rec.get("task_count")
        round_idx = rec.get("round_idx")

        label = f"{phase} {scenario} s={seed} {direction} {duration_s}s {policy_mode} t={task_count} r={round_idx} {arm}"
        if phase not in ("frozen", "formal"):
            invalids.append(f"{label}: invalid phase {phase!r}")
            continue
        if scenario not in SCENARIO_ARMS or arm not in SCENARIO_ARMS[scenario]:
            invalids.append(f"{label}: invalid scenario/arm")
            continue
        if not (
            _is_nonneg_int(seed)
            and direction in DIRECTIONS
            and _is_exact_int_in(duration_s, DURATIONS_S)
            and policy_mode in POLICY_MODES
            and _is_exact_int_in(task_count, TASK_COUNTS)
            and _is_nonneg_int(round_idx)
        ):
            invalids.append(f"{label}: invalid cell coordinates")
            continue
        if phase == "frozen" and arm not in ("file_reference", "game_only"):
            invalids.append(f"{label}: frozen phase only accepts file_reference/game_only")
            continue

        cell = (scenario, seed, direction, duration_s, policy_mode, task_count)
        entry: dict[str, Any] = {"raw": rec}
        all_run_entries.append((phase, arm, label, entry))

        if arm != "game_only":
            entry["file"] = _check_file_arm(rec, scenario, arm, duration_s, task_count, label, fails, invalids)
        if arm not in ("file_reference", "file_only"):
            entry["game"] = _check_game_arm(rec, scenario, arm, duration_s, label, fails, invalids)

        if phase == "frozen":
            target = frozen_refs if arm == "file_reference" else frozen_games
            slot = target.setdefault(cell, {})
            if round_idx in slot:
                invalids.append(f"{label}: duplicate frozen round_idx={round_idx}")
            else:
                slot[round_idx] = entry
        else:
            rslot = formal.setdefault(cell, {}).setdefault(round_idx, {})
            if arm in rslot:
                invalids.append(f"{label}: duplicate formal arm in round {round_idx}")
            else:
                rslot[arm] = entry

    if meta is None:
        invalids.append("missing meta record")
    else:
        cand_art = meta.get("artifact_sha256")
        ref_art = meta.get("reference_artifact_sha256")
        # Check artifact hashes across ALL run entries (including duplicates and records before meta).
        for phase, arm, label, entry in all_run_entries:
            art = entry["raw"].get("artifact_sha256")
            if not _is_nonempty_str(art):
                invalids.append(f"{label}: missing/blank artifact_sha256")
                continue
            expected_art = ref_art if phase == "frozen" or arm in ("file_reference", "game_only") else cand_art
            if _is_nonempty_str(expected_art) and art != expected_art:
                fails.append(f"{label}: artifact_sha256 mismatch ({art!r} != {expected_art!r})")
    rounds_req = meta.get("rounds_per_seed", 3) if (meta and _is_pos_int(meta.get("rounds_per_seed")) and meta["rounds_per_seed"] >= 3) else 3

    _check_breaker_events(breakers, fails, invalids)

    expected_cells = [
        (scenario, seed, direction, duration_s, policy_mode, task_count)
        for scenario in SCENARIO_ARMS
        for seed in NATIVE_SEEDS
        for direction in DIRECTIONS
        for duration_s in DURATIONS_S
        for policy_mode in POLICY_MODES
        for task_count in TASK_COUNTS
    ]
    expected_set = set(expected_cells)

    for cell in expected_cells:
        if len(frozen_refs.get(cell, {})) < 3:
            invalids.append(f"missing >=3 frozen file_reference rounds for {cell}")
        if len(frozen_games.get(cell, {})) < 3:
            invalids.append(f"missing >=3 frozen game_only rounds for {cell}")
        if len(formal.get(cell, {})) < rounds_req:
            invalids.append(f"missing >={rounds_req} formal rounds for {cell}")

    for cell in set(frozen_refs) | set(frozen_games) | set(formal):
        if cell not in expected_set:
            invalids.append(f"unexpected extra cell {cell}")

    for cell, rounds_map in formal.items():
        scenario, seed, direction, duration_s, policy_mode, task_count = cell
        req_arms = SCENARIO_ARMS[scenario]
        f_ref_entries = [e for e in frozen_refs.get(cell, {}).values() if e.get("file") is not None]
        f_go_entries = [e["game"] for e in frozen_games.get(cell, {}).values() if e.get("game") is not None]
        frozen_ref_x2 = _median_x2([e["file"]["bytes"] for e in f_ref_entries]) if len(f_ref_entries) >= 3 else None

        for round_idx, arms in rounds_map.items():
            rlabel = f"formal {cell} r={round_idx}"
            for a in req_arms:
                if a not in arms:
                    invalids.append(f"{rlabel}: missing arm {a}")

            ref_file = arms.get("file_reference", {}).get("file")
            only_file = arms.get("file_only", {}).get("file")

            # Verify streams_per_file matches across paired file arms.
            stream_vals = {
                e["file"]["streams"]
                for e in arms.values()
                if e.get("file") is not None and e["file"].get("streams") is not None
            }
            if len(stream_vals) > 1:
                fails.append(f"{rlabel}: mismatched streams_per_file across paired arms: {sorted(stream_vals)}")

            # Step arms must share aligned (t_low_start_ns, t_low_end_ns).
            step_bounds = None
            if scenario == "step":
                bound_set = {
                    (e["file"]["t_low_start_ns"], e["file"]["t_low_end_ns"])
                    for e in [*arms.values(), *f_ref_entries]
                    if e.get("file") is not None and "t_low_start_ns" in e["file"]
                }
                if len(bound_set) > 1:
                    fails.append(f"{rlabel}: misaligned step bounds across arms/frozen: {sorted(bound_set)}")
                if bound_set:
                    step_bounds = next(iter(bound_set))

            # File floors without short-circuiting mixed arms when file_only or file_reference is missing.
            base_ref_candidates: list[int] = []
            if ref_file is not None:
                base_ref_candidates.append(2 * ref_file["bytes"])
            if frozen_ref_x2 is not None:
                base_ref_candidates.append(frozen_ref_x2)
            base_ref_x2 = max(base_ref_candidates) if base_ref_candidates else None

            if only_file is not None and base_ref_x2 is not None:
                if 20 * only_file["bytes"] < 9 * base_ref_x2:
                    fails.append(f"{rlabel}: file_only {only_file['bytes']} B < 90% of max(ref, frozen) ({base_ref_x2 / 2})")

            mix_candidates = list(base_ref_candidates)
            if only_file is not None:
                mix_candidates.append(2 * only_file["bytes"])
            if mix_candidates:
                mix_base_x2 = max(mix_candidates)
                for m_arm in ("single", "dual", "duplicate"):
                    m_file = arms.get(m_arm, {}).get("file")
                    if m_file is not None and 20 * m_file["bytes"] < 7 * mix_base_x2:
                        fails.append(f"{rlabel}: {m_arm} {m_file['bytes']} B < 70% of max(only, ref, frozen) ({mix_base_x2 / 2})")

            if scenario == "step":
                for seg_name in ("pre", "low", "post"):
                    seg_base_cands: list[int] = []
                    if ref_file is not None and seg_name in ref_file.get("step_segs", {}):
                        seg_base_cands.append(2 * ref_file["step_segs"][seg_name])
                    f_segs = [
                        e["file"].get("step_segs", {}).get(seg_name)
                        for e in f_ref_entries
                        if seg_name in e["file"].get("step_segs", {})
                    ]
                    if len(f_segs) >= 3:
                        seg_base_cands.append(_median_x2([int(v) for v in f_segs if v is not None]))
                    o_seg = only_file.get("step_segs", {}).get(seg_name) if only_file is not None else None
                    if o_seg is not None and seg_base_cands and 20 * o_seg < 9 * max(seg_base_cands):
                        fails.append(f"{rlabel}: step seg={seg_name} file_only < 90% max(ref, frozen)")
                    seg_mix_cands = list(seg_base_cands)
                    if o_seg is not None:
                        seg_mix_cands.append(2 * o_seg)
                    d_seg = arms.get("dual", {}).get("file", {}).get("step_segs", {}).get(seg_name) if arms.get("dual", {}).get("file") else None
                    if d_seg is not None and seg_mix_cands and 20 * d_seg < 7 * max(seg_mix_cands):
                        fails.append(f"{rlabel}: step seg={seg_name} dual < 70% max(only, ref, frozen)")

            # P99 dual-definition checks (full window + step stable segments).
            same_go = arms.get("game_only", {}).get("game")
            if same_go is not None:
                for g_arm in ("single", "dual"):
                    g = arms.get(g_arm, {}).get("game")
                    if g is not None:
                        _check_p99_pair(g, same_go, f_go_entries, scenario, f"{rlabel} {g_arm}", fails)
                        if scenario in ("normal", "weak", "step") and g["planned_loss"] != same_go["planned_loss"]:
                            fails.append(f"{rlabel}: {g_arm} and game_only planned_loss_seqs mismatch")
                        if scenario == "step" and step_bounds is not None:
                            t_s, t_e = step_bounds
                            win_ns = duration_s * NS
                            n = g["n"]
                            ranges = {
                                "pre": [i for i in range(n) if due_ns(i) < t_s],
                                "low": [i for i in range(n) if t_s + NS <= due_ns(i) < t_e],
                                "post": [i for i in range(n) if t_e + NS <= due_ns(i) < win_ns],
                            }
                            for seg_name, idxs in ranges.items():
                                if idxs:
                                    _check_p99_pair(
                                        g,
                                        same_go,
                                        f_go_entries,
                                        scenario,
                                        f"{rlabel} {g_arm} seg={seg_name}",
                                        fails,
                                        seq_range=(idxs[0], idxs[-1] + 1),
                                    )
                if scenario == "weak":
                    for fg in f_go_entries:
                        if fg["planned_loss"] != same_go["planned_loss"]:
                            fails.append(f"{rlabel}: frozen and formal game_only planned_loss_seqs mismatch")
                            break

            # Dual-path group-specific checks.
            dual_g = arms.get("dual", {}).get("game")
            dup_entry = arms.get("duplicate")
            dup_g = dup_entry.get("game") if dup_entry else None
            dup_raw = dup_entry["raw"] if dup_entry else {}

            if scenario in DUAL_PATH_SCENARIOS and dual_g is not None and dup_g is not None:
                if dual_g["planned_loss"] != dup_g["planned_loss"]:
                    fails.append(f"{rlabel}: dual and duplicate planned_loss_seqs mismatch")

            if scenario == "independent_timely_15_30" and dual_g is not None and dup_g is not None:
                n = dual_g["n"]
                d_set = {i for i in range(n) if not dual_g["on_time"][i]}
                p_set = {i for i in range(n) if not dup_g["primary_on_time"][i]}
                b_set = {i for i in range(n) if dup_g["backup_on_time"][i]}
                x_set = {i for i in range(n) if not dup_g["on_time"][i]}
                if not d_set:
                    fails.append(f"{rlabel}: independent_timely dual missed |D|=0 (zero denominator)")
                else:
                    if 10 * (len(d_set) - len(x_set)) < 7 * len(d_set):
                        fails.append(f"{rlabel}: miss reduction {len(d_set) - len(x_set)}/{len(d_set)} < 70%")
                    net_rescue = len((d_set & p_set & b_set) - x_set) - len(x_set - d_set)
                    if 10 * net_rescue < 7 * len(d_set):
                        fails.append(f"{rlabel}: net rescue {net_rescue}/{len(d_set)} < 70%")
                _check_loss_rates(dup_g, f"{rlabel} duplicate", fails)
                rf = dup_raw.get("relay_forwarded_packets")
                if not _is_nonneg_int(rf):
                    invalids.append(f"{rlabel}: missing/invalid int relay_forwarded_packets={rf!r}")
                elif rf == 0:
                    fails.append(f"{rlabel}: relay_forwarded_packets=0")

            elif scenario == "independent_unreachable_22_5_timely" and dual_g is not None and dup_g is not None:
                if dup_g["backup_sent"] != 0:
                    fails.append(f"{rlabel}: unreachable 22.5ms timely sent {dup_g['backup_sent']} backup packets")
                backup_on_time = sum(dup_g["backup_on_time"])
                if backup_on_time != 0:
                    fails.append(f"{rlabel}: unreachable 22.5ms backup_on_time={backup_on_time} != 0")
                if dup_g["missed"] > dual_g["missed"]:
                    fails.append(f"{rlabel}: unreachable timely dup missed {dup_g['missed']} > dual {dual_g['missed']}")
                known_dup = dup_raw.get("business_duplicates_while_known_unreachable")
                if not _is_nonneg_int(known_dup):
                    invalids.append(f"{rlabel}: missing/invalid int business_duplicates_while_known_unreachable={known_dup!r}")
                elif known_dup != 0:
                    fails.append(f"{rlabel}: sent {known_dup} business duplicates while known unreachable")
                trans_ok = dup_raw.get("transition_verified")
                if type(trans_ok) is not bool:
                    invalids.append(f"{rlabel}: missing/invalid bool transition_verified={trans_ok!r}")
                elif not trans_ok:
                    fails.append(f"{rlabel}: transition_verified=false")
                trans_after = dup_raw.get("transition_stop_duplicates_after")
                if not _is_nonneg_int(trans_after):
                    invalids.append(f"{rlabel}: missing/invalid int transition_stop_duplicates_after={trans_after!r}")
                elif trans_after != 0:
                    fails.append(f"{rlabel}: sent {trans_after} duplicates after transition to unreachable")

            elif scenario == "independent_unreachable_22_5_delivery" and dual_g is not None and dup_g is not None:
                manual = dup_raw.get("manual_forced_duplicate")
                if type(manual) is not bool:
                    invalids.append(f"{rlabel}: missing/invalid bool manual_forced_duplicate={manual!r}")
                elif manual:
                    fails.append(f"{rlabel}: manual_forced_duplicate=true cannot replace automatic mode")
                _check_loss_rates(dup_g, f"{rlabel} duplicate", fails)
                backup_on_time = sum(dup_g["backup_on_time"])
                if backup_on_time != 0:
                    fails.append(f"{rlabel}: late backup wrongly counted as on-time rescue ({backup_on_time})")
                n = dual_g["n"]
                genuine = sum(
                    1
                    for i in range(n)
                    if (not dual_g["delivered"][i])
                    and (not dup_g["primary_delivered"][i])
                    and dup_g["backup_delivered"][i]
                    and dup_g["delivered"][i]
                )
                if genuine == 0:
                    fails.append(f"{rlabel}: zero genuine backup final-delivery rescues")

    if fails:
        status, exit_code = "FAIL", 1
    elif invalids:
        status, exit_code = "INVALID", 2
    elif blocked:
        status, exit_code = "BLOCKED", 3
    else:
        status, exit_code = "REVIEW_REQUIRED", 0

    return {
        "status": status,
        "exit_code": exit_code,
        "fails": fails,
        "invalids": invalids,
        "blocked": blocked,
        "formal_cells_seen": len(formal),
        "frozen_ref_cells_seen": len(frozen_refs),
        "breakers_seen": len(breakers),
    }


def evaluate_lines(lines: Iterable[str]) -> dict[str, Any]:
    def _iter_records() -> Iterable[dict[str, Any]]:
        for lineno, raw in enumerate(lines, 1):
            s = raw.strip()
            if not s:
                continue
            try:
                obj = json.loads(s, object_pairs_hook=_no_dup_pairs, parse_constant=_reject_const)
            except (ValueError, RecursionError) as exc:
                parse_errors.append(f"line {lineno}: invalid JSON: {exc}")
                continue
            if not isinstance(obj, dict):
                parse_errors.append(f"line {lineno}: expected JSON object")
                continue
            yield obj

    parse_errors: list[str] = []
    res = evaluate_records(_iter_records())
    if parse_errors:
        res["invalids"] = parse_errors + res["invalids"]
        if not res["fails"]:
            res["status"] = "INVALID"
            res["exit_code"] = 2
    return res


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print("usage: evaluate_s2_3b.py <events.jsonl>", file=sys.stderr)
        return 2
    path = Path(argv[1])
    try:
        size = path.stat().st_size
        if size > MAX_INPUT_BYTES:
            print(json.dumps({"status": "INVALID", "exit_code": 2, "invalids": [f"file exceeds {MAX_INPUT_BYTES} B"]}))
            return 2
        with path.open("r", encoding="utf-8") as fh:
            res = evaluate_lines(fh)
    except (OSError, UnicodeDecodeError, RecursionError) as exc:
        print(json.dumps({"status": "INVALID", "exit_code": 2, "invalids": [str(exc)]}))
        return 2
    print(json.dumps(res, ensure_ascii=False, sort_keys=True))
    return res["exit_code"]


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))

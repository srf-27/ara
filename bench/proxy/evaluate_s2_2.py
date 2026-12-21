#!/usr/bin/env python3
"""Independent S2-2 Raw vs Split matrix evaluator.

Implements docs/architecture/acceptance.md#s2-2-raw-与-split and
docs/architecture/evidence.md#s2-2 / #最小反例集.

Exit codes:
  0: REVIEW_REQUIRED (complete matrix, all hard checks satisfied)
  1: FAIL (at least one hard threshold, timing, drop, conservation, or pair check failed)
  2: INVALID (malformed, truncated, duplicate, missing, or incomplete evidence)

Priority: FAIL (1) > INVALID (2) > REVIEW_REQUIRED (0).
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

NATIVE_SEEDS = (36053030, 36053031, 36053032)
SW_SEEDS = (36053030, 36053031)
NATIVE_PROFILES = ("zero", "loss5", "loss15", "loss25j5", "loss25", "burst20", "burst20exp")
SW_PROFILES = ("loss5", "loss15", "loss25")
ARMS = ("raw_cubic", "split_cubic", "raw_bbr", "split_bbr")

STEP_NS = 100_000_000
COLD_MIN_NS = 10_000_000_000
WARM_MIN_NS = 15_000_000_000
ARM_MAX_NS = 45_000_000_000
ECHO_MIN_NS = 75_000_000
ECHO_MAX_NS = 90_000_000
ZERO_FLOOR_BPS = 85_000_000

LOSS_FLOOR_BPS = {
    "loss5": 0,
    "loss15": 40_000_000,
    "loss25j5": 20_000_000,
    "loss25": 20_000_000,
    "burst20": 20_000_000,
    "burst20exp": 20_000_000,
}

PAIR_SPECS = (
    ("primary_rc_sb", "raw_cubic", "split_bbr"),
    ("matched_rc_sc", "raw_cubic", "split_cubic"),
    ("matched_rb_sb", "raw_bbr", "split_bbr"),
)

VALID_STATUSES = ("COMPLETED", "TIMEOUT", "IO_ERROR", "ABORTED")
VALID_ENVS = ("linux_veth", "dual_physical", "windows_software")

REQUIRED_LEDGER_INTS = (
    "udp_send",
    "tc_delivered",
    "tc_drop",
    "udp_receive",
    "tx_payload_bytes",
    "wire_bytes",
    "rx_payload_bytes",
    "invalid",
    "qlen",
    "backlog",
)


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


def _check_arm_metrics(
    rec: dict[str, Any],
    env: str,
    fails: list[str],
    invalids: list[str],
) -> tuple[bool, bool, bool, int | None, int | None]:
    """Validate one arm record. Always inspect present counters so FAIL beats INVALID."""
    aid = str(rec.get("arm_id", "?"))
    profile = rec.get("profile")
    is_zero = profile == "zero"
    arm_failed = False
    arm_invalid = False

    status = rec.get("status")
    if status not in VALID_STATUSES:
        invalids.append(f"arm {aid}: invalid status {status!r}")
        arm_invalid = True
    elif status != "COMPLETED":
        fails.append(f"arm {aid}: status={status}")
        arm_failed = True

    for key in ("echo_rtt_ns", "controller_elapsed_ns", "work_elapsed_ns", "echo_elapsed_ns"):
        if key not in rec:
            invalids.append(f"arm {aid}: missing {key}")
            arm_invalid = True
        elif not _is_nonneg_int(rec[key]):
            invalids.append(f"arm {aid}: invalid int {key}={rec[key]!r}")
            arm_invalid = True

    if _is_nonneg_int(rec.get("echo_rtt_ns")):
        rtt = rec["echo_rtt_ns"]
        if rtt < ECHO_MIN_NS or rtt > ECHO_MAX_NS:
            fails.append(f"arm {aid}: echo_rtt_ns={rtt} outside [{ECHO_MIN_NS}, {ECHO_MAX_NS}]")
            arm_failed = True

    if _is_nonneg_int(rec.get("controller_elapsed_ns")):
        ctrl = rec["controller_elapsed_ns"]
        if ctrl > ARM_MAX_NS:
            fails.append(f"arm {aid}: controller_elapsed_ns={ctrl} > {ARM_MAX_NS}")
            arm_failed = True

    if _is_nonneg_int(rec.get("echo_elapsed_ns")) and _is_nonneg_int(rec.get("work_elapsed_ns")):
        combined = rec["echo_elapsed_ns"] + rec["work_elapsed_ns"]
        if combined > ARM_MAX_NS:
            fails.append(f"arm {aid}: echo_elapsed_ns+work_elapsed_ns={combined} > {ARM_MAX_NS}")
            arm_failed = True

    # Always inspect quic_lost even when other fields are missing (FAIL > INVALID rule).
    ql = rec.get("quic_lost")
    if ql is None:
        invalids.append(f"arm {aid}: missing quic_lost")
        arm_invalid = True
    elif not isinstance(ql, list) or len(ql) != 2 or not all(_is_nonneg_int(x) for x in ql):
        invalids.append(f"arm {aid}: invalid quic_lost={ql!r}")
        arm_invalid = True
    elif is_zero and (ql[0] != 0 or ql[1] != 0):
        fails.append(f"arm {aid}: zero-loss quic_lost={ql}")
        arm_failed = True

    # Inspect bidirectional ledgers.
    if env in ("linux_veth", "dual_physical"):
        ledgers = rec.get("ledgers")
        if not isinstance(ledgers, list) or len(ledgers) != 2:
            invalids.append(f"arm {aid}: missing/invalid 2-direction ledgers")
            arm_invalid = True
        else:
            for d, led in enumerate(ledgers):
                if not isinstance(led, dict):
                    invalids.append(f"arm {aid} dir {d}: ledger is not an object")
                    arm_invalid = True
                    continue
                missing = [k for k in (*REQUIRED_LEDGER_INTS, "options_unchanged") if k not in led]
                if missing:
                    invalids.append(f"arm {aid} dir {d}: ledger missing {missing}")
                    arm_invalid = True
                    continue
                if not all(_is_nonneg_int(led[k]) for k in REQUIRED_LEDGER_INTS) or type(led["options_unchanged"]) is not bool:
                    invalids.append(f"arm {aid} dir {d}: ledger invalid field types")
                    arm_invalid = True
                    continue
                tx = led["udp_send"]
                delivered = led["tc_delivered"]
                drops = led["tc_drop"]
                rx = led["udp_receive"]
                tx_b = led["tx_payload_bytes"]
                wire_b = led["wire_bytes"]
                rx_b = led["rx_payload_bytes"]
                conserved = (
                    tx > 0
                    and tx == delivered + drops
                    and rx == delivered
                    and tx_b >= rx_b
                    and wire_b == rx_b + 42 * delivered
                    and (drops > 0 or tx_b == rx_b)
                )
                if not conserved or led["invalid"] != 0 or led["qlen"] != 0 or led["backlog"] != 0 or not led["options_unchanged"]:
                    fails.append(f"arm {aid} dir {d}: conservation/drain/options check failed")
                    arm_failed = True
                if (is_zero or d == 1) and drops != 0:
                    fails.append(f"arm {aid} dir {d}: unexpected tc_drop={drops}")
                    arm_failed = True
    elif env == "windows_software":
        sw = rec.get("software_ledger")
        if not isinstance(sw, dict):
            invalids.append(f"arm {aid}: missing software_ledger")
            arm_invalid = True
        else:
            for k in ("dir0_dropped", "dir1_dropped"):
                if not _is_nonneg_int(sw.get(k)):
                    invalids.append(f"arm {aid}: software_ledger invalid {k}")
                    arm_invalid = True
            if type(sw.get("conserved")) is not bool:
                invalids.append(f"arm {aid}: software_ledger invalid conserved")
                arm_invalid = True
            elif not sw["conserved"]:
                fails.append(f"arm {aid}: software_ledger conserved=false")
                arm_failed = True
            if is_zero and (sw.get("dir0_dropped") != 0 or sw.get("dir1_dropped") != 0):
                if _is_nonneg_int(sw.get("dir0_dropped")) and _is_nonneg_int(sw.get("dir1_dropped")):
                    fails.append(f"arm {aid}: zero-loss software drops=({sw['dir0_dropped']}, {sw['dir1_dropped']})")
                    arm_failed = True

    # Final byte verification.
    f_sub = rec.get("final_submitted")
    f_ver = rec.get("final_verified")
    if not _is_nonneg_int(f_sub) or not _is_nonneg_int(f_ver):
        invalids.append(f"arm {aid}: missing/invalid final_submitted or final_verified")
        arm_invalid = True
    elif f_ver == 0 or f_sub != f_ver:
        fails.append(f"arm {aid}: final_submitted={f_sub} != final_verified={f_ver} or zero")
        arm_failed = True

    # Exact 251 boundaries anchored at t0 (0..=100) and actual t100 (101..=250).
    warm_bytes: int | None = None
    warm_ns: int | None = None
    ticks = rec.get("ticks")
    if not isinstance(ticks, list):
        invalids.append(f"arm {aid}: missing/invalid ticks array")
        arm_invalid = True
    elif len(ticks) != 251:
        invalids.append(f"arm {aid}: ticks len={len(ticks)} != 251")
        arm_invalid = True
    else:
        bad_shape = False
        prev_t = -1
        prev_s = -1
        prev_v = -1
        for i, row in enumerate(ticks):
            if not isinstance(row, list) or len(row) != 4 or not all(_is_nonneg_int(x) for x in row):
                invalids.append(f"arm {aid}: invalid tick row at index {i}")
                bad_shape = True
                arm_invalid = True
                break
            tick_i, t_ns, sub, ver = row
            if tick_i != i:
                invalids.append(f"arm {aid}: tick sequence mismatch {tick_i} != {i}")
                bad_shape = True
                arm_invalid = True
                break
            if t_ns < prev_t or sub < prev_s or ver < prev_v or ver > sub:
                fails.append(f"arm {aid}: non-monotonic tick/bytes at tick {i}")
                arm_failed = True
            prev_t, prev_s, prev_v = t_ns, sub, ver
        if not bad_shape:
            t0 = ticks[0][1]
            t100 = ticks[100][1]
            t250 = ticks[250][1]
            for i in range(1, 101):
                due = t0 + i * STEP_NS
                if ticks[i][1] < due or ticks[i][1] >= due + STEP_NS:
                    fails.append(f"arm {aid}: tick {i} t_ns={ticks[i][1]} outside [{due}, {due + STEP_NS})")
                    arm_failed = True
                    break
            for i in range(101, 251):
                due = t100 + (i - 100) * STEP_NS
                if ticks[i][1] < due or ticks[i][1] >= due + STEP_NS:
                    fails.append(f"arm {aid}: tick {i} t_ns={ticks[i][1]} outside [{due}, {due + STEP_NS})")
                    arm_failed = True
                    break
            cold_ns = t100 - t0
            warm_ns = t250 - t100
            warm_bytes = ticks[250][3] - ticks[100][3]
            if cold_ns < COLD_MIN_NS:
                fails.append(f"arm {aid}: cold_ns={cold_ns} < {COLD_MIN_NS}")
                arm_failed = True
            if warm_ns < WARM_MIN_NS:
                fails.append(f"arm {aid}: warm_ns={warm_ns} < {WARM_MIN_NS}")
                arm_failed = True
            if is_zero and warm_ns > 0:
                if warm_bytes * 8_000_000_000 < ZERO_FLOOR_BPS * warm_ns:
                    fails.append(f"arm {aid}: zero-loss throughput below 85 Mbps ({warm_bytes} B / {warm_ns} ns)")
                    arm_failed = True
            if _is_nonneg_int(f_ver) and f_ver < ticks[250][3]:
                fails.append(f"arm {aid}: final_verified={f_ver} < ticks[250]={ticks[250][3]}")
                arm_failed = True

    ok = not arm_failed and not arm_invalid and warm_bytes is not None and warm_ns is not None and warm_ns > 0
    return ok, arm_failed, arm_invalid, warm_bytes, warm_ns


def evaluate_lines(lines: list[str]) -> dict[str, Any]:
    fails: list[str] = []
    invalids: list[str] = []
    meta: dict[str, Any] | None = None
    arms: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    seen_keys: set[tuple[int, int, str, str]] = set()

    for lineno, raw in enumerate(lines, start=1):
        text = raw.strip()
        if not text:
            continue
        try:
            rec = json.loads(text, object_pairs_hook=_no_dup_pairs, parse_constant=_reject_const)
        except Exception as exc:  # noqa: BLE001
            invalids.append(f"line {lineno}: invalid JSON: {exc}")
            continue
        if not isinstance(rec, dict):
            invalids.append(f"line {lineno}: JSON record is not an object")
            continue
        kind = rec.get("kind")
        if kind == "meta":
            if meta is not None:
                invalids.append(f"line {lineno}: duplicate meta")
                continue
            for key in ("plan_id", "env", "commit", "cargo_lock_sha256", "run_id"):
                if not isinstance(rec.get(key), str) or not rec[key]:
                    invalids.append(f"line {lineno}: meta missing/empty {key}")
            if rec.get("env") not in VALID_ENVS:
                invalids.append(f"line {lineno}: meta invalid env {rec.get('env')!r}")
            meta = rec
        elif kind == "arm":
            aid = rec.get("arm_id")
            if not isinstance(aid, str) or not aid:
                invalids.append(f"line {lineno}: missing arm_id")
                aid = f"line-{lineno}"
            elif aid in seen_ids:
                invalids.append(f"line {lineno}: duplicate arm_id {aid!r}")
                continue
            seen_ids.add(aid)
            arms.append(rec)
        else:
            invalids.append(f"line {lineno}: unknown kind {kind!r}")

    if meta is None:
        invalids.append("missing meta header")
        env = "linux_veth"
    else:
        env = str(meta.get("env", "linux_veth"))

    parsed: dict[tuple[int, int, str, str], tuple[bool, bool, bool, int | None, int | None, dict[str, Any]]] = {}
    run_orders: dict[tuple[int, str, int], list[tuple[int, str]]] = {}

    for rec in arms:
        seed = rec.get("seed")
        group = rec.get("group")
        profile = rec.get("profile")
        arm = rec.get("arm")
        aid = rec.get("arm_id", "?")
        ok_key = True
        if not _is_nonneg_int(seed) or not _is_nonneg_int(group):
            invalids.append(f"arm {aid}: invalid seed/group")
            ok_key = False
        if profile not in ("zero", *LOSS_FLOOR_BPS) or arm not in ARMS:
            invalids.append(f"arm {aid}: invalid profile/arm ({profile!r}, {arm!r})")
            ok_key = False
        if rec.get("env") != env:
            invalids.append(f"arm {aid}: env {rec.get('env')!r} != meta env {env!r}")
        run_order = rec.get("run_order")
        valid_order = type(run_order) is int and run_order in (0, 1, 2, 3)
        if not valid_order:
            invalids.append(f"arm {aid}: missing/invalid run_order={run_order!r}")
        ok, a_fail, a_inv, w_bytes, w_ns = _check_arm_metrics(rec, env, fails, invalids)
        if not ok_key:
            continue
        key = (int(seed), int(group), str(profile), str(arm))
        if key in seen_keys:
            invalids.append(f"duplicate matrix cell {key}")
            continue
        seen_keys.add(key)
        parsed[key] = (ok, a_fail, a_inv, w_bytes, w_ns, rec)
        if valid_order:
            run_orders.setdefault((int(group), str(profile), int(seed)), []).append((int(run_order), str(arm)))

    # Validate completeness, unexpected extra cells, rotation, and pairwise comparisons.
    expected_keys: set[tuple[int, int, str, str]] = set()
    pairs_out: list[dict[str, Any]] = []
    if env in ("linux_veth", "dual_physical"):
        for seed in NATIVE_SEEDS:
            for prof in NATIVE_PROFILES:
                for arm in ARMS:
                    expected_keys.add((seed, 1, prof, arm))
        for seed in NATIVE_SEEDS:
            zero_ok = True
            zero_failed = False
            for arm in ARMS:
                entry = parsed.get((seed, 1, "zero", arm))
                if entry is None:
                    invalids.append(f"missing zero cell seed={seed} arm={arm}")
                    zero_ok = False
                elif not entry[0]:
                    zero_ok = False
                    zero_failed |= entry[1]
            for prof in NATIVE_PROFILES[1:]:
                floor_bps = LOSS_FLOOR_BPS[prof]
                for arm in ARMS:
                    if (seed, 1, prof, arm) not in parsed:
                        invalids.append(f"missing loss cell seed={seed} profile={prof} arm={arm}")
                for label, raw_arm, split_arm in PAIR_SPECS:
                    r_entry = parsed.get((seed, 1, prof, raw_arm))
                    s_entry = parsed.get((seed, 1, prof, split_arm))
                    pair_floor = floor_bps if split_arm == "split_bbr" else 0
                    pair_row = _compare_pair(label, seed, 1, prof, pair_floor, zero_ok, zero_failed, r_entry, s_entry, fails, invalids)
                    pairs_out.append(pair_row)
        # Check exact run_order permutation and rotation across seeds for every profile.
        for prof in NATIVE_PROFILES:
            order_sigs: list[tuple[str, ...]] = []
            for seed in NATIVE_SEEDS:
                entries = run_orders.get((1, prof, seed), [])
                if len(entries) == 4:
                    ord_vals = sorted(o for o, _ in entries)
                    if ord_vals != [0, 1, 2, 3]:
                        invalids.append(f"invalid run_order permutation group=1 profile={prof} seed={seed}: {ord_vals}")
                    else:
                        order_sigs.append(tuple(a for _, a in sorted(entries)))
            if len(order_sigs) == len(NATIVE_SEEDS) and len(set(order_sigs)) < 2:
                fails.append(f"arm order was not rotated across native seeds for profile={prof}")
    elif env == "windows_software":
        for arm in ARMS:
            expected_keys.add((36053030, 1, "zero", arm))
        for group in (1, 4):
            for seed in SW_SEEDS:
                for prof in SW_PROFILES:
                    for arm in ARMS:
                        expected_keys.add((seed, group, prof, arm))
        zero_ok = True
        zero_failed = False
        for arm in ARMS:
            entry = parsed.get((36053030, 1, "zero", arm))
            if entry is None:
                invalids.append(f"missing shared zero cell arm={arm}")
                zero_ok = False
            elif not entry[0]:
                zero_ok = False
                zero_failed |= entry[1]
        entries = run_orders.get((1, "zero", 36053030), [])
        if len(entries) == 4:
            ord_vals = sorted(o for o, _ in entries)
            if ord_vals != [0, 1, 2, 3]:
                invalids.append(f"invalid run_order permutation group=1 profile=zero seed=36053030: {ord_vals}")
        for group in (1, 4):
            for seed in SW_SEEDS:
                for prof in SW_PROFILES:
                    floor_bps = LOSS_FLOOR_BPS[prof]
                    for arm in ARMS:
                        if (seed, group, prof, arm) not in parsed:
                            invalids.append(f"missing sw loss cell seed={seed} group={group} profile={prof} arm={arm}")
                    for label, raw_arm, split_arm in PAIR_SPECS:
                        r_entry = parsed.get((seed, group, prof, raw_arm))
                        s_entry = parsed.get((seed, group, prof, split_arm))
                        pair_floor = floor_bps if split_arm == "split_bbr" else 0
                        pairs_out.append(_compare_pair(label, seed, group, prof, pair_floor, zero_ok, zero_failed, r_entry, s_entry, fails, invalids))
            for prof in SW_PROFILES:
                order_sigs = []
                for seed in SW_SEEDS:
                    entries = run_orders.get((group, prof, seed), [])
                    if len(entries) == 4:
                        ord_vals = sorted(o for o, _ in entries)
                        if ord_vals != [0, 1, 2, 3]:
                            invalids.append(f"invalid run_order permutation group={group} profile={prof} seed={seed}: {ord_vals}")
                        else:
                            order_sigs.append(tuple(a for _, a in sorted(entries)))
                if len(order_sigs) == len(SW_SEEDS) and len(set(order_sigs)) < 2:
                    fails.append(f"arm order was not rotated across software seeds for group={group} profile={prof}")

    for key in sorted(parsed):
        if key not in expected_keys:
            invalids.append(f"unexpected extra matrix cell {key}")

    if fails:
        status = "FAIL"
        exit_code = 1
    elif invalids:
        status = "INVALID"
        exit_code = 2
    else:
        status = "REVIEW_REQUIRED"
        exit_code = 0

    return {
        "status": status,
        "exit_code": exit_code,
        "meta": meta,
        "summary": {
            "env": env,
            "rows_seen": len(arms),
            "expected_rows": 84 if env in ("linux_veth", "dual_physical") else 52,
            "pairs_total": len(pairs_out),
            "pairs_pass": sum(1 for p in pairs_out if p["decision"] == "PASS"),
            "pairs_fail": sum(1 for p in pairs_out if p["decision"] == "FAIL"),
            "pairs_blocked": sum(1 for p in pairs_out if p["decision"] == "BLOCKED_BY_ZERO_PREREQ"),
            "pairs_invalid": sum(1 for p in pairs_out if p["decision"] == "INVALID"),
        },
        "pairs": pairs_out,
        "fails": fails,
        "invalids": invalids,
    }


def _compare_pair(
    label: str,
    seed: int,
    group: int,
    profile: str,
    floor_bps: int,
    zero_ok: bool,
    zero_failed: bool,
    r_entry: tuple[bool, bool, bool, int | None, int | None, dict[str, Any]] | None,
    s_entry: tuple[bool, bool, bool, int | None, int | None, dict[str, Any]] | None,
    fails: list[str],
    invalids: list[str],
) -> dict[str, Any]:
    r_ok, r_b, r_ns = (r_entry[0], r_entry[3], r_entry[4]) if r_entry else (False, None, None)
    s_ok, s_b, s_ns = (s_entry[0], s_entry[3], s_entry[4]) if s_entry else (False, None, None)
    minimum = "INVALID"
    strictly_faster = "INVALID"
    decision = "INVALID"
    if not zero_ok:
        decision = "BLOCKED_BY_ZERO_PREREQ"
        msg = f"pair {label} seed={seed} group={group} profile={profile}: blocked by zero-loss prerequisite"
        if zero_failed:
            fails.append(msg)
        else:
            invalids.append(msg)
    else:
        if s_ok and s_b is not None and s_ns is not None and s_ns > 0:
            if floor_bps == 0:
                minimum = "N/A"
            elif s_b * 8_000_000_000 >= floor_bps * s_ns:
                minimum = "PASS"
            else:
                minimum = "FAIL"
                fails.append(f"pair {label} seed={seed} group={group} profile={profile}: split below floor {floor_bps} bps ({s_b} B / {s_ns} ns)")
        if s_ok and r_ok and s_b is not None and s_ns is not None and r_b is not None and r_ns is not None:
            if s_b * r_ns > r_b * s_ns:
                strictly_faster = "PASS"
            else:
                strictly_faster = "FAIL"
                fails.append(f"pair {label} seed={seed} group={group} profile={profile}: split not strictly faster ({s_b}/{s_ns} vs {r_b}/{r_ns})")
        if minimum in ("PASS", "N/A") and strictly_faster == "PASS":
            decision = "PASS"
        elif minimum == "FAIL" or strictly_faster == "FAIL":
            decision = "FAIL"
        else:
            decision = "INVALID"
    return {
        "pair": label,
        "seed": seed,
        "group": group,
        "profile": profile,
        "floor_bps": floor_bps,
        "raw_bytes": r_b,
        "raw_ns": r_ns,
        "split_bytes": s_b,
        "split_ns": s_ns,
        "minimum": minimum,
        "strictly_faster": strictly_faster,
        "decision": decision,
    }


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print("usage: evaluate_s2_2.py <events.jsonl>", file=sys.stderr)
        return 2
    lines = Path(argv[1]).read_text(encoding="utf-8").splitlines()
    res = evaluate_lines(lines)
    print(json.dumps(res, indent=2, sort_keys=True))
    return int(res["exit_code"])


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))

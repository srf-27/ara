"""Counterexample & completeness tests for evaluate_s2_3b.py."""

from __future__ import annotations

import json
import unittest

import evaluate_s2_3b as ev

NS = ev.NS
MS = 1_000_000


def make_meta(env: str = "dual_physical_authenticated_relay") -> dict:
    return {
        "kind": "meta",
        "schema": "s2-3b-v1",
        "env": env,
        "authenticated_relay_verified": True,
        "seeds": list(ev.NATIVE_SEEDS),
        "rounds_per_seed": 3,
        "durations_s": list(ev.DURATIONS_S),
        "directions": list(ev.DIRECTIONS),
        "policy_modes": list(ev.POLICY_MODES),
        "task_counts": list(ev.TASK_COUNTS),
        "artifact_sha256": "cand-sha",
        "reference_artifact_sha256": "ref-sha",
        "clock_error_bound_ns": 100_000,
    }


def make_games(
    duration_s: int,
    *,
    p_lat_ns: int = 10 * MS,
    b_send: bool = False,
    b_lat_ns: int | None = None,
    drop_primary: set[int] | None = None,
    drop_backup: set[int] | None = None,
    unsent_primary: set[int] | None = None,
    late_primary: dict[int, int] | None = None,
    backup_override: dict[int, int | None] | None = None,
) -> list[list]:
    n = duration_s * ev.HZ
    dp = drop_primary or set()
    db = drop_backup or set()
    up = unsent_primary or set()
    lp = late_primary or {}
    bo = backup_override or {}
    out: list[list] = []
    for i in range(n):
        d = ev.due_ns(i)
        p_sent = i not in up
        if not p_sent or i in dp:
            p_rx = None
        else:
            p_rx = d + lp.get(i, p_lat_ns)
        if b_send:
            if i in bo:
                b_rx = None if bo[i] is None else d + bo[i]
            elif i in db or b_lat_ns is None:
                b_rx = None
            else:
                b_rx = d + b_lat_ns
        else:
            b_rx = None
        out.append([i, p_sent, p_rx, b_send, b_rx])
    return out


def make_breakers() -> list[dict]:
    return [
        {
            "kind": "breaker_event",
            "trigger": trig,
            "active_duplication_confirmed": True,
            "triggered": True,
            "triggered_ns": 1_000_000_000,
            "last_copy_ns": 900_000_000,
            "post_trip_business_duplicates": 0,
            "recovery_verified": True,
            "probe_continued": True,
        }
        for trig in ev.BREAKER_TRIGGERS
    ]


def _make_file_fields(duration_s: int, scenario: str, task_count: int, total_bytes: int, arm: str) -> dict:
    rec: dict = {
        "warmup_ns": 10 * NS,
        "window_ns": duration_s * NS,
        "verified_unique_bytes": total_bytes,
        "streams_per_file": 4,
        "file_bytes_on_backup": 0,
    }
    if task_count == 4:
        q, r = divmod(total_bytes, 4)
        rec["active_tasks_min"] = 4
        rec["task_verified_bytes"] = [q + r, q, q, q]
    if scenario == "step":
        seg = duration_s // 3
        t_start = seg * NS
        t_end = 2 * seg * NS
        pre_b = seg * 11_000_000      # 88 Mbps
        low_b = (seg - 1) * 1_125_000 # 9 Mbps
        post_b = seg * 11_000_000     # 88 Mbps
        rec.update(
            {
                "t_low_start_ns": t_start,
                "t_low_end_ns": t_end,
                "suppression_latency_ns": 500_000_000,
                "tx_events": [[t_start + (k + 1) * NS + 100_000, 1_125_000] for k in range(seg - 1)],
                "seg_pre_bytes": pre_b,
                "seg_low_bytes": low_b,
                "seg_post_bytes": post_b,
            }
        )
        if task_count == 4:
            for nm, b in (("pre", pre_b), ("low", low_b), ("post", post_b)):
                q, r = divmod(b, 4)
                rec[f"seg_{nm}_active_tasks_min"] = 4
                rec[f"seg_{nm}_task_verified_bytes"] = [q + r, q, q, q]
        rec["verified_unique_bytes"] = pre_b + low_b + post_b + 1_125_000
        if task_count == 4:
            q, r = divmod(rec["verified_unique_bytes"], 4)
            rec["task_verified_bytes"] = [q + r, q, q, q]
    return rec


def make_cell_records(scenario: str, duration_s: int = 6, task_count: int = 1, seed: int = 36053030, direction: str = "a_to_b", policy_mode: str = "product_policy", rounds: int = 3) -> list[dict]:
    records: list[dict] = []
    n = duration_s * ev.HZ
    ref_bytes_map = {
        "normal": duration_s * 11_250_000,  # 90 Mbps
        "weak": duration_s * 5_625_000,     # 45 Mbps
        "independent_timely_15_30": duration_s * 3_125_000,            # 25 Mbps
        "independent_unreachable_22_5_timely": duration_s * 3_125_000, # 25 Mbps
        "independent_unreachable_22_5_delivery": duration_s * 3_125_000,
        "shared_outage": duration_s * 8_750_000,                       # 70 Mbps
        "step": duration_s * 8_000_000,
    }
    base_bytes = ref_bytes_map[scenario]
    outage_seqs = ev._expected_outage_seqs(n) if scenario == "shared_outage" else set()
    # Deterministic timely-group misses: 72 for 6s, 720 for 60s.
    miss_count = 72 * (duration_s // 6)
    timely_misses = set(range(miss_count))
    final_drops_dup = {0}  # 1/360 <= 1%

    sid_prefix = f"{scenario}-{seed}-{direction}-{duration_s}-{policy_mode}-{task_count}"

    # Pre-build game arrays per (scenario, duration_s) to keep full-matrix test fast.
    cache_key = (scenario, duration_s)
    if cache_key not in _GAMES_CACHE:
        if scenario == "normal":
            _GAMES_CACHE[cache_key] = (make_games(duration_s, p_lat_ns=8 * MS), make_games(duration_s, p_lat_ns=12 * MS), None, [])
        elif scenario == "weak":
            loss = set(range(0, n, 7))
            _GAMES_CACHE[cache_key] = (make_games(duration_s, p_lat_ns=42 * MS, drop_primary=loss), make_games(duration_s, p_lat_ns=48 * MS, drop_primary=loss), None, sorted(loss))
        elif scenario == "step":
            _GAMES_CACHE[cache_key] = (make_games(duration_s, p_lat_ns=8 * MS), make_games(duration_s, p_lat_ns=12 * MS), None, [])
        elif scenario == "shared_outage":
            _GAMES_CACHE[cache_key] = (
                make_games(duration_s, p_lat_ns=10 * MS, drop_primary=outage_seqs),
                make_games(duration_s, p_lat_ns=10 * MS, drop_primary=outage_seqs),
                make_games(duration_s, p_lat_ns=10 * MS, b_send=True, b_lat_ns=15 * MS, drop_primary=outage_seqs, drop_backup=outage_seqs),
                [],
            )
        elif scenario == "independent_timely_15_30":
            _GAMES_CACHE[cache_key] = (
                make_games(duration_s, p_lat_ns=15 * MS),
                make_games(duration_s, p_lat_ns=15 * MS, drop_primary=timely_misses),
                make_games(duration_s, p_lat_ns=15 * MS, b_send=True, b_lat_ns=16 * MS, drop_primary=timely_misses, drop_backup=final_drops_dup),
                sorted(timely_misses),
            )
        elif scenario == "independent_unreachable_22_5_timely":
            _GAMES_CACHE[cache_key] = (
                make_games(duration_s, p_lat_ns=15 * MS),
                make_games(duration_s, p_lat_ns=15 * MS, drop_primary=timely_misses),
                make_games(duration_s, p_lat_ns=15 * MS, b_send=False, drop_primary=timely_misses),
                sorted(timely_misses),
            )
        else:  # independent_unreachable_22_5_delivery
            _GAMES_CACHE[cache_key] = (
                make_games(duration_s, p_lat_ns=15 * MS),
                make_games(duration_s, p_lat_ns=15 * MS, drop_primary=timely_misses),
                make_games(duration_s, p_lat_ns=15 * MS, b_send=True, b_lat_ns=24 * MS, drop_primary=timely_misses, drop_backup=final_drops_dup),
                sorted(timely_misses),
            )
    go_games, mix_games, dup_games, cached_loss = _GAMES_CACHE[cache_key]
    planned_weak = cached_loss if scenario == "weak" else []

    for phase, n_rounds in (("frozen", 3), ("formal", rounds)):
        arms = ("file_reference", "game_only") if phase == "frozen" else ev.SCENARIO_ARMS[scenario]
        for r in range(n_rounds):
            for arm in arms:
                art = "ref-sha" if (phase == "frozen" or arm in ("file_reference", "game_only")) else "cand-sha"
                rec = {
                    "kind": "run",
                    "sample_id": f"{sid_prefix}-{phase}-r{r}-{arm}",
                    "phase": phase,
                    "scenario": scenario,
                    "arm": arm,
                    "seed": seed,
                    "direction": direction,
                    "duration_s": duration_s,
                    "policy_mode": policy_mode,
                    "task_count": task_count,
                    "round_idx": r,
                    "artifact_sha256": art,
                }
                if arm != "game_only":
                    rec.update(_make_file_fields(duration_s, scenario, task_count, base_bytes, arm))
                if arm not in ("file_reference", "file_only"):
                    rec["intentional_slow_drops"] = 0
                    if arm == "game_only":
                        rec["games"] = go_games
                    elif arm == "duplicate":
                        rec["games"] = dup_games
                    else:
                        rec["games"] = mix_games
                    if scenario == "weak":
                        rec["planned_loss_seqs"] = planned_weak
                    elif scenario in DUAL_LOSS_SCENARIOS:
                        rec["planned_loss_seqs"] = sorted(timely_misses)
                    if scenario == "independent_timely_15_30" and arm == "duplicate":
                        rec["relay_forwarded_packets"] = n
                    elif scenario == "independent_unreachable_22_5_timely" and arm == "duplicate":
                        rec["business_duplicates_while_known_unreachable"] = 0
                        rec["transition_verified"] = True
                        rec["transition_stop_duplicates_after"] = 0
                    elif scenario == "independent_unreachable_22_5_delivery" and arm == "duplicate":
                        rec["manual_forced_duplicate"] = False
                records.append(rec)
    return records


DUAL_LOSS_SCENARIOS = set(ev.DUAL_PATH_SCENARIOS)
_GAMES_CACHE: dict[tuple[str, int], tuple] = {}


class EvaluateS23BTests(unittest.TestCase):
    def _single_cell(self, scenario: str, **kw) -> list[dict]:
        return [make_meta(), *make_breakers(), *make_cell_records(scenario, **kw)]

    def test_file_floor_evidence_l121_no_double_multiply(self) -> None:
        # evidence.md L121: ref=90, frozen=92, file_only=85 -> 90% floor=82.8, mix floor=64.4 (NOT 85*0.7=59.5).
        recs = self._single_cell("normal", duration_s=6, task_count=1)
        for rec in recs:
            if rec.get("kind") != "run" or rec["arm"] == "game_only":
                continue
            if rec["phase"] == "frozen":
                rec["verified_unique_bytes"] = 6 * 11_500_000  # 92 Mbps
            elif rec["arm"] == "file_reference":
                rec["verified_unique_bytes"] = 6 * 11_250_000  # 90 Mbps
            elif rec["arm"] == "file_only":
                rec["verified_unique_bytes"] = 6 * 10_625_000  # 85 Mbps (>= 82.8)
            elif rec["arm"] == "dual":
                rec["verified_unique_bytes"] = 6 * 7_500_000   # 60 Mbps (< 64.4, would wrongly pass 59.5!)
        res = ev.evaluate_records(recs)
        self.assertEqual(res["status"], "FAIL")
        self.assertTrue(any("dual" in f and "70%" in f for f in res["fails"]))

    def test_timely_rescue_surface_vs_net_rescue_l122_l128(self) -> None:
        # L122: 360 sent, dual missed 72, duplicate missed 22 -> 50/72 < 70% FAIL.
        recs = self._single_cell("independent_timely_15_30", duration_s=6)
        for rec in recs:
            if rec.get("kind") == "run" and rec["phase"] == "formal" and rec["arm"] == "duplicate":
                rec["games"] = make_games(6, p_lat_ns=15 * MS, b_send=True, b_lat_ns=16 * MS, drop_primary=set(range(72)), drop_backup=set(range(22)))
        res = ev.evaluate_records(recs)
        self.assertEqual(res["status"], "FAIL")
        self.assertTrue(any("miss reduction" in f for f in res["fails"]))

        # L128: D=72, X=20 (surface 52/72 >= 70%), but primary newly misses 1 (seq 100), backup doesn't rescue -> net_rescue = 51 - 1 = 50 -> 500 < 504 FAIL!
        recs = self._single_cell("independent_timely_15_30", duration_s=6)
        # D = {0..71}; dup drops primary on {0..71} and seq 100; backup drops {0..18} and seq 100 (so X={0..18, 100}, |X|=20, |D\cap P\cap B\setminus X|=53, |X\setminus D|=1, net=52).
        # To make net_rescue = 49: drop primary on 2 extra seqs (100, 101) AND make backup save 1? Better:
        # |D|=72, X={0..17, 100, 101} (|X|=20), primary drops D U {100,101}, backup delivers D\{0..17} late? No, backup misses 0..19 -> X={0..17,100,101} has 18 in D and 2 outside D:
        # wait: if seq 18,19 are rescued by primary (not in P), then |D∩P∩B\X| = 52 and |X\D| = 2 -> net = 50 (500 < 504), surface = (72-20)/72 = 52/72 >= 70%!
        # And if seq 18,19,20 (3 seqs) are in D\P and {100,101} in X\D: surface 52/72, net = 51 - 2 = 49!
        d_set = set(range(72))
        dup_dp = (d_set - {18, 19, 20}) | {100, 101}  # 18,19,20 on-time on primary (not P)
        dup_db = set(range(18)) | {100, 101}          # X = {0..17, 100, 101} (|X|=20)
        for rec in recs:
            if rec.get("kind") == "run" and rec["phase"] == "formal" and rec["arm"] == "duplicate":
                rec["games"] = make_games(6, p_lat_ns=15 * MS, b_send=True, b_lat_ns=16 * MS, drop_primary=dup_dp, drop_backup=dup_db)
        res = ev.evaluate_records(recs)
        self.assertEqual(res["status"], "FAIL")
        self.assertFalse(any("miss reduction" in f for f in res["fails"]))
        self.assertTrue(any("net rescue 49/72" in f for f in res["fails"]))

    def test_unsent_primary_l123_and_tail_packet_on_time_l127(self) -> None:
        # L123: 359/360 sent -> FAIL even if all 359 are on time.
        recs = self._single_cell("normal", duration_s=6)
        for rec in recs:
            if rec.get("kind") == "run" and rec["phase"] == "formal" and rec["arm"] == "dual":
                rec["games"] = make_games(6, p_lat_ns=10 * MS, unsent_primary={359})
        res = ev.evaluate_records(recs)
        self.assertEqual(res["status"], "FAIL")
        self.assertTrue(any("S=359 < planned N=360" in f for f in res["fails"]))

        # L127: last packet due at 5983.333 ms arrives 18 ms later (6001.333 ms > end_ns 6000 ms) -> still counts on-time!
        g = ev._check_game_arm(
            {"games": make_games(6, p_lat_ns=10 * MS, late_primary={359: 18 * MS}), "intentional_slow_drops": 0},
            "normal",
            "dual",
            6,
            "tail-ok",
            fails := [],
            invalids := [],
        )
        self.assertFalse(fails)
        self.assertFalse(invalids)
        assert g is not None
        self.assertEqual((g["a"], g["u"], g["s"], g["n"]), (360, 360, 360, 360))

    def test_audit_b1_to_b5_regressions_and_cli(self) -> None:
        import subprocess
        import sys
        import tempfile
        from pathlib import Path

        # B1: float/bool coordinates rejected without TypeError crash.
        meta = make_meta()
        meta["durations_s"] = [6.0, 60.0]
        meta["task_counts"] = [1.0, 4.0]
        res = ev.evaluate_records([meta])
        self.assertEqual(res["status"], "INVALID")
        self.assertTrue(any("durations_s" in x for x in res["invalids"]))
        self.assertTrue(any("task_counts" in x for x in res["invalids"]))

        bad_coord = make_cell_records("normal")[0]
        bad_coord["duration_s"] = 6.0
        bad_coord["task_count"] = True
        res = ev.evaluate_records([make_meta(), bad_coord])
        self.assertEqual(res["status"], "INVALID")
        self.assertTrue(any("invalid cell coordinates" in x for x in res["invalids"]))

        # B2: missing verified_unique_bytes / games / file_only must NOT swallow FAIL.
        recs = self._single_cell("normal", duration_s=6, task_count=4)
        for rec in recs:
            if rec.get("kind") == "run" and rec["phase"] == "formal" and rec["arm"] == "dual":
                del rec["verified_unique_bytes"]
                rec["file_bytes_on_backup"] = 10
                rec["streams_per_file"] = 0
                del rec["games"]
                rec["intentional_slow_drops"] = 2
        res = ev.evaluate_records(recs)
        self.assertEqual(res["status"], "FAIL")
        self.assertTrue(any("file_bytes_on_backup" in f for f in res["fails"]))
        self.assertTrue(any("intentional_slow_drops" in f for f in res["fails"]))

        # B2: missing file_only still checks dual < 70% max(ref, frozen).
        recs = self._single_cell("normal", duration_s=6)
        recs = [r for r in recs if not (r.get("kind") == "run" and r["arm"] == "file_only")]
        for rec in recs:
            if rec.get("kind") == "run" and rec["phase"] == "formal" and rec["arm"] == "dual":
                rec["verified_unique_bytes"] = 100
        res = ev.evaluate_records(recs)
        self.assertEqual(res["status"], "FAIL")
        self.assertTrue(any("70%" in f for f in res["fails"]))

        # B2: duplicate run record with wrong artifact_sha256 still fails.
        dup = dict(make_cell_records("normal")[0], artifact_sha256="wrong-sha")
        res = ev.evaluate_records([make_meta(), *make_breakers(), *make_cell_records("normal"), dup])
        self.assertEqual(res["status"], "FAIL")
        self.assertTrue(any("artifact_sha256 mismatch" in f for f in res["fails"]))

        # B3: breaker missing last_copy_ns / triggered_ns is INVALID, recovery_verified=False is FAIL.
        recs = self._single_cell("normal", duration_s=6)
        del recs[1]["last_copy_ns"]
        self.assertEqual(ev.evaluate_records(recs)["status"], "INVALID")
        recs = self._single_cell("normal", duration_s=6)
        recs[1]["recovery_verified"] = False
        self.assertEqual(ev.evaluate_records(recs)["status"], "FAIL")

        # B4: step low-segment P99 regression & empty tx_events & missing post segment.
        recs = self._single_cell("step", duration_s=6)
        for rec in recs:
            if rec.get("kind") == "run" and rec["phase"] == "formal" and rec["arm"] == "dual":
                rec["games"] = make_games(6, p_lat_ns=12 * MS, late_primary={185: 500 * MS, 186: 500 * MS, 187: 500 * MS})
                rec["tx_events"] = []
        res = ev.evaluate_records(recs)
        self.assertEqual(res["status"], "FAIL")
        self.assertTrue(any("seg=low" in f and "P99" in f for f in res["fails"]))
        self.assertTrue(any("tx_events in low segment" in f for f in res["fails"]))

        recs = self._single_cell("step", duration_s=6)
        for rec in recs:
            if rec.get("kind") == "run" and rec["phase"] == "formal" and rec["arm"] == "dual":
                rec["t_low_end_ns"] = 5 * NS  # leaves post dur=0
        self.assertTrue(any("3 stable segments" in x for x in ev.evaluate_records(recs)["invalids"]))

        # B5: unreachable_22_5_timely forbids sending backup packets.
        recs = self._single_cell("independent_unreachable_22_5_timely", duration_s=6)
        for rec in recs:
            if rec.get("kind") == "run" and rec["phase"] == "formal" and rec["arm"] == "duplicate":
                rec["games"] = make_games(6, p_lat_ns=15 * MS, b_send=True, b_lat_ns=25 * MS, drop_primary=set(range(72)))
        res = ev.evaluate_records(recs)
        self.assertEqual(res["status"], "FAIL")
        self.assertTrue(any("unexpected backup transmission" in f for f in res["fails"]))

        # Evidence L117 exact 15s / 159,375,000 B threshold boundary.
        self.assertTrue(ev._rate_meets_mbps_x10(159_375_000, 15 * NS, 850))
        self.assertFalse(ev._rate_meets_mbps_x10(159_374_999, 15 * NS, 850))

        # CLI main() rejects invalid UTF-8 with exit_code 2 (not unhandled crash exit 1).
        with tempfile.TemporaryDirectory() as td:
            bad_utf8 = Path(td) / "bad.jsonl"
            bad_utf8.write_bytes(b"\xff\xfe")
            proc = subprocess.run([sys.executable, "-B", ev.__file__, str(bad_utf8)], capture_output=True, text=True, timeout=10)
            self.assertEqual(proc.returncode, 2)
            self.assertEqual(json.loads(proc.stdout)["status"], "INVALID")

        # sample_id whitespace normalization & streams_per_file mismatch.
        recs = self._single_cell("normal", duration_s=6)
        recs[5]["sample_id"] = recs[5]["sample_id"] + "  "
        dup_ws = dict(recs[5], sample_id=recs[5]["sample_id"].strip())
        self.assertTrue(any("duplicate/reused sample_id" in x for x in ev.evaluate_records([*recs, dup_ws])["invalids"]))
        recs = self._single_cell("normal", duration_s=6)
        for rec in recs:
            if rec.get("kind") == "run" and rec["phase"] == "formal" and rec["arm"] == "dual":
                rec["streams_per_file"] = 8
        self.assertTrue(any("mismatched streams_per_file" in f for f in ev.evaluate_records(recs)["fails"]))

    def test_four_task_fairness_l124_and_paused_task_l129(self) -> None:
        recs = self._single_cell("normal", duration_s=6, task_count=4)
        for rec in recs:
            if rec.get("kind") == "run" and rec["phase"] == "formal" and rec["arm"] == "dual":
                rec["verified_unique_bytes"] = 90
                rec["task_verified_bytes"] = [30, 30, 30, 0]
        res = ev.evaluate_records(recs)
        self.assertEqual(res["status"], "FAIL")
        self.assertTrue(any("zero-progress" in f for f in res["fails"]))
        self.assertTrue(any("Jain fairness < 0.90" in f for f in res["fails"]))

        recs = self._single_cell("shared_outage", duration_s=6, task_count=4)
        for rec in recs:
            if rec.get("kind") == "run" and rec["phase"] == "formal" and rec["arm"] == "dual":
                rec["active_tasks_min"] = 3
        res = ev.evaluate_records(recs)
        self.assertEqual(res["status"], "FAIL")
        self.assertTrue(any("active_tasks_min=3 < 4" in f for f in res["fails"]))

    def test_unreachable_groups_and_manual_force_rejected(self) -> None:
        recs = self._single_cell("independent_unreachable_22_5_timely", duration_s=6)
        for rec in recs:
            if rec.get("kind") == "run" and rec["phase"] == "formal" and rec["arm"] == "duplicate":
                rec["business_duplicates_while_known_unreachable"] = 1
        res = ev.evaluate_records(recs)
        self.assertEqual(res["status"], "FAIL")
        self.assertTrue(any("known unreachable" in f for f in res["fails"]))

        recs = self._single_cell("independent_unreachable_22_5_delivery", duration_s=6)
        for rec in recs:
            if rec.get("kind") == "run" and rec["phase"] == "formal" and rec["arm"] == "duplicate":
                rec["manual_forced_duplicate"] = True
        res = ev.evaluate_records(recs)
        self.assertEqual(res["status"], "FAIL")
        self.assertTrue(any("manual_forced_duplicate=true" in f for f in res["fails"]))

    def test_shared_outage_breaker_and_step_sliding_window(self) -> None:
        # Mandatory outage seq delivered -> FAIL.
        recs = self._single_cell("shared_outage", duration_s=6)
        for rec in recs:
            if rec.get("kind") == "run" and rec["phase"] == "formal" and rec["arm"] == "dual":
                rec["games"] = make_games(6, p_lat_ns=10 * MS)
        res = ev.evaluate_records(recs)
        self.assertEqual(res["status"], "FAIL")
        self.assertTrue(any("mandatory shared outage" in f for f in res["fails"]))

        # Breaker post-trip duplicate -> FAIL.
        recs = self._single_cell("normal", duration_s=6)
        recs[1]["post_trip_business_duplicates"] = 1
        res = ev.evaluate_records(recs)
        self.assertEqual(res["status"], "FAIL")
        self.assertTrue(any("post_trip_business_duplicates=1" in f for f in res["fails"]))

        # Step sliding 1s window exceeds 1,250,000 B -> FAIL.
        recs = self._single_cell("step", duration_s=6)
        for rec in recs:
            if rec.get("kind") == "run" and rec["phase"] == "formal" and rec["arm"] == "dual":
                rec["tx_events"] = [[3 * NS + 10_000_000, 700_000], [3 * NS + 900_000_000, 550_001]]
        res = ev.evaluate_records(recs)
        self.assertEqual(res["status"], "FAIL")
        self.assertTrue(any("1250000 B" in f for f in res["fails"]))

    def test_non_physical_env_blocked_and_priority_fail_invalid_blocked(self) -> None:
        # Single-cell non-physical has missing cells (invalids) -> INVALID > BLOCKED.
        res = ev.evaluate_lines([json.dumps(make_meta(env="linux_netns"))])
        self.assertEqual(res["status"], "INVALID")
        self.assertEqual(res["exit_code"], 2)

        # Duplicate JSON key and Infinity rejected as INVALID.
        line = '{"kind":"meta","kind":"meta"}'
        self.assertEqual(ev.evaluate_lines([line])["status"], "INVALID")
        self.assertEqual(ev.evaluate_lines(['{"kind":"meta","clock_error_bound_ns":Infinity}'])["status"], "INVALID")

        # Hard failure overrides INVALID and BLOCKED.
        meta = make_meta(env="linux_netns")
        meta["rounds_per_seed"] = 1
        res = ev.evaluate_lines([json.dumps(meta)])
        self.assertEqual(res["status"], "FAIL")
        self.assertEqual(res["exit_code"], 1)

    def test_full_matrix_review_required_and_blocked(self) -> None:
        # Build all 7*3*2*2*2*2 = 336 cells using cached read-only game arrays.
        cell_recs: list[dict] = []
        for scenario in ev.SCENARIO_ARMS:
            for seed in ev.NATIVE_SEEDS:
                for direction in ev.DIRECTIONS:
                    for duration_s in ev.DURATIONS_S:
                        for policy_mode in ev.POLICY_MODES:
                            for task_count in ev.TASK_COUNTS:
                                cell_recs.extend(
                                    make_cell_records(
                                        scenario,
                                        duration_s=duration_s,
                                        task_count=task_count,
                                        seed=seed,
                                        direction=direction,
                                        policy_mode=policy_mode,
                                    )
                                )
        res = ev.evaluate_records([make_meta(), *make_breakers(), *cell_recs])
        self.assertEqual(res["status"], "REVIEW_REQUIRED", res)
        self.assertEqual(res["exit_code"], 0)
        self.assertEqual(res["formal_cells_seen"], 336)

        res_blocked = ev.evaluate_records([make_meta(env="linux_netns"), *make_breakers(), *cell_recs])
        self.assertEqual(res_blocked["status"], "BLOCKED", res_blocked)
        self.assertEqual(res_blocked["exit_code"], 3)

        # Ordering invariance: run record before meta still catches artifact mismatch.
        bad = list(cell_recs)
        bad[0] = dict(bad[0], artifact_sha256="wrong-sha")
        res_order = ev.evaluate_records([*bad, make_meta(), *make_breakers()])
        self.assertEqual(res_order["status"], "FAIL")
        self.assertTrue(any("artifact_sha256 mismatch" in f for f in res_order["fails"]))


if __name__ == "__main__":
    unittest.main()

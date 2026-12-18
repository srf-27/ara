"""Synthetic accounting checks only. No network workload."""

import copy
import json
import random
import subprocess
import sys
import unittest

import report as r

MS = 1_000_000


def games(n, latency=15 * MS):
    return [[i, [r.due_ns(i), r.due_ns(i) + latency], None] for i in range(n)]


def fixture(profile, seconds=1):
    end = seconds * r.NS
    arms = {}
    for name in r.MANIFEST["profiles"][profile]["arms"]:
        arm = arms[name] = {}
        if name not in ("file_only", "file_reference"):
            arm["games"] = games(seconds * r.HZ)
        if name != "game_only":
            arm["file"] = [[0, 100], [end, 1100]]
        if profile == "step":
            arm["file"] = [[0, 100], [r.NS, 1100], [2 * r.NS, 1600], [end, 1800]]
            arm["bulk_suppressed_ns"] = None
    return dict(schema=r.MANIFEST["schema"], profile=profile, pair_id="self-test", seed=23,
                end_ns=end, drain_ns=end + 100 * MS,
                step_ns=r.NS if profile == "step" else None, arms=arms)


class OfflineTests(unittest.TestCase):
    def test_absolute_clock_and_nearest_rank(self):
        self.assertEqual([r.due_ns(i) for i in (0, 1, 2, 3, 60, 216000)],
                         [0, 16666666, 33333333, 50000000, r.NS, 3600 * r.NS])
        rows = games(120)
        for i, direct, _ in rows:
            direct[1] = direct[0] + (120 - i) * MS
        m = r.game_stats(rows, False, 2 * r.NS, 3 * r.NS, None)
        self.assertEqual([m[f"p{p}_ns"] // MS for p in (50, 95, 99)], [60, 114, 119])
        self.assertEqual(m["on_time"], 20)

    def test_first_arrival_unknown_and_late(self):
        rows = games(6)
        rows[0][1:] = [[0, 40 * MS], [0, 22500000]]
        rows[1][1:] = [None, None]
        rows[2][1][1] = "drop"
        rows[2][2] = [r.due_ns(2), "unknown"]
        rows[3][1][1] = "drop"
        rows[3][2] = "breaker"
        rows[4][1][1] = r.due_ns(4) + r.DEADLINE
        rows[5][1][1] = r.due_ns(5) + 30 * MS
        m = r.game_stats(rows, True, 100 * MS, 200 * MS, None)
        self.assertEqual([m[k] for k in ("sent", "unsent", "unique", "late", "missed")], [5, 1, 3, 2, 5])
        self.assertEqual([m[k] for k in ("undelivered", "confirmed_dropped", "unknown")], [2, 1, 1])
        self.assertEqual((m["miss_fraction"], m["effective_loss_fraction"]), (5 / 6, 2 / 5))
        self.assertEqual((m["p50_ns"], m["p99_ns"]), (22500000, 30 * MS))
        self.assertEqual((m["redundant_bytes"], m["duplicate_arrivals"]), (332, 1))
        self.assertEqual(m["paths"]["relay"], dict(sent=2, received=1, drop=0, unknown=1))
        self.assertEqual(m["explicit_breaker_suppressed"], 1)

    def test_paired_deltas_and_zero_denominators(self):
        for profile in ("normal", "weak"):
            trace = fixture(profile)
            arms = trace["arms"]
            arms["single"]["games"] = games(60, 35 * MS)
            arms["dual"]["games"] = [[i, None, None] for i in range(60)]
            arms["file_only"]["file"][-1][1] = 1000
            m = r.report(trace)["arms"]
            self.assertEqual(m["single"]["added_p99_ns"], 20 * MS)
            self.assertEqual(m["file_only"]["goodput_ratio"], 0.9)
            for k in ("effective_loss_fraction", "p50_ns", "p95_ns", "p99_ns", "added_p99_ns"):
                self.assertIsNone(m["dual"][k])
            arms["file_reference"]["file"][-1][1] = 100
            self.assertIsNone(r.report(trace)["arms"]["file_only"]["goodput_ratio"])
        self.assertIsNone(r.report(fixture("independent"))["arms"]["duplicate"]["miss_reduction_fraction"])

    def test_goodput_ratio_uses_exact_paired_byte_deltas(self):
        trace = fixture("normal", 3)
        actual = trace["arms"]["file_only"]["file"]
        reference = trace["arms"]["file_reference"]["file"]
        actual[-1][1] = actual[0][1] + 9_000_000
        reference[-1][1] = reference[0][1] + 10_000_000
        self.assertEqual(r.report(trace)["arms"]["file_only"]["goodput_ratio"], 0.9)
        reference[-1][0] -= 1
        with self.assertRaises(ValueError):
            r.report(trace)
        reference[-1] = [trace["end_ns"], None]
        with self.assertRaises(ValueError):
            r.report(trace)

    def test_joint_outcomes_not_a_network_prediction(self):
        for profile, joint, standby in (("independent", 2, 10), ("shared", 200, 200)):
            trace = fixture(profile)
            trace["end_ns"] = r.due_ns(1000)
            trace["drain_ns"] = trace["end_ns"] + 100 * MS
            rank = list(range(1000))
            random.Random(trace["seed"]).shuffle(rank)
            for name, arm in trace["arms"].items():
                arm["games"] = games(1000)
                arm["file"][-1][0] = trace["end_ns"]
                for i, direct, _ in arm["games"]:
                    if rank[i] < 200:
                        direct[1] = "drop"
                    if name == "duplicate":
                        lost = rank[i] < joint or 200 <= rank[i] < 200 + standby - joint
                        arm["games"][i][2] = [direct[0], "drop" if lost else direct[0] + 22500000]
            m = r.report(trace)["arms"]["duplicate"]
            self.assertEqual(m["confirmed_dropped"], joint)
            self.assertEqual(m["effective_loss_fraction"], joint / 1000)
            self.assertEqual(m["paths"]["relay"]["drop"], standby)
            self.assertEqual(m["late"], 200 - joint)
            self.assertEqual(m["miss_reduction_fraction"], 0)
            self.assertEqual(m["explicit_breaker_suppressed"], 0)

    def test_suppressed_is_not_inferred_from_missing_copy(self):
        trace = fixture("shared")
        rows = trace["arms"]["duplicate"]["games"]
        rows[0][2] = "breaker"
        m = r.report(trace)["arms"]["duplicate"]
        self.assertEqual((m["explicit_breaker_suppressed"], m["redundant_bytes"]), (1, 0))
        rows[0][1] = None
        with self.assertRaises(ValueError):
            r.report(trace)
        rows[0][1:] = [[MS, "drop"], [0, "drop"]]
        with self.assertRaises(ValueError):
            r.report(trace)

    def test_step_clock_late_absent_then_timely(self):
        trace = fixture("step", 4)
        arm = trace["arms"]["dual"]
        arm["games"][59][1][1] = r.NS + MS
        for row in arm["games"][60:]:
            row[1][1] = "unknown"
        m = r.report(trace)["arms"]["dual"]
        self.assertEqual([m[k] for k in ("before_bps", "transition_bps", "after_bps", "goodput_bps")],
                         [8000, 4000, 800, 3400])
        for key in ("first_after_step_ns", "first_timely_after_step_ns", "bulk_response_ns"):
            self.assertIsNone(m[key])
        arm["bulk_suppressed_ns"] = 2 * r.NS + 1
        arm["games"][60][1][1] = r.NS + 28 * MS
        m = r.report(trace)["arms"]["dual"]
        self.assertEqual((m["first_after_step_ns"], m["bulk_response_ns"]), (28 * MS, r.NS + 1))
        self.assertIsNone(m["first_timely_after_step_ns"])
        arm["games"][61][1][1] = r.due_ns(61) + 16 * MS
        arm["bulk_suppressed_ns"] = 2 * r.NS
        m = r.report(trace)["arms"]["dual"]
        self.assertEqual(m["first_timely_after_step_ns"], 32666666)
        self.assertEqual(m["bulk_response_ns"], r.NS)

    def test_invalid_or_unpaired_inputs_fail_closed(self):
        trace = fixture("step", 4)
        for change in (
            lambda t, a: t.update(native_comparison="PASS"),
            lambda t, a: t.update(step_ns=True),
            lambda t, a: t.update(drain_ns=t["end_ns"]),
            lambda t, a: a["games"].pop(),
            lambda t, a: a["games"][1].__setitem__(0, 0),
            lambda t, a: a["games"][1].__setitem__(1, [0, "drop"]),
            lambda t, a: a["games"][0].__setitem__(1, [1, 0]),
            lambda t, a: a["games"][0].__setitem__(2, [0, "unknown"]),
            lambda t, a: a["games"][0].__setitem__(1, [0, t["drain_ns"] + 1]),
            lambda t, a: a["file"].pop(2),
            lambda t, a: a["file"][-1].__setitem__(1, 0),
            lambda t, a: a.update(bulk_suppressed_ns=t["step_ns"] - 1),
        ):
            bad = copy.deepcopy(trace)
            change(bad, bad["arms"]["dual"])
            with self.assertRaises(ValueError):
                r.report(bad)
        trace = fixture("normal")
        del trace["arms"]["game_only"]
        with self.assertRaises(ValueError):
            r.report(trace)

    def test_cli_no_self_attestation(self):
        raw = json.dumps(fixture("independent"))
        for source in (raw, '{"seed":1,' + raw[1:], "[]"):
            proc = subprocess.run([sys.executable, "-B", r.__file__], input=source,
                                  capture_output=True, text=True, timeout=10)
            if source == raw:
                self.assertEqual(proc.returncode, 0, proc.stderr)
                self.assertEqual(json.loads(proc.stdout)["native_comparison"], "NOT_EVALUATED")
            else:
                self.assertNotEqual(proc.returncode, 0)
                self.assertEqual(proc.stdout, "")

    def test_duplicate_profiles_have_physically_reachable_relay_one_way_delay(self):
        deadline_ms = r.DEADLINE / MS
        for name in ("independent", "shared"):
            spec = r.MANIFEST["profiles"][name]
            self.assertLess(spec["direct_rtt_ms"] / 2, deadline_ms)
            self.assertLess(spec["relay_rtt_ms"] / 2, deadline_ms)

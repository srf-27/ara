import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import cross_tool_bench as ctb


class CrossToolBenchTests(unittest.TestCase):
    def test_paired_ci_verdicts(self) -> None:
        win = ctb.evaluate_paired_ci([100.0, 102.0, 99.0], [50.0, 51.0, 49.0], 5.0, higher_is_better=True)
        self.assertEqual(win["verdict"], "WIN")

        loss = ctb.evaluate_paired_ci([10.0, 11.0, 9.0], [50.0, 49.0, 51.0], 5.0, higher_is_better=True)
        self.assertEqual(loss["verdict"], "LOSS")

        tie = ctb.evaluate_paired_ci([40.0, 40.5, 39.5], [40.2, 40.0, 40.1], 3.0, higher_is_better=False)
        self.assertEqual(tie["verdict"], "TIE")

        inc = ctb.evaluate_paired_ci([40.0, 60.0, 35.0], [45.0, 45.0, 45.0], 5.0, higher_is_better=True)
        self.assertEqual(inc["verdict"], "INCONCLUSIVE")

        untested = ctb.evaluate_paired_ci([], [10.0, 11.0], 2.0)
        self.assertEqual(untested["verdict"], "UNTESTED")

    def test_lower_is_better_latency(self) -> None:
        res = ctb.evaluate_paired_ci([10.0, 10.5, 11.0], [25.0, 24.5, 25.5], 2.0, higher_is_better=False)
        self.assertEqual(res["verdict"], "WIN")
        self.assertGreater(res["diff_mean"], 0.0)

    def test_repeatability_and_path_switch_and_schedule(self) -> None:
        delta = ctb.repeatability_noise_band([100.0, 104.0, 102.0], min_abs=1.0, rel_floor=0.05)
        self.assertGreaterEqual(delta, 5.1)

        tr = ctb.classify_path_transition("Direct", "UdpRelay", "Direct")
        self.assertTrue(tr["path_changed"])
        self.assertIsNone(tr["stable_path"])

        sched = ctb.alternating_schedule("ara", "wg", 3)
        self.assertEqual(sched, [("ara", 1), ("wg", 1), ("ara", 2), ("wg", 2), ("ara", 3), ("wg", 3)])

    def test_egress_per_gib_and_gap_table(self) -> None:
        val = ctb.egress_bytes_per_gib(1100, 1000)
        self.assertAlmostEqual(val, 1.1 * (1024 ** 3), delta=10.0)
        self.assertIsNone(ctb.egress_bytes_per_gib(100, 0))
        md = ctb.summarize_gap_table([{
            "metric": "Direct TCP 1s",
            "ara_median": 80.0,
            "peer": "WireGuard",
            "peer_median": 90.0,
            "n_pairs": 3,
            "ci_low": -12.0,
            "ci_high": -8.0,
            "noise_band": 5.0,
            "verdict": "LOSS",
        }])
        self.assertIn("有效配对", md)
        self.assertIn("| 3 |", md)
        self.assertIn("落后", md)

    def test_partial_round_status_metric_extraction_and_reconciliation(self) -> None:
        good_round = {
            "connect_ok": True,
            "ok": True,
            **{name: {"ok": True, "mbps": 100.0, "pps": 30000.0} for name in ctb.REQUIRED_VIP_SUBITEMS},
            "meta": {"egress_bytes_per_gib": 1.4e9},
            "ara_calibrated_metrics": {
                "loss": {
                    "app_sent_packets": 10,
                    "app_rx_packets": 9,
                    "tx_local_drop_packets": 1,
                    "rx_reassembly_drop_packets": 0,
                    "rx_tun_write_drop_packets": 0,
                    "app_undelivered_packets": 1,
                    "expired_drop_packets": 2,
                    "transport_sent_packets": 12,
                    "transport_lost_packets": 0,
                }
            },
        }
        st_good = ctb.evaluate_round_status(good_round)
        self.assertTrue(st_good["ok"])
        self.assertEqual(ctb.extract_valid_metric(good_round, "tcp_up_1s.mbps"), 100.0)

        partial = dict(good_round)
        partial["udp_pps_150b"] = {"ok": False, "error": "missing_done_reply", "pps": 99999.0}
        st_part = ctb.evaluate_round_status(partial)
        self.assertFalse(st_part["ok"])
        self.assertTrue(st_part["connect_ok"])
        self.assertEqual(st_part["failed_subitems"], [{"subitem": "udp_pps_150b", "error": "missing_done_reply"}])
        self.assertIsNone(ctb.extract_valid_metric(partial, "udp_pps_150b.pps"))
        self.assertEqual(ctb.extract_valid_metric(partial, "tcp_up_1s.mbps"), 100.0)
        self.assertIsNone(ctb.extract_valid_metric(partial, "meta.egress_bytes_per_gib"))

        rec = ctb.reconcile_round_metrics(partial)
        self.assertEqual(rec["ara_loss_breakdown"]["tx_local_drop_packets"], 1)
        self.assertEqual(rec["ara_loss_breakdown"]["expired_drop_packets"], 2)
        self.assertEqual(rec["ara_loss_breakdown"]["transport_lost_packets"], 0)

    def test_align_paired_rounds_handles_missing_middle_pair(self) -> None:
        a = [{"pair_id": 1, "v": 10}, {"pair_id": 2, "v": 20}, {"pair_id": 3, "v": 30}]
        b = [{"pair_id": 1, "v": 11}, {"pair_id": 3, "v": 33}]
        aligned = ctb.align_paired_rounds(a, b)
        self.assertEqual([(pid, x["v"], y["v"]) for pid, x, y in aligned], [(1, 10, 11), (3, 30, 33)])

        legacy = ctb.align_paired_rounds([{"v": 1}, {"v": 2}], [{"v": 10}])
        self.assertEqual([(pid, x["v"], y["v"]) for pid, x, y in legacy], [(1, 1, 10)])

    def test_compute_counter_delta_detects_reset_and_unknown(self) -> None:
        before = {"app_sent_packets": 100, "tx_local_drop_packets": 50, "expired_drop_packets": None}
        after = {"app_sent_packets": 140, "tx_local_drop_packets": 3, "expired_drop_packets": 1}
        res = ctb.compute_counter_delta(before, after, ("app_sent_packets", "tx_local_drop_packets", "expired_drop_packets", "missing_field"))
        self.assertTrue(res["counter_reset"])
        self.assertEqual(res["deltas"]["app_sent_packets"], 40)
        self.assertIsNone(res["deltas"]["tx_local_drop_packets"])
        self.assertEqual(res["reset_fields"], ["tx_local_drop_packets"])
        self.assertIsNone(res["deltas"]["expired_drop_packets"])
        self.assertIn("expired_drop_packets", res["unknown_fields"])
        self.assertIn("missing_field", res["unknown_fields"])

    def test_classify_workload_sample_and_require_comparable(self) -> None:
        self.assertEqual(
            ctb.classify_workload_sample({"ok": False, "error": "missing_done_reply"})["status"],
            "FAILED",
        )
        rx_gt_tx = ctb.classify_workload_sample({"ok": True, "tx_ok": 10, "rx_unique_packets": 12})
        self.assertEqual(rx_gt_tx["status"], "FAILED")
        self.assertIn("rx_exceeds_tx", rx_gt_tx["reasons"])

        reset_cls = ctb.classify_workload_sample({"ok": True, "tx_ok": 10, "rx_unique_packets": 10}, counter_reset=True)
        self.assertEqual(reset_cls["status"], "INCOMPARABLE")

        path_cls = ctb.classify_workload_sample(
            {"ok": True, "tx_ok": 10, "rx_unique_packets": 10},
            pre_path="RelayPair",
            post_path="Direct",
        )
        self.assertEqual(path_cls["status"], "INCOMPARABLE")
        self.assertIn("path_changed", path_cls["reasons"])

        fb_cls = ctb.classify_workload_sample({"ok": True, "tx_ok": 10, "rx_unique_packets": 10}, policy_fallback=True)
        self.assertEqual(fb_cls["status"], "INCOMPARABLE")
        self.assertIn("policy_fallback", fb_cls["reasons"])

        r = {
            "connect_ok": True,
            **{name: {"ok": True, "mbps": 10.0} for name in ctb.REQUIRED_VIP_SUBITEMS},
            "sample_classification": {"tcp_up_1s": path_cls},
        }
        st = ctb.evaluate_round_status(r)
        self.assertTrue(st["ok"])
        self.assertFalse(st["comparable"])
        self.assertEqual(ctb.extract_valid_metric(r, "tcp_up_1s.mbps", require_comparable=False), 10.0)
        self.assertIsNone(ctb.extract_valid_metric(r, "tcp_up_1s.mbps", require_comparable=True))


if __name__ == "__main__":
    unittest.main()

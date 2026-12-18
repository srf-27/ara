"""Synthetic clock brackets only; never execute or configure a workload."""
import unittest

import analyze_c5_pacing as pacing


def tx(ms, tick, packets, payload, rate=80_000_000):
    return (f"C5_NATIVE_TX mono_ns={ms*1_000_000} tick={tick} side=0 "
            f"udp_packets={packets} udp_bytes={payload} pacing_bps={rate} "
            "cwnd_bytes=1200000 srtt_us=90000\n")


def queue(start_ms, end_ms, depth, drops, dequeued=None):
    count = f" dequeued={dequeued}" if dequeued is not None else ""
    return (f"C5_NATIVE_QDISC query_start_ns={start_ms*1_000_000} "
            f"query_end_ns={end_ms*1_000_000} qlen={depth} drops={drops}{count}\n")


class PacingTests(unittest.TestCase):
    def test_join_separately_buffered_sources_and_preserve_units(self):
        samples = [
            queue(990, 992, 950, 3, 500), queue(1001, 1002, 960, 4, 510),
            queue(1098, 1099, 1000, 9, 550), queue(1101, 1102, 998, 11, 556),
            tx(1000, 6, 2, 2000, "none"), tx(1100, 7, 102, 122000),
        ]
        row, = pacing.correlate(samples)
        self.assertEqual(row["elapsed_ns"], 100_000_000)
        self.assertEqual(row["mean_offered_wire_bps"], 9_936_000)
        self.assertEqual((row["drop_lower_bound"], row["drop_upper_bound"]), (5, 8))
        self.assertEqual((row["qdisc_ingress_lower_bound"], row["qdisc_ingress_upper_bound"]), (85, 112))
        self.assertEqual((row["qlen_samples"], row["qlen_sample_peak"]), (2, 1000))
        self.assertEqual((row["pacing_bps_start"], row["pacing_bps_end"]), (None, 80_000_000))
        self.assertEqual(row["generic_refill_bps_end"], 133_333_333)

    def test_crossing_query_is_not_misclassified_as_inside(self):
        samples = [tx(1000, 0, 0, 0), tx(1100, 1, 10, 12000), queue(990, 1010, 170, 4),
                   queue(1090, 1110, 999, 6)]
        row, = pacing.correlate(samples)
        self.assertIsNone(row["drop_lower_bound"])
        self.assertIsNone(row["drop_upper_bound"])
        self.assertIsNone(row["qlen_sample_peak"])
        self.assertIsNone(row["qdisc_ingress_lower_bound"])
        self.assertEqual(row["qlen_samples"], 0)

    def test_counter_resets_and_missing_ticks_are_invalid(self):
        sender = [tx(1000, 0, 0, 0), tx(1100, 1, 6, 4000)]
        with self.assertRaisesRegex(ValueError, "reset"):
            list(pacing.correlate(sender + [queue(1002, 1003, 8, 3), queue(1092, 1093, 2, 0)]))
        with self.assertRaisesRegex(ValueError, "sender clock"):
            list(pacing.correlate([sender[0], tx(1220, 2, 6, 4000), queue(1080, 1081, 2, 0)]))
        with self.assertRaisesRegex(ValueError, "sender clock"):
            list(pacing.correlate([sender[0], tx(1100, 1, 0, 4), queue(1080, 1081, 2, 0)]))

    def test_partial_or_reset_dequeue_readback_is_invalid(self):
        sender = [tx(1000, 0, 0, 0), tx(1100, 1, 10, 12000)]
        with self.assertRaisesRegex(ValueError, "only present in part"):
            list(pacing.correlate(sender + [queue(1010, 1020, 9, 0, 10), queue(1070, 1080, 8, 0)]))
        with self.assertRaisesRegex(ValueError, "admission counters reset"):
            list(pacing.correlate(sender + [queue(1010, 1020, 9, 0, 10), queue(1070, 1080, 2, 0, 11)]))

    def test_explicit_drop_only_preserves_counters_but_omits_non_atomic_ingress(self):
        sender = [tx(1000, 0, 0, 0), tx(1100, 1, 10, 12000)]
        capture = [queue(990, 992, 11, 0, 9), queue(1010, 1020, 9, 0, 12),
                   queue(1070, 1080, 6, 0, 14), queue(1110, 1120, 4, 2, 19)]
        with self.assertRaisesRegex(ValueError, "admission counters reset"):
            list(pacing.correlate(sender + capture))
        row, = pacing.correlate(sender + capture, drop_only=True)
        self.assertEqual((row["drop_lower_bound"], row["drop_upper_bound"]), (0, 2))
        self.assertEqual(row["qlen_sample_peak"], 9)
        self.assertIsNone(row["qdisc_ingress_lower_bound"])
        self.assertIsNone(row["qdisc_ingress_upper_bound"])
        for bad, reason in ((queue(1070, 1080, 9, 2, 11), "dequeue counter reset"),
                            (queue(1110, 1120, 9, 1, 15), "reset counters")):
            valid = [queue(1010, 1020, 9, 2, 12)]
            with self.assertRaisesRegex(ValueError, reason):
                list(pacing.correlate(sender + valid + [bad], drop_only=True))

    def test_missing_or_malformed_measurements_are_not_valid(self):
        with self.assertRaisesRegex(ValueError, "both required"):
            list(pacing.correlate(["C5_NATIVE_QUEUE elapsed_ns=3 qlen=10 drops=2\n"]))
        with self.assertRaisesRegex(ValueError, "invalid or overlong qdisc"):
            list(pacing.correlate(["C5_NATIVE_QDISC query_start_ns=3 qlen=10 drops=2\n"]))


if __name__ == "__main__":
    unittest.main()

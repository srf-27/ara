import unittest
from unittest.mock import patch

import calibrate_udp as udp


class CalibrationTests(unittest.TestCase):
    def test_forty_samples_per_direction_and_no_loss(self):
        samples = [80_000_000] * 40
        for bad in (samples[:-1], samples + samples[:1], samples[:-1] + [None],
                    samples[:-1] + [0], samples[:-1] + [True]):
            with self.subTest(bad=bad[-1]), self.assertRaises(ValueError):
                udp.summarize(bad)

    def test_absolute_and_incremental_target_are_both_required(self):
        ms = 1_000_000
        udp.verify([ms, ms], [78 * ms, 83 * ms])
        for baseline, shaped in (([ms, ms], [80 * ms, 83 * ms + 1]),
                                 ([ms, ms], [78 * ms - 1, 80 * ms]),
                                 ([ms], [80 * ms])):
            with self.assertRaises(ValueError):
                udp.verify(baseline, shaped)

    def test_real_loopback_is_not_an_80_ms_calibration(self):
        with udp.endpoint("127.0.0.1", 0) as a, udp.endpoint("127.0.0.1", 0) as b:
            a.connect(b.getsockname())
            b.connect(a.getsockname())
            self.assertGreater(udp.echo(a, b, b"exact packet"), 0)
            with patch("time.monotonic_ns", return_value=0):
                self.assertGreater(udp.echo(b, a, b"coarse system tick"), 0)
        with self.assertRaises(ValueError):
            udp.verify([1, 1], [1, 1])

import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import calibrate_udp as udp
import compare_udp


class CalibrationTests(unittest.TestCase):
    def test_recompute_both_origins_from_archived_samples(self):
        def archive(path, first, second):
            rows = [dict(clock="perf_counter_ns", implementation="fixture", monotonic=True,
                         adjustable=False, resolution=1e-7)]
            for i, samples in enumerate((first, second)):
                rows.append(dict(phase="loopback-observation", source=["127.0.0.1", 47836+i],
                                 destination=["127.0.0.1", 47837-i], rtt_ns=samples, errors={}))
            rows.append(dict(phase="loopback-observation",
                             summaries=[udp.summarize(first), udp.summarize(second)]))
            text = "".join(json.dumps(row) + "\n" for row in rows)
            text += "External filter and calibration NOT_EVALUATED\n"
            path.write_text(text, encoding="utf-8")
            return text

        with tempfile.TemporaryDirectory() as directory:
            baseline, shaped = (Path(directory) / name for name in ("before", "after"))
            archive(baseline, [1_000_000]*40, [2_000_000]*40)
            low, high = [78_000_000]*40, [83_000_000]*40
            valid = archive(shaped, low, high)
            result = compare_udp.compare(baseline, shaped, 47836)
            self.assertEqual([r["within"] for r in result["origins"]], [True, True])
            self.assertEqual(result["gate"], "NOT_EVALUATED")
            with self.assertRaises(ValueError):
                compare_udp.compare(baseline, baseline, 47836)
            for text in (valid[:-1], valid + valid, valid + "x"*16384,
                         valid.replace("47836", "47836.0", 1),
                         valid.replace("47837", "47838", 1),
                         valid.replace('"errors": {}', '"errors": {}, "errors": {}', 1),
                         valid.replace('"errors": {}', '"errors": {"1":"timeout"}', 1),
                         valid.replace("78000000", "78000001", 1),
                         valid.replace("78000000", "true", 1),
                         valid.replace("fixture", "other")):
                shaped.write_text(text, encoding="utf-8")
                with self.assertRaises(ValueError):
                    compare_udp.compare(baseline, shaped, 47836)
            low[0] -= 1
            high[0] += 1
            archive(shaped, low, high)
            result = compare_udp.compare(baseline, shaped, 47836)
            self.assertEqual([r["within"] for r in result["origins"]], [False, False])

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

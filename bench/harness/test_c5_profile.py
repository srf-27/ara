"""In-memory declarations only. No workload, network, calibration or archives."""

import io
import json
import unittest
from contextlib import redirect_stdout
from unittest.mock import patch

if __package__:
    from . import check_c5_profile as checker
else:
    import check_c5_profile as checker


def example(loss=15, jitter=5):
    return {
        "topology": "dual-veth-netns", "delay_unit": "one_way_egress_ms", "target_rtt_ms": 80,
        "forward": {
            "delay_ms": 40, "rate_mbit": 100, "loss_pct": loss, "loss_model": "random",
            "jitter_ms": jitter, "jitter_distribution": "normal",
        },
        "return": {
            "delay_ms": 40, "rate_mbit": 100, "loss_pct": 0, "loss_model": "none",
            "jitter_ms": 0, "jitter_distribution": "none",
        },
    }


class ProfileTests(unittest.TestCase):
    def check(self, data, status, loss=15):
        raw = data if isinstance(data, str) else json.dumps(data)
        with patch("sys.stdin", io.StringIO(raw)), redirect_stdout(io.StringIO()) as output:
            rc = checker.main([f"loss-{loss}-80ms-100m"])
        report = json.loads(output.getvalue())
        self.assertEqual(report["status"], status, report)
        self.assertEqual(rc, {"CONFIG_MATCH": 0, "CONFIG_MISMATCH": 1}.get(status, 2))
        self.assertEqual(report["scope"], "CONFIG_ONLY")
        return report.get("required_changes")

    def test_both_reference_declarations_only(self):
        self.check(example(15.0, 5), "CONFIG_MATCH")
        self.check(example(25, 10), "CONFIG_MATCH", 25)
        self.assertEqual(self.check(example(), "CONFIG_MISMATCH", 25),
                         {"forward.loss_pct": 25, "forward.jitter_ms": 10})

    def check_invalid_reference(self, raw):
        with patch.object(checker.run_matrix, "DEFAULT_PROFILES") as source:
            source.read_text.return_value = raw
            self.check(example(), "INVALID_REFERENCE")

    def read_reference(self):
        matrix = json.loads(checker.run_matrix.DEFAULT_PROFILES.read_text(encoding="utf-8"))
        other = next(p for p in matrix["profiles"] if p["id"] == "loss-25-80ms-100m")
        return matrix, other

    def test_invalid_reference_cannot_match(self):
        matrix, _ = self.read_reference()
        matrix["topology"]["return_leg_applies"].append("loss_pct")
        self.check_invalid_reference(json.dumps(matrix))

    def test_duplicate_unselected_profile_invalidates_reference(self):
        matrix, other = self.read_reference()
        matrix["profiles"].append(other.copy())
        self.check_invalid_reference(json.dumps(matrix))

    def test_overflow_in_unselected_profile_invalidates_reference(self):
        matrix, other = self.read_reference()
        other["rate_mbit"] = "overflow"
        self.check_invalid_reference(json.dumps(matrix).replace('"overflow"', "1e999"))

    def test_missing_rate_in_unselected_profile_invalidates_reference(self):
        matrix, other = self.read_reference()
        del other["rate_mbit"]
        self.check_invalid_reference(json.dumps(matrix))

    def test_bidirectional_deterministic_loss_without_jitter_is_diagnostic(self):
        data = example()
        for leg in ("forward", "return"):
            data[leg].update(loss_pct=15, loss_model="deterministic",
                             jitter_ms=0, jitter_distribution="none")
        self.assertEqual(self.check(data, "CONFIG_MISMATCH"), {
            "forward.loss_model": "random", "forward.jitter_ms": 5,
            "forward.jitter_distribution": "normal", "return.loss_pct": 0,
            "return.loss_model": "none",
        })

    def test_each_field_matters_even_if_rtt_sum_is_unchanged(self):
        data = example()
        data["forward"]["delay_ms"] = 80
        data["return"]["delay_ms"] = 0
        self.assertEqual(self.check(data, "CONFIG_MISMATCH"),
                         {"forward.delay_ms": 40, "return.delay_ms": 40})
        for leg in (None, "forward", "return"):
            for key in (example()[leg] if leg else example()):
                if key in ("forward", "return"):
                    continue
                with self.subTest(leg=leg, key=key):
                    data = example()
                    obj = data[leg] if leg else data
                    old = obj.pop(key)
                    self.check(data, "INVALID_DECLARATION")
                    obj[key] = old + 1 if isinstance(old, int) else old.upper()
                    self.assertEqual(self.check(data, "CONFIG_MISMATCH"),
                                     {f"{leg}.{key}" if leg else key: old})

    def test_reject_ambiguous_units_evidence_and_wrong_types(self):
        data = example()
        data["forward"]["rate_Bps"] = 12500000
        for invalid in (data, None, [], {"forward": {}}, {**example(), "return": []},
                        {**example(), "echo_rtt_ms": 80}, {**example(), "score": 1},
                        example("15"), example(-1), example(101), example(None, False)):
            self.check(invalid, "INVALID_DECLARATION")
        raw = json.dumps(example())
        for token in ("false", "NaN", "Infinity", "-Infinity", "1e999", '15, "loss_pct": 0'):
            self.check(raw.replace('"loss_pct": 0', '"loss_pct": ' + token), "INVALID_DECLARATION")
        self.check(raw.replace('"loss_pct": 0', '"loss_pct": 1e-999'), "CONFIG_MISMATCH")
        self.check(raw.replace("15,", "15.00000000000000000001,"), "CONFIG_MISMATCH")


if __name__ == "__main__":
    unittest.main()

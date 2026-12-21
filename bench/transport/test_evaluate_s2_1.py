import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import evaluate_s2_1 as ev  # noqa: E402


def make_dataset() -> tuple[dict[str, object], list[dict[str, object]], list[dict[str, object]]]:
    meta = {
        "kind": "meta",
        "plan_id": "s2-1-test",
        "commit": "0000000",
        "cargo_lock_sha256": "deadbeef",
        "run_id": "r1",
        "attempt": "a1",
    }
    base_cells = [
        (b, c, f) for b in ev.BUSINESS_DIRS for c in ev.CARRIER_DIRS for f in ev.FAULT_TYPES
    ]
    switches: list[dict[str, object]] = []
    sid = 1
    for mode, rec_ns in (("hot", 280_000_000), ("cold", 600_000_000)):
        for i in range(500):
            b, c, f = base_cells[i % 8]
            target_mtu = 1200 if c.endswith("1200") else 1400
            dial_role = "hot_standby" if mode == "hot" else ("client", "server_redial", "crossed_dial")[i % 3]
            budget_ns = 5_000_000_000 if mode == "hot" else 8_000_000_000
            sent = 220 if mode == "hot" else 200
            unsent = 10 if mode == "hot" else 60
            switches.append(
                {
                    "kind": "switch",
                    "switch_id": sid,
                    "mode": mode,
                    "dial_role": dial_role,
                    "hot_fell_back_to_cold": False,
                    "business_dir": b,
                    "carrier_dir": c,
                    "fault_type": f,
                    "extra_case": None,
                    "timeout_budget_ns": budget_ns,
                    "timed_out": False,
                    "target_mtu": target_mtu,
                    "ipv6_fragments": 2 if target_mtu == 1200 else 1,
                    "fault_injected_ns": 1_000_000_000,
                    "detected_ns": 1_200_000_000,
                    "first_post_fault_packet_plan_ns": 1_005_000_000,
                    "recovery_ns": rec_ns,
                    "pre_fault_window_ns": 1_000_000_000,
                    "post_fault_window_ns": 1_000_000_000,
                    "planned_packets": sent + unsent,
                    "sent_packets": sent,
                    "unsent_packets": unsent,
                    "delivered_packets": sent - 1,
                    "wrong_binds": 0,
                    "inherited_state": 0,
                    "duplicates": 0,
                    "stale_accepted": 0,
                    "leaked_connections": 0,
                }
            )
            sid += 1
    bhs: list[dict[str, object]] = []
    tid = 1
    for b in ev.BUSINESS_DIRS:
        for rtt in (25, 150):
            bhs.append(
                {
                    "kind": "black_hole",
                    "trial_id": tid,
                    "business_dir": b,
                    "rtt_ms": rtt,
                    "timeout_budget_ns": 5_000_000_000,
                    "timed_out": False,
                    "fault_injected_ns": 1_000_000_000,
                    "detected_ns": 1_500_000_000,
                    "recovery_ns": 1_600_000_000,
                    "missing_packets": 15,
                    "recovered_with_fragments": True,
                    "post_fragments": 2,
                    "wrong_binds": 0,
                    "duplicates": 0,
                    "leaked_connections": 0,
                }
            )
            tid += 1
    return meta, switches, bhs


def run(meta: dict[str, object], switches: list[dict[str, object]], bhs: list[dict[str, object]]) -> dict[str, object]:
    lines = [json.dumps(meta)] + [json.dumps(r) for r in switches] + [json.dumps(r) for r in bhs]
    return ev.evaluate_lines(lines)


class EvaluateS21Tests(unittest.TestCase):
    def test_valid_full_matrix_returns_review_required(self) -> None:
        res = run(*make_dataset())
        self.assertEqual(res["status"], "REVIEW_REQUIRED")
        self.assertEqual(res["exit_code"], 0)
        self.assertEqual(res["summary"]["hot_base_total"], 500)
        self.assertEqual(res["summary"]["cold_base_total"], 500)

    def test_single_timeout_fails_even_with_low_percentiles(self) -> None:
        meta, switches, bhs = make_dataset()
        switches[0]["timed_out"] = True
        res = run(meta, switches, bhs)
        self.assertEqual(res["status"], "FAIL")
        self.assertEqual(res["exit_code"], 1)

    def test_single_hot_direction_p95_failure_cannot_be_diluted(self) -> None:
        meta, switches, bhs = make_dataset()
        # Push only one cell's hot samples over 500 ms (63 samples).
        target = [r for r in switches if r["mode"] == "hot" and r["business_dir"] == "A->B" and r["carrier_dir"] == "25ms_1400->150ms_1200" and r["fault_type"] == "direct_cut"]
        for r in target[-5:]:
            r["recovery_ns"] = 500_000_001
        res = run(meta, switches, bhs)
        self.assertEqual(res["status"], "FAIL")
        self.assertTrue(any("500000001" in f for f in res["fails"]))

    def test_single_cold_cell_p95_over_3s_fails(self) -> None:
        meta, switches, bhs = make_dataset()
        target = [r for r in switches if r["mode"] == "cold" and r["business_dir"] == "B->A" and r["carrier_dir"] == "150ms_1200->25ms_1400" and r["fault_type"] == "relay_exit"]
        for r in target[-5:]:
            r["recovery_ns"] = 3_000_000_001
        res = run(meta, switches, bhs)
        self.assertEqual(res["status"], "FAIL")
        self.assertTrue(any("3000000001" in f for f in res["fails"]))

    def test_unbalanced_or_missing_cell_is_invalid(self) -> None:
        meta, switches, bhs = make_dataset()
        hot_rows = [r for r in switches if r["mode"] == "hot"]
        for r in hot_rows[:3]:
            r["business_dir"] = "A->B"
            r["carrier_dir"] = "25ms_1400->150ms_1200"
            r["fault_type"] = "direct_cut"
        res = run(meta, switches, bhs)
        self.assertEqual(res["status"], "INVALID")
        self.assertEqual(res["exit_code"], 2)

    def test_pre_fault_detection_fails(self) -> None:
        meta, switches, bhs = make_dataset()
        switches[0]["detected_ns"] = switches[0]["fault_injected_ns"]
        res = run(meta, switches, bhs)
        self.assertEqual(res["status"], "FAIL")

    def test_pre_fault_packet_counted_as_recovery_fails(self) -> None:
        meta, switches, bhs = make_dataset()
        switches[0]["first_post_fault_packet_plan_ns"] = int(switches[0]["fault_injected_ns"]) - 1
        res = run(meta, switches, bhs)
        self.assertEqual(res["status"], "FAIL")

    def test_black_hole_over_3s_or_unfragmented_fails(self) -> None:
        meta, switches, bhs = make_dataset()
        bhs[0]["recovery_ns"] = 3_000_000_001
        res = run(meta, switches, bhs)
        self.assertEqual(res["status"], "FAIL")

        meta, switches, bhs = make_dataset()
        bhs[0]["recovered_with_fragments"] = False
        res = run(meta, switches, bhs)
        self.assertEqual(res["status"], "FAIL")

    def test_safety_counters_nonzero_fail(self) -> None:
        for field in ("wrong_binds", "inherited_state", "duplicates", "stale_accepted", "leaked_connections"):
            meta, switches, bhs = make_dataset()
            switches[0][field] = 1
            res = run(meta, switches, bhs)
            self.assertEqual(res["status"], "FAIL", field)

    def test_truncated_duplicate_id_and_duplicate_key_are_invalid(self) -> None:
        meta, switches, bhs = make_dataset()
        lines = [json.dumps(meta)] + [json.dumps(r) for r in switches] + [json.dumps(r) for r in bhs]
        res = ev.evaluate_lines(lines + ["{truncated"])
        self.assertEqual(res["status"], "INVALID")

        meta, switches, bhs = make_dataset()
        switches[1]["switch_id"] = switches[0]["switch_id"]
        self.assertEqual(run(meta, switches, bhs)["status"], "INVALID")

        dup_key = json.dumps(meta)[:-1] + ', "plan_id": "dup"}'
        self.assertEqual(ev.evaluate_lines([dup_key] + [json.dumps(r) for r in switches + bhs])["status"], "INVALID")

    def test_missing_1200_fragmentation_fails(self) -> None:
        meta, switches, bhs = make_dataset()
        row = next(r for r in switches if r["target_mtu"] == 1200)
        row["ipv6_fragments"] = 1
        self.assertEqual(run(meta, switches, bhs)["status"], "FAIL")

    def test_hot_fallback_to_cold_fails_without_regrouping(self) -> None:
        meta, switches, bhs = make_dataset()
        switches[0]["hot_fell_back_to_cold"] = True
        switches[0]["dial_role"] = "client"
        res = run(meta, switches, bhs)
        self.assertEqual(res["status"], "FAIL")
        self.assertEqual(res["summary"]["hot_fallbacks"], 1)
        self.assertEqual(res["summary"]["hot_base_total"], 500)

    def test_missing_cold_dial_role_is_invalid(self) -> None:
        meta, switches, bhs = make_dataset()
        for r in switches:
            if r["mode"] == "cold" and r["dial_role"] == "server_redial":
                r["dial_role"] = "client"
        res = run(meta, switches, bhs)
        self.assertEqual(res["status"], "INVALID")
        self.assertTrue(any("server_redial" in msg for msg in res["invalids"]))

    def test_planned_unsent_delivered_and_budget_checks(self) -> None:
        meta, switches, bhs = make_dataset()
        switches[0]["unsent_packets"] = int(switches[0]["unsent_packets"]) + 1  # type: ignore[arg-type]
        self.assertEqual(run(meta, switches, bhs)["status"], "FAIL")

        meta, switches, bhs = make_dataset()
        switches[0]["delivered_packets"] = int(switches[0]["sent_packets"]) + 1  # type: ignore[arg-type]
        self.assertEqual(run(meta, switches, bhs)["status"], "FAIL")

        meta, switches, bhs = make_dataset()
        switches[0]["timeout_budget_ns"] = 0
        self.assertEqual(run(meta, switches, bhs)["status"], "INVALID")

        meta, switches, bhs = make_dataset()
        switches[0]["planned_packets"] = 199
        switches[0]["sent_packets"] = 199
        switches[0]["unsent_packets"] = 0
        switches[0]["delivered_packets"] = 199
        self.assertEqual(run(meta, switches, bhs)["status"], "FAIL")


if __name__ == "__main__":
    unittest.main()

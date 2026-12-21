import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import evaluate_s2_4 as ev  # noqa: E402


def make_dataset(
    env: str = "dual_physical_1gbe",
    nic_mbps: int = 1000,
    has_win: bool = True,
    has_linux: bool = True,
) -> tuple[dict[str, object], list[dict[str, object]]]:
    meta: dict[str, object] = {
        "kind": "meta",
        "plan_id": "s2-4-test",
        "env": env,
        "commit": "0000000",
        "cargo_lock_sha256": "deadbeef",
        "run_id": "r1",
        "nic_mbps": nic_mbps,
        "has_windows_wintun_direct": has_win,
        "has_linux_direct_tun": has_linux,
    }
    rows: list[dict[str, object]] = []
    # Exact 850 Mbps over 60 s = 6,375,000,000 B.
    for d, fb, mtu, m in ev.REQUIRED_THROUGHPUT:
        queues = 1 if m == "single_q_no_offload" else 2
        off = m == "multi_q_offload"
        rows.append(
            {
                "kind": "throughput",
                "record_id": f"tp-{d}-{fb}-{m}",
                "direction": d,
                "frame_bytes": fb,
                "mtu": mtu,
                "mode": m,
                "warmup_ns": 10_000_000_000,
                "window_ns": 60_000_000_000,
                "verified_unique_bytes": 6_375_000_000,
                "queues": queues,
                "per_queue_packets": [1000] * queues,
                "offload_requested": off,
                "offload_claimed_supported": off,
                "offload_actual": off,
                "aggregated_segments": 10 if off else 0,
                "corrupted_packets": 0,
                "duplicate_packets": 0,
                "unexplained_loss": 0,
                "ip_fragmented": 0,
            }
        )
    # Exact 900 Mbps over 60 s = 6,750,000,000 B.
    for d, fb, mtu, ib, rb in ev.REQUIRED_CPU:
        rows.append(
            {
                "kind": "cpu_pair",
                "record_id": f"cpu-{d}-{fb}-{ib}-{rb}",
                "direction": d,
                "frame_bytes": fb,
                "mtu": mtu,
                "initiator_binding": ib,
                "responder_binding": rb,
                "candidate_binding": "tun-rs",
                "baseline_binding": "direct-tun",
                "demand_mbps": 900,
                "window_ns": 60_000_000_000,
                "verified_unique_bytes": 6_750_000_000,
                "cpu_ns": 10_000_000_000 if (ib, rb) == ("direct", "direct") else 11_500_000_000,
                "corrupted_packets": 0,
                "duplicate_packets": 0,
                "unexplained_loss": 0,
                "ip_fragmented": 0,
            }
        )
    for chk in ev.LIFECYCLE_CHECKS:
        rows.append({"kind": "lifecycle", "record_id": f"lc-{chk}", "check": chk, "passed": True})
    return meta, rows


def run(meta: dict[str, object], rows: list[dict[str, object]]) -> dict[str, object]:
    return ev.evaluate_lines([json.dumps(meta)] + [json.dumps(r) for r in rows])


class EvaluateS24Tests(unittest.TestCase):
    def test_valid_dual_physical_returns_review_required(self) -> None:
        meta, rows = make_dataset()
        res = run(meta, rows)
        self.assertEqual(res["status"], "REVIEW_REQUIRED")
        self.assertEqual(res["exit_code"], 0)
        self.assertEqual(res["summary"]["throughput_seen"], 12)
        self.assertEqual(res["summary"]["cpu_seen"], 16)
        self.assertEqual(res["summary"]["lifecycle_seen"], 4)

    def test_non_physical_or_missing_direct_binding_returns_blocked(self) -> None:
        meta, rows = make_dataset(env="linux_vm", nic_mbps=100, has_win=False, has_linux=True)
        res = run(meta, rows)
        self.assertEqual(res["status"], "BLOCKED")
        self.assertEqual(res["exit_code"], 3)
        self.assertTrue(res["blocked"])

    def test_rate_mismatch_900_vs_890_fails_even_with_lower_cpu(self) -> None:
        meta, rows = make_dataset(env="linux_vm")  # also checks FAIL > BLOCKED
        cand = next(r for r in rows if r["kind"] == "cpu_pair" and r["initiator_binding"] == "candidate" and r["responder_binding"] == "direct")
        cand["verified_unique_bytes"] = 6_675_000_000  # 890 Mbps (-1.11% vs 900 Mbps)
        cand["cpu_ns"] = 5_000_000_000  # lower CPU must not hide rate mismatch
        res = run(meta, rows)
        self.assertEqual(res["status"], "FAIL")
        self.assertEqual(res["exit_code"], 1)
        self.assertTrue(any("mismatch exceeds 1%" in f for f in res["fails"]))

    def test_throughput_floor_and_cpu_15pct_boundaries(self) -> None:
        meta, rows = make_dataset()
        rows[0]["verified_unique_bytes"] = 6_374_999_999  # 1 B below 850 Mbps
        self.assertEqual(run(meta, rows)["status"], "FAIL")

        meta, rows = make_dataset()
        cand = next(r for r in rows if r["kind"] == "cpu_pair" and r["initiator_binding"] == "candidate" and r["responder_binding"] == "direct")
        cand["cpu_ns"] = 11_500_000_001  # +15% + 1 ns
        self.assertEqual(run(meta, rows)["status"], "FAIL")

        meta, rows = make_dataset()
        cand = next(r for r in rows if r["kind"] == "cpu_pair" and r["initiator_binding"] == "candidate" and r["responder_binding"] == "direct")
        cand["cpu_ns"] = 0
        self.assertEqual(run(meta, rows)["status"], "INVALID")

    def test_self_compare_inactive_queue_offload_and_errors_rejected(self) -> None:
        meta, rows = make_dataset()
        cand = next(r for r in rows if r["kind"] == "cpu_pair")
        cand["candidate_binding"] = "tun-rs"
        cand["baseline_binding"] = "tun-rs"
        self.assertEqual(run(meta, rows)["status"], "FAIL")

        meta, rows = make_dataset()
        mq = next(r for r in rows if r["kind"] == "throughput" and r["mode"] == "multi_q_no_offload")
        mq["per_queue_packets"] = [1000, 0]
        self.assertEqual(run(meta, rows)["status"], "FAIL")

        meta, rows = make_dataset()
        off = next(r for r in rows if r["kind"] == "throughput" and r["mode"] == "multi_q_offload")
        off["aggregated_segments"] = 0
        self.assertEqual(run(meta, rows)["status"], "FAIL")

        meta, rows = make_dataset()
        rows[0]["ip_fragmented"] = 1
        self.assertEqual(run(meta, rows)["status"], "FAIL")

        meta, rows = make_dataset()
        rows[-1]["passed"] = False
        self.assertEqual(run(meta, rows)["status"], "FAIL")

    def test_extra_missing_nan_dup_and_fail_over_invalid(self) -> None:
        meta, rows = make_dataset()
        extra = dict(rows[0])
        extra["record_id"] = "extra"
        extra["frame_bytes"] = 512
        rows.append(extra)
        self.assertEqual(run(meta, rows)["status"], "INVALID")

        meta, rows = make_dataset()
        dup = json.dumps(meta)[:-1] + ', "nic_mbps": 1000}'
        self.assertEqual(ev.evaluate_lines([dup] + [json.dumps(r) for r in rows])["status"], "INVALID")

        meta, rows = make_dataset()
        nan_line = json.dumps(rows[0]).replace('"verified_unique_bytes": 6375000000', '"verified_unique_bytes": NaN')
        self.assertEqual(ev.evaluate_lines([json.dumps(meta), nan_line] + [json.dumps(r) for r in rows[1:]])["status"], "INVALID")

        # Missing cell + corrupted packet => FAIL (1) beats INVALID (2).
        meta, rows = make_dataset()
        rows[0]["corrupted_packets"] = 1
        res = run(meta, rows[:-1])
        self.assertEqual(res["status"], "FAIL")
        self.assertEqual(res["exit_code"], 1)
        self.assertTrue(res["invalids"])

    def test_unsupported_evidence_queue_offload_and_whitespace_binding_bypass_blocked(self) -> None:
        # B1: unsupported_capability_evidence cannot mask corrupted/fragmented errors.
        meta, rows = make_dataset()
        mq = next(r for r in rows if r["kind"] == "throughput" and r["mode"] == "multi_q_no_offload")
        mq["unsupported_capability_evidence"] = "x"
        mq["corrupted_packets"] = 5
        self.assertEqual(run(meta, rows)["status"], "FAIL")

        # B2: unsupported_capability_evidence cannot coexist with offload_claimed_supported=True.
        meta, rows = make_dataset()
        off = next(r for r in rows if r["kind"] == "throughput" and r["mode"] == "multi_q_offload")
        off["unsupported_capability_evidence"] = "x"
        off["offload_actual"] = False
        off["aggregated_segments"] = 0
        self.assertEqual(run(meta, rows)["status"], "FAIL")

        # B3/B4: queues=0 and multi_q with queues=1 must fail.
        meta, rows = make_dataset()
        mq = next(r for r in rows if r["kind"] == "throughput" and r["mode"] == "multi_q_no_offload")
        mq["queues"] = 0
        mq["per_queue_packets"] = []
        self.assertEqual(run(meta, rows)["status"], "FAIL")

        meta, rows = make_dataset()
        mq = next(r for r in rows if r["kind"] == "throughput" and r["mode"] == "multi_q_no_offload")
        mq["queues"] = 1
        mq["per_queue_packets"] = [1000]
        self.assertEqual(run(meta, rows)["status"], "FAIL")

        # B5/B7: mode/offload_requested and offload_actual mismatches must fail.
        meta, rows = make_dataset()
        off = next(r for r in rows if r["kind"] == "throughput" and r["mode"] == "multi_q_offload")
        off["offload_requested"] = False
        off["offload_actual"] = False
        off["aggregated_segments"] = 0
        self.assertEqual(run(meta, rows)["status"], "FAIL")

        meta, rows = make_dataset()
        sq = next(r for r in rows if r["kind"] == "throughput" and r["mode"] == "single_q_no_offload")
        sq["offload_actual"] = True
        self.assertEqual(run(meta, rows)["status"], "FAIL")

        # B6: whitespace/case-only binding difference must fail as self-comparison.
        meta, rows = make_dataset()
        cand = next(r for r in rows if r["kind"] == "cpu_pair")
        cand["candidate_binding"] = "tun-rs"
        cand["baseline_binding"] = " TUN-RS "
        self.assertEqual(run(meta, rows)["status"], "FAIL")

        # INVALID > BLOCKED and Infinity / bool integer rejection.
        meta, rows = make_dataset(env="linux_vm")
        rows[0]["queues"] = True
        res = run(meta, rows)
        self.assertEqual(res["status"], "INVALID")
        self.assertEqual(res["exit_code"], 2)

        meta, rows = make_dataset()
        inf_line = json.dumps(rows[0]).replace('"verified_unique_bytes": 6375000000', '"verified_unique_bytes": Infinity')
        self.assertEqual(ev.evaluate_lines([json.dumps(meta), inf_line] + [json.dumps(r) for r in rows[1:]])["status"], "INVALID")


if __name__ == "__main__":
    unittest.main()

import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import evaluate_s2_3a as ev  # noqa: E402


def make_dataset(
    env: str = "linux_physical",
    cpus: int = 8,
    ram_gib: int = 16,
    nic_gbps: int = 10,
    hw_counters: bool = True,
) -> tuple[dict[str, object], list[dict[str, object]], list[dict[str, object]]]:
    meta: dict[str, object] = {
        "kind": "meta",
        "plan_id": "s2-3a-test",
        "env": env,
        "commit": "0000000",
        "cargo_lock_sha256": "deadbeef",
        "run_id": "r1",
        "cpus": cpus,
        "ram_gib": ram_gib,
        "nic_gbps": nic_gbps,
        "hw_counters_available": hw_counters,
    }
    arms: list[dict[str, object]] = []
    for hops, fb, mode in ev.REQUIRED_ARMS:
        if fb == 1200:
            inj = 150_000_000
            deliv = 135_000_000  # 7.2 Gbps on 180 s
        else:
            inj = 216_000_000
            deliv = 194_400_000  # 1.08 Mpps on 180 s
        rec: dict[str, object] = {
            "kind": "arm",
            "arm_id": f"{hops}h-{fb}b-{mode}",
            "hops": hops,
            "frame_bytes": fb,
            "mode": mode,
            "warmup_ns": 30_000_000_000,
            "window_ns": 180_000_000_000,
            "allocations": 100_000,
            "routes": 500_000,
            "route_min_hits": 300 if fb == 1200 else 432,
            "route_max_hits": 300 if fb == 1200 else 432,
            "injected_frames": inj,
            "healthy_delivered_frames": deliv,
            "alloc_renewals": 100_000,
            "route_renewals": 1_500_000,
            "state_peak_bytes": 400 * 1024 * 1024,
            "egress_pending_peak_bytes": 64 * 1024 * 1024,
            "max_dest_pending_packets": 32,
            "max_dest_pending_bytes": 64 * 1024,
            "max_batch_attempts": 64,
        }
        if mode in ev.SLOW_MODES:
            rec.update(
                {
                    "slow_target_pct": 10,
                    "slow_route_pct": 10,
                    "slow_inject_pct": 10,
                    "slow_injected_frames": inj // 10,
                    "slow_delivered_frames": inj // 20,
                    "slow_queued_or_dropped": inj // 20,
                    "slow_recovered_after_lift": True,
                    "healthy_all_targets_active": True,
                }
            )
        if hops == 2:
            rec["nodes"] = [
                {"rx_frames": inj, "tx_frames": inj},
                {"rx_frames": inj, "tx_frames": inj},
            ]
        if hw_counters:
            rec.update(
                {
                    "mac_cycles": 250,
                    "worker_active_cycles": 1000,  # exact 25% boundary
                    "cycles_per_packet": 1000,
                }
            )
        arms.append(rec)
    sec: list[dict[str, object]] = []
    for cls in ev.SECURITY_CLASSES:
        srec: dict[str, object] = {
            "kind": "security",
            "security_class": cls,
            "delivered": 0,
            "rejected": 10,
        }
        if cls == "unverified":
            srec["challenge_max_bytes"] = 24
            srec["challenge_min_request_bytes"] = 29
        sec.append(srec)
    return meta, arms, sec


def run(meta: dict[str, object], arms: list[dict[str, object]], sec: list[dict[str, object]]) -> dict[str, object]:
    lines = [json.dumps(meta)] + [json.dumps(a) for a in arms] + [json.dumps(s) for s in sec]
    return ev.evaluate_lines(lines)


class EvaluateS23ATests(unittest.TestCase):
    def test_valid_physical_matrix_returns_review_required(self) -> None:
        meta, arms, sec = make_dataset()
        res = run(meta, arms, sec)
        self.assertEqual(res["status"], "REVIEW_REQUIRED")
        self.assertEqual(res["exit_code"], 0)
        self.assertEqual(res["summary"]["arms_seen"], 12)
        self.assertEqual(res["summary"]["security_seen"], 7)

    def test_vm_or_missing_hw_counters_returns_blocked_not_pass(self) -> None:
        meta, arms, sec = make_dataset(env="linux_vm", cpus=4, ram_gib=8, nic_gbps=1, hw_counters=False)
        res = run(meta, arms, sec)
        self.assertEqual(res["status"], "BLOCKED")
        self.assertEqual(res["exit_code"], 3)
        self.assertTrue(res["blocked"])

    def test_mac_cpu_exact_25pct_boundary_and_fail_over_blocked(self) -> None:
        meta, arms, sec = make_dataset(env="linux_vm")
        arms[0]["mac_cycles"] = 251
        res = run(meta, arms, sec)
        self.assertEqual(res["status"], "FAIL")
        self.assertEqual(res["exit_code"], 1)
        self.assertTrue(any("MAC CPU" in f for f in res["fails"]))

    def test_throughput_pps_state_egress_and_rotation_bounds(self) -> None:
        meta, arms, sec = make_dataset()
        arms[0]["state_peak_bytes"] = 512 * 1024 * 1024 + 1
        self.assertEqual(run(meta, arms, sec)["status"], "FAIL")

        meta, arms, sec = make_dataset()
        arms[0]["max_dest_pending_packets"] = 33
        self.assertEqual(run(meta, arms, sec)["status"], "FAIL")

        meta, arms, sec = make_dataset()
        arms[0]["max_batch_attempts"] = 65
        self.assertEqual(run(meta, arms, sec)["status"], "FAIL")

        meta, arms, sec = make_dataset()
        arms[0]["route_max_hits"] = 302
        self.assertEqual(run(meta, arms, sec)["status"], "FAIL")

        # Cross-check route_hits * routes against injected_frames.
        meta, arms, sec = make_dataset()
        arms[0]["route_min_hits"] = 1
        arms[0]["route_max_hits"] = 2
        res = run(meta, arms, sec)
        self.assertEqual(res["status"], "FAIL")
        self.assertTrue(any("inconsistent with injected_frames" in f for f in res["fails"]))

        # Renewals must meet full window / TTL floor (not merely > 0).
        meta, arms, sec = make_dataset()
        arms[0]["alloc_renewals"] = 1
        self.assertEqual(run(meta, arms, sec)["status"], "FAIL")

        meta, arms, sec = make_dataset()
        arms[0]["route_renewals"] = 1
        self.assertEqual(run(meta, arms, sec)["status"], "FAIL")

        meta, arms, sec = make_dataset()
        arms[6]["injected_frames"] = 215_999_999  # 64B below 432x traversal
        self.assertEqual(run(meta, arms, sec)["status"], "FAIL")

    def test_slow10_quota_recovery_and_hops2_conservation(self) -> None:
        meta, arms, sec = make_dataset()
        slow = next(a for a in arms if a["hops"] == 1 and a["frame_bytes"] == 1200 and a["mode"] == "slow10")
        slow["slow_delivered_frames"] = int(slow["slow_injected_frames"]) // 2 + 1  # type: ignore[arg-type]
        self.assertEqual(run(meta, arms, sec)["status"], "FAIL")

        # slow_injected_frames must match 10% of injected_frames.
        meta, arms, sec = make_dataset()
        slow = next(a for a in arms if a["hops"] == 1 and a["frame_bytes"] == 1200 and a["mode"] == "slow10")
        slow["slow_injected_frames"] = 10
        slow["slow_delivered_frames"] = 5
        slow["slow_queued_or_dropped"] = 5
        res = run(meta, arms, sec)
        self.assertEqual(res["status"], "FAIL")
        self.assertTrue(any("not 10%" in f for f in res["fails"]))

        meta, arms, sec = make_dataset()
        hop2 = next(a for a in arms if a["hops"] == 2 and a["frame_bytes"] == 1200 and a["mode"] == "healthy")
        hop2["nodes"] = [
            {"rx_frames": 150_000_000, "tx_frames": 140_000_000},
            {"rx_frames": 140_000_001, "tx_frames": 140_000_001},  # fabricated packet
        ]
        res = run(meta, arms, sec)
        self.assertEqual(res["status"], "FAIL")
        self.assertTrue(any("conservation violation" in f for f in res["fails"]))

        # hops=2 slow10 must verify healthy + slow <= r2_tx.
        meta, arms, sec = make_dataset()
        hop2_slow = next(a for a in arms if a["hops"] == 2 and a["frame_bytes"] == 1200 and a["mode"] == "slow10_both")
        hop2_slow["nodes"] = [
            {"rx_frames": 150_000_000, "tx_frames": 145_000_000},
            {"rx_frames": 145_000_000, "tx_frames": 140_000_000},
        ]
        res = run(meta, arms, sec)
        self.assertEqual(res["status"], "FAIL")
        self.assertTrue(any("conservation violation" in f for f in res["fails"]))

    def test_security_negative_classes_and_extra_or_dup_cells(self) -> None:
        meta, arms, sec = make_dataset()
        sec[0]["challenge_max_bytes"] = 30
        self.assertEqual(run(meta, arms, sec)["status"], "FAIL")

        meta, arms, sec = make_dataset()
        sec[-1]["delivered"] = 1
        self.assertEqual(run(meta, arms, sec)["status"], "FAIL")

        # FAIL > INVALID even when rejected == 0 alongside delivered == 1.
        meta, arms, sec = make_dataset()
        sec[-1]["delivered"] = 1
        sec[-1]["rejected"] = 0
        res = run(meta, arms, sec)
        self.assertEqual(res["status"], "FAIL")
        self.assertEqual(res["exit_code"], 1)
        self.assertTrue(res["invalids"])
        self.assertTrue(any("delivered=1" in f for f in res["fails"]))

        meta, arms, sec = make_dataset()
        extra = dict(arms[0])
        extra["arm_id"] = "extra-cell"
        extra["frame_bytes"] = 512
        arms.append(extra)
        self.assertEqual(run(meta, arms, sec)["status"], "INVALID")
        self.assertEqual(run(meta, arms, sec)["exit_code"], 2)

        meta, arms, sec = make_dataset()
        dup = json.dumps(meta)[:-1] + ', "cpus": 8}'
        res = ev.evaluate_lines([dup] + [json.dumps(a) for a in arms] + [json.dumps(s) for s in sec])
        self.assertEqual(res["status"], "INVALID")

        # Reject NaN/Infinity, bool/float integers, and missing meta/cells.
        meta, arms, sec = make_dataset()
        nan_line = json.dumps(arms[0]).replace('"allocations": 100000', '"allocations": NaN')
        self.assertEqual(
            ev.evaluate_lines([json.dumps(meta), nan_line] + [json.dumps(a) for a in arms[1:]] + [json.dumps(s) for s in sec])["status"],
            "INVALID",
        )
        meta, arms, sec = make_dataset()
        arms[0]["allocations"] = True
        self.assertEqual(run(meta, arms, sec)["status"], "INVALID")
        meta, arms, sec = make_dataset()
        arms[0]["warmup_ns"] = 30_000_000_000.0
        self.assertEqual(run(meta, arms, sec)["status"], "INVALID")
        meta, arms, sec = make_dataset()
        self.assertEqual(ev.evaluate_lines([json.dumps(a) for a in arms] + [json.dumps(s) for s in sec])["status"], "INVALID")
        self.assertEqual(run(meta, arms[:-1], sec)["status"], "INVALID")


if __name__ == "__main__":
    unittest.main()

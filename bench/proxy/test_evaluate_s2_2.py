import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
sys.path.insert(0, str(Path(__file__).parent / "c5_lab"))
import evaluate_s2_2 as ev  # noqa: E402
import kernel_veth as kv  # noqa: E402


def make_ticks(warm_bytes: int, cold_ns: int = 10_000_000_000, warm_ns: int = 15_000_000_000) -> list[list[int]]:
    ticks: list[list[int]] = []
    for i in range(101):
        t = (i * cold_ns) // 100
        sub = i * 1_000_000
        ticks.append([i, t, sub, sub])
    base_bytes = 100_000_000
    for j in range(1, 151):
        t = cold_ns + (j * warm_ns) // 150
        ver = base_bytes + (j * warm_bytes) // 150
        ticks.append([100 + j, t, ver, ver])
    return ticks


def make_arm(
    seed: int,
    profile: str,
    arm: str,
    warm_bytes: int,
    run_order: int = 0,
    env: str = "linux_veth",
    group: int = 1,
) -> dict[str, object]:
    ticks = make_ticks(warm_bytes)
    final_v = ticks[-1][3]
    rec: dict[str, object] = {
        "kind": "arm",
        "arm_id": f"{seed}-{group}-{profile}-{arm}",
        "env": env,
        "seed": seed,
        "group": group,
        "profile": profile,
        "arm": arm,
        "run_order": run_order,
        "status": "COMPLETED",
        "echo_rtt_ns": 80_250_000,
        "echo_elapsed_ns": 1_000_000_000,
        "work_elapsed_ns": 26_000_000_000,
        "controller_elapsed_ns": 28_000_000_000,
        "ticks": ticks,
        "final_submitted": final_v,
        "final_verified": final_v,
        "quic_lost": [0, 0],
    }
    if env == "linux_veth":
        drops0 = 0 if profile == "zero" else 10
        tx0 = 1000
        del0 = tx0 - drops0
        rec["ledgers"] = [
            {
                "udp_send": tx0,
                "tc_delivered": del0,
                "tc_drop": drops0,
                "udp_receive": del0,
                "tx_payload_bytes": tx0 * 1000,
                "wire_bytes": del0 * 1000 + 42 * del0,
                "rx_payload_bytes": del0 * 1000,
                "invalid": 0,
                "qlen": 0,
                "backlog": 0,
                "options_unchanged": True,
            },
            {
                "udp_send": 500,
                "tc_delivered": 500,
                "tc_drop": 0,
                "udp_receive": 500,
                "tx_payload_bytes": 500_000,
                "wire_bytes": 500_000 + 42 * 500,
                "rx_payload_bytes": 500_000,
                "invalid": 0,
                "qlen": 0,
                "backlog": 0,
                "options_unchanged": True,
            },
        ]
    else:
        drops = 0 if profile == "zero" else 10
        rec["software_ledger"] = {"dir0_dropped": drops, "dir1_dropped": drops, "conserved": True}
    return rec


def make_native_dataset() -> tuple[dict[str, object], list[dict[str, object]]]:
    meta = {
        "kind": "meta",
        "plan_id": "s2-2-veth-test",
        "env": "linux_veth",
        "commit": "0000000",
        "cargo_lock_sha256": "deadbeef",
        "run_id": "r1",
    }
    rows: list[dict[str, object]] = []
    for s_idx, seed in enumerate(ev.NATIVE_SEEDS):
        rotated = list(ev.ARMS[s_idx:]) + list(ev.ARMS[:s_idx])
        for prof in ev.NATIVE_PROFILES:
            for order, arm in enumerate(rotated):
                if prof == "zero":
                    wb = 159_375_000  # exactly 85 Mbps over 15 s
                elif arm == "raw_cubic":
                    wb = 1_000_000
                elif arm == "raw_bbr":
                    wb = 1_200_000
                elif arm == "split_cubic":
                    wb = 80_000_000
                else:
                    wb = 90_000_000
                rows.append(make_arm(seed, prof, arm, wb, run_order=order))
    return meta, rows


def run(meta: dict[str, object], rows: list[dict[str, object]]) -> dict[str, object]:
    return ev.evaluate_lines([json.dumps(meta)] + [json.dumps(r) for r in rows])


class EvaluateS22Tests(unittest.TestCase):
    def test_exact_85_mbps_passes_and_minus_1_byte_fails(self) -> None:
        meta, rows = make_native_dataset()
        res = run(meta, rows)
        self.assertEqual(res["status"], "REVIEW_REQUIRED")
        self.assertEqual(res["exit_code"], 0)
        self.assertEqual(res["summary"]["rows_seen"], 84)
        self.assertEqual(res["summary"]["pairs_pass"], 3 * 6 * 3)

        meta, rows = make_native_dataset()
        ticks = make_ticks(159_374_999)
        rows[0]["ticks"] = ticks
        rows[0]["final_submitted"] = ticks[-1][3]
        rows[0]["final_verified"] = ticks[-1][3]
        res = run(meta, rows)
        self.assertEqual(res["status"], "FAIL")
        self.assertEqual(res["exit_code"], 1)

    def test_short_warm_window_or_missing_tick_fails_or_invalid(self) -> None:
        meta, rows = make_native_dataset()
        # 14.948 s at ~90 Mbps must fail window duration.
        ticks = make_ticks(168_165_000, warm_ns=14_948_000_000)
        rows[0]["ticks"] = ticks
        rows[0]["final_submitted"] = ticks[-1][3]
        rows[0]["final_verified"] = ticks[-1][3]
        res = run(meta, rows)
        self.assertEqual(res["status"], "FAIL")

        meta, rows = make_native_dataset()
        rows[0]["ticks"] = list(rows[0]["ticks"])[:-1]  # type: ignore[arg-type]
        res = run(meta, rows)
        self.assertEqual(res["status"], "INVALID")
        self.assertEqual(res["exit_code"], 2)

    def test_late_or_early_tick_fails(self) -> None:
        meta, rows = make_native_dataset()
        rows[0]["ticks"][50][1] = 5_100_000_000  # type: ignore[index] # exactly +100ms late
        self.assertEqual(run(meta, rows)["status"], "FAIL")

        meta, rows = make_native_dataset()
        rows[0]["ticks"][50][1] = 4_999_999_999  # type: ignore[index] # 1 ns early
        self.assertEqual(run(meta, rows)["status"], "FAIL")

    def test_quic_lost_with_missing_field_prefers_fail_over_invalid(self) -> None:
        meta, rows = make_native_dataset()
        rows[0]["quic_lost"] = [1, 0]
        del rows[0]["echo_elapsed_ns"]
        res = run(meta, rows)
        self.assertEqual(res["status"], "FAIL")
        self.assertEqual(res["exit_code"], 1)
        self.assertTrue(res["invalids"])
        self.assertTrue(any("quic_lost" in f for f in res["fails"]))

    def test_tied_loss_pair_fails_strictly_faster(self) -> None:
        meta, rows = make_native_dataset()
        target_r = next(r for r in rows if r["seed"] == 36053030 and r["profile"] == "loss5" and r["arm"] == "raw_cubic")
        target_s = next(r for r in rows if r["seed"] == 36053030 and r["profile"] == "loss5" and r["arm"] == "split_cubic")
        t_tie = make_ticks(2_000_000)
        for tgt in (target_r, target_s):
            tgt["ticks"] = t_tie
            tgt["final_submitted"] = t_tie[-1][3]
            tgt["final_verified"] = t_tie[-1][3]
        res = run(meta, rows)
        self.assertEqual(res["status"], "FAIL")
        self.assertTrue(any("not strictly faster" in f for f in res["fails"]))

    def test_timeout_raw_cannot_pass_pair(self) -> None:
        meta, rows = make_native_dataset()
        target_r = next(r for r in rows if r["seed"] == 36053030 and r["profile"] == "loss15" and r["arm"] == "raw_bbr")
        target_r["status"] = "TIMEOUT"
        target_r["controller_elapsed_ns"] = 45_000_000_001
        res = run(meta, rows)
        self.assertEqual(res["status"], "FAIL")
        pair = next(p for p in res["pairs"] if p["seed"] == 36053030 and p["profile"] == "loss15" and p["pair"] == "matched_rb_sb")
        self.assertEqual(pair["decision"], "INVALID")

    def test_reverse_drop_and_duplicate_key_rejected(self) -> None:
        meta, rows = make_native_dataset()
        target = next(r for r in rows if r["profile"] == "loss15")
        led1 = target["ledgers"][1]  # type: ignore[index]
        led1["tc_drop"] = 1
        led1["udp_send"] = 501
        self.assertEqual(run(meta, rows)["status"], "FAIL")

        meta, rows = make_native_dataset()
        dup = json.dumps(meta)[:-1] + ', "env": "linux_veth"}'
        res = ev.evaluate_lines([dup] + [json.dumps(r) for r in rows])
        self.assertEqual(res["status"], "INVALID")

    def test_windows_software_52_row_matrix(self) -> None:
        meta = {
            "kind": "meta",
            "plan_id": "s2-2-sw-test",
            "env": "windows_software",
            "commit": "0000000",
            "cargo_lock_sha256": "deadbeef",
            "run_id": "sw1",
        }
        rows: list[dict[str, object]] = []
        for order, arm in enumerate(ev.ARMS):
            rows.append(make_arm(36053030, "zero", arm, 159_375_000, run_order=order, env="windows_software", group=1))
        for group in (1, 4):
            for s_idx, seed in enumerate(ev.SW_SEEDS):
                rotated = list(ev.ARMS[s_idx:]) + list(ev.ARMS[:s_idx])
                for prof in ev.SW_PROFILES:
                    for order, arm in enumerate(rotated):
                        wb = {"raw_cubic": 1_000_000, "raw_bbr": 1_200_000, "split_cubic": 80_000_000, "split_bbr": 90_000_000}[arm]
                        rows.append(make_arm(seed, prof, arm, wb, run_order=order, env="windows_software", group=group))
        res = run(meta, rows)
        self.assertEqual(res["status"], "REVIEW_REQUIRED")
        self.assertEqual(res["summary"]["rows_seen"], 52)
        self.assertEqual(res["summary"]["pairs_pass"], 36)
        self.assertEqual(res["summary"]["pairs_blocked"], 0)

    def test_strict_int_rotation_and_controller_timeout(self) -> None:
        meta, rows = make_native_dataset()
        rows[0]["echo_rtt_ns"] = 80_250_000.0
        self.assertEqual(run(meta, rows)["status"], "INVALID")

        meta, rows = make_native_dataset()
        for r in rows:
            if r["profile"] == "zero":
                r["run_order"] = ev.ARMS.index(str(r["arm"]))
        res = run(meta, rows)
        self.assertEqual(res["status"], "FAIL")
        self.assertTrue(any("not rotated" in f for f in res["fails"]))

        meta, rows = make_native_dataset()
        rows[0]["controller_elapsed_ns"] = 45_000_000_001
        self.assertEqual(run(meta, rows)["status"], "FAIL")

    def test_extra_row_and_run_order_validation(self) -> None:
        meta, rows = make_native_dataset()
        rows.append(make_arm(99999999, "zero", "raw_cubic", 159_375_000, run_order=0))
        res = run(meta, rows)
        self.assertEqual(res["status"], "INVALID")
        self.assertEqual(res["exit_code"], 2)
        self.assertTrue(any("unexpected extra matrix cell" in msg for msg in res["invalids"]))

        meta, rows = make_native_dataset()
        del rows[0]["run_order"]
        res = run(meta, rows)
        self.assertEqual(res["status"], "INVALID")
        self.assertEqual(res["exit_code"], 2)
        self.assertTrue(any("run_order" in msg for msg in res["invalids"]))

        meta, rows = make_native_dataset()
        rows[0]["run_order"] = True
        self.assertEqual(run(meta, rows)["status"], "INVALID")

        meta, rows = make_native_dataset()
        for r in rows:
            if r["seed"] == 36053030 and r["profile"] == "loss5" and r["arm"] in ("raw_cubic", "split_cubic"):
                r["run_order"] = 0
        self.assertEqual(run(meta, rows)["status"], "INVALID")

        meta, rows = make_native_dataset()
        for r in rows:
            if r["profile"] == "loss15":
                r["run_order"] = ev.ARMS.index(str(r["arm"]))
        res = run(meta, rows)
        self.assertEqual(res["status"], "FAIL")
        self.assertTrue(any("profile=loss15" in f for f in res["fails"]))

    def test_echo_rtt_bounds_and_t100_reanchor_drift(self) -> None:
        for ok_rtt in (75_000_000, 90_000_000):
            meta, rows = make_native_dataset()
            rows[0]["echo_rtt_ns"] = ok_rtt
            self.assertEqual(run(meta, rows)["status"], "REVIEW_REQUIRED")

        for bad_rtt in (74_999_999, 90_000_001):
            meta, rows = make_native_dataset()
            rows[0]["echo_rtt_ns"] = bad_rtt
            self.assertEqual(run(meta, rows)["status"], "FAIL")

        # Shift t100 by +40 ms: ticks 101..=250 re-anchored to actual t100 must succeed.
        meta, rows = make_native_dataset()
        ticks = rows[0]["ticks"]
        assert isinstance(ticks, list)
        ticks[100][1] = 10_040_000_000
        for i in range(101, 251):
            ticks[i][1] = 10_040_000_000 + (i - 100) * ev.STEP_NS
        self.assertEqual(run(meta, rows)["status"], "REVIEW_REQUIRED")

        # 1 ns before actual t100 + 100 ms must fail even though it is after t0 + 101 * 100 ms.
        ticks[101][1] = 10_139_999_999
        self.assertEqual(run(meta, rows)["status"], "FAIL")

    def test_combined_elapsed_final_verified_and_pairs_blocked(self) -> None:
        meta, rows = make_native_dataset()
        rows[0]["echo_elapsed_ns"] = 20_000_000_000
        rows[0]["work_elapsed_ns"] = 25_000_000_001
        rows[0]["controller_elapsed_ns"] = 45_000_000_000
        res = run(meta, rows)
        self.assertEqual(res["status"], "FAIL")
        self.assertTrue(any("echo_elapsed_ns+work_elapsed_ns" in f for f in res["fails"]))

        meta, rows = make_native_dataset()
        ticks = rows[0]["ticks"]
        assert isinstance(ticks, list)
        low_v = int(ticks[250][3]) - 1
        rows[0]["final_submitted"] = low_v
        rows[0]["final_verified"] = low_v
        res = run(meta, rows)
        self.assertEqual(res["status"], "FAIL")
        self.assertTrue(any("final_verified" in f for f in res["fails"]))

        meta, rows = make_native_dataset()
        ticks = make_ticks(159_374_999)
        rows[0]["ticks"] = ticks
        rows[0]["final_submitted"] = ticks[-1][3]
        rows[0]["final_verified"] = ticks[-1][3]
        res = run(meta, rows)
        self.assertEqual(res["status"], "FAIL")
        self.assertEqual(res["summary"]["pairs_blocked"], 18)

    def test_software_rotation_required(self) -> None:
        meta = {
            "kind": "meta",
            "plan_id": "s2-2-sw-test",
            "env": "windows_software",
            "commit": "0000000",
            "cargo_lock_sha256": "deadbeef",
            "run_id": "sw1",
        }
        rows: list[dict[str, object]] = []
        for order, arm in enumerate(ev.ARMS):
            rows.append(make_arm(36053030, "zero", arm, 159_375_000, run_order=order, env="windows_software", group=1))
        for group in (1, 4):
            for s_idx, seed in enumerate(ev.SW_SEEDS):
                rotated = list(ev.ARMS[s_idx:]) + list(ev.ARMS[:s_idx])
                for prof in ev.SW_PROFILES:
                    for order, arm in enumerate(rotated):
                        if group == 4 and prof == "loss25":
                            order = ev.ARMS.index(arm)
                        wb = {"raw_cubic": 1_000_000, "raw_bbr": 1_200_000, "split_cubic": 80_000_000, "split_bbr": 90_000_000}[arm]
                        rows.append(make_arm(seed, prof, arm, wb, run_order=order, env="windows_software", group=group))
        res = run(meta, rows)
        self.assertEqual(res["status"], "FAIL")
        self.assertTrue(any("group=4 profile=loss25" in f for f in res["fails"]))

    def test_kernel_veth_classify_and_parse_arm_json(self) -> None:
        self.assertEqual(
            kv.classify_arm_status("zero_raw_cubic", "C5_NATIVE_END elapsed_ns=1", 28_000_000_000, 1_000_000_000, 26_000_000_000, False, None),
            "COMPLETED",
        )
        self.assertEqual(
            kv.classify_arm_status("loss25_split_cubic", "panicked: veth arm deadline exceeded", 44_000_000_000, 1_000_000_000, 42_000_000_000, False, "workload_body_invalid"),
            "TIMEOUT",
        )
        self.assertEqual(
            kv.classify_arm_status("zero_raw_cubic", "C5_NATIVE_CANDIDATE samples=251", 28_000_000_000, 1_000_000_000, 26_000_000_000, False, "0% capacity screen below 85 Mbps or invalid window"),
            "COMPLETED",
        )
        self.assertEqual(
            kv.classify_arm_status("zero_raw_cubic", "C5_NATIVE_CANDIDATE samples=251", 28_000_000_000, 1_000_000_000, 26_000_000_000, False, "configured_zero_loss_but_qdisc_dropped"),
            "COMPLETED",
        )
        self.assertEqual(
            kv.classify_arm_status("zero_raw_cubic", "socket error", 28_000_000_000, 1_000_000_000, 26_000_000_000, False, "configured_zero_loss_but_qdisc_dropped"),
            "IO_ERROR",
        )
        self.assertEqual(
            kv.classify_arm_status("zero_raw_cubic", "BELOW_85", 28_000_000_000, 1_000_000_000, 26_000_000_000, False, "workload_body_invalid"),
            "COMPLETED",
        )
        self.assertEqual(
            kv.classify_arm_status("burst20exp_split_bbr", "TCP terminated before FIN", 37_000_000_000, 1_000_000_000, 35_000_000_000, False, "workload_body_invalid"),
            "IO_ERROR",
        )
        self.assertEqual(
            kv.classify_arm_status("loss5_split_bbr", "", 40_000_000_000, 20_000_000_000, 25_000_000_001, False, "workload_body_invalid"),
            "TIMEOUT",
        )
        self.assertEqual(
            kv.classify_arm_status("zero_raw_cubic", "C5_NATIVE_CANDIDATE samples=251", 28_000_000_000, 1_000_000_000, 26_000_000_000, False, "missing_drain_summary"),
            "IO_ERROR",
        )
        rec = kv.parse_arm_json(
            "zero_raw_cubic",
            36053030,
            80_500_000,
            1_000_000_000,
            26_000_000_000,
            27_500_000_000,
            "C5_VETH_WINDOW tick=0 t_ns=0 submitted=0 verified=0\n"
            "drain submitted=100 verified=100 paths=[[1, 2, 0, 0], [3, 4, 0, 0]]\n",
            [],
            "COMPLETED",
        )
        self.assertEqual(rec["work_elapsed_ns"], 26_000_000_000)
        self.assertEqual(rec["controller_elapsed_ns"], 27_500_000_000)
        self.assertEqual(rec["quic_lost"], [0, 0])
        self.assertEqual(rec["status"], "COMPLETED")

    def test_reconcile_zero_preserves_ledgers_on_drop_failure(self) -> None:
        cases = (
            ("zero_raw_cubic", 1, 0, 0),
            ("loss15_split_bbr", 0, 1, 1),
        )
        for mode, drops0, drops1, bad_dir in cases:
            tx0, del0 = 100, 100 - drops0
            tx1, del1 = 50, 50 - drops1
            ticks = make_ticks(159_375_000)
            final_v = ticks[-1][3]
            out = "\n".join(
                [
                    f"C5_VETH_UDP side=0 sent_packets={tx0} sent_bytes={tx0 * 1000} recv_packets={del1} recv_bytes={del1 * 1000} invalid=0",
                    f"C5_VETH_UDP side=1 sent_packets={tx1} sent_bytes={tx1 * 1000} recv_packets={del0} recv_bytes={del0 * 1000} invalid=0",
                    "C5_NATIVE_CANDIDATE samples=251",
                    *[f"C5_VETH_WINDOW tick={t[0]} t_ns={t[1]} submitted={t[2]} verified={t[3]}" for t in ticks],
                    f"drain submitted={final_v} verified={final_v} paths=[[0, 0, 0, 0], [0, 0, 0, 0]]",
                ]
            )
            rows0 = [
                {"packets": 0, "bytes": 0, "drops": 0, "qlen": 0, "backlog": 0, "options": "opt"},
                {"packets": 0, "bytes": 0, "drops": 0, "qlen": 0, "backlog": 0, "options": "opt"},
            ]
            rows1 = [
                {"packets": del0, "bytes": del0 * 1042, "drops": drops0, "qlen": 0, "backlog": 0, "options": "opt"},
                {"packets": del1, "bytes": del1 * 1042, "drops": drops1, "qlen": 0, "backlog": 0, "options": "opt"},
            ]
            state: dict[str, object] = {"output": out, "ledgers": None}
            with self.assertRaises(RuntimeError) as ctx:
                kv.reconcile_zero(mode, out, rows0, rows1, state=state)
            self.assertEqual(str(ctx.exception), "configured_zero_loss_but_qdisc_dropped")
            ledgers = state["ledgers"]
            self.assertIsInstance(ledgers, list)
            assert isinstance(ledgers, list)
            self.assertEqual(len(ledgers), 2)
            status = kv.classify_arm_status(
                mode, out, 28_000_000_000, 1_000_000_000, 26_000_000_000, False, str(ctx.exception)
            )
            self.assertEqual(status, "COMPLETED")
            rec = kv.parse_arm_json(
                mode, 36053030, 80_500_000, 1_000_000_000, 26_000_000_000, 28_000_000_000, out, ledgers, status
            )
            fails: list[str] = []
            invalids: list[str] = []
            ok, a_fail, a_inv, _, _ = ev._check_arm_metrics(rec, "linux_veth", fails, invalids)
            self.assertFalse(ok)
            self.assertTrue(a_fail)
            self.assertFalse(a_inv)
            self.assertEqual(invalids, [])
            self.assertTrue(any(f"dir {bad_dir}: unexpected tc_drop=1" in f for f in fails))

    def test_high_loss_floor_applies_to_split_bbr_only_cubic_strictly_faster(self) -> None:
        # Realistic RFC 9438 / Mathis CUBIC throughput (~0.33 Mbps vs ~0.18 Mbps) passes high-loss pairs.
        meta, rows = make_native_dataset()
        for r in rows:
            if r["profile"] in ("loss15", "loss25j5", "loss25", "burst20", "burst20exp"):
                if r["arm"] == "raw_cubic":
                    wb = 337_500  # 0.18 Mbps over 15 s
                elif r["arm"] == "split_cubic":
                    wb = 620_000  # ~0.33 Mbps over 15 s
                else:
                    continue
                ticks = make_ticks(wb)
                r["ticks"] = ticks
                r["final_submitted"] = ticks[-1][3]
                r["final_verified"] = ticks[-1][3]
        res = run(meta, rows)
        self.assertEqual(res["status"], "REVIEW_REQUIRED")
        self.assertEqual(res["exit_code"], 0)
        rc_sc = [p for p in res["pairs"] if p["pair"] == "matched_rc_sc" and p["profile"] != "loss5"]
        self.assertTrue(rc_sc)
        for p in rc_sc:
            self.assertEqual(p["floor_bps"], 0)
            self.assertEqual(p["minimum"], "N/A")
            self.assertEqual(p["strictly_faster"], "PASS")
            self.assertEqual(p["decision"], "PASS")

        # Tied or slower split_cubic vs raw_cubic on loss15 still fails.
        for bad_wb in (337_500, 337_499):
            meta, rows = make_native_dataset()
            rc = next(r for r in rows if r["seed"] == 36053030 and r["profile"] == "loss15" and r["arm"] == "raw_cubic")
            sc = next(r for r in rows if r["seed"] == 36053030 and r["profile"] == "loss15" and r["arm"] == "split_cubic")
            t_rc = make_ticks(337_500)
            t_sc = make_ticks(bad_wb)
            rc["ticks"], rc["final_submitted"], rc["final_verified"] = t_rc, t_rc[-1][3], t_rc[-1][3]
            sc["ticks"], sc["final_submitted"], sc["final_verified"] = t_sc, t_sc[-1][3], t_sc[-1][3]
            res = run(meta, rows)
            self.assertEqual(res["status"], "FAIL")
            self.assertTrue(any("not strictly faster" in f for f in res["fails"]))

        # split_bbr 1 byte below 40 Mbps (loss15) or 20 Mbps (loss25) still fails.
        for prof, wb in (("loss15", 74_999_999), ("loss25", 37_499_999)):
            meta, rows = make_native_dataset()
            sb = next(r for r in rows if r["seed"] == 36053030 and r["profile"] == prof and r["arm"] == "split_bbr")
            t_sb = make_ticks(wb)
            sb["ticks"], sb["final_submitted"], sb["final_verified"] = t_sb, t_sb[-1][3], t_sb[-1][3]
            res = run(meta, rows)
            self.assertEqual(res["status"], "FAIL")
            self.assertTrue(any("split below floor" in f for f in res["fails"]))


if __name__ == "__main__":
    unittest.main()

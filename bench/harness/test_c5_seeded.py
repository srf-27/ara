"""Offline tests of the seeded C5 qdisc lifecycle, no socket or tc operations."""
import io
import json
import runpy
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

import calibrate_c5_native as q


def opts(seed=21):
    return {
        "seed": seed,
        "limit": 1000,
        "delay": {"delay": 0.04, "jitter": 0, "correlation": 0},
        "rate": {"rate": 12500000, "packetoverhead": 0, "cellsize": 0, "celloverhead": 0},
    }


def rows(**changes):
    return [{**dict.fromkeys(q.COUNTERS + q.QUEUE, 0), "options": opts(seed), **changes}
            for seed in (21, 22)]


class SeededQdiscTests(unittest.TestCase):
    def test_profiles_keep_native_rate_and_directional_rules(self):
        for name, loss, jitter in ((q.ZERO_MATCH, 0, 0), (q.PROFILE, 15, 5),
                                    ("loss-25-80ms-100m", 25, 10)):
            fwd, rev = q.loss_profiles(name)
            self.assertEqual((fwd["delay_ms"], fwd["rate_mbit"], fwd["loss_pct"], fwd["jitter_ms"]),
                             (40, 100, loss, jitter))
            self.assertEqual((rev["delay_ms"], rev["rate_mbit"], rev["loss_pct"], rev["jitter_ms"]),
                             (40, 100, 0, 0))
        baseline, _ = q.loss_profiles("baseline-clean")
        self.assertEqual((baseline["delay_ms"], baseline["rate_mbit"]), (5, 1000))

    def test_readback_rejects_seed_loss_or_extra_shaping(self):
        clean, _ = q.loss_profiles(q.ZERO_MATCH)
        q._verify_options(opts(), clean, 21)
        for bad in (opts(22), opts() | {"limit": 4096},
                    opts() | {"loss-random": {"loss": 0.15, "correlation": 0}},
                    opts() | {"duplicate": 0.01}):
            with self.assertRaisesRegex(RuntimeError, "seed/options readback"):
                q._verify_options(bad, clean, 21)

    def test_forward_drops_do_not_hide_missing_return_packets(self):
        script = Path(__file__).resolve().parents[1] / "proxy/c5_lab/kernel_veth.py"
        reconcile = runpy.run_path(str(script))["reconcile_zero"]
        after = rows(packets=1, bytes=52)
        after[0]["drops"] = 1
        for received, reason in ((1, "configured_zero_loss_but_qdisc_dropped"),
                                 (0, "udp_qdisc_conservation_failed")):
            output = (f"C5_VETH_UDP side=0 sent_packets=2 sent_bytes=20 recv_packets={received} "
                      f"recv_bytes={received * 10} invalid=0\n"
                      "C5_VETH_UDP side=1 sent_packets=1 sent_bytes=10 recv_packets=1 recv_bytes=10 invalid=0")
            with redirect_stdout(io.StringIO()), self.assertRaisesRegex(RuntimeError, reason):
                reconcile("zero_raw_cubic", output, rows(), after)
            with redirect_stdout(io.StringIO()) as log:
                if received:
                    reconcile("zero_direct_cubic", output, rows(), after)
                    self.assertIn("zero_loss_compatible=false", log.getvalue())
                else:
                    with self.assertRaisesRegex(RuntimeError, reason):
                        reconcile("zero_direct_cubic", output, rows(), after)
        # Lossy native arms allow conserved forward drops but still reject reverse drops.
        output_conserved = ("C5_VETH_UDP side=0 sent_packets=2 sent_bytes=20 recv_packets=1 "
                            "recv_bytes=10 invalid=0\n"
                            "C5_VETH_UDP side=1 sent_packets=1 sent_bytes=10 recv_packets=1 recv_bytes=10 invalid=0")
        for loss_arm in ("loss15_split_bbr", "loss25_split_bbr", "burst20_split_bbr"):
            with redirect_stdout(io.StringIO()):
                reconcile(loss_arm, output_conserved, rows(), after)
        rev_drop = rows(packets=1, bytes=52)
        rev_drop[1]["drops"] = 1
        output_rev_drop = ("C5_VETH_UDP side=0 sent_packets=1 sent_bytes=10 recv_packets=1 "
                           "recv_bytes=10 invalid=0\n"
                           "C5_VETH_UDP side=1 sent_packets=2 sent_bytes=20 recv_packets=1 recv_bytes=10 invalid=0")
        for loss_arm in ("loss15_split_bbr", "burst20_split_bbr"):
            with redirect_stdout(io.StringIO()), self.assertRaisesRegex(
                    RuntimeError, "configured_zero_loss_but_qdisc_dropped"):
                reconcile(loss_arm, output_rev_drop, rows(), rev_drop)

    def test_direct_diagnostic_requires_both_ends_and_matching_bytes(self):
        script = Path(__file__).resolve().parents[1] / "proxy/c5_lab/kernel_veth.py"
        check = runpy.run_path(str(script))["check_direct"]
        body = "C5_DIRECT_BODY samples=251 echo_ns=80000000 windows=true warm_ns=15000000000\n"
        client = "C5_DIRECT_CLIENT forward_sent=50 reply_verified=10 both_fin=true\n"
        server = "C5_DIRECT_SERVER forward_verified=50 reply_sent=10 both_fin=true\n"
        check(body + client + server)
        for wrong in (client, server.replace("50", "51"), server.replace("10", "11")):
            with self.assertRaisesRegex(RuntimeError, "bilateral FIN"):
                check(body + client + wrong)

    def arm(self):
        return q._SeededArm([], q.loss_profiles(q.ZERO_MATCH), (21, 22))

    def test_readback_before_after_do_not_own_or_generate_traffic(self):
        both_after = rows(packets=11, bytes=418, drops=2)
        with patch.object(q, "_require_owned"), patch.object(q, "snapshot",
                                                           side_effect=[rows(), rows(), both_after]):
            arm = self.arm()
            self.assertEqual(arm.before(), rows())
            self.assertEqual(arm.after(), both_after)
            self.assertEqual(arm.phase, "complete")

    def test_workload_cannot_inherit_existing_traffic_or_backlog(self):
        with patch.object(q, "_require_owned"), patch.object(q, "snapshot",
                                                           side_effect=[rows(), rows(packets=1)]):
            with self.assertRaisesRegex(RuntimeError, "traffic before"):
                self.arm().before()
        with patch.object(q, "_require_owned"), patch.object(q, "snapshot",
                                                           side_effect=[rows(), rows(), rows(qlen=1)]):
            arm = self.arm()
            arm.before()
            with self.assertRaisesRegex(RuntimeError, "not drained"):
                arm.after()

    def test_residual_qdisc_rejected_even_if_counters_are_zero(self):
        legs = [(["nsenter", "-t", "10", "-n", "--"], q.CLIENT)]
        old = rows()[0] | {"kind": "netem", "handle": q.run_matrix.ARA_NETEM_HANDLE, "root": True}
        with patch.object(q, "command", return_value=json.dumps([old])) as command:
            with self.assertRaisesRegex(RuntimeError, "refusing residual"):
                q._require_clean(legs)
            command.assert_called_once_with(*legs[0][0], "tc", "-j", "-s", "qdisc", "show", "dev", q.CLIENT[0])

    def test_partial_install_clears_only_the_owned_successful_leg(self):
        legs = [(["nsenter", "-t", "10", "-n", "--"], q.CLIENT),
                (["nsenter", "-t", "11", "-n", "--"], q.SERVER)]
        with patch.object(q, "_require_owned"), patch.object(q, "_require_clean"), redirect_stdout(io.StringIO()):
            with patch.object(q, "command", side_effect=["", RuntimeError("seed unsupported"), ""]) as tc:
                with self.assertRaisesRegex(RuntimeError, "seed unsupported"):
                    with q.seeded_arm(legs, q.PROFILE, 21):
                        self.fail("second install was refused")
            self.assertEqual(tc.call_args_list[0].args[-4:], ("limit", "1000", "seed", "21"))
            self.assertEqual(tc.call_args_list[1].args[-2:], ("seed", "22"))
            self.assertEqual(tc.call_args_list[2].args[-3:], ("clear", "--iface", q.CLIENT[0]))

    def test_unowned_or_invalid_seed_refuses_before_any_tc_changes(self):
        with patch.object(q, "command") as tc:
            with self.assertRaisesRegex(RuntimeError, "live private_veth"):
                with q.seeded_arm([], q.PROFILE, 21):
                    self.fail("unowned topology accepted")
            with patch.object(q, "_require_owned"):
                for seed in (True, -1, 0, (1 << 64) - 1, 1 << 64):
                    with self.assertRaisesRegex(RuntimeError, "invalid two-direction"):
                        with q.seeded_arm([], q.PROFILE, seed):
                            self.fail("invalid seed accepted")
            tc.assert_not_called()

    def test_executed_test_check_rejects_filtered_zero_run(self):
        script = Path(__file__).resolve().parents[1] / "proxy/c5_lab/kernel_veth.py"
        check = runpy.run_path(str(script))["check_executed_test"]
        ok = ("test c5_lab::veth::zero_direct_cubic_pacing ... ok\n"
              "test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 93 filtered out\n")
        check("zero_direct_cubic_pacing", ok)
        for bad in (
            "test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 94 filtered out\n",
            "test c5_lab::veth::zero_direct_cubic ... ok\n"
            "test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 93 filtered out\n",
        ):
            with self.assertRaisesRegex(RuntimeError, "expected_test_not_executed"):
                check("zero_direct_cubic_pacing", bad)

    def test_verify_pacing_trace_checks_completeness_and_qdisc_brackets(self):
        script = Path(__file__).resolve().parents[1] / "proxy/c5_lab/kernel_veth.py"
        verify = runpy.run_path(str(script))["verify_pacing_trace"]
        tx_rows = [
            f"C5_NATIVE_TX mono_ns={(1000 + tick * 100) * 1_000_000} tick={tick} side=0 "
            f"udp_packets={tick * 10} udp_bytes={tick * 12_000} pacing_bps=none "
            "cwnd_bytes=1200000 srtt_us=85000\n"
            for tick in range(251)
        ]
        # Bracket before tick=0, one sample inside every 100 ms window, and one after tick=250.
        qdisc_rows = [
            "C5_NATIVE_QDISC query_start_ns=990000000 query_end_ns=992000000 qlen=0 drops=0 dequeued=0\n"
        ]
        for tick in range(250):
            s = (1000 + tick * 100 + 50) * 1_000_000
            qdisc_rows.append(
                f"C5_NATIVE_QDISC query_start_ns={s} query_end_ns={s + 1_000_000} "
                f"qlen=10 drops={1 if tick >= 8 else 0} dequeued={(tick + 1) * 10}\n"
            )
        qdisc_rows.append(
            "C5_NATIVE_QDISC query_start_ns=26010000000 query_end_ns=26012000000 "
            "qlen=0 drops=1 dequeued=2510\n"
        )
        direct_rows = [
            f"C5_DIRECT_WINDOW tick={tick} t_ns={tick * 100_000_000} submitted={tick * 10000} "
            f"verified={tick * 9000} cwnd=1200000 srtt_us=85000 lost={int(tick >= 9)}\n"
            for tick in range(251)
        ]
        tx_text = "".join(tx_rows + direct_rows)
        qdisc_text = "".join(qdisc_rows)
        with redirect_stdout(io.StringIO()) as out:
            verify("zero_direct_cubic", tx_text, qdisc_text)
        self.assertIn("C5_NATIVE_PACING_VERIFIED mode=zero_direct_cubic tx_ticks=251 windows=250",
                      out.getvalue())
        self.assertIn("diagnostic_only=true gate=NOT_EVALUATED", out.getvalue())

        with self.assertRaisesRegex(RuntimeError, "incomplete_pacing_tx_ticks"):
            verify("zero_direct_cubic", "".join(tx_rows[:-1] + direct_rows), qdisc_text)
        with self.assertRaisesRegex(RuntimeError, "qdisc_samples_did_not_bracket_tx_window"):
            verify("zero_direct_cubic", tx_text, "".join(qdisc_rows[1:]))
        with self.assertRaisesRegex(RuntimeError, "qdisc_samples_did_not_bracket_tx_window"):
            verify("zero_direct_cubic", tx_text, "".join(qdisc_rows[:-1]))
        for tick in (8, 150):
            with self.subTest(missing_qdisc=tick), self.assertRaisesRegex(RuntimeError, "missing_qdisc_samples"):
                verify("zero_direct_cubic", tx_text, qdisc_text.replace(qdisc_rows[tick + 1], ""))
        for bad in (tx_text.replace(direct_rows[9], ""), tx_text.replace(direct_rows[8], direct_rows[9]),
                    tx_text.replace(direct_rows[10], direct_rows[10].replace("lost=1", "lost=0"))):
            with self.assertRaisesRegex(RuntimeError, "invalid_direct_windows"):
                verify("zero_direct_cubic", bad, qdisc_text)
        # Non-monotonic drop counter must still fail via analyze_c5_pacing.
        reset_drop = qdisc_text.replace("drops=1 dequeued=2510", "drops=0 dequeued=2510")
        with self.assertRaisesRegex(RuntimeError, "invalid_pacing_trace"):
            verify("zero_direct_cubic", tx_text, reset_drop)

        # Raw and Split CUBIC diagnostics also require full 250-window qdisc coverage.
        tx_only = "".join(tx_rows)
        for mode in ("zero_raw_cubic", "zero_split_cubic"):
            with redirect_stdout(io.StringIO()) as out:
                verify(mode, tx_only, qdisc_text)
            self.assertIn(f"C5_NATIVE_PACING_VERIFIED mode={mode} tx_ticks=251 windows=250",
                          out.getvalue())
            with self.subTest(mode=mode), self.assertRaisesRegex(RuntimeError, "missing_qdisc_samples"):
                verify(mode, tx_only, qdisc_text.replace(qdisc_rows[9], ""))
        for mode in ("zero_raw_bbr", "zero_split_bbr"):
            with redirect_stdout(io.StringIO()) as out:
                verify(mode, tx_only, qdisc_text)
            self.assertIn(f"C5_NATIVE_PACING_VERIFIED mode={mode} tx_ticks=251 windows=250",
                          out.getvalue())

    def test_burst_profile_and_cli_seed_parsing(self):
        fwd, rev = q.loss_profiles("burst-gemodel-20")
        self.assertEqual((fwd["delay_ms"], fwd["rate_mbit"], fwd["loss_pct"], fwd["jitter_ms"]),
                         (40, 100, 0.0, 10))
        self.assertIsNotNone(fwd["burst_gemodel"])
        self.assertEqual((rev["delay_ms"], rev["rate_mbit"], rev["loss_pct"], rev["jitter_ms"],
                          rev["burst_gemodel"]), (40, 100, 0, 0, None))
        for name, loss, jitter in (("loss-5-80ms-100m", 5.0, 5), ("loss-25-j5-80ms-100m", 25.0, 5)):
            nf, nr = q.loss_profiles(name)
            self.assertEqual((nf["delay_ms"], nf["rate_mbit"], nf["loss_pct"], nf["jitter_ms"]),
                             (40, 100, loss, jitter))
            self.assertEqual((nr["loss_pct"], nr["jitter_ms"]), (0, 0))
        bf, br = q.loss_profiles("burst-gemodel-20-expected")
        self.assertEqual(bf["burst_gemodel"],
                         {"p_pct": 5.0, "r_pct": 20.0, "one_minus_h_pct": 99.6, "one_minus_k_pct": 0.1})
        self.assertIsNone(br["burst_gemodel"])
        script = Path(__file__).resolve().parents[1] / "proxy/c5_lab/kernel_veth.py"
        mod = runpy.run_path(str(script))
        parse_cli = mod["parse_cli"]
        self.assertEqual(parse_cli(["kernel_veth.py", "/bin/x", "loss15_split_bbr"]),
                         ("/bin/x", "loss15_split_bbr", None, 36053030))
        self.assertEqual(parse_cli(["kernel_veth.py", "/bin/x", "loss5_raw_cubic"]),
                         ("/bin/x", "loss5_raw_cubic", None, 36053030))
        self.assertEqual(parse_cli(["kernel_veth.py", "/bin/x", "loss25j5_split_cubic"]),
                         ("/bin/x", "loss25j5_split_cubic", None, 36053030))
        self.assertEqual(parse_cli(["kernel_veth.py", "/bin/x", "burst20exp_split_bbr"]),
                         ("/bin/x", "burst20exp_split_bbr", None, 36053030))
        self.assertEqual(parse_cli(["kernel_veth.py", "/bin/x", "burst20_split_bbr", "--seed", "36053031"]),
                         ("/bin/x", "burst20_split_bbr", None, 36053031))
        self.assertEqual(parse_cli(["kernel_veth.py", "/bin/x", "zero_split_bbr", "--trace-pacing-adaptive", "--seed", "36053032"]),
                         ("/bin/x", "zero_split_bbr", "--trace-pacing-adaptive", 36053032))
        for bad_argv in (
            ["kernel_veth.py", "/bin/x", "burst20_split_bbr", "--seed"],
            ["kernel_veth.py", "/bin/x", "burst20_split_bbr", "--seed", "0"],
            ["kernel_veth.py", "/bin/x", "burst20_split_bbr", "--seed", "-1"],
            ["kernel_veth.py", "/bin/x", "burst20_split_bbr", "--seed", str((1 << 64) - 1)],
            ["kernel_veth.py", "/bin/x", "burst20_split_bbr", "--seed", "abc"],
            ["kernel_veth.py", "/bin/x", "burst20_split_bbr", "--seed", "1", "--seed", "2"],
            ["kernel_veth.py", "/bin/x", "unknown_mode"],
            ["kernel_veth.py", "/bin/x", "burst20_split_bbr", "--trace-pacing"],
        ):
            with self.subTest(argv=bad_argv), self.assertRaises(ValueError):
                parse_cli(bad_argv)


if __name__ == "__main__":
    unittest.main()

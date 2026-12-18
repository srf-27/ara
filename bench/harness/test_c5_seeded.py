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


if __name__ == "__main__":
    unittest.main()

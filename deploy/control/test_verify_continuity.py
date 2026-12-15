"""Pure synthetic examples only. No service activation, credentials or connections."""
import io
import json
import unittest
from unittest.mock import patch

import verify_continuity as check


def trace():
    # Business sender is TLS server here; do not infer direction from TLS roles.
    sender, receiver = "11" * 32, "22" * 32
    context = "01" + "33" * 48 + receiver + "44" * 8 + sender + "55" * 8
    common = {"observer_run": "ab" * 16, "complete": True}
    states = ("running", "stop_requested", "exited", "restart_requested", "recovered")
    control = dict(common, service="ara-control-a", events=[
        dict(instance="ee" * 32, state=state, ns=[t, t + 1])
        for state, t in zip(states, (0, 10, 20, 40, 50))
    ])

    def station(peer, connection, delay):
        return dict(common, peer=peer, packets=[
            dict(verified_context=context, connection=connection, flow=7, seq=i, size=64,
                 sha256=f"{i:02x}" * 32, ns=[t + delay, t + delay + 1])
            for i, t in enumerate((3, 12, 25, 52), 8)
        ])

    return dict(source="synthetic", clock="observer-monotonic-ns", first_seq=8, count=4,
                control=control, sender=station(sender, "66" * 16, 0),
                receiver=station(receiver, "77" * 16, 3))


def report(doc):
    return check.verify(json.dumps(doc).encode())


class Correlation(unittest.TestCase):
    def invalid(self, doc):
        self.assertEqual(report(doc)["status"], "INVALID")

    def test_limits_of_success(self):
        doc = trace()
        result = report(doc)
        self.assertEqual(result, dict(scope="offline correlation only", ha="NOT_RUN",
                                      provenance="UNVERIFIED", status="SYNTHETIC_FIXTURE_VALID",
                                      before=1, during=1, after=1, boundary=1,
                                      max_receive_gap_upper_ns=28))
        doc["source"] = "capture"
        self.assertEqual(report(doc), dict(result, status="EVIDENCE_VALID"))

    def test_no_implicit_input_or_prompt(self):
        self.assertEqual(check.verify(b"")["status"], "NOT_RUN")
        with patch("sys.stdin", None), patch("sys.stdout", new_callable=io.StringIO) as out:
            self.assertEqual(check.main([]), 2)
            self.assertEqual(json.loads(out.getvalue())["status"], "NOT_RUN")

    def test_bad_json_duplicate_keys_and_size_limit(self):
        raw = json.dumps(trace()).encode()
        for data in (b"\xff", b"[" * 2000, b"null", b"{}", b'{"source":"capture",' + raw[1:],
                     raw + b" " * check.MAX_INPUT, b'{"secret":"never-echo-this"}'):
            result = check.verify(data)
            self.assertEqual(result["status"], "INVALID")
            self.assertNotIn("never-echo-this", str(result))

    def test_stop_request_or_ready_alone_is_not_an_outage(self):
        for i in range(5):
            doc = trace()
            del doc["control"]["events"][i]
            self.invalid(doc)
        for change in (dict(instance="99" * 32), dict(state="running"), dict(ns=[11, 20]),
                       dict(ns=[24, 25]), dict(ns=[10, 9]), dict(ns=[False, 21])):
            doc = trace()
            doc["control"]["events"][2].update(change)
            self.invalid(doc)

    def test_database_failover_and_unplanned_restart_are_out_of_scope(self):
        doc = trace()
        doc["control"]["service"] = "patroni-pg-a"
        self.invalid(doc)
        doc = trace()
        events = doc["control"]["events"]
        events.insert(3, dict(events[0], ns=[22, 23]))
        self.invalid(doc)

    def test_fault_overlap_must_be_certain_for_both_events(self):
        for side, i, times in (("sender", 0, [1, 3]), ("receiver", 0, [6, 10]),
                               ("receiver", 2, [28, 40]), ("sender", 3, [51, 52]),
                               ("receiver", 2, [26, 28]), ("sender", 2, [21, 25])):
            doc = trace()
            doc[side]["packets"][i]["ns"] = times
            self.invalid(doc)

    def test_capture_must_be_complete_and_comparable(self):
        for name in ("sender", "receiver", "control"):
            for update in (dict(complete=1), dict(complete=False), dict(observer_run="10" * 16)):
                doc = trace()
                doc[name].update(update)
                self.invalid(doc)
        for patch_doc in (dict(clock="local"), dict(first_seq=-1), dict(count=3),
                          dict(count=0), dict(source="verified"), dict(ha="PASS")):
            self.invalid(dict(trace(), **patch_doc))

    def test_reject_self_delivery_rebind_or_silent_connection_replacement(self):
        doc = trace()
        doc["receiver"]["peer"] = doc["sender"]["peer"]
        self.invalid(doc)
        for update in (dict(peer="ff" * 32), dict(peer="FF" * 32)):
            doc = trace()
            doc["receiver"].update(update)
            self.invalid(doc)
        for side in ("sender", "receiver"):
            for key in ("connection", "verified_context"):
                doc = trace()
                pkt = doc[side]["packets"][2]
                pkt[key] = pkt[key][:-2] + "fe"
                self.invalid(doc)
        for offset in (0, 17, 49, 89):
            doc = trace()
            for side in ("sender", "receiver"):
                pkt = doc[side]["packets"][2]
                ctx = pkt["verified_context"]
                pkt["verified_context"] = ctx[:offset * 2] + "fe" + ctx[offset * 2 + 2:]
            self.invalid(doc)

    def test_packet_accounting_reorder_loss_duplicate_and_replay(self):
        for side in ("sender", "receiver"):
            doc = trace()
            pkt = doc[side]["packets"]
            pkt[1], pkt[2] = pkt[2], pkt[1]
            self.invalid(doc)
            doc = trace()
            doc[side]["packets"][1] = doc[side]["packets"][0].copy()
            self.invalid(doc)
            doc = trace()
            doc[side]["packets"].pop()
            self.invalid(doc)
        for update in (dict(seq=8), dict(seq=True), dict(flow=8), dict(size=0),
                       dict(size=65), dict(size=1 << 16), dict(sha256="f0" * 32)):
            doc = trace()
            doc["receiver"]["packets"][1].update(update)
            self.invalid(doc)
        doc = trace()
        for side in ("sender", "receiver"):
            rows = doc[side]["packets"]
            rows[1]["sha256"] = rows[0]["sha256"]
        self.invalid(doc)

    def test_sequence_crosses_signed_range_but_never_wraps(self):
        doc = trace()
        doc["first_seq"] = (1 << 64) - doc["count"]
        for side in ("sender", "receiver"):
            for i, pkt in enumerate(doc[side]["packets"], doc["first_seq"]):
                pkt["seq"] = i
        self.assertEqual(report(doc)["status"], "SYNTHETIC_FIXTURE_VALID")
        doc["first_seq"] += 1
        self.invalid(doc)


if __name__ == "__main__":
    unittest.main()

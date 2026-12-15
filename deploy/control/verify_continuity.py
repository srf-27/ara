"""Offline correlation only: python -I -B verify_continuity.py --stdin < report.json

The test fixture documents this local report format, NOT a wire/capture protocol.
The caller must independently audit provenance, ara-identity verification, the
complete process lifecycle and clock calibration. Each observer_run denotes one
capture on one monotonic clock. ns = inclusive [earliest, latest] event bounds
on that clock, NOT wall times, per-host Instants or log arrival timestamps.

Narrow case: one control container, one unchanged C1 binding, one planned
one-way flow of unique marked IP packets, post-reassembly at the receiver.
verified_context is the public 129-byte BindContext from AuthenticatedPeer,
never key material or confirmation bytes. connection is a capture-local token
for the physical connection at each end. Only correlations are checked: even
consistent records cannot attest to actors, outage, or uninterrupted service.
`complete` covers all planned data and all lifecycle transitions, including
any auto-restart. No timing threshold is applied; inspect the reported gap.
"""
import json
import re
import sys


MAX_INPUT = 1 << 20  # parser resource bound, not a measurement threshold
STATES = ("running", "stop_requested", "exited", "restart_requested", "recovered")


class Invalid(ValueError):
    pass


def require(condition, reason):
    if not condition:
        raise Invalid(reason)


def unique(pairs):
    result = dict(pairs)
    require(len(result) == len(pairs), "duplicate field")
    return result


def integer(token):
    require(len(token) <= 20, "integer out of bounds")
    return int(token)


def fields(obj, names):
    require(type(obj) is dict and obj.keys() == set(names.split()), "unexpected fields")


def uint(value, bits=64):
    require(type(value) is int and 0 <= value < 1 << bits, "invalid integer")
    return value


def identifier(value, size):
    require(isinstance(value, str) and len(value) == 2 * size
            and re.fullmatch("[0-9a-f]+", value) and value.strip("0"), "invalid identifier")
    return bytes.fromhex(value)


def interval(row, previous):
    pair = row["ns"]
    require(type(pair) is list and len(pair) == 2, "missing time bounds")
    first, last = map(uint, pair)
    require(previous < first <= last, "ambiguous or unordered times")
    return first, last


def fault_windows(control):
    rows = control["events"]
    require(type(rows) is list and len(rows) == len(STATES), "incomplete control lifecycle")
    times = []
    for state, row in zip(STATES, rows):
        fields(row, "state instance ns")
        require(row["state"] == state, "wrong lifecycle order")
        identifier(row["instance"], 32)
        require(row["instance"] == rows[0]["instance"], "different control instance")
        times.append(interval(row, times[-1][1] if times else -1))
    # Only count wholly contained pairs. In particular neither down-transition
    # window proves the process was absent: exit must precede send, and
    # delivery must precede the first attempt to restart that same instance.
    running, stop, exited, restart, recovered = times
    return ((running[1], stop[0]), (exited[1], restart[0]), (recovered[1], 1 << 64))


def correlate(doc):
    fields(doc, "source clock first_seq count control sender receiver")
    require(doc["source"] in ("synthetic", "capture"), "unknown source")
    require(doc["clock"] == "observer-monotonic-ns", "unsupported clock")
    control, tx, rx = doc["control"], doc["sender"], doc["receiver"]
    fields(control, "observer_run complete service events")
    require(control["service"] in ("ara-control-a", "ara-control-b"), "wrong fault target")
    for side in tx, rx:
        fields(side, "observer_run complete peer packets")
    identifier(control["observer_run"], 16)
    for stream in control, tx, rx:
        require(stream["complete"] is True and stream["observer_run"] == control["observer_run"],
                "incomplete or mixed capture")

    windows = fault_windows(control)
    first, count = uint(doc["first_seq"]), uint(doc["count"])
    require(count and first + count <= 1 << 64, "invalid sequence plan")
    peers = {identifier(side["peer"], 32) for side in (tx, rx)}
    require(len(peers) == 2, "self delivery")
    for side in tx, rx:
        require(type(side["packets"]) is list and len(side["packets"]) == count,
                "incomplete packet capture")

    totals = [0, 0, 0]
    last_tx = last_rx = -1
    prev_rx_start = None
    max_gap = 0
    seen = set()
    for seq, (sent, received) in enumerate(zip(tx["packets"], rx["packets"]), first):
        for side, row in ((tx, sent), (rx, received)):
            fields(row, "verified_context connection flow seq size sha256 ns")
            context = identifier(row["verified_context"], 129)
            require(context[0] == 1 and {context[49:81], context[89:121]} == peers,
                    "wrong bind context")
            require(row["verified_context"] == tx["packets"][0]["verified_context"],
                    "binding changed")
            identifier(row["connection"], 16)
            require(row["connection"] == side["packets"][0]["connection"], "connection changed")
            require(uint(row["flow"], 32) == tx["packets"][0]["flow"]
                    and uint(row["seq"]) == seq, "wrong flow or sequence")
            require(uint(row["size"], 16) > 0, "empty packet")
            identifier(row["sha256"], 32)
        require(sent["size"] == received["size"] and sent["sha256"] == received["sha256"],
                "packet mismatch")
        require(sent["sha256"] not in seen, "reused probe")
        seen.add(sent["sha256"])
        start, last_tx = interval(sent, last_tx)
        arrival, last_rx = interval(received, last_rx)
        require(last_tx < arrival, "delivery order uncertain")
        if prev_rx_start is not None:
            max_gap = max(max_gap, last_rx - prev_rx_start)
        prev_rx_start = arrival
        for i, (left, right) in enumerate(windows):
            if left < start and last_rx < right:
                totals[i] += 1
    require(all(totals), "missing unambiguous before/during/after delivery")
    return dict(status="SYNTHETIC_FIXTURE_VALID" if doc["source"] == "synthetic" else "EVIDENCE_VALID",
                before=totals[0], during=totals[1], after=totals[2], boundary=count - sum(totals),
                max_receive_gap_upper_ns=max_gap)


def verify(raw):
    result = {"scope": "offline correlation only", "ha": "NOT_RUN", "provenance": "UNVERIFIED"}
    if raw == b"":
        return dict(result, status="NOT_RUN")
    try:
        require(type(raw) is bytes and len(raw) <= MAX_INPUT, "invalid input size")
        doc = json.loads(raw.decode("utf-8"), object_pairs_hook=unique, parse_int=integer)
        return dict(result, **correlate(doc))
    except Invalid as exc:
        return dict(result, status="INVALID", reason=str(exc))
    except (ValueError, RecursionError):
        return dict(result, status="INVALID", reason="invalid JSON")


def main(args):
    if args == ["--stdin"] and sys.stdin is not None:
        try:
            report = verify(sys.stdin.buffer.read(MAX_INPUT + 1))
        except OSError:
            report = dict(verify(b""), status="INVALID", reason="unreadable input")
    else:
        report = verify(b"")
    print(json.dumps(report))
    return {"NOT_RUN": 2, "INVALID": 1}.get(report["status"], 0)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

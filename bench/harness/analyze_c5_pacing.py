"""Join an observed native C5 send trace to read-only qdisc samples from stdin.

Both sources must log Linux CLOCK_MONOTONIC nanoseconds, not elapsed times from
separate process-local origins. Queue read timestamps bracket the kernel sample.
No socket/device I/O, gate decision or QUIC tuning is performed here.
Use --drop-only for non-atomic qdisc dumps; it never estimates ingress.
"""
import argparse
import bisect
import json
import re
import sys

TX = re.compile(
    r"C5_NATIVE_TX mono_ns=(\d{1,20}) tick=(\d{1,4}) side=0 "
    r"udp_packets=(\d{1,20}) udp_bytes=(\d{1,20}) pacing_bps=(none|\d{1,20}) "
    r"cwnd_bytes=(\d{1,20}) srtt_us=(\d{1,20})"
)
QDISC = re.compile(
    r"C5_NATIVE_QDISC query_start_ns=(\d{1,20}) query_end_ns=(\d{1,20}) "
    r"qlen=(\d{1,20}) drops=(\d{1,20})(?: dequeued=(\d{1,20}))?"
)


def parse(lines, *, drop_only=False):
    tx, queue = [], []
    for line in lines:
        if line.startswith("C5_NATIVE_TX "):
            m = TX.fullmatch(line.rstrip("\r\n"))
            if not m or len(tx) >= 2_048:
                raise ValueError("invalid or overlong sender trace")
            tx.append(tuple(None if v == "none" else int(v) for v in m.groups()))
        if line.startswith("C5_NATIVE_QDISC "):
            m = QDISC.fullmatch(line.rstrip("\r\n"))
            if not m or len(queue) >= 25_001:
                raise ValueError("invalid or overlong qdisc trace")
            queue.append(tuple(None if v is None else int(v) for v in m.groups()))
    if len(tx) < 2 or not queue:
        raise ValueError("sender windows and qdisc brackets are both required")
    if any(start <= 0 or end < start for start, end, *_ in queue):
        raise ValueError("invalid qdisc query clock bracket")
    if any(a[1] > b[0] or a[3] > b[3] for a, b in zip(queue, queue[1:])):
        raise ValueError("qdisc queries overlap, go backwards, or reset counters")
    if any((q[4] is None) != (queue[0][4] is None) for q in queue):
        raise ValueError("qdisc dequeue counter only present in part of the trace")
    if queue[0][4] is not None:
        if any(a[4] > b[4] for a, b in zip(queue, queue[1:])):
            raise ValueError("qdisc dequeue counter reset")
        if not drop_only and any(qdisc_ingress(a) > qdisc_ingress(b) for a, b in zip(queue, queue[1:])):
            raise ValueError("qdisc delivery or admission counters reset")
    return tx, queue


def qdisc_ingress(q):
    return q[2] + q[3] + q[4]


def correlate(lines, *, drop_only=False):
    tx, queue = parse(lines, drop_only=drop_only)
    starts = [q[0] for q in queue]
    ends = [q[1] for q in queue]
    for a, b in zip(tx, tx[1:]):
        t0, tick0, p0, b0, pacing0, _, _ = a
        t1, tick1, p1, b1, pacing1, cwnd, srtt = b
        elapsed, sent, data = t1 - t0, p1 - p0, b1 - b0
        if t0 <= 0 or elapsed <= 0 or tick1 != tick0 + 1 or sent < 0 or data < sent or (not sent and data):
            raise ValueError("invalid sender clock, tick, or counters")

        # Inside query brackets give a lower bound without assuming a snapshot
        # happened at the first or last nanosecond of the syscall.
        lo = bisect.bisect_left(starts, t0)
        hi = bisect.bisect_right(ends, t1)
        inside = queue[lo:hi]
        outside_start = bisect.bisect_right(ends, t0) - 1
        outside_end = bisect.bisect_left(starts, t1)

        def bounds(count):
            lower = count(inside[-1]) - count(inside[0]) if inside else None
            upper = (count(queue[outside_end]) - count(queue[outside_start])
                     if outside_start >= 0 and outside_end < len(queue) else None)
            return lower, upper

        lower, upper = bounds(lambda q: q[3])
        # A kernel dump may sample qlen and dequeue/drop counters separately.
        # Do not use even an apparently monotone sum in explicit drop-only mode.
        ingress_lower, ingress_upper = (bounds(qdisc_ingress)
                                        if not drop_only and queue[0][4] is not None else (None, None))

        yield {
            "start_tick": tick0, "end_tick": tick1, "elapsed_ns": elapsed,
            # Quinn reports this offered traffic. A normalized send Ok does
            # not necessarily mean sendmsg succeeded; admission is independent.
            # Fixed untagged IPv4 veth adds 14 Ethernet + 20 IPv4 + 8 UDP bytes.
            "sent_udp_packets": sent, "sent_udp_payload_bytes": data,
            "mean_offered_wire_bps": (data + 42 * sent) * 8_000_000_000 // elapsed,
            "pacing_bps_start": pacing0, "pacing_bps_end": pacing1,
            "cwnd_bytes_end": cwnd, "srtt_us_end": srtt,
            "generic_refill_bps_end": cwnd * 10_000_000 // srtt if srtt else None,
            "drop_lower_bound": lower, "drop_upper_bound": upper,
            "qdisc_ingress_lower_bound": ingress_lower, "qdisc_ingress_upper_bound": ingress_upper,
            "qlen_sample_peak": max((q[2] for q in inside), default=None),
            "qlen_samples": len(inside),
        }


def main():
    args = argparse.ArgumentParser(description=__doc__)
    args.add_argument("--drop-only", action="store_true",
                      help="omit ingress bounds; retain validation of the raw counters")
    drop_only = args.parse_args().drop_only
    try:
        windows = list(correlate(sys.stdin, drop_only=drop_only))
    except ValueError as exc:
        raise SystemExit(f"invalid pacing diagnostic: {exc}") from None
    result = {"scope": "DIAGNOSTIC_ONLY", "windows": windows}
    if drop_only:
        result.update(mode="drop-only", qdisc_ingress_bounds="UNAVAILABLE")
    print(json.dumps(result, separators=(",", ":")))


if __name__ == "__main__":
    main()

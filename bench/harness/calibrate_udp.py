"""S0 UDP echo diagnostics. Never bind a host-facing address or install host filters."""

import argparse
from contextlib import ExitStack
import json
import os
import secrets
import socket
import statistics
import time


COUNT = 40
MS = 1_000_000


def endpoint(address, port):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        if os.name == "nt":
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        sock.settimeout(0.5)
        sock.bind((address, port))
        return sock
    except BaseException:
        sock.close()
        raise


def echo(sender, responder, packet):
    # On Windows before Python 3.13, monotonic_ns can tick only every 15.625 ms.
    start = time.perf_counter_ns()
    sender.send(packet)
    received = responder.recv(len(packet) + 1)
    if received != packet:
        raise ValueError("wrong request")
    responder.send(received)
    reply = sender.recv(len(packet) + 1)
    elapsed = time.perf_counter_ns() - start
    if reply != packet:
        raise ValueError("wrong reply")
    return elapsed


def summarize(samples):
    if len(samples) != COUNT or any(type(n) is not int or n <= 0 for n in samples):
        raise ValueError("expected 40 complete UDP echoes")
    return dict(min_ns=min(samples), mean_ns=statistics.mean(samples),
                max_ns=max(samples), deviation_ns=statistics.pstdev(samples))


def verify(baseline, shaped):
    if len(baseline) != 2 or len(shaped) != 2:
        raise ValueError("both directions required")
    for before, after in zip(baseline, shaped):
        if not (77 * MS <= after <= 83 * MS and 77 * MS <= after - before <= 83 * MS):
            raise ValueError("expected both mean RTT and increase within 80 ±3 ms")


def measure(a, b, phase):
    nonce = secrets.token_bytes(16)
    rows = []
    for direction, (sender, responder) in enumerate(((a, b), (b, a))):
        samples = []
        errors = {}
        for index in range(COUNT):
            try:
                samples.append(echo(sender, responder, nonce + bytes([direction, index])))
            except (OSError, ValueError) as exc:
                samples.append(None)
                errors[index] = str(exc)
        print(json.dumps(dict(phase=phase, source=sender.getsockname(),
                              destination=responder.getsockname(), rtt_ns=samples,
                              errors=errors)), flush=True)
        rows.append(samples)
    summaries = [summarize(samples) for samples in rows]
    print(json.dumps(dict(phase=phase, summaries=summaries)), flush=True)
    return [row["mean_ns"] for row in summaries]


def linux_veth():
    import calibrate_c5_native as native

    with native.private_veth() as (legs, _), ExitStack() as stack:
        # A UDP socket stays in its creation namespace. Restore the controller
        # before touching tc, even when the second bind fails.
        sockets = []
        with open("/proc/self/ns/net", "rb") as controller:
            for prefix, (_, address) in legs:
                with open(f"/proc/{prefix[2]}/ns/net", "rb") as namespace:
                    os.setns(namespace.fileno(), os.CLONE_NEWNET)
                    try:
                        sockets.append(stack.enter_context(endpoint(address, 0)))
                    finally:
                        os.setns(controller.fileno(), os.CLONE_NEWNET)
        a, b = sockets
        a.connect(b.getsockname())
        b.connect(a.getsockname())
        baseline = measure(a, b, "unshaped")
        with native.seeded_arm(legs, native.ZERO_MATCH, 21) as arm:
            arm.before()
            shaped = measure(a, b, native.ZERO_MATCH)
            for row in arm.after():
                # Each leg carries 40 requests and 40 replies.
                if row["packets"] != 2 * COUNT or row["drops"]:
                    raise ValueError("unexpected qdisc counts")
            verify(baseline, shaped)
    print("UDP calibration complete; throughput=NOT_RUN gate=NOT_EVALUATED")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--linux-veth", action="store_true")
    mode.add_argument("--loopback", type=int, metavar="PORT")
    args = parser.parse_args()
    print(json.dumps({"clock": "perf_counter_ns", **vars(time.get_clock_info("perf_counter"))}),
          flush=True)
    if args.linux_veth:
        linux_veth()
    else:
        if not 1024 <= args.loopback <= 65534:
            parser.error("choose two consecutive unprivileged UDP ports")
        with endpoint("127.0.0.1", args.loopback) as a, endpoint("127.0.0.1", args.loopback + 1) as b:
            a.connect(b.getsockname())
            b.connect(a.getsockname())
            measure(a, b, "loopback-observation")
        print("External filter and calibration NOT_EVALUATED")

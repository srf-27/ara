"""Run one 0%-loss C5 smoke over real private veth/netem, not an acceptance arm."""
from contextlib import ExitStack
import json
import os
from pathlib import Path
import re
import socket
import subprocess
import sys
import tempfile
import time

TAG = b"C5_NATIVE_V1"
IPS = ("198.18.42.1", "198.18.42.2")
HERE = Path(__file__).resolve()
ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C"}
DEFAULT_SEED = 36053030
LOSS_PREFIXES = ("loss5_", "loss15_", "loss25j5_", "loss25_", "burst20_", "burst20exp_")
BASE_MODES = {
    "raw", "split",
    "zero_raw_cubic", "zero_split_cubic", "zero_raw_bbr", "zero_split_bbr", "zero_direct_cubic",
    "loss5_raw_cubic", "loss5_split_cubic", "loss5_raw_bbr", "loss5_split_bbr",
    "loss15_raw_cubic", "loss15_split_cubic", "loss15_raw_bbr", "loss15_split_bbr",
    "loss25j5_raw_cubic", "loss25j5_split_cubic", "loss25j5_raw_bbr", "loss25j5_split_bbr",
    "loss25_raw_cubic", "loss25_split_cubic", "loss25_raw_bbr", "loss25_split_bbr",
    "burst20_raw_cubic", "burst20_split_cubic", "burst20_raw_bbr", "burst20_split_bbr",
    "burst20exp_raw_cubic", "burst20exp_split_cubic", "burst20exp_raw_bbr", "burst20exp_split_bbr",
}
DIAGNOSTIC_MODES = {
    ("zero_raw_cubic", "--trace-queue"),
    ("zero_raw_cubic", "--trace-pacing"),
    ("zero_raw_cubic", "--trace-pacing-adaptive"),
    ("zero_split_cubic", "--trace-pacing"),
    ("zero_split_cubic", "--trace-pacing-send-window"),
    ("zero_split_cubic", "--trace-pacing-adaptive"),
    ("zero_raw_bbr", "--trace-pacing-adaptive"),
    ("zero_split_bbr", "--trace-pacing"),
    ("zero_split_bbr", "--trace-pacing-adaptive"),
    ("zero_direct_cubic", "--trace-pacing"),
    ("zero_direct_cubic", "--trace-pacing-window"),
}


def parse_seed(raw):
    if not isinstance(raw, str) or not raw.isascii() or not raw.isdigit():
        raise ValueError(f"invalid_seed: {raw!r}")
    seed = int(raw, 10)
    if not (0 < seed < (1 << 64) - 1):
        raise ValueError(f"seed_out_of_range: {seed}")
    return seed


def parse_cli(argv):
    if len(argv) < 3:
        raise ValueError("usage")
    binary, mode = argv[1], argv[2]
    rest = list(argv[3:])
    seed = DEFAULT_SEED
    seen_seed = False
    flags = []
    i = 0
    while i < len(rest):
        if rest[i] == "--seed":
            if seen_seed or i + 1 >= len(rest):
                raise ValueError("invalid_seed_flag")
            seed = parse_seed(rest[i + 1])
            seen_seed = True
            i += 2
        else:
            flags.append(rest[i])
            i += 1
    if not flags:
        if mode not in BASE_MODES:
            raise ValueError(f"unknown_mode: {mode}")
        flag = None
    elif len(flags) == 1 and (mode, flags[0]) in DIAGNOSTIC_MODES:
        flag = flags[0]
    else:
        raise ValueError(f"invalid_flags: {flags!r}")
    return binary, mode, flag, seed


def require(ok, what):
    if not ok:
        raise RuntimeError(what)


def net():
    return os.stat("/proc/self/ns/net").st_ino


def udp_endpoint(i, outer, prepared):
    require(net() != outer and net() != os.stat("/proc/1/ns/net").st_ino,
            "UDP fixture helper must run in its own isolated veth namespace")
    require(set(n for _, n in socket.if_nameindex()) == {"lo", ("arac5l", "arac5r")[i]},
            "unexpected veth helper interfaces")
    with socket.socket(fileno=0) as chan, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
        fd = os.open("/proc/self/ns/net", os.O_RDONLY | os.O_CLOEXEC)
        try:
            udp.bind((IPS[i], 0))
            udp.setblocking(False)
            if prepared:
                udp.setsockopt(socket.SOL_SOCKET, 33, 2 << 20)  # SO_RCVBUFFORCE on one private socket
                require(udp.getsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF) == 4 << 20,
                        "exact prepared receive capacity required")
            cookie = int.from_bytes(udp.getsockopt(socket.SOL_SOCKET, 71, 8), sys.byteorder)
            socket.send_fds(chan, [f"{net()} {cookie} {os.fstat(udp.fileno()).st_ino}".encode()],
                            [udp.fileno(), fd])
        finally:
            os.close(fd)


def receive_udp(i, prefix, stack, prepared):
    caller, helper = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    with caller, helper:
        caller.settimeout(4)
        result = subprocess.run([*prefix, "/usr/bin/python3", "-I", str(HERE),
                                 "--socket-prepared" if prepared else "--socket", str(i), str(net())],
                                stdin=helper, env=ENV, timeout=4, check=False)
        require(result.returncode == 0, "bringing up a private UDP socket failed")
        ident, fds, flags, _ = socket.recv_fds(caller, 128, 2)
        for fd in fds:
            stack.callback(os.close, fd)
        require(len(fds) == 2 and not flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC), "invalid endpoint receipt")
        words = ident.decode().split()
        require(len(words) == 3, "invalid private UDP socket metadata")
        ns, cookie, ino = map(int, words)
        require(ns == os.fstat(fds[1]).st_ino and ino == os.fstat(fds[0]).st_ino and cookie > 0,
                "endpoints binding to signed receipt differ")
        return words, fds


def reconcile_zero(mode, output, rows0, rows1, state=None):
    records = [tuple(map(int, m)) for m in re.findall(
        r"^C5_VETH_UDP side=(\d+) sent_packets=(\d+) sent_bytes=(\d+) "
        r"recv_packets=(\d+) recv_bytes=(\d+) invalid=(\d+)$", output, re.M)]
    require([r[0] for r in records] == [0, 1], "missing_udp_endpoint_observations")
    require(len(rows0) == len(rows1) == 2, "missing_qdisc_direction")
    reason = None
    direct = mode == "zero_direct_cubic"
    loss_mode = mode.startswith(LOSS_PREFIXES)
    observed_drops = []
    ledger_objs = []
    for i, (before, after) in enumerate(zip(rows0, rows1, strict=True)):
        _, tx, tx_bytes, _, _, invalid = records[i]
        _, _, _, rx, rx_bytes, _ = records[1 - i]
        packets, wire, drops = (after[k] - before[k] for k in ("packets", "bytes", "drops"))
        observed_drops.append(drops)
        settled = not (after["qlen"] or after["backlog"])
        options_unchanged = before["options"] == after["options"]
        conserved = (tx > 0 and drops >= 0 and tx == packets + drops and rx == packets and tx_bytes >= rx_bytes
                     and wire == rx_bytes + 42 * packets and (drops or tx_bytes == rx_bytes))
        if invalid or not settled or not conserved or not options_unchanged:
            reason = verdict = "udp_qdisc_conservation_failed"
        elif drops:
            if loss_mode and i == 0:
                verdict = "VALID"
            else:
                verdict = "configured_zero_loss_but_qdisc_dropped"
                if not direct and reason is None:
                    reason = verdict
        else:
            verdict = "VALID"
        ledger_objs.append({
            "udp_send": tx,
            "tc_delivered": packets,
            "tc_drop": drops,
            "udp_receive": rx,
            "tx_payload_bytes": tx_bytes,
            "wire_bytes": wire,
            "rx_payload_bytes": rx_bytes,
            "invalid": invalid,
            "qlen": after["qlen"],
            "backlog": after["backlog"],
            "options_unchanged": options_unchanged,
        })
        print(f"C5_VETH_LEDGER phase={mode} direction={i} udp_send={tx} tc_delivered={packets} "
              f"tc_drop={drops} udp_receive={rx} tx_payload_bytes={tx_bytes} wire_bytes={wire} "
              f"rx_payload_bytes={rx_bytes} invalid={invalid} qlen={after['qlen']} "
              f"backlog={after['backlog']} conserved={str(bool(conserved)).lower()} verdict={verdict}",
              flush=True)
    if state is not None:
        state["ledgers"] = ledger_objs
    require(reason is None, reason)
    if direct:
        print(f"C5_DIRECT_QDISC direction0_drops={observed_drops[0]} direction1_drops={observed_drops[1]} "
              f"zero_loss_compatible={str(not any(observed_drops)).lower()}", flush=True)
    return ledger_objs


def check_executed_test(test, output):
    require(re.search(rf"^test c5_lab::veth::{re.escape(test)} \.\.\. ok$", output, re.M)
            and re.search(r"^test result: ok\. 1 passed; 0 failed;", output, re.M),
            f"expected_test_not_executed: {test}")


def verify_pacing_trace(mode, tx_output, qdisc_output):
    harness_dir = str(HERE.parents[2] / "harness")
    if harness_dir not in sys.path:
        sys.path.insert(0, harness_dir)
    import analyze_c5_pacing as pacing

    combined = tx_output.splitlines(keepends=True) + qdisc_output.splitlines(keepends=True)
    try:
        tx, queue = pacing.parse(combined, drop_only=True)
        windows = list(pacing.correlate(combined, drop_only=True))
    except ValueError as exc:
        raise RuntimeError(f"invalid_pacing_trace: {exc}") from exc
    require(len(tx) == 251 and tx[0][1] == 0 and tx[-1][1] == 250 and len(windows) == 250,
            "incomplete_pacing_tx_ticks")
    require(queue[0][1] <= tx[0][0] and queue[-1][0] >= tx[-1][0],
            "qdisc_samples_did_not_bracket_tx_window")
    direct = mode == "zero_direct_cubic"
    if direct:
        rows = re.findall(r"^C5_DIRECT_WINDOW tick=(\d+) t_ns=(\d+) submitted=\d+ verified=\d+ "
                          r"cwnd=\d+ srtt_us=\d+ lost=(\d+)$", tx_output, re.M)
        require(len(rows) == len(tx) and all(int(row[0]) == i for i, row in enumerate(rows))
                and all(int(a[1]) < int(b[1]) and int(a[2]) <= int(b[2]) for a, b in zip(rows, rows[1:])),
                "invalid_direct_windows")
    # CUBIC diagnostics need slow-start coverage too. A warm-only trace cannot locate the first drop.
    full_window = mode in {"zero_direct_cubic", "zero_raw_cubic", "zero_split_cubic"}
    require(all(w["qlen_samples"] for w in (windows if full_window else windows[100:])),
            "missing_qdisc_samples")
    warm_samples = sum(w["qlen_samples"] for w in windows[100:])
    print(f"C5_NATIVE_PACING_VERIFIED mode={mode} tx_ticks={len(tx)} windows={len(windows)} "
          f"qdisc_samples={len(queue)} warm_qdisc_samples={warm_samples} "
          "diagnostic_only=true gate=NOT_EVALUATED", flush=True)


def capture(setup, legs, binary, mode, rtt_ns=0, trace_queue=False, trace_pacing=False, window_cap=False, send_window_cap=False, adaptive=False, seed=DEFAULT_SEED, state=None):
    import fcntl

    prepared = mode.startswith(("zero_", *LOSS_PREFIXES))
    profile = ("loss-5-80ms-100m" if mode.startswith("loss5_")
               else "loss-15-80ms-100m" if mode.startswith("loss15_")
               else "loss-25-j5-80ms-100m" if mode.startswith("loss25j5_")
               else "loss-25-80ms-100m" if mode.startswith("loss25_")
               else "burst-gemodel-20-expected" if mode.startswith("burst20exp_")
               else "burst-gemodel-20" if mode.startswith("burst20_")
               else "loss-0-80ms-100m")
    qdisc_output = ""
    with setup.seeded_arm(legs, profile, seed) as qdisc, ExitStack() as descriptors, ExitStack() as diagnostic:
        bundles = [receive_udp(i, prefix, descriptors, prepared)
                   for i, (prefix, _) in enumerate(legs)]
        rows0 = qdisc.before()
        proof = os.memfd_create("ara-c5-namespace", os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING)
        descriptors.callback(os.close, proof)
        words = [TAG.decode(), str(os.stat("/proc/1/ns/net").st_ino), str(net())]
        words += [w for meta, _ in bundles for w in meta]
        words.append(str(rtt_ns))
        os.write(proof, " ".join(words).encode())
        os.lseek(proof, 0, os.SEEK_SET)
        os.fchmod(proof, 0o444)
        fcntl.fcntl(proof, fcntl.F_ADD_SEALS, fcntl.F_SEAL_SEAL | fcntl.F_SEAL_SHRINK
                    | fcntl.F_SEAL_GROW | fcntl.F_SEAL_WRITE)
        test = f"{mode}_smoke" if mode in {"raw", "split"} else mode
        if adaptive:
            test += "_adaptive_pacing"
        elif send_window_cap:
            test += "_send_window_pacing"
        elif window_cap:
            test += "_window_pacing"
        elif trace_pacing:
            test += "_pacing"
        cmd = ["/usr/bin/time", "-f", "C5_VETH_RESOURCE user_s=%U sys_s=%S elapsed_s=%e rss_kib=%M",
               "/usr/bin/setpriv", "--reuid=65534", "--regid=65534", "--clear-groups", "--no-new-privs",
               "--inh-caps=-all", "--ambient-caps=-all", "--bounding-set=-all", "--", binary,
               f"c5_lab::veth::{test}", "--ignored", "--exact", "--nocapture"]
        print(f"C5_VETH_PHASE outer={net()} mode={mode} seed={seed} fixed_local_pair=true "
              f"prepared_buffers={str(prepared).lower()} gate=NOT_EVALUATED", flush=True)
        if trace_queue or trace_pacing:
            for prefix, (dev, _) in legs:
                features = setup.command(*prefix, "ethtool", "-k", dev)
                print(f"C5_NATIVE_OFFLOAD dev={dev}\n{features}", flush=True)
                for flag in ("tcp-segmentation-offload", "generic-segmentation-offload", "generic-receive-offload"):
                    require(re.search(rf"^{flag}: off(?: |$)", features, re.M),
                            f"offload unexpectedly active: {dev} {flag}")
            sampler_log = tempfile.TemporaryFile(mode="w+t", encoding="utf-8") if trace_pacing else None
            if sampler_log is not None:
                diagnostic.callback(sampler_log.close)
            sampler = subprocess.Popen([*legs[0][0], "/usr/bin/python3", "-I",
                                        str(HERE.with_name("queue_c5_native.py")), str(net()),
                                        *(["--pacing"] if trace_pacing else [])],
                                       env=ENV, stdout=sampler_log)
            def stop_sampler():
                nonlocal qdisc_output
                if sampler.poll() is None:
                    sampler.terminate()
                status = sampler.wait(timeout=3)
                if sampler_log is not None:
                    sampler_log.flush()
                    sampler_log.seek(0)
                    qdisc_output = sampler_log.read()
                    if qdisc_output:
                        sys.stdout.write(qdisc_output)
                        sys.stdout.flush()
                require(status == -15, f"unexpected queue sampler exit {status}")
            diagnostic.callback(stop_sampler)
        issuer, receipt = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        with issuer, receipt:
            socket.send_fds(issuer, [TAG], [proof, *(fd for _, fds in bundles for fd in fds)])
            descriptors.close()
            try:
                result = subprocess.run(cmd, env=ENV, stdin=receipt, stdout=subprocess.PIPE,
                                        stderr=subprocess.STDOUT, encoding="utf-8",
                                        timeout=52 if prepared else 30)
            except subprocess.TimeoutExpired as exc:
                if exc.stdout:
                    out = exc.stdout.decode(errors="replace")
                    if state is not None:
                        state["output"] = out
                    print(out, end="", flush=True)
                setup.snapshot(legs, "watchdog-timeout")
                raise
        print(result.stdout, end="", flush=True)
        if state is not None:
            state["output"] = result.stdout
            elapsed_match = re.search(r"^C5_NATIVE_END elapsed_ns=(\d+)", result.stdout, re.M)
            if elapsed_match:
                state["work_elapsed_ns"] = int(elapsed_match[1])
        diagnostic.close()
        rows1 = qdisc.after()
        ledgers = reconcile_zero(mode, result.stdout, rows0, rows1, state=state)
        if state is not None:
            state["ledgers"] = ledgers
        require(result.returncode == 0, "workload_body_invalid")
        check_executed_test(test, result.stdout)
        if trace_pacing:
            verify_pacing_trace(mode, result.stdout, qdisc_output)
        elapsed = re.search(r"^C5_NATIVE_END elapsed_ns=(\d+)", result.stdout, re.M)
        require(elapsed, "missing native arm elapsed")
        return result.stdout, int(elapsed[1]), ledgers


def check_direct(output):
    sent = re.findall(r"^C5_DIRECT_CLIENT forward_sent=(\d+) reply_verified=(\d+) both_fin=true$", output, re.M)
    received = re.findall(r"^C5_DIRECT_SERVER forward_verified=(\d+) reply_sent=(\d+) both_fin=true$", output, re.M)
    require(re.search(r"^C5_DIRECT_BODY samples=251 .* windows=true ", output, re.M)
            and len(sent) == 1 and sent == received and all(map(int, sent[0])),
            "direct control missing workload or matching bilateral FIN evidence")


def parse_arm_json(mode, seed, echo_rtt_ns, echo_elapsed, work_elapsed, ctrl_elapsed, output, ledgers, status):
    prof, arm = mode.split("_", 1)
    ticks = [[int(m[1]), int(m[2]), int(m[3]), int(m[4])] for m in re.finditer(
        r"^C5_VETH_WINDOW tick=(\d+) t_ns=(\d+) submitted=(\d+) verified=(\d+)$", output, re.M)]
    drain = re.search(
        r"^drain submitted=(\d+) verified=(\d+) paths=\[\[\d+, \d+, (\d+),.*?\], \[\d+, \d+, (\d+),",
        output, re.M)
    rec = {
        "kind": "arm",
        "arm_id": f"{seed}-1-{prof}-{arm}",
        "env": "linux_veth",
        "seed": seed,
        "group": 1,
        "profile": prof,
        "arm": arm,
        "status": status,
        "controller_elapsed_ns": ctrl_elapsed,
    }
    if echo_rtt_ns is not None:
        rec["echo_rtt_ns"] = echo_rtt_ns
    if echo_elapsed is not None:
        rec["echo_elapsed_ns"] = echo_elapsed
    if work_elapsed is not None:
        rec["work_elapsed_ns"] = work_elapsed
    if ticks:
        rec["ticks"] = ticks
    if drain:
        rec["final_submitted"] = int(drain[1])
        rec["final_verified"] = int(drain[2])
        rec["quic_lost"] = [int(drain[3]), int(drain[4])]
    if ledgers is not None:
        rec["ledgers"] = ledgers
    return rec


def classify_arm_status(mode, output, ctrl_elapsed, echo_elapsed, work_elapsed, timed_out, exc_msg=None):
    if timed_out:
        return "TIMEOUT"
    if ctrl_elapsed is not None and ctrl_elapsed > 45_000_000_000:
        return "TIMEOUT"
    if echo_elapsed is not None and work_elapsed is not None and echo_elapsed + work_elapsed > 45_000_000_000:
        return "TIMEOUT"
    if output and "veth arm deadline" in output:
        return "TIMEOUT"
    if exc_msg and ("veth arm deadline" in exc_msg or "original arm deadline" in exc_msg):
        return "TIMEOUT"
    if exc_msg is None:
        return "COMPLETED"
    orderly_msgs = {
        "0% capacity screen below 85 Mbps or invalid window",
        "zero_loss_quic_reported_loss",
        "configured_zero_loss_but_qdisc_dropped",
    }
    if exc_msg in orderly_msgs:
        if exc_msg == "configured_zero_loss_but_qdisc_dropped":
            if output and "C5_NATIVE_CANDIDATE samples=251" in output:
                return "COMPLETED"
            return "IO_ERROR"
        return "COMPLETED"
    if mode.startswith("zero_") and output and "BELOW_85" in output:
        return "COMPLETED"
    return "IO_ERROR"


def run(binary, mode, trace_queue=False, trace_pacing=False, window_cap=False, send_window_cap=False, adaptive=False, seed=DEFAULT_SEED):
    sys.dont_write_bytecode = True
    sys.path.insert(0, str(HERE.parents[2] / "harness"))
    import calibrate_c5_native as setup

    require(os.geteuid() == 0 and net() != os.stat("/proc/1/ns/net").st_ino,
            "run only in a fresh, private setup namespace")
    emit_json = mode not in {"raw", "split", "zero_direct_cubic"}
    ctrl_start = None
    ctrl_elapsed = None
    echo_rtt_ns = echo_elapsed = work_elapsed = None
    state = {"output": "", "ledgers": None, "work_elapsed_ns": None}
    timed_out = False
    exc_msg = None
    try:
        with setup.private_veth() as (legs, _):
            # Measure controller elapsed inside the live veth namespace (excluding setup/teardown).
            ctrl_start = time.monotonic_ns()
            try:
                if mode in {"raw", "split"}:
                    capture(setup, legs, binary, mode, seed=seed)
                    print("C5_VETH_ZERO_SMOKE=PASS native_calibration=NOT_RUN gate=NOT_EVALUATED", flush=True)
                    return
                echo, echo_elapsed, _ = capture(setup, legs, binary, "echo_" + mode.rsplit("_", 1)[1], seed=seed)
                rtt = re.search(r"^C5_VETH_ECHO rtt_ns=(\d+)$", echo, re.M)
                require(rtt, "missing valid canonical echo")
                echo_rtt_ns = int(rtt[1])
                output, work_elapsed, ledgers = capture(
                    setup, legs, binary, mode, echo_rtt_ns, trace_queue, trace_pacing, window_cap, send_window_cap, adaptive, seed=seed, state=state)
                ctrl_elapsed = time.monotonic_ns() - ctrl_start
                if ctrl_elapsed > 45_000_000_000 or echo_elapsed + work_elapsed > 45_000_000_000:
                    timed_out = True
                    raise RuntimeError("echo and work exceeded original arm deadline")
                if mode == "zero_direct_cubic":
                    check_direct(output)
                    print(f"C5_DIRECT_RESULT=MEASURED work_elapsed_ns={work_elapsed} echo_elapsed_ns={echo_elapsed} "
                          "no_inner_tcp=true no_tun=true no_proxy_bridge=true diagnostic_only=true gate=NOT_EVALUATED",
                          flush=True)
                    return
                start = re.search(r"^C5_VETH_WINDOW tick=100 t_ns=(\d+) submitted=\d+ verified=(\d+)$", output, re.M)
                end = re.search(r"^C5_VETH_WINDOW tick=250 t_ns=(\d+) submitted=\d+ verified=(\d+)$", output, re.M)
                require(start and end and "C5_NATIVE_CANDIDATE samples=251" in output, "no valid calibration candidate")
                ns, n = (int(end[i]) - int(start[i]) for i in (1, 2))
                require(ns >= 15_000_000_000, "invalid warm measurement window")
                if mode.startswith("zero_"):
                    drain = re.search(
                        r"^drain submitted=\d+ verified=\d+ paths=\[\[\d+, \d+, (\d+),.*?\], \[\d+, \d+, (\d+),",
                        output, re.M)
                    require(drain, "missing_drain_summary")
                    require(int(drain[1]) == 0 and int(drain[2]) == 0, "zero_loss_quic_reported_loss")
                if mode.startswith(LOSS_PREFIXES):
                    mbps = n * 8e-6 / (ns * 1e-9)
                    print(f"C5_VETH_LOSS_MEASURED mode={mode} seed={seed} bytes={n} ns={ns} mbps={mbps:.6f} "
                          f"work_elapsed_ns={work_elapsed} echo_elapsed_ns={echo_elapsed} controller_elapsed_ns={ctrl_elapsed} prepared=true gate=NOT_EVALUATED",
                          flush=True)
                    return
                require(n * 8_000_000_000 >= 85_000_000 * ns,
                        "0% capacity screen below 85 Mbps or invalid window")
                status = "DIAGNOSTIC" if trace_queue or trace_pacing else "PASS"
                print(f"C5_VETH_ZERO_CALIBRATION={status} mode={mode} seed={seed} bytes={n} ns={ns} "
                      f"work_elapsed_ns={work_elapsed} echo_elapsed_ns={echo_elapsed} controller_elapsed_ns={ctrl_elapsed} prepared=true gate=NOT_EVALUATED", flush=True)
            except subprocess.TimeoutExpired as exc:
                ctrl_elapsed = time.monotonic_ns() - ctrl_start
                timed_out = True
                exc_msg = str(exc)
                raise
            except Exception as exc:
                if ctrl_elapsed is None:
                    ctrl_elapsed = time.monotonic_ns() - ctrl_start
                exc_msg = str(exc)
                raise
    except Exception as exc:
        if exc_msg is None:
            exc_msg = str(exc)
        raise
    finally:
        if emit_json:
            if ctrl_elapsed is None:
                ctrl_elapsed = 0 if ctrl_start is None else time.monotonic_ns() - ctrl_start
            final_work = work_elapsed if work_elapsed is not None else state["work_elapsed_ns"]
            arm_status = classify_arm_status(
                mode, state["output"], ctrl_elapsed, echo_elapsed, final_work, timed_out, exc_msg
            )
            print("C5_VETH_ARM_JSON " + json.dumps(
                parse_arm_json(mode, seed, echo_rtt_ns, echo_elapsed, final_work, ctrl_elapsed, state["output"], state["ledgers"], arm_status),
                sort_keys=True), flush=True)


if __name__ == "__main__":
    if len(sys.argv) == 4 and sys.argv[1] in {"--socket", "--socket-prepared"} and sys.argv[2] in {"0", "1"}:
        udp_endpoint(int(sys.argv[2]), int(sys.argv[3]), sys.argv[1] == "--socket-prepared")
    else:
        try:
            binary, mode, flag, seed = parse_cli(sys.argv)
        except ValueError:
            raise SystemExit(
                "unshare --net --mount --propagation private -- python3 -I "
                "kernel_veth.py BINARY raw|split|zero_raw_cubic|zero_split_cubic|zero_raw_bbr|zero_split_bbr|zero_direct_cubic|loss15_*|loss25_*|burst20_* [--seed N]"
            ) from None
        window_cap = flag == "--trace-pacing-window"
        send_window_cap = flag == "--trace-pacing-send-window"
        adaptive = flag == "--trace-pacing-adaptive"
        try:
            run(str(Path(binary).resolve(strict=True)), mode,
                trace_queue=flag == "--trace-queue",
                trace_pacing=flag == "--trace-pacing" or window_cap or send_window_cap or adaptive,
                window_cap=window_cap,
                send_window_cap=send_window_cap,
                adaptive=adaptive,
                seed=seed)
        except (RuntimeError, OSError, ValueError, subprocess.SubprocessError) as exc:
            print(f"C5_VETH_RESULT=FAIL mode={mode} reason={json.dumps(str(exc))} gate=NOT_EVALUATED",
                  file=sys.stderr, flush=True)
            raise SystemExit(1) from exc

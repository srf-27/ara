"""Coordinate one paired Linux test over two trusted, binary-clean stdio channels."""
import asyncio
import ipaddress
import json
import secrets
import shlex
import struct
import sys
import time

from report import NS, file_stats, game_stats, require

ARMS = ("game_only", "single", "dual", "file_reference", "file_only", "duplicate", "switch")
END = 6 * NS
DRAIN = END + NS // 2


def summarize(arm, events, step=None):
    require(arm in ARMS and (step is None or arm == "dual"), "bad arm")
    result, trace = {}, {}
    if arm != "game_only":
        first, last = events[1]["FILE"]
        require(events[0]["TOTAL"] == events[1]["TOTAL"] and
                0 <= first < last <= events[0]["TOTAL"][0], "inconsistent file totals")
        samples = [[0, first]]
        if step is not None:
            require(arm == "dual" and 0 < step < END-NS, "invalid step")
            verified = events[1]["VERIFIED"]
            require(verified and verified[-1][1] == last and all(
                n == first + (i+1)*8192 and 0 <= t <= END and
                (i == 0 or t >= verified[i-1][0])
                for i, (t, n) in enumerate(verified)), "missing verified block")
            for at in (step, step + NS):
                samples.append([at, max((n for t, n in verified if t <= at), default=first)])
            suppressed = next((t for t, on in events[0]["BULK"] if on and step <= t < END), None)
            trace["bulk_suppressed_ns"] = suppressed
            result["bulk_response_ns"] = None if suppressed is None else suppressed - step
        trace["file"] = samples + [[END, last]]
        result.update(file_stats(trace["file"], END, step))
    if not arm.startswith("file_"):
        rows = []
        switch_seq = 180 if arm == "switch" else None
        for seq, (sent, status) in enumerate(events[0]["TX"]):
            require(status in ("Primary", "Denied", "Duplicated", "Suppressed"), "bad attempt")
            main = None if status == "Denied" else [sent, "unknown"]
            copy = [sent, "unknown"] if status == "Duplicated" else None
            if status == "Suppressed":
                copy = "breaker"
            if switch_seq is not None:
                require(status in ("Primary", "Denied"), "unexpected copy during switch")
                if seq >= switch_seq:
                    main, copy = None, main
            rows.append([seq, main, copy])
        for seq, path, at in events[1]["RX"]:
            require(0 <= seq < len(rows) and path in (0, 1), "bad arrival")
            if switch_seq is not None:
                require(path == int(seq >= switch_seq), "wrong generation")
            send = rows[seq][1 + path]
            require(isinstance(send, list) and send[1] == "unknown", "unmatched arrival")
            send[1] = at
        trace["games"] = rows
        result.update(game_stats(rows, arm == "duplicate", END, DRAIN, step, switch_seq))
        if arm == "switch":
            cut, = events[0]["CUT"]
            recovered = [(at, seq) for seq, path, at in events[1]["RX"] if path == 1]
            require(END // 2 <= cut < END and all(at >= cut for at, _ in recovered), "invalid cut")
            first, seq = min(recovered, default=(None, None))
            result.update(switch_cut_ns=cut, first_relay_rx_ns=first, first_relay_seq=seq,
                          switch_ns=None if first is None else first - cut)
    return dict(arm=arm, step_ns=step, events=trace, stats=result)


def address(ip, port):
    return ipaddress.IPv4Address(ip).packed + struct.pack(">H", int(port))


async def run(arm, commands, ips, change=None, mbps=100, step_trace=False, hop=None, *, ns_refs=None):
    require(ns_refs is not None, "private namespace references required")
    require(1 <= mbps <= 1000, "invalid device budget")
    require(not step_trace or (change and arm == "dual"), "step requires a dual arm")
    procs = []
    events = [dict(TX=[], RX=[], BULK=[], VERIFIED=[]) for _ in range(2)]

    async def until(i, stage):
        while line := await procs[i].stdout.readline():
            text = line.decode().rstrip()
            if "LIVE PIN " not in text:
                print(i, text, file=sys.stderr)
            if "LIVE " not in text:
                continue
            kind, *data = text.split("LIVE ", 1)[1].split()
            if kind == stage:
                return data
            if kind == "TX":
                seq, sent, status = data
                require(int(seq) == len(events[i]["TX"]), "out of order TX")
                events[i]["TX"].append((int(sent), status))
            elif kind in ("RX", "BULK", "VERIFIED"):
                events[i][kind].append(list(map(int, data)))
            elif kind in ("TOTAL", "FILE", "CUT", "DISTINCT_QUIC"):
                require(kind not in events[i], "duplicate counter")
                events[i][kind] = list(map(int, data))
        raise RuntimeError(f"agent {i} stopped before {stage}")

    async def launch(cmd, refs):
        p = await asyncio.create_subprocess_exec(*cmd, pass_fds=refs,
                                                 stdin=asyncio.subprocess.PIPE,
                                                 stdout=asyncio.subprocess.PIPE)
        procs.append(p)
        p.stdin.write(struct.pack(">4I", *refs))
        return p

    try:
        for i, cmd in enumerate(commands):
            p = await launch(cmd, ns_refs[i])
            p.stdin.write(bytes([i, ARMS.index(arm)]))
        pins = await asyncio.gather(until(0, "PIN"), until(1, "PIN"))
        if hop:
            # Each peer knows only its own signing key and its inbound verification key.
            cmd, hop_ips, client_ips = hop
            relay = await launch(cmd, ns_refs[1])
            port, = await until(2, "PORT")
            keys = [secrets.token_bytes(32) for _ in range(4)]
            for i in range(2):
                relay.stdin.write(address(client_ips[i], pins[i][1]))
            relay.stdin.write(b"".join(keys))
        for i, p in enumerate(procs[:2]):
            a, b, *public = pins[1-i]
            key = bytes.fromhex("".join(public).strip("[]").replace(",", ""))
            require(33 <= len(key) <= 1056, "invalid public pin")
            direct, spare = ips[1-i]
            p.stdin.write(address(direct, a))
            p.stdin.write(address(hop_ips[i], port) if hop else address(spare, b))
            p.stdin.write(struct.pack(">H", len(key)) + key)
            p.stdin.write(b"\x01" + keys[2*i] + keys[3-2*i] if hop else b"\x00")
        await asyncio.gather(until(0, "READY"), until(1, "READY"))
        start = time.time_ns() + 2 * NS
        for p in procs[:2]:
            p.stdin.write(struct.pack(">QHB", start, mbps, step_trace))
        step = None
        if change:
            _, _, step = await asyncio.gather(until(0, "DONE"), until(1, "DONE"), change(start))
        else:
            await asyncio.gather(until(0, "DONE"), until(1, "DONE"))
        for p in procs:
            p.stdin.write(b"\x01")
        counts = list(map(int, await until(2, "HOP"))) if hop else None
        for p in procs:
            await p.communicate()
            require(p.returncode == 0, "agent exit")
        result = summarize(arm, events, step)
        if arm == "switch":
            require(all(e.get("DISTINCT_QUIC") == [] for e in events), "missing distinct QUIC evidence")
            result["stats"]["distinct_quic_connections"] = True
        return dict(start_ns=start, mbps=mbps, hop_counts=counts, **result)
    finally:
        for p in procs:
            p.stdin.close()
            if p.returncode is None:
                try:
                    p.terminate()
                except ProcessLookupError:
                    pass
        for p in procs:
            await p.wait()


def legacy_cli():
    # Kept for a future separately authorized launcher with verifiable topology.
    _, arm, mbps, left, right, a, b, *relay = sys.argv
    paths = [s.split(",") if "," in s else [s, s] for s in (left, right)]
    hop = None
    if relay:
        cmd, hop_ips, client_ips = relay
        hop = (shlex.split(cmd), hop_ips.split(","), client_ips.split(","))
    pair = run(arm, [shlex.split(a), shlex.split(b)], paths, mbps=int(mbps), hop=hop)
    print(json.dumps(asyncio.run(asyncio.wait_for(pair, 55))))


if __name__ == "__main__":
    raise SystemExit("standalone live fixture is disabled; use verified private netns.py")

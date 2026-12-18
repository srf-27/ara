"""Read-only queue counter sampler for the fixed private C5 forward veth."""
import os
import socket
import struct
import sys
from time import perf_counter_ns, sleep

NL_HEADER = struct.Struct("=IHHII")
TC_HEADER = struct.Struct("=BBHiIII")
ATTR = struct.Struct("=HH")
RTM_GETQDISC, RTM_NEWQDISC = 38, 36
NLMSG_ERROR, NLMSG_DONE = 2, 3
ARA_HANDLE = 0xA4A00000
DEV = "arac5l"


def align(n):
    return (n + 3) & ~3


def attrs(raw):
    out = {}
    while raw:
        n, kind = ATTR.unpack_from(raw)
        if n < ATTR.size or n > len(raw):
            raise ValueError("invalid netlink attribute length")
        out[kind & 0x3FFF] = raw[ATTR.size:n]
        raw = raw[align(n):]
    return out


def query(sock, iface, seq):
    req = TC_HEADER.pack(socket.AF_UNSPEC, 0, 0, iface, ARA_HANDLE, 0xFFFFFFFF, 0)
    # NLM_F_REQUEST | NLM_F_DUMP; single private netlink socket.
    sock.send(NL_HEADER.pack(NL_HEADER.size + len(req), RTM_GETQDISC, 0x301, seq, 0) + req)
    row = None
    while True:
        raw = sock.recv(64 * 1024)
        while raw:
            n, kind, _, received_seq, _ = NL_HEADER.unpack_from(raw)
            if n < NL_HEADER.size or n > len(raw) or received_seq != seq:
                raise ValueError("unexpected netlink response")
            msg = raw[NL_HEADER.size:n]
            raw = raw[align(n):]
            if kind == NLMSG_DONE:
                if row is None:
                    raise ValueError("owned forward netem missing")
                return row
            if kind == NLMSG_ERROR:
                raise OSError("netlink qdisc query rejected")
            if kind == RTM_NEWQDISC:
                _, _, _, idx, handle, parent, _ = TC_HEADER.unpack_from(msg)
                if (idx, handle, parent) != (iface, ARA_HANDLE, 0xFFFFFFFF):
                    continue
                a = attrs(msg[TC_HEADER.size:])
                if a.get(1) != b"netem\x00":
                    raise ValueError("unexpected private qdisc")
                stats = attrs(a[7])  # TCA_STATS2
                row = struct.unpack_from("=IIIII", stats[3])  # TCA_STATS_QUEUE


def main():
    if (len(sys.argv) != 2 or os.stat("/proc/self/ns/net").st_ino in
            (os.stat("/proc/1/ns/net").st_ino, int(sys.argv[1])) or
            {n for _, n in socket.if_nameindex()} != {"lo", DEV}):
        raise SystemExit("sampler requires validated C5 forward netns")
    iface = socket.if_nametoindex(DEV)
    prev_drop = max_qlen = 0
    origin = next_sample = perf_counter_ns()
    with socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, socket.NETLINK_ROUTE) as sock:
        sock.bind((0, 0))
        sock.settimeout(1)
        for seq in range(1, 25_001):
            qlen, backlog, drops, requeues, overlimits = query(sock, iface, seq)
            now = perf_counter_ns()
            if drops != prev_drop or qlen > max_qlen or seq == 1 or seq % 100 == 0:
                print(f"C5_NATIVE_QUEUE elapsed_ns={now-origin} index={seq} qlen={qlen} "
                      f"backlog={backlog} drops={drops} previous_drops={prev_drop} "
                      f"old_peak={max_qlen} requeues={requeues} overlimits={overlimits}", flush=True)
            max_qlen = max(max_qlen, qlen)
            prev_drop = drops
            next_sample += 2_000_000
            sleep(max(0, (next_sample-perf_counter_ns())/1_000_000_000))


if __name__ == "__main__":
    main()

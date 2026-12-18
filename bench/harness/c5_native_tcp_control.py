"""One straight Linux TCP CUBIC positive control, without Ara, QUIC, or TUN."""
from contextlib import ExitStack
import json
import os
from pathlib import Path
import select
import socket
import struct
import subprocess
import sys
from time import CLOCK_MONOTONIC, clock_gettime_ns, sleep

SOURCE, DESTINATION = ("198.18.42.1", 41001), ("198.18.42.2", 41443)
DEVS = ("arac5l", "arac5r")
CHUNK = 8192
REPLY = 96 * 1024 + 5
STEP = 100_000_000
COLD, WARM = 100, 150
NS = 1_000_000_000
TAG = 1 << 63
ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C", "PYTHONDONTWRITEBYTECODE": "1"}
HERE = Path(__file__).resolve()


def check(ok, what):
    if not ok:
        raise RuntimeError(what)


def now():
    return clock_gettime_ns(CLOCK_MONOTONIC)


def remaining(deadline):
    return max(0, (deadline - now()) / NS)


def expected(offset, n, tag):
    base, skip = divmod(offset, 8)
    words = (skip + n + 7) // 8
    return struct.pack(f"!{words}Q", *range(tag + base, tag + base + words))[skip:skip + n]


def worker_guard(side, outer):
    local = os.stat("/proc/self/ns/net").st_ino
    check(os.geteuid() == os.getegid() == 65534 and not os.getgroups(), "worker not dropped to nobody")
    status = dict(line.split(":", 1) for line in Path("/proc/self/status").read_text().splitlines())
    check(status["NoNewPrivs"].strip() == "1"
          and all(int(status[key], 16) == 0 for key in ("CapEff", "CapInh", "CapPrm", "CapBnd", "CapAmb")),
          "worker still has capabilities")
    check(local != outer and {name for _, name in socket.if_nameindex()} == {"lo", DEVS[side]},
          "worker not in its fixed leaf namespace")


def configure_tcp(sock):
    sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_CONGESTION, b"cubic")
    check(sock.getsockopt(socket.IPPROTO_TCP, socket.TCP_CONGESTION, 32).rstrip(b"\0") == b"cubic",
          "TCP did not select CUBIC")


def metrics(sock):
    # Fixed offsets in Linux UAPI struct tcp_info, through tcpi_total_retrans.
    info = sock.getsockopt(socket.IPPROTO_TCP, socket.TCP_INFO, 104)
    check(len(info) == 104, "missing tcp_info metrics")
    rtt, = struct.unpack_from("=I", info, 68)
    retx, = struct.unpack_from("=I", info, 100)
    return (f"cc=cubic rtt_us={rtt} total_retrans={retx} "
            f"sndbuf={sock.getsockopt(socket.SOL_SOCKET,socket.SO_SNDBUF)} "
            f"rcvbuf={sock.getsockopt(socket.SOL_SOCKET,socket.SO_RCVBUF)}")


def proc_state(side):
    addresses = [(socket.inet_aton(ip)[::-1].hex().upper() + f":{port:04X}") for ip, port in (SOURCE, DESTINATION)]
    for row in Path("/proc/self/net/tcp").read_text().splitlines()[1:]:
        fields = row.split()
        if fields[1:3] == [addresses[side], addresses[1-side]]:
            return fields[3]
    return None


def closed(side, deadline):
    while remaining(deadline) > 0:
        state = proc_state(side)
        if state in (None, "06"):
            print(f"TCP_CONTROL_CLOSED side={side} both_fin=true finish_mono_ns={now()} "
                  f"time_wait={str(state=='06').lower()} tcb_released={str(state is None).lower()}", flush=True)
            return
        sleep(0.004)
    raise RuntimeError("terminating TCP state did not drain within 45s")


def sender(start):
    sleep(remaining(start))
    end, deadline = start + (COLD+WARM)*STEP, start+45*NS
    sent = 0
    chunk = b""
    with socket.socket() as s:
        configure_tcp(s)
        s.bind(SOURCE)
        s.settimeout(remaining(deadline))
        s.connect(DESTINATION)
        check(s.getpeername() == DESTINATION and s.getsockname() == SOURCE and proc_state(0) == "01",
              "wrong source TCP connection")
        print(f"TCP_CONTROL_CONNECTED side=0 {metrics(s)}", flush=True)
        s.setblocking(False)
        while remaining(end):
            if not chunk:
                chunk = expected(sent, CHUNK, 0)
            if not select.select([], [s], [], remaining(end))[1]:
                break
            if not remaining(end):
                break
            try:
                n = s.send(chunk)
            except BlockingIOError:
                continue
            check(n>0, "TCP send made no progress")
            sent += n
            chunk = chunk[n:]
        s.shutdown(socket.SHUT_WR)
        reply = 0
        while remaining(deadline):
            s.settimeout(remaining(deadline))
            d = s.recv(65536)
            if not d:
                break
            check(reply + len(d) <= REPLY and d == expected(reply, len(d), TAG), "reply bytes differ")
            reply += len(d)
        else:
            raise TimeoutError("no response FIN before deadline")
        check(reply == REPLY and sent > 0, "short reply or no data")
        print(f"TCP_CONTROL_SOURCE offered={sent} reply_verified={reply} {metrics(s)}", flush=True)
    closed(0, deadline)


def sink():
    with socket.socket() as listener:
        configure_tcp(listener)
        listener.bind(DESTINATION)
        listener.listen(1)
        print("TCP_CONTROL_LISTENER_READY", flush=True)
        start = int(sys.stdin.readline())
        check(now() < start <= now()+3*NS, "invalid sample origin")
        deadline = start+45*NS
        sleep(remaining(start))
        tick0=now()
        ticks = [(tick0, 0)]
        got = 0
        s = None
        warm_origin = tick0
        tick = 1
        try:
            while remaining(deadline):
                due = (tick0+tick*STEP if tick <= COLD else
                       warm_origin+(tick-COLD)*STEP) if tick <= COLD+WARM else deadline
                if tick <= COLD+WARM and now() >= due:
                    seen=now()
                    check(seen < due+STEP, f"missed sample tick {tick}")
                    ticks.append((seen,got))
                    if tick == COLD:
                        warm_origin=seen
                    tick+=1
                    continue
                readable = select.select([listener if s is None else s], [], [], remaining(due))[0]
                if not readable:
                    continue
                if s is None:
                    s,peer=listener.accept()
                    check(peer == SOURCE and s.getsockname() == DESTINATION and proc_state(1) == "01",
                          "wrong destination TCP connection")
                    configure_tcp(s)
                    s.setblocking(False)
                    print(f"TCP_CONTROL_CONNECTED side=1 {metrics(s)}", flush=True)
                    continue
                try:
                    d=s.recv(131072)
                except BlockingIOError:
                    continue
                if not d:
                    break
                check(d == expected(got,len(d),0),f"forward bytes differ at {got}")
                got+=len(d)
            else:
                raise TimeoutError("no source FIN before deadline")
            check(len(ticks)==1+COLD+WARM and got>0,"incomplete measurement before source FIN")
            for i in [0,COLD,COLD+WARM]:
                at,n=ticks[i]
                print(f"TCP_CONTROL_TICK tick={i} mono_ns={at} verified={n}",flush=True)
            ns=ticks[-1][0]-ticks[COLD][0]
            n=ticks[-1][1]-ticks[COLD][1]
            check(ns>=WARM*STEP and n>0,"invalid 15-second active window")
            for offset in range(0,REPLY,CHUNK):
                s.settimeout(remaining(deadline))
                s.sendall(expected(offset,min(CHUNK,REPLY-offset),TAG))
            s.shutdown(socket.SHUT_WR)
            print(f"TCP_CONTROL_SINK forward_verified={got} reply_sent={REPLY} warm_bytes={n} "
                  f"warm_ns={ns} warm_mbps={n*8000/ns:.6f} {metrics(s)}",flush=True)
        finally:
            if s is not None:
                s.close()
    closed(1,deadline)


def links(setup, legs):
    result=[]
    for prefix,(dev,_) in legs:
        (row,)=setup.ip_json(prefix,"-s","link","show","dev",dev)
        result.append(row["stats64"] if "stats64" in row else row["stats"])
    return result


def launch(prefix,side,outer,*arguments):
    return subprocess.Popen([*prefix,"/usr/bin/time","-f",
                             f"TCP_CONTROL_CPU side={side} user_s=%U sys_s=%S elapsed_s=%e max_rss_kib=%M",
                             "/usr/bin/setpriv","--reuid=65534","--regid=65534","--clear-groups",
                             "--no-new-privs","--inh-caps=-all","--ambient-caps=-all","--bounding-set=-all",
                             "--","/usr/bin/python3","-I",str(HERE),"--worker",str(side),str(outer),*arguments],
                            stdout=subprocess.PIPE,stderr=subprocess.STDOUT,stdin=subprocess.PIPE,
                            env=ENV,text=True,start_new_session=True)


def cleanup(p):
    if p.poll() is None:
        import signal
        os.killpg(p.pid,signal.SIGTERM)
    p.wait(timeout=3)


def control():
    sys.dont_write_bytecode=True
    sys.path.insert(0,str(HERE.parent))
    import calibrate_c5_native as setup
    outer=os.stat("/proc/self/ns/net").st_ino
    with setup.private_veth() as (legs,_), setup.seeded_arm(legs,"loss-0-80ms-100m",36053030) as qdisc:
        print(f"TCP_CONTROL native_cubic=true no_ara_quic_tun=true outer={outer} "
              "exact_c5_qdisc=true gate=NOT_EVALUATED",flush=True)
        with ExitStack() as children:
            rx=launch(legs[1][0],1,outer)
            children.callback(cleanup,rx)
            check(select.select([rx.stdout],[],[],4)[0],"listener not ready")
            ready=rx.stdout.readline().strip()
            check(ready=="TCP_CONTROL_LISTENER_READY",f"unexpected listener response: {ready}")
            q0=qdisc.before()
            before=links(setup,legs)
            print(f"TCP_CONTROL_LINK_BEFORE {json.dumps(before,sort_keys=True)}",flush=True)
            origin=now()+700_000_000
            rx.stdin.write(str(origin)+"\n")
            rx.stdin.flush()
            tx=launch(legs[0][0],0,outer,str(origin))
            children.callback(cleanup,tx)
            # Each worker prints at most 6 short lines, never enough to block a pipe.
            txout,_=tx.communicate(timeout=47)
            rxout,_=rx.communicate(timeout=3)
            print(txout,end="",flush=True)
            print(rxout,end="",flush=True)
        q1=qdisc.after()
        after=links(setup,legs)
        print(f"TCP_CONTROL_LINK_AFTER {json.dumps(after,sort_keys=True)}",flush=True)
        check(tx.returncode==rx.returncode==0,"source or destination did not verify within deadline")
        import re
        a=re.search(r"^TCP_CONTROL_SOURCE offered=(\d+) reply_verified=(\d+)",txout,re.M)
        b=re.search(r"^TCP_CONTROL_SINK forward_verified=(\d+) reply_sent=(\d+) warm_bytes=(\d+) warm_ns=(\d+)",rxout,re.M)
        check(a and b and a.groups()==b.groups()[:2],"source/destination bytes don't agree")
        check("both_fin=true" in txout and "both_fin=true" in rxout,"missing two-way FIN evidence")
        syn_rtt=re.search(r"^TCP_CONTROL_CONNECTED side=0 cc=cubic rtt_us=(\d+)",txout,re.M)
        check(syn_rtt and 75_000 <= int(syn_rtt[1]) <= 90_000, "native SYN/ACK RTT outside 75–90 ms")
        for side, output in enumerate((txout,rxout)):
            done=re.search(fr"^TCP_CONTROL_CLOSED side={side} both_fin=true finish_mono_ns=(\d+)",output,re.M)
            check(done and origin < int(done[1]) <= origin+45*NS,"workload/FIN outside the 45-second deadline")
        drops=[]
        for i in range(2):
            packets=q1[i]["packets"]-q0[i]["packets"]
            dropped=q1[i]["drops"]-q0[i]["drops"]
            peer_rx=after[1-i]["rx"]["packets"]-before[1-i]["rx"]["packets"]
            leaf_tx=after[i]["tx"]["packets"]-before[i]["tx"]["packets"]
            check(packets==peer_rx==leaf_tx and packets>0,"qdisc and independent veth packet counters differ")
            drops.append(dropped)
            print(f"TCP_CONTROL_LEDGER dir={i} qdisc_delivered={packets} veth_tx={leaf_tx} "
                  f"peer_veth_rx={peer_rx} qdisc_drop={dropped} qlen={q1[i]['qlen']} "
                  f"backlog={q1[i]['backlog']}",flush=True)
        n,ns=map(int,b.groups()[2:])
        print(f"TCP_CONTROL_COMPLETE forward_verified={b[1]} reply_verified={b[2]} both_fin=true "
              f"warm_B={n} warm_ns={ns} warm_mbps={n*8000/ns:.6f} qdisc_drops={drops} diagnostic_only=true",
              flush=True)


if __name__=="__main__":
    if len(sys.argv) in (4,5) and sys.argv[1]=="--worker" and sys.argv[2] in ("0","1"):
        side=int(sys.argv[2]);worker_guard(side,int(sys.argv[3]))
        if side==0 and len(sys.argv)==5:
            sender(int(sys.argv[4]))
        elif side==1 and len(sys.argv)==4:
            sink()
        else:
            raise SystemExit("invalid isolated worker role")
    elif len(sys.argv)==1:
        control()
    else:
        raise SystemExit("invoke in unshare --net --mount --propagation private; no external endpoints accepted")

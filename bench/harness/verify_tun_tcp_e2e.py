#!/usr/bin/env python3
"""Live Linux netns E2E verification for Ara L3 TUN (default MTU 1350).

Verifies:
1. 0 ms baseline: two 4,194,307-byte random TCP transfers with SHA-256 checks.
2. Live 0 ms -> 16 ms netem step-up: 20x 8-byte TCP echoes + two 4,194,307-byte transfers.
3. DF ICMP probe: ping -c 3 -s 1322 -M do <peer_vip> (1350-byte IPv4 packet).
4. IPv6 VIP check (reports if control assigns IPv4-only VIPs).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import pwd
import re
import shutil
import socket
import subprocess
import tempfile
import time
from pathlib import Path

ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")
TRANSFER_BYTES = 4_194_307
CHUNK = 65_536


def run(cmd: list[str], check: bool = True, env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(cmd, check=check, text=True, capture_output=True, env=env)


def ns_cmd(ns: str, cmd: list[str]) -> list[str]:
    return ["ip", "netns", "exec", ns, *cmd]


def setpriv_cmd(uid: int, gid: int, cmd: list[str]) -> list[str]:
    return [
        "setpriv",
        f"--reuid={uid}",
        f"--regid={gid}",
        "--clear-groups",
        "--inh-caps=+net_admin",
        "--ambient-caps=+net_admin",
        "--",
        *cmd,
    ]


def wait_for(desc: str, timeout_s: float, fn):
    deadline = time.monotonic() + timeout_s
    last_err = None
    while time.monotonic() < deadline:
        try:
            val = fn()
            if val:
                return val
        except Exception as exc:  # noqa: BLE001
            last_err = exc
        time.sleep(0.15)
    raise TimeoutError(f"timed out waiting for {desc}; last_err={last_err}")


def wait_for_tun_ip(ns: str, expected_mtu: int) -> tuple[str, list[str]]:
    res = run(ns_cmd(ns, ["ip", "-j", "addr", "show", "dev", "ara0"]), check=False)
    if res.returncode != 0 or not res.stdout.strip():
        return ("", [])
    info = json.loads(res.stdout)[0]
    if info.get("mtu") != expected_mtu:
        raise RuntimeError(f"{ns} ara0 mtu={info.get('mtu')} expected={expected_mtu}")
    v4 = ""
    v6 = []
    for addr in info.get("addr_info", []):
        if addr.get("family") == "inet" and addr.get("scope") == "global":
            v4 = addr["local"]
        elif addr.get("family") == "inet6" and addr.get("scope") == "global":
            v6.append(addr["local"])
    return (v4, v6)


def tcp_transfer_in_netns(ns_srv: str, ns_cli: str, vip_srv: str, port: int, size: int) -> dict:
    srv_code = f"""
import hashlib, socket
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("{vip_srv}", {port}))
s.listen(1)
s.settimeout(25)
conn, _ = s.accept()
conn.settimeout(25)
h = hashlib.sha256()
got = 0
while got < {size}:
    data = conn.recv({CHUNK})
    if not data:
        break
    h.update(data)
    got += len(data)
conn.sendall(f"{{got}} {{h.hexdigest()}}".encode())
conn.close()
s.close()
"""
    cli_code = f"""
import hashlib, os, socket, time
payload = os.urandom({size})
expected = hashlib.sha256(payload).hexdigest()
t0 = time.monotonic()
s = socket.create_connection(("{vip_srv}", {port}), timeout=10)
s.settimeout(25)
s.sendall(payload)
s.shutdown(socket.SHUT_WR)
reply = s.recv(1024).decode().strip()
dt = time.monotonic() - t0
s.close()
assert reply == f"{size} {{expected}}", f"mismatch: {{reply}} != {size} {{expected}}"
print(f"{{dt:.4f}}")
"""
    srv = subprocess.Popen(ns_cmd(ns_srv, ["python3", "-c", srv_code]), text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    time.sleep(0.2)
    cli = run(ns_cmd(ns_cli, ["python3", "-c", cli_code]), check=False)
    srv_out, srv_err = srv.communicate(timeout=30)
    if cli.returncode != 0 or srv.returncode != 0:
        raise RuntimeError(
            f"TCP transfer failed on port {port}: cli_rc={cli.returncode} cli_err={cli.stderr!r} srv_rc={srv.returncode} srv_err={srv_err!r} srv_out={srv_out!r}"
        )
    secs = float(cli.stdout.strip())
    return {"bytes": size, "secs": round(secs, 4), "mbps": round((size * 8 / 1e6) / max(secs, 1e-6), 2)}


def tcp_echo_in_netns(ns_srv: str, ns_cli: str, vip_srv: str, port: int, count: int) -> dict:
    srv_code = f"""
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("{vip_srv}", {port}))
s.listen(1)
s.settimeout(20)
conn, _ = s.accept()
conn.settimeout(20)
for _ in range({count}):
    data = b""
    while len(data) < 8:
        chunk = conn.recv(8 - len(data))
        if not chunk:
            raise RuntimeError("early EOF")
        data += chunk
    conn.sendall(data)
conn.close()
s.close()
"""
    cli_code = f"""
import socket, time
s = socket.create_connection(("{vip_srv}", {port}), timeout=10)
s.settimeout(10)
rtts = []
for i in range({count}):
    msg = i.to_bytes(8, "big")
    t0 = time.monotonic()
    s.sendall(msg)
    got = b""
    while len(got) < 8:
        chunk = s.recv(8 - len(got))
        if not chunk:
            raise RuntimeError("early EOF")
        got += chunk
    assert got == msg
    rtts.append((time.monotonic() - t0) * 1000.0)
s.close()
print(f"{{sum(rtts)/len(rtts):.2f}} {{max(rtts):.2f}}")
"""
    srv = subprocess.Popen(ns_cmd(ns_srv, ["python3", "-c", srv_code]), text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    time.sleep(0.2)
    cli = run(ns_cmd(ns_cli, ["python3", "-c", cli_code]), check=False)
    _, srv_err = srv.communicate(timeout=25)
    if cli.returncode != 0 or srv.returncode != 0:
        raise RuntimeError(f"TCP echo failed: cli_err={cli.stderr!r} srv_err={srv_err!r}")
    avg_ms, max_ms = cli.stdout.strip().split()
    return {"count": count, "avg_ms": float(avg_ms), "max_ms": float(max_ms)}


def status_cmd(ara_client: str, sock: Path, reveal: bool) -> list[str]:
    cmd = [ara_client, "status", "--socket-path", str(sock)]
    if reveal:
        cmd.append("--reveal")
    return cmd


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--bin-dir", default="/tmp/ara-wsl-target/debug")
    parser.add_argument("--run-user", default="lenovo")
    parser.add_argument("--mtu", type=int, default=1350)
    args = parser.parse_args()

    bin_dir = Path(args.bin_dir)
    ara_control = str(bin_dir / "ara-control")
    ara_client = str(bin_dir / "ara-client")
    pw = pwd.getpwnam(args.run_user)
    uid, gid, home = pw.pw_uid, pw.pw_gid, pw.pw_dir

    ns_a, ns_b = "ara_tun_a", "ara_tun_b"
    veth_a, veth_b = "araveth_a", "araveth_b"
    tmp = Path(tempfile.mkdtemp(prefix="ara-tun-e2e-"))
    os.chmod(tmp, 0o755)
    procs: list[subprocess.Popen] = []

    def cleanup():
        for p in reversed(procs):
            if p.poll() is None:
                p.terminate()
                try:
                    p.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    p.kill()
        for ns in (ns_a, ns_b):
            run(["ip", "netns", "del", ns], check=False)
        shutil.rmtree(tmp, ignore_errors=True)

    try:
        for ns in (ns_a, ns_b):
            run(["ip", "netns", "del", ns], check=False)
            run(["ip", "netns", "add", ns])
            run(ns_cmd(ns, ["ip", "link", "set", "lo", "up"]))
        run(["ip", "link", "add", veth_a, "type", "veth", "peer", "name", veth_b])
        run(["ip", "link", "set", veth_a, "netns", ns_a])
        run(["ip", "link", "set", veth_b, "netns", ns_b])
        run(ns_cmd(ns_a, ["ip", "addr", "add", "10.99.0.1/24", "dev", veth_a]))
        run(ns_cmd(ns_b, ["ip", "addr", "add", "10.99.0.2/24", "dev", veth_b]))
        run(ns_cmd(ns_a, ["ip", "link", "set", veth_a, "up"]))
        run(ns_cmd(ns_b, ["ip", "link", "set", veth_b, "up"]))

        help_out = run([ara_client, "status", "--help"]).stdout
        has_reveal = "--reveal" in help_out

        ctl_log = tmp / "control.log"
        ctl_fh = ctl_log.open("w+", encoding="utf-8")
        ctl_env = dict(os.environ, NO_COLOR="1")
        ctl_env.pop("ARA_CONTROL_MODE", None)
        ctl = subprocess.Popen(
            ns_cmd(
                ns_a,
                [
                    ara_control,
                    "--bind",
                    "10.99.0.1:18443",
                    "--tls-self-signed",
                    "--open-enrollment",
                    "--tls-san",
                    "10.99.0.1",
                    "--update-check-interval-secs",
                    "0",
                ],
            ),
            stdout=ctl_fh,
            stderr=subprocess.STDOUT,
            env=ctl_env,
            text=True,
        )
        procs.append(ctl)

        def read_authority() -> str:
            text = ANSI_RE.sub("", ctl_log.read_text(encoding="utf-8", errors="replace"))
            m = re.search(r"authority_peer_id=([0-9a-f]{64})", text)
            if m:
                return m.group(1)
            if ctl.poll() is not None:
                raise RuntimeError(f"ara-control exited rc={ctl.returncode}: {text}")
            return ""

        try:
            authority = wait_for("ara-control authority_peer_id", 15, read_authority)
        except Exception:
            text = ANSI_RE.sub("", ctl_log.read_text(encoding="utf-8", errors="replace"))
            raise RuntimeError(f"ara-control failed to report authority_peer_id; rc={ctl.poll()} log={text!r}")
        ctl_url = "https://10.99.0.1:18443"

        user_env = dict(os.environ, HOME=home, NO_COLOR="1")
        dirs = {}
        socks = {}
        for name, ns, pub_ip in (("a", ns_a, "10.99.0.1"), ("b", ns_b, "10.99.0.2")):
            d = tmp / f"state-{name}"
            d.mkdir(mode=0o700)
            os.chown(d, uid, gid)
            sock = d / "daemon.sock"
            log = (tmp / f"daemon-{name}.log").open("w+", encoding="utf-8")
            p = subprocess.Popen(
                ns_cmd(
                    ns,
                    setpriv_cmd(
                        uid,
                        gid,
                        [
                            ara_client,
                            "daemon",
                            "--state-dir",
                            str(d),
                            "--socket-path",
                            str(sock),
                            "--control-url",
                            ctl_url,
                            "--authority-peer-id",
                            authority,
                            "--display-name",
                            f"node-{name}",
                            "--listen-port",
                            "41820",
                            "--public-addr",
                            f"{pub_ip}:41820",
                            "--enable-tun",
                            "--update-check-interval-secs",
                            "0",
                        ],
                    ),
                ),
                stdout=log,
                stderr=subprocess.STDOUT,
                env=user_env,
                text=True,
            )
            procs.append(p)
            dirs[name] = d
            socks[name] = sock
            wait_for(f"daemon-{name} socket", 15, lambda s=sock: s.exists())

        up_a = run(
            ns_cmd(ns_a, setpriv_cmd(uid, gid, [ara_client, "up", "--socket-path", str(socks["a"]), "--create-room", "tun-e2e"])),
            env=user_env,
            check=False,
        )
        if up_a.returncode != 0:
            raise RuntimeError(f"up --create-room failed: {up_a.stdout} {up_a.stderr}")

        def read_room_code() -> str:
            res = run(ns_cmd(ns_a, setpriv_cmd(uid, gid, status_cmd(ara_client, socks["a"], has_reveal))), env=user_env, check=False)
            m = re.search(r'"room_code"\s*:\s*"(\d{6})"', res.stdout)
            return m.group(1) if m else ""

        room_code = wait_for("room_code", 15, read_room_code)
        up_b = run(
            ns_cmd(ns_b, setpriv_cmd(uid, gid, [ara_client, "up", "--socket-path", str(socks["b"]), "--room-code", room_code])),
            env=user_env,
            check=False,
        )
        if up_b.returncode != 0:
            raise RuntimeError(f"up --room-code failed: {up_b.stdout} {up_b.stderr}")

        vip_a, v6_a = wait_for("ara0 A", 20, lambda: wait_for_tun_ip(ns_a, args.mtu) if wait_for_tun_ip(ns_a, args.mtu)[0] else None)
        vip_b, v6_b = wait_for("ara0 B", 20, lambda: wait_for_tun_ip(ns_b, args.mtu) if wait_for_tun_ip(ns_b, args.mtu)[0] else None)

        def try_ping() -> bool:
            res = run(
                ns_cmd(ns_a, setpriv_cmd(uid, gid, [ara_client, "ping", vip_b, "--socket-path", str(socks["a"]), "--count", "1"])),
                env=user_env,
                check=False,
            )
            return res.returncode == 0

        try:
            wait_for("peer ping", 20, try_ping)
        except Exception:
            st_a = run(ns_cmd(ns_a, setpriv_cmd(uid, gid, status_cmd(ara_client, socks["a"], has_reveal))), env=user_env, check=False)
            pg = run(ns_cmd(ns_a, setpriv_cmd(uid, gid, [ara_client, "ping", vip_b, "--socket-path", str(socks["a"]), "--count", "1"])), env=user_env, check=False)
            raise RuntimeError(f"peer ping failed; status_a={st_a.stdout!r} ping_rc={pg.returncode} ping_err={pg.stderr!r}")

        baseline_1 = tcp_transfer_in_netns(ns_b, ns_a, vip_b, 19101, TRANSFER_BYTES)
        baseline_2 = tcp_transfer_in_netns(ns_b, ns_a, vip_b, 19102, TRANSFER_BYTES)

        run(ns_cmd(ns_a, ["tc", "qdisc", "replace", "dev", veth_a, "root", "netem", "delay", "8ms"]))
        run(ns_cmd(ns_b, ["tc", "qdisc", "replace", "dev", veth_b, "root", "netem", "delay", "8ms"]))
        echo = tcp_echo_in_netns(ns_b, ns_a, vip_b, 19103, 20)
        step_1 = tcp_transfer_in_netns(ns_b, ns_a, vip_b, 19104, TRANSFER_BYTES)
        step_2 = tcp_transfer_in_netns(ns_b, ns_a, vip_b, 19105, TRANSFER_BYTES)

        ping_df = run(ns_cmd(ns_a, ["ping", "-c", "3", "-W", "2", "-s", "1322", "-M", "do", vip_b]), check=False)
        if ping_df.returncode != 0:
            raise RuntimeError(f"DF 1350B ping failed: {ping_df.stdout} {ping_df.stderr}")

        report = {
            "mtu": args.mtu,
            "vip_a": vip_a,
            "vip_b": vip_b,
            "baseline_0ms": [baseline_1, baseline_2],
            "stepup_16ms_echo": echo,
            "stepup_16ms": [step_1, step_2],
            "ping_df_1350_ok": True,
            "ipv6_vip": {"a": v6_a, "b": v6_b} if (v6_a or v6_b) else "not_assigned_by_control (unit-tested in daemon::tests)",
        }
        print(json.dumps(report, indent=2))
        return 0
    finally:
        cleanup()


if __name__ == "__main__":
    raise SystemExit(main())

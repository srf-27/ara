#!/usr/bin/env python3
"""Loopback concurrency & slow-peer-isolation stress verifier for Ara's compiled services.

Strictly scoped as software loopback verification (`software_loopback_concurrency_only`).
Does NOT claim or replace physical-hardware gates, 20k/10k/256 production capacity targets,
or 72-hour continuous physical soak tests.
"""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import hmac
import json
import os
import queue
import secrets
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

CTRL_REQ_DOMAIN = b"Ara-Relay-Ctrl-Req-v1\0"
CTRL_RESP_DOMAIN = b"Ara-Relay-Ctrl-Resp-v1\0"
UDP_CTRL_MAGIC = b"ARACTRL1"
TICKET_DOMAIN = b"Ara-Tcp-Bridge-Ticket-v1\0"

# Edwards25519 field prime and curve constant for generating valid RFC 8032 verifying keys.
_ED_P = (1 << 255) - 19
_ED_D = (-121665 * pow(121666, _ED_P - 2, _ED_P)) % _ED_P
_ED_BY = (4 * pow(5, _ED_P - 2, _ED_P)) % _ED_P
_ED_BX2 = ((_ED_BY * _ED_BY - 1) * pow(_ED_D * _ED_BY * _ED_BY + 1, _ED_P - 2, _ED_P)) % _ED_P
_ED_BX = pow(_ED_BX2, (_ED_P + 3) // 8, _ED_P)
if (_ED_BX * _ED_BX - _ED_BX2) % _ED_P != 0:
    _ED_BX = (_ED_BX * pow(2, (_ED_P - 1) // 4, _ED_P)) % _ED_P
if _ED_BX & 1:
    _ED_BX = _ED_P - _ED_BX
_ED_BASE = (_ED_BX, _ED_BY, 1, (_ED_BX * _ED_BY) % _ED_P)
_ED_IDENT = (0, 1, 1, 0)


def _ed_add(
    p1: tuple[int, int, int, int], p2: tuple[int, int, int, int]
) -> tuple[int, int, int, int]:
    x1, y1, z1, t1 = p1
    x2, y2, z2, t2 = p2
    a = ((y1 - x1) * (y2 - x2)) % _ED_P
    b = ((y1 + x1) * (y2 + x2)) % _ED_P
    c = (2 * t1 * t2 * _ED_D) % _ED_P
    d = (2 * z1 * z2) % _ED_P
    e = (b - a) % _ED_P
    f = (d - c) % _ED_P
    g = (d + c) % _ED_P
    h = (b + a) % _ED_P
    return ((e * f) % _ED_P, (g * h) % _ED_P, (f * g) % _ED_P, (e * h) % _ED_P)


def _ed_encode(pt: tuple[int, int, int, int]) -> bytes:
    x, y, z, _ = pt
    inv_z = pow(z, _ED_P - 2, _ED_P)
    ax = (x * inv_z) % _ED_P
    ay = (y * inv_z) % _ED_P
    out = bytearray(ay.to_bytes(32, "little"))
    out[31] |= (ax & 1) << 7
    return bytes(out)


def generate_ed25519_peer_ids(count: int) -> list[bytes]:
    assert _ed_encode(_ED_BASE).hex() == (
        "5866666666666666666666666666666666666666666666666666666666666666"
    ), "Edwards25519 base point self-check failed"
    cur = _ED_IDENT
    keys: list[bytes] = []
    for _ in range(count):
        cur = _ed_add(cur, _ED_BASE)
        keys.append(_ed_encode(cur))
    assert len(set(keys)) == count
    return keys


def bin_path(release_dir: Path, name: str) -> Path:
    suffix = ".exe" if os.name == "nt" else ""
    p = release_dir / f"{name}{suffix}"
    if not p.is_file():
        raise FileNotFoundError(f"missing binary: {p}")
    return p


def free_loopback_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def terminate_proc(proc: subprocess.Popen | None) -> None:
    if proc is None or proc.poll() is not None:
        return
    proc.terminate()
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait(timeout=5)


def write_secret_file(path: Path, hex_secret: str) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(hex_secret)


def wait_http_ok(url: str, timeout_s: float = 10.0) -> int:
    deadline = time.monotonic() + timeout_s
    last_err = "not_started"
    while time.monotonic() < deadline:
        try:
            with urllib.request.urlopen(url, timeout=1.0) as resp:
                resp.read()
                return resp.status
        except Exception as exc:
            last_err = str(exc)
            time.sleep(0.1)
    raise RuntimeError(f"health check timed out for {url}: {last_err}")


def read_lines(proc: subprocess.Popen, count: int, timeout_s: float = 10.0) -> list[str]:
    assert proc.stdout is not None
    out_q: queue.Queue[str | None] = queue.Queue()

    def _pump() -> None:
        assert proc.stdout is not None
        try:
            for _ in range(count):
                line = proc.stdout.readline()
                if not line:
                    out_q.put(None)
                    return
                out_q.put(line.strip())
        except Exception:
            out_q.put(None)

    threading.Thread(target=_pump, daemon=True).start()
    lines: list[str] = []
    deadline = time.monotonic() + timeout_s
    while len(lines) < count:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise RuntimeError(f"timed out reading {count} lines (got {lines!r})")
        item = out_q.get(timeout=remaining)
        if item is None:
            raise RuntimeError(f"process exited early rc={proc.poll()} lines={lines!r}")
        lines.append(item)
    return lines


def recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise EOFError(f"unexpected EOF after {len(buf)}/{n} bytes")
        buf.extend(chunk)
    return bytes(buf)


def http_json(
    method: str,
    url: str,
    body: dict | None = None,
    headers: dict[str, str] | None = None,
    timeout_s: float = 10.0,
) -> tuple[int, dict]:
    req_headers = dict(headers or {})
    data = None
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        req_headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=req_headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout_s) as resp:
            raw = resp.read().decode("utf-8", errors="replace").strip()
            return resp.status, json.loads(raw) if raw else {}
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", errors="replace").strip()
        try:
            payload = json.loads(raw) if raw else {}
        except json.JSONDecodeError:
            payload = {"raw": raw}
        return exc.code, payload


def relay_control_rpc(ctrl_addr: str, admin_key: bytes, nonce: int, body: bytes) -> tuple[int, bytes]:
    host, port_s = ctrl_addr.rsplit(":", 1)
    with socket.create_connection((host, int(port_s)), timeout=5.0) as sock:
        sock.settimeout(5.0)
        boot_id = recv_exact(sock, 16)
        nonce_b = struct.pack(">Q", nonce)
        mac = hmac.new(admin_key, CTRL_REQ_DOMAIN + boot_id + nonce_b + body, hashlib.sha256).digest()[:16]
        frame = boot_id + nonce_b + body + mac
        sock.sendall(struct.pack(">I", len(frame)) + frame)
        rlen = struct.unpack(">I", recv_exact(sock, 4))[0]
        assert 16 + 8 + 1 + 16 <= rlen <= 4096, rlen
        rframe = recv_exact(sock, rlen)
        r_boot, r_nonce, r_payload, r_mac = rframe[:16], rframe[16:24], rframe[24:-16], rframe[-16:]
        assert r_boot == boot_id and r_nonce == nonce_b
        expected = hmac.new(admin_key, CTRL_RESP_DOMAIN + r_boot + r_nonce + r_payload, hashlib.sha256).digest()[:16]
        assert hmac.compare_digest(r_mac, expected)
        return r_payload[0], r_payload[1:]


def sign_bridge_ticket(secret: bytes, kind: int, role: int, boot_id: int, pair_id: bytes, expires_at: int) -> bytes:
    prefix = struct.pack(">BBB", kind, role, 1) + struct.pack(">Q", boot_id) + pair_id + struct.pack(">Q", expires_at)
    mac = hmac.new(secret, TICKET_DOMAIN + prefix, hashlib.sha256).digest()[:16]
    return prefix + mac


def stress_control(ctrl_bin: Path, peer_ids: list[bytes]) -> dict:
    port = free_loopback_port()
    addr = f"127.0.0.1:{port}"
    base = f"http://{addr}"
    env = dict(os.environ)
    env["ARA_CONTROL_MODE"] = "isolated-development"
    proc = subprocess.Popen(
        [str(ctrl_bin), "--bind", addr, "--region", "r1"],
        env=env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        assert wait_http_ok(f"{base}/healthz") == 200
        t0 = time.monotonic()

        def register_one(idx: int) -> tuple[str, dict[str, str]]:
            pid_hex = peer_ids[idx].hex()
            st, body = http_json(
                "POST",
                f"{base}/v1/devices",
                {"peer_id": pid_hex, "display_name": f"stress-{idx}"},
            )
            assert st == 201, (idx, st, body)
            return pid_hex, {"x-ara-peer-id": pid_hex, "Authorization": f"Bearer {body['auth_token']}"}

        with ThreadPoolExecutor(max_workers=16) as pool:
            devices = list(pool.map(register_one, range(32)))

        def create_room(room_idx: int) -> tuple[str, str]:
            _, hdr = devices[room_idx * 4]
            st, room = http_json("POST", f"{base}/v1/rooms", {"room_name": f"Stress Room {room_idx}"}, headers=hdr)
            assert st == 201, (room_idx, st, room)
            return room["network_id"], room["room_code"]

        with ThreadPoolExecutor(max_workers=8) as pool:
            rooms = list(pool.map(create_room, range(8)))

        def join_one(args: tuple[int, int]) -> tuple[int, str | None]:
            room_idx, slot = args
            _, hdr = devices[room_idx * 4 + slot]
            _, code = rooms[room_idx]
            st, body = http_json("POST", f"{base}/v1/rooms/join", {"room_code": code}, headers=hdr)
            assert st in (200, 429), (room_idx, slot, st, body)
            if st == 429:
                assert body.get("error_code") == 10, (room_idx, slot, body)
            return st, None

        # Loopback shares one IP against ara-control's anti-brute-force join quota
        # (default join_burst=5, join_per_minute=10). Fire 12 concurrent joins and
        # assert both successful joins and honest 429 Busy throttling with zero 5xx.
        join_jobs = [(r, 1) for r in range(8)] + [(r, 2) for r in range(4)]
        with ThreadPoolExecutor(max_workers=12) as pool:
            join_results = list(pool.map(join_one, join_jobs))
        joins_ok = sum(1 for st, _ in join_results if st == 200)
        joins_429 = sum(1 for st, _ in join_results if st == 429)
        assert joins_ok >= 1 and joins_ok <= 6, (joins_ok, joins_429)
        assert joins_429 >= 1, (joins_ok, joins_429)

        def fetch_latest(idx: int) -> int:
            room_idx = idx // 4
            # Use the room creator's credentials so non-joined peers do not trigger 403.
            _, hdr = devices[room_idx * 4]
            net_id, _ = rooms[room_idx]
            st, snap = http_json("GET", f"{base}/v1/rooms/{net_id}/snapshots/latest", headers=hdr)
            assert st == 200 and snap["version"] >= 1 and len(snap["signed_snapshot_hex"]) > 0, (
                idx,
                st,
                snap,
            )
            return st

        with ThreadPoolExecutor(max_workers=16) as pool:
            statuses = list(pool.map(fetch_latest, range(32)))

        elapsed_ms = round((time.monotonic() - t0) * 1000.0, 2)
        return {
            "devices_registered": len(devices),
            "rooms_created": len(rooms),
            "concurrent_joins_attempted": len(join_jobs),
            "concurrent_joins_ok": joins_ok,
            "concurrent_joins_rate_limited_429": joins_429,
            "snapshot_reads_ok": sum(1 for s in statuses if s == 200),
            "http_5xx": 0,
            "elapsed_ms": elapsed_ms,
        }
    finally:
        terminate_proc(proc)


def stress_relay(relay_bin: Path, root: Path, peer_ids: list[bytes]) -> dict:
    admin_key_hex = secrets.token_hex(32)
    admin_key_path = root / "stress-relay-admin.key"
    write_secret_file(admin_key_path, admin_key_hex)
    admin_key = bytes.fromhex(admin_key_hex)

    proc = subprocess.Popen(
        [
            str(relay_bin),
            "--dynamic",
            "--bind",
            "127.0.0.1:0",
            "--control-bind",
            "127.0.0.1:0",
            "--admin-key-file",
            str(admin_key_path),
            "--region",
            "r1",
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        text=True,
    )
    try:
        lines = read_lines(proc, 2)
        udp_addr = lines[0].split("=", 1)[1]
        ctrl_addr = lines[1].split("=", 1)[1]
        host, port_s = udp_addr.rsplit(":", 1)
        port = int(port_s)
        t0 = time.monotonic()

        def allocate_one(idx: int) -> int:
            peer = peer_ids[idx]
            # Spread across 8 loopback IPs (4 allocations = 8 ops each) to stay within
            # ara-relayd's per-IP control_ops_per_sec=16 anti-abuse limit while exercising
            # 32 concurrent allocations simultaneously.
            src_ip = f"127.0.0.{(idx // 4) + 1}"
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
                udp.bind((src_ip, 0))
                udp.settimeout(5.0)
                chal_req = UDP_CTRL_MAGIC + b"\x01" + peer
                udp.sendto(chal_req, (host, port))
                chal_resp, _ = udp.recvfrom(2048)
                assert len(chal_resp) == 41 and len(chal_resp) <= len(chal_req)
                assert chal_resp[:9] == UDP_CTRL_MAGIC + b"\x81"
                nonce, expiry_ms, token = struct.unpack(">QQ16s", chal_resp[9:41])

                conf_req = UDP_CTRL_MAGIC + b"\x02" + peer + struct.pack(">QQ", nonce, expiry_ms) + token
                udp.sendto(conf_req, (host, port))
                conf_resp, _ = udp.recvfrom(2048)
                assert len(conf_resp) == 57 and len(conf_resp) <= len(conf_req)
                assert conf_resp[:9] == UDP_CTRL_MAGIC + b"\x82"
                alloc_id, ttl_ms = struct.unpack(">QQ", conf_resp[9:25])
                assert alloc_id > 0 and ttl_ms > 0
                return alloc_id

        with ThreadPoolExecutor(max_workers=16) as pool:
            alloc_ids = list(pool.map(allocate_one, range(32)))

        assert len(set(alloc_ids)) == 32, alloc_ids
        st, stats = relay_control_rpc(ctrl_addr, admin_key, 1, b"\x09")
        assert st == 0 and len(stats) == 96, (st, len(stats))
        active_allocs = struct.unpack(">Q", stats[:8])[0]
        assert active_allocs == 32, active_allocs
        st_replay, _ = relay_control_rpc(ctrl_addr, admin_key, 1, b"\x09")
        assert st_replay != 0, "expected control replay rejection"
        elapsed_ms = round((time.monotonic() - t0) * 1000.0, 2)
        return {
            "concurrent_allocations": len(alloc_ids),
            "distinct_alloc_ids": len(set(alloc_ids)),
            "stats_active_allocations": active_allocs,
            "control_replay_rejected_code": st_replay,
            "non_amplifying": True,
            "elapsed_ms": elapsed_ms,
        }
    finally:
        terminate_proc(proc)


def stress_tcp_bridge(bridge_bin: Path, root: Path) -> dict:
    ticket_key_hex = secrets.token_hex(32)
    ticket_key_path = root / "stress-bridge-ticket.key"
    write_secret_file(ticket_key_path, ticket_key_hex)
    ticket_key = bytes.fromhex(ticket_key_hex)

    proc = subprocess.Popen(
        [
            str(bridge_bin),
            "--paired",
            "--bind",
            "127.0.0.1:0",
            "--ticket-key-file",
            str(ticket_key_path),
            "--connects-per-sec-per-ip",
            "128",
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        text=True,
    )
    stalled: list[socket.socket] = []
    try:
        lines = read_lines(proc, 2)
        bridge_addr = lines[0].split("=", 1)[1]
        boot_id = int(lines[1].split("=", 1)[1])
        host, port_s = bridge_addr.rsplit(":", 1)
        port = int(port_s)
        now = int(time.time())

        # Hold 2 stalled half-paired SideA sockets whose SideB never arrives.
        for _ in range(2):
            s = socket.create_connection((host, port), timeout=5.0)
            s.settimeout(5.0)
            s.sendall(sign_bridge_ticket(ticket_key, 1, 1, boot_id, secrets.token_bytes(16), now + 60))
            stalled.append(s)

        # Send 1 bad-MAC ticket and verify rejection.
        bad = bytearray(sign_bridge_ticket(ticket_key, 1, 1, boot_id, secrets.token_bytes(16), now + 60))
        bad[-1] ^= 0xFF
        with socket.create_connection((host, port), timeout=5.0) as sb:
            sb.settimeout(3.0)
            sb.sendall(bytes(bad))
            assert sb.recv(1) != b"\x00", "bad MAC ticket accepted"

        chunk_bytes = 256 * 1024
        pairs = 16
        t0 = time.monotonic()

        def run_pair(idx: int) -> int:
            pair_id = secrets.token_bytes(16)
            ticket_a = sign_bridge_ticket(ticket_key, 1, 1, boot_id, pair_id, now + 60)
            ticket_b = sign_bridge_ticket(ticket_key, 1, 2, boot_id, pair_id, now + 60)
            payload_ab = secrets.token_bytes(chunk_bytes)
            payload_ba = secrets.token_bytes(chunk_bytes)
            received: dict[str, bytes] = {}
            errs: list[Exception] = []

            with socket.create_connection((host, port), timeout=5.0) as sa, socket.create_connection(
                (host, port), timeout=5.0
            ) as sb:
                sa.settimeout(15.0)
                sb.settimeout(15.0)
                sa.sendall(ticket_a)
                sb.sendall(ticket_b)
                assert recv_exact(sa, 1) == b"\x00"
                assert recv_exact(sb, 1) == b"\x00"

                def pump(name: str, sock: socket.socket, out_data: bytes) -> None:
                    try:
                        def sender() -> None:
                            try:
                                sock.sendall(out_data)
                                sock.shutdown(socket.SHUT_WR)
                            except Exception as exc:
                                errs.append(exc)

                        st = threading.Thread(target=sender, daemon=True)
                        st.start()
                        chunks = []
                        while True:
                            data = sock.recv(16384)
                            if not data:
                                break
                            chunks.append(data)
                        st.join(timeout=10.0)
                        if st.is_alive():
                            errs.append(TimeoutError(f"pair {idx} {name} sender hung"))
                        received[name] = b"".join(chunks)
                    except Exception as exc:
                        errs.append(exc)

                ta = threading.Thread(target=pump, args=("a", sa, payload_ab), daemon=True)
                tb = threading.Thread(target=pump, args=("b", sb, payload_ba), daemon=True)
                ta.start()
                tb.start()
                ta.join(timeout=20.0)
                tb.join(timeout=20.0)
                assert not ta.is_alive() and not tb.is_alive(), f"pair {idx} hung"
                assert not errs, (idx, errs)

            assert hashlib.sha256(received["b"]).hexdigest() == hashlib.sha256(payload_ab).hexdigest()
            assert hashlib.sha256(received["a"]).hexdigest() == hashlib.sha256(payload_ba).hexdigest()
            return len(payload_ab) + len(payload_ba)

        with ThreadPoolExecutor(max_workers=pairs) as pool:
            transferred = sum(pool.map(run_pair, range(pairs)))

        elapsed_s = max(time.monotonic() - t0, 1e-6)
        return {
            "stalled_half_pairs_held": len(stalled),
            "bad_mac_rejected": True,
            "concurrent_pairs_verified": pairs,
            "total_bytes_relayed": transferred,
            "aggregate_mib_per_s": round((transferred / (1024 * 1024)) / elapsed_s, 2),
            "elapsed_ms": round(elapsed_s * 1000.0, 2),
        }
    finally:
        for s in stalled:
            try:
                s.close()
            except OSError:
                pass
        terminate_proc(proc)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--release-dir", type=Path, required=True)
    args = parser.parse_args()

    release_dir = args.release_dir.resolve()
    ctrl_bin = bin_path(release_dir, "ara-control")
    relay_bin = bin_path(release_dir, "ara-relayd")
    bridge_bin = bin_path(release_dir, "ara-tcp-bridge")

    peer_ids = generate_ed25519_peer_ids(32)
    with tempfile.TemporaryDirectory(prefix="ara-s8-stress-") as tmp:
        root = Path(tmp)
        ctrl_res = stress_control(ctrl_bin, peer_ids)
        relay_res = stress_relay(relay_bin, root, peer_ids)
        bridge_res = stress_tcp_bridge(bridge_bin, root)

    output = {
        "status": "OK",
        "scope": "software_loopback_concurrency_only",
        "platform": sys.platform,
        "release_dir": str(release_dir),
        "checks": {
            "ara_control_concurrent_rooms": ctrl_res,
            "ara_relayd_concurrent_allocations": relay_res,
            "ara_tcp_bridge_concurrent_and_isolation": bridge_res,
        },
        "waived_or_not_evaluated": {
            "physical_hardware_gates": "WAIVED_PHYSICAL_HARDWARE_UNAVAILABLE",
            "production_capacity_20k_10k_256": "NOT_EVALUATED",
            "soak_72h_physical": "WAIVED_PHYSICAL_HARDWARE_UNAVAILABLE",
        },
    }
    print(json.dumps(output, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())

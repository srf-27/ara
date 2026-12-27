#!/usr/bin/env python3
"""Cross-process S7 software release verifier for Ara's 5 compiled binaries.

Verifies isolated loopback startup, readiness signals, lifecycle cleanup,
Desktop egui offscreen smoke + 1,024x120 stress, isolated install/upgrade/rollback/uninstall,
and records SHA-256 digests of the exact release executables.

Physical-hardware gates (dual hosts, physical NICs, 10GbE perf, real power-cut,
multi-DPI/IME/screen-reader, 72 h soak) remain WAIVED_PHYSICAL_HARDWARE_UNAVAILABLE
or NOT_EVALUATED and are NEVER fabricated here.
"""

from __future__ import annotations

import argparse
import ctypes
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

PEER_A_HEX = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
PEER_B_HEX = "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c"
CTRL_REQ_DOMAIN = b"Ara-Relay-Ctrl-Req-v1\0"
CTRL_RESP_DOMAIN = b"Ara-Relay-Ctrl-Resp-v1\0"
UDP_CTRL_MAGIC = b"ARACTRL1"
TICKET_DOMAIN = b"Ara-Tcp-Bridge-Ticket-v1\0"

BIN_NAMES = [
    "ara-client",
    "ara-desktop",
    "ara-control",
    "ara-relayd",
    "ara-tcp-bridge",
]


def bin_path(release_dir: Path, name: str) -> Path:
    suffix = ".exe" if os.name == "nt" else ""
    p = release_dir / f"{name}{suffix}"
    if not p.is_file():
        raise FileNotFoundError(f"missing release binary: {p}")
    return p


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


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


def wait_http_ok(url: str, timeout_s: float = 10.0) -> tuple[int, str]:
    deadline = time.monotonic() + timeout_s
    last_err = "not_started"
    while time.monotonic() < deadline:
        try:
            with urllib.request.urlopen(url, timeout=1.0) as resp:
                return resp.status, resp.read().decode("utf-8", errors="replace").strip()
        except Exception as exc:
            last_err = str(exc)
            time.sleep(0.1)
    raise RuntimeError(f"health check timed out for {url}: {last_err}")


def write_secret_file(path: Path, hex_secret: str) -> None:
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    fd = os.open(path, flags, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(hex_secret)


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
        try:
            item = out_q.get(timeout=remaining)
        except queue.Empty as exc:
            raise RuntimeError(f"timed out reading {count} lines (got {lines!r})") from exc
        if item is None:
            raise RuntimeError(f"process exited early rc={proc.poll()} lines={lines!r}")
        lines.append(item)
    return lines


def read_exact_byte(proc: subprocess.Popen, timeout_s: float = 10.0) -> bytes:
    assert proc.stdout is not None
    out_q: queue.Queue[bytes] = queue.Queue(maxsize=1)

    def _read() -> None:
        assert proc.stdout is not None
        try:
            out_q.put(proc.stdout.read(1))
        except Exception:
            out_q.put(b"")

    threading.Thread(target=_read, daemon=True).start()
    try:
        return out_q.get(timeout=timeout_s)
    except queue.Empty as exc:
        raise RuntimeError(f"timed out waiting for readiness byte (rc={proc.poll()})") from exc


def tcp_reachable(addr: str, timeout_s: float = 5.0) -> bool:
    host, port_s = addr.rsplit(":", 1)
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        try:
            with socket.create_connection((host, int(port_s)), timeout=0.5):
                return True
        except OSError:
            time.sleep(0.05)
    return False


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
    timeout_s: float = 5.0,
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


def verify_control_room_flow(ctrl_addr: str) -> dict:
    base = f"http://{ctrl_addr}"
    st_a, dev_a = http_json("POST", f"{base}/v1/devices", {"peer_id": PEER_A_HEX, "display_name": "s7-a"})
    assert st_a == 201, (st_a, dev_a)
    st_b, dev_b = http_json("POST", f"{base}/v1/devices", {"peer_id": PEER_B_HEX, "display_name": "s7-b"})
    assert st_b == 201, (st_b, dev_b)
    hdr_a = {"x-ara-peer-id": PEER_A_HEX, "Authorization": f"Bearer {dev_a['auth_token']}"}
    hdr_b = {"x-ara-peer-id": PEER_B_HEX, "Authorization": f"Bearer {dev_b['auth_token']}"}

    st_room, room = http_json("POST", f"{base}/v1/rooms", {"room_name": "S7 Loopback Room"}, headers=hdr_a)
    assert st_room == 201, (st_room, room)
    net_id = room["network_id"]
    room_code = room["room_code"]
    wrong_code = "000000" if room_code != "000000" else "999999"

    st_unauth, _ = http_json("GET", f"{base}/v1/rooms/{net_id}/snapshots/latest")
    assert st_unauth == 401, st_unauth
    st_bad_join, _ = http_json("POST", f"{base}/v1/rooms/join", {"room_code": wrong_code}, headers=hdr_b)
    assert 400 <= st_bad_join < 500, st_bad_join

    st_join, joined = http_json("POST", f"{base}/v1/rooms/join", {"room_code": room_code}, headers=hdr_b)
    assert st_join == 200 and joined["snapshot"]["version"] == 2, (st_join, joined)
    st_snap, snap = http_json("GET", f"{base}/v1/rooms/{net_id}/snapshots/latest", headers=hdr_b)
    assert st_snap == 200 and snap["version"] == 2 and len(snap["signed_snapshot_hex"]) > 0, (st_snap, snap)
    return {
        "devices_registered": 2,
        "unauth_rejected": st_unauth,
        "bad_room_code_rejected": st_bad_join,
        "snapshot_version": snap["version"],
        "signed_snapshot_bytes": len(snap["signed_snapshot_hex"]) // 2,
    }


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
        assert 16 + 8 + 1 + 16 <= rlen <= 4096, f"unexpected relay response length: {rlen}"
        rframe = recv_exact(sock, rlen)
        assert len(rframe) >= 16 + 8 + 1 + 16, len(rframe)
        r_boot, r_nonce, r_payload, r_mac = rframe[:16], rframe[16:24], rframe[24:-16], rframe[-16:]
        assert r_boot == boot_id and r_nonce == nonce_b
        expected = hmac.new(admin_key, CTRL_RESP_DOMAIN + r_boot + r_nonce + r_payload, hashlib.sha256).digest()[:16]
        assert hmac.compare_digest(r_mac, expected), "relay control response MAC mismatch"
        return r_payload[0], r_payload[1:]


def verify_relay_dynamic_flow(udp_addr: str, ctrl_addr: str, admin_key: bytes) -> dict:
    st0, stats0 = relay_control_rpc(ctrl_addr, admin_key, 1, b"\x09")
    assert st0 == 0 and len(stats0) == 96, (st0, len(stats0))
    alloc0 = struct.unpack(">Q", stats0[:8])[0]
    assert alloc0 == 0, alloc0

    st_rep, _ = relay_control_rpc(ctrl_addr, admin_key, 1, b"\x09")
    assert st_rep != 0, "expected control nonce replay rejection"

    host, port_s = udp_addr.rsplit(":", 1)
    peer = bytes.fromhex(PEER_A_HEX)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
        udp.settimeout(5.0)
        chal_req = UDP_CTRL_MAGIC + b"\x01" + peer
        assert len(chal_req) == 41
        udp.sendto(chal_req, (host, int(port_s)))
        chal_resp, _ = udp.recvfrom(2048)
        assert len(chal_resp) == 41 and chal_resp[:9] == UDP_CTRL_MAGIC + b"\x81", len(chal_resp)
        nonce, expiry_ms, token = struct.unpack(">QQ16s", chal_resp[9:41])

        conf_req = UDP_CTRL_MAGIC + b"\x02" + peer + struct.pack(">QQ", nonce, expiry_ms) + token
        assert len(conf_req) == 73
        udp.sendto(conf_req, (host, int(port_s)))
        conf_resp, _ = udp.recvfrom(2048)
        assert len(conf_resp) == 57 and conf_resp[:9] == UDP_CTRL_MAGIC + b"\x82", len(conf_resp)
        alloc_id, ttl_ms = struct.unpack(">QQ", conf_resp[9:25])
        assert alloc_id > 0 and ttl_ms > 0, (alloc_id, ttl_ms)

    st1, stats1 = relay_control_rpc(ctrl_addr, admin_key, 2, b"\x09")
    assert st1 == 0 and len(stats1) == 96
    alloc1 = struct.unpack(">Q", stats1[:8])[0]
    assert alloc1 == 1, alloc1
    return {
        "control_replay_rejected_code": st_rep,
        "udp_challenge_non_amplifying": len(chal_resp) <= len(chal_req),
        "udp_confirm_non_amplifying": len(conf_resp) <= len(conf_req),
        "allocations_after_confirm": alloc1,
        "allocation_id": alloc_id,
    }


def sign_bridge_ticket(secret: bytes, kind: int, role: int, boot_id: int, pair_id: bytes, expires_at: int) -> bytes:
    prefix = struct.pack(">BBB", kind, role, 1) + struct.pack(">Q", boot_id) + pair_id + struct.pack(">Q", expires_at)
    mac = hmac.new(secret, TICKET_DOMAIN + prefix, hashlib.sha256).digest()[:16]
    return prefix + mac


def verify_tcp_bridge_flow(bridge_addr: str, boot_id: int, ticket_key: bytes) -> dict:
    host, port_s = bridge_addr.rsplit(":", 1)
    port = int(port_s)
    now = int(time.time())

    # Negative: tampered MAC and expired ticket must both fail without 0x00 OK.
    bad_pair = secrets.token_bytes(16)
    tampered = bytearray(sign_bridge_ticket(ticket_key, 1, 1, boot_id, bad_pair, now + 60))
    tampered[-1] ^= 0xFF
    with socket.create_connection((host, port), timeout=5.0) as s:
        s.settimeout(3.0)
        s.sendall(bytes(tampered))
        resp = s.recv(1)
        assert resp != b"\x00", f"tampered ticket accepted: {resp!r}"

    expired = sign_bridge_ticket(ticket_key, 1, 1, boot_id, secrets.token_bytes(16), now - 10)
    with socket.create_connection((host, port), timeout=5.0) as s:
        s.settimeout(3.0)
        s.sendall(expired)
        resp = s.recv(1)
        assert resp != b"\x00", f"expired ticket accepted: {resp!r}"

    # Positive: pair SideA & SideB, relay 256 KiB concurrently each way with half-close.
    pair_id = secrets.token_bytes(16)
    ticket_a = sign_bridge_ticket(ticket_key, 1, 1, boot_id, pair_id, now + 60)
    ticket_b = sign_bridge_ticket(ticket_key, 1, 2, boot_id, pair_id, now + 60)
    payload_ab = secrets.token_bytes(256 * 1024)
    payload_ba = secrets.token_bytes(256 * 1024)
    received: dict[str, bytes] = {}
    errors: list[Exception] = []

    with socket.create_connection((host, port), timeout=5.0) as sa, socket.create_connection((host, port), timeout=5.0) as sb:
        sa.settimeout(10.0)
        sb.settimeout(10.0)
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
                        errors.append(exc)

                st = threading.Thread(target=sender, daemon=True)
                st.start()
                chunks = []
                while True:
                    data = sock.recv(16384)
                    if not data:
                        break
                    chunks.append(data)
                st.join(timeout=5.0)
                if st.is_alive():
                    errors.append(TimeoutError(f"{name} sender thread did not finish"))
                received[name] = b"".join(chunks)
            except Exception as exc:
                errors.append(exc)

        ta = threading.Thread(target=pump, args=("a", sa, payload_ab), daemon=True)
        tb = threading.Thread(target=pump, args=("b", sb, payload_ba), daemon=True)
        ta.start()
        tb.start()
        ta.join(timeout=15.0)
        tb.join(timeout=15.0)
        assert not ta.is_alive() and not tb.is_alive(), "tcp bridge pump thread timed out"
        assert not errors, errors

    assert hashlib.sha256(received["b"]).hexdigest() == hashlib.sha256(payload_ab).hexdigest()
    assert hashlib.sha256(received["a"]).hexdigest() == hashlib.sha256(payload_ba).hexdigest()

    # Reuse of tombstoned pair_id must be rejected with STATUS_CONFLICT (0x03).
    with socket.create_connection((host, port), timeout=5.0) as s:
        s.settimeout(3.0)
        s.sendall(ticket_a)
        assert recv_exact(s, 1) == b"\x03"

    return {
        "bytes_a_to_b": len(payload_ab),
        "bytes_b_to_a": len(payload_ba),
        "half_close_sha256_verified": True,
        "tampered_rejected": True,
        "expired_rejected": True,
        "replay_conflict_code": 3,
    }


def _pb_varint(val: int) -> bytes:
    out = bytearray()
    while True:
        b = val & 0x7F
        val >>= 7
        if val:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def _pb_bytes(tag: int, data: bytes) -> bytes:
    return _pb_varint((tag << 3) | 2) + _pb_varint(len(data)) + data


def _pb_read_varint(buf: bytes, pos: int) -> tuple[int, int]:
    shift = 0
    val = 0
    while True:
        if pos >= len(buf) or shift > 63:
            raise ValueError("invalid protobuf varint")
        b = buf[pos]
        pos += 1
        val |= (b & 0x7F) << shift
        if not (b & 0x80):
            return val, pos
        shift += 7


def _pb_parse_fields(buf: bytes) -> list[tuple[int, int, bytes | int]]:
    out: list[tuple[int, int, bytes | int]] = []
    pos = 0
    while pos < len(buf):
        key, pos = _pb_read_varint(buf, pos)
        tag = key >> 3
        wt = key & 7
        if wt == 0:
            v, pos = _pb_read_varint(buf, pos)
            out.append((tag, wt, v))
        elif wt == 2:
            ln, pos = _pb_read_varint(buf, pos)
            if pos + ln > len(buf):
                raise ValueError("truncated protobuf length-delimited field")
            out.append((tag, wt, buf[pos : pos + ln]))
            pos += ln
        else:
            raise ValueError(f"unsupported protobuf wire type {wt}")
    return out


def process_exited(pid: int, timeout_s: float = 3.0) -> bool:
    k32 = None
    if os.name == "nt":
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.OpenProcess.argtypes = [ctypes.c_uint32, ctypes.c_int, ctypes.c_uint32]
        k32.OpenProcess.restype = ctypes.c_void_p
        k32.GetExitCodeProcess.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_uint32)]
        k32.GetExitCodeProcess.restype = ctypes.c_int
        k32.CloseHandle.argtypes = [ctypes.c_void_p]
        k32.CloseHandle.restype = ctypes.c_int
    deadline = time.monotonic() + timeout_s
    while True:
        if os.name == "nt":
            assert k32 is not None
            handle = k32.OpenProcess(0x1000, False, int(pid))
            if not handle:
                if ctypes.get_last_error() == 87:  # ERROR_INVALID_PARAMETER
                    return True
            else:
                try:
                    exit_code = ctypes.c_uint32(0)
                    ok = k32.GetExitCodeProcess(handle, ctypes.byref(exit_code))
                    if ok and exit_code.value != 259:  # STILL_ACTIVE
                        return True
                finally:
                    k32.CloseHandle(handle)
        else:
            try:
                os.kill(int(pid), 0)
            except ProcessLookupError:
                return True
            except PermissionError:
                return False
        if time.monotonic() >= deadline:
            return False
        time.sleep(0.05)


def encode_policy_canonical(
    mode: int,
    tcp_split: bool,
    redundancy: bool,
    file_bytes_per_sec: int,
    disable_offload: bool,
) -> bytes:
    out = bytearray()
    if mode:
        out.extend(_pb_varint((1 << 3) | 0) + _pb_varint(mode))
    if tcp_split:
        out.extend(_pb_varint((2 << 3) | 0) + _pb_varint(1))
    if redundancy:
        out.extend(_pb_varint((3 << 3) | 0) + _pb_varint(1))
    if file_bytes_per_sec:
        out.extend(_pb_varint((4 << 3) | 0) + _pb_varint(file_bytes_per_sec))
    if disable_offload:
        out.extend(_pb_varint((5 << 3) | 0) + _pb_varint(1))
    return bytes(out)


def _decode_policy(raw: bytes) -> dict:
    mode = 0
    tcp_split = False
    redundancy = False
    file_bytes_per_sec = 0
    disable_offload = False
    for tag, wt, val in _pb_parse_fields(raw):
        if tag == 1 and wt == 0:
            mode = int(val)
        elif tag == 2 and wt == 0:
            tcp_split = bool(val)
        elif tag == 3 and wt == 0:
            redundancy = bool(val)
        elif tag == 4 and wt == 0:
            file_bytes_per_sec = int(val)
        elif tag == 5 and wt == 0:
            disable_offload = bool(val)
    return {
        "mode": mode,
        "tcp_split": tcp_split,
        "redundancy": redundancy,
        "file_bytes_per_sec": file_bytes_per_sec,
        "disable_offload": disable_offload,
    }


def encode_c7_v2_request(req_id: int, cmd_wire: bytes) -> bytes:
    env = (
        _pb_varint((1 << 3) | 0)
        + _pb_varint(2)
        + _pb_varint((2 << 3) | 0)
        + _pb_varint(req_id)
        + _pb_bytes(3, cmd_wire)
    )
    return struct.pack(">I", len(env)) + env


def decode_c7_v2_response(frame: bytes) -> tuple[int, str, object]:
    fields = _pb_parse_fields(frame)
    ver = 0
    req_id = 0
    body_kind = ""
    body_val: object = None
    for tag, wt, val in fields:
        if tag == 1 and wt == 0:
            ver = int(val)
        elif tag == 2 and wt == 0:
            req_id = int(val)
        elif tag == 4 and wt == 0:
            body_kind, body_val = "error", int(val)
        elif tag == 5 and wt == 2:
            rev = 0
            preferred: dict | None = None
            effective: dict | None = None
            for ptag, pwt, pval in _pb_parse_fields(bytes(val)):
                if ptag == 1 and pwt == 0:
                    rev = int(pval)
                elif ptag == 2 and pwt == 2:
                    preferred = _decode_policy(bytes(pval))
                elif ptag == 3 and pwt == 2:
                    effective = _decode_policy(bytes(pval))
            body_kind, body_val = "policy_state", {
                "revision": rev,
                "preferred": preferred,
                "effective": effective,
            }
        elif tag == 7 and wt == 2:
            start = 0
            end_inclusive = 0
            for rtag, rwt, rval in _pb_parse_fields(bytes(val)):
                if rtag == 1 and rwt == 0:
                    start = int(rval)
                elif rtag == 2 and rwt == 0:
                    end_inclusive = int(rval)
            body_kind, body_val = "request_range", {
                "start": start,
                "end_inclusive": end_inclusive,
            }
        elif tag == 8 and wt == 2:
            body_kind, body_val = "file_grant", bytes(val)
        elif tag == 9 and wt == 2:
            body_kind, body_val = "success", None
    assert ver == 2, f"unexpected C7 v2 version {ver}"
    return req_id, body_kind, body_val


def encode_c7_v1_request(req_id: int, cmd_tag: int, payload: bytes = b"") -> bytes:
    req_msg = _pb_bytes(cmd_tag, payload)
    env = _pb_varint((1 << 3) | 0) + _pb_varint(1) + _pb_varint((2 << 3) | 0) + _pb_varint(req_id) + _pb_bytes(3, req_msg)
    return struct.pack(">I", len(env)) + env


def decode_c7_v1_response(frame: bytes) -> tuple[int, str, object]:
    fields = _pb_parse_fields(frame)
    ver = 0
    req_id = 0
    body_kind = ""
    body_val: object = None
    for tag, wt, val in fields:
        if tag == 1 and wt == 0:
            ver = int(val)
        elif tag == 2 and wt == 0:
            req_id = int(val)
        elif tag == 4 and wt == 2:
            body_kind, body_val = "success", None
        elif tag == 5 and wt == 0:
            body_kind, body_val = "error", int(val)
        elif tag == 7 and wt == 2:
            body_kind, body_val = "room_code", bytes(val).decode("utf-8")
        elif tag == 8 and wt == 0:
            body_kind, body_val = "transfer_id", int(val)
        elif tag == 9 and wt == 2:
            body_kind, body_val = "diagnostics_grant", bytes(val)
        elif tag == 6 and wt == 2:
            room_name: str | None = None
            peers: list[tuple[str, int, int]] = []
            transfers: list[tuple[int, str, int, int, bool, int]] = []
            for stag, swt, sval in _pb_parse_fields(bytes(val)):
                if stag == 2 and swt == 2:
                    room_name = bytes(sval).decode("utf-8")
                elif stag == 3 and swt == 2:
                    pid_hex = ""
                    path_id = 0
                    path_kind = 0  # proto3 omits default enum value Offline (0) on the wire
                    for ptag, pwt, pval in _pb_parse_fields(bytes(sval)):
                        if ptag == 1 and pwt == 2:
                            pid_hex = bytes(pval).hex()
                        elif ptag == 2 and pwt == 0:
                            path_id = int(pval)
                        elif ptag == 3 and pwt == 0:
                            path_kind = int(pval)
                    peers.append((pid_hex, path_kind, path_id))
                elif stag == 4 and swt == 2:
                    tid = 0
                    dname = ""
                    size = 0
                    persisted = 0
                    incoming = False
                    tstate = 0
                    for ttag, twt, tval in _pb_parse_fields(bytes(sval)):
                        if ttag == 1 and twt == 0:
                            tid = int(tval)
                        elif ttag == 3 and twt == 2:
                            dname = bytes(tval).decode("utf-8")
                        elif ttag == 4 and twt == 0:
                            size = int(tval)
                        elif ttag == 5 and twt == 0:
                            persisted = int(tval)
                        elif ttag == 7 and twt == 0:
                            incoming = bool(tval)
                        elif ttag == 8 and twt == 0:
                            tstate = int(tval)
                    transfers.append((tid, dname, size, persisted, incoming, tstate))
            body_kind, body_val = "snapshot", {
                "room_name": room_name,
                "peers": peers,
                "transfers": transfers,
            }
    assert ver == 1, f"unexpected C7 version {ver}"
    return req_id, body_kind, body_val


class _C7Client:
    def __init__(self, endpoint: str | Path) -> None:
        self._sock: socket.socket | None = None
        self._pipe = None
        deadline = time.monotonic() + 5.0
        while True:
            try:
                if os.name == "nt":
                    self._pipe = open(str(endpoint), "r+b", buffering=0)
                else:
                    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                    s.settimeout(5.0)
                    s.connect(str(endpoint))
                    self._sock = s
                return
            except OSError:
                if time.monotonic() >= deadline:
                    raise
                time.sleep(0.05)

    def _read_exact(self, n: int) -> bytes:
        if self._sock is not None:
            return recv_exact(self._sock, n)
        assert self._pipe is not None
        buf = bytearray()
        while len(buf) < n:
            chunk = self._pipe.read(n - len(buf))
            if not chunk:
                raise EOFError(f"short pipe read {len(buf)}/{n}")
            buf.extend(chunk)
        return bytes(buf)

    def call(self, req_id: int, cmd_tag: int, payload: bytes = b"") -> tuple[int, str, object]:
        frame = encode_c7_v1_request(req_id, cmd_tag, payload)
        if self._sock is not None:
            self._sock.sendall(frame)
        else:
            assert self._pipe is not None
            self._pipe.write(frame)
        rlen = struct.unpack(">I", self._read_exact(4))[0]
        assert 1 <= rlen <= 256 * 1024, rlen
        return decode_c7_v1_response(self._read_exact(rlen))

    def call_v2(self, req_id: int, cmd_wire: bytes) -> tuple[int, str, object]:
        frame = encode_c7_v2_request(req_id, cmd_wire)
        if self._sock is not None:
            self._sock.sendall(frame)
        else:
            assert self._pipe is not None
            self._pipe.write(frame)
        rlen = struct.unpack(">I", self._read_exact(4))[0]
        assert 1 <= rlen <= 256 * 1024, rlen
        return decode_c7_v2_response(self._read_exact(rlen))

    def close(self) -> None:
        if self._sock is not None:
            self._sock.close()
            self._sock = None
        if self._pipe is not None:
            self._pipe.close()
            self._pipe = None


def verify_two_daemons_with_control(
    client_bin: Path, ctrl_addr: str, root: Path
) -> tuple[dict, dict]:
    # Negative: non-loopback plaintext --control-url must be refused immediately.
    bad_dir = root / "daemon-bad"
    bad_dir.mkdir(mode=0o700)
    bad_cmd = [
        str(client_bin),
        "daemon",
        "--state-dir",
        str(bad_dir),
        "--control-url",
        "http://1.1.1.1:8080",
    ]
    if os.name == "nt":
        bad_cmd.extend(["--pipe-name", f"\\\\.\\pipe\\ara-s7-bad-{os.getpid()}-{secrets.token_hex(4)}"])
    else:
        bad_cmd.extend(["--socket-path", str(bad_dir / "control.sock")])
    bad_rc = subprocess.run(bad_cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10).returncode
    assert bad_rc != 0, "non-loopback --control-url must be rejected"

    dir_a = root / "daemon-ctrl-a"
    dir_b = root / "daemon-ctrl-b"
    dir_a.mkdir(mode=0o700)
    dir_b.mkdir(mode=0o700)
    ep_a: str | Path = (
        f"\\\\.\\pipe\\ara-s7-a-{os.getpid()}-{secrets.token_hex(4)}"
        if os.name == "nt"
        else dir_a / "control.sock"
    )
    ep_b: str | Path = (
        f"\\\\.\\pipe\\ara-s7-b-{os.getpid()}-{secrets.token_hex(4)}"
        if os.name == "nt"
        else dir_b / "control.sock"
    )

    def start_daemon(state_dir: Path, ep: str | Path, name: str) -> subprocess.Popen:
        cmd = [
            str(client_bin),
            "daemon",
            "--state-dir",
            str(state_dir),
            "--control-url",
            f"http://{ctrl_addr}",
            "--display-name",
            name,
            "--signal-ready",
        ]
        cmd.extend(["--pipe-name" if os.name == "nt" else "--socket-path", str(ep)])
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        try:
            ready = read_exact_byte(proc, timeout_s=10.0)
            assert ready == b"\x01", (name, ready, proc.poll())
        except Exception:
            terminate_proc(proc)
            raise
        return proc

    proc_a = None
    proc_b = None
    cli_a = None
    cli_b = None
    try:
        proc_a = start_daemon(dir_a, ep_a, "s7-daemon-a")
        proc_b = start_daemon(dir_b, ep_b, "s7-daemon-b")
        cli_a = _C7Client(ep_a)
        cli_b = _C7Client(ep_b)

        # 1. Daemon A creates a real room on ara-control via C7 CreateRoom (tag 14).
        rid, kind, val = cli_a.call(1, 14, b"S7 Multi-Daemon Room")
        assert rid == 1 and kind == "room_code" and isinstance(val, str) and len(val) == 6, (rid, kind, val)
        room_code = val
        wrong_code = "000000" if room_code != "000000" else "999999"

        # 2. Daemon B fails JoinRoom (tag 15) with wrong code (ErrorCode::NotFound == 11).
        rid_bad, kind_bad, val_bad = cli_b.call(1, 15, wrong_code.encode("ascii"))
        assert rid_bad == 1 and kind_bad == "error" and val_bad == 11, (rid_bad, kind_bad, val_bad)

        # 3. Daemon B joins with valid code and discovers Daemon A via signed snapshot.
        rid_j, kind_j, val_j = cli_b.call(2, 15, room_code.encode("ascii"))
        assert rid_j == 2 and kind_j == "success", (rid_j, kind_j, val_j)

        # 4. Wait for both daemons to exchange candidates, complete mTLS 1.3 + SESSION_BIND
        # over ALPN ara-peer/2, and report live PathKind::Direct (1) with matching path_id > 0.
        deadline = time.monotonic() + 8.0
        req_a = 2
        req_b = 3
        snap_a: dict = {}
        snap_b: dict = {}
        while time.monotonic() < deadline:
            _, s_kind_a, cur_a = cli_a.call(req_a, 10)
            req_a += 1
            _, s_kind_b, cur_b = cli_b.call(req_b, 10)
            req_b += 1
            assert s_kind_a == "snapshot" and isinstance(cur_a, dict), (s_kind_a, cur_a)
            assert s_kind_b == "snapshot" and isinstance(cur_b, dict), (s_kind_b, cur_b)
            snap_a = cur_a
            snap_b = cur_b
            if (
                len(snap_a["peers"]) == 1
                and snap_a["peers"][0][1] == 1
                and snap_a["peers"][0][2] > 0
                and len(snap_b["peers"]) == 1
                and snap_b["peers"][0][1] == 1
                and snap_b["peers"][0][2] > 0
            ):
                break
            time.sleep(0.25)
        assert snap_b.get("room_name") == "S7 Multi-Daemon Room", snap_b
        assert len(snap_a["peers"]) == 1 and snap_a["peers"][0][1] == 1 and snap_a["peers"][0][2] > 0, snap_a
        assert len(snap_b["peers"]) == 1 and snap_b["peers"][0][1] == 1 and snap_b["peers"][0][2] > 0, snap_b
        assert snap_a["peers"][0][0] != snap_b["peers"][0][0], "peer IDs must be distinct"
        assert snap_a["peers"][0][2] == snap_b["peers"][0][2], (
            f"mismatched Direct path_id: A={snap_a['peers'][0][2]} B={snap_b['peers'][0][2]}"
        )
        matched_path_id = snap_a["peers"][0][2]
        peer_b_bytes = bytes.fromhex(snap_a["peers"][0][0])

        # 4b. Check 14: Live 1 MiB C6 v2 file transfer via C7 v2 IssueFileGrant + v1 SendFile/AcceptFile.
        xfer_dir = root / "live-xfer-files"
        xfer_dir.mkdir(mode=0o700)
        src_1m = xfer_dir / "s7-live-1m.bin"
        dst_1m = xfer_dir / "s7-recv-1m.bin"
        payload_1m = secrets.token_bytes(1024 * 1024)
        src_1m.write_bytes(payload_1m)
        src_sha256 = hashlib.sha256(payload_1m).hexdigest()

        def encode_issue_grant(purpose: int, path_str: str) -> bytes:
            inner = _pb_varint((1 << 3) | 0) + _pb_varint(purpose) + _pb_bytes(2, path_str.encode("utf-8"))
            return _pb_bytes(14, inner)

        def encode_set_peer_file_grant(target_bytes: bytes, allow: bool, ttl: int) -> bytes:
            inner = _pb_bytes(1, target_bytes)
            if allow:
                inner += _pb_varint((2 << 3) | 0) + _pb_varint(1)
            if ttl:
                inner += _pb_varint((3 << 3) | 0) + _pb_varint(ttl)
            return _pb_bytes(15, inner)

        # Negative: relative path rejected with InvalidFrame (3).
        rel_rid = req_a
        req_a += 1
        _, r_kind, r_val = cli_a.call_v2(rel_rid, encode_issue_grant(1, "relative/file.bin"))
        assert r_kind == "error" and r_val == 3, (r_kind, r_val)

        # Negative checks: symlink source rejected on POSIX; existing destination rejected on both OSes.
        symlink_rejected = False
        existing_dest_rejected = False
        if os.name == "posix":
            sym_src = xfer_dir / "sym-1m.bin"
            os.symlink(src_1m, sym_src)
            sym_rid = req_a
            req_a += 1
            _, s_kind, s_val = cli_a.call_v2(sym_rid, encode_issue_grant(1, str(sym_src)))
            assert s_kind == "error" and s_val == 5, (s_kind, s_val)
            symlink_rejected = True
        existing_file = xfer_dir / "already-exists.bin"
        existing_file.write_bytes(b"x")
        ex_rid = req_b
        req_b += 1
        _, ex_kind, ex_val = cli_b.call_v2(ex_rid, encode_issue_grant(2, str(existing_file)))
        assert ex_kind == "error" and ex_val == 5, (ex_kind, ex_val)
        existing_dest_rejected = True

        # Issue source grant on A, verify retry returns Replay (8) instead of re-emitting secret token.
        g_deny_rid = req_a
        req_a += 1
        issue_deny_wire = encode_issue_grant(1, str(src_1m))
        _, gd_kind, gd_val = cli_a.call_v2(g_deny_rid, issue_deny_wire)
        assert gd_kind == "file_grant" and isinstance(gd_val, bytes) and len(gd_val) == 16, (gd_kind, gd_val)
        _, gr_kind, gr_val = cli_a.call_v2(g_deny_rid, issue_deny_wire)
        assert gr_kind == "error" and gr_val == 8, (gr_kind, gr_val)

        # Negative: default allow_files=false in real ara-control fails closed (Failed=5, persisted=0, B sees []).
        deny_send_rid = req_a
        req_a += 1
        ds_r, ds_k, ds_v = cli_a.call(deny_send_rid, 17, _pb_bytes(1, peer_b_bytes) + _pb_bytes(2, gd_val))
        assert ds_r == deny_send_rid and ds_k == "transfer_id" and isinstance(ds_v, int) and ds_v > 0, (ds_r, ds_k, ds_v)
        deny_tid = ds_v
        deny_deadline = time.monotonic() + 5.0
        deny_failed = False
        while time.monotonic() < deny_deadline:
            _, _, sa_deny = cli_a.call(req_a, 10)
            req_a += 1
            assert isinstance(sa_deny, dict)
            for tid, _dn, _sz, pers, _inc, st in sa_deny["transfers"]:
                if tid == deny_tid and st == 5 and pers == 0:
                    deny_failed = True
                    break
            if deny_failed:
                break
            time.sleep(0.1)
        assert deny_failed, "default allow_files=false did not fail closed"
        _, _, sb_deny = cli_b.call(req_b, 10)
        req_b += 1
        assert isinstance(sb_deny, dict) and not sb_deny["transfers"], sb_deny

        # Negative: non-owner B cannot grant file ACL on ara-control (Forbidden=5).
        peer_a_bytes = bytes.fromhex(snap_b["peers"][0][0])
        no_rid = req_b
        req_b += 1
        _, no_kind, no_val = cli_b.call_v2(no_rid, encode_set_peer_file_grant(peer_a_bytes, True, 300))
        assert no_kind == "error" and no_val == 5, (no_kind, no_val)

        # Owner A grants allow_files=true for self and B via real ara-control signed snapshots.
        ga_self_rid = req_a
        req_a += 1
        _, gas_k, gas_v = cli_a.call_v2(ga_self_rid, encode_set_peer_file_grant(b"\x00" * 32, True, 300))
        assert gas_k == "success", (gas_k, gas_v)
        ga_b_rid = req_a
        req_a += 1
        _, gab_k, gab_v = cli_a.call_v2(ga_b_rid, encode_set_peer_file_grant(peer_b_bytes, True, 300))
        assert gab_k == "success", (gab_k, gab_v)
        # Allow daemon B's 2 s snapshot poll loop to fetch and verify the updated signed snapshot.
        time.sleep(2.5)

        # Positive: fresh source grant on A -> live 1 MiB C6 v2 transfer -> B accepts -> Complete + SHA-256.
        g_send_rid = req_a
        req_a += 1
        _, gs_kind, gs_val = cli_a.call_v2(g_send_rid, encode_issue_grant(1, str(src_1m)))
        assert gs_kind == "file_grant" and isinstance(gs_val, bytes) and len(gs_val) == 16, (gs_kind, gs_val)

        send_payload = _pb_bytes(1, peer_b_bytes) + _pb_bytes(2, gs_val)
        send_rid = req_a
        req_a += 1
        s_rid_r, s_kind, s_val = cli_a.call(send_rid, 17, send_payload)
        assert s_rid_r == send_rid and s_kind == "transfer_id" and isinstance(s_val, int) and s_val > 0, (
            s_rid_r,
            s_kind,
            s_val,
        )
        sender_tid = s_val

        # Poll B until incoming Offered transfer appears.
        offer_deadline = time.monotonic() + 8.0
        recv_tid = 0
        while time.monotonic() < offer_deadline:
            _, b_kind, b_snap = cli_b.call(req_b, 10)
            req_b += 1
            assert b_kind == "snapshot" and isinstance(b_snap, dict)
            for tid, dname, sz, _pers, inc, st in b_snap["transfers"]:
                if inc and dname == "s7-live-1m.bin" and sz == len(payload_1m) and st == 0:
                    recv_tid = tid
                    break
            if recv_tid > 0:
                break
            time.sleep(0.1)
        assert recv_tid > 0, "daemon B did not receive live Offered transfer"

        # Issue destination grant on B and accept transfer.
        g_recv_rid = req_b
        req_b += 1
        _, gdst_kind, gdst_val = cli_b.call_v2(g_recv_rid, encode_issue_grant(2, str(dst_1m)))
        assert gdst_kind == "file_grant" and isinstance(gdst_val, bytes) and len(gdst_val) == 16, (
            gdst_kind,
            gdst_val,
        )
        acc_payload = _pb_varint((1 << 3) | 0) + _pb_varint(recv_tid) + _pb_bytes(2, gdst_val)
        acc_rid = req_b
        req_b += 1
        a_rid_r, a_kind, a_val = cli_b.call(acc_rid, 18, acc_payload)
        assert a_rid_r == acc_rid and a_kind == "success", (a_rid_r, a_kind, a_val)

        # Wait for both daemons to report Complete (3) with persisted == 1 MiB.
        xfer_deadline = time.monotonic() + 15.0
        sender_done = False
        recv_done = False
        while time.monotonic() < xfer_deadline:
            _, _, sa = cli_a.call(req_a, 10)
            req_a += 1
            _, _, sb = cli_b.call(req_b, 10)
            req_b += 1
            assert isinstance(sa, dict) and isinstance(sb, dict)
            for tid, _dn, _sz, pers, _inc, st in sa["transfers"]:
                if tid == sender_tid:
                    assert st != 5, f"sender transfer failed: {sa}"
                    if st == 3 and pers == len(payload_1m):
                        sender_done = True
            for tid, _dn, _sz, pers, _inc, st in sb["transfers"]:
                if tid == recv_tid:
                    assert st != 5, f"receiver transfer failed: {sb}"
                    if st == 3 and pers == len(payload_1m):
                        recv_done = True
            if sender_done and recv_done:
                break
            time.sleep(0.1)
        assert sender_done and recv_done, "live 1 MiB daemon transfer did not complete in time"
        dst_sha256 = hashlib.sha256(dst_1m.read_bytes()).hexdigest()
        assert dst_sha256 == src_sha256, f"sha256 mismatch: {dst_sha256} != {src_sha256}"
        live_xfer = {
            "bytes": len(payload_1m),
            "default_acl_fail_closed": True,
            "non_owner_grant_rejected_code": 5,
            "owner_grants_applied": True,
            "sha256_verified": True,
            "grant_replay_rejected_code": 8,
            "relative_path_rejected_code": 3,
            "existing_dest_rejected_code": 5 if existing_dest_rejected else None,
            "symlink_rejected_code": 5 if symlink_rejected else None,
            "sender_complete": True,
            "receiver_complete": True,
        }

        # 5. Daemon B LeaveRoom (tag 16) clears room locally and tears down QUIC so A reverts B to Offline (0).
        rid_l, kind_l, _ = cli_b.call(req_b, 16)
        req_b += 1
        assert rid_l == req_b - 1 and kind_l == "success", (rid_l, kind_l)
        _, _, snap_b2 = cli_b.call(req_b, 10)
        assert isinstance(snap_b2, dict) and snap_b2["room_name"] is None and not snap_b2["peers"], snap_b2

        leave_deadline = time.monotonic() + 5.0
        reverted_offline = False
        last_a: object = snap_a
        while time.monotonic() < leave_deadline:
            _, _, cur_a = cli_a.call(req_a, 10)
            req_a += 1
            last_a = cur_a
            if (
                isinstance(cur_a, dict)
                and (
                    cur_a["peers"] == []
                    or (
                        len(cur_a["peers"]) == 1
                        and cur_a["peers"][0][1] == 0
                        and cur_a["peers"][0][2] == 0
                    )
                )
            ):
                reverted_offline = True
                break
            time.sleep(0.2)
        assert reverted_offline, f"daemon A did not revert peer B to Offline after leave: {last_a}"

        return (
            {
                "non_loopback_rejected": True,
                "wrong_code_rejected_code": val_bad,
                "daemon_a_direct": True,
                "daemon_b_direct": True,
                "matching_path_id": matched_path_id,
                "distinct_device_keys": True,
                "leave_room_cleared": True,
                "leave_reverted_peer_offline": True,
            },
            live_xfer,
        )
    finally:
        if cli_a is not None:
            cli_a.close()
        if cli_b is not None:
            cli_b.close()
        terminate_proc(proc_a)
        terminate_proc(proc_b)


def verify_daemon_restart_persistence(
    client_bin: Path, ctrl_bin: Path, root: Path
) -> dict:
    restart_port = free_loopback_port()
    restart_addr = f"127.0.0.1:{restart_port}"
    restart_url = f"http://{restart_addr}"
    persist_dir = root / "daemon-restart-state"
    persist_dir.mkdir(mode=0o700)

    def spawn_control() -> subprocess.Popen:
        env = dict(os.environ)
        env["ARA_CONTROL_MODE"] = "isolated-development"
        return subprocess.Popen(
            [str(ctrl_bin), "--bind", restart_addr, "--region", "r1"],
            env=env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )

    def start_daemon(ep: str | Path) -> subprocess.Popen:
        cmd = [
            str(client_bin),
            "daemon",
            "--state-dir",
            str(persist_dir),
            "--control-url",
            restart_url,
            "--display-name",
            "s7-restart-daemon",
            "--signal-ready",
            "--pipe-name" if os.name == "nt" else "--socket-path",
            str(ep),
        ]
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        try:
            ready = read_exact_byte(proc, timeout_s=10.0)
            assert ready == b"\x01", ("restart-daemon", ready, proc.poll())
        except Exception:
            terminate_proc(proc)
            raise
        return proc

    expected_policy = {
        "mode": 1,
        "tcp_split": False,
        "redundancy": False,
        "file_bytes_per_sec": 4096,
        "disable_offload": True,
    }
    # This daemon runs without a TUN. Only the preference can disable TUN offload.
    expected_effective = {**expected_policy, "disable_offload": False}
    ctrl1 = None
    ctrl2 = None
    d1 = None
    d2 = None
    c1 = None
    c2 = None
    try:
        ctrl1 = spawn_control()
        st, _ = wait_http_ok(f"{restart_url}/healthz")
        assert st == 200, st

        ep1: str | Path = (
            f"\\\\.\\pipe\\ara-s7-r1-{os.getpid()}-{secrets.token_hex(4)}"
            if os.name == "nt"
            else persist_dir / "r1.sock"
        )
        d1 = start_daemon(ep1)
        c1 = _C7Client(ep1)
        rrid, rkind, rval = c1.call_v2(1, _pb_varint((13 << 3) | 0) + _pb_varint(16))
        assert rrid == 1 and rkind == "request_range" and isinstance(rval, dict), (rrid, rkind, rval)
        next_id = max(int(rval["start"]), 2)
        prid1, pkind1, pval1 = c1.call_v2(next_id, _pb_bytes(10, b""))
        assert (
            prid1 == next_id
            and pkind1 == "policy_state"
            and isinstance(pval1, dict)
            and pval1["revision"] == 1
        ), (prid1, pkind1, pval1)
        pol_bytes = encode_policy_canonical(1, False, False, 4096, True)
        cas_body = _pb_varint((1 << 3) | 0) + _pb_varint(1) + _pb_bytes(2, pol_bytes)
        crid, ckind, cval = c1.call_v2(next_id + 1, _pb_bytes(11, cas_body))
        assert (
            crid == next_id + 1
            and ckind == "policy_state"
            and isinstance(cval, dict)
            and cval["revision"] == 2
        ), (crid, ckind, cval)
        assert cval["preferred"] == expected_policy, cval
        assert cval["effective"] == expected_effective, cval
        c1.close()
        c1 = None
        terminate_proc(d1)
        d1 = None

        ep2: str | Path = (
            f"\\\\.\\pipe\\ara-s7-r2-{os.getpid()}-{secrets.token_hex(4)}"
            if os.name == "nt"
            else persist_dir / "r2.sock"
        )
        d2 = start_daemon(ep2)
        c2 = _C7Client(ep2)
        prid2, pkind2, pval2 = c2.call_v2(1, _pb_bytes(10, b""))
        assert prid2 == 1 and pkind2 == "policy_state" and isinstance(pval2, dict), (
            prid2,
            pkind2,
            pval2,
        )
        assert pval2["revision"] == 2, pval2
        assert pval2["preferred"] == expected_policy, pval2
        assert pval2["effective"] == expected_effective, pval2
        assert pval2 == cval, (pval2, cval)
        c2.close()
        c2 = None
        terminate_proc(d2)
        d2 = None

        terminate_proc(ctrl1)
        ctrl1 = None
        last_err: Exception | None = None
        for _ in range(5):
            cand = spawn_control()
            try:
                st2, _ = wait_http_ok(f"{restart_url}/healthz", timeout_s=3.0)
                if st2 == 200 and cand.poll() is None:
                    ctrl2 = cand
                    break
            except Exception as exc:
                last_err = exc
            terminate_proc(cand)
            time.sleep(0.2)
        if ctrl2 is None:
            raise RuntimeError(f"failed to rebind second ara-control on {restart_addr}: {last_err}")

        ep3: str | Path = (
            f"\\\\.\\pipe\\ara-s7-r3-{os.getpid()}-{secrets.token_hex(4)}"
            if os.name == "nt"
            else persist_dir / "r3.sock"
        )
        d3_cmd = [
            str(client_bin),
            "daemon",
            "--state-dir",
            str(persist_dir),
            "--control-url",
            restart_url,
            "--display-name",
            "s7-restart-daemon",
            "--signal-ready",
            "--pipe-name" if os.name == "nt" else "--socket-path",
            str(ep3),
        ]
        d3 = subprocess.run(d3_cmd, capture_output=True, text=True, timeout=15)
        assert d3.returncode != 0, "daemon must reject swapped control authority key on same URL"
        assert "control registration failed" in d3.stderr or "Unauthenticated" in d3.stderr, (
            d3.stderr
        )
        return {
            "initial_revision": 1,
            "persisted_revision_after_restart": 2,
            "preferred_and_effective_matched": True,
            "authority_swap_rejected": True,
        }
    finally:
        if c1 is not None:
            c1.close()
        if c2 is not None:
            c2.close()
        terminate_proc(d1)
        terminate_proc(d2)
        terminate_proc(ctrl1)
        terminate_proc(ctrl2)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--release-dir", type=Path, required=True)
    parser.add_argument("--desktop-bin", type=Path, default=None)
    parser.add_argument("--health-path", default="/healthz")
    parser.add_argument(
        "--verify-rollback-script",
        type=Path,
        default=Path(__file__).resolve().parent / "desktop" / "verify_install_rollback.py",
    )
    args = parser.parse_args()

    release_dir = args.release_dir.resolve()
    bins = {name: bin_path(release_dir, name) for name in BIN_NAMES}
    digests = {
        name: {"file": p.name, "bytes": p.stat().st_size, "sha256": sha256_file(p)}
        for name, p in bins.items()
    }

    with tempfile.TemporaryDirectory(prefix="ara-s7-e2e-") as tmp:
        root = Path(tmp)
        admin_key = root / "relay-admin.key"
        ticket_key = root / "bridge-ticket.key"
        admin_key_hex = secrets.token_hex(32)
        ticket_key_hex = secrets.token_hex(32)
        write_secret_file(admin_key, admin_key_hex)
        write_secret_file(ticket_key, ticket_key_hex)
        admin_key_bytes = bytes.fromhex(admin_key_hex)
        ticket_key_bytes = bytes.fromhex(ticket_key_hex)

        ctrl_proc = None
        relay_proc = None
        bridge_proc = None
        daemon_proc = None
        parent_proc = None

        try:
            # 1. Start ara-control (isolated-development strictly on loopback).
            ctrl_port = free_loopback_port()
            ctrl_addr = f"127.0.0.1:{ctrl_port}"
            ctrl_env = dict(os.environ)
            ctrl_env["ARA_CONTROL_MODE"] = "isolated-development"
            ctrl_proc = subprocess.Popen(
                [str(bins["ara-control"]), "--bind", ctrl_addr, "--region", "r1"],
                env=ctrl_env,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            status, body = wait_http_ok(f"http://{ctrl_addr}{args.health_path}")
            assert status == 200, (status, body)
            ctrl_room = verify_control_room_flow(ctrl_addr)
            multi_daemon_e2e, live_xfer_e2e = verify_two_daemons_with_control(bins["ara-client"], ctrl_addr, root)

            # 2. Start ara-relayd --dynamic and verify HMAC control + replay rejection + UDP alloc.
            relay_proc = subprocess.Popen(
                [
                    str(bins["ara-relayd"]),
                    "--dynamic",
                    "--bind",
                    "127.0.0.1:0",
                    "--control-bind",
                    "127.0.0.1:0",
                    "--admin-key-file",
                    str(admin_key),
                    "--region",
                    "r1",
                ],
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                text=True,
            )
            relay_lines = read_lines(relay_proc, 2)
            assert relay_lines[0].startswith("udp=") and relay_lines[1].startswith("control="), relay_lines
            relay_udp = relay_lines[0].split("=", 1)[1]
            relay_ctrl = relay_lines[1].split("=", 1)[1]
            assert tcp_reachable(relay_ctrl), relay_ctrl
            relay_e2e = verify_relay_dynamic_flow(relay_udp, relay_ctrl, admin_key_bytes)

            # 3. Start ara-tcp-bridge --paired and verify signed bidirectional 256 KiB relay + rejections.
            bridge_proc = subprocess.Popen(
                [
                    str(bins["ara-tcp-bridge"]),
                    "--paired",
                    "--bind",
                    "127.0.0.1:0",
                    "--ticket-key-file",
                    str(ticket_key),
                ],
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                text=True,
            )
            bridge_lines = read_lines(bridge_proc, 2)
            assert bridge_lines[0].startswith("addr=") and bridge_lines[1].startswith("boot_id="), bridge_lines
            bridge_addr = bridge_lines[0].split("=", 1)[1]
            bridge_boot_id = int(bridge_lines[1].split("=", 1)[1])
            assert tcp_reachable(bridge_addr), bridge_addr
            bridge_e2e = verify_tcp_bridge_flow(bridge_addr, bridge_boot_id, ticket_key_bytes)

            # 4. Start ara-client daemon --signal-ready --parent-pid <dummy parent>,
            #    verify readiness byte 0x01, kill dummy parent, and confirm clean exit + socket cleanup.
            state_dir = root / "daemon-state"
            state_dir.mkdir(mode=0o700)
            parent_proc = subprocess.Popen(
                [sys.executable, "-c", "import time; time.sleep(60)"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            daemon_cmd = [
                str(bins["ara-client"]),
                "daemon",
                "--state-dir",
                str(state_dir),
                "--parent-pid",
                str(parent_proc.pid),
                "--signal-ready",
            ]
            sock_path: Path | None = None
            if os.name == "nt":
                pipe_name = f"\\\\.\\pipe\\ara-s7-e2e-{os.getpid()}-{secrets.token_hex(4)}"
                daemon_cmd.extend(["--pipe-name", pipe_name])
            else:
                sock_path = state_dir / "control.sock"
                daemon_cmd.extend(["--socket-path", str(sock_path)])

            daemon_proc = subprocess.Popen(
                daemon_cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
            )
            ready = read_exact_byte(daemon_proc, timeout_s=10.0)
            assert ready == b"\x01", (ready, daemon_proc.poll())
            if sock_path is not None:
                assert sock_path.exists(), "expected Unix control socket after readiness byte"

            # Verify parent death exits daemon cleanly and removes socket inode.
            t_exit = time.monotonic()
            parent_proc.kill()
            parent_proc.wait(timeout=5)
            rc = daemon_proc.wait(timeout=5)
            daemon_exit_ms = round((time.monotonic() - t_exit) * 1000.0, 2)
            assert rc == 0, f"daemon exited rc={rc}"
            if sock_path is not None:
                assert not sock_path.exists(), "daemon failed to unlink Unix control socket"

            # 5. Desktop release offscreen smoke + owned daemon launch handshake (harness builds only).
            desktop_bin = args.desktop_bin.resolve() if args.desktop_bin is not None else bins["ara-desktop"]
            desktop_help = subprocess.run(
                [str(desktop_bin), "--help"],
                capture_output=True,
                text=True,
                timeout=15,
            ).stdout
            if "--verify-daemon-launch" in desktop_help:
                desktop_state = root / "desktop-launch-state"
                desktop_state.mkdir(mode=0o700)
                launch_proc = subprocess.run(
                    [
                        str(desktop_bin),
                        "--verify-daemon-launch",
                        "--state-dir",
                        str(desktop_state),
                        "--control-url",
                        f"http://{ctrl_addr}",
                    ],
                    capture_output=True,
                    text=True,
                    timeout=30,
                    check=True,
                )
                launch_json = json.loads(launch_proc.stdout.strip().splitlines()[-1])
                assert (
                    launch_json["status"] == "OK"
                    and launch_json["policy_revision"] == 1
                    and launch_json["daemon_pid"] > 0
                ), launch_json
                control_session_persisted = (desktop_state / "device-key.bin").is_file() and (
                    desktop_state / "control-session.bin"
                ).is_file()
                assert control_session_persisted, "control session files missing after --control-url launch"
                socket_cleaned = os.name == "nt" or not any(desktop_state.glob("*.sock"))
                assert socket_cleaned, "daemon socket leaked after --verify-daemon-launch"
                orphan_proc = subprocess.run(
                    [str(desktop_bin), "--control-url", f"http://{ctrl_addr}"],
                    capture_output=True,
                    text=True,
                    timeout=15,
                )
                assert orphan_proc.returncode != 0, "orphan --control-url must be rejected"
                launch_json["socket_cleaned"] = socket_cleaned
                launch_json["control_session_persisted"] = control_session_persisted
                launch_json["orphan_flag_rejected"] = True
                daemon_exited = process_exited(int(launch_json["daemon_pid"]))
                assert daemon_exited, f"daemon PID {launch_json['daemon_pid']} still running after exit"
                launch_json["daemon_exited"] = daemon_exited

                restart_persistence = verify_daemon_restart_persistence(
                    bins["ara-client"], bins["ara-control"], root
                )

                smoke_proc = subprocess.run(
                    [str(desktop_bin), "--offscreen-smoke"],
                    capture_output=True,
                    text=True,
                    timeout=60,
                    check=True,
                )
                smoke_json = json.loads(smoke_proc.stdout.strip().splitlines()[-1])
                assert smoke_json["status"] == "OK", smoke_json
                assert smoke_json.get("frames_rendered", 0) > 0, smoke_json
                assert smoke_json.get("idle_zero_damage_checks", 0) > 0, smoke_json

                # 6. Isolated install/upgrade/incompatible-guard/rollback/uninstall on harness binaries.
                pkg_proc = subprocess.run(
                    [
                        sys.executable,
                        str(args.verify_rollback_script),
                        "--desktop-bin",
                        str(desktop_bin),
                        "--client-bin",
                        str(bins["ara-client"]),
                    ],
                    capture_output=True,
                    text=True,
                    timeout=120,
                )
                if pkg_proc.returncode:
                    raise RuntimeError(f"install/rollback failed: {pkg_proc.stderr}")
                pkg_json = json.loads(pkg_proc.stdout.strip().splitlines()[-1])
                assert pkg_json["status"] == "OK", pkg_json
            else:
                restart_persistence = verify_daemon_restart_persistence(
                    bins["ara-client"], bins["ara-control"], root
                )
                launch_json = {"skipped_non_harness_desktop": True}
                smoke_json = {"skipped_non_harness_desktop": True}
                pkg_json = {"skipped_non_harness_desktop": True}

            result = {
                "status": "OK",
                "platform": sys.platform,
                "release_dir": str(release_dir),
                "binaries": digests,
                "checks": {
                    "ara_control_health": {"status": status, "addr": ctrl_addr},
                    "ara_control_room_e2e": ctrl_room,
                    "ara_control_multi_daemon_e2e": multi_daemon_e2e,
                    "ara_live_daemon_file_transfer_e2e": live_xfer_e2e,
                    "ara_relayd_dynamic": {"udp": relay_lines[0], "control": relay_lines[1]},
                    "ara_relayd_auth_e2e": relay_e2e,
                    "ara_tcp_bridge_paired": {"addr": bridge_lines[0], "boot_id": bridge_lines[1]},
                    "ara_tcp_bridge_e2e": bridge_e2e,
                    "ara_client_daemon_lifecycle": {
                        "ready_byte": "0x01",
                        "parent_exit_rc": rc,
                        "exit_ms": daemon_exit_ms,
                        "socket_cleaned": sock_path is None or not sock_path.exists(),
                    },
                    "desktop_daemon_launch": launch_json,
                    "daemon_restart_persistence": restart_persistence,
                    "desktop_offscreen_smoke": smoke_json,
                    "isolated_install_rollback": pkg_json,
                },
                "waived_or_not_evaluated": {
                    "physical_hardware_gates": "WAIVED_PHYSICAL_HARDWARE_UNAVAILABLE",
                    "windows_wintun_clumsy_s0_2": "NOT_EVALUATED_NEEDS_ADMIN",
                    "os_installer_packaging": "NOT_EVALUATED",
                    "s7_full_60s_matrix": "NOT_EVALUATED",
                    "capacity_and_interop": "NOT_EVALUATED",
                    "non_loopback_mtls": "NOT_EVALUATED",
                    "remote_ci": "NOT_EVALUATED",
                    "soak_72h_physical": "WAIVED_PHYSICAL_HARDWARE_UNAVAILABLE",
                },
            }
            print(json.dumps(result, indent=2, sort_keys=True))
            return 0
        finally:
            terminate_proc(daemon_proc)
            terminate_proc(parent_proc)
            terminate_proc(bridge_proc)
            terminate_proc(relay_proc)
            terminate_proc(ctrl_proc)


if __name__ == "__main__":
    sys.exit(main())

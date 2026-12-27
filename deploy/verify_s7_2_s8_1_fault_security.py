#!/usr/bin/env python3
"""Cross-process S7-2 fault injection & S8-1 security/compatibility verifier.

Exercises REAL compiled binaries (`ara-control`, `ara-client`, `ara-desktop`,
`ara-relayd`, `ara-tcp-bridge`) strictly over isolated loopback endpoints:
1. s7_2_control_kill_lease_continuity
2. s7_2_member_revocation_teardown
3. s7_2_ipc_crash_and_desktop_concurrency
4. s7_2_relay_restart_boot_id_isolation
5. s8_1_c7_v1_interop_and_diagnostics_redaction
6. s8_1_c7_wire_and_grant_hardening
7. s8_1_relay_and_bridge_security
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
import re
import secrets
import socket
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import verify_s7_software_e2e as s7  # noqa: E402

# RFC 8032 test vector 3 valid Ed25519 public key (distinct from s7.PEER_A_HEX / s7.PEER_B_HEX).
OWNER_PEER_HEX = "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025"


def _encode_issue_grant(purpose: int, path_str: str) -> bytes:
    inner = s7._pb_varint((1 << 3) | 0) + s7._pb_varint(purpose) + s7._pb_bytes(2, path_str.encode("utf-8"))
    return s7._pb_bytes(14, inner)


def _encode_set_peer_file_grant(target_bytes: bytes, allow: bool, ttl: int) -> bytes:
    inner = s7._pb_bytes(1, target_bytes)
    if allow:
        inner += s7._pb_varint((2 << 3) | 0) + s7._pb_varint(1)
    if ttl:
        inner += s7._pb_varint((3 << 3) | 0) + s7._pb_varint(ttl)
    return s7._pb_bytes(15, inner)


def _encode_raw_c7_frame(ver: int, req_id: int, body: bytes) -> bytes:
    env = (
        s7._pb_varint((1 << 3) | 0)
        + s7._pb_varint(ver)
        + s7._pb_varint((2 << 3) | 0)
        + s7._pb_varint(req_id)
        + body
    )
    return struct.pack(">I", len(env)) + env


def _make_ipc_endpoint(tag: str, state_dir: Path) -> str | Path:
    if os.name == "nt":
        return f"\\\\.\\pipe\\ara-s72-{tag}-{os.getpid()}-{secrets.token_hex(4)}"
    return state_dir / "control.sock"


def _start_control(control_bin: Path) -> tuple[subprocess.Popen, str]:
    port = s7.free_loopback_port()
    addr = f"127.0.0.1:{port}"
    env = os.environ.copy()
    env["ARA_CONTROL_MODE"] = "isolated-development"
    env["ARA_CONTROL_BIND"] = addr
    proc = subprocess.Popen(
        [str(control_bin)],
        env=env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        st, body = s7.wait_http_ok(f"http://{addr}/healthz", timeout_s=10.0)
        assert st == 200 and body, (st, body)
    except Exception:
        s7.terminate_proc(proc)
        raise
    return proc, addr


def _start_daemon(
    client_bin: Path,
    state_dir: Path,
    endpoint: str | Path,
    ctrl_addr: str | None,
    name: str,
) -> subprocess.Popen:
    cmd = [
        str(client_bin),
        "daemon",
        "--state-dir",
        str(state_dir),
        "--display-name",
        name,
        "--signal-ready",
    ]
    if ctrl_addr is not None:
        cmd.extend(["--control-url", f"http://{ctrl_addr}"])
    cmd.extend(["--pipe-name" if os.name == "nt" else "--socket-path", str(endpoint)])
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    try:
        ready = s7.read_exact_byte(proc, timeout_s=10.0)
        assert ready == b"\x01", (name, ready, proc.poll())
    except Exception:
        s7.terminate_proc(proc)
        raise
    return proc


def _open_raw_ipc(endpoint: str | Path):
    if os.name == "nt":
        return open(str(endpoint), "r+b", buffering=0)
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    sock.settimeout(3.0)
    sock.connect(str(endpoint))
    return sock


def _raw_send_all(conn, data: bytes) -> None:
    if isinstance(conn, socket.socket):
        conn.sendall(data)
    else:
        conn.write(data)


def _raw_recv_some(conn, n: int) -> bytes:
    if isinstance(conn, socket.socket):
        return conn.recv(n)
    return conn.read(n) or b""


def _raw_close(conn) -> None:
    try:
        conn.close()
    except OSError:
        pass


def _wait_direct_match(
    cli_a: s7._C7Client,
    cli_b: s7._C7Client,
    req_a: int,
    req_b: int,
    timeout_s: float = 10.0,
) -> tuple[int, int, int, dict, dict]:
    deadline = time.monotonic() + timeout_s
    snap_a: dict = {}
    snap_b: dict = {}
    while time.monotonic() < deadline:
        _, ka, ca = cli_a.call(req_a, 10)
        req_a += 1
        _, kb, cb = cli_b.call(req_b, 10)
        req_b += 1
        assert ka == "snapshot" and isinstance(ca, dict)
        assert kb == "snapshot" and isinstance(cb, dict)
        snap_a, snap_b = ca, cb
        if (
            len(snap_a["peers"]) == 1
            and snap_a["peers"][0][1] == 1
            and snap_a["peers"][0][2] > 0
            and len(snap_b["peers"]) == 1
            and snap_b["peers"][0][1] == 1
            and snap_b["peers"][0][2] > 0
            and snap_a["peers"][0][2] == snap_b["peers"][0][2]
        ):
            return req_a, req_b, snap_a["peers"][0][2], snap_a, snap_b
        time.sleep(0.2)
    raise AssertionError(f"daemons did not establish matching Direct path_id: A={snap_a} B={snap_b}")


def _decode_v1_raw_response(cli: s7._C7Client, frame: bytes) -> tuple[int, str, object]:
    _raw_send_all(cli._sock if cli._sock is not None else cli._pipe, frame)
    rlen = struct.unpack(">I", cli._read_exact(4))[0]
    assert 1 <= rlen <= 256 * 1024, rlen
    return s7.decode_c7_v1_response(cli._read_exact(rlen))


def _check_control_kill_lease_continuity(control_bin: Path, client_bin: Path, root: Path) -> dict:
    ctrl_proc = None
    proc_a = proc_b = None
    cli_a = cli_b = None
    try:
        ctrl_proc, ctrl_addr = _start_control(control_bin)
        dir_a = root / "s72-kill-a"
        dir_b = root / "s72-kill-b"
        xfer_dir = root / "s72-kill-files"
        dir_a.mkdir(mode=0o700)
        dir_b.mkdir(mode=0o700)
        xfer_dir.mkdir(mode=0o700)
        ep_a = _make_ipc_endpoint("killa", dir_a)
        ep_b = _make_ipc_endpoint("killb", dir_b)
        proc_a = _start_daemon(client_bin, dir_a, ep_a, ctrl_addr, "s72-kill-a")
        proc_b = _start_daemon(client_bin, dir_b, ep_b, ctrl_addr, "s72-kill-b")
        cli_a = s7._C7Client(ep_a)
        cli_b = s7._C7Client(ep_b)

        rid, k, val = cli_a.call(1, 14, b"S7-2 Control Kill Room")
        assert rid == 1 and k == "room_code" and isinstance(val, str), (rid, k, val)
        rid_j, kj, _ = cli_b.call(1, 15, val.encode("ascii"))
        assert rid_j == 1 and kj == "success", (rid_j, kj)

        req_a, req_b, matched_path_id, snap_a, _ = _wait_direct_match(cli_a, cli_b, 2, 2)
        peer_b_bytes = bytes.fromhex(snap_a["peers"][0][0])

        # Owner A grants allow_files=true to self and B, wait for B's snapshot poll.
        _, gas_k, gas_v = cli_a.call_v2(req_a, _encode_set_peer_file_grant(b"\x00" * 32, True, 300))
        req_a += 1
        assert gas_k == "success", (gas_k, gas_v)
        _, gab_k, gab_v = cli_a.call_v2(req_a, _encode_set_peer_file_grant(peer_b_bytes, True, 300))
        req_a += 1
        assert gab_k == "success", (gab_k, gab_v)
        time.sleep(2.5)

        # Hard-kill ara-control while signed snapshot lease (+300 s) remains valid.
        ctrl_proc.kill()
        ctrl_proc.wait(timeout=5)
        ctrl_proc = None
        time.sleep(2.5)

        _, ka, sa_post = cli_a.call(req_a, 10)
        req_a += 1
        _, kb, sb_post = cli_b.call(req_b, 10)
        req_b += 1
        assert ka == "snapshot" and isinstance(sa_post, dict)
        assert kb == "snapshot" and isinstance(sb_post, dict)
        assert sa_post["peers"] and sa_post["peers"][0][1] == 1 and sa_post["peers"][0][2] == matched_path_id, sa_post
        assert sb_post["peers"] and sb_post["peers"][0][1] == 1 and sb_post["peers"][0][2] == matched_path_id, sb_post

        # Perform a live 1 MiB C6 v2 file transfer while ara-control is completely dead.
        src = xfer_dir / "outage-1m.bin"
        dst = xfer_dir / "outage-recv-1m.bin"
        payload = secrets.token_bytes(1024 * 1024)
        src.write_bytes(payload)
        expected_sha = hashlib.sha256(payload).hexdigest()

        _, gs_k, gs_v = cli_a.call_v2(req_a, _encode_issue_grant(1, str(src)))
        req_a += 1
        assert gs_k == "file_grant" and isinstance(gs_v, bytes) and len(gs_v) == 16, (gs_k, gs_v)
        _, s_k, s_tid = cli_a.call(req_a, 17, s7._pb_bytes(1, peer_b_bytes) + s7._pb_bytes(2, gs_v))
        req_a += 1
        assert s_k == "transfer_id" and isinstance(s_tid, int) and s_tid > 0, (s_k, s_tid)

        offer_deadline = time.monotonic() + 8.0
        recv_tid = 0
        while time.monotonic() < offer_deadline:
            _, _, sb_cur = cli_b.call(req_b, 10)
            req_b += 1
            assert isinstance(sb_cur, dict)
            for tid, dname, sz, _pers, inc, st in sb_cur["transfers"]:
                if inc and dname == "outage-1m.bin" and sz == len(payload) and st == 0:
                    recv_tid = tid
                    break
            if recv_tid > 0:
                break
            time.sleep(0.1)
        assert recv_tid > 0, "receiver did not observe Offered transfer during control outage"

        _, gd_k, gd_v = cli_b.call_v2(req_b, _encode_issue_grant(2, str(dst)))
        req_b += 1
        assert gd_k == "file_grant" and isinstance(gd_v, bytes) and len(gd_v) == 16, (gd_k, gd_v)
        acc_payload = s7._pb_varint((1 << 3) | 0) + s7._pb_varint(recv_tid) + s7._pb_bytes(2, gd_v)
        _, a_k, a_v = cli_b.call(req_b, 18, acc_payload)
        req_b += 1
        assert a_k == "success", (a_k, a_v)

        xfer_deadline = time.monotonic() + 15.0
        a_done = b_done = False
        while time.monotonic() < xfer_deadline:
            _, _, sa_cur = cli_a.call(req_a, 10)
            req_a += 1
            _, _, sb_cur = cli_b.call(req_b, 10)
            req_b += 1
            assert isinstance(sa_cur, dict) and isinstance(sb_cur, dict)
            for tid, _dn, _sz, pers, _inc, st in sa_cur["transfers"]:
                if tid == s_tid:
                    assert st != 5, f"sender failed during outage: {sa_cur}"
                    if st == 3 and pers == len(payload):
                        a_done = True
            for tid, _dn, _sz, pers, _inc, st in sb_cur["transfers"]:
                if tid == recv_tid:
                    assert st != 5, f"receiver failed during outage: {sb_cur}"
                    if st == 3 and pers == len(payload):
                        b_done = True
            if a_done and b_done:
                break
            time.sleep(0.1)
        assert a_done and b_done, "1 MiB transfer did not complete during control outage"
        assert hashlib.sha256(dst.read_bytes()).hexdigest() == expected_sha
        return {
            "status": "OK",
            "matching_path_id": matched_path_id,
            "bytes_transferred_without_control": len(payload),
            "sha256_verified": True,
        }
    finally:
        if cli_a is not None:
            cli_a.close()
        if cli_b is not None:
            cli_b.close()
        s7.terminate_proc(proc_a)
        s7.terminate_proc(proc_b)
        s7.terminate_proc(ctrl_proc)


def _check_member_revocation_teardown(control_bin: Path, client_bin: Path, root: Path) -> dict:
    ctrl_proc = None
    proc_a = proc_b = None
    cli_a = cli_b = None
    try:
        ctrl_proc, ctrl_addr = _start_control(control_bin)
        base = f"http://{ctrl_addr}"
        st_o, dev_o = s7.http_json(
            "POST",
            f"{base}/v1/devices",
            {"peer_id": OWNER_PEER_HEX, "display_name": "s72-owner"},
        )
        assert st_o == 201, (st_o, dev_o)
        hdr_o = {"x-ara-peer-id": OWNER_PEER_HEX, "Authorization": f"Bearer {dev_o['auth_token']}"}
        st_r, room = s7.http_json(
            "POST",
            f"{base}/v1/rooms",
            {"room_name": "S7-2 Revoke Room"},
            headers=hdr_o,
        )
        assert st_r == 201, (st_r, room)
        net_id = room["network_id"]
        room_code = room["room_code"]

        dir_a = root / "s72-rev-a"
        dir_b = root / "s72-rev-b"
        xfer_dir = root / "s72-rev-files"
        dir_a.mkdir(mode=0o700)
        dir_b.mkdir(mode=0o700)
        xfer_dir.mkdir(mode=0o700)
        ep_a = _make_ipc_endpoint("reva", dir_a)
        ep_b = _make_ipc_endpoint("revb", dir_b)
        proc_a = _start_daemon(client_bin, dir_a, ep_a, ctrl_addr, "s72-rev-a")
        proc_b = _start_daemon(client_bin, dir_b, ep_b, ctrl_addr, "s72-rev-b")
        cli_a = s7._C7Client(ep_a)
        cli_b = s7._C7Client(ep_b)

        assert cli_a.call(1, 15, room_code.encode("ascii"))[1] == "success"
        assert cli_b.call(1, 15, room_code.encode("ascii"))[1] == "success"

        # Wait until A and B both see each other and owner O (2 peers each).
        req_a, req_b = 2, 2
        deadline = time.monotonic() + 10.0
        peer_b_hex = ""
        while time.monotonic() < deadline:
            _, _, sa = cli_a.call(req_a, 10)
            req_a += 1
            _, _, sb = cli_b.call(req_b, 10)
            req_b += 1
            assert isinstance(sa, dict) and isinstance(sb, dict)
            a_set = {p[0] for p in sa["peers"]}
            b_set = {p[0] for p in sb["peers"]}
            if len(a_set) == 2 and len(b_set) == 2:
                b_only = a_set - {OWNER_PEER_HEX}
                assert len(b_only) == 1
                peer_b_hex = next(iter(b_only))
                break
            time.sleep(0.2)
        assert peer_b_hex, "3-member room did not converge before revocation"

        # Owner O revokes B via real ara-control DELETE endpoint.
        st_del, del_body = s7.http_json(
            "DELETE",
            f"{base}/v1/rooms/{net_id}/members/{peer_b_hex}",
            headers={**hdr_o, "idempotency-key": f"s72-revoke-{secrets.token_hex(6)}"},
        )
        assert st_del == 200, (st_del, del_body)

        rev_deadline = time.monotonic() + 8.0
        b_cleared = a_removed = False
        while time.monotonic() < rev_deadline:
            _, _, sa = cli_a.call(req_a, 10)
            req_a += 1
            _, _, sb = cli_b.call(req_b, 10)
            req_b += 1
            assert isinstance(sa, dict) and isinstance(sb, dict)
            if sb["room_name"] is None and not sb["peers"]:
                b_cleared = True
            if all(p[0] != peer_b_hex for p in sa["peers"]):
                a_removed = True
            if b_cleared and a_removed:
                break
            time.sleep(0.2)
        assert b_cleared and a_removed, f"revocation did not converge: b_cleared={b_cleared} a_removed={a_removed}"

        # SendFile to revoked peer B must fail with NotFound (11) without burning the grant.
        src = xfer_dir / "rev-probe.bin"
        src.write_bytes(b"revocation-check")
        _, g_k, g_tok = cli_a.call_v2(req_a, _encode_issue_grant(1, str(src)))
        req_a += 1
        assert g_k == "file_grant" and isinstance(g_tok, bytes)
        send_payload = s7._pb_bytes(1, bytes.fromhex(peer_b_hex)) + s7._pb_bytes(2, g_tok)
        _, s_k1, s_v1 = cli_a.call(req_a, 17, send_payload)
        req_a += 1
        assert s_k1 == "error" and s_v1 == 11, (s_k1, s_v1)
        # Re-using the exact same grant token against still-missing B must still return NotFound (11), not Forbidden (5).
        _, s_k2, s_v2 = cli_a.call(req_a, 17, send_payload)
        req_a += 1
        assert s_k2 == "error" and s_v2 == 11, (s_k2, s_v2)
        return {
            "status": "OK",
            "revoked_peer_cleared": b_cleared,
            "remaining_peer_dropped_target": a_removed,
            "send_to_revoked_code": s_v1,
            "grant_unburned_on_not_found": s_v2 == 11,
        }
    finally:
        if cli_a is not None:
            cli_a.close()
        if cli_b is not None:
            cli_b.close()
        s7.terminate_proc(proc_a)
        s7.terminate_proc(proc_b)
        s7.terminate_proc(ctrl_proc)


def _check_ipc_crash_and_desktop_concurrency(control_bin: Path, client_bin: Path, desktop_bin: Path, root: Path) -> dict:
    proc = ctrl_proc = None
    cli_sub = None
    cli_v1 = None
    cli_v2 = None
    try:
        ctrl_proc, ctrl_addr = _start_control(control_bin)
        state_dir = root / "s72-ipc-conc"
        state_dir.mkdir(mode=0o700)
        ep = _make_ipc_endpoint("conc", state_dir)
        proc = _start_daemon(client_bin, state_dir, ep, ctrl_addr, "s72-ipc-conc")

        cli_sub = s7._C7Client(ep)
        sub_req = s7._pb_varint((11 << 3) | 0) + s7._pb_varint(2)
        sub_frame = _encode_raw_c7_frame(1, 1, s7._pb_bytes(3, sub_req))
        _, sub_k, _ = _decode_v1_raw_response(cli_sub, sub_frame)
        assert sub_k == "success", sub_k

        cli_v1 = s7._C7Client(ep)
        _, rc_k, rc_val = cli_v1.call(1, 14, b"Concurrent IPC Room")
        assert rc_k == "room_code" and isinstance(rc_val, str)

        # Spawn truncated rogue client and desktop offscreen smoke concurrently (tracked for cleanup).
        desktop_proc = subprocess.Popen(
            [str(desktop_bin), "--offscreen-smoke"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )

        rogue = _open_raw_ipc(ep)
        _raw_send_all(rogue, b"\x00\x10")
        _raw_close(rogue)

        # Abruptly drop active telemetry subscription socket.
        cli_sub.close()
        cli_sub = None

        desktop_rc = desktop_proc.wait(timeout=30)
        assert desktop_rc == 0, f"ara-desktop --offscreen-smoke rc={desktop_rc}"

        # Daemon must still serve fresh C7 v1 and C7 v2 requests with room intact.
        _, s_k, snap = cli_v1.call(2, 10)
        assert s_k == "snapshot" and isinstance(snap, dict) and snap["room_name"] == "Concurrent IPC Room", snap

        cli_v2 = s7._C7Client(ep)
        _, p_k, p_val = cli_v2.call_v2(10, s7._pb_bytes(10, b""))
        assert p_k == "policy_state" and isinstance(p_val, dict) and p_val["revision"] >= 1, (p_k, p_val)
        return {
            "status": "OK",
            "truncated_client_survived": True,
            "dropped_subscriber_survived": True,
            "desktop_offscreen_smoke_rc": desktop_rc,
            "room_preserved": True,
        }
    finally:
        if "desktop_proc" in locals():
            s7.terminate_proc(desktop_proc)
        if cli_sub is not None:
            cli_sub.close()
        if cli_v1 is not None:
            cli_v1.close()
        if cli_v2 is not None:
            cli_v2.close()
        s7.terminate_proc(proc)
        s7.terminate_proc(ctrl_proc)


def _check_relay_restart_boot_id_isolation(relay_bin: Path, root: Path) -> dict:
    key_bytes = secrets.token_bytes(32)
    key_path = root / "s72-relay.key"
    s7.write_secret_file(key_path, key_bytes.hex())
    p1 = p2 = None
    try:
        p1 = subprocess.Popen(
            [
                str(relay_bin),
                "--dynamic",
                "--bind",
                "127.0.0.1:0",
                "--control-bind",
                "127.0.0.1:0",
                "--admin-key-file",
                str(key_path),
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
        )
        l1 = s7.read_lines(p1, 2, timeout_s=10.0)
        udp1 = l1[0].split("=", 1)[1]
        ctrl1 = l1[1].split("=", 1)[1]
        h1, port1 = ctrl1.rsplit(":", 1)
        with socket.create_connection((h1, int(port1)), timeout=5.0) as s:
            boot_id_1 = s7.recv_exact(s, 16)
        s7.verify_relay_dynamic_flow(udp1, ctrl1, key_bytes)

        p1.kill()
        p1.wait(timeout=5)
        p1 = None

        p2 = subprocess.Popen(
            [
                str(relay_bin),
                "--dynamic",
                "--bind",
                "127.0.0.1:0",
                "--control-bind",
                "127.0.0.1:0",
                "--admin-key-file",
                str(key_path),
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
        )
        l2 = s7.read_lines(p2, 2, timeout_s=10.0)
        ctrl2 = l2[1].split("=", 1)[1]
        h2, port2 = ctrl2.rsplit(":", 1)
        with socket.create_connection((h2, int(port2)), timeout=5.0) as s:
            s.settimeout(3.0)
            boot_id_2 = s7.recv_exact(s, 16)
            assert boot_id_2 != boot_id_1, "restarted relay must mint a fresh boot_id"
            # Send a control frame signed with stale boot_id_1 -> must reject/close without reply.
            nonce_b = struct.pack(">Q", 1)
            body = b"\x09"
            mac = hmac.new(key_bytes, s7.CTRL_REQ_DOMAIN + boot_id_1 + nonce_b + body, hashlib.sha256).digest()[:16]
            frame = boot_id_1 + nonce_b + body + mac
            s.sendall(struct.pack(">I", len(frame)) + frame)
            stale_reply = s.recv(4)
            assert stale_reply == b"", f"expected close on stale boot_id, got {stale_reply!r}"

        st, stats = s7.relay_control_rpc(ctrl2, key_bytes, 1, b"\x09")
        assert st == 0 and struct.unpack(">Q", stats[:8])[0] == 0, (st, stats[:8])
        return {
            "status": "OK",
            "fresh_boot_id": True,
            "stale_boot_id_rejected": True,
            "allocations_reset_to_zero": True,
        }
    finally:
        s7.terminate_proc(p1)
        s7.terminate_proc(p2)


def _check_s8_1_c7_v1_interop_and_diagnostics(control_bin: Path, client_bin: Path, root: Path) -> dict:
    proc = ctrl_proc = None
    cli = None
    try:
        ctrl_proc, ctrl_addr = _start_control(control_bin)
        state_dir = root / "s81-v1"
        state_dir.mkdir(mode=0o700)
        ep = _make_ipc_endpoint("s81v1", state_dir)
        proc = _start_daemon(client_bin, state_dir, ep, ctrl_addr, "s81-v1")
        cli = s7._C7Client(ep)

        # Raw C7 v1 lifecycle: GetSnapshot, SetPolicy (rejected as UnsupportedVersion=2), CreateRoom, RepairNetwork, ExportDiagnostics, LeaveRoom.
        assert cli.call(1, 10)[1] == "snapshot"
        pol_wire = s7.encode_policy_canonical(1, True, False, 0, False)
        _, pk, pv = cli.call(2, 23, pol_wire)
        assert pk == "error" and pv == 2, (pk, pv)

        _, rk, room_code = cli.call(3, 14, b"S8-1 Interop Room")
        assert rk == "room_code" and isinstance(room_code, str) and len(room_code) == 6
        # v1 req_id replay returns identical cached room_code.
        _, rk_rep, room_code_rep = cli.call(3, 14, b"S8-1 Interop Room")
        assert rk_rep == "room_code" and room_code_rep == room_code
        # Same req_id in C7 v2 must fail with Replay (8) because v1 & v2 share the request_id space.
        _, v2_k, v2_v = cli.call_v2(3, s7._pb_bytes(10, b""))
        assert v2_k == "error" and v2_v == 8, (v2_k, v2_v)

        _, rep_k, _ = cli.call(4, 24)
        assert rep_k == "success", rep_k
        _, diag_k, diag_grant = cli.call(5, 25)
        assert diag_k == "diagnostics_grant" and isinstance(diag_grant, bytes) and len(diag_grant) == 16, (
            diag_k,
            diag_grant,
        )
        # Verify diagnostics artifact redaction directly (tag 9 is DiagnosticsGrant in v1).
        diag_files = list((state_dir / "diagnostics").glob("diag-*.txt"))
        assert len(diag_files) == 1, diag_files
        diag_text = diag_files[0].read_text(encoding="utf-8")
        assert room_code not in diag_text, "room code leaked into diagnostics"
        assert str(state_dir) not in diag_text, "state_dir path leaked into diagnostics"
        assert not re.search(r"[0-9a-fA-F]{64}", diag_text), "64-hex secret leaked into diagnostics"
        assert "schema=" in diag_text and "policy_revision=" in diag_text, diag_text

        assert cli.call(6, 16)[1] == "success"
        return {
            "status": "OK",
            "v1_set_policy_rejected_code": 2,
            "v1_replay_idempotent": True,
            "v1_v2_req_id_collision_code": 8,
            "diagnostics_redacted": True,
        }
    finally:
        if cli is not None:
            cli.close()
        s7.terminate_proc(proc)
        s7.terminate_proc(ctrl_proc)


def _check_s8_1_c7_wire_and_grant_hardening(control_bin: Path, client_bin: Path, root: Path) -> dict:
    ctrl_proc = None
    proc = None
    cli = None
    try:
        ctrl_proc, ctrl_addr = _start_control(control_bin)
        base = f"http://{ctrl_addr}"
        state_dir = root / "s81-hard"
        files_dir = root / "s81-files"
        state_dir.mkdir(mode=0o700)
        files_dir.mkdir(mode=0o700)
        ep = _make_ipc_endpoint("s81hard", state_dir)
        proc = _start_daemon(client_bin, state_dir, ep, ctrl_addr, "s81-hard")

        # Framing & unknown-version attacks must close cleanly with zero reply without crashing daemon.
        for bad_frame in [
            struct.pack(">I", 0),
            struct.pack(">I", 1_048_577),
            struct.pack(">I", 0xFFFF_FFFF),
            _encode_raw_c7_frame(0, 1, s7._pb_bytes(3, s7._pb_bytes(10, b""))),
            _encode_raw_c7_frame(99, 1, s7._pb_bytes(3, s7._pb_bytes(10, b""))),
            struct.pack(">I", 4) + b"\x08\x02\xff\xff",
        ]:
            conn = _open_raw_ipc(ep)
            try:
                _raw_send_all(conn, bad_frame)
                reply = _raw_recv_some(conn, 64)
                assert reply == b"", f"expected clean close on malformed frame, got {reply!r}"
            except (ConnectionResetError, BrokenPipeError):
                pass
            finally:
                _raw_close(conn)

        cli = s7._C7Client(ep)
        rid = 1
        # Join a real 2-member room so SendFile reaches grants.consume rather than stopping at NotFound.
        _, rk, room_code = cli.call(rid, 14, b"S8-1 Hardening Room")
        rid += 1
        assert rk == "room_code" and isinstance(room_code, str)
        st_d, dev_p = s7.http_json("POST", f"{base}/v1/devices", {"peer_id": s7.PEER_A_HEX, "display_name": "s81-p"})
        assert st_d == 201, (st_d, dev_p)
        st_j, j_body = s7.http_json(
            "POST",
            f"{base}/v1/rooms/join",
            {"room_code": room_code},
            headers={"x-ara-peer-id": s7.PEER_A_HEX, "Authorization": f"Bearer {dev_p['auth_token']}"},
        )
        assert st_j == 200, (st_j, j_body)
        peer_deadline = time.monotonic() + 6.0
        while time.monotonic() < peer_deadline:
            _, _, snap = cli.call(rid, 10)
            rid += 1
            if isinstance(snap, dict) and any(p[0] == s7.PEER_A_HEX for p in snap["peers"]):
                break
            time.sleep(0.2)
        else:
            raise AssertionError("joined peer did not appear in daemon snapshot")

        valid_src = files_dir / "valid-src.bin"
        valid_src.write_bytes(b"ok")
        existing_dst = files_dir / "exists-dst.bin"
        existing_dst.write_bytes(b"no-overwrite")
        missing_src = files_dir / "missing.bin"

        # Decoder-layer rejections (Unspecified purpose=0, embedded NUL/LF) close connection with zero reply.
        for bad_v2_frame in [
            s7.encode_c7_v2_request(1, _encode_issue_grant(0, str(valid_src))),
            s7.encode_c7_v2_request(1, _encode_issue_grant(1, str(valid_src) + "\x00x")),
            s7.encode_c7_v2_request(1, _encode_issue_grant(1, str(valid_src) + "\nx")),
        ]:
            conn = _open_raw_ipc(ep)
            try:
                _raw_send_all(conn, bad_v2_frame)
                reply = _raw_recv_some(conn, 64)
                assert reply == b"", f"expected clean close on invalid IssueFileGrant frame, got {reply!r}"
            except (ConnectionResetError, BrokenPipeError):
                pass
            finally:
                _raw_close(conn)

        # Path traversal -> InvalidFrame (3)
        _, k, v = cli.call_v2(rid, _encode_issue_grant(1, str(files_dir / ".." / "escape.bin")))
        rid += 1
        assert k == "error" and v == 3, ("traversal", k, v)
        # Missing source -> NotFound (11)
        _, k, v = cli.call_v2(rid, _encode_issue_grant(1, str(missing_src)))
        rid += 1
        assert k == "error" and v == 11, ("missing", k, v)
        # Existing destination -> Forbidden (5)
        _, k, v = cli.call_v2(rid, _encode_issue_grant(2, str(existing_dst)))
        rid += 1
        assert k == "error" and v == 5, ("existing-dst", k, v)

        posix_symlink_checked = False
        if os.name == "posix":
            sym_src = files_dir / "sym-src.bin"
            os.symlink(valid_src, sym_src)
            _, k, v = cli.call_v2(rid, _encode_issue_grant(1, str(sym_src)))
            rid += 1
            assert k == "error" and v == 5, ("sym-src", k, v)

            dangling_dst = files_dir / "dangling-dst.bin"
            os.symlink(files_dir / "nowhere.bin", dangling_dst)
            _, k, v = cli.call_v2(rid, _encode_issue_grant(2, str(dangling_dst)))
            rid += 1
            assert k == "error" and v == 5, ("dangling-dst", k, v)
            posix_symlink_checked = True

        # Forged random 16-byte grant token passed to SendFile -> Forbidden (5)
        forged_tok = secrets.token_bytes(16)
        _, k, v = cli.call(rid, 17, s7._pb_bytes(1, bytes.fromhex(s7.PEER_A_HEX)) + s7._pb_bytes(2, forged_tok))
        rid += 1
        assert k == "error" and v == 5, ("forged-grant", k, v)

        # Wrong-purpose grant (ReceiveDestination passed to SendFile) -> Forbidden (5)
        fresh_dst = files_dir / "fresh-dst.bin"
        _, gk, gtok = cli.call_v2(rid, _encode_issue_grant(2, str(fresh_dst)))
        rid += 1
        assert gk == "file_grant" and isinstance(gtok, bytes)
        _, k, v = cli.call(rid, 17, s7._pb_bytes(1, bytes.fromhex(s7.PEER_A_HEX)) + s7._pb_bytes(2, gtok))
        rid += 1
        assert k == "error" and v == 5, ("wrong-purpose", k, v)

        # Daemon remains completely healthy.
        assert cli.call(rid, 10)[1] == "snapshot"
        return {
            "status": "OK",
            "bad_frames_survived": 9,
            "posix_symlinks_rejected": posix_symlink_checked,
            "forged_grant_rejected_code": 5,
            "wrong_purpose_rejected_code": 5,
        }
    finally:
        if cli is not None:
            cli.close()
        s7.terminate_proc(proc)
        s7.terminate_proc(ctrl_proc)


def _check_s8_1_relay_and_bridge_security(relay_bin: Path, bridge_bin: Path, root: Path) -> dict:
    r_key = secrets.token_bytes(32)
    r_key_path = root / "s81-relay.key"
    s7.write_secret_file(r_key_path, r_key.hex())
    b_key = secrets.token_bytes(32)
    b_key_path = root / "s81-bridge.key"
    s7.write_secret_file(b_key_path, b_key.hex())
    r_proc = b_proc = None
    try:
        r_proc = subprocess.Popen(
            [
                str(relay_bin),
                "--dynamic",
                "--bind",
                "127.0.0.1:0",
                "--control-bind",
                "127.0.0.1:0",
                "--admin-key-file",
                str(r_key_path),
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
        )
        rl = s7.read_lines(r_proc, 2, timeout_s=10.0)
        udp_addr = rl[0].split("=", 1)[1]
        ctrl_addr = rl[1].split("=", 1)[1]
        uh, up = udp_addr.rsplit(":", 1)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
            udp.settimeout(0.3)
            # Unverified garbage UDP payload must yield zero reply (zero amplification).
            udp.sendto(b"GARBAGE" * 16, (uh, int(up)))
            try:
                resp, _ = udp.recvfrom(2048)
                raise AssertionError(f"unexpected reply to garbage UDP: {resp!r}")
            except socket.timeout:
                pass
        relay_res = s7.verify_relay_dynamic_flow(udp_addr, ctrl_addr, r_key)

        b_proc = subprocess.Popen(
            [
                str(bridge_bin),
                "--paired",
                "--bind",
                "127.0.0.1:0",
                "--ticket-key-file",
                str(b_key_path),
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
        )
        bl = s7.read_lines(b_proc, 2, timeout_s=10.0)
        assert bl[0].startswith("addr=") and bl[1].startswith("boot_id="), bl
        bridge_addr = bl[0].split("=", 1)[1]
        bridge_boot_id = int(bl[1].split("=", 1)[1])
        bridge_res = s7.verify_tcp_bridge_flow(bridge_addr, bridge_boot_id, b_key)
        return {
            "status": "OK",
            "relay_zero_reply_on_garbage": True,
            "relay_replay_rejected_code": relay_res["control_replay_rejected_code"],
            "bridge_security": bridge_res,
        }
    finally:
        s7.terminate_proc(r_proc)
        s7.terminate_proc(b_proc)


def main() -> int:
    parser = argparse.ArgumentParser(description="Run S7-2 fault injection and S8-1 security/interop checks")
    parser.add_argument("--release-dir", required=True, type=Path)
    parser.add_argument("--desktop-bin", type=Path)
    parser.add_argument("--json-out", type=Path)
    args = parser.parse_args()

    release_dir = args.release_dir.resolve()
    control_bin = s7.bin_path(release_dir, "ara-control")
    client_bin = s7.bin_path(release_dir, "ara-client")
    desktop_bin = (
        args.desktop_bin.resolve()
        if args.desktop_bin is not None
        else s7.bin_path(release_dir, "ara-desktop")
    )
    relay_bin = s7.bin_path(release_dir, "ara-relayd")
    bridge_bin = s7.bin_path(release_dir, "ara-tcp-bridge")

    results: dict[str, dict] = {}
    with tempfile.TemporaryDirectory(prefix="ara-s72-s81-") as tmp:
        root = Path(tmp)
        results["s7_2_control_kill_lease_continuity"] = _check_control_kill_lease_continuity(
            control_bin, client_bin, root
        )
        results["s7_2_member_revocation_teardown"] = _check_member_revocation_teardown(
            control_bin, client_bin, root
        )
        results["s7_2_ipc_crash_and_desktop_concurrency"] = _check_ipc_crash_and_desktop_concurrency(
            control_bin, client_bin, desktop_bin, root
        )
        results["s7_2_relay_restart_boot_id_isolation"] = _check_relay_restart_boot_id_isolation(
            relay_bin, root
        )
        results["s8_1_c7_v1_interop_and_diagnostics_redaction"] = _check_s8_1_c7_v1_interop_and_diagnostics(
            control_bin, client_bin, root
        )
        results["s8_1_c7_wire_and_grant_hardening"] = _check_s8_1_c7_wire_and_grant_hardening(
            control_bin, client_bin, root
        )
        results["s8_1_relay_and_bridge_security"] = _check_s8_1_relay_and_bridge_security(
            relay_bin, bridge_bin, root
        )

    summary = {"status": "OK", "checks": len(results), "results": results}
    rendered = json.dumps(summary, indent=2)
    if args.json_out is not None:
        args.json_out.write_text(rendered + "\n", encoding="utf-8")
    print(rendered)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

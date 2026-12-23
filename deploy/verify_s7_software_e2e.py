#!/usr/bin/env python3
"""Cross-process S7 software release verifier for Ara's 5 compiled binaries.

Verifies isolated loopback startup, readiness signals, lifecycle cleanup,
CPUI offscreen smoke + 1,024x120 stress, isolated install/upgrade/rollback/uninstall,
and records SHA-256 digests of the exact release executables.

Physical-hardware gates (dual hosts, physical NICs, 10GbE perf, real power-cut,
multi-DPI/IME/screen-reader, 72 h soak) remain WAIVED_PHYSICAL_HARDWARE_UNAVAILABLE
or NOT_EVALUATED and are NEVER fabricated here.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import queue
import secrets
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request
from pathlib import Path

BIN_NAMES = [
    "ara-client",
    "ara-desktop-cpui",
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


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--release-dir", type=Path, required=True)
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
        write_secret_file(admin_key, secrets.token_hex(32))
        write_secret_file(ticket_key, secrets.token_hex(32))

        ctrl_proc = None
        relay_proc = None
        bridge_proc = None
        daemon_proc = None
        parent_proc = None

        try:
            # 1. Start ara-control (isolated loopback memory mode).
            ctrl_port = free_loopback_port()
            ctrl_addr = f"127.0.0.1:{ctrl_port}"
            ctrl_proc = subprocess.Popen(
                [str(bins["ara-control"]), "--bind", ctrl_addr, "--region", "r1"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            status, body = wait_http_ok(f"http://{ctrl_addr}{args.health_path}")
            assert status == 200, (status, body)

            # 2. Start ara-relayd --dynamic.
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
            relay_ctrl = relay_lines[1].split("=", 1)[1]
            assert tcp_reachable(relay_ctrl), relay_ctrl

            # 3. Start ara-tcp-bridge --paired.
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
            assert tcp_reachable(bridge_addr), bridge_addr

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

            # 5. CPUI release offscreen smoke + 1,024x120 stress.
            smoke_proc = subprocess.run(
                [str(bins["ara-desktop-cpui"]), "--offscreen-smoke"],
                capture_output=True,
                text=True,
                timeout=60,
                check=True,
            )
            smoke_json = json.loads(smoke_proc.stdout.strip().splitlines()[-1])
            assert smoke_json["status"] == "OK", smoke_json

            stress_proc = subprocess.run(
                [str(bins["ara-desktop-cpui"]), "--stress-1024"],
                capture_output=True,
                text=True,
                timeout=120,
                check=True,
            )
            stress_json = json.loads(stress_proc.stdout.strip().splitlines()[-1])
            assert stress_json["status"] == "OK", stress_json
            assert stress_json["frames_within_16_67ms"] == stress_json["frames_submitted"], stress_json
            assert stress_json["final_peers_checksum"] == "40bf57fd4c09c3fa", stress_json

            # 6. Isolated install/upgrade/incompatible-guard/rollback/uninstall on release binaries.
            pkg_proc = subprocess.run(
                [
                    sys.executable,
                    str(args.verify_rollback_script),
                    "--cpui-bin",
                    str(bins["ara-desktop-cpui"]),
                    "--client-bin",
                    str(bins["ara-client"]),
                ],
                capture_output=True,
                text=True,
                timeout=120,
                check=True,
            )
            pkg_json = json.loads(pkg_proc.stdout.strip().splitlines()[-1])
            assert pkg_json["status"] == "OK", pkg_json

            result = {
                "status": "OK",
                "platform": sys.platform,
                "release_dir": str(release_dir),
                "binaries": digests,
                "checks": {
                    "ara_control_health": {"status": status, "addr": ctrl_addr},
                    "ara_relayd_dynamic": {"udp": relay_lines[0], "control": relay_lines[1]},
                    "ara_tcp_bridge_paired": {"addr": bridge_lines[0], "boot_id": bridge_lines[1]},
                    "ara_client_daemon_lifecycle": {
                        "ready_byte": "0x01",
                        "parent_exit_rc": rc,
                        "exit_ms": daemon_exit_ms,
                        "socket_cleaned": sock_path is None or not sock_path.exists(),
                    },
                    "cpui_offscreen_smoke": smoke_json,
                    "cpui_stress_1024": stress_json,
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

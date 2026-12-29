"""Loopback regressions for vip_workload.rs (UDP isolation, TCP short-read/corruption, overlap)."""

from __future__ import annotations

import json
import os
import socket
import struct
import subprocess
import tempfile
import threading
import time
import unittest
from pathlib import Path

SRC = Path(__file__).resolve().parent / "vip_workload.rs"
MAGIC_UDP = 0x4152_5531
MAGIC_DONE = 0x4152_444E
TCP_PATTERN = bytes((i & 0xFF) ^ 0x5A for i in range(65536))


def udp_byte(seq: int, idx: int) -> int:
    return ((seq * 31 + idx) & 0xFF) ^ 0x33


def free_port(kind: int) -> int:
    with socket.socket(socket.AF_INET, kind) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class VipWorkloadTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.td = tempfile.TemporaryDirectory(prefix="ara-vip-wl-")
        ext = ".exe" if os.name == "nt" else ""
        cls.bin = str(Path(cls.td.name) / f"vip_workload{ext}")
        r = subprocess.run(
            ["rustc", "+1.95.0", "--edition", "2024", "-O", str(SRC), "-o", cls.bin],
            capture_output=True,
            text=True,
        )
        if r.returncode != 0:
            raise RuntimeError(f"rustc failed: {r.stderr}")

    @classmethod
    def tearDownClass(cls) -> None:
        cls.td.cleanup()

    def start_server(self) -> tuple[subprocess.Popen[str], int]:
        port = free_port(socket.SOCK_STREAM)
        proc = subprocess.Popen(
            [self.bin, "server", "--bind", "127.0.0.1", "--port", str(port)],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            text=True,
        )
        assert proc.stderr is not None
        ready = proc.stderr.readline()
        self.assertIn("VIP_WORKLOAD_READY", ready)
        return proc, port

    def run_client(self, *args: str) -> dict:
        r = subprocess.run([self.bin, "client", *args], capture_output=True, text=True, timeout=20)
        self.assertEqual(r.returncode, 0, r.stderr)
        return json.loads(r.stdout.strip())

    def test_udp_stream_isolation_and_late_packet(self) -> None:
        proc, port = self.start_server()
        try:
            addr = ("127.0.0.1", port)
            sock_a = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock_b = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock_b.settimeout(2.0)

            def make_pkt(sid: int, seq: int, payload_len: int = 8) -> bytes:
                hdr = struct.pack(">IQQ", MAGIC_UDP, sid, seq)
                return hdr + bytes(udp_byte(seq, i) for i in range(payload_len))

            def send_done(sock: socket.socket, sid: int) -> tuple[int, int]:
                sock.sendto(struct.pack(">IQ", MAGIC_DONE, sid), addr)
                data, _ = sock.recvfrom(128)
                self.assertGreaterEqual(len(data), 49)
                magic, rsid, rx_u, _, _, _, _, status = struct.unpack(">IQQQQIQB", data[:49])
                self.assertEqual((magic, rsid), (MAGIC_DONE, sid))
                return rx_u, status

            # Stream A sends 3 packets; Stream B sends 0 and asks for DONE -> status=0, rx_u=0.
            for seq in (1, 2, 3):
                sock_a.sendto(make_pkt(101, seq), addr)
            time.sleep(0.05)
            rx_b0, st_b0 = send_done(sock_b, 202)
            self.assertEqual((rx_b0, st_b0), (0, 0))

            # Stream B sends 2 packets; Stream A sends a late packet (seq 4) -> B still reports exactly 2.
            sock_b.sendto(make_pkt(202, 1), addr)
            sock_b.sendto(make_pkt(202, 2), addr)
            sock_a.sendto(make_pkt(101, 4), addr)
            time.sleep(0.05)
            rx_b, st_b = send_done(sock_b, 202)
            self.assertEqual((rx_b, st_b), (2, 1))
            sock_a.settimeout(2.0)
            rx_a, st_a = send_done(sock_a, 101)
            self.assertEqual((rx_a, st_a), (4, 1))
            sock_a.close()
            sock_b.close()
        finally:
            proc.terminate()
            proc.wait(timeout=5)

    def test_tcp_short_read_and_corruption_rejected(self) -> None:
        for mode in ("short_read", "corrupt"):
            with self.subTest(mode=mode):
                srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                srv.bind(("127.0.0.1", 0))
                srv.listen(1)
                port = srv.getsockname()[1]

                def serve(m: str = mode) -> None:
                    conn, _ = srv.accept()
                    try:
                        hdr = conn.recv(17)
                        if len(hdr) < 17:
                            return
                        if m == "short_read":
                            conn.sendall(TCP_PATTERN[:1024])
                            conn.shutdown(socket.SHUT_WR)
                        else:
                            buf = bytearray(TCP_PATTERN[:16384])
                            buf[500] ^= 0x01
                            conn.sendall(buf)
                    finally:
                        conn.close()
                        srv.close()

                t = threading.Thread(target=serve, daemon=True)
                t.start()
                res = self.run_client(
                    "--mode", "tcp-down",
                    "--target", f"127.0.0.1:{port}",
                    "--streams", "1",
                    "--bytes", "16384",
                )
                t.join(timeout=5)
                self.assertFalse(res["ok"], res)

    def test_normal_tcp_udp_and_game_bulk_loopback(self) -> None:
        proc, port = self.start_server()
        try:
            target = f"127.0.0.1:{port}"
            for mode in ("tcp-up", "tcp-down", "tcp-bidir"):
                res = self.run_client("--mode", mode, "--target", target, "--streams", "2", "--bytes", "65536")
                self.assertTrue(res["ok"], (mode, res))
            udp_res = self.run_client("--mode", "udp-pps", "--target", target, "--pkt-size", "150", "--secs", "0.4", "--rate-mbps", "2")
            self.assertTrue(udp_res["ok"], udp_res)
            self.assertEqual(udp_res["tx_errors"], 0)
            self.assertGreaterEqual(udp_res["rx_unique_packets"], 1)
            gb_res = self.run_client("--mode", "game-bulk", "--target", target, "--streams", "1", "--bytes", "524288", "--secs", "1.5", "--rate-mbps", "4")
            self.assertTrue(gb_res["ok"], gb_res)
            self.assertLessEqual(gb_res["game_sent"], gb_res["game_total_sent"])
        finally:
            proc.terminate()
            proc.wait(timeout=5)


if __name__ == "__main__":
    unittest.main()

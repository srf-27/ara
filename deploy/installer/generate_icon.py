#!/usr/bin/env python3
"""Generate deploy/installer/ara.ico matching Ara's vector emblem using Python stdlib only."""

from __future__ import annotations

import math
import struct
import zlib
from pathlib import Path


def _dist_seg(px: float, py: float, ax: float, ay: float, bx: float, by: float) -> float:
    abx, aby = bx - ax, by - ay
    apx, apy = px - ax, py - ay
    denom = abx * abx + aby * aby
    t = max(0.0, min(1.0, (apx * abx + apy * aby) / denom)) if denom > 0 else 0.0
    cx, cy = ax + t * abx, ay + t * aby
    return math.hypot(px - cx, py - cy)


def _render_png(size: int) -> bytes:
    scale = 64.0 / float(size)
    rows = bytearray()
    for y in range(size):
        rows.append(0)
        fy = (y + 0.5) * scale
        for x in range(size):
            fx = (x + 0.5) * scale
            dx = abs(fx - 32.0) - 14.0
            dy = abs(fy - 32.0) - 14.0
            dist_box = math.hypot(max(dx, 0.0), max(dy, 0.0)) + min(max(dx, dy), 0.0) - 14.0
            if dist_box > 0.6:
                rows.extend((0, 0, 0, 0))
                continue
            alpha_bg = max(0.0, min(1.0, (0.6 - dist_box) / 1.2))
            r, g, b = 20.0, 36.0, 58.0
            if dist_box > -1.8:
                t = max(0.0, min(1.0, (dist_box + 1.8) / 1.8)) * 0.48
                r = r * (1.0 - t) + 56.0 * t
                g = g * (1.0 - t) + 189.0 * t
                b = b * (1.0 - t) + 248.0 * t

            def blend(d: float, cr: float, cg: float, cb: float) -> None:
                nonlocal r, g, b
                a = max(0.0, min(1.0, 0.7 - d))
                if a > 0.0:
                    r = r * (1.0 - a) + cr * a
                    g = g * (1.0 - a) + cg * a
                    b = b * (1.0 - a) + cb * a

            blend(_dist_seg(fx, fy, 23.5, 36.5, 40.5, 36.5) - 1.5, 56.0, 189.0, 248.0)
            blend(_dist_seg(fx, fy, 18.0, 46.0, 32.0, 16.0) - 2.1, 56.0, 189.0, 248.0)
            blend(_dist_seg(fx, fy, 32.0, 16.0, 46.0, 46.0) - 2.1, 52.0, 211.0, 153.0)
            blend(math.hypot(fx - 18.0, fy - 46.0) - 4.5, 56.0, 189.0, 248.0)
            blend(math.hypot(fx - 46.0, fy - 46.0) - 4.5, 56.0, 189.0, 248.0)
            blend(math.hypot(fx - 32.0, fy - 16.0) - 4.8, 52.0, 211.0, 153.0)
            blend(math.hypot(fx - 32.0, fy - 36.5) - 3.1, 248.0, 250.0, 252.0)

            rows.extend((int(round(r)), int(round(g)), int(round(b)), int(round(alpha_bg * 255.0))))

    def chunk(ctype: bytes, data: bytes) -> bytes:
        return struct.pack(">I", len(data)) + ctype + data + struct.pack(">I", zlib.crc32(ctype + data) & 0xFFFFFFFF)

    ihdr = struct.pack(">IIBBBBB", size, size, 8, 6, 0, 0, 0)
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr) + chunk(b"IDAT", zlib.compress(bytes(rows), 9)) + chunk(b"IEND", b"")


def write_ico(out_path: Path, sizes: tuple[int, ...] = (16, 32, 48, 64, 256)) -> None:
    images = [(s, _render_png(s)) for s in sizes]
    header = struct.pack("<HHH", 0, 1, len(images))
    offset = 6 + 16 * len(images)
    entries = bytearray()
    payload = bytearray()
    for s, png in images:
        dim = 0 if s >= 256 else s
        entries.extend(struct.pack("<BBBBHHII", dim, dim, 0, 0, 1, 32, len(png), offset))
        payload.extend(png)
        offset += len(png)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_bytes(header + entries + payload)


if __name__ == "__main__":
    dest = Path(__file__).resolve().parent / "ara.ico"
    write_ico(dest)
    print(f"Wrote {dest} ({dest.stat().st_size} bytes)")

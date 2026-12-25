#!/usr/bin/env python3
"""Subset a CJK font to only the non-ASCII glyphs used in apps/ara-web/src for fast WASM loading."""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SRC_DIR = ROOT / "src"
OUT_FONT = ROOT / "assets" / "ara-cjk-subset.ttf"

FONT_CANDIDATES = [
    "/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc",
    "/usr/share/fonts/noto-cjk/NotoSansCJK-Regular.ttc",
    "/usr/share/fonts/truetype/noto/NotoSansCJK-Regular.ttc",
    "/usr/share/fonts/truetype/wqy/wqy-zenhei.ttc",
    "/usr/share/fonts/truetype/wqy/wqy-microhei.ttc",
    r"C:\Windows\Fonts\msyh.ttc",
    r"C:\Windows\Fonts\simhei.ttf",
]


def collect_chars() -> str:
    chars: set[str] = set()
    for path in sorted(SRC_DIR.rglob("*.rs")):
        text = path.read_text(encoding="utf-8")
        for ch in text:
            if ord(ch) > 127:
                chars.add(ch)
    # Include common UI symbols used dynamically.
    chars.update("·—→←↑↓✓✕★☆↻▲▼●○…“”‘’（）：，。！？、；")
    return "".join(sorted(chars))


def main() -> int:
    OUT_FONT.parent.mkdir(parents=True, exist_ok=True)
    subset_bin = shutil.which("pyftsubset")
    font_path = next((p for p in FONT_CANDIDATES if Path(p).is_file()), None)
    if not subset_bin or not font_path:
        print(f"subset_cjk_font: skipped (pyftsubset={subset_bin}, font={font_path})")
        return 0
    chars = collect_chars()
    if not chars:
        return 0
    cmd = [
        subset_bin,
        font_path,
        f"--text={chars}",
        f"--output-file={OUT_FONT}",
        "--layout-features=*",
    ]
    if font_path.lower().endswith(".ttc"):
        cmd.append("--font-number=0")
    rc = subprocess.run(cmd, check=False).returncode
    if rc == 0 and OUT_FONT.is_file():
        print(f"subset_cjk_font: wrote {OUT_FONT} ({OUT_FONT.stat().st_size} bytes, {len(chars)} glyphs)")
    else:
        print(f"subset_cjk_font: pyftsubset exited {rc}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
"""Subset a CJK font to only the non-ASCII glyphs used in apps/ara-web/src for fast WASM loading."""

from __future__ import annotations

import argparse
import importlib.util
import os
import shutil
import subprocess
import sys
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


def find_subset_cmd() -> list[str] | None:
    subset_bin = shutil.which("pyftsubset")
    if subset_bin:
        return [subset_bin]
    if importlib.util.find_spec("fontTools.subset") is not None:
        return [sys.executable, "-m", "fontTools.subset"]
    return None


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--require", action="store_true", help="Exit nonzero if subset generation fails")
    args = parser.parse_args()
    required = args.require or os.environ.get("ARA_REQUIRE_CJK_FONT") == "1"

    OUT_FONT.parent.mkdir(parents=True, exist_ok=True)
    subset_cmd = find_subset_cmd()
    font_path = next((p for p in FONT_CANDIDATES if Path(p).is_file()), None)
    if not subset_cmd or not font_path:
        print(f"subset_cjk_font: skipped (subset_cmd={subset_cmd}, font={font_path})")
        return 1 if required else 0
    chars = collect_chars()
    if not chars:
        return 1 if required else 0
    cmd = [
        *subset_cmd,
        font_path,
        f"--text={chars}",
        f"--output-file={OUT_FONT}",
        "--layout-features=*",
    ]
    if font_path.lower().endswith(".ttc"):
        cmd.append("--font-number=0")
    rc = subprocess.run(cmd, check=False).returncode
    if rc == 0 and OUT_FONT.is_file() and OUT_FONT.stat().st_size > 0:
        print(f"subset_cjk_font: wrote {OUT_FONT} ({OUT_FONT.stat().st_size} bytes, {len(chars)} glyphs)")
        return 0
    print(f"subset_cjk_font: failed (rc={rc})")
    return 1 if required else 0


if __name__ == "__main__":
    raise SystemExit(main())

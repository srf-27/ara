#!/usr/bin/env python3
"""Extract per-version Chinese release notes from `apps/ara-web/src/docs.rs` for `manifest.json`."""

from __future__ import annotations

import argparse
import ast
import re
import subprocess
import sys
from pathlib import Path

_STRING_RE = re.compile(r'"(?:\\.|[^"\\])*"')


def extract_notes_from_docs(docs_text: str, version: str) -> list[str]:
    ver_pat = re.compile(rf'version:\s*"{re.escape(version)}"')
    match = ver_pat.search(docs_text)
    if not match:
        return []
    tail = docs_text[match.start() :]
    end_marker = tail.find("items_en:")
    section = tail[:end_marker] if end_marker != -1 else tail[:4000]
    items_match = re.search(r"items_zh:\s*&\[(.*?)\]", section, re.DOTALL)
    if not items_match:
        return []
    items: list[str] = []
    for lit in _STRING_RE.findall(items_match.group(1)):
        text = ast.literal_eval(lit).strip()
        if text:
            items.append(text)
    return items


def fallback_git_notes() -> list[str]:
    try:
        prev_tag = subprocess.check_output(
            ["git", "describe", "--tags", "--abbrev=0", "HEAD^"],
            text=True,
            encoding="utf-8",
            stderr=subprocess.DEVNULL,
        ).strip()
        rev_range = f"{prev_tag}..HEAD"
    except (subprocess.CalledProcessError, OSError):
        rev_range = "HEAD"
    try:
        out = subprocess.check_output(
            ["git", "log", rev_range, "--no-merges", "--pretty=format:%s", "-n", "8"],
            text=True,
            encoding="utf-8",
            stderr=subprocess.DEVNULL,
        )
    except (subprocess.CalledProcessError, OSError):
        return []
    return [line.strip() for line in out.splitlines() if line.strip()]


def build_release_notes(version: str, docs_path: Path, use_git_fallback: bool = True) -> str:
    items: list[str] = []
    if docs_path.is_file():
        items = extract_notes_from_docs(docs_path.read_text(encoding="utf-8"), version)
    if not items and use_git_fallback:
        items = fallback_git_notes()
    if not items:
        return f"Ara v{version} 统一发行版"
    return "\n".join(f"• {item}" for item in items)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--version", required=True)
    parser.add_argument("--docs-rs", type=Path, default=Path("apps/ara-web/src/docs.rs"))
    parser.add_argument("--out", type=Path, default=None)
    args = parser.parse_args()

    notes = build_release_notes(args.version, args.docs_rs)
    if args.out is not None:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(notes + "\n", encoding="utf-8")
    else:
        sys.stdout.buffer.write((notes + "\n").encode("utf-8"))
    return 0


if __name__ == "__main__":
    sys.exit(main())

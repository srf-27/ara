#!/usr/bin/env python3
"""Detect unified `vX.Y.Z` GitHub Releases from root `Cargo.toml` `[workspace.package]`.

Modes:
1. Tag push (`refs/tags/v<version>`): validates tag matches `[workspace.package] version`.
2. Manual dispatch (`--manual`): builds and publishes current `[workspace.package] version`.
3. Non-tag branch pushes: returns `should_release=false` (releases are explicit).
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
from pathlib import Path
from typing import Callable

_SEMVER_RE = re.compile(
    r"^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)"
    r"(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?$"
)
_TAG_RE = re.compile(r"^refs/tags/v(.+)$")


def parse_semver(raw: str) -> tuple[int, int, int, tuple[tuple[int, int | str], ...]]:
    m = _SEMVER_RE.fullmatch(raw)
    if not m:
        raise ValueError(f"invalid SemVer 2.0.0 version: {raw!r}")
    major, minor, patch = int(m.group(1)), int(m.group(2)), int(m.group(3))
    pre_raw = m.group(4)
    if pre_raw is None:
        return (major, minor, patch, ())
    parts: list[tuple[int, int | str]] = []
    for ident in pre_raw.split("."):
        if ident.isdigit():
            if len(ident) > 1 and ident.startswith("0"):
                raise ValueError(f"leading zero in prerelease identifier: {raw!r}")
            parts.append((0, int(ident)))
        else:
            parts.append((1, ident))
    return (major, minor, patch, tuple(parts))


def is_prerelease(version: str) -> bool:
    return bool(parse_semver(version)[3])


def extract_workspace_version(cargo_toml_text: str) -> str:
    in_section = False
    for raw_line in cargo_toml_text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("[") and line.endswith("]"):
            in_section = line == "[workspace.package]"
            continue
        if in_section:
            m = re.fullmatch(r'version\s*=\s*"([^"]+)"', line)
            if m:
                ver = m.group(1)
                parse_semver(ver)
                return ver
    raise ValueError("missing [workspace.package] version in Cargo.toml")


def detect_release(
    event_ref: str,
    head: str,
    read_file_at: Callable[[str, str], str],
    tag_exists: Callable[[str], bool],
    manual: bool = False,
) -> dict:
    if manual:
        ver = extract_workspace_version(read_file_at(head, "Cargo.toml"))
        tag = f"v{ver}"
        return {
            "should_release": True,
            "version": ver,
            "tag": tag,
            "prerelease": is_prerelease(ver),
            "create_tag": not tag_exists(tag),
        }

    tag_match = _TAG_RE.fullmatch(event_ref)
    if tag_match:
        tag_ver = tag_match.group(1)
        parse_semver(tag_ver)
        manifest_ver = extract_workspace_version(read_file_at(head, "Cargo.toml"))
        if manifest_ver != tag_ver:
            raise ValueError(
                f"tag version mismatch: tag=v{tag_ver} != Cargo.toml={manifest_ver}"
            )
        return {
            "should_release": True,
            "version": manifest_ver,
            "tag": f"v{manifest_ver}",
            "prerelease": is_prerelease(manifest_ver),
            "create_tag": False,
        }

    return {
        "should_release": False,
        "version": "",
        "tag": "",
        "prerelease": False,
        "create_tag": False,
    }


def _git_read_file(rev: str, path: str) -> str:
    return subprocess.check_output(["git", "show", f"{rev}:{path}"], text=True, encoding="utf-8")


def _git_tag_exists(tag: str) -> bool:
    rc = subprocess.run(
        ["git", "rev-parse", "-q", "--verify", f"refs/tags/{tag}"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        check=False,
    ).returncode
    return rc == 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--event-ref", required=True)
    parser.add_argument("--head", default="HEAD")
    parser.add_argument("--manual", action="store_true")
    parser.add_argument("--github-output", type=Path, default=None)
    args = parser.parse_args()

    result = detect_release(
        event_ref=args.event_ref,
        head=args.head,
        read_file_at=_git_read_file,
        tag_exists=_git_tag_exists,
        manual=args.manual,
    )
    print(json.dumps(result, sort_keys=True))
    if args.github_output is not None:
        with args.github_output.open("a", encoding="utf-8") as f:
            f.write(f"should_release={'true' if result['should_release'] else 'false'}\n")
            f.write(f"version={result['version']}\n")
            f.write(f"tag={result['tag']}\n")
            f.write(f"prerelease={'true' if result['prerelease'] else 'false'}\n")
            f.write(f"create_tag={'true' if result['create_tag'] else 'false'}\n")
    return 0


if __name__ == "__main__":
    if "ARA_DETECT_SELF_CHECK" in os.environ:
        assert is_prerelease("0.2.0-rc.1")
        assert not is_prerelease("0.2.0")
    sys.exit(main())

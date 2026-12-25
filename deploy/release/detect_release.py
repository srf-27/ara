#!/usr/bin/env python3
"""Detect independent component releases for control, client, and desktop.

Modes:
1. Tag push (`refs/tags/<component>/v<version>`): validates tag matches Cargo.toml.
2. Main push (`refs/heads/main`): triggers releases for components whose Cargo.toml
   version strictly increased vs `--before` and whose `<component>/v<version>` tag
   does not already exist.
3. Manual dispatch (`--component <name>`): builds and publishes current Cargo.toml version.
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

COMPONENTS: dict[str, str] = {
    "control": "apps/ara-control/Cargo.toml",
    "client": "apps/ara-client/Cargo.toml",
    "desktop": "apps/ara-desktop/Cargo.toml",
}

_SEMVER_RE = re.compile(
    r"^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)"
    r"(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?$"
)
_TAG_RE = re.compile(r"^refs/tags/(control|client|desktop)/v(.+)$")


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


def compare_semver(a: str, b: str) -> int:
    ma, na, pa, prea = parse_semver(a)
    mb, nb, pb, preb = parse_semver(b)
    if (ma, na, pa) != (mb, nb, pb):
        return -1 if (ma, na, pa) < (mb, nb, pb) else 1
    if prea == preb:
        return 0
    if not prea:
        return 1
    if not preb:
        return -1
    for ia, ib in zip(prea, preb):
        if ia != ib:
            if ia[0] != ib[0]:
                return -1 if ia[0] < ib[0] else 1
            return -1 if ia[1] < ib[1] else 1
    return -1 if len(prea) < len(preb) else 1


def _extract_version(cargo_toml_text: str, section: str) -> str:
    in_section = False
    for raw_line in cargo_toml_text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("[") and line.endswith("]"):
            in_section = line == section
            continue
        if in_section:
            m = re.fullmatch(r'version\s*=\s*"([^"]+)"', line)
            if m:
                ver = m.group(1)
                parse_semver(ver)
                return ver
            if section == "[package]" and re.match(r"^version\.workspace\s*=\s*true\b", line):
                raise ValueError("component version must not inherit version.workspace")
    raise ValueError(f"missing {section} version in Cargo.toml")


def extract_package_version(cargo_toml_text: str) -> str:
    return _extract_version(cargo_toml_text, "[package]")


def extract_workspace_version(cargo_toml_text: str) -> str:
    return _extract_version(cargo_toml_text, "[workspace.package]")


def detect_releases(
    event_ref: str,
    before: str | None,
    head: str,
    read_file_at: Callable[[str, str], str],
    tag_exists: Callable[[str], bool],
    manual_component: str | None = None,
) -> dict:
    releases: list[dict] = []

    if manual_component:
        if manual_component not in COMPONENTS:
            raise ValueError(f"unknown component: {manual_component!r}")
        ver = extract_package_version(read_file_at(head, COMPONENTS[manual_component]))
        tag = f"{manual_component}/v{ver}"
        releases.append(
            {
                "component": manual_component,
                "version": ver,
                "tag": tag,
                "create_tag": not tag_exists(tag),
            }
        )
        return {"should_release": True, "releases": releases}

    tag_match = _TAG_RE.fullmatch(event_ref)
    if tag_match:
        comp, tag_ver = tag_match.group(1), tag_match.group(2)
        parse_semver(tag_ver)
        manifest_ver = extract_package_version(read_file_at(head, COMPONENTS[comp]))
        if manifest_ver != tag_ver:
            raise ValueError(
                f"tag version mismatch for {comp}: tag={tag_ver} != Cargo.toml={manifest_ver}"
            )
        return {
            "should_release": True,
            "releases": [
                {
                    "component": comp,
                    "version": manifest_ver,
                    "tag": f"{comp}/v{manifest_ver}",
                    "create_tag": False,
                }
            ],
        }

    if event_ref != "refs/heads/main":
        return {"should_release": False, "releases": []}

    base_ref = before if (before and not set(before) == {"0"}) else f"{head}~1"
    base_workspace_ver: str | None = None
    for comp, manifest_path in COMPONENTS.items():
        head_ver = extract_package_version(read_file_at(head, manifest_path))
        try:
            base_ver = extract_package_version(read_file_at(base_ref, manifest_path))
        except subprocess.CalledProcessError:
            base_ver = None
        except ValueError as err:
            if "version.workspace" not in str(err):
                base_ver = None
            else:
                try:
                    if base_workspace_ver is None:
                        base_workspace_ver = extract_workspace_version(
                            read_file_at(base_ref, "Cargo.toml")
                        )
                    base_ver = base_workspace_ver
                except (ValueError, subprocess.CalledProcessError):
                    base_ver = None
        if base_ver is not None:
            cmp = compare_semver(head_ver, base_ver)
            if cmp < 0:
                raise ValueError(
                    f"version downgrade detected for {comp}: {base_ver} -> {head_ver}"
                )
            if cmp == 0:
                continue
        tag = f"{comp}/v{head_ver}"
        if tag_exists(tag):
            continue
        releases.append(
            {
                "component": comp,
                "version": head_ver,
                "tag": tag,
                "create_tag": True,
            }
        )
    return {"should_release": bool(releases), "releases": releases}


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
    parser.add_argument("--before", default="")
    parser.add_argument("--head", default="HEAD")
    parser.add_argument("--component", default="")
    parser.add_argument("--github-output", type=Path, default=None)
    args = parser.parse_args()

    result = detect_releases(
        event_ref=args.event_ref,
        before=args.before or None,
        head=args.head,
        read_file_at=_git_read_file,
        tag_exists=_git_tag_exists,
        manual_component=args.component or None,
    )
    print(json.dumps(result, sort_keys=True))
    if args.github_output is not None:
        with args.github_output.open("a", encoding="utf-8") as f:
            f.write(f"should_release={'true' if result['should_release'] else 'false'}\n")
            f.write(f"matrix={json.dumps(result['releases'], separators=(',', ':'))}\n")
    return 0


if __name__ == "__main__":
    if "ARA_DETECT_SELF_CHECK" in os.environ:
        assert compare_semver("0.2.0", "0.1.9") == 1
    sys.exit(main())

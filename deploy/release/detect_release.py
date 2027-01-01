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


def parse_ls_remote_tag(output: str, tag: str) -> str | None:
    """Extract dereferenced commit SHA for exact `refs/tags/<tag>` from `git ls-remote --tags`."""
    exact_ref = f"refs/tags/{tag}"
    peeled_ref = f"{exact_ref}^{{}}"
    direct: str | None = None
    peeled: str | None = None
    for raw_line in output.splitlines():
        parts = raw_line.strip().split("\t", 1)
        if len(parts) != 2:
            continue
        sha, ref = parts[0].strip(), parts[1].strip()
        if ref == peeled_ref:
            peeled = sha
        elif ref == exact_ref:
            direct = sha
    return peeled if peeled is not None else direct


def detect_release(
    event_ref: str,
    head: str,
    read_file_at: Callable[[str, str], str],
    resolve_tag_commit: Callable[[str], str | None],
    resolve_commit: Callable[[str], str],
    manual: bool = False,
) -> dict:
    if manual:
        ver = extract_workspace_version(read_file_at(head, "Cargo.toml"))
        tag = f"v{ver}"
        head_commit = resolve_commit(head)
        tag_commit = resolve_tag_commit(tag)
        if tag_commit is not None and tag_commit != head_commit:
            raise ValueError(
                f"existing tag {tag} points to {tag_commit}, expected {head_commit}"
            )
        return {
            "should_release": True,
            "version": ver,
            "tag": tag,
            "prerelease": is_prerelease(ver),
            "create_tag": tag_commit is None,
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
        tag = f"v{manifest_ver}"
        head_commit = resolve_commit(head)
        tag_commit = resolve_tag_commit(tag)
        if tag_commit is not None and tag_commit != head_commit:
            raise ValueError(
                f"existing tag {tag} points to {tag_commit}, expected {head_commit}"
            )
        return {
            "should_release": True,
            "version": manifest_ver,
            "tag": tag,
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


def _git_resolve_commit(rev: str) -> str:
    return subprocess.check_output(
        ["git", "rev-parse", "--verify", f"{rev}^{{commit}}"],
        text=True,
        encoding="utf-8",
    ).strip()


def _git_resolve_local_tag_commit(tag: str) -> str | None:
    rc = subprocess.run(
        ["git", "rev-parse", "-q", "--verify", f"refs/tags/{tag}"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        check=False,
    ).returncode
    if rc != 0:
        return None
    return _git_resolve_commit(f"refs/tags/{tag}")


def _git_resolve_remote_tag_commit(remote: str, tag: str) -> str | None:
    exact_ref = f"refs/tags/{tag}"
    output = subprocess.check_output(
        ["git", "ls-remote", "--tags", remote, exact_ref, f"{exact_ref}^{{}}"],
        text=True,
        encoding="utf-8",
    )
    return parse_ls_remote_tag(output, tag)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--event-ref", required=True)
    parser.add_argument("--head", default="HEAD")
    parser.add_argument("--manual", action="store_true")
    parser.add_argument("--remote", default=None)
    parser.add_argument("--github-output", type=Path, default=None)
    args = parser.parse_args()

    resolver = (
        (lambda tag: _git_resolve_remote_tag_commit(args.remote, tag))
        if args.remote
        else _git_resolve_local_tag_commit
    )
    result = detect_release(
        event_ref=args.event_ref,
        head=args.head,
        read_file_at=_git_read_file,
        resolve_tag_commit=resolver,
        resolve_commit=_git_resolve_commit,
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

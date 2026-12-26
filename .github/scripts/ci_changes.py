#!/usr/bin/env python3
"""Classify changed repository paths into dependency-aware CI flags.

Pure standard library; invoked by `.github/workflows/ci.yml` without third-party actions.
"""

from __future__ import annotations

import argparse
import fnmatch
import json
import subprocess
import sys
from pathlib import Path

FLAG_KEYS = (
    "full_workspace",
    "run_linux_rust",
    "run_windows",
    "run_python",
    "run_rust_compat",
    "rust_desktop",
    "rust_control",
    "rust_relay",
    "rust_client",
    "rust_proxy",
    "rust_transfer",
    "client_control_tests",
    "client_relay_tests",
    "control_transfer_tests",
    "linux_snapshot",
    "s8_stress",
    "py_mixed",
    "py_control",
    "py_release",
    "py_harness",
    "py_transport",
    "py_proxy",
    "py_relay",
    "py_desktop",
    "py_installer",
)

IGNORED_PREFIXES = (
    "apps/ara-web/",
    "docs/",
)
IGNORED_EXACT = {
    ".gitignore",
    ".github/workflows/pages.yml",
    ".github/workflows/release.yml",
}

CORE_PREFIXES = (
    "crates/ara-proto/",
    "crates/ara-identity/",
    "crates/ara-transport/",
    "crates/ara-core/",
    "crates/ara-platform/",
    "crates/ara-update/",
    ".github/scripts/",
)
CORE_EXACT = {
    "Cargo.toml",
    "Cargo.lock",
    "rust-toolchain.toml",
    ".github/workflows/ci.yml",
}
COMPAT_EXACT = {
    "Cargo.toml",
    "rust-toolchain.toml",
}

PYTHON_DIRS = (
    ("bench/mixed/", "py_mixed"),
    ("bench/transport/", "py_transport"),
    ("bench/proxy/", "py_proxy"),
    ("bench/relay/", "py_relay"),
    ("bench/harness/", "py_harness"),
    ("deploy/control/", "py_control"),
    ("deploy/release/", "py_release"),
    ("deploy/desktop/", "py_desktop"),
    ("deploy/installer/", "py_installer"),
)


def _normalize(path: str) -> str:
    return path.strip().replace("\\", "/").removeprefix("./")


def _is_ignored(path: str) -> bool:
    if path in IGNORED_EXACT or path.startswith(IGNORED_PREFIXES):
        return True
    name = path.rsplit("/", 1)[-1]
    return path.endswith(".md") or fnmatch.fnmatch(name, "LICENSE*")


def _empty_flags() -> dict[str, bool]:
    return {k: False for k in FLAG_KEYS}


def _enable_full(flags: dict[str, bool]) -> None:
    for key in FLAG_KEYS:
        if key != "run_rust_compat":
            flags[key] = True


def classify_paths(paths: list[str], event_name: str = "push") -> dict[str, bool]:
    flags = _empty_flags()

    if event_name == "schedule":
        flags["run_rust_compat"] = True
        return flags

    if event_name == "workflow_dispatch":
        _enable_full(flags)
        flags["run_rust_compat"] = True
        return flags

    for raw in paths:
        path = _normalize(raw)
        if not path or _is_ignored(path):
            continue

        if path in COMPAT_EXACT:
            flags["run_rust_compat"] = True

        if (
            path in CORE_EXACT
            or path.startswith(CORE_PREFIXES)
            or fnmatch.fnmatch(path, "deploy/verify_s7*.py")
            or fnmatch.fnmatch(path, "deploy/verify_s8*.py")
        ):
            _enable_full(flags)
            continue

        if path.startswith("apps/ara-desktop/"):
            flags["rust_desktop"] = True
            flags["run_linux_rust"] = True
            flags["run_windows"] = True
            flags["py_desktop"] = True
            flags["run_python"] = True
            continue

        if path.startswith(("apps/ara-control/", "migrations/")):
            flags["rust_control"] = True
            flags["client_control_tests"] = True
            flags["run_linux_rust"] = True
            flags["py_control"] = True
            flags["run_python"] = True
            continue

        if path.startswith("crates/ara-relay/"):
            flags["rust_relay"] = True
            flags["rust_control"] = True
            flags["client_relay_tests"] = True
            flags["run_linux_rust"] = True
            continue

        if path.startswith("apps/ara-relayd/"):
            flags["rust_relay"] = True
            flags["client_relay_tests"] = True
            flags["run_linux_rust"] = True
            continue

        if path.startswith("apps/ara-client/"):
            flags["rust_client"] = True
            flags["rust_desktop"] = True
            flags["linux_snapshot"] = True
            flags["run_linux_rust"] = True
            flags["run_windows"] = True
            flags["py_harness"] = True
            flags["py_desktop"] = True
            flags["run_python"] = True
            continue

        if path.startswith("crates/ara-proxy/"):
            flags["rust_proxy"] = True
            flags["rust_client"] = True
            flags["rust_desktop"] = True
            flags["run_linux_rust"] = True
            flags["run_windows"] = True
            flags["py_harness"] = True
            flags["py_desktop"] = True
            flags["run_python"] = True
            continue

        if path.startswith("crates/ara-transfer/"):
            flags["rust_transfer"] = True
            flags["rust_client"] = True
            flags["rust_desktop"] = True
            flags["control_transfer_tests"] = True
            flags["run_linux_rust"] = True
            flags["run_windows"] = True
            flags["py_harness"] = True
            flags["py_desktop"] = True
            flags["run_python"] = True
            continue

        matched_py = False
        for prefix, flag_key in PYTHON_DIRS:
            if path.startswith(prefix):
                flags[flag_key] = True
                flags["run_python"] = True
                matched_py = True
                break
        if matched_py:
            continue

        # Fail-safe: any unrecognized non-ignored file triggers full workspace verification.
        _enable_full(flags)

    return flags


def _commit_exists(rev: str) -> bool:
    if not rev or set(rev) == {"0"}:
        return False
    res = subprocess.run(
        ["git", "cat-file", "-e", f"{rev}^{{commit}}"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        check=False,
    )
    return res.returncode == 0


def _resolve_git_paths(event_name: str, before: str, base: str, head: str) -> list[str] | None:
    if event_name == "pull_request":
        left = base
        right = "HEAD"
    else:
        left = before
        right = head or "HEAD"
    if not _commit_exists(left):
        return None
    out = subprocess.check_output(
        ["git", "diff", "--name-only", left, right],
        encoding="utf-8",
    )
    return out.splitlines()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--event", default="push")
    parser.add_argument("--before", default="")
    parser.add_argument("--base", default="")
    parser.add_argument("--head", default="HEAD")
    parser.add_argument("--github-output", type=Path, default=None)
    parser.add_argument("--paths-file", type=Path, default=None)
    parser.add_argument("paths", nargs="*")
    args = parser.parse_args(argv)

    if args.event in {"schedule", "workflow_dispatch"}:
        flags = classify_paths([], event_name=args.event)
    elif args.paths_file is not None:
        raw_paths = args.paths_file.read_text(encoding="utf-8").splitlines()
        flags = classify_paths(raw_paths, event_name=args.event)
    elif args.paths:
        flags = classify_paths(args.paths, event_name=args.event)
    else:
        resolved = _resolve_git_paths(args.event, args.before, args.base, args.head)
        if resolved is None:
            flags = _empty_flags()
            _enable_full(flags)
        else:
            flags = classify_paths(resolved, event_name=args.event)

    if args.github_output is not None:
        with args.github_output.open("a", encoding="utf-8") as fh:
            for key in FLAG_KEYS:
                fh.write(f"{key}={'true' if flags[key] else 'false'}\n")

    print(json.dumps(flags, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

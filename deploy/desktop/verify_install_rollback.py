#!/usr/bin/env python3
"""Controlled isolated install / upgrade / incompatible-guard / rollback / uninstall verifier
for Ara Desktop + ara-client release binaries (S6-3).

Operates strictly inside a fresh temporary directory and never modifies host install paths.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Callable

EXPECTED_IPC_VERSION = 1
MANIFEST_NAME = "install-manifest.json"
ACTIVE_NAME = "active-version.txt"


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def copy_executable(src: Path, dst: Path) -> None:
    dst.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(src, dst)
    if os.name != "nt":
        mode = dst.stat().st_mode
        dst.chmod(mode | stat.S_IXUSR)


def write_manifest(version_dir: Path, version: str, ipc_version: int, binaries: dict[str, Path]) -> dict:
    entries = {name: {"path": path.name, "sha256": sha256_file(path)} for name, path in binaries.items()}
    manifest = {
        "product": "ara-desktop",
        "version": version,
        "ipc_version": ipc_version,
        "binaries": entries,
    }
    (version_dir / MANIFEST_NAME).write_text(json.dumps(manifest, indent=2, sort_keys=True), encoding="utf-8")
    return manifest


def _validate_single_segment(name: object, label: str) -> str:
    if not isinstance(name, str) or not name or name in {".", ".."}:
        raise ValueError(f"invalid {label}: {name!r}")
    if "/" in name or "\\" in name or ":" in name or "\x00" in name or Path(name).is_absolute():
        raise ValueError(f"unsafe {label}: {name!r}")
    return name


def _resolve_child_file(base_dir: Path, raw_name: object, label: str) -> Path:
    name = _validate_single_segment(raw_name, label)
    candidate = base_dir / name
    if candidate.is_symlink():
        raise ValueError(f"symlink not allowed for {label}: {name!r}")
    resolved_base = base_dir.resolve()
    resolved_candidate = candidate.resolve()
    if not resolved_candidate.is_relative_to(resolved_base) or resolved_candidate.parent != resolved_base:
        raise ValueError(f"{label} escapes directory: {name!r}")
    return candidate


def verify_manifest(version_dir: Path) -> dict:
    if version_dir.is_symlink() or not version_dir.is_dir():
        raise ValueError("invalid version directory")
    manifest_path = _resolve_child_file(version_dir, MANIFEST_NAME, "manifest")
    if not manifest_path.is_file():
        raise ValueError("missing install manifest")
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    if not isinstance(manifest, dict):
        raise ValueError("manifest must be an object")
    ipc_ver = manifest.get("ipc_version")
    if type(ipc_ver) is not int or ipc_ver != EXPECTED_IPC_VERSION:
        raise ValueError(f"incompatible ipc_version: {ipc_ver!r}")
    bins = manifest.get("binaries")
    if not isinstance(bins, dict) or not {"desktop", "client"}.issubset(bins.keys()):
        raise ValueError("manifest missing required binaries")
    for key, info in bins.items():
        if not isinstance(info, dict):
            raise ValueError(f"invalid manifest entry for {key}")
        expected_sha = info.get("sha256")
        if not isinstance(expected_sha, str) or not expected_sha:
            raise ValueError(f"invalid sha256 for {key}")
        p = _resolve_child_file(version_dir, info.get("path"), f"binary path for {key}")
        if not p.is_file() or sha256_file(p) != expected_sha:
            raise ValueError(f"binary digest mismatch for {key}")
    return manifest


def _remove_versions(path: Path) -> None:
    # Windows may hold a sharing lock on the smoke binary briefly after process exit.
    deadline = time.monotonic() + 5
    while True:
        try:
            shutil.rmtree(path)
            return
        except PermissionError as exc:
            if getattr(exc, "winerror", None) != 32 or time.monotonic() >= deadline:
                raise
            time.sleep(0.05)


def install_version(
    install_root: Path,
    version: str,
    desktop_bin: Path,
    client_bin: Path,
    ipc_version: int = EXPECTED_IPC_VERSION,
) -> Path:
    safe_version = _validate_single_segment(version, "version")
    versions_dir = install_root / "versions"
    if versions_dir.is_symlink():
        raise ValueError("versions directory must not be a symlink")
    vdir = versions_dir / safe_version
    if vdir.is_symlink():
        raise ValueError("version directory must not be a symlink")
    if vdir.exists():
        _remove_versions(vdir)
    desktop_dst = vdir / desktop_bin.name
    client_dst = vdir / client_bin.name
    copy_executable(desktop_bin, desktop_dst)
    copy_executable(client_bin, client_dst)
    write_manifest(vdir, safe_version, ipc_version, {"desktop": desktop_dst, "client": client_dst})
    return vdir


def set_active_version(install_root: Path, version: str) -> None:
    safe_version = _validate_single_segment(version, "version")
    final = install_root / ACTIVE_NAME
    if final.is_symlink():
        raise ValueError("active version pointer must not be a symlink")
    fd, tmp_name = tempfile.mkstemp(prefix=f"{ACTIVE_NAME}.", dir=install_root)
    tmp = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(safe_version)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, final)
    except Exception:
        if tmp.exists():
            tmp.unlink()
        raise


def active_version(install_root: Path) -> str | None:
    p = install_root / ACTIVE_NAME
    if p.is_symlink():
        raise ValueError("active version pointer must not be a symlink")
    return p.read_text(encoding="utf-8").strip() if p.is_file() else None


def cutover_with_guard(
    install_root: Path,
    candidate_version: str,
    smoke_check: Callable[[Path], tuple[bool, str]],
) -> tuple[bool, str]:
    previous = active_version(install_root)
    try:
        safe_version = _validate_single_segment(candidate_version, "version")
        versions_dir = install_root / "versions"
        if versions_dir.is_symlink():
            raise ValueError("versions directory must not be a symlink")
        candidate_dir = versions_dir / safe_version
        manifest = verify_manifest(candidate_dir)
        desktop_path = _resolve_child_file(
            candidate_dir, manifest["binaries"]["desktop"]["path"], "binary path for desktop"
        )
    except ValueError as exc:
        return False, f"blocked_before_cutover: {exc}"

    ok, detail = smoke_check(desktop_path)
    if not ok:
        # Leave active version pointing at previous working installation.
        if previous is not None:
            set_active_version(install_root, previous)
        return False, f"rolled_back: {detail}"

    set_active_version(install_root, safe_version)
    return True, "switched"


def uninstall_owned(install_root: Path) -> None:
    versions = install_root / "versions"
    if versions.is_symlink():
        raise ValueError("versions directory must not be a symlink")
    if versions.exists():
        _remove_versions(versions)
    active = install_root / ACTIVE_NAME
    if active.is_symlink():
        raise ValueError("active version pointer must not be a symlink")
    if active.exists():
        active.unlink()


def real_smoke_check(desktop_path: Path) -> tuple[bool, str]:
    proc = subprocess.run(
        [str(desktop_path), "--offscreen-smoke"],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    if proc.returncode != 0:
        return False, f"exit={proc.returncode}"
    try:
        payload = json.loads(proc.stdout.strip().splitlines()[-1])
    except (IndexError, json.JSONDecodeError) as exc:
        return False, f"invalid_json: {exc}"
    if not isinstance(payload, dict):
        return False, "payload_not_object"
    frames = payload.get("frames_rendered")
    idle_checks = payload.get("idle_zero_damage_checks")
    if payload.get("status") != "OK":
        return False, f"unexpected_status: {payload.get('status')}"
    if type(frames) is not int or frames <= 0:
        return False, f"invalid_frames_rendered: {frames!r}"
    if type(idle_checks) is not int or idle_checks <= 0:
        return False, f"invalid_idle_checks: {idle_checks!r}"
    return True, f"frames={frames}"


def run_suite(
    desktop_bin: Path,
    client_bin: Path,
    smoke_fn: Callable[[Path], tuple[bool, str]] = real_smoke_check,
    fail_smoke_fn: Callable[[Path], tuple[bool, str]] | None = None,
) -> dict:
    if fail_smoke_fn is None:
        fail_smoke_fn = lambda _p: (False, "simulated_candidate_startup_failure")

    if not desktop_bin.is_file() or not client_bin.is_file():
        raise FileNotFoundError("desktop_bin or client_bin does not exist")

    with tempfile.TemporaryDirectory(prefix="ara-s6-3-pkg-") as tmp:
        root = Path(tmp)
        install_root = root / "install"
        user_data = root / "user-data"
        install_root.mkdir(parents=True)
        user_data.mkdir(parents=True)

        # Simulated persisted user data and monotonic policy revision floor.
        notes_file = user_data / "notes.txt"
        notes_file.write_text("user-owned-data", encoding="utf-8")
        policy_floor = user_data / "c7-policy-rev.bin"
        policy_floor.write_bytes(b"C7P1" + (3).to_bytes(8, "big") + b"\xaa" * 32)
        notes_sha = sha256_file(notes_file)
        floor_sha = sha256_file(policy_floor)

        def assert_user_data_intact() -> None:
            if sha256_file(notes_file) != notes_sha:
                raise AssertionError("user notes file modified or removed")
            if sha256_file(policy_floor) != floor_sha:
                raise AssertionError("monotonic policy floor modified or rolled back")

        # 1. Fresh install.
        v1_dir = install_version(install_root, "0.1.0-base", desktop_bin, client_bin)
        ok, detail = cutover_with_guard(install_root, "0.1.0-base", smoke_fn)
        assert ok and active_version(install_root) == "0.1.0-base", (ok, detail)
        assert_user_data_intact()

        # 2. Controlled upgrade to compatible candidate.
        install_version(install_root, "0.1.0-rc1", desktop_bin, client_bin)
        ok2, detail2 = cutover_with_guard(install_root, "0.1.0-rc1", smoke_fn)
        assert ok2 and active_version(install_root) == "0.1.0-rc1", (ok2, detail2)
        assert_user_data_intact()

        # 3. Incompatible service version guard blocks cutover.
        install_version(install_root, "0.2.0-incompat", desktop_bin, client_bin, ipc_version=99)
        ok3, detail3 = cutover_with_guard(install_root, "0.2.0-incompat", smoke_fn)
        assert not ok3 and detail3.startswith("blocked_before_cutover:"), (ok3, detail3)
        assert active_version(install_root) == "0.1.0-rc1"
        assert_user_data_intact()

        # 4. Failed candidate startup rolls back cleanly without touching user data or floor.
        install_version(install_root, "0.1.0-badstart", desktop_bin, client_bin)
        ok4, detail4 = cutover_with_guard(install_root, "0.1.0-badstart", fail_smoke_fn)
        assert not ok4 and detail4.startswith("rolled_back:"), (ok4, detail4)
        assert active_version(install_root) == "0.1.0-rc1"
        assert_user_data_intact()

        # 5. Clean uninstall removes owned binaries/manifest only; user data preserved.
        uninstall_owned(install_root)
        assert not (install_root / "versions").exists()
        assert active_version(install_root) is None
        assert not v1_dir.exists()
        assert_user_data_intact()

        return {
            "status": "OK",
            "desktop_bytes": desktop_bin.stat().st_size,
            "client_bytes": client_bin.stat().st_size,
            "scenarios": {
                "fresh_install": detail,
                "upgrade": detail2,
                "incompatible_guard": detail3,
                "failed_startup_rollback": detail4,
                "clean_uninstall_user_data_preserved": "OK",
            },
            "os_installer_packaging": "NOT_EVALUATED",
        }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--desktop-bin", type=Path, required=True)
    parser.add_argument("--client-bin", type=Path, required=True)
    args = parser.parse_args()
    result = run_suite(args.desktop_bin.resolve(), args.client_bin.resolve())
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())

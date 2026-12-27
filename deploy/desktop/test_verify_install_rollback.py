"""Unit tests for deploy/desktop/verify_install_rollback.py."""

from __future__ import annotations

import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import verify_install_rollback as vir  # noqa: E402


class VerifyInstallRollbackTests(unittest.TestCase):
    def test_removal_retries_only_transient_sharing_violations(self) -> None:
        locked = PermissionError()
        locked.winerror = 32
        path = Path("versions")
        with mock.patch.object(vir.shutil, "rmtree", side_effect=[locked, None]) as remove:
            vir._remove_versions(path)
            self.assertEqual(remove.call_args_list, [mock.call(path), mock.call(path)])
        with mock.patch.object(vir.shutil, "rmtree", side_effect=PermissionError()) as remove:
            with self.assertRaises(PermissionError):
                vir._remove_versions(path)
            remove.assert_called_once_with(path)
        with mock.patch.object(vir.shutil, "rmtree", side_effect=locked):
            with mock.patch.object(vir.time, "monotonic", side_effect=[0, 6]):
                with self.assertRaises(PermissionError):
                    vir._remove_versions(path)

    def test_suite_all_five_scenarios_with_stub_bins(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            desktop = t / "ara-desktop"
            client = t / "ara-client"
            desktop.write_bytes(b"desktop-stub")
            client.write_bytes(b"client-stub")
            res = vir.run_suite(desktop, client, smoke_fn=lambda _p: (True, "stub-ok"))
            self.assertEqual(res["status"], "OK")
            self.assertEqual(res["scenarios"]["fresh_install"], "switched")
            self.assertEqual(res["scenarios"]["upgrade"], "switched")
            self.assertTrue(res["scenarios"]["incompatible_guard"].startswith("blocked_before_cutover:"))
            self.assertTrue(res["scenarios"]["failed_startup_rollback"].startswith("rolled_back:"))

    def test_tampered_binary_blocks_cutover(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            desktop = t / "ara-desktop"
            client = t / "ara-client"
            desktop.write_bytes(b"v1")
            client.write_bytes(b"c1")
            install_root = t / "install"
            vdir = vir.install_version(install_root, "1.0.0", desktop, client)
            (vdir / desktop.name).write_bytes(b"tampered")
            ok, detail = vir.cutover_with_guard(install_root, "1.0.0", lambda _p: (True, "ok"))
            self.assertFalse(ok)
            self.assertIn("digest mismatch", detail)
            self.assertIsNone(vir.active_version(install_root))

    def test_manifest_path_traversal_bool_ipc_and_malformed_entries_blocked(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            outside = t / "outside-bin"
            outside.write_bytes(b"evil")
            outside_sha = vir.sha256_file(outside)
            desktop = t / "ara-desktop"
            client = t / "ara-client"
            desktop.write_bytes(b"v1")
            client.write_bytes(b"c1")
            install_root = t / "install"
            vdir = vir.install_version(install_root, "1.0.0", desktop, client)
            manifest_path = vdir / vir.MANIFEST_NAME

            for bad_path in ["../outside-bin", str(outside), "sub/bin", "..", ""]:
                manifest = {
                    "product": "ara-desktop",
                    "version": "1.0.0",
                    "ipc_version": 1,
                    "binaries": {
                        "desktop": {"path": bad_path, "sha256": outside_sha},
                        "client": {"path": client.name, "sha256": vir.sha256_file(client)},
                    },
                }
                manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
                ok, detail = vir.cutover_with_guard(install_root, "1.0.0", lambda _p: (True, "ok"))
                self.assertFalse(ok, bad_path)
                self.assertTrue(detail.startswith("blocked_before_cutover:"), detail)

            # Boolean True must not match integer ipc_version == 1.
            manifest["ipc_version"] = True
            manifest["binaries"]["desktop"] = {"path": desktop.name, "sha256": vir.sha256_file(desktop)}
            manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
            ok, detail = vir.cutover_with_guard(install_root, "1.0.0", lambda _p: (True, "ok"))
            self.assertFalse(ok)
            self.assertIn("incompatible ipc_version", detail)

            # Malformed binary entry dict must be rejected cleanly with ValueError.
            manifest["ipc_version"] = 1
            manifest["binaries"]["desktop"] = "not-a-dict"
            manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
            ok, detail = vir.cutover_with_guard(install_root, "1.0.0", lambda _p: (True, "ok"))
            self.assertFalse(ok)
            self.assertIn("invalid manifest entry", detail)

            # Traversal in candidate version must fail cleanly before touching filesystem.
            for bad_ver in ["../escape", "a/b", "a\\b", "..", ""]:
                ok, detail = vir.cutover_with_guard(install_root, bad_ver, lambda _p: (True, "ok"))
                self.assertFalse(ok, bad_ver)
                self.assertTrue(detail.startswith("blocked_before_cutover:"), detail)
                with self.assertRaises(ValueError):
                    vir.install_version(install_root, bad_ver, desktop, client)

    def test_symlink_escape_blocked_when_supported(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            outside = t / "outside-bin"
            outside.write_bytes(b"evil")
            desktop = t / "ara-desktop"
            client = t / "ara-client"
            desktop.write_bytes(b"v1")
            client.write_bytes(b"c1")
            install_root = t / "install"
            vdir = vir.install_version(install_root, "1.0.0", desktop, client)
            link_path = vdir / desktop.name
            link_path.unlink()
            try:
                os.symlink(outside, link_path)
            except OSError:
                self.skipTest("symlinks unavailable without privilege on this host")
            manifest_path = vdir / vir.MANIFEST_NAME
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            manifest["binaries"]["desktop"]["sha256"] = vir.sha256_file(outside)
            manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
            ok, detail = vir.cutover_with_guard(install_root, "1.0.0", lambda _p: (True, "ok"))
            self.assertFalse(ok)
            self.assertIn("symlink", detail)

    def test_real_smoke_check_rejects_bad_json_or_zero_frames(self) -> None:
        fake_bad = mock.Mock(returncode=0, stdout="not-json\n")
        with mock.patch("subprocess.run", return_value=fake_bad):
            ok, detail = vir.real_smoke_check(Path("dummy"))
            self.assertFalse(ok)
            self.assertIn("invalid_json", detail)

        fake_zero = mock.Mock(
            returncode=0,
            stdout=json.dumps({"status": "OK", "frames_rendered": 0, "idle_zero_damage_checks": 110}),
        )
        with mock.patch("subprocess.run", return_value=fake_zero):
            ok, detail = vir.real_smoke_check(Path("dummy"))
            self.assertFalse(ok)
            self.assertIn("invalid_frames_rendered", detail)


if __name__ == "__main__":
    unittest.main()

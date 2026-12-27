"""Unit tests for `.github/scripts/ci_changes.py`."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import ci_changes  # noqa: E402


class CiChangesTests(unittest.TestCase):
    def test_ignored_only_changes_skip_all_jobs(self) -> None:
        flags = ci_changes.classify_paths(
            [
                "apps/ara-web/src/app.rs",
                "docs/guide.md",
                "README.md",
                "README.zh-CN.md",
                ".gitignore",
                "LICENSE-MIT",
                "LICENSE-APACHE",
                ".github/workflows/pages.yml",
                ".github/workflows/release.yml",
            ]
        )
        self.assertFalse(any(flags.values()), flags)

    def test_core_shared_changes_trigger_full_workspace(self) -> None:
        for path in (
            "crates/ara-proto/src/lib.rs",
            "crates/ara-identity/src/lib.rs",
            "crates/ara-transport/src/congestion.rs",
            "crates/ara-core/src/lib.rs",
            "crates/ara-platform/src/lib.rs",
            "crates/ara-update/src/lib.rs",
            "Cargo.lock",
            ".github/workflows/ci.yml",
            ".github/scripts/ci_changes.py",
        ):
            with self.subTest(path=path):
                flags = ci_changes.classify_paths([path])
                self.assertTrue(flags["full_workspace"])
                self.assertTrue(flags["run_linux_rust"])
                self.assertTrue(flags["run_windows"])
                self.assertTrue(flags["run_python"])
                self.assertTrue(flags["linux_snapshot"])
                self.assertTrue(flags["s8_stress"])
                self.assertFalse(flags["run_rust_compat"])

    def test_cargo_toml_and_toolchain_also_trigger_rust_compat(self) -> None:
        for path in ("Cargo.toml", "rust-toolchain.toml"):
            with self.subTest(path=path):
                flags = ci_changes.classify_paths([path])
                self.assertTrue(flags["full_workspace"])
                self.assertTrue(flags["run_rust_compat"])

    def test_dependency_graph_includes_target_and_dev_edges(self) -> None:
        packages, users, tests = ci_changes._workspace_graph()
        self.assertEqual(packages["crates/ara-proxy"], "ara-proxy")
        self.assertIn("ara-desktop", users["ara-client"])
        self.assertIn("ara-control", tests["ara-transfer"])
        self.assertTrue(ci_changes.classify_paths(["crates/unknown/src/lib.rs"])["full_workspace"])

    def test_desktop_only(self) -> None:
        flags = ci_changes.classify_paths(["apps/ara-desktop/src/workbench.rs"])
        self.assertTrue(flags["rust_desktop"])
        self.assertTrue(flags["run_linux_rust"])
        self.assertTrue(flags["run_windows"])
        self.assertTrue(flags["py_desktop"])
        self.assertTrue(flags["run_python"])
        for off in (
            "full_workspace",
            "rust_control",
            "rust_relay",
            "rust_client",
            "linux_snapshot",
            "s8_stress",
            "run_rust_compat",
        ):
            self.assertFalse(flags[off], f"{off} should be False")

    def test_control_and_migrations_only(self) -> None:
        for path in ("apps/ara-control/src/api.rs", "migrations/0001_control_schema.sql"):
            with self.subTest(path=path):
                flags = ci_changes.classify_paths([path])
                self.assertTrue(flags["rust_control"])
                self.assertTrue(flags["client_control_tests"])
                self.assertTrue(flags["run_linux_rust"])
                self.assertTrue(flags["py_control"])
                self.assertTrue(flags["run_python"])
                self.assertFalse(flags["run_windows"])
                self.assertFalse(flags["rust_desktop"])
                self.assertFalse(flags["full_workspace"])

    def test_relay_only(self) -> None:
        app_flags = ci_changes.classify_paths(["apps/ara-relayd/src/main.rs"])
        self.assertTrue(app_flags["rust_relay"])
        self.assertTrue(app_flags["client_relay_tests"])
        self.assertTrue(app_flags["run_linux_rust"])
        self.assertFalse(app_flags["rust_control"])
        self.assertFalse(app_flags["run_windows"])
        self.assertFalse(app_flags["rust_desktop"])

        crate_flags = ci_changes.classify_paths(["crates/ara-relay/src/lib.rs"])
        self.assertTrue(crate_flags["rust_relay"])
        self.assertTrue(crate_flags["rust_control"])
        self.assertTrue(crate_flags["client_relay_tests"])
        self.assertTrue(crate_flags["run_linux_rust"])
        self.assertFalse(crate_flags["run_windows"])
        self.assertFalse(crate_flags["rust_desktop"])

    def test_client_proxy_and_transfer_only(self) -> None:
        cli_flags = ci_changes.classify_paths(["apps/ara-client/src/daemon.rs"])
        self.assertTrue(cli_flags["rust_client"])
        self.assertTrue(cli_flags["rust_desktop"])
        self.assertTrue(cli_flags["linux_snapshot"])
        self.assertTrue(cli_flags["run_linux_rust"])
        self.assertTrue(cli_flags["run_windows"])
        self.assertTrue(cli_flags["py_harness"])
        self.assertTrue(cli_flags["py_desktop"])
        self.assertFalse(cli_flags["full_workspace"])
        self.assertFalse(cli_flags["control_transfer_tests"])

        proxy_flags = ci_changes.classify_paths(["crates/ara-proxy/src/lib.rs"])
        self.assertTrue(proxy_flags["rust_proxy"])
        self.assertTrue(proxy_flags["rust_client"])
        self.assertTrue(proxy_flags["rust_desktop"])
        self.assertTrue(proxy_flags["run_windows"])
        self.assertFalse(proxy_flags["linux_snapshot"])
        self.assertFalse(proxy_flags["full_workspace"])

        xfer_flags = ci_changes.classify_paths(["crates/ara-transfer/src/lib.rs"])
        self.assertTrue(xfer_flags["rust_transfer"])
        self.assertTrue(xfer_flags["rust_client"])
        self.assertTrue(xfer_flags["rust_desktop"])
        self.assertTrue(xfer_flags["control_transfer_tests"])
        self.assertTrue(xfer_flags["run_windows"])
        self.assertFalse(xfer_flags["full_workspace"])

    def test_python_script_dirs_skip_rust(self) -> None:
        cases = [
            ("bench/mixed/live.py", "py_mixed"),
            ("bench/transport/evaluate_s2_1.py", "py_transport"),
            ("bench/proxy/evaluate_s2_2.py", "py_proxy"),
            ("bench/relay/evaluate_s2_3a.py", "py_relay"),
            ("bench/harness/run_matrix.py", "py_harness"),
            ("deploy/control/verify_failover.py", "py_control"),
            ("deploy/release/detect_release.py", "py_release"),
            ("deploy/desktop/verify_install_rollback.py", "py_desktop"),
            ("deploy/installer/generate_icon.py", "py_installer"),
        ]
        for path, expected_key in cases:
            with self.subTest(path=path):
                flags = ci_changes.classify_paths([path])
                self.assertTrue(flags["run_python"])
                self.assertTrue(flags[expected_key])
                self.assertFalse(flags["run_linux_rust"])
                self.assertFalse(flags["run_windows"])
                self.assertFalse(flags["run_rust_compat"])
                for key, val in flags.items():
                    if key not in {"run_python", expected_key}:
                        self.assertFalse(val, f"{key} should be False for {path}")

    def test_schedule_and_workflow_dispatch(self) -> None:
        sched = ci_changes.classify_paths(["apps/ara-desktop/src/main.rs"], event_name="schedule")
        self.assertTrue(sched["run_rust_compat"])
        for key, val in sched.items():
            if key != "run_rust_compat":
                self.assertFalse(val, f"{key} should be False on schedule")

        disp = ci_changes.classify_paths([], event_name="workflow_dispatch")
        self.assertTrue(all(disp.values()), disp)

    def test_unrecognized_file_fails_safe_and_multi_module_unions(self) -> None:
        unknown = ci_changes.classify_paths(["new-top-level.toml"])
        self.assertTrue(unknown["full_workspace"])
        self.assertTrue(unknown["run_linux_rust"])
        self.assertTrue(unknown["run_windows"])

        combo = ci_changes.classify_paths(
            ["apps/ara-control/src/api.rs", "apps/ara-desktop/src/main.rs"]
        )
        self.assertTrue(combo["rust_control"])
        self.assertTrue(combo["client_control_tests"])
        self.assertTrue(combo["rust_desktop"])
        self.assertTrue(combo["run_windows"])
        self.assertTrue(combo["py_control"])
        self.assertTrue(combo["py_desktop"])
        self.assertFalse(combo["full_workspace"])


if __name__ == "__main__":
    unittest.main()

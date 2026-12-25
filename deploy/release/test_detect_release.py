"""Unit tests for deploy/release/detect_release.py."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import detect_release as dr  # noqa: E402


def _toml(version: str) -> str:
    return f'[package]\r\nname = "ara-demo"\r\nversion = "{version}"\r\n\r\n[dependencies]\r\nfoo = "1.0.0"\r\n'


def _workspace_member_toml() -> str:
    return '[package]\r\nname = "ara-demo"\r\nversion.workspace = true\r\n'


def _workspace_root_toml(version: str) -> str:
    return f'[workspace]\r\nmembers = []\r\n\r\n[workspace.package]\r\nversion = "{version}"\r\n'


class DetectReleaseTests(unittest.TestCase):
    def _make_reader(self, table: dict[tuple[str, str], str]):
        def read(rev: str, path: str) -> str:
            return table[(rev, path)]

        return read

    def test_single_component_bump_triggers_only_that_component(self) -> None:
        reader = self._make_reader(
            {
                ("base", dr.COMPONENTS["control"]): _toml("0.1.0"),
                ("base", dr.COMPONENTS["client"]): _toml("0.1.0"),
                ("base", dr.COMPONENTS["desktop"]): _toml("0.1.0"),
                ("head", dr.COMPONENTS["control"]): _toml("0.1.0"),
                ("head", dr.COMPONENTS["client"]): _toml("0.1.0"),
                ("head", dr.COMPONENTS["desktop"]): _toml("0.2.0"),
            }
        )
        res = dr.detect_releases("refs/heads/main", "base", "head", reader, lambda _t: False)
        self.assertTrue(res["should_release"])
        self.assertEqual(
            res["releases"],
            [{"component": "desktop", "version": "0.2.0", "tag": "desktop/v0.2.0", "create_tag": True}],
        )

    def test_multiple_bumps_trigger_all_bumped_components(self) -> None:
        reader = self._make_reader(
            {
                ("base", dr.COMPONENTS["control"]): _toml("0.1.0"),
                ("base", dr.COMPONENTS["client"]): _toml("0.2.0"),
                ("base", dr.COMPONENTS["desktop"]): _toml("0.3.0"),
                ("head", dr.COMPONENTS["control"]): _toml("0.1.1"),
                ("head", dr.COMPONENTS["client"]): _toml("0.2.0"),
                ("head", dr.COMPONENTS["desktop"]): _toml("1.0.0-rc.1"),
            }
        )
        res = dr.detect_releases("refs/heads/main", "base", "head", reader, lambda _t: False)
        self.assertEqual([r["component"] for r in res["releases"]], ["control", "desktop"])

    def test_unchanged_versions_do_not_release(self) -> None:
        reader = self._make_reader(
            {
                (rev, path): _toml("0.1.0")
                for rev in ("base", "head")
                for path in dr.COMPONENTS.values()
            }
        )
        res = dr.detect_releases("refs/heads/main", "base", "head", reader, lambda _t: False)
        self.assertFalse(res["should_release"])
        self.assertEqual(res["releases"], [])

    def test_downgrade_rejected(self) -> None:
        reader = self._make_reader(
            {
                ("base", dr.COMPONENTS["control"]): _toml("0.2.0"),
                ("base", dr.COMPONENTS["client"]): _toml("0.1.0"),
                ("base", dr.COMPONENTS["desktop"]): _toml("0.1.0"),
                ("head", dr.COMPONENTS["control"]): _toml("0.1.9"),
                ("head", dr.COMPONENTS["client"]): _toml("0.1.0"),
                ("head", dr.COMPONENTS["desktop"]): _toml("0.1.0"),
            }
        )
        with self.assertRaisesRegex(ValueError, "downgrade"):
            dr.detect_releases("refs/heads/main", "base", "head", reader, lambda _t: False)

    def test_existing_tag_skipped_on_main_push(self) -> None:
        reader = self._make_reader(
            {
                ("base", dr.COMPONENTS["control"]): _toml("0.1.0"),
                ("base", dr.COMPONENTS["client"]): _toml("0.1.0"),
                ("base", dr.COMPONENTS["desktop"]): _toml("0.1.0"),
                ("head", dr.COMPONENTS["control"]): _toml("0.1.1"),
                ("head", dr.COMPONENTS["client"]): _toml("0.1.0"),
                ("head", dr.COMPONENTS["desktop"]): _toml("0.1.0"),
            }
        )
        res = dr.detect_releases(
            "refs/heads/main",
            "base",
            "head",
            reader,
            lambda tag: tag == "control/v0.1.1",
        )
        self.assertFalse(res["should_release"])

    def test_matching_tag_push_releases_without_creating_tag(self) -> None:
        reader = self._make_reader({("head", dr.COMPONENTS["client"]): _toml("0.4.2")})
        res = dr.detect_releases("refs/tags/client/v0.4.2", None, "head", reader, lambda _t: True)
        self.assertTrue(res["should_release"])
        self.assertEqual(
            res["releases"],
            [{"component": "client", "version": "0.4.2", "tag": "client/v0.4.2", "create_tag": False}],
        )

    def test_mismatched_tag_push_rejected(self) -> None:
        reader = self._make_reader({("head", dr.COMPONENTS["client"]): _toml("0.4.1")})
        with self.assertRaisesRegex(ValueError, "tag version mismatch"):
            dr.detect_releases("refs/tags/client/v0.4.2", None, "head", reader, lambda _t: True)

    def test_workspace_version_inheritance_in_base_ref(self) -> None:
        same_reader = self._make_reader(
            {
                ("base", "Cargo.toml"): _workspace_root_toml("0.1.0"),
                ("base", dr.COMPONENTS["control"]): _workspace_member_toml(),
                ("base", dr.COMPONENTS["client"]): _workspace_member_toml(),
                ("base", dr.COMPONENTS["desktop"]): _workspace_member_toml(),
                ("head", dr.COMPONENTS["control"]): _toml("0.1.0"),
                ("head", dr.COMPONENTS["client"]): _toml("0.1.0"),
                ("head", dr.COMPONENTS["desktop"]): _toml("0.1.0"),
            }
        )
        same_res = dr.detect_releases("refs/heads/main", "base", "head", same_reader, lambda _t: False)
        self.assertFalse(same_res["should_release"])
        self.assertEqual(same_res["releases"], [])

        bump_reader = self._make_reader(
            {
                ("base", "Cargo.toml"): _workspace_root_toml("0.1.0"),
                ("base", dr.COMPONENTS["control"]): _workspace_member_toml(),
                ("base", dr.COMPONENTS["client"]): _workspace_member_toml(),
                ("base", dr.COMPONENTS["desktop"]): _workspace_member_toml(),
                ("head", dr.COMPONENTS["control"]): _toml("0.1.0"),
                ("head", dr.COMPONENTS["client"]): _toml("0.1.1"),
                ("head", dr.COMPONENTS["desktop"]): _toml("0.1.0"),
            }
        )
        bump_res = dr.detect_releases("refs/heads/main", "base", "head", bump_reader, lambda _t: False)
        self.assertTrue(bump_res["should_release"])
        self.assertEqual(
            bump_res["releases"],
            [{"component": "client", "version": "0.1.1", "tag": "client/v0.1.1", "create_tag": True}],
        )


if __name__ == "__main__":
    unittest.main()

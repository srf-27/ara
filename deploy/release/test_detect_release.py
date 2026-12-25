"""Unit tests for unified vX.Y.Z deploy/release/detect_release.py."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import detect_release as dr  # noqa: E402


def _workspace_toml(version: str) -> str:
    return f'[workspace]\r\nmembers = []\r\n\r\n[workspace.package]\r\nversion = "{version}"\r\n'


class DetectReleaseTests(unittest.TestCase):
    def test_matching_stable_tag_releases(self) -> None:
        res = dr.detect_release(
            "refs/tags/v0.2.0",
            "head",
            lambda _rev, _path: _workspace_toml("0.2.0"),
            lambda _t: True,
        )
        self.assertEqual(
            res,
            {
                "should_release": True,
                "version": "0.2.0",
                "tag": "v0.2.0",
                "prerelease": False,
                "create_tag": False,
            },
        )

    def test_matching_prerelease_tag_sets_flag(self) -> None:
        res = dr.detect_release(
            "refs/tags/v0.3.0-rc.1",
            "head",
            lambda _rev, _path: _workspace_toml("0.3.0-rc.1"),
            lambda _t: True,
        )
        self.assertTrue(res["should_release"])
        self.assertTrue(res["prerelease"])
        self.assertEqual(res["tag"], "v0.3.0-rc.1")

    def test_mismatched_tag_rejected(self) -> None:
        with self.assertRaisesRegex(ValueError, "tag version mismatch"):
            dr.detect_release(
                "refs/tags/v0.2.1",
                "head",
                lambda _rev, _path: _workspace_toml("0.2.0"),
                lambda _t: False,
            )

    def test_invalid_semver_rejected(self) -> None:
        with self.assertRaisesRegex(ValueError, "invalid SemVer"):
            dr.detect_release(
                "refs/tags/v01.2.3",
                "head",
                lambda _rev, _path: _workspace_toml("0.2.0"),
                lambda _t: False,
            )

    def test_branch_push_does_not_release(self) -> None:
        res = dr.detect_release(
            "refs/heads/main",
            "head",
            lambda _rev, _path: _workspace_toml("0.2.0"),
            lambda _t: False,
        )
        self.assertFalse(res["should_release"])

    def test_manual_dispatch_creates_tag_if_missing(self) -> None:
        res = dr.detect_release(
            "refs/heads/main",
            "head",
            lambda _rev, _path: _workspace_toml("0.2.0"),
            lambda _t: False,
            manual=True,
        )
        self.assertTrue(res["should_release"])
        self.assertTrue(res["create_tag"])
        self.assertEqual(res["tag"], "v0.2.0")

        res_exists = dr.detect_release(
            "refs/heads/main",
            "head",
            lambda _rev, _path: _workspace_toml("0.2.0"),
            lambda _t: True,
            manual=True,
        )
        self.assertFalse(res_exists["create_tag"])


if __name__ == "__main__":
    unittest.main()

"""Unit tests for unified vX.Y.Z deploy/release/detect_release.py."""

from __future__ import annotations

import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import detect_release as dr  # noqa: E402
import extract_release_notes as ern  # noqa: E402


def _workspace_toml(version: str) -> str:
    return f'[workspace]\r\nmembers = []\r\n\r\n[workspace.package]\r\nversion = "{version}"\r\n'


class DetectReleaseTests(unittest.TestCase):
    def test_matching_stable_tag_releases(self) -> None:
        res = dr.detect_release(
            "refs/tags/v0.2.0",
            "head",
            lambda _rev, _path: _workspace_toml("0.2.0"),
            lambda _t: "aaa111",
            lambda _rev: "aaa111",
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
            lambda _t: "bbb222",
            lambda _rev: "bbb222",
        )
        self.assertTrue(res["should_release"])
        self.assertTrue(res["prerelease"])
        self.assertEqual(res["tag"], "v0.3.0-rc.1")

    def test_tag_push_missing_tag_still_allowed(self) -> None:
        res = dr.detect_release(
            "refs/tags/v0.2.0",
            "head",
            lambda _rev, _path: _workspace_toml("0.2.0"),
            lambda _t: None,
            lambda _rev: "aaa111",
        )
        self.assertTrue(res["should_release"])
        self.assertFalse(res["create_tag"])

    def test_tag_push_sha_mismatch_rejected(self) -> None:
        with self.assertRaisesRegex(ValueError, "existing tag v0.2.0 points to oldsha, expected newsha"):
            dr.detect_release(
                "refs/tags/v0.2.0",
                "head",
                lambda _rev, _path: _workspace_toml("0.2.0"),
                lambda _t: "oldsha",
                lambda _rev: "newsha",
            )

    def test_mismatched_tag_rejected(self) -> None:
        with self.assertRaisesRegex(ValueError, "tag version mismatch"):
            dr.detect_release(
                "refs/tags/v0.2.1",
                "head",
                lambda _rev, _path: _workspace_toml("0.2.0"),
                lambda _t: None,
                lambda _rev: "aaa111",
            )

    def test_invalid_semver_rejected(self) -> None:
        with self.assertRaisesRegex(ValueError, "invalid SemVer"):
            dr.detect_release(
                "refs/tags/v01.2.3",
                "head",
                lambda _rev, _path: _workspace_toml("0.2.0"),
                lambda _t: None,
                lambda _rev: "aaa111",
            )

    def test_branch_push_does_not_release(self) -> None:
        res = dr.detect_release(
            "refs/heads/main",
            "head",
            lambda _rev, _path: _workspace_toml("0.2.0"),
            lambda _t: None,
            lambda _rev: "aaa111",
        )
        self.assertFalse(res["should_release"])

    def test_manual_dispatch_creates_tag_if_missing_and_checks_sha(self) -> None:
        res = dr.detect_release(
            "refs/heads/main",
            "head",
            lambda _rev, _path: _workspace_toml("0.2.0"),
            lambda _t: None,
            lambda _rev: "aaa111",
            manual=True,
        )
        self.assertTrue(res["should_release"])
        self.assertTrue(res["create_tag"])
        self.assertEqual(res["tag"], "v0.2.0")

        res_exists = dr.detect_release(
            "refs/heads/main",
            "head",
            lambda _rev, _path: _workspace_toml("0.2.0"),
            lambda _t: "aaa111",
            lambda _rev: "aaa111",
            manual=True,
        )
        self.assertFalse(res_exists["create_tag"])

        with self.assertRaisesRegex(ValueError, "existing tag v0.2.0 points to other, expected aaa111"):
            dr.detect_release(
                "refs/heads/main",
                "head",
                lambda _rev, _path: _workspace_toml("0.2.0"),
                lambda _t: "other",
                lambda _rev: "aaa111",
                manual=True,
            )

    def test_parse_ls_remote_tag(self) -> None:
        sample = "\n".join(
            [
                "1111111\trefs/tags/v0.2.0",
                "2222222\trefs/tags/v0.2.0^{}",
                "3333333\trefs/tags/v0.2.0-rc.1",
                "4444444\trefs/tags/v0.2.10",
            ]
        )
        self.assertEqual(dr.parse_ls_remote_tag(sample, "v0.2.0"), "2222222")
        self.assertEqual(dr.parse_ls_remote_tag(sample, "v0.2.0-rc.1"), "3333333")
        self.assertIsNone(dr.parse_ls_remote_tag(sample, "v0.2.1"))
        self.assertIsNone(dr.parse_ls_remote_tag("9999999\trefs/tags/v0.2.00\n", "v0.2.0"))

    def test_git_resolve_annotated_tag_matches_commit(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            env = {
                "GIT_AUTHOR_NAME": "test",
                "GIT_AUTHOR_EMAIL": "test@example.com",
                "GIT_COMMITTER_NAME": "test",
                "GIT_COMMITTER_EMAIL": "test@example.com",
            }
            def git(*args: str) -> str:
                return subprocess.check_output(
                    ["git", *args], cwd=repo, text=True, encoding="utf-8", env=env
                ).strip()

            git("init", "-q")
            (repo / "Cargo.toml").write_text(_workspace_toml("0.2.0"), encoding="utf-8")
            git("add", "Cargo.toml")
            git("commit", "-q", "-m", "init")
            commit_sha = git("rev-parse", "HEAD")
            git("tag", "-a", "v0.2.0", "-m", "release 0.2.0")

            # Verify annotated tag object SHA differs from commit SHA, and peeled commit matches.
            tag_obj_sha = git("rev-parse", "refs/tags/v0.2.0")
            self.assertNotEqual(tag_obj_sha, commit_sha)
            resolved_commit = git("rev-parse", "--verify", "refs/tags/v0.2.0^{commit}")
            self.assertEqual(resolved_commit, commit_sha)

            ls_remote = git("ls-remote", "--tags", str(repo), "refs/tags/v0.2.0", "refs/tags/v0.2.0^{}")
            self.assertEqual(dr.parse_ls_remote_tag(ls_remote, "v0.2.0"), commit_sha)

    def test_extract_release_notes_from_docs_and_fallback(self) -> None:
        docs_path = Path(__file__).resolve().parents[2] / "apps" / "ara-web" / "src" / "docs.rs"
        notes_latest = ern.build_release_notes("0.2.12", docs_path, use_git_fallback=False)
        self.assertTrue(notes_latest.startswith("• "))
        self.assertIn("setup.exe", notes_latest)
        notes = ern.build_release_notes("0.2.11", docs_path, use_git_fallback=False)
        self.assertTrue(notes.startswith("• "))
        self.assertIn("SNAT", notes)
        missing = ern.build_release_notes("99.99.99", docs_path, use_git_fallback=False)
        self.assertEqual(missing, "Ara v99.99.99 统一发行版")


if __name__ == "__main__":
    unittest.main()

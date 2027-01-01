import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from check_workspace import (
    check_help,
    check_no_tracked_secrets,
    check_tree,
    check_version,
    digest,
    parse_max_glibc,
)


class WorkspaceTests(unittest.TestCase):
    def test_missing_or_empty_artifact_is_not_a_build(self):
        with TemporaryDirectory() as directory:
            path = Path(directory) / "ara-desktop"
            with self.assertRaises(ValueError):
                digest(path)
            path.touch()
            with self.assertRaises(ValueError):
                digest(path)

    def test_production_dependencies_and_tls_features(self):
        packages = ("client control desktop relayd core identity platform proto proxy "
                    "relay transfer transport update").split()
        tree = [f"ara-{name} v0.1.0 (workspace path)|" for name in packages]
        tree += ["", "quinn v0.11.12|runtime-tokio,rustls-ring", "quinn-udp v0.5.16|",
                 "ring v0.17.14|std", "rustls v0.23.49|ring,std (*)"]
        check_tree(tree)
        for dependency in ("aws-lc-rs v1.0.0|", "iroh v0.90.0|", "quinn-udp v0.6.0|",
                           "netstack-smoltcp v0.2.0|", "quinn v0.11.12|ring",
                           "rustls v0.23.49|std", "invalid"):
            with self.subTest(dependency=dependency), self.assertRaises(ValueError):
                check_tree(tree + [dependency])
        for index, row in enumerate(tree):
            if row:
                with self.subTest(missing=row), self.assertRaises(ValueError):
                    check_tree(tree[:index] + tree[index+1:])

    def test_successful_exit_without_expected_usage_is_insufficient(self):
        with patch("check_workspace.subprocess.check_output") as run:
            for name in ("ara-relayd", "ara-relayd.exe"):
                run.return_value = f"Usage: {name} [OPTIONS]\n"
                check_help(Path(name))
                for output in ("", "Usage: ara-client <COMMAND>", f"Usage: {name}-wrong"):
                    run.return_value = output
                    with self.assertRaises(ValueError):
                        check_help(Path(name))

    def test_version_glibc_and_tracked_secret_guards(self):
        with patch("check_workspace.subprocess.check_output") as run:
            run.return_value = "ara-tcp-bridge 0.2.6\n"
            check_version(Path("ara-tcp-bridge"))
            run.return_value = "ara-relayd 0.2.6\n"
            with self.assertRaises(ValueError):
                check_version(Path("ara-tcp-bridge"))
        self.assertEqual(parse_max_glibc("foo@GLIBC_2.17 bar@GLIBC_2.35"), (2, 35))
        self.assertIsNone(parse_max_glibc("no glibc tags"))
        check_no_tracked_secrets(["README.md", "apps/ara-client/src/main.rs"])
        for bad in ("dir/admin.key", "cert.pem", "tmp-bench-data/a.json"):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                check_no_tracked_secrets([bad])
        with patch("check_workspace.subprocess.check_output") as run:
            run.side_effect = ["README.md\nprivate.txt\n", ""]
            check_no_tracked_secrets()
            run.side_effect = ["README.md\nprivate.txt\n", "private.txt\n"]
            with self.assertRaisesRegex(ValueError, "private.txt"):
                check_no_tracked_secrets()
            self.assertEqual(run.call_args.args[0], ["git", "ls-files", "-ci", "--exclude-standard"])

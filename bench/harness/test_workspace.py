import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from check_workspace import check_help, check_tree, digest


class WorkspaceTests(unittest.TestCase):
    def test_missing_or_empty_artifact_is_not_a_build(self):
        with TemporaryDirectory() as directory:
            path = Path(directory) / "ara-desktop-cpui"
            with self.assertRaises(ValueError):
                digest(path)
            path.touch()
            with self.assertRaises(ValueError):
                digest(path)

    def test_production_dependencies_and_tls_features(self):
        packages = ("client control desktop-cpui relayd core identity platform proto proxy "
                    "relay transfer transport").split()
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

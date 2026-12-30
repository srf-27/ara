"""Offline verification of single-node embedded-SQLite compose wiring."""
import os
from pathlib import Path
import re
import subprocess
import tempfile
import unittest

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parents[1]
COMPOSE = HERE / "docker-compose.yml"


class SingleNodeDeployTests(unittest.TestCase):
    @unittest.skipUnless(os.name == "posix", "Linux deployment script")
    def test_failed_backup_preserves_previous_snapshot(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            backup = Path(tmp) / "last.db"
            backup.write_bytes(b"previous")
            result = subprocess.run(
                ["bash", "-c", 'docker() { printf partial; return 23; }; source "$0"',
                 HERE / "init-single-node.sh", "backup", backup],
            )
            self.assertEqual(result.returncode, 23)
            self.assertEqual(backup.read_bytes(), b"previous")
            self.assertEqual(list(Path(tmp).iterdir()), [backup])

    def test_compose_uses_sqlite_and_slim_images(self) -> None:
        text = COMPOSE.read_text(encoding="utf-8")
        self.assertNotIn("postgres", text)
        self.assertIn("ARA_CONTROL_DB_PATH: /var/lib/ara/control.db", text)
        self.assertIn("./data:/var/lib/ara", text)
        self.assertNotIn("ara-data:/var/lib/ara", text)
        self.assertNotIn("\nvolumes:\n", text)
        self.assertIn("dockerfile: deploy/control/Dockerfile", text)
        self.assertIn("dockerfile: deploy/control/Dockerfile.relay", text)
        self.assertIn("target: ara-relayd", text)
        self.assertIn("target: ara-tcp-bridge", text)
        self.assertIn('"${ARA_CONTROL_PUBLISH_BIND:-127.0.0.1}:8443:8443"', text)
        self.assertIn('"${ARA_RELAY_PUBLISH_BIND:-127.0.0.1}:51820:51820/udp"', text)
        self.assertIn('"${ARA_RELAY_PUBLISH_BIND:-127.0.0.1}:${ARA_TCP_BRIDGE_PORT:-443}:8444/tcp"', text)
        self.assertEqual(text.count('user: "${ARA_UID:-65532}:${ARA_GID:-65532}"'), 3)

        df = (HERE / "Dockerfile").read_text(encoding="utf-8")
        self.assertIn("debian:bookworm-slim", df)
        self.assertIn("sqlite3", df)
        self.assertIn("cargo build --release --locked -p ara-control", df)
        self.assertNotIn("cargo +1.95.0", df)
        self.assertNotIn("migrations", df)

        relay_df = (HERE / "Dockerfile.relay").read_text(encoding="utf-8")
        self.assertIn("debian:bookworm-slim", relay_df)
        self.assertIn("cargo build --release --locked -p ara-relayd --bins", relay_df)
        self.assertNotIn("cargo +1.95.0", relay_df)
        self.assertEqual(relay_df.count("USER 65532:65532"), 2)

        init_sh = (HERE / "init-single-node.sh").read_text(encoding="utf-8")
        self.assertIn(".backup", init_sh)
        self.assertIn("${DIR}/data", init_sh)
        self.assertIn("ARA_CONTROL_PUBLISH_BIND=0.0.0.0", init_sh)

        release_yml = (REPO_ROOT / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")
        self.assertNotIn("postgresql", release_yml)
        self.assertNotIn("migrations/*.sql", release_yml)
        self.assertGreaterEqual(len(re.findall(r"-p ara-control -p ara-relayd --bins", release_yml)), 2)


if __name__ == "__main__":
    unittest.main()

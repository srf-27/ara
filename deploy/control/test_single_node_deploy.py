"""Offline verification of single-node embedded-SQLite compose wiring."""
from pathlib import Path
import re
import unittest

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parents[1]
COMPOSE = HERE / "docker-compose.yml"


class SingleNodeDeployTests(unittest.TestCase):
    def test_compose_uses_sqlite_and_slim_images(self) -> None:
        text = COMPOSE.read_text(encoding="utf-8")
        self.assertNotIn("postgres", text)
        self.assertIn("ARA_CONTROL_DB_PATH: /var/lib/ara/control.db", text)
        self.assertIn("ara-data:/var/lib/ara", text)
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
        self.assertNotIn("migrations", df)

        relay_df = (HERE / "Dockerfile.relay").read_text(encoding="utf-8")
        self.assertIn("debian:bookworm-slim", relay_df)
        self.assertIn("cargo +1.95.0 build --release --locked -p ara-relayd --bins", relay_df)
        self.assertEqual(relay_df.count("USER 65532:65532"), 2)

        release_yml = (REPO_ROOT / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")
        self.assertNotIn("postgresql", release_yml)
        self.assertNotIn("migrations/*.sql", release_yml)
        self.assertGreaterEqual(len(re.findall(r"-p ara-control -p ara-relayd --bins", release_yml)), 2)


if __name__ == "__main__":
    unittest.main()

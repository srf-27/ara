"""Offline verification of single-node compose wiring and init-single-node.sh backup/restore safety."""
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import tempfile
import unittest

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parents[1]
SCRIPT = HERE / "init-single-node.sh"
COMPOSE = HERE / "docker-compose.yml"


def find_bash() -> str | None:
    if os.name != "nt":
        return shutil.which("bash")
    return None


class SingleNodeDeployTests(unittest.TestCase):
    def test_compose_exposes_relay_ports_builds_images_and_sets_user(self) -> None:
        text = COMPOSE.read_text(encoding="utf-8")
        self.assertIn("dockerfile: deploy/control/Dockerfile", text)
        self.assertIn("dockerfile: deploy/control/Dockerfile.relay", text)
        self.assertIn("target: ara-relayd", text)
        self.assertIn("target: ara-tcp-bridge", text)
        self.assertIn('"${ARA_CONTROL_PUBLISH_BIND:-127.0.0.1}:8443:8443"', text)
        self.assertIn('"${ARA_RELAY_PUBLISH_BIND:-127.0.0.1}:51820:51820/udp"', text)
        self.assertIn('"${ARA_RELAY_PUBLISH_BIND:-127.0.0.1}:${ARA_TCP_BRIDGE_PORT:-443}:8444/tcp"', text)
        self.assertIn('"127.0.0.1:5432:5432"', text)
        self.assertIn('"0.0.0.0:8444"', text)
        self.assertIn('"${ARA_PUBLIC_IP}:${ARA_TCP_BRIDGE_PORT:-443}"', text)
        self.assertEqual(text.count('user: "${ARA_UID:-65532}:${ARA_GID:-65532}"'), 3)

        relay_df = (HERE / "Dockerfile.relay").read_text(encoding="utf-8")
        self.assertIn("cargo +1.95.0 build --release --frozen -p ara-relayd --bins", relay_df)
        self.assertIn("AS ara-relayd", relay_df)
        self.assertIn("AS ara-tcp-bridge", relay_df)
        self.assertEqual(relay_df.count("USER 65532:65532"), 2)

        ignore = (REPO_ROOT / ".gitignore").read_text(encoding="utf-8").splitlines()
        for entry in ("deploy/control/.env", "deploy/control/secrets/", "deploy/control/*.sql", "deploy/control/*.bak"):
            self.assertIn(entry, ignore)

        dockerignore = (REPO_ROOT / ".dockerignore").read_text(encoding="utf-8").splitlines()
        for entry in (".git", "target", "deploy/control/.env", "deploy/control/secrets"):
            self.assertIn(entry, dockerignore)

        release_yml = (REPO_ROOT / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")
        self.assertNotIn("-p ara-tcp-bridge", release_yml)
        self.assertGreaterEqual(len(re.findall(r"-p ara-control -p ara-relayd --bins", release_yml)), 2)

    @unittest.skipUnless(find_bash() is not None, "bash failure-injection runs on POSIX/WSL2")
    def test_backup_and_restore_failure_injection(self) -> None:
        bash = find_bash()
        assert bash is not None
        with tempfile.TemporaryDirectory(prefix="ara-single-node-") as td:
            root = Path(td)
            fake_repo = root / "repo"
            deploy_dir = fake_repo / "deploy" / "control"
            deploy_dir.mkdir(parents=True)
            out_dir = root / "backups"
            out_dir.mkdir()
            fake_bin = root / "bin"
            fake_bin.mkdir()
            log_file = root / "docker.log"

            shutil.copy2(SCRIPT, deploy_dir / "init-single-node.sh")
            shutil.copy2(COMPOSE, deploy_dir / "docker-compose.yml")
            (deploy_dir / ".env").write_text("POSTGRES_PASSWORD=testpw\nARA_UID=65532\nARA_GID=65532\n", encoding="utf-8")

            fake_docker = fake_bin / "docker"
            fake_docker.write_text(
                f"""#!/usr/bin/env bash
set -euo pipefail
echo "$*" >> "{log_file}"
mode="${{FAKE_DOCKER_MODE:-ok}}"
args="$*"
if [[ "$args" == *"pg_dump"* ]]; then
    if [[ "$mode" == "backup_fail" ]]; then
        echo "partial garbage"
        exit 1
    fi
    if [[ "$mode" == "backup_incomplete" ]]; then
        echo "-- PostgreSQL database dump"
        exit 0
    fi
    echo "-- PostgreSQL database dump"
    echo "SELECT 1;"
    echo "-- PostgreSQL database dump complete"
    exit 0
fi
if [[ "$args" == *"ps -q --status running ara-control"* ]]; then
    echo "cid-control"
    exit 0
fi
if [[ "$args" == *"--migrate-only"* ]]; then
    if [[ "$mode" == "migrate_fail" ]]; then
        exit 1
    fi
    exit 0
fi
if [[ "$args" == *"psql"* ]]; then
    if [[ "$args" == *"CREATE DATABASE"* || "$args" == *"DROP DATABASE"* || "$args" == *"ALTER DATABASE"* || "$args" == *"pg_terminate_backend"* || "$args" == *"SELECT count"* ]]; then
        exit 0
    fi
    cat >/dev/null
    if [[ "$mode" == "restore_sql_fail" ]]; then
        exit 1
    fi
    exit 0
fi
exit 0
""",
                encoding="utf-8",
            )
            fake_docker.chmod(fake_docker.stat().st_mode | stat.S_IXUSR)

            base_env = {**os.environ, "PATH": f"{fake_bin}:{os.environ['PATH']}"}
            script_copy = str(deploy_dir / "init-single-node.sh")

            # 1. Backup inside repository is refused.
            r = subprocess.run([bash, script_copy, "backup", str(deploy_dir / "inside.sql")],
                               env=base_env, capture_output=True, text=True)
            self.assertNotEqual(r.returncode, 0)
            self.assertIn("inside repository root", r.stderr)

            # 2. Backup failure and incomplete dump preserve pre-existing backup byte-for-byte.
            existing = out_dir / "ara.sql"
            existing.write_text("OLD_GOOD_BACKUP\n", encoding="utf-8")
            for mode in ("backup_fail", "backup_incomplete"):
                r = subprocess.run([bash, script_copy, "backup", str(existing)],
                                   env={**base_env, "FAKE_DOCKER_MODE": mode},
                                   capture_output=True, text=True)
                self.assertNotEqual(r.returncode, 0, mode)
                self.assertEqual(existing.read_text(encoding="utf-8"), "OLD_GOOD_BACKUP\n")
                self.assertEqual(list(out_dir.glob(".ara-backup.*")), [])

            # 3. Successful backup atomically replaces with 0600 permissions.
            r = subprocess.run([bash, script_copy, "backup", str(existing)],
                               env={**base_env, "FAKE_DOCKER_MODE": "ok"},
                               capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertIn("-- PostgreSQL database dump complete", existing.read_text(encoding="utf-8"))
            self.assertEqual(existing.stat().st_mode & 0o777, 0o600)

            # 4. Restore rejects \connect directives before touching docker.
            bad_sql = out_dir / "bad.sql"
            bad_sql.write_text("\\connect otherdb\nSELECT 1;\n", encoding="utf-8")
            log_file.write_text("", encoding="utf-8")
            r = subprocess.run([bash, script_copy, "restore", str(bad_sql)],
                               env=base_env, capture_output=True, text=True)
            self.assertNotEqual(r.returncode, 0)
            self.assertEqual(log_file.read_text(encoding="utf-8"), "")

            # 5. Restore SQL load failure and migrate failure drop staging DB and never stop/rename live ara.
            for mode in ("restore_sql_fail", "migrate_fail"):
                log_file.write_text("", encoding="utf-8")
                r = subprocess.run([bash, script_copy, "restore", str(existing)],
                                   env={**base_env, "FAKE_DOCKER_MODE": mode},
                                   capture_output=True, text=True)
                self.assertNotEqual(r.returncode, 0, mode)
                log_text = log_file.read_text(encoding="utf-8")
                self.assertIn("CREATE DATABASE", log_text, mode)
                self.assertIn("DROP DATABASE IF EXISTS", log_text, mode)
                self.assertNotIn("stop ara-control", log_text, mode)
                self.assertNotIn("ALTER DATABASE ara RENAME TO", log_text, mode)

            # 6. Successful restore validates staging, migrates, cuts over, drops prev DB, restarts control.
            log_file.write_text("", encoding="utf-8")
            r = subprocess.run([bash, script_copy, "restore", str(existing)],
                               env={**base_env, "FAKE_DOCKER_MODE": "ok"},
                               capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stderr)
            log_text = log_file.read_text(encoding="utf-8")
            self.assertIn("CREATE DATABASE", log_text)
            self.assertIn("--migrate-only", log_text)
            self.assertIn("ALTER DATABASE ara RENAME TO", log_text)
            self.assertIn("RENAME TO ara;", log_text)
            self.assertIn("start ara-control", log_text)


if __name__ == "__main__":
    unittest.main()

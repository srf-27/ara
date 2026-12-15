#!/usr/bin/env python3
"""Automated regression tests for Ara weak-network benchmark harness."""

from __future__ import annotations

import concurrent.futures
import datetime as dt
import io
import json
import os
import shlex
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

HARNESS_DIR = Path(__file__).resolve().parent
if str(HARNESS_DIR) not in sys.path:
    sys.path.insert(0, str(HARNESS_DIR))

import run_matrix  # noqa: E402


def write_fake_tc(
    bin_dir: Path,
    log_file: Path,
    show_output: str = "qdisc fq_codel 0: root refcnt 2 limit 10240p flows 1024",
    post_add_show_output: str | None = None,
    add_exit: int = 0,
    del_exit: int = 0,
    del_stdout: str = "",
    del_stderr: str = "",
) -> Path:
    """Create a stateful cross-platform fake `tc` script usable under Linux and Git Bash on Windows."""
    tc_path = bin_dir / "tc"
    state_file = bin_dir / "tc_state.txt"
    state_file.write_text(show_output + "\n", encoding="utf-8")
    log_posix = log_file.resolve().as_posix()
    state_posix = state_file.resolve().as_posix()
    after_add = (
        post_add_show_output
        if post_add_show_output is not None
        else f"qdisc netem {run_matrix.ARA_NETEM_HANDLE} root refcnt 2 limit 1000"
    )
    script = f"""#!/usr/bin/env bash
set -euo pipefail
printf '%s\\n' "$*" >> {json.dumps(log_posix)}
if [[ "${{1:-}}" == "qdisc" && "${{2:-}}" == "show" ]]; then
  cat {json.dumps(state_posix)}
  exit 0
fi
if [[ "${{1:-}}" == "qdisc" && "${{2:-}}" == "add" ]]; then
  if [[ {add_exit} -eq 0 ]]; then
    cat <<'EOF_AFTER_ADD' > {json.dumps(state_posix)}
{after_add}
EOF_AFTER_ADD
  fi
  exit {add_exit}
fi
if [[ "${{1:-}}" == "qdisc" && "${{2:-}}" == "del" ]]; then
  if [[ -n {json.dumps(del_stdout)} ]]; then
    printf '%s\\n' {json.dumps(del_stdout)}
  fi
  if [[ -n {json.dumps(del_stderr)} ]]; then
    printf '%s\\n' {json.dumps(del_stderr)} >&2
  fi
  exit {del_exit}
fi
echo "unexpected tc args: $*" >&2
exit 99
"""
    tc_path.write_bytes(script.encode("utf-8"))
    os.chmod(tc_path, 0o755)
    return tc_path


def env_with_fake_tc(bin_dir: Path) -> dict[str, str]:
    env = os.environ.copy()
    env["PATH"] = f"{bin_dir}{os.pathsep}{env.get('PATH', '')}"
    env["ARA_PYTHON_BIN"] = Path(sys.executable).resolve().as_posix()
    return env


def python_workload_cmd(script_path: Path) -> str:
    if os.name == "nt":
        return f'call "{sys.executable}" "{script_path}"'
    return f"{shlex.quote(sys.executable)} {shlex.quote(str(script_path))}"


class WeakNetworkHarnessTests(unittest.TestCase):
    def test_existing_non_default_root_qdisc_is_refused(self) -> None:
        non_default_cases = [
            "qdisc netem 8001: root refcnt 2 limit 1000 delay 40ms",
            "qdisc htb 1: root refcnt 2 r2q 10 default 0x10",
            "qdisc fq_codel 8001: root refcnt 2 limit 500p",
            "qdisc fq_codel 0: root refcnt 2\nqdisc clsact ffff: parent ffff:fff1",
        ]
        bash_bin = run_matrix.resolve_bash()
        for existing in non_default_cases:
            with self.subTest(existing=existing), tempfile.TemporaryDirectory() as tmp:
                tmp_dir = Path(tmp)
                log_file = tmp_dir / "tc.log"
                write_fake_tc(tmp_dir, log_file, show_output=existing)
                proc = subprocess.run(
                    [
                        bash_bin,
                        run_matrix.NETEM_SCRIPT.as_posix(),
                        "apply",
                        "--iface",
                        "veth0",
                        "--delay-ms",
                        "40",
                    ],
                    capture_output=True,
                    text=True,
                    env=env_with_fake_tc(tmp_dir),
                )
                self.assertNotEqual(proc.returncode, 0)
                self.assertIn("refusing to overwrite existing non-default qdisc", proc.stderr)
                calls = log_file.read_text(encoding="utf-8").strip().splitlines()
                self.assertEqual(calls, ["qdisc show dev veth0"])

    def test_tc_command_single_source_matches_executed_command(self) -> None:
        data = json.loads(run_matrix.DEFAULT_PROFILES.read_text(encoding="utf-8"))
        profiles = list(data["profiles"]) + [
            {
                "id": "float-zero-edge",
                "category": "edge",
                "delay_ms": 0.0,
                "jitter_ms": 0.0,
                "loss_pct": 0.0,
                "rate_mbit": 0.0,
                "burst_gemodel": None,
            }
        ]
        for prof in profiles:
            with self.subTest(profile=prof["id"]), tempfile.TemporaryDirectory() as tmp:
                tmp_dir = Path(tmp)
                log_file = tmp_dir / "tc.log"
                write_fake_tc(
                    tmp_dir,
                    log_file,
                    show_output="qdisc noqueue 0: root refcnt 2",
                )
                expected_tc = run_matrix.build_tc_command("veth0", prof)
                script_cmd = run_matrix.build_netem_script_args("veth0", prof, dry_run=False)
                proc = subprocess.run(
                    script_cmd,
                    capture_output=True,
                    text=True,
                    env=env_with_fake_tc(tmp_dir),
                )
                self.assertEqual(proc.returncode, 0, msg=proc.stderr)
                calls = log_file.read_text(encoding="utf-8").strip().splitlines()
                self.assertEqual(
                    calls,
                    ["qdisc show dev veth0", " ".join(expected_tc[1:])],
                )

    def test_apply_failure_does_not_call_clear(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            log_file = tmp_dir / "tc.log"
            out_dir = tmp_dir / "results"
            write_fake_tc(
                tmp_dir,
                log_file,
                show_output="qdisc htb 1: root refcnt 2 r2q 10 default 0x10",
            )
            fake_env = env_with_fake_tc(tmp_dir)
            with (
                mock.patch.object(run_matrix.platform, "system", return_value="Linux"),
                mock.patch.dict(os.environ, fake_env, clear=True),
            ):
                rc = run_matrix.main(
                    [
                        "--iface",
                        "veth0",
                        "--profile",
                        "baseline-clean",
                        "--out-dir",
                        str(out_dir),
                    ]
                )
            self.assertNotEqual(rc, 0)
            calls = log_file.read_text(encoding="utf-8").strip().splitlines()
            self.assertEqual(calls, ["qdisc show dev veth0"])

            run_dirs = list(out_dir.iterdir())
            self.assertEqual(len(run_dirs), 1)
            manifest = json.loads((run_dirs[0] / "manifest.json").read_text(encoding="utf-8"))
            self.assertEqual(manifest["status"], "FAIL")
            res = json.loads(
                (run_dirs[0] / "profiles" / "baseline-clean" / "result.json").read_text(encoding="utf-8")
            )
            self.assertNotEqual(res["exit_code"], 0)
            self.assertIsNone(res["clear_exit_code"])

    def test_clear_failure_marks_fail_and_records_stdout_stderr(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            log_file = tmp_dir / "tc.log"
            out_dir = tmp_dir / "results"
            write_fake_tc(
                tmp_dir,
                log_file,
                show_output="qdisc fq_codel 0: root refcnt 2",
                del_exit=17,
                del_stdout="clear-stdout-marker",
                del_stderr="RTNETLINK answers: Operation not permitted",
            )
            fake_env = env_with_fake_tc(tmp_dir)
            with (
                mock.patch.object(run_matrix.platform, "system", return_value="Linux"),
                mock.patch.dict(os.environ, fake_env, clear=True),
            ):
                rc = run_matrix.main(
                    [
                        "--iface",
                        "veth0",
                        "--profile",
                        "baseline-clean",
                        "--out-dir",
                        str(out_dir),
                    ]
                )
            self.assertEqual(rc, 1)
            run_dirs = list(out_dir.iterdir())
            self.assertEqual(len(run_dirs), 1)
            manifest = json.loads((run_dirs[0] / "manifest.json").read_text(encoding="utf-8"))
            self.assertEqual(manifest["status"], "FAIL")

            pdir = run_dirs[0] / "profiles" / "baseline-clean"
            res = json.loads((pdir / "result.json").read_text(encoding="utf-8"))
            self.assertEqual(res["apply_exit_code"], 0)
            self.assertEqual(res["clear_exit_code"], 17)
            self.assertEqual(res["exit_code"], 17)

            harness_log = (pdir / "harness.log").read_text(encoding="utf-8")
            self.assertIn("clear_exit=17", harness_log)
            self.assertIn("clear-stdout-marker", harness_log)
            self.assertIn("RTNETLINK answers: Operation not permitted", harness_log)

    def test_clear_verifies_handle_and_type_before_deleting(self) -> None:
        bash_bin = run_matrix.resolve_bash()
        foreign_cases = [
            "qdisc htb 1: root refcnt 2 r2q 10 default 0x10",
            "qdisc netem 8001: root refcnt 2 limit 1000 delay 40ms",
            f"qdisc tbf {run_matrix.ARA_NETEM_HANDLE} root refcnt 2 rate 50Mbit",
            "qdisc fq_codel 0: root refcnt 2 limit 10240p",
            f"qdisc netem {run_matrix.ARA_NETEM_HANDLE} root refcnt 2\nqdisc clsact ffff: parent ffff:fff1",
            "",
        ]
        for foreign in foreign_cases:
            with self.subTest(foreign=foreign), tempfile.TemporaryDirectory() as tmp:
                tmp_dir = Path(tmp)
                log_file = tmp_dir / "tc.log"
                write_fake_tc(tmp_dir, log_file, show_output=foreign)
                proc = subprocess.run(
                    [
                        bash_bin,
                        run_matrix.NETEM_SCRIPT.as_posix(),
                        "clear",
                        "--iface",
                        "veth0",
                    ],
                    capture_output=True,
                    text=True,
                    env=env_with_fake_tc(tmp_dir),
                )
                self.assertEqual(proc.returncode, 4)
                self.assertIn("refusing to clear qdisc", proc.stderr)
                calls = log_file.read_text(encoding="utf-8").strip().splitlines()
                self.assertEqual(calls, ["qdisc show dev veth0"])

        # Simulate mid-benchmark qdisc replacement by another process: clear must refuse deletion and fail run
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            log_file = tmp_dir / "tc.log"
            out_dir = tmp_dir / "results"
            write_fake_tc(
                tmp_dir,
                log_file,
                show_output="qdisc fq_codel 0: root refcnt 2",
                post_add_show_output="qdisc htb 1: root refcnt 2 r2q 10 default 0x10",
            )
            fake_env = env_with_fake_tc(tmp_dir)
            with (
                mock.patch.object(run_matrix.platform, "system", return_value="Linux"),
                mock.patch.dict(os.environ, fake_env, clear=True),
            ):
                rc = run_matrix.main(
                    [
                        "--iface",
                        "veth0",
                        "--profile",
                        "baseline-clean",
                        "--out-dir",
                        str(out_dir),
                    ]
                )
            self.assertEqual(rc, 1)
            calls = log_file.read_text(encoding="utf-8").strip().splitlines()
            self.assertFalse(any(c.startswith("qdisc del") for c in calls), msg=calls)
            run_dirs = list(out_dir.iterdir())
            manifest = json.loads((run_dirs[0] / "manifest.json").read_text(encoding="utf-8"))
            self.assertEqual(manifest["status"], "FAIL")

        # Owned qdisc with matching netem + handle a4a0: is cleared via explicit handle
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            log_file = tmp_dir / "tc.log"
            write_fake_tc(
                tmp_dir,
                log_file,
                show_output=f"qdisc netem {run_matrix.ARA_NETEM_HANDLE} root refcnt 2 limit 1000 delay 5ms",
            )
            proc = subprocess.run(
                [bash_bin, run_matrix.NETEM_SCRIPT.as_posix(), "clear", "--iface", "veth0"],
                capture_output=True,
                text=True,
                env=env_with_fake_tc(tmp_dir),
            )
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)
            calls = log_file.read_text(encoding="utf-8").strip().splitlines()
            self.assertEqual(
                calls,
                [
                    "qdisc show dev veth0",
                    f"qdisc del dev veth0 root handle {run_matrix.ARA_NETEM_HANDLE}",
                ],
            )

    def test_boolean_and_non_finite_numbers_are_rejected(self) -> None:
        base_profile = {
            "id": "num-check",
            "category": "test",
            "delay_ms": 10,
            "target_rtt_ms": 20,
            "jitter_ms": 1,
            "loss_pct": 0.0,
            "rate_mbit": 100,
            "burst_gemodel": None,
        }
        bad_values = [True, False, float("nan"), float("inf"), float("-inf")]
        for field in ("delay_ms", "target_rtt_ms", "jitter_ms", "loss_pct", "rate_mbit"):
            for bad in bad_values:
                with self.subTest(field=field, bad=repr(bad)):
                    candidate = dict(base_profile, **{field: bad})
                    with self.assertRaises(ValueError):
                        run_matrix.validate_profile(candidate, set())

        for gem_key in ("p_pct", "r_pct", "one_minus_h_pct", "one_minus_k_pct"):
            for bad in bad_values:
                with self.subTest(gemodel=gem_key, bad=repr(bad)):
                    gem = {
                        "p_pct": 5.0,
                        "r_pct": 20.0,
                        "one_minus_h_pct": 70.0,
                        "one_minus_k_pct": 0.1,
                        gem_key: bad,
                    }
                    candidate = dict(base_profile, loss_pct=0.0, burst_gemodel=gem)
                    with self.assertRaises(ValueError):
                        run_matrix.validate_profile(candidate, set())

        # Also verify raw JSON files containing `true` or `NaN` / `Infinity` fail `--dry-run`
        raw_bad_jsons = [
            '{"schema_version":1,"profiles":[{"id":"p1","delay_ms":5,"jitter_ms":0,"loss_pct":true,"rate_mbit":10,"burst_gemodel":null}]}',
            '{"schema_version":1,"profiles":[{"id":"p1","delay_ms":5,"target_rtt_ms":NaN,"jitter_ms":0,"loss_pct":0.0,"rate_mbit":10,"burst_gemodel":null}]}',
            '{"schema_version":1,"profiles":[{"id":"p1","delay_ms":Infinity,"jitter_ms":0,"loss_pct":0.0,"rate_mbit":10,"burst_gemodel":null}]}',
        ]
        for idx, raw_json in enumerate(raw_bad_jsons):
            with self.subTest(raw_json_idx=idx), tempfile.TemporaryDirectory() as tmp:
                pfile = Path(tmp) / "bad.json"
                out_dir = Path(tmp) / "out"
                pfile.write_text(raw_json, encoding="utf-8")
                with self.assertRaises(ValueError):
                    run_matrix.main(["--profiles", str(pfile), "--dry-run", "--out-dir", str(out_dir)])
                self.assertFalse(out_dir.exists())

        # CLI parser also rejects booleans and non-finite floats
        for bad_cli in ("true", "False", "NaN", "nan", "inf", "-Infinity"):
            with self.subTest(bad_cli=bad_cli):
                self.assertEqual(
                    run_matrix.emit_tc_argv_cli(["--iface=veth0", f"--loss-pct={bad_cli}"]),
                    2,
                )

    def test_malicious_profile_ids_are_rejected(self) -> None:
        malicious_ids = [
            "../escape",
            "..\\escape",
            "a/b",
            "a\\b",
            "..",
            ".hidden",
            "a..b",
            "",
            "bad space",
            "x" * 65,
        ]
        for bad_id in malicious_ids:
            with self.subTest(bad_id=bad_id), tempfile.TemporaryDirectory() as tmp:
                tmp_dir = Path(tmp)
                bad_profiles = tmp_dir / "bad_profiles.json"
                out_dir = tmp_dir / "results"
                bad_profiles.write_text(
                    json.dumps(
                        {
                            "schema_version": 1,
                            "profiles": [
                                {
                                    "id": bad_id,
                                    "category": "test",
                                    "delay_ms": 5,
                                    "jitter_ms": 0,
                                    "loss_pct": 0.0,
                                    "rate_mbit": 100,
                                    "burst_gemodel": None,
                                }
                            ],
                        }
                    ),
                    encoding="utf-8",
                )
                with self.assertRaises(ValueError):
                    run_matrix.main(["--profiles", str(bad_profiles), "--dry-run", "--out-dir", str(out_dir)])
                self.assertFalse(out_dir.exists())

    def test_same_second_consecutive_and_concurrent_runs_do_not_overwrite(self) -> None:
        fixed_now = dt.datetime(2026, 12, 14, 12, 0, 0, tzinfo=dt.timezone.utc)

        class FrozenDateTime(dt.datetime):
            @classmethod
            def now(cls, tz: dt.tzinfo | None = None) -> dt.datetime:
                return fixed_now if tz is not None else fixed_now.replace(tzinfo=None)

        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp) / "results"
            with mock.patch.object(run_matrix.dt, "datetime", FrozenDateTime):
                self.assertEqual(
                    run_matrix.main(["--dry-run", "--profile", "baseline-clean", "--out-dir", str(out_dir)]),
                    0,
                )
                self.assertEqual(
                    run_matrix.main(["--dry-run", "--profile", "baseline-clean", "--out-dir", str(out_dir)]),
                    0,
                )
                with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
                    futs = [
                        pool.submit(
                            run_matrix.main,
                            ["--dry-run", "--profile", "baseline-clean", "--out-dir", str(out_dir)],
                        )
                        for _ in range(4)
                    ]
                    for fut in futs:
                        self.assertEqual(fut.result(), 0)

            run_dirs = sorted(out_dir.iterdir())
            self.assertEqual(len(run_dirs), 6)
            for rdir in run_dirs:
                manifest = json.loads((rdir / "manifest.json").read_text(encoding="utf-8"))
                self.assertEqual(manifest["status"], "PASS")

            # Verify exclusive mkdir (exist_ok=False) refuses forced collision rather than overwriting
            existing_id = run_dirs[0].name
            original_bytes = (run_dirs[0] / "manifest.json").read_bytes()
            with mock.patch.object(run_matrix, "generate_run_id", return_value=existing_id):
                with self.assertRaises(FileExistsError):
                    run_matrix.main(["--dry-run", "--profile", "baseline-clean", "--out-dir", str(out_dir)])
            self.assertEqual((run_dirs[0] / "manifest.json").read_bytes(), original_bytes)

    def test_direct_apply_checks_live_iface_before_any_tc_call(self) -> None:
        bash = run_matrix.resolve_bash()
        script = run_matrix.NETEM_SCRIPT.as_posix()

        def run(path: Path, action: str, iface: str, *args: str):
            # Git Bash on Windows splits CR/LF in native argv; expand the exact value in Bash.
            invoke = 'exec "$BASH" "$0" "$1" --iface "$TEST_IFACE" "${@:2}"'
            return subprocess.run(
                [bash, "-c", invoke, script, action, *args],
                capture_output=True, text=True, env={**env_with_fake_tc(path), "TEST_IFACE": iface},
            )

        cases = [
            ("apply", "lo", ["--loss-pct", "1e-6"], "loopback"),
            ("apply", "lo", ["--burst-gemodel", "0 0 0 0"], "loopback"),
            ("apply", "lo\nveth0", ["--loss-pct", "15"], "--iface"),
            ("clear", "veth0\r", [], "--iface"),
            ("show", "veth\t0", [], "--iface"),
        ]
        for action, iface, args, error in cases:
            with self.subTest(action=action, iface=iface, args=args), tempfile.TemporaryDirectory() as tmp:
                path = Path(tmp)
                log = path / "tc.log"
                write_fake_tc(path, log)
                proc = run(path, action, iface, *args)
                self.assertEqual(proc.returncode, 2, msg=proc.stderr)
                self.assertIn(error, proc.stderr)
                self.assertFalse(log.exists())

        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)
            log = path / "tc.log"
            write_fake_tc(path, log)
            dry = run(path, "apply", "lo", "--loss-pct", "15", "--dry-run")
            self.assertEqual(dry.returncode, 0, msg=dry.stderr)
            self.assertIn("loss random 15%", dry.stdout)
            self.assertFalse(log.exists())
            self.assertEqual(run(path, "apply", "lo", "--delay-ms", "1", "--loss-pct", "0.0").returncode, 0)
            self.assertEqual(run(path, "show", "lo").returncode, 0)
            self.assertEqual(run(path, "clear", "lo").returncode, 0)
            self.assertIn("qdisc del dev lo root", log.read_text(encoding="utf-8"))

    def test_live_run_requires_explicit_iface_and_rejects_loopback_loss_preflight(self) -> None:
        cases = [
            ("missing_iface", ["--profile", "baseline-clean"], "--iface is required"),
            ("empty_iface", ["--iface", "   ", "--profile", "baseline-clean"], "--iface is required"),
            ("lo_random_loss", ["--iface", "lo", "--profile", "loss-15-80ms-100m"], "loopback interface 'lo'"),
            ("lo_burst_gemodel", ["--iface", "lo", "--profile", "burst-gemodel-20"], "loopback interface 'lo'"),
            (
                "lo_mixed_valid_first_then_loss",
                ["--iface", "lo", "--profile", "baseline-clean", "--profile", "loss-15-80ms-100m"],
                "loss-15-80ms-100m",
            ),
            (
                "lo_mixed_valid_first_then_burst",
                ["--iface", "lo", "--profile", "baseline-clean", "--profile", "burst-gemodel-20"],
                "burst-gemodel-20",
            ),
        ]
        for label, extra_args, expected_err in cases:
            with self.subTest(case=label), tempfile.TemporaryDirectory() as tmp:
                tmp_dir = Path(tmp)
                tc_log = tmp_dir / "tc.log"
                wl_marker = tmp_dir / "workload_ran.txt"
                out_dir = tmp_dir / "results"
                wl_script = tmp_dir / "wl.py"
                wl_script.write_text(
                    f"from pathlib import Path\nPath({str(wl_marker)!r}).write_text('ran', encoding='utf-8')\n",
                    encoding="utf-8",
                )
                write_fake_tc(tmp_dir, tc_log, show_output="qdisc noqueue 0: root refcnt 2")
                fake_env = env_with_fake_tc(tmp_dir)
                stderr_buf = io.StringIO()
                with (
                    mock.patch.object(run_matrix.platform, "system", return_value="Linux"),
                    mock.patch.dict(os.environ, fake_env, clear=True),
                    mock.patch.object(sys, "stderr", stderr_buf),
                ):
                    rc = run_matrix.main(
                        extra_args + ["--workload", python_workload_cmd(wl_script), "--out-dir", str(out_dir)]
                    )
                self.assertEqual(rc, 2)
                self.assertIn(expected_err, stderr_buf.getvalue())
                self.assertFalse(tc_log.exists(), msg=f"tc should not have been invoked for {label}")
                self.assertFalse(wl_marker.exists(), msg=f"workload should not have been invoked for {label}")
                self.assertFalse(out_dir.exists(), msg=f"out_dir should not be created on preflight reject ({label})")

    def test_live_run_explicit_veth_executes_apply_workload_clear_and_dry_run_omits_iface(self) -> None:
        # Explicit valid --iface veth0 performs apply, workload, and clear
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            tc_log = tmp_dir / "tc.log"
            wl_marker = tmp_dir / "workload_ran.txt"
            out_dir = tmp_dir / "results"
            wl_script = tmp_dir / "wl.py"
            wl_script.write_text(
                f"from pathlib import Path\nPath({str(wl_marker)!r}).write_text('ok', encoding='utf-8')\nprint('hello-wl')\n",
                encoding="utf-8",
            )
            write_fake_tc(tmp_dir, tc_log, show_output="qdisc fq_codel 0: root refcnt 2")
            fake_env = env_with_fake_tc(tmp_dir)
            with (
                mock.patch.object(run_matrix.platform, "system", return_value="Linux"),
                mock.patch.dict(os.environ, fake_env, clear=True),
            ):
                rc = run_matrix.main(
                    [
                        "--iface",
                        "veth0",
                        "--profile",
                        "loss-15-80ms-100m",
                        "--workload",
                        python_workload_cmd(wl_script),
                        "--out-dir",
                        str(out_dir),
                    ]
                )
            self.assertEqual(rc, 0)
            self.assertTrue(wl_marker.exists())
            calls = tc_log.read_text(encoding="utf-8").strip().splitlines()
            self.assertEqual(len(calls), 4)
            self.assertEqual(calls[0], "qdisc show dev veth0")
            self.assertTrue(calls[1].startswith(f"qdisc add dev veth0 root handle {run_matrix.ARA_NETEM_HANDLE} netem"))
            self.assertEqual(calls[2], "qdisc show dev veth0")
            self.assertEqual(calls[3], f"qdisc del dev veth0 root handle {run_matrix.ARA_NETEM_HANDLE}")
            run_dirs = list(out_dir.iterdir())
            self.assertEqual(len(run_dirs), 1)
            manifest = json.loads((run_dirs[0] / "manifest.json").read_text(encoding="utf-8"))
            self.assertEqual(manifest["status"], "PASS")
            self.assertEqual(manifest["iface"], "veth0")

        # --dry-run without --iface keeps working for all 6 profiles without invoking tc or workload
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            tc_log = tmp_dir / "tc.log"
            out_dir = tmp_dir / "results"
            write_fake_tc(tmp_dir, tc_log, show_output="qdisc fq_codel 0: root refcnt 2")
            fake_env = env_with_fake_tc(tmp_dir)
            with mock.patch.dict(os.environ, fake_env, clear=True):
                rc = run_matrix.main(["--dry-run", "--out-dir", str(out_dir)])
            self.assertEqual(rc, 0)
            self.assertFalse(tc_log.exists())
            run_dirs = list(out_dir.iterdir())
            self.assertEqual(len(run_dirs), 1)
            manifest = json.loads((run_dirs[0] / "manifest.json").read_text(encoding="utf-8"))
            self.assertEqual(manifest["status"], "PASS")
            self.assertEqual(manifest["mode"], "dry-run")
            self.assertEqual(manifest["profiles_total"], 6)

    def test_workload_streams_large_output_to_disk_without_memory_capture(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            tc_log = tmp_dir / "tc.log"
            out_dir = tmp_dir / "results"
            wl_script = tmp_dir / "large_wl.py"
            stdout_chunk = b"O" * 65536
            stderr_chunk = b"E" * 65536
            stdout_chunks = 32  # 2 MiB
            stderr_chunks = 16  # 1 MiB
            wl_script.write_text(
                "import sys\n"
                f"for _ in range({stdout_chunks}): sys.stdout.buffer.write(b'O' * 65536)\n"
                f"for _ in range({stderr_chunks}): sys.stderr.buffer.write(b'E' * 65536)\n"
                "sys.stdout.buffer.flush(); sys.stderr.buffer.flush()\n",
                encoding="utf-8",
            )
            write_fake_tc(tmp_dir, tc_log, show_output="qdisc fq_codel 0: root refcnt 2")
            fake_env = env_with_fake_tc(tmp_dir)

            real_run = subprocess.run
            observed_workload_kwargs: list[dict[str, object]] = []

            def spy_run(*args, **kwargs):
                if kwargs.get("shell") is True:
                    observed_workload_kwargs.append(dict(kwargs))
                return real_run(*args, **kwargs)

            with (
                mock.patch.object(run_matrix.platform, "system", return_value="Linux"),
                mock.patch.dict(os.environ, fake_env, clear=True),
                mock.patch.object(run_matrix.subprocess, "run", side_effect=spy_run),
            ):
                rc = run_matrix.main(
                    [
                        "--iface",
                        "veth0",
                        "--profile",
                        "baseline-clean",
                        "--workload",
                        python_workload_cmd(wl_script),
                        "--out-dir",
                        str(out_dir),
                    ]
                )
            self.assertEqual(rc, 0)
            self.assertEqual(len(observed_workload_kwargs), 1)
            wl_kwargs = observed_workload_kwargs[0]
            self.assertFalse(wl_kwargs.get("capture_output", False))
            self.assertFalse(wl_kwargs.get("text", False))
            self.assertTrue(hasattr(wl_kwargs.get("stdout"), "fileno"))
            self.assertTrue(hasattr(wl_kwargs.get("stderr"), "fileno"))

            run_dirs = list(out_dir.iterdir())
            pdir = run_dirs[0] / "profiles" / "baseline-clean"
            stdout_file = pdir / "workload.stdout.log"
            stderr_file = pdir / "workload.stderr.log"
            self.assertEqual(stdout_file.stat().st_size, len(stdout_chunk) * stdout_chunks)
            self.assertEqual(stderr_file.stat().st_size, len(stderr_chunk) * stderr_chunks)
            harness_log = (pdir / "harness.log").read_text(encoding="utf-8")
            self.assertIn("workload_exit=0", harness_log)
            self.assertIn(f"workload_stdout_bytes={len(stdout_chunk) * stdout_chunks}", harness_log)
            self.assertIn(f"workload_stderr_bytes={len(stderr_chunk) * stderr_chunks}", harness_log)
            self.assertLess(len(harness_log), 16384)

    def test_workload_invalid_utf8_and_clear_failure_preserve_full_archives(self) -> None:
        raw_out = b"\xff\xfe\x80\x81stdout-binary-marker\n"
        raw_err = b"\xc3\x28\xa0\xa1stderr-binary-marker\n"

        # Case 1: invalid UTF-8 workload output with clean clear -> PASS and complete archives
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            tc_log = tmp_dir / "tc.log"
            out_dir = tmp_dir / "results"
            wl_script = tmp_dir / "bad_utf8_wl.py"
            wl_script.write_text(
                f"import sys\nsys.stdout.buffer.write({raw_out!r})\nsys.stderr.buffer.write({raw_err!r})\n",
                encoding="utf-8",
            )
            write_fake_tc(tmp_dir, tc_log, show_output="qdisc fq_codel 0: root refcnt 2")
            fake_env = env_with_fake_tc(tmp_dir)
            with (
                mock.patch.object(run_matrix.platform, "system", return_value="Linux"),
                mock.patch.dict(os.environ, fake_env, clear=True),
            ):
                rc = run_matrix.main(
                    [
                        "--iface",
                        "veth0",
                        "--profile",
                        "baseline-clean",
                        "--workload",
                        python_workload_cmd(wl_script),
                        "--out-dir",
                        str(out_dir),
                    ]
                )
            self.assertEqual(rc, 0)
            rdir = next(out_dir.iterdir())
            pdir = rdir / "profiles" / "baseline-clean"
            self.assertEqual((pdir / "workload.stdout.log").read_bytes(), raw_out)
            self.assertEqual((pdir / "workload.stderr.log").read_bytes(), raw_err)
            harness_log = (pdir / "harness.log").read_text(encoding="utf-8")
            self.assertIn("workload_exit=0", harness_log)
            self.assertIn("clear_exit=0", harness_log)
            manifest = json.loads((rdir / "manifest.json").read_text(encoding="utf-8"))
            self.assertEqual(manifest["status"], "PASS")
            res = json.loads((pdir / "result.json").read_text(encoding="utf-8"))
            self.assertEqual(res["exit_code"], 0)

        # Case 2: invalid UTF-8 workload output combined with non-zero clear -> FAIL with complete evidence
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            tc_log = tmp_dir / "tc.log"
            out_dir = tmp_dir / "results"
            wl_script = tmp_dir / "bad_utf8_wl.py"
            wl_script.write_text(
                f"import sys\nsys.stdout.buffer.write({raw_out!r})\nsys.stderr.buffer.write({raw_err!r})\n",
                encoding="utf-8",
            )
            write_fake_tc(
                tmp_dir,
                tc_log,
                show_output="qdisc fq_codel 0: root refcnt 2",
                del_exit=17,
                del_stdout="clear-utf8-stdout",
                del_stderr="clear-utf8-stderr-fail",
            )
            fake_env = env_with_fake_tc(tmp_dir)
            with (
                mock.patch.object(run_matrix.platform, "system", return_value="Linux"),
                mock.patch.dict(os.environ, fake_env, clear=True),
            ):
                rc = run_matrix.main(
                    [
                        "--iface",
                        "veth0",
                        "--profile",
                        "baseline-clean",
                        "--workload",
                        python_workload_cmd(wl_script),
                        "--out-dir",
                        str(out_dir),
                    ]
                )
            self.assertEqual(rc, 1)
            rdir = next(out_dir.iterdir())
            pdir = rdir / "profiles" / "baseline-clean"
            self.assertEqual((pdir / "workload.stdout.log").read_bytes(), raw_out)
            self.assertEqual((pdir / "workload.stderr.log").read_bytes(), raw_err)
            harness_log = (pdir / "harness.log").read_text(encoding="utf-8")
            self.assertIn("clear_exit=17", harness_log)
            self.assertIn("clear-utf8-stdout", harness_log)
            self.assertIn("clear-utf8-stderr-fail", harness_log)
            res = json.loads((pdir / "result.json").read_text(encoding="utf-8"))
            self.assertEqual(res["apply_exit_code"], 0)
            self.assertEqual(res["workload_exit_code"], 0)
            self.assertEqual(res["clear_exit_code"], 17)
            self.assertEqual(res["exit_code"], 17)
            manifest = json.loads((rdir / "manifest.json").read_text(encoding="utf-8"))
            self.assertEqual(manifest["status"], "FAIL")

    def test_workload_nonzero_and_spawn_exception_still_clear_and_archive(self) -> None:
        # Case 1: workload returns non-zero -> clear still executes and manifest=FAIL
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            tc_log = tmp_dir / "tc.log"
            out_dir = tmp_dir / "results"
            wl_script = tmp_dir / "fail_wl.py"
            wl_script.write_text("import sys\nprint('failing', file=sys.stderr)\nsys.exit(7)\n", encoding="utf-8")
            write_fake_tc(tmp_dir, tc_log, show_output="qdisc fq_codel 0: root refcnt 2")
            fake_env = env_with_fake_tc(tmp_dir)
            with (
                mock.patch.object(run_matrix.platform, "system", return_value="Linux"),
                mock.patch.dict(os.environ, fake_env, clear=True),
            ):
                rc = run_matrix.main(
                    [
                        "--iface",
                        "veth0",
                        "--profile",
                        "baseline-clean",
                        "--workload",
                        python_workload_cmd(wl_script),
                        "--out-dir",
                        str(out_dir),
                    ]
                )
            self.assertEqual(rc, 1)
            calls = tc_log.read_text(encoding="utf-8").strip().splitlines()
            self.assertTrue(any(c.startswith("qdisc del dev veth0") for c in calls), msg=calls)
            rdir = next(out_dir.iterdir())
            pdir = rdir / "profiles" / "baseline-clean"
            res = json.loads((pdir / "result.json").read_text(encoding="utf-8"))
            self.assertEqual(res["apply_exit_code"], 0)
            self.assertEqual(res["workload_exit_code"], 7)
            self.assertEqual(res["clear_exit_code"], 0)
            self.assertEqual(res["exit_code"], 7)
            manifest = json.loads((rdir / "manifest.json").read_text(encoding="utf-8"))
            self.assertEqual(manifest["status"], "FAIL")

        # Case 2: workload spawn raises OSError -> clear still executes and full failure archive is written
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            tc_log = tmp_dir / "tc.log"
            out_dir = tmp_dir / "results"
            write_fake_tc(tmp_dir, tc_log, show_output="qdisc fq_codel 0: root refcnt 2")
            fake_env = env_with_fake_tc(tmp_dir)
            real_run = subprocess.run

            def failing_workload_run(*args, **kwargs):
                if kwargs.get("shell") is True:
                    raise OSError("simulated workload spawn failure")
                return real_run(*args, **kwargs)

            with (
                mock.patch.object(run_matrix.platform, "system", return_value="Linux"),
                mock.patch.dict(os.environ, fake_env, clear=True),
                mock.patch.object(run_matrix.subprocess, "run", side_effect=failing_workload_run),
            ):
                rc = run_matrix.main(
                    [
                        "--iface",
                        "veth0",
                        "--profile",
                        "baseline-clean",
                        "--workload",
                        "nonexistent-workload",
                        "--out-dir",
                        str(out_dir),
                    ]
                )
            self.assertEqual(rc, 1)
            calls = tc_log.read_text(encoding="utf-8").strip().splitlines()
            self.assertTrue(any(c.startswith("qdisc del dev veth0") for c in calls), msg=calls)
            rdir = next(out_dir.iterdir())
            pdir = rdir / "profiles" / "baseline-clean"
            harness_log = (pdir / "harness.log").read_text(encoding="utf-8")
            self.assertIn("workload_error=OSError: simulated workload spawn failure", harness_log)
            self.assertIn("clear_exit=0", harness_log)
            res = json.loads((pdir / "result.json").read_text(encoding="utf-8"))
            self.assertEqual(res["apply_exit_code"], 0)
            self.assertIsNone(res["workload_exit_code"])
            self.assertEqual(res["clear_exit_code"], 0)
            self.assertEqual(res["exit_code"], 1)
            manifest = json.loads((rdir / "manifest.json").read_text(encoding="utf-8"))
            self.assertEqual(manifest["status"], "FAIL")

    def test_workload_stat_oserror_with_clear_failure_preserves_all_archives(self) -> None:
        orig_stat = Path.stat
        cases = [
            ("stdout", "workload.stdout.log", FileNotFoundError("simulated vanished stdout log")),
            ("stderr", "workload.stderr.log", PermissionError("simulated stderr stat permission error")),
        ]
        for stream_name, target_filename, injected_exc in cases:
            with self.subTest(stream=stream_name), tempfile.TemporaryDirectory() as tmp:
                tmp_dir = Path(tmp)
                tc_log = tmp_dir / "tc.log"
                out_dir = tmp_dir / "results"
                wl_script = tmp_dir / "ok_wl.py"
                wl_script.write_text("print('ok-out')\n", encoding="utf-8")
                write_fake_tc(
                    tmp_dir,
                    tc_log,
                    show_output="qdisc fq_codel 0: root refcnt 2",
                    del_exit=17,
                    del_stdout="clear-stat-stdout",
                    del_stderr="clear-stat-stderr-fail",
                )
                fake_env = env_with_fake_tc(tmp_dir)

                def flaky_stat(self_path: Path, *args, **kwargs):
                    if self_path.name == target_filename:
                        raise injected_exc
                    return orig_stat(self_path, *args, **kwargs)

                with (
                    mock.patch.object(run_matrix.platform, "system", return_value="Linux"),
                    mock.patch.dict(os.environ, fake_env, clear=True),
                    mock.patch.object(Path, "stat", flaky_stat),
                ):
                    rc = run_matrix.main(
                        [
                            "--iface",
                            "veth0",
                            "--profile",
                            "baseline-clean",
                            "--workload",
                            python_workload_cmd(wl_script),
                            "--out-dir",
                            str(out_dir),
                        ]
                    )

                self.assertEqual(rc, 1)
                calls = tc_log.read_text(encoding="utf-8").strip().splitlines()
                self.assertTrue(any(c.startswith("qdisc del dev veth0") for c in calls), msg=calls)
                rdir = next(out_dir.iterdir())
                pdir = rdir / "profiles" / "baseline-clean"
                harness_path = pdir / "harness.log"
                result_path = pdir / "result.json"
                manifest_path = rdir / "manifest.json"
                self.assertTrue(harness_path.is_file())
                self.assertTrue(result_path.is_file())
                self.assertTrue(manifest_path.is_file())

                harness_log = harness_path.read_text(encoding="utf-8")
                self.assertIn(
                    f"workload_{stream_name}_stat_error={type(injected_exc).__name__}: {injected_exc}",
                    harness_log,
                )
                self.assertIn("clear_exit=17", harness_log)
                self.assertIn("clear-stat-stdout", harness_log)
                self.assertIn("clear-stat-stderr-fail", harness_log)

                res = json.loads(result_path.read_text(encoding="utf-8"))
                self.assertEqual(res["apply_exit_code"], 0)
                self.assertEqual(res["workload_exit_code"], 0)
                self.assertEqual(res["clear_exit_code"], 17)
                self.assertEqual(res["exit_code"], 17)

                manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
                self.assertEqual(manifest["status"], "FAIL")

    def test_zero_delay_with_nonzero_jitter_is_rejected_for_json_and_cli(self) -> None:
        invalid_pairs = [(0, 10), (0.0, 0.1)]
        for delay_ms, jitter_ms in invalid_pairs:
            with self.subTest(json_pair=(delay_ms, jitter_ms)), tempfile.TemporaryDirectory() as tmp:
                pfile = Path(tmp) / "zero_delay_jitter.json"
                out_dir = Path(tmp) / "out"
                pfile.write_text(
                    json.dumps(
                        {
                            "schema_version": 1,
                            "profiles": [
                                {
                                    "id": "bad-jitter-zero-delay",
                                    "category": "test",
                                    "delay_ms": delay_ms,
                                    "jitter_ms": jitter_ms,
                                    "loss_pct": 0.0,
                                    "rate_mbit": 100,
                                    "burst_gemodel": None,
                                }
                            ],
                        }
                    ),
                    encoding="utf-8",
                )
                with self.assertRaisesRegex(ValueError, "bad-jitter-zero-delay.*jitter_ms.*delay_ms"):
                    run_matrix.main(["--profiles", str(pfile), "--dry-run", "--out-dir", str(out_dir)])
                self.assertFalse(out_dir.exists())

        # CLI --emit-tc-argv and netem_apply.sh reject --delay-ms=0 --jitter-ms=10
        stderr_buf = io.StringIO()
        with mock.patch.object(sys, "stderr", stderr_buf):
            rc = run_matrix.emit_tc_argv_cli(["--iface=veth0", "--delay-ms=0", "--jitter-ms=10"])
        self.assertEqual(rc, 2)
        self.assertIn("jitter_ms", stderr_buf.getvalue())
        self.assertIn("delay_ms", stderr_buf.getvalue())

        bash_bin = run_matrix.resolve_bash()
        proc = subprocess.run(
            [
                bash_bin,
                run_matrix.NETEM_SCRIPT.as_posix(),
                "apply",
                "--iface",
                "veth0",
                "--delay-ms",
                "0",
                "--jitter-ms",
                "10",
                "--dry-run",
            ],
            capture_output=True,
            text=True,
            env=run_matrix.subprocess_env(),
        )
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("jitter_ms", proc.stderr)

        # Zero delay + zero jitter still passes both JSON and CLI
        valid_zero = {
            "id": "zero-zero",
            "category": "test",
            "delay_ms": 0,
            "jitter_ms": 0,
            "loss_pct": 0.0,
            "rate_mbit": 100,
            "burst_gemodel": None,
        }
        run_matrix.validate_profile(valid_zero, set())
        self.assertEqual(
            run_matrix.emit_tc_argv_cli(["--iface=veth0", "--delay-ms=0", "--jitter-ms=0"]),
            0,
        )

        # Positive delay + positive jitter generates original normal-distribution tc parameters
        valid_pos = dict(valid_zero, id="pos-jitter", delay_ms=40, jitter_ms=10)
        run_matrix.validate_profile(valid_pos, set())
        cmd = run_matrix.build_tc_command("veth0", valid_pos)
        self.assertEqual(
            cmd,
            [
                "tc",
                "qdisc",
                "add",
                "dev",
                "veth0",
                "root",
                "handle",
                run_matrix.ARA_NETEM_HANDLE,
                "netem",
                "delay",
                "40ms",
                "10ms",
                "distribution",
                "normal",
                "rate",
                "100mbit",
            ],
        )

        # All 6 frozen profiles in profiles.json still pass --dry-run
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp) / "results"
            self.assertEqual(run_matrix.main(["--dry-run", "--out-dir", str(out_dir)]), 0)
            rdir = next(out_dir.iterdir())
            manifest = json.loads((rdir / "manifest.json").read_text(encoding="utf-8"))
            self.assertEqual(manifest["status"], "PASS")
            self.assertEqual(manifest["profiles_total"], 6)


if __name__ == "__main__":
    unittest.main()

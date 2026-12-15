#!/usr/bin/env python3
"""Reproducible weak-network matrix runner and raw JSON/log archiver for Ara."""

from __future__ import annotations

import argparse
import datetime as dt
import json
import math
import os
import platform
import re
import secrets
import shlex
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

HARNESS_DIR = Path(__file__).resolve().parent
DEFAULT_PROFILES = HARNESS_DIR / "profiles.json"
DEFAULT_OUT_DIR = HARNESS_DIR / "results"
NETEM_SCRIPT = HARNESS_DIR / "netem_apply.sh"
SAFE_PROFILE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
ARA_NETEM_HANDLE = "a4a0:"
DEFAULT_DRY_RUN_IFACE = "veth0"


def resolve_bash() -> str:
    if os.name == "nt":
        git_bin = shutil.which("git")
        if git_bin:
            git_root = Path(git_bin).resolve().parent.parent
            for rel in ("bin/bash.exe", "usr/bin/bash.exe"):
                candidate = git_root / rel
                if candidate.is_file():
                    return str(candidate)
    return "bash"


def reject_nonstandard_json_constant(token: str) -> Any:
    raise ValueError(f"Non-standard JSON numeric constant is not allowed: {token}")


def require_finite_number(
    val: Any,
    label: str,
    *,
    min_val: float = 0.0,
    max_val: float | None = None,
) -> int | float:
    if isinstance(val, bool) or not isinstance(val, (int, float)) or not math.isfinite(val):
        raise ValueError(f"{label} must be a finite number, got {val!r}")
    if val < min_val:
        raise ValueError(f"{label} must be >= {min_val}, got {val!r}")
    if max_val is not None and val > max_val:
        raise ValueError(f"{label} must be in [{min_val}, {max_val}], got {val!r}")
    return val


def validate_profile(p: dict[str, Any], seen_ids: set[str]) -> None:
    pid = p.get("id")
    if (
        not isinstance(pid, str)
        or not pid
        or "/" in pid
        or "\\" in pid
        or ".." in pid
        or SAFE_PROFILE_ID_RE.fullmatch(pid) is None
    ):
        raise ValueError(f"Invalid profile id: {pid!r}")
    if pid in seen_ids:
        raise ValueError(f"Duplicate profile id: {pid}")
    seen_ids.add(pid)

    for field in ("delay_ms", "jitter_ms", "rate_mbit"):
        require_finite_number(p.get(field), f"Profile {pid}: {field}", min_val=0.0)

    if p["delay_ms"] == 0 and p["jitter_ms"] > 0:
        raise ValueError(
            f"Profile {pid}: jitter_ms ({p['jitter_ms']}) requires delay_ms > 0 (got delay_ms={p['delay_ms']})"
        )

    target_rtt = p.get("target_rtt_ms")
    if target_rtt is not None:
        require_finite_number(target_rtt, f"Profile {pid}: target_rtt_ms", min_val=0.0)
        if not math.isclose(float(target_rtt), 2.0 * float(p["delay_ms"]), rel_tol=0.0, abs_tol=1e-6):
            raise ValueError(
                f"Profile {pid}: target_rtt_ms ({target_rtt}) must equal 2 * delay_ms ({p['delay_ms']})"
            )

    loss = require_finite_number(
        p.get("loss_pct"),
        f"Profile {pid}: loss_pct",
        min_val=0.0,
        max_val=100.0,
    )

    burst = p.get("burst_gemodel")
    if burst is not None:
        if not isinstance(burst, dict):
            raise ValueError(f"Profile {pid}: burst_gemodel must be an object or null")
        for k in ("p_pct", "r_pct", "one_minus_h_pct", "one_minus_k_pct"):
            require_finite_number(
                burst.get(k),
                f"Profile {pid}: burst_gemodel.{k}",
                min_val=0.0,
                max_val=100.0,
            )
        if loss > 0.0:
            raise ValueError(f"Profile {pid}: specify either loss_pct > 0 or burst_gemodel, not both")


def parse_cli_number(raw: str, name: str) -> int | float:
    if not isinstance(raw, str) or not raw.strip() or raw.strip().lower() in ("true", "false"):
        raise ValueError(f"Invalid numeric value for {name}: {raw!r}")
    try:
        return int(raw)
    except ValueError:
        try:
            val = float(raw)
        except ValueError as exc:
            raise ValueError(f"Invalid numeric value for {name}: {raw!r}") from exc
        if not math.isfinite(val):
            raise ValueError(f"Non-finite numeric value for {name}: {raw!r}")
        return val


def profile_from_cli_flags(
    delay_ms: str,
    jitter_ms: str,
    loss_pct: str,
    rate_mbit: str,
    burst_gemodel: str | None,
) -> dict[str, Any]:
    burst_obj: dict[str, int | float] | None = None
    if burst_gemodel:
        parts = burst_gemodel.split()
        if len(parts) != 4:
            raise ValueError("--burst-gemodel requires 4 percentages: '<p> <r> <1-h> <1-k>'")
        keys = ("p_pct", "r_pct", "one_minus_h_pct", "one_minus_k_pct")
        burst_obj = {k: parse_cli_number(v, f"burst_gemodel.{k}") for k, v in zip(keys, parts)}

    prof: dict[str, Any] = {
        "id": "cli-netem",
        "delay_ms": parse_cli_number(delay_ms, "delay_ms"),
        "jitter_ms": parse_cli_number(jitter_ms, "jitter_ms"),
        "loss_pct": parse_cli_number(loss_pct, "loss_pct"),
        "rate_mbit": parse_cli_number(rate_mbit, "rate_mbit"),
        "burst_gemodel": burst_obj,
    }
    validate_profile(prof, set())
    return prof


def build_tc_command(iface: str, p: dict[str, Any]) -> list[str]:
    if not isinstance(iface, str) or not iface.strip():
        raise ValueError("Interface name must be non-empty")
    cmd = ["tc", "qdisc", "add", "dev", iface, "root", "handle", ARA_NETEM_HANDLE, "netem"]
    if p["delay_ms"] > 0:
        if p["jitter_ms"] > 0:
            cmd += ["delay", f"{p['delay_ms']}ms", f"{p['jitter_ms']}ms", "distribution", "normal"]
        else:
            cmd += ["delay", f"{p['delay_ms']}ms"]

    burst = p.get("burst_gemodel")
    if burst is not None:
        cmd += [
            "loss",
            "gemodel",
            f"{burst['p_pct']}%",
            f"{burst['r_pct']}%",
            f"{burst['one_minus_h_pct']}%",
            f"{burst['one_minus_k_pct']}%",
        ]
    elif p["loss_pct"] > 0:
        cmd += ["loss", "random", f"{p['loss_pct']}%"]

    if p["rate_mbit"] > 0:
        cmd += ["rate", f"{p['rate_mbit']}mbit"]
    return cmd


def build_netem_script_args(iface: str, p: dict[str, Any], dry_run: bool) -> list[str]:
    args = [
        resolve_bash(),
        NETEM_SCRIPT.as_posix(),
        "apply",
        "--iface",
        iface,
        "--delay-ms",
        str(p["delay_ms"]),
        "--jitter-ms",
        str(p["jitter_ms"]),
        "--loss-pct",
        str(p["loss_pct"]),
        "--rate-mbit",
        str(p["rate_mbit"]),
    ]
    burst = p.get("burst_gemodel")
    if burst is not None:
        gemodel = f"{burst['p_pct']} {burst['r_pct']} {burst['one_minus_h_pct']} {burst['one_minus_k_pct']}"
        args += ["--burst-gemodel", gemodel]
    if dry_run:
        args.append("--dry-run")
    return args


def generate_run_id(now: dt.datetime, dry_run: bool) -> str:
    mode_tag = "dryrun" if dry_run else "live"
    stamp = now.strftime("%Y%m%dT%H%M%S_%fZ")
    return f"{stamp}-p{os.getpid()}-{secrets.token_hex(3)}-{mode_tag}"


def current_git_commit() -> str:
    try:
        out = subprocess.check_output(
            ["git", "rev-parse", "--short", "HEAD"],
            cwd=HARNESS_DIR,
            stderr=subprocess.DEVNULL,
            text=True,
        )
        return out.strip()
    except Exception:
        return "unknown"


def subprocess_env() -> dict[str, str]:
    env = os.environ.copy()
    env["ARA_PYTHON_BIN"] = Path(sys.executable).resolve().as_posix()
    return env


def build_tc_clear_command(iface: str) -> list[str]:
    if not isinstance(iface, str) or not iface.strip():
        raise ValueError("Interface name must be non-empty")
    return ["tc", "qdisc", "del", "dev", iface, "root", "handle", ARA_NETEM_HANDLE]


def validate_live_iface(iface: str | None, profiles: list[dict[str, Any]]) -> str:
    if iface is None or not isinstance(iface, str) or not iface.strip():
        raise ValueError("--iface is required for live execution (do not default to 'lo')")
    cleaned = iface.strip()
    if cleaned == "lo":
        disallowed = [
            p["id"]
            for p in profiles
            if p["loss_pct"] > 0 or p.get("burst_gemodel") is not None
        ]
        if disallowed:
            raise ValueError(
                "Refusing live packet-loss/burst-loss execution on loopback interface 'lo' "
                f"for profile(s): {', '.join(disallowed)}"
            )
    return cleaned


def emit_tc_argv_cli(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(prog="run_matrix.py --emit-tc-argv", exit_on_error=False)
    parser.add_argument("--action", choices=("apply", "clear"), default="apply")
    parser.add_argument("--iface", required=True)
    parser.add_argument("--live", action="store_true")
    parser.add_argument("--delay-ms", default="0")
    parser.add_argument("--jitter-ms", default="0")
    parser.add_argument("--loss-pct", default="0")
    parser.add_argument("--rate-mbit", default="0")
    parser.add_argument("--burst-gemodel", default="")
    try:
        ns = parser.parse_args(argv)
        if ns.action == "clear":
            cmd = build_tc_clear_command(ns.iface)
        else:
            prof = profile_from_cli_flags(
                ns.delay_ms,
                ns.jitter_ms,
                ns.loss_pct,
                ns.rate_mbit,
                ns.burst_gemodel or None,
            )
            if ns.live:
                validate_live_iface(ns.iface, [prof])
            cmd = build_tc_command(ns.iface, prof)
    except (ValueError, argparse.ArgumentError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    except SystemExit as exc:
        return int(exc.code) if isinstance(exc.code, int) else 2
    sys.stdout.buffer.write(("\n".join(cmd) + "\n").encode("utf-8"))
    sys.stdout.buffer.flush()
    return 0


def main(argv: list[str] | None = None) -> int:
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    if raw_argv and raw_argv[0] == "--emit-tc-argv":
        return emit_tc_argv_cli(raw_argv[1:])

    parser = argparse.ArgumentParser(description="Ara weak-network benchmark matrix harness")
    parser.add_argument("--profiles", type=Path, default=DEFAULT_PROFILES, help="Path to profiles.json")
    parser.add_argument(
        "--iface",
        default=None,
        help=(
            "Linux network interface for tc/netem "
            f"(required for live runs; defaults to '{DEFAULT_DRY_RUN_IFACE}' in --dry-run)"
        ),
    )
    parser.add_argument("--profile", action="append", dest="selected", help="Run only specific profile ID(s)")
    parser.add_argument("--out-dir", type=Path, default=DEFAULT_OUT_DIR, help="Root directory for run archives")
    parser.add_argument("--workload", default=None, help="Optional shell command to execute under each profile")
    parser.add_argument("--dry-run", action="store_true", help="Validate matrix and archive commands without invoking tc")
    args = parser.parse_args(argv)

    data = json.loads(
        args.profiles.read_text(encoding="utf-8"),
        parse_constant=reject_nonstandard_json_constant,
    )
    if data.get("schema_version") != 1 or not isinstance(data.get("profiles"), list) or not data["profiles"]:
        raise ValueError("profiles.json must define schema_version=1 and a non-empty profiles list")

    seen_ids: set[str] = set()
    for prof in data["profiles"]:
        validate_profile(prof, seen_ids)

    profiles = data["profiles"]
    if args.selected:
        wanted = set(args.selected)
        missing = wanted - seen_ids
        if missing:
            raise ValueError(f"Unknown profile id(s): {sorted(missing)}")
        profiles = [p for p in profiles if p["id"] in wanted]

    if args.dry_run:
        if args.iface is None:
            iface = DEFAULT_DRY_RUN_IFACE
        else:
            iface = args.iface.strip()
            if not iface:
                print("Error: --iface must be non-empty.", file=sys.stderr)
                return 2
    else:
        if platform.system().lower() != "linux":
            print("Error: live tc/netem execution requires Linux. Use --dry-run on non-Linux hosts.", file=sys.stderr)
            return 2
        try:
            iface = validate_live_iface(args.iface, profiles)
        except ValueError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 2

    now = dt.datetime.now(dt.timezone.utc)
    run_id = generate_run_id(now, args.dry_run)
    args.out_dir.mkdir(parents=True, exist_ok=True)
    run_dir = args.out_dir / run_id
    run_dir.mkdir(parents=False, exist_ok=False)

    profiles_root = (run_dir / "profiles").resolve()
    profiles_root.mkdir(parents=False, exist_ok=False)
    if not profiles_root.is_relative_to(run_dir.resolve()):
        raise ValueError(f"Profiles directory escaped run_dir: {profiles_root}")

    results_summary: list[dict[str, Any]] = []
    overall_ok = True

    for prof in profiles:
        pid = prof["id"]
        pdir = (profiles_root / pid).resolve()
        if pdir.parent != profiles_root or not pdir.is_relative_to(profiles_root):
            raise ValueError(f"Profile archive path escaped profiles root: {pid!r} -> {pdir}")
        pdir.mkdir(parents=False, exist_ok=False)
        resolved_pdir = pdir.resolve()
        if resolved_pdir.parent != profiles_root or not resolved_pdir.is_relative_to(profiles_root):
            raise ValueError(f"Created profile archive path escaped profiles root: {resolved_pdir}")
        log_path = resolved_pdir / "harness.log"
        tc_cmd = build_tc_command(iface, prof)
        script_cmd = build_netem_script_args(iface, prof, args.dry_run)

        t0 = time.monotonic()
        log_lines = [
            f"profile={pid} category={prof.get('category')} mode={'dry-run' if args.dry_run else 'live'}",
            f"tc_command={' '.join(shlex.quote(x) for x in tc_cmd)}",
            f"script_command={' '.join(shlex.quote(x) for x in script_cmd)}",
        ]
        exit_code = 0
        apply_exit_code: int | None = None
        workload_exit_code: int | None = None
        clear_exit_code: int | None = None

        if args.dry_run:
            log_lines.append("status=DRY_RUN_VALIDATED (tc/netem and workload not executed)")
        else:
            child_env = subprocess_env()
            try:
                apply_proc = subprocess.run(
                    script_cmd,
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    env=child_env,
                )
                apply_exit_code = apply_proc.returncode
                log_lines.append(f"apply_exit={apply_proc.returncode}")
                if apply_proc.stdout:
                    log_lines.append("apply_stdout:\n" + apply_proc.stdout.rstrip())
                if apply_proc.stderr:
                    log_lines.append("apply_stderr:\n" + apply_proc.stderr.rstrip())
                exit_code = apply_proc.returncode
            except Exception as exc:
                exit_code = 1
                log_lines.append(f"apply_error={type(exc).__name__}: {exc}")

            if apply_exit_code == 0:
                try:
                    if args.workload:
                        wl_stdout_path = resolved_pdir / "workload.stdout.log"
                        wl_stderr_path = resolved_pdir / "workload.stderr.log"
                        log_lines.append(
                            f"workload_stdout_file={wl_stdout_path.relative_to(run_dir.resolve()).as_posix()}"
                        )
                        log_lines.append(
                            f"workload_stderr_file={wl_stderr_path.relative_to(run_dir.resolve()).as_posix()}"
                        )
                        try:
                            with wl_stdout_path.open("wb") as wl_out, wl_stderr_path.open("wb") as wl_err:
                                wl_proc = subprocess.run(
                                    args.workload,
                                    shell=True,
                                    stdout=wl_out,
                                    stderr=wl_err,
                                )
                            workload_exit_code = wl_proc.returncode
                            log_lines.append(f"workload_exit={wl_proc.returncode}")
                            if wl_proc.returncode != 0:
                                exit_code = wl_proc.returncode
                        except Exception as exc:
                            exit_code = 1
                            log_lines.append(f"workload_error={type(exc).__name__}: {exc}")
                        finally:
                            for stream_name, stream_path in (
                                ("stdout", wl_stdout_path),
                                ("stderr", wl_stderr_path),
                            ):
                                try:
                                    log_lines.append(
                                        f"workload_{stream_name}_bytes={stream_path.stat().st_size}"
                                    )
                                except OSError as exc:
                                    log_lines.append(
                                        f"workload_{stream_name}_stat_error={type(exc).__name__}: {exc}"
                                    )
                finally:
                    try:
                        clear_proc = subprocess.run(
                            [resolve_bash(), NETEM_SCRIPT.as_posix(), "clear", "--iface", iface],
                            capture_output=True,
                            text=True,
                            encoding="utf-8",
                            errors="replace",
                            env=child_env,
                        )
                        clear_exit_code = clear_proc.returncode
                        log_lines.append(f"clear_exit={clear_proc.returncode}")
                        if clear_proc.stdout:
                            log_lines.append("clear_stdout:\n" + clear_proc.stdout.rstrip())
                        if clear_proc.stderr:
                            log_lines.append("clear_stderr:\n" + clear_proc.stderr.rstrip())
                        if clear_proc.returncode != 0 and exit_code == 0:
                            exit_code = clear_proc.returncode
                    except Exception as exc:
                        log_lines.append(f"clear_error={type(exc).__name__}: {exc}")
                        if exit_code == 0:
                            exit_code = 1

        elapsed_ms = round((time.monotonic() - t0) * 1000.0, 2)
        log_path.write_text("\n".join(log_lines) + "\n", encoding="utf-8")

        result_doc = {
            "schema_version": 1,
            "run_id": run_id,
            "mode": "dry-run" if args.dry_run else "live",
            "profile": prof,
            "iface": iface,
            "tc_command": tc_cmd,
            "exit_code": exit_code,
            "apply_exit_code": apply_exit_code,
            "workload_exit_code": workload_exit_code,
            "clear_exit_code": clear_exit_code,
            "elapsed_ms": elapsed_ms,
            "log_file": str(log_path.relative_to(run_dir.resolve()).as_posix()),
        }
        (resolved_pdir / "result.json").write_text(json.dumps(result_doc, indent=2) + "\n", encoding="utf-8")

        if exit_code != 0:
            overall_ok = False
        results_summary.append({"id": pid, "category": prof.get("category"), "exit_code": exit_code})

    manifest = {
        "schema_version": 1,
        "run_id": run_id,
        "timestamp_utc": now.isoformat(),
        "mode": "dry-run" if args.dry_run else "live",
        "host_os": platform.platform(),
        "python_version": platform.python_version(),
        "git_commit": current_git_commit(),
        "iface": iface,
        "profiles_total": len(profiles),
        "status": "PASS" if overall_ok else "FAIL",
        "results": results_summary,
    }
    (run_dir / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")

    print(f"[ara-bench-harness] {manifest['status']} ({len(profiles)} profiles) -> {run_dir}")
    return 0 if overall_ok else 1


if __name__ == "__main__":
    raise SystemExit(main())

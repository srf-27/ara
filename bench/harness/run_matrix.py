#!/usr/bin/env python3
"""Reproducible weak-network matrix runner and raw JSON/log archiver for Ara."""

from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import platform
import shlex
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

HARNESS_DIR = Path(__file__).resolve().parent
DEFAULT_PROFILES = HARNESS_DIR / "profiles.json"
DEFAULT_OUT_DIR = HARNESS_DIR / "results"
NETEM_SCRIPT = HARNESS_DIR / "netem_apply.sh"


def validate_profile(p: dict[str, Any], seen_ids: set[str]) -> None:
    pid = p.get("id")
    if not isinstance(pid, str) or not pid or any(c.isspace() for c in pid):
        raise ValueError(f"Invalid profile id: {pid!r}")
    if pid in seen_ids:
        raise ValueError(f"Duplicate profile id: {pid}")
    seen_ids.add(pid)

    for field in ("delay_ms", "jitter_ms", "rate_mbit"):
        val = p.get(field)
        if not isinstance(val, (int, float)) or val < 0:
            raise ValueError(f"Profile {pid}: {field} must be >= 0, got {val!r}")

    loss = p.get("loss_pct")
    if not isinstance(loss, (int, float)) or not (0.0 <= loss <= 100.0):
        raise ValueError(f"Profile {pid}: loss_pct must be in [0, 100], got {loss!r}")

    burst = p.get("burst_gemodel")
    if burst is not None:
        if not isinstance(burst, dict):
            raise ValueError(f"Profile {pid}: burst_gemodel must be an object or null")
        for k in ("p_pct", "r_pct", "one_minus_h_pct", "one_minus_k_pct"):
            v = burst.get(k)
            if not isinstance(v, (int, float)) or not (0.0 <= v <= 100.0):
                raise ValueError(f"Profile {pid}: burst_gemodel.{k} must be in [0, 100], got {v!r}")
        if loss > 0.0:
            raise ValueError(f"Profile {pid}: specify either loss_pct > 0 or burst_gemodel, not both")


def build_tc_command(iface: str, p: dict[str, Any]) -> list[str]:
    cmd = ["tc", "qdisc", "replace", "dev", iface, "root", "netem"]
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
        "bash",
        str(NETEM_SCRIPT),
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


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Ara weak-network benchmark matrix harness")
    parser.add_argument("--profiles", type=Path, default=DEFAULT_PROFILES, help="Path to profiles.json")
    parser.add_argument("--iface", default="lo", help="Linux network interface for tc/netem (default: lo)")
    parser.add_argument("--profile", action="append", dest="selected", help="Run only specific profile ID(s)")
    parser.add_argument("--out-dir", type=Path, default=DEFAULT_OUT_DIR, help="Root directory for run archives")
    parser.add_argument("--workload", default=None, help="Optional shell command to execute under each profile")
    parser.add_argument("--dry-run", action="store_true", help="Validate matrix and archive commands without invoking tc")
    args = parser.parse_args(argv)

    data = json.loads(args.profiles.read_text(encoding="utf-8"))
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

    if not args.dry_run and platform.system().lower() != "linux":
        print("Error: live tc/netem execution requires Linux. Use --dry-run on non-Linux hosts.", file=sys.stderr)
        return 2

    now = dt.datetime.now(dt.timezone.utc)
    run_id = now.strftime("%Y%m%dT%H%M%SZ") + ("-dryrun" if args.dry_run else "-live")
    run_dir = args.out_dir / run_id
    run_dir.mkdir(parents=True, exist_ok=True)

    results_summary: list[dict[str, Any]] = []
    overall_ok = True

    for prof in profiles:
        pid = prof["id"]
        pdir = run_dir / "profiles" / pid
        pdir.mkdir(parents=True, exist_ok=True)
        log_path = pdir / "harness.log"
        tc_cmd = build_tc_command(args.iface, prof)
        script_cmd = build_netem_script_args(args.iface, prof, args.dry_run)

        t0 = time.monotonic()
        log_lines = [
            f"profile={pid} category={prof.get('category')} mode={'dry-run' if args.dry_run else 'live'}",
            f"tc_command={' '.join(shlex.quote(x) for x in tc_cmd)}",
            f"script_command={' '.join(shlex.quote(x) for x in script_cmd)}",
        ]
        exit_code = 0
        workload_exit_code: int | None = None

        if args.dry_run:
            log_lines.append("status=DRY_RUN_VALIDATED (tc/netem and workload not executed)")
        else:
            apply_proc = subprocess.run(script_cmd, capture_output=True, text=True)
            log_lines.append(f"apply_exit={apply_proc.returncode}")
            if apply_proc.stdout:
                log_lines.append("apply_stdout:\n" + apply_proc.stdout.rstrip())
            if apply_proc.stderr:
                log_lines.append("apply_stderr:\n" + apply_proc.stderr.rstrip())
            exit_code = apply_proc.returncode

            try:
                if exit_code == 0 and args.workload:
                    wl_proc = subprocess.run(args.workload, shell=True, capture_output=True, text=True)
                    workload_exit_code = wl_proc.returncode
                    log_lines.append(f"workload_exit={wl_proc.returncode}")
                    if wl_proc.stdout:
                        log_lines.append("workload_stdout:\n" + wl_proc.stdout.rstrip())
                    if wl_proc.stderr:
                        log_lines.append("workload_stderr:\n" + wl_proc.stderr.rstrip())
                    if wl_proc.returncode != 0:
                        exit_code = wl_proc.returncode
            finally:
                clear_proc = subprocess.run(
                    ["bash", str(NETEM_SCRIPT), "clear", "--iface", args.iface],
                    capture_output=True,
                    text=True,
                )
                log_lines.append(f"clear_exit={clear_proc.returncode}")

        elapsed_ms = round((time.monotonic() - t0) * 1000.0, 2)
        log_path.write_text("\n".join(log_lines) + "\n", encoding="utf-8")

        result_doc = {
            "schema_version": 1,
            "run_id": run_id,
            "mode": "dry-run" if args.dry_run else "live",
            "profile": prof,
            "iface": args.iface,
            "tc_command": tc_cmd,
            "exit_code": exit_code,
            "workload_exit_code": workload_exit_code,
            "elapsed_ms": elapsed_ms,
            "log_file": str(log_path.relative_to(run_dir).as_posix()),
        }
        (pdir / "result.json").write_text(json.dumps(result_doc, indent=2) + "\n", encoding="utf-8")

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
        "iface": args.iface,
        "profiles_total": len(profiles),
        "status": "PASS" if overall_ok else "FAIL",
        "results": results_summary,
    }
    (run_dir / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")

    print(f"[ara-bench-harness] {manifest['status']} ({len(profiles)} profiles) -> {run_dir}")
    return 0 if overall_ok else 1


if __name__ == "__main__":
    raise SystemExit(main())

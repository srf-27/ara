#!/usr/bin/env python3
"""Run the rotated 3-seed x 7-profile x 4-arm = 84-row WSL2/Linux veth S2-2 matrix.

Must run as root on Linux inside an environment supporting `unshare --net --mount`.
Writes every raw arm log and `events-veth.jsonl` under --out-dir, then invokes
`evaluate_s2_2.py` to produce `eval-veth.json`.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
KERNEL_VETH = ROOT / "bench/proxy/c5_lab/kernel_veth.py"
EVALUATOR = ROOT / "bench/proxy/evaluate_s2_2.py"

SEEDS = (36053030, 36053031, 36053032)
PROFILES = ("zero", "loss5", "loss15", "loss25j5", "loss25", "burst20", "burst20exp")
ARMS = ("raw_cubic", "split_cubic", "raw_bbr", "split_bbr")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin", required=True, help="Path to release s2_2_c5 test binary")
    parser.add_argument("--out-dir", required=True, help="Output directory for raw logs and JSONL")
    parser.add_argument("--commit", default="unknown")
    parser.add_argument("--run-id", default="s2-2-veth-run1")
    parser.add_argument("--seeds", default=",".join(str(s) for s in SEEDS))
    parser.add_argument("--profiles", default=",".join(PROFILES))
    args = parser.parse_args(argv)

    binary = str(Path(args.bin).resolve(strict=True))
    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    lock_sha = hashlib.sha256((ROOT / "Cargo.lock").read_bytes()).hexdigest().upper()

    seeds = [int(s) for s in args.seeds.split(",") if s.strip()]
    profiles = [p.strip() for p in args.profiles.split(",") if p.strip()]
    jsonl_path = out_dir / "events-veth.jsonl"

    meta = {
        "kind": "meta",
        "plan_id": "s2-2-veth-v1",
        "env": "linux_veth",
        "commit": args.commit,
        "cargo_lock_sha256": lock_sha,
        "run_id": args.run_id,
    }
    with jsonl_path.open("w", encoding="utf-8") as jf:
        jf.write(json.dumps(meta, sort_keys=True) + "\n")
        jf.flush()
        total = 0
        for s_idx, seed in enumerate(seeds):
            rotated = list(ARMS[s_idx % len(ARMS) :]) + list(ARMS[: s_idx % len(ARMS)])
            for prof in profiles:
                for order, arm in enumerate(rotated):
                    mode = f"{prof}_{arm}"
                    log_path = out_dir / f"{seed}-{prof}-{arm}.log"
                    cmd = [
                        "unshare",
                        "--net",
                        "--mount",
                        "--propagation",
                        "private",
                        "--",
                        sys.executable,
                        "-I",
                        str(KERNEL_VETH),
                        binary,
                        mode,
                        "--seed",
                        str(seed),
                    ]
                    print(f"[{total + 1}] {mode} seed={seed} order={order}", flush=True)
                    proc = subprocess.run(
                        cmd,
                        cwd=str(ROOT),
                        stdout=subprocess.PIPE,
                        stderr=subprocess.STDOUT,
                        text=True,
                        encoding="utf-8",
                        errors="replace",
                        timeout=120,
                        check=False,
                    )
                    log_path.write_text(proc.stdout, encoding="utf-8")
                    arm_rec = None
                    for line in proc.stdout.splitlines():
                        if line.startswith("C5_VETH_ARM_JSON "):
                            arm_rec = json.loads(line[len("C5_VETH_ARM_JSON ") :])
                    if arm_rec is None:
                        arm_rec = {
                            "kind": "arm",
                            "arm_id": f"{seed}-1-{prof}-{arm}",
                            "env": "linux_veth",
                            "seed": seed,
                            "group": 1,
                            "profile": prof,
                            "arm": arm,
                            "run_order": order,
                            "status": "ABORTED",
                        }
                    else:
                        arm_rec["run_order"] = order
                    jf.write(json.dumps(arm_rec, sort_keys=True) + "\n")
                    jf.flush()
                    total += 1

    eval_out = out_dir / "eval-veth.json"
    ev_proc = subprocess.run(
        [sys.executable, "-B", str(EVALUATOR), str(jsonl_path)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        check=False,
    )
    eval_out.write_text(ev_proc.stdout, encoding="utf-8")
    print(f"Evaluated {total} arms -> {eval_out} (exit={ev_proc.returncode})", flush=True)
    if ev_proc.stderr:
        print(ev_proc.stderr, file=sys.stderr, flush=True)
    return ev_proc.returncode


if __name__ == "__main__":
    raise SystemExit(main())

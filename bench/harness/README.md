# Ara Weak-Network Benchmark Harness

Reproducible weak-network simulation skeleton for Gate 2+ benchmarks (`loss`, `jitter`, `rate-limit`, and Gilbert-Elliott `burst-loss`).

## Files
- `profiles.json`: Declarative weak-network profile matrix (aligned with Workplan Gate 2 targets).
- `netem_apply.sh`: Linux `tc qdisc ... netem` wrapper supporting `apply`, `clear`, `show`, and `--dry-run`.
- `run_matrix.py`: Matrix validator, executor, and raw JSON/log archiver.

## Dry-Run Verification (Windows & Linux)
```bash
python bench/harness/run_matrix.py --dry-run
```

## Live Linux Execution (requires `CAP_NET_ADMIN` / `sudo` and `iproute2`)
```bash
sudo python3 bench/harness/run_matrix.py --iface veth0 --workload "<benchmark-cmd>"
```

## Archive Layout
Each run writes an immutable directory under `bench/harness/results/<run_id>/` (gitignored):
```text
<run_id>/
├── manifest.json
└── profiles/
    └── <profile-id>/
        ├── result.json
        └── harness.log
```

## Windows Note
Live `tc/netem` shaping runs on Linux hosts / Linux netns / CI runners. On Windows developer machines, use `--dry-run` to validate matrix definitions and archive structure; local live shaping on Windows can be paired with WSL2 netns or Clumsy in Phase 2/7.

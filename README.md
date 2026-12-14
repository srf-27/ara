# Ara

Rust weak-network overlay networking, P2P file transfer, and low-privilege Tauri 2 desktop workspace.

## Toolchain Baseline
- **Rust**: `1.95.0` (`rust-toolchain.toml`, Edition `2024`, Cargo Resolver `3`; `1.100.0` verified in CI for forward compatibility)
- **Node.js / pnpm**: Node `22+`, `pnpm 8.11.0` (for `apps/ara-desktop`)
- **Python**: `3.10+` (standard library only, for `bench/harness/`)

## First-Time Build Order (Fresh Clone / New Worktree)

`ara-desktop` enables `tauri/custom-protocol` by default so compiled binaries embed production frontend assets (`apps/ara-desktop/dist/`) and run standalone without a local Vite dev server. On a fresh clone or new Git worktree, **build the frontend assets before running workspace-wide Cargo builds or tests**:

```bash
# 1) Install locked frontend dependencies and build apps/ara-desktop/dist/
pnpm --dir apps/ara-desktop install --frozen-lockfile
pnpm --dir apps/ara-desktop build

# 2) Build and test the full Rust workspace against locked dependencies
cargo +1.95.0 build --workspace --locked
cargo +1.95.0 test --workspace --locked
```

- **Pure-Rust crate development** (without building `ara-desktop`): target specific packages directly (e.g., `cargo +1.95.0 test --locked -p ara-proto -p ara-identity`) or pass `--workspace --exclude ara-desktop`.
- **Desktop HMR development** (against `http://localhost:1420`): run `pnpm --dir apps/ara-desktop dev` and build `ara-desktop` with `cargo +1.95.0 run -p ara-desktop --no-default-features --locked`.

## Weak-Network Benchmark Harness
See [`bench/harness/README.md`](bench/harness/README.md) for topology, RTT calibration, and Linux / Windows reproduction instructions:

```bash
python -m unittest discover -s bench/harness -p "test_*.py" -v
python bench/harness/run_matrix.py --dry-run
```

## License
Dual-licensed under either [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.

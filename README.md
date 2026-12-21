# Ara

Ara 面向弱网组网和点对点文件传输。当前仓库含 Rust 库、实验台架、局部服务原型和 Tauri 2 桌面。生产链路尚未验收。下一版桌面目标为 [CPUI](https://cpui.io/zh-cn/guides/design/)，以下构建步骤适用于当前代码。

[双泳道进度](WORKPLAN-CHECKLIST.md) · [系统设计](docs/architecture/design.md) · [接口契约](docs/contracts/) · [验收标准](docs/architecture/acceptance.md) · [桌面迁移](docs/architecture/desktop-design-system.md)

## Toolchain Baseline
- **Rust**: `1.95.0` (`rust-toolchain.toml`, Edition `2024`, Cargo Resolver `3`; `1.100.0` verified in CI for forward compatibility)
- **Node.js / pnpm**: Node `22+`, `pnpm 8.11.0` (for `apps/ara-desktop`)
- **Python**: `3.10+` (standard library only for the offline checks below)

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

## Offline CI checks
After a native debug build, run `python -B bench/harness/check_workspace.py target/debug` (adjust the directory for a custom target or target triple). Linux and Windows CI check the locked build dependency tree, hash all five binaries and run the four CLI help paths. Desktop window checks and service readiness are separate.

The Linux job checks the benchmark harness, mixed-workload reports and control-plane safeguards without starting a live network or cluster. See [`bench/harness/README.md`](bench/harness/README.md) for topology and RTT calibration.

```bash
python -m unittest discover -s bench/harness -p "test_*.py" -v
python -m unittest discover -s bench/mixed -p "test_*.py" -v
python -m unittest discover -s deploy/control -p "test_*.py" -v
python bench/harness/run_matrix.py --dry-run
```

## License
Dual-licensed under either [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.

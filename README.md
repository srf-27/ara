# Ara

Ara 面向弱网组网和点对点文件传输。当前仓库含纯 Rust 库、实验台架、局部服务原型与原生 [CPUI](https://cpui.io/zh-cn/guides/design/) 桌面（`ara-desktop-cpui`，原 Tauri 2 基线已于 2026-12-23 移除）。生产链路尚未全部验收。

[双泳道进度](WORKPLAN-CHECKLIST.md) · [系统设计](docs/architecture/design.md) · [接口契约](docs/contracts/) · [验收标准](docs/architecture/acceptance.md) · [桌面设计](docs/architecture/desktop-design-system.md)

## Toolchain Baseline
- **Rust**: `1.95.0` minimum (`rust-toolchain.toml`, Edition `2024`, Cargo Resolver `3`; `1.100.0` verified in CI for forward compatibility)
- **Python**: `3.10+` (standard library only for the offline checks below)

## Build & Test

```bash
cargo +1.95.0 build --workspace --locked
cargo +1.95.0 test --workspace --locked
```

`ara-desktop-cpui` runs offline by default (`--offscreen-smoke` and `--stress-1024` verify headless rendering; `--daemon-pid <pid> --connect-live` attaches to `ara-client daemon`).

## Offline CI checks
After a native debug build, run `python -B bench/harness/check_workspace.py target/debug` (adjust the directory for a custom target or target triple). Linux and Windows CI check the locked build dependency tree, hash all five binaries (`ara-client`, `ara-control`, `ara-desktop-cpui`, `ara-relayd`, `ara-tcp-bridge`) and run all `--help` paths.

The Linux job checks the benchmark harness, mixed-workload reports and control-plane safeguards without starting a live network or cluster. See [`bench/harness/README.md`](bench/harness/README.md) for topology and RTT calibration.

```bash
python -m unittest discover -s bench/harness -p "test_*.py" -v
python -m unittest discover -s bench/mixed -p "test_*.py" -v
python -m unittest discover -s deploy/control -p "test_*.py" -v
python bench/harness/run_matrix.py --dry-run
```

## License
Dual-licensed under either [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.

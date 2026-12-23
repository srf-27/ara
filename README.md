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

`ara-desktop-cpui` runs offline by default and exposes an in-app `"启动本机服务并连接"` action (optional loopback `ara-control` URL). CLI flags include `--start-daemon`, `--verify-daemon-launch`, `--offscreen-smoke`, `--stress-1024`, and `--daemon-pid <pid> --connect-live`.

## Release Bundles & Software Verifiers

- Linux `.deb` (isolated build, extract, SHA-256, `--offscreen-smoke`, `--verify-daemon-launch`): `bash deploy/desktop/build_deb.sh <bin-dir> <out.deb>`
- Windows portable ZIP (isolated build, extract, SHA-256, `--offscreen-smoke`, `--verify-daemon-launch`; MSI/NSIS remain `NOT_EVALUATED` without WiX/NSIS/ISCC): `powershell -NoProfile -ExecutionPolicy Bypass -File deploy/desktop/build_windows_bundle.ps1 -ReleaseDir <bin-dir> -OutZip <out.zip>`
- Cross-process S7 software E2E (13 checks): `python3 deploy/verify_s7_software_e2e.py --release-dir <bin-dir>`
- Loopback S8 concurrency & slow-peer-isolation stress verifier (32 devices / 8 rooms, 32 UDP allocs, 16 concurrent bidirectional streams): `python3 deploy/verify_s8_software_stress.py --release-dir <bin-dir>`
- Isolated install/upgrade/incompatible-guard/rollback/uninstall check: `python3 deploy/desktop/verify_install_rollback.py --cpui-bin <cpui> --client-bin <client>`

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

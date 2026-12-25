# Ara

纯 Rust 覆盖网络（Overlay Networking）与点对点多流文件传输套件。

[![Rust 1.95.0](https://img.shields.io/badge/Rust-1.95.0%20%28Edition%202024%29-dea584?logo=rust)](rust-toolchain.toml)
[![Platforms](https://img.shields.io/badge/Platform-Windows%20%7C%20Linux-4c8bf5)](#安装与下载)
[![License](https://img.shields.io/badge/License-MIT%20%2F%20Apache--2.0-006e61)](LICENSE-MIT)

[在线演示页](https://srf-27.github.io/ara/) · [下载发行版](https://github.com/srf-27/ara/releases/latest) · [完整使用指南](docs/guide.md) · [系统架构](docs/architecture/design.md) · [接口契约](docs/contracts/)

<table>
  <tr>
    <td align="center" width="50%">
      <img src="docs/assets/04-file-transfer.png" alt="Ara 桌面深色主题" />
    </td>
    <td align="center" width="50%">
      <img src="docs/assets/preview-light.png" alt="Ara 桌面浅色主题" />
    </td>
  </tr>
</table>

## 特性

- **原生零 WebView 桌面**：基于 `eframe` + `egui`，低权限窗口运行，内置中/英热切换、浅/深主题、点击即复制、1,024+ 成员虚拟化列表。
- **桌面与 CLI 共享内核**：`ara-client daemon` 作为统一本机内核，桌面端与命令行免填 `--daemon-pid` 自动连接同一实例并实时同步。
- **弱网多路径与降级**：mTLS 1.3 QUIC 直连 → `ara-relayd` UDP 加密中继 → 跨区双中继 `R1 → R2` → `ara-tcp-bridge` TCP 443 透明桥接。
- **多流持久化文件传输（C6 v2）**：4–8 条 QUIC 并发流、断点续传、SHA-256 校验、默认拒绝（Fail-Closed）授权模型。
- **控制面集中通行密钥**：通行密钥仅由 `ara-control` 签发，支持生成 30 分钟限时 `.arakey` 下载链接，桌面端拖入即可连接。

## 安装与下载

从 [GitHub Releases](https://github.com/srf-27/ara/releases/latest) 下载对应平台包（统一版本号 `vX.Y.Z`）：

| 平台 | 文件 | 说明 |
| --- | --- | --- |
| Windows x86_64 | `ara-vX.Y.Z-windows-x86_64-setup.exe` | 安装器（默认当前用户免 UAC，支持加 `PATH` 与关联 `.arakey`） |
| Windows x86_64 | `ara-vX.Y.Z-windows-x86_64-portable.zip` | 绿色便携包（`ara-desktop.exe` + `ara-client.exe`） |
| Linux x86_64 | `ara-vX.Y.Z-linux-x86_64.tar.gz` | 客户端包（`ara-desktop` + `ara-client`） |
| Linux x86_64 | `ara-vX.Y.Z-server-linux-x86_64.tar.gz` | 服务端包（`ara-control` + `ara-relayd` + `ara-tcp-bridge`） |

## 快速开始

### 启动控制面（并生成 30 分钟通行密钥下载链接）

```bash
./ara-control \
  --tls-self-signed \
  --bind 0.0.0.0:8443 \
  --tls-san ctrl.example.com \
  --public-url https://ctrl.example.com:8443 \
  --bootstrap-passkey-file bootstrap.arakey
```

启动日志会输出 `download_url=...`（30 分钟有效），其他电脑直接下载 `.arakey` 文件后拖入 `ara-desktop` 或双击即可连接。

### 使用桌面端与共享 CLI

```bash
# 打开原生桌面（会自动发现已在运行的 ara-client daemon）
ara-desktop

# 命令行与桌面端共享同一内核，免填 --daemon-pid
ara-client status
ara-client ping <PEER_ID_OR_VIP>
ara-client netcheck
ara-client send <PEER_ID_OR_VIP> ./file.bin
```

## 源码构建

需要 Rust `1.95.0`（见 [`rust-toolchain.toml`](rust-toolchain.toml)），Linux 需安装 `pkg-config`。

```bash
cargo +1.95.0 build --workspace --release --locked
cargo +1.95.0 test --workspace --locked
```

更多部署、中继、TCP 443 桥接、隔离打包与回归验证说明请参阅 [完整使用指南（docs/guide.md）](docs/guide.md)。

## 文档

- [完整使用与部署指南](docs/guide.md)
- [系统设计](docs/architecture/design.md) · [接口契约 C1–C7](docs/contracts/) · [验收标准](docs/architecture/acceptance.md)
- [双泳道进度清单](WORKPLAN-CHECKLIST.md)
- [公网验证报告](docs/benchmarks/reports/vps-wan-verification.md) · [软件收敛报告](docs/benchmarks/reports/gate-3-4-convergence.md)

## 致谢

感谢 [egui / eframe](https://github.com/emilk/egui)、[Quinn](https://github.com/quinn-rs/quinn)、[Rustls](https://github.com/rustls/rustls)、[Tokio](https://tokio.rs/)、[smoltcp](https://github.com/smoltcp-rs/smoltcp)、[tun-rs](https://github.com/tun-rs/tun-rs)、[tray-icon](https://github.com/tauri-apps/tray-icon) 以及 [Tailscale](https://github.com/tailscale/tailscale) 等优秀开源项目带来的启发与底座支持。

## 许可证

本项目采用双许可证发布：[MIT License](LICENSE-MIT) / [Apache License 2.0](LICENSE-APACHE)。

<p align="right">
  <a href="README.md">English</a> | <strong>简体中文</strong>
</p>

<p align="center">
  <img src="docs/assets/ara-emblem.svg" width="76" height="76" alt="Ara">
</p>

<h1 align="center">Ara</h1>

<p align="center">
  面向弱网环境的纯 Rust 覆盖网络与点对点多流文件传输套件。
</p>

<p align="center">
  <a href="https://github.com/srf-27/ara/actions/workflows/ci.yml"><img src="https://github.com/srf-27/ara/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://github.com/srf-27/ara/releases/latest"><img src="https://img.shields.io/github/v/release/srf-27/ara" alt="Release"></a>
  <a href="LICENSE-MIT"><img src="https://img.shields.io/badge/License-MIT%20%2F%20Apache--2.0-006e61" alt="License"></a>
  <a href="https://srf-27.github.io/ara/"><img src="https://img.shields.io/badge/Live%20Demo-WebAssembly-38bdf8" alt="Live Demo"></a>
</p>

---

## 架构与在线演示

直接在浏览器中体验原生 `eframe + egui` 交互式工作台、演示终端、部署教程与版本更新日志：**[https://srf-27.github.io/ara/](https://srf-27.github.io/ara/)**

```text
  +-------------+      +------------+
  | ara-desktop |      | ara-client |
  | (egui 桌面) |      | (命令行工具)|
  +------+------+      +-----+------+
         |    本机 IPC       |
         +--------+----------+
                  v
         +-----------------+          +------------------+
         |   ara-client    +--------->|   ara-control    |
         |  共享本机守护进程 |  HTTPS   | 签名快照与通行密钥|
         +--------+--------+          +------------------+
                  |
                  +--> 1. 直连 mTLS 1.3 QUIC
                  +--> 2. UDP 加密中继 (ara-relayd)
                  +--> 3. 跨区双跳中继 (R1 -> R2)
                  +--> 4. TCP 443 透明桥接 (ara-tcp-bridge)
```

---

## 30 秒快速上手

### 1. 下载发行版

从 [GitHub Releases](https://github.com/srf-27/ara/releases/latest) 下载对应平台包：

| 平台 | 文件 | 说明 |
| --- | --- | --- |
| Windows x86_64 | `ara-vX.Y.Z-windows-x86_64-setup.exe` | 当前用户安装器（默认免 UAC，可选加入 `PATH`，内置官方签名 Wintun `0.14.1`） |
| Linux x86_64 | `ara-vX.Y.Z-linux-x86_64.tar.gz` | 客户端包（`ara-desktop` + `ara-client`，要求 `glibc >= 2.35`） |
| Linux x86_64 | `ara-vX.Y.Z-server-linux-x86_64.tar.gz` | 服务端 GNU 包（`ara-control` + `ara-relayd` + `ara-tcp-bridge`，要求 `glibc >= 2.35`） |
| Linux x86_64 musl | `ara-vX.Y.Z-server-linux-x86_64-musl.tar.gz` | 服务端静态 musl 包（无 glibc 依赖） |
| Linux ARM64 musl | `ara-vX.Y.Z-server-linux-aarch64-musl.tar.gz` | 服务端 ARM64 静态 musl 包（无 glibc 依赖） |

### 2. 使用单行通行密钥接入（`arakey1_...`）

向服务端管理员获取单行 `arakey1_...` 通行密钥。桌面端与 CLI 均不会将通行密钥写入磁盘文件。

管理员也可用 `ara-control passkey create --credential-only` 签发不含服务器信息的 44 字符 128 位 `arakey-auth-...` 凭证。请另行获取 HTTPS 服务器地址和可信的签发方公钥标识，在桌面端设置中填写，或在命令行中同时指定 `--control-url`、`--authority-peer-id` 和 `--auth-key-stdin`。

**桌面端**

启动 `ara-desktop`，在启动页输入框粘贴单行 `arakey1_...` 并点击 **密钥连接**。

**命令行（无头环境或与桌面端共享内核）**

```bash
# 通过 stdin 传入密钥，避免出现在命令参数或磁盘文件中
printf '%s\n' "$ARA_PASSKEY" | ara-client up --auth-key-stdin

# 自动发现本机共享守护进程（免填 PID）
ara-client status
ara-client ping "$PEER_ID_OR_VIP"
ara-client send "$PEER_ID_OR_VIP" ./file.bin --wait
# 支持一次发送多个具体文件（不支持发送文件夹）：
ara-client send "$PEER_ID_OR_VIP" ./a.bin ./b.bin --wait
```

---

## 核心能力与组件速览

| 二进制 | 角色 | 核心能力 |
| --- | --- | --- |
| `ara-desktop` | 原生桌面客户端 | 零 WebView `eframe + egui`，中/英热切换，深浅主题，点击即复制，免证书 Windows 按应用分流（`LanOnly` / `PreferExit` / `StrictExit`）与可选出口节点，多网卡直连 UDP 与禁用 Wintun 安全回退，退出 UI 即停共享内核，Ed25519 签名自更新，1,024+ 成员虚拟化列表 |
| `ara-client` | 共享守护进程与 CLI | 桌面与命令行共享同一本机 IPC 内核，支持 `status`、`ping`、`netcheck`、`transfers`、`file-grant`、`lan-discovery`、`app-routes`（Windows `LanOnly`/`PreferExit`/`StrictExit` 及 Linux `cgroup v2 + nftables` `LanOnly`/`StrictExit` 含 `postrouting` SNAT；`PreferExit` 仅 Windows 支持）、`update`、无头 `--allow-exit` VPS 出口节点、瞬时 UDP 异常与出口重连自动恢复及断点续传 SHA-256 单/多文件传输（拒绝文件夹传输） |
| `ara-control` | 控制面服务 | 内置 SQLite WAL 持久化（免外部数据库），设备注册、6 位房间码、Ed25519 签名快照、文件 ACL、单行 `arakey1_...` / `arakey-auth-...` 通行密钥签发，`device list/revoke` 联动撤销 |
| `ara-relayd` | UDP 加密中继 | 动态分配转发，支持跨区双跳（`R1 -> R2`） |
| `ara-tcp-bridge` | TCP 443 透明桥 | 面向封锁 UDP/QUIC 网络的配对字节桥（不终止业务 TLS） |

---

## 自建服务端（简要入口）

启动 HTTPS 控制面并将一次性引导通行密钥写入属主只读文件：

```bash
export ARA_CONTROL_DB_PATH="/var/lib/ara/control.db"
export ARA_CONTROL_AUTHORITY_SEED_HEX="<64-hex>"
export ARA_CONTROL_HMAC_SECRET_HEX="<different-64-hex>"
export ARA_CONTROL_ADMIN_TOKEN="<random-admin-token>"
export ARA_CONTROL_METRICS_TOKEN="<different-random-token>"
./ara-control \
  --tls-self-signed \
  --bind 0.0.0.0:8443 \
  --tls-san ctrl.example.com \
  --public-url https://ctrl.example.com:8443 \
  --bootstrap-passkey-file /etc/ara/bootstrap.arakey
```

在本机回环或 SSH 隧道下按需签发单行 `arakey1_...` 密钥，并启动动态 UDP 中继：

先替换配置占位符，持久保存种子、HMAC 密钥及两个独立随机令牌。管理终端须使用相同的 ARA_CONTROL_ADMIN_TOKEN，并将可信启动日志中的 authority_peer_id 设为 ARA_AUTHORITY_PEER_ID。撤销时将 KEY_ID 设为列表中的密钥编号。

```bash
./ara-control passkey create \
  --control-url https://127.0.0.1:8443 \
  --authority-peer-id "$ARA_AUTHORITY_PEER_ID" \
  --once
./ara-control passkey list --control-url https://127.0.0.1:8443 --authority-peer-id "$ARA_AUTHORITY_PEER_ID"
# ./ara-control passkey revoke --control-url https://127.0.0.1:8443 --authority-peer-id "$ARA_AUTHORITY_PEER_ID" --key-id "$KEY_ID"
./ara-control device list --control-url https://127.0.0.1:8443 --authority-peer-id "$ARA_AUTHORITY_PEER_ID"
# ./ara-control device revoke --control-url https://127.0.0.1:8443 --authority-peer-id "$ARA_AUTHORITY_PEER_ID" --peer-id "$PEER_ID"

./ara-relayd --dynamic \
  --bind 0.0.0.0:51820 \
  --control-bind 127.0.0.1:19001 \
  --admin-key-file /etc/ara/relay-admin.key
```

单节点 Linux Docker 部署、内置 SQLite WAL 热备份、无头 VPS 出口节点（`ara-client daemon --allow-exit`）、跨区双跳中继、TCP 443 桥接、Windows 与 Linux（`cgroup v2 + nftables`）按应用出口分流、受控每房间局域网发现、Ed25519 签名自更新以及源码构建（`Rust 1.95.0`）请参阅 **[docs/guide.md](docs/guide.md)**。

---

## 致谢

感谢 [egui / eframe](https://github.com/emilk/egui)、[Quinn](https://github.com/quinn-rs/quinn)、[Rustls](https://github.com/rustls/rustls)、[Tokio](https://tokio.rs/)、[smoltcp](https://github.com/smoltcp-rs/smoltcp)、[tun-rs](https://github.com/tun-rs/tun-rs)、[tray-icon](https://github.com/tauri-apps/tray-icon) 以及 [Tailscale](https://github.com/tailscale/tailscale) 等开源项目带来的启发与支持。

## 许可证

本项目采用双许可证发布：[MIT License](LICENSE-MIT) / [Apache License 2.0](LICENSE-APACHE)。

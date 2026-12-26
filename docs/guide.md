# Ara 完整使用、部署与测试指南

本指南承接主 `README.md` 中的详细流程，涵盖桌面端与共享 `ara-client` 内核协同、公网 HTTPS 控制面与 30 分钟通行密钥下载链接、UDP 中继与 TCP 443 桥接部署、打包与验证脚本。

---

## 1. 组件职责

| 二进制 | 角色 | 运行方式 |
| --- | --- | --- |
| `ara-desktop` | 原生 `eframe + egui` 桌面客户端 | 双击/命令行启动，自动发现并连接同用户的共享 `ara-client daemon`；支持拖入或双击 `.arakey` 文件连接 |
| `ara-client` | 本机共享守护进程 + CLI 工具 | `daemon`、`up`、`status`、`ping`、`netcheck`、`send`、`file send/receive`、`snapshot`、`update` |
| `ara-control` | 控制面服务 | 设备注册、6 位房间码、Ed25519 签名快照、文件 ACL、**通行密钥签发与 30 分钟限时下载链接** |
| `ara-relayd` | UDP 加密中继 | `--dynamic` 动态分配模式（支持 `--region` / `--peer-region` 跨区双跳） |
| `ara-tcp-bridge` | TCP 443 透明字节桥 | `--paired` 一次性配对票据模式（不终止业务 TLS） |

---

## 2. 共享内核模式（Desktop ↔ CLI 自动同步）

从 `0.2.6` 起，`ara-desktop` 启动默认以**共享默认用户 IPC 端点**拉起或挂载 `ara-client daemon`：

- Windows：当前用户 SID 保护的默认命名管道（`\\.\pipe\ara-control-<SID>`）
- Linux：优先 `/run/ara/<uid>/control.sock`（若存在且为 `0700`），否则 `$XDG_STATE_HOME/ara/control.sock`（或 `~/.local/state/ara/control.sock`）

```bash
# 查看实时房间、节点、虚拟 IP 与网络状态（默认脱敏房间码；分享前可加 --redacted）
ara-client status
ara-client status --reveal
ara-client status --redacted

# 对指定节点发起真实端到端 RTT 探测
ara-client ping <PEER_ID_OR_VIP> --count 3

# 检测本机网卡、控制面 HTTPS 与中继反射地址（分享前可加 --redacted）
ara-client netcheck --control-url https://ctrl.example.com:8443

# 通过当前运行中的内核发送文件（可加 --wait 等待完成并检查退出码）
ara-client send <PEER_ID_OR_VIP> ./archive.zip --wait --timeout-secs 300
ara-client transfers
```

如需隔离多实例测试，仍可显式传入 `--daemon-pid`、`--pipe-name`、`--socket-path` 或 `--state-dir`。

---

## 3. 服务端部署与通行密钥（30 分钟限时下载链接）

通行密钥仅由 `ara-control` 生成，用于设备接入控制面服务器；客户端与桌面端不再提供房间通行密钥创建/管理界面。

### 3.1 启动公网 HTTPS `ara-control`

```bash
# 生产环境请设置持久化环境变量（未设置时使用临时内存态并打印警告）
export DATABASE_URL="postgres://..."
export ARA_CONTROL_AUTHORITY_SEED_HEX="<64-hex>"
export ARA_CONTROL_HMAC_SECRET_HEX="<64-hex>"

./ara-control \
  --tls-self-signed \
  --bind 0.0.0.0:8443 \
  --tls-san ctrl.example.com \
  --public-url https://ctrl.example.com:8443 \
  --bootstrap-passkey-file bootstrap.arakey \
  --relay-udp-endpoint <PUBLIC_IP>:51820 \
  --relay-control-addr 127.0.0.1:19001 \
  --relay-admin-key-file /path/to/admin.key
```

- 启动引导密钥默认 **24 小时有效、单次使用**（可用 `--bootstrap-passkey-ttl-secs` / `--bootstrap-passkey-permanent`、`--bootstrap-passkey-max-uses` / `--bootstrap-passkey-unlimited` 覆盖）。
- **默认不发布临时下载链接**，且**永远不会将下载 URL 或密钥写入日志**。如需发布 30 分钟一次性下载链接：追加 `--bootstrap-download-link-file /path/to/link.url`（非 TTY 下禁止仅传 `--bootstrap-download-link`）；如需允许多次下载：再追加 `--bootstrap-download-multi`。
- 下载接口返回 `Content-Disposition: attachment`、`Cache-Control: no-store, private`、`X-Content-Type-Options: nosniff`，且受限流保护；过期或无效令牌返回 `404`。

### 3.2 按需签发新通行密钥与下载链接

在服务器本机回环（或经 SSH 隧道转发）执行，直接对接 3.1 启动的 HTTPS 控制面：

```bash
./ara-control passkey create \
  --control-url https://127.0.0.1:8443 \
  --authority-peer-id <AUTHORITY_PEER_ID_HEX> \
  --label friend-pc \
  --ttl-secs 86400 \
  --once \
  --out friend.arakey \
  --download-link \
  --download-link-out friend.url
```

将 `friend.url` 中的链接发给对方，对方下载后直接拖入 `ara-desktop` 启动页（或 Windows 下双击 `.arakey` 文件）即可自动解析并连接。

### 3.3 启动 `ara-relayd` 与 `ara-tcp-bridge`

- 若启用 `--metrics-bind`，请优先绑定回环地址并通过 SSH 隧道访问（非回环地址会输出未鉴权警告）。
- `ara-control` 支持通过 `--relay-region` + `--peer-relay-{id,region,udp-endpoint,control-addr,admin-key-file}` 配置跨区双跳中继，并通过 `--tcp-bridge-{addr,ticket-key-file,boot-id}` 配置配对 TCP 443 降级桥接；客户端支持 `--tcp-bridge-addr` 与 `--force-tcp-relay`。

```bash
# 单节点动态 UDP 中继
./ara-relayd --dynamic \
  --bind 0.0.0.0:51820 \
  --control-bind 127.0.0.1:19001 \
  --admin-key-file /path/to/admin.key

# 跨区双跳入口节点示例（静态批准 R1 -> R2 区域对）
./ara-relayd --dynamic \
  --bind 0.0.0.0:51820 \
  --control-bind 127.0.0.1:19001 \
  --admin-key-file /path/to/admin.key \
  --region r1 \
  --peer-region r2=<R2_PUBLIC_IP>:51820

# TCP 443 透明字节桥（不终止端到端 TLS）
./ara-tcp-bridge --paired \
  --bind 0.0.0.0:443 \
  --ticket-key-file /path/to/ticket.key \
  --write-timeout-secs 3
```

---

## 4. 桌面端快捷键与交互

- **点击即复制**：房间码、本机编号/公钥、虚拟地址、节点 ID、公网映射地址、中继地址均为点击文本本身直接复制，不再附带多余按钮；整段日志与整份诊断报告保留动作按钮。
- **中 / 英热切换**：启动页、大厅与工作台顶栏提供 `中 / EN` 切换按钮（首次启动自动跟随系统语言），零重启即时刷新界面与 Windows 系统托盘菜单。
- **常用快捷键**：`Ctrl+,` 打开设置、`Ctrl+F` 搜索成员、`Ctrl+C` 复制房间码、`Enter` 打开成员详情、`Esc` 关闭浮层。

---

## 5. 发布与打包

仓库采用统一版本号 `vX.Y.Z`（定义于根 `Cargo.toml` `[workspace.package]`），推送 `v*` 标签或手动触发 Release 工作流后，生成唯一 GitHub Release 并附带：

- `ara-vX.Y.Z-windows-x86_64-setup.exe`（Inno Setup 安装器）
- `ara-vX.Y.Z-windows-x86_64-portable.zip`（Windows 客户端便携包）
- `ara-vX.Y.Z-linux-x86_64.tar.gz`（Linux 客户端包）
- `ara-vX.Y.Z-server-linux-x86_64.tar.gz`（Linux 服务端包）
- `SHA256SUMS.txt` 与统一 Ed25519 签名清单 `manifest.json`（自更新直接读取 `releases/latest/download/manifest.json`）
- Linux 发行包在 Ubuntu 22.04 上构建，最低运行库要求为 **`glibc >= 2.35`**（Ubuntu 22.04+ / Debian 12+ / RHEL 9+ / Alibaba Cloud Linux 3）。
- Release CI 密钥隔离：构建任务仅读取公开仓库变量 `vars.ARA_UPDATE_PUBLIC_KEY_HEX`，签名私钥 `secrets.ARA_RELEASE_SIGNING_KEY_HEX` 仅在最终 `publish` 的独立签名步骤中读取并校验公钥一致性。

### 本地打包命令

```powershell
# 生成 Windows 安装器（需安装 Inno Setup 6）
powershell -NoProfile -ExecutionPolicy Bypass -File deploy/installer/build_windows_installer.ps1 `
  -ReleaseDir target\release -OutDir dist -Version 0.2.6

# 生成 Windows 客户端便携包
powershell -NoProfile -ExecutionPolicy Bypass -File deploy/desktop/build_windows_bundle.ps1 `
  -ReleaseDir target\release -OutZip dist\ara-v0.2.6-windows-x86_64-portable.zip -Version 0.2.6 -ClientOnly
```

```bash
# 生成 Linux .deb 包
bash deploy/desktop/build_deb.sh target/release dist/ara-suite.deb
```

---

## 6. 校验与测试

```bash
# 构建桌面测试/演示二进制（含 /break-ui 极端数据切换器与 --offscreen-smoke）
cargo +1.95.0 build -p ara-desktop --features test-harness --target-dir target-harness --locked

# 离屏冒烟与启动闭环自检
./target-harness/debug/ara-desktop --offscreen-smoke
./target-harness/debug/ara-desktop --verify-daemon-launch

# 依赖树、安装/回滚、故障注入与发布脚本测试
python3 -B bench/harness/check_workspace.py target/debug
python3 -B deploy/desktop/verify_install_rollback.py \
  --desktop-bin target-harness/debug/ara-desktop \
  --client-bin target/debug/ara-client
python3 -m unittest discover -s deploy/release -p "test_*.py" -v
python3 -m unittest discover -s deploy/desktop -p "test_*.py" -v
python3 deploy/verify_s7_2_s8_1_fault_security.py \
  --release-dir target/debug \
  --desktop-bin target-harness/debug/ara-desktop
python3 deploy/verify_s8_software_stress.py --release-dir target/debug
```

---

## 7. 项目结构

```text
ara/
├── apps/
│   ├── ara-desktop/        # 原生 eframe+egui 桌面客户端
│   ├── ara-client/         # 共享本机守护进程 (daemon) 与 CLI 工具
│   ├── ara-control/        # 控制面、签名快照与 30m 通行密钥下载服务
│   ├── ara-relayd/         # UDP 加密中继与 TCP 443 透明桥
│   └── ara-web/            # eframe+egui WASM GitHub Pages 官网介绍页
├── crates/                 # ara-proto / identity / transport / core / platform / proxy / transfer / relay / update
├── deploy/                 # 安装器 (Inno Setup)、打包脚本、Release 检测与验证脚本
├── migrations/             # PostgreSQL 迁移脚本
└── docs/                   # 使用与部署指南
```

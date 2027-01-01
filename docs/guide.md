# Ara 完整使用、部署与测试指南

本指南承接主 `README.md` 中的详细流程，涵盖桌面端与共享 `ara-client` 内核协同、公网 HTTPS 控制面与单行 `arakey1_...` 通行密钥、UDP 中继与 TCP 443 桥接部署、打包与验证脚本。

---

## 1. 组件职责

| 二进制 | 角色 | 运行方式 |
| --- | --- | --- |
| `ara-desktop` | 原生 `eframe + egui` 桌面客户端 | 双击/命令行启动，自动发现并连接同用户的共享 `ara-client daemon`；粘贴单行 `arakey1_...` 通行密钥即可接入 |
| `ara-client` | 本机共享守护进程 + CLI 工具 | `daemon`、`up`、`status`、`ping`、`netcheck`、`send`、`file send/receive`、`transfers`、`app-routes`、`snapshot`、`update` |
| `ara-control` | 控制面服务 | 设备注册、6 位房间码、Ed25519 签名快照、文件 ACL、**单行 `arakey1_...` / `arakey-auth-...` 通行密钥签发**、`device list/revoke` 联动撤销 |
| `ara-relayd` | UDP 加密中继 | `--dynamic` 动态分配模式（支持 `--region` / `--peer-region` 跨区双跳） |
| `ara-tcp-bridge` | TCP 443 透明字节桥 | `--paired` 一次性配对票据模式（不终止业务 TLS） |

---

桌面端彻底退出或崩溃时会自动停止本机共享内核（隐藏到系统托盘或收起为迷你条时继续运行），重开桌面端后可重新启动并尝试恢复；若需脱离桌面端常驻，请通过无头 CLI（`ara-client daemon`）或 `systemd` 单独运行。隐藏窗口仍接收通知，设置可调提醒音量，文件名可点击复制。

发送失败后，可在原房间和当前内核会话中点“重试”。恢复操作会重新核对文件身份、摘要和权限，并沿用原任务编号。重新选择文件发送会创建独立任务。接收端须重新确认保存位置，恢复时应选择原目标。

需要将接入凭证与服务器信息分开时，给 `ara-control passkey create` 加 `--credential-only`。生成的 44 字符 128 位 `arakey-auth-…` 仅含随机密钥编号和凭证。客户端需另行提供 `--control-url` 和通过可信渠道取得的 `--authority-peer-id`，并用 `--auth-key-stdin` 读取。桌面端先在设置中填入这两项。次数与有效期以服务器为准。引导文件和默认签发继续使用 `arakey1_…`。

两端支持时，文件传输按需建立单独的 QUIC 连接，仍执行双向身份验证、房间绑定和文件授权。旧版本协商原有传输协议。

## 2. 共享内核模式（Desktop ↔ CLI 自动同步）

从 `0.2.6` 起，`ara-desktop` 启动默认以**共享默认用户 IPC 端点**拉起或挂载 `ara-client daemon`：

- Windows：当前用户 SID 保护的默认命名管道（`\\.\pipe\ara-control-<SID>`）
- Linux：优先 `/run/ara/<uid>/control.sock`（若存在且为 `0700`），否则 `$XDG_STATE_HOME/ara/control.sock`（或 `~/.local/state/ara/control.sock`）

将 ARA_AUTHORITY_PEER_ID 设为可信控制面启动日志中的 authority_peer_id，PEER_ID_OR_VIP 设为目标设备编号或虚拟地址。按应用分流支持 **免付费签名证书的 Windows 方案**：
- `LanOnly`（推荐）：仅降低 `ara0` IPv4 接口跃点，不劫持默认路由，不修改 DNS，游戏直接填虚拟 IP 即可联机。
- `PreferExit` / `StrictExit`：安装 `0.0.0.0/1` + `128.0.0.0/1` split-default 路由（仅覆盖 IPv4 默认路由与 IPv4 DNS，不接管或拦截 IPv6；如需严格隔离 IPv6 请在系统侧关闭 IPv6），按进程树（支持 `.exe` 与游戏目录）将选中程序 TCP/UDP 转发至已开启 `--allow-exit`（默认关闭）且经 `0x5A` 能力帧确认的出口节点，其余流量通过绑定物理网卡（`IP_UNICAST_IF` / `IPV6_UNICAST_IF`）的用户态代理直出，不向物理网卡残留 `/32` 旁路路由；支持 `0x59` Exit UDP 分片与 Full-Cone NAT，IPv4 ICMP Echo 直出放行；启用 `dns_via_exit` 时按目的端口 `53`（与 PID 无关）经出口转发 DNS，并在退出或 TUN 读取中断时自动撤销路由与 DNS 设置。手动禁用 Windows 虚拟网卡后，本次连接保持用户态模式。要恢复分流，请在桌面端重试 TUN、修复网络或重新入房。
- Windows 多网卡环境下，开启出口分流后，Ara 仍通过对端所在的直连 IPv4 网段发送 UDP 数据。多个网段重叠时优先选择前缀最长的网段，前缀等长时优先使用原来的上联网卡。
- 文件传输仅接受具体文件（支持多选，拒绝文件夹传输与符号链接/重解析点）；按应用分流仍可选择 `.exe` 或游戏目录。

Linux 需要 cgroup v2、ip、nft（兼容 `nftables <= 1.0.8` 及 `CONFIG_NFT_SOCKET=m`）和相应权限。仅跟踪目标用户所选程序（root/`sudo` 守护进程严格绑定 `SUDO_UID` 或显式目标 UID，不会跨用户匹配其他账户进程）；退出清理会遍历受管 cgroup 中仍存活的子进程并按父进程记录恢复原 cgroup；Linux 支持 `LanOnly`（仅房间网段走 `ara0`，公网直连）与 `StrictExit`（经 `postrouting` SNAT 改写 `ara0` 源地址并将选中程序的 TCP/UDP 经指定出口节点转发，要求内核具备 `nft_nat`）；`PreferExit` 仅 Windows 支持，Linux 会显式拒绝。Linux 下 `--dns-via-exit` 仅在 `StrictExit` 模式中将选中程序的直连/公网 UDP/TCP 53 端口查询经出口转发（不修改 `/etc/resolv.conf`，回环 stub 仍走回环豁免，内网 DNS 地址由出口 SSRF 规则拦截）。同一网络命名空间内 Linux 按程序路由使用独占锁，防止多实例互删规则。内核允许 fanotify 执行权限事件时在程序启动前附着（若附着失败仅告警并放行，避免阻塞程序启动），否则每 500 毫秒扫描运行中的程序，附着前已建立的连接不受约束。请查看应用结果，在附着后重建连接。关闭规则或退出房间时撤销本次设置。

```bash
# 查看实时房间、节点、虚拟 IP 与网络状态（默认脱敏房间码；--redacted 同步省略传输元数据）
ara-client status
ara-client status --reveal
ara-client status --redacted

# 对指定节点发起真实端到端 RTT 探测
ara-client ping "$PEER_ID_OR_VIP" --count 3

# 检测本机网卡、控制面 HTTPS 与中继反射地址（分享前可加 --redacted）
ara-client netcheck --control-url https://ctrl.example.com:8443 --authority-peer-id "$ARA_AUTHORITY_PEER_ID"

# 通过当前运行中的内核发送具体文件（支持多文件，拒绝文件夹；可加 --wait 等待完成并检查退出码）
ara-client send "$PEER_ID_OR_VIP" ./archive.zip --wait --timeout-secs 300
ara-client send "$PEER_ID_OR_VIP" ./part1.bin ./part2.bin --wait
ara-client transfers
ara-client accept "$TRANSFER_ID" /path/to/save --wait
ara-client decline "$TRANSFER_ID"

# 房主管理文件接收授权（默认拒绝；支持定时或成员期内授权、批量与撤销）
ara-client file-grant --all-current-members --allow --ttl-secs 3600
ara-client file-grant --self --allow --membership-lifetime
ara-client file-grant --peer "$PEER_ID_OR_VIP" --revoke

# 受控每房间 IPv4 UDP 局域网发现（默认关闭；退房/切换房间自动关闭；桌面端仅保存端口/mDNS 过滤偏好，不自动跨房间开启；需守护进程 IPC v3）
# 仅放行 Minecraft Java (224.0.2.60:4445) 与游戏广播 UDP 端口，限 20 pkt/s/src 及 64 KiB/s
ara-client lan-discovery --enable
ara-client lan-discovery --disable

# 按程序路由（无路径参数时关闭）
ara-client app-routes /absolute/path/to/app
```

如需隔离多实例测试，仍可显式传入 `--daemon-pid`、`--pipe-name`、`--socket-path` 或 `--state-dir`。

---

## 3. 服务端部署与通行密钥（单行 `arakey1_...`）

通行密钥仅由 `ara-control` 生成，用于设备接入控制面服务器；客户端与桌面端不再提供房间通行密钥创建/管理界面，且不再落盘密钥文件。

### 3.1 启动公网 HTTPS `ara-control`

在解压出的版本目录运行。先替换示例值，设置 PUBLIC_IP，准备可写的私有引导文件目录和中继管理密钥。`ara-control` 已内置 SQLite WAL 持久化（无需外部数据库或独立迁移文件），每个房间仅保留最近 8 份签名快照并由触发器防止版本回滚。从旧版本升级前请先备份数据库。控制端 /metrics 包括回环均须带 Authorization: Bearer $ARA_CONTROL_METRICS_TOKEN。--room-idle-ttl-secs 默认 3600（设 0 可禁用），从最近签名快照的离线授权到期后计时。

使用预配置双向 TLS 并固定整张 DER 证书的部署，须在切换版本时同步更新证书。相同密钥、相同 SAN 在同一 90 天签发周期内生成相同证书。跨周期重新生成时须同步更新对端的 DER 固定值。常规接入密钥中的公钥标识不随证书轮换改变。

安装服务时将二进制放到 /usr/local/bin，服务端单元放到 /etc/systemd/system，环境文件 /etc/ara/服务名.env 设为 0600。为 ara-control、ara-relayd、ara-tcp-bridge 分别创建同名的无登录系统用户。服务需要读取的密钥文件分别由对应用户持有并设为 0600。中继管理密钥在两端使用相同内容。默认仅桥接单元允许绑定 443 等低端口。客户端单元放到 ~/.config/systemd/user，环境文件 ~/.config/ara/ara-client.env。使用 ARA_ARGS 传入非敏感参数，例如 `ARA_ARGS="--state-dir /home/ara/.local/state/ara --control-url https://ctrl.example.com:8443 --authority-peer-id 实际公钥"`（`ara-client daemon` 仅通过 `--auth-key-stdin` 接收接入密钥，不提供 `--auth-key-file`）。完成首次注册后再启用常驻服务，不保留引导参数或一次性密钥。用 `systemctl --user daemon-reload` 及 `systemctl --user enable --now ara-client` 启动。服务端用系统级 systemctl。--auto-update 要求可替换安装文件，控制端还需持久数据库。

```bash
# 内置 SQLite WAL 持久化（未设置时使用内存态并打印警告）
export ARA_CONTROL_DB_PATH="/var/lib/ara/control.db"
export ARA_CONTROL_AUTHORITY_SEED_HEX="<64-hex>"
export ARA_CONTROL_HMAC_SECRET_HEX="<64-hex>"

export ARA_CONTROL_ADMIN_TOKEN="<random-admin-token>"
export ARA_CONTROL_METRICS_TOKEN="<different-random-token>"
./ara-control \
  --tls-self-signed \
  --bind 0.0.0.0:8443 \
  --tls-san ctrl.example.com \
  --public-url https://ctrl.example.com:8443 \
  --bootstrap-passkey-file /etc/ara/bootstrap.arakey \
  --relay-udp-endpoint "$PUBLIC_IP":51820 \
  --relay-control-addr 127.0.0.1:19001 \
  --relay-admin-key-file /etc/ara/relay-admin.key
```

若要在 Linux VPS 上兼作房间出口节点，可额外以无头模式运行 `ara-client daemon --allow-exit`（默认关闭，仅放行公网地址，始终拦截 RFC1918/环回/云元数据）。

- 启动引导密钥默认 **24 小时有效、单次使用**（可用 `--bootstrap-passkey-ttl-secs` / `--bootstrap-passkey-permanent`、`--bootstrap-passkey-max-uses` / `--bootstrap-passkey-unlimited` 覆盖）。
- `--bootstrap-passkey-file` 仅向属主只读文件写入纯单行 `arakey1_...` 字符串，且**永远不会将密钥写入日志**；重启时若现有引导文件仍有效且策略一致则直接复用，不再重复生成密钥。若预先创建了 SQLite 数据库父目录，Unix 下必须由服务用户持有且权限为 `0700`（`ara-control` 不会修改已有父目录权限）。

### 3.2 按需签发新通行密钥

在服务器本机回环（或经 SSH 隧道转发）执行，直接输出单行 `arakey1_...` 字符串：

先替换配置占位符，持久保存种子、HMAC 密钥及两个独立随机令牌。管理终端须使用相同的 ARA_CONTROL_ADMIN_TOKEN，并将可信启动日志中的 authority_peer_id 设为 ARA_AUTHORITY_PEER_ID。撤销时将 KEY_ID 设为列表中的密钥编号。

```bash
./ara-control passkey create \
  --control-url https://127.0.0.1:8443 \
  --authority-peer-id "$ARA_AUTHORITY_PEER_ID" \
  --label friend-pc \
  --ttl-secs 86400 \
  --once
./ara-control passkey list --control-url https://127.0.0.1:8443 --authority-peer-id "$ARA_AUTHORITY_PEER_ID"
# ./ara-control passkey revoke --control-url https://127.0.0.1:8443 --authority-peer-id "$ARA_AUTHORITY_PEER_ID" --key-id "$KEY_ID"
# 核对并撤销设备（未追踪兑换记录含 0008 前旧库及修复前已注册设备重复兑换；--legacy-untracked 筛选无任何密钥来源记录的设备）
./ara-control device list --control-url https://127.0.0.1:8443 --authority-peer-id "$ARA_AUTHORITY_PEER_ID"
./ara-control device list --legacy-untracked --control-url https://127.0.0.1:8443 --authority-peer-id "$ARA_AUTHORITY_PEER_ID"
# ./ara-control device revoke --control-url https://127.0.0.1:8443 --authority-peer-id "$ARA_AUTHORITY_PEER_ID" --peer-id "$PEER_ID"
```

将输出的单行 `arakey1_...` 发给对方：桌面端直接粘贴到启动页输入框连接；无头 CLI 通过标准输入管道传入（客户端与桌面端零密钥文件落盘）：

```bash
printf '%s\n' "$ARA_PASSKEY" | ara-client up --auth-key-stdin
```

亦支持环境变量 `ARA_AUTH_KEY` 或参数 `--auth-key <arakey1_...>`（但会提示优先使用 `--auth-key-stdin`）。

### 3.3 启动 `ara-relayd` 与 `ara-tcp-bridge`

- 若启用 `--metrics-bind`，请优先绑定回环地址并通过 SSH 隧道访问（非回环地址会输出未鉴权警告）。
- `ara-control` 支持通过 `--relay-region` + `--peer-relay-{id,region,udp-endpoint,control-addr,admin-key-file}` 配置跨区双跳中继，并通过 `--tcp-bridge-{addr,ticket-key-file,boot-id}` 配置配对 TCP 443 降级桥接；客户端支持 `--tcp-bridge-addr` 与 `--force-tcp-relay`。

```bash
# 单节点动态 UDP 中继
./ara-relayd --dynamic \
  --bind 0.0.0.0:51820 \
  --control-bind 127.0.0.1:19001 \
  --admin-key-file /etc/ara/relay-admin.key

# 跨区双跳入口节点示例（静态批准 R1 -> R2 区域对）
./ara-relayd --dynamic \
  --bind 0.0.0.0:51820 \
  --control-bind 127.0.0.1:19001 \
  --admin-key-file /etc/ara/relay-admin.key \
  --region r1 \
  --peer-region r2="$R2_PUBLIC_IP":51820

# TCP 443 透明字节桥（不终止端到端 TLS）
./ara-tcp-bridge --paired \
  --bind 0.0.0.0:443 \
  --ticket-key-file /etc/ara/ticket.key \
  --write-timeout-secs 3
```

---

## 4. 桌面端交互

- **点击即复制**：房间码、本机编号/公钥、虚拟地址、节点 ID、公网映射地址、中继地址均为点击文本本身直接复制，不再附带多余按钮；整段日志与整份诊断报告保留动作按钮。
- **中 / 英热切换**：启动页、大厅与工作台顶栏提供 `中 / EN` 切换按钮（首次启动自动跟随系统语言），零重启即时刷新界面与 Windows 系统托盘菜单。
- **UI 绑定生命周期**：彻底退出桌面端即自动停止本机共享内核，隐藏至系统托盘或收起迷你条时继续运行。
- **版本与更新提示**：设置页展示当前客户端版本号，遇到主版本升级时给出兼容性提示；「启动时自动检查更新」开关会持久化保存，关闭后桌面端启动及其拉起的 `ara-client daemon`（传 `--update-check-interval-secs 0`）均不再执行静默更新检查，但仍可手动点击检查。
- **后台更新检查参数范围**：`--update-check-interval-secs 0` 分别关闭 `ara-client daemon` 或 `ara-control` 的后台定期更新检查（不包含手动 `ara-client update check`）。
- **通知与接收队列**：托盘通知支持设置页调节提醒音量；文件接收采用 **180 秒确认窗口**与收发各自独立并发上限 **4** 的接收队列（独立于 300 秒已接受排队超时与 30 秒传输空闲超时；发送端确认等待自动覆盖确认窗口与排队窗口之和，对端为 v0.2.12 时仍受其 195 秒等待限制），桌面端两处文件选择器均支持多选并与拖拽共用 64 项有界发送队列。
- **Windows 虚拟网卡 (TUN) 与权限**：安装包交付固定版本与签名的官方 Wintun `0.14.1` `wintun.dll` 及许可证（`deploy/installer/fetch_wintun.ps1` 校验证书与 SHA-256），运行期仅从可执行文件同目录严格校验后加载。纯文件传输模式无需管理员权限；启用 L3 TUN 时按需引导管理员重启并展示实际状态与重试入口。

### 3.4 单机容器部署与防火墙端口

**从 v0.2.8 升级时请注意**，新控制端不会自动导入 PostgreSQL 数据。在原部署上用旧版脚本备份数据库，保留原数据卷、`.env` 和 `secrets/`。请在独立目录验证新部署，确认旧数据的处理方式后再切换。旧版 SQL 备份不能直接用作 SQLite 数据库。

单机自建可使用 `deploy/control/init-single-node.sh init` 与 `deploy/control/docker-compose.yml`（使用 `./data:/var/lib/ara` 绑定挂载内置 SQLite WAL，重复执行不覆盖已有密钥与数据库；公网暴露前将 `.env` 中的 `ARA_CONTROL_PUBLISH_BIND` 与 `ARA_RELAY_PUBLISH_BIND` 设为 `0.0.0.0`；支持 `backup <file.db>` 通过 `sqlite3 .backup` 做 WAL 安全在线备份）。`--room-idle-ttl-secs 0` 对整个 `ara-control` 服务禁用空闲房间回收（仍按完整快照租期 `issued_at + ttl + grace` 计算，不受临时文件授权缩短影响）。

将备份保存在仓库外。恢复时先停止服务，保留整个原 `data/` 目录以便回退。在空的 `data/` 中将快照恢复为 `control.db`，沿用原来的目录和文件属主、权限及配套密钥。启动后核对已有数据和写入功能，避免混入旧库的 `-wal` 或 `-shm` 文件。

| 端口 | 协议 | 暴露范围 | 用途 |
| --- | --- | --- | --- |
| `8443` | TCP | 公网或反代 | `ara-control` HTTPS API |
| `51820` | UDP | 公网 | `ara-relayd` 动态中继与直连打洞 |
| `443` | TCP | 公网 | `ara-tcp-bridge` 配对透明字节桥 |
| `19001` / `19002` | TCP | 仅本机回环 | 中继/TCP 桥控制口 |

---

## 5. 发布与打包

仓库采用统一版本号 `vX.Y.Z`（定义于根 `Cargo.toml` `[workspace.package]`），推送 `v*` 标签或手动触发 Release 工作流后，生成唯一 GitHub Release 并附带：

- `ara-vX.Y.Z-windows-x86_64-setup.exe`（Inno Setup 安装器）
- `ara-vX.Y.Z-linux-x86_64.tar.gz`（Linux 客户端包）
- `ara-vX.Y.Z-server-linux-x86_64.tar.gz`（Linux x86_64 服务端 GNU 包，CI 上限 `--max-glibc 2.35`，运行库要求 `glibc >= 2.35`：Ubuntu 22.04+ / Debian 12+ / RHEL 9+ / Alibaba Cloud Linux 3）
- `ara-vX.Y.Z-server-linux-x86_64-musl.tar.gz`（Linux x86_64 服务端静态 musl 包，无 glibc 依赖，适合较老或 musl 发行版）
- `ara-vX.Y.Z-server-linux-aarch64-musl.tar.gz`（Linux ARM64 服务端静态 musl 包，无 glibc 依赖；CI 构建产出，ARM64 物理实机待单独验收）
- 统一 Ed25519 签名清单 `manifest.json`（各包 SHA-256 由 GitHub Releases 原生显示；自更新按 OS/架构/ABI 精确匹配，不会跨 GNU/musl 下载）
- Release CI 密钥隔离：构建任务仅读取公开仓库变量 `vars.ARA_UPDATE_PUBLIC_KEY_HEX`，签名私钥 `secrets.ARA_RELEASE_SIGNING_KEY_HEX` 仅在最终 `publish` 的独立签名步骤中读取并校验公钥一致性。

Windows 仅发布 `setup.exe` 安装包，升级或卸载时 Inno Setup 会先停止 `ara-desktop.exe` 再停止 `ara-client.exe`。桌面端启动时自动检测或在使用页点击「检查更新」，经 `manifest.json` 验签后直接下载 `setup.exe` 静默升级并重启。Linux 包含相应的 systemd 单元。部署中继时，建议同步升级控制端和中继节点，旧节点不支持按原地址续租时会回退到更换路由句柄。

### 本地打包命令

```powershell
# 生成 Windows 安装器（需安装 Inno Setup 6）
powershell -NoProfile -ExecutionPolicy Bypass -File deploy/installer/build_windows_installer.ps1 `
  -ReleaseDir target\release -OutDir dist -Version 0.2.12 -FetchWintun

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
│   ├── ara-control/        # 控制面、签名快照与单行通行密钥签发服务
│   ├── ara-relayd/         # UDP 加密中继与 TCP 443 透明桥
│   └── ara-web/            # eframe+egui WASM GitHub Pages 官网介绍页
├── crates/                 # ara-proto / identity / transport / core / platform / proxy / transfer / relay / update
├── deploy/                 # 安装器 (Inno Setup)、单机 SQLite Docker 部署、打包与验证脚本
└── docs/                   # 使用与部署指南
```

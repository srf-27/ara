# Ara

**面向弱网环境的纯 Rust 覆盖网络（Overlay Networking）与点对点多流文件传输套件**

[![Rust 1.95.0](https://img.shields.io/badge/Rust-1.95.0%20%28Edition%202024%29-dea584?logo=rust)](rust-toolchain.toml)
[![Platforms](https://img.shields.io/badge/Platform-Windows%20%7C%20Linux-4c8bf5)](#快速开始)
[![License](https://img.shields.io/badge/License-MIT%20%2F%20Apache--2.0-006e61)](LICENSE-MIT)

[特性一览](#核心特性) · [运行架构](#运行架构) · [快速开始](#快速开始) · [详细使用流程](#详细使用流程) · [服务端与 CLI 用法](#服务端与-cli-用法) · [打包与测试](#打包与测试) · [项目结构](#项目结构与文档) · [致谢](#致谢)

<table>
  <tr>
    <td align="center" width="50%">
      <img src="docs/assets/04-file-transfer.png" alt="Ara 桌面深色主题：成员列表与文件传输面板" />
      <br />
      <sub><b>深色主题</b> · 房间成员多路径监控与底部多流文件传输面板</sub>
    </td>
    <td align="center" width="50%">
      <img src="docs/assets/preview-light.png" alt="Ara 桌面浅色主题：成员列表与文件传输面板" />
      <br />
      <sub><b>浅色主题</b> · 跟随系统外观或手动切换，原生 egui 紧凑单主视图</sub>
    </td>
  </tr>
</table>

---

## 项目简介

**Ara** 是一套使用纯 Rust 编写的弱网组网与点对点文件传输软件，包含原生桌面客户端、本机后台守护进程、签名控制面、UDP 加密中继以及 TCP 443 透明桥接服务。它专为高丢包、NAT 穿透受限甚至存在 UDP/QUIC 干扰的网络环境设计，在保证默认安全关闭（Fail-Closed）与最小权限隔离的前提下，提供低延迟房间组网与可断点续传的端到端加密文件传输。

> **当前项目状态说明**
> Ara 处于活跃工程收敛阶段，全仓 5 个可执行程序与 8 个核心库已完成跨进程软件端到端验证（Windows & Linux）及双 VPS 跨地域公网验证（详见 [公网验证报告](docs/benchmarks/reports/vps-wan-verification.md) 与 [软件收敛报告](docs/benchmarks/reports/gate-3-4-convergence.md)）。
>
> - **现已可实机运行**：纯 Rust 原生桌面（`ara-desktop`）↔ 本机后台服务（`ara-client daemon`）↔ 控制面（`ara-control`，支持回环明文或公网 HTTPS TLS 1.3 直连与 `ara-relayd` 动态中继编排）↔ 双向 mTLS 1.3 QUIC 点对点房间网格（直连失败自动回退 `ara-relayd` UDP 中继）与 C6 v2 多流文件传输；支持 Tailscale 风格通行密钥（`arakey1_...` 字符串与 `.arakey` 文件，桌面端支持直接拖入 `.arakey` 一键连接）、实时端到端 `ping` / `netcheck`、无头 CLI 与可选 L3 TUN。
> - **尚未全部闭环的边界**：自动跨区多跳中继、默认开启的系统 L3 TUN 全链路转发收敛及物理机/72 小时压测仍在按 [双泳道清单](WORKPLAN-CHECKLIST.md) 持续推进。

---

## 核心特性

- **纯 Rust 零 WebView 原生桌面（`ara-desktop`）**
  基于原生 [egui](https://www.egui.rs/) / `eframe`（OpenGL `glow` 后端）与 `egui_extras` 即时模式渲染，搭配 `rfd` 原生系统文件选择器，彻底移除 WebView/Node 运行时依赖；默认 `460×300` 紧凑启动窗口（登录后自适应大厅与 `1180×740` 工作台）、浅/深双主题，内置 1,024+ 成员虚拟化滚动列表（包名与二进制名 `ara-desktop` 为兼容打包与 CI 脚本而沿用）。
- **低权限窗口与本机后台进程隔离（C7 v1+v2 IPC）**
  桌面窗口以普通用户权限运行，默认离线不常驻后台；网络状态、密钥与文件任务全部由 `ara-client daemon` 独立持有。Windows 通过限定当前用户 SID DACL 与 `NO_WRITE_UP` 完整性标签的本机命名管道通信，Linux 通过 `0600` Unix 域套接字与 `SO_PEERCRED` / `pidfd` 双向鉴权。独立守护进程模式下关闭桌面窗口不会中断传输。
- **端到端加密与防回滚控制面（C1 / `ara-control`）**
  设备使用持久化 Ed25519 密钥对，成员之间通过 mTLS 1.3 QUIC（`ALPN ara-peer/2`）与会话上下文绑定建链；房间成员、文件 ACL 和目录均由控制面 Ed25519 签名快照发布，客户端强制维护单调版本下限防重放与防回滚。
- **多流持久化文件传输（C6 v2）**
  文件数据不经 TUN 隧道，而是使用独立授权的 4–8 条 QUIC 持久流并发传输；按 1 MiB 分块、64 KiB 分段，支持持久化位图断点续传、单次有效 OS 用户绑定授权句柄、全文件 SHA-256 校验与无覆盖原子发布。房间成员默认 `allow_files=false`，须由房主显式授权后方可传输。
- **多路径传输与弱网降级体系**
  支持 `直连 (Direct)`、`UDP 中继 (ara-relayd)`、`跨区双中继 (R1 → R2)` 与 `TCP 443 透明桥接 (ara-tcp-bridge)`，其中 UDP 中继采用非放大地址校验、逐跳 BLAKE3-128 重签与 128 位重放窗；TCP 443 桥接采用绑定 `boot_id` 的一次性配对票据，不终止端到端 TLS。
- **公网 HTTPS 与通行密钥直连（`0.2.0`）**
  `ara-control` 支持 `--tls-self-signed` 或 `--tls-cert` + `--tls-key` 直接终止 TLS 1.3 并编排 `ara-relayd`；支持限时/永久、单次/限次/无限次通行密钥（`arakey1_...` 字符串或 `.arakey` JSON 文件）。`ara-desktop` 支持将 `.arakey` 文件直接拖入窗口或粘贴字符串连接，内置房间通行密钥管理弹窗、节点 `Ping 测试` 与可选 `--enable-tun`（无管理员权限时自动降级为用户态模式）。

---

## 运行架构

Ara 采用**桌面与后台分离、控制面与数据面分离**的多进程架构：

```mermaid
flowchart LR
    subgraph Local["用户本机（普通用户权限）"]
        UI["ara-desktop<br/>原生 egui/eframe 桌面窗口"]
        CLI["ara-client file / snapshot<br/>无头 CLI 工具"]
        DAEMON["ara-client daemon<br/>本机守护进程<br/>(Ed25519 身份 · PeerMesh · C6 v2 文件)"]
        UI <-->|"C7 v1+v2 本机 IPC<br/>(Windows 命名管道 / Linux 0600 UDS)"| DAEMON
        CLI -.->|"C7 只读查询 / 独立 QUIC"| DAEMON
    end

    subgraph Control["控制面（本地或经 SSH 隧道接入）"]
        CTRL["ara-control<br/>设备登记 · 6 位房间码 · 文件 ACL<br/>Ed25519 签名快照 (内存 / PostgreSQL)"]
    end

    subgraph Network["P2P 与中继数据面"]
        PEER["对端 ara-client daemon"]
        RELAY["ara-relayd (--dynamic)<br/>UDP 加密中继 / R1 → R2 双跳"]
        BRIDGE["ara-tcp-bridge (--paired)<br/>TCP 443 透明字节桥接"]
    end

    DAEMON <-->|"HTTP (回环 / SSH 本地转发)<br/>签名快照 & 候选地址交换"| CTRL
    DAEMON <-->|"mTLS 1.3 QUIC (ALPN ara-peer/2)<br/>直连网格 & C6 v2 多流文件"| PEER
    DAEMON -.->|"UDP 受限 / NAT 穿透失败时中继"| RELAY
    RELAY -.-> PEER
    DAEMON -.->|"UDP / QUIC 被阻断时降级"| BRIDGE
    BRIDGE -.-> PEER
```

### 5 个可执行程序职责

| 二进制 | 角色 | 主要运行方式 |
| --- | --- | --- |
| `ara-desktop` | 纯 Rust 原生桌面前端 | 双击/命令行直接启动（默认离线），可在界面一键拉起同目录 `ara-client daemon`，或挂载外部已运行的守护进程 |
| `ara-client` | 本机守护进程与 CLI 工具 | `daemon`（承载 C7 IPC、控制面同步、P2P QUIC 网格与 C6 v2 传输）、`file send/receive`（无头多流文件传输）、`snapshot` / `snapshot-serve`、`tun observe` |
| `ara-control` | 控制面服务 | 提供设备注册、建房/入房、Ed25519 签名快照、候选交换与文件 ACL；默认内存模式监听回环，生产支持 PostgreSQL 持久化 |
| `ara-relayd` | UDP 加密中继 | `--dynamic` 生产动态分配模式（含 `--region` / `--peer-region` 跨区双跳）或静态回环 stdin 转发模式 |
| `ara-tcp-bridge` | TCP 443 透明字节桥 | `--paired` 一次性配对票据模式（不终止业务 TLS，适合绕过 UDP/QUIC 封锁）或 `--upstream` 固定上游转发 |

---

## 快速开始

### 环境要求

- **Rust**：`1.95.0`（见 [`rust-toolchain.toml`](rust-toolchain.toml)，Edition `2024`，Cargo Resolver `3`；CI 同时验证 `1.100.0` 前向兼容）
- **Linux 构建依赖**：`pkg-config`（Debian/Ubuntu）
- **Python**：`3.10+`（仅运行测试、校验脚本与基准台架时需要，零第三方库依赖）

### 源码构建

```bash
# 克隆仓库
git clone <repo-url> ara
cd ara

# 正式构建：全部 5 个发布版可执行文件（不含测试/演示入口，严格使用锁文件）
cargo +1.95.0 build --workspace --release --locked

# 测试/演示构建：为桌面端启用 test-harness（包含 --dev、--offscreen-smoke、--verify-daemon-launch、演示模式与 1,024 节点压测）
cargo +1.95.0 build -p ara-desktop --features test-harness --locked
```

构建完成后，5 个二进制文件位于 `target/release/`（Windows 带 `.exe` 后缀）：
- `ara-desktop`
- `ara-client`
- `ara-control`
- `ara-relayd`
- `ara-tcp-bridge`

> 如果仅做开发调试，可去掉 `--release` 构建至 `target/debug/`；在共享源码树的 Linux 原生环境（如 WSL2）建议追加 `--target-dir target/native-linux` 避免与 Windows 产物冲突。

### 两种最快体验方式

1. **本机快速启动（无需先配控制面）**：直接运行 `target/release/ara-desktop`（Windows 下双击不会弹出命令行窗口），点击主按钮 **「启动服务」** 即可自动拉起同目录下的 `ara-client daemon` 进入大厅界面；开发调试如需离线界面演练，可在启用 `test-harness` 特性后附加 `--dev`（`cargo +1.95.0 run --locked -p ara-desktop --features test-harness -- --dev`），正式 Release 构建严格隐藏「演示」与开发者入口。
2. **完整多端真实联机（推荐）**：先启动一个 `ara-control` 实例，再将各端桌面连接到该控制面即可真实建房、互连并传输文件，详见下方流程。

---

## 详细使用流程

以下以 **完整桌面联机与文件传输** 为例，演示从启动控制面到跨节点传文件的完整步骤。

### 准备：启动控制面（多端联机时需要）

- **本机双开 / 局域网联调**：在终端启动控制面（默认内存存储，仅监听回环地址；如需本地一次性明文测试接口，可显式设置 `ARA_CONTROL_MODE=isolated-development`）：
  ```bash
  ARA_CONTROL_MODE=isolated-development ./target/release/ara-control --bind 127.0.0.1:8080
  ```
  启动日志会输出 `authority_peer_id=<64位十六进制公钥>`，可用于在客户端钉扎控制面权威身份。
- **跨地域公网联机（经 SSH 本地隧道）**：在云服务器仅绑定 `127.0.0.1:8080` 运行 `ara-control`，各客户端先建立 SSH 端口转发，再使用 `http://127.0.0.1:8080` 连接：
  ```bash
  ssh -N -L 8080:127.0.0.1:8080 user@your-server
  ```

---

### 第 1 步：启动桌面应用（默认离线态）

运行 `ara-desktop`（确保同目录下存在对应的 `ara-client` 可执行文件）：

```bash
# Windows (PowerShell)
.\target\release\ara-desktop.exe

# Linux
./target/release/ara-desktop
```

应用默认以**离线态**打开（Windows 使用原生 GUI 子系统，双击启动与后台拉起守护进程均不弹控制台窗口），不会静默拉起后台服务：
- 如果需要连接刚刚启动的 `ara-control`，先点击右上角 `⋯ → 设置…`，展开底部 **「高级」** 填入控制面地址（例如 `http://127.0.0.1:8080`）。
- 随后点击主按钮 **「启动服务」**，桌面会自动校验并无窗口拉起同目录下的 `ara-client daemon` 建立本机加密管道连接。

> **命令行一步启动**：也可直接传入参数跳过手动填地址，在启动窗口时立即拉起并连接服务：
> ```bash
> ./target/release/ara-desktop --start-daemon --control-url http://127.0.0.1:8080
> ```

<p align="center">
  <img src="docs/assets/01-offline.png" alt="第 1 步：默认离线启动界面" width="720" />
  <br />
  <sub>图 1 · 默认离线启动界面，可一键启动本机服务（正式版不展示演示入口）</sub>
</p>

---

### 第 2 步：加入已有房间或创建新房间

本机服务就绪后，左下角状态指示点变为绿色 **「已连接」**，主区进入大厅视图：

- **加入房间**：在输入框输入房主提供的 **6 位房间码**（粘贴时会自动去除空白并将全角数字转为 ASCII 数字，保留前导零），回车或点击 **「加入」**。
- **创建新房间**：点击 **「创建新房间…」**，在弹出的居中模态框中输入房间名称并确认，控制面会签发新的房间快照并生成一次性 6 位房间码（仅保留在当前会话内存中，不写入磁盘或日志）。

<p align="center">
  <img src="docs/assets/02-lobby.png" alt="第 2 步：服务就绪，输入房间码加入或创建新房间" width="720" />
  <br />
  <sub>图 2 · 本机服务已连接，输入 6 位房间码加入或点击「创建新房间…」</sub>
</p>

---

### 第 3 步：查看房间成员与实时多路径质量

进入房间后，界面切换为主成员视图，无需切换多标签页即可掌握全部状态：

- **顶栏操作区**：左侧显示房间名（点击下拉可 **复制房间码** 或 **退出房间**）与 3+3 分组房间码（如 `072 491` + 一键复制图标，也可直接按 `Ctrl+C` 复制）；右侧提供实时成员搜索框（`Ctrl+F`），点击放大镜图标可按路径类型筛选，最右侧 `⋯` 为功能菜单。
- **虚拟化成员表**：点击表头可按成员、路径、延迟、抖动或丢包排序；支持 1,024+ 成员流畅滚动。路径列以颜色圆点区分 5 种真实连通状态：
  - 🟢 **直连**（mTLS 1.3 QUIC P2P 直连）
  - 🔵 **UDP 中继**（单跳 `ara-relayd` 加密中继）
  - 🟣 **双中继**（跨区 `R1 → R2` 静态批准区域对中继）
  - 🟠 **TCP 443 降级**（UDP 受阻时经 `ara-tcp-bridge` 透明降级）
  - ⚪ **离线**（指标统一显示 `—`）
  - 60 秒内发生路径切换的成员会显示 `↻` 标记，悬停可查看切换来源与时间。
- **成员右键菜单 & 连接质量**：在成员行点击右键（或键盘 `Shift+F10`）可执行 **发送文件…**、**允许 TA 向我发送文件**、查看 **连接详情…**（按 `Enter` 也可打开）或 **复制节点 ID**；点击底部状态栏右侧的 **`P99`** 数值可弹出最近 30 次延迟采样折线图与最近 5 条路径切换记录。

<p align="center">
  <img src="docs/assets/03-in-room.png" alt="第 3 步：房间主视图与成员多路径状态表" width="720" />
  <br />
  <sub>图 3 · 房间主视图：顶部房间码与搜索筛选、五类路径状态指示与底部实时 P99/出口状态栏</sub>
</p>

---

### 第 4 步：授权并执行点对点文件传输

Ara 采用默认拒绝（Fail-Closed）的文件访问控制，防止房间内未授权成员随意推送文件：

1. **开启文件授权**：由房主在成员表右键目标成员，勾选 **「允许 TA 向我发送文件」**（调用控制面签发含文件 ACL 的新版签名快照；互传需双方开启授权）。
2. **发起发送**：右键在线成员 → **「发送文件…」**，通过浏览或输入绝对路径选择本地文件确认发送。本机服务会签发单次有效的 OS 用户绑定授权句柄，并复用活跃的 mTLS 1.3 QUIC 会话建立 C6 v2 多流文件通道。
3. **接收与任务管理**：当存在活跃或待确认传输时，窗口底部会自动展开可拖曳调高、可折叠的 **「传输」** 面板：
   - **发送中 / 接收中**：显示方向箭头（`↑` / `↓`）、文件名、对端节点、进度条、已持久化字节 / 总大小及实时速率，支持 **暂停**、**继续** 与 **取消**（已落盘字节 > 0 的任务取消时会弹出二次确认防止误删）。
   - **待接受的传入文件**：自动展开面板并展示文件大小、**「拒绝」** 与主按钮 **「接受…」**；点击接受后选择保存路径（默认下载目录 + 原文件名），传输完成后自动执行全文件 SHA-256 核验并无覆盖原子发布。

<p align="center">
  <img src="docs/assets/04-file-transfer.png" alt="第 4 步：成员表与底部文件传输面板" width="720" />
  <br />
  <sub>图 4 · 底部传输面板同时展示活跃上传、已暂停下载与等待接受的传入文件</sub>
</p>

---

### 第 5 步：调整传输策略、外观与高级选项

按 `Ctrl+,` 或点击右上角 `⋯ → 设置…` 打开设置模态框，所有网络偏好修改会携带当前修订号即时以 CAS 方式提交给本机服务（多窗口并发修改时不会静默覆盖，而是展示字段差异供确认）：

- **连接模式**：`自动`（均衡）、`低延迟`（优先实时包按期到达）、`吞吐优先`（优先大文件与批量流量）。
- **传输开关**：**TCP 加速**（Split TCP 代理）、**双路冗余**（弱网实时小包双路复制，上行流量约翻倍）、**硬件卸载**（NIC Offload）。若因底层安全约束导致实际生效值与偏好不同，对应项下方会以橙色提示「当前实际：…」。
- **文件限速**：输入整数并选择 `KiB/s` 或 `MiB/s`（`0` 表示不限速），回车或失焦即生效。
- **外观与高级**：可切换 `跟随系统` / `浅色` / `深色` 主题；展开 **「高级」** 可修改下次启动服务生效的 **控制面地址**。

<p align="center">
  <img src="docs/assets/05-settings.png" alt="第 5 步：设置抽屉（连接模式、传输开关、限速与外观）" width="720" />
  <br />
  <sub>图 5 · 设置弹窗：连接模式、传输加速开关、限速、外观切换与高级控制面地址</sub>
</p>

---

### 第 6 步：网络修复、脱敏诊断与常用快捷键

在右上角 `⋯` 菜单中还内置了常用排障工具：
- **网络修复…**：仅核对并修复 Ara 自身持久化意图日志中记录的网络资源，不会越权修改宿主机无关路由。
- **导出诊断…**：先在弹窗中展示脱敏后的 JSON 摘要（不含房间码、私钥、文件授权令牌与本地绝对路径），确认后再保存导出。
- **断开服务**：平滑断开桌面与本机服务的 IPC 连接回到离线态。

| 快捷键 | 功能 |
| --- | --- |
| `Ctrl+,` | 打开设置弹窗 |
| `Ctrl+F` | 聚焦成员搜索框（房间内） |
| `Ctrl+C` | 复制当前房间码（焦点在房间区） |
| `↑` / `↓` / `PageUp` / `PageDown` / `Home` / `End` | 在成员表中移动选中行 |
| `Enter` | 打开选中成员的连接详情，或提交当前表单 |
| `Shift+F10` | 打开当前选中成员的操作菜单 |
| `Esc` | 关闭当前弹窗/浮层，或清空搜索筛选 |

---

## 服务端与 CLI 用法

除桌面一键托管外，Ara 的每个组件均可独立以命令行方式运行，适合服务器部署、无头设备与自动化脚本。

### 0. 公网 HTTPS 控制面、中继编排与通行密钥（Tailscale 风格 CLI）

```bash
# 公网 HTTPS 控制面（自签证书自动绑定 authority_peer_id，并导出引导注册密钥）
./target/release/ara-control \
  --tls-self-signed \
  --bind 0.0.0.0:8443 \
  --tls-san ctrl.example.com \
  --public-url https://ctrl.example.com:8443 \
  --bootstrap-passkey-file bootstrap.arakey \
  --relay-udp-endpoint <PUBLIC_IP>:51820 \
  --relay-control-addr 127.0.0.1:19001 \
  --relay-admin-key-file /path/to/admin.key

# 使用 CA/ACME 证书时替换为 --tls-cert cert.pem --tls-key key.pem
# 仅内网联调无密钥注册时可追加 --open-enrollment

# 一步连接（支持 --auth-key arakey1_... 或 --auth-key-file invite.arakey，可选 --enable-tun 无管理员时自动降级用户态）
./target/release/ara-client up --auth-key-file invite.arakey --delete-auth-key-file

# 房间通行密钥管理（房主权限：限时/永久、单次/限次/无限次、输出 token 或 .arakey 文件）
./target/release/ara-client passkey create --daemon-pid <PID> --label friend --ttl-secs 3600 --once --out invite.arakey
./target/release/ara-client passkey create --daemon-pid <PID> --label team --permanent --unlimited
./target/release/ara-client passkey list --daemon-pid <PID>
./target/release/ara-client passkey revoke <KEY_ID_16HEX> --daemon-pid <PID>
./target/release/ara-client passkey inspect invite.arakey

# 实时状态、端到端 Ping、网络探测与快捷发文件
./target/release/ara-client status --daemon-pid <PID>
./target/release/ara-client ping <PEER_ID_OR_VIP> --daemon-pid <PID> --count 3
./target/release/ara-client netcheck --control-url https://ctrl.example.com:8443 --authority-peer-id <64-hex>
./target/release/ara-client send <PEER_ID_OR_VIP> ./file.bin --daemon-pid <PID>
```

### 1. 独立守护进程模式（关闭窗口不断开传输）

先独立运行 `ara-client daemon`（Linux 需确保 `--state-dir` 权限为 `0700` 且非 root）：

```bash
# Linux
mkdir -m 0700 -p ~/.local/state/ara
./target/release/ara-client daemon \
  --state-dir ~/.local/state/ara \
  --control-url http://127.0.0.1:8080 \
  --display-name my-linux-box

# Windows (PowerShell)
.\target\release\ara-client.exe daemon `
  --state-dir "$env:LOCALAPPDATA\Ara\state" `
  --control-url http://127.0.0.1:8080 `
  --display-name my-win-pc
```

再用桌面客户端挂载该守护进程 PID（关闭窗口不会停止后台服务）：

```bash
# 完整读写与实时订阅模式
./target/release/ara-desktop --daemon-pid <DAEMON_PID> --connect-live

# 只读快照查看模式（不开放任何写操作）
./target/release/ara-desktop --daemon-pid <DAEMON_PID>

# 命令行单次查询快照
./target/release/ara-client snapshot --daemon-pid <DAEMON_PID>
```

> 正式构建与测试构建分离：默认构建的 `ara-desktop` 为纯净正式版，不包含 `--dev`、`--verify-daemon-launch`、`--offscreen-smoke` 及界面中的演示/压测控件；仅在显式开启 `--features test-harness` 编译时才启用上述测试与演示能力。

### 2. 控制面服务（`ara-control`）

- **本地内存开发/单机模式**（默认仅允许回环监听，拒绝裸露非回环明文端口）：
  ```bash
  ./target/release/ara-control --bind 127.0.0.1:8080 --region region-a
  ```
- **PostgreSQL 持久化模式**（启动自动执行 `migrations/` 迁移；可选 `--migrate-only` 仅建表）：
  ```bash
  export DATABASE_URL="postgres://ara:<password>@127.0.0.1:5432/ara"
  export ARA_CONTROL_AUTHORITY_SEED_HEX="<64-hex-32-byte-seed>"
  export ARA_CONTROL_HMAC_SECRET_HEX="<64-hex-32-byte-secret>"
  ./target/release/ara-control --bind 127.0.0.1:8080 --region region-a
  ```
  健康检查与指标端点：`GET /healthz`、`GET /readyz`、`GET /metrics`（Prometheus）。多域高可用编排模板（Patroni + HAProxy）见 [`deploy/control/`](deploy/control/)。

### 3. UDP 加密中继（`ara-relayd`）与跨区双跳

准备一个仅含 64 位十六进制密钥的 `0600` 文件 `admin.key` 后启动动态模式：

```bash
# 单节点动态 UDP 中继（控制面管理端口仅绑定回环）
./target/release/ara-relayd --dynamic \
  --bind 0.0.0.0:51820 \
  --control-bind 127.0.0.1:19001 \
  --admin-key-file /path/to/admin.key

# 跨区双跳入口节点示例（静态批准 R1 -> R2 区域对，禁止任意动态多跳）
./target/release/ara-relayd --dynamic \
  --bind 0.0.0.0:51820 \
  --control-bind 127.0.0.1:19001 \
  --admin-key-file /path/to/admin.key \
  --region r1 \
  --peer-region r2=<R2_PUBLIC_IP>:51820
```

### 4. TCP 443 透明字节桥（`ara-tcp-bridge`）

当家宽或企业网阻断 UDP / QUIC 时，可部署独立进程的 TCP 443 透明桥接（不终止端到端 TLS，使用一次性配对票据）：

```bash
# 配对票据模式（推荐，防止开放代理）
./target/release/ara-tcp-bridge --paired \
  --bind 0.0.0.0:443 \
  --ticket-key-file /path/to/ticket.key \
  --write-timeout-secs 3
```

### 5. 无头 CLI 多流文件传输（`ara-client file`）

在无图形界面的 Linux/Windows 服务器间，可直接通过 mTLS 1.3 QUIC（4–8 条并发流）传输大文件，需提供双方设备密钥、证书、控制面签名快照及网络/会话标识：

```bash
# 接收端
./target/release/ara-client file receive \
  --bind 0.0.0.0:51820 \
  --dest /path/to/output.bin \
  --state-dir /path/to/transfer-state \
  --expected-size <BYTES> \
  --expected-sha256-hex <64-hex> \
  --key-file receiver.key --peer-cert-file sender.der --peer-id-file sender.id \
  --authority-id-file authority.id --snapshot-file snapshot.bin \
  --network-id-hex <32-hex> --session-id-hex <32-hex> --transfer-id 1 --lanes 4

# 发送端
./target/release/ara-client file send \
  --remote <RECEIVER_IP>:51820 \
  --source /path/to/input.bin \
  --display-name input.bin \
  --key-file sender.key --peer-cert-file receiver.der --peer-id-file receiver.id \
  --authority-id-file authority.id --snapshot-file snapshot.bin \
  --network-id-hex <32-hex> --session-id-hex <32-hex> --transfer-id 1 --lanes 4
```

### 6. 独立版本管理与自主更新（`update check|apply`）

`ara-control`、`ara-client`、`ara-desktop` 各自维护独立 SemVer 版本号，并在协议范围不冲突时允许跨版本互连。新版本发布后，各端可自动检查并拉取经 Ed25519 签名校验的更新：

```bash
# 手动检查与更新（ara-client / ara-control 同样支持 update check | apply）
./target/release/ara-client update check
./target/release/ara-client update apply
./target/release/ara-control update check
./target/release/ara-control update apply
```

### 7. Linux 隔离 TUN 观测（`ara-client tun observe`）

仅在显式隔离的 Linux 网络命名空间内运行（需设置 `ARA_TUN_LAB=isolated` 与私有 `/dev/net/tun`），用于验证 TUN 创建与路由删除自愈，不改动宿主机路由：

```bash
./target/release/ara-client tun observe --address 198.19.0.1/24 --packets 1 --repair-lab-route
```

---

## 打包与测试

### 单元测试与离屏自检

```bash
# 全工作区单元与集成测试
cargo +1.95.0 test --workspace --locked

# 构建桌面测试/演示二进制（与正式构建目录隔离）
cargo +1.95.0 build -p ara-desktop --features test-harness --target-dir target-harness --locked

# 桌面离屏冒烟测试（需 --features test-harness）
./target-harness/debug/ara-desktop --offscreen-smoke

# 桌面拉起同目录 Daemon 闭环自检（需 --features test-harness）
./target-harness/debug/ara-desktop --verify-daemon-launch
```

### 发布包构建（隔离校验，不修改宿主系统）

- **Linux `.deb`**：构建并校验 SHA-256；对启用 `test-harness` 的暂存目录可附加 `--verify-harness` 执行 `--offscreen-smoke` 与 `--verify-daemon-launch`
  ```bash
  bash deploy/desktop/build_deb.sh target/release dist/ara-suite.deb
  ```
- **Windows 便携 ZIP**：暂存、双端 SHA-256 校验；对启用 `test-harness` 的暂存目录可附加 `-VerifyHarness` 执行无头启动校验（MSI/NSIS 未纳入，需外部 WiX/NSIS 工具链）
  ```powershell
  powershell -NoProfile -ExecutionPolicy Bypass -File deploy/desktop/build_windows_bundle.ps1 `
    -ReleaseDir target\release -OutZip dist\ara-suite-windows-x86_64.zip
  ```

### 跨进程 E2E、故障注入与离线 CI 校验

```bash
# 14 项跨进程软件 E2E（覆盖 5 个二进制、双 Daemon P2P QUIC 网格与 C6 v2 文件 ACL/传输）
python3 deploy/verify_s7_software_e2e.py --release-dir target/release

# 7 项故障注入与安全/C7 v1 互通验证（控制面断联续航、撤权、畸形帧、防重放）
python3 deploy/verify_s7_2_s8_1_fault_security.py --release-dir target/release

# 回环并发与慢节点隔离压测（32 设备 / 8 房 / 32 UDP 分配 / 16 路双向并发流）
python3 deploy/verify_s8_software_stress.py --release-dir target/release

# 隔离安装 / 升级 / 不兼容阻止 / 回滚 / 卸载（保留用户数据）校验
python3 deploy/desktop/verify_install_rollback.py \
  --desktop-bin target/release/ara-desktop \
  --client-bin target/release/ara-client

# 离线依赖树、二进制哈希与基准台架单元测试（详见 bench/harness/README.md）
python3 -B bench/harness/check_workspace.py target/debug
python3 -m unittest discover -s bench/harness -p "test_*.py" -v
python3 -m unittest discover -s bench/mixed -p "test_*.py" -v
python3 -m unittest discover -s deploy/control -p "test_*.py" -v
python3 bench/harness/run_matrix.py --dry-run
```

---

## 项目结构与文档

```text
ara/
├── apps/
│   ├── ara-desktop/        # 纯 Rust 原生 egui/eframe 桌面客户端
│   ├── ara-client/         # 本机守护进程 (daemon)、无头文件 CLI 与 TUN 工具
│   ├── ara-control/        # 控制面服务 (设备/房间/签名快照/ACL/目录)
│   └── ara-relayd/         # UDP 加密中继 (ara-relayd) 与 TCP 443 透明桥 (ara-tcp-bridge)
├── crates/
│   ├── ara-proto/          # C1 线路帧、错误码、C6 文件协议与 C7 v1+v2 IPC 编码
│   ├── ara-identity/       # Ed25519 设备身份、TLS 证书绑定、BLAKE3 MAC 与快照验签
│   ├── ara-transport/      # QUIC (Quinn) / TLS 1.3 mTLS 传输与会话绑定
│   ├── ara-core/           # 多路径会话状态机、DRR/P0-P3 调度、分片重组、冗余与降级
│   ├── ara-platform/       # 跨平台 TUN / Wintun 抽象、路由协调器与意图日志
│   ├── ara-proxy/          # 基于 smoltcp 的 Split TCP 用户态分流代理
│   ├── ara-transfer/       # C6 v2 多流文件传输、公平信用调度与持久化位图发布
│   └── ara-relay/          # 中继分配表、重放窗、区域对转发与 TCP 桥接核心
├── deploy/                 # 打包脚本 (.deb / ZIP)、HA 模板、S7/S8/双 VPS 验证脚本
├── bench/                  # 弱网基准台架、混跑与各泳道评估器
├── migrations/             # ara-control PostgreSQL 数据库迁移脚本
└── docs/
    ├── architecture/       # 系统设计、路径调度、文件传输、桌面设计系统与验收标准
    ├── contracts/          # C1–C7 接口与线路契约
    ├── benchmarks/reports/ # 实测基准、公网验证与软件收敛报告
    └── assets/             # 文档与界面截图资源
```

### 核心参考文档

- [项目总进度与双泳道清单（WORKPLAN-CHECKLIST）](WORKPLAN-CHECKLIST.md)
- [系统设计（Design）](docs/architecture/design.md)
- [接口契约（C1–C7 Contracts）](docs/contracts/)
- [桌面设计与交互规范（CPUI）](docs/architecture/desktop-design-system.md)
- [验收标准（Acceptance）](docs/architecture/acceptance.md)
- [双 VPS 跨地域公网验证报告](docs/benchmarks/reports/vps-wan-verification.md)
- [Gate 3 / Gate 4 软件收敛报告](docs/benchmarks/reports/gate-3-4-convergence.md)
- [弱网基准台架说明](bench/harness/README.md)

---

## 致谢

Ara 的设计与实现得益于 Rust 社区众多优秀的开源基础库与公开网络协议标准：

- **界面与原生桌面**：[egui / eframe / egui_extras](https://github.com/emilk/egui)（纯 Rust 原生即时模式 GUI 框架）与 [rfd](https://github.com/PolyMeilex/rfd)（跨平台原生文件对话框）
- **传输、加密与协议栈**：[Quinn](https://github.com/quinn-rs/quinn)（QUIC 实现）、[Rustls](https://github.com/rustls/rustls)（TLS 1.3）、[Tokio](https://tokio.rs/)（异步运行时）、[ed25519-dalek](https://github.com/dalek-cryptography/curve25519-dalek)、[BLAKE3](https://github.com/BLAKE3-team/BLAKE3)、[rcgen](https://github.com/rustls/rcgen)、[Prost](https://github.com/tokio-rs/prost)、[smoltcp](https://github.com/smoltcp-rs/smoltcp)、[etherparse](https://github.com/JulianSchmid/etherparse)、[tun-rs](https://github.com/tun-rs/tun-rs) 与 [yamux](https://github.com/libp2p/rust-yamux)
- **服务端与工程基础设施**：[Axum](https://github.com/tokio-rs/axum)、[Tower](https://github.com/tower-rs/tower)、[SQLx](https://github.com/launchbadge/sqlx)、[governor](https://github.com/boinkor-net/governor)、[clap](https://github.com/clap-rs/clap)、[serde](https://serde.rs/)、[tracing](https://github.com/tokio-rs/tracing) 与 [metrics](https://github.com/metrics-rs/metrics)
- **开放标准**：IETF [RFC 9000](https://www.rfc-editor.org/rfc/rfc9000.html)（QUIC）、[RFC 9002](https://www.rfc-editor.org/rfc/rfc9002.html)（QUIC 丢包检测与拥塞控制）与 [RFC 9221](https://www.rfc-editor.org/rfc/rfc9221.html)（QUIC Unreliable Datagram Extension）

---

## 许可证

本项目采用双许可证发布，您可任选其一遵循：

- [MIT License](LICENSE-MIT)
- [Apache License, Version 2.0](LICENSE-APACHE)

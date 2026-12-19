# Ara 实施进度

本文件只做当前状态汇总与导航。目标与门槛以 [plan/workplan/06-phases.md](plan/workplan/06-phases.md)、[07-acceptance.md](plan/workplan/07-acceptance.md) 和 [docs/contracts/](docs/contracts/) 为准；数字与过程以链接报告和 `docs/benchmarks/raw/` 原始日志为准。

状态：**已验收**（正式门槛在规定环境通过）· **已实现，待验收** · **局部验证**（部分门槛或非规定环境通过）· **进行中** · **外部阻塞**（缺硬件/环境）· **未开始**。

## 1. 当前状态

- **阶段**：Phase 2（Gate 2 核心技术基准）。并行推进 S4-1、S5、S6。
- **已通过**：Gate 1（契约 + Mock 端到端）。S2-1 已验收。
  - 待核实：S0 和 S2-1 的交接文件最后状态是 `READY_FOR_REVIEW`，仓库里没找到独立审批记录。“已验收”沿用旧清单的判断。
- **未通过**：**Gate 2**。所有子项均未在规定硬件上完成正式验收。
- **核心阻塞**：
  1. 缺专用物理硬件：S2-3A 8 核 10 GbE、S2-4 双机物理 1 GbE、S2-2 物理网卡 80 ms 链路。
  2. S2-2 跨机 80 ms/100 Mbps 0% 校准（`limit=1000`、`ARA_WAN_GO_FILE`、默认 `adaptive=true`，见 [handoff §4.1.2](docs/benchmarks/reports/gate-2-handoff.md)）经实测复验：四臂已全部实现双向 `0` 丢包且 `echo_rtt` 均落入 `75–90 ms`，Split CUBIC/Split BBR 达 **`93.23 / 92.97 Mbps` PASS**，但 Raw CUBIC/Raw BBR 仍为 **`78.11 / 77.71 Mbps`**（< 85 Mbps，受公网 RTT 抖动与 2 vCPU KVM 定时开销影响），正式校准**仍未通过**；同版台架在 WSL2 `veth.rs` 下 0 丢包，3/4 PASS（`zero_raw_bbr` 85.08、`zero_split_cubic` 92.70、`zero_split_bbr` 92.73 Mbps，`zero_raw_cubic` 84.986 Mbps 差 0.014 Mbps）。正式门槛与生产代码均未改动。
- **下一步**：见 §3「下一步」。

## 2. 阶段总览

| 阶段 | 状态 | 已完成 | 剩余验收 | 证据 |
| --- | --- | --- | --- | --- |
| S0-1 / S0-2 | 已验收 | Rust 1.95.0 工作区（8 库 + 4 应用）、锁文件、CI、弱网台架、桌面壳 | — | [phase-0.1-0.3](docs/handoff/phase-0.1-0.3.md)、[phase-0.4-0.5](docs/handoff/phase-0.4-0.5.md) |
| S1-1 ~ S1-3 | 已验收（Gate 1） | 七份契约、身份与会话绑定、有界队列、传输控制、Mock 端到端 | — | [contracts](docs/contracts/)、[docs/handoff/](docs/handoff/) |
| S2-1 | 已验收 | Quinn 双向认证、路径切换、IPv6 分片回环。1,000 次切换热切 P95 77.14 ms，冷恢复 P95 463.46 ms，错误身份 2,336 次全拒 | — | [phase-2.1-2.2-2.4](docs/handoff/phase-2.1-2.2-2.4.md) |
| S2-2 | 局部验证 | 见 §3 | 跨机 80 ms 四臂 0% 校准；物理网卡复验 | [gate-2-veth](docs/benchmarks/reports/gate-2-veth.md)、[handoff §4.1](docs/benchmarks/reports/gate-2-handoff.md) |
| S2-3A | 外部阻塞 | 真实进程三套接字回环；生产 MAC 改为 keyed BLAKE3-128；云主机内存微基准 | 8 核 10 GbE：≥7 Gbps、≥100 万 PPS、MAC CPU ≤25% | [handoff §4.2](docs/benchmarks/reports/gate-2-handoff.md) |
| S2-3B | 局部验证 | WSL2 与两台阿里云 KVM 单机隔离 5 场景 10/10 PASS；跨机公网单出口 dual/file/step PASS | 跨机完整 5 场景（normal/weak/independent/shared/step）；物理双出口按需 | [p2-mixed](docs/benchmarks/reports/p2-mixed.md)、[s2-3b](docs/benchmarks/reports/s2-3b.md)、[handoff §4](docs/benchmarks/reports/gate-2-handoff.md) |
| S2-4 | 外部阻塞 | Linux TUN 隔离实测、Windows Wintun 两代生命周期 PASS；云主机 120 Mbps 预演；`OsTunDevice` 接收热路径优化 | 物理 1 GbE ≥850 Mbps，等吞吐 CPU 增幅 ≤15% | [p2-tun](docs/benchmarks/reports/p2-tun.md)、[handoff §4.3](docs/benchmarks/reports/gate-2-handoff.md) |
| S3-1 ~ S3-4 | 未开始（仅回环原型） | 本机认证 QUIC 承载 Linux 隔离 TUN ↔ Mock 对端 IPv4/UDP | 跨主机 Direct/Relay、NAT、完整 PeerSession、双路径调度与去重、按 SYN 分流、熔断与 TCP 443 回退 | [contract-03](docs/contracts/contract-03-session.md) |
| S4-1 | 局部验证 | 见 §4 | 生产多入口、首次入网、跨域数据面故障连续性、三物理域端到端 | [three-domain-acceptance](deploy/control/three-domain-acceptance.md) |
| S4-2 / S4-3 | 局部验证 | `ara-relay` Allocation(120 s)、无状态地址验证、Route(60 s)、`governor` 限流、256 MiB 待发硬预算/慢目标隔离、静态单跳双中继（`R1→R2` 零三次转发，`bj1`/`sh1` KVM 4/4 PASS）与独立 TCP 443 字节桥（`ara-tcp-bridge`，`bj1→sh1:443` 64 并发×2 轮 128/128 零错、单向 151.75 / 双向 303.50 Mbps、FD 10→10、RSS 1376→1392 kB 零泄漏） | `ara-relayd` 控制面分配协议接入、8 核 10 GbE 实机压测与长稳验收 | `crates/ara-relay/tests/s4_2_relay.rs`、`crates/ara-relay/tests/s4_3_relay.rs`、`apps/ara-relayd/tests/tcp_bridge.rs`、[handoff §4.4](docs/benchmarks/reports/gate-2-handoff.md) |
| S5-1 | 局部验证 | 见 §4 | 通用路由表、Windows、睡眠、换网、≤5 s 恢复 | [contract-04](docs/contracts/contract-04-platform.md) |
| S5-2 | 局部验证 | 见 §4 | 生产条带协商、条带崩溃恢复、C7 端到端授权签发、无 GUI CLI、广域性能 | [contract-06](docs/contracts/contract-06-transfer.md) |
| S6-1 | 已验收（Mock） | 桌面 Mock 界面、构建、交互测试 | 硬件 DPI、原生拖拽另验 | [apps/ara-desktop](apps/ara-desktop/README.md) |
| S6-2 / S6-3 | 进行中 | Linux/Windows 命名管道只读 GetSnapshot 客户端与 Tauri 未入网启动 | 生产 Daemon、入网后真实 UI、拖拽、通知、大列表、恢复 | [contract-07](docs/contracts/contract-07-ipc.md) |
| S7-1 / S7-2 | 未开始 | — | 边界设备与应用互通、多路径回退、桌面与 CLI 集成、故障恢复、候选版本 | — |
| S8-1 / S8-2 | 未开始 | — | 安全与协议验证、视觉与可访问性、容量与长稳、安装卸载、72 h 实测、发布签名 | — |

## 3. Gate 2 当前工作

### S2-2 分片 smoltcp / CUBIC-BBR / yamux

- **门槛**：80 ms/100 Mbps 下 0% 四臂（Raw/Split × CUBIC/BBR）均 ≥85 Mbps、Echo RTT 75–90 ms、双向 0 丢包；通过后，≥2 个种子跑 15%（Split BBR ≥40 Mbps 且 > Raw）、25% 与突发（≥20 Mbps 且 > Raw）；1,024 并发 Split 流无 OOM；yamux 32 流半关闭、超流保护、慢读背压。测试参数（`limit=1000`、45 s deadline、15 s 暖窗）不得改动。
- **已完成**：
  - 原生 veth/netem（单机仿真）：0% 四臂 4/4 PASS（85.40–92.82 Mbps）；15%/25%/burst20 多种子 Split BBR 全部达标且远高于 Raw。依赖自适应 ΔRTT 背压（`bench/proxy/c5_lab/bdp.rs`，属台架，不在生产 crate）。
  - 阿里云 `bj1 → sh1` 跨机公网 + `tc` 整形（单种子）：Split BBR 0%/15%/25%/burst20 = 93.47/57.15/49.76/48.69 Mbps，字节守恒；Raw BBR 有损时超时崩塌。
  - 1,024 流矩阵与 yamux 三项为回环测试（[bench/proxy/README.md](bench/proxy/README.md)、`crates/ara-transport/tests/s2_2_yamux.rs`）。
  - 跨机 80 ms 0% 根因诊断、台架收敛与宿主机复验（见 [handoff §4.1.1–4.1.2](docs/benchmarks/reports/gate-2-handoff.md)）：已在 `bench/proxy/c5_lab/{wire,wan}.rs` 落地实测速率锚定有界令牌桶（`MAX_BURST_BYTES=24,576 B`、轻度队列 0.975 温和回退、保留 `50 µs` 阈值）、`ARA_WAN_GO_FILE` 屏障、`tick=0` 窗口初始化与 Linux `SO_*BUFFORCE`（本地 `s2_2_c5` 65/65 PASS）。宿主机复验（`20261219-142727`）：WSL2 `veth.rs` 四臂全部 `tc_drop=0`（`zero_raw_bbr` 85.08 / `zero_split_cubic` 92.70 / `zero_split_bbr` 92.73 Mbps PASS，`zero_raw_cubic` 84.986 Mbps `BELOW_85`）；`bj1 → sh1` 正式 0% 四臂全部 `tc_drop=0` 且 `echo_rtt` 75.08–82.91 ms（`split_cubic` 93.23 / `split_bbr` 92.97 Mbps PASS，`raw_cubic` 78.11 / `raw_bbr` 77.71 Mbps FAIL）。
- **缺口**：跨机 0% `raw_*`（`adaptive=true`）与 WSL2 `zero_raw_cubic`（差 0.014 Mbps）仍未达 85 Mbps 正式校准门槛；跨机有损矩阵只有单种子；没有物理网卡直连结果。
- **历史**：2026-12-17 Windows 回环矩阵 15%/25% 均未达标，[gate-2.md](docs/benchmarks/reports/gate-2.md) 保留为历史，不代表当前结果。

### S2-3A 单跳 Relay

- 云主机数据（2 vCPU、无 `sha_ni`、`in_memory=true`、`hardware_gate=NOT_EVALUATED`）：1200 B `published_forward` 3.48 Gbps/核，64 B 2.17 Mpps/核，500k 路由 VmRSS 增量 156 MiB。这些是单核内存微基准，**不能外推**为 8 核 10 GbE 实链结果。
- 物理机就绪后按 [handoff §5.2](docs/benchmarks/reports/gate-2-handoff.md) 执行。

### S2-3B 混合流量

- 单机隔离复算（WSL2、bj1、sh1 各自）10/10 PASS。跨机公网单出口：dual ΔP99 +4.295 ms、file 100.01%、step 79.58 ms。
- 缺口：跨机公网尚未跑 `normal/weak/independent/shared`。`independent` 门槛 20 ms deadline 与 45 ms 对称 Relay 存在物理冲突，口径见 [p2-mixed](docs/benchmarks/reports/p2-mixed.md)，未经授权不得改口径。

### S2-4 TUN

- 云主机 120 Mbps 预演（`physical_gate=NOT_EVALUATED`）：零损坏、中断正常。物理机就绪后用 `docs/benchmarks/raw/run_vps_s24.ps1 -TargetMbps 950 -EnvLabel physical_1gbe`（本地未入库脚本）或按 [handoff §5.4](docs/benchmarks/reports/gate-2-handoff.md) 执行。

### 下一步（按价值与可执行性）

1. **S2-2 跨机有损矩阵补第二个种子 & S2-3B `bj1/sh1` 跨机补全 5 场景**（无需新硬件，正式门槛不变）。
2. **S4-2 / S4-3 `ara-relayd` 控制面分配协议接入**（或推进 S3 跨主机会话/路径）。
3. 物理硬件到位后执行 handoff §5 清单（S2-3A 8 核 10 GbE、S2-4 物理 1 GbE、S2-2 物理网卡直连复验）。

## 4. 并行工作（局部验证）

- **S4-1 控制面**：三物理域 Patroni 主库崩溃与分区自动升主，找回 573 笔已确认写入。本机证据：预配 C1/TLS 对端、持久高水位拒绝等版本重启；控制进程或容器停启期间，QUIC 文件流和 TUN/UDP 不中断（[local-continuity](deploy/control/local-continuity.md)、[fresh-control-floor](deploy/control/fresh-control-floor.md)）；双入口跟随同一已提交签名快照（需迁移 0004）。非开发模式 `/readyz` 仍返回 503。**不是**三物理域端到端验收。
- **S4-2 / S4-3 中继与字节桥**：`crates/ara-relay` 已落地 `RelayEngine`（无状态 HMAC-SHA256-128 地址挑战、120 s Allocation、60 s Route、未验证地址零转发、`governor` 按 IP 控制限流、28 B keyed BLAKE3-128 防重放转发）、`EgressScheduler`（256 MiB 全局待发硬预算 + 单目标隔离防阻塞）、`StaticRegionBridge`（受控静态 `R1→R2` 单跳跨区转发，硬拦截三次转发）与 `TcpBridgeServer`（不终止端到端 TLS、16–32 KiB 缓冲、2–5 s 写超时、有界并发与按 IP 限流），并新增独立进程 `apps/ara-relayd/src/bin/ara-tcp-bridge.rs`。阿里云实机验证（`20261219-140636`，见 [handoff §4.4](docs/benchmarks/reports/gate-2-handoff.md)）：`s4_3_relay` 在 `bj1`/`sh1` 均为 4/4 PASS；`ara-tcp-bridge`（`bj1 → sh1:443`，64 并发 × 2 轮 = 128 连接）0 错误、67.1 MiB 100% SHA-256 校验通过、单向 `151.75 Mbps` / 双向 `303.50 Mbps`、FD `10→10`、内存 `VmRSS 1376→峰值 VmHWM 6024→静置 1392 kB` 零泄漏。尚未接入 `ara-relayd` 控制面分配协议，也未做 8 核 10 GbE 或长稳验收。
- **S5-1 路由恢复**：恢复协调器与事件水位已合入。Linux 隔离固定路由删除后恢复用时 99.27 ms，不覆盖第三方路由。Windows IP Helper 只做了读表，未证明 Wintun 归属。
- **S5-2 文件传输**：Windows ↔ 同机 WSL2 断点续传（零授信等待、只补 19 B）、强杀重开、8 流夹具、C6 入站绑定 C1 身份与撤权均已验证。不包括断电和跨物理机。复测方法见 [bench/transfer/wsl_smoke.ps1](bench/transfer/wsl_smoke.ps1)。
- **S6-2**：Linux UDS 与 Windows Named Pipe（`\\.\pipe\ara-control-<USER_SID>`）只读 `GetSnapshot` IPC 客户端、前台只读快照服务（`ara-client snapshot-serve`）、Tauri `--daemon-pid` / `--start-readonly-daemon` 启动与子进程回收已验证；只覆盖未入网状态，仍缺生产 Daemon 与入网后真实 UI。

## 5. 仍有效的决策与已否决方案

| 类别 | 内容 | 证据 |
| --- | --- | --- |
| 决策 | 逐跳 Relay MAC 用 `blake3-keyed-128`（复用已锁 `blake3`）；`SESSION_BIND` 仍为 HMAC-SHA256-128 | [contract-01](docs/contracts/contract-01-wire.md) |
| 决策 | S2-2 台架采用无硬编码的自适应 ΔRTT 背压；`RawDelayBackpressure::pace` 最小休眠保持 50 µs（改成 1 ms 会引发 qdisc 突发丢包） | [gate-2-veth](docs/benchmarks/reports/gate-2-veth.md)、[handoff §6](docs/benchmarks/reports/gate-2-handoff.md) |
| 否决 | 隔离 BBR 候选：仍有丢包且低于 85 Mbps | [gate-2-quinn-ab](docs/benchmarks/reports/gate-2-quinn-ab.md) |
| 参照 | 纯 Linux TCP CUBIC 95.64 Mbps；直连 Quinn CUBIC 94.28 Mbps，但有丢包 | [native-tcp-control](docs/benchmarks/reports/gate-2-native-tcp-control.md)、[direct-quinn-cubic](docs/benchmarks/reports/gate-2-direct-quinn-cubic.md) |
| 否决 | 改代码让 S2-3B `independent` 通过：45 ms 对称 Relay 单向时延已超过 20 ms deadline | [handoff §6](docs/benchmarks/reports/gate-2-handoff.md) |
| 禁用 | `quinn-udp 0.6`、`aws-lc-rs`、`iroh`；`netstack-smoltcp` 只用作基准对照 | [AGENTS.md](AGENTS.md) |

## 6. 后续依赖

Gate 2 → S3（跨主机会话与路径）→ S4-2/S4-3（中继分配与跨区）→ S7（集成）→ S8（安全、长稳、发布）。S4-1、S5、S6 可并行，但它们的端到端验收依赖 S3 与生产 Daemon。

## 7. 索引

- 阶段与门槛：[plan/workplan/](plan/workplan/)
- 契约 C1–C7：[docs/contracts/](docs/contracts/)
- Gate 2 交接与硬件执行清单：[gate-2-handoff.md](docs/benchmarks/reports/gate-2-handoff.md)
- 实验报告：[docs/benchmarks/reports/](docs/benchmarks/reports/)；历史阶段交接：[docs/handoff/](docs/handoff/)
- 原始日志：`docs/benchmarks/raw/`（本地，已 gitignore）

# Ara 实施进度

截至 2026-12-18，Gate 1 的契约和 Mock 集成已落地。**Gate 2 未通过**。Linux 客户端已有[隔离 TUN 诊断](docs/benchmarks/reports/p2-tun.md)、固定实验路由恢复和[只读快照查询](docs/contracts/contract-07-ipc.md)。中继已有[固定对端回环 UDP 入口](apps/ara-relayd/README.md)。完整 Daemon 和公网监听仍待交付。

历史基线 [64ab47e 的 CI](https://github.com/srf-27/ara/actions/runs/50205363994) 三项通过。下列本机诊断与硬件门禁分别记录。

## 已交付

- [x] S0-1 / S0-2　Rust 1.95.0 工作区、8 个库、4 个应用、锁文件、CI、弱网台架和桌面壳。
- [x] S1-1 至 S1-3　[七份契约](docs/contracts/)、身份与会话绑定、有界队列、传输控制和 Mock 端到端测试。
- [x] S2-1　Quinn 双向认证、路径切换和 IPv6 分片回环。1,000 次切换，热切 P95 77.14 ms、P99 77.65 ms，冷恢复 P95 463.46 ms。IPv6 最小 MTU 333/333，拒绝 2,336 次错误身份，无错绑和重复交付。
- [x] S6-1　桌面 Mock 界面、构建和交互测试。IPC 进度见 S6-2，硬件 DPI 和原生拖拽另验。

## Gate 2

| 项目 | 已有实现与实测 | 剩余验收 |
| --- | --- | --- |
| S2-2 | [TCP 台架](bench/proxy/README.md)与[最新 Raw / Split 矩阵](docs/benchmarks/reports/gate-2.md)。软件路径 0% 校准 4/4；弱网 48 个测量臂中 22 个有效，15% 和 25% 全部 24 项比较均因至少一臂无效而无法判定。 | 同条件下 15% ≥40 Mbps、25% ≥20 Mbps 且优于 Raw。另有[真实 Linux TCP/TUN 的首组诊断配对](docs/benchmarks/reports/gate-2-linux-admission.md)：私有预配套接字、双向软件随机丢包 15%，Raw 0.044924 / Split 58.235333 Mbps。该组不是规范的非对称 netem。[双 veth 低载校准](bench/harness/calibrate_c5_native.py)另验 160 发、135 收、正向丢 25、反向丢 0、均值 RTT 79.350 ms，这是空载计数。[同一原生 veth 路径的 0% 吞吐校准](docs/benchmarks/reports/gate-2-veth.md)为 **0/4**：Raw CUBIC / Split CUBIC / Raw BBR / Split BBR 正向 qdisc 各丢 82 / 2,098 / 70 / 112,865 包，反向零丢；Split BBR 80.809382 Mbps 还低于 85 Mbps。有损矩阵未运行。 |
| S2-3A | 固定绑定的单跳 Relay 已由真实进程完成三套接字回环；源与目的地址族不匹配时在报告就绪前拒绝启动。 | 8 核、10 GbE 上 ≥7 Gbps 和 ≥100 万 PPS。 |
| S2-3B | [两台 Linux VM 的原始记录复算](docs/benchmarks/reports/p2-mixed.md)中，独立丢包副本臂最终各丢 1/360，20 ms 截止未达改善仅 17.86% / −33.80%，未达 70%。北京弱网单连接 P99 增量 59.512 ms，超过 30 ms。另一次[私有命名空间切换诊断](bench/relay/README.md)中，直连和认证中继各收到 180/180 包。 | 混合流量验收仍未通过。隔离切换使用两条独立 QUIC 连接，物理 WAN 另验。 |
| S2-4 | [Linux TUN 原生隔离实测](docs/benchmarks/reports/p2-tun.md)：两代设备重开成功；WSL2 和两台 Linux VM 各自的内核往返校验每样本 32,768 包。对照要求实际 offload 与请求一致且每队列均处理过包。 | Wintun、跨物理 1 GbE ≥850 Mbps、等吞吐 CPU 及字面零字节 EOF 未验。 |

### 历史：2026-12-17 弱网复测（非最新矩阵）

Windows release，回环模拟，四组 0% 校准全部通过。以下为 15 秒热窗的 Split BBR 吞吐。两种子、两档丢包共四次，均未达门槛。

| 双向独立丢包率 | 种子 36053030 | 种子 36053031 | 门槛 |
| --- | ---: | ---: | ---: |
| 15% | 27.51 Mbps | 25.70 Mbps | 40 Mbps |
| 25% | 18.86 Mbps | 17.53 Mbps | 20 Mbps |

另 12 组中，Raw CUBIC 与 Split CUBIC 共 8 组超时，Raw BBR 4 组在分片重组时返回 `Busy`。有效配对为 0，无法判断相对增益。

## 并行工作

- [ ] S4-1　[三物理域 HA/DCS](deploy/control/three-domain-acceptance.md)的主库崩溃与主域分区由 Patroni 自动升主，三库找回全部 573 笔已确认探针写入。单对端回环 `--prearranged-profile` 已用 PostgreSQL 与实际二进制验证：C1/TLS 健康请求通过，等版本重启被持久高水位拒绝。同一授权房间快照绑定的本机 QUIC 文件流贯穿控制进程退出与同地址重启：两次独立验证均在无控制进程期间交付 12×64 KiB，全文件 12 MiB 校验通过。同一签名房间上的本机原生 Linux TUN/双向 UDP 独立故障用例也已复跑：故障前、确认无控制进程期间、同地址认证恢复后各 16/16 包；48 个 IP 及应用载荷均校验，未混用两机时钟。另在[本地真实控制容器停启](deploy/control/local-continuity.md)用例中，两次独立执行均由原始校验器验得停前 / 确认退出期间 / 恢复后各 4 包；每次都是同一容器重启、同一认证数据连接、12 个独立 IP 摘要。两次无控制容器进程的确认窗口分别为 116.299 和 137.797 ms。这不是三物理域端到端验收。非开发模式的 `/readyz` 仍为 503；仅[已认证的会话诊断](deploy/control/fresh-control-floor.md)在当前授权、既有 bearer 和持久主库读回均满足时返回不可缓存的 200，不试写业务数据。两个预配 C1 对端已在同一回环 listener 分别认证并获 200，错绑定及交叉 bearer 均拒绝。双进程结果见下方本地联调。生产多入口、首次入网和跨域数据面故障连续性未通过。
- [ ] S5-1　恢复协调器和事件水位已合入。Windows IP Helper 两轮实读各 68 条路由，涉及 10 个接口。读表没有证明 Wintun 归属。Linux 隔离 CLI 固定路由实测：删除确认至同一代际恢复报告 99.27 ms，目标真实 UDP 再次到达 TUN；既存精确行、冲突与第三方路由不被覆盖，宿主路由不变。这不是通用路由表；Windows、睡眠、换网及完整 ≤5 秒恢复门禁尚未测。
- [ ] S5-2　[文件传输契约与限制](docs/contracts/contract-06-transfer.md)。Windows↔同机 WSL2 两次认证 QUIC 连接复用 1 MiB；恢复时遇到零授信或不够一块的授信会先等候，在补足后仅发送缺少的 19 B。独立进程强杀后重开暂存文件也通过，不是断电或跨物理主机。单个 16 MiB 文件的独立双进程专用夹具实测 8 条持久流，一路未授信时另七路先落盘 15 块，再完整回读对哈希。已验证 C6 入站接收绑定真实 C1 身份、准确文件与同一实时签名验证源：撤权及独立旧副本均不写入，原验证源重新授权后完整回读 1,048,595 B。生产条带协商、条带崩溃恢复、C7 端到端授权签发、无 GUI 文件传输 CLI 及广域性能仍未验。

### 复测 Windows 与 WSL2 文件传输

Windows 和 Ubuntu WSL2 分别以 `--locked` 编译同一源树的 `ara-transfer --test quinn_file_smoke --no-run`：Windows 目标目录为 `target/codex`，Linux 为 `target/codex/native-linux`。从 PowerShell 7.4+ 运行 [wsl_smoke.ps1](bench/transfer/wsl_smoke.ps1)，存在多个候选时用 `-WindowsTestBinary` 和 `-LinuxTestBinary` 传入 Cargo 打印的准确可执行文件路径。脚本只走 WSL NAT 直连，不改防火墙或路由。

## 本地联调与验收边界

- S2-2　同参数私有 veth 的[纯 Linux TCP CUBIC](docs/benchmarks/reports/gate-2-native-tcp-control.md)为 95.638 Mbps、零丢包，[直连 Quinn CUBIC](docs/benchmarks/reports/gate-2-direct-quinn-cubic.md)为 94.276 Mbps、正向丢 2,085 包（同钟归因：慢启动过冲 2,063 包 + 暖窗锯齿尾丢 12 包，共 2,075 包 / 94.276 Mbps；单变量将直连流控与发送窗口从 4 MB 缩至 1.4 MB 后实测 94.305 Mbps、双侧 0 丢包、`qlen` 峰值 743，仅作诊断归因不计门禁）。后续同钟与无硬编码自适应 $\Delta\text{RTT}$ 背压诊断（`--trace-pacing-adaptive`，详见 [gate-2-veth.md](docs/benchmarks/reports/gate-2-veth.md)）已实现四臂 **0 丢包且 ≥85 Mbps**（Split CUBIC 92.77 Mbps、Split BBR 92.83 Mbps、Raw CUBIC 85.48 Mbps、Raw BBR 85.71 Mbps，均 `diagnostic_only=true`、`gate=NOT_EVALUATED`）。[隔离 BBR 候选](docs/benchmarks/reports/gate-2-quinn-ab.md)仍丢包且低于 85 Mbps，未采用。原四臂校准结论不变（0/4），未获准合入原链路并复跑达 4/4 前不跑有损矩阵。
- S3 / S5-1　Linux 隔离 TUN 与 Mock 对端通过[本机认证 QUIC](docs/contracts/contract-03-session.md)双向收发 IPv4/UDP。启用[路由通知](docs/contracts/contract-04-platform.md#linux-隔离实验路由)后，两次隔离实测从删除确认至恢复报告分别为 19.67 ms 和 24.68 ms。
- S4-1　同机两个控制进程跟随同一 PostgreSQL 的[已提交签名快照](deploy/control/fresh-control-floor.md#keep-live-local-ingresses-on-the-same-signed-commit)，运行前须应用迁移 0004。移除入口 A 的成员资格后，A 返回 403，B 仍返回 200。冷启动仍拒绝旧版本和等版本。Linux 的 `probe-session-ready` 已用只读数据库账号和实际 C1 入口验证。另一次双入口文件实测中，A 退出后至向 B 发起重新认证前，同一 QUIC 连接完整交付 8 个 64 KiB 块，重新认证期间又交付 7 个，全文件 12 MiB 校验通过。
- S5-2　出站续传在等待授信时撤权，后续发送 0 个数据块。源文件被等长改写后，变更部分的清单和数据块均未发送。
- S6-2　[Linux Tauri](apps/ara-desktop/README.md) 可启动并查询自己的只读空闲服务，正常退出会回收子进程和套接字。只验证了未入网状态。

## 仍待交付

- [ ] S3-1 至 S3-4　跨主机 Direct / Relay、NAT、完整 PeerSession、双路径调度与去重、按 SYN 分流、熔断与 TCP 443 回退。
- [ ] S4-2 / S4-3　中继分配、地址验证、转发限额、跨区双中继与 TCP 桥接。
- [ ] S6-2 / S6-3　Linux [只读 GetSnapshot 客户端](docs/contracts/contract-07-ipc.md)在固定路径核对受信启动器传入的 PID 和 SO_PEERCRED 后才写请求。私有 /run 测试服务已覆盖正常查询及错误 PID/响应 ID、超长帧、静默、符号链接和不安全权限。生产 Daemon、Windows 命名管道、入网后的真实 UI、拖拽、通知、大列表与恢复仍未验。
- [ ] S7-1 / S7-2　边界设备和应用互通、多路径回退、桌面与 CLI 集成、故障恢复及候选版本。
- [ ] S8-1 / S8-2　安全与协议验证、视觉和可访问性、容量与长稳、安装卸载、72 小时实测和发布签名。

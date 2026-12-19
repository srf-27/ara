# Ara 实施进度

截至 2026-12-18，Gate 1 的契约和 Mock 集成已落地。**Gate 2 未通过**。Linux 客户端已有[隔离 TUN 诊断](docs/benchmarks/reports/p2-tun.md)、固定实验路由恢复和[只读快照查询](docs/contracts/contract-07-ipc.md)。中继已有[固定对端回环 UDP 入口](apps/ara-relayd/README.md)。完整 Daemon 和公网监听仍待交付。

当前基线 `b6a18e8` 的远端 CI（GitHub Actions Run `50324755792`）三项通过（`7dc3c59` Run `50322234107`、`1e51672` Run `50320162188`、`1f12dc0` Run `50314625682` 与历史基线 [64ab47e 的 CI](https://github.com/srf-27/ara/actions/runs/50205363994) 亦均全绿）。下列本机诊断与硬件门禁分别记录。

## 已交付

- [x] S0-1 / S0-2　Rust 1.95.0 工作区、8 个库、4 个应用、锁文件、CI、弱网台架和桌面壳。
- [x] S1-1 至 S1-3　[七份契约](docs/contracts/)、身份与会话绑定、有界队列、传输控制和 Mock 端到端测试。
- [x] S2-1　Quinn 双向认证、路径切换和 IPv6 分片回环。1,000 次切换，热切 P95 77.14 ms、P99 77.65 ms，冷恢复 P95 463.46 ms。IPv6 最小 MTU 333/333，拒绝 2,336 次错误身份，无错绑和重复交付。
- [x] S6-1　桌面 Mock 界面、构建和交互测试。IPC 进度见 S6-2，硬件 DPI 和原生拖拽另验。

## Gate 2

| 项目 | 已有实现与实测 | 剩余验收 |
| --- | --- | --- |
| S2-2 | [TCP 台架](bench/proxy/README.md)、[历史软件矩阵](docs/benchmarks/reports/gate-2.md)与[原生 veth/netem 报告](docs/benchmarks/reports/gate-2-veth.md)。原生 veth 0% 校准 4/4 PASS（85.40–92.82 Mbps），多种子 15%/25%/burst20 原生 veth 全绿。新增阿里云双机跨公网实测（`bj1 → sh1:51820`，`20261219-094253` / `20261219-095512`）：裸公网 35.2 ms RTT 下 4 臂服务端暖窗均达 **176.40–197.01 Mbps**；施加 `+22 ms/leg` + `100mbit`（Echo RTT `75.1–83.7 ms`，双向 `tc_drop=0`）后，Split BBR 0% 达 **93.47 Mbps**（≥85 Mbps PASS）、15% 丢包达 **57.15 Mbps**（≥40 Mbps PASS）、25% 丢包达 **49.76 Mbps**（≥20 Mbps PASS）、`burst20` 达 **48.69 Mbps**（≥20 Mbps PASS），全部 100% 字节守恒且 `reply_verified=true`（对照 `raw_bbr` 在 15%/25%/burst20 均 66–74 s 超时崩塌）；同 80 ms/100 Mbps 整形下 `split_cubic`（82.97 Mbps）、`raw_cubic`（63.11 Mbps）、`raw_bbr`（57.71 Mbps）低于 85 Mbps，如实记录未放宽。 | 80 ms 跨机 Raw 0% 校准（smoltcp 窗口受限）与物理网卡直连复验；硬件门禁（S2-3A / S2-4）仍未验。 |
| S2-3A | 固定绑定的单跳 Relay 已由真实进程完成三套接字回环；生产 Relay MAC 已升级为 `blake3-keyed-128`（Contract 1 与黄金向量同步更新，零新增 crate）。阿里云双节点（`bj1`/`sh1`, Xeon Platinum 无 `sha_ni`, `20261219-105815` 对照 `102411`, `hardware_gate=NOT_EVALUATED`）实测：500k 路由 Linux `VmRSS` 增量由 `380.49 MiB` 降至 **`156.45 MiB`**（-58.9%）；1200 B 生产 `published_forward` 由 `0.688–0.690 Gbps/核` 升至 **`3.476–3.488 Gbps/核`**（**5.04×–5.07×**，8 核零 I/O 上限 ~27.8 Gbps）；64 B 升至 **`2.167–2.168 Mpps/核`**（3.66×–3.72×）。 | 8 核、10 GbE 实机 ≥7 Gbps、≥100 万 PPS 且 MAC CPU ≤25% 硬件门禁待有物理机后补验。 |
| S2-3B | [Linux KVM 与 WSL2 隔离复算](docs/benchmarks/reports/p2-mixed.md)：WSL2 与两台阿里云 Linux KVM（`bj1`/`sh1`，`20261219-083527` 共 10 组）全部 5 场景 **10/10 PASS**。新增阿里云双机跨公网实测（`bj1 → sh1:51820`，同机单调时钟 Echo RTT + 服务端吞吐，`20261219-094253` / `20261219-095512`）：60 Hz P1 全部 360/360 零丢包，`dual` 新增 P99 **`+4.295 ms`**（≤15 ms PASS，吞吐 86.81 Mbps 为 `single` 26.81 Mbps 的 3.24×）；100 Mbps 同口径 `file_only / file_reference` = `93.81 / 93.80 Mbps`（**100.01% ≥90% PASS**）；`step`（100→10 Mbps）`bulk_response_ns` = **`79.58 ms`**（≤1 s PASS，`suppressed_transitions=2`）。 | 双出口物理 WAN 独立双路切换（非云单出口）按需补充；S2-3B 软件与跨机单出口核心门禁已全绿。 |
| S2-4 | [Linux TUN 原生隔离实测](docs/benchmarks/reports/p2-tun.md)与 Windows Wintun 2 代生命周期（`b6a18e8`）全部 PASS。新增 `crates/ara-platform/tests/linux_tun_cross_host.rs` 并优化 `OsTunDevice` 接收热路径（`thread_local!` 64 KiB 缓冲区复用 + Unix 非阻塞快速路径去多余 `poll()`）。`bj1 ↔ sh1:51820` 120 Mbps 跨云主机预演（`20261219-110010` 对照 `103711`, `physical_gate=NOT_EVALUATED`）：`corrupted=0`, `interrupt_ok=true`，`bj1` TUN 进程 CPU 由 `49.17%` 降至 **`38.81%`**（-21.1%，TUN 增量开销 `-34.3%`），`sh1` 由 `43.66%` 降至 **`30.60%`**（-29.9%，TUN 增量开销 `-41.1%`）。 | 跨物理 1 GbE ≥850 Mbps 与等吞吐 CPU ≤+15% 硬件门禁待有物理机后复用 `run_vps_s24.ps1` 补验。 |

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

- S2-2　同参数私有 veth 的[纯 Linux TCP CUBIC](docs/benchmarks/reports/gate-2-native-tcp-control.md)为 95.638 Mbps、零丢包，[直连 Quinn CUBIC](docs/benchmarks/reports/gate-2-direct-quinn-cubic.md)为 94.276 Mbps、正向丢 2,085 包（单变量收紧窗口至 1.4 MB 诊断测得 94.305 Mbps、双侧 0 丢包）。无硬编码自适应 $\Delta\text{RTT}$ 背压合入正式测试臂后（`20261218-212135`，详见 [gate-2-veth.md](docs/benchmarks/reports/gate-2-veth.md)），原生 veth 0% 校准达 **4/4 PASS**（85.50 / 92.75 / 85.66 / 92.82 Mbps，双向 0 丢包），并完成单种子 15% 与 25% 原生 veth 有损矩阵：Split BBR 分别为 **54.97 Mbps**（≥40 Mbps）与 **45.38 Mbps**（≥20 Mbps），均显著优于 Raw BBR（0.16 / 0.07 Mbps）。[隔离 BBR 候选](docs/benchmarks/reports/gate-2-quinn-ab.md)仍丢包且低于 85 Mbps，未采用。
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

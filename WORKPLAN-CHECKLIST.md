# Ara 实施进度

截至 2026-12-17，Gate 1 的契约和 Mock 集成已落地。**Gate 2 未通过**。客户端和中继守护进程入口仍为空，当前可运行的是控制面、桌面演示和实验夹具。勾选只覆盖该行所列范围。

核对时本地基线为 `f4af132`，领先 GitHub 的 `db4bfba` 三个控制面提交。[最近一次远端 CI](https://github.com/srf-27/ara/actions/runs/49812236560) 三项通过，只覆盖远端基线。

## 已交付

- [x] S0-1 / S0-2　Rust 1.95.0 工作区、8 个库、4 个应用、锁文件、CI、弱网台架和桌面壳。
- [x] S1-1 至 S1-3　[七份契约](docs/contracts/)、身份与会话绑定、有界队列、传输控制和 Mock 端到端测试。
- [x] S2-1　Quinn 双向认证、路径切换和 IPv6 分片回环。1,000 次切换，热切 P95 77.14 ms、P99 77.65 ms，冷恢复 P95 463.46 ms。IPv6 最小 MTU 333/333，拒绝 2,336 次错误身份，无错绑和重复交付。
- [x] S6-1　桌面 Mock 界面、构建和交互测试。实际 IPC、硬件 DPI 和原生拖拽另验。

## Gate 2

| 项目 | 已有实现与实测 | 剩余验收 |
| --- | --- | --- |
| S2-2 | [TCP 分片、yamux、Raw / Split](bench/proxy/README.md)。原 1,800 秒回环最高 1,024 流，17,999 轮，核验 18,874,368,000 字节。有调度欠发。[历史弱网短筛](bench/transport/loss_results.md)未达标。 | 100 Mbps、80 ms 下按相同条件配对 Raw 与 Split、CUBIC 与 BBR，覆盖 0/5/15/25% 和突发。15% 须 ≥40 Mbps、25% 须 ≥20 Mbps，并优于对应 Raw。 |
| S2-3A | Relay HMAC、防重放、篡改检查及三套接字回环。 | 8 核、10 GbE 上 ≥7 Gbps 和 ≥100 万 PPS。 |
| S2-3B | [混合流量夹具和统计](docs/benchmarks/reports/s2-3b.md)。 | 实机游戏、文件与切换并发，核对 P99 和双路丢包。 |
| S2-4 | [批量队列与 TUN](docs/benchmarks/reports/p2-tun.md)。WSL2 独立网络命名空间内，两代 Linux 原生双队列打开、空闲、停止、释放、重开通过。 | 原生数据收发、EOF 恢复、Wintun、1 GbE 往返 ≥850 Mbps 和同吞吐 CPU 对照。 |

### 2026-12-17 弱网复测

Windows release，回环模拟，四组 0% 校准全部通过。以下为 15 秒热窗的 Split BBR 吞吐。两种子、两档丢包共四次，均未达门槛。

| 双向独立丢包率 | 种子 36053030 | 种子 36053031 | 门槛 |
| --- | ---: | ---: | ---: |
| 15% | 27.51 Mbps | 25.70 Mbps | 40 Mbps |
| 25% | 18.86 Mbps | 17.53 Mbps | 20 Mbps |

另 12 组中，Raw CUBIC 与 Split CUBIC 共 8 组超时，Raw BBR 4 组在分片重组时返回 `Busy`。有效配对为 0，无法判断相对增益。排查重点是重组槽占用、两端 TCP 关闭前积压和接收窗口。先复用记录的 100 ms 采样定位阻塞，不延长时限或放宽容量。

## 并行工作

- [ ] S4-1　控制面服务、迁移、签名快照、ACL、目录与防回滚已实现。已有 PostgreSQL、Unix 套接字、单机 Docker 故障切换和跨两主机同步复制及升主记录。仍缺三个独立物理故障域、生产 TLS 与首次入网签发、真实数据面连续性。
- [ ] S5-1　恢复协调器和事件水位已合入。Windows IP Helper 两轮实读各 68 条路由，涉及 10 个接口。读表没有证明 Wintun 归属，睡眠、换网、删除托管路由后 ≤5 秒恢复尚未测。
- [ ] S5-2　[QUIC 文件夹具](crates/ara-transfer/tests/quinn_file_smoke.rs)在 Windows 与同机 WSL2 间验证双向身份、拒绝、损坏、禁止覆盖、64 KiB 落盘和取消后从头重传 128 KiB。跨 VPS 文件测试、本地持久化断点、产品分块与背压、文件权限和 CLI 仍缺。

### 复测 Windows 与 WSL2 文件传输

Windows 和 Ubuntu WSL2 各自从同一版本执行 `cargo +1.95.0 test --locked -p ara-transfer --test quinn_file_smoke --no-run`。Windows 构建目录用 `target/codex`，将 Linux 可执行文件放在 `target/codex/native-linux/quinn_file_smoke`。从 PowerShell 7.4+ 运行 [wsl_smoke.ps1](bench/transfer/wsl_smoke.ps1)。脚本检查 WSL NAT 直连地址并用标准输入输出交换公开握手材料，不改防火墙或路由。

## 仍待交付

- [ ] S3-1 至 S3-4　真实 Direct / Relay、NAT、PeerSession、双路径调度与去重、按 SYN 分流、熔断与 TCP 443 回退。
- [ ] S4-2 / S4-3　中继分配、地址验证、转发限额、跨区双中继与 TCP 桥接。
- [ ] S6-2 / S6-3　Daemon、IPC 安全端点、Tauri 权限、真实 UI、拖拽、通知、大列表与恢复。
- [ ] S7-1 / S7-2　边界设备和应用互通、多路径回退、桌面与 CLI 集成、故障恢复及候选版本。
- [ ] S8-1 / S8-2　安全与协议验证、视觉和可访问性、容量与长稳、安装卸载、72 小时实测和发布签名。

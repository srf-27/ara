# Ara 实施进度

截至 2026-12-17，Gate 1 的契约和 Mock 集成已落地。**Gate 2 未通过**。Linux 客户端已有只采集计数和代际的[隔离 TUN 诊断命令](docs/benchmarks/reports/p2-tun.md)，尚非完整 Daemon；中继已有[固定对端回环 UDP 入口](apps/ara-relayd/README.md)，尚未开放公网监听。勾选只覆盖该行所列范围。

此前领先远端的四个提交已快进推送。提交 `13eea32` 的 [GitHub Actions](https://github.com/srf-27/ara/actions/runs/50032015547) 三项通过；后续提交须按各自 SHA 查看 CI。

## 已交付

- [x] S0-1 / S0-2　Rust 1.95.0 工作区、8 个库、4 个应用、锁文件、CI、弱网台架和桌面壳。
- [x] S1-1 至 S1-3　[七份契约](docs/contracts/)、身份与会话绑定、有界队列、传输控制和 Mock 端到端测试。
- [x] S2-1　Quinn 双向认证、路径切换和 IPv6 分片回环。1,000 次切换，热切 P95 77.14 ms、P99 77.65 ms，冷恢复 P95 463.46 ms。IPv6 最小 MTU 333/333，拒绝 2,336 次错误身份，无错绑和重复交付。
- [x] S6-1　桌面 Mock 界面、构建和交互测试。实际 IPC、硬件 DPI 和原生拖拽另验。

## Gate 2

| 项目 | 已有实现与实测 | 剩余验收 |
| --- | --- | --- |
| S2-2 | [TCP 分片、yamux、Raw / Split](bench/proxy/README.md)。原 1,800 秒回环最高 1,024 流，17,999 轮，核验 18,874,368,000 字节。有调度欠发。[历史弱网短筛](bench/transport/loss_results.md)未达标。 | 100 Mbps、80 ms 下按相同条件配对 Raw 与 Split、CUBIC 与 BBR，覆盖 0/5/15/25% 和突发。15% 须 ≥40 Mbps、25% 须 ≥20 Mbps，并优于对应 Raw。 |
| S2-3A | 固定绑定的单跳 Relay 已由真实进程完成三套接字回环；源与目的地址族不匹配时在报告就绪前拒绝启动。 | 8 核、10 GbE 上 ≥7 Gbps 和 ≥100 万 PPS。 |
| S2-3B | [混合流量夹具和统计](docs/benchmarks/reports/s2-3b.md)。 | 实机游戏、文件与切换并发，核对 P99 和双路丢包。 |
| S2-4 | [批量队列与 TUN](docs/benchmarks/reports/p2-tun.md)。WSL2 独立网络命名空间内，两代 Linux 原生双队列生命周期和单队列 UDP 实包往返通过；内核真实删除设备后，旧代际终止，新代际重开后再次收发。 | 字面零字节 EOF、Wintun、1 GbE 往返 ≥850 Mbps 和同吞吐 CPU 对照。 |

### 2026-12-17 弱网复测

Windows release，回环模拟，四组 0% 校准全部通过。以下为 15 秒热窗的 Split BBR 吞吐。两种子、两档丢包共四次，均未达门槛。

| 双向独立丢包率 | 种子 36053030 | 种子 36053031 | 门槛 |
| --- | ---: | ---: | ---: |
| 15% | 27.51 Mbps | 25.70 Mbps | 40 Mbps |
| 25% | 18.86 Mbps | 17.53 Mbps | 20 Mbps |

另 12 组中，Raw CUBIC 与 Split CUBIC 共 8 组超时，Raw BBR 4 组在分片重组时返回 `Busy`。有效配对为 0，无法判断相对增益。排查重点是重组槽占用、两端 TCP 关闭前积压和接收窗口。先复用记录的 100 ms 采样定位阻塞，不延长时限或放宽容量。

## 并行工作

- [ ] S4-1　控制面服务、迁移、签名快照、ACL、目录与防回滚已实现。PostgreSQL、Unix 套接字、单机 Docker 故障切换和[三物理域 HA/DCS](deploy/control/three-domain-acceptance.md) 已实测。主库崩溃与主域分区均由 Patroni 自动升主，三库找回全部 573 笔已确认探针写入。预先约定单一对端的本地 TLS listener 已验证健康请求、默认拒绝注册与正常取消。仍缺生产端点、首次入网签发与真实数据面连续性。
- [ ] S5-1　恢复协调器和事件水位已合入。Windows IP Helper 两轮实读各 68 条路由，涉及 10 个接口。读表没有证明 Wintun 归属，睡眠、换网、删除托管路由后 ≤5 秒恢复尚未测。
- [ ] S5-2　[QUIC 文件夹具](crates/ara-transfer/tests/quinn_file_smoke.rs)在 Windows 与同机 WSL2 间验证双向身份、拒绝、损坏、禁止覆盖、64 KiB 落盘和取消后从头重传 128 KiB。收发端已有 64 KiB 顺序分块与按窗口背压，接收后先同步并回读校验，再由调用方发布。Windows 双进程断开首次 QUIC、重新打开专用暂存文件并用第二条 QUIC 续传：1,048,595 B 中复用 1,048,576 B，仅重传 19 B。未验证进程崩溃、跨物理机、4–8 流并发、端到端文件授权和无 GUI 传输 CLI。

### 复测 Windows 与 WSL2 文件传输

Windows 和 Ubuntu WSL2 各自从同一版本执行 `cargo +1.95.0 test --locked -p ara-transfer --test quinn_file_smoke --no-run`。Windows 构建目录用 `target/codex`，将 Linux 可执行文件放在 `target/codex/native-linux/quinn_file_smoke`。从 PowerShell 7.4+ 运行 [wsl_smoke.ps1](bench/transfer/wsl_smoke.ps1)。脚本检查 WSL NAT 直连地址并用标准输入输出交换公开握手材料，不改防火墙或路由。

## 仍待交付

- [ ] S3-1 至 S3-4　真实 Direct / Relay、NAT、PeerSession、双路径调度与去重、按 SYN 分流、熔断与 TCP 443 回退。
- [ ] S4-2 / S4-3　中继分配、地址验证、转发限额、跨区双中继与 TCP 桥接。
- [ ] S6-2 / S6-3　Daemon、IPC 安全端点、Tauri 权限、真实 UI、拖拽、通知、大列表与恢复。
- [ ] S7-1 / S7-2　边界设备和应用互通、多路径回退、桌面与 CLI 集成、故障恢复及候选版本。
- [ ] S8-1 / S8-2　安全与协议验证、视觉和可访问性、容量与长稳、安装卸载、72 小时实测和发布签名。

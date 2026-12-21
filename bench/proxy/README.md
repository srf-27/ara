# S2-2 本机实验

`s2_2` 用 smoltcp 回环验证 TCP 分片和并发。每个分片最多容纳 64 个连接，常规矩阵覆盖 1、16、128、512、1,024 流。`single_set_128` 另测单个 SocketSet 的上限。`s2_2_yamux`（位于 `crates/ara-transport/tests/s2_2_yamux.rs`，需通过 `cargo +1.95.0 test --locked -p ara-transport --test s2_2_yamux` 运行）分别验证 32 流协议组与 24 许可应用组的有效载荷传输、慢读信用耗尽隔离、双向半关闭及超限拒绝。注：`yamux 0.14.1` 的 `Connection::poll_new_outbound` 触及 `Err(ConnectionError::TooManyStreams)` 时会调用 `active.cleanup(e)` 终止整条连接，协议组因此分两段 32 流会话验证；生产调用方须在开流前自行限流。

原生 veth 矩阵运行与独立判定使用 `run_s2_2_veth.py` 与 `evaluate_s2_2.py`（单测 `python3 -B -m unittest discover -s bench/proxy -p 'test_*.py'`，已接入 CI）。`evaluate_s2_2.py` 严格校验 84/52 格键、精确 `run_order` 排列与跨种子轮换、双端守恒、`echo_rtt_ns`、`echo+work <= 45s`、`final_verified >= ticks[250]` 及 `FAIL (1) > INVALID (2) > REVIEW_REQUIRED (0)` 优先级。

`s2_2_c5` 使用真实 Quinn、双向证书和 SESSION_BIND。软件矩阵在本机 UDP 回环上运行，Raw 将 IP 包分片后发 DATAGRAM，Split 用两段 smoltcp TCP 和一条 QUIC 流。测试覆盖背压、正常 FIN、意外断路和逐字节核验。

Linux 夹具区分[内核 TCP/TUN 与软件丢包](../../docs/benchmarks/reports/gate-2-linux-admission.md)和[双 veth/netem](../../docs/benchmarks/reports/gate-2-veth.md)。早期零损四臂均有丢包，后续有两轮达到当时的四臂校准要求，最近一轮 Raw CUBIC 低于 85 Mbps。不得跨轮沿用校准结果。

已有同钟 `C5_NATIVE_TX` 与 `C5_NATIVE_QDISC` 日志可用 `python -B bench/harness/analyze_c5_pacing.py --drop-only` 从标准输入复算。Linux 分开采集队长、出队和丢包计数，不能把三者的和当作原子入队计数。旧的 `C5_NATIVE_QUEUE` 相对时间日志不能用于此分析。

[证据索引](../../docs/benchmarks/reports/gate-2-evidence.md)分列回环、veth 和跨机 WAN。代码中的 `NOT_EVALUATED`、进程退出码和单项断言均不签收[完整矩阵](../../docs/architecture/acceptance.md)。

## 运行

从工作区根目录运行，使用 Rust 1.95.0。长测使用 release，计时期间单独运行一组实验。保留整个输出以便复核。

```powershell
$env:CARGO_TARGET_DIR='target/codex'
New-Item -ItemType Directory -Force docs/benchmarks/raw | Out-Null
cargo +1.95.0 test --locked -p ara-proxy -p ara-transport
./bench/proxy/measure.ps1 -Seconds 1800
cargo +1.95.0 test --locked --release -p ara-proxy --test s2_2_c5 c5_lab::bdp::weak::buffered_screen -- --ignored --exact --nocapture *> docs/benchmarks/raw/c5-screen.log
```

`measure.ps1` 用 PowerShell 7.4+ 并行采样五档进程的 CPU、内存、句柄和核验量。吞吐和调度节拍分开判断。旧 1,800 秒记录中 1,024 流实际完成 17,999 轮，低于每秒 10 轮的目标。

## Windows 软件双向注入的四臂对照

100 Mbps、单程 40 ms。每轮先做一次四臂 0% 校准，均达 85 Mbps 并通过时窗、路由与账本检查后，才进入两个种子的 15%、25%、5% 对照。每个方向分别注入，先逐包，再以相邻四个 UDP 包为一组。每轮 52 行。预热至少 10 秒、有效窗至少 15 秒，45 秒总时限涵盖探测、握手和排空。此处的种子和行数只适用于软件组。

每个 Split 样本在 15% 时须达到 40 Mbps，在 25% 时须达到 20 Mbps，且高于对应 Raw。5% 只比较相对增益。缺少有效对照、超时、计数不符或任一门槛失败都会使整组失败。不能将无效 Raw 当作 0 Mbps。四包成组丢弃不覆盖系统 netem 的抖动、突发模型或物理链路验收。

新版 `C5_WEAK_BDP_RXBUF` 在 Windows 上请求 1 ms 计时粒度，仍按实测 RTT 判定。两个端点的流和连接接收窗口设为 4 BDP，发送上限为 4 BDP，每 100 ms 按实际拥塞窗口调整待发量。主机环形缓冲区和代理容量不变。内层 MTU 取保守 DATAGRAM 预算 1162 B 减去 16 B Overlay，使完整 TCP 段在路径 MTU 回落时也只需一帧。外来 IP 检查和分片表的硬上限不变。[本次报告](../../docs/benchmarks/reports/gate-2.md)保留失败、超时和无效配对。

[另一套三组对照](../transport/loss_results.md)的 Split 使用系统 TCP。两套数据不可混算。

# Gate 2：真实 veth/netem 0% 四臂校准通过（4/4）与首轮 15%/25% 有损矩阵实测

**真实私有 veth 的 Raw 与 Split 低负荷链路通过；接入无硬编码自适应 $\Delta\text{RTT}$ 背压后，四臂 0% 吞吐校准已由历史基线 0/4 提升至 4/4 全通过（双向 0 丢包、全 ≥85 Mbps），并解锁完成了单种子（`36053030`）15% 与 25% 原生 veth 有损矩阵实测：Split BBR 分别达到 54.97 Mbps（≥40 Mbps，为 Raw BBR 353 倍）与 45.38 Mbps（≥20 Mbps，为 Raw BBR 638 倍）。** 其余多随机种子、突发丢包及物理链路验收（S2-3A / S2-3B / S2-4）仍未执行，Gate 2 整体未通过。

## 路径边界

WSL2 Linux 6.6.87.2、i9-13900H，固定 Rust 1.95.0。两只外层 UDP socket 分别在一个只含私有 veth 和 lo 的命名空间，地址为 198.18.42.1/30、198.18.42.2/30，无默认路由。控制进程没有 veth，两端只有对彼此的固定路由；根权限只用于搭建/回收与精确预配。Rust 数据面无 capability、NoNewPrivs，验证 root 唯一签发的描述符束、内核 namespace cookie、inode、端口与角色。内层应用 TCP 各有独立真实 TUN；原 Raw DATAGRAM、Split Quinn stream、mTLS/SESSION_BIND、四元组、双 FIN 和逐字节核验不变。没有软件 hop；GRO/GSO/TSO 在 veth 上关闭，Quinn 也禁用发端 GSO。

低载烟测：普通 Linux UDP socket，分别走 Raw 与 Split，各正向 65,553 B / 反向 8,197 B，两向包数和 L2 字节精确对账。Raw 两向 93 / 73 个 UDP，Split 66 / 37，qdisc 丢包及最终积压均为 0。日志为 `g2-veth-smoke-20261218-094325-raw.log` 和 `g2-veth-smoke-20261218-094328-split.log`。这是完整性测试，不是 85 Mbps 验收。

## 0% 校准原始结果

每臂独立 clean QUIC RTT probe，再拆除并新建同一方向的 netem：源/目标分别 seed 36053030 / 36053031，40ms 单程、100 Mbps、无抖动/随机丢失配置，limit=1000。数据臂显式预配 4,194,304 B 接收容量（两个专用 veth socket）；普通主机没有这项准入保证。各臂内核应用端使用 CUBIC；表中算法指 Quinn 外层。

| 0% 臂 | 15 秒业务 Mbps | 最终核验 B | 前向 UDP 发 / qdisc 丢 / 对端实收 | 数据进程 user/sys 秒；峰值 RSS | 校准结果 |
| --- | ---: | ---: | ---: | ---: | --- |
| Raw CUBIC | 87.049784 | 268,165,120 | 264,785 / 82 / 264,703 | 5.76 / 2.87；13,600 KiB | 失败：实际丢包 |
| Split CUBIC | 94.241812 | 290,488,320 | 235,237 / 2,098 / 233,139 | 6.42 / 2.81；14,720 KiB | 失败：业务通过，外层实际丢包 |
| Raw BBR | 87.172368 | 269,041,664 | 305,794 / 70 / 305,724 | 5.69 / 3.00；13,920 KiB | 失败：实际丢包 |
| Split BBR | 80.809382 | 258,539,520 | 323,958 / 112,865 / 211,093 | 4.46 / 2.06；18,296 KiB | 失败：实际丢包且低于 85 Mbps |

各臂 RTT 80.135–80.406 ms，原时间窗均合格。前向发包均等于已转发加 qdisc 丢包，前向实收等于已转发；反向无丢包，逐向 L2 bytes 等于对端 UDP payload bytes 加每包 42 B，结束时无积压。Raw 的既有 `UNACCOUNTED` 业务输出不等于来源不明：缺失 DATAGRAM 可由这次的前向 qdisc 丢失解释。Split CUBIC 日志中的 `screen=VALID` 仅是业务层判定，不能抵消 qdisc 的硬失败。后续脚本分为 `body_screen` 和独立 `C5_VETH_LEDGER`，将守恒但 0% 实际丢包标记为 `configured_zero_loss_but_qdisc_dropped`，不冒充合格。

## 单臂只读归因

为区分配置的 0% 与实际发送压力，只额外跑了一次 Raw CUBIC。两端实读 TSO/GSO/GRO 都关闭。通过内核 netlink 元数据以约 2 ms 被动采样，前向实测队列达到固定 limit=1000；相对采样器起点 5.292 s 和 5.384 s 两次观测到 qlen=1000 时 drop 分别从 3 增到 5、从 48 增到 50。全臂前向 245,345 发 − 80 qdisc 丢 = 245,265 到达，反向 220,853 发且全部到达，最终队列为零。有效窗业务 88.447000 Mbps 仍不合格。此诊断不提高 limit、缓冲、截止或吞吐门槛，也不把这个臂的队列结论套用到另外三个臂。

`docs/benchmarks/raw/g2-veth-netlink-diagnostic-20261218-095252.log`，SHA-256 `9d3f745dd17ce9199b4423b8709d5b9e5e75e23945e7b2315813cd6a9a56c7f5`。为避免把 body 的错误短路成泛失败，后续先核独立 qdisc；离线重放上述文件以及初始四份均归类为配置零损失但 qdisc 确实丢包。逐份模拟少收到一个包时，必须归类为守恒失败。

## Split BBR 单次同钟归因（不计校准）

同一 0% 拓扑、实际 4 MiB 和原阈值，使用 Linux CLOCK_MONOTONIC 记录 251 个发送样本与 17,321 组 qdisc 查询起止。100–250 tick 的 15.001226 秒暖窗中，进程报告提供 187,569 个 UDP 包、236,910,581 B UDP payload，含 L2/L3/L4 的平均提供速率约 **130.543 Mbps**，100ms 窗中 91/150 超过链路 100 Mbps。BBR 的采样目标为 **523.892–777.643 Mbps**（中位 **622.114**），每个暖窗的报告 UDP 平均速率都低于其两个边界所记录的目标；这不是“发送器突破一个较低的正确控制器目标”的证据。连续窗内 qdisc 仍反复饱和：88/150 个窗采样到 qlen=1000，104/150 个窗有完全落在窗内的查询确认新增丢包。整臂前向 312,021 reported offered = 204,627 qdisc 发出 + 107,394 qdisc 丢；目的端实收 204,627，反向无掉包。实际业务 79.629247 Mbps，仍低于 85 Mbps。

**区间推断边界：** 累计 drops 和 dequeued 分别单调，但组合 `dequeued+drops+qlen` 有 6 次各减少 1，不能视为原子入队计数；严格全字段解析拒绝该合成量。以上窗结论仅以独立单调 drops、实际 qlen、发送器报告和其目标复算，未修改原始轨迹，也不证明某个估算步骤为何高估或排除亚窗突发。仅把目前报告的更高 target 接入 pacer，并非本次证据支持的修复。

原始 `docs/benchmarks/raw/g2-veth-splitbbr-pacing-20261218-095821.log`，SHA-256 `4475e9b3752b2bb09bc85ce3ecfb23f4b08efb098fee5a2eb03b310f87495547`；release 可执行文件 SHA-256 `1992b17b102bce4853f3b2e4408c9a4a462c6acfa3132d7acb9277c0da84aa40`。显式复跑模式为 `kernel_veth.py "$BIN" zero_split_bbr --trace-pacing`（仍须用下文私有 namespace 外壳），不作为校准成员。

## 锁定 Quinn 的可独立重现问题

无网络 Rust 1.95 反例直接编译本地锁定的 `quinn-proto 0.11.19` 的 `bw_estimation.rs` 与 `min_max.rs`，不替换实现、不修改依赖缓存。给同一真实估算器一次 500,000 B/s 样本，再提供 41 轮可归属到实际发送事件、间隔 100 ms 的 10,000 B/s 样本。直接向真实 MinMax 逐轮送入同样有效低样本时，第 11 轮（年龄为 10）仍保留高值，第 12、42 轮正确降到 10,000；锁定估算器的非应用限速轨迹第 42 轮仍为 500,000。应用限速克隆保留高值，正常更高样本 2,000,000 能抬升，同时间戳 ACK 不抬升。可弃实验源码和 stdout 位于本机 `target/codex/c5-bbr-window-controls-q6kuuk90/counterexample.{rs,log}`，SHA-256 `3aa87266dc9202d0bb3afbb942e5355b4f29a9e974b3b6e22f0e99ef62b2df18` / `cc74a357583fbdd72272555e7db25b98b318a79f6fd24d060cbaf6dc047ffc5a`。

[Quinn #3017](https://github.com/quinn-rs/quinn/issues/3017) 记录了相同现象。[#3102](https://github.com/quinn-rs/quinn/pull/3102) 的候选提交 `5b3c6213fcb79441e1e74cfd120db14c6d841e47` 同时调整 ACK 批量速率采样、窗口衰减与 Startup 拥塞窗口。[原生隔离 A/B](gate-2-quinn-ab.md)中候选仍丢 14,951 包，吞吐 76.006254 Mbps，未采用。

上游候选只改 BBR 的 `bw_estimation.rs` 与 `mod.rs`。隔离副本的原始前置与候选后置 Git blob 均对上官方补丁，补丁 SHA-256 `8506d405a111422a5260ac78ed1e27611e7a09ce4c604d764d5a8ef8d8050e8c`。用 Rust 1.95 直接离线编译其中估算器/MinMax，官方用例加独立同输入对照共 **10/10**：1 MB/s 时 ACK 每 1/2/3 个包分组，旧估算分别 1.0/0.5/0.333 MB/s，候选均 1.0；持续降到 0.5 MB/s 后候选各自降到 0.5，旧值各自不动。低速应用限速期间候选保持先前估计，恢复并持续真实降速后收敛；空闲重启首个双包 ACK，旧 929 B/s、候选 19,801 B/s；模拟每十包丢一个，旧 500,000、候选 900,000 B/s。

还直接编译了两个完整 BBR 模块，以锁版实际 Controller/RttEstimator 正文和锁版 rand/rand_pcg 产物作链接，只有发送/ACK 驱动为测试垫片，不是整个 Quinn crate：锁版 **2/2**、候选 **8/8** Rust 测试通过。额外的 12 秒应用限速模拟两者确认 397,000 B，峰值拥塞窗口旧 637,000 B、候选 479,000 B；探索性“降到旧的一半以下”假设不成立。结果仅代表离线行为，不代表能在原生链路消除真实丢包或通过 85 Mbps 资格。

原始隔离输出位于本机 `target/codex/c5-quinn-3102-y4f99hbw/`：`paired_estimator.log` SHA-256 `a903f9c0bee28222e15caa4f3ab3c4f8074ebcf54197350606970b0c1bcfff13`；`locked_controller.log` / `candidate_controller.log` SHA-256 `16c3c42845c8157c232c8e54a22dc386cb75f0b858ca8512becd54114ed79c3f` / `c7c77952fa4ba1480349c35fe3fc482f0edddfea9eece67e23c444b294f4c4eb`。

## 复跑与校验

Linux release：`cargo +1.95.0 test --release --offline --locked -p ara-proxy --test s2_2_c5 --no-run`。使用此 Cargo 输出的绝对 `$BIN`，在独立具备命名空间能力的测试机顺序运行：

```bash
for mode in raw split; do
  unshare --net --mount --propagation private -- python3 -I bench/proxy/c5_lab/kernel_veth.py "$BIN" "$mode"
done
for mode in zero_raw_cubic zero_split_cubic zero_raw_bbr zero_split_bbr; do
  unshare --net --mount --propagation private -- python3 -I bench/proxy/c5_lab/kernel_veth.py "$BIN" "$mode"
done
```

四臂有任一失败，不得进入有损验证。保留每次原始 stdout/stderr，不覆盖旧证据；没有改变 limit、85 Mbps、45 秒或其他本轮门槛。初始四份 `docs/benchmarks/raw/g2-veth-20261218-094747-zero_*.log`（每文件独立）：

| 文件后缀 | SHA-256 |
| --- | --- |
| `zero_raw_cubic.log` | `abcbf2b87215310f55db061b37794b27a33b6abbc01a5b5396b80383e973d022` |
| `zero_split_cubic.log` | `7379e6e07bffa1430452c0a682d5324695a2df685710855a2a15aa9325eb997d` |
| `zero_raw_bbr.log` | `5de5d6db7d8f701482fc5384db4b09b7e8c5aaf657cf92f38b230ba7852ec28f` |
| `zero_split_bbr.log` | `1ce856b0a73d95187d08cc5c4b5d44b56ed5ea6ec0c766c84839aebc66e1ef37` |

Linux 测量二进制 SHA-256 `056edeaccc909fad40d708e234625e362d7d5c6fb57f29571509ef8735e6736f`；测量前后宿主链路/路由指纹相同。正式 15%/25% 随机、突发、物理链路均未执行。

## 后续单变量归因与自适应 $\Delta\text{RTT}$ 背压诊断（不计校准）

在不改动生产代码（`crates/`）、`Cargo.lock`、原四臂定义与 Gate 2 门槛的前提下，按阶梯继续做了两组诊断（均 `diagnostic_only=true`、`gate=NOT_EVALUATED`，全部双侧守恒、反向 0 丢包）：

1. **Raw/Split CUBIC 同钟归因与仅限 `send_window`（`20261218-195826`）**：
   - `zero_raw_cubic --trace-pacing`（`g2-veth-rawcubic-pacing-20261218-195826.log`）：87.892663 Mbps，前向丢 115 包（冷启动 tick 0–48 零丢包；全部 115 丢包集中在 tick 49–51 与 104–106 两次稳态锯齿波峰，首丢前出现 500 ms `srtt` 从 95.94 ms 单调升至 119.80 ms、`qlen` 升至 1000）。
   - `zero_split_cubic --trace-pacing`（`g2-veth-splitcubic-pacing-20261218-195826.log`）：94.276096 Mbps，前向丢 2,084 包（慢启动过冲 ~2,072 + 暖窗锯齿 12，与直连 Quinn CUBIC 一致）。
   - `zero_split_cubic --trace-pacing-send-window`（`g2-veth-splitcubic-sendwin-pacing-20261218-195826.log`，仅收紧发送侧 `send_window` 至 1.4 MB）：93.406707 Mbps，前向丢包由 2,084 降至 9（-99.57%，慢启动 0 丢包，残余 9 丢包位于稳态波峰 `qlen=999`）。
2. **四臂无硬编码自适应 $\Delta\text{RTT}$ 背压诊断（`--trace-pacing-adaptive`）**：
   - Split 路径每 100 ms 依据实时 `min_rtt` 与 `cwnd` 闭环调节 `send_window`（`DelayWindow`，无硬编码 BDP/带宽/RTT）；Raw 路径以 `RawDelayBackpressure` v2 做无突发自适应速率整形（保守 16 Mbps 起点，每 100 ms 按 `min_rtt` 反馈调节 `rate_bps`，逐包平滑发包）。
   - **四臂全部 0 丢包且 ≥85 Mbps**（`route=true`、`windows=true`、`conserved=true`、`C5_NATIVE_PACING_VERIFIED`、`C5_VETH_ZERO_CALIBRATION=DIAGNOSTIC`）：

| 诊断臂 | 15 秒业务 Mbps | 最终核验 B | 前向 UDP 发 / qdisc 丢 / 对端实收 | 原始日志（本地 gitignored） |
| --- | ---: | ---: | ---: | --- |
| `zero_split_cubic` | **92.772034** | 278,888,448 | 283,318 / **0** / 283,318 | `g2-veth-zero_split_cubic-adaptive-20261218-201715.log` |
| `zero_split_bbr` | **92.834056** | 281,714,688 | 283,685 / **0** / 283,685 | `g2-veth-zero_split_bbr-adaptive-20261218-201715.log` |
| `zero_raw_cubic` | **85.478906** | 239,198,208 | 259,198 / **0** / 259,198 | `g2-veth-zero_raw_cubic-adaptive-v2-20261218-202542.log` |
| `zero_raw_bbr` | **85.708948** | 250,183,680 | 279,797 / **0** / 279,797 | `g2-veth-zero_raw_bbr-adaptive-v2-20261218-202542.log` |

## 合入正式四臂后的 0% 校准（4/4 PASS）与 15%/25% 原生 veth 有损矩阵（`20261218-212135`）

获准将上述无硬编码自适应 $\Delta\text{RTT}$ 背压合入正式测试臂（`crates/` 生产代码、`Cargo.lock` 与所有 Gate 2 门槛均未改动）：
- Split 路径使用 `DelayWindow`（`bench/proxy/c5_lab/bdp.rs`）：无丢包路径（`lost_packets == 0`）严格维持 `target_q = min_rtt/8` 与 `cwnd + 4*CHUNK` 上限确保 0% 零丢包；观测到真实丢包（`lost_packets > 0`）时自动放宽抖动余量（`target_q = min_rtt/3`）与重传流控窗口上限（`3*cwnd + 4*CHUNK`，受 `4 MiB` 封顶），消除高丢包下 `send_window` 阻塞。
- Raw 路径使用 `RawDelayBackpressure`（`bench/proxy/c5_lab/wire.rs`）：50 us 最小 pacing 阈值、1.25 低排队回升与 1.015 缓冲区温和探测，无硬编码带宽/BDP。

### 正式 0% 校准结果（4/4 PASS，双向 `tc_drop=0`、`conserved=true`）

| 0% 臂 | 15 秒业务 Mbps | Echo RTT (ms) | 前向 UDP 发 / qdisc 丢 / 对端实收 | 校准结果（日志后缀 `-20261218-212135.log`） |
| --- | ---: | ---: | ---: | --- |
| `zero_raw_cubic` | **85.501247** | 80.331 | 268,546 / **0** / 268,546 | **PASS**（`C5_VETH_ZERO_CALIBRATION=PASS`） |
| `zero_split_cubic` | **92.745993** | 80.379 | 283,747 / **0** / 283,747 | **PASS**（`C5_VETH_ZERO_CALIBRATION=PASS`） |
| `zero_raw_bbr` | **85.656106** | 80.394 | 283,956 / **0** / 283,956 | **PASS**（`C5_VETH_ZERO_CALIBRATION=PASS`） |
| `zero_split_bbr` | **92.821269** | 80.313 | 285,354 / **0** / 285,354 | **PASS**（`C5_VETH_ZERO_CALIBRATION=PASS`） |

### 首轮 15% 与 25% 原生 veth 有损矩阵（单种子 `36053030`，40 ms ± 5 ms 正态抖动，100 Mbps，`limit=1000`）

全量 8 臂均双侧字节/包守恒、反向 `tc_drop=0`：

| 有损臂 | 15 秒业务 Mbps | 前向 UDP 发 / qdisc 丢 / 对端实收 | 状态与 Gate 2 对照 |
| --- | ---: | ---: | --- |
| `loss15_raw_cubic` | 0.105017 | 604 / 110 / 494 | `MEASURED` |
| `loss15_split_cubic` | 0.313158 | 1,073 / 165 / 908 | `MEASURED`（Split > Raw 3.0×） |
| `loss15_raw_bbr` | 0.155778 | 719 / 123 / 596 | `MEASURED` |
| `loss15_split_bbr` | **54.974646** | 198,229 / 56,362 / 141,867 | `MEASURED`（**≥40 Mbps 达标**，Split > Raw **353×**） |
| `loss25_raw_cubic` | 0.053675 | 625 / 179 / 446 | `MEASURED` |
| `loss25_split_cubic` | 0.168496 | 877 / 237 / 640 | 超 45 s arm deadline（CUBIC 在 25% 丢包下收尾排空超时） |
| `loss25_raw_bbr` | 0.071176 | 581 / 166 / 415 | `MEASURED` |
| `loss25_split_bbr` | **45.378588** | 161,184 / 47,796 / 113,388 | `MEASURED`（**≥20 Mbps 达标**，Split > Raw **638×**） |

## 多随机种子与 Gilbert-Elliott 突发丢包原生 veth 扩展实测（`20261218-214653` / `20261218-220727`）

在 `kernel_veth.py` 接入 `--seed <u64>`（严格校验 `0 < seed < 2^64 - 1`）并注册 `burst20_{raw,split}_{cubic,bbr}`（映射 `profiles.json` 中 `burst-gemodel-20`：40 ms ± 10 ms、100 Mbps、`p=5% / r=20% / 1-h=70% / 1-k=0.1%`）后，完成复测（`crates/`、`Cargo.lock` 及 Gate 2 门槛均未改动；全部双侧守恒、`qlen=0`、`backlog=0`、反向 `tc_drop=0`）：

### 前置 0% 校准复验（`20261218-214653`，4/4 PASS）

| 0% 臂 | 15 秒业务 Mbps | Echo RTT (ms) | 前向 UDP 发 / qdisc 丢 / 对端实收 | 日志 SHA-256 前 16 位 |
| --- | ---: | ---: | ---: | --- |
| `zero_raw_cubic` | **85.930206** | 80.335 | 271,901 / **0** / 271,901 | `8fbfb20be3e0a568` |
| `zero_split_cubic` | **92.632292** | 80.278 | 279,213 / **0** / 279,213 | `44d03c2f351b8fcf` |
| `zero_raw_bbr` | **85.404431** | 80.419 | 283,453 / **0** / 283,453 | `50cf126e15dc9d52` |
| `zero_split_bbr` | **92.772313** | 80.291 | 286,165 / **0** / 286,165 | `d6d6292e4b28327f` |

### 多随机种子 15% / 25%（`20261218-214653`）与突发丢包 `burst-gemodel-20`（`20261218-220727`）

| 场景与种子 | Raw BBR (Mbps) | Split BBR (Mbps) | Split / Raw | Split 前向发 / 丢 / 收 | 状态与日志 SHA-256 前 16 位（Raw / Split） |
| --- | ---: | ---: | ---: | ---: | --- |
| `loss15` / `36053031` | 0.193110 | **56.072579** | **290×** | 200,730 / 55,758 / 144,972 | **≥40 Mbps 达标**（`675ae474dde9cb5f` / `d0e026eea26e0d8d`） |
| `loss15` / `36053032` | 0.206520 | **57.021526** | **276×** | 196,660 / 52,166 / 144,494 | **≥40 Mbps 达标**（`314a3c3bdb4f7d06` / `90e2c693a4c4d96c`） |
| `loss25` / `36053031` | 0.123688 | **44.186048** | **357×** | 163,465 / 49,668 / 113,797 | **≥20 Mbps 达标**（`6a9674ca33060217` / `643c788a31fd7a75`） |
| `loss25` / `36053032` | 0.107933 | **39.704850** | **368×** | 162,389 / 51,362 / 111,027 | **≥20 Mbps 达标**（`96d0457cfc1e9dc7` / `590126d460dcf54c`） |
| `burst20` / `36053030` | 0.417140 | **45.385184** | **109×** | 159,476 / 42,714 / 116,762 | **≥20 Mbps 达标**（`719fc21170a48acc` / `cf84c212f54202ba`） |
| `burst20` / `36053031` | 0.236287 | **43.101718** | **182×** | 143,324 / 34,505 / 108,819 | **≥20 Mbps 达标**（`f30330f6ff42426b` / `07e5be9ddd9cf68e`） |

原始日志位于本地 `docs/benchmarks/raw/g2-veth-*-20261218-214653.log` 与 `docs/benchmarks/raw/g2-veth-burst20_*-20261218-220727.log`。边界说明：以上均为 WSL2 私有 veth 原生内核 netem 实测，跨物理链路复验仍待真实硬件环境执行；所有 `C5_VETH_*` 输出均显式保留 `gate=NOT_EVALUATED`。

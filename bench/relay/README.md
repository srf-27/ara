# S2-3A · 单跳转发与混跑夹具

常规回环用例覆盖 UDP 转发、篡改及重放拒绝。Linux `relay::hop::paired` 和 `mixed::live::paired` 由 `bench/mixed/netns.py` 在固定私有拓扑启动，核对 namespace、veth、地址与路由。switch 必须使用认证中继，其余场景需另查是否传入中继和双向转发计数。[WAN 夹具](wan.rs)单独测跨机回声，不能证明两条独立路径。见[事件口径](../../docs/benchmarks/reports/s2-3b.md)。

单独复跑切换诊断：`sudo unshare --net --mount -- python3 -B bench/mixed/netns.py <s2_3a_mixed测试二进制> switch <s2_3a测试二进制>`。固定 1 Mbps 设备预算，要求实际认证中继；JSON 记录两路唯一收发、旧路关闭与新路首包，以及双端独立 QUIC 连接校验。不计入 S2-3B 正式门禁。

```powershell
$env:CARGO_TARGET_DIR = "target/codex"
$log = "docs/benchmarks/raw/s2-3a.log"
New-Item -ItemType Directory -Force docs/benchmarks/raw | Out-Null
cargo +1.95.0 test --locked -p ara-relay -p ara-core *>> $log
cargo +1.95.0 test --locked --release -p ara-relay --test s2_3a relay::measure::resident_table -- --ignored --exact --nocapture *>> $log
cargo +1.95.0 test --locked --release -p ara-relay --test s2_3a relay::measure::hot_path -- --ignored --exact --nocapture *>> $log
cargo +1.95.0 test --locked --release -p ara-relay --test s2_3a relay::measure::published_forward -- --ignored --exact --nocapture --test-threads=1 *>> $log
cargo +1.95.0 test --locked --release -p ara-core --test s2_3a_mixed compare_layouts -- --ignored --exact --nocapture *>> $log
```

## 中继口径

[measure.rs](measure.rs) 当前对照 `blake3-uncached`、`blake3-keyed-128-prod` 和 `blake3-keyed-128-ref`，均为 keyed BLAKE3。旧 HMAC 结果只属于旧版。`Relay::new` 的固定绑定集合最多 1024 条；`RelayEngine` 默认容量已对齐 100,000 Allocation / 500,000 路由，新增 `relay_engine_full_table` release 忽略用例（按 12,500 源 IP 遵守真实时钟 `control_ops_per_sec=16` 建表、均匀遍历与续期并记录 RSS 差额，输出 `nic_gate=NOT_EVALUATED`）。

独立判定入口为 [evaluate_s2_3a.py](evaluate_s2_3a.py)（单测 `python3 -B -m unittest discover -s bench/relay -p "test_*.py" -v`，已接入 Linux/Windows CI），按 `FAIL (1) > INVALID (2) > BLOCKED (3) > REVIEW_REQUIRED (0)` 校验 12 格矩阵（含 `hops=2` 三组受压模式）、7 类安全负例、精确整数吞吐/pps/续期/轮转与跨跳守恒；非物理或缺失硬件 `perf` 计数时严格返回 `BLOCKED (3)`。

- `PUBLISHED_FORWARD` 直接调用发布库 `ara_relay::Relay::forward`，不是下述 `Relay<M>` 对照夹具或单独认证档。固定两个回环地址绑定，不创建 Socket。64、128、256、512、1200 和 1400 B 六档（每帧含 28 B RelayHeader，不含 UDP/IP 头），每档 3 轮、每轮每向 2048 帧，计入查路、原地验签/防重放、真实字节额度判定与重签；预生成和接收端验证不计时。逐包核对出向地址、句柄、连续计数和完整内容，任何意外丢弃均判失败。只记录单线程内存路径，不是 UDP、10GbE 或正式门禁结果。
- `MICRO` 帧长含 28 B 头。预签名不计时。每轮 128 个 Allocation、1024 条 Route，32,768 个不同计数器/路由组合，5 轮取中位样本。热路径含解码、查表、来源和到期检查、认证、128 位防重放、字节限额、出站计数与重签。合法帧被限额拒绝后也不得复用计数。三组都覆盖 12 B 前缀和全部载荷，截左 16 B。
- `cycles_pkt` 在 Windows 读取 QueryThreadCycleTime 增量。Linux 缺值不得用 MHz 换算。`single_worker_Mpps = 1000/ns_pkt` 只描述单线程调用。`auth_replay_sign_ns` 来自另一次预解码计时，`paired_ratio_pct` 可能超过 100%，不能当作同轮 MAC CPU 占比。
- `TABLE` 在独立进程加载 100,000 项 Vec 和 500,000 项有向 HashMap，报告 WorkingSetSize 或 VmRSS 差额。结构字节数不含哈希表余量、分配器和间接存储。该夹具未测生产路由表持有同等状态时的转发性能。
- 单包回环验证真实 UDP 收发；微基准没有套接字。8C/10GbE 1200 B ≥7 Gbps、小包 ≥1 Mpps、MAC CPU ≤25% 都须独立实机链路及同次采样，不能外推。

## 混跑夹具的证明范围

以下回环负载用于检查接口与记账。`mixed::live` 的 single 和 dual 还使用不同发送窗口与退避。须另做相同参数的隔离对照并报告并发文件吞吐。两类夹具均不能代替[完整混跑与自动熔断验收](../../docs/architecture/acceptance.md)。

在 `crates/ara-core/tests` 下按 `s2_3a_mixed.rs` 的路径引用 `mixed.rs`，由 Tokio 调用 `mixed::run(Config { layout: Layout::Dual, ..Config::default() }).await -> Report`。只用于可信的有界测试；参数越界或整个试次超过 30 秒断言失败。不要把本模块编入生产代码。

- 单路共用一条绑定连接，双路为 QD 数据报与 QB 可靠单向流，流优先级 −1。可选 `duplicate` 另建一条绑定 QD，不借用 QB。所有连接共用回环端点，不代表独立物理路径。默认 512 个 P1、4 ms 间隔、112 B 合成体 + 16 B Overlay、20 ms 截止，4 MiB 可靠流，8 KiB 块。每次以首个有效副本计一次；在发送截止后排空至少 100 ms。无物理丢包注入。
- 默认 `device_bytes_per_sec=2_000_000`，`burst_bytes=32_768`，以应用接纳字节计量，含每个副本，不含 QUIC 重传、ACK 或协议开销。P3 使用总额与 7/8 子额度，只有 P3 可等候。P1 不排队等待额度，不用阻塞式发送；主发成功且无分片、净载荷 ≤256 B、不同连接、空间和预算充足、熔断器放行时才追加副本。不替代生产网卡整形。
- `Loss::None`、`Independent { primary_bp, standby_bp }`、`Coincident { both_bp }` 按万分比在接收后擦除。种子默认 23，固定 Rust 版本，按顺序号及路径计算；共同模式复用同一判决。熔断器用**模拟结果**反馈，只看双发成功对；每 32 对中主丢 ≥4 且同时丢失占主丢 ≥75%，停副本 1 秒，再探测。这里没有真实链路反馈估计。
- `MIX` 每臂一行。`sent` 为本地提交的主包数；`delivered` 为按期交付，`missed = games - delivered`，含未发、丢失、晚到；`late` 单列。p50/p95/p99 最近秩取所有去重后到达样本，从计划发送时刻计，含调度延迟；结构为 Option<Duration>，默认试次输出微秒。`in_bulk` 为流接收期间到达的唯一包数。流 goodput 为完整校验的有效位数除试次起点至流接收完成的秒数。`redundant_bytes` 为成功追加副本的应用字节，`suppressed` 只计主包已提交、异路可发且主包扣费后预算仍够、仅因熔断未追加的尝试。熔断判定与统计共用同一时刻，计数随调度变化，`duplicate_arrivals` 为收到的重复副本。`admitted_bytes` 和 `budget_bound` 比较整个观察窗的已提交应用字节与总额度上界。

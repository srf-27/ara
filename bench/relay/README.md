# S2-3A · 本机协议和混跑夹具

只有 `ara-relay`、`ara-core` 集成测试引用本目录。真实 UDP 和 Quinn 只绑定本机回环临时端口，密钥和身份是测试输入。无外部目标参数，不启用生产服务，不改 C1 算法、系统路由或设备。运行程序时使用独立目标目录，输出重定向到本地忽略日志：

```powershell
$env:CARGO_TARGET_DIR = "target/codex-s2-3a"
$env:CARGO_BUILD_JOBS = 3
$log = "docs/benchmarks/raw/s2-3a.log"
New-Item -ItemType Directory -Force docs/benchmarks/raw | Out-Null
cargo +1.95.0 test --locked -p ara-relay -p ara-core *>> $log
cargo +1.95.0 test --locked --release -p ara-relay --test s2_3a relay::measure::resident_table -- --ignored --exact --nocapture *>> $log
cargo +1.95.0 test --locked --release -p ara-relay --test s2_3a relay::measure::hot_path -- --ignored --exact --nocapture *>> $log
cargo +1.95.0 test --locked --release -p ara-core --test s2_3a_mixed compare_layouts -- --ignored --exact --nocapture *>> $log
```

## 中继口径

- `MICRO`：帧长含 RelayHeader 28 B，不含 UDP/IP；另列净载荷。预签名不计时。每轮 128 个 Allocation、1024 条 Route 顺序轮用，32,768 个不同计数器/路由组合，5 轮按纳秒取中位样本。热路径含头解码、查表、来源和双端到期检查、入站认证、128 位防重放、源端 governor 字节额度、出站计数和独立密钥重签、原地换头。合法数据即使随后被限额拒绝，入站计数也不可复用。C1 逐跳 HMAC 直接用 ReplayWindow / sign_relay；BLAKE3 实验组只替换认证实现，同样认证 12 B 前缀与全部载荷，截左 16 B，恒时比较，另测同样的窗口边界。无协商或回退。
- `cycles_pkt` 在 Windows 取 QueryThreadCycleTime 增量，不用 MHz 换算；不支持时标记 NOT_MEASURED。单线程未绑核，`single_worker_Mpps = 1000/ns_pkt`，不是多核心或网卡吞吐。`auth_replay_sign_ns` 为另一次预解码、预解析路由引用的认证+重放+重签计时。`paired_ratio_pct` 可能超过 100%，不是同次 CPU 采样占比，不能判断 MAC 门槛。
- `TABLE` 在独立进程加载 100,000 项 Vec 和 500,000 项有向 HashMap，报告实测进程驻留基线、加载后值和差额。Windows 为 WorkingSetSize，Linux 为 VmRSS；结构值字节数不含哈希表余量、分配器和间接存储。只用 C1 窗口值对照 83.92 MiB。
- 单包回环验证真实 UDP 收发；微基准没有套接字。8C/10GbE 1200 B ≥7 Gbps、小包 ≥1 Mpps、MAC CPU ≤25% 都须独立实机链路及同次采样，不能外推。

## 混跑接口供 S2-3B 引用

在 `crates/ara-core/tests` 下按 `s2_3a_mixed.rs` 的路径引用 `mixed.rs`，由 Tokio 调用 `mixed::run(Config { layout: Layout::Dual, ..Config::default() }).await -> Report`。只用于可信的有界测试；参数越界或整个试次超过 30 秒断言失败。不要把本模块编入生产代码。

- 单路共用一条绑定连接，双路为 QD 数据报与 QB 可靠单向流，流优先级 −1。可选 `duplicate` 另建一条绑定 QD，不借用 QB。所有连接共用回环端点，不代表独立物理路径。默认 512 个 P1、4 ms 间隔、112 B 合成体 + 16 B Overlay、20 ms 截止，4 MiB 可靠流，8 KiB 块。每次以首个有效副本计一次；在发送截止后排空至少 100 ms。无物理丢包注入。
- 默认 `device_bytes_per_sec=2_000_000`，`burst_bytes=32_768`，以应用接纳字节计量，含每个副本，不含 QUIC 重传、ACK 或协议开销。P3 使用总额与 7/8 子额度，只有 P3 可等候。P1 不排队等待额度，不用阻塞式发送；主发成功且无分片、净载荷 ≤256 B、不同连接、空间和预算充足、熔断器放行时才追加副本。不替代生产网卡整形。
- `Loss::None`、`Independent { primary_bp, standby_bp }`、`Coincident { both_bp }` 按万分比在接收后擦除。种子默认 23，固定 Rust 版本，按顺序号及路径计算；共同模式复用同一判决。熔断器用**模拟结果**反馈，只看双发成功对；每 32 对中主丢 ≥4 且同时丢失占主丢 ≥75%，停副本 1 秒，再探测。这里没有真实链路反馈估计。
- `MIX` 每臂一行。`sent` 为本地提交的主包数；`delivered` 为按期交付，`missed = games - delivered`，含未发、丢失、晚到；`late` 单列。p50/p95/p99 最近秩取所有去重后到达样本，从计划发送时刻计，含调度延迟；结构为 Option<Duration>，默认试次输出微秒。`in_bulk` 为流接收期间到达的唯一包数。流 goodput 为完整校验的有效位数除试次起点至流接收完成的秒数。`redundant_bytes` 为成功追加副本的应用字节，`suppressed` 只计主包已提交、异路可发且主包扣费后预算仍够、仅因熔断未追加的尝试。熔断判定与统计共用同一时刻，计数随调度变化，`duplicate_arrivals` 为收到的重复副本。`admitted_bytes` 和 `budget_bound` 比较整个观察窗的已提交应用字节与总额度上界。

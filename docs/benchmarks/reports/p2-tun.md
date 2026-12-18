# P2 · TUN 批量收发实验（S2-4）

## 2026-12-18 原生 Linux 复测

WSL2、杭州和北京两台 KVM 均在私有网络及挂载命名空间完成生命周期和三组内核往返。双队列已分别以关闭、启用 offload 运行。启用时读取的开关均为 true，未计数实际聚合的段数。原始记录位于本地 `docs/benchmarks/raw/`：`g2-tun1.log`、`g2-tun2.log`（WSL2），`g2-native.log`、`g2-native2.log`（两台 KVM）。两轮共 18 个样本，每个核验 32,768 包、45,875,200 B。两台 KVM 的双队列无 offload 为 1,109.736–1,231.657 Mbps，启用后为 867.355–983.799 Mbps；这是各 VM 内的往返，不是两机间链路，吞吐不同也不能用来判定等吞吐 CPU 门槛。Wintun、物理 1 GbE 和等吞吐绑定基线仍为 BLOCKED。

`tun_lifecycle.sh` 要求三组样本均有 `comparison=VALID`：实际 TCP/UDP offload 开关符合该组请求，且每条队列都处理过包。未满足只否定本次对照的有效性，不把它解释为设备收发故障。每组由 8 个 UDP 流各发 128 轮 × 32 包，校验轮次、序号、重复和 1400 B 全部载荷。原生接收在无 virtio 时，首包后非阻塞地继续读取，最多 64 包或 200 µs。进程 CPU 取 /proc/self/stat 同窗用户态与内核态时钟增量，含发包和校验开销。

## 2026-12-17 原有记录

**Linux 双队列生命周期、单队列 IPv4/UDP 实包往返和设备移除后重新打开均通过。物理吞吐仍为 BLOCKED。** 2026-12-17 在 WSL2 Linux 6.6.87.2 以独立网络和挂载命名空间运行。两代设备各开两个原生队列，检查同一设备、关闭 offload、空闲读超时、工作线程退出及重开。回收后只剩回环接口。

首次运行观察到空闲期流量。仅在新网络命名空间为后续设备关闭默认 IPv6 自动配置后通过。双队列空闲用例遇到任何帧仍会失败。

在同一隔离夹具中，UDP socket 发送 IPv4 数据报，经生产 `OsTunDevice::recv_batch` 读取并由 `send_batch` 回送，校验源地址、端口和完整负载。移除这次新建的 TUN 后，旧实现首次读取错误为 `Other`；修复后返回 `UnexpectedEof`，后续收发均为 `Interrupted`。夹具显式按下一代以同名重开，再次完成 UDP 往返。只有私有命名空间受影响；这不证明守护进程能自动重建接口，也不等于原生读取实际返回零字节。未测 IPv6 业务、GRO/GSO、Wintun 和物理吞吐/CPU。

正式 Linux 客户端现有 `tun observe` 诊断命令，可在下述隔离环境中输出就绪代际、收到的包数和字节数，不记录负载。实测：无流量按总时限退出（`TimedOut`）；移除第一代后自动重开，第二代收到两条 IPv4/UDP 报文共 64 字节；再移除则返回 `UnexpectedEof`，不创建第三代。每例结束只剩回环。即使设置实验标志，默认 WSL 网络命名空间也返回 `PermissionDenied`，没有就绪标记，前后链路不变。此项不验证 VPN/Daemon 自动切换或五秒恢复指标。

Windows Mock 复测核验 320,000 包，每包 1,400 字节，共 448,000,000 字节。共享内存不计作网卡吞吐。

## 复现

从仓库根目录执行。前三条无需真实接口。

```sh
export CARGO_TARGET_DIR=target/codex
cargo +1.95.0 test --locked -p ara-platform
cargo +1.95.0 run --locked -p ara-platform --example tun_fixture
cargo +1.95.0 test --locked -p ara-platform --test linux_tun_lifecycle --no-run
```

Linux 上把最后一条输出的测试可执行文件路径传给 [tun_lifecycle.sh](../../../bench/harness/tun_lifecycle.sh)。启动器需要 `unshare`、`mount`、`ip`、`timeout`、已有 TUN 节点和相应命名空间权限。只在子命名空间绑定只读设备挂载，不改宿主路由。

```sh
sh bench/harness/tun_lifecycle.sh "$test_binary"
```

可选的第二个参数是用**同一份 Linux 源码**编译的 `ara-client`；需要 Python 3 执行真实命令行用例。例：

```sh
cargo +1.95.0 build --locked -p ara-client
sh bench/harness/tun_lifecycle.sh "$test_binary" "$CARGO_TARGET_DIR/debug/ara-client"
```

## 原生对照接入点

- Windows：在已获授权的独立实验环境将 `OsTunDevice` 传入 `ara_platform::batch_bench::run`。实验接口只接受封闭的 `BenchDevice`，不再接受任意阻塞的 `dyn TunDevice`。首包及排空均用 `try_recv`，含首包至多 64 包或 200 µs；无包时可提前唤醒的退避为 1 ms。Wintun 逐包提交，只有已知首包未投递的 WouldBlock 才退避重试。C4 的 `recv_batch` 仍阻塞等待首包。
- Linux：在隔离环境中设定 `ARA_TUN_LAB=isolated`。当前线程的 net、mnt 命名空间均须与可见 PID 1 不同。`/dev/net/tun` 须为已存在的 10:200 字符设备，路径各级不得是符号链接，节点自身为单独、私有、只读且允许设备访问的固定挂载。缺失、身份不符或无法验证即在进入 tun-rs 构造器前失败，避免依赖尝试创建节点。运行中保持挂载和命名空间稳定。
- 在上述隔离环境分别以 `LinuxQueue::open(1, false)`、`open(2, false)`、`open(2, true)` 对照；仅显式调用时创建无地址、内核命名的独立 TUN。每条队列为独立 fd，设置 `set_nonblocking(true)` 后使用 `recv_multiple` 和 `send_multiple`，每队列运行一次 `run`。记录实际 `offloads()` 开关。tun-rs 处理 virtio、拆分与聚合；批写返回字节数而非包数，任何错误（含 WouldBlock、Interrupted）都可能已有部分投递，必须终止实验，禁止重放。未聚合时另核对字节总数；聚合后须以对端逐包确认为准。
- 停机不依赖原生唤醒。驱动返回或展开时先取消循环并释放双向通道，再收回两线程；Windows/Mock 最后仅调用一次 `interrupt()`，保留首次失败。Linux 队列按所有权释放。在途 I/O 报 Interrupted 不属于本轮主动停机，不能算成功。
- 每对工作线程向受控实验驱动提供 `Port::read(timeout)` 和 `Port::try_write(&packets)`。读写各有 4 批容量。写入最多 64 包，满队列整批返回 WouldBlock；Linux GSO 读取可能拆出超过 64 包，写回时须分批。入队不等于对端确认。驱动必须限制等待，在返回前核验所有已交付字节；返回即停止本轮实验，不能把未排空数据计入结果。当前未附带通用转发器或真实对端。

## 2026-12-18 Windows 本机实测与硬件门禁分层核对

- **已有代码与单测覆盖（未改动 `crates/`）**：`crates/ara-platform/src/lib.rs:229-244` 的 `received_packet()` 在 `Ok(0)` 与 `Err(ErrorKind::UnexpectedEof)` 时均调用 `retire()` 并返回 `UnexpectedEof`，`lib.rs:575-588` 已有单元测试 `native_eof_retires_the_generation_but_batch_exhaustion_does_not` 覆盖字面零字节 EOF 语义；`crates/ara-platform/src/batch_bench.rs:177-206` 的 Windows `OsTunDevice::try_read` 同样在首包或排空返回 `Ok(0)` 时报错 `UnexpectedEof`。
- **Windows 本机实测已归档（`docs/benchmarks/raw/g2-s24-win-unit-20261218-225311.log`，Rust 1.95.0，`--locked`，与物理吞吐门禁严格分离）**：
  1. `cargo +1.95.0 test --locked --target-dir target/gemini -p ara-platform -- --nocapture`：`EXIT_CODE_TEST=0`；`src/lib.rs` 单元测试 **36 passed / 0 failed / 1 ignored**（`native_table_read_decode_twice` 默认忽略），其中 `tests::native_eof_retires_the_generation_but_batch_exhaustion_does_not`、`batch_bench::tests::eof_does_not_turn_into_a_successful_empty_batch`、`r3_external_read_interrupt_fails_the_trial` 与 `partial_writes_keep_order_and_shutdown_interrupts_both_threads` 全部通过；`tests/platform.rs` **3 passed / 0 failed**。
  2. `cargo +1.95.0 run --locked --target-dir target/gemini -p ara-platform --example tun_fixture`：`EXIT_CODE_FIXTURE=0`；输出 `source=synthetic_mock physical_gate=NOT_RUN payload_bytes=1400 packets=320000 verified_bytes=448000000 wall_s=0.352444 mock_mbps=10168.980`（合成 Mock 基线，不计作网卡吞吐或 1 GbE 物理门禁）。
  3. **受控 Windows Wintun 生命周期与实包回环已实测归档（`docs/benchmarks/raw/g2-s24-wintun-20261218-231353.log`）**：新增 `crates/ara-platform/tests/windows_wintun_lifecycle.rs`（`cargo +1.95.0 fmt -p ara-platform -- --check` 通过；未授权 `wintun_lab_fails_closed_without_authorization` PASS）；管理员 PowerShell 5.1 设置 `ARA_WINTUN_LAB=1` 执行 `native_windows_wintun_lifecycle`：`EXIT_CODE_WINTUN=0`（4.28 s），输出 `native_wintun_lifecycle=PASS generations=2 udp_round_trip=PASS active_interrupt=PASS reopen_after_drop=PASS physical_gate=NOT_RUN`。验证了真实 Wintun 适配器创建（`198.18.240.1/24`、无路由）、真实 IPv4/UDP 往返校验、阻塞读线程经 `interrupt()` 唤醒并拒绝后续 I/O（`ErrorKind::Interrupted`）、释放拆除后以次代句柄同名重开与二次往返。此项仅作为驱动生命周期与中断证据，**严格不计作 1 GbE 吞吐或等吞吐 CPU 门禁**。

## 尚需采证

在获授权且物理协商为 1 Gb/s 的专用双机链路上，由独立实验驱动对带序号的大包做双向发送和确认。记录主机配置、系统/内核、网卡及驱动版本、MTU、队列数、offload 实际状态、测试窗口、往返的唯一完整数据量、丢失/重复/异常以及两端同窗口 CPU。只计已完整往返且通过内容校验的载荷，不能将收发各加一次。吞吐 Mbps = 往返确认字节 × 8 / 测量秒数 / 10⁶；CPU 核数 = 进程用户与内核 CPU 秒数之和 / 同窗口秒数。

只有实机大包往返 ≥ 850 Mbps 才可记录吞吐通过。同等吞吐下，若 tun-rs 的 CPU 相对绑定基线增加超过 15%，或已实证不能可靠中断 / 恢复 EOF，则附原始数据并建议切换。缺任一对照不可推定通过，也不可据此声称必须切换。

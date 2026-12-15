# P2 · TUN 批量收发实验（S2-4）

**原生性能验收：BLOCKED。** 此处只验证线程交接和批量边界。没有经确认的双机 1 GbE 实验链路，也未获得专用 Wintun / Linux TUN 实机环境；没有安装驱动、修改系统路由或在现有网卡发包。内存数据不能替代 850 Mbps 门槛。

## 覆盖范围

| 证据 | 状态 | 结论 |
| --- | --- | --- |
| Windows x86_64 · 内存双队列和线程 | PASS | 10 项单测 + 3 项集成测试；首唤醒失败、外部中断、未知进度发送、挂载记录解析及缺失/错误节点拒绝均覆盖 |
| Windows Wintun · 1 GbE 大包往返 | NOT RUN | 未测吞吐、CPU、原生中断唤醒延迟和 EOF 重建 |
| Linux TUN · 多队列，GRO/GSO 分别开关 | NOT RUN | 当前 Windows 工具链未安装 GNU/Linux target；仅核对锁定依赖的源接口，未编译或运行 Linux 路径 |
| 同吞吐下与 wintun-bindings 0.7.41 的 CPU 差 | NOT RUN | 没有 A/B 数据，不作切换结论，不新增绑定依赖 |

本次 Windows 环境：NT 10.0.26300.0（26H2），i9-13900H，20 逻辑处理器，Rust 1.95.0 MSVC。驱动清单包含 Intel Wi-Fi 6 AX203 与 ASIX USB to Gigabit Ethernet Family Adapter；清单不是已接入、协商速率或使用该网卡的证据。Linux 主机、网卡和内核版本尚未取得。

## 可复现实验

在工作区根目录运行，以下命令均不创建真实接口：

```sh
cargo +1.95.0 --locked fmt -p ara-platform --check
cargo +1.95.0 test --locked -p ara-platform
cargo +1.95.0 clippy --locked -p ara-platform --all-targets --no-deps -- -D warnings
cargo +1.95.0 run --locked -p ara-platform --example tun_fixture
```

R-3 原始日志：`docs/benchmarks/raw/s2-4-r3.log`。在初版候选上，`cargo +1.95.0 test --locked -p ara-platform --lib r3_` 的 3 项用例先失败（重复触发 3 次、外部中断被吞、发送错误被覆盖），修复后全部通过。随后加强断言：首个且唯一的触发必须发生在两工作闭包均释放之后。挂载解析与缺失/错误路径测试只读取元数据；Windows 没有执行 Linux 命名空间或字符设备身份检查。

Windows debug 离线入口 `tun_fixture` 每包验证 1,400 字节合成载荷的内容与次序，共 320,000 包、448,000,000 字节。初版程序计时 1.152450 秒（旧日志 `docs/benchmarks/raw/s2-4.log` 保留）。R-3 首次改为独立短退避后耗时 18.553746 秒：驱动逐批等待回送，空队列轮询无法由新入队立即唤醒。仅在 Mock 读端复用已有入队通知（等待上限 1 ms，不依赖中断事件），相同入口复测为 1.167689 秒。两个 R-3 样本都保留在上述新日志中。三次均共享 Bytes 存储，**不含设备复制、物理网络或远端回送**。不能从这个差异推断实际链路性能或 CPU 开销。

## 原生对照接入点

- Windows：在已获授权的独立实验环境将 `OsTunDevice` 传入 `ara_platform::batch_bench::run`。实验接口只接受封闭的 `BenchDevice`，不再接受任意阻塞的 `dyn TunDevice`。首包及排空均用 `try_recv`，含首包至多 64 包或 200 µs；无包时可提前唤醒的退避为 1 ms。Wintun 逐包提交，只有已知首包未投递的 WouldBlock 才退避重试。C4 的 `recv_batch` 仍阻塞等待首包。
- Linux：只接受已获授权且由实验室预先隔离的环境，显式设定 `ARA_TUN_LAB=isolated`。当前线程的 net、mnt 命名空间均须与可见 PID 1 不同。`/dev/net/tun` 须为已存在的 10:200 字符设备，路径各级不得是符号链接，节点自身为单独、私有、只读且允许设备访问的固定挂载。缺失、身份不符或无法验证即在进入 tun-rs 构造器前失败，避免依赖尝试创建节点。实验室须保持挂载和命名空间稳定；预检不防御同权限的并发重挂载。
- 在上述隔离环境分别以 `LinuxQueue::open(1, false)`、`open(2, false)`、`open(2, true)` 对照；仅显式调用时创建无地址、内核命名的独立 TUN。每条队列为独立 fd，设置 `set_nonblocking(true)` 后使用 `recv_multiple` 和 `send_multiple`，每队列运行一次 `run`。记录实际 `offloads()` 开关。tun-rs 处理 virtio、拆分与聚合；批写返回字节数而非包数，任何错误（含 WouldBlock、Interrupted）都可能已有部分投递，必须终止实验，禁止重放。未聚合时另核对字节总数；聚合后须以对端逐包确认为准。
- 停机不依赖原生唤醒。驱动返回或展开时先取消循环并释放双向通道，再收回两线程；Windows/Mock 最后仅调用一次 `interrupt()`，保留首次失败。Linux 队列按所有权释放。在途 I/O 报 Interrupted 不属于本轮主动停机，不能算成功。
- 每对工作线程向受控实验驱动提供 `Port::read(timeout)` 和 `Port::try_write(&packets)`。读写各有 4 批容量。写入最多 64 包，满队列整批返回 WouldBlock；Linux GSO 读取可能拆出超过 64 包，写回时须分批。入队不等于对端确认。驱动必须限制等待，在返回前核验所有已交付字节；返回即停止本轮实验，不能把未排空数据计入结果。当前未附带通用转发器或真实对端。

## 尚需采证

在获授权且物理协商为 1 Gb/s 的专用双机链路上，由独立实验驱动对带序号的大包做双向发送和确认。记录主机配置、系统/内核、网卡及驱动版本、MTU、队列数、offload 实际状态、测试窗口、往返的唯一完整数据量、丢失/重复/异常以及两端同窗口 CPU。只计已完整往返且通过内容校验的载荷，不能将收发各加一次。吞吐 Mbps = 往返确认字节 × 8 / 测量秒数 / 10⁶；CPU 核数 = 进程用户与内核 CPU 秒数之和 / 同窗口秒数。

只有实机大包往返 ≥ 850 Mbps 才可记录吞吐通过。同等吞吐下，若 tun-rs 的 CPU 相对绑定基线增加超过 15%，或已实证不能可靠中断 / 恢复 EOF，则附原始数据并建议切换。缺任一对照不可推定通过，也不可据此声称必须切换。

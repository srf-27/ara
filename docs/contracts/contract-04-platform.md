# Contract 4 · 平台 TUN 设备与网络协调

[ara-platform](../../crates/ara-platform/src/lib.rs) 封装宿主 L3 虚拟网卡与期望状态网络协调器。所有公开类型与 trait 均不暴露 Windows Wintun 会话/适配器 `HANDLE`、`NET_LUID`、Unix `RawFd`/`BorrowedFd` 或底层 `tun_rs::SyncDevice`，防止调用方绕过代际生命周期与中断语义直接操作裸句柄。

## 批量收发与中断

`TunDevice` 要求 `Send + Sync`，允许读线程、写路径与协调器并发共享同一设备实例：

- `recv_batch(&self, packets: &mut [PacketBuffer]) -> std::io::Result<usize>`：输入空切片立即返回 `Ok(0)`。非空时阻塞等待至少 1 个 L3 IP 包或中断信号，随后非阻塞排空当前已就绪包并写入 `packets[..n]`（`1 <= n <= packets.len()`）。
- `send_batch(&self, packets: &[PacketBuffer]) -> std::io::Result<usize>`：输入空切片立即返回 `Ok(0)`。逐包校验长度在 `1..=mtu()` 字节内并投递。若已成功投递 `k > 0` 个包后遇到队列满、非法长度或中断，返回 `Ok(k)` 保留已发生进度；仅首包失败时返回 `Err`。
- `interrupt(&self) -> std::io::Result<()>`：触发跨线程中断事件，立即唤醒阻塞中的 `recv_batch` 并令后续收发失败。
- `mtu(&self) -> u16`：无系统调用地读取当前代际生效的 L3 MTU。

| 结果或 ErrorKind | 含义 | 调用方动作 |
| --- | --- | --- |
| `Ok(n)` | 已读取或已投递前 `n` 个原始 IP 包 | 仅推进 `&packets[n..]`，不重发已完成部分 |
| `InvalidInput` | 空包、超过当前 `mtu()`，或配置低于协议最小 MTU | 修正分片/MTU 配置，同参数重试无效 |
| `WouldBlock` | 首包即遇设备发送缓冲满 | 退避或按流量类别丢弃，禁止忙等 |
| `UnexpectedEof` | 原生系统接口已结束读取，或 Linux 已确认当前 TUN 句柄脱离设备；旧代际被中断 | 若本批已收到数据，先处理已返回的包；后续收发返回 `Interrupted`，切换代际 |
| `Interrupted` | 设备已被 `interrupt()` 终止或正被新代际替换 | 退出旧代际收发循环，切换至最新 `DeviceGeneration` |

## 期望状态协调与代际

`DeviceGeneration(u64)` 从 `1` 起严格单调递增，禁止为 `0` 或回绕。`DesiredNetwork` 描述 Ara 托管网卡的目标地址集合、托管路由前缀、MTU 与 `disable_offload`（对应 [C7](contract-07-ipc.md) 的 `Policy.disable_offload`）。协调范围严格限定在 Ara 自管网卡与路由，不触碰宿主非托管路由。

- MTU 下限：纯 IPv4 配置要求 `mtu >= 576`；只要地址或路由含 IPv6，按 RFC 8200 §5 要求 `mtu >= 1280`。校验失败返回 `InvalidInput`，不改动当前生效设备与已应用配置。
- `NetworkReconciler::observe(&self)` 返回有界 Tokio `broadcast::Receiver<NetworkChanged>`，传递 `Link`、`Address`、`Route`、`Mtu`、`DeviceLost` 与 `RepairRequested`。慢消费者收到 `Lagged(n)` 时合并触发一次 `reconcile` 即可。
- `NetworkReconciler::reconcile(&mut self, desired: &DesiredNetwork) -> std::io::Result<DeviceGeneration>` 将路由按网络前缀规范化去重后收敛到目标状态：
  - 当前设备健康且 `disable_offload` 未变化时，原地幂等收敛地址、路由与 MTU，保持 `DeviceGeneration` 不变，不中断在途收发。
  - 首次建卡、收到 `DeviceLost`、旧卡已 `interrupt()` 或 `disable_offload` 翻转时，先中断旧设备，再创建新设备实例并返回递增后的 `DeviceGeneration`。

## Linux 隔离实验路由

`OsTunDevice::observe_isolated_lab_route` 在安装固定实验路由前订阅当前设备所在私有网络命名空间的链路和 IPv4 路由通知。CLI 在同一线程等待 TUN 或通知，每批最多读取 64 条提示，两次通知审计至少间隔 50 ms。通知溢出也触发核查。只有重新读取内核状态、确认设备归属且固定前缀缺失后，才允许独占添加并回读。既存冲突行不覆盖。设备重开时重新订阅。

## Windows 只读观测

Windows 上，`OsTunDevice::observe_windows_link(&self) -> std::io::Result<WindowsLinkObservation>` 读取已打开设备的地址和 MTU。地址排序去重，仅查询存在的地址族。结果类型位于 `ara_platform::windows_observation`。

- `AddressMtu` 携带设备对象的代际、地址和各地址族的可选 MTU。分次读数不构成原子快照，不能据此认领网卡或修改路由。
- 采样前后若发现该设备已中断，返回 `Interrupted(generation)`。`loss_event()` 只将这一项转换为对应代际的 `RecoveryEvent::DeviceLost`。其他读取错误原样返回。

## 离线验证

`OsTunDevice` 在内部封装 `tun_rs::SyncDevice` 与 `InterruptEvent`（Unix 打开时启用 `set_nonblocking(true)` 以确保并发 `poll` 响应中断管道）。`MockTunDevice` 与 `MockNetworkReconciler` 以有界双队列加条件变量在无特权用户态完整复现批量读写、MTU 拒绝、背压、跨线程 `interrupt()` 唤醒及代际切换，详见 [平台测试](../../crates/ara-platform/tests/platform.rs)。

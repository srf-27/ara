# Contract 3 · 对端逻辑会话

[ara-core](../../crates/ara-core/src/lib.rs) 提供可克隆的 `PeerSessionHandle`。同一会话的所有句柄共享有界出站队列、当前快照和事件源。Core 只依赖下层 Ara 包 `ara-proto`、`ara-identity`、`ara-transport`。代理、文件传输、平台和客户端通过公开接口消费会话，Core 不引用这些包。

## 发包与开流

| 操作 | 成功 | 失败 |
| --- | --- | --- |
| `try_send_ip(&self, packet: &IpPacket)` | 同步返回 `Ok(())`，仅代表已入队 | 队列满为 `Busy`，接收端已关闭为 `NotFound` |
| `open_stream(&self, purpose: StreamPurpose).await` | 驱动交付一个 [C2](contract-02-transport.md) 的 `ReliableStream` | 队列满为 `Busy`，接收端关闭或应答端丢弃为 `NotFound`，显式拒绝原样返回驱动的 `ErrorCode` |

错误码沿用 [C1](contract-01-wire.md)。`Busy` 允许稍后重试，`NotFound` 表示本次操作已失去服务方。调用方保留原 IP 包。入队仅浅拷贝不可变载荷并保留 `flow_id` 与 `class`，分类和 IP 语义检查由入口负责。两条队列容量独立，发包积压不占开流名额。

`StreamPurpose` 取 `Control`、`File` 或 `TcpSplit`。它标识本地用途，不增加线路字段，也不授予访问权限。真实会话须已完成 C1 绑定，文件权限取当前 ACL。

开流首次被轮询时尝试入队一次，随后仅等待该请求的单次应答。未应答时会挂起，需要时由调用方设截止时间。取消等待会关闭应答接收端，已入队请求可能仍在队列中。驱动可检查 `reply.is_closed()`，应答发送失败时收回未交付的流。

## 快照与新鲜度

`snapshot(&self) -> SessionSnapshot` 同步取得 `peer_id`、`session_id` 和 `paths: Arc<[PathStatsSnapshot]>`。路径数组按整版替换，旧快照保持不变。空数组表示当前无路径记录。关闭后仍可读最后一版，单凭快照不能判断会话存活。

| PathStatsSnapshot 字段 | 语义 |
| --- | --- |
| `path_id`、`transport` | C1 物理路径实例与 C2 的 QUIC 或 TLS 类型 |
| `rtt`、`jitter` | 往返时延与抖动，均为 `Duration` |
| `loss_ppm` | 每百万包的丢包数，统计生产方提供 0 到 1,000,000 之间的值 |
| `samples` | 这组统计依据的样本数，0 表示无观测 |
| `last_sample_at` | 最近一次采样的本地单调时刻 `Option<Instant>`，不跨进程传递 |

`is_fresh(now, max_age)` 仅在样本数大于零、存在采样时间且 `0 ≤ now − last_sample_at ≤ max_age` 时为真。边界相等仍有效，未来时间无效。阈值由调用者传入。无样本或过期数据不能解释成零时延、零丢包。

## 订阅与测试驱动

`subscribe(&self)` 返回独立的 Tokio broadcast 接收端。先订阅，再读快照。每个接收端只收订阅后的通知。慢订阅者收到 `Lagged(n)` 时重读最新快照，其他订阅者不受影响。

- `SessionEvent::PathsChanged` 在快照替换后发布，允许多次通知对应同一份最新状态。
- `SessionEvent::Closed(reason)` 表达有原因的终止。事件源消失且待读事件耗尽时接收返回 `Closed` 错误，突然退出可能没有原因。

`MockSession::pair(peer_id, session_id, capacity)` 返回普通句柄与离线驱动。正数容量分别用于 IP、开流请求队列和有界广播，广播按 Tokio 的环形缓冲规则取整。驱动用 `sent_ip` 观察出站包，`set_paths` 替换统计，`close(reason)` 关闭入口并发出终止通知。

[集成测试](../../crates/ara-core/tests/session.rs) 示范用 `tokio::join!` 同时驱动 `open_stream` 与 `streams.recv()`。驱动检查 `StreamRequest.purpose`，通过 `reply` 返回 `mock_stream_pair` 的一端或指定错误。整个过程无需网络、证书、TUN 或后台任务。Mock 不产生身份凭证。

## 专用文件 QUIC 连接

`PeerSessionHandle::from_file_quinn` 使用已完成 C1 绑定的专用文件连接，以绑定身份建立快照；它只开放 `File`，不提供 IP 通道、多路径调度或线路 purpose 前缀。发送端在等待 QUIC 流额度前、交付流前复查当前 ACL，接收端仍须凭已认证身份独立校验每个 `File::Offer`，已开流的撤销由业务层执行。连接关闭时驱动发布 `Closed(NotFound)`。

## 本机专用 IPv4/UDP 直连

`PeerSessionHandle::from_local_udp_quinn` 只接受以 `QuinnSession::connect_loopback` 或 `accept_loopback` 消费独占的 `LoopbackQuinnEndpoint`、且已完成 C1 绑定的连接。端点只绑定明确的回环地址，不公开重绑句柄；服务端只接受一次连接。调用方显式批准一对不同的 RFC 1918 或 CGNAT 虚拟 IPv4 地址，交入此次绑定所用的实时快照验证器。当前签名成员快照必须仍把这对地址分配给相应身份；它本身不授予通用路由或方向 ACL，也不借用文件权限。

单一后台任务驱动有界队列。只支持可放入当前 QUIC DATAGRAM 的完整、无选项、未分片 IPv4/UDP；C1 头也计入空间，超限、未知地址、其他协议和开流不受支持。通过授权且有效的重复或过期序列只丢该包，256 位滑窗不影响后续新包。更新快照撤权后，之前排队的包也不能通过 `ClientDataplane::deliver_session_egress` 写入 TUN。

本路径不监听公网、不设置默认路由，也不提供分片重组、远端协调或多路径。使用 `cargo +1.95.0 test --locked -p ara-client --test local_raw_quinn --no-run` 编译测试后，可在带有现成 TUN 设备的 Linux 上用 `sh bench/harness/tun_local_quinn.sh <测试二进制路径>` 执行私有命名空间内的一端真实 TUN 回环。它不验证物理网卡、双端物理 TUN 或 Gate 2 吞吐。

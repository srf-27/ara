# Contract 2 · 物理传输

[ara-transport](../../crates/ara-transport/src/lib.rs) 暴露单条物理路径。一个 `PhysicalTransport` 只能是 `Quic(TransportIo)` 或 `Tls(TransportIo)`，`kind()` 返回对应的 `TransportKind`。两者共享有界收发接口。S1-2 只接入内存驱动和 Quinn 身份适配。路径选择、实际收发循环、TLS 回退分帧与多路复用均不在本契约实现内。

## 数据报入队

`try_send_datagram(&self, packet: &PacketBuffer) -> std::io::Result<()>` 同步尝试一次。长度按完整输入的字节数计算，头部也占预算。先检查路径上限，再尝试预留一个队列槽。成功后浅拷贝 [C1](contract-01-wire.md) 的不可变缓冲区。调用方始终保留原包。

| 结果或 ErrorKind | 含义 | 调用方动作 |
| --- | --- | --- |
| `Ok(())` | 已入本地队列，未确认对端收到 | 不因本次成功重复投递 |
| `WouldBlock` | 队列满，未覆盖旧包 | 由调度方稍后重试、换路或丢弃，禁止忙等 |
| `InvalidInput` | 长度超过 `max_datagram_size`，即使队列满也优先报错 | 同包同上限重试无效，重新选择路径或按 C1 处理分片 |
| `BrokenPipe` | 发送接收端消失或已读到路径终止 | 停止对这条路径投递 |

队列按包数限容，长度按字节另限。接口不等待空间，不为每个包启动任务。TLS 一侧的“数据报”指交给驱动的单个消息边界，未承诺底层提供原生不可靠传输。

## 事件与可靠流

单一消费者调用 `next_event(&mut self).await`，按驱动入队顺序取得 `Option<TransportEvent>`。此顺序不代表网络数据报有序。

- `Datagram(PacketBuffer)` 交付一个完整载荷。上层按相应的 C1 格式验证。
- `IncomingStream(ReliableStream)` 将双向字节流的唯一所有权交给调用方。
- `Closed(ErrorCode)` 交付一次关闭原因。读到该事件或事件源耗尽返回 `None` 后，路径停止收发，后续读均为 `None`。驱动突然退出时可能没有关闭原因。

`ReliableStream` 是 Tokio `Join`，实现 `AsyncRead + AsyncWrite + Send + Unpin`。写端 `shutdown().await` 表达 FIN，对端读完已写字节后得到 EOF，反向仍可发送。用 `into_inner()` 取出独立读、写端。提前丢弃读端表示停止接收，保留写端仍能发包。流本身不解释控制或文件消息，读端须按 C1 的长度上限取帧。

## 身份接入

[QuinnSession](../../crates/ara-transport/src/quinn_session.rs) 的通用入口 `QuinnSession::establish(connecting).await` 等待 Quinn 0.11.12 的 `Connecting` 完成，失败透传 `ConnectionError`。不接受从 `into_0rtt` 取得的裸连接。握手前没有可用于绑定的包装值。

[本机 IPv4/UDP 直连](contract-03-session.md#本机专用-ipv4udp-直连)另用 `connect_loopback` 或 `accept_loopback` 建连。两者保留专用回环端点并核对连接地址，通用入口不会产生这项证明。

调用方必须配置双向验证的 Quinn rustls 后端。双方调用 `session.authorize(&key, context, &trust, timeout).await`，在专用双向流上并发读写 C1 绑定帧并核验 EOF、对端身份和当前签名快照。失败关闭连接，超时返回 `Expired`。成功得到 `BoundQuinnSession`，通过它读取认证身份、收发数据报和开流或接流。文件权限另按 [C6](contract-06-transfer.md) 核对。

底层 `key.bind(&session, context)` 从同一连接的 `side()` 取角色，QUIC 使用 TLS 1.3。`peer_identity()` 必须能还原为证书链，从首项取叶证书。缺失、类型错误或空链返回 `None`，绑定报 `Unauthenticated`。常规 `export_keying_material` 使用身份层给定的标签与上下文，导出 32 B，失败映射为 `Crypto`。导出值不得记录或传输。

TCP/TLS 使用 tokio-rustls 具体客户端或服务端流的 `get_ref().1` 直接调用 `DeviceKey::bind`。两种路径都必须按 C1 以本地期望的上下文和当前有效快照完成 `SessionBinding::verify` 才能授权。

## 离线验证

`MockTransport::pair(kind, max_datagram_size, capacity)` 返回路径与测试驱动。正数 `capacity` 分别约束两个 Tokio MPSC 队列。驱动从 `sent` 读取出站包，向 `events` 注入事件，丢弃驱动模拟断路。`mock_stream_pair(capacity)` 提供一对流，每方向缓存正数个字节。两个独立内存管道使读端丢弃后对端写入得到 `BrokenPipe`。

[内存测试](../../crates/ara-transport/tests/transport.rs) 覆盖两种传输的背压、关闭与双向半关闭。[绑定测试](../../crates/ara-transport/tests/quinn_session.rs) 另用本机 UDP 回环验证双向证书、错误对端拒绝和方向确认值。

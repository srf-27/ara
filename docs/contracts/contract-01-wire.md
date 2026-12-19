# Contract 1 · Ara v1 线路与身份绑定

协议定义在 [ara-proto](../../crates/ara-proto/src/lib.rs)，只依赖 bytes 与 Prost。密钥、验签、绑定与重放状态由 [ara-identity](../../crates/ara-identity/src/lib.rs) 持有。本版不占用 Tokio、Quinn 或数据库接口。

## 类型与边界

| 类型 | 表示与语义 |
| --- | --- |
| `PeerId` | Ed25519 原始公钥 32 B，身份比较使用完整字节 |
| `SessionId` | 16 B 逻辑会话标识 |
| `PathId` / `FlowId` | u64 物理路径实例 / u32 会话内流 |
| `TrafficClass` | 0 Control、1 Realtime、2 Interactive、3 Bulk，对应 P0–P3 |
| `PacketBuffer` / `IpPacket` | 不可变 `bytes::Bytes` / 流 ID、类别和原始 IP 载荷。IP 语义检查归入口分类器 |

统一 `ErrorCode` 为 0 Unspecified、1 InvalidLength、2 UnsupportedVersion、3 InvalidFrame、4 Unauthenticated、5 Forbidden、6 Expired、7 Rollback、8 Replay、9 Crypto、10 Busy、11 NotFound。成功由操作结果单独表达。未知错误码拒绝解析。

## 固定头

[wire.rs](../../crates/ara-proto/src/wire.rs) 的偏移从 0 开始，区间左闭右开。多字节整数均无符号、大端。各 `decode` 先要求输入恰为该头的 `LEN`，再读字段。不能把 Rust 的内存布局当线路格式。完整 Overlay 包用 `OverlayHeader::decode_packet`，返回头、可选分片头及借用的净载荷。

| 头 | 字节区间 | 含义 |
| --- | --- | --- |
| Overlay 16 B | 0..1 / 1..2 | 版本 1 / bit 7 有分片头，bits 6–2 必须为零，bits 1–0 为类别 |
| | 2..4 | body_len，紧随其后的总字节数，含可选分片头，净载荷至少 1 B |
| | 4..8 / 8..16 | flow_id / sequence。同一原包的片和冗余副本共享序号 |
| Fragment 8 B | 0..2 / 2..4 / 4..6 | total_len 原包长度 / offset 字节偏移 / len 本片净长 |
| | 6..7 / 7..8 | index 从 0 开始 / count 取 2–4 |
| Relay 28 B | 0..8 / 8..12 / 12..28 | route_handle / counter / auth_tag 原始 16 B |

分片要求 `index < count`、`len > 0`、`offset + len <= total_len`，拒绝溢出。首片从 0 起，末片恰好结束于总长，前后各片至少保留 1 B。解码完整包时，两个声明长度都要与实际字节数匹配。跨片的索引一致性、无重叠、无空洞与重组预算由 Core 验证，整包去重在重组后进行。

Relay 数据报按 28 B 切出头，剩余字节全部参与认证。每条有向路由使用独立的 32 B 逐跳密钥。`sign_relay` 对 `route_handle_be || counter_be || payload` 做 keyed BLAKE3（`blake3::Hasher::new_keyed`），取最左 16 B。`verify_blake3_keyed_128` 先要求标签恰为 16 B，再做常时间比对（`SESSION_BIND` 握手确认仍保持 `HMAC-SHA256-128` 与 `verify_hmac_sha256_128`）。

同一路由重复发送时可使用 `RelaySigner` 持有出站句柄与 32 B 密钥。输出与 `sign_relay` 逐字节一致。计数器仍由路由维护，换钥或更换句柄时重新创建签名器。

`ReplayWindow` 为每条入站路由保存路由句柄、32 B 密钥与 128 位滑动窗口。`verify` 先匹配路由、验证 MAC，再更新 128 位窗口。最高计数为 H 时，只接收一次 [H−127, H] 内的非负值及任意更大值。首包可为 0，大跳清除旧位。计数禁止绕回，耗尽前必须换密钥和窗口。不可在原密钥下重置窗口。转发下一跳重算头与标签。

## 控制与文件消息

可靠流每条消息使用 4 B 大端长度前缀，长度不含前缀。读端按下表上限检查后取完整消息，再调用相应的 `decode_frame`。Prost 内部按 protobuf 编码，整数标签和 uint 使用 varint。字段号与类型以 [control.rs](../../crates/ara-proto/src/control.rs) 和 [file.rs](../../crates/ara-proto/src/file.rs) 为准。

| 消息 | 最大编码长度 | v1 字段 |
| --- | --- | --- |
| ControlMessage | 65,536 B | oneof 1 SessionBind、2 Probe、3 ProbeAck、4 Close。探测原样回显 u64，关闭携带错误码 |
| SignedSnapshot | 1,048,646 B | 1 原始 payload，2 签名。独立配置分发，不占用 ControlMessage |
| FileMessage | 65,600 B | 1 非零 transfer_id，oneof 2 Offer、3 Accept、4 ManifestPage、5 HaveRanges、6 FileCredit、7 Block、8 Complete、9 Cancel |

Offer 包含仅供展示的名称、u64 总字节数和 32 B 全文件 SHA-256。不得把名称作为打开路径。每块 1 MiB，每个 Block 携带从 0 开始的块号、块内按 64 KiB 对齐的偏移和 1–65,536 B 数据。ManifestPage 从 first_chunk 起连续给出 1–2048 个 32 B 摘要。HaveRanges 只汇报已持久化块，区间升序、不相交、左闭右开。FileCredit 为累计可发送字节上限，0 暂停。接收端按 Offer 校验范围、末块大小、文件 ACL 和哈希，完整校验后才发 Complete。Cancel 携带错误码。

## 身份与配置快照

`DeviceKey` 生成或从 32 B 种子恢复 Ed25519 密钥，经 PKCS#8 交给 rcgen 签发自签证书，SAN 为 `peer.ara`。TLS 必须验证对端证书和私钥持有证明。设备身份取叶证书的 Ed25519 SPKI 公钥，不能依据 SAN 授权。控制面使用独立签名密钥，设备预先固定其公钥。

`NetworkSnapshot` 字段依次为网络 ID 16 B、严格递增版本 u64、失效 Unix 秒 u64、成员表。成员包含 32 B 公钥、4 或 16 B 虚拟 IP 和独立文件权限。签名输入为 ASCII `Ara-Network-Snapshot-v1`、一个零字节和 **原始** Prost payload（1 B–1 MiB）。签名为 64 B Ed25519。

`SnapshotVerifier::apply` 先严格验签再解析，拒绝网络不符、版本不高于记录、已到期、弱公钥、重复成员或重复地址。失败不更改当前配置。调用方按网络与签发者持久化最高版本，首次为 0，重启传入已保存值。时间由本机提供，`now >= expires_at_unix_secs` 即拒绝。授权变更后按当前版本重新决策。

## SESSION_BIND

使用已完成的双向 TLS 1.3 握手及 [RFC 8446 §7.5](https://www.rfc-editor.org/rfc/rfc8446.html#section-7.5) 的普通 Exporter。禁用早期导出。物理连接的 TLS 角色决定顺序，与谁发起逻辑会话无关。[BindContext](../../crates/ara-identity/src/binding.rs) 固定 129 B，无填充、无长度前缀，整数均大端。旧草案的 137 B 上下文会被拒绝。

| 偏移 | 字段 |
| --- | --- |
| 0 / 1 | 版本 1 / 网络 ID 16 B |
| 17 / 33 / 41 | SessionId / PathId / generation u64 |
| 49 / 81 | TLS 客户端 PeerId / client_epoch u64 |
| 89 / 121 | TLS 服务端 PeerId / server_epoch u64 |

```text
K = TLS-Exporter("EXPORTER-Ara-Session-Bind-v1", context, 32)
client_confirmation = HMAC-SHA256(K, ASCII("client"))[0..16]
server_confirmation = HMAC-SHA256(K, ASCII("server"))[0..16]
```

`DeviceKey::bind` 借用 [TlsSession](../../crates/ara-identity/src/tls.rs)，支持 rustls 的 `Connection`、`ClientConnection` 和 `ServerConnection`。tokio-rustls 在合并为通用流前用具体流的 `get_ref().1`。Quinn 由传输层用本地包装类型实现该 trait，在握手完成后映射 `side()`、从 `peer_identity()` 取得证书链首项，并调用 `export_keying_material`。适配器必须从同一条已认证连接取得角色、协议版本、对端证书和导出值，握手未完成时返回 `None`。

双方只发送 `SessionBind { 1 context, 2 confirmation }`，K 不进入消息、日志或凭证。接收方按本地会话核对 ID、代际和 epoch。`DeviceKey::bind` 检查 TLS 版本、本端身份、对端证书和角色。`SessionBinding::verify` 消耗本次绑定，核对上下文和反向确认值，成功授权后才产生私有构造的 `AuthenticatedPeer`。

快照版本仅用于本地防回退，不参与共享上下文。双方在验证时分别读取本地当前有效快照，要求网络匹配且两端都在成员表内。双方版本不同或握手期间更新不影响仍获授权的成员。任一端发现快照过期、网络不符或成员已被撤销，即拒绝绑定。文件授权仍需查询当前 ACL。

## 黄金向量

空格仅用于分组。可执行示例见 [固定头](../../crates/ara-proto/tests/wire.rs)、[Prost](../../crates/ara-proto/tests/messages.rs)、[MAC](../../crates/ara-identity/tests/mac.rs) 与 [双向握手](../../crates/ara-identity/tests/identity.rs)。

| 输入 | 十六进制输出 |
| --- | --- |
| P1 分片，body 264 B | `01 81 0108 01020304 05060708090a0b0c` |
| 原长 1280，末片偏移 1024，长 256 | `0500 0400 0100 01 02` |
| Relay（keyed BLAKE3-128），密钥依次为 00 至 1f，payload 为 deadbeef | `0102030405060708 090a0b0c 8bd5cde59d8626f6ae19313087749218` |
| [RFC 4231 用例 5](https://www.rfc-editor.org/rfc/rfc4231.html#section-4.6)，20 个 0c，ASCII `Test With Truncation` | `a3b6167473100ee06e0c796c2955552b` |
| Probe 150 / 任务 1 FileCredit 65536，均不含长度前缀 | `109601` / `080130808004` |

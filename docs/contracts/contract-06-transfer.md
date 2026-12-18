# Contract 6 · P2P 文件传输引擎

[ara-transfer](../../crates/ara-transfer/src/lib.rs) 在 [C2](contract-02-transport.md) 可靠流上传输 [C1](contract-01-wire.md) `FileMessage`，文件流量不经过 TUN 或 [C3](contract-03-session.md) 的 `try_send_ip`。`TransferEngine::offer` 用 `PeerSessionHandle::open_stream(StreamPurpose::File)` 开流。`receive_bound_resumable` 从已绑定的专用 QUIC 连接接流。接收外部读写流的底层接口由调用方先完成身份和权限校验。

## 流分帧与路径安全

- 每帧在 `ReliableStream` 上使用 4 B 大端无符号长度前缀加 Prost 编码正文，长度不含前缀。发送端以 `Message::encoded_len()` 校验 `1..=FileMessage::MAX_LEN`（`65,600 B`），禁止使用 `std::mem::size_of` 判断帧长。
- 接收端 `read_file_frame` 先区分帧边界干净 EOF（返回 `Ok(None)`）与半帧截断（`InvalidFrame`），在分配载荷缓冲前先检查 `1..=FileMessage::MAX_LEN`（超限返回 `InvalidLength`），随后交由 `FileMessage::decode_frame` 校验非零 `transfer_id` 与变体约束。
- `TransferRequest { display_name, size, sha256 }` 中的 `display_name` 必须非空且不含 NUL 字节，仅作 UI 展示元数据，任何层均禁止将其拼接或解释为文件系统路径。真实文件读写须经 [C7](contract-07-ipc.md) 的受限句柄授权。

## 引擎接口与状态转换

`TransferEngine::new(capacity)` 以正整数 `capacity` 同时约束最大并发活跃任务数与有界事件广播队列。引擎由调用方独占（`&mut self`）驱动异步方法，内部不跨 `.await` 持有互斥锁，也不为单帧派生后台任务。

| 操作 | 线路动作 | 状态与结果 |
| --- | --- | --- |
| `offer(&mut self, session, request).await` | 校验请求与活跃容量（满返 `Busy`），调用 `open_stream(StreamPurpose::File)`，写入 `File::Offer` | 登记为 `Offered`，发布 `TransferEvent::Offered`，返回非零单调递增 `transfer_id`；开流或写流失败不残留任务 |
| `pause(&mut self, transfer_id).await` | 仅允许发送 FIN 前的 `Offered` 或 `Active`，有未写完的块时返回 `Busy`，否则写入 `File::FileCredit(0)` | 置 `credit = 0`、状态转 `Paused`，发布 `TransferEvent::Paused` |
| `resume(&mut self, transfer_id).await` | 仅允许 `Paused`，写入非零窗口上限 `File::FileCredit(persisted + CHUNK_SIZE)` | 按对端是否已 `Accept` 恢复为 `Active` 或 `Offered`，发布 `TransferEvent::Resumed` |
| `cancel(&mut self, transfer_id).await` | 移除活跃任务，尽力写入 `File::Cancel(Unspecified)` 并 `shutdown()` 发送 FIN | 立即释放活跃名额，发布 `TransferEvent::Cancelled` |
| `recv_peer_event(&mut self, transfer_id).await` | 读取下一条对端 `FileMessage`（核对相同 `transfer_id`） | 首次 `Accept` 激活任务或保留暂停状态。接受后按文件大小截断对端授信，只有 `finish_sending` 成功后才接受 `Complete`。对端 `Cancel` 终止任务，违例或异常断流移除任务并发出 `Failed` |

`transfer_id == 0` 统一拒绝为 `InvalidFrame`，未知或已终结的任务返回 `NotFound`。终态任务（`Completed`、`Cancelled`、`Failed`）立即移出活跃表，确保长期运行内存严格受 `capacity` 约束。

## 离线验证

`subscribe(&self)` 返回有界 `broadcast::Receiver<TransferEvent>`；慢订阅者滞后时可通过 `summary(transfer_id)` 读取在途状态快照。[传输测试](../../crates/ara-transfer/tests/transfer.rs) 与 [客户端 Mock E2E](../../apps/ara-client/tests/mock_e2e.rs) 基于 `MockSession` 与 `mock_stream_pair` 验证 `StreamPurpose::File` 接线、零 TUN/IP 泄漏、权限拒绝透传、容量背压、超长帧前缀拦截及完整 `offer -> pause -> resume -> cancel` 生命周期。

## Sender data path

After Accept, a peer FileCredit is an absolute byte limit (zero stops new blocks); it does not acknowledge persisted ranges. The sender applies it through recv_peer_event, sends the next sequential Block through send_block, and returns Busy before writing when credit is insufficient. Blocks are 64 KiB except the final file remainder, with the chunk number and aligned offset derived from the bytes successfully sent. An interrupted write must retry the same block or cancel its stream. finish_sending sends EOF after all bytes so the receiver can finish verification and return Complete. This sending path does not implement durable resume or daemon integration.

## Sequential receiver

After peer and quota authorization, the caller supplies a fresh, exclusive read/write staging file to `receive_to_staging`. Its name and destination must not come from the wire. The receiver grants at most one 1 MiB window at a time; a flush before the next window is not a durable acknowledgement. It verifies transfer ID, chunk number, offset, exact block length, clean EOF, and the SHA-256 of the synced staging file read back from disk. On success the caller must publish the verified file without overwrite before replying Complete. A failed, cancelled or interrupted transfer must not be published. The dual-process QUIC test uses a private directory and an atomic no-replace hard link on the same filesystem. This sequential path does not implement the IPC file grant, durable chunk checkpoint, restart or multistream transfer.

## Authenticated single-stream resume mode

Both peers must select this mode for the stream. The receiver is given a private staging handle and a separate private binding handle by its authorized caller; neither is derived from the offered display name. A new binding contains the authenticated peer ID, original size and full-file SHA-256. A mismatching or torn binding never authorizes reusing or publishing the staging file.

After Offer/Accept the sender supplies a C1 ManifestPage for each sequential 1 MiB chunk. The receiver checks the length and digest of any pre-existing prefix against that page. HaveRanges([0, next_chunk)) acknowledges only a verified, synced prefix. Otherwise the receiver sends cumulative FileCredit, writes the missing chunk in 64 KiB blocks, syncs and reads it back before acknowledging. A torn or corrupt suffix is retransmitted; no partial chunk is claimed. Both ends check the original full SHA-256. The sender half-closes; the caller publishes without overwriting an existing destination before sending Complete. A rejected transfer must not be published; the caller may send Cancel on the stream. Each end buffers one working chunk and bounded frames. The bound sender also reserves space for the approved chunk digests described below. At each ManifestPage boundary the resumable sender waits through zero credit or a grant smaller than the chunk end, without emitting a payload or resetting the stream. A matching durable acknowledgement still allows reuse; Cancel aborts. Once granted, the chunk is sent under that grant; this does not revoke already granted bytes or pause in the middle of a chunk.

This is contiguous-prefix recovery over one stream, not out-of-order four-stream scheduling. The loopback test drops a QUIC connection after its first 1,048,576 bytes, reopens the staging files and authenticates an independent QUIC connection. Only the 19 missing payload bytes are resent. This is not a physical host-loss, power-cut, IPC-grant or WAN acceptance test.

### Bound outbound authorization

`BoundFileSender` reuses the authenticated file-only session's bounded C3 stream queue. The caller provides an exclusive authorized source handle with a locally pinned recipient, network, session, size, and full digest. The sender consults the original live C1 verifier for the remote recipient's file permission before offering the file, sending a manifest or block, after waiting for credit, and before reporting success. Dropping the future closes the caller-owned attempt; a peer that sends no more frames requires a caller timeout. Already-started writes cannot be retracted. Before opening the stream, the bound sender reads the authorized handle sequentially to verify the full approved digest and retain a compact digest per 1 MiB chunk. It verifies each newly read chunk against that proof before releasing its manifest or blocks, including for an already persisted prefix. All concurrent bound senders share a 32 MiB budget for these digest arrays (32 bytes per chunk), separate from the per-transfer working chunk. This local API refuses files larger than 1 TiB before opening the stream or reading the source (InvalidLength); a temporarily full digest budget returns Busy before Offer. Returning or cancelling releases the budget. The limit is not a C6 wire limit or a process-wide memory guarantee. An in-place edit can interrupt the transfer, but changed content is not sent. No incoming field becomes a local file path.

### Bound inbound authorization

`receive_bound_resumable` takes the remote identity and roles from an actual C1-bound connection, then requires the room, logical session, sender, exact size and full digest to match a local approval. The caller supplies distinct exclusive private staging and binding handles and the owning network's original C1 verifier. Moving it into a shared lock preserves its identity; an independent verifier does not share revocations and requires a new C1 bind, even with the same signed snapshot. `SnapshotVerifier::authorize_file` checks the existing binding's network, pinned authority, local snapshot floor at bind time, both memberships, expiration, and the remote member's current file permission. The incoming display name is not a path.

It checks authorization before touching staging, before issuing credit or acknowledging durability, and again before the caller's no-overwrite publication. A grant already sent cannot be retracted; bytes from that grant may reach private staging before revocation is observed. The final check authorizes starting publication; revocation during the caller's asynchronous publication cannot retroactively cancel that operation. An unsuccessful authorization or publication cannot produce Complete. This API is not a C7 grant mint, target chooser, mode negotiation, or daemon.

### Local file admission

In one Ara process, resumable senders share 32 slots. `receive_to_staging`, `receive_resumable` and `receive_bound_resumable` share 32 separate receiver slots. Each resumable call reserves at most one 1 MiB chunk. Frames and full-file verification use separate bounded scratch space. A full direction returns `Busy` without waiting, before writing an Offer, an Accept, or staging bytes. The bound receiver reads the Offer first and attempts Cancel(Busy) on rejection. Callers that supply their own streams must close them, optionally replying with Cancel(Busy) first. Returning or dropping a future releases its slot. The limits exclude caller allocations and tasks, file handles and buffers in Tokio and the OS, transport queues, and independently constructed `TransferEngine` instances. They do not guarantee a process-wide 128 MiB RSS limit.

## Bounded single-file chunk dispatch

`ChunkDispatch` assigns each chunk once across 4 (default) to 8 persistent lanes, keeps at most one assignment per lane, and rejects a duplicate or wrong-lane acknowledgement. Its in-memory assignments are not a persistence bitmap. Losing a stream requires abandoning the dispatch instance rather than falsely acknowledging its work.

The local two-process QUIC fixture sends one 16 MiB synthetic file over eight streams on one authenticated file-only connection. It holds one lane's initial file credit until the other seven persist and read back 15 different chunks, then verifies the whole file before no-replace publication. This is deterministic credit starvation, not a physical disk benchmark or a bandwidth-fairness guarantee. The fixture locally preselects striped framing; the single-stream resume API does not negotiate this mode, stripe a file, or restore a striped transfer after a crash.

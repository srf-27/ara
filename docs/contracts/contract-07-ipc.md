# Contract 7 · Ara 本机 IPC v1

[ipc/mod.rs](../../crates/ara-proto/src/ipc/mod.rs) 是 Desktop Rust 后端和 Daemon 共用的 Prost 定义。v1 只有下表 16 条业务命令。前端只能调用逐条授权的 Tauri 命令，不能自行构造或转发 Envelope。

## 帧与身份

- 每帧为 4 B 大端无符号长度加一个 Prost Envelope，长度不含前缀。请求最多 65,536 B，响应和推送最多 262,144 B。先限制长度再分配或读正文。不要叠加 protobuf 的 varint 长度前缀。
- Daemon 用 `Envelope::decode_request`，Desktop 用 `Envelope::decode_response`。输入均为去掉前缀的正文。只接受 v1 Prost 按字段号编码的规范字节。接收端重新编码比对，拒绝未知字段、重复单值、多个 oneof 分支、非最短 varint、非法枚举和方向错误。
- Windows 使用拒绝远程客户端的本机命名管道、精确 DACL 和真实 Token/PID 校验。Linux 使用受控目录中的 `/run/ara/<uid>/control.sock`，权限 0600，并校验属主和 SO_PEERCRED。双方均验证对端身份。消息中不接受调用者自报的系统身份。
- 连接认证、请求去重、速率限制、文件授权与订阅背压由 IPC 服务实现。解码成功只表明消息结构合法。

## Linux CLI: read-only snapshot

`ara-client snapshot --daemon-pid PID` queries one snapshot from an already running per-user daemon. Supply a live PID obtained from the trusted launcher or supervisor, not a socket response or a user-writable PID file. The CLI refuses root and mixed real/effective user IDs. It checks that `/run` and `/run/ara` are root-owned directories not writable by group or others, that `/run/ara/<uid>` is owned by the caller with mode 0700, and that `control.sock` is a non-symlink socket owned by that UID with mode 0600. Before writing, it requires the same socket inode after connecting, checks SO_PEERCRED against the expected UID and PID, and checks the pinned pidfd is live. Linux without pidfd support fails closed.

The command sends only GetSnapshot, validates the canonical bounded response and request ID, and prints aggregate counters. A three-second deadline bounds the operation. These checks identify the live process selected by the caller, not an arbitrary same-UID process as Ara. They do not authenticate the client for the daemon, start a daemon, or support privileged daemons, Windows named pipes, or any other C7 command.

### Linux desktop (read-only)

A trusted local launcher may start `ara-desktop --daemon-pid PID` with the verified live per-user daemon PID. The Rust backend pins that process once at startup. Every later read uses the same pidfd and the CLI's path, inode and peer credential checks; if the process dies, a replacement needs a new launch, not another click. Without a valid startup argument or on Windows the UI remains offline.

Only the Linux main window can invoke `get_snapshot`; it has no frontend arguments and never accepts a PID, path, arbitrary envelope, or mutation from the webview. The displayed result is a read-only summary of one validated snapshot, not a live subscription. Sample IDs and u64 counters stay decimal strings. Failed reads clear the view instead of presenting demo data or stale data as live. Demo is separately entered and visibly labelled. This integration is not a full daemon and adds no file grants, TUN actions, Windows IPC, or other commands.

### Linux foreground idle snapshot service

With matching installed `ara-desktop` and `ara-client` binaries, use `ara-desktop --start-readonly-daemon` to start this foreground instance with the desktop as its native parent. The [desktop setup notes](../../apps/ara-desktop/README.md) describe the binary layout and prerequisites.

A trusted native launcher may start the actual product binary with `ara-client snapshot-serve --supervisor-fd FD`. It creates a private Unix stream socketpair, inherits only the child end into the service, and keeps the other end open in the same process that will query C7. The service checks the kernel credentials on that inherited socket against its actual live parent and pins that parent with a pidfd. It replies once with readiness byte `0x01` after binding `/run/ara/<uid>/control.sock` (0600); the launcher can then pin the service PID. The launcher sends no data on the lifetime socket. Closing its end or exiting stops the service. Another process, including a CLI spawned separately under the same UID, is not authorized merely by knowing the service PID.

This foreground instance reports only its own disconnected state: no room, peer sessions, transfers, or network activity. It does not observe system-wide state or launch the full daemon. Only GetSnapshot is permitted. The sample sequence is local to this instance. Up to 4096 distinct canonical request IDs are tracked per launch without eviction; a new ID beyond that limit returns Busy, and an authorized restart is needed to reset the window. Use startup and manual refresh rather than automatic polling.

The caller must be non-root and the controlled runtime directories must already exist as described above. The service does not provision them or replace any existing socket; it fails closed on a path conflict. Graceful shutdown only reclaims a path still matching its recorded socket inode. A killed process may leave a stale entry for the operator to inspect; never treat an occupied path as permission to remove it.

## Windows CLI & Named Pipe: read-only snapshot

On Windows, `ara-client snapshot --daemon-pid PID` and `ara_client::ipc::{SnapshotClient, ReadonlyPipeServer}` provide the per-user read-only `GetSnapshot` endpoint over local Named Pipes:

- **Pipe path & exclusive bind**: The default per-user pipe path is `\\.\pipe\ara-control-<USER_SID>`, derived from the caller's actual process token (`TokenUser`), never from environment variables. Paths outside `\\.\pipe\ara-*` are rejected. The server binds with `first_pipe_instance(true)` (fail-closed against pre-squatting) and `PIPE_REJECT_REMOTE_CLIENTS` (rejecting all remote SMB connections).
- **Exact DACL & integrity label**: The server installs a protected DACL granting `GENERIC_ALL` exclusively to the current user SID (plus the server's own AppContainer package SID when running inside an AppContainer; never `Everyone`, `Authenticated Users`, `Anonymous`, or `ALL APPLICATION PACKAGES`), paired with a `NO_WRITE_UP` Mandatory Label matching the server's own token integrity level.
- **Mutual kernel identity checks**: `SnapshotClient::pin(PID)` opens and retains an `OwnedHandle` (`PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE`) to the target process to prevent PID reuse, verifies the process is live and its `TokenUser` SID matches the caller via `EqualSid`, opens the pipe with `SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION` QoS, and verifies `GetNamedPipeServerProcessId` before writing. The server verifies `GetNamedPipeClientProcessId`, optional pinned client PID, liveness, and `EqualSid` before reading any request.
- **Scope**: Bounded by a 3-second deadline, canonical 4 B big-endian length-prefixed Prost framing, and up to 4096 distinct request IDs per launch without eviction (`Busy` when full, `Replay` on ID reuse with a different command, `Forbidden` for non-`GetSnapshot` commands).
- **Windows foreground idle snapshot service & desktop integration**: `ara-client snapshot-serve --parent-pid PID` pins the live same-user parent process, binds `\\.\pipe\ara-control-<USER_SID>` exclusively with `allowed_client_pid = Some(PID)`, writes a single `0x01` readiness byte to stdout after binding, and exits cleanly when stdin reaches EOF or the pinned parent exits. On Windows, `ara-desktop` supports `--daemon-pid PID` and `--start-readonly-daemon` (validating sibling `ara-client.exe` as a regular PE binary without searching `PATH`, spawning with `CREATE_NO_WINDOW`, waiting for `0x01`, pinning `SnapshotClient`, and closing stdin / reaping on `RunEvent::Exit`) and exposes read-only `get_snapshot` to the main window. Full daemon lifecycle and Windows file handle handoff remain separate work.

## Envelope

字段 1 为 `version: uint32 = 1`，字段 2 为非零 `request_id: uint64`，其余恰好一个 Body。响应回显请求 ID。重试同一操作保持 ID 和正文不变。服务端按认证用户和请求 ID 去重，同一 ID 的不同请求应拒绝。

| Body 标签 | 方向 | 内容 |
| --- | --- | --- |
| 3 Request | Desktop → Daemon | 有且仅有一个 Command |
| 4 Success | Daemon → Desktop | 空消息，操作成功 |
| 5 Error | Daemon → Desktop | [统一错误码](contract-01-wire.md#类型与边界)，不携带内部错误文本 |
| 6 Snapshot | Daemon → Desktop | 查询结果或订阅推送，sequence 非零 |
| 7 RoomCode | Daemon → Desktop | 6 位 ASCII 数字字符串，保留前导零 |
| 8 TransferId | Daemon → Desktop | 非零 u64 任务 ID |
| 9 DiagnosticsGrant | Daemon → Desktop | 16 B 脱敏诊断产物授权标识 |

## 请求白名单

下表标签属于 Request 内部。无参数命令编码为空消息，任一请求均可返回 Error。

| 标签 | 命令 | 参数与约束 | 成功结果 |
| --- | --- | --- | --- |
| 10 | GetSnapshot | 无 | Snapshot |
| 11 | SubscribeTelemetry | u32，1 或 2 Hz | Success，随后推送 Snapshot |
| 12 | AckTelemetry | 非零 u64 sequence | Success |
| 13 | UnsubscribeTelemetry | 无 | Success |
| 14 | CreateRoom | 非空房间名称，拒绝纯空白 | RoomCode |
| 15 | JoinRoom | 6 位 ASCII 数字字符串 | Success |
| 16 | LeaveRoom | 无 | Success |
| 17 | SendFile | 1 peer_id 32 B，2 source_grant 16 B | TransferId |
| 18 | AcceptFile | 1 非零 transfer_id，2 destination_grant 16 B | Success |
| 19 | DeclineFile | 非零 transfer_id | Success |
| 20 | PauseTransfer | 非零 transfer_id | Success |
| 21 | ResumeTransfer | 非零 transfer_id | Success |
| 22 | CancelTransfer | 非零 transfer_id | Success |
| 23 | SetPolicy | 完整 Policy | Success |
| 24 | RepairNetwork | 无，仅协调 Ara 管理的设备和路由 | Success |
| 25 | ExportDiagnostics | 无，导出前脱敏 | DiagnosticsGrant |

文件授权标识为不透明引用，由可信 Rust 层与已认证用户、用途和受限资源绑定。Daemon 在执行前校验归属、方向、有效性与文件 ACL。Windows 以校验过的进程与最终路径移交受限句柄，Linux 通过 SCM_RIGHTS 或在预授权目录下受限打开。禁止将展示名、房间名或授权字节解释为系统路径。房间码、句柄授权和私钥不得记录到日志。

## 快照与策略

- 单连接最多一个遥测订阅，推送沿用订阅请求 ID。最多一个未确认的 sequence，阻塞期间只保留最新聚合状态。隐藏窗口可取消订阅，重连通过 GetSnapshot 恢复。UI 退出不取消任务。
- Snapshot 字段 1–8 为 sequence、可选 room_name、peers、transfers、首选策略、实际策略、出口字节每秒、游戏 P99 毫秒。PeerStatus 包含 32 B 身份、路径 ID、路径类型、RTT 与抖动毫秒、丢包率 ppm（0–1,000,000）。路径为 0 离线、1 直连、2 UDP 中继、3 双中继、4 TCP 中继。
- TransferStatus 给出任务和对端 ID、展示名、总字节、已持久化字节、字节每秒、收发方向与状态。已持久化量不得超过总量。状态为 0 等待接受、1 活跃、2 暂停、3 完成、4 取消、5 失败。
- Policy 字段 1–5 为模式（0 自动、1 低延迟、2 吞吐优先）、TCP Split、双路冗余、文件字节每秒上限（0 无用户限速）、禁用 Offload。偏好不能覆盖底层安全限制。

## u64 无损映射与向量

全部 ID、序号、大小、进度、速率等 Rust `u64` 在线路上使用 protobuf `uint64`。跨 JSON、Tauri 和 TypeScript DTO 时一律使用 **十进制字符串**，类型为 `string`。只接受 `0` 或首位非零的 ASCII 数字串，范围为 0 至 `18446744073709551615`，另执行字段非零要求。禁止符号、空白、小数、指数和前导零。需要运算时从字符串直接转 `bigint`，返回前转回字符串，全程禁止经过 JS `number`。

请求 ID 1 的 GetSnapshot 完整帧为 `00000008 0801 1001 1a02 5200`。示例及 16 条命令、最大 u64、畸形帧回归见 [messages.rs](../../crates/ara-proto/tests/messages.rs)。

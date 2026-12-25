//! Persistent full-duplex C7 v1+v2 background driver for Ara Desktop.
//!
//! Runs strictly on one background thread (`ara-desktop-live-c7`) with:
//! - Startup-pinned daemon PID authentication via `ara_client::ipc::connect_daemon_stream`.
//! - Non-overlapping request ID allocation via C7 v2 `AllocateRequestRange`.
//! - Bounded command and reply queues (capacity 16) plus a single-slot coalesced snapshot inbox.
//! - Automatic `GetPolicyState` refresh on CAS `Rollback` (never silently overwrites).
//! - Clean `UnsubscribeTelemetry` and exit on drop/hide without stopping the daemon or transfers.

#![cfg(any(target_os = "linux", windows))]

use std::{
    collections::BTreeMap,
    io,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    thread::JoinHandle,
    time::Duration,
};

use ara_client::ipc::{
    connect_daemon_stream, encode_c7_request, encode_c7_v2_request, write_c7_frame,
};
use ara_proto::{
    ErrorCode,
    ipc::{
        AcceptFile, Body, Command, Envelope, MAX_REQUEST_LEN, MAX_RESPONSE_LEN, SendFile,
        v2::{
            BodyV2, CommandV2, CreatePasskeyReq, CreatedPasskeyInfo, EnvelopeV2, GrantPurpose,
            IssueFileGrant, NetStatus, PasskeySummary, PingResult, SetPeerFileGrant, SetPolicyCas,
            peek_version,
        },
    },
    version::{DESKTOP_IPC_RANGE, ProtocolRange},
};
use bytes::{Bytes, BytesMut};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite},
    sync::mpsc,
    time::timeout,
};

use crate::{
    ipc_driver::{
        COMMAND_REPLY_QUEUE_CAP, CommandReply, CommandReplyQueue, LatestSnapshotSlot, SnapshotView,
        TelemetryDisposition, TelemetryTracker, from_proto_snapshot, map_policy, policy_to_proto,
    },
    model::Policy,
};

const IO_TIMEOUT: Duration = Duration::from_secs(5);
const READ_CHUNK_CAP: usize = 4096;
const RANGE_BATCH: u32 = 64;
const MAX_PENDING_OPS: usize = 16;

#[derive(Debug, Clone)]
pub enum LiveEndpoint {
    DefaultUser,
    #[cfg(target_os = "linux")]
    UnixSocket(std::path::PathBuf),
    #[cfg(windows)]
    NamedPipe(String),
}

#[derive(Debug, Clone)]
pub enum LiveCommand {
    CreateRoom(String),
    JoinRoom(String),
    LeaveRoom,
    SetPolicyCas {
        expected_revision: u64,
        policy: Policy,
    },
    PauseTransfer(u64),
    ResumeTransfer(u64),
    CancelTransfer(u64),
    DeclineFile(u64),
    SendFile {
        peer_id: [u8; 32],
        source_path: String,
    },
    AcceptFile {
        transfer_id: u64,
        dest_path: String,
    },
    SetPeerFileGrant {
        peer_id: [u8; 32],
        allow_files: bool,
    },
    RedeemPasskey(String),
    CreateRoomPasskey {
        label: String,
        ttl_secs: u64,
        max_uses: u32,
    },
    ListRoomPasskeys,
    RevokeRoomPasskey(String),
    PingPeer([u8; 32]),
    GetNetStatus,
    RepairNetwork,
    ExportDiagnostics,
    #[cfg_attr(not(windows), allow(dead_code))]
    SetHidden(bool),
    Shutdown,
}

#[derive(Debug, Clone, Default)]
pub struct LiveDriverSnapshot {
    pub connected: bool,
    pub policy_revision: Option<u64>,
    pub preferred: Option<Policy>,
    pub effective: Option<Policy>,
    pub created_room_code: Option<String>,
    pub diagnostics_status: Option<String>,
    pub disconnected_reason: Option<String>,
    pub daemon_version: Option<String>,
    pub daemon_ipc_range: Option<ProtocolRange>,
    pub daemon_update_available: Option<String>,
    pub local_peer_hex: Option<String>,
    pub local_virtual_ip: Option<String>,
    pub room_code: Option<String>,
    pub peer_virtual_ips: std::collections::HashMap<[u8; 32], String>,
    pub peer_allow_files: std::collections::HashMap<[u8; 32], bool>,
    pub last_created_passkey: Option<CreatedPasskeyInfo>,
    pub room_passkeys: Vec<PasskeySummary>,
    pub last_ping: Option<PingResult>,
    pub net_status: Option<NetStatus>,
}

enum IncomingResponse {
    V1(u64, Body),
    V2(u64, BodyV2),
}

#[derive(Clone, Copy)]
enum PendingKind {
    Snapshot,
    PolicyState,
    VersionInfo,
    IdentityInfo,
    RedeemDiagnostics,
    Subscribe(u64),
    Unsubscribe,
    Ack(u64),
    Range(u64),
    IssueGrantForSend { peer_id: [u8; 32] },
    IssueGrantForAccept { transfer_id: u64 },
    SetPeerFileGrant,
    RedeemPasskey,
    CreateRoomPasskey,
    ListRoomPasskeys,
    RevokeRoomPasskey,
    PingPeer,
    GetNetStatus,
    Write(WriteKind),
}

#[derive(Clone, Copy)]
enum WriteKind {
    CreateRoom,
    JoinRoom,
    LeaveRoom,
    PolicyCas,
    TransferControl,
    RepairNetwork,
    ExportDiagnostics,
}

struct IdRange {
    next: u64,
    end_inclusive: u64,
    next_bootstrap: u64,
}

impl IdRange {
    fn new() -> Self {
        Self {
            next: 0,
            end_inclusive: 0,
            next_bootstrap: 1,
        }
    }

    fn remaining(&self) -> u64 {
        if self.next == 0 || self.next > self.end_inclusive {
            0
        } else {
            self.end_inclusive - self.next + 1
        }
    }

    fn take(&mut self) -> Option<u64> {
        if self.remaining() == 0 {
            return None;
        }
        let id = self.next;
        self.next = self.next.saturating_add(1);
        Some(id)
    }

    fn install(&mut self, used_id: u64, start: u64, end_inclusive: u64) {
        let safe_start = start.max(used_id.saturating_add(1));
        self.next = safe_start;
        self.end_inclusive = end_inclusive;
        self.next_bootstrap = end_inclusive.saturating_add(1).max(1);
    }
}

/// Cancel-safe length-prefixed reader demuxing C7 v1 and v2 responses.
async fn read_c7_response_buffered<R: AsyncRead + Unpin>(
    reader: &mut R,
    buf: &mut BytesMut,
) -> io::Result<Option<IncomingResponse>> {
    let mut chunk = [0u8; READ_CHUNK_CAP];
    loop {
        if buf.len() >= 4 {
            let size = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
            if !(1..=MAX_RESPONSE_LEN).contains(&size) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "C7 response exceeds 256 KiB limit",
                ));
            }
            if buf.len() >= 4 + size {
                let _ = buf.split_to(4);
                let frame = buf.split_to(size);
                return match peek_version(&frame) {
                    Ok(1) => Envelope::decode_response(&frame)
                        .map(|(id, body)| Some(IncomingResponse::V1(id, body)))
                        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e)),
                    Ok(2) => EnvelopeV2::decode_response(&frame)
                        .map(|(id, body)| Some(IncomingResponse::V2(id, body)))
                        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e)),
                    Ok(_) | Err(_) => Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        ErrorCode::UnsupportedVersion,
                    )),
                };
            }
        }
        let n = reader.read(&mut chunk).await?;
        if n == 0 {
            return if buf.is_empty() {
                Ok(None)
            } else {
                Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "truncated C7 response frame",
                ))
            };
        }
        buf.extend_from_slice(&chunk[..n]);
    }
}

fn error_label(code_i32: i32) -> String {
    match ErrorCode::try_from(code_i32) {
        Ok(ErrorCode::Rollback) => "策略版本冲突（Rollback），已自动刷新最新策略".to_owned(),
        Ok(code) => format!("服务端拒绝：{code:?}"),
        Err(_) => format!("服务端错误：{code_i32}"),
    }
}

pub struct LiveC7Driver {
    cmd_tx: mpsc::Sender<LiveCommand>,
    slot: Arc<LatestSnapshotSlot>,
    has_waker: AtomicBool,
    replies: CommandReplyQueue,
    meta: Arc<Mutex<LiveDriverSnapshot>>,
    shutdown: Arc<AtomicBool>,
    worker: Option<JoinHandle<()>>,
}

impl LiveC7Driver {
    pub fn connect(
        daemon_pid: u64,
        endpoint: LiveEndpoint,
        generation: u64,
        waker: Option<Arc<dyn Fn() + Send + Sync>>,
    ) -> Result<Self, String> {
        #[cfg(target_os = "linux")]
        let pid = i32::try_from(daemon_pid).map_err(|_| "Daemon PID out of range".to_owned())?;
        #[cfg(windows)]
        let pid = u32::try_from(daemon_pid).map_err(|_| "Daemon PID out of range".to_owned())?;

        let (cmd_tx, cmd_rx) = mpsc::channel(COMMAND_REPLY_QUEUE_CAP);
        let slot = Arc::new(LatestSnapshotSlot::new());
        let has_waker = AtomicBool::new(waker.is_some());
        if let Some(w) = &waker {
            slot.set_waker(w.clone());
        }
        let replies = CommandReplyQueue::new(COMMAND_REPLY_QUEUE_CAP);
        let reply_tx = replies.sender();
        let meta = Arc::new(Mutex::new(LiveDriverSnapshot::default()));
        let shutdown = Arc::new(AtomicBool::new(false));

        let slot_bg = slot.clone();
        let meta_bg = meta.clone();
        let shutdown_bg = shutdown.clone();
        let worker = std::thread::Builder::new()
            .name("ara-desktop-live-c7".to_owned())
            .spawn(move || {
                let Ok(rt) = tokio::runtime::Builder::new_current_thread()
                    .enable_io()
                    .enable_time()
                    .build()
                else {
                    record_disconnect(&meta_bg, &slot_bg, "IPC runtime init failed".to_owned());
                    return;
                };
                let res = rt.block_on(run_live_session(
                    pid,
                    endpoint,
                    generation.max(1),
                    cmd_rx,
                    slot_bg.clone(),
                    reply_tx,
                    meta_bg.clone(),
                    shutdown_bg.clone(),
                ));
                if !shutdown_bg.load(Ordering::Acquire) {
                    let msg = res
                        .err()
                        .unwrap_or_else(|| "C7 connection closed by daemon".to_owned());
                    record_disconnect(&meta_bg, &slot_bg, msg);
                }
            })
            .map_err(|e| format!("failed to spawn C7 live driver thread: {e}"))?;

        Ok(Self {
            cmd_tx,
            slot,
            has_waker,
            replies,
            meta,
            shutdown,
            worker: Some(worker),
        })
    }

    /// Attach the GUI event-loop waker once after the UI starts (idempotent, lock-free fast path).
    pub fn ensure_waker(&self, waker: impl FnOnce() -> Arc<dyn Fn() + Send + Sync>) {
        if !self.has_waker.swap(true, Ordering::AcqRel) {
            self.slot.set_waker(waker());
        }
    }

    pub fn send(&self, cmd: LiveCommand) -> Result<(), &'static str> {
        self.cmd_tx
            .try_send(cmd)
            .map_err(|_| "C7 command queue full or closed")
    }

    pub fn take_latest_snapshot(&self) -> Option<(u64, SnapshotView)> {
        self.slot.take_latest()
    }

    pub fn try_recv_reply(&mut self) -> Option<CommandReply> {
        self.replies.try_recv()
    }

    pub fn meta(&self) -> LiveDriverSnapshot {
        self.meta.lock().map(|m| m.clone()).unwrap_or_default()
    }

    pub fn clear_created_room_code(&self) {
        if let Ok(mut m) = self.meta.lock() {
            m.created_room_code = None;
        }
    }

    pub fn take_created_passkey(&self) -> Option<CreatedPasskeyInfo> {
        self.meta
            .lock()
            .ok()
            .and_then(|mut m| m.last_created_passkey.take())
    }

    pub fn take_last_ping(&self) -> Option<PingResult> {
        self.meta.lock().ok().and_then(|mut m| m.last_ping.take())
    }

    pub fn request_shutdown(&self) {
        self.shutdown.store(true, Ordering::Release);
        let _ = self.cmd_tx.try_send(LiveCommand::Shutdown);
    }

    #[cfg(feature = "test-harness")]
    pub fn shutdown_and_join(mut self) {
        self.request_shutdown();
        if let Some(handle) = self.worker.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for LiveC7Driver {
    fn drop(&mut self) {
        self.request_shutdown();
        // Do not block the UI thread if the OS socket is mid-timeout; worker exits on Shutdown/EOF.
        let _ = self.worker.take();
    }
}

fn record_disconnect(meta: &Mutex<LiveDriverSnapshot>, slot: &LatestSnapshotSlot, reason: String) {
    if let Ok(mut m) = meta.lock() {
        m.connected = false;
        m.created_room_code = None;
        m.disconnected_reason = Some(reason);
    }
    slot.wake_saved();
}

fn enqueue_reply(tx: &mpsc::Sender<CommandReply>, req_id: u64, err: Option<String>) {
    let _ = tx.try_send(CommandReply {
        request_id: req_id,
        error: err,
    });
}

async fn send_frame<S: AsyncWrite + Unpin>(stream: &mut S, bytes: &[u8]) -> Result<(), String> {
    timeout(IO_TIMEOUT, write_c7_frame(stream, bytes, MAX_REQUEST_LEN))
        .await
        .map_err(|_| "C7 request write timeout".to_owned())?
        .map_err(|e| format!("C7 write failed: {e}"))
}

async fn allocate_range<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    rx_buf: &mut BytesMut,
    ids: &mut IdRange,
) -> Result<(), String> {
    for _ in 0..32 {
        let req_id = ids.take().unwrap_or(ids.next_bootstrap);
        let frame = encode_c7_v2_request(req_id, CommandV2::AllocateRequestRange(RANGE_BATCH))
            .map_err(|e| format!("encode AllocateRequestRange failed: {e}"))?;
        send_frame(stream, &frame).await?;
        let resp = timeout(IO_TIMEOUT, read_c7_response_buffered(stream, rx_buf))
            .await
            .map_err(|_| "AllocateRequestRange timeout".to_owned())?
            .map_err(|e| format!("AllocateRequestRange read failed: {e}"))?
            .ok_or_else(|| "daemon closed connection during range allocation".to_owned())?;
        match resp {
            IncomingResponse::V2(id, BodyV2::RequestRange(r)) if id == req_id => {
                ids.install(req_id, r.start, r.end_inclusive);
                return Ok(());
            }
            IncomingResponse::V2(id, BodyV2::Error(code))
                if id == req_id && code == ErrorCode::Replay as i32 =>
            {
                ids.next_bootstrap = req_id.saturating_add(u64::from(RANGE_BATCH));
            }
            _ => return Err("unexpected response to AllocateRequestRange".to_owned()),
        }
    }
    Err("exhausted request ID range allocation retries".to_owned())
}

#[allow(clippy::too_many_arguments)]
async fn handle_incoming<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    resp: IncomingResponse,
    generation: u64,
    ids: &mut IdRange,
    tracker: &mut TelemetryTracker,
    pending: &mut BTreeMap<u64, PendingKind>,
    slot: &LatestSnapshotSlot,
    reply_tx: &mpsc::Sender<CommandReply>,
    meta: &Mutex<LiveDriverSnapshot>,
) -> Result<(), String> {
    match resp {
        IncomingResponse::V1(id, Body::Snapshot(proto))
            if tracker.active_sub_id == Some(id) && !pending.contains_key(&id) =>
        {
            match tracker.handle_push(generation, id, &proto) {
                TelemetryDisposition::AcceptAndAck(seq) => {
                    let view = from_proto_snapshot(&proto).map_err(str::to_owned)?;
                    if let Some(ack_id) = ids.take() {
                        let ack = encode_c7_request(ack_id, Command::AckTelemetry(seq))
                            .map_err(|e| format!("encode AckTelemetry failed: {e}"))?;
                        send_frame(stream, &ack).await?;
                        pending.insert(ack_id, PendingKind::Ack(seq));
                    }
                    slot.publish(generation, view);
                }
                TelemetryDisposition::RetryAckOnly(seq) => {
                    if let Some(ack_id) = ids.take() {
                        let ack = encode_c7_request(ack_id, Command::AckTelemetry(seq))
                            .map_err(|e| format!("encode AckTelemetry retry failed: {e}"))?;
                        send_frame(stream, &ack).await?;
                        pending.insert(ack_id, PendingKind::Ack(seq));
                    }
                }
                TelemetryDisposition::DiscardStale => {}
                TelemetryDisposition::DisconnectProtocolError(msg) => {
                    return Err(format!("telemetry protocol error: {msg}"));
                }
            }
            return Ok(());
        }
        IncomingResponse::V1(id, body) => {
            let Some(kind) = pending.remove(&id) else {
                return Err(format!("unexpected C7 v1 response id={id}"));
            };
            match (kind, body) {
                (PendingKind::Snapshot, Body::Snapshot(proto)) => {
                    let view = from_proto_snapshot(&proto).map_err(str::to_owned)?;
                    if let Ok(mut m) = meta.lock() {
                        m.connected = true;
                    }
                    if let Some(id_req) = ids.take() {
                        let req = encode_c7_v2_request(id_req, CommandV2::GetIdentityInfo(()))
                            .map_err(|e| format!("encode GetIdentityInfo failed: {e}"))?;
                        send_frame(stream, &req).await?;
                        pending.insert(id_req, PendingKind::IdentityInfo);
                    }
                    slot.publish(generation, view);
                }
                (PendingKind::Snapshot, Body::Error(code)) => {
                    enqueue_reply(reply_tx, id, Some(error_label(code)));
                    slot.wake_saved();
                }
                (PendingKind::Subscribe(sub_id), Body::Success(())) => {
                    tracker.start_subscription(sub_id);
                }
                (PendingKind::Subscribe(_), Body::Error(code)) => {
                    return Err(format!("SubscribeTelemetry failed: {}", error_label(code)));
                }
                (PendingKind::Unsubscribe, _) => {
                    tracker.unsubscribe();
                }
                (PendingKind::Ack(seq), Body::Success(())) => {
                    let _ = tracker.mark_acked(seq);
                }
                (PendingKind::Ack(_), Body::Error(code)) => {
                    return Err(format!("AckTelemetry failed: {}", error_label(code)));
                }
                (PendingKind::Write(WriteKind::CreateRoom), Body::RoomCode(code)) => {
                    if let Ok(mut m) = meta.lock() {
                        m.created_room_code = Some(code);
                    }
                    enqueue_reply(reply_tx, id, None);
                    if let Some(snap_id) = ids.take() {
                        let req = encode_c7_request(snap_id, Command::GetSnapshot(()))
                            .map_err(|e| format!("encode GetSnapshot failed: {e}"))?;
                        send_frame(stream, &req).await?;
                        pending.insert(snap_id, PendingKind::Snapshot);
                    }
                    slot.wake_saved();
                }
                (PendingKind::Write(WriteKind::LeaveRoom), Body::Success(())) => {
                    if let Ok(mut m) = meta.lock() {
                        m.created_room_code = None;
                    }
                    enqueue_reply(reply_tx, id, None);
                    if let Some(snap_id) = ids.take() {
                        let req = encode_c7_request(snap_id, Command::GetSnapshot(()))
                            .map_err(|e| format!("encode GetSnapshot failed: {e}"))?;
                        send_frame(stream, &req).await?;
                        pending.insert(snap_id, PendingKind::Snapshot);
                    }
                    slot.wake_saved();
                }
                (
                    PendingKind::Write(WriteKind::ExportDiagnostics),
                    Body::DiagnosticsGrant(token),
                ) => {
                    if let Some(rid) = ids.take() {
                        let req = encode_c7_v2_request(rid, CommandV2::RedeemDiagnostics(token))
                            .map_err(|e| format!("encode RedeemDiagnostics failed: {e}"))?;
                        send_frame(stream, &req).await?;
                        pending.insert(rid, PendingKind::RedeemDiagnostics);
                    } else {
                        if let Ok(mut m) = meta.lock() {
                            m.diagnostics_status = Some("已签发脱敏诊断授权".to_owned());
                        }
                        enqueue_reply(reply_tx, id, None);
                    }
                    slot.wake_saved();
                }
                (PendingKind::Write(WriteKind::TransferControl), Body::TransferId(_))
                | (PendingKind::Write(_), Body::Success(())) => {
                    enqueue_reply(reply_tx, id, None);
                    if let Some(snap_id) = ids.take() {
                        let req = encode_c7_request(snap_id, Command::GetSnapshot(()))
                            .map_err(|e| format!("encode GetSnapshot failed: {e}"))?;
                        send_frame(stream, &req).await?;
                        pending.insert(snap_id, PendingKind::Snapshot);
                    }
                    slot.wake_saved();
                }
                (PendingKind::Write(_), Body::Error(code)) => {
                    enqueue_reply(reply_tx, id, Some(error_label(code)));
                    slot.wake_saved();
                }
                _ => return Err(format!("mismatched C7 v1 response for id={id}")),
            }
        }
        IncomingResponse::V2(id, body) => {
            let Some(kind) = pending.remove(&id) else {
                return Err(format!("unexpected C7 v2 response id={id}"));
            };
            match (kind, body) {
                (PendingKind::PolicyState, BodyV2::PolicyState(st)) => {
                    let pref = st
                        .preferred
                        .as_ref()
                        .map(map_policy)
                        .transpose()
                        .map_err(str::to_owned)?;
                    let eff = st
                        .effective
                        .as_ref()
                        .map(map_policy)
                        .transpose()
                        .map_err(str::to_owned)?;
                    if let Ok(mut m) = meta.lock() {
                        m.policy_revision = Some(st.revision);
                        m.preferred = pref;
                        m.effective = eff;
                    }
                    slot.wake_saved();
                }
                (PendingKind::Write(WriteKind::PolicyCas), BodyV2::PolicyState(st)) => {
                    let pref = st
                        .preferred
                        .as_ref()
                        .map(map_policy)
                        .transpose()
                        .map_err(str::to_owned)?;
                    let eff = st
                        .effective
                        .as_ref()
                        .map(map_policy)
                        .transpose()
                        .map_err(str::to_owned)?;
                    if let Ok(mut m) = meta.lock() {
                        m.policy_revision = Some(st.revision);
                        m.preferred = pref;
                        m.effective = eff;
                    }
                    enqueue_reply(reply_tx, id, None);
                    slot.wake_saved();
                }
                (PendingKind::Write(WriteKind::PolicyCas), BodyV2::Error(code)) => {
                    enqueue_reply(reply_tx, id, Some(error_label(code)));
                    if code == ErrorCode::Rollback as i32
                        && let Some(pol_id) = ids.take()
                    {
                        let req = encode_c7_v2_request(pol_id, CommandV2::GetPolicyState(()))
                            .map_err(|e| format!("encode GetPolicyState failed: {e}"))?;
                        send_frame(stream, &req).await?;
                        pending.insert(pol_id, PendingKind::PolicyState);
                    }
                    slot.wake_saved();
                }
                (PendingKind::Range(used), BodyV2::RequestRange(r)) => {
                    ids.install(used, r.start, r.end_inclusive);
                }
                (PendingKind::VersionInfo, BodyV2::VersionInfo(info)) => {
                    let remote_range = ProtocolRange::new(info.ipc_min, info.ipc_max);
                    if DESKTOP_IPC_RANGE
                        .negotiate_named("ipc", remote_range)
                        .is_err()
                    {
                        return Err(format!(
                            "协议不兼容：桌面端 IPC {} 与守护进程 v{} IPC {} 冲突，请更新客户端或桌面端",
                            DESKTOP_IPC_RANGE.format_header(),
                            info.component_version,
                            remote_range.format_header(),
                        ));
                    }
                    if let Ok(mut m) = meta.lock() {
                        m.daemon_version = Some(info.component_version);
                        m.daemon_ipc_range = Some(remote_range);
                        m.daemon_update_available = info.update_available;
                    }
                    slot.wake_saved();
                }
                (PendingKind::VersionInfo, BodyV2::Error(code))
                    if code == ErrorCode::InvalidFrame as i32
                        || code == ErrorCode::UnsupportedVersion as i32 =>
                {
                    // Legacy C7 v2 daemon without GetVersionInfo stays compatible.
                    if let Ok(mut m) = meta.lock() {
                        m.daemon_ipc_range = Some(DESKTOP_IPC_RANGE);
                    }
                    slot.wake_saved();
                }
                (PendingKind::IdentityInfo, BodyV2::IdentityInfo(info)) => {
                    if let Ok(mut m) = meta.lock() {
                        if info.local_peer_id.len() == 32
                            && info.local_peer_id.iter().any(|&b| b != 0)
                        {
                            let mut hex = String::with_capacity(64);
                            for b in info.local_peer_id.iter() {
                                use std::fmt::Write;
                                let _ = write!(&mut hex, "{b:02x}");
                            }
                            m.local_peer_hex = Some(hex);
                        }
                        m.local_virtual_ip = info.local_virtual_ip;
                        m.room_code = info.room_code;
                        let mut vips = std::collections::HashMap::new();
                        let mut acls = std::collections::HashMap::new();
                        for pm in info.peer_meta {
                            if let Ok(arr) = <[u8; 32]>::try_from(pm.peer_id.as_ref()) {
                                if let Some(ip) = pm.virtual_ip {
                                    vips.insert(arr, ip);
                                }
                                acls.insert(arr, pm.allow_files);
                            }
                        }
                        m.peer_virtual_ips = vips;
                        m.peer_allow_files = acls;
                    }
                    slot.wake_saved();
                }
                (PendingKind::IdentityInfo, BodyV2::Error(_)) => {}
                (PendingKind::RedeemDiagnostics, BodyV2::DiagnosticsText(text)) => {
                    if let Ok(mut m) = meta.lock() {
                        m.diagnostics_status = Some(text);
                    }
                    enqueue_reply(reply_tx, id, None);
                    slot.wake_saved();
                }
                (PendingKind::RedeemDiagnostics, BodyV2::Error(_)) => {
                    if let Ok(mut m) = meta.lock() {
                        m.diagnostics_status = Some("已签发脱敏诊断授权".to_owned());
                    }
                    enqueue_reply(reply_tx, id, None);
                    slot.wake_saved();
                }
                (PendingKind::SetPeerFileGrant, BodyV2::Success(())) => {
                    enqueue_reply(reply_tx, id, None);
                    if let Some(id_req) = ids.take() {
                        let req = encode_c7_v2_request(id_req, CommandV2::GetIdentityInfo(()))
                            .map_err(|e| format!("encode GetIdentityInfo failed: {e}"))?;
                        send_frame(stream, &req).await?;
                        pending.insert(id_req, PendingKind::IdentityInfo);
                    }
                    slot.wake_saved();
                }
                (PendingKind::RedeemPasskey, BodyV2::Success(())) => {
                    enqueue_reply(reply_tx, id, None);
                    if let Some(snap_id) = ids.take() {
                        let req = encode_c7_request(snap_id, Command::GetSnapshot(()))
                            .map_err(|e| format!("encode GetSnapshot failed: {e}"))?;
                        send_frame(stream, &req).await?;
                        pending.insert(snap_id, PendingKind::Snapshot);
                    }
                    slot.wake_saved();
                }
                (PendingKind::CreateRoomPasskey, BodyV2::CreatedPasskey(info)) => {
                    if let Ok(mut m) = meta.lock() {
                        m.last_created_passkey = Some(info);
                    }
                    enqueue_reply(reply_tx, id, None);
                    if let Some(lid) = ids.take() {
                        let req = encode_c7_v2_request(lid, CommandV2::ListRoomPasskeys(()))
                            .map_err(|e| format!("encode ListRoomPasskeys failed: {e}"))?;
                        send_frame(stream, &req).await?;
                        pending.insert(lid, PendingKind::ListRoomPasskeys);
                    }
                    slot.wake_saved();
                }
                (PendingKind::ListRoomPasskeys, BodyV2::PasskeyList(list)) => {
                    if let Ok(mut m) = meta.lock() {
                        m.room_passkeys = list.items;
                    }
                    slot.wake_saved();
                }
                (PendingKind::RevokeRoomPasskey, BodyV2::Success(())) => {
                    enqueue_reply(reply_tx, id, None);
                    if let Some(lid) = ids.take() {
                        let req = encode_c7_v2_request(lid, CommandV2::ListRoomPasskeys(()))
                            .map_err(|e| format!("encode ListRoomPasskeys failed: {e}"))?;
                        send_frame(stream, &req).await?;
                        pending.insert(lid, PendingKind::ListRoomPasskeys);
                    }
                    slot.wake_saved();
                }
                (PendingKind::PingPeer, BodyV2::PingResult(res)) => {
                    if let Ok(mut m) = meta.lock() {
                        m.last_ping = Some(res);
                    }
                    enqueue_reply(reply_tx, id, None);
                    slot.wake_saved();
                }
                (PendingKind::GetNetStatus, BodyV2::NetStatus(ns)) => {
                    if let Ok(mut m) = meta.lock() {
                        m.net_status = Some(ns);
                    }
                    slot.wake_saved();
                }
                (PendingKind::GetNetStatus, BodyV2::Error(_))
                | (PendingKind::ListRoomPasskeys, BodyV2::Error(_)) => {}
                (PendingKind::RedeemPasskey, BodyV2::Error(code))
                | (PendingKind::CreateRoomPasskey, BodyV2::Error(code))
                | (PendingKind::RevokeRoomPasskey, BodyV2::Error(code))
                | (PendingKind::PingPeer, BodyV2::Error(code))
                | (PendingKind::PolicyState, BodyV2::Error(code))
                | (PendingKind::IssueGrantForSend { .. }, BodyV2::Error(code))
                | (PendingKind::IssueGrantForAccept { .. }, BodyV2::Error(code)) => {
                    enqueue_reply(reply_tx, id, Some(error_label(code)));
                    slot.wake_saved();
                }
                (PendingKind::SetPeerFileGrant, BodyV2::Error(code)) => {
                    enqueue_reply(reply_tx, id, Some(error_label(code)));
                    if let Some(id_req) = ids.take() {
                        let req = encode_c7_v2_request(id_req, CommandV2::GetIdentityInfo(()))
                            .map_err(|e| format!("encode GetIdentityInfo failed: {e}"))?;
                        send_frame(stream, &req).await?;
                        pending.insert(id_req, PendingKind::IdentityInfo);
                    }
                    slot.wake_saved();
                }
                (PendingKind::IssueGrantForSend { peer_id }, BodyV2::FileGrant(token)) => {
                    let Some(send_id) = ids.take() else {
                        enqueue_reply(reply_tx, id, Some("请求编号耗尽，请重试".to_owned()));
                        slot.wake_saved();
                        return Ok(());
                    };
                    let f = encode_c7_request(
                        send_id,
                        Command::SendFile(SendFile {
                            peer_id: Bytes::copy_from_slice(&peer_id),
                            source_grant: token,
                        }),
                    )
                    .map_err(|e| format!("encode SendFile failed: {e}"))?;
                    send_frame(stream, &f).await?;
                    pending.insert(send_id, PendingKind::Write(WriteKind::TransferControl));
                }
                (PendingKind::IssueGrantForAccept { transfer_id }, BodyV2::FileGrant(token)) => {
                    let Some(acc_id) = ids.take() else {
                        enqueue_reply(reply_tx, id, Some("请求编号耗尽，请重试".to_owned()));
                        slot.wake_saved();
                        return Ok(());
                    };
                    let f = encode_c7_request(
                        acc_id,
                        Command::AcceptFile(AcceptFile {
                            transfer_id,
                            destination_grant: token,
                        }),
                    )
                    .map_err(|e| format!("encode AcceptFile failed: {e}"))?;
                    send_frame(stream, &f).await?;
                    pending.insert(acc_id, PendingKind::Write(WriteKind::TransferControl));
                }
                _ => return Err(format!("mismatched C7 v2 response for id={id}")),
            }
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn run_live_session(
    #[cfg(target_os = "linux")] expected_pid: i32,
    #[cfg(windows)] expected_pid: u32,
    endpoint: LiveEndpoint,
    generation: u64,
    mut cmd_rx: mpsc::Receiver<LiveCommand>,
    slot: Arc<LatestSnapshotSlot>,
    reply_tx: mpsc::Sender<CommandReply>,
    meta: Arc<Mutex<LiveDriverSnapshot>>,
    shutdown: Arc<AtomicBool>,
) -> Result<(), String> {
    #[cfg(target_os = "linux")]
    let (_daemon, mut stream) = {
        let sock = match &endpoint {
            LiveEndpoint::DefaultUser => None,
            LiveEndpoint::UnixSocket(p) => Some(p.as_path()),
        };
        connect_daemon_stream(sock, expected_pid)
            .await
            .map_err(|e| format!("C7 Unix connect failed: {e}"))?
    };
    #[cfg(windows)]
    let (_daemon, mut stream) = {
        let pipe = match &endpoint {
            LiveEndpoint::DefaultUser => None,
            LiveEndpoint::NamedPipe(name) => Some(name.as_str()),
        };
        connect_daemon_stream(pipe, expected_pid)
            .await
            .map_err(|e| format!("C7 pipe connect failed: {e}"))?
    };

    let mut rx_buf = BytesMut::with_capacity(4096);
    let mut ids = IdRange::new();
    let mut tracker = TelemetryTracker::new(generation);
    let mut pending: BTreeMap<u64, PendingKind> = BTreeMap::new();

    // 1. Allocate first non-overlapping request ID range.
    allocate_range(&mut stream, &mut rx_buf, &mut ids).await?;

    // 2. Initial full GetSnapshot + GetPolicyState + SubscribeTelemetry(1).
    let snap_id = ids.take().ok_or("missing ID for initial GetSnapshot")?;
    let pol_id = ids.take().ok_or("missing ID for initial GetPolicyState")?;
    let sub_id = ids
        .take()
        .ok_or("missing ID for initial SubscribeTelemetry")?;
    let snap_req = encode_c7_request(snap_id, Command::GetSnapshot(()))
        .map_err(|e| format!("encode GetSnapshot failed: {e}"))?;
    let pol_req = encode_c7_v2_request(pol_id, CommandV2::GetPolicyState(()))
        .map_err(|e| format!("encode GetPolicyState failed: {e}"))?;
    let sub_req = encode_c7_request(sub_id, Command::SubscribeTelemetry(1))
        .map_err(|e| format!("encode SubscribeTelemetry failed: {e}"))?;

    send_frame(&mut stream, &snap_req).await?;
    pending.insert(snap_id, PendingKind::Snapshot);
    send_frame(&mut stream, &pol_req).await?;
    pending.insert(pol_id, PendingKind::PolicyState);
    send_frame(&mut stream, &sub_req).await?;
    pending.insert(sub_id, PendingKind::Subscribe(sub_id));
    if let Some(ver_id) = ids.take() {
        let ver_req = encode_c7_v2_request(ver_id, CommandV2::GetVersionInfo(()))
            .map_err(|e| format!("encode GetVersionInfo failed: {e}"))?;
        send_frame(&mut stream, &ver_req).await?;
        pending.insert(ver_id, PendingKind::VersionInfo);
    }
    if let Some(id_req) = ids.take() {
        let id_frame = encode_c7_v2_request(id_req, CommandV2::GetIdentityInfo(()))
            .map_err(|e| format!("encode GetIdentityInfo failed: {e}"))?;
        send_frame(&mut stream, &id_frame).await?;
        pending.insert(id_req, PendingKind::IdentityInfo);
    }
    if let Some(ns_req) = ids.take() {
        let ns_frame = encode_c7_v2_request(ns_req, CommandV2::GetNetStatus(()))
            .map_err(|e| format!("encode GetNetStatus failed: {e}"))?;
        send_frame(&mut stream, &ns_frame).await?;
        pending.insert(ns_req, PendingKind::GetNetStatus);
    }

    // 3. Full-duplex command and telemetry loop.
    loop {
        if shutdown.load(Ordering::Acquire) {
            if tracker.active_sub_id.is_some()
                && let Some(unsub_id) = ids.take()
                && let Ok(frame) = encode_c7_request(unsub_id, Command::UnsubscribeTelemetry(()))
            {
                let _ = timeout(
                    Duration::from_millis(300),
                    write_c7_frame(&mut stream, &frame, MAX_REQUEST_LEN),
                )
                .await;
            }
            return Ok(());
        }
        // Replenish request ID range proactively before exhaustion.
        if ids.remaining() < 8
            && !pending.values().any(|k| matches!(k, PendingKind::Range(_)))
            && let Some(rid) = ids.take()
        {
            let frame = encode_c7_v2_request(rid, CommandV2::AllocateRequestRange(RANGE_BATCH))
                .map_err(|e| format!("encode AllocateRequestRange failed: {e}"))?;
            send_frame(&mut stream, &frame).await?;
            pending.insert(rid, PendingKind::Range(rid));
        }

        tokio::select! {
            biased;
            maybe_cmd = cmd_rx.recv() => {
                let Some(cmd) = maybe_cmd else {
                    shutdown.store(true, Ordering::Release);
                    return Ok(());
                };
                if matches!(cmd, LiveCommand::Shutdown) {
                    shutdown.store(true, Ordering::Release);
                    if tracker.active_sub_id.is_some()
                        && let Some(unsub_id) = ids.take()
                        && let Ok(frame) = encode_c7_request(unsub_id, Command::UnsubscribeTelemetry(()))
                    {
                        let _ = timeout(Duration::from_millis(300), write_c7_frame(&mut stream, &frame, MAX_REQUEST_LEN)).await;
                    }
                    return Ok(());
                }
                if pending.len() >= MAX_PENDING_OPS {
                    enqueue_reply(&reply_tx, 0, Some("在途请求已达上限 16".to_owned()));
                    slot.wake_saved();
                    continue;
                }
                match cmd {
                    LiveCommand::SetHidden(hidden) => {
                        if hidden {
                            if tracker.active_sub_id.is_some()
                                && let Some(uid) = ids.take()
                            {
                                let f = encode_c7_request(uid, Command::UnsubscribeTelemetry(()))
                                    .map_err(|e| format!("encode Unsubscribe failed: {e}"))?;
                                send_frame(&mut stream, &f).await?;
                                pending.insert(uid, PendingKind::Unsubscribe);
                            }
                        } else if let (Some(sid), Some(pid), Some(sub)) = (ids.take(), ids.take(), ids.take()) {
                            let fs = encode_c7_request(sid, Command::GetSnapshot(()))
                                .map_err(|e| format!("encode GetSnapshot failed: {e}"))?;
                            let fp = encode_c7_v2_request(pid, CommandV2::GetPolicyState(()))
                                .map_err(|e| format!("encode GetPolicyState failed: {e}"))?;
                            let fsub = encode_c7_request(sub, Command::SubscribeTelemetry(1))
                                .map_err(|e| format!("encode Subscribe failed: {e}"))?;
                            send_frame(&mut stream, &fs).await?;
                            pending.insert(sid, PendingKind::Snapshot);
                            send_frame(&mut stream, &fp).await?;
                            pending.insert(pid, PendingKind::PolicyState);
                            send_frame(&mut stream, &fsub).await?;
                            pending.insert(sub, PendingKind::Subscribe(sub));
                        }
                    }
                    LiveCommand::SetPolicyCas { expected_revision, policy } => {
                        let Some(id) = ids.take() else {
                            enqueue_reply(&reply_tx, 0, Some("请求编号耗尽，请重试".to_owned()));
                            slot.wake_saved();
                            continue;
                        };
                        let f = encode_c7_v2_request(
                            id,
                            CommandV2::SetPolicyCas(SetPolicyCas {
                                expected_revision,
                                policy: Some(policy_to_proto(policy)),
                            }),
                        )
                        .map_err(|e| format!("encode SetPolicyCas failed: {e}"))?;
                        send_frame(&mut stream, &f).await?;
                        pending.insert(id, PendingKind::Write(WriteKind::PolicyCas));
                    }
                    LiveCommand::SendFile {
                        peer_id,
                        source_path,
                    } => {
                        let Some(id) = ids.take() else {
                            enqueue_reply(&reply_tx, 0, Some("请求编号耗尽，请重试".to_owned()));
                            slot.wake_saved();
                            continue;
                        };
                        let f = encode_c7_v2_request(
                            id,
                            CommandV2::IssueFileGrant(IssueFileGrant {
                                purpose: GrantPurpose::SendSource as i32,
                                path: source_path,
                            }),
                        )
                        .map_err(|e| format!("encode IssueFileGrant failed: {e}"))?;
                        send_frame(&mut stream, &f).await?;
                        pending.insert(id, PendingKind::IssueGrantForSend { peer_id });
                    }
                    LiveCommand::AcceptFile {
                        transfer_id,
                        dest_path,
                    } => {
                        let Some(id) = ids.take() else {
                            enqueue_reply(&reply_tx, 0, Some("请求编号耗尽，请重试".to_owned()));
                            slot.wake_saved();
                            continue;
                        };
                        let f = encode_c7_v2_request(
                            id,
                            CommandV2::IssueFileGrant(IssueFileGrant {
                                purpose: GrantPurpose::ReceiveDestination as i32,
                                path: dest_path,
                            }),
                        )
                        .map_err(|e| format!("encode IssueFileGrant failed: {e}"))?;
                        send_frame(&mut stream, &f).await?;
                        pending.insert(id, PendingKind::IssueGrantForAccept { transfer_id });
                    }
                    LiveCommand::SetPeerFileGrant {
                        peer_id,
                        allow_files,
                    } => {
                        let Some(id) = ids.take() else {
                            enqueue_reply(&reply_tx, 0, Some("请求编号耗尽，请重试".to_owned()));
                            slot.wake_saved();
                            continue;
                        };
                        let f = encode_c7_v2_request(
                            id,
                            CommandV2::SetPeerFileGrant(SetPeerFileGrant {
                                peer_id: Bytes::copy_from_slice(&peer_id),
                                allow_files,
                                ttl_secs: if allow_files { 3600 } else { 0 },
                            }),
                        )
                        .map_err(|e| format!("encode SetPeerFileGrant failed: {e}"))?;
                        send_frame(&mut stream, &f).await?;
                        pending.insert(id, PendingKind::SetPeerFileGrant);
                    }
                    LiveCommand::RedeemPasskey(raw) => {
                        let Some(id) = ids.take() else {
                            enqueue_reply(&reply_tx, 0, Some("请求编号耗尽，请重试".to_owned()));
                            slot.wake_saved();
                            continue;
                        };
                        let f = encode_c7_v2_request(id, CommandV2::RedeemPasskey(raw))
                            .map_err(|e| format!("encode RedeemPasskey failed: {e}"))?;
                        send_frame(&mut stream, &f).await?;
                        pending.insert(id, PendingKind::RedeemPasskey);
                    }
                    LiveCommand::CreateRoomPasskey {
                        label,
                        ttl_secs,
                        max_uses,
                    } => {
                        let Some(id) = ids.take() else {
                            enqueue_reply(&reply_tx, 0, Some("请求编号耗尽，请重试".to_owned()));
                            slot.wake_saved();
                            continue;
                        };
                        let f = encode_c7_v2_request(
                            id,
                            CommandV2::CreateRoomPasskey(CreatePasskeyReq {
                                label,
                                ttl_secs,
                                max_uses,
                            }),
                        )
                        .map_err(|e| format!("encode CreateRoomPasskey failed: {e}"))?;
                        send_frame(&mut stream, &f).await?;
                        pending.insert(id, PendingKind::CreateRoomPasskey);
                    }
                    LiveCommand::ListRoomPasskeys => {
                        if let Some(id) = ids.take() {
                            let f = encode_c7_v2_request(id, CommandV2::ListRoomPasskeys(()))
                                .map_err(|e| format!("encode ListRoomPasskeys failed: {e}"))?;
                            send_frame(&mut stream, &f).await?;
                            pending.insert(id, PendingKind::ListRoomPasskeys);
                        }
                    }
                    LiveCommand::RevokeRoomPasskey(key_id) => {
                        let Some(id) = ids.take() else {
                            enqueue_reply(&reply_tx, 0, Some("请求编号耗尽，请重试".to_owned()));
                            slot.wake_saved();
                            continue;
                        };
                        let f = encode_c7_v2_request(id, CommandV2::RevokeRoomPasskey(key_id))
                            .map_err(|e| format!("encode RevokeRoomPasskey failed: {e}"))?;
                        send_frame(&mut stream, &f).await?;
                        pending.insert(id, PendingKind::RevokeRoomPasskey);
                    }
                    LiveCommand::PingPeer(peer_id) => {
                        let Some(id) = ids.take() else {
                            enqueue_reply(&reply_tx, 0, Some("请求编号耗尽，请重试".to_owned()));
                            slot.wake_saved();
                            continue;
                        };
                        let f = encode_c7_v2_request(
                            id,
                            CommandV2::PingPeer(Bytes::copy_from_slice(&peer_id)),
                        )
                        .map_err(|e| format!("encode PingPeer failed: {e}"))?;
                        send_frame(&mut stream, &f).await?;
                        pending.insert(id, PendingKind::PingPeer);
                    }
                    LiveCommand::GetNetStatus => {
                        if let Some(id) = ids.take() {
                            let f = encode_c7_v2_request(id, CommandV2::GetNetStatus(()))
                                .map_err(|e| format!("encode GetNetStatus failed: {e}"))?;
                            send_frame(&mut stream, &f).await?;
                            pending.insert(id, PendingKind::GetNetStatus);
                        }
                    }
                    other => {
                        let Some(id) = ids.take() else {
                            enqueue_reply(&reply_tx, 0, Some("请求编号耗尽，请重试".to_owned()));
                            slot.wake_saved();
                            continue;
                        };
                        let (command, wk) = match other {
                            LiveCommand::CreateRoom(name) => (Command::CreateRoom(name), WriteKind::CreateRoom),
                            LiveCommand::JoinRoom(code) => (Command::JoinRoom(code), WriteKind::JoinRoom),
                            LiveCommand::LeaveRoom => (Command::LeaveRoom(()), WriteKind::LeaveRoom),
                            LiveCommand::PauseTransfer(tid) => (Command::PauseTransfer(tid), WriteKind::TransferControl),
                            LiveCommand::ResumeTransfer(tid) => (Command::ResumeTransfer(tid), WriteKind::TransferControl),
                            LiveCommand::CancelTransfer(tid) => (Command::CancelTransfer(tid), WriteKind::TransferControl),
                            LiveCommand::DeclineFile(tid) => (Command::DeclineFile(tid), WriteKind::TransferControl),
                            LiveCommand::RepairNetwork => (Command::RepairNetwork(()), WriteKind::RepairNetwork),
                            LiveCommand::ExportDiagnostics => (Command::ExportDiagnostics(()), WriteKind::ExportDiagnostics),
                            LiveCommand::Shutdown
                            | LiveCommand::SetHidden(_)
                            | LiveCommand::SetPolicyCas { .. }
                            | LiveCommand::SendFile { .. }
                            | LiveCommand::AcceptFile { .. }
                            | LiveCommand::SetPeerFileGrant { .. }
                            | LiveCommand::RedeemPasskey(_)
                            | LiveCommand::CreateRoomPasskey { .. }
                            | LiveCommand::ListRoomPasskeys
                            | LiveCommand::RevokeRoomPasskey(_)
                            | LiveCommand::PingPeer(_)
                            | LiveCommand::GetNetStatus => unreachable!(),
                        };
                        let f = encode_c7_request(id, command)
                            .map_err(|e| format!("encode command failed: {e}"))?;
                        send_frame(&mut stream, &f).await?;
                        pending.insert(id, PendingKind::Write(wk));
                    }
                }
            }
            incoming = read_c7_response_buffered(&mut stream, &mut rx_buf) => {
                let Some(resp) = incoming.map_err(|e| format!("C7 read failed: {e}"))? else {
                    return Err("daemon closed C7 connection".to_owned());
                };
                handle_incoming(
                    &mut stream,
                    resp,
                    generation,
                    &mut ids,
                    &mut tracker,
                    &mut pending,
                    &slot,
                    &reply_tx,
                    &meta,
                )
                .await?;
            }
        }
    }
}

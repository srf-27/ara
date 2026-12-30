use std::{
    collections::BTreeMap,
    io,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use ara_client::ipc::{
    connect_daemon_stream, encode_c7_request, encode_c7_v2_request, encode_c7_v3_request,
    write_c7_frame,
};
use ara_proto::{
    ErrorCode,
    ipc::{
        Body, Command, Envelope, MAX_REQUEST_LEN, MAX_RESPONSE_LEN,
        v2::{
            BodyV2, CommandV2, EnvelopeV2, GrantPurpose, IssueFileGrant, SetPeerFileGrant,
            SetPolicyCas, peek_version,
        },
        v3::{BodyV3, CommandV3, EnvelopeV3},
    },
    version::{DESKTOP_IPC_RANGE, ProtocolRange},
};
use bytes::{Buf, Bytes, BytesMut};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite},
    sync::mpsc,
    time::timeout,
};

use super::{LiveCommand, LiveDriverSnapshot, LiveEndpoint, response::handle_incoming};
use crate::ipc_driver::{CommandReply, LatestSnapshotSlot, TelemetryTracker, policy_to_proto};

const IO_TIMEOUT: Duration = Duration::from_secs(5);
const READ_CHUNK_CAP: usize = 4096;
const RANGE_BATCH: u32 = 64;
const MAX_PENDING_OPS: usize = 16;

pub(super) enum IncomingResponse {
    V1(u64, Body),
    V2(u64, BodyV2),
    V3(u64, BodyV3),
}

#[derive(Clone, Copy)]
pub(super) enum PendingKind {
    Snapshot,
    PolicyState,
    IdentityInfo,
    IdentityInfoV3,
    CreateRoomV3,
    SetPeerFileGrantV3,
    SetLanDiscovery,
    SetLanDiscoveryV3,
    IssueFolderGrantForSend { peer_id: [u8; 32] },
    IssueFolderGrantForAccept { folder_id: u64 },
    FolderOp,
    ListFolders,
    SetPeerNetworkAcl,
    SetAppRoutePolicyV3(bool),
    SetExitServiceV3(bool),
    RedeemDiagnostics,
    Subscribe(u64),
    OwnerAction,
    Ack(u64),
    Range(u64),
    IssueGrantForSend { peer_id: [u8; 32] },
    IssueGrantForAccept { transfer_id: u64 },
    SetPeerFileGrant,
    PingPeer,
    GetNetStatus,
    GetMetricsSnapshot,
    Write(WriteKind),
}

#[derive(Clone, Copy)]
pub(super) enum WriteKind {
    CreateRoom,
    JoinRoom,
    LeaveRoom,
    PolicyCas,
    TransferControl,
    RepairNetwork,
    ExportDiagnostics,
}

pub(super) struct IdRange {
    next: u64,
    end_inclusive: u64,
    next_bootstrap: u64,
}

impl IdRange {
    pub(super) fn new() -> Self {
        Self {
            next: 0,
            end_inclusive: 0,
            next_bootstrap: 1,
        }
    }

    pub(super) fn remaining(&self) -> u64 {
        if self.next == 0 || self.next > self.end_inclusive {
            0
        } else {
            self.end_inclusive - self.next + 1
        }
    }

    pub(super) fn take(&mut self) -> Option<u64> {
        if self.remaining() == 0 {
            return None;
        }
        let id = self.next;
        self.next = self.next.saturating_add(1);
        Some(id)
    }

    pub(super) fn install(&mut self, used_id: u64, start: u64, end_inclusive: u64) {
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
                buf.advance(4);
                let frame = buf.split_to(size);
                return match peek_version(&frame) {
                    Ok(1) => Envelope::decode_response(&frame)
                        .map(|(id, body)| Some(IncomingResponse::V1(id, body)))
                        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e)),
                    Ok(2) => EnvelopeV2::decode_response(&frame)
                        .map(|(id, body)| Some(IncomingResponse::V2(id, body)))
                        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e)),
                    Ok(3) => EnvelopeV3::decode_response(&frame)
                        .map(|(id, body)| Some(IncomingResponse::V3(id, body)))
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

pub(super) fn enqueue_reply(tx: &mpsc::Sender<CommandReply>, req_id: u64, err: Option<String>) {
    let _ = tx.try_send(CommandReply {
        request_id: req_id,
        error: err,
    });
}

pub(super) async fn send_frame<S: AsyncWrite + Unpin>(
    stream: &mut S,
    bytes: &[u8],
) -> Result<(), String> {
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

async fn negotiate_version<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    rx_buf: &mut BytesMut,
    state: &mut SessionState,
) -> Result<ProtocolRange, String> {
    let ver_id = state.ids.take().ok_or("missing ID for GetVersionInfo")?;
    let ver_req = encode_c7_v2_request(ver_id, CommandV2::GetVersionInfo(()))
        .map_err(|e| format!("encode GetVersionInfo failed: {e}"))?;
    send_frame(stream, &ver_req).await?;
    let resp = timeout(IO_TIMEOUT, read_c7_response_buffered(stream, rx_buf))
        .await
        .map_err(|_| "GetVersionInfo timeout".to_owned())?
        .map_err(|e| format!("GetVersionInfo read failed: {e}"))?
        .ok_or_else(|| "daemon closed connection during version negotiation".to_owned())?;
    match resp {
        IncomingResponse::V2(id, BodyV2::VersionInfo(info)) if id == ver_id => {
            let remote_range = ProtocolRange::new(info.ipc_min, info.ipc_max);
            DESKTOP_IPC_RANGE
                .negotiate_named("ipc", remote_range)
                .map_err(|_| {
                    format!(
                        "协议不兼容：桌面端 IPC {} 与守护进程 v{} IPC {} 冲突，请更新客户端或桌面端",
                        DESKTOP_IPC_RANGE.format_header(),
                        info.component_version,
                        remote_range.format_header(),
                    )
                })?;
            if let Ok(mut m) = state.meta.lock() {
                m.daemon_version = Some(info.component_version);
                m.daemon_ipc_range = Some(remote_range);
                m.daemon_update_available = info.update_available;
            }
            state.slot.wake_saved();
            Ok(ProtocolRange::new(
                DESKTOP_IPC_RANGE.min.max(remote_range.min),
                DESKTOP_IPC_RANGE.max.min(remote_range.max),
            ))
        }
        IncomingResponse::V2(id, BodyV2::Error(code))
            if id == ver_id
                && (code == ErrorCode::InvalidFrame as i32
                    || code == ErrorCode::UnsupportedVersion as i32) =>
        {
            let legacy = ProtocolRange::new(2, 2);
            if let Ok(mut m) = state.meta.lock() {
                m.daemon_ipc_range = Some(legacy);
            }
            state.slot.wake_saved();
            Ok(legacy)
        }
        _ => Err("unexpected response to GetVersionInfo".to_owned()),
    }
}

pub(super) struct SessionState {
    pub(super) generation: u64,
    pub(super) ids: IdRange,
    pub(super) tracker: TelemetryTracker,
    pub(super) pending: BTreeMap<u64, PendingKind>,
    pub(super) slot: Arc<LatestSnapshotSlot>,
    pub(super) reply_tx: mpsc::Sender<CommandReply>,
    pub(super) meta: Arc<Mutex<LiveDriverSnapshot>>,
    pub(super) desired_hidden: bool,
    pub(super) pending_resubscribe: bool,
}

pub(super) fn should_flush_resubscribe(
    desired_hidden: bool,
    pending_resubscribe: bool,
    has_active_sub: bool,
    subscribe_in_flight: bool,
    remaining_ids: u64,
    pending_len: usize,
) -> bool {
    !desired_hidden
        && pending_resubscribe
        && !has_active_sub
        && !subscribe_in_flight
        && remaining_ids >= 3
        && pending_len + 3 <= MAX_PENDING_OPS
}

impl SessionState {
    pub(super) fn new(
        generation: u64,
        slot: Arc<LatestSnapshotSlot>,
        reply_tx: mpsc::Sender<CommandReply>,
        meta: Arc<Mutex<LiveDriverSnapshot>>,
    ) -> Self {
        Self {
            generation,
            ids: IdRange::new(),
            tracker: TelemetryTracker::new(generation),
            pending: BTreeMap::new(),
            slot,
            reply_tx,
            meta,
            desired_hidden: false,
            pending_resubscribe: false,
        }
    }

    async fn flush_visibility_subscription<S: AsyncWrite + Unpin>(
        &mut self,
        stream: &mut S,
    ) -> Result<(), String> {
        // Keep the existing 1 Hz subscription alive for incoming offers while minimized.
        let sub_in_flight = self
            .pending
            .values()
            .any(|k| matches!(k, PendingKind::Subscribe(_)));
        if should_flush_resubscribe(
            self.desired_hidden,
            self.pending_resubscribe,
            self.tracker.active_sub_id.is_some(),
            sub_in_flight,
            self.ids.remaining(),
            self.pending.len(),
        ) {
            let sid = self.ids.take().expect("remaining >= 3 checked");
            let pid = self.ids.take().expect("remaining >= 3 checked");
            let sub = self.ids.take().expect("remaining >= 3 checked");
            let fs = encode_c7_request(sid, Command::GetSnapshot(()))
                .map_err(|e| format!("encode GetSnapshot failed: {e}"))?;
            let fp = encode_c7_v2_request(pid, CommandV2::GetPolicyState(()))
                .map_err(|e| format!("encode GetPolicyState failed: {e}"))?;
            let fsub = encode_c7_request(sub, Command::SubscribeTelemetry(1))
                .map_err(|e| format!("encode Subscribe failed: {e}"))?;
            send_frame(stream, &fs).await?;
            self.pending.insert(sid, PendingKind::Snapshot);
            send_frame(stream, &fp).await?;
            self.pending.insert(pid, PendingKind::PolicyState);
            send_frame(stream, &fsub).await?;
            self.pending.insert(sub, PendingKind::Subscribe(sub));
            self.pending_resubscribe = false;
        }
        Ok(())
    }
}

async fn graceful_unsubscribe<S: AsyncWrite + Unpin>(stream: &mut S, state: &mut SessionState) {
    if state.tracker.active_sub_id.is_some()
        && let Some(unsub_id) = state.ids.take()
        && let Ok(frame) = encode_c7_request(unsub_id, Command::UnsubscribeTelemetry(()))
    {
        let _ = timeout(
            Duration::from_millis(300),
            write_c7_frame(stream, &frame, MAX_REQUEST_LEN),
        )
        .await;
    }
}

async fn send_v1_write<S: AsyncWrite + Unpin>(
    stream: &mut S,
    state: &mut SessionState,
    id: u64,
    command: Command,
    wk: WriteKind,
) -> Result<(), String> {
    let f = encode_c7_request(id, command).map_err(|e| format!("encode command failed: {e}"))?;
    send_frame(stream, &f).await?;
    state.pending.insert(id, PendingKind::Write(wk));
    Ok(())
}

async fn dispatch_command<S: AsyncWrite + Unpin>(
    stream: &mut S,
    state: &mut SessionState,
    cmd: LiveCommand,
) -> Result<(), String> {
    if let LiveCommand::SetHidden(hidden) = cmd {
        state.desired_hidden = hidden;
        if hidden {
            state.pending_resubscribe = false;
        } else if state.tracker.active_sub_id.is_none() {
            state.pending_resubscribe = true;
        }
        return state.flush_visibility_subscription(stream).await;
    }
    if state.pending.len() >= MAX_PENDING_OPS {
        enqueue_reply(&state.reply_tx, 0, Some("在途请求已达上限 16".to_owned()));
        state.slot.wake_saved();
        return Ok(());
    }
    let Some(id) = state.ids.take() else {
        enqueue_reply(&state.reply_tx, 0, Some("请求编号耗尽，请重试".to_owned()));
        state.slot.wake_saved();
        return Ok(());
    };
    match cmd {
        LiveCommand::SetPolicyCas {
            expected_revision,
            policy,
        } => {
            let f = encode_c7_v2_request(
                id,
                CommandV2::SetPolicyCas(SetPolicyCas {
                    expected_revision,
                    policy: Some(policy_to_proto(policy)),
                }),
            )
            .map_err(|e| format!("encode SetPolicyCas failed: {e}"))?;
            send_frame(stream, &f).await?;
            state
                .pending
                .insert(id, PendingKind::Write(WriteKind::PolicyCas));
        }
        LiveCommand::SendFile {
            peer_id,
            source_path,
        } => {
            let f = encode_c7_v2_request(
                id,
                CommandV2::IssueFileGrant(IssueFileGrant {
                    purpose: GrantPurpose::SendSource as i32,
                    path: source_path,
                }),
            )
            .map_err(|e| format!("encode IssueFileGrant failed: {e}"))?;
            send_frame(stream, &f).await?;
            state
                .pending
                .insert(id, PendingKind::IssueGrantForSend { peer_id });
        }
        LiveCommand::AcceptFile {
            transfer_id,
            dest_path,
        } => {
            let f = encode_c7_v2_request(
                id,
                CommandV2::IssueFileGrant(IssueFileGrant {
                    purpose: GrantPurpose::ReceiveDestination as i32,
                    path: dest_path,
                }),
            )
            .map_err(|e| format!("encode IssueFileGrant failed: {e}"))?;
            send_frame(stream, &f).await?;
            state
                .pending
                .insert(id, PendingKind::IssueGrantForAccept { transfer_id });
        }
        LiveCommand::RotateRoomCode | LiveCommand::DeleteRoom | LiveCommand::KickMember(_) => {
            let request = match cmd {
                LiveCommand::RotateRoomCode => CommandV2::RotateRoomCode(()),
                LiveCommand::DeleteRoom => CommandV2::DeleteRoom(()),
                LiveCommand::KickMember(peer) => CommandV2::KickMember(peer.to_vec().into()),
                _ => unreachable!(),
            };
            let f = encode_c7_v2_request(id, request).map_err(|e| format!("room command: {e}"))?;
            send_frame(stream, &f).await?;
            state.pending.insert(id, PendingKind::OwnerAction);
        }
        LiveCommand::SetPeerFileGrantV3 {
            scope,
            peer_id,
            allow_files,
            mode,
            ttl_secs,
        } => {
            use ara_proto::ipc::v3::{FileGrantScope, FileGrantTtlMode, SetPeerFileGrantV3};
            let supports_v3 = state
                .meta
                .lock()
                .ok()
                .and_then(|m| m.daemon_ipc_range)
                .is_some_and(|r| r.max >= 3);
            if supports_v3 {
                let f = encode_c7_v3_request(
                    id,
                    CommandV3::SetPeerFileGrantV3(SetPeerFileGrantV3 {
                        scope: scope as i32,
                        peer_id: peer_id
                            .map(|p| Bytes::copy_from_slice(&p))
                            .unwrap_or_default(),
                        allow_files,
                        mode: mode as i32,
                        ttl_secs,
                    }),
                )
                .map_err(|e| format!("encode SetPeerFileGrantV3 failed: {e}"))?;
                send_frame(stream, &f).await?;
                state.pending.insert(id, PendingKind::SetPeerFileGrantV3);
            } else if matches!(scope, FileGrantScope::AllCurrentMembers)
                || matches!(mode, FileGrantTtlMode::MembershipLifetime)
            {
                enqueue_reply(
                    &state.reply_tx,
                    id,
                    Some("当前守护进程不支持批量或成员期内文件授权（需要 C7 IPC v3）".to_owned()),
                );
                state.slot.wake_saved();
                return Ok(());
            } else {
                let f = encode_c7_v2_request(
                    id,
                    CommandV2::SetPeerFileGrant(SetPeerFileGrant {
                        peer_id: Bytes::copy_from_slice(&peer_id.unwrap_or([0; 32])),
                        allow_files,
                        ttl_secs: if allow_files {
                            if ttl_secs == 0 { 3600 } else { ttl_secs }
                        } else {
                            0
                        },
                    }),
                )
                .map_err(|e| format!("encode SetPeerFileGrant failed: {e}"))?;
                send_frame(stream, &f).await?;
                state.pending.insert(id, PendingKind::SetPeerFileGrant);
            }
        }
        LiveCommand::SetLanDiscovery(enabled) => {
            let supports_v3 = state
                .meta
                .lock()
                .ok()
                .and_then(|m| m.daemon_ipc_range)
                .is_some_and(|r| r.max >= 3);
            if !supports_v3 {
                enqueue_reply(
                    &state.reply_tx,
                    id,
                    Some("当前守护进程不支持局域网发现开关（需要 C7 IPC v3）".to_owned()),
                );
                state.slot.wake_saved();
                return Ok(());
            }
            let f = encode_c7_v3_request(id, CommandV3::SetLanDiscovery(enabled))
                .map_err(|e| format!("encode SetLanDiscovery failed: {e}"))?;
            send_frame(stream, &f).await?;
            state.pending.insert(id, PendingKind::SetLanDiscovery);
        }
        LiveCommand::SetLanDiscoveryV3 {
            enabled,
            extra_udp_ports,
            allow_mdns,
        } => {
            use ara_proto::ipc::v3::SetLanDiscoveryV3;
            let f = encode_c7_v3_request(
                id,
                CommandV3::SetLanDiscoveryV3(SetLanDiscoveryV3 {
                    enabled,
                    extra_udp_ports: extra_udp_ports.into_iter().map(u32::from).collect(),
                    allow_mdns,
                }),
            )
            .map_err(|e| format!("encode SetLanDiscoveryV3 failed: {e}"))?;
            send_frame(stream, &f).await?;
            state.pending.insert(id, PendingKind::SetLanDiscoveryV3);
        }
        LiveCommand::SendFolder {
            peer_id,
            source_dir,
        } => {
            use ara_proto::ipc::v3::{FolderGrantPurpose, IssueFolderGrant};
            let f = encode_c7_v3_request(
                id,
                CommandV3::IssueFolderGrant(IssueFolderGrant {
                    purpose: FolderGrantPurpose::SendFolderRoot as i32,
                    path: source_dir,
                }),
            )
            .map_err(|e| format!("encode IssueFolderGrant failed: {e}"))?;
            send_frame(stream, &f).await?;
            state
                .pending
                .insert(id, PendingKind::IssueFolderGrantForSend { peer_id });
        }
        LiveCommand::AcceptFolder {
            folder_id,
            dest_dir,
        } => {
            use ara_proto::ipc::v3::{FolderGrantPurpose, IssueFolderGrant};
            let f = encode_c7_v3_request(
                id,
                CommandV3::IssueFolderGrant(IssueFolderGrant {
                    purpose: FolderGrantPurpose::ReceiveFolderRoot as i32,
                    path: dest_dir,
                }),
            )
            .map_err(|e| format!("encode IssueFolderGrant failed: {e}"))?;
            send_frame(stream, &f).await?;
            state
                .pending
                .insert(id, PendingKind::IssueFolderGrantForAccept { folder_id });
        }
        LiveCommand::DeclineFolder(fid) => {
            let f = encode_c7_v3_request(id, CommandV3::DeclineFolder(fid))
                .map_err(|e| format!("encode DeclineFolder failed: {e}"))?;
            send_frame(stream, &f).await?;
            state.pending.insert(id, PendingKind::FolderOp);
        }
        LiveCommand::CancelFolder(fid) => {
            let f = encode_c7_v3_request(id, CommandV3::CancelFolder(fid))
                .map_err(|e| format!("encode CancelFolder failed: {e}"))?;
            send_frame(stream, &f).await?;
            state.pending.insert(id, PendingKind::FolderOp);
        }
        LiveCommand::SetPeerNetworkAcl {
            peer_id,
            allow_network,
        } => {
            use ara_proto::ipc::v3::SetPeerNetworkAclV3;
            let f = encode_c7_v3_request(
                id,
                CommandV3::SetPeerNetworkAclV3(SetPeerNetworkAclV3 {
                    peer_id: Bytes::copy_from_slice(&peer_id),
                    allow_network,
                }),
            )
            .map_err(|e| format!("encode SetPeerNetworkAclV3 failed: {e}"))?;
            send_frame(stream, &f).await?;
            state.pending.insert(id, PendingKind::SetPeerNetworkAcl);
        }
        LiveCommand::SetAppRoutePolicyV3 {
            mode,
            app_paths,
            exit_peer_id,
            dns_via_exit,
        } => {
            use ara_proto::ipc::v3::SetAppRoutePolicyV3;
            let want_active = mode != 0;
            let f = encode_c7_v3_request(
                id,
                CommandV3::SetAppRoutePolicyV3(SetAppRoutePolicyV3 {
                    mode: mode as i32,
                    app_paths,
                    exit_peer_id: exit_peer_id.map(|p| Bytes::copy_from_slice(&p)),
                    dns_via_exit,
                }),
            )
            .map_err(|e| format!("encode SetAppRoutePolicyV3 failed: {e}"))?;
            send_frame(stream, &f).await?;
            state
                .pending
                .insert(id, PendingKind::SetAppRoutePolicyV3(want_active));
        }
        LiveCommand::SetExitServiceV3 { allow_exit } => {
            use ara_proto::ipc::v3::SetExitServiceV3;
            let f = encode_c7_v3_request(
                id,
                CommandV3::SetExitServiceV3(SetExitServiceV3 {
                    allow_exit,
                    allow_local_ports: Vec::new(),
                }),
            )
            .map_err(|e| format!("encode SetExitServiceV3 failed: {e}"))?;
            send_frame(stream, &f).await?;
            state
                .pending
                .insert(id, PendingKind::SetExitServiceV3(allow_exit));
        }
        LiveCommand::PingPeer(peer_id) => {
            let f = encode_c7_v2_request(id, CommandV2::PingPeer(Bytes::copy_from_slice(&peer_id)))
                .map_err(|e| format!("encode PingPeer failed: {e}"))?;
            send_frame(stream, &f).await?;
            state.pending.insert(id, PendingKind::PingPeer);
        }
        LiveCommand::CreateRoom { name, subnet_cidr } => {
            if let Some(subnet) = subnet_cidr {
                let supports_v3 = state
                    .meta
                    .lock()
                    .ok()
                    .and_then(|m| m.daemon_ipc_range)
                    .is_some_and(|r| r.max >= 3);
                if !supports_v3 {
                    enqueue_reply(
                        &state.reply_tx,
                        id,
                        Some("当前守护进程不支持自定义网段（需要 C7 IPC v3）".to_owned()),
                    );
                    state.slot.wake_saved();
                    return Ok(());
                }
                let f = ara_client::ipc::encode_c7_v3_request(
                    id,
                    ara_proto::ipc::v3::CommandV3::CreateRoomV3(ara_proto::ipc::v3::CreateRoomV3 {
                        room_name: name,
                        subnet_cidr: Some(subnet),
                    }),
                )
                .map_err(|e| format!("encode CreateRoomV3 failed: {e}"))?;
                send_frame(stream, &f).await?;
                state.pending.insert(id, PendingKind::CreateRoomV3);
            } else {
                send_v1_write(
                    stream,
                    state,
                    id,
                    Command::CreateRoom(name),
                    WriteKind::CreateRoom,
                )
                .await?;
            }
        }
        LiveCommand::JoinRoom(code) => {
            send_v1_write(
                stream,
                state,
                id,
                Command::JoinRoom(code),
                WriteKind::JoinRoom,
            )
            .await?;
        }
        LiveCommand::LeaveRoom => {
            send_v1_write(
                stream,
                state,
                id,
                Command::LeaveRoom(()),
                WriteKind::LeaveRoom,
            )
            .await?;
        }
        LiveCommand::PauseTransfer(tid) => {
            send_v1_write(
                stream,
                state,
                id,
                Command::PauseTransfer(tid),
                WriteKind::TransferControl,
            )
            .await?;
        }
        LiveCommand::ResumeTransfer(tid) => {
            send_v1_write(
                stream,
                state,
                id,
                Command::ResumeTransfer(tid),
                WriteKind::TransferControl,
            )
            .await?;
        }
        LiveCommand::CancelTransfer(tid) => {
            send_v1_write(
                stream,
                state,
                id,
                Command::CancelTransfer(tid),
                WriteKind::TransferControl,
            )
            .await?;
        }
        LiveCommand::DeclineFile(tid) => {
            send_v1_write(
                stream,
                state,
                id,
                Command::DeclineFile(tid),
                WriteKind::TransferControl,
            )
            .await?;
        }
        LiveCommand::RepairNetwork => {
            send_v1_write(
                stream,
                state,
                id,
                Command::RepairNetwork(()),
                WriteKind::RepairNetwork,
            )
            .await?;
        }
        LiveCommand::ExportDiagnostics => {
            send_v1_write(
                stream,
                state,
                id,
                Command::ExportDiagnostics(()),
                WriteKind::ExportDiagnostics,
            )
            .await?;
        }
        LiveCommand::SetHidden(_) | LiveCommand::Shutdown => {}
    }
    Ok(())
}

pub(super) async fn run_live_session(
    #[cfg(target_os = "linux")] expected_pid: i32,
    #[cfg(windows)] expected_pid: u32,
    endpoint: LiveEndpoint,
    mut cmd_rx: mpsc::Receiver<LiveCommand>,
    mut state: SessionState,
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

    // 1. Allocate first non-overlapping request ID range.
    allocate_range(&mut stream, &mut rx_buf, &mut state.ids).await?;

    // 1.5 Negotiate protocol range before sending any initial requests.
    let negotiated = negotiate_version(&mut stream, &mut rx_buf, &mut state).await?;

    // 2. Initial full GetSnapshot + GetPolicyState + SubscribeTelemetry(1) honoring negotiated range.
    let snap_id = state
        .ids
        .take()
        .ok_or("missing ID for initial GetSnapshot")?;
    let pol_id = state
        .ids
        .take()
        .ok_or("missing ID for initial GetPolicyState")?;
    let sub_id = state
        .ids
        .take()
        .ok_or("missing ID for initial SubscribeTelemetry")?;
    let snap_req = encode_c7_request(snap_id, Command::GetSnapshot(()))
        .map_err(|e| format!("encode GetSnapshot failed: {e}"))?;
    let pol_req = encode_c7_v2_request(pol_id, CommandV2::GetPolicyState(()))
        .map_err(|e| format!("encode GetPolicyState failed: {e}"))?;
    let sub_req = encode_c7_request(sub_id, Command::SubscribeTelemetry(1))
        .map_err(|e| format!("encode SubscribeTelemetry failed: {e}"))?;

    send_frame(&mut stream, &snap_req).await?;
    state.pending.insert(snap_id, PendingKind::Snapshot);
    send_frame(&mut stream, &pol_req).await?;
    state.pending.insert(pol_id, PendingKind::PolicyState);
    send_frame(&mut stream, &sub_req).await?;
    state.pending.insert(sub_id, PendingKind::Subscribe(sub_id));
    if negotiated.max >= 3 {
        if let Some(id_req) = state.ids.take() {
            let id_frame = encode_c7_v3_request(id_req, CommandV3::GetIdentityInfoV3(()))
                .map_err(|e| format!("encode GetIdentityInfoV3 failed: {e}"))?;
            send_frame(&mut stream, &id_frame).await?;
            state.pending.insert(id_req, PendingKind::IdentityInfoV3);
        }
        if let Some(mid) = state.ids.take() {
            let m_frame = encode_c7_v3_request(mid, CommandV3::GetMetricsSnapshot(()))
                .map_err(|e| format!("encode GetMetricsSnapshot failed: {e}"))?;
            send_frame(&mut stream, &m_frame).await?;
            state.pending.insert(mid, PendingKind::GetMetricsSnapshot);
        }
    } else if let Some(id_req) = state.ids.take() {
        let id_frame = encode_c7_v2_request(id_req, CommandV2::GetIdentityInfo(()))
            .map_err(|e| format!("encode GetIdentityInfo failed: {e}"))?;
        send_frame(&mut stream, &id_frame).await?;
        state.pending.insert(id_req, PendingKind::IdentityInfo);
    }
    if let Some(ns_req) = state.ids.take() {
        let ns_frame = encode_c7_v2_request(ns_req, CommandV2::GetNetStatus(()))
            .map_err(|e| format!("encode GetNetStatus failed: {e}"))?;
        send_frame(&mut stream, &ns_frame).await?;
        state.pending.insert(ns_req, PendingKind::GetNetStatus);
    }

    // 3. Full-duplex command and telemetry loop.
    loop {
        if shutdown.load(Ordering::Acquire) {
            graceful_unsubscribe(&mut stream, &mut state).await;
            return Ok(());
        }
        // Replenish request ID range proactively before exhaustion.
        if state.ids.remaining() < 8
            && !state
                .pending
                .values()
                .any(|k| matches!(k, PendingKind::Range(_)))
            && let Some(rid) = state.ids.take()
        {
            let frame = encode_c7_v2_request(rid, CommandV2::AllocateRequestRange(RANGE_BATCH))
                .map_err(|e| format!("encode AllocateRequestRange failed: {e}"))?;
            send_frame(&mut stream, &frame).await?;
            state.pending.insert(rid, PendingKind::Range(rid));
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
                    graceful_unsubscribe(&mut stream, &mut state).await;
                    return Ok(());
                }
                dispatch_command(&mut stream, &mut state, cmd).await?;
            }
            incoming = read_c7_response_buffered(&mut stream, &mut rx_buf) => {
                let Some(resp) = incoming.map_err(|e| format!("C7 read failed: {e}"))? else {
                    return Err("daemon closed C7 connection".to_owned());
                };
                handle_incoming(&mut stream, resp, &mut state).await?;
                state.flush_visibility_subscription(&mut stream).await?;
            }
        }
    }
}

#[cfg(test)]
mod imp11_tests {
    use super::*;
    use crate::ipc_driver::COMMAND_REPLY_QUEUE_CAP;
    use ara_client::ipc::{encode_c7_v2_response, encode_c7_v3_response};
    use ara_proto::ipc::v2::VersionInfo;
    use tokio::io::duplex;

    fn make_state() -> (
        SessionState,
        mpsc::Receiver<crate::ipc_driver::CommandReply>,
        Arc<Mutex<LiveDriverSnapshot>>,
    ) {
        let slot = Arc::new(LatestSnapshotSlot::new());
        let (reply_tx, reply_rx) = mpsc::channel(COMMAND_REPLY_QUEUE_CAP);
        let meta = Arc::new(Mutex::new(LiveDriverSnapshot::default()));
        let mut state = SessionState::new(1, slot, reply_tx, meta.clone());
        state.ids.install(1, 2, 64);
        (state, reply_rx, meta)
    }

    async fn read_req_frame<R: AsyncRead + Unpin>(reader: &mut R) -> Vec<u8> {
        let len = reader.read_u32().await.unwrap() as usize;
        let mut buf = vec![0u8; len];
        reader.read_exact(&mut buf).await.unwrap();
        buf
    }

    #[tokio::test]
    async fn imp11_desktop_negotiates_v2_legacy_and_rejects_custom_subnet() {
        let (mut client, mut server) = duplex(8192);
        let mut rx_buf = BytesMut::new();
        let (mut state, mut reply_rx, meta) = make_state();

        let neg_task = tokio::spawn(async move {
            let range = negotiate_version(&mut client, &mut rx_buf, &mut state)
                .await
                .unwrap();
            assert_eq!(range, ProtocolRange::new(2, 2));
            dispatch_command(
                &mut client,
                &mut state,
                LiveCommand::CreateRoom {
                    name: "lab".to_owned(),
                    subnet_cidr: Some("10.200.0.0/24".to_owned()),
                },
            )
            .await
            .unwrap();
            (client, state)
        });

        let ver_req = read_req_frame(&mut server).await;
        let (req_id, cmd) = EnvelopeV2::decode_request(&ver_req).unwrap();
        assert_eq!(cmd, CommandV2::GetVersionInfo(()));
        let ver_resp =
            encode_c7_v2_response(req_id, BodyV2::Error(ErrorCode::InvalidFrame as i32)).unwrap();
        write_c7_frame(&mut server, &ver_resp, MAX_RESPONSE_LEN)
            .await
            .unwrap();

        let (_client, _state) = neg_task.await.unwrap();
        assert_eq!(
            meta.lock().unwrap().daemon_ipc_range,
            Some(ProtocolRange::new(2, 2))
        );
        let reply = reply_rx.try_recv().unwrap();
        assert!(reply.error.as_deref().is_some_and(|e| e.contains("v3")));
    }

    #[tokio::test]
    async fn imp11_desktop_negotiates_v3_and_sends_create_room_v3() {
        let (mut client, mut server) = duplex(8192);
        let mut rx_buf = BytesMut::new();
        let (mut state, mut reply_rx, meta) = make_state();

        let neg_task = tokio::spawn(async move {
            let range = negotiate_version(&mut client, &mut rx_buf, &mut state)
                .await
                .unwrap();
            assert_eq!(range, ProtocolRange::new(2, 3));
            dispatch_command(
                &mut client,
                &mut state,
                LiveCommand::CreateRoom {
                    name: "lab".to_owned(),
                    subnet_cidr: Some("10.200.0.0/24".to_owned()),
                },
            )
            .await
            .unwrap();
            let resp = read_c7_response_buffered(&mut client, &mut rx_buf)
                .await
                .unwrap()
                .unwrap();
            handle_incoming(&mut client, resp, &mut state)
                .await
                .unwrap();
        });

        let ver_req = read_req_frame(&mut server).await;
        let (vid, _) = EnvelopeV2::decode_request(&ver_req).unwrap();
        let ver_resp = encode_c7_v2_response(
            vid,
            BodyV2::VersionInfo(VersionInfo {
                component: "client".to_owned(),
                component_version: "0.2.7".to_owned(),
                ipc_min: 1,
                ipc_max: 3,
                control_api_min: 1,
                control_api_max: 2,
                update_available: None,
            }),
        )
        .unwrap();
        write_c7_frame(&mut server, &ver_resp, MAX_RESPONSE_LEN)
            .await
            .unwrap();

        let create_req = read_req_frame(&mut server).await;
        assert_eq!(peek_version(&create_req), Ok(3));
        let (cid, cmd) = EnvelopeV3::decode_request(&create_req).unwrap();
        assert_eq!(
            cmd,
            CommandV3::CreateRoomV3(ara_proto::ipc::v3::CreateRoomV3 {
                room_name: "lab".to_owned(),
                subnet_cidr: Some("10.200.0.0/24".to_owned()),
            })
        );
        let ok = encode_c7_v3_response(cid, BodyV3::RoomCode("123456".to_owned())).unwrap();
        write_c7_frame(&mut server, &ok, MAX_RESPONSE_LEN)
            .await
            .unwrap();

        neg_task.await.unwrap();
        assert_eq!(
            meta.lock().unwrap().created_room_code.as_deref(),
            Some("123456")
        );
        assert!(reply_rx.try_recv().unwrap().error.is_none());
    }

    #[tokio::test]
    async fn imp11_desktop_rejects_incompatible_ipc_range() {
        let (mut client, mut server) = duplex(8192);
        let mut rx_buf = BytesMut::new();
        let (mut state, _reply_rx, _meta) = make_state();

        let neg_task =
            tokio::spawn(
                async move { negotiate_version(&mut client, &mut rx_buf, &mut state).await },
            );
        let ver_req = read_req_frame(&mut server).await;
        let (vid, _) = EnvelopeV2::decode_request(&ver_req).unwrap();
        let ver_resp = encode_c7_v2_response(
            vid,
            BodyV2::VersionInfo(VersionInfo {
                component: "client".to_owned(),
                component_version: "2.0.0".to_owned(),
                ipc_min: 4,
                ipc_max: 5,
                control_api_min: 1,
                control_api_max: 2,
                update_available: None,
            }),
        )
        .unwrap();
        write_c7_frame(&mut server, &ver_resp, MAX_RESPONSE_LEN)
            .await
            .unwrap();
        assert!(neg_task.await.unwrap().is_err());
    }
}

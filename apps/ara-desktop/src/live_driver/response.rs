use ara_client::ipc::{encode_c7_request, encode_c7_v2_request, encode_c7_v3_request};
use ara_proto::{
    ErrorCode,
    ipc::{
        AcceptFile, Body, Command, SendFile,
        v2::{BodyV2, CommandV2},
        v3::{BodyV3, CommandV3},
    },
};
use bytes::Bytes;
use tokio::io::{AsyncRead, AsyncWrite};

use super::session::{
    IncomingResponse, PendingKind, SessionState, WriteKind, enqueue_reply, send_frame,
};
use crate::ipc_driver::{TelemetryDisposition, from_proto_snapshot, map_policy};

fn error_label(code_i32: i32) -> String {
    match ErrorCode::try_from(code_i32) {
        Ok(ErrorCode::Rollback) => "策略版本冲突（Rollback），已自动刷新最新策略".to_owned(),
        Ok(code) => format!("服务端拒绝：{code:?}"),
        Err(_) => format!("服务端错误：{code_i32}"),
    }
}

pub(super) async fn handle_incoming<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    resp: IncomingResponse,
    state: &mut SessionState,
) -> Result<(), String> {
    match resp {
        IncomingResponse::V1(id, Body::Snapshot(proto))
            if state.tracker.active_sub_id == Some(id) && !state.pending.contains_key(&id) =>
        {
            handle_telemetry_push(stream, id, &proto, state).await
        }
        IncomingResponse::V1(id, body) => handle_v1_response(stream, id, body, state).await,
        IncomingResponse::V2(id, body) => handle_v2_response(stream, id, body, state).await,
        IncomingResponse::V3(id, body) => handle_v3_response(stream, id, body, state).await,
    }
}

async fn maybe_request_metrics<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    state: &mut SessionState,
) -> Result<(), String> {
    let supports_v3 = state
        .meta
        .lock()
        .ok()
        .and_then(|m| m.daemon_ipc_range)
        .is_some_and(|r| r.max >= 3);
    if !supports_v3 {
        return Ok(());
    }
    if !state
        .pending
        .values()
        .any(|k| matches!(k, PendingKind::GetMetricsSnapshot))
        && let Some(mid) = state.ids.take()
    {
        let req = encode_c7_v3_request(mid, CommandV3::GetMetricsSnapshot(()))
            .map_err(|e| format!("encode GetMetricsSnapshot failed: {e}"))?;
        send_frame(stream, &req).await?;
        state.pending.insert(mid, PendingKind::GetMetricsSnapshot);
    }
    if !state
        .pending
        .values()
        .any(|k| matches!(k, PendingKind::ListFolders))
        && let Some(fid) = state.ids.take()
    {
        let req = encode_c7_v3_request(fid, CommandV3::ListFolders(()))
            .map_err(|e| format!("encode ListFolders failed: {e}"))?;
        send_frame(stream, &req).await?;
        state.pending.insert(fid, PendingKind::ListFolders);
    }
    Ok(())
}

async fn request_identity_info<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    ids: &mut super::session::IdRange,
    pending: &mut std::collections::BTreeMap<u64, PendingKind>,
    meta: &std::sync::Arc<std::sync::Mutex<crate::live_driver::LiveDriverSnapshot>>,
) -> Result<(), String> {
    let supports_v3 = meta
        .lock()
        .ok()
        .and_then(|m| m.daemon_ipc_range)
        .is_some_and(|r| r.max >= 3);
    let Some(id_req) = ids.take() else {
        return Ok(());
    };
    if supports_v3 {
        let req = encode_c7_v3_request(id_req, CommandV3::GetIdentityInfoV3(()))
            .map_err(|e| format!("encode GetIdentityInfoV3 failed: {e}"))?;
        send_frame(stream, &req).await?;
        pending.insert(id_req, PendingKind::IdentityInfoV3);
    } else {
        let req = encode_c7_v2_request(id_req, CommandV2::GetIdentityInfo(()))
            .map_err(|e| format!("encode GetIdentityInfo failed: {e}"))?;
        send_frame(stream, &req).await?;
        pending.insert(id_req, PendingKind::IdentityInfo);
    }
    Ok(())
}

async fn handle_v3_response<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    id: u64,
    body: BodyV3,
    state: &mut SessionState,
) -> Result<(), String> {
    let Some(kind) = state.pending.remove(&id) else {
        return Err(format!("unexpected C7 v3 response id={id}"));
    };
    match (kind, body) {
        (PendingKind::GetMetricsSnapshot, BodyV3::MetricsSnapshot(metrics)) => {
            if let Ok(mut m) = state.meta.lock() {
                m.metrics = Some(*metrics);
            }
            state.slot.wake_saved();
        }
        (PendingKind::GetMetricsSnapshot, BodyV3::Error(_)) => {}
        (PendingKind::IdentityInfoV3, BodyV3::IdentityInfoV3(info)) => {
            if let Ok(mut m) = state.meta.lock() {
                if info.local_peer_id.len() == 32 && info.local_peer_id.iter().any(|&b| b != 0) {
                    m.local_peer_hex = Some(ara_proto::passkey::encode_hex(&info.local_peer_id));
                }
                m.local_virtual_ip = info.local_virtual_ip;
                m.local_allow_files = info.local_allow_files;
                m.lan_discovery_enabled = info.lan_discovery_enabled;
                m.allow_exit = info.allow_exit;
                m.app_route_mode = info.app_route_mode;
                m.exit_peer_id = info
                    .exit_peer_id
                    .as_deref()
                    .and_then(|b| <[u8; 32]>::try_from(b).ok());
                m.dns_via_exit = info.dns_via_exit;
                m.extra_lan_ports = info
                    .extra_lan_ports
                    .into_iter()
                    .filter_map(|p| u16::try_from(p).ok())
                    .collect();
                m.allow_mdns = info.allow_mdns;
                m.app_route_paths = info.app_route_paths;
                m.subnet_cidr = info.subnet_cidr;
                m.is_room_owner = info.is_room_owner;
                m.room_code = info.room_code;
                let mut vips = std::collections::HashMap::new();
                let mut acls = std::collections::HashMap::new();
                let mut blocked = std::collections::HashMap::new();
                for pm in info.peer_meta {
                    if let Ok(arr) = <[u8; 32]>::try_from(pm.peer_id.as_ref()) {
                        if let Some(ip) = pm.virtual_ip {
                            vips.insert(arr, ip);
                        }
                        acls.insert(arr, pm.allow_files);
                        blocked.insert(arr, pm.network_blocked);
                    }
                }
                m.peer_virtual_ips = vips;
                m.peer_allow_files = acls;
                m.peer_network_blocked = blocked;
            }
            state.slot.wake_saved();
        }
        (PendingKind::IdentityInfoV3, BodyV3::Error(_)) => {}
        (PendingKind::CreateRoomV3, BodyV3::RoomCode(code)) => {
            if let Ok(mut m) = state.meta.lock() {
                m.created_room_code = Some(code);
            }
            enqueue_reply(&state.reply_tx, id, None);
            if let Some(snap_id) = state.ids.take() {
                let req = encode_c7_request(snap_id, Command::GetSnapshot(()))
                    .map_err(|e| format!("encode GetSnapshot failed: {e}"))?;
                send_frame(stream, &req).await?;
                state.pending.insert(snap_id, PendingKind::Snapshot);
            }
            state.slot.wake_saved();
        }
        (PendingKind::CreateRoomV3, BodyV3::Error(code)) => {
            enqueue_reply(&state.reply_tx, id, Some(error_label(code)));
            state.slot.wake_saved();
        }
        (PendingKind::SetPeerFileGrantV3, BodyV3::FileGrantBatchResult(res)) => {
            let err = if res.failed.is_empty() {
                None
            } else {
                Some(format!(
                    "部分成员授权失败：成功 {} / 失败 {}",
                    res.succeeded.len(),
                    res.failed.len()
                ))
            };
            enqueue_reply(&state.reply_tx, id, err);
            request_identity_info(stream, &mut state.ids, &mut state.pending, &state.meta).await?;
            state.slot.wake_saved();
        }
        (PendingKind::SetPeerFileGrantV3, BodyV3::Error(code)) => {
            enqueue_reply(&state.reply_tx, id, Some(error_label(code)));
            request_identity_info(stream, &mut state.ids, &mut state.pending, &state.meta).await?;
            state.slot.wake_saved();
        }
        (
            PendingKind::SetLanDiscovery | PendingKind::SetLanDiscoveryV3,
            BodyV3::LanDiscovery(enabled),
        ) => {
            if let Ok(mut m) = state.meta.lock() {
                m.lan_discovery_enabled = enabled;
            }
            enqueue_reply(&state.reply_tx, id, None);
            request_identity_info(stream, &mut state.ids, &mut state.pending, &state.meta).await?;
            state.slot.wake_saved();
        }
        (PendingKind::SetLanDiscovery | PendingKind::SetLanDiscoveryV3, BodyV3::Error(code)) => {
            enqueue_reply(&state.reply_tx, id, Some(error_label(code)));
            request_identity_info(stream, &mut state.ids, &mut state.pending, &state.meta).await?;
            state.slot.wake_saved();
        }
        (PendingKind::ListFolders, BodyV3::FolderList(list)) => {
            if let Ok(mut m) = state.meta.lock() {
                m.folders = list.folders;
            }
            state.slot.wake_saved();
        }
        (PendingKind::ListFolders, BodyV3::Error(_)) => {}
        (PendingKind::IssueFolderGrantForSend { peer_id }, BodyV3::FolderGrant(token)) => {
            use ara_proto::ipc::v3::SendFolder;
            let Some(sid) = state.ids.take() else {
                enqueue_reply(&state.reply_tx, id, Some("请求编号耗尽，请重试".to_owned()));
                state.slot.wake_saved();
                return Ok(());
            };
            let f = encode_c7_v3_request(
                sid,
                CommandV3::SendFolder(SendFolder {
                    peer_id: Bytes::copy_from_slice(&peer_id),
                    source_root_grant: token,
                }),
            )
            .map_err(|e| format!("encode SendFolder failed: {e}"))?;
            send_frame(stream, &f).await?;
            state.pending.insert(sid, PendingKind::FolderOp);
        }
        (PendingKind::IssueFolderGrantForAccept { folder_id }, BodyV3::FolderGrant(token)) => {
            use ara_proto::ipc::v3::AcceptFolder;
            let Some(aid) = state.ids.take() else {
                enqueue_reply(&state.reply_tx, id, Some("请求编号耗尽，请重试".to_owned()));
                state.slot.wake_saved();
                return Ok(());
            };
            let f = encode_c7_v3_request(
                aid,
                CommandV3::AcceptFolder(AcceptFolder {
                    folder_id,
                    dest_root_grant: token,
                }),
            )
            .map_err(|e| format!("encode AcceptFolder failed: {e}"))?;
            send_frame(stream, &f).await?;
            state.pending.insert(aid, PendingKind::FolderOp);
        }
        (
            PendingKind::IssueFolderGrantForSend { .. }
            | PendingKind::IssueFolderGrantForAccept { .. },
            BodyV3::Error(code),
        ) => {
            enqueue_reply(&state.reply_tx, id, Some(error_label(code)));
            state.slot.wake_saved();
        }
        (PendingKind::FolderOp, BodyV3::FolderId(_) | BodyV3::Success(())) => {
            enqueue_reply(&state.reply_tx, id, None);
            if let Some(lid) = state.ids.take() {
                let req = encode_c7_v3_request(lid, CommandV3::ListFolders(()))
                    .map_err(|e| format!("encode ListFolders failed: {e}"))?;
                send_frame(stream, &req).await?;
                state.pending.insert(lid, PendingKind::ListFolders);
            }
            state.slot.wake_saved();
        }
        (PendingKind::FolderOp, BodyV3::Error(code)) => {
            enqueue_reply(&state.reply_tx, id, Some(error_label(code)));
            state.slot.wake_saved();
        }
        (PendingKind::SetPeerNetworkAcl, BodyV3::Success(())) => {
            enqueue_reply(&state.reply_tx, id, None);
            request_identity_info(stream, &mut state.ids, &mut state.pending, &state.meta).await?;
            state.slot.wake_saved();
        }
        (PendingKind::SetPeerNetworkAcl, BodyV3::Error(code)) => {
            enqueue_reply(&state.reply_tx, id, Some(error_label(code)));
            request_identity_info(stream, &mut state.ids, &mut state.pending, &state.meta).await?;
            state.slot.wake_saved();
        }
        (PendingKind::SetAppRoutePolicyV3(want_active), BodyV3::AppRoutePolicyStatusV3(st)) => {
            let err = (st.active != want_active).then(|| st.detail.clone());
            if let Ok(mut m) = state.meta.lock() {
                m.app_route_policy_active = st.active;
                m.app_route_policy_detail = Some(st.detail);
                m.app_route_mode = st.mode as u32;
                m.app_route_paths = st.app_paths;
                m.exit_peer_id = st
                    .exit_peer_id
                    .as_deref()
                    .and_then(|b| <[u8; 32]>::try_from(b).ok());
                m.dns_via_exit = st.dns_via_exit;
            }
            enqueue_reply(&state.reply_tx, id, err);
            state.slot.wake_saved();
        }
        (PendingKind::SetAppRoutePolicyV3(_), BodyV3::Error(code)) => {
            enqueue_reply(&state.reply_tx, id, Some(error_label(code)));
            state.slot.wake_saved();
        }
        (PendingKind::SetExitServiceV3(allow_exit), BodyV3::Success(())) => {
            if let Ok(mut m) = state.meta.lock() {
                m.allow_exit = allow_exit;
            }
            enqueue_reply(&state.reply_tx, id, None);
            state.slot.wake_saved();
        }
        (PendingKind::SetExitServiceV3(_), BodyV3::Error(code)) => {
            enqueue_reply(&state.reply_tx, id, Some(error_label(code)));
            state.slot.wake_saved();
        }
        _ => return Err(format!("mismatched C7 v3 response for id={id}")),
    }
    Ok(())
}

async fn handle_telemetry_push<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    id: u64,
    proto: &ara_proto::ipc::Snapshot,
    state: &mut SessionState,
) -> Result<(), String> {
    let (disp, view_opt) = state.tracker.handle_push_view(state.generation, id, proto);
    match disp {
        TelemetryDisposition::AcceptAndAck(seq) => {
            if let Some(ack_id) = state.ids.take() {
                let ack = encode_c7_request(ack_id, Command::AckTelemetry(seq))
                    .map_err(|e| format!("encode AckTelemetry failed: {e}"))?;
                send_frame(stream, &ack).await?;
                state.pending.insert(ack_id, PendingKind::Ack(seq));
            }
            if let Some(view) = view_opt {
                state.slot.publish(state.generation, view);
            }
            maybe_request_metrics(stream, state).await?;
        }
        TelemetryDisposition::RetryAckOnly(seq) => {
            if let Some(ack_id) = state.ids.take() {
                let ack = encode_c7_request(ack_id, Command::AckTelemetry(seq))
                    .map_err(|e| format!("encode AckTelemetry retry failed: {e}"))?;
                send_frame(stream, &ack).await?;
                state.pending.insert(ack_id, PendingKind::Ack(seq));
            }
        }
        TelemetryDisposition::DiscardStale => {}
        TelemetryDisposition::DisconnectProtocolError(msg) => {
            return Err(format!("telemetry protocol error: {msg}"));
        }
    }
    Ok(())
}

async fn handle_v1_response<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    id: u64,
    body: Body,
    state: &mut SessionState,
) -> Result<(), String> {
    let generation = state.generation;
    let ids = &mut state.ids;
    let tracker = &mut state.tracker;
    let pending = &mut state.pending;
    let slot = &state.slot;
    let reply_tx = &state.reply_tx;
    let meta = &state.meta;
    let Some(kind) = pending.remove(&id) else {
        return Err(format!("unexpected C7 v1 response id={id}"));
    };
    match (kind, body) {
        (PendingKind::Snapshot, Body::Snapshot(proto)) => {
            let view = from_proto_snapshot(&proto).map_err(str::to_owned)?;
            let room_or_peers_changed = tracker.last_view.as_ref().is_none_or(|prev| {
                prev.room_name != view.room_name
                    || prev.peers.len() != view.peers.len()
                    || prev
                        .peers
                        .iter()
                        .zip(view.peers.iter())
                        .any(|(a, b)| a.peer_id != b.peer_id)
            });
            if let Ok(mut m) = meta.lock() {
                m.connected = true;
            }
            if room_or_peers_changed {
                request_identity_info(stream, ids, pending, meta).await?;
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
        (PendingKind::Write(WriteKind::ExportDiagnostics), Body::DiagnosticsGrant(token)) => {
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
    Ok(())
}

async fn handle_v2_response<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    id: u64,
    body: BodyV2,
    state: &mut SessionState,
) -> Result<(), String> {
    let ids = &mut state.ids;
    let pending = &mut state.pending;
    let slot = &state.slot;
    let reply_tx = &state.reply_tx;
    let meta = &state.meta;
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
        (PendingKind::IdentityInfo, BodyV2::IdentityInfo(info)) => {
            if let Ok(mut m) = meta.lock() {
                if info.local_peer_id.len() == 32 && info.local_peer_id.iter().any(|&b| b != 0) {
                    m.local_peer_hex = Some(ara_proto::passkey::encode_hex(&info.local_peer_id));
                }
                m.local_virtual_ip = info.local_virtual_ip;
                m.is_room_owner = info.is_room_owner;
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
        (PendingKind::OwnerAction, BodyV2::RoomCode(code)) => {
            if let Ok(mut m) = meta.lock() {
                m.room_code = Some(code.clone());
                m.created_room_code = Some(code);
            }
            enqueue_reply(reply_tx, id, None);
            slot.wake_saved();
        }
        (PendingKind::OwnerAction | PendingKind::SetPeerFileGrant, BodyV2::Success(())) => {
            enqueue_reply(reply_tx, id, None);
            request_identity_info(stream, ids, pending, meta).await?;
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
        (PendingKind::GetNetStatus, BodyV2::Error(_)) => {}
        (PendingKind::OwnerAction, BodyV2::Error(code))
        | (PendingKind::PingPeer, BodyV2::Error(code))
        | (PendingKind::PolicyState, BodyV2::Error(code))
        | (PendingKind::IssueGrantForSend { .. }, BodyV2::Error(code))
        | (PendingKind::IssueGrantForAccept { .. }, BodyV2::Error(code)) => {
            enqueue_reply(reply_tx, id, Some(error_label(code)));
            slot.wake_saved();
        }
        (PendingKind::SetPeerFileGrant, BodyV2::Error(code)) => {
            enqueue_reply(reply_tx, id, Some(error_label(code)));
            request_identity_info(stream, ids, pending, meta).await?;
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
    Ok(())
}

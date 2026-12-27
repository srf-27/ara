use ara_client::ipc::{encode_c7_request, encode_c7_v2_request};
use ara_proto::{
    ErrorCode,
    ipc::{
        AcceptFile, Body, Command, SendFile,
        v2::{BodyV2, CommandV2},
    },
    version::{DESKTOP_IPC_RANGE, ProtocolRange},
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
    }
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
            if room_or_peers_changed && let Some(id_req) = ids.take() {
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
        (PendingKind::AppRoutes(enabled), BodyV2::AppRouteStatus(status)) => {
            let error = (status.active != enabled).then(|| status.detail.clone());
            if let Ok(mut m) = meta.lock() {
                m.app_routes = Some(status);
            }
            enqueue_reply(reply_tx, id, error);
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
            if let Some(id_req) = ids.take() {
                let req = encode_c7_v2_request(id_req, CommandV2::GetIdentityInfo(()))
                    .map_err(|e| format!("encode GetIdentityInfo failed: {e}"))?;
                send_frame(stream, &req).await?;
                pending.insert(id_req, PendingKind::IdentityInfo);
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
        (PendingKind::GetNetStatus, BodyV2::Error(_)) => {}
        (PendingKind::AppRoutes(_) | PendingKind::OwnerAction, BodyV2::Error(code))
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
    Ok(())
}

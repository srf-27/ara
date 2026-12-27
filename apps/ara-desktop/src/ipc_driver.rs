//! Contract 7 IPC boundary, telemetry tracker, coalesced single-slot snapshot handoff,
//! and lossless C7 Snapshot decoding for Ara Desktop.

#![cfg(any(target_os = "linux", windows))]

use std::sync::{Arc, Mutex};

use ara_proto::ipc::{
    Mode, PathKind as ProtoPathKind, Snapshot as ProtoSnapshot, TransferState as ProtoTransferState,
};
use tokio::sync::mpsc;

use crate::model::{PathKind, PeerStatus, Policy, PolicyMode, TransferState, TransferStatus};

pub const COMMAND_REPLY_QUEUE_CAP: usize = 16;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotView {
    pub sequence: u64,
    pub room_name: Option<String>,
    pub peers: Vec<PeerStatus>,
    pub transfers: Vec<TransferStatus>,
    pub preferred: Option<Policy>,
    pub effective: Option<Policy>,
    pub tx_bytes_per_sec: u64,
    pub game_p99_ms: u32,
}

fn hex_32(bytes: &[u8]) -> Result<([u8; 32], String), &'static str> {
    let arr: [u8; 32] = bytes.try_into().map_err(|_| "invalid 32-byte peer_id")?;
    let mut hex = String::with_capacity(64);
    for b in arr {
        use std::fmt::Write;
        let _ = write!(&mut hex, "{b:02x}");
    }
    Ok((arr, hex))
}

pub(crate) fn map_path_kind(raw: i32) -> Result<PathKind, &'static str> {
    match ProtoPathKind::try_from(raw).map_err(|_| "invalid path kind")? {
        ProtoPathKind::Offline => Ok(PathKind::Offline),
        ProtoPathKind::Direct => Ok(PathKind::Direct),
        ProtoPathKind::UdpRelay => Ok(PathKind::UdpRelay),
        ProtoPathKind::RelayPair => Ok(PathKind::RelayPair),
        ProtoPathKind::TcpRelay => Ok(PathKind::TcpRelay),
    }
}

fn map_transfer_state(raw: i32) -> Result<TransferState, &'static str> {
    match ProtoTransferState::try_from(raw).map_err(|_| "invalid transfer state")? {
        ProtoTransferState::Offered => Ok(TransferState::Offered),
        ProtoTransferState::Active => Ok(TransferState::Active),
        ProtoTransferState::Paused => Ok(TransferState::Paused),
        ProtoTransferState::Complete => Ok(TransferState::Complete),
        ProtoTransferState::Cancelled => Ok(TransferState::Cancelled),
        ProtoTransferState::Failed => Ok(TransferState::Failed),
        ProtoTransferState::Expired => Ok(TransferState::Expired),
        ProtoTransferState::Declined => Ok(TransferState::Declined),
        ProtoTransferState::Queued => Ok(TransferState::Queued),
    }
}

pub(crate) fn map_policy(p: &ara_proto::ipc::Policy) -> Result<Policy, &'static str> {
    let mode = match Mode::try_from(p.mode).map_err(|_| "invalid policy mode")? {
        Mode::Auto => PolicyMode::Auto,
        Mode::LowLatency => PolicyMode::LowLatency,
        Mode::Throughput => PolicyMode::Throughput,
    };
    Ok(Policy {
        mode,
        tcp_split: p.tcp_split,
        redundancy: p.redundancy,
        file_bytes_per_sec: p.file_bytes_per_sec,
        disable_offload: p.disable_offload,
    })
}

pub(crate) fn policy_to_proto(p: Policy) -> ara_proto::ipc::Policy {
    let mode = match p.mode {
        PolicyMode::Auto => Mode::Auto,
        PolicyMode::LowLatency => Mode::LowLatency,
        PolicyMode::Throughput => Mode::Throughput,
    };
    ara_proto::ipc::Policy {
        mode: mode as i32,
        tcp_split: p.tcp_split,
        redundancy: p.redundancy,
        file_bytes_per_sec: p.file_bytes_per_sec,
        disable_offload: p.disable_offload,
    }
}

pub fn from_proto_snapshot(snap: &ProtoSnapshot) -> Result<SnapshotView, &'static str> {
    if snap.sequence == 0 {
        return Err("snapshot sequence must be non-zero");
    }
    let mut peers = Vec::with_capacity(snap.peers.len());
    for p in &snap.peers {
        if p.loss_ppm > 1_000_000 {
            return Err("peer loss_ppm exceeds 1,000,000");
        }
        let (peer_id, peer_hex) = hex_32(p.peer_id.as_ref())?;
        let label = peer_hex[peer_hex.len().saturating_sub(8)..].to_owned();
        peers.push(PeerStatus {
            peer_id,
            peer_hex,
            label,
            path: map_path_kind(p.path)?,
            path_id: p.path_id,
            rtt_ms: p.rtt_ms,
            jitter_ms: p.jitter_ms,
            loss_ppm: p.loss_ppm,
        });
    }
    let mut transfers = Vec::with_capacity(snap.transfers.len());
    for t in &snap.transfers {
        if t.transfer_id == 0 || t.persisted > t.size {
            return Err("invalid transfer bounds in snapshot");
        }
        let (_, peer_hex) = hex_32(t.peer_id.as_ref())?;
        transfers.push(TransferStatus {
            transfer_id: t.transfer_id,
            peer_hex,
            display_name: t.display_name.clone(),
            size: t.size,
            persisted: t.persisted,
            incoming: t.incoming,
            state: map_transfer_state(t.state)?,
            bytes_per_sec: t.bytes_per_sec,
        });
    }
    Ok(SnapshotView {
        sequence: snap.sequence,
        room_name: snap.room_name.clone(),
        peers,
        transfers,
        preferred: snap.preferred.as_ref().map(map_policy).transpose()?,
        effective: snap.effective.as_ref().map(map_policy).transpose()?,
        tx_bytes_per_sec: snap.tx_bytes_per_sec,
        game_p99_ms: snap.game_p99_ms,
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TelemetryDisposition {
    AcceptAndAck(u64),
    RetryAckOnly(u64),
    DiscardStale,
    DisconnectProtocolError(&'static str),
}

/// Tracks one active subscription for a single connection generation.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TelemetryTracker {
    pub connection_generation: u64,
    pub active_sub_id: Option<u64>,
    pub last_seq: u64,
    pub last_view: Option<SnapshotView>,
    pub unacked_seq: Option<u64>,
}

impl TelemetryTracker {
    pub fn new(generation: u64) -> Self {
        Self {
            connection_generation: generation,
            ..Self::default()
        }
    }

    pub fn start_subscription(&mut self, sub_id: u64) {
        self.active_sub_id = Some(sub_id);
        self.unacked_seq = None;
    }

    pub fn mark_acked(&mut self, seq: u64) -> bool {
        if self.unacked_seq == Some(seq) {
            self.unacked_seq = None;
            true
        } else {
            false
        }
    }

    /// Decode `proto` once, validate monotonicity/idempotency against the cached `SnapshotView`
    /// without re-encoding protobuf bytes on every push, and return the decoded view on accept.
    pub fn handle_push_view(
        &mut self,
        generation: u64,
        sub_id: u64,
        proto: &ProtoSnapshot,
    ) -> (TelemetryDisposition, Option<SnapshotView>) {
        if generation != self.connection_generation {
            return (TelemetryDisposition::DiscardStale, None);
        }
        if self.active_sub_id != Some(sub_id) {
            return (
                TelemetryDisposition::DisconnectProtocolError("unexpected subscription ID"),
                None,
            );
        }
        if proto.sequence == 0 {
            return (
                TelemetryDisposition::DisconnectProtocolError("zero telemetry sequence"),
                None,
            );
        }
        let Ok(view) = from_proto_snapshot(proto) else {
            return (
                TelemetryDisposition::DisconnectProtocolError("invalid telemetry snapshot"),
                None,
            );
        };
        if proto.sequence > self.last_seq {
            if self.unacked_seq.is_some() {
                return (
                    TelemetryDisposition::DisconnectProtocolError(
                        "multiple unacked telemetry sequences",
                    ),
                    None,
                );
            }
            self.last_seq = proto.sequence;
            self.unacked_seq = Some(proto.sequence);
            self.last_view = Some(view.clone());
            (
                TelemetryDisposition::AcceptAndAck(proto.sequence),
                Some(view),
            )
        } else if proto.sequence == self.last_seq {
            if self.last_view.as_ref() == Some(&view) {
                (TelemetryDisposition::RetryAckOnly(proto.sequence), None)
            } else {
                (
                    TelemetryDisposition::DisconnectProtocolError("conflicting duplicate sequence"),
                    None,
                )
            }
        } else {
            (
                TelemetryDisposition::DisconnectProtocolError("telemetry sequence regression"),
                None,
            )
        }
    }

    #[allow(dead_code)]
    pub fn handle_push(
        &mut self,
        generation: u64,
        sub_id: u64,
        proto: &ProtoSnapshot,
    ) -> TelemetryDisposition {
        self.handle_push_view(generation, sub_id, proto).0
    }
}

struct SlotInner {
    pending: bool,
    value: Option<(u64, SnapshotView)>,
}

/// Coalesced single-slot snapshot inbox waking the UI only on empty->non-empty transition.
/// Waker is invoked strictly after releasing the mutex.
pub struct LatestSnapshotSlot {
    inner: Mutex<SlotInner>,
    waker: Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
}

impl LatestSnapshotSlot {
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(SlotInner {
                pending: false,
                value: None,
            }),
            waker: Mutex::new(None),
        }
    }

    pub fn set_waker(&self, waker: Arc<dyn Fn() + Send + Sync>) {
        if let Ok(mut w) = self.waker.lock() {
            *w = Some(waker);
        }
    }

    pub fn publish(&self, generation: u64, snapshot: SnapshotView) {
        let should_wake = if let Ok(mut inner) = self.inner.lock() {
            inner.value = Some((generation, snapshot));
            let was_pending = inner.pending;
            inner.pending = true;
            !was_pending
        } else {
            false
        };
        if should_wake {
            self.wake_saved();
        }
    }

    /// Take the latest snapshot and clear `pending` atomically under the same lock.
    pub fn take_latest(&self) -> Option<(u64, SnapshotView)> {
        self.inner.lock().ok().and_then(|mut inner| {
            inner.pending = false;
            inner.value.take()
        })
    }

    pub fn wake_saved(&self) {
        let cb = self.waker.lock().ok().and_then(|w| w.clone());
        if let Some(wake) = cb {
            wake();
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandReply {
    pub request_id: u64,
    pub error: Option<String>,
}

/// Separate bounded reply queue so telemetry pushes can never overwrite command responses.
pub struct CommandReplyQueue {
    tx: mpsc::Sender<CommandReply>,
    rx: mpsc::Receiver<CommandReply>,
}

impl CommandReplyQueue {
    pub fn new(capacity: usize) -> Self {
        let (tx, rx) = mpsc::channel(capacity.max(1));
        Self { tx, rx }
    }

    pub fn try_recv(&mut self) -> Option<CommandReply> {
        self.rx.try_recv().ok()
    }

    pub(crate) fn sender(&self) -> mpsc::Sender<CommandReply> {
        self.tx.clone()
    }
}

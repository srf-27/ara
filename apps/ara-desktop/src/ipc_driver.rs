//! S6-2 Contract 7 IPC boundary, telemetry tracker, coalesced single-slot snapshot handoff,
//! capability-gated connection state, and lossless C7 Snapshot decoding for Ara Desktop.

#![allow(dead_code)]

use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, Ordering},
};

#[cfg(test)]
use ara_proto::ipc::{Body, Envelope, MAX_RESPONSE_LEN};
use ara_proto::ipc::{
    Mode, PathKind as ProtoPathKind, Snapshot as ProtoSnapshot, TransferState as ProtoTransferState,
};
use prost::Message;
#[cfg(test)]
use serde_json::{Value, json};
use tokio::sync::mpsc;

use crate::model::{
    PathKind, PeerStatus, Policy, PolicyMode, ReadOnlySummary, TransferState, TransferStatus,
};

pub const COMMAND_REPLY_QUEUE_CAP: usize = 16;

/// Explicit capabilities declared by a trusted matching service config.
/// Unknown or read-only services stay strictly read-only.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Capabilities {
    pub snapshot: bool,
    pub telemetry: bool,
    pub rooms: bool,
    pub files: bool,
    pub policy_cas: bool,
    pub repair: bool,
    pub diagnostics: bool,
}

impl Capabilities {
    #[cfg(test)]
    pub const fn readonly() -> Self {
        Self {
            snapshot: true,
            telemetry: false,
            rooms: false,
            files: false,
            policy_cas: false,
            repair: false,
            diagnostics: false,
        }
    }

    #[cfg(any(target_os = "linux", windows))]
    pub const fn full() -> Self {
        Self {
            snapshot: true,
            telemetry: true,
            rooms: true,
            files: true,
            policy_cas: true,
            repair: true,
            diagnostics: true,
        }
    }

    #[cfg(test)]
    pub const fn full_for_test() -> Self {
        Self {
            snapshot: true,
            telemetry: true,
            rooms: true,
            files: true,
            policy_cas: true,
            repair: true,
            diagnostics: true,
        }
    }
}

#[cfg(any(target_os = "linux", windows))]
impl From<ara_client::ipc::ServiceCapabilities> for Capabilities {
    fn from(c: ara_client::ipc::ServiceCapabilities) -> Self {
        Self {
            snapshot: c.snapshot,
            telemetry: c.telemetry,
            rooms: c.rooms,
            files: c.files,
            policy_cas: c.policy_cas,
            repair: c.repair,
            diagnostics: c.diagnostics,
        }
    }
}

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

impl SnapshotView {
    /// Returns `None` when idle or when no room/peers/samples are present (never interprets 0 as live 0 ms).
    pub fn local_game_p99_ms(&self) -> Option<u32> {
        if self.room_name.is_none() && self.peers.is_empty() && self.game_p99_ms == 0 {
            None
        } else {
            Some(self.game_p99_ms)
        }
    }

    pub fn to_readonly_summary(&self) -> ReadOnlySummary {
        let first_peer = self.peers.first();
        ReadOnlySummary {
            sequence: self.sequence,
            room_name: self.room_name.clone(),
            peer_count: self.peers.len() as u64,
            game_p99_ms: self.game_p99_ms,
            tx_bytes_per_sec: self.tx_bytes_per_sec,
            first_peer_id: first_peer.map(|p| p.peer_hex.clone()),
            first_path_id: first_peer.map(|p| p.path_id),
            first_transfer_id: self.transfers.first().map(|t| t.transfer_id),
        }
    }

    /// Exact schema parity with `tests/snapshot.json` (all `u64` as decimal strings).
    #[cfg(test)]
    pub fn to_summary_json(&self) -> Value {
        let peer = self.peers.first();
        json!({
            "sequence": self.sequence.to_string(),
            "room_name": self.room_name,
            "peer_count": self.peers.len(),
            "transfer_count": self.transfers.len(),
            "tx_bytes_per_sec": self.tx_bytes_per_sec.to_string(),
            "game_p99_ms": self.game_p99_ms,
            "first_peer_id": peer.map(|p| p.peer_hex.as_str()),
            "first_path_id": peer.map(|p| p.path_id.to_string()),
            "first_transfer_id": self.transfers.first().map(|t| t.transfer_id.to_string()),
        })
    }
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

fn map_path_kind(raw: i32) -> Result<PathKind, &'static str> {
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

#[cfg(any(target_os = "linux", windows))]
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

/// Strictly validates frame size (<=256 KiB) before decoding a canonical C7 response envelope.
#[cfg(test)]
pub fn decode_snapshot_response_frame(frame: &[u8]) -> Result<(u64, SnapshotView), &'static str> {
    if frame.is_empty() || frame.len() > MAX_RESPONSE_LEN {
        return Err("C7 response frame exceeds 256 KiB limit");
    }
    let (req_id, body) = Envelope::decode_response(frame).map_err(|_| "invalid C7 response")?;
    let Body::Snapshot(snap) = body else {
        return Err("expected Snapshot body");
    };
    Ok((req_id, from_proto_snapshot(&snap)?))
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
    pub hz: u32,
    pub last_seq: u64,
    pub last_canonical_bytes: Vec<u8>,
    pub unacked_seq: Option<u64>,
}

impl TelemetryTracker {
    pub fn new(generation: u64) -> Self {
        Self {
            connection_generation: generation,
            ..Self::default()
        }
    }

    pub fn start_subscription(&mut self, sub_id: u64, hz: u32) {
        self.active_sub_id = Some(sub_id);
        self.hz = hz;
        self.unacked_seq = None;
    }

    pub fn unsubscribe(&mut self) {
        self.active_sub_id = None;
        self.hz = 0;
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

    pub fn reset_for_generation(&mut self, generation: u64) {
        self.connection_generation = generation;
        self.active_sub_id = None;
        self.hz = 0;
        self.last_seq = 0;
        self.last_canonical_bytes.clear();
        self.unacked_seq = None;
    }

    pub fn handle_push(
        &mut self,
        generation: u64,
        sub_id: u64,
        proto: &ProtoSnapshot,
    ) -> TelemetryDisposition {
        if generation != self.connection_generation {
            return TelemetryDisposition::DiscardStale;
        }
        if self.active_sub_id != Some(sub_id) {
            return TelemetryDisposition::DisconnectProtocolError("unexpected subscription ID");
        }
        if proto.sequence == 0 {
            return TelemetryDisposition::DisconnectProtocolError("zero telemetry sequence");
        }
        if from_proto_snapshot(proto).is_err() {
            return TelemetryDisposition::DisconnectProtocolError("invalid telemetry snapshot");
        }
        let encoded = proto.encode_to_vec();
        if proto.sequence > self.last_seq {
            if self.unacked_seq.is_some() {
                return TelemetryDisposition::DisconnectProtocolError(
                    "multiple unacked telemetry sequences",
                );
            }
            self.last_seq = proto.sequence;
            self.last_canonical_bytes = encoded;
            self.unacked_seq = Some(proto.sequence);
            TelemetryDisposition::AcceptAndAck(proto.sequence)
        } else if proto.sequence == self.last_seq {
            if encoded == self.last_canonical_bytes {
                // Exact duplicate push: never re-merge, only retry original Ack.
                TelemetryDisposition::RetryAckOnly(proto.sequence)
            } else {
                TelemetryDisposition::DisconnectProtocolError("conflicting duplicate sequence")
            }
        } else {
            TelemetryDisposition::DisconnectProtocolError("telemetry sequence regression")
        }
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

impl Default for LatestSnapshotSlot {
    fn default() -> Self {
        Self::new()
    }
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

    pub fn publish_without_wake(&self, generation: u64, snapshot: SnapshotView) -> bool {
        if let Ok(mut inner) = self.inner.lock() {
            inner.value = Some((generation, snapshot));
            let was_pending = inner.pending;
            inner.pending = true;
            !was_pending
        } else {
            false
        }
    }

    pub fn publish(&self, generation: u64, snapshot: SnapshotView) {
        if self.publish_without_wake(generation, snapshot) {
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

    pub fn clear(&self) {
        if let Ok(mut inner) = self.inner.lock() {
            inner.pending = false;
            inner.value = None;
        }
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
    pub generation: u64,
    pub request_id: u64,
    pub ok: bool,
    pub error: Option<String>,
}

/// Separate bounded reply queue so telemetry pushes can never overwrite command responses.
pub struct CommandReplyQueue {
    tx: mpsc::Sender<CommandReply>,
    rx: mpsc::Receiver<CommandReply>,
}

impl Default for CommandReplyQueue {
    fn default() -> Self {
        Self::new(COMMAND_REPLY_QUEUE_CAP)
    }
}

impl CommandReplyQueue {
    pub fn new(capacity: usize) -> Self {
        let (tx, rx) = mpsc::channel(capacity.max(1));
        Self { tx, rx }
    }

    #[cfg(test)]
    pub fn try_enqueue(&self, reply: CommandReply) -> Result<(), &'static str> {
        self.tx
            .try_send(reply)
            .map_err(|_| "command reply queue full")
    }

    pub fn try_recv(&mut self) -> Option<CommandReply> {
        self.rx.try_recv().ok()
    }

    #[cfg(test)]
    pub fn has_capacity(&self) -> bool {
        self.tx.capacity() > 0
    }

    #[cfg(any(target_os = "linux", windows))]
    pub(crate) fn sender(&self) -> mpsc::Sender<CommandReply> {
        self.tx.clone()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectedState {
    pub daemon_pid: Option<u64>,
    pub generation: u64,
    pub capabilities: Capabilities,
    pub identity_hash: Option<[u8; 32]>,
    pub stale: bool,
    pub hidden: bool,
    pub in_flight_op: Option<u64>,
    pub policy_revision: Option<u64>,
    pub confirmed_snapshot: Option<SnapshotView>,
    pub last_error: Option<String>,
    pub telemetry: TelemetryTracker,
}

impl ConnectedState {
    pub fn new(
        daemon_pid: Option<u64>,
        generation: u64,
        capabilities: Capabilities,
        identity_hash: Option<[u8; 32]>,
        initial: SnapshotView,
    ) -> Self {
        Self {
            daemon_pid,
            generation,
            capabilities,
            identity_hash,
            stale: false,
            hidden: false,
            in_flight_op: None,
            policy_revision: None,
            confirmed_snapshot: Some(initial),
            last_error: None,
            telemetry: TelemetryTracker::new(generation),
        }
    }

    pub fn writes_allowed(&self) -> bool {
        !self.stale && !self.hidden && self.in_flight_op.is_none()
    }

    pub fn can_create_room(&self) -> bool {
        self.writes_allowed()
            && self.capabilities.rooms
            && self
                .confirmed_snapshot
                .as_ref()
                .is_some_and(|s| s.room_name.is_none())
    }

    pub fn can_set_policy(&self) -> bool {
        self.writes_allowed() && self.capabilities.policy_cas && self.policy_revision.is_some()
    }

    #[cfg(test)]
    pub fn apply_snapshot_frame(
        &mut self,
        generation: u64,
        frame: &[u8],
    ) -> Result<(), &'static str> {
        if generation != self.generation {
            return Err("stale connection generation");
        }
        match decode_snapshot_response_frame(frame) {
            Ok((_req_id, view)) => {
                self.confirmed_snapshot = Some(view);
                self.stale = false;
                self.last_error = None;
                Ok(())
            }
            Err(err) => {
                // Keep last trusted snapshot marked stale on oversize or corrupt frame.
                self.stale = true;
                self.last_error = Some(err.to_owned());
                Err(err)
            }
        }
    }

    pub fn mark_disconnected(&mut self, reason: impl Into<String>) {
        self.stale = true;
        self.in_flight_op = None;
        self.generation = self.generation.saturating_add(1);
        self.telemetry.reset_for_generation(self.generation);
        self.last_error = Some(reason.into());
    }

    #[cfg(test)]
    pub fn set_hidden(&mut self, hidden: bool) {
        if hidden {
            self.hidden = true;
            self.generation = self.generation.saturating_add(1);
            self.telemetry.reset_for_generation(self.generation);
        } else {
            self.hidden = false;
            // Require a full GetSnapshot refresh before re-subscribing.
            self.stale = true;
        }
    }

    /// Fail closed: returns `true` only when an expected identity is pinned and matches.
    #[cfg(test)]
    pub fn verify_identity(&self, incoming: [u8; 32]) -> bool {
        self.identity_hash == Some(incoming)
    }

    /// Preferred subscription rate: 2 Hz during active tasks or interaction, 1 Hz while visible idle.
    #[cfg(test)]
    pub fn desired_telemetry_hz(&self, active_interaction: bool) -> Option<u32> {
        if self.hidden || self.stale || !self.capabilities.telemetry {
            return None;
        }
        let has_active_task = self.confirmed_snapshot.as_ref().is_some_and(|s| {
            s.transfers
                .iter()
                .any(|t| matches!(t.state, TransferState::Active | TransferState::Offered))
        });
        if active_interaction || has_active_task {
            Some(2)
        } else {
            Some(1)
        }
    }
}

struct ResetInFlight(Arc<AtomicBool>);

impl Drop for ResetInFlight {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

#[cfg(any(target_os = "linux", windows))]
type RefreshWaker = Arc<dyn Fn() + Send + Sync>;

#[cfg(any(target_os = "linux", windows))]
#[derive(Default)]
pub(crate) struct FenceState {
    epoch: u64,
    error: Option<(u64, String)>,
    pending_refresh: Option<(u64, Option<RefreshWaker>)>,
}

/// Startup-pinned read-only C7 driver retaining ONE `SnapshotClient` (never re-pins from raw PID)
/// and running IPC I/O off the UI thread with single-slot coalesced handoff and mutex-serialized epoch fencing.
/// Lock order is strictly `fence` -> `slot.inner`; wakers are always invoked after unlocking.
#[cfg(any(target_os = "linux", windows))]
pub struct PinnedReadonlyDriver {
    client: Arc<ara_client::ipc::SnapshotClient>,
    in_flight: Arc<AtomicBool>,
    fence: Arc<Mutex<FenceState>>,
    slot: Arc<LatestSnapshotSlot>,
}

#[cfg(any(target_os = "linux", windows))]
impl PinnedReadonlyDriver {
    pub fn pin(daemon_pid: u64) -> Result<Self, String> {
        #[cfg(target_os = "linux")]
        let client = {
            let pid =
                i32::try_from(daemon_pid).map_err(|_| "Daemon PID out of range".to_owned())?;
            ara_client::ipc::SnapshotClient::pin(pid).map_err(|e| format!("C7 pin failed: {e}"))?
        };
        #[cfg(windows)]
        let client = {
            let pid =
                u32::try_from(daemon_pid).map_err(|_| "Daemon PID out of range".to_owned())?;
            ara_client::ipc::SnapshotClient::pin(pid).map_err(|e| format!("C7 pin failed: {e}"))?
        };
        Ok(Self {
            client: Arc::new(client),
            in_flight: Arc::new(AtomicBool::new(false)),
            fence: Arc::new(Mutex::new(FenceState::default())),
            slot: Arc::new(LatestSnapshotSlot::new()),
        })
    }

    /// Fence any in-flight refresh so late completions cannot be published or polled after disconnect/demo.
    pub fn cancel_pending(&self) {
        if let Ok(mut state) = self.fence.lock() {
            state.epoch = state.epoch.wrapping_add(1);
            state.error = None;
            state.pending_refresh = None;
            self.slot.clear();
        }
    }

    #[cfg(test)]
    pub(crate) fn current_epoch(&self) -> u64 {
        self.fence.lock().map(|s| s.epoch).unwrap_or(0)
    }

    #[cfg(test)]
    pub(crate) fn bump_fence(fence: &Mutex<FenceState>, slot: &LatestSnapshotSlot) {
        if let Ok(mut state) = fence.lock() {
            state.epoch = state.epoch.wrapping_add(1);
            state.error = None;
            state.pending_refresh = None;
            slot.clear();
        }
    }

    /// Publish an outcome only if `req_epoch` matches the live epoch while holding `fence`.
    /// Invokes any waker strictly after releasing all locks.
    pub(crate) fn finish_if_current(
        fence: &Mutex<FenceState>,
        req_epoch: u64,
        slot: &LatestSnapshotSlot,
        outcome: Result<SnapshotView, String>,
        waker: Option<Arc<dyn Fn() + Send + Sync>>,
    ) {
        let should_wake = {
            let Ok(mut state) = fence.lock() else {
                return;
            };
            if state.epoch != req_epoch {
                return;
            }
            match outcome {
                Ok(view) => {
                    state.error = None;
                    slot.publish_without_wake(req_epoch, view)
                }
                Err(err) => {
                    state.error = Some((req_epoch, err));
                    true
                }
            }
        };
        if should_wake {
            if let Some(wake) = waker {
                wake();
            } else {
                slot.wake_saved();
            }
        }
    }

    /// Poll a result only if its recorded epoch matches the live fence epoch.
    pub(crate) fn poll_if_current(
        fence: &Mutex<FenceState>,
        slot: &LatestSnapshotSlot,
    ) -> Option<Result<SnapshotView, String>> {
        let Ok(mut state) = fence.lock() else {
            return None;
        };
        let live = state.epoch;
        if let Some((gen_epoch, view)) = slot.take_latest()
            && gen_epoch == live
        {
            return Some(Ok(view));
        }
        if let Some((err_epoch, err)) = state.error.take()
            && err_epoch == live
        {
            return Some(Err(err));
        }
        None
    }

    /// Trigger at most one concurrent background `GetSnapshot` using the startup-pinned handle.
    /// If a prior cancelled worker is still unwinding, record one pending refresh to run immediately
    /// on the live epoch when that single worker finishes (strictly <= 1 OS thread).
    pub fn trigger_refresh(&self, waker: Option<Arc<dyn Fn() + Send + Sync>>) {
        if let Some(w) = &waker {
            self.slot.set_waker(w.clone());
        }
        let req_epoch = match self.fence.lock() {
            Ok(mut state) => {
                if self
                    .in_flight
                    .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                    .is_err()
                {
                    state.pending_refresh = Some((state.epoch, waker));
                    return;
                }
                state.pending_refresh = None;
                state.epoch
            }
            Err(_) => return,
        };
        let client = self.client.clone();
        let in_flight = self.in_flight.clone();
        let fence = self.fence.clone();
        let slot = self.slot.clone();
        let worker_waker = waker.clone();
        let spawn_res = std::thread::Builder::new()
            .name("ara-desktop-ro-refresh".to_owned())
            .spawn(move || {
                // Guarantee `in_flight` clears even if the worker panics.
                let _reset = ResetInFlight(in_flight);
                let Ok(rt) = tokio::runtime::Builder::new_current_thread()
                    .enable_io()
                    .enable_time()
                    .build()
                else {
                    Self::finish_if_current(
                        &fence,
                        req_epoch,
                        &slot,
                        Err("IPC runtime init failed".to_owned()),
                        worker_waker,
                    );
                    return;
                };
                let mut cur_epoch = req_epoch;
                let mut cur_waker = worker_waker;
                loop {
                    let outcome = rt
                        .block_on(client.snapshot())
                        .map_err(|e| format!("C7 snapshot failed: {e}"))
                        .and_then(|proto| from_proto_snapshot(&proto).map_err(str::to_owned));
                    Self::finish_if_current(&fence, cur_epoch, &slot, outcome, cur_waker);
                    let next = match fence.lock() {
                        Ok(mut s) => match s.pending_refresh.take() {
                            Some(item) => Some(item),
                            None => {
                                // Clear `in_flight` while holding `fence` so no refresh
                                // queued between unlock and thread exit can be lost.
                                _reset.0.store(false, Ordering::Release);
                                None
                            }
                        },
                        Err(_) => {
                            _reset.0.store(false, Ordering::Release);
                            None
                        }
                    };
                    match next {
                        Some((epoch, w)) => {
                            cur_epoch = epoch;
                            cur_waker = w;
                        }
                        None => break,
                    }
                }
            });
        if let Err(err) = spawn_res {
            Self::finish_if_current(
                &self.fence,
                req_epoch,
                &self.slot,
                Err(format!("failed to spawn C7 refresh thread: {err}")),
                waker,
            );
            self.in_flight.store(false, Ordering::Release);
        }
    }

    pub fn poll_result(&self) -> Option<Result<SnapshotView, String>> {
        Self::poll_if_current(&self.fence, &self.slot)
    }
}

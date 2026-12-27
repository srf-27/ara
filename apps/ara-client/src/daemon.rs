//! Production local `ara-client daemon` hosting `C7Service` (v1 + v2) over
//! authenticated per-user local IPC (Linux `0600` Unix socket / Windows DACL Named Pipe).
//!
//! Zero mock peers, zero fabricated latencies, and strict fail-closed semantics:
//! - Persisted `PolicyRevisionStore`, `RequestRangeAllocator`, and `WriteDedupeTable`
//!   live under a private `state_dir`.
//! - Room codes are generated with OS CSPRNG, never logged, and never persisted to disk.
//! - `RepairNetwork` checks any persisted `IntentJournal` (or an attached `ResourceCoordinator`
//!   hook when a live TUN is bound) without silently mutating host routes when unprivileged.
//! - `ExportDiagnostics` writes an allowlisted redacted artifact bound to a single-use grant.

use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque},
    hash::{Hash, Hasher},
    io::{self, Write},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex as StdMutex, RwLock, Weak,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use ara_core::{
    fragment::{ReassemblyTable, SequenceWindow, encode_overlay},
    redundancy::{
        ClockMapping, CopyRequest, REDUNDANCY_MAX_FLOWS_PER_PEER, REDUNDANCY_MAX_PAYLOAD_BYTES,
        RedundancyBudgetGate, RedundancyController, RedundancyGoal,
    },
    scheduler::{
        P1_MAX_LOCAL_DWELL, PeerDrrScheduler, ROUND_MAX_ATTEMPTS, ROUND_MAX_BYTES,
        ROUND_MAX_DURATION, ScheduledItem, SendAttemptOutcome,
    },
};
use ara_identity::fill_secure_random;
use ara_platform::coordinator::{IntentJournal, IntentState};
use ara_proto::{
    ErrorCode, FlowId, IpPacket, PeerId, SessionId, TrafficClass,
    ipc::{
        Body, Command, MAX_RESPONSE_LEN, Mode, PathKind, PeerStatus, Policy, Snapshot,
        TransferState, TransferStatus,
        v2::{BodyV2, CommandV2},
    },
    mux::{ALPN_FILE, ALPN_PEER_QB, SplitEndpoint, SplitOpenHeader, SplitOpenReply},
};
use ara_proxy::{
    TcpDisposition, TcpSplitIngress,
    split::{FlowScope, ProductionTcpSplitIngress, SplitAccessPolicy, SplitPolicyWindow},
};
use ara_transfer::multistream::MultistreamHandle;
use ara_transport::{BoundQuinnSession, PeerAllowlist, PeerQuinnEndpoint, quinn_mesh_configs};
use bytes::{Bytes, BytesMut};
use etherparse::{IpNumber, Ipv4Slice, Ipv6Slice, TcpSlice, UdpSlice};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    sync::{Mutex, Semaphore, mpsc, watch},
    time::timeout,
};

use crate::{
    control_client::{ActiveRoomMeshContext, ControlBridge, ControlEndpoint, PollOutcome},
    daemon_transfer::{
        DaemonTransferCoordinator, DaemonTransferEvent, TRANSFER_EVENT_QUEUE_CAP,
        ping_bound_session,
    },
    ipc::{
        C7Backend, C7IncomingFrame, C7Service, CachedWriteOutcome, ConnectionState, FileGrantStore,
        MAX_WRITE_ENTRIES, PolicyRevisionStore, RedeemedGrant, RequestRangeAllocator,
        SanitizedDiagnostics, ServiceCapabilities, WriteDedupeTable, encode_c7_response,
        encode_c7_v2_response,
        grants::current_user_id_hash,
        read_c7_frame_buffered,
        service::{C7_IO_TIMEOUT, ensure_private_dir},
        write_c7_frame,
    },
    peer_tun::{OptionalTunBridge, TunStatus, parse_ip_endpoints},
    relay_socket::{
        RelayAllocationLease, RelayMuxUdpSocket, discover_local_lan_ips_for,
        is_synthetic_relay_addr, is_tcp_bridge_synth_addr,
    },
};

pub const MAX_DAEMON_PEERS: usize = 1024;
pub const MAX_DAEMON_TRANSFERS: usize = 64;

#[derive(Debug, Clone)]
pub enum IpcEndpoint {
    DefaultUser,
    #[cfg(target_os = "linux")]
    UnixSocket(PathBuf),
    #[cfg(windows)]
    NamedPipe(String),
}

#[derive(Debug, Clone)]
pub struct DaemonConfig {
    pub state_dir: PathBuf,
    pub ipc_endpoint: IpcEndpoint,
    pub allowed_client_pid: Option<u32>,
    pub parent_pid: Option<u32>,
    pub signal_ready: bool,
    pub control_url: Option<String>,
    pub authority_peer_id: Option<PeerId>,
    pub display_name: String,
    pub listen_port: u16,
    pub auth_key: Option<ara_proto::passkey::PasskeyToken>,
    pub relay_addr: Option<SocketAddr>,
    pub tcp_bridge_addr: Option<SocketAddr>,
    pub public_addr: Option<SocketAddr>,
    pub enable_tun: bool,
    pub force_relay: bool,
    pub force_tcp_relay: bool,
    pub initial_create_room: Option<String>,
    pub initial_join_room_code: Option<String>,
    pub auto_update: bool,
    pub update_check_interval_secs: u64,
}

struct SendAttempt {
    wire_id: u64,
    number: u64,
    network: [u8; 16],
    digest: [u8; 32],
}

pub struct DaemonTransfer {
    send_attempt: Option<SendAttempt>,
    pub status: TransferStatus,
    pub handle: Option<MultistreamHandle>,
    pub grant: Option<RedeemedGrant>,
}

pub type RepairHook = Box<dyn FnMut() -> Result<(), ErrorCode> + Send>;
pub type PolicyApplyHook = Arc<dyn Fn(&Policy) -> Policy + Send + Sync>;

/// Compute the honest effective policy actually enforced by the live TUN data plane.
pub fn compute_effective_policy(
    preferred: &Policy,
    tun_active: bool,
    has_standby_path: bool,
    redundancy_breaker_tripped: bool,
) -> Policy {
    let mode = Mode::try_from(preferred.mode).unwrap_or(Mode::Auto);
    let tcp_split = tun_active && preferred.tcp_split && mode != Mode::LowLatency;
    let redundancy = tun_active
        && preferred.redundancy
        && mode != Mode::Throughput
        && has_standby_path
        && !redundancy_breaker_tripped;
    Policy {
        mode: mode as i32,
        tcp_split,
        redundancy,
        file_bytes_per_sec: preferred.file_bytes_per_sec,
        disable_offload: tun_active && preferred.disable_offload,
    }
}

fn redundancy_goal_for_policy(policy: &Policy) -> RedundancyGoal {
    if !policy.redundancy {
        return RedundancyGoal::Disabled;
    }
    match Mode::try_from(policy.mode).unwrap_or(Mode::Auto) {
        Mode::Auto => RedundancyGoal::AutoFinalDelivery,
        Mode::LowLatency => RedundancyGoal::LowLatencyOnTime,
        Mode::Throughput => RedundancyGoal::Disabled,
    }
}

pub fn default_policy() -> Policy {
    Policy {
        mode: Mode::Auto as i32,
        tcp_split: true,
        redundancy: true,
        file_bytes_per_sec: 0,
        disable_offload: false,
    }
}

/// Real per-user daemon backend owning persisted state directories, room state,
/// active peer registrations, bounded C6 v2 transfer handles, and diagnostics export.
pub struct DaemonBackend {
    principal: [u8; 32],
    state_dir: PathBuf,
    diagnostics_dir: PathBuf,
    journal_path: PathBuf,
    sequence: u64,
    room_name: Option<String>,
    room_code: Option<String>,
    preferred_policy: Policy,
    effective_policy: Policy,
    peers: BTreeMap<[u8; 32], PeerStatus>,
    transfers: BTreeMap<u64, DaemonTransfer>,
    next_transfer_id: u64,
    tx_bytes_per_sec: u64,
    game_p99_ms: u32,
    policy_rate_limit: Arc<AtomicU64>,
    policy_hook: Option<PolicyApplyHook>,
    repair_hook: Option<RepairHook>,
    transfer_tx: Option<mpsc::Sender<DaemonTransferEvent>>,
}

impl DaemonBackend {
    pub fn new(principal: [u8; 32], state_dir: PathBuf, initial_policy: Policy) -> Self {
        Self::new_with_policies(principal, state_dir, initial_policy.clone(), initial_policy)
    }

    pub fn new_with_policies(
        principal: [u8; 32],
        state_dir: PathBuf,
        preferred_policy: Policy,
        effective_policy: Policy,
    ) -> Self {
        let diagnostics_dir = state_dir.join("diagnostics");
        let journal_path = state_dir.join("platform").join("intent.journal");
        let initial_rate = preferred_policy.file_bytes_per_sec;
        Self {
            principal,
            state_dir,
            diagnostics_dir,
            journal_path,
            sequence: 1,
            room_name: None,
            room_code: None,
            preferred_policy,
            effective_policy,
            peers: BTreeMap::new(),
            transfers: BTreeMap::new(),
            next_transfer_id: crate::daemon_transfer::fresh_wire_transfer_id().unwrap_or(1),
            tx_bytes_per_sec: 0,
            game_p99_ms: 0,
            policy_rate_limit: Arc::new(AtomicU64::new(initial_rate)),
            policy_hook: None,
            repair_hook: None,
            transfer_tx: None,
        }
    }

    pub fn attach_policy_hook(&mut self, hook: PolicyApplyHook) {
        let effective = hook(&self.preferred_policy);
        self.policy_hook = Some(hook);
        if self.effective_policy != effective {
            self.effective_policy = effective;
            self.bump_seq();
        }
    }

    pub fn sync_effective_policy(&mut self, effective: Policy) {
        if self.effective_policy != effective {
            self.effective_policy = effective;
            self.bump_seq();
        }
    }

    pub fn rate_limit_handle(&self) -> Arc<AtomicU64> {
        self.policy_rate_limit.clone()
    }

    pub fn set_transfer_paused(&mut self, transfer_id: u64, paused: bool) {
        let Some(entry) = self.transfers.get_mut(&transfer_id) else {
            return;
        };
        let cur = TransferState::try_from(entry.status.state).unwrap_or(TransferState::Failed);
        let next = if paused && cur == TransferState::Active {
            TransferState::Paused
        } else if !paused && cur == TransferState::Paused {
            TransferState::Active
        } else {
            return;
        };
        entry.status.state = next as i32;
        if paused {
            entry.status.bytes_per_sec = 0;
        }
        self.bump_seq();
    }

    pub fn attach_transfer_events(&mut self, tx: mpsc::Sender<DaemonTransferEvent>) {
        self.transfer_tx = Some(tx);
    }

    fn cancel_all_transfers(&mut self) {
        let mut changed = false;
        for (&tid, entry) in self.transfers.iter_mut() {
            entry.send_attempt = None;
            entry.grant = None;
            let state =
                TransferState::try_from(entry.status.state).unwrap_or(TransferState::Failed);
            if matches!(
                state,
                TransferState::Offered
                    | TransferState::Queued
                    | TransferState::Active
                    | TransferState::Paused
            ) {
                if let Some(handle) = entry.handle.take() {
                    let _ = handle.try_cancel();
                }
                entry.grant = None;
                if entry.status.incoming
                    && state == TransferState::Offered
                    && let Some(tx) = &self.transfer_tx
                {
                    let _ = tx.try_send(DaemonTransferEvent::DeclineIncoming { transfer_id: tid });
                }
                entry.status.state = TransferState::Cancelled as i32;
                entry.status.bytes_per_sec = 0;
                changed = true;
            }
        }
        if changed {
            self.bump_seq();
        }
    }

    pub(crate) fn begin_send_attempt(
        &mut self,
        id: u64,
        network: [u8; 16],
        digest: [u8; 32],
    ) -> Result<(u64, u64), ErrorCode> {
        let entry = self.transfers.get_mut(&id).ok_or(ErrorCode::NotFound)?;
        if entry.status.incoming || entry.status.state != TransferState::Offered as i32 {
            return Err(ErrorCode::InvalidFrame);
        }
        let attempt = match &mut entry.send_attempt {
            Some(old) => {
                if old.network != network || old.digest != digest {
                    return Err(ErrorCode::Forbidden);
                }
                old.number = old.number.checked_add(1).ok_or(ErrorCode::InvalidLength)?;
                old
            }
            None => entry.send_attempt.insert(SendAttempt {
                wire_id: crate::daemon_transfer::fresh_wire_transfer_id()?,
                number: 1,
                network,
                digest,
            }),
        };
        let result = (attempt.wire_id, attempt.number);
        self.mark_transfer_active_if_offered(id);
        Ok(result)
    }

    /// Transition an `Offered` transfer to `Active` only if not already cancelled/finished.
    pub fn mark_transfer_active_if_offered(&mut self, transfer_id: u64) -> bool {
        let Some(entry) = self.transfers.get_mut(&transfer_id) else {
            return false;
        };
        if !matches!(
            TransferState::try_from(entry.status.state),
            Ok(TransferState::Offered | TransferState::Queued)
        ) {
            return false;
        }
        entry.status.state = TransferState::Active as i32;
        self.bump_seq();
        true
    }

    /// Update transfer progress while `Active`, skipping no-op `sequence` bumps.
    pub fn update_transfer_bytes_only(
        &mut self,
        transfer_id: u64,
        persisted: u64,
        bytes_per_sec: u64,
    ) {
        let Some(entry) = self.transfers.get_mut(&transfer_id) else {
            return;
        };
        if TransferState::try_from(entry.status.state) != Ok(TransferState::Active) {
            return;
        }
        let clamped = persisted.min(entry.status.size);
        if entry.status.persisted == clamped && entry.status.bytes_per_sec == bytes_per_sec {
            return;
        }
        entry.status.persisted = clamped;
        entry.status.bytes_per_sec = bytes_per_sec;
        self.bump_seq();
    }

    /// Finalize a transfer once its worker exits, preserving explicit `Cancelled` state.
    pub fn finish_transfer(&mut self, transfer_id: u64, persisted: u64, terminal: TransferState) {
        let Some(entry) = self.transfers.get_mut(&transfer_id) else {
            return;
        };
        entry.handle = None;
        if terminal != TransferState::Failed || entry.status.incoming {
            entry.grant = None;
            entry.send_attempt = None;
        }
        entry.status.bytes_per_sec = 0;
        let current = TransferState::try_from(entry.status.state).unwrap_or(TransferState::Failed);
        if matches!(
            current,
            TransferState::Complete
                | TransferState::Cancelled
                | TransferState::Expired
                | TransferState::Declined
                | TransferState::Failed
        ) {
            return;
        }
        // All chunk ACKs can arrive before the receiver fails to publish the destination.
        entry.status.persisted =
            if terminal == TransferState::Failed && persisted >= entry.status.size {
                0
            } else {
                persisted.min(entry.status.size)
            };
        entry.status.state = terminal as i32;
        self.bump_seq();
    }

    pub fn state_dir(&self) -> &Path {
        &self.state_dir
    }

    pub fn principal(&self) -> [u8; 32] {
        self.principal
    }

    pub fn attach_repair_hook(&mut self, hook: RepairHook) {
        self.repair_hook = Some(hook);
    }

    fn bump_seq(&mut self) {
        self.sequence = self.sequence.saturating_add(1).max(1);
    }

    /// Register or refresh a real authenticated peer's telemetry row (bounded at 1,024 peers).
    pub fn upsert_peer(&mut self, peer_id: PeerId, status: PeerStatus) -> Result<(), ErrorCode> {
        if status.peer_id.as_ref() != peer_id.0.as_slice()
            || ara_proto::ipc::PathKind::try_from(status.path).is_err()
            || status.loss_ppm > 1_000_000
        {
            return Err(ErrorCode::InvalidFrame);
        }
        if !self.peers.contains_key(&peer_id.0) && self.peers.len() >= MAX_DAEMON_PEERS {
            return Err(ErrorCode::Busy);
        }
        self.peers.insert(peer_id.0, status);
        self.bump_seq();
        Ok(())
    }

    /// Update telemetry only for an already-present room peer, skipping no-op sequence bumps.
    pub fn update_existing_peer_telemetry(
        &mut self,
        peer_id: PeerId,
        status: PeerStatus,
    ) -> Result<bool, ErrorCode> {
        if status.peer_id.as_ref() != peer_id.0.as_slice()
            || ara_proto::ipc::PathKind::try_from(status.path).is_err()
            || status.loss_ppm > 1_000_000
        {
            return Err(ErrorCode::InvalidFrame);
        }
        let Some(existing) = self.peers.get_mut(&peer_id.0) else {
            return Ok(false);
        };
        if *existing == status {
            return Ok(false);
        }
        *existing = status;
        self.bump_seq();
        Ok(true)
    }

    pub fn remove_peer(&mut self, peer_id: &PeerId) {
        if self.peers.remove(&peer_id.0).is_some() {
            self.bump_seq();
        }
    }

    fn has_terminal_transfer(&self) -> bool {
        self.transfers.values().any(|entry| {
            matches!(
                TransferState::try_from(entry.status.state),
                Ok(TransferState::Complete
                    | TransferState::Cancelled
                    | TransferState::Expired
                    | TransferState::Declined
                    | TransferState::Failed)
            )
        })
    }

    fn prune_terminal_transfer_if_full(&mut self) {
        if self.transfers.len() < MAX_DAEMON_TRANSFERS {
            return;
        }
        let evict = self.transfers.iter().find_map(|(&id, entry)| {
            let state = TransferState::try_from(entry.status.state).ok()?;
            if matches!(
                state,
                TransferState::Complete
                    | TransferState::Cancelled
                    | TransferState::Expired
                    | TransferState::Declined
                    | TransferState::Failed
            ) {
                Some(id)
            } else {
                None
            }
        });
        if let Some(id) = evict {
            self.transfers.remove(&id);
        }
    }

    /// Install a verified control-plane room and reconcile remote peers (honest `Offline` default).
    pub fn set_verified_room(
        &mut self,
        room_name: String,
        room_code: Option<String>,
        peers: Vec<PeerId>,
    ) -> Result<(), ErrorCode> {
        if peers.len() > MAX_DAEMON_PEERS {
            return Err(ErrorCode::Busy);
        }
        if self.room_name.is_some() {
            self.cancel_all_transfers();
        }
        let next_set: BTreeSet<[u8; 32]> = peers.into_iter().map(|p| p.0).collect();
        // Start newly entered/switched rooms from honest Offline state (never leak prior-room RTT).
        let mut next_peers = BTreeMap::new();
        for id in next_set {
            next_peers.insert(
                id,
                PeerStatus {
                    peer_id: Bytes::copy_from_slice(&id),
                    path_id: 0,
                    path: PathKind::Offline as i32,
                    rtt_ms: 0,
                    jitter_ms: 0,
                    loss_ppm: 0,
                },
            );
        }
        let changed = self.room_name.as_deref() != Some(room_name.as_str())
            || self.room_code != room_code
            || self.peers.len() != next_peers.len()
            || !self.peers.keys().eq(next_peers.keys());
        self.room_name = Some(room_name);
        self.room_code = room_code;
        self.peers = next_peers;
        if changed {
            self.bump_seq();
        }
        Ok(())
    }

    /// Reconcile peers from a verified periodic snapshot poll without bumping `sequence` on no-op.
    pub fn apply_verified_peers(
        &mut self,
        room_name: &str,
        peers: Vec<PeerId>,
    ) -> Result<(), ErrorCode> {
        if self.room_name.as_deref() != Some(room_name) {
            return Ok(());
        }
        if peers.len() > MAX_DAEMON_PEERS {
            return Err(ErrorCode::Busy);
        }
        let next_set: BTreeSet<[u8; 32]> = peers.into_iter().map(|p| p.0).collect();
        let unchanged = self.peers.len() == next_set.len() && self.peers.keys().eq(next_set.iter());
        if unchanged {
            return Ok(());
        }
        let mut next_peers = BTreeMap::new();
        for id in next_set {
            let status = self.peers.get(&id).cloned().unwrap_or(PeerStatus {
                peer_id: Bytes::copy_from_slice(&id),
                path_id: 0,
                path: PathKind::Offline as i32,
                rtt_ms: 0,
                jitter_ms: 0,
                loss_ppm: 0,
            });
            next_peers.insert(id, status);
        }
        self.peers = next_peers;
        self.bump_seq();
        Ok(())
    }

    /// Clear room and peer state locally (used by `LeaveRoom`, revocation, and snapshot expiry).
    pub fn clear_room(&mut self) {
        self.cancel_all_transfers();
        if self.room_name.is_some() || self.room_code.is_some() || !self.peers.is_empty() {
            self.room_name = None;
            self.room_code = None;
            self.peers.clear();
            self.bump_seq();
        }
    }

    pub fn set_metrics(&mut self, tx_bytes_per_sec: u64, game_p99_ms: u32) {
        if self.tx_bytes_per_sec == tx_bytes_per_sec && self.game_p99_ms == game_p99_ms {
            return;
        }
        self.tx_bytes_per_sec = tx_bytes_per_sec;
        self.game_p99_ms = game_p99_ms;
        self.bump_seq();
    }

    pub fn active_transfer_bytes_per_sec(&self) -> u64 {
        self.transfers
            .values()
            .filter(|t| t.status.state == TransferState::Active as i32)
            .fold(0u64, |acc, t| acc.saturating_add(t.status.bytes_per_sec))
    }

    /// Register a real C6 v2 file transfer backed by a live `MultistreamHandle`.
    pub fn register_transfer(
        &mut self,
        mut status: TransferStatus,
        handle: Option<MultistreamHandle>,
        grant: Option<RedeemedGrant>,
    ) -> Result<u64, ErrorCode> {
        if status.peer_id.len() != 32
            || status.persisted > status.size
            || TransferState::try_from(status.state).is_err()
        {
            return Err(ErrorCode::InvalidFrame);
        }
        if status.transfer_id != 0 && self.transfers.contains_key(&status.transfer_id) {
            return Err(ErrorCode::Replay);
        }
        self.prune_terminal_transfer_if_full();
        if self.transfers.len() >= MAX_DAEMON_TRANSFERS {
            return Err(ErrorCode::Busy);
        }
        let id = if status.transfer_id != 0 {
            self.next_transfer_id = self
                .next_transfer_id
                .max(status.transfer_id.saturating_add(1));
            status.transfer_id
        } else {
            let alloc = self.next_transfer_id;
            self.next_transfer_id = alloc.checked_add(1).ok_or(ErrorCode::InvalidLength)?;
            status.transfer_id = alloc;
            alloc
        };
        self.transfers.insert(
            id,
            DaemonTransfer {
                send_attempt: None,
                status,
                handle,
                grant,
            },
        );
        self.bump_seq();
        Ok(id)
    }

    pub fn update_transfer_progress(
        &mut self,
        transfer_id: u64,
        persisted: u64,
        bytes_per_sec: u64,
        state: TransferState,
    ) -> Result<(), ErrorCode> {
        let Some(entry) = self.transfers.get_mut(&transfer_id) else {
            return Err(ErrorCode::NotFound);
        };
        if persisted > entry.status.size {
            return Err(ErrorCode::InvalidLength);
        }
        entry.status.persisted = persisted;
        entry.status.bytes_per_sec = bytes_per_sec;
        entry.status.state = state as i32;
        self.bump_seq();
        Ok(())
    }
}

impl C7Backend for DaemonBackend {
    fn authorize_user(&self, principal: [u8; 32]) -> Result<(), ErrorCode> {
        if principal == self.principal {
            Ok(())
        } else {
            Err(ErrorCode::Forbidden)
        }
    }

    fn snapshot(&mut self) -> Snapshot {
        Snapshot {
            sequence: self.sequence,
            room_name: self.room_name.clone(),
            peers: self.peers.values().cloned().collect(),
            transfers: self.transfers.values().map(|t| t.status.clone()).collect(),
            preferred: Some(self.preferred_policy.clone()),
            effective: Some(self.effective_policy.clone()),
            tx_bytes_per_sec: self.tx_bytes_per_sec,
            game_p99_ms: self.game_p99_ms,
        }
    }

    fn create_room(&mut self, name: &str) -> Result<String, ErrorCode> {
        let trimmed = name.trim();
        if trimmed.is_empty() {
            return Err(ErrorCode::InvalidFrame);
        }
        Err(ErrorCode::NotFound)
    }

    fn join_room(&mut self, code: &str) -> Result<(), ErrorCode> {
        if code.len() != 6 || !code.bytes().all(|b| b.is_ascii_digit()) {
            return Err(ErrorCode::InvalidFrame);
        }
        Err(ErrorCode::NotFound)
    }

    fn leave_room(&mut self) -> Result<(), ErrorCode> {
        self.cancel_all_transfers();
        self.room_name = None;
        self.room_code = None;
        self.peers.clear();
        self.bump_seq();
        Ok(())
    }

    fn can_send_file(&self, peer_id: [u8; 32]) -> Result<(), ErrorCode> {
        if !self.peers.contains_key(&peer_id) {
            return Err(ErrorCode::NotFound);
        }
        if self.transfers.len() >= MAX_DAEMON_TRANSFERS && !self.has_terminal_transfer() {
            return Err(ErrorCode::Busy);
        }
        if let Some(tx) = &self.transfer_tx
            && (tx.is_closed() || tx.capacity() == 0)
        {
            return Err(ErrorCode::Busy);
        }
        Ok(())
    }

    fn can_accept_file(&self, transfer_id: u64) -> Result<(), ErrorCode> {
        let Some(entry) = self.transfers.get(&transfer_id) else {
            return Err(ErrorCode::NotFound);
        };
        if !entry.status.incoming
            || TransferState::try_from(entry.status.state) != Ok(TransferState::Offered)
        {
            return Err(ErrorCode::InvalidFrame);
        }
        if let Some(tx) = &self.transfer_tx
            && (tx.is_closed() || tx.capacity() == 0)
        {
            return Err(ErrorCode::Busy);
        }
        Ok(())
    }

    fn send_file(&mut self, peer_id: [u8; 32], grant: RedeemedGrant) -> Result<u64, ErrorCode> {
        if !self.peers.contains_key(&peer_id) {
            return Err(ErrorCode::NotFound);
        }
        self.prune_terminal_transfer_if_full();
        if self.transfers.len() >= MAX_DAEMON_TRANSFERS {
            return Err(ErrorCode::Busy);
        }
        let link_meta = std::fs::symlink_metadata(&grant.path).map_err(|_| ErrorCode::NotFound)?;
        if !link_meta.file_type().is_file() {
            return Err(ErrorCode::Forbidden);
        }
        let size = link_meta.len();
        let display_name = grant
            .path
            .file_name()
            .and_then(|n| n.to_str())
            .filter(|n| !n.is_empty())
            .unwrap_or("file")
            .to_owned();
        let id = self.next_transfer_id;
        self.next_transfer_id = id.checked_add(1).ok_or(ErrorCode::InvalidLength)?;
        let handle = if let Some(tx) = &self.transfer_tx {
            let (handle, ctrl_rx) = MultistreamHandle::new(8);
            tx.try_send(DaemonTransferEvent::StartSend {
                transfer_id: id,
                peer_id: PeerId(peer_id),
                grant: grant.clone(),
                display_name: display_name.clone(),
                size,
                ctrl_rx,
            })
            .map_err(|_| ErrorCode::Busy)?;
            Some(handle)
        } else {
            None
        };
        self.transfers.insert(
            id,
            DaemonTransfer {
                send_attempt: None,
                status: TransferStatus {
                    transfer_id: id,
                    peer_id: Bytes::copy_from_slice(&peer_id),
                    display_name,
                    size,
                    persisted: 0,
                    bytes_per_sec: 0,
                    incoming: false,
                    state: TransferState::Offered as i32,
                },
                handle,
                grant: Some(grant),
            },
        );
        self.bump_seq();
        Ok(id)
    }

    fn accept_file(&mut self, transfer_id: u64, grant: RedeemedGrant) -> Result<(), ErrorCode> {
        let Some(entry) = self.transfers.get_mut(&transfer_id) else {
            return Err(ErrorCode::NotFound);
        };
        if !entry.status.incoming
            || TransferState::try_from(entry.status.state) != Ok(TransferState::Offered)
        {
            return Err(ErrorCode::InvalidFrame);
        }
        if let Some(tx) = &self.transfer_tx {
            let (handle, ctrl_rx) = MultistreamHandle::new(8);
            tx.try_send(DaemonTransferEvent::AcceptIncoming {
                transfer_id,
                grant: grant.clone(),
                ctrl_rx,
            })
            .map_err(|_| ErrorCode::Busy)?;
            entry.handle = Some(handle);
        }
        entry.grant = Some(grant);
        entry.status.state = if self.transfer_tx.is_some() {
            TransferState::Queued
        } else {
            TransferState::Active
        } as i32;
        self.bump_seq();
        Ok(())
    }

    fn decline_file(&mut self, transfer_id: u64) -> Result<(), ErrorCode> {
        let Some(entry) = self.transfers.get_mut(&transfer_id) else {
            return Err(ErrorCode::NotFound);
        };
        if TransferState::try_from(entry.status.state) != Ok(TransferState::Offered) {
            return Err(ErrorCode::InvalidFrame);
        }
        if let Some(handle) = entry.handle.take() {
            let _ = handle.try_cancel();
        }
        entry.grant = None;
        if entry.status.incoming
            && let Some(tx) = &self.transfer_tx
        {
            let _ = tx.try_send(DaemonTransferEvent::DeclineIncoming { transfer_id });
        }
        entry.status.state = TransferState::Declined as i32;
        entry.status.bytes_per_sec = 0;
        self.bump_seq();
        Ok(())
    }

    fn pause_transfer(&mut self, transfer_id: u64) -> Result<(), ErrorCode> {
        let Some(entry) = self.transfers.get_mut(&transfer_id) else {
            return Err(ErrorCode::NotFound);
        };
        if TransferState::try_from(entry.status.state) != Ok(TransferState::Active) {
            return Err(ErrorCode::InvalidFrame);
        }
        if let Some(handle) = &entry.handle {
            handle.try_pause()?;
        }
        entry.status.state = TransferState::Paused as i32;
        entry.status.bytes_per_sec = 0;
        self.bump_seq();
        Ok(())
    }

    fn resume_transfer(&mut self, transfer_id: u64) -> Result<(), ErrorCode> {
        let Some(entry) = self.transfers.get_mut(&transfer_id) else {
            return Err(ErrorCode::NotFound);
        };
        if !entry.status.incoming && entry.status.state == TransferState::Failed as i32 {
            let peer_id: [u8; 32] = entry
                .status
                .peer_id
                .as_ref()
                .try_into()
                .map_err(|_| ErrorCode::InvalidFrame)?;
            if !self.peers.contains_key(&peer_id) {
                return Err(ErrorCode::NotFound);
            }
            let grant = entry.grant.clone().ok_or(ErrorCode::Forbidden)?;
            let tx = self.transfer_tx.as_ref().ok_or(ErrorCode::NotFound)?;
            let (handle, ctrl_rx) = MultistreamHandle::new(8);
            tx.try_send(DaemonTransferEvent::StartSend {
                transfer_id,
                peer_id: PeerId(peer_id),
                grant,
                display_name: entry.status.display_name.clone(),
                size: entry.status.size,
                ctrl_rx,
            })
            .map_err(|_| ErrorCode::Busy)?;
            entry.handle = Some(handle);
            entry.status.state = TransferState::Offered as i32;
            entry.status.persisted = 0;
            self.bump_seq();
            return Ok(());
        }
        if TransferState::try_from(entry.status.state) != Ok(TransferState::Paused) {
            return Err(ErrorCode::InvalidFrame);
        }
        if let Some(handle) = &entry.handle {
            handle.try_resume()?;
        }
        entry.status.state = TransferState::Active as i32;
        self.bump_seq();
        Ok(())
    }

    fn cancel_transfer(&mut self, transfer_id: u64) -> Result<(), ErrorCode> {
        let Some(entry) = self.transfers.get_mut(&transfer_id) else {
            return Err(ErrorCode::NotFound);
        };
        let state =
            TransferState::try_from(entry.status.state).map_err(|_| ErrorCode::InvalidFrame)?;
        if !matches!(
            state,
            TransferState::Offered
                | TransferState::Queued
                | TransferState::Active
                | TransferState::Paused
        ) {
            return Err(ErrorCode::InvalidFrame);
        }
        if let Some(handle) = entry.handle.as_ref() {
            handle.try_cancel()?;
        }
        entry.handle = None;
        entry.grant = None;
        if entry.status.incoming
            && state == TransferState::Offered
            && let Some(tx) = &self.transfer_tx
        {
            let _ = tx.try_send(DaemonTransferEvent::DeclineIncoming { transfer_id });
        }
        entry.status.state = TransferState::Cancelled as i32;
        entry.status.bytes_per_sec = 0;
        self.bump_seq();
        Ok(())
    }

    fn live_effective_policy(&self) -> Option<&Policy> {
        Some(&self.effective_policy)
    }

    fn apply_policy(&mut self, next: Policy) -> Result<Policy, ErrorCode> {
        Mode::try_from(next.mode).map_err(|_| ErrorCode::InvalidFrame)?;
        self.policy_rate_limit
            .store(next.file_bytes_per_sec, Ordering::Release);
        let effective = match &self.policy_hook {
            Some(hook) => hook(&next),
            None => next.clone(),
        };
        self.preferred_policy = next;
        self.effective_policy = effective.clone();
        self.bump_seq();
        Ok(effective)
    }

    fn repair_network(&mut self) -> Result<(), ErrorCode> {
        // Fail closed on unfinished or residual-conflict journals requiring operator review.
        let journal = IntentJournal::new(&self.journal_path);
        match journal.read() {
            Ok(Some(rec))
                if rec.state.is_unfinished() || rec.state == IntentState::ResidualConflict =>
            {
                Err(ErrorCode::Busy)
            }
            Ok(_) => {
                self.repair_hook.as_mut().ok_or(ErrorCode::NotFound)?()?;
                self.bump_seq();
                Ok(())
            }
            Err(_) => Err(ErrorCode::Unspecified),
        }
    }

    fn export_diagnostics(
        &mut self,
        policy_revision: u64,
    ) -> Result<(PathBuf, Vec<u8>), ErrorCode> {
        ensure_private_dir(&self.diagnostics_dir)?;
        let effective_mode = Mode::try_from(self.effective_policy.mode).unwrap_or(Mode::Auto);
        let online_peers = self
            .peers
            .values()
            .filter(|p| p.path != ara_proto::ipc::PathKind::Offline as i32)
            .count();
        let active_transfers = self
            .transfers
            .values()
            .filter(|t| t.status.state == TransferState::Active as i32)
            .count();
        let diag = SanitizedDiagnostics {
            schema_version: 1,
            online_peers,
            total_peers: self.peers.len(),
            active_transfers,
            game_p99_ms: self.game_p99_ms,
            tx_bytes_per_sec: self.tx_bytes_per_sec,
            effective_mode,
            policy_revision,
        };
        let mut suffix = [0u8; 4];
        fill_secure_random(&mut suffix).map_err(|_| ErrorCode::Crypto)?;
        let name = format!(
            "diag-{}-{:02x}{:02x}{:02x}{:02x}.txt",
            self.sequence, suffix[0], suffix[1], suffix[2], suffix[3]
        );
        Ok((self.diagnostics_dir.join(name), diag.to_sanitized_bytes()))
    }
}

pub type SharedDaemonService = Arc<Mutex<C7Service<DaemonBackend>>>;

/// Open a private `state_dir` and construct the shared persisted `C7Service<DaemonBackend>`.
pub fn open_daemon_service(state_dir: &Path) -> Result<(SharedDaemonService, [u8; 32]), ErrorCode> {
    ensure_private_dir(state_dir)?;
    let principal = current_user_id_hash().map_err(|_| ErrorCode::Forbidden)?;
    let policy_store = PolicyRevisionStore::open(state_dir.to_path_buf())?;
    let range_allocator = RequestRangeAllocator::open(state_dir.to_path_buf())?;
    let writes = WriteDedupeTable::open(state_dir.to_path_buf(), MAX_WRITE_ENTRIES)?;
    let grants = FileGrantStore::default();
    let (preferred, effective) = policy_store
        .persisted_policies()
        .map(|(p, e)| (p.clone(), e.clone()))
        .unwrap_or_else(|| {
            let d = default_policy();
            (d.clone(), d)
        });
    let backend = DaemonBackend::new_with_policies(
        principal,
        state_dir.to_path_buf(),
        preferred.clone(),
        effective,
    );
    let mut service = C7Service::with_stores(
        ServiceCapabilities::full(),
        policy_store,
        range_allocator,
        writes,
        grants,
        preferred,
        backend,
    );
    if let Ok(dev_key) = crate::control_client::open_or_create_device_key(state_dir) {
        service.set_identity_info(ara_proto::ipc::v2::IdentityInfo {
            local_peer_id: Bytes::copy_from_slice(&dev_key.peer_id().0),
            local_virtual_ip: None,
            room_code: None,
            peer_meta: Vec::new(),
            is_room_owner: false,
        });
    }
    Ok((Arc::new(Mutex::new(service)), principal))
}

fn build_identity_info(control: &ControlBridge) -> ara_proto::ipc::v2::IdentityInfo {
    let (local_virtual_ip, room_code, peer_meta) = control.identity_snapshot();
    ara_proto::ipc::v2::IdentityInfo {
        local_peer_id: Bytes::copy_from_slice(&control.self_peer_id().0),
        local_virtual_ip,
        room_code: room_code.clone(),
        peer_meta,
        is_room_owner: control.is_room_owner(),
    }
}

/// Serve one authenticated daemon C7 connection, dispatching room operations asynchronously
/// through `ControlBridge` without holding the `C7Service` mutex across network `.await`.
pub async fn serve_daemon_connection<S>(
    mut stream: S,
    service: SharedDaemonService,
    principal: [u8; 32],
    session: SessionId,
    generation: u64,
    control: Arc<ControlBridge>,
    mesh: Arc<PeerMesh>,
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut conn = ConnectionState::new(generation);
    let mut req_buf = BytesMut::with_capacity(1024);
    let mut ticker = tokio::time::interval_at(
        tokio::time::Instant::now() + Duration::from_secs(1),
        Duration::from_secs(1),
    );
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut current_hz = 0u32;

    loop {
        let subscribed = conn.subscription_hz();
        let next_tick = async {
            if subscribed.is_some() {
                ticker.tick().await;
            } else {
                std::future::pending::<()>().await;
            }
        };
        tokio::select! {
            biased;
            req = read_c7_frame_buffered(&mut stream, &mut req_buf) => {
                let incoming = match req? {
                    Some(frame) => frame,
                    None => return Ok(()),
                };
                let encoded = match incoming {
                    C7IncomingFrame::V1(req_id, cmd)
                        if matches!(
                            cmd,
                            Command::CreateRoom(_) | Command::JoinRoom(_) | Command::LeaveRoom(())
                        ) =>
                    {
                        let prep = {
                            let mut svc = service.lock().await;
                            svc.begin_room_write(&mut conn, principal, session, req_id, &cmd)
                        };
                        let body = match prep {
                            Err(code) => Body::Error(code as i32),
                            Ok(Some(replayed)) => replayed,
                            Ok(None) => {
                                let epoch = control.begin_room_op();
                                match cmd {
                                    Command::CreateRoom(name) => {
                                        let res = control.create_room(epoch, &name).await;
                                        let mut svc = service.lock().await;
                                        let outcome = match res {
                                            Ok(joined) if joined.peers.len() > MAX_DAEMON_PEERS => {
                                                CachedWriteOutcome::Error(ErrorCode::Busy)
                                            }
                                            Ok(joined) => match control.install_room(&joined) {
                                                Ok(()) => {
                                                    let code = joined.room_code.clone();
                                                    match svc.backend_mut().set_verified_room(
                                                        joined.room_name,
                                                        code.clone(),
                                                        joined.peers,
                                                    ) {
                                                        Ok(()) => {
                                                            svc.set_identity_info(
                                                                build_identity_info(&control),
                                                            );
                                                            CachedWriteOutcome::RoomCode {
                                                                live_code: code,
                                                            }
                                                        }
                                                        Err(err) => CachedWriteOutcome::Error(err),
                                                    }
                                                }
                                                Err(err) => CachedWriteOutcome::Error(err),
                                            },
                                            Err(err) => CachedWriteOutcome::Error(err),
                                        };
                                        svc.finish_room_write(principal, req_id, outcome)
                                    }
                                    Command::JoinRoom(code) => {
                                        let res = control.join_room(epoch, &code).await;
                                        let mut svc = service.lock().await;
                                        let outcome = match res {
                                            Ok(joined) if joined.peers.len() > MAX_DAEMON_PEERS => {
                                                CachedWriteOutcome::Error(ErrorCode::Busy)
                                            }
                                            Ok(joined) => match control.install_room(&joined) {
                                                Ok(()) => match svc.backend_mut().set_verified_room(
                                                    joined.room_name,
                                                    None,
                                                    joined.peers,
                                                ) {
                                                    Ok(()) => {
                                                        svc.set_identity_info(build_identity_info(
                                                            &control,
                                                        ));
                                                        CachedWriteOutcome::Success
                                                    }
                                                    Err(err) => CachedWriteOutcome::Error(err),
                                                },
                                                Err(err) => CachedWriteOutcome::Error(err),
                                            },
                                            Err(err) => CachedWriteOutcome::Error(err),
                                        };
                                        svc.finish_room_write(principal, req_id, outcome)
                                    }
                                    Command::LeaveRoom(()) => {
                                        let leave_res = control.leave_room(epoch).await;
                                        let mut svc = service.lock().await;
                                        let outcome = match leave_res {
                                            Ok(()) => {
                                                svc.backend_mut().clear_room();
                                                svc.set_identity_info(build_identity_info(
                                                    &control,
                                                ));
                                                CachedWriteOutcome::Success
                                            }
                                            Err(err) => CachedWriteOutcome::Error(err),
                                        };
                                        svc.finish_room_write(principal, req_id, outcome)
                                    }
                                    _ => unreachable!(),
                                }
                            }
                        };
                        encode_c7_response(req_id, body)
                            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?
                    }
                    C7IncomingFrame::V1(req_id, cmd) => {
                        let body = {
                            let mut svc = service.lock().await;
                            svc.dispatch(&mut conn, principal, session, req_id, cmd, Instant::now())
                        };
                        encode_c7_response(req_id, body)
                            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?
                    }
                    C7IncomingFrame::V2(req_id, CommandV2::SetPeerFileGrant(req)) => {
                        let cmd = CommandV2::SetPeerFileGrant(req.clone());
                        let pre = {
                            let mut svc = service.lock().await;
                            if !svc.capabilities().files {
                                Err(ErrorCode::Forbidden)
                            } else {
                                svc.begin_v2_write(&conn, principal, session, req_id, &cmd)
                            }
                        };
                        let body = match pre {
                            Ok(Some(cached)) => cached,
                            Err(code) => BodyV2::Error(code as i32),
                            Ok(None) => {
                                let target_res: Result<[u8; 32], _> =
                                    req.peer_id.as_ref().try_into();
                                let res = match target_res {
                                    Ok(raw) => {
                                        control
                                            .set_file_grant(
                                                PeerId(raw),
                                                req.allow_files,
                                                req.ttl_secs,
                                            )
                                            .await
                                    }
                                    Err(_) => Err(ErrorCode::InvalidFrame),
                                };
                                let mut svc = service.lock().await;
                                let outcome = match res {
                                    Ok(()) => {
                                        if let Some(ctx) = control.active_room_mesh_context() {
                                            let _ = svc
                                                .backend_mut()
                                                .apply_verified_peers(&ctx.room_name, ctx.peers);
                                        }
                                        svc.set_identity_info(build_identity_info(&control));
                                        CachedWriteOutcome::Success
                                    }
                                    Err(code) => CachedWriteOutcome::Error(code),
                                };
                                svc.finish_v2_write(principal, req_id, outcome)
                            }
                        };
                        encode_c7_v2_response(req_id, body)
                            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?
                    }
                    C7IncomingFrame::V2(req_id, CommandV2::RedeemPasskey(raw)) => {
                        let cmd = CommandV2::RedeemPasskey(raw.clone());
                        let pre = {
                            let mut svc = service.lock().await;
                            svc.begin_v2_write(&conn, principal, session, req_id, &cmd)
                        };
                        let body = match pre {
                            Ok(Some(cached)) => cached,
                            Err(code) => BodyV2::Error(code as i32),
                            Ok(None) => match ara_proto::passkey::parse_passkey_input(&raw) {
                                Err(code) => service
                                    .lock()
                                    .await
                                    .finish_v2_write(
                                        principal,
                                        req_id,
                                        CachedWriteOutcome::Error(code),
                                    ),
                                Ok(tok) => {
                                    let epoch = control.begin_room_op();
                                    let outcome =
                                        match control.redeem_passkey_into_active(epoch, &tok).await
                                        {
                                            Ok(Some(joined)) => {
                                                let mut svc = service.lock().await;
                                                match control.install_room(&joined) {
                                                    Ok(()) => match svc
                                                        .backend_mut()
                                                        .set_verified_room(
                                                            joined.room_name,
                                                            None,
                                                            joined.peers,
                                                        ) {
                                                        Ok(()) => {
                                                            svc.set_identity_info(
                                                                build_identity_info(&control),
                                                            );
                                                            CachedWriteOutcome::Success
                                                        }
                                                        Err(code) => CachedWriteOutcome::Error(code),
                                                    },
                                                    Err(code) => CachedWriteOutcome::Error(code),
                                                }
                                            }
                                            Ok(None) => CachedWriteOutcome::Success,
                                            Err(code) => CachedWriteOutcome::Error(code),
                                        };
                                    service
                                        .lock()
                                        .await
                                        .finish_v2_write(principal, req_id, outcome)
                                }
                            },
                        };
                        encode_c7_v2_response(req_id, body)
                            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?
                    }
                    C7IncomingFrame::V2(req_id, CommandV2::PingPeer(peer_bytes)) => {
                        let cmd = CommandV2::PingPeer(peer_bytes.clone());
                        let pre = service
                            .lock()
                            .await
                            .begin_v2_ctrl(&conn, principal, req_id, &cmd);
                        let body = match pre {
                            Ok(Some(cached)) => cached,
                            Err(code) => BodyV2::Error(code as i32),
                            Ok(None) => {
                                let resp = match <[u8; 32]>::try_from(peer_bytes.as_ref()) {
                                    Err(_) => BodyV2::Error(ErrorCode::InvalidLength as i32),
                                    Ok(raw_peer) => match mesh.session_and_path(&PeerId(raw_peer)) {
                                        None => BodyV2::Error(ErrorCode::NotFound as i32),
                                        Some((sess, path_kind)) => {
                                            match ping_bound_session(&sess, Duration::from_secs(3))
                                                .await
                                            {
                                                Ok(rtt_ms) => BodyV2::PingResult(
                                                    ara_proto::ipc::v2::PingResult {
                                                        peer_id: peer_bytes,
                                                        rtt_ms,
                                                        path: path_kind as i32,
                                                        remote_addr: sess
                                                            .remote_address()
                                                            .to_string(),
                                                    },
                                                ),
                                                Err(code) => BodyV2::Error(code as i32),
                                            }
                                        }
                                    },
                                };
                                service
                                    .lock()
                                    .await
                                    .finish_v2_ctrl(&mut conn, req_id, &cmd, resp)
                            }
                        };
                        encode_c7_v2_response(req_id, body)
                            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?
                    }
                    C7IncomingFrame::V2(req_id, cmd @ (CommandV2::RotateRoomCode(())|CommandV2::DeleteRoom(())|CommandV2::KickMember(_))) => {
                        let pre=service.lock().await.begin_v2_write(&conn,principal,session,req_id,&cmd);
                        let body=match pre {
                            Ok(Some(v))=>v,Err(e)=>BodyV2::Error(e as i32),
                            Ok(None)=>{
                                let result=control.owner_action(&cmd).await;
                                let mut svc=service.lock().await;
                                let outcome=match result {
                                    Ok(code)=>{
                                        svc.set_identity_info(build_identity_info(&control));
                                        if control.active_room_epoch().is_none() {svc.backend_mut().clear_room();}
                                        if let Some(code)=code {
                                            svc.backend_mut().room_code=Some(code.clone());
                                            svc.backend_mut().bump_seq();
                                            CachedWriteOutcome::RoomCode{live_code:Some(code)}
                                        }else{CachedWriteOutcome::Success}
                                    }
                                    Err(e)=>CachedWriteOutcome::Error(e)
                                };
                                svc.finish_v2_write(principal,req_id,outcome)
                            }
                        };
                        encode_c7_v2_response(req_id,body).map_err(|e|io::Error::new(io::ErrorKind::InvalidData,e))?
                    }
                    C7IncomingFrame::V2(req_id, CommandV2::SetAppRoutes(req)) => {
                        let cmd=CommandV2::SetAppRoutes(req.clone());
                        let pre=service.lock().await.begin_v2_ctrl(&conn,principal,req_id,&cmd);
                        let body=match pre {
                            Ok(Some(v))=>v, Err(e)=>BodyV2::Error(e as i32),
                            Ok(None)=>{
                                let slot=mesh.tun_bridge.clone();
                                let resp=tokio::task::spawn_blocking(move || {
                                    let guard=slot.lock().unwrap_or_else(|e|e.into_inner());
                                    let Some((_,bridge))=guard.as_ref() else {return BodyV2::Error(ErrorCode::NotFound as i32)};
                                    let mut status=bridge.apply_app_routes(req.enabled,&req.app_paths);
                                    status.detail.truncate(status.detail.floor_char_boundary(512));
                                    BodyV2::AppRouteStatus(ara_proto::ipc::v2::AppRouteStatus{active:status.active,detail:status.detail,app_paths:status.app_paths})
                                }).await.map_err(io::Error::other)?;
                                service.lock().await.finish_v2_ctrl(&mut conn,req_id,&cmd,resp)
                            }
                        };
                        encode_c7_v2_response(req_id,body).map_err(|e|io::Error::new(io::ErrorKind::InvalidData,e))?
                    }
                    C7IncomingFrame::V2(req_id, CommandV2::GetNetStatus(())) => {
                        let cmd = CommandV2::GetNetStatus(());
                        let pre = service
                            .lock()
                            .await
                            .begin_v2_ctrl(&conn, principal, req_id, &cmd);
                        let body = match pre {
                            Ok(Some(cached)) => cached,
                            Err(code) => BodyV2::Error(code as i32),
                            Ok(None) => {
                                let resp = BodyV2::NetStatus(mesh.net_status());
                                service
                                    .lock()
                                    .await
                                    .finish_v2_ctrl(&mut conn, req_id, &cmd, resp)
                            }
                        };
                        encode_c7_v2_response(req_id, body)
                            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?
                    }
                    C7IncomingFrame::V2(req_id, cmd) => {
                        let body = {
                            let mut svc = service.lock().await;
                            svc.dispatch_v2(&mut conn, principal, session, req_id, cmd, Instant::now())
                        };
                        encode_c7_v2_response(req_id, body)
                            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?
                    }
                };
                match conn.subscription_hz() {
                    Some(hz) if hz != current_hz => {
                        current_hz = hz;
                        let period = if hz == 2 {
                            Duration::from_millis(500)
                        } else {
                            Duration::from_secs(1)
                        };
                        ticker = tokio::time::interval_at(
                            tokio::time::Instant::now() + period,
                            period,
                        );
                        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                    }
                    None => {
                        current_hz = 0;
                    }
                    Some(_) => {}
                }
                timeout(C7_IO_TIMEOUT, write_c7_frame(&mut stream, &encoded, MAX_RESPONSE_LEN))
                    .await
                    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "C7 response timeout"))??;
                if let Some((sub_id, push_body)) = conn.drain_pending_telemetry() {
                    let push = encode_c7_response(sub_id, push_body)
                        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
                    timeout(C7_IO_TIMEOUT, write_c7_frame(&mut stream, &push, MAX_RESPONSE_LEN))
                        .await
                        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "C7 telemetry timeout"))??;
                }
            }
            _ = next_tick => {
                let snap = {
                    let mut svc = service.lock().await;
                    if svc.backend().authorize_user(principal).is_err() {
                        conn.unsubscribe();
                        return Err(io::Error::new(io::ErrorKind::PermissionDenied, "caller revoked"));
                    }
                    svc.backend_mut().snapshot()
                };
                if let Some((sub_id, push_body)) = conn.offer_telemetry(snap) {
                    let push = encode_c7_response(sub_id, push_body)
                        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
                    timeout(C7_IO_TIMEOUT, write_c7_frame(&mut stream, &push, MAX_RESPONSE_LEN))
                        .await
                        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "C7 telemetry timeout"))??;
                }
            }
        }
    }
}

const MAX_MESH_SESSIONS: usize = 64;
const MAX_INFLIGHT_MESH_HANDSHAKES: usize = 16;
const MAX_INFLIGHT_MESH_DIALS: usize = 8;
const CANDIDATE_TTL_SECS: u64 = 60;
const CANDIDATE_REFRESH_INTERVAL: Duration = Duration::from_secs(25);
const DIAL_RETRY_BACKOFF: Duration = Duration::from_secs(1);
const MESH_SYNC_INTERVAL: Duration = Duration::from_millis(500);
const DIRECT_DIAL_TIMEOUT: Duration = Duration::from_secs(2);
const MESH_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
const SNAPSHOT_POLL_INTERVAL: Duration = Duration::from_secs(1);

fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn offline_peer_status(peer_id: PeerId) -> PeerStatus {
    PeerStatus {
        peer_id: Bytes::copy_from_slice(&peer_id.0),
        path_id: 0,
        path: PathKind::Offline as i32,
        rtt_ms: 0,
        jitter_ms: 0,
        loss_ppm: 0,
    }
}

struct ActiveMeshSession {
    room_epoch: u64,
    path_id: u64,
    path_kind: PathKind,
    session: Arc<BoundQuinnSession>,
    last_rtt_ms: Option<u32>,
    jitter_ms: u32,
}

struct DialGuard {
    dialing: Arc<StdMutex<HashSet<(PeerId, SocketAddr)>>>,
    peer_id: PeerId,
    addr: SocketAddr,
}

impl Drop for DialGuard {
    fn drop(&mut self) {
        self.dialing
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&(self.peer_id, self.addr));
    }
}

/// Callback invoked after releasing `PeerMesh` locks when a live QUIC session is installed.
pub type SessionAttachedHook = Arc<dyn Fn(PeerId, u64, u64, Arc<BoundQuinnSession>) + Send + Sync>;

type TunBridgeSlot = Arc<StdMutex<Option<(String, Arc<OptionalTunBridge>)>>>;

/// Bounded dual-role mTLS 1.3 QUIC mesh owning live `BoundQuinnSession` links for room peers.
pub type DrainingSession = (PeerId, u64, Arc<BoundQuinnSession>, Instant);

const TUN_FRAME_RAW: u8 = 0x54;
const TUN_FRAME_FRAG: u8 = 0x55;
const TUN_FRAME_REDUNDANT: u8 = 0x56;
const TUN_REDUNDANT_HDR_LEN: usize = 1 + 4 + 8;
const TUN_REALTIME_MAX_BYTES: usize = 256;
const TUN_INTERACTIVE_MAX_BYTES: usize = 512;
const SPLIT_OPEN_TIMEOUT: Duration = Duration::from_secs(5);
const RELAY_ROUTE_RENEW_THRESHOLD: Duration = Duration::from_secs(22);
const RELAY_ROUTE_FALLBACK_THRESHOLD: Duration = Duration::from_secs(10);
const RELAY_ROUTE_RETRY_BACKOFF: Duration = Duration::from_secs(2);
const RELAY_ROUTE_MAX_TTL_CLAMP: Duration = Duration::from_secs(60);
const RELAY_ALLOC_RETRY_BACKOFF: Duration = Duration::from_secs(2);

type PeerDedupWindows = Arc<StdMutex<HashMap<PeerId, HashMap<FlowId, SequenceWindow>>>>;

fn relay_route_expiry_instant(
    expires_at_unix_secs: u64,
    now_unix_secs: u64,
    now_inst: Instant,
) -> Instant {
    let remaining_secs = expires_at_unix_secs.saturating_sub(now_unix_secs);
    now_inst + Duration::from_secs(remaining_secs).min(RELAY_ROUTE_MAX_TTL_CLAMP)
}

fn should_renew_relay_route(
    is_primary_renewer: bool,
    expires_at: Option<Instant>,
    retry_after: Option<Instant>,
    now: Instant,
) -> bool {
    if retry_after.is_some_and(|until| now < until) {
        return false;
    }
    let Some(exp) = expires_at else {
        return is_primary_renewer;
    };
    let remaining = exp.saturating_duration_since(now);
    if is_primary_renewer {
        remaining <= RELAY_ROUTE_RENEW_THRESHOLD
    } else {
        remaining <= RELAY_ROUTE_FALLBACK_THRESHOLD
    }
}

fn should_rotate_relay_allocation(ttl_ms: u64, elapsed: Duration, peer_id: PeerId) -> bool {
    let half_ms = ttl_ms / 2;
    let max_jitter_ms = (half_ms / 8).min(8_000);
    let jitter_ms = if max_jitter_ms > 0 {
        (u64::from(peer_id.0[0]) * max_jitter_ms) / 255
    } else {
        0
    };
    // Rotate near TTL/2 (~56-64s on a 120s lease) so remaining alloc TTL always stays > 55s route lease.
    let target_ms = half_ms
        .saturating_sub(max_jitter_ms / 2)
        .saturating_add(jitter_ms)
        .max(1_000);
    elapsed >= Duration::from_millis(target_ms)
}

fn encode_tun_redundant_datagram(
    flow_id: FlowId,
    seq: u64,
    raw: &[u8],
    max_dgram: usize,
) -> Result<Bytes, ErrorCode> {
    if raw.is_empty() || TUN_REDUNDANT_HDR_LEN.saturating_add(raw.len()) > max_dgram {
        return Err(ErrorCode::InvalidLength);
    }
    let mut out = Vec::with_capacity(TUN_REDUNDANT_HDR_LEN + raw.len());
    out.push(TUN_FRAME_REDUNDANT);
    out.extend_from_slice(&flow_id.0.to_be_bytes());
    out.extend_from_slice(&seq.to_be_bytes());
    out.extend_from_slice(raw);
    Ok(out.into())
}

fn decode_tun_redundant_datagram(dgram: &[u8]) -> Option<(FlowId, u64, &[u8])> {
    if dgram.len() <= TUN_REDUNDANT_HDR_LEN || dgram[0] != TUN_FRAME_REDUNDANT {
        return None;
    }
    let flow_id = FlowId(u32::from_be_bytes(dgram[1..5].try_into().ok()?));
    let seq = u64::from_be_bytes(dgram[5..13].try_into().ok()?);
    Some((flow_id, seq, &dgram[TUN_REDUNDANT_HDR_LEN..]))
}

fn accept_redundant_tun_packet(
    windows: &PeerDedupWindows,
    peer_id: PeerId,
    flow_id: FlowId,
    seq: u64,
) -> bool {
    let mut guard = windows.lock().unwrap_or_else(|e| e.into_inner());
    let peer_map = guard.entry(peer_id).or_default();
    if !peer_map.contains_key(&flow_id) && peer_map.len() >= REDUNDANCY_MAX_FLOWS_PER_PEER {
        peer_map.clear();
    }
    peer_map.entry(flow_id).or_default().accept(seq)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct TunPacketMeta {
    src_ip: IpAddr,
    dst_ip: IpAddr,
    flow_id: FlowId,
    class: TrafficClass,
    tcp_tuple: Option<(SocketAddr, SocketAddr, bool)>,
}

fn classify_tun_packet(raw: &[u8], mode: Mode) -> Option<TunPacketMeta> {
    let realtime_cap = if mode == Mode::LowLatency {
        REDUNDANCY_MAX_PAYLOAD_BYTES
    } else {
        TUN_REALTIME_MAX_BYTES
    };
    let (src_ip, dst_ip, proto, payload, fragmented) = match raw.first().map(|b| b >> 4) {
        Some(4) => {
            let ip = Ipv4Slice::from_slice(raw).ok()?;
            let h = ip.header();
            if usize::from(h.total_len()) != raw.len() {
                return None;
            }
            (
                IpAddr::V4(h.source_addr()),
                IpAddr::V4(h.destination_addr()),
                h.protocol(),
                ip.payload().payload,
                h.is_fragmenting_payload(),
            )
        }
        Some(6) => {
            let ip = Ipv6Slice::from_slice(raw).ok()?;
            let h = ip.header();
            if 40usize.saturating_add(usize::from(h.payload_length())) != raw.len() {
                return None;
            }
            (
                IpAddr::V6(h.source_addr()),
                IpAddr::V6(h.destination_addr()),
                ip.payload().ip_number,
                ip.payload().payload,
                ip.extensions().clone().into_iter().any(|ext| {
                    matches!(
                        ext,
                        etherparse::Ipv6ExtensionSlice::Fragment(f) if f.is_fragmenting_payload()
                    )
                }),
            )
        }
        _ => return None,
    };
    let (src_port, dst_port, tcp_tuple, class) = match proto {
        IpNumber::UDP if !fragmented => {
            let (sp, dp) = UdpSlice::from_slice(payload)
                .map(|u| (u.source_port(), u.destination_port()))
                .unwrap_or((0, 0));
            let class = if raw.len() <= realtime_cap {
                TrafficClass::Realtime
            } else if raw.len() <= TUN_INTERACTIVE_MAX_BYTES {
                TrafficClass::Interactive
            } else {
                TrafficClass::Bulk
            };
            (sp, dp, None, class)
        }
        IpNumber::ICMP | IpNumber::IPV6_ICMP => {
            let class = if raw.len() <= realtime_cap {
                TrafficClass::Realtime
            } else {
                TrafficClass::Interactive
            };
            (0, 0, None, class)
        }
        IpNumber::TCP if !fragmented => {
            if let Ok(tcp) = TcpSlice::from_slice(payload) {
                let sp = tcp.source_port();
                let dp = tcp.destination_port();
                let is_first_syn = tcp.syn() && !tcp.ack() && !tcp.rst() && !tcp.fin();
                let is_ctrl =
                    tcp.syn() || tcp.fin() || tcp.rst() || (tcp.ack() && tcp.payload().is_empty());
                let class = if is_ctrl && raw.len() <= realtime_cap {
                    TrafficClass::Realtime
                } else if raw.len() <= TUN_INTERACTIVE_MAX_BYTES {
                    TrafficClass::Interactive
                } else {
                    TrafficClass::Bulk
                };
                (
                    sp,
                    dp,
                    Some((
                        SocketAddr::new(src_ip, sp),
                        SocketAddr::new(dst_ip, dp),
                        is_first_syn,
                    )),
                    class,
                )
            } else {
                (0, 0, None, TrafficClass::Interactive)
            }
        }
        _ => {
            let class = if raw.len() <= TUN_INTERACTIVE_MAX_BYTES {
                TrafficClass::Interactive
            } else {
                TrafficClass::Bulk
            };
            (0, 0, None, class)
        }
    };
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    src_ip.hash(&mut hasher);
    dst_ip.hash(&mut hasher);
    proto.0.hash(&mut hasher);
    src_port.hash(&mut hasher);
    dst_port.hash(&mut hasher);
    let h = hasher.finish();
    let fid = ((h as u32) ^ ((h >> 32) as u32)).max(1);
    Some(TunPacketMeta {
        src_ip,
        dst_ip,
        flow_id: FlowId(fid),
        class,
        tcp_tuple,
    })
}

struct TunSplitAccessPolicy {
    local_ip: IpAddr,
    vip_to_peer: Arc<StdMutex<HashMap<IpAddr, PeerId>>>,
    allow_split: Arc<AtomicBool>,
}

impl SplitAccessPolicy for TunSplitAccessPolicy {
    fn allows_flow(
        &self,
        scope: FlowScope,
        src: SocketAddr,
        dst: SocketAddr,
    ) -> Result<(), ErrorCode> {
        if src.ip() != self.local_ip || src.port() == 0 || dst.port() == 0 {
            return Err(ErrorCode::Forbidden);
        }
        let target = self
            .vip_to_peer
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&dst.ip())
            .copied();
        if target == Some(scope.peer_id) {
            Ok(())
        } else {
            Err(ErrorCode::Forbidden)
        }
    }

    fn user_allows_split(&self, _scope: FlowScope, _dst: SocketAddr) -> bool {
        self.allow_split.load(Ordering::Acquire)
    }
}

enum SplitFlowEvent {
    OpenResult {
        flow_id: FlowId,
        reply: SplitOpenReply,
    },
    RemoteData {
        flow_id: FlowId,
        data: Bytes,
        credit: tokio::sync::OwnedSemaphorePermit,
    },
    RemoteEof {
        flow_id: FlowId,
    },
    Abort {
        flow_id: FlowId,
        reason: ErrorCode,
    },
}

struct SplitFlowState {
    tuple: (SocketAddr, SocketAddr),
    up_tx: Option<mpsc::Sender<Bytes>>,
    pending_down: VecDeque<(Bytes, tokio::sync::OwnedSemaphorePermit)>,
    remote_eof: bool,
    remote_eof_applied: bool,
    open_accepted: bool,
}

fn split_header_tuple(hdr: &SplitOpenHeader) -> (SocketAddr, SocketAddr) {
    match hdr.endpoint {
        SplitEndpoint::V4 { src, dst } => (
            SocketAddr::new(IpAddr::V4(Ipv4Addr::from(src)), hdr.src_port),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::from(dst)), hdr.dst_port),
        ),
        SplitEndpoint::V6 { src, dst } => (
            SocketAddr::new(IpAddr::V6(Ipv6Addr::from(src)), hdr.src_port),
            SocketAddr::new(IpAddr::V6(Ipv6Addr::from(dst)), hdr.dst_port),
        ),
    }
}

fn spawn_split_flow_task(
    session: Arc<BoundQuinnSession>,
    header: SplitOpenHeader,
    mut up_rx: mpsc::Receiver<Bytes>,
    evt_tx: mpsc::Sender<SplitFlowEvent>,
) {
    let flow_id = header.flow_id;
    tokio::spawn(async move {
        let open_res = timeout(SPLIT_OPEN_TIMEOUT, async {
            let mut stream = session
                .open_stream()
                .await
                .map_err(|_| ErrorCode::NotFound)?;
            stream
                .write_all(&header.encode())
                .await
                .map_err(|_| ErrorCode::NotFound)?;
            let mut reply_byte = [0u8; 1];
            stream
                .read_exact(&mut reply_byte)
                .await
                .map_err(|_| ErrorCode::NotFound)?;
            let reply = SplitOpenReply::decode(reply_byte[0])?;
            Ok::<(_, SplitOpenReply), ErrorCode>((stream, reply))
        })
        .await;
        let (stream, reply) = match open_res {
            Ok(Ok(pair)) => pair,
            Ok(Err(code)) => {
                let _ = evt_tx
                    .send(SplitFlowEvent::OpenResult {
                        flow_id,
                        reply: SplitOpenReply::Err(code),
                    })
                    .await;
                return;
            }
            Err(_) => {
                let _ = evt_tx
                    .send(SplitFlowEvent::OpenResult {
                        flow_id,
                        reply: SplitOpenReply::Err(ErrorCode::Expired),
                    })
                    .await;
                return;
            }
        };
        if evt_tx
            .send(SplitFlowEvent::OpenResult { flow_id, reply })
            .await
            .is_err()
            || reply != SplitOpenReply::Ok
        {
            return;
        }
        let (mut q_rx, mut q_tx) = stream.into_inner();
        let up_fut = async {
            while let Some(chunk) = up_rx.recv().await {
                if q_tx.write_all(&chunk).await.is_err() {
                    return Err(ErrorCode::NotFound);
                }
            }
            let _ = q_tx.shutdown().await;
            Ok(())
        };
        let down_tx = evt_tx.clone();
        // Keep credit until the local TCP socket accepts the entire chunk.
        let credits = Arc::new(Semaphore::new(32));
        let down_fut = async {
            let mut buf = vec![0u8; 8 * 1024];
            loop {
                let credit = credits
                    .clone()
                    .acquire_owned()
                    .await
                    .map_err(|_| ErrorCode::NotFound)?;
                match q_rx.read(&mut buf).await {
                    Ok(0) => {
                        let _ = down_tx.send(SplitFlowEvent::RemoteEof { flow_id }).await;
                        return Ok(());
                    }
                    Ok(n) => {
                        let data = Bytes::copy_from_slice(&buf[..n]);
                        if down_tx
                            .send(SplitFlowEvent::RemoteData {
                                flow_id,
                                data,
                                credit,
                            })
                            .await
                            .is_err()
                        {
                            return Ok(());
                        }
                    }
                    Err(_) => return Err(ErrorCode::NotFound),
                }
            }
        };
        if let Err(code) = tokio::try_join!(up_fut, down_fut) {
            let _ = evt_tx
                .send(SplitFlowEvent::Abort {
                    flow_id,
                    reason: code,
                })
                .await;
        }
    });
}

#[expect(clippy::too_many_arguments)]
fn spawn_session_datagram_loop(
    peer_id: PeerId,
    room_epoch: u64,
    path_id: u64,
    sess_dg: Arc<BoundQuinnSession>,
    peer_vips_dg: Arc<StdMutex<HashMap<PeerId, IpAddr>>>,
    tun_bridge_dg: TunBridgeSlot,
    dedup_dg: PeerDedupWindows,
    monitor_direct: bool,
    next_dial_dg: Arc<StdMutex<HashMap<PeerId, Instant>>>,
    direct_backoff_dg: Arc<StdMutex<HashMap<PeerId, Instant>>>,
    failover_notify_dg: Arc<tokio::sync::Notify>,
) {
    tokio::spawn(async move {
        let mut ping_timer = tokio::time::interval(Duration::from_millis(250));
        ping_timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut missed = 0u8;
        let mut nonce = 1u64;
        let mut last_rx_bytes = sess_dg.stats_snapshot().udp_rx_bytes;
        let mut reassembly = ReassemblyTable::default();
        let mut reasm_net = [0u8; 16];
        reasm_net[..8].copy_from_slice(&room_epoch.to_be_bytes());
        let inject_to_tun = |payload: &[u8]| {
            let bridge = tun_bridge_dg
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .as_ref()
                .map(|(_, b)| b.clone());
            if let Some(bridge) = bridge {
                let expected_src = peer_vips_dg
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .get(&peer_id)
                    .copied();
                if let Some(src_ip) = expected_src {
                    bridge.write_from_peer(src_ip, payload);
                }
            }
        };
        loop {
            tokio::select! {
                res = sess_dg.read_datagram() => match res {
                    Ok(dgram) if dgram.len() == 9 && dgram[0] == 0x50 => {
                        let mut pong = [0u8; 9];
                        pong[0] = 0x51;
                        pong[1..9].copy_from_slice(&dgram[1..9]);
                        let _ = sess_dg.try_send_datagram(Bytes::copy_from_slice(&pong));
                    }
                    Ok(dgram) if dgram.len() == 9 && dgram[0] == 0x51 => {
                        missed = 0;
                    }
                    Ok(dgram) if dgram.len() > 1 && dgram[0] == TUN_FRAME_RAW => {
                        inject_to_tun(&dgram[1..]);
                    }
                    Ok(dgram) if dgram.len() > 1 && dgram[0] == TUN_FRAME_FRAG => {
                        if let Ok(Some((_, payload))) = reassembly.receive(
                            reasm_net,
                            peer_id,
                            path_id,
                            dgram.slice(1..),
                            Instant::now(),
                        ) {
                            inject_to_tun(&payload);
                        }
                    }
                    Ok(dgram) if dgram.len() > TUN_REDUNDANT_HDR_LEN && dgram[0] == TUN_FRAME_REDUNDANT => {
                        if let Some((flow_id, seq, payload)) = decode_tun_redundant_datagram(&dgram) {
                            if accept_redundant_tun_packet(&dedup_dg, peer_id, flow_id, seq) {
                                inject_to_tun(payload);
                            } else {
                                metrics::counter!("ara_tun_rx_redundant_dedup_total").increment(1);
                            }
                        }
                    }
                    Ok(_) => {}
                    Err(_) => break,
                },
                _ = ping_timer.tick(), if monitor_direct => {
                    let cur_rx = sess_dg.stats_snapshot().udp_rx_bytes;
                    if cur_rx > last_rx_bytes {
                        last_rx_bytes = cur_rx;
                        missed = 0;
                    }
                    if missed >= 3 {
                        direct_backoff_dg
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .insert(peer_id, Instant::now() + Duration::from_secs(8));
                        next_dial_dg
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .remove(&peer_id);
                        sess_dg.close(ErrorCode::Expired);
                        failover_notify_dg.notify_waiters();
                        break;
                    }
                    let mut ping = [0u8; 9];
                    ping[0] = 0x50;
                    ping[1..9].copy_from_slice(&nonce.to_be_bytes());
                    nonce = nonce.wrapping_add(1).max(1);
                    let _ = sess_dg.try_send_datagram(Bytes::copy_from_slice(&ping));
                    missed = missed.saturating_add(1);
                }
            }
        }
    });
}

fn encode_tun_datagrams(
    raw: &[u8],
    max_dgram: usize,
    seq: &mut u64,
) -> Result<Vec<Bytes>, ErrorCode> {
    if raw.is_empty() {
        return Err(ErrorCode::InvalidLength);
    }
    if 1usize.saturating_add(raw.len()) <= max_dgram {
        let mut out = Vec::with_capacity(1 + raw.len());
        out.push(TUN_FRAME_RAW);
        out.extend_from_slice(raw);
        return Ok(vec![out.into()]);
    }
    let cap = max_dgram.checked_sub(1).ok_or(ErrorCode::InvalidLength)?;
    *seq = seq.wrapping_add(1).max(1);
    let ip = IpPacket {
        flow_id: FlowId(0),
        class: TrafficClass::Interactive,
        payload: Bytes::copy_from_slice(raw),
    };
    let frags = encode_overlay(&ip, *seq, cap)?;
    let mut out = Vec::with_capacity(frags.len());
    for frag in frags {
        let mut buf = Vec::with_capacity(1 + frag.len());
        buf.push(TUN_FRAME_FRAG);
        buf.extend_from_slice(&frag);
        out.push(buf.into());
    }
    Ok(out)
}

pub struct PeerMesh {
    endpoint: Arc<PeerQuinnEndpoint>,
    file_tls: quinn::ClientConfig,
    file_sessions: StdMutex<Vec<(u64, Weak<BoundQuinnSession>)>>,
    udp_socket: Arc<RelayMuxUdpSocket>,
    local_addr: SocketAddr,
    self_peer_id: PeerId,
    control_addr: SocketAddr,
    control_tls: bool,
    control_loopback: bool,
    public_addr: Option<SocketAddr>,
    relay_addr: StdMutex<Option<SocketAddr>>,
    tcp_bridge_addr: StdMutex<Option<SocketAddr>>,
    reflexive_addr: StdMutex<Option<SocketAddr>>,
    relay_lease_until: AtomicU64,
    repair_epoch: AtomicU64,
    enable_tun: bool,
    force_relay: AtomicBool,
    force_tcp_relay: AtomicBool,
    tun_status: StdMutex<TunStatus>,
    tun_bridge: TunBridgeSlot,
    peer_vips: Arc<StdMutex<HashMap<PeerId, IpAddr>>>,
    vip_to_peer: Arc<StdMutex<HashMap<IpAddr, PeerId>>>,
    allowed: PeerAllowlist,
    active_epoch: Arc<AtomicU64>,
    active_network_id: Arc<StdMutex<[u8; 16]>>,
    sessions: Arc<StdMutex<HashMap<PeerId, ActiveMeshSession>>>,
    standby_sessions: Arc<StdMutex<HashMap<PeerId, ActiveMeshSession>>>,
    dedup_windows: PeerDedupWindows,
    preferred_policy: StdMutex<Policy>,
    policy_tx: watch::Sender<Policy>,
    redundancy_breaker_tripped: Arc<AtomicBool>,
    session_hook: StdMutex<Option<SessionAttachedHook>>,
    dial_sem: Arc<Semaphore>,
    accept_sem: Arc<Semaphore>,
    dialing: Arc<StdMutex<HashSet<(PeerId, SocketAddr)>>>,
    next_dial_after: Arc<StdMutex<HashMap<PeerId, Instant>>>,
    direct_backoff_until: Arc<StdMutex<HashMap<PeerId, Instant>>>,
    draining_sessions: Arc<StdMutex<Vec<DrainingSession>>>,
    failover_notify: Arc<tokio::sync::Notify>,
}

impl PeerMesh {
    fn repair_hook(self: &Arc<Self>, control: Arc<ControlBridge>) -> RepairHook {
        let mesh = self.clone();
        Box::new(move || {
            // The first mesh poll may still be pending after a successful join.
            let epoch = control.active_room_epoch().ok_or(ErrorCode::NotFound)?;
            mesh.repair_epoch.store(epoch, Ordering::Release);
            mesh.failover_notify.notify_one();
            Ok(())
        })
    }

    pub fn bind_for_control(control: &ControlBridge) -> io::Result<Arc<Self>> {
        Self::bind_for_control_with_opts(control, 0, None, None, false)
    }

    pub fn bind_for_control_with_opts(
        control: &ControlBridge,
        listen_port: u16,
        relay_addr: Option<SocketAddr>,
        public_addr: Option<SocketAddr>,
        enable_tun: bool,
    ) -> io::Result<Arc<Self>> {
        let control_addr = control.endpoint_addr();
        let control_tls = control.endpoint_is_tls();
        let control_loopback = control.endpoint_is_loopback();
        let bind_ip = if !control_tls && control_loopback {
            match control_addr.ip() {
                IpAddr::V4(_) => IpAddr::V4(Ipv4Addr::LOCALHOST),
                IpAddr::V6(_) => IpAddr::V6(Ipv6Addr::LOCALHOST),
            }
        } else {
            IpAddr::V4(Ipv4Addr::UNSPECIFIED)
        };
        let udp_socket = RelayMuxUdpSocket::bind(SocketAddr::new(bind_ip, listen_port))?;
        let allowed: PeerAllowlist = Arc::new(RwLock::new(HashSet::new()));
        let (server_cfg, client_cfg) =
            quinn_mesh_configs(&control.device_key(), allowed.clone(), ALPN_PEER_QB)
                .map_err(|e| io::Error::other(format!("mesh TLS config failed: {e}")))?;
        let (_, file_tls) =
            quinn_mesh_configs(&control.device_key(), allowed.clone(), ALPN_FILE)
                .map_err(|e| io::Error::other(format!("file TLS config failed: {e}")))?;
        let endpoint =
            PeerQuinnEndpoint::from_socket(udp_socket.clone(), Some(server_cfg), Some(client_cfg))
                .map_err(|e| io::Error::other(format!("mesh QUIC bind failed: {e}")))?;
        let local_addr = endpoint
            .local_addr()
            .map_err(|e| io::Error::other(format!("mesh local_addr failed: {e}")))?;
        let init_policy = default_policy();
        let (policy_tx, _) = watch::channel(init_policy.clone());
        Ok(Arc::new(Self {
            endpoint: Arc::new(endpoint),
            file_tls,
            file_sessions: StdMutex::default(),
            udp_socket,
            local_addr,
            self_peer_id: control.self_peer_id(),
            control_addr,
            control_tls,
            control_loopback,
            public_addr,
            relay_addr: StdMutex::new(relay_addr),
            tcp_bridge_addr: StdMutex::new(None),
            reflexive_addr: StdMutex::new(None),
            relay_lease_until: AtomicU64::new(0),
            repair_epoch: AtomicU64::new(0),
            enable_tun,
            force_relay: AtomicBool::new(false),
            force_tcp_relay: AtomicBool::new(false),
            tun_status: StdMutex::new(TunStatus::disabled(None)),
            tun_bridge: Arc::new(StdMutex::new(None)),
            peer_vips: Arc::new(StdMutex::new(HashMap::new())),
            vip_to_peer: Arc::new(StdMutex::new(HashMap::new())),
            allowed,
            active_epoch: Arc::new(AtomicU64::new(0)),
            active_network_id: Arc::new(StdMutex::new([0u8; 16])),
            sessions: Arc::new(StdMutex::new(HashMap::new())),
            standby_sessions: Arc::new(StdMutex::new(HashMap::new())),
            dedup_windows: Arc::new(StdMutex::new(HashMap::new())),
            preferred_policy: StdMutex::new(init_policy),
            policy_tx,
            redundancy_breaker_tripped: Arc::new(AtomicBool::new(false)),
            session_hook: StdMutex::new(None),
            dial_sem: Arc::new(Semaphore::new(MAX_INFLIGHT_MESH_DIALS)),
            accept_sem: Arc::new(Semaphore::new(MAX_INFLIGHT_MESH_HANDSHAKES)),
            dialing: Arc::new(StdMutex::new(HashSet::new())),
            next_dial_after: Arc::new(StdMutex::new(HashMap::new())),
            direct_backoff_until: Arc::new(StdMutex::new(HashMap::new())),
            draining_sessions: Arc::new(StdMutex::new(Vec::new())),
            failover_notify: Arc::new(tokio::sync::Notify::new()),
        }))
    }

    pub fn apply_policy(&self, preferred: &Policy) -> Policy {
        *self
            .preferred_policy
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = preferred.clone();
        self.policy_tx.send_replace(preferred.clone());
        self.effective_policy()
    }

    pub fn effective_policy(&self) -> Policy {
        let preferred = self
            .preferred_policy
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let tun_active = self
            .tun_status
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .active;
        let has_standby_path = self.has_any_standby_session();
        let breaker_tripped = self.redundancy_breaker_tripped.load(Ordering::Acquire);
        compute_effective_policy(&preferred, tun_active, has_standby_path, breaker_tripped)
    }

    pub fn tun_is_active(&self) -> bool {
        self.tun_status
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .active
    }

    fn wants_standby_redundancy(&self) -> bool {
        let p = self
            .preferred_policy
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        redundancy_goal_for_policy(&p) != RedundancyGoal::Disabled
    }

    fn has_any_standby_session(&self) -> bool {
        self.standby_sessions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .any(|e| !e.session.is_closed())
    }

    fn has_standby_session(&self, peer_id: &PeerId, room_epoch: u64) -> bool {
        self.standby_sessions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(peer_id)
            .is_some_and(|e| e.room_epoch == room_epoch && !e.session.is_closed())
    }

    pub fn relay_addr(&self) -> Option<SocketAddr> {
        *self.relay_addr.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn tcp_bridge_addr(&self) -> Option<SocketAddr> {
        *self
            .tcp_bridge_addr
            .lock()
            .unwrap_or_else(|e| e.into_inner())
    }

    pub fn set_tcp_bridge_addr(&self, addr: Option<SocketAddr>) {
        *self
            .tcp_bridge_addr
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = addr;
    }

    pub fn set_force_relay(&self, force: bool) {
        self.force_relay.store(force, Ordering::Release);
    }

    pub fn set_force_tcp_relay(&self, force: bool) {
        self.force_tcp_relay.store(force, Ordering::Release);
    }

    pub fn force_tcp_relay(&self) -> bool {
        self.force_tcp_relay.load(Ordering::Acquire)
    }

    pub fn force_relay(&self) -> bool {
        self.force_relay.load(Ordering::Acquire)
    }

    pub fn sync_peer_vips(&self, map: HashMap<PeerId, IpAddr>) {
        let mut rev = HashMap::with_capacity(map.len());
        for (&peer, &ip) in &map {
            rev.insert(ip, peer);
        }
        *self.peer_vips.lock().unwrap_or_else(|e| e.into_inner()) = map;
        *self.vip_to_peer.lock().unwrap_or_else(|e| e.into_inner()) = rev;
    }

    pub fn set_reflexive_addr(&self, addr: Option<SocketAddr>) {
        *self
            .reflexive_addr
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = addr;
    }

    pub fn udp_socket(&self) -> &Arc<RelayMuxUdpSocket> {
        &self.udp_socket
    }

    pub fn net_status(&self) -> ara_proto::ipc::v2::NetStatus {
        let public_addr = self
            .reflexive_addr
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .or(self.public_addr)
            .map(|a| a.to_string());
        let relay_addr = self.relay_addr().map(|a| a.to_string());
        let tun = self
            .tun_status
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let local_addrs = self
            .build_publish_candidates()
            .into_iter()
            .map(|a| a.to_string())
            .collect();
        let mut paths: Vec<_> = self
            .sessions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .filter(|s| !s.session.is_closed())
            .map(|s| s.path_kind)
            .collect();
        paths.sort_unstable_by_key(|kind| *kind as u8);
        paths.dedup();
        let connected = paths.iter().any(|p| {
            matches!(
                p,
                PathKind::RelayPair | PathKind::TcpRelay | PathKind::UdpRelay
            )
        });
        ara_proto::ipc::v2::NetStatus {
            tun_active: tun.active,
            tun_status: tun.detail,
            relay_connected: connected,
            relay_addr: relay_addr.clone(),
            public_addr,
            local_addrs,
            relay_configured: relay_addr.is_some(),
            relay_probe_ok: self
                .reflexive_addr
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .is_some(),
            relay_lease_active: self.relay_lease_until.load(Ordering::Acquire) > unix_now_secs(),
            active_path_summary: (!paths.is_empty()).then(|| {
                paths
                    .iter()
                    .map(|p| format!("{p:?}"))
                    .collect::<Vec<_>>()
                    .join(",")
            }),
        }
    }

    fn publish_probe_targets(&self) -> Vec<SocketAddr> {
        let mut probe_targets = Vec::with_capacity(2);
        probe_targets.push(self.control_addr);
        if let Some(relay) = self.relay_addr() {
            probe_targets.push(relay);
        }
        probe_targets
    }

    pub fn build_publish_candidates(&self) -> Vec<SocketAddr> {
        if !self.control_tls && self.control_loopback {
            return vec![self.local_addr];
        }
        let mut out = Vec::new();
        {
            let mut push_unique = |addr: SocketAddr| {
                if addr.port() != 0
                    && !addr.ip().is_unspecified()
                    && !addr.ip().is_multicast()
                    && !out.contains(&addr)
                {
                    out.push(addr);
                }
            };
            if let Some(pub_addr) = self.public_addr {
                push_unique(pub_addr);
            }
            if let Some(refl) = *self
                .reflexive_addr
                .lock()
                .unwrap_or_else(|e| e.into_inner())
            {
                push_unique(refl);
            }
            let port = self.local_addr.port();
            let probe_targets = self.publish_probe_targets();
            for lan_ip in discover_local_lan_ips_for(&probe_targets) {
                push_unique(SocketAddr::new(lan_ip, port));
            }
        }
        let port = self.local_addr.port();
        if self.local_addr.ip().is_loopback() || self.control_loopback || out.is_empty() {
            let lo = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port);
            if !out.contains(&lo) {
                out.push(lo);
            }
        }
        out
    }

    pub fn sync_tun(&self, local_vip: Option<&str>) {
        if !self.enable_tun {
            *self.tun_status.lock().unwrap_or_else(|e| e.into_inner()) =
                TunStatus::disabled(local_vip.map(str::to_owned));
            *self.tun_bridge.lock().unwrap_or_else(|e| e.into_inner()) = None;
            return;
        }
        let Some(vip) = local_vip else {
            *self.tun_bridge.lock().unwrap_or_else(|e| e.into_inner()) = None;
            *self.tun_status.lock().unwrap_or_else(|e| e.into_inner()) = TunStatus {
                active: false,
                address: None,
                detail: "用户态模式（等待分配虚拟 IP）".to_owned(),
            };
            return;
        };
        let same_vip = self
            .tun_bridge
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .is_some_and(|(cur, _)| cur == vip);
        if same_vip {
            return;
        }
        let (opened, status) = OptionalTunBridge::try_open(vip);
        *self.tun_status.lock().unwrap_or_else(|e| e.into_inner()) = status;
        if let Some((bridge, mut rx)) = opened {
            let local_ip = bridge.local_ip();
            let bridge = Arc::new(bridge);
            let bridge_weak: Weak<OptionalTunBridge> = Arc::downgrade(&bridge);
            *self.tun_bridge.lock().unwrap_or_else(|e| e.into_inner()) =
                Some((vip.to_owned(), bridge));
            let sessions = self.sessions.clone();
            let standby_sessions = self.standby_sessions.clone();
            let vip_to_peer = self.vip_to_peer.clone();
            let active_epoch = self.active_epoch.clone();
            let active_network_id = self.active_network_id.clone();
            let mut policy_rx = self.policy_tx.subscribe();
            let breaker_flag = self.redundancy_breaker_tripped.clone();
            let init_policy = policy_rx.borrow().clone();
            let init_net = *active_network_id.lock().unwrap_or_else(|e| e.into_inner());
            let init_epoch = active_epoch.load(Ordering::Acquire);
            tokio::spawn(async move {
                let start_inst = Instant::now();
                let mut cur_policy = init_policy;
                let mut cur_mode = Mode::try_from(cur_policy.mode).unwrap_or(Mode::Auto);
                let mut split_enabled = cur_policy.tcp_split && cur_mode != Mode::LowLatency;
                let mut red_goal = redundancy_goal_for_policy(&cur_policy);
                let allow_split = Arc::new(AtomicBool::new(split_enabled));
                let mut ingress = ProductionTcpSplitIngress::new(
                    FlowScope {
                        network_id: init_net,
                        peer_id: PeerId([0u8; 32]),
                        generation: init_epoch,
                    },
                    TunSplitAccessPolicy {
                        local_ip,
                        vip_to_peer: vip_to_peer.clone(),
                        allow_split: allow_split.clone(),
                    },
                    start_inst,
                );
                ingress.policy_mut().set_force_raw(!split_enabled);

                let (split_evt_tx, mut split_evt_rx) = mpsc::channel::<SplitFlowEvent>(256);
                let mut split_flows: HashMap<FlowId, SplitFlowState> = HashMap::new();
                let mut split_tuples: HashSet<(SocketAddr, SocketAddr)> = HashSet::new();
                let mut split_read_buf = vec![0u8; 8 * 1024];

                let mut drr = PeerDrrScheduler::new(64);
                let mut drr_payloads: HashMap<(PeerId, u64), (Instant, TrafficClass, Bytes)> =
                    HashMap::new();
                let mut drr_seq_by_peer: HashMap<PeerId, u64> = HashMap::new();
                let mut frag_seq_by_peer: HashMap<PeerId, u64> = HashMap::new();
                let mut red_seq_by_flow: HashMap<(PeerId, FlowId), u64> = HashMap::new();
                let mut red_controllers: HashMap<PeerId, RedundancyController> = HashMap::new();
                let mut red_budget = RedundancyBudgetGate::default();
                let mut min_rtt_by_path: HashMap<(PeerId, u64), Duration> = HashMap::new();
                let mut last_stats_by_path: HashMap<(PeerId, u64), (u64, u64)> = HashMap::new();
                let mut last_independent_loss = HashMap::new();
                let mut clock_samples = HashMap::new();
                let mut window_sec = 0u64;
                let mut window_tick = tokio::time::interval(Duration::from_secs(1));
                window_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                let mut pump_tick = tokio::time::interval(Duration::from_millis(2));
                pump_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                let mut last_warn: HashMap<&'static str, Instant> = HashMap::new();
                let mut note_drop = |reason: &'static str, len: usize, max_dgram: Option<usize>| {
                    metrics::counter!("ara_tun_tx_dropped_total", "reason" => reason).increment(1);
                    let now = Instant::now();
                    if last_warn
                        .get(reason)
                        .is_none_or(|t| now.saturating_duration_since(*t) >= Duration::from_secs(1))
                    {
                        last_warn.insert(reason, now);
                        tracing::warn!(reason, len, max_dgram = ?max_dgram, "dropped outbound TUN packet");
                    }
                };

                loop {
                    let need_pump = !drr_payloads.is_empty() || !split_flows.is_empty();
                    let mut batch: Vec<ara_proto::PacketBuffer> = Vec::new();
                    tokio::select! {
                        biased;
                        changed = policy_rx.changed() => {
                            if changed.is_ok() {
                                cur_policy = policy_rx.borrow_and_update().clone();
                                cur_mode = Mode::try_from(cur_policy.mode).unwrap_or(Mode::Auto);
                                split_enabled = cur_policy.tcp_split && cur_mode != Mode::LowLatency;
                                allow_split.store(split_enabled, Ordering::Release);
                                ingress.policy_mut().set_force_raw(!split_enabled);
                                red_goal = redundancy_goal_for_policy(&cur_policy);
                                for ctrl in red_controllers.values_mut() {
                                    ctrl.set_goal(red_goal);
                                }
                            }
                        }
                        evt = split_evt_rx.recv() => {
                            if let Some(evt) = evt {
                                let now = Instant::now();
                                match evt {
                                    SplitFlowEvent::OpenResult { flow_id, reply } => {
                                        ingress.notify_open_result(flow_id, reply, now);
                                        if reply == SplitOpenReply::Ok {
                                            if let Some(st) = split_flows.get_mut(&flow_id) {
                                                st.open_accepted = true;
                                            }
                                        } else if let Some(st) = split_flows.remove(&flow_id) {
                                            split_tuples.remove(&st.tuple);
                                        }
                                    }
                                    SplitFlowEvent::RemoteData { flow_id, data, credit } => {
                                        if let Some(st) = split_flows.get_mut(&flow_id)

                                        {
                                            st.pending_down.push_back((data, credit));
                                        }
                                    }
                                    SplitFlowEvent::RemoteEof { flow_id } => {
                                        if let Some(st) = split_flows.get_mut(&flow_id) {
                                            st.remote_eof = true;
                                        }
                                    }
                                    SplitFlowEvent::Abort { flow_id, reason } => {
                                        ingress.abort_flow(flow_id, reason, now);
                                        if let Some(st) = split_flows.remove(&flow_id) {
                                            split_tuples.remove(&st.tuple);
                                        }
                                    }
                                }
                            }
                        }
                        pkt = rx.recv() => {
                            let Some(first) = pkt else {
                                break;
                            };
                            batch.push(first);
                            while batch.len() < 32 {
                                match rx.try_recv() {
                                    Ok(next) => batch.push(next),
                                    Err(_) => break,
                                }
                            }
                        }
                        _ = window_tick.tick() => {
                            window_sec = window_sec.saturating_add(1);
                            let mut total_sent = 0u64;
                            let mut total_lost = 0u64;
                            let mut rtt_sum_us = 0u128;
                            let mut rtt_cnt = 0u64;
                            let mut any_breaker = false;
                            let primary_snaps: Vec<(PeerId, u64, PathKind, ara_transport::TransportStatsSnapshot, usize)> = {
                                let guard = sessions.lock().unwrap_or_else(|e| e.into_inner());
                                guard
                                    .iter()
                                    .filter(|(_, e)| !e.session.is_closed())
                                    .map(|(&pid, e)| {
                                        (
                                            pid,
                                            e.path_id,
                                            e.path_kind,
                                            e.session.stats_snapshot(),
                                            e.session.datagram_send_buffer_space(),
                                        )
                                    })
                                    .collect()
                            };
                            let standby_snaps: HashMap<PeerId, (u64, PathKind, ara_transport::TransportStatsSnapshot, usize)> = {
                                let guard = standby_sessions.lock().unwrap_or_else(|e| e.into_inner());
                                guard
                                    .iter()
                                    .filter(|(_, e)| !e.session.is_closed())
                                    .map(|(&pid, e)| {
                                        (
                                            pid,
                                            (
                                                e.path_id,
                                                e.path_kind,
                                                e.session.stats_snapshot(),
                                                e.session.datagram_send_buffer_space(),
                                            ),
                                        )
                                    })
                                    .collect()
                            };
                            let sample_time=Instant::now();
                            let paths:HashSet<_>=primary_snaps.iter().map(|s|(s.0,s.1))
                                .chain(standby_snaps.iter().map(|(peer,s)|(*peer,s.0))).collect();
                            min_rtt_by_path.retain(|k,_|paths.contains(k));
                            last_stats_by_path.retain(|k,_|paths.contains(k));
                            last_independent_loss.retain(|_,at:&mut Instant|sample_time.saturating_duration_since(*at)<Duration::from_secs(10));
                            clock_samples.clear();
                            for (pid, path_id, p_kind, snap, p_space) in primary_snaps {
                                let (prev_s, prev_l) = last_stats_by_path
                                    .insert((pid, path_id), (snap.sent_packets, snap.lost_packets))
                                    .unwrap_or((snap.sent_packets, snap.lost_packets));
                                let ds = snap.sent_packets.saturating_sub(prev_s);
                                let dl = snap.lost_packets.saturating_sub(prev_l).min(ds);
                                total_sent = total_sent.saturating_add(ds);
                                total_lost = total_lost.saturating_add(dl);
                                if !snap.rtt.is_zero() {
                                    rtt_sum_us = rtt_sum_us.saturating_add(snap.rtt.as_micros());
                                    rtt_cnt = rtt_cnt.saturating_add(1);
                                }
                                let p_min = min_rtt_by_path
                                    .entry((pid, path_id))
                                    .and_modify(|m| *m = (*m).min(snap.rtt))
                                    .or_insert(snap.rtt);
                                let p_q = snap.rtt.saturating_sub(*p_min);
                                let ctrl = red_controllers
                                    .entry(pid)
                                    .or_insert_with(|| RedundancyController::new(red_goal));
                                if let Some((s_pid, s_kind, s_snap, s_space)) = standby_snaps.get(&pid) {
                                    let (sp_s, sp_l) = last_stats_by_path
                                        .insert((pid, *s_pid), (s_snap.sent_packets, s_snap.lost_packets))
                                        .unwrap_or((s_snap.sent_packets, s_snap.lost_packets));
                                    let s_ds = s_snap.sent_packets.saturating_sub(sp_s);
                                    let s_dl = s_snap.lost_packets.saturating_sub(sp_l).min(s_ds);
                                    let s_min = min_rtt_by_path
                                        .entry((pid, *s_pid))
                                        .and_modify(|m| *m = (*m).min(s_snap.rtt))
                                        .or_insert(s_snap.rtt);
                                    let s_q = s_snap.rtt.saturating_sub(*s_min);
                                    let p_lossy = ds >= 10 && dl * 100 >= ds * 5;
                                    let s_lossy = s_ds >= 10 && s_dl * 100 >= s_ds * 5;
                                    let joint_congestion = p_lossy && s_lossy;
                                    let pair=(pid,path_id,*s_pid);
                                    if s_dl>0 || p_kind==*s_kind {
                                        last_independent_loss.remove(&pair);
                                    } else if dl>0 && s_ds>0 {
                                        last_independent_loss.insert(pair,sample_time);
                                    }
                                    // Both admission samples use the sender's monotonic clock. Never infer remote arrival times.
                                    if snap.udp_rx_datagrams>0 && s_snap.udp_rx_datagrams>0 && !s_snap.rtt.is_zero() {
                                        clock_samples.insert(pair,ClockMapping{
                                            epoch:*s_pid, valid_from:sample_time,
                                            valid_until:sample_time+Duration::from_secs(2),
                                            max_error:s_snap.rtt, verified:!snap.rtt.is_zero(),
                                        });
                                    }
                                    let relay_overload = *s_space == 0 || (s_ds >= 10 && s_dl * 10 >= s_ds);
                                    ctrl.observe_path_conditions(p_q, s_q, joint_congestion, relay_overload);
                                    if ctrl.breaker().is_some() {
                                        let triggers_cleared = p_q < ara_core::redundancy::BREAKER_QUEUE_HIGH
                                            && s_q < ara_core::redundancy::BREAKER_QUEUE_HIGH
                                            && !joint_congestion
                                            && !relay_overload
                                            && p_space > 0;
                                        let healthy = !s_lossy;
                                        let independent = *s_kind != p_kind && s_ds>0;
                                        let _ = ctrl.record_probe_window(
                                            triggers_cleared,
                                            healthy,
                                            independent,
                                            s_dl==0 && (dl>0 || s_snap.rtt<=snap.rtt),
                                        );
                                    }
                                }
                                if ctrl.breaker().is_some() {
                                    any_breaker = true;
                                }
                            }
                            breaker_flag.store(any_breaker, Ordering::Release);
                            let avg_rtt = (rtt_cnt > 0)
                                .then(|| Duration::from_micros((rtt_sum_us / u128::from(rtt_cnt)) as u64));
                            ingress.policy_mut().record_window(SplitPolicyWindow {
                                window_sec,
                                sent_packets: total_sent,
                                lost_packets: total_lost,
                                avg_rtt,
                                tcp_degraded: split_enabled && cur_mode == Mode::Throughput,
                            });
                        }
                        _ = pump_tick.tick(), if need_pump => {}
                    }

                    let now = Instant::now();
                    let cur_net = *active_network_id.lock().unwrap_or_else(|e| e.into_inner());
                    let cur_epoch = active_epoch.load(Ordering::Acquire);

                    for pkt in batch {
                        let raw: &[u8] = pkt.as_ref();
                        let Some(meta) = classify_tun_packet(raw, cur_mode) else {
                            continue;
                        };
                        if meta.src_ip != local_ip {
                            continue;
                        }
                        let Some(target_peer) = vip_to_peer
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .get(&meta.dst_ip)
                            .copied()
                        else {
                            continue;
                        };

                        // C. ProductionTcpSplitIngress: intercept new SYNs (when split enabled) & active split tuples.
                        let mut consumed_by_split = false;
                        if let Some((src_sa, dst_sa, is_first_syn)) = meta.tcp_tuple {
                            let is_active_split = split_tuples.contains(&(src_sa, dst_sa));
                            if is_active_split || (split_enabled && is_first_syn) {
                                ingress.set_active_scope(FlowScope {
                                    network_id: cur_net,
                                    peer_id: target_peer,
                                    generation: cur_epoch,
                                });
                                let ip_pkt = IpPacket {
                                    flow_id: meta.flow_id,
                                    class: meta.class,
                                    payload: Bytes::copy_from_slice(raw),
                                };
                                match ingress.ingest(&ip_pkt, now) {
                                    TcpDisposition::Consumed => {
                                        consumed_by_split = true;
                                    }
                                    TcpDisposition::Bypass => {}
                                    TcpDisposition::Rejected(_) => {
                                        if is_active_split {
                                            consumed_by_split = true;
                                        }
                                    }
                                }
                            }
                        }
                        if consumed_by_split {
                            continue;
                        }

                        // A. PeerDrrScheduler: enqueue non-split packets by peer & traffic class (P1 > P2 > P3).
                        let dseq = drr_seq_by_peer.entry(target_peer).or_insert(0);
                        *dseq = dseq.wrapping_add(1).max(1);
                        let item = ScheduledItem {
                            flow_id: meta.flow_id,
                            class: meta.class,
                            wire_bytes: raw.len(),
                            enqueued_at: now,
                            sequence: *dseq,
                        };
                        match drr.enqueue(target_peer, item) {
                            Ok(()) => {
                                drr_payloads.insert(
                                    (target_peer, item.sequence),
                                    (now, meta.class, Bytes::copy_from_slice(raw)),
                                );
                            }
                            Err(_) => {
                                note_drop("drr_queue_full", raw.len(), None);
                            }
                        }
                    }

                    // Drain newly admitted split opens into QUIC `StreamHeader::Split` streams.
                    while let Some(open) = ingress.pop_pending_open() {
                        let flow_id = open.header.flow_id;
                        let tuple = split_header_tuple(&open.header);
                        let sess = sessions
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .get(&open.scope.peer_id)
                            .filter(|e| !e.session.is_closed())
                            .map(|e| e.session.clone());
                        if let Some(sess) = sess {
                            let (up_tx, up_rx) = mpsc::channel(16);
                            split_tuples.insert(tuple);
                            split_flows.insert(
                                flow_id,
                                SplitFlowState {
                                    tuple,
                                    up_tx: Some(up_tx),
                                    pending_down: VecDeque::new(),
                                    remote_eof: false,
                                    remote_eof_applied: false,
                                    open_accepted: false,
                                },
                            );
                            spawn_split_flow_task(sess, open.header, up_rx, split_evt_tx.clone());
                        } else {
                            ingress.notify_open_result(
                                flow_id,
                                SplitOpenReply::Err(ErrorCode::NotFound),
                                now,
                            );
                        }
                    }

                    // Pump active split flow bytes between smoltcp shards and QUIC streams.
                    let mut dead_split_flows = Vec::new();
                    for (&flow_id, st) in split_flows.iter_mut() {
                        if !st.open_accepted {
                            continue;
                        }
                        while let Some((front, _)) = st.pending_down.front_mut() {
                            match ingress.write_to_local(flow_id, front, now) {
                                Ok(0) => break,
                                Ok(n) if n >= front.len() => {
                                    st.pending_down.pop_front();
                                }
                                Ok(n) => {
                                    *front = front.slice(n..);
                                    break;
                                }
                                Err(_) => {
                                    dead_split_flows.push(flow_id);
                                    break;
                                }
                            }
                        }
                        if st.remote_eof && !st.remote_eof_applied && st.pending_down.is_empty() {
                            let _ = ingress.close_local_write(flow_id, now);
                            st.remote_eof_applied = true;
                        }
                        if let Some(up_tx) = st.up_tx.as_ref() {
                            let mut eof = false;
                            let mut failed = false;
                            while let Ok(permit) = up_tx.try_reserve() {
                                match ingress.read_from_local(flow_id, &mut split_read_buf, now) {
                                    Ok(Some(0)) => break,
                                    Ok(Some(n)) => {
                                        permit.send(Bytes::copy_from_slice(&split_read_buf[..n]));
                                    }
                                    Ok(None) => {
                                        eof = true;
                                        break;
                                    }
                                    Err(_) => {
                                        failed = true;
                                        break;
                                    }
                                }
                            }
                            if eof || failed {
                                st.up_tx = None;
                            }
                            if failed {
                                dead_split_flows.push(flow_id);
                            }
                        }
                        if st.up_tx.is_none() && st.remote_eof_applied {
                            dead_split_flows.push(flow_id);
                        }
                    }
                    for fid in dead_split_flows {
                        if let Some(st) = split_flows.remove(&fid) {
                            split_tuples.remove(&st.tuple);
                        }
                    }

                    // Inject smoltcp split replies (SYN-ACK / ACK / payload / FIN / RST) back to local TUN.
                    if let Some(b) = bridge_weak.upgrade() {
                        while let Some(reply_pkt) = ingress.poll(now) {
                            if let Some((src_ip, _)) = parse_ip_endpoints(&reply_pkt.payload) {
                                let valid_peer_src = vip_to_peer
                                    .lock()
                                    .unwrap_or_else(|e| e.into_inner())
                                    .contains_key(&src_ip);
                                if valid_peer_src {
                                    b.write_from_peer(src_ip, &reply_pkt.payload);
                                }
                            }
                        }
                    } else {
                        break;
                    }

                    // Drain DRR queues in bounded rounds, applying P1 Redundancy dual-send when permitted.
                    let round = drr.run_round(
                        now,
                        ROUND_MAX_ATTEMPTS,
                        ROUND_MAX_BYTES,
                        ROUND_MAX_DURATION,
                        |target_peer, item| {
                            let Some((_, _, raw)) =
                                drr_payloads.get(&(target_peer, item.sequence)).cloned()
                            else {
                                return SendAttemptOutcome::Failed;
                            };
                            let primary_opt = sessions
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .get(&target_peer)
                                .filter(|e| !e.session.is_closed())
                                .map(|e| (e.session.clone(), e.path_kind, e.path_id));
                            let Some((sess, primary_kind, primary_path_id)) = primary_opt else {
                                drr_payloads.remove(&(target_peer, item.sequence));
                                return SendAttemptOutcome::Failed;
                            };
                            let Some(max_dgram) = sess.max_datagram_size() else {
                                note_drop("unsupported", raw.len(), None);
                                drr_payloads.remove(&(target_peer, item.sequence));
                                return SendAttemptOutcome::Failed;
                            };

                            // B. RedundancyController + RedundancyBudgetGate for P1 Realtime dual-send.
                            if item.class == TrafficClass::Realtime
                                && raw.len() <= REDUNDANCY_MAX_PAYLOAD_BYTES
                                && red_goal != RedundancyGoal::Disabled
                            {
                                let standby_opt = standby_sessions
                                    .lock()
                                    .unwrap_or_else(|e| e.into_inner())
                                    .get(&target_peer)
                                    .filter(|e| {
                                        !e.session.is_closed() && e.path_kind != primary_kind
                                    })
                                    .map(|e| (e.session.clone(), e.path_id, e.path_kind));
                                if let Some((standby_sess, s_path_id, s_kind)) = standby_opt {
                                    let ctrl = red_controllers
                                        .entry(target_peer)
                                        .or_insert_with(|| RedundancyController::new(red_goal));
                                    let wire_bytes = TUN_REDUNDANT_HDR_LEN + raw.len();
                                    let backup_fits = standby_sess
                                        .max_datagram_size()
                                        .is_some_and(|m| m >= wire_bytes);
                                    if ctrl.is_copy_allowed()
                                        && max_dgram >= wire_bytes
                                        && backup_fits
                                    {
                                        let backup_prop = min_rtt_by_path
                                            .get(&(target_peer, s_path_id))
                                            .copied()
                                            .map(|r| r / 2)
                                            .or_else(|| Some(standby_sess.rtt() / 2));
                                        let req = CopyRequest {
                                            peer_id: target_peer,
                                            flow_id: item.flow_id,
                                            class: TrafficClass::Realtime,
                                            payload_len: raw.len(),
                                            wire_bytes,
                                            primary_committed: true,
                                            backup_mtu_fits: backup_fits,
                                            goal: ctrl.goal(),
                                            shared_fate: s_kind == primary_kind,
                                            independent_loss_confirmed: last_independent_loss.contains_key(&(target_peer,primary_path_id,s_path_id)),
                                            backup_prop_lower: backup_prop,
                                            clock: clock_samples.get(&(target_peer,primary_path_id,s_path_id)).copied(),
                                            now,
                                        };
                                        if red_budget.try_admit(req).is_ok() {
                                            if sess.datagram_send_buffer_space() < wire_bytes {
                                                return SendAttemptOutcome::Yield;
                                            }
                                            let rseq = red_seq_by_flow
                                                .entry((target_peer, item.flow_id))
                                                .or_insert(0);
                                            *rseq = rseq.wrapping_add(1).max(1);
                                            if let Ok(frame) = encode_tun_redundant_datagram(
                                                item.flow_id,
                                                *rseq,
                                                &raw,
                                                max_dgram,
                                            ) {
                                                match sess.try_send_datagram(frame.clone()) {
                                                    Ok(()) => {
                                                        if standby_sess.try_send_datagram(frame).is_err(){
                                                            ctrl.trip_breaker(ara_core::redundancy::BreakerReason::RelayOverload);
                                                            breaker_flag.store(true,Ordering::Release);
                                                        } else {
                                                            metrics::counter!("ara_tun_tx_redundant_sent_total").increment(1);
                                                        }
                                                        drr_payloads
                                                            .remove(&(target_peer, item.sequence));
                                                        return SendAttemptOutcome::Sent {
                                                            actual_bytes: wire_bytes,
                                                        };
                                                    }
                                                    Err(ErrorCode::Busy) => {
                                                        return SendAttemptOutcome::Yield;
                                                    }
                                                    Err(err) => {
                                                        let reason = match err {
                                                            ErrorCode::InvalidLength => "oversized",
                                                            _ => "unsupported",
                                                        };
                                                        note_drop(
                                                            reason,
                                                            raw.len(),
                                                            Some(max_dgram),
                                                        );
                                                        drr_payloads
                                                            .remove(&(target_peer, item.sequence));
                                                        return SendAttemptOutcome::Failed;
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }

                            let seq = frag_seq_by_peer.entry(target_peer).or_insert(0);
                            let Ok(frames) = encode_tun_datagrams(&raw, max_dgram, seq) else {
                                note_drop("oversized", raw.len(), Some(max_dgram));
                                drr_payloads.remove(&(target_peer, item.sequence));
                                return SendAttemptOutcome::Failed;
                            };
                            let total_bytes: usize = frames.iter().map(Bytes::len).sum();
                            if sess.datagram_send_buffer_space() < total_bytes {
                                return SendAttemptOutcome::Yield;
                            }
                            let mut sent_any = false;
                            for frame in frames {
                                if let Err(err) = sess.try_send_datagram(frame) {
                                    if err == ErrorCode::Busy && !sent_any {
                                        return SendAttemptOutcome::Yield;
                                    }
                                    let reason = match err {
                                        ErrorCode::Busy => "queue_full",
                                        ErrorCode::InvalidLength => "oversized",
                                        _ => "unsupported",
                                    };
                                    note_drop(reason, raw.len(), Some(max_dgram));
                                    drr_payloads.remove(&(target_peer, item.sequence));
                                    return SendAttemptOutcome::Failed;
                                }
                                sent_any = true;
                            }
                            drr_payloads.remove(&(target_peer, item.sequence));
                            SendAttemptOutcome::Sent {
                                actual_bytes: total_bytes,
                            }
                        },
                    );
                    if round.p1_expired > 0 {
                        metrics::counter!("ara_tun_tx_p1_expired_total")
                            .increment(round.p1_expired as u64);
                        drr_payloads.retain(|_, (enq, class, _)| {
                            !(*class == TrafficClass::Realtime
                                && now.saturating_duration_since(*enq) >= P1_MAX_LOCAL_DWELL)
                        });
                    }
                }
                breaker_flag.store(false, Ordering::Release);
            });
        } else {
            *self.tun_bridge.lock().unwrap_or_else(|e| e.into_inner()) = None;
        }
    }

    pub fn session_and_path(&self, peer_id: &PeerId) -> Option<(Arc<BoundQuinnSession>, PathKind)> {
        let guard = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        guard
            .get(peer_id)
            .filter(|entry| !entry.session.is_closed())
            .map(|entry| (entry.session.clone(), entry.path_kind))
    }

    pub fn set_session_attached_hook(&self, hook: SessionAttachedHook) {
        *self.session_hook.lock().unwrap_or_else(|e| e.into_inner()) = Some(hook);
    }

    pub fn session_count(&self) -> usize {
        self.sessions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .len()
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Return the live non-closed `BoundQuinnSession` for a room peer, if connected.
    pub fn session(&self, peer_id: &PeerId) -> Option<Arc<BoundQuinnSession>> {
        let guard = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        guard
            .get(peer_id)
            .filter(|entry| !entry.session.is_closed())
            .map(|entry| entry.session.clone())
    }

    async fn bind_outgoing(
        &self,
        session: ara_transport::QuinnSession,
        control: &ControlBridge,
        ctx: &ActiveRoomMeshContext,
        remote: PeerId,
        handshake_timeout: Duration,
    ) -> Result<BoundQuinnSession, ErrorCode> {
        if session.peer_id()? != remote {
            session
                .connection()
                .close((ErrorCode::Unauthenticated as u32).into(), b"peer mismatch");
            return Err(ErrorCode::Unauthenticated);
        }
        let bind_ctx = session.room_bind_context(self.self_peer_id, ctx.network_id)?;
        let bound = session
            .authorize_with_lock(
                &control.device_key(),
                bind_ctx,
                &ctx.verifier,
                handshake_timeout,
            )
            .await?;
        let still_authorized = control.active_room_epoch() == Some(ctx.epoch)
            && ctx
                .verifier
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .bound_snapshot_version(bound.peer(), unix_now_secs())
                .is_ok();
        if !still_authorized {
            bound.close(ErrorCode::Forbidden);
            return Err(ErrorCode::Forbidden);
        }
        Ok(bound)
    }

    pub fn file_session_count(&self) -> usize {
        self.file_sessions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .filter_map(|(_, s)| s.upgrade())
            .filter(|s| !s.is_closed())
            .count()
    }

    // Only the transfer or incoming router owns a QB. Dropping the sender closes that connection.
    fn track_file_session(
        &self,
        ctx: &ActiveRoomMeshContext,
        bound: BoundQuinnSession,
    ) -> Result<Arc<BoundQuinnSession>, ErrorCode> {
        let mut sessions = self.file_sessions.lock().unwrap_or_else(|e| e.into_inner());
        sessions.retain(|(_, s)| s.upgrade().is_some_and(|s| !s.is_closed()));
        if self.active_epoch.load(Ordering::Acquire) != ctx.epoch
            || !self
                .allowed
                .read()
                .map_err(|_| ErrorCode::Forbidden)?
                .contains(&bound.peer().peer_id())
        {
            return Err(ErrorCode::Forbidden);
        }
        ctx.verifier
            .read()
            .map_err(|_| ErrorCode::Forbidden)?
            .authorize_file(bound.peer(), unix_now_secs())?;
        if sessions.len()
            >= crate::daemon_transfer::MAX_PENDING_INCOMING_OFFERS
                + crate::daemon_transfer::MAX_CONCURRENT_DAEMON_TRANSFERS
        {
            return Err(ErrorCode::Busy);
        }
        let session = Arc::new(bound);
        sessions.push((ctx.epoch, Arc::downgrade(&session)));
        Ok(session)
    }

    pub(crate) async fn file_session(
        &self,
        control: &ControlBridge,
        ctx: &ActiveRoomMeshContext,
        peer: PeerId,
    ) -> Result<Arc<BoundQuinnSession>, ErrorCode> {
        let primary = self.session(&peer).ok_or(ErrorCode::NotFound)?;
        ctx.verifier
            .read()
            .map_err(|_| ErrorCode::Forbidden)?
            .authorize_file(primary.peer(), unix_now_secs())?;
        if primary.alpn().as_deref() != Some(ALPN_PEER_QB) {
            return Ok(primary);
        }
        let open_file_qb = async {
            let _permit = self.dial_sem.try_acquire().map_err(|_| ErrorCode::Busy)?;
            let session = self
                .endpoint
                .connect_with_config(
                    primary.remote_address(),
                    MESH_HANDSHAKE_TIMEOUT,
                    Some(self.file_tls.clone()),
                )
                .await?;
            let bound = self
                .bind_outgoing(session, control, ctx, peer, MESH_HANDSHAKE_TIMEOUT)
                .await?;
            bound.require_alpn(ALPN_FILE)?;
            self.track_file_session(ctx, bound)
        };
        match open_file_qb.await {
            Ok(file_conn) => Ok(file_conn),
            Err(err @ (ErrorCode::Forbidden | ErrorCode::Unauthenticated)) => Err(err),
            Err(err) => {
                if primary.is_closed() {
                    return Err(err);
                }
                ctx.verifier
                    .read()
                    .map_err(|_| ErrorCode::Forbidden)?
                    .authorize_file(primary.peer(), unix_now_secs())?;
                tracing::debug!(?err, peer = %hex::encode(&peer.0[..4]), "dedicated ALPN_FILE session unavailable; falling back to primary session");
                Ok(primary)
            }
        }
    }

    pub fn set_allowlist(&self, peers: &[PeerId]) {
        let mut allowed = self.allowed.write().unwrap_or_else(|e| e.into_inner());
        allowed.clear();
        allowed.extend(peers.iter().copied());
    }

    pub fn clear_all(&self, reason: ErrorCode) {
        self.close_sessions(reason);
        self.udp_socket.clear_routes();
    }

    fn close_sessions(&self, reason: ErrorCode) {
        self.active_epoch.store(0, Ordering::Release);
        *self
            .active_network_id
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = [0u8; 16];
        self.allowed
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
        let mut drained: Vec<Arc<BoundQuinnSession>> = self
            .sessions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .drain()
            .map(|(_, entry)| entry.session)
            .collect();
        drained.extend(
            self.file_sessions
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .drain(..)
                .filter_map(|(_, session)| session.upgrade()),
        );
        drained.extend(
            self.standby_sessions
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .drain()
                .map(|(_, entry)| entry.session),
        );
        drained.extend(
            self.draining_sessions
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .drain(..)
                .map(|(_, _, sess, _)| sess),
        );
        self.dedup_windows
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
        self.redundancy_breaker_tripped
            .store(false, Ordering::Release);
        self.next_dial_after
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
        self.direct_backoff_until
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
        self.set_reflexive_addr(None);
        self.relay_lease_until.store(0, Ordering::Release);
        *self.tun_bridge.lock().unwrap_or_else(|e| e.into_inner()) = None;
        self.peer_vips
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
        self.vip_to_peer
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
        for session in drained {
            session.close(reason);
        }
    }

    pub fn shutdown(&self) {
        // Quinn still needs the relay mapping to deliver CONNECTION_CLOSE until the socket drops.
        self.close_sessions(ErrorCode::NotFound);
        self.endpoint.close(ErrorCode::NotFound);
    }

    fn insert_session(
        &self,
        peer_id: PeerId,
        room_epoch: u64,
        bound: BoundQuinnSession,
    ) -> Result<(), ErrorCode> {
        let path_id = bound.peer().context().path_id.0;
        let remote_addr = bound.remote_address();
        let path_kind = if is_tcp_bridge_synth_addr(remote_addr) {
            PathKind::TcpRelay
        } else if self.udp_socket.relay_hops_for_addr(remote_addr) == Some(2) {
            PathKind::RelayPair
        } else if is_synthetic_relay_addr(remote_addr) {
            PathKind::UdpRelay
        } else {
            PathKind::Direct
        };
        let priority = |k: PathKind| match k {
            PathKind::Direct => 4u8,
            PathKind::UdpRelay => 3,
            PathKind::RelayPair => 2,
            PathKind::TcpRelay => 1,
            PathKind::Offline => 0,
        };
        let is_canonical_side =
            (self.self_peer_id.0 < peer_id.0) == (bound.side() == quinn::Side::Client);
        // Both endpoints must order simultaneous dials identically, even on the non-preferred side.
        let side = bound.side();
        let prefer_new = |current: &ActiveMeshSession| {
            if current.session.side() == side {
                path_id < current.path_id
            } else {
                is_canonical_side
            }
        };
        let new_session = Arc::new(bound);
        enum InsertOutcome {
            Accepted {
                is_primary: bool,
                replaced: Option<(u64, Arc<BoundQuinnSession>)>,
            },
            Rejected(Arc<BoundQuinnSession>, ErrorCode),
        }
        let outcome = {
            // Strict lock order: `sessions` -> `standby_sessions` (never inverted).
            let mut guard = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
            let mut standby = self
                .standby_sessions
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let still_allowed = self.active_epoch.load(Ordering::Acquire) == room_epoch
                && self
                    .allowed
                    .read()
                    .unwrap_or_else(|e| e.into_inner())
                    .contains(&peer_id);
            if !still_allowed {
                InsertOutcome::Rejected(new_session.clone(), ErrorCode::Forbidden)
            } else if !guard.contains_key(&peer_id) && guard.len() >= MAX_MESH_SESSIONS {
                InsertOutcome::Rejected(new_session.clone(), ErrorCode::Busy)
            } else if let Some(existing) = guard.get(&peer_id)
                && existing.room_epoch == room_epoch
                && !existing.session.is_closed()
            {
                if priority(path_kind) < priority(existing.path_kind) {
                    if self.enable_tun && path_kind != existing.path_kind {
                        let accept_standby = match standby.get(&peer_id) {
                            Some(cur)
                                if cur.room_epoch == room_epoch && !cur.session.is_closed() =>
                            {
                                priority(path_kind) > priority(cur.path_kind)
                                    || (priority(path_kind) == priority(cur.path_kind)
                                        && prefer_new(cur))
                            }
                            _ => true,
                        };
                        if accept_standby {
                            let prev = standby
                                .insert(
                                    peer_id,
                                    ActiveMeshSession {
                                        room_epoch,
                                        path_id,
                                        path_kind,
                                        session: new_session.clone(),
                                        last_rtt_ms: None,
                                        jitter_ms: 0,
                                    },
                                )
                                .map(|p| (p.room_epoch, p.session));
                            InsertOutcome::Accepted {
                                is_primary: false,
                                replaced: prev,
                            }
                        } else {
                            InsertOutcome::Rejected(new_session.clone(), ErrorCode::Busy)
                        }
                    } else {
                        InsertOutcome::Rejected(new_session.clone(), ErrorCode::Busy)
                    }
                } else if priority(path_kind) > priority(existing.path_kind) {
                    let prev_primary = guard.insert(
                        peer_id,
                        ActiveMeshSession {
                            room_epoch,
                            path_id,
                            path_kind,
                            session: new_session.clone(),
                            last_rtt_ms: None,
                            jitter_ms: 0,
                        },
                    );
                    let displaced = match prev_primary {
                        Some(old)
                            if old.room_epoch == room_epoch
                                && !old.session.is_closed()
                                && old.path_kind != path_kind =>
                        {
                            // Preserve the displaced lower-priority session (e.g. UdpRelay) as a live standby path.
                            standby
                                .insert(peer_id, old)
                                .map(|p| (p.room_epoch, p.session))
                        }
                        Some(old) => Some((old.room_epoch, old.session)),
                        None => None,
                    };
                    InsertOutcome::Accepted {
                        is_primary: true,
                        replaced: displaced,
                    }
                } else if prefer_new(existing) {
                    let prev = guard
                        .insert(
                            peer_id,
                            ActiveMeshSession {
                                room_epoch,
                                path_id,
                                path_kind,
                                session: new_session.clone(),
                                last_rtt_ms: None,
                                jitter_ms: 0,
                            },
                        )
                        .map(|p| (p.room_epoch, p.session));
                    InsertOutcome::Accepted {
                        is_primary: true,
                        replaced: prev,
                    }
                } else {
                    InsertOutcome::Rejected(new_session.clone(), ErrorCode::Busy)
                }
            } else {
                let prev = guard
                    .insert(
                        peer_id,
                        ActiveMeshSession {
                            room_epoch,
                            path_id,
                            path_kind,
                            session: new_session.clone(),
                            last_rtt_ms: None,
                            jitter_ms: 0,
                        },
                    )
                    .map(|p| (p.room_epoch, p.session));
                InsertOutcome::Accepted {
                    is_primary: true,
                    replaced: prev,
                }
            }
        };
        match outcome {
            InsertOutcome::Rejected(rejected, err) => {
                rejected.close(err);
                Err(err)
            }
            InsertOutcome::Accepted {
                is_primary,
                replaced: prev,
            } => {
                // Keep standby relay route warm after Direct upgrade for 0-control-RTT failover,
                // and gracefully drain same-epoch replaced sessions so in-flight streams finish.
                if let Some((old_epoch, old)) = prev {
                    if old_epoch == room_epoch {
                        let evicted = {
                            let mut draining = self
                                .draining_sessions
                                .lock()
                                .unwrap_or_else(|e| e.into_inner());
                            let evicted = if draining.len() >= 32 {
                                Some(draining.remove(0).2)
                            } else {
                                None
                            };
                            draining.push((peer_id, old_epoch, old, Instant::now()));
                            evicted
                        };
                        if let Some(ev) = evicted {
                            ev.close(ErrorCode::NotFound);
                        }
                    } else {
                        old.close(ErrorCode::NotFound);
                    }
                }
                let monitor_direct =
                    is_primary && path_kind == PathKind::Direct && self.relay_addr().is_some();
                spawn_session_datagram_loop(
                    peer_id,
                    room_epoch,
                    path_id,
                    new_session.clone(),
                    self.peer_vips.clone(),
                    self.tun_bridge.clone(),
                    self.dedup_windows.clone(),
                    monitor_direct,
                    self.next_dial_after.clone(),
                    self.direct_backoff_until.clone(),
                    self.failover_notify.clone(),
                );
                let hook = self
                    .session_hook
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .clone();
                if let Some(cb) = hook {
                    cb(peer_id, room_epoch, path_id, new_session);
                }
                Ok(())
            }
        }
    }

    fn session_path_kind(&self, peer_id: &PeerId, room_epoch: u64) -> Option<PathKind> {
        let guard = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        guard
            .get(peer_id)
            .filter(|e| e.room_epoch == room_epoch && !e.session.is_closed())
            .map(|e| e.path_kind)
    }

    fn has_live_session(&self, peer_id: &PeerId, room_epoch: u64) -> bool {
        let guard = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        guard
            .get(peer_id)
            .is_some_and(|e| e.room_epoch == room_epoch && !e.session.is_closed())
    }

    /// Sample cumulative UDP TX bytes across live mesh sessions and p99 RTT in ms.
    fn sample_mesh_metrics(&self) -> (u64, u32) {
        let guard = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        let mut total_tx = 0u64;
        let mut rtts: Vec<u32> = Vec::with_capacity(guard.len());
        for entry in guard.values() {
            if !entry.session.is_closed() {
                let snap = entry.session.stats_snapshot();
                total_tx = total_tx.saturating_add(snap.udp_tx_bytes);
                rtts.push(u32::try_from(snap.rtt.as_millis()).unwrap_or(u32::MAX));
            }
        }
        rtts.sort_unstable();
        let p99 = if rtts.is_empty() {
            0
        } else {
            let idx = (rtts.len().saturating_mul(99).saturating_sub(1)) / 100;
            rtts[idx.min(rtts.len() - 1)]
        };
        (total_tx, p99)
    }

    /// Reconcile allowlist & live sessions against the verified room context and sample real stats.
    fn reconcile_and_sample_telemetry(
        &self,
        ctx: &ActiveRoomMeshContext,
        now_unix: u64,
    ) -> Vec<(PeerId, PeerStatus)> {
        self.set_allowlist(&ctx.peers);
        self.active_epoch.store(ctx.epoch, Ordering::Release);
        *self
            .active_network_id
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = ctx.network_id;
        let peer_set: HashSet<PeerId> = ctx.peers.iter().copied().collect();
        self.dedup_windows
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .retain(|peer, _| peer_set.contains(peer));
        self.next_dial_after
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .retain(|peer, _| peer_set.contains(peer));
        self.direct_backoff_until
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .retain(|peer, _| peer_set.contains(peer));
        self.udp_socket.retain_routes(&peer_set);
        let mut stale_sessions = Vec::new();
        let mut live_by_peer: HashMap<PeerId, PeerStatus> = HashMap::new();

        {
            // Strict lock order: `sessions` -> `standby_sessions`.
            let mut guard = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
            let mut standby = self
                .standby_sessions
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let mut remove_keys = Vec::new();
            for (&peer_id, entry) in guard.iter() {
                let authorized = ctx
                    .verifier
                    .read()
                    .unwrap_or_else(|e| e.into_inner())
                    .bound_snapshot_version(entry.session.peer(), now_unix)
                    .is_ok();
                if entry.room_epoch != ctx.epoch
                    || !peer_set.contains(&peer_id)
                    || entry.session.is_closed()
                    || !authorized
                {
                    remove_keys.push(peer_id);
                }
            }
            for peer_id in remove_keys {
                if let Some(removed) = guard.remove(&peer_id) {
                    stale_sessions.push(removed.session);
                }
            }
            let mut remove_standby = Vec::new();
            let mut promote_standby = Vec::new();
            for (&peer_id, entry) in standby.iter() {
                let authorized = ctx
                    .verifier
                    .read()
                    .unwrap_or_else(|e| e.into_inner())
                    .bound_snapshot_version(entry.session.peer(), now_unix)
                    .is_ok();
                if entry.room_epoch != ctx.epoch
                    || !peer_set.contains(&peer_id)
                    || entry.session.is_closed()
                    || !authorized
                {
                    remove_standby.push(peer_id);
                } else if !guard.contains_key(&peer_id) {
                    promote_standby.push(peer_id);
                }
            }
            for peer_id in remove_standby {
                if let Some(removed) = standby.remove(&peer_id) {
                    stale_sessions.push(removed.session);
                }
            }
            for peer_id in promote_standby {
                if let Some(promoted) = standby.remove(&peer_id) {
                    guard.insert(peer_id, promoted);
                }
            }
            for (&peer_id, entry) in guard.iter_mut() {
                let snap = entry.session.stats_snapshot();
                let rtt_ms = u32::try_from(snap.rtt.as_millis()).unwrap_or(u32::MAX);
                let jitter_ms = match entry.last_rtt_ms {
                    Some(prev) => {
                        let delta = u64::from(rtt_ms.abs_diff(prev));
                        let prev_j = u64::from(entry.jitter_ms);
                        ((prev_j.saturating_mul(15).saturating_add(delta)) / 16) as u32
                    }
                    None => 0,
                };
                entry.last_rtt_ms = Some(rtt_ms);
                entry.jitter_ms = jitter_ms;
                let loss_ppm = snap
                    .lost_packets
                    .saturating_mul(1_000_000)
                    .checked_div(snap.sent_packets)
                    .unwrap_or(0)
                    .min(1_000_000) as u32;
                live_by_peer.insert(
                    peer_id,
                    PeerStatus {
                        peer_id: Bytes::copy_from_slice(&peer_id.0),
                        path_id: entry.path_id,
                        path: entry.path_kind as i32,
                        rtt_ms,
                        jitter_ms,
                        loss_ppm,
                    },
                );
            }
        }
        self.file_sessions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .retain(|(epoch, session)| {
                let Some(session) = session.upgrade() else {
                    return false;
                };
                if *epoch != ctx.epoch
                    || !peer_set.contains(&session.peer().peer_id())
                    || ctx
                        .verifier
                        .read()
                        .unwrap_or_else(|e| e.into_inner())
                        .authorize_file(session.peer(), now_unix)
                        .is_err()
                {
                    stale_sessions.push(session);
                    return false;
                }
                !session.is_closed()
            });
        for session in stale_sessions {
            session.close(ErrorCode::Forbidden);
        }

        let mut close_draining: Vec<(Arc<BoundQuinnSession>, ErrorCode)> = Vec::new();
        {
            let mut draining = self
                .draining_sessions
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let mut idx = 0usize;
            while idx < draining.len() {
                let (pid, entry_epoch, ref sess, started_at) = draining[idx];
                let authorized = ctx
                    .verifier
                    .read()
                    .unwrap_or_else(|e| e.into_inner())
                    .bound_snapshot_version(sess.peer(), now_unix)
                    .is_ok();
                if entry_epoch != ctx.epoch || !peer_set.contains(&pid) || !authorized {
                    let (_, _, s, _) = draining.swap_remove(idx);
                    close_draining.push((s, ErrorCode::Forbidden));
                } else if sess.is_closed() {
                    let _ = draining.swap_remove(idx);
                } else if started_at.elapsed() >= Duration::from_secs(60) {
                    let (_, _, s, _) = draining.swap_remove(idx);
                    close_draining.push((s, ErrorCode::NotFound));
                } else {
                    idx += 1;
                }
            }
        }
        for (sess, code) in close_draining {
            sess.close(code);
        }

        ctx.peers
            .iter()
            .copied()
            .map(|peer_id| {
                let status = live_by_peer
                    .remove(&peer_id)
                    .unwrap_or_else(|| offline_peer_status(peer_id));
                (peer_id, status)
            })
            .collect()
    }
}

/// Accept incoming mTLS 1.3 QUIC room connections and verify `SESSION_BIND` against live snapshots.
pub async fn run_mesh_accept_loop(mesh: Arc<PeerMesh>, control: Arc<ControlBridge>) {
    while let Some(incoming) = mesh.endpoint.accept_incoming().await {
        let Ok(permit) = mesh.accept_sem.clone().try_acquire_owned() else {
            incoming.refuse();
            continue;
        };
        let mesh_c = mesh.clone();
        let ctrl_c = control.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let Ok(session) = incoming.establish(MESH_HANDSHAKE_TIMEOUT).await else {
                return;
            };
            let Some(ctx) = ctrl_c.active_room_mesh_context() else {
                session
                    .connection()
                    .close((ErrorCode::Forbidden as u32).into(), b"no active room");
                return;
            };
            let Ok(remote) = session.peer_id() else {
                session
                    .connection()
                    .close((ErrorCode::Unauthenticated as u32).into(), b"bad peer cert");
                return;
            };
            if !ctx.peers.contains(&remote) {
                session
                    .connection()
                    .close((ErrorCode::Forbidden as u32).into(), b"peer not in room");
                return;
            }
            let Ok(bind_ctx) = session.room_bind_context(mesh_c.self_peer_id, ctx.network_id)
            else {
                session
                    .connection()
                    .close((ErrorCode::Unauthenticated as u32).into(), b"bad bind ctx");
                return;
            };
            let Ok(bound) = session
                .authorize_with_lock(
                    &ctrl_c.device_key(),
                    bind_ctx,
                    &ctx.verifier,
                    MESH_HANDSHAKE_TIMEOUT,
                )
                .await
            else {
                return;
            };
            if bound.require_alpn(ALPN_FILE).is_ok() {
                if ctrl_c.active_room_epoch() == Some(ctx.epoch)
                    && let Some(hook) = mesh_c
                        .session_hook
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .clone()
                    && let Ok(session) = mesh_c.track_file_session(&ctx, bound)
                {
                    hook(
                        remote,
                        ctx.epoch,
                        session.peer().context().path_id.0,
                        session,
                    );
                }
                return;
            }
            if bound.require_peer_alpn().is_err() {
                bound.close(ErrorCode::UnsupportedVersion);
                return;
            }
            let still_authorized = ctrl_c.active_room_epoch() == Some(ctx.epoch)
                && ctx
                    .verifier
                    .read()
                    .unwrap_or_else(|e| e.into_inner())
                    .bound_snapshot_version(bound.peer(), unix_now_secs())
                    .is_ok();
            if !still_authorized {
                bound.close(ErrorCode::Forbidden);
                return;
            }
            if mesh_c.insert_session(remote, ctx.epoch, bound).is_ok() {
                ctrl_c.room_changed_notify().notify_waiters();
            }
        });
    }
}

fn spawn_mesh_dial(
    mesh: Arc<PeerMesh>,
    control: Arc<ControlBridge>,
    ctx: ActiveRoomMeshContext,
    remote: PeerId,
    addr: SocketAddr,
    handshake_timeout: Duration,
) {
    let Ok(permit) = mesh.dial_sem.clone().try_acquire_owned() else {
        return;
    };
    {
        let mut dialing = mesh.dialing.lock().unwrap_or_else(|e| e.into_inner());
        if !dialing.insert((remote, addr)) {
            return;
        }
    }
    let guard = DialGuard {
        dialing: mesh.dialing.clone(),
        addr,
        peer_id: remote,
    };
    tokio::spawn(async move {
        let _permit = permit;
        let _guard = guard;
        let ok = async {
            let session = mesh.endpoint.connect(addr, handshake_timeout).await?;
            let bound = mesh
                .bind_outgoing(session, &control, &ctx, remote, handshake_timeout)
                .await?;
            bound.require_peer_alpn()?;
            mesh.insert_session(remote, ctx.epoch, bound)?;
            mesh.next_dial_after
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&remote);
            control.room_changed_notify().notify_waiters();
            Ok::<(), ErrorCode>(())
        }
        .await;
        if let Err(err) = ok {
            tracing::debug!(peer = ?hex::encode(remote.0), code = ?err, "mesh dial attempt failed");
            mesh.next_dial_after
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(remote, Instant::now() + DIAL_RETRY_BACKOFF);
        }
    });
}

/// Synchronize signed control snapshots, candidate leases, direct QUIC sessions, and peer telemetry.
pub async fn run_control_sync_loop(
    service: SharedDaemonService,
    control: Arc<ControlBridge>,
    mesh: Arc<PeerMesh>,
) {
    let notify = control.room_changed_notify();
    let mut interval = tokio::time::interval(MESH_SYNC_INTERVAL);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut last_poll: Option<Instant> = None;
    let mut published_epoch: Option<u64> = None;
    let mut last_published: Option<Instant> = None;
    let mut last_publish_attempt: Option<Instant> = None;
    let mut last_relay_poll: Option<Instant> = None;
    let mut cached_relay_lease: Option<(SocketAddr, RelayAllocationLease, Instant)> = None;
    let mut alloc_registered_epoch: Option<u64> = None;
    let mut last_alloc_attempt: Option<Instant> = None;
    let mut relay_route_expires_at: HashMap<PeerId, Instant> = HashMap::new();
    let mut relay_route_retry_after: HashMap<PeerId, Instant> = HashMap::new();
    let mut last_standby_dial: HashMap<PeerId, Instant> = HashMap::new();
    let mut last_tcp_poll: Option<Instant> = None;
    let mut last_tcp_attempt: HashMap<PeerId, Instant> = HashMap::new();
    let tcp_connecting: Arc<StdMutex<HashSet<PeerId>>> = Arc::new(StdMutex::new(HashSet::new()));
    let mut first_direct_attempt: HashMap<PeerId, Instant> = HashMap::new();
    let mut direct_attempt_idx: HashMap<PeerId, usize> = HashMap::new();
    let mut last_relay_attempt: HashMap<PeerId, Instant> = HashMap::new();
    let mut last_direct_upgrade_probe: HashMap<PeerId, Instant> = HashMap::new();
    let mut last_udp_tx: u64 = 0;
    let mut last_metrics_at: Option<Instant> = None;

    loop {
        tokio::select! {
            _ = interval.tick() => {}
            _ = notify.notified() => {}
            _ = mesh.failover_notify.notified() => {}
        }

        let repair = mesh.repair_epoch.swap(0, Ordering::AcqRel);
        if repair != 0 && control.active_room_epoch() == Some(repair) {
            mesh.clear_all(ErrorCode::NotFound);
            last_poll = None;
            last_publish_attempt = None;
            published_epoch = None;
            last_relay_poll = None;
            cached_relay_lease = None;
            alloc_registered_epoch = None;
            last_alloc_attempt = None;
            relay_route_expires_at.clear();
            relay_route_retry_after.clear();
            last_relay_attempt.clear();
            last_tcp_attempt.clear();
        }
        if last_poll.is_none_or(|t| t.elapsed() >= SNAPSHOT_POLL_INTERVAL) {
            last_poll = Some(Instant::now());
            match control.poll_latest_snapshot().await {
                Ok(PollOutcome::Updated {
                    epoch,
                    room_name,
                    peers,
                }) => {
                    let mut svc = service.lock().await;
                    if control.active_room_epoch() == Some(epoch) {
                        let _ = svc.backend_mut().apply_verified_peers(&room_name, peers);
                        svc.set_identity_info(build_identity_info(&control));
                    }
                }
                Ok(PollOutcome::SelfRevoked { .. } | PollOutcome::Expired { .. }) => {
                    let mut svc = service.lock().await;
                    if control.active_room_epoch().is_none() {
                        svc.backend_mut().clear_room();
                        svc.set_identity_info(build_identity_info(&control));
                    }
                }
                Ok(
                    PollOutcome::NoActiveRoom | PollOutcome::StaleEpoch | PollOutcome::Unchanged,
                ) => {}
                Err(err) => {
                    tracing::warn!(code = ?err, "control snapshot poll rejected");
                }
            }
        }

        let Some(ctx) = control.active_room_mesh_context() else {
            mesh.clear_all(ErrorCode::NotFound);
            mesh.sync_tun(None);
            published_epoch = None;
            last_published = None;
            last_publish_attempt = None;
            last_relay_poll = None;
            cached_relay_lease = None;
            alloc_registered_epoch = None;
            last_alloc_attempt = None;
            relay_route_expires_at.clear();
            relay_route_retry_after.clear();
            last_standby_dial.clear();
            first_direct_attempt.clear();
            direct_attempt_idx.clear();
            last_relay_attempt.clear();
            last_direct_upgrade_probe.clear();
            last_udp_tx = 0;
            last_metrics_at = None;
            {
                let mut svc = service.lock().await;
                svc.backend_mut().set_metrics(0, 0);
                svc.backend_mut()
                    .sync_effective_policy(mesh.effective_policy());
            }
            continue;
        };

        let (local_vip, _, _) = control.identity_snapshot();
        mesh.sync_peer_vips(control.peer_virtual_ips());
        mesh.sync_tun(local_vip.as_deref());

        // Reconcile allowlist & revoke stale sessions before publishing our candidate endpoint.
        let telemetry = mesh.reconcile_and_sample_telemetry(&ctx, unix_now_secs());
        let (total_udp_tx, p99_ms) = mesh.sample_mesh_metrics();
        let now_m = Instant::now();
        let udp_bps = match last_metrics_at {
            Some(prev) => {
                let elapsed_ms = now_m.duration_since(prev).as_millis() as u64;
                total_udp_tx
                    .saturating_sub(last_udp_tx)
                    .saturating_mul(1000)
                    .checked_div(elapsed_ms)
                    .unwrap_or(0)
            }
            None => 0,
        };
        last_udp_tx = total_udp_tx;
        last_metrics_at = Some(now_m);
        {
            let mut svc = service.lock().await;
            if control.active_room_epoch() == Some(ctx.epoch) {
                let backend = svc.backend_mut();
                for (peer_id, status) in telemetry {
                    let _ = backend.update_existing_peer_telemetry(peer_id, status);
                }
                let xfer_bps = backend.active_transfer_bytes_per_sec();
                backend.set_metrics(udp_bps.max(xfer_bps), p99_ms);
                backend.sync_effective_policy(mesh.effective_policy());
            }
        }

        // Proactively rotate relay allocations near TTL/2 (~56-64s on a 120s lease) independently
        // of candidate publishing so `ROUTE_LEASE_SECS.min(alloc_remaining)` never shrinks near 0.
        let mut alloc_rotated_for_routes = false;
        if !mesh.force_tcp_relay()
            && let Some(relay_ep) = mesh.relay_addr()
        {
            let need_alloc = match cached_relay_lease.as_ref() {
                Some((ep, lease, obtained)) => {
                    *ep != relay_ep
                        || should_rotate_relay_allocation(
                            lease.ttl_ms,
                            obtained.elapsed(),
                            mesh.self_peer_id,
                        )
                }
                None => true,
            };
            let need_register = need_alloc || alloc_registered_epoch != Some(ctx.epoch);
            if need_register
                && last_alloc_attempt.is_none_or(|t| t.elapsed() >= RELAY_ALLOC_RETRY_BACKOFF)
            {
                last_alloc_attempt = Some(Instant::now());
                let prev_alloc_id = cached_relay_lease
                    .as_ref()
                    .filter(|(ep, _, _)| *ep == relay_ep)
                    .map(|(_, l, _)| l.allocation_id);
                if need_alloc {
                    match mesh
                        .udp_socket()
                        .allocate_on_relay(relay_ep, mesh.self_peer_id, Duration::from_secs(2))
                        .await
                    {
                        Ok(lease) => {
                            if prev_alloc_id.is_some_and(|old| old != lease.allocation_id) {
                                alloc_rotated_for_routes = true;
                            }
                            cached_relay_lease = Some((relay_ep, lease, Instant::now()));
                        }
                        Err(_) => {
                            if prev_alloc_id.is_none() {
                                cached_relay_lease = None;
                            }
                        }
                    }
                }
                if let Some((ep, lease, _)) = cached_relay_lease.as_ref()
                    && *ep == relay_ep
                {
                    let ttl_secs = (lease.ttl_ms / 1000).clamp(30, 120);
                    match control
                        .upsert_relay_allocation(
                            ctx.network_id,
                            lease.allocation_id,
                            Some(*ep),
                            ttl_secs,
                            Some((lease.boot_id, lease.ttl_ms, lease.proof_mac)),
                        )
                        .await
                    {
                        Ok(expiry) => {
                            mesh.relay_lease_until.store(expiry, Ordering::Release);
                            alloc_registered_epoch = Some(ctx.epoch);
                        }
                        Err(_) => {
                            alloc_registered_epoch = None;
                            alloc_rotated_for_routes = false;
                            cached_relay_lease = None;
                        }
                    }
                }
            }
        }

        let needs_publish = published_epoch != Some(ctx.epoch)
            || last_published.is_none_or(|t| t.elapsed() >= CANDIDATE_REFRESH_INTERVAL);
        let can_retry_publish =
            last_publish_attempt.is_none_or(|t| t.elapsed() >= DIAL_RETRY_BACKOFF);
        if needs_publish && can_retry_publish {
            last_publish_attempt = Some(Instant::now());
            mesh.set_reflexive_addr(None);
            if !mesh.force_tcp_relay()
                && let Some(relay_ep) = mesh.relay_addr()
                && let Ok(refl) = mesh
                    .udp_socket()
                    .discover_reflexive_addr(relay_ep, Duration::from_secs(1))
                    .await
            {
                mesh.set_reflexive_addr(Some(refl));
            }
            let cand_gen = control.next_candidate_generation();
            let cands = mesh.build_publish_candidates();
            match control
                .upsert_quic_candidates_multi(ctx.network_id, cand_gen, &cands, CANDIDATE_TTL_SECS)
                .await
            {
                Ok(()) => {
                    if control.active_room_epoch() == Some(ctx.epoch) {
                        published_epoch = Some(ctx.epoch);
                        last_published = Some(Instant::now());
                    }
                }
                Err(err) => {
                    tracing::debug!(code = ?err, "failed to publish QUIC candidates");
                }
            }
        }

        let now_inst = Instant::now();
        first_direct_attempt.retain(|p, _| ctx.peers.contains(p));
        direct_attempt_idx.retain(|p, _| ctx.peers.contains(p));
        last_relay_attempt.retain(|p, _| ctx.peers.contains(p));
        relay_route_expires_at.retain(|p, _| ctx.peers.contains(p));
        relay_route_retry_after.retain(|p, _| ctx.peers.contains(p));
        last_standby_dial.retain(|p, _| ctx.peers.contains(p));
        last_tcp_attempt.retain(|p, _| ctx.peers.contains(p));
        last_direct_upgrade_probe.retain(|p, _| ctx.peers.contains(p));

        if alloc_rotated_for_routes {
            relay_route_expires_at.clear();
            relay_route_retry_after.clear();
        }

        // Proactively renew active/standby relay routes based on actual lease expiry:
        // lower peer renews at <=22s remaining (within broker's 27s refresh margin), higher peer
        // acts as fallback at <=10s remaining, and either peer refreshes immediately after its
        // own allocation rotates. Failed or un-extended renewals retry after 2s backoff.
        if mesh.relay_addr().is_some() && !mesh.force_tcp_relay() {
            for remote in ctx.peers.iter().copied() {
                let has_relay = mesh.udp_socket().synthetic_addr_for(remote).is_some();
                if !has_relay {
                    continue;
                }
                let is_primary = mesh.self_peer_id.0 < remote.0;
                let due = alloc_rotated_for_routes
                    || should_renew_relay_route(
                        is_primary,
                        relay_route_expires_at.get(&remote).copied(),
                        relay_route_retry_after.get(&remote).copied(),
                        now_inst,
                    );
                if due {
                    match control.request_relay_route(ctx.network_id, remote).await {
                        Ok(route) => {
                            let _ = mesh.udp_socket().install_relay_route_with_hops(
                                remote,
                                route.relay_udp_endpoint,
                                route.tx_handle,
                                route.tx_key,
                                route.rx_handle,
                                route.rx_key,
                                route.relay_hops,
                            );
                            let after = Instant::now();
                            let exp = relay_route_expiry_instant(
                                route.expires_at_unix_secs,
                                unix_now_secs(),
                                after,
                            );
                            relay_route_expires_at.insert(remote, exp);
                            let threshold = if is_primary {
                                RELAY_ROUTE_RENEW_THRESHOLD
                            } else {
                                RELAY_ROUTE_FALLBACK_THRESHOLD
                            };
                            if exp.saturating_duration_since(after) <= threshold {
                                relay_route_retry_after
                                    .insert(remote, after + RELAY_ROUTE_RETRY_BACKOFF);
                            } else {
                                relay_route_retry_after.remove(&remote);
                            }
                        }
                        Err(_) => {
                            relay_route_retry_after
                                .insert(remote, Instant::now() + RELAY_ROUTE_RETRY_BACKOFF);
                        }
                    }
                }
            }
        }

        if mesh.relay_addr().is_some()
            && !mesh.force_tcp_relay()
            && last_relay_poll.is_none_or(|t| t.elapsed() >= SNAPSHOT_POLL_INTERVAL)
        {
            last_relay_poll = Some(now_inst);
            if let Ok(routes) = control.list_relay_routes(ctx.network_id).await {
                let poll_unix = unix_now_secs();
                let poll_inst = Instant::now();
                for r in routes {
                    if !ctx.peers.contains(&r.peer_id) {
                        continue;
                    }
                    let exp =
                        relay_route_expiry_instant(r.expires_at_unix_secs, poll_unix, poll_inst);
                    relay_route_expires_at.insert(r.peer_id, exp);
                    if let Ok(synth) = mesh.udp_socket().install_relay_route_with_hops(
                        r.peer_id,
                        r.relay_udp_endpoint,
                        r.tx_handle,
                        r.tx_key,
                        r.rx_handle,
                        r.rx_key,
                        r.relay_hops,
                    ) && !mesh.has_live_session(&r.peer_id, ctx.epoch)
                        && (mesh.self_peer_id.0 < r.peer_id.0 || mesh.force_relay())
                    {
                        spawn_mesh_dial(
                            mesh.clone(),
                            control.clone(),
                            ctx.clone(),
                            r.peer_id,
                            synth,
                            MESH_HANDSHAKE_TIMEOUT,
                        );
                    }
                }
            }
        }

        // When TUN + redundancy are active over Direct, bring up a standby relay session so
        // P1 Realtime packets have a genuine independent backup path for dual-send.
        if mesh.tun_is_active()
            && mesh.wants_standby_redundancy()
            && mesh.relay_addr().is_some()
            && !mesh.force_tcp_relay()
        {
            for remote in ctx.peers.iter().copied() {
                if mesh.self_peer_id.0 >= remote.0
                    || mesh.session_path_kind(&remote, ctx.epoch) != Some(PathKind::Direct)
                    || mesh.has_standby_session(&remote, ctx.epoch)
                    || last_standby_dial
                        .get(&remote)
                        .is_some_and(|t| t.elapsed() < Duration::from_secs(15))
                {
                    continue;
                }
                last_standby_dial.insert(remote, now_inst);
                let synth = if let Some(s) = mesh.udp_socket().synthetic_addr_for(remote) {
                    Some(s)
                } else if let Ok(route) = control.request_relay_route(ctx.network_id, remote).await
                {
                    let exp = relay_route_expiry_instant(
                        route.expires_at_unix_secs,
                        unix_now_secs(),
                        Instant::now(),
                    );
                    relay_route_expires_at.insert(remote, exp);
                    mesh.udp_socket()
                        .install_relay_route_with_hops(
                            remote,
                            route.relay_udp_endpoint,
                            route.tx_handle,
                            route.tx_key,
                            route.rx_handle,
                            route.rx_key,
                            route.relay_hops,
                        )
                        .ok()
                } else {
                    None
                };
                if let Some(synth) = synth {
                    spawn_mesh_dial(
                        mesh.clone(),
                        control.clone(),
                        ctx.clone(),
                        remote,
                        synth,
                        MESH_HANDSHAKE_TIMEOUT,
                    );
                }
            }
        }

        if mesh.tcp_bridge_addr().is_some()
            && last_tcp_poll.is_none_or(|t| t.elapsed() >= SNAPSHOT_POLL_INTERVAL)
        {
            last_tcp_poll = Some(now_inst);
            if let Ok(tickets) = control.list_tcp_bridge_tickets(ctx.network_id).await {
                for tk in tickets {
                    if !ctx.peers.contains(&tk.peer_id) {
                        continue;
                    }
                    if mesh.has_live_session(&tk.peer_id, ctx.epoch)
                        && !matches!(
                            mesh.session_path_kind(&tk.peer_id, ctx.epoch),
                            Some(PathKind::Offline)
                        )
                    {
                        continue;
                    }
                    let inserted = tcp_connecting
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .insert(tk.peer_id);
                    if !inserted {
                        continue;
                    }
                    let m_tcp = mesh.clone();
                    let c_tcp = control.clone();
                    let ctx_tcp = ctx.clone();
                    let conn_guard = tcp_connecting.clone();
                    tokio::spawn(async move {
                        let res = m_tcp
                            .udp_socket()
                            .install_tcp_bridge_route(
                                tk.peer_id,
                                tk.bridge_addr,
                                tk.pair_id,
                                &tk.ticket,
                            )
                            .await;
                        conn_guard
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .remove(&tk.peer_id);
                        if let Ok(synth) = res
                            && m_tcp.self_peer_id.0 < tk.peer_id.0
                            && !m_tcp.has_live_session(&tk.peer_id, ctx_tcp.epoch)
                        {
                            spawn_mesh_dial(
                                m_tcp,
                                c_tcp,
                                ctx_tcp,
                                tk.peer_id,
                                synth,
                                MESH_HANDSHAKE_TIMEOUT,
                            );
                        }
                    });
                }
            }
        }

        let (wanted_dials, upgrade_probes, direct_backed_off_peers): (
            HashSet<PeerId>,
            HashSet<PeerId>,
            HashSet<PeerId>,
        ) = if mesh.session_count() >= MAX_MESH_SESSIONS {
            (HashSet::new(), HashSet::new(), HashSet::new())
        } else {
            let dialing = mesh.dialing.lock().unwrap_or_else(|e| e.into_inner());
            let backoff = mesh
                .next_dial_after
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let direct_backoff = mesh
                .direct_backoff_until
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let mut direct = HashSet::new();
            let mut probes = HashSet::new();
            let mut backed_off = HashSet::new();
            for remote in ctx.peers.iter().copied() {
                if direct_backoff
                    .get(&remote)
                    .is_some_and(|until| now_inst < *until)
                {
                    backed_off.insert(remote);
                }
                if dialing.iter().any(|(p, _)| *p == remote) {
                    continue;
                }
                match mesh.session_path_kind(&remote, ctx.epoch) {
                    None => {
                        if backoff.get(&remote).is_none_or(|until| now_inst >= *until) {
                            direct.insert(remote);
                        }
                    }
                    Some(PathKind::UdpRelay | PathKind::RelayPair | PathKind::TcpRelay) => {
                        if !mesh.force_relay()
                            && !mesh.force_tcp_relay()
                            && !backed_off.contains(&remote)
                            && last_direct_upgrade_probe
                                .get(&remote)
                                .is_none_or(|t| t.elapsed() >= Duration::from_secs(15))
                        {
                            probes.insert(remote);
                        }
                    }
                    Some(PathKind::Direct) | Some(_) => {
                        first_direct_attempt.remove(&remote);
                    }
                }
            }
            (direct, probes, backed_off)
        };

        if !wanted_dials.is_empty() || !upgrade_probes.is_empty() {
            let force_relay_mode = mesh.force_relay();
            let force_tcp_mode = mesh.force_tcp_relay();
            let any_direct_needed = wanted_dials
                .iter()
                .any(|p| !direct_backed_off_peers.contains(p))
                || upgrade_probes
                    .iter()
                    .any(|p| !direct_backed_off_peers.contains(p));
            if !force_relay_mode
                && !force_tcp_mode
                && any_direct_needed
                && let Ok(candidates) = control.list_quic_candidates_multi(ctx.network_id).await
                && control.active_room_epoch() == Some(ctx.epoch)
            {
                for (remote, addrs) in candidates {
                    if direct_backed_off_peers.contains(&remote) {
                        continue;
                    }
                    if wanted_dials.contains(&remote) && !addrs.is_empty() {
                        first_direct_attempt.entry(remote).or_insert(now_inst);
                        // Pre-install standby relay route so failover or NAT-blocked dial completes fast.
                        if mesh.relay_addr().is_some()
                            && mesh.udp_socket().synthetic_addr_for(remote).is_none()
                            && mesh.self_peer_id.0 < remote.0
                            && last_relay_attempt
                                .get(&remote)
                                .is_none_or(|t| t.elapsed() >= Duration::from_secs(2))
                        {
                            last_relay_attempt.insert(remote, now_inst);
                            if let Ok(route) =
                                control.request_relay_route(ctx.network_id, remote).await
                            {
                                let exp = relay_route_expiry_instant(
                                    route.expires_at_unix_secs,
                                    unix_now_secs(),
                                    Instant::now(),
                                );
                                relay_route_expires_at.insert(remote, exp);
                                let _ = mesh.udp_socket().install_relay_route_with_hops(
                                    remote,
                                    route.relay_udp_endpoint,
                                    route.tx_handle,
                                    route.tx_key,
                                    route.rx_handle,
                                    route.rx_key,
                                    route.relay_hops,
                                );
                            }
                        }
                        // Fire parallel ARAPUNCH probes to up to 4 peer candidates.
                        let udp = mesh.udp_socket().clone();
                        let punch_targets: Vec<SocketAddr> =
                            addrs.iter().copied().take(4).collect();
                        let mut token = [0u8; 8];
                        token.copy_from_slice(&mesh.self_peer_id.0[..8]);
                        tokio::spawn(async move {
                            for _ in 0..3 {
                                for &t in &punch_targets {
                                    let _ = udp.send_hole_punch(t, token).await;
                                }
                                tokio::time::sleep(Duration::from_millis(20)).await;
                            }
                        });
                        // Happy Eyeballs staggered direct dial.
                        let idx = direct_attempt_idx.entry(remote).or_insert(0);
                        let addr = addrs[*idx % addrs.len()];
                        *idx = idx.wrapping_add(1);
                        spawn_mesh_dial(
                            mesh.clone(),
                            control.clone(),
                            ctx.clone(),
                            remote,
                            addr,
                            DIRECT_DIAL_TIMEOUT,
                        );
                        if addrs.len() > 1 {
                            let second = addrs[(*idx) % addrs.len()];
                            let m2 = mesh.clone();
                            let c2 = control.clone();
                            let ctx2 = ctx.clone();
                            tokio::spawn(async move {
                                tokio::time::sleep(Duration::from_millis(150)).await;
                                if !m2.has_live_session(&remote, ctx2.epoch) {
                                    spawn_mesh_dial(
                                        m2,
                                        c2,
                                        ctx2,
                                        remote,
                                        second,
                                        DIRECT_DIAL_TIMEOUT,
                                    );
                                }
                            });
                        }
                    } else if upgrade_probes.contains(&remote) && !addrs.is_empty() {
                        last_direct_upgrade_probe.insert(remote, now_inst);
                        let idx = direct_attempt_idx.entry(remote).or_insert(0);
                        let addr = addrs[*idx % addrs.len()];
                        *idx = idx.wrapping_add(1);
                        spawn_mesh_dial(
                            mesh.clone(),
                            control.clone(),
                            ctx.clone(),
                            remote,
                            addr,
                            DIRECT_DIAL_TIMEOUT,
                        );
                    }
                }
            }
            if mesh.relay_addr().is_some() && !force_tcp_mode {
                for remote in
                    wanted_dials
                        .iter()
                        .copied()
                        .chain(upgrade_probes.iter().copied().filter(|p| {
                            mesh.session_path_kind(p, ctx.epoch) == Some(PathKind::TcpRelay)
                        }))
                {
                    let on_tcp =
                        mesh.session_path_kind(&remote, ctx.epoch) == Some(PathKind::TcpRelay);
                    if mesh.has_live_session(&remote, ctx.epoch) && !on_tcp {
                        continue;
                    }
                    let first = *first_direct_attempt.entry(remote).or_insert(now_inst);
                    let direct_backed_off = direct_backed_off_peers.contains(&remote);
                    let relay_due = force_relay_mode
                        || direct_backed_off
                        || on_tcp
                        || (mesh.self_peer_id.0 < remote.0
                            && now_inst.duration_since(first) >= Duration::from_millis(400));
                    let relay_side_ok = force_relay_mode
                        || direct_backed_off
                        || on_tcp
                        || mesh.self_peer_id.0 < remote.0;
                    let relay_cooldown_ok = (direct_backed_off && !on_tcp)
                        || last_relay_attempt.get(&remote).is_none_or(|t| {
                            t.elapsed()
                                >= if on_tcp {
                                    Duration::from_secs(15)
                                } else {
                                    Duration::from_secs(1)
                                }
                        });
                    if relay_due && relay_side_ok && relay_cooldown_ok {
                        last_relay_attempt.insert(remote, now_inst);
                        if let Some(synth) = mesh.udp_socket().synthetic_addr_for(remote) {
                            spawn_mesh_dial(
                                mesh.clone(),
                                control.clone(),
                                ctx.clone(),
                                remote,
                                synth,
                                MESH_HANDSHAKE_TIMEOUT,
                            );
                        } else if let Ok(route) =
                            control.request_relay_route(ctx.network_id, remote).await
                            && let Ok(synth) = mesh.udp_socket().install_relay_route_with_hops(
                                remote,
                                route.relay_udp_endpoint,
                                route.tx_handle,
                                route.tx_key,
                                route.rx_handle,
                                route.rx_key,
                                route.relay_hops,
                            )
                        {
                            let exp = relay_route_expiry_instant(
                                route.expires_at_unix_secs,
                                unix_now_secs(),
                                Instant::now(),
                            );
                            relay_route_expires_at.insert(remote, exp);
                            relay_route_retry_after.remove(&remote);
                            spawn_mesh_dial(
                                mesh.clone(),
                                control.clone(),
                                ctx.clone(),
                                remote,
                                synth,
                                MESH_HANDSHAKE_TIMEOUT,
                            );
                        }
                    }
                }
            }
            if mesh.tcp_bridge_addr().is_some() {
                for remote in wanted_dials {
                    if mesh.has_live_session(&remote, ctx.epoch) {
                        continue;
                    }
                    let first = *first_direct_attempt.entry(remote).or_insert(now_inst);
                    let tcp_due = force_tcp_mode
                        || now_inst.duration_since(first) >= Duration::from_millis(2500);
                    let tcp_cooldown_ok = last_tcp_attempt
                        .get(&remote)
                        .is_none_or(|t| t.elapsed() >= Duration::from_secs(2));
                    if tcp_due && tcp_cooldown_ok && mesh.self_peer_id.0 < remote.0 {
                        let inserted = tcp_connecting
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .insert(remote);
                        if !inserted {
                            continue;
                        }
                        last_tcp_attempt.insert(remote, now_inst);
                        let m_tcp = mesh.clone();
                        let c_tcp = control.clone();
                        let ctx_tcp = ctx.clone();
                        let conn_guard = tcp_connecting.clone();
                        tokio::spawn(async move {
                            let res = match c_tcp
                                .request_tcp_bridge_ticket(ctx_tcp.network_id, remote)
                                .await
                            {
                                Ok(tk) => {
                                    m_tcp
                                        .udp_socket()
                                        .install_tcp_bridge_route(
                                            remote,
                                            tk.bridge_addr,
                                            tk.pair_id,
                                            &tk.ticket,
                                        )
                                        .await
                                }
                                Err(e) => Err(e),
                            };
                            conn_guard
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .remove(&remote);
                            if let Ok(synth) = res
                                && !m_tcp.has_live_session(&remote, ctx_tcp.epoch)
                            {
                                spawn_mesh_dial(
                                    m_tcp,
                                    c_tcp,
                                    ctx_tcp,
                                    remote,
                                    synth,
                                    MESH_HANDSHAKE_TIMEOUT,
                                );
                            }
                        });
                    }
                }
            }
        }
    }
}

async fn init_control_bridge(
    config: &DaemonConfig,
) -> io::Result<(
    Option<Arc<ControlBridge>>,
    Option<crate::control_client::VerifiedRoomJoin>,
    Option<SocketAddr>,
    Option<SocketAddr>,
)> {
    let passkey_tok = config.auth_key.as_ref();
    let effective_url = match (
        config.control_url.as_deref(),
        passkey_tok.map(|t| t.control_url.as_str()),
    ) {
        (Some(a), Some(b)) if a.trim_end_matches('/') != b.trim_end_matches('/') => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "passkey control_url conflicts with --control-url",
            ));
        }
        (Some(a), _) => a,
        (None, Some(b)) => b,
        (None, None)
            if config.initial_create_room.is_some() || config.initial_join_room_code.is_some() =>
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "room operations require a control server",
            ));
        }
        (None, None) => return Ok((None, None, config.relay_addr, config.tcp_bridge_addr)),
    };
    let effective_pin = match (
        config.authority_peer_id,
        passkey_tok.map(|t| t.authority_peer_id),
    ) {
        (Some(a), Some(b)) if a != b => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "passkey authority_peer_id conflicts with --authority-peer-id",
            ));
        }
        (Some(a), _) => Some(a),
        (None, Some(b)) => Some(b),
        (None, None) => None,
    };
    let endpoint = ControlEndpoint::parse(effective_url)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
    let (bridge, initial_room) = ControlBridge::connect_with_passkey(
        &config.state_dir,
        endpoint.clone(),
        &config.display_name,
        effective_pin,
        passkey_tok,
    )
    .await
    .map_err(|e| io::Error::other(format!("control registration failed: {e}")))?;
    let initial_room = if initial_room.is_none()
        && config.initial_create_room.is_none()
        && config.initial_join_room_code.is_none()
    {
        bridge
            .restore_room()
            .await
            .map_err(|e| io::Error::other(format!("room restore failed: {e:?}")))?
    } else {
        initial_room
    };
    let (relay_addr, tcp_bridge_addr) =
        if config.relay_addr.is_some() && config.tcp_bridge_addr.is_some() {
            (config.relay_addr, config.tcp_bridge_addr)
        } else if let Ok(nc) =
            ControlBridge::netcheck_control(&endpoint, Some(bridge.authority_peer_id())).await
        {
            (
                config
                    .relay_addr
                    .or_else(|| nc.relay_udp_endpoint.and_then(|s| s.parse().ok())),
                config
                    .tcp_bridge_addr
                    .or_else(|| nc.tcp_bridge_addr.and_then(|s| s.parse().ok())),
            )
        } else {
            (config.relay_addr, config.tcp_bridge_addr)
        };
    Ok((
        Some(Arc::new(bridge)),
        initial_room,
        relay_addr,
        tcp_bridge_addr,
    ))
}

async fn run_daemon_update_loop(
    service: SharedDaemonService,
    control: Option<Arc<ControlBridge>>,
    auto_update: bool,
    interval_secs: u64,
    shutdown_notify: Arc<tokio::sync::Notify>,
) {
    use ara_proto::version::{Component, ProtocolSet, SemVer};
    use ara_update::{
        ApplyOutcome, UpdateCheckResult, UpdateConfig, check_and_apply, check_update,
        resolve_pinned_public_key,
    };
    let Ok(public_key) = resolve_pinned_public_key(None) else {
        return;
    };
    let Ok(current_version) = SemVer::parse(env!("CARGO_PKG_VERSION")) else {
        return;
    };
    let peer_protocols = control.and_then(|c| {
        c.control_api_range().map(|r| ProtocolSet {
            control_api: Some(r),
            ipc: None,
            peer: None,
        })
    });
    let cfg = UpdateConfig::for_production(
        Component::Client,
        current_version,
        public_key,
        peer_protocols,
    );
    let interval = Duration::from_secs(interval_secs);
    tokio::time::sleep(Duration::from_secs(10)).await;
    loop {
        match check_update(&cfg).await {
            Ok(UpdateCheckResult::UpdateAvailable { latest, .. }) => {
                let latest_str = latest.to_string();
                tracing::info!(version = %latest_str, "newer ara-client release available");
                service.lock().await.set_available_update(Some(latest_str));
                if auto_update && let Ok(exe) = std::env::current_exe() {
                    match check_and_apply(&cfg, &exe).await {
                        Ok(ApplyOutcome::Updated { from, to, .. }) => {
                            tracing::info!(from = %from, to = %to, "ara-client self-updated; shutting down for restart");
                            shutdown_notify.notify_one();
                            break;
                        }
                        Ok(_) => {}
                        Err(err) => {
                            tracing::warn!(error = %err, "ara-client auto-update failed");
                        }
                    }
                }
            }
            Ok(UpdateCheckResult::Incompatible { latest, reason, .. }) => {
                tracing::warn!(version = %latest, %reason, "incompatible ara-client update skipped");
            }
            Ok(UpdateCheckResult::UpToDate { .. }) => {
                service.lock().await.set_available_update(None);
            }
            Err(err) => {
                tracing::debug!(error = %err, "ara-client update check failed");
            }
        }
        tokio::time::sleep(interval).await;
    }
}

fn restart_args(config: &DaemonConfig) -> Vec<String> {
    let mut args = Vec::new();
    if let Some(token) = &config.auth_key {
        if config.control_url.is_none() {
            args.push(format!("--control-url={}", token.control_url));
        }
        if config.authority_peer_id.is_none() {
            args.push(format!(
                "--authority-peer-id={}",
                hex::encode(token.authority_peer_id.0)
            ));
        }
    }
    args
}

#[cfg(target_os = "linux")]
pub fn run(config: DaemonConfig) -> io::Result<()> {
    use crate::ipc::FullUnixServer;
    use tokio::signal::unix::{SignalKind, signal};

    let (service, principal) =
        open_daemon_service(&config.state_dir).map_err(|e| io::Error::other(e.to_string()))?;
    let socket_path = match &config.ipc_endpoint {
        IpcEndpoint::DefaultUser => None,
        IpcEndpoint::UnixSocket(p) => Some(p.clone()),
    };
    let allowed_client = config
        .allowed_client_pid
        .map(i32::try_from)
        .transpose()
        .map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "allowed_client_pid out of range",
            )
        })?;
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()?;
    let restart_path = if config.auto_update {
        Some(std::env::current_exe()?)
    } else {
        None
    };
    let extra_args = restart_args(&config);
    let updated=runtime.block_on(async move {
        let server = FullUnixServer::bind(socket_path, allowed_client)?;
        let (control, initial_room, discovered_relay, discovered_tcp_bridge) =
            init_control_bridge(&config).await?;
        let mesh = match control.as_ref() {
            Some(c) => {
                let m = PeerMesh::bind_for_control_with_opts(
                    c,
                    config.listen_port,
                    discovered_relay,
                    config.public_addr,
                    config.enable_tun,
                )?;
                m.set_tcp_bridge_addr(discovered_tcp_bridge);
                m.set_force_relay(config.force_relay);
                m.set_force_tcp_relay(config.force_tcp_relay);
                {
                    service.lock().await.backend_mut().attach_repair_hook(m.repair_hook(c.clone()));
                    let m_pol = m.clone();
                    service
                        .lock()
                        .await
                        .backend_mut()
                        .attach_policy_hook(Arc::new(move |next| m_pol.apply_policy(next)));
                }
                if let Some(joined) = initial_room {
                    c.install_room(&joined).map_err(|e| io::Error::other(format!("install_room failed: {e:?}")))?;
                    let mut svc = service.lock().await;
                    let _ = svc.backend_mut().set_verified_room(
                        joined.room_name,
                        joined.room_code,
                        joined.peers,
                    );
                    svc.set_identity_info(build_identity_info(c));
                } else if let Some(name) = config.initial_create_room.as_deref() {
                    let epoch = c.begin_room_op();
                    let joined = c
                        .create_room(epoch, name)
                        .await
                        .map_err(|e| io::Error::other(format!("CreateRoom failed: {e:?}")))?;
                    c.install_room(&joined)
                        .map_err(|e| io::Error::other(format!("install_room failed: {e:?}")))?;
                    if !config.signal_ready
                        && let Some(code) = joined.room_code.as_deref()
                    {
                        println!("room_code={code}");
                    }
                    let mut svc = service.lock().await;
                    let _ = svc.backend_mut().set_verified_room(
                        joined.room_name,
                        joined.room_code,
                        joined.peers,
                    );
                    svc.set_identity_info(build_identity_info(c));
                } else if let Some(code) = config.initial_join_room_code.as_deref() {
                    let epoch = c.begin_room_op();
                    let joined = c
                        .join_room(epoch, code)
                        .await
                        .map_err(|e| io::Error::other(format!("JoinRoom failed: {e:?}")))?;
                    c.install_room(&joined)
                        .map_err(|e| io::Error::other(format!("install_room failed: {e:?}")))?;
                    let mut svc = service.lock().await;
                    let _ = svc
                        .backend_mut()
                        .set_verified_room(joined.room_name, None, joined.peers);
                    svc.set_identity_info(build_identity_info(c));
                }
                Some(m)
            }
            None => None,
        };
        let (accept_task, sync_task, transfer_task) = match (control.as_ref(), mesh.as_ref()) {
            (Some(c), Some(m)) => {
                let (xfer_tx, xfer_rx) = mpsc::channel(TRANSFER_EVENT_QUEUE_CAP);
                let rate_handle = {
                    let mut svc = service.lock().await;
                    svc.backend_mut().attach_transfer_events(xfer_tx);
                    svc.backend_mut().rate_limit_handle()
                };
                let mut coord = DaemonTransferCoordinator::new(
                    service.clone(),
                    c.clone(),
                    m.clone(),
                    config.state_dir.join("transfers"),
                );
                if let Some(c_mut) = Arc::get_mut(&mut coord) {
                    c_mut.set_rate_limit_handle(rate_handle);
                }
                let coordinator = coord;
                coordinator.attach_to_mesh();
                (
                    Some(tokio::spawn(run_mesh_accept_loop(m.clone(), c.clone()))),
                    Some(tokio::spawn(run_control_sync_loop(
                        service.clone(),
                        c.clone(),
                        m.clone(),
                    ))),
                    Some(tokio::spawn(coordinator.run_event_loop(xfer_rx))),
                )
            }
            _ => (None, None, None),
        };
        if let Ok(exe) = std::env::current_exe() {
            ara_update::cleanup_stale_backup(&exe);
        }
        let update_shutdown = Arc::new(tokio::sync::Notify::new());
        let update_task = (config.update_check_interval_secs > 0).then(|| {
            tokio::spawn(run_daemon_update_loop(
                service.clone(),
                control.clone(),
                config.auto_update,
                config.update_check_interval_secs,
                update_shutdown.clone(),
            ))
        });
        let mut terminate = signal(SignalKind::terminate())?;
        let mut interrupt = signal(SignalKind::interrupt())?;
        let parent_watch = match config.parent_pid {
            Some(pid) => {
                let p = i32::try_from(pid).map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidInput, "parent_pid out of range")
                })?;
                // Open pidfd FIRST to pin the exact process instance and eliminate PID-reuse TOCTOU.
                // SAFETY: pidfd_open takes no pointers and returns a fresh owned fd.
                let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, p, 0u32) };
                if fd < 0 {
                    return Err(io::Error::last_os_error());
                }
                // SAFETY: `fd` is a freshly opened owned pidfd returned by `pidfd_open`.
                let owned = unsafe {
                    <std::os::fd::OwnedFd as std::os::fd::FromRawFd>::from_raw_fd(fd as i32)
                };
                // Verify same-UID ownership while holding the pidfd, then verify pidfd is still alive.
                let status = std::fs::read_to_string(format!("/proc/{p}/status"))
                    .map_err(|_| io::Error::new(io::ErrorKind::PermissionDenied, "parent_pid not accessible"))?;
                let my_uid = unsafe { libc::getuid() };
                let same_uid = status.lines().find_map(|l| l.strip_prefix("Uid:")).is_some_and(|rest| {
                    rest.split_whitespace().next().and_then(|u| u.parse::<u32>().ok()) == Some(my_uid)
                });
                if !same_uid {
                    return Err(io::Error::new(io::ErrorKind::PermissionDenied, "parent_pid UID mismatch"));
                }
                let mut pfd = libc::pollfd {
                    fd: std::os::fd::AsRawFd::as_raw_fd(&owned),
                    events: libc::POLLIN,
                    revents: 0,
                };
                if unsafe { libc::poll(&mut pfd, 1, 0) } != 0 {
                    return Err(io::Error::new(io::ErrorKind::PermissionDenied, "parent_pid already exited"));
                }
                // SAFETY: `owned` is a valid non-blocking-compatible pidfd exclusively owned here.
                Some(unsafe {
                    tokio::io::unix::AsyncFd::register_with_interest(
                        owned,
                        tokio::io::Interest::READABLE,
                    )
                }?)
            }
            None => None,
        };
        if config.signal_ready {
            let mut stdout = io::stdout().lock();
            stdout.write_all(&[0x01])?;
            stdout.flush()?;
        }
        let parent_exit = async {
            match &parent_watch {
                Some(fd) => {
                    let _ = fd.readable().await;
                }
                None => std::future::pending::<()>().await,
            }
        };
        tokio::pin!(parent_exit);
        let updated = loop {
            tokio::select! {
                biased;
                _ = terminate.recv() => break false,
                _ = interrupt.recv() => break false,
                _ = update_shutdown.notified() => break true,
                _ = &mut parent_exit => break false,
                res = server.accept_connection() => {
                    if let Some((permit, stream, session, generation)) = res? {
                        let svc = service.clone();
                        let ctrl = control.clone();
                        let mesh_c = mesh.clone();
                        tokio::spawn(async move {
                            let _permit = permit;
                            let _ = match (ctrl, mesh_c) {
                                (Some(c), Some(m)) => serve_daemon_connection(stream, svc, principal, session, generation, c, m).await,
                                _ => crate::ipc::serve_c7_connection(stream, svc, principal, session, generation).await,
                            };
                        });
                    }
                }
            }
        };
        if let Some(task) = update_task {
            task.abort();
        }
        if let Some(task) = sync_task {
            task.abort();
        }
        if let Some(task) = accept_task {
            task.abort();
        }
        if let Some(task) = transfer_task {
            task.abort();
        }
        if let Some(m) = mesh {
            m.shutdown();
        }
        Ok::<_,io::Error>(updated)
    })?;
    drop(runtime);
    if updated && let Some(exe) = restart_path {
        return ara_update::restart_updated(&exe, extra_args);
    }
    Ok(())
}

#[cfg(windows)]
pub fn run(config: DaemonConfig) -> io::Result<()> {
    use crate::ipc::{FullPipeServer, watch_process_exit};

    let (service, principal) =
        open_daemon_service(&config.state_dir).map_err(|e| io::Error::other(e.to_string()))?;
    let pipe_name = match &config.ipc_endpoint {
        IpcEndpoint::DefaultUser => None,
        IpcEndpoint::NamedPipe(name) => Some(name.clone()),
    };
    let installer_exit = Arc::new(tokio::sync::Notify::new());
    let notify = installer_exit.clone();
    crate::ipc::on_installer_exit(move || notify.notify_one())?;
    let parent_exit = match config.parent_pid {
        Some(pid) => Some(watch_process_exit(pid)?),
        None => None,
    };
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()?;
    let restart_path = if config.auto_update {
        Some(std::env::current_exe()?)
    } else {
        None
    };
    let extra_args = restart_args(&config);
    let updated=runtime.block_on(async move {
        let mut server = FullPipeServer::bind(pipe_name, config.allowed_client_pid)?;
        let (control, initial_room, discovered_relay, discovered_tcp_bridge) =
            init_control_bridge(&config).await?;
        let mesh = match control.as_ref() {
            Some(c) => {
                let m = PeerMesh::bind_for_control_with_opts(
                    c,
                    config.listen_port,
                    discovered_relay,
                    config.public_addr,
                    config.enable_tun,
                )?;
                m.set_tcp_bridge_addr(discovered_tcp_bridge);
                m.set_force_relay(config.force_relay);
                m.set_force_tcp_relay(config.force_tcp_relay);
                {
                    service.lock().await.backend_mut().attach_repair_hook(m.repair_hook(c.clone()));
                    let m_pol = m.clone();
                    service
                        .lock()
                        .await
                        .backend_mut()
                        .attach_policy_hook(Arc::new(move |next| m_pol.apply_policy(next)));
                }
                if let Some(joined) = initial_room {
                    c.install_room(&joined).map_err(|e| io::Error::other(format!("install_room failed: {e:?}")))?;
                    let mut svc = service.lock().await;
                    let _ = svc.backend_mut().set_verified_room(
                        joined.room_name,
                        joined.room_code,
                        joined.peers,
                    );
                    svc.set_identity_info(build_identity_info(c));
                } else if let Some(name) = config.initial_create_room.as_deref() {
                    let epoch = c.begin_room_op();
                    let joined = c
                        .create_room(epoch, name)
                        .await
                        .map_err(|e| io::Error::other(format!("CreateRoom failed: {e:?}")))?;
                    c.install_room(&joined)
                        .map_err(|e| io::Error::other(format!("install_room failed: {e:?}")))?;
                    if !config.signal_ready
                        && let Some(code) = joined.room_code.as_deref()
                    {
                        println!("room_code={code}");
                    }
                    let mut svc = service.lock().await;
                    let _ = svc.backend_mut().set_verified_room(
                        joined.room_name,
                        joined.room_code,
                        joined.peers,
                    );
                    svc.set_identity_info(build_identity_info(c));
                } else if let Some(code) = config.initial_join_room_code.as_deref() {
                    let epoch = c.begin_room_op();
                    let joined = c
                        .join_room(epoch, code)
                        .await
                        .map_err(|e| io::Error::other(format!("JoinRoom failed: {e:?}")))?;
                    c.install_room(&joined)
                        .map_err(|e| io::Error::other(format!("install_room failed: {e:?}")))?;
                    let mut svc = service.lock().await;
                    let _ = svc
                        .backend_mut()
                        .set_verified_room(joined.room_name, None, joined.peers);
                    svc.set_identity_info(build_identity_info(c));
                }
                Some(m)
            }
            None => None,
        };
        let (accept_task, sync_task, transfer_task) = match (control.as_ref(), mesh.as_ref()) {
            (Some(c), Some(m)) => {
                let (xfer_tx, xfer_rx) = mpsc::channel(TRANSFER_EVENT_QUEUE_CAP);
                let rate_handle = {
                    let mut svc = service.lock().await;
                    svc.backend_mut().attach_transfer_events(xfer_tx);
                    svc.backend_mut().rate_limit_handle()
                };
                let mut coord = DaemonTransferCoordinator::new(
                    service.clone(),
                    c.clone(),
                    m.clone(),
                    config.state_dir.join("transfers"),
                );
                if let Some(c_mut) = Arc::get_mut(&mut coord) {
                    c_mut.set_rate_limit_handle(rate_handle);
                }
                let coordinator = coord;
                coordinator.attach_to_mesh();
                (
                    Some(tokio::spawn(run_mesh_accept_loop(m.clone(), c.clone()))),
                    Some(tokio::spawn(run_control_sync_loop(
                        service.clone(),
                        c.clone(),
                        m.clone(),
                    ))),
                    Some(tokio::spawn(coordinator.run_event_loop(xfer_rx))),
                )
            }
            _ => (None, None, None),
        };
        if let Ok(exe) = std::env::current_exe() {
            ara_update::cleanup_stale_backup(&exe);
        }
        let update_shutdown = Arc::new(tokio::sync::Notify::new());
        let update_task = (config.update_check_interval_secs > 0).then(|| {
            tokio::spawn(run_daemon_update_loop(
                service.clone(),
                control.clone(),
                config.auto_update,
                config.update_check_interval_secs,
                update_shutdown.clone(),
            ))
        });
        if config.signal_ready {
            let mut stdout = io::stdout().lock();
            stdout.write_all(&[0x01])?;
            stdout.flush()?;
        }
        let parent_done = async {
            match parent_exit {
                Some(rx) => {
                    let _ = rx.await;
                }
                None => std::future::pending::<()>().await,
            }
        };
        tokio::pin!(parent_done);
        let updated = loop {
            tokio::select! {
                biased;
                _ = tokio::signal::ctrl_c() => break false,
                _ = update_shutdown.notified() => break true,
                _ = installer_exit.notified() => break false,
                _ = &mut parent_done => break false,
                res = server.accept_connection() => {
                    if let Some((permit, stream, session, generation)) = res? {
                        let svc = service.clone();
                        let ctrl = control.clone();
                        let mesh_c = mesh.clone();
                        tokio::spawn(async move {
                            let _permit = permit;
                            let _ = match (ctrl, mesh_c) {
                                (Some(c), Some(m)) => serve_daemon_connection(stream, svc, principal, session, generation, c, m).await,
                                _ => crate::ipc::serve_c7_connection(stream, svc, principal, session, generation).await,
                            };
                        });
                    }
                }
            }
        };
        if let Some(task) = update_task {
            task.abort();
        }
        if let Some(task) = sync_task {
            task.abort();
        }
        if let Some(task) = accept_task {
            task.abort();
        }
        if let Some(task) = transfer_task {
            task.abort();
        }
        if let Some(m) = mesh {
            m.shutdown();
        }
        Ok::<_,io::Error>(updated)
    })?;
    drop(runtime);
    if updated && let Some(exe) = restart_path {
        return ara_update::restart_updated(&exe, extra_args);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_backend() -> (DaemonBackend, mpsc::Receiver<DaemonTransferEvent>) {
        let dir = std::env::temp_dir().join(format!("ara-daemon-unit-{}", std::process::id()));
        let mut backend = DaemonBackend::new([7u8; 32], dir, default_policy());
        let (tx, rx) = mpsc::channel(16);
        backend.attach_transfer_events(tx);
        (backend, rx)
    }

    fn dummy_grant(path: PathBuf) -> RedeemedGrant {
        RedeemedGrant {
            user_id_hash: [1u8; 32],
            session_id: ara_proto::SessionId([3u8; 16]),
            purpose: crate::ipc::FileGrantPurpose::ReceiveDestination,
            path,
            file_identity: None,
            dir_identity_hash: [2u8; 32],
        }
    }

    #[test]
    fn failed_send_retries_only_in_the_same_room_with_the_same_content() {
        let (mut backend, mut events) = test_backend();
        backend
            .set_verified_room("one".into(), None, vec![PeerId([9; 32])])
            .unwrap();
        let id = backend
            .send_file([9; 32], dummy_grant(std::env::current_exe().unwrap()))
            .unwrap();
        assert!(matches!(
            events.try_recv(),
            Ok(DaemonTransferEvent::StartSend { .. })
        ));
        let (wire, number) = backend.begin_send_attempt(id, [1; 16], [2; 32]).unwrap();
        assert_eq!(number, 1);
        let size = backend.snapshot().transfers[0].size;
        assert!(size > 0);
        backend.finish_transfer(id, size, TransferState::Failed);
        assert_eq!(backend.snapshot().transfers[0].persisted, 0);
        backend.resume_transfer(id).unwrap();
        assert_eq!(
            backend.begin_send_attempt(id, [3; 16], [2; 32]),
            Err(ErrorCode::Forbidden)
        );
        assert_eq!(
            backend.begin_send_attempt(id, [1; 16], [4; 32]),
            Err(ErrorCode::Forbidden)
        );
        assert_eq!(
            backend.begin_send_attempt(id, [1; 16], [2; 32]),
            Ok((wire, 2))
        );
        backend.finish_transfer(id, 0, TransferState::Failed);
        backend
            .set_verified_room("two".into(), None, vec![PeerId([9; 32])])
            .unwrap();
        assert_eq!(backend.resume_transfer(id), Err(ErrorCode::Forbidden));
    }

    #[test]
    fn cancel_incoming_offered_emits_decline_and_clears_grant() {
        let (mut backend, mut rx) = test_backend();
        let tid = backend
            .register_transfer(
                TransferStatus {
                    transfer_id: 0,
                    peer_id: Bytes::from_static(&[9u8; 32]),
                    display_name: "offer.bin".to_owned(),
                    size: 16,
                    persisted: 0,
                    bytes_per_sec: 0,
                    incoming: true,
                    state: TransferState::Offered as i32,
                },
                None,
                Some(dummy_grant(PathBuf::from("offer.bin"))),
            )
            .unwrap();
        backend.cancel_transfer(tid).unwrap();
        assert!(matches!(
            rx.try_recv(),
            Ok(DaemonTransferEvent::DeclineIncoming { transfer_id }) if transfer_id == tid
        ));
        let entry = backend.transfers.get(&tid).unwrap();
        assert!(entry.grant.is_none());
        assert_eq!(entry.status.state, TransferState::Cancelled as i32);
    }

    #[test]
    fn register_transfer_prunes_terminal_entries_but_rejects_full_active() {
        let (mut backend, _rx) = test_backend();
        for i in 0..(MAX_DAEMON_TRANSFERS + 3) {
            let tid = backend
                .register_transfer(
                    TransferStatus {
                        transfer_id: 0,
                        peer_id: Bytes::from_static(&[3u8; 32]),
                        display_name: format!("done-{i}.bin"),
                        size: 10,
                        persisted: 10,
                        bytes_per_sec: 0,
                        incoming: false,
                        state: TransferState::Complete as i32,
                    },
                    None,
                    None,
                )
                .unwrap();
            assert!(tid > 0);
        }
        assert_eq!(backend.transfers.len(), MAX_DAEMON_TRANSFERS);

        let (mut active_backend, _rx2) = test_backend();
        for i in 0..MAX_DAEMON_TRANSFERS {
            active_backend
                .register_transfer(
                    TransferStatus {
                        transfer_id: 0,
                        peer_id: Bytes::from_static(&[4u8; 32]),
                        display_name: format!("live-{i}.bin"),
                        size: 10,
                        persisted: 0,
                        bytes_per_sec: 0,
                        incoming: true,
                        state: TransferState::Offered as i32,
                    },
                    None,
                    None,
                )
                .unwrap();
        }
        assert_eq!(
            active_backend.register_transfer(
                TransferStatus {
                    transfer_id: 0,
                    peer_id: Bytes::from_static(&[4u8; 32]),
                    display_name: "overflow.bin".to_owned(),
                    size: 10,
                    persisted: 0,
                    bytes_per_sec: 0,
                    incoming: true,
                    state: TransferState::Offered as i32,
                },
                None,
                None,
            ),
            Err(ErrorCode::Busy)
        );
    }

    #[test]
    fn switching_verified_room_cancels_in_flight_transfers() {
        let (mut backend, mut rx) = test_backend();
        backend
            .set_verified_room("RoomA".to_owned(), Some("111111".to_owned()), vec![])
            .unwrap();
        let tid = backend
            .register_transfer(
                TransferStatus {
                    transfer_id: 0,
                    peer_id: Bytes::from_static(&[5u8; 32]),
                    display_name: "room-a.bin".to_owned(),
                    size: 32,
                    persisted: 0,
                    bytes_per_sec: 0,
                    incoming: true,
                    state: TransferState::Offered as i32,
                },
                None,
                Some(dummy_grant(PathBuf::from("room-a.bin"))),
            )
            .unwrap();
        backend
            .set_verified_room("RoomB".to_owned(), Some("222222".to_owned()), vec![])
            .unwrap();
        assert!(matches!(
            rx.try_recv(),
            Ok(DaemonTransferEvent::DeclineIncoming { transfer_id }) if transfer_id == tid
        ));
        let entry = backend.transfers.get(&tid).unwrap();
        assert!(entry.grant.is_none());
        assert_eq!(entry.status.state, TransferState::Cancelled as i32);
    }

    #[test]
    fn can_send_and_accept_reject_closed_coordinator_channel() {
        let (mut backend, rx) = test_backend();
        let peer_id = [8u8; 32];
        backend
            .upsert_peer(
                PeerId(peer_id),
                PeerStatus {
                    peer_id: Bytes::copy_from_slice(&peer_id),
                    path_id: 1,
                    path: PathKind::Direct as i32,
                    rtt_ms: 1,
                    jitter_ms: 0,
                    loss_ppm: 0,
                },
            )
            .unwrap();
        let tid = backend
            .register_transfer(
                TransferStatus {
                    transfer_id: 0,
                    peer_id: Bytes::copy_from_slice(&peer_id),
                    display_name: "incoming.bin".to_owned(),
                    size: 16,
                    persisted: 0,
                    bytes_per_sec: 0,
                    incoming: true,
                    state: TransferState::Offered as i32,
                },
                None,
                None,
            )
            .unwrap();
        assert_eq!(backend.can_send_file(peer_id), Ok(()));
        assert_eq!(backend.can_accept_file(tid), Ok(()));
        drop(rx);
        assert_eq!(backend.can_send_file(peer_id), Err(ErrorCode::Busy));
        assert_eq!(backend.can_accept_file(tid), Err(ErrorCode::Busy));
    }

    #[test]
    fn tun_datagram_raw_and_fragmented_roundtrip_for_ipv4_and_ipv6() {
        let mut seq = 0u64;
        let small = vec![0x45u8; 64];
        let raw_frames = encode_tun_datagrams(&small, 1162, &mut seq).unwrap();
        assert_eq!(raw_frames.len(), 1);
        assert_eq!(raw_frames[0][0], TUN_FRAME_RAW);
        assert_eq!(&raw_frames[0][1..], &small[..]);

        let mut reasm = ReassemblyTable::default();
        let net = [7u8; 16];
        let peer = PeerId([3u8; 32]);
        for (len, tag) in [(1350usize, 0x45u8), (1280, 0x60), (1350, 0x60)] {
            let mut pkt = vec![0u8; len];
            pkt[0] = tag;
            for (i, b) in pkt.iter_mut().enumerate().skip(1) {
                *b = (i & 0xff) as u8;
            }
            let frags = encode_tun_datagrams(&pkt, 1162, &mut seq).unwrap();
            assert_eq!(frags.len(), 2);
            assert!(
                frags
                    .iter()
                    .all(|f| f[0] == TUN_FRAME_FRAG && f.len() <= 1162)
            );
            let first = reasm
                .receive(net, peer, 1, frags[0].slice(1..), Instant::now())
                .unwrap();
            assert!(first.is_none());
            let second = reasm
                .receive(net, peer, 1, frags[1].slice(1..), Instant::now())
                .unwrap()
                .expect("second fragment completes packet");
            assert_eq!(&second.1[..], &pkt[..]);
        }

        assert_eq!(
            encode_tun_datagrams(&[0x45u8; 5000], 1162, &mut seq),
            Err(ErrorCode::InvalidLength)
        );
    }

    #[test]
    fn f29_relay_route_renewal_scheduling_and_allocation_rotation() {
        let now = Instant::now();
        // Clamp >60s and handle past timestamps cleanly.
        assert_eq!(
            relay_route_expiry_instant(1_200, 1_000, now).saturating_duration_since(now),
            RELAY_ROUTE_MAX_TTL_CLAMP
        );
        assert_eq!(
            relay_route_expiry_instant(990, 1_000, now).saturating_duration_since(now),
            Duration::ZERO
        );

        // Primary peer renews when remaining <= 22s, NOT at 25s.
        assert!(!should_renew_relay_route(
            true,
            Some(now + Duration::from_secs(25)),
            None,
            now
        ));
        assert!(should_renew_relay_route(
            true,
            Some(now + Duration::from_secs(22)),
            None,
            now
        ));
        // Higher (fallback) peer waits until remaining <= 10s.
        assert!(!should_renew_relay_route(
            false,
            Some(now + Duration::from_secs(15)),
            None,
            now
        ));
        assert!(should_renew_relay_route(
            false,
            Some(now + Duration::from_secs(10)),
            None,
            now
        ));
        // Retry backoff suppresses retries for 2s, then retries immediately (never 30s).
        let retry_until = now + RELAY_ROUTE_RETRY_BACKOFF;
        assert!(!should_renew_relay_route(
            true,
            Some(now + Duration::from_secs(5)),
            Some(retry_until),
            now + Duration::from_secs(1)
        ));
        assert!(should_renew_relay_route(
            true,
            Some(now + Duration::from_secs(5)),
            Some(retry_until),
            retry_until
        ));

        // 120s allocation rotates around 56-64s (leaving >55s route lease) and never at 25s/45s.
        for byte in [0u8, 127, 255] {
            let pid = PeerId([byte; 32]);
            assert!(!should_rotate_relay_allocation(
                120_000,
                Duration::from_secs(45),
                pid
            ));
            assert!(should_rotate_relay_allocation(
                120_000,
                Duration::from_secs(65),
                pid
            ));
        }
    }

    #[test]
    fn f04_redundant_tun_frame_roundtrip_and_256bit_dedup() {
        let raw = vec![0x45u8; 80];
        let flow = FlowId(42);
        let frame = encode_tun_redundant_datagram(flow, 100, &raw, 1200).unwrap();
        assert_eq!(frame[0], TUN_FRAME_REDUNDANT);
        let (dec_flow, dec_seq, dec_payload) = decode_tun_redundant_datagram(&frame).unwrap();
        assert_eq!((dec_flow, dec_seq), (flow, 100));
        assert_eq!(dec_payload, raw.as_slice());

        let windows: PeerDedupWindows = Arc::new(StdMutex::new(HashMap::new()));
        let peer = PeerId([5u8; 32]);
        // First arrival (e.g. primary) accepted; duplicate (e.g. standby) rejected.
        assert!(accept_redundant_tun_packet(&windows, peer, flow, 100));
        assert!(!accept_redundant_tun_packet(&windows, peer, flow, 100));
        // Out-of-order within 256 accepted once, then rejected.
        assert!(accept_redundant_tun_packet(&windows, peer, flow, 90));
        assert!(!accept_redundant_tun_packet(&windows, peer, flow, 90));
        // Advance window beyond 256 -> old sequence rejected, distinct flow still independent.
        assert!(accept_redundant_tun_packet(&windows, peer, flow, 400));
        assert!(!accept_redundant_tun_packet(&windows, peer, flow, 100));
        assert!(accept_redundant_tun_packet(&windows, peer, FlowId(43), 100));
    }

    #[test]
    fn f04_peer_drr_prioritizes_realtime_udp_over_bulk_tcp_and_expires_stale_p1() {
        let mut udp_pkt = Vec::new();
        etherparse::PacketBuilder::ipv4([100, 64, 0, 1], [100, 64, 0, 2], 64)
            .udp(4000, 5000)
            .write(&mut udp_pkt, &[0xaa; 48])
            .unwrap();
        let mut tcp_bulk = Vec::new();
        etherparse::PacketBuilder::ipv4([100, 64, 0, 1], [100, 64, 0, 2], 64)
            .tcp(41000, 8080, 10, 65535)
            .ack(1)
            .write(&mut tcp_bulk, &[0xbb; 1100])
            .unwrap();

        let udp_meta = classify_tun_packet(&udp_pkt, Mode::Auto).unwrap();
        let tcp_meta = classify_tun_packet(&tcp_bulk, Mode::Auto).unwrap();
        assert_eq!(udp_meta.class, TrafficClass::Realtime);
        assert_eq!(tcp_meta.class, TrafficClass::Bulk);

        let mut drr = PeerDrrScheduler::new(32);
        let peer = PeerId([6u8; 32]);
        let t0 = Instant::now();
        for seq in 1..=8u64 {
            drr.enqueue(
                peer,
                ScheduledItem {
                    flow_id: tcp_meta.flow_id,
                    class: TrafficClass::Bulk,
                    wire_bytes: tcp_bulk.len(),
                    enqueued_at: t0,
                    sequence: seq,
                },
            )
            .unwrap();
        }
        drr.enqueue(
            peer,
            ScheduledItem {
                flow_id: udp_meta.flow_id,
                class: TrafficClass::Realtime,
                wire_bytes: udp_pkt.len(),
                enqueued_at: t0,
                sequence: 99,
            },
        )
        .unwrap();

        let mut sent_order = Vec::new();
        drr.run_round(
            t0,
            ROUND_MAX_ATTEMPTS,
            ROUND_MAX_BYTES,
            Duration::MAX,
            |_, item| {
                sent_order.push((item.class, item.sequence));
                SendAttemptOutcome::Sent {
                    actual_bytes: item.wire_bytes,
                }
            },
        );
        assert_eq!(
            sent_order.first().copied(),
            Some((TrafficClass::Realtime, 99)),
            "P1 Realtime UDP packet must preempt queued P3 Bulk TCP packets"
        );

        // Stale P1 packet past P1_MAX_LOCAL_DWELL is shed instead of delivered late.
        drr.enqueue(
            peer,
            ScheduledItem {
                flow_id: udp_meta.flow_id,
                class: TrafficClass::Realtime,
                wire_bytes: udp_pkt.len(),
                enqueued_at: t0,
                sequence: 100,
            },
        )
        .unwrap();
        let res = drr.run_round(
            t0 + P1_MAX_LOCAL_DWELL + Duration::from_millis(1),
            ROUND_MAX_ATTEMPTS,
            ROUND_MAX_BYTES,
            Duration::MAX,
            |_, item| SendAttemptOutcome::Sent {
                actual_bytes: item.wire_bytes,
            },
        );
        assert_eq!(res.p1_expired, 1);
    }

    #[test]
    fn f04_production_tcp_split_ingress_respects_policy_toggle_and_degraded_window() {
        let local_ip: IpAddr = "100.64.0.1".parse().unwrap();
        let peer_ip: IpAddr = "100.64.0.2".parse().unwrap();
        let peer = PeerId([0x77; 32]);
        let vip_to_peer = Arc::new(StdMutex::new(HashMap::from([(peer_ip, peer)])));
        let allow_split = Arc::new(AtomicBool::new(false));
        let t0 = Instant::now();
        let scope = FlowScope {
            network_id: [1u8; 16],
            peer_id: peer,
            generation: 1,
        };
        let mut ingress = ProductionTcpSplitIngress::new(
            scope,
            TunSplitAccessPolicy {
                local_ip,
                vip_to_peer,
                allow_split: allow_split.clone(),
            },
            t0,
        );
        ingress.policy_mut().set_force_raw(true);
        ingress.policy_mut().record_window(SplitPolicyWindow {
            window_sec: 1,
            sent_packets: 100,
            lost_packets: 10,
            avg_rtt: Some(Duration::from_millis(90)),
            tcp_degraded: true,
        });

        let make_syn = |src_port: u16, dst_octets: [u8; 4]| {
            let mut buf = Vec::new();
            etherparse::PacketBuilder::ipv4([100, 64, 0, 1], dst_octets, 64)
                .tcp(src_port, 8080, 1000, 65535)
                .syn()
                .write(&mut buf, &[])
                .unwrap();
            IpPacket {
                flow_id: FlowId(1),
                class: TrafficClass::Realtime,
                payload: Bytes::from(buf),
            }
        };

        // tcp_split=false forces Bypass even when link window is degraded.
        assert_eq!(
            ingress.ingest(&make_syn(45000, [100, 64, 0, 2]), t0),
            TcpDisposition::Bypass
        );
        assert!(ingress.pop_pending_open().is_none());

        // Flip tcp_split=true -> unauthorized VIP rejected, authorized peer VIP splits into PendingSplitOpen + SYN-ACK.
        allow_split.store(true, Ordering::Release);
        ingress.policy_mut().set_force_raw(false);
        assert_eq!(
            ingress.ingest(&make_syn(45001, [100, 64, 0, 99]), t0),
            TcpDisposition::Rejected(ErrorCode::Forbidden)
        );
        assert_eq!(
            ingress.ingest(&make_syn(45002, [100, 64, 0, 2]), t0),
            TcpDisposition::Consumed
        );
        let open = ingress
            .pop_pending_open()
            .expect("degraded split must emit PendingSplitOpen");
        assert_eq!(open.scope.peer_id, peer);
        assert_eq!(open.header.dst_port, 8080);
        let syn_ack = ingress
            .poll(t0)
            .expect("split ingress must emit SYN-ACK for local TUN");
        let (src, dst) = parse_ip_endpoints(&syn_ack.payload).unwrap();
        assert_eq!((src, dst), (peer_ip, local_ip));
    }

    #[test]
    fn f04_honest_effective_policy_reflects_mode_tun_standby_and_breaker() {
        let base = default_policy();
        // Without TUN, TUN-only features (tcp_split, redundancy, disable_offload) are honestly false.
        let no_tun = compute_effective_policy(&base, false, true, false);
        assert!(!no_tun.tcp_split);
        assert!(!no_tun.redundancy);
        assert!(!no_tun.disable_offload);

        // With TUN in Auto: tcp_split=true; redundancy requires standby path AND healthy breaker.
        let no_standby = compute_effective_policy(&base, true, false, false);
        assert!(no_standby.tcp_split);
        assert!(!no_standby.redundancy);

        let full_auto = compute_effective_policy(&base, true, true, false);
        assert!(full_auto.tcp_split);
        assert!(full_auto.redundancy);

        let tripped = compute_effective_policy(&base, true, true, true);
        assert!(!tripped.redundancy);

        // LowLatency disables tcp_split, keeps redundancy; Throughput keeps tcp_split, disables redundancy.
        let low = Policy {
            mode: Mode::LowLatency as i32,
            disable_offload: true,
            ..base.clone()
        };
        let eff_low = compute_effective_policy(&low, true, true, false);
        assert!(!eff_low.tcp_split);
        assert!(eff_low.redundancy);
        assert!(eff_low.disable_offload);

        let tp = Policy {
            mode: Mode::Throughput as i32,
            ..base.clone()
        };
        let eff_tp = compute_effective_policy(&tp, true, true, false);
        assert!(eff_tp.tcp_split);
        assert!(!eff_tp.redundancy);

        // DaemonBackend with attached policy hook returns honest effective != preferred while
        // standalone DaemonBackend (no hook) preserves echo behavior for IPC unit tests.
        let (mut standalone, _rx1) = test_backend();
        assert_eq!(standalone.apply_policy(low.clone()), Ok(low.clone()));

        let (mut wired, _rx2) = test_backend();
        wired.attach_policy_hook(Arc::new(|p| {
            compute_effective_policy(p, true, false, false)
        }));
        let applied = wired.apply_policy(low.clone()).unwrap();
        assert!(!applied.tcp_split);
        assert!(!applied.redundancy);
        let snap = wired.snapshot();
        assert_eq!(snap.preferred, Some(low));
        assert_eq!(snap.effective, Some(applied.clone()));
        let seq_before = snap.sequence;
        wired.sync_effective_policy(applied);
        assert_eq!(wired.snapshot().sequence, seq_before);
        wired.sync_effective_policy(eff_low.clone());
        assert_eq!(wired.snapshot().effective, Some(eff_low));
        assert!(wired.snapshot().sequence > seq_before);
    }

    #[test]
    fn f31_discover_local_lan_ips_for_accepts_control_and_relay_targets() {
        let targets = [
            "127.0.0.1:8443".parse::<SocketAddr>().unwrap(),
            "8.8.8.8:53".parse::<SocketAddr>().unwrap(),
        ];
        let ips = discover_local_lan_ips_for(&targets);
        let uniq: HashSet<IpAddr> = ips.iter().copied().collect();
        assert_eq!(uniq.len(), ips.len());
        assert!(
            ips.iter()
                .all(|ip| !ip.is_loopback() && !ip.is_unspecified())
        );
    }
}

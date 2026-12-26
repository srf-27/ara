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
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    io::{self, Write},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex as StdMutex, RwLock,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use ara_core::fragment::{ReassemblyTable, encode_overlay};
use ara_identity::fill_secure_random;
use ara_platform::coordinator::{IntentJournal, IntentState};
use ara_proto::{
    ErrorCode, FlowId, IpPacket, PeerId, SessionId, TrafficClass,
    ipc::{
        Body, Command, MAX_RESPONSE_LEN, Mode, PathKind, PeerStatus, Policy, Snapshot,
        TransferState, TransferStatus,
        v2::{BodyV2, CommandV2},
    },
    mux::ALPN_PEER_V2,
};
use ara_transfer::multistream::MultistreamHandle;
use ara_transport::{BoundQuinnSession, PeerAllowlist, PeerQuinnEndpoint, quinn_mesh_configs};
use bytes::{Bytes, BytesMut};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    sync::{Mutex, Semaphore, mpsc},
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
        RelayAllocationLease, RelayMuxUdpSocket, discover_local_lan_ips, is_synthetic_relay_addr,
        is_tcp_bridge_synth_addr,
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
    pub auth_key_file: Option<PathBuf>,
    pub delete_auth_key_file: bool,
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

pub struct DaemonTransfer {
    pub status: TransferStatus,
    pub handle: Option<MultistreamHandle>,
    pub grant: Option<RedeemedGrant>,
}

pub type RepairHook = Box<dyn FnMut() -> Result<(), ErrorCode> + Send>;

pub fn default_policy() -> Policy {
    Policy {
        mode: Mode::Auto as i32,
        tcp_split: true,
        redundancy: true,
        file_bytes_per_sec: 0,
        disable_offload: false,
    }
}

fn generate_room_code() -> Result<String, ErrorCode> {
    // Rejection sampling for uniform distribution over 000000..=999999.
    let mut raw = [0u8; 4];
    for _ in 0..32 {
        fill_secure_random(&mut raw).map_err(|_| ErrorCode::Crypto)?;
        let v = u32::from_be_bytes(raw);
        if v < 4_294_000_000 {
            return Ok(format!("{:06}", v % 1_000_000));
        }
    }
    Err(ErrorCode::Crypto)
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
            next_transfer_id: 1,
            tx_bytes_per_sec: 0,
            game_p99_ms: 0,
            policy_rate_limit: Arc::new(AtomicU64::new(initial_rate)),
            repair_hook: None,
            transfer_tx: None,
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
            let state =
                TransferState::try_from(entry.status.state).unwrap_or(TransferState::Failed);
            if matches!(
                state,
                TransferState::Offered | TransferState::Active | TransferState::Paused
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

    /// Transition an `Offered` transfer to `Active` only if not already cancelled/finished.
    pub fn mark_transfer_active_if_offered(&mut self, transfer_id: u64) -> bool {
        let Some(entry) = self.transfers.get_mut(&transfer_id) else {
            return false;
        };
        if TransferState::try_from(entry.status.state) != Ok(TransferState::Offered) {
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
        entry.grant = None;
        entry.status.bytes_per_sec = 0;
        let current = TransferState::try_from(entry.status.state).unwrap_or(TransferState::Failed);
        if matches!(
            current,
            TransferState::Complete | TransferState::Cancelled | TransferState::Failed
        ) {
            return;
        }
        entry.status.persisted = persisted.min(entry.status.size);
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
                Ok(TransferState::Complete | TransferState::Cancelled | TransferState::Failed)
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
                TransferState::Complete | TransferState::Cancelled | TransferState::Failed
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
        let code = generate_room_code()?;
        self.room_name = Some(trimmed.to_owned());
        self.room_code = Some(code.clone());
        self.bump_seq();
        Ok(code)
    }

    fn join_room(&mut self, code: &str) -> Result<(), ErrorCode> {
        if code.len() != 6 || !code.bytes().all(|b| b.is_ascii_digit()) {
            return Err(ErrorCode::InvalidFrame);
        }
        // Only succeeds against the active room code when running standalone without a control server.
        if self.room_code.as_deref() != Some(code) {
            return Err(ErrorCode::NotFound);
        }
        self.bump_seq();
        Ok(())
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
        entry.status.state = TransferState::Active as i32;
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
        entry.status.state = TransferState::Cancelled as i32;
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
            TransferState::Offered | TransferState::Active | TransferState::Paused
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

    fn apply_policy(&mut self, next: Policy) -> Result<Policy, ErrorCode> {
        Mode::try_from(next.mode).map_err(|_| ErrorCode::InvalidFrame)?;
        self.policy_rate_limit
            .store(next.file_bytes_per_sec, Ordering::Release);
        self.preferred_policy = next.clone();
        self.effective_policy = next.clone();
        self.bump_seq();
        Ok(next)
    }

    fn repair_network(&mut self) -> Result<(), ErrorCode> {
        if let Some(hook) = &mut self.repair_hook {
            hook()?;
            self.bump_seq();
            return Ok(());
        }
        // Fail closed on unfinished or residual-conflict journals requiring operator review.
        let journal = IntentJournal::new(&self.journal_path);
        match journal.read() {
            Ok(None) => {
                self.bump_seq();
                Ok(())
            }
            Ok(Some(rec))
                if rec.state.is_unfinished() || rec.state == IntentState::ResidualConflict =>
            {
                Err(ErrorCode::Busy)
            }
            Ok(Some(_)) => {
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
        });
    }
    Ok((Arc::new(Mutex::new(service)), principal))
}

fn build_identity_info(control: &ControlBridge) -> ara_proto::ipc::v2::IdentityInfo {
    let (local_virtual_ip, room_code, peer_meta) = control.identity_snapshot();
    ara_proto::ipc::v2::IdentityInfo {
        local_peer_id: Bytes::copy_from_slice(&control.self_peer_id().0),
        local_virtual_ip,
        room_code,
        peer_meta,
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
    dialing: Arc<StdMutex<HashSet<PeerId>>>,
    peer_id: PeerId,
}

impl Drop for DialGuard {
    fn drop(&mut self) {
        self.dialing
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&self.peer_id);
    }
}

/// Callback invoked after releasing `PeerMesh` locks when a live QUIC session is installed.
pub type SessionAttachedHook = Arc<dyn Fn(PeerId, u64, u64, Arc<BoundQuinnSession>) + Send + Sync>;

type TunBridgeSlot = Arc<StdMutex<Option<(String, Arc<OptionalTunBridge>)>>>;

/// Bounded dual-role mTLS 1.3 QUIC mesh owning live `BoundQuinnSession` links for room peers.
pub type DrainingSession = (PeerId, u64, Arc<BoundQuinnSession>, Instant);

const TUN_FRAME_RAW: u8 = 0x54;
const TUN_FRAME_FRAG: u8 = 0x55;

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
    udp_socket: Arc<RelayMuxUdpSocket>,
    local_addr: SocketAddr,
    self_peer_id: PeerId,
    control_tls: bool,
    control_loopback: bool,
    public_addr: Option<SocketAddr>,
    relay_addr: StdMutex<Option<SocketAddr>>,
    tcp_bridge_addr: StdMutex<Option<SocketAddr>>,
    reflexive_addr: StdMutex<Option<SocketAddr>>,
    enable_tun: bool,
    force_relay: AtomicBool,
    force_tcp_relay: AtomicBool,
    tun_status: StdMutex<TunStatus>,
    tun_bridge: TunBridgeSlot,
    peer_vips: Arc<StdMutex<HashMap<PeerId, IpAddr>>>,
    vip_to_peer: Arc<StdMutex<HashMap<IpAddr, PeerId>>>,
    allowed: PeerAllowlist,
    active_epoch: AtomicU64,
    sessions: Arc<StdMutex<HashMap<PeerId, ActiveMeshSession>>>,
    session_hook: StdMutex<Option<SessionAttachedHook>>,
    dial_sem: Arc<Semaphore>,
    accept_sem: Arc<Semaphore>,
    dialing: Arc<StdMutex<HashSet<PeerId>>>,
    next_dial_after: Arc<StdMutex<HashMap<PeerId, Instant>>>,
    direct_backoff_until: Arc<StdMutex<HashMap<PeerId, Instant>>>,
    draining_sessions: Arc<StdMutex<Vec<DrainingSession>>>,
    failover_notify: Arc<tokio::sync::Notify>,
}

impl PeerMesh {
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
        let control_tls = control.endpoint_is_tls();
        let control_loopback = control.endpoint_is_loopback();
        let bind_ip = if !control_tls && control_loopback {
            match control.endpoint_addr().ip() {
                IpAddr::V4(_) => IpAddr::V4(Ipv4Addr::LOCALHOST),
                IpAddr::V6(_) => IpAddr::V6(Ipv6Addr::LOCALHOST),
            }
        } else {
            IpAddr::V4(Ipv4Addr::UNSPECIFIED)
        };
        let udp_socket = RelayMuxUdpSocket::bind(SocketAddr::new(bind_ip, listen_port))?;
        let allowed: PeerAllowlist = Arc::new(RwLock::new(HashSet::new()));
        let (server_cfg, client_cfg) =
            quinn_mesh_configs(&control.device_key(), allowed.clone(), ALPN_PEER_V2)
                .map_err(|e| io::Error::other(format!("mesh TLS config failed: {e}")))?;
        let endpoint =
            PeerQuinnEndpoint::from_socket(udp_socket.clone(), Some(server_cfg), Some(client_cfg))
                .map_err(|e| io::Error::other(format!("mesh QUIC bind failed: {e}")))?;
        let local_addr = endpoint
            .local_addr()
            .map_err(|e| io::Error::other(format!("mesh local_addr failed: {e}")))?;
        Ok(Arc::new(Self {
            endpoint: Arc::new(endpoint),
            udp_socket,
            local_addr,
            self_peer_id: control.self_peer_id(),
            control_tls,
            control_loopback,
            public_addr,
            relay_addr: StdMutex::new(relay_addr),
            tcp_bridge_addr: StdMutex::new(None),
            reflexive_addr: StdMutex::new(None),
            enable_tun,
            force_relay: AtomicBool::new(false),
            force_tcp_relay: AtomicBool::new(false),
            tun_status: StdMutex::new(TunStatus::disabled(None)),
            tun_bridge: Arc::new(StdMutex::new(None)),
            peer_vips: Arc::new(StdMutex::new(HashMap::new())),
            vip_to_peer: Arc::new(StdMutex::new(HashMap::new())),
            allowed,
            active_epoch: AtomicU64::new(0),
            sessions: Arc::new(StdMutex::new(HashMap::new())),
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
        ara_proto::ipc::v2::NetStatus {
            tun_active: tun.active,
            tun_status: tun.detail,
            relay_connected: relay_addr.is_some(),
            relay_addr,
            public_addr,
            local_addrs,
        }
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
            for lan_ip in discover_local_lan_ips() {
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
            *self.tun_bridge.lock().unwrap_or_else(|e| e.into_inner()) =
                Some((vip.to_owned(), bridge.clone()));
            let sessions = self.sessions.clone();
            let vip_to_peer = self.vip_to_peer.clone();
            tokio::spawn(async move {
                let mut seq_by_peer: HashMap<PeerId, u64> = HashMap::new();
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
                while let Some(pkt) = rx.recv().await {
                    let raw: &[u8] = pkt.as_ref();
                    let Some((src, dst)) = parse_ip_endpoints(raw) else {
                        continue;
                    };
                    if src != local_ip {
                        continue;
                    }
                    let Some(target_peer) = vip_to_peer
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .get(&dst)
                        .copied()
                    else {
                        continue;
                    };
                    let sess = sessions
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .get(&target_peer)
                        .filter(|entry| !entry.session.is_closed())
                        .map(|entry| entry.session.clone());
                    let Some(sess) = sess else {
                        continue;
                    };
                    let Some(max_dgram) = sess.max_datagram_size() else {
                        note_drop("unsupported", raw.len(), None);
                        continue;
                    };
                    let seq = seq_by_peer.entry(target_peer).or_insert(0);
                    let Ok(frames) = encode_tun_datagrams(raw, max_dgram, seq) else {
                        note_drop("oversized", raw.len(), Some(max_dgram));
                        continue;
                    };
                    let total_bytes: usize = frames.iter().map(Bytes::len).sum();
                    if sess.datagram_send_buffer_space() < total_bytes {
                        note_drop("queue_full", raw.len(), Some(max_dgram));
                        continue;
                    }
                    for frame in frames {
                        if let Err(err) = sess.try_send_datagram(frame) {
                            let reason = match err {
                                ErrorCode::Busy => "queue_full",
                                ErrorCode::InvalidLength => "oversized",
                                _ => "unsupported",
                            };
                            note_drop(reason, raw.len(), Some(max_dgram));
                            break;
                        }
                    }
                }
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

    pub fn set_allowlist(&self, peers: &[PeerId]) {
        let mut allowed = self.allowed.write().unwrap_or_else(|e| e.into_inner());
        allowed.clear();
        allowed.extend(peers.iter().copied());
    }

    pub fn clear_all(&self, reason: ErrorCode) {
        self.active_epoch.store(0, Ordering::Release);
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
            self.draining_sessions
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .drain(..)
                .map(|(_, _, sess, _)| sess),
        );
        self.next_dial_after
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
        self.direct_backoff_until
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
        self.udp_socket.clear_routes();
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
        self.clear_all(ErrorCode::NotFound);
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
        let new_session = Arc::new(bound);
        let outcome = {
            let mut guard = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
            let still_allowed = self.active_epoch.load(Ordering::Acquire) == room_epoch
                && self
                    .allowed
                    .read()
                    .unwrap_or_else(|e| e.into_inner())
                    .contains(&peer_id);
            if !still_allowed {
                Err((new_session.clone(), ErrorCode::Forbidden))
            } else if !guard.contains_key(&peer_id) && guard.len() >= MAX_MESH_SESSIONS {
                Err((new_session.clone(), ErrorCode::Busy))
            } else if let Some(existing) = guard.get(&peer_id)
                && existing.room_epoch == room_epoch
                && !existing.session.is_closed()
            {
                if priority(path_kind) < priority(existing.path_kind) {
                    Err((new_session.clone(), ErrorCode::Busy))
                } else if priority(path_kind) > priority(existing.path_kind) {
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
                    Ok(prev)
                } else if is_canonical_side {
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
                    Ok(prev)
                } else {
                    Err((new_session.clone(), ErrorCode::Busy))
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
                Ok(prev)
            }
        };
        match outcome {
            Err((rejected, err)) => {
                rejected.close(err);
                Err(err)
            }
            Ok(prev) => {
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
                // Spawn per-session datagram handler for 250ms keepalive failover & L3 TUN packets.
                let sess_dg = new_session.clone();
                let peer_vips_dg = self.peer_vips.clone();
                let tun_bridge_dg = self.tun_bridge.clone();
                let monitor_direct = path_kind == PathKind::Direct && self.relay_addr().is_some();
                let next_dial_dg = self.next_dial_after.clone();
                let direct_backoff_dg = self.direct_backoff_until.clone();
                let failover_notify_dg = self.failover_notify.clone();
                tokio::spawn(async move {
                    let mut ping_timer = tokio::time::interval(Duration::from_millis(250));
                    ping_timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                    let mut missed = 0u8;
                    let mut nonce = 1u64;
                    let mut last_rx_bytes = sess_dg.stats_snapshot().udp_rx_bytes;
                    let mut reassembly = ReassemblyTable::default();
                    let mut reasm_net = [0u8; 16];
                    reasm_net[..8].copy_from_slice(&room_epoch.to_be_bytes());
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
                                            bridge.write_from_peer(src_ip, &dgram[1..]);
                                        }
                                    }
                                }
                                Ok(dgram) if dgram.len() > 1 && dgram[0] == TUN_FRAME_FRAG => {
                                    if let Ok(Some((_, payload))) = reassembly.receive(
                                        reasm_net,
                                        peer_id,
                                        path_id,
                                        dgram.slice(1..),
                                        Instant::now(),
                                    ) {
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
                                                bridge.write_from_peer(src_ip, &payload);
                                            }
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
        let peer_set: HashSet<PeerId> = ctx.peers.iter().copied().collect();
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
            let mut guard = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
            let mut remove_keys = Vec::new();
            for (&peer_id, entry) in guard.iter_mut() {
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
                    continue;
                }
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
            for peer_id in remove_keys {
                if let Some(removed) = guard.remove(&peer_id) {
                    stale_sessions.push(removed.session);
                }
            }
        }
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
        if !dialing.insert(remote) {
            return;
        }
    }
    let guard = DialGuard {
        dialing: mesh.dialing.clone(),
        peer_id: remote,
    };
    tokio::spawn(async move {
        let _permit = permit;
        let _guard = guard;
        let ok = async {
            let session = mesh.endpoint.connect(addr, handshake_timeout).await?;
            if session.peer_id()? != remote {
                session
                    .connection()
                    .close((ErrorCode::Unauthenticated as u32).into(), b"peer mismatch");
                return Err(ErrorCode::Unauthenticated);
            }
            let bind_ctx = session.room_bind_context(mesh.self_peer_id, ctx.network_id)?;
            let bound = session
                .authorize_with_lock(
                    &control.device_key(),
                    bind_ctx,
                    &ctx.verifier,
                    handshake_timeout,
                )
                .await?;
            if bound.require_peer_alpn().is_err() {
                bound.close(ErrorCode::UnsupportedVersion);
                return Err(ErrorCode::UnsupportedVersion);
            }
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
    let mut last_relay_route_renew: HashMap<PeerId, Instant> = HashMap::new();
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
            last_relay_route_renew.clear();
            first_direct_attempt.clear();
            direct_attempt_idx.clear();
            last_relay_attempt.clear();
            last_direct_upgrade_probe.clear();
            last_udp_tx = 0;
            last_metrics_at = None;
            service.lock().await.backend_mut().set_metrics(0, 0);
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
            }
        }

        let needs_publish = published_epoch != Some(ctx.epoch)
            || last_published.is_none_or(|t| t.elapsed() >= CANDIDATE_REFRESH_INTERVAL);
        let can_retry_publish =
            last_publish_attempt.is_none_or(|t| t.elapsed() >= DIAL_RETRY_BACKOFF);
        if needs_publish && can_retry_publish {
            last_publish_attempt = Some(Instant::now());
            if !mesh.force_tcp_relay()
                && let Some(relay_ep) = mesh.relay_addr()
            {
                if let Ok(refl) = mesh
                    .udp_socket()
                    .discover_reflexive_addr(relay_ep, Duration::from_secs(1))
                    .await
                {
                    mesh.set_reflexive_addr(Some(refl));
                }
                let need_alloc = match cached_relay_lease.as_ref() {
                    Some((ep, lease, obtained)) => {
                        *ep != relay_ep
                            || obtained.elapsed() >= Duration::from_millis(lease.ttl_ms * 60 / 100)
                    }
                    None => true,
                };
                if need_alloc {
                    match mesh
                        .udp_socket()
                        .allocate_on_relay(relay_ep, mesh.self_peer_id, Duration::from_secs(2))
                        .await
                    {
                        Ok(lease) => {
                            cached_relay_lease = Some((relay_ep, lease, Instant::now()));
                        }
                        Err(_) => {
                            cached_relay_lease = None;
                        }
                    }
                }
                if let Some((ep, lease, _)) = cached_relay_lease.as_ref()
                    && *ep == relay_ep
                {
                    let ttl_secs = (lease.ttl_ms / 1000).clamp(30, 120);
                    if control
                        .upsert_relay_allocation(
                            ctx.network_id,
                            lease.allocation_id,
                            Some(*ep),
                            ttl_secs,
                            Some((lease.boot_id, lease.ttl_ms, lease.proof_mac)),
                        )
                        .await
                        .is_err()
                    {
                        cached_relay_lease = None;
                    }
                }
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
        last_relay_route_renew.retain(|p, _| ctx.peers.contains(p));
        last_tcp_attempt.retain(|p, _| ctx.peers.contains(p));
        last_direct_upgrade_probe.retain(|p, _| ctx.peers.contains(p));

        // Proactively renew active/standby relay routes every 30s so RelayBroker runs CMD_RENEW_ROUTE in place.
        if mesh.relay_addr().is_some() && !mesh.force_tcp_relay() {
            for remote in ctx.peers.iter().copied() {
                if mesh.self_peer_id.0 >= remote.0 {
                    continue;
                }
                let has_relay = mesh.udp_socket().synthetic_addr_for(remote).is_some();
                if has_relay
                    && last_relay_route_renew
                        .get(&remote)
                        .is_none_or(|t| t.elapsed() >= Duration::from_secs(30))
                {
                    last_relay_route_renew.insert(remote, now_inst);
                    if let Ok(route) = control.request_relay_route(ctx.network_id, remote).await {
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
            }
        }

        if mesh.relay_addr().is_some()
            && !mesh.force_tcp_relay()
            && last_relay_poll.is_none_or(|t| t.elapsed() >= SNAPSHOT_POLL_INTERVAL)
        {
            last_relay_poll = Some(now_inst);
            if let Ok(routes) = control.list_relay_routes(ctx.network_id).await {
                for r in routes {
                    if !ctx.peers.contains(&r.peer_id) {
                        continue;
                    }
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
                if dialing.contains(&remote) {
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
                            last_relay_route_renew.insert(remote, now_inst);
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

pub fn read_passkey_file_bounded(path: &Path) -> io::Result<String> {
    use std::io::Read;
    let meta = std::fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "auth key file must be a regular non-symlink file",
        ));
    }
    let max = ara_proto::passkey::MAX_PASSKEY_INPUT_BYTES;
    let mut buf = String::new();
    std::fs::File::open(path)?
        .take((max + 1) as u64)
        .read_to_string(&mut buf)?;
    if buf.len() > max {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "auth key file exceeds 16 KiB limit",
        ));
    }
    Ok(buf)
}

async fn init_control_bridge(
    config: &DaemonConfig,
) -> io::Result<(
    Option<Arc<ControlBridge>>,
    Option<crate::control_client::VerifiedRoomJoin>,
    Option<SocketAddr>,
    Option<SocketAddr>,
)> {
    let passkey_tok = match config.auth_key_file.as_deref() {
        Some(path) => {
            let raw = read_passkey_file_bounded(path)?;
            let tok = ara_proto::passkey::parse_passkey_input(&raw).map_err(|e| {
                io::Error::new(io::ErrorKind::InvalidInput, format!("invalid passkey: {e}"))
            })?;
            Some(tok)
        }
        None => None,
    };
    let effective_url = match (
        config.control_url.as_deref(),
        passkey_tok.as_ref().map(|t| t.control_url.as_str()),
    ) {
        (Some(a), Some(b)) if a.trim_end_matches('/') != b.trim_end_matches('/') => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "passkey control_url conflicts with --control-url",
            ));
        }
        (Some(a), _) => a,
        (None, Some(b)) => b,
        (None, None) => return Ok((None, None, config.relay_addr, config.tcp_bridge_addr)),
    };
    let effective_pin = match (
        config.authority_peer_id,
        passkey_tok.as_ref().map(|t| t.authority_peer_id),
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
        passkey_tok.as_ref(),
    )
    .await
    .map_err(|e| io::Error::other(format!("control registration failed: {e}")))?;
    if config.delete_auth_key_file
        && let Some(path) = config.auth_key_file.as_deref()
        && let Err(err) = std::fs::remove_file(path)
        && err.kind() != io::ErrorKind::NotFound
    {
        tracing::warn!(path = %path.display(), error = %err, "failed to delete passkey file after redemption");
    }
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
                            shutdown_notify.notify_waiters();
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
    runtime.block_on(async move {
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
                if let Some(joined) = initial_room
                    && c.install_room(&joined).is_ok()
                {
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
        let server = FullUnixServer::bind(socket_path, allowed_client)?;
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
        let parent_exit = async {
            match &parent_watch {
                Some(fd) => {
                    let _ = fd.readable().await;
                }
                None => std::future::pending::<()>().await,
            }
        };
        tokio::pin!(parent_exit);
        let result = loop {
            tokio::select! {
                biased;
                _ = terminate.recv() => break Ok(()),
                _ = interrupt.recv() => break Ok(()),
                _ = update_shutdown.notified() => break Ok(()),
                _ = &mut parent_exit => break Ok(()),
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
        result
    })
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
    let parent_exit = match config.parent_pid {
        Some(pid) => Some(watch_process_exit(pid)?),
        None => None,
    };
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()?;
    runtime.block_on(async move {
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
                if let Some(joined) = initial_room
                    && c.install_room(&joined).is_ok()
                {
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
        let mut server = FullPipeServer::bind(pipe_name, config.allowed_client_pid)?;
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
        let result = loop {
            tokio::select! {
                biased;
                _ = tokio::signal::ctrl_c() => break Ok(()),
                _ = update_shutdown.notified() => break Ok(()),
                _ = &mut parent_done => break Ok(()),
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
        result
    })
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
    fn read_passkey_file_bounded_preserves_file_on_invalid_or_valid_read() {
        let dir = std::env::temp_dir().join(format!("ara-pk-read-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("key.arakey");
        std::fs::write(&p, "not-a-valid-passkey").unwrap();
        assert_eq!(
            read_passkey_file_bounded(&p).unwrap(),
            "not-a-valid-passkey"
        );
        assert!(
            p.exists(),
            "passkey file must not be deleted during bounded read"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}

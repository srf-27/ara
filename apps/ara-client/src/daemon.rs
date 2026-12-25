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
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use ara_identity::fill_secure_random;
use ara_platform::coordinator::{IntentJournal, IntentState};
use ara_proto::{
    ErrorCode, PeerId, SessionId,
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
    daemon_transfer::{DaemonTransferCoordinator, DaemonTransferEvent, TRANSFER_EVENT_QUEUE_CAP},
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

/// Bounded dual-role mTLS 1.3 QUIC mesh owning live `BoundQuinnSession` links for room peers.
pub struct PeerMesh {
    endpoint: Arc<PeerQuinnEndpoint>,
    local_addr: SocketAddr,
    self_peer_id: PeerId,
    allowed: PeerAllowlist,
    active_epoch: AtomicU64,
    sessions: Arc<StdMutex<HashMap<PeerId, ActiveMeshSession>>>,
    session_hook: StdMutex<Option<SessionAttachedHook>>,
    dial_sem: Arc<Semaphore>,
    accept_sem: Arc<Semaphore>,
    dialing: Arc<StdMutex<HashSet<PeerId>>>,
    next_dial_after: Arc<StdMutex<HashMap<PeerId, Instant>>>,
}

impl PeerMesh {
    pub fn bind_for_control(control: &ControlBridge) -> io::Result<Arc<Self>> {
        let bind_ip = match control.endpoint_addr().ip() {
            IpAddr::V4(_) => IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V6(_) => IpAddr::V6(Ipv6Addr::LOCALHOST),
        };
        let allowed: PeerAllowlist = Arc::new(RwLock::new(HashSet::new()));
        let (server_cfg, client_cfg) =
            quinn_mesh_configs(&control.device_key(), allowed.clone(), ALPN_PEER_V2)
                .map_err(|e| io::Error::other(format!("mesh TLS config failed: {e}")))?;
        let endpoint = PeerQuinnEndpoint::dual(SocketAddr::new(bind_ip, 0), server_cfg, client_cfg)
            .map_err(|e| io::Error::other(format!("mesh QUIC bind failed: {e}")))?;
        let local_addr = endpoint
            .local_addr()
            .map_err(|e| io::Error::other(format!("mesh local_addr failed: {e}")))?;
        Ok(Arc::new(Self {
            endpoint: Arc::new(endpoint),
            local_addr,
            self_peer_id: control.self_peer_id(),
            allowed,
            active_epoch: AtomicU64::new(0),
            sessions: Arc::new(StdMutex::new(HashMap::new())),
            session_hook: StdMutex::new(None),
            dial_sem: Arc::new(Semaphore::new(MAX_INFLIGHT_MESH_DIALS)),
            accept_sem: Arc::new(Semaphore::new(MAX_INFLIGHT_MESH_HANDSHAKES)),
            dialing: Arc::new(StdMutex::new(HashSet::new())),
            next_dial_after: Arc::new(StdMutex::new(HashMap::new())),
        }))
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
        let drained: Vec<Arc<BoundQuinnSession>> = self
            .sessions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .drain()
            .map(|(_, entry)| entry.session)
            .collect();
        self.next_dial_after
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
            } else {
                let prev = guard
                    .insert(
                        peer_id,
                        ActiveMeshSession {
                            room_epoch,
                            path_id,
                            session: new_session.clone(),
                            last_rtt_ms: None,
                            jitter_ms: 0,
                        },
                    )
                    .map(|p| p.session);
                Ok(prev)
            }
        };
        match outcome {
            Err((rejected, err)) => {
                rejected.close(err);
                Err(err)
            }
            Ok(prev) => {
                if let Some(old) = prev {
                    old.close(ErrorCode::NotFound);
                }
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
                        path: PathKind::Direct as i32,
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
            if bound.require_alpn(ALPN_PEER_V2).is_err() {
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
            let session = mesh.endpoint.connect(addr, MESH_HANDSHAKE_TIMEOUT).await?;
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
                    MESH_HANDSHAKE_TIMEOUT,
                )
                .await?;
            if bound.require_alpn(ALPN_PEER_V2).is_err() {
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
    let mut last_udp_tx: u64 = 0;
    let mut last_metrics_at: Option<Instant> = None;

    loop {
        tokio::select! {
            _ = interval.tick() => {}
            _ = notify.notified() => {}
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
            published_epoch = None;
            last_published = None;
            last_publish_attempt = None;
            last_udp_tx = 0;
            last_metrics_at = None;
            service.lock().await.backend_mut().set_metrics(0, 0);
            continue;
        };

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
            let cand_gen = control.next_candidate_generation();
            match control
                .upsert_quic_candidate(
                    ctx.network_id,
                    cand_gen,
                    mesh.local_addr(),
                    CANDIDATE_TTL_SECS,
                )
                .await
            {
                Ok(()) => {
                    if control.active_room_epoch() == Some(ctx.epoch) {
                        published_epoch = Some(ctx.epoch);
                        last_published = Some(Instant::now());
                    }
                }
                Err(err) => {
                    tracing::debug!(code = ?err, "failed to publish QUIC candidate");
                }
            }
        }

        let now_inst = Instant::now();
        let wanted_dials: HashSet<PeerId> = if mesh.session_count() >= MAX_MESH_SESSIONS {
            HashSet::new()
        } else {
            let dialing = mesh.dialing.lock().unwrap_or_else(|e| e.into_inner());
            let backoff = mesh
                .next_dial_after
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            ctx.peers
                .iter()
                .copied()
                .filter(|remote| {
                    mesh.self_peer_id.0 < remote.0
                        && !mesh.has_live_session(remote, ctx.epoch)
                        && !dialing.contains(remote)
                        && backoff.get(remote).is_none_or(|until| now_inst >= *until)
                })
                .collect()
        };
        if !wanted_dials.is_empty() {
            match control.list_quic_candidates(ctx.network_id).await {
                Ok(candidates) => {
                    if control.active_room_epoch() == Some(ctx.epoch) {
                        for (remote, addr) in candidates {
                            if wanted_dials.contains(&remote) {
                                spawn_mesh_dial(
                                    mesh.clone(),
                                    control.clone(),
                                    ctx.clone(),
                                    remote,
                                    addr,
                                );
                            }
                        }
                    }
                }
                Err(err) => {
                    tracing::debug!(code = ?err, "failed to fetch QUIC candidates");
                }
            }
        }
    }
}

async fn init_control_bridge(config: &DaemonConfig) -> io::Result<Option<Arc<ControlBridge>>> {
    let Some(raw_url) = config.control_url.as_deref() else {
        return Ok(None);
    };
    let endpoint = ControlEndpoint::parse(raw_url)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
    let bridge = ControlBridge::connect(
        &config.state_dir,
        endpoint,
        &config.display_name,
        config.authority_peer_id,
    )
    .await
    .map_err(|e| io::Error::other(format!("control registration failed: {e}")))?;
    Ok(Some(Arc::new(bridge)))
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
        .worker_threads(4)
        .enable_all()
        .build()?;
    runtime.block_on(async move {
        let control = init_control_bridge(&config).await?;
        let mesh = match control.as_ref() {
            Some(c) => Some(PeerMesh::bind_for_control(c)?),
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
                // Verify same-UID ownership of --parent-pid before opening pidfd (allows sibling supervisor PIDs).
                let status = std::fs::read_to_string(format!("/proc/{p}/status"))
                    .map_err(|_| io::Error::new(io::ErrorKind::PermissionDenied, "parent_pid not accessible"))?;
                let my_uid = unsafe { libc::getuid() };
                let same_uid = status.lines().find_map(|l| l.strip_prefix("Uid:")).is_some_and(|rest| {
                    rest.split_whitespace().next().and_then(|u| u.parse::<u32>().ok()) == Some(my_uid)
                });
                if !same_uid {
                    return Err(io::Error::new(io::ErrorKind::PermissionDenied, "parent_pid UID mismatch"));
                }
                // SAFETY: pidfd_open takes no pointers and returns a fresh owned fd.
                let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, p, 0u32) };
                if fd < 0 {
                    return Err(io::Error::last_os_error());
                }
                // SAFETY: `fd` is a freshly opened owned pidfd returned by `pidfd_open`.
                let owned = unsafe {
                    <std::os::fd::OwnedFd as std::os::fd::FromRawFd>::from_raw_fd(fd as i32)
                };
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
                        tokio::spawn(async move {
                            let _permit = permit;
                            let _ = match ctrl {
                                Some(c) => serve_daemon_connection(stream, svc, principal, session, generation, c).await,
                                None => crate::ipc::serve_c7_connection(stream, svc, principal, session, generation).await,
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
        .worker_threads(4)
        .enable_all()
        .build()?;
    runtime.block_on(async move {
        let control = init_control_bridge(&config).await?;
        let mesh = match control.as_ref() {
            Some(c) => Some(PeerMesh::bind_for_control(c)?),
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
                        tokio::spawn(async move {
                            let _permit = permit;
                            let _ = match ctrl {
                                Some(c) => serve_daemon_connection(stream, svc, principal, session, generation, c).await,
                                None => crate::ipc::serve_c7_connection(stream, svc, principal, session, generation).await,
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
}

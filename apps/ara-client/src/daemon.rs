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
    collections::{BTreeMap, BTreeSet},
    io::{self, Write},
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant},
};

use ara_identity::fill_secure_random;
use ara_platform::coordinator::{IntentJournal, IntentState};
use ara_proto::{
    ErrorCode, PeerId, SessionId,
    ipc::{
        Body, Command, MAX_RESPONSE_LEN, Mode, PathKind, PeerStatus, Policy, Snapshot,
        TransferState, TransferStatus,
    },
};
use ara_transfer::multistream::MultistreamHandle;
use bytes::{Bytes, BytesMut};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    sync::Mutex,
    time::timeout,
};

use crate::{
    control_client::{ControlBridge, ControlEndpoint, PollOutcome},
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
    repair_hook: Option<RepairHook>,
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
            repair_hook: None,
        }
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

    pub fn remove_peer(&mut self, peer_id: &PeerId) {
        if self.peers.remove(&peer_id.0).is_some() {
            self.bump_seq();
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
        if self.room_name.is_some() || self.room_code.is_some() || !self.peers.is_empty() {
            self.room_name = None;
            self.room_code = None;
            self.peers.clear();
            self.bump_seq();
        }
    }

    pub fn set_metrics(&mut self, tx_bytes_per_sec: u64, game_p99_ms: u32) {
        self.tx_bytes_per_sec = tx_bytes_per_sec;
        self.game_p99_ms = game_p99_ms;
        self.bump_seq();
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
        self.room_name = None;
        self.room_code = None;
        self.peers.clear();
        self.bump_seq();
        Ok(())
    }

    fn send_file(&mut self, peer_id: [u8; 32], grant: RedeemedGrant) -> Result<u64, ErrorCode> {
        if !self.peers.contains_key(&peer_id) {
            return Err(ErrorCode::NotFound);
        }
        if self.transfers.len() >= MAX_DAEMON_TRANSFERS {
            return Err(ErrorCode::Busy);
        }
        let size = std::fs::metadata(&grant.path)
            .map_err(|_| ErrorCode::NotFound)?
            .len();
        let display_name = grant
            .path
            .file_name()
            .and_then(|n| n.to_str())
            .filter(|n| !n.is_empty())
            .unwrap_or("file")
            .to_owned();
        let id = self.next_transfer_id;
        self.next_transfer_id = id.checked_add(1).ok_or(ErrorCode::InvalidLength)?;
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
                handle: None,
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
        if let Some(handle) = &entry.handle {
            let _ = handle.try_cancel();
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
        if let Some(handle) = &entry.handle {
            handle.try_cancel()?;
        }
        entry.status.state = TransferState::Cancelled as i32;
        entry.status.bytes_per_sec = 0;
        self.bump_seq();
        Ok(())
    }

    fn apply_policy(&mut self, next: Policy) -> Result<Policy, ErrorCode> {
        Mode::try_from(next.mode).map_err(|_| ErrorCode::InvalidFrame)?;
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
    let service = C7Service::with_stores(
        ServiceCapabilities::full(),
        policy_store,
        range_allocator,
        writes,
        grants,
        preferred,
        backend,
    );
    Ok((Arc::new(Mutex::new(service)), principal))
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
                                                        Ok(()) => CachedWriteOutcome::RoomCode {
                                                            live_code: code,
                                                        },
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
                                                    Ok(()) => CachedWriteOutcome::Success,
                                                    Err(err) => CachedWriteOutcome::Error(err),
                                                },
                                                Err(err) => CachedWriteOutcome::Error(err),
                                            },
                                            Err(err) => CachedWriteOutcome::Error(err),
                                        };
                                        svc.finish_room_write(principal, req_id, outcome)
                                    }
                                    Command::LeaveRoom(()) => {
                                        let mut svc = service.lock().await;
                                        let outcome = match control.leave_room(epoch) {
                                            Ok(()) => {
                                                svc.backend_mut().clear_room();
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
                    C7IncomingFrame::V2(req_id, cmd) => {
                        let body = {
                            let mut svc = service.lock().await;
                            svc.dispatch_v2(&mut conn, principal, session, req_id, cmd)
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

async fn control_sync_loop(service: SharedDaemonService, control: Arc<ControlBridge>) {
    let mut interval = tokio::time::interval(Duration::from_secs(1));
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        interval.tick().await;
        match control.poll_latest_snapshot().await {
            Ok(PollOutcome::Updated {
                epoch,
                room_name,
                peers,
            }) => {
                let mut svc = service.lock().await;
                if control.active_room_epoch() == Some(epoch) {
                    let _ = svc.backend_mut().apply_verified_peers(&room_name, peers);
                }
            }
            Ok(PollOutcome::SelfRevoked { epoch } | PollOutcome::Expired { epoch }) => {
                let mut svc = service.lock().await;
                if control.active_room_epoch() == Some(epoch) {
                    svc.backend_mut().clear_room();
                }
            }
            Ok(PollOutcome::NoActiveRoom | PollOutcome::StaleEpoch | PollOutcome::Unchanged) => {}
            Err(err) => {
                tracing::warn!(code = ?err, "control snapshot poll rejected");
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
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    runtime.block_on(async move {
        let control = init_control_bridge(&config).await?;
        let sync_task = control
            .as_ref()
            .map(|c| tokio::spawn(control_sync_loop(service.clone(), c.clone())));
        let server = FullUnixServer::bind(socket_path, allowed_client)?;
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
        if let Some(task) = sync_task {
            task.abort();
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
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    runtime.block_on(async move {
        let control = init_control_bridge(&config).await?;
        let sync_task = control
            .as_ref()
            .map(|c| tokio::spawn(control_sync_loop(service.clone(), c.clone())));
        let mut server = FullPipeServer::bind(pipe_name, config.allowed_client_pid)?;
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
        if let Some(task) = sync_task {
            task.abort();
        }
        result
    })
}

//! Production local `ara-client daemon` hosting `C7Service` (v1 + v2) over
//! authenticated per-user local IPC (Linux `0600` Unix socket / Windows DACL Named Pipe).
//!
//! Zero mock peers, zero fabricated latencies, and strict fail-closed semantics:
//! - Persisted `PolicyRevisionStore`, `RequestRangeAllocator`, and `WriteDedupeTable`
//!   live under a private `state_dir`.
//! - Room codes are generated with OS CSPRNG, never logged, and never persisted to disk.
//! - `RepairNetwork` triggers the attached mesh repair hook without silently mutating host routes.
//! - `ExportDiagnostics` writes an allowlisted redacted artifact bound to a single-use grant.

use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque},
    hash::{Hash, Hasher},
    io::{self, Write},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex as StdMutex, RwLock, Weak,
        atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use ara_core::{
    fragment::{ReassemblyTable, SequenceWindow, encode_overlay},
    redundancy::{
        ClockMapping, CopyRequest, REDUNDANCY_MAX_FLOWS_PER_PEER, REDUNDANCY_MAX_GLOBAL_FLOWS,
        REDUNDANCY_MAX_PAYLOAD_BYTES, REDUNDANCY_OBSERVATION_WINDOW, ReceiverArrivalLog,
        RedundancyBudgetGate, RedundancyController, RedundancyGoal, SINGLE_PATH_P1_MIN_LOSS_PCT,
        SinglePathP1Gate, SlidingMinRtt,
    },
    scheduler::{
        P1_MAX_LOCAL_DWELL, PeerDrrScheduler, ROUND_MAX_ATTEMPTS, ROUND_MAX_BYTES,
        ROUND_MAX_DURATION, ScheduledItem, SendAttemptOutcome, SharedMemoryBudget,
    },
    session_v2::{SoftSwitchEvaluator, WindowMetric},
};
use ara_identity::fill_secure_random;
use ara_proto::{
    ErrorCode, FlowId, IpPacket, PathId, PeerId, SessionId, TrafficClass,
    ipc::{
        Body, Command, MAX_RESPONSE_LEN, Mode, PathKind, PeerStatus, Policy, Snapshot,
        TransferState, TransferStatus,
        v2::{BodyV2, CommandV2},
        v3::{
            BodyV3, CommandV3, FileGrantBatchResult, FileGrantFailure, FileGrantScope,
            FileGrantTtlMode, IdentityInfoV3, MetricsSnapshot,
        },
    },
    mux::{
        ALPN_FILE, ALPN_PEER_QB, ControlRecord, MAX_FEEDBACK_BATCH, SplitEndpoint, SplitOpenHeader,
        SplitOpenReply, StreamHeader, VerifyEntry, decode_record_len,
    },
};
#[cfg(windows)]
use ara_proxy::split::SPLIT_MAX_GLOBAL_FLOWS;
use ara_proxy::{
    TcpDisposition, TcpSplitIngress,
    split::{FlowScope, ProductionTcpSplitIngress, SplitAccessPolicy, SplitPolicyWindow},
};
use ara_transfer::{
    PublishCommitGate,
    multistream::MultistreamHandle,
    storage::{LocalPrincipalBinding, ReceiverTaskStore, TransferTaskKey},
};
use ara_transport::{BoundQuinnSession, PeerAllowlist, PeerQuinnEndpoint, quinn_mesh_configs};
use bytes::{BufMut, Bytes, BytesMut};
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
        encode_c7_v2_response, encode_c7_v3_response,
        grants::current_user_id_hash,
        read_c7_frame_buffered_with_deadline,
        service::{C7_IO_TIMEOUT, ensure_private_dir},
        write_c7_frame,
    },
    metrics_collector::{
        ConnCounterSample, ConnRole, LivePrimaryPeer, MetricsCollector, detect_default_nic_name,
        read_nic_counters,
    },
    peer_tun::{OptionalTunBridge, TunConfig, TunKey, TunStatus, parse_ip_endpoints},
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
    pub initial_subnet_cidr: Option<String>,
    pub initial_join_room_code: Option<String>,
    pub allow_exit: bool,
    pub exit_allow_local_ports: Vec<u16>,
    pub auto_update: bool,
    pub update_check_interval_secs: u64,
}

struct SendAttempt {
    wire_id: u64,
    number: u64,
    network: [u8; 16],
    digest: [u8; 32],
}

#[derive(Debug, Clone)]
pub struct IncomingOfferMeta {
    pub task_key: TransferTaskKey,
    pub attempt: u64,
    pub size: u64,
    pub sha256: [u8; 32],
    pub state_dir: PathBuf,
}

pub(crate) fn local_principal_for_path(
    user_id_hash: [u8; 32],
    path: &Path,
) -> Result<LocalPrincipalBinding, ErrorCode> {
    let parent = path.parent().ok_or(ErrorCode::InvalidFrame)?;
    let dir_identity_hash =
        crate::ipc::grants::hash_dir_identity(parent).map_err(|_| ErrorCode::Forbidden)?;
    let target_name_hash = *blake3::hash(
        path.file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .as_bytes(),
    )
    .as_bytes();
    Ok(LocalPrincipalBinding {
        local_user_id: user_id_hash,
        target_dir_id: dir_identity_hash,
        target_name_hash,
    })
}

pub struct DaemonTransfer {
    send_attempt: Option<SendAttempt>,
    pub status: TransferStatus,
    pub handle: Option<MultistreamHandle>,
    pub grant: Option<RedeemedGrant>,
    pub publish_gate: Option<Arc<PublishCommitGate>>,
    pub incoming_offer: Option<IncomingOfferMeta>,
    wire_transferred: u64,
    has_wire_counter: bool,
}

pub type RepairHook = Box<dyn FnMut() -> Result<(), ErrorCode> + Send>;
pub type PolicyApplyHook = Arc<dyn Fn(&Policy) -> Policy + Send + Sync>;
pub type RuntimeV3StatusHook = Arc<dyn Fn(&mut IdentityInfoV3) + Send + Sync>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RedundancyEffectiveState {
    pub dual_path: bool,
    pub single_path: bool,
}

/// Separate actual dual-path vs single-path P1 redundancy activation so callers never conflate them.
pub fn compute_redundancy_effective_state(
    preferred: &Policy,
    tun_active: bool,
    has_standby_path: bool,
    redundancy_breaker_tripped: bool,
    single_path_loss_triggered: bool,
) -> RedundancyEffectiveState {
    let mode = Mode::try_from(preferred.mode).unwrap_or(Mode::Auto);
    let enabled = tun_active && preferred.redundancy && mode != Mode::Throughput;
    let dual_path = enabled && has_standby_path && !redundancy_breaker_tripped;
    let single_path = enabled && !has_standby_path && mode == Mode::LowLatency && single_path_loss_triggered;
    RedundancyEffectiveState {
        dual_path,
        single_path,
    }
}

/// Compute the honest effective policy actually enforced by the live TUN data plane.
pub fn compute_effective_policy_detailed(
    preferred: &Policy,
    tun_active: bool,
    has_standby_path: bool,
    redundancy_breaker_tripped: bool,
    single_path_loss_triggered: bool,
) -> Policy {
    let mode = Mode::try_from(preferred.mode).unwrap_or(Mode::Auto);
    let tcp_split = tun_active && preferred.tcp_split && mode != Mode::LowLatency;
    let red = compute_redundancy_effective_state(
        preferred,
        tun_active,
        has_standby_path,
        redundancy_breaker_tripped,
        single_path_loss_triggered,
    );
    Policy {
        mode: mode as i32,
        tcp_split,
        redundancy: red.dual_path || red.single_path,
        file_bytes_per_sec: preferred.file_bytes_per_sec,
        disable_offload: tun_active && preferred.disable_offload,
    }
}

/// Compute the honest effective policy actually enforced by the live TUN data plane.
pub fn compute_effective_policy(
    preferred: &Policy,
    tun_active: bool,
    has_standby_path: bool,
    redundancy_breaker_tripped: bool,
) -> Policy {
    compute_effective_policy_detailed(
        preferred,
        tun_active,
        has_standby_path,
        redundancy_breaker_tripped,
        false,
    )
}

fn redundancy_goal_for_policy(policy: &Policy) -> RedundancyGoal {
    if !policy.redundancy {
        return RedundancyGoal::Disabled;
    }
    match Mode::try_from(policy.mode).unwrap_or(Mode::Auto) {
        Mode::Auto | Mode::LowLatency => RedundancyGoal::AutoFinalDelivery,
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
    latest_metrics: MetricsSnapshot,
    prev_transfer_persisted: BTreeMap<u64, (bool, u64)>,
    policy_rate_limit: Arc<AtomicU64>,
    policy_hook: Option<PolicyApplyHook>,
    policy_preview_hook: Option<PolicyApplyHook>,
    repair_hook: Option<RepairHook>,
    lan_discovery_flag: Option<Arc<AtomicBool>>,
    runtime_v3_status_hook: Option<RuntimeV3StatusHook>,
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
        let initial_rate = preferred_policy.file_bytes_per_sec;
        Self {
            principal,
            state_dir,
            diagnostics_dir,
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
            latest_metrics: MetricsSnapshot::default(),
            prev_transfer_persisted: BTreeMap::new(),
            policy_rate_limit: Arc::new(AtomicU64::new(initial_rate)),
            policy_hook: None,
            policy_preview_hook: None,
            repair_hook: None,
            lan_discovery_flag: None,
            runtime_v3_status_hook: None,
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

    pub fn attach_policy_preview_hook(&mut self, hook: PolicyApplyHook) {
        self.policy_preview_hook = Some(hook);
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
                if entry
                    .publish_gate
                    .as_ref()
                    .is_some_and(|gate| !gate.try_cancel())
                {
                    continue;
                }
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

    pub fn cancel_transfers_for_peers(&mut self, denied: &HashSet<PeerId>) {
        if denied.is_empty() {
            return;
        }
        let mut changed = false;
        for (&tid, entry) in self.transfers.iter_mut() {
            let Ok(raw_peer) = <[u8; 32]>::try_from(entry.status.peer_id.as_ref()) else {
                continue;
            };
            if !denied.contains(&PeerId(raw_peer)) {
                continue;
            }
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
                if entry
                    .publish_gate
                    .as_ref()
                    .is_some_and(|gate| !gate.try_cancel())
                {
                    continue;
                }
                if let Some(handle) = entry.handle.take() {
                    let _ = handle.try_cancel();
                }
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

    /// Update transfer progress while `Active` (or `persisted` while `Paused`), skipping no-op `sequence` bumps.
    pub fn update_transfer_bytes_only(
        &mut self,
        transfer_id: u64,
        persisted: u64,
        bytes_per_sec: u64,
    ) {
        self.update_transfer_progress_counters(transfer_id, persisted, None, bytes_per_sec);
    }

    /// Update transfer `persisted` progress and optional wire-only byte counter.
    pub fn update_transfer_progress_counters(
        &mut self,
        transfer_id: u64,
        persisted: u64,
        wire_bytes: Option<u64>,
        bytes_per_sec: u64,
    ) {
        let Some(entry) = self.transfers.get_mut(&transfer_id) else {
            return;
        };
        let state = TransferState::try_from(entry.status.state);
        let effective_bps = match state {
            Ok(TransferState::Active) => bytes_per_sec,
            Ok(TransferState::Paused) => 0,
            _ => return,
        };
        let clamped = persisted.min(entry.status.size);
        let mut wire_changed = false;
        if let Some(wb) = wire_bytes {
            let clamped_w = wb.min(entry.status.size);
            if !entry.has_wire_counter || clamped_w > entry.wire_transferred {
                entry.has_wire_counter = true;
                entry.wire_transferred = entry.wire_transferred.max(clamped_w);
                wire_changed = true;
            }
        }
        if entry.status.persisted == clamped && entry.status.bytes_per_sec == effective_bps {
            let _ = wire_changed;
            return;
        }
        entry.status.persisted = clamped;
        entry.status.bytes_per_sec = effective_bps;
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

    pub fn attach_lan_discovery_flag(&mut self, flag: Arc<AtomicBool>) {
        self.lan_discovery_flag = Some(flag);
    }

    pub fn attach_runtime_v3_status_hook(&mut self, hook: RuntimeV3StatusHook) {
        self.runtime_v3_status_hook = Some(hook);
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
            self.latest_metrics = MetricsSnapshot::default();
            self.prev_transfer_persisted.clear();
            self.tx_bytes_per_sec = 0;
            self.game_p99_ms = 0;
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

    pub fn set_calibrated_metrics(&mut self, metrics: MetricsSnapshot) {
        let tx_bps = metrics.tunnel_tx_bps;
        let p99_ms = metrics.probe_rtt_p99_ms.unwrap_or(0);
        let changed = self.tx_bytes_per_sec != tx_bps
            || self.game_p99_ms != p99_ms
            || self.latest_metrics != metrics;
        self.tx_bytes_per_sec = tx_bps;
        self.game_p99_ms = p99_ms;
        self.latest_metrics = metrics;
        if changed {
            self.bump_seq();
        }
    }

    /// Compute `(file_tx_delta_bytes, file_rx_delta_bytes)` since the previous poll across all transfers.
    pub fn take_file_transfer_deltas(&mut self) -> (u64, u64) {
        let mut tx_delta = 0u64;
        let mut rx_delta = 0u64;
        for (&tid, entry) in &self.transfers {
            let incoming = entry.status.incoming;
            let cur = if entry.has_wire_counter {
                entry.wire_transferred
            } else {
                entry.status.persisted
            };
            let (_, prev) = self
                .prev_transfer_persisted
                .insert(tid, (incoming, cur))
                .unwrap_or((incoming, 0));
            let d = if cur >= prev { cur - prev } else { cur };
            if incoming {
                rx_delta = rx_delta.saturating_add(d);
            } else {
                tx_delta = tx_delta.saturating_add(d);
            }
        }
        self.prev_transfer_persisted
            .retain(|tid, _| self.transfers.contains_key(tid));
        (tx_delta, rx_delta)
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
                publish_gate: None,
                incoming_offer: None,
                wire_transferred: 0,
                has_wire_counter: false,
            },
        );
        self.bump_seq();
        Ok(id)
    }

    pub fn attach_incoming_offer_meta(&mut self, transfer_id: u64, meta: IncomingOfferMeta) {
        if let Some(entry) = self.transfers.get_mut(&transfer_id) {
            entry.incoming_offer = Some(meta);
        }
    }

    pub fn active_incoming_state_dirs(&self) -> HashSet<PathBuf> {
        self.transfers
            .values()
            .filter(|entry| {
                entry.status.incoming
                    && matches!(
                        TransferState::try_from(entry.status.state),
                        Ok(TransferState::Offered
                            | TransferState::Queued
                            | TransferState::Active
                            | TransferState::Paused)
                    )
            })
            .filter_map(|entry| entry.incoming_offer.as_ref().map(|m| m.state_dir.clone()))
            .collect()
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

    fn can_confirm_published_receipt(&self, principal: [u8; 32], path: &Path) -> bool {
        let Ok(binding) = local_principal_for_path(principal, path) else {
            return false;
        };
        self.transfers.values().any(|entry| {
            entry.status.incoming
                && TransferState::try_from(entry.status.state) == Ok(TransferState::Offered)
                && entry.incoming_offer.as_ref().is_some_and(|meta| {
                    ReceiverTaskStore::matches_published_candidate(
                        &meta.state_dir,
                        meta.task_key,
                        meta.size,
                        meta.sha256,
                        binding,
                        meta.attempt,
                        path,
                    )
                })
        })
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
                publish_gate: None,
                incoming_offer: None,
                wire_transferred: 0,
                has_wire_counter: false,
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
        if grant.receipt_confirm_only {
            let binding = LocalPrincipalBinding {
                local_user_id: grant.user_id_hash,
                target_dir_id: grant.dir_identity_hash,
                target_name_hash: *blake3::hash(
                    grant
                        .path
                        .file_name()
                        .unwrap_or_default()
                        .to_string_lossy()
                        .as_bytes(),
                )
                .as_bytes(),
            };
            let matched = entry.incoming_offer.as_ref().is_some_and(|meta| {
                ReceiverTaskStore::matches_published_candidate(
                    &meta.state_dir,
                    meta.task_key,
                    meta.size,
                    meta.sha256,
                    binding,
                    meta.attempt,
                    &grant.path,
                )
            });
            if !matched {
                return Err(ErrorCode::Forbidden);
            }
        }
        let publish_gate = Arc::new(PublishCommitGate::new());
        if let Some(tx) = &self.transfer_tx {
            let (handle, ctrl_rx) = MultistreamHandle::new(8);
            tx.try_send(DaemonTransferEvent::AcceptIncoming {
                transfer_id,
                grant: grant.clone(),
                ctrl_rx,
                publish_gate: publish_gate.clone(),
            })
            .map_err(|_| ErrorCode::Busy)?;
            entry.handle = Some(handle);
        }
        entry.publish_gate = Some(publish_gate);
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
        if entry
            .publish_gate
            .as_ref()
            .is_some_and(|gate| gate.is_committed())
        {
            return Err(ErrorCode::InvalidFrame);
        }
        if let Some(handle) = entry.handle.as_ref() {
            handle.try_cancel()?;
        }
        if entry
            .publish_gate
            .as_ref()
            .is_some_and(|gate| !gate.try_cancel())
        {
            return Err(ErrorCode::InvalidFrame);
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

    fn preview_policy(&self, next: &Policy) -> Result<Policy, ErrorCode> {
        Mode::try_from(next.mode).map_err(|_| ErrorCode::InvalidFrame)?;
        Ok(match &self.policy_preview_hook {
            Some(hook) => hook(next),
            None => next.clone(),
        })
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
        self.repair_hook.as_mut().ok_or(ErrorCode::NotFound)?()?;
        self.bump_seq();
        Ok(())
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
            schema_version: 2,
            online_peers,
            total_peers: self.peers.len(),
            active_transfers,
            game_p99_ms: self.game_p99_ms,
            tx_bytes_per_sec: self.tx_bytes_per_sec,
            effective_mode,
            policy_revision,
            metrics: Some(self.latest_metrics.clone()),
        };
        let mut suffix = [0u8; 4];
        fill_secure_random(&mut suffix).map_err(|_| ErrorCode::Crypto)?;
        let name = format!(
            "diag-{}-{:02x}{:02x}{:02x}{:02x}.txt",
            self.sequence, suffix[0], suffix[1], suffix[2], suffix[3]
        );
        Ok((self.diagnostics_dir.join(name), diag.to_sanitized_bytes()))
    }

    fn metrics_snapshot(&self) -> MetricsSnapshot {
        self.latest_metrics.clone()
    }

    fn lan_discovery_enabled(&self) -> bool {
        self.lan_discovery_flag
            .as_ref()
            .is_some_and(|f| f.load(Ordering::Acquire))
    }

    fn apply_runtime_v3_status(&self, info: &mut IdentityInfoV3) {
        if let Some(hook) = &self.runtime_v3_status_hook {
            hook(info);
        }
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
    if writes.unknown_count() > 0 {
        tracing::warn!(
            unknown_writes = writes.unknown_count(),
            "C7 write journal contains unresolved Unknown entries from a prior run"
        );
    }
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
        let local_peer_id = Bytes::copy_from_slice(&dev_key.peer_id().0);
        service.set_identity_info(ara_proto::ipc::v2::IdentityInfo {
            local_peer_id: local_peer_id.clone(),
            local_virtual_ip: None,
            room_code: None,
            peer_meta: Vec::new(),
            is_room_owner: false,
        });
        service.set_identity_info_v3(IdentityInfoV3 {
            local_peer_id,
            local_virtual_ip: None,
            local_allow_files: false,
            room_code: None,
            subnet_cidr: None,
            is_room_owner: false,
            peer_meta: Vec::new(),
            lan_discovery_enabled: false,
            allow_exit: false,
            app_route_mode: 0,
            exit_peer_id: None,
            dns_via_exit: false,
            extra_lan_ports: Vec::new(),
            allow_mdns: false,
            app_route_paths: Vec::new(),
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

fn sync_identity_info(svc: &mut C7Service<DaemonBackend>, control: &ControlBridge) {
    svc.set_identity_info(build_identity_info(control));
    svc.set_identity_info_v3(control.identity_info_v3());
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
    let mut partial_frame_deadline = None;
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
            req = read_c7_frame_buffered_with_deadline(
                &mut stream,
                &mut req_buf,
                &mut partial_frame_deadline,
                C7_IO_TIMEOUT,
            ) => {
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
                                                            mesh.set_lan_discovery_enabled(false);
                                                            sync_identity_info(&mut svc, &control);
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
                                                        mesh.set_lan_discovery_enabled(false);
                                                        sync_identity_info(&mut svc, &control);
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
                                                mesh.set_lan_discovery_enabled(false);
                                                svc.backend_mut().clear_room();
                                                sync_identity_info(&mut svc, &control);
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
                                        if let Some(ctx) = control.active_room_mesh_context()
                                            && let Err(err) = svc
                                                .backend_mut()
                                                .apply_verified_peers(&ctx.room_name, ctx.peers)
                                        {
                                            tracing::warn!(?err, "failed to sync room peers after file grant");
                                        }
                                        sync_identity_info(&mut svc, &control);
                                        CachedWriteOutcome::Success
                                    }
                                    Err(code) => {
                                        if control.active_room_epoch().is_none() {
                                            svc.backend_mut().clear_room();
                                            sync_identity_info(&mut svc, &control);
                                        }
                                        CachedWriteOutcome::Error(code)
                                    }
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
                                            Ok(Some(joined))
                                                if joined.peers.len() > MAX_DAEMON_PEERS =>
                                            {
                                                CachedWriteOutcome::Error(ErrorCode::Busy)
                                            }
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
                                                            mesh.set_lan_discovery_enabled(false);
                                                            sync_identity_info(&mut svc, &control);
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
                                    Ok(code) => {
                                        sync_identity_info(&mut svc, &control);
                                        if control.active_room_epoch().is_none() {
                                            svc.backend_mut().clear_room();
                                        }
                                        if let Some(code) = code {
                                            svc.backend_mut().room_code = Some(code.clone());
                                            svc.backend_mut().bump_seq();
                                            CachedWriteOutcome::RoomCode {
                                                live_code: Some(code),
                                            }
                                        } else {
                                            CachedWriteOutcome::Success
                                        }
                                    }
                                    Err(e)=>CachedWriteOutcome::Error(e)
                                };
                                svc.finish_v2_write(principal,req_id,outcome)
                            }
                        };
                        encode_c7_v2_response(req_id,body).map_err(|e|io::Error::new(io::ErrorKind::InvalidData,e))?
                    }
                    C7IncomingFrame::V2(req_id, CommandV2::SetAppRoutes(req)) => {
                        let cmd = CommandV2::SetAppRoutes(req.clone());
                        let pre = service
                            .lock()
                            .await
                            .begin_v2_ctrl(&conn, principal, req_id, &cmd);
                        let body = match pre {
                            Ok(Some(v)) => v,
                            Err(e) => BodyV2::Error(e as i32),
                            Ok(None) => {
                                let mesh_c = mesh.clone();
                                let mode = if req.enabled && !req.app_paths.is_empty() {
                                    ara_platform::app_routing::AppRouteMode::LanOnly
                                } else {
                                    ara_platform::app_routing::AppRouteMode::Off
                                };
                                let policy = crate::windows_bypass::AppRoutePolicyConfig {
                                    mode,
                                    app_paths: req.app_paths.clone(),
                                    exit_peer_id: None,
                                    dns_via_exit: false,
                                };
                                let resp = tokio::task::spawn_blocking(move || {
                                    match mesh_c.apply_app_route_policy(policy) {
                                        Ok(mut status) => {
                                            status
                                                .detail
                                                .truncate(status.detail.floor_char_boundary(512));
                                            BodyV2::AppRouteStatus(
                                                ara_proto::ipc::v2::AppRouteStatus {
                                                    active: status.active,
                                                    detail: status.detail,
                                                    app_paths: status.app_paths,
                                                },
                                            )
                                        }
                                        Err(code) => BodyV2::Error(code as i32),
                                    }
                                })
                                .await
                                .map_err(io::Error::other)?;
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
                    C7IncomingFrame::V3(req_id, CommandV3::CreateRoomV3(req)) => {
                        let cmd = CommandV3::CreateRoomV3(req.clone());
                        let pre = {
                            let mut svc = service.lock().await;
                            if !svc.capabilities().rooms {
                                Err(ErrorCode::Forbidden)
                            } else {
                                svc.begin_v3_write(&conn, principal, session, req_id, &cmd)
                            }
                        };
                        let body = match pre {
                            Ok(Some(cached)) => cached,
                            Err(code) => BodyV3::Error(code as i32),
                            Ok(None) => {
                                let epoch = control.begin_room_op();
                                let res = control
                                    .create_room_with_subnet(
                                        epoch,
                                        &req.room_name,
                                        req.subnet_cidr.as_deref(),
                                    )
                                    .await;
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
                                                    mesh.set_lan_discovery_enabled(false);
                                                    sync_identity_info(&mut svc, &control);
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
                                svc.finish_v3_write(principal, req_id, outcome)
                            }
                        };
                        encode_c7_v3_response(req_id, body)
                            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?
                    }
                    C7IncomingFrame::V3(req_id, CommandV3::SetPeerFileGrantV3(req)) => {
                        let cmd = CommandV3::SetPeerFileGrantV3(req.clone());
                        let pre = {
                            let svc = service.lock().await;
                            if !svc.capabilities().files {
                                Err(ErrorCode::Forbidden)
                            } else {
                                svc.begin_v3_ctrl(&conn, principal, req_id, &cmd)
                            }
                        };
                        let body = match pre {
                            Ok(Some(cached)) => cached,
                            Err(code) => BodyV3::Error(code as i32),
                            Ok(None) => {
                                let pinned_ctx = control.active_room_mesh_context();
                                let targets = match FileGrantScope::try_from(req.scope) {
                                    Ok(FileGrantScope::SelfDevice) => pinned_ctx
                                        .as_ref()
                                        .map(|_| vec![control.self_peer_id()])
                                        .ok_or(ErrorCode::NotFound),
                                    Ok(FileGrantScope::Peer) => pinned_ctx
                                        .as_ref()
                                        .ok_or(ErrorCode::NotFound)
                                        .and_then(|_| {
                                            <[u8; 32]>::try_from(req.peer_id.as_ref())
                                                .map(|raw| vec![PeerId(raw)])
                                                .map_err(|_| ErrorCode::InvalidFrame)
                                        }),
                                    Ok(FileGrantScope::AllCurrentMembers) => pinned_ctx
                                        .as_ref()
                                        .map(|ctx| {
                                            let mut list = Vec::with_capacity(ctx.peers.len() + 1);
                                            list.push(control.self_peer_id());
                                            list.extend(ctx.peers.iter().copied());
                                            list
                                        })
                                        .ok_or(ErrorCode::NotFound),
                                    Err(_) => Err(ErrorCode::InvalidFrame),
                                };
                                let expiry = match FileGrantTtlMode::try_from(req.mode) {
                                    Ok(FileGrantTtlMode::Timed) => {
                                        let ttl = if req.ttl_secs == 0 {
                                            3600
                                        } else {
                                            req.ttl_secs.min(86_400)
                                        };
                                        Ok((true, Some(unix_now_secs().saturating_add(ttl))))
                                    }
                                    Ok(FileGrantTtlMode::MembershipLifetime) => Ok((true, None)),
                                    Ok(FileGrantTtlMode::Revoke) => Ok((false, None)),
                                    Err(_) => Err(ErrorCode::InvalidFrame),
                                };
                                match (pinned_ctx, targets, expiry) {
                                    (Some(pinned), Ok(targets), Ok((allow_files, expires_at))) => {
                                        let pinned_epoch = pinned.epoch;
                                        let pinned_network_id = pinned.network_id;
                                        let mut succeeded = Vec::with_capacity(targets.len());
                                        let mut failed = Vec::new();
                                        let mut iter = targets.into_iter();
                                        while let Some(target) = iter.next() {
                                            if control.active_room_epoch() != Some(pinned_epoch) {
                                                failed.push(FileGrantFailure {
                                                    peer_id: Bytes::copy_from_slice(&target.0),
                                                    error_code: ErrorCode::Busy as i32,
                                                });
                                                for rest in iter {
                                                    failed.push(FileGrantFailure {
                                                        peer_id: Bytes::copy_from_slice(&rest.0),
                                                        error_code: ErrorCode::Busy as i32,
                                                    });
                                                }
                                                break;
                                            }
                                            match control
                                                .set_file_grant_for_room(
                                                    pinned_epoch,
                                                    pinned_network_id,
                                                    target,
                                                    allow_files,
                                                    expires_at,
                                                )
                                                .await
                                            {
                                                Ok(()) => {
                                                    succeeded.push(Bytes::copy_from_slice(&target.0))
                                                }
                                                Err(code) => {
                                                    failed.push(FileGrantFailure {
                                                        peer_id: Bytes::copy_from_slice(&target.0),
                                                        error_code: code as i32,
                                                    });
                                                    if code == ErrorCode::Busy
                                                        && control.active_room_epoch()
                                                            != Some(pinned_epoch)
                                                    {
                                                        for rest in iter {
                                                            failed.push(FileGrantFailure {
                                                                peer_id: Bytes::copy_from_slice(
                                                                    &rest.0,
                                                                ),
                                                                error_code: ErrorCode::Busy as i32,
                                                            });
                                                        }
                                                        break;
                                                    }
                                                }
                                            }
                                        }
                                        let mut svc = service.lock().await;
                                        if let Some(ctx) = control.active_room_mesh_context()
                                            && ctx.epoch == pinned_epoch
                                            && let Err(err) = svc
                                                .backend_mut()
                                                .apply_verified_peers(&ctx.room_name, ctx.peers)
                                        {
                                            tracing::warn!(?err, "failed to sync room peers after batch file grant");
                                        }
                                        if control.active_room_epoch().is_none() {
                                            svc.backend_mut().clear_room();
                                        }
                                        sync_identity_info(&mut svc, &control);
                                        svc.finish_v3_ctrl(
                                            &mut conn,
                                            req_id,
                                            &cmd,
                                            BodyV3::FileGrantBatchResult(FileGrantBatchResult {
                                                succeeded,
                                                failed,
                                            }),
                                        )
                                    }
                                    (_, Err(code), _) | (_, _, Err(code)) => service
                                        .lock()
                                        .await
                                        .finish_v3_ctrl(
                                            &mut conn,
                                            req_id,
                                            &cmd,
                                            BodyV3::Error(code as i32),
                                        ),
                                    (None, _, _) => service
                                        .lock()
                                        .await
                                        .finish_v3_ctrl(
                                            &mut conn,
                                            req_id,
                                            &cmd,
                                            BodyV3::Error(ErrorCode::NotFound as i32),
                                        ),
                                }
                            }
                        };
                        encode_c7_v3_response(req_id, body)
                            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?
                    }
                    C7IncomingFrame::V3(req_id, CommandV3::SetLanDiscovery(enabled)) => {
                        let cmd = CommandV3::SetLanDiscovery(enabled);
                        let pre = {
                            let svc = service.lock().await;
                            svc.begin_v3_ctrl(&conn, principal, req_id, &cmd)
                        };
                        let body = match pre {
                            Ok(Some(cached)) => cached,
                            Err(code) => BodyV3::Error(code as i32),
                            Ok(None) => {
                                let reply = if control.active_room_epoch().is_none() {
                                    BodyV3::Error(ErrorCode::NotFound as i32)
                                } else {
                                    mesh.set_lan_discovery_enabled(enabled);
                                    BodyV3::LanDiscovery(enabled)
                                };
                                service
                                    .lock()
                                    .await
                                    .finish_v3_ctrl(&mut conn, req_id, &cmd, reply)
                            }
                        };
                        encode_c7_v3_response(req_id, body)
                            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?
                    }
                    C7IncomingFrame::V3(req_id, CommandV3::SetLanDiscoveryV3(req)) => {
                        let cmd = CommandV3::SetLanDiscoveryV3(req.clone());
                        let pre = {
                            let svc = service.lock().await;
                            svc.begin_v3_ctrl(&conn, principal, req_id, &cmd)
                        };
                        let body = match pre {
                            Ok(Some(cached)) => cached,
                            Err(code) => BodyV3::Error(code as i32),
                            Ok(None) => {
                                let reply = if control.active_room_epoch().is_none() {
                                    BodyV3::Error(ErrorCode::NotFound as i32)
                                } else {
                                    let extra_udp_ports = req
                                        .extra_udp_ports
                                        .into_iter()
                                        .filter_map(|p| u16::try_from(p).ok())
                                        .collect();
                                    mesh.set_lan_discovery_config(
                                        crate::lan_discovery::LanDiscoveryConfig {
                                            extra_udp_ports,
                                            allow_mdns: req.allow_mdns,
                                        },
                                    );
                                    mesh.set_lan_discovery_enabled(req.enabled);
                                    BodyV3::LanDiscovery(req.enabled)
                                };
                                service
                                    .lock()
                                    .await
                                    .finish_v3_ctrl(&mut conn, req_id, &cmd, reply)
                            }
                        };
                        encode_c7_v3_response(req_id, body)
                            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?
                    }
                    C7IncomingFrame::V3(req_id, CommandV3::SetExitServiceV3(req)) => {
                        let cmd = CommandV3::SetExitServiceV3(req.clone());
                        let pre = {
                            let svc = service.lock().await;
                            svc.begin_v3_ctrl(&conn, principal, req_id, &cmd)
                        };
                        let body = match pre {
                            Ok(Some(cached)) => cached,
                            Err(code) => BodyV3::Error(code as i32),
                            Ok(None) => {
                                let allow_local_ports = req
                                    .allow_local_ports
                                    .into_iter()
                                    .filter_map(|p| u16::try_from(p).ok())
                                    .collect();
                                mesh.set_exit_config(crate::exit_nat::ExitConfig {
                                    allow_exit: req.allow_exit,
                                    allow_local_ports,
                                });
                                service.lock().await.finish_v3_ctrl(
                                    &mut conn,
                                    req_id,
                                    &cmd,
                                    BodyV3::Success(()),
                                )
                            }
                        };
                        encode_c7_v3_response(req_id, body)
                            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?
                    }
                    C7IncomingFrame::V3(req_id, CommandV3::SetAppRoutePolicyV3(req)) => {
                        let cmd = CommandV3::SetAppRoutePolicyV3(req.clone());
                        let pre = {
                            let svc = service.lock().await;
                            svc.begin_v3_ctrl(&conn, principal, req_id, &cmd)
                        };
                        let body = match pre {
                            Ok(Some(cached)) => cached,
                            Err(code) => BodyV3::Error(code as i32),
                            Ok(None) => {
                                let mode = ara_platform::app_routing::AppRouteMode::from_u32(
                                    req.mode as u32,
                                )
                                .unwrap_or_default();
                                let exit_peer_id = req
                                    .exit_peer_id
                                    .as_deref()
                                    .and_then(|b| <[u8; 32]>::try_from(b).ok())
                                    .map(PeerId);
                                let policy = crate::windows_bypass::AppRoutePolicyConfig {
                                    mode,
                                    app_paths: req.app_paths,
                                    exit_peer_id,
                                    dns_via_exit: req.dns_via_exit,
                                };
                                let mesh_ar = mesh.clone();
                                let resp = tokio::task::spawn_blocking(move || {
                                    match mesh_ar.apply_app_route_policy(policy) {
                                        Ok(mut status) => {
                                            let saved = mesh_ar.app_route_policy();
                                            status.detail.truncate(
                                                status.detail.floor_char_boundary(
                                                    ara_proto::ipc::v3::MAX_V3_DETAIL_LEN,
                                                ),
                                            );
                                            BodyV3::AppRoutePolicyStatusV3(
                                                ara_proto::ipc::v3::AppRoutePolicyStatusV3 {
                                                    active: status.active,
                                                    mode: saved.mode as i32,
                                                    detail: status.detail,
                                                    app_paths: status.app_paths,
                                                    exit_peer_id: saved.exit_peer_id.map(|p| {
                                                        Bytes::copy_from_slice(&p.0)
                                                    }),
                                                    dns_via_exit: saved.dns_via_exit,
                                                },
                                            )
                                        }
                                        Err(code) => BodyV3::Error(code as i32),
                                    }
                                })
                                .await
                                .map_err(io::Error::other)?;
                                service
                                    .lock()
                                    .await
                                    .finish_v3_ctrl(&mut conn, req_id, &cmd, resp)
                            }
                        };
                        encode_c7_v3_response(req_id, body)
                            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?
                    }
                    C7IncomingFrame::V3(req_id, CommandV3::SetPeerNetworkAclV3(req)) => {
                        let cmd = CommandV3::SetPeerNetworkAclV3(req.clone());
                        let pre = {
                            let svc = service.lock().await;
                            svc.begin_v3_ctrl(&conn, principal, req_id, &cmd)
                        };
                        let body = match pre {
                            Ok(Some(cached)) => cached,
                            Err(code) => BodyV3::Error(code as i32),
                            Ok(None) => {
                                let reply = match <[u8; 32]>::try_from(req.peer_id.as_ref()) {
                                    Ok(raw) => {
                                        let self_peer = control.self_peer_id();
                                        let target = PeerId(raw);
                                        let mut res = control
                                            .set_network_acl(self_peer, target, req.allow_network)
                                            .await;
                                        if res.is_ok() && req.allow_network {
                                            res = control
                                                .set_network_acl(target, self_peer, true)
                                                .await;
                                        }
                                        match res {
                                            Ok(()) => {
                                                let mut svc = service.lock().await;
                                                sync_identity_info(&mut svc, &control);
                                                BodyV3::Success(())
                                            }
                                            Err(code) => BodyV3::Error(code as i32),
                                        }
                                    }
                                    Err(_) => BodyV3::Error(ErrorCode::InvalidFrame as i32),
                                };
                                service
                                    .lock()
                                    .await
                                    .finish_v3_ctrl(&mut conn, req_id, &cmd, reply)
                            }
                        };
                        encode_c7_v3_response(req_id, body)
                            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?
                    }
                    C7IncomingFrame::V3(req_id, cmd) => {
                        let body = {
                            let mut svc = service.lock().await;
                            svc.dispatch_v3_with_session(
                                &mut conn,
                                principal,
                                session,
                                req_id,
                                cmd,
                                Instant::now(),
                            )
                        };
                        encode_c7_v3_response(req_id, body)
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

const MAX_MESH_SESSIONS: usize = 128;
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

fn unix_now_nanos() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos().min(u64::MAX as u128) as u64)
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
    conn_gen: u64,
    room_epoch: u64,
    path_id: u64,
    path_kind: PathKind,
    quality_promoted: bool,
    session: Arc<BoundQuinnSession>,
    last_rtt_ms: Option<u32>,
    jitter_ms: u32,
    role_tx: watch::Sender<bool>,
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

type TunBridgeSlot = Arc<StdMutex<Option<(TunKey, Arc<OptionalTunBridge>)>>>;

/// Bounded dual-role mTLS 1.3 QUIC mesh owning live `BoundQuinnSession` links for room peers.
pub type DrainingSession = (PeerId, u64, u64, Arc<BoundQuinnSession>, Instant);
type TrackedFileSession = (u64, u64, bool, Weak<BoundQuinnSession>);

const TUN_FRAME_RAW: u8 = 0x54;
const TUN_FRAME_FRAG: u8 = 0x55;
const TUN_FRAME_REDUNDANT: u8 = 0x56;
const TUN_FRAME_LAN_DISCOVERY: u8 = 0x57;
const TUN_FRAME_EXIT_UDP: u8 = crate::exit_nat::TUN_FRAME_EXIT_UDP;
const TUN_FRAME_EXIT_UDP_FRAG: u8 = crate::exit_nat::TUN_FRAME_EXIT_UDP_FRAG;
const TUN_FRAME_PEER_CAPS: u8 = 0x5A;
const TUN_REDUNDANT_HDR_LEN: usize = 1 + 4 + 8;
const TUN_REALTIME_MAX_BYTES: usize = 256;
const TUN_INTERACTIVE_MAX_BYTES: usize = 512;
const SPLIT_OPEN_TIMEOUT: Duration = Duration::from_secs(5);
const RELAY_ROUTE_RENEW_THRESHOLD: Duration = Duration::from_secs(22);
const RELAY_ROUTE_FALLBACK_THRESHOLD: Duration = Duration::from_secs(10);
const RELAY_ROUTE_RETRY_BACKOFF: Duration = Duration::from_secs(2);
const RELAY_ROUTE_MAX_TTL_CLAMP: Duration = Duration::from_secs(60);
const RELAY_ALLOC_RETRY_BACKOFF: Duration = Duration::from_secs(2);

type PeerDedupWindows = Arc<StdMutex<HashMap<PeerId, HashMap<FlowId, (SequenceWindow, Instant)>>>>;
type PeerArrivalLogs = Arc<StdMutex<HashMap<PeerId, ReceiverArrivalLog>>>;
const DEDUP_IDLE_EVICT: Duration = Duration::from_secs(30);
const REDUNDANCY_CLOCK_EPOCH: u64 = 1;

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

fn accept_redundant_tun_packet_at(
    windows: &PeerDedupWindows,
    peer_id: PeerId,
    flow_id: FlowId,
    seq: u64,
    now: Instant,
) -> bool {
    let mut guard = windows.lock().unwrap_or_else(|e| e.into_inner());
    let peer_map = guard.entry(peer_id).or_default();
    if !peer_map.contains_key(&flow_id) && peer_map.len() >= REDUNDANCY_MAX_FLOWS_PER_PEER {
        peer_map.retain(|_, (_, last_seen)| {
            now.saturating_duration_since(*last_seen) < DEDUP_IDLE_EVICT
        });
        if peer_map.len() >= REDUNDANCY_MAX_FLOWS_PER_PEER
            && let Some(oldest_fid) = peer_map
                .iter()
                .min_by_key(|(_, (_, last_seen))| *last_seen)
                .map(|(&fid, _)| fid)
        {
            peer_map.remove(&oldest_fid);
        }
    }
    let (win, last_seen) = peer_map
        .entry(flow_id)
        .or_insert_with(|| (SequenceWindow::default(), now));
    *last_seen = now;
    win.accept(seq)
}

#[cfg(test)]
fn accept_redundant_tun_packet(
    windows: &PeerDedupWindows,
    peer_id: PeerId,
    flow_id: FlowId,
    seq: u64,
) -> bool {
    accept_redundant_tun_packet_at(windows, peer_id, flow_id, seq, Instant::now())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct TunPacketMeta {
    src_ip: IpAddr,
    dst_ip: IpAddr,
    flow_id: FlowId,
    class: TrafficClass,
    is_tcp_ctrl: bool,
    tcp_tuple: Option<(SocketAddr, SocketAddr, bool)>,
}

const QUINN_BULK_QUEUE_CAP_BYTES: usize = 256 * 1024;
const QUINN_REALTIME_QUEUE_CAP_BYTES: usize = 512 * 1024;

fn quinn_queue_allows(class: TrafficClass, buffer_space: usize, needed_bytes: usize) -> bool {
    if buffer_space < needed_bytes {
        return false;
    }
    if class == TrafficClass::Control {
        return true;
    }
    let queued = ara_transport::DATAGRAM_SEND_BUFFER_BYTES.saturating_sub(buffer_space);
    let cap = if class == TrafficClass::Realtime {
        QUINN_REALTIME_QUEUE_CAP_BYTES
    } else {
        QUINN_BULK_QUEUE_CAP_BYTES
    };
    queued.saturating_add(needed_bytes) <= cap
}

const P1_FLOW_RATE_WINDOW: Duration = Duration::from_millis(250);
const P1_FLOW_MAX_PKTS_PER_WINDOW: u32 = 128;
const P1_FLOW_MAX_BYTES_PER_WINDOW: usize = 32 * 1024;
const P1_FLOW_TRACKER_MAX_ENTRIES: usize = 4096;

#[derive(Debug, Clone, Copy)]
struct RealtimeFlowWindow {
    window_start: Instant,
    pkts: u32,
    bytes: usize,
    demoted: bool,
}

#[derive(Default)]
struct RealtimeFlowGate {
    entries: HashMap<(PeerId, FlowId), RealtimeFlowWindow>,
}

impl RealtimeFlowGate {
    fn classify(
        &mut self,
        peer: PeerId,
        flow_id: FlowId,
        raw_len: usize,
        is_tcp_ctrl: bool,
        base_class: TrafficClass,
        now: Instant,
    ) -> TrafficClass {
        if base_class != TrafficClass::Realtime || is_tcp_ctrl {
            return base_class;
        }
        let key = (peer, flow_id);
        let reset_after = P1_FLOW_RATE_WINDOW.saturating_mul(2);
        if !self.entries.contains_key(&key) && self.entries.len() >= P1_FLOW_TRACKER_MAX_ENTRIES {
            self.entries
                .retain(|_, w| now.saturating_duration_since(w.window_start) < reset_after);
            if self.entries.len() >= P1_FLOW_TRACKER_MAX_ENTRIES {
                return TrafficClass::Bulk;
            }
        }
        let entry = self.entries.entry(key).or_insert(RealtimeFlowWindow {
            window_start: now,
            pkts: 0,
            bytes: 0,
            demoted: false,
        });
        let elapsed = now.saturating_duration_since(entry.window_start);
        if elapsed >= reset_after {
            entry.window_start = now;
            entry.pkts = 0;
            entry.bytes = 0;
            entry.demoted = false;
        } else if elapsed >= P1_FLOW_RATE_WINDOW {
            entry.demoted = entry.pkts > P1_FLOW_MAX_PKTS_PER_WINDOW
                || entry.bytes > P1_FLOW_MAX_BYTES_PER_WINDOW;
            entry.window_start = now;
            entry.pkts = 0;
            entry.bytes = 0;
        }
        entry.pkts = entry.pkts.saturating_add(1);
        entry.bytes = entry.bytes.saturating_add(raw_len);
        if entry.pkts > P1_FLOW_MAX_PKTS_PER_WINDOW || entry.bytes > P1_FLOW_MAX_BYTES_PER_WINDOW {
            entry.demoted = true;
        }
        if entry.demoted {
            TrafficClass::Bulk
        } else {
            TrafficClass::Realtime
        }
    }

    fn prune(&mut self, now: Instant) {
        self.entries
            .retain(|_, w| now.saturating_duration_since(w.window_start) < Duration::from_secs(10));
    }

    fn retain_peers<F: FnMut(&PeerId) -> bool>(&mut self, mut keep: F) {
        self.entries.retain(|(p, _), _| keep(p));
    }
}

const BULK_TCP_AQM_MIN_DEPTH: usize = 128;
const BULK_TCP_AQM_SOJOURN: Duration = Duration::from_millis(5);
const BULK_TCP_AQM_COOLDOWN: Duration = Duration::from_millis(40);

fn should_early_drop_bulk_tcp(
    is_tcp: bool,
    class: TrafficClass,
    bulk_depth: usize,
    oldest_enqueued: Option<Instant>,
    last_drop: Option<Instant>,
    now: Instant,
) -> bool {
    is_tcp
        && class == TrafficClass::Bulk
        && bulk_depth >= BULK_TCP_AQM_MIN_DEPTH
        && oldest_enqueued.is_some_and(|t| now.saturating_duration_since(t) >= BULK_TCP_AQM_SOJOURN)
        && last_drop.is_none_or(|t| now.saturating_duration_since(t) >= BULK_TCP_AQM_COOLDOWN)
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
    let (src_port, dst_port, tcp_tuple, class, is_tcp_ctrl) = match proto {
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
            (sp, dp, None, class, false)
        }
        IpNumber::ICMP | IpNumber::IPV6_ICMP => {
            let class = if raw.len() <= realtime_cap {
                TrafficClass::Realtime
            } else {
                TrafficClass::Interactive
            };
            (0, 0, None, class, false)
        }
        IpNumber::TCP if !fragmented => {
            if let Ok(tcp) = TcpSlice::from_slice(payload) {
                let sp = tcp.source_port();
                let dp = tcp.destination_port();
                let is_first_syn = tcp.syn() && !tcp.ack() && !tcp.rst() && !tcp.fin();
                let is_ctrl =
                    tcp.syn() || tcp.fin() || tcp.rst() || (tcp.ack() && tcp.payload().is_empty());
                let is_tcp_ctrl = is_ctrl && raw.len() <= realtime_cap;
                let class = if is_tcp_ctrl {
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
                    is_tcp_ctrl,
                )
            } else {
                (0, 0, None, TrafficClass::Interactive, false)
            }
        }
        _ => {
            let class = if raw.len() <= TUN_INTERACTIVE_MAX_BYTES {
                TrafficClass::Interactive
            } else {
                TrafficClass::Bulk
            };
            (0, 0, None, class, false)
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
        is_tcp_ctrl,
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

#[derive(Default)]
struct ActiveAppRouteRuntime {
    policy: crate::windows_bypass::AppRoutePolicyConfig,
    active: bool,
    #[cfg(windows)]
    pid_resolver: Option<Arc<ara_platform::app_routing::windows_pid::WindowsPidResolver>>,
    #[cfg(windows)]
    bypass_proxy: Option<Arc<crate::windows_bypass::DirectBypassProxy>>,
}

struct LocalAnySplitAccess {
    local_ip: IpAddr,
}

impl SplitAccessPolicy for LocalAnySplitAccess {
    fn allows_flow(
        &self,
        _scope: FlowScope,
        src: SocketAddr,
        dst: SocketAddr,
    ) -> Result<(), ErrorCode> {
        if src.ip() == self.local_ip && src.port() != 0 && dst.port() != 0 {
            Ok(())
        } else {
            Err(ErrorCode::Forbidden)
        }
    }

    fn user_allows_split(&self, _scope: FlowScope, _dst: SocketAddr) -> bool {
        true
    }
}

struct LocalSplitProxy {
    ingress: ProductionTcpSplitIngress<LocalAnySplitAccess>,
    evt_tx: mpsc::Sender<SplitFlowEvent>,
    evt_rx: mpsc::Receiver<SplitFlowEvent>,
    flows: HashMap<FlowId, SplitFlowState>,
    tuples: HashSet<(SocketAddr, SocketAddr)>,
}

fn next_redundant_flow_seq(
    red_seq_by_flow: &mut HashMap<(PeerId, FlowId), (u64, Instant)>,
    peer_id: PeerId,
    flow_id: FlowId,
    now: Instant,
) -> u64 {
    let key = (peer_id, flow_id);
    if !red_seq_by_flow.contains_key(&key) {
        let peer_count = red_seq_by_flow
            .keys()
            .filter(|(p, _)| *p == peer_id)
            .count();
        if peer_count >= REDUNDANCY_MAX_FLOWS_PER_PEER
            || red_seq_by_flow.len() >= REDUNDANCY_MAX_GLOBAL_FLOWS
        {
            red_seq_by_flow
                .retain(|_, (_, ts)| now.saturating_duration_since(*ts) < DEDUP_IDLE_EVICT);
        }
        if red_seq_by_flow
            .keys()
            .filter(|(p, _)| *p == peer_id)
            .count()
            >= REDUNDANCY_MAX_FLOWS_PER_PEER
            && let Some(oldest_key) = red_seq_by_flow
                .iter()
                .filter(|((p, _), _)| *p == peer_id)
                .min_by_key(|(_, (_, ts))| *ts)
                .map(|(&k, _)| k)
        {
            red_seq_by_flow.remove(&oldest_key);
        }
        if red_seq_by_flow.len() >= REDUNDANCY_MAX_GLOBAL_FLOWS
            && let Some(oldest_key) = red_seq_by_flow
                .iter()
                .min_by_key(|(_, (_, ts))| *ts)
                .map(|(&k, _)| k)
        {
            red_seq_by_flow.remove(&oldest_key);
        }
    }
    let (rseq, rts) = red_seq_by_flow.entry(key).or_insert((0, now));
    *rseq = rseq.wrapping_add(1).max(1);
    *rts = now;
    *rseq
}

impl LocalSplitProxy {
    fn new(
        scope: FlowScope,
        local_ip: IpAddr,
        max_flows: usize,
        budget: SharedMemoryBudget,
        now: Instant,
    ) -> Self {
        let mut ingress =
            ProductionTcpSplitIngress::new(scope, LocalAnySplitAccess { local_ip }, now)
                .with_shared_budget(budget)
                .with_max_flows_per_peer(max_flows);
        ingress.set_force_raw(false);
        ingress.policy_mut().record_window(SplitPolicyWindow {
            window_sec: 0,
            sent_packets: 0,
            lost_packets: 0,
            avg_rtt: None,
            tcp_degraded: true,
        });
        let (evt_tx, evt_rx) = mpsc::channel(256);
        Self {
            ingress,
            evt_tx,
            evt_rx,
            flows: HashMap::new(),
            tuples: HashSet::new(),
        }
    }

    fn handle_event(&mut self, evt: SplitFlowEvent, now: Instant) {
        match evt {
            SplitFlowEvent::OpenResult { flow_id, reply } => {
                self.ingress.notify_open_result(flow_id, reply, now);
                if reply == SplitOpenReply::Ok {
                    if let Some(st) = self.flows.get_mut(&flow_id) {
                        st.open_accepted = true;
                    }
                } else if let Some(st) = self.flows.remove(&flow_id) {
                    self.tuples.remove(&st.tuple);
                }
            }
            SplitFlowEvent::RemoteData {
                flow_id,
                data,
                credit,
            } => {
                if let Some(st) = self.flows.get_mut(&flow_id) {
                    st.pending_down.push_back((data, credit));
                }
            }
            SplitFlowEvent::RemoteEof { flow_id } => {
                if let Some(st) = self.flows.get_mut(&flow_id) {
                    st.remote_eof = true;
                }
            }
            SplitFlowEvent::Abort { flow_id, reason } => {
                self.ingress.abort_flow(flow_id, reason, now);
                if let Some(st) = self.flows.remove(&flow_id) {
                    self.tuples.remove(&st.tuple);
                }
            }
        }
    }

    fn drain_events(&mut self, now: Instant) {
        while let Ok(evt) = self.evt_rx.try_recv() {
            self.handle_event(evt, now);
        }
    }

    fn pump_and_inject(&mut self, read_buf: &mut [u8], bridge: &OptionalTunBridge, now: Instant) {
        let mut dead = Vec::new();
        for (&flow_id, st) in self.flows.iter_mut() {
            if !st.open_accepted {
                continue;
            }
            while let Some((front, _)) = st.pending_down.front_mut() {
                match self.ingress.write_to_local(flow_id, front, now) {
                    Ok(0) => break,
                    Ok(n) if n >= front.len() => {
                        st.pending_down.pop_front();
                    }
                    Ok(n) => {
                        *front = front.slice(n..);
                        break;
                    }
                    Err(_) => {
                        dead.push(flow_id);
                        break;
                    }
                }
            }
            if st.remote_eof && !st.remote_eof_applied && st.pending_down.is_empty() {
                let _ = self.ingress.close_local_write(flow_id, now);
                st.remote_eof_applied = true;
            }
            if let Some(up_tx) = st.up_tx.as_ref() {
                let mut eof = false;
                let mut failed = false;
                while let Ok(permit) = up_tx.try_reserve() {
                    match self.ingress.read_from_local(flow_id, read_buf, now) {
                        Ok(Some(0)) => break,
                        Ok(Some(n)) => permit.send(Bytes::copy_from_slice(&read_buf[..n])),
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
                    dead.push(flow_id);
                }
            }
            if st.up_tx.is_none() && st.remote_eof_applied {
                if self.ingress.is_flow_closed(flow_id) {
                    dead.push(flow_id);
                } else {
                    let since = *st.closed_wait_since.get_or_insert(now);
                    if now.saturating_duration_since(since) >= Duration::from_secs(10) {
                        self.ingress.abort_flow(flow_id, ErrorCode::Expired, now);
                        dead.push(flow_id);
                    }
                }
            }
        }
        for fid in dead {
            if let Some(st) = self.flows.remove(&fid) {
                self.tuples.remove(&st.tuple);
            }
        }
        let mut replies = Vec::new();
        while let Some(pkt) = self.ingress.poll(now) {
            replies.push(pkt.payload);
        }
        if !replies.is_empty() {
            let _ = bridge.write_local_proxy_batch(&replies);
        }
    }

    fn next_deadline(&self, now: Instant) -> Option<Duration> {
        self.ingress.next_deadline(now)
    }
}

#[cfg(windows)]
enum LocalProxyKind {
    Exit,
    Bypass,
}

async fn recv_local_proxy_event(proxy: &mut Option<LocalSplitProxy>) -> SplitFlowEvent {
    match proxy.as_mut() {
        Some(p) => match p.evt_rx.recv().await {
            Some(evt) => evt,
            None => std::future::pending().await,
        },
        None => std::future::pending().await,
    }
}

#[cfg(windows)]
async fn recv_any_local_proxy_event(
    exit_proxy: &mut Option<LocalSplitProxy>,
    bypass_proxy: &mut Option<LocalSplitProxy>,
) -> (LocalProxyKind, SplitFlowEvent) {
    tokio::select! {
        evt = recv_local_proxy_event(exit_proxy) => (LocalProxyKind::Exit, evt),
        evt = recv_local_proxy_event(bypass_proxy) => (LocalProxyKind::Bypass, evt),
    }
}

fn is_non_routable_exit_dst(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_loopback() || v4.is_link_local() || v4.is_multicast() || v4.is_broadcast()
        }
        IpAddr::V6(v6) => {
            v6.is_loopback() || v6.is_multicast() || (v6.segments()[0] & 0xffc0) == 0xfe80
        }
    }
}

pub(crate) enum SplitFlowEvent {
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

fn resolve_capable_exit_peer(
    exit_peer_id: Option<PeerId>,
    denied: &HashSet<PeerId>,
    peer_exit_capable: &HashMap<PeerId, u64>,
) -> Option<PeerId> {
    exit_peer_id
        .filter(|p| !denied.contains(p))
        .filter(|p| peer_exit_capable.contains_key(p))
}

struct SplitFlowState {
    peer_id: PeerId,
    tuple: (SocketAddr, SocketAddr),
    up_tx: Option<mpsc::Sender<Bytes>>,
    pending_down: VecDeque<(Bytes, tokio::sync::OwnedSemaphorePermit)>,
    remote_eof: bool,
    remote_eof_applied: bool,
    open_accepted: bool,
    closed_wait_since: Option<Instant>,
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
fn handle_rx_lan_discovery(
    peer_id: PeerId,
    room_epoch: u64,
    payload: &Bytes,
    active_epoch: &AtomicU64,
    lan_discovery_enabled: &AtomicBool,
    lan_discovery_config: &StdMutex<crate::lan_discovery::LanDiscoveryConfig>,
    denied_dg: &watch::Receiver<HashSet<PeerId>>,
    peer_vips_dg: &StdMutex<HashMap<PeerId, IpAddr>>,
    tun_bridge_dg: &TunBridgeSlot,
    rx_limiter: &StdMutex<crate::lan_discovery::LanDiscoveryLimiter>,
    now: Instant,
) -> bool {
    if !lan_discovery_enabled.load(Ordering::Acquire) {
        return false;
    }
    if active_epoch.load(Ordering::Acquire) != room_epoch {
        return false;
    }
    if denied_dg.borrow().contains(&peer_id) {
        return false;
    }
    let Some(IpAddr::V4(src_v4)) = peer_vips_dg
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(&peer_id)
        .copied()
    else {
        return false;
    };
    let Some(bridge) = tun_bridge_dg
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .as_ref()
        .map(|(_, b)| b.clone())
    else {
        return false;
    };
    let cfg = lan_discovery_config
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    if crate::lan_discovery::validate_lan_discovery_ipv4_with_config(
        payload,
        src_v4,
        bridge.directed_broadcast_v4(),
        &cfg,
    )
    .is_none()
    {
        return false;
    }
    if !rx_limiter
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .allow(src_v4, payload.len(), now)
    {
        return false;
    }
    bridge.write_lan_discovery_from_peer_with_config(src_v4, payload.clone(), &cfg);
    true
}

#[expect(clippy::too_many_arguments)]
fn spawn_session_datagram_loop(
    peer_id: PeerId,
    room_epoch: u64,
    path_id: u64,
    path_kind: PathKind,
    sess_dg: Arc<BoundQuinnSession>,
    peer_vips_dg: Arc<StdMutex<HashMap<PeerId, IpAddr>>>,
    tun_bridge_dg: TunBridgeSlot,
    active_epoch_dg: Arc<AtomicU64>,
    lan_discovery_dg: Arc<AtomicBool>,
    lan_discovery_cfg_dg: Arc<StdMutex<crate::lan_discovery::LanDiscoveryConfig>>,
    rx_discovery_limiter_dg: Arc<StdMutex<crate::lan_discovery::LanDiscoveryLimiter>>,
    exit_cfg_dg: Arc<StdMutex<crate::exit_nat::ExitConfig>>,
    exit_nat_dg: Arc<crate::exit_nat::ExitUdpNat>,
    client_exit_udp_dg: Arc<crate::exit_nat::ClientExitUdpTable>,
    peer_exit_capable_dg: Arc<StdMutex<HashMap<PeerId, u64>>>,
    denied_dg: watch::Receiver<HashSet<PeerId>>,
    dedup_dg: PeerDedupWindows,
    arrival_logs_dg: PeerArrivalLogs,
    metrics_dg: Arc<StdMutex<MetricsCollector>>,
    mut role_rx: watch::Receiver<bool>,
    relay_addr_dg: Arc<StdMutex<Option<SocketAddr>>>,
    next_dial_dg: Arc<StdMutex<HashMap<PeerId, Instant>>>,
    direct_backoff_dg: Arc<StdMutex<HashMap<PeerId, Instant>>>,
    failover_notify_dg: Arc<tokio::sync::Notify>,
    epoch_base_dg: Instant,
    parent_budget_dg: SharedMemoryBudget,
) {
    tokio::spawn(async move {
        let compute_monitor = |is_primary: bool, relay_slot: &Arc<StdMutex<Option<SocketAddr>>>| {
            let md = path_kind == PathKind::Direct
                && is_primary
                && relay_slot.lock().unwrap_or_else(|e| e.into_inner()).is_some();
            let ml = md
                || matches!(
                    path_kind,
                    PathKind::UdpRelay | PathKind::RelayPair | PathKind::TcpRelay
                );
            (md, ml)
        };
        let make_ping_timer = |fast: bool| {
            let mut t = tokio::time::interval(if fast {
                Duration::from_millis(250)
            } else {
                Duration::from_millis(1_000)
            });
            t.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            t
        };
        let (mut monitor_direct, mut monitor_liveness) =
            compute_monitor(*role_rx.borrow(), &relay_addr_dg);
        let mut role_open = true;
        let mut ping_timer = make_ping_timer(monitor_direct);
        let mut missed = 0u8;
        let mut nonce = 1u64;
        let mut inflight_probes: HashMap<u64, Instant> = HashMap::new();
        let mut reassembly = ReassemblyTable::with_shared_budget(parent_budget_dg.clone());
        let mut exit_reasm = ReassemblyTable::with_shared_budget(parent_budget_dg);
        let mut last_reasm_expired = 0u64;
        let mut last_exit_reasm_expired = 0u64;
        let mut pending_arrivals: Vec<(FlowId, u64)> = Vec::with_capacity(32);
        let mut reasm_net = [0u8; 16];
        reasm_net[..8].copy_from_slice(&room_epoch.to_be_bytes());
        {
            let allow_exit = exit_cfg_dg
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .allow_exit;
            let _ = sess_dg.try_send_datagram(Bytes::copy_from_slice(&[
                TUN_FRAME_PEER_CAPS,
                u8::from(allow_exit),
            ]));
        }
        let mut rx_batch: Vec<Bytes> = Vec::with_capacity(32);
        let mut tun_batch: Vec<Bytes> = Vec::with_capacity(32);
        let flush_rx_batch = |tun_batch: &mut Vec<Bytes>,
                              reasm_drops: u64,
                              dedup_cnt: u64,
                              probe_rtts: &[(u64, u64)]| {
            let mut app_rx_packets = 0u64;
            let mut app_rx_bytes = 0usize;
            let mut tun_write_drops = 0u64;
            if !tun_batch.is_empty() {
                if !denied_dg.borrow().contains(&peer_id) {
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
                            let outcome = bridge.write_batch_from_peer(src_ip, tun_batch);
                            app_rx_packets = outcome.written_packets;
                            app_rx_bytes = outcome.written_bytes;
                            tun_write_drops = outcome.dropped_packets;
                        }
                    } else {
                        app_rx_packets = tun_batch.len() as u64;
                        for pkt in tun_batch.iter() {
                            app_rx_bytes = app_rx_bytes.saturating_add(pkt.len());
                        }
                    }
                }
                tun_batch.clear();
            }
            if dedup_cnt > 0 {
                metrics::counter!("ara_tun_rx_redundant_dedup_total").increment(dedup_cnt);
            }
            if app_rx_packets > 0
                || app_rx_bytes > 0
                || reasm_drops > 0
                || tun_write_drops > 0
                || !probe_rtts.is_empty()
            {
                let mut m = metrics_dg.lock().unwrap_or_else(|e| e.into_inner());
                if app_rx_packets > 0 || app_rx_bytes > 0 {
                    m.record_app_rx_packets(app_rx_packets, app_rx_bytes);
                }
                if reasm_drops > 0 {
                    m.record_rx_reassembly_drops(reasm_drops);
                }
                if tun_write_drops > 0 {
                    m.record_rx_tun_write_drops(tun_write_drops);
                }
                for &(rtt_us, now_ms) in probe_rtts {
                    m.record_probe_rtt(peer_id, path_id, path_kind, rtt_us, now_ms);
                }
            }
        };
        let mut probe_rtts: Vec<(u64, u64)> = Vec::with_capacity(8);
        loop {
            tokio::select! {
                res = sess_dg.read_datagram() => match res {
                    Ok(first) => {
                        rx_batch.clear();
                        rx_batch.push(first);
                        let mut conn_err = false;
                        while rx_batch.len() < 32 {
                            match sess_dg.try_read_datagram() {
                                Ok(Some(next)) => rx_batch.push(next),
                                Ok(None) => break,
                                Err(_) => {
                                    conn_err = true;
                                    break;
                                }
                            }
                        }
                        let now = Instant::now();
                        let now_ms = now.saturating_duration_since(epoch_base_dg).as_millis() as u64;
                        let now_unix_ns = unix_now_nanos();
                        let mut undelivered = 0u64;
                        let mut dedup_cnt = 0u64;
                        probe_rtts.clear();
                        for dgram in rx_batch.drain(..) {
                            if dgram.len() == 9 && dgram[0] == 0x50 {
                                let mut pong = [0u8; 9];
                                pong[0] = 0x51;
                                pong[1..9].copy_from_slice(&dgram[1..9]);
                                let _ = sess_dg.try_send_datagram(Bytes::copy_from_slice(&pong));
                                let allow_exit = exit_cfg_dg
                                    .lock()
                                    .unwrap_or_else(|e| e.into_inner())
                                    .allow_exit;
                                let _ = sess_dg.try_send_datagram(Bytes::copy_from_slice(&[
                                    TUN_FRAME_PEER_CAPS,
                                    u8::from(allow_exit),
                                ]));
                            } else if dgram.len() == 2 && dgram[0] == TUN_FRAME_PEER_CAPS {
                                let mut caps = peer_exit_capable_dg
                                    .lock()
                                    .unwrap_or_else(|e| e.into_inner());
                                if (dgram[1] & 1) != 0 {
                                    caps.insert(peer_id, path_id);
                                } else {
                                    caps.remove(&peer_id);
                                }
                            } else if dgram.len() == 9 && dgram[0] == 0x51 {
                                let reply_nonce = u64::from_be_bytes(
                                    dgram[1..9].try_into().unwrap_or([0u8; 8]),
                                );
                                if let Some(sent_at) = inflight_probes.remove(&reply_nonce) {
                                    let rtt_us = now.saturating_duration_since(sent_at).as_micros() as u64;
                                    probe_rtts.push((rtt_us, now_ms));
                                    missed = 0;
                                }
                            } else if dgram.len() > 1 && dgram[0] == TUN_FRAME_RAW {
                                tun_batch.push(dgram.slice(1..));
                            } else if dgram.len() > 1 && dgram[0] == TUN_FRAME_FRAG {
                                match reassembly.receive(
                                    reasm_net,
                                    peer_id,
                                    path_id,
                                    dgram.slice(1..),
                                    now,
                                ) {
                                    Ok(Some((_, payload))) => tun_batch.push(payload),
                                    Ok(None) => {}
                                    Err(_) => undelivered = undelivered.saturating_add(1),
                                }
                            } else if dgram.len() > TUN_REDUNDANT_HDR_LEN
                                && dgram[0] == TUN_FRAME_REDUNDANT
                                && let Some((flow_id, seq, _)) =
                                    decode_tun_redundant_datagram(&dgram)
                            {
                                // Record arrival BEFORE deduplication so feedback reflects per-path receipt.
                                pending_arrivals.push((flow_id, seq));
                                if accept_redundant_tun_packet_at(
                                    &dedup_dg, peer_id, flow_id, seq, now,
                                ) {
                                    tun_batch.push(dgram.slice(TUN_REDUNDANT_HDR_LEN..));
                                } else {
                                    dedup_cnt = dedup_cnt.saturating_add(1);
                                }
                            } else if dgram.len() > 1 && dgram[0] == TUN_FRAME_LAN_DISCOVERY {
                                let payload = dgram.slice(1..);
                                handle_rx_lan_discovery(
                                    peer_id,
                                    room_epoch,
                                    &payload,
                                    &active_epoch_dg,
                                    &lan_discovery_dg,
                                    &lan_discovery_cfg_dg,
                                    &denied_dg,
                                    &peer_vips_dg,
                                    &tun_bridge_dg,
                                    &rx_discovery_limiter_dg,
                                    now,
                                );
                            } else if dgram.len() > 1
                                && (dgram[0] == TUN_FRAME_EXIT_UDP
                                    || dgram[0] == TUN_FRAME_EXIT_UDP_FRAG)
                            {
                                let exit_frame = if dgram[0] == TUN_FRAME_EXIT_UDP_FRAG {
                                    match exit_reasm.receive(
                                        reasm_net,
                                        peer_id,
                                        path_id,
                                        dgram.slice(1..),
                                        now,
                                    ) {
                                        Ok(Some((_, full))) => Some(full),
                                        Ok(None) => None,
                                        Err(_) => {
                                            undelivered = undelivered.saturating_add(1);
                                            None
                                        }
                                    }
                                } else {
                                    Some(dgram)
                                };
                                if let Some(exit_frame) = exit_frame {
                                    if let Some((dst_port, src_addr, payload)) =
                                        client_exit_udp_dg.match_reply(peer_id, &exit_frame, now)
                                    {
                                        if !denied_dg.borrow().contains(&peer_id)
                                            && let Some(bridge) = tun_bridge_dg
                                                .lock()
                                                .unwrap_or_else(|e| e.into_inner())
                                                .as_ref()
                                                .map(|(_, b)| b.clone())
                                        {
                                            let _ = bridge.write_exit_udp_packet(
                                                src_addr, dst_port, payload,
                                            );
                                        }
                                    } else if !denied_dg.borrow().contains(&peer_id)
                                        && active_epoch_dg.load(Ordering::Acquire) == room_epoch
                                    {
                                        let exit_cfg = exit_cfg_dg
                                            .lock()
                                            .unwrap_or_else(|e| e.into_inner())
                                            .clone();
                                        exit_nat_dg.forward_from_peer(
                                            peer_id,
                                            sess_dg.clone(),
                                            &exit_frame,
                                            &exit_cfg,
                                        );
                                    }
                                }
                            }
                        }
                        if !pending_arrivals.is_empty() {
                            let mut logs =
                                arrival_logs_dg.lock().unwrap_or_else(|e| e.into_inner());
                            let log = logs.entry(peer_id).or_insert_with(|| {
                                ReceiverArrivalLog::with_tracking_start(REDUNDANCY_CLOCK_EPOCH, 0)
                            });
                            for (flow_id, seq) in pending_arrivals.drain(..) {
                                let _ = log.record_arrival(
                                    flow_id,
                                    seq,
                                    PathId(path_id),
                                    now_unix_ns,
                                    now,
                                );
                            }
                        }
                        flush_rx_batch(&mut tun_batch, undelivered, dedup_cnt, &probe_rtts);
                        if conn_err {
                            break;
                        }
                    }
                    Err(_) => break,
                },
                role_res = role_rx.changed(), if role_open => {
                    if role_res.is_err() {
                        role_open = false;
                        continue;
                    }
                    let (next_md, next_ml) = compute_monitor(*role_rx.borrow(), &relay_addr_dg);
                    if next_md != monitor_direct || next_ml != monitor_liveness {
                        monitor_direct = next_md;
                        monitor_liveness = next_ml;
                        missed = 0;
                        ping_timer = make_ping_timer(monitor_direct);
                    }
                }
                _ = ping_timer.tick() => {
                    let (next_md, next_ml) = compute_monitor(*role_rx.borrow(), &relay_addr_dg);
                    if next_md != monitor_direct || next_ml != monitor_liveness {
                        monitor_direct = next_md;
                        monitor_liveness = next_ml;
                        missed = 0;
                        ping_timer = make_ping_timer(monitor_direct);
                    }
                    let now = Instant::now();
                    reassembly.expire(now);
                    exit_reasm.expire(now);
                    let cur_re = reassembly.expired_frames();
                    let cur_ee = exit_reasm.expired_frames();
                    let expired_delta = cur_re
                        .saturating_sub(last_reasm_expired)
                        .saturating_add(cur_ee.saturating_sub(last_exit_reasm_expired));
                    last_reasm_expired = cur_re;
                    last_exit_reasm_expired = cur_ee;
                    let now_ms = now.saturating_duration_since(epoch_base_dg).as_millis() as u64;
                    let srtt = sess_dg.stats_snapshot().rtt;
                    let probe_timeout = if monitor_direct {
                        srtt.saturating_mul(3)
                            .clamp(Duration::from_millis(500), Duration::from_secs(2))
                    } else {
                        srtt.saturating_mul(3)
                            .clamp(Duration::from_secs(1), Duration::from_secs(3))
                    };
                    let mut timed_out = 0u32;
                    inflight_probes.retain(|_, sent_at| {
                        let expired = now.saturating_duration_since(*sent_at) >= probe_timeout;
                        if expired {
                            timed_out = timed_out.saturating_add(1);
                        }
                        !expired
                    });
                    if timed_out > 0 || expired_delta > 0 {
                        let mut m = metrics_dg.lock().unwrap_or_else(|e| e.into_inner());
                        for _ in 0..timed_out {
                            m.record_probe_timeout(peer_id, path_id, path_kind, now_ms);
                        }
                        if expired_delta > 0 {
                            m.record_rx_reassembly_drops(expired_delta);
                        }
                    }
                    let mut send_failed = false;
                    if inflight_probes.len() < 16 {
                        let mut ping = [0u8; 9];
                        ping[0] = 0x50;
                        ping[1..9].copy_from_slice(&nonce.to_be_bytes());
                        if sess_dg.try_send_datagram(Bytes::copy_from_slice(&ping)).is_ok() {
                            inflight_probes.insert(nonce, now);
                        } else {
                            send_failed = true;
                        }
                        nonce = nonce.wrapping_add(1).max(1);
                    }
                    if monitor_liveness {
                        if timed_out > 0 || send_failed {
                            missed = missed.saturating_add(1);
                        }
                        if missed >= 3 {
                            if monitor_direct {
                                direct_backoff_dg
                                    .lock()
                                    .unwrap_or_else(|e| e.into_inner())
                                    .insert(peer_id, now + Duration::from_secs(8));
                            }
                            next_dial_dg
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .remove(&peer_id);
                            sess_dg.close(ErrorCode::Expired);
                            failover_notify_dg.notify_waiters();
                            break;
                        }
                    }
                }
            }
        }
        let mut caps = peer_exit_capable_dg
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if caps.get(&peer_id) == Some(&path_id) {
            caps.remove(&peer_id);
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
    file_sessions: StdMutex<Vec<TrackedFileSession>>,
    udp_socket: Arc<RelayMuxUdpSocket>,
    control_bind_if: Arc<AtomicU32>,
    local_addr: SocketAddr,
    self_peer_id: PeerId,
    control_addr: Arc<StdMutex<Option<SocketAddr>>>,
    control_tls: bool,
    control_loopback: bool,
    public_addr: Option<SocketAddr>,
    relay_addr: Arc<StdMutex<Option<SocketAddr>>>,
    tcp_bridge_addr: StdMutex<Option<SocketAddr>>,
    reflexive_addr: StdMutex<Option<SocketAddr>>,
    relay_lease_until: AtomicU64,
    repair_epoch: AtomicU64,
    enable_tun: bool,
    force_relay: AtomicBool,
    force_tcp_relay: AtomicBool,
    lan_discovery_enabled: Arc<AtomicBool>,
    lan_discovery_config: Arc<StdMutex<crate::lan_discovery::LanDiscoveryConfig>>,
    rx_discovery_limiter: Arc<StdMutex<crate::lan_discovery::LanDiscoveryLimiter>>,
    exit_config: Arc<StdMutex<crate::exit_nat::ExitConfig>>,
    exit_udp_nat: Arc<crate::exit_nat::ExitUdpNat>,
    client_exit_udp: Arc<crate::exit_nat::ClientExitUdpTable>,
    peer_exit_capable: Arc<StdMutex<HashMap<PeerId, u64>>>,
    app_route_lock: StdMutex<()>,
    app_route_policy: StdMutex<crate::windows_bypass::AppRoutePolicyConfig>,
    app_route_runtime_tx: watch::Sender<Arc<ActiveAppRouteRuntime>>,
    tun_status: Arc<StdMutex<TunStatus>>,
    tun_bridge: TunBridgeSlot,
    #[cfg(windows)]
    interrupted_tun_epoch: Arc<AtomicU64>,
    peer_vips: Arc<StdMutex<HashMap<PeerId, IpAddr>>>,
    vip_to_peer: Arc<StdMutex<HashMap<IpAddr, PeerId>>>,
    denied_peers_tx: watch::Sender<HashSet<PeerId>>,
    allowed: PeerAllowlist,
    active_epoch: Arc<AtomicU64>,
    active_network_id: Arc<StdMutex<[u8; 16]>>,
    sessions: Arc<StdMutex<HashMap<PeerId, ActiveMeshSession>>>,
    standby_sessions: Arc<StdMutex<HashMap<PeerId, ActiveMeshSession>>>,
    dedup_windows: PeerDedupWindows,
    arrival_logs: PeerArrivalLogs,
    preferred_policy: StdMutex<Policy>,
    policy_tx: watch::Sender<Policy>,
    redundancy_breaker_tripped: Arc<AtomicBool>,
    single_path_redundancy_active: Arc<AtomicBool>,
    session_hook: StdMutex<Option<SessionAttachedHook>>,
    dial_sem: Arc<Semaphore>,
    accept_sem: Arc<Semaphore>,
    dialing: Arc<StdMutex<HashSet<(PeerId, SocketAddr)>>>,
    next_dial_after: Arc<StdMutex<HashMap<PeerId, Instant>>>,
    direct_backoff_until: Arc<StdMutex<HashMap<PeerId, Instant>>>,
    soft_switch_evals: StdMutex<HashMap<PeerId, SoftSwitchEvaluator>>,
    last_soft_switch_tick: StdMutex<Option<Instant>>,
    last_soft_switch_stats: StdMutex<HashMap<(PeerId, u64), (u64, u64)>>,
    draining_sessions: Arc<StdMutex<Vec<DrainingSession>>>,
    failover_notify: Arc<tokio::sync::Notify>,
    next_conn_gen: AtomicU64,
    metrics: Arc<StdMutex<MetricsCollector>>,
    metrics_epoch_base: Instant,
    nic_state: StdMutex<(Option<String>, Instant)>,
    parent_budget: SharedMemoryBudget,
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
        let udp_socket = if !control_tls && control_loopback {
            let bind_ip = match control_addr.map(|a| a.ip()) {
                Some(IpAddr::V4(_)) => IpAddr::V4(Ipv4Addr::LOCALHOST),
                Some(IpAddr::V6(_)) => IpAddr::V6(Ipv6Addr::LOCALHOST),
                None => IpAddr::V4(Ipv4Addr::LOCALHOST),
            };
            RelayMuxUdpSocket::bind(SocketAddr::new(bind_ip, listen_port))?
        } else {
            let v6_addr = SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), listen_port);
            match RelayMuxUdpSocket::bind(v6_addr) {
                Ok(sock) => sock,
                Err(err) => {
                    tracing::debug!(error = %err, "dual-stack [::] bind unavailable; falling back to 0.0.0.0");
                    RelayMuxUdpSocket::bind(SocketAddr::new(
                        IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                        listen_port,
                    ))?
                }
            }
        };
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
        let (denied_peers_tx, _) = watch::channel(HashSet::new());
        let (app_route_runtime_tx, _) = watch::channel(Arc::new(ActiveAppRouteRuntime::default()));
        let failover_notify = Arc::new(tokio::sync::Notify::new());
        udp_socket.set_tcp_close_notify(failover_notify.clone());
        Ok(Arc::new(Self {
            endpoint: Arc::new(endpoint),
            file_tls,
            file_sessions: StdMutex::default(),
            udp_socket,
            control_bind_if: control.bind_if_index_handle(),
            local_addr,
            self_peer_id: control.self_peer_id(),
            control_addr: control.resolved_control_addr_handle(),
            control_tls,
            control_loopback,
            public_addr,
            relay_addr: Arc::new(StdMutex::new(relay_addr)),
            tcp_bridge_addr: StdMutex::new(None),
            reflexive_addr: StdMutex::new(None),
            relay_lease_until: AtomicU64::new(0),
            repair_epoch: AtomicU64::new(0),
            enable_tun,
            force_relay: AtomicBool::new(false),
            force_tcp_relay: AtomicBool::new(false),
            lan_discovery_enabled: Arc::new(AtomicBool::new(false)),
            lan_discovery_config: Arc::new(StdMutex::new(
                crate::lan_discovery::LanDiscoveryConfig::default(),
            )),
            rx_discovery_limiter: Arc::new(StdMutex::new(
                crate::lan_discovery::LanDiscoveryLimiter::new(Instant::now()),
            )),
            exit_config: Arc::new(StdMutex::new(crate::exit_nat::ExitConfig::default())),
            exit_udp_nat: Arc::new(crate::exit_nat::ExitUdpNat::new()),
            client_exit_udp: Arc::new(crate::exit_nat::ClientExitUdpTable::with_local_peer(
                control.self_peer_id(),
            )),
            peer_exit_capable: Arc::new(StdMutex::new(HashMap::new())),
            app_route_lock: StdMutex::new(()),
            app_route_policy: StdMutex::new(crate::windows_bypass::AppRoutePolicyConfig::default()),
            app_route_runtime_tx,
            tun_status: Arc::new(StdMutex::new(TunStatus::disabled(None))),
            tun_bridge: Arc::new(StdMutex::new(None)),
            #[cfg(windows)]
            interrupted_tun_epoch: Arc::new(AtomicU64::new(0)),
            peer_vips: Arc::new(StdMutex::new(HashMap::new())),
            vip_to_peer: Arc::new(StdMutex::new(HashMap::new())),
            denied_peers_tx,
            allowed,
            active_epoch: Arc::new(AtomicU64::new(0)),
            active_network_id: Arc::new(StdMutex::new([0u8; 16])),
            sessions: Arc::new(StdMutex::new(HashMap::new())),
            standby_sessions: Arc::new(StdMutex::new(HashMap::new())),
            dedup_windows: Arc::new(StdMutex::new(HashMap::new())),
            arrival_logs: Arc::new(StdMutex::new(HashMap::new())),
            preferred_policy: StdMutex::new(init_policy),
            policy_tx,
            redundancy_breaker_tripped: Arc::new(AtomicBool::new(false)),
            single_path_redundancy_active: Arc::new(AtomicBool::new(false)),
            session_hook: StdMutex::new(None),
            dial_sem: Arc::new(Semaphore::new(MAX_INFLIGHT_MESH_DIALS)),
            accept_sem: Arc::new(Semaphore::new(MAX_INFLIGHT_MESH_HANDSHAKES)),
            dialing: Arc::new(StdMutex::new(HashSet::new())),
            next_dial_after: Arc::new(StdMutex::new(HashMap::new())),
            direct_backoff_until: Arc::new(StdMutex::new(HashMap::new())),
            soft_switch_evals: StdMutex::new(HashMap::new()),
            last_soft_switch_tick: StdMutex::new(None),
            last_soft_switch_stats: StdMutex::new(HashMap::new()),
            draining_sessions: Arc::new(StdMutex::new(Vec::new())),
            failover_notify,
            next_conn_gen: AtomicU64::new(1),
            metrics: Arc::new(StdMutex::new(MetricsCollector::default())),
            metrics_epoch_base: Instant::now(),
            nic_state: StdMutex::new((detect_default_nic_name(), Instant::now())),
            parent_budget: SharedMemoryBudget::new(),
        }))
    }

    pub fn parent_budget(&self) -> SharedMemoryBudget {
        self.parent_budget.clone()
    }

    fn sample_nic_counters(&self, force_refresh: bool) -> (Option<crate::metrics_collector::NicCountersSnapshot>, bool) {
        let now = Instant::now();
        let (name, changed) = {
            let mut st = self.nic_state.lock().unwrap_or_else(|e| e.into_inner());
            if force_refresh || now.saturating_duration_since(st.1) >= Duration::from_secs(5) {
                let next = detect_default_nic_name();
                let changed = next != st.0;
                st.0 = next;
                st.1 = now;
                (st.0.clone(), changed)
            } else {
                (st.0.clone(), false)
            }
        };
        (name.as_deref().and_then(read_nic_counters), changed)
    }

    pub fn redundancy_effective_state(&self) -> RedundancyEffectiveState {
        let preferred = self
            .preferred_policy
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let tun_active = self
            .tun_bridge
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_some()
            || self
                .tun_status
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .active;
        compute_redundancy_effective_state(
            &preferred,
            tun_active,
            self.has_any_standby_session(),
            self.redundancy_breaker_tripped.load(Ordering::Acquire),
            self.single_path_redundancy_active.load(Ordering::Acquire),
        )
    }

    fn alloc_conn_gen(&self) -> u64 {
        self.next_conn_gen.fetch_add(1, Ordering::Relaxed)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn answer_verify_request(
        &self,
        peer_id: PeerId,
        flow_id: FlowId,
        first_seq: u64,
        clock_epoch: u64,
        items: &[VerifyEntry],
        _now_ns: u64,
        now: Instant,
    ) -> Result<ControlRecord, ErrorCode> {
        let mut logs = self.arrival_logs.lock().unwrap_or_else(|e| e.into_inner());
        let log = logs
            .entry(peer_id)
            .or_insert_with(|| ReceiverArrivalLog::with_tracking_start(REDUNDANCY_CLOCK_EPOCH, 0));
        log.answer_verify_request_local(flow_id, first_seq, clock_epoch, items, now)
    }

    pub fn apply_policy(&self, preferred: &Policy) -> Policy {
        let offload_changed = {
            let mut guard = self
                .preferred_policy
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let changed = guard.disable_offload != preferred.disable_offload;
            *guard = preferred.clone();
            changed
        };
        self.policy_tx.send_replace(preferred.clone());
        if offload_changed {
            self.failover_notify.notify_one();
        }
        self.effective_policy()
    }

    pub fn effective_policy(&self) -> Policy {
        let preferred = self
            .preferred_policy
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        self.effective_policy_for(&preferred)
    }

    pub fn preview_policy(&self, preferred: &Policy) -> Policy {
        self.effective_policy_for(preferred)
    }

    fn effective_policy_for(&self, preferred: &Policy) -> Policy {
        let active_offload_disabled = self
            .tun_bridge
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .map(|(_, b)| b.disable_offload_effective());
        let tun_active = active_offload_disabled.is_some()
            || self
                .tun_status
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .active;
        let has_standby_path = self.has_any_standby_session();
        let breaker_tripped = self.redundancy_breaker_tripped.load(Ordering::Acquire);
        let single_path_loss = self.single_path_redundancy_active.load(Ordering::Acquire);
        let mut eff = compute_effective_policy_detailed(
            preferred,
            tun_active,
            has_standby_path,
            breaker_tripped,
            single_path_loss,
        );
        if let Some(disabled) = active_offload_disabled {
            eff.disable_offload = disabled;
        }
        eff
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

    pub fn can_reach_addr(&self, addr: SocketAddr) -> bool {
        self.udp_socket.can_reach_addr(addr)
    }

    fn is_peer_allowed(&self, peer_id: &PeerId) -> bool {
        self.allowed
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .contains(peer_id)
    }

    fn has_standby_path_kind(&self, peer_id: &PeerId, room_epoch: u64, kind: PathKind) -> bool {
        self.standby_sessions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(peer_id)
            .is_some_and(|e| {
                e.room_epoch == room_epoch && !e.session.is_closed() && e.path_kind == kind
            })
    }

    /// Evaluate one paired 1 s quality window and swap primary <-> standby on 3 consecutive wins.
    pub fn evaluate_soft_switch_pair(
        &self,
        peer_id: PeerId,
        room_epoch: u64,
        current_metric: WindowMetric,
        candidate_metric: WindowMetric,
    ) -> bool {
        if self.force_relay() || self.force_tcp_relay() {
            return false;
        }
        // Strict lock order: `sessions` -> `standby_sessions` -> `soft_switch_evals`.
        let mut guard = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        let mut standby = self
            .standby_sessions
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let (Some(primary), Some(cand)) = (guard.get(&peer_id), standby.get(&peer_id)) else {
            return false;
        };
        if primary.room_epoch != room_epoch
            || cand.room_epoch != room_epoch
            || primary.session.is_closed()
            || cand.session.is_closed()
            || primary.path_kind == cand.path_kind
        {
            return false;
        }
        let cand_path_id = cand.path_id;
        let mut evals = self
            .soft_switch_evals
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let eval = evals.entry(peer_id).or_default();
        if !eval.record_pair(cand_path_id, Some(current_metric), Some(candidate_metric)) {
            return false;
        }
        eval.reset();
        let mut old_primary = guard.remove(&peer_id).unwrap();
        let mut new_primary = standby.remove(&peer_id).unwrap();
        old_primary.quality_promoted = false;
        new_primary.quality_promoted = new_primary.path_kind != PathKind::Direct;
        let _ = old_primary.role_tx.send_replace(false);
        let _ = new_primary.role_tx.send_replace(true);
        guard.insert(peer_id, new_primary);
        standby.insert(peer_id, old_primary);
        true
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

    fn resolved_control_addr(&self) -> Option<SocketAddr> {
        *self.control_addr.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn publish_probe_targets(&self) -> Vec<SocketAddr> {
        let mut probe_targets = Vec::with_capacity(2);
        if let Some(ctrl) = self.resolved_control_addr() {
            probe_targets.push(ctrl);
        }
        if let Some(relay) = self.relay_addr() {
            probe_targets.push(relay);
        }
        probe_targets
    }

    pub fn build_publish_candidates(&self) -> Vec<SocketAddr> {
        if !self.control_tls && self.control_loopback {
            return vec![self.local_addr];
        }
        let active_tun = self
            .tun_bridge
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .map(|(k, _)| (k.local_ip, k.subnet_cidr));
        let is_excluded_ip = |addr: SocketAddr| -> bool {
            let ip = addr.ip();
            if is_synthetic_relay_addr(addr) || is_tcp_bridge_synth_addr(addr) {
                return true;
            }
            if let IpAddr::V4(v4) = ip {
                let [a, b, _, _] = v4.octets();
                if a == 198 && (b == 18 || b == 19) {
                    return true;
                }
            }
            active_tun.is_some_and(|(tun_ip, subnet)| {
                ip == tun_ip || subnet.is_some_and(|s| s.contains(&ip))
            })
        };
        let mut out = Vec::new();
        {
            let mut push_unique = |addr: SocketAddr| {
                if addr.port() != 0
                    && !addr.ip().is_unspecified()
                    && !addr.ip().is_multicast()
                    && self.can_reach_addr(addr)
                    && !is_excluded_ip(addr)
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
            let lo_ip = if self.local_addr.is_ipv6() && !self.udp_socket.is_dual_stack() {
                IpAddr::V6(Ipv6Addr::LOCALHOST)
            } else {
                IpAddr::V4(Ipv4Addr::LOCALHOST)
            };
            let lo = SocketAddr::new(lo_ip, port);
            if !out.contains(&lo) {
                out.push(lo);
            }
        }
        out
    }

    fn clear_tun_bridge(&self) {
        let prev = self
            .tun_bridge
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        if let Some((_, bridge)) = prev {
            bridge.teardown_routes();
            drop(bridge);
        }
        self.udp_socket.set_physical_uplink(None);
        self.control_bind_if.store(0, Ordering::Release);
        self.app_route_runtime_tx
            .send_replace(Arc::new(ActiveAppRouteRuntime::default()));
    }

    pub fn sync_tun(&self, local_vip: Option<&str>, ctx: Option<&ActiveRoomMeshContext>) {
        if !self.enable_tun {
            *self.tun_status.lock().unwrap_or_else(|e| e.into_inner()) =
                TunStatus::disabled(local_vip.map(str::to_owned));
            self.clear_tun_bridge();
            return;
        }
        let (Some(vip), Some(ctx)) = (local_vip, ctx) else {
            self.clear_tun_bridge();
            *self.tun_status.lock().unwrap_or_else(|e| e.into_inner()) = TunStatus {
                active: false,
                address: None,
                detail: "用户态模式（等待分配虚拟 IP）".to_owned(),
            };
            return;
        };
        let Ok(local_ip) = vip.parse::<IpAddr>() else {
            self.clear_tun_bridge();
            *self.tun_status.lock().unwrap_or_else(|e| e.into_inner()) = TunStatus {
                active: false,
                address: Some(vip.to_owned()),
                detail: "用户态模式（虚拟 IP 无效）".to_owned(),
            };
            return;
        };
        let subnet_cidr = match ctx.subnet_cidr.as_deref() {
            Some(s) => match s.parse::<ipnet::IpNet>() {
                Ok(n) => Some(n.trunc()),
                Err(_) => {
                    self.clear_tun_bridge();
                    *self.tun_status.lock().unwrap_or_else(|e| e.into_inner()) = TunStatus {
                        active: false,
                        address: Some(vip.to_owned()),
                        detail: format!("用户态模式（房间网段 {s} 无效）"),
                    };
                    return;
                }
            },
            None => None,
        };
        let mut exclude_addrs = Vec::new();
        if let Some(ctrl) = self.resolved_control_addr() {
            exclude_addrs.push(ctrl.ip());
        }
        if let Some(relay) = *self.relay_addr.lock().unwrap_or_else(|e| e.into_inner()) {
            exclude_addrs.push(relay.ip());
        }
        if let Some(bridge) = *self
            .tcp_bridge_addr
            .lock()
            .unwrap_or_else(|e| e.into_inner())
        {
            exclude_addrs.push(bridge.ip());
        }
        let preferred_offload = self
            .preferred_policy
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .disable_offload;
        let cfg = TunConfig {
            network_id: ctx.network_id,
            local_ip,
            subnet_cidr,
            peer_ips: ctx.member_vips.clone(),
            exclude_addrs,
            disable_offload: preferred_offload,
        };
        let tun_key = cfg.key();
        let prev = {
            let mut slot = self.tun_bridge.lock().unwrap_or_else(|e| e.into_inner());
            // A disabled Wintun adapter must stay down until repair or a new room session.
            #[cfg(windows)]
            if self.interrupted_tun_epoch.load(Ordering::Acquire) == ctx.epoch {
                return;
            }
            // Do not skip re-check if control/relay DNS rotated into the currently active TUN subnet.
            let active_conflict = subnet_cidr.is_some_and(|net| {
                cfg.exclude_addrs
                    .iter()
                    .any(|ip| !ip.is_loopback() && net.contains(ip))
            });
            if !active_conflict && slot.as_ref().is_some_and(|(cur, _)| cur == &tun_key) {
                return;
            }
            slot.take()
        };
        let prev_offload = prev.as_ref().map(|(k, _)| k.disable_offload);
        if let Some((_, old_bridge)) = prev {
            old_bridge.teardown_routes();
            drop(old_bridge);
        }
        self.udp_socket.set_physical_uplink(None);
        self.control_bind_if.store(0, Ordering::Release);
        self.app_route_runtime_tx
            .send_replace(Arc::new(ActiveAppRouteRuntime::default()));
        let (mut opened, mut status) = OptionalTunBridge::try_open_with_config(&cfg);
        if opened.is_none()
            && let Some(old_offload) = prev_offload
            && old_offload != cfg.disable_offload
        {
            let failed_detail = status.detail.clone();
            let mut rollback_cfg = cfg;
            rollback_cfg.disable_offload = old_offload;
            let (rb_opened, mut rb_status) = OptionalTunBridge::try_open_with_config(&rollback_cfg);
            if rb_opened.is_some() {
                rb_status.detail = format!("切换 offload 失败，已恢复原配置（{failed_detail}）");
                opened = rb_opened;
                status = rb_status;
            }
        }
        *self.tun_status.lock().unwrap_or_else(|e| e.into_inner()) = status;
        if let Some((bridge, mut rx)) = opened {
            let local_ip = bridge.local_ip();
            let directed_bcast = bridge.directed_broadcast_v4();
            let bridge = Arc::new(bridge);
            let bridge_weak: Weak<OptionalTunBridge> = Arc::downgrade(&bridge);
            {
                let _guard = self.app_route_lock.lock().unwrap_or_else(|e| e.into_inner());
                let saved_policy = self.app_route_policy();
                if saved_policy.mode != ara_platform::app_routing::AppRouteMode::Off {
                    let bypass_ips = self.collect_underlay_bypass_ips();
                    let outcome = bridge.apply_app_route_policy(&saved_policy, &bypass_ips);
                    self.commit_app_route_outcome(&outcome);
                }
                // Key by desired config so platforms without runtime offload support (e.g. Windows
                // Wintun) do not tear down and recreate the adapter every 500ms.
                *self.tun_bridge.lock().unwrap_or_else(|e| e.into_inner()) =
                    Some((tun_key, bridge));
            }
            let sessions = self.sessions.clone();
            let standby_sessions = self.standby_sessions.clone();
            let vip_to_peer = self.vip_to_peer.clone();
            let active_epoch = self.active_epoch.clone();
            let active_network_id = self.active_network_id.clone();
            let lan_discovery_enabled = self.lan_discovery_enabled.clone();
            let lan_discovery_config = self.lan_discovery_config.clone();
            let client_exit_udp = self.client_exit_udp.clone();
            let peer_exit_capable = self.peer_exit_capable.clone();
            let tun_bridge_exit = self.tun_bridge.clone();
            #[cfg(windows)]
            let (interrupted_epoch, room_epoch) = (self.interrupted_tun_epoch.clone(), ctx.epoch);
            let udp_socket_exit = self.udp_socket.clone();
            let control_bind_if_exit = self.control_bind_if.clone();
            let tun_status_exit = self.tun_status.clone();
            let app_route_rt_tx_exit = self.app_route_runtime_tx.clone();
            let mut app_rt_rx = self.app_route_runtime_tx.subscribe();
            let mut app_rt = app_rt_rx.borrow().clone();
            let mut policy_rx = self.policy_tx.subscribe();
            let mut denied_rx = self.denied_peers_tx.subscribe();
            let mut denied_set = denied_rx.borrow().clone();
            let breaker_flag = self.redundancy_breaker_tripped.clone();
            let single_path_flag = self.single_path_redundancy_active.clone();
            let mesh_budget = self.parent_budget.clone();
            let metrics_tun = self.metrics.clone();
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
                )
                .with_shared_budget(mesh_budget.clone());
                ingress.set_force_raw(!split_enabled);
                if cur_mode == Mode::Throughput && split_enabled {
                    ingress.policy_mut().record_window(SplitPolicyWindow {
                        window_sec: 0,
                        sent_packets: 0,
                        lost_packets: 0,
                        avg_rtt: None,
                        tcp_degraded: true,
                    });
                }

                let (split_evt_tx, mut split_evt_rx) = mpsc::channel::<SplitFlowEvent>(256);
                let mut split_flows: HashMap<FlowId, SplitFlowState> = HashMap::new();
                let mut split_tuples: HashSet<(SocketAddr, SocketAddr)> = HashSet::new();
                let mut split_read_buf = vec![0u8; 8 * 1024];

                let mut drr = PeerDrrScheduler::new(256);
                let mut p1_flow_gate = RealtimeFlowGate::default();
                let mut bulk_aqm_last_drop: HashMap<(PeerId, FlowId), Instant> = HashMap::new();
                let mut drr_payloads: HashMap<(PeerId, u64), (Instant, TrafficClass, Bytes)> =
                    HashMap::new();
                let mut drr_seq_by_peer: HashMap<PeerId, u64> = HashMap::new();
                let mut frag_seq_by_peer: HashMap<PeerId, u64> = HashMap::new();
                let mut red_seq_by_flow: HashMap<(PeerId, FlowId), (u64, Instant)> = HashMap::new();
                let mut red_controllers: HashMap<PeerId, RedundancyController> = HashMap::new();
                let mut red_sent_peers_in_window: HashSet<PeerId> = HashSet::new();
                let mut red_budget = RedundancyBudgetGate::default();
                let mut min_rtt_by_path: HashMap<(PeerId, u64), SlidingMinRtt> = HashMap::new();
                let mut single_path_p1_gate = SinglePathP1Gate::default();
                let mut recent_loss_pct_by_peer: HashMap<PeerId, u64> = HashMap::new();
                let mut last_stats_by_path: HashMap<(PeerId, u64), (u64, u64)> = HashMap::new();
                let mut last_split_path_by_peer: HashMap<PeerId, (u64, u64)> = HashMap::new();
                let mut last_independent_loss = HashMap::new();
                type PendingVerifyMap =
                    HashMap<(PeerId, FlowId), VecDeque<(Instant, u64, VerifyEntry)>>;
                let mut pending_verify: PendingVerifyMap = HashMap::new();
                let (feedback_tx, mut feedback_rx) = mpsc::channel::<(
                    PeerId,
                    FlowId,
                    u64,
                    u64,
                    Vec<ara_proto::mux::FeedbackEntry>,
                )>(64);
                let mut tx_slab = BytesMut::with_capacity(64 * 1024);
                let mut window_sec = 0u64;
                let mut window_tick = tokio::time::interval(Duration::from_secs(1));
                window_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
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
                let mut pending_yield_repump = false;
                let mut last_window_at = Instant::now();
                let mut tx_discovery_limiter =
                    crate::lan_discovery::LanDiscoveryLimiter::new(Instant::now());
                let mut exit_proxy: Option<LocalSplitProxy> = None;
                #[cfg(windows)]
                let mut bypass_proxy_tcp: Option<LocalSplitProxy> = None;

                loop {
                    #[cfg(windows)]
                    let proxies_active = exit_proxy.as_ref().is_some_and(|p| !p.flows.is_empty())
                        || bypass_proxy_tcp
                            .as_ref()
                            .is_some_and(|p| !p.flows.is_empty());
                    #[cfg(not(windows))]
                    let proxies_active = exit_proxy.as_ref().is_some_and(|p| !p.flows.is_empty());
                    let need_pump =
                        !drr_payloads.is_empty() || !split_flows.is_empty() || proxies_active;
                    let mut batch: Vec<(Instant, ara_proto::PacketBuffer)> = Vec::new();
                    let mut run_window_maintenance = false;
                    if pending_yield_repump {
                        pending_yield_repump = false;
                        tokio::task::yield_now().await;
                        while let Ok(evt) = split_evt_rx.try_recv() {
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
                                SplitFlowEvent::RemoteData {
                                    flow_id,
                                    data,
                                    credit,
                                } => {
                                    if let Some(st) = split_flows.get_mut(&flow_id) {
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
                        {
                            let now_p = Instant::now();
                            if let Some(p) = exit_proxy.as_mut() {
                                p.drain_events(now_p);
                            }
                            #[cfg(windows)]
                            if let Some(p) = bypass_proxy_tcp.as_mut() {
                                p.drain_events(now_p);
                            }
                        }
                        if let Ok((rx_at, first_pkts)) = rx.try_recv() {
                            for p in first_pkts {
                                batch.push((rx_at, p));
                            }
                        }
                        if last_window_at.elapsed() >= Duration::from_secs(1) {
                            run_window_maintenance = true;
                        }
                    } else {
                        let proxy_delay = {
                            let now_d = Instant::now();
                            let exit_d = exit_proxy.as_ref().and_then(|p| p.next_deadline(now_d));
                            #[cfg(windows)]
                            let bypass_d = bypass_proxy_tcp
                                .as_ref()
                                .and_then(|p| p.next_deadline(now_d));
                            #[cfg(not(windows))]
                            let bypass_d: Option<Duration> = None;
                            match (exit_d, bypass_d) {
                                (Some(a), Some(b)) => Some(a.min(b)),
                                (a, b) => a.or(b),
                            }
                        };
                        tokio::select! {
                            changed = denied_rx.changed() => {
                                if changed.is_ok() {
                                    denied_set = denied_rx.borrow_and_update().clone();
                                    if !denied_set.is_empty() {
                                        let now = Instant::now();
                                        let blocked_fids: Vec<FlowId> = split_flows
                                            .iter()
                                            .filter(|(_, st)| denied_set.contains(&st.peer_id))
                                            .map(|(&fid, _)| fid)
                                            .collect();
                                        for fid in blocked_fids {
                                            ingress.abort_flow(fid, ErrorCode::Forbidden, now);
                                            if let Some(st) = split_flows.remove(&fid) {
                                                split_tuples.remove(&st.tuple);
                                            }
                                        }
                                        drr_payloads.retain(|(peer, _), _| !denied_set.contains(peer));
                                        p1_flow_gate.retain_peers(|p| !denied_set.contains(p));
                                        bulk_aqm_last_drop
                                            .retain(|(p, _), _| !denied_set.contains(p));
                                        pending_verify.retain(|(peer, _), _| !denied_set.contains(peer));
                                        red_seq_by_flow.retain(|(peer, _), _| !denied_set.contains(peer));
                                    }
                                }
                            }
                            changed = policy_rx.changed() => {
                                if changed.is_ok() {
                                    cur_policy = policy_rx.borrow_and_update().clone();
                                    cur_mode = Mode::try_from(cur_policy.mode).unwrap_or(Mode::Auto);
                                    split_enabled = cur_policy.tcp_split && cur_mode != Mode::LowLatency;
                                    allow_split.store(split_enabled, Ordering::Release);
                                    ingress.set_force_raw(!split_enabled);
                                    if cur_mode == Mode::Throughput && split_enabled {
                                        ingress.policy_mut().record_window(SplitPolicyWindow {
                                            window_sec,
                                            sent_packets: 0,
                                            lost_packets: 0,
                                            avg_rtt: None,
                                            tcp_degraded: true,
                                        });
                                    } else {
                                        ingress.reset_all_policies();
                                    }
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
                                            if let Some(st) = split_flows.get_mut(&flow_id) {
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
                            Some((peer, flow_id, first_seq, clock_epoch, items)) = feedback_rx.recv() => {
                                if let Some(ctrl) = red_controllers.get_mut(&peer)
                                    && (ctrl
                                        .apply_feedback(flow_id, first_seq, clock_epoch, &items)
                                        .is_err()
                                        || ctrl.breaker().is_some())
                                {
                                    breaker_flag.store(true, Ordering::Release);
                                }
                            }
                            pkt_batch = rx.recv() => {
                                let Some((rx_at, first_pkts)) = pkt_batch else {
                                    break;
                                };
                                for p in first_pkts {
                                    batch.push((rx_at, p));
                                }
                                if drr_payloads.len() < 128
                                    && batch.len() < 64
                                    && let Ok((rx_at2, more_pkts)) = rx.try_recv()
                                {
                                    for p in more_pkts {
                                        batch.push((rx_at2, p));
                                    }
                                }
                            }
                            changed = app_rt_rx.changed() => {
                                if changed.is_ok() {
                                    let prev_exit_peer = app_rt.policy.exit_peer_id;
                                    app_rt = app_rt_rx.borrow_and_update().clone();
                                    #[cfg(windows)]
                                    {
                                        let want_split = matches!(
                                            app_rt.policy.mode,
                                            ara_platform::app_routing::AppRouteMode::PreferExit
                                                | ara_platform::app_routing::AppRouteMode::StrictExit
                                        ) && app_rt.pid_resolver.is_some()
                                            && app_rt.bypass_proxy.is_some();
                                        if !want_split {
                                            exit_proxy = None;
                                            bypass_proxy_tcp = None;
                                            client_exit_udp.clear();
                                        } else if prev_exit_peer != app_rt.policy.exit_peer_id {
                                            exit_proxy = None;
                                            client_exit_udp.clear();
                                        }
                                    }
                                    #[cfg(not(windows))]
                                    {
                                        let want_exit = app_rt.active
                                            && app_rt.policy.mode
                                                == ara_platform::app_routing::AppRouteMode::StrictExit
                                            && app_rt.policy.exit_peer_id.is_some();
                                        if !want_exit || prev_exit_peer != app_rt.policy.exit_peer_id {
                                            exit_proxy = None;
                                            client_exit_udp.clear();
                                        }
                                    }
                                }
                            }
                            local_evt = {
                                #[cfg(windows)]
                                {
                                    recv_any_local_proxy_event(
                                        &mut exit_proxy,
                                        &mut bypass_proxy_tcp,
                                    )
                                }
                                #[cfg(not(windows))]
                                {
                                    recv_local_proxy_event(&mut exit_proxy)
                                }
                            } => {
                                #[cfg(windows)]
                                {
                                    let now_p = Instant::now();
                                    match local_evt {
                                        (LocalProxyKind::Exit, evt) => {
                                            if let Some(p) = exit_proxy.as_mut() {
                                                p.handle_event(evt, now_p);
                                            }
                                        }
                                        (LocalProxyKind::Bypass, evt) => {
                                            if let Some(p) = bypass_proxy_tcp.as_mut() {
                                                p.handle_event(evt, now_p);
                                            }
                                        }
                                    }
                                }
                                #[cfg(not(windows))]
                                {
                                    if let Some(p) = exit_proxy.as_mut() {
                                        p.handle_event(local_evt, Instant::now());
                                    }
                                }
                            }
                            _ = window_tick.tick() => {
                                run_window_maintenance = true;
                            }
                            _ = async {
                                let now_d = Instant::now();
                                let delay = if !drr_payloads.is_empty() {
                                    Duration::from_millis(1)
                                } else {
                                    let mut best = ingress
                                        .next_deadline(now_d)
                                        .unwrap_or(Duration::from_millis(50));
                                    if let Some(d) = proxy_delay {
                                        best = best.min(d);
                                    }
                                    best.min(Duration::from_millis(50))
                                };
                                tokio::time::sleep(delay).await;
                            }, if need_pump => {}
                        }
                    }

                    if run_window_maintenance {
                        last_window_at = Instant::now();
                        window_sec = window_sec.saturating_add(1);
                        let mut any_breaker = false;
                        let sample_time = Instant::now();
                        red_budget.prune_idle_flows(sample_time);
                        p1_flow_gate.prune(sample_time);
                        bulk_aqm_last_drop.retain(|_, t| {
                            sample_time.saturating_duration_since(*t) < Duration::from_secs(10)
                        });
                        type PrimarySnap = (
                            PeerId,
                            u64,
                            u64,
                            PathKind,
                            ara_transport::TransportStatsSnapshot,
                            usize,
                            Arc<BoundQuinnSession>,
                        );
                        let primary_snaps: Vec<PrimarySnap> = {
                            let guard = sessions.lock().unwrap_or_else(|e| e.into_inner());
                            guard
                                .iter()
                                .filter(|(_, e)| !e.session.is_closed())
                                .map(|(&pid, e)| {
                                    (
                                        pid,
                                        e.path_id,
                                        e.conn_gen,
                                        e.path_kind,
                                        e.session.stats_snapshot(),
                                        e.session.datagram_send_buffer_space(),
                                        e.session.clone(),
                                    )
                                })
                                .collect()
                        };
                        let mut active_pids: HashSet<PeerId> =
                            HashSet::with_capacity(primary_snaps.len());
                        let standby_snaps: HashMap<
                            PeerId,
                            (u64, PathKind, ara_transport::TransportStatsSnapshot, usize),
                        > = {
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
                        let paths: HashSet<_> = primary_snaps
                            .iter()
                            .map(|s| (s.0, s.1))
                            .chain(standby_snaps.iter().map(|(peer, s)| (*peer, s.0)))
                            .collect();
                        min_rtt_by_path.retain(|k, _| paths.contains(k));
                        last_stats_by_path.retain(|k, _| paths.contains(k));
                        last_independent_loss.retain(|_, at: &mut Instant| {
                            sample_time.saturating_duration_since(*at) < Duration::from_secs(10)
                        });
                        // Flush matured VerifyRequest batches over priority-200 Control streams.
                        let primary_sess_map: HashMap<PeerId, Arc<BoundQuinnSession>> =
                            primary_snaps.iter().map(|s| (s.0, s.6.clone())).collect();
                        for (&(pid, fid), q) in pending_verify.iter_mut() {
                            while q.front().is_some_and(|(at, _, _)| {
                                sample_time.saturating_duration_since(*at)
                                    >= REDUNDANCY_OBSERVATION_WINDOW
                            }) {
                                let Some((_, first_seq, first_entry)) = q.pop_front() else {
                                    break;
                                };
                                let mut items = vec![first_entry];
                                let mut expected_next = first_seq.saturating_add(1);
                                while items.len() < MAX_FEEDBACK_BATCH
                                    && q.front().is_some_and(|(at, seq, _)| {
                                        *seq == expected_next
                                            && sample_time.saturating_duration_since(*at)
                                                >= REDUNDANCY_OBSERVATION_WINDOW
                                    })
                                {
                                    if let Some((_, _, next_entry)) = q.pop_front() {
                                        items.push(next_entry);
                                        expected_next = expected_next.saturating_add(1);
                                    }
                                }
                                if let Some(sess) = primary_sess_map.get(&pid).cloned() {
                                    if let Some(ctrl) = red_controllers.get_mut(&pid) {
                                        ctrl.note_verify_sent(
                                            fid,
                                            first_seq,
                                            items.len(),
                                            sample_time,
                                            Duration::from_millis(1_200),
                                        );
                                    }
                                    let fb_tx = feedback_tx.clone();
                                    tokio::spawn(async move {
                                        let req = ControlRecord::VerifyRequest {
                                            flow_id: fid,
                                            first_seq,
                                            clock_epoch: REDUNDANCY_CLOCK_EPOCH,
                                            items,
                                        };
                                        let Ok(rec) = req.encode_record() else {
                                            return;
                                        };
                                        let mut pkt = Vec::with_capacity(1 + rec.len());
                                        pkt.push(StreamHeader::Control.encode());
                                        pkt.extend_from_slice(&rec);
                                        let reply =
                                            tokio::time::timeout(Duration::from_secs(1), async {
                                                let stream = sess
                                                    .open_stream_with_priority(200)
                                                    .await
                                                    .ok()?;
                                                let (mut rx, mut tx) = stream.into_inner();
                                                tx.write_all(&pkt).await.ok()?;
                                                tx.flush().await.ok()?;
                                                let mut lead = [0u8; 1];
                                                rx.read_exact(&mut lead).await.ok()?;
                                                if StreamHeader::decode(lead[0]).ok()?
                                                    != StreamHeader::Control
                                                {
                                                    return None;
                                                }
                                                let mut len_buf = [0u8; 4];
                                                rx.read_exact(&mut len_buf).await.ok()?;
                                                let len = decode_record_len(len_buf).ok()?;
                                                let mut body = vec![0u8; len];
                                                rx.read_exact(&mut body).await.ok()?;
                                                match ControlRecord::decode_record_body(&body, true)
                                                    .ok()?
                                                {
                                                    ControlRecord::DeliveryFeedback {
                                                        flow_id,
                                                        first_seq,
                                                        clock_epoch,
                                                        items,
                                                    } => Some((
                                                        pid,
                                                        flow_id,
                                                        first_seq,
                                                        clock_epoch,
                                                        items,
                                                    )),
                                                    _ => None,
                                                }
                                            })
                                            .await;
                                        if let Ok(Some(fb)) = reply {
                                            let _ = fb_tx.try_send(fb);
                                        }
                                    });
                                }
                            }
                        }
                        pending_verify.retain(|_, q| !q.is_empty());

                        let mut any_single_path_loss = false;
                        for (pid, path_id, conn_gen, p_kind, snap, p_space, _) in primary_snaps {
                            active_pids.insert(pid);
                            if let Some(prev_key) =
                                last_split_path_by_peer.insert(pid, (path_id, conn_gen))
                                && prev_key != (path_id, conn_gen)
                            {
                                ingress.reset_peer_policy(pid);
                            }
                            let (prev_s, prev_l) = last_stats_by_path
                                .insert((pid, path_id), (snap.sent_packets, snap.lost_packets))
                                .unwrap_or((snap.sent_packets, snap.lost_packets));
                            let ds = snap.sent_packets.saturating_sub(prev_s);
                            let dl = snap.lost_packets.saturating_sub(prev_l).min(ds);
                            if let Some(loss_pct) = dl.saturating_mul(100).checked_div(ds) {
                                recent_loss_pct_by_peer.insert(pid, loss_pct);
                            }
                            ingress.record_peer_window(
                                pid,
                                SplitPolicyWindow {
                                    window_sec,
                                    sent_packets: ds,
                                    lost_packets: dl,
                                    avg_rtt: (!snap.rtt.is_zero()).then_some(snap.rtt),
                                    tcp_degraded: split_enabled && cur_mode == Mode::Throughput,
                                },
                            );
                            let p_min = min_rtt_by_path
                                .entry((pid, path_id))
                                .and_modify(|m| {
                                    m.observe(snap.rtt, sample_time);
                                })
                                .or_insert_with(|| SlidingMinRtt::new(snap.rtt, sample_time))
                                .observe(snap.rtt, sample_time);
                            let p_q = snap.rtt.saturating_sub(p_min);
                            let ctrl = red_controllers
                                .entry(pid)
                                .or_insert_with(|| RedundancyController::new(red_goal));
                            if let Some((s_pid, s_kind, s_snap, s_space)) = standby_snaps.get(&pid)
                            {
                                let (sp_s, sp_l) = last_stats_by_path
                                    .insert(
                                        (pid, *s_pid),
                                        (s_snap.sent_packets, s_snap.lost_packets),
                                    )
                                    .unwrap_or((s_snap.sent_packets, s_snap.lost_packets));
                                let s_ds = s_snap.sent_packets.saturating_sub(sp_s);
                                let s_dl = s_snap.lost_packets.saturating_sub(sp_l).min(s_ds);
                                let s_min = min_rtt_by_path
                                    .entry((pid, *s_pid))
                                    .and_modify(|m| {
                                        m.observe(s_snap.rtt, sample_time);
                                    })
                                    .or_insert_with(|| SlidingMinRtt::new(s_snap.rtt, sample_time))
                                    .observe(s_snap.rtt, sample_time);
                                let s_q = s_snap.rtt.saturating_sub(s_min);
                                let p_lossy = ds >= 10 && dl * 100 >= ds * 5;
                                let s_lossy = s_ds >= 10 && s_dl * 100 >= s_ds * 5;
                                let joint_congestion = p_lossy && s_lossy;
                                let pair = (pid, path_id, *s_pid);
                                if s_dl > 0 || p_kind == *s_kind {
                                    last_independent_loss.remove(&pair);
                                } else if dl > 0 && s_ds > 0 {
                                    last_independent_loss.insert(pair, sample_time);
                                }
                                let relay_overload =
                                    *s_space == 0 || (s_ds >= 10 && s_dl * 10 >= s_ds);
                                ctrl.observe_path_conditions(
                                    p_q,
                                    s_q,
                                    joint_congestion,
                                    relay_overload,
                                );
                                let mut settled_any = false;
                                while ctrl.settle_group(sample_time).is_some() {
                                    settled_any = true;
                                }
                                if !settled_any
                                    && !ctrl.has_pending_groups()
                                    && !red_sent_peers_in_window.contains(&pid)
                                {
                                    ctrl.settle_empty_group();
                                }
                                if ctrl.breaker().is_some() {
                                    let triggers_cleared = p_q
                                        < ara_core::redundancy::BREAKER_QUEUE_HIGH
                                        && s_q < ara_core::redundancy::BREAKER_QUEUE_HIGH
                                        && !joint_congestion
                                        && !relay_overload
                                        && p_space > 0;
                                    let healthy = !s_lossy;
                                    let independent = *s_kind != p_kind && s_ds > 0;
                                    let _ = ctrl.record_probe_window(
                                        triggers_cleared,
                                        healthy,
                                        independent,
                                        s_dl == 0 && (dl > 0 || s_snap.rtt <= snap.rtt),
                                    );
                                }
                            } else if cur_mode == Mode::LowLatency
                                && cur_policy.redundancy
                                && recent_loss_pct_by_peer.get(&pid).copied().unwrap_or(0)
                                    >= SINGLE_PATH_P1_MIN_LOSS_PCT
                            {
                                any_single_path_loss = true;
                            }
                            if ctrl.breaker().is_some() {
                                any_breaker = true;
                            }
                        }
                        breaker_flag.store(any_breaker, Ordering::Release);
                        single_path_flag.store(any_single_path_loss, Ordering::Release);
                        ingress.retain_peer_policies(&active_pids);
                        single_path_p1_gate.retain_peers(|p| active_pids.contains(p));
                        red_controllers.retain(|p, _| active_pids.contains(p));
                        red_seq_by_flow.retain(|(p, _), _| active_pids.contains(p));
                        red_sent_peers_in_window.clear();
                        recent_loss_pct_by_peer.retain(|p, _| active_pids.contains(p));
                        last_split_path_by_peer.retain(|p, _| active_pids.contains(p));
                    }

                    let now = Instant::now();
                    let cur_net = *active_network_id.lock().unwrap_or_else(|e| e.into_inner());
                    let cur_epoch = active_epoch.load(Ordering::Acquire);
                    let mut split_tx_bytes = 0usize;
                    let mut split_tx_packets = 0u64;
                    let mut dropped_in_loop = 0u64;

                    if !batch.is_empty() {
                        let vip_snapshot = vip_to_peer
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .clone();
                        for (rx_at, pkt) in batch {
                            let raw: &[u8] = pkt.as_ref();
                            if lan_discovery_enabled.load(Ordering::Acquire)
                                && let IpAddr::V4(local_v4) = local_ip
                                && {
                                    let cfg = lan_discovery_config
                                        .lock()
                                        .unwrap_or_else(|e| e.into_inner())
                                        .clone();
                                    crate::lan_discovery::validate_lan_discovery_ipv4_with_config(
                                        raw,
                                        local_v4,
                                        directed_bcast,
                                        &cfg,
                                    )
                                    .is_some()
                                }
                            {
                                let targets: Vec<Arc<BoundQuinnSession>> = {
                                    let guard = sessions.lock().unwrap_or_else(|e| e.into_inner());
                                    guard
                                        .iter()
                                        .filter(|(pid, entry)| {
                                            !denied_set.contains(pid)
                                                && !entry.session.is_closed()
                                                && entry
                                                    .session
                                                    .max_datagram_size()
                                                    .is_some_and(|m| m > raw.len())
                                        })
                                        .map(|(_, entry)| entry.session.clone())
                                        .collect()
                                };
                                if !targets.is_empty()
                                    && tx_discovery_limiter.allow(
                                        local_v4,
                                        raw.len().saturating_mul(targets.len()),
                                        now,
                                    )
                                {
                                    let mut buf = BytesMut::with_capacity(1 + raw.len());
                                    buf.put_u8(TUN_FRAME_LAN_DISCOVERY);
                                    buf.extend_from_slice(raw);
                                    let frame = buf.freeze();
                                    for sess in targets {
                                        let _ = sess.try_send_datagram(frame.clone());
                                    }
                                }
                                continue;
                            }
                            let Some(meta) = classify_tun_packet(raw, cur_mode) else {
                                continue;
                            };
                            if meta.src_ip != local_ip {
                                continue;
                            }
                            let Some(&target_peer) = vip_snapshot.get(&meta.dst_ip) else {
                                if app_rt.active
                                    && {
                                        #[cfg(windows)]
                                        {
                                            matches!(
                                                app_rt.policy.mode,
                                                ara_platform::app_routing::AppRouteMode::PreferExit
                                                    | ara_platform::app_routing::AppRouteMode::StrictExit
                                            )
                                        }
                                        #[cfg(not(windows))]
                                        {
                                            app_rt.policy.mode
                                                == ara_platform::app_routing::AppRouteMode::StrictExit
                                        }
                                    }
                                    && !is_non_routable_exit_dst(meta.dst_ip)
                                {
                                    #[cfg(windows)]
                                    let win_ctx = app_rt
                                        .pid_resolver
                                        .as_ref()
                                        .zip(app_rt.bypass_proxy.as_ref());
                                    #[cfg(windows)]
                                    let Some((pid_res, bp)) = win_ctx else {
                                        continue;
                                    };
                                    #[cfg(windows)]
                                    if meta.tcp_tuple.is_none()
                                        && raw.first().is_some_and(|b| (b >> 4) == 4)
                                        && raw.get(9) == Some(&1)
                                    {
                                        if let IpAddr::V4(lv4) = local_ip {
                                            bp.send_icmp_echo(lv4, raw, bridge_weak.clone());
                                        }
                                        continue;
                                    }
                                    let udp_parsed = if meta.tcp_tuple.is_none() {
                                        crate::exit_nat::parse_udp_ip_packet(raw)
                                    } else {
                                        None
                                    };
                                    let (proto, src_sa, dst_sa, is_first_syn) =
                                        if let Some((s, d, syn)) = meta.tcp_tuple {
                                            (6u8, s, d, syn)
                                        } else if let Some((s, d, _)) = udp_parsed {
                                            (17u8, s, d, false)
                                        } else {
                                            continue;
                                        };
                                    #[cfg(windows)]
                                    let matched = if dst_sa.port() == 53 {
                                        app_rt.policy.dns_via_exit
                                    } else {
                                        pid_res.is_connection_matched(
                                            proto,
                                            meta.src_ip,
                                            src_sa.port(),
                                            (proto == 6).then_some(dst_sa),
                                        )
                                    };
                                    #[cfg(not(windows))]
                                    let matched = dst_sa.port() != 53 || app_rt.policy.dns_via_exit;
                                    #[cfg(windows)]
                                    let mut send_via_bypass = !matched;
                                    if matched {
                                        let exit_peer_opt = {
                                            let caps = peer_exit_capable
                                                .lock()
                                                .unwrap_or_else(|e| e.into_inner());
                                            resolve_capable_exit_peer(
                                                app_rt.policy.exit_peer_id,
                                                &denied_set,
                                                &caps,
                                            )
                                        };
                                        if exit_peer_opt.is_none()
                                            && app_rt.policy.mode
                                                == ara_platform::app_routing::AppRouteMode::StrictExit
                                        {
                                            note_drop(
                                                "strict_exit_peer_unavailable",
                                                raw.len(),
                                                None,
                                            );
                                        }
                                        let exit_sess = exit_peer_opt.and_then(|p| {
                                            sessions
                                                .lock()
                                                .unwrap_or_else(|e| e.into_inner())
                                                .get(&p)
                                                .filter(|e| !e.session.is_closed())
                                                .map(|e| (p, e.session.clone()))
                                        });
                                        if let Some((exit_peer, sess)) = exit_sess {
                                            if proto == 6 {
                                                let proxy = exit_proxy.get_or_insert_with(|| {
                                                    LocalSplitProxy::new(
                                                        FlowScope {
                                                            network_id: cur_net,
                                                            peer_id: exit_peer,
                                                            generation: cur_epoch,
                                                        },
                                                        local_ip,
                                                        256,
                                                        mesh_budget.clone(),
                                                        now,
                                                    )
                                                });
                                                if proxy.tuples.contains(&(src_sa, dst_sa))
                                                    || is_first_syn
                                                {
                                                    proxy.ingress.set_active_scope(FlowScope {
                                                        network_id: cur_net,
                                                        peer_id: exit_peer,
                                                        generation: cur_epoch,
                                                    });
                                                    let _ = proxy.ingress.ingest(
                                                        &IpPacket {
                                                            flow_id: meta.flow_id,
                                                            class: meta.class,
                                                            payload: pkt.clone(),
                                                        },
                                                        now,
                                                    );
                                                }
                                            } else if let Some((_, _, payload)) = udp_parsed
                                                && let Some(fid) = client_exit_udp.get_or_alloc(
                                                    exit_peer,
                                                    src_sa.port(),
                                                    dst_sa,
                                                    now,
                                                )
                                            {
                                                let max_dgram =
                                                    sess.max_datagram_size().unwrap_or(1200);
                                                let seq =
                                                    frag_seq_by_peer.entry(exit_peer).or_insert(1);
                                                let dgrams =
                                                    crate::exit_nat::encode_exit_udp_datagrams(
                                                        fid, dst_sa, payload, max_dgram, seq,
                                                    );
                                                for dgram in dgrams {
                                                    let _ = sess.try_send_datagram(dgram);
                                                }
                                            }
                                        } else {
                                            #[cfg(windows)]
                                            if app_rt.policy.mode
                                                == ara_platform::app_routing::AppRouteMode::PreferExit
                                            {
                                                send_via_bypass = true;
                                            }
                                        }
                                    }
                                    #[cfg(windows)]
                                    if send_via_bypass {
                                        if proto == 6 {
                                            let proxy = bypass_proxy_tcp.get_or_insert_with(|| {
                                                LocalSplitProxy::new(
                                                    FlowScope {
                                                        network_id: cur_net,
                                                        peer_id: PeerId([0u8; 32]),
                                                        generation: cur_epoch,
                                                    },
                                                    local_ip,
                                                    SPLIT_MAX_GLOBAL_FLOWS,
                                                    mesh_budget.clone(),
                                                    now,
                                                )
                                            });
                                            if proxy.tuples.contains(&(src_sa, dst_sa))
                                                || is_first_syn
                                            {
                                                proxy.ingress.set_active_scope(FlowScope {
                                                    network_id: cur_net,
                                                    peer_id: PeerId([0u8; 32]),
                                                    generation: cur_epoch,
                                                });
                                                let _ = proxy.ingress.ingest(
                                                    &IpPacket {
                                                        flow_id: meta.flow_id,
                                                        class: meta.class,
                                                        payload: pkt.clone(),
                                                    },
                                                    now,
                                                );
                                            }
                                        } else if let Some((_, _, payload)) = udp_parsed {
                                            bp.send_udp(
                                                src_sa.port(),
                                                dst_sa,
                                                payload,
                                                bridge_weak.clone(),
                                            );
                                        }
                                    }
                                }
                                continue;
                            };
                            if denied_set.contains(&target_peer) {
                                continue;
                            }

                            // C. ProductionTcpSplitIngress: intercept new SYNs (when split enabled) & active split tuples.
                            let mut consumed_by_split = false;
                            if let Some((src_sa, dst_sa, is_first_syn)) = meta.tcp_tuple {
                                let split_scope = FlowScope {
                                    network_id: cur_net,
                                    peer_id: target_peer,
                                    generation: cur_epoch,
                                };
                                let is_active_split = split_tuples.contains(&(src_sa, dst_sa));
                                let has_managed = is_active_split
                                    || ingress.has_managed_tuple(split_scope, src_sa, dst_sa);
                                if has_managed || (split_enabled && is_first_syn) {
                                    ingress.set_active_scope(split_scope);
                                    let ip_pkt = IpPacket {
                                        flow_id: meta.flow_id,
                                        class: meta.class,
                                        payload: pkt.clone(),
                                    };
                                    match ingress.ingest(&ip_pkt, now) {
                                        TcpDisposition::Consumed => {
                                            split_tx_bytes =
                                                split_tx_bytes.saturating_add(raw.len());
                                            split_tx_packets = split_tx_packets.saturating_add(1);
                                            consumed_by_split = true;
                                        }
                                        TcpDisposition::Bypass => {}
                                        TcpDisposition::Rejected(_) => {
                                            note_drop("split_rejected", raw.len(), None);
                                            dropped_in_loop = dropped_in_loop.saturating_add(1);
                                            consumed_by_split = true;
                                        }
                                    }
                                }
                            }
                            if consumed_by_split {
                                continue;
                            }

                            let effective_class = p1_flow_gate.classify(
                                target_peer,
                                meta.flow_id,
                                raw.len(),
                                meta.is_tcp_ctrl,
                                meta.class,
                                now,
                            );
                            if should_early_drop_bulk_tcp(
                                meta.tcp_tuple.is_some(),
                                effective_class,
                                drr.pending_count(target_peer, TrafficClass::Bulk),
                                drr.oldest_enqueued_at(target_peer, TrafficClass::Bulk),
                                bulk_aqm_last_drop
                                    .get(&(target_peer, meta.flow_id))
                                    .copied(),
                                now,
                            ) {
                                bulk_aqm_last_drop.insert((target_peer, meta.flow_id), now);
                                note_drop("bulk_aqm_early", raw.len(), None);
                                dropped_in_loop = dropped_in_loop.saturating_add(1);
                                continue;
                            }

                            // A. PeerDrrScheduler: enqueue non-split packets stamped at TUN rx_at.
                            let dseq = drr_seq_by_peer.entry(target_peer).or_insert(0);
                            *dseq = dseq.wrapping_add(1).max(1);
                            let item = ScheduledItem {
                                flow_id: meta.flow_id,
                                class: effective_class,
                                wire_bytes: raw.len(),
                                enqueued_at: rx_at,
                                sequence: *dseq,
                            };
                            match drr.enqueue(target_peer, item) {
                                Ok(()) => {
                                    drr_payloads.insert(
                                        (target_peer, item.sequence),
                                        (rx_at, effective_class, pkt),
                                    );
                                }
                                Err(_) => {
                                    note_drop("drr_queue_full", raw.len(), None);
                                    dropped_in_loop = dropped_in_loop.saturating_add(1);
                                }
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
                        if !denied_set.contains(&open.scope.peer_id)
                            && let Some(sess) = sess
                        {
                            let (up_tx, up_rx) = mpsc::channel(16);
                            split_tuples.insert(tuple);
                            split_flows.insert(
                                flow_id,
                                SplitFlowState {
                                    peer_id: open.scope.peer_id,
                                    tuple,
                                    up_tx: Some(up_tx),
                                    pending_down: VecDeque::new(),
                                    remote_eof: false,
                                    remote_eof_applied: false,
                                    open_accepted: false,
                                    closed_wait_since: None,
                                },
                            );
                            spawn_split_flow_task(sess, open.header, up_rx, split_evt_tx.clone());
                        } else {
                            ingress.notify_open_result(
                                flow_id,
                                SplitOpenReply::Err(if denied_set.contains(&open.scope.peer_id) {
                                    ErrorCode::Forbidden
                                } else {
                                    ErrorCode::NotFound
                                }),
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
                            if ingress.is_flow_closed(flow_id) {
                                dead_split_flows.push(flow_id);
                            } else {
                                let since = *st.closed_wait_since.get_or_insert(now);
                                if now.saturating_duration_since(since) >= Duration::from_secs(10) {
                                    ingress.abort_flow(flow_id, ErrorCode::Expired, now);
                                    dead_split_flows.push(flow_id);
                                }
                            }
                        }
                    }
                    for fid in dead_split_flows {
                        if let Some(st) = split_flows.remove(&fid) {
                            split_tuples.remove(&st.tuple);
                        }
                    }

                    // Inject smoltcp split replies (SYN-ACK / ACK / payload / FIN / RST) back to local TUN.
                    let mut split_rx_bytes = 0usize;
                    let mut split_rx_packets = 0u64;
                    let mut split_rx_tun_drops = 0u64;
                    if let Some(b) = bridge_weak.upgrade() {
                        let vip_snapshot = vip_to_peer
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .clone();
                        let mut by_src: HashMap<IpAddr, Vec<ara_proto::PacketBuffer>> =
                            HashMap::new();
                        while let Some(reply_pkt) = ingress.poll(now) {
                            if let Some((src_ip, _)) = parse_ip_endpoints(&reply_pkt.payload) {
                                let valid_peer_src = vip_snapshot
                                    .get(&src_ip)
                                    .is_some_and(|p| !denied_set.contains(p));
                                if valid_peer_src {
                                    by_src.entry(src_ip).or_default().push(reply_pkt.payload);
                                }
                            }
                        }
                        for (src_ip, pkts) in by_src {
                            let outcome = b.write_batch_from_peer(src_ip, &pkts);
                            split_rx_packets =
                                split_rx_packets.saturating_add(outcome.written_packets);
                            split_rx_bytes = split_rx_bytes.saturating_add(outcome.written_bytes);
                            split_rx_tun_drops =
                                split_rx_tun_drops.saturating_add(outcome.dropped_packets);
                        }
                        {
                            if let Some(proxy) = exit_proxy.as_mut() {
                                proxy.drain_events(now);
                                while let Some(open) = proxy.ingress.pop_pending_open() {
                                    let flow_id = open.header.flow_id;
                                    let tuple = split_header_tuple(&open.header);
                                    let sess = sessions
                                        .lock()
                                        .unwrap_or_else(|e| e.into_inner())
                                        .get(&open.scope.peer_id)
                                        .filter(|e| !e.session.is_closed())
                                        .map(|e| e.session.clone());
                                    if !denied_set.contains(&open.scope.peer_id)
                                        && let Some(sess) = sess
                                    {
                                        let (up_tx, up_rx) = mpsc::channel(16);
                                        proxy.tuples.insert(tuple);
                                        proxy.flows.insert(
                                            flow_id,
                                            SplitFlowState {
                                                peer_id: open.scope.peer_id,
                                                tuple,
                                                up_tx: Some(up_tx),
                                                pending_down: VecDeque::new(),
                                                remote_eof: false,
                                                remote_eof_applied: false,
                                                open_accepted: false,
                                                closed_wait_since: None,
                                            },
                                        );
                                        spawn_split_flow_task(
                                            sess,
                                            open.header,
                                            up_rx,
                                            proxy.evt_tx.clone(),
                                        );
                                    } else {
                                        proxy.ingress.notify_open_result(
                                            flow_id,
                                            SplitOpenReply::Err(ErrorCode::NotFound),
                                            now,
                                        );
                                    }
                                }
                                proxy.pump_and_inject(&mut split_read_buf, &b, now);
                            }
                            #[cfg(windows)]
                            if let Some(proxy) = bypass_proxy_tcp.as_mut() {
                                proxy.drain_events(now);
                                if let Some(bp) = app_rt.bypass_proxy.as_ref() {
                                    while let Some(open) = proxy.ingress.pop_pending_open() {
                                        let flow_id = open.header.flow_id;
                                        let tuple = split_header_tuple(&open.header);
                                        let (up_tx, up_rx) = mpsc::channel(16);
                                        proxy.tuples.insert(tuple);
                                        proxy.flows.insert(
                                            flow_id,
                                            SplitFlowState {
                                                peer_id: open.scope.peer_id,
                                                tuple,
                                                up_tx: Some(up_tx),
                                                pending_down: VecDeque::new(),
                                                remote_eof: false,
                                                remote_eof_applied: false,
                                                open_accepted: false,
                                                closed_wait_since: None,
                                            },
                                        );
                                        bp.spawn_tcp_bypass(
                                            tuple.1,
                                            flow_id,
                                            up_rx,
                                            proxy.evt_tx.clone(),
                                        );
                                    }
                                }
                                proxy.pump_and_inject(&mut split_read_buf, &b, now);
                            }
                        }
                    } else {
                        break;
                    }

                    // Snapshot live primary & standby handles once per DRR round (no per-packet locks).
                    let primary_map: HashMap<PeerId, (Arc<BoundQuinnSession>, PathKind, u64)> = {
                        let guard = sessions.lock().unwrap_or_else(|e| e.into_inner());
                        guard
                            .iter()
                            .filter(|(_, e)| !e.session.is_closed())
                            .map(|(&pid, e)| (pid, (e.session.clone(), e.path_kind, e.path_id)))
                            .collect()
                    };
                    let standby_map: HashMap<PeerId, (Arc<BoundQuinnSession>, u64, PathKind)> = {
                        let guard = standby_sessions.lock().unwrap_or_else(|e| e.into_inner());
                        guard
                            .iter()
                            .filter(|(_, e)| !e.session.is_closed())
                            .map(|(&pid, e)| (pid, (e.session.clone(), e.path_id, e.path_kind)))
                            .collect()
                    };
                    let mut round_app_tx_bytes = split_tx_bytes;
                    let mut round_app_tx_packets = split_tx_packets;
                    let mut round_encap_bytes = 0usize;
                    let mut round_dup_bytes = 0usize;
                    let mut round_frag_bytes = 0usize;
                    let mut round_undelivered = dropped_in_loop;
                    let mut round_red_sent = 0u64;
                    let planned_unix_ns = unix_now_nanos();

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
                            let Some((sess, primary_kind, primary_path_id)) =
                                primary_map.get(&target_peer)
                            else {
                                drr_payloads.remove(&(target_peer, item.sequence));
                                return SendAttemptOutcome::Failed;
                            };
                            let Some(max_dgram) = sess.max_datagram_size() else {
                                note_drop("unsupported", raw.len(), None);
                                round_undelivered = round_undelivered.saturating_add(1);
                                drr_payloads.remove(&(target_peer, item.sequence));
                                return SendAttemptOutcome::Failed;
                            };

                            // B. RedundancyController + charge-after-commit RedundancyBudgetGate.
                            if item.class == TrafficClass::Realtime
                                && raw.len() <= REDUNDANCY_MAX_PAYLOAD_BYTES
                                && red_goal != RedundancyGoal::Disabled
                                && let Some((standby_sess, s_path_id, s_kind)) = standby_map
                                    .get(&target_peer)
                                    .filter(|(_, _, sk)| *sk != *primary_kind)
                            {
                                let ctrl = red_controllers
                                    .entry(target_peer)
                                    .or_insert_with(|| RedundancyController::new(red_goal));
                                let wire_bytes = TUN_REDUNDANT_HDR_LEN + raw.len();
                                let backup_fits = standby_sess
                                    .max_datagram_size()
                                    .is_some_and(|m| m >= wire_bytes);
                                if ctrl.is_copy_allowed() && max_dgram >= wire_bytes && backup_fits {
                                    let backup_prop = min_rtt_by_path
                                        .get_mut(&(target_peer, *s_path_id))
                                        .map(|m| m.observe(standby_sess.rtt(), now) / 2)
                                        .or_else(|| Some(standby_sess.rtt() / 2));
                                    // Never fabricate verified clocks from RTT; AutoFinalDelivery only
                                    // checks Arrived/Missed delivery without claiming on-time bounds.
                                    let clock_opt = match ctrl.goal() {
                                        RedundancyGoal::AutoFinalDelivery => Some(ClockMapping {
                                            epoch: REDUNDANCY_CLOCK_EPOCH,
                                            valid_from: now,
                                            valid_until: now + Duration::from_secs(5),
                                            max_error: Duration::ZERO,
                                            verified: false,
                                        }),
                                        RedundancyGoal::LowLatencyOnTime
                                        | RedundancyGoal::Disabled => None,
                                    };
                                    let req = CopyRequest {
                                        peer_id: target_peer,
                                        flow_id: item.flow_id,
                                        class: TrafficClass::Realtime,
                                        payload_len: raw.len(),
                                        wire_bytes,
                                        primary_committed: true,
                                        backup_mtu_fits: backup_fits,
                                        goal: ctrl.goal(),
                                        shared_fate: *s_kind == *primary_kind,
                                        independent_loss_confirmed: last_independent_loss
                                            .contains_key(&(target_peer, *primary_path_id, *s_path_id)),
                                        backup_prop_lower: backup_prop,
                                        clock: clock_opt,
                                        now,
                                    };
                                    if red_budget.check_admit(req).is_ok() {
                                        if sess.datagram_send_buffer_space() < wire_bytes {
                                            return SendAttemptOutcome::Yield;
                                        }
                                        let sent_seq = next_redundant_flow_seq(
                                            &mut red_seq_by_flow,
                                            target_peer,
                                            item.flow_id,
                                            now,
                                        );
                                        if let Ok(frame) = encode_tun_redundant_datagram(
                                            item.flow_id,
                                            sent_seq,
                                            &raw,
                                            max_dgram,
                                        ) {
                                            match sess.try_send_datagram(frame.clone()) {
                                                Ok(()) => {
                                                    let mut dup_wire = 0usize;
                                                    if standby_sess.try_send_datagram(frame).is_err() {
                                                        ctrl.trip_breaker(ara_core::redundancy::BreakerReason::RelayOverload);
                                                        breaker_flag.store(true, Ordering::Release);
                                                    } else {
                                                        dup_wire = wire_bytes;
                                                        round_red_sent =
                                                            round_red_sent.saturating_add(1);
                                                        red_sent_peers_in_window
                                                            .insert(target_peer);
                                                        red_budget.commit_admitted(
                                                            target_peer,
                                                            item.flow_id,
                                                            wire_bytes,
                                                            now,
                                                        );
                                                        if let Some(clk) = clock_opt
                                                            && ctrl
                                                                .record_sent_pair(
                                                                    item.flow_id,
                                                                    sent_seq,
                                                                    PathId(*primary_path_id),
                                                                    PathId(*s_path_id),
                                                                    now,
                                                                    planned_unix_ns,
                                                                    Duration::from_secs(2),
                                                                    clk,
                                                                )
                                                                .is_ok()
                                                        {
                                                            let q = pending_verify
                                                                .entry((target_peer, item.flow_id))
                                                                .or_default();
                                                            if q.len() < MAX_FEEDBACK_BATCH * 4 {
                                                                q.push_back((
                                                                    now,
                                                                    sent_seq,
                                                                    VerifyEntry {
                                                                        primary: PathId(
                                                                            *primary_path_id,
                                                                        ),
                                                                        backup: PathId(*s_path_id),
                                                                        planned_ns: planned_unix_ns,
                                                                    },
                                                                ));
                                                            }
                                                        }
                                                    }
                                                    round_app_tx_bytes =
                                                        round_app_tx_bytes.saturating_add(raw.len());
                                                    round_app_tx_packets =
                                                        round_app_tx_packets.saturating_add(1);
                                                    round_encap_bytes = round_encap_bytes
                                                        .saturating_add(TUN_REDUNDANT_HDR_LEN);
                                                    round_dup_bytes =
                                                        round_dup_bytes.saturating_add(dup_wire);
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
                                                    note_drop(reason, raw.len(), Some(max_dgram));
                                                    round_undelivered =
                                                        round_undelivered.saturating_add(1);
                                                    drr_payloads
                                                        .remove(&(target_peer, item.sequence));
                                                    return SendAttemptOutcome::Failed;
                                                }
                                            }
                                        }
                                    }
                                }
                            }

                            // Bounded single-path P1 duplication in LowLatency when primary loss >=3%.
                            if cur_mode == Mode::LowLatency
                                && cur_policy.redundancy
                                && item.class == TrafficClass::Realtime
                                && raw.len() <= REDUNDANCY_MAX_PAYLOAD_BYTES
                                && !standby_map.contains_key(&target_peer)
                            {
                                let loss_pct = recent_loss_pct_by_peer
                                    .get(&target_peer)
                                    .copied()
                                    .unwrap_or(0);
                                let wire_bytes = TUN_REDUNDANT_HDR_LEN + raw.len();
                                if max_dgram >= wire_bytes
                                    && single_path_p1_gate.check_allow(
                                        target_peer,
                                        loss_pct,
                                        raw.len(),
                                        wire_bytes,
                                        now,
                                    )
                                {
                                    if sess.datagram_send_buffer_space() < wire_bytes {
                                        return SendAttemptOutcome::Yield;
                                    }
                                    let sent_seq = next_redundant_flow_seq(
                                        &mut red_seq_by_flow,
                                        target_peer,
                                        item.flow_id,
                                        now,
                                    );
                                    if let Ok(frame) = encode_tun_redundant_datagram(
                                        item.flow_id,
                                        sent_seq,
                                        &raw,
                                        max_dgram,
                                    ) {
                                        match sess.try_send_datagram(frame.clone()) {
                                            Ok(()) => {
                                                let second_ok =
                                                    sess.try_send_datagram(frame).is_ok();
                                                let dup_wire = if second_ok {
                                                    single_path_p1_gate.record_sent(
                                                        target_peer,
                                                        wire_bytes,
                                                        now,
                                                    );
                                                    round_red_sent =
                                                        round_red_sent.saturating_add(1);
                                                    wire_bytes
                                                } else {
                                                    0
                                                };
                                                round_app_tx_bytes =
                                                    round_app_tx_bytes.saturating_add(raw.len());
                                                round_app_tx_packets =
                                                    round_app_tx_packets.saturating_add(1);
                                                round_encap_bytes = round_encap_bytes
                                                    .saturating_add(TUN_REDUNDANT_HDR_LEN);
                                                round_dup_bytes =
                                                    round_dup_bytes.saturating_add(dup_wire);
                                                drr_payloads.remove(&(target_peer, item.sequence));
                                                return SendAttemptOutcome::Sent {
                                                    actual_bytes: wire_bytes + dup_wire,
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
                                                note_drop(reason, raw.len(), Some(max_dgram));
                                                round_undelivered =
                                                    round_undelivered.saturating_add(1);
                                                drr_payloads.remove(&(target_peer, item.sequence));
                                                return SendAttemptOutcome::Failed;
                                            }
                                        }
                                    }
                                }
                            }

                            // Reused BytesMut slab fast path for unfragmented TUN_FRAME_RAW packets.
                            if 1usize.saturating_add(raw.len()) <= max_dgram {
                                let total_bytes = 1 + raw.len();
                                if !quinn_queue_allows(
                                    item.class,
                                    sess.datagram_send_buffer_space(),
                                    total_bytes,
                                ) {
                                    return SendAttemptOutcome::Yield;
                                }
                                tx_slab.reserve(total_bytes);
                                tx_slab.put_u8(TUN_FRAME_RAW);
                                tx_slab.extend_from_slice(&raw);
                                let frame = tx_slab.split().freeze();
                                if let Err(err) = sess.try_send_datagram(frame) {
                                    if err == ErrorCode::Busy {
                                        return SendAttemptOutcome::Yield;
                                    }
                                    let reason = match err {
                                        ErrorCode::InvalidLength => "oversized",
                                        _ => "unsupported",
                                    };
                                    note_drop(reason, raw.len(), Some(max_dgram));
                                    round_undelivered = round_undelivered.saturating_add(1);
                                    drr_payloads.remove(&(target_peer, item.sequence));
                                    return SendAttemptOutcome::Failed;
                                }
                                drr_payloads.remove(&(target_peer, item.sequence));
                                round_app_tx_bytes = round_app_tx_bytes.saturating_add(raw.len());
                                round_app_tx_packets = round_app_tx_packets.saturating_add(1);
                                round_encap_bytes = round_encap_bytes.saturating_add(1);
                                return SendAttemptOutcome::Sent {
                                    actual_bytes: total_bytes,
                                };
                            }

                            let seq = frag_seq_by_peer.entry(target_peer).or_insert(0);
                            let Ok(frames) = encode_tun_datagrams(&raw, max_dgram, seq) else {
                                note_drop("oversized", raw.len(), Some(max_dgram));
                                round_undelivered = round_undelivered.saturating_add(1);
                                drr_payloads.remove(&(target_peer, item.sequence));
                                return SendAttemptOutcome::Failed;
                            };
                            let total_bytes: usize = frames.iter().map(Bytes::len).sum();
                            if !quinn_queue_allows(
                                item.class,
                                sess.datagram_send_buffer_space(),
                                total_bytes,
                            ) {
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
                                    round_undelivered = round_undelivered.saturating_add(1);
                                    drr_payloads.remove(&(target_peer, item.sequence));
                                    return SendAttemptOutcome::Failed;
                                }
                                sent_any = true;
                            }
                            drr_payloads.remove(&(target_peer, item.sequence));
                            round_app_tx_bytes = round_app_tx_bytes.saturating_add(raw.len());
                            round_app_tx_packets = round_app_tx_packets.saturating_add(1);
                            let encap = total_bytes.saturating_sub(raw.len());
                            round_encap_bytes = round_encap_bytes.saturating_add(encap.min(1));
                            if total_bytes > raw.len().saturating_add(1) {
                                round_frag_bytes = round_frag_bytes
                                    .saturating_add(total_bytes - raw.len() - 1);
                            }
                            SendAttemptOutcome::Sent {
                                actual_bytes: total_bytes,
                            }
                        },
                    );
                    if round_red_sent > 0 {
                        metrics::counter!("ara_tun_tx_redundant_sent_total")
                            .increment(round_red_sent);
                    }
                    if round.p1_expired > 0 {
                        metrics::counter!("ara_tun_tx_p1_expired_total")
                            .increment(round.p1_expired as u64);
                        drr_payloads.retain(|_, (enq, class, _)| {
                            !(*class == TrafficClass::Realtime
                                && now.saturating_duration_since(*enq) >= P1_MAX_LOCAL_DWELL)
                        });
                    }
                    if round_app_tx_packets > 0
                        || round_app_tx_bytes > 0
                        || round_encap_bytes > 0
                        || round_dup_bytes > 0
                        || round_frag_bytes > 0
                        || round_undelivered > 0
                        || split_rx_packets > 0
                        || split_rx_bytes > 0
                        || split_rx_tun_drops > 0
                        || round.p1_expired > 0
                    {
                        let mut m = metrics_tun.lock().unwrap_or_else(|e| e.into_inner());
                        if round_app_tx_packets > 0
                            || round_app_tx_bytes > 0
                            || round_encap_bytes > 0
                        {
                            m.record_app_tx_packets(
                                round_app_tx_packets,
                                round_app_tx_bytes,
                                round_encap_bytes,
                            );
                        }
                        if round_dup_bytes > 0 {
                            m.record_redundancy_tx(round_dup_bytes);
                        }
                        if round_frag_bytes > 0 {
                            m.record_fragment_overhead(round_frag_bytes);
                        }
                        if round_undelivered > 0 {
                            m.record_tx_local_drops(round_undelivered);
                        }
                        if split_rx_packets > 0 || split_rx_bytes > 0 {
                            m.record_app_rx_packets(split_rx_packets, split_rx_bytes);
                        }
                        if split_rx_tun_drops > 0 {
                            m.record_rx_tun_write_drops(split_rx_tun_drops);
                        }
                        if round.p1_expired > 0 {
                            m.record_expired_drops(round.p1_expired as u64);
                        }
                    }
                    if round.bytes_sent > 0 && !drr_payloads.is_empty() {
                        pending_yield_repump = true;
                    }
                }
                #[cfg(not(windows))]
                let _ = &peer_exit_capable;
                let still_current = {
                    let mut g = tun_bridge_exit.lock().unwrap_or_else(|e| e.into_inner());
                    if g.as_ref()
                        .is_some_and(|(_, b)| std::ptr::eq(Arc::as_ptr(b), bridge_weak.as_ptr()))
                    {
                        // Rejoining the same room can reuse the bridge across room epochs.
                        #[cfg(windows)]
                        interrupted_epoch.store(
                            room_epoch.max(active_epoch.load(Ordering::Acquire)),
                            Ordering::Release,
                        );
                        g.take()
                    } else {
                        None
                    }
                };
                if let Some((_, dropped_bridge)) = still_current {
                    // Tear down routes synchronously outside the lock even if another thread holds an Arc.
                    dropped_bridge.teardown_routes();
                    drop(dropped_bridge);
                    udp_socket_exit.set_physical_uplink(None);
                    control_bind_if_exit.store(0, Ordering::Release);
                    {
                        let mut st = tun_status_exit.lock().unwrap_or_else(|e| e.into_inner());
                        st.active = false;
                        st.detail = "TUN 读取已中断，已自动撤销路由并回退用户态".to_owned();
                    }
                    app_route_rt_tx_exit.send_replace(Arc::new(ActiveAppRouteRuntime::default()));
                }
                breaker_flag.store(false, Ordering::Release);
            });
        } else {
            self.clear_tun_bridge();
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
            .filter_map(|(_, _, _, s)| s.upgrade())
            .filter(|s| !s.is_closed())
            .count()
    }

    // Only the transfer or incoming router owns a QB. Dropping the sender closes that connection.
    fn track_file_session(
        &self,
        ctx: &ActiveRoomMeshContext,
        bound: BoundQuinnSession,
        is_outgoing: bool,
    ) -> Result<Arc<BoundQuinnSession>, ErrorCode> {
        let mut sessions = self.file_sessions.lock().unwrap_or_else(|e| e.into_inner());
        sessions.retain(|(_, _, _, s)| s.upgrade().is_some_and(|s| !s.is_closed()));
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
        sessions.push((
            ctx.epoch,
            self.alloc_conn_gen(),
            is_outgoing,
            Arc::downgrade(&session),
        ));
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
        {
            let mut sessions = self.file_sessions.lock().unwrap_or_else(|e| e.into_inner());
            sessions.retain(|(_, _, _, s)| s.upgrade().is_some_and(|s| !s.is_closed()));
            let primary_addr = primary.remote_address();
            if let Some(reused) = sessions
                .iter()
                .filter(|(epoch, _, is_outgoing, _)| *epoch == ctx.epoch && *is_outgoing)
                .filter_map(|(_, _, _, weak)| weak.upgrade())
                .find(|s| {
                    !s.is_closed()
                        && s.peer().peer_id() == peer
                        && s.alpn().as_deref() == Some(ALPN_FILE)
                        && s.remote_address() == primary_addr
                })
            {
                return Ok(reused);
            }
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
            self.track_file_session(ctx, bound, true)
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
        #[cfg(windows)]
        self.interrupted_tun_epoch.store(0, Ordering::Release);
        self.udp_socket.clear_routes();
    }

    pub fn set_lan_discovery_enabled(&self, enabled: bool) {
        self.lan_discovery_enabled.store(enabled, Ordering::Release);
    }

    pub fn set_lan_discovery_config(&self, cfg: crate::lan_discovery::LanDiscoveryConfig) {
        let sanitized = crate::lan_discovery::LanDiscoveryConfig {
            extra_udp_ports: crate::lan_discovery::sanitize_extra_ports(&cfg.extra_udp_ports),
            allow_mdns: cfg.allow_mdns,
        };
        *self
            .lan_discovery_config
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = sanitized;
    }

    pub fn lan_discovery_config(&self) -> crate::lan_discovery::LanDiscoveryConfig {
        self.lan_discovery_config
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub fn set_exit_config(&self, cfg: crate::exit_nat::ExitConfig) {
        let sanitized = crate::exit_nat::ExitConfig {
            allow_exit: cfg.allow_exit,
            allow_local_ports: crate::exit_nat::ExitConfig::sanitize_local_ports(
                &cfg.allow_local_ports,
            ),
        };
        if !sanitized.allow_exit {
            self.exit_udp_nat.clear();
        }
        let cap_frame =
            Bytes::copy_from_slice(&[TUN_FRAME_PEER_CAPS, u8::from(sanitized.allow_exit)]);
        *self.exit_config.lock().unwrap_or_else(|e| e.into_inner()) = sanitized;
        let mut live: Vec<Arc<BoundQuinnSession>> = self
            .sessions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .filter(|e| !e.session.is_closed())
            .map(|e| e.session.clone())
            .collect();
        live.extend(
            self.standby_sessions
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .values()
                .filter(|e| !e.session.is_closed())
                .map(|e| e.session.clone()),
        );
        for sess in live {
            let _ = sess.try_send_datagram(cap_frame.clone());
        }
    }

    pub fn peer_exit_capable(&self) -> HashSet<PeerId> {
        self.peer_exit_capable
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .keys()
            .copied()
            .collect()
    }

    pub fn exit_config(&self) -> crate::exit_nat::ExitConfig {
        self.exit_config
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub fn app_route_policy(&self) -> crate::windows_bypass::AppRoutePolicyConfig {
        self.app_route_policy
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    fn collect_underlay_bypass_ips(&self) -> Vec<IpAddr> {
        let mut out = Vec::new();
        if let Some(ctrl) = self.resolved_control_addr() {
            out.push(ctrl.ip());
        }
        if let Some(relay) = *self.relay_addr.lock().unwrap_or_else(|e| e.into_inner()) {
            out.push(relay.ip());
        }
        if let Some(bridge) = *self
            .tcp_bridge_addr
            .lock()
            .unwrap_or_else(|e| e.into_inner())
        {
            out.push(bridge.ip());
        }
        for entry in self
            .sessions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values()
        {
            if entry.path_kind == PathKind::Direct {
                out.push(crate::relay_socket::unmap_rx_addr(entry.session.remote_address()).ip());
            }
        }
        out
    }

    fn publish_app_route_runtime(
        &self,
        policy: crate::windows_bypass::AppRoutePolicyConfig,
        active: bool,
        phys_uplink: Option<(u32, Ipv4Addr)>,
    ) {
        #[cfg(windows)]
        let phys_if = if active {
            phys_uplink.map(|(if_index, _)| if_index)
        } else {
            None
        };
        #[cfg(windows)]
        {
            self.udp_socket.set_physical_uplink(phys_if);
            self.control_bind_if
                .store(phys_if.unwrap_or(0), Ordering::Release);
        }
        #[cfg(windows)]
        let (pid_resolver, bypass_proxy) = if active
            && matches!(
                policy.mode,
                ara_platform::app_routing::AppRouteMode::PreferExit
                    | ara_platform::app_routing::AppRouteMode::StrictExit
            )
            && let Some((if_index, local_v4)) = phys_uplink
        {
            (
                Some(Arc::new(
                    ara_platform::app_routing::windows_pid::WindowsPidResolver::new(
                        policy.normalized_entries(),
                    ),
                )),
                Some(Arc::new(crate::windows_bypass::DirectBypassProxy::new(
                    if_index, local_v4,
                ))),
            )
        } else {
            (None, None)
        };
        #[cfg(not(windows))]
        let _ = phys_uplink;
        let rt = ActiveAppRouteRuntime {
            policy,
            active,
            #[cfg(windows)]
            pid_resolver,
            #[cfg(windows)]
            bypass_proxy,
        };
        self.app_route_runtime_tx.send_replace(Arc::new(rt));
    }

    fn commit_app_route_outcome(&self, outcome: &crate::peer_tun::AppRouteApplyOutcome) {
        match &outcome.os_active {
            Some((effective_policy, phys_if)) => {
                *self
                    .app_route_policy
                    .lock()
                    .unwrap_or_else(|e| e.into_inner()) = effective_policy.clone();
                self.publish_app_route_runtime(effective_policy.clone(), true, *phys_if);
            }
            None => {
                let off = crate::windows_bypass::AppRoutePolicyConfig::default();
                *self
                    .app_route_policy
                    .lock()
                    .unwrap_or_else(|e| e.into_inner()) = off.clone();
                self.publish_app_route_runtime(off, false, None);
            }
        }
    }

    pub fn apply_app_route_policy(
        &self,
        policy: crate::windows_bypass::AppRoutePolicyConfig,
    ) -> Result<crate::peer_tun::AppRouteSummary, ErrorCode> {
        let _guard = self.app_route_lock.lock().unwrap_or_else(|e| e.into_inner());
        let bypass_ips = self.collect_underlay_bypass_ips();
        let bridge = self
            .tun_bridge
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .map(|(_, b)| b.clone())
            .ok_or(ErrorCode::NotFound)?;
        let outcome = bridge.apply_app_route_policy(&policy, &bypass_ips);
        self.commit_app_route_outcome(&outcome);
        Ok(outcome.summary)
    }

    pub fn lan_discovery_flag(&self) -> Arc<AtomicBool> {
        self.lan_discovery_enabled.clone()
    }

    fn close_sessions(&self, reason: ErrorCode) {
        self.lan_discovery_enabled.store(false, Ordering::Release);
        self.exit_udp_nat.clear();
        self.client_exit_udp.clear();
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
                .filter_map(|(_, _, _, session)| session.upgrade()),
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
                .map(|(_, _, _, sess, _)| sess),
        );
        self.dedup_windows
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
        self.arrival_logs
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
        self.soft_switch_evals
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
        *self
            .last_soft_switch_tick
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = None;
        self.last_soft_switch_stats
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
        self.set_reflexive_addr(None);
        self.relay_lease_until.store(0, Ordering::Release);
        self.clear_tun_bridge();
        self.peer_exit_capable
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
        self.peer_vips
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
        self.vip_to_peer
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
        metrics::gauge!("ara_mesh_sessions_active").set(0.0);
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
        let new_conn_gen = self.alloc_conn_gen();
        let (role_tx, role_rx) = watch::channel(false);
        enum InsertOutcome {
            Accepted {
                is_primary: bool,
                replaced: Option<(u64, u64, Arc<BoundQuinnSession>)>,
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
                metrics::counter!("ara_mesh_sessions_rejected_busy_total").increment(1);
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
                                        conn_gen: new_conn_gen,
                                        room_epoch,
                                        path_id,
                                        path_kind,
                                        quality_promoted: false,
                                        session: new_session.clone(),
                                        last_rtt_ms: None,
                                        jitter_ms: 0,
                                        role_tx: role_tx.clone(),
                                    },
                                )
                                .map(|p| (p.room_epoch, p.conn_gen, p.session));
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
                    if existing.quality_promoted && !self.force_relay() && !self.force_tcp_relay() {
                        // Keep soft-demoted higher-priority path (e.g. Direct) in standby until quality proves recovery.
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
                                        conn_gen: new_conn_gen,
                                        room_epoch,
                                        path_id,
                                        path_kind,
                                        quality_promoted: false,
                                        session: new_session.clone(),
                                        last_rtt_ms: None,
                                        jitter_ms: 0,
                                        role_tx: role_tx.clone(),
                                    },
                                )
                                .map(|p| (p.room_epoch, p.conn_gen, p.session));
                            InsertOutcome::Accepted {
                                is_primary: false,
                                replaced: prev,
                            }
                        } else {
                            InsertOutcome::Rejected(new_session.clone(), ErrorCode::Busy)
                        }
                    } else {
                        let prev_primary = guard.insert(
                            peer_id,
                            ActiveMeshSession {
                                conn_gen: new_conn_gen,
                                room_epoch,
                                path_id,
                                path_kind,
                                quality_promoted: false,
                                session: new_session.clone(),
                                last_rtt_ms: None,
                                jitter_ms: 0,
                                role_tx: role_tx.clone(),
                            },
                        );
                        let displaced = match prev_primary {
                            Some(old)
                                if old.room_epoch == room_epoch
                                    && !old.session.is_closed()
                                    && old.path_kind != path_kind =>
                            {
                                // Preserve the displaced lower-priority session (e.g. UdpRelay) as a live standby path.
                                let _ = old.role_tx.send_replace(false);
                                standby
                                    .insert(peer_id, old)
                                    .map(|p| (p.room_epoch, p.conn_gen, p.session))
                            }
                            Some(old) => Some((old.room_epoch, old.conn_gen, old.session)),
                            None => None,
                        };
                        InsertOutcome::Accepted {
                            is_primary: true,
                            replaced: displaced,
                        }
                    }
                } else if prefer_new(existing) {
                    let prev = guard
                        .insert(
                            peer_id,
                            ActiveMeshSession {
                                conn_gen: new_conn_gen,
                                room_epoch,
                                path_id,
                                path_kind,
                                quality_promoted: false,
                                session: new_session.clone(),
                                last_rtt_ms: None,
                                jitter_ms: 0,
                                role_tx: role_tx.clone(),
                            },
                        )
                        .map(|p| (p.room_epoch, p.conn_gen, p.session));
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
                            conn_gen: new_conn_gen,
                            room_epoch,
                            path_id,
                            path_kind,
                            quality_promoted: false,
                            session: new_session.clone(),
                            last_rtt_ms: None,
                            jitter_ms: 0,
                            role_tx: role_tx.clone(),
                        },
                    )
                    .map(|p| (p.room_epoch, p.conn_gen, p.session));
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
                metrics::gauge!("ara_mesh_sessions_active").set(self.session_count() as f64);
                // Keep standby relay route warm after Direct upgrade for 0-control-RTT failover,
                // and gracefully drain same-epoch replaced sessions so in-flight streams finish.
                if let Some((old_epoch, old_gen, old)) = prev {
                    if old_epoch == room_epoch {
                        let evicted = {
                            let mut draining = self
                                .draining_sessions
                                .lock()
                                .unwrap_or_else(|e| e.into_inner());
                            let evicted = if draining.len() >= 32 {
                                Some(draining.remove(0).3)
                            } else {
                                None
                            };
                            draining.push((peer_id, old_epoch, old_gen, old, Instant::now()));
                            evicted
                        };
                        if let Some(ev) = evicted {
                            ev.close(ErrorCode::NotFound);
                        }
                    } else {
                        old.close(ErrorCode::NotFound);
                    }
                }
                let _ = role_tx.send_replace(is_primary);
                spawn_session_datagram_loop(
                    peer_id,
                    room_epoch,
                    path_id,
                    path_kind,
                    new_session.clone(),
                    self.peer_vips.clone(),
                    self.tun_bridge.clone(),
                    self.active_epoch.clone(),
                    self.lan_discovery_enabled.clone(),
                    self.lan_discovery_config.clone(),
                    self.rx_discovery_limiter.clone(),
                    self.exit_config.clone(),
                    self.exit_udp_nat.clone(),
                    self.client_exit_udp.clone(),
                    self.peer_exit_capable.clone(),
                    self.denied_peers_tx.subscribe(),
                    self.dedup_windows.clone(),
                    self.arrival_logs.clone(),
                    self.metrics.clone(),
                    role_rx,
                    self.relay_addr.clone(),
                    self.next_dial_after.clone(),
                    self.direct_backoff_until.clone(),
                    self.failover_notify.clone(),
                    self.metrics_epoch_base,
                    self.parent_budget.clone(),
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

    fn reset_metrics_for_room(&self, room_epoch: u64) {
        let wire = self.udp_socket.traffic_counters_snapshot();
        let (nic, _) = self.sample_nic_counters(true);
        self.metrics
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .reset_for_room_epoch(room_epoch, Some(wire), nic);
    }

    /// Sample calibrated metrics across live primary, standby, file, and draining generations.
    fn sample_calibrated_metrics(
        &self,
        room_epoch: u64,
        file_tx_delta: u64,
        file_rx_delta: u64,
    ) -> MetricsSnapshot {
        let mut live_primary: Vec<LivePrimaryPeer> = Vec::new();
        let mut conns: Vec<(Option<PeerId>, Option<u64>, ConnRole, ConnCounterSample)> = Vec::new();
        {
            // Strict lock order: `sessions` -> `standby_sessions`.
            let guard = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
            let standby = self
                .standby_sessions
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            for (&peer_id, entry) in guard.iter() {
                if entry.room_epoch == room_epoch {
                    let snap = entry.session.stats_snapshot();
                    let cur_rtt = (!entry.session.is_closed() && !snap.rtt.is_zero())
                        .then(|| u32::try_from(snap.rtt.as_millis()).unwrap_or(u32::MAX));
                    if !entry.session.is_closed() {
                        live_primary.push(LivePrimaryPeer {
                            peer_id,
                            path_id: entry.path_id,
                            path: entry.path_kind,
                            current_rtt_ms: cur_rtt,
                        });
                    }
                    conns.push((
                        Some(peer_id),
                        Some(entry.path_id),
                        ConnRole::Primary,
                        ConnCounterSample {
                            conn_gen: entry.conn_gen,
                            role: Some(ConnRole::Primary),
                            udp_tx_bytes: snap.udp_tx_bytes,
                            udp_rx_bytes: snap.udp_rx_bytes,
                            sent_packets: snap.sent_packets,
                            lost_packets: snap.lost_packets,
                            lost_bytes: snap.lost_bytes,
                            rtt_ms: cur_rtt,
                        },
                    ));
                }
            }
            for (&peer_id, entry) in standby.iter() {
                if entry.room_epoch == room_epoch {
                    let snap = entry.session.stats_snapshot();
                    conns.push((
                        Some(peer_id),
                        Some(entry.path_id),
                        ConnRole::Standby,
                        ConnCounterSample {
                            conn_gen: entry.conn_gen,
                            role: Some(ConnRole::Standby),
                            udp_tx_bytes: snap.udp_tx_bytes,
                            udp_rx_bytes: snap.udp_rx_bytes,
                            sent_packets: snap.sent_packets,
                            lost_packets: snap.lost_packets,
                            lost_bytes: snap.lost_bytes,
                            rtt_ms: None,
                        },
                    ));
                }
            }
        }
        {
            let files = self.file_sessions.lock().unwrap_or_else(|e| e.into_inner());
            for (epoch, conn_gen, _, weak) in files.iter() {
                if *epoch == room_epoch
                    && let Some(sess) = weak.upgrade()
                {
                    let snap = sess.stats_snapshot();
                    conns.push((
                        Some(sess.peer().peer_id()),
                        Some(sess.peer().context().path_id.0),
                        ConnRole::File,
                        ConnCounterSample {
                            conn_gen: *conn_gen,
                            role: Some(ConnRole::File),
                            udp_tx_bytes: snap.udp_tx_bytes,
                            udp_rx_bytes: snap.udp_rx_bytes,
                            sent_packets: snap.sent_packets,
                            lost_packets: snap.lost_packets,
                            lost_bytes: snap.lost_bytes,
                            rtt_ms: None,
                        },
                    ));
                }
            }
        }
        {
            let draining = self
                .draining_sessions
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            for (peer_id, epoch, conn_gen, sess, _) in draining.iter() {
                if *epoch == room_epoch {
                    let snap = sess.stats_snapshot();
                    conns.push((
                        Some(*peer_id),
                        Some(sess.peer().context().path_id.0),
                        ConnRole::Draining,
                        ConnCounterSample {
                            conn_gen: *conn_gen,
                            role: Some(ConnRole::Draining),
                            udp_tx_bytes: snap.udp_tx_bytes,
                            udp_rx_bytes: snap.udp_rx_bytes,
                            sent_packets: snap.sent_packets,
                            lost_packets: snap.lost_packets,
                            lost_bytes: snap.lost_bytes,
                            rtt_ms: None,
                        },
                    ));
                }
            }
        }
        let wire = self.udp_socket.traffic_counters_snapshot();
        let (nic, nic_changed) = self.sample_nic_counters(false);
        let now_ms = Instant::now()
            .saturating_duration_since(self.metrics_epoch_base)
            .as_millis() as u64;
        let mut metrics = self.metrics.lock().unwrap_or_else(|e| e.into_inner());
        if metrics.room_epoch() != room_epoch {
            metrics.reset_for_room_epoch(room_epoch, Some(wire), nic);
        } else if nic_changed {
            metrics.reset_nic_baseline(nic);
        }
        if file_tx_delta > 0 || file_rx_delta > 0 {
            metrics.record_file_payload_delta(file_tx_delta, file_rx_delta);
        }
        metrics.snapshot(now_ms, &live_primary, &conns, wire, nic)
    }

    /// Reconcile allowlist & live sessions against the verified room context and sample real stats.
    fn reconcile_and_sample_telemetry(
        &self,
        ctx: &ActiveRoomMeshContext,
        now_unix: u64,
    ) -> Vec<(PeerId, PeerStatus)> {
        let allowed_peers: Vec<PeerId> = ctx
            .peers
            .iter()
            .copied()
            .filter(|p| !ctx.denied_peers.contains(p))
            .collect();
        self.denied_peers_tx.send_if_modified(|cur| {
            if *cur == ctx.denied_peers {
                false
            } else {
                cur.clone_from(&ctx.denied_peers);
                true
            }
        });
        self.set_allowlist(&allowed_peers);
        let prev_epoch = self.active_epoch.swap(ctx.epoch, Ordering::AcqRel);
        if prev_epoch != ctx.epoch {
            self.set_lan_discovery_enabled(false);
            self.exit_udp_nat.clear();
            self.client_exit_udp.clear();
            self.peer_exit_capable
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clear();
        }
        for &denied in &ctx.denied_peers {
            self.exit_udp_nat.remove_peer(denied);
            self.peer_exit_capable
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&denied);
        }
        *self
            .active_network_id
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = ctx.network_id;
        let peer_set: HashSet<PeerId> = allowed_peers.iter().copied().collect();
        self.dedup_windows
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .retain(|peer, _| peer_set.contains(peer));
        self.arrival_logs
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
        self.soft_switch_evals
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .retain(|peer, _| peer_set.contains(peer));
        self.last_soft_switch_stats
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .retain(|(peer, _), _| peer_set.contains(peer));
        self.udp_socket.retain_routes(&peer_set);
        let mut stale_sessions = Vec::new();
        let mut live_by_peer: HashMap<PeerId, PeerStatus> = HashMap::new();
        let mut soft_switch_pairs: Vec<(
            PeerId,
            u64,
            ara_transport::TransportStatsSnapshot,
            u64,
            ara_transport::TransportStatsSnapshot,
        )> = Vec::new();
        let run_soft_switch = {
            let mut last = self
                .last_soft_switch_tick
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let now = Instant::now();
            if last.is_none_or(|t| now.duration_since(t) >= Duration::from_secs(1)) {
                *last = Some(now);
                true
            } else {
                false
            }
        };

        let mut live_path_keys: HashSet<(PeerId, u64)> = HashSet::new();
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
                    || (entry.path_kind == PathKind::TcpRelay
                        && !self.udp_socket.has_live_tcp_bridge_route(peer_id))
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
                    || (entry.path_kind == PathKind::TcpRelay
                        && !self.udp_socket.has_live_tcp_bridge_route(peer_id))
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
                    let _ = promoted.role_tx.send_replace(true);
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
                if run_soft_switch
                    && let Some(cand) = standby.get(&peer_id)
                    && cand.room_epoch == ctx.epoch
                    && !cand.session.is_closed()
                    && cand.path_kind != entry.path_kind
                {
                    soft_switch_pairs.push((
                        peer_id,
                        entry.path_id,
                        snap,
                        cand.path_id,
                        cand.session.stats_snapshot(),
                    ));
                }
            }
            for (&pid, entry) in guard.iter() {
                live_path_keys.insert((pid, entry.path_id));
            }
            for (&pid, entry) in standby.iter() {
                live_path_keys.insert((pid, entry.path_id));
            }
        }
        {
            let draining = self
                .draining_sessions
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            for (pid, _, _, sess, _) in draining.iter() {
                live_path_keys.insert((*pid, sess.peer().context().path_id.0));
            }
        }
        self.last_soft_switch_stats
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .retain(|k, _| live_path_keys.contains(k));
        if !soft_switch_pairs.is_empty() {
            let now_ms = Instant::now()
                .saturating_duration_since(self.metrics_epoch_base)
                .as_millis() as u64;
            let metric_for =
                |peer_id: PeerId, path_id: u64, snap: ara_transport::TransportStatsSnapshot| {
                    let (prev_s, prev_l) = self
                        .last_soft_switch_stats
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .insert((peer_id, path_id), (snap.sent_packets, snap.lost_packets))
                        .unwrap_or((snap.sent_packets, snap.lost_packets));
                    let probe = self
                        .metrics
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .recent_probe_metric(peer_id, path_id, now_ms);
                    if let Some((miss_ppm, p99_us)) = probe {
                        WindowMetric::Realtime { miss_ppm, p99_us }
                    } else {
                        let ds = snap.sent_packets.saturating_sub(prev_s);
                        let dl = snap.lost_packets.saturating_sub(prev_l);
                        let denom = ds.max(dl);
                        let miss_ppm = dl
                            .saturating_mul(1_000_000)
                            .checked_div(denom)
                            .unwrap_or(0)
                            .min(1_000_000) as u32;
                        let p99_us = snap.rtt.as_micros().min(u128::from(u64::MAX)) as u64;
                        WindowMetric::Realtime { miss_ppm, p99_us }
                    }
                };
            for (peer_id, p_id, p_snap, s_id, s_snap) in soft_switch_pairs {
                let cur_m = metric_for(peer_id, p_id, p_snap);
                let cand_m = metric_for(peer_id, s_id, s_snap);
                let _ = self.evaluate_soft_switch_pair(peer_id, ctx.epoch, cur_m, cand_m);
            }
        }
        self.file_sessions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .retain(|(epoch, _, _, session)| {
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
                let (pid, entry_epoch, _, ref sess, started_at) = draining[idx];
                let authorized = ctx
                    .verifier
                    .read()
                    .unwrap_or_else(|e| e.into_inner())
                    .bound_snapshot_version(sess.peer(), now_unix)
                    .is_ok();
                if entry_epoch != ctx.epoch || !peer_set.contains(&pid) || !authorized {
                    let (_, _, _, s, _) = draining.swap_remove(idx);
                    close_draining.push((s, ErrorCode::Forbidden));
                } else if sess.is_closed() {
                    let _ = draining.swap_remove(idx);
                } else if started_at.elapsed() >= Duration::from_secs(60) {
                    let (_, _, _, s, _) = draining.swap_remove(idx);
                    close_draining.push((s, ErrorCode::NotFound));
                } else {
                    idx += 1;
                }
            }
        }
        for (sess, code) in close_draining {
            sess.close(code);
        }
        metrics::gauge!("ara_mesh_sessions_active").set(live_by_peer.len() as f64);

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
            if !ctx.peers.contains(&remote) || ctx.denied_peers.contains(&remote) {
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
                    && let Ok(session) = mesh_c.track_file_session(&ctx, bound, false)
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
        if control.active_room_epoch() != Some(ctx.epoch) || !mesh.is_peer_allowed(&remote) {
            return;
        }
        let ok = async {
            let session = mesh.endpoint.connect(addr, handshake_timeout).await?;
            if control.active_room_epoch() != Some(ctx.epoch) || !mesh.is_peer_allowed(&remote) {
                session
                    .connection()
                    .close((ErrorCode::Forbidden as u32).into(), b"stale room epoch");
                return Err(ErrorCode::Forbidden);
            }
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
#[derive(Clone, Copy)]
enum RelayDialMode {
    PreinstallOnly,
    RenewOnly,
    DialFallback,
    DialStandby,
}

type RelayRouteStateMap = Arc<StdMutex<HashMap<PeerId, (Instant, Option<Instant>)>>>;

#[derive(Clone)]
struct RelayRouteShared {
    sem: Arc<Semaphore>,
    inflight: Arc<StdMutex<HashSet<PeerId>>>,
    state: RelayRouteStateMap,
}

impl RelayRouteShared {
    fn new() -> Self {
        Self {
            sem: Arc::new(Semaphore::new(8)),
            inflight: Arc::new(StdMutex::new(HashSet::new())),
            state: Arc::new(StdMutex::new(HashMap::new())),
        }
    }
}

struct RelayInflightGuard {
    inflight: Arc<StdMutex<HashSet<PeerId>>>,
    peer_id: PeerId,
}

impl Drop for RelayInflightGuard {
    fn drop(&mut self) {
        self.inflight
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&self.peer_id);
    }
}

fn spawn_relay_route_request(
    shared: RelayRouteShared,
    mesh: Arc<PeerMesh>,
    control: Arc<ControlBridge>,
    ctx: ActiveRoomMeshContext,
    remote: PeerId,
    dial_mode: RelayDialMode,
) {
    let Ok(permit) = shared.sem.clone().try_acquire_owned() else {
        return;
    };
    {
        let mut inflight = shared.inflight.lock().unwrap_or_else(|e| e.into_inner());
        if !inflight.insert(remote) {
            return;
        }
    }
    let guard = RelayInflightGuard {
        inflight: shared.inflight.clone(),
        peer_id: remote,
    };
    let is_primary = mesh.self_peer_id.0 < remote.0;
    tokio::spawn(async move {
        let _permit = permit;
        let _guard = guard;
        match control.request_relay_route(ctx.network_id, remote).await {
            Ok(route) => {
                // Discard stale route responses after room epoch change or peer removal.
                if control.active_room_epoch() != Some(ctx.epoch) || !mesh.is_peer_allowed(&remote)
                {
                    return;
                }
                let Ok(synth) = mesh.udp_socket().install_relay_route_with_hops(
                    remote,
                    route.relay_udp_endpoint,
                    route.tx_handle,
                    route.tx_key,
                    route.rx_handle,
                    route.rx_key,
                    route.relay_hops,
                ) else {
                    return;
                };
                let after = Instant::now();
                let exp =
                    relay_route_expiry_instant(route.expires_at_unix_secs, unix_now_secs(), after);
                let retry = if matches!(dial_mode, RelayDialMode::RenewOnly) {
                    let threshold = if is_primary {
                        RELAY_ROUTE_RENEW_THRESHOLD
                    } else {
                        RELAY_ROUTE_FALLBACK_THRESHOLD
                    };
                    (exp.saturating_duration_since(after) <= threshold)
                        .then_some(after + RELAY_ROUTE_RETRY_BACKOFF)
                } else {
                    None
                };
                shared
                    .state
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .insert(remote, (exp, retry));
                let should_dial = match dial_mode {
                    RelayDialMode::PreinstallOnly | RelayDialMode::RenewOnly => false,
                    RelayDialMode::DialFallback => {
                        !mesh.has_live_session(&remote, ctx.epoch)
                            || mesh.session_path_kind(&remote, ctx.epoch)
                                == Some(PathKind::TcpRelay)
                    }
                    RelayDialMode::DialStandby => {
                        mesh.session_path_kind(&remote, ctx.epoch) == Some(PathKind::Direct)
                            && !mesh.has_standby_session(&remote, ctx.epoch)
                    }
                };
                if should_dial {
                    spawn_mesh_dial(mesh, control, ctx, remote, synth, MESH_HANDSHAKE_TIMEOUT);
                }
            }
            Err(_) => {
                if control.active_room_epoch() == Some(ctx.epoch) && mesh.is_peer_allowed(&remote) {
                    let mut state = shared.state.lock().unwrap_or_else(|e| e.into_inner());
                    let retry = Some(Instant::now() + RELAY_ROUTE_RETRY_BACKOFF);
                    state
                        .entry(remote)
                        .and_modify(|(_, r)| *r = retry)
                        .or_insert((Instant::now(), retry));
                }
            }
        }
    });
}

struct TcpConnectGuard {
    connecting: Arc<StdMutex<HashSet<PeerId>>>,
    peer_id: PeerId,
}

impl Drop for TcpConnectGuard {
    fn drop(&mut self) {
        self.connecting
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&self.peer_id);
    }
}

fn record_failed_tcp_pair(failed: &Arc<StdMutex<HashMap<[u8; 16], Instant>>>, pair_id: [u8; 16]) {
    let now = Instant::now();
    let mut guard = failed.lock().unwrap_or_else(|e| e.into_inner());
    guard.retain(|_, t| now.saturating_duration_since(*t) < Duration::from_secs(60));
    if guard.len() >= 512 {
        if let Some(oldest) = guard.iter().min_by_key(|(_, t)| **t).map(|(k, _)| *k) {
            guard.remove(&oldest);
        }
    }
    guard.insert(pair_id, now);
}

fn record_tcp_backoff(
    backoff: &Arc<StdMutex<HashMap<PeerId, Instant>>>,
    peer_id: PeerId,
    delay: Duration,
) {
    backoff
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(peer_id, Instant::now() + delay);
}

async fn install_tcp_route_checked(
    mesh: &Arc<PeerMesh>,
    control: &Arc<ControlBridge>,
    ctx: &ActiveRoomMeshContext,
    remote: PeerId,
    tk: &crate::control_client::TcpBridgeTicketInfo,
) -> Result<Option<SocketAddr>, crate::relay_socket::TcpBridgeConnectError> {
    if control.active_room_epoch() != Some(ctx.epoch) || !mesh.is_peer_allowed(&remote) {
        return Ok(None);
    }
    let synth = mesh
        .udp_socket()
        .install_tcp_bridge_route(remote, tk.bridge_addr, tk.pair_id, &tk.ticket)
        .await?;
    if control.active_room_epoch() != Some(ctx.epoch) || !mesh.is_peer_allowed(&remote) {
        mesh.udp_socket()
            .remove_tcp_bridge_route_if_synth(remote, synth);
        return Ok(None);
    }
    Ok(Some(synth))
}

fn spawn_tcp_bridge_connect_task(
    mesh: Arc<PeerMesh>,
    control: Arc<ControlBridge>,
    ctx: ActiveRoomMeshContext,
    remote: PeerId,
    initial_ticket: Option<crate::control_client::TcpBridgeTicketInfo>,
    tcp_connecting: Arc<StdMutex<HashSet<PeerId>>>,
    tcp_connect_sem: Arc<Semaphore>,
    failed_tcp_pairs: Arc<StdMutex<HashMap<[u8; 16], Instant>>>,
    tcp_backoff_until: Arc<StdMutex<HashMap<PeerId, Instant>>>,
    dial_when_ok: bool,
) -> bool {
    let Ok(permit) = tcp_connect_sem.try_acquire_owned() else {
        return false;
    };
    if !tcp_connecting
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(remote)
    {
        return false;
    }
    let guard = TcpConnectGuard {
        connecting: tcp_connecting,
        peer_id: remote,
    };
    tokio::spawn(async move {
        let _permit = permit;
        let _guard = guard;
        let mut synth_ok = None;
        match initial_ticket {
            Some(tk) => {
                match install_tcp_route_checked(&mesh, &control, &ctx, remote, &tk).await {
                    Ok(opt) => synth_ok = opt,
                    Err(err) => match err {
                        crate::relay_socket::TcpBridgeConnectError::Conflict
                        | crate::relay_socket::TcpBridgeConnectError::Expired => {
                            record_failed_tcp_pair(&failed_tcp_pairs, tk.pair_id);
                            mesh.failover_notify.notify_one();
                        }
                        crate::relay_socket::TcpBridgeConnectError::Capacity => {
                            record_tcp_backoff(&tcp_backoff_until, remote, Duration::from_secs(10));
                        }
                        crate::relay_socket::TcpBridgeConnectError::Unreachable
                        | crate::relay_socket::TcpBridgeConnectError::InvalidTicket
                        | crate::relay_socket::TcpBridgeConnectError::Rejected(_) => {
                            record_tcp_backoff(&tcp_backoff_until, remote, Duration::from_secs(5));
                        }
                    },
                }
            }
            None => {
                let first_tk = match control.request_tcp_bridge_ticket(ctx.network_id, remote).await {
                    Ok(tk) => tk,
                    Err(_) => {
                        record_tcp_backoff(&tcp_backoff_until, remote, Duration::from_secs(5));
                        return;
                    }
                };
                match install_tcp_route_checked(&mesh, &control, &ctx, remote, &first_tk).await {
                    Ok(opt) => synth_ok = opt,
                    Err(err) => match err {
                        crate::relay_socket::TcpBridgeConnectError::Conflict
                        | crate::relay_socket::TcpBridgeConnectError::Expired => {
                            record_failed_tcp_pair(&failed_tcp_pairs, first_tk.pair_id);
                            if control.active_room_epoch() != Some(ctx.epoch)
                                || !mesh.is_peer_allowed(&remote)
                            {
                                return;
                            }
                            if let Ok(tk2) = control
                                .request_tcp_bridge_ticket_replacing(
                                    ctx.network_id,
                                    remote,
                                    Some(first_tk.pair_id),
                                )
                                .await
                            {
                                match install_tcp_route_checked(&mesh, &control, &ctx, remote, &tk2)
                                    .await
                                {
                                    Ok(opt) => synth_ok = opt,
                                    Err(e2) => match e2 {
                                        crate::relay_socket::TcpBridgeConnectError::Conflict
                                        | crate::relay_socket::TcpBridgeConnectError::Expired => {
                                            record_failed_tcp_pair(&failed_tcp_pairs, tk2.pair_id);
                                            record_tcp_backoff(
                                                &tcp_backoff_until,
                                                remote,
                                                Duration::from_secs(5),
                                            );
                                        }
                                        crate::relay_socket::TcpBridgeConnectError::Capacity => {
                                            record_tcp_backoff(
                                                &tcp_backoff_until,
                                                remote,
                                                Duration::from_secs(10),
                                            );
                                        }
                                        crate::relay_socket::TcpBridgeConnectError::Unreachable
                                        | crate::relay_socket::TcpBridgeConnectError::InvalidTicket
                                        | crate::relay_socket::TcpBridgeConnectError::Rejected(_) => {
                                            record_tcp_backoff(
                                                &tcp_backoff_until,
                                                remote,
                                                Duration::from_secs(5),
                                            );
                                        }
                                    },
                                }
                            }
                        }
                        crate::relay_socket::TcpBridgeConnectError::Capacity => {
                            record_tcp_backoff(&tcp_backoff_until, remote, Duration::from_secs(10));
                        }
                        crate::relay_socket::TcpBridgeConnectError::Unreachable
                        | crate::relay_socket::TcpBridgeConnectError::InvalidTicket
                        | crate::relay_socket::TcpBridgeConnectError::Rejected(_) => {
                            record_tcp_backoff(&tcp_backoff_until, remote, Duration::from_secs(5));
                        }
                    },
                }
            }
        }
        if let Some(synth) = synth_ok
            && dial_when_ok
            && control.active_room_epoch() == Some(ctx.epoch)
            && mesh.is_peer_allowed(&remote)
            && !mesh.has_live_session(&remote, ctx.epoch)
        {
            spawn_mesh_dial(mesh, control, ctx, remote, synth, MESH_HANDSHAKE_TIMEOUT);
        }
    });
    true
}

struct AtomicFlagGuard(Arc<AtomicBool>);

impl Drop for AtomicFlagGuard {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

#[derive(Default)]
struct RelayAllocState {
    cached: Option<(SocketAddr, RelayAllocationLease, Instant)>,
    registered_epoch: Option<u64>,
    rotated_for_routes: bool,
}

struct DialSelectContext<'a> {
    epoch: u64,
    now: Instant,
    rr_cursor: usize,
    last_direct_upgrade_probe: &'a HashMap<PeerId, Instant>,
}

fn select_mesh_dials_and_upgrades(
    mesh: &PeerMesh,
    allowed_peers: &[PeerId],
    dctx: &DialSelectContext<'_>,
) -> (Vec<PeerId>, Vec<PeerId>, HashSet<PeerId>) {
    if allowed_peers.is_empty() {
        return (Vec::new(), Vec::new(), HashSet::new());
    }
    let at_capacity = mesh.session_count() >= MAX_MESH_SESSIONS;
    let dialing = mesh.dialing.lock().unwrap_or_else(|e| e.into_inner());
    let backoff = mesh
        .next_dial_after
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let direct_backoff = mesh
        .direct_backoff_until
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let start = dctx.rr_cursor % allowed_peers.len();
    let mut direct = Vec::new();
    let mut probes = Vec::new();
    let mut backed_off = HashSet::new();
    for remote in allowed_peers[start..]
        .iter()
        .chain(&allowed_peers[..start])
        .copied()
    {
        if direct_backoff
            .get(&remote)
            .is_some_and(|until| dctx.now < *until)
        {
            backed_off.insert(remote);
        }
        if dialing.iter().any(|(p, _)| *p == remote) {
            continue;
        }
        match mesh.session_path_kind(&remote, dctx.epoch) {
            None => {
                // Only admit new outbound dials below capacity; existing relay peers may still upgrade.
                if !at_capacity && backoff.get(&remote).is_none_or(|until| dctx.now >= *until) {
                    direct.push(remote);
                }
            }
            Some(PathKind::UdpRelay | PathKind::RelayPair | PathKind::TcpRelay) => {
                if !mesh.force_relay()
                    && !mesh.force_tcp_relay()
                    && !backed_off.contains(&remote)
                    && !mesh.has_standby_path_kind(&remote, dctx.epoch, PathKind::Direct)
                    && dctx
                        .last_direct_upgrade_probe
                        .get(&remote)
                        .is_none_or(|t| t.elapsed() >= Duration::from_secs(15))
                {
                    probes.push(remote);
                }
            }
            Some(PathKind::Direct) | Some(_) => {}
        }
    }
    (direct, probes, backed_off)
}

pub async fn run_control_sync_loop(
    service: SharedDaemonService,
    control: Arc<ControlBridge>,
    mesh: Arc<PeerMesh>,
) {
    let notify = control.room_changed_notify();
    let mut interval = tokio::time::interval(MESH_SYNC_INTERVAL);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut was_in_room = false;
    let mut last_poll: Option<Instant> = None;
    let mut published_epoch: Option<u64> = None;
    let mut last_published: Option<Instant> = None;
    let mut last_publish_attempt: Option<Instant> = None;
    let mut last_relay_poll: Option<Instant> = None;
    let alloc_state = Arc::new(StdMutex::new(RelayAllocState::default()));
    let alloc_inflight = Arc::new(AtomicBool::new(false));
    let reflexive_inflight = Arc::new(AtomicBool::new(false));
    let republish_needed = Arc::new(AtomicBool::new(false));
    let mut last_alloc_attempt: Option<Instant> = None;
    let relay_route_shared = RelayRouteShared::new();
    let mut last_standby_dial: HashMap<PeerId, Instant> = HashMap::new();
    let mut last_tcp_poll: Option<Instant> = None;
    let mut last_tcp_attempt: HashMap<PeerId, Instant> = HashMap::new();
    let tcp_connecting: Arc<StdMutex<HashSet<PeerId>>> = Arc::new(StdMutex::new(HashSet::new()));
    let punch_sem = Arc::new(Semaphore::new(MAX_INFLIGHT_MESH_DIALS));
    let stagger_sem = Arc::new(Semaphore::new(MAX_INFLIGHT_MESH_DIALS));
    let tcp_connect_sem = Arc::new(Semaphore::new(MAX_INFLIGHT_MESH_DIALS));
    let failed_tcp_pairs: Arc<StdMutex<HashMap<[u8; 16], Instant>>> =
        Arc::new(StdMutex::new(HashMap::new()));
    let tcp_backoff_until: Arc<StdMutex<HashMap<PeerId, Instant>>> =
        Arc::new(StdMutex::new(HashMap::new()));
    let mut first_direct_attempt: HashMap<PeerId, Instant> = HashMap::new();
    let mut direct_attempt_idx: HashMap<PeerId, usize> = HashMap::new();
    let mut last_relay_attempt: HashMap<PeerId, Instant> = HashMap::new();
    let mut last_direct_upgrade_probe: HashMap<PeerId, Instant> = HashMap::new();
    let mut last_roam_check: Option<Instant> = None;
    let mut last_local_ips: Vec<IpAddr> = Vec::new();
    let mut dial_rr_cursor: usize = 0;

    loop {
        if was_in_room {
            tokio::select! {
                _ = interval.tick() => {}
                _ = notify.notified() => {}
                _ = mesh.failover_notify.notified() => {}
            }
        } else {
            // Register waiters before checking room state so notify_waiters() cannot be missed.
            let room_notified = notify.notified();
            let failover_notified = mesh.failover_notify.notified();
            tokio::pin!(room_notified);
            tokio::pin!(failover_notified);
            room_notified.as_mut().enable();
            failover_notified.as_mut().enable();
            if control.active_room_epoch().is_none()
                && mesh.repair_epoch.load(Ordering::Acquire) == 0
            {
                tokio::select! {
                    _ = &mut room_notified => {}
                    _ = &mut failover_notified => {}
                }
            }
        }

        let repair = mesh.repair_epoch.swap(0, Ordering::AcqRel);
        if last_roam_check.is_none_or(|t| t.elapsed() >= Duration::from_secs(5)) {
            last_roam_check = Some(Instant::now());
            let mut probe_targets = Vec::with_capacity(2);
            if let Some(ctrl) = mesh.resolved_control_addr() {
                probe_targets.push(ctrl);
            }
            if let Some(ra) = mesh.relay_addr() {
                probe_targets.push(ra);
            }
            let cur_ips = discover_local_lan_ips_for(&probe_targets);
            if !last_local_ips.is_empty() && cur_ips != last_local_ips {
                tracing::info!("local network interface changed; triggering fast roam recovery");
                #[cfg(windows)]
                mesh.udp_socket.refresh_lan_links();
                last_publish_attempt = None;
                last_published = None;
                last_alloc_attempt = None;
                republish_needed.store(true, Ordering::Release);
                last_relay_attempt.clear();
                mesh.failover_notify.notify_one();
            }
            last_local_ips = cur_ips;
        }
        if repair != 0 && control.active_room_epoch() == Some(repair) {
            mesh.clear_all(ErrorCode::NotFound);
            last_poll = None;
            last_publish_attempt = None;
            published_epoch = None;
            last_relay_poll = None;
            *alloc_state.lock().unwrap_or_else(|e| e.into_inner()) = RelayAllocState::default();
            republish_needed.store(false, Ordering::Release);
            last_alloc_attempt = None;
            relay_route_shared
                .state
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clear();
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
                        if let Err(err) =
                            svc.backend_mut().apply_verified_peers(&room_name, peers)
                        {
                            tracing::warn!(?err, "failed to sync polled room peers into daemon backend");
                        }
                        sync_identity_info(&mut svc, &control);
                    }
                }
                Ok(PollOutcome::SelfRevoked { .. } | PollOutcome::Expired { .. }) => {
                    let mut svc = service.lock().await;
                    if control.active_room_epoch().is_none() {
                        svc.backend_mut().clear_room();
                        sync_identity_info(&mut svc, &control);
                    }
                }
                Ok(PollOutcome::NoActiveRoom) => {
                    control.flush_pending_room_clear();
                }
                Ok(PollOutcome::StaleEpoch | PollOutcome::Unchanged) => {}
                Err(err) => {
                    tracing::warn!(code = ?err, "control snapshot poll rejected");
                }
            }
        }

        let Some(ctx) = control.active_room_mesh_context() else {
            if was_in_room {
                mesh.clear_all(ErrorCode::NotFound);
                mesh.sync_tun(None, None);
                published_epoch = None;
                last_published = None;
                last_publish_attempt = None;
                last_relay_poll = None;
                *alloc_state.lock().unwrap_or_else(|e| e.into_inner()) = RelayAllocState::default();
                republish_needed.store(false, Ordering::Release);
                last_alloc_attempt = None;
                relay_route_shared
                    .state
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .clear();
                last_standby_dial.clear();
                first_direct_attempt.clear();
                direct_attempt_idx.clear();
                last_relay_attempt.clear();
                last_direct_upgrade_probe.clear();
                dial_rr_cursor = 0;
                mesh.reset_metrics_for_room(0);
                let mut svc = service.lock().await;
                svc.backend_mut()
                    .set_calibrated_metrics(MetricsSnapshot::default());
                svc.backend_mut()
                    .sync_effective_policy(mesh.effective_policy());
                was_in_room = false;
            }
            continue;
        };
        was_in_room = true;

        let (local_vip, _, _) = control.identity_snapshot();
        mesh.sync_peer_vips(control.peer_virtual_ips());
        mesh.sync_tun(local_vip.as_deref(), Some(&ctx));
        let allowed_peers: Vec<PeerId> = ctx
            .peers
            .iter()
            .copied()
            .filter(|p| !ctx.denied_peers.contains(p))
            .collect();
        let allowed_set: HashSet<PeerId> = allowed_peers.iter().copied().collect();

        // Reconcile allowlist & revoke stale sessions before publishing our candidate endpoint.
        let mut telemetry = mesh.reconcile_and_sample_telemetry(&ctx, unix_now_secs());
        let (file_tx_delta, file_rx_delta) = {
            let mut svc = service.lock().await;
            if control.active_room_epoch() == Some(ctx.epoch) {
                svc.backend_mut().take_file_transfer_deltas()
            } else {
                (0, 0)
            }
        };
        let calibrated = mesh.sample_calibrated_metrics(ctx.epoch, file_tx_delta, file_rx_delta);
        for (peer_id, status) in &mut telemetry {
            if let Some(pm) = calibrated
                .peers
                .iter()
                .find(|p| p.peer_id.as_ref() == peer_id.0 && p.path_id == status.path_id)
            {
                if let Some(p50) = pm.probe_rtt_p50_ms {
                    status.rtt_ms = p50;
                }
                if let Some(j) = pm.probe_jitter_ms {
                    status.jitter_ms = j;
                }
                if let Some(l) = pm.transport_loss_ppm {
                    status.loss_ppm = l;
                }
            }
        }
        {
            let mut svc = service.lock().await;
            if control.active_room_epoch() == Some(ctx.epoch) {
                let backend = svc.backend_mut();
                if !ctx.denied_peers.is_empty() {
                    backend.cancel_transfers_for_peers(&ctx.denied_peers);
                }
                for (peer_id, status) in telemetry {
                    let _ = backend.update_existing_peer_telemetry(peer_id, status);
                }
                backend.set_calibrated_metrics(calibrated);
                backend.sync_effective_policy(mesh.effective_policy());
            }
        }

        // Proactively rotate relay allocations asynchronously so a slow/unreachable relay never
        // blocks candidate publishing or direct first dials.
        let alloc_rotated_for_routes = {
            let mut st = alloc_state.lock().unwrap_or_else(|e| e.into_inner());
            std::mem::take(&mut st.rotated_for_routes)
        };
        if !mesh.force_tcp_relay()
            && let Some(relay_ep) = mesh.relay_addr()
        {
            let (need_alloc, need_register, prev_lease) = {
                let st = alloc_state.lock().unwrap_or_else(|e| e.into_inner());
                let need_alloc = match st.cached.as_ref() {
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
                let need_register = need_alloc || st.registered_epoch != Some(ctx.epoch);
                let prev_lease = st
                    .cached
                    .as_ref()
                    .filter(|(ep, _, _)| *ep == relay_ep)
                    .map(|(_, l, _)| *l);
                (need_alloc, need_register, prev_lease)
            };
            if need_register
                && last_alloc_attempt.is_none_or(|t| t.elapsed() >= RELAY_ALLOC_RETRY_BACKOFF)
                && alloc_inflight
                    .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                    .is_ok()
            {
                last_alloc_attempt = Some(Instant::now());
                let alloc_guard = AtomicFlagGuard(alloc_inflight.clone());
                let st_bg = alloc_state.clone();
                let m_bg = mesh.clone();
                let c_bg = control.clone();
                let ctx_bg = ctx.clone();
                tokio::spawn(async move {
                    let _guard = alloc_guard;
                    let prev_alloc_id = prev_lease.as_ref().map(|l| l.allocation_id);
                    let mut lease_opt = prev_lease;
                    let mut rotated = false;
                    if need_alloc {
                        match m_bg
                            .udp_socket()
                            .allocate_on_relay(relay_ep, m_bg.self_peer_id, Duration::from_secs(2))
                            .await
                        {
                            Ok(lease) => {
                                if c_bg.active_room_epoch() != Some(ctx_bg.epoch) {
                                    return;
                                }
                                if prev_alloc_id.is_some_and(|old| old != lease.allocation_id) {
                                    rotated = true;
                                }
                                st_bg.lock().unwrap_or_else(|e| e.into_inner()).cached =
                                    Some((relay_ep, lease, Instant::now()));
                                lease_opt = Some(lease);
                            }
                            Err(_) => {
                                if c_bg.active_room_epoch() == Some(ctx_bg.epoch)
                                    && prev_alloc_id.is_none()
                                {
                                    st_bg.lock().unwrap_or_else(|e| e.into_inner()).cached = None;
                                }
                                return;
                            }
                        }
                    }
                    if c_bg.active_room_epoch() != Some(ctx_bg.epoch) {
                        return;
                    }
                    if let Some(lease) = lease_opt {
                        let ttl_secs = (lease.ttl_ms / 1000).clamp(30, 120);
                        match c_bg
                            .upsert_relay_allocation(
                                ctx_bg.network_id,
                                lease.allocation_id,
                                Some(relay_ep),
                                ttl_secs,
                                Some((lease.boot_id, lease.ttl_ms, lease.proof_mac)),
                            )
                            .await
                        {
                            Ok(expiry) => {
                                if c_bg.active_room_epoch() != Some(ctx_bg.epoch) {
                                    return;
                                }
                                m_bg.relay_lease_until.store(expiry, Ordering::Release);
                                let mut st = st_bg.lock().unwrap_or_else(|e| e.into_inner());
                                st.registered_epoch = Some(ctx_bg.epoch);
                                if rotated {
                                    st.rotated_for_routes = true;
                                }
                                drop(st);
                                m_bg.failover_notify.notify_one();
                            }
                            Err(_) => {
                                if c_bg.active_room_epoch() == Some(ctx_bg.epoch) {
                                    let mut st = st_bg.lock().unwrap_or_else(|e| e.into_inner());
                                    st.registered_epoch = None;
                                    st.rotated_for_routes = false;
                                    st.cached = None;
                                }
                            }
                        }
                    }
                });
            }
        }

        let force_republish = republish_needed.swap(false, Ordering::AcqRel);
        let needs_publish = force_republish
            || published_epoch != Some(ctx.epoch)
            || last_published.is_none_or(|t| t.elapsed() >= CANDIDATE_REFRESH_INTERVAL);
        let can_retry_publish = force_republish
            || last_publish_attempt.is_none_or(|t| t.elapsed() >= DIAL_RETRY_BACKOFF);
        if needs_publish && can_retry_publish {
            last_publish_attempt = Some(Instant::now());
            // Publish local candidates immediately without waiting for reflexive discovery.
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
            if !force_republish
                && !mesh.force_tcp_relay()
                && let Some(relay_ep) = mesh.relay_addr()
                && reflexive_inflight
                    .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                    .is_ok()
            {
                let refl_guard = AtomicFlagGuard(reflexive_inflight.clone());
                let m_refl = mesh.clone();
                let c_refl = control.clone();
                let repub = republish_needed.clone();
                let epoch = ctx.epoch;
                tokio::spawn(async move {
                    let _guard = refl_guard;
                    if let Ok(refl) = m_refl
                        .udp_socket()
                        .discover_reflexive_addr(relay_ep, Duration::from_secs(1))
                        .await
                        && c_refl.active_room_epoch() == Some(epoch)
                    {
                        let prev = *m_refl
                            .reflexive_addr
                            .lock()
                            .unwrap_or_else(|e| e.into_inner());
                        if prev != Some(refl) {
                            m_refl.set_reflexive_addr(Some(refl));
                            repub.store(true, Ordering::Release);
                            m_refl.failover_notify.notify_one();
                        }
                    }
                });
            }
        }

        let now_inst = Instant::now();
        first_direct_attempt.retain(|p, _| allowed_set.contains(p));
        direct_attempt_idx.retain(|p, _| allowed_set.contains(p));
        last_relay_attempt.retain(|p, _| allowed_set.contains(p));
        relay_route_shared
            .state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .retain(|p, _| allowed_set.contains(p));
        last_standby_dial.retain(|p, _| allowed_set.contains(p));
        last_tcp_attempt.retain(|p, _| allowed_set.contains(p));
        last_direct_upgrade_probe.retain(|p, _| allowed_set.contains(p));
        failed_tcp_pairs
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .retain(|_, t| now_inst.saturating_duration_since(*t) < Duration::from_secs(60));
        tcp_backoff_until
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .retain(|p, until| allowed_set.contains(p) && now_inst < *until);

        if alloc_rotated_for_routes {
            relay_route_shared
                .state
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clear();
        }

        // Proactively renew active/standby relay routes asynchronously based on actual lease expiry.
        if mesh.relay_addr().is_some() && !mesh.force_tcp_relay() {
            for remote in allowed_peers.iter().copied() {
                if mesh.udp_socket().synthetic_addr_for(remote).is_none() {
                    continue;
                }
                let is_primary = mesh.self_peer_id.0 < remote.0;
                let (exp_opt, retry_opt) = relay_route_shared
                    .state
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .get(&remote)
                    .copied()
                    .map_or((None, None), |(e, r)| (Some(e), r));
                let due = alloc_rotated_for_routes
                    || should_renew_relay_route(is_primary, exp_opt, retry_opt, now_inst);
                if due {
                    spawn_relay_route_request(
                        relay_route_shared.clone(),
                        mesh.clone(),
                        control.clone(),
                        ctx.clone(),
                        remote,
                        RelayDialMode::RenewOnly,
                    );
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
                    if !allowed_set.contains(&r.peer_id) {
                        continue;
                    }
                    let exp =
                        relay_route_expiry_instant(r.expires_at_unix_secs, poll_unix, poll_inst);
                    relay_route_shared
                        .state
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .entry(r.peer_id)
                        .and_modify(|(e, _)| *e = exp)
                        .or_insert((exp, None));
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
            for remote in allowed_peers.iter().copied() {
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
                if let Some(synth) = mesh.udp_socket().synthetic_addr_for(remote) {
                    spawn_mesh_dial(
                        mesh.clone(),
                        control.clone(),
                        ctx.clone(),
                        remote,
                        synth,
                        MESH_HANDSHAKE_TIMEOUT,
                    );
                } else {
                    spawn_relay_route_request(
                        relay_route_shared.clone(),
                        mesh.clone(),
                        control.clone(),
                        ctx.clone(),
                        remote,
                        RelayDialMode::DialStandby,
                    );
                }
            }
        }

        let any_needs_tcp = mesh.force_tcp_relay()
            || allowed_peers.iter().any(|p| {
                matches!(
                    mesh.session_path_kind(p, ctx.epoch),
                    None | Some(PathKind::Offline | PathKind::TcpRelay)
                )
            });
        let tcp_poll_interval = if any_needs_tcp {
            SNAPSHOT_POLL_INTERVAL
        } else {
            Duration::from_secs(10)
        };
        if mesh.tcp_bridge_addr().is_some()
            && last_tcp_poll.is_none_or(|t| t.elapsed() >= tcp_poll_interval)
        {
            last_tcp_poll = Some(now_inst);
            if let Ok(tickets) = control.list_tcp_bridge_tickets(ctx.network_id).await {
                for tk in tickets {
                    if !allowed_set.contains(&tk.peer_id) {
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
                    if failed_tcp_pairs
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .contains_key(&tk.pair_id)
                        || tcp_backoff_until
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .get(&tk.peer_id)
                            .is_some_and(|until| now_inst < *until)
                        || mesh.session_count() >= MAX_MESH_SESSIONS
                    {
                        continue;
                    }
                    let dial_when_ok = mesh.self_peer_id.0 < tk.peer_id.0;
                    spawn_tcp_bridge_connect_task(
                        mesh.clone(),
                        control.clone(),
                        ctx.clone(),
                        tk.peer_id,
                        Some(tk),
                        tcp_connecting.clone(),
                        tcp_connect_sem.clone(),
                        failed_tcp_pairs.clone(),
                        tcp_backoff_until.clone(),
                        dial_when_ok,
                    );
                }
            }
        }

        for remote in &allowed_peers {
            if mesh.session_path_kind(remote, ctx.epoch) == Some(PathKind::Direct) {
                first_direct_attempt.remove(remote);
            }
        }
        let dctx = DialSelectContext {
            epoch: ctx.epoch,
            now: now_inst,
            rr_cursor: dial_rr_cursor,
            last_direct_upgrade_probe: &last_direct_upgrade_probe,
        };
        let (mut wanted_dials, mut upgrade_probes, direct_backed_off_peers) =
            select_mesh_dials_and_upgrades(&mesh, &allowed_peers, &dctx);
        let dial_room = MAX_MESH_SESSIONS
            .saturating_sub(mesh.session_count())
            .min(MAX_INFLIGHT_MESH_DIALS);
        wanted_dials.truncate(dial_room);
        upgrade_probes.truncate(MAX_INFLIGHT_MESH_DIALS);
        if !allowed_peers.is_empty() {
            dial_rr_cursor = dial_rr_cursor.wrapping_add(1);
        }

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
                    let addrs: Vec<SocketAddr> = addrs
                        .into_iter()
                        .filter(|a| mesh.can_reach_addr(*a))
                        .collect();
                    if wanted_dials.contains(&remote) && !addrs.is_empty() {
                        first_direct_attempt.entry(remote).or_insert(now_inst);
                        // Fire hole-punch and direct Happy Eyeballs dial immediately without waiting on relay RPC.
                        let udp = mesh.udp_socket().clone();
                        let punch_targets: Vec<SocketAddr> =
                            addrs.iter().copied().take(4).collect();
                        let mut token = [0u8; 8];
                        token.copy_from_slice(&mesh.self_peer_id.0[..8]);
                        if let Ok(punch_permit) = punch_sem.clone().try_acquire_owned() {
                            let m_punch = mesh.clone();
                            let c_punch = control.clone();
                            let punch_epoch = ctx.epoch;
                            tokio::spawn(async move {
                                let _permit = punch_permit;
                                for _ in 0..4 {
                                    if c_punch.active_room_epoch() != Some(punch_epoch)
                                        || !m_punch.is_peer_allowed(&remote)
                                    {
                                        break;
                                    }
                                    for &t in &punch_targets {
                                        let _ = udp.send_hole_punch(t, token).await;
                                    }
                                    tokio::time::sleep(Duration::from_millis(15)).await;
                                }
                            });
                        }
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
                        if addrs.len() > 1
                            && let Ok(stagger_permit) = stagger_sem.clone().try_acquire_owned()
                        {
                            let second = addrs[(*idx) % addrs.len()];
                            let m2 = mesh.clone();
                            let c2 = control.clone();
                            let ctx2 = ctx.clone();
                            tokio::spawn(async move {
                                let _permit = stagger_permit;
                                tokio::time::sleep(Duration::from_millis(60)).await;
                                if c2.active_room_epoch() == Some(ctx2.epoch)
                                    && m2.is_peer_allowed(&remote)
                                    && !m2.has_live_session(&remote, ctx2.epoch)
                                {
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
                        // Pre-install standby relay route asynchronously in parallel.
                        if mesh.relay_addr().is_some()
                            && mesh.udp_socket().synthetic_addr_for(remote).is_none()
                            && mesh.self_peer_id.0 < remote.0
                            && last_relay_attempt
                                .get(&remote)
                                .is_none_or(|t| t.elapsed() >= Duration::from_secs(2))
                        {
                            last_relay_attempt.insert(remote, now_inst);
                            spawn_relay_route_request(
                                relay_route_shared.clone(),
                                mesh.clone(),
                                control.clone(),
                                ctx.clone(),
                                remote,
                                RelayDialMode::PreinstallOnly,
                            );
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
                        } else {
                            spawn_relay_route_request(
                                relay_route_shared.clone(),
                                mesh.clone(),
                                control.clone(),
                                ctx.clone(),
                                remote,
                                RelayDialMode::DialFallback,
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
                    if tcp_due
                        && tcp_cooldown_ok
                        && mesh.self_peer_id.0 < remote.0
                        && mesh.session_count() < MAX_MESH_SESSIONS
                        && !tcp_backoff_until
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .get(&remote)
                            .is_some_and(|until| now_inst < *until)
                    {
                        if spawn_tcp_bridge_connect_task(
                            mesh.clone(),
                            control.clone(),
                            ctx.clone(),
                            remote,
                            None,
                            tcp_connecting.clone(),
                            tcp_connect_sem.clone(),
                            failed_tcp_pairs.clone(),
                            tcp_backoff_until.clone(),
                            true,
                        ) {
                            last_tcp_attempt.insert(remote, now_inst);
                        }
                    }
                }
            }
        }
    }
}

async fn select_lower_rtt_relay(
    primary: Option<SocketAddr>,
    peer_relay: Option<SocketAddr>,
) -> Option<SocketAddr> {
    let (Some(p), Some(alt)) = (primary, peer_relay) else {
        return primary.or(peer_relay);
    };
    if p == alt {
        return Some(p);
    }
    let probe = |addr: SocketAddr| async move {
        let bind = if addr.is_ipv6() {
            SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
        } else {
            SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
        };
        let sock = RelayMuxUdpSocket::bind(bind).ok()?;
        let t0 = Instant::now();
        sock.discover_reflexive_addr(addr, Duration::from_millis(600))
            .await
            .ok()
            .map(|_| (addr, t0.elapsed()))
    };
    let (rp, ra) = tokio::join!(probe(p), probe(alt));
    match (rp, ra) {
        (Some((a, da)), Some((b, db))) => Some(if db < da { b } else { a }),
        (Some((a, _)), None) => Some(a),
        (None, Some((b, _))) => Some(b),
        (None, None) => Some(p),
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
            let selected_relay = match config.relay_addr {
                Some(explicit) => Some(explicit),
                None => {
                    let primary = nc.relay_udp_endpoint.and_then(|s| s.parse().ok());
                    let peer_relay = nc.peer_relay_udp_endpoint.and_then(|s| s.parse().ok());
                    select_lower_rtt_relay(primary, peer_relay).await
                }
            };
            (
                selected_relay,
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
    installer_shutdown: Arc<tokio::sync::Notify>,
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
                        Ok(ApplyOutcome::InstallerLaunched { from, to }) => {
                            tracing::info!(from = %from, to = %to, "ara-client installer launched; exiting without self-restart");
                            installer_shutdown.notify_one();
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
        .worker_threads(
            std::thread::available_parallelism()
                .map(|n| n.get().clamp(2, 4))
                .unwrap_or(2),
        )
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
                m.set_exit_config(crate::exit_nat::ExitConfig {
                    allow_exit: config.allow_exit,
                    allow_local_ports: config.exit_allow_local_ports.clone(),
                });
                {
                    let mut svc = service.lock().await;
                    svc.backend_mut().attach_repair_hook(m.repair_hook(c.clone()));
                    svc.backend_mut().attach_lan_discovery_flag(m.lan_discovery_flag());
                    let m_status = m.clone();
                    svc.backend_mut().attach_runtime_v3_status_hook(Arc::new(move |info| {
                        let ec = m_status.exit_config();
                        let lc = m_status.lan_discovery_config();
                        let ap = m_status.app_route_policy();
                        let exit_caps = m_status.peer_exit_capable();
                        info.allow_exit = ec.allow_exit;
                        info.app_route_mode = ap.mode as u32;
                        info.exit_peer_id = ap.exit_peer_id.map(|p| Bytes::copy_from_slice(&p.0));
                        info.dns_via_exit = ap.dns_via_exit;
                        info.extra_lan_ports =
                            lc.extra_udp_ports.into_iter().map(u32::from).collect();
                        info.allow_mdns = lc.allow_mdns;
                        info.app_route_paths = ap.app_paths;
                        for pm in &mut info.peer_meta {
                            if let Ok(raw) = <[u8; 32]>::try_from(pm.peer_id.as_ref()) {
                                pm.exit_capable = exit_caps.contains(&PeerId(raw));
                            }
                        }
                    }));
                    let m_pol = m.clone();
                    let m_prev = m.clone();
                    svc.backend_mut()
                        .attach_policy_preview_hook(Arc::new(move |next| m_prev.preview_policy(next)));
                    svc.backend_mut()
                        .attach_policy_hook(Arc::new(move |next| m_pol.apply_policy(next)));
                }
                if let Some(joined) = initial_room {
                    if joined.peers.len() > MAX_DAEMON_PEERS {
                        return Err(io::Error::other("room member count exceeds daemon limit"));
                    }
                    c.install_room(&joined).map_err(|e| io::Error::other(format!("install_room failed: {e:?}")))?;
                    let mut svc = service.lock().await;
                    svc.backend_mut()
                        .set_verified_room(joined.room_name, joined.room_code, joined.peers)
                        .map_err(|e| io::Error::other(format!("failed to register room peers: {e:?}")))?;
                    sync_identity_info(&mut svc, c);
                } else if let Some(name) = config.initial_create_room.as_deref() {
                    let epoch = c.begin_room_op();
                    let joined = c
                        .create_room_with_subnet(epoch, name, config.initial_subnet_cidr.as_deref())
                        .await
                        .map_err(|e| io::Error::other(format!("CreateRoom failed: {e:?}")))?;
                    if joined.peers.len() > MAX_DAEMON_PEERS {
                        return Err(io::Error::other("room member count exceeds daemon limit"));
                    }
                    c.install_room(&joined)
                        .map_err(|e| io::Error::other(format!("install_room failed: {e:?}")))?;
                    if !config.signal_ready
                        && let Some(code) = joined.room_code.as_deref()
                    {
                        println!("room_code={code}");
                    }
                    let mut svc = service.lock().await;
                    svc.backend_mut()
                        .set_verified_room(joined.room_name, joined.room_code, joined.peers)
                        .map_err(|e| io::Error::other(format!("failed to register room peers: {e:?}")))?;
                    sync_identity_info(&mut svc, c);
                } else if let Some(code) = config.initial_join_room_code.as_deref() {
                    let epoch = c.begin_room_op();
                    let joined = c
                        .join_room(epoch, code)
                        .await
                        .map_err(|e| io::Error::other(format!("JoinRoom failed: {e:?}")))?;
                    if joined.peers.len() > MAX_DAEMON_PEERS {
                        return Err(io::Error::other("room member count exceeds daemon limit"));
                    }
                    c.install_room(&joined)
                        .map_err(|e| io::Error::other(format!("install_room failed: {e:?}")))?;
                    let mut svc = service.lock().await;
                    svc.backend_mut()
                        .set_verified_room(joined.room_name, None, joined.peers)
                        .map_err(|e| io::Error::other(format!("failed to register room peers: {e:?}")))?;
                    sync_identity_info(&mut svc, c);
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
        let installer_shutdown = Arc::new(tokio::sync::Notify::new());
        let update_task = (config.update_check_interval_secs > 0).then(|| {
            tokio::spawn(run_daemon_update_loop(
                service.clone(),
                control.clone(),
                config.auto_update,
                config.update_check_interval_secs,
                update_shutdown.clone(),
                installer_shutdown.clone(),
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
                _ = installer_shutdown.notified() => break false,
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
        .worker_threads(
            std::thread::available_parallelism()
                .map(|n| n.get().clamp(2, 4))
                .unwrap_or(2),
        )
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
                m.set_exit_config(crate::exit_nat::ExitConfig {
                    allow_exit: config.allow_exit,
                    allow_local_ports: config.exit_allow_local_ports.clone(),
                });
                {
                    let mut svc = service.lock().await;
                    svc.backend_mut().attach_repair_hook(m.repair_hook(c.clone()));
                    svc.backend_mut().attach_lan_discovery_flag(m.lan_discovery_flag());
                    let m_status = m.clone();
                    svc.backend_mut().attach_runtime_v3_status_hook(Arc::new(move |info| {
                        let ec = m_status.exit_config();
                        let lc = m_status.lan_discovery_config();
                        let ap = m_status.app_route_policy();
                        let exit_caps = m_status.peer_exit_capable();
                        info.allow_exit = ec.allow_exit;
                        info.app_route_mode = ap.mode as u32;
                        info.exit_peer_id = ap.exit_peer_id.map(|p| Bytes::copy_from_slice(&p.0));
                        info.dns_via_exit = ap.dns_via_exit;
                        info.extra_lan_ports =
                            lc.extra_udp_ports.into_iter().map(u32::from).collect();
                        info.allow_mdns = lc.allow_mdns;
                        info.app_route_paths = ap.app_paths;
                        for pm in &mut info.peer_meta {
                            if let Ok(raw) = <[u8; 32]>::try_from(pm.peer_id.as_ref()) {
                                pm.exit_capable = exit_caps.contains(&PeerId(raw));
                            }
                        }
                    }));
                    let m_pol = m.clone();
                    let m_prev = m.clone();
                    svc.backend_mut()
                        .attach_policy_preview_hook(Arc::new(move |next| m_prev.preview_policy(next)));
                    svc.backend_mut()
                        .attach_policy_hook(Arc::new(move |next| m_pol.apply_policy(next)));
                }
                if let Some(joined) = initial_room {
                    if joined.peers.len() > MAX_DAEMON_PEERS {
                        return Err(io::Error::other("room member count exceeds daemon limit"));
                    }
                    c.install_room(&joined).map_err(|e| io::Error::other(format!("install_room failed: {e:?}")))?;
                    let mut svc = service.lock().await;
                    svc.backend_mut()
                        .set_verified_room(joined.room_name, joined.room_code, joined.peers)
                        .map_err(|e| io::Error::other(format!("failed to register room peers: {e:?}")))?;
                    sync_identity_info(&mut svc, c);
                } else if let Some(name) = config.initial_create_room.as_deref() {
                    let epoch = c.begin_room_op();
                    let joined = c
                        .create_room_with_subnet(epoch, name, config.initial_subnet_cidr.as_deref())
                        .await
                        .map_err(|e| io::Error::other(format!("CreateRoom failed: {e:?}")))?;
                    if joined.peers.len() > MAX_DAEMON_PEERS {
                        return Err(io::Error::other("room member count exceeds daemon limit"));
                    }
                    c.install_room(&joined)
                        .map_err(|e| io::Error::other(format!("install_room failed: {e:?}")))?;
                    if !config.signal_ready
                        && let Some(code) = joined.room_code.as_deref()
                    {
                        println!("room_code={code}");
                    }
                    let mut svc = service.lock().await;
                    svc.backend_mut()
                        .set_verified_room(joined.room_name, joined.room_code, joined.peers)
                        .map_err(|e| io::Error::other(format!("failed to register room peers: {e:?}")))?;
                    sync_identity_info(&mut svc, c);
                } else if let Some(code) = config.initial_join_room_code.as_deref() {
                    let epoch = c.begin_room_op();
                    let joined = c
                        .join_room(epoch, code)
                        .await
                        .map_err(|e| io::Error::other(format!("JoinRoom failed: {e:?}")))?;
                    if joined.peers.len() > MAX_DAEMON_PEERS {
                        return Err(io::Error::other("room member count exceeds daemon limit"));
                    }
                    c.install_room(&joined)
                        .map_err(|e| io::Error::other(format!("install_room failed: {e:?}")))?;
                    let mut svc = service.lock().await;
                    svc.backend_mut()
                        .set_verified_room(joined.room_name, None, joined.peers)
                        .map_err(|e| io::Error::other(format!("failed to register room peers: {e:?}")))?;
                    sync_identity_info(&mut svc, c);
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
                installer_exit.clone(),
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
            receipt_confirm_only: false,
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

    #[test]
    fn perf05_dedup_lru_eviction_handles_300_short_flows_without_reinjecting_active_flow() {
        let windows: PeerDedupWindows = Arc::new(StdMutex::new(HashMap::new()));
        let peer = PeerId([0x11; 32]);
        let t0 = Instant::now();
        // Insert 300 older short flows, refreshing active FlowId(1) halfway and at the end.
        assert!(accept_redundant_tun_packet_at(
            &windows,
            peer,
            FlowId(1),
            100,
            t0 + Duration::from_millis(500)
        ));
        for fid in 2..=301u32 {
            let ts = t0 + Duration::from_millis(u64::from(fid));
            assert!(accept_redundant_tun_packet_at(
                &windows,
                peer,
                FlowId(fid),
                1,
                ts
            ));
        }
        let guard = windows.lock().unwrap();
        assert_eq!(guard[&peer].len(), REDUNDANCY_MAX_FLOWS_PER_PEER);
        assert!(guard[&peer].contains_key(&FlowId(1)));
        drop(guard);
        // Active FlowId(1) must NOT be re-injected on duplicate seq 100.
        assert!(!accept_redundant_tun_packet_at(
            &windows,
            peer,
            FlowId(1),
            100,
            t0 + Duration::from_millis(600)
        ));
    }

    #[test]
    fn perf04_mtu_fragmentation_1280_1500_drop_ooo_dup_timeout_and_reasm_cap() {
        let peer = PeerId([0x22; 32]);
        let net = [0x33; 16];
        let mut seq = 0u64;
        for pkt_len in [1280usize, 1500usize] {
            let mut raw = vec![0x45u8; pkt_len];
            raw[0] = 0x45;
            raw[2..4].copy_from_slice(&(pkt_len as u16).to_be_bytes());
            let frames = encode_tun_datagrams(&raw, 1200, &mut seq).unwrap();
            assert!(frames.len() >= 2);
            let mut table = ReassemblyTable::default();
            let t0 = Instant::now();
            // Deliver out-of-order + duplicate first fragment.
            assert!(
                table
                    .receive(net, peer, 1, frames[1].slice(1..), t0)
                    .unwrap()
                    .is_none()
            );
            assert!(
                table
                    .receive(net, peer, 1, frames[1].slice(1..), t0)
                    .unwrap()
                    .is_none()
            );
            let done = table
                .receive(net, peer, 1, frames[0].slice(1..), t0)
                .unwrap()
                .expect("reassembled payload");
            assert_eq!(done.1.as_ref(), raw.as_slice());
            // Drop final fragment -> expires and frees table cleanly.
            let frames2 = encode_tun_datagrams(&raw, 1200, &mut seq).unwrap();
            assert!(
                table
                    .receive(net, peer, 1, frames2[0].slice(1..), t0)
                    .unwrap()
                    .is_none()
            );
            table.expire(t0 + ara_core::fragment::REASSEMBLY_TTL + Duration::from_millis(1));
            assert!(table.expired_frames() >= 1);
        }
        // Fast parse_ip_endpoints rejects truncated/invalid headers.
        assert!(crate::peer_tun::parse_ip_endpoints(&[0x45, 0x00]).is_none());
        assert!(crate::peer_tun::parse_ip_endpoints(&[0x41; 20]).is_none());
    }

    #[test]
    fn perf05_dual_path_feedback_records_before_dedup_rejects_rtt_as_on_time_and_trips_breaker() {
        use ara_core::redundancy::BreakerReason;
        let peer = PeerId([0x44; 32]);
        let flow = FlowId(7);
        let t0 = Instant::now();
        let mut gate = RedundancyBudgetGate::default();
        // LowLatencyOnTime must reject missing clock or unverified clock.
        for clk in [
            None,
            Some(ClockMapping {
                epoch: 1,
                valid_from: t0,
                valid_until: t0 + Duration::from_secs(5),
                max_error: Duration::from_millis(1),
                verified: false,
            }),
        ] {
            let res = gate.check_admit(CopyRequest {
                peer_id: peer,
                flow_id: flow,
                class: TrafficClass::Realtime,
                payload_len: 100,
                wire_bytes: 113,
                primary_committed: true,
                backup_mtu_fits: true,
                goal: RedundancyGoal::LowLatencyOnTime,
                shared_fate: false,
                independent_loss_confirmed: true,
                backup_prop_lower: Some(Duration::from_millis(5)),
                clock: clk,
                now: t0,
            });
            assert!(res.is_err());
        }

        // Record arrival on both paths before dedup -> VerifyRequest sees both Arrived.
        let mut log = ReceiverArrivalLog::with_tracking_start(1, 0);
        assert_eq!(log.record_arrival(flow, 1, PathId(10), 100, t0), Ok(true));
        assert_eq!(log.record_arrival(flow, 1, PathId(20), 120, t0), Ok(true));
        let fb = log
            .answer_verify_request(
                flow,
                1,
                1,
                &[VerifyEntry {
                    primary: PathId(10),
                    backup: PathId(20),
                    planned_ns: 0,
                }],
                2_000_000_000,
                t0 + Duration::from_secs(2),
            )
            .unwrap();
        let ControlRecord::DeliveryFeedback { items, .. } = fb else {
            panic!("expected DeliveryFeedback");
        };
        // AutoFinalDelivery accepts unverified clock epoch != 0 and trips ZeroGainTwoGroups after 2 zero-gain windows.
        let mut ctrl = RedundancyController::new(RedundancyGoal::AutoFinalDelivery);
        let unverified_clk = ClockMapping {
            epoch: 1,
            valid_from: t0,
            valid_until: t0 + Duration::from_secs(5),
            max_error: Duration::ZERO,
            verified: false,
        };
        for seq in [1u64, 2] {
            ctrl.record_sent_pair(
                flow,
                seq,
                PathId(10),
                PathId(20),
                t0,
                0,
                Duration::from_millis(200),
                unverified_clk,
            )
            .unwrap();
            ctrl.apply_feedback(flow, seq, 1, &items).unwrap();
            let _ = ctrl.settle_group(t0 + Duration::from_secs(2));
        }
        assert_eq!(ctrl.breaker(), Some(BreakerReason::ZeroGainTwoGroups));
    }

    async fn make_loopback_bound_pair_with_verifiers(
        key_a: &ara_identity::DeviceKey,
        key_b: &ara_identity::DeviceKey,
        net: [u8; 16],
        ta: &Arc<RwLock<ara_identity::SnapshotVerifier>>,
        tb: &Arc<RwLock<ara_identity::SnapshotVerifier>>,
    ) -> (Arc<BoundQuinnSession>, Arc<BoundQuinnSession>) {
        let allow_a: PeerAllowlist = Arc::new(RwLock::new(HashSet::from([key_b.peer_id()])));
        let allow_b: PeerAllowlist = Arc::new(RwLock::new(HashSet::from([key_a.peer_id()])));
        let (sa, ca) = quinn_mesh_configs(key_a, allow_a, ALPN_PEER_QB).unwrap();
        let (sb, cb) = quinn_mesh_configs(key_b, allow_b, ALPN_PEER_QB).unwrap();
        let ep_a = PeerQuinnEndpoint::dual("127.0.0.1:0".parse().unwrap(), sa, ca).unwrap();
        let ep_b = PeerQuinnEndpoint::dual("127.0.0.1:0".parse().unwrap(), sb, cb).unwrap();
        let addr_b = ep_b.local_addr().unwrap();
        let pa = key_a.peer_id();
        let pb = key_b.peer_id();
        let (res_a, res_b) = tokio::join!(
            async {
                let s = ep_a.connect(addr_b, Duration::from_secs(3)).await.unwrap();
                let ctx = s.room_bind_context(pa, net).unwrap();
                s.authorize_with_lock(key_a, ctx, ta, Duration::from_secs(3))
                    .await
                    .unwrap()
            },
            async {
                let inc = ep_b.accept_incoming().await.unwrap();
                let s = inc.establish(Duration::from_secs(3)).await.unwrap();
                let ctx = s.room_bind_context(pb, net).unwrap();
                s.authorize_with_lock(key_b, ctx, tb, Duration::from_secs(3))
                    .await
                    .unwrap()
            }
        );
        (Arc::new(res_a), Arc::new(res_b))
    }

    async fn make_loopback_bound_pair(
        key_a: &ara_identity::DeviceKey,
        key_b: &ara_identity::DeviceKey,
        net: [u8; 16],
    ) -> (Arc<BoundQuinnSession>, Arc<BoundQuinnSession>) {
        let auth = ara_identity::DeviceKey::generate().unwrap();
        let now = unix_now_secs();
        let snap = ara_proto::control::NetworkSnapshot {
            network_id: net.to_vec().into(),
            version: 1,
            expires_at_unix_secs: now + 60,
            members: [key_a.peer_id(), key_b.peer_id()]
                .iter()
                .enumerate()
                .map(|(i, id)| ara_proto::control::Member {
                    peer_id: id.0.to_vec().into(),
                    virtual_ip: vec![10, 42, 0, i as u8 + 1].into(),
                    allow_files: true,
                })
                .collect(),
            subnet_cidr: None,
            denied_pairs: Vec::new(),
        };
        let signed = auth.sign_snapshot(&snap).unwrap();
        let mut ta = ara_identity::SnapshotVerifier::new(auth.peer_id(), net, 0).unwrap();
        ta.apply(&signed, now).unwrap();
        let mut tb = ara_identity::SnapshotVerifier::new(auth.peer_id(), net, 0).unwrap();
        tb.apply(&signed, now).unwrap();
        let ta = Arc::new(RwLock::new(ta));
        let tb = Arc::new(RwLock::new(tb));
        make_loopback_bound_pair_with_verifiers(key_a, key_b, net, &ta, &tb).await
    }

    #[tokio::test]
    async fn perf03_candidate_family_filtering_ipv4_only_ipv6_only_and_dual_stack() {
        let v4_addr: SocketAddr = "203.0.113.1:40000".parse().unwrap();
        let v6_addr: SocketAddr = "[2001:db8::1]:40000".parse().unwrap();

        let v4_sock = RelayMuxUdpSocket::bind("127.0.0.1:0".parse().unwrap()).unwrap();
        assert!(!v4_sock.is_dual_stack());
        assert!(v4_sock.can_reach_addr(v4_addr));
        assert!(!v4_sock.can_reach_addr(v6_addr));

        if let Ok(v6_sock) = RelayMuxUdpSocket::bind("[::1]:0".parse().unwrap()) {
            assert!(!v6_sock.is_dual_stack());
            assert!(v6_sock.can_reach_addr(v6_addr));
            assert!(!v6_sock.can_reach_addr(v4_addr));
        }
        if let Ok(any_v6) = RelayMuxUdpSocket::bind("[::]:0".parse().unwrap()) {
            assert!(any_v6.can_reach_addr(v6_addr));
            assert_eq!(any_v6.can_reach_addr(v4_addr), any_v6.is_dual_stack());
        }
    }

    #[tokio::test]
    async fn perf03_unidirectional_blackhole_detected_despite_reverse_traffic_and_high_jitter_survives()
     {
        let key_a = ara_identity::DeviceKey::from_seed(&[0xa1; 32]);
        let key_b = ara_identity::DeviceKey::from_seed(&[0xa2; 32]);
        let (sess_a, sess_b) = make_loopback_bound_pair(&key_a, &key_b, [0x31; 16]).await;
        let notify = Arc::new(tokio::sync::Notify::new());
        let backoff = Arc::new(StdMutex::new(HashMap::new()));
        let next_dial = Arc::new(StdMutex::new(HashMap::new()));
        spawn_session_datagram_loop(
            key_b.peer_id(),
            1,
            10,
            PathKind::Direct,
            sess_a.clone(),
            Arc::new(StdMutex::new(HashMap::new())),
            Arc::new(StdMutex::new(None)),
            Arc::new(AtomicU64::new(1)),
            Arc::new(AtomicBool::new(false)),
            Arc::new(StdMutex::new(
                crate::lan_discovery::LanDiscoveryConfig::default(),
            )),
            Arc::new(StdMutex::new(
                crate::lan_discovery::LanDiscoveryLimiter::new(Instant::now()),
            )),
            Arc::new(StdMutex::new(crate::exit_nat::ExitConfig::default())),
            Arc::new(crate::exit_nat::ExitUdpNat::new()),
            Arc::new(crate::exit_nat::ClientExitUdpTable::new()),
            Arc::new(StdMutex::new(HashMap::new())),
            watch::channel(HashSet::new()).1,
            Arc::new(StdMutex::new(HashMap::new())),
            Arc::new(StdMutex::new(HashMap::new())),
            Arc::new(StdMutex::new(MetricsCollector::default())),
            watch::channel(true).1,
            Arc::new(StdMutex::new(Some("127.0.0.1:4443".parse().unwrap()))),
            next_dial,
            backoff.clone(),
            notify.clone(),
            Instant::now(),
            SharedMemoryBudget::new(),
        );
        // Peer B floods reverse data B->A while never answering 0x50 pings (unidirectional blackhole).
        let spam_b = sess_b.clone();
        let spam_task = tokio::spawn(async move {
            loop {
                let _ = spam_b.try_send_datagram(Bytes::from_static(&[TUN_FRAME_RAW, 1, 2, 3]));
                tokio::time::sleep(Duration::from_millis(30)).await;
            }
        });
        tokio::time::timeout(Duration::from_secs(4), notify.notified())
            .await
            .expect("unidirectional blackhole must trigger failover despite reverse traffic");
        assert!(sess_a.is_closed());
        assert!(backoff.lock().unwrap().contains_key(&key_b.peer_id()));
        spam_task.abort();

        // Healthy jittery echo (alternating 15 ms / 140 ms) keeps Direct session alive.
        let (ok_a, ok_b) = make_loopback_bound_pair(&key_a, &key_b, [0x32; 16]).await;
        let ok_notify = Arc::new(tokio::sync::Notify::new());
        spawn_session_datagram_loop(
            key_b.peer_id(),
            1,
            11,
            PathKind::Direct,
            ok_a.clone(),
            Arc::new(StdMutex::new(HashMap::new())),
            Arc::new(StdMutex::new(None)),
            Arc::new(AtomicU64::new(1)),
            Arc::new(AtomicBool::new(false)),
            Arc::new(StdMutex::new(
                crate::lan_discovery::LanDiscoveryConfig::default(),
            )),
            Arc::new(StdMutex::new(
                crate::lan_discovery::LanDiscoveryLimiter::new(Instant::now()),
            )),
            Arc::new(StdMutex::new(crate::exit_nat::ExitConfig::default())),
            Arc::new(crate::exit_nat::ExitUdpNat::new()),
            Arc::new(crate::exit_nat::ClientExitUdpTable::new()),
            Arc::new(StdMutex::new(HashMap::new())),
            watch::channel(HashSet::new()).1,
            Arc::new(StdMutex::new(HashMap::new())),
            Arc::new(StdMutex::new(HashMap::new())),
            Arc::new(StdMutex::new(MetricsCollector::default())),
            watch::channel(true).1,
            Arc::new(StdMutex::new(Some("127.0.0.1:4443".parse().unwrap()))),
            Arc::new(StdMutex::new(HashMap::new())),
            Arc::new(StdMutex::new(HashMap::new())),
            ok_notify,
            Instant::now(),
            SharedMemoryBudget::new(),
        );
        let echo_b = ok_b.clone();
        let echo_task = tokio::spawn(async move {
            let mut flip = false;
            while let Ok(dg) = echo_b.read_datagram().await {
                if dg.len() == 9 && dg[0] == 0x50 {
                    flip = !flip;
                    let delay = if flip { 15 } else { 140 };
                    let mut pong = [0u8; 9];
                    pong[0] = 0x51;
                    pong[1..9].copy_from_slice(&dg[1..9]);
                    let b = echo_b.clone();
                    tokio::spawn(async move {
                        tokio::time::sleep(Duration::from_millis(delay)).await;
                        let _ = b.try_send_datagram(Bytes::copy_from_slice(&pong));
                    });
                }
            }
        });
        tokio::time::sleep(Duration::from_millis(1_500)).await;
        assert!(!ok_a.is_closed(), "jittery healthy pings must stay alive");
        echo_task.abort();
        ok_a.close(ErrorCode::NotFound);
    }

    #[tokio::test]
    async fn perf03_soft_switch_degraded_direct_to_relay_jitter_stability_and_recovery_switchback()
    {
        let mut cfg = ara_control::ControlConfig::new(
            "r1",
            ara_identity::DeviceKey::from_seed(&[0xc5; 32]),
            [0xc6; 32],
        );
        cfg.isolated_development = true;
        let app = ara_control::build_router(ara_control::ControlState::new(
            ara_control::Store::open_in_memory().await.unwrap(),
            cfg,
        ));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let _ = axum::serve(
                listener,
                app.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await;
        });
        let ep = ControlEndpoint::parse(&format!("http://{addr}")).unwrap();
        let dir = std::env::temp_dir().join(format!("ara-ss-unit-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let (ctrl, _) = ControlBridge::connect_with_passkey(&dir, ep, "a", None, None)
            .await
            .unwrap();
        let mesh = PeerMesh::bind_for_control(&ctrl).unwrap();
        let key_a = ara_identity::DeviceKey::from_seed(&[0xb1; 32]);
        let key_b = ara_identity::DeviceKey::from_seed(&[0xb2; 32]);
        let peer_b = key_b.peer_id();
        let (direct_a, _direct_b) = make_loopback_bound_pair(&key_a, &key_b, [0x41; 16]).await;
        let (relay_a, _relay_b) = make_loopback_bound_pair(&key_a, &key_b, [0x42; 16]).await;
        let (direct_rejoin, _direct_rejoin_b) =
            make_loopback_bound_pair(&key_a, &key_b, [0x43; 16]).await;
        let direct_rejoin_inner = Arc::try_unwrap(direct_rejoin).ok();
        mesh.active_epoch.store(1, Ordering::Release);
        mesh.set_allowlist(&[peer_b]);
        mesh.sessions.lock().unwrap().insert(
            peer_b,
            ActiveMeshSession {
                conn_gen: 1,
                room_epoch: 1,
                path_id: 1,
                path_kind: PathKind::Direct,
                quality_promoted: false,
                session: direct_a,
                last_rtt_ms: None,
                jitter_ms: 0,
                role_tx: watch::channel(true).0,
            },
        );
        mesh.standby_sessions.lock().unwrap().insert(
            peer_b,
            ActiveMeshSession {
                conn_gen: 2,
                room_epoch: 1,
                path_id: 2,
                path_kind: PathKind::UdpRelay,
                quality_promoted: false,
                session: relay_a,
                last_rtt_ms: None,
                jitter_ms: 0,
                role_tx: watch::channel(false).0,
            },
        );

        let rt = |miss_ppm, p99_us| WindowMetric::Realtime { miss_ppm, p99_us };
        // 5 baseline windows establish fluctuation bound (~5 ms); Direct stays primary.
        for i in 0..5 {
            assert!(!mesh.evaluate_soft_switch_pair(
                peer_b,
                1,
                rt(0, 30_000 + (i % 2) * 5_000),
                rt(0, 35_000),
            ));
        }
        // Single transient jitter spike does NOT flip paths.
        assert!(!mesh.evaluate_soft_switch_pair(peer_b, 1, rt(0, 200_000), rt(0, 35_000)));
        assert!(!mesh.evaluate_soft_switch_pair(peer_b, 1, rt(0, 30_000), rt(0, 35_000)));
        assert_eq!(mesh.session_path_kind(&peer_b, 1), Some(PathKind::Direct));

        // 5 settling degraded Direct windows absorb the step cliff, then 3 consecutive wins promote UdpRelay.
        for _ in 0..5 {
            assert!(!mesh.evaluate_soft_switch_pair(
                peer_b,
                1,
                rt(150_000, 200_000),
                rt(0, 35_000)
            ));
        }
        assert!(!mesh.evaluate_soft_switch_pair(peer_b, 1, rt(150_000, 200_000), rt(0, 35_000)));
        assert!(!mesh.evaluate_soft_switch_pair(peer_b, 1, rt(150_000, 200_000), rt(0, 35_000)));
        assert!(mesh.evaluate_soft_switch_pair(peer_b, 1, rt(150_000, 200_000), rt(0, 35_000)));
        assert_eq!(mesh.session_path_kind(&peer_b, 1), Some(PathKind::UdpRelay));
        assert!(mesh.sessions.lock().unwrap()[&peer_b].quality_promoted);

        // Forced relay blocks soft switchback even when Direct looks cleaner.
        mesh.set_force_relay(true);
        for _ in 0..8 {
            assert!(!mesh.evaluate_soft_switch_pair(peer_b, 1, rt(0, 60_000), rt(0, 15_000)));
        }
        mesh.set_force_relay(false);

        // Verify insert_session does NOT clobber quality-promoted Relay with a newly dialed Direct.
        if let Some(rejoin) = direct_rejoin_inner {
            assert!(matches!(
                mesh.insert_session(peer_b, 1, rejoin),
                Ok(()) | Err(ErrorCode::Busy)
            ));
        }
        {
            let g = mesh.sessions.lock().unwrap();
            let st = mesh.standby_sessions.lock().unwrap();
            assert_eq!(g[&peer_b].path_kind, PathKind::UdpRelay);
            assert!(g[&peer_b].quality_promoted);
            assert_eq!(st[&peer_b].path_kind, PathKind::Direct);
        }

        // 5 settling recovery windows + 3 consecutive wins switch back to Direct and clear quality_promoted.
        for _ in 0..5 {
            assert!(!mesh.evaluate_soft_switch_pair(peer_b, 1, rt(0, 120_000), rt(0, 15_000)));
        }
        assert!(!mesh.evaluate_soft_switch_pair(peer_b, 1, rt(0, 120_000), rt(0, 15_000)));
        assert!(!mesh.evaluate_soft_switch_pair(peer_b, 1, rt(0, 120_000), rt(0, 15_000)));
        assert!(mesh.evaluate_soft_switch_pair(peer_b, 1, rt(0, 120_000), rt(0, 15_000)));
        assert_eq!(mesh.session_path_kind(&peer_b, 1), Some(PathKind::Direct));
        assert!(!mesh.sessions.lock().unwrap()[&peer_b].quality_promoted);

        mesh.shutdown();
        srv.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn perf07_full_capacity_64_allows_direct_upgrade_prevents_starvation_and_reports_busy_overload()
     {
        let mut cfg = ara_control::ControlConfig::new(
            "r1",
            ara_identity::DeviceKey::from_seed(&[0xd1; 32]),
            [0xd2; 32],
        );
        cfg.isolated_development = true;
        let app = ara_control::build_router(ara_control::ControlState::new(
            ara_control::Store::open_in_memory().await.unwrap(),
            cfg,
        ));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let _ = axum::serve(
                listener,
                app.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await;
        });
        let ep = ControlEndpoint::parse(&format!("http://{addr}")).unwrap();
        let dir = std::env::temp_dir().join(format!("ara-p07-cap-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let (ctrl, _) = ControlBridge::connect_with_passkey(&dir, ep, "a", None, None)
            .await
            .unwrap();
        let mesh = PeerMesh::bind_for_control(&ctrl).unwrap();
        let key_a = ara_identity::DeviceKey::from_seed(&[0xe1; 32]);
        let key_b = ara_identity::DeviceKey::from_seed(&[0xe2; 32]);
        let peers: Vec<PeerId> = (0..=MAX_MESH_SESSIONS)
            .map(|i| {
                let mut seed = [0x55u8; 32];
                seed[0] = i as u8;
                seed[1] = (i >> 8) as u8;
                ara_identity::DeviceKey::from_seed(&seed).peer_id()
            })
            .collect();
        let now = unix_now_secs();
        let auth = ara_identity::DeviceKey::generate().unwrap();
        let net = [0x71; 16];
        let mut members: Vec<ara_proto::control::Member> = peers
            .iter()
            .enumerate()
            .map(|(i, p)| ara_proto::control::Member {
                peer_id: p.0.to_vec().into(),
                virtual_ip: vec![10, 44, (i / 200) as u8, (i % 200 + 1) as u8].into(),
                allow_files: false,
            })
            .collect();
        members.push(ara_proto::control::Member {
            peer_id: key_a.peer_id().0.to_vec().into(),
            virtual_ip: vec![10, 44, 200, 1].into(),
            allow_files: false,
        });
        members.push(ara_proto::control::Member {
            peer_id: key_b.peer_id().0.to_vec().into(),
            virtual_ip: vec![10, 44, 200, 2].into(),
            allow_files: false,
        });
        let snap = ara_proto::control::NetworkSnapshot {
            network_id: net.to_vec().into(),
            version: 1,
            expires_at_unix_secs: now + 60,
            members,
            subnet_cidr: None,
            denied_pairs: Vec::new(),
        };
        let signed = auth.sign_snapshot(&snap).unwrap();
        let mut ta = ara_identity::SnapshotVerifier::new(auth.peer_id(), net, 0).unwrap();
        ta.apply(&signed, now).unwrap();
        let mut tb = ara_identity::SnapshotVerifier::new(auth.peer_id(), net, 0).unwrap();
        tb.apply(&signed, now).unwrap();
        let ta = Arc::new(RwLock::new(ta));
        let tb = Arc::new(RwLock::new(tb));
        let (live_a, _live_b) =
            make_loopback_bound_pair_with_verifiers(&key_a, &key_b, net, &ta, &tb).await;
        let (sess_65, _sess_65_b) = make_loopback_bound_pair(&key_a, &key_b, [0x72; 16]).await;
        let (up_direct, _up_direct_b) = make_loopback_bound_pair(&key_a, &key_b, [0x73; 16]).await;

        let mut allowed = peers.clone();
        allowed.push(key_b.peer_id());
        mesh.active_epoch.store(1, Ordering::Release);
        mesh.set_allowlist(&allowed);
        let upgrade_peer = peers[0];
        let peer_65 = peers[MAX_MESH_SESSIONS];
        {
            let mut g = mesh.sessions.lock().unwrap();
            for (i, &p) in peers[..MAX_MESH_SESSIONS].iter().enumerate() {
                g.insert(
                    p,
                    ActiveMeshSession {
                        conn_gen: i as u64 + 1,
                        room_epoch: 1,
                        path_id: i as u64 + 1,
                        path_kind: if i == 0 {
                            PathKind::UdpRelay
                        } else {
                            PathKind::Direct
                        },
                        quality_promoted: false,
                        session: live_a.clone(),
                        last_rtt_ms: None,
                        jitter_ms: 0,
                        role_tx: watch::channel(true).0,
                    },
                );
            }
        }
        assert_eq!(mesh.session_count(), MAX_MESH_SESSIONS);

        // (MAX_MESH_SESSIONS + 1)-th new peer is rejected with Busy while room still exposes all visible peers.
        let sess_65_inner = Arc::try_unwrap(sess_65).ok().unwrap();
        assert_eq!(
            mesh.insert_session(peer_65, 1, sess_65_inner),
            Err(ErrorCode::Busy)
        );
        assert_eq!(mesh.session_count(), MAX_MESH_SESSIONS);

        let ctx = ActiveRoomMeshContext {
            network_id: net,
            epoch: 1,
            room_name: "cap64".to_owned(),
            peers: peers.clone(),
            denied_peers: HashSet::new(),
            verifier: ta,
            subnet_cidr: None,
            member_vips: Vec::new(),
        };
        let statuses = mesh.reconcile_and_sample_telemetry(&ctx, now);
        assert_eq!(statuses.len(), MAX_MESH_SESSIONS + 1);
        assert_eq!(
            statuses
                .iter()
                .filter(|(_, s)| s.path != PathKind::Offline as i32)
                .count(),
            MAX_MESH_SESSIONS
        );
        assert_eq!(
            statuses.iter().find(|(p, _)| *p == peer_65).unwrap().1.path,
            PathKind::Offline as i32
        );

        // At full capacity, dial selection still emits upgrade_probes and suppresses new wanted_dials.
        let empty_probes = HashMap::new();
        let (wanted, upgrades, _) = select_mesh_dials_and_upgrades(
            &mesh,
            &peers,
            &DialSelectContext {
                epoch: 1,
                now: Instant::now(),
                rr_cursor: 0,
                last_direct_upgrade_probe: &empty_probes,
            },
        );
        assert!(wanted.is_empty());
        assert_eq!(upgrades, vec![upgrade_peer]);

        // Existing UdpRelay peer can still upgrade to Direct at full capacity.
        let up_inner = Arc::try_unwrap(up_direct).ok().unwrap();
        mesh.insert_session(upgrade_peer, 1, up_inner).unwrap();
        assert_eq!(
            mesh.session_path_kind(&upgrade_peer, 1),
            Some(PathKind::Direct)
        );

        // Round-robin rotation prevents index-0 offline peers from starving tail peers.
        mesh.sessions.lock().unwrap().remove(&peers[0]);
        let (w0, _, _) = select_mesh_dials_and_upgrades(
            &mesh,
            &peers,
            &DialSelectContext {
                epoch: 1,
                now: Instant::now(),
                rr_cursor: 0,
                last_direct_upgrade_probe: &empty_probes,
            },
        );
        let (w1, _, _) = select_mesh_dials_and_upgrades(
            &mesh,
            &peers,
            &DialSelectContext {
                epoch: 1,
                now: Instant::now(),
                rr_cursor: 1,
                last_direct_upgrade_probe: &empty_probes,
            },
        );
        assert_eq!(w0, vec![peers[0], peers[MAX_MESH_SESSIONS]]);
        assert_eq!(w1, vec![peers[MAX_MESH_SESSIONS], peers[0]]);

        mesh.shutdown();
        srv.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn perf07_repeated_room_churn_leaves_zero_leaked_sessions_or_state() {
        let mut cfg = ara_control::ControlConfig::new(
            "r1",
            ara_identity::DeviceKey::from_seed(&[0xd5; 32]),
            [0xd6; 32],
        );
        cfg.isolated_development = true;
        let app = ara_control::build_router(ara_control::ControlState::new(
            ara_control::Store::open_in_memory().await.unwrap(),
            cfg,
        ));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let _ = axum::serve(
                listener,
                app.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await;
        });
        let ep = ControlEndpoint::parse(&format!("http://{addr}")).unwrap();
        let dir = std::env::temp_dir().join(format!("ara-p07-churn-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let (ctrl, _) = ControlBridge::connect_with_passkey(&dir, ep, "a", None, None)
            .await
            .unwrap();
        let mesh = PeerMesh::bind_for_control(&ctrl).unwrap();
        let key_a = ara_identity::DeviceKey::from_seed(&[0xe5; 32]);
        let key_b = ara_identity::DeviceKey::from_seed(&[0xe6; 32]);
        let peer_b = key_b.peer_id();
        let modes = [Mode::Auto, Mode::LowLatency, Mode::Throughput];
        for i in 0..20u64 {
            let (sa, _sb) = make_loopback_bound_pair(&key_a, &key_b, [0x81; 16]).await;
            let (ra, _rb) = make_loopback_bound_pair(&key_a, &key_b, [0x82; 16]).await;
            mesh.active_epoch.store(i + 1, Ordering::Release);
            mesh.set_allowlist(&[peer_b]);
            mesh.sessions.lock().unwrap().insert(
                peer_b,
                ActiveMeshSession {
                    conn_gen: i * 2 + 1,
                    room_epoch: i + 1,
                    path_id: 1,
                    path_kind: PathKind::Direct,
                    quality_promoted: false,
                    session: sa,
                    last_rtt_ms: None,
                    jitter_ms: 0,
                    role_tx: watch::channel(true).0,
                },
            );
            mesh.standby_sessions.lock().unwrap().insert(
                peer_b,
                ActiveMeshSession {
                    conn_gen: i * 2 + 2,
                    room_epoch: i + 1,
                    path_id: 2,
                    path_kind: PathKind::UdpRelay,
                    quality_promoted: false,
                    session: ra,
                    last_rtt_ms: None,
                    jitter_ms: 0,
                    role_tx: watch::channel(false).0,
                },
            );
            let _ = mesh.udp_socket().install_relay_route_with_hops(
                peer_b,
                "127.0.0.1:45000".parse().unwrap(),
                100 + i,
                [0x11; 32],
                200 + i,
                [0x22; 32],
                1,
            );
            accept_redundant_tun_packet(&mesh.dedup_windows, peer_b, FlowId(1), i + 1);
            mesh.arrival_logs.lock().unwrap().insert(
                peer_b,
                ReceiverArrivalLog::with_tracking_start(REDUNDANCY_CLOCK_EPOCH, 0),
            );
            mesh.soft_switch_evals
                .lock()
                .unwrap()
                .entry(peer_b)
                .or_default();
            mesh.last_soft_switch_stats
                .lock()
                .unwrap()
                .insert((peer_b, 1), (10, 0));
            let mut p = default_policy();
            p.mode = modes[(i as usize) % modes.len()] as i32;
            let _ = mesh.apply_policy(&p);
            #[cfg(windows)]
            mesh.interrupted_tun_epoch.store(i + 1, Ordering::Release);
            mesh.clear_all(ErrorCode::NotFound);

            #[cfg(windows)]
            assert_eq!(mesh.interrupted_tun_epoch.load(Ordering::Acquire), 0);
            assert!(mesh.sessions.lock().unwrap().is_empty());
            assert!(mesh.standby_sessions.lock().unwrap().is_empty());
            assert!(mesh.dedup_windows.lock().unwrap().is_empty());
            assert!(mesh.arrival_logs.lock().unwrap().is_empty());
            assert!(mesh.soft_switch_evals.lock().unwrap().is_empty());
            assert!(mesh.last_soft_switch_stats.lock().unwrap().is_empty());
            assert!(mesh.draining_sessions.lock().unwrap().is_empty());
            assert_eq!(mesh.udp_socket().synthetic_addr_for(peer_b), None);
        }

        mesh.shutdown();
        srv.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn tun_key_stores_desired_offload_independent_of_platform_effective_flag() {
        let cfg = crate::peer_tun::TunConfig {
            network_id: [1u8; 16],
            local_ip: IpAddr::V4(Ipv4Addr::new(100, 64, 0, 2)),
            subnet_cidr: Some("100.64.0.0/24".parse().unwrap()),
            peer_ips: Vec::new(),
            exclude_addrs: Vec::new(),
            disable_offload: false,
        };
        let desired_key = cfg.key();
        assert_eq!(desired_key, cfg.key());
        assert!(!desired_key.disable_offload);
    }

    #[test]
    fn perf04_bql_bulk_cap_reserves_quinn_headroom_for_realtime_and_repumps_without_budget_yield() {
        let cap = ara_transport::DATAGRAM_SEND_BUFFER_BYTES;
        let full_bulk_space = cap - QUINN_BULK_QUEUE_CAP_BYTES;
        assert!(!quinn_queue_allows(
            TrafficClass::Bulk,
            full_bulk_space,
            1350
        ));
        assert!(!quinn_queue_allows(
            TrafficClass::Interactive,
            full_bulk_space,
            1350
        ));
        assert!(quinn_queue_allows(
            TrafficClass::Bulk,
            full_bulk_space + 1350,
            1350
        ));
        assert!(quinn_queue_allows(
            TrafficClass::Realtime,
            full_bulk_space,
            150
        ));
        assert!(quinn_queue_allows(
            TrafficClass::Control,
            full_bulk_space,
            64
        ));
        assert!(!quinn_queue_allows(TrafficClass::Realtime, 100, 150));

        let mut drr = PeerDrrScheduler::new(256);
        let peer = PeerId([0x42; 32]);
        let now = Instant::now();
        for seq in 1..=48u64 {
            drr.enqueue(
                peer,
                ScheduledItem {
                    flow_id: FlowId(1),
                    class: TrafficClass::Bulk,
                    wire_bytes: 1350,
                    enqueued_at: now,
                    sequence: seq,
                },
            )
            .unwrap();
        }
        let mut drained = 0usize;
        let first = drr.run_round(
            now,
            ROUND_MAX_ATTEMPTS,
            ROUND_MAX_BYTES,
            ROUND_MAX_DURATION,
            |_, item| {
                drained += 1;
                SendAttemptOutcome::Sent {
                    actual_bytes: item.wire_bytes,
                }
            },
        );
        assert!(!first.yielded_by_budget);
        assert!(first.bytes_sent > 0);
        assert!(drained < 48);
        for _ in 0..16 {
            if drained == 48 {
                break;
            }
            let r = drr.run_round(
                now,
                ROUND_MAX_ATTEMPTS,
                ROUND_MAX_BYTES,
                ROUND_MAX_DURATION,
                |_, item| {
                    drained += 1;
                    SendAttemptOutcome::Sent {
                        actual_bytes: item.wire_bytes,
                    }
                },
            );
            assert!(r.bytes_sent > 0);
        }
        assert_eq!(drained, 48);
    }

    #[tokio::test]
    async fn imp03_lan_discovery_frame_isolation_room_reset_and_denied_peer_exclusion() {
        let make_pkt = |src: std::net::Ipv4Addr,
                        dst: std::net::Ipv4Addr,
                        dst_port: u16,
                        payload_len: usize|
         -> Bytes {
            let udp_len = (8 + payload_len) as u16;
            let total_len = 20 + udp_len;
            let mut pkt = vec![0u8; usize::from(total_len)];
            pkt[0] = 0x45;
            pkt[2..4].copy_from_slice(&total_len.to_be_bytes());
            pkt[8] = 64;
            pkt[9] = 17;
            pkt[12..16].copy_from_slice(&src.octets());
            pkt[16..20].copy_from_slice(&dst.octets());
            pkt[20..22].copy_from_slice(&50000u16.to_be_bytes());
            pkt[22..24].copy_from_slice(&dst_port.to_be_bytes());
            pkt[24..26].copy_from_slice(&udp_len.to_be_bytes());
            Bytes::from(pkt)
        };

        let peer = PeerId([0x77; 32]);
        let src_v4 = std::net::Ipv4Addr::new(10, 200, 0, 2);
        let spoof_v4 = std::net::Ipv4Addr::new(10, 200, 0, 9);
        let valid = make_pkt(
            src_v4,
            crate::lan_discovery::MINECRAFT_JAVA_MCAST,
            crate::lan_discovery::MINECRAFT_JAVA_PORT,
            24,
        );
        let spoofed = make_pkt(
            spoof_v4,
            crate::lan_discovery::MINECRAFT_JAVA_MCAST,
            crate::lan_discovery::MINECRAFT_JAVA_PORT,
            24,
        );
        let bad_port = make_pkt(src_v4, std::net::Ipv4Addr::BROADCAST, 1900, 24);

        let active_epoch = AtomicU64::new(7);
        let toggle = AtomicBool::new(false);
        let lan_cfg = StdMutex::new(crate::lan_discovery::LanDiscoveryConfig::default());
        let (denied_tx, denied_rx) = watch::channel(HashSet::new());
        let mut vips = HashMap::new();
        vips.insert(peer, IpAddr::V4(src_v4));
        let vips = StdMutex::new(vips);
        let bridge: TunBridgeSlot = Arc::new(StdMutex::new(None));
        let limiter = StdMutex::new(crate::lan_discovery::LanDiscoveryLimiter::new(
            Instant::now(),
        ));
        let now = Instant::now();

        // Disabled toggle, epoch mismatch, denied peer, spoofed source, disallowed port, and missing bridge all drop.
        assert!(!handle_rx_lan_discovery(
            peer,
            7,
            &valid,
            &active_epoch,
            &toggle,
            &lan_cfg,
            &denied_rx,
            &vips,
            &bridge,
            &limiter,
            now
        ));
        toggle.store(true, Ordering::Release);
        assert!(!handle_rx_lan_discovery(
            peer,
            6,
            &valid,
            &active_epoch,
            &toggle,
            &lan_cfg,
            &denied_rx,
            &vips,
            &bridge,
            &limiter,
            now
        ));
        denied_tx.send(HashSet::from([peer])).unwrap();
        assert!(!handle_rx_lan_discovery(
            peer,
            7,
            &valid,
            &active_epoch,
            &toggle,
            &lan_cfg,
            &denied_rx,
            &vips,
            &bridge,
            &limiter,
            now
        ));
        denied_tx.send(HashSet::new()).unwrap();
        assert!(!handle_rx_lan_discovery(
            peer,
            7,
            &spoofed,
            &active_epoch,
            &toggle,
            &lan_cfg,
            &denied_rx,
            &vips,
            &bridge,
            &limiter,
            now
        ));
        assert!(!handle_rx_lan_discovery(
            peer,
            7,
            &bad_port,
            &active_epoch,
            &toggle,
            &lan_cfg,
            &denied_rx,
            &vips,
            &bridge,
            &limiter,
            now
        ));
        assert!(!handle_rx_lan_discovery(
            peer,
            7,
            &valid,
            &active_epoch,
            &toggle,
            &lan_cfg,
            &denied_rx,
            &vips,
            &bridge,
            &limiter,
            now
        ));

        // Verify PeerMesh::close_sessions resets lan_discovery_enabled to false.
        let mut cfg = ara_control::ControlConfig::new(
            "r-imp03",
            ara_identity::DeviceKey::from_seed(&[0xd5; 32]),
            [0xd6; 32],
        );
        cfg.isolated_development = true;
        let app = ara_control::build_router(ara_control::ControlState::new(
            ara_control::Store::open_in_memory().await.unwrap(),
            cfg,
        ));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let _ = axum::serve(
                listener,
                app.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await;
        });
        let ep = ControlEndpoint::parse(&format!("http://{addr}")).unwrap();
        let dir = std::env::temp_dir().join(format!("ara-imp03-unit-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let (ctrl, _) = ControlBridge::connect_with_passkey(&dir, ep, "a", None, None)
            .await
            .unwrap();
        let mesh = PeerMesh::bind_for_control(&ctrl).unwrap();
        assert!(!mesh.lan_discovery_flag().load(Ordering::Acquire));
        mesh.set_lan_discovery_enabled(true);
        assert!(mesh.lan_discovery_flag().load(Ordering::Acquire));
        mesh.clear_all(ErrorCode::NotFound);
        assert!(!mesh.lan_discovery_flag().load(Ordering::Acquire));
        mesh.shutdown();
        srv.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn batch7c_p1_admitted_and_preempts_when_p3_bulk_queue_full_and_yielding() {
        let mut drr = PeerDrrScheduler::new(256);
        let peer = PeerId([0x7c; 32]);
        let t0 = Instant::now();
        for seq in 1..=256u64 {
            drr.enqueue(
                peer,
                ScheduledItem {
                    flow_id: FlowId(1),
                    class: TrafficClass::Bulk,
                    wire_bytes: 1200,
                    enqueued_at: t0,
                    sequence: seq,
                },
            )
            .unwrap();
        }
        assert!(
            drr.enqueue(
                peer,
                ScheduledItem {
                    flow_id: FlowId(2),
                    class: TrafficClass::Realtime,
                    wire_bytes: 150,
                    enqueued_at: t0,
                    sequence: 999,
                },
            )
            .is_ok(),
            "P1 Realtime queue is independent of a full P3 Bulk queue"
        );
        let mut sent = Vec::new();
        let round = drr.run_round(
            t0,
            ROUND_MAX_ATTEMPTS,
            ROUND_MAX_BYTES,
            Duration::MAX,
            |_, item| {
                if item.class == TrafficClass::Bulk {
                    SendAttemptOutcome::Yield
                } else {
                    sent.push((item.class, item.sequence));
                    SendAttemptOutcome::Sent {
                        actual_bytes: item.wire_bytes,
                    }
                }
            },
        );
        assert_eq!(sent, vec![(TrafficClass::Realtime, 999)]);
        assert_eq!(round.p1_expired, 0);
        assert_eq!(drr.pending_count(peer, TrafficClass::Realtime), 0);
        assert_eq!(drr.pending_count(peer, TrafficClass::Bulk), 256);
    }

    #[test]
    fn batch7c_realtime_flow_gate_demotes_udp_flood_and_preserves_game_and_tcp_acks() {
        let mut gate = RealtimeFlowGate::default();
        let peer = PeerId([0x7d; 32]);
        let game = FlowId(10);
        let flood = FlowId(20);
        let tcp_ack = FlowId(30);
        let t0 = Instant::now();

        // 60 Hz game flow stays P1 Realtime across 1 s.
        for i in 0..60u64 {
            let t = t0 + Duration::from_millis(i * 16);
            assert_eq!(
                gate.classify(peer, game, 150, false, TrafficClass::Realtime, t),
                TrafficClass::Realtime
            );
        }
        // High-rate TCP pure ACK stays P1 Realtime because is_tcp_ctrl is exempt.
        for i in 0..200u64 {
            let t = t0 + Duration::from_micros(i * 100);
            assert_eq!(
                gate.classify(peer, tcp_ack, 52, true, TrafficClass::Realtime, t),
                TrafficClass::Realtime
            );
        }
        // 150B UDP flood exceeding 128 pkts in 250 ms is demoted to Bulk while game remains Realtime.
        let mut last = TrafficClass::Realtime;
        for i in 0..140u64 {
            let t = t0 + Duration::from_micros(i * 30);
            last = gate.classify(peer, flood, 178, false, TrafficClass::Realtime, t);
        }
        assert_eq!(last, TrafficClass::Bulk);
        assert_eq!(
            gate.classify(
                peer,
                game,
                150,
                false,
                TrafficClass::Realtime,
                t0 + Duration::from_millis(10)
            ),
            TrafficClass::Realtime
        );
        // After 2x window of silence, flood flow recovers to Realtime.
        assert_eq!(
            gate.classify(
                peer,
                flood,
                178,
                false,
                TrafficClass::Realtime,
                t0 + P1_FLOW_RATE_WINDOW.saturating_mul(2) + Duration::from_millis(20)
            ),
            TrafficClass::Realtime
        );
    }

    #[test]
    fn batch7c_quinn_realtime_cap_bounds_bloat_while_reserving_headroom() {
        let cap = ara_transport::DATAGRAM_SEND_BUFFER_BYTES;
        let bulk_full = cap - QUINN_BULK_QUEUE_CAP_BYTES;
        let rt_full = cap - QUINN_REALTIME_QUEUE_CAP_BYTES;
        assert!(!quinn_queue_allows(TrafficClass::Bulk, bulk_full, 150));
        assert!(quinn_queue_allows(TrafficClass::Realtime, bulk_full, 150));
        assert!(!quinn_queue_allows(TrafficClass::Realtime, rt_full, 150));
        assert!(quinn_queue_allows(TrafficClass::Control, rt_full, 150));
        assert!(!quinn_queue_allows(TrafficClass::Control, 100, 150));
    }

    #[test]
    fn batch7c_bulk_tcp_early_aqm_triggers_only_on_sustained_tcp_backlog() {
        let t0 = Instant::now();
        let old = t0 - BULK_TCP_AQM_SOJOURN - Duration::from_millis(1);
        let fresh = t0 - Duration::from_millis(1);
        assert!(should_early_drop_bulk_tcp(
            true,
            TrafficClass::Bulk,
            BULK_TCP_AQM_MIN_DEPTH,
            Some(old),
            None,
            t0
        ));
        assert!(!should_early_drop_bulk_tcp(
            false,
            TrafficClass::Bulk,
            BULK_TCP_AQM_MIN_DEPTH,
            Some(old),
            None,
            t0
        ));
        assert!(!should_early_drop_bulk_tcp(
            true,
            TrafficClass::Realtime,
            BULK_TCP_AQM_MIN_DEPTH,
            Some(old),
            None,
            t0
        ));
        assert!(!should_early_drop_bulk_tcp(
            true,
            TrafficClass::Bulk,
            BULK_TCP_AQM_MIN_DEPTH - 1,
            Some(old),
            None,
            t0
        ));
        assert!(!should_early_drop_bulk_tcp(
            true,
            TrafficClass::Bulk,
            BULK_TCP_AQM_MIN_DEPTH,
            Some(fresh),
            None,
            t0
        ));
        assert!(!should_early_drop_bulk_tcp(
            true,
            TrafficClass::Bulk,
            BULK_TCP_AQM_MIN_DEPTH,
            Some(old),
            Some(t0 - BULK_TCP_AQM_COOLDOWN + Duration::from_millis(5)),
            t0
        ));
        assert!(should_early_drop_bulk_tcp(
            true,
            TrafficClass::Bulk,
            BULK_TCP_AQM_MIN_DEPTH,
            Some(old),
            Some(t0 - BULK_TCP_AQM_COOLDOWN),
            t0
        ));
    }

    #[tokio::test]
    async fn p1_commit_app_route_outcome_and_restart_args() {
        use crate::peer_tun::{AppRouteApplyOutcome, AppRouteSummary};
        use crate::windows_bypass::AppRoutePolicyConfig;
        use ara_platform::app_routing::AppRouteMode;

        let dir = std::env::temp_dir().join(format!("ara-daemon-p1-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut ctrl_cfg = ara_control::ControlConfig::new(
            "r-p1",
            ara_identity::DeviceKey::from_seed(&[0x33; 32]),
            [0x34; 32],
        );
        ctrl_cfg.isolated_development = true;
        let app = ara_control::build_router(ara_control::ControlState::new(
            ara_control::Store::open_in_memory().await.unwrap(),
            ctrl_cfg,
        ));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let _ = axum::serve(
                listener,
                app.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await;
        });
        let ep = ControlEndpoint::parse(&format!("http://{addr}")).unwrap();
        let (ctrl, _) = ControlBridge::connect_with_passkey(&dir, ep, "p1", None, None)
            .await
            .unwrap();
        let mesh = PeerMesh::bind_for_control(&ctrl).unwrap();

        let pol = AppRoutePolicyConfig {
            mode: AppRouteMode::StrictExit,
            app_paths: vec!["/usr/bin/game".to_owned()],
            exit_peer_id: Some(PeerId([0x44; 32])),
            dns_via_exit: true,
        };
        mesh.commit_app_route_outcome(&AppRouteApplyOutcome {
            summary: AppRouteSummary {
                active: true,
                app_paths: pol.app_paths.clone(),
                detail: "ok".to_owned(),
            },
            os_active: Some((pol.clone(), Some((7, std::net::Ipv4Addr::new(192, 168, 1, 2))))),
        });
        assert_eq!(mesh.app_route_policy(), pol);
        let rt_on = mesh.app_route_runtime_tx.borrow().clone();
        assert!(rt_on.active);
        assert_eq!(rt_on.policy, pol);
        #[cfg(windows)]
        assert_eq!(
            rt_on.bypass_proxy.as_ref().map(|p| p.physical_if_index()),
            Some(7)
        );

        mesh.commit_app_route_outcome(&AppRouteApplyOutcome {
            summary: AppRouteSummary {
                active: false,
                app_paths: Vec::new(),
                detail: "off".to_owned(),
            },
            os_active: None,
        });
        assert_eq!(mesh.app_route_policy(), AppRoutePolicyConfig::default());
        let rt_off = mesh.app_route_runtime_tx.borrow().clone();
        assert!(!rt_off.active);
        #[cfg(windows)]
        assert!(rt_off.bypass_proxy.is_none());
        mesh.shutdown();
        srv.abort();

        // P1-21: restart_args omits --allow-exit/--exit-allow-local-port and only adds missing control/authority.
        let tok = ara_proto::passkey::PasskeyToken {
            version: ara_proto::passkey::PASSKEY_VERSION,
            kind: ara_proto::passkey::PasskeyKind::Enrollment,
            control_url: "https://ctrl.example.com".to_owned(),
            authority_peer_id: PeerId([0x55; 32]),
            key_id: [1; ara_proto::passkey::PASSKEY_KEY_ID_LEN],
            secret: vec![2; 16],
            label: "t".to_owned(),
            expires_at_unix_secs: None,
            max_uses: None,
        };
        let cfg = DaemonConfig {
            state_dir: dir.clone(),
            ipc_endpoint: IpcEndpoint::DefaultUser,
            allowed_client_pid: None,
            parent_pid: None,
            signal_ready: false,
            control_url: None,
            authority_peer_id: Some(PeerId([0x66; 32])),
            display_name: "n".to_owned(),
            listen_port: 0,
            auth_key: Some(tok),
            relay_addr: None,
            tcp_bridge_addr: None,
            public_addr: None,
            enable_tun: false,
            force_relay: false,
            force_tcp_relay: false,
            initial_create_room: None,
            initial_subnet_cidr: None,
            initial_join_room_code: None,
            allow_exit: true,
            exit_allow_local_ports: vec![8080, 9090],
            auto_update: false,
            update_check_interval_secs: 3600,
        };
        let extra = restart_args(&cfg);
        assert_eq!(extra, vec!["--control-url=https://ctrl.example.com"]);
        assert!(!extra.iter().any(|a| a.contains("allow-exit") || a.contains("exit-allow-local-port")));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn r09_standby_direct_session_updates_role_channel_on_promotion_and_demotion() {
        let auth = ara_identity::DeviceKey::from_seed(&[0xe1; 32]);
        let auth_copy = ara_identity::DeviceKey::from_seed(&[0xe1; 32]);
        let key_a = ara_identity::DeviceKey::from_seed(&[0xe2; 32]);
        let key_b = ara_identity::DeviceKey::from_seed(&[0xe3; 32]);
        let peer_b = key_b.peer_id();
        let net = [0x91; 16];
        let mut cfg = ara_control::ControlConfig::new("r1", auth, [0xe4; 32]);
        cfg.isolated_development = true;
        let app = ara_control::build_router(ara_control::ControlState::new(
            ara_control::Store::open_in_memory().await.unwrap(),
            cfg,
        ));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let _ = axum::serve(
                listener,
                app.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await;
        });
        let ep = ControlEndpoint::parse(&format!("http://{addr}")).unwrap();
        let dir = std::env::temp_dir().join(format!("ara-r09-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let (ctrl, _) = ControlBridge::connect_with_passkey(&dir, ep, "a", None, None)
            .await
            .unwrap();
        let mesh = PeerMesh::bind_for_control(&ctrl).unwrap();

        let now = unix_now_secs();
        let snap = ara_proto::control::NetworkSnapshot {
            network_id: net.to_vec().into(),
            version: 1,
            expires_at_unix_secs: now + 600,
            members: vec![
                ara_proto::control::Member {
                    peer_id: key_a.peer_id().0.to_vec().into(),
                    virtual_ip: vec![100, 64, 0, 1].into(),
                    allow_files: false,
                },
                ara_proto::control::Member {
                    peer_id: peer_b.0.to_vec().into(),
                    virtual_ip: vec![100, 64, 0, 2].into(),
                    allow_files: false,
                },
            ],
            subnet_cidr: None,
            denied_pairs: Vec::new(),
        };
        let signed = auth_copy.sign_snapshot(&snap).unwrap();
        let mut ta = ara_identity::SnapshotVerifier::new(auth_copy.peer_id(), net, 0).unwrap();
        ta.apply(&signed, now).unwrap();
        let mut tb = ara_identity::SnapshotVerifier::new(auth_copy.peer_id(), net, 0).unwrap();
        tb.apply(&signed, now).unwrap();
        let ta = Arc::new(RwLock::new(ta));
        let tb = Arc::new(RwLock::new(tb));
        let (relay_a, _rb) =
            make_loopback_bound_pair_with_verifiers(&key_a, &key_b, net, &ta, &tb).await;
        let (direct_a, _db) =
            make_loopback_bound_pair_with_verifiers(&key_a, &key_b, net, &ta, &tb).await;

        let (role_tx_r, role_rx_r) = watch::channel(true);
        let (role_tx_d, role_rx_d) = watch::channel(false);
        mesh.active_epoch.store(1, Ordering::Release);
        mesh.set_allowlist(&[peer_b]);
        mesh.sessions.lock().unwrap().insert(
            peer_b,
            ActiveMeshSession {
                conn_gen: 1,
                room_epoch: 1,
                path_id: 1,
                path_kind: PathKind::UdpRelay,
                quality_promoted: true,
                session: relay_a.clone(),
                last_rtt_ms: None,
                jitter_ms: 0,
                role_tx: role_tx_r,
            },
        );
        mesh.standby_sessions.lock().unwrap().insert(
            peer_b,
            ActiveMeshSession {
                conn_gen: 2,
                room_epoch: 1,
                path_id: 2,
                path_kind: PathKind::Direct,
                quality_promoted: false,
                session: direct_a,
                last_rtt_ms: None,
                jitter_ms: 0,
                role_tx: role_tx_d,
            },
        );

        let rt = |miss_ppm, p99_us| WindowMetric::Realtime { miss_ppm, p99_us };
        for _ in 0..5 {
            let _ = mesh.evaluate_soft_switch_pair(peer_b, 1, rt(0, 80_000), rt(0, 20_000));
        }
        let mut swapped = false;
        for _ in 0..5 {
            if mesh.evaluate_soft_switch_pair(peer_b, 1, rt(0, 80_000), rt(0, 20_000)) {
                swapped = true;
                break;
            }
        }
        assert!(swapped);
        assert!(*role_rx_d.borrow());
        assert!(!*role_rx_r.borrow());

        let mut back = false;
        for _ in 0..10 {
            if mesh.evaluate_soft_switch_pair(peer_b, 1, rt(0, 120_000), rt(0, 10_000)) {
                back = true;
                break;
            }
        }
        assert!(back);
        assert!(!*role_rx_d.borrow());
        assert!(*role_rx_r.borrow());

        relay_a.close(ErrorCode::Expired);
        let ctx = ActiveRoomMeshContext {
            epoch: 1,
            network_id: net,
            room_name: "r09".to_owned(),
            peers: vec![peer_b],
            denied_peers: HashSet::new(),
            verifier: ta,
            subnet_cidr: None,
            member_vips: Vec::new(),
        };
        let _ = mesh.reconcile_and_sample_telemetry(&ctx, now);
        assert!(*role_rx_d.borrow());

        mesh.shutdown();
        srv.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn r10_r11_stale_epoch_tcp_bridge_route_cleaned_up_and_dial_batch_bounded() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let auth = ara_identity::DeviceKey::from_seed(&[0xf1; 32]);
        let mut cfg = ara_control::ControlConfig::new("r1", auth, [0xf2; 32]);
        cfg.isolated_development = true;
        let app = ara_control::build_router(ara_control::ControlState::new(
            ara_control::Store::open_in_memory().await.unwrap(),
            cfg,
        ));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let _ = axum::serve(
                listener,
                app.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await;
        });
        let ep = ControlEndpoint::parse(&format!("http://{addr}")).unwrap();
        let dir = std::env::temp_dir().join(format!("ara-r11-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let (ctrl, _) = ControlBridge::connect_with_passkey(&dir, ep, "a", None, None)
            .await
            .unwrap();
        let ctrl = Arc::new(ctrl);
        let mesh = PeerMesh::bind_for_control(&ctrl).unwrap();
        let joined = ctrl.create_room(ctrl.begin_room_op(), "r11").await.unwrap();
        ctrl.install_room(&joined).unwrap();
        let ctx = ctrl.active_room_mesh_context().unwrap();
        let remote = PeerId([0x77; 32]);
        mesh.set_allowlist(&[remote]);

        let bridge_l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let bridge_addr = bridge_l.local_addr().unwrap();
        let bridge_srv = tokio::spawn(async move {
            let (mut s, _) = bridge_l.accept().await.unwrap();
            let mut buf = [0u8; 51];
            let _ = s.read_exact(&mut buf).await;
            tokio::time::sleep(Duration::from_millis(80)).await;
            let _ = s.write_all(&[ara_relay::tcp_bridge::STATUS_OK]).await;
            tokio::time::sleep(Duration::from_millis(100)).await;
        });
        let tk = crate::control_client::TcpBridgeTicketInfo {
            pair_id: [0x33; 16],
            peer_id: remote,
            bridge_addr,
            ticket: [0x01; 51],
            expires_at_unix_secs: unix_now_secs() + 30,
        };
        let c_flip = ctrl.clone();
        let flipper = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(25)).await;
            let j2 = c_flip
                .create_room(c_flip.begin_room_op(), "r11-new")
                .await
                .unwrap();
            c_flip.install_room(&j2).unwrap();
        });
        let res = install_tcp_route_checked(&mesh, &ctrl, &ctx, remote, &tk)
            .await
            .unwrap();
        assert_eq!(res, None);
        assert!(!mesh.udp_socket().has_live_tcp_bridge_route(remote));
        let _ = flipper.await;
        let _ = bridge_srv.await;

        let failed = Arc::new(StdMutex::new(HashMap::new()));
        record_failed_tcp_pair(&failed, [0x99; 16]);
        assert!(failed.lock().unwrap().contains_key(&[0x99; 16]));
        mesh.shutdown();
        srv.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn n04_n05_n06_n12_redundancy_flow_cap_single_path_accounting_and_soft_switch_pruning() {
        let peer_a = PeerId([0x41; 32]);
        let t0 = Instant::now();

        // N04: Shared bounded flow seq allocator enforces REDUNDANCY_MAX_FLOWS_PER_PEER.
        let mut seqs: HashMap<(PeerId, FlowId), (u64, Instant)> = HashMap::new();
        for fid in 1..=(REDUNDANCY_MAX_FLOWS_PER_PEER + 10) as u32 {
            let seq = next_redundant_flow_seq(
                &mut seqs,
                peer_a,
                FlowId(fid),
                t0 + Duration::from_millis(u64::from(fid)),
            );
            assert_eq!(seq, 1);
        }
        assert_eq!(seqs.len(), REDUNDANCY_MAX_FLOWS_PER_PEER);
        assert!(!seqs.contains_key(&(peer_a, FlowId(1))));

        // N05: SinglePathP1Gate::check_allow does not charge until record_sent commits.
        let mut gate = SinglePathP1Gate::default();
        for _ in 0..100 {
            assert!(gate.check_allow(peer_a, 5, 100, 120, t0));
        }
        for _ in 0..60 {
            assert!(gate.check_allow(peer_a, 5, 100, 120, t0));
            gate.record_sent(peer_a, 120, t0);
        }
        assert!(!gate.check_allow(peer_a, 5, 100, 120, t0));

        // N06: Separate dual-path vs single-path effective redundancy state.
        let low = Policy {
            mode: Mode::LowLatency as i32,
            ..default_policy()
        };
        let auto_pol = default_policy();
        let off = compute_redundancy_effective_state(&low, true, false, false, false);
        assert_eq!(off, RedundancyEffectiveState { dual_path: false, single_path: false });
        assert!(!compute_effective_policy_detailed(&low, true, false, false, false).redundancy);
        let sp_on = compute_redundancy_effective_state(&low, true, false, false, true);
        assert_eq!(sp_on, RedundancyEffectiveState { dual_path: false, single_path: true });
        assert!(compute_effective_policy_detailed(&low, true, false, false, true).redundancy);
        let auto_no_standby = compute_redundancy_effective_state(&auto_pol, true, false, false, true);
        assert_eq!(auto_no_standby, RedundancyEffectiveState { dual_path: false, single_path: false });

        // N12: reconcile_and_sample_telemetry prunes retired path_ids even for an online peer.
        let auth = ara_identity::DeviceKey::from_seed(&[0xf5; 32]);
        let mut cfg = ara_control::ControlConfig::new("n12", auth, [0xf6; 32]);
        cfg.isolated_development = true;
        let app = ara_control::build_router(ara_control::ControlState::new(
            ara_control::Store::open_in_memory().await.unwrap(),
            cfg,
        ));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let _ = axum::serve(
                listener,
                app.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await;
        });
        let ep = ControlEndpoint::parse(&format!("http://{addr}")).unwrap();
        let dir = std::env::temp_dir().join(format!("ara-n12-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let (ctrl, _) = ControlBridge::connect_with_passkey(&dir, ep, "a", None, None)
            .await
            .unwrap();
        let mesh = PeerMesh::bind_for_control(&ctrl).unwrap();
        let joined = ctrl.create_room(ctrl.begin_room_op(), "n12").await.unwrap();
        ctrl.install_room(&joined).unwrap();
        let key_a = ara_identity::DeviceKey::from_seed(&[0xd1; 32]);
        let key_b = ara_identity::DeviceKey::from_seed(&[0xd2; 32]);
        let peer_b = key_b.peer_id();
        let net = [0xd3; 16];
        let snap_auth = ara_identity::DeviceKey::generate().unwrap();
        let now = unix_now_secs();
        let snap = ara_proto::control::NetworkSnapshot {
            network_id: net.to_vec().into(),
            version: 1,
            expires_at_unix_secs: now + 60,
            members: [key_a.peer_id(), key_b.peer_id()]
                .iter()
                .enumerate()
                .map(|(i, id)| ara_proto::control::Member {
                    peer_id: id.0.to_vec().into(),
                    virtual_ip: vec![10, 42, 0, i as u8 + 1].into(),
                    allow_files: true,
                })
                .collect(),
            subnet_cidr: None,
            denied_pairs: Vec::new(),
        };
        let signed = snap_auth.sign_snapshot(&snap).unwrap();
        let mut ta = ara_identity::SnapshotVerifier::new(snap_auth.peer_id(), net, 0).unwrap();
        ta.apply(&signed, now).unwrap();
        let mut tb = ara_identity::SnapshotVerifier::new(snap_auth.peer_id(), net, 0).unwrap();
        tb.apply(&signed, now).unwrap();
        let ta = Arc::new(RwLock::new(ta));
        let tb = Arc::new(RwLock::new(tb));
        let (sa, _sb) =
            make_loopback_bound_pair_with_verifiers(&key_a, &key_b, net, &ta, &tb).await;
        let mut ctx = ctrl.active_room_mesh_context().unwrap();
        ctx.network_id = net;
        ctx.verifier = ta;
        ctx.peers.push(peer_b);
        mesh.sessions.lock().unwrap().insert(
            peer_b,
            ActiveMeshSession {
                conn_gen: 1,
                room_epoch: ctx.epoch,
                path_id: 2,
                path_kind: PathKind::Direct,
                quality_promoted: false,
                session: sa,
                last_rtt_ms: None,
                jitter_ms: 0,
                role_tx: watch::channel(true).0,
            },
        );
        {
            let mut stats = mesh.last_soft_switch_stats.lock().unwrap();
            stats.insert((peer_b, 1), (10, 0)); // retired path on still-online peer
            stats.insert((peer_b, 2), (20, 1)); // live path
        }
        let _ = mesh.reconcile_and_sample_telemetry(&ctx, unix_now_secs());
        let stats = mesh.last_soft_switch_stats.lock().unwrap();
        assert!(!stats.contains_key(&(peer_b, 1)));
        assert!(stats.contains_key(&(peer_b, 2)));
        drop(stats);
        mesh.shutdown();
        srv.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn p14_resolve_capable_exit_peer_requires_0x5a_for_both_prefer_and_strict_exit() {
        let p = PeerId([0xaa; 32]);
        let denied_empty = HashSet::new();
        let denied_with_p = HashSet::from([p]);
        let caps_empty = HashMap::new();
        let caps_with_p = HashMap::from([(p, 1u64)]);

        assert_eq!(resolve_capable_exit_peer(None, &denied_empty, &caps_with_p), None);
        assert_eq!(resolve_capable_exit_peer(Some(p), &denied_empty, &caps_empty), None);
        assert_eq!(resolve_capable_exit_peer(Some(p), &denied_with_p, &caps_with_p), None);
        assert_eq!(resolve_capable_exit_peer(Some(p), &denied_empty, &caps_with_p), Some(p));
    }
}

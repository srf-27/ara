//! Live daemon C6 v2 multi-stream file transfer coordinator running directly over `PeerMesh`'s
//! authenticated `Arc<BoundQuinnSession>` (`ALPN_PEER_V2`) links, driven by C7 IPC grants & controls.
//!
//! Enforces strict bounds, single shared `DeviceTransferBudget`, zero locks across `.await`,
//! live `SnapshotVerifier::authorize_file` checks, source `FileIdentity` anti-TOCTOU verification,
//! and fail-closed teardown on decline, cancel, room leave, or ACL revocation.

const MAX_PROBES_PER_STREAM: u16 = 256;
pub const MAX_BULK_STREAM_BYTES: u64 = 256 * 1024 * 1024;

use std::{
    collections::{HashMap, HashSet, VecDeque},
    io,
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex as StdMutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use ara_identity::{AuthenticatedPeer, fill_secure_random};
use ara_proto::{
    ErrorCode, PeerId,
    file::{File, FileMessage, Offer},
    file_v2::{CoordFrame, CoordStreamHeader, DataStreamHeader, MAX_LANES},
    folder::{FolderBody, FolderFrame},
    ipc::{TransferState, TransferStatus},
    mux::{ControlRecord, StreamHeader, decode_record_len},
};
use ara_proxy::split::{RemoteSplitConnector, is_valid_remote_target};
use ara_transfer::{
    LanePreference, MultistreamConfig, MultistreamReceiver, MultistreamSender, MultistreamSource,
    MultistreamTarget, PublishCommitGate, ReceiveOutcome,
    budget::{BudgetConfig, DeviceTransferBudget},
    multistream::{ControlSignal, MultistreamTransport},
    prehash_file_and_chunks_cancelable,
    storage::{
        DEFAULT_PARTIAL_STAGING_RETENTION, DEFAULT_RECEIPT_RETENTION, LocalPrincipalBinding,
        TransferTaskKey, file_identity, remove_unlocked_unpublished_task_dir,
        scan_and_prune_managed_task_dirs,
    },
};
use ara_transport::{BoundQuinnSession, ReliableStream};
use bytes::{Bytes, BytesMut};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWriteExt, join},
    sync::{Notify, OwnedSemaphorePermit, Semaphore, mpsc, oneshot},
};

use crate::{
    control_client::ControlBridge,
    daemon::{IncomingOfferMeta, PeerMesh, SharedDaemonService},
    ipc::grants::RedeemedGrant,
};

pub const MAX_CONCURRENT_DAEMON_TRANSFERS: usize = 4;
pub const MAX_PENDING_INCOMING_OFFERS: usize = 32;
pub const MAX_PENDING_FOLDER_OFFERS: usize = 16;
pub const MAX_STREAM_PEEK_TASKS: usize = 32;
pub const MAX_PER_PEER_PEEK_TASKS: usize = 8;
pub const MAX_CONCURRENT_SPLIT_STREAMS: usize = 256;
pub const MAX_PER_PEER_SPLIT_STREAMS: usize = 128;
pub const SPLIT_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
pub const STREAM_HEADER_READ_TIMEOUT: Duration = Duration::from_secs(5);
pub const INCOMING_OFFER_TIMEOUT: Duration = Duration::from_secs(180);
pub const ACCEPTED_QUEUE_TIMEOUT: Duration = Duration::from_secs(300);
pub const DEFAULT_DAEMON_LANES: u8 = 4;
pub const TRANSFER_IDLE_TIMEOUT: Duration = Duration::from_secs(30);
pub const PROGRESS_POLL_INTERVAL: Duration = Duration::from_millis(250);
pub const TRANSFER_EVENT_QUEUE_CAP: usize = 64;

fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub(crate) fn fresh_wire_transfer_id() -> Result<u64, ErrorCode> {
    let mut buf = [0u8; 8];
    fill_secure_random(&mut buf)?;
    let raw = u64::from_be_bytes(buf) & 0x7fff_ffff_ffff_ffff;
    Ok(raw.max(1))
}

async fn write_coord_cancel<W: tokio::io::AsyncWrite + Unpin>(
    tx: &mut W,
    transfer_id: u64,
    code: ErrorCode,
) {
    let frame = CoordFrame::V1(FileMessage {
        transfer_id,
        body: Some(File::Cancel(code as i32)),
    });
    let Ok(prefixed) = frame.encode_prefixed() else {
        return;
    };
    let _ = tokio::time::timeout(Duration::from_secs(2), async {
        let _ = tx.write_all(&[0u8]).await;
        let _ = tx.write_all(&prefixed).await;
        let _ = tx.shutdown().await;
    })
    .await;
}

fn try_decode_early_sender_cancel(buf: &mut BytesMut) -> Option<TransferState> {
    if buf.len() < 4 {
        return None;
    }
    let len_bytes: [u8; 4] = buf[..4].try_into().ok()?;
    let frame_len = u32::from_be_bytes(len_bytes) as usize;
    if frame_len == 0 || frame_len > ara_proto::file::FileMessage::MAX_LEN {
        return Some(TransferState::Failed);
    }
    let total = 4usize.checked_add(frame_len)?;
    if buf.len() < total {
        return None;
    }
    let frame_bytes = buf.split_to(total);
    let body = frame_bytes.freeze().slice(4..);
    match CoordFrame::decode_body(body, false) {
        Ok(CoordFrame::V1(FileMessage {
            body: Some(File::Cancel(code)),
            ..
        })) => match ErrorCode::try_from(code) {
            Ok(ErrorCode::Expired) => Some(TransferState::Expired),
            Ok(ErrorCode::Unspecified) => Some(TransferState::Cancelled),
            _ => Some(TransferState::Failed),
        },
        _ => Some(TransferState::Failed),
    }
}

/// Control event sent synchronously from `DaemonBackend` C7 handlers to `DaemonTransferCoordinator`.
pub enum DaemonTransferEvent {
    StartSend {
        transfer_id: u64,
        peer_id: PeerId,
        grant: RedeemedGrant,
        display_name: String,
        size: u64,
        ctrl_rx: mpsc::Receiver<ControlSignal>,
    },
    AcceptIncoming {
        transfer_id: u64,
        grant: RedeemedGrant,
        ctrl_rx: mpsc::Receiver<ControlSignal>,
        publish_gate: Arc<PublishCommitGate>,
    },
    DeclineIncoming {
        transfer_id: u64,
    },
}

enum IncomingOfferDecision {
    Accept {
        grant: RedeemedGrant,
        ctrl_rx: mpsc::Receiver<ControlSignal>,
        publish_gate: Arc<PublishCommitGate>,
    },
    Decline,
}

async fn write_folder_frame<W: tokio::io::AsyncWrite + Unpin>(
    tx: &mut W,
    frame: &FolderFrame,
) -> Result<(), ErrorCode> {
    let bytes = frame.encode_prefixed()?;
    tokio::time::timeout(Duration::from_secs(5), async {
        tx.write_all(&bytes)
            .await
            .map_err(|_| ErrorCode::NotFound)?;
        tx.flush().await.map_err(|_| ErrorCode::NotFound)
    })
    .await
    .map_err(|_| ErrorCode::Expired)?
}

struct BoundedStreamQueue {
    items: StdMutex<VecDeque<ReliableStream>>,
    closed: AtomicBool,
    notify: Notify,
    cap: usize,
}

impl BoundedStreamQueue {
    fn new(cap: usize) -> Arc<Self> {
        Arc::new(Self {
            items: StdMutex::new(VecDeque::with_capacity(cap.min(16))),
            closed: AtomicBool::new(false),
            notify: Notify::new(),
            cap: cap.max(1),
        })
    }

    fn try_push(&self, stream: ReliableStream) -> bool {
        if self.closed.load(Ordering::Acquire) {
            return false;
        }
        let pushed = {
            let mut guard = self.items.lock().unwrap_or_else(|e| e.into_inner());
            if guard.len() >= self.cap {
                false
            } else {
                guard.push_back(stream);
                true
            }
        };
        if pushed {
            self.notify.notify_one();
        }
        pushed
    }

    fn close(&self) {
        self.closed.store(true, Ordering::Release);
        self.items.lock().unwrap_or_else(|e| e.into_inner()).clear();
        self.notify.notify_waiters();
    }

    async fn recv(&self) -> Result<ReliableStream, ErrorCode> {
        loop {
            let notified = self.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if let Some(stream) = self
                .items
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .pop_front()
            {
                return Ok(stream);
            }
            if self.closed.load(Ordering::Acquire) {
                return Err(ErrorCode::NotFound);
            }
            notified.await;
        }
    }
}

struct PreopenedSessionTransport {
    session: Arc<BoundQuinnSession>,
    first_coord: StdMutex<Option<ReliableStream>>,
    data_queue: Arc<BoundedStreamQueue>,
}

impl MultistreamTransport for PreopenedSessionTransport {
    fn peer(&self) -> &AuthenticatedPeer {
        self.session.peer()
    }

    fn require_v2(&self) -> Result<(), ErrorCode> {
        self.session.require_file_alpn()
    }

    async fn open_stream(&self) -> Result<ReliableStream, ErrorCode> {
        self.session
            .open_stream()
            .await
            .map_err(|_| ErrorCode::NotFound)
    }

    async fn open_stream_with_priority(&self, priority: i32) -> Result<ReliableStream, ErrorCode> {
        self.session
            .open_stream_with_priority(priority)
            .await
            .map_err(|_| ErrorCode::NotFound)
    }

    async fn accept_stream(&self) -> Result<ReliableStream, ErrorCode> {
        let first = self
            .first_coord
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        if let Some(stream) = first {
            return Ok(stream);
        }
        self.data_queue.recv().await
    }
}

/// Strict anti-SSRF authorization for incoming `StreamHeader::Split` streams:
/// allows authorized room peers to connect to this node's own active TUN virtual IP, or —
/// only when `allow_exit` is explicitly enabled — to SSRF-checked exit destinations.
#[cfg(test)]
pub(crate) fn authorize_split_target(
    local_vip: Option<IpAddr>,
    peer_authorized: bool,
    dst: SocketAddr,
) -> Result<(), ErrorCode> {
    authorize_split_target_with_exit(local_vip, peer_authorized, dst, false, &[])
}

pub(crate) fn authorize_split_target_with_exit(
    local_vip: Option<IpAddr>,
    peer_authorized: bool,
    dst: SocketAddr,
    allow_exit: bool,
    allow_local_ports: &[u16],
) -> Result<(), ErrorCode> {
    if !peer_authorized || dst.port() == 0 {
        return Err(ErrorCode::Forbidden);
    }
    if local_vip == Some(dst.ip()) && is_valid_remote_target(dst) {
        return Ok(());
    }
    if allow_exit && crate::exit_nat::is_allowed_exit_dst(dst, allow_local_ports) {
        return Ok(());
    }
    Err(ErrorCode::Forbidden)
}

struct SessionStreamRouter {
    data_routes: StdMutex<HashMap<(u64, u64), Arc<BoundedStreamQueue>>>,
    peek_sem: Arc<Semaphore>,
    bulk_sem: Arc<Semaphore>,
    split_sem: Arc<Semaphore>,
}

impl SessionStreamRouter {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            data_routes: StdMutex::new(HashMap::new()),
            peek_sem: Arc::new(Semaphore::new(MAX_PER_PEER_PEEK_TASKS)),
            bulk_sem: Arc::new(Semaphore::new(4)),
            split_sem: Arc::new(Semaphore::new(MAX_PER_PEER_SPLIT_STREAMS)),
        })
    }

    fn close_all(&self) {
        let queues: Vec<Arc<BoundedStreamQueue>> = self
            .data_routes
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .drain()
            .map(|(_, q)| q)
            .collect();
        for q in queues {
            q.close();
        }
    }
}

struct DataRouteGuard {
    router: Arc<SessionStreamRouter>,
    key: (u64, u64),
    queue: Arc<BoundedStreamQueue>,
}

impl Drop for DataRouteGuard {
    fn drop(&mut self) {
        self.queue.close();
        self.router
            .data_routes
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&self.key);
    }
}

struct PendingOfferGuard {
    offers: Arc<StdMutex<HashMap<u64, oneshot::Sender<IncomingOfferDecision>>>>,
    local_id: u64,
}

impl Drop for PendingOfferGuard {
    fn drop(&mut self) {
        self.offers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&self.local_id);
    }
}

type RouterKey = (PeerId, u64, u64);
type RouterMap = Arc<StdMutex<HashMap<RouterKey, Arc<SessionStreamRouter>>>>;

struct RouterGuard {
    routers: RouterMap,
    key: RouterKey,
    router: Arc<SessionStreamRouter>,
}

impl Drop for RouterGuard {
    fn drop(&mut self) {
        self.router.close_all();
        let mut map = self.routers.lock().unwrap_or_else(|e| e.into_inner());
        if map
            .get(&self.key)
            .is_some_and(|cur| Arc::ptr_eq(cur, &self.router))
        {
            map.remove(&self.key);
        }
    }
}

fn open_verified_parent_dir(
    dest_path: &Path,
    expected_dir_hash: [u8; 32],
) -> Result<std::fs::File, ErrorCode> {
    let parent = dest_path.parent().ok_or(ErrorCode::Forbidden)?;
    let sym_parent = std::fs::symlink_metadata(parent).map_err(|_| ErrorCode::Forbidden)?;
    if ara_transfer::is_symlink_or_reparse(&sym_parent) || !sym_parent.file_type().is_dir() {
        return Err(ErrorCode::Forbidden);
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
        opts.custom_flags(FILE_FLAG_BACKUP_SEMANTICS);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        #[cfg(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "arm")))]
        const O_NOFOLLOW: i32 = 0o100000;
        #[cfg(all(
            target_os = "linux",
            not(any(target_arch = "aarch64", target_arch = "arm"))
        ))]
        const O_NOFOLLOW: i32 = 0o400000;
        #[cfg(not(target_os = "linux"))]
        const O_NOFOLLOW: i32 = 0x0100;
        opts.custom_flags(O_NOFOLLOW);
    }
    let handle = opts.open(parent).map_err(|_| ErrorCode::Forbidden)?;
    if crate::ipc::grants::hash_dir_identity(parent).map_err(|_| ErrorCode::Forbidden)?
        != expected_dir_hash
    {
        return Err(ErrorCode::Forbidden);
    }
    Ok(handle)
}

fn prepend_initial_pause(
    mut ctrl_rx: mpsc::Receiver<ControlSignal>,
    pending_pause: Option<bool>,
) -> mpsc::Receiver<ControlSignal> {
    if pending_pause != Some(true) {
        return ctrl_rx;
    }
    let (tx, rx) = mpsc::channel(8);
    tokio::spawn(async move {
        if tx.send(ControlSignal::Pause).await.is_err() {
            return;
        }
        while let Some(sig) = ctrl_rx.recv().await {
            if tx.send(sig).await.is_err() {
                break;
            }
        }
    });
    rx
}

fn spawn_progress_pump(
    service: SharedDaemonService,
    local_id: u64,
    size: u64,
    progress: Arc<AtomicU64>,
    wire_bytes: Arc<AtomicU64>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(PROGRESS_POLL_INTERVAL);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut last_bytes = 0u64;
        let mut last_at = Instant::now();
        loop {
            interval.tick().await;
            let cur = progress.load(Ordering::Relaxed).min(size);
            let cur_wire = wire_bytes.load(Ordering::Relaxed).min(size);
            let now = Instant::now();
            let elapsed_ms = now.duration_since(last_at).as_millis() as u64;
            let bps = cur
                .saturating_sub(last_bytes)
                .saturating_mul(1000)
                .checked_div(elapsed_ms)
                .unwrap_or(0);
            last_bytes = cur;
            last_at = now;
            let mut svc = service.lock().await;
            svc.backend_mut()
                .update_transfer_progress_counters(local_id, cur, Some(cur_wire), bps);
        }
    })
}

/// Shared coordinator managing live C6 v2 file transfers over `PeerMesh` QUIC sessions.
pub struct DaemonTransferCoordinator {
    service: SharedDaemonService,
    control: Arc<ControlBridge>,
    mesh: Arc<PeerMesh>,
    budget: Arc<DeviceTransferBudget>,
    transfers_state_dir: PathBuf,
    send_sem: Arc<Semaphore>,
    receive_sem: Arc<Semaphore>,
    peek_sem: Arc<Semaphore>,
    split_sem: Arc<Semaphore>,
    pending_offers: Arc<StdMutex<HashMap<u64, oneshot::Sender<IncomingOfferDecision>>>>,
    routers: RouterMap,
    rate_limit_bytes_per_sec: Arc<AtomicU64>,
    offer_timeout_ms: AtomicU64,
    accepted_queue_timeout_ms: AtomicU64,
    allow_bulk_stream: bool,
}

impl DaemonTransferCoordinator {
    pub fn new(
        service: SharedDaemonService,
        control: Arc<ControlBridge>,
        mesh: Arc<PeerMesh>,
        transfers_state_dir: PathBuf,
    ) -> Arc<Self> {
        // Keep inbound and outbound admission independent (4 send + 4 receive = 8 tasks * 4 lanes = 32 streams).
        let budget = DeviceTransferBudget::new_with_parent(
            BudgetConfig {
                max_tasks: MAX_CONCURRENT_DAEMON_TRANSFERS * 2,
                ..BudgetConfig::default()
            },
            mesh.parent_budget(),
        );
        let persisted = scan_and_prune_managed_task_dirs(
            &transfers_state_dir,
            DEFAULT_PARTIAL_STAGING_RETENTION,
            DEFAULT_RECEIPT_RETENTION,
            &HashSet::new(),
            SystemTime::now(),
        );
        budget.set_persisted_disk_bytes(persisted);
        Arc::new(Self {
            service,
            control,
            mesh,
            budget,
            transfers_state_dir,
            send_sem: Arc::new(Semaphore::new(MAX_CONCURRENT_DAEMON_TRANSFERS)),
            receive_sem: Arc::new(Semaphore::new(MAX_CONCURRENT_DAEMON_TRANSFERS)),
            peek_sem: Arc::new(Semaphore::new(MAX_STREAM_PEEK_TASKS)),
            split_sem: Arc::new(Semaphore::new(MAX_CONCURRENT_SPLIT_STREAMS)),
            pending_offers: Arc::new(StdMutex::new(HashMap::new())),
            routers: Arc::new(StdMutex::new(HashMap::new())),
            rate_limit_bytes_per_sec: Arc::new(AtomicU64::new(0)),
            offer_timeout_ms: AtomicU64::new(INCOMING_OFFER_TIMEOUT.as_millis() as u64),
            accepted_queue_timeout_ms: AtomicU64::new(ACCEPTED_QUEUE_TIMEOUT.as_millis() as u64),
            allow_bulk_stream: false,
        })
    }

    pub fn set_offer_timeout(&self, timeout: Duration) {
        let ms = u64::try_from(timeout.as_millis())
            .unwrap_or(u64::MAX)
            .max(1);
        self.offer_timeout_ms.store(ms, Ordering::Release);
    }

    pub fn with_offer_timeout(self: Arc<Self>, timeout: Duration) -> Arc<Self> {
        self.set_offer_timeout(timeout);
        self
    }

    fn offer_timeout(&self) -> Duration {
        Duration::from_millis(self.offer_timeout_ms.load(Ordering::Acquire))
    }

    pub fn set_accepted_queue_timeout(&self, timeout: Duration) {
        let ms = u64::try_from(timeout.as_millis())
            .unwrap_or(u64::MAX)
            .max(1);
        self.accepted_queue_timeout_ms.store(ms, Ordering::Release);
    }

    pub fn with_accepted_queue_timeout(self: Arc<Self>, timeout: Duration) -> Arc<Self> {
        self.set_accepted_queue_timeout(timeout);
        self
    }

    fn accepted_queue_timeout(&self) -> Duration {
        Duration::from_millis(self.accepted_queue_timeout_ms.load(Ordering::Acquire))
    }

    async fn refresh_storage_budget(&self) {
        let protected = self.service.lock().await.backend().active_incoming_state_dirs();
        let root = self.transfers_state_dir.clone();
        let budget = self.budget.clone();
        let persisted = tokio::task::spawn_blocking(move || {
            scan_and_prune_managed_task_dirs(
                &root,
                DEFAULT_PARTIAL_STAGING_RETENTION,
                DEFAULT_RECEIPT_RETENTION,
                &protected,
                SystemTime::now(),
            )
        })
        .await
        .unwrap_or(0);
        budget.set_persisted_disk_bytes(persisted);
    }

    pub fn set_rate_limit_handle(&mut self, handle: Arc<AtomicU64>) {
        self.rate_limit_bytes_per_sec = handle;
    }

    /// Explicitly enable synthetic `BulkStream` endpoints (disabled by default in production).
    pub fn set_allow_bulk_stream(&mut self, allow: bool) {
        self.allow_bulk_stream = allow;
    }

    pub fn budget(&self) -> Arc<DeviceTransferBudget> {
        self.budget.clone()
    }

    /// Attach a callback to `PeerMesh` so every new live `BoundQuinnSession` spawns one stream router.
    pub fn attach_to_mesh(self: &Arc<Self>) {
        let coord = Arc::downgrade(self);
        self.mesh.set_session_attached_hook(Arc::new(
            move |peer_id, room_epoch, path_id, session| {
                if let Some(c) = coord.upgrade() {
                    c.spawn_session_router(peer_id, room_epoch, path_id, session);
                }
            },
        ));
    }

    fn spawn_session_router(
        self: &Arc<Self>,
        peer_id: PeerId,
        room_epoch: u64,
        path_id: u64,
        session: Arc<BoundQuinnSession>,
    ) {
        let router = SessionStreamRouter::new();
        let key = (peer_id, room_epoch, path_id);
        let prev = self
            .routers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(key, router.clone());
        if let Some(old) = prev {
            old.close_all();
        }
        let guard = RouterGuard {
            routers: self.routers.clone(),
            key,
            router: router.clone(),
        };
        let coord = self.clone();
        tokio::spawn(async move {
            let _guard = guard;
            loop {
                let Ok(stream) = session.accept_stream().await else {
                    break;
                };
                let Ok(peer_peek_permit) = router.peek_sem.clone().try_acquire_owned() else {
                    drop(stream);
                    continue;
                };
                let Ok(global_peek_permit) = coord.peek_sem.clone().try_acquire_owned() else {
                    drop(peer_peek_permit);
                    drop(stream);
                    continue;
                };
                let coord_c = coord.clone();
                let router_c = router.clone();
                let sess_c = session.clone();
                tokio::spawn(async move {
                    coord_c
                        .handle_incoming_stream(
                            peer_id,
                            room_epoch,
                            sess_c,
                            router_c,
                            stream,
                            peer_peek_permit,
                            global_peek_permit,
                        )
                        .await;
                });
            }
        });
    }

    #[expect(clippy::too_many_arguments)]
    async fn handle_incoming_stream(
        self: Arc<Self>,
        peer_id: PeerId,
        room_epoch: u64,
        session: Arc<BoundQuinnSession>,
        router: Arc<SessionStreamRouter>,
        stream: ReliableStream,
        peer_peek_permit: OwnedSemaphorePermit,
        global_peek_permit: OwnedSemaphorePermit,
    ) {
        enum ParsedIncoming {
            ControlProbe(u64),
            VerifyRequest {
                flow_id: ara_proto::FlowId,
                first_seq: u64,
                clock_epoch: u64,
                items: Vec<ara_proto::mux::VerifyEntry>,
            },
            BulkStream(u8),
            Split([u8; 1]),
            FileData([u8; 18]),
            FileCoord {
                hdr_bytes: [u8; 18],
                hdr: CoordStreamHeader,
                len_buf: [u8; 4],
                body: Bytes,
            },
            InvalidCoord {
                transfer_id: u64,
                code: ErrorCode,
            },
            InvalidFolderCoord(ErrorCode),
            Ignore,
        }

        let (mut rx, mut tx) = stream.into_inner();
        let parsed = tokio::time::timeout(STREAM_HEADER_READ_TIMEOUT, async {
            let mut lead = [0u8; 1];
            if rx.read_exact(&mut lead).await.is_err() {
                return ParsedIncoming::Ignore;
            }
            let header = StreamHeader::decode(lead[0]);
            if session.alpn().as_deref() == Some(ara_proto::mux::ALPN_FILE)
                && !matches!(
                    header,
                    Ok(StreamHeader::FileData
                        | StreamHeader::FileCoord
                        | StreamHeader::FolderCoord)
                )
            {
                return ParsedIncoming::Ignore;
            }
            match header {
                Ok(StreamHeader::FolderCoord) => {
                    ParsedIncoming::InvalidFolderCoord(ErrorCode::Forbidden)
                }
                Ok(StreamHeader::Control) => {
                    let mut len_buf = [0u8; 4];
                    if rx.read_exact(&mut len_buf).await.is_err() {
                        return ParsedIncoming::Ignore;
                    }
                    let Ok(len) = decode_record_len(len_buf) else {
                        return ParsedIncoming::Ignore;
                    };
                    let mut body = vec![0u8; len];
                    if rx.read_exact(&mut body).await.is_err() {
                        return ParsedIncoming::Ignore;
                    }
                    match ControlRecord::decode_record_body(&body, false) {
                        Ok(ControlRecord::Probe(nonce)) => ParsedIncoming::ControlProbe(nonce),
                        Ok(ControlRecord::VerifyRequest {
                            flow_id,
                            first_seq,
                            clock_epoch,
                            items,
                        }) => ParsedIncoming::VerifyRequest {
                            flow_id,
                            first_seq,
                            clock_epoch,
                            items,
                        },
                        _ => ParsedIncoming::Ignore,
                    }
                }
                Ok(StreamHeader::BulkStream) => {
                    if !self.allow_bulk_stream {
                        return ParsedIncoming::Ignore;
                    }
                    let mut mode = [0u8; 1];
                    if rx.read_exact(&mut mode).await.is_err() {
                        return ParsedIncoming::Ignore;
                    }
                    ParsedIncoming::BulkStream(mode[0])
                }
                Ok(StreamHeader::Split) => ParsedIncoming::Split(lead),
                Ok(StreamHeader::FileData) => {
                    let mut rest = [0u8; 17];
                    if rx.read_exact(&mut rest).await.is_err() {
                        return ParsedIncoming::Ignore;
                    }
                    let mut dhdr_bytes = [0u8; 18];
                    dhdr_bytes[0] = lead[0];
                    dhdr_bytes[1..].copy_from_slice(&rest);
                    ParsedIncoming::FileData(dhdr_bytes)
                }
                Ok(StreamHeader::FileCoord) => {
                    let mut rest = [0u8; 17];
                    if rx.read_exact(&mut rest).await.is_err() {
                        return ParsedIncoming::Ignore;
                    }
                    let mut hdr_bytes = [0u8; 18];
                    hdr_bytes[0] = lead[0];
                    hdr_bytes[1..].copy_from_slice(&rest);
                    let Ok(hdr) = CoordStreamHeader::decode(&hdr_bytes) else {
                        return ParsedIncoming::Ignore;
                    };
                    let mut len_buf = [0u8; 4];
                    if rx.read_exact(&mut len_buf).await.is_err() {
                        return ParsedIncoming::Ignore;
                    }
                    let len = u32::from_be_bytes(len_buf) as usize;
                    if !(1..=FileMessage::MAX_LEN).contains(&len) {
                        return ParsedIncoming::InvalidCoord {
                            transfer_id: hdr.transfer_id,
                            code: ErrorCode::InvalidLength,
                        };
                    }
                    let mut body = vec![0u8; len];
                    if rx.read_exact(&mut body).await.is_err() {
                        return ParsedIncoming::Ignore;
                    }
                    ParsedIncoming::FileCoord {
                        hdr_bytes,
                        hdr,
                        len_buf,
                        body: Bytes::from(body),
                    }
                }
                _ => ParsedIncoming::Ignore,
            }
        })
        .await;
        // Release peek permits immediately once header/offer reading completes so idle pending offers
        // and active transfers never starve peeking of new incoming streams.
        drop((peer_peek_permit, global_peek_permit));

        let Ok(parsed) = parsed else {
            return;
        };
        match parsed {
            ParsedIncoming::ControlProbe(nonce) => {
                if let Ok(rec) = ControlRecord::ProbeAck(nonce).encode_record() {
                    let mut pkt = Vec::with_capacity(1 + rec.len());
                    pkt.push(StreamHeader::Control.encode());
                    pkt.extend_from_slice(&rec);
                    let ok = tokio::time::timeout(STREAM_HEADER_READ_TIMEOUT, async {
                        tx.write_all(&pkt).await.is_ok() && tx.flush().await.is_ok()
                    })
                    .await
                    .unwrap_or(false);
                    if ok {
                        // Reuse the same priority-200 control stream for subsequent probes (up to 256).
                        for _ in 1..MAX_PROBES_PER_STREAM {
                            let next = tokio::time::timeout(STREAM_HEADER_READ_TIMEOUT, async {
                                let mut len_buf = [0u8; 4];
                                if rx.read_exact(&mut len_buf).await.is_err() {
                                    return None;
                                }
                                let len = decode_record_len(len_buf).ok()?;
                                let mut body = vec![0u8; len];
                                if rx.read_exact(&mut body).await.is_err() {
                                    return None;
                                }
                                match ControlRecord::decode_record_body(&body, false).ok()? {
                                    ControlRecord::Probe(n) => Some(n),
                                    _ => None,
                                }
                            })
                            .await;
                            let Ok(Some(next_nonce)) = next else {
                                break;
                            };
                            let Ok(ack) = ControlRecord::ProbeAck(next_nonce).encode_record()
                            else {
                                break;
                            };
                            let sent = tokio::time::timeout(STREAM_HEADER_READ_TIMEOUT, async {
                                tx.write_all(&ack).await.is_ok() && tx.flush().await.is_ok()
                            })
                            .await
                            .unwrap_or(false);
                            if !sent {
                                break;
                            }
                        }
                    }
                    let _ = tx.shutdown().await;
                }
            }
            ParsedIncoming::VerifyRequest {
                flow_id,
                first_seq,
                clock_epoch,
                items,
            } => {
                let now_ns = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_nanos().min(u64::MAX as u128) as u64)
                    .unwrap_or(0);
                if let Ok(fb) = self.mesh.answer_verify_request(
                    peer_id,
                    flow_id,
                    first_seq,
                    clock_epoch,
                    &items,
                    now_ns,
                    Instant::now(),
                ) && let Ok(rec) = fb.encode_record()
                {
                    let mut pkt = Vec::with_capacity(1 + rec.len());
                    pkt.push(StreamHeader::Control.encode());
                    pkt.extend_from_slice(&rec);
                    let _ = tokio::time::timeout(STREAM_HEADER_READ_TIMEOUT, async {
                        tx.write_all(&pkt).await.is_ok() && tx.flush().await.is_ok()
                    })
                    .await;
                }
                let _ = tx.shutdown().await;
            }
            ParsedIncoming::BulkStream(mode) => {
                if !self.allow_bulk_stream {
                    let _ = tx.shutdown().await;
                    return;
                }
                let Ok(_bulk_permit) = router.bulk_sem.clone().try_acquire_owned() else {
                    let _ = tx.shutdown().await;
                    return;
                };
                let is_authorized = || {
                    self.control
                        .active_room_mesh_context()
                        .filter(|c| c.epoch == room_epoch)
                        .is_some_and(|ctx| {
                            ctx.verifier
                                .read()
                                .unwrap_or_else(|e| e.into_inner())
                                .bound_snapshot_version(session.peer(), unix_now_secs())
                                .is_ok()
                        })
                };
                if !is_authorized() {
                    let _ = tx.shutdown().await;
                    return;
                }
                static BULK_TX_BUF: [u8; 64 * 1024] = [0xA5u8; 64 * 1024];
                match mode {
                    0x01 => {
                        // Discard sink returning total received byte count (u64 BE).
                        let mut buf = vec![0u8; 64 * 1024];
                        let mut total = 0u64;
                        let mut chunks = 0u32;
                        while let Ok(n) = rx.read(&mut buf).await {
                            if n == 0 {
                                break;
                            }
                            chunks = chunks.wrapping_add(1);
                            if chunks.is_multiple_of(16) && !is_authorized() {
                                let _ = tx.shutdown().await;
                                return;
                            }
                            total = total.saturating_add(n as u64);
                            if total > MAX_BULK_STREAM_BYTES {
                                let _ = tx.shutdown().await;
                                return;
                            }
                        }
                        let _ = tx.write_all(&total.to_be_bytes()).await;
                        let _ = tx.flush().await;
                        let _ = tx.shutdown().await;
                    }
                    0x02 => {
                        // Bidirectional stream: read requested TX byte count, stream static buffer while draining RX.
                        let mut req_len = [0u8; 8];
                        if rx.read_exact(&mut req_len).await.is_err() {
                            let _ = tx.shutdown().await;
                            return;
                        }
                        let to_send = u64::from_be_bytes(req_len).min(MAX_BULK_STREAM_BYTES);
                        let rx_task = async {
                            let mut buf = vec![0u8; 64 * 1024];
                            let mut total = 0u64;
                            let mut chunks = 0u32;
                            while let Ok(n) = rx.read(&mut buf).await {
                                if n == 0 {
                                    break;
                                }
                                chunks = chunks.wrapping_add(1);
                                if chunks.is_multiple_of(16) && !is_authorized() {
                                    break;
                                }
                                total = total.saturating_add(n as u64);
                                if total > MAX_BULK_STREAM_BYTES {
                                    break;
                                }
                            }
                            total
                        };
                        let tx_task = async {
                            let mut rem = to_send;
                            let mut chunks = 0u32;
                            while rem > 0 {
                                chunks = chunks.wrapping_add(1);
                                if chunks.is_multiple_of(16) && !is_authorized() {
                                    break;
                                }
                                let n = rem.min(BULK_TX_BUF.len() as u64) as usize;
                                if tx.write_all(&BULK_TX_BUF[..n]).await.is_err() {
                                    break;
                                }
                                rem -= n as u64;
                            }
                            let _ = tx.flush().await;
                        };
                        let (rx_total, ()) = tokio::join!(rx_task, tx_task);
                        if !is_authorized() {
                            let _ = tx.shutdown().await;
                            return;
                        }
                        let _ = tx.write_all(&rx_total.to_be_bytes()).await;
                        let _ = tx.flush().await;
                        let _ = tx.shutdown().await;
                    }
                    _ => {
                        let _ = tx.shutdown().await;
                    }
                }
            }
            ParsedIncoming::Split(lead) => {
                let Ok(_peer_split_permit) = router.split_sem.clone().try_acquire_owned() else {
                    if let Ok(b) = ara_proto::mux::SplitOpenReply::Err(ErrorCode::Busy).encode() {
                        let _ = tx.write_all(&[b]).await;
                    }
                    let _ = tx.shutdown().await;
                    return;
                };
                let Ok(_global_split_permit) = self.split_sem.clone().try_acquire_owned() else {
                    if let Ok(b) = ara_proto::mux::SplitOpenReply::Err(ErrorCode::Busy).encode() {
                        let _ = tx.write_all(&[b]).await;
                    }
                    let _ = tx.shutdown().await;
                    return;
                };
                let chained_rx: Box<dyn AsyncRead + Send + Unpin> =
                    Box::new(io::Cursor::new(lead.to_vec()).chain(rx));
                let split_stream = join(chained_rx, tx);
                let control = self.control.clone();
                let mesh_exit = self.mesh.clone();
                let sess_auth = session.clone();
                let _ = RemoteSplitConnector::serve_split_stream(
                    split_stream,
                    peer_id,
                    move |_pid, dst| {
                        let peer_authorized = control
                            .active_room_mesh_context()
                            .filter(|c| c.epoch == room_epoch)
                            .is_some_and(|ctx| {
                                ctx.verifier
                                    .read()
                                    .unwrap_or_else(|e| e.into_inner())
                                    .bound_snapshot_version(sess_auth.peer(), unix_now_secs())
                                    .is_ok()
                            });
                        let local_vip = control
                            .identity_snapshot()
                            .0
                            .and_then(|s| s.parse::<IpAddr>().ok());
                        let exit_cfg = mesh_exit.exit_config();
                        authorize_split_target_with_exit(
                            local_vip,
                            peer_authorized,
                            dst,
                            exit_cfg.allow_exit,
                            &exit_cfg.allow_local_ports,
                        )
                    },
                    SPLIT_CONNECT_TIMEOUT,
                )
                .await;
            }
            ParsedIncoming::FileData(dhdr_bytes) => {
                let Ok(dhdr) = DataStreamHeader::decode(&dhdr_bytes) else {
                    return;
                };
                let queue = router
                    .data_routes
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .get(&(dhdr.transfer_id, dhdr.attempt))
                    .cloned();
                if let Some(q) = queue {
                    let chained: Box<dyn AsyncRead + Send + Unpin> =
                        Box::new(io::Cursor::new(dhdr_bytes.to_vec()).chain(rx));
                    let _ = q.try_push(join(chained, tx));
                }
            }
            ParsedIncoming::InvalidCoord { transfer_id, code } => {
                write_coord_cancel(&mut tx, transfer_id, code).await;
            }
            ParsedIncoming::InvalidFolderCoord(code) => {
                let _ = write_folder_frame(
                    &mut tx,
                    &FolderFrame {
                        body: Some(FolderBody::Rejected(code as i32)),
                    },
                )
                .await;
                let _ = tx.shutdown().await;
            }
            ParsedIncoming::FileCoord {
                hdr_bytes,
                hdr,
                len_buf,
                body,
            } => {
                let Ok(CoordFrame::V1(msg)) = CoordFrame::decode_body(body.clone(), false) else {
                    write_coord_cancel(&mut tx, hdr.transfer_id, ErrorCode::InvalidFrame).await;
                    return;
                };
                let offer = match msg {
                    FileMessage {
                        transfer_id,
                        body: Some(File::Offer(offer)),
                    } if transfer_id == hdr.transfer_id
                        && ara_transfer::sanitize_display_name(&offer.display_name).is_ok()
                        && offer.sha256.len() == 32 =>
                    {
                        offer
                    }
                    _ => {
                        write_coord_cancel(&mut tx, hdr.transfer_id, ErrorCode::InvalidFrame).await;
                        return;
                    }
                };
                let Ok(expected_sha256): Result<[u8; 32], _> = offer.sha256.as_ref().try_into()
                else {
                    write_coord_cancel(&mut tx, hdr.transfer_id, ErrorCode::InvalidFrame).await;
                    return;
                };

                let Some(ctx) = self
                    .control
                    .active_room_mesh_context()
                    .filter(|c| c.epoch == room_epoch)
                else {
                    write_coord_cancel(&mut tx, hdr.transfer_id, ErrorCode::Forbidden).await;
                    return;
                };
                let allowed = ctx
                    .verifier
                    .read()
                    .unwrap_or_else(|e| e.into_inner())
                    .authorize_file(session.peer(), unix_now_secs())
                    .is_ok();
                if !allowed {
                    write_coord_cancel(&mut tx, hdr.transfer_id, ErrorCode::Forbidden).await;
                    return;
                }

                let xfer_state_dir = self.transfers_state_dir.join(format!(
                    "{}-{:016x}",
                    hex::encode(peer_id.0),
                    hdr.transfer_id
                ));
                let task_key = TransferTaskKey {
                    network_id: ctx.network_id,
                    sender: peer_id,
                    receiver: self.control.self_peer_id(),
                    transfer_id: hdr.transfer_id,
                };
                // Register the Offered transfer and insert its decision channel while holding
                // `self.service` so an immediate AcceptFile/DeclineFile/CancelTransfer cannot miss
                // `pending_offers`. Lock order is strictly `service -> pending_offers` (acyclic).
                let (decision_tx, mut decision_rx) = oneshot::channel::<IncomingOfferDecision>();
                let reg_res = {
                    let mut svc = self.service.lock().await;
                    let mut offers = self
                        .pending_offers
                        .lock()
                        .unwrap_or_else(|e| e.into_inner());
                    if offers.len() >= MAX_PENDING_INCOMING_OFFERS {
                        Err(ErrorCode::Busy)
                    } else {
                        match svc.backend_mut().register_transfer(
                            TransferStatus {
                                transfer_id: 0,
                                peer_id: Bytes::copy_from_slice(&peer_id.0),
                                display_name: offer.display_name.clone(),
                                size: offer.size,
                                persisted: 0,
                                bytes_per_sec: 0,
                                incoming: true,
                                state: TransferState::Offered as i32,
                            },
                            None,
                            None,
                        ) {
                            Ok(id) => {
                                svc.backend_mut().attach_incoming_offer_meta(
                                    id,
                                    IncomingOfferMeta {
                                        task_key,
                                        attempt: hdr.attempt,
                                        size: offer.size,
                                        sha256: expected_sha256,
                                        state_dir: xfer_state_dir.clone(),
                                    },
                                );
                                offers.insert(id, decision_tx);
                                Ok(id)
                            }
                            Err(code) => Err(code),
                        }
                    }
                };
                let Ok(local_id) = reg_res else {
                    write_coord_cancel(&mut tx, hdr.transfer_id, ErrorCode::Busy).await;
                    return;
                };
                let _offer_guard = PendingOfferGuard {
                    offers: self.pending_offers.clone(),
                    local_id,
                };

                enum OfferWaitOutcome {
                    Accept {
                        grant: RedeemedGrant,
                        ctrl_rx: mpsc::Receiver<ControlSignal>,
                        publish_gate: Arc<PublishCommitGate>,
                    },
                    Decline,
                    Expired,
                    RemoteEnded(TransferState),
                    SessionClosed,
                }
                let mut early_rx_buf = BytesMut::new();
                let offer_deadline = tokio::time::sleep(self.offer_timeout());
                tokio::pin!(offer_deadline);
                let decision = loop {
                    tokio::select! {
                        biased;
                        res = &mut decision_rx => break match res {
                            Ok(IncomingOfferDecision::Accept {
                                grant,
                                ctrl_rx,
                                publish_gate,
                            }) => OfferWaitOutcome::Accept {
                                grant,
                                ctrl_rx,
                                publish_gate,
                            },
                            Ok(IncomingOfferDecision::Decline) | Err(_) => OfferWaitOutcome::Decline,
                        },
                        read_res = rx.read_buf(&mut early_rx_buf) => match read_res {
                            Ok(0) | Err(_) => break OfferWaitOutcome::RemoteEnded(TransferState::Failed),
                            Ok(_) => {
                                if let Some(state) = try_decode_early_sender_cancel(&mut early_rx_buf) {
                                    break OfferWaitOutcome::RemoteEnded(state);
                                }
                            }
                        },
                        _ = session.closed() => break OfferWaitOutcome::SessionClosed,
                        _ = &mut offer_deadline => break OfferWaitOutcome::Expired,
                    }
                };
                drop(_offer_guard);

                let (grant, mut ctrl_rx, publish_gate) = match decision {
                    OfferWaitOutcome::Accept {
                        grant,
                        ctrl_rx,
                        publish_gate,
                    } => (grant, ctrl_rx, publish_gate),
                    OfferWaitOutcome::Decline => {
                        // ErrorCode::Unspecified signals explicit user decline/cancel on File::Cancel.
                        write_coord_cancel(&mut tx, hdr.transfer_id, ErrorCode::Unspecified).await;
                        let mut svc = self.service.lock().await;
                        svc.backend_mut()
                            .finish_transfer(local_id, 0, TransferState::Declined);
                        return;
                    }
                    OfferWaitOutcome::Expired => {
                        write_coord_cancel(&mut tx, hdr.transfer_id, ErrorCode::Expired).await;
                        let mut svc = self.service.lock().await;
                        svc.backend_mut()
                            .finish_transfer(local_id, 0, TransferState::Expired);
                        return;
                    }
                    OfferWaitOutcome::RemoteEnded(state) => {
                        let mut svc = self.service.lock().await;
                        svc.backend_mut().finish_transfer(local_id, 0, state);
                        return;
                    }
                    OfferWaitOutcome::SessionClosed => {
                        let mut svc = self.service.lock().await;
                        svc.backend_mut()
                            .finish_transfer(local_id, 0, TransferState::Failed);
                        return;
                    }
                };

                let pinned_parent_dir =
                    match open_verified_parent_dir(&grant.path, grant.dir_identity_hash) {
                        Ok(dir) => dir,
                        Err(code) => {
                            write_coord_cancel(&mut tx, hdr.transfer_id, code).await;
                            self.service.lock().await.backend_mut().finish_transfer(
                                local_id,
                                0,
                                TransferState::Failed,
                            );
                            return;
                        }
                    };
                let mut pending_pause: Option<bool> = None;
                let queue_deadline = tokio::time::sleep(self.accepted_queue_timeout());
                tokio::pin!(queue_deadline);
                let _permit = loop {
                    tokio::select! {
                        biased;
                        sig = ctrl_rx.recv() => match sig {
                            None | Some(ControlSignal::Cancel) => {
                                write_coord_cancel(&mut tx, hdr.transfer_id, ErrorCode::Unspecified).await;
                                return;
                            }
                            Some(ControlSignal::Pause) => {
                                pending_pause = Some(true);
                                continue;
                            }
                            Some(ControlSignal::Resume) => {
                                pending_pause = Some(false);
                                continue;
                            }
                        },
                        read_res = rx.read_buf(&mut early_rx_buf) => match read_res {
                            Ok(0) | Err(_) => {
                                self.service.lock().await.backend_mut().finish_transfer(local_id, 0, TransferState::Failed);
                                return;
                            }
                            Ok(_) => {
                                if let Some(state) = try_decode_early_sender_cancel(&mut early_rx_buf) {
                                    self.service.lock().await.backend_mut().finish_transfer(local_id, 0, state);
                                    return;
                                }
                            }
                        },
                        _ = session.closed() => {
                            self.service.lock().await.backend_mut().finish_transfer(local_id, 0, TransferState::Failed);
                            return;
                        }
                        _ = &mut queue_deadline => {
                            write_coord_cancel(&mut tx, hdr.transfer_id, ErrorCode::Expired).await;
                            self.service.lock().await.backend_mut().finish_transfer(local_id, 0, TransferState::Expired);
                            return;
                        }
                        turn = self.receive_sem.clone().acquire_owned() => {
                            break turn.expect("receive semaphore stays open");
                        }
                    }
                };
                if !self
                    .service
                    .lock()
                    .await
                    .backend_mut()
                    .mark_transfer_active_if_offered(local_id)
                {
                    write_coord_cancel(&mut tx, hdr.transfer_id, ErrorCode::Unspecified).await;
                    return;
                }

                let route_key = (hdr.transfer_id, hdr.attempt);
                let data_queue = BoundedStreamQueue::new(usize::from(MAX_LANES).max(8));
                let route_inserted = {
                    let mut routes = router.data_routes.lock().unwrap_or_else(|e| e.into_inner());
                    if let std::collections::hash_map::Entry::Vacant(slot) = routes.entry(route_key)
                    {
                        slot.insert(data_queue.clone());
                        true
                    } else {
                        false
                    }
                };
                if !route_inserted {
                    write_coord_cancel(&mut tx, hdr.transfer_id, ErrorCode::Busy).await;
                    let mut svc = self.service.lock().await;
                    svc.backend_mut()
                        .finish_transfer(local_id, 0, TransferState::Failed);
                    return;
                }
                let _route_guard = DataRouteGuard {
                    router: router.clone(),
                    key: route_key,
                    queue: data_queue.clone(),
                };

                if let Err(err) = crate::ipc::service::ensure_private_dir(&xfer_state_dir) {
                    let wire_code = match err {
                        ErrorCode::Unspecified => ErrorCode::Busy,
                        other => other,
                    };
                    write_coord_cancel(&mut tx, hdr.transfer_id, wire_code).await;
                    let mut svc = self.service.lock().await;
                    svc.backend_mut()
                        .finish_transfer(local_id, 0, TransferState::Failed);
                    return;
                }
                let mut prefixed = Vec::with_capacity(18 + 4 + body.len() + early_rx_buf.len());
                prefixed.extend_from_slice(&hdr_bytes);
                prefixed.extend_from_slice(&len_buf);
                prefixed.extend_from_slice(&body);
                prefixed.extend_from_slice(&early_rx_buf);
                let coord_rx: Box<dyn AsyncRead + Send + Unpin> =
                    Box::new(io::Cursor::new(prefixed).chain(rx));
                let transport = PreopenedSessionTransport {
                    session: session.clone(),
                    first_coord: StdMutex::new(Some(join(coord_rx, tx))),
                    data_queue,
                };

                let target_name_hash = *blake3::hash(
                    grant
                        .path
                        .file_name()
                        .unwrap_or_default()
                        .to_string_lossy()
                        .as_bytes(),
                )
                .as_bytes();
                let principal = LocalPrincipalBinding {
                    local_user_id: grant.user_id_hash,
                    target_dir_id: grant.dir_identity_hash,
                    target_name_hash,
                };
                self.refresh_storage_budget().await;
                let progress = Arc::new(AtomicU64::new(0));
                let wire_bytes = Arc::new(AtomicU64::new(0));
                let pump = spawn_progress_pump(
                    self.service.clone(),
                    local_id,
                    offer.size,
                    progress.clone(),
                    wire_bytes.clone(),
                );
                let remote_cancel = Arc::new(AtomicBool::new(false));
                let pause_svc = self.service.clone();
                let pause_rt = tokio::runtime::Handle::current();
                let pause_hook: Arc<dyn Fn(bool) + Send + Sync> = Arc::new(move |paused| {
                    let s = pause_svc.clone();
                    pause_rt.spawn(async move {
                        s.lock()
                            .await
                            .backend_mut()
                            .set_transfer_paused(local_id, paused);
                    });
                });
                let receiver = MultistreamReceiver::new(
                    self.budget.clone(),
                    MultistreamConfig {
                        lanes: LanePreference {
                            requested: DEFAULT_DAEMON_LANES,
                            require_exact: false,
                        },
                        idle_timeout: TRANSFER_IDLE_TIMEOUT,
                        ..Default::default()
                    },
                )
                .with_progress_counter(progress.clone())
                .with_wire_bytes_counter(wire_bytes.clone())
                .with_remote_cancel_flag(remote_cancel.clone())
                .with_remote_pause_hook(pause_hook)
                .with_publish_gate(publish_gate.clone())
                .with_receipt_confirm_only(grant.receipt_confirm_only);
                let verifier = ctx.verifier.clone();
                let sess_auth = session.clone();
                let dest_path_for_auth = grant.path.clone();
                let expected_dir_hash = grant.dir_identity_hash;
                let _keep_dir_pinned = pinned_parent_dir;
                let ctrl_rx = prepend_initial_pause(ctrl_rx, pending_pause);
                let res = receiver
                    .receive_attempt(
                        &transport,
                        MultistreamTarget {
                            task_key,
                            size: offer.size,
                            sha256: expected_sha256,
                            principal,
                            state_dir: xfer_state_dir.clone(),
                            dest_path: grant.path,
                            lane_pref: LanePreference {
                                requested: DEFAULT_DAEMON_LANES,
                                require_exact: false,
                            },
                        },
                        move || {
                            verifier
                                .read()
                                .map_err(|_| ErrorCode::Forbidden)?
                                .authorize_file(sess_auth.peer(), unix_now_secs())?;
                            let parent =
                                dest_path_for_auth.parent().ok_or(ErrorCode::Forbidden)?;
                            let sym_parent = std::fs::symlink_metadata(parent)
                                .map_err(|_| ErrorCode::Forbidden)?;
                            if ara_transfer::is_symlink_or_reparse(&sym_parent)
                                || !sym_parent.file_type().is_dir()
                            {
                                return Err(ErrorCode::Forbidden);
                            }
                            if crate::ipc::grants::hash_dir_identity(parent)
                                .map_err(|_| ErrorCode::Forbidden)?
                                != expected_dir_hash
                            {
                                return Err(ErrorCode::Forbidden);
                            }
                            Ok(())
                        },
                        Some(ctrl_rx),
                        None,
                    )
                    .await;
                pump.abort();
                drop(_keep_dir_pinned);
                let cancelled = res.is_err()
                    && (remote_cancel.load(Ordering::Acquire) || publish_gate.is_cancelled());
                if cancelled {
                    let cleanup_dir = xfer_state_dir;
                    let _ = tokio::task::spawn_blocking(move || {
                        remove_unlocked_unpublished_task_dir(&cleanup_dir)
                    })
                    .await;
                }
                self.refresh_storage_budget().await;
                let mut svc = self.service.lock().await;
                match res {
                    Ok(ReceiveOutcome::Completed(_) | ReceiveOutcome::AlreadyPublished) => {
                        svc.backend_mut().update_transfer_progress_counters(
                            local_id,
                            offer.size,
                            Some(wire_bytes.load(Ordering::Acquire)),
                            0,
                        );
                        svc.backend_mut().finish_transfer(
                            local_id,
                            offer.size,
                            TransferState::Complete,
                        );
                    }
                    Err(err) => {
                        tracing::debug!(local_id, code = ?err, "daemon receive failed");
                        let cur = progress.load(Ordering::Acquire).min(offer.size);
                        let state = if cancelled {
                            TransferState::Cancelled
                        } else {
                            TransferState::Failed
                        };
                        svc.backend_mut().finish_transfer(local_id, cur, state);
                    }
                }
            }
            ParsedIncoming::Ignore => {}
        }
    }

    pub async fn run_event_loop(self: Arc<Self>, mut rx: mpsc::Receiver<DaemonTransferEvent>) {
        while let Some(event) = rx.recv().await {
            match event {
                DaemonTransferEvent::AcceptIncoming {
                    transfer_id,
                    grant,
                    ctrl_rx,
                    publish_gate,
                } => {
                    let tx = self
                        .pending_offers
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .remove(&transfer_id);
                    if let Some(sender) = tx {
                        let _ = sender.send(IncomingOfferDecision::Accept {
                            grant,
                            ctrl_rx,
                            publish_gate,
                        });
                    } else {
                        let mut svc = self.service.lock().await;
                        svc.backend_mut()
                            .finish_transfer(transfer_id, 0, TransferState::Failed);
                    }
                }
                DaemonTransferEvent::DeclineIncoming { transfer_id } => {
                    let tx = self
                        .pending_offers
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .remove(&transfer_id);
                    if let Some(sender) = tx {
                        let _ = sender.send(IncomingOfferDecision::Decline);
                    }
                }
                DaemonTransferEvent::StartSend {
                    transfer_id,
                    peer_id,
                    grant,
                    display_name,
                    size,
                    ctrl_rx,
                } => {
                    let Ok(permit) = self.send_sem.clone().try_acquire_owned() else {
                        let mut svc = self.service.lock().await;
                        svc.backend_mut()
                            .finish_transfer(transfer_id, 0, TransferState::Failed);
                        continue;
                    };
                    let coord = self.clone();
                    tokio::spawn(async move {
                        let _permit = permit;
                        coord
                            .run_send(transfer_id, peer_id, grant, display_name, size, ctrl_rx)
                            .await;
                    });
                }
            }
        }
    }

    async fn run_send(
        self: Arc<Self>,
        local_id: u64,
        peer_id: PeerId,
        grant: RedeemedGrant,
        display_name: String,
        size: u64,
        ctrl_rx: mpsc::Receiver<ControlSignal>,
    ) {
        let Some(ctx) = self.control.active_room_mesh_context() else {
            let mut svc = self.service.lock().await;
            svc.backend_mut()
                .finish_transfer(local_id, 0, TransferState::Failed);
            return;
        };
        let Some(bound) = self.mesh.session(&peer_id) else {
            let mut svc = self.service.lock().await;
            svc.backend_mut()
                .finish_transfer(local_id, 0, TransferState::Failed);
            return;
        };
        let allowed = ctx
            .verifier
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .authorize_file(bound.peer(), unix_now_secs())
            .is_ok();
        if !allowed {
            let mut svc = self.service.lock().await;
            svc.backend_mut()
                .finish_transfer(local_id, 0, TransferState::Failed);
            return;
        }
        let Some(expected_id) = grant.file_identity else {
            let mut svc = self.service.lock().await;
            svc.backend_mut()
                .finish_transfer(local_id, 0, TransferState::Failed);
            return;
        };
        let mut ctrl_rx = ctrl_rx;
        let prehash_cancel = Arc::new(AtomicBool::new(false));
        let prehash_cancel_bg = prehash_cancel.clone();
        let prehash_budget = self.budget.clone();
        let src_path = grant.path.clone();
        let hash_fut = tokio::task::spawn_blocking(
            move || -> Result<
                (
                    [u8; 32],
                    Vec<[u8; 32]>,
                    ara_transfer::budget::MemoryReservationGuard,
                ),
                ErrorCode,
            > {
                let link_meta =
                    std::fs::symlink_metadata(&src_path).map_err(|_| ErrorCode::NotFound)?;
                if !link_meta.file_type().is_file() {
                    return Err(ErrorCode::Forbidden);
                }
                let mut file = std::fs::File::open(&src_path).map_err(|_| ErrorCode::NotFound)?;
                let live_id = file_identity(&file).map_err(|_| ErrorCode::Unspecified)?;
                if live_id != expected_id {
                    return Err(ErrorCode::Forbidden);
                }
                let ((actual_len, digest, chunk_hashes), hash_guard) =
                    prehash_file_and_chunks_cancelable(&mut file, &prehash_budget, || {
                        prehash_cancel_bg.load(Ordering::Acquire)
                    })?;
                if actual_len != size {
                    return Err(ErrorCode::InvalidLength);
                }
                Ok((digest, chunk_hashes, hash_guard))
            },
        );
        let session_fut = self.mesh.file_session(&self.control, &ctx, peer_id);
        tokio::pin!(hash_fut);
        tokio::pin!(session_fut);
        let mut pending_pause: Option<bool> = None;
        let mut hash_out = None;
        let mut session_out = None;
        while hash_out.is_none() || session_out.is_none() {
            tokio::select! {
                biased;
                sig = ctrl_rx.recv() => match sig {
                    None | Some(ControlSignal::Cancel) => {
                        prehash_cancel.store(true, Ordering::Release);
                        let mut svc = self.service.lock().await;
                        svc.backend_mut()
                            .finish_transfer(local_id, 0, TransferState::Cancelled);
                        return;
                    }
                    Some(ControlSignal::Pause) => pending_pause = Some(true),
                    Some(ControlSignal::Resume) => pending_pause = Some(false),
                },
                res = &mut hash_fut, if hash_out.is_none() => match res {
                    Ok(Ok(v)) => hash_out = Some(v),
                    _ => {
                        let mut svc = self.service.lock().await;
                        svc.backend_mut()
                            .finish_transfer(local_id, 0, TransferState::Failed);
                        return;
                    }
                },
                res = &mut session_fut, if session_out.is_none() => match res {
                    Ok(b) => session_out = Some(b),
                    Err(_) => {
                        prehash_cancel.store(true, Ordering::Release);
                        let mut svc = self.service.lock().await;
                        svc.backend_mut()
                            .finish_transfer(local_id, 0, TransferState::Failed);
                        return;
                    }
                },
            }
        }
        let (sha256, chunk_hashes, hash_guard) = hash_out.expect("checked Some");
        let bound = session_out.expect("checked Some");
        let ctrl_rx = prepend_initial_pause(ctrl_rx, pending_pause);
        let (wire_transfer_id, attempt) = {
            let mut svc = self.service.lock().await;
            match svc
                .backend_mut()
                .begin_send_attempt(local_id, ctx.network_id, sha256)
            {
                Ok(ids) => ids,
                Err(_) => {
                    svc.backend_mut()
                        .finish_transfer(local_id, 0, TransferState::Failed);
                    return;
                }
            }
        };

        let task_key = TransferTaskKey {
            network_id: ctx.network_id,
            sender: self.control.self_peer_id(),
            receiver: peer_id,
            transfer_id: wire_transfer_id,
        };
        let progress = Arc::new(AtomicU64::new(0));
        let wire_bytes = Arc::new(AtomicU64::new(0));
        let pump = spawn_progress_pump(
            self.service.clone(),
            local_id,
            size,
            progress.clone(),
            wire_bytes.clone(),
        );
        let remote_cancel = Arc::new(AtomicBool::new(false));
        let pause_svc = self.service.clone();
        let pause_rt = tokio::runtime::Handle::current();
        let pause_hook: Arc<dyn Fn(bool) + Send + Sync> = Arc::new(move |paused| {
            let s = pause_svc.clone();
            pause_rt.spawn(async move {
                s.lock()
                    .await
                    .backend_mut()
                    .set_transfer_paused(local_id, paused);
            });
        });
        let waiting = Arc::new(AtomicBool::new(true));
        let sender = MultistreamSender::new(
            self.budget.clone(),
            MultistreamConfig {
                lanes: LanePreference {
                    requested: DEFAULT_DAEMON_LANES,
                    require_exact: false,
                },
                idle_timeout: TRANSFER_IDLE_TIMEOUT,
                offer_timeout: Some(
                    self.offer_timeout()
                        .saturating_add(self.accepted_queue_timeout())
                        .saturating_add(Duration::from_secs(15)),
                ),
                ..Default::default()
            },
        )
        .with_progress_counter(progress.clone())
        .with_wire_bytes_counter(wire_bytes.clone())
        .with_expected_source_identity(expected_id)
        .with_precomputed_chunk_hashes_guarded(chunk_hashes, hash_guard)
        .with_rate_limit(self.rate_limit_bytes_per_sec.clone())
        .with_offer_pending(waiting.clone())
        .with_remote_cancel_flag(remote_cancel.clone())
        .with_remote_pause_hook(pause_hook);
        let verifier = ctx.verifier.clone();
        let bound_auth = bound.clone();
        let res = sender
            .send_attempt(
                &bound,
                MultistreamSource {
                    task_key,
                    attempt,
                    offer: Offer {
                        display_name,
                        size,
                        sha256: Bytes::copy_from_slice(&sha256),
                    },
                    source_path: grant.path,
                    allow_receipt_shortcut: attempt > 1,
                    lane_pref: LanePreference {
                        requested: DEFAULT_DAEMON_LANES,
                        require_exact: false,
                    },
                },
                move || {
                    verifier
                        .read()
                        .map_err(|_| ErrorCode::Forbidden)?
                        .authorize_file(bound_auth.peer(), unix_now_secs())
                },
                Some(ctrl_rx),
            )
            .await;
        pump.abort();
        let mut svc = self.service.lock().await;
        match res {
            Ok(_) => {
                svc.backend_mut().update_transfer_progress_counters(
                    local_id,
                    size,
                    Some(wire_bytes.load(Ordering::Acquire)),
                    0,
                );
                svc.backend_mut()
                    .finish_transfer(local_id, size, TransferState::Complete);
            }
            Err(err) => {
                tracing::debug!(local_id, code = ?err, "daemon send failed");
                let cur = progress.load(Ordering::Acquire).min(size);
                let state = if waiting.load(Ordering::Acquire) && err == ErrorCode::Expired {
                    TransferState::Expired
                } else if waiting.load(Ordering::Acquire) && remote_cancel.load(Ordering::Acquire) {
                    TransferState::Declined
                } else if remote_cancel.load(Ordering::Acquire) {
                    TransferState::Cancelled
                } else {
                    TransferState::Failed
                };
                svc.backend_mut().finish_transfer(local_id, cur, state);
            }
        }
    }
}

static NEXT_PING_NONCE: AtomicU64 = AtomicU64::new(1);

/// Persistent priority-200 control echo stream matching Tailscale's persistent echo socket.
pub struct PersistentControlProbe<'a> {
    session: &'a BoundQuinnSession,
    remaining: u16,
    rx: Box<dyn AsyncRead + Send + Unpin>,
    tx: Box<dyn tokio::io::AsyncWrite + Send + Unpin>,
    header_read: bool,
}

impl<'a> PersistentControlProbe<'a> {
    pub async fn open(session: &'a BoundQuinnSession) -> Result<Self, ErrorCode> {
        let stream = session
            .open_stream_with_priority(200)
            .await
            .map_err(|_| ErrorCode::NotFound)?;
        let (rx, tx) = stream.into_inner();
        Ok(Self {
            rx,
            tx,
            session,
            remaining: MAX_PROBES_PER_STREAM,
            header_read: false,
        })
    }

    pub async fn probe(&mut self, timeout_dur: Duration) -> Result<f64, ErrorCode> {
        let start = Instant::now();
        let result = tokio::time::timeout(timeout_dur, async {
            if self.remaining == 0 {
                *self = Self::open(self.session).await?;
            }
            self.remaining -= 1;
            let nonce = NEXT_PING_NONCE.fetch_add(1, Ordering::Relaxed).max(1);
            let req_rec = ControlRecord::Probe(nonce).encode_record()?;
            let mut pkt = Vec::with_capacity(1 + req_rec.len());
            if !self.header_read {
                pkt.push(StreamHeader::Control.encode());
            }
            pkt.extend_from_slice(&req_rec);
            self.tx
                .write_all(&pkt)
                .await
                .map_err(|_| ErrorCode::NotFound)?;
            self.tx.flush().await.map_err(|_| ErrorCode::NotFound)?;
            if !self.header_read {
                let mut lead = [0u8; 1];
                self.rx
                    .read_exact(&mut lead)
                    .await
                    .map_err(|_| ErrorCode::NotFound)?;
                if StreamHeader::decode(lead[0])? != StreamHeader::Control {
                    return Err(ErrorCode::InvalidFrame);
                }
                self.header_read = true;
            }
            let mut len_buf = [0u8; 4];
            self.rx
                .read_exact(&mut len_buf)
                .await
                .map_err(|_| ErrorCode::NotFound)?;
            let len = decode_record_len(len_buf)?;
            let mut body = vec![0u8; len];
            self.rx
                .read_exact(&mut body)
                .await
                .map_err(|_| ErrorCode::NotFound)?;
            match ControlRecord::decode_record_body(&body, false)? {
                ControlRecord::ProbeAck(ack) if ack == nonce => {
                    Ok(start.elapsed().as_secs_f64() * 1000.0)
                }
                _ => Err(ErrorCode::InvalidFrame),
            }
        })
        .await
        .unwrap_or(Err(ErrorCode::Expired));
        // A cancelled partial read leaves the old stream out of frame alignment.
        if result.is_err() {
            self.remaining = 0;
        }
        result
    }
}

/// Measure real end-to-end RTT (ms) over an authenticated `BoundQuinnSession` using `StreamHeader::Control`.
pub async fn ping_bound_session(
    session: &BoundQuinnSession,
    timeout_dur: Duration,
) -> Result<u32, ErrorCode> {
    let nonce = NEXT_PING_NONCE.fetch_add(1, Ordering::Relaxed).max(1);
    let req_rec = ControlRecord::Probe(nonce).encode_record()?;
    let start = Instant::now();
    tokio::time::timeout(timeout_dur, async {
        let stream = session
            .open_stream_with_priority(200)
            .await
            .map_err(|_| ErrorCode::NotFound)?;
        let (mut rx, mut tx) = stream.into_inner();
        let mut pkt = Vec::with_capacity(1 + req_rec.len());
        pkt.push(StreamHeader::Control.encode());
        pkt.extend_from_slice(&req_rec);
        tx.write_all(&pkt).await.map_err(|_| ErrorCode::NotFound)?;
        tx.flush().await.map_err(|_| ErrorCode::NotFound)?;
        let _ = tx.shutdown().await;

        let mut lead = [0u8; 1];
        rx.read_exact(&mut lead)
            .await
            .map_err(|_| ErrorCode::NotFound)?;
        if StreamHeader::decode(lead[0])? != StreamHeader::Control {
            return Err(ErrorCode::InvalidFrame);
        }
        let mut len_buf = [0u8; 4];
        rx.read_exact(&mut len_buf)
            .await
            .map_err(|_| ErrorCode::NotFound)?;
        let len = decode_record_len(len_buf)?;
        let mut body = vec![0u8; len];
        rx.read_exact(&mut body)
            .await
            .map_err(|_| ErrorCode::NotFound)?;
        match ControlRecord::decode_record_body(&body, false)? {
            ControlRecord::ProbeAck(ack) if ack == nonce => {
                let ms = u32::try_from(start.elapsed().as_millis()).unwrap_or(u32::MAX);
                Ok(ms.max(1))
            }
            _ => Err(ErrorCode::InvalidFrame),
        }
    })
    .await
    .map_err(|_| ErrorCode::Expired)?
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn fresh_wire_transfer_ids_are_nonzero_63bit_and_unique_across_sends() {
        let mut seen = HashSet::with_capacity(64);
        for _ in 0..64 {
            let tid = fresh_wire_transfer_id().expect("secure random wire transfer id");
            assert_ne!(tid, 0);
            assert_eq!(tid >> 63, 0, "wire transfer_id must fit in 63 bits");
            assert!(
                seen.insert(tid),
                "independent sends must not collide on wire transfer_id"
            );
        }
    }

    #[test]
    fn authorize_split_target_enforces_strict_local_vip_and_peer_auth() {
        let local_vip: IpAddr = "100.64.0.7".parse().unwrap();
        // Authorized peer targeting this node's own TUN VIP succeeds.
        assert_eq!(
            authorize_split_target(Some(local_vip), true, "100.64.0.7:8080".parse().unwrap()),
            Ok(())
        );
        // Loopback, LAN, another peer's VIP, port 0, missing VIP, or revoked peer must be rejected.
        for bad in [
            "127.0.0.1:8080",
            "[::1]:8080",
            "192.168.1.10:80",
            "100.64.0.8:8080",
            "100.64.0.7:0",
            "0.0.0.0:8080",
        ] {
            let dst: SocketAddr = bad.parse().unwrap();
            assert_eq!(
                authorize_split_target(Some(local_vip), true, dst),
                Err(ErrorCode::Forbidden),
                "target {bad} must be rejected"
            );
        }
        assert_eq!(
            authorize_split_target(Some(local_vip), false, "100.64.0.7:8080".parse().unwrap()),
            Err(ErrorCode::Forbidden)
        );
        assert_eq!(
            authorize_split_target(None, true, "100.64.0.7:8080".parse().unwrap()),
            Err(ErrorCode::Forbidden)
        );
    }

    #[test]
    fn authorize_split_target_with_exit_gates_public_and_blocks_ssrf() {
        let local_vip: IpAddr = "100.64.0.7".parse().unwrap();
        assert_eq!(
            authorize_split_target_with_exit(
                Some(local_vip),
                true,
                "1.1.1.1:443".parse().unwrap(),
                false,
                &[],
            ),
            Err(ErrorCode::Forbidden)
        );
        assert_eq!(
            authorize_split_target_with_exit(
                Some(local_vip),
                true,
                "1.1.1.1:443".parse().unwrap(),
                true,
                &[],
            ),
            Ok(())
        );
        assert_eq!(
            authorize_split_target_with_exit(
                Some(local_vip),
                true,
                "127.0.0.1:25565".parse().unwrap(),
                true,
                &[25565],
            ),
            Ok(())
        );
        for blocked in ["127.0.0.1:8080", "192.168.1.1:80", "169.254.169.254:80"] {
            assert_eq!(
                authorize_split_target_with_exit(
                    Some(local_vip),
                    true,
                    blocked.parse().unwrap(),
                    true,
                    &[25565],
                ),
                Err(ErrorCode::Forbidden)
            );
        }
    }

    #[test]
    fn f04_open_verified_parent_dir_rejects_swapped_target_directory() {
        let root = std::env::temp_dir().join(format!(
            "ara-f04-parent-dir-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let dir_a = root.join("dir-a");
        let dir_b = root.join("dir-b");
        std::fs::create_dir_all(&dir_a).unwrap();
        std::fs::create_dir_all(&dir_b).unwrap();

        let expected_a = crate::ipc::grants::hash_dir_identity(&dir_a).unwrap();
        let pinned = open_verified_parent_dir(&dir_a.join("out.bin"), expected_a)
            .expect("matching parent dir must open and verify");
        drop(pinned);

        assert_eq!(
            open_verified_parent_dir(&dir_b.join("out.bin"), expected_a).unwrap_err(),
            ErrorCode::Forbidden
        );

        let moved_a = root.join("dir-a-old");
        std::fs::rename(&dir_a, &moved_a).unwrap();
        std::fs::rename(&dir_b, &dir_a).unwrap();
        assert_eq!(
            open_verified_parent_dir(&dir_a.join("out.bin"), expected_a).unwrap_err(),
            ErrorCode::Forbidden
        );

        let _ = std::fs::remove_dir_all(&root);
    }
}

//! Live daemon C6 v2 multi-stream file transfer coordinator running directly over `PeerMesh`'s
//! authenticated `Arc<BoundQuinnSession>` (`ALPN_PEER_V2`) links, driven by C7 IPC grants & controls.
//!
//! Enforces strict bounds, single shared `DeviceTransferBudget`, zero locks across `.await`,
//! live `SnapshotVerifier::authorize_file` checks, source `FileIdentity` anti-TOCTOU verification,
//! and fail-closed teardown on decline, cancel, room leave, or ACL revocation.

const MAX_PROBES_PER_STREAM: u16 = 256;
pub const MAX_BULK_STREAM_BYTES: u64 = 256 * 1024 * 1024;

use std::{
    collections::{HashMap, VecDeque},
    io,
    net::{IpAddr, SocketAddr},
    path::PathBuf,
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
    folder::{
        FolderAccept, FolderBody, FolderFrame, FolderOffer, FolderOfferEntry, MAX_FOLDER_FRAME_LEN,
    },
    ipc::{TransferState, TransferStatus},
    mux::{ControlRecord, StreamHeader, decode_record_len},
};
use ara_proxy::split::{RemoteSplitConnector, is_valid_remote_target};
use ara_transfer::{
    LanePreference, MultistreamConfig, MultistreamReceiver, MultistreamSender, MultistreamSource,
    MultistreamTarget, ReceiveOutcome,
    budget::{BudgetConfig, DeviceTransferBudget},
    folder::{
        FolderLimits, collect_folder_entries, derive_folder_entry_wire_id, is_symlink_or_reparse,
        prepare_folder_destination, validate_folder_manifest,
    },
    multistream::{ControlSignal, MultistreamHandle, MultistreamTransport},
    prehash_file_and_chunks,
    storage::{LocalPrincipalBinding, TransferTaskKey, file_identity, peek_highest_attempt},
};
use ara_transport::{BoundQuinnSession, ReliableStream};
use bytes::Bytes;
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWriteExt, join},
    sync::{Notify, OwnedSemaphorePermit, Semaphore, mpsc, oneshot},
};

use crate::{
    control_client::ControlBridge,
    daemon::{PeerMesh, SharedDaemonService},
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
    },
    DeclineIncoming {
        transfer_id: u64,
    },
    StartSendFolder {
        folder_id: u64,
        peer_id: PeerId,
        grant: RedeemedGrant,
        ctrl_rx: mpsc::Receiver<ControlSignal>,
    },
    AcceptIncomingFolder {
        folder_id: u64,
        grant: RedeemedGrant,
        ctrl_rx: mpsc::Receiver<ControlSignal>,
    },
    DeclineIncomingFolder {
        folder_id: u64,
    },
}

enum IncomingOfferDecision {
    Accept {
        grant: RedeemedGrant,
        ctrl_rx: mpsc::Receiver<ControlSignal>,
    },
    Decline,
}

enum IncomingFolderDecision {
    Accept {
        grant: RedeemedGrant,
        ctrl_rx: mpsc::Receiver<ControlSignal>,
    },
    Decline,
}

struct AcceptedFolderState {
    folder_id: u64,
    dest_root: PathBuf,
    dest_root_dir_hash: [u8; 32],
    local_user_id: [u8; 32],
    total_files: usize,
    cancelled: AtomicBool,
    cancel_notify: Notify,
    progress_notify: Notify,
    completed_files: std::sync::atomic::AtomicUsize,
    failed_files: std::sync::atomic::AtomicUsize,
    persisted_bytes: AtomicU64,
    entry_states: StdMutex<Vec<u8>>, // 0=pending, 1=active, 2=done, 3=failed
    child_handles: StdMutex<HashMap<u64, MultistreamHandle>>,
    first_error: StdMutex<Option<ErrorCode>>,
}

impl AcceptedFolderState {
    fn fail_with(&self, code: ErrorCode) {
        let mut slot = self.first_error.lock().unwrap_or_else(|e| e.into_inner());
        if slot.is_none() {
            *slot = Some(code);
        }
        drop(slot);
        self.cancel();
    }

    fn first_error(&self) -> Option<ErrorCode> {
        *self.first_error.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn cancel(&self) {
        if !self.cancelled.swap(true, Ordering::AcqRel) {
            self.cancel_notify.notify_waiters();
            self.progress_notify.notify_waiters();
        }
        let handles: Vec<MultistreamHandle> = self
            .child_handles
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .cloned()
            .collect();
        for h in handles {
            let _ = h.try_cancel();
        }
    }
}

#[derive(Clone)]
struct AcceptedFolderChild {
    folder: Arc<AcceptedFolderState>,
    entry_idx: usize,
    rel_path: String,
    leaf_name: String,
    size: u64,
    sha256: [u8; 32],
}

type AcceptedFolderMap = Arc<StdMutex<HashMap<(PeerId, u64, u64), AcceptedFolderChild>>>;

struct PendingFolderOfferGuard {
    offers: Arc<StdMutex<HashMap<u64, oneshot::Sender<IncomingFolderDecision>>>>,
    folder_id: u64,
}

impl Drop for PendingFolderOfferGuard {
    fn drop(&mut self) {
        self.offers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&self.folder_id);
    }
}

struct AcceptedFolderGuard {
    map: AcceptedFolderMap,
    keys: Vec<(PeerId, u64, u64)>,
    state: Arc<AcceptedFolderState>,
    completed: bool,
}

impl Drop for AcceptedFolderGuard {
    fn drop(&mut self) {
        if !self.completed {
            self.state.cancel();
        }
        let mut guard = self.map.lock().unwrap_or_else(|e| e.into_inner());
        for key in &self.keys {
            if guard
                .get(key)
                .is_some_and(|c| Arc::ptr_eq(&c.folder, &self.state))
            {
                guard.remove(key);
            }
        }
    }
}

struct ChildHandleGuard {
    folder: Arc<AcceptedFolderState>,
    wire_id: u64,
}

impl Drop for ChildHandleGuard {
    fn drop(&mut self) {
        self.folder
            .child_handles
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&self.wire_id);
    }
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

async fn read_folder_frame<R: AsyncRead + Unpin>(
    rx: &mut R,
) -> Result<Option<FolderFrame>, ErrorCode> {
    let mut len_buf = [0u8; 4];
    match rx.read_exact(&mut len_buf).await {
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(_) => return Err(ErrorCode::NotFound),
    }
    let len = u32::from_be_bytes(len_buf) as usize;
    if !(1..=MAX_FOLDER_FRAME_LEN).contains(&len) {
        return Err(ErrorCode::InvalidLength);
    }
    let mut body = vec![0u8; len];
    rx.read_exact(&mut body)
        .await
        .map_err(|_| ErrorCode::InvalidFrame)?;
    FolderFrame::decode_body(Bytes::from(body)).map(Some)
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

fn spawn_progress_pump(
    service: SharedDaemonService,
    local_id: u64,
    size: u64,
    progress: Arc<AtomicU64>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(PROGRESS_POLL_INTERVAL);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut last_bytes = 0u64;
        let mut last_at = Instant::now();
        loop {
            interval.tick().await;
            let cur = progress.load(Ordering::Relaxed).min(size);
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
                .update_transfer_bytes_only(local_id, cur, bps);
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
    transfer_sem: Arc<Semaphore>,
    receive_queue: Semaphore,
    peek_sem: Arc<Semaphore>,
    split_sem: Arc<Semaphore>,
    pending_offers: Arc<StdMutex<HashMap<u64, oneshot::Sender<IncomingOfferDecision>>>>,
    pending_folder_offers: Arc<StdMutex<HashMap<u64, oneshot::Sender<IncomingFolderDecision>>>>,
    accepted_folders: AcceptedFolderMap,
    routers: RouterMap,
    rate_limit_bytes_per_sec: Arc<AtomicU64>,
    offer_timeout_ms: AtomicU64,
    allow_bulk_stream: bool,
}

impl DaemonTransferCoordinator {
    pub fn new(
        service: SharedDaemonService,
        control: Arc<ControlBridge>,
        mesh: Arc<PeerMesh>,
        transfers_state_dir: PathBuf,
    ) -> Arc<Self> {
        Arc::new(Self {
            service,
            control,
            mesh,
            budget: DeviceTransferBudget::new(BudgetConfig::default()),
            transfers_state_dir,
            receive_queue: Semaphore::new(MAX_CONCURRENT_DAEMON_TRANSFERS),
            transfer_sem: Arc::new(Semaphore::new(MAX_CONCURRENT_DAEMON_TRANSFERS)),
            peek_sem: Arc::new(Semaphore::new(MAX_STREAM_PEEK_TASKS)),
            split_sem: Arc::new(Semaphore::new(MAX_CONCURRENT_SPLIT_STREAMS)),
            pending_offers: Arc::new(StdMutex::new(HashMap::new())),
            pending_folder_offers: Arc::new(StdMutex::new(HashMap::new())),
            accepted_folders: Arc::new(StdMutex::new(HashMap::new())),
            routers: Arc::new(StdMutex::new(HashMap::new())),
            rate_limit_bytes_per_sec: Arc::new(AtomicU64::new(0)),
            offer_timeout_ms: AtomicU64::new(INCOMING_OFFER_TIMEOUT.as_millis() as u64),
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
            FolderCoordOffer(FolderOffer),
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
                    let mut len_buf = [0u8; 4];
                    if rx.read_exact(&mut len_buf).await.is_err() {
                        return ParsedIncoming::Ignore;
                    }
                    let len = u32::from_be_bytes(len_buf) as usize;
                    if !(1..=MAX_FOLDER_FRAME_LEN).contains(&len) {
                        return ParsedIncoming::InvalidFolderCoord(ErrorCode::InvalidLength);
                    }
                    let mut body = vec![0u8; len];
                    if rx.read_exact(&mut body).await.is_err() {
                        return ParsedIncoming::Ignore;
                    }
                    match FolderFrame::decode_body(Bytes::from(body)) {
                        Ok(FolderFrame {
                            body: Some(FolderBody::Offer(offer)),
                        }) => ParsedIncoming::FolderCoordOffer(offer),
                        Ok(_) => ParsedIncoming::InvalidFolderCoord(ErrorCode::InvalidFrame),
                        Err(code) => ParsedIncoming::InvalidFolderCoord(code),
                    }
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
            }
            ParsedIncoming::FolderCoordOffer(offer) => {
                if ara_transfer::sanitize_display_name(&offer.root_name).is_err() {
                    let _ = write_folder_frame(
                        &mut tx,
                        &FolderFrame {
                            body: Some(FolderBody::Rejected(ErrorCode::InvalidFrame as i32)),
                        },
                    )
                    .await;
                    return;
                }
                let manifest_refs: Vec<(&str, u64)> = offer
                    .entries
                    .iter()
                    .map(|e| (e.rel_path.as_str(), e.size))
                    .collect();
                let total_bytes =
                    match validate_folder_manifest(&manifest_refs, &FolderLimits::default()) {
                        Ok(total) => total,
                        Err(code) => {
                            let _ = write_folder_frame(
                                &mut tx,
                                &FolderFrame {
                                    body: Some(FolderBody::Rejected(code as i32)),
                                },
                            )
                            .await;
                            return;
                        }
                    };
                let Some(ctx) = self
                    .control
                    .active_room_mesh_context()
                    .filter(|c| c.epoch == room_epoch)
                else {
                    let _ = write_folder_frame(
                        &mut tx,
                        &FolderFrame {
                            body: Some(FolderBody::Rejected(ErrorCode::Forbidden as i32)),
                        },
                    )
                    .await;
                    return;
                };
                let allowed = ctx
                    .verifier
                    .read()
                    .unwrap_or_else(|e| e.into_inner())
                    .authorize_file(session.peer(), unix_now_secs())
                    .is_ok();
                if !allowed {
                    let _ = write_folder_frame(
                        &mut tx,
                        &FolderFrame {
                            body: Some(FolderBody::Rejected(ErrorCode::Forbidden as i32)),
                        },
                    )
                    .await;
                    return;
                }

                let (decision_tx, decision_rx) = oneshot::channel::<IncomingFolderDecision>();
                let reg_res = {
                    let mut svc = self.service.lock().await;
                    let mut offers = self
                        .pending_folder_offers
                        .lock()
                        .unwrap_or_else(|e| e.into_inner());
                    if offers.len() >= MAX_PENDING_FOLDER_OFFERS {
                        Err(ErrorCode::Busy)
                    } else {
                        match svc.backend_mut().register_incoming_folder(
                            peer_id,
                            offer.root_name.clone(),
                            offer.entries.len() as u32,
                            total_bytes,
                        ) {
                            Ok(id) => {
                                offers.insert(id, decision_tx);
                                Ok(id)
                            }
                            Err(code) => Err(code),
                        }
                    }
                };
                let Ok(folder_id) = reg_res else {
                    let _ = write_folder_frame(
                        &mut tx,
                        &FolderFrame {
                            body: Some(FolderBody::Rejected(ErrorCode::Busy as i32)),
                        },
                    )
                    .await;
                    return;
                };
                let offer_guard = PendingFolderOfferGuard {
                    offers: self.pending_folder_offers.clone(),
                    folder_id,
                };
                if write_folder_frame(
                    &mut tx,
                    &FolderFrame {
                        body: Some(FolderBody::Pending(())),
                    },
                )
                .await
                .is_err()
                {
                    drop(offer_guard);
                    self.service.lock().await.backend_mut().finish_folder(
                        folder_id,
                        0,
                        0,
                        0,
                        TransferState::Failed,
                        Some(ErrorCode::NotFound),
                    );
                    return;
                }

                enum FolderWaitOutcome {
                    Accept {
                        grant: RedeemedGrant,
                        ctrl_rx: mpsc::Receiver<ControlSignal>,
                    },
                    Decline,
                    RemoteCancel,
                    Expired,
                    SessionClosed,
                }
                let decision = tokio::select! {
                    biased;
                    res = decision_rx => match res {
                        Ok(IncomingFolderDecision::Accept { grant, ctrl_rx }) => {
                            FolderWaitOutcome::Accept { grant, ctrl_rx }
                        }
                        Ok(IncomingFolderDecision::Decline) | Err(_) => FolderWaitOutcome::Decline,
                    },
                    frame = read_folder_frame(&mut rx) => match frame {
                        Ok(Some(FolderFrame { body: Some(FolderBody::Cancel(_)) })) | Ok(None) | Err(_) => {
                            FolderWaitOutcome::RemoteCancel
                        }
                        Ok(Some(_)) => FolderWaitOutcome::RemoteCancel,
                    },
                    _ = session.closed() => FolderWaitOutcome::SessionClosed,
                    _ = tokio::time::sleep(self.offer_timeout()) => FolderWaitOutcome::Expired,
                };
                drop(offer_guard);

                let (grant, mut ctrl_rx) = match decision {
                    FolderWaitOutcome::Accept { grant, ctrl_rx } => (grant, ctrl_rx),
                    FolderWaitOutcome::Decline => {
                        let _ = write_folder_frame(
                            &mut tx,
                            &FolderFrame {
                                body: Some(FolderBody::Cancel(ErrorCode::Unspecified as i32)),
                            },
                        )
                        .await;
                        self.service.lock().await.backend_mut().finish_folder(
                            folder_id,
                            0,
                            0,
                            0,
                            TransferState::Declined,
                            Some(ErrorCode::Unspecified),
                        );
                        return;
                    }
                    FolderWaitOutcome::RemoteCancel => {
                        self.service.lock().await.backend_mut().finish_folder(
                            folder_id,
                            0,
                            0,
                            0,
                            TransferState::Cancelled,
                            Some(ErrorCode::Unspecified),
                        );
                        return;
                    }
                    FolderWaitOutcome::Expired => {
                        let _ = write_folder_frame(
                            &mut tx,
                            &FolderFrame {
                                body: Some(FolderBody::Cancel(ErrorCode::Expired as i32)),
                            },
                        )
                        .await;
                        self.service.lock().await.backend_mut().finish_folder(
                            folder_id,
                            0,
                            0,
                            0,
                            TransferState::Expired,
                            Some(ErrorCode::Expired),
                        );
                        return;
                    }
                    FolderWaitOutcome::SessionClosed => {
                        self.service.lock().await.backend_mut().finish_folder(
                            folder_id,
                            0,
                            0,
                            0,
                            TransferState::Failed,
                            Some(ErrorCode::NotFound),
                        );
                        return;
                    }
                };

                let root_ok = std::fs::symlink_metadata(&grant.path)
                    .is_ok_and(|m| !is_symlink_or_reparse(&m) && m.is_dir());
                if !root_ok {
                    let _ = write_folder_frame(
                        &mut tx,
                        &FolderFrame {
                            body: Some(FolderBody::Cancel(ErrorCode::Forbidden as i32)),
                        },
                    )
                    .await;
                    self.service.lock().await.backend_mut().finish_folder(
                        folder_id,
                        0,
                        0,
                        0,
                        TransferState::Failed,
                        Some(ErrorCode::Forbidden),
                    );
                    return;
                }

                let dest_root_dir_hash = match crate::ipc::grants::hash_dir_identity(&grant.path) {
                    Ok(h) => h,
                    Err(_) => {
                        let _ = write_folder_frame(
                            &mut tx,
                            &FolderFrame {
                                body: Some(FolderBody::Cancel(ErrorCode::Forbidden as i32)),
                            },
                        )
                        .await;
                        self.service.lock().await.backend_mut().finish_folder(
                            folder_id,
                            0,
                            0,
                            0,
                            TransferState::Failed,
                            Some(ErrorCode::Forbidden),
                        );
                        return;
                    }
                };
                let mut next_attempts = Vec::with_capacity(offer.entries.len());
                for entry in &offer.entries {
                    let xfer_state_dir = folder_child_state_dir(
                        &self.transfers_state_dir,
                        peer_id,
                        entry.file_transfer_id,
                        dest_root_dir_hash,
                    );
                    let next_attempt = peek_highest_attempt(&xfer_state_dir)
                        .map_or(1, |a| a.saturating_add(1).max(1));
                    next_attempts.push(next_attempt);
                }

                let folder_state = Arc::new(AcceptedFolderState {
                    folder_id,
                    dest_root: grant.path.clone(),
                    dest_root_dir_hash,
                    local_user_id: grant.user_id_hash,
                    total_files: offer.entries.len(),
                    cancelled: AtomicBool::new(false),
                    cancel_notify: Notify::new(),
                    progress_notify: Notify::new(),
                    completed_files: std::sync::atomic::AtomicUsize::new(0),
                    failed_files: std::sync::atomic::AtomicUsize::new(0),
                    persisted_bytes: AtomicU64::new(0),
                    entry_states: StdMutex::new(vec![0u8; offer.entries.len()]),
                    child_handles: StdMutex::new(HashMap::new()),
                    first_error: StdMutex::new(None),
                });

                let insert_res: Result<Vec<(PeerId, u64, u64)>, ErrorCode> = (|| {
                    let mut map = self
                        .accepted_folders
                        .lock()
                        .unwrap_or_else(|e| e.into_inner());
                    let mut keys = Vec::with_capacity(offer.entries.len());
                    for (idx, entry) in offer.entries.iter().enumerate() {
                        let key = (peer_id, room_epoch, entry.file_transfer_id);
                        if map.contains_key(&key) {
                            for prev in keys {
                                map.remove(&prev);
                            }
                            return Err(ErrorCode::Busy);
                        }
                        let leaf_name = entry
                            .rel_path
                            .rsplit('/')
                            .next()
                            .unwrap_or(&entry.rel_path)
                            .to_owned();
                        let Ok(sha256) = <[u8; 32]>::try_from(entry.sha256.as_ref()) else {
                            for prev in keys {
                                map.remove(&prev);
                            }
                            return Err(ErrorCode::InvalidFrame);
                        };
                        map.insert(
                            key,
                            AcceptedFolderChild {
                                folder: folder_state.clone(),
                                entry_idx: idx,
                                rel_path: entry.rel_path.clone(),
                                leaf_name,
                                size: entry.size,
                                sha256,
                            },
                        );
                        keys.push(key);
                    }
                    Ok(keys)
                })();
                let inserted_keys = match insert_res {
                    Ok(keys) => keys,
                    Err(code) => {
                        let _ = write_folder_frame(
                            &mut tx,
                            &FolderFrame {
                                body: Some(FolderBody::Cancel(code as i32)),
                            },
                        )
                        .await;
                        self.service.lock().await.backend_mut().finish_folder(
                            folder_id,
                            0,
                            0,
                            0,
                            TransferState::Failed,
                            Some(code),
                        );
                        return;
                    }
                };
                let mut guard = AcceptedFolderGuard {
                    map: self.accepted_folders.clone(),
                    keys: inserted_keys,
                    state: folder_state.clone(),
                    completed: false,
                };

                if !self
                    .service
                    .lock()
                    .await
                    .backend_mut()
                    .mark_folder_active(folder_id)
                {
                    let _ = write_folder_frame(
                        &mut tx,
                        &FolderFrame {
                            body: Some(FolderBody::Cancel(ErrorCode::Unspecified as i32)),
                        },
                    )
                    .await;
                    return;
                }
                if write_folder_frame(
                    &mut tx,
                    &FolderFrame {
                        body: Some(FolderBody::Accepted(FolderAccept { next_attempts })),
                    },
                )
                .await
                .is_err()
                {
                    self.service.lock().await.backend_mut().finish_folder(
                        folder_id,
                        0,
                        0,
                        0,
                        TransferState::Failed,
                        Some(ErrorCode::NotFound),
                    );
                    return;
                }

                let (terminal, err_code) = loop {
                    tokio::select! {
                        biased;
                        sig = ctrl_rx.recv() => match sig {
                            Some(ControlSignal::Cancel) => {
                                folder_state.cancel();
                                let _ = write_folder_frame(
                                    &mut tx,
                                    &FolderFrame {
                                        body: Some(FolderBody::Cancel(ErrorCode::Unspecified as i32)),
                                    },
                                ).await;
                                break (TransferState::Cancelled, Some(ErrorCode::Unspecified));
                            }
                            None => {
                                if folder_state.completed_files.load(Ordering::Acquire) == folder_state.total_files {
                                    break (TransferState::Complete, None);
                                }
                                folder_state.cancel();
                                break (TransferState::Cancelled, Some(ErrorCode::Unspecified));
                            }
                            Some(ControlSignal::Pause | ControlSignal::Resume) => continue,
                        },
                        _ = folder_state.cancel_notify.notified() => {
                            let code = folder_state.first_error().unwrap_or(ErrorCode::Unspecified);
                            let _ = write_folder_frame(
                                &mut tx,
                                &FolderFrame {
                                    body: Some(FolderBody::Cancel(code as i32)),
                                },
                            ).await;
                            break (TransferState::Failed, Some(code));
                        }
                        frame = read_folder_frame(&mut rx) => match frame {
                            Ok(Some(FolderFrame { body: Some(FolderBody::Complete(())) })) => {
                                let wait_deadline = tokio::time::Instant::now() + Duration::from_secs(5);
                                let ok = loop {
                                    let done = folder_state.completed_files.load(Ordering::Acquire);
                                    let failed = folder_state.failed_files.load(Ordering::Acquire);
                                    if done == folder_state.total_files && failed == 0 {
                                        break true;
                                    }
                                    if failed > 0 || folder_state.cancelled.load(Ordering::Acquire) {
                                        break false;
                                    }
                                    let rem = wait_deadline.saturating_duration_since(tokio::time::Instant::now());
                                    if rem.is_zero() {
                                        break false;
                                    }
                                    let _ = tokio::time::timeout(rem, folder_state.progress_notify.notified()).await;
                                };
                                if ok {
                                    guard.completed = true;
                                    let _ = write_folder_frame(
                                        &mut tx,
                                        &FolderFrame {
                                            body: Some(FolderBody::Done(())),
                                        },
                                    ).await;
                                    let _ = tx.shutdown().await;
                                    break (TransferState::Complete, None);
                                }
                                folder_state.cancel();
                                let _ = write_folder_frame(
                                    &mut tx,
                                    &FolderFrame {
                                        body: Some(FolderBody::Cancel(ErrorCode::InvalidFrame as i32)),
                                    },
                                ).await;
                                break (TransferState::Failed, Some(ErrorCode::InvalidFrame));
                            }
                            Ok(Some(FolderFrame { body: Some(FolderBody::Cancel(code)) })) => {
                                folder_state.cancel();
                                let ec = ErrorCode::try_from(code).unwrap_or(ErrorCode::Unspecified);
                                let st = if ec == ErrorCode::Unspecified {
                                    TransferState::Cancelled
                                } else {
                                    TransferState::Failed
                                };
                                break (st, Some(ec));
                            }
                            Ok(None) | Err(_) | Ok(Some(_)) => {
                                folder_state.cancel();
                                break (TransferState::Failed, Some(ErrorCode::NotFound));
                            }
                        },
                        _ = session.closed() => {
                            folder_state.cancel();
                            break (TransferState::Failed, Some(ErrorCode::NotFound));
                        }
                    }
                };
                let done = folder_state.completed_files.load(Ordering::Acquire) as u32;
                let failed = folder_state.failed_files.load(Ordering::Acquire) as u32;
                let persisted = folder_state.persisted_bytes.load(Ordering::Acquire);
                self.service
                    .lock()
                    .await
                    .backend_mut()
                    .finish_folder(folder_id, done, failed, persisted, terminal, err_code);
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

                // Dispatch folder child transfers directly without crowding single-file `transfers`/`pending_offers`.
                let folder_child = self
                    .accepted_folders
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .get(&(peer_id, room_epoch, hdr.transfer_id))
                    .cloned();
                if let Some(child) = folder_child {
                    self.handle_accepted_folder_child(
                        peer_id,
                        session,
                        router,
                        ctx,
                        child,
                        hdr_bytes,
                        hdr,
                        len_buf,
                        body,
                        offer,
                        expected_sha256,
                        rx,
                        tx,
                    )
                    .await;
                    return;
                }

                // Register the Offered transfer and insert its decision channel while holding
                // `self.service` so an immediate AcceptFile/DeclineFile/CancelTransfer cannot miss
                // `pending_offers`. Lock order is strictly `service -> pending_offers` (acyclic).
                let (decision_tx, decision_rx) = oneshot::channel::<IncomingOfferDecision>();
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
                    },
                    Decline,
                    Expired,
                    SessionClosed,
                }
                let decision = tokio::select! {
                    biased;
                    res = decision_rx => match res {
                        Ok(IncomingOfferDecision::Accept { grant, ctrl_rx }) => {
                            OfferWaitOutcome::Accept { grant, ctrl_rx }
                        }
                        Ok(IncomingOfferDecision::Decline) | Err(_) => OfferWaitOutcome::Decline,
                    },
                    _ = session.closed() => OfferWaitOutcome::SessionClosed,
                    _ = tokio::time::sleep(self.offer_timeout()) => OfferWaitOutcome::Expired,
                };
                drop(_offer_guard);

                let (grant, mut ctrl_rx) = match decision {
                    OfferWaitOutcome::Accept { grant, ctrl_rx } => (grant, ctrl_rx),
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
                    OfferWaitOutcome::SessionClosed => {
                        let mut svc = self.service.lock().await;
                        svc.backend_mut()
                            .finish_transfer(local_id, 0, TransferState::Failed);
                        return;
                    }
                };

                let queue_deadline = tokio::time::sleep(ACCEPTED_QUEUE_TIMEOUT);
                tokio::pin!(queue_deadline);
                let _turn = loop {
                    tokio::select! {
                        biased;
                        sig = ctrl_rx.recv() => match sig {
                            None | Some(ControlSignal::Cancel) => {
                                write_coord_cancel(&mut tx, hdr.transfer_id, ErrorCode::Unspecified).await;
                                return;
                            }
                            Some(ControlSignal::Pause | ControlSignal::Resume) => continue,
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
                        turn = self.receive_queue.acquire() => {
                            break turn.expect("receive queue stays open");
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
                let Ok(_permit) = self.transfer_sem.clone().try_acquire_owned() else {
                    write_coord_cancel(&mut tx, hdr.transfer_id, ErrorCode::Busy).await;
                    let mut svc = self.service.lock().await;
                    svc.backend_mut()
                        .finish_transfer(local_id, 0, TransferState::Failed);
                    return;
                };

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

                let xfer_state_dir = self.transfers_state_dir.join(format!(
                    "{}-{:016x}",
                    hex::encode(peer_id.0),
                    hdr.transfer_id
                ));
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
                let mut prefixed = Vec::with_capacity(18 + 4 + body.len());
                prefixed.extend_from_slice(&hdr_bytes);
                prefixed.extend_from_slice(&len_buf);
                prefixed.extend_from_slice(&body);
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
                let task_key = TransferTaskKey {
                    network_id: ctx.network_id,
                    sender: peer_id,
                    receiver: self.control.self_peer_id(),
                    transfer_id: hdr.transfer_id,
                };
                let progress = Arc::new(AtomicU64::new(0));
                let pump = spawn_progress_pump(
                    self.service.clone(),
                    local_id,
                    offer.size,
                    progress.clone(),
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
                .with_remote_cancel_flag(remote_cancel.clone())
                .with_remote_pause_hook(pause_hook);
                let verifier = ctx.verifier.clone();
                let sess_auth = session.clone();
                let res = receiver
                    .receive_attempt(
                        &transport,
                        MultistreamTarget {
                            task_key,
                            size: offer.size,
                            sha256: expected_sha256,
                            principal,
                            state_dir: xfer_state_dir,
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
                                .authorize_file(sess_auth.peer(), unix_now_secs())
                        },
                        Some(ctrl_rx),
                        None,
                    )
                    .await;
                pump.abort();
                let mut svc = self.service.lock().await;
                match res {
                    Ok(ReceiveOutcome::Completed(_) | ReceiveOutcome::AlreadyPublished) => {
                        svc.backend_mut().finish_transfer(
                            local_id,
                            offer.size,
                            TransferState::Complete,
                        );
                    }
                    Err(err) => {
                        tracing::debug!(local_id, code = ?err, "daemon receive failed");
                        let cur = progress.load(Ordering::Acquire).min(offer.size);
                        let state = if remote_cancel.load(Ordering::Acquire) {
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
                } => {
                    let tx = self
                        .pending_offers
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .remove(&transfer_id);
                    if let Some(sender) = tx {
                        let _ = sender.send(IncomingOfferDecision::Accept { grant, ctrl_rx });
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
                DaemonTransferEvent::AcceptIncomingFolder {
                    folder_id,
                    grant,
                    ctrl_rx,
                } => {
                    let tx = self
                        .pending_folder_offers
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .remove(&folder_id);
                    if let Some(sender) = tx {
                        let _ = sender.send(IncomingFolderDecision::Accept { grant, ctrl_rx });
                    } else {
                        self.service.lock().await.backend_mut().finish_folder(
                            folder_id,
                            0,
                            0,
                            0,
                            TransferState::Failed,
                            Some(ErrorCode::NotFound),
                        );
                    }
                }
                DaemonTransferEvent::DeclineIncomingFolder { folder_id } => {
                    let tx = self
                        .pending_folder_offers
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .remove(&folder_id);
                    if let Some(sender) = tx {
                        let _ = sender.send(IncomingFolderDecision::Decline);
                    }
                }
                DaemonTransferEvent::StartSendFolder {
                    folder_id,
                    peer_id,
                    grant,
                    ctrl_rx,
                } => {
                    let coord = self.clone();
                    tokio::spawn(async move {
                        coord
                            .run_send_folder(folder_id, peer_id, grant, ctrl_rx)
                            .await;
                    });
                }
                DaemonTransferEvent::StartSend {
                    transfer_id,
                    peer_id,
                    grant,
                    display_name,
                    size,
                    ctrl_rx,
                } => {
                    let Ok(permit) = self.transfer_sem.clone().try_acquire_owned() else {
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
        let src_path = grant.path.clone();
        let hash_fut =
            tokio::task::spawn_blocking(move || -> Result<([u8; 32], Vec<[u8; 32]>), ErrorCode> {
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
                let (actual_len, digest, chunk_hashes) = prehash_file_and_chunks(&mut file)?;
                if actual_len != size {
                    return Err(ErrorCode::InvalidLength);
                }
                Ok((digest, chunk_hashes))
            });
        let session_fut = self.mesh.file_session(&self.control, &ctx, peer_id);
        let (hash_res, session_res) = tokio::join!(hash_fut, session_fut);
        let Ok(Ok((sha256, chunk_hashes))) = hash_res else {
            let mut svc = self.service.lock().await;
            svc.backend_mut()
                .finish_transfer(local_id, 0, TransferState::Failed);
            return;
        };
        let Ok(bound) = session_res else {
            self.service.lock().await.backend_mut().finish_transfer(
                local_id,
                0,
                TransferState::Failed,
            );
            return;
        };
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
        let pump = spawn_progress_pump(self.service.clone(), local_id, size, progress.clone());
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
                offer_timeout: Some(self.offer_timeout().saturating_add(Duration::from_secs(15))),
                ..Default::default()
            },
        )
        .with_progress_counter(progress.clone())
        .with_expected_source_identity(expected_id)
        .with_precomputed_chunk_hashes(chunk_hashes)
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

    #[expect(clippy::too_many_arguments)]
    async fn handle_accepted_folder_child(
        self: Arc<Self>,
        peer_id: PeerId,
        session: Arc<BoundQuinnSession>,
        router: Arc<SessionStreamRouter>,
        ctx: crate::control_client::ActiveRoomMeshContext,
        child: AcceptedFolderChild,
        hdr_bytes: [u8; 18],
        hdr: CoordStreamHeader,
        len_buf: [u8; 4],
        body: Bytes,
        offer: Offer,
        expected_sha256: [u8; 32],
        rx: Box<dyn AsyncRead + Send + Unpin>,
        mut tx: Box<dyn tokio::io::AsyncWrite + Send + Unpin>,
    ) {
        if offer.display_name != child.leaf_name
            || offer.size != child.size
            || expected_sha256 != child.sha256
        {
            write_coord_cancel(&mut tx, hdr.transfer_id, ErrorCode::InvalidFrame).await;
            child.folder.failed_files.fetch_add(1, Ordering::AcqRel);
            tracing::warn!(
                folder_id = child.folder.folder_id,
                entry_idx = child.entry_idx,
                error = ?ErrorCode::InvalidFrame,
                "folder child transfer failed"
            );
            child.folder.fail_with(ErrorCode::InvalidFrame);
            return;
        }
        if child.folder.cancelled.load(Ordering::Acquire) {
            write_coord_cancel(&mut tx, hdr.transfer_id, ErrorCode::Unspecified).await;
            return;
        }
        let claimed = {
            let mut states = child
                .folder
                .entry_states
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if states[child.entry_idx] != 0 {
                false
            } else {
                states[child.entry_idx] = 1;
                true
            }
        };
        if !claimed {
            write_coord_cancel(&mut tx, hdr.transfer_id, ErrorCode::Busy).await;
            return;
        }
        let dest_path = match prepare_folder_destination(
            &child.folder.dest_root,
            &child.rel_path,
            &FolderLimits::default(),
        ) {
            Ok(p) => p,
            Err(_) => {
                child
                    .folder
                    .entry_states
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())[child.entry_idx] = 3;
                child.folder.failed_files.fetch_add(1, Ordering::AcqRel);
                tracing::warn!(
                    folder_id = child.folder.folder_id,
                    entry_idx = child.entry_idx,
                    error = ?ErrorCode::Forbidden,
                    "folder child transfer failed"
                );
                child.folder.fail_with(ErrorCode::Forbidden);
                write_coord_cancel(&mut tx, hdr.transfer_id, ErrorCode::Forbidden).await;
                return;
            }
        };
        let Some(parent_dir) = dest_path.parent() else {
            child.folder.failed_files.fetch_add(1, Ordering::AcqRel);
            tracing::warn!(
                folder_id = child.folder.folder_id,
                entry_idx = child.entry_idx,
                error = ?ErrorCode::Forbidden,
                "folder child transfer failed"
            );
            child.folder.fail_with(ErrorCode::Forbidden);
            write_coord_cancel(&mut tx, hdr.transfer_id, ErrorCode::Forbidden).await;
            return;
        };
        let Ok(dir_identity_hash) = crate::ipc::grants::hash_dir_identity(parent_dir) else {
            child.folder.failed_files.fetch_add(1, Ordering::AcqRel);
            tracing::warn!(
                folder_id = child.folder.folder_id,
                entry_idx = child.entry_idx,
                error = ?ErrorCode::Forbidden,
                "folder child transfer failed"
            );
            child.folder.fail_with(ErrorCode::Forbidden);
            write_coord_cancel(&mut tx, hdr.transfer_id, ErrorCode::Forbidden).await;
            return;
        };

        let _turn = tokio::select! {
            biased;
            _ = child.folder.cancel_notify.notified() => {
                write_coord_cancel(&mut tx, hdr.transfer_id, ErrorCode::Unspecified).await;
                return;
            }
            _ = session.closed() => {
                return;
            }
            turn = self.receive_queue.acquire() => turn.expect("receive queue stays open"),
        };
        let Ok(_permit) = self.transfer_sem.clone().try_acquire_owned() else {
            child
                .folder
                .entry_states
                .lock()
                .unwrap_or_else(|e| e.into_inner())[child.entry_idx] = 0;
            write_coord_cancel(&mut tx, hdr.transfer_id, ErrorCode::Busy).await;
            return;
        };

        let route_key = (hdr.transfer_id, hdr.attempt);
        let data_queue = BoundedStreamQueue::new(usize::from(MAX_LANES).max(8));
        let route_inserted = {
            let mut routes = router.data_routes.lock().unwrap_or_else(|e| e.into_inner());
            if let std::collections::hash_map::Entry::Vacant(slot) = routes.entry(route_key) {
                slot.insert(data_queue.clone());
                true
            } else {
                false
            }
        };
        if !route_inserted {
            child
                .folder
                .entry_states
                .lock()
                .unwrap_or_else(|e| e.into_inner())[child.entry_idx] = 0;
            write_coord_cancel(&mut tx, hdr.transfer_id, ErrorCode::Busy).await;
            return;
        }
        let _route_guard = DataRouteGuard {
            router: router.clone(),
            key: route_key,
            queue: data_queue.clone(),
        };

        let xfer_state_dir = folder_child_state_dir(
            &self.transfers_state_dir,
            peer_id,
            hdr.transfer_id,
            child.folder.dest_root_dir_hash,
        );
        if let Err(err) = crate::ipc::service::ensure_private_dir(&xfer_state_dir) {
            child
                .folder
                .entry_states
                .lock()
                .unwrap_or_else(|e| e.into_inner())[child.entry_idx] = 3;
            child.folder.failed_files.fetch_add(1, Ordering::AcqRel);
            let wire_code = match err {
                ErrorCode::Unspecified => ErrorCode::Busy,
                other => other,
            };
            tracing::warn!(
                folder_id = child.folder.folder_id,
                entry_idx = child.entry_idx,
                error = ?wire_code,
                "folder child transfer failed"
            );
            child.folder.fail_with(wire_code);
            write_coord_cancel(&mut tx, hdr.transfer_id, wire_code).await;
            return;
        }

        let (child_handle, child_ctrl_rx) = MultistreamHandle::new(8);
        if child.folder.cancelled.load(Ordering::Acquire) {
            write_coord_cancel(&mut tx, hdr.transfer_id, ErrorCode::Unspecified).await;
            return;
        }
        child
            .folder
            .child_handles
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(hdr.transfer_id, child_handle);
        let _child_guard = ChildHandleGuard {
            folder: child.folder.clone(),
            wire_id: hdr.transfer_id,
        };

        let mut prefixed = Vec::with_capacity(18 + 4 + body.len());
        prefixed.extend_from_slice(&hdr_bytes);
        prefixed.extend_from_slice(&len_buf);
        prefixed.extend_from_slice(&body);
        let coord_rx: Box<dyn AsyncRead + Send + Unpin> =
            Box::new(io::Cursor::new(prefixed).chain(rx));
        let transport = PreopenedSessionTransport {
            session: session.clone(),
            first_coord: StdMutex::new(Some(join(coord_rx, tx))),
            data_queue,
        };
        let target_name_hash = *blake3::hash(child.leaf_name.as_bytes()).as_bytes();
        let principal = LocalPrincipalBinding {
            local_user_id: child.folder.local_user_id,
            target_dir_id: dir_identity_hash,
            target_name_hash,
        };
        let task_key = TransferTaskKey {
            network_id: ctx.network_id,
            sender: peer_id,
            receiver: self.control.self_peer_id(),
            transfer_id: hdr.transfer_id,
        };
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
        );
        let verifier = ctx.verifier.clone();
        let sess_auth = session.clone();
        let res = receiver
            .receive_attempt(
                &transport,
                MultistreamTarget {
                    task_key,
                    size: child.size,
                    sha256: expected_sha256,
                    principal,
                    state_dir: xfer_state_dir,
                    dest_path,
                    lane_pref: LanePreference {
                        requested: DEFAULT_DAEMON_LANES,
                        require_exact: false,
                    },
                },
                move || {
                    verifier
                        .read()
                        .map_err(|_| ErrorCode::Forbidden)?
                        .authorize_file(sess_auth.peer(), unix_now_secs())
                },
                Some(child_ctrl_rx),
                None,
            )
            .await;

        match res {
            Ok(ReceiveOutcome::Completed(_) | ReceiveOutcome::AlreadyPublished) => {
                child
                    .folder
                    .entry_states
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())[child.entry_idx] = 2;
                let done = child.folder.completed_files.fetch_add(1, Ordering::AcqRel) + 1;
                let persisted = child
                    .folder
                    .persisted_bytes
                    .fetch_add(child.size, Ordering::AcqRel)
                    .saturating_add(child.size);
                let failed = child.folder.failed_files.load(Ordering::Acquire);
                child.folder.progress_notify.notify_waiters();
                self.service
                    .lock()
                    .await
                    .backend_mut()
                    .update_folder_progress(
                        child.folder.folder_id,
                        done as u32,
                        failed as u32,
                        persisted,
                    );
            }
            Err(ErrorCode::Busy) if !child.folder.cancelled.load(Ordering::Acquire) => {
                child
                    .folder
                    .entry_states
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())[child.entry_idx] = 0;
            }
            Err(err) => {
                child
                    .folder
                    .entry_states
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())[child.entry_idx] = 3;
                let failed = child.folder.failed_files.fetch_add(1, Ordering::AcqRel) + 1;
                let done = child.folder.completed_files.load(Ordering::Acquire);
                let persisted = child.folder.persisted_bytes.load(Ordering::Acquire);
                child.folder.progress_notify.notify_waiters();
                tracing::warn!(
                    folder_id = child.folder.folder_id,
                    entry_idx = child.entry_idx,
                    error = ?err,
                    "folder child transfer failed"
                );
                child.folder.fail_with(err);
                self.service
                    .lock()
                    .await
                    .backend_mut()
                    .update_folder_progress(
                        child.folder.folder_id,
                        done as u32,
                        failed as u32,
                        persisted,
                    );
            }
        }
    }

    async fn run_send_folder(
        self: Arc<Self>,
        folder_id: u64,
        peer_id: PeerId,
        grant: RedeemedGrant,
        mut ctrl_rx: mpsc::Receiver<ControlSignal>,
    ) {
        struct HashedFolderEntry {
            rel_path: String,
            leaf_name: String,
            source_path: PathBuf,
            size: u64,
            sha256: [u8; 32],
            chunk_hashes: Vec<[u8; 32]>,
            identity: ara_transfer::storage::FileIdentity,
            wire_transfer_id: u64,
        }

        let Some(ctx) = self.control.active_room_mesh_context() else {
            self.service.lock().await.backend_mut().finish_folder(
                folder_id,
                0,
                0,
                0,
                TransferState::Failed,
                Some(ErrorCode::NotFound),
            );
            return;
        };
        let Some(primary_bound) = self.mesh.session(&peer_id) else {
            self.service.lock().await.backend_mut().finish_folder(
                folder_id,
                0,
                0,
                0,
                TransferState::Failed,
                Some(ErrorCode::NotFound),
            );
            return;
        };
        let allowed = ctx
            .verifier
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .authorize_file(primary_bound.peer(), unix_now_secs())
            .is_ok();
        if !allowed {
            self.service.lock().await.backend_mut().finish_folder(
                folder_id,
                0,
                0,
                0,
                TransferState::Failed,
                Some(ErrorCode::Forbidden),
            );
            return;
        }

        let root_path = grant.path.clone();
        let net_id = ctx.network_id;
        let self_pid = self.control.self_peer_id();
        let scan_fut = tokio::task::spawn_blocking(
            move || -> Result<(String, u64, Vec<HashedFolderEntry>), ErrorCode> {
                let plan =
                    collect_folder_entries(&root_path, &FolderLimits::default()).map_err(|e| {
                        match e.kind() {
                            io::ErrorKind::PermissionDenied => ErrorCode::Forbidden,
                            io::ErrorKind::NotFound => ErrorCode::NotFound,
                            _ => ErrorCode::InvalidFrame,
                        }
                    })?;
                if plan.entries.is_empty() {
                    return Err(ErrorCode::InvalidFrame);
                }
                let mut seen_ids = std::collections::HashSet::with_capacity(plan.entries.len());
                let mut out = Vec::with_capacity(plan.entries.len());
                for entry in plan.entries {
                    let sym = std::fs::symlink_metadata(&entry.source_path)
                        .map_err(|_| ErrorCode::NotFound)?;
                    if is_symlink_or_reparse(&sym) || !sym.is_file() {
                        return Err(ErrorCode::Forbidden);
                    }
                    let mut file =
                        std::fs::File::open(&entry.source_path).map_err(|_| ErrorCode::NotFound)?;
                    let identity = file_identity(&file).map_err(|_| ErrorCode::Unspecified)?;
                    let (actual_len, sha256, chunk_hashes) = prehash_file_and_chunks(&mut file)?;
                    if actual_len != entry.size {
                        return Err(ErrorCode::InvalidLength);
                    }
                    let wire_transfer_id = derive_folder_entry_wire_id(
                        net_id,
                        self_pid,
                        peer_id,
                        &plan.root_name,
                        &entry.rel_path,
                        entry.size,
                        sha256,
                    );
                    if !seen_ids.insert(wire_transfer_id) {
                        return Err(ErrorCode::Replay);
                    }
                    let leaf_name = entry
                        .rel_path
                        .rsplit('/')
                        .next()
                        .unwrap_or(&entry.rel_path)
                        .to_owned();
                    ara_transfer::sanitize_display_name(&leaf_name)?;
                    out.push(HashedFolderEntry {
                        rel_path: entry.rel_path,
                        leaf_name,
                        source_path: entry.source_path,
                        size: entry.size,
                        sha256,
                        chunk_hashes,
                        identity,
                        wire_transfer_id,
                    });
                }
                Ok((plan.root_name, plan.total_bytes, out))
            },
        );
        let session_fut = self.mesh.file_session(&self.control, &ctx, peer_id);
        let (scan_res, session_res) = tokio::join!(scan_fut, session_fut);
        let (root_name, total_bytes, entries) = match scan_res {
            Ok(Ok(v)) => v,
            Ok(Err(code)) => {
                self.service.lock().await.backend_mut().finish_folder(
                    folder_id,
                    0,
                    0,
                    0,
                    TransferState::Failed,
                    Some(code),
                );
                return;
            }
            Err(_) => {
                self.service.lock().await.backend_mut().finish_folder(
                    folder_id,
                    0,
                    0,
                    0,
                    TransferState::Failed,
                    Some(ErrorCode::Unspecified),
                );
                return;
            }
        };
        let Ok(bound) = session_res else {
            self.service.lock().await.backend_mut().finish_folder(
                folder_id,
                0,
                0,
                0,
                TransferState::Failed,
                Some(ErrorCode::NotFound),
            );
            return;
        };

        self.service
            .lock()
            .await
            .backend_mut()
            .set_folder_plan_metadata(
                folder_id,
                root_name.clone(),
                entries.len() as u32,
                total_bytes,
            );

        let Ok(coord_stream) = bound.open_stream_with_priority(100).await else {
            self.service.lock().await.backend_mut().finish_folder(
                folder_id,
                0,
                0,
                0,
                TransferState::Failed,
                Some(ErrorCode::NotFound),
            );
            return;
        };
        let (mut coord_rx, mut coord_tx) = coord_stream.into_inner();
        let offer_frame = FolderFrame {
            body: Some(FolderBody::Offer(FolderOffer {
                folder_id,
                root_name: root_name.clone(),
                entries: entries
                    .iter()
                    .map(|e| FolderOfferEntry {
                        rel_path: e.rel_path.clone(),
                        size: e.size,
                        sha256: Bytes::copy_from_slice(&e.sha256),
                        file_transfer_id: e.wire_transfer_id,
                    })
                    .collect(),
            })),
        };
        let Ok(offer_bytes) = offer_frame.encode_prefixed() else {
            self.service.lock().await.backend_mut().finish_folder(
                folder_id,
                0,
                0,
                0,
                TransferState::Failed,
                Some(ErrorCode::InvalidLength),
            );
            return;
        };
        let sent_offer = tokio::time::timeout(Duration::from_secs(10), async {
            coord_tx
                .write_all(&[StreamHeader::FolderCoord.encode()])
                .await
                .map_err(|_| ErrorCode::NotFound)?;
            coord_tx
                .write_all(&offer_bytes)
                .await
                .map_err(|_| ErrorCode::NotFound)?;
            coord_tx.flush().await.map_err(|_| ErrorCode::NotFound)
        })
        .await;
        if !matches!(sent_offer, Ok(Ok(()))) {
            self.service.lock().await.backend_mut().finish_folder(
                folder_id,
                0,
                0,
                0,
                TransferState::Failed,
                Some(ErrorCode::NotFound),
            );
            return;
        }

        // First reply negotiates folder capability: old peers drop unknown StreamHeader 0x06 with EOF.
        let first_reply = tokio::select! {
            biased;
            sig = ctrl_rx.recv() => match sig {
                Some(ControlSignal::Cancel) | None => {
                    let _ = write_folder_frame(&mut coord_tx, &FolderFrame {
                        body: Some(FolderBody::Cancel(ErrorCode::Unspecified as i32)),
                    }).await;
                    self.service.lock().await.backend_mut().finish_folder(
                        folder_id, 0, 0, 0, TransferState::Cancelled, Some(ErrorCode::Unspecified),
                    );
                    return;
                }
                Some(ControlSignal::Pause | ControlSignal::Resume) => {
                    Err(ErrorCode::InvalidFrame)
                }
            },
            r = tokio::time::timeout(Duration::from_secs(10), read_folder_frame(&mut coord_rx)) => match r {
                Ok(Ok(Some(f))) => Ok(f),
                Ok(Ok(None)) => Err(ErrorCode::UnsupportedVersion),
                Ok(Err(ErrorCode::NotFound)) if !bound.is_closed() => {
                    Err(ErrorCode::UnsupportedVersion)
                }
                Ok(Err(e)) => Err(e),
                Err(_) => Err(ErrorCode::Expired),
            }
        };
        match first_reply {
            Ok(FolderFrame {
                body: Some(FolderBody::Pending(())),
            }) => {}
            Ok(FolderFrame {
                body: Some(FolderBody::Rejected(code)),
            }) => {
                let ec = ErrorCode::try_from(code).unwrap_or(ErrorCode::Forbidden);
                self.service.lock().await.backend_mut().finish_folder(
                    folder_id,
                    0,
                    0,
                    0,
                    TransferState::Failed,
                    Some(ec),
                );
                return;
            }
            Err(ec) => {
                self.service.lock().await.backend_mut().finish_folder(
                    folder_id,
                    0,
                    0,
                    0,
                    TransferState::Failed,
                    Some(ec),
                );
                return;
            }
            Ok(_) => {
                self.service.lock().await.backend_mut().finish_folder(
                    folder_id,
                    0,
                    0,
                    0,
                    TransferState::Failed,
                    Some(ErrorCode::InvalidFrame),
                );
                return;
            }
        }

        let accept_deadline =
            tokio::time::sleep(self.offer_timeout().saturating_add(Duration::from_secs(15)));
        tokio::pin!(accept_deadline);
        let next_attempts = loop {
            tokio::select! {
                biased;
                sig = ctrl_rx.recv() => match sig {
                    Some(ControlSignal::Cancel) | None => {
                        let _ = write_folder_frame(&mut coord_tx, &FolderFrame {
                            body: Some(FolderBody::Cancel(ErrorCode::Unspecified as i32)),
                        }).await;
                        self.service.lock().await.backend_mut().finish_folder(
                            folder_id, 0, 0, 0, TransferState::Cancelled, Some(ErrorCode::Unspecified),
                        );
                        return;
                    }
                    Some(ControlSignal::Pause | ControlSignal::Resume) => continue,
                },
                _ = &mut accept_deadline => {
                    let _ = write_folder_frame(&mut coord_tx, &FolderFrame {
                        body: Some(FolderBody::Cancel(ErrorCode::Expired as i32)),
                    }).await;
                    self.service.lock().await.backend_mut().finish_folder(
                        folder_id, 0, 0, 0, TransferState::Expired, Some(ErrorCode::Expired),
                    );
                    return;
                }
                _ = bound.closed() => {
                    self.service.lock().await.backend_mut().finish_folder(
                        folder_id, 0, 0, 0, TransferState::Failed, Some(ErrorCode::NotFound),
                    );
                    return;
                }
                frame = read_folder_frame(&mut coord_rx) => match frame {
                    Ok(Some(FolderFrame { body: Some(FolderBody::Accepted(acc)) })) => {
                        if acc.next_attempts.len() != entries.len() {
                            let _ = write_folder_frame(&mut coord_tx, &FolderFrame {
                                body: Some(FolderBody::Cancel(ErrorCode::InvalidFrame as i32)),
                            }).await;
                            self.service.lock().await.backend_mut().finish_folder(
                                folder_id, 0, 0, 0, TransferState::Failed, Some(ErrorCode::InvalidFrame),
                            );
                            return;
                        }
                        break acc.next_attempts;
                    }
                    Ok(Some(FolderFrame { body: Some(FolderBody::Cancel(code)) })) => {
                        let ec = ErrorCode::try_from(code).unwrap_or(ErrorCode::Unspecified);
                        let st = if ec == ErrorCode::Unspecified {
                            TransferState::Declined
                        } else if ec == ErrorCode::Expired {
                            TransferState::Expired
                        } else {
                            TransferState::Failed
                        };
                        self.service.lock().await.backend_mut().finish_folder(
                            folder_id, 0, 0, 0, st, Some(ec),
                        );
                        return;
                    }
                    Ok(None) | Err(_) | Ok(Some(_)) => {
                        self.service.lock().await.backend_mut().finish_folder(
                            folder_id, 0, 0, 0, TransferState::Failed, Some(ErrorCode::NotFound),
                        );
                        return;
                    }
                }
            }
        };

        if !self
            .service
            .lock()
            .await
            .backend_mut()
            .mark_folder_active(folder_id)
        {
            let _ = write_folder_frame(
                &mut coord_tx,
                &FolderFrame {
                    body: Some(FolderBody::Cancel(ErrorCode::Unspecified as i32)),
                },
            )
            .await;
            return;
        }

        let cancel_flag = Arc::new(AtomicBool::new(false));
        let cancel_notify = Arc::new(Notify::new());
        let child_handles: Arc<StdMutex<HashMap<u64, MultistreamHandle>>> =
            Arc::new(StdMutex::new(HashMap::new()));
        let worker_sem = Arc::new(Semaphore::new(MAX_CONCURRENT_DAEMON_TRANSFERS));
        let completed_files = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let failed_files = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let persisted_bytes = Arc::new(AtomicU64::new(0));
        let first_err: Arc<StdMutex<Option<ErrorCode>>> = Arc::new(StdMutex::new(None));
        let mut workers = tokio::task::JoinSet::new();

        for (entry, attempt) in entries.into_iter().zip(next_attempts) {
            let worker_sem_c = worker_sem.clone();
            let cancel_flag_c = cancel_flag.clone();
            let cancel_notify_c = cancel_notify.clone();
            let handles_c = child_handles.clone();
            let budget_c = self.budget.clone();
            let rate_c = self.rate_limit_bytes_per_sec.clone();
            let bound_c = bound.clone();
            let verifier_c = ctx.verifier.clone();
            let svc_c = self.service.clone();
            let done_c = completed_files.clone();
            let fail_c = failed_files.clone();
            let pers_c = persisted_bytes.clone();
            let err_c = first_err.clone();
            workers.spawn(async move {
                let permit = tokio::select! {
                    biased;
                    _ = cancel_notify_c.notified() => return,
                    p = worker_sem_c.acquire_owned() => p.expect("worker sem open"),
                };
                if cancel_flag_c.load(Ordering::Acquire) {
                    return;
                }
                let mut cur_attempt = attempt;
                let mut busy_retries = 0u32;
                let final_res = loop {
                    if cancel_flag_c.load(Ordering::Acquire) {
                        break Err(ErrorCode::Unspecified);
                    }
                    let (ch, ch_rx) = MultistreamHandle::new(8);
                    handles_c
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .insert(entry.wire_transfer_id, ch);
                    let sender = MultistreamSender::new(
                        budget_c.clone(),
                        MultistreamConfig {
                            lanes: LanePreference {
                                requested: DEFAULT_DAEMON_LANES,
                                require_exact: false,
                            },
                            idle_timeout: TRANSFER_IDLE_TIMEOUT,
                            offer_timeout: Some(Duration::from_secs(30)),
                            ..Default::default()
                        },
                    )
                    .with_expected_source_identity(entry.identity)
                    .with_precomputed_chunk_hashes(entry.chunk_hashes.clone())
                    .with_rate_limit(rate_c.clone());
                    let v_clone = verifier_c.clone();
                    let b_auth = bound_c.clone();
                    let res = sender
                        .send_attempt(
                            &bound_c,
                            MultistreamSource {
                                task_key: TransferTaskKey {
                                    network_id: net_id,
                                    sender: self_pid,
                                    receiver: peer_id,
                                    transfer_id: entry.wire_transfer_id,
                                },
                                attempt: cur_attempt,
                                offer: Offer {
                                    display_name: entry.leaf_name.clone(),
                                    size: entry.size,
                                    sha256: Bytes::copy_from_slice(&entry.sha256),
                                },
                                source_path: entry.source_path.clone(),
                                allow_receipt_shortcut: cur_attempt > 1,
                                lane_pref: LanePreference {
                                    requested: DEFAULT_DAEMON_LANES,
                                    require_exact: false,
                                },
                            },
                            move || {
                                v_clone
                                    .read()
                                    .map_err(|_| ErrorCode::Forbidden)?
                                    .authorize_file(b_auth.peer(), unix_now_secs())
                            },
                            Some(ch_rx),
                        )
                        .await;
                    handles_c
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .remove(&entry.wire_transfer_id);
                    match res {
                        Ok(_) => break Ok(()),
                        Err(ErrorCode::Busy)
                            if busy_retries < 16 && !cancel_flag_c.load(Ordering::Acquire) =>
                        {
                            busy_retries += 1;
                            cur_attempt = cur_attempt.saturating_add(1);
                            let delay =
                                Duration::from_millis((50 * u64::from(busy_retries)).min(400));
                            tokio::select! {
                                biased;
                                _ = cancel_notify_c.notified() => break Err(ErrorCode::Unspecified),
                                _ = tokio::time::sleep(delay) => continue,
                            }
                        }
                        Err(e) => break Err(e),
                    }
                };
                drop(permit);
                match final_res {
                    Ok(()) => {
                        let done = done_c.fetch_add(1, Ordering::AcqRel) + 1;
                        let pers = pers_c
                            .fetch_add(entry.size, Ordering::AcqRel)
                            .saturating_add(entry.size);
                        let fail = fail_c.load(Ordering::Acquire);
                        svc_c.lock().await.backend_mut().update_folder_progress(
                            folder_id,
                            done as u32,
                            fail as u32,
                            pers,
                        );
                    }
                    Err(e) => {
                        fail_c.fetch_add(1, Ordering::AcqRel);
                        {
                            let mut slot = err_c.lock().unwrap_or_else(|e| e.into_inner());
                            if slot.is_none() {
                                *slot = Some(e);
                            }
                        }
                        if !cancel_flag_c.swap(true, Ordering::AcqRel) {
                            cancel_notify_c.notify_waiters();
                        }
                        let list: Vec<MultistreamHandle> = handles_c
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .values()
                            .cloned()
                            .collect();
                        for h in list {
                            let _ = h.try_cancel();
                        }
                    }
                }
            });
        }

        let mut local_cancelled = false;
        let mut remote_cancelled = false;
        while !workers.is_empty() {
            tokio::select! {
                biased;
                sig = ctrl_rx.recv(), if !local_cancelled => match sig {
                    Some(ControlSignal::Cancel) | None => {
                        local_cancelled = true;
                        cancel_flag.store(true, Ordering::Release);
                        cancel_notify.notify_waiters();
                        let list: Vec<MultistreamHandle> = child_handles
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .values()
                            .cloned()
                            .collect();
                        for h in list {
                            let _ = h.try_cancel();
                        }
                    }
                    Some(ControlSignal::Pause | ControlSignal::Resume) => continue,
                },
                frame = read_folder_frame(&mut coord_rx), if !remote_cancelled => match frame {
                    Ok(Some(FolderFrame { body: Some(FolderBody::Cancel(code)) })) => {
                        remote_cancelled = true;
                        let ec = ErrorCode::try_from(code).unwrap_or(ErrorCode::Unspecified);
                        let mut slot = first_err.lock().unwrap_or_else(|e| e.into_inner());
                        if slot.is_none() {
                            *slot = Some(ec);
                        }
                        cancel_flag.store(true, Ordering::Release);
                        cancel_notify.notify_waiters();
                        let list: Vec<MultistreamHandle> = child_handles
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .values()
                            .cloned()
                            .collect();
                        for h in list {
                            let _ = h.try_cancel();
                        }
                    }
                    Ok(None) | Err(_) => {
                        remote_cancelled = true;
                        let mut slot = first_err.lock().unwrap_or_else(|e| e.into_inner());
                        if slot.is_none() {
                            *slot = Some(ErrorCode::NotFound);
                        }
                        cancel_flag.store(true, Ordering::Release);
                        cancel_notify.notify_waiters();
                    }
                    Ok(Some(_)) => {}
                },
                _ = workers.join_next() => {}
            }
        }

        let done = completed_files.load(Ordering::Acquire) as u32;
        let failed = failed_files.load(Ordering::Acquire) as u32;
        let persisted = persisted_bytes.load(Ordering::Acquire);
        if local_cancelled {
            let _ = write_folder_frame(
                &mut coord_tx,
                &FolderFrame {
                    body: Some(FolderBody::Cancel(ErrorCode::Unspecified as i32)),
                },
            )
            .await;
            self.service.lock().await.backend_mut().finish_folder(
                folder_id,
                done,
                failed,
                persisted,
                TransferState::Cancelled,
                Some(ErrorCode::Unspecified),
            );
            return;
        }
        if remote_cancelled || failed > 0 || cancel_flag.load(Ordering::Acquire) {
            let ec = first_err
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .unwrap_or(ErrorCode::Unspecified);
            let _ = write_folder_frame(
                &mut coord_tx,
                &FolderFrame {
                    body: Some(FolderBody::Cancel(ec as i32)),
                },
            )
            .await;
            let st = if remote_cancelled && ec == ErrorCode::Unspecified {
                TransferState::Cancelled
            } else {
                TransferState::Failed
            };
            self.service.lock().await.backend_mut().finish_folder(
                folder_id,
                done,
                failed,
                persisted,
                st,
                Some(ec),
            );
            return;
        }

        if write_folder_frame(
            &mut coord_tx,
            &FolderFrame {
                body: Some(FolderBody::Complete(())),
            },
        )
        .await
        .is_err()
        {
            self.service.lock().await.backend_mut().finish_folder(
                folder_id,
                done,
                failed,
                persisted,
                TransferState::Failed,
                Some(ErrorCode::NotFound),
            );
            return;
        }
        match tokio::time::timeout(Duration::from_secs(10), read_folder_frame(&mut coord_rx)).await
        {
            Ok(Ok(Some(FolderFrame {
                body: Some(FolderBody::Done(())),
            }))) => {
                let _ = coord_tx.shutdown().await;
                self.service.lock().await.backend_mut().finish_folder(
                    folder_id,
                    done,
                    0,
                    total_bytes,
                    TransferState::Complete,
                    None,
                );
            }
            _ => {
                self.service.lock().await.backend_mut().finish_folder(
                    folder_id,
                    done,
                    failed,
                    persisted,
                    TransferState::Failed,
                    Some(ErrorCode::NotFound),
                );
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

fn folder_child_state_dir(
    root: &std::path::Path,
    peer_id: PeerId,
    transfer_id: u64,
    dest_root_dir_hash: [u8; 32],
) -> PathBuf {
    // Key folder child stores by dest_root identity so resending the same folder to a new
    // directory starts clean while crash-restart resume in the same directory reuses state.
    root.join(format!(
        "{}-{:016x}-{}",
        hex::encode(peer_id.0),
        transfer_id,
        hex::encode(&dest_root_dir_hash[..8])
    ))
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
}

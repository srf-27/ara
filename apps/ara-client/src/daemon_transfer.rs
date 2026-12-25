//! Live daemon C6 v2 multi-stream file transfer coordinator running directly over `PeerMesh`'s
//! authenticated `Arc<BoundQuinnSession>` (`ALPN_PEER_V2`) links, driven by C7 IPC grants & controls.
//!
//! Enforces strict bounds, single shared `DeviceTransferBudget`, zero locks across `.await`,
//! live `SnapshotVerifier::authorize_file` checks, source `FileIdentity` anti-TOCTOU verification,
//! and fail-closed teardown on decline, cancel, room leave, or ACL revocation.

use std::{
    collections::{HashMap, VecDeque},
    io,
    path::PathBuf,
    sync::{
        Arc, Mutex as StdMutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use ara_identity::AuthenticatedPeer;
use ara_proto::{
    ErrorCode, PeerId,
    file::{File, FileMessage, Offer},
    file_v2::{CoordFrame, CoordStreamHeader, DataStreamHeader, MAX_LANES},
    ipc::{TransferState, TransferStatus},
    mux::{ControlRecord, StreamHeader, decode_record_len},
};
use ara_transfer::{
    LanePreference, MultistreamConfig, MultistreamReceiver, MultistreamSender, MultistreamSource,
    MultistreamTarget, ReceiveOutcome,
    budget::{BudgetConfig, DeviceTransferBudget},
    multistream::{ControlSignal, MultistreamTransport},
    prehash_file_and_chunks,
    storage::{LocalPrincipalBinding, TransferTaskKey, file_identity},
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
pub const MAX_STREAM_PEEK_TASKS: usize = 32;
pub const MAX_PER_PEER_PEEK_TASKS: usize = 8;
pub const STREAM_HEADER_READ_TIMEOUT: Duration = Duration::from_secs(5);
pub const INCOMING_OFFER_TIMEOUT: Duration = Duration::from_secs(60);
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

fn deterministic_wire_transfer_id(
    sender: PeerId,
    receiver: PeerId,
    path: &std::path::Path,
    size: u64,
    sha256: &[u8; 32],
) -> u64 {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"ara-c6-v2-wire-tid:");
    hasher.update(&sender.0);
    hasher.update(&receiver.0);
    hasher.update(path.to_string_lossy().as_bytes());
    hasher.update(&size.to_le_bytes());
    hasher.update(sha256);
    let digest = hasher.finalize();
    let raw = u64::from_be_bytes(digest.as_bytes()[..8].try_into().expect("8 bytes"));
    (raw & 0x7fff_ffff_ffff_ffff).max(1)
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
}

enum IncomingOfferDecision {
    Accept {
        grant: RedeemedGrant,
        ctrl_rx: mpsc::Receiver<ControlSignal>,
    },
    Decline,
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
        self.session.require_peer_alpn()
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

struct SessionStreamRouter {
    data_routes: StdMutex<HashMap<(u64, u64), Arc<BoundedStreamQueue>>>,
    peek_sem: Arc<Semaphore>,
    bulk_sem: Arc<Semaphore>,
}

impl SessionStreamRouter {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            data_routes: StdMutex::new(HashMap::new()),
            peek_sem: Arc::new(Semaphore::new(MAX_PER_PEER_PEEK_TASKS)),
            bulk_sem: Arc::new(Semaphore::new(4)),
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
    peek_sem: Arc<Semaphore>,
    pending_offers: Arc<StdMutex<HashMap<u64, oneshot::Sender<IncomingOfferDecision>>>>,
    routers: RouterMap,
    attempts: Arc<StdMutex<HashMap<u64, u64>>>,
    rate_limit_bytes_per_sec: Arc<AtomicU64>,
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
            transfer_sem: Arc::new(Semaphore::new(MAX_CONCURRENT_DAEMON_TRANSFERS)),
            peek_sem: Arc::new(Semaphore::new(MAX_STREAM_PEEK_TASKS)),
            pending_offers: Arc::new(StdMutex::new(HashMap::new())),
            routers: Arc::new(StdMutex::new(HashMap::new())),
            attempts: Arc::new(StdMutex::new(HashMap::new())),
            rate_limit_bytes_per_sec: Arc::new(AtomicU64::new(0)),
            allow_bulk_stream: false,
        })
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
            BulkStream(u8),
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
            Ignore,
        }

        let (mut rx, mut tx) = stream.into_inner();
        let parsed = tokio::time::timeout(STREAM_HEADER_READ_TIMEOUT, async {
            let mut lead = [0u8; 1];
            if rx.read_exact(&mut lead).await.is_err() {
                return ParsedIncoming::Ignore;
            }
            match StreamHeader::decode(lead[0]) {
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
                        for _ in 1..256 {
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
                const MAX_BULK_STREAM_BYTES: u64 = 256 * 1024 * 1024;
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

                let decision = tokio::select! {
                    biased;
                    res = decision_rx => res.unwrap_or(IncomingOfferDecision::Decline),
                    _ = session.closed() => IncomingOfferDecision::Decline,
                    _ = tokio::time::sleep(INCOMING_OFFER_TIMEOUT) => IncomingOfferDecision::Decline,
                };
                drop(_offer_guard);

                let (grant, ctrl_rx) = match decision {
                    IncomingOfferDecision::Accept { grant, ctrl_rx } => (grant, ctrl_rx),
                    IncomingOfferDecision::Decline => {
                        write_coord_cancel(&mut tx, hdr.transfer_id, ErrorCode::Forbidden).await;
                        let mut svc = self.service.lock().await;
                        svc.backend_mut()
                            .finish_transfer(local_id, 0, TransferState::Cancelled);
                        return;
                    }
                };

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
                    write_coord_cancel(&mut tx, hdr.transfer_id, err).await;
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
                        let cur = progress.load(Ordering::Relaxed).min(offer.size);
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
        let hash_res =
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
            })
            .await;
        let Ok(Ok((sha256, chunk_hashes))) = hash_res else {
            let mut svc = self.service.lock().await;
            svc.backend_mut()
                .finish_transfer(local_id, 0, TransferState::Failed);
            return;
        };

        let wire_transfer_id = deterministic_wire_transfer_id(
            self.control.self_peer_id(),
            peer_id,
            &grant.path,
            size,
            &sha256,
        );
        let attempt = {
            let mut map = self.attempts.lock().unwrap_or_else(|e| e.into_inner());
            let next = map.entry(wire_transfer_id).or_insert(0);
            *next = next.saturating_add(1);
            *next
        };

        let activated = {
            let mut svc = self.service.lock().await;
            svc.backend_mut().mark_transfer_active_if_offered(local_id)
        };
        if !activated {
            return;
        }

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
        let sender = MultistreamSender::new(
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
        .with_expected_source_identity(expected_id)
        .with_precomputed_chunk_hashes(chunk_hashes)
        .with_rate_limit(self.rate_limit_bytes_per_sec.clone())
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
                let cur = progress.load(Ordering::Relaxed).min(size);
                let state = if remote_cancel.load(Ordering::Acquire) {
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
pub struct PersistentControlProbe {
    rx: Box<dyn AsyncRead + Send + Unpin>,
    tx: Box<dyn tokio::io::AsyncWrite + Send + Unpin>,
    header_read: bool,
}

impl PersistentControlProbe {
    pub async fn open(session: &BoundQuinnSession) -> Result<Self, ErrorCode> {
        let stream = session
            .open_stream_with_priority(200)
            .await
            .map_err(|_| ErrorCode::NotFound)?;
        let (rx, tx) = stream.into_inner();
        Ok(Self {
            rx,
            tx,
            header_read: false,
        })
    }

    pub async fn probe(&mut self, timeout_dur: Duration) -> Result<f64, ErrorCode> {
        let nonce = NEXT_PING_NONCE.fetch_add(1, Ordering::Relaxed).max(1);
        let req_rec = ControlRecord::Probe(nonce).encode_record()?;
        let start = Instant::now();
        tokio::time::timeout(timeout_dur, async {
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
        .map_err(|_| ErrorCode::Expired)?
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

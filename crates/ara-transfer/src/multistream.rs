//! Contract 6 v2 multi-stream persistent file transfer engine over authenticated v2 sessions.
//!
//! Keeps v1 `TransferEngine`, `receive_to_staging`, and `send_resumable`/`receive_resumable`
//! untouched. Enforces:
//! - 18 B `CoordStreamHeader` (`0x02`) + 1 B `CoordLaneReply` + 18 B `DataStreamHeader` (`0x03`)
//! - `ALPN_PEER_V2` requirement on `BoundQuinnSession`
//! - Paged 2,048-chunk manifests, missing-chunk index mapping (`ChunkDispatch`), per-lane credit
//!   conservation (`0 <= W <= B <= H`), single-lane `FileCredit(0)` pause, dual-side `CoordV2Action`
//! - Progress-only watchdog (`30 s` default, paused only on task-level pause)
//! - Receipt shortcut allowed ONLY on reconnect check, never on initial Offer
//! - Single-writer durable persistence, source `FileIdentity` + hash checks, atomic no-overwrite
//!   publication, and clean cancel/revocation drain before releasing budgets/locks.

use crate::{
    ChunkDispatch, ResumeStats,
    budget::{BudgetConfig, DeviceTransferBudget, LaneCreditLedger},
    receive_frame,
    storage::{
        CommitPolicy, LocalPrincipalBinding, METADATA_OVERHEAD_BYTES, PageBitmap,
        ReceiverTaskStore, StagingWriter, StoreRecoveryState, TransferTaskKey, block_len,
        chunk_len, file_identity, page_chunk_count, total_chunks, total_pages,
        write_chunk_positional,
    },
    write_file_frame, write_file_frame_no_flush,
};
use ara_identity::AuthenticatedPeer;
use ara_proto::{
    ErrorCode,
    file::{
        BLOCK_SIZE, Block, CHUNK_SIZE, ChunkRange, File, FileMessage, HaveRanges, ManifestPage,
        Offer,
    },
    file_v2::{
        CHUNKS_PER_PAGE, CoordFrame, CoordLaneReply, CoordStreamHeader, CoordV2Action,
        CoordV2Record, DataStreamHeader, MAX_LANES, MIN_LANES,
    },
};
use ara_transport::{BoundQuinnSession, ReliableStream};
use bytes::{Buf, Bytes, BytesMut};
use sha2::{Digest, Sha256};
use std::{
    collections::VecDeque,
    future::Future,
    io::{ErrorKind, SeekFrom},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tokio::{
    fs,
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    sync::{mpsc, watch},
    task::JoinSet,
};

pub const DEFAULT_IDLE_TIMEOUT: Duration = Duration::from_secs(30);
pub const PROGRESS_REPORT_INTERVAL: Duration = Duration::from_secs(5);
const BATCH_CHECKPOINT_BYTES: u64 = 32 * 1024 * 1024;
const BATCH_CHECKPOINT_INTERVAL: Duration = Duration::from_millis(250);
const MAX_LANE_PIPELINE_DEPTH: usize = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LanePreference {
    pub requested: u8,
    pub require_exact: bool,
}

impl Default for LanePreference {
    fn default() -> Self {
        Self {
            requested: MIN_LANES,
            require_exact: false,
        }
    }
}

impl LanePreference {
    pub fn validate(self) -> Result<(), ErrorCode> {
        if !(MIN_LANES..=MAX_LANES).contains(&self.requested) {
            return Err(ErrorCode::InvalidFrame);
        }
        Ok(())
    }
}

#[derive(Debug, Clone)]
pub struct MultistreamConfig {
    pub lanes: LanePreference,
    pub idle_timeout: Duration,
    pub progress_interval: Duration,
    pub hard_deadline: Option<Instant>,
    pub budget: BudgetConfig,
    pub commit_policy: CommitPolicy,
}

impl Default for MultistreamConfig {
    fn default() -> Self {
        Self {
            lanes: LanePreference::default(),
            idle_timeout: DEFAULT_IDLE_TIMEOUT,
            progress_interval: PROGRESS_REPORT_INTERVAL,
            hard_deadline: None,
            budget: BudgetConfig::default(),
            commit_policy: CommitPolicy::BatchedCheckpoint,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ControlSignal {
    Pause,
    Resume,
    Cancel,
}

#[derive(Clone)]
pub struct MultistreamHandle {
    tx: mpsc::Sender<ControlSignal>,
}

impl MultistreamHandle {
    pub fn new(buffer: usize) -> (Self, mpsc::Receiver<ControlSignal>) {
        let (tx, rx) = mpsc::channel(buffer.max(4));
        (Self { tx }, rx)
    }

    pub async fn pause(&self) -> Result<(), ErrorCode> {
        self.tx
            .send(ControlSignal::Pause)
            .await
            .map_err(|_| ErrorCode::NotFound)
    }

    pub async fn resume(&self) -> Result<(), ErrorCode> {
        self.tx
            .send(ControlSignal::Resume)
            .await
            .map_err(|_| ErrorCode::NotFound)
    }

    pub async fn cancel(&self) -> Result<(), ErrorCode> {
        self.tx
            .send(ControlSignal::Cancel)
            .await
            .map_err(|_| ErrorCode::NotFound)
    }

    pub fn try_pause(&self) -> Result<(), ErrorCode> {
        self.try_send(ControlSignal::Pause)
    }

    pub fn try_resume(&self) -> Result<(), ErrorCode> {
        self.try_send(ControlSignal::Resume)
    }

    pub fn try_cancel(&self) -> Result<(), ErrorCode> {
        self.try_send(ControlSignal::Cancel)
    }

    fn try_send(&self, signal: ControlSignal) -> Result<(), ErrorCode> {
        match self.tx.try_send(signal) {
            Ok(()) => Ok(()),
            Err(mpsc::error::TrySendError::Full(_)) => Err(ErrorCode::Busy),
            Err(mpsc::error::TrySendError::Closed(_)) => Err(ErrorCode::NotFound),
        }
    }
}

/// Maps `ChunkDispatch` compact indices `0..missing.len()` onto ascending real chunk numbers
/// inside one manifest page (e.g., missing `[1, 4, 6]` <-> dispatch `[0, 1, 2]`).
pub struct MissingChunkMap {
    missing: Vec<u64>,
    dispatch: ChunkDispatch,
}

impl MissingChunkMap {
    pub fn from_have_ranges(
        page_index: u64,
        chunk_count: u16,
        ranges: &[ChunkRange],
        agreed_lanes: u8,
    ) -> Result<Self, ErrorCode> {
        let first = page_index
            .checked_mul(CHUNKS_PER_PAGE)
            .ok_or(ErrorCode::InvalidFrame)?;
        let end = first
            .checked_add(u64::from(chunk_count))
            .ok_or(ErrorCode::InvalidFrame)?;
        let mut prev_end = first;
        let mut missing = Vec::new();
        for range in ranges {
            if range.start < first
                || range.end_exclusive > end
                || range.start >= range.end_exclusive
                || range.start < prev_end
            {
                return Err(ErrorCode::InvalidFrame);
            }
            for c in prev_end..range.start {
                missing.push(c);
            }
            prev_end = range.end_exclusive;
        }
        for c in prev_end..end {
            missing.push(c);
        }
        let dispatch = ChunkDispatch::new(missing.len() as u64, usize::from(agreed_lanes))?;
        Ok(Self { missing, dispatch })
    }

    pub fn missing_chunks(&self) -> &[u64] {
        &self.missing
    }

    pub fn is_empty(&self) -> bool {
        self.missing.is_empty()
    }

    pub fn assign(&mut self, lane: usize) -> Result<Option<u64>, ErrorCode> {
        let Some(idx) = self.dispatch.assign(lane)? else {
            return Ok(None);
        };
        Ok(self.missing.get(idx as usize).copied())
    }

    pub fn acknowledge(&mut self, lane: usize, chunk: u64) -> Result<(), ErrorCode> {
        let idx = self
            .missing
            .binary_search(&chunk)
            .map_err(|_| ErrorCode::InvalidFrame)?;
        self.dispatch.acknowledge(lane, idx as u64)
    }
}

/// Dual-side pause coordinator preventing premature resume when both peers pause and rejecting
/// sender local pause after commit.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct AttemptPauseState {
    pub local_paused: bool,
    pub remote_paused: bool,
    pub sender_committed: bool,
}

impl AttemptPauseState {
    pub fn is_paused(&self) -> bool {
        self.local_paused || self.remote_paused
    }

    pub fn apply_local_pause(&mut self, is_sender: bool) -> Result<(), ErrorCode> {
        if is_sender && self.sender_committed {
            return Err(ErrorCode::Busy);
        }
        self.local_paused = true;
        Ok(())
    }

    pub fn apply_local_resume(&mut self) {
        self.local_paused = false;
    }

    pub fn apply_remote_pause(&mut self) {
        self.remote_paused = true;
    }

    pub fn apply_remote_resume(&mut self) {
        self.remote_paused = false;
    }

    pub fn mark_sender_committed(&mut self) {
        self.sender_committed = true;
    }
}

pub const MAX_REMOTE_PAUSE: Duration = Duration::from_secs(600);

async fn sleep_until_opt(deadline: Option<Instant>) {
    match deadline {
        Some(d) => tokio::time::sleep_until(tokio::time::Instant::from_std(d)).await,
        None => std::future::pending::<()>().await,
    }
}

/// No-progress watchdog bounded by caller's hard deadline. Task-level pause suspends the idle
/// clock; remote pauses are capped at `MAX_REMOTE_PAUSE` so a peer cannot pin a slot forever.
pub struct ProgressWatchdog {
    idle_timeout: Duration,
    hard_deadline: Option<Instant>,
    last_progress: Instant,
    paused_at: Option<Instant>,
    remote_paused_at: Option<Instant>,
}

impl ProgressWatchdog {
    pub fn new(idle_timeout: Duration, hard_deadline: Option<Instant>, now: Instant) -> Self {
        Self {
            idle_timeout,
            hard_deadline,
            last_progress: now,
            paused_at: None,
            remote_paused_at: None,
        }
    }

    pub fn record_progress(&mut self, now: Instant) {
        self.last_progress = now;
        if self.paused_at.is_some() {
            self.paused_at = Some(now);
        }
    }

    pub fn set_task_paused(&mut self, paused: bool, now: Instant) {
        if paused {
            if self.paused_at.is_none() {
                self.paused_at = Some(now);
            }
        } else if let Some(paused_at) = self.paused_at.take() {
            // Preserve unpaused elapsed time so Pause/Resume cycling cannot refresh the idle clock.
            let paused_dur = now.saturating_duration_since(paused_at);
            self.last_progress = self.last_progress.checked_add(paused_dur).unwrap_or(now);
        }
    }

    pub fn set_remote_paused(&mut self, remote_paused: bool, total_paused: bool, now: Instant) {
        if remote_paused {
            if self.remote_paused_at.is_none() {
                self.remote_paused_at = Some(now);
            }
        } else {
            self.remote_paused_at = None;
        }
        self.set_task_paused(total_paused, now);
    }

    pub fn is_expired(&self, now: Instant) -> bool {
        if self.hard_deadline.is_some_and(|d| now >= d) {
            return true;
        }
        if let Some(rp) = self.remote_paused_at
            && now.saturating_duration_since(rp) >= MAX_REMOTE_PAUSE
        {
            return true;
        }
        if self.paused_at.is_some() {
            return false;
        }
        now.saturating_duration_since(self.last_progress) >= self.idle_timeout
    }

    /// Returns `None` while paused with no hard/remote deadline so callers sleep without spinning.
    pub fn next_deadline(&self) -> Option<Instant> {
        let idle = if self.paused_at.is_some() {
            None
        } else {
            self.last_progress.checked_add(self.idle_timeout)
        };
        let remote_cap = self
            .remote_paused_at
            .and_then(|rp| rp.checked_add(MAX_REMOTE_PAUSE));
        [idle, remote_cap, self.hard_deadline]
            .into_iter()
            .flatten()
            .min()
    }
}

/// Phase-checked tracker for `CoordV2Action::VerifyExistingProgress` (3) and
/// `FinalVerifyProgress` (4). Rejects non-increasing, out-of-range, and wrong-phase updates.
#[derive(Debug, Default)]
pub struct ProgressFeedbackValidator {
    size: u64,
    last_verify_existing: u64,
    last_final_verify: u64,
}

impl ProgressFeedbackValidator {
    pub fn new(size: u64) -> Self {
        Self {
            size,
            last_verify_existing: 0,
            last_final_verify: 0,
        }
    }

    pub fn validate(
        &mut self,
        action: CoordV2Action,
        value: u64,
        after_fin: bool,
    ) -> Result<(), ErrorCode> {
        match action {
            CoordV2Action::VerifyExistingProgress => {
                if after_fin
                    || value == 0
                    || value > self.size
                    || value <= self.last_verify_existing
                {
                    return Err(ErrorCode::InvalidFrame);
                }
                self.last_verify_existing = value;
                Ok(())
            }
            CoordV2Action::FinalVerifyProgress => {
                if !after_fin || value == 0 || value > self.size || value <= self.last_final_verify
                {
                    return Err(ErrorCode::InvalidFrame);
                }
                self.last_final_verify = value;
                Ok(())
            }
            CoordV2Action::Pause | CoordV2Action::Resume => Err(ErrorCode::InvalidFrame),
        }
    }
}

pub trait MultistreamTransport: Send + Sync {
    fn peer(&self) -> &AuthenticatedPeer;
    fn require_v2(&self) -> Result<(), ErrorCode>;
    fn open_stream(&self) -> impl Future<Output = Result<ReliableStream, ErrorCode>> + Send;
    fn open_stream_with_priority(
        &self,
        _priority: i32,
    ) -> impl Future<Output = Result<ReliableStream, ErrorCode>> + Send {
        self.open_stream()
    }
    fn accept_stream(&self) -> impl Future<Output = Result<ReliableStream, ErrorCode>> + Send;
}

impl MultistreamTransport for Arc<BoundQuinnSession> {
    fn peer(&self) -> &AuthenticatedPeer {
        BoundQuinnSession::peer(self)
    }

    fn require_v2(&self) -> Result<(), ErrorCode> {
        self.require_peer_alpn()
    }

    async fn open_stream(&self) -> Result<ReliableStream, ErrorCode> {
        BoundQuinnSession::open_stream(self)
            .await
            .map_err(|_| ErrorCode::NotFound)
    }

    async fn open_stream_with_priority(&self, priority: i32) -> Result<ReliableStream, ErrorCode> {
        BoundQuinnSession::open_stream_with_priority(self, priority)
            .await
            .map_err(|_| ErrorCode::NotFound)
    }

    async fn accept_stream(&self) -> Result<ReliableStream, ErrorCode> {
        BoundQuinnSession::accept_stream(self)
            .await
            .map_err(|_| ErrorCode::NotFound)
    }
}

async fn write_coord_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    frame: &CoordFrame,
) -> Result<(), ErrorCode> {
    let mut bytes = frame.encode_prefixed()?;
    writer
        .write_all_buf(&mut bytes)
        .await
        .map_err(|_| ErrorCode::NotFound)?;
    writer.flush().await.map_err(|_| ErrorCode::NotFound)
}

async fn read_coord_frame<R: AsyncRead + Unpin>(
    reader: &mut R,
    pending: &mut BytesMut,
    allow_v2: bool,
) -> Result<Option<CoordFrame>, ErrorCode> {
    loop {
        let target = if pending.len() < 4 {
            4
        } else {
            let length = (&pending[..]).get_u32() as usize;
            if length == 0 {
                return Err(ErrorCode::InvalidFrame);
            }
            if length > FileMessage::MAX_LEN {
                return Err(ErrorCode::InvalidLength);
            }
            if pending.len() == length + 4 {
                pending.advance(4);
                return CoordFrame::decode_body(pending.split().freeze(), allow_v2).map(Some);
            }
            length + 4
        };
        let remaining = target - pending.len();
        pending.reserve(remaining);
        match (&mut *reader)
            .take(remaining as u64)
            .read_buf(&mut *pending)
            .await
        {
            Ok(0) if pending.is_empty() => return Ok(None),
            Ok(0) => return Err(ErrorCode::InvalidFrame),
            Ok(_) => {}
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) if e.kind() == ErrorKind::UnexpectedEof => return Err(ErrorCode::InvalidFrame),
            Err(_) => return Err(ErrorCode::NotFound),
        }
    }
}

async fn read_exact_header<R: AsyncRead + Unpin>(reader: &mut R) -> Result<[u8; 18], ErrorCode> {
    let mut buf = [0u8; 18];
    reader
        .read_exact(&mut buf)
        .await
        .map_err(|_| ErrorCode::InvalidLength)?;
    Ok(buf)
}

pub struct MultistreamSource {
    pub task_key: TransferTaskKey,
    pub attempt: u64,
    pub offer: Offer,
    pub source_path: PathBuf,
    pub allow_receipt_shortcut: bool,
    pub lane_pref: LanePreference,
}

pub struct MultistreamTarget {
    pub task_key: TransferTaskKey,
    pub size: u64,
    pub sha256: [u8; 32],
    pub principal: LocalPrincipalBinding,
    pub state_dir: PathBuf,
    pub dest_path: PathBuf,
    pub lane_pref: LanePreference,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReceiveOutcome {
    Completed(ResumeStats),
    AlreadyPublished,
}

fn validate_offer(id: u64, offer: &Offer) -> Result<(), ErrorCode> {
    if id == 0
        || crate::sanitize_display_name(&offer.display_name).is_err()
        || offer.sha256.len() != 32
    {
        return Err(ErrorCode::InvalidFrame);
    }
    Ok(())
}

fn open_verified_source_file(
    path: &Path,
    expected_id: crate::storage::FileIdentity,
    expected_size: u64,
) -> Result<std::fs::File, ErrorCode> {
    let sym = std::fs::symlink_metadata(path).map_err(|_| ErrorCode::NotFound)?;
    if !sym.file_type().is_file() {
        return Err(ErrorCode::Forbidden);
    }
    let file = std::fs::File::open(path).map_err(|_| ErrorCode::NotFound)?;
    if file_identity(&file).map_err(|_| ErrorCode::Unspecified)? != expected_id
        || file.metadata().map_err(|_| ErrorCode::Unspecified)?.len() != expected_size
    {
        return Err(ErrorCode::InvalidFrame);
    }
    Ok(file)
}

pub type PrehashedFile = (u64, [u8; 32], Vec<[u8; 32]>);

/// Single-pass synchronous pre-hash computing `(size, full_sha256, chunk_sha256s)`.
/// Rewinds `file` back to offset 0 before returning.
pub fn prehash_file_and_chunks(file: &mut std::fs::File) -> Result<PrehashedFile, ErrorCode> {
    use std::io::{Read as _, Seek as _};
    let meta = file.metadata().map_err(|_| ErrorCode::Unspecified)?;
    if !meta.is_file() {
        return Err(ErrorCode::Forbidden);
    }
    let size = meta.len();
    file.seek(SeekFrom::Start(0))
        .map_err(|_| ErrorCode::Unspecified)?;
    let chunks = total_chunks(size);
    let mut hashes = Vec::new();
    hashes
        .try_reserve_exact(chunks as usize)
        .map_err(|_| ErrorCode::Busy)?;
    let mut full = Sha256::new();
    let mut buf = vec![0u8; size.min(u64::from(CHUNK_SIZE)) as usize];
    let mut remaining = size;
    while remaining > 0 {
        let n = remaining.min(u64::from(CHUNK_SIZE)) as usize;
        file.read_exact(&mut buf[..n])
            .map_err(|_| ErrorCode::Unspecified)?;
        full.update(&buf[..n]);
        hashes.push(Sha256::digest(&buf[..n]).into());
        remaining -= n as u64;
    }
    file.seek(SeekFrom::Start(0))
        .map_err(|_| ErrorCode::Unspecified)?;
    Ok((size, full.finalize().into(), hashes))
}

async fn prehash_source(
    path: &Path,
    expected_size: u64,
    expected_sha256: &[u8],
    expected_source_id: Option<crate::storage::FileIdentity>,
    precomputed: Option<Vec<[u8; 32]>>,
    budget: &Arc<DeviceTransferBudget>,
    authorize: &(impl Fn() -> Result<(), ErrorCode> + Sync + ?Sized),
) -> Result<
    (
        crate::storage::FileIdentity,
        Vec<[u8; 32]>,
        crate::budget::MemoryReservationGuard,
    ),
    ErrorCode,
> {
    let link_meta = std::fs::symlink_metadata(path).map_err(|_| ErrorCode::NotFound)?;
    if !link_meta.file_type().is_file() {
        return Err(ErrorCode::Forbidden);
    }
    let std_file = std::fs::File::open(path).map_err(|_| ErrorCode::NotFound)?;
    let source_id = file_identity(&std_file).map_err(|_| ErrorCode::Unspecified)?;
    if expected_source_id.is_some_and(|exp| exp != source_id) {
        return Err(ErrorCode::Forbidden);
    }
    let meta = std_file.metadata().map_err(|_| ErrorCode::Unspecified)?;
    if !meta.is_file() || meta.len() != expected_size {
        return Err(ErrorCode::InvalidLength);
    }
    let chunks = total_chunks(expected_size);
    let hash_bytes = chunks.checked_mul(32).ok_or(ErrorCode::InvalidLength)?;
    let hash_guard = budget.try_reserve_manifest(hash_bytes)?;
    if let Some(hashes) = precomputed
        && hashes.len() as u64 == chunks
    {
        authorize()?;
        return Ok((source_id, hashes, hash_guard));
    }
    let mut hashes = Vec::new();
    hashes
        .try_reserve_exact(chunks as usize)
        .map_err(|_| ErrorCode::Busy)?;

    let mut file = fs::File::from_std(std_file);
    let mut full = Sha256::new();
    let mut buf = vec![0u8; expected_size.min(u64::from(CHUNK_SIZE)) as usize];
    let mut remaining = expected_size;
    while remaining > 0 {
        authorize()?;
        let n = remaining.min(u64::from(CHUNK_SIZE)) as usize;
        file.read_exact(&mut buf[..n])
            .await
            .map_err(|_| ErrorCode::Unspecified)?;
        full.update(&buf[..n]);
        hashes.push(Sha256::digest(&buf[..n]).into());
        remaining -= n as u64;
    }
    if full.finalize()[..] != expected_sha256[..] {
        return Err(ErrorCode::InvalidFrame);
    }
    let recheck_meta = std::fs::symlink_metadata(path).map_err(|_| ErrorCode::NotFound)?;
    if !recheck_meta.file_type().is_file() {
        return Err(ErrorCode::Forbidden);
    }
    let std_check = std::fs::File::open(path).map_err(|_| ErrorCode::NotFound)?;
    if file_identity(&std_check).map_err(|_| ErrorCode::Unspecified)? != source_id
        || std_check
            .metadata()
            .map_err(|_| ErrorCode::Unspecified)?
            .len()
            != expected_size
    {
        return Err(ErrorCode::InvalidFrame);
    }
    Ok((source_id, hashes, hash_guard))
}

struct SenderLaneCredit {
    high_water: u64,
    paused: bool,
}

impl SenderLaneCredit {
    fn new() -> Self {
        Self {
            high_water: 0,
            paused: false,
        }
    }

    fn apply_peer_credit(&mut self, limit: u64) -> Result<bool, ErrorCode> {
        if limit == 0 {
            self.paused = true;
            return Ok(false);
        }
        if limit < self.high_water {
            return Err(ErrorCode::InvalidFrame);
        }
        self.high_water = limit;
        self.paused = false;
        Ok(true)
    }
}

fn read_source_chunk_at(
    file: &std::fs::File,
    offset: u64,
    dst: &mut [u8],
) -> Result<(), ErrorCode> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileExt;
        file.read_exact_at(dst, offset)
            .map_err(|_| ErrorCode::Unspecified)
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::FileExt;
        let mut pos = 0usize;
        while pos < dst.len() {
            let n = file
                .seek_read(&mut dst[pos..], offset + pos as u64)
                .map_err(|_| ErrorCode::Unspecified)?;
            if n == 0 {
                return Err(ErrorCode::Unspecified);
            }
            pos += n;
        }
        Ok(())
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (file, offset, dst);
        Err(ErrorCode::Unspecified)
    }
}

#[expect(clippy::too_many_arguments)]
async fn send_lane_worker(
    mut rx: Box<dyn AsyncRead + Send + Unpin>,
    mut tx: Box<dyn AsyncWrite + Send + Unpin>,
    transfer_id: u64,
    attempt: u64,
    lane: u8,
    source_file: Arc<std::fs::File>,
    expected_size: u64,
    chunk_hashes: Arc<Vec<[u8; 32]>>,
    budget: Arc<DeviceTransferBudget>,
    mut work_rx: mpsc::Receiver<u64>,
    done_tx: mpsc::Sender<(u8, u64, Result<u64, ErrorCode>)>,
    mut cancel_rx: watch::Receiver<bool>,
    authorize: Arc<dyn Fn() -> Result<(), ErrorCode> + Send + Sync>,
    idle_timeout: Duration,
    hard_deadline: Option<Instant>,
    mut paused_rx: watch::Receiver<bool>,
    rate_limit_bytes_per_sec: Option<Arc<std::sync::atomic::AtomicU64>>,
    agreed_lanes: u8,
    remote_cancel_flag: Option<Arc<std::sync::atomic::AtomicBool>>,
) -> Result<(), ErrorCode> {
    let hdr = DataStreamHeader {
        transfer_id,
        attempt,
        lane,
    }
    .encode()?;
    tx.write_all(&hdr).await.map_err(|_| ErrorCode::NotFound)?;
    tx.flush().await.map_err(|_| ErrorCode::NotFound)?;

    let buf_len = expected_size.min(u64::from(CHUNK_SIZE)) as usize;
    let _buf_guard = budget.try_reserve_memory(buf_len as u64)?;
    let mut credit = SenderLaneCredit::new();
    let mut watchdog = ProgressWatchdog::new(idle_timeout, hard_deadline, Instant::now());
    let mut chunk_buf = vec![0u8; buf_len];
    let mut lane_pending = BytesMut::new();
    let mut lane_sent = 0u64;
    let mut pending_acks: VecDeque<(u64, usize)> = VecDeque::with_capacity(MAX_LANE_PIPELINE_DEPTH);
    let mut work_closed = false;

    loop {
        if *cancel_rx.borrow() {
            let _ = tx.shutdown().await;
            return Err(ErrorCode::Unspecified);
        }
        if work_closed && pending_acks.is_empty() {
            break;
        }
        let next_chunk = if !work_closed {
            match work_rx.try_recv() {
                Ok(c) => Some(c),
                Err(mpsc::error::TryRecvError::Disconnected) => {
                    work_closed = true;
                    continue;
                }
                Err(mpsc::error::TryRecvError::Empty) => {
                    if pending_acks.is_empty() {
                        tokio::select! {
                            biased;
                            _ = cancel_rx.changed() => {
                                if *cancel_rx.borrow() {
                                    let _ = tx.shutdown().await;
                                    return Err(ErrorCode::Unspecified);
                                }
                                continue;
                            }
                            maybe = work_rx.recv() => match maybe {
                                Some(c) => Some(c),
                                None => {
                                    work_closed = true;
                                    continue;
                                }
                            },
                        }
                    } else {
                        tx.flush().await.map_err(|_| ErrorCode::NotFound)?;
                        watchdog.set_task_paused(*paused_rx.borrow_and_update(), Instant::now());
                        let deadline = watchdog.next_deadline();
                        tokio::select! {
                            biased;
                            _ = cancel_rx.changed() => {
                                if *cancel_rx.borrow_and_update() {
                                    let _ = tx.shutdown().await;
                                    return Err(ErrorCode::Unspecified);
                                }
                                continue;
                            }
                            changed = paused_rx.changed() => {
                                if changed.is_err() {
                                    return Err(ErrorCode::NotFound);
                                }
                                watchdog.set_task_paused(*paused_rx.borrow_and_update(), Instant::now());
                                continue;
                            }
                            _ = sleep_until_opt(deadline) => {
                                if watchdog.is_expired(Instant::now()) {
                                    return Err(ErrorCode::Expired);
                                }
                                continue;
                            }
                            maybe = work_rx.recv() => match maybe {
                                Some(c) => Some(c),
                                None => {
                                    work_closed = true;
                                    continue;
                                }
                            },
                            frame = receive_frame(&mut rx, &mut lane_pending) => {
                                let msg = frame?.ok_or(ErrorCode::NotFound)?;
                                if msg.transfer_id != transfer_id {
                                    return Err(ErrorCode::InvalidFrame);
                                }
                                match msg.body {
                                    Some(File::HaveRanges(h)) => {
                                        let Some((ack_chunk, ack_len)) = pending_acks.pop_front() else {
                                            return Err(ErrorCode::InvalidFrame);
                                        };
                                        if h.persisted != [ChunkRange { start: ack_chunk, end_exclusive: ack_chunk + 1 }] {
                                            return Err(ErrorCode::InvalidFrame);
                                        }
                                        watchdog.record_progress(Instant::now());
                                        if done_tx.send((lane, ack_chunk, Ok(ack_len as u64))).await.is_err() {
                                            return Err(ErrorCode::NotFound);
                                        }
                                    }
                                    Some(File::FileCredit(limit)) => {
                                        let prev_h = credit.high_water;
                                        let _ = credit.apply_peer_credit(limit)?;
                                        if limit > prev_h {
                                            watchdog.record_progress(Instant::now());
                                        }
                                    }
                                    Some(File::Cancel(code)) => {
                                        if let Some(flag) = &remote_cancel_flag {
                                            flag.store(true, std::sync::atomic::Ordering::Release);
                                        }
                                        return Err(ErrorCode::try_from(code).unwrap_or(ErrorCode::InvalidFrame));
                                    }
                                    _ => return Err(ErrorCode::InvalidFrame),
                                }
                                continue;
                            }
                        }
                    }
                }
            }
        } else {
            tx.flush().await.map_err(|_| ErrorCode::NotFound)?;
            watchdog.set_task_paused(*paused_rx.borrow_and_update(), Instant::now());
            let deadline = watchdog.next_deadline();
            tokio::select! {
                biased;
                _ = cancel_rx.changed() => {
                    if *cancel_rx.borrow_and_update() {
                        let _ = tx.shutdown().await;
                        return Err(ErrorCode::Unspecified);
                    }
                    continue;
                }
                changed = paused_rx.changed() => {
                    if changed.is_err() {
                        return Err(ErrorCode::NotFound);
                    }
                    watchdog.set_task_paused(*paused_rx.borrow_and_update(), Instant::now());
                    continue;
                }
                _ = sleep_until_opt(deadline) => {
                    if watchdog.is_expired(Instant::now()) {
                        return Err(ErrorCode::Expired);
                    }
                    continue;
                }
                frame = receive_frame(&mut rx, &mut lane_pending) => {
                    let msg = frame?.ok_or(ErrorCode::NotFound)?;
                    if msg.transfer_id != transfer_id {
                        return Err(ErrorCode::InvalidFrame);
                    }
                    match msg.body {
                        Some(File::HaveRanges(h)) => {
                            let Some((ack_chunk, ack_len)) = pending_acks.pop_front() else {
                                return Err(ErrorCode::InvalidFrame);
                            };
                            if h.persisted != [ChunkRange { start: ack_chunk, end_exclusive: ack_chunk + 1 }] {
                                return Err(ErrorCode::InvalidFrame);
                            }
                            watchdog.record_progress(Instant::now());
                            if done_tx.send((lane, ack_chunk, Ok(ack_len as u64))).await.is_err() {
                                return Err(ErrorCode::NotFound);
                            }
                        }
                        Some(File::FileCredit(limit)) => {
                            let prev_h = credit.high_water;
                            let _ = credit.apply_peer_credit(limit)?;
                            if limit > prev_h {
                                watchdog.record_progress(Instant::now());
                            }
                        }
                        Some(File::Cancel(code)) => {
                            if let Some(flag) = &remote_cancel_flag {
                                flag.store(true, std::sync::atomic::Ordering::Release);
                            }
                            return Err(ErrorCode::try_from(code).unwrap_or(ErrorCode::InvalidFrame));
                        }
                        _ => return Err(ErrorCode::InvalidFrame),
                    }
                    continue;
                }
            }
        };
        let Some(next_chunk) = next_chunk else {
            continue;
        };

        authorize()?;
        let cur_len = source_file
            .metadata()
            .map_err(|_| ErrorCode::InvalidFrame)?
            .len();
        if cur_len != expected_size {
            let _ = done_tx
                .send((lane, next_chunk, Err(ErrorCode::InvalidFrame)))
                .await;
            return Err(ErrorCode::InvalidFrame);
        }

        let clen = chunk_len(expected_size, next_chunk).ok_or(ErrorCode::InvalidFrame)?;
        let start = next_chunk * u64::from(CHUNK_SIZE);
        read_source_chunk_at(&source_file, start, &mut chunk_buf[..clen])?;
        let digest: [u8; 32] = Sha256::digest(&chunk_buf[..clen]).into();
        if chunk_hashes.get(next_chunk as usize) != Some(&digest) {
            let _ = done_tx
                .send((lane, next_chunk, Err(ErrorCode::InvalidFrame)))
                .await;
            return Err(ErrorCode::InvalidFrame);
        }

        let manifest = FileMessage {
            transfer_id,
            body: Some(File::ManifestPage(ManifestPage {
                first_chunk: next_chunk,
                hashes: Bytes::copy_from_slice(&digest),
            })),
        };
        write_file_frame_no_flush(&mut tx, &manifest).await?;

        let mut offset = 0usize;
        let mut required_high_water = lane_sent;
        while offset < clen {
            let blen = (clen - offset).min(BLOCK_SIZE as usize);
            required_high_water = required_high_water
                .checked_add(blen as u64)
                .ok_or(ErrorCode::InvalidLength)?;

            // Flush queued frames before waiting for cumulative peer credit (and drain any in-flight acks).
            if credit.paused
                || credit.high_water < required_high_water
                || *paused_rx.borrow_and_update()
            {
                tx.flush().await.map_err(|_| ErrorCode::NotFound)?;
            }
            while credit.paused
                || credit.high_water < required_high_water
                || *paused_rx.borrow_and_update()
            {
                authorize()?;
                watchdog.set_task_paused(*paused_rx.borrow_and_update(), Instant::now());
                let deadline = watchdog.next_deadline();
                tokio::select! {
                    biased;
                    _ = cancel_rx.changed() => {
                        if *cancel_rx.borrow_and_update() {
                            let _ = tx.shutdown().await;
                            return Err(ErrorCode::Unspecified);
                        }
                    }
                    changed = paused_rx.changed() => {
                        if changed.is_err() {
                            return Err(ErrorCode::NotFound);
                        }
                        watchdog.set_task_paused(*paused_rx.borrow_and_update(), Instant::now());
                    }
                    _ = sleep_until_opt(deadline) => {
                        if watchdog.is_expired(Instant::now()) {
                            return Err(ErrorCode::Expired);
                        }
                    }
                    frame = receive_frame(&mut rx, &mut lane_pending) => {
                        let msg = frame?.ok_or(ErrorCode::NotFound)?;
                        if msg.transfer_id != transfer_id {
                            return Err(ErrorCode::InvalidFrame);
                        }
                        match msg.body {
                            Some(File::HaveRanges(h)) => {
                                let Some((ack_chunk, ack_len)) = pending_acks.pop_front() else {
                                    return Err(ErrorCode::InvalidFrame);
                                };
                                if h.persisted != [ChunkRange { start: ack_chunk, end_exclusive: ack_chunk + 1 }] {
                                    return Err(ErrorCode::InvalidFrame);
                                }
                                watchdog.record_progress(Instant::now());
                                if done_tx.send((lane, ack_chunk, Ok(ack_len as u64))).await.is_err() {
                                    return Err(ErrorCode::NotFound);
                                }
                            }
                            Some(File::FileCredit(limit)) => {
                                let prev_h = credit.high_water;
                                let _ = credit.apply_peer_credit(limit)?;
                                // Only a strict credit increase resets the idle watchdog.
                                if limit > prev_h {
                                    watchdog.record_progress(Instant::now());
                                }
                            }
                            Some(File::Cancel(code)) => {
                                if let Some(flag) = &remote_cancel_flag {
                                    flag.store(true, std::sync::atomic::Ordering::Release);
                                }
                                return Err(ErrorCode::try_from(code).unwrap_or(ErrorCode::InvalidFrame));
                            }
                            _ => return Err(ErrorCode::InvalidFrame),
                        }
                    }
                }
            }

            authorize()?;
            let block = FileMessage {
                transfer_id,
                body: Some(File::Block(Block {
                    chunk: next_chunk,
                    offset: offset as u32,
                    data: Bytes::copy_from_slice(&chunk_buf[offset..offset + blen]),
                })),
            };
            write_file_frame_no_flush(&mut tx, &block).await?;
            lane_sent = required_high_water;
            offset += blen;
            watchdog.record_progress(Instant::now());
            if let Some(limit_ref) = &rate_limit_bytes_per_sec {
                let total_limit = limit_ref.load(std::sync::atomic::Ordering::Relaxed);
                if total_limit > 0 {
                    let per_lane = (total_limit / u64::from(agreed_lanes.max(1))).max(1);
                    let delay_ns = (blen as u128)
                        .saturating_mul(1_000_000_000)
                        .checked_div(u128::from(per_lane))
                        .unwrap_or(0)
                        .min(5_000_000_000) as u64;
                    if delay_ns > 0 {
                        tokio::select! {
                            biased;
                            _ = cancel_rx.changed() => {
                                if *cancel_rx.borrow_and_update() {
                                    let _ = tx.shutdown().await;
                                    return Err(ErrorCode::Unspecified);
                                }
                            }
                            _ = tokio::time::sleep(Duration::from_nanos(delay_ns)) => {}
                        }
                    }
                }
            }
        }

        pending_acks.push_back((next_chunk, clen));
    }

    tx.shutdown().await.map_err(|_| ErrorCode::NotFound)?;
    Ok(())
}

pub struct MultistreamSender {
    budget: Arc<DeviceTransferBudget>,
    config: MultistreamConfig,
    progress_bytes: Option<Arc<std::sync::atomic::AtomicU64>>,
    expected_source_identity: Option<crate::storage::FileIdentity>,
    precomputed_chunk_hashes: Option<Vec<[u8; 32]>>,
    rate_limit_bytes_per_sec: Option<Arc<std::sync::atomic::AtomicU64>>,
    remote_pause_hook: Option<Arc<dyn Fn(bool) + Send + Sync>>,
    remote_cancel_flag: Option<Arc<std::sync::atomic::AtomicBool>>,
}

impl MultistreamSender {
    pub fn new(budget: Arc<DeviceTransferBudget>, config: MultistreamConfig) -> Self {
        Self {
            budget,
            config,
            progress_bytes: None,
            expected_source_identity: None,
            precomputed_chunk_hashes: None,
            rate_limit_bytes_per_sec: None,
            remote_pause_hook: None,
            remote_cancel_flag: None,
        }
    }

    pub fn with_progress_counter(mut self, counter: Arc<std::sync::atomic::AtomicU64>) -> Self {
        self.progress_bytes = Some(counter);
        self
    }

    pub fn with_expected_source_identity(mut self, identity: crate::storage::FileIdentity) -> Self {
        self.expected_source_identity = Some(identity);
        self
    }

    pub fn with_precomputed_chunk_hashes(mut self, hashes: Vec<[u8; 32]>) -> Self {
        self.precomputed_chunk_hashes = Some(hashes);
        self
    }

    pub fn with_rate_limit(mut self, max_bytes_per_sec: Arc<std::sync::atomic::AtomicU64>) -> Self {
        self.rate_limit_bytes_per_sec = Some(max_bytes_per_sec);
        self
    }

    pub fn with_remote_pause_hook(mut self, hook: Arc<dyn Fn(bool) + Send + Sync>) -> Self {
        self.remote_pause_hook = Some(hook);
        self
    }

    pub fn with_remote_cancel_flag(mut self, flag: Arc<std::sync::atomic::AtomicBool>) -> Self {
        self.remote_cancel_flag = Some(flag);
        self
    }

    pub async fn send_attempt<T: MultistreamTransport>(
        &self,
        transport: &T,
        source: MultistreamSource,
        authorize: impl Fn() -> Result<(), ErrorCode> + Send + Sync + 'static,
        mut ctrl_rx: Option<mpsc::Receiver<ControlSignal>>,
    ) -> Result<ResumeStats, ErrorCode> {
        transport.require_v2()?;
        let transfer_id = source.task_key.transfer_id;
        validate_offer(transfer_id, &source.offer)?;
        source.lane_pref.validate()?;
        if source.attempt == 0 {
            return Err(ErrorCode::InvalidFrame);
        }
        let authorize: Arc<dyn Fn() -> Result<(), ErrorCode> + Send + Sync> = Arc::new(authorize);
        authorize()?;

        let _task_slot = self.budget.try_admit_task(source.task_key)?;
        let total_chunk_count = total_chunks(source.offer.size);
        let needed_streams =
            usize::from(source.lane_pref.requested).min(total_chunk_count as usize);
        let mut stream_guard = self.budget.try_reserve_streams(needed_streams)?;

        let (source_id, hashes, _hash_guard) = prehash_source(
            &source.source_path,
            source.offer.size,
            &source.offer.sha256,
            self.expected_source_identity,
            self.precomputed_chunk_hashes.clone(),
            &self.budget,
            &*authorize,
        )
        .await?;
        let source_file = Arc::new(open_verified_source_file(
            &source.source_path,
            source_id,
            source.offer.size,
        )?);
        let chunk_hashes = Arc::new(hashes);

        let (mut coord_rx, mut coord_tx) =
            transport.open_stream_with_priority(100).await?.into_inner();
        let coord_hdr = CoordStreamHeader {
            transfer_id,
            attempt: source.attempt,
            requested_lanes: source.lane_pref.requested,
        }
        .encode()?;
        coord_tx
            .write_all(&coord_hdr)
            .await
            .map_err(|_| ErrorCode::NotFound)?;
        write_coord_frame(
            &mut coord_tx,
            &CoordFrame::V1(FileMessage {
                transfer_id,
                body: Some(File::Offer(source.offer.clone())),
            }),
        )
        .await?;

        let mut coord_pending = BytesMut::new();
        let mut reply_byte = [0u8; 1];
        coord_rx
            .read_exact(&mut reply_byte)
            .await
            .map_err(|_| ErrorCode::InvalidLength)?;
        let reply = CoordLaneReply::decode_reply(reply_byte[0], source.lane_pref.requested)?;
        let agreed_lanes = match reply {
            CoordLaneReply::Zero => {
                let frame = read_coord_frame(&mut coord_rx, &mut coord_pending, false)
                    .await?
                    .ok_or(ErrorCode::InvalidFrame)?;
                if frame.transfer_id() != transfer_id {
                    return Err(ErrorCode::InvalidFrame);
                }
                return match frame {
                    CoordFrame::V1(FileMessage {
                        body: Some(File::Complete(())),
                        ..
                    }) if source.allow_receipt_shortcut => {
                        authorize()?;
                        Ok(ResumeStats::default())
                    }
                    CoordFrame::V1(FileMessage {
                        body: Some(File::Cancel(code)),
                        ..
                    }) => {
                        if let Some(flag) = &self.remote_cancel_flag {
                            flag.store(true, std::sync::atomic::Ordering::Release);
                        }
                        Err(ErrorCode::try_from(code).unwrap_or(ErrorCode::InvalidFrame))
                    }
                    _ => Err(ErrorCode::InvalidFrame),
                };
            }
            CoordLaneReply::Agreed(n) => {
                if source.lane_pref.require_exact && n != source.lane_pref.requested {
                    let _ = write_coord_frame(
                        &mut coord_tx,
                        &CoordFrame::V1(FileMessage {
                            transfer_id,
                            body: Some(File::Cancel(ErrorCode::Busy as i32)),
                        }),
                    )
                    .await;
                    let _ = coord_tx.shutdown().await;
                    return Err(ErrorCode::Busy);
                }
                let frame = read_coord_frame(&mut coord_rx, &mut coord_pending, false)
                    .await?
                    .ok_or(ErrorCode::InvalidFrame)?;
                if frame
                    != CoordFrame::V1(FileMessage {
                        transfer_id,
                        body: Some(File::Accept(())),
                    })
                {
                    return Err(ErrorCode::InvalidFrame);
                }
                n
            }
        };

        let effective_streams = usize::from(agreed_lanes).min(total_chunk_count as usize);
        if needed_streams > effective_streams {
            stream_guard.release_excess(needed_streams - effective_streams);
        }

        let mut pause_state = AttemptPauseState::default();
        let (paused_tx, paused_rx) = watch::channel(false);
        let (cancel_tx, cancel_rx) = watch::channel(false);
        let mut watchdog = ProgressWatchdog::new(
            self.config.idle_timeout,
            self.config.hard_deadline,
            Instant::now(),
        );
        let mut progress_validator = ProgressFeedbackValidator::new(source.offer.size);
        let mut stats = ResumeStats::default();

        // Persistent pool of opened lane workers (opened lazily only when a missing chunk is assigned).
        let mut lane_senders: Vec<Option<mpsc::Sender<u64>>> =
            vec![None; usize::from(agreed_lanes)];
        let mut lane_acked: Vec<u64> = vec![0; usize::from(agreed_lanes)];
        let (done_tx, mut done_rx) = mpsc::channel::<(u8, u64, Result<u64, ErrorCode>)>(
            MAX_LANES as usize * MAX_LANE_PIPELINE_DEPTH * 2,
        );
        let mut workers = JoinSet::new();

        let result: Result<ResumeStats, ErrorCode> = async {
            let pages = total_pages(source.offer.size);
        for page_index in 0..pages {
            authorize()?;
            let first_chunk = page_index * CHUNKS_PER_PAGE;
            let count =
                page_chunk_count(source.offer.size, page_index).ok_or(ErrorCode::InvalidFrame)?;
            let mut hashes_bytes = Vec::with_capacity(usize::from(count) * 32);
            for i in 0..usize::from(count) {
                hashes_bytes.extend_from_slice(&chunk_hashes[(first_chunk + i as u64) as usize]);
            }
            write_coord_frame(
                &mut coord_tx,
                &CoordFrame::V1(FileMessage {
                    transfer_id,
                    body: Some(File::ManifestPage(ManifestPage {
                        first_chunk,
                        hashes: Bytes::from(hashes_bytes),
                    })),
                }),
            )
            .await?;

            // Wait for the single HaveRanges for this page while honoring pause/resume/cancel & verify progress.
            let ranges = loop {
                let deadline = watchdog.next_deadline();
                tokio::select! {
                    biased;
                    sig = recv_ctrl(&mut ctrl_rx) => match sig {
                        Some(ControlSignal::Pause) => {
                            pause_state.apply_local_pause(true)?;
                            let _ = paused_tx.send(pause_state.is_paused());
                            watchdog.set_task_paused(pause_state.is_paused(), Instant::now());
                            write_coord_frame(&mut coord_tx, &CoordFrame::V2 {
                                transfer_id,
                                record: CoordV2Record::pause(),
                            }).await?;
                        }
                        Some(ControlSignal::Resume) => {
                            pause_state.apply_local_resume();
                            let _ = paused_tx.send(pause_state.is_paused());
                            watchdog.set_task_paused(pause_state.is_paused(), Instant::now());
                            write_coord_frame(&mut coord_tx, &CoordFrame::V2 {
                                transfer_id,
                                record: CoordV2Record::resume(),
                            }).await?;
                        }
                        Some(ControlSignal::Cancel) => {
                            let _ = cancel_tx.send(true);
                            let _ = write_coord_frame(&mut coord_tx, &CoordFrame::V1(FileMessage {
                                transfer_id,
                                body: Some(File::Cancel(ErrorCode::Unspecified as i32)),
                            })).await;
                            let _ = coord_tx.shutdown().await;
                            return Err(ErrorCode::Unspecified);
                        }
                        None => {}
                    },
                    _ = sleep_until_opt(deadline) => {
                        if watchdog.is_expired(Instant::now()) {
                            return Err(ErrorCode::Expired);
                        }
                    }
                    joined = workers.join_next(), if !workers.is_empty() => {
                        if let Some(res) = joined {
                            let worker_err = match res {
                                Ok(Ok(())) => ErrorCode::NotFound,
                                Ok(Err(e)) => e,
                                Err(_) => ErrorCode::Unspecified,
                            };
                            return Err(worker_err);
                        }
                    }
                    frame = read_coord_frame(&mut coord_rx, &mut coord_pending, true) => {
                        let frame = frame?.ok_or(ErrorCode::NotFound)?;
                        if frame.transfer_id() != transfer_id {
                            return Err(ErrorCode::InvalidFrame);
                        }
                        match frame {
                            CoordFrame::V1(FileMessage { body: Some(File::HaveRanges(h)), .. }) => {
                                watchdog.record_progress(Instant::now());
                                break h.persisted;
                            }
                            CoordFrame::V1(FileMessage { body: Some(File::Cancel(code)), .. }) => {
                                if let Some(flag) = &self.remote_cancel_flag {
                                    flag.store(true, std::sync::atomic::Ordering::Release);
                                }
                                return Err(ErrorCode::try_from(code).unwrap_or(ErrorCode::InvalidFrame));
                            }
                            CoordFrame::V2 { record, .. } => match record.validate()? {
                                CoordV2Action::Pause => {
                                    pause_state.apply_remote_pause();
                                    let _ = paused_tx.send(pause_state.is_paused());
                                    if let Some(h) = &self.remote_pause_hook {
                                        h(pause_state.is_paused());
                                    }
                                    watchdog.set_remote_paused(true, pause_state.is_paused(), Instant::now());
                                }
                                CoordV2Action::Resume => {
                                    pause_state.apply_remote_resume();
                                    let _ = paused_tx.send(pause_state.is_paused());
                                    if let Some(h) = &self.remote_pause_hook {
                                        h(pause_state.is_paused());
                                    }
                                    watchdog.set_remote_paused(false, pause_state.is_paused(), Instant::now());
                                }
                                action @ CoordV2Action::VerifyExistingProgress => {
                                    progress_validator.validate(action, record.value, false)?;
                                    watchdog.record_progress(Instant::now());
                                }
                                CoordV2Action::FinalVerifyProgress => {
                                    return Err(ErrorCode::InvalidFrame);
                                }
                            },
                            _ => return Err(ErrorCode::InvalidFrame),
                        }
                    }
                }
            };

            let map =
                MissingChunkMap::from_have_ranges(page_index, count, &ranges, agreed_lanes)?;
            let missing_chunks = map.missing_chunks();
            for i in 0..usize::from(count) {
                let c = first_chunk + i as u64;
                if missing_chunks.binary_search(&c).is_err() {
                    stats.reused = stats
                        .reused
                        .saturating_add(chunk_len(source.offer.size, c).unwrap_or(0) as u64);
                }
            }
            if let Some(counter) = &self.progress_bytes {
                counter.store(
                    stats.reused.saturating_add(stats.transferred),
                    std::sync::atomic::Ordering::Relaxed,
                );
            }

            if missing_chunks.is_empty() {
                continue;
            }

            let mut next_missing = 0usize;
            let mut lane_in_flight: Vec<VecDeque<u64>> =
                vec![VecDeque::with_capacity(MAX_LANE_PIPELINE_DEPTH); usize::from(agreed_lanes)];
            let mut in_flight = 0usize;
            let allow_pipeline = self.config.commit_policy == CommitPolicy::BatchedCheckpoint;
            // Seed ready lanes in ascending lane order (1 chunk first so small files stripe cleanly).
            for (lane, slot) in lane_senders
                .iter_mut()
                .enumerate()
                .take(usize::from(agreed_lanes))
            {
                if next_missing >= missing_chunks.len() {
                    break;
                }
                let chunk = missing_chunks[next_missing];
                next_missing += 1;
                if slot.is_none() {
                    let (rx, tx) = transport.open_stream_with_priority(0).await?.into_inner();
                    let (wtx, wrx) = mpsc::channel(MAX_LANE_PIPELINE_DEPTH);
                    let worker_file = source_file.clone();
                    let worker_hashes = chunk_hashes.clone();
                    let worker_budget = self.budget.clone();
                    let worker_done = done_tx.clone();
                    let worker_cancel = cancel_rx.clone();
                    let worker_auth = authorize.clone();
                    let worker_paused = paused_rx.clone();
                    let idle = self.config.idle_timeout;
                    let hard = self.config.hard_deadline;
                    let worker_rate = self.rate_limit_bytes_per_sec.clone();
                    let worker_remote_cancel = self.remote_cancel_flag.clone();
                    workers.spawn(async move {
                        send_lane_worker(
                            rx,
                            tx,
                            transfer_id,
                            source.attempt,
                            lane as u8,
                            worker_file,
                            source.offer.size,
                            worker_hashes,
                            worker_budget,
                            wrx,
                            worker_done,
                            worker_cancel,
                            worker_auth,
                            idle,
                            hard,
                            worker_paused,
                            worker_rate,
                            agreed_lanes,
                            worker_remote_cancel,
                        )
                        .await
                    });
                    *slot = Some(wtx);
                }
                if let Some(wtx) = slot.as_ref() {
                    wtx.send(chunk).await.map_err(|_| ErrorCode::NotFound)?;
                    lane_in_flight[lane].push_back(chunk);
                    in_flight += 1;
                }
            }
            // Top up already-proven active lanes when pipelining is enabled.
            if allow_pipeline {
                for lane in 0..usize::from(agreed_lanes) {
                    if lane_acked[lane] >= 1 {
                        while next_missing < missing_chunks.len()
                            && lane_in_flight[lane].len() < MAX_LANE_PIPELINE_DEPTH
                        {
                            let chunk = missing_chunks[next_missing];
                            if let Some(wtx) = &lane_senders[lane] {
                                wtx.send(chunk).await.map_err(|_| ErrorCode::NotFound)?;
                                lane_in_flight[lane].push_back(chunk);
                                next_missing += 1;
                                in_flight += 1;
                            } else {
                                break;
                            }
                        }
                    }
                }
            }

            while in_flight > 0 {
                let deadline = watchdog.next_deadline();
                tokio::select! {
                    biased;
                    sig = recv_ctrl(&mut ctrl_rx) => match sig {
                        Some(ControlSignal::Pause) => {
                            pause_state.apply_local_pause(true)?;
                            let _ = paused_tx.send(pause_state.is_paused());
                            watchdog.set_task_paused(pause_state.is_paused(), Instant::now());
                            write_coord_frame(&mut coord_tx, &CoordFrame::V2 {
                                transfer_id,
                                record: CoordV2Record::pause(),
                            }).await?;
                        }
                        Some(ControlSignal::Resume) => {
                            pause_state.apply_local_resume();
                            let _ = paused_tx.send(pause_state.is_paused());
                            watchdog.set_task_paused(pause_state.is_paused(), Instant::now());
                            write_coord_frame(&mut coord_tx, &CoordFrame::V2 {
                                transfer_id,
                                record: CoordV2Record::resume(),
                            }).await?;
                        }
                        Some(ControlSignal::Cancel) => {
                            let _ = cancel_tx.send(true);
                            let _ = write_coord_frame(&mut coord_tx, &CoordFrame::V1(FileMessage {
                                transfer_id,
                                body: Some(File::Cancel(ErrorCode::Unspecified as i32)),
                            })).await;
                            let _ = coord_tx.shutdown().await;
                            return Err(ErrorCode::Unspecified);
                        }
                        None => {}
                    },
                    done = done_rx.recv() => {
                        let Some((lane, chunk, res)) = done else {
                            return Err(ErrorCode::NotFound);
                        };
                        let bytes = match res {
                            Ok(b) => b,
                            Err(err) => {
                                return Err(err);
                            }
                        };
                        if lane_in_flight[usize::from(lane)].pop_front() != Some(chunk) {
                            return Err(ErrorCode::InvalidFrame);
                        }
                        lane_acked[usize::from(lane)] =
                            lane_acked[usize::from(lane)].saturating_add(1);
                        in_flight -= 1;
                        stats.transferred = stats.transferred.saturating_add(bytes);
                        if let Some(counter) = &self.progress_bytes {
                            counter.store(
                                stats.reused.saturating_add(stats.transferred),
                                std::sync::atomic::Ordering::Relaxed,
                            );
                        }
                        watchdog.record_progress(Instant::now());
                        let lane_idx = usize::from(lane);
                        let max_depth = if allow_pipeline && lane_acked[lane_idx] >= 1 {
                            MAX_LANE_PIPELINE_DEPTH
                        } else {
                            1
                        };
                        while next_missing < missing_chunks.len()
                            && lane_in_flight[lane_idx].len() < max_depth
                        {
                            let next_chunk = missing_chunks[next_missing];
                            if let Some(wtx) = &lane_senders[lane_idx] {
                                wtx.send(next_chunk).await.map_err(|_| ErrorCode::NotFound)?;
                                lane_in_flight[lane_idx].push_back(next_chunk);
                                next_missing += 1;
                                in_flight += 1;
                            } else {
                                break;
                            }
                        }
                    }
                    joined = workers.join_next(), if !workers.is_empty() => {
                        if let Some(res) = joined {
                            let worker_err = match res {
                                Ok(Ok(())) => ErrorCode::NotFound,
                                Ok(Err(e)) => e,
                                Err(_) => ErrorCode::Unspecified,
                            };
                            return Err(worker_err);
                        }
                    }
                    frame = read_coord_frame(&mut coord_rx, &mut coord_pending, true) => {
                        let frame = frame?.ok_or(ErrorCode::NotFound)?;
                        if frame.transfer_id() != transfer_id {
                            return Err(ErrorCode::InvalidFrame);
                        }
                        match frame {
                            CoordFrame::V1(FileMessage { body: Some(File::Cancel(code)), .. }) => {
                                if let Some(flag) = &self.remote_cancel_flag {
                                    flag.store(true, std::sync::atomic::Ordering::Release);
                                }
                                return Err(ErrorCode::try_from(code).unwrap_or(ErrorCode::InvalidFrame));
                            }
                            CoordFrame::V2 { record, .. } => match record.validate()? {
                                CoordV2Action::Pause => {
                                    pause_state.apply_remote_pause();
                                    let _ = paused_tx.send(pause_state.is_paused());
                                    if let Some(h) = &self.remote_pause_hook {
                                        h(pause_state.is_paused());
                                    }
                                    watchdog.set_remote_paused(true, pause_state.is_paused(), Instant::now());
                                }
                                CoordV2Action::Resume => {
                                    pause_state.apply_remote_resume();
                                    let _ = paused_tx.send(pause_state.is_paused());
                                    if let Some(h) = &self.remote_pause_hook {
                                        h(pause_state.is_paused());
                                    }
                                    watchdog.set_remote_paused(false, pause_state.is_paused(), Instant::now());
                                }
                                _ => return Err(ErrorCode::InvalidFrame),
                            },
                            _ => return Err(ErrorCode::InvalidFrame),
                        }
                    }
                    _ = sleep_until_opt(deadline) => {
                        if watchdog.is_expired(Instant::now()) {
                            return Err(ErrorCode::Expired);
                        }
                    }
                }
            }
        }

        // Wait if either peer is paused before committing.
        while pause_state.is_paused() {
            authorize()?;
            let deadline = watchdog.next_deadline();
            tokio::select! {
                biased;
                sig = recv_ctrl(&mut ctrl_rx) => match sig {
                    Some(ControlSignal::Resume) => {
                        pause_state.apply_local_resume();
                        let _ = paused_tx.send(pause_state.is_paused());
                        watchdog.set_task_paused(pause_state.is_paused(), Instant::now());
                        write_coord_frame(&mut coord_tx, &CoordFrame::V2 {
                            transfer_id,
                            record: CoordV2Record::resume(),
                        }).await?;
                    }
                    Some(ControlSignal::Cancel) => {
                        let _ = write_coord_frame(&mut coord_tx, &CoordFrame::V1(FileMessage {
                            transfer_id,
                            body: Some(File::Cancel(ErrorCode::Unspecified as i32)),
                        })).await;
                        let _ = coord_tx.shutdown().await;
                        return Err(ErrorCode::Unspecified);
                    }
                    _ => {}
                },
                _ = sleep_until_opt(deadline) => {
                    if watchdog.is_expired(Instant::now()) {
                        return Err(ErrorCode::Expired);
                    }
                }
                joined = workers.join_next(), if !workers.is_empty() => {
                    if let Some(res) = joined {
                        let worker_err = match res {
                            Ok(Ok(())) => ErrorCode::NotFound,
                            Ok(Err(e)) => e,
                            Err(_) => ErrorCode::Unspecified,
                        };
                        return Err(worker_err);
                    }
                }
                frame = read_coord_frame(&mut coord_rx, &mut coord_pending, true) => {
                    let frame = frame?.ok_or(ErrorCode::NotFound)?;
                    if frame.transfer_id() != transfer_id {
                        return Err(ErrorCode::InvalidFrame);
                    }
                    match frame {
                        CoordFrame::V2 { record, .. } => match record.validate()? {
                            CoordV2Action::Resume => {
                                pause_state.apply_remote_resume();
                                let _ = paused_tx.send(pause_state.is_paused());
                                if let Some(h) = &self.remote_pause_hook {
                                    h(pause_state.is_paused());
                                }
                                watchdog.set_task_paused(pause_state.is_paused(), Instant::now());
                            }
                            CoordV2Action::Pause => {
                                pause_state.apply_remote_pause();
                                let _ = paused_tx.send(pause_state.is_paused());
                                if let Some(h) = &self.remote_pause_hook {
                                    h(pause_state.is_paused());
                                }
                                watchdog.set_task_paused(pause_state.is_paused(), Instant::now());
                            }
                            _ => return Err(ErrorCode::InvalidFrame),
                        },
                        CoordFrame::V1(FileMessage { body: Some(File::Cancel(code)), .. }) => {
                            if let Some(flag) = &self.remote_cancel_flag {
                                flag.store(true, std::sync::atomic::Ordering::Release);
                            }
                            return Err(ErrorCode::try_from(code).unwrap_or(ErrorCode::InvalidFrame));
                        }
                        _ => return Err(ErrorCode::InvalidFrame),
                    }
                }
            }
        }

        // Re-verify source identity, length, and live ACL before closing data lanes and committing.
        authorize()?;
        open_verified_source_file(&source.source_path, source_id, source.offer.size)?;

        pause_state.mark_sender_committed();
        lane_senders.clear();
        while let Some(joined) = workers.join_next().await {
            joined.map_err(|_| ErrorCode::Unspecified)??;
        }
        coord_tx.shutdown().await.map_err(|_| ErrorCode::NotFound)?;

        // Wait for Complete (accepting strictly monotonic FinalVerifyProgress only after FIN).
        let mut watchdog = ProgressWatchdog::new(
            self.config.idle_timeout,
            self.config.hard_deadline,
            Instant::now(),
        );
        loop {
            let deadline = watchdog.next_deadline();
            tokio::select! {
                biased;
                sig = recv_ctrl(&mut ctrl_rx) => match sig {
                    Some(ControlSignal::Pause) => {
                        // Commit already sent; local pause is no longer accepted.
                        let _ = pause_state.apply_local_pause(true);
                    }
                    Some(ControlSignal::Cancel) => return Err(ErrorCode::Unspecified),
                    _ => {}
                },
                _ = sleep_until_opt(deadline) => {
                    if watchdog.is_expired(Instant::now()) {
                        return Err(ErrorCode::Expired);
                    }
                }
                frame = read_coord_frame(&mut coord_rx, &mut coord_pending, true) => {
                    let frame = frame?.ok_or(ErrorCode::NotFound)?;
                    if frame.transfer_id() != transfer_id {
                        return Err(ErrorCode::InvalidFrame);
                    }
                    match frame {
                        CoordFrame::V1(FileMessage { body: Some(File::Complete(())), .. }) => {
                            authorize()?;
                            return Ok(stats);
                        }
                        CoordFrame::V1(FileMessage { body: Some(File::Cancel(code)), .. }) => {
                            if let Some(flag) = &self.remote_cancel_flag {
                                flag.store(true, std::sync::atomic::Ordering::Release);
                            }
                            return Err(ErrorCode::try_from(code).unwrap_or(ErrorCode::InvalidFrame));
                        }
                        CoordFrame::V2 { record, .. } => match record.validate()? {
                            action @ CoordV2Action::FinalVerifyProgress => {
                                progress_validator.validate(action, record.value, true)?;
                                watchdog.record_progress(Instant::now());
                            }
                            CoordV2Action::Pause => {
                                pause_state.apply_remote_pause();
                                if let Some(h) = &self.remote_pause_hook {
                                    h(pause_state.is_paused());
                                }
                                watchdog.set_remote_paused(true, pause_state.is_paused(), Instant::now());
                            }
                            CoordV2Action::Resume => {
                                pause_state.apply_remote_resume();
                                if let Some(h) = &self.remote_pause_hook {
                                    h(pause_state.is_paused());
                                }
                                watchdog.set_remote_paused(false, pause_state.is_paused(), Instant::now());
                            }
                            CoordV2Action::VerifyExistingProgress => {
                                return Err(ErrorCode::InvalidFrame);
                            }
                        },
                        _ => return Err(ErrorCode::InvalidFrame),
                    }
                }
            }
        }
        }
        .await;
        if result.is_err() {
            let _ = cancel_tx.send(true);
        }
        drop(lane_senders);
        while workers.join_next().await.is_some() {}
        result
    }
}

async fn recv_ctrl(ctrl_rx: &mut Option<mpsc::Receiver<ControlSignal>>) -> Option<ControlSignal> {
    match ctrl_rx.as_mut() {
        Some(rx) => match rx.recv().await {
            Some(sig) => Some(sig),
            None => {
                *ctrl_rx = None;
                std::future::pending().await
            }
        },
        None => std::future::pending().await,
    }
}

async fn recv_ctrl_or_closed(
    ctrl_rx: &mut Option<mpsc::Receiver<ControlSignal>>,
) -> Option<ControlSignal> {
    match ctrl_rx.as_mut() {
        Some(rx) => rx.recv().await,
        None => None,
    }
}

struct SharedPageState {
    store: Option<ReceiverTaskStore>,
    bitmap: Option<PageBitmap>,
    staging_writer: Option<StagingWriter>,
    dirty_bytes: u64,
    dirty_chunks: usize,
    last_checkpoint: Instant,
    missing: std::collections::HashSet<u64>,
    in_flight_chunks: usize,
    page_done_notify: Arc<tokio::sync::Notify>,
    hashes: Vec<u8>,
    first_chunk: u64,
    transferred: u64,
    progress_bytes: Option<Arc<std::sync::atomic::AtomicU64>>,
    progress_base: u64,
}

async fn checkpoint_if_dirty(
    shared: &Arc<Mutex<SharedPageState>>,
    disk_gate: &Arc<tokio::sync::Mutex<()>>,
) -> Result<(), ErrorCode> {
    let _guard = disk_gate.lock().await;
    let (store, mut bmp_snapshot, snap_chunks, snap_bytes) = {
        let mut st = shared.lock().map_err(|_| ErrorCode::Busy)?;
        if st.dirty_chunks == 0 {
            return Ok(());
        }
        let bmp_snapshot = st.bitmap.as_ref().ok_or(ErrorCode::InvalidFrame)?.clone();
        let store = st.store.take().ok_or(ErrorCode::InvalidFrame)?;
        (store, bmp_snapshot, st.dirty_chunks, st.dirty_bytes)
    };
    let (store, bmp_snapshot, res) = tokio::task::spawn_blocking(move || {
        let mut store = store;
        let res = store.checkpoint_page(&mut bmp_snapshot);
        (store, bmp_snapshot, res)
    })
    .await
    .map_err(|_| ErrorCode::Unspecified)?;
    let mut st = shared.lock().map_err(|_| ErrorCode::Busy)?;
    st.store = Some(store);
    if let Some(bmp) = st.bitmap.as_mut() {
        bmp.commit_seq = bmp_snapshot.commit_seq;
    }
    res?;
    st.dirty_chunks = st.dirty_chunks.saturating_sub(snap_chunks);
    st.dirty_bytes = st.dirty_bytes.saturating_sub(snap_bytes);
    st.last_checkpoint = Instant::now();
    Ok(())
}

struct InFlightChunkGuard(Arc<Mutex<SharedPageState>>);

impl Drop for InFlightChunkGuard {
    fn drop(&mut self) {
        if let Ok(mut st) = self.0.lock() {
            st.in_flight_chunks = st.in_flight_chunks.saturating_sub(1);
            if st.missing.is_empty() && st.in_flight_chunks == 0 {
                st.page_done_notify.notify_waiters();
            }
        }
    }
}

async fn send_pre_accept_cancel(
    coord_tx: &mut (impl AsyncWrite + Unpin),
    transfer_id: u64,
    code: ErrorCode,
) {
    let _ = coord_tx.write_all(&[0]).await;
    let _ = write_coord_frame(
        coord_tx,
        &CoordFrame::V1(FileMessage {
            transfer_id,
            body: Some(File::Cancel(code as i32)),
        }),
    )
    .await;
    let _ = coord_tx.shutdown().await;
}

#[expect(clippy::too_many_arguments)]
async fn receive_lane_worker(
    mut rx: Box<dyn AsyncRead + Send + Unpin>,
    mut tx: Box<dyn AsyncWrite + Send + Unpin>,
    transfer_id: u64,
    scheduler_task_id: u64,
    attempt: u64,
    lane: u8,
    expected_size: u64,
    shared: Arc<Mutex<SharedPageState>>,
    budget: Arc<DeviceTransferBudget>,
    authorize: Arc<dyn Fn() -> Result<(), ErrorCode> + Send + Sync>,
    mut cancel_rx: watch::Receiver<bool>,
    mut paused_rx: watch::Receiver<bool>,
    progress_notify: Arc<tokio::sync::Notify>,
    disk_gate: Arc<tokio::sync::Mutex<()>>,
    lane_credit_override: Option<Arc<watch::Receiver<bool>>>,
    commit_policy: CommitPolicy,
) -> Result<(), ErrorCode> {
    let mut ledger = LaneCreditLedger::new(&budget)?;
    let mut lane_pending = BytesMut::new();
    let mut lane_completed = 0u64;
    let batched = commit_policy == CommitPolicy::BatchedCheckpoint;
    loop {
        let frame = tokio::select! {
            biased;
            _ = cancel_rx.changed() => {
                if *cancel_rx.borrow_and_update() {
                    let _ = tx.shutdown().await;
                    return Err(ErrorCode::Unspecified);
                }
                continue;
            }
            frame = receive_frame(&mut rx, &mut lane_pending) => frame?,
        };
        let Some(msg) = frame else {
            // Clean EOF on this data lane.
            let _ = tx.shutdown().await;
            return Ok(());
        };
        if msg.transfer_id != transfer_id {
            return Err(ErrorCode::InvalidFrame);
        }
        let Some(File::ManifestPage(page)) = msg.body else {
            return Err(ErrorCode::InvalidFrame);
        };
        if page.hashes.len() != 32 {
            return Err(ErrorCode::InvalidFrame);
        }
        let chunk = page.first_chunk;
        let expected_hash: [u8; 32] = page
            .hashes
            .as_ref()
            .try_into()
            .map_err(|_| ErrorCode::InvalidFrame)?;
        let _in_flight_guard = {
            let mut st = shared.lock().map_err(|_| ErrorCode::Busy)?;
            if !st.missing.remove(&chunk) {
                return Err(ErrorCode::InvalidFrame);
            }
            let local_idx = chunk
                .checked_sub(st.first_chunk)
                .and_then(|v| usize::try_from(v).ok())
                .ok_or(ErrorCode::InvalidFrame)?;
            let expected_slice = &st.hashes[local_idx * 32..(local_idx + 1) * 32];
            if expected_slice != expected_hash {
                return Err(ErrorCode::InvalidFrame);
            }
            st.in_flight_chunks += 1;
            // Keep unused borrow warning clean on attempt.
            let _ = attempt;
            InFlightChunkGuard(shared.clone())
        };
        authorize()?;

        // Wait if task-level pause is active before issuing credit for this chunk.
        while *paused_rx.borrow_and_update() {
            tokio::select! {
                biased;
                _ = cancel_rx.changed() => {
                    if *cancel_rx.borrow_and_update() {
                        let _ = tx.shutdown().await;
                        return Err(ErrorCode::Unspecified);
                    }
                }
                changed = paused_rx.changed() => {
                    if changed.is_err() {
                        return Err(ErrorCode::NotFound);
                    }
                }
            }
        }

        // Support deterministic lane stall via external hold channel if configured.
        if let Some(hold) = &lane_credit_override
            && *hold.borrow()
        {
            write_file_frame(
                &mut tx,
                &FileMessage {
                    transfer_id,
                    body: Some(File::FileCredit(0)),
                },
            )
            .await?;
            ledger.pause_lane();
            let mut hold_rx = hold.as_ref().clone();
            while *hold_rx.borrow() {
                tokio::select! {
                    biased;
                    _ = cancel_rx.changed() => {
                        if *cancel_rx.borrow() {
                            let _ = tx.shutdown().await;
                            return Err(ErrorCode::Unspecified);
                        }
                    }
                    changed = hold_rx.changed() => {
                        if changed.is_err() {
                            break;
                        }
                    }
                }
            }
            if ledger.high_water() > 0 {
                let h = ledger.resume_lane(ledger.high_water())?;
                write_file_frame(
                    &mut tx,
                    &FileMessage {
                        transfer_id,
                        body: Some(File::FileCredit(h)),
                    },
                )
                .await?;
            }
        }

        let clen = chunk_len(expected_size, chunk).ok_or(ErrorCode::InvalidFrame)?;
        let mut written_offset = 0usize;
        let mut chunk_data = Vec::with_capacity(clen);
        let mut blocks_meta: Vec<(u32, usize)> = Vec::new();

        // Pipeline full chunk credit (plus bounded lookahead on proven batched lanes).
        while written_offset < clen {
            while *paused_rx.borrow_and_update() {
                tokio::select! {
                    biased;
                    _ = cancel_rx.changed() => {
                        if *cancel_rx.borrow_and_update() {
                            let _ = tx.shutdown().await;
                            return Err(ErrorCode::Unspecified);
                        }
                    }
                    changed = paused_rx.changed() => {
                        if changed.is_err() {
                            return Err(ErrorCode::NotFound);
                        }
                    }
                }
            }
            // Request chunk credit through the device-wide two-level fair round-robin scheduler.
            let mut avail = ledger.high_water().saturating_sub(ledger.received()) as usize;
            if avail == 0 {
                let need = (clen - written_offset) as u64;
                let lookahead = if batched
                    && lane_completed >= 1
                    && lane_credit_override.is_none()
                    && written_offset == 0
                {
                    (3 * u64::from(CHUNK_SIZE)).min(expected_size)
                } else {
                    0
                };
                let mut ticket = budget.register_fair_waiter(
                    scheduler_task_id,
                    lane,
                    need.saturating_add(lookahead),
                )?;
                let ticket_notify = ticket.notify_handle();
                loop {
                    let credited = ticket.claim_into(&mut ledger)?;
                    if credited > 0 {
                        drop(ticket);
                        break;
                    }
                    // Register waiter BEFORE checking paused/cancel so no grant notification is lost.
                    let notified = ticket_notify.notified();
                    tokio::pin!(notified);
                    notified.as_mut().enable();
                    let recheck = ticket.claim_into(&mut ledger)?;
                    if recheck > 0 {
                        drop(ticket);
                        break;
                    }
                    let should_abort = tokio::select! {
                        biased;
                        _ = cancel_rx.changed() => {
                            if *cancel_rx.borrow_and_update() {
                                Some(true)
                            } else {
                                None
                            }
                        }
                        changed = paused_rx.changed() => {
                            if changed.is_err() {
                                return Err(ErrorCode::NotFound);
                            }
                            if *paused_rx.borrow_and_update() {
                                Some(false)
                            } else {
                                None
                            }
                        }
                        _ = &mut notified => None,
                    };
                    match should_abort {
                        Some(true) => {
                            drop(ticket);
                            let _ = tx.shutdown().await;
                            return Err(ErrorCode::Unspecified);
                        }
                        Some(false) => {
                            // Drop ticket so paused lane releases queued demand/unclaimed credit.
                            drop(ticket);
                            break;
                        }
                        None => {}
                    }
                }
                avail = ledger.high_water().saturating_sub(ledger.received()) as usize;
                if avail == 0 {
                    continue;
                }
                authorize()?;
                write_file_frame(
                    &mut tx,
                    &FileMessage {
                        transfer_id,
                        body: Some(File::FileCredit(ledger.high_water())),
                    },
                )
                .await?;
            }

            let step_end = (written_offset + avail).min(clen);
            while written_offset < step_end {
                let expected_blen = block_len(expected_size, chunk, written_offset as u32)
                    .ok_or(ErrorCode::InvalidFrame)?;
                let msg = tokio::select! {
                    biased;
                    _ = cancel_rx.changed() => {
                        if *cancel_rx.borrow_and_update() {
                            let _ = tx.shutdown().await;
                            return Err(ErrorCode::Unspecified);
                        }
                        continue;
                    }
                    frame = receive_frame(&mut rx, &mut lane_pending) => frame?.ok_or(ErrorCode::InvalidFrame)?,
                };
                if msg.transfer_id != transfer_id {
                    return Err(ErrorCode::InvalidFrame);
                }
                let Some(File::Block(b)) = msg.body else {
                    return Err(ErrorCode::InvalidFrame);
                };
                if b.chunk != chunk
                    || b.offset as usize != written_offset
                    || b.data.len() != expected_blen
                {
                    return Err(ErrorCode::InvalidFrame);
                }
                ledger.on_block_received(b.data.len() as u64)?;
                chunk_data.extend_from_slice(&b.data);
                blocks_meta.push((b.offset, b.data.len()));
                written_offset += expected_blen;
                progress_notify.notify_waiters();
            }
        }

        // Write & verify chunk off the async runtime thread.
        authorize()?;
        let committed_len = if batched {
            let writer = {
                let st = shared.lock().map_err(|_| ErrorCode::Busy)?;
                st.staging_writer.clone().ok_or(ErrorCode::InvalidFrame)?
            };
            let n = tokio::task::spawn_blocking(move || {
                write_chunk_positional(&writer, expected_size, chunk, &expected_hash, &chunk_data)
            })
            .await
            .map_err(|_| ErrorCode::Unspecified)??;
            let need_cp = {
                let mut st = shared.lock().map_err(|_| ErrorCode::Busy)?;
                let local_idx = chunk
                    .checked_sub(st.first_chunk)
                    .and_then(|v| usize::try_from(v).ok())
                    .ok_or(ErrorCode::InvalidFrame)?;
                if let Some(bmp) = st.bitmap.as_mut() {
                    bmp.set(local_idx, true)?;
                }
                st.dirty_bytes = st.dirty_bytes.saturating_add(n as u64);
                st.dirty_chunks = st.dirty_chunks.saturating_add(1);
                st.transferred = st.transferred.saturating_add(n as u64);
                if let Some(counter) = &st.progress_bytes {
                    counter.store(
                        st.progress_base.saturating_add(st.transferred),
                        std::sync::atomic::Ordering::Relaxed,
                    );
                }
                st.dirty_bytes >= BATCH_CHECKPOINT_BYTES
            };
            if need_cp {
                checkpoint_if_dirty(&shared, &disk_gate).await?;
            }
            n
        } else {
            let _disk_guard = disk_gate.lock().await;
            let (store, bitmap) = {
                let mut st = shared.lock().map_err(|_| ErrorCode::Busy)?;
                let store = st.store.take().ok_or(ErrorCode::InvalidFrame)?;
                let bitmap = st.bitmap.take().ok_or(ErrorCode::InvalidFrame)?;
                (store, bitmap)
            };
            let (store, bitmap, commit_res) = tokio::task::spawn_blocking(move || {
                let mut store = store;
                let mut bitmap = bitmap;
                let mut refs = Vec::with_capacity(blocks_meta.len());
                let mut pos = 0usize;
                for (off, len) in blocks_meta {
                    refs.push((off, &chunk_data[pos..pos + len]));
                    pos += len;
                }
                let res = store.write_and_commit_chunk(&mut bitmap, chunk, &expected_hash, &refs);
                (store, bitmap, res)
            })
            .await
            .map_err(|_| ErrorCode::Unspecified)?;
            let n = {
                let mut st = shared.lock().map_err(|_| ErrorCode::Busy)?;
                st.store = Some(store);
                st.bitmap = Some(bitmap);
                let n = commit_res?;
                st.transferred = st.transferred.saturating_add(n as u64);
                if let Some(counter) = &st.progress_bytes {
                    counter.store(
                        st.progress_base.saturating_add(st.transferred),
                        std::sync::atomic::Ordering::Relaxed,
                    );
                }
                n
            };
            drop(_disk_guard);
            n
        };
        ledger.on_bytes_persisted_and_freed(committed_len as u64)?;
        lane_completed = lane_completed.saturating_add(1);
        progress_notify.notify_waiters();

        write_file_frame(
            &mut tx,
            &FileMessage {
                transfer_id,
                body: Some(File::HaveRanges(HaveRanges {
                    persisted: vec![ChunkRange {
                        start: chunk,
                        end_exclusive: chunk + 1,
                    }],
                })),
            },
        )
        .await?;
        drop(_in_flight_guard);
    }
}

pub struct MultistreamReceiver {
    budget: Arc<DeviceTransferBudget>,
    config: MultistreamConfig,
    progress_bytes: Option<Arc<std::sync::atomic::AtomicU64>>,
    remote_pause_hook: Option<Arc<dyn Fn(bool) + Send + Sync>>,
    remote_cancel_flag: Option<Arc<std::sync::atomic::AtomicBool>>,
}

impl MultistreamReceiver {
    pub fn new(budget: Arc<DeviceTransferBudget>, config: MultistreamConfig) -> Self {
        Self {
            budget,
            config,
            progress_bytes: None,
            remote_pause_hook: None,
            remote_cancel_flag: None,
        }
    }

    pub fn with_progress_counter(mut self, counter: Arc<std::sync::atomic::AtomicU64>) -> Self {
        self.progress_bytes = Some(counter);
        self
    }

    pub fn with_remote_pause_hook(mut self, hook: Arc<dyn Fn(bool) + Send + Sync>) -> Self {
        self.remote_pause_hook = Some(hook);
        self
    }

    pub fn with_remote_cancel_flag(mut self, flag: Arc<std::sync::atomic::AtomicBool>) -> Self {
        self.remote_cancel_flag = Some(flag);
        self
    }

    pub async fn receive_attempt<T: MultistreamTransport>(
        &self,
        transport: &T,
        target: MultistreamTarget,
        authorize: impl Fn() -> Result<(), ErrorCode> + Send + Sync + 'static,
        mut ctrl_rx: Option<mpsc::Receiver<ControlSignal>>,
        hold_lane_zero: Option<Arc<watch::Receiver<bool>>>,
    ) -> Result<ReceiveOutcome, ErrorCode> {
        transport.require_v2()?;
        target.lane_pref.validate()?;
        let authorize: Arc<dyn Fn() -> Result<(), ErrorCode> + Send + Sync> = Arc::new(authorize);
        authorize()?;

        let (mut coord_rx, mut coord_tx) = transport.accept_stream().await?.into_inner();
        let hdr_bytes = read_exact_header(&mut coord_rx).await?;
        let hdr = CoordStreamHeader::decode(&hdr_bytes)?;
        if hdr.transfer_id != target.task_key.transfer_id {
            let _ = coord_tx.write_all(&[0]).await;
            let _ = write_coord_frame(
                &mut coord_tx,
                &CoordFrame::V1(FileMessage {
                    transfer_id: hdr.transfer_id,
                    body: Some(File::Cancel(ErrorCode::Forbidden as i32)),
                }),
            )
            .await;
            let _ = coord_tx.shutdown().await;
            return Err(ErrorCode::Forbidden);
        }

        let mut coord_pending = BytesMut::new();
        let offer_frame = read_coord_frame(&mut coord_rx, &mut coord_pending, false)
            .await?
            .ok_or(ErrorCode::InvalidFrame)?;
        let offer = match offer_frame {
            CoordFrame::V1(FileMessage {
                transfer_id,
                body: Some(File::Offer(offer)),
            }) if transfer_id == target.task_key.transfer_id => offer,
            _ => return Err(ErrorCode::InvalidFrame),
        };
        validate_offer(hdr.transfer_id, &offer)?;
        if offer.size != target.size || offer.sha256.as_ref() != target.sha256 {
            let _ = coord_tx.write_all(&[0]).await;
            let _ = write_coord_frame(
                &mut coord_tx,
                &CoordFrame::V1(FileMessage {
                    transfer_id: hdr.transfer_id,
                    body: Some(File::Cancel(ErrorCode::Forbidden as i32)),
                }),
            )
            .await;
            let _ = coord_tx.shutdown().await;
            return Err(ErrorCode::Forbidden);
        }

        let _task_slot = match self.budget.try_admit_task(target.task_key) {
            Ok(slot) => slot,
            Err(err) => {
                let _ = coord_tx.write_all(&[0]).await;
                let _ = write_coord_frame(
                    &mut coord_tx,
                    &CoordFrame::V1(FileMessage {
                        transfer_id: hdr.transfer_id,
                        body: Some(File::Cancel(err as i32)),
                    }),
                )
                .await;
                let _ = coord_tx.shutdown().await;
                return Err(err);
            }
        };
        let scheduler_task_id = _task_slot.scheduler_task_id();

        let mut store = match ReceiverTaskStore::open_or_create(
            target.state_dir.clone(),
            target.task_key,
            target.size,
            target.sha256,
            target.principal,
            hdr.attempt,
        ) {
            Ok(s) => s,
            Err(err) => {
                let _ = coord_tx.write_all(&[0]).await;
                let _ = write_coord_frame(
                    &mut coord_tx,
                    &CoordFrame::V1(FileMessage {
                        transfer_id: hdr.transfer_id,
                        body: Some(File::Cancel(err as i32)),
                    }),
                )
                .await;
                let _ = coord_tx.shutdown().await;
                return Err(err);
            }
        };

        match store.reconcile_on_open(&target.dest_path)? {
            StoreRecoveryState::Published(_) => {
                if let Err(err) = authorize() {
                    send_pre_accept_cancel(&mut coord_tx, hdr.transfer_id, err).await;
                    return Err(err);
                }
                coord_tx
                    .write_all(&[0])
                    .await
                    .map_err(|_| ErrorCode::NotFound)?;
                write_coord_frame(
                    &mut coord_tx,
                    &CoordFrame::V1(FileMessage {
                        transfer_id: hdr.transfer_id,
                        body: Some(File::Complete(())),
                    }),
                )
                .await?;
                coord_tx.shutdown().await.map_err(|_| ErrorCode::NotFound)?;
                return Ok(ReceiveOutcome::AlreadyPublished);
            }
            StoreRecoveryState::PublishConflict => {
                send_pre_accept_cancel(&mut coord_tx, hdr.transfer_id, ErrorCode::Forbidden).await;
                return Err(ErrorCode::Forbidden);
            }
            StoreRecoveryState::Unpublished => {}
        }

        let agreed = hdr.requested_lanes.min(target.lane_pref.requested);
        if (target.lane_pref.require_exact && agreed != target.lane_pref.requested)
            || !(MIN_LANES..=MAX_LANES).contains(&agreed)
        {
            send_pre_accept_cancel(&mut coord_tx, hdr.transfer_id, ErrorCode::Busy).await;
            return Err(ErrorCode::Busy);
        }

        let total_chunk_count = total_chunks(target.size);
        let needed_streams = usize::from(agreed).min(total_chunk_count as usize);
        let _stream_guard = match self.budget.try_reserve_streams(needed_streams) {
            Ok(g) => g,
            Err(err) => {
                send_pre_accept_cancel(&mut coord_tx, hdr.transfer_id, err).await;
                return Err(err);
            }
        };
        let Some(disk_needed) = target.size.checked_add(METADATA_OVERHEAD_BYTES) else {
            send_pre_accept_cancel(&mut coord_tx, hdr.transfer_id, ErrorCode::InvalidLength).await;
            return Err(ErrorCode::InvalidLength);
        };
        let _disk_guard = match self.budget.try_reserve_disk_quota(disk_needed) {
            Ok(g) => g,
            Err(err) => {
                send_pre_accept_cancel(&mut coord_tx, hdr.transfer_id, err).await;
                return Err(err);
            }
        };

        if let Err(err) = authorize() {
            send_pre_accept_cancel(&mut coord_tx, hdr.transfer_id, err).await;
            return Err(err);
        }
        let reply_byte = CoordLaneReply::Agreed(agreed).encode_reply(hdr.requested_lanes)?;
        coord_tx
            .write_all(&[reply_byte])
            .await
            .map_err(|_| ErrorCode::NotFound)?;
        write_coord_frame(
            &mut coord_tx,
            &CoordFrame::V1(FileMessage {
                transfer_id: hdr.transfer_id,
                body: Some(File::Accept(())),
            }),
        )
        .await?;

        let mut pause_state = AttemptPauseState::default();
        let (paused_tx, paused_rx) = watch::channel(false);
        let (cancel_tx, cancel_rx) = watch::channel(false);
        let progress_notify = Arc::new(tokio::sync::Notify::new());
        let page_done_notify = Arc::new(tokio::sync::Notify::new());
        let disk_gate = Arc::new(tokio::sync::Mutex::new(()));
        let mut watchdog = ProgressWatchdog::new(
            self.config.idle_timeout,
            self.config.hard_deadline,
            Instant::now(),
        );
        let mut reused_total = 0u64;
        let mut transferred_total = 0u64;
        let mut seen_lanes = [false; MAX_LANES as usize];
        let mut workers = JoinSet::new();
        let mut coord_fin = false;
        let mut store_opt = Some(store);

        let mut shared_opt: Option<Arc<Mutex<SharedPageState>>> = None;
        let result: Result<ReceiveOutcome, ErrorCode> = async {
            let pages = total_pages(target.size);
        for page_index in 0..pages {
            let store_take = store_opt.take().ok_or(ErrorCode::InvalidFrame)?;
            // Receive page manifest while honoring pause/resume/cancel & watchdog.
            let page = loop {
                let deadline = watchdog.next_deadline();
                tokio::select! {
                    biased;
                    sig = recv_ctrl(&mut ctrl_rx) => match sig {
                        Some(ControlSignal::Pause) => {
                            pause_state.apply_local_pause(false)?;
                            let _ = paused_tx.send(pause_state.is_paused());
                            watchdog.set_task_paused(pause_state.is_paused(), Instant::now());
                            write_coord_frame(&mut coord_tx, &CoordFrame::V2 {
                                transfer_id: hdr.transfer_id,
                                record: CoordV2Record::pause(),
                            }).await?;
                        }
                        Some(ControlSignal::Resume) => {
                            pause_state.apply_local_resume();
                            let _ = paused_tx.send(pause_state.is_paused());
                            watchdog.set_task_paused(pause_state.is_paused(), Instant::now());
                            write_coord_frame(&mut coord_tx, &CoordFrame::V2 {
                                transfer_id: hdr.transfer_id,
                                record: CoordV2Record::resume(),
                            }).await?;
                        }
                        Some(ControlSignal::Cancel) => {
                            let _ = cancel_tx.send(true);
                            let _ = write_coord_frame(&mut coord_tx, &CoordFrame::V1(FileMessage {
                                transfer_id: hdr.transfer_id,
                                body: Some(File::Cancel(ErrorCode::Unspecified as i32)),
                            })).await;
                            let _ = coord_tx.shutdown().await;
                            while workers.join_next().await.is_some() {}
                            return Err(ErrorCode::Unspecified);
                        }
                        None => {}
                    },
                    _ = sleep_until_opt(deadline) => {
                        if watchdog.is_expired(Instant::now()) {
                            let _ = cancel_tx.send(true);
                            while workers.join_next().await.is_some() {}
                            return Err(ErrorCode::Expired);
                        }
                    }
                    joined = workers.join_next(), if !workers.is_empty() => {
                        if let Some(res) = joined {
                            res.map_err(|_| ErrorCode::Unspecified)??;
                        }
                    }
                    frame = read_coord_frame(&mut coord_rx, &mut coord_pending, true) => {
                        let frame = frame?.ok_or(ErrorCode::NotFound)?;
                        if frame.transfer_id() != hdr.transfer_id {
                            return Err(ErrorCode::InvalidFrame);
                        }
                        match frame {
                            CoordFrame::V1(FileMessage { body: Some(File::ManifestPage(p)), .. }) => {
                                watchdog.record_progress(Instant::now());
                                break p;
                            }
                            CoordFrame::V1(FileMessage { body: Some(File::Cancel(code)), .. }) => {
                                if let Some(flag) = &self.remote_cancel_flag {
                                    flag.store(true, std::sync::atomic::Ordering::Release);
                                }
                                let _ = cancel_tx.send(true);
                                while workers.join_next().await.is_some() {}
                                return Err(ErrorCode::try_from(code).unwrap_or(ErrorCode::InvalidFrame));
                            }
                            CoordFrame::V2 { record, .. } => match record.validate()? {
                                CoordV2Action::Pause => {
                                    pause_state.apply_remote_pause();
                                    let _ = paused_tx.send(pause_state.is_paused());
                                    if let Some(h) = &self.remote_pause_hook {
                                        h(pause_state.is_paused());
                                    }
                                    watchdog.set_remote_paused(true, pause_state.is_paused(), Instant::now());
                                }
                                CoordV2Action::Resume => {
                                    pause_state.apply_remote_resume();
                                    let _ = paused_tx.send(pause_state.is_paused());
                                    if let Some(h) = &self.remote_pause_hook {
                                        h(pause_state.is_paused());
                                    }
                                    watchdog.set_remote_paused(false, pause_state.is_paused(), Instant::now());
                                }
                                _ => return Err(ErrorCode::InvalidFrame),
                            },
                            _ => return Err(ErrorCode::InvalidFrame),
                        }
                    }
                }
            };

            let first_chunk = page_index * CHUNKS_PER_PAGE;
            let count = page_chunk_count(target.size, page_index).ok_or(ErrorCode::InvalidFrame)?;
            if page.first_chunk != first_chunk || page.hashes.len() != usize::from(count) * 32 {
                return Err(ErrorCode::InvalidFrame);
            }
            authorize()?;

            let mut store_local = store_take;
            let progress_interval = self.config.progress_interval;
            let page_hashes = page.hashes.clone();
            let (prog_tx, mut prog_rx) = mpsc::channel::<u64>(4);
            let verify_task = tokio::task::spawn_blocking(move || {
                let mut last_sent = Instant::now();
                let mut reported_bytes = 0u64;
                let res = store_local.verify_page_against_manifest(
                    page_index,
                    &page_hashes,
                    |bytes| {
                        if bytes > reported_bytes && last_sent.elapsed() >= progress_interval {
                            reported_bytes = bytes;
                            last_sent = Instant::now();
                            let _ = prog_tx.try_send(bytes);
                        }
                    },
                );
                (store_local, res)
            });
            tokio::pin!(verify_task);
            let mut prog_closed = false;
            let (store_local, (bitmap, ranges)) = loop {
                tokio::select! {
                    biased;
                    maybe_bytes = prog_rx.recv(), if !prog_closed => {
                        match maybe_bytes {
                            Some(bytes) => {
                                watchdog.record_progress(Instant::now());
                                let _ = write_coord_frame(
                                    &mut coord_tx,
                                    &CoordFrame::V2 {
                                        transfer_id: hdr.transfer_id,
                                        record: CoordV2Record::verify_existing_progress(bytes),
                                    },
                                )
                                .await;
                            }
                            None => prog_closed = true,
                        }
                    }
                    joined = &mut verify_task => {
                        let (store_local, res) = joined.map_err(|_| ErrorCode::Unspecified)?;
                        break (store_local, res?);
                    }
                }
            };
            reused_total = reused_total.saturating_add(bitmap.persisted_bytes(target.size));
            if let Some(counter) = &self.progress_bytes {
                counter.store(
                    reused_total.saturating_add(transferred_total),
                    std::sync::atomic::Ordering::Relaxed,
                );
            }
            let missing_vec = bitmap.missing_chunks();
            let missing_count = missing_vec.len();
            write_coord_frame(
                &mut coord_tx,
                &CoordFrame::V1(FileMessage {
                    transfer_id: hdr.transfer_id,
                    body: Some(File::HaveRanges(HaveRanges { persisted: ranges })),
                }),
            )
            .await?;

            if missing_count == 0 {
                store_opt = Some(store_local);
                continue;
            }

            // Pre-allocate staging and grab a shareable positional writer once for BatchedCheckpoint.
            let mut store_local = store_local;
            let staging_writer_new = if self.config.commit_policy == CommitPolicy::BatchedCheckpoint
                && shared_opt
                    .as_ref()
                    .is_none_or(|s| s.lock().is_ok_and(|g| g.staging_writer.is_none()))
            {
                store_local.preallocate_staging()?;
                Some(store_local.staging_writer()?)
            } else {
                None
            };

            // Reuse one SharedPageState Arc across pages so persistent lane workers stay bound to the active page.
            let shared = match &shared_opt {
                Some(existing) => {
                    let mut st = existing.lock().map_err(|_| ErrorCode::Busy)?;
                    st.store = Some(store_local);
                    st.bitmap = Some(bitmap);
                    if st.staging_writer.is_none() {
                        st.staging_writer = staging_writer_new;
                    }
                    st.dirty_bytes = 0;
                    st.dirty_chunks = 0;
                    st.last_checkpoint = Instant::now();
                    st.missing = missing_vec.into_iter().collect();
                    st.in_flight_chunks = 0;
                    st.hashes = page.hashes.to_vec();
                    st.first_chunk = first_chunk;
                    st.transferred = 0;
                    st.progress_bytes = self.progress_bytes.clone();
                    st.progress_base = reused_total.saturating_add(transferred_total);
                    existing.clone()
                }
                None => {
                    let arc = Arc::new(Mutex::new(SharedPageState {
                        store: Some(store_local),
                        bitmap: Some(bitmap),
                        staging_writer: staging_writer_new,
                        dirty_bytes: 0,
                        dirty_chunks: 0,
                        last_checkpoint: Instant::now(),
                        missing: missing_vec.into_iter().collect(),
                        in_flight_chunks: 0,
                        page_done_notify: page_done_notify.clone(),
                        hashes: page.hashes.to_vec(),
                        first_chunk,
                        transferred: 0,
                        progress_bytes: self.progress_bytes.clone(),
                        progress_base: reused_total.saturating_add(transferred_total),
                    }));
                    shared_opt = Some(arc.clone());
                    arc
                }
            };

            // Notice: persistent lane workers stay alive across pages via the shared Arc<Mutex<SharedPageState>>.
            // Wait until every missing chunk on this page has been received, committed, and acknowledged before advancing.
            // Only the final page waits for lane workers to observe EOF and exit.
            let is_last_page = page_index + 1 == pages;
            let lanes_to_open = usize::from(agreed).min(missing_count);
            let mut open_count = seen_lanes.iter().filter(|&&x| x).count();
            let mut cp_timer = tokio::time::interval(BATCH_CHECKPOINT_INTERVAL);
            cp_timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            let commit_policy = self.config.commit_policy;
            loop {
                // Register waiter BEFORE locking shared to eliminate lost wakeups.
                let page_done_notified = page_done_notify.notified();
                tokio::pin!(page_done_notified);
                page_done_notified.as_mut().enable();
                let page_done = {
                    let st = shared.lock().map_err(|_| ErrorCode::Busy)?;
                    st.missing.is_empty() && st.in_flight_chunks == 0
                };
                let need_more_lanes = open_count < lanes_to_open;
                if !need_more_lanes && page_done && (!is_last_page || workers.is_empty()) {
                    break;
                }
                if coord_fin && workers.is_empty() && !page_done {
                    return Err(ErrorCode::NotFound);
                }
                let deadline = watchdog.next_deadline();
                if need_more_lanes {
                    tokio::select! {
                        biased;
                        sig = recv_ctrl(&mut ctrl_rx) => match sig {
                            Some(ControlSignal::Pause) => {
                                pause_state.apply_local_pause(false)?;
                                let _ = paused_tx.send(pause_state.is_paused());
                                watchdog.set_task_paused(pause_state.is_paused(), Instant::now());
                                write_coord_frame(&mut coord_tx, &CoordFrame::V2 {
                                    transfer_id: hdr.transfer_id,
                                    record: CoordV2Record::pause(),
                                }).await?;
                            }
                            Some(ControlSignal::Resume) => {
                                pause_state.apply_local_resume();
                                let _ = paused_tx.send(pause_state.is_paused());
                                watchdog.set_task_paused(pause_state.is_paused(), Instant::now());
                                write_coord_frame(&mut coord_tx, &CoordFrame::V2 {
                                    transfer_id: hdr.transfer_id,
                                    record: CoordV2Record::resume(),
                                }).await?;
                            }
                            Some(ControlSignal::Cancel) => {
                                let _ = write_coord_frame(&mut coord_tx, &CoordFrame::V1(FileMessage {
                                    transfer_id: hdr.transfer_id,
                                    body: Some(File::Cancel(ErrorCode::Unspecified as i32)),
                                })).await;
                                let _ = coord_tx.shutdown().await;
                                return Err(ErrorCode::Unspecified);
                            }
                            None => {}
                        },
                        _ = sleep_until_opt(deadline) => {
                            if watchdog.is_expired(Instant::now()) {
                                return Err(ErrorCode::Expired);
                            }
                        }
                        _ = cp_timer.tick(), if commit_policy == CommitPolicy::BatchedCheckpoint => {
                            checkpoint_if_dirty(&shared, &disk_gate).await?;
                        }
                        _ = progress_notify.notified() => {
                            watchdog.record_progress(Instant::now());
                        }
                        _ = &mut page_done_notified, if !is_last_page => {}
                        accepted = transport.accept_stream() => {
                            let (mut lrx, ltx) = accepted?.into_inner();
                            let dhdr_bytes = read_exact_header(&mut lrx).await?;
                            let dhdr = DataStreamHeader::decode(&dhdr_bytes)?;
                            dhdr.validate_for(hdr.transfer_id, hdr.attempt, agreed)?;
                            if seen_lanes[usize::from(dhdr.lane)] {
                                return Err(ErrorCode::InvalidFrame);
                            }
                            seen_lanes[usize::from(dhdr.lane)] = true;
                            open_count += 1;
                            let hold = if dhdr.lane == 0 {
                                hold_lane_zero.clone()
                            } else {
                                None
                            };
                            let sh = shared.clone();
                            let b = self.budget.clone();
                            let a = authorize.clone();
                            let c = cancel_rx.clone();
                            let p = paused_rx.clone();
                            let pn = progress_notify.clone();
                            let dg = disk_gate.clone();
                            let attempt = hdr.attempt;
                            let size = target.size;
                            let tid = hdr.transfer_id;
                            workers.spawn(async move {
                                receive_lane_worker(lrx, ltx, tid, scheduler_task_id, attempt, dhdr.lane, size, sh, b, a, c, p, pn, dg, hold, commit_policy).await
                            });
                        }
                        frame = read_coord_frame(&mut coord_rx, &mut coord_pending, true), if !coord_fin => match frame? {
                            None => coord_fin = true,
                            Some(f) if f.transfer_id() != hdr.transfer_id => return Err(ErrorCode::InvalidFrame),
                            Some(CoordFrame::V1(FileMessage { body: Some(File::Cancel(code)), .. })) => {
                                if let Some(flag) = &self.remote_cancel_flag {
                                    flag.store(true, std::sync::atomic::Ordering::Release);
                                }
                                return Err(ErrorCode::try_from(code).unwrap_or(ErrorCode::InvalidFrame));
                            }
                            Some(CoordFrame::V2 { record, .. }) => match record.validate()? {
                                CoordV2Action::Pause => {
                                    pause_state.apply_remote_pause();
                                    let _ = paused_tx.send(pause_state.is_paused());
                                    if let Some(h) = &self.remote_pause_hook {
                                        h(pause_state.is_paused());
                                    }
                                    watchdog.set_remote_paused(true, pause_state.is_paused(), Instant::now());
                                }
                                CoordV2Action::Resume => {
                                    pause_state.apply_remote_resume();
                                    let _ = paused_tx.send(pause_state.is_paused());
                                    if let Some(h) = &self.remote_pause_hook {
                                        h(pause_state.is_paused());
                                    }
                                    watchdog.set_remote_paused(false, pause_state.is_paused(), Instant::now());
                                }
                                _ => return Err(ErrorCode::InvalidFrame),
                            },
                            Some(_) => return Err(ErrorCode::InvalidFrame),
                        },
                        joined = workers.join_next(), if !workers.is_empty() => {
                            if let Some(res) = joined {
                                res.map_err(|_| ErrorCode::Unspecified)??;
                            }
                        }
                    }
                } else {
                    tokio::select! {
                        biased;
                        sig = recv_ctrl(&mut ctrl_rx) => match sig {
                            Some(ControlSignal::Pause) => {
                                pause_state.apply_local_pause(false)?;
                                let _ = paused_tx.send(pause_state.is_paused());
                                watchdog.set_task_paused(pause_state.is_paused(), Instant::now());
                                write_coord_frame(&mut coord_tx, &CoordFrame::V2 {
                                    transfer_id: hdr.transfer_id,
                                    record: CoordV2Record::pause(),
                                }).await?;
                            }
                            Some(ControlSignal::Resume) => {
                                pause_state.apply_local_resume();
                                let _ = paused_tx.send(pause_state.is_paused());
                                watchdog.set_task_paused(pause_state.is_paused(), Instant::now());
                                write_coord_frame(&mut coord_tx, &CoordFrame::V2 {
                                    transfer_id: hdr.transfer_id,
                                    record: CoordV2Record::resume(),
                                }).await?;
                            }
                            Some(ControlSignal::Cancel) => {
                                let _ = write_coord_frame(&mut coord_tx, &CoordFrame::V1(FileMessage {
                                    transfer_id: hdr.transfer_id,
                                    body: Some(File::Cancel(ErrorCode::Unspecified as i32)),
                                })).await;
                                let _ = coord_tx.shutdown().await;
                                return Err(ErrorCode::Unspecified);
                            }
                            None => {}
                        },
                        _ = sleep_until_opt(deadline) => {
                            if watchdog.is_expired(Instant::now()) {
                                return Err(ErrorCode::Expired);
                            }
                        }
                        _ = cp_timer.tick(), if commit_policy == CommitPolicy::BatchedCheckpoint => {
                            checkpoint_if_dirty(&shared, &disk_gate).await?;
                        }
                        _ = progress_notify.notified() => {
                            watchdog.record_progress(Instant::now());
                        }
                        _ = &mut page_done_notified, if !is_last_page => {}
                        frame = read_coord_frame(&mut coord_rx, &mut coord_pending, true), if !coord_fin => match frame? {
                            None => coord_fin = true,
                            Some(f) if f.transfer_id() != hdr.transfer_id => return Err(ErrorCode::InvalidFrame),
                            Some(CoordFrame::V1(FileMessage { body: Some(File::Cancel(code)), .. })) => {
                                if let Some(flag) = &self.remote_cancel_flag {
                                    flag.store(true, std::sync::atomic::Ordering::Release);
                                }
                                return Err(ErrorCode::try_from(code).unwrap_or(ErrorCode::InvalidFrame));
                            }
                            Some(CoordFrame::V2 { record, .. }) => match record.validate()? {
                                CoordV2Action::Pause => {
                                    pause_state.apply_remote_pause();
                                    let _ = paused_tx.send(pause_state.is_paused());
                                    if let Some(h) = &self.remote_pause_hook {
                                        h(pause_state.is_paused());
                                    }
                                    watchdog.set_remote_paused(true, pause_state.is_paused(), Instant::now());
                                }
                                CoordV2Action::Resume => {
                                    pause_state.apply_remote_resume();
                                    let _ = paused_tx.send(pause_state.is_paused());
                                    if let Some(h) = &self.remote_pause_hook {
                                        h(pause_state.is_paused());
                                    }
                                    watchdog.set_remote_paused(false, pause_state.is_paused(), Instant::now());
                                }
                                _ => return Err(ErrorCode::InvalidFrame),
                            },
                            Some(_) => return Err(ErrorCode::InvalidFrame),
                        },
                        joined = workers.join_next(), if !workers.is_empty() => {
                            if let Some(res) = joined {
                                res.map_err(|_| ErrorCode::Unspecified)??;
                            }
                        }
                    }
                }
            }

            // Drain any lane workers before touching the store again if this was the last page.
            if pages > 1 && page_index + 1 == pages {
                while let Some(joined) = workers.join_next().await {
                    joined.map_err(|_| ErrorCode::Unspecified)??;
                }
            }
            if commit_policy == CommitPolicy::BatchedCheckpoint {
                checkpoint_if_dirty(&shared, &disk_gate).await?;
            }
            let (recovered_store, recovered_xfer) = {
                let mut st = shared.lock().map_err(|_| ErrorCode::Busy)?;
                let store = st.store.take().ok_or(ErrorCode::InvalidFrame)?;
                let xfer = st.transferred;
                (store, xfer)
            };
            transferred_total = transferred_total.saturating_add(recovered_xfer);
            store_opt = Some(recovered_store);
        }

        // Wait for clean coord stream FIN if not already observed.
        while !coord_fin {
            let deadline = watchdog.next_deadline();
            tokio::select! {
                biased;
                sig = recv_ctrl(&mut ctrl_rx) => match sig {
                    Some(ControlSignal::Pause) => {
                        pause_state.apply_local_pause(false)?;
                        let _ = paused_tx.send(pause_state.is_paused());
                        watchdog.set_task_paused(pause_state.is_paused(), Instant::now());
                        write_coord_frame(&mut coord_tx, &CoordFrame::V2 {
                            transfer_id: hdr.transfer_id,
                            record: CoordV2Record::pause(),
                        }).await?;
                    }
                    Some(ControlSignal::Resume) => {
                        pause_state.apply_local_resume();
                        let _ = paused_tx.send(pause_state.is_paused());
                        watchdog.set_task_paused(pause_state.is_paused(), Instant::now());
                        write_coord_frame(&mut coord_tx, &CoordFrame::V2 {
                            transfer_id: hdr.transfer_id,
                            record: CoordV2Record::resume(),
                        }).await?;
                    }
                    Some(ControlSignal::Cancel) => {
                        let _ = write_coord_frame(&mut coord_tx, &CoordFrame::V1(FileMessage {
                            transfer_id: hdr.transfer_id,
                            body: Some(File::Cancel(ErrorCode::Unspecified as i32)),
                        })).await;
                        let _ = coord_tx.shutdown().await;
                        return Err(ErrorCode::Unspecified);
                    }
                    None => {}
                },
                _ = sleep_until_opt(deadline) => {
                    if watchdog.is_expired(Instant::now()) {
                        return Err(ErrorCode::Expired);
                    }
                }
                joined = workers.join_next(), if !workers.is_empty() => {
                    if let Some(res) = joined {
                        res.map_err(|_| ErrorCode::Unspecified)??;
                    }
                }
                frame = read_coord_frame(&mut coord_rx, &mut coord_pending, true) => match frame? {
                    None => coord_fin = true,
                    Some(f) if f.transfer_id() != hdr.transfer_id => return Err(ErrorCode::InvalidFrame),
                    Some(CoordFrame::V2 { record, .. }) => match record.validate()? {
                        CoordV2Action::Pause => {
                            pause_state.apply_remote_pause();
                            let _ = paused_tx.send(pause_state.is_paused());
                            if let Some(h) = &self.remote_pause_hook {
                                h(pause_state.is_paused());
                            }
                            watchdog.set_remote_paused(true, pause_state.is_paused(), Instant::now());
                        }
                        CoordV2Action::Resume => {
                            pause_state.apply_remote_resume();
                            let _ = paused_tx.send(pause_state.is_paused());
                            if let Some(h) = &self.remote_pause_hook {
                                h(pause_state.is_paused());
                            }
                            watchdog.set_remote_paused(false, pause_state.is_paused(), Instant::now());
                        }
                        _ => return Err(ErrorCode::InvalidFrame),
                    },
                    Some(CoordFrame::V1(FileMessage { body: Some(File::Cancel(code)), .. })) => {
                        if let Some(flag) = &self.remote_cancel_flag {
                            flag.store(true, std::sync::atomic::Ordering::Release);
                        }
                        return Err(ErrorCode::try_from(code).unwrap_or(ErrorCode::InvalidFrame));
                    }
                    Some(_) => return Err(ErrorCode::InvalidFrame),
                }
            }
        }

        // If local pause raced with sender FIN, wait for local Resume/Cancel without waiting on closed sender.
        while pause_state.local_paused {
            let sig = if let Some(hard) = self.config.hard_deadline {
                tokio::select! {
                    biased;
                    _ = tokio::time::sleep_until(tokio::time::Instant::from_std(hard)) => {
                        let _ = cancel_tx.send(true);
                        let _ = coord_tx.shutdown().await;
                        while workers.join_next().await.is_some() {}
                        return Err(ErrorCode::Expired);
                    }
                    sig = recv_ctrl_or_closed(&mut ctrl_rx) => sig,
                }
            } else {
                recv_ctrl_or_closed(&mut ctrl_rx).await
            };
            match sig {
                Some(ControlSignal::Resume) => {
                    authorize()?;
                    pause_state.apply_local_resume();
                    let _ = paused_tx.send(pause_state.is_paused());
                    let _ = write_coord_frame(
                        &mut coord_tx,
                        &CoordFrame::V2 {
                            transfer_id: hdr.transfer_id,
                            record: CoordV2Record::resume(),
                        },
                    )
                    .await;
                }
                Some(ControlSignal::Cancel) | None => {
                    let _ = cancel_tx.send(true);
                    let _ = write_coord_frame(
                        &mut coord_tx,
                        &CoordFrame::V1(FileMessage {
                            transfer_id: hdr.transfer_id,
                            body: Some(File::Cancel(ErrorCode::Unspecified as i32)),
                        }),
                    )
                    .await;
                    let _ = coord_tx.shutdown().await;
                    while workers.join_next().await.is_some() {}
                    return Err(ErrorCode::Unspecified);
                }
                Some(ControlSignal::Pause) => {}
            }
        }

        // Drain all remaining persistent lane workers and drop all StagingWriter clones before publishing.
        while let Some(joined) = workers.join_next().await {
            joined.map_err(|_| ErrorCode::Unspecified)??;
        }
        drop(shared_opt.take());
        let mut store = store_opt.ok_or(ErrorCode::InvalidFrame)?;
        let progress_interval = self.config.progress_interval;
        let dest_path = target.dest_path.clone();
        let auth_cb = authorize.clone();
        let attempt = hdr.attempt;
        let (prog_tx, mut prog_rx) = mpsc::channel::<u64>(4);
        let publish_task = tokio::task::spawn_blocking(move || {
            let mut last_sent = Instant::now();
            let mut final_reported = 0u64;
            store.publish_verified(
                &dest_path,
                attempt,
                || auth_cb(),
                |bytes| {
                    if bytes > final_reported && last_sent.elapsed() >= progress_interval {
                        final_reported = bytes;
                        last_sent = Instant::now();
                        let _ = prog_tx.try_send(bytes);
                    }
                },
            )
        });
        tokio::pin!(publish_task);
        let mut prog_closed = false;
        let publish_res = loop {
            tokio::select! {
                biased;
                maybe_bytes = prog_rx.recv(), if !prog_closed => {
                    match maybe_bytes {
                        Some(bytes) => {
                            let _ = write_coord_frame(
                                &mut coord_tx,
                                &CoordFrame::V2 {
                                    transfer_id: hdr.transfer_id,
                                    record: CoordV2Record::final_verify_progress(bytes),
                                },
                            )
                            .await;
                        }
                        None => prog_closed = true,
                    }
                }
                joined = &mut publish_task => {
                    break joined.map_err(|_| ErrorCode::Unspecified)?;
                }
            }
        };
        match publish_res {
            Ok(_receipt) => {
                write_coord_frame(
                    &mut coord_tx,
                    &CoordFrame::V1(FileMessage {
                        transfer_id: hdr.transfer_id,
                        body: Some(File::Complete(())),
                    }),
                )
                .await?;
                coord_tx.shutdown().await.map_err(|_| ErrorCode::NotFound)?;
                Ok(ReceiveOutcome::Completed(ResumeStats {
                    reused: reused_total,
                    transferred: transferred_total,
                }))
            }
            Err(err) => {
                let _ = write_coord_frame(
                    &mut coord_tx,
                    &CoordFrame::V1(FileMessage {
                        transfer_id: hdr.transfer_id,
                        body: Some(File::Cancel(err as i32)),
                    }),
                )
                .await;
                let _ = coord_tx.shutdown().await;
                Err(err)
            }
        }
        }
        .await;
        if result.is_err() {
            let _ = cancel_tx.send(true);
        }
        while workers.join_next().await.is_some() {}
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn prehash_source_rejects_mismatched_expected_identity() {
        let dir = std::env::temp_dir().join(format!(
            "ara-prehash-id-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path_a = dir.join("a.bin");
        let path_b = dir.join("b.bin");
        let data = b"hello world identity check";
        std::fs::write(&path_a, data).unwrap();
        std::fs::write(&path_b, data).unwrap();
        let digest: [u8; 32] = Sha256::digest(data).into();
        let id_a = file_identity(&std::fs::File::open(&path_a).unwrap()).unwrap();
        let id_b = file_identity(&std::fs::File::open(&path_b).unwrap()).unwrap();
        assert_ne!(id_a, id_b);
        let budget = DeviceTransferBudget::new(BudgetConfig::default());

        let err = match prehash_source(
            &path_a,
            data.len() as u64,
            &digest,
            Some(id_b),
            None,
            &budget,
            &|| Ok(()),
        )
        .await
        {
            Err(e) => e,
            Ok(_) => panic!("expected Forbidden for mismatched identity"),
        };
        assert_eq!(err, ErrorCode::Forbidden);

        let matched_id = match prehash_source(
            &path_a,
            data.len() as u64,
            &digest,
            Some(id_a),
            None,
            &budget,
            &|| Ok(()),
        )
        .await
        {
            Ok((id, _, _)) => id,
            Err(e) => panic!("expected matching identity to succeed, got {e:?}"),
        };
        assert_eq!(matched_id, id_a);

        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn watchdog_paused_returns_none_and_caps_remote_pause() {
        let t0 = Instant::now();
        let mut wd = ProgressWatchdog::new(Duration::from_secs(30), None, t0);
        assert_eq!(wd.next_deadline(), Some(t0 + Duration::from_secs(30)));
        wd.set_task_paused(true, t0 + Duration::from_secs(5));
        assert_eq!(wd.next_deadline(), None);
        assert!(!wd.is_expired(t0 + Duration::from_secs(100)));
        wd.set_task_paused(false, t0 + Duration::from_secs(20));
        // Preserves 5s elapsed before pause => 25s remaining.
        assert_eq!(wd.next_deadline(), Some(t0 + Duration::from_secs(45)));

        wd.set_remote_paused(true, true, t0 + Duration::from_secs(20));
        assert_eq!(
            wd.next_deadline(),
            Some(t0 + Duration::from_secs(20) + MAX_REMOTE_PAUSE)
        );
        assert!(wd.is_expired(t0 + Duration::from_secs(20) + MAX_REMOTE_PAUSE));
        wd.set_remote_paused(false, false, t0 + Duration::from_secs(25));
        assert!(!wd.is_expired(t0 + Duration::from_secs(25)));
    }

    #[test]
    fn sanitize_display_name_blocks_traversal_ads_bidi_and_reserved() {
        assert_eq!(
            crate::sanitize_display_name("report-2026.pdf"),
            Ok("report-2026.pdf".into())
        );
        for bad in [
            "",
            ".",
            "..",
            "../evil",
            "a/b",
            "a\\b",
            "foo:bar",
            "NUL",
            "con.txt",
            "LPT1.exe",
            "trail.",
            "trail ",
            "a\u{202E}txt.exe",
            "a\0b",
        ] {
            assert_eq!(
                crate::sanitize_display_name(bad),
                Err(ErrorCode::InvalidFrame),
                "expected reject for {bad:?}"
            );
        }
    }
}

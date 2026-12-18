//! Single-stream recovery of a contiguous prefix. Each page carries one chunk digest.
use crate::{
    FILE_RECEIVING, RESUME_SENDING, read_file_frame,
    receiver::{validate_offer, verify_staging},
    write_file_frame,
};
use ara_core::{PeerSessionHandle, StreamPurpose};
use ara_identity::{AuthenticatedPeer, SnapshotVerifier};
use ara_proto::{
    ErrorCode, PeerId, SessionId,
    file::{
        BLOCK_SIZE, Block, CHUNK_SIZE, ChunkRange, File, FileMessage, HaveRanges, ManifestPage,
        Offer,
    },
};
use ara_transport::BoundQuinnSession;
use bytes::Bytes;
use sha2::{Digest, Sha256};
use std::{
    future::Future,
    io::{self, SeekFrom},
    num::NonZeroUsize,
    sync::{Arc, RwLock},
    time::{SystemTime, UNIX_EPOCH},
};
use tokio::{
    fs,
    io::{AsyncRead, AsyncReadExt, AsyncSeekExt, AsyncWrite, AsyncWriteExt},
    sync::{Semaphore, SemaphorePermit},
};

const APPROVED_HASH_BYTES: usize = 32 * 1024 * 1024;
const APPROVED_HASH_UNIT: usize = 4096;
const SHA256_LEN: usize = 32;
static APPROVED_HASH_BUDGET: Semaphore =
    Semaphore::const_new(APPROVED_HASH_BYTES / APPROVED_HASH_UNIT);

struct ApprovedChunks {
    hashes: Vec<[u8; SHA256_LEN]>,
    _budget: SemaphorePermit<'static>,
}

impl ApprovedChunks {
    fn count(size: u64) -> Result<usize, ErrorCode> {
        let chunks = size.div_ceil(u64::from(CHUNK_SIZE));
        if chunks > (APPROVED_HASH_BYTES / SHA256_LEN) as u64 {
            return Err(ErrorCode::InvalidLength);
        }
        Ok(chunks as usize)
    }

    fn reserve(count: usize) -> Result<Self, ErrorCode> {
        let units = (count * SHA256_LEN).div_ceil(APPROVED_HASH_UNIT);
        let budget = APPROVED_HASH_BUDGET
            .try_acquire_many(units as u32)
            .map_err(|_| ErrorCode::Busy)?;
        let mut hashes = Vec::new();
        hashes
            .try_reserve_exact(count)
            .map_err(|_| ErrorCode::Busy)?;
        Ok(Self {
            hashes,
            _budget: budget,
        })
    }

    async fn prepare(
        &mut self,
        source: &mut fs::File,
        offer: &Offer,
        buf: &mut [u8],
        authorize: &impl Fn() -> Result<(), ErrorCode>,
    ) -> Result<(), ErrorCode> {
        let mut full = Sha256::new();
        let mut remaining = offer.size;
        while remaining != 0 {
            authorize()?;
            let n = remaining.min(u64::from(CHUNK_SIZE)) as usize;
            let data = &mut buf[..n];
            source.read_exact(data).await.map_err(io_error)?;
            full.update(&*data);
            self.hashes.push(Sha256::digest(&*data).into());
            remaining -= n as u64;
        }
        if full.finalize()[..] != offer.sha256[..]
            || source.metadata().await.map_err(io_error)?.len() != offer.size
        {
            return Err(ErrorCode::InvalidFrame);
        }
        source.seek(SeekFrom::Start(0)).await.map_err(io_error)?;
        Ok(())
    }
}

/// Counts payload bytes; protocol messages are excluded.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ResumeStats {
    pub reused: u64,
    pub transferred: u64,
}

fn io_error(_: io::Error) -> ErrorCode {
    ErrorCode::Unspecified
}
fn have(chunks: u64) -> File {
    File::HaveRanges(HaveRanges {
        persisted: vec![ChunkRange {
            start: 0,
            end_exclusive: chunks,
        }],
    })
}
async fn put<W: AsyncWrite + Unpin>(tx: &mut W, id: u64, body: File) -> Result<(), ErrorCode> {
    write_file_frame(
        tx,
        &FileMessage {
            transfer_id: id,
            body: Some(body),
        },
    )
    .await
}
async fn next<R: AsyncRead + Unpin>(rx: &mut R, id: u64) -> Result<File, ErrorCode> {
    let msg = read_file_frame(rx).await?.ok_or(ErrorCode::InvalidLength)?;
    if msg.transfer_id != id {
        return Err(ErrorCode::InvalidFrame);
    }
    match msg.body {
        Some(File::Cancel(code)) => {
            Err(ErrorCode::try_from(code).unwrap_or(ErrorCode::InvalidFrame))
        }
        Some(body) => Ok(body),
        None => Err(ErrorCode::InvalidFrame),
    }
}

// This local record is only an identity binding. It never claims a byte was persisted.
async fn bind_stage(
    meta: &mut fs::File,
    peer: PeerId,
    offer: &Offer,
    stage_len: u64,
) -> Result<(), ErrorCode> {
    let mut key = [0u8; 76];
    key[..4].copy_from_slice(b"ARF1");
    key[4..36].copy_from_slice(&peer.0);
    key[36..44].copy_from_slice(&offer.size.to_be_bytes());
    key[44..].copy_from_slice(&offer.sha256);
    let m = meta.metadata().await.map_err(io_error)?;
    if !m.is_file() {
        return Err(ErrorCode::InvalidFrame);
    }
    meta.seek(SeekFrom::Start(0)).await.map_err(io_error)?;
    if m.len() == 0 && stage_len == 0 {
        meta.write_all(&key).await.map_err(io_error)?;
        meta.flush().await.map_err(io_error)?;
        meta.sync_all().await.map_err(io_error)?;
    } else {
        if m.len() != key.len() as u64 {
            return Err(ErrorCode::InvalidFrame);
        }
        let mut saved = [0u8; 76];
        meta.read_exact(&mut saved).await.map_err(io_error)?;
        if saved != key {
            return Err(ErrorCode::Forbidden);
        }
    }
    Ok(())
}

/// Resume-capable mode, selected by both callers before opening this stream. The source is a
/// local authorized handle; its entire contents must still match the pinned Offer, even when
/// the peer can reuse every block. On cancellation, discard this transport stream.
/// Returns Busy before Offer when all local resumable sender slots are occupied.
/// At each manifest boundary the caller can cancel a stalled credit wait by dropping the stream.
pub async fn send_resumable<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    rx: &mut R,
    tx: &mut W,
    id: u64,
    offer: &Offer,
    source: &mut fs::File,
) -> Result<ResumeStats, ErrorCode> {
    let allow = || Ok(());
    let prepared = prepare_send(id, offer, source, None, &allow).await?;
    send_resumable_checked(rx, tx, id, offer, source, prepared, &allow).await
}

struct PreparedSend {
    approved: Option<ApprovedChunks>,
    buffer: Vec<u8>,
    _slot: SemaphorePermit<'static>,
}

async fn prepare_send(
    id: u64,
    offer: &Offer,
    source: &mut fs::File,
    pinned_count: Option<usize>,
    authorize: &impl Fn() -> Result<(), ErrorCode>,
) -> Result<PreparedSend, ErrorCode> {
    validate_offer(id, offer)?;
    authorize()?;
    let slot = RESUME_SENDING.try_acquire().map_err(|_| ErrorCode::Busy)?;
    let mut approved = pinned_count.map(ApprovedChunks::reserve).transpose()?;
    let m = source.metadata().await.map_err(io_error)?;
    if !m.is_file() || m.len() != offer.size {
        return Err(ErrorCode::InvalidLength);
    }
    source.seek(SeekFrom::Start(0)).await.map_err(io_error)?;
    let capacity = offer.size.min(u64::from(CHUNK_SIZE)) as usize;
    let mut buf = Vec::new();
    if let Some(approved) = approved.as_mut() {
        buf.resize(capacity, 0);
        approved.prepare(source, offer, &mut buf, authorize).await?;
    }
    Ok(PreparedSend {
        approved,
        buffer: buf,
        _slot: slot,
    })
}

async fn send_resumable_checked<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    rx: &mut R,
    tx: &mut W,
    id: u64,
    offer: &Offer,
    source: &mut fs::File,
    mut prepared: PreparedSend,
    authorize: &impl Fn() -> Result<(), ErrorCode>,
) -> Result<ResumeStats, ErrorCode> {
    authorize()?;
    put(tx, id, File::Offer(offer.clone())).await?;
    if next(rx, id).await? != File::Accept(()) {
        return Err(ErrorCode::InvalidFrame);
    }
    let mut stats = ResumeStats::default();
    prepared
        .buffer
        .resize(offer.size.min(u64::from(CHUNK_SIZE)) as usize, 0);
    let mut full = prepared.approved.is_none().then(Sha256::new);
    let mut pos = 0;
    while pos < offer.size {
        let n = (offer.size - pos).min(u64::from(CHUNK_SIZE)) as usize;
        let data = &mut prepared.buffer[..n];
        outbound_check(tx, id, authorize).await?;
        source.read_exact(data).await.map_err(io_error)?;
        let chunk = pos / u64::from(CHUNK_SIZE);
        let end = pos + n as u64;
        if let Some(full) = full.as_mut() {
            full.update(&*data);
        }
        let digest: [u8; SHA256_LEN] = Sha256::digest(&*data).into();
        if let Some(approved) = prepared.approved.as_ref()
            && approved.hashes.get(chunk as usize) != Some(&digest)
        {
            abort_outbound(tx, id, ErrorCode::InvalidFrame).await;
            return Err(ErrorCode::InvalidFrame);
        }
        let hashes = Bytes::copy_from_slice(&digest);
        outbound_check(tx, id, authorize).await?;
        put(
            tx,
            id,
            File::ManifestPage(ManifestPage {
                first_chunk: chunk,
                hashes,
            }),
        )
        .await?;
        let ack = have(chunk + 1);
        let reply = loop {
            let reply = next(rx, id).await?;
            outbound_check(tx, id, authorize).await?;
            match reply {
                // Zero pauses; a smaller absolute grant still cannot cover this chunk.
                File::FileCredit(limit) if limit < end => continue,
                reply => break reply,
            }
        };
        if reply == ack {
            stats.reused += n as u64;
        } else if matches!(reply,File::FileCredit(limit) if limit>=end) {
            for (i, b) in data.chunks(BLOCK_SIZE as usize).enumerate() {
                outbound_check(tx, id, authorize).await?;
                put(
                    tx,
                    id,
                    File::Block(Block {
                        chunk,
                        offset: i as u32 * BLOCK_SIZE,
                        data: Bytes::copy_from_slice(b),
                    }),
                )
                .await?;
            }
            if next(rx, id).await? != ack {
                return Err(ErrorCode::InvalidFrame);
            }
            stats.transferred += n as u64;
        } else {
            return Err(ErrorCode::InvalidFrame);
        }
        pos = end;
    }
    if full.is_some_and(|hash| hash.finalize()[..] != offer.sha256[..])
        || source.metadata().await.map_err(io_error)?.len() != offer.size
    {
        put(tx, id, File::Cancel(ErrorCode::InvalidFrame as i32)).await?;
        return Err(ErrorCode::InvalidFrame);
    }
    outbound_check(tx, id, authorize).await?;
    tx.shutdown().await.map_err(io_error)?;
    if next(rx, id).await? != File::Complete(()) {
        return Err(ErrorCode::InvalidFrame);
    }
    authorize()?;
    Ok(stats)
}

// Match the existing C6 error vocabulary, and do not append Cancel within a partially written frame.
async fn outbound_check<W: AsyncWrite + Unpin>(
    tx: &mut W,
    id: u64,
    authorize: &impl Fn() -> Result<(), ErrorCode>,
) -> Result<(), ErrorCode> {
    let result = authorize();
    if let Err(reason) = result {
        abort_outbound(tx, id, reason).await;
    }
    result
}

async fn abort_outbound<W: AsyncWrite + Unpin>(tx: &mut W, id: u64, reason: ErrorCode) {
    let _ = put(tx, id, File::Cancel(reason as i32)).await;
    let _ = tx.shutdown().await;
}

fn live_file_acl(
    trust: &RwLock<SnapshotVerifier>,
    peer: &AuthenticatedPeer,
) -> Result<(), ErrorCode> {
    let trust = trust.read().map_err(|_| ErrorCode::Forbidden)?;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| ErrorCode::Expired)?
        .as_secs();
    trust.authorize_file(peer, now)
}

/// A locally approved outbound file. No remote value is used to acquire the source handle.
pub struct ResumeSource {
    pub recipient: PeerId,
    pub network: [u8; 16],
    pub session: SessionId,
    pub offer: Offer,
    pub file: fs::File,
}

/// A sender for one dedicated, C1-bound connection, sharing its bounded C3 stream queue.
pub struct BoundFileSender {
    bound: Arc<BoundQuinnSession>,
    handle: PeerSessionHandle,
    trust: Arc<RwLock<SnapshotVerifier>>,
}

impl BoundFileSender {
    /// Pass the same live verifier used to authenticate this connection. Both sides
    /// must have selected resume mode before the caller opens a file stream.
    pub fn new(
        bound: Arc<BoundQuinnSession>,
        trust: Arc<RwLock<SnapshotVerifier>>,
        queue_capacity: NonZeroUsize,
    ) -> Self {
        let policy = trust.clone();
        let handle =
            PeerSessionHandle::from_file_quinn(bound.clone(), queue_capacity, move |peer| {
                live_file_acl(&policy, peer)
            });
        Self {
            bound,
            handle,
            trust,
        }
    }

    /// Check authorization before each wire frame containing a file offer, digest or block
    /// and before reporting success. Bytes already handed to transport cannot be recalled.
    /// An idle peer need not send further credit, so the caller must bound the wait.
    pub async fn send_resumable(
        &self,
        id: u64,
        mut source: ResumeSource,
    ) -> Result<ResumeStats, ErrorCode> {
        let peer = self.bound.peer();
        let context = peer.context();
        if peer.peer_id() != source.recipient
            || context.network_id != source.network
            || context.session_id != source.session
        {
            return Err(ErrorCode::Forbidden);
        }
        validate_offer(id, &source.offer)?;
        let count = ApprovedChunks::count(source.offer.size)?;
        let authorize = || live_file_acl(&self.trust, peer);
        let prepared =
            prepare_send(id, &source.offer, &mut source.file, Some(count), &authorize).await?;
        let (mut rx, mut tx) = self
            .handle
            .open_stream(StreamPurpose::File)
            .await?
            .into_inner();
        send_resumable_checked(
            &mut rx,
            &mut tx,
            id,
            &source.offer,
            &mut source.file,
            prepared,
            &authorize,
        )
        .await
    }
}

/// Receive into the same two private local files on every connection: staging data plus a
/// binding to the authenticated sender, original size and full hash. Both must be freshly
/// and exclusively created by the authorized caller for a new transfer. Never infer paths
/// from the wire. Re-open these same files for recovery and reject mismatched identity.
/// No persisted claim is sent until the corresponding bytes match the current manifest and
/// sync succeeds. On success publish the verified staging file without overwrite, then reply
/// Complete. On interruption retain the private files; on permanent rejection never publish.
/// Returns Busy before touching the staging files when all local receive slots are occupied.
pub async fn receive_resumable<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    rx: &mut R,
    tx: &mut W,
    id: u64,
    peer: PeerId,
    offer: &Offer,
    stage: &mut fs::File,
    meta: &mut fs::File,
) -> Result<ResumeStats, ErrorCode> {
    receive_resumable_checked(rx, tx, id, peer, offer, (stage, meta), || Ok(())).await
}

async fn receive_resumable_checked<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    rx: &mut R,
    tx: &mut W,
    id: u64,
    peer: PeerId,
    offer: &Offer,
    (stage, meta): (&mut fs::File, &mut fs::File),
    authorize: impl Fn() -> Result<(), ErrorCode>,
) -> Result<ResumeStats, ErrorCode> {
    validate_offer(id, offer)?;
    authorize()?;
    let _slot = FILE_RECEIVING.try_acquire().map_err(|_| ErrorCode::Busy)?;
    let m = stage.metadata().await.map_err(io_error)?;
    if !m.is_file() || m.len() > offer.size {
        return Err(ErrorCode::InvalidLength);
    }
    let mut candidate = m.len();
    bind_stage(meta, peer, offer, candidate).await?;
    if candidate != 0 {
        stage.sync_data().await.map_err(io_error)?;
    }
    stage.seek(SeekFrom::Start(0)).await.map_err(io_error)?;
    authorize()?;
    put(tx, id, File::Accept(())).await?;
    let mut stats = ResumeStats::default();
    let mut buf = vec![0; offer.size.min(u64::from(CHUNK_SIZE)) as usize];
    let mut pos = 0;
    while pos < offer.size {
        let chunk = pos / u64::from(CHUNK_SIZE);
        let n = (offer.size - pos).min(u64::from(CHUNK_SIZE)) as usize;
        let end = pos + n as u64;
        let File::ManifestPage(page) = next(rx, id).await? else {
            return Err(ErrorCode::InvalidFrame);
        };
        if page.first_chunk != chunk || page.hashes.len() != 32 {
            return Err(ErrorCode::InvalidFrame);
        }
        authorize()?;
        if end <= candidate {
            stage.read_exact(&mut buf[..n]).await.map_err(io_error)?;
            if Sha256::digest(&buf[..n])[..] == page.hashes[..] {
                stats.reused += n as u64;
                authorize()?;
                put(tx, id, have(chunk + 1)).await?;
                pos = end;
                continue;
            }
        }
        if candidate > pos {
            // A torn/mismatched chunk invalidates the entire unverified suffix.
            stage.set_len(pos).await.map_err(io_error)?;
            stage.seek(SeekFrom::Start(pos)).await.map_err(io_error)?;
            candidate = pos;
        }
        authorize()?;
        put(tx, id, File::FileCredit(end)).await?;
        let mut offset = 0;
        while offset < n {
            let File::Block(b) = next(rx, id).await? else {
                return Err(ErrorCode::InvalidFrame);
            };
            let expected = (n - offset).min(BLOCK_SIZE as usize);
            if b.chunk != chunk || b.offset as usize != offset || b.data.len() != expected {
                return Err(ErrorCode::InvalidFrame);
            }
            stage.write_all(&b.data).await.map_err(io_error)?;
            offset += expected;
        }
        stage.flush().await.map_err(io_error)?;
        stage.sync_data().await.map_err(io_error)?;
        stage.seek(SeekFrom::Start(pos)).await.map_err(io_error)?;
        stage.read_exact(&mut buf[..n]).await.map_err(io_error)?;
        if Sha256::digest(&buf[..n])[..] != page.hashes[..] {
            return Err(ErrorCode::InvalidFrame);
        }
        authorize()?;
        stats.transferred += n as u64;
        put(tx, id, have(chunk + 1)).await?;
        pos = end;
    }
    if read_file_frame(rx).await?.is_some() {
        return Err(ErrorCode::InvalidFrame);
    }
    verify_staging(stage, offer).await?;
    Ok(stats)
}

/// A locally approved file on one authenticated room and logical session.
/// The caller preopens two distinct, exclusive private handles.
pub struct ResumeTarget {
    pub sender: PeerId,
    pub network: [u8; 16],
    pub session: SessionId,
    pub size: u64,
    pub sha256: [u8; 32],
    pub stage: fs::File,
    pub binding: fs::File,
}

/// Receive one file on a dedicated C1-bound connection already selected for C6
/// resume mode. Pass the owning network's original C1 verifier moved into the
/// live lock, not another verifier with an independently applied snapshot. Checked at admission,
/// credit and persistence-ack boundaries, and before publication. A grant
/// already sent cannot be retracted. The last check authorizes starting the caller's
/// publication callback; it is not atomic with that callback's filesystem operation.
/// The caller must bound its wait and publish the verified handle without
/// overwrite in `publish`. No wire name becomes a path.
pub async fn receive_bound_resumable<P: Future<Output = Result<(), ErrorCode>>>(
    bound: &BoundQuinnSession,
    mut target: ResumeTarget,
    trust: &RwLock<SnapshotVerifier>,
    publish: impl FnOnce(fs::File) -> P,
) -> Result<ResumeStats, ErrorCode> {
    let (mut rx, mut tx) = bound
        .accept_stream()
        .await
        .map_err(|_| ErrorCode::NotFound)?
        .into_inner();
    let frame = read_file_frame(&mut rx).await?.ok_or(ErrorCode::NotFound)?;
    let id = frame.transfer_id;
    let result = async {
        let Some(File::Offer(offer)) = frame.body else {
            return Err(ErrorCode::InvalidFrame);
        };
        let context = bound.peer().context();
        if bound.peer().peer_id() != target.sender
            || context.network_id != target.network
            || context.session_id != target.session
            || offer.size != target.size
            || offer.sha256.as_ref() != target.sha256
        {
            return Err(ErrorCode::Forbidden);
        }
        let check = || live_file_acl(trust, bound.peer());
        let stats = receive_resumable_checked(
            &mut rx,
            &mut tx,
            id,
            target.sender,
            &offer,
            (&mut target.stage, &mut target.binding),
            check,
        )
        .await?;
        check()?;
        publish(target.stage).await?;
        Ok(stats)
    }
    .await;
    match result {
        Ok(stats) => {
            put(&mut tx, id, File::Complete(())).await?;
            tx.shutdown().await.map_err(io_error)?;
            Ok(stats)
        }
        Err(reason) => {
            let _ = put(&mut tx, id, File::Cancel(reason as i32)).await;
            let _ = tx.shutdown().await;
            Err(reason)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn approved_manifest_size_and_global_budget_are_bounded() {
        let max_chunks = APPROVED_HASH_BYTES / SHA256_LEN;
        let max_size = max_chunks as u64 * u64::from(CHUNK_SIZE);
        assert_eq!(ApprovedChunks::count(0), Ok(0));
        assert_eq!(ApprovedChunks::count(max_size), Ok(max_chunks));
        assert_eq!(
            ApprovedChunks::count(max_size + 1),
            Err(ErrorCode::InvalidLength)
        );

        let capacity = APPROVED_HASH_BYTES / APPROVED_HASH_UNIT;
        let all = APPROVED_HASH_BUDGET
            .try_acquire_many(capacity as u32)
            .unwrap();
        assert!(matches!(ApprovedChunks::reserve(1), Err(ErrorCode::Busy)));
        drop(all);
        let proof = ApprovedChunks::reserve(1).unwrap();
        assert_eq!(APPROVED_HASH_BUDGET.available_permits(), capacity - 1);
        drop(proof);
        assert_eq!(APPROVED_HASH_BUDGET.available_permits(), capacity);
    }
}

use super::state::{
    MAX_LANE_PIPELINE_DEPTH, ProgressWatchdog, effective_idle_timeout, sleep_until_opt,
};
pub(super) use crate::receiver::validate_offer;
use crate::{
    budget::DeviceTransferBudget,
    receive_frame,
    storage::{chunk_len, file_identity, total_chunks},
    write_file_frame_no_flush,
};
use ara_proto::{
    ErrorCode,
    file::{BLOCK_SIZE, Block, CHUNK_SIZE, ChunkRange, File, FileMessage, ManifestPage},
    file_v2::DataStreamHeader,
};
use bytes::{Bytes, BytesMut};
use sha2::{Digest, Sha256};
use std::{
    collections::VecDeque,
    io::SeekFrom,
    path::Path,
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::{
    fs,
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    sync::{mpsc, watch},
};

pub(super) fn open_verified_source_file(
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

/// Single-pass pre-hash reserving manifest budget before allocation and checking `is_cancelled`
/// before every chunk read. Rewinds `file` back to offset 0 before returning.
pub fn prehash_file_and_chunks_cancelable(
    file: &mut std::fs::File,
    budget: &Arc<DeviceTransferBudget>,
    is_cancelled: impl Fn() -> bool,
) -> Result<(PrehashedFile, crate::budget::MemoryReservationGuard), ErrorCode> {
    use std::io::{Read as _, Seek as _};
    let meta = file.metadata().map_err(|_| ErrorCode::Unspecified)?;
    if !meta.is_file() {
        return Err(ErrorCode::Forbidden);
    }
    let size = meta.len();
    file.seek(SeekFrom::Start(0))
        .map_err(|_| ErrorCode::Unspecified)?;
    let chunks = total_chunks(size);
    let hash_bytes = chunks.checked_mul(32).ok_or(ErrorCode::InvalidLength)?;
    let hash_guard = budget.try_reserve_manifest(hash_bytes)?;
    let mut hashes = Vec::new();
    hashes
        .try_reserve_exact(chunks as usize)
        .map_err(|_| ErrorCode::Busy)?;
    let mut full = Sha256::new();
    let mut buf = vec![0u8; size.min(u64::from(CHUNK_SIZE)) as usize];
    let mut remaining = size;
    while remaining > 0 {
        if is_cancelled() {
            return Err(ErrorCode::Unspecified);
        }
        let n = remaining.min(u64::from(CHUNK_SIZE)) as usize;
        file.read_exact(&mut buf[..n])
            .map_err(|_| ErrorCode::Unspecified)?;
        full.update(&buf[..n]);
        hashes.push(Sha256::digest(&buf[..n]).into());
        remaining -= n as u64;
    }
    file.seek(SeekFrom::Start(0))
        .map_err(|_| ErrorCode::Unspecified)?;
    Ok(((size, full.finalize().into(), hashes), hash_guard))
}

pub(super) async fn prehash_source(
    path: &Path,
    expected_size: u64,
    expected_sha256: &[u8],
    expected_source_id: Option<crate::storage::FileIdentity>,
    precomputed: Option<Arc<Vec<[u8; 32]>>>,
    precomputed_guard: Option<crate::budget::MemoryReservationGuard>,
    budget: &Arc<DeviceTransferBudget>,
    authorize: &(impl Fn() -> Result<(), ErrorCode> + Sync + ?Sized),
) -> Result<
    (
        crate::storage::FileIdentity,
        Arc<Vec<[u8; 32]>>,
        crate::budget::MemoryReservationGuard,
        Option<std::fs::File>,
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
    let hash_guard = match precomputed_guard {
        Some(g) if precomputed.as_ref().is_some_and(|h| h.len() as u64 == chunks) => g,
        _ => budget.try_reserve_manifest(hash_bytes)?,
    };
    if let Some(hashes) = precomputed
        && hashes.len() as u64 == chunks
    {
        authorize()?;
        return Ok((source_id, hashes, hash_guard, None));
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
    Ok((source_id, Arc::new(hashes), hash_guard, Some(std_check)))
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

    fn apply_peer_credit(&mut self, limit: u64) -> Result<(), ErrorCode> {
        if limit == 0 {
            self.paused = true;
            return Ok(());
        }
        if limit < self.high_water {
            return Err(ErrorCode::InvalidFrame);
        }
        self.high_water = limit;
        self.paused = false;
        Ok(())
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
async fn handle_lane_frame(
    frame: Result<Option<FileMessage>, ErrorCode>,
    transfer_id: u64,
    lane: u8,
    pending_acks: &mut VecDeque<(u64, usize)>,
    credit: &mut SenderLaneCredit,
    watchdog: &mut ProgressWatchdog,
    done_tx: &mpsc::Sender<(u8, u64, Result<u64, ErrorCode>)>,
    block_progress_notify: &Arc<tokio::sync::Notify>,
    remote_cancel_flag: Option<&Arc<std::sync::atomic::AtomicBool>>,
) -> Result<(), ErrorCode> {
    let msg = frame?.ok_or(ErrorCode::NotFound)?;
    if msg.transfer_id != transfer_id {
        return Err(ErrorCode::InvalidFrame);
    }
    match msg.body {
        Some(File::HaveRanges(h)) => {
            let Some((ack_chunk, ack_len)) = pending_acks.pop_front() else {
                return Err(ErrorCode::InvalidFrame);
            };
            if h.persisted
                != [ChunkRange {
                    start: ack_chunk,
                    end_exclusive: ack_chunk + 1,
                }]
            {
                return Err(ErrorCode::InvalidFrame);
            }
            watchdog.record_progress(Instant::now());
            if done_tx
                .send((lane, ack_chunk, Ok(ack_len as u64)))
                .await
                .is_err()
            {
                return Err(ErrorCode::NotFound);
            }
        }
        Some(File::FileCredit(limit)) => {
            let prev_h = credit.high_water;
            credit.apply_peer_credit(limit)?;
            // Only a strict credit increase resets the idle watchdog.
            if limit > prev_h {
                watchdog.record_progress(Instant::now());
                block_progress_notify.notify_one();
            }
        }
        Some(File::Cancel(code)) => {
            return Err(super::wire::handle_remote_cancel(code, remote_cancel_flag));
        }
        _ => return Err(ErrorCode::InvalidFrame),
    }
    Ok(())
}

#[expect(clippy::too_many_arguments)]
pub(super) async fn send_lane_worker(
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
    block_progress_notify: Arc<tokio::sync::Notify>,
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
                Ok(c) => c,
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
                                Some(c) => c,
                                None => {
                                    work_closed = true;
                                    continue;
                                }
                            },
                        }
                    } else {
                        tx.flush().await.map_err(|_| ErrorCode::NotFound)?;
                        watchdog.set_idle_timeout(effective_idle_timeout(
                            idle_timeout,
                            rate_limit_bytes_per_sec.as_ref(),
                        ));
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
                                Some(c) => c,
                                None => {
                                    work_closed = true;
                                    continue;
                                }
                            },
                            frame = receive_frame(&mut rx, &mut lane_pending) => {
                                handle_lane_frame(
                                    frame,
                                    transfer_id,
                                    lane,
                                    &mut pending_acks,
                                    &mut credit,
                                    &mut watchdog,
                                    &done_tx,
                                    &block_progress_notify,
                                    remote_cancel_flag.as_ref(),
                                )
                                .await?;
                                continue;
                            }
                        }
                    }
                }
            }
        } else {
            tx.flush().await.map_err(|_| ErrorCode::NotFound)?;
            watchdog.set_idle_timeout(effective_idle_timeout(
                idle_timeout,
                rate_limit_bytes_per_sec.as_ref(),
            ));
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
                    handle_lane_frame(
                        frame,
                        transfer_id,
                        lane,
                        &mut pending_acks,
                        &mut credit,
                        &mut watchdog,
                        &done_tx,
                        &block_progress_notify,
                        remote_cancel_flag.as_ref(),
                    )
                    .await?;
                    continue;
                }
            }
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
                watchdog.set_idle_timeout(effective_idle_timeout(
                    idle_timeout,
                    rate_limit_bytes_per_sec.as_ref(),
                ));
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
                        handle_lane_frame(
                            frame,
                            transfer_id,
                            lane,
                            &mut pending_acks,
                            &mut credit,
                            &mut watchdog,
                            &done_tx,
                            &block_progress_notify,
                            remote_cancel_flag.as_ref(),
                        )
                        .await?;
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
            if let Some(limit) = &rate_limit_bytes_per_sec {
                tokio::select! {
                    _=cancel_rx.changed()=>return Err(ErrorCode::Unspecified),
                    _=budget.pace(blen,limit)=>{}
                }
            }
            write_file_frame_no_flush(&mut tx, &block).await?;
            if rate_limit_bytes_per_sec
                .as_ref()
                .is_some_and(|r| r.load(std::sync::atomic::Ordering::Relaxed) > 0)
            {
                tx.flush().await.map_err(|_| ErrorCode::NotFound)?;
            }
            lane_sent = required_high_water;
            offset += blen;
            watchdog.record_progress(Instant::now());
            block_progress_notify.notify_one();
        }

        pending_acks.push_back((next_chunk, clen));
    }

    tx.shutdown().await.map_err(|_| ErrorCode::NotFound)?;
    Ok(())
}

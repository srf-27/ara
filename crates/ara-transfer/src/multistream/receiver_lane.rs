use super::state::BATCH_CHECKPOINT_BYTES;
use crate::{
    budget::{DeviceTransferBudget, LaneCreditLedger},
    receive_frame,
    storage::{CommitPolicy, PageBitmap, ReceiverTaskStore, StagingWriter, block_len, chunk_len},
    write_file_frame,
};
use ara_proto::{
    ErrorCode,
    file::{CHUNK_SIZE, ChunkRange, File, FileMessage, HaveRanges},
};
use bytes::BytesMut;
use std::sync::{Arc, Mutex};
use tokio::{
    io::{AsyncRead, AsyncWrite, AsyncWriteExt},
    sync::watch,
};

pub(super) struct SharedPageState {
    pub(super) store: Option<ReceiverTaskStore>,
    pub(super) bitmap: Option<PageBitmap>,
    pub(super) staging_writer: Option<StagingWriter>,
    pub(super) dirty_bytes: u64,
    pub(super) dirty_chunks: usize,
    pub(super) missing: std::collections::HashSet<u64>,
    pub(super) in_flight_chunks: usize,
    pub(super) page_done_notify: Arc<tokio::sync::Notify>,
    pub(super) hashes: Vec<u8>,
    pub(super) first_chunk: u64,
    pub(super) transferred: u64,
    pub(super) persisted_transferred: u64,
    pub(super) progress_bytes: Option<Arc<std::sync::atomic::AtomicU64>>,
    pub(super) progress_base: u64,
    pub(super) wire_bytes: Option<Arc<std::sync::atomic::AtomicU64>>,
    pub(super) wire_base: u64,
}

pub(super) async fn checkpoint_if_dirty(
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
    res?;
    if let Some(bmp) = st.bitmap.as_mut() {
        bmp.commit_seq = bmp_snapshot.commit_seq;
    }
    st.dirty_chunks = st.dirty_chunks.saturating_sub(snap_chunks);
    st.dirty_bytes = st.dirty_bytes.saturating_sub(snap_bytes);
    st.persisted_transferred = st.persisted_transferred.saturating_add(snap_bytes);
    if let Some(counter) = &st.progress_bytes {
        counter.store(
            st.progress_base.saturating_add(st.persisted_transferred),
            std::sync::atomic::Ordering::Release,
        );
    }
    if let Some(wc) = &st.wire_bytes {
        wc.store(
            st.wire_base.saturating_add(st.persisted_transferred),
            std::sync::atomic::Ordering::Release,
        );
    }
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

#[expect(clippy::too_many_arguments)]
pub(super) async fn receive_lane_worker(
    mut rx: Box<dyn AsyncRead + Send + Unpin>,
    mut tx: Box<dyn AsyncWrite + Send + Unpin>,
    transfer_id: u64,
    scheduler_task_id: u64,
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
                if !batched {
                    blocks_meta.push((b.offset, b.data.len()));
                }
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
                ReceiverTaskStore::write_chunk_positional_mapped(
                    &writer,
                    expected_size,
                    chunk,
                    &expected_hash,
                    &chunk_data,
                )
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
                st.persisted_transferred = st.persisted_transferred.saturating_add(n as u64);
                if let Some(counter) = &st.progress_bytes {
                    counter.store(
                        st.progress_base.saturating_add(st.persisted_transferred),
                        std::sync::atomic::Ordering::Release,
                    );
                }
                if let Some(wc) = &st.wire_bytes {
                    wc.store(
                        st.wire_base.saturating_add(st.persisted_transferred),
                        std::sync::atomic::Ordering::Release,
                    );
                }
                if let Some(wc) = &st.wire_bytes {
                    wc.store(
                        st.wire_base.saturating_add(st.persisted_transferred),
                        std::sync::atomic::Ordering::Release,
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

use super::{
    sender_lane::{open_verified_source_file, prehash_source, send_lane_worker, validate_offer},
    state::{
        AttemptPauseState, ControlSignal, MAX_LANE_PIPELINE_DEPTH, MissingChunkMap,
        MultistreamConfig, MultistreamSource, ProgressFeedbackValidator, ProgressWatchdog,
        effective_idle_timeout, sleep_until_opt,
    },
    wire::{
        MultistreamTransport, handle_local_ctrl_signal, handle_remote_cancel,
        handle_remote_pause_action, read_coord_frame, recv_ctrl, write_coord_frame,
    },
};
use crate::{
    ResumeStats,
    budget::DeviceTransferBudget,
    storage::{CommitPolicy, chunk_len, page_chunk_count, total_chunks, total_pages},
};
use ara_proto::{
    ErrorCode,
    file::{File, FileMessage, ManifestPage},
    file_v2::{
        CHUNKS_PER_PAGE, CoordFrame, CoordLaneReply, CoordStreamHeader, CoordV2Action,
        CoordV2Record, MAX_LANES,
    },
};
use bytes::{Bytes, BytesMut};
use std::{collections::VecDeque, sync::Arc, time::Instant};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    sync::{mpsc, watch},
    task::JoinSet,
};

async fn read_post_reply_frame<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    coord_rx: &mut R,
    coord_tx: &mut W,
    coord_pending: &mut BytesMut,
    ctrl_rx: &mut Option<mpsc::Receiver<ControlSignal>>,
    pending_local_pause: &mut bool,
    transfer_id: u64,
    offer_deadline: Option<tokio::time::Instant>,
) -> Result<CoordFrame, ErrorCode> {
    loop {
        let sleep_fut = async {
            match offer_deadline {
                Some(deadline) => tokio::time::sleep_until(deadline).await,
                None => std::future::pending::<()>().await,
            }
        };
        tokio::select! {
            biased;
            sig = recv_ctrl(ctrl_rx) => match sig {
                None | Some(ControlSignal::Cancel) => {
                    let _ = write_coord_frame(
                        coord_tx,
                        &CoordFrame::V1(FileMessage {
                            transfer_id,
                            body: Some(File::Cancel(ErrorCode::Unspecified as i32)),
                        }),
                    )
                    .await;
                    let _ = coord_tx.shutdown().await;
                    return Err(ErrorCode::Unspecified);
                }
                Some(ControlSignal::Pause) => *pending_local_pause = true,
                Some(ControlSignal::Resume) => *pending_local_pause = false,
            },
            () = sleep_fut => {
                let _ = write_coord_frame(
                    coord_tx,
                    &CoordFrame::V1(FileMessage {
                        transfer_id,
                        body: Some(File::Cancel(ErrorCode::Expired as i32)),
                    }),
                )
                .await;
                let _ = coord_tx.shutdown().await;
                return Err(ErrorCode::Expired);
            }
            res = read_coord_frame(coord_rx, coord_pending, false) => {
                return res?.ok_or(ErrorCode::InvalidFrame);
            }
        }
    }
}

fn propagate_lane_cancel(
    err: ErrorCode,
    lane_remote_cancel: &std::sync::atomic::AtomicBool,
    remote_cancel_flag: Option<&Arc<std::sync::atomic::AtomicBool>>,
) -> ErrorCode {
    if err == ErrorCode::Unspecified
        && lane_remote_cancel.load(std::sync::atomic::Ordering::Acquire)
        && let Some(flag) = remote_cancel_flag
    {
        flag.store(true, std::sync::atomic::Ordering::Release);
    }
    err
}

pub struct MultistreamSender {
    budget: Arc<DeviceTransferBudget>,
    config: MultistreamConfig,
    progress_bytes: Option<Arc<std::sync::atomic::AtomicU64>>,
    wire_bytes: Option<Arc<std::sync::atomic::AtomicU64>>,
    expected_source_identity: Option<crate::storage::FileIdentity>,
    precomputed_chunk_hashes: Option<Arc<Vec<[u8; 32]>>>,
    precomputed_manifest_guard:
        Option<std::sync::Mutex<Option<crate::budget::MemoryReservationGuard>>>,
    offer_pending: Option<Arc<std::sync::atomic::AtomicBool>>,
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
            wire_bytes: None,
            expected_source_identity: None,
            precomputed_chunk_hashes: None,
            precomputed_manifest_guard: None,
            offer_pending: None,
            rate_limit_bytes_per_sec: None,
            remote_pause_hook: None,
            remote_cancel_flag: None,
        }
    }

    pub fn with_progress_counter(mut self, counter: Arc<std::sync::atomic::AtomicU64>) -> Self {
        self.progress_bytes = Some(counter);
        self
    }

    pub fn with_wire_bytes_counter(mut self, counter: Arc<std::sync::atomic::AtomicU64>) -> Self {
        self.wire_bytes = Some(counter);
        self
    }

    pub fn with_expected_source_identity(mut self, identity: crate::storage::FileIdentity) -> Self {
        self.expected_source_identity = Some(identity);
        self
    }

    pub fn with_precomputed_chunk_hashes(mut self, hashes: Vec<[u8; 32]>) -> Self {
        self.precomputed_chunk_hashes = Some(Arc::new(hashes));
        self
    }

    pub fn with_precomputed_chunk_hashes_guarded(
        mut self,
        hashes: Vec<[u8; 32]>,
        guard: crate::budget::MemoryReservationGuard,
    ) -> Self {
        self.precomputed_chunk_hashes = Some(Arc::new(hashes));
        self.precomputed_manifest_guard = Some(std::sync::Mutex::new(Some(guard)));
        self
    }

    pub fn with_offer_pending(mut self, pending: Arc<std::sync::atomic::AtomicBool>) -> Self {
        self.offer_pending = Some(pending);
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

        let precomputed_guard = self
            .precomputed_manifest_guard
            .as_ref()
            .and_then(|m| m.lock().unwrap_or_else(|e| e.into_inner()).take());
        let (source_id, chunk_hashes, _hash_guard, verified_file) = prehash_source(
            &source.source_path,
            source.offer.size,
            &source.offer.sha256,
            self.expected_source_identity,
            self.precomputed_chunk_hashes.clone(),
            precomputed_guard,
            &self.budget,
            &*authorize,
        )
        .await?;
        let source_file = Arc::new(match verified_file {
            Some(file) => file,
            None => open_verified_source_file(&source.source_path, source_id, source.offer.size)?,
        });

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
        let mut pending_local_pause = false;
        let offer_deadline = self
            .config
            .offer_timeout
            .map(|d| tokio::time::Instant::now() + d);
        loop {
            let sleep_fut = async {
                match offer_deadline {
                    Some(deadline) => tokio::time::sleep_until(deadline).await,
                    None => std::future::pending::<()>().await,
                }
            };
            tokio::select! {
                biased;
                sig = recv_ctrl(&mut ctrl_rx) => match sig {
                    None | Some(ControlSignal::Cancel) => {
                        let _ = write_coord_frame(
                            &mut coord_tx,
                            &CoordFrame::V1(FileMessage {
                                transfer_id,
                                body: Some(File::Cancel(ErrorCode::Unspecified as i32)),
                            }),
                        )
                        .await;
                        let _ = coord_tx.shutdown().await;
                        return Err(ErrorCode::Unspecified);
                    }
                    Some(ControlSignal::Pause) => {
                        pending_local_pause = true;
                        continue;
                    }
                    Some(ControlSignal::Resume) => {
                        pending_local_pause = false;
                        continue;
                    }
                },
                () = sleep_fut => {
                    let _ = write_coord_frame(
                        &mut coord_tx,
                        &CoordFrame::V1(FileMessage {
                            transfer_id,
                            body: Some(File::Cancel(ErrorCode::Expired as i32)),
                        }),
                    )
                    .await;
                    let _ = coord_tx.shutdown().await;
                    return Err(ErrorCode::Expired);
                }
                res = coord_rx.read_exact(&mut reply_byte) => {
                    res.map_err(|_| ErrorCode::InvalidLength)?;
                    break;
                }
            }
        }
        let reply = CoordLaneReply::decode_reply(reply_byte[0], source.lane_pref.requested)?;
        let agreed_lanes = match reply {
            CoordLaneReply::Zero => {
                let frame = read_post_reply_frame(
                    &mut coord_rx,
                    &mut coord_tx,
                    &mut coord_pending,
                    &mut ctrl_rx,
                    &mut pending_local_pause,
                    transfer_id,
                    offer_deadline,
                )
                .await?;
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
                    }) => Err(handle_remote_cancel(code, self.remote_cancel_flag.as_ref())),
                    _ => Err(ErrorCode::InvalidFrame),
                };
            }
            CoordLaneReply::Agreed(n) => {
                if let Some(flag) = &self.offer_pending {
                    flag.store(false, std::sync::atomic::Ordering::Release);
                }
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
                let frame = read_post_reply_frame(
                    &mut coord_rx,
                    &mut coord_tx,
                    &mut coord_pending,
                    &mut ctrl_rx,
                    &mut pending_local_pause,
                    transfer_id,
                    offer_deadline,
                )
                .await?;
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
        let block_progress_notify = Arc::new(tokio::sync::Notify::new());
        let mut watchdog = ProgressWatchdog::new(
            effective_idle_timeout(
                self.config.idle_timeout,
                self.rate_limit_bytes_per_sec.as_ref(),
            ),
            self.config.hard_deadline,
            Instant::now(),
        );
        if pending_local_pause {
            pause_state.apply_local_pause(true)?;
            let _ = paused_tx.send(true);
            watchdog.set_task_paused(true, Instant::now());
            if let Some(hook) = &self.remote_pause_hook {
                hook(true);
            }
            write_coord_frame(
                &mut coord_tx,
                &CoordFrame::V2 {
                    transfer_id,
                    record: CoordV2Record::pause(),
                },
            )
            .await?;
        }
        let mut progress_validator = ProgressFeedbackValidator::new(source.offer.size);
        let mut stats = ResumeStats::default();

        // Persistent pool of opened lane workers (opened lazily only when a missing chunk is assigned).
        let mut lane_senders: Vec<Option<mpsc::Sender<u64>>> =
            vec![None; usize::from(agreed_lanes)];
        let mut lane_acked: Vec<u64> = vec![0; usize::from(agreed_lanes)];
        let (done_tx, mut done_rx) = mpsc::channel::<(u8, u64, Result<u64, ErrorCode>)>(
            MAX_LANES as usize * MAX_LANE_PIPELINE_DEPTH * 2,
        );
        let lane_remote_cancel = Arc::new(std::sync::atomic::AtomicBool::new(false));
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
                    sig = recv_ctrl(&mut ctrl_rx) => {
                        handle_local_ctrl_signal(
                            sig,
                            true,
                            false,
                            transfer_id,
                            &mut pause_state,
                            &paused_tx,
                            self.remote_pause_hook.as_ref(),
                            &mut watchdog,
                            &mut coord_tx,
                        )
                        .await?;
                    }
                    _ = sleep_until_opt(deadline) => {
                        if watchdog.is_expired(Instant::now()) {
                            return Err(ErrorCode::Expired);
                        }
                    }
                    joined = workers.join_next(), if !workers.is_empty() => {
                        if let Some(res) = joined {
                            let worker_err = match res {
                                Ok(Ok(())) => ErrorCode::NotFound,
                                Ok(Err(e)) => propagate_lane_cancel(
                                    e,
                                    &lane_remote_cancel,
                                    self.remote_cancel_flag.as_ref(),
                                ),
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
                                return Err(handle_remote_cancel(code, self.remote_cancel_flag.as_ref()));
                            }
                            CoordFrame::V2 { record, .. } => match record.validate()? {
                                action @ (CoordV2Action::Pause | CoordV2Action::Resume) => {
                                    handle_remote_pause_action(
                                        action,
                                        &mut pause_state,
                                        Some(&paused_tx),
                                        self.remote_pause_hook.as_ref(),
                                        &mut watchdog,
                                    )?;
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
                    let worker_block_notify = block_progress_notify.clone();
                    let worker_remote_cancel = Some(lane_remote_cancel.clone());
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
                            worker_block_notify,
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
                watchdog.set_idle_timeout(effective_idle_timeout(
                    self.config.idle_timeout,
                    self.rate_limit_bytes_per_sec.as_ref(),
                ));
                let deadline = watchdog.next_deadline();
                tokio::select! {
                    biased;
                    _ = block_progress_notify.notified() => {
                        watchdog.record_progress(Instant::now());
                    }
                    sig = recv_ctrl(&mut ctrl_rx) => {
                        handle_local_ctrl_signal(
                            sig,
                            true,
                            false,
                            transfer_id,
                            &mut pause_state,
                            &paused_tx,
                            self.remote_pause_hook.as_ref(),
                            &mut watchdog,
                            &mut coord_tx,
                        )
                        .await?;
                    }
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
                        if let Some(wc) = &self.wire_bytes {
                            wc.store(stats.transferred, std::sync::atomic::Ordering::Relaxed);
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
                                Ok(Err(e)) => propagate_lane_cancel(
                                    e,
                                    &lane_remote_cancel,
                                    self.remote_cancel_flag.as_ref(),
                                ),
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
                                return Err(handle_remote_cancel(code, self.remote_cancel_flag.as_ref()));
                            }
                            CoordFrame::V2 { record, .. } => {
                                handle_remote_pause_action(
                                    record.validate()?,
                                    &mut pause_state,
                                    Some(&paused_tx),
                                    self.remote_pause_hook.as_ref(),
                                    &mut watchdog,
                                )?;
                            }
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
                sig = recv_ctrl(&mut ctrl_rx) => {
                    if !matches!(sig, Some(ControlSignal::Pause)) {
                        handle_local_ctrl_signal(
                            sig,
                            true,
                            false,
                            transfer_id,
                            &mut pause_state,
                            &paused_tx,
                            self.remote_pause_hook.as_ref(),
                            &mut watchdog,
                            &mut coord_tx,
                        )
                        .await?;
                    }
                }
                _ = sleep_until_opt(deadline) => {
                    if watchdog.is_expired(Instant::now()) {
                        return Err(ErrorCode::Expired);
                    }
                }
                joined = workers.join_next(), if !workers.is_empty() => {
                    if let Some(res) = joined {
                        let worker_err = match res {
                            Ok(Ok(())) => ErrorCode::NotFound,
                            Ok(Err(e)) => propagate_lane_cancel(
                                e,
                                &lane_remote_cancel,
                                self.remote_cancel_flag.as_ref(),
                            ),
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
                        CoordFrame::V2 { record, .. } => {
                            handle_remote_pause_action(
                                record.validate()?,
                                &mut pause_state,
                                Some(&paused_tx),
                                self.remote_pause_hook.as_ref(),
                                &mut watchdog,
                            )?;
                        }
                        CoordFrame::V1(FileMessage { body: Some(File::Cancel(code)), .. }) => {
                            return Err(handle_remote_cancel(code, self.remote_cancel_flag.as_ref()));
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
            let res = joined.map_err(|_| ErrorCode::Unspecified)?;
            if let Err(e) = res {
                return Err(propagate_lane_cancel(
                    e,
                    &lane_remote_cancel,
                    self.remote_cancel_flag.as_ref(),
                ));
            }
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
                sig = recv_ctrl(&mut ctrl_rx) => {
                    handle_local_ctrl_signal(
                        sig,
                        true,
                        true,
                        transfer_id,
                        &mut pause_state,
                        &paused_tx,
                        self.remote_pause_hook.as_ref(),
                        &mut watchdog,
                        &mut coord_tx,
                    )
                    .await?;
                }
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
                            return Err(handle_remote_cancel(code, self.remote_cancel_flag.as_ref()));
                        }
                        CoordFrame::V2 { record, .. } => match record.validate()? {
                            action @ CoordV2Action::FinalVerifyProgress => {
                                progress_validator.validate(action, record.value, true)?;
                                watchdog.record_progress(Instant::now());
                            }
                            action @ (CoordV2Action::Pause | CoordV2Action::Resume) => {
                                handle_remote_pause_action(
                                    action,
                                    &mut pause_state,
                                    None,
                                    self.remote_pause_hook.as_ref(),
                                    &mut watchdog,
                                )?;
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

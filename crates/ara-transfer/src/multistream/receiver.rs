use super::{
    receiver_lane::{SharedPageState, checkpoint_if_dirty, receive_lane_worker},
    sender_lane::validate_offer,
    state::{
        AttemptPauseState, BATCH_CHECKPOINT_INTERVAL, ControlSignal, MultistreamConfig,
        MultistreamTarget, ProgressWatchdog, ReceiveOutcome, sleep_until_opt,
    },
    wire::{
        MultistreamTransport, handle_local_ctrl_signal, handle_remote_cancel,
        handle_remote_pause_action, read_coord_frame, read_exact_header, recv_ctrl,
        recv_ctrl_or_closed, send_pre_accept_cancel, write_coord_frame,
    },
};
use crate::{
    ResumeStats,
    budget::DeviceTransferBudget,
    storage::{
        CommitPolicy, METADATA_OVERHEAD_BYTES, PublishCommitGate, ReceiverTaskStore,
        StoreRecoveryState, page_chunk_count, total_chunks, total_pages,
    },
};
use ara_proto::{
    ErrorCode,
    file::{File, FileMessage, HaveRanges},
    file_v2::{
        CHUNKS_PER_PAGE, CoordFrame, CoordLaneReply, CoordStreamHeader, CoordV2Record,
        DataStreamHeader, MAX_LANES,
    },
};
use bytes::BytesMut;
use std::{
    sync::{Arc, Mutex},
    time::Instant,
};
use tokio::{
    io::AsyncWriteExt,
    sync::{mpsc, watch},
    task::JoinSet,
};

fn wire_failure_code(err: ErrorCode) -> ErrorCode {
    // Reserve ErrorCode::Unspecified on File::Cancel strictly for explicit user cancel/decline.
    match err {
        ErrorCode::Unspecified => ErrorCode::Busy,
        other => other,
    }
}

pub struct MultistreamReceiver {
    budget: Arc<DeviceTransferBudget>,
    config: MultistreamConfig,
    progress_bytes: Option<Arc<std::sync::atomic::AtomicU64>>,
    wire_bytes: Option<Arc<std::sync::atomic::AtomicU64>>,
    remote_pause_hook: Option<Arc<dyn Fn(bool) + Send + Sync>>,
    remote_cancel_flag: Option<Arc<std::sync::atomic::AtomicBool>>,
    publish_gate: Option<Arc<PublishCommitGate>>,
    receipt_confirm_only: bool,
}

impl MultistreamReceiver {
    pub fn new(budget: Arc<DeviceTransferBudget>, config: MultistreamConfig) -> Self {
        Self {
            budget,
            config,
            progress_bytes: None,
            wire_bytes: None,
            remote_pause_hook: None,
            remote_cancel_flag: None,
            publish_gate: None,
            receipt_confirm_only: false,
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

    pub fn with_remote_pause_hook(mut self, hook: Arc<dyn Fn(bool) + Send + Sync>) -> Self {
        self.remote_pause_hook = Some(hook);
        self
    }

    pub fn with_remote_cancel_flag(mut self, flag: Arc<std::sync::atomic::AtomicBool>) -> Self {
        self.remote_cancel_flag = Some(flag);
        self
    }

    pub fn with_publish_gate(mut self, gate: Arc<PublishCommitGate>) -> Self {
        self.publish_gate = Some(gate);
        self
    }

    pub fn with_receipt_confirm_only(mut self, enabled: bool) -> Self {
        self.receipt_confirm_only = enabled;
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
            send_pre_accept_cancel(&mut coord_tx, hdr.transfer_id, ErrorCode::Forbidden).await;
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
            send_pre_accept_cancel(&mut coord_tx, hdr.transfer_id, ErrorCode::Forbidden).await;
            return Err(ErrorCode::Forbidden);
        }

        let _task_slot = match self.budget.try_admit_task(target.task_key) {
            Ok(slot) => slot,
            Err(err) => {
                send_pre_accept_cancel(&mut coord_tx, hdr.transfer_id, wire_failure_code(err))
                    .await;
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
                send_pre_accept_cancel(&mut coord_tx, hdr.transfer_id, wire_failure_code(err))
                    .await;
                return Err(err);
            }
        };

        let reconcile_res = if self.receipt_confirm_only {
            store.reconcile_on_open_readonly(&target.dest_path)
        } else {
            store.reconcile_on_open(&target.dest_path)
        };
        match reconcile_res {
            Ok(StoreRecoveryState::Published(_)) => {
                if let Err(err) = authorize() {
                    send_pre_accept_cancel(&mut coord_tx, hdr.transfer_id, wire_failure_code(err))
                        .await;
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
                if let Some(counter) = &self.progress_bytes {
                    counter.store(target.size, std::sync::atomic::Ordering::Release);
                }
                return Ok(ReceiveOutcome::AlreadyPublished);
            }
            Ok(StoreRecoveryState::PublishConflict) => {
                send_pre_accept_cancel(&mut coord_tx, hdr.transfer_id, ErrorCode::Forbidden).await;
                return Err(ErrorCode::Forbidden);
            }
            Ok(StoreRecoveryState::Unpublished) => {
                if self.receipt_confirm_only {
                    send_pre_accept_cancel(&mut coord_tx, hdr.transfer_id, ErrorCode::Forbidden)
                        .await;
                    return Err(ErrorCode::Forbidden);
                }
            }
            Err(err) => {
                if self.receipt_confirm_only {
                    send_pre_accept_cancel(
                        &mut coord_tx,
                        hdr.transfer_id,
                        wire_failure_code(err),
                    )
                    .await;
                }
                return Err(err);
            }
        }

        let agreed = hdr.requested_lanes.min(target.lane_pref.requested);
        if target.lane_pref.require_exact && agreed != target.lane_pref.requested {
            send_pre_accept_cancel(&mut coord_tx, hdr.transfer_id, ErrorCode::Busy).await;
            return Err(ErrorCode::Busy);
        }

        let total_chunk_count = total_chunks(target.size);
        let needed_streams = usize::from(agreed).min(total_chunk_count as usize);
        let _stream_guard = match self.budget.try_reserve_streams(needed_streams) {
            Ok(g) => g,
            Err(err) => {
                send_pre_accept_cancel(&mut coord_tx, hdr.transfer_id, wire_failure_code(err))
                    .await;
                return Err(err);
            }
        };
        let Some(disk_needed) = target.size.checked_add(METADATA_OVERHEAD_BYTES) else {
            send_pre_accept_cancel(&mut coord_tx, hdr.transfer_id, ErrorCode::InvalidLength).await;
            return Err(ErrorCode::InvalidLength);
        };
        let existing_bytes = store
            .dir_disk_usage_bytes()
            .min(self.budget.disk_persisted());
        let reserve_bytes = disk_needed.saturating_sub(existing_bytes);
        let _disk_guard = match self.budget.try_reserve_disk_quota(reserve_bytes) {
            Ok(g) => g,
            Err(err) => {
                send_pre_accept_cancel(&mut coord_tx, hdr.transfer_id, wire_failure_code(err))
                    .await;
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
        let mut local_cancelled = false;
        let mut remote_cancelled = false;
        let result: Result<ReceiveOutcome, ErrorCode> = async {
            let pages = total_pages(target.size);
        for page_index in 0..pages {
            let store_take = store_opt.take().ok_or(ErrorCode::InvalidFrame)?;
            // Receive page manifest while honoring pause/resume/cancel & watchdog.
            let page = loop {
                let deadline = watchdog.next_deadline();
                tokio::select! {
                    biased;
                    sig = recv_ctrl(&mut ctrl_rx) => {
                        if matches!(sig, Some(ControlSignal::Cancel)) {
                            local_cancelled = true;
                        }
                        handle_local_ctrl_signal(
                            sig,
                            false,
                            false,
                            hdr.transfer_id,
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
                                remote_cancelled = true;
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
                    st.missing = missing_vec.into_iter().collect();
                    st.in_flight_chunks = 0;
                    st.hashes = page.hashes.to_vec();
                    st.first_chunk = first_chunk;
                    st.transferred = 0;
                    st.persisted_transferred = 0;
                    st.progress_bytes = self.progress_bytes.clone();
                    st.progress_base = reused_total.saturating_add(transferred_total);
                    st.wire_bytes = self.wire_bytes.clone();
                    st.wire_base = transferred_total;
                    existing.clone()
                }
                None => {
                    let arc = Arc::new(Mutex::new(SharedPageState {
                        store: Some(store_local),
                        bitmap: Some(bitmap),
                        staging_writer: staging_writer_new,
                        dirty_bytes: 0,
                        dirty_chunks: 0,
                        missing: missing_vec.into_iter().collect(),
                        in_flight_chunks: 0,
                        page_done_notify: page_done_notify.clone(),
                        hashes: page.hashes.to_vec(),
                        first_chunk,
                        transferred: 0,
                        persisted_transferred: 0,
                        progress_bytes: self.progress_bytes.clone(),
                        progress_base: reused_total.saturating_add(transferred_total),
                        wire_bytes: self.wire_bytes.clone(),
                        wire_base: transferred_total,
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
                tokio::select! {
                    biased;
                    sig = recv_ctrl(&mut ctrl_rx) => {
                        if matches!(sig, Some(ControlSignal::Cancel)) {
                            local_cancelled = true;
                        }
                        handle_local_ctrl_signal(
                            sig,
                            false,
                            false,
                            hdr.transfer_id,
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
                    _ = cp_timer.tick(), if commit_policy == CommitPolicy::BatchedCheckpoint => {
                        checkpoint_if_dirty(&shared, &disk_gate).await?;
                    }
                    _ = progress_notify.notified() => {
                        watchdog.record_progress(Instant::now());
                    }
                    _ = &mut page_done_notified, if !is_last_page => {}
                    accepted = transport.accept_stream(), if need_more_lanes => {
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
                        let size = target.size;
                        let tid = hdr.transfer_id;
                        workers.spawn(async move {
                            receive_lane_worker(lrx, ltx, tid, scheduler_task_id, dhdr.lane, size, sh, b, a, c, p, pn, dg, hold, commit_policy).await
                        });
                    }
                    frame = read_coord_frame(&mut coord_rx, &mut coord_pending, true), if !coord_fin => match frame? {
                        None => coord_fin = true,
                        Some(f) if f.transfer_id() != hdr.transfer_id => return Err(ErrorCode::InvalidFrame),
                        Some(CoordFrame::V1(FileMessage { body: Some(File::Cancel(code)), .. })) => {
                            remote_cancelled = true;
                            return Err(handle_remote_cancel(code, self.remote_cancel_flag.as_ref()));
                        }
                        Some(CoordFrame::V2 { record, .. }) => {
                            handle_remote_pause_action(
                                record.validate()?,
                                &mut pause_state,
                                Some(&paused_tx),
                                self.remote_pause_hook.as_ref(),
                                &mut watchdog,
                            )?;
                        }
                        Some(_) => return Err(ErrorCode::InvalidFrame),
                    },
                    joined = workers.join_next(), if !workers.is_empty() => {
                        if let Some(res) = joined {
                            res.map_err(|_| ErrorCode::Unspecified)??;
                        }
                    }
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
                sig = recv_ctrl(&mut ctrl_rx) => {
                    if matches!(sig, Some(ControlSignal::Cancel)) {
                        local_cancelled = true;
                    }
                    handle_local_ctrl_signal(
                        sig,
                        false,
                        false,
                        hdr.transfer_id,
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
                        res.map_err(|_| ErrorCode::Unspecified)??;
                    }
                }
                frame = read_coord_frame(&mut coord_rx, &mut coord_pending, true) => match frame? {
                    None => coord_fin = true,
                    Some(f) if f.transfer_id() != hdr.transfer_id => return Err(ErrorCode::InvalidFrame),
                    Some(CoordFrame::V2 { record, .. }) => {
                        handle_remote_pause_action(
                            record.validate()?,
                            &mut pause_state,
                            Some(&paused_tx),
                            self.remote_pause_hook.as_ref(),
                            &mut watchdog,
                        )?;
                    }
                    Some(CoordFrame::V1(FileMessage { body: Some(File::Cancel(code)), .. })) => {
                        remote_cancelled = true;
                        return Err(handle_remote_cancel(code, self.remote_cancel_flag.as_ref()));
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
                    local_cancelled = true;
                    let _ = write_coord_frame(
                        &mut coord_tx,
                        &CoordFrame::V1(FileMessage {
                            transfer_id: hdr.transfer_id,
                            body: Some(File::Cancel(ErrorCode::Unspecified as i32)),
                        }),
                    )
                    .await;
                    let _ = coord_tx.shutdown().await;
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
        let publish_gate = self
            .publish_gate
            .clone()
            .unwrap_or_else(|| Arc::new(PublishCommitGate::new()));
        let gate_for_task = publish_gate.clone();
        let (prog_tx, mut prog_rx) = mpsc::channel::<u64>(4);
        let publish_task = tokio::task::spawn_blocking(move || {
            let mut last_sent = Instant::now();
            let mut final_reported = 0u64;
            store.publish_verified_with_gate(
                &dest_path,
                attempt,
                Some(&gate_for_task),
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
                sig = recv_ctrl(&mut ctrl_rx), if !local_cancelled => match sig {
                    None | Some(ControlSignal::Cancel) => {
                        if publish_gate.try_cancel() {
                            local_cancelled = true;
                        }
                    }
                    Some(ControlSignal::Pause | ControlSignal::Resume) => {}
                },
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
                if let Some(counter) = &self.progress_bytes {
                    counter.store(target.size, std::sync::atomic::Ordering::Release);
                }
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
                // Destination file was never published; never leave progress at 100%.
                if let Some(counter) = &self.progress_bytes {
                    counter.store(0, std::sync::atomic::Ordering::Release);
                }
                Err(err)
            }
        }
        }
        .await;
        if let Err(err) = result {
            let _ = cancel_tx.send(true);
            if !local_cancelled && !remote_cancelled && err != ErrorCode::NotFound {
                let _ = write_coord_frame(
                    &mut coord_tx,
                    &CoordFrame::V1(FileMessage {
                        transfer_id: hdr.transfer_id,
                        body: Some(File::Cancel(wire_failure_code(err) as i32)),
                    }),
                )
                .await;
                let _ = coord_tx.shutdown().await;
            }
        }
        while workers.join_next().await.is_some() {}
        result
    }
}

use crate::{
    ChunkDispatch, ResumeStats,
    budget::BudgetConfig,
    storage::{CommitPolicy, LocalPrincipalBinding, TransferTaskKey},
};
use ara_proto::{
    ErrorCode,
    file::{ChunkRange, Offer},
    file_v2::{CHUNKS_PER_PAGE, CoordV2Action, MAX_LANES, MIN_LANES},
};
use std::{
    path::PathBuf,
    time::{Duration, Instant},
};
use tokio::sync::mpsc;

pub const DEFAULT_IDLE_TIMEOUT: Duration = Duration::from_secs(30);
pub const PROGRESS_REPORT_INTERVAL: Duration = Duration::from_secs(5);
pub(super) const BATCH_CHECKPOINT_BYTES: u64 = 32 * 1024 * 1024;
pub(super) const BATCH_CHECKPOINT_INTERVAL: Duration = Duration::from_millis(250);
pub(super) const MAX_LANE_PIPELINE_DEPTH: usize = 4;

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
    pub offer_timeout: Option<Duration>,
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
            offer_timeout: None,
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

pub(super) fn effective_idle_timeout(
    base_idle: Duration,
    rate_limit_bps: Option<&std::sync::Arc<std::sync::atomic::AtomicU64>>,
) -> Duration {
    let speed = rate_limit_bps.map_or(0, |r| r.load(std::sync::atomic::Ordering::Relaxed));
    if speed == 0 {
        return base_idle;
    }
    let allowance_secs = u64::from(ara_proto::file::BLOCK_SIZE)
        .saturating_mul(2)
        .div_ceil(speed);
    base_idle.max(Duration::from_secs(allowance_secs).min(Duration::from_secs(300)))
}

pub(super) async fn sleep_until_opt(deadline: Option<Instant>) {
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

    pub fn set_idle_timeout(&mut self, idle_timeout: Duration) {
        self.idle_timeout = idle_timeout;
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verify_existing_progress_validator_requires_cumulative_across_pages() {
        let two_gib = 2u64 * 1024 * 1024 * 1024;
        let mut v = ProgressFeedbackValidator::new(two_gib + 4 * 1024 * 1024);
        // Page 0 reports up to 2 GiB.
        assert_eq!(
            v.validate(CoordV2Action::VerifyExistingProgress, two_gib, false),
            Ok(())
        );
        // Non-cumulative page-local offset on page 1 must fail.
        assert_eq!(
            v.validate(CoordV2Action::VerifyExistingProgress, 1024 * 1024, false),
            Err(ErrorCode::InvalidFrame)
        );
        // Cumulative offset (`reused_total + page_bytes`) succeeds.
        assert_eq!(
            v.validate(
                CoordV2Action::VerifyExistingProgress,
                two_gib + 1024 * 1024,
                false
            ),
            Ok(())
        );
    }
}

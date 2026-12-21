//! Production multi-path session state machine (S3-1).
//!
//! Covers odd/even `PathId` allocation, 2D network epoch checking, candidate dial admission
//! budgets, crossed-dial round arbitration, hot/cold failover, drain limits, soft-switch
//! hysteresis, and bounded C1 v2 control-record stream framing.

use std::{
    collections::{BTreeSet, HashMap, VecDeque},
    sync::atomic::{AtomicU64, Ordering},
    time::{Duration, Instant},
};

use ara_identity::{BindContext, DeviceKey, SnapshotVerifier};
use ara_proto::{
    ErrorCode, FlowId, PathId, PeerId,
    mux::{CandidateKey, ControlRecord, PathPurpose, StreamHeader, decode_record_len},
};
use ara_transport::{BoundQuinnSession, QuinnSession};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::{
    fragment::SequenceWindow,
    path_probe::{MtuBlackHoleDetector, PathHealthState, ProbeDetector},
};

static NEXT_POOL_ID: AtomicU64 = AtomicU64::new(1);

pub const MAX_FLOW_WINDOWS_PER_PEER: usize = 256;
pub const MAX_CLOSED_FLOW_RECORDS: usize = 512;

pub const MAX_ACTIVE_PEERS: usize = 256;
pub const PER_PEER_STEADY_CONNS: usize = 3;
pub const PER_PEER_SWITCH_CONNS: usize = 4;
pub const GLOBAL_STEADY_CONNS: usize = 480;
pub const GLOBAL_RESERVED_SWITCH_CONNS: usize = 32;
pub const GLOBAL_CONNS: usize = GLOBAL_STEADY_CONNS + GLOBAL_RESERVED_SWITCH_CONNS;
pub const GLOBAL_HANDSHAKES: usize = 32;

pub const MAX_CANDIDATE_ATTEMPTS: u8 = 3;
pub const PER_CANDIDATE_TIMEOUT: Duration = Duration::from_secs(2);
pub const TOTAL_DIAL_BUDGET: Duration = Duration::from_secs(5);
pub const RETRY_BASE_MS: [u64; 2] = [100, 200];
pub const RETRY_JITTER_MAX_MS: u64 = 25;

pub const DRAIN_NORMAL: Duration = Duration::from_secs(3);
pub const DRAIN_PROGRESS_MAX: Duration = Duration::from_secs(10);
pub const DRAIN_SPLIT_MAX: Duration = Duration::from_secs(120);
pub const SOFT_SWITCH_COOLDOWN: Duration = Duration::from_secs(10);
pub const SOFT_SWITCH_WINDOWS: usize = 5;
pub const SOFT_SWITCH_STREAK: u32 = 3;

/// Monotonic per-peer `PathId` allocator obeying Contract 3 odd/even parity rules.
/// Lexicographically smaller `PeerId` emits positive odd IDs (1, 3, ...);
/// larger `PeerId` emits positive even IDs (2, 4, ...). Never wraps or reuses.
#[derive(Debug, Clone)]
pub struct PathIdAllocator {
    next: Option<u64>,
    is_odd: bool,
}

impl PathIdAllocator {
    pub fn new(local: PeerId, remote: PeerId) -> Result<Self, ErrorCode> {
        if local.0 == remote.0 {
            return Err(ErrorCode::Forbidden);
        }
        let is_odd = local.0 < remote.0;
        Ok(Self {
            next: Some(if is_odd { 1 } else { 2 }),
            is_odd,
        })
    }

    pub fn is_odd_side(&self) -> bool {
        self.is_odd
    }

    pub fn next_id(&mut self) -> Result<PathId, ErrorCode> {
        let Some(current) = self.next else {
            return Err(ErrorCode::Expired);
        };
        self.next = current.checked_add(2);
        Ok(PathId(current))
    }

    pub fn validate_initiator(
        initiator: PeerId,
        other: PeerId,
        path_id: PathId,
    ) -> Result<(), ErrorCode> {
        if initiator.0 == other.0 {
            return Err(ErrorCode::Forbidden);
        }
        if path_id.0 == 0 {
            return Err(ErrorCode::InvalidFrame);
        }
        let expected_odd = initiator.0 < other.0;
        if (path_id.0 % 2 == 1) != expected_odd {
            return Err(ErrorCode::Forbidden);
        }
        Ok(())
    }
}

/// Componentwise 2D network epoch comparison (never treated as lexicographical max).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EpochPair {
    pub local: u64,
    pub remote: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EpochCheck {
    Match,
    Stale,
    Advanced,
}

impl EpochPair {
    pub fn compare_incoming(self, incoming: Self) -> EpochCheck {
        if incoming == self {
            EpochCheck::Match
        } else if incoming.local < self.local || incoming.remote < self.remote {
            EpochCheck::Stale
        } else {
            EpochCheck::Advanced
        }
    }

    /// Reconcile interleaved dual-side network switches via componentwise max.
    pub fn reconcile(self, observed: Self) -> Self {
        Self {
            local: self.local.max(observed.local),
            remote: self.remote.max(observed.remote),
        }
    }
}

/// Non-resetting deadline shared across candidate dial attempts and retries.
#[derive(Debug, Clone, Copy)]
pub struct DialBudget {
    deadline: Instant,
}

impl DialBudget {
    pub fn new(now: Instant, caller_remaining: Duration) -> Self {
        Self {
            deadline: now + caller_remaining.min(TOTAL_DIAL_BUDGET),
        }
    }

    pub fn deadline(&self) -> Instant {
        self.deadline
    }

    pub fn remaining(&self, now: Instant) -> Duration {
        self.deadline.saturating_duration_since(now)
    }

    pub fn attempt_timeout(&self, now: Instant) -> Option<Duration> {
        let rem = self.remaining(now);
        (!rem.is_zero()).then(|| rem.min(PER_CANDIDATE_TIMEOUT))
    }
}

/// Authorize a v2 QUIC path and fail closed if the negotiated ALPN does not match.
pub async fn authorize_v2_path(
    session: QuinnSession,
    key: &DeviceKey,
    context: BindContext,
    trust: &SnapshotVerifier,
    expected_alpn: &[u8],
    timeout: Duration,
) -> Result<BoundQuinnSession, ErrorCode> {
    let bound = session.authorize(key, context, trust, timeout).await?;
    if let Err(err) = bound.require_alpn(expected_alpn) {
        bound.close(err);
        return Err(err);
    }
    Ok(bound)
}

/// Compute retry delay for attempt 0 (after first failure) or 1 (after second failure).
pub fn retry_backoff(retry_index: u8, jitter_ms: u64) -> Option<Duration> {
    let base = *RETRY_BASE_MS.get(usize::from(retry_index))?;
    Some(Duration::from_millis(
        base + jitter_ms.min(RETRY_JITTER_MAX_MS),
    ))
}

/// Bounded device-level connection and handshake admission table matching design.md:83.
#[derive(Debug)]
pub struct PeerPoolAdmission {
    pool_id: u64,
    per_peer: HashMap<PeerId, (usize, usize)>, // (steady, switch)
    steady_total: usize,
    switch_total: usize,
    handshakes: usize,
}

impl Default for PeerPoolAdmission {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SlotKind {
    Steady,
    Switch,
}

#[derive(Debug, PartialEq, Eq)]
pub struct PoolPermit {
    pool_id: u64,
    peer_id: PeerId,
    kind: SlotKind,
}

#[derive(Debug, PartialEq, Eq)]
pub struct HandshakePermit {
    pool_id: u64,
    peer_id: PeerId,
}

impl PeerPoolAdmission {
    pub fn new() -> Self {
        Self {
            pool_id: NEXT_POOL_ID.fetch_add(1, Ordering::Relaxed),
            per_peer: HashMap::new(),
            steady_total: 0,
            switch_total: 0,
            handshakes: 0,
        }
    }

    pub fn active_peers(&self) -> usize {
        self.per_peer.len()
    }

    pub fn steady_total(&self) -> usize {
        self.steady_total
    }

    pub fn switch_total(&self) -> usize {
        self.switch_total
    }

    pub fn handshakes(&self) -> usize {
        self.handshakes
    }

    pub fn acquire_slot(
        &mut self,
        peer_id: PeerId,
        kind: SlotKind,
    ) -> Result<PoolPermit, ErrorCode> {
        let existing = self.per_peer.get(&peer_id).copied().unwrap_or((0, 0));
        if existing == (0, 0) && self.per_peer.len() >= MAX_ACTIVE_PEERS {
            return Err(ErrorCode::Busy);
        }
        let peer_total = existing.0 + existing.1;
        match kind {
            SlotKind::Steady => {
                if existing.0 >= PER_PEER_STEADY_CONNS
                    || peer_total >= PER_PEER_SWITCH_CONNS
                    || self.steady_total >= GLOBAL_STEADY_CONNS
                {
                    return Err(ErrorCode::Busy);
                }
                self.steady_total += 1;
                self.per_peer.insert(peer_id, (existing.0 + 1, existing.1));
            }
            SlotKind::Switch => {
                if peer_total >= PER_PEER_SWITCH_CONNS
                    || self.switch_total >= GLOBAL_RESERVED_SWITCH_CONNS
                    || self.steady_total + self.switch_total >= GLOBAL_CONNS
                {
                    return Err(ErrorCode::Busy);
                }
                self.switch_total += 1;
                self.per_peer.insert(peer_id, (existing.0, existing.1 + 1));
            }
        }
        Ok(PoolPermit {
            pool_id: self.pool_id,
            peer_id,
            kind,
        })
    }

    /// Return a reserved switch slot to the steady pool once the replaced path finishes draining.
    pub fn promote_switch_to_steady(
        &mut self,
        permit: PoolPermit,
    ) -> Result<PoolPermit, (PoolPermit, ErrorCode)> {
        if permit.pool_id != self.pool_id {
            return Err((permit, ErrorCode::Forbidden));
        }
        if permit.kind != SlotKind::Switch {
            return Err((permit, ErrorCode::InvalidFrame));
        }
        let Some(counts) = self.per_peer.get_mut(&permit.peer_id) else {
            return Err((permit, ErrorCode::NotFound));
        };
        if counts.1 == 0 {
            return Err((permit, ErrorCode::NotFound));
        }
        if counts.0 >= PER_PEER_STEADY_CONNS || self.steady_total >= GLOBAL_STEADY_CONNS {
            return Err((permit, ErrorCode::Busy));
        }
        counts.1 -= 1;
        counts.0 += 1;
        self.switch_total -= 1;
        self.steady_total += 1;
        Ok(PoolPermit {
            pool_id: self.pool_id,
            peer_id: permit.peer_id,
            kind: SlotKind::Steady,
        })
    }

    pub fn release_slot(&mut self, permit: PoolPermit) -> bool {
        if permit.pool_id != self.pool_id {
            return false;
        }
        let Some(counts) = self.per_peer.get_mut(&permit.peer_id) else {
            return false;
        };
        match permit.kind {
            SlotKind::Steady => {
                if counts.0 == 0 {
                    return false;
                }
                counts.0 -= 1;
                self.steady_total -= 1;
            }
            SlotKind::Switch => {
                if counts.1 == 0 {
                    return false;
                }
                counts.1 -= 1;
                self.switch_total -= 1;
            }
        }
        if *counts == (0, 0) {
            self.per_peer.remove(&permit.peer_id);
        }
        true
    }

    pub fn acquire_handshake(&mut self, peer_id: PeerId) -> Result<HandshakePermit, ErrorCode> {
        if self.handshakes >= GLOBAL_HANDSHAKES {
            return Err(ErrorCode::Busy);
        }
        self.handshakes += 1;
        Ok(HandshakePermit {
            pool_id: self.pool_id,
            peer_id,
        })
    }

    pub fn release_handshake(&mut self, permit: HandshakePermit) -> bool {
        if permit.pool_id != self.pool_id || self.handshakes == 0 {
            return false;
        }
        self.handshakes -= 1;
        true
    }
}

/// Crossed-dial arbitration state for one `(generation, purpose)` round.
/// Only commits when both peers exchange immutable candidate sets for the same round,
/// agree on the sorted intersection winner, and exchange matching `Confirm` records.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RoundState {
    Collecting,
    AwaitingConfirm {
        winner: CandidateKey,
        local_confirmed: bool,
        remote_confirmed: bool,
    },
    Committed {
        winner: CandidateKey,
    },
    EmptyIntersection,
}

#[derive(Debug, Clone)]
pub struct DialRound {
    pub round: u64,
    pub purpose: PathPurpose,
    local_set: Vec<CandidateKey>,
    remote_set: Option<Vec<CandidateKey>>,
    state: RoundState,
}

impl DialRound {
    pub fn new(
        round: u64,
        purpose: PathPurpose,
        mut local_candidates: Vec<CandidateKey>,
    ) -> Result<Self, ErrorCode> {
        if round == 0 || local_candidates.is_empty() || local_candidates.len() > 4 {
            return Err(ErrorCode::InvalidFrame);
        }
        local_candidates.sort();
        for (i, c) in local_candidates.iter().enumerate() {
            if c.path_id.0 == 0 || (i > 0 && local_candidates[i - 1] == *c) {
                return Err(ErrorCode::InvalidFrame);
            }
        }
        Ok(Self {
            round,
            purpose,
            local_set: local_candidates,
            remote_set: None,
            state: RoundState::Collecting,
        })
    }

    pub fn local_record(&self) -> ControlRecord {
        ControlRecord::Candidates {
            round: self.round,
            purpose: self.purpose,
            items: self.local_set.clone(),
        }
    }

    pub fn state(&self) -> &RoundState {
        &self.state
    }

    pub fn apply_remote_candidates(
        &mut self,
        round: u64,
        purpose: PathPurpose,
        items: Vec<CandidateKey>,
    ) -> Result<&RoundState, ErrorCode> {
        if round != self.round || purpose != self.purpose {
            return Err(ErrorCode::Replay);
        }
        if items.is_empty() || items.len() > 4 {
            return Err(ErrorCode::InvalidFrame);
        }
        for (i, c) in items.iter().enumerate() {
            if c.path_id.0 == 0 || (i > 0 && items[i - 1] >= *c) {
                return Err(ErrorCode::InvalidFrame);
            }
        }
        if let Some(existing) = &self.remote_set {
            // Identical repeated candidate sets are idempotent; conflicting sets reject.
            return if *existing == items {
                Ok(&self.state)
            } else {
                Err(ErrorCode::Replay)
            };
        }
        let local_set: BTreeSet<CandidateKey> = self.local_set.iter().copied().collect();
        let winner = items.iter().copied().find(|k| local_set.contains(k));
        self.remote_set = Some(items);
        self.state = match winner {
            Some(w) => RoundState::AwaitingConfirm {
                winner: w,
                local_confirmed: false,
                remote_confirmed: false,
            },
            None => RoundState::EmptyIntersection,
        };
        Ok(&self.state)
    }

    pub fn mark_local_confirmed(&mut self) -> Result<ControlRecord, ErrorCode> {
        let winner = match &mut self.state {
            RoundState::AwaitingConfirm {
                winner,
                local_confirmed,
                remote_confirmed,
            } => {
                *local_confirmed = true;
                let w = *winner;
                if *remote_confirmed {
                    self.state = RoundState::Committed { winner: w };
                }
                w
            }
            RoundState::Committed { winner } => *winner,
            _ => return Err(ErrorCode::InvalidFrame),
        };
        Ok(ControlRecord::Confirm {
            round: self.round,
            purpose: self.purpose,
            winner,
        })
    }

    pub fn apply_remote_confirm(
        &mut self,
        round: u64,
        purpose: PathPurpose,
        winner: CandidateKey,
    ) -> Result<&RoundState, ErrorCode> {
        if round != self.round || purpose != self.purpose {
            return Err(ErrorCode::Replay);
        }
        match &mut self.state {
            RoundState::AwaitingConfirm {
                winner: expected,
                local_confirmed,
                remote_confirmed,
            } => {
                if winner != *expected {
                    return Err(ErrorCode::Replay);
                }
                *remote_confirmed = true;
                let w = *expected;
                if *local_confirmed {
                    self.state = RoundState::Committed { winner: w };
                }
                Ok(&self.state)
            }
            RoundState::Committed { winner: expected } => {
                if winner == *expected {
                    Ok(&self.state)
                } else {
                    Err(ErrorCode::Replay)
                }
            }
            _ => Err(ErrorCode::InvalidFrame),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathLifecycle {
    Candidate,
    Ready,
    Draining {
        started_at: Instant,
        last_progress_at: Instant,
        has_live_split: bool,
    },
    Closed(ErrorCode),
}

/// Per-physical-path runtime state. Never reused across physical replacements.
#[derive(Debug)]
pub struct PathEntry {
    pub instance_id: u64,
    pub path_id: PathId,
    pub purpose: PathPurpose,
    pub epochs: EpochPair,
    pub lifecycle: PathLifecycle,
    pub probe: ProbeDetector,
    pub mtu: MtuBlackHoleDetector,
}

impl PathEntry {
    pub fn new(
        instance_id: u64,
        path_id: PathId,
        purpose: PathPurpose,
        epochs: EpochPair,
        safe_datagram_cap: usize,
        initial_datagram_cap: usize,
    ) -> Self {
        Self {
            instance_id,
            path_id,
            purpose,
            epochs,
            lifecycle: PathLifecycle::Candidate,
            probe: ProbeDetector::new(),
            mtu: MtuBlackHoleDetector::new(safe_datagram_cap, initial_datagram_cap),
        }
    }

    pub fn record_drain_progress(&mut self, now: Instant, has_live_split: bool) {
        if let PathLifecycle::Draining {
            last_progress_at,
            has_live_split: live,
            ..
        } = &mut self.lifecycle
        {
            if now > *last_progress_at {
                *last_progress_at = now;
            }
            *live = has_live_split;
        }
    }

    pub fn drain_expired(&self, now: Instant) -> bool {
        let PathLifecycle::Draining {
            started_at,
            last_progress_at,
            has_live_split,
        } = self.lifecycle
        else {
            return false;
        };
        let elapsed = now.saturating_duration_since(started_at);
        if has_live_split && elapsed < DRAIN_SPLIT_MAX {
            return false;
        }
        if elapsed >= DRAIN_PROGRESS_MAX {
            return true;
        }
        elapsed >= DRAIN_NORMAL && now.saturating_duration_since(last_progress_at) >= DRAIN_NORMAL
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FailoverAction {
    None,
    HotSwitched {
        old_instance: u64,
        new_instance: u64,
    },
    ColdRecoveryStarted {
        since: Instant,
    },
    RevokedAll,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WindowMetric {
    Realtime { miss_ppm: u32, p99_us: u64 },
    Bulk { goodput_bps: u64, headroom_bps: u64 },
}

/// 5-window fluctuation-bounded, 3-streak soft-switch evaluator per path-scheduling.md:43-44.
#[derive(Debug, Default)]
pub struct SoftSwitchEvaluator {
    candidate_id: Option<u64>,
    current: VecDeque<WindowMetric>,
    candidate: VecDeque<WindowMetric>,
    streak: u32,
}

impl SoftSwitchEvaluator {
    pub fn reset(&mut self) {
        self.candidate_id = None;
        self.current.clear();
        self.candidate.clear();
        self.streak = 0;
    }

    pub fn streak(&self) -> u32 {
        self.streak
    }

    fn metric_kind_matches(a: WindowMetric, b: WindowMetric) -> bool {
        matches!(
            (a, b),
            (WindowMetric::Realtime { .. }, WindowMetric::Realtime { .. })
                | (WindowMetric::Bulk { .. }, WindowMetric::Bulk { .. })
        )
    }

    fn max_adj_diff_u64(values: impl Iterator<Item = u64>) -> u64 {
        let mut iter = values;
        let Some(mut prev) = iter.next() else {
            return 0;
        };
        let mut max_diff = 0u64;
        for next in iter {
            max_diff = max_diff.max(prev.abs_diff(next));
            prev = next;
        }
        max_diff
    }

    fn push_pair(&mut self, current: WindowMetric, candidate: WindowMetric) {
        if self.current.len() == SOFT_SWITCH_WINDOWS {
            self.current.pop_front();
            self.candidate.pop_front();
        }
        self.current.push_back(current);
        self.candidate.push_back(candidate);
    }

    /// Record one paired 1 s window; returns `true` when `candidate_id` reaches 3 consecutive wins.
    pub fn record_pair(
        &mut self,
        candidate_id: u64,
        current: Option<WindowMetric>,
        candidate: Option<WindowMetric>,
    ) -> bool {
        if self.candidate_id != Some(candidate_id) {
            self.reset();
            self.candidate_id = Some(candidate_id);
        }
        let (Some(cur), Some(cand)) = (current, candidate) else {
            self.current.clear();
            self.candidate.clear();
            self.streak = 0;
            return false;
        };
        if !Self::metric_kind_matches(cur, cand) {
            self.current.clear();
            self.candidate.clear();
            self.streak = 0;
            return false;
        }
        if let Some(&prev) = self.current.back()
            && !Self::metric_kind_matches(prev, cur)
        {
            self.current.clear();
            self.candidate.clear();
            self.streak = 0;
        }
        let candidate_won = if self.current.len() == SOFT_SWITCH_WINDOWS {
            match (cur, cand) {
                (
                    WindowMetric::Realtime {
                        miss_ppm: cur_miss,
                        p99_us: cur_p99,
                    },
                    WindowMetric::Realtime {
                        miss_ppm: cand_miss,
                        p99_us: cand_p99,
                    },
                ) => {
                    let miss_bound =
                        Self::max_adj_diff_u64(self.current.iter().map(|m| match *m {
                            WindowMetric::Realtime { miss_ppm, .. } => u64::from(miss_ppm),
                            WindowMetric::Bulk { .. } => 0,
                        }))
                        .max(Self::max_adj_diff_u64(
                            self.candidate.iter().map(|m| match *m {
                                WindowMetric::Realtime { miss_ppm, .. } => u64::from(miss_ppm),
                                WindowMetric::Bulk { .. } => 0,
                            }),
                        ));
                    let p99_bound = Self::max_adj_diff_u64(self.current.iter().map(|m| match *m {
                        WindowMetric::Realtime { p99_us, .. } => p99_us,
                        WindowMetric::Bulk { .. } => 0,
                    }))
                    .max(Self::max_adj_diff_u64(self.candidate.iter().map(
                        |m| match *m {
                            WindowMetric::Realtime { p99_us, .. } => p99_us,
                            WindowMetric::Bulk { .. } => 0,
                        },
                    )));
                    let miss_diff = u64::from(cur_miss.abs_diff(cand_miss));
                    if miss_diff > miss_bound {
                        cand_miss < cur_miss
                    } else {
                        cand_p99 < cur_p99 && cur_p99.abs_diff(cand_p99) > p99_bound
                    }
                }
                (
                    WindowMetric::Bulk {
                        goodput_bps: cur_rate,
                        headroom_bps: cur_head,
                    },
                    WindowMetric::Bulk {
                        goodput_bps: cand_rate,
                        headroom_bps: cand_head,
                    },
                ) => {
                    let rate_bound =
                        Self::max_adj_diff_u64(self.current.iter().map(|m| match *m {
                            WindowMetric::Bulk { goodput_bps, .. } => goodput_bps,
                            WindowMetric::Realtime { .. } => 0,
                        }))
                        .max(Self::max_adj_diff_u64(
                            self.candidate.iter().map(|m| match *m {
                                WindowMetric::Bulk { goodput_bps, .. } => goodput_bps,
                                WindowMetric::Realtime { .. } => 0,
                            }),
                        ));
                    let head_bound =
                        Self::max_adj_diff_u64(self.current.iter().map(|m| match *m {
                            WindowMetric::Bulk { headroom_bps, .. } => headroom_bps,
                            WindowMetric::Realtime { .. } => 0,
                        }))
                        .max(Self::max_adj_diff_u64(
                            self.candidate.iter().map(|m| match *m {
                                WindowMetric::Bulk { headroom_bps, .. } => headroom_bps,
                                WindowMetric::Realtime { .. } => 0,
                            }),
                        ));
                    if cur_rate.abs_diff(cand_rate) > rate_bound {
                        cand_rate > cur_rate
                    } else {
                        cand_head > cur_head && cur_head.abs_diff(cand_head) > head_bound
                    }
                }
                _ => false,
            }
        } else {
            false
        };
        self.push_pair(cur, cand);
        if candidate_won {
            self.streak = self.streak.saturating_add(1);
        } else {
            self.streak = 0;
        }
        self.streak >= SOFT_SWITCH_STREAK
    }
}

/// Logical session coordinator preserving per-flow `SequenceWindow` across physical path switches.
#[derive(Debug)]
pub struct LogicalSessionState {
    pub generation: u64,
    pub epochs: EpochPair,
    next_instance_id: u64,
    paths: HashMap<u64, PathEntry>,
    active_primary: Option<u64>,
    active_standby: Option<u64>,
    cold_recovery_since: Option<Instant>,
    last_soft_switch_at: Option<Instant>,
    recv_windows: HashMap<FlowId, SequenceWindow>,
    closed_flow_floor: Option<u32>,
    closed_flows: BTreeSet<u32>,
    revoked_reason: Option<ErrorCode>,
}

impl LogicalSessionState {
    pub fn new(generation: u64, epochs: EpochPair) -> Self {
        Self {
            generation,
            epochs,
            next_instance_id: 1,
            paths: HashMap::new(),
            active_primary: None,
            active_standby: None,
            cold_recovery_since: None,
            last_soft_switch_at: None,
            recv_windows: HashMap::new(),
            closed_flow_floor: None,
            closed_flows: BTreeSet::new(),
            revoked_reason: None,
        }
    }

    pub fn is_revoked(&self) -> bool {
        self.revoked_reason.is_some()
    }

    pub fn register_path(
        &mut self,
        path_id: PathId,
        purpose: PathPurpose,
        epochs: EpochPair,
        safe_datagram_cap: usize,
        initial_datagram_cap: usize,
    ) -> Result<u64, ErrorCode> {
        if let Some(reason) = self.revoked_reason {
            return Err(reason);
        }
        if self.epochs.compare_incoming(epochs) != EpochCheck::Match {
            return Err(ErrorCode::Rollback);
        }
        let instance_id = self.next_instance_id;
        self.next_instance_id = instance_id.checked_add(1).ok_or(ErrorCode::Expired)?;
        self.paths.insert(
            instance_id,
            PathEntry::new(
                instance_id,
                path_id,
                purpose,
                epochs,
                safe_datagram_cap,
                initial_datagram_cap,
            ),
        );
        Ok(instance_id)
    }

    pub fn path(&self, instance_id: u64) -> Option<&PathEntry> {
        self.paths.get(&instance_id)
    }

    pub fn path_mut(&mut self, instance_id: u64) -> Option<&mut PathEntry> {
        self.paths.get_mut(&instance_id)
    }

    pub fn active_primary(&self) -> Option<u64> {
        self.active_primary
    }

    pub fn active_standby(&self) -> Option<u64> {
        self.active_standby
    }

    pub fn cold_recovery_since(&self) -> Option<Instant> {
        self.cold_recovery_since
    }

    pub fn mark_ready(&mut self, instance_id: u64, now: Instant) -> Result<(), ErrorCode> {
        if let Some(reason) = self.revoked_reason {
            return Err(reason);
        }
        let entry = self
            .paths
            .get_mut(&instance_id)
            .ok_or(ErrorCode::NotFound)?;
        if self.epochs.compare_incoming(entry.epochs) != EpochCheck::Match {
            return Err(ErrorCode::Rollback);
        }
        if !matches!(entry.lifecycle, PathLifecycle::Candidate) {
            return Err(ErrorCode::InvalidFrame);
        }
        entry.lifecycle = PathLifecycle::Ready;
        match entry.purpose {
            PathPurpose::Primary if self.active_primary.is_none() => {
                self.active_primary = Some(instance_id);
                self.cold_recovery_since = None;
            }
            PathPurpose::Standby if self.active_standby.is_none() => {
                self.active_standby = Some(instance_id);
            }
            _ => {}
        }
        let _ = now;
        Ok(())
    }

    pub fn is_flow_closed(&self, flow_id: FlowId) -> bool {
        self.closed_flow_floor
            .is_some_and(|floor| flow_id.0 <= floor)
            || self.closed_flows.contains(&flow_id.0)
    }

    pub fn close_flow(&mut self, flow_id: FlowId) -> Result<(), ErrorCode> {
        if self.is_flow_closed(flow_id) {
            self.recv_windows.remove(&flow_id);
            return Ok(());
        }
        let next_floor = self
            .closed_flow_floor
            .map_or(Some(1), |floor| floor.checked_add(1));
        // Always permit closing the next contiguous floor ID even when out-of-order set is full,
        // so compaction cannot deadlock at MAX_CLOSED_FLOW_RECORDS.
        if Some(flow_id.0) == next_floor {
            self.closed_flow_floor = Some(flow_id.0);
        } else {
            if self.closed_flows.len() >= MAX_CLOSED_FLOW_RECORDS {
                return Err(ErrorCode::Busy);
            }
            self.closed_flows.insert(flow_id.0);
        }
        self.recv_windows.remove(&flow_id);
        loop {
            let next = match self.closed_flow_floor {
                Some(floor) => match floor.checked_add(1) {
                    Some(n) => n,
                    None => break,
                },
                None => 1,
            };
            if self.closed_flows.remove(&next) {
                self.closed_flow_floor = Some(next);
            } else {
                break;
            }
        }
        Ok(())
    }

    /// Logical receive deduplication window preserved across physical path switches.
    /// Rejects new flows with `Busy` at `MAX_FLOW_WINDOWS_PER_PEER` without evicting live protection state.
    pub fn accept_logical_packet(
        &mut self,
        flow_id: FlowId,
        sequence: u64,
    ) -> Result<bool, ErrorCode> {
        if let Some(reason) = self.revoked_reason {
            return Err(reason);
        }
        if self.is_flow_closed(flow_id) {
            return Ok(false);
        }
        if !self.recv_windows.contains_key(&flow_id) {
            if self.recv_windows.len() >= MAX_FLOW_WINDOWS_PER_PEER {
                return Err(ErrorCode::Busy);
            }
            self.recv_windows.insert(flow_id, SequenceWindow::default());
        }
        Ok(self
            .recv_windows
            .get_mut(&flow_id)
            .unwrap()
            .accept(sequence))
    }

    /// Advance 2D session epochs, closing all mismatched paths without promoting a cross-epoch standby.
    pub fn advance_epochs(
        &mut self,
        next: EpochPair,
        now: Instant,
        _active: bool,
    ) -> Result<FailoverAction, ErrorCode> {
        if let Some(reason) = self.revoked_reason {
            return Err(reason);
        }
        if next.local < self.epochs.local || next.remote < self.epochs.remote {
            return Err(ErrorCode::Rollback);
        }
        if next == self.epochs {
            return Ok(FailoverAction::None);
        }
        self.epochs = next;
        for p in self.paths.values_mut() {
            if p.epochs != next && !matches!(p.lifecycle, PathLifecycle::Closed(_)) {
                p.lifecycle = PathLifecycle::Closed(ErrorCode::Expired);
            }
        }
        if self.active_standby.is_some_and(|id| {
            self.paths
                .get(&id)
                .is_none_or(|p| p.epochs != next || matches!(p.lifecycle, PathLifecycle::Closed(_)))
        }) {
            self.active_standby = None;
        }
        if self.active_primary.is_some_and(|id| {
            self.paths
                .get(&id)
                .is_none_or(|p| p.epochs != next || matches!(p.lifecycle, PathLifecycle::Closed(_)))
        }) {
            self.active_primary = None;
            let since = *self.cold_recovery_since.get_or_insert(now);
            return Ok(FailoverAction::ColdRecoveryStarted { since });
        }
        Ok(FailoverAction::None)
    }

    /// Evaluate primary health and perform hot failover to a verified fresh standby
    /// or enter cold recovery anchored at the earliest anomaly timestamp.
    pub fn evaluate_failover(
        &mut self,
        now: Instant,
        active: bool,
        has_live_split: bool,
        payload_usable_standby: bool,
    ) -> FailoverAction {
        if self.revoked_reason.is_some() {
            return FailoverAction::RevokedAll;
        }
        let Some(primary_id) = self.active_primary else {
            return self
                .cold_recovery_since
                .map_or(FailoverAction::None, |since| {
                    FailoverAction::ColdRecoveryStarted { since }
                });
        };
        let health = match self.paths.get_mut(&primary_id) {
            Some(p) if matches!(p.lifecycle, PathLifecycle::Ready) => p.probe.health(now, active),
            _ => PathHealthState::Failed { since: now },
        };
        let anomaly_since = match health {
            PathHealthState::Failed { since } | PathHealthState::LocalBlocked { since } => since,
            PathHealthState::Healthy | PathHealthState::Suspect { .. } => {
                return FailoverAction::None;
            }
        };
        self.switch_away_from_primary(
            primary_id,
            anomaly_since,
            now,
            active,
            has_live_split,
            payload_usable_standby,
            None,
        )
    }

    /// Immediately fail over due to confirmed interface drop, connection close, or epoch change.
    pub fn force_path_down(
        &mut self,
        instance_id: u64,
        reason: ErrorCode,
        now: Instant,
        active: bool,
        payload_usable_standby: bool,
    ) -> FailoverAction {
        if self.revoked_reason.is_some() {
            return FailoverAction::RevokedAll;
        }
        if let Some(p) = self.paths.get_mut(&instance_id) {
            p.lifecycle = PathLifecycle::Closed(reason);
        }
        if self.active_standby == Some(instance_id) {
            self.active_standby = None;
        }
        if self.active_primary == Some(instance_id) {
            return self.switch_away_from_primary(
                instance_id,
                now,
                now,
                active,
                false,
                payload_usable_standby,
                Some(reason),
            );
        }
        FailoverAction::None
    }

    /// Revocation terminates all paths immediately with zero drain wait and latches terminal state.
    pub fn revoke(&mut self, reason: ErrorCode) -> FailoverAction {
        let latched = *self.revoked_reason.get_or_insert(reason);
        for p in self.paths.values_mut() {
            p.lifecycle = PathLifecycle::Closed(latched);
        }
        self.active_primary = None;
        self.active_standby = None;
        self.cold_recovery_since = None;
        self.recv_windows.clear();
        self.closed_flow_floor = None;
        self.closed_flows.clear();
        FailoverAction::RevokedAll
    }

    /// Advance soft-switch cooldown tracking (10 s cooldown; first switch unlimited).
    pub fn try_soft_switch(&mut self, candidate_id: u64, now: Instant) -> bool {
        if self.revoked_reason.is_some() {
            return false;
        }
        if let Some(last) = self.last_soft_switch_at
            && now.saturating_duration_since(last) < SOFT_SWITCH_COOLDOWN
        {
            return false;
        }
        let Some(old_id) = self.active_primary else {
            return false;
        };
        if old_id == candidate_id {
            return false;
        }
        let valid_candidate = self.paths.get(&candidate_id).is_some_and(|p| {
            matches!(p.lifecycle, PathLifecycle::Ready)
                && self.epochs.compare_incoming(p.epochs) == EpochCheck::Match
        });
        if !valid_candidate {
            return false;
        }
        if let Some(old) = self.paths.get_mut(&old_id) {
            old.lifecycle = PathLifecycle::Draining {
                started_at: now,
                last_progress_at: now,
                has_live_split: false,
            };
        }
        self.active_primary = Some(candidate_id);
        if self.active_standby == Some(candidate_id) {
            self.active_standby = None;
        }
        self.last_soft_switch_at = Some(now);
        true
    }

    pub fn reap_drained(&mut self, now: Instant) -> usize {
        let mut closed = 0usize;
        for p in self.paths.values_mut() {
            if p.drain_expired(now) {
                p.lifecycle = PathLifecycle::Closed(ErrorCode::Expired);
                closed += 1;
            }
        }
        self.paths
            .retain(|_, p| !matches!(p.lifecycle, PathLifecycle::Closed(_)));
        closed
    }

    #[expect(clippy::too_many_arguments)]
    fn switch_away_from_primary(
        &mut self,
        old_id: u64,
        anomaly_since: Instant,
        now: Instant,
        active: bool,
        has_live_split: bool,
        payload_usable_standby: bool,
        hard_dead_reason: Option<ErrorCode>,
    ) -> FailoverAction {
        if let Some(old) = self.paths.get_mut(&old_id) {
            old.lifecycle = if let Some(reason) = hard_dead_reason {
                PathLifecycle::Closed(reason)
            } else {
                PathLifecycle::Draining {
                    started_at: now,
                    last_progress_at: now,
                    has_live_split,
                }
            };
        }
        if let Some(sb_id) = self.active_standby {
            let can_promote = self.paths.get_mut(&sb_id).is_some_and(|sb| {
                let bound_ok = matches!(sb.lifecycle, PathLifecycle::Ready)
                    && self.epochs.compare_incoming(sb.epochs) == EpochCheck::Match;
                sb.probe
                    .is_fresh_standby(now, active, bound_ok, payload_usable_standby)
            });
            if can_promote {
                self.active_primary = Some(sb_id);
                self.active_standby = None;
                self.cold_recovery_since = None;
                return FailoverAction::HotSwitched {
                    old_instance: old_id,
                    new_instance: sb_id,
                };
            }
        }
        self.active_primary = None;
        let since = *self.cold_recovery_since.get_or_insert(anomaly_since);
        FailoverAction::ColdRecoveryStarted { since }
    }
}

/// Write stream header `0x01` once at the opening of a v2 QUIC/TB control stream.
pub async fn write_control_stream_header<W: AsyncWrite + Unpin>(
    writer: &mut W,
) -> Result<(), ErrorCode> {
    writer
        .write_all(&[StreamHeader::Control.encode()])
        .await
        .map_err(|_| ErrorCode::NotFound)
}

/// Read and strictly validate stream header byte on an incoming v2 bidirectional stream.
pub async fn read_stream_header<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> Result<StreamHeader, ErrorCode> {
    let mut byte = [0u8; 1];
    reader
        .read_exact(&mut byte)
        .await
        .map_err(|_| ErrorCode::InvalidLength)?;
    StreamHeader::decode(byte[0])
}

pub async fn write_control_record<W: AsyncWrite + Unpin>(
    writer: &mut W,
    record: &ControlRecord,
) -> Result<(), ErrorCode> {
    let bytes = record.encode_record()?;
    writer
        .write_all(&bytes)
        .await
        .map_err(|_| ErrorCode::NotFound)
}

/// Validate the 4-byte length prefix BEFORE allocating the record buffer.
pub async fn read_control_record<R: AsyncRead + Unpin>(
    reader: &mut R,
    allow_tr_overlay: bool,
) -> Result<ControlRecord, ErrorCode> {
    let mut prefix = [0u8; 4];
    reader
        .read_exact(&mut prefix)
        .await
        .map_err(|_| ErrorCode::InvalidLength)?;
    let len = decode_record_len(prefix)?;
    let mut body = vec![0u8; len];
    reader
        .read_exact(&mut body)
        .await
        .map_err(|_| ErrorCode::InvalidLength)?;
    ControlRecord::decode_record_body(&body, allow_tr_overlay)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn peer(b: u8) -> PeerId {
        PeerId([b; 32])
    }

    #[test]
    fn path_id_parity_epoch_2d_and_retry_backoff() {
        let mut odd = PathIdAllocator::new(peer(1), peer(2)).unwrap();
        let mut even = PathIdAllocator::new(peer(2), peer(1)).unwrap();
        assert_eq!(odd.next_id(), Ok(PathId(1)));
        assert_eq!(odd.next_id(), Ok(PathId(3)));
        assert_eq!(even.next_id(), Ok(PathId(2)));
        assert_eq!(even.next_id(), Ok(PathId(4)));
        assert_eq!(
            PathIdAllocator::new(peer(1), peer(1)).unwrap_err(),
            ErrorCode::Forbidden
        );
        assert_eq!(
            PathIdAllocator::validate_initiator(peer(1), peer(2), PathId(2)),
            Err(ErrorCode::Forbidden)
        );
        assert_eq!(
            PathIdAllocator::validate_initiator(peer(2), peer(1), PathId(2)),
            Ok(())
        );

        let cur = EpochPair {
            local: 2,
            remote: 3,
        };
        assert_eq!(
            cur.compare_incoming(EpochPair {
                local: 2,
                remote: 3
            }),
            EpochCheck::Match
        );
        assert_eq!(
            cur.compare_incoming(EpochPair {
                local: 1,
                remote: 9
            }),
            EpochCheck::Stale
        );
        assert_eq!(
            cur.compare_incoming(EpochPair {
                local: 9,
                remote: 2
            }),
            EpochCheck::Stale
        );
        assert_eq!(
            cur.compare_incoming(EpochPair {
                local: 2,
                remote: 4
            }),
            EpochCheck::Advanced
        );

        assert_eq!(retry_backoff(0, 0), Some(Duration::from_millis(100)));
        assert_eq!(retry_backoff(0, 99), Some(Duration::from_millis(125)));
        assert_eq!(retry_backoff(1, 10), Some(Duration::from_millis(210)));
        assert_eq!(retry_backoff(2, 0), None);
    }

    #[test]
    fn pool_admission_preserves_32_switch_slots_and_crossed_dial_requires_dual_confirm() {
        let mut pool = PeerPoolAdmission::default();
        let mut steady = Vec::new();
        for i in 0..240u16 {
            let p = PeerId([
                (i >> 8) as u8,
                (i & 0xff) as u8,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                1,
            ]);
            steady.push(pool.acquire_slot(p, SlotKind::Steady).unwrap());
            steady.push(pool.acquire_slot(p, SlotKind::Steady).unwrap());
        }
        assert_eq!(pool.steady_total(), 480);
        // 481st steady denied, yet reserved switch slot succeeds for an active peer!
        let p0 = steady[0].peer_id;
        assert_eq!(
            pool.acquire_slot(p0, SlotKind::Steady),
            Err(ErrorCode::Busy)
        );
        let sw = pool.acquire_slot(p0, SlotKind::Switch).unwrap();
        assert_eq!(pool.switch_total(), 1);
        assert!(pool.release_slot(sw));
        for perm in steady {
            assert!(pool.release_slot(perm));
        }
        assert_eq!(pool.active_peers(), 0);

        // Crossed-dial arbitration requires matching intersection + both confirms.
        let k1 = CandidateKey {
            initiator: peer(1),
            path_id: PathId(1),
        };
        let k2 = CandidateKey {
            initiator: peer(2),
            path_id: PathId(2),
        };
        let k3 = CandidateKey {
            initiator: peer(1),
            path_id: PathId(3),
        };
        let mut round = DialRound::new(1, PathPurpose::Primary, vec![k3, k1]).unwrap();
        assert_eq!(
            round.apply_remote_candidates(1, PathPurpose::Primary, vec![k1, k2]),
            Ok(&RoundState::AwaitingConfirm {
                winner: k1,
                local_confirmed: false,
                remote_confirmed: false,
            })
        );
        // Conflicting repeat rejected; identical repeat idempotent.
        assert_eq!(
            round.apply_remote_candidates(1, PathPurpose::Primary, vec![k2]),
            Err(ErrorCode::Replay)
        );
        assert!(
            round
                .apply_remote_candidates(1, PathPurpose::Primary, vec![k1, k2])
                .is_ok()
        );
        // Local confirm alone does NOT commit.
        let _ = round.mark_local_confirmed().unwrap();
        assert!(matches!(round.state(), RoundState::AwaitingConfirm { .. }));
        // Wrong winner rejected.
        assert_eq!(
            round.apply_remote_confirm(1, PathPurpose::Primary, k2),
            Err(ErrorCode::Replay)
        );
        assert_eq!(
            round.apply_remote_confirm(1, PathPurpose::Primary, k1),
            Ok(&RoundState::Committed { winner: k1 })
        );
    }

    #[test]
    fn hot_failover_preserves_sequence_window_and_revocation_clears_immediately() {
        let t0 = Instant::now();
        let epochs = EpochPair {
            local: 1,
            remote: 1,
        };
        let mut sess = LogicalSessionState::new(1, epochs);
        let p1 = sess
            .register_path(PathId(1), PathPurpose::Primary, epochs, 1140, 1140)
            .unwrap();
        let p2 = sess
            .register_path(PathId(3), PathPurpose::Standby, epochs, 1140, 1140)
            .unwrap();
        assert_eq!(
            sess.register_path(
                PathId(5),
                PathPurpose::Standby,
                EpochPair {
                    local: 0,
                    remote: 1
                },
                1140,
                1140
            ),
            Err(ErrorCode::Rollback)
        );
        sess.mark_ready(p1, t0).unwrap();
        sess.mark_ready(p2, t0).unwrap();
        assert_eq!(sess.accept_logical_packet(FlowId(10), 42), Ok(true));

        // Qualify standby with two timely probe acks.
        {
            let sb = sess.path_mut(p2).unwrap();
            let (id1, _) = sb.probe.on_send_probe(t0).unwrap();
            sb.probe.on_ack(id1, t0 + Duration::from_millis(20));
            let (id2, _) = sb
                .probe
                .on_send_probe(t0 + Duration::from_millis(50))
                .unwrap();
            sb.probe.on_ack(id2, t0 + Duration::from_millis(70));
        }

        // Hard-down primary triggers immediate hot switch without touching sequence window.
        assert_eq!(
            sess.force_path_down(
                p1,
                ErrorCode::NotFound,
                t0 + Duration::from_millis(80),
                true,
                true
            ),
            FailoverAction::HotSwitched {
                old_instance: p1,
                new_instance: p2,
            }
        );
        assert_eq!(sess.active_primary(), Some(p2));
        // Duplicate seq 42 across physical path switch MUST still be rejected.
        assert_eq!(sess.accept_logical_packet(FlowId(10), 42), Ok(false));
        assert_eq!(sess.accept_logical_packet(FlowId(10), 43), Ok(true));

        // Revocation closes immediately with zero drain wait and latches terminal rejection.
        assert_eq!(
            sess.revoke(ErrorCode::Forbidden),
            FailoverAction::RevokedAll
        );
        assert!(sess.is_revoked());
        assert_eq!(sess.active_primary(), None);
        assert_eq!(
            sess.path(p2).unwrap().lifecycle,
            PathLifecycle::Closed(ErrorCode::Forbidden)
        );
        assert_eq!(
            sess.accept_logical_packet(FlowId(10), 42),
            Err(ErrorCode::Forbidden)
        );
        assert_eq!(
            sess.register_path(PathId(5), PathPurpose::Primary, epochs, 1140, 1140),
            Err(ErrorCode::Forbidden)
        );
        assert_eq!(sess.mark_ready(p2, t0), Err(ErrorCode::Forbidden));
        assert_eq!(
            sess.advance_epochs(
                EpochPair {
                    local: 2,
                    remote: 1
                },
                t0,
                true
            ),
            Err(ErrorCode::Forbidden)
        );
        assert!(!sess.try_soft_switch(p2, t0 + Duration::from_secs(20)));
        assert_eq!(
            sess.evaluate_failover(t0, true, false, false),
            FailoverAction::RevokedAll
        );
        assert_eq!(
            sess.force_path_down(p2, ErrorCode::NotFound, t0, true, false),
            FailoverAction::RevokedAll
        );
    }

    #[test]
    fn admission_promote_and_foreign_permit_rejection() {
        let mut pool_a = PeerPoolAdmission::new();
        let mut pool_b = PeerPoolAdmission::new();
        let p = peer(7);
        let sw = pool_a.acquire_slot(p, SlotKind::Switch).unwrap();
        assert_eq!(pool_a.switch_total(), 1);
        assert_eq!(pool_a.steady_total(), 0);
        let promoted = pool_a.promote_switch_to_steady(sw).unwrap();
        assert_eq!(pool_a.switch_total(), 0);
        assert_eq!(pool_a.steady_total(), 1);
        // Foreign pool must reject both slot and handshake permits.
        let hs = pool_a.acquire_handshake(p).unwrap();
        assert!(!pool_b.release_slot(promoted));
        assert!(!pool_b.release_handshake(hs));
        assert_eq!(pool_a.steady_total(), 1);
        assert_eq!(pool_a.handshakes(), 1);
        // Re-acquiring and promoting rejects already-steady permits.
        let s1 = pool_a.acquire_slot(p, SlotKind::Steady).unwrap();
        let (_, err) = pool_a.promote_switch_to_steady(s1).unwrap_err();
        assert_eq!(err, ErrorCode::InvalidFrame);
    }

    #[test]
    fn interleaved_epoch_reconcile_and_no_cross_epoch_standby_promotion() {
        let t0 = Instant::now();
        let e11 = EpochPair {
            local: 1,
            remote: 1,
        };
        let e21 = EpochPair {
            local: 2,
            remote: 1,
        };
        let e12 = EpochPair {
            local: 1,
            remote: 2,
        };
        assert_eq!(e21.compare_incoming(e12), EpochCheck::Stale);
        assert_eq!(e12.compare_incoming(e21), EpochCheck::Stale);
        let e22 = e21.reconcile(e12);
        assert_eq!(
            e22,
            EpochPair {
                local: 2,
                remote: 2
            }
        );

        let mut sess = LogicalSessionState::new(1, e11);
        let p1 = sess
            .register_path(PathId(1), PathPurpose::Primary, e11, 1140, 1140)
            .unwrap();
        let p2 = sess
            .register_path(PathId(3), PathPurpose::Standby, e11, 1140, 1140)
            .unwrap();
        sess.mark_ready(p1, t0).unwrap();
        sess.mark_ready(p2, t0).unwrap();
        assert_eq!(
            sess.advance_epochs(
                EpochPair {
                    local: 0,
                    remote: 1
                },
                t0,
                true
            ),
            Err(ErrorCode::Rollback)
        );
        // Advancing epochs must close old-epoch standby rather than promoting it.
        assert_eq!(
            sess.advance_epochs(e22, t0 + Duration::from_millis(10), true),
            Ok(FailoverAction::ColdRecoveryStarted {
                since: t0 + Duration::from_millis(10),
            })
        );
        assert_eq!(sess.active_primary(), None);
        assert_eq!(sess.active_standby(), None);
        assert_eq!(
            sess.path(p1).unwrap().lifecycle,
            PathLifecycle::Closed(ErrorCode::Expired)
        );
        assert_eq!(
            sess.path(p2).unwrap().lifecycle,
            PathLifecycle::Closed(ErrorCode::Expired)
        );
    }

    #[test]
    fn flow_window_cap_closed_floor_and_drain_bounds() {
        let t0 = Instant::now();
        let epochs = EpochPair {
            local: 1,
            remote: 1,
        };
        let mut sess = LogicalSessionState::new(1, epochs);
        for f in 1..=MAX_FLOW_WINDOWS_PER_PEER as u32 {
            assert_eq!(sess.accept_logical_packet(FlowId(f), 1), Ok(true));
        }
        assert_eq!(
            sess.accept_logical_packet(FlowId(MAX_FLOW_WINDOWS_PER_PEER as u32 + 1), 1),
            Err(ErrorCode::Busy)
        );
        // Closing flows 1 and 2 advances contiguous floor to 2 and frees slots without evicting flow 3.
        sess.close_flow(FlowId(2)).unwrap();
        assert_eq!(sess.closed_flow_floor, None);
        sess.close_flow(FlowId(1)).unwrap();
        assert_eq!(sess.closed_flow_floor, Some(2));
        assert!(sess.closed_flows.is_empty());
        assert_eq!(sess.accept_logical_packet(FlowId(1), 99), Ok(false));
        assert_eq!(sess.accept_logical_packet(FlowId(2), 99), Ok(false));
        assert_eq!(sess.accept_logical_packet(FlowId(3), 1), Ok(false));
        assert_eq!(
            sess.accept_logical_packet(FlowId(MAX_FLOW_WINDOWS_PER_PEER as u32 + 1), 1),
            Ok(true)
        );

        // Drain boundaries: 3s idle, 10s with progress, 120s with live split.
        let mut p = PathEntry::new(1, PathId(1), PathPurpose::Primary, epochs, 1140, 1140);
        p.lifecycle = PathLifecycle::Draining {
            started_at: t0,
            last_progress_at: t0,
            has_live_split: false,
        };
        assert!(!p.drain_expired(t0 + Duration::from_millis(2999)));
        assert!(p.drain_expired(t0 + Duration::from_secs(3)));
        p.record_drain_progress(t0 + Duration::from_secs(2), false);
        assert!(!p.drain_expired(t0 + Duration::from_secs(4)));
        assert!(p.drain_expired(t0 + Duration::from_secs(10)));
        p.record_drain_progress(t0 + Duration::from_secs(5), true);
        assert!(!p.drain_expired(t0 + Duration::from_secs(119)));
        assert!(p.drain_expired(t0 + Duration::from_secs(120)));
    }

    #[test]
    fn soft_switch_evaluator_and_non_resetting_dial_budget() {
        let mut eval = SoftSwitchEvaluator::default();
        // (a) Steady better candidate warms up 5 windows then switches on 3 consecutive wins.
        for i in 0..5u32 {
            let cur = WindowMetric::Realtime {
                miss_ppm: 5000 + (i % 2) * 100,
                p99_us: 12_000 + u64::from(i % 2) * 500,
            };
            let cand = WindowMetric::Realtime {
                miss_ppm: 4000,
                p99_us: 12_000,
            };
            assert!(!eval.record_pair(2, Some(cur), Some(cand)));
        }
        for (expected_trigger, expected_streak) in [(false, 1), (false, 2), (true, 3)] {
            let trigger = eval.record_pair(
                2,
                Some(WindowMetric::Realtime {
                    miss_ppm: 5000,
                    p99_us: 12_000,
                }),
                Some(WindowMetric::Realtime {
                    miss_ppm: 4000,
                    p99_us: 12_000,
                }),
            );
            assert_eq!(trigger, expected_trigger);
            assert_eq!(eval.streak(), expected_streak);
        }

        // (b) In-bound primary falls through to secondary p99_us; None resets streak.
        eval.reset();
        for i in 0..5u32 {
            let cur = WindowMetric::Realtime {
                miss_ppm: 5000 + (i % 2) * 100,
                p99_us: 12_000 + u64::from(i % 2) * 500,
            };
            let cand = WindowMetric::Realtime {
                miss_ppm: 5000,
                p99_us: 12_000,
            };
            assert!(!eval.record_pair(2, Some(cur), Some(cand)));
        }
        assert!(!eval.record_pair(
            2,
            Some(WindowMetric::Realtime {
                miss_ppm: 5050,
                p99_us: 12_200,
            }),
            Some(WindowMetric::Realtime {
                miss_ppm: 5000,
                p99_us: 12_000,
            }),
        ));
        assert_eq!(eval.streak(), 0);
        assert!(!eval.record_pair(
            2,
            Some(WindowMetric::Realtime {
                miss_ppm: 5050,
                p99_us: 13_000,
            }),
            Some(WindowMetric::Realtime {
                miss_ppm: 5000,
                p99_us: 12_000,
            }),
        ));
        assert_eq!(eval.streak(), 1);
        assert!(!eval.record_pair(2, None, None));
        assert_eq!(eval.streak(), 0);

        // (c) Sudden step jump wins window 1, then raises volatility bound and dampens window 2.
        eval.reset();
        for i in 0..5u32 {
            let cur = WindowMetric::Realtime {
                miss_ppm: 5000 + (i % 2) * 100,
                p99_us: 12_000,
            };
            let cand = WindowMetric::Realtime {
                miss_ppm: 5000,
                p99_us: 12_000,
            };
            assert!(!eval.record_pair(2, Some(cur), Some(cand)));
        }
        assert!(!eval.record_pair(
            2,
            Some(WindowMetric::Realtime {
                miss_ppm: 5000,
                p99_us: 12_000,
            }),
            Some(WindowMetric::Realtime {
                miss_ppm: 4000,
                p99_us: 12_000,
            }),
        ));
        assert_eq!(eval.streak(), 1);
        assert!(!eval.record_pair(
            2,
            Some(WindowMetric::Realtime {
                miss_ppm: 5000,
                p99_us: 12_000,
            }),
            Some(WindowMetric::Realtime {
                miss_ppm: 4000,
                p99_us: 12_000,
            }),
        ));
        assert_eq!(eval.streak(), 0);

        // (d) Bulk mode: goodput_bps tie within bound falls through to headroom_bps.
        eval.reset();
        for i in 0..5u64 {
            let cur = WindowMetric::Bulk {
                goodput_bps: 1_000 + (i % 2) * 100,
                headroom_bps: 200 + (i % 2) * 10,
            };
            let cand = WindowMetric::Bulk {
                goodput_bps: 1_000,
                headroom_bps: 300,
            };
            assert!(!eval.record_pair(3, Some(cur), Some(cand)));
        }
        for (expected_trigger, expected_streak) in [(false, 1), (false, 2), (true, 3)] {
            let trigger = eval.record_pair(
                3,
                Some(WindowMetric::Bulk {
                    goodput_bps: 1_050,
                    headroom_bps: 200,
                }),
                Some(WindowMetric::Bulk {
                    goodput_bps: 1_000,
                    headroom_bps: 300,
                }),
            );
            assert_eq!(trigger, expected_trigger);
            assert_eq!(eval.streak(), expected_streak);
        }

        // DialBudget caps at min(caller, 5s) and shrinks per attempt without resetting.
        let t0 = Instant::now();
        let b = DialBudget::new(t0, Duration::from_secs(10));
        assert_eq!(b.attempt_timeout(t0), Some(Duration::from_secs(2)));
        assert_eq!(
            b.attempt_timeout(t0 + Duration::from_millis(4500)),
            Some(Duration::from_millis(500))
        );
        assert_eq!(b.attempt_timeout(t0 + Duration::from_secs(5)), None);
        let short = DialBudget::new(t0, Duration::from_millis(750));
        assert_eq!(short.attempt_timeout(t0), Some(Duration::from_millis(750)));
    }

    #[test]
    fn close_flow_compacts_at_max_closed_flow_records() {
        let mut sess = LogicalSessionState::new(
            1,
            EpochPair {
                local: 1,
                remote: 1,
            },
        );
        for f in 2..=(MAX_CLOSED_FLOW_RECORDS as u32 + 1) {
            sess.close_flow(FlowId(f)).unwrap();
        }
        assert_eq!(sess.closed_flows.len(), MAX_CLOSED_FLOW_RECORDS);
        assert_eq!(sess.closed_flow_floor, None);
        // Out-of-order flow above cap still returns Busy.
        assert_eq!(
            sess.close_flow(FlowId(MAX_CLOSED_FLOW_RECORDS as u32 + 2)),
            Err(ErrorCode::Busy)
        );
        // Closing contiguous flow 1 MUST succeed and compact all 513 flows into floor.
        sess.close_flow(FlowId(1)).unwrap();
        assert_eq!(
            sess.closed_flow_floor,
            Some(MAX_CLOSED_FLOW_RECORDS as u32 + 1)
        );
        assert!(sess.closed_flows.is_empty());
    }

    #[tokio::test]
    async fn read_control_record_rejects_bad_lengths_and_tr_overlay_scope() {
        use ara_proto::mux::MAX_CONTROL_RECORD_LEN;
        use tokio::io::AsyncWriteExt as _;

        for (prefix, payload, allow_tr, expected) in [
            (0u32, Vec::new(), false, ErrorCode::InvalidLength),
            (
                (MAX_CONTROL_RECORD_LEN + 1) as u32,
                Vec::new(),
                false,
                ErrorCode::InvalidLength,
            ),
            (4u32, vec![0x01, 0x10], false, ErrorCode::InvalidLength),
            (
                21u32,
                vec![
                    0x06, 0x10, 0x01, 0x00, 0x04, 0x00, 0x00, 0x00, 0x05, 0x00, 0x00, 0x00, 0x00,
                    0x00, 0x00, 0x00, 0x01, 0xde, 0xad, 0xbe, 0xef,
                ],
                false,
                ErrorCode::InvalidFrame,
            ),
        ] {
            let (mut writer, mut reader) = tokio::io::duplex(64);
            writer.write_all(&prefix.to_be_bytes()).await.unwrap();
            writer.write_all(&payload).await.unwrap();
            writer.shutdown().await.unwrap();
            assert_eq!(
                read_control_record(&mut reader, allow_tr).await,
                Err(expected)
            );
        }
    }
}

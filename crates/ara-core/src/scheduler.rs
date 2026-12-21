//! S3-2 shared egress byte budgets, Peer DRR / P0-P3 scheduler, 100 ms congestion regulation,
//! bulk BDP window estimation, and Daemon 256 MiB parent memory budget.
//! Bounds follow docs/architecture/design.md:71-94 and docs/architecture/path-scheduling.md:48-78.

use std::{
    collections::{HashMap, VecDeque, hash_map::Entry},
    sync::atomic::{AtomicU64, Ordering},
    time::{Duration, Instant},
};

use ara_proto::{ErrorCode, FlowId, PeerId, TrafficClass};

static NEXT_BUDGET_ID: AtomicU64 = AtomicU64::new(1);

pub const DAEMON_PARENT_BUDGET_BYTES: usize = 256 * 1024 * 1024;
pub const DAEMON_CONTROL_RESERVE_BYTES: usize = 16 * 1024 * 1024;
pub const REASSEMBLY_SUB_BUDGET_BYTES: usize = 16 * 1024 * 1024;
pub const SPLIT_SUB_BUDGET_BYTES: usize = 96 * 1024 * 1024;
pub const FILE_SUB_BUDGET_BYTES: usize = 128 * 1024 * 1024;
pub const RSS_SHED_THRESHOLD_BYTES: usize = 512 * 1024 * 1024;

pub const PEER_DRR_QUANTUM: usize = 16 * 1024;
pub const PEER_DRR_MAX_DEFICIT: usize = 32 * 1024;
pub const CLASS_QUANTUM: [usize; 4] = [2 * 1024, 4 * 1024, 2 * 1024, 8 * 1024];
pub const CLASS_MAX_DEFICIT: [usize; 4] = [4 * 1024, 8 * 1024, 4 * 1024, 16 * 1024];
pub const P1_MAX_LOCAL_DWELL: Duration = Duration::from_millis(10);
pub const P1_END_TO_END_DEADLINE: Duration = Duration::from_millis(20);
pub const ROUND_MAX_ATTEMPTS: usize = 64;
pub const ROUND_MAX_BYTES: usize = 64 * 1024;
pub const ROUND_MAX_DURATION: Duration = Duration::from_micros(250);

pub const RTT_BASELINE_WINDOW: Duration = Duration::from_secs(60);
pub const CONGESTION_STEP_INTERVAL: Duration = Duration::from_millis(100);
pub const QUEUE_WARN_5MS: Duration = Duration::from_millis(5);
pub const QUEUE_WARN_10MS: Duration = Duration::from_millis(10);
pub const QUEUE_HIGH_15MS: Duration = Duration::from_millis(15);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemoryPool {
    Control,
    Reassembly,
    Split,
    File,
    General,
}

impl MemoryPool {
    const fn index(self) -> usize {
        match self {
            Self::Control => 0,
            Self::Reassembly => 1,
            Self::Split => 2,
            Self::File => 3,
            Self::General => 4,
        }
    }

    const fn cap(self) -> usize {
        match self {
            Self::Control => DAEMON_CONTROL_RESERVE_BYTES,
            Self::Reassembly => REASSEMBLY_SUB_BUDGET_BYTES,
            Self::Split => SPLIT_SUB_BUDGET_BYTES,
            Self::File => FILE_SUB_BUDGET_BYTES,
            Self::General => DAEMON_PARENT_BUDGET_BYTES - DAEMON_CONTROL_RESERVE_BYTES,
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct MemoryReservation {
    budget_id: u64,
    pool: MemoryPool,
    bytes: usize,
}

impl MemoryReservation {
    pub fn pool(&self) -> MemoryPool {
        self.pool
    }

    pub fn bytes(&self) -> usize {
        self.bytes
    }
}

/// Device-wide 256 MiB managed memory parent budget keeping 16 MiB reserved for control/reclaim.
#[derive(Debug)]
pub struct ParentMemoryBudget {
    budget_id: u64,
    used_by_pool: [usize; 5],
    total_used: usize,
    peak_bytes: usize,
    denied_by_pool: [u64; 5],
}

impl Default for ParentMemoryBudget {
    fn default() -> Self {
        Self::new()
    }
}

impl ParentMemoryBudget {
    pub fn new() -> Self {
        Self {
            budget_id: NEXT_BUDGET_ID.fetch_add(1, Ordering::Relaxed),
            used_by_pool: [0; 5],
            total_used: 0,
            peak_bytes: 0,
            denied_by_pool: [0; 5],
        }
    }

    pub fn total_used(&self) -> usize {
        self.total_used
    }

    pub fn pool_used(&self, pool: MemoryPool) -> usize {
        self.used_by_pool[pool.index()]
    }

    pub fn peak_bytes(&self) -> usize {
        self.peak_bytes
    }

    pub fn denied_count(&self, pool: MemoryPool) -> u64 {
        self.denied_by_pool[pool.index()]
    }

    pub fn rss_under_pressure(observed_rss_bytes: usize) -> bool {
        observed_rss_bytes >= RSS_SHED_THRESHOLD_BYTES
    }

    pub fn reserve(
        &mut self,
        pool: MemoryPool,
        bytes: usize,
    ) -> Result<MemoryReservation, ErrorCode> {
        let idx = pool.index();
        let next_pool = self.used_by_pool[idx]
            .checked_add(bytes)
            .ok_or(ErrorCode::Busy)?;
        let next_total = self.total_used.checked_add(bytes).ok_or(ErrorCode::Busy)?;
        let non_control_used = self.total_used - self.used_by_pool[MemoryPool::Control.index()];
        let limit_ok = match pool {
            MemoryPool::Control => next_total <= DAEMON_PARENT_BUDGET_BYTES,
            _ => {
                next_pool <= pool.cap()
                    && non_control_used.checked_add(bytes).is_some_and(|v| {
                        v <= DAEMON_PARENT_BUDGET_BYTES - DAEMON_CONTROL_RESERVE_BYTES
                    })
                    && next_total <= DAEMON_PARENT_BUDGET_BYTES
            }
        };
        if !limit_ok {
            self.denied_by_pool[idx] = self.denied_by_pool[idx].saturating_add(1);
            return Err(ErrorCode::Busy);
        }
        self.used_by_pool[idx] = next_pool;
        self.total_used = next_total;
        self.peak_bytes = self.peak_bytes.max(next_total);
        Ok(MemoryReservation {
            budget_id: self.budget_id,
            pool,
            bytes,
        })
    }

    pub fn release(&mut self, res: MemoryReservation) -> bool {
        if res.budget_id != self.budget_id {
            return false;
        }
        let idx = res.pool.index();
        if self.used_by_pool[idx] < res.bytes || self.total_used < res.bytes {
            return false;
        }
        self.used_by_pool[idx] -= res.bytes;
        self.total_used -= res.bytes;
        true
    }
}

/// Exact integer-remainder byte token bucket with carry-over debt for overshoots and external bypasses.
#[derive(Debug, Clone)]
pub struct ByteTokenBucket {
    rate_bps: Option<u64>,
    max_wire_packet: usize,
    capacity: u64,
    tokens: u64,
    debt: u64,
    rem_ns_bytes: u128,
    last_refill: Instant,
}

impl ByteTokenBucket {
    pub fn new(rate_bps: Option<u64>, max_wire_packet: usize, now: Instant) -> Self {
        let capacity = Self::compute_capacity(rate_bps, max_wire_packet);
        Self {
            rate_bps,
            max_wire_packet,
            capacity,
            tokens: capacity,
            debt: 0,
            rem_ns_bytes: 0,
            last_refill: now,
        }
    }

    fn compute_capacity(rate_bps: Option<u64>, max_wire_packet: usize) -> u64 {
        let burst_5ms = rate_bps.map_or(0, |bps| {
            // Convert bits/sec to bytes per 5 ms: bps / 8 * 5 / 1000 = bps / 1600.
            (u128::from(bps) * 5) / 8_000
        });
        burst_5ms.max(max_wire_packet as u128).min(u64::MAX as u128) as u64
    }

    pub fn set_rate(&mut self, rate_bps: Option<u64>, now: Instant) {
        self.refill(now);
        self.rate_bps = rate_bps;
        self.capacity = Self::compute_capacity(rate_bps, self.max_wire_packet);
        self.tokens = self.tokens.min(self.capacity);
        self.rem_ns_bytes = 0;
    }

    pub fn rate_bps(&self) -> Option<u64> {
        self.rate_bps
    }

    pub fn tokens(&self) -> u64 {
        self.tokens
    }

    pub fn debt(&self) -> u64 {
        self.debt
    }

    pub fn capacity(&self) -> u64 {
        self.capacity
    }

    pub fn refill(&mut self, now: Instant) {
        let Some(bps) = self.rate_bps else {
            self.last_refill = now.max(self.last_refill);
            return;
        };
        let elapsed = now.saturating_duration_since(self.last_refill);
        if elapsed.is_zero() {
            return;
        }
        self.last_refill = now;
        let numerator = self
            .rem_ns_bytes
            .saturating_add(u128::from(bps).saturating_mul(elapsed.as_nanos()));
        let denom = 8_000_000_000u128;
        let gained = (numerator / denom).min(u64::MAX as u128) as u64;
        self.rem_ns_bytes = numerator % denom;
        self.apply_gained(gained);
    }

    fn apply_gained(&mut self, mut gained: u64) {
        if self.debt > 0 {
            let paid = gained.min(self.debt);
            self.debt -= paid;
            gained -= paid;
        }
        if gained > 0 {
            self.tokens = self.tokens.saturating_add(gained).min(self.capacity);
        }
    }

    pub fn has_credit(&self, bytes: usize) -> bool {
        if self.rate_bps.is_none() {
            return true;
        }
        self.debt == 0 && self.tokens >= bytes as u64
    }

    /// Atomically refill and deduct `bytes` from every layer only when all layers can afford it.
    pub fn try_reserve_all(
        layers: &mut [&mut ByteTokenBucket],
        bytes: usize,
        now: Instant,
    ) -> bool {
        for layer in layers.iter_mut() {
            layer.refill(now);
        }
        if !layers.iter().all(|layer| layer.has_credit(bytes)) {
            return false;
        }
        for layer in layers.iter_mut() {
            if layer.rate_bps.is_some() {
                layer.tokens -= bytes as u64;
            }
        }
        true
    }

    /// Reconcile a prior reservation against actual wire bytes sent (refund unused or carry debt).
    pub fn settle(&mut self, reserved: usize, actual_sent: usize) {
        if self.rate_bps.is_none() {
            return;
        }
        if actual_sent <= reserved {
            let refund = (reserved - actual_sent) as u64;
            self.apply_gained(refund);
        } else {
            self.charge_extra((actual_sent - reserved) as u64);
        }
    }

    /// Charge kernel/library bypass bytes directly from tokens, spilling excess into debt.
    pub fn charge_extra(&mut self, extra_bytes: u64) {
        if extra_bytes == 0 {
            return;
        }
        if self.rate_bps.is_none() {
            return;
        }
        if self.tokens >= extra_bytes {
            self.tokens -= extra_bytes;
        } else {
            let deficit = extra_bytes - self.tokens;
            self.tokens = 0;
            self.debt = self.debt.saturating_add(deficit);
        }
    }
}

/// Reset-safe monotonic counter tracker producing real incremental byte deltas.
#[derive(Debug, Default, Clone, Copy)]
pub struct ExternalByteCounter {
    last: Option<u64>,
}

impl ExternalByteCounter {
    /// Returns `None` on initial sample or counter reset/wrap so bogus deltas are never charged.
    pub fn observe(&mut self, total: u64) -> Option<u64> {
        let prev = self.last.replace(total)?;
        if total < prev {
            return None;
        }
        Some(total - prev)
    }

    pub fn reset(&mut self) {
        self.last = None;
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScheduledItem {
    pub flow_id: FlowId,
    pub class: TrafficClass,
    pub wire_bytes: usize,
    pub enqueued_at: Instant,
    pub sequence: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SendAttemptOutcome {
    Sent { actual_bytes: usize },
    Failed,
    Yield,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct RoundResult {
    pub attempts: usize,
    pub bytes_sent: usize,
    pub p1_expired: usize,
    pub yielded_by_budget: bool,
}

struct PeerQueues {
    deficit: usize,
    class_deficits: [usize; 4],
    queues: [VecDeque<ScheduledItem>; 4],
    resume_pending: bool,
}

impl PeerQueues {
    fn new() -> Self {
        Self {
            deficit: 0,
            class_deficits: [0; 4],
            queues: std::array::from_fn(|_| VecDeque::new()),
            resume_pending: false,
        }
    }

    fn is_empty(&self) -> bool {
        self.queues.iter().all(VecDeque::is_empty)
    }

    fn class_index(class: TrafficClass) -> usize {
        match class {
            TrafficClass::Control => 0,
            TrafficClass::Realtime => 1,
            TrafficClass::Interactive => 2,
            TrafficClass::Bulk => 3,
        }
    }
}

/// Fair Peer-level byte DRR scheduler with P0-P3 quanta, P1 dwell expiration, and bounded work slices.
pub struct PeerDrrScheduler {
    peers: HashMap<PeerId, PeerQueues>,
    order: VecDeque<PeerId>,
    per_class_limit: usize,
    p1_local_expired: u64,
}

impl PeerDrrScheduler {
    pub fn new(per_class_limit: usize) -> Self {
        assert!(per_class_limit > 0, "per_class_limit must be positive");
        Self {
            peers: HashMap::new(),
            order: VecDeque::new(),
            per_class_limit,
            p1_local_expired: 0,
        }
    }

    pub fn p1_local_expired(&self) -> u64 {
        self.p1_local_expired
    }

    pub fn pending_count(&self, peer_id: PeerId, class: TrafficClass) -> usize {
        self.peers
            .get(&peer_id)
            .map_or(0, |p| p.queues[PeerQueues::class_index(class)].len())
    }

    pub fn p1_remaining_budget(
        enqueued_at: Instant,
        now: Instant,
        one_way_prop_upper: Duration,
        recv_budget: Duration,
        clock_uncertainty: Duration,
    ) -> Duration {
        let elapsed = now.saturating_duration_since(enqueued_at);
        P1_END_TO_END_DEADLINE
            .saturating_sub(elapsed)
            .saturating_sub(one_way_prop_upper)
            .saturating_sub(recv_budget)
            .saturating_sub(clock_uncertainty)
    }

    pub fn enqueue(&mut self, peer_id: PeerId, item: ScheduledItem) -> Result<(), ErrorCode> {
        if item.wire_bytes > PEER_DRR_MAX_DEFICIT {
            return Err(ErrorCode::InvalidLength);
        }
        let cidx = PeerQueues::class_index(item.class);
        let pq = match self.peers.entry(peer_id) {
            Entry::Occupied(entry) => entry.into_mut(),
            Entry::Vacant(entry) => {
                self.order.push_back(peer_id);
                entry.insert(PeerQueues::new())
            }
        };
        if pq.queues[cidx].len() >= self.per_class_limit {
            return Err(ErrorCode::Busy);
        }
        pq.queues[cidx].push_back(item);
        Ok(())
    }

    pub fn expire_p1(&mut self, now: Instant) -> usize {
        let mut expired = 0usize;
        for pq in self.peers.values_mut() {
            let q = &mut pq.queues[1];
            while let Some(front) = q.front() {
                if now.saturating_duration_since(front.enqueued_at) >= P1_MAX_LOCAL_DWELL {
                    q.pop_front();
                    expired += 1;
                } else {
                    break;
                }
            }
            if q.is_empty() {
                pq.class_deficits[1] = 0;
            }
        }
        self.p1_local_expired = self.p1_local_expired.saturating_add(expired as u64);
        self.cleanup_empty_peers();
        expired
    }

    fn cleanup_empty_peers(&mut self) {
        self.order.retain(|pid| {
            let keep = self.peers.get(pid).is_some_and(|p| !p.is_empty());
            if !keep {
                self.peers.remove(pid);
            }
            keep
        });
    }

    /// Execute one bounded scheduling round, rotating cursor cleanly across peers.
    pub fn run_round<F>(
        &mut self,
        now: Instant,
        max_attempts: usize,
        max_bytes: usize,
        max_duration: Duration,
        mut send: F,
    ) -> RoundResult
    where
        F: FnMut(PeerId, ScheduledItem) -> SendAttemptOutcome,
    {
        let start = Instant::now();
        let p1_expired = self.expire_p1(now);
        let mut res = RoundResult {
            attempts: p1_expired,
            p1_expired,
            ..RoundResult::default()
        };
        let peer_count = self.order.len();
        for _ in 0..peer_count {
            if res.attempts >= max_attempts
                || res.bytes_sent >= max_bytes
                || start.elapsed() >= max_duration
            {
                res.yielded_by_budget = true;
                break;
            }
            let Some(peer_id) = self.order.pop_front() else {
                break;
            };
            let Some(pq) = self.peers.get_mut(&peer_id) else {
                continue;
            };
            if !pq.resume_pending {
                pq.deficit = pq
                    .deficit
                    .saturating_add(PEER_DRR_QUANTUM)
                    .min(PEER_DRR_MAX_DEFICIT);
                for (cidx, quantum) in CLASS_QUANTUM.iter().enumerate() {
                    if !pq.queues[cidx].is_empty() {
                        pq.class_deficits[cidx] = pq.class_deficits[cidx]
                            .saturating_add(*quantum)
                            .min(CLASS_MAX_DEFICIT[cidx]);
                    } else {
                        pq.class_deficits[cidx] = 0;
                    }
                }
            }
            pq.resume_pending = false;

            // Priority order within a peer: P1 Realtime first, then P0 Control, P2 Interactive, P3 Bulk.
            let mut peer_yielded = false;
            let mut budget_exhausted = false;
            // First serve each ready class up to its own deficit; then allow unused Peer credit to spill.
            'peer: for pass in 0..2 {
                for cidx in [1usize, 0, 2, 3] {
                    while let Some(head) = pq.queues[cidx].front().copied() {
                        if res.attempts >= max_attempts
                            || res.bytes_sent >= max_bytes
                            || start.elapsed() >= max_duration
                        {
                            res.yielded_by_budget = true;
                            budget_exhausted = true;
                            break 'peer;
                        }
                        if head.wire_bytes > pq.deficit {
                            break;
                        }
                        if pass == 0 && head.wire_bytes > pq.class_deficits[cidx] {
                            break;
                        }
                        let outcome = send(peer_id, head);
                        res.attempts += 1;
                        match outcome {
                            SendAttemptOutcome::Sent { actual_bytes } => {
                                pq.queues[cidx].pop_front();
                                let charge = actual_bytes.min(pq.deficit);
                                pq.deficit -= charge;
                                pq.class_deficits[cidx] =
                                    pq.class_deficits[cidx].saturating_sub(charge);
                                res.bytes_sent = res.bytes_sent.saturating_add(actual_bytes);
                            }
                            SendAttemptOutcome::Failed => {
                                pq.queues[cidx].pop_front();
                            }
                            SendAttemptOutcome::Yield => {
                                peer_yielded = true;
                                break 'peer;
                            }
                        }
                    }
                    if pq.queues[cidx].is_empty() {
                        pq.class_deficits[cidx] = 0;
                    }
                }
            }

            if pq.is_empty() {
                self.peers.remove(&peer_id);
            } else if budget_exhausted {
                pq.resume_pending = true;
                self.order.push_front(peer_id);
                break;
            } else {
                let _ = peer_yielded;
                self.order.push_back(peer_id);
            }
        }
        res
    }
}

/// 60 s sliding minimum RTT baseline per path instance.
#[derive(Debug, Default)]
pub struct RttBaseline {
    samples: VecDeque<(Instant, Duration)>,
}

impl RttBaseline {
    pub fn record(&mut self, now: Instant, rtt: Duration) -> Duration {
        while let Some((at, _)) = self.samples.front() {
            if now.saturating_duration_since(*at) > RTT_BASELINE_WINDOW {
                self.samples.pop_front();
            } else {
                break;
            }
        }
        while let Some((_, back_rtt)) = self.samples.back() {
            if *back_rtt >= rtt {
                self.samples.pop_back();
            } else {
                break;
            }
        }
        self.samples.push_back((now, rtt));
        self.samples.front().map_or(rtt, |(_, min)| *min)
    }

    pub fn queue_delay(&self, srtt: Duration) -> Duration {
        let Some((_, base)) = self.samples.front() else {
            return Duration::ZERO;
        };
        srtt.saturating_sub(*base)
    }

    pub fn reset(&mut self) {
        self.samples.clear();
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RegulationInput {
    pub hard_stop: bool,
    pub q: Duration,
    pub has_load: bool,
    pub has_p1_demand: bool,
    pub rt_feedback_complete: bool,
    pub rt_worsened: bool,
    pub p1_local_expired: bool,
    pub healthy_rate_sample_bps: Option<u64>,
    pub observable_service_rate_bps: Option<u64>,
    pub non_bulk_overhead_bps: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegulationBranch {
    HardStop,
    Pause,
    Halve,
    Cut30,
    Cut15,
    RecoverStep,
    FirstHealthy,
    Hold,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RegulationDecision {
    pub branch: RegulationBranch,
    pub paused: bool,
    pub stop_copies: bool,
    pub limit_bps: Option<u64>,
}

/// Exact 100 ms bulk-credit regulator matching docs/architecture/path-scheduling.md:58-77.
#[derive(Debug, Default)]
pub struct CongestionRegulator {
    q_prev: Option<Duration>,
    healthy_cap_bps: Option<u64>,
    current_limit_bps: Option<u64>,
    pre_pause_limit_bps: Option<u64>,
    paused: bool,
    healthy_streak: u32,
    rt_worsened_streak: u32,
    p1_expired_streak: u32,
}

impl CongestionRegulator {
    pub fn reset(&mut self) {
        *self = Self::default();
    }

    pub fn paused(&self) -> bool {
        self.paused
    }

    pub fn current_limit_bps(&self) -> Option<u64> {
        self.current_limit_bps
    }

    fn freeze_cap(&mut self, sample: Option<u64>) -> Option<u64> {
        if self.healthy_cap_bps.is_none() {
            self.healthy_cap_bps = sample.filter(|&v| v > 0);
        }
        self.current_limit_bps.or(self.healthy_cap_bps)
    }

    pub fn step(&mut self, input: RegulationInput) -> RegulationDecision {
        if input.hard_stop {
            self.healthy_streak = 0;
            self.rt_worsened_streak = 0;
            self.p1_expired_streak = 0;
            self.q_prev = Some(input.q);
            return RegulationDecision {
                branch: RegulationBranch::HardStop,
                paused: true,
                stop_copies: true,
                limit_bps: self.current_limit_bps,
            };
        }

        let q_rising = self.q_prev.is_some_and(|prev| input.q > prev);
        let rt_worsened = input.rt_feedback_complete && input.rt_worsened;
        if rt_worsened {
            self.rt_worsened_streak = self.rt_worsened_streak.saturating_add(1);
        } else {
            self.rt_worsened_streak = 0;
        }
        if input.p1_local_expired {
            self.p1_expired_streak = self.p1_expired_streak.saturating_add(1);
        } else {
            self.p1_expired_streak = 0;
        }

        // Bandwidth-drop clamp: tighten credit to observed service rate minus non-bulk overhead.
        let mut clamped = false;
        if q_rising && let Some(service_bps) = input.observable_service_rate_bps {
            let net = service_bps.saturating_sub(input.non_bulk_overhead_bps);
            if self.current_limit_bps.is_none_or(|cur| net < cur) {
                self.freeze_cap(input.healthy_rate_sample_bps);
                self.current_limit_bps = Some(net);
                clamped = true;
            }
        }

        let decision = if (input.q >= QUEUE_HIGH_15MS && self.rt_worsened_streak >= 2)
            || self.p1_expired_streak >= 2
        {
            self.pre_pause_limit_bps = self
                .current_limit_bps
                .or(input.healthy_rate_sample_bps.filter(|&v| v > 0))
                .or(self.pre_pause_limit_bps);
            self.freeze_cap(input.healthy_rate_sample_bps);
            self.paused = true;
            self.healthy_streak = 0;
            RegulationDecision {
                branch: RegulationBranch::Pause,
                paused: true,
                stop_copies: true,
                limit_bps: self.current_limit_bps,
            }
        } else if input.q >= QUEUE_HIGH_15MS || (q_rising && rt_worsened) {
            let base = self.freeze_cap(input.healthy_rate_sample_bps);
            self.current_limit_bps = base.map(|b| b / 2);
            self.healthy_streak = 0;
            RegulationDecision {
                branch: RegulationBranch::Halve,
                paused: self.paused,
                stop_copies: true,
                limit_bps: self.current_limit_bps,
            }
        } else if input.q >= QUEUE_WARN_10MS && q_rising {
            let base = self.freeze_cap(input.healthy_rate_sample_bps);
            self.current_limit_bps = base.map(|b| (u128::from(b) * 70 / 100) as u64);
            self.healthy_streak = 0;
            RegulationDecision {
                branch: RegulationBranch::Cut30,
                paused: self.paused,
                stop_copies: self.paused,
                limit_bps: self.current_limit_bps,
            }
        } else if input.q >= QUEUE_WARN_5MS && q_rising {
            let base = self.freeze_cap(input.healthy_rate_sample_bps);
            self.current_limit_bps = base.map(|b| (u128::from(b) * 85 / 100) as u64);
            self.healthy_streak = 0;
            RegulationDecision {
                branch: RegulationBranch::Cut15,
                paused: self.paused,
                stop_copies: self.paused,
                limit_bps: self.current_limit_bps,
            }
        } else {
            let rt_ok = !input.has_p1_demand || input.rt_feedback_complete;
            if !clamped
                && input.has_load
                && input.q < QUEUE_WARN_5MS
                && !input.p1_local_expired
                && !rt_worsened
                && rt_ok
            {
                self.healthy_streak = self.healthy_streak.saturating_add(1);
                if self.healthy_streak >= 2 {
                    if self.paused {
                        self.paused = false;
                        self.current_limit_bps =
                            match (self.pre_pause_limit_bps.take(), self.current_limit_bps) {
                                (Some(pre), Some(cur)) => Some(pre.div_ceil(2).min(cur)),
                                (Some(pre), None) => Some(pre.div_ceil(2)),
                                (None, cur) => cur.map(|v| v.div_ceil(2)),
                            };
                    } else if let (Some(cap), Some(cur)) =
                        (self.healthy_cap_bps, self.current_limit_bps)
                    {
                        let step = cap.div_ceil(10);
                        let next = cur.saturating_add(step).min(cap);
                        if next >= cap {
                            self.current_limit_bps = None;
                            self.healthy_cap_bps = None;
                        } else {
                            self.current_limit_bps = Some(next);
                        }
                    }
                    RegulationDecision {
                        branch: RegulationBranch::RecoverStep,
                        paused: self.paused,
                        stop_copies: false,
                        limit_bps: self.current_limit_bps,
                    }
                } else {
                    RegulationDecision {
                        branch: RegulationBranch::FirstHealthy,
                        paused: self.paused,
                        stop_copies: self.paused,
                        limit_bps: self.current_limit_bps,
                    }
                }
            } else {
                self.healthy_streak = 0;
                RegulationDecision {
                    branch: RegulationBranch::Hold,
                    paused: self.paused,
                    stop_copies: self.paused,
                    limit_bps: self.current_limit_bps,
                }
            }
        };

        self.q_prev = Some(input.q);
        decision
    }
}

/// Bulk BDP window estimator using goodput (bytes/sec) and smoothed RTT.
pub fn estimate_bulk_windows(
    goodput_bytes_per_sec: Option<u64>,
    srtt: Duration,
    initial_lib_window_bytes: usize,
    max_wire_packet: usize,
) -> (usize, usize) {
    let Some(gps) = goodput_bytes_per_sec.filter(|&v| v > 0) else {
        return (
            initial_lib_window_bytes.max(max_wire_packet),
            initial_lib_window_bytes.max(max_wire_packet),
        );
    };
    let bdp = (u128::from(gps).saturating_mul(srtt.as_nanos()) / 1_000_000_000u128)
        .min(usize::MAX as u128) as usize;
    let pre_lib_cap = ((u128::from(gps) * 10) / 1_000u128).min(usize::MAX as u128) as usize;
    (
        pre_lib_cap.max(max_wire_packet),
        bdp.saturating_mul(2).max(max_wire_packet),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn peer(b: u8) -> PeerId {
        PeerId([b; 32])
    }

    #[test]
    fn parent_budget_preserves_16mib_control_reserve_and_rejects_foreign_permits() {
        let mut a = ParentMemoryBudget::new();
        let mut b = ParentMemoryBudget::new();
        // Split (96 MiB) + File (128 MiB) + Reassembly (16 MiB) = 240 MiB exact non-control budget.
        let r_reasm = a
            .reserve(MemoryPool::Reassembly, REASSEMBLY_SUB_BUDGET_BYTES)
            .unwrap();
        let r_split = a
            .reserve(MemoryPool::Split, SPLIT_SUB_BUDGET_BYTES)
            .unwrap();
        let r_file = a.reserve(MemoryPool::File, FILE_SUB_BUDGET_BYTES).unwrap();
        assert_eq!(a.total_used(), 240 * 1024 * 1024);
        assert_eq!(a.reserve(MemoryPool::General, 1), Err(ErrorCode::Busy));
        assert_eq!(a.denied_count(MemoryPool::General), 1);
        // Control still accesses the reserved 16 MiB!
        let r_ctrl = a
            .reserve(MemoryPool::Control, DAEMON_CONTROL_RESERVE_BYTES)
            .unwrap();
        assert_eq!(a.total_used(), DAEMON_PARENT_BUDGET_BYTES);
        assert_eq!(a.reserve(MemoryPool::Control, 1), Err(ErrorCode::Busy));
        // Foreign budget rejects release.
        assert!(!b.release(r_ctrl));
        assert_eq!(a.total_used(), DAEMON_PARENT_BUDGET_BYTES);
        assert!(a.release(r_reasm));
        assert!(a.release(r_split));
        assert!(a.release(r_file));
        assert_eq!(a.total_used(), DAEMON_CONTROL_RESERVE_BYTES);
        assert!(ParentMemoryBudget::rss_under_pressure(
            RSS_SHED_THRESHOLD_BYTES
        ));
        assert!(!ParentMemoryBudget::rss_under_pressure(
            RSS_SHED_THRESHOLD_BYTES - 1
        ));
    }

    #[test]
    fn token_bucket_preserves_remainder_settles_atomic_layers_and_tracks_debt() {
        let t0 = Instant::now();
        // 8000 bps = 1000 B/s; burst_5ms = 5 B, min packet = 100 B.
        let mut outer = ByteTokenBucket::new(Some(8_000), 100, t0);
        let mut peer_b = ByteTokenBucket::new(Some(16_000), 100, t0);
        assert!(ByteTokenBucket::try_reserve_all(
            &mut [&mut outer, &mut peer_b],
            100,
            t0
        ));
        assert_eq!(outer.tokens(), 0);
        assert_eq!(peer_b.tokens(), 0);
        // Partial refill across 10 x 100 us = 1 ms = 1 byte exact (remainder preserved!).
        for step in 1..=10u64 {
            outer.refill(t0 + Duration::from_micros(step * 100));
        }
        assert_eq!(outer.tokens(), 1);
        // Atomic multi-layer reserve must NOT deduct peer_b when outer is short.
        peer_b.refill(t0 + Duration::from_millis(100));
        assert!(!ByteTokenBucket::try_reserve_all(
            &mut [&mut outer, &mut peer_b],
            50,
            t0 + Duration::from_millis(1)
        ));
        assert_eq!(peer_b.tokens(), 100);
        // Overshoot settlement creates debt; refill pays debt before restoring tokens.
        outer.settle(10, 40);
        assert_eq!(outer.debt(), 29);
        assert!(!outer.has_credit(1));
        outer.refill(t0 + Duration::from_millis(30));
        assert_eq!(outer.debt(), 0);
        assert_eq!(outer.tokens(), 0);
        // External counter reset returns None instead of charging wrap delta.
        let mut ctr = ExternalByteCounter::default();
        assert_eq!(ctr.observe(1000), None);
        assert_eq!(ctr.observe(1250), Some(250));
        assert_eq!(ctr.observe(10), None);
        assert_eq!(ctr.observe(30), Some(20));
    }

    #[test]
    fn peer_drr_expires_p1_dwell_and_yields_at_budget_while_serving_all_classes() {
        let t0 = Instant::now();
        let mut sched = PeerDrrScheduler::new(16);
        let p1 = peer(1);
        let p2 = peer(2);
        sched
            .enqueue(
                p1,
                ScheduledItem {
                    flow_id: FlowId(1),
                    class: TrafficClass::Realtime,
                    wire_bytes: 200,
                    enqueued_at: t0,
                    sequence: 1,
                },
            )
            .unwrap();
        sched
            .enqueue(
                p1,
                ScheduledItem {
                    flow_id: FlowId(2),
                    class: TrafficClass::Bulk,
                    wire_bytes: 1200,
                    enqueued_at: t0,
                    sequence: 1,
                },
            )
            .unwrap();
        sched
            .enqueue(
                p2,
                ScheduledItem {
                    flow_id: FlowId(3),
                    class: TrafficClass::Control,
                    wire_bytes: 100,
                    enqueued_at: t0,
                    sequence: 1,
                },
            )
            .unwrap();
        // P1 aged 10 ms expires before sending.
        let mut sent = Vec::new();
        let r = sched.run_round(
            t0 + P1_MAX_LOCAL_DWELL,
            64,
            ROUND_MAX_BYTES,
            ROUND_MAX_DURATION,
            |p, it| {
                sent.push((p, it.class, it.wire_bytes));
                SendAttemptOutcome::Sent {
                    actual_bytes: it.wire_bytes,
                }
            },
        );
        assert_eq!(r.p1_expired, 1);
        assert_eq!(sched.p1_local_expired(), 1);
        assert_eq!(sent.len(), 2);
        assert_eq!(sent[0], (p1, TrafficClass::Bulk, 1200));
        assert_eq!(sent[1], (p2, TrafficClass::Control, 100));
        // P1 remaining budget saturates at zero when overhead exceeds 20 ms.
        assert_eq!(
            PeerDrrScheduler::p1_remaining_budget(
                t0,
                t0 + Duration::from_millis(12),
                Duration::from_millis(10),
                Duration::from_millis(1),
                Duration::from_millis(1),
            ),
            Duration::ZERO
        );
    }

    #[test]
    fn congestion_regulator_matches_hand_calculated_vector_boundaries_and_pause() {
        let mut reg = CongestionRegulator::default();
        let base_in = RegulationInput {
            hard_stop: false,
            q: Duration::from_millis(4),
            has_load: true,
            has_p1_demand: false,
            rt_feedback_complete: true,
            rt_worsened: false,
            p1_local_expired: false,
            healthy_rate_sample_bps: Some(100_000_000),
            observable_service_rate_bps: None,
            non_bulk_overhead_bps: 0,
        };
        // 4.999 ms stays healthy; 5.000 ms with rising Q cuts 15% (85 Mbps).
        let _ = reg.step(RegulationInput {
            q: Duration::from_micros(4_999),
            ..base_in
        });
        let d1 = reg.step(RegulationInput {
            q: Duration::from_millis(5),
            ..base_in
        });
        assert_eq!(d1.branch, RegulationBranch::Cut15);
        assert_eq!(d1.limit_bps, Some(85_000_000));
        // Rising to 10 ms cuts 30% (59.5 Mbps).
        let d2 = reg.step(RegulationInput {
            q: Duration::from_millis(10),
            ..base_in
        });
        assert_eq!(d2.branch, RegulationBranch::Cut30);
        assert_eq!(d2.limit_bps, Some(59_500_000));
        // Two consecutive healthy windows: 1st holds, 2nd adds +10% of 100 Mbps = 69.5 Mbps.
        let h1 = reg.step(RegulationInput {
            q: Duration::from_millis(4),
            ..base_in
        });
        assert_eq!(h1.branch, RegulationBranch::FirstHealthy);
        assert_eq!(h1.limit_bps, Some(59_500_000));
        let h2 = reg.step(RegulationInput {
            q: Duration::from_millis(4),
            ..base_in
        });
        assert_eq!(h2.branch, RegulationBranch::RecoverStep);
        assert_eq!(h2.limit_bps, Some(69_500_000));
        // Two consecutive P1 local expirations pause while preserving limit_bps (NOT multiplying to 0).
        let _ = reg.step(RegulationInput {
            p1_local_expired: true,
            ..base_in
        });
        let p = reg.step(RegulationInput {
            p1_local_expired: true,
            ..base_in
        });
        assert_eq!(p.branch, RegulationBranch::Pause);
        assert!(p.paused);
        assert_eq!(p.limit_bps, Some(69_500_000));
        // Unpause requires 2 healthy windows and resumes at half of pre-pause rate.
        let uh1 = reg.step(RegulationInput {
            q: Duration::from_millis(2),
            ..base_in
        });
        assert!(uh1.paused);
        let uh2 = reg.step(RegulationInput {
            q: Duration::from_millis(2),
            ..base_in
        });
        assert!(!uh2.paused);
        assert_eq!(uh2.limit_bps, Some(34_750_000));
        // Missing RT feedback while P1 has demand blocks recovery.
        let blocked = reg.step(RegulationInput {
            has_p1_demand: true,
            rt_feedback_complete: false,
            q: Duration::from_millis(1),
            ..base_in
        });
        assert_eq!(blocked.branch, RegulationBranch::Hold);
    }

    #[test]
    fn bulk_window_estimator_never_locks_zero() {
        assert_eq!(
            estimate_bulk_windows(None, Duration::from_millis(20), 64_000, 1_200),
            (64_000, 64_000)
        );
        // 10 MB/s at 20 ms RTT => BDP = 200 KB; pre_lib = 100 KB (10 ms), file = 400 KB (2 BDP).
        assert_eq!(
            estimate_bulk_windows(Some(10_000_000), Duration::from_millis(20), 64_000, 1_200),
            (100_000, 400_000)
        );
    }

    #[test]
    fn audit_fixes_cover_pause_clamp_incomplete_rt_drr_yield_and_token_rate_none() {
        // Unpause must not jump above in-pause bandwidth-drop clamp, and stop_copies stays true while paused.
        let mut reg = CongestionRegulator::default();
        let base_in = RegulationInput {
            hard_stop: false,
            q: Duration::from_millis(2),
            has_load: true,
            has_p1_demand: false,
            rt_feedback_complete: true,
            rt_worsened: false,
            p1_local_expired: false,
            healthy_rate_sample_bps: Some(100_000_000),
            observable_service_rate_bps: None,
            non_bulk_overhead_bps: 0,
        };
        let _ = reg.step(RegulationInput {
            q: Duration::from_millis(2),
            ..base_in
        });
        // Incomplete RT feedback must NOT halve even when rt_worsened = true and q is rising,
        // and must Hold (not recover) when P1 has demand.
        let inc = reg.step(RegulationInput {
            q: Duration::from_millis(3),
            has_p1_demand: true,
            rt_feedback_complete: false,
            rt_worsened: true,
            ..base_in
        });
        assert_eq!(inc.branch, RegulationBranch::Hold);
        assert_eq!(inc.limit_bps, None);

        // Pause at 69.5 Mbps, then clamp to 8.5 Mbps while paused.
        let _ = reg.step(RegulationInput {
            p1_local_expired: true,
            healthy_rate_sample_bps: Some(69_500_000),
            ..base_in
        });
        let paused = reg.step(RegulationInput {
            p1_local_expired: true,
            healthy_rate_sample_bps: Some(69_500_000),
            ..base_in
        });
        assert!(paused.paused && paused.stop_copies);
        let clamped = reg.step(RegulationInput {
            q: Duration::from_millis(4),
            observable_service_rate_bps: Some(8_500_000),
            ..base_in
        });
        assert!(clamped.paused && clamped.stop_copies);
        assert_eq!(clamped.limit_bps, Some(8_500_000));
        let fh = reg.step(RegulationInput {
            q: Duration::from_millis(1),
            ..base_in
        });
        assert!(fh.paused && fh.stop_copies);
        let resumed = reg.step(RegulationInput {
            q: Duration::from_millis(1),
            ..base_in
        });
        assert!(!resumed.paused);
        assert_eq!(resumed.limit_bps, Some(8_500_000));

        // PeerDrrScheduler: reject > 32 KiB, Yield must not starve peer 2, budget exhaustion resumes without double quantum.
        let t0 = Instant::now();
        let mut sched = PeerDrrScheduler::new(16);
        let p1 = peer(1);
        let p2 = peer(2);
        assert_eq!(
            sched.enqueue(
                p1,
                ScheduledItem {
                    flow_id: FlowId(1),
                    class: TrafficClass::Bulk,
                    wire_bytes: PEER_DRR_MAX_DEFICIT + 1,
                    enqueued_at: t0,
                    sequence: 1,
                },
            ),
            Err(ErrorCode::InvalidLength)
        );
        for (pid, seq) in [(p1, 1), (p1, 2), (p2, 1)] {
            sched
                .enqueue(
                    pid,
                    ScheduledItem {
                        flow_id: FlowId(1),
                        class: TrafficClass::Bulk,
                        wire_bytes: 1_000,
                        enqueued_at: t0,
                        sequence: seq,
                    },
                )
                .unwrap();
        }
        let mut seen = Vec::new();
        let _ = sched.run_round(t0, 64, ROUND_MAX_BYTES, ROUND_MAX_DURATION, |pid, it| {
            if pid == p1 {
                SendAttemptOutcome::Yield
            } else {
                seen.push((pid, it.sequence));
                SendAttemptOutcome::Sent {
                    actual_bytes: it.wire_bytes,
                }
            }
        });
        assert_eq!(seen, vec![(p2, 1)]);

        // Budget exhaustion keeps p1 at front with resume_pending (no second quantum added).
        let r1 = sched.run_round(t0, 1, ROUND_MAX_BYTES, ROUND_MAX_DURATION, |_pid, it| {
            SendAttemptOutcome::Sent {
                actual_bytes: it.wire_bytes,
            }
        });
        assert_eq!(r1.attempts, 1);
        assert_eq!(sched.order.front(), Some(&p1));
        assert!(sched.peers[&p1].resume_pending);
        let saved_deficit = sched.peers[&p1].deficit;
        let saved_bulk_deficit = sched.peers[&p1].class_deficits[3];
        assert_eq!(saved_deficit, PEER_DRR_MAX_DEFICIT - 1_000);
        assert_eq!(saved_bulk_deficit, CLASS_MAX_DEFICIT[3] - 1_000);
        let r2 = sched.run_round(t0, 1, ROUND_MAX_BYTES, ROUND_MAX_DURATION, |pid, it| {
            assert_eq!(pid, p1);
            assert_eq!(it.sequence, 2);
            SendAttemptOutcome::Sent {
                actual_bytes: it.wire_bytes,
            }
        });
        assert_eq!(r2.attempts, 1);

        // ByteTokenBucket: set_rate(None) while debt > 0 does not deadlock has_credit, and restoring rate keeps debt.
        let mut bucket = ByteTokenBucket::new(Some(8_000), 100, t0);
        bucket.charge_extra(150);
        assert_eq!(bucket.debt(), 50);
        bucket.set_rate(None, t0);
        assert!(bucket.has_credit(1_000));
        bucket.set_rate(Some(8_000), t0);
        assert_eq!(bucket.debt(), 50);
        assert!(!bucket.has_credit(1));
    }
}

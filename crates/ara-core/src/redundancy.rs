//! S3-4B P1 redundancy budget gate, pre-dedup arrival log, non-additive rescue attribution,
//! feedback circuit breaker, and UDP/TCP-443 fallback coordinator.

use std::{
    collections::{BTreeMap, HashMap, VecDeque},
    time::{Duration, Instant},
};

use ara_proto::{
    ErrorCode, FlowId, PathId, PeerId, TrafficClass,
    mux::{
        ControlRecord, DeliveryOutcome, FeedbackEntry, FeedbackPath, MAX_FEEDBACK_BATCH,
        VerifyEntry,
    },
};

pub const REDUNDANCY_MAX_PAYLOAD_BYTES: usize = 300;
pub const REDUNDANCY_MAX_FLOW_BPS: u64 = 200_000;
pub const REDUNDANCY_MAX_FLOW_PPS: u64 = 120;
pub const SINGLE_PATH_P1_MAX_BPS: u64 = 150_000;
pub const SINGLE_PATH_P1_MAX_PPS: u64 = 60;
pub const SINGLE_PATH_P1_MIN_LOSS_PCT: u64 = 3;
pub const SLIDING_MIN_RTT_WINDOW: Duration = Duration::from_secs(30);
pub const REDUNDANCY_MAX_PEER_EXTRA_BPS: u64 = 384_000;
pub const REDUNDANCY_MAX_DEVICE_EXTRA_BPS: u64 = 1_000_000;
pub const REDUNDANCY_MAX_FLOWS_PER_PEER: usize = 256;
pub const REDUNDANCY_MAX_GLOBAL_FLOWS: usize = 4_096;
pub const REDUNDANCY_FEEDBACK_RETENTION: Duration = Duration::from_secs(4);
pub const REDUNDANCY_OBSERVATION_WINDOW: Duration = Duration::from_secs(1);
pub const ON_TIME_DEADLINE: Duration = Duration::from_millis(20);
pub const BREAKER_QUEUE_HIGH: Duration = Duration::from_millis(15);
pub const MAX_ARRIVAL_ENTRIES_PER_FLOW: usize = 1024;
pub const MAX_GLOBAL_ARRIVAL_ENTRIES: usize = 65_536;
pub const REDUNDANCY_MAX_GROUP_PAIRS: usize = 256;
const MAX_RETIRING_GROUPS: usize = 8;
const ONE_SEC: Duration = Duration::from_secs(1);
const ONE_SEC_NS: u64 = 1_000_000_000;
const RETENTION_NS: u64 = 4_000_000_000;
const ON_TIME_DEADLINE_NS: u64 = 20_000_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RedundancyGoal {
    Disabled,
    LowLatencyOnTime,
    AutoFinalDelivery,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClockMapping {
    pub epoch: u64,
    pub valid_from: Instant,
    pub valid_until: Instant,
    pub max_error: Duration,
    pub verified: bool,
}

impl ClockMapping {
    pub fn is_valid_at(self, now: Instant) -> bool {
        self.verified && now >= self.valid_from && now <= self.valid_until
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CopyRequest {
    pub peer_id: PeerId,
    pub flow_id: FlowId,
    pub class: TrafficClass,
    pub payload_len: usize,
    pub wire_bytes: usize,
    pub primary_committed: bool,
    pub backup_mtu_fits: bool,
    pub goal: RedundancyGoal,
    pub shared_fate: bool,
    pub independent_loss_confirmed: bool,
    pub backup_prop_lower: Option<Duration>,
    pub clock: Option<ClockMapping>,
    pub now: Instant,
}

#[derive(Debug, Default)]
struct RateWindow {
    events: VecDeque<(Instant, u64)>, // (timestamp, bits)
    bits_total: u64,
}

impl RateWindow {
    fn prune(&mut self, now: Instant) {
        while let Some((at, bits)) = self.events.front().copied() {
            if now.saturating_duration_since(at) >= ONE_SEC {
                self.events.pop_front();
                self.bits_total = self.bits_total.saturating_sub(bits);
            } else {
                break;
            }
        }
    }

    fn would_fit(
        &mut self,
        now: Instant,
        add_bits: u64,
        max_bps: u64,
        max_pps: Option<u64>,
    ) -> bool {
        self.prune(now);
        self.bits_total.saturating_add(add_bits) <= max_bps
            && max_pps.is_none_or(|cap| (self.events.len() as u64) < cap)
    }

    fn record(&mut self, now: Instant, add_bits: u64) {
        self.events.push_back((now, add_bits));
        self.bits_total = self.bits_total.saturating_add(add_bits);
    }
}

/// Enforces all P1 copy payload, flow-count, per-flow/peer/device bit/packet rates, and goal checks.
#[derive(Debug, Default)]
pub struct RedundancyBudgetGate {
    flows: HashMap<(PeerId, FlowId), RateWindow>,
    flows_by_peer: HashMap<PeerId, usize>,
    peers: HashMap<PeerId, RateWindow>,
    device: RateWindow,
}

impl RedundancyBudgetGate {
    pub fn prune_idle_flows(&mut self, now: Instant) {
        let flows_by_peer = &mut self.flows_by_peer;
        self.flows.retain(|(peer_id, _), w| {
            w.prune(now);
            let keep = !w.events.is_empty();
            if !keep && let Some(cnt) = flows_by_peer.get_mut(peer_id) {
                *cnt = cnt.saturating_sub(1);
                if *cnt == 0 {
                    flows_by_peer.remove(peer_id);
                }
            }
            keep
        });
        self.peers.retain(|_, w| {
            w.prune(now);
            !w.events.is_empty()
        });
        self.device.prune(now);
    }

    /// Validate all payload, goal, flow-count, and rate limits without charging credit yet.
    pub fn check_admit(&mut self, req: CopyRequest) -> Result<(), ErrorCode> {
        if req.class != TrafficClass::Realtime
            || req.payload_len == 0
            || req.payload_len > REDUNDANCY_MAX_PAYLOAD_BYTES
            || !req.primary_committed
            || !req.backup_mtu_fits
            || req.shared_fate
        {
            return Err(ErrorCode::Forbidden);
        }
        match req.goal {
            RedundancyGoal::Disabled => return Err(ErrorCode::Forbidden),
            RedundancyGoal::LowLatencyOnTime => {
                if !req.clock.is_some_and(|c| c.is_valid_at(req.now)) {
                    return Err(ErrorCode::Expired);
                }
                if req
                    .backup_prop_lower
                    .is_none_or(|prop| prop > ON_TIME_DEADLINE)
                {
                    return Err(ErrorCode::Forbidden);
                }
            }
            RedundancyGoal::AutoFinalDelivery => {
                if !req.independent_loss_confirmed {
                    return Err(ErrorCode::Forbidden);
                }
            }
        }

        if req.wire_bytes < req.payload_len {
            return Err(ErrorCode::InvalidLength);
        }
        let bits = (req.wire_bytes as u64).saturating_mul(8);
        let key = (req.peer_id, req.flow_id);
        let is_new_flow = !self.flows.contains_key(&key);
        if is_new_flow {
            let peer_flows = self.flows_by_peer.get(&req.peer_id).copied().unwrap_or(0);
            if peer_flows >= REDUNDANCY_MAX_FLOWS_PER_PEER
                || self.flows.len() >= REDUNDANCY_MAX_GLOBAL_FLOWS
            {
                self.prune_idle_flows(req.now);
            }
            let peer_flows = self.flows_by_peer.get(&req.peer_id).copied().unwrap_or(0);
            if peer_flows >= REDUNDANCY_MAX_FLOWS_PER_PEER
                || self.flows.len() >= REDUNDANCY_MAX_GLOBAL_FLOWS
            {
                return Err(ErrorCode::Busy);
            }
        }
        if !self
            .device
            .would_fit(req.now, bits, REDUNDANCY_MAX_DEVICE_EXTRA_BPS, None)
        {
            return Err(ErrorCode::Busy);
        }
        if let Some(pw) = self.peers.get_mut(&req.peer_id) {
            if !pw.would_fit(req.now, bits, REDUNDANCY_MAX_PEER_EXTRA_BPS, None) {
                return Err(ErrorCode::Busy);
            }
        } else if bits > REDUNDANCY_MAX_PEER_EXTRA_BPS {
            return Err(ErrorCode::Busy);
        }
        if let Some(fw) = self.flows.get_mut(&key) {
            if !fw.would_fit(
                req.now,
                bits,
                REDUNDANCY_MAX_FLOW_BPS,
                Some(REDUNDANCY_MAX_FLOW_PPS),
            ) {
                return Err(ErrorCode::Busy);
            }
        } else if bits > REDUNDANCY_MAX_FLOW_BPS {
            return Err(ErrorCode::Busy);
        }
        Ok(())
    }

    /// Charge rate windows only after the backup copy is actually transmitted.
    pub fn commit_admitted(
        &mut self,
        peer_id: PeerId,
        flow_id: FlowId,
        wire_bytes: usize,
        now: Instant,
    ) {
        let bits = (wire_bytes as u64).saturating_mul(8);
        let key = (peer_id, flow_id);
        let is_new_flow = !self.flows.contains_key(&key);
        if is_new_flow {
            *self.flows_by_peer.entry(peer_id).or_default() += 1;
        }
        self.flows.entry(key).or_default().record(now, bits);
        self.peers.entry(peer_id).or_default().record(now, bits);
        self.device.record(now, bits);
    }

    pub fn try_admit(&mut self, req: CopyRequest) -> Result<(), ErrorCode> {
        self.check_admit(req)?;
        self.commit_admitted(req.peer_id, req.flow_id, req.wire_bytes, req.now);
        Ok(())
    }

    pub fn remove_flow(&mut self, peer_id: PeerId, flow_id: FlowId) {
        if self.flows.remove(&(peer_id, flow_id)).is_some()
            && let Some(cnt) = self.flows_by_peer.get_mut(&peer_id)
        {
            *cnt = cnt.saturating_sub(1);
            if *cnt == 0 {
                self.flows_by_peer.remove(&peer_id);
            }
        }
    }
}

/// Pre-deduplication arrival log retaining up to 4 s of records per flow.
/// Never infers `Missed` from missing records unless continuous tracking coverage,
/// complete retention, matching `clock_epoch`, and the 1 s observation window all hold.
#[derive(Debug)]
pub struct ReceiverArrivalLog {
    clock_epoch: u64,
    tracking_start_ns: Option<u64>,
    created_at: Instant,
    entries: BTreeMap<(u32, u64, u64), (u64, Instant)>, // (flow_id, seq, path_id) -> (arrival_ns, recorded_at)
    order: VecDeque<(Instant, (u32, u64, u64))>,
    last_inserted_at: Option<Instant>,
    needs_full_scan: bool,
    flow_counts: HashMap<u32, usize>,
    incomplete_until: HashMap<u32, Instant>,
    next_incomplete_expiry: Option<Instant>,
}

impl ReceiverArrivalLog {
    pub fn new(clock_epoch: u64) -> Self {
        Self {
            clock_epoch,
            tracking_start_ns: None,
            created_at: Instant::now(),
            entries: BTreeMap::new(),
            order: VecDeque::new(),
            last_inserted_at: None,
            needs_full_scan: false,
            flow_counts: HashMap::new(),
            incomplete_until: HashMap::new(),
            next_incomplete_expiry: None,
        }
    }

    pub fn with_tracking_start(clock_epoch: u64, start_ns: u64) -> Self {
        Self {
            clock_epoch,
            tracking_start_ns: Some(start_ns),
            created_at: Instant::now(),
            entries: BTreeMap::new(),
            order: VecDeque::new(),
            last_inserted_at: None,
            needs_full_scan: false,
            flow_counts: HashMap::new(),
            incomplete_until: HashMap::new(),
            next_incomplete_expiry: None,
        }
    }

    /// Answer a `VerifyRequest` using ONLY the receiver's own monotonic clock and arrival table,
    /// avoiding cross-host wall-clock subtraction skew on consumer PCs.
    pub fn answer_verify_request_local(
        &mut self,
        flow_id: FlowId,
        first_seq: u64,
        clock_epoch: u64,
        items: &[VerifyEntry],
        now: Instant,
    ) -> Result<ControlRecord, ErrorCode> {
        if items.is_empty() || items.len() > MAX_FEEDBACK_BATCH {
            return Err(ErrorCode::InvalidLength);
        }
        first_seq
            .checked_add((items.len() - 1) as u64)
            .ok_or(ErrorCode::InvalidFrame)?;
        self.expire(now);
        let flow_complete = !self.incomplete_until.contains_key(&flow_id.0);
        let obs_ready = self.tracking_start_ns.is_some()
            && now.saturating_duration_since(self.created_at) >= REDUNDANCY_OBSERVATION_WINDOW;
        let mut out = Vec::with_capacity(items.len());
        for (idx, item) in items.iter().enumerate() {
            let seq = first_seq
                .checked_add(idx as u64)
                .ok_or(ErrorCode::InvalidFrame)?;
            let lookup = |pid: PathId| -> FeedbackPath {
                if pid.0 == 0 || clock_epoch != self.clock_epoch {
                    return FeedbackPath {
                        path_id: pid,
                        arrival_ns: 0,
                        outcome: DeliveryOutcome::Unknown,
                    };
                }
                match self.entries.get(&(flow_id.0, seq, pid.0)) {
                    Some(&(arrival_ns, _)) => FeedbackPath {
                        path_id: pid,
                        arrival_ns,
                        outcome: DeliveryOutcome::Arrived,
                    },
                    None if flow_complete && obs_ready => FeedbackPath {
                        path_id: pid,
                        arrival_ns: 0,
                        outcome: DeliveryOutcome::Missed,
                    },
                    None => FeedbackPath {
                        path_id: pid,
                        arrival_ns: 0,
                        outcome: DeliveryOutcome::Unknown,
                    },
                }
            };
            out.push(FeedbackEntry {
                primary: lookup(item.primary),
                backup: lookup(item.backup),
            });
        }
        Ok(ControlRecord::DeliveryFeedback {
            flow_id,
            first_seq,
            clock_epoch,
            items: out,
        })
    }

    pub fn mark_flow_incomplete(&mut self, flow_id: FlowId, now: Instant) {
        let until = now + REDUNDANCY_FEEDBACK_RETENTION;
        self.incomplete_until.insert(flow_id.0, until);
        self.next_incomplete_expiry =
            Some(self.next_incomplete_expiry.map_or(until, |cur| cur.min(until)));
    }

    fn expire_inner(&mut self, now: Instant, max_pop: Option<usize>) {
        if self.needs_full_scan {
            let counts = &mut self.flow_counts;
            self.entries.retain(|&(fid, _, _), (_, at)| {
                let keep = now.saturating_duration_since(*at) <= REDUNDANCY_FEEDBACK_RETENTION;
                if !keep && let Some(cnt) = counts.get_mut(&fid) {
                    *cnt = cnt.saturating_sub(1);
                    if *cnt == 0 {
                        counts.remove(&fid);
                    }
                }
                keep
            });
            let mut rebuilt: Vec<(Instant, (u32, u64, u64))> =
                self.entries.iter().map(|(&k, &(_, at))| (at, k)).collect();
            rebuilt.sort_unstable_by_key(|&(at, k)| (at, k));
            self.last_inserted_at = rebuilt.last().map(|&(at, _)| at);
            self.order = VecDeque::from(rebuilt);
            self.needs_full_scan = false;
        } else {
            let mut popped = 0usize;
            while max_pop.is_none_or(|m| popped < m)
                && self
                    .order
                    .front()
                    .is_some_and(|&(at, _)| now.saturating_duration_since(at) > REDUNDANCY_FEEDBACK_RETENTION)
            {
                let Some((_, key)) = self.order.pop_front() else {
                    break;
                };
                if self.entries.remove(&key).is_some()
                    && let Some(cnt) = self.flow_counts.get_mut(&key.0)
                {
                    *cnt = cnt.saturating_sub(1);
                    if *cnt == 0 {
                        self.flow_counts.remove(&key.0);
                    }
                }
                popped += 1;
            }
            if self.order.is_empty() {
                self.last_inserted_at = None;
            }
        }
        if self.next_incomplete_expiry.is_some_and(|t| now >= t) {
            self.incomplete_until.retain(|_, &mut until| now < until);
            self.next_incomplete_expiry = self.incomplete_until.values().copied().min();
        }
    }

    pub fn expire(&mut self, now: Instant) {
        self.expire_inner(now, None);
    }

    /// Record first valid arrival BEFORE deduplication; duplicate arrivals never overwrite it.
    pub fn record_arrival(
        &mut self,
        flow_id: FlowId,
        sequence: u64,
        path_id: PathId,
        arrival_ns: u64,
        now: Instant,
    ) -> Result<bool, ErrorCode> {
        self.expire_inner(now, Some(64));
        let key = (flow_id.0, sequence, path_id.0);
        if self.entries.contains_key(&key) {
            return Ok(false);
        }
        let mut flow_count = self.flow_counts.get(&flow_id.0).copied().unwrap_or(0);
        if flow_count >= MAX_ARRIVAL_ENTRIES_PER_FLOW
            || self.entries.len() >= MAX_GLOBAL_ARRIVAL_ENTRIES
        {
            self.expire_inner(now, None);
            flow_count = self.flow_counts.get(&flow_id.0).copied().unwrap_or(0);
        }
        if flow_count >= MAX_ARRIVAL_ENTRIES_PER_FLOW
            || self.entries.len() >= MAX_GLOBAL_ARRIVAL_ENTRIES
        {
            self.mark_flow_incomplete(flow_id, now);
            return Err(ErrorCode::Busy);
        }
        self.entries.insert(key, (arrival_ns, now));
        self.order.push_back((now, key));
        if self.last_inserted_at.is_some_and(|prev| now < prev) {
            self.needs_full_scan = true;
        } else {
            self.last_inserted_at = Some(now);
        }
        *self.flow_counts.entry(flow_id.0).or_default() += 1;
        Ok(true)
    }

    /// Answer a `VerifyRequest` deterministically; duplicates produce the same reply without advancing state.
    pub fn answer_verify_request(
        &mut self,
        flow_id: FlowId,
        first_seq: u64,
        clock_epoch: u64,
        items: &[VerifyEntry],
        now_ns: u64,
        now: Instant,
    ) -> Result<ControlRecord, ErrorCode> {
        if items.is_empty() || items.len() > MAX_FEEDBACK_BATCH {
            return Err(ErrorCode::InvalidLength);
        }
        if !items.is_empty() {
            first_seq
                .checked_add((items.len() - 1) as u64)
                .ok_or(ErrorCode::InvalidFrame)?;
        }
        self.expire(now);
        let flow_complete = !self.incomplete_until.contains_key(&flow_id.0);
        let mut out = Vec::with_capacity(items.len());
        for (idx, item) in items.iter().enumerate() {
            let seq = first_seq
                .checked_add(idx as u64)
                .ok_or(ErrorCode::InvalidFrame)?;
            let obs_complete = item
                .planned_ns
                .checked_add(ONE_SEC_NS)
                .is_some_and(|end| now_ns >= end)
                && now_ns.saturating_sub(item.planned_ns) < RETENTION_NS
                && self
                    .tracking_start_ns
                    .is_some_and(|start| item.planned_ns >= start);
            let lookup = |pid: PathId| -> FeedbackPath {
                if pid.0 == 0 || clock_epoch != self.clock_epoch {
                    return FeedbackPath {
                        path_id: pid,
                        arrival_ns: 0,
                        outcome: DeliveryOutcome::Unknown,
                    };
                }
                match self.entries.get(&(flow_id.0, seq, pid.0)) {
                    Some(&(arrival_ns, _)) => FeedbackPath {
                        path_id: pid,
                        arrival_ns,
                        outcome: DeliveryOutcome::Arrived,
                    },
                    None if flow_complete && obs_complete => FeedbackPath {
                        path_id: pid,
                        arrival_ns: 0,
                        outcome: DeliveryOutcome::Missed,
                    },
                    None => FeedbackPath {
                        path_id: pid,
                        arrival_ns: 0,
                        outcome: DeliveryOutcome::Unknown,
                    },
                }
            };
            out.push(FeedbackEntry {
                primary: lookup(item.primary),
                backup: lookup(item.backup),
            });
        }
        Ok(ControlRecord::DeliveryFeedback {
            flow_id,
            first_seq,
            clock_epoch,
            items: out,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BreakerReason {
    QueueHigh,
    JointCongestion,
    RelayOverload,
    MissingFeedback,
    ConflictingFeedback,
    InvalidClock,
    ZeroGainTwoGroups,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AttributionOutcome {
    PrimaryOnTime,
    OnTimeRescue,
    FinalDeliveryRescue,
    NoRescue,
    Unknown,
}

#[derive(Debug, Clone, Copy)]
struct SentPair {
    primary: PathId,
    backup: PathId,
    planned_ns: u64,
    goal: RedundancyGoal,
    settled: Option<FeedbackEntry>,
}

#[derive(Debug)]
struct GroupState {
    group_id: u64,
    goal: RedundancyGoal,
    clock_epoch: u64,
    max_clock_error_ns: u64,
    created_at: Instant,
    deadline: Instant,
    pairs: BTreeMap<(u32, u64), SentPair>,
    settled_pairs: usize,
    on_time_rescues: u64,
    final_rescues: u64,
    unknown_count: u64,
    observed_pairs: u64,
}

/// 1 s group redundancy attribution controller, circuit breaker, and 2-window recovery machine.
#[derive(Debug)]
pub struct RedundancyController {
    goal: RedundancyGoal,
    next_group_id: u64,
    active_group: Option<GroupState>,
    retiring_groups: VecDeque<GroupState>,
    breaker: Option<BreakerReason>,
    zero_gain_streak: u32,
    healthy_probe_streak: u32,
}

impl RedundancyController {
    pub fn new(goal: RedundancyGoal) -> Self {
        Self {
            goal,
            next_group_id: 1,
            active_group: None,
            retiring_groups: VecDeque::new(),
            breaker: None,
            zero_gain_streak: 0,
            healthy_probe_streak: 0,
        }
    }

    pub fn goal(&self) -> RedundancyGoal {
        self.goal
    }

    pub fn breaker(&self) -> Option<BreakerReason> {
        self.breaker
    }

    pub fn is_copy_allowed(&self) -> bool {
        self.goal != RedundancyGoal::Disabled && self.breaker.is_none()
    }

    fn retire_active_group(&mut self) {
        while self
            .retiring_groups
            .front()
            .is_some_and(|g| g.settled_pairs == g.pairs.len())
        {
            if let Some(done) = self.retiring_groups.pop_front() {
                let _ = self.finalize_group(done);
            }
        }
        if let Some(prev) = self.active_group.take() {
            if self.retiring_groups.len() >= MAX_RETIRING_GROUPS {
                self.retiring_groups.pop_front();
                self.trip_breaker(BreakerReason::MissingFeedback);
            }
            self.retiring_groups.push_back(prev);
        }
    }

    pub fn has_pending_groups(&self) -> bool {
        self.active_group.is_some() || !self.retiring_groups.is_empty()
    }

    /// Extend the settlement deadline of any group holding pairs from a newly sent `VerifyRequest`.
    pub fn note_verify_sent(
        &mut self,
        flow_id: FlowId,
        first_seq: u64,
        count: usize,
        sent_at: Instant,
        feedback_timeout: Duration,
    ) {
        if count == 0 {
            return;
        }
        let Some(end_seq) = first_seq.checked_add((count - 1) as u64) else {
            return;
        };
        let target_deadline = sent_at + feedback_timeout;
        let lo = (flow_id.0, first_seq);
        let hi = (flow_id.0, end_seq);
        for grp in self
            .retiring_groups
            .iter_mut()
            .chain(self.active_group.iter_mut())
        {
            if grp.pairs.range(lo..=hi).next().is_some() {
                grp.deadline = grp.deadline.max(target_deadline);
            }
        }
    }

    /// Switching goal closes the active group so newly sent pairs start a fresh group
    /// without relabeling already-sent sequences in the prior group.
    pub fn set_goal(&mut self, next: RedundancyGoal) {
        if next != self.goal {
            self.retire_active_group();
            self.goal = next;
            self.healthy_probe_streak = 0;
        }
    }

    pub fn trip_breaker(&mut self, reason: BreakerReason) {
        if self.breaker.is_none() {
            self.breaker = Some(reason);
        }
        self.healthy_probe_streak = 0;
    }

    pub fn observe_path_conditions(
        &mut self,
        primary_q: Duration,
        backup_q: Duration,
        joint_congestion: bool,
        relay_overload: bool,
    ) {
        if primary_q >= BREAKER_QUEUE_HIGH || backup_q >= BREAKER_QUEUE_HIGH {
            self.trip_breaker(BreakerReason::QueueHigh);
        } else if joint_congestion {
            self.trip_breaker(BreakerReason::JointCongestion);
        } else if relay_overload {
            self.trip_breaker(BreakerReason::RelayOverload);
        }
    }

    #[expect(clippy::too_many_arguments)]
    pub fn record_sent_pair(
        &mut self,
        flow_id: FlowId,
        sequence: u64,
        primary: PathId,
        backup: PathId,
        planned_at: Instant,
        planned_ns: u64,
        feedback_path_t: Duration,
        clock: ClockMapping,
    ) -> Result<u64, ErrorCode> {
        let clock_ok = match self.goal {
            RedundancyGoal::LowLatencyOnTime => clock.is_valid_at(planned_at),
            RedundancyGoal::AutoFinalDelivery => clock.epoch != 0,
            RedundancyGoal::Disabled => false,
        };
        if !clock_ok {
            self.trip_breaker(BreakerReason::InvalidClock);
            return Err(ErrorCode::Expired);
        }
        if self.active_group.as_ref().is_some_and(|g| {
            g.clock_epoch != clock.epoch
                || planned_at.saturating_duration_since(g.created_at)
                    >= REDUNDANCY_OBSERVATION_WINDOW
                || g.pairs.len() >= REDUNDANCY_MAX_GROUP_PAIRS
        }) {
            self.retire_active_group();
        }
        let deadline = planned_at + REDUNDANCY_OBSERVATION_WINDOW + feedback_path_t;
        let goal = self.goal;
        let grp = self.active_group.get_or_insert_with(|| {
            let gid = self.next_group_id;
            self.next_group_id = gid.saturating_add(1);
            GroupState {
                group_id: gid,
                goal,
                clock_epoch: clock.epoch,
                max_clock_error_ns: clock.max_error.as_nanos().min(u64::MAX as u128) as u64,
                created_at: planned_at,
                deadline,
                pairs: BTreeMap::new(),
                settled_pairs: 0,
                on_time_rescues: 0,
                final_rescues: 0,
                unknown_count: 0,
                observed_pairs: 0,
            }
        });
        // Retransmits never extend an existing group's deadline; only new distinct sequences do.
        let key = (flow_id.0, sequence);
        if let std::collections::btree_map::Entry::Vacant(e) = grp.pairs.entry(key) {
            e.insert(SentPair {
                primary,
                backup,
                planned_ns,
                goal: grp.goal,
                settled: None,
            });
            grp.deadline = grp.deadline.max(deadline);
            grp.max_clock_error_ns = grp
                .max_clock_error_ns
                .max(clock.max_error.as_nanos().min(u64::MAX as u128) as u64);
        }
        Ok(grp.group_id)
    }

    pub fn attribute_pair(
        goal: RedundancyGoal,
        planned_ns: u64,
        max_error_ns: u64,
        entry: FeedbackEntry,
    ) -> AttributionOutcome {
        match goal {
            RedundancyGoal::Disabled => AttributionOutcome::Unknown,
            RedundancyGoal::LowLatencyOnTime => {
                let p_class = classify_on_time(planned_ns, max_error_ns, entry.primary);
                let b_class = classify_on_time(planned_ns, max_error_ns, entry.backup);
                match (p_class, b_class) {
                    (OnTimeClass::OnTime, _) => AttributionOutcome::PrimaryOnTime,
                    (OnTimeClass::Missed, OnTimeClass::OnTime) => AttributionOutcome::OnTimeRescue,
                    (OnTimeClass::Missed, OnTimeClass::Missed) => AttributionOutcome::NoRescue,
                    _ => AttributionOutcome::Unknown,
                }
            }
            RedundancyGoal::AutoFinalDelivery => {
                match (entry.primary.outcome, entry.backup.outcome) {
                    (DeliveryOutcome::Missed, DeliveryOutcome::Arrived) => {
                        AttributionOutcome::FinalDeliveryRescue
                    }
                    (DeliveryOutcome::Arrived, _)
                    | (DeliveryOutcome::Missed, DeliveryOutcome::Missed) => {
                        AttributionOutcome::NoRescue
                    }
                    _ => AttributionOutcome::Unknown,
                }
            }
        }
    }

    pub fn apply_feedback(
        &mut self,
        flow_id: FlowId,
        first_seq: u64,
        clock_epoch: u64,
        items: &[FeedbackEntry],
    ) -> Result<(), ErrorCode> {
        if self.active_group.is_none() && self.retiring_groups.is_empty() {
            return Ok(());
        }
        let mut matched_any = false;
        for (idx, item) in items.iter().enumerate() {
            let seq = first_seq
                .checked_add(idx as u64)
                .ok_or(ErrorCode::InvalidFrame)?;
            let key = (flow_id.0, seq);
            let grp = if self
                .active_group
                .as_ref()
                .is_some_and(|g| g.pairs.contains_key(&key))
            {
                self.active_group.as_mut()
            } else {
                self.retiring_groups
                    .iter_mut()
                    .find(|g| g.pairs.contains_key(&key))
            };
            let Some(grp) = grp else {
                continue;
            };
            matched_any = true;
            if clock_epoch != grp.clock_epoch {
                self.trip_breaker(BreakerReason::InvalidClock);
                return Err(ErrorCode::Expired);
            }
            let pair = grp
                .pairs
                .get_mut(&key)
                .expect("pair presence checked above");
            if item.primary.path_id != pair.primary || item.backup.path_id != pair.backup {
                self.trip_breaker(BreakerReason::ConflictingFeedback);
                return Err(ErrorCode::Replay);
            }
            if let Some(prev) = pair.settled {
                if prev != *item {
                    self.trip_breaker(BreakerReason::ConflictingFeedback);
                    return Err(ErrorCode::Replay);
                }
                continue;
            }
            let attr =
                Self::attribute_pair(pair.goal, pair.planned_ns, grp.max_clock_error_ns, *item);
            pair.settled = Some(*item);
            grp.settled_pairs = grp.settled_pairs.saturating_add(1);
            match attr {
                AttributionOutcome::OnTimeRescue => {
                    grp.on_time_rescues += 1;
                    grp.observed_pairs += 1;
                }
                AttributionOutcome::FinalDeliveryRescue => {
                    grp.final_rescues += 1;
                    grp.observed_pairs += 1;
                }
                AttributionOutcome::PrimaryOnTime | AttributionOutcome::NoRescue => {
                    grp.observed_pairs += 1;
                }
                AttributionOutcome::Unknown => {
                    grp.unknown_count += 1;
                }
            }
        }
        if !matched_any
            && self
                .retiring_groups
                .iter()
                .all(|g| g.clock_epoch != clock_epoch)
            && self
                .active_group
                .as_ref()
                .is_some_and(|g| g.clock_epoch != clock_epoch)
        {
            self.trip_breaker(BreakerReason::InvalidClock);
            return Err(ErrorCode::Expired);
        }
        Ok(())
    }

    /// Settle an empty 1 s window (no dual-sent pairs), breaking consecutive zero-gain counts.
    pub fn settle_empty_group(&mut self) {
        if self.active_group.is_none() && self.retiring_groups.is_empty() {
            self.zero_gain_streak = 0;
        }
    }

    fn finalize_group(&mut self, grp: GroupState) -> Option<BreakerReason> {
        let missing = grp.settled_pairs < grp.pairs.len() || grp.unknown_count > 0;
        if missing {
            self.trip_breaker(BreakerReason::MissingFeedback);
            return self.breaker;
        }
        let gain = match grp.goal {
            RedundancyGoal::LowLatencyOnTime => grp.on_time_rescues,
            RedundancyGoal::AutoFinalDelivery => grp.final_rescues,
            RedundancyGoal::Disabled => 0,
        };
        if grp.observed_pairs > 0 && gain == 0 {
            self.zero_gain_streak = self.zero_gain_streak.saturating_add(1);
            if self.zero_gain_streak >= 2 {
                self.trip_breaker(BreakerReason::ZeroGainTwoGroups);
            }
        } else {
            self.zero_gain_streak = 0;
        }
        self.breaker
    }

    /// Settle the oldest retiring group or the active group once all entries are filled or its deadline expires.
    pub fn settle_group(&mut self, now: Instant) -> Option<Option<BreakerReason>> {
        if self
            .retiring_groups
            .front()
            .is_some_and(|g| g.settled_pairs == g.pairs.len() || now >= g.deadline)
        {
            let grp = self.retiring_groups.pop_front()?;
            return Some(self.finalize_group(grp));
        }
        let ready = self
            .active_group
            .as_ref()
            .is_some_and(|g| g.settled_pairs == g.pairs.len() || now >= g.deadline);
        if !ready {
            return None;
        }
        let grp = self.active_group.take()?;
        Some(self.finalize_group(grp))
    }

    /// Clear breaker only after all triggers are gone AND 2 consecutive healthy independent
    /// 1 s probe windows demonstrate rescuable primary impairment under the selected goal.
    pub fn record_probe_window(
        &mut self,
        triggers_cleared: bool,
        healthy: bool,
        independent: bool,
        primary_impaired_rescuable: bool,
    ) -> bool {
        if !triggers_cleared || !healthy || !independent || !primary_impaired_rescuable {
            self.healthy_probe_streak = 0;
            return false;
        }
        self.healthy_probe_streak = self.healthy_probe_streak.saturating_add(1);
        if self.healthy_probe_streak >= 2 {
            self.breaker = None;
            self.zero_gain_streak = 0;
            self.healthy_probe_streak = 0;
            return true;
        }
        false
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OnTimeClass {
    OnTime,
    Missed,
    Unknown,
}

fn classify_on_time(planned_ns: u64, max_error_ns: u64, path: FeedbackPath) -> OnTimeClass {
    match path.outcome {
        DeliveryOutcome::Missed => OnTimeClass::Missed,
        DeliveryOutcome::Unknown => OnTimeClass::Unknown,
        DeliveryOutcome::Arrived => {
            if path.arrival_ns < planned_ns {
                return OnTimeClass::Unknown;
            }
            let delta = path.arrival_ns - planned_ns;
            if delta.saturating_add(max_error_ns) <= ON_TIME_DEADLINE_NS {
                OnTimeClass::OnTime
            } else if delta > ON_TIME_DEADLINE_NS.saturating_add(max_error_ns) {
                OnTimeClass::Missed
            } else {
                // Clock uncertainty spans the 20 ms deadline; never claim rescue or miss.
                OnTimeClass::Unknown
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FeatureSwitches {
    pub split: bool,
    pub redundancy: bool,
    pub qb: bool,
    pub offload: bool,
}

impl Default for FeatureSwitches {
    fn default() -> Self {
        Self {
            split: true,
            redundancy: true,
            qb: true,
            offload: true,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransportMode {
    Udp,
    TcpFallback { tr_ready: bool, tb_ready: bool },
}

/// Two-bucket sliding minimum RTT tracker (30 s window) so post-roam RTT shifts
/// never leave a permanently stale baseline.
#[derive(Debug, Clone, Copy)]
pub struct SlidingMinRtt {
    bucket_start: Instant,
    curr_min: Duration,
    prev_min: Option<Duration>,
}

impl SlidingMinRtt {
    pub fn new(sample: Duration, now: Instant) -> Self {
        Self {
            bucket_start: now,
            curr_min: sample,
            prev_min: None,
        }
    }

    pub fn observe(&mut self, sample: Duration, now: Instant) -> Duration {
        let half = SLIDING_MIN_RTT_WINDOW / 2;
        let elapsed = now.saturating_duration_since(self.bucket_start);
        if elapsed >= SLIDING_MIN_RTT_WINDOW {
            self.prev_min = None;
            self.curr_min = sample;
            self.bucket_start = now;
        } else if elapsed >= half {
            self.prev_min = Some(self.curr_min);
            self.curr_min = sample;
            self.bucket_start = now;
        } else if sample < self.curr_min {
            self.curr_min = sample;
        }
        self.prev_min
            .map_or(self.curr_min, |p| p.min(self.curr_min))
    }
}

/// Bounded per-peer single-path P1 duplication gate for `Mode::LowLatency` when no independent
/// backup path is available and the primary path shows >=3% packet loss.
#[derive(Debug, Default)]
pub struct SinglePathP1Gate {
    windows: HashMap<PeerId, RateWindow>,
}

impl SinglePathP1Gate {
    pub fn check_allow(
        &mut self,
        peer_id: PeerId,
        loss_pct: u64,
        payload_len: usize,
        wire_bytes: usize,
        now: Instant,
    ) -> bool {
        if loss_pct < SINGLE_PATH_P1_MIN_LOSS_PCT || payload_len > REDUNDANCY_MAX_PAYLOAD_BYTES {
            return false;
        }
        let bits = (wire_bytes as u64).saturating_mul(8);
        self.windows
            .entry(peer_id)
            .or_default()
            .would_fit(now, bits, SINGLE_PATH_P1_MAX_BPS, Some(SINGLE_PATH_P1_MAX_PPS))
    }

    pub fn record_sent(&mut self, peer_id: PeerId, wire_bytes: usize, now: Instant) {
        let bits = (wire_bytes as u64).saturating_mul(8);
        self.windows.entry(peer_id).or_default().record(now, bits);
    }

    pub fn allow(
        &mut self,
        peer_id: PeerId,
        loss_pct: u64,
        payload_len: usize,
        wire_bytes: usize,
        now: Instant,
    ) -> bool {
        if self.check_allow(peer_id, loss_pct, payload_len, wire_bytes, now) {
            self.record_sent(peer_id, wire_bytes, now);
            true
        } else {
            false
        }
    }

    pub fn retain_peers(&mut self, keep: impl Fn(&PeerId) -> bool) {
        self.windows.retain(|p, _| keep(p));
    }
}

pub fn is_auth_failure(code: ErrorCode) -> bool {
    matches!(
        code,
        ErrorCode::Unauthenticated
            | ErrorCode::Forbidden
            | ErrorCode::Rollback
            | ErrorCode::Expired
            | ErrorCode::Crypto
            | ErrorCode::Replay
            | ErrorCode::UnsupportedVersion
    )
}

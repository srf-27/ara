use std::{
    collections::{HashMap, VecDeque, hash_map::Entry},
    time::{Duration, Instant},
};

use ara_proto::{ErrorCode, FlowId, PeerId, TrafficClass};

pub const PEER_DRR_QUANTUM: usize = 16 * 1024;
pub const PEER_DRR_MAX_DEFICIT: usize = 32 * 1024;
pub const CLASS_QUANTUM: [usize; 4] = [2 * 1024, 4 * 1024, 2 * 1024, 8 * 1024];
pub const CLASS_MAX_DEFICIT: [usize; 4] = [4 * 1024, 8 * 1024, 4 * 1024, 16 * 1024];
pub const P1_MAX_LOCAL_DWELL: Duration = Duration::from_millis(10);
pub const P1_END_TO_END_DEADLINE: Duration = Duration::from_millis(20);
pub const ROUND_MAX_ATTEMPTS: usize = 64;
pub const ROUND_MAX_BYTES: usize = 64 * 1024;
pub const ROUND_MAX_DURATION: Duration = Duration::from_micros(250);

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

pub(super) struct PeerQueues {
    pub(super) deficit: usize,
    pub(super) class_deficits: [usize; 4],
    queues: [VecDeque<ScheduledItem>; 4],
    pub(super) resume_pending: bool,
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
    pub(super) peers: HashMap<PeerId, PeerQueues>,
    pub(super) order: VecDeque<PeerId>,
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

    pub fn oldest_enqueued_at(&self, peer_id: PeerId, class: TrafficClass) -> Option<Instant> {
        self.peers
            .get(&peer_id)
            .and_then(|p| p.queues[PeerQueues::class_index(class)].front())
            .map(|item| item.enqueued_at)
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
            let mut budget_exhausted = false;
            // First serve each ready class up to its own deficit; then allow unused Peer credit to spill.
            let mut class_yielded = [false; 4];
            'peer: for pass in 0..2 {
                for cidx in [1usize, 0, 2, 3] {
                    if class_yielded[cidx] {
                        continue;
                    }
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
                                class_yielded[cidx] = true;
                                break;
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
                self.order.push_back(peer_id);
            }
        }
        res
    }
}

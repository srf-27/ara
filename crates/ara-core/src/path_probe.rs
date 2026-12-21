//! Automatic path outage detection and unknown-MTU black-hole recovery (S2-1 / S3-1).
//!
//! Consumes only local monotonic time, explicitly sent probes, timely acks, and
//! path-level delivery confirmations. Fault-injection plans must never enter this module.

use ara_proto::ErrorCode;
use std::{
    collections::VecDeque,
    sync::atomic::{AtomicU64, Ordering},
    time::{Duration, Instant},
};

static NEXT_DETECTOR_ID: AtomicU64 = AtomicU64::new(1);

pub const ACTIVE_CADENCE: Duration = Duration::from_millis(50);
pub const IDLE_CADENCE: Duration = Duration::from_secs(1);
pub const ACTIVE_WINDOW: Duration = Duration::from_secs(1);
pub const INITIAL_TIMEOUT: Duration = Duration::from_millis(300);
pub const MIN_TIMEOUT: Duration = Duration::from_millis(100);
pub const MIN_VARIANCE_TERM: Duration = Duration::from_millis(50);
pub const MAX_PENDING_PROBES: usize = 32;
pub const MAX_HOT_STANDBY_T: Duration = Duration::from_secs(1);
pub const CONSECUTIVE_MISS_FAIL: u32 = 3;
pub const FRESH_STANDBY_ACKS: u32 = 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AckOutcome {
    Timely,
    LateOrDuplicate,
    Ignored,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathHealthState {
    Healthy,
    Suspect { since: Instant },
    Failed { since: Instant },
    LocalBlocked { since: Instant },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ProbeStatus {
    InFlight,
    TimelyAck,
    Missed,
}

#[derive(Debug, Clone, Copy)]
struct PendingProbe {
    id: u64,
    sent_at: Instant,
    t_frozen: Duration,
    deadline: Instant,
    status: ProbeStatus,
}

#[derive(Debug, PartialEq, Eq)]
pub struct ProbeReservation {
    detector_id: u64,
    id: u64,
}

impl ProbeReservation {
    pub const fn id(&self) -> u64 {
        self.id
    }
}

/// Per-path explicit Probe/ProbeAck health detector.
///
/// One instance belongs to one physical path instance and must be created fresh
/// whenever the path is replaced; never inherit RTT or miss counters across paths.
#[derive(Debug)]
pub struct ProbeDetector {
    detector_id: u64,
    next_probe_id: u64,
    reserved_ids: VecDeque<u64>,
    srtt_ns: Option<u64>,
    rttvar_ns: u64,
    pending: VecDeque<PendingProbe>,
    consecutive_misses: u32,
    total_misses: u64,
    consecutive_timely_acks: u32,
    last_timely_ack: Option<(u64, Instant, Duration)>,
    last_business_at: Option<Instant>,
    suspect_since: Option<Instant>,
    local_block_since: Option<Instant>,
    ignored_acks: u64,
    late_acks: u64,
    pto_probes_requested: u64,
}

impl Default for ProbeDetector {
    fn default() -> Self {
        Self::new()
    }
}

impl ProbeDetector {
    pub fn new() -> Self {
        Self {
            detector_id: NEXT_DETECTOR_ID.fetch_add(1, Ordering::Relaxed),
            next_probe_id: 1,
            reserved_ids: VecDeque::with_capacity(MAX_PENDING_PROBES),
            srtt_ns: None,
            rttvar_ns: 0,
            pending: VecDeque::with_capacity(MAX_PENDING_PROBES),
            consecutive_misses: 0,
            total_misses: 0,
            consecutive_timely_acks: 0,
            last_timely_ack: None,
            last_business_at: None,
            suspect_since: None,
            local_block_since: None,
            ignored_acks: 0,
            late_acks: 0,
            pto_probes_requested: 0,
        }
    }

    pub fn current_timeout(&self) -> Duration {
        let Some(srtt_ns) = self.srtt_ns else {
            return INITIAL_TIMEOUT;
        };
        let min_var_ns = MIN_VARIANCE_TERM.as_nanos() as u64;
        let var_term = min_var_ns.max(self.rttvar_ns.saturating_mul(4));
        Duration::from_nanos(srtt_ns.saturating_add(var_term)).max(MIN_TIMEOUT)
    }

    pub fn srtt(&self) -> Option<Duration> {
        self.srtt_ns.map(Duration::from_nanos)
    }

    pub fn rttvar(&self) -> Duration {
        Duration::from_nanos(self.rttvar_ns)
    }

    pub fn consecutive_misses(&self) -> u32 {
        self.consecutive_misses
    }

    pub fn total_misses(&self) -> u64 {
        self.total_misses
    }

    pub fn consecutive_timely_acks(&self) -> u32 {
        self.consecutive_timely_acks
    }

    pub fn pending_len(&self) -> usize {
        self.pending.len()
    }

    pub fn reserved_len(&self) -> usize {
        self.reserved_ids.len()
    }

    pub fn ignored_acks(&self) -> u64 {
        self.ignored_acks
    }

    pub fn late_acks(&self) -> u64 {
        self.late_acks
    }

    pub fn pto_probes_requested(&self) -> u64 {
        self.pto_probes_requested
    }

    /// Probes themselves must not call this method.
    pub fn record_business_activity(&mut self, now: Instant) {
        self.last_business_at = Some(match self.last_business_at {
            Some(prev) => prev.max(now),
            None => now,
        });
    }

    pub fn is_active(&self, now: Instant, has_pending_or_inflight: bool) -> bool {
        has_pending_or_inflight
            || self
                .last_business_at
                .is_some_and(|at| now.saturating_duration_since(at) <= ACTIVE_WINDOW)
    }

    pub fn cadence(&self, active: bool) -> Duration {
        if active { ACTIVE_CADENCE } else { IDLE_CADENCE }
    }

    /// Reserve a probe ID before local enqueue/write without clearing `local_block_since`.
    /// Call `commit_probe_sent` only after the probe is actually handed to the transport,
    /// or `cancel_probe_reservation` when local enqueue/write fails.
    pub fn reserve_probe(&mut self, now: Instant) -> Result<ProbeReservation, ErrorCode> {
        self.settle_due(now);
        if self.pending.len().saturating_add(self.reserved_ids.len()) >= MAX_PENDING_PROBES {
            self.local_block_since.get_or_insert(now);
            return Err(ErrorCode::Busy);
        }
        let id = self.next_probe_id;
        let next_id = id.checked_add(1).ok_or(ErrorCode::Expired)?;
        self.next_probe_id = next_id;
        self.reserved_ids.push_back(id);
        Ok(ProbeReservation {
            detector_id: self.detector_id,
            id,
        })
    }

    /// Commit a reserved probe once actually submitted to the stream/socket.
    /// Anchors timeout and RTT measurement at `sent_at` and clears only an older `local_block_since`.
    pub fn commit_probe_sent(
        &mut self,
        reservation: ProbeReservation,
        sent_at: Instant,
    ) -> Result<Duration, ErrorCode> {
        if reservation.detector_id != self.detector_id {
            return Err(ErrorCode::Replay);
        }
        let id = reservation.id;
        let Some(pos) = self.reserved_ids.iter().position(|&r| r == id) else {
            return Err(ErrorCode::Replay);
        };
        // Keep `pending` strictly ordered by ascending probe ID.
        if self.pending.back().is_some_and(|p| p.id >= id) {
            return Err(ErrorCode::Replay);
        }
        self.reserved_ids.remove(pos);
        self.settle_due(sent_at);
        let t_frozen = self.current_timeout();
        self.pending.push_back(PendingProbe {
            id,
            sent_at,
            t_frozen,
            deadline: sent_at + t_frozen,
            status: ProbeStatus::InFlight,
        });
        if self.local_block_since.is_some_and(|b| sent_at > b) {
            self.local_block_since = None;
        }
        Ok(t_frozen)
    }

    /// Release a reserved probe that failed local enqueue or write, preserving the earliest block time.
    pub fn cancel_probe_reservation(
        &mut self,
        reservation: ProbeReservation,
        now: Instant,
    ) -> bool {
        if reservation.detector_id != self.detector_id {
            return false;
        }
        let Some(pos) = self.reserved_ids.iter().position(|&r| r == reservation.id) else {
            return false;
        };
        self.reserved_ids.remove(pos);
        self.local_block_since.get_or_insert(now);
        true
    }

    /// Release all currently reserved unsent probe IDs when the sender disconnects.
    pub fn cancel_all_reserved(&mut self, now: Instant) -> usize {
        let count = self.reserved_ids.len();
        if count > 0 {
            self.reserved_ids.clear();
            self.local_block_since.get_or_insert(now);
        }
        count
    }

    pub fn on_send_probe(&mut self, now: Instant) -> Result<(u64, Duration), ErrorCode> {
        let res = self.reserve_probe(now)?;
        let id = res.id();
        let t_frozen = self.commit_probe_sent(res, now)?;
        Ok((id, t_frozen))
    }

    /// Record a send failure caused by local queue pressure or missing budget.
    pub fn on_local_send_blocked(&mut self, now: Instant) {
        self.local_block_since.get_or_insert(now);
    }

    /// A single RFC 9002 PTO requests a probe without incrementing network misses.
    pub fn on_pto(&mut self) {
        self.pto_probes_requested = self.pto_probes_requested.saturating_add(1);
    }

    pub fn on_ack(&mut self, id: u64, now: Instant) -> AckOutcome {
        self.settle_due(now);
        let Some(pos) = self.pending.iter().position(|entry| entry.id == id) else {
            self.ignored_acks = self.ignored_acks.saturating_add(1);
            return AckOutcome::Ignored;
        };
        let entry = &mut self.pending[pos];
        if entry.status != ProbeStatus::InFlight {
            self.late_acks = self.late_acks.saturating_add(1);
            return AckOutcome::LateOrDuplicate;
        }
        // settle_due(now) marked every deadline < now as Missed, so now <= deadline here.
        let sample_ns = now
            .saturating_duration_since(entry.sent_at)
            .as_nanos()
            .min(u64::MAX as u128) as u64;
        let t_frozen = entry.t_frozen;
        entry.status = ProbeStatus::TimelyAck;

        match self.srtt_ns {
            None => {
                self.srtt_ns = Some(sample_ns);
                self.rttvar_ns = 0;
            }
            Some(old_r) => {
                let diff = sample_ns.abs_diff(old_r);
                self.rttvar_ns =
                    (3u128 * u128::from(self.rttvar_ns) + u128::from(diff)).div_ceil(4) as u64;
                self.srtt_ns =
                    Some((7u128 * u128::from(old_r) + u128::from(sample_ns)).div_ceil(8) as u64);
            }
        }
        if self
            .last_timely_ack
            .is_none_or(|(prev_id, _, _)| id > prev_id)
        {
            self.last_timely_ack = Some((id, now, t_frozen));
        }
        self.drain_settled_prefix();
        AckOutcome::Timely
    }

    pub fn settle_due(&mut self, now: Instant) {
        for entry in &mut self.pending {
            if entry.status == ProbeStatus::InFlight && now > entry.deadline {
                entry.status = ProbeStatus::Missed;
            }
        }
        self.drain_settled_prefix();
    }

    fn drain_settled_prefix(&mut self) {
        while let Some(front) = self.pending.front() {
            match front.status {
                ProbeStatus::InFlight => break,
                ProbeStatus::Missed => {
                    let missed = self.pending.pop_front().unwrap();
                    self.total_misses = self.total_misses.saturating_add(1);
                    self.consecutive_misses = self.consecutive_misses.saturating_add(1);
                    self.consecutive_timely_acks = 0;
                    self.suspect_since.get_or_insert(missed.deadline);
                }
                ProbeStatus::TimelyAck => {
                    self.pending.pop_front();
                    self.consecutive_misses = 0;
                    self.consecutive_timely_acks = self.consecutive_timely_acks.saturating_add(1);
                    self.suspect_since = None;
                }
            }
        }
    }

    /// Earliest deadline of an unsettled in-flight probe, if any.
    pub fn next_deadline(&self) -> Option<Instant> {
        self.pending
            .iter()
            .filter(|entry| entry.status == ProbeStatus::InFlight)
            .map(|entry| entry.deadline)
            .min()
    }

    pub fn health(&mut self, now: Instant, active: bool) -> PathHealthState {
        self.settle_due(now);
        if let Some(since) = self.local_block_since {
            let threshold = self
                .current_timeout()
                .saturating_add(self.cadence(active) * 2);
            if now.saturating_duration_since(since) >= threshold {
                return PathHealthState::LocalBlocked { since };
            }
        }
        if self.consecutive_misses >= CONSECUTIVE_MISS_FAIL {
            return PathHealthState::Failed {
                since: self.suspect_since.unwrap_or(now),
            };
        }
        if self.consecutive_misses >= 1 {
            return PathHealthState::Suspect {
                since: self.suspect_since.unwrap_or(now),
            };
        }
        PathHealthState::Healthy
    }

    pub fn is_fresh_standby(
        &mut self,
        now: Instant,
        active: bool,
        bound_valid: bool,
        payload_usable: bool,
    ) -> bool {
        self.settle_due(now);
        if !bound_valid
            || !payload_usable
            || self.consecutive_misses != 0
            || self.local_block_since.is_some()
            || self.consecutive_timely_acks < FRESH_STANDBY_ACKS
            || self.current_timeout() > MAX_HOT_STANDBY_T
        {
            return false;
        }
        if active {
            let Some((_, at, frozen_t)) = self.last_timely_ack else {
                return false;
            };
            if now.saturating_duration_since(at) > frozen_t.saturating_add(ACTIVE_CADENCE) {
                return false;
            }
        }
        true
    }
}

/// Detects an unknown outer-UDP MTU black hole when large payloads stop getting
/// confirmed while small explicit probes remain healthy over two `T` windows.
#[derive(Debug, Clone)]
pub struct MtuBlackHoleDetector {
    safe_datagram_cap: usize,
    active_datagram_cap: usize,
    unacked_large_since: Option<Instant>,
    large_sent_since: u64,
    small_ack_seen_in_window: bool,
    black_hole_triggers: u64,
}

impl MtuBlackHoleDetector {
    pub fn new(safe_datagram_cap: usize, initial_datagram_cap: usize) -> Self {
        let safe = safe_datagram_cap.max(1);
        Self {
            safe_datagram_cap: safe,
            active_datagram_cap: initial_datagram_cap.max(safe),
            unacked_large_since: None,
            large_sent_since: 0,
            small_ack_seen_in_window: false,
            black_hole_triggers: 0,
        }
    }

    pub fn safe_cap(&self) -> usize {
        self.safe_datagram_cap
    }

    pub fn active_cap(&self) -> usize {
        self.active_datagram_cap
    }

    pub fn triggers(&self) -> u64 {
        self.black_hole_triggers
    }

    pub fn on_large_sent(&mut self, wire_len: usize, now: Instant) {
        if wire_len > self.safe_datagram_cap {
            self.unacked_large_since.get_or_insert(now);
            self.large_sent_since = self.large_sent_since.saturating_add(1);
        }
    }

    pub fn on_large_confirmed(&mut self, wire_len: usize) {
        if wire_len > self.safe_datagram_cap {
            self.unacked_large_since = None;
            self.large_sent_since = 0;
            self.small_ack_seen_in_window = false;
        }
    }

    pub fn on_small_probe_timely_ack(&mut self) {
        if self.unacked_large_since.is_some() {
            self.small_ack_seen_in_window = true;
        }
    }

    pub fn check(&mut self, now: Instant, current_t: Duration, small_path_healthy: bool) -> bool {
        if !small_path_healthy || !self.small_ack_seen_in_window || self.large_sent_since == 0 {
            return false;
        }
        let Some(since) = self.unacked_large_since else {
            return false;
        };
        if now.saturating_duration_since(since) < current_t.saturating_mul(2) {
            return false;
        }
        self.active_datagram_cap = self.safe_datagram_cap;
        self.black_hole_triggers = self.black_hole_triggers.saturating_add(1);
        self.unacked_large_since = None;
        self.large_sent_since = 0;
        self.small_ack_seen_in_window = false;
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hand_calculated_timeout_boundary_and_consecutive_miss_reset() {
        let t0 = Instant::now();
        let mut d = ProbeDetector::new();
        assert_eq!(d.current_timeout(), Duration::from_millis(300));

        // Seed R = 150 ms, V = 0 => T = max(100 ms, 150 ms + max(50 ms, 0)) = 200 ms.
        let (seed_id, seed_t) = d.on_send_probe(t0).unwrap();
        assert_eq!(seed_id, 1);
        assert_eq!(seed_t, Duration::from_millis(300));
        assert_eq!(
            d.on_ack(seed_id, t0 + Duration::from_millis(150)),
            AckOutcome::Timely
        );
        assert_eq!(d.srtt(), Some(Duration::from_millis(150)));
        assert_eq!(d.rttvar(), Duration::ZERO);
        assert_eq!(d.current_timeout(), Duration::from_millis(200));

        // Probes at 0, 50, 100 ms (relative to base).
        let base = t0 + Duration::from_millis(1_000);
        let (p1, t1) = d.on_send_probe(base).unwrap();
        let (p2, t2) = d.on_send_probe(base + Duration::from_millis(50)).unwrap();
        let (p3, t3) = d.on_send_probe(base + Duration::from_millis(100)).unwrap();
        assert_eq!([t1, t2, t3], [Duration::from_millis(200); 3]);

        // Exact deadline 200 ms miss only after 200 ms passes.
        assert_eq!(
            d.health(base + Duration::from_millis(200), true),
            PathHealthState::Healthy
        );
        assert!(matches!(
            d.health(
                base + Duration::from_millis(200) + Duration::from_nanos(1),
                true
            ),
            PathHealthState::Suspect { .. }
        ));
        assert_eq!(d.consecutive_misses(), 1);
        assert_eq!(d.total_misses(), 1);

        // Second probe answered exactly on its 250 ms deadline clears consecutive misses.
        assert_eq!(
            d.on_ack(p2, base + Duration::from_millis(250)),
            AckOutcome::Timely
        );
        assert_eq!(d.consecutive_misses(), 0);
        assert_eq!(d.total_misses(), 1);
        assert_eq!(
            d.health(base + Duration::from_millis(250), true),
            PathHealthState::Healthy
        );

        // Third probe missing after 300 ms counts as miss #1 again, not #2 or #3.
        assert!(matches!(
            d.health(
                base + Duration::from_millis(300) + Duration::from_nanos(1),
                true
            ),
            PathHealthState::Suspect { .. }
        ));
        assert_eq!(d.consecutive_misses(), 1);
        assert_eq!(d.total_misses(), 2);

        // Ignore duplicate/unknown/future acks.
        assert_eq!(
            d.on_ack(p2, base + Duration::from_millis(310)),
            AckOutcome::Ignored
        );
        assert_eq!(
            d.on_ack(999, base + Duration::from_millis(310)),
            AckOutcome::Ignored
        );
        assert_eq!(
            d.on_ack(p1, base + Duration::from_millis(310)),
            AckOutcome::Ignored
        );
        assert_eq!(
            d.on_ack(p3, base + Duration::from_millis(310)),
            AckOutcome::Ignored
        );
        assert_eq!(d.ignored_acks(), 4);

        // Clear miss #1 with a timely ack, then verify 3 fresh consecutive misses transition to Failed.
        let base2 = base + Duration::from_millis(2_000);
        let (ok_id, _) = d.on_send_probe(base2).unwrap();
        assert_eq!(
            d.on_ack(ok_id, base2 + Duration::from_millis(150)),
            AckOutcome::Timely
        );
        assert_eq!(d.consecutive_misses(), 0);
        let base3 = base2 + Duration::from_millis(500);
        let (f1, ft1) = d.on_send_probe(base3).unwrap();
        let (f2, ft2) = d.on_send_probe(base3 + Duration::from_millis(50)).unwrap();
        let (f3, ft3) = d.on_send_probe(base3 + Duration::from_millis(100)).unwrap();
        assert_eq!(f1 + 1, f2);
        assert_eq!(f2 + 1, f3);
        assert_eq!(ft1, ft2);
        assert!(matches!(
            d.health(
                base3 + Duration::from_millis(50) + ft2 + Duration::from_nanos(1),
                true
            ),
            PathHealthState::Suspect { .. }
        ));
        assert_eq!(d.consecutive_misses(), 2);
        let last_due = base3 + Duration::from_millis(100) + ft3 + Duration::from_nanos(1);
        assert!(matches!(
            d.health(last_due, true),
            PathHealthState::Failed { .. }
        ));
        assert_eq!(d.consecutive_misses(), 3);
    }

    #[test]
    fn ceiling_rtt_math_and_late_or_older_acks() {
        let t0 = Instant::now();
        let mut d = ProbeDetector::new();
        let (p1, _) = d.on_send_probe(t0).unwrap();
        d.on_ack(p1, t0 + Duration::from_nanos(100_000_000));
        // Sample = 100_000_001 ns: diff = 1 -> V = ceil(1/4) = 1, R = ceil((700e6 + 100e6 + 1)/8) = 100_000_001.
        let (p2, _) = d.on_send_probe(t0 + Duration::from_millis(10)).unwrap();
        d.on_ack(
            p2,
            t0 + Duration::from_millis(10) + Duration::from_nanos(100_000_001),
        );
        assert_eq!(d.rttvar(), Duration::from_nanos(1));
        assert_eq!(d.srtt(), Some(Duration::from_nanos(100_000_001)));

        // Late ack does not clear miss; older timely ack before a later miss does not clear the later miss.
        let t1 = t0 + Duration::from_millis(500);
        let (a, ta) = d.on_send_probe(t1).unwrap();
        let (b, _) = d.on_send_probe(t1 + Duration::from_millis(50)).unwrap();
        // Ack `a` within its deadline, let `b` miss later.
        assert_eq!(
            d.on_ack(a, t1 + Duration::from_millis(100)),
            AckOutcome::Timely
        );
        assert!(matches!(
            d.health(
                t1 + Duration::from_millis(50) + ta + Duration::from_nanos(1),
                true
            ),
            PathHealthState::Suspect { .. }
        ));
        assert_eq!(d.consecutive_misses(), 1);
        // Late ack for `b` must not clear miss.
        assert_eq!(
            d.on_ack(
                b,
                t1 + Duration::from_millis(50) + ta + Duration::from_millis(1)
            ),
            AckOutcome::Ignored
        );
        assert_eq!(d.consecutive_misses(), 1);

        // Newer timely ack queued behind an earlier probe that later misses clears the miss.
        let t2 = t1 + Duration::from_secs(1);
        let (_old, told) = d.on_send_probe(t2).unwrap();
        let (newer, _) = d.on_send_probe(t2 + Duration::from_millis(50)).unwrap();
        assert_eq!(
            d.on_ack(newer, t2 + Duration::from_millis(100)),
            AckOutcome::Timely
        );
        assert_eq!(
            d.health(t2 + told + Duration::from_nanos(1), true),
            PathHealthState::Healthy
        );
        assert_eq!(d.consecutive_misses(), 0);
        assert_eq!(d.total_misses(), 2);
    }

    #[test]
    fn fresh_standby_local_block_and_pto_boundaries() {
        let t0 = Instant::now();
        let mut d = ProbeDetector::new();
        assert!(!d.is_fresh_standby(t0, true, true, true));

        let (p1, _) = d.on_send_probe(t0).unwrap();
        d.on_ack(p1, t0 + Duration::from_millis(20));
        assert!(!d.is_fresh_standby(t0 + Duration::from_millis(20), true, true, true));

        let (p2, t2) = d.on_send_probe(t0 + Duration::from_millis(50)).unwrap();
        let ack_at = t0 + Duration::from_millis(70);
        d.on_ack(p2, ack_at);
        assert!(d.is_fresh_standby(ack_at, true, true, true));
        assert!(!d.is_fresh_standby(ack_at, true, false, true));
        assert!(!d.is_fresh_standby(ack_at, true, true, false));
        assert!(d.is_fresh_standby(ack_at + t2 + ACTIVE_CADENCE, true, true, true));
        assert!(!d.is_fresh_standby(
            ack_at + t2 + ACTIVE_CADENCE + Duration::from_nanos(1),
            true,
            true,
            true
        ));

        // PTO never increments consecutive misses.
        d.on_pto();
        assert_eq!(d.pto_probes_requested(), 1);
        assert_eq!(d.consecutive_misses(), 0);

        // Local block isolates after T + 2*cadence without inflating network misses.
        let b0 = ack_at + Duration::from_millis(10);
        d.on_local_send_blocked(b0);
        assert!(!d.is_fresh_standby(b0, true, true, true));
        let threshold = d.current_timeout() + ACTIVE_CADENCE * 2;
        assert_eq!(
            d.health(b0 + threshold - Duration::from_nanos(1), true),
            PathHealthState::Healthy
        );
        assert_eq!(
            d.health(b0 + threshold, true),
            PathHealthState::LocalBlocked { since: b0 }
        );
        assert_eq!(d.consecutive_misses(), 0);

        // Filling MAX_PENDING_PROBES marks local block instead of network failure.
        let mut full = ProbeDetector::new();
        for _ in 0..MAX_PENDING_PROBES {
            full.on_send_probe(t0).unwrap();
        }
        assert_eq!(full.on_send_probe(t0), Err(ErrorCode::Busy));
        assert_eq!(full.consecutive_misses(), 0);
    }

    #[test]
    fn mtu_black_hole_triggers_only_when_small_probes_survive() {
        let t0 = Instant::now();
        let t = Duration::from_millis(200);
        let mut bh = MtuBlackHoleDetector::new(1162, 1362);

        // Small packets never start the detector.
        bh.on_large_sent(1162, t0);
        bh.on_small_probe_timely_ack();
        assert!(!bh.check(t0 + Duration::from_secs(1), t, true));

        // Unacked large packet without small acks does not trigger.
        bh.on_large_sent(1296, t0);
        assert!(!bh.check(t0 + t * 2, t, true));

        // Unacked large packet with unhealthy small path does not trigger.
        bh.on_small_probe_timely_ack();
        assert!(!bh.check(t0 + t * 2, t, false));

        // Just before 2*T does not trigger; at 2*T with healthy small probes triggers and clamps.
        assert!(!bh.check(t0 + t * 2 - Duration::from_nanos(1), t, true));
        assert!(bh.check(t0 + t * 2, t, true));
        assert_eq!(bh.active_cap(), 1162);
        assert_eq!(bh.triggers(), 1);

        // Confirmed large packet clears pending black hole state.
        bh.on_large_sent(1296, t0 + Duration::from_secs(1));
        bh.on_small_probe_timely_ack();
        bh.on_large_confirmed(1296);
        assert!(!bh.check(t0 + Duration::from_secs(2), t, true));
        assert_eq!(bh.triggers(), 1);
    }

    #[test]
    fn saturated_local_send_triggers_local_blocked_not_failed() {
        let t0 = Instant::now();
        let mut d = ProbeDetector::new();
        // Seed R = 150 ms, V = 0 => T = 200 ms, active local-block threshold = 200 + 2*50 = 300 ms.
        let (seed, _) = d.on_send_probe(t0).unwrap();
        assert_eq!(
            d.on_ack(seed, t0 + Duration::from_millis(150)),
            AckOutcome::Timely
        );
        assert_eq!(d.current_timeout(), Duration::from_millis(200));

        let b0 = t0 + Duration::from_secs(1);
        for step in 0..=20u64 {
            let now = b0 + Duration::from_millis(step * 50);
            let res = d.reserve_probe(now).unwrap();
            assert_eq!(d.reserved_len(), 1);
            d.cancel_probe_reservation(res, now);
            assert_eq!(d.reserved_len(), 0);
            assert_eq!(d.pending_len(), 0);
            assert_eq!(d.consecutive_misses(), 0);
        }
        let threshold = Duration::from_millis(300);
        assert_eq!(
            d.health(b0 + threshold - Duration::from_nanos(1), true),
            PathHealthState::Healthy
        );
        assert_eq!(
            d.health(b0 + threshold, true),
            PathHealthState::LocalBlocked { since: b0 }
        );
        assert_eq!(
            d.health(b0 + Duration::from_millis(1_000), true),
            PathHealthState::LocalBlocked { since: b0 }
        );
        assert_eq!(d.consecutive_misses(), 0);

        // Actual submission later anchors the timeout at `sent_at` (not reserve time) and clears block.
        let t_ok = b0 + Duration::from_millis(1_050);
        let res = d.reserve_probe(t_ok).unwrap();
        let res_id = res.id();
        let sent_at = t_ok + Duration::from_millis(25);
        assert_eq!(
            d.commit_probe_sent(res, sent_at),
            Ok(Duration::from_millis(200))
        );
        assert_eq!(d.reserved_len(), 0);
        assert_eq!(d.pending_len(), 1);
        assert_eq!(d.health(sent_at, true), PathHealthState::Healthy);
        assert_eq!(
            d.on_ack(res_id, sent_at + Duration::from_millis(200)),
            AckOutcome::Timely
        );

        // Older `Sent` commit must not clear a newer `local_block_since`.
        // Prior 200 ms sample updated srtt=156.25 ms, rttvar=12.5 ms => T=206.25 ms.
        let expected_t = Duration::from_micros(206_250);
        let r_old = d.reserve_probe(t_ok + Duration::from_millis(50)).unwrap();
        let newer_block = t_ok + Duration::from_millis(100);
        d.on_local_send_blocked(newer_block);
        assert_eq!(
            d.commit_probe_sent(r_old, t_ok + Duration::from_millis(80)),
            Ok(expected_t)
        );
        assert_eq!(
            d.health(newer_block + expected_t + ACTIVE_CADENCE * 2, true),
            PathHealthState::LocalBlocked { since: newer_block }
        );

        // Pending + reserved share MAX_PENDING_PROBES cap; forged/duplicate IDs are rejected;
        // cancel_all_reserved reclaims abandoned reservations.
        let mut cap = ProbeDetector::new();
        let mut held = Vec::with_capacity(MAX_PENDING_PROBES);
        for _ in 0..MAX_PENDING_PROBES {
            held.push(cap.reserve_probe(t0).unwrap());
        }
        assert_eq!(cap.reserve_probe(t0), Err(ErrorCode::Busy));
        // Forged reservation from another detector must be rejected without changing reserved_len.
        let mut other = ProbeDetector::new();
        let foreign = other.reserve_probe(t0).unwrap();
        assert_eq!(cap.commit_probe_sent(foreign, t0), Err(ErrorCode::Replay));
        assert!(!cap.cancel_probe_reservation(other.reserve_probe(t0).unwrap(), t0));
        assert_eq!(cap.reserved_len(), MAX_PENDING_PROBES);
        // Out-of-order commit behind an already-committed higher ID must be rejected.
        let mut ooo = ProbeDetector::new();
        let first_ooo = ooo.reserve_probe(t0).unwrap();
        let second_ooo = ooo.reserve_probe(t0).unwrap();
        assert_eq!(ooo.commit_probe_sent(second_ooo, t0), Ok(INITIAL_TIMEOUT));
        assert_eq!(ooo.commit_probe_sent(first_ooo, t0), Err(ErrorCode::Replay));
        assert_eq!(ooo.cancel_all_reserved(t0), 1);
        assert_eq!(ooo.reserved_len(), 0);

        assert!(cap.cancel_probe_reservation(held.pop().unwrap(), t0));
        let replacement = cap.reserve_probe(t0).unwrap();
        assert_eq!(cap.reserved_len(), MAX_PENDING_PROBES);
        assert_eq!(cap.commit_probe_sent(replacement, t0), Ok(INITIAL_TIMEOUT));
        assert_eq!(cap.pending_len(), 1);
        assert_eq!(cap.reserved_len(), MAX_PENDING_PROBES - 1);
        assert_eq!(cap.cancel_all_reserved(t0), MAX_PENDING_PROBES - 1);
        assert_eq!(cap.reserved_len(), 0);
    }
}

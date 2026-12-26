use std::{
    collections::{BTreeSet, HashMap, hash_map::Entry},
    time::{Duration, Instant},
};

use ara_proto::{ErrorCode, FlowId, PathId, mux::PathPurpose};

use crate::{
    fragment::SequenceWindow,
    path_probe::{MtuBlackHoleDetector, PathHealthState, ProbeDetector},
};

pub const MAX_FLOW_WINDOWS_PER_PEER: usize = 256;
pub const MAX_CLOSED_FLOW_RECORDS: usize = 512;

pub const DRAIN_NORMAL: Duration = Duration::from_secs(3);
pub const DRAIN_PROGRESS_MAX: Duration = Duration::from_secs(10);
pub const DRAIN_SPLIT_MAX: Duration = Duration::from_secs(120);
pub const SOFT_SWITCH_COOLDOWN: Duration = Duration::from_secs(10);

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
    pub(super) closed_flow_floor: Option<u32>,
    pub(super) closed_flows: BTreeSet<u32>,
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

    pub fn mark_ready(&mut self, instance_id: u64, _now: Instant) -> Result<(), ErrorCode> {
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
        let len = self.recv_windows.len();
        let window = match self.recv_windows.entry(flow_id) {
            Entry::Occupied(entry) => entry.into_mut(),
            Entry::Vacant(entry) => {
                if len >= MAX_FLOW_WINDOWS_PER_PEER {
                    return Err(ErrorCode::Busy);
                }
                entry.insert(SequenceWindow::default())
            }
        };
        Ok(window.accept(sequence))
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
        match self.epochs.compare_incoming(next) {
            EpochCheck::Stale => return Err(ErrorCode::Rollback),
            EpochCheck::Match => return Ok(FailoverAction::None),
            EpochCheck::Advanced => {}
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
                .is_none_or(|p| matches!(p.lifecycle, PathLifecycle::Closed(_)))
        }) {
            self.active_standby = None;
        }
        if self.active_primary.is_some_and(|id| {
            self.paths
                .get(&id)
                .is_none_or(|p| matches!(p.lifecycle, PathLifecycle::Closed(_)))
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

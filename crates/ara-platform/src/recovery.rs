//! Event-driven route repair for an already opened Ara device. Native adapters
//! own link creation and must independently prove route ownership and egress.
use super::{DesiredNetwork, DeviceGeneration};
use ipnet::IpNet;
use std::{
    collections::{BTreeMap, BTreeSet},
    io::{self, ErrorKind},
    net::IpAddr,
    num::NonZeroU64,
    time::{Duration, Instant},
};
use tokio::sync::broadcast::{
    Receiver,
    error::{RecvError, TryRecvError},
};

/// Opaque service and interface identities, never an OS handle or a display name.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct RouteOwner {
    pub service: NonZeroU64,
    pub interface: NonZeroU64,
    pub generation: DeviceGeneration,
}

/// Supplied by the session owner, not inferred from the currently installed routes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RouteScope {
    pub owner: RouteOwner,
    pub endpoint_epoch: NonZeroU64,
    pub endpoints: BTreeSet<IpAddr>,
}

impl RouteScope {
    fn validate(&self) -> io::Result<()> {
        if self.owner.generation.0 == 0 || self.endpoints.is_empty() {
            return Err(ErrorKind::InvalidInput.into());
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PhysicalExit {
    pub interface: NonZeroU64,
    /// None only for a positively identified on-link destination.
    pub gateway: Option<IpAddr>,
}

/// One coherent read. Unknown/foreign routes have no owner; retain duplicates.
/// An unproven physical lookup must be omitted, never filled from the target.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RouteSnapshot {
    pub live_owner: Option<RouteOwner>,
    pub endpoint_epoch: NonZeroU64,
    pub exits: BTreeMap<IpAddr, PhysicalExit>,
    pub routes: Vec<(IpNet, Option<RouteOwner>)>,
    /// All positively identified Ara interfaces, even if absent from relevant routes.
    pub ara_interfaces: BTreeSet<NonZeroU64>,
}

impl RouteSnapshot {
    fn foreign_rows(&self, owner: RouteOwner) -> Vec<(IpNet, Option<RouteOwner>)> {
        let mut rows: Vec<_> = self
            .routes
            .iter()
            .copied()
            .filter(|(_, tag)| *tag != Some(owner))
            .collect();
        rows.sort_unstable();
        rows
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecoveryEvent {
    Changed,
    DeviceLost(DeviceGeneration),
}

pub trait RouteTable {
    /// One bounded stream for this Ara service, including across generations.
    /// Capture loss generation at source, never from the currently bound device
    /// at delivery. Unversioned host events cannot be attributed to a device;
    /// emit Changed and require the snapshot to reflect the device state.
    fn observe_recovery(&self) -> Receiver<RecoveryEvent>;

    /// Return all relevant rows, including conflicts. A lost/interrupted device
    /// must not appear live even if its event was dropped by a lagging receiver.
    fn snapshot(&self) -> io::Result<RouteSnapshot>;

    /// Recheck the exact snapshot under the native writer's serialization before
    /// mutation. Fail if stale or ownership is ambiguous. No replace-by-prefix:
    /// insert only when absent; delete only an exact owner-tagged row. If the OS
    /// cannot guarantee these conditions, return Unsupported without writing.
    fn compare_apply(
        &mut self,
        expected: &RouteSnapshot,
        owner: RouteOwner,
        add: &[IpNet],
        remove: &[IpNet],
    ) -> io::Result<()>;
}

/// Single owner. Wait on the event loop; run synchronous repairs on the platform
/// worker, never on a Tokio worker. No automatic adapter open or host route calls.
pub struct RouteRecovery<T> {
    table: T,
    scope: RouteScope,
    desired: DesiredNetwork,
    events: Receiver<RecoveryEvent>,
    due: Option<Instant>,
    backoff: Duration,
    last_loss: Option<DeviceGeneration>,
}

const INITIAL: Duration = Duration::from_millis(50);
const MAX_BACKOFF: Duration = Duration::from_secs(1);

impl<T: RouteTable> RouteRecovery<T> {
    pub fn new(table: T, scope: RouteScope, desired: &DesiredNetwork) -> io::Result<Self> {
        desired.validate()?;
        scope.validate()?;
        Ok(Self {
            scope,
            desired: desired.normalized(),
            events: table.observe_recovery(),
            table,
            due: Some(Instant::now()),
            backoff: INITIAL,
            last_loss: None,
        })
    }

    /// Keep pending loss events across replacement. Each event carries the
    /// original generation; a delayed fault cannot invalidate its successor.
    pub fn rebind(&mut self, scope: RouteScope, desired: &DesiredNetwork) -> io::Result<()> {
        desired.validate()?;
        scope.validate()?;
        let old = &self.scope;
        let same_device = scope.owner.generation == old.owner.generation;
        if scope.owner.service != old.owner.service
            || scope.owner.generation < old.owner.generation
            || scope.endpoint_epoch < old.endpoint_epoch
            || (scope.endpoint_epoch == old.endpoint_epoch && scope.endpoints != old.endpoints)
            || (same_device
                && (self.is_lost()
                    || scope.owner != old.owner
                    || desired.disable_offload != self.desired.disable_offload))
        {
            return Err(ErrorKind::InvalidInput.into());
        }
        if !same_device {
            self.backoff = INITIAL;
            self.due = None;
        }
        self.scope = scope;
        self.desired = desired.normalized();
        self.due.get_or_insert_with(Instant::now);
        Ok(())
    }

    pub fn into_inner(self) -> T {
        self.table
    }

    /// The loss is from this service. Its generation was captured at source.
    pub fn report_loss(&mut self, generation: DeviceGeneration) {
        self.last_loss = self.last_loss.max(Some(generation));
    }

    fn is_lost(&self) -> bool {
        // Generations are serial; losing a newer one also retires predecessors.
        self.last_loss
            .is_some_and(|lost| lost >= self.scope.owner.generation)
    }

    fn schedule(&mut self) {
        self.due.get_or_insert_with(Instant::now);
    }

    fn on_event(&mut self, event: RecoveryEvent) {
        match event {
            RecoveryEvent::Changed => self.schedule(),
            RecoveryEvent::DeviceLost(generation) => self.report_loss(generation),
        }
    }

    /// Cancel-safe; a notification cannot postpone or bypass an existing retry.
    pub async fn wait(&mut self) -> io::Result<()> {
        self.check_live()?;
        while self.due.is_none() {
            match self.events.recv().await {
                Ok(event) => self.on_event(event),
                Err(RecvError::Lagged(_)) => self.schedule(),
                Err(RecvError::Closed) => return Err(ErrorKind::BrokenPipe.into()),
            }
            self.check_live()?;
        }
        if let Some(due) = self.due {
            tokio::time::sleep_until(due.into()).await;
        }
        self.collect().map(|_| ())
    }

    fn check_live(&self) -> io::Result<()> {
        if self.is_lost() {
            return Err(ErrorKind::Interrupted.into());
        }
        if self.events.is_closed() {
            return Err(ErrorKind::BrokenPipe.into());
        }
        Ok(())
    }

    fn collect(&mut self) -> io::Result<bool> {
        // A full batch may hide the current generation's loss in its suffix.
        for _ in 0..64 {
            match self.events.try_recv() {
                Ok(event) => self.on_event(event),
                Err(TryRecvError::Lagged(_)) => self.schedule(),
                Err(TryRecvError::Empty) => {
                    self.check_live()?;
                    return Ok(true);
                }
                Err(TryRecvError::Closed) => return Err(ErrorKind::BrokenPipe.into()),
            }
        }
        self.schedule();
        self.check_live()?;
        Ok(false)
    }

    /// None means idle, backing off, or invalidated by an event during repair.
    /// Only an exact readback can confirm the current generation.
    pub fn try_repair(&mut self) -> io::Result<Option<DeviceGeneration>> {
        if !self.collect()? || self.due.is_none_or(|due| Instant::now() < due) {
            return Ok(None);
        }
        self.due = None;
        if let Err(err) = self.repair() {
            self.due = Some(Instant::now() + self.backoff);
            self.backoff = (self.backoff * 2).min(MAX_BACKOFF);
            return Err(err);
        }
        self.backoff = INITIAL;
        Ok((self.collect()? && self.due.is_none()).then_some(self.scope.owner.generation))
    }

    fn repair(&mut self) -> io::Result<()> {
        let before = self.table.snapshot()?;
        let (add, remove) = self.delta(&before)?;
        if add.is_empty() && remove.is_empty() {
            return Ok(());
        }
        if !self.collect()? {
            return Ok(());
        }
        // Observed ordinary events cannot starve a guarded compare-and-apply.
        self.due = None;
        self.table
            .compare_apply(&before, self.scope.owner, &add, &remove)?;
        let after = self.table.snapshot()?;
        let (missing, extra) = self.delta(&after)?;
        if before.exits != after.exits
            || before.foreign_rows(self.scope.owner) != after.foreign_rows(self.scope.owner)
            || !missing.is_empty()
            || !extra.is_empty()
        {
            return Err(io::Error::other("route readback mismatch"));
        }
        Ok(())
    }

    fn unsafe_exit(&self, ip: IpAddr) -> bool {
        let addr = ip.to_canonical();
        if addr.is_unspecified()
            || addr.is_loopback()
            || addr.is_multicast()
            || matches!(addr, IpAddr::V4(v4) if v4.is_broadcast())
        {
            return true;
        }
        self.desired.routes.iter().chain(&self.desired.addresses).any(|net| {
            net.contains(&addr)
                || matches!(addr, IpAddr::V4(v4) if net.contains(&IpAddr::V6(v4.to_ipv6_mapped())))
        })
    }

    fn delta(&self, state: &RouteSnapshot) -> io::Result<(Vec<IpNet>, Vec<IpNet>)> {
        let owner = self.scope.owner;
        if state.live_owner != Some(owner)
            || state.endpoint_epoch != self.scope.endpoint_epoch
            || !state.exits.keys().eq(self.scope.endpoints.iter())
        {
            return Err(io::Error::other("missing or stale route scope"));
        }
        for (peer, exit) in &state.exits {
            if exit.interface == owner.interface
                || state.ara_interfaces.contains(&exit.interface)
                || state
                    .routes
                    .iter()
                    .filter_map(|(_, tag)| *tag)
                    .any(|tag| tag.interface == exit.interface)
                || self.unsafe_exit(*peer)
                || exit.gateway.is_some_and(|addr| self.unsafe_exit(addr))
            {
                return Err(io::Error::other("unproven or recursive physical exit"));
            }
        }
        let wanted: BTreeSet<_> = self.desired.routes.iter().copied().collect();
        let mut owned = BTreeSet::new();
        let mut other = BTreeSet::new();
        for &(net, tag) in &state.routes {
            if tag == Some(owner) {
                if !owned.insert(net.trunc()) {
                    return Err(io::Error::other("ambiguous owned route"));
                }
            } else {
                other.insert(net.trunc());
            }
        }
        if !other.is_disjoint(&wanted) || !other.is_disjoint(&owned) {
            return Err(io::Error::other("conflicting route owner"));
        }
        Ok((
            wanted.difference(&owned).copied().collect(),
            owned.difference(&wanted).copied().collect(),
        ))
    }
}

#[cfg(test)]
#[path = "recovery_tests.rs"]
mod tests;

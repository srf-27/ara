//! S5-1 unit and integration tests for `ResourceCoordinator`, `IntentJournal`,
//! single-writer locking, reverse-order ownership rollback, crash recovery, and SLA timers.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::{self, ErrorKind},
    net::IpAddr,
    num::NonZeroU64,
    path::PathBuf,
    sync::{Arc, Mutex},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use ara_platform::{
    DesiredNetwork, DeviceGeneration,
    coordinator::{
        CoordinatorOutcome, CoordinatorPhase, IntentJournal, IntentState, JournalRecord,
        RECOVERY_SLA, ResourceCoordinator, new_service_instance_id,
    },
    recovery::{PhysicalExit, RecoveryEvent, RouteOwner, RouteScope, RouteSnapshot, RouteTable},
};
use ipnet::IpNet;
use tokio::sync::broadcast;

fn temp_journal(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("ara-s51-{tag}-{}-{nanos}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    dir.join("intent.journal")
}

#[derive(Clone)]
struct FakeTable {
    state: Arc<Mutex<FakeState>>,
    tx: broadcast::Sender<RecoveryEvent>,
}

struct FakeState {
    snapshot: RouteSnapshot,
    fail_next_apply: Option<(IpNet, Option<RouteOwner>)>,
    removed_order: Vec<IpNet>,
}

impl FakeTable {
    fn new(owner: RouteOwner, endpoint: IpAddr, exit_iface: NonZeroU64) -> Self {
        let mut exits = BTreeMap::new();
        exits.insert(
            endpoint,
            PhysicalExit {
                interface: exit_iface,
                gateway: Some("192.0.2.1".parse().unwrap()),
            },
        );
        let mut ara_interfaces = BTreeSet::new();
        ara_interfaces.insert(owner.interface);
        let (tx, _) = broadcast::channel(64);
        Self {
            state: Arc::new(Mutex::new(FakeState {
                snapshot: RouteSnapshot {
                    live_owner: Some(owner),
                    endpoint_epoch: NonZeroU64::new(1).unwrap(),
                    exits,
                    routes: Vec::new(),
                    ara_interfaces,
                },
                fail_next_apply: None,
                removed_order: Vec::new(),
            })),
            tx,
        }
    }

    fn insert_route(&self, net: IpNet, owner: Option<RouteOwner>) {
        self.state
            .lock()
            .unwrap()
            .snapshot
            .routes
            .push((net, owner));
    }

    fn routes(&self) -> Vec<(IpNet, Option<RouteOwner>)> {
        self.state.lock().unwrap().snapshot.routes.clone()
    }

    fn removed_order(&self) -> Vec<IpNet> {
        self.state.lock().unwrap().removed_order.clone()
    }

    fn set_fail_after_partial_add(&self, partial: IpNet, foreign: Option<RouteOwner>) {
        self.state.lock().unwrap().fail_next_apply = Some((partial, foreign));
    }
}

impl RouteTable for FakeTable {
    fn observe_recovery(&self) -> broadcast::Receiver<RecoveryEvent> {
        self.tx.subscribe()
    }

    fn snapshot(&self) -> io::Result<RouteSnapshot> {
        Ok(self.state.lock().unwrap().snapshot.clone())
    }

    fn compare_apply(
        &mut self,
        expected: &RouteSnapshot,
        owner: RouteOwner,
        add: &[IpNet],
        remove: &[IpNet],
    ) -> io::Result<()> {
        let mut st = self.state.lock().unwrap();
        if &st.snapshot != expected {
            return Err(io::Error::new(ErrorKind::WouldBlock, "stale snapshot"));
        }
        if let Some((partial, foreign_owner)) = st.fail_next_apply.take() {
            // Simulate partial apply: first route installed by us, second hijacked by third party.
            st.snapshot.routes.push((partial, Some(owner)));
            if let Some(second) = add.get(1).copied() {
                st.snapshot.routes.push((second, foreign_owner));
            }
            return Err(io::Error::other("simulated partial apply failure"));
        }
        for net in remove {
            let pos = st
                .snapshot
                .routes
                .iter()
                .position(|&(n, tag)| n.trunc() == net.trunc() && tag == Some(owner))
                .ok_or_else(|| io::Error::new(ErrorKind::NotFound, "owned route missing"))?;
            st.snapshot.routes.remove(pos);
            st.removed_order.push(net.trunc());
        }
        for net in add {
            st.snapshot.routes.push((net.trunc(), Some(owner)));
        }
        Ok(())
    }
}

fn scope_for(service: NonZeroU64, iface: NonZeroU64, gen_num: u64, ep: IpAddr) -> RouteScope {
    let mut endpoints = BTreeSet::new();
    endpoints.insert(ep);
    RouteScope {
        owner: RouteOwner {
            service,
            interface: iface,
            generation: DeviceGeneration(gen_num),
        },
        endpoint_epoch: NonZeroU64::new(1).unwrap(),
        endpoints,
    }
}

#[test]
fn reconcile_lifecycle_single_writer_lock_and_clean_shutdown() {
    let journal = temp_journal("lifecycle");
    let svc = new_service_instance_id();
    let iface = NonZeroU64::new(10).unwrap();
    let exit_if = NonZeroU64::new(20).unwrap();
    let ep: IpAddr = "198.51.100.7".parse().unwrap();
    let scope = scope_for(svc, iface, 1, ep);
    let foreign_owner = RouteOwner {
        service: NonZeroU64::new(999).unwrap(),
        interface: NonZeroU64::new(99).unwrap(),
        generation: DeviceGeneration(1),
    };
    let r_a: IpNet = "10.60.0.0/24".parse().unwrap();
    let r_foreign: IpNet = "10.99.0.0/24".parse().unwrap();
    let desired = DesiredNetwork {
        addresses: vec!["10.50.0.1/24".parse().unwrap()],
        routes: vec![r_a],
        mtu: 1400,
        disable_offload: true,
    };
    let table = FakeTable::new(scope.owner, ep, exit_if);
    table.insert_route(r_foreign, Some(foreign_owner));

    let mut coord =
        ResourceCoordinator::open(table.clone(), scope.clone(), &desired, &journal).unwrap();
    // Second concurrent writer fails closed with WouldBlock.
    assert_eq!(
        ResourceCoordinator::open(table.clone(), scope.clone(), &desired, &journal)
            .err()
            .map(|e| e.kind()),
        Some(ErrorKind::WouldBlock)
    );

    let t0 = Instant::now();
    assert_eq!(
        coord.reconcile_once(t0).unwrap(),
        CoordinatorOutcome::Ready(DeviceGeneration(1))
    );
    assert_eq!(coord.phase(), CoordinatorPhase::Ready(DeviceGeneration(1)));
    assert_eq!(
        coord.journal().read().unwrap().unwrap().state,
        IntentState::Applied
    );
    assert!(table.routes().contains(&(r_a, Some(scope.owner))));
    assert!(table.routes().contains(&(r_foreign, Some(foreign_owner))));

    // Late ready callback for a different generation must be ignored.
    assert!(!coord.publish_ready(DeviceGeneration(2), t0));
    assert_eq!(coord.ready_generation(), Some(DeviceGeneration(1)));

    // Clean shutdown interrupts first, removes only owned routes, and preserves foreign rows.
    let mut interrupted = false;
    let report = coord
        .shutdown_and_cleanup(|| {
            interrupted = true;
        })
        .unwrap();
    assert!(interrupted);
    assert_eq!(report.final_state, IntentState::RolledBack);
    assert_eq!(report.removed_routes, vec![r_a]);
    assert_eq!(table.routes(), vec![(r_foreign, Some(foreign_owner))]);

    let lock_path = journal.parent().unwrap().join("intent.journal.lock");
    drop(coord);
    // OS-managed File::try_lock allows reopening cleanly even when a crashed process left .lock behind.
    assert!(lock_path.exists());
    let reopened = ResourceCoordinator::open(table.clone(), scope, &desired, &journal);
    assert!(reopened.is_ok());
    drop(reopened);
    let _ = fs::remove_dir_all(journal.parent().unwrap());
}

#[test]
fn partial_apply_rolls_back_only_owned_routes_and_preserves_third_party() {
    let journal = temp_journal("rollback");
    let svc = new_service_instance_id();
    let iface = NonZeroU64::new(11).unwrap();
    let exit_if = NonZeroU64::new(21).unwrap();
    let ep: IpAddr = "198.51.100.8".parse().unwrap();
    let scope = scope_for(svc, iface, 1, ep);
    let third_party = RouteOwner {
        service: NonZeroU64::new(777).unwrap(),
        interface: NonZeroU64::new(77).unwrap(),
        generation: DeviceGeneration(1),
    };
    let r1: IpNet = "10.61.0.0/24".parse().unwrap();
    let r2: IpNet = "10.62.0.0/24".parse().unwrap();
    let desired = DesiredNetwork {
        addresses: vec!["10.50.0.1/24".parse().unwrap()],
        routes: vec![r1, r2],
        mtu: 1400,
        disable_offload: true,
    };
    let table = FakeTable::new(scope.owner, ep, exit_if);
    table.set_fail_after_partial_add(r1, Some(third_party));

    let mut coord =
        ResourceCoordinator::open(table.clone(), scope.clone(), &desired, &journal).unwrap();
    let err = coord.reconcile_once(Instant::now()).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::Other);
    assert_eq!(coord.phase(), CoordinatorPhase::Faulted);
    // r1 (owned) was rolled back; r2 (third-party hijacked) was preserved untouched as ResidualConflict.
    assert_eq!(table.routes(), vec![(r2, Some(third_party))]);
    assert_eq!(table.removed_order(), vec![r1]);
    assert_eq!(coord.residuals().len(), 1);
    assert_eq!(coord.residuals()[0].prefix, r2);
    assert_eq!(coord.residuals()[0].observed_owner, Some(third_party));
    assert_eq!(
        coord.journal().read().unwrap().unwrap().state,
        IntentState::ResidualConflict
    );
    drop(coord);
    let _ = fs::remove_dir_all(journal.parent().unwrap());
}

#[test]
fn crash_recovery_corrupt_journal_and_monotonic_fault_sla_timer() {
    let journal = temp_journal("crash");
    let old_owner = RouteOwner {
        service: NonZeroU64::new(42).unwrap(),
        interface: NonZeroU64::new(12).unwrap(),
        generation: DeviceGeneration(1),
    };
    let third_party = RouteOwner {
        service: NonZeroU64::new(88).unwrap(),
        interface: NonZeroU64::new(88).unwrap(),
        generation: DeviceGeneration(1),
    };
    let r_old: IpNet = "10.70.0.0/24".parse().unwrap();
    let r_mod: IpNet = "10.71.0.0/24".parse().unwrap();

    // Persist an unfinished Applying journal from a crashed predecessor.
    let j = IntentJournal::new(&journal);
    j.write(&JournalRecord {
        owner: old_owner,
        state: IntentState::Applying,
        planned_add: vec![r_old, r_mod],
        planned_remove: vec![],
        applied_add: vec![],
        applied_remove: vec![],
    })
    .unwrap();

    let ep: IpAddr = "198.51.100.9".parse().unwrap();
    let new_svc = new_service_instance_id();
    let new_scope = scope_for(new_svc, NonZeroU64::new(12).unwrap(), 1, ep);
    let table = FakeTable::new(new_scope.owner, ep, NonZeroU64::new(22).unwrap());
    table.insert_route(r_old, Some(old_owner));
    table.insert_route(r_mod, Some(third_party));
    let desired = DesiredNetwork {
        addresses: vec!["10.50.0.1/24".parse().unwrap()],
        routes: vec![],
        mtu: 1400,
        disable_offload: true,
    };

    let mut coord =
        ResourceCoordinator::open(table.clone(), new_scope.clone(), &desired, &journal).unwrap();
    // reconcile_once MUST refuse to overwrite an unfinished journal before recovery.
    assert_eq!(
        coord.reconcile_once(Instant::now()).unwrap_err().kind(),
        ErrorKind::AlreadyExists
    );
    let report = coord.recover_unfinished_intent().unwrap().unwrap();
    assert_eq!(report.removed_routes, vec![r_old]);
    assert_eq!(report.final_state, IntentState::ResidualConflict);
    assert_eq!(table.routes(), vec![(r_mod, Some(third_party))]);

    // Queued DeviceLost MUST fail reconcile_once even when route delta is empty, arming SLA at t0.
    let t0 = Instant::now();
    table
        .tx
        .send(RecoveryEvent::DeviceLost(DeviceGeneration(1)))
        .unwrap();
    assert_eq!(
        coord.reconcile_once(t0).unwrap_err().kind(),
        ErrorKind::Interrupted
    );
    assert_eq!(coord.ready_generation(), None);

    // SLA timer started at t0 and MUST NEVER reset across subsequent faults or rebind/reopen.
    coord.on_fault_event(t0 + Duration::from_secs(1));
    let scope_g2 = scope_for(new_svc, NonZeroU64::new(13).unwrap(), 2, ep);
    coord.rebind(scope_g2, &desired).unwrap();
    // Late publish for generation 1 is rejected!
    assert!(!coord.publish_ready(DeviceGeneration(1), t0 + Duration::from_secs(1)));
    assert!(coord.within_recovery_sla(t0 + Duration::from_secs(4)));
    assert!(!coord.within_recovery_sla(t0 + RECOVERY_SLA + Duration::from_millis(1)));
    assert_eq!(
        coord.fault_elapsed(t0 + Duration::from_secs(3)),
        Some(Duration::from_secs(3))
    );
    assert!(coord.publish_ready(DeviceGeneration(2), t0 + Duration::from_secs(2)));
    assert_eq!(coord.last_recovery_duration(), Some(Duration::from_secs(2)));
    drop(coord);

    // Corrupted/truncated/>64 KiB journal fails closed without silently wiping it.
    let mut raw = fs::read(&journal).unwrap();
    raw[10] ^= 0xff;
    fs::write(&journal, &raw).unwrap();
    assert_eq!(j.read().unwrap_err().kind(), ErrorKind::InvalidData);
    assert_eq!(fs::read(&journal).unwrap(), raw);
    assert_eq!(
        JournalRecord::decode(&[0u8; 4]).unwrap_err().kind(),
        ErrorKind::InvalidData
    );
    assert_eq!(
        JournalRecord::decode(&vec![0u8; 65_537])
            .unwrap_err()
            .kind(),
        ErrorKind::InvalidData
    );

    let _ = fs::remove_dir_all(journal.parent().unwrap());
}

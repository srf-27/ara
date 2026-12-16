use super::*;
use std::cell::Cell;
use tokio::sync::broadcast;

struct TestTable {
    events: broadcast::Sender<RecoveryEvent>,
    source: Cell<Option<RecoveryWatermark>>,
    watermark_error: Cell<Option<ErrorKind>>,
    state: RouteSnapshot,
    writes: usize,
    on_write: fn(&mut Self),
    after_snapshot: Cell<Option<fn(&Self)>>,
    announce_during_read: bool,
}

impl TestTable {
    fn advance(&self, mut mark: RecoveryWatermark) -> NonZeroU64 {
        mark.version = id(mark.version.get().checked_add(1).unwrap());
        self.source.set(Some(mark));
        mark.version
    }
}

impl RouteTable for TestTable {
    fn recovery_watermark(&self) -> io::Result<Option<RecoveryWatermark>> {
        self.watermark_error
            .get()
            .map_or_else(|| Ok(self.source.get()), |kind| Err(kind.into()))
    }

    fn compare_apply_at(
        &mut self,
        mark: RecoveryWatermark,
        expected: &RouteSnapshot,
        add: &[IpNet],
        remove: &[IpNet],
    ) -> io::Result<NonZeroU64> {
        if self.source.get() != Some(mark) {
            return Err(ErrorKind::WouldBlock.into());
        }
        let version = self.advance(mark);
        self.compare_apply(expected, mark.latest, add, remove)?;
        Ok(version)
    }

    fn observe_recovery(&self) -> Receiver<RecoveryEvent> {
        self.events.subscribe()
    }

    fn snapshot(&self) -> io::Result<RouteSnapshot> {
        if self.announce_during_read {
            self.events.send(RecoveryEvent::Changed).unwrap();
        }
        let snapshot = self.state.clone();
        if let Some(f) = self.after_snapshot.take() {
            f(self);
        }
        Ok(snapshot)
    }

    fn compare_apply(
        &mut self,
        expected: &RouteSnapshot,
        owner: RouteOwner,
        add: &[IpNet],
        remove: &[IpNet],
    ) -> io::Result<()> {
        assert_eq!(expected, &self.state);
        assert_eq!(expected.live_owner, Some(owner));
        self.writes += 1;
        for &net in remove {
            let idx = self
                .state
                .routes
                .iter()
                .position(|&(n, tag)| n.trunc() == net && tag == Some(owner))
                .unwrap();
            self.state.routes.remove(idx);
        }
        for &net in add {
            assert!(self.state.routes.iter().all(|(n, _)| n.trunc() != net));
            self.state.routes.push((net, Some(owner)));
        }
        (self.on_write)(self);
        Ok(())
    }
}

fn id(n: u64) -> NonZeroU64 {
    NonZeroU64::new(n).unwrap()
}

fn fixture() -> RouteRecovery<TestTable> {
    fixture_with_event_capacity(4)
}

fn fixture_with_event_capacity(capacity: usize) -> RouteRecovery<TestTable> {
    let owner = RouteOwner {
        service: id(1),
        interface: id(2),
        generation: DeviceGeneration(3),
    };
    let peer = "192.0.2.1".parse().unwrap();
    let scope = RouteScope {
        owner,
        endpoint_epoch: id(7),
        endpoints: BTreeSet::from([peer]),
    };
    let exit = PhysicalExit {
        interface: id(6),
        gateway: Some("192.0.2.254".parse().unwrap()),
    };
    let state = RouteSnapshot {
        live_owner: Some(owner),
        endpoint_epoch: scope.endpoint_epoch,
        exits: BTreeMap::from([(peer, exit)]),
        ara_interfaces: BTreeSet::from([owner.interface]),
        routes: vec![
            ("203.0.113.0/24".parse().unwrap(), None),
            ("10.1.0.0/16".parse().unwrap(), Some(owner)),
        ],
    };
    let table = TestTable {
        events: broadcast::channel(capacity).0,
        source: Cell::new(None),
        watermark_error: Cell::new(None),
        state,
        writes: 0,
        on_write: |_| {},
        after_snapshot: Cell::new(None),
        announce_during_read: false,
    };
    let desired = DesiredNetwork {
        addresses: vec!["100.64.0.1/24".parse().unwrap()],
        routes: vec![
            "10.0.0.0/16".parse().unwrap(),
            "10.0.7.1/16".parse().unwrap(),
        ],
        mtu: 1400,
        disable_offload: false,
    };
    RouteRecovery::new(table, scope, &desired).unwrap()
}

#[tokio::test]
async fn lagged_events_trigger_one_snapshot_repair_without_touching_foreign_routes() {
    let mut task = fixture();
    let foreign = task.table.state.routes[0];
    let wanted = (task.desired.routes[0], Some(task.scope.owner));
    assert_eq!(task.try_repair().unwrap(), Some(DeviceGeneration(3)));
    assert_eq!(task.table.state.routes, [foreign, wanted]);
    assert_eq!(task.try_repair().unwrap(), None);
    task.table.state.routes.pop();
    for _ in 0..128 {
        task.table.events.send(RecoveryEvent::Changed).unwrap();
    }
    task.wait().await.unwrap();
    assert_eq!(task.try_repair().unwrap(), Some(DeviceGeneration(3)));
    assert_eq!(task.table.state.routes, [foreign, wanted]);
    task.table.events.send(RecoveryEvent::Changed).unwrap();
    assert_eq!(task.try_repair().unwrap(), Some(DeviceGeneration(3)));
    assert_eq!(task.table.writes, 2);
}

#[test]
fn missing_proof_conflicts_or_recursive_underlay_never_mutate() {
    for case in 0..14 {
        let mut task = fixture();
        let state = &mut task.table.state;
        let owner = task.scope.owner;
        match case {
            0 => state.live_owner = None,
            1 => state.endpoint_epoch = id(8),
            2 => state.exits.clear(),
            3 => state.exits.values_mut().next().unwrap().interface = owner.interface,
            4 => {
                state.exits.values_mut().next().unwrap().gateway = Some("10.0.0.1".parse().unwrap())
            }
            5 => task.desired.routes.push("192.0.2.1/32".parse().unwrap()),
            6 => state.routes.push(("10.0.1.4/16".parse().unwrap(), None)),
            7 => state.routes.push((
                task.desired.routes[0],
                Some(RouteOwner {
                    service: id(9),
                    ..owner
                }),
            )),
            8 => state.routes.push(state.routes[1]),
            9 => state.routes.push(("10.1.0.0/16".parse().unwrap(), None)),
            10 => {
                state.exits.values_mut().next().unwrap().gateway =
                    Some("::ffff:10.0.0.3".parse().unwrap())
            }
            11 => {
                state.routes.push((
                    "203.0.113.0/24".parse().unwrap(),
                    Some(RouteOwner {
                        interface: id(6),
                        service: id(7),
                        ..owner
                    }),
                ));
            }
            12 => {
                state.ara_interfaces.insert(id(6));
            }
            _ => {
                state.live_owner = Some(RouteOwner {
                    generation: DeviceGeneration(2),
                    ..owner
                })
            }
        }
        assert!(task.try_repair().is_err(), "case {case}");
        assert_eq!(task.table.writes, 0);
    }
}

#[test]
fn write_success_is_not_readback_or_authority() {
    for mutation in [
        (|t: &mut TestTable| {
            t.state.routes.pop();
        }) as fn(&mut TestTable),
        |t| t.state.endpoint_epoch = id(8),
        |t| t.state.live_owner = None,
        |t| t.state.exits.values_mut().next().unwrap().interface = id(9),
        |t| t.state.routes.last_mut().unwrap().1 = None,
        |t| {
            t.state.ara_interfaces.insert(id(6));
        },
        |t| {
            t.state.routes.remove(0);
        },
        |t| {
            t.events
                .send(RecoveryEvent::DeviceLost(
                    t.state.live_owner.unwrap().generation,
                ))
                .unwrap();
        },
    ] {
        let mut task = fixture();
        task.table.on_write = mutation;
        assert!(task.try_repair().is_err());
        assert_eq!(task.table.writes, 1);
    }
}

#[test]
fn failure_backoff_is_bounded_and_cannot_be_reset_by_event_or_same_device_rebind() {
    let mut task = fixture();
    task.table.state.exits.clear();
    for n in 1..=8 {
        task.due = Some(Instant::now());
        assert!(task.try_repair().is_err());
        let due = task.due;
        assert_eq!(task.backoff, (INITIAL * (1 << n)).min(MAX_BACKOFF));
        task.table.events.send(RecoveryEvent::Changed).unwrap();
        task.collect().unwrap();
        task.rebind(task.scope.clone(), &task.desired.clone())
            .unwrap();
        assert_eq!(task.due, due);
    }
    assert_eq!(task.table.writes, 0);
}

#[test]
fn loss_is_sticky_replacement_discards_old_faults_and_epoch_rollback_fails() {
    let mut task = fixture();
    let desired = task.desired.clone();
    let old = task.scope.clone();
    task.table
        .events
        .send(RecoveryEvent::DeviceLost(old.owner.generation))
        .unwrap();
    task.rebind(old.clone(), &desired).unwrap();
    assert_eq!(
        task.try_repair().unwrap_err().kind(),
        ErrorKind::Interrupted
    );
    assert!(task.rebind(old.clone(), &desired).is_err());
    let mut new = old.clone();
    new.owner.generation = DeviceGeneration(4);
    task.table
        .events
        .send(RecoveryEvent::DeviceLost(old.owner.generation))
        .unwrap();
    task.rebind(new.clone(), &desired).unwrap();
    task.table
        .events
        .send(RecoveryEvent::DeviceLost(old.owner.generation))
        .unwrap();
    task.table.state.live_owner = Some(new.owner);
    assert_eq!(task.try_repair().unwrap(), Some(DeviceGeneration(4)));
    assert!(task.rebind(old, &desired).is_err());
    let mut invalid = new.clone();
    invalid.endpoints.insert("198.51.100.1".parse().unwrap());
    assert!(task.rebind(invalid, &desired).is_err());
    new.endpoint_epoch = id(6);
    assert!(task.rebind(new.clone(), &desired).is_err());
    task.table
        .events
        .send(RecoveryEvent::DeviceLost(new.owner.generation))
        .unwrap();
    assert_eq!(
        task.try_repair().unwrap_err().kind(),
        ErrorKind::Interrupted
    );
}

#[test]
fn noisy_notifications_do_not_starve_compare_before_write() {
    let mut task = fixture();
    task.table.announce_during_read = true;
    assert_eq!(task.try_repair().unwrap(), None);
    assert_eq!(task.table.writes, 1);
    task.table.announce_during_read = false;
    assert_eq!(task.try_repair().unwrap(), Some(DeviceGeneration(3)));
    assert_eq!(task.table.writes, 1);
}

#[test]
fn epoch_advance_needs_the_exact_new_peer_set_and_physical_lookup() {
    let mut task = fixture();
    let mut scope = task.scope.clone();
    let desired = task.desired.clone();
    let next = "198.51.100.2".parse().unwrap();
    scope.endpoints = BTreeSet::from([next]);
    scope.endpoint_epoch = id(8);
    task.rebind(scope, &desired).unwrap();
    task.table.state.endpoint_epoch = id(8);
    assert!(task.try_repair().is_err());
    assert_eq!(task.table.writes, 0);
    let exit = *task.table.state.exits.values().next().unwrap();
    task.table.state.exits = BTreeMap::from([(next, exit)]);
    task.due = Some(Instant::now());
    assert_eq!(task.try_repair().unwrap(), Some(DeviceGeneration(3)));
    assert_eq!(task.table.writes, 1);
}

#[test]
fn replacement_cannot_drop_already_queued_loss_of_its_own_generation() {
    for consumed_before_rebind in [false, true] {
        let mut task = fixture();
        let mut new = task.scope.clone();
        new.owner.generation = DeviceGeneration(4);
        task.table.state.live_owner = Some(new.owner);
        task.table
            .events
            .send(RecoveryEvent::DeviceLost(new.owner.generation))
            .unwrap();
        if consumed_before_rebind {
            assert_eq!(
                task.try_repair().unwrap_err().kind(),
                ErrorKind::Interrupted
            );
        }
        task.rebind(new, &task.desired.clone()).unwrap();
        assert_eq!(
            task.try_repair().unwrap_err().kind(),
            ErrorKind::Interrupted
        );
        assert_eq!(task.table.writes, 0);
    }
}

#[test]
fn source_fence_covers_change_storms_without_hiding_a_loss_across_rebind() {
    fn storm(table: &TestTable) {
        for _ in 0..192 {
            table.events.send(RecoveryEvent::Changed).unwrap();
        }
    }

    fn lose_at_tail(table: &TestTable) {
        storm(table);
        let mut mark = table.source.get().unwrap();
        mark.revoked_through = Some(mark.latest.generation);
        table.advance(mark);
        table
            .events
            .send(RecoveryEvent::DeviceLost(mark.latest.generation))
            .unwrap();
    }

    fn enable_watermark(table: &TestTable) {
        table.source.set(Some(RecoveryWatermark {
            latest: table.state.live_owner.unwrap(),
            revoked_through: Some(DeviceGeneration(2)),
            version: id(1),
        }));
    }

    let mut legacy = fixture_with_event_capacity(256);
    storm(&legacy.table);
    assert_eq!(legacy.try_repair().unwrap(), None);
    assert_eq!(legacy.table.writes, 0);
    while !legacy.events.is_empty() {
        legacy.collect().unwrap();
    }
    legacy.table.after_snapshot.set(Some(enable_watermark));
    assert_eq!(
        legacy.try_repair().unwrap_err().kind(),
        ErrorKind::Unsupported
    );
    assert_eq!(legacy.table.writes, 0);

    // Even an invalid mark or dirty first read permanently opts in.
    for dirty in [false, true] {
        let mut task = fixture();
        let error = if dirty {
            task.table.watermark_error.set(Some(ErrorKind::WouldBlock));
            ErrorKind::WouldBlock
        } else {
            let mut latest = task.scope.owner;
            latest.generation = DeviceGeneration(0);
            task.table.source.set(Some(RecoveryWatermark {
                latest,
                revoked_through: None,
                version: id(1),
            }));
            ErrorKind::InvalidData
        };
        assert_eq!(task.try_repair().unwrap_err().kind(), error);
        task.table.source.set(None);
        task.table.watermark_error.set(None);
        task.due = Some(Instant::now());
        assert_eq!(
            task.try_repair().unwrap_err().kind(),
            ErrorKind::Unsupported
        );
        assert_eq!(task.table.writes, 0);
    }

    let mut task = fixture_with_event_capacity(256);
    enable_watermark(&task.table);
    task.table.announce_during_read = true;
    for _ in 0..3 {
        storm(&task.table);
        assert_eq!(task.try_repair().unwrap(), Some(DeviceGeneration(3)));
    }
    assert_eq!(task.table.writes, 1);

    // ABA during a no-op read and before a write must invalidate both paths.
    fn change_version(t: &TestTable) {
        t.advance(t.source.get().unwrap());
    }
    storm(&task.table);
    task.table.after_snapshot.set(Some(change_version));
    assert_eq!(task.try_repair().unwrap(), None);
    task.table.state.routes.pop();
    change_version(&task.table);
    task.table.after_snapshot.set(Some(change_version));
    assert_eq!(task.try_repair().unwrap_err().kind(), ErrorKind::WouldBlock);
    assert_eq!(task.table.writes, 1);

    task.due = Some(Instant::now());
    task.table.on_write = |t| t.after_snapshot.set(Some(lose_at_tail));
    assert_eq!(
        task.try_repair().unwrap_err().kind(),
        ErrorKind::Interrupted
    );
    assert_eq!(task.table.writes, 2);
    assert!(
        task.rebind(task.scope.clone(), &task.desired.clone())
            .is_err()
    );

    task.table.on_write = |_| {};
    task.table.state.routes.pop();
    for n in [4, 5] {
        let mut next = task.scope.clone();
        next.owner.generation = DeviceGeneration(n);
        let mut mark = task.table.source.get().unwrap();
        mark.latest = next.owner;
        task.table.advance(mark);
        task.table.state.live_owner = Some(next.owner);
        if n == 4 {
            lose_at_tail(&task.table);
        } else {
            storm(&task.table);
        }
        task.rebind(next, &task.desired.clone()).unwrap();
        if n == 4 {
            assert_eq!(
                task.try_repair().unwrap_err().kind(),
                ErrorKind::Interrupted
            );
            assert_eq!(task.table.writes, 2);
        } else {
            assert_eq!(task.try_repair().unwrap(), Some(DeviceGeneration(5)));
            assert_eq!(task.table.writes, 3);
        }
    }
    task.table.source.set(None);
    storm(&task.table);
    assert_eq!(
        task.try_repair().unwrap_err().kind(),
        ErrorKind::Unsupported
    );
}

#[test]
fn readback_budget_never_hides_loss_behind_stale_event_prefix() {
    fn stale_prefix(table: &TestTable) {
        for _ in 0..65 {
            table
                .events
                .send(RecoveryEvent::DeviceLost(DeviceGeneration(3)))
                .unwrap();
        }
    }

    for current_lost in [true, false] {
        let mut task = fixture_with_event_capacity(128);
        let mut new = task.scope.clone();
        new.owner.generation = DeviceGeneration(4);
        task.table.state.live_owner = Some(new.owner);
        task.rebind(new, &task.desired.clone()).unwrap();
        task.table.on_write = if current_lost {
            |table| {
                table.after_snapshot.set(Some(|table| {
                    stale_prefix(table);
                    table
                        .events
                        .send(RecoveryEvent::DeviceLost(DeviceGeneration(4)))
                        .unwrap();
                }))
            }
        } else {
            |table| table.after_snapshot.set(Some(stale_prefix))
        };

        assert_eq!(task.try_repair().unwrap(), None);
        assert_eq!(task.table.writes, 1);
        if current_lost {
            assert_eq!(
                task.try_repair().unwrap_err().kind(),
                ErrorKind::Interrupted
            );
        } else {
            assert_eq!(task.try_repair().unwrap(), Some(DeviceGeneration(4)));
        }
        assert_eq!(task.table.writes, 1);
    }
}

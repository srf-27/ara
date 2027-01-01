//! S3-4B tests covering P1 redundancy budgets, arrival log, non-additive rescue attribution,
//! and feedback circuit breaker.

use std::time::{Duration, Instant};

use ara_core::{
    fragment::{REASSEMBLY_TTL, ReassemblyTable, encode_overlay},
    redundancy::{
        AttributionOutcome, BreakerReason, ClockMapping, CopyRequest,
        MAX_ARRIVAL_ENTRIES_PER_FLOW, REDUNDANCY_MAX_GROUP_PAIRS, REDUNDANCY_MAX_PAYLOAD_BYTES,
        ReceiverArrivalLog, RedundancyBudgetGate, RedundancyController, RedundancyGoal,
        SinglePathP1Gate, SlidingMinRtt,
    },
    scheduler::{MemoryPool, SharedMemoryBudget},
};
use ara_proto::{
    ErrorCode, FlowId, IpPacket, PathId, PeerId, TrafficClass,
    mux::{ControlRecord, DeliveryOutcome, FeedbackEntry, FeedbackPath, VerifyEntry},
};

fn peer(b: u8) -> PeerId {
    PeerId([b; 32])
}

fn valid_clock(now: Instant, max_error: Duration) -> ClockMapping {
    ClockMapping {
        epoch: 1,
        valid_from: now - Duration::from_secs(1),
        valid_until: now + Duration::from_secs(10),
        max_error,
        verified: true,
    }
}

#[test]
fn budget_gate_enforces_payload_rates_clock_and_prop_lower() {
    let t0 = Instant::now();
    let mut gate = RedundancyBudgetGate::default();
    let base = CopyRequest {
        peer_id: peer(1),
        flow_id: FlowId(1),
        class: TrafficClass::Realtime,
        payload_len: 100,
        wire_bytes: 120,
        primary_committed: true,
        backup_mtu_fits: true,
        goal: RedundancyGoal::LowLatencyOnTime,
        shared_fate: false,
        independent_loss_confirmed: true,
        backup_prop_lower: Some(Duration::from_millis(10)),
        clock: Some(valid_clock(t0, Duration::from_millis(1))),
        now: t0,
    };
    assert_eq!(gate.try_admit(base), Ok(()));
    assert_eq!(
        gate.try_admit(CopyRequest {
            payload_len: REDUNDANCY_MAX_PAYLOAD_BYTES + 1,
            ..base
        }),
        Err(ErrorCode::Forbidden)
    );
    assert_eq!(
        gate.try_admit(CopyRequest {
            backup_prop_lower: Some(Duration::from_millis(21)),
            ..base
        }),
        Err(ErrorCode::Forbidden)
    );
    assert_eq!(
        gate.try_admit(CopyRequest {
            shared_fate: true,
            ..base
        }),
        Err(ErrorCode::Forbidden)
    );
    assert_eq!(
        gate.try_admit(CopyRequest {
            clock: None,
            ..base
        }),
        Err(ErrorCode::Expired)
    );
    // Per-flow 200 kbps cap rejects oversized bursts cleanly; wire_bytes < payload_len rejected.
    assert_eq!(
        gate.try_admit(CopyRequest {
            wire_bytes: 50,
            ..base
        }),
        Err(ErrorCode::InvalidLength)
    );
    assert_eq!(
        gate.try_admit(CopyRequest {
            wire_bytes: 30_000,
            ..base
        }),
        Err(ErrorCode::Busy)
    );
    // AutoFinalDelivery allows >20ms backup only when independent loss is confirmed.
    assert_eq!(
        gate.try_admit(CopyRequest {
            goal: RedundancyGoal::AutoFinalDelivery,
            backup_prop_lower: Some(Duration::from_millis(50)),
            clock: None,
            ..base
        }),
        Ok(())
    );
}

#[test]
fn arrival_log_attribution_clock_uncertainty_and_breaker_recovery() {
    let t0 = Instant::now();
    // Default constructor has no tracking_start_ns -> never infers Missed from missing records.
    let mut conservative = ReceiverArrivalLog::new(1);
    let cons_reply = conservative
        .answer_verify_request(
            FlowId(7),
            1,
            1,
            &[VerifyEntry {
                primary: PathId(1),
                backup: PathId(2),
                planned_ns: 0,
            }],
            1_500_000_000,
            t0 + Duration::from_millis(1500),
        )
        .unwrap();
    let ControlRecord::DeliveryFeedback { items, .. } = cons_reply else {
        panic!("expected DeliveryFeedback");
    };
    assert_eq!(items[0].backup.outcome, DeliveryOutcome::Unknown);

    let mut log = ReceiverArrivalLog::with_tracking_start(1, 0);
    assert_eq!(
        log.record_arrival(FlowId(7), 1, PathId(1), 5_000_000, t0),
        Ok(true)
    );
    // Duplicate arrival must NOT overwrite the first valid timestamp.
    assert_eq!(
        log.record_arrival(FlowId(7), 1, PathId(1), 99_000_000, t0),
        Ok(false)
    );
    // Before 1 s observation window elapses -> missing backup MUST remain Unknown.
    let early = log
        .answer_verify_request(
            FlowId(7),
            1,
            1,
            &[VerifyEntry {
                primary: PathId(1),
                backup: PathId(2),
                planned_ns: 0,
            }],
            500_000_000,
            t0 + Duration::from_millis(500),
        )
        .unwrap();
    let ControlRecord::DeliveryFeedback { items, .. } = early else {
        panic!("expected DeliveryFeedback");
    };
    assert_eq!(items[0].primary.arrival_ns, 5_000_000);
    assert_eq!(items[0].backup.outcome, DeliveryOutcome::Unknown);

    // After 1 s observation window (within 4 s retention) with complete tracking -> Missed.
    let reply = log
        .answer_verify_request(
            FlowId(7),
            1,
            1,
            &[VerifyEntry {
                primary: PathId(1),
                backup: PathId(2),
                planned_ns: 0,
            }],
            1_500_000_000,
            t0 + Duration::from_millis(1500),
        )
        .unwrap();
    let ControlRecord::DeliveryFeedback { items, .. } = reply else {
        panic!("expected DeliveryFeedback");
    };
    assert_eq!(items[0].primary.arrival_ns, 5_000_000);
    assert_eq!(items[0].backup.outcome, DeliveryOutcome::Missed);

    // Clock epoch mismatch -> Unknown; past 4 s retention -> Unknown (never flips Arrived -> Missed).
    let mismatch = log
        .answer_verify_request(
            FlowId(7),
            1,
            2,
            &[VerifyEntry {
                primary: PathId(1),
                backup: PathId(2),
                planned_ns: 0,
            }],
            1_500_000_000,
            t0 + Duration::from_millis(1500),
        )
        .unwrap();
    let ControlRecord::DeliveryFeedback { items, .. } = mismatch else {
        panic!("expected DeliveryFeedback");
    };
    assert_eq!(items[0].primary.outcome, DeliveryOutcome::Unknown);
    assert_eq!(items[0].backup.outcome, DeliveryOutcome::Unknown);

    let expired = log
        .answer_verify_request(
            FlowId(7),
            1,
            1,
            &[VerifyEntry {
                primary: PathId(1),
                backup: PathId(2),
                planned_ns: 0,
            }],
            4_500_000_000,
            t0 + Duration::from_millis(4500),
        )
        .unwrap();
    let ControlRecord::DeliveryFeedback { items, .. } = expired else {
        panic!("expected DeliveryFeedback");
    };
    assert_eq!(items[0].primary.outcome, DeliveryOutcome::Unknown);
    assert_eq!(items[0].backup.outcome, DeliveryOutcome::Unknown);

    // Incomplete flow tracking yields Unknown even inside the 1..4 s window.
    log.mark_flow_incomplete(FlowId(7), t0 + Duration::from_millis(1500));
    let incomplete = log
        .answer_verify_request(
            FlowId(7),
            1,
            1,
            &[VerifyEntry {
                primary: PathId(1),
                backup: PathId(2),
                planned_ns: 1_000_000_000,
            }],
            2_500_000_000,
            t0 + Duration::from_millis(2500),
        )
        .unwrap();
    let ControlRecord::DeliveryFeedback { items, .. } = incomplete else {
        panic!("expected DeliveryFeedback");
    };
    assert_eq!(items[0].primary.outcome, DeliveryOutcome::Unknown);
    assert_eq!(items[0].backup.outcome, DeliveryOutcome::Unknown);

    // Sequence overflow check rejects u64::MAX + 1.
    assert_eq!(
        log.answer_verify_request(
            FlowId(7),
            u64::MAX,
            1,
            &[
                VerifyEntry {
                    primary: PathId(1),
                    backup: PathId(2),
                    planned_ns: 0,
                },
                VerifyEntry {
                    primary: PathId(1),
                    backup: PathId(2),
                    planned_ns: 0,
                },
            ],
            1_500_000_000,
            t0 + Duration::from_millis(1500),
        ),
        Err(ErrorCode::InvalidFrame)
    );

    // Non-additive attribution & clock uncertainty crossing 20 ms boundary.
    let fp = |pid: u64, ns: u64, outcome| FeedbackPath {
        path_id: PathId(pid),
        arrival_ns: ns,
        outcome,
    };
    // Both on-time -> PrimaryOnTime (NOT rescue!).
    assert_eq!(
        RedundancyController::attribute_pair(
            RedundancyGoal::LowLatencyOnTime,
            0,
            1_000_000,
            FeedbackEntry {
                primary: fp(1, 10_000_000, DeliveryOutcome::Arrived),
                backup: fp(2, 5_000_000, DeliveryOutcome::Arrived),
            }
        ),
        AttributionOutcome::PrimaryOnTime
    );
    // Primary missed, backup arrived within 20 ms -> OnTimeRescue.
    assert_eq!(
        RedundancyController::attribute_pair(
            RedundancyGoal::LowLatencyOnTime,
            0,
            1_000_000,
            FeedbackEntry {
                primary: fp(1, 0, DeliveryOutcome::Missed),
                backup: fp(2, 18_000_000, DeliveryOutcome::Arrived),
            }
        ),
        AttributionOutcome::OnTimeRescue
    );
    // Backup arrives at 19.5 ms with 1 ms clock error -> spans 20 ms => Unknown!
    assert_eq!(
        RedundancyController::attribute_pair(
            RedundancyGoal::LowLatencyOnTime,
            0,
            1_000_000,
            FeedbackEntry {
                primary: fp(1, 0, DeliveryOutcome::Missed),
                backup: fp(2, 19_500_000, DeliveryOutcome::Arrived),
            }
        ),
        AttributionOutcome::Unknown
    );

    let clk = valid_clock(t0, Duration::from_millis(1));
    let on_time_fb = FeedbackEntry {
        primary: fp(1, 5_000_000, DeliveryOutcome::Arrived),
        backup: fp(2, 6_000_000, DeliveryOutcome::Arrived),
    };

    // Empty 1 s window resets zero-gain streak so A(0) -> empty -> B(0) does NOT trip breaker.
    let mut empty_reset = RedundancyController::new(RedundancyGoal::LowLatencyOnTime);
    empty_reset
        .record_sent_pair(
            FlowId(1),
            1,
            PathId(1),
            PathId(2),
            t0,
            0,
            Duration::from_millis(200),
            clk,
        )
        .unwrap();
    empty_reset
        .apply_feedback(FlowId(1), 1, 1, &[on_time_fb])
        .unwrap();
    assert_eq!(
        empty_reset.settle_group(t0 + Duration::from_secs(2)),
        Some(None)
    );
    empty_reset.settle_empty_group();
    empty_reset
        .record_sent_pair(
            FlowId(1),
            2,
            PathId(1),
            PathId(2),
            t0 + Duration::from_secs(2),
            0,
            Duration::from_millis(200),
            clk,
        )
        .unwrap();
    empty_reset
        .apply_feedback(FlowId(1), 2, 1, &[on_time_fb])
        .unwrap();
    assert_eq!(
        empty_reset.settle_group(t0 + Duration::from_secs(4)),
        Some(None)
    );
    assert_eq!(empty_reset.breaker(), None);

    // Mid-group set_goal opens a new group ID without relabeling prior pairs.
    let mut goal_ctrl = RedundancyController::new(RedundancyGoal::LowLatencyOnTime);
    let g1 = goal_ctrl
        .record_sent_pair(
            FlowId(1),
            10,
            PathId(1),
            PathId(2),
            t0,
            0,
            Duration::from_millis(200),
            clk,
        )
        .unwrap();
    goal_ctrl.set_goal(RedundancyGoal::AutoFinalDelivery);
    let g2 = goal_ctrl
        .record_sent_pair(
            FlowId(1),
            11,
            PathId(1),
            PathId(2),
            t0,
            0,
            Duration::from_millis(200),
            clk,
        )
        .unwrap();
    assert_ne!(g1, g2);
    // Retiring group g1 keeps LowLatencyOnTime (35 ms backup misses 20 ms -> 0 rescue).
    let late_backup_fb = FeedbackEntry {
        primary: fp(1, 0, DeliveryOutcome::Missed),
        backup: fp(2, 35_000_000, DeliveryOutcome::Arrived),
    };
    goal_ctrl
        .apply_feedback(FlowId(1), 10, 1, &[late_backup_fb])
        .unwrap();
    // Active group g2 uses AutoFinalDelivery (35 ms backup IS FinalDeliveryRescue -> gain = 1).
    goal_ctrl
        .apply_feedback(FlowId(1), 11, 1, &[late_backup_fb])
        .unwrap();
    assert_eq!(
        goal_ctrl.settle_group(t0 + Duration::from_secs(2)),
        Some(None)
    );
    assert_eq!(
        goal_ctrl.settle_group(t0 + Duration::from_secs(2)),
        Some(None)
    );
    assert_eq!(goal_ctrl.breaker(), None);

    // Two consecutive zero-gain observed groups trip ZeroGainTwoGroups.
    let mut ctrl = RedundancyController::new(RedundancyGoal::LowLatencyOnTime);
    for seq in [1u64, 2] {
        ctrl.record_sent_pair(
            FlowId(1),
            seq,
            PathId(1),
            PathId(2),
            t0,
            0,
            Duration::from_millis(200),
            clk,
        )
        .unwrap();
        ctrl.apply_feedback(FlowId(1), seq, 1, &[on_time_fb])
            .unwrap();
        let _ = ctrl.settle_group(t0 + Duration::from_secs(2));
    }
    assert_eq!(ctrl.breaker(), Some(BreakerReason::ZeroGainTwoGroups));
    assert!(!ctrl.is_copy_allowed());

    // Standalone conflicting feedback trips ConflictingFeedback and returns Replay.
    let mut conflict_ctrl = RedundancyController::new(RedundancyGoal::LowLatencyOnTime);
    conflict_ctrl
        .record_sent_pair(
            FlowId(1),
            3,
            PathId(1),
            PathId(2),
            t0,
            0,
            Duration::from_millis(200),
            clk,
        )
        .unwrap();
    conflict_ctrl
        .apply_feedback(FlowId(1), 3, 1, &[on_time_fb])
        .unwrap();
    let conflict = FeedbackEntry {
        primary: fp(1, 0, DeliveryOutcome::Missed),
        backup: fp(2, 6_000_000, DeliveryOutcome::Arrived),
    };
    assert_eq!(
        conflict_ctrl.apply_feedback(FlowId(1), 3, 1, &[conflict]),
        Err(ErrorCode::Replay)
    );
    assert_eq!(
        conflict_ctrl.breaker(),
        Some(BreakerReason::ConflictingFeedback)
    );

    // Recovery requires 2 consecutive healthy independent probe windows.
    assert!(!ctrl.record_probe_window(true, true, true, true));
    assert!(!ctrl.is_copy_allowed());
    assert!(ctrl.record_probe_window(true, true, true, true));
    assert!(ctrl.is_copy_allowed());
}

#[test]
fn perf05_budget_gate_check_then_commit_and_reclaim_over_256_flows() {
    let t0 = Instant::now();
    let peer = PeerId([9u8; 32]);
    let clk = valid_clock(t0, Duration::from_millis(1));
    let mut gate = RedundancyBudgetGate::default();
    let req = |fid: u32, now: Instant| CopyRequest {
        peer_id: peer,
        flow_id: FlowId(fid),
        class: TrafficClass::Realtime,
        payload_len: 100,
        wire_bytes: 113,
        primary_committed: true,
        backup_mtu_fits: true,
        goal: RedundancyGoal::LowLatencyOnTime,
        shared_fate: false,
        independent_loss_confirmed: true,
        backup_prop_lower: Some(Duration::from_millis(5)),
        clock: Some(ClockMapping {
            valid_from: now,
            valid_until: now + Duration::from_secs(5),
            ..clk
        }),
        now,
    };
    // Repeated check_admit without commit must never consume flow slots or rate quota.
    for fid in 1..=300u32 {
        assert_eq!(gate.check_admit(req(fid, t0)), Ok(()));
    }
    // Commit 256 distinct short flows (113 B each = 231,424 bps < 384,000 bps peer limit).
    for fid in 1..=256u32 {
        assert_eq!(gate.check_admit(req(fid, t0)), Ok(()));
        gate.commit_admitted(peer, FlowId(fid), 113, t0);
    }
    // 257th simultaneous active flow is rejected while all 256 are still inside the 1s window.
    assert_eq!(gate.check_admit(req(257, t0)), Err(ErrorCode::Busy));
    // Once expired past 1s, check_admit automatically reclaims idle flows for 257..=300.
    let t1 = t0 + Duration::from_millis(1_100);
    for fid in 257..=300u32 {
        assert_eq!(gate.check_admit(req(fid, t1)), Ok(()));
        gate.commit_admitted(peer, FlowId(fid), 113, t1);
    }
}

#[test]
fn sliding_min_rtt_local_verify_and_single_path_p1_gate() {
    let t0 = Instant::now();
    // SlidingMinRtt decays stale low baseline after 30 s window.
    let mut min_rtt = SlidingMinRtt::new(Duration::from_millis(20), t0);
    assert_eq!(
        min_rtt.observe(Duration::from_millis(60), t0 + Duration::from_secs(5)),
        Duration::from_millis(20)
    );
    assert_eq!(
        min_rtt.observe(Duration::from_millis(60), t0 + Duration::from_secs(16)),
        Duration::from_millis(20)
    );
    assert_eq!(
        min_rtt.observe(Duration::from_millis(60), t0 + Duration::from_secs(32)),
        Duration::from_millis(60)
    );

    // answer_verify_request_local ignores cross-host wall clock planned_ns skew.
    let mut log = ReceiverArrivalLog::with_tracking_start(1, 0);
    let flow = FlowId(42);
    assert_eq!(log.record_arrival(flow, 1, PathId(10), 123, t0), Ok(true));
    let fb = log
        .answer_verify_request_local(
            flow,
            1,
            1,
            &[VerifyEntry {
                primary: PathId(10),
                backup: PathId(20),
                planned_ns: u64::MAX - 10, // huge skewed remote wall clock must not break Missed
            }],
            t0 + Duration::from_millis(1200),
        )
        .unwrap();
    let ControlRecord::DeliveryFeedback { items, .. } = fb else {
        panic!("expected DeliveryFeedback");
    };
    assert_eq!(items[0].primary.outcome, DeliveryOutcome::Arrived);
    assert_eq!(items[0].backup.outcome, DeliveryOutcome::Missed);

    // SinglePathP1Gate requires >=3% loss, <=300B payload, and enforces 150 kbps / 60 pps cap.
    let peer = PeerId([0x77; 32]);
    let mut sp = SinglePathP1Gate::default();
    assert!(!sp.allow(peer, 2, 120, 140, t0));
    assert!(!sp.allow(peer, 5, 301, 321, t0));
    let mut admitted = 0u32;
    for _ in 0..100 {
        if sp.allow(peer, 5, 100, 120, t0) {
            admitted += 1;
        }
    }
    assert!(admitted > 0 && admitted <= 60);
    assert!(sp.allow(peer, 5, 100, 120, t0 + Duration::from_secs(1)));
}

#[test]
fn n01_n02_n03_redundancy_group_rotates_extends_on_verify_and_preserves_zero_gain_streak() {
    let t0 = Instant::now();
    let clk = valid_clock(t0, Duration::from_millis(1));
    let fp = |pid: u64, ns: u64, outcome| FeedbackPath {
        path_id: PathId(pid),
        arrival_ns: ns,
        outcome,
    };
    let on_time_fb = FeedbackEntry {
        primary: fp(1, 5_000_000, DeliveryOutcome::Arrived),
        backup: fp(2, 6_000_000, DeliveryOutcome::Arrived),
    };

    // N01: Rotate on REDUNDANCY_MAX_GROUP_PAIRS and on 1s elapsed window.
    let mut rot = RedundancyController::new(RedundancyGoal::LowLatencyOnTime);
    let g1 = rot
        .record_sent_pair(FlowId(1), 1, PathId(1), PathId(2), t0, 0, Duration::from_millis(200), clk)
        .unwrap();
    for seq in 2..=REDUNDANCY_MAX_GROUP_PAIRS as u64 {
        assert_eq!(
            rot.record_sent_pair(
                FlowId(1),
                seq,
                PathId(1),
                PathId(2),
                t0,
                0,
                Duration::from_millis(200),
                clk,
            )
            .unwrap(),
            g1
        );
    }
    let g2 = rot
        .record_sent_pair(
            FlowId(1),
            REDUNDANCY_MAX_GROUP_PAIRS as u64 + 1,
            PathId(1),
            PathId(2),
            t0,
            0,
            Duration::from_millis(200),
            clk,
        )
        .unwrap();
    assert_ne!(g1, g2);
    let g3 = rot
        .record_sent_pair(
            FlowId(1),
            REDUNDANCY_MAX_GROUP_PAIRS as u64 + 2,
            PathId(1),
            PathId(2),
            t0 + Duration::from_secs(1),
            0,
            Duration::from_millis(200),
            valid_clock(t0 + Duration::from_secs(1), Duration::from_millis(1)),
        )
        .unwrap();
    assert_ne!(g2, g3);

    // N02: note_verify_sent extends settlement deadline from actual VerifyRequest send time.
    let mut ver = RedundancyController::new(RedundancyGoal::LowLatencyOnTime);
    ver.record_sent_pair(FlowId(7), 1, PathId(1), PathId(2), t0, 0, Duration::from_millis(200), clk)
        .unwrap();
    ver.note_verify_sent(
        FlowId(7),
        1,
        1,
        t0 + Duration::from_millis(1_100),
        Duration::from_millis(1_200),
    );
    assert_eq!(ver.settle_group(t0 + Duration::from_millis(1_500)), None);
    assert_eq!(
        ver.settle_group(t0 + Duration::from_millis(2_300)),
        Some(Some(BreakerReason::MissingFeedback))
    );

    // N03: settle_empty_group must not clear zero-gain streak while another group is pending.
    let mut streak = RedundancyController::new(RedundancyGoal::LowLatencyOnTime);
    streak
        .record_sent_pair(FlowId(2), 1, PathId(1), PathId(2), t0, 0, Duration::from_secs(2), clk)
        .unwrap();
    let t1 = t0 + Duration::from_secs(1);
    streak
        .record_sent_pair(
            FlowId(2),
            2,
            PathId(1),
            PathId(2),
            t1,
            0,
            Duration::from_secs(2),
            valid_clock(t1, Duration::from_millis(1)),
        )
        .unwrap();
    streak.apply_feedback(FlowId(2), 1, 1, &[on_time_fb]).unwrap();
    assert_eq!(streak.settle_group(t1), Some(None));
    streak.settle_empty_group();
    streak.apply_feedback(FlowId(2), 2, 1, &[on_time_fb]).unwrap();
    assert_eq!(
        streak.settle_group(t1),
        Some(Some(BreakerReason::ZeroGainTwoGroups))
    );
}

#[test]
fn n07_receiver_arrival_log_expires_via_fifo_order_and_handles_out_of_order_timestamps() {
    let t0 = Instant::now();
    let mut log = ReceiverArrivalLog::with_tracking_start(1, 0);
    for seq in 1..=MAX_ARRIVAL_ENTRIES_PER_FLOW as u64 {
        assert_eq!(log.record_arrival(FlowId(9), seq, PathId(1), seq, t0), Ok(true));
    }
    assert_eq!(
        log.record_arrival(FlowId(9), MAX_ARRIVAL_ENTRIES_PER_FLOW as u64 + 1, PathId(1), 0, t0),
        Err(ErrorCode::Busy)
    );
    let t_later = t0 + Duration::from_secs(5);
    assert_eq!(
        log.record_arrival(FlowId(9), MAX_ARRIVAL_ENTRIES_PER_FLOW as u64 + 1, PathId(1), 0, t_later),
        Ok(true)
    );

    // Out-of-order timestamp triggers full-scan expiry without dropping fresh entries.
    let mut ooo = ReceiverArrivalLog::with_tracking_start(1, 0);
    let t_new = t0 + Duration::from_secs(10);
    let t_old = t0 + Duration::from_secs(6);
    assert_eq!(ooo.record_arrival(FlowId(3), 1, PathId(1), 1, t_new), Ok(true));
    assert_eq!(ooo.record_arrival(FlowId(3), 2, PathId(1), 2, t_old), Ok(true));
    ooo.expire(t0 + Duration::from_millis(10_500));
    assert_eq!(ooo.record_arrival(FlowId(3), 2, PathId(1), 2, t0 + Duration::from_millis(10_500)), Ok(true));
    assert_eq!(ooo.record_arrival(FlowId(3), 1, PathId(1), 1, t0 + Duration::from_millis(10_500)), Ok(false));
}

#[test]
fn n08_n09_n10_shared_memory_budget_unifies_reassembly_tables_and_releases_on_expire_and_drop() {
    let budget = SharedMemoryBudget::new();
    let mut a = ReassemblyTable::with_shared_budget(budget.clone());
    let mut b = ReassemblyTable::with_shared_budget(budget.clone());
    let now = Instant::now();
    let pkt = IpPacket {
        flow_id: FlowId(1),
        class: TrafficClass::Realtime,
        payload: bytes::Bytes::from(vec![0x5a; u16::MAX as usize]),
    };
    let frags = encode_overlay(&pkt, 1, 20_000).unwrap();
    let net = [1u8; 16];
    // 48 peers * 4 gens * 65535 = 12,582,720 B in table A.
    for p in 0..48u8 {
        for g in 0..4u64 {
            assert_eq!(a.receive(net, PeerId([p; 32]), g, frags[0].clone(), now), Ok(None));
        }
    }
    let a_used = budget.pool_used(MemoryPool::Reassembly);
    assert_eq!(a_used, 48 * 4 * (u16::MAX as usize));
    // Table B hits the single shared 16 MiB pool cap after 16 peers * 4 gens, rejecting peer 64.
    for p in 48..64u8 {
        for g in 0..4u64 {
            assert_eq!(
                b.receive(net, PeerId([p; 32]), g, frags[0].clone(), now + Duration::from_millis(100)),
                Ok(None)
            );
        }
    }
    assert_eq!(
        b.receive(net, PeerId([99; 32]), 1, frags[0].clone(), now + Duration::from_millis(100)),
        Err(ErrorCode::Busy)
    );
    a.expire(now + REASSEMBLY_TTL);
    assert_eq!(budget.pool_used(MemoryPool::Reassembly), 16 * 4 * (u16::MAX as usize));
    drop(b);
    assert_eq!(budget.pool_used(MemoryPool::Reassembly), 0);
}

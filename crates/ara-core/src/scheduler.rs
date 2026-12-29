//! S3-2 shared egress byte budgets, Peer DRR / P0-P3 scheduler, 100 ms congestion regulation,
//! bulk BDP window estimation, and Daemon 256 MiB parent memory budget.

mod budget;
mod congestion;
mod drr;

pub use budget::{
    ByteTokenBucket, DAEMON_CONTROL_RESERVE_BYTES, DAEMON_PARENT_BUDGET_BYTES, ExternalByteCounter,
    FILE_SUB_BUDGET_BYTES, MemoryPool, MemoryReservation, ParentMemoryBudget,
    REASSEMBLY_SUB_BUDGET_BYTES, RSS_SHED_THRESHOLD_BYTES, SPLIT_SUB_BUDGET_BYTES,
};
pub use congestion::{
    CONGESTION_STEP_INTERVAL, CongestionRegulator, QUEUE_HIGH_15MS, QUEUE_WARN_5MS,
    QUEUE_WARN_10MS, RTT_BASELINE_WINDOW, RegulationBranch, RegulationDecision, RegulationInput,
    RttBaseline, estimate_bulk_windows,
};
pub use drr::{
    CLASS_MAX_DEFICIT, CLASS_QUANTUM, P1_END_TO_END_DEADLINE, P1_MAX_LOCAL_DWELL,
    PEER_DRR_MAX_DEFICIT, PEER_DRR_QUANTUM, PeerDrrScheduler, ROUND_MAX_ATTEMPTS, ROUND_MAX_BYTES,
    ROUND_MAX_DURATION, RoundResult, ScheduledItem, SendAttemptOutcome,
};

#[cfg(test)]
mod tests {
    use super::*;
    use ara_proto::{ErrorCode, FlowId, PeerId, TrafficClass};
    use std::time::{Duration, Instant};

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
        // Exercise the time cap separately so host preemption cannot change the class-order assertions.
        let exhausted = sched.run_round(
            t0,
            64,
            ROUND_MAX_BYTES,
            Duration::ZERO,
            |_, _| unreachable!(),
        );
        assert!(exhausted.yielded_by_budget);
        assert_eq!(exhausted.attempts, 0);
        // P1 aged 10 ms expires before sending.
        let mut sent = Vec::new();
        let r = sched.run_round(
            t0 + P1_MAX_LOCAL_DWELL,
            64,
            ROUND_MAX_BYTES,
            Duration::MAX,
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
        let _ = sched.run_round(t0, 64, ROUND_MAX_BYTES, Duration::MAX, |pid, it| {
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
        let r1 = sched.run_round(t0, 1, ROUND_MAX_BYTES, Duration::MAX, |_pid, it| {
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
        let r2 = sched.run_round(t0, 1, ROUND_MAX_BYTES, Duration::MAX, |pid, it| {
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

    #[test]
    fn rtt_baseline_tracks_min_expires_window_and_resets() {
        let t0 = Instant::now();
        let mut base = RttBaseline::default();
        assert_eq!(base.queue_delay(Duration::from_millis(20)), Duration::ZERO);
        assert_eq!(
            base.record(t0, Duration::from_millis(30)),
            Duration::from_millis(30)
        );
        assert_eq!(
            base.record(t0 + Duration::from_secs(10), Duration::from_millis(20)),
            Duration::from_millis(20)
        );
        assert_eq!(
            base.record(t0 + Duration::from_secs(20), Duration::from_millis(35)),
            Duration::from_millis(20)
        );
        assert_eq!(
            base.queue_delay(Duration::from_millis(32)),
            Duration::from_millis(12)
        );
        // Past 60 s window, the 20 ms sample expires and 35 ms becomes the new floor.
        assert_eq!(
            base.record(t0 + Duration::from_secs(71), Duration::from_millis(40)),
            Duration::from_millis(35)
        );
        base.reset();
        assert_eq!(base.queue_delay(Duration::from_millis(50)), Duration::ZERO);
    }

    #[test]
    fn peer_drr_yield_is_scoped_to_class_and_allows_realtime_spill() {
        let t0 = Instant::now();
        let mut sched = PeerDrrScheduler::new(16);
        let p = peer(7);
        for seq in 1..=6u64 {
            sched
                .enqueue(
                    p,
                    ScheduledItem {
                        flow_id: FlowId(1),
                        class: TrafficClass::Realtime,
                        wire_bytes: 1_024,
                        enqueued_at: t0,
                        sequence: seq,
                    },
                )
                .unwrap();
        }
        sched
            .enqueue(
                p,
                ScheduledItem {
                    flow_id: FlowId(2),
                    class: TrafficClass::Interactive,
                    wire_bytes: 1_024,
                    enqueued_at: t0,
                    sequence: 100,
                },
            )
            .unwrap();
        let mut rt_sent = Vec::new();
        let mut interactive_attempts = 0usize;
        let _ = sched.run_round(t0, 64, ROUND_MAX_BYTES, Duration::MAX, |_, it| {
            if it.class == TrafficClass::Interactive {
                interactive_attempts += 1;
                SendAttemptOutcome::Yield
            } else {
                rt_sent.push(it.sequence);
                SendAttemptOutcome::Sent {
                    actual_bytes: it.wire_bytes,
                }
            }
        });
        assert_eq!(rt_sent, vec![1, 2, 3, 4, 5, 6]);
        assert_eq!(interactive_attempts, 1);
        assert_eq!(sched.pending_count(p, TrafficClass::Realtime), 0);
        assert_eq!(sched.pending_count(p, TrafficClass::Interactive), 1);
    }
}

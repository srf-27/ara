//! S3-2 shared egress byte budgets, Peer DRR / P0-P3 scheduler, and Daemon 256 MiB parent memory budget.

mod budget;
mod drr;

pub use budget::{
    DAEMON_CONTROL_RESERVE_BYTES, DAEMON_PARENT_BUDGET_BYTES, ExternalByteCounter,
    FILE_SUB_BUDGET_BYTES, MemoryPool, MemoryReservation, ParentMemoryBudget,
    REASSEMBLY_SUB_BUDGET_BYTES, RSS_SHED_THRESHOLD_BYTES, SPLIT_SUB_BUDGET_BYTES,
    SharedMemoryBudget,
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
    fn external_byte_counter_resets_safely() {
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
    fn peer_drr_yield_on_interactive_does_not_starve_realtime() {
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

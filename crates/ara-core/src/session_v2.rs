//! Production multi-path session state machine (S3-1).
//!
//! Covers odd/even `PathId` allocation, 2D network epoch checking, candidate dial admission
//! budgets, crossed-dial round arbitration, hot/cold failover, drain limits, soft-switch
//! hysteresis, and bounded C1 v2 control-record stream framing.

mod admission;
mod dial;
mod soft_switch;
mod state;

pub use admission::{
    GLOBAL_CONNS, GLOBAL_HANDSHAKES, GLOBAL_RESERVED_SWITCH_CONNS, GLOBAL_STEADY_CONNS,
    HandshakePermit, MAX_ACTIVE_PEERS, PER_PEER_STEADY_CONNS, PER_PEER_SWITCH_CONNS,
    PeerPoolAdmission, PoolPermit, SlotKind,
};
pub use dial::{
    DialBudget, DialRound, MAX_CANDIDATE_ATTEMPTS, PER_CANDIDATE_TIMEOUT, PathIdAllocator,
    RETRY_BASE_MS, RETRY_JITTER_MAX_MS, RoundState, TOTAL_DIAL_BUDGET, authorize_v2_path,
    read_control_record, read_stream_header, retry_backoff, write_control_record,
    write_control_stream_header,
};
pub use soft_switch::{SOFT_SWITCH_STREAK, SOFT_SWITCH_WINDOWS, SoftSwitchEvaluator, WindowMetric};
pub use state::{
    DRAIN_NORMAL, DRAIN_PROGRESS_MAX, DRAIN_SPLIT_MAX, EpochCheck, EpochPair, FailoverAction,
    LogicalSessionState, MAX_CLOSED_FLOW_RECORDS, MAX_FLOW_WINDOWS_PER_PEER, PathEntry,
    PathLifecycle, SOFT_SWITCH_COOLDOWN,
};

#[cfg(test)]
mod tests {
    use super::*;
    use ara_proto::{
        ErrorCode, FlowId, PathId, PeerId,
        mux::{CandidateKey, PathPurpose},
    };
    use std::time::{Duration, Instant};

    fn peer(b: u8) -> PeerId {
        PeerId([b; 32])
    }

    #[test]
    fn path_id_parity_epoch_2d_and_retry_backoff() {
        let mut odd = PathIdAllocator::new(peer(1), peer(2)).unwrap();
        let mut even = PathIdAllocator::new(peer(2), peer(1)).unwrap();
        assert_eq!(odd.next_id(), Ok(PathId(1)));
        assert_eq!(odd.next_id(), Ok(PathId(3)));
        assert_eq!(even.next_id(), Ok(PathId(2)));
        assert_eq!(even.next_id(), Ok(PathId(4)));
        assert_eq!(
            PathIdAllocator::new(peer(1), peer(1)).unwrap_err(),
            ErrorCode::Forbidden
        );
        assert_eq!(
            PathIdAllocator::validate_initiator(peer(1), peer(2), PathId(2)),
            Err(ErrorCode::Forbidden)
        );
        assert_eq!(
            PathIdAllocator::validate_initiator(peer(2), peer(1), PathId(2)),
            Ok(())
        );

        let cur = EpochPair {
            local: 2,
            remote: 3,
        };
        assert_eq!(
            cur.compare_incoming(EpochPair {
                local: 2,
                remote: 3
            }),
            EpochCheck::Match
        );
        assert_eq!(
            cur.compare_incoming(EpochPair {
                local: 1,
                remote: 9
            }),
            EpochCheck::Stale
        );
        assert_eq!(
            cur.compare_incoming(EpochPair {
                local: 9,
                remote: 2
            }),
            EpochCheck::Stale
        );
        assert_eq!(
            cur.compare_incoming(EpochPair {
                local: 2,
                remote: 4
            }),
            EpochCheck::Advanced
        );

        assert_eq!(retry_backoff(0, 0), Some(Duration::from_millis(100)));
        assert_eq!(retry_backoff(0, 99), Some(Duration::from_millis(125)));
        assert_eq!(retry_backoff(1, 10), Some(Duration::from_millis(210)));
        assert_eq!(retry_backoff(2, 0), None);
    }

    #[test]
    fn pool_admission_preserves_32_switch_slots_and_crossed_dial_requires_dual_confirm() {
        let mut pool = PeerPoolAdmission::default();
        let mut steady = Vec::new();
        for i in 0..240u16 {
            let p = PeerId([
                (i >> 8) as u8,
                (i & 0xff) as u8,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                1,
            ]);
            steady.push(pool.acquire_slot(p, SlotKind::Steady).unwrap());
            steady.push(pool.acquire_slot(p, SlotKind::Steady).unwrap());
        }
        assert_eq!(pool.steady_total(), 480);
        // 481st steady denied, yet reserved switch slot succeeds for an active peer!
        let p0 = steady[0].peer_id;
        assert_eq!(
            pool.acquire_slot(p0, SlotKind::Steady),
            Err(ErrorCode::Busy)
        );
        let sw = pool.acquire_slot(p0, SlotKind::Switch).unwrap();
        assert_eq!(pool.switch_total(), 1);
        assert!(pool.release_slot(sw));
        for perm in steady {
            assert!(pool.release_slot(perm));
        }
        assert_eq!(pool.active_peers(), 0);

        // Crossed-dial arbitration requires matching intersection + both confirms.
        let k1 = CandidateKey {
            initiator: peer(1),
            path_id: PathId(1),
        };
        let k2 = CandidateKey {
            initiator: peer(2),
            path_id: PathId(2),
        };
        let k3 = CandidateKey {
            initiator: peer(1),
            path_id: PathId(3),
        };
        let mut round = DialRound::new(1, PathPurpose::Primary, vec![k3, k1]).unwrap();
        assert_eq!(
            round.apply_remote_candidates(1, PathPurpose::Primary, vec![k1, k2]),
            Ok(&RoundState::AwaitingConfirm {
                winner: k1,
                local_confirmed: false,
                remote_confirmed: false,
            })
        );
        // Conflicting repeat rejected; identical repeat idempotent.
        assert_eq!(
            round.apply_remote_candidates(1, PathPurpose::Primary, vec![k2]),
            Err(ErrorCode::Replay)
        );
        assert!(
            round
                .apply_remote_candidates(1, PathPurpose::Primary, vec![k1, k2])
                .is_ok()
        );
        // Local confirm alone does NOT commit.
        let _ = round.mark_local_confirmed().unwrap();
        assert!(matches!(round.state(), RoundState::AwaitingConfirm { .. }));
        // Wrong winner rejected.
        assert_eq!(
            round.apply_remote_confirm(1, PathPurpose::Primary, k2),
            Err(ErrorCode::Replay)
        );
        assert_eq!(
            round.apply_remote_confirm(1, PathPurpose::Primary, k1),
            Ok(&RoundState::Committed { winner: k1 })
        );
    }

    #[test]
    fn hot_failover_preserves_sequence_window_and_revocation_clears_immediately() {
        let t0 = Instant::now();
        let epochs = EpochPair {
            local: 1,
            remote: 1,
        };
        let mut sess = LogicalSessionState::new(1, epochs);
        let p1 = sess
            .register_path(PathId(1), PathPurpose::Primary, epochs, 1140, 1140)
            .unwrap();
        let p2 = sess
            .register_path(PathId(3), PathPurpose::Standby, epochs, 1140, 1140)
            .unwrap();
        assert_eq!(
            sess.register_path(
                PathId(5),
                PathPurpose::Standby,
                EpochPair {
                    local: 0,
                    remote: 1
                },
                1140,
                1140
            ),
            Err(ErrorCode::Rollback)
        );
        sess.mark_ready(p1, t0).unwrap();
        sess.mark_ready(p2, t0).unwrap();
        assert_eq!(sess.accept_logical_packet(FlowId(10), 42), Ok(true));

        // Qualify standby with two timely probe acks.
        {
            let sb = sess.path_mut(p2).unwrap();
            let (id1, _) = sb.probe.on_send_probe(t0).unwrap();
            sb.probe.on_ack(id1, t0 + Duration::from_millis(20));
            let (id2, _) = sb
                .probe
                .on_send_probe(t0 + Duration::from_millis(50))
                .unwrap();
            sb.probe.on_ack(id2, t0 + Duration::from_millis(70));
        }

        // Hard-down primary triggers immediate hot switch without touching sequence window.
        assert_eq!(
            sess.force_path_down(
                p1,
                ErrorCode::NotFound,
                t0 + Duration::from_millis(80),
                true,
                true
            ),
            FailoverAction::HotSwitched {
                old_instance: p1,
                new_instance: p2,
            }
        );
        assert_eq!(sess.active_primary(), Some(p2));
        // Duplicate seq 42 across physical path switch MUST still be rejected.
        assert_eq!(sess.accept_logical_packet(FlowId(10), 42), Ok(false));
        assert_eq!(sess.accept_logical_packet(FlowId(10), 43), Ok(true));

        // Revocation closes immediately with zero drain wait and latches terminal rejection.
        assert_eq!(
            sess.revoke(ErrorCode::Forbidden),
            FailoverAction::RevokedAll
        );
        assert!(sess.is_revoked());
        assert_eq!(sess.active_primary(), None);
        assert_eq!(
            sess.path(p2).unwrap().lifecycle,
            PathLifecycle::Closed(ErrorCode::Forbidden)
        );
        assert_eq!(
            sess.accept_logical_packet(FlowId(10), 42),
            Err(ErrorCode::Forbidden)
        );
        assert_eq!(
            sess.register_path(PathId(5), PathPurpose::Primary, epochs, 1140, 1140),
            Err(ErrorCode::Forbidden)
        );
        assert_eq!(sess.mark_ready(p2, t0), Err(ErrorCode::Forbidden));
        assert_eq!(
            sess.advance_epochs(
                EpochPair {
                    local: 2,
                    remote: 1
                },
                t0,
                true
            ),
            Err(ErrorCode::Forbidden)
        );
        assert!(!sess.try_soft_switch(p2, t0 + Duration::from_secs(20)));
        assert_eq!(
            sess.evaluate_failover(t0, true, false, false),
            FailoverAction::RevokedAll
        );
        assert_eq!(
            sess.force_path_down(p2, ErrorCode::NotFound, t0, true, false),
            FailoverAction::RevokedAll
        );
    }

    #[test]
    fn admission_promote_and_foreign_permit_rejection() {
        let mut pool_a = PeerPoolAdmission::new();
        let mut pool_b = PeerPoolAdmission::new();
        let p = peer(7);
        let sw = pool_a.acquire_slot(p, SlotKind::Switch).unwrap();
        assert_eq!(pool_a.switch_total(), 1);
        assert_eq!(pool_a.steady_total(), 0);
        let promoted = pool_a.promote_switch_to_steady(sw).unwrap();
        assert_eq!(pool_a.switch_total(), 0);
        assert_eq!(pool_a.steady_total(), 1);
        // Foreign pool must reject both slot and handshake permits.
        let hs = pool_a.acquire_handshake(p).unwrap();
        assert!(!pool_b.release_slot(promoted));
        assert!(!pool_b.release_handshake(hs));
        assert_eq!(pool_a.steady_total(), 1);
        assert_eq!(pool_a.handshakes(), 1);
        // Re-acquiring and promoting rejects already-steady permits.
        let s1 = pool_a.acquire_slot(p, SlotKind::Steady).unwrap();
        let (_, err) = pool_a.promote_switch_to_steady(s1).unwrap_err();
        assert_eq!(err, ErrorCode::InvalidFrame);
    }

    #[test]
    fn interleaved_epoch_reconcile_and_no_cross_epoch_standby_promotion() {
        let t0 = Instant::now();
        let e11 = EpochPair {
            local: 1,
            remote: 1,
        };
        let e21 = EpochPair {
            local: 2,
            remote: 1,
        };
        let e12 = EpochPair {
            local: 1,
            remote: 2,
        };
        assert_eq!(e21.compare_incoming(e12), EpochCheck::Stale);
        assert_eq!(e12.compare_incoming(e21), EpochCheck::Stale);
        let e22 = e21.reconcile(e12);
        assert_eq!(
            e22,
            EpochPair {
                local: 2,
                remote: 2
            }
        );

        let mut sess = LogicalSessionState::new(1, e11);
        let p1 = sess
            .register_path(PathId(1), PathPurpose::Primary, e11, 1140, 1140)
            .unwrap();
        let p2 = sess
            .register_path(PathId(3), PathPurpose::Standby, e11, 1140, 1140)
            .unwrap();
        sess.mark_ready(p1, t0).unwrap();
        sess.mark_ready(p2, t0).unwrap();
        assert_eq!(
            sess.advance_epochs(
                EpochPair {
                    local: 0,
                    remote: 1
                },
                t0,
                true
            ),
            Err(ErrorCode::Rollback)
        );
        // Advancing epochs must close old-epoch standby rather than promoting it.
        assert_eq!(
            sess.advance_epochs(e22, t0 + Duration::from_millis(10), true),
            Ok(FailoverAction::ColdRecoveryStarted {
                since: t0 + Duration::from_millis(10),
            })
        );
        assert_eq!(sess.active_primary(), None);
        assert_eq!(sess.active_standby(), None);
        assert_eq!(
            sess.path(p1).unwrap().lifecycle,
            PathLifecycle::Closed(ErrorCode::Expired)
        );
        assert_eq!(
            sess.path(p2).unwrap().lifecycle,
            PathLifecycle::Closed(ErrorCode::Expired)
        );
    }

    #[test]
    fn flow_window_cap_closed_floor_and_drain_bounds() {
        let t0 = Instant::now();
        let epochs = EpochPair {
            local: 1,
            remote: 1,
        };
        let mut sess = LogicalSessionState::new(1, epochs);
        for f in 1..=MAX_FLOW_WINDOWS_PER_PEER as u32 {
            assert_eq!(sess.accept_logical_packet(FlowId(f), 1), Ok(true));
        }
        assert_eq!(
            sess.accept_logical_packet(FlowId(MAX_FLOW_WINDOWS_PER_PEER as u32 + 1), 1),
            Err(ErrorCode::Busy)
        );
        // Closing flows 1 and 2 advances contiguous floor to 2 and frees slots without evicting flow 3.
        sess.close_flow(FlowId(2)).unwrap();
        assert_eq!(sess.closed_flow_floor, None);
        sess.close_flow(FlowId(1)).unwrap();
        assert_eq!(sess.closed_flow_floor, Some(2));
        assert!(sess.closed_flows.is_empty());
        assert_eq!(sess.accept_logical_packet(FlowId(1), 99), Ok(false));
        assert_eq!(sess.accept_logical_packet(FlowId(2), 99), Ok(false));
        assert_eq!(sess.accept_logical_packet(FlowId(3), 1), Ok(false));
        assert_eq!(
            sess.accept_logical_packet(FlowId(MAX_FLOW_WINDOWS_PER_PEER as u32 + 1), 1),
            Ok(true)
        );

        // Drain boundaries: 3s idle, 10s with progress, 120s with live split.
        let mut p = PathEntry::new(1, PathId(1), PathPurpose::Primary, epochs, 1140, 1140);
        p.lifecycle = PathLifecycle::Draining {
            started_at: t0,
            last_progress_at: t0,
            has_live_split: false,
        };
        assert!(!p.drain_expired(t0 + Duration::from_millis(2999)));
        assert!(p.drain_expired(t0 + Duration::from_secs(3)));
        p.record_drain_progress(t0 + Duration::from_secs(2), false);
        assert!(!p.drain_expired(t0 + Duration::from_secs(4)));
        assert!(p.drain_expired(t0 + Duration::from_secs(10)));
        p.record_drain_progress(t0 + Duration::from_secs(5), true);
        assert!(!p.drain_expired(t0 + Duration::from_secs(119)));
        assert!(p.drain_expired(t0 + Duration::from_secs(120)));
    }

    #[test]
    fn soft_switch_evaluator_and_non_resetting_dial_budget() {
        let mut eval = SoftSwitchEvaluator::default();
        // (a) Steady better candidate warms up 5 windows then switches on 3 consecutive wins.
        for i in 0..5u32 {
            let cur = WindowMetric::Realtime {
                miss_ppm: 5000 + (i % 2) * 100,
                p99_us: 12_000 + u64::from(i % 2) * 500,
            };
            let cand = WindowMetric::Realtime {
                miss_ppm: 4000,
                p99_us: 12_000,
            };
            assert!(!eval.record_pair(2, Some(cur), Some(cand)));
        }
        for (expected_trigger, expected_streak) in [(false, 1), (false, 2), (true, 3)] {
            let trigger = eval.record_pair(
                2,
                Some(WindowMetric::Realtime {
                    miss_ppm: 5000,
                    p99_us: 12_000,
                }),
                Some(WindowMetric::Realtime {
                    miss_ppm: 4000,
                    p99_us: 12_000,
                }),
            );
            assert_eq!(trigger, expected_trigger);
            assert_eq!(eval.streak(), expected_streak);
        }

        // (b) In-bound primary falls through to secondary p99_us; None resets streak.
        eval.reset();
        for i in 0..5u32 {
            let cur = WindowMetric::Realtime {
                miss_ppm: 5000 + (i % 2) * 100,
                p99_us: 12_000 + u64::from(i % 2) * 500,
            };
            let cand = WindowMetric::Realtime {
                miss_ppm: 5000,
                p99_us: 12_000,
            };
            assert!(!eval.record_pair(2, Some(cur), Some(cand)));
        }
        assert!(!eval.record_pair(
            2,
            Some(WindowMetric::Realtime {
                miss_ppm: 5050,
                p99_us: 12_200,
            }),
            Some(WindowMetric::Realtime {
                miss_ppm: 5000,
                p99_us: 12_000,
            }),
        ));
        assert_eq!(eval.streak(), 0);
        assert!(!eval.record_pair(
            2,
            Some(WindowMetric::Realtime {
                miss_ppm: 5050,
                p99_us: 13_000,
            }),
            Some(WindowMetric::Realtime {
                miss_ppm: 5000,
                p99_us: 12_000,
            }),
        ));
        assert_eq!(eval.streak(), 1);
        assert!(!eval.record_pair(2, None, None));
        assert_eq!(eval.streak(), 0);

        // (c) Sudden step jump wins window 1, then raises volatility bound and dampens window 2.
        eval.reset();
        for i in 0..5u32 {
            let cur = WindowMetric::Realtime {
                miss_ppm: 5000 + (i % 2) * 100,
                p99_us: 12_000,
            };
            let cand = WindowMetric::Realtime {
                miss_ppm: 5000,
                p99_us: 12_000,
            };
            assert!(!eval.record_pair(2, Some(cur), Some(cand)));
        }
        assert!(!eval.record_pair(
            2,
            Some(WindowMetric::Realtime {
                miss_ppm: 5000,
                p99_us: 12_000,
            }),
            Some(WindowMetric::Realtime {
                miss_ppm: 4000,
                p99_us: 12_000,
            }),
        ));
        assert_eq!(eval.streak(), 1);
        assert!(!eval.record_pair(
            2,
            Some(WindowMetric::Realtime {
                miss_ppm: 5000,
                p99_us: 12_000,
            }),
            Some(WindowMetric::Realtime {
                miss_ppm: 4000,
                p99_us: 12_000,
            }),
        ));
        assert_eq!(eval.streak(), 0);

        // (d) Bulk mode: goodput_bps tie within bound falls through to headroom_bps.
        eval.reset();
        for i in 0..5u64 {
            let cur = WindowMetric::Bulk {
                goodput_bps: 1_000 + (i % 2) * 100,
                headroom_bps: 200 + (i % 2) * 10,
            };
            let cand = WindowMetric::Bulk {
                goodput_bps: 1_000,
                headroom_bps: 300,
            };
            assert!(!eval.record_pair(3, Some(cur), Some(cand)));
        }
        for (expected_trigger, expected_streak) in [(false, 1), (false, 2), (true, 3)] {
            let trigger = eval.record_pair(
                3,
                Some(WindowMetric::Bulk {
                    goodput_bps: 1_050,
                    headroom_bps: 200,
                }),
                Some(WindowMetric::Bulk {
                    goodput_bps: 1_000,
                    headroom_bps: 300,
                }),
            );
            assert_eq!(trigger, expected_trigger);
            assert_eq!(eval.streak(), expected_streak);
        }

        // DialBudget caps at min(caller, 5s) and shrinks per attempt without resetting.
        let t0 = Instant::now();
        let b = DialBudget::new(t0, Duration::from_secs(10));
        assert_eq!(b.attempt_timeout(t0), Some(Duration::from_secs(2)));
        assert_eq!(
            b.attempt_timeout(t0 + Duration::from_millis(4500)),
            Some(Duration::from_millis(500))
        );
        assert_eq!(b.attempt_timeout(t0 + Duration::from_secs(5)), None);
        let short = DialBudget::new(t0, Duration::from_millis(750));
        assert_eq!(short.attempt_timeout(t0), Some(Duration::from_millis(750)));
    }

    #[test]
    fn close_flow_compacts_at_max_closed_flow_records() {
        let mut sess = LogicalSessionState::new(
            1,
            EpochPair {
                local: 1,
                remote: 1,
            },
        );
        for f in 2..=(MAX_CLOSED_FLOW_RECORDS as u32 + 1) {
            sess.close_flow(FlowId(f)).unwrap();
        }
        assert_eq!(sess.closed_flows.len(), MAX_CLOSED_FLOW_RECORDS);
        assert_eq!(sess.closed_flow_floor, None);
        // Out-of-order flow above cap still returns Busy.
        assert_eq!(
            sess.close_flow(FlowId(MAX_CLOSED_FLOW_RECORDS as u32 + 2)),
            Err(ErrorCode::Busy)
        );
        // Closing contiguous flow 1 MUST succeed and compact all 513 flows into floor.
        sess.close_flow(FlowId(1)).unwrap();
        assert_eq!(
            sess.closed_flow_floor,
            Some(MAX_CLOSED_FLOW_RECORDS as u32 + 1)
        );
        assert!(sess.closed_flows.is_empty());
    }

    #[tokio::test]
    async fn read_control_record_rejects_bad_lengths_and_tr_overlay_scope() {
        use ara_proto::mux::MAX_CONTROL_RECORD_LEN;
        use tokio::io::AsyncWriteExt as _;

        for (prefix, payload, allow_tr, expected) in [
            (0u32, Vec::new(), false, ErrorCode::InvalidLength),
            (
                (MAX_CONTROL_RECORD_LEN + 1) as u32,
                Vec::new(),
                false,
                ErrorCode::InvalidLength,
            ),
            (4u32, vec![0x01, 0x10], false, ErrorCode::InvalidLength),
            (
                21u32,
                vec![
                    0x06, 0x10, 0x01, 0x00, 0x04, 0x00, 0x00, 0x00, 0x05, 0x00, 0x00, 0x00, 0x00,
                    0x00, 0x00, 0x00, 0x01, 0xde, 0xad, 0xbe, 0xef,
                ],
                false,
                ErrorCode::InvalidFrame,
            ),
        ] {
            let (mut writer, mut reader) = tokio::io::duplex(64);
            writer.write_all(&prefix.to_be_bytes()).await.unwrap();
            writer.write_all(&payload).await.unwrap();
            writer.shutdown().await.unwrap();
            assert_eq!(
                read_control_record(&mut reader, allow_tr).await,
                Err(expected)
            );
        }
    }
}

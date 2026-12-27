use ara_identity::{ReplayWindow, sign_relay};
use ara_proto::{ErrorCode, PeerId, RelayHeader};
use ara_relay::{
    MAX_FRAME,
    allocation::{
        ALLOCATION_TTL, ROUTE_TTL, RelayEngine, RelayEngineConfig, RouteInstall, RouteKeyRotation,
    },
    egress::{
        DEFAULT_BATCH_MAX_ATTEMPTS, DEFAULT_DEST_QUEUE_BYTES, DEFAULT_DEST_QUEUE_PACKETS,
        DEFAULT_GLOBAL_PENDING_BYTES, EgressScheduler,
    },
};
use bytes::Bytes;
use std::{
    io,
    net::SocketAddr,
    num::NonZeroU32,
    time::{Duration, Instant},
};

fn build_frame(key: &[u8; 32], handle: u64, counter: u32, payload: &[u8]) -> Vec<u8> {
    let header = sign_relay(key, handle, counter, payload).encode();
    let mut out = Vec::with_capacity(header.len() + payload.len());
    out.extend_from_slice(&header);
    out.extend_from_slice(payload);
    out
}

#[test]
fn unverified_addresses_never_forward_and_valid_allocations_enforce_ttls_and_replay() {
    let t0 = Instant::now();
    let mut engine = RelayEngine::new([0x5a; 32], RelayEngineConfig::default(), t0).unwrap();
    let peer_a = PeerId([0x11; 32]);
    let peer_b = PeerId([0x22; 32]);
    let addr_a = SocketAddr::from(([198, 51, 100, 1], 40001));
    let addr_b = SocketAddr::from(([198, 51, 100, 2], 40002));
    let spoofed = SocketAddr::from(([198, 51, 100, 9], 40009));

    // Unverified allocation IDs cannot install a route -> zero forwarding.
    assert_eq!(
        engine.install_route(
            RouteInstall {
                source_allocation: 999,
                dest_allocation: 1000,
                incoming_handle: 10,
                incoming_key: [1; 32],
                outgoing_handle: 20,
                outgoing_key: [2; 32],
                bytes_per_second: NonZeroU32::new(1_000_000).unwrap(),
            },
            t0
        ),
        Err(ErrorCode::Unauthenticated)
    );
    let mut orphan = build_frame(&[1; 32], 10, 0, b"hello");
    assert_eq!(
        engine.forward(addr_a, &mut orphan, t0),
        Err(ErrorCode::NotFound)
    );

    // Challenge/response verifies ownership; forged token or mismatched addr/peer fails closed.
    let mut ch_a = engine.issue_challenge(peer_a, addr_a, t0).unwrap();
    assert_eq!(engine.allocation_count(), 0);
    assert_eq!(
        engine.confirm_allocation(peer_a, spoofed, &ch_a, t0),
        Err(ErrorCode::Unauthenticated)
    );
    assert_eq!(
        engine.confirm_allocation(peer_b, addr_a, &ch_a, t0),
        Err(ErrorCode::Unauthenticated)
    );
    ch_a.token[0] ^= 0xff;
    assert_eq!(
        engine.confirm_allocation(peer_a, addr_a, &ch_a, t0),
        Err(ErrorCode::Unauthenticated)
    );
    ch_a.token[0] ^= 0xff;
    assert_eq!(
        engine.confirm_allocation(peer_a, addr_a, &ch_a, ch_a.expires_at),
        Err(ErrorCode::Expired)
    );
    let alloc_a = engine
        .confirm_allocation(peer_a, addr_a, &ch_a, t0)
        .unwrap();
    let ch_b = engine.issue_challenge(peer_b, addr_b, t0).unwrap();
    let alloc_b = engine
        .confirm_allocation(peer_b, addr_b, &ch_b, t0)
        .unwrap();
    assert_eq!(alloc_a.expires_at, t0 + ALLOCATION_TTL);

    let route = engine
        .install_route(
            RouteInstall {
                source_allocation: alloc_a.allocation_id,
                dest_allocation: alloc_b.allocation_id,
                incoming_handle: 10,
                incoming_key: [1; 32],
                outgoing_handle: 20,
                outgoing_key: [2; 32],
                bytes_per_second: NonZeroU32::new(1_000_000).unwrap(),
            },
            t0,
        )
        .unwrap();
    assert_eq!(route.expires_at, t0 + ROUTE_TTL);

    // Spoofed source is rejected; valid frame is re-signed with outgoing key & handle.
    let mut pkt = build_frame(&[1; 32], 10, 0, b"payload-0");
    assert_eq!(
        engine.forward(spoofed, &mut pkt, t0),
        Err(ErrorCode::Forbidden)
    );
    let dst = engine.forward(addr_a, &mut pkt, t0).unwrap();
    assert_eq!(dst, addr_b);
    let mut rx_win = ReplayWindow::new(20, [2; 32]);
    let out_hdr = RelayHeader::decode(&pkt[..RelayHeader::LEN]).unwrap();
    assert_eq!(out_hdr.route_handle, 20);
    assert_eq!(out_hdr.counter, 0);
    rx_win.verify(&out_hdr, &pkt[RelayHeader::LEN..]).unwrap();

    // Replay of counter 0 is rejected.
    let mut replay = build_frame(&[1; 32], 10, 0, b"payload-0");
    assert_eq!(
        engine.forward(addr_a, &mut replay, t0),
        Err(ErrorCode::Replay)
    );

    // Route expires at 60 s unless renewed, and renewal cannot exceed 120 s allocation TTL.
    let t_renew = t0 + Duration::from_secs(50);
    let extended = engine.renew_route(10, t_renew).unwrap();
    assert_eq!(extended, t_renew + ROUTE_TTL);
    let t_after_alloc = t0 + ALLOCATION_TTL;
    let mut late = build_frame(&[1; 32], 10, 1, b"late");
    assert_eq!(
        engine.forward(addr_a, &mut late, t_after_alloc),
        Err(ErrorCode::Expired)
    );
    let swept = engine.sweep_expired(t_after_alloc);
    assert_eq!(swept.expired_allocations, 2);
    assert_eq!(swept.expired_routes, 1);
    assert_eq!(engine.allocation_count(), 0);
    assert_eq!(engine.route_count(), 0);
}

#[test]
fn governor_rate_limits_control_burst_per_ip_without_blocking_other_ips() {
    let t0 = Instant::now();
    let cfg = RelayEngineConfig {
        control_ops_per_sec: NonZeroU32::new(2).unwrap(),
        ..RelayEngineConfig::default()
    };
    let mut engine = RelayEngine::new([0x33; 32], cfg, t0).unwrap();
    let noisy = SocketAddr::from(([203, 0, 113, 10], 5000));
    let healthy = SocketAddr::from(([203, 0, 113, 11], 5000));
    let peer = PeerId([0x44; 32]);

    assert!(engine.issue_challenge(peer, noisy, t0).is_ok());
    assert!(engine.issue_challenge(peer, noisy, t0).is_ok());
    assert_eq!(
        engine.issue_challenge(peer, noisy, t0),
        Err(ErrorCode::Busy)
    );
    // Healthy IP has its own independent governor bucket.
    assert!(engine.issue_challenge(peer, healthy, t0).is_ok());
}

#[test]
fn egress_enforces_hard_global_budget_and_isolates_slow_destinations() {
    let max_global = 4 * MAX_FRAME;
    let max_dest = 2 * MAX_FRAME;
    let mut sched = EgressScheduler::new(max_global, max_dest).unwrap();
    let slow = SocketAddr::from(([198, 51, 100, 10], 6000));
    let fast_a = SocketAddr::from(([198, 51, 100, 11], 6001));
    let fast_b = SocketAddr::from(([198, 51, 100, 12], 6002));
    let frame = Bytes::from(vec![0xab; MAX_FRAME]);

    // Per-destination cap stops the slow target at 2 frames, leaving budget for healthy targets.
    assert!(sched.enqueue(slow, frame.clone()).is_ok());
    assert!(sched.enqueue(slow, frame.clone()).is_ok());
    assert_eq!(sched.enqueue(slow, frame.clone()), Err(ErrorCode::Busy));

    assert!(sched.enqueue(fast_a, frame.clone()).is_ok());
    assert!(sched.enqueue(fast_b, frame.clone()).is_ok());
    // Global cap (4 * MAX_FRAME) is now full.
    assert_eq!(sched.enqueue(fast_a, frame.clone()), Err(ErrorCode::Busy));
    assert_eq!(sched.counters().pending_bytes, max_global);
    assert_eq!(sched.counters().dropped_dest_budget, 1);
    assert_eq!(sched.counters().dropped_global_budget, 1);

    // Slow destination returns WouldBlock; both healthy destinations still drain completely.
    let mut delivered = Vec::new();
    let stats = sched.flush_batch(8, |dst, pkt| {
        if dst == slow {
            Err(io::Error::from(io::ErrorKind::WouldBlock))
        } else {
            delivered.push((dst, pkt.len()));
            Ok(())
        }
    });
    assert_eq!(stats.sent_packets, 2);
    assert_eq!(stats.sent_bytes, 2 * MAX_FRAME);
    assert_eq!(stats.would_block, 1);
    assert_eq!(delivered, vec![(fast_a, MAX_FRAME), (fast_b, MAX_FRAME)]);
    // Slow destination's 2 frames remain queued intact.
    assert_eq!(sched.counters().pending_packets, 2);
    assert_eq!(sched.counters().pending_bytes, 2 * MAX_FRAME);
}

#[test]
fn egress_enforces_32_packet_cap_64_kib_cap_and_20ms_expiry() {
    assert_eq!(DEFAULT_GLOBAL_PENDING_BYTES, 256 * 1024 * 1024);
    assert_eq!(DEFAULT_DEST_QUEUE_BYTES, 64 * 1024);
    assert_eq!(DEFAULT_DEST_QUEUE_PACKETS, 32);
    assert_eq!(DEFAULT_BATCH_MAX_ATTEMPTS, 64);

    let t0 = Instant::now();
    let dst_pkt = SocketAddr::from(([198, 51, 100, 20], 7000));
    let mut sched = EgressScheduler::with_default_budgets();
    let small = Bytes::from(vec![0x11; 64]);
    for _ in 0..32 {
        assert!(sched.enqueue_at(dst_pkt, small.clone(), t0).is_ok());
    }
    assert_eq!(
        sched.enqueue_at(dst_pkt, small.clone(), t0),
        Err(ErrorCode::Busy)
    );
    assert_eq!(sched.counters().pending_packets, 32);
    assert_eq!(sched.counters().peak_pending_packets, 32);
    assert_eq!(sched.counters().dropped_dest_packets, 1);

    // Byte cap (64 KiB) triggers before a higher packet limit.
    let dst_byte = SocketAddr::from(([198, 51, 100, 21], 7001));
    let mut byte_sched =
        EgressScheduler::with_limits(256 * 1024, 64 * 1024, 128, Duration::from_millis(20))
            .unwrap();
    let large = Bytes::from(vec![0x22; MAX_FRAME]); // 1472 B => 44 fit (64,768 B)
    for _ in 0..44 {
        assert!(byte_sched.enqueue_at(dst_byte, large.clone(), t0).is_ok());
    }
    assert_eq!(
        byte_sched.enqueue_at(dst_byte, large, t0),
        Err(ErrorCode::Busy)
    );
    assert_eq!(byte_sched.counters().dropped_dest_budget, 1);

    // Exact 20 ms age is still eligible; > 20 ms expires without invoking send.
    let s_live = sched.flush_batch_at(
        4,
        Duration::from_millis(50),
        t0 + Duration::from_millis(20),
        |_, _, _| Ok(()),
    );
    assert_eq!(s_live.sent_packets, 4);
    assert_eq!(s_live.expired_packets, 0);

    let mut called = 0usize;
    let s_exp = sched.flush_batch_at(
        64,
        Duration::from_millis(50),
        t0 + Duration::from_millis(21),
        |_, _, _| {
            called += 1;
            Ok(())
        },
    );
    assert_eq!(called, 0);
    assert_eq!(s_exp.expired_packets, 28);
    assert_eq!(s_exp.attempts, 28);
    assert_eq!(sched.counters().pending_packets, 0);
    assert_eq!(sched.counters().pending_bytes, 0);
    assert_eq!(sched.counters().dropped_expired, 28);
}

#[test]
fn egress_batch_caps_attempts_and_recovers_after_throttle_lift() {
    let t0 = Instant::now();
    let mut sched = EgressScheduler::with_default_budgets();
    let slow = SocketAddr::from(([198, 51, 100, 30], 8000));
    let broken = SocketAddr::from(([198, 51, 100, 31], 8001));
    let healthy = SocketAddr::from(([198, 51, 100, 32], 8002));
    let frame = Bytes::from(vec![0x33; 128]);

    for _ in 0..10 {
        sched.enqueue_at(slow, frame.clone(), t0).unwrap();
        sched.enqueue_at(broken, frame.clone(), t0).unwrap();
        sched.enqueue_at(healthy, frame.clone(), t0).unwrap();
    }

    let stats = sched.flush_batch_at(8, Duration::from_millis(50), t0, |target, _, _| {
        if target == slow {
            Err(io::Error::from(io::ErrorKind::WouldBlock))
        } else if target == broken {
            Err(io::Error::other("unreachable"))
        } else {
            Ok(())
        }
    });
    assert_eq!(stats.attempts, 8);
    assert!(stats.would_block >= 1 && stats.send_errors >= 1 && stats.sent_packets >= 1);

    // Slow target remains queued under throttle while healthy drains completely; then lift throttle.
    let mut slow_sent = 0usize;
    let mut healthy_sent = 0usize;
    let drain = sched.flush_batch_at(64, Duration::from_millis(50), t0, |target, _, _| {
        if target == slow {
            Err(io::Error::from(io::ErrorKind::WouldBlock))
        } else if target == healthy {
            healthy_sent += 1;
            Ok(())
        } else {
            Ok(())
        }
    });
    assert!(drain.would_block >= 1);
    assert!(healthy_sent >= 1);
    // Lift throttle: all queued packets for slow target now drain cleanly.
    let recovered = sched.flush_batch_at(64, Duration::from_millis(50), t0, |target, _, _| {
        if target == slow {
            slow_sent += 1;
        }
        Ok(())
    });
    assert_eq!(slow_sent, 10);
    assert_eq!(recovered.sent_packets, 10);
    assert_eq!(sched.counters().pending_packets, 0);
}

#[test]
fn relay_engine_atomic_dual_budget_per_stage_stats_and_revocation() {
    let t0 = Instant::now();
    let cfg = RelayEngineConfig {
        global_bytes_per_sec: NonZeroU32::new(2_000).unwrap(),
        control_ops_per_sec: NonZeroU32::new(16).unwrap(),
        ..RelayEngineConfig::default()
    };
    let mut engine = RelayEngine::new([0x7a; 32], cfg, t0).unwrap();
    let peer_a = PeerId([1; 32]);
    let peer_b = PeerId([2; 32]);
    let addr_a = SocketAddr::from(([198, 51, 100, 1], 40001));
    let addr_b = SocketAddr::from(([198, 51, 100, 2], 40002));
    let ca = engine.issue_challenge(peer_a, addr_a, t0).unwrap();
    // Stateless challenge payload (nonce 8 B + token 16 B = 24 B) cannot amplify >=29 B requests.
    assert!(size_of_val(&ca.nonce) + ca.token.len() <= RelayHeader::LEN + 1);
    let aa = engine.confirm_allocation(peer_a, addr_a, &ca, t0).unwrap();
    let cb = engine.issue_challenge(peer_b, addr_b, t0).unwrap();
    let ab = engine.confirm_allocation(peer_b, addr_b, &cb, t0).unwrap();

    engine
        .install_route(
            RouteInstall {
                source_allocation: aa.allocation_id,
                dest_allocation: ab.allocation_id,
                incoming_handle: 100,
                incoming_key: [1; 32],
                outgoing_handle: 101,
                outgoing_key: [2; 32],
                bytes_per_second: NonZeroU32::new(2_000).unwrap(),
            },
            t0,
        )
        .unwrap();
    engine
        .install_route(
            RouteInstall {
                source_allocation: ab.allocation_id,
                dest_allocation: aa.allocation_id,
                incoming_handle: 200,
                incoming_key: [3; 32],
                outgoing_handle: 201,
                outgoing_key: [4; 32],
                bytes_per_second: NonZeroU32::new(1_600).unwrap(),
            },
            t0,
        )
        .unwrap();

    // Global 2000 B: route 100 takes 1000 B (global=1000). Route 200 fails 1200 B on global
    // and MUST keep its 1600 B route budget untouched.
    let mut f_a = build_frame(&[1; 32], 100, 0, &[0xaa; 972]); // 1000 B
    assert_eq!(engine.forward(addr_a, &mut f_a, t0), Ok(addr_b));
    let mut f_b_fail = build_frame(&[3; 32], 200, 0, &[0xbb; 1172]); // 1200 B
    assert_eq!(
        engine.forward(addr_b, &mut f_b_fail, t0),
        Err(ErrorCode::Busy)
    );
    // After 100 ms, global refills +200 -> 1200. If route 200 had leaked, it would only have 560 B.
    let mut f_b_ok = build_frame(&[3; 32], 200, 1, &[0xcc; 1172]);
    assert_eq!(
        engine.forward(addr_b, &mut f_b_ok, t0 + Duration::from_millis(100)),
        Ok(addr_a)
    );
    let out_hdr = RelayHeader::decode(&f_b_ok[..RelayHeader::LEN]).unwrap();
    assert_eq!(out_hdr.counter, 0);

    // Renewal preserves replay window and outgoing counter.
    let t_ren = t0 + Duration::from_secs(10);
    assert!(
        engine
            .renew_allocation(aa.allocation_id, peer_a, addr_a, t_ren)
            .is_ok()
    );
    assert!(engine.renew_route(100, t_ren).is_ok());
    assert_eq!(
        engine.forward(
            addr_a,
            &mut build_frame(&[1; 32], 100, 0, &[0xaa; 972]),
            t_ren
        ),
        Err(ErrorCode::Replay)
    );
    let mut f_a2 = build_frame(&[1; 32], 100, 1, b"after-renew");
    assert_eq!(engine.forward(addr_a, &mut f_a2, t_ren), Ok(addr_b));
    assert_eq!(
        RelayHeader::decode(&f_a2[..RelayHeader::LEN])
            .unwrap()
            .counter,
        1
    );

    // Per-stage counters isolate every negative class.
    assert_eq!(
        engine.forward(addr_a, &mut [0; 4], t_ren),
        Err(ErrorCode::InvalidLength)
    );
    assert_eq!(
        engine.forward(addr_a, &mut build_frame(&[9; 32], 999, 0, b"x"), t_ren),
        Err(ErrorCode::NotFound)
    );
    assert_eq!(
        engine.forward(addr_b, &mut build_frame(&[1; 32], 100, 2, b"x"), t_ren),
        Err(ErrorCode::Forbidden)
    );
    let mut bad_tag = build_frame(&[1; 32], 100, 2, b"tamper");
    bad_tag[RelayHeader::LEN] ^= 1;
    assert_eq!(
        engine.forward(addr_a, &mut bad_tag, t_ren),
        Err(ErrorCode::Unauthenticated)
    );

    // Revoking an allocation immediately drops dependent routes and stops forwarding.
    assert!(engine.revoke_allocation(aa.allocation_id));
    assert_eq!(engine.route_count(), 0);
    assert_eq!(engine.allocation_count(), 1);
    assert_eq!(
        engine.forward(addr_a, &mut build_frame(&[1; 32], 100, 3, b"gone"), t_ren),
        Err(ErrorCode::NotFound)
    );
    let st = engine.stats();
    assert_eq!(st.forwarded, 3);
    assert_eq!(st.rejected_busy, 1);
    assert_eq!(st.rejected_replay, 1);
    assert_eq!(st.rejected_invalid_len, 1);
    assert_eq!(st.rejected_not_found, 2);
    assert_eq!(st.rejected_forbidden, 1);
    assert_eq!(st.rejected_unauthenticated, 1);
}

#[test]
fn auth_expiry_key_rotation_and_generation_checked_egress() {
    let t0 = Instant::now();
    let mut engine = RelayEngine::new([0x66; 32], RelayEngineConfig::default(), t0).unwrap();
    let peer_a = PeerId([0xa1; 32]);
    let peer_b = PeerId([0xb2; 32]);
    let addr_a = SocketAddr::from(([198, 51, 100, 1], 45001));
    let addr_b = SocketAddr::from(([198, 51, 100, 2], 45002));
    let auth_a = t0 + Duration::from_secs(30);
    let auth_b = t0 + Duration::from_secs(45);

    let ca = engine.issue_challenge(peer_a, addr_a, t0).unwrap();
    let aa = engine
        .confirm_allocation_with_expiry(peer_a, addr_a, &ca, Some(auth_a), t0)
        .unwrap();
    assert_eq!(aa.expires_at, auth_a);
    let gen_a = engine.allocation_generation(aa.allocation_id).unwrap();
    assert!(!engine.revoke_allocation_generation(aa.allocation_id, gen_a + 99));
    assert_eq!(engine.allocation_count(), 1);

    let cb = engine.issue_challenge(peer_b, addr_b, t0).unwrap();
    let ab = engine
        .confirm_allocation_with_expiry(peer_b, addr_b, &cb, Some(auth_b), t0)
        .unwrap();

    // Renewal without a newer auth expiry cannot extend past the prior auth expiry.
    let renewed_a = engine
        .renew_allocation_with_expiry(
            aa.allocation_id,
            peer_a,
            addr_a,
            None,
            t0 + Duration::from_secs(5),
        )
        .unwrap();
    assert_eq!(renewed_a, auth_a);

    let route_auth = t0 + Duration::from_secs(20);
    let r1 = engine
        .install_route_with_expiry(
            RouteInstall {
                source_allocation: aa.allocation_id,
                dest_allocation: ab.allocation_id,
                incoming_handle: 10,
                incoming_key: [1; 32],
                outgoing_handle: 11,
                outgoing_key: [2; 32],
                bytes_per_second: NonZeroU32::new(2_000).unwrap(),
            },
            Some(route_auth),
            t0,
        )
        .unwrap();
    assert_eq!(r1.expires_at, route_auth);
    let gen1 = engine.route_generation(10).unwrap();

    // Forward 1 packet (1000 B); remaining route credit is 1000 B.
    let mut pkt = build_frame(&[1; 32], 10, 0, &[0xaa; 972]);
    let (dst, h, g) = engine.forward_with_meta(addr_a, &mut pkt, t0).unwrap();
    assert_eq!((dst, h, g), (addr_b, 10, gen1));

    // Reject reusing old key during rotation.
    assert_eq!(
        engine.rotate_route_keys(
            RouteKeyRotation {
                old_incoming_handle: 10,
                new_incoming_handle: 20,
                new_incoming_key: [1; 32],
                new_outgoing_handle: 21,
                new_outgoing_key: [4; 32],
            },
            None,
            t0
        ),
        Err(ErrorCode::InvalidFrame)
    );

    // Valid key rotation retires handle 10 immediately, starts counter 0 on handle 21,
    // and carries over the remaining 1000 B budget (anti-reset).
    let r2 = engine
        .rotate_route_keys(
            RouteKeyRotation {
                old_incoming_handle: 10,
                new_incoming_handle: 20,
                new_incoming_key: [3; 32],
                new_outgoing_handle: 21,
                new_outgoing_key: [4; 32],
            },
            None,
            t0,
        )
        .unwrap();
    assert_eq!(r2.expires_at, route_auth);
    let gen2 = engine.route_generation(20).unwrap();
    assert!(gen2 > gen1);
    assert!(!engine.is_route_live(10, gen1, t0));
    assert!(engine.is_route_live(20, gen2, t0));

    let mut old_pkt = build_frame(&[1; 32], 10, 1, b"stale");
    assert_eq!(
        engine.forward(addr_a, &mut old_pkt, t0),
        Err(ErrorCode::NotFound)
    );
    let mut over_budget = build_frame(&[3; 32], 20, 0, &[0xbb; 1172]);
    assert_eq!(
        engine.forward(addr_a, &mut over_budget, t0),
        Err(ErrorCode::Busy)
    );
    let mut rotated_ok = build_frame(&[3; 32], 20, 1, &[0xcc; 972]);
    assert_eq!(engine.forward(addr_a, &mut rotated_ok, t0), Ok(addr_b));
    let out_hdr = RelayHeader::decode(&rotated_ok[..RelayHeader::LEN]).unwrap();
    assert_eq!((out_hdr.route_handle, out_hdr.counter), (21, 0));

    // Stale-generation revoke must NOT delete the rotated route.
    assert!(!engine.revoke_route_generation(20, gen1));
    assert!(engine.is_route_live(20, gen2, t0));

    // Rotate on expired route MUST fail rather than resurrecting it before sweep runs.
    assert_eq!(
        engine.rotate_route_keys(
            RouteKeyRotation {
                old_incoming_handle: 20,
                new_incoming_handle: 30,
                new_incoming_key: [5; 32],
                new_outgoing_handle: 31,
                new_outgoing_key: [6; 32],
            },
            None,
            route_auth
        ),
        Err(ErrorCode::Expired)
    );

    // Egress dequeue re-validates generation and prioritizes revocation over expiry.
    let mut sched = EgressScheduler::with_default_budgets();
    sched
        .enqueue_tagged_at(addr_b, addr_b, (10, gen1), Bytes::from_static(b"old"), t0)
        .unwrap();
    sched
        .enqueue_tagged_at(addr_b, addr_b, (20, gen2), Bytes::from_static(b"new"), t0)
        .unwrap();
    let mut sent = Vec::new();
    let stats = sched.flush_batch_validated(
        8,
        Duration::from_millis(50),
        t0 + Duration::from_millis(25), // past 20 ms expiry: old MUST count as revoked first!
        |(h, g)| engine.is_route_live(h, g, t0),
        |_t, _nh, b| {
            sent.push(b.to_vec());
            Ok(())
        },
    );
    assert_eq!(stats.revoked_packets, 1);
    assert_eq!(stats.expired_packets, 1);
    assert_eq!(stats.sent_packets, 0);
    assert!(sent.is_empty());
    assert_eq!(sched.counters().dropped_revoked, 1);
    assert_eq!(sched.counters().dropped_expired, 1);
}

#[test]
fn same_address_reconfirmation_keeps_route_binding_without_extending_cached_proof() {
    let now = Instant::now();
    let mut engine = RelayEngine::new([7; 32], RelayEngineConfig::default(), now).unwrap();
    let peer = PeerId([9; 32]);
    let addr = SocketAddr::from(([127, 0, 0, 1], 4500));
    let later = now + Duration::from_secs(60);
    let mut allocate = |address, at| {
        let c = engine.issue_challenge(peer, address, at).unwrap();
        engine
            .confirm_allocation(peer, address, &c, at)
            .unwrap()
            .allocation_id
    };
    let old = allocate(addr, now);
    let fresh = allocate(addr, later);
    let other = allocate(SocketAddr::from(([127, 0, 0, 1], 4501)), later);
    assert_eq!(
        engine.refresh_verified_allocation(old, other, peer, later),
        Err(ErrorCode::Forbidden)
    );
    assert_eq!(
        engine.refresh_verified_allocation(old, fresh, PeerId([8; 32]), later),
        Err(ErrorCode::Forbidden)
    );
    assert_eq!(
        engine.refresh_verified_allocation(old, fresh, peer, later),
        Ok(Duration::from_secs(120))
    );
    assert_eq!(
        engine.refresh_verified_allocation(old, fresh, peer, later + Duration::from_secs(15)),
        Ok(Duration::from_secs(105))
    );
}

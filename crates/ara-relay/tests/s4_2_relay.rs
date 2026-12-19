use ara_identity::{ReplayWindow, sign_relay};
use ara_proto::{ErrorCode, PeerId, RelayHeader};
use ara_relay::{
    MAX_FRAME,
    allocation::{ALLOCATION_TTL, ROUTE_TTL, RelayEngine, RelayEngineConfig, RouteInstall},
    egress::EgressScheduler,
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

use ara_identity::{BindContext, DeviceKey, ReplayWindow, SnapshotVerifier, sign_relay};
use ara_proto::{
    ErrorCode, PathId, PeerId, RelayHeader, SessionId,
    control::{Member, NetworkSnapshot},
};
use ara_relay::{
    allocation::{ALLOCATION_TTL, RelayEngine, RelayEngineConfig},
    egress::EgressScheduler,
    region_pair::{
        InboundPeerRouteInstall, OutboundPeerRouteInstall, RegionBridgeConfig, RegionId,
        RegionPeer, StaticRegionBridge,
    },
    tcp_bridge::{
        BRIDGE_TICKET_LEN, BridgeTicket, MAX_BUFFER_BYTES, MAX_WRITE_TIMEOUT, MIN_BUFFER_BYTES,
        MIN_WRITE_TIMEOUT, PairRole, PairedTcpBridgeConfig, PairedTcpBridgeServer, TcpBridgeConfig,
        TcpBridgeServer, TicketKind,
    },
};
use bytes::Bytes;
use rustls::{
    ClientConfig, RootCertStore, ServerConfig, pki_types::ServerName, server::WebPkiClientVerifier,
    version::TLS13,
};
use std::{
    net::SocketAddr,
    num::NonZeroU32,
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::watch,
};
use tokio_rustls::{TlsAcceptor, TlsConnector};

fn build_frame(key: &[u8; 32], handle: u64, counter: u32, payload: &[u8]) -> Vec<u8> {
    let header = sign_relay(key, handle, counter, payload).encode();
    let mut out = Vec::with_capacity(header.len() + payload.len());
    out.extend_from_slice(&header);
    out.extend_from_slice(payload);
    out
}

fn verify_alloc(engine: &mut RelayEngine, peer: PeerId, addr: SocketAddr, now: Instant) -> u64 {
    let ch = engine.issue_challenge(peer, addr, now).unwrap();
    engine
        .confirm_allocation(peer, addr, &ch, now)
        .unwrap()
        .allocation_id
}

#[test]
fn static_region_pair_forwards_r1_to_r2_and_forbids_third_hop_chaining() {
    let t0 = Instant::now();
    let r1_region = RegionId::new("cn-beijing").unwrap();
    let r2_region = RegionId::new("cn-shanghai").unwrap();
    let r3_region = RegionId::new("ap-singapore").unwrap();
    let unknown_region = RegionId::new("eu-frankfurt").unwrap();

    let r1_addr = SocketAddr::from(([198, 51, 100, 1], 51820));
    let r2_addr = SocketAddr::from(([198, 51, 100, 2], 51820));
    let r3_addr = SocketAddr::from(([198, 51, 100, 3], 51820));
    let client_a_addr = SocketAddr::from(([203, 0, 113, 10], 41001));
    let client_b_addr = SocketAddr::from(([203, 0, 113, 20], 42002));

    let mut r1_engine = RelayEngine::new([0x11; 32], RelayEngineConfig::default(), t0).unwrap();
    let mut r2_engine = RelayEngine::new([0x22; 32], RelayEngineConfig::default(), t0).unwrap();
    let alloc_a = verify_alloc(&mut r1_engine, PeerId([0xa1; 32]), client_a_addr, t0);
    let alloc_b = verify_alloc(&mut r2_engine, PeerId([0xb2; 32]), client_b_addr, t0);

    let mut r1_bridge = StaticRegionBridge::new(
        r1_region.clone(),
        vec![RegionPeer {
            region: r2_region.clone(),
            addr: r2_addr,
        }],
        RegionBridgeConfig::default(),
        t0,
    )
    .unwrap();
    // R2 knows both R1 and R3 as static peer relays, so any attempt to chain R1 -> R2 -> R3
    // must be blocked.
    let mut r2_bridge = StaticRegionBridge::new(
        r2_region.clone(),
        vec![
            RegionPeer {
                region: r1_region.clone(),
                addr: r1_addr,
            },
            RegionPeer {
                region: r3_region.clone(),
                addr: r3_addr,
            },
        ],
        RegionBridgeConfig::default(),
        t0,
    )
    .unwrap();

    // Unconfigured region is forbidden.
    assert_eq!(
        r1_bridge.install_outbound(
            &r1_engine,
            OutboundPeerRouteInstall {
                source_allocation: alloc_a,
                dest_region: unknown_region,
                final_destination: None,
                incoming_handle: 100,
                incoming_key: [1; 32],
                outgoing_handle: 200,
                outgoing_key: [2; 32],
                bytes_per_second: NonZeroU32::new(1_000_000).unwrap(),
            },
            t0,
        ),
        Err(ErrorCode::Forbidden)
    );

    // Even if an attacker obtains an allocation on R2 using R1's or R3's address,
    // R2 refuses to install any third-hop relay -> relay leg (zero re-relaying).
    let fake_r1_alloc = verify_alloc(&mut r2_engine, PeerId([0xf1; 32]), r1_addr, t0);
    let fake_r3_alloc = verify_alloc(&mut r2_engine, PeerId([0xf3; 32]), r3_addr, t0);
    assert_eq!(
        r2_bridge.install_outbound(
            &r2_engine,
            OutboundPeerRouteInstall {
                source_allocation: fake_r1_alloc,
                dest_region: r3_region.clone(),
                final_destination: None,
                incoming_handle: 300,
                incoming_key: [3; 32],
                outgoing_handle: 301,
                outgoing_key: [4; 32],
                bytes_per_second: NonZeroU32::new(1_000_000).unwrap(),
            },
            t0,
        ),
        Err(ErrorCode::Forbidden)
    );
    assert_eq!(
        r2_bridge.install_inbound(
            &r2_engine,
            InboundPeerRouteInstall {
                source_region: r1_region.clone(),
                dest_allocation: fake_r3_alloc,
                incoming_handle: 302,
                incoming_key: [5; 32],
                outgoing_handle: 303,
                outgoing_key: [6; 32],
                bytes_per_second: NonZeroU32::new(1_000_000).unwrap(),
            },
            t0,
        ),
        Err(ErrorCode::Forbidden)
    );

    // Install valid single-hop inter-region pair: Client A -> R1 -> R2 -> Client B.
    let key_a_r1 = [0x10; 32];
    let key_r1_r2 = [0x20; 32];
    let key_r2_b = [0x30; 32];
    r1_bridge
        .install_outbound(
            &r1_engine,
            OutboundPeerRouteInstall {
                source_allocation: alloc_a,
                dest_region: r2_region,
                final_destination: Some(client_b_addr),
                incoming_handle: 11,
                incoming_key: key_a_r1,
                outgoing_handle: 22,
                outgoing_key: key_r1_r2,
                bytes_per_second: NonZeroU32::new(1_000_000).unwrap(),
            },
            t0,
        )
        .unwrap();
    r2_bridge
        .install_inbound(
            &r2_engine,
            InboundPeerRouteInstall {
                source_region: r1_region,
                dest_allocation: alloc_b,
                incoming_handle: 22,
                incoming_key: key_r1_r2,
                outgoing_handle: 33,
                outgoing_key: key_r2_b,
                bytes_per_second: NonZeroU32::new(1_000_000).unwrap(),
            },
            t0,
        )
        .unwrap();

    let generation = r1_bridge.route_generation(11);
    let renewal = t0 + std::time::Duration::from_secs(30);
    let cap = renewal + std::time::Duration::from_secs(50);
    assert_eq!(
        r1_bridge.renew_route(&r1_engine, 11, Some(cap), renewal),
        Ok(cap)
    );
    assert_eq!(
        r2_bridge.renew_route(&r2_engine, 22, Some(cap), renewal),
        Ok(cap)
    );
    assert_eq!(r1_bridge.route_generation(11), generation);
    let t0 = renewal + std::time::Duration::from_secs(35);
    // Forward frame A -> R1 -> R2 -> B.
    let mut frame = build_frame(&key_a_r1, 11, 0, b"cross-region-hello");
    let next_hop = r1_bridge
        .forward(&r1_engine, client_a_addr, &mut frame, t0)
        .unwrap();
    assert_eq!(next_hop, r2_addr);

    // Spoofed inter-region sender is rejected on R2.
    assert_eq!(
        r2_bridge.forward(&r2_engine, client_a_addr, &mut frame, t0),
        Err(ErrorCode::Forbidden)
    );

    // Legitimate R1 -> R2 hop succeeds and re-signs for Client B.
    let final_dst = r2_bridge
        .forward(&r2_engine, r1_addr, &mut frame, t0)
        .unwrap();
    assert_eq!(final_dst, client_b_addr);

    let out_hdr = RelayHeader::decode(&frame[..RelayHeader::LEN]).unwrap();
    assert_eq!(out_hdr.route_handle, 33);
    assert_eq!(out_hdr.counter, 0);
    assert_eq!(&frame[RelayHeader::LEN..], b"cross-region-hello");
    ReplayWindow::new(33, key_r2_b)
        .verify(&out_hdr, &frame[RelayHeader::LEN..])
        .unwrap();

    // Replay at R1 is rejected; expiry after allocation TTL sweeps both sides cleanly.
    let mut replay = build_frame(&key_a_r1, 11, 0, b"cross-region-hello");
    assert_eq!(
        r1_bridge.forward(&r1_engine, client_a_addr, &mut replay, t0),
        Err(ErrorCode::Replay)
    );

    let after = t0 + ALLOCATION_TTL;
    r1_engine.sweep_expired(after);
    r2_engine.sweep_expired(after);
    assert_eq!(r1_bridge.sweep_expired(&r1_engine, after), 1);
    assert_eq!(r2_bridge.sweep_expired(&r2_engine, after), 1);
    assert_eq!(r1_bridge.route_count(), 0);
    assert_eq!(r2_bridge.route_count(), 0);
}

#[test]
fn tcp_bridge_config_enforces_buffer_and_timeout_bounds() {
    let upstream = SocketAddr::from(([127, 0, 0, 1], 4443));
    let mut cfg = TcpBridgeConfig::new(upstream);
    assert!(cfg.validate().is_ok());

    cfg.buffer_bytes = MIN_BUFFER_BYTES - 1;
    assert_eq!(cfg.validate(), Err(ErrorCode::InvalidFrame));
    cfg.buffer_bytes = MAX_BUFFER_BYTES + 1;
    assert_eq!(cfg.validate(), Err(ErrorCode::InvalidFrame));
    cfg.buffer_bytes = MIN_BUFFER_BYTES;
    assert!(cfg.validate().is_ok());

    cfg.write_timeout = MIN_WRITE_TIMEOUT - Duration::from_millis(1);
    assert_eq!(cfg.validate(), Err(ErrorCode::InvalidFrame));
    cfg.write_timeout = MAX_WRITE_TIMEOUT + Duration::from_millis(1);
    assert_eq!(cfg.validate(), Err(ErrorCode::InvalidFrame));
    cfg.write_timeout = MAX_WRITE_TIMEOUT;
    assert!(cfg.validate().is_ok());
}

#[tokio::test]
async fn tcp_bridge_forwards_end_to_end_tls13_without_terminating_tls() {
    let authority = DeviceKey::from_seed(&[0x77; 32]);
    let client_key = DeviceKey::from_seed(&[0x11; 32]);
    let server_key = DeviceKey::from_seed(&[0x22; 32]);
    let (client_cert, client_priv) = client_key.tls_identity().unwrap();
    let (server_cert, server_priv) = server_key.tls_identity().unwrap();

    let mut client_roots = RootCertStore::empty();
    client_roots.add(server_cert.clone()).unwrap();
    let mut server_roots = RootCertStore::empty();
    server_roots.add(client_cert.clone()).unwrap();

    #[expect(deprecated, reason = "the workspace pins rustls to ring")]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let tls_client_cfg = Arc::new(
        ClientConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&[&TLS13])
            .unwrap()
            .with_root_certificates(client_roots)
            .with_client_auth_cert(vec![client_cert], client_priv)
            .unwrap(),
    );
    let verifier =
        WebPkiClientVerifier::builder_with_provider(Arc::new(server_roots), provider.clone())
            .build()
            .unwrap();
    let tls_server_cfg = Arc::new(
        ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&TLS13])
            .unwrap()
            .with_client_cert_verifier(verifier)
            .with_single_cert(vec![server_cert], server_priv)
            .unwrap(),
    );

    let snapshot = NetworkSnapshot {
        network_id: Bytes::from_static(&[9; 16]),
        version: 1,
        expires_at_unix_secs: 1000,
        members: vec![
            Member {
                peer_id: Bytes::copy_from_slice(&client_key.peer_id().0),
                virtual_ip: Bytes::from_static(&[10, 0, 0, 1]),
                allow_files: false,
            },
            Member {
                peer_id: Bytes::copy_from_slice(&server_key.peer_id().0),
                virtual_ip: Bytes::from_static(&[10, 0, 0, 2]),
                allow_files: false,
            },
        ],
        subnet_cidr: None,
        denied_pairs: Vec::new(),
    };
    let signed = authority.sign_snapshot(&snapshot).unwrap();
    let mut client_trust = SnapshotVerifier::new(authority.peer_id(), [9; 16], 0).unwrap();
    client_trust.apply(&signed, 10).unwrap();
    let mut server_trust = SnapshotVerifier::new(authority.peer_id(), [9; 16], 0).unwrap();
    server_trust.apply(&signed, 10).unwrap();

    // Upstream end-to-end TLS 1.3 server.
    let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream_listener.local_addr().unwrap();

    // Transparent TCP bridge in the middle (holds zero TLS keys).
    let mut bridge_cfg = TcpBridgeConfig::new(upstream_addr);
    bridge_cfg.buffer_bytes = MIN_BUFFER_BYTES;
    bridge_cfg.write_timeout = MIN_WRITE_TIMEOUT;
    let bridge = TcpBridgeServer::bind("127.0.0.1:0".parse().unwrap(), bridge_cfg)
        .await
        .unwrap();
    let bridge_addr = bridge.local_addr().unwrap();
    let metrics = bridge.metrics();
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let bridge_task = tokio::spawn(async move { bridge.serve(shutdown_rx).await });

    let client_peer_id = client_key.peer_id();
    let server_peer_id = server_key.peer_id();
    let context = BindContext {
        network_id: [9; 16],
        session_id: SessionId([0xaa; 16]),
        path_id: PathId(443),
        generation: 1,
        client: client_peer_id,
        client_epoch: 1,
        server: server_peer_id,
        server_epoch: 1,
    };

    let server_ctx = context;
    let server_task = tokio::spawn(async move {
        let (tcp, _) = upstream_listener.accept().await.unwrap();
        let acceptor = TlsAcceptor::from(tls_server_cfg);
        let mut tls = acceptor.accept(tcp).await.unwrap();
        let binding = server_key.bind(tls.get_ref().1, server_ctx).unwrap();
        let server_msg = binding.message();
        let mut client_conf = [0u8; 16];
        tls.read_exact(&mut client_conf).await.unwrap();
        tls.write_all(&server_msg.confirmation).await.unwrap();
        tls.flush().await.unwrap();
        let received = ara_proto::control::SessionBind {
            context: Bytes::copy_from_slice(&server_ctx.encode()),
            confirmation: Bytes::copy_from_slice(&client_conf),
        };
        let authed = binding.verify(&received, &server_trust, 10).unwrap();
        assert_eq!(authed.peer_id(), client_peer_id);

        let mut msg = [0u8; 20];
        tls.read_exact(&mut msg).await.unwrap();
        tls.write_all(&msg).await.unwrap();
        tls.shutdown().await.unwrap();
    });

    let raw_tcp = TcpStream::connect(bridge_addr).await.unwrap();
    let connector = TlsConnector::from(tls_client_cfg);
    let mut tls = connector
        .connect(ServerName::try_from("peer.ara").unwrap(), raw_tcp)
        .await
        .unwrap();
    let binding = client_key.bind(tls.get_ref().1, context).unwrap();
    let client_msg = binding.message();
    tls.write_all(&client_msg.confirmation).await.unwrap();
    tls.flush().await.unwrap();
    let mut server_conf = [0u8; 16];
    tls.read_exact(&mut server_conf).await.unwrap();
    let received = ara_proto::control::SessionBind {
        context: Bytes::copy_from_slice(&context.encode()),
        confirmation: Bytes::copy_from_slice(&server_conf),
    };
    let authed = binding.verify(&received, &client_trust, 10).unwrap();
    assert_eq!(authed.peer_id(), server_peer_id);

    let payload = b"opaque-tls13-payload";
    tls.write_all(payload).await.unwrap();
    tls.flush().await.unwrap();
    let mut echoed = [0u8; 20];
    tls.read_exact(&mut echoed).await.unwrap();
    assert_eq!(&echoed, payload);
    tls.shutdown().await.unwrap();

    server_task.await.unwrap();
    let _ = shutdown_tx.send(true);
    bridge_task.await.unwrap().unwrap();

    let snap = metrics.snapshot();
    assert_eq!(snap.accepted_total, 1);
    assert_eq!(snap.write_timeouts, 0);
    assert!(snap.bytes_client_to_upstream > payload.len() as u64);
    assert!(snap.bytes_upstream_to_client > payload.len() as u64);
}

#[tokio::test]
async fn tcp_bridge_enforces_write_timeout_and_capacity_limit() {
    let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream_listener.local_addr().unwrap();

    // Upstream accepts one connection and never reads so writes stall and hit the 2 s timeout.
    let stall_server = tokio::spawn(async move {
        let (_stalled_conn, _) = upstream_listener.accept().await.unwrap();
        tokio::time::sleep(Duration::from_secs(6)).await;
    });

    let mut cfg = TcpBridgeConfig::new(upstream_addr);
    cfg.buffer_bytes = MIN_BUFFER_BYTES;
    cfg.write_timeout = MIN_WRITE_TIMEOUT;
    cfg.max_connections = 1;
    cfg.connects_per_sec_per_ip = NonZeroU32::new(16).unwrap();

    let bridge = TcpBridgeServer::bind("127.0.0.1:0".parse().unwrap(), cfg)
        .await
        .unwrap();
    let bridge_addr = bridge.local_addr().unwrap();
    let metrics = bridge.metrics();
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let bridge_task = tokio::spawn(async move { bridge.serve(shutdown_rx).await });

    let mut first = TcpStream::connect(bridge_addr).await.unwrap();
    // Wait briefly until first connection holds the single permit.
    tokio::time::sleep(Duration::from_millis(80)).await;
    // Second concurrent connection must be rejected by capacity bound.
    let mut second = TcpStream::connect(bridge_addr).await.unwrap();
    let mut probe = [0u8; 1];
    let _ = second.read(&mut probe).await;

    // Blast data until the bridge's upstream write stalls and times out (~2 s).
    let chunk = vec![0x55u8; 64 * 1024];
    let start = Instant::now();
    loop {
        if first.write_all(&chunk).await.is_err() {
            break;
        }
        if start.elapsed() > Duration::from_secs(5) {
            panic!("stalled TCP bridge connection did not time out within 5 s");
        }
    }

    // Give bridge task a moment to update atomic counters.
    tokio::time::sleep(Duration::from_millis(100)).await;
    let snap = metrics.snapshot();
    assert_eq!(snap.accepted_total, 1);
    assert!(snap.rejected_capacity >= 1);
    assert!(snap.write_timeouts >= 1);

    let _ = shutdown_tx.send(true);
    bridge_task.await.unwrap().unwrap();
    stall_server.abort();
}

#[test]
fn static_region_pair_r1_r2_real_udp_final_target_and_dual_hop_isolation() {
    use std::net::UdpSocket;

    let bind = || {
        let s = UdpSocket::bind("127.0.0.1:0").unwrap();
        s.set_read_timeout(Some(Duration::from_millis(500)))
            .unwrap();
        s
    };
    let client_a = bind();
    let r1_sock = bind();
    let r2_sock = bind();
    let client_slow = bind();
    let client_fast = bind();
    let a_addr = client_a.local_addr().unwrap();
    let r1_addr = r1_sock.local_addr().unwrap();
    let r2_addr = r2_sock.local_addr().unwrap();
    let slow_addr = client_slow.local_addr().unwrap();
    let fast_addr = client_fast.local_addr().unwrap();

    let t0 = Instant::now();
    let r1_region = RegionId::new("r1-bj").unwrap();
    let r2_region = RegionId::new("r2-sh").unwrap();
    let mut r1_eng = RelayEngine::new(
        [0x11; 32],
        RelayEngineConfig {
            global_bytes_per_sec: NonZeroU32::new(2_000).unwrap(),
            ..RelayEngineConfig::default()
        },
        t0,
    )
    .unwrap();
    let mut r2_eng = RelayEngine::new([0x22; 32], RelayEngineConfig::default(), t0).unwrap();
    let alloc_a = verify_alloc(&mut r1_eng, PeerId([1; 32]), a_addr, t0);
    let alloc_slow = verify_alloc(&mut r2_eng, PeerId([2; 32]), slow_addr, t0);
    let alloc_fast = verify_alloc(&mut r2_eng, PeerId([3; 32]), fast_addr, t0);

    let mut r1_bridge = StaticRegionBridge::new(
        r1_region.clone(),
        vec![RegionPeer {
            region: r2_region.clone(),
            addr: r2_addr,
        }],
        RegionBridgeConfig {
            max_routes: 16,
            global_bytes_per_sec: NonZeroU32::new(2_000).unwrap(),
        },
        t0,
    )
    .unwrap();
    let mut r2_bridge = StaticRegionBridge::new(
        r2_region.clone(),
        vec![RegionPeer {
            region: r1_region,
            addr: r1_addr,
        }],
        RegionBridgeConfig::default(),
        t0,
    )
    .unwrap();

    // Atomic dual-budget check on StaticRegionBridge.
    r1_bridge
        .install_outbound(
            &r1_eng,
            OutboundPeerRouteInstall {
                source_allocation: alloc_a,
                dest_region: r2_region.clone(),
                final_destination: Some(slow_addr),
                incoming_handle: 10,
                incoming_key: [10; 32],
                outgoing_handle: 20,
                outgoing_key: [20; 32],
                bytes_per_second: NonZeroU32::new(2_000).unwrap(),
            },
            t0,
        )
        .unwrap();
    r1_bridge
        .install_outbound(
            &r1_eng,
            OutboundPeerRouteInstall {
                source_allocation: alloc_a,
                dest_region: r2_region,
                final_destination: Some(fast_addr),
                incoming_handle: 11,
                incoming_key: [11; 32],
                outgoing_handle: 21,
                outgoing_key: [21; 32],
                bytes_per_second: NonZeroU32::new(1_600).unwrap(),
            },
            t0,
        )
        .unwrap();
    r2_bridge
        .install_inbound(
            &r2_eng,
            InboundPeerRouteInstall {
                source_region: RegionId::new("r1-bj").unwrap(),
                dest_allocation: alloc_slow,
                incoming_handle: 20,
                incoming_key: [20; 32],
                outgoing_handle: 30,
                outgoing_key: [30; 32],
                bytes_per_second: NonZeroU32::new(10_000_000).unwrap(),
            },
            t0,
        )
        .unwrap();
    r2_bridge
        .install_inbound(
            &r2_eng,
            InboundPeerRouteInstall {
                source_region: RegionId::new("r1-bj").unwrap(),
                dest_allocation: alloc_fast,
                incoming_handle: 21,
                incoming_key: [21; 32],
                outgoing_handle: 31,
                outgoing_key: [31; 32],
                bytes_per_second: NonZeroU32::new(10_000_000).unwrap(),
            },
            t0,
        )
        .unwrap();

    // Global 2000 B: slow takes 1000 B; fast fails 1200 B on global without leaking its 1600 B budget.
    let mut g1 = build_frame(&[10; 32], 10, 0, &[1; 972]);
    assert_eq!(
        r1_bridge.forward_with_target(&r1_eng, a_addr, &mut g1, t0),
        Ok((r2_addr, slow_addr))
    );
    let mut g2 = build_frame(&[11; 32], 11, 0, &[2; 1172]);
    assert_eq!(
        r1_bridge.forward_with_target(&r1_eng, a_addr, &mut g2, t0),
        Err(ErrorCode::Busy)
    );
    let mut g3 = build_frame(&[11; 32], 11, 1, &[3; 1172]);
    assert_eq!(
        r1_bridge.forward_with_target(&r1_eng, a_addr, &mut g3, t0 + Duration::from_millis(100)),
        Ok((r2_addr, fast_addr))
    );

    // Aggregate shared next-hop cap (32 packets across final_slow + final_fast sharing R2).
    let mut r1_sched = EgressScheduler::with_default_budgets();
    let sample = Bytes::from_static(&[0x5a; 64]);
    for i in 0..32 {
        let target = if i % 2 == 0 { slow_addr } else { fast_addr };
        r1_sched
            .enqueue_target_at(target, r2_addr, sample.clone(), t0)
            .unwrap();
    }
    assert_eq!(
        r1_sched.enqueue_target_at(fast_addr, r2_addr, sample, t0),
        Err(ErrorCode::Busy)
    );
    assert_eq!(r1_sched.counters().dropped_nexthop_budget, 1);
    r1_sched.flush_batch_at(64, Duration::from_millis(50), t0, |_, _, _| Ok(()));

    // Real 2-hop UDP forwarding with simultaneous R1 + R2 throttling of `slow_addr` (<=50% quota).
    let mut r2_sched = EgressScheduler::with_default_budgets();
    let mut r1_slow_dropped = 0usize;
    let mut r2_slow_received = 0usize;
    let mut r2_slow_dropped = 0usize;
    let mut buf = [0u8; 2048];
    let t_udp = t0 + Duration::from_secs(2); // refill global budget
    for seq in 0..4u32 {
        let slow_pkt = build_frame(&[10; 32], 10, seq + 1, &[0xa0 + seq as u8; 100]);
        let fast_pkt = build_frame(&[11; 32], 11, seq + 2, &[0xb0 + seq as u8; 100]);
        client_a.send_to(&slow_pkt, r1_addr).unwrap();
        client_a.send_to(&fast_pkt, r1_addr).unwrap();
    }
    for step in 0..8usize {
        let (n, from) = r1_sock.recv_from(&mut buf).unwrap();
        let pkt = &mut buf[..n];
        let (nh, final_tgt) = r1_bridge
            .forward_with_target(
                &r1_eng,
                from,
                pkt,
                t_udp + Duration::from_millis(step as u64 * 100),
            )
            .unwrap();
        r1_sched
            .enqueue_target_at(final_tgt, nh, Bytes::copy_from_slice(pkt), t_udp)
            .unwrap();
    }
    let mut r1_slow_quota = 2usize; // <= 50% of 4 slow packets
    r1_sched.flush_batch_at(64, Duration::from_millis(50), t_udp, |target, nh, bytes| {
        if target == slow_addr {
            if r1_slow_quota == 0 {
                r1_slow_dropped += 1;
                return Err(std::io::Error::other("r1 slow quota"));
            }
            r1_slow_quota -= 1;
        }
        r1_sock.send_to(bytes, nh).unwrap();
        Ok(())
    });
    assert_eq!(r1_slow_dropped, 2);

    // Receive exact (4 fast + 2 slow = 6) packets at R2 (upstream drops propagate truthfully).
    for step in 0..6usize {
        let (n, from) = r2_sock.recv_from(&mut buf).unwrap();
        let pkt = &mut buf[..n];
        let (nh, final_tgt) = r2_bridge
            .forward_with_target(
                &r2_eng,
                from,
                pkt,
                t_udp + Duration::from_millis(step as u64),
            )
            .unwrap();
        if final_tgt == slow_addr {
            r2_slow_received += 1;
        }
        r2_sched
            .enqueue_target_at(final_tgt, nh, Bytes::copy_from_slice(pkt), t_udp)
            .unwrap();
    }
    assert_eq!(r2_slow_received, 2);
    let mut r2_slow_quota = 1usize; // <= 50% of R2's arrived slow demand (2)
    r2_sched.flush_batch_at(64, Duration::from_millis(50), t_udp, |target, nh, bytes| {
        if target == slow_addr {
            if r2_slow_quota == 0 {
                r2_slow_dropped += 1;
                return Err(std::io::Error::other("r2 slow quota"));
            }
            r2_slow_quota -= 1;
        }
        r2_sock.send_to(bytes, nh).unwrap();
        Ok(())
    });
    assert_eq!(r2_slow_dropped, 1);

    // Verify all 4 fast packets + 1 slow packet arrived intact with zero corruption.
    let mut fast_win = ReplayWindow::new(31, [31; 32]);
    let mut slow_win = ReplayWindow::new(30, [30; 32]);
    for _ in 0..4 {
        let (n, from) = client_fast.recv_from(&mut buf).unwrap();
        assert_eq!(from, r2_addr);
        let hdr = RelayHeader::decode(&buf[..RelayHeader::LEN]).unwrap();
        fast_win.verify(&hdr, &buf[RelayHeader::LEN..n]).unwrap();
    }
    let (n, from) = client_slow.recv_from(&mut buf).unwrap();
    assert_eq!(from, r2_addr);
    let hdr = RelayHeader::decode(&buf[..RelayHeader::LEN]).unwrap();
    slow_win.verify(&hdr, &buf[RelayHeader::LEN..n]).unwrap();
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

#[tokio::test]
async fn paired_bridge_ticket_security_and_end_to_end_tls13() {
    let secret = [0x5c; 32];
    let mut cfg = PairedTcpBridgeConfig::new(secret);
    cfg.write_timeout = MIN_WRITE_TIMEOUT;
    cfg.handshake_timeout = MIN_WRITE_TIMEOUT;
    let server = PairedTcpBridgeServer::bind("127.0.0.1:0".parse().unwrap(), cfg)
        .await
        .unwrap();
    let addr = server.local_addr().unwrap();
    let boot_id = server.boot_id();
    let metrics = server.metrics();
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let task = tokio::spawn(async move { server.serve(shutdown_rx).await });

    let now = unix_now();
    // 1. Ticket verification rejections: tampered MAC, expired, wrong boot_id.
    let valid = BridgeTicket::sign(
        &secret,
        boot_id,
        TicketKind::BridgeTr,
        PairRole::SideA,
        [1; 16],
        now + 30,
    )
    .unwrap();
    let mut tampered = valid.encode();
    tampered[BRIDGE_TICKET_LEN - 1] ^= 1;
    assert_eq!(
        BridgeTicket::verify(&secret, boot_id, now, &tampered),
        Err(ErrorCode::Unauthenticated)
    );
    assert_eq!(
        BridgeTicket::verify(&secret, boot_id.wrapping_add(1), now, &valid.encode()),
        Err(ErrorCode::Unauthenticated)
    );
    assert_eq!(
        BridgeTicket::verify(&secret, boot_id, now + 30, &valid.encode()),
        Err(ErrorCode::Expired)
    );

    // 2. Duplicate role (SideA + SideA) rejected with conflict status 0x03.
    let mut dup1 = TcpStream::connect(addr).await.unwrap();
    let mut dup2 = TcpStream::connect(addr).await.unwrap();
    let t_dup_a = BridgeTicket::sign(
        &secret,
        boot_id,
        TicketKind::BridgeTr,
        PairRole::SideA,
        [2; 16],
        now + 30,
    )
    .unwrap();
    dup1.write_all(&t_dup_a.encode()).await.unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;
    dup2.write_all(&t_dup_a.encode()).await.unwrap();
    let mut st = [0u8; 1];
    let n = tokio::time::timeout(Duration::from_secs(2), dup2.read(&mut st))
        .await
        .unwrap()
        .unwrap();
    assert!(n == 0 || st[0] == 0x03);
    drop((dup1, dup2));

    // 3. Purpose swap (Tr + Tb) rejected with conflict status 0x03.
    let mut sw1 = TcpStream::connect(addr).await.unwrap();
    let mut sw2 = TcpStream::connect(addr).await.unwrap();
    let t_tr = BridgeTicket::sign(
        &secret,
        boot_id,
        TicketKind::BridgeTr,
        PairRole::SideA,
        [3; 16],
        now + 30,
    )
    .unwrap();
    let t_tb = BridgeTicket::sign(
        &secret,
        boot_id,
        TicketKind::BridgeTb,
        PairRole::SideB,
        [3; 16],
        now + 30,
    )
    .unwrap();
    sw1.write_all(&t_tr.encode()).await.unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;
    sw2.write_all(&t_tb.encode()).await.unwrap();
    let n = tokio::time::timeout(Duration::from_secs(2), sw2.read(&mut st))
        .await
        .unwrap()
        .unwrap();
    assert!(n == 0 || st[0] == 0x03);
    drop((sw1, sw2));

    // 4. End-to-end TLS 1.3 through paired bridge without bridge holding TLS keys.
    let client_key = DeviceKey::from_seed(&[0x31; 32]);
    let server_key = DeviceKey::from_seed(&[0x32; 32]);
    let (cc, ck) = client_key.tls_identity().unwrap();
    let (sc, sk) = server_key.tls_identity().unwrap();
    let mut c_roots = RootCertStore::empty();
    c_roots.add(sc.clone()).unwrap();
    let mut s_roots = RootCertStore::empty();
    s_roots.add(cc.clone()).unwrap();
    #[expect(deprecated, reason = "the workspace pins rustls to ring")]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let c_cfg = Arc::new(
        ClientConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&[&TLS13])
            .unwrap()
            .with_root_certificates(c_roots)
            .with_client_auth_cert(vec![cc], ck)
            .unwrap(),
    );
    let s_cfg = Arc::new(
        ServerConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&[&TLS13])
            .unwrap()
            .with_client_cert_verifier(
                WebPkiClientVerifier::builder_with_provider(Arc::new(s_roots), provider)
                    .build()
                    .unwrap(),
            )
            .with_single_cert(vec![sc], sk)
            .unwrap(),
    );

    let mut raw_a = TcpStream::connect(addr).await.unwrap();
    let mut raw_b = TcpStream::connect(addr).await.unwrap();
    let ta = BridgeTicket::sign(
        &secret,
        boot_id,
        TicketKind::BridgeTb,
        PairRole::SideA,
        [4; 16],
        now + 30,
    )
    .unwrap();
    let tb = BridgeTicket::sign(
        &secret,
        boot_id,
        TicketKind::BridgeTb,
        PairRole::SideB,
        [4; 16],
        now + 30,
    )
    .unwrap();
    raw_a.write_all(&ta.encode()).await.unwrap();
    raw_b.write_all(&tb.encode()).await.unwrap();
    let mut ack_a = [0u8; 1];
    let mut ack_b = [0u8; 1];
    raw_a.read_exact(&mut ack_a).await.unwrap();
    raw_b.read_exact(&mut ack_b).await.unwrap();
    assert_eq!((ack_a[0], ack_b[0]), (0, 0));

    let connector = TlsConnector::from(c_cfg);
    let acceptor = TlsAcceptor::from(s_cfg);
    let (mut c_tls, mut s_tls) = tokio::try_join!(
        connector.connect(ServerName::try_from("peer.ara").unwrap(), raw_a),
        acceptor.accept(raw_b),
    )
    .unwrap();
    // Independent half-close: client writes + shuts down write half while server replies cleanly.
    c_tls.write_all(b"half-req").await.unwrap();
    c_tls.shutdown().await.unwrap();
    let mut req = Vec::new();
    s_tls.read_to_end(&mut req).await.unwrap();
    assert_eq!(req, b"half-req");
    s_tls.write_all(b"half-resp").await.unwrap();
    s_tls.shutdown().await.unwrap();
    let mut resp = Vec::new();
    c_tls.read_to_end(&mut resp).await.unwrap();
    assert_eq!(resp, b"half-resp");
    drop((c_tls, s_tls));

    // 5. Replaying already-paired pair_id MUST be rejected.
    let mut replay = TcpStream::connect(addr).await.unwrap();
    replay.write_all(&ta.encode()).await.unwrap();
    let n = tokio::time::timeout(Duration::from_secs(2), replay.read(&mut st))
        .await
        .unwrap()
        .unwrap();
    assert!(n == 0 || st[0] == 0x03);

    tokio::time::sleep(Duration::from_millis(80)).await;
    let snap = metrics.snapshot();
    assert_eq!(snap.active_bridges, 0);
    assert!(snap.rejected_replay_or_conflict >= 3);
    assert!(snap.bytes_a_to_b > 0 && snap.bytes_b_to_a > 0);

    let _ = shutdown_tx.send(true);
    task.await.unwrap().unwrap();
}

#[tokio::test]
async fn paired_bridge_independent_caps_and_asymmetric_slow_write_timeout() {
    let secret = [0x7e; 32];
    let mut cfg = PairedTcpBridgeConfig::new(secret);
    cfg.buffer_bytes = MIN_BUFFER_BYTES;
    cfg.write_timeout = MIN_WRITE_TIMEOUT;
    cfg.handshake_timeout = MIN_WRITE_TIMEOUT;
    cfg.max_handshakes = 2;
    cfg.max_control_conns = 1;
    cfg.max_bridges = 1;
    let server = PairedTcpBridgeServer::bind("127.0.0.1:0".parse().unwrap(), cfg)
        .await
        .unwrap();
    let addr = server.local_addr().unwrap();
    let boot_id = server.boot_id();
    let metrics = server.metrics();
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let task = tokio::spawn(async move { server.serve(shutdown_rx).await });
    let now = unix_now();

    // 0. Handshake cap = 2: 2 idle connections saturate handshake slots; 3rd is rejected immediately.
    let h1 = TcpStream::connect(addr).await.unwrap();
    let h2 = TcpStream::connect(addr).await.unwrap();
    tokio::time::sleep(Duration::from_millis(60)).await;
    let mut h3 = TcpStream::connect(addr).await.unwrap();
    let mut hs_probe = [0u8; 1];
    let hs_res = tokio::time::timeout(Duration::from_millis(500), h3.read(&mut hs_probe)).await;
    assert!(matches!(hs_res, Ok(Ok(0)) | Ok(Err(_))));
    assert!(metrics.snapshot().rejected_handshake_cap >= 1);
    drop((h1, h2, h3));
    tokio::time::sleep(Duration::from_millis(60)).await;

    // 1. Control cap = 1 (handshake permit released once promoted to control).
    let mut c1 = TcpStream::connect(addr).await.unwrap();
    let tc1 = BridgeTicket::sign(
        &secret,
        boot_id,
        TicketKind::Control,
        PairRole::Control,
        [10; 16],
        now + 30,
    )
    .unwrap();
    c1.write_all(&tc1.encode()).await.unwrap();
    let mut ok = [0u8; 1];
    c1.read_exact(&mut ok).await.unwrap();
    assert_eq!(ok[0], 0);
    let mut c2 = TcpStream::connect(addr).await.unwrap();
    c2.write_all(&tc1.encode()).await.unwrap();
    let mut st = [0u8; 1];
    let n = tokio::time::timeout(Duration::from_secs(2), c2.read(&mut st))
        .await
        .unwrap()
        .unwrap();
    assert!(n == 0 || st[0] == 0x02);
    drop(c2);

    // 2. Establish 1 active bridge; test asymmetric slow write (A->B stalls while B->A streams!).
    let mut ba = TcpStream::connect(addr).await.unwrap();
    let mut bb = TcpStream::connect(addr).await.unwrap();
    let ta = BridgeTicket::sign(
        &secret,
        boot_id,
        TicketKind::BridgeTr,
        PairRole::SideA,
        [20; 16],
        now + 30,
    )
    .unwrap();
    let tb = BridgeTicket::sign(
        &secret,
        boot_id,
        TicketKind::BridgeTr,
        PairRole::SideB,
        [20; 16],
        now + 30,
    )
    .unwrap();
    ba.write_all(&ta.encode()).await.unwrap();
    bb.write_all(&tb.encode()).await.unwrap();
    ba.read_exact(&mut ok).await.unwrap();
    bb.read_exact(&mut ok).await.unwrap();

    // Existing control connection still responds while bridge is active.
    c1.write_all(b"ping").await.unwrap();
    let mut pong = [0u8; 4];
    c1.read_exact(&mut pong).await.unwrap();
    assert_eq!(&pong, b"ping");

    // 2nd bridge rejected by max_bridges = 1.
    let mut ba2 = TcpStream::connect(addr).await.unwrap();
    let mut bb2 = TcpStream::connect(addr).await.unwrap();
    let ta2 = BridgeTicket::sign(
        &secret,
        boot_id,
        TicketKind::BridgeTr,
        PairRole::SideA,
        [21; 16],
        now + 30,
    )
    .unwrap();
    let tb2 = BridgeTicket::sign(
        &secret,
        boot_id,
        TicketKind::BridgeTr,
        PairRole::SideB,
        [21; 16],
        now + 30,
    )
    .unwrap();
    ba2.write_all(&ta2.encode()).await.unwrap();
    bb2.write_all(&tb2.encode()).await.unwrap();
    let n = tokio::time::timeout(Duration::from_secs(2), bb2.read(&mut st))
        .await
        .unwrap()
        .unwrap();
    assert!(n == 0 || st[0] == 0x02);
    drop((ba2, bb2));

    // Asymmetric stall: SideB never reads (stalling A->B), while SideB keeps sending B->A every 100 ms.
    let (mut ba_r, mut ba_w) = ba.into_split();
    let (_bb_r, mut bb_w) = bb.into_split();
    let drain_a = tokio::spawn(async move {
        let mut sink = [0u8; 1024];
        while let Ok(n) = ba_r.read(&mut sink).await {
            if n == 0 {
                break;
            }
        }
    });
    let rev_b = tokio::spawn(async move {
        let pulse = [0x99u8; 64];
        for _ in 0..45 {
            if bb_w.write_all(&pulse).await.is_err() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    });
    let start = Instant::now();
    let chunk = vec![0x44u8; 64 * 1024];
    loop {
        if ba_w.write_all(&chunk).await.is_err() {
            break;
        }
        if start.elapsed() > Duration::from_secs(5) {
            panic!("asymmetric stalled A->B was kept alive by reverse B->A traffic!");
        }
    }
    let elapsed = start.elapsed();
    assert!(
        elapsed >= Duration::from_millis(1500) && elapsed <= Duration::from_secs(5),
        "unexpected asymmetric timeout duration: {elapsed:?}"
    );
    let _ = drain_a.await;
    let _ = rev_b.await;
    drop(c1);

    // Confirm resources/gauges return to 0 and fresh bridge admission works again.
    tokio::time::sleep(Duration::from_millis(120)).await;
    let snap = metrics.snapshot();
    assert_eq!(snap.active_bridges, 0);
    assert_eq!(snap.active_control, 0);
    assert!(snap.rejected_control_cap >= 1);
    assert!(snap.rejected_bridge_cap >= 1);
    assert!(snap.write_timeouts >= 1);
    assert!(snap.bytes_b_to_a > 0);

    let mut fresh_a = TcpStream::connect(addr).await.unwrap();
    let mut fresh_b = TcpStream::connect(addr).await.unwrap();
    fresh_a.write_all(&ta2.encode()).await.unwrap();
    fresh_b.write_all(&tb2.encode()).await.unwrap();
    fresh_a.read_exact(&mut ok).await.unwrap();
    fresh_b.read_exact(&mut ok).await.unwrap();
    assert_eq!(ok[0], 0);
    drop((fresh_a, fresh_b));

    let _ = shutdown_tx.send(true);
    task.await.unwrap().unwrap();
}

#[tokio::test]
async fn paired_bridge_reserves_tombstone_capacity_for_waiting_pairs() {
    let secret = [0x91; 32];
    let mut cfg = PairedTcpBridgeConfig::new(secret);
    cfg.write_timeout = MIN_WRITE_TIMEOUT;
    cfg.handshake_timeout = MIN_WRITE_TIMEOUT;
    cfg.max_handshakes = 4;
    cfg.max_control_conns = 1;
    cfg.max_bridges = 2;
    cfg.max_tombstones = 1; // Only 1 pair may be waiting/tombstoned at once.
    let server = PairedTcpBridgeServer::bind("127.0.0.1:0".parse().unwrap(), cfg)
        .await
        .unwrap();
    let addr = server.local_addr().unwrap();
    let boot_id = server.boot_id();
    let metrics = server.metrics();
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let task = tokio::spawn(async move { server.serve(shutdown_rx).await });
    let now = unix_now();

    let mut a1 = TcpStream::connect(addr).await.unwrap();
    let ta1 = BridgeTicket::sign(
        &secret,
        boot_id,
        TicketKind::BridgeTr,
        PairRole::SideA,
        [31; 16],
        now + 30,
    )
    .unwrap();
    let tb1 = BridgeTicket::sign(
        &secret,
        boot_id,
        TicketKind::BridgeTr,
        PairRole::SideB,
        [31; 16],
        now + 30,
    )
    .unwrap();
    a1.write_all(&ta1.encode()).await.unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;

    // Second distinct pair while pair 31 is waiting must be refused so pair 31 always gets its tombstone.
    let mut a2 = TcpStream::connect(addr).await.unwrap();
    let ta2 = BridgeTicket::sign(
        &secret,
        boot_id,
        TicketKind::BridgeTr,
        PairRole::SideA,
        [32; 16],
        now + 30,
    )
    .unwrap();
    a2.write_all(&ta2.encode()).await.unwrap();
    let mut st = [0u8; 1];
    let n = tokio::time::timeout(Duration::from_secs(2), a2.read(&mut st))
        .await
        .unwrap()
        .unwrap();
    assert!(n == 0 || st[0] == 0x02);
    drop(a2);

    // Pair 31 completes and consumes the reserved tombstone; replaying ta1 is rejected!
    let mut b1 = TcpStream::connect(addr).await.unwrap();
    b1.write_all(&tb1.encode()).await.unwrap();
    let mut ack = [0u8; 1];
    a1.read_exact(&mut ack).await.unwrap();
    b1.read_exact(&mut ack).await.unwrap();
    assert_eq!(ack[0], 0);
    drop((a1, b1));

    let mut replay = TcpStream::connect(addr).await.unwrap();
    replay.write_all(&ta1.encode()).await.unwrap();
    let n = tokio::time::timeout(Duration::from_secs(2), replay.read(&mut st))
        .await
        .unwrap()
        .unwrap();
    assert!(n == 0 || st[0] == 0x03);
    assert!(metrics.snapshot().rejected_bridge_cap >= 1);
    assert!(metrics.snapshot().rejected_replay_or_conflict >= 1);

    let _ = shutdown_tx.send(true);
    task.await.unwrap().unwrap();
}

#[tokio::test]
async fn paired_bridge_respects_configured_connects_per_sec_per_ip() {
    let secret = [0xa4; 32];
    let mut cfg = PairedTcpBridgeConfig::new(secret);
    cfg.write_timeout = MIN_WRITE_TIMEOUT;
    cfg.handshake_timeout = MIN_WRITE_TIMEOUT;
    cfg.connects_per_sec_per_ip = NonZeroU32::new(2).unwrap();
    let server = PairedTcpBridgeServer::bind("127.0.0.1:0".parse().unwrap(), cfg)
        .await
        .unwrap();
    let addr = server.local_addr().unwrap();
    let metrics = server.metrics();
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let task = tokio::spawn(async move { server.serve(shutdown_rx).await });

    let _c1 = TcpStream::connect(addr).await.unwrap();
    let _c2 = TcpStream::connect(addr).await.unwrap();
    let _c3 = TcpStream::connect(addr).await.unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(
        metrics.snapshot().rejected_handshake_cap >= 1,
        "third immediate connection should exceed connects_per_sec_per_ip=2"
    );

    let _ = shutdown_tx.send(true);
    task.await.unwrap().unwrap();
}

#[test]
fn perf07_slow_target_and_dual_hop_renewal_and_restart_preserve_healthy_forwarding() {
    let t0 = Instant::now();
    let slow: SocketAddr = "127.0.0.1:41001".parse().unwrap();
    let fast: SocketAddr = "127.0.0.1:41002".parse().unwrap();
    let mut sched =
        EgressScheduler::with_limits(64 * 1024, 16 * 1024, 4, Duration::from_millis(20)).unwrap();
    // Fill slow destination queue to cap (4) and confirm 5th packet counts dropped_dest_packets.
    for i in 0..4u8 {
        sched
            .enqueue_tagged_at(slow, slow, (1, 1), Bytes::from(vec![i; 64]), t0)
            .unwrap();
    }
    assert_eq!(
        sched.enqueue_tagged_at(slow, slow, (1, 1), Bytes::from(vec![9; 64]), t0),
        Err(ErrorCode::Busy)
    );
    assert_eq!(sched.counters().dropped_dest_packets, 1);
    // Healthy destination packets still flow when slow returns WouldBlock.
    for i in 0..2u8 {
        sched
            .enqueue_tagged_at(fast, fast, (2, 1), Bytes::from(vec![i; 64]), t0)
            .unwrap();
    }
    let mut fast_sent = 0usize;
    let st = sched.flush_batch_validated(
        16,
        Duration::from_millis(10),
        t0,
        |_| true,
        |dst, _, _| {
            if dst == slow {
                Err(std::io::Error::from(std::io::ErrorKind::WouldBlock))
            } else {
                fast_sent += 1;
                Ok(())
            }
        },
    );
    assert_eq!(fast_sent, 2);
    assert!(st.would_block >= 1);
    // Revoke slow route -> dropped_revoked accounts for queued slow frames; expire accounts separately.
    sched
        .enqueue_tagged_at(fast, fast, (3, 1), Bytes::from(vec![7; 64]), t0)
        .unwrap();
    let st2 = sched.flush_batch_validated(
        16,
        Duration::from_millis(10),
        t0 + Duration::from_millis(25),
        |(h, _)| h != 1,
        |_, _, _| Ok(()),
    );
    assert_eq!(st2.revoked_packets, 4);
    assert_eq!(st2.expired_packets, 1);
    assert_eq!(sched.counters().dropped_revoked, 4);
    assert_eq!(sched.counters().dropped_expired, 1);
    assert_eq!(sched.counters().pending_packets, 0);

    // Dual-hop renewal + fresh restart keeps forwarding healthy with fresh state.
    let cfg = RelayEngineConfig {
        max_allocations: 16,
        max_allocations_per_ip: 16,
        max_routes: 32,
        control_ops_per_sec: NonZeroU32::new(64).unwrap(),
        global_bytes_per_sec: NonZeroU32::new(10_000_000).unwrap(),
    };
    let a_addr: SocketAddr = "127.0.0.1:42001".parse().unwrap();
    let b_addr: SocketAddr = "127.0.0.1:42002".parse().unwrap();
    let r2_addr: SocketAddr = "127.0.0.1:42003".parse().unwrap();
    let r1_addr: SocketAddr = "127.0.0.1:42004".parse().unwrap();
    let peer_a = PeerId([0x11; 32]);
    let peer_b = PeerId([0x22; 32]);
    let run_dual_hop = |secret_seed: u8, t_base: Instant| {
        let mut r1_eng = RelayEngine::new([secret_seed; 32], cfg, t_base).unwrap();
        let mut r2_eng = RelayEngine::new([secret_seed + 1; 32], cfg, t_base).unwrap();
        let ch_a = r1_eng.issue_challenge(peer_a, a_addr, t_base).unwrap();
        let alloc_a = r1_eng
            .confirm_allocation(peer_a, a_addr, &ch_a, t_base)
            .unwrap()
            .allocation_id;
        let ch_b = r2_eng.issue_challenge(peer_b, b_addr, t_base).unwrap();
        let alloc_b = r2_eng
            .confirm_allocation(peer_b, b_addr, &ch_b, t_base)
            .unwrap()
            .allocation_id;
        let reg1 = RegionId::new("r1").unwrap();
        let reg2 = RegionId::new("r2").unwrap();
        let mut r1_br = StaticRegionBridge::new(
            reg1.clone(),
            vec![RegionPeer {
                region: reg2.clone(),
                addr: r2_addr,
            }],
            RegionBridgeConfig {
                max_routes: 16,
                global_bytes_per_sec: NonZeroU32::new(10_000_000).unwrap(),
            },
            t_base,
        )
        .unwrap();
        let mut r2_br = StaticRegionBridge::new(
            reg2.clone(),
            vec![RegionPeer {
                region: reg1.clone(),
                addr: r1_addr,
            }],
            RegionBridgeConfig {
                max_routes: 16,
                global_bytes_per_sec: NonZeroU32::new(10_000_000).unwrap(),
            },
            t_base,
        )
        .unwrap();
        r1_br
            .install_outbound(
                &r1_eng,
                OutboundPeerRouteInstall {
                    source_allocation: alloc_a,
                    dest_region: reg2,
                    final_destination: Some(b_addr),
                    incoming_handle: 100,
                    incoming_key: [0x31; 32],
                    outgoing_handle: 200,
                    outgoing_key: [0x32; 32],
                    bytes_per_second: NonZeroU32::new(10_000_000).unwrap(),
                },
                t_base,
            )
            .unwrap();
        r2_br
            .install_inbound(
                &r2_eng,
                InboundPeerRouteInstall {
                    source_region: reg1,
                    dest_allocation: alloc_b,
                    incoming_handle: 200,
                    incoming_key: [0x32; 32],
                    outgoing_handle: 300,
                    outgoing_key: [0x33; 32],
                    bytes_per_second: NonZeroU32::new(10_000_000).unwrap(),
                },
                t_base,
            )
            .unwrap();
        for wave in 0..5u64 {
            let tw = t_base + Duration::from_secs(wave * 45);
            r1_eng
                .renew_allocation(alloc_a, peer_a, a_addr, tw)
                .unwrap();
            r2_eng
                .renew_allocation(alloc_b, peer_b, b_addr, tw)
                .unwrap();
            r1_br.renew_route(&r1_eng, 100, None, tw).unwrap();
            r2_br.renew_route(&r2_eng, 200, None, tw).unwrap();
            let mut pkt = build_frame(&[0x31; 32], 100, wave as u32 + 1, b"hop-ok");
            let (nh1, _) = r1_br
                .forward_with_target(&r1_eng, a_addr, &mut pkt, tw)
                .unwrap();
            assert_eq!(nh1, r2_addr);
            let (nh2, tgt2) = r2_br
                .forward_with_target(&r2_eng, r1_addr, &mut pkt, tw)
                .unwrap();
            assert_eq!((nh2, tgt2), (b_addr, b_addr));
        }
        assert_eq!(r1_eng.allocation_count(), 1);
        assert_eq!(r2_eng.allocation_count(), 1);
    };
    run_dual_hop(1, t0);
    // Simulated restart with fresh keys/boot state continues forwarding cleanly.
    run_dual_hop(9, t0 + Duration::from_secs(200));
}

#[test]
fn r07_mixed_local_and_cross_region_share_global_byte_budget() {
    let t0 = Instant::now();
    let global_cap = NonZeroU32::new(2000).unwrap();
    let r2_addr: SocketAddr = "203.0.113.20:4443".parse().unwrap();
    let a_addr: SocketAddr = "198.51.100.10:5000".parse().unwrap();
    let b_addr: SocketAddr = "198.51.100.11:5001".parse().unwrap();
    let c_addr: SocketAddr = "198.51.100.12:5002".parse().unwrap();
    let mut engine = RelayEngine::new(
        [0x71; 32],
        RelayEngineConfig {
            max_allocations: 8,
            max_allocations_per_ip: 8,
            max_routes: 8,
            control_ops_per_sec: NonZeroU32::new(100).unwrap(),
            global_bytes_per_sec: global_cap,
        },
        t0,
    )
    .unwrap();
    let alloc_a = verify_alloc(&mut engine, PeerId([1; 32]), a_addr, t0);
    let alloc_b = verify_alloc(&mut engine, PeerId([2; 32]), b_addr, t0);
    let alloc_c = verify_alloc(&mut engine, PeerId([3; 32]), c_addr, t0);
    engine
        .install_route(
            ara_relay::allocation::RouteInstall {
                source_allocation: alloc_a,
                dest_allocation: alloc_b,
                incoming_handle: 10,
                incoming_key: [0x11; 32],
                outgoing_handle: 20,
                outgoing_key: [0x22; 32],
                bytes_per_second: NonZeroU32::new(10_000).unwrap(),
            },
            t0,
        )
        .unwrap();
    let mut bridge = StaticRegionBridge::new(
        RegionId::new("r1").unwrap(),
        vec![RegionPeer {
            region: RegionId::new("r2").unwrap(),
            addr: r2_addr,
        }],
        RegionBridgeConfig {
            max_routes: 8,
            global_bytes_per_sec: global_cap,
        },
        t0,
    )
    .unwrap();
    bridge
        .install_outbound(
            &engine,
            OutboundPeerRouteInstall {
                source_allocation: alloc_c,
                dest_region: RegionId::new("r2").unwrap(),
                final_destination: None,
                incoming_handle: 30,
                incoming_key: [0x33; 32],
                outgoing_handle: 40,
                outgoing_key: [0x44; 32],
                bytes_per_second: NonZeroU32::new(10_000).unwrap(),
            },
            t0,
        )
        .unwrap();

    // Consume ~1500B via local route; cross-region packet of ~600B exceeds shared 2000B budget.
    let mut local_pkt = build_frame(&[0x11; 32], 10, 1, &vec![0xaa; 1400]);
    engine.forward(a_addr, &mut local_pkt, t0).unwrap();
    let mut br_pkt = build_frame(&[0x33; 32], 30, 1, &vec![0xbb; 600]);
    assert_eq!(
        bridge.forward_with_meta_shared(&mut engine, c_addr, &mut br_pkt, t0),
        Err(ErrorCode::Busy)
    );
    // Small cross-region packet fits in remaining shared budget (~572B).
    let mut small_br = build_frame(&[0x33; 32], 30, 2, &vec![0xcc; 200]);
    bridge
        .forward_with_meta_shared(&mut engine, c_addr, &mut small_br, t0)
        .unwrap();
}

#[test]
fn r08_outbound_without_explicit_final_destination_isolates_per_route_target() {
    let t0 = Instant::now();
    let r2_addr: SocketAddr = "203.0.113.20:4443".parse().unwrap();
    let a_addr: SocketAddr = "198.51.100.10:5000".parse().unwrap();
    let b_addr: SocketAddr = "198.51.100.11:5001".parse().unwrap();
    let mut engine = RelayEngine::new([0x81; 32], RelayEngineConfig::default(), t0).unwrap();
    let alloc_a = verify_alloc(&mut engine, PeerId([1; 32]), a_addr, t0);
    let alloc_b = verify_alloc(&mut engine, PeerId([2; 32]), b_addr, t0);
    let mut bridge = StaticRegionBridge::new(
        RegionId::new("r1").unwrap(),
        vec![RegionPeer {
            region: RegionId::new("r2").unwrap(),
            addr: r2_addr,
        }],
        RegionBridgeConfig::default(),
        t0,
    )
    .unwrap();
    bridge
        .install_outbound(
            &engine,
            OutboundPeerRouteInstall {
                source_allocation: alloc_a,
                dest_region: RegionId::new("r2").unwrap(),
                final_destination: None,
                incoming_handle: 11,
                incoming_key: [1; 32],
                outgoing_handle: 12,
                outgoing_key: [2; 32],
                bytes_per_second: NonZeroU32::new(100_000).unwrap(),
            },
            t0,
        )
        .unwrap();
    bridge
        .install_outbound(
            &engine,
            OutboundPeerRouteInstall {
                source_allocation: alloc_b,
                dest_region: RegionId::new("r2").unwrap(),
                final_destination: None,
                incoming_handle: 21,
                incoming_key: [3; 32],
                outgoing_handle: 22,
                outgoing_key: [4; 32],
                bytes_per_second: NonZeroU32::new(100_000).unwrap(),
            },
            t0,
        )
        .unwrap();
    let mut p1 = build_frame(&[1; 32], 11, 1, b"one");
    let mut p2 = build_frame(&[3; 32], 21, 1, b"two");
    let (nh1, ft1) = bridge.forward_with_target(&engine, a_addr, &mut p1, t0).unwrap();
    let (nh2, ft2) = bridge.forward_with_target(&engine, b_addr, &mut p2, t0).unwrap();
    assert_eq!(nh1, r2_addr);
    assert_eq!(nh2, r2_addr);
    assert_ne!(ft1, r2_addr);
    assert_ne!(ft2, r2_addr);
    assert_ne!(ft1, ft2);
}

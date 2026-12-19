use ara_identity::{BindContext, DeviceKey, ReplayWindow, SnapshotVerifier, sign_relay};
use ara_proto::{
    ErrorCode, PathId, PeerId, RelayHeader, SessionId,
    control::{Member, NetworkSnapshot},
};
use ara_relay::{
    allocation::{ALLOCATION_TTL, RelayEngine, RelayEngineConfig},
    region_pair::{
        InboundPeerRouteInstall, OutboundPeerRouteInstall, RegionBridgeConfig, RegionId,
        RegionPeer, StaticRegionBridge,
    },
    tcp_bridge::{
        MAX_BUFFER_BYTES, MAX_WRITE_TIMEOUT, MIN_BUFFER_BYTES, MIN_WRITE_TIMEOUT, TcpBridgeConfig,
        TcpBridgeServer,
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

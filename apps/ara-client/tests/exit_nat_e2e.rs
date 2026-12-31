#![cfg(any(target_os = "linux", windows))]

use std::{
    fs,
    net::{Ipv4Addr, SocketAddr},
    num::NonZeroU32,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use ara_client::{
    control_client::{ControlBridge, ControlEndpoint},
    daemon::{PeerMesh, open_daemon_service, run_control_sync_loop, run_mesh_accept_loop},
    daemon_transfer::{DaemonTransferCoordinator, TRANSFER_EVENT_QUEUE_CAP},
    exit_nat::{ExitConfig, decode_exit_udp_datagram, encode_exit_udp_datagram},
};
use ara_control::{ControlConfig, ControlState, RateLimitConfig, Store, build_router};
use ara_identity::DeviceKey;
use ara_proto::{
    ErrorCode, PeerId,
    ipc::PathKind,
    mux::{SplitEndpoint, SplitOpenHeader, SplitOpenReply},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, UdpSocket},
    sync::mpsc,
};

static SEQ: AtomicU64 = AtomicU64::new(1);

fn temp_dir(tag: &str) -> std::path::PathBuf {
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("ara-exit-nat-{tag}-{}-{n}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
    }
    dir
}

async fn spawn_tcp_echo() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                loop {
                    match s.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if s.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            });
        }
    });
    addr
}

async fn spawn_udp_echo() -> (SocketAddr, Arc<UdpSocket>) {
    let sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let addr = sock.local_addr().unwrap();
    let sock_c = sock.clone();
    tokio::spawn(async move {
        let mut buf = [0u8; 1500];
        while let Ok((n, from)) = sock_c.recv_from(&mut buf).await {
            let _ = sock_c.send_to(&buf[..n], from).await;
        }
    });
    (addr, sock)
}

async fn open_split_to(
    sess: &ara_transport::BoundQuinnSession,
    dst: SocketAddr,
    flow_id: u32,
) -> (ara_transport::ReliableStream, SplitOpenReply) {
    let SocketAddr::V4(v4) = dst else {
        panic!("expected IPv4 addr");
    };
    let hdr = SplitOpenHeader {
        flow_id: ara_proto::FlowId(flow_id),
        endpoint: SplitEndpoint::V4 {
            src: [100, 64, 0, 1],
            dst: v4.ip().octets(),
        },
        src_port: 40_000 + (flow_id as u16),
        dst_port: v4.port(),
    };
    let mut stream = sess.open_stream().await.unwrap();
    stream.write_all(&hdr.encode()).await.unwrap();
    let mut reply_byte = [0u8; 1];
    stream.read_exact(&mut reply_byte).await.unwrap();
    (stream, SplitOpenReply::decode(reply_byte[0]).unwrap())
}

struct Node {
    dir: std::path::PathBuf,
    control: Arc<ControlBridge>,
    mesh: Arc<PeerMesh>,
    tasks: Vec<tokio::task::JoinHandle<()>>,
}

impl Node {
    async fn spawn(tag: &str, ctrl_addr: SocketAddr, auth_id: PeerId) -> Self {
        let dir = temp_dir(tag);
        let ep = ControlEndpoint::parse(&format!("http://{ctrl_addr}")).unwrap();
        let control = Arc::new(
            ControlBridge::connect(&dir, ep, tag, Some(auth_id))
                .await
                .unwrap(),
        );
        let mesh = PeerMesh::bind_for_control_with_opts(&control, 0, None, None, false).unwrap();
        let (service, _) = open_daemon_service(&dir).unwrap();
        let (tx, rx) = mpsc::channel(TRANSFER_EVENT_QUEUE_CAP);
        service
            .lock()
            .await
            .backend_mut()
            .attach_transfer_events(tx);
        let coord = DaemonTransferCoordinator::new(
            service.clone(),
            control.clone(),
            mesh.clone(),
            dir.join("transfers"),
        );
        coord.attach_to_mesh();
        let tasks = vec![
            tokio::spawn(run_mesh_accept_loop(mesh.clone(), control.clone())),
            tokio::spawn(run_control_sync_loop(
                service,
                control.clone(),
                mesh.clone(),
            )),
            tokio::spawn(coord.run_event_loop(rx)),
        ];
        Self {
            dir,
            control,
            mesh,
            tasks,
        }
    }

    fn shutdown(self) {
        self.mesh.shutdown();
        for t in self.tasks {
            t.abort();
        }
        let _ = fs::remove_dir_all(&self.dir);
    }
}

#[tokio::test]
async fn exit_nat_split_tcp_and_udp_0x58_enforce_opt_in_and_ssrf_boundaries() {
    let authority = DeviceKey::from_seed(&[0xe1; 32]);
    let auth_id = authority.peer_id();
    let mut cfg = ControlConfig::new("exit-e2e", authority, [0xe2; 32]);
    cfg.isolated_development = true;
    cfg.rate_limit = RateLimitConfig {
        api_per_second: NonZeroU32::new(1_000).unwrap(),
        api_burst: NonZeroU32::new(2_000).unwrap(),
        join_per_minute: NonZeroU32::new(1_000).unwrap(),
        join_burst: NonZeroU32::new(1_000).unwrap(),
    };
    let state = ControlState::new(Store::open_in_memory().await.unwrap(), cfg);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ctrl_addr = listener.local_addr().unwrap();
    let ctrl_task = tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            build_router(state).into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await;
    });

    let allowed_tcp = spawn_tcp_echo().await;
    let blocked_tcp = spawn_tcp_echo().await;
    let (allowed_udp, _allowed_udp_sock) = spawn_udp_echo().await;
    let blocked_udp_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let blocked_udp = blocked_udp_sock.local_addr().unwrap();

    let node_a = Node::spawn("a", ctrl_addr, auth_id).await;
    let node_b = Node::spawn("b", ctrl_addr, auth_id).await;
    let peer_b = node_b.control.self_peer_id();

    // Node B opts in to Exit Node with ONLY the two echo server ports allowlisted on loopback.
    node_b.mesh.set_exit_config(ExitConfig {
        allow_exit: true,
        allow_local_ports: vec![allowed_tcp.port(), allowed_udp.port()],
    });

    let ea = node_a.control.begin_room_op();
    let joined_a = node_a.control.create_room(ea, "Exit Room").await.unwrap();
    let code = joined_a.room_code.clone().unwrap();
    node_a.control.install_room(&joined_a).unwrap();

    let eb = node_b.control.begin_room_op();
    let joined_b = node_b.control.join_room(eb, &code).await.unwrap();
    node_b.control.install_room(&joined_b).unwrap();

    let deadline = tokio::time::Instant::now() + Duration::from_secs(12);
    let sess_a = loop {
        if let Some((sess, PathKind::Direct)) = node_a.mesh.session_and_path(&peer_b) {
            break sess;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "nodes did not establish Direct session"
        );
        tokio::time::sleep(Duration::from_millis(80)).await;
    };

    // 0. 0x5A exit_capable discovery must report Node B as exit-capable.
    let cap_deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while !node_a.mesh.peer_exit_capable().contains(&peer_b) {
        assert!(
            tokio::time::Instant::now() < cap_deadline,
            "expected Node A to learn Node B exit_capable=true via 0x5A"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    // 0b. Disabled FolderCoord stream must fail closed with Rejected(Forbidden).
    {
        let mut fs = sess_a.open_stream().await.unwrap();
        fs.write_all(&[ara_proto::mux::StreamHeader::FolderCoord as u8])
            .await
            .unwrap();
        let mut len_buf = [0u8; 4];
        fs.read_exact(&mut len_buf).await.unwrap();
        let len = u32::from_be_bytes(len_buf) as usize;
        let mut body = vec![0u8; len];
        fs.read_exact(&mut body).await.unwrap();
        let frame = ara_proto::folder::FolderFrame::decode_body(bytes::Bytes::from(body)).unwrap();
        assert_eq!(
            frame.body,
            Some(ara_proto::folder::FolderBody::Rejected(
                ErrorCode::Forbidden as i32
            ))
        );
    }

    // 1. Allowed Split TCP Exit roundtrip.
    let (mut s_ok, r_ok) = open_split_to(&sess_a, allowed_tcp, 1).await;
    assert_eq!(r_ok, SplitOpenReply::Ok);
    s_ok.write_all(b"hello-exit-tcp").await.unwrap();
    let mut tcp_buf = [0u8; 32];
    s_ok.read_exact(&mut tcp_buf[..14]).await.unwrap();
    assert_eq!(&tcp_buf[..14], b"hello-exit-tcp");
    drop(s_ok);

    // 2. Disallowed loopback port and cloud metadata must be rejected with Forbidden.
    let (_, r_blocked_lo) = open_split_to(&sess_a, blocked_tcp, 2).await;
    assert_eq!(r_blocked_lo, SplitOpenReply::Err(ErrorCode::Forbidden));
    let metadata = SocketAddr::new(Ipv4Addr::new(169, 254, 169, 254).into(), 80);
    let (_, r_meta) = open_split_to(&sess_a, metadata, 3).await;
    assert_eq!(r_meta, SplitOpenReply::Err(ErrorCode::Forbidden));

    // 3. 0x58 Exit UDP roundtrip to allowed loopback echo server.
    // Note: Node A reads datagrams in its own session loop unless we inspect directly;
    // send from a client_exit_udp flow isn't injected without TUN, so verify on a fresh
    // standalone BoundQuinnSession pair or directly check `allowed_udp` echo via `sess_a`?
    // Actually Node A's `spawn_session_datagram_loop` owns `read_datagram()` — so to observe the
    // exact 0x58 wire reply without TUN, bind a one-shot helper test using Node B's ExitUdpNat!
    let exit_nat = ara_client::exit_nat::ExitUdpNat::new();
    let key_c = DeviceKey::from_seed(&[0xe3; 32]);
    let key_d = DeviceKey::from_seed(&[0xe4; 32]);
    let server_cfg = ara_transport::quinn_mesh_configs(
        &key_d,
        Arc::new(std::sync::RwLock::new(std::collections::HashSet::from([
            key_c.peer_id(),
        ]))),
        ara_proto::mux::ALPN_PEER_QB,
    )
    .unwrap();
    let client_cfg = ara_transport::quinn_mesh_configs(
        &key_c,
        Arc::new(std::sync::RwLock::new(std::collections::HashSet::from([
            key_d.peer_id(),
        ]))),
        ara_proto::mux::ALPN_PEER_QB,
    )
    .unwrap();
    let ep_srv =
        ara_transport::PeerQuinnEndpoint::server("127.0.0.1:0".parse().unwrap(), server_cfg.0)
            .unwrap();
    let srv_addr = ep_srv.local_addr().unwrap();
    let ep_cli =
        ara_transport::PeerQuinnEndpoint::client("127.0.0.1:0".parse().unwrap(), client_cfg.1)
            .unwrap();
    let auth_k = DeviceKey::from_seed(&[0xe5; 32]);
    let now_s = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let net_id = [0xe6; 16];
    let mut vc = ara_identity::SnapshotVerifier::new(auth_k.peer_id(), net_id, 0).unwrap();
    let mut vd = ara_identity::SnapshotVerifier::new(auth_k.peer_id(), net_id, 0).unwrap();
    let snap = ara_proto::control::NetworkSnapshot {
        network_id: bytes::Bytes::copy_from_slice(&net_id),
        version: 1,
        expires_at_unix_secs: now_s + 300,
        members: vec![
            ara_proto::control::Member {
                peer_id: bytes::Bytes::copy_from_slice(&key_c.peer_id().0),
                virtual_ip: bytes::Bytes::from_static(&[100, 64, 0, 1]),
                allow_files: true,
            },
            ara_proto::control::Member {
                peer_id: bytes::Bytes::copy_from_slice(&key_d.peer_id().0),
                virtual_ip: bytes::Bytes::from_static(&[100, 64, 0, 2]),
                allow_files: true,
            },
        ],
        subnet_cidr: None,
        denied_pairs: Vec::new(),
    };
    let signed = auth_k.sign_snapshot(&snap).unwrap();
    vc.apply(&signed, now_s).unwrap();
    vd.apply(&signed, now_s).unwrap();
    let v_c = std::sync::RwLock::new(vc);
    let v_d = std::sync::RwLock::new(vd);
    let (sess_c, sess_d) = tokio::join!(
        async {
            let s = ep_cli
                .connect(srv_addr, Duration::from_secs(5))
                .await
                .unwrap();
            let ctx = s.room_bind_context(key_c.peer_id(), net_id).unwrap();
            Arc::new(
                s.authorize_with_lock(&key_c, ctx, &v_c, Duration::from_secs(5))
                    .await
                    .unwrap(),
            )
        },
        async {
            let s = ep_srv.accept(Duration::from_secs(5)).await.unwrap();
            let ctx = s.room_bind_context(key_d.peer_id(), net_id).unwrap();
            Arc::new(
                s.authorize_with_lock(&key_d, ctx, &v_d, Duration::from_secs(5))
                    .await
                    .unwrap(),
            )
        }
    );
    let exit_cfg = ExitConfig {
        allow_exit: true,
        allow_local_ports: vec![allowed_udp.port()],
    };
    let ok_udp_frame = encode_exit_udp_datagram(77, allowed_udp, b"ping-exit-udp");
    exit_nat.forward_from_peer(key_c.peer_id(), sess_d.clone(), &ok_udp_frame, &exit_cfg);
    let reply_dg = tokio::time::timeout(Duration::from_secs(3), sess_c.read_datagram())
        .await
        .expect("expected 0x58 UDP reply")
        .unwrap();
    let decoded = decode_exit_udp_datagram(&reply_dg).unwrap();
    assert_eq!(decoded.flow_id, 77);
    assert_eq!(decoded.addr, allowed_udp);
    assert_eq!(decoded.payload, b"ping-exit-udp");

    // 3b. Large (1400 B) UDP echo reply round-trips cleanly (via 0x59 fragmentation when needed).
    let large_payload = vec![0x5cu8; 1400];
    let large_frame = encode_exit_udp_datagram(79, allowed_udp, &large_payload);
    let d_max = sess_d.max_datagram_size().unwrap_or(1200);
    exit_nat.forward_from_peer(key_c.peer_id(), sess_d.clone(), &large_frame, &exit_cfg);
    let mut reasm = ara_core::fragment::ReassemblyTable::default();
    let mut saw_frag = false;
    let assembled = tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let dg = sess_c.read_datagram().await.unwrap();
            if dg.first() == Some(&ara_client::exit_nat::TUN_FRAME_EXIT_UDP_FRAG) {
                saw_frag = true;
                if let Some((_, full)) = reasm
                    .receive(
                        [0u8; 16],
                        key_d.peer_id(),
                        1,
                        dg.slice(1..),
                        std::time::Instant::now(),
                    )
                    .unwrap()
                {
                    break full;
                }
            } else if dg.first() == Some(&ara_client::exit_nat::TUN_FRAME_EXIT_UDP) {
                break dg;
            }
        }
    })
    .await
    .expect("expected large 0x58/0x59 UDP reply");
    if d_max < large_frame.len() {
        assert!(
            saw_frag,
            "expected 0x59 fragments when frame > max_dgram ({d_max})"
        );
    }
    let decoded_large = decode_exit_udp_datagram(&assembled).unwrap();
    assert_eq!(decoded_large.flow_id, 79);
    assert_eq!(decoded_large.payload, large_payload.as_slice());

    // 3c. Reconnect/failover refreshes the session slot on an existing UDP NAT flow
    // even while the prior session remains open (e.g. draining).
    let (sess_c2, sess_d2) = tokio::join!(
        async {
            let s = ep_cli
                .connect(srv_addr, Duration::from_secs(5))
                .await
                .unwrap();
            let ctx = s.room_bind_context(key_c.peer_id(), net_id).unwrap();
            Arc::new(
                s.authorize_with_lock(&key_c, ctx, &v_c, Duration::from_secs(5))
                    .await
                    .unwrap(),
            )
        },
        async {
            let s = ep_srv.accept(Duration::from_secs(5)).await.unwrap();
            let ctx = s.room_bind_context(key_d.peer_id(), net_id).unwrap();
            Arc::new(
                s.authorize_with_lock(&key_d, ctx, &v_d, Duration::from_secs(5))
                    .await
                    .unwrap(),
            )
        }
    );
    let reconnect_frame = encode_exit_udp_datagram(77, allowed_udp, b"ping-after-reconnect");
    exit_nat.forward_from_peer(key_c.peer_id(), sess_d2, &reconnect_frame, &exit_cfg);
    let reply_c2 = tokio::time::timeout(Duration::from_secs(3), sess_c2.read_datagram())
        .await
        .expect("expected 0x58 UDP reply on refreshed session")
        .unwrap();
    let decoded_c2 = decode_exit_udp_datagram(&reply_c2).unwrap();
    assert_eq!(decoded_c2.flow_id, 77);
    assert_eq!(decoded_c2.addr, allowed_udp);
    assert_eq!(decoded_c2.payload, b"ping-after-reconnect");

    // 4. Disallowed UDP port must receive zero bytes.
    let bad_udp_frame = encode_exit_udp_datagram(78, blocked_udp, b"should-block");
    exit_nat.forward_from_peer(key_c.peer_id(), sess_d, &bad_udp_frame, &exit_cfg);
    let mut bbuf = [0u8; 64];
    let recv_res = tokio::time::timeout(
        Duration::from_millis(300),
        blocked_udp_sock.recv_from(&mut bbuf),
    )
    .await;
    assert!(
        recv_res.is_err(),
        "disallowed UDP port must receive nothing"
    );

    // 5. Flipping allow_exit = false pushes 0x5A(0) and immediately rejects Split TCP.
    node_b.mesh.set_exit_config(ExitConfig::default());
    let revoke_deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while node_a.mesh.peer_exit_capable().contains(&peer_b) {
        assert!(
            tokio::time::Instant::now() < revoke_deadline,
            "expected Node A to clear Node B exit_capable via 0x5A(0)"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let (_, r_off) = open_split_to(&sess_a, allowed_tcp, 4).await;
    assert_eq!(r_off, SplitOpenReply::Err(ErrorCode::Forbidden));

    node_a.shutdown();
    node_b.shutdown();
    ctrl_task.abort();
}

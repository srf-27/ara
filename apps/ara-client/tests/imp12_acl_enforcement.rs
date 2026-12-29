#![cfg(any(target_os = "linux", windows))]

use std::{
    fs,
    net::SocketAddr,
    num::NonZeroU32,
    path::Path,
    sync::Arc,
    sync::atomic::{AtomicU64, Ordering},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use ara_client::{
    control_client::{ControlBridge, ControlEndpoint},
    daemon::{PeerMesh, open_daemon_service, run_control_sync_loop, run_mesh_accept_loop},
    ipc::C7Backend,
};
use ara_control::{
    ControlConfig, ControlState, MemStore, RateLimitConfig, Store, build_router,
    relay_broker::TcpBridgeBroker,
};
use ara_identity::{DeviceKey, SnapshotVerifier};
use ara_proto::{
    ErrorCode, PeerId,
    control::{DeniedPeerPair, Member, NetworkSnapshot},
    ipc::{PathKind, TransferState, TransferStatus},
};
use ara_transfer::multistream::MultistreamHandle;
use axum::http::Method;
use bytes::Bytes;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    task::JoinHandle,
    time::Instant,
};

static SEQ: AtomicU64 = AtomicU64::new(1);

fn temp_dir(tag: &str) -> std::path::PathBuf {
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("ara-imp12-{tag}-{}-{n}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
    }
    dir
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn read_auth_token_hex(state_dir: &Path) -> String {
    let bytes = fs::read(state_dir.join("control-session.bin")).unwrap();
    let tok_end = bytes.len() - 32;
    hex::encode(&bytes[tok_end - 16..tok_end])
}

async fn http_acl(
    ctrl_addr: SocketAddr,
    method: Method,
    uri: &str,
    peer_hex: &str,
    tok_hex: &str,
    body: serde_json::Value,
) -> u16 {
    let payload = serde_json::to_vec(&body).unwrap();
    let req = format!(
        "{method} {uri} HTTP/1.1\r\nHost: {ctrl_addr}\r\nConnection: close\r\nX-Ara-Api-Range: 1-2\r\nx-ara-peer-id: {peer_hex}\r\nAuthorization: Bearer {tok_hex}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
        payload.len()
    );
    let mut sock = TcpStream::connect(ctrl_addr).await.unwrap();
    sock.write_all(req.as_bytes()).await.unwrap();
    sock.write_all(&payload).await.unwrap();
    let mut resp = Vec::new();
    let _ = sock.read_to_end(&mut resp).await.unwrap();
    let first_line = String::from_utf8_lossy(&resp)
        .lines()
        .next()
        .unwrap_or("")
        .to_owned();
    first_line
        .split_whitespace()
        .nth(1)
        .unwrap_or("0")
        .parse()
        .unwrap_or(0)
}

struct Node {
    dir: std::path::PathBuf,
    control: Arc<ControlBridge>,
    mesh: Arc<PeerMesh>,
    service: ara_client::daemon::SharedDaemonService,
    tasks: Vec<JoinHandle<()>>,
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
        let t_accept = tokio::spawn(run_mesh_accept_loop(mesh.clone(), control.clone()));
        let t_sync = tokio::spawn(run_control_sync_loop(
            service.clone(),
            control.clone(),
            mesh.clone(),
        ));
        Self {
            dir,
            control,
            mesh,
            service,
            tasks: vec![t_accept, t_sync],
        }
    }

    fn shutdown(self) {
        for t in self.tasks {
            t.abort();
        }
        self.mesh.shutdown();
        let _ = fs::remove_dir_all(self.dir);
    }
}

async fn wait_until<F: Fn() -> bool>(timeout: Duration, pred: F, msg: &str) {
    let deadline = Instant::now() + timeout;
    loop {
        if pred() {
            return;
        }
        assert!(Instant::now() < deadline, "timed out waiting for: {msg}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

#[tokio::test]
async fn live_three_peer_acl_teardown_reconnect_block_isolation_and_reallow() {
    let auth = DeviceKey::from_seed(&[0x61; 32]);
    let auth_id = auth.peer_id();
    let tcp_broker =
        Arc::new(TcpBridgeBroker::new("127.0.0.1:4443".parse().unwrap(), [0x62; 32], 7).unwrap());
    let mut cfg = ControlConfig::new("acl-e2e", auth, [0x63; 32]);
    cfg.isolated_development = true;
    cfg.tcp_bridge_broker = Some(tcp_broker.clone());
    cfg.rate_limit = RateLimitConfig {
        api_per_second: NonZeroU32::new(1_000).unwrap(),
        api_burst: NonZeroU32::new(2_000).unwrap(),
        join_per_minute: NonZeroU32::new(1_000).unwrap(),
        join_burst: NonZeroU32::new(1_000).unwrap(),
    };
    cfg.clock = Arc::new(unix_now);
    let state = ControlState::new(Store::Memory(MemStore::new()), cfg);
    let router = build_router(state);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ctrl_addr = listener.local_addr().unwrap();
    let srv_task = tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });

    let a = Node::spawn("a", ctrl_addr, auth_id).await;
    let b = Node::spawn("b", ctrl_addr, auth_id).await;
    let c = Node::spawn("c", ctrl_addr, auth_id).await;
    let pa = a.control.self_peer_id();
    let pb = b.control.self_peer_id();
    let pc = c.control.self_peer_id();
    let a_tok = read_auth_token_hex(&a.dir);
    let a_hex = hex::encode(pa.0);
    let b_hex = hex::encode(pb.0);

    // Owner A creates room; B and C join.
    let e_a = a.control.begin_room_op();
    let joined_a = a.control.create_room(e_a, "acl-room").await.unwrap();
    let room_code = joined_a.room_code.clone().unwrap();
    a.control.install_room(&joined_a).unwrap();
    {
        let mut svc = a.service.lock().await;
        svc.backend_mut()
            .set_verified_room(
                joined_a.room_name.clone(),
                Some(room_code.clone()),
                joined_a.peers,
            )
            .unwrap();
    }

    for node in [&b, &c] {
        let ep = node.control.begin_room_op();
        let j = node.control.join_room(ep, &room_code).await.unwrap();
        node.control.install_room(&j).unwrap();
        let mut svc = node.service.lock().await;
        svc.backend_mut()
            .set_verified_room(j.room_name.clone(), None, j.peers)
            .unwrap();
    }

    // Wait for full 3-peer Direct mesh.
    wait_until(
        Duration::from_secs(12),
        || {
            a.mesh
                .session_and_path(&pb)
                .is_some_and(|(_, p)| p == PathKind::Direct)
                && a.mesh
                    .session_and_path(&pc)
                    .is_some_and(|(_, p)| p == PathKind::Direct)
                && b.mesh
                    .session_and_path(&pa)
                    .is_some_and(|(_, p)| p == PathKind::Direct)
                && b.mesh
                    .session_and_path(&pc)
                    .is_some_and(|(_, p)| p == PathKind::Direct)
        },
        "initial 3-peer Direct mesh",
    )
    .await;

    let net_id = a.control.active_room_mesh_context().unwrap().network_id;
    let nid_hex = hex::encode(net_id);
    // Mint a TCP bridge pair ticket for A<->B so we can verify ACL revokes it.
    tcp_broker.ensure_pair(net_id, pa, pb, unix_now()).unwrap();
    tcp_broker.ensure_pair(net_id, pa, pc, unix_now()).unwrap();

    // Register active transfers on A to B and C.
    let (h_b, _rx_b) = MultistreamHandle::new(4);
    let (h_c, _rx_c) = MultistreamHandle::new(4);
    let (tid_b, tid_c) = {
        let mut svc = a.service.lock().await;
        let tb = svc
            .backend_mut()
            .register_transfer(
                TransferStatus {
                    transfer_id: 0,
                    peer_id: Bytes::copy_from_slice(&pb.0),
                    display_name: "b.bin".to_owned(),
                    size: 100,
                    persisted: 0,
                    bytes_per_sec: 10,
                    incoming: false,
                    state: TransferState::Active as i32,
                },
                Some(h_b),
                None,
            )
            .unwrap();
        let tc = svc
            .backend_mut()
            .register_transfer(
                TransferStatus {
                    transfer_id: 0,
                    peer_id: Bytes::copy_from_slice(&pc.0),
                    display_name: "c.bin".to_owned(),
                    size: 100,
                    persisted: 0,
                    bytes_per_sec: 10,
                    incoming: false,
                    state: TransferState::Active as i32,
                },
                Some(h_c),
                None,
            )
            .unwrap();
        (tb, tc)
    };

    // Owner denies A -> B.
    let st = http_acl(
        ctrl_addr,
        Method::PUT,
        &format!("/v1/rooms/{nid_hex}/acl"),
        &a_hex,
        &a_tok,
        serde_json::json!({
            "src_peer_id": a_hex,
            "dst_peer_id": b_hex,
            "allow_network": false,
        }),
    )
    .await;
    assert_eq!(st, 204);
    assert!(
        tcp_broker
            .list_pairs_for_peer(net_id, pb, unix_now())
            .is_empty()
    );
    assert_eq!(
        tcp_broker.list_pairs_for_peer(net_id, pc, unix_now()).len(),
        1
    );

    // Wait for A<->B sessions to tear down and A's active transfer to B to be cancelled while A<->C remains Direct.
    let deadline = Instant::now() + Duration::from_secs(6);
    loop {
        let sessions_closed =
            a.mesh.session_and_path(&pb).is_none() && b.mesh.session_and_path(&pa).is_none();
        let (sb_state, sc_state) = {
            let mut svc = a.service.lock().await;
            let snap = svc.backend_mut().snapshot();
            let sb = snap
                .transfers
                .iter()
                .find(|t| t.transfer_id == tid_b)
                .unwrap();
            let sc = snap
                .transfers
                .iter()
                .find(|t| t.transfer_id == tid_c)
                .unwrap();
            (sb.state, sc.state)
        };
        assert_eq!(sc_state, TransferState::Active as i32);
        if sessions_closed && sb_state == TransferState::Cancelled as i32 {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for A<->B teardown + transfer cancel (sessions_closed={sessions_closed}, sb_state={sb_state})"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        a.mesh
            .session_and_path(&pc)
            .is_some_and(|(_, p)| p == PathKind::Direct)
    );
    assert!(
        c.mesh
            .session_and_path(&pa)
            .is_some_and(|(_, p)| p == PathKind::Direct)
    );

    // Verify denied pair stays blocked across leave/rejoin of B.
    let ep_leave = b.control.begin_room_op();
    b.control.leave_room(ep_leave).await.unwrap();
    let ep_rejoin = b.control.begin_room_op();
    let rejoined = b.control.join_room(ep_rejoin, &room_code).await.unwrap();
    b.control.install_room(&rejoined).unwrap();
    assert!(
        b.control
            .active_room_mesh_context()
            .unwrap()
            .denied_peers
            .contains(&pa)
    );
    // Reconnect stays blocked after a brief window while A<->C remains connected.
    tokio::time::sleep(Duration::from_millis(1200)).await;
    assert!(a.mesh.session_and_path(&pb).is_none());
    assert!(b.mesh.session_and_path(&pa).is_none());
    assert!(
        a.mesh
            .session_and_path(&pc)
            .is_some_and(|(_, p)| p == PathKind::Direct)
    );

    // Re-allow A<->B and verify reconnect succeeds cleanly.
    let st = http_acl(
        ctrl_addr,
        Method::DELETE,
        &format!("/v1/rooms/{nid_hex}/acl"),
        &a_hex,
        &a_tok,
        serde_json::json!({
            "src_peer_id": a_hex,
            "dst_peer_id": b_hex,
        }),
    )
    .await;
    assert_eq!(st, 204);

    wait_until(
        Duration::from_secs(12),
        || {
            a.mesh
                .session_and_path(&pb)
                .is_some_and(|(_, p)| p == PathKind::Direct)
                && b.mesh
                    .session_and_path(&pa)
                    .is_some_and(|(_, p)| p == PathKind::Direct)
        },
        "A<->B reconnect after re-allow",
    )
    .await;

    a.shutdown();
    b.shutdown();
    c.shutdown();
    srv_task.abort();
}

#[test]
fn snapshot_verifier_rejects_expired_and_unsorted_denied_pairs_without_advancing_version() {
    let auth = DeviceKey::from_seed(&[0x71; 32]);
    let p1 = DeviceKey::from_seed(&[0x72; 32]).peer_id();
    let p2 = DeviceKey::from_seed(&[0x73; 32]).peer_id();
    let (lo, hi) = if p1.0 < p2.0 { (p1, p2) } else { (p2, p1) };
    let net = [0x88; 16];
    let mut verifier = SnapshotVerifier::new(auth.peer_id(), net, 0).unwrap();

    let v1 = auth
        .sign_snapshot(&NetworkSnapshot {
            network_id: Bytes::copy_from_slice(&net),
            version: 1,
            expires_at_unix_secs: 500,
            members: vec![
                Member {
                    peer_id: Bytes::copy_from_slice(&lo.0),
                    virtual_ip: Bytes::from_static(&[10, 200, 0, 1]),
                    allow_files: false,
                },
                Member {
                    peer_id: Bytes::copy_from_slice(&hi.0),
                    virtual_ip: Bytes::from_static(&[10, 200, 0, 2]),
                    allow_files: false,
                },
            ],
            subnet_cidr: Some("10.200.0.0/24".to_owned()),
            denied_pairs: vec![DeniedPeerPair {
                peer_a: Bytes::copy_from_slice(&lo.0),
                peer_b: Bytes::copy_from_slice(&hi.0),
            }],
        })
        .unwrap();
    assert_eq!(verifier.apply(&v1, 100).unwrap().version, 1);
    assert_eq!(verifier.is_pair_denied(lo, hi, 100), Ok(true));
    assert_eq!(verifier.is_pair_denied(hi, lo, 100), Ok(true));
    assert_eq!(
        verifier.is_pair_denied(lo, hi, 501),
        Err(ErrorCode::Expired)
    );

    // Reversed pair order must be rejected without advancing highest_version.
    let bad_order = auth
        .sign_snapshot(&NetworkSnapshot {
            network_id: Bytes::copy_from_slice(&net),
            version: 2,
            expires_at_unix_secs: 500,
            members: vec![
                Member {
                    peer_id: Bytes::copy_from_slice(&lo.0),
                    virtual_ip: Bytes::from_static(&[10, 200, 0, 1]),
                    allow_files: false,
                },
                Member {
                    peer_id: Bytes::copy_from_slice(&hi.0),
                    virtual_ip: Bytes::from_static(&[10, 200, 0, 2]),
                    allow_files: false,
                },
            ],
            subnet_cidr: Some("10.200.0.0/24".to_owned()),
            denied_pairs: vec![DeniedPeerPair {
                peer_a: Bytes::copy_from_slice(&hi.0),
                peer_b: Bytes::copy_from_slice(&lo.0),
            }],
        })
        .unwrap();
    assert!(verifier.apply(&bad_order, 100).is_err());
    assert_eq!(verifier.highest_version(), 1);
}

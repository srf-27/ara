//! End-to-end tests for F8 fallback paths (`PathKind::RelayPair`, `PathKind::TcpRelay`),
//! F4 standalone `up --create-room` / `--room-code`, S6 `status` redaction, and F7 `send --wait` / `transfers`.

#![cfg(any(target_os = "linux", windows))]

use std::{
    fs,
    io::{BufRead, BufReader},
    net::{SocketAddr, UdpSocket as StdUdpSocket},
    num::NonZeroU32,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use ara_client::{
    control_client::{ControlBridge, ControlEndpoint},
    daemon::{PeerMesh, open_daemon_service, run_control_sync_loop, run_mesh_accept_loop},
    daemon_transfer::{DaemonTransferCoordinator, TRANSFER_EVENT_QUEUE_CAP, ping_bound_session},
    ipc::{
        encode_c7_request, encode_c7_v2_request, read_c7_response, read_c7_v2_response,
        write_c7_frame,
    },
};
use ara_control::{
    ControlConfig, ControlState, MemStore, Store, build_router,
    relay_broker::{RelayBroker, RelayNodeConfig, TcpBridgeBroker},
};
use ara_identity::DeviceKey;
use ara_proto::ipc::{
    Body, Command as C7Cmd, MAX_REQUEST_LEN, PathKind,
    v2::{BodyV2, CommandV2, GrantPurpose, IssueFileGrant},
};
use ara_relay::{
    region_pair::{RegionId, RegionPeer},
    tcp_bridge::{PairedTcpBridgeConfig, PairedTcpBridgeServer},
};
use ara_relayd::server::{BoundDynamicRelay, DynamicRelayConfig};
use tokio::{net::TcpListener, sync::watch};

static SEQ: AtomicU64 = AtomicU64::new(1);

struct ChildGuard(Child);
impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn temp_dir(tag: &str) -> PathBuf {
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let d = std::env::temp_dir().join(format!("ara-fb-e2e-{tag}-{}-{n}", std::process::id()));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(&d).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&d, fs::Permissions::from_mode(0o700)).unwrap();
    }
    d
}

fn free_udp_addr() -> SocketAddr {
    StdUdpSocket::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
}

async fn spawn_control(
    relay_broker: Option<Arc<RelayBroker>>,
    tcp_bridge_broker: Option<Arc<TcpBridgeBroker>>,
) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let mut cfg = ControlConfig::new("r1", DeviceKey::from_seed(&[0xC1; 32]), [0xC2; 32]);
    cfg.isolated_development = true;
    cfg.relay_broker = relay_broker;
    cfg.tcp_bridge_broker = tcp_bridge_broker;
    let app = build_router(ControlState::new(Store::Memory(MemStore::new()), cfg));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await;
    });
    (addr, handle)
}

#[tokio::test]
async fn dual_region_relay_pair_end_to_end() {
    let r1_addr = free_udp_addr();
    let r2_addr = free_udp_addr();
    let key1 = [0x11u8; 32];
    let key2 = [0x22u8; 32];

    let relay1 = BoundDynamicRelay::bind(DynamicRelayConfig {
        udp_bind: r1_addr,
        control_bind: "127.0.0.1:0".parse().unwrap(),
        admin_key: key1,
        max_allocations: 64,
        max_routes: 64,
        global_bytes_per_sec: NonZeroU32::new(100_000_000).unwrap(),
        control_ops_per_sec: NonZeroU32::new(64).unwrap(),
        region: Some(RegionId::new("r1").unwrap()),
        peer_regions: vec![RegionPeer {
            region: RegionId::new("r2").unwrap(),
            addr: r2_addr,
        }],
        egress_budgets: None,
    })
    .await
    .unwrap();
    let relay2 = BoundDynamicRelay::bind(DynamicRelayConfig {
        udp_bind: r2_addr,
        control_bind: "127.0.0.1:0".parse().unwrap(),
        admin_key: key2,
        max_allocations: 64,
        max_routes: 64,
        global_bytes_per_sec: NonZeroU32::new(100_000_000).unwrap(),
        control_ops_per_sec: NonZeroU32::new(64).unwrap(),
        region: Some(RegionId::new("r2").unwrap()),
        peer_regions: vec![RegionPeer {
            region: RegionId::new("r1").unwrap(),
            addr: r1_addr,
        }],
        egress_budgets: None,
    })
    .await
    .unwrap();

    let r1_udp = relay1.udp_addr();
    let r1_ctrl = relay1.control_addr();
    let r2_udp = relay2.udp_addr();
    let r2_ctrl = relay2.control_addr();
    let (stop_tx, stop_rx) = watch::channel(false);
    let r1_task = tokio::spawn(relay1.serve(stop_rx.clone()));
    let r2_task = tokio::spawn(relay2.serve(stop_rx));

    let broker = Arc::new(
        RelayBroker::new_with_peer(
            RelayNodeConfig {
                relay_id: "relay-1".to_owned(),
                region: "r1".to_owned(),
                relay_udp_endpoint: r1_udp,
                control_addr: r1_ctrl,
                admin_key: key1,
            },
            Some(RelayNodeConfig {
                relay_id: "relay-2".to_owned(),
                region: "r2".to_owned(),
                relay_udp_endpoint: r2_udp,
                control_addr: r2_ctrl,
                admin_key: key2,
            }),
        )
        .unwrap(),
    );
    let (ctrl_addr, ctrl_task) = spawn_control(Some(broker), None).await;
    let ep = ControlEndpoint::parse(&format!("http://{ctrl_addr}")).unwrap();

    let dir_a = temp_dir("pair-a");
    let dir_b = temp_dir("pair-b");
    let (ctrl_a, _) = ControlBridge::connect_with_passkey(&dir_a, ep.clone(), "a", None, None)
        .await
        .unwrap();
    let (ctrl_b, _) = ControlBridge::connect_with_passkey(&dir_b, ep, "b", None, None)
        .await
        .unwrap();
    let ctrl_a = Arc::new(ctrl_a);
    let ctrl_b = Arc::new(ctrl_b);
    let (svc_a, p_a) = open_daemon_service(&dir_a).unwrap();
    let (svc_b, p_b) = open_daemon_service(&dir_b).unwrap();

    let mesh_a =
        PeerMesh::bind_for_control_with_opts(&ctrl_a, 0, Some(r1_udp), None, false).unwrap();
    let mesh_b =
        PeerMesh::bind_for_control_with_opts(&ctrl_b, 0, Some(r2_udp), None, false).unwrap();
    mesh_a.set_force_relay(true);
    mesh_b.set_force_relay(true);

    let (xfer_tx_a, xfer_rx_a) = tokio::sync::mpsc::channel(TRANSFER_EVENT_QUEUE_CAP);
    let (xfer_tx_b, xfer_rx_b) = tokio::sync::mpsc::channel(TRANSFER_EVENT_QUEUE_CAP);
    svc_a
        .lock()
        .await
        .backend_mut()
        .attach_transfer_events(xfer_tx_a);
    svc_b
        .lock()
        .await
        .backend_mut()
        .attach_transfer_events(xfer_tx_b);
    let coord_a = DaemonTransferCoordinator::new(
        svc_a.clone(),
        ctrl_a.clone(),
        mesh_a.clone(),
        dir_a.join("transfers"),
    );
    let coord_b = DaemonTransferCoordinator::new(
        svc_b.clone(),
        ctrl_b.clone(),
        mesh_b.clone(),
        dir_b.join("transfers"),
    );
    coord_a.attach_to_mesh();
    coord_b.attach_to_mesh();
    let t_xf_a = tokio::spawn(coord_a.run_event_loop(xfer_rx_a));
    let t_xf_b = tokio::spawn(coord_b.run_event_loop(xfer_rx_b));
    let t_acc_a = tokio::spawn(run_mesh_accept_loop(mesh_a.clone(), ctrl_a.clone()));
    let t_acc_b = tokio::spawn(run_mesh_accept_loop(mesh_b.clone(), ctrl_b.clone()));
    let t_sync_a = tokio::spawn(run_control_sync_loop(
        svc_a.clone(),
        ctrl_a.clone(),
        mesh_a.clone(),
    ));
    let t_sync_b = tokio::spawn(run_control_sync_loop(
        svc_b.clone(),
        ctrl_b.clone(),
        mesh_b.clone(),
    ));

    let joined_a = ctrl_a
        .create_room(ctrl_a.begin_room_op(), "pair-room")
        .await
        .unwrap();
    let code = joined_a.room_code.clone().unwrap();
    ctrl_a.install_room(&joined_a).unwrap();
    let joined_b = ctrl_b
        .join_room(ctrl_b.begin_room_op(), &code)
        .await
        .unwrap();
    ctrl_b.install_room(&joined_b).unwrap();

    let id_a = ctrl_a.self_peer_id();
    let id_b = ctrl_b.self_peer_id();
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        let pa = mesh_a.session_and_path(&id_b);
        let pb = mesh_b.session_and_path(&id_a);
        if let (Some((sa, PathKind::RelayPair)), Some((sb, PathKind::RelayPair))) = (pa, pb) {
            ping_bound_session(&sa, Duration::from_secs(3))
                .await
                .unwrap();
            ping_bound_session(&sb, Duration::from_secs(3))
                .await
                .unwrap();
            break;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for RelayPair on both peers"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    verify_mesh_file_transfer(
        &svc_a,
        &svc_b,
        &ctrl_a,
        &ctrl_b,
        &mesh_a,
        &mesh_b,
        p_a,
        p_b,
        &dir_a,
        &dir_b,
        "pair-qb.bin",
    )
    .await;

    t_xf_a.abort();
    t_xf_b.abort();
    t_sync_a.abort();
    t_sync_b.abort();
    t_acc_a.abort();
    t_acc_b.abort();
    mesh_a.shutdown();
    mesh_b.shutdown();
    ctrl_task.abort();
    let _ = stop_tx.send(true);
    let _ = r1_task.await;
    let _ = r2_task.await;
    let _ = fs::remove_dir_all(&dir_a);
    let _ = fs::remove_dir_all(&dir_b);
}

#[tokio::test]
async fn paired_tcp_bridge_automatic_fallback_end_to_end() {
    let secret = [0x44u8; 32];
    let server = PairedTcpBridgeServer::bind(
        "127.0.0.1:0".parse().unwrap(),
        PairedTcpBridgeConfig::new(secret),
    )
    .await
    .unwrap();
    let bridge_addr = server.local_addr().unwrap();
    let boot_id = server.boot_id();
    let (stop_tx, stop_rx) = watch::channel(false);
    let bridge_task = tokio::spawn(server.serve(stop_rx));

    let tcp_broker = Arc::new(TcpBridgeBroker::new(bridge_addr, secret, boot_id).unwrap());
    let (ctrl_addr, ctrl_task) = spawn_control(None, Some(tcp_broker)).await;
    let ep = ControlEndpoint::parse(&format!("http://{ctrl_addr}")).unwrap();

    let dir_a = temp_dir("tcp-a");
    let dir_b = temp_dir("tcp-b");
    let (ctrl_a, _) = ControlBridge::connect_with_passkey(&dir_a, ep.clone(), "a", None, None)
        .await
        .unwrap();
    let (ctrl_b, _) = ControlBridge::connect_with_passkey(&dir_b, ep, "b", None, None)
        .await
        .unwrap();
    let ctrl_a = Arc::new(ctrl_a);
    let ctrl_b = Arc::new(ctrl_b);
    let (svc_a, p_a) = open_daemon_service(&dir_a).unwrap();
    let (svc_b, p_b) = open_daemon_service(&dir_b).unwrap();

    let mesh_a = PeerMesh::bind_for_control_with_opts(&ctrl_a, 0, None, None, false).unwrap();
    let mesh_b = PeerMesh::bind_for_control_with_opts(&ctrl_b, 0, None, None, false).unwrap();
    mesh_a.set_tcp_bridge_addr(Some(bridge_addr));
    mesh_b.set_tcp_bridge_addr(Some(bridge_addr));
    mesh_a.set_force_tcp_relay(true);
    mesh_b.set_force_tcp_relay(true);

    let (xfer_tx_a, xfer_rx_a) = tokio::sync::mpsc::channel(TRANSFER_EVENT_QUEUE_CAP);
    let (xfer_tx_b, xfer_rx_b) = tokio::sync::mpsc::channel(TRANSFER_EVENT_QUEUE_CAP);
    svc_a
        .lock()
        .await
        .backend_mut()
        .attach_transfer_events(xfer_tx_a);
    svc_b
        .lock()
        .await
        .backend_mut()
        .attach_transfer_events(xfer_tx_b);
    let coord_a = DaemonTransferCoordinator::new(
        svc_a.clone(),
        ctrl_a.clone(),
        mesh_a.clone(),
        dir_a.join("transfers"),
    );
    let coord_b = DaemonTransferCoordinator::new(
        svc_b.clone(),
        ctrl_b.clone(),
        mesh_b.clone(),
        dir_b.join("transfers"),
    );
    coord_a.attach_to_mesh();
    coord_b.attach_to_mesh();
    let t_xf_a = tokio::spawn(coord_a.run_event_loop(xfer_rx_a));
    let t_xf_b = tokio::spawn(coord_b.run_event_loop(xfer_rx_b));
    let t_acc_a = tokio::spawn(run_mesh_accept_loop(mesh_a.clone(), ctrl_a.clone()));
    let t_acc_b = tokio::spawn(run_mesh_accept_loop(mesh_b.clone(), ctrl_b.clone()));
    let t_sync_a = tokio::spawn(run_control_sync_loop(
        svc_a.clone(),
        ctrl_a.clone(),
        mesh_a.clone(),
    ));
    let t_sync_b = tokio::spawn(run_control_sync_loop(
        svc_b.clone(),
        ctrl_b.clone(),
        mesh_b.clone(),
    ));

    let joined_a = ctrl_a
        .create_room(ctrl_a.begin_room_op(), "tcp-room")
        .await
        .unwrap();
    let code = joined_a.room_code.clone().unwrap();
    ctrl_a.install_room(&joined_a).unwrap();
    let joined_b = ctrl_b
        .join_room(ctrl_b.begin_room_op(), &code)
        .await
        .unwrap();
    ctrl_b.install_room(&joined_b).unwrap();

    let id_a = ctrl_a.self_peer_id();
    let id_b = ctrl_b.self_peer_id();
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        let pa = mesh_a.session_and_path(&id_b);
        let pb = mesh_b.session_and_path(&id_a);
        if let (Some((sa, PathKind::TcpRelay)), Some((sb, PathKind::TcpRelay))) = (pa, pb) {
            ping_bound_session(&sa, Duration::from_secs(3))
                .await
                .unwrap();
            ping_bound_session(&sb, Duration::from_secs(3))
                .await
                .unwrap();
            break;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for TcpRelay on both peers"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    verify_mesh_file_transfer(
        &svc_a,
        &svc_b,
        &ctrl_a,
        &ctrl_b,
        &mesh_a,
        &mesh_b,
        p_a,
        p_b,
        &dir_a,
        &dir_b,
        "tcp-qb.bin",
    )
    .await;

    t_xf_a.abort();
    t_xf_b.abort();
    t_sync_a.abort();
    t_sync_b.abort();
    t_acc_a.abort();
    t_acc_b.abort();
    mesh_a.shutdown();
    mesh_b.shutdown();
    ctrl_task.abort();
    let _ = stop_tx.send(true);
    let _ = bridge_task.await;
    let _ = fs::remove_dir_all(&dir_a);
    let _ = fs::remove_dir_all(&dir_b);
}

#[allow(clippy::too_many_arguments)]
async fn verify_mesh_file_transfer(
    svc_a: &ara_client::daemon::SharedDaemonService,
    svc_b: &ara_client::daemon::SharedDaemonService,
    ctrl_a: &Arc<ControlBridge>,
    ctrl_b: &Arc<ControlBridge>,
    mesh_a: &Arc<PeerMesh>,
    mesh_b: &Arc<PeerMesh>,
    principal_a: [u8; 32],
    principal_b: [u8; 32],
    dir_a: &Path,
    dir_b: &Path,
    filename: &str,
) {
    use ara_client::daemon::serve_daemon_connection;
    use ara_client::ipc::{C7Backend, FileGrantPurpose, read_c7_response};
    use ara_proto::SessionId;
    use ara_proto::ipc::{AcceptFile, SendFile, TransferState};
    use bytes::Bytes;

    let peer_b = ctrl_b.self_peer_id();
    let _ = ctrl_a.poll_latest_snapshot().await;
    let _ = ctrl_b.poll_latest_snapshot().await;
    let ctx_a = ctrl_a.active_room_mesh_context().unwrap();
    let ctx_b = ctrl_b.active_room_mesh_context().unwrap();
    svc_a
        .lock()
        .await
        .backend_mut()
        .set_verified_room(ctx_a.room_name.clone(), None, ctx_a.peers.clone())
        .unwrap();
    svc_b
        .lock()
        .await
        .backend_mut()
        .set_verified_room(ctx_b.room_name.clone(), None, ctx_b.peers.clone())
        .unwrap();
    ctrl_a
        .set_file_grant(ctrl_a.self_peer_id(), true, 3600)
        .await
        .unwrap();
    ctrl_a.set_file_grant(peer_b, true, 3600).await.unwrap();
    let _ = ctrl_a.poll_latest_snapshot().await;
    let _ = ctrl_b.poll_latest_snapshot().await;

    let (mut ipc_a, srv_a) = tokio::io::duplex(64 * 1024);
    let (mut ipc_b, srv_b) = tokio::io::duplex(64 * 1024);
    let sess_a = SessionId([0x51; 16]);
    let sess_b = SessionId([0x52; 16]);
    let ta = tokio::spawn(serve_daemon_connection(
        srv_a,
        svc_a.clone(),
        principal_a,
        sess_a,
        1,
        ctrl_a.clone(),
        mesh_a.clone(),
    ));
    let tb = tokio::spawn(serve_daemon_connection(
        srv_b,
        svc_b.clone(),
        principal_b,
        sess_b,
        1,
        ctrl_b.clone(),
        mesh_b.clone(),
    ));

    let payload: Vec<u8> = (0..(128 * 1024)).map(|i| (i * 31) as u8).collect();
    let src = dir_a.join(filename);
    let dst = dir_b.join(format!("recv-{filename}"));
    fs::write(&src, &payload).unwrap();
    let gs = svc_a
        .lock()
        .await
        .grants_mut()
        .issue(
            principal_a,
            sess_a,
            FileGrantPurpose::SendSource,
            src,
            Duration::from_secs(30),
            Instant::now(),
        )
        .unwrap();
    write_c7_frame(
        &mut ipc_a,
        &encode_c7_request(
            1,
            C7Cmd::SendFile(SendFile {
                peer_id: Bytes::copy_from_slice(&peer_b.0),
                source_grant: Bytes::copy_from_slice(&gs.token),
            }),
        )
        .unwrap(),
        MAX_REQUEST_LEN,
    )
    .await
    .unwrap();
    let resp_send = read_c7_response(&mut ipc_a).await.unwrap();
    let (_, Body::TransferId(send_tid)) = resp_send else {
        panic!("expected TransferId for {filename}, got {resp_send:?}");
    };
    let offer_dl = Instant::now() + Duration::from_secs(10);
    let recv_tid = loop {
        let sb = svc_b.lock().await.backend_mut().snapshot();
        if let Some(t) = sb.transfers.iter().find(|t| {
            t.incoming && t.display_name == filename && t.state == TransferState::Offered as i32
        }) {
            break t.transfer_id;
        }
        assert!(Instant::now() < offer_dl, "missing offer for {filename}");
        tokio::time::sleep(Duration::from_millis(80)).await;
    };
    assert_eq!(
        mesh_a.file_session_count(),
        1,
        "expected dedicated ALPN_FILE session for {filename}"
    );
    let gr = svc_b
        .lock()
        .await
        .grants_mut()
        .issue(
            principal_b,
            sess_b,
            FileGrantPurpose::ReceiveDestination,
            dst.clone(),
            Duration::from_secs(30),
            Instant::now(),
        )
        .unwrap();
    write_c7_frame(
        &mut ipc_b,
        &encode_c7_request(
            1,
            C7Cmd::AcceptFile(AcceptFile {
                transfer_id: recv_tid,
                destination_grant: Bytes::copy_from_slice(&gr.token),
            }),
        )
        .unwrap(),
        MAX_REQUEST_LEN,
    )
    .await
    .unwrap();
    assert_eq!(
        read_c7_response(&mut ipc_b).await.unwrap(),
        (1, Body::Success(()))
    );
    let done_dl = Instant::now() + Duration::from_secs(15);
    loop {
        let sa = svc_a.lock().await.backend_mut().snapshot();
        let sb = svc_b.lock().await.backend_mut().snapshot();
        let ta_s = sa
            .transfers
            .iter()
            .find(|t| t.transfer_id == send_tid)
            .unwrap();
        let tb_s = sb
            .transfers
            .iter()
            .find(|t| t.transfer_id == recv_tid)
            .unwrap();
        if ta_s.state == TransferState::Complete as i32
            && tb_s.state == TransferState::Complete as i32
        {
            break;
        }
        assert!(
            ta_s.state != TransferState::Failed as i32
                && tb_s.state != TransferState::Failed as i32,
            "transfer failed for {filename}: A={ta_s:?} B={tb_s:?}"
        );
        assert!(
            Instant::now() < done_dl,
            "timeout for {filename}: A={ta_s:?} B={tb_s:?}"
        );
        tokio::time::sleep(Duration::from_millis(80)).await;
    }
    assert_eq!(fs::read(&dst).unwrap(), payload);
    drop(ipc_a);
    drop(ipc_b);
    ta.abort();
    tb.abort();
}

#[cfg(target_os = "linux")]
fn ipc_args(ep: &str) -> [&str; 2] {
    ["--socket-path", ep]
}
#[cfg(windows)]
fn ipc_args(ep: &str) -> [&str; 2] {
    ["--pipe-name", ep]
}

fn ipc_endpoint(dir: &Path, tag: &str) -> String {
    #[cfg(target_os = "linux")]
    {
        let _ = tag;
        dir.join("daemon.sock").to_string_lossy().into_owned()
    }
    #[cfg(windows)]
    {
        let _ = dir;
        format!(
            r"\\.\pipe\ara-fb-{tag}-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        )
    }
}

async fn connect_ep(
    ep: &str,
) -> std::io::Result<impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + use<>> {
    #[cfg(target_os = "linux")]
    let stream = ara_client::ipc::connect_default_daemon_stream(Some(Path::new(ep)))
        .await?
        .2;
    #[cfg(windows)]
    let stream = ara_client::ipc::connect_default_daemon_stream(Some(ep))
        .await?
        .2;
    Ok(stream)
}

async fn wait_endpoint(ep: &str) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        if connect_ep(ep).await.is_ok() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("daemon IPC endpoint did not become ready: {ep}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn standalone_up_and_send_wait_e2e() {
    let (ctrl_addr, ctrl_task) = spawn_control(None, None).await;
    let ctl_url = format!("http://{ctrl_addr}");
    let bin = env!("CARGO_BIN_EXE_ara-client");
    let dir_a = temp_dir("cli-a");
    let dir_b = temp_dir("cli-b");
    let ep_a = ipc_endpoint(&dir_a, "a");
    let ep_b = ipc_endpoint(&dir_b, "b");
    let src_file = dir_a.join("hello.bin");
    let dst_file = dir_b.join("recv.bin");
    fs::write(&src_file, b"ara-send-wait-e2e-payload").unwrap();

    // F4: standalone `up --create-room` creates room and prints room_code.
    let mut proc_a = ChildGuard(
        Command::new(bin)
            .args([
                "up",
                "--state-dir",
                dir_a.to_str().unwrap(),
                "--control-url",
                &ctl_url,
                "--create-room",
                "SecretRoom",
            ])
            .args(ipc_args(&ep_a))
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let stdout_a = proc_a.0.stdout.take().unwrap();
    let (code_tx, code_rx) = tokio::sync::oneshot::channel::<String>();
    std::thread::spawn(move || {
        for line in BufReader::new(stdout_a).lines().map_while(Result::ok) {
            if let Some(code) = line.strip_prefix("room_code=") {
                let _ = code_tx.send(code.trim().to_owned());
                break;
            }
        }
    });
    let printed_code = tokio::time::timeout(Duration::from_secs(10), code_rx)
        .await
        .expect("up --create-room timed out printing room_code")
        .expect("room_code channel");
    assert_eq!(printed_code.len(), 6);
    wait_endpoint(&ep_a).await;

    let status_default = Command::new(bin)
        .args(["status"])
        .args(ipc_args(&ep_a))
        .output()
        .unwrap();
    assert!(status_default.status.success());
    let def_json: serde_json::Value = serde_json::from_slice(&status_default.stdout).unwrap();
    assert_eq!(def_json["room_code"], "[redacted]");

    let status_reveal = Command::new(bin)
        .args(["status", "--reveal"])
        .args(ipc_args(&ep_a))
        .output()
        .unwrap();
    assert!(status_reveal.status.success());
    let rev_json: serde_json::Value = serde_json::from_slice(&status_reveal.stdout).unwrap();
    assert_eq!(rev_json["room_code"].as_str(), Some(printed_code.as_str()));

    let status_redacted = Command::new(bin)
        .args(["status", "--redacted"])
        .args(ipc_args(&ep_a))
        .output()
        .unwrap();
    assert!(status_redacted.status.success());
    let red_json: serde_json::Value = serde_json::from_slice(&status_redacted.stdout).unwrap();
    assert_eq!(red_json["room_name"], "[redacted]");
    assert_eq!(red_json["room_code"], "[redacted]");
    assert_eq!(red_json["local_peer_id"].as_str().unwrap().len(), 8);

    // F4: standalone `up --room-code` joins the room.
    let _proc_b = ChildGuard(
        Command::new(bin)
            .args([
                "up",
                "--state-dir",
                dir_b.to_str().unwrap(),
                "--control-url",
                &ctl_url,
                "--room-code",
                &printed_code,
            ])
            .args(ipc_args(&ep_b))
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    wait_endpoint(&ep_b).await;

    // Wait for Direct peer link on A.
    let peer_b_hex = {
        let deadline = Instant::now() + Duration::from_secs(15);
        loop {
            let out = Command::new(bin)
                .args(["status"])
                .args(ipc_args(&ep_a))
                .output()
                .unwrap();
            let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
            if let Some(p) = v["peers"]
                .as_array()
                .and_then(|arr| arr.first())
                .filter(|p| p["path"] == "Direct")
            {
                break p["peer_id"].as_str().unwrap().to_owned();
            }
            assert!(
                Instant::now() < deadline,
                "timed out waiting for Direct peer: {v}"
            );
            tokio::time::sleep(Duration::from_millis(150)).await;
        }
    };

    // F7: unauthorized `send --wait` must exit non-zero.
    let unauth = Command::new(bin)
        .args([
            "send",
            &peer_b_hex,
            src_file.to_str().unwrap(),
            "--wait",
            "--timeout-secs",
            "5",
        ])
        .args(ipc_args(&ep_a))
        .output()
        .unwrap();
    assert!(
        !unauth.status.success(),
        "unauthorized send --wait must fail"
    );

    // Grant allow_files on A (owner) for both A and B, wait for sync, then accept the new incoming offer on B.
    let grant_out_b = {
        let mut s_a = connect_ep(&ep_a).await.unwrap();
        let peer_b_bytes = hex::decode(&peer_b_hex).unwrap();
        let self_a_bytes = hex::decode(rev_json["local_peer_id"].as_str().unwrap()).unwrap();
        for (i, who) in [self_a_bytes, peer_b_bytes].into_iter().enumerate() {
            let frame = encode_c7_v2_request(
                100 + i as u64,
                CommandV2::SetPeerFileGrant(ara_proto::ipc::v2::SetPeerFileGrant {
                    peer_id: who.into(),
                    allow_files: true,
                    ttl_secs: 300,
                }),
            )
            .unwrap();
            write_c7_frame(&mut s_a, &frame, MAX_REQUEST_LEN)
                .await
                .unwrap();
            let (_, body) = read_c7_v2_response(&mut s_a).await.unwrap();
            assert!(matches!(body, BodyV2::Success(_)), "grant failed: {body:?}");
        }
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let mut ready = true;
            for ep_chk in [&ep_a, &ep_b] {
                let out = Command::new(bin)
                    .args(["status"])
                    .args(ipc_args(ep_chk))
                    .output()
                    .unwrap();
                let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
                let ok = v["peers"]
                    .as_array()
                    .and_then(|arr| arr.first())
                    .is_some_and(|p| p["allow_files"] == true);
                if !ok {
                    ready = false;
                }
            }
            if ready {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "timed out waiting for allow_files sync"
            );
            tokio::time::sleep(Duration::from_millis(150)).await;
        }
        let ep_b_c = ep_b.clone();
        let dst_c = dst_file.clone();
        tokio::spawn(async move {
            let deadline = Instant::now() + Duration::from_secs(20);
            let mut req_seq = 1u64;
            while Instant::now() < deadline {
                let mut s_b = connect_ep(&ep_b_c).await.unwrap();
                let frame = encode_c7_request(req_seq, C7Cmd::GetSnapshot(())).unwrap();
                req_seq += 1;
                write_c7_frame(&mut s_b, &frame, MAX_REQUEST_LEN)
                    .await
                    .unwrap();
                let (_, body) = read_c7_response(&mut s_b).await.unwrap();
                if let Body::Snapshot(snap) = body
                    && let Some(t) = snap.transfers.iter().find(|t| {
                        t.incoming && t.state == ara_proto::ipc::TransferState::Offered as i32
                    })
                {
                    let gf = encode_c7_v2_request(
                        req_seq,
                        CommandV2::IssueFileGrant(IssueFileGrant {
                            purpose: GrantPurpose::ReceiveDestination as i32,
                            path: dst_c.to_string_lossy().into_owned(),
                        }),
                    )
                    .unwrap();
                    req_seq += 1;
                    write_c7_frame(&mut s_b, &gf, MAX_REQUEST_LEN)
                        .await
                        .unwrap();
                    if let (_, BodyV2::FileGrant(tok)) =
                        read_c7_v2_response(&mut s_b).await.unwrap()
                    {
                        let af = encode_c7_request(
                            req_seq,
                            C7Cmd::AcceptFile(ara_proto::ipc::AcceptFile {
                                transfer_id: t.transfer_id,
                                destination_grant: tok,
                            }),
                        )
                        .unwrap();
                        req_seq += 1;
                        write_c7_frame(&mut s_b, &af, MAX_REQUEST_LEN)
                            .await
                            .unwrap();
                        if let (_, Body::Success(_)) = read_c7_response(&mut s_b).await.unwrap() {
                            return;
                        }
                    }
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            panic!("receiver B never saw an Offered incoming transfer");
        })
    };
    let bin_owned = bin.to_owned();
    let peer_b_owned = peer_b_hex.clone();
    let src_owned = src_file.clone();
    let ep_a_owned = ep_a.clone();
    let ok_send = tokio::task::spawn_blocking(move || {
        Command::new(bin_owned)
            .args([
                "send",
                &peer_b_owned,
                src_owned.to_str().unwrap(),
                "--wait",
                "--timeout-secs",
                "20",
            ])
            .args(ipc_args(&ep_a_owned))
            .output()
            .unwrap()
    })
    .await
    .unwrap();
    assert!(
        grant_out_b.await.is_ok(),
        "receiver B acceptor task panicked"
    );
    assert!(
        ok_send.status.success(),
        "authorized send --wait failed: stdout={} stderr={}",
        String::from_utf8_lossy(&ok_send.stdout),
        String::from_utf8_lossy(&ok_send.stderr)
    );
    let send_stdout = String::from_utf8_lossy(&ok_send.stdout);
    assert!(send_stdout.contains("state=Complete"), "{send_stdout}");
    assert_eq!(fs::read(&dst_file).unwrap(), b"ara-send-wait-e2e-payload");

    let xfers = Command::new(bin)
        .args(["transfers"])
        .args(ipc_args(&ep_a))
        .output()
        .unwrap();
    assert!(xfers.status.success());
    let xfer_list: serde_json::Value = serde_json::from_slice(&xfers.stdout).unwrap();
    assert!(
        xfer_list
            .as_array()
            .is_some_and(|arr| arr.iter().any(|t| t["state"] == "Complete"))
    );

    let _ = proc_a.0.kill();
    ctrl_task.abort();
    let _ = fs::remove_dir_all(&dir_a);
    let _ = fs::remove_dir_all(&dir_b);
}

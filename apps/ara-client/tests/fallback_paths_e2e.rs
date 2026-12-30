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
    ipc::{encode_c7_request, read_c7_response, write_c7_frame},
};
use ara_control::{
    ControlConfig, ControlState, Store, build_router,
    relay_broker::{RelayBroker, RelayNodeConfig, TcpBridgeBroker},
};
use ara_identity::DeviceKey;
use ara_proto::ipc::{Body, Command as C7Cmd, MAX_REQUEST_LEN, PathKind};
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
    let app = build_router(ControlState::new(
        Store::open_in_memory().await.unwrap(),
        cfg,
    ));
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

    // IMP-01: non-owner cannot mutate file grants.
    let non_owner_grant = Command::new(bin)
        .args(["file-grant", "--all-current-members", "--allow"])
        .args(ipc_args(&ep_b))
        .output()
        .unwrap();
    assert!(
        !non_owner_grant.status.success(),
        "non-owner file-grant must fail: stdout={} stderr={}",
        String::from_utf8_lossy(&non_owner_grant.stdout),
        String::from_utf8_lossy(&non_owner_grant.stderr)
    );

    // Grant allow_files to all current members on owner A via public CLI.
    let owner_grant = Command::new(bin)
        .args(["file-grant", "--all-current-members", "--allow"])
        .args(ipc_args(&ep_a))
        .output()
        .unwrap();
    assert!(
        owner_grant.status.success(),
        "owner file-grant failed: stdout={} stderr={}",
        String::from_utf8_lossy(&owner_grant.stdout),
        String::from_utf8_lossy(&owner_grant.stderr)
    );
    let grant_json: serde_json::Value = serde_json::from_slice(&owner_grant.stdout).unwrap();
    assert_eq!(grant_json["succeeded"].as_array().map(Vec::len), Some(2));
    assert_eq!(grant_json["failed"].as_array().map(Vec::len), Some(0));

    let self_a_hex = rev_json["local_peer_id"].as_str().unwrap().to_owned();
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
            let ok = v["local_allow_files"] == true
                && v["peers"]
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

    // Bidirectional transfer A -> B using only public CLI (`send --wait`, `transfers`, `accept --wait`).
    let accept_task = |ep: String, dst: PathBuf| {
        let bin_c = bin.to_owned();
        tokio::task::spawn_blocking(move || {
            let deadline = Instant::now() + Duration::from_secs(20);
            while Instant::now() < deadline {
                let out = Command::new(&bin_c)
                    .args(["transfers"])
                    .args(ipc_args(&ep))
                    .output()
                    .unwrap();
                if out.status.success()
                    && let Ok(arr) = serde_json::from_slice::<serde_json::Value>(&out.stdout)
                    && let Some(t) = arr.as_array().and_then(|a| {
                        a.iter()
                            .find(|t| t["incoming"] == true && t["state"] == "Offered")
                    })
                    && let Some(tid) = t["transfer_id"].as_u64()
                {
                    let acc = Command::new(&bin_c)
                        .args([
                            "accept",
                            &tid.to_string(),
                            dst.to_str().unwrap(),
                            "--wait",
                            "--timeout-secs",
                            "20",
                        ])
                        .args(ipc_args(&ep))
                        .output()
                        .unwrap();
                    assert!(
                        acc.status.success(),
                        "accept failed: stdout={} stderr={}",
                        String::from_utf8_lossy(&acc.stdout),
                        String::from_utf8_lossy(&acc.stderr)
                    );
                    return tid;
                }
                std::thread::sleep(Duration::from_millis(120));
            }
            panic!("never saw Offered incoming transfer on {ep}");
        })
    };

    let acc_b = accept_task(ep_b.clone(), dst_file.clone());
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
    let _tid_ab = acc_b.await.unwrap();
    assert!(
        ok_send.status.success(),
        "authorized A->B send --wait failed: stdout={} stderr={}",
        String::from_utf8_lossy(&ok_send.stdout),
        String::from_utf8_lossy(&ok_send.stderr)
    );
    let send_stdout = String::from_utf8_lossy(&ok_send.stdout);
    assert!(send_stdout.contains("state=Complete"), "{send_stdout}");
    assert_eq!(fs::read(&dst_file).unwrap(), b"ara-send-wait-e2e-payload");

    // Bidirectional transfer B -> A using only public CLI.
    let src_b = dir_b.join("from-b.bin");
    let dst_a = dir_a.join("from-b-recv.bin");
    fs::write(&src_b, b"ara-b-to-a-payload").unwrap();
    let acc_a = accept_task(ep_a.clone(), dst_a.clone());
    let bin_owned = bin.to_owned();
    let ep_b_owned = ep_b.clone();
    let src_b_owned = src_b.clone();
    let send_ba = tokio::task::spawn_blocking(move || {
        Command::new(bin_owned)
            .args([
                "send",
                &self_a_hex,
                src_b_owned.to_str().unwrap(),
                "--wait",
                "--timeout-secs",
                "20",
            ])
            .args(ipc_args(&ep_b_owned))
            .output()
            .unwrap()
    })
    .await
    .unwrap();
    let _tid_ba = acc_a.await.unwrap();
    assert!(
        send_ba.status.success(),
        "authorized B->A send --wait failed: stdout={} stderr={}",
        String::from_utf8_lossy(&send_ba.stdout),
        String::from_utf8_lossy(&send_ba.stderr)
    );
    assert_eq!(fs::read(&dst_a).unwrap(), b"ara-b-to-a-payload");

    // Decline flow: A sends, B runs `decline <tid>`, A's `send --wait` exits non-zero.
    let src_dec = dir_a.join("decline.bin");
    fs::write(&src_dec, b"ara-decline-payload").unwrap();
    let bin_dec = bin.to_owned();
    let ep_b_dec = ep_b.clone();
    let dec_task = tokio::task::spawn_blocking(move || {
        let deadline = Instant::now() + Duration::from_secs(20);
        while Instant::now() < deadline {
            let out = Command::new(&bin_dec)
                .args(["transfers"])
                .args(ipc_args(&ep_b_dec))
                .output()
                .unwrap();
            if out.status.success()
                && let Ok(arr) = serde_json::from_slice::<serde_json::Value>(&out.stdout)
                && let Some(t) = arr.as_array().and_then(|a| {
                    a.iter()
                        .find(|t| t["incoming"] == true && t["state"] == "Offered")
                })
                && let Some(tid) = t["transfer_id"].as_u64()
            {
                let dec = Command::new(&bin_dec)
                    .args(["decline", &tid.to_string()])
                    .args(ipc_args(&ep_b_dec))
                    .output()
                    .unwrap();
                assert!(
                    dec.status.success(),
                    "decline failed: stdout={} stderr={}",
                    String::from_utf8_lossy(&dec.stdout),
                    String::from_utf8_lossy(&dec.stderr)
                );
                return;
            }
            std::thread::sleep(Duration::from_millis(120));
        }
        panic!("never saw Offered transfer to decline");
    });
    let bin_owned = bin.to_owned();
    let peer_b_owned = peer_b_hex.clone();
    let ep_a_owned = ep_a.clone();
    let dec_send = tokio::task::spawn_blocking(move || {
        Command::new(bin_owned)
            .args([
                "send",
                &peer_b_owned,
                src_dec.to_str().unwrap(),
                "--wait",
                "--timeout-secs",
                "15",
            ])
            .args(ipc_args(&ep_a_owned))
            .output()
            .unwrap()
    })
    .await
    .unwrap();
    dec_task.await.unwrap();
    assert!(!dec_send.status.success(), "declined send --wait must fail");
    assert!(
        String::from_utf8_lossy(&dec_send.stderr).contains("Declined"),
        "expected Declined in stderr: {}",
        String::from_utf8_lossy(&dec_send.stderr)
    );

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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn imp01_file_grant_expiry_revoke_late_join_and_rejoin_e2e() {
    let (ctrl_addr, ctrl_task) = spawn_control(None, None).await;
    let ctl_url = format!("http://{ctrl_addr}");
    let bin = env!("CARGO_BIN_EXE_ara-client");
    let dir_a = temp_dir("fg-a");
    let dir_b = temp_dir("fg-b");
    let dir_c = temp_dir("fg-c");
    let ep_a = ipc_endpoint(&dir_a, "fg-a");
    let ep_b = ipc_endpoint(&dir_b, "fg-b");
    let ep_c = ipc_endpoint(&dir_c, "fg-c");

    let mut proc_a = ChildGuard(
        Command::new(bin)
            .args([
                "up",
                "--state-dir",
                dir_a.to_str().unwrap(),
                "--control-url",
                &ctl_url,
                "--create-room",
                "GrantRoom",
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
    let room_code = tokio::time::timeout(Duration::from_secs(10), code_rx)
        .await
        .unwrap()
        .unwrap();
    wait_endpoint(&ep_a).await;

    let _proc_b = ChildGuard(
        Command::new(bin)
            .args([
                "up",
                "--state-dir",
                dir_b.to_str().unwrap(),
                "--control-url",
                &ctl_url,
                "--room-code",
                &room_code,
            ])
            .args(ipc_args(&ep_b))
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    wait_endpoint(&ep_b).await;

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
            assert!(Instant::now() < deadline, "waiting for B Direct: {v}");
            tokio::time::sleep(Duration::from_millis(150)).await;
        }
    };

    // 1. Short TTL expiry (2s): allow -> expires back to deny.
    let g_ttl = Command::new(bin)
        .args([
            "file-grant",
            "--all-current-members",
            "--allow",
            "--ttl-secs",
            "2",
        ])
        .args(ipc_args(&ep_a))
        .output()
        .unwrap();
    assert!(
        g_ttl.status.success(),
        "{}",
        String::from_utf8_lossy(&g_ttl.stderr)
    );
    let deadline = Instant::now() + Duration::from_secs(8);
    loop {
        let out = Command::new(bin)
            .args(["status"])
            .args(ipc_args(&ep_a))
            .output()
            .unwrap();
        let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        if v["local_allow_files"] == true {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "short TTL grant never became active: {v}"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let src = dir_a.join("ttl.bin");
    fs::write(&src, b"ttl-expired-test").unwrap();
    tokio::time::sleep(Duration::from_secs(3)).await;
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let out = Command::new(bin)
            .args(["status"])
            .args(ipc_args(&ep_a))
            .output()
            .unwrap();
        let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        if v["room_name"] == "GrantRoom" && v["local_allow_files"] == false {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "grant expiry should clear local_allow_files without leaving room: {v}"
        );
        tokio::time::sleep(Duration::from_millis(150)).await;
    }
    let send_after_exp = Command::new(bin)
        .args([
            "send",
            &peer_b_hex,
            src.to_str().unwrap(),
            "--wait",
            "--timeout-secs",
            "5",
        ])
        .args(ipc_args(&ep_a))
        .output()
        .unwrap();
    assert!(
        !send_after_exp.status.success(),
        "expired TTL grant must reject send"
    );

    // 2. MembershipLifetime grant applies to A & B, NOT late-joiner C.
    let g_life = Command::new(bin)
        .args([
            "file-grant",
            "--all-current-members",
            "--allow",
            "--membership-lifetime",
        ])
        .args(ipc_args(&ep_a))
        .output()
        .unwrap();
    assert!(
        g_life.status.success(),
        "{}",
        String::from_utf8_lossy(&g_life.stderr)
    );

    let _proc_c = ChildGuard(
        Command::new(bin)
            .args([
                "up",
                "--state-dir",
                dir_c.to_str().unwrap(),
                "--control-url",
                &ctl_url,
                "--room-code",
                &room_code,
            ])
            .args(ipc_args(&ep_c))
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    wait_endpoint(&ep_c).await;

    let peer_c_hex = {
        let deadline = Instant::now() + Duration::from_secs(15);
        loop {
            let out = Command::new(bin)
                .args(["status"])
                .args(ipc_args(&ep_a))
                .output()
                .unwrap();
            let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
            if let Some(p) = v["peers"].as_array().and_then(|arr| {
                arr.iter().find(|p| {
                    p["peer_id"].as_str() != Some(peer_b_hex.as_str()) && p["path"] == "Direct"
                })
            }) {
                assert_eq!(p["allow_files"], false, "late joiner C must default-deny");
                break p["peer_id"].as_str().unwrap().to_owned();
            }
            assert!(Instant::now() < deadline, "waiting for late-joiner C: {v}");
            tokio::time::sleep(Duration::from_millis(150)).await;
        }
    };
    let c_status = Command::new(bin)
        .args(["status"])
        .args(ipc_args(&ep_c))
        .output()
        .unwrap();
    let cv: serde_json::Value = serde_json::from_slice(&c_status.stdout).unwrap();
    assert_eq!(cv["local_allow_files"], false);

    // 3. Mid-transfer revoke: grant C, send file, wait for Offered on C, revoke C -> transfer fails.
    let g_c = Command::new(bin)
        .args([
            "file-grant",
            "--peer",
            &peer_c_hex,
            "--allow",
            "--ttl-secs",
            "60",
        ])
        .args(ipc_args(&ep_a))
        .output()
        .unwrap();
    assert!(
        g_c.status.success(),
        "{}",
        String::from_utf8_lossy(&g_c.stderr)
    );
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let out = Command::new(bin)
            .args(["status"])
            .args(ipc_args(&ep_c))
            .output()
            .unwrap();
        let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        if v["local_allow_files"] == true {
            break;
        }
        assert!(Instant::now() < deadline, "waiting for C grant sync: {v}");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    let rev_src = dir_a.join("revoke.bin");
    let rev_dst = dir_c.join("revoke-recv.bin");
    fs::write(&rev_src, vec![0x5au8; 64 * 1024]).unwrap();
    let bin_r = bin.to_owned();
    let ep_a_r = ep_a.clone();
    let peer_c_r = peer_c_hex.clone();
    let send_task = tokio::task::spawn_blocking(move || {
        Command::new(bin_r)
            .args([
                "send",
                &peer_c_r,
                rev_src.to_str().unwrap(),
                "--wait",
                "--timeout-secs",
                "15",
            ])
            .args(ipc_args(&ep_a_r))
            .output()
            .unwrap()
    });
    let tid_c = {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let out = Command::new(bin)
                .args(["transfers"])
                .args(ipc_args(&ep_c))
                .output()
                .unwrap();
            if let Ok(arr) = serde_json::from_slice::<serde_json::Value>(&out.stdout)
                && let Some(t) = arr.as_array().and_then(|a| {
                    a.iter()
                        .find(|t| t["incoming"] == true && t["state"] == "Offered")
                })
                && let Some(tid) = t["transfer_id"].as_u64()
            {
                break tid;
            }
            assert!(Instant::now() < deadline, "C never saw Offered transfer");
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    };
    let rev = Command::new(bin)
        .args(["file-grant", "--peer", &peer_c_hex, "--revoke"])
        .args(ipc_args(&ep_a))
        .output()
        .unwrap();
    assert!(
        rev.status.success(),
        "{}",
        String::from_utf8_lossy(&rev.stderr)
    );
    let _acc_after_rev = Command::new(bin)
        .args([
            "accept",
            &tid_c.to_string(),
            rev_dst.to_str().unwrap(),
            "--wait",
            "--timeout-secs",
            "5",
        ])
        .args(ipc_args(&ep_c))
        .output()
        .unwrap();
    let send_res = send_task.await.unwrap();
    assert!(
        !send_res.status.success(),
        "revoked transfer must not succeed: stdout={} stderr={}",
        String::from_utf8_lossy(&send_res.stdout),
        String::from_utf8_lossy(&send_res.stderr)
    );
    assert!(
        !rev_dst.exists(),
        "revoked transfer must not write destination"
    );

    // 4. Leave & rejoin on B: must NOT inherit previous MembershipLifetime `allow_files`.
    {
        let mut s_b = connect_ep(&ep_b).await.unwrap();
        let lf = encode_c7_request(900, C7Cmd::LeaveRoom(())).unwrap();
        write_c7_frame(&mut s_b, &lf, MAX_REQUEST_LEN)
            .await
            .unwrap();
        let (_, body) = read_c7_response(&mut s_b).await.unwrap();
        assert!(matches!(body, Body::Success(())), "leave failed: {body:?}");

        let jf = encode_c7_request(901, C7Cmd::JoinRoom(room_code.clone())).unwrap();
        write_c7_frame(&mut s_b, &jf, MAX_REQUEST_LEN)
            .await
            .unwrap();
        let (_, body) = read_c7_response(&mut s_b).await.unwrap();
        assert!(matches!(body, Body::Success(())), "rejoin failed: {body:?}");
    }
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let out = Command::new(bin)
            .args(["status"])
            .args(ipc_args(&ep_b))
            .output()
            .unwrap();
        let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        if v["room_name"].is_string() {
            assert_eq!(
                v["local_allow_files"], false,
                "rejoined B must not inherit allow_files"
            );
            break;
        }
        assert!(Instant::now() < deadline, "waiting for B rejoin: {v}");
        tokio::time::sleep(Duration::from_millis(150)).await;
    }

    ctrl_task.abort();
    let _ = fs::remove_dir_all(&dir_a);
    let _ = fs::remove_dir_all(&dir_b);
    let _ = fs::remove_dir_all(&dir_c);
}

#[tokio::test]
async fn imp05_paired_tcp_bridge_restart_recovers_within_30s() {
    let secret = [0x45u8; 32];
    let mut cfg1 = PairedTcpBridgeConfig::new(secret);
    cfg1.control_bind = Some("127.0.0.1:0".parse().unwrap());
    let server1 = PairedTcpBridgeServer::bind("127.0.0.1:0".parse().unwrap(), cfg1)
        .await
        .unwrap();
    let bridge_addr = server1.local_addr().unwrap();
    let ctrl_port_addr = server1.control_local_addr().unwrap().unwrap();
    let boot_id_1 = server1.boot_id();
    let (stop_tx1, stop_rx1) = watch::channel(false);
    let bridge_task1 = tokio::spawn(server1.serve(stop_rx1));

    let tcp_broker =
        Arc::new(TcpBridgeBroker::new_dynamic(bridge_addr, ctrl_port_addr, secret).unwrap());
    let (ctrl_addr, ctrl_task) = spawn_control(None, Some(tcp_broker.clone())).await;
    let ep = ControlEndpoint::parse(&format!("http://{ctrl_addr}")).unwrap();

    let dir_a = temp_dir("tcpr-a");
    let dir_b = temp_dir("tcpr-b");
    let (ctrl_a, _) = ControlBridge::connect_with_passkey(&dir_a, ep.clone(), "a", None, None)
        .await
        .unwrap();
    let (ctrl_b, _) = ControlBridge::connect_with_passkey(&dir_b, ep, "b", None, None)
        .await
        .unwrap();
    let ctrl_a = Arc::new(ctrl_a);
    let ctrl_b = Arc::new(ctrl_b);
    let (svc_a, _) = open_daemon_service(&dir_a).unwrap();
    let (svc_b, _) = open_daemon_service(&dir_b).unwrap();

    let mesh_a = PeerMesh::bind_for_control_with_opts(&ctrl_a, 0, None, None, false).unwrap();
    let mesh_b = PeerMesh::bind_for_control_with_opts(&ctrl_b, 0, None, None, false).unwrap();
    mesh_a.set_tcp_bridge_addr(Some(bridge_addr));
    mesh_b.set_tcp_bridge_addr(Some(bridge_addr));
    mesh_a.set_force_tcp_relay(true);
    mesh_b.set_force_tcp_relay(true);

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
        .create_room(ctrl_a.begin_room_op(), "tcpr-room")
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
    let wait_tcp_ok = |label: &'static str, timeout_s: u64| {
        let ma = mesh_a.clone();
        let mb = mesh_b.clone();
        async move {
            let deadline = Instant::now() + Duration::from_secs(timeout_s);
            loop {
                if let (Some((sa, PathKind::TcpRelay)), Some((sb, PathKind::TcpRelay))) =
                    (ma.session_and_path(&id_b), mb.session_and_path(&id_a))
                    && ping_bound_session(&sa, Duration::from_secs(2))
                        .await
                        .is_ok()
                    && ping_bound_session(&sb, Duration::from_secs(2))
                        .await
                        .is_ok()
                {
                    return;
                }
                assert!(
                    Instant::now() < deadline,
                    "timed out waiting for TcpRelay ({label})"
                );
                tokio::time::sleep(Duration::from_millis(150)).await;
            }
        }
    };

    wait_tcp_ok("initial", 15).await;
    assert_eq!(tcp_broker.current_boot_id(), Some(boot_id_1));

    // Stop bridge #1 and wait for its sockets/listeners to fully exit before rebinding same ports.
    let _ = stop_tx1.send(true);
    let _ = bridge_task1.await;
    tokio::time::sleep(Duration::from_millis(200)).await;

    let mut cfg2 = PairedTcpBridgeConfig::new(secret);
    cfg2.control_bind = Some(ctrl_port_addr);
    let server2 = PairedTcpBridgeServer::bind(bridge_addr, cfg2)
        .await
        .unwrap();
    let boot_id_2 = server2.boot_id();
    assert_ne!(boot_id_2, boot_id_1);
    let (stop_tx2, stop_rx2) = watch::channel(false);
    let bridge_task2 = tokio::spawn(server2.serve(stop_rx2));

    wait_tcp_ok("after-restart", 30).await;
    assert_eq!(tcp_broker.current_boot_id(), Some(boot_id_2));

    t_sync_a.abort();
    t_sync_b.abort();
    t_acc_a.abort();
    t_acc_b.abort();
    mesh_a.shutdown();
    mesh_b.shutdown();
    ctrl_task.abort();
    let _ = stop_tx2.send(true);
    let _ = bridge_task2.await;
    let _ = fs::remove_dir_all(&dir_a);
    let _ = fs::remove_dir_all(&dir_b);
}

#[tokio::test]
async fn perf03_slow_relay_control_does_not_block_direct_first_dial_and_stale_epoch_ignored() {
    // Bind a hanging TCP listener simulating a stalled relay admin endpoint.
    let slow_ctrl = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let slow_ctrl_addr = slow_ctrl.local_addr().unwrap();
    let slow_udp = free_udp_addr();
    let slow_task = tokio::spawn(async move {
        while let Ok((sock, _)) = slow_ctrl.accept().await {
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_secs(3)).await;
                drop(sock);
            });
        }
    });

    let broker = Arc::new(
        RelayBroker::new_with_peer(
            RelayNodeConfig {
                relay_id: "slow-r1".to_owned(),
                region: "r1".to_owned(),
                relay_udp_endpoint: slow_udp,
                control_addr: slow_ctrl_addr,
                admin_key: [0x33u8; 32],
            },
            None,
        )
        .unwrap(),
    );
    let (ctrl_addr, ctrl_task) = spawn_control(Some(broker), None).await;
    let ep = ControlEndpoint::parse(&format!("http://{ctrl_addr}")).unwrap();
    let dir_a = temp_dir("slow-a");
    let dir_b = temp_dir("slow-b");
    let (ctrl_a, _) = ControlBridge::connect_with_passkey(&dir_a, ep.clone(), "a", None, None)
        .await
        .unwrap();
    let (ctrl_b, _) = ControlBridge::connect_with_passkey(&dir_b, ep, "b", None, None)
        .await
        .unwrap();
    let ctrl_a = Arc::new(ctrl_a);
    let ctrl_b = Arc::new(ctrl_b);
    let (svc_a, _) = open_daemon_service(&dir_a).unwrap();
    let (svc_b, _) = open_daemon_service(&dir_b).unwrap();

    // Also verify IPv4-only loopback PeerMesh drops incompatible IPv6 public_addr candidates.
    let mesh_a = PeerMesh::bind_for_control_with_opts(
        &ctrl_a,
        0,
        Some(slow_udp),
        Some("[2001:db8::1]:40000".parse().unwrap()),
        false,
    )
    .unwrap();
    let mesh_b =
        PeerMesh::bind_for_control_with_opts(&ctrl_b, 0, Some(slow_udp), None, false).unwrap();
    let pub_cands = mesh_a.build_publish_candidates();
    assert!(
        pub_cands.iter().all(|a| mesh_a.can_reach_addr(*a)),
        "published candidates must match socket family: {pub_cands:?}"
    );
    assert!(pub_cands.iter().all(SocketAddr::is_ipv4));

    let t_acc_a = tokio::spawn(run_mesh_accept_loop(mesh_a.clone(), ctrl_a.clone()));
    let t_acc_b = tokio::spawn(run_mesh_accept_loop(mesh_b.clone(), ctrl_b.clone()));
    let t_sync_a = tokio::spawn(run_control_sync_loop(svc_a, ctrl_a.clone(), mesh_a.clone()));
    let t_sync_b = tokio::spawn(run_control_sync_loop(svc_b, ctrl_b.clone(), mesh_b.clone()));

    let joined_a = ctrl_a
        .create_room(ctrl_a.begin_room_op(), "fast-direct")
        .await
        .unwrap();
    let code = joined_a.room_code.clone().unwrap();
    ctrl_a.install_room(&joined_a).unwrap();
    let joined_b = ctrl_b
        .join_room(ctrl_b.begin_room_op(), &code)
        .await
        .unwrap();
    ctrl_b.install_room(&joined_b).unwrap();

    // Direct must connect in < 1.5 s even though relay control stalls for 3 s.
    let id_b = ctrl_b.self_peer_id();
    let start = Instant::now();
    let deadline = start + Duration::from_millis(1_500);
    loop {
        if let Some((_, PathKind::Direct)) = mesh_a.session_and_path(&id_b) {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "direct dial was blocked by stalled relay route control RPC"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    // Leaving the room bumps/clears epoch; late stalled relay responses must not install routes.
    let _ = ctrl_a.leave_room(ctrl_a.active_room_epoch().unwrap()).await;
    mesh_a.clear_all(ara_proto::ErrorCode::NotFound);
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(mesh_a.udp_socket().synthetic_addr_for(id_b), None);

    t_sync_a.abort();
    t_sync_b.abort();
    t_acc_a.abort();
    t_acc_b.abort();
    mesh_a.shutdown();
    mesh_b.shutdown();
    ctrl_task.abort();
    slow_task.abort();
    let _ = fs::remove_dir_all(&dir_a);
    let _ = fs::remove_dir_all(&dir_b);
}

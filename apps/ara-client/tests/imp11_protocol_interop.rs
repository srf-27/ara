#![cfg(any(target_os = "linux", windows))]

use std::{
    fs,
    net::SocketAddr,
    path::PathBuf,
    process::Command as StdCommand,
    sync::atomic::{AtomicU64, Ordering},
    time::{SystemTime, UNIX_EPOCH},
};

use ara_client::{
    control_client::{ControlBridge, ControlEndpoint},
    daemon::{PeerMesh, open_daemon_service, serve_daemon_connection},
    ipc::{
        C7IncomingFrame, encode_c7_request, encode_c7_v2_request, encode_c7_v2_response,
        encode_c7_v3_request, encode_c7_v3_response, read_c7_frame_buffered, read_c7_response,
        read_c7_v2_response, read_c7_v3_response, write_c7_frame,
    },
};
use ara_control::{ControlConfig, ControlState, MemStore, RateLimitConfig, Store, build_router};
use ara_identity::DeviceKey;
use ara_proto::{
    ErrorCode, SessionId,
    ipc::{
        Body, Command, MAX_REQUEST_LEN, MAX_RESPONSE_LEN,
        v2::{BodyV2, CommandV2, RequestRange, SetPeerFileGrant, VersionInfo},
        v3::{BodyV3, CommandV3, CreateRoomV3},
    },
};
use bytes::{Bytes, BytesMut};
use tokio::net::TcpListener;

static SEQ: AtomicU64 = AtomicU64::new(1);

fn temp_dir(tag: &str) -> PathBuf {
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("ara-imp11-{tag}-{}-{n}", std::process::id()));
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

async fn spawn_control() -> (SocketAddr, DeviceKey, tokio::task::JoinHandle<()>) {
    let auth = DeviceKey::from_seed(&[0x51; 32]);
    let auth_copy = DeviceKey::from_seed(&[0x51; 32]);
    let mut cfg = ControlConfig::new("test", auth, [0x52; 32]);
    cfg.isolated_development = true;
    cfg.rate_limit = RateLimitConfig {
        api_per_second: std::num::NonZeroU32::new(1_000).unwrap(),
        api_burst: std::num::NonZeroU32::new(2_000).unwrap(),
        join_per_minute: std::num::NonZeroU32::new(1_000).unwrap(),
        join_burst: std::num::NonZeroU32::new(1_000).unwrap(),
    };
    cfg.clock = std::sync::Arc::new(unix_now);
    let state = ControlState::new(Store::Memory(MemStore::new()), cfg);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, build_router(state)).await;
    });
    (addr, auth_copy, handle)
}

#[tokio::test]
async fn legacy_v2_client_and_create_room_v3_replay_dedup_against_v3_daemon() {
    let (ctrl_addr, auth_key, ctrl_task) = spawn_control().await;
    let dir = temp_dir("daemon");
    let ep = ControlEndpoint::parse(&format!("http://{ctrl_addr}")).unwrap();
    let control = std::sync::Arc::new(
        ControlBridge::connect(&dir, ep, "owner", Some(auth_key.peer_id()))
            .await
            .unwrap(),
    );
    let mesh = PeerMesh::bind_for_control_with_opts(&control, 0, None, None, false).unwrap();
    let (service, principal) = open_daemon_service(&dir).unwrap();

    // 1. Legacy v2 client works end-to-end against v3 daemon.
    let (mut cli, srv) = tokio::io::duplex(16 * 1024);
    let s1 = tokio::spawn(serve_daemon_connection(
        srv,
        service.clone(),
        principal,
        SessionId([1; 16]),
        1,
        control.clone(),
        mesh.clone(),
    ));

    let alloc = encode_c7_v2_request(1, CommandV2::AllocateRequestRange(32)).unwrap();
    write_c7_frame(&mut cli, &alloc, MAX_REQUEST_LEN)
        .await
        .unwrap();
    let (id, body) = read_c7_v2_response(&mut cli).await.unwrap();
    assert_eq!(id, 1);
    assert!(matches!(body, BodyV2::RequestRange(_)));

    let create_v1 = encode_c7_request(2, Command::CreateRoom("legacy".to_owned())).unwrap();
    write_c7_frame(&mut cli, &create_v1, MAX_REQUEST_LEN)
        .await
        .unwrap();
    let (id, body) = read_c7_response(&mut cli).await.unwrap();
    assert_eq!(id, 2);
    assert!(matches!(body, Body::RoomCode(_)));

    let id_v2 = encode_c7_v2_request(3, CommandV2::GetIdentityInfo(())).unwrap();
    write_c7_frame(&mut cli, &id_v2, MAX_REQUEST_LEN)
        .await
        .unwrap();
    let (id, body) = read_c7_v2_response(&mut cli).await.unwrap();
    assert_eq!(id, 3);
    assert!(matches!(body, BodyV2::IdentityInfo(i) if i.is_room_owner));

    // Legacy SetPeerFileGrant ttl_secs=0 keeps 1-hour self-grant behavior.
    let grant_v2 = encode_c7_v2_request(
        4,
        CommandV2::SetPeerFileGrant(SetPeerFileGrant {
            peer_id: Bytes::from_static(&[0u8; 32]),
            allow_files: true,
            ttl_secs: 0,
        }),
    )
    .unwrap();
    write_c7_frame(&mut cli, &grant_v2, MAX_REQUEST_LEN)
        .await
        .unwrap();
    let (id, body) = read_c7_v2_response(&mut cli).await.unwrap();
    assert_eq!(id, 4);
    assert_eq!(body, BodyV2::Success(()));
    assert!(control.local_allow_files());

    let pol_v2 = encode_c7_v2_request(5, CommandV2::GetPolicyState(())).unwrap();
    write_c7_frame(&mut cli, &pol_v2, MAX_REQUEST_LEN)
        .await
        .unwrap();
    assert!(matches!(
        read_c7_v2_response(&mut cli).await.unwrap().1,
        BodyV2::PolicyState(_)
    ));

    let sub = encode_c7_request(6, Command::SubscribeTelemetry(1)).unwrap();
    write_c7_frame(&mut cli, &sub, MAX_REQUEST_LEN)
        .await
        .unwrap();
    assert_eq!(
        read_c7_response(&mut cli).await.unwrap().1,
        Body::Success(())
    );

    // 2. CreateRoomV3 same-session retry returns exact same RoomCode (no double room).
    let cr3 = encode_c7_v3_request(
        7,
        CommandV3::CreateRoomV3(CreateRoomV3 {
            room_name: "sub-lab".to_owned(),
            subnet_cidr: Some("10.200.0.0/24".to_owned()),
        }),
    )
    .unwrap();
    write_c7_frame(&mut cli, &cr3, MAX_REQUEST_LEN)
        .await
        .unwrap();
    let (id, body1) = read_c7_v3_response(&mut cli).await.unwrap();
    assert_eq!(id, 7);
    let BodyV3::RoomCode(code1) = body1 else {
        panic!("expected RoomCode, got {body1:?}");
    };
    write_c7_frame(&mut cli, &cr3, MAX_REQUEST_LEN)
        .await
        .unwrap();
    let (id, body2) = read_c7_v3_response(&mut cli).await.unwrap();
    assert_eq!(id, 7);
    assert_eq!(body2, BodyV3::RoomCode(code1));

    let iv3 = encode_c7_v3_request(8, CommandV3::GetIdentityInfoV3(())).unwrap();
    write_c7_frame(&mut cli, &iv3, MAX_REQUEST_LEN)
        .await
        .unwrap();
    let (_, body_iv3) = read_c7_v3_response(&mut cli).await.unwrap();
    let BodyV3::IdentityInfoV3(info) = body_iv3 else {
        panic!("expected IdentityInfoV3, got {body_iv3:?}");
    };
    assert_eq!(info.subnet_cidr.as_deref(), Some("10.200.0.0/24"));
    assert!(info.is_room_owner);

    drop(cli);
    let _ = s1.await;
    drop(service);

    // 3. Reload persisted C7Service (simulating daemon restart) -> replay returns Expired (C7W1 preserved).
    let (service2, principal2) = open_daemon_service(&dir).unwrap();
    let (mut cli2, srv2) = tokio::io::duplex(16 * 1024);
    let s2 = tokio::spawn(serve_daemon_connection(
        srv2,
        service2,
        principal2,
        SessionId([2; 16]),
        2,
        control.clone(),
        mesh.clone(),
    ));
    write_c7_frame(&mut cli2, &cr3, MAX_REQUEST_LEN)
        .await
        .unwrap();
    let (id, replayed) = read_c7_v3_response(&mut cli2).await.unwrap();
    assert_eq!(id, 7);
    assert_eq!(replayed, BodyV3::Error(ErrorCode::Expired as i32));
    drop(cli2);
    let _ = s2.await;

    mesh.shutdown();
    ctrl_task.abort();
    let _ = fs::remove_dir_all(dir);
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn cli_up_subnet_attach_rejects_v2_daemon_and_accepts_v3_daemon() {
    use ara_client::ipc::FullUnixServer;

    async fn serve_mock(
        sock: PathBuf,
        ipc_max: u32,
        expect_v3: bool,
    ) -> tokio::task::JoinHandle<bool> {
        let srv = FullUnixServer::bind(Some(sock), None).unwrap();
        tokio::spawn(async move {
            let Some((_, mut stream, _, _)) = srv.accept_connection().await.unwrap() else {
                return false;
            };
            let mut buf = BytesMut::new();
            let mut saw_v3 = false;
            while let Ok(Some(frame)) = read_c7_frame_buffered(&mut stream, &mut buf).await {
                match frame {
                    C7IncomingFrame::V2(id, CommandV2::AllocateRequestRange(n)) => {
                        let r = encode_c7_v2_response(
                            id,
                            BodyV2::RequestRange(RequestRange {
                                start: id + 1,
                                end_inclusive: id + u64::from(n),
                            }),
                        )
                        .unwrap();
                        let _ = write_c7_frame(&mut stream, &r, MAX_RESPONSE_LEN).await;
                    }
                    C7IncomingFrame::V2(id, CommandV2::GetVersionInfo(())) => {
                        let r = encode_c7_v2_response(
                            id,
                            BodyV2::VersionInfo(VersionInfo {
                                component: "client".to_owned(),
                                component_version: "0.2.7".to_owned(),
                                ipc_min: 1,
                                ipc_max,
                                control_api_min: 1,
                                control_api_max: 2,
                                update_available: None,
                            }),
                        )
                        .unwrap();
                        let _ = write_c7_frame(&mut stream, &r, MAX_RESPONSE_LEN).await;
                    }
                    C7IncomingFrame::V3(id, CommandV3::CreateRoomV3(req)) if expect_v3 => {
                        saw_v3 = req.subnet_cidr.as_deref() == Some("10.200.0.0/24");
                        let r = encode_c7_v3_response(id, BodyV3::RoomCode("654321".to_owned()))
                            .unwrap();
                        let _ = write_c7_frame(&mut stream, &r, MAX_RESPONSE_LEN).await;
                    }
                    _ => break,
                }
            }
            saw_v3
        })
    }

    let dir = temp_dir("cli");
    let v2_sock = dir.join("v2.sock");
    let v3_sock = dir.join("v3.sock");
    let t_v2 = serve_mock(v2_sock.clone(), 2, false).await;
    let bin = env!("CARGO_BIN_EXE_ara-client");
    let my_pid = std::process::id().to_string();
    let v2_sock_s = v2_sock.to_string_lossy().into_owned();
    let out_v2 = tokio::task::spawn_blocking(move || {
        StdCommand::new(bin)
            .args([
                "up",
                "--daemon-pid",
                &my_pid,
                "--socket-path",
                &v2_sock_s,
                "--create-room",
                "lab",
                "--subnet",
                "10.200.0.0/24",
            ])
            .output()
            .unwrap()
    })
    .await
    .unwrap();
    assert!(!out_v2.status.success());
    assert!(
        String::from_utf8_lossy(&out_v2.stderr).contains("v3"),
        "stderr={}",
        String::from_utf8_lossy(&out_v2.stderr)
    );
    let _ = t_v2.await;

    let t_v3 = serve_mock(v3_sock.clone(), 3, true).await;
    let my_pid = std::process::id().to_string();
    let v3_sock_s = v3_sock.to_string_lossy().into_owned();
    let out_v3 = tokio::task::spawn_blocking(move || {
        StdCommand::new(bin)
            .args([
                "up",
                "--daemon-pid",
                &my_pid,
                "--socket-path",
                &v3_sock_s,
                "--create-room",
                "lab",
                "--subnet",
                "10.200.0.0/24",
            ])
            .output()
            .unwrap()
    })
    .await
    .unwrap();
    assert!(
        out_v3.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out_v3.stderr)
    );
    assert!(String::from_utf8_lossy(&out_v3.stdout).contains("room_code=654321"));
    assert!(t_v3.await.unwrap());
    let _ = fs::remove_dir_all(dir);
}

#[cfg(windows)]
#[tokio::test]
async fn cli_up_subnet_attach_rejects_v2_daemon_and_accepts_v3_daemon() {
    use ara_client::ipc::FullPipeServer;

    async fn serve_mock(
        pipe_name: String,
        ipc_max: u32,
        expect_v3: bool,
    ) -> tokio::task::JoinHandle<bool> {
        let mut srv = FullPipeServer::bind(Some(pipe_name), None).unwrap();
        tokio::spawn(async move {
            let Some((_, mut stream, _, _)) = srv.accept_connection().await.unwrap() else {
                return false;
            };
            let mut buf = BytesMut::new();
            let mut saw_v3 = false;
            while let Ok(Some(frame)) = read_c7_frame_buffered(&mut stream, &mut buf).await {
                match frame {
                    C7IncomingFrame::V2(id, CommandV2::AllocateRequestRange(n)) => {
                        let r = encode_c7_v2_response(
                            id,
                            BodyV2::RequestRange(RequestRange {
                                start: id + 1,
                                end_inclusive: id + u64::from(n),
                            }),
                        )
                        .unwrap();
                        let _ = write_c7_frame(&mut stream, &r, MAX_RESPONSE_LEN).await;
                    }
                    C7IncomingFrame::V2(id, CommandV2::GetVersionInfo(())) => {
                        let r = encode_c7_v2_response(
                            id,
                            BodyV2::VersionInfo(VersionInfo {
                                component: "client".to_owned(),
                                component_version: "0.2.7".to_owned(),
                                ipc_min: 1,
                                ipc_max,
                                control_api_min: 1,
                                control_api_max: 2,
                                update_available: None,
                            }),
                        )
                        .unwrap();
                        let _ = write_c7_frame(&mut stream, &r, MAX_RESPONSE_LEN).await;
                    }
                    C7IncomingFrame::V3(id, CommandV3::CreateRoomV3(req)) if expect_v3 => {
                        saw_v3 = req.subnet_cidr.as_deref() == Some("10.200.0.0/24");
                        let r = encode_c7_v3_response(id, BodyV3::RoomCode("654321".to_owned()))
                            .unwrap();
                        let _ = write_c7_frame(&mut stream, &r, MAX_RESPONSE_LEN).await;
                    }
                    _ => break,
                }
            }
            saw_v3
        })
    }

    let pid = std::process::id();
    let v2_pipe = format!(r"\\.\pipe\ara-imp11-v2-{pid}");
    let v3_pipe = format!(r"\\.\pipe\ara-imp11-v3-{pid}");
    let t_v2 = serve_mock(v2_pipe.clone(), 2, false).await;
    let bin = env!("CARGO_BIN_EXE_ara-client");
    let my_pid = pid.to_string();
    let out_v2 = tokio::task::spawn_blocking(move || {
        StdCommand::new(bin)
            .args([
                "up",
                "--daemon-pid",
                &my_pid,
                "--pipe-name",
                &v2_pipe,
                "--create-room",
                "lab",
                "--subnet",
                "10.200.0.0/24",
            ])
            .output()
            .unwrap()
    })
    .await
    .unwrap();
    assert!(!out_v2.status.success());
    assert!(
        String::from_utf8_lossy(&out_v2.stderr).contains("v3"),
        "stderr={}",
        String::from_utf8_lossy(&out_v2.stderr)
    );
    let _ = t_v2.await;

    let t_v3 = serve_mock(v3_pipe.clone(), 3, true).await;
    let my_pid = pid.to_string();
    let out_v3 = tokio::task::spawn_blocking(move || {
        StdCommand::new(bin)
            .args([
                "up",
                "--daemon-pid",
                &my_pid,
                "--pipe-name",
                &v3_pipe,
                "--create-room",
                "lab",
                "--subnet",
                "10.200.0.0/24",
            ])
            .output()
            .unwrap()
    })
    .await
    .unwrap();
    assert!(
        out_v3.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out_v3.stderr)
    );
    assert!(String::from_utf8_lossy(&out_v3.stdout).contains("room_code=654321"));
    assert!(t_v3.await.unwrap());
}

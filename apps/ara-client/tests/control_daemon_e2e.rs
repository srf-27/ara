//! Integration tests for `ControlBridge`, `device-key.bin`, `DaemonBackend` room sync,
//! and cryptographic/HTTP rejection invariants over a real loopback TCP listener.

#![cfg(any(target_os = "linux", windows))]

use std::{
    fs,
    net::SocketAddr,
    path::PathBuf,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::{SystemTime, UNIX_EPOCH},
};

use ara_client::{
    control_client::{
        ControlBridge, ControlEndpoint, MAX_HTTP_BODY_BYTES, PollOutcome, open_or_create_device_key,
    },
    daemon::{DaemonBackend, open_daemon_service, serve_daemon_connection},
    ipc::{C7Backend, encode_c7_request, read_c7_response, write_c7_frame},
};
use ara_identity::DeviceKey;
use ara_proto::{
    ErrorCode, PeerId, SessionId,
    control::{Member, NetworkSnapshot},
    ipc::{Body, Command, MAX_REQUEST_LEN, PathKind},
};
use bytes::Bytes;
use prost::Message;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
};

static SEQ: AtomicU64 = AtomicU64::new(1);

fn temp_state_dir(tag: &str) -> PathBuf {
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let dir =
        std::env::temp_dir().join(format!("ara-ctrl-daemon-{tag}-{}-{n}", std::process::id()));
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

fn sign_frame_acl(
    authority: &DeviceKey,
    network_id: [u8; 16],
    version: u64,
    expires_at: u64,
    members: Vec<(PeerId, [u8; 4])>,
    allow_files: bool,
) -> Vec<u8> {
    let snap = NetworkSnapshot {
        network_id: Bytes::copy_from_slice(&network_id),
        version,
        expires_at_unix_secs: expires_at,
        members: members
            .into_iter()
            .map(|(id, ip)| Member {
                peer_id: Bytes::copy_from_slice(&id.0),
                virtual_ip: Bytes::copy_from_slice(&ip),
                allow_files,
            })
            .collect(),
        subnet_cidr: None,
        denied_pairs: Vec::new(),
    };
    authority.sign_snapshot(&snap).unwrap().encode_to_vec()
}

fn sign_frame(
    authority: &DeviceKey,
    network_id: [u8; 16],
    version: u64,
    expires_at: u64,
    members: Vec<(PeerId, [u8; 4])>,
) -> Vec<u8> {
    sign_frame_acl(authority, network_id, version, expires_at, members, true)
}

struct StubState {
    authority: DeviceKey,
    network_id: [u8; 16],
    registered_peer: Option<PeerId>,
    auth_token: [u8; 16],
    room_code: String,
    use_chunked_poll: bool,
    poll_override: Option<(u16, Vec<u8>)>,
    create_override: Option<(u16, String)>,
}

fn chunk_encode(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let half = data.len() / 2;
    for part in [&data[..half], &data[half..]] {
        if !part.is_empty() {
            out.extend_from_slice(format!("{:x}\r\n", part.len()).as_bytes());
            out.extend_from_slice(part);
            out.extend_from_slice(b"\r\n");
        }
    }
    out.extend_from_slice(b"0\r\n\r\n");
    out
}

async fn spawn_stub(state: Arc<Mutex<StubState>>) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let st = state.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 8192];
                let mut total = 0usize;
                loop {
                    let Ok(n) = stream.read(&mut buf[total..]).await else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    total += n;
                    if let Some(hdr_end) = buf[..total].windows(4).position(|w| w == b"\r\n\r\n") {
                        let hdr = String::from_utf8_lossy(&buf[..hdr_end]).into_owned();
                        let cl = hdr
                            .lines()
                            .find_map(|l| {
                                let (k, v) = l.split_once(':')?;
                                k.trim()
                                    .eq_ignore_ascii_case("content-length")
                                    .then(|| v.trim().parse::<usize>().ok())
                                    .flatten()
                            })
                            .unwrap_or(0);
                        if total >= hdr_end + 4 + cl {
                            let req_line = hdr.lines().next().unwrap_or("");
                            let mut parts = req_line.split_whitespace();
                            let method = parts.next().unwrap_or("");
                            let path = parts.next().unwrap_or("");
                            let body = &buf[hdr_end + 4..hdr_end + 4 + cl];
                            let (status, content_type, resp_body, chunked) = {
                                let mut g = st.lock().unwrap();
                                match (method, path) {
                                    ("POST", "/v1/devices") => {
                                        let v: serde_json::Value =
                                            serde_json::from_slice(body).unwrap();
                                        let peer_hex = v["peer_id"].as_str().unwrap();
                                        let peer_bytes: [u8; 32] =
                                            hex::decode(peer_hex).unwrap().try_into().unwrap();
                                        g.registered_peer = Some(PeerId(peer_bytes));
                                        let payload = serde_json::json!({
                                            "peer_id": peer_hex,
                                            "auth_token": hex::encode(g.auth_token),
                                            "authority_peer_id": hex::encode(g.authority.peer_id().0),
                                            "registered_at_unix_secs": unix_now(),
                                        });
                                        (
                                            201u16,
                                            "application/json",
                                            serde_json::to_vec(&payload).unwrap(),
                                            false,
                                        )
                                    }
                                    ("POST", "/v1/rooms") => {
                                        if let Some((code, body_s)) = g.create_override.take() {
                                            (code, "application/json", body_s.into_bytes(), false)
                                        } else {
                                            let peer = g.registered_peer.unwrap();
                                            let frame = sign_frame(
                                                &g.authority,
                                                g.network_id,
                                                1,
                                                unix_now() + 300,
                                                vec![(peer, [100, 64, 0, 1])],
                                            );
                                            let payload = serde_json::json!({
                                                "network_id": hex::encode(g.network_id),
                                                "room_name": "Real Room",
                                                "room_code": g.room_code,
                                                "room_code_expires_at_unix_secs": unix_now() + 900,
                                                "subnet_cidr": "100.64.0.0/24",
                                                "virtual_ip": "100.64.0.1",
                                                "snapshot": {
                                                    "network_id": hex::encode(g.network_id),
                                                    "authority_peer_id": hex::encode(g.authority.peer_id().0),
                                                    "version": 1,
                                                    "issued_at_unix_secs": unix_now(),
                                                    "refresh_after_unix_secs": unix_now() + 120,
                                                    "expires_at_unix_secs": unix_now() + 300,
                                                    "signed_snapshot_hex": hex::encode(frame),
                                                }
                                            });
                                            (
                                                201u16,
                                                "application/json",
                                                serde_json::to_vec(&payload).unwrap(),
                                                false,
                                            )
                                        }
                                    }
                                    ("POST", "/v1/rooms/join") => {
                                        let v: serde_json::Value =
                                            serde_json::from_slice(body).unwrap();
                                        let code = v["room_code"].as_str().unwrap();
                                        if code != g.room_code {
                                            (
                                                404u16,
                                                "application/json",
                                                serde_json::to_vec(&serde_json::json!({
                                                    "error_code": ErrorCode::NotFound as i32,
                                                    "error": "NOT_FOUND",
                                                    "message": "bad code"
                                                }))
                                                .unwrap(),
                                                false,
                                            )
                                        } else {
                                            let peer = g.registered_peer.unwrap();
                                            let other = DeviceKey::from_seed(&[0x55; 32]).peer_id();
                                            let frame = sign_frame(
                                                &g.authority,
                                                g.network_id,
                                                4,
                                                unix_now() + 300,
                                                vec![
                                                    (other, [100, 64, 0, 1]),
                                                    (peer, [100, 64, 0, 2]),
                                                ],
                                            );
                                            let payload = serde_json::json!({
                                                "network_id": hex::encode(g.network_id),
                                                "room_name": "Joined Room",
                                                "virtual_ip": "100.64.0.2",
                                                "snapshot": {
                                                    "network_id": hex::encode(g.network_id),
                                                    "authority_peer_id": hex::encode(g.authority.peer_id().0),
                                                    "version": 2,
                                                    "issued_at_unix_secs": unix_now(),
                                                    "refresh_after_unix_secs": unix_now() + 120,
                                                    "expires_at_unix_secs": unix_now() + 300,
                                                    "signed_snapshot_hex": hex::encode(frame),
                                                }
                                            });
                                            (
                                                200u16,
                                                "application/json",
                                                serde_json::to_vec(&payload).unwrap(),
                                                false,
                                            )
                                        }
                                    }
                                    ("GET", p)
                                        if p.split('?')
                                            .next()
                                            .unwrap_or(p)
                                            .ends_with("/snapshots/latest.pb") =>
                                    {
                                        if let Some((code, bytes)) = g.poll_override.take() {
                                            (
                                                code,
                                                "application/octet-stream",
                                                bytes,
                                                g.use_chunked_poll,
                                            )
                                        } else {
                                            (404u16, "application/json", b"{}".to_vec(), false)
                                        }
                                    }
                                    _ => (404u16, "application/json", b"{}".to_vec(), false),
                                }
                            };
                            let framing = if chunked {
                                "Transfer-Encoding: chunked\r\n".to_owned()
                            } else {
                                format!("Content-Length: {}\r\n", resp_body.len())
                            };
                            let head = format!(
                                "HTTP/1.1 {status} OK\r\nContent-Type: {content_type}\r\n{framing}Connection: close\r\n\r\n"
                            );
                            let _ = stream.write_all(head.as_bytes()).await;
                            let out_body = if chunked {
                                chunk_encode(&resp_body)
                            } else {
                                resp_body
                            };
                            let _ = stream.write_all(&out_body).await;
                            let _ = stream.flush().await;
                            return;
                        }
                    }
                    if total == buf.len() {
                        return;
                    }
                }
            });
        }
    });
    (addr, task)
}

#[test]
fn endpoint_and_device_key_reject_unsafe_inputs() {
    assert!(ControlEndpoint::parse("http://127.0.0.1:8080").is_ok());
    assert!(ControlEndpoint::parse("http://[::1]:8080/").is_ok());
    assert!(ControlEndpoint::parse("https://127.0.0.1:8080").is_ok());
    assert!(ControlEndpoint::parse("https://ctrl.example.com").is_ok());
    for bad in [
        "",
        "ftp://127.0.0.1:8080",
        "http://1.1.1.1:8080",
        "http://example.com:8080",
        "http://127.0.0.1:0",
        "http://127.0.0.1:8080/v1",
        "http://user@127.0.0.1:8080",
        "http://127.0.0.1:8080?x=1",
    ] {
        assert!(ControlEndpoint::parse(bad).is_err(), "must reject {bad}");
    }

    let dir = temp_state_dir("devkey");
    let k1 = open_or_create_device_key(&dir).unwrap();
    let k2 = open_or_create_device_key(&dir).unwrap();
    assert_eq!(k1.peer_id(), k2.peer_id());

    let kp = dir.join("device-key.bin");
    let mut raw = fs::read(&kp).unwrap();
    assert_eq!(raw.len(), 68);
    raw[67] ^= 0xff;
    fs::write(&kp, raw).unwrap();
    assert_eq!(
        open_or_create_device_key(&dir).err(),
        Some(ErrorCode::Crypto)
    );

    #[cfg(unix)]
    {
        let decoy = dir.join("decoy.bin");
        fs::write(&decoy, [0u8; 68]).unwrap();
        fs::remove_file(&kp).unwrap();
        std::os::unix::fs::symlink(&decoy, &kp).unwrap();
        assert_eq!(
            open_or_create_device_key(&dir).err(),
            Some(ErrorCode::Forbidden)
        );
    }
    let _ = fs::remove_dir_all(dir);
}

#[tokio::test]
async fn control_bridge_verifies_signatures_rejects_attacks_and_syncs_daemon() {
    let dir = temp_state_dir("bridge");
    let authority = DeviceKey::from_seed(&[0x11; 32]);
    let authority_id = authority.peer_id();
    let rogue = DeviceKey::from_seed(&[0x99; 32]);
    let other_peer = DeviceKey::from_seed(&[0x55; 32]).peer_id();
    let net_id = [0x33; 16];

    let stub = Arc::new(Mutex::new(StubState {
        authority: DeviceKey::from_seed(&[0x11; 32]),
        network_id: net_id,
        registered_peer: None,
        auth_token: [0xaa; 16],
        room_code: "042199".to_owned(),
        use_chunked_poll: false,
        poll_override: None,
        create_override: None,
    }));
    let (addr, server_task) = spawn_stub(stub.clone()).await;
    let endpoint = ControlEndpoint::parse(&format!("http://{addr}")).unwrap();

    // Wrong pinned authority must fail closed at connect time.
    assert_eq!(
        ControlBridge::connect(&dir, endpoint.clone(), "node-a", Some(rogue.peer_id()))
            .await
            .err(),
        Some(ErrorCode::Unauthenticated)
    );

    let bridge = Arc::new(
        ControlBridge::connect(&dir, endpoint, "node-a", Some(authority_id))
            .await
            .unwrap(),
    );
    let self_id = bridge.self_peer_id();

    // Drive real serve_daemon_connection over duplex stream with zero mocks.
    let (service, principal) = open_daemon_service(&dir).unwrap();
    let (mut client, server) = tokio::io::duplex(64 * 1024);
    let mesh = ara_client::daemon::PeerMesh::bind_for_control(&bridge).unwrap();
    let srv_task = tokio::spawn(serve_daemon_connection(
        server,
        service.clone(),
        principal,
        SessionId([0x77; 16]),
        1,
        bridge.clone(),
        mesh,
    ));

    // CreateRoom succeeds and returns 6-digit code; room code not persisted in journal.
    let req = encode_c7_request(1, Command::CreateRoom("Real Room".to_owned())).unwrap();
    write_c7_frame(&mut client, &req, MAX_REQUEST_LEN)
        .await
        .unwrap();
    let (id, Body::RoomCode(code)) = read_c7_response(&mut client).await.unwrap() else {
        panic!("expected RoomCode");
    };
    assert_eq!((id, code.as_str()), (1, "042199"));
    let journal = fs::read(dir.join("c7-write-journal.bin")).unwrap();
    assert!(!journal.windows(6).any(|w| w == b"042199"));

    // Wrong JoinRoom code fails with NotFound.
    let bad_join = encode_c7_request(2, Command::JoinRoom("000000".to_owned())).unwrap();
    write_c7_frame(&mut client, &bad_join, MAX_REQUEST_LEN)
        .await
        .unwrap();
    assert_eq!(
        read_c7_response(&mut client).await.unwrap(),
        (2, Body::Error(ErrorCode::NotFound as i32))
    );

    // 1. Valid chunked v2 poll discovers remote peer as honest Offline (self excluded).
    let valid_v2 = sign_frame(
        &authority,
        net_id,
        2,
        unix_now() + 300,
        vec![(self_id, [100, 64, 0, 1]), (other_peer, [100, 64, 0, 2])],
    );
    {
        let mut g = stub.lock().unwrap();
        g.use_chunked_poll = true;
        g.poll_override = Some((200, valid_v2.clone()));
    }
    match bridge.poll_latest_snapshot().await.unwrap() {
        PollOutcome::Updated {
            epoch,
            room_name,
            peers,
        } => {
            assert_eq!(Some(epoch), bridge.active_room_epoch());
            assert_eq!(room_name, "Real Room");
            assert_eq!(peers, vec![other_peer]);
            let mut svc = service.lock().await;
            let backend: &mut DaemonBackend = svc.backend_mut();
            backend.apply_verified_peers(&room_name, peers).unwrap();
            let snap = backend.snapshot();
            assert_eq!(snap.peers.len(), 1);
            assert_eq!(snap.peers[0].peer_id.as_ref(), other_peer.0.as_slice());
            assert_eq!(snap.peers[0].path, PathKind::Offline as i32);
            assert_eq!(snap.peers[0].rtt_ms, 0);
            assert_eq!(snap.peers[0].jitter_ms, 0);
            assert_eq!(snap.peers[0].loss_ppm, 0);
        }
        other => panic!("expected Updated, got {other:?}"),
    }

    // 2. Identical poll is Unchanged (no spurious version bump).
    {
        let mut g = stub.lock().unwrap();
        g.use_chunked_poll = false;
        g.poll_override = Some((200, valid_v2));
    }
    assert!(matches!(
        bridge.poll_latest_snapshot().await.unwrap(),
        PollOutcome::Unchanged
    ));

    // 3. Tampered signature rejected with Unauthenticated.
    let mut tampered = sign_frame(
        &authority,
        net_id,
        3,
        unix_now() + 300,
        vec![(self_id, [100, 64, 0, 1])],
    );
    let last = tampered.len() - 1;
    tampered[last] ^= 0xff;
    stub.lock().unwrap().poll_override = Some((200, tampered));
    assert_eq!(
        bridge.poll_latest_snapshot().await.unwrap_err(),
        ErrorCode::Unauthenticated
    );

    // 4. Authority swap (signed by rogue key) rejected.
    let rogue_frame = sign_frame(
        &rogue,
        net_id,
        3,
        unix_now() + 300,
        vec![(self_id, [100, 64, 0, 1])],
    );
    stub.lock().unwrap().poll_override = Some((200, rogue_frame));
    assert_eq!(
        bridge.poll_latest_snapshot().await.unwrap_err(),
        ErrorCode::Unauthenticated
    );

    // 5. Wrong network_id rejected with Forbidden.
    let wrong_net = sign_frame(
        &authority,
        [0xee; 16],
        3,
        unix_now() + 300,
        vec![(self_id, [100, 64, 0, 1])],
    );
    stub.lock().unwrap().poll_override = Some((200, wrong_net));
    assert_eq!(
        bridge.poll_latest_snapshot().await.unwrap_err(),
        ErrorCode::Forbidden
    );

    // 6. Rollback (different bytes at lower version=1) rejected with Rollback.
    let rollback = sign_frame(
        &authority,
        net_id,
        1,
        unix_now() + 300,
        vec![(self_id, [100, 64, 0, 1])],
    );
    stub.lock().unwrap().poll_override = Some((200, rollback));
    assert_eq!(
        bridge.poll_latest_snapshot().await.unwrap_err(),
        ErrorCode::Rollback
    );

    // 7. Oversize response (> MAX_HTTP_BODY_BYTES) rejected with InvalidLength.
    stub.lock().unwrap().poll_override = Some((200, vec![0u8; MAX_HTTP_BODY_BYTES + 1]));
    assert_eq!(
        bridge.poll_latest_snapshot().await.unwrap_err(),
        ErrorCode::InvalidLength
    );

    // 8. Self-revocation in valid higher-version snapshot clears room.
    let revoked = sign_frame(
        &authority,
        net_id,
        3,
        unix_now() + 300,
        vec![(other_peer, [100, 64, 0, 2])],
    );
    stub.lock().unwrap().poll_override = Some((200, revoked));
    assert!(matches!(
        bridge.poll_latest_snapshot().await.unwrap(),
        PollOutcome::SelfRevoked { .. }
    ));

    // 9. JoinRoom with strictly higher snapshot version=4 succeeds, then expired version=4 poll clears room.
    stub.lock().unwrap().poll_override = None;
    let good_join = encode_c7_request(3, Command::JoinRoom("042199".to_owned())).unwrap();
    write_c7_frame(&mut client, &good_join, MAX_REQUEST_LEN)
        .await
        .unwrap();
    assert_eq!(
        read_c7_response(&mut client).await.unwrap(),
        (3, Body::Success(()))
    );
    let expired = sign_frame(
        &authority,
        net_id,
        5,
        unix_now().saturating_sub(10),
        vec![(self_id, [100, 64, 0, 2])],
    );
    stub.lock().unwrap().poll_override = Some((200, expired));
    assert!(matches!(
        bridge.poll_latest_snapshot().await.unwrap(),
        PollOutcome::Expired { .. }
    ));

    // 10. LeaveRoom via C7 works cleanly.
    let leave = encode_c7_request(4, Command::LeaveRoom(())).unwrap();
    write_c7_frame(&mut client, &leave, MAX_REQUEST_LEN)
        .await
        .unwrap();
    assert_eq!(
        read_c7_response(&mut client).await.unwrap(),
        (4, Body::Success(()))
    );

    drop(client);
    let _ = srv_task.await;
    server_task.abort();

    // 11. Persisted control-session.bin authority pin rejects authority swap on reconnect
    // even when caller omits explicit pinned_authority.
    let rogue_stub = Arc::new(Mutex::new(StubState {
        authority: DeviceKey::from_seed(&[0x99; 32]),
        network_id: net_id,
        registered_peer: None,
        auth_token: [0xcc; 16],
        room_code: "042199".to_owned(),
        use_chunked_poll: false,
        poll_override: None,
        create_override: None,
    }));
    let (rogue_addr, rogue_task) = spawn_stub(rogue_stub).await;
    // Reuse exact same state_dir and overwrite cached URL to point at rogue_addr with original authority.
    let sess_bytes = std::fs::read(dir.join("control-session.bin")).unwrap();
    let old_url = format!("http://{addr}");
    let new_url = format!("http://{rogue_addr}");
    let mut rebuilt = Vec::new();
    rebuilt.extend_from_slice(b"ACS1");
    rebuilt.extend_from_slice(&(new_url.len() as u16).to_be_bytes());
    rebuilt.extend_from_slice(new_url.as_bytes());
    rebuilt.extend_from_slice(&sess_bytes[6 + old_url.len()..sess_bytes.len() - 32]);
    let h = blake3::hash(&rebuilt);
    rebuilt.extend_from_slice(h.as_bytes());
    fs::write(dir.join("control-session.bin"), rebuilt).unwrap();
    let rogue_ep = ControlEndpoint::parse(&new_url).unwrap();
    assert_eq!(
        ControlBridge::connect(&dir, rogue_ep, "node-a", None)
            .await
            .err(),
        Some(ErrorCode::Unauthenticated)
    );
    rogue_task.abort();
    let _ = fs::remove_dir_all(dir);
}

#[tokio::test]
async fn control_bridge_cross_version_connect_and_conflict_rejection() {
    async fn spawn_version_mock(
        version_json: &'static str,
    ) -> (SocketAddr, tokio::task::JoinHandle<()>) {
        let authority = DeviceKey::from_seed(&[0x77; 32]);
        let auth_hex = hex::encode(authority.peer_id().0);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = listener.accept().await else {
                    break;
                };
                let auth_hex = auth_hex.clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let Ok(n) = s.read(&mut buf).await else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let first = req.lines().next().unwrap_or("");
                    let (status, body) = if first.starts_with("POST /v1/devices ") {
                        let json_start = req.find("\r\n\r\n").map(|i| i + 4).unwrap_or(req.len());
                        let parsed: serde_json::Value =
                            serde_json::from_str(&req[json_start..]).unwrap_or_default();
                        let pid = parsed["peer_id"].as_str().unwrap_or("");
                        (
                            "201 Created",
                            serde_json::json!({
                                "peer_id": pid,
                                "auth_token": hex::encode([0x11u8; 16]),
                                "authority_peer_id": auth_hex,
                            })
                            .to_string(),
                        )
                    } else if first.starts_with("GET /v1/version ") {
                        ("200 OK", version_json.to_owned())
                    } else {
                        ("404 Not Found", "{}".to_owned())
                    };
                    let resp = format!(
                        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = s.write_all(resp.as_bytes()).await;
                });
            }
        });
        (addr, task)
    }

    // Compatible cross-version server (control 0.9.0, API 1..=2 vs client 1..=2).
    let (ok_addr, ok_task) =
        spawn_version_mock(r#"{"component":"control","version":"0.9.0","api_min":1,"api_max":2}"#)
            .await;
    let ok_dir = temp_state_dir("ver-ok");
    let ok_ep = ControlEndpoint::parse(&format!("http://{ok_addr}")).unwrap();
    let bridge = ControlBridge::connect(&ok_dir, ok_ep, "node", None)
        .await
        .expect("cross-version connect should succeed");
    assert_eq!(bridge.control_version(), Some("0.9.0"));
    assert_eq!(
        bridge.control_api_range(),
        Some(ara_proto::version::ProtocolRange::new(1, 2))
    );
    ok_task.abort();
    let _ = fs::remove_dir_all(ok_dir);

    // Incompatible server (API 3..=4 vs client 1..=2).
    let (bad_addr, bad_task) =
        spawn_version_mock(r#"{"component":"control","version":"2.0.0","api_min":3,"api_max":4}"#)
            .await;
    let bad_dir = temp_state_dir("ver-bad");
    let bad_ep = ControlEndpoint::parse(&format!("http://{bad_addr}")).unwrap();
    assert_eq!(
        ControlBridge::connect(&bad_dir, bad_ep, "node", None)
            .await
            .err(),
        Some(ErrorCode::UnsupportedVersion)
    );
    bad_task.abort();
    let _ = fs::remove_dir_all(bad_dir);
}

#[tokio::test]
async fn http_client_rejects_oversize_headers_and_smuggling() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        for case in 0..2 {
            let Ok((mut s, _)) = listener.accept().await else {
                break;
            };
            let mut req = [0u8; 4096];
            let _ = s.read(&mut req).await;
            let raw = if case == 0 {
                let pad = "a".repeat(16 * 1024 + 16);
                format!("HTTP/1.1 201 Created\r\nX-Pad: {pad}\r\nContent-Length: 2\r\n\r\n{{}}")
            } else {
                "HTTP/1.1 201 Created\r\nContent-Length: 2\r\nTransfer-Encoding: chunked\r\n\r\n2\r\n{}\r\n0\r\n\r\n".to_owned()
            };
            let _ = s.write_all(raw.as_bytes()).await;
            let _ = s.flush().await;
        }
    });
    let dir = temp_state_dir("httpneg");
    let ep = ControlEndpoint::parse(&format!("http://{addr}")).unwrap();
    assert_eq!(
        ControlBridge::connect(&dir, ep.clone(), "node", None)
            .await
            .err(),
        Some(ErrorCode::InvalidLength)
    );
    assert_eq!(
        ControlBridge::connect(&dir, ep, "node", None).await.err(),
        Some(ErrorCode::InvalidFrame)
    );
    server.abort();
    let _ = fs::remove_dir_all(dir);
}

#[tokio::test]
async fn create_room_rejects_oversize_or_corrupt_snapshot_envelope() {
    let dir = temp_state_dir("badenv");
    let authority = DeviceKey::from_seed(&[0x11; 32]);
    let stub = Arc::new(Mutex::new(StubState {
        authority: DeviceKey::from_seed(&[0x11; 32]),
        network_id: [0x22; 16],
        registered_peer: None,
        auth_token: [0xbb; 16],
        room_code: "123456".to_owned(),
        use_chunked_poll: false,
        poll_override: None,
        create_override: Some((
            201,
            serde_json::json!({
                "network_id": hex::encode([0x22; 16]),
                "room_name": "Bad",
                "room_code": "123456",
                "snapshot": {
                    "network_id": hex::encode([0x22; 16]),
                    "authority_peer_id": hex::encode(authority.peer_id().0),
                    "signed_snapshot_hex": "deadbeef"
                }
            })
            .to_string(),
        )),
    }));
    let (addr, server_task) = spawn_stub(stub).await;
    let endpoint = ControlEndpoint::parse(&format!("http://{addr}")).unwrap();
    let bridge = ControlBridge::connect(&dir, endpoint, "node-b", None)
        .await
        .unwrap();
    let epoch = bridge.begin_room_op();
    assert!(bridge.create_room(epoch, "Bad").await.is_err());
    server_task.abort();
    let _ = fs::remove_dir_all(dir);
}

#[derive(Default)]
struct MeshStubState {
    authority: Option<DeviceKey>,
    network_id: [u8; 16],
    room_code: String,
    room_name: String,
    room_version: u64,
    members: Vec<PeerId>,
    tokens: std::collections::HashMap<PeerId, [u8; 16]>,
    candidates: std::collections::HashMap<PeerId, serde_json::Value>,
    allow_revoked_poll: bool,
    allow_files: bool,
}

async fn spawn_mesh_stub(
    state: Arc<Mutex<MeshStubState>>,
) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let st = state.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 16384];
                let mut total = 0usize;
                loop {
                    let Ok(n) = stream.read(&mut buf[total..]).await else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    total += n;
                    if let Some(hdr_end) = buf[..total].windows(4).position(|w| w == b"\r\n\r\n") {
                        let hdr = String::from_utf8_lossy(&buf[..hdr_end]).into_owned();
                        let cl = hdr
                            .lines()
                            .find_map(|l| {
                                let (k, v) = l.split_once(':')?;
                                k.trim()
                                    .eq_ignore_ascii_case("content-length")
                                    .then(|| v.trim().parse::<usize>().ok())
                                    .flatten()
                            })
                            .unwrap_or(0);
                        if total >= hdr_end + 4 + cl {
                            let req_line = hdr.lines().next().unwrap_or("");
                            let mut parts = req_line.split_whitespace();
                            let method = parts.next().unwrap_or("");
                            let path = parts.next().unwrap_or("");
                            let caller_peer = hdr.lines().find_map(|l| {
                                let (k, v) = l.split_once(':')?;
                                k.trim()
                                    .eq_ignore_ascii_case("x-ara-peer-id")
                                    .then(|| hex::decode(v.trim()).ok())
                                    .flatten()
                                    .and_then(|b| <[u8; 32]>::try_from(b).ok())
                                    .map(PeerId)
                            });
                            let body = &buf[hdr_end + 4..hdr_end + 4 + cl];
                            let (status, content_type, resp_body) = {
                                let mut g = st.lock().unwrap();
                                let auth_ref = g.authority.as_ref().unwrap();
                                let auth_id = auth_ref.peer_id();
                                match (method, path) {
                                    ("POST", "/v1/devices") => {
                                        let v: serde_json::Value =
                                            serde_json::from_slice(body).unwrap();
                                        let peer_hex = v["peer_id"].as_str().unwrap();
                                        let peer_bytes: [u8; 32] =
                                            hex::decode(peer_hex).unwrap().try_into().unwrap();
                                        let pid = PeerId(peer_bytes);
                                        let tok = *g
                                            .tokens
                                            .entry(pid)
                                            .or_insert_with(|| [pid.0[0] ^ 0x5a; 16]);
                                        let payload = serde_json::json!({
                                            "peer_id": peer_hex,
                                            "auth_token": hex::encode(tok),
                                            "authority_peer_id": hex::encode(auth_id.0),
                                            "registered_at_unix_secs": unix_now(),
                                        });
                                        (
                                            201u16,
                                            "application/json",
                                            serde_json::to_vec(&payload).unwrap(),
                                        )
                                    }
                                    ("POST", "/v1/rooms") => {
                                        let caller = caller_peer.unwrap();
                                        let v: serde_json::Value =
                                            serde_json::from_slice(body).unwrap();
                                        g.room_name = v["room_name"].as_str().unwrap().to_owned();
                                        g.room_version = g.room_version.saturating_add(1);
                                        g.members = vec![caller];
                                        let members: Vec<(PeerId, [u8; 4])> = g
                                            .members
                                            .iter()
                                            .enumerate()
                                            .map(|(i, p)| (*p, [100, 64, 0, i as u8 + 1]))
                                            .collect();
                                        let frame = sign_frame_acl(
                                            g.authority.as_ref().unwrap(),
                                            g.network_id,
                                            g.room_version,
                                            unix_now() + 300,
                                            members,
                                            g.allow_files,
                                        );
                                        let payload = serde_json::json!({
                                            "network_id": hex::encode(g.network_id),
                                            "room_name": g.room_name,
                                            "room_code": g.room_code,
                                            "snapshot": {
                                                "network_id": hex::encode(g.network_id),
                                                "authority_peer_id": hex::encode(auth_id.0),
                                                "signed_snapshot_hex": hex::encode(frame),
                                            }
                                        });
                                        (
                                            201u16,
                                            "application/json",
                                            serde_json::to_vec(&payload).unwrap(),
                                        )
                                    }
                                    ("POST", "/v1/rooms/join") => {
                                        let caller = caller_peer.unwrap();
                                        let v: serde_json::Value =
                                            serde_json::from_slice(body).unwrap();
                                        let code = v["room_code"].as_str().unwrap();
                                        if code != g.room_code {
                                            (
                                                404u16,
                                                "application/json",
                                                serde_json::to_vec(&serde_json::json!({
                                                    "error_code": ErrorCode::NotFound as i32,
                                                }))
                                                .unwrap(),
                                            )
                                        } else {
                                            if !g.members.contains(&caller) {
                                                g.members.push(caller);
                                            }
                                            g.room_version = g.room_version.saturating_add(1);
                                            let members: Vec<(PeerId, [u8; 4])> = g
                                                .members
                                                .iter()
                                                .enumerate()
                                                .map(|(i, p)| (*p, [100, 64, 0, i as u8 + 1]))
                                                .collect();
                                            let frame = sign_frame_acl(
                                                g.authority.as_ref().unwrap(),
                                                g.network_id,
                                                g.room_version,
                                                unix_now() + 300,
                                                members,
                                                g.allow_files,
                                            );
                                            let payload = serde_json::json!({
                                                "network_id": hex::encode(g.network_id),
                                                "room_name": g.room_name,
                                                "snapshot": {
                                                    "network_id": hex::encode(g.network_id),
                                                    "authority_peer_id": hex::encode(auth_id.0),
                                                    "signed_snapshot_hex": hex::encode(frame),
                                                }
                                            });
                                            (
                                                200u16,
                                                "application/json",
                                                serde_json::to_vec(&payload).unwrap(),
                                            )
                                        }
                                    }
                                    ("GET", "/v1/rooms") => {
                                        let rooms = serde_json::json!([{"network_id":hex::encode(g.network_id),"room_name":g.room_name,"role":if caller_peer==g.members.first().copied() {"owner"} else {"member"}}]);
                                        (
                                            200u16,
                                            "application/json",
                                            serde_json::to_vec(&rooms).unwrap(),
                                        )
                                    }
                                    ("GET", p)
                                        if p.split('?')
                                            .next()
                                            .unwrap_or(p)
                                            .ends_with("/snapshots/latest.pb")
                                            || p.ends_with("/snapshots/latest") =>
                                    {
                                        let caller = caller_peer.unwrap();
                                        if !g.members.contains(&caller) && !g.allow_revoked_poll {
                                            (403u16, "application/json", b"{}".to_vec())
                                        } else {
                                            let members: Vec<(PeerId, [u8; 4])> = g
                                                .members
                                                .iter()
                                                .enumerate()
                                                .map(|(i, p)| (*p, [100, 64, 0, i as u8 + 1]))
                                                .collect();
                                            let frame = sign_frame_acl(
                                                g.authority.as_ref().unwrap(),
                                                g.network_id,
                                                g.room_version,
                                                unix_now() + 300,
                                                members,
                                                g.allow_files,
                                            );
                                            if p.split('?').next().unwrap_or(p).ends_with(".pb") {
                                                (200u16, "application/octet-stream", frame)
                                            } else {
                                                let payload = serde_json::json!({"network_id":hex::encode(g.network_id),"authority_peer_id":hex::encode(auth_id.0),"signed_snapshot_hex":hex::encode(frame)});
                                                (
                                                    200u16,
                                                    "application/json",
                                                    serde_json::to_vec(&payload).unwrap(),
                                                )
                                            }
                                        }
                                    }
                                    ("PUT", p) if p.ends_with("/candidates") => {
                                        let caller = caller_peer.unwrap();
                                        let v: serde_json::Value =
                                            serde_json::from_slice(body).unwrap();
                                        let lease = serde_json::json!({
                                            "peer_id": hex::encode(caller.0),
                                            "generation": v["generation"],
                                            "lease_expires_at_unix_secs": unix_now() + v["ttl_secs"].as_u64().unwrap_or(60),
                                            "candidates": v["candidates"],
                                        });
                                        g.candidates.insert(caller, lease.clone());
                                        (
                                            200u16,
                                            "application/json",
                                            serde_json::to_vec(&lease).unwrap(),
                                        )
                                    }
                                    ("GET", p) if p.split('?').next().unwrap_or(p).ends_with("/candidates") => {
                                        let list: Vec<serde_json::Value> = g
                                            .members
                                            .iter()
                                            .filter_map(|m| g.candidates.get(m).cloned())
                                            .collect();
                                        (
                                            200u16,
                                            "application/json",
                                            serde_json::to_vec(&list).unwrap(),
                                        )
                                    }
                                    _ => (404u16, "application/json", b"{}".to_vec()),
                                }
                            };
                            let head = format!(
                                "HTTP/1.1 {status} OK\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                resp_body.len()
                            );
                            let _ = stream.write_all(head.as_bytes()).await;
                            let _ = stream.write_all(&resp_body).await;
                            let _ = stream.flush().await;
                            return;
                        }
                    }
                    if total == buf.len() {
                        return;
                    }
                }
            });
        }
    });
    (addr, task)
}

#[tokio::test]
async fn two_daemons_establish_direct_quic_mesh_and_handle_revocation_and_leave() {
    use ara_client::daemon::{PeerMesh, run_control_sync_loop, run_mesh_accept_loop};
    use ara_proto::mux::ALPN_PEER_V2;
    use ara_transport::{PeerAllowlist, PeerQuinnEndpoint, quinn_mesh_configs};
    use std::collections::HashSet;
    use std::sync::RwLock;
    use std::time::Duration;

    let dir_a = temp_state_dir("mesh-a");
    let dir_b = temp_state_dir("mesh-b");
    let authority = DeviceKey::from_seed(&[0x31; 32]);
    let authority_id = authority.peer_id();
    let net_id = [0x88; 16];
    let stub = Arc::new(Mutex::new(MeshStubState {
        authority: Some(authority),
        network_id: net_id,
        room_code: "654321".to_owned(),
        allow_revoked_poll: true,
        allow_files: true,
        ..Default::default()
    }));
    let (addr, stub_task) = spawn_mesh_stub(stub.clone()).await;
    let endpoint = ControlEndpoint::parse(&format!("http://{addr}")).unwrap();

    let bridge_a = Arc::new(
        ControlBridge::connect(&dir_a, endpoint.clone(), "node-a", Some(authority_id))
            .await
            .unwrap(),
    );
    let bridge_b = Arc::new(
        ControlBridge::connect(&dir_b, endpoint, "node-b", Some(authority_id))
            .await
            .unwrap(),
    );
    let peer_a = bridge_a.self_peer_id();
    let peer_b = bridge_b.self_peer_id();
    assert_ne!(peer_a, peer_b);

    let (svc_a, _) = open_daemon_service(&dir_a).unwrap();
    let (svc_b, _) = open_daemon_service(&dir_b).unwrap();
    let mesh_a = PeerMesh::bind_for_control(&bridge_a).unwrap();
    let mesh_b = PeerMesh::bind_for_control(&bridge_b).unwrap();

    let tasks = vec![
        tokio::spawn(run_mesh_accept_loop(mesh_a.clone(), bridge_a.clone())),
        tokio::spawn(run_mesh_accept_loop(mesh_b.clone(), bridge_b.clone())),
        tokio::spawn(run_control_sync_loop(
            svc_a.clone(),
            bridge_a.clone(),
            mesh_a.clone(),
        )),
        tokio::spawn(run_control_sync_loop(
            svc_b.clone(),
            bridge_b.clone(),
            mesh_b.clone(),
        )),
    ];

    // 1. A creates room, B joins -> both converge to Direct with matching non-zero path_id.
    let ea = bridge_a.begin_room_op();
    let joined_a = bridge_a.create_room(ea, "Mesh Room").await.unwrap();
    bridge_a.install_room(&joined_a).unwrap();
    let restored = ControlBridge::connect(
        &dir_a,
        ControlEndpoint::parse(&format!("http://{addr}")).unwrap(),
        "node-a",
        Some(authority_id),
    )
    .await
    .unwrap();
    let room = restored.restore_room().await.unwrap().unwrap();
    assert_eq!(room.room_name, "Mesh Room");
    assert!(room.room_code.is_none());
    restored.install_room(&room).unwrap();
    assert!(restored.is_room_owner());
    svc_a
        .lock()
        .await
        .backend_mut()
        .set_verified_room(joined_a.room_name, joined_a.room_code, joined_a.peers)
        .unwrap();

    let eb = bridge_b.begin_room_op();
    let joined_b = bridge_b.join_room(eb, "654321").await.unwrap();
    bridge_b.install_room(&joined_b).unwrap();
    svc_b
        .lock()
        .await
        .backend_mut()
        .set_verified_room(joined_b.room_name, None, joined_b.peers)
        .unwrap();

    let deadline = tokio::time::Instant::now() + Duration::from_secs(8);
    let (mut pid_a, mut pid_b) = (0u64, 0u64);
    while tokio::time::Instant::now() < deadline {
        let snap_a = svc_a.lock().await.backend_mut().snapshot();
        let snap_b = svc_b.lock().await.backend_mut().snapshot();
        if snap_a.peers.len() == 1
            && snap_a.peers[0].path == PathKind::Direct as i32
            && snap_b.peers.len() == 1
            && snap_b.peers[0].path == PathKind::Direct as i32
        {
            pid_a = snap_a.peers[0].path_id;
            pid_b = snap_b.peers[0].path_id;
            if pid_a != 0
                && pid_a == pid_b
                && mesh_a
                    .session(&peer_b)
                    .is_some_and(|s| s.peer().context().path_id.0 == pid_a)
                && mesh_b
                    .session(&peer_a)
                    .is_some_and(|s| s.peer().context().path_id.0 == pid_b)
            {
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        pid_a > 0 && pid_a == pid_b,
        "expected matching Direct path_id: {pid_a} vs {pid_b}"
    );

    // 2. Live QUIC stream echo across mesh_a <-> mesh_b on ALPN_PEER_V2.
    let sess_a = mesh_a.session(&peer_b).expect("live session A->B");
    let sess_b = mesh_b.session(&peer_a).expect("live session B->A");
    assert_eq!(sess_a.peer().context().path_id.0, pid_a);
    assert_eq!(sess_b.peer().context().path_id.0, pid_b);
    assert_eq!(sess_a.require_peer_alpn(), Ok(()));
    assert_eq!(sess_b.require_peer_alpn(), Ok(()));
    tokio::time::timeout(Duration::from_secs(5), async {
        let tx = async {
            let mut st = sess_a.open_stream().await.unwrap();
            st.write_all(b"daemon-mesh-hi").await.unwrap();
            st.shutdown().await.unwrap();
            let mut reply = Vec::new();
            st.read_to_end(&mut reply).await.unwrap();
            assert_eq!(reply, b"daemon-mesh-ok");
        };
        let rx = async {
            let mut st = sess_b.accept_stream().await.unwrap();
            let mut req = Vec::new();
            st.read_to_end(&mut req).await.unwrap();
            assert_eq!(req, b"daemon-mesh-hi");
            st.write_all(b"daemon-mesh-ok").await.unwrap();
            st.shutdown().await.unwrap();
        };
        tokio::join!(tx, rx);
    })
    .await
    .unwrap();

    // 3. Negative: unallowlisted rogue DeviceKey is rejected by mesh_a during mTLS verification.
    let rogue = DeviceKey::generate().unwrap();
    let rogue_allow: PeerAllowlist = Arc::new(RwLock::new(HashSet::from([peer_a])));
    let (sr, cr) = quinn_mesh_configs(&rogue, rogue_allow, ALPN_PEER_V2).unwrap();
    let ep_r = PeerQuinnEndpoint::dual("127.0.0.1:0".parse().unwrap(), sr, cr).unwrap();
    let rogue_res = ep_r
        .connect(mesh_a.local_addr(), Duration::from_secs(3))
        .await;
    if let Ok(sess) = rogue_res {
        let close_err = tokio::time::timeout(Duration::from_secs(3), sess.connection().closed())
            .await
            .expect("mesh_a must close unallowlisted rogue connection");
        assert!(
            matches!(close_err, quinn::ConnectionError::ConnectionClosed(_)),
            "expected TLS rejection close, got {close_err:?}"
        );
    }
    ep_r.close(ErrorCode::NotFound);

    // 4. LeaveRoom on B closes session and causes A to revert B to Offline (path_id == 0).
    let lb = bridge_b.begin_room_op();
    bridge_b.leave_room(lb).await.unwrap();
    svc_b.lock().await.backend_mut().clear_room();
    let leave_deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    let mut reverted = false;
    while tokio::time::Instant::now() < leave_deadline {
        let snap_a = svc_a.lock().await.backend_mut().snapshot();
        if snap_a.peers.len() == 1
            && snap_a.peers[0].path == PathKind::Offline as i32
            && snap_a.peers[0].path_id == 0
        {
            reverted = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(reverted, "A must revert B to Offline after B leaves");
    assert!(mesh_b.session(&peer_a).is_none());

    // 5. Re-join then revoke B in snapshot -> A closes live session & B clears room via SelfRevoked.
    let eb2 = bridge_b.begin_room_op();
    let joined_b2 = bridge_b.join_room(eb2, "654321").await.unwrap();
    bridge_b.install_room(&joined_b2).unwrap();
    svc_b
        .lock()
        .await
        .backend_mut()
        .set_verified_room(joined_b2.room_name, None, joined_b2.peers)
        .unwrap();
    let rejoin_deadline = tokio::time::Instant::now() + Duration::from_secs(8);
    let mut rejoined = false;
    while tokio::time::Instant::now() < rejoin_deadline {
        if mesh_a.session(&peer_b).is_some() && mesh_b.session(&peer_a).is_some() {
            rejoined = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        rejoined,
        "expected re-established Direct session before revocation"
    );

    {
        let mut g = stub.lock().unwrap();
        g.members.retain(|m| *m != peer_b);
        g.room_version = g.room_version.saturating_add(1);
    }
    let revoke_deadline = tokio::time::Instant::now() + Duration::from_secs(6);
    let mut revoked_cleanly = false;
    while tokio::time::Instant::now() < revoke_deadline {
        let snap_a = svc_a.lock().await.backend_mut().snapshot();
        let snap_b = svc_b.lock().await.backend_mut().snapshot();
        if snap_a.peers.is_empty()
            && mesh_a.session(&peer_b).is_none()
            && snap_b.room_name.is_none()
            && mesh_b.session(&peer_a).is_none()
        {
            revoked_cleanly = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        revoked_cleanly,
        "snapshot revocation must tear down live QUIC session on A and clear room on B"
    );

    for t in tasks {
        t.abort();
    }
    mesh_a.shutdown();
    mesh_b.shutdown();
    stub_task.abort();
    let _ = fs::remove_dir_all(dir_a);
    let _ = fs::remove_dir_all(dir_b);
}

#[tokio::test]
async fn two_daemons_transfer_decline_and_enforce_acl_over_live_quic_mesh() {
    use ara_client::{
        daemon::{PeerMesh, run_control_sync_loop, run_mesh_accept_loop},
        daemon_transfer::{DaemonTransferCoordinator, TRANSFER_EVENT_QUEUE_CAP},
        ipc::grants::FileGrantPurpose,
    };
    use ara_proto::ipc::{AcceptFile, SendFile, TransferState};
    use std::time::{Duration, Instant};

    let dir_a = temp_state_dir("xfer-a");
    let dir_b = temp_state_dir("xfer-b");
    let files_a = temp_state_dir("xfer-files-a");
    let files_b = temp_state_dir("xfer-files-b");
    let authority = DeviceKey::from_seed(&[0x41; 32]);
    let authority_id = authority.peer_id();
    let net_id = [0x99; 16];
    let stub = Arc::new(Mutex::new(MeshStubState {
        authority: Some(authority),
        network_id: net_id,
        room_code: "112233".to_owned(),
        allow_revoked_poll: true,
        allow_files: true,
        ..Default::default()
    }));
    let (addr, stub_task) = spawn_mesh_stub(stub.clone()).await;
    let endpoint = ControlEndpoint::parse(&format!("http://{addr}")).unwrap();

    let bridge_a = Arc::new(
        ControlBridge::connect(&dir_a, endpoint.clone(), "xfer-node-a", Some(authority_id))
            .await
            .unwrap(),
    );
    let bridge_b = Arc::new(
        ControlBridge::connect(&dir_b, endpoint, "xfer-node-b", Some(authority_id))
            .await
            .unwrap(),
    );
    let peer_a = bridge_a.self_peer_id();
    let peer_b = bridge_b.self_peer_id();

    let (svc_a, principal_a) = open_daemon_service(&dir_a).unwrap();
    let (svc_b, principal_b) = open_daemon_service(&dir_b).unwrap();
    let mesh_a = PeerMesh::bind_for_control(&bridge_a).unwrap();
    let mesh_b = PeerMesh::bind_for_control(&bridge_b).unwrap();

    let (tx_a, rx_a) = tokio::sync::mpsc::channel(TRANSFER_EVENT_QUEUE_CAP);
    let (tx_b, rx_b) = tokio::sync::mpsc::channel(TRANSFER_EVENT_QUEUE_CAP);
    svc_a
        .lock()
        .await
        .backend_mut()
        .attach_transfer_events(tx_a);
    svc_b
        .lock()
        .await
        .backend_mut()
        .attach_transfer_events(tx_b);

    let coord_a = DaemonTransferCoordinator::new(
        svc_a.clone(),
        bridge_a.clone(),
        mesh_a.clone(),
        dir_a.join("transfers"),
    );
    let coord_b = DaemonTransferCoordinator::new(
        svc_b.clone(),
        bridge_b.clone(),
        mesh_b.clone(),
        dir_b.join("transfers"),
    );
    coord_a.attach_to_mesh();
    coord_b.attach_to_mesh();

    let sess_a = SessionId([0xa1; 16]);
    let sess_b = SessionId([0xb2; 16]);
    let (mut ipc_a, srv_a) = tokio::io::duplex(64 * 1024);
    let (mut ipc_b, srv_b) = tokio::io::duplex(64 * 1024);

    let (svc_a_ipc, bridge_a_ipc, mesh_a_ipc) = (svc_a.clone(), bridge_a.clone(), mesh_a.clone());
    let (svc_b_ipc, bridge_b_ipc, mesh_b_ipc) = (svc_b.clone(), bridge_b.clone(), mesh_b.clone());
    let tasks = vec![
        tokio::spawn(run_mesh_accept_loop(mesh_a.clone(), bridge_a.clone())),
        tokio::spawn(run_mesh_accept_loop(mesh_b.clone(), bridge_b.clone())),
        tokio::spawn(run_control_sync_loop(
            svc_a.clone(),
            bridge_a.clone(),
            mesh_a.clone(),
        )),
        tokio::spawn(run_control_sync_loop(
            svc_b.clone(),
            bridge_b.clone(),
            mesh_b.clone(),
        )),
        tokio::spawn(coord_a.clone().run_event_loop(rx_a)),
        tokio::spawn(coord_b.clone().run_event_loop(rx_b)),
        tokio::spawn(async move {
            let _ = serve_daemon_connection(
                srv_a,
                svc_a_ipc,
                principal_a,
                sess_a,
                1,
                bridge_a_ipc,
                mesh_a_ipc,
            )
            .await;
        }),
        tokio::spawn(async move {
            let _ = serve_daemon_connection(
                srv_b,
                svc_b_ipc,
                principal_b,
                sess_b,
                1,
                bridge_b_ipc,
                mesh_b_ipc,
            )
            .await;
        }),
    ];

    // Establish room & live Direct QUIC mesh.
    let req_ca = encode_c7_request(1, Command::CreateRoom("Transfer Room".to_owned())).unwrap();
    write_c7_frame(&mut ipc_a, &req_ca, MAX_REQUEST_LEN)
        .await
        .unwrap();
    assert_eq!(
        read_c7_response(&mut ipc_a).await.unwrap(),
        (1, Body::RoomCode("112233".to_owned()))
    );
    let req_jb = encode_c7_request(1, Command::JoinRoom("112233".to_owned())).unwrap();
    write_c7_frame(&mut ipc_b, &req_jb, MAX_REQUEST_LEN)
        .await
        .unwrap();
    assert_eq!(
        read_c7_response(&mut ipc_b).await.unwrap(),
        (1, Body::Success(()))
    );

    let mesh_deadline = tokio::time::Instant::now() + Duration::from_secs(8);
    while tokio::time::Instant::now() < mesh_deadline {
        if mesh_a.session(&peer_b).is_some() && mesh_b.session(&peer_a).is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(mesh_a.session(&peer_b).is_some() && mesh_b.session(&peer_a).is_some());

    // 0. Production daemon rejects synthetic BulkStream (default-off DoS guard).
    {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let sess_ab = mesh_a.session(&peer_b).unwrap();
        let mut probes = ara_client::daemon_transfer::PersistentControlProbe::open(&sess_ab)
            .await
            .unwrap();
        for _ in 0..257 {
            probes.probe(Duration::from_secs(3)).await.unwrap();
        }
        drop(probes);
        let bulk = sess_ab.open_stream_with_priority(0).await.unwrap();
        let (mut brx, mut btx) = bulk.into_inner();
        let _ = btx
            .write_all(&[
                ara_proto::mux::StreamHeader::BulkStream.encode(),
                0x01,
                0xAA,
                0xBB,
            ])
            .await;
        let _ = btx.shutdown().await;
        let mut ack = [0u8; 8];
        let res = tokio::time::timeout(Duration::from_secs(3), brx.read_exact(&mut ack)).await;
        assert!(
            !matches!(res, Ok(Ok(_))),
            "production daemon must reject BulkStream by default"
        );
    }

    // 1. Live 2.5 MiB transfer over Direct QUIC mesh with SHA-256 verification.
    let payload: Vec<u8> = (0..(2 * 1024 * 1024 + 512 * 1024 + 37))
        .map(|i| ((i * 31) ^ (i >> 7)) as u8)
        .collect();
    let src_1 = files_a.join("sample-2_5m.bin");
    let dst_1 = files_b.join("recv-2_5m.bin");
    fs::write(&src_1, &payload).unwrap();

    let grant_send_1 = svc_a
        .lock()
        .await
        .grants_mut()
        .issue(
            principal_a,
            sess_a,
            FileGrantPurpose::SendSource,
            src_1.clone(),
            Duration::from_secs(30),
            Instant::now(),
        )
        .unwrap();
    let req_send_1 = encode_c7_request(
        2,
        Command::SendFile(SendFile {
            peer_id: Bytes::copy_from_slice(&peer_b.0),
            source_grant: Bytes::copy_from_slice(&grant_send_1.token),
        }),
    )
    .unwrap();
    write_c7_frame(&mut ipc_a, &req_send_1, MAX_REQUEST_LEN)
        .await
        .unwrap();
    let (id_s1, Body::TransferId(sender_tid_1)) = read_c7_response(&mut ipc_a).await.unwrap()
    else {
        panic!("expected TransferId for SendFile 1");
    };
    assert_eq!(id_s1, 2);

    let offer_deadline = tokio::time::Instant::now() + Duration::from_secs(8);
    let recv_tid_1 = loop {
        let snap = svc_b.lock().await.backend_mut().snapshot();
        if let Some(t) = snap.transfers.iter().find(|t| {
            t.incoming
                && t.display_name == "sample-2_5m.bin"
                && t.state == TransferState::Offered as i32
        }) {
            break t.transfer_id;
        }
        assert!(
            tokio::time::Instant::now() < offer_deadline,
            "receiver did not observe incoming offer 1"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    };

    assert_eq!(mesh_a.file_session_count(), 1);
    assert_eq!(mesh_b.file_session_count(), 1);
    let primary = mesh_a.session(&peer_b).unwrap();
    assert_eq!(
        primary.alpn().as_deref(),
        Some(ara_proto::mux::ALPN_PEER_QB)
    );
    ara_client::daemon_transfer::ping_bound_session(&primary, Duration::from_secs(3))
        .await
        .unwrap();
    assert_eq!(
        primary.peer().context().path_id,
        mesh_b.session(&peer_a).unwrap().peer().context().path_id
    );
    let grant_recv_1 = svc_b
        .lock()
        .await
        .grants_mut()
        .issue(
            principal_b,
            sess_b,
            FileGrantPurpose::ReceiveDestination,
            dst_1.clone(),
            Duration::from_secs(30),
            Instant::now(),
        )
        .unwrap();
    let req_acc_1 = encode_c7_request(
        2,
        Command::AcceptFile(AcceptFile {
            transfer_id: recv_tid_1,
            destination_grant: Bytes::copy_from_slice(&grant_recv_1.token),
        }),
    )
    .unwrap();
    write_c7_frame(&mut ipc_b, &req_acc_1, MAX_REQUEST_LEN)
        .await
        .unwrap();
    assert_eq!(
        read_c7_response(&mut ipc_b).await.unwrap(),
        (2, Body::Success(()))
    );

    let xfer_deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    loop {
        let sa = svc_a.lock().await.backend_mut().snapshot();
        let sb = svc_b.lock().await.backend_mut().snapshot();
        let ta = sa
            .transfers
            .iter()
            .find(|t| t.transfer_id == sender_tid_1)
            .unwrap();
        let tb = sb
            .transfers
            .iter()
            .find(|t| t.transfer_id == recv_tid_1)
            .unwrap();
        if ta.state == TransferState::Complete as i32 && tb.state == TransferState::Complete as i32
        {
            assert_eq!(ta.persisted, payload.len() as u64);
            assert_eq!(tb.persisted, payload.len() as u64);
            break;
        }
        assert!(
            ta.state != TransferState::Failed as i32 && tb.state != TransferState::Failed as i32,
            "transfer failed unexpectedly: A={ta:?} B={tb:?}"
        );
        assert!(
            tokio::time::Instant::now() < xfer_deadline,
            "transfer did not complete in time: A={ta:?} B={tb:?}"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(fs::read(&dst_1).unwrap(), payload);

    // 2. Receiver DeclineFile flow cancels cleanly without accepting any destination grant.
    let small_payload = vec![0x5a_u8; 64 * 1024];
    let src_2 = files_a.join("declined.bin");
    fs::write(&src_2, &small_payload).unwrap();
    let grant_send_2 = svc_a
        .lock()
        .await
        .grants_mut()
        .issue(
            principal_a,
            sess_a,
            FileGrantPurpose::SendSource,
            src_2,
            Duration::from_secs(30),
            Instant::now(),
        )
        .unwrap();
    let req_send_2 = encode_c7_request(
        3,
        Command::SendFile(SendFile {
            peer_id: Bytes::copy_from_slice(&peer_b.0),
            source_grant: Bytes::copy_from_slice(&grant_send_2.token),
        }),
    )
    .unwrap();
    write_c7_frame(&mut ipc_a, &req_send_2, MAX_REQUEST_LEN)
        .await
        .unwrap();
    let (id_s2, Body::TransferId(sender_tid_2)) = read_c7_response(&mut ipc_a).await.unwrap()
    else {
        panic!("expected TransferId for SendFile 2");
    };
    assert_eq!(id_s2, 3);

    let decline_deadline = tokio::time::Instant::now() + Duration::from_secs(8);
    let recv_tid_2 = loop {
        let snap = svc_b.lock().await.backend_mut().snapshot();
        if let Some(t) = snap.transfers.iter().find(|t| {
            t.incoming
                && t.display_name == "declined.bin"
                && t.state == TransferState::Offered as i32
        }) {
            break t.transfer_id;
        }
        assert!(tokio::time::Instant::now() < decline_deadline);
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    let req_dec = encode_c7_request(3, Command::DeclineFile(recv_tid_2)).unwrap();
    write_c7_frame(&mut ipc_b, &req_dec, MAX_REQUEST_LEN)
        .await
        .unwrap();
    assert_eq!(
        read_c7_response(&mut ipc_b).await.unwrap(),
        (3, Body::Success(()))
    );
    let dec_done = tokio::time::Instant::now() + Duration::from_secs(6);
    loop {
        let sa = svc_a.lock().await.backend_mut().snapshot();
        let sb = svc_b.lock().await.backend_mut().snapshot();
        let ta = sa
            .transfers
            .iter()
            .find(|t| t.transfer_id == sender_tid_2)
            .unwrap();
        let tb = sb
            .transfers
            .iter()
            .find(|t| t.transfer_id == recv_tid_2)
            .unwrap();
        if matches!(
            TransferState::try_from(ta.state),
            Ok(TransferState::Declined)
        ) && tb.state == TransferState::Declined as i32
        {
            break;
        }
        assert!(
            tokio::time::Instant::now() < dec_done,
            "decline did not settle: A={ta:?} B={tb:?}"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    // 2b. Receiver CancelTransfer on an incoming Offered transfer emits DeclineIncoming and settles.
    let src_2b = files_a.join("cancelled-offer.bin");
    fs::write(&src_2b, &small_payload).unwrap();
    let grant_send_2b = svc_a
        .lock()
        .await
        .grants_mut()
        .issue(
            principal_a,
            sess_a,
            FileGrantPurpose::SendSource,
            src_2b,
            Duration::from_secs(30),
            Instant::now(),
        )
        .unwrap();
    let req_send_2b = encode_c7_request(
        4,
        Command::SendFile(SendFile {
            peer_id: Bytes::copy_from_slice(&peer_b.0),
            source_grant: Bytes::copy_from_slice(&grant_send_2b.token),
        }),
    )
    .unwrap();
    write_c7_frame(&mut ipc_a, &req_send_2b, MAX_REQUEST_LEN)
        .await
        .unwrap();
    let (id_s2b, Body::TransferId(sender_tid_2b)) = read_c7_response(&mut ipc_a).await.unwrap()
    else {
        panic!("expected TransferId for SendFile 2b");
    };
    assert_eq!(id_s2b, 4);

    let cancel_offer_deadline = tokio::time::Instant::now() + Duration::from_secs(8);
    let recv_tid_2b = loop {
        let snap = svc_b.lock().await.backend_mut().snapshot();
        if let Some(t) = snap.transfers.iter().find(|t| {
            t.incoming
                && t.display_name == "cancelled-offer.bin"
                && t.state == TransferState::Offered as i32
        }) {
            break t.transfer_id;
        }
        assert!(tokio::time::Instant::now() < cancel_offer_deadline);
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    let req_cancel = encode_c7_request(4, Command::CancelTransfer(recv_tid_2b)).unwrap();
    write_c7_frame(&mut ipc_b, &req_cancel, MAX_REQUEST_LEN)
        .await
        .unwrap();
    assert_eq!(
        read_c7_response(&mut ipc_b).await.unwrap(),
        (4, Body::Success(()))
    );
    let cancel_done = tokio::time::Instant::now() + Duration::from_secs(6);
    loop {
        let sa = svc_a.lock().await.backend_mut().snapshot();
        let sb = svc_b.lock().await.backend_mut().snapshot();
        let ta = sa
            .transfers
            .iter()
            .find(|t| t.transfer_id == sender_tid_2b)
            .unwrap();
        let tb = sb
            .transfers
            .iter()
            .find(|t| t.transfer_id == recv_tid_2b)
            .unwrap();
        if matches!(
            TransferState::try_from(ta.state),
            Ok(TransferState::Declined)
        ) && tb.state == TransferState::Cancelled as i32
        {
            break;
        }
        assert!(
            tokio::time::Instant::now() < cancel_done,
            "cancel on incoming offer did not settle: A={ta:?} B={tb:?}"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    // 3. Live ACL revocation (allow_files = false) blocks new transfer fail-closed.
    {
        let mut g = stub.lock().unwrap();
        g.allow_files = false;
        g.room_version = g.room_version.saturating_add(1);
    }
    let acl_deadline = tokio::time::Instant::now() + Duration::from_secs(6);
    while tokio::time::Instant::now() < acl_deadline {
        let a_ok = bridge_a.active_room_mesh_context().is_some_and(|c| {
            let s = mesh_a.session(&peer_b).unwrap();
            c.verifier
                .read()
                .unwrap()
                .authorize_file(s.peer(), unix_now())
                .is_err()
        });
        let b_ok = bridge_b.active_room_mesh_context().is_some_and(|c| {
            let s = mesh_b.session(&peer_a).unwrap();
            c.verifier
                .read()
                .unwrap()
                .authorize_file(s.peer(), unix_now())
                .is_err()
        });
        if a_ok && b_ok {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let src_3 = files_a.join("blocked-acl.bin");
    fs::write(&src_3, &small_payload).unwrap();
    let grant_send_3 = svc_a
        .lock()
        .await
        .grants_mut()
        .issue(
            principal_a,
            sess_a,
            FileGrantPurpose::SendSource,
            src_3,
            Duration::from_secs(30),
            Instant::now(),
        )
        .unwrap();
    let req_send_3 = encode_c7_request(
        5,
        Command::SendFile(SendFile {
            peer_id: Bytes::copy_from_slice(&peer_b.0),
            source_grant: Bytes::copy_from_slice(&grant_send_3.token),
        }),
    )
    .unwrap();
    write_c7_frame(&mut ipc_a, &req_send_3, MAX_REQUEST_LEN)
        .await
        .unwrap();
    let (id_s3, Body::TransferId(sender_tid_3)) = read_c7_response(&mut ipc_a).await.unwrap()
    else {
        panic!("expected TransferId for SendFile 3");
    };
    assert_eq!(id_s3, 5);
    let acl_fail_deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let sa = svc_a.lock().await.backend_mut().snapshot();
        let ta = sa
            .transfers
            .iter()
            .find(|t| t.transfer_id == sender_tid_3)
            .unwrap();
        if ta.state == TransferState::Failed as i32 {
            assert_eq!(ta.persisted, 0);
            break;
        }
        assert!(
            tokio::time::Instant::now() < acl_fail_deadline,
            "ACL-revoked send must fail closed: {ta:?}"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let sb_final = svc_b.lock().await.backend_mut().snapshot();
    assert!(
        !sb_final
            .transfers
            .iter()
            .any(|t| t.display_name == "blocked-acl.bin")
    );

    drop(ipc_a);
    drop(ipc_b);
    for t in tasks {
        t.abort();
    }
    mesh_a.shutdown();
    mesh_b.shutdown();
    stub_task.abort();
    let _ = fs::remove_dir_all(dir_a);
    let _ = fs::remove_dir_all(dir_b);
    let _ = fs::remove_dir_all(files_a);
    let _ = fs::remove_dir_all(files_b);
}

#[tokio::test]
async fn set_file_grant_tolerates_concurrent_poll_advance_but_rejects_stale_replay() {
    use tokio::sync::Notify;

    struct GrantRaceStub {
        authority: DeviceKey,
        network_id: [u8; 16],
        poll_bytes: Vec<u8>,
        put_bytes: Vec<u8>,
        put_entered: Option<Arc<Notify>>,
        put_release: Option<Arc<Notify>>,
    }

    let authority = DeviceKey::from_seed(&[0x61; 32]);
    let authority_id = authority.peer_id();
    let net_id = [0x77; 16];
    let dir = temp_state_dir("grant-race");
    let now = unix_now();
    let peer_a = open_or_create_device_key(&dir).unwrap().peer_id();

    let v1_bytes = sign_frame_acl(
        &authority,
        net_id,
        1,
        now + 300,
        vec![(peer_a, [100, 64, 0, 1])],
        false,
    );
    let v2_bytes = sign_frame_acl(
        &authority,
        net_id,
        2,
        now + 300,
        vec![(peer_a, [100, 64, 0, 1])],
        true,
    );
    let v3_bytes = sign_frame_acl(
        &authority,
        net_id,
        3,
        now + 300,
        vec![(peer_a, [100, 64, 0, 1])],
        true,
    );

    let entered = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    let stub = Arc::new(Mutex::new(GrantRaceStub {
        authority,
        network_id: net_id,
        poll_bytes: v3_bytes.clone(),
        put_bytes: v2_bytes.clone(),
        put_entered: Some(entered.clone()),
        put_release: Some(release.clone()),
    }));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let stub_c = stub.clone();
    let v1_for_create = v1_bytes;
    let stub_task = tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let st = stub_c.clone();
            let create_frame = v1_for_create.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 16384];
                let mut total = 0usize;
                loop {
                    let Ok(n) = stream.read(&mut buf[total..]).await else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    total += n;
                    if let Some(hdr_end) = buf[..total].windows(4).position(|w| w == b"\r\n\r\n") {
                        let hdr = String::from_utf8_lossy(&buf[..hdr_end]).into_owned();
                        let cl = hdr
                            .lines()
                            .find_map(|l| {
                                let (k, v) = l.split_once(':')?;
                                k.trim()
                                    .eq_ignore_ascii_case("content-length")
                                    .then(|| v.trim().parse::<usize>().ok())
                                    .flatten()
                            })
                            .unwrap_or(0);
                        if total >= hdr_end + 4 + cl {
                            let mut parts = hdr.lines().next().unwrap_or("").split_whitespace();
                            let method = parts.next().unwrap_or("");
                            let path = parts.next().unwrap_or("");
                            let body = &buf[hdr_end + 4..hdr_end + 4 + cl];
                            let (status, content_type, resp_body) = match (method, path) {
                                ("POST", "/v1/devices") => {
                                    let v: serde_json::Value =
                                        serde_json::from_slice(body).unwrap();
                                    let auth_id = st.lock().unwrap().authority.peer_id();
                                    let payload = serde_json::json!({
                                        "peer_id": v["peer_id"],
                                        "auth_token": hex::encode([0x33u8; 16]),
                                        "authority_peer_id": hex::encode(auth_id.0),
                                        "registered_at_unix_secs": unix_now(),
                                    });
                                    (
                                        201u16,
                                        "application/json",
                                        serde_json::to_vec(&payload).unwrap(),
                                    )
                                }
                                ("POST", "/v1/rooms") => {
                                    let g = st.lock().unwrap();
                                    let auth_id = g.authority.peer_id();
                                    let payload = serde_json::json!({
                                        "network_id": hex::encode(g.network_id),
                                        "room_name": "Race Room",
                                        "room_code": "654321",
                                        "snapshot": {
                                            "network_id": hex::encode(g.network_id),
                                            "authority_peer_id": hex::encode(auth_id.0),
                                            "signed_snapshot_hex": hex::encode(&create_frame),
                                        }
                                    });
                                    (
                                        201u16,
                                        "application/json",
                                        serde_json::to_vec(&payload).unwrap(),
                                    )
                                }
                                ("GET", p)
                                    if p.split('?')
                                        .next()
                                        .unwrap_or(p)
                                        .ends_with("/snapshots/latest.pb") =>
                                {
                                    let bytes = st.lock().unwrap().poll_bytes.clone();
                                    (200u16, "application/octet-stream", bytes)
                                }
                                ("PUT", p) if p.ends_with("/file-grants") => {
                                    let (wait_entered, wait_release) = {
                                        let mut g = st.lock().unwrap();
                                        (g.put_entered.take(), g.put_release.take())
                                    };
                                    if let Some(en) = wait_entered {
                                        en.notify_waiters();
                                    }
                                    if let Some(rel) = wait_release {
                                        rel.notified().await;
                                    }
                                    let g = st.lock().unwrap();
                                    let auth_id = g.authority.peer_id();
                                    let payload = serde_json::json!({
                                        "network_id": hex::encode(g.network_id),
                                        "authority_peer_id": hex::encode(auth_id.0),
                                        "signed_snapshot_hex": hex::encode(&g.put_bytes),
                                    });
                                    (
                                        200u16,
                                        "application/json",
                                        serde_json::to_vec(&payload).unwrap(),
                                    )
                                }
                                _ => (404u16, "application/json", b"{}".to_vec()),
                            };
                            let head = format!(
                                "HTTP/1.1 {status} OK\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                resp_body.len()
                            );
                            let _ = stream.write_all(head.as_bytes()).await;
                            let _ = stream.write_all(&resp_body).await;
                            let _ = stream.flush().await;
                            return;
                        }
                    }
                    if total == buf.len() {
                        return;
                    }
                }
            });
        }
    });

    let endpoint = ControlEndpoint::parse(&format!("http://{addr}")).unwrap();
    let bridge = Arc::new(
        ControlBridge::connect(&dir, endpoint, "race-node", Some(authority_id))
            .await
            .unwrap(),
    );
    let epoch = bridge.begin_room_op();
    let joined = bridge.create_room(epoch, "Race Room").await.unwrap();
    bridge.install_room(&joined).unwrap();
    assert_eq!(
        bridge
            .active_room_mesh_context()
            .unwrap()
            .verifier
            .read()
            .unwrap()
            .highest_version(),
        1
    );

    // 1. Concurrent poll advances local verifier 1 -> 3 while PUT /file-grants is in flight
    // returning valid authority-signed v2: must return Ok(()) without downgrading from v3.
    let b_put = bridge.clone();
    let put_task =
        tokio::spawn(async move { b_put.set_file_grant(PeerId([0u8; 32]), true, 300).await });
    tokio::time::timeout(std::time::Duration::from_secs(3), entered.notified())
        .await
        .expect("PUT /file-grants never started");
    let poll_out = bridge.poll_latest_snapshot().await.unwrap();
    assert!(
        matches!(poll_out, PollOutcome::Updated { .. }),
        "{poll_out:?}"
    );
    assert_eq!(
        bridge
            .active_room_mesh_context()
            .unwrap()
            .verifier
            .read()
            .unwrap()
            .highest_version(),
        3
    );
    release.notify_waiters();
    assert_eq!(put_task.await.unwrap(), Ok(()));
    assert_eq!(
        bridge
            .active_room_mesh_context()
            .unwrap()
            .verifier
            .read()
            .unwrap()
            .highest_version(),
        3
    );

    // 2. Replayed v3 (equal to before_version=3) must be rejected with Rollback.
    stub.lock().unwrap().put_bytes = v3_bytes.clone();
    assert_eq!(
        bridge.set_file_grant(PeerId([0u8; 32]), true, 300).await,
        Err(ErrorCode::Rollback)
    );

    // 3. Stale v2 (< before_version=3) must be rejected with Rollback.
    stub.lock().unwrap().put_bytes = v2_bytes;
    assert_eq!(
        bridge.set_file_grant(PeerId([0u8; 32]), true, 300).await,
        Err(ErrorCode::Rollback)
    );

    // 4. Forged signature must be rejected with Unauthenticated.
    let mut forged = v3_bytes;
    let last = forged.len() - 1;
    forged[last] ^= 0xff;
    stub.lock().unwrap().put_bytes = forged;
    assert_eq!(
        bridge.set_file_grant(PeerId([0u8; 32]), true, 300).await,
        Err(ErrorCode::Unauthenticated)
    );

    stub_task.abort();
    let _ = fs::remove_dir_all(dir);
}

#[tokio::test]
async fn two_daemons_survive_control_outage_and_transfer_within_valid_lease() {
    use ara_client::{
        daemon::{PeerMesh, run_control_sync_loop, run_mesh_accept_loop},
        daemon_transfer::{DaemonTransferCoordinator, TRANSFER_EVENT_QUEUE_CAP},
        ipc::grants::FileGrantPurpose,
    };
    use ara_proto::ipc::{AcceptFile, SendFile, TransferState};
    use std::time::{Duration, Instant};

    let dir_a = temp_state_dir("outage-a");
    let dir_b = temp_state_dir("outage-b");
    let files_a = temp_state_dir("outage-files-a");
    let files_b = temp_state_dir("outage-files-b");
    let authority = DeviceKey::from_seed(&[0x71; 32]);
    let authority_id = authority.peer_id();
    let net_id = [0xaa; 16];
    let stub = Arc::new(Mutex::new(MeshStubState {
        authority: Some(authority),
        network_id: net_id,
        room_code: "445566".to_owned(),
        allow_revoked_poll: true,
        allow_files: true,
        ..Default::default()
    }));
    let (addr, stub_task) = spawn_mesh_stub(stub).await;
    let endpoint = ControlEndpoint::parse(&format!("http://{addr}")).unwrap();

    let bridge_a = Arc::new(
        ControlBridge::connect(&dir_a, endpoint.clone(), "outage-a", Some(authority_id))
            .await
            .unwrap(),
    );
    let bridge_b = Arc::new(
        ControlBridge::connect(&dir_b, endpoint, "outage-b", Some(authority_id))
            .await
            .unwrap(),
    );
    let peer_b = bridge_b.self_peer_id();
    let peer_a = bridge_a.self_peer_id();

    let (svc_a, principal_a) = open_daemon_service(&dir_a).unwrap();
    let (svc_b, principal_b) = open_daemon_service(&dir_b).unwrap();
    let mesh_a = PeerMesh::bind_for_control(&bridge_a).unwrap();
    let mesh_b = PeerMesh::bind_for_control(&bridge_b).unwrap();

    let (tx_a, rx_a) = tokio::sync::mpsc::channel(TRANSFER_EVENT_QUEUE_CAP);
    let (tx_b, rx_b) = tokio::sync::mpsc::channel(TRANSFER_EVENT_QUEUE_CAP);
    svc_a
        .lock()
        .await
        .backend_mut()
        .attach_transfer_events(tx_a);
    svc_b
        .lock()
        .await
        .backend_mut()
        .attach_transfer_events(tx_b);

    let coord_a = DaemonTransferCoordinator::new(
        svc_a.clone(),
        bridge_a.clone(),
        mesh_a.clone(),
        dir_a.join("transfers"),
    );
    let coord_b = DaemonTransferCoordinator::new(
        svc_b.clone(),
        bridge_b.clone(),
        mesh_b.clone(),
        dir_b.join("transfers"),
    );
    coord_a.attach_to_mesh();
    coord_b.attach_to_mesh();

    let sess_a = SessionId([0xc1; 16]);
    let sess_b = SessionId([0xd2; 16]);
    let (mut ipc_a, srv_a) = tokio::io::duplex(64 * 1024);
    let (mut ipc_b, srv_b) = tokio::io::duplex(64 * 1024);
    let (svc_a_ipc, bridge_a_ipc, mesh_a_ipc) = (svc_a.clone(), bridge_a.clone(), mesh_a.clone());
    let (svc_b_ipc, bridge_b_ipc, mesh_b_ipc) = (svc_b.clone(), bridge_b.clone(), mesh_b.clone());
    let tasks = vec![
        tokio::spawn(run_mesh_accept_loop(mesh_a.clone(), bridge_a.clone())),
        tokio::spawn(run_mesh_accept_loop(mesh_b.clone(), bridge_b.clone())),
        tokio::spawn(run_control_sync_loop(
            svc_a.clone(),
            bridge_a.clone(),
            mesh_a.clone(),
        )),
        tokio::spawn(run_control_sync_loop(
            svc_b.clone(),
            bridge_b.clone(),
            mesh_b.clone(),
        )),
        tokio::spawn(coord_a.run_event_loop(rx_a)),
        tokio::spawn(coord_b.run_event_loop(rx_b)),
        tokio::spawn(async move {
            let _ = serve_daemon_connection(
                srv_a,
                svc_a_ipc,
                principal_a,
                sess_a,
                1,
                bridge_a_ipc,
                mesh_a_ipc,
            )
            .await;
        }),
        tokio::spawn(async move {
            let _ = serve_daemon_connection(
                srv_b,
                svc_b_ipc,
                principal_b,
                sess_b,
                1,
                bridge_b_ipc,
                mesh_b_ipc,
            )
            .await;
        }),
    ];

    let req_ca = encode_c7_request(1, Command::CreateRoom("Outage Room".to_owned())).unwrap();
    write_c7_frame(&mut ipc_a, &req_ca, MAX_REQUEST_LEN)
        .await
        .unwrap();
    assert_eq!(
        read_c7_response(&mut ipc_a).await.unwrap(),
        (1, Body::RoomCode("445566".to_owned()))
    );
    let req_jb = encode_c7_request(1, Command::JoinRoom("445566".to_owned())).unwrap();
    write_c7_frame(&mut ipc_b, &req_jb, MAX_REQUEST_LEN)
        .await
        .unwrap();
    assert_eq!(
        read_c7_response(&mut ipc_b).await.unwrap(),
        (1, Body::Success(()))
    );

    let mesh_deadline = tokio::time::Instant::now() + Duration::from_secs(8);
    let matched_path_id = loop {
        let sa = svc_a.lock().await.backend_mut().snapshot();
        let sb = svc_b.lock().await.backend_mut().snapshot();
        if sa.peers.len() == 1
            && sb.peers.len() == 1
            && sa.peers[0].path == PathKind::Direct as i32
            && sb.peers[0].path == PathKind::Direct as i32
            && sa.peers[0].path_id > 0
            && sa.peers[0].path_id == sb.peers[0].path_id
        {
            break sa.peers[0].path_id;
        }
        assert!(
            tokio::time::Instant::now() < mesh_deadline,
            "mesh did not converge before outage: A={sa:?} B={sb:?}"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    assert!(mesh_a.session(&peer_b).is_some() && mesh_b.session(&peer_a).is_some());

    // Kill the control plane while the signed snapshot lease (+300 s) remains valid.
    stub_task.abort();
    let _ = stub_task.await;
    tokio::time::sleep(Duration::from_millis(2500)).await;

    // Both daemons must retain Direct telemetry and the exact same path_id across poll failure.
    let sa_after = svc_a.lock().await.backend_mut().snapshot();
    let sb_after = svc_b.lock().await.backend_mut().snapshot();
    assert_eq!(sa_after.peers.len(), 1);
    assert_eq!(sb_after.peers.len(), 1);
    assert_eq!(sa_after.peers[0].path, PathKind::Direct as i32);
    assert_eq!(sb_after.peers[0].path, PathKind::Direct as i32);
    assert_eq!(sa_after.peers[0].path_id, matched_path_id);
    assert_eq!(sb_after.peers[0].path_id, matched_path_id);

    // Live 1 MiB C6 v2 file transfer must complete cleanly while control plane is down.
    let payload: Vec<u8> = (0..(1024 * 1024))
        .map(|i| ((i * 53) ^ (i >> 5)) as u8)
        .collect();
    let src = files_a.join("outage-1m.bin");
    let dst = files_b.join("outage-recv-1m.bin");
    fs::write(&src, &payload).unwrap();

    let grant_send = svc_a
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
    let req_send = encode_c7_request(
        2,
        Command::SendFile(SendFile {
            peer_id: Bytes::copy_from_slice(&peer_b.0),
            source_grant: Bytes::copy_from_slice(&grant_send.token),
        }),
    )
    .unwrap();
    write_c7_frame(&mut ipc_a, &req_send, MAX_REQUEST_LEN)
        .await
        .unwrap();
    let (id_s, Body::TransferId(sender_tid)) = read_c7_response(&mut ipc_a).await.unwrap() else {
        panic!("expected TransferId while control plane is down");
    };
    assert_eq!(id_s, 2);

    let offer_deadline = tokio::time::Instant::now() + Duration::from_secs(8);
    let recv_tid = loop {
        let sb = svc_b.lock().await.backend_mut().snapshot();
        if let Some(t) = sb.transfers.iter().find(|t| {
            t.incoming
                && t.display_name == "outage-1m.bin"
                && t.state == TransferState::Offered as i32
        }) {
            break t.transfer_id;
        }
        assert!(tokio::time::Instant::now() < offer_deadline);
        tokio::time::sleep(Duration::from_millis(100)).await;
    };

    let grant_recv = svc_b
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
    let req_acc = encode_c7_request(
        2,
        Command::AcceptFile(AcceptFile {
            transfer_id: recv_tid,
            destination_grant: Bytes::copy_from_slice(&grant_recv.token),
        }),
    )
    .unwrap();
    write_c7_frame(&mut ipc_b, &req_acc, MAX_REQUEST_LEN)
        .await
        .unwrap();
    assert_eq!(
        read_c7_response(&mut ipc_b).await.unwrap(),
        (2, Body::Success(()))
    );

    let xfer_deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    loop {
        let sa = svc_a.lock().await.backend_mut().snapshot();
        let sb = svc_b.lock().await.backend_mut().snapshot();
        let ta = sa
            .transfers
            .iter()
            .find(|t| t.transfer_id == sender_tid)
            .unwrap();
        let tb = sb
            .transfers
            .iter()
            .find(|t| t.transfer_id == recv_tid)
            .unwrap();
        if ta.state == TransferState::Complete as i32 && tb.state == TransferState::Complete as i32
        {
            assert_eq!(ta.persisted, payload.len() as u64);
            assert_eq!(tb.persisted, payload.len() as u64);
            break;
        }
        assert!(
            ta.state != TransferState::Failed as i32 && tb.state != TransferState::Failed as i32,
            "transfer failed during control outage: A={ta:?} B={tb:?}"
        );
        assert!(tokio::time::Instant::now() < xfer_deadline);
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(fs::read(&dst).unwrap(), payload);

    drop(ipc_a);
    drop(ipc_b);
    for t in tasks {
        t.abort();
    }
    mesh_a.shutdown();
    mesh_b.shutdown();
    let _ = fs::remove_dir_all(dir_a);
    let _ = fs::remove_dir_all(dir_b);
    let _ = fs::remove_dir_all(files_a);
    let _ = fs::remove_dir_all(files_b);
}

#[tokio::test]
async fn incoming_transfers_concurrent_and_sequential_do_not_collide_in_state_dir() {
    use ara_client::{
        daemon::{PeerMesh, run_control_sync_loop, run_mesh_accept_loop},
        daemon_transfer::{DaemonTransferCoordinator, TRANSFER_EVENT_QUEUE_CAP},
        ipc::grants::FileGrantPurpose,
    };
    use ara_proto::ipc::{AcceptFile, SendFile, TransferState};
    use std::time::{Duration, Instant};

    let dir_a = temp_state_dir("multi-xfer-a");
    let dir_b = temp_state_dir("multi-xfer-b");
    let files_a = temp_state_dir("multi-xfer-files-a");
    let files_b = temp_state_dir("multi-xfer-files-b");
    let shared_xfer_state = dir_b.join("transfers");
    let authority = DeviceKey::from_seed(&[0x53; 32]);
    let authority_id = authority.peer_id();
    let net_id = [0xab; 16];
    let stub = Arc::new(Mutex::new(MeshStubState {
        authority: Some(authority),
        network_id: net_id,
        room_code: "778899".to_owned(),
        allow_revoked_poll: true,
        allow_files: true,
        ..Default::default()
    }));
    let (addr, stub_task) = spawn_mesh_stub(stub).await;
    let endpoint = ControlEndpoint::parse(&format!("http://{addr}")).unwrap();

    let bridge_a = Arc::new(
        ControlBridge::connect(&dir_a, endpoint.clone(), "multi-a", Some(authority_id))
            .await
            .unwrap(),
    );
    let bridge_b = Arc::new(
        ControlBridge::connect(&dir_b, endpoint, "multi-b", Some(authority_id))
            .await
            .unwrap(),
    );
    let peer_a = bridge_a.self_peer_id();
    let peer_b = bridge_b.self_peer_id();

    let (svc_a, principal_a) = open_daemon_service(&dir_a).unwrap();
    let (svc_b, principal_b) = open_daemon_service(&dir_b).unwrap();
    let mesh_a = PeerMesh::bind_for_control(&bridge_a).unwrap();
    let mesh_b = PeerMesh::bind_for_control(&bridge_b).unwrap();

    let (tx_a, rx_a) = tokio::sync::mpsc::channel(TRANSFER_EVENT_QUEUE_CAP);
    let (tx_b, rx_b) = tokio::sync::mpsc::channel(TRANSFER_EVENT_QUEUE_CAP);
    svc_a
        .lock()
        .await
        .backend_mut()
        .attach_transfer_events(tx_a);
    svc_b
        .lock()
        .await
        .backend_mut()
        .attach_transfer_events(tx_b);

    let coord_a = DaemonTransferCoordinator::new(
        svc_a.clone(),
        bridge_a.clone(),
        mesh_a.clone(),
        dir_a.join("transfers"),
    );
    let coord_b = DaemonTransferCoordinator::new(
        svc_b.clone(),
        bridge_b.clone(),
        mesh_b.clone(),
        shared_xfer_state.clone(),
    );
    coord_a.attach_to_mesh();
    coord_b.attach_to_mesh();

    let sess_a = SessionId([0xe1; 16]);
    let sess_b = SessionId([0xe2; 16]);
    let (mut ipc_a, srv_a) = tokio::io::duplex(64 * 1024);
    let (mut ipc_b, srv_b) = tokio::io::duplex(64 * 1024);
    let (svc_a_ipc, bridge_a_ipc, mesh_a_ipc) = (svc_a.clone(), bridge_a.clone(), mesh_a.clone());
    let (svc_b_ipc, bridge_b_ipc, mesh_b_ipc) = (svc_b.clone(), bridge_b.clone(), mesh_b.clone());
    let tasks = vec![
        tokio::spawn(run_mesh_accept_loop(mesh_a.clone(), bridge_a.clone())),
        tokio::spawn(run_mesh_accept_loop(mesh_b.clone(), bridge_b.clone())),
        tokio::spawn(run_control_sync_loop(
            svc_a.clone(),
            bridge_a.clone(),
            mesh_a.clone(),
        )),
        tokio::spawn(run_control_sync_loop(
            svc_b.clone(),
            bridge_b.clone(),
            mesh_b.clone(),
        )),
        tokio::spawn(coord_a.run_event_loop(rx_a)),
        tokio::spawn(coord_b.run_event_loop(rx_b)),
        tokio::spawn(async move {
            let _ = serve_daemon_connection(
                srv_a,
                svc_a_ipc,
                principal_a,
                sess_a,
                1,
                bridge_a_ipc,
                mesh_a_ipc,
            )
            .await;
        }),
        tokio::spawn(async move {
            let _ = serve_daemon_connection(
                srv_b,
                svc_b_ipc,
                principal_b,
                sess_b,
                1,
                bridge_b_ipc,
                mesh_b_ipc,
            )
            .await;
        }),
    ];

    let req_ca = encode_c7_request(1, Command::CreateRoom("Multi Room".to_owned())).unwrap();
    write_c7_frame(&mut ipc_a, &req_ca, MAX_REQUEST_LEN)
        .await
        .unwrap();
    assert_eq!(
        read_c7_response(&mut ipc_a).await.unwrap(),
        (1, Body::RoomCode("778899".to_owned()))
    );
    let req_jb = encode_c7_request(1, Command::JoinRoom("778899".to_owned())).unwrap();
    write_c7_frame(&mut ipc_b, &req_jb, MAX_REQUEST_LEN)
        .await
        .unwrap();
    assert_eq!(
        read_c7_response(&mut ipc_b).await.unwrap(),
        (1, Body::Success(()))
    );

    let mesh_deadline = tokio::time::Instant::now() + Duration::from_secs(8);
    while tokio::time::Instant::now() < mesh_deadline {
        if mesh_a.session(&peer_b).is_some() && mesh_b.session(&peer_a).is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(mesh_a.session(&peer_b).is_some() && mesh_b.session(&peer_a).is_some());

    let p1: Vec<u8> = (0..196_608).map(|i| (i * 17 + 1) as u8).collect();
    let p2: Vec<u8> = (0..262_144).map(|i| (i * 29 + 3) as u8).collect();
    let p3: Vec<u8> = (0..131_072).map(|i| (i * 43 + 7) as u8).collect();
    let s1 = files_a.join("c1.bin");
    let s2 = files_a.join("c2.bin");
    let s3 = files_a.join("seq3.bin");
    let d1 = files_b.join("c1.bin");
    let d2 = files_b.join("c2.bin");
    let d3 = files_b.join("seq3.bin");
    fs::write(&s1, &p1).unwrap();
    fs::write(&s2, &p2).unwrap();
    fs::write(&s3, &p3).unwrap();

    // Queue 2 concurrent sends first.
    let mut sender_ids = Vec::new();
    for (req_id, src) in [(2u64, &s1), (3u64, &s2)] {
        let g = svc_a
            .lock()
            .await
            .grants_mut()
            .issue(
                principal_a,
                sess_a,
                FileGrantPurpose::SendSource,
                src.clone(),
                Duration::from_secs(30),
                Instant::now(),
            )
            .unwrap();
        let req = encode_c7_request(
            req_id,
            Command::SendFile(SendFile {
                peer_id: Bytes::copy_from_slice(&peer_b.0),
                source_grant: Bytes::copy_from_slice(&g.token),
            }),
        )
        .unwrap();
        write_c7_frame(&mut ipc_a, &req, MAX_REQUEST_LEN)
            .await
            .unwrap();
        let (_, Body::TransferId(tid)) = read_c7_response(&mut ipc_a).await.unwrap() else {
            panic!("expected TransferId for concurrent send {req_id}");
        };
        sender_ids.push(tid);
    }

    let offer_deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    let mut recv_ids = Vec::new();
    for (acc_id, name, dst) in [(2u64, "c1.bin", &d1), (3u64, "c2.bin", &d2)] {
        let rtid = loop {
            let sb = svc_b.lock().await.backend_mut().snapshot();
            if let Some(t) = sb.transfers.iter().find(|t| {
                t.incoming && t.display_name == name && t.state == TransferState::Offered as i32
            }) {
                break t.transfer_id;
            }
            assert!(tokio::time::Instant::now() < offer_deadline);
            tokio::time::sleep(Duration::from_millis(80)).await;
        };
        let g = svc_b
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
        let req = encode_c7_request(
            acc_id,
            Command::AcceptFile(AcceptFile {
                transfer_id: rtid,
                destination_grant: Bytes::copy_from_slice(&g.token),
            }),
        )
        .unwrap();
        write_c7_frame(&mut ipc_b, &req, MAX_REQUEST_LEN)
            .await
            .unwrap();
        assert_eq!(
            read_c7_response(&mut ipc_b).await.unwrap(),
            (acc_id, Body::Success(()))
        );
        recv_ids.push(rtid);
    }

    let done_deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    loop {
        let sa = svc_a.lock().await.backend_mut().snapshot();
        let sb = svc_b.lock().await.backend_mut().snapshot();
        let a_ok = sender_ids.iter().all(|id| {
            sa.transfers
                .iter()
                .find(|t| t.transfer_id == *id)
                .is_some_and(|t| t.state == TransferState::Complete as i32)
        });
        let b_ok = recv_ids.iter().all(|id| {
            sb.transfers
                .iter()
                .find(|t| t.transfer_id == *id)
                .is_some_and(|t| t.state == TransferState::Complete as i32)
        });
        if a_ok && b_ok {
            break;
        }
        assert!(tokio::time::Instant::now() < done_deadline);
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    // Then run 1 sequential send on the same state_dir.
    let g3 = svc_a
        .lock()
        .await
        .grants_mut()
        .issue(
            principal_a,
            sess_a,
            FileGrantPurpose::SendSource,
            s3,
            Duration::from_secs(30),
            Instant::now(),
        )
        .unwrap();
    let req3 = encode_c7_request(
        4,
        Command::SendFile(SendFile {
            peer_id: Bytes::copy_from_slice(&peer_b.0),
            source_grant: Bytes::copy_from_slice(&g3.token),
        }),
    )
    .unwrap();
    write_c7_frame(&mut ipc_a, &req3, MAX_REQUEST_LEN)
        .await
        .unwrap();
    let (_, Body::TransferId(st3)) = read_c7_response(&mut ipc_a).await.unwrap() else {
        panic!("expected TransferId for sequential send");
    };
    let seq_deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    let rt3 = loop {
        let sb = svc_b.lock().await.backend_mut().snapshot();
        if let Some(t) = sb.transfers.iter().find(|t| {
            t.incoming && t.display_name == "seq3.bin" && t.state == TransferState::Offered as i32
        }) {
            break t.transfer_id;
        }
        assert!(tokio::time::Instant::now() < seq_deadline);
        tokio::time::sleep(Duration::from_millis(80)).await;
    };
    let gr3 = svc_b
        .lock()
        .await
        .grants_mut()
        .issue(
            principal_b,
            sess_b,
            FileGrantPurpose::ReceiveDestination,
            d3.clone(),
            Duration::from_secs(30),
            Instant::now(),
        )
        .unwrap();
    let acc3 = encode_c7_request(
        4,
        Command::AcceptFile(AcceptFile {
            transfer_id: rt3,
            destination_grant: Bytes::copy_from_slice(&gr3.token),
        }),
    )
    .unwrap();
    write_c7_frame(&mut ipc_b, &acc3, MAX_REQUEST_LEN)
        .await
        .unwrap();
    assert_eq!(
        read_c7_response(&mut ipc_b).await.unwrap(),
        (4, Body::Success(()))
    );
    let seq_done = tokio::time::Instant::now() + Duration::from_secs(12);
    loop {
        let sa = svc_a.lock().await.backend_mut().snapshot();
        let sb = svc_b.lock().await.backend_mut().snapshot();
        let ta = sa.transfers.iter().find(|t| t.transfer_id == st3).unwrap();
        let tb = sb.transfers.iter().find(|t| t.transfer_id == rt3).unwrap();
        if ta.state == TransferState::Complete as i32 && tb.state == TransferState::Complete as i32
        {
            break;
        }
        assert!(tokio::time::Instant::now() < seq_done);
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    assert_eq!(fs::read(&d1).unwrap(), p1);
    assert_eq!(fs::read(&d2).unwrap(), p2);
    assert_eq!(fs::read(&d3).unwrap(), p3);
    assert_eq!(
        fs::read_dir(&shared_xfer_state)
            .unwrap()
            .filter_map(Result::ok)
            .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()))
            .count(),
        3
    );

    drop(ipc_a);
    drop(ipc_b);
    for t in tasks {
        t.abort();
    }
    mesh_a.shutdown();
    mesh_b.shutdown();
    stub_task.abort();
    let _ = fs::remove_dir_all(dir_a);
    let _ = fs::remove_dir_all(dir_b);
    let _ = fs::remove_dir_all(files_a);
    let _ = fs::remove_dir_all(files_b);
}

struct StubPasskeyEntry {
    secret_hex: String,
    max_uses: Option<u32>,
    use_count: u32,
    expires_at: Option<u64>,
    revoked: bool,
}

struct StubRelayRoute {
    low: PeerId,
    high: PeerId,
    low_half: serde_json::Value,
    high_half: serde_json::Value,
}

struct HttpsTestStubState {
    authority: DeviceKey,
    network_id: [u8; 16],
    room_name: String,
    room_code: String,
    room_version: u64,
    members: Vec<PeerId>,
    tokens: std::collections::HashMap<PeerId, [u8; 16]>,
    candidates: std::collections::HashMap<PeerId, serde_json::Value>,
    passkeys: Vec<StubPasskeyEntry>,
    relay_udp_endpoint: Option<SocketAddr>,
    relay_allocs: std::collections::HashMap<PeerId, u64>,
    relay_routes: Vec<StubRelayRoute>,
    relay_installer: Option<Arc<InProcessUdpRelay>>,
    force_unreachable_candidate: bool,
    #[allow(dead_code)]
    next_pk_seq: u8,
    next_handle: u64,
}

struct InProcessRelayFwd {
    dst_alloc: u64,
    window: ara_identity::ReplayWindow,
    out_signer: ara_identity::RelaySigner,
    tx_ctr: u32,
}

#[derive(Default)]
struct InProcessRelayTables {
    alloc_addrs: std::collections::HashMap<u64, SocketAddr>,
    next_alloc: u64,
    routes: std::collections::HashMap<u64, InProcessRelayFwd>,
}

struct InProcessUdpRelay {
    addr: SocketAddr,
    tables: Arc<Mutex<InProcessRelayTables>>,
    task: tokio::task::JoinHandle<()>,
}

impl InProcessUdpRelay {
    async fn spawn() -> Arc<Self> {
        let udp = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let addr = udp.local_addr().unwrap();
        let tables = Arc::new(Mutex::new(InProcessRelayTables {
            next_alloc: 100,
            ..Default::default()
        }));
        let tables_c = tables.clone();
        let udp_c = udp.clone();
        let task = tokio::spawn(async move {
            let mut buf = vec![0u8; 2048];
            while let Ok((n, from)) = udp_c.recv_from(&mut buf).await {
                let pkt = &buf[..n];
                if pkt.len() >= 9 && &pkt[..8] == b"ARACTRL1" {
                    match pkt[8] {
                        0x01 if pkt.len() == 41 => {
                            let mut resp = [0u8; 41];
                            resp[..8].copy_from_slice(b"ARACTRL1");
                            resp[8] = 0x81;
                            resp[9..17].copy_from_slice(&1u64.to_be_bytes());
                            resp[17..25].copy_from_slice(&60_000u64.to_be_bytes());
                            resp[25..41].copy_from_slice(&[0x42; 16]);
                            let _ = udp_c.send_to(&resp, from).await;
                        }
                        0x02 if pkt.len() == 73 => {
                            let alloc_id = {
                                let mut t = tables_c.lock().unwrap();
                                t.next_alloc += 1;
                                let id = t.next_alloc;
                                t.alloc_addrs.insert(id, from);
                                id
                            };
                            let mut resp = [0u8; 57];
                            resp[..8].copy_from_slice(b"ARACTRL1");
                            resp[8] = 0x82;
                            resp[9..17].copy_from_slice(&alloc_id.to_be_bytes());
                            resp[17..25].copy_from_slice(&120_000u64.to_be_bytes());
                            resp[25..41].copy_from_slice(&[0x55; 16]);
                            resp[41..57].copy_from_slice(&[0x66; 16]);
                            let _ = udp_c.send_to(&resp, from).await;
                        }
                        0x03 if pkt.len() == 40 => {
                            let mut resp = [0u8; 36];
                            resp[..8].copy_from_slice(b"ARACTRL1");
                            resp[8] = 0x83;
                            resp[9..17].copy_from_slice(&pkt[9..17]);
                            match from.ip() {
                                std::net::IpAddr::V4(v4) => {
                                    resp[17] = 4;
                                    resp[18..22].copy_from_slice(&v4.octets());
                                }
                                std::net::IpAddr::V6(v6) => {
                                    resp[17] = 6;
                                    resp[18..34].copy_from_slice(&v6.octets());
                                }
                            }
                            resp[34..36].copy_from_slice(&from.port().to_be_bytes());
                            let _ = udp_c.send_to(&resp, from).await;
                        }
                        _ => {}
                    }
                    continue;
                }
                if pkt.len() > ara_proto::RelayHeader::LEN
                    && let Ok(hdr) =
                        ara_proto::RelayHeader::decode(&pkt[..ara_proto::RelayHeader::LEN])
                {
                    let payload = &pkt[ara_proto::RelayHeader::LEN..];
                    let fwd = {
                        let mut t = tables_c.lock().unwrap();
                        if let Some(route) = t.routes.get_mut(&hdr.route_handle)
                            && route.window.verify(&hdr, payload).is_ok()
                        {
                            let dst_alloc = route.dst_alloc;
                            let ctr = route.tx_ctr;
                            route.tx_ctr = ctr.wrapping_add(1);
                            let out_hdr = route.out_signer.sign(ctr, payload);
                            t.alloc_addrs
                                .get(&dst_alloc)
                                .copied()
                                .map(|dst| (dst, out_hdr))
                        } else {
                            None
                        }
                    };
                    if let Some((dst, out_hdr)) = fwd {
                        let mut out =
                            Vec::with_capacity(ara_proto::RelayHeader::LEN + payload.len());
                        out.extend_from_slice(&out_hdr.encode());
                        out.extend_from_slice(payload);
                        let _ = udp_c.send_to(&out, dst).await;
                    }
                }
            }
        });
        Arc::new(Self { addr, tables, task })
    }

    fn install_one_way(
        &self,
        dst_alloc: u64,
        in_handle: u64,
        in_key: [u8; 32],
        out_handle: u64,
        out_key: [u8; 32],
    ) {
        self.tables.lock().unwrap().routes.insert(
            in_handle,
            InProcessRelayFwd {
                dst_alloc,
                window: ara_identity::ReplayWindow::new(in_handle, in_key),
                out_signer: ara_identity::RelaySigner::new(out_handle, out_key),
                tx_ctr: 0,
            },
        );
    }
}

impl Drop for InProcessUdpRelay {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn spawn_https_control_stub(
    state: Arc<Mutex<HttpsTestStubState>>,
) -> (SocketAddr, String, tokio::task::JoinHandle<()>) {
    #[expect(deprecated, reason = "workspace pins rustls to ring")]
    let _ = rustls::crypto::ring::default_provider().install_default();
    let (cert_der, key_der) = {
        let g = state.lock().unwrap();
        g.authority
            .tls_identity_for_sans(&["127.0.0.1".to_owned(), "localhost".to_owned()])
            .unwrap()
    };
    #[expect(deprecated, reason = "workspace pins rustls to ring")]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut tls_cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der)
        .unwrap();
    tls_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(tls_cfg));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let url = format!("https://{addr}");
    let url_c = url.clone();
    let task = tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            let st = state.clone();
            let _base_url = url_c.clone();
            tokio::spawn(async move {
                let Ok(mut stream) = acceptor.accept(tcp).await else {
                    return;
                };
                let mut buf = vec![0u8; 32 * 1024];
                let mut total = 0usize;
                loop {
                    let Ok(n) = stream.read(&mut buf[total..]).await else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    total += n;
                    if let Some(hdr_end) = buf[..total].windows(4).position(|w| w == b"\r\n\r\n") {
                        let hdr = String::from_utf8_lossy(&buf[..hdr_end]).into_owned();
                        let cl = hdr
                            .lines()
                            .find_map(|l| {
                                let (k, v) = l.split_once(':')?;
                                k.trim()
                                    .eq_ignore_ascii_case("content-length")
                                    .then(|| v.trim().parse::<usize>().ok())
                                    .flatten()
                            })
                            .unwrap_or(0);
                        if total >= hdr_end + 4 + cl {
                            let req_line = hdr.lines().next().unwrap_or("");
                            let mut parts = req_line.split_whitespace();
                            let method = parts.next().unwrap_or("");
                            let path = parts.next().unwrap_or("");
                            let caller_peer = hdr.lines().find_map(|l| {
                                let (k, v) = l.split_once(':')?;
                                k.trim()
                                    .eq_ignore_ascii_case("x-ara-peer-id")
                                    .then(|| hex::decode(v.trim()).ok())
                                    .flatten()
                                    .and_then(|b| <[u8; 32]>::try_from(b).ok())
                                    .map(PeerId)
                            });
                            let body = &buf[hdr_end + 4..hdr_end + 4 + cl];
                            let (status, content_type, resp_body) = {
                                let mut g = st.lock().unwrap();
                                let auth_id = g.authority.peer_id();
                                let auth_hex = hex::encode(auth_id.0);
                                let net_hex = hex::encode(g.network_id);
                                match (method, path) {
                                    ("GET", "/v1/version") => (
                                        200u16,
                                        "application/json",
                                        serde_json::to_vec(&serde_json::json!({
                                            "component": "control",
                                            "version": "0.2.0",
                                            "api_min": 1,
                                            "api_max": 1,
                                        }))
                                        .unwrap(),
                                    ),
                                    ("GET", p)
                                        if p == "/v1/netcheck"
                                            || p.starts_with("/v1/netcheck?challenge=") =>
                                    {
                                        let ch = p.strip_prefix("/v1/netcheck?challenge=");
                                        let sig_hex = ch.and_then(|c| {
                                            let b = hex::decode(c).ok()?;
                                            let s = g.authority.sign_domain_message(
                                                b"Ara-Control-Netcheck-v1\0",
                                                &b,
                                            );
                                            Some(hex::encode(s))
                                        });
                                        (
                                            200u16,
                                            "application/json",
                                            serde_json::to_vec(&serde_json::json!({
                                                "region": "test-https",
                                                "authority_peer_id": auth_hex,
                                                "observed_ip": "127.0.0.1",
                                                "public_https": true,
                                                "relay_udp_endpoint": g.relay_udp_endpoint.map(|a| a.to_string()),
                                                "server_time_unix_secs": unix_now(),
                                                "challenge": ch,
                                                "challenge_sig_hex": sig_hex,
                                            }))
                                            .unwrap(),
                                        )
                                    }
                                    ("POST", "/v1/passkeys/redeem") => {
                                        let v: serde_json::Value =
                                            serde_json::from_slice(body).unwrap();
                                        let peer_hex = v["peer_id"].as_str().unwrap().to_owned();
                                        let secret =
                                            v["passkey_secret_hex"].as_str().unwrap().to_owned();
                                        let pid = PeerId(
                                            hex::decode(&peer_hex).unwrap().try_into().unwrap(),
                                        );
                                        let found = g
                                            .passkeys
                                            .iter_mut()
                                            .find(|p| p.secret_hex.eq_ignore_ascii_case(&secret));
                                        match found {
                                            None => (
                                                401u16,
                                                "application/json",
                                                serde_json::to_vec(&serde_json::json!({
                                                    "error_code": ErrorCode::Unauthenticated as i32
                                                }))
                                                .unwrap(),
                                            ),
                                            Some(pk)
                                                if pk.revoked
                                                    || pk
                                                        .max_uses
                                                        .is_some_and(|m| pk.use_count >= m)
                                                    || pk
                                                        .expires_at
                                                        .is_some_and(|e| e <= unix_now()) =>
                                            {
                                                (
                                                    403u16,
                                                    "application/json",
                                                    serde_json::to_vec(&serde_json::json!({
                                                        "error_code": ErrorCode::Forbidden as i32
                                                    }))
                                                    .unwrap(),
                                                )
                                            }
                                            Some(pk) => {
                                                pk.use_count += 1;
                                                let tok = *g
                                                    .tokens
                                                    .entry(pid)
                                                    .or_insert_with(|| [pid.0[0] ^ 0x3c; 16]);
                                                (
                                                    200u16,
                                                    "application/json",
                                                    serde_json::to_vec(&serde_json::json!({
                                                        "kind": "enrollment",
                                                        "peer_id": peer_hex,
                                                        "auth_token": hex::encode(tok),
                                                        "authority_peer_id": auth_hex,
                                                        "registered_at_unix_secs": unix_now(),
                                                        "room": serde_json::Value::Null,
                                                    }))
                                                    .unwrap(),
                                                )
                                            }
                                        }
                                    }
                                    ("POST", "/v1/rooms") => {
                                        let caller = caller_peer.unwrap();
                                        let v: serde_json::Value =
                                            serde_json::from_slice(body).unwrap();
                                        g.room_name = v["room_name"].as_str().unwrap().to_owned();
                                        g.room_version += 1;
                                        g.members = vec![caller];
                                        let frame = sign_frame_acl(
                                            &g.authority,
                                            g.network_id,
                                            g.room_version,
                                            unix_now() + 300,
                                            vec![(caller, [100, 64, 0, 1])],
                                            true,
                                        );
                                        (
                                            201u16,
                                            "application/json",
                                            serde_json::to_vec(&serde_json::json!({
                                                "network_id": net_hex,
                                                "room_name": g.room_name,
                                                "room_code": g.room_code,
                                                "snapshot": {
                                                    "network_id": net_hex,
                                                    "authority_peer_id": auth_hex,
                                                    "version": g.room_version,
                                                    "issued_at_unix_secs": unix_now(),
                                                    "refresh_after_unix_secs": unix_now() + 120,
                                                    "expires_at_unix_secs": unix_now() + 300,
                                                    "signed_snapshot_hex": hex::encode(frame),
                                                }
                                            }))
                                            .unwrap(),
                                        )
                                    }
                                    ("POST", "/v1/rooms/join") => {
                                        let caller = caller_peer.unwrap();
                                        let v: serde_json::Value =
                                            serde_json::from_slice(body).unwrap();
                                        if v["room_code"].as_str() != Some(g.room_code.as_str()) {
                                            (404u16, "application/json", b"{}".to_vec())
                                        } else {
                                            if !g.members.contains(&caller) {
                                                g.members.push(caller);
                                            }
                                            g.room_version += 1;
                                            let members: Vec<(PeerId, [u8; 4])> = g
                                                .members
                                                .iter()
                                                .enumerate()
                                                .map(|(i, p)| (*p, [100, 64, 0, i as u8 + 1]))
                                                .collect();
                                            let frame = sign_frame_acl(
                                                &g.authority,
                                                g.network_id,
                                                g.room_version,
                                                unix_now() + 300,
                                                members,
                                                true,
                                            );
                                            (
                                                200u16,
                                                "application/json",
                                                serde_json::to_vec(&serde_json::json!({
                                                    "network_id": net_hex,
                                                    "room_name": g.room_name,
                                                    "virtual_ip": "100.64.0.2",
                                                    "snapshot": {
                                                        "network_id": net_hex,
                                                        "authority_peer_id": auth_hex,
                                                        "version": g.room_version,
                                                        "issued_at_unix_secs": unix_now(),
                                                        "refresh_after_unix_secs": unix_now() + 120,
                                                        "expires_at_unix_secs": unix_now() + 300,
                                                        "signed_snapshot_hex": hex::encode(frame),
                                                    }
                                                }))
                                                .unwrap(),
                                            )
                                        }
                                    }
                                    ("GET", p)
                                        if p.split('?')
                                            .next()
                                            .unwrap_or(p)
                                            .ends_with("/snapshots/latest.pb") =>
                                    {
                                        let members: Vec<(PeerId, [u8; 4])> = g
                                            .members
                                            .iter()
                                            .enumerate()
                                            .map(|(i, p)| (*p, [100, 64, 0, i as u8 + 1]))
                                            .collect();
                                        let frame = sign_frame_acl(
                                            &g.authority,
                                            g.network_id,
                                            g.room_version,
                                            unix_now() + 300,
                                            members,
                                            true,
                                        );
                                        (200u16, "application/octet-stream", frame)
                                    }
                                    ("PUT", p) if p.ends_with("/candidates") => {
                                        let caller = caller_peer.unwrap();
                                        let v: serde_json::Value =
                                            serde_json::from_slice(body).unwrap();
                                        let cands = if g.force_unreachable_candidate {
                                            serde_json::json!([{
                                                "addr": "127.0.0.1:1",
                                                "transport": "quic",
                                                "priority": 100
                                            }])
                                        } else {
                                            v["candidates"].clone()
                                        };
                                        let lease = serde_json::json!({
                                            "peer_id": hex::encode(caller.0),
                                            "generation": v["generation"],
                                            "lease_expires_at_unix_secs": unix_now() + 60,
                                            "candidates": cands,
                                        });
                                        g.candidates.insert(caller, lease.clone());
                                        (
                                            200u16,
                                            "application/json",
                                            serde_json::to_vec(&lease).unwrap(),
                                        )
                                    }
                                    ("GET", p) if p.split('?').next().unwrap_or(p).ends_with("/candidates") => {
                                        let list: Vec<serde_json::Value> = g
                                            .members
                                            .iter()
                                            .filter_map(|m| g.candidates.get(m).cloned())
                                            .collect();
                                        (
                                            200u16,
                                            "application/json",
                                            serde_json::to_vec(&list).unwrap(),
                                        )
                                    }
                                    ("PUT", p) if p.ends_with("/relay-allocation") => {
                                        let caller = caller_peer.unwrap();
                                        let v: serde_json::Value =
                                            serde_json::from_slice(body).unwrap();
                                        let alloc_id = v["allocation_id"].as_u64().unwrap();
                                        g.relay_allocs.insert(caller, alloc_id);
                                        (
                                            200u16,
                                            "application/json",
                                            serde_json::to_vec(&serde_json::json!({
                                                "relay_id": "relay-test",
                                                "relay_udp_endpoint": g.relay_udp_endpoint.unwrap().to_string(),
                                                "expires_at_unix_secs": unix_now() + 120,
                                            }))
                                            .unwrap(),
                                        )
                                    }
                                    ("POST", p) if p.ends_with("/relay-routes") => {
                                        let caller = caller_peer.unwrap();
                                        let v: serde_json::Value =
                                            serde_json::from_slice(body).unwrap();
                                        let target = PeerId(
                                            hex::decode(v["target_peer_id"].as_str().unwrap())
                                                .unwrap()
                                                .try_into()
                                                .unwrap(),
                                        );
                                        let (low, high) = if caller.0 <= target.0 {
                                            (caller, target)
                                        } else {
                                            (target, caller)
                                        };
                                        let (Some(&low_alloc), Some(&high_alloc)) =
                                            (g.relay_allocs.get(&low), g.relay_allocs.get(&high))
                                        else {
                                            return;
                                        };
                                        let existing = g
                                            .relay_routes
                                            .iter()
                                            .find(|r| r.low == low && r.high == high);
                                        let half = if let Some(r) = existing {
                                            if caller == low {
                                                r.low_half.clone()
                                            } else {
                                                r.high_half.clone()
                                            }
                                        } else {
                                            let base = g.next_handle;
                                            g.next_handle += 4;
                                            let (ltx, hrx, htx, lrx) =
                                                (base, base + 1, base + 2, base + 3);
                                            let (ltx_k, hrx_k, htx_k, lrx_k) =
                                                ([0x11; 32], [0x22; 32], [0x33; 32], [0x44; 32]);
                                            let relay_ep = g.relay_udp_endpoint.unwrap();
                                            if let Some(relay) = g.relay_installer.as_ref() {
                                                relay.install_one_way(
                                                    high_alloc, ltx, ltx_k, hrx, hrx_k,
                                                );
                                                relay.install_one_way(
                                                    low_alloc, htx, htx_k, lrx, lrx_k,
                                                );
                                            }
                                            let low_half = serde_json::json!({
                                                "route_id": "0102030405060708",
                                                "relay_id": "relay-test",
                                                "relay_udp_endpoint": relay_ep.to_string(),
                                                "peer_id": hex::encode(high.0),
                                                "tx_handle": ltx,
                                                "tx_key_hex": hex::encode(ltx_k),
                                                "rx_handle": lrx,
                                                "rx_key_hex": hex::encode(lrx_k),
                                                "expires_at_unix_secs": unix_now() + 55,
                                            });
                                            let high_half = serde_json::json!({
                                                "route_id": "0102030405060708",
                                                "relay_id": "relay-test",
                                                "relay_udp_endpoint": relay_ep.to_string(),
                                                "peer_id": hex::encode(low.0),
                                                "tx_handle": htx,
                                                "tx_key_hex": hex::encode(htx_k),
                                                "rx_handle": hrx,
                                                "rx_key_hex": hex::encode(hrx_k),
                                                "expires_at_unix_secs": unix_now() + 55,
                                            });
                                            g.relay_routes.push(StubRelayRoute {
                                                low,
                                                high,
                                                low_half: low_half.clone(),
                                                high_half: high_half.clone(),
                                            });
                                            if caller == low { low_half } else { high_half }
                                        };
                                        (
                                            200u16,
                                            "application/json",
                                            serde_json::to_vec(&half).unwrap(),
                                        )
                                    }
                                    ("GET", p) if p.ends_with("/relay-routes") => {
                                        let caller = caller_peer.unwrap();
                                        let list: Vec<serde_json::Value> = g
                                            .relay_routes
                                            .iter()
                                            .filter_map(|r| {
                                                if caller == r.low {
                                                    Some(r.low_half.clone())
                                                } else if caller == r.high {
                                                    Some(r.high_half.clone())
                                                } else {
                                                    None
                                                }
                                            })
                                            .collect();
                                        (
                                            200u16,
                                            "application/json",
                                            serde_json::to_vec(&list).unwrap(),
                                        )
                                    }
                                    _ => (404u16, "application/json", b"{}".to_vec()),
                                }
                            };
                            let head = format!(
                                "HTTP/1.1 {status} OK\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                resp_body.len()
                            );
                            let _ = stream.write_all(head.as_bytes()).await;
                            let _ = stream.write_all(&resp_body).await;
                            let _ = stream.flush().await;
                            return;
                        }
                    }
                    if total == buf.len() {
                        return;
                    }
                }
            });
        }
    });
    (addr, url, task)
}

#[tokio::test]
async fn https_self_signed_control_passkeys_ping_and_file_transfer() {
    use ara_client::{
        daemon::{PeerMesh, run_control_sync_loop, run_mesh_accept_loop},
        daemon_transfer::{DaemonTransferCoordinator, TRANSFER_EVENT_QUEUE_CAP},
        ipc::{
            grants::FileGrantPurpose,
            service::{encode_c7_v2_request, read_c7_v2_response},
        },
    };
    use ara_proto::{
        ipc::{
            AcceptFile, SendFile, TransferState,
            v2::{BodyV2, CommandV2},
        },
        passkey::{PasskeyKind, PasskeyToken},
    };
    use std::time::{Duration, Instant};

    let dir_a = temp_state_dir("https-pk-a");
    let dir_b = temp_state_dir("https-pk-b");
    let dir_c = temp_state_dir("https-pk-c");
    let files_a = temp_state_dir("https-pk-files-a");
    let files_b = temp_state_dir("https-pk-files-b");

    let authority = DeviceKey::from_seed(&[0x61; 32]);
    let authority_id = authority.peer_id();
    let enroll_secret = [0x62; 24];
    let stub = Arc::new(Mutex::new(HttpsTestStubState {
        authority,
        network_id: [0x63; 16],
        room_name: String::new(),
        room_code: "112233".to_owned(),
        room_version: 0,
        members: Vec::new(),
        tokens: std::collections::HashMap::new(),
        candidates: std::collections::HashMap::new(),
        passkeys: vec![StubPasskeyEntry {
            secret_hex: hex::encode(enroll_secret),
            max_uses: Some(1),
            use_count: 0,
            expires_at: None,
            revoked: false,
        }],
        relay_udp_endpoint: None,
        relay_allocs: std::collections::HashMap::new(),
        relay_routes: Vec::new(),
        relay_installer: None,
        force_unreachable_candidate: false,
        next_pk_seq: 10,
        next_handle: 1000,
    }));
    let (_addr, url, stub_task) = spawn_https_control_stub(stub.clone()).await;
    let endpoint = ControlEndpoint::parse(&url).unwrap();

    let nc = ControlBridge::netcheck_control(&endpoint, Some(authority_id))
        .await
        .unwrap();
    assert!(nc.public_https);

    let enroll_tok = PasskeyToken {
        version: 1,
        kind: PasskeyKind::Enrollment,
        control_url: url.clone(),
        authority_peer_id: authority_id,
        secret: enroll_secret.to_vec(),
        key_id: [0x01; 8],
        label: "bootstrap".to_owned(),
        expires_at_unix_secs: None,
        max_uses: Some(1),
    };
    let (bridge_a, room_a_init) = ControlBridge::connect_with_passkey(
        &dir_a,
        endpoint.clone(),
        "node-a",
        Some(authority_id),
        Some(&enroll_tok),
    )
    .await
    .unwrap();
    assert!(room_a_init.is_none());
    let bridge_a = Arc::new(bridge_a);
    let peer_a = bridge_a.self_peer_id();

    let (svc_a, principal_a) = open_daemon_service(&dir_a).unwrap();
    let mesh_a = PeerMesh::bind_for_control(&bridge_a).unwrap();
    let (tx_a, rx_a) = tokio::sync::mpsc::channel(TRANSFER_EVENT_QUEUE_CAP);
    svc_a
        .lock()
        .await
        .backend_mut()
        .attach_transfer_events(tx_a);
    let coord_a = DaemonTransferCoordinator::new(
        svc_a.clone(),
        bridge_a.clone(),
        mesh_a.clone(),
        dir_a.join("transfers"),
    );
    coord_a.attach_to_mesh();
    let sess_a = SessionId([0xc1; 16]);
    let (mut ipc_a, srv_a) = tokio::io::duplex(64 * 1024);
    let mut tasks = vec![
        tokio::spawn(run_mesh_accept_loop(mesh_a.clone(), bridge_a.clone())),
        tokio::spawn(run_control_sync_loop(
            svc_a.clone(),
            bridge_a.clone(),
            mesh_a.clone(),
        )),
        tokio::spawn(coord_a.run_event_loop(rx_a)),
        tokio::spawn({
            let (s, b, m) = (svc_a.clone(), bridge_a.clone(), mesh_a.clone());
            async move {
                let _ = serve_daemon_connection(srv_a, s, principal_a, sess_a, 1, b, m).await;
            }
        }),
    ];

    let req_ca = encode_c7_request(1, Command::CreateRoom("HTTPS Room".to_owned())).unwrap();
    write_c7_frame(&mut ipc_a, &req_ca, MAX_REQUEST_LEN)
        .await
        .unwrap();
    assert_eq!(
        read_c7_response(&mut ipc_a).await.unwrap(),
        (1, Body::RoomCode("112233".to_owned()))
    );

    // Seed single-use enrollment passkey in stub control store for daemon B.
    let enroll_b_secret = [0x77; 24];
    stub.lock().unwrap().passkeys.push(StubPasskeyEntry {
        secret_hex: hex::encode(enroll_b_secret),
        max_uses: Some(1),
        use_count: 0,
        expires_at: Some(unix_now() + 300),
        revoked: false,
    });
    let enroll_b_tok = PasskeyToken {
        version: 1,
        kind: PasskeyKind::Enrollment,
        control_url: url.clone(),
        authority_peer_id: authority_id,
        secret: enroll_b_secret.to_vec(),
        key_id: [0x42; 8],
        label: "enroll-b".to_owned(),
        expires_at_unix_secs: Some(unix_now() + 300),
        max_uses: Some(1),
    };

    // Daemon B enrolls with single-use enrollment passkey and joins via room code.
    let (bridge_b, joined_b) = ControlBridge::connect_with_passkey(
        &dir_b,
        endpoint.clone(),
        "node-b",
        Some(authority_id),
        Some(&enroll_b_tok),
    )
    .await
    .unwrap();
    assert!(joined_b.is_none(), "enrollment passkey must not auto-join");
    let eb = bridge_b.begin_room_op();
    let joined_b = bridge_b.join_room(eb, "112233").await.unwrap();
    bridge_b.install_room(&joined_b).unwrap();
    let bridge_b = Arc::new(bridge_b);
    let peer_b = bridge_b.self_peer_id();

    // Third peer trying to reuse the single-use enrollment passkey fails.
    assert!(
        ControlBridge::connect_with_passkey(
            &dir_c,
            endpoint,
            "node-c",
            Some(authority_id),
            Some(&enroll_b_tok),
        )
        .await
        .is_err()
    );

    let (svc_b, principal_b) = open_daemon_service(&dir_b).unwrap();
    svc_b
        .lock()
        .await
        .backend_mut()
        .set_verified_room(joined_b.room_name, None, joined_b.peers)
        .unwrap();
    let mesh_b = PeerMesh::bind_for_control(&bridge_b).unwrap();
    let (tx_b, rx_b) = tokio::sync::mpsc::channel(TRANSFER_EVENT_QUEUE_CAP);
    svc_b
        .lock()
        .await
        .backend_mut()
        .attach_transfer_events(tx_b);
    let coord_b = DaemonTransferCoordinator::new(
        svc_b.clone(),
        bridge_b.clone(),
        mesh_b.clone(),
        dir_b.join("transfers"),
    );
    coord_b.attach_to_mesh();
    let sess_b = SessionId([0xc2; 16]);
    let (mut ipc_b, srv_b) = tokio::io::duplex(64 * 1024);
    tasks.push(tokio::spawn(run_mesh_accept_loop(
        mesh_b.clone(),
        bridge_b.clone(),
    )));
    tasks.push(tokio::spawn(run_control_sync_loop(
        svc_b.clone(),
        bridge_b.clone(),
        mesh_b.clone(),
    )));
    tasks.push(tokio::spawn(coord_b.run_event_loop(rx_b)));
    tasks.push(tokio::spawn({
        let (s, b, m) = (svc_b.clone(), bridge_b.clone(), mesh_b.clone());
        async move {
            let _ = serve_daemon_connection(srv_b, s, principal_b, sess_b, 1, b, m).await;
        }
    }));

    let mesh_deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    loop {
        let sa = svc_a.lock().await.backend_mut().snapshot();
        let sb = svc_b.lock().await.backend_mut().snapshot();
        if sa.peers.len() == 1
            && sb.peers.len() == 1
            && sa.peers[0].path == PathKind::Direct as i32
            && sb.peers[0].path == PathKind::Direct as i32
        {
            break;
        }
        assert!(
            tokio::time::Instant::now() < mesh_deadline,
            "HTTPS direct mesh did not converge: A={sa:?} B={sb:?}"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    // Live PingPeer and GetNetStatus over C7 v2.
    let req_ping =
        encode_c7_v2_request(4, CommandV2::PingPeer(Bytes::copy_from_slice(&peer_b.0))).unwrap();
    write_c7_frame(&mut ipc_a, &req_ping, MAX_REQUEST_LEN)
        .await
        .unwrap();
    let (_, BodyV2::PingResult(ping)) = read_c7_v2_response(&mut ipc_a).await.unwrap() else {
        panic!("expected PingResult");
    };
    assert_eq!(ping.path, PathKind::Direct as i32);

    let req_ns = encode_c7_v2_request(5, CommandV2::GetNetStatus(())).unwrap();
    write_c7_frame(&mut ipc_a, &req_ns, MAX_REQUEST_LEN)
        .await
        .unwrap();
    let (_, BodyV2::NetStatus(ns)) = read_c7_v2_response(&mut ipc_a).await.unwrap() else {
        panic!("expected NetStatus");
    };
    assert!(!ns.local_addrs.is_empty());

    // 128 KiB C6 v2 file transfer over the HTTPS-coordinated direct link.
    let payload: Vec<u8> = (0..(128 * 1024))
        .map(|i| ((i * 31) ^ (i >> 3)) as u8)
        .collect();
    let src = files_a.join("https-128k.bin");
    let dst = files_b.join("https-recv-128k.bin");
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
    let req_send = encode_c7_request(
        6,
        Command::SendFile(SendFile {
            peer_id: Bytes::copy_from_slice(&peer_b.0),
            source_grant: Bytes::copy_from_slice(&gs.token),
        }),
    )
    .unwrap();
    write_c7_frame(&mut ipc_a, &req_send, MAX_REQUEST_LEN)
        .await
        .unwrap();
    let (_, Body::TransferId(sender_tid)) = read_c7_response(&mut ipc_a).await.unwrap() else {
        panic!("expected TransferId");
    };
    let offer_deadline = tokio::time::Instant::now() + Duration::from_secs(8);
    let recv_tid = loop {
        let sb = svc_b.lock().await.backend_mut().snapshot();
        if let Some(t) = sb.transfers.iter().find(|t| {
            t.incoming
                && t.display_name == "https-128k.bin"
                && t.state == TransferState::Offered as i32
        }) {
            break t.transfer_id;
        }
        assert!(tokio::time::Instant::now() < offer_deadline);
        tokio::time::sleep(Duration::from_millis(80)).await;
    };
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
    let req_acc = encode_c7_request(
        2,
        Command::AcceptFile(AcceptFile {
            transfer_id: recv_tid,
            destination_grant: Bytes::copy_from_slice(&gr.token),
        }),
    )
    .unwrap();
    write_c7_frame(&mut ipc_b, &req_acc, MAX_REQUEST_LEN)
        .await
        .unwrap();
    assert_eq!(
        read_c7_response(&mut ipc_b).await.unwrap(),
        (2, Body::Success(()))
    );
    let done_deadline = tokio::time::Instant::now() + Duration::from_secs(12);
    loop {
        let sa = svc_a.lock().await.backend_mut().snapshot();
        let sb = svc_b.lock().await.backend_mut().snapshot();
        let ta = sa
            .transfers
            .iter()
            .find(|t| t.transfer_id == sender_tid)
            .unwrap();
        let tb = sb
            .transfers
            .iter()
            .find(|t| t.transfer_id == recv_tid)
            .unwrap();
        if ta.state == TransferState::Complete as i32 && tb.state == TransferState::Complete as i32
        {
            break;
        }
        assert!(tokio::time::Instant::now() < done_deadline);
        tokio::time::sleep(Duration::from_millis(80)).await;
    }
    assert_eq!(fs::read(&dst).unwrap(), payload);

    let _ = peer_a;
    drop(ipc_a);
    drop(ipc_b);
    for t in tasks {
        t.abort();
    }
    mesh_a.shutdown();
    mesh_b.shutdown();
    stub_task.abort();
    for d in [dir_a, dir_b, dir_c, files_a, files_b] {
        let _ = fs::remove_dir_all(d);
    }
}

#[tokio::test]
async fn two_daemons_fallback_to_udp_relay_and_transfer_file() {
    use ara_client::{
        daemon::{PeerMesh, run_control_sync_loop, run_mesh_accept_loop},
        daemon_transfer::{DaemonTransferCoordinator, TRANSFER_EVENT_QUEUE_CAP},
        ipc::{
            grants::FileGrantPurpose,
            service::{encode_c7_v2_request, read_c7_v2_response},
        },
    };
    use ara_proto::{
        ipc::{
            AcceptFile, SendFile, TransferState,
            v2::{BodyV2, CommandV2},
        },
        passkey::{PasskeyKind, PasskeyToken},
    };
    use std::time::{Duration, Instant};

    let dir_a = temp_state_dir("relay-fb-a");
    let dir_b = temp_state_dir("relay-fb-b");
    let files_a = temp_state_dir("relay-fb-files-a");
    let files_b = temp_state_dir("relay-fb-files-b");

    let relay = InProcessUdpRelay::spawn().await;
    let authority = DeviceKey::from_seed(&[0x71; 32]);
    let authority_id = authority.peer_id();
    let enroll_secret = [0x72; 24];
    let stub = Arc::new(Mutex::new(HttpsTestStubState {
        authority,
        network_id: [0x73; 16],
        room_name: String::new(),
        room_code: "445566".to_owned(),
        room_version: 0,
        members: Vec::new(),
        tokens: std::collections::HashMap::new(),
        candidates: std::collections::HashMap::new(),
        passkeys: vec![StubPasskeyEntry {
            secret_hex: hex::encode(enroll_secret),
            max_uses: Some(2),
            use_count: 0,
            expires_at: None,
            revoked: false,
        }],
        relay_udp_endpoint: Some(relay.addr),
        relay_allocs: std::collections::HashMap::new(),
        relay_routes: Vec::new(),
        relay_installer: Some(relay.clone()),
        force_unreachable_candidate: true,
        next_pk_seq: 20,
        next_handle: 5000,
    }));
    let (_addr, url, stub_task) = spawn_https_control_stub(stub).await;
    let endpoint = ControlEndpoint::parse(&url).unwrap();
    let enroll_tok = PasskeyToken {
        version: 1,
        kind: PasskeyKind::Enrollment,
        control_url: url,
        authority_peer_id: authority_id,
        secret: enroll_secret.to_vec(),
        key_id: [0x02; 8],
        label: "relay-enroll".to_owned(),
        expires_at_unix_secs: None,
        max_uses: Some(2),
    };

    let (bridge_a, _) = ControlBridge::connect_with_passkey(
        &dir_a,
        endpoint.clone(),
        "relay-a",
        Some(authority_id),
        Some(&enroll_tok),
    )
    .await
    .unwrap();
    let (bridge_b, _) = ControlBridge::connect_with_passkey(
        &dir_b,
        endpoint,
        "relay-b",
        Some(authority_id),
        Some(&enroll_tok),
    )
    .await
    .unwrap();
    let bridge_a = Arc::new(bridge_a);
    let bridge_b = Arc::new(bridge_b);
    let peer_b = bridge_b.self_peer_id();

    let (svc_a, principal_a) = open_daemon_service(&dir_a).unwrap();
    let (svc_b, principal_b) = open_daemon_service(&dir_b).unwrap();
    let mesh_a =
        PeerMesh::bind_for_control_with_opts(&bridge_a, 0, Some(relay.addr), None, false).unwrap();
    let mesh_b =
        PeerMesh::bind_for_control_with_opts(&bridge_b, 0, Some(relay.addr), None, false).unwrap();

    let (tx_a, rx_a) = tokio::sync::mpsc::channel(TRANSFER_EVENT_QUEUE_CAP);
    let (tx_b, rx_b) = tokio::sync::mpsc::channel(TRANSFER_EVENT_QUEUE_CAP);
    svc_a
        .lock()
        .await
        .backend_mut()
        .attach_transfer_events(tx_a);
    svc_b
        .lock()
        .await
        .backend_mut()
        .attach_transfer_events(tx_b);
    let coord_a = DaemonTransferCoordinator::new(
        svc_a.clone(),
        bridge_a.clone(),
        mesh_a.clone(),
        dir_a.join("transfers"),
    );
    let coord_b = DaemonTransferCoordinator::new(
        svc_b.clone(),
        bridge_b.clone(),
        mesh_b.clone(),
        dir_b.join("transfers"),
    );
    coord_a.attach_to_mesh();
    coord_b.attach_to_mesh();

    let sess_a = SessionId([0xd1; 16]);
    let sess_b = SessionId([0xd2; 16]);
    let (mut ipc_a, srv_a) = tokio::io::duplex(64 * 1024);
    let (mut ipc_b, srv_b) = tokio::io::duplex(64 * 1024);
    let tasks = vec![
        tokio::spawn(run_mesh_accept_loop(mesh_a.clone(), bridge_a.clone())),
        tokio::spawn(run_mesh_accept_loop(mesh_b.clone(), bridge_b.clone())),
        tokio::spawn(run_control_sync_loop(
            svc_a.clone(),
            bridge_a.clone(),
            mesh_a.clone(),
        )),
        tokio::spawn(run_control_sync_loop(
            svc_b.clone(),
            bridge_b.clone(),
            mesh_b.clone(),
        )),
        tokio::spawn(coord_a.run_event_loop(rx_a)),
        tokio::spawn(coord_b.run_event_loop(rx_b)),
        tokio::spawn({
            let (s, b, m) = (svc_a.clone(), bridge_a.clone(), mesh_a.clone());
            async move {
                let _ = serve_daemon_connection(srv_a, s, principal_a, sess_a, 1, b, m).await;
            }
        }),
        tokio::spawn({
            let (s, b, m) = (svc_b.clone(), bridge_b.clone(), mesh_b.clone());
            async move {
                let _ = serve_daemon_connection(srv_b, s, principal_b, sess_b, 1, b, m).await;
            }
        }),
    ];

    let req_ca = encode_c7_request(1, Command::CreateRoom("Relay Room".to_owned())).unwrap();
    write_c7_frame(&mut ipc_a, &req_ca, MAX_REQUEST_LEN)
        .await
        .unwrap();
    assert_eq!(
        read_c7_response(&mut ipc_a).await.unwrap(),
        (1, Body::RoomCode("445566".to_owned()))
    );
    let req_jb = encode_c7_request(1, Command::JoinRoom("445566".to_owned())).unwrap();
    write_c7_frame(&mut ipc_b, &req_jb, MAX_REQUEST_LEN)
        .await
        .unwrap();
    assert_eq!(
        read_c7_response(&mut ipc_b).await.unwrap(),
        (1, Body::Success(()))
    );

    let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    loop {
        let sa = svc_a.lock().await.backend_mut().snapshot();
        let sb = svc_b.lock().await.backend_mut().snapshot();
        if sa.peers.len() == 1
            && sb.peers.len() == 1
            && sa.peers[0].path == PathKind::UdpRelay as i32
            && sb.peers[0].path == PathKind::UdpRelay as i32
        {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "daemons did not fall back to UdpRelay: A={sa:?} B={sb:?}"
        );
        tokio::time::sleep(Duration::from_millis(120)).await;
    }

    // PingPeer must report UdpRelay path.
    let req_ping =
        encode_c7_v2_request(2, CommandV2::PingPeer(Bytes::copy_from_slice(&peer_b.0))).unwrap();
    write_c7_frame(&mut ipc_a, &req_ping, MAX_REQUEST_LEN)
        .await
        .unwrap();
    let (_, BodyV2::PingResult(ping)) = read_c7_v2_response(&mut ipc_a).await.unwrap() else {
        panic!("expected PingResult");
    };
    assert_eq!(ping.path, PathKind::UdpRelay as i32);

    // Transfer 256 KiB over relayed QUIC link (exercises MTU=1200 + RelayHeader sign/verify).
    let payload: Vec<u8> = (0..(256 * 1024))
        .map(|i| ((i * 73) ^ (i >> 4)) as u8)
        .collect();
    let src = files_a.join("relay-256k.bin");
    let dst = files_b.join("relay-recv-256k.bin");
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
    let req_send = encode_c7_request(
        3,
        Command::SendFile(SendFile {
            peer_id: Bytes::copy_from_slice(&peer_b.0),
            source_grant: Bytes::copy_from_slice(&gs.token),
        }),
    )
    .unwrap();
    write_c7_frame(&mut ipc_a, &req_send, MAX_REQUEST_LEN)
        .await
        .unwrap();
    let (_, Body::TransferId(sender_tid)) = read_c7_response(&mut ipc_a).await.unwrap() else {
        panic!("expected TransferId");
    };
    let offer_deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    let recv_tid = loop {
        let sb = svc_b.lock().await.backend_mut().snapshot();
        if let Some(t) = sb.transfers.iter().find(|t| {
            t.incoming
                && t.display_name == "relay-256k.bin"
                && t.state == TransferState::Offered as i32
        }) {
            break t.transfer_id;
        }
        assert!(tokio::time::Instant::now() < offer_deadline);
        tokio::time::sleep(Duration::from_millis(80)).await;
    };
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
    let req_acc = encode_c7_request(
        2,
        Command::AcceptFile(AcceptFile {
            transfer_id: recv_tid,
            destination_grant: Bytes::copy_from_slice(&gr.token),
        }),
    )
    .unwrap();
    write_c7_frame(&mut ipc_b, &req_acc, MAX_REQUEST_LEN)
        .await
        .unwrap();
    assert_eq!(
        read_c7_response(&mut ipc_b).await.unwrap(),
        (2, Body::Success(()))
    );
    let done_deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    loop {
        let sa = svc_a.lock().await.backend_mut().snapshot();
        let sb = svc_b.lock().await.backend_mut().snapshot();
        let ta = sa
            .transfers
            .iter()
            .find(|t| t.transfer_id == sender_tid)
            .unwrap();
        let tb = sb
            .transfers
            .iter()
            .find(|t| t.transfer_id == recv_tid)
            .unwrap();
        if ta.state == TransferState::Complete as i32 && tb.state == TransferState::Complete as i32
        {
            break;
        }
        assert!(tokio::time::Instant::now() < done_deadline);
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(fs::read(&dst).unwrap(), payload);

    drop(ipc_a);
    drop(ipc_b);
    for t in tasks {
        t.abort();
    }
    mesh_a.shutdown();
    mesh_b.shutdown();
    stub_task.abort();
    drop(relay);
    for d in [dir_a, dir_b, files_a, files_b] {
        let _ = fs::remove_dir_all(d);
    }
}

#[tokio::test]
async fn qb_client_interoperates_with_legacy_v2_peer_for_file_transfer() {
    use ara_client::daemon::{PeerMesh, run_control_sync_loop, run_mesh_accept_loop};
    use ara_client::daemon_transfer::{DaemonTransferCoordinator, TRANSFER_EVENT_QUEUE_CAP};
    use ara_client::ipc::{FileGrantPurpose, read_c7_response};
    use ara_proto::ipc::{AcceptFile, SendFile, TransferState};
    use ara_proto::mux::ALPN_PEER_V2;
    use ara_transport::{PeerQuinnEndpoint, quinn_mesh_configs};
    use std::collections::HashSet;
    use std::sync::RwLock;
    use std::time::{Duration, Instant};

    let dir_a = temp_state_dir("qb-v2-a");
    let dir_b = temp_state_dir("qb-v2-b");
    let files_a = temp_state_dir("qb-v2-fa");
    let files_b = temp_state_dir("qb-v2-fb");
    let authority = DeviceKey::from_seed(&[0x39; 32]);
    let authority_id = authority.peer_id();
    let net_id = [0x99; 16];
    let stub = Arc::new(Mutex::new(MeshStubState {
        authority: Some(authority),
        network_id: net_id,
        room_code: "776655".to_owned(),
        allow_revoked_poll: true,
        allow_files: true,
        ..Default::default()
    }));
    let (addr, stub_task) = spawn_mesh_stub(stub).await;
    let endpoint = ControlEndpoint::parse(&format!("http://{addr}")).unwrap();

    let ctrl_a = Arc::new(
        ControlBridge::connect(&dir_a, endpoint.clone(), "qb-a", Some(authority_id))
            .await
            .unwrap(),
    );
    let ctrl_b = Arc::new(
        ControlBridge::connect(&dir_b, endpoint, "v2-b", Some(authority_id))
            .await
            .unwrap(),
    );
    let peer_a = ctrl_a.self_peer_id();
    let peer_b = ctrl_b.self_peer_id();

    let joined_a = ctrl_a
        .create_room(ctrl_a.begin_room_op(), "QB Legacy Room")
        .await
        .unwrap();
    ctrl_a.install_room(&joined_a).unwrap();
    let joined_b = ctrl_b
        .join_room(ctrl_b.begin_room_op(), "776655")
        .await
        .unwrap();
    ctrl_b.install_room(&joined_b).unwrap();
    let _ = ctrl_a.poll_latest_snapshot().await;
    let _ = ctrl_b.poll_latest_snapshot().await;

    let (svc_a, principal_a) = open_daemon_service(&dir_a).unwrap();
    let (svc_b, principal_b) = open_daemon_service(&dir_b).unwrap();
    let mesh_a = PeerMesh::bind_for_control(&ctrl_a).unwrap();
    let mesh_b = PeerMesh::bind_for_control(&ctrl_b).unwrap();

    // Verify PeerMesh::file_session works cleanly against a legacy ALPN_PEER_V2-only endpoint.
    let allow_b: HashSet<PeerId> = [peer_a].into_iter().collect();
    let (srv_b, cli_b) = quinn_mesh_configs(
        &ctrl_b.device_key(),
        Arc::new(RwLock::new(allow_b)),
        ALPN_PEER_V2,
    )
    .unwrap();
    let legacy_ep = PeerQuinnEndpoint::dual("127.0.0.1:0".parse().unwrap(), srv_b, cli_b).unwrap();
    let legacy_addr = legacy_ep.local_addr().unwrap();
    let ctx_a = ctrl_a.active_room_mesh_context().unwrap();
    let ctx_b = ctrl_b.active_room_mesh_context().unwrap();
    let dev_a = ctrl_a.device_key();
    let dev_b = ctrl_b.device_key();
    let recv_legacy = tokio::spawn(async move {
        let sess = legacy_ep.accept(Duration::from_secs(5)).await.unwrap();
        let bind_ctx = sess.room_bind_context(peer_b, ctx_b.network_id).unwrap();
        let bound = sess
            .authorize_with_lock(&dev_b, bind_ctx, &ctx_b.verifier, Duration::from_secs(5))
            .await
            .unwrap();
        assert_eq!(bound.alpn().as_deref(), Some(ara_proto::mux::ALPN_PEER_V3));
        assert_ne!(bound.alpn().as_deref(), Some(ara_proto::mux::ALPN_PEER_QB));
        bound.require_peer_alpn().unwrap();
        // Keep connection open while sender calls `ping_bound_session` over downgraded non-QB session.
        tokio::time::sleep(Duration::from_millis(400)).await;
        legacy_ep.close(ErrorCode::Unspecified);
    });
    let allow_a: HashSet<PeerId> = [peer_b].into_iter().collect();
    let (srv_a, cli_a) = quinn_mesh_configs(
        &dev_a,
        Arc::new(RwLock::new(allow_a)),
        ara_proto::mux::ALPN_PEER_QB,
    )
    .unwrap();
    let qb_ep = PeerQuinnEndpoint::dual("127.0.0.1:0".parse().unwrap(), srv_a, cli_a).unwrap();
    let sess_a = qb_ep
        .connect(legacy_addr, Duration::from_secs(5))
        .await
        .unwrap();
    let bind_ctx_a = sess_a.room_bind_context(peer_a, ctx_a.network_id).unwrap();
    let bound_a = sess_a
        .authorize_with_lock(&dev_a, bind_ctx_a, &ctx_a.verifier, Duration::from_secs(5))
        .await
        .unwrap();
    // QB client talking to legacy V2/V3 server must negotiate non-QB (ALPN_PEER_V3) and remain usable.
    assert_eq!(
        bound_a.alpn().as_deref(),
        Some(ara_proto::mux::ALPN_PEER_V3)
    );
    assert_ne!(
        bound_a.alpn().as_deref(),
        Some(ara_proto::mux::ALPN_PEER_QB)
    );
    bound_a.require_peer_alpn().unwrap();
    bound_a.close(ErrorCode::Unspecified);
    qb_ep.close(ErrorCode::Unspecified);
    recv_legacy.await.unwrap();

    // Also verify end-to-end file transfer over mesh_a <-> mesh_b with dedicated ALPN_FILE.
    let (tx_a, rx_a) = tokio::sync::mpsc::channel(TRANSFER_EVENT_QUEUE_CAP);
    let (tx_b, rx_b) = tokio::sync::mpsc::channel(TRANSFER_EVENT_QUEUE_CAP);
    svc_a
        .lock()
        .await
        .backend_mut()
        .attach_transfer_events(tx_a);
    svc_b
        .lock()
        .await
        .backend_mut()
        .attach_transfer_events(tx_b);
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
    let tasks = vec![
        tokio::spawn(coord_a.run_event_loop(rx_a)),
        tokio::spawn(coord_b.run_event_loop(rx_b)),
        tokio::spawn(run_mesh_accept_loop(mesh_a.clone(), ctrl_a.clone())),
        tokio::spawn(run_mesh_accept_loop(mesh_b.clone(), ctrl_b.clone())),
        tokio::spawn(run_control_sync_loop(
            svc_a.clone(),
            ctrl_a.clone(),
            mesh_a.clone(),
        )),
        tokio::spawn(run_control_sync_loop(
            svc_b.clone(),
            ctrl_b.clone(),
            mesh_b.clone(),
        )),
    ];
    let (mut ipc_a, srv_ipc_a) = tokio::io::duplex(64 * 1024);
    let (mut ipc_b, srv_ipc_b) = tokio::io::duplex(64 * 1024);
    let sess_a_id = SessionId([0x41; 16]);
    let sess_b_id = SessionId([0x42; 16]);
    let tasks_ipc = vec![
        tokio::spawn(serve_daemon_connection(
            srv_ipc_a,
            svc_a.clone(),
            principal_a,
            sess_a_id,
            1,
            ctrl_a.clone(),
            mesh_a.clone(),
        )),
        tokio::spawn(serve_daemon_connection(
            srv_ipc_b,
            svc_b.clone(),
            principal_b,
            sess_b_id,
            1,
            ctrl_b.clone(),
            mesh_b.clone(),
        )),
    ];

    let ready = tokio::time::Instant::now() + Duration::from_secs(12);
    while mesh_a.session(&peer_b).is_none() || mesh_b.session(&peer_a).is_none() {
        assert!(tokio::time::Instant::now() < ready, "mesh did not connect");
        tokio::time::sleep(Duration::from_millis(80)).await;
    }
    let ctx_a_live = ctrl_a.active_room_mesh_context().unwrap();
    let ctx_b_live = ctrl_b.active_room_mesh_context().unwrap();
    svc_a
        .lock()
        .await
        .backend_mut()
        .set_verified_room(ctx_a_live.room_name.clone(), None, ctx_a_live.peers.clone())
        .unwrap();
    svc_b
        .lock()
        .await
        .backend_mut()
        .set_verified_room(ctx_b_live.room_name.clone(), None, ctx_b_live.peers.clone())
        .unwrap();

    let payload = vec![0x42u8; 192 * 1024];
    let src = files_a.join("qb-interop.bin");
    let dst = files_b.join("qb-interop-out.bin");
    fs::write(&src, &payload).unwrap();
    let gs = svc_a
        .lock()
        .await
        .grants_mut()
        .issue(
            principal_a,
            sess_a_id,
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
            Command::SendFile(SendFile {
                peer_id: Bytes::copy_from_slice(&peer_b.0),
                source_grant: Bytes::copy_from_slice(&gs.token),
            }),
        )
        .unwrap(),
        MAX_REQUEST_LEN,
    )
    .await
    .unwrap();
    let (_, Body::TransferId(send_tid)) = read_c7_response(&mut ipc_a).await.unwrap() else {
        panic!("expected TransferId");
    };
    let offer_dl = tokio::time::Instant::now() + Duration::from_secs(10);
    let recv_tid = loop {
        let sb = svc_b.lock().await.backend_mut().snapshot();
        if let Some(t) = sb.transfers.iter().find(|t| {
            t.incoming
                && t.display_name == "qb-interop.bin"
                && t.state == TransferState::Offered as i32
        }) {
            break t.transfer_id;
        }
        assert!(tokio::time::Instant::now() < offer_dl);
        tokio::time::sleep(Duration::from_millis(80)).await;
    };
    let gr = svc_b
        .lock()
        .await
        .grants_mut()
        .issue(
            principal_b,
            sess_b_id,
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
            Command::AcceptFile(AcceptFile {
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
    let done_dl = tokio::time::Instant::now() + Duration::from_secs(15);
    loop {
        let sa = svc_a.lock().await.backend_mut().snapshot();
        let sb = svc_b.lock().await.backend_mut().snapshot();
        let ta = sa
            .transfers
            .iter()
            .find(|t| t.transfer_id == send_tid)
            .unwrap();
        let tb = sb
            .transfers
            .iter()
            .find(|t| t.transfer_id == recv_tid)
            .unwrap();
        if ta.state == TransferState::Complete as i32 && tb.state == TransferState::Complete as i32
        {
            break;
        }
        assert!(tokio::time::Instant::now() < done_dl, "A={ta:?} B={tb:?}");
        tokio::time::sleep(Duration::from_millis(80)).await;
    }
    assert_eq!(fs::read(&dst).unwrap(), payload);

    drop(ipc_a);
    drop(ipc_b);
    for t in tasks {
        t.abort();
    }
    for t in tasks_ipc {
        t.abort();
    }
    mesh_a.shutdown();
    mesh_b.shutdown();
    stub_task.abort();
    for d in [dir_a, dir_b, files_a, files_b] {
        let _ = fs::remove_dir_all(d);
    }
}

#[tokio::test]
async fn imp06_small_file_finishes_while_large_file_transfers_concurrently() {
    use ara_client::{
        daemon::{PeerMesh, run_control_sync_loop, run_mesh_accept_loop},
        daemon_transfer::{DaemonTransferCoordinator, TRANSFER_EVENT_QUEUE_CAP},
        ipc::grants::FileGrantPurpose,
    };
    use ara_proto::ipc::{AcceptFile, SendFile, TransferState};
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{Duration, Instant};

    let dir_a = temp_state_dir("imp06-a");
    let dir_b = temp_state_dir("imp06-b");
    let files_a = temp_state_dir("imp06-fa");
    let files_b = temp_state_dir("imp06-fb");
    let authority = DeviceKey::from_seed(&[0x51; 32]);
    let authority_id = authority.peer_id();
    let net_id = [0x9a; 16];
    let stub = Arc::new(Mutex::new(MeshStubState {
        authority: Some(authority),
        network_id: net_id,
        room_code: "334455".to_owned(),
        allow_revoked_poll: true,
        allow_files: true,
        ..Default::default()
    }));
    let (addr, stub_task) = spawn_mesh_stub(stub.clone()).await;
    let endpoint = ControlEndpoint::parse(&format!("http://{addr}")).unwrap();

    let bridge_a = Arc::new(
        ControlBridge::connect(&dir_a, endpoint.clone(), "imp06-a", Some(authority_id))
            .await
            .unwrap(),
    );
    let bridge_b = Arc::new(
        ControlBridge::connect(&dir_b, endpoint, "imp06-b", Some(authority_id))
            .await
            .unwrap(),
    );
    let peer_a = bridge_a.self_peer_id();
    let peer_b = bridge_b.self_peer_id();

    let (svc_a, principal_a) = open_daemon_service(&dir_a).unwrap();
    let (svc_b, principal_b) = open_daemon_service(&dir_b).unwrap();
    let mesh_a = PeerMesh::bind_for_control(&bridge_a).unwrap();
    let mesh_b = PeerMesh::bind_for_control(&bridge_b).unwrap();

    let (tx_a, rx_a) = tokio::sync::mpsc::channel(TRANSFER_EVENT_QUEUE_CAP);
    let (tx_b, rx_b) = tokio::sync::mpsc::channel(TRANSFER_EVENT_QUEUE_CAP);
    svc_a
        .lock()
        .await
        .backend_mut()
        .attach_transfer_events(tx_a);
    svc_b
        .lock()
        .await
        .backend_mut()
        .attach_transfer_events(tx_b);

    let mut coord_a = DaemonTransferCoordinator::new(
        svc_a.clone(),
        bridge_a.clone(),
        mesh_a.clone(),
        dir_a.join("transfers"),
    );
    let rate_limit = Arc::new(AtomicU64::new(384 * 1024));
    Arc::get_mut(&mut coord_a)
        .unwrap()
        .set_rate_limit_handle(rate_limit.clone());
    let coord_b = DaemonTransferCoordinator::new(
        svc_b.clone(),
        bridge_b.clone(),
        mesh_b.clone(),
        dir_b.join("transfers"),
    )
    .with_offer_timeout(Duration::from_secs(120));
    coord_a.attach_to_mesh();
    coord_b.attach_to_mesh();

    let sess_a = SessionId([0xc1; 16]);
    let sess_b = SessionId([0xd2; 16]);
    let (mut ipc_a, srv_a) = tokio::io::duplex(64 * 1024);
    let (mut ipc_b, srv_b) = tokio::io::duplex(64 * 1024);
    let (svc_a_i, bridge_a_i, mesh_a_i) = (svc_a.clone(), bridge_a.clone(), mesh_a.clone());
    let (svc_b_i, bridge_b_i, mesh_b_i) = (svc_b.clone(), bridge_b.clone(), mesh_b.clone());
    let tasks = vec![
        tokio::spawn(run_mesh_accept_loop(mesh_a.clone(), bridge_a.clone())),
        tokio::spawn(run_mesh_accept_loop(mesh_b.clone(), bridge_b.clone())),
        tokio::spawn(run_control_sync_loop(
            svc_a.clone(),
            bridge_a.clone(),
            mesh_a.clone(),
        )),
        tokio::spawn(run_control_sync_loop(
            svc_b.clone(),
            bridge_b.clone(),
            mesh_b.clone(),
        )),
        tokio::spawn(coord_a.clone().run_event_loop(rx_a)),
        tokio::spawn(coord_b.clone().run_event_loop(rx_b)),
        tokio::spawn(async move {
            let _ = serve_daemon_connection(
                srv_a,
                svc_a_i,
                principal_a,
                sess_a,
                1,
                bridge_a_i,
                mesh_a_i,
            )
            .await;
        }),
        tokio::spawn(async move {
            let _ = serve_daemon_connection(
                srv_b,
                svc_b_i,
                principal_b,
                sess_b,
                1,
                bridge_b_i,
                mesh_b_i,
            )
            .await;
        }),
    ];

    write_c7_frame(
        &mut ipc_a,
        &encode_c7_request(1, Command::CreateRoom("IMP06 Room".to_owned())).unwrap(),
        MAX_REQUEST_LEN,
    )
    .await
    .unwrap();
    assert_eq!(
        read_c7_response(&mut ipc_a).await.unwrap(),
        (1, Body::RoomCode("334455".to_owned()))
    );
    write_c7_frame(
        &mut ipc_b,
        &encode_c7_request(1, Command::JoinRoom("334455".to_owned())).unwrap(),
        MAX_REQUEST_LEN,
    )
    .await
    .unwrap();
    assert_eq!(
        read_c7_response(&mut ipc_b).await.unwrap(),
        (1, Body::Success(()))
    );

    let mesh_dl = tokio::time::Instant::now() + Duration::from_secs(8);
    while tokio::time::Instant::now() < mesh_dl {
        if mesh_a.session(&peer_b).is_some() && mesh_b.session(&peer_a).is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(80)).await;
    }
    assert!(mesh_a.session(&peer_b).is_some() && mesh_b.session(&peer_a).is_some());

    let large_payload: Vec<u8> = (0..(2 * 1024 * 1024)).map(|i| (i * 17) as u8).collect();
    let small_payload: Vec<u8> = (0..(32 * 1024)).map(|i| (i * 29) as u8).collect();
    let src_large = files_a.join("large-2m.bin");
    let src_small = files_a.join("small-32k.bin");
    let dst_large = files_b.join("large-2m.bin");
    let dst_small = files_b.join("small-32k.bin");
    fs::write(&src_large, &large_payload).unwrap();
    fs::write(&src_small, &small_payload).unwrap();

    // Issue send & accept helper closures.
    let g_large = svc_a
        .lock()
        .await
        .grants_mut()
        .issue(
            principal_a,
            sess_a,
            FileGrantPurpose::SendSource,
            src_large.clone(),
            Duration::from_secs(30),
            Instant::now(),
        )
        .unwrap();
    write_c7_frame(
        &mut ipc_a,
        &encode_c7_request(
            2,
            Command::SendFile(SendFile {
                peer_id: Bytes::copy_from_slice(&peer_b.0),
                source_grant: Bytes::copy_from_slice(&g_large.token),
            }),
        )
        .unwrap(),
        MAX_REQUEST_LEN,
    )
    .await
    .unwrap();
    let (_, Body::TransferId(send_large)) = read_c7_response(&mut ipc_a).await.unwrap() else {
        panic!("expected TransferId for large");
    };

    let wait_offer = async |name: &str| -> u64 {
        let dl = tokio::time::Instant::now() + Duration::from_secs(8);
        loop {
            let snap = svc_b.lock().await.backend_mut().snapshot();
            if let Some(t) = snap.transfers.iter().find(|t| {
                t.incoming && t.display_name == name && t.state == TransferState::Offered as i32
            }) {
                return t.transfer_id;
            }
            assert!(tokio::time::Instant::now() < dl, "offer timeout for {name}");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    };

    let recv_large = wait_offer("large-2m.bin").await;
    let gr_large = svc_b
        .lock()
        .await
        .grants_mut()
        .issue(
            principal_b,
            sess_b,
            FileGrantPurpose::ReceiveDestination,
            dst_large.clone(),
            Duration::from_secs(30),
            Instant::now(),
        )
        .unwrap();
    write_c7_frame(
        &mut ipc_b,
        &encode_c7_request(
            2,
            Command::AcceptFile(AcceptFile {
                transfer_id: recv_large,
                destination_grant: Bytes::copy_from_slice(&gr_large.token),
            }),
        )
        .unwrap(),
        MAX_REQUEST_LEN,
    )
    .await
    .unwrap();
    assert_eq!(
        read_c7_response(&mut ipc_b).await.unwrap(),
        (2, Body::Success(()))
    );

    // Start small file immediately while large file is still actively transferring.
    let g_small = svc_a
        .lock()
        .await
        .grants_mut()
        .issue(
            principal_a,
            sess_a,
            FileGrantPurpose::SendSource,
            src_small.clone(),
            Duration::from_secs(30),
            Instant::now(),
        )
        .unwrap();
    write_c7_frame(
        &mut ipc_a,
        &encode_c7_request(
            3,
            Command::SendFile(SendFile {
                peer_id: Bytes::copy_from_slice(&peer_b.0),
                source_grant: Bytes::copy_from_slice(&g_small.token),
            }),
        )
        .unwrap(),
        MAX_REQUEST_LEN,
    )
    .await
    .unwrap();
    let (_, Body::TransferId(send_small)) = read_c7_response(&mut ipc_a).await.unwrap() else {
        panic!("expected TransferId for small");
    };
    let recv_small = wait_offer("small-32k.bin").await;
    let gr_small = svc_b
        .lock()
        .await
        .grants_mut()
        .issue(
            principal_b,
            sess_b,
            FileGrantPurpose::ReceiveDestination,
            dst_small.clone(),
            Duration::from_secs(30),
            Instant::now(),
        )
        .unwrap();
    write_c7_frame(
        &mut ipc_b,
        &encode_c7_request(
            3,
            Command::AcceptFile(AcceptFile {
                transfer_id: recv_small,
                destination_grant: Bytes::copy_from_slice(&gr_small.token),
            }),
        )
        .unwrap(),
        MAX_REQUEST_LEN,
    )
    .await
    .unwrap();
    assert_eq!(
        read_c7_response(&mut ipc_b).await.unwrap(),
        (3, Body::Success(()))
    );

    // Small file must complete while large file is still in-progress.
    let small_dl = tokio::time::Instant::now() + Duration::from_secs(10);
    let small_finished_before_large = loop {
        let sb = svc_b.lock().await.backend_mut().snapshot();
        let tb_small = sb
            .transfers
            .iter()
            .find(|t| t.transfer_id == recv_small)
            .unwrap();
        let tb_large = sb
            .transfers
            .iter()
            .find(|t| t.transfer_id == recv_large)
            .unwrap();
        if tb_small.state == TransferState::Complete as i32 {
            break tb_large.state != TransferState::Complete as i32;
        }
        assert!(
            tb_small.state != TransferState::Failed as i32,
            "small failed: {tb_small:?}"
        );
        assert!(
            tokio::time::Instant::now() < small_dl,
            "small timeout: {tb_small:?}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    assert!(
        small_finished_before_large,
        "small file must finish concurrently before large file"
    );
    assert_eq!(fs::read(&dst_small).unwrap(), small_payload);
    assert_eq!(
        mesh_a.file_session_count(),
        1,
        "outgoing ALPN_FILE session must be reused"
    );

    // Uncap rate so large file finishes quickly.
    rate_limit.store(0, Ordering::Release);
    let large_dl = tokio::time::Instant::now() + Duration::from_secs(15);
    loop {
        let sa = svc_a.lock().await.backend_mut().snapshot();
        let sb = svc_b.lock().await.backend_mut().snapshot();
        let ta = sa
            .transfers
            .iter()
            .find(|t| t.transfer_id == send_large)
            .unwrap();
        let tb = sb
            .transfers
            .iter()
            .find(|t| t.transfer_id == recv_large)
            .unwrap();
        if ta.state == TransferState::Complete as i32 && tb.state == TransferState::Complete as i32
        {
            break;
        }
        assert!(
            tokio::time::Instant::now() < large_dl,
            "large timeout A={ta:?} B={tb:?}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(fs::read(&dst_large).unwrap(), large_payload);
    let _ = send_small;

    // Short offer timeout expiry + explicit Decline free pending_offers & slots for next transfer.
    coord_b.set_offer_timeout(Duration::from_secs(2));
    let g_exp = svc_a
        .lock()
        .await
        .grants_mut()
        .issue(
            principal_a,
            sess_a,
            FileGrantPurpose::SendSource,
            src_small.clone(),
            Duration::from_secs(30),
            Instant::now(),
        )
        .unwrap();
    write_c7_frame(
        &mut ipc_a,
        &encode_c7_request(
            4,
            Command::SendFile(SendFile {
                peer_id: Bytes::copy_from_slice(&peer_b.0),
                source_grant: Bytes::copy_from_slice(&g_exp.token),
            }),
        )
        .unwrap(),
        MAX_REQUEST_LEN,
    )
    .await
    .unwrap();
    let (_, Body::TransferId(send_exp)) = read_c7_response(&mut ipc_a).await.unwrap() else {
        panic!("expected TransferId for expiring offer");
    };
    let recv_exp = wait_offer("small-32k.bin").await;
    let exp_dl = tokio::time::Instant::now() + Duration::from_secs(6);
    loop {
        let sb = svc_b.lock().await.backend_mut().snapshot();
        let tb = sb
            .transfers
            .iter()
            .find(|t| t.transfer_id == recv_exp)
            .unwrap();
        if tb.state == TransferState::Expired as i32 {
            break;
        }
        assert!(
            tokio::time::Instant::now() < exp_dl,
            "offer did not expire: {tb:?}"
        );
        tokio::time::sleep(Duration::from_millis(80)).await;
    }
    let _ = send_exp;

    drop(ipc_a);
    drop(ipc_b);
    for t in tasks {
        t.abort();
    }
    mesh_a.shutdown();
    mesh_b.shutdown();
    stub_task.abort();
    for d in [dir_a, dir_b, files_a, files_b] {
        let _ = fs::remove_dir_all(d);
    }
}

#[tokio::test]
async fn p1_early_sender_cancel_independent_sems_and_pinned_grant_epoch() {
    use ara_client::{
        daemon::{PeerMesh, run_control_sync_loop, run_mesh_accept_loop},
        daemon_transfer::{DaemonTransferCoordinator, TRANSFER_EVENT_QUEUE_CAP},
        ipc::grants::FileGrantPurpose,
    };
    use ara_proto::ipc::{AcceptFile, SendFile, TransferState};
    use std::time::{Duration, Instant};

    let dir_a = temp_state_dir("p1-sem-a");
    let dir_b = temp_state_dir("p1-sem-b");
    let files_a = temp_state_dir("p1-sem-fa");
    let files_b = temp_state_dir("p1-sem-fb");
    let authority = DeviceKey::from_seed(&[0x61; 32]);
    let authority_id = authority.peer_id();
    let net_id = [0x9b; 16];
    let stub = Arc::new(Mutex::new(MeshStubState {
        authority: Some(authority),
        network_id: net_id,
        room_code: "445566".to_owned(),
        allow_revoked_poll: true,
        allow_files: true,
        ..Default::default()
    }));
    let (addr, stub_task) = spawn_mesh_stub(stub.clone()).await;
    let endpoint = ControlEndpoint::parse(&format!("http://{addr}")).unwrap();

    let bridge_a = Arc::new(
        ControlBridge::connect(&dir_a, endpoint.clone(), "p1-a", Some(authority_id))
            .await
            .unwrap(),
    );
    let bridge_b = Arc::new(
        ControlBridge::connect(&dir_b, endpoint, "p1-b", Some(authority_id))
            .await
            .unwrap(),
    );
    let peer_a = bridge_a.self_peer_id();
    let peer_b = bridge_b.self_peer_id();

    let (svc_a, principal_a) = open_daemon_service(&dir_a).unwrap();
    let (svc_b, principal_b) = open_daemon_service(&dir_b).unwrap();
    let mesh_a = PeerMesh::bind_for_control(&bridge_a).unwrap();
    let mesh_b = PeerMesh::bind_for_control(&bridge_b).unwrap();

    let (tx_a, rx_a) = tokio::sync::mpsc::channel(TRANSFER_EVENT_QUEUE_CAP);
    let (tx_b, rx_b) = tokio::sync::mpsc::channel(TRANSFER_EVENT_QUEUE_CAP);
    svc_a.lock().await.backend_mut().attach_transfer_events(tx_a);
    svc_b.lock().await.backend_mut().attach_transfer_events(tx_b);

    let coord_a = DaemonTransferCoordinator::new(
        svc_a.clone(),
        bridge_a.clone(),
        mesh_a.clone(),
        dir_a.join("transfers"),
    )
    .with_offer_timeout(Duration::from_secs(120));
    let coord_b = DaemonTransferCoordinator::new(
        svc_b.clone(),
        bridge_b.clone(),
        mesh_b.clone(),
        dir_b.join("transfers"),
    )
    .with_offer_timeout(Duration::from_secs(120));
    coord_a.attach_to_mesh();
    coord_b.attach_to_mesh();

    let sess_a = SessionId([0xe1; 16]);
    let sess_b = SessionId([0xe2; 16]);
    let (mut ipc_a, srv_a) = tokio::io::duplex(64 * 1024);
    let (mut ipc_b, srv_b) = tokio::io::duplex(64 * 1024);
    let (svc_a_i, bridge_a_i, mesh_a_i) = (svc_a.clone(), bridge_a.clone(), mesh_a.clone());
    let (svc_b_i, bridge_b_i, mesh_b_i) = (svc_b.clone(), bridge_b.clone(), mesh_b.clone());
    let tasks = vec![
        tokio::spawn(run_mesh_accept_loop(mesh_a.clone(), bridge_a.clone())),
        tokio::spawn(run_mesh_accept_loop(mesh_b.clone(), bridge_b.clone())),
        tokio::spawn(run_control_sync_loop(svc_a.clone(), bridge_a.clone(), mesh_a.clone())),
        tokio::spawn(run_control_sync_loop(svc_b.clone(), bridge_b.clone(), mesh_b.clone())),
        tokio::spawn(coord_a.clone().run_event_loop(rx_a)),
        tokio::spawn(coord_b.clone().run_event_loop(rx_b)),
        tokio::spawn(async move {
            let _ = serve_daemon_connection(
                srv_a, svc_a_i, principal_a, sess_a, 1, bridge_a_i, mesh_a_i,
            )
            .await;
        }),
        tokio::spawn(async move {
            let _ = serve_daemon_connection(
                srv_b, svc_b_i, principal_b, sess_b, 1, bridge_b_i, mesh_b_i,
            )
            .await;
        }),
    ];

    let ea = bridge_a.begin_room_op();
    let ja = bridge_a.create_room(ea, "P1 Room").await.unwrap();
    bridge_a.install_room(&ja).unwrap();
    svc_a
        .lock()
        .await
        .backend_mut()
        .set_verified_room(ja.room_name.clone(), ja.room_code.clone(), ja.peers.clone())
        .unwrap();
    let eb = bridge_b.begin_room_op();
    let jb = bridge_b.join_room(eb, ja.room_code.as_deref().unwrap()).await.unwrap();
    bridge_b.install_room(&jb).unwrap();
    svc_b
        .lock()
        .await
        .backend_mut()
        .set_verified_room(jb.room_name.clone(), jb.room_code.clone(), jb.peers.clone())
        .unwrap();

    // P1-09: set_file_grant_for_room rejects mismatched epoch / network_id with Busy.
    assert_eq!(
        bridge_a
            .set_file_grant_for_room(ja.epoch.wrapping_add(1), net_id, peer_b, true, None)
            .await,
        Err(ErrorCode::Busy)
    );
    assert_eq!(
        bridge_a
            .set_file_grant_for_room(ja.epoch, [0x01; 16], peer_b, true, None)
            .await,
        Err(ErrorCode::Busy)
    );

    // Wait for Direct session.
    let dl = tokio::time::Instant::now() + Duration::from_secs(12);
    loop {
        if mesh_a.session_and_path(&peer_b).is_some()
            && mesh_b.session_and_path(&peer_a).is_some()
        {
            break;
        }
        assert!(tokio::time::Instant::now() < dl, "mesh did not connect");
        tokio::time::sleep(Duration::from_millis(60)).await;
    }

    let send_file = async |ipc: &mut tokio::io::DuplexStream,
                           svc: &Arc<tokio::sync::Mutex<ara_client::ipc::C7Service<ara_client::daemon::DaemonBackend>>>,
                           principal,
                           sess,
                           dst_peer: PeerId,
                           path: &std::path::Path,
                           req_id: u64|
           -> u64 {
        let g = svc
            .lock()
            .await
            .grants_mut()
            .issue(
                principal,
                sess,
                FileGrantPurpose::SendSource,
                path.to_path_buf(),
                Duration::from_secs(30),
                Instant::now(),
            )
            .unwrap();
        write_c7_frame(
            ipc,
            &encode_c7_request(
                req_id,
                Command::SendFile(SendFile {
                    peer_id: Bytes::copy_from_slice(&dst_peer.0),
                    source_grant: Bytes::copy_from_slice(&g.token),
                }),
            )
            .unwrap(),
            MAX_REQUEST_LEN,
        )
        .await
        .unwrap();
        let resp = read_c7_response(ipc).await.unwrap();
        let (_, Body::TransferId(tid)) = resp else {
            panic!("expected TransferId, got {resp:?}");
        };
        tid
    };

    let wait_offer = async |svc: &Arc<tokio::sync::Mutex<ara_client::ipc::C7Service<ara_client::daemon::DaemonBackend>>>,
                            name: &str|
           -> u64 {
        let dl = tokio::time::Instant::now() + Duration::from_secs(8);
        loop {
            let snap = svc.lock().await.backend_mut().snapshot();
            if let Some(t) = snap.transfers.iter().find(|t| {
                t.incoming && t.display_name == name && t.state == TransferState::Offered as i32
            }) {
                return t.transfer_id;
            }
            assert!(tokio::time::Instant::now() < dl, "offer timeout for {name}");
            tokio::time::sleep(Duration::from_millis(40)).await;
        }
    };

    // P1-02: Sender cancels while receiver waits in Offered (120s timeout) -> receiver exits promptly.
    let cancel_src = files_a.join("early-cancel.bin");
    fs::write(&cancel_src, vec![0xabu8; 16 * 1024]).unwrap();
    let cancel_tid = send_file(&mut ipc_a, &svc_a, principal_a, sess_a, peer_b, &cancel_src, 1).await;
    let recv_cancel = wait_offer(&svc_b, "early-cancel.bin").await;
    write_c7_frame(
        &mut ipc_a,
        &encode_c7_request(2, Command::CancelTransfer(cancel_tid)).unwrap(),
        MAX_REQUEST_LEN,
    )
    .await
    .unwrap();
    let _ = read_c7_response(&mut ipc_a).await.unwrap();

    let cancel_dl = tokio::time::Instant::now() + Duration::from_secs(4);
    loop {
        let sb = svc_b.lock().await.backend_mut().snapshot();
        let tb = sb.transfers.iter().find(|t| t.transfer_id == recv_cancel).unwrap();
        if tb.state != TransferState::Offered as i32 {
            break;
        }
        assert!(tokio::time::Instant::now() < cancel_dl, "receiver stuck in Offered after sender cancel: {tb:?}");
        tokio::time::sleep(Duration::from_millis(40)).await;
    }

    // P1-03: 4 concurrent incoming offers on A (filling A's receive_sem=4) must NOT block A sending to B.
    let mut held_paths = Vec::new();
    for idx in 0..4u8 {
        let p = files_b.join(format!("hold-{idx}.bin"));
        fs::write(&p, vec![idx; 4096]).unwrap();
        let _ = send_file(&mut ipc_b, &svc_b, principal_b, sess_b, peer_a, &p, 10 + u64::from(idx)).await;
        let _ = wait_offer(&svc_a, &format!("hold-{idx}.bin")).await;
        held_paths.push(p);
    }

    let rev_src = files_a.join("reverse-send.bin");
    let rev_dst = files_b.join("reverse-recv.bin");
    let rev_payload = vec![0x5au8; 8192];
    fs::write(&rev_src, &rev_payload).unwrap();
    let _ = send_file(&mut ipc_a, &svc_a, principal_a, sess_a, peer_b, &rev_src, 20).await;
    let rev_recv = wait_offer(&svc_b, "reverse-send.bin").await;
    let g_rev = svc_b
        .lock()
        .await
        .grants_mut()
        .issue(
            principal_b,
            sess_b,
            FileGrantPurpose::ReceiveDestination,
            rev_dst.clone(),
            Duration::from_secs(30),
            Instant::now(),
        )
        .unwrap();
    write_c7_frame(
        &mut ipc_b,
        &encode_c7_request(
            21,
            Command::AcceptFile(AcceptFile {
                transfer_id: rev_recv,
                destination_grant: Bytes::copy_from_slice(&g_rev.token),
            }),
        )
        .unwrap(),
        MAX_REQUEST_LEN,
    )
    .await
    .unwrap();
    let _ = read_c7_response(&mut ipc_b).await.unwrap();

    let rev_dl = tokio::time::Instant::now() + Duration::from_secs(8);
    loop {
        let sb = svc_b.lock().await.backend_mut().snapshot();
        let tb = sb.transfers.iter().find(|t| t.transfer_id == rev_recv).unwrap();
        if tb.state == TransferState::Complete as i32 {
            break;
        }
        assert!(tokio::time::Instant::now() < rev_dl, "reverse send blocked by 4 receives: {tb:?}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(fs::read(&rev_dst).unwrap(), rev_payload);

    drop(ipc_a);
    drop(ipc_b);
    for t in tasks {
        t.abort();
    }
    mesh_a.shutdown();
    mesh_b.shutdown();
    stub_task.abort();
    for d in [dir_a, dir_b, files_a, files_b] {
        let _ = fs::remove_dir_all(d);
    }
}

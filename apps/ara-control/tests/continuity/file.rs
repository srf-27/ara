//! Reliable file subcase of S4-1 (not the IP-packet or multi-region gate).
#[cfg(any(windows, target_os = "linux"))]
#[path = "ip.rs"]
mod ip;
use super::*;
use ara_control::{FileGrantRequest, RedactedRoomCode, Store, model::CreateRoomRequest};
use ara_core::PeerSessionHandle;
use ara_identity::SnapshotVerifier;
use ara_proto::{
    control::SignedSnapshot,
    file::{BLOCK_SIZE, CHUNK_SIZE, File, FileMessage},
};
use ara_transfer::{
    TransferEngine, TransferEvent, TransferRequest, read_file_frame, receive_to_staging,
    write_file_frame,
};
use ara_transport::QuinnSession;
use bytes::Bytes;
use quinn::{
    Endpoint,
    crypto::rustls::{QuicClientConfig, QuicServerConfig},
};
use rustls::{
    ClientConfig, RootCertStore, ServerConfig, server::WebPkiClientVerifier, version::TLS13,
};
use sha2::{Digest, Sha256};
use std::{
    path::PathBuf,
    sync::atomic::{AtomicUsize, Ordering},
    time::Instant,
};
use tokio::time::{sleep, timeout};

const BLOCKS: usize = 192;
fn now() -> u64 {
    system_clock()()
}
fn ns(start: Instant) -> u64 {
    start.elapsed().as_nanos().try_into().unwrap()
}
fn block(i: usize) -> Bytes {
    let mut buf = vec![(i % 251) as u8; BLOCK_SIZE as usize];
    buf[..8].copy_from_slice(&(i as u64).to_be_bytes());
    buf.into()
}
struct PrivateStage(PathBuf);
impl Drop for PrivateStage {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

struct LabControl {
    server: DeviceKey,
    user: DeviceKey,
    authority: DeviceKey,
    scope: ControlScope,
    ctx: BindContext,
    journal: Arc<ClientFloor>,
    url: String,
    room: [u8; 16],
    token: String,
}
impl LabControl {
    async fn new() -> Self {
        Self::with_subnet(None).await
    }
    async fn with_subnet(subnet_cidr: Option<String>) -> Self {
        let (url, pg) = lab_db().await;
        let authority = DeviceKey::from_seed(&[1; 32]);
        let server = DeviceKey::from_seed(&[2; 32]);
        let user = DeviceKey::from_seed(&[3; 32]);
        let other = DeviceKey::from_seed(&[7; 32]);
        let net = pg
            .provision_fresh_control_floor(authority.peer_id())
            .await
            .unwrap();
        let ctx = BindContext {
            network_id: net,
            session_id: SessionId([4; 16]),
            path_id: PathId(1),
            generation: 1,
            server: server.peer_id(),
            client: user.peer_id(),
            server_epoch: 1,
            client_epoch: 1,
        };
        let scope = ControlScope {
            network_id: net,
            authority: authority.peer_id(),
            server: server.peer_id(),
        };
        // Pre-enrolled synthetic fixtures. Neither service nor test enables dev mode.
        let store = Store::Postgres(pg);
        let secret = [5; 32];
        let registration = store
            .register_device(
                user.peer_id(),
                "owner",
                None,
                authority.peer_id(),
                &secret,
                now(),
            )
            .await
            .unwrap();
        store
            .register_device(
                other.peer_id(),
                "receiver",
                None,
                authority.peer_id(),
                &secret,
                now(),
            )
            .await
            .unwrap();
        let room = store
            .create_room(
                user.peer_id(),
                CreateRoomRequest {
                    room_name: "continuity".into(),
                    subnet_cidr,
                    snapshot_ttl_secs: None,
                    offline_grace_secs: None,
                    room_code_ttl_secs: None,
                },
                &authority,
                &secret,
                now(),
            )
            .await
            .unwrap();
        let network: [u8; 16] = hex::decode(room.network_id).unwrap().try_into().unwrap();
        store
            .join_room(
                other.peer_id(),
                &RedactedRoomCode::parse(room.room_code).unwrap(),
                &authority,
                &secret,
                now(),
            )
            .await
            .unwrap();
        for k in [&user, &other] {
            store
                .set_file_grant(
                    user.peer_id(),
                    network,
                    FileGrantRequest {
                        target_peer_id: hex::encode(k.peer_id().0),
                        allow_files: true,
                        expires_at_unix_secs: Some(now() + 300),
                    },
                    &authority,
                    now(),
                )
                .await
                .unwrap();
        }
        Self {
            url,
            server,
            user,
            authority,
            scope,
            ctx,
            journal: Arc::new(ClientFloor(Mutex::new(0))),
            room: network,
            token: registration.auth_token,
        }
    }
    fn profile(&self, version: u64) -> (serde_json::Value, ControlTrust) {
        let members = [&self.server, &self.user]
            .into_iter()
            .enumerate()
            .map(|(i, k)| Member {
                peer_id: k.peer_id().0.to_vec().into(),
                virtual_ip: vec![10, 0, 0, i as u8 + 1].into(),
                allow_files: false,
            })
            .collect();
        let snap = self
            .authority
            .sign_snapshot(&NetworkSnapshot {
                network_id: self.scope.network_id.to_vec().into(),
                version,
                expires_at_unix_secs: now() + 120,
                members,
            })
            .unwrap();
        let trust = ControlTrust::load(self.scope, self.journal.clone(), &snap).unwrap();
        let pins = serde_json::json!({"bind_context_hex":hex::encode(self.ctx.encode()),"client_cert_der_hex":hex::encode(self.user.tls_identity().unwrap().0),"signed_snapshot_hex":hex::encode(snap.encode_to_vec())});
        (pins, trust)
    }
    fn boot(&self, version: u64, bind: SocketAddr) -> (Server, SocketAddr, ControlTrust) {
        let (pins, trust) = self.profile(version);
        let mut child = start_profile(&mut profile_cmd_at(&self.url, &bind.to_string()), &pins);
        let addr = listener(&mut child);
        (child, addr, trust)
    }
    async fn latest(&self, addr: SocketAddr, trust: &ControlTrust) -> SignedSnapshot {
        let mut tls = connect(
            TcpStream::connect(addr).await.unwrap(),
            &self.user,
            trust,
            Agreement {
                context: self.ctx,
                remote_cert: self.server.tls_identity().unwrap().0,
            },
        )
        .await
        .unwrap();
        let req = format!(
            "GET /v1/rooms/{}/snapshots/latest.pb HTTP/1.1\r\nHost: peer.ara\r\nAuthorization: Bearer {}\r\nConnection: close\r\n\r\n",
            hex::encode(self.room),
            self.token
        );
        tls.write_all(req.as_bytes()).await.unwrap();
        let mut buf = vec![];
        tls.take(1 << 20).read_to_end(&mut buf).await.unwrap();
        let end = buf.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
        assert!(buf.starts_with(b"HTTP/1.1 200 "));
        SignedSnapshot::decode_frame(buf[end..].to_vec().into()).unwrap()
    }
}
#[cfg(target_os = "linux")]
#[tokio::test]
#[ignore = "only in a disposable loopback-only Docker network namespace shared with the fixture PG"]
async fn container_control_snapshot_fixture() {
    use std::io::{self, BufRead, Write};

    // No external service credentials. The synthetics and preregistered clients
    // are the same as the local-process continuity test.
    assert_eq!(
        std::env::var("ARA_CONTAINER_CAPTURE").as_deref(),
        Ok("local-only")
    );
    let links = std::fs::read_dir("/sys/class/net")
        .unwrap()
        .map(|l| l.unwrap().file_name())
        .collect::<Vec<_>>();
    assert_eq!(links, ["lo"]);
    let fixture = LabControl::with_subnet(Some("100.127.254.0/30".into())).await;
    let addr = "127.0.0.1:18080".parse().unwrap();
    let emit = |row: serde_json::Value| {
        println!("\nARA_DOCKER_CONTROL {row}");
        io::stdout().flush().unwrap();
    };
    let mut input = io::stdin().lock().lines().map(|v| v.unwrap());
    let (pins, trust) = fixture.profile(1);
    emit(serde_json::json!({"pins":pins}));
    assert_eq!(input.next().as_deref(), Some("running"));
    let signed = fixture.latest(addr, &trust).await;
    emit(
        serde_json::json!({"room":hex::encode(fixture.room), "authority":hex::encode(fixture.authority.peer_id().0), "signed":hex::encode(signed.encode_to_vec())}),
    );

    assert_eq!(input.next().as_deref(), Some("exited"));
    assert_eq!(
        TcpStream::connect(addr).await.unwrap_err().kind(),
        io::ErrorKind::ConnectionRefused
    );
    let (pins, trust) = fixture.profile(2);
    emit(serde_json::json!({"pins":pins}));
    assert_eq!(input.next().as_deref(), Some("recovered"));
    assert_eq!(fixture.latest(addr, &trust).await, signed);
    emit(
        serde_json::json!({"snapshot_sha256":hex::encode(Sha256::digest(signed.encode_to_vec()))}),
    );
}

fn roots(peer: &DeviceKey) -> Arc<RootCertStore> {
    let mut r = RootCertStore::empty();
    r.add(peer.tls_identity().unwrap().0).unwrap();
    r.into()
}
#[allow(deprecated)]
fn endpoints(client: &DeviceKey, server: &DeviceKey) -> (Endpoint, Endpoint) {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let address: SocketAddr = "127.0.0.1:0".parse().unwrap();
    let (cert, key) = server.tls_identity().unwrap();
    let tls = ServerConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&TLS13])
        .unwrap()
        .with_client_cert_verifier(
            WebPkiClientVerifier::builder_with_provider(roots(client), provider.clone())
                .build()
                .unwrap(),
        )
        .with_single_cert(vec![cert], key)
        .unwrap();
    let mut config =
        quinn::ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(tls).unwrap()));
    config.migration(false);
    let se = Endpoint::server(config, address).unwrap();
    let (cert, key) = client.tls_identity().unwrap();
    let tls = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&TLS13])
        .unwrap()
        .with_root_certificates(roots(server))
        .with_client_auth_cert(vec![cert], key)
        .unwrap();
    let mut ce = Endpoint::client(address).unwrap();
    ce.set_default_client_config(quinn::ClientConfig::new(Arc::new(
        QuicClientConfig::try_from(tls).unwrap(),
    )));
    (ce, se)
}
fn allowed(trust: &SnapshotVerifier, peer: PeerId) -> Result<(), ErrorCode> {
    trust
        .current(now())?
        .members
        .iter()
        .any(|m| m.peer_id.as_ref() == peer.0 && m.allow_files)
        .then_some(())
        .ok_or(ErrorCode::Forbidden)
}
async fn wait_for(n: &AtomicUsize, limit: usize) {
    timeout(Duration::from_secs(18), async {
        while n.load(Ordering::Acquire) < limit {
            sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("no verified file progress");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires an explicitly supplied local disposable PostgreSQL port and password"]
async fn one_file_connection_outlives_control_process() {
    timeout(Duration::from_secs(60), run())
        .await
        .expect("bounded continuity experiment");
}
async fn run() {
    let control = LabControl::new().await;
    let (mut first, addr, control_trust) = control.boot(1, "127.0.0.1:0".parse().unwrap());
    let first_pid = first.0.id();
    let signed = control.latest(addr, &control_trust).await;
    let server = DeviceKey::from_seed(&[7; 32]);
    let user = &control.user;
    let verifier = || {
        let mut v = SnapshotVerifier::new(control.authority.peer_id(), control.room, 0).unwrap();
        v.apply(&signed, now()).unwrap();
        v
    };
    let client_policy = Arc::new(verifier());
    let server_policy = verifier();
    let ctx = BindContext {
        network_id: control.room,
        server: server.peer_id(),
        client: user.peer_id(),
        session_id: SessionId([8; 16]),
        path_id: PathId(1),
        generation: 1,
        server_epoch: 1,
        client_epoch: 1,
    };
    let (ce, se) = endpoints(user, &server);
    let (c, s) = tokio::join!(
        QuinnSession::establish(ce.connect(se.local_addr().unwrap(), "peer.ara").unwrap()),
        async { QuinnSession::establish(se.accept().await.unwrap().accept().unwrap()).await }
    );
    let (c, s) = (c.unwrap(), s.unwrap());
    let watch = [c.connection().clone(), s.connection().clone()];
    let ids = watch.each_ref().map(|v| v.stable_id());
    let (c, s) = tokio::join!(
        c.authorize(user, ctx, &client_policy, Duration::from_secs(5)),
        s.authorize(&server, ctx, &server_policy, Duration::from_secs(5))
    );
    let (c, s) = (c.unwrap(), s.unwrap());
    assert_eq!(c.peer().context(), &ctx);
    assert_eq!(s.peer().context(), &ctx);
    assert_eq!(s.peer().peer_id(), user.peer_id());
    assert_eq!(c.peer().peer_id(), server.peer_id());
    allowed(&server_policy, s.peer().peer_id()).unwrap();
    let handle = PeerSessionHandle::from_file_quinn(Arc::new(c), 1.try_into().unwrap(), move |p| {
        allowed(&client_policy, p.peer_id())
    });
    let mut hash = Sha256::new();
    for i in 0..BLOCKS {
        hash.update(block(i));
    }
    let expected: [u8; 32] = hash.finalize().into();
    let temp = std::env::temp_dir().join(format!("ara-s4-{}.part", hex::encode(control.room)));
    let mut stage = tokio::fs::OpenOptions::new()
        .create_new(true)
        .read(true)
        .write(true)
        .open(&temp)
        .await
        .unwrap();
    let stage_guard = PrivateStage(temp);
    let mut observer = tokio::fs::File::open(&stage_guard.0).await.unwrap();
    let origin = Instant::now();
    let received = tokio::spawn(async move {
        let (mut rx, mut tx) = s.accept_stream().await.unwrap().into_inner();
        let msg = read_file_frame(&mut rx).await.unwrap().unwrap();
        let received_id = msg.transfer_id;
        let Some(File::Offer(offer)) = msg.body else {
            panic!("not an offer")
        };
        assert_eq!(offer.sha256.as_ref(), expected);
        receive_to_staging(&mut rx, &mut tx, received_id, &offer, &mut stage)
            .await
            .unwrap();
        write_file_frame(
            &mut tx,
            &FileMessage {
                transfer_id: received_id,
                body: Some(File::Complete(())),
            },
        )
        .await
        .unwrap();
        tx.shutdown().await.unwrap();
        received_id
    });
    let sent = tokio::spawn(async move {
        let mut engine = TransferEngine::new(1);
        let id = engine
            .offer(
                &handle,
                TransferRequest {
                    display_name: "continuity.bin".into(),
                    size: (BLOCKS * BLOCK_SIZE as usize) as u64,
                    sha256: expected,
                },
            )
            .await
            .unwrap();
        assert!(matches!(
            engine.recv_peer_event(id).await.unwrap(),
            TransferEvent::Accepted { .. }
        ));
        let mut marks = vec![];
        for i in 0..BLOCKS {
            if (i * BLOCK_SIZE as usize).is_multiple_of(CHUNK_SIZE as usize) {
                assert!(matches!(
                    engine.recv_peer_event(id).await.unwrap(),
                    TransferEvent::CreditUpdated { .. }
                ));
            }
            let start = ns(origin);
            engine.send_block(id, block(i)).await.unwrap();
            marks.push(start);
            sleep(Duration::from_millis(25)).await;
        }
        engine.finish_sending(id).await.unwrap();
        assert!(matches!(
            engine.recv_peer_event(id).await.unwrap(),
            TransferEvent::Completed { .. }
        ));
        (id, marks)
    });
    let count = Arc::new(AtomicUsize::new(0));
    let report = count.clone();
    let observed = tokio::spawn(async move {
        let mut marks = vec![];
        let mut hashes = vec![];
        let mut buf = vec![0u8; BLOCK_SIZE as usize];
        for i in 0..BLOCKS {
            let mut pos = 0;
            while pos < buf.len() {
                let n = observer.read(&mut buf[pos..]).await.unwrap();
                if n == 0 {
                    sleep(Duration::from_millis(3)).await;
                } else {
                    pos += n;
                }
            }
            assert_eq!(
                buf[..],
                block(i)[..],
                "receiver prefix mismatch at block {i}"
            );
            marks.push(ns(origin));
            hashes.push(hex::encode(Sha256::digest(&buf)));
            report.store(i + 1, Ordering::Release);
        }
        (marks, hashes)
    });
    wait_for(&count, 8).await;
    let stopping = ns(origin);
    first.0.kill().unwrap();
    assert!(!first.0.wait().unwrap().success());
    let exited = ns(origin);
    let n = count.load(Ordering::Acquire);
    wait_for(&count, n + 12).await;
    let restarting = ns(origin);
    let (second, same, new_trust) = control.boot(2, addr);
    assert_ne!(second.0.id(), first_pid);
    assert_eq!(same, addr);
    assert_eq!(control.latest(same, &new_trust).await, signed);
    let recovered = ns(origin);
    let (id, tx) = sent.await.unwrap();
    let rx_id = received.await.unwrap();
    assert_eq!(id, rx_id);
    let (rx, hashes) = observed.await.unwrap();
    let mut counts = [0; 3];
    for (&l, &r) in tx.iter().zip(&rx) {
        assert!(l <= r);
        if r < stopping {
            counts[0] += 1;
        } else if l > exited && r < restarting {
            counts[1] += 1;
        } else if l > recovered {
            counts[2] += 1;
        }
    }
    assert!(counts.iter().all(|v| *v > 0));
    assert_eq!(watch.each_ref().map(|v| v.stable_id()), ids);
    assert!(watch.iter().all(|q| q.close_reason().is_none()));
    let connection = ids.map(|id| {
        let mut h = Sha256::new();
        h.update(control.room);
        h.update(id.to_be_bytes());
        hex::encode(&h.finalize()[..16])
    });
    // Same observer monotonic clock; do not feed file evidence to the IP-only verifier.
    println!(
        "S4_FILE_CAPTURE {}",
        serde_json::json!({"kind":"local-file-not-ip","room":hex::encode(control.room),"control_domain":hex::encode(control.ctx.network_id),"authority":hex::encode(control.authority.peer_id().0),"snapshot_sha256":hex::encode(Sha256::digest(signed.encode_to_vec())),"connection":connection,"context":hex::encode(ctx.encode()),"pids":[first_pid,second.0.id()],"stop_exit_restart_recovered_ns":[stopping,exited,restarting,recovered],"transfer_id":id,"before_down_after":counts,"block_size":BLOCK_SIZE,"whole_file_sha256":hex::encode(expected),"tx_start_ns":tx,"rx_verified_ns":rx,"block_sha256":hashes})
    );
    drop(second);
    drop(stage_guard);
}

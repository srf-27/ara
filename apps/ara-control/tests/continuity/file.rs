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
        let (url, pg) = lab_db(true).await;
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
                subnet_cidr: None,
                denied_pairs: Vec::new(),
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
struct FileFlow {
    ctx: BindContext,
    watch: [quinn::Connection; 2],
    ids: [usize; 2],
    expected: [u8; 32],
    // Keep the owned file and descriptors alive through verified completion.
    _stage: PrivateStage,
    sent: tokio::task::JoinHandle<(u64, Vec<u64>)>,
    received: tokio::task::JoinHandle<u64>,
    observed: tokio::task::JoinHandle<(Vec<u64>, Vec<String>)>,
    count: Arc<AtomicUsize>,
}

struct FileEvidence {
    id: u64,
    ctx: BindContext,
    expected: [u8; 32],
    connection: [String; 2],
    tx: Vec<u64>,
    rx: Vec<u64>,
    hashes: Vec<String>,
}

async fn start_file(control: &LabControl, signed: &SignedSnapshot, origin: Instant) -> FileFlow {
    let server = DeviceKey::from_seed(&[7; 32]);
    let user = &control.user;
    let verifier = || {
        let mut v = SnapshotVerifier::new(control.authority.peer_id(), control.room, 0).unwrap();
        v.apply(signed, now()).unwrap();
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
    FileFlow {
        ctx,
        watch,
        ids,
        expected,
        _stage: stage_guard,
        sent,
        received,
        observed,
        count,
    }
}
impl FileFlow {
    async fn finish(self, room: [u8; 16]) -> FileEvidence {
        let Self {
            ctx,
            watch,
            ids,
            expected,
            _stage,
            sent,
            received,
            observed,
            count: _,
        } = self;
        let (id, tx) = sent.await.unwrap();
        let rx_id = received.await.unwrap();
        assert_eq!(id, rx_id);
        let (rx, hashes) = observed.await.unwrap();
        assert_eq!(watch.each_ref().map(|v| v.stable_id()), ids);
        assert!(watch.iter().all(|q| q.close_reason().is_none()));
        let connection = ids.map(|id| {
            let mut h = Sha256::new();
            h.update(room);
            h.update(id.to_be_bytes());
            hex::encode(&h.finalize()[..16])
        });
        assert_eq!((tx.len(), rx.len(), hashes.len()), (BLOCKS, BLOCKS, BLOCKS));
        assert!(tx.windows(2).all(|pair| pair[0] < pair[1]));
        assert!(rx.windows(2).all(|pair| pair[0] < pair[1]));
        FileEvidence {
            id,
            ctx,
            expected,
            connection,
            tx,
            rx,
            hashes,
        }
    }
}

async fn run() {
    let control = LabControl::new().await;
    let (mut first, addr, control_trust) = control.boot(1, "127.0.0.1:0".parse().unwrap());
    let first_pid = first.0.id();
    let signed = control.latest(addr, &control_trust).await;
    let origin = Instant::now();
    let flow = start_file(&control, &signed, origin).await;
    wait_for(&flow.count, 8).await;
    let stopping = ns(origin);
    first.0.kill().unwrap();
    assert!(!first.0.wait().unwrap().success());
    let exited = ns(origin);
    let n = flow.count.load(Ordering::Acquire);
    wait_for(&flow.count, n + 12).await;
    let restarting = ns(origin);
    let (second, same, new_trust) = control.boot(2, addr);
    assert_ne!(second.0.id(), first_pid);
    assert_eq!(same, addr);
    assert_eq!(control.latest(same, &new_trust).await, signed);
    let recovered = ns(origin);
    let FileEvidence {
        id,
        ctx,
        expected,
        connection,
        tx,
        rx,
        hashes,
    } = flow.finish(control.room).await;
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
    // Same observer monotonic clock; do not feed file evidence to the IP-only verifier.
    println!(
        "S4_FILE_CAPTURE {}",
        serde_json::json!({"kind":"local-file-not-ip","room":hex::encode(control.room),"control_domain":hex::encode(control.ctx.network_id),"authority":hex::encode(control.authority.peer_id().0),"snapshot_sha256":hex::encode(Sha256::digest(signed.encode_to_vec())),"connection":connection,"context":hex::encode(ctx.encode()),"pids":[first_pid,second.0.id()],"stop_exit_restart_recovered_ns":[stopping,exited,restarting,recovered],"transfer_id":id,"before_down_after":counts,"block_size":BLOCK_SIZE,"whole_file_sha256":hex::encode(expected),"tx_start_ns":tx,"rx_verified_ns":rx,"block_sha256":hashes})
    );
    drop(second);
}

// The two ingress identities use the same independently provisioned control
// domain. The application room is separate and its bytes, as obtained through
// C1 at each ingress, are what authorizes the one continuing file connection.
struct LiveIngress<'a> {
    key: &'a DeviceKey,
    ctx: BindContext,
    trust: ControlTrust,
    child: Server,
    addr: SocketAddr,
}

impl LiveIngress<'_> {
    fn agreement(&self) -> Agreement {
        Agreement {
            context: self.ctx,
            remote_cert: self.key.tls_identity().unwrap().0,
        }
    }

    async fn get(&self, control: &LabControl, path: &str) -> Vec<u8> {
        let agreement = self.agreement();
        let leaf = agreement.remote_cert.clone();
        let mut tls = connect(
            TcpStream::connect(self.addr).await.unwrap(),
            &control.user,
            &self.trust,
            agreement,
        )
        .await
        .unwrap();
        let (stream, session) = tls.get_ref();
        assert_eq!(stream.peer_addr().unwrap(), self.addr);
        assert_eq!(
            session.protocol_version(),
            Some(rustls::ProtocolVersion::TLSv1_3)
        );
        assert_eq!(session.peer_certificates().unwrap()[0], leaf);
        let request = format!(
            "GET {path} HTTP/1.1\r\nHost: peer.ara\r\nAuthorization: Bearer {}\r\nConnection: close\r\n\r\n",
            control.token
        );
        tls.write_all(request.as_bytes()).await.unwrap();
        let mut response = Vec::new();
        tls.take(1 << 20).read_to_end(&mut response).await.unwrap();
        assert!(response.starts_with(b"HTTP/1.1 200 "), "{path}");
        let headers_end = response.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
        if path == "/v1/session/ready" {
            let headers = std::str::from_utf8(&response[..headers_end]).unwrap();
            assert!(
                headers
                    .lines()
                    .any(|h| h.eq_ignore_ascii_case("cache-control: no-store"))
            );
        }
        response.split_off(headers_end + 4)
    }
}

fn start_ingress<'a>(
    control: &LabControl,
    key: &'a DeviceKey,
    seed: [u8; 32],
    ctx: BindContext,
    signed: &SignedSnapshot,
) -> LiveIngress<'a> {
    let pins = serde_json::json!({
        "bind_context_hex": hex::encode(ctx.encode()),
        "client_cert_der_hex": hex::encode(control.user.tls_identity().unwrap().0),
        "signed_snapshot_hex": hex::encode(signed.encode_to_vec()),
    });
    let trust = ControlTrust::load(
        ControlScope {
            server: key.peer_id(),
            ..control.scope
        },
        Arc::new(ClientFloor(Mutex::new(0))),
        signed,
    )
    .unwrap();
    let mut cmd = profile_cmd_at(&control.url, "127.0.0.1:0");
    cmd.env("ARA_CONTROL_DEVICE_SEED_HEX", hex::encode(seed));
    let mut child = start_profile(&mut cmd, &pins);
    let addr = listener(&mut child);
    LiveIngress {
        key,
        ctx,
        trust,
        child,
        addr,
    }
}

async fn verify_shared_commit(
    control: &LabControl,
    pg: &PgStore,
    signed: &SignedSnapshot,
) -> String {
    let scoped = control.scope;
    let durable: (Vec<u8>, bool, Vec<u8>, Vec<u8>, Vec<u8>) = sqlx::query_as(
        "SELECT committed_be, pending_be IS NULL AND payload IS NULL AND signature IS NULL,
                committed_payload, committed_signature, committed_digest
           FROM control_snapshot_floors WHERE authority=$1 AND network_id=$2",
    )
    .bind(&scoped.authority.0[..])
    .bind(&scoped.network_id[..])
    .fetch_one(pg.pool())
    .await
    .unwrap();
    assert_eq!(durable.0.as_slice(), 2u64.to_be_bytes());
    assert!(durable.1);
    assert_eq!(durable.2, signed.payload);
    assert_eq!(durable.3, signed.signature);
    let mut digest = Sha256::new();
    digest.update(b"Ara-Control-Committed-Snapshot-v1\0");
    digest.update(scoped.authority.0);
    digest.update(scoped.network_id);
    digest.update(2u64.to_be_bytes());
    digest.update((signed.payload.len() as u64).to_be_bytes());
    digest.update(&signed.payload);
    digest.update(&signed.signature);
    let expected: [u8; 32] = digest.finalize().into();
    assert_eq!(durable.4.as_slice(), expected);
    hex::encode(expected)
}

fn verify_room(control: &LabControl, bytes: &[u8]) -> (SignedSnapshot, u64) {
    let frame = SignedSnapshot::decode_frame(Bytes::copy_from_slice(bytes)).unwrap();
    let mut verifier = SnapshotVerifier::new(control.authority.peer_id(), control.room, 0).unwrap();
    let version = verifier.apply(&frame, now()).unwrap().version;
    (frame, version)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires an explicitly supplied local disposable PostgreSQL port and password"]
async fn one_file_connection_survives_one_of_two_live_control_ingresses() {
    timeout(Duration::from_secs(60), live_peer_file())
        .await
        .unwrap();
}

async fn live_peer_file() {
    let control = LabControl::new().await;
    assert_ne!(control.scope.network_id, control.room);
    let pg = PgStore::connect(&control.url, 1).await.unwrap();
    let b_seed = [8; 32];
    let sibling = DeviceKey::from_seed(&b_seed);
    let b_ctx = BindContext {
        server: sibling.peer_id(),
        session_id: SessionId([9; 16]),
        ..control.ctx
    };
    assert_ne!(control.ctx.server, b_ctx.server);
    assert_ne!(control.ctx.session_id, b_ctx.session_id);
    let expires = now() + 120;
    let signed = [1, 2].map(|version| {
        control
            .authority
            .sign_snapshot(&NetworkSnapshot {
                network_id: control.scope.network_id.to_vec().into(),
                version,
                expires_at_unix_secs: expires,
                members: [&control.server, &sibling, &control.user]
                    .into_iter()
                    .enumerate()
                    .map(|(i, key)| Member {
                        peer_id: key.peer_id().0.to_vec().into(),
                        virtual_ip: vec![10, 0, 0, i as u8 + 1].into(),
                        allow_files: false,
                    })
                    .collect(),
                subnet_cidr: None,
                denied_pairs: Vec::new(),
            })
            .unwrap()
    });
    let mut bootstrap =
        SnapshotVerifier::new(control.authority.peer_id(), control.scope.network_id, 0).unwrap();
    assert_eq!(bootstrap.apply(&signed[0], now()).unwrap().version, 1);
    assert_eq!(bootstrap.apply(&signed[1], now()).unwrap().version, 2);
    let route = format!(
        "/v1/rooms/{}/snapshots/latest.pb",
        hex::encode(control.room)
    );
    const READY: &str = "/v1/session/ready";
    const READY_BODY: &[u8] = br#"{"status":"session-ready"}"#;
    let origin = Instant::now();
    let mut first = start_ingress(&control, &control.server, [2; 32], control.ctx, &signed[0]);
    assert_eq!(first.get(&control, READY).await, READY_BODY);
    let original = first.get(&control, &route).await;
    let (signed_room, business_version) = verify_room(&control, &original);
    let mut second = start_ingress(&control, &sibling, b_seed, b_ctx, &signed[1]);
    let pids = [first.child.0.id(), second.child.0.id()];
    assert_ne!(pids[0], pids[1]);
    assert_ne!(first.addr, second.addr);
    assert_ne!(
        first.agreement().remote_cert,
        second.agreement().remote_cert
    );
    // Prove an A trust/context does not authenticate the live B address.
    assert!(
        connect(
            TcpStream::connect(second.addr).await.unwrap(),
            &control.user,
            &first.trust,
            first.agreement(),
        )
        .await
        .is_err()
    );
    // Both independent ingresses are already usable with the same committed floor.
    assert_eq!(first.get(&control, READY).await, READY_BODY);
    assert_eq!(second.get(&control, READY).await, READY_BODY);
    assert_eq!(first.get(&control, &route).await, original);
    let obtained_on_b = second.get(&control, &route).await;
    assert_eq!(
        verify_room(&control, &obtained_on_b),
        (signed_room.clone(), business_version)
    );
    assert_eq!(obtained_on_b, original);
    let floor_digest = verify_shared_commit(&control, &pg, &signed[1]).await;
    assert!(
        first.child.0.try_wait().unwrap().is_none() && second.child.0.try_wait().unwrap().is_none()
    );
    let both_verified = ns(origin);

    let flow = start_file(&control, &signed_room, origin).await;
    wait_for(&flow.count, 8).await;
    let stopping = ns(origin);
    first.child.0.kill().unwrap();
    let status = first.child.0.wait().unwrap();
    assert!(!status.success());
    let exited = ns(origin);
    assert_eq!(
        TcpStream::connect(first.addr).await.unwrap_err().kind(),
        std::io::ErrorKind::ConnectionRefused
    );
    assert!(second.child.0.try_wait().unwrap().is_none());
    // Intentionally collect real file blocks before starting a fresh fallback
    // client connection. This window is sampled, not a recovery-latency claim.
    let completed_at_exit = flow.count.load(Ordering::Acquire);
    wait_for(&flow.count, completed_at_exit + 8).await;
    let reconnect_started = ns(origin);
    assert_eq!(second.get(&control, READY).await, READY_BODY);
    let fresh_ready = ns(origin);
    let fresh_room = second.get(&control, &route).await;
    let (fresh_signed, fresh_version) = verify_room(&control, &fresh_room);
    assert_eq!(fresh_signed, signed_room);
    assert_eq!(fresh_version, business_version);
    assert_eq!(fresh_room, original);
    let fresh_verified = ns(origin);
    assert!(second.child.0.try_wait().unwrap().is_none());
    assert_eq!(second.child.0.id(), pids[1]);
    assert_eq!(
        verify_shared_commit(&control, &pg, &signed[1]).await,
        floor_digest
    );

    let FileEvidence {
        id,
        ctx,
        expected,
        connection,
        tx,
        rx,
        hashes,
    } = flow.finish(control.room).await;
    let mut phase = [0_usize; 3];
    for (&sent, &received) in tx.iter().zip(&rx) {
        assert!(sent <= received);
        if received < stopping {
            phase[0] += 1;
        } else if sent > exited && received < reconnect_started {
            phase[1] += 1;
        } else if sent > fresh_verified {
            phase[2] += 1;
        }
    }
    assert!(phase[0] >= 8 && phase[1] >= 4 && phase[2] >= 8);
    assert!(
        both_verified < stopping
            && stopping < exited
            && exited < reconnect_started
            && reconnect_started < fresh_ready
            && fresh_ready < fresh_verified
    );
    let during_reauthentication = tx
        .iter()
        .zip(&rx)
        .filter(|(t, r)| **t > reconnect_started && **r < fresh_verified)
        .count();
    let a_b = [&first, &second];
    println!(
        "S4_DUAL_LIVE_FILE_CAPTURE {}",
        serde_json::json!({
            "kind":"loopback-dual-live-control-with-one-file-connection-not-ip",
            "authority":hex::encode(control.authority.peer_id().0),
            "control_domain":hex::encode(control.scope.network_id),
            "durable_version":2,
            "durable_proof_sha256":floor_digest,
            "durable_signature":hex::encode(&signed[1].signature),
            "business_room":hex::encode(control.room),
            "business_version":business_version,
            "business_signature":hex::encode(&signed_room.signature),
            "business_frame_sha256":hex::encode(Sha256::digest(&original)),
            "a_before_b_before_b_after_exact_frame_equal":true,
            "pids":pids,"ingresses":a_b.map(|i| i.addr),
            "control_bind_contexts":a_b.map(|i| hex::encode(i.ctx.encode())),
            "control_server_pins":a_b.map(|i| hex::encode(Sha256::digest(i.agreement().remote_cert.as_ref()))),
            "first_reaped":status.to_string(),
            "event_order":["both_verified","stop_A","exit_A_confirmed","fresh_B_started","fresh_B_ready","fresh_B_signed_room_verified"],
            "events_ns":[both_verified,stopping,exited,reconnect_started,fresh_ready,fresh_verified],
            "whole_blocks_before_A_stop_after_A_exit_and_after_B_verified":phase,
            "whole_blocks_during_B_reauthentication":during_reauthentication,
            "sampled_gap_is_not_a_latency_measurement":true,
            "connection":connection,"file_bind_context":hex::encode(ctx.encode()),
            "transfer_id":id,"block_size":BLOCK_SIZE,"whole_file_sha256":hex::encode(expected),
            "tx_start_ns":tx,"rx_verified_ns":rx,"block_sha256":hashes
        })
    );
}

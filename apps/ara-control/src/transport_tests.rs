//! All identities, trust, approvals and sockets here are disposable fixture data.
use std::sync::{
    Mutex,
    atomic::{AtomicBool, AtomicU64, Ordering},
    mpsc::{Receiver, SyncSender, sync_channel},
};

use ara_proto::{
    PathId, SessionId,
    control::{Member, NetworkSnapshot},
};
use bytes::Bytes;
use tokio::{
    io::{AsyncBufReadExt, BufStream},
    net::TcpListener,
};

use super::*;
use crate::{ControlConfig, MemStore, Store};

const NETWORK: [u8; 16] = [7; 16];
const AUTHORITY: u8 = 1;
const SERVER: u8 = 2;
const CLIENT: u8 = 3;

fn key(id: u8) -> DeviceKey {
    DeviceKey::from_seed(&[id; 32])
}

fn scope() -> ControlScope {
    ControlScope {
        network_id: NETWORK,
        authority: key(AUTHORITY).peer_id(),
        server: key(SERVER).peer_id(),
    }
}

fn context() -> BindContext {
    BindContext {
        network_id: NETWORK,
        session_id: SessionId([0x5a; 16]),
        path_id: PathId(1),
        generation: 4,
        client: key(CLIENT).peer_id(),
        client_epoch: 10,
        server: key(SERVER).peer_id(),
        server_epoch: 20,
    }
}

fn agreement(remote: u8) -> Agreement {
    Agreement {
        context: context(),
        remote_cert: key(remote).tls_identity().unwrap().0,
    }
}

fn snapshot(version: u64, members: &[u8]) -> SignedSnapshot {
    let members = members
        .iter()
        .map(|id| Member {
            peer_id: Bytes::copy_from_slice(&key(*id).peer_id().0),
            virtual_ip: Bytes::from(vec![10, 0, 0, *id]),
            allow_files: false,
        })
        .collect();
    key(AUTHORITY)
        .sign_snapshot(&NetworkSnapshot {
            network_id: Bytes::copy_from_slice(&NETWORK),
            version,
            expires_at_unix_secs: system_clock()() + 600,
            members,
            subnet_cidr: None,
            denied_pairs: Vec::new(),
        })
        .unwrap()
}

// Simulate a durable journal shared across reconstructed verifiers, not a production store.
#[derive(Default)]
struct Journal {
    saved: AtomicU64,
    offline: AtomicBool,
    deny_advance: AtomicBool,
    fail_readback: AtomicBool,
    pause_next_write: Mutex<Option<(SyncSender<()>, Receiver<()>)>>,
}

impl VersionJournal for Journal {
    fn highest(&self, authority: PeerId, network_id: [u8; 16]) -> Result<u64, ErrorCode> {
        if self.offline.load(Ordering::SeqCst) {
            return Err(ErrorCode::Busy);
        }
        if authority != scope().authority || network_id != NETWORK {
            return Err(ErrorCode::Forbidden);
        }
        Ok(self.saved.load(Ordering::SeqCst))
    }

    fn advance(
        &self,
        authority: PeerId,
        network_id: [u8; 16],
        version: u64,
    ) -> Result<(), ErrorCode> {
        self.highest(authority, network_id)?;
        let pause = self.pause_next_write.lock().unwrap().take();
        if let Some((entered, resume)) = pause {
            entered.send(()).unwrap();
            resume.recv_timeout(Duration::from_secs(4)).unwrap();
        }
        if self.deny_advance.load(Ordering::SeqCst) {
            return Err(ErrorCode::Busy);
        }
        self.saved
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |old| {
                (version > old).then_some(version)
            })
            .map_err(|_| ErrorCode::Rollback)?;
        if self.fail_readback.swap(false, Ordering::SeqCst) {
            self.offline.store(true, Ordering::SeqCst);
        }
        Ok(())
    }
}

fn trust() -> Arc<ControlTrust> {
    Arc::new(
        ControlTrust::load(
            scope(),
            Arc::new(Journal::default()),
            &snapshot(1, &[CLIENT, SERVER]),
        )
        .unwrap(),
    )
}

fn state() -> ControlState {
    ControlState::new(
        Store::Memory(MemStore::new()),
        ControlConfig::new("fixture", key(AUTHORITY), [99; 32]),
    )
}

async fn sockets() -> (TcpStream, TcpStream) {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let (client, server) = tokio::join!(
        TcpStream::connect(listener.local_addr().unwrap()),
        listener.accept()
    );
    (client.unwrap(), server.unwrap().0)
}

type Client = client::TlsStream<TcpStream>;

async fn pair(
    client_expected: Agreement,
    server_expected: Agreement,
    server_trust: Arc<ControlTrust>,
) -> (Result<Client, ErrorCode>, Result<BoundSocket, ErrorCode>) {
    let (a, b) = sockets().await;
    let (client, server, client_trust) = (key(CLIENT), key(SERVER), trust());
    tokio::join!(
        connect(a, &client, &client_trust, client_expected),
        accept(b, &server, server_trust, server_expected),
    )
}

#[tokio::test]
async fn cancelled_prearranged_listener_releases_its_queue() {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let stop = CancellationToken::new();
    stop.cancel();
    tokio::time::timeout(
        Duration::from_secs(2),
        serve_prearranged(
            listener,
            state(),
            Arc::new(key(SERVER)),
            trust(),
            agreement(CLIENT),
            None,
            stop,
        ),
    )
    .await
    .expect("cancelled listener must release its queue")
    .unwrap();
}

#[tokio::test]
async fn exact_signed_input_scope_and_persistent_high_water() {
    let journal = Arc::new(Journal::default());
    let first = snapshot(1, &[CLIENT, SERVER]);
    let mut altered = first.clone();
    altered.payload = snapshot(2, &[CLIENT, SERVER]).payload;
    assert!(matches!(
        ControlTrust::load(scope(), journal.clone(), &altered),
        Err(ErrorCode::Unauthenticated)
    ));
    let mut other = NetworkSnapshot::decode(first.payload.clone()).unwrap();
    other.version = 2;
    let wrong_signer = key(9).sign_snapshot(&other).unwrap();
    assert!(matches!(
        ControlTrust::load(scope(), journal.clone(), &wrong_signer),
        Err(ErrorCode::Unauthenticated)
    ));
    other.network_id = Bytes::from_static(&[8; 16]);
    let wrong_network = key(AUTHORITY).sign_snapshot(&other).unwrap();
    assert!(ControlTrust::load(scope(), journal.clone(), &wrong_network).is_err());
    other.network_id = Bytes::copy_from_slice(&NETWORK);
    other.expires_at_unix_secs = system_clock()();
    let expired = key(AUTHORITY).sign_snapshot(&other).unwrap();
    assert!(matches!(
        ControlTrust::load(scope(), journal.clone(), &expired),
        Err(ErrorCode::Expired)
    ));
    let mut wrong_scope = scope();
    wrong_scope.authority = wrong_scope.server;
    assert!(ControlTrust::load(wrong_scope, journal.clone(), &first).is_err());
    assert_eq!(journal.saved.load(Ordering::SeqCst), 0);
    let old = ControlTrust::load(scope(), journal.clone(), &first).unwrap();
    let duplicate = snapshot(2, &[SERVER, CLIENT, CLIENT]);
    for invalid in [
        &first,
        &altered,
        &wrong_signer,
        &wrong_network,
        &expired,
        &duplicate,
    ] {
        assert!(old.install(invalid).is_err());
        assert_eq!(old.authorize(&context()).await, Ok(()));
    }
    assert_eq!(journal.saved.load(Ordering::SeqCst), 1);
    let mut different = context();
    different.network_id[0] ^= 1;
    assert_eq!(old.authorize(&different).await, Err(ErrorCode::Forbidden));
    let next = snapshot(2, &[CLIENT, SERVER]);
    journal.deny_advance.store(true, Ordering::SeqCst);
    assert_eq!(old.install(&next), Err(ErrorCode::Busy));
    assert_eq!(journal.saved.load(Ordering::SeqCst), 1);
    journal.deny_advance.store(false, Ordering::SeqCst);
    assert!(matches!(
        ControlTrust::load(scope(), journal.clone(), &first),
        Err(ErrorCode::Rollback)
    ));
    assert_eq!(old.authorize(&context()).await, Err(ErrorCode::Rollback));
    old.install(&snapshot(3, &[SERVER, CLIENT])).unwrap();
    assert_eq!(old.authorize(&context()).await, Ok(()));
    let restored =
        ControlTrust::load(scope(), journal.clone(), &snapshot(4, &[SERVER, CLIENT])).unwrap();
    assert_eq!(old.authorize(&context()).await, Err(ErrorCode::Rollback));
    assert_eq!(restored.install(&first), Err(ErrorCode::Rollback));
    journal.offline.store(true, Ordering::SeqCst);
    assert_eq!(restored.authorize(&context()).await, Err(ErrorCode::Busy));
    assert!(ControlTrust::load(scope(), journal, &snapshot(3, &[CLIENT, SERVER])).is_err());
}

#[tokio::test]
async fn delayed_older_commit_and_failed_readback_never_reopen_trust() {
    let journal = Arc::new(Journal::default());
    let domain = Arc::new(
        ControlTrust::load(scope(), journal.clone(), &snapshot(1, &[CLIENT, SERVER])).unwrap(),
    );
    let (entered, waiting) = sync_channel(1);
    let (resume, hold) = sync_channel(1);
    *journal.pause_next_write.lock().unwrap() = Some((entered, hold));
    let writer = domain.clone();
    let older = std::thread::spawn(move || writer.install(&snapshot(2, &[CLIENT, SERVER])));
    waiting.recv_timeout(Duration::from_secs(4)).unwrap();
    assert_eq!(domain.authorize(&context()).await, Err(ErrorCode::Rollback));
    journal.deny_advance.store(true, Ordering::SeqCst);
    let revoke = snapshot(3, &[SERVER]);
    assert_eq!(domain.install(&revoke), Err(ErrorCode::Busy));
    journal.deny_advance.store(false, Ordering::SeqCst);
    resume.send(()).unwrap();
    assert_eq!(older.join().unwrap(), Err(ErrorCode::Rollback));
    assert_eq!(journal.saved.load(Ordering::SeqCst), 2);
    assert_eq!(domain.authorize(&context()).await, Err(ErrorCode::Rollback));
    assert_eq!(
        domain.install(&snapshot(3, &[CLIENT, SERVER])),
        Err(ErrorCode::Rollback)
    );
    journal.fail_readback.store(true, Ordering::SeqCst);
    assert_eq!(domain.install(&revoke), Err(ErrorCode::Busy));
    assert_eq!(journal.saved.load(Ordering::SeqCst), 3);
    assert_eq!(domain.authorize(&context()).await, Err(ErrorCode::Rollback));
    journal.offline.store(false, Ordering::SeqCst);
    assert_eq!(domain.authorize(&context()).await, Err(ErrorCode::Rollback));
    domain.install(&snapshot(4, &[CLIENT, SERVER])).unwrap();
    assert_eq!(domain.authorize(&context()).await, Ok(()));
}

#[tokio::test]
async fn wrong_server_unknown_peer_revoked_server_and_wrong_epoch() {
    let (a, b) = pair(agreement(8), agreement(CLIENT), trust()).await;
    assert!(a.is_err() && b.is_err());
    let (a, b) = pair(agreement(SERVER), agreement(9), trust()).await;
    assert!(a.is_err() && b.is_err());
    let mut bad = agreement(SERVER);
    bad.context.server = key(8).peer_id();
    let (a, b) = pair(bad, agreement(CLIENT), trust()).await;
    assert!(matches!(a, Err(ErrorCode::Forbidden)) && b.is_err());
    let mut mismatch = agreement(CLIENT);
    mismatch.context.client_epoch += 1;
    let (a, b) = pair(agreement(SERVER), mismatch, trust()).await;
    assert!(a.is_err() && matches!(b, Err(ErrorCode::Unauthenticated)));
    for retained in [SERVER, CLIENT] {
        let removed = trust();
        removed.install(&snapshot(2, &[retained])).unwrap();
        let (a, b) = pair(agreement(SERVER), agreement(CLIENT), removed).await;
        assert!(a.is_err() && matches!(b, Err(ErrorCode::Forbidden)));
    }
}

#[tokio::test]
async fn peer_certificate_cannot_substitute_for_agreed_peer_id() {
    let (a, b) = sockets().await;
    let server_trust = trust();
    server_trust
        .install(&snapshot(2, &[CLIENT, SERVER, 9]))
        .unwrap();
    let mut expected = agreement(CLIENT);
    expected.context.client = key(9).peer_id();
    let (client, server, client_trust) = (key(CLIENT), key(SERVER), trust());
    let (a, b) = tokio::join!(
        connect(a, &client, &client_trust, agreement(SERVER)),
        accept(b, &server, server_trust, expected),
    );
    assert!(a.is_err() && matches!(b, Err(ErrorCode::Unauthenticated)));
}

async fn raw_tls() -> (
    Client,
    tokio::task::JoinHandle<Result<BoundSocket, ErrorCode>>,
) {
    let (a, b) = sockets().await;
    let server =
        tokio::spawn(async move { accept(b, &key(SERVER), trust(), agreement(CLIENT)).await });
    let cfg = client_config(&key(CLIENT), agreement(SERVER).remote_cert).unwrap();
    let connector = TlsConnector::from(Arc::new(cfg));
    let tls = connector
        .connect("peer.ara".try_into().unwrap(), a)
        .await
        .unwrap();
    (tls, server)
}

#[tokio::test]
async fn c1_bind_preface_matches_wire_and_stops_before_http() {
    let message = SessionBind {
        context: (0..129u8).collect::<Vec<_>>().into(),
        confirmation: vec![0xab; 16].into(),
    };
    let mut expected = vec![0, 0, 0, 0x99, 0x0a, 0x96, 1, 0x0a, 0x81, 1];
    expected.extend(0..129u8);
    expected.extend([0x12, 0x10]);
    expected.extend([0xab; 16]);
    let mut out = Vec::new();
    send(&mut out, message.clone()).await.unwrap();
    assert_eq!(out, expected);
    for end in 0..expected.len() {
        assert_eq!(
            receive(&mut &expected[..end]).await,
            Err(ErrorCode::InvalidFrame)
        );
    }
    expected.extend_from_slice(b"GET /");
    let mut reader = expected.as_slice();
    assert_eq!(receive(&mut reader).await, Ok(message));
    assert_eq!(reader, b"GET /");
}

#[tokio::test]
async fn replay_on_another_tls_exporter_and_malformed_prefaces_fail() {
    let (first, pending) = raw_tls().await;
    let prior = key(CLIENT)
        .bind(first.get_ref().1, context())
        .unwrap()
        .message();
    drop(first);
    assert!(pending.await.unwrap().is_err());
    let (mut second, result) = raw_tls().await;
    send(&mut second, prior).await.unwrap();
    assert!(result.await.unwrap().is_err());

    for len in [0, (ControlMessage::MAX_LEN + 1) as u32] {
        let (mut tls, result) = raw_tls().await;
        tls.write_u32(len).await.unwrap();
        tls.flush().await.unwrap();
        assert!(matches!(
            result.await.unwrap(),
            Err(ErrorCode::InvalidLength)
        ));
    }
    let (mut tls, result) = raw_tls().await;
    let probe = ControlMessage {
        body: Some(Control::Probe(1)),
    }
    .encode_to_vec();
    tls.write_u32(probe.len() as u32).await.unwrap();
    tls.write_all(&probe).await.unwrap();
    tls.flush().await.unwrap();
    assert!(matches!(
        result.await.unwrap(),
        Err(ErrorCode::InvalidFrame)
    ));
}

#[tokio::test]
async fn stalled_preface_has_a_deadline() {
    let (_tls, result) = raw_tls().await;
    let result = timeout(PREFACE_TIMEOUT + Duration::from_secs(2), result)
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(result, Err(ErrorCode::Busy)));
}

async fn request(
    io: &mut BufStream<Client>,
    method_path: &str,
    headers: &str,
    body: &str,
    expected: u16,
) -> serde_json::Value {
    timeout(Duration::from_secs(4), async {
        let raw = format!("{method_path} HTTP/1.1\r\nHost: peer.ara\r\nContent-Type: application/json\r\nContent-Length: {}\r\n{headers}\r\n{body}", body.len());
        io.write_all(raw.as_bytes()).await.unwrap();
        io.flush().await.unwrap();
        let mut line = String::new();
        io.read_line(&mut line).await.unwrap();
        assert!(line.starts_with(&format!("HTTP/1.1 {expected} ")), "{line}");
        let mut len = None;
        let mut no_store = false;
        loop {
            line.clear();
            assert!(io.read_line(&mut line).await.unwrap() > 0);
            if line == "\r\n" {break;}
            no_store |= line.trim().eq_ignore_ascii_case("cache-control: no-store");
            if let Some(size) = line.to_lowercase().strip_prefix("content-length:") {
                len = Some(size.trim().parse::<usize>().unwrap());
            }
        }
        if method_path == "GET /v1/session/ready" {
            assert!(no_store, "session diagnostics, including auth failures, must not be cached");
        }
        let mut bytes = vec![0; len.unwrap()];
        io.read_exact(&mut bytes).await.unwrap();
        serde_json::from_slice(&bytes).unwrap()
    }).await.unwrap()
}

fn registration(id: u8) -> String {
    serde_json::json!({"peer_id":hex::encode(key(id).peer_id().0), "display_name":"synthetic"})
        .to_string()
}

#[tokio::test]
async fn axum_authenticated_http_and_revoke_on_same_keepalive() {
    let journal = Arc::new(Journal::default());
    let domain = Arc::new(
        ControlTrust::load(scope(), journal.clone(), &snapshot(1, &[CLIENT, SERVER])).unwrap(),
    );
    let (client, server) = pair(agreement(SERVER), agreement(CLIENT), domain.clone()).await;
    let mut io = BufStream::new(client.unwrap());
    assert_eq!(
        io.get_ref().get_ref().1.protocol_version(),
        Some(rustls::ProtocolVersion::TLSv1_3)
    );
    let (tx, rx) = mpsc::channel(1);
    tx.send(server.unwrap()).await.unwrap();
    let allow: RegistrationCheck = Arc::new(|peer| {
        if peer.peer_id() == key(CLIENT).peer_id() {
            Ok(())
        } else {
            Err(ErrorCode::Forbidden)
        }
    });
    let app = tokio::spawn(serve_bound(state(), domain.clone(), rx, Some(allow)));
    request(&mut io, "GET /readyz", "", "", 503).await;
    request(&mut io, "POST /v1/devices", "", &registration(9), 401).await;
    let wrong_id = format!("x-ara-peer-id: {}\r\n", hex::encode(key(9).peer_id().0));
    request(
        &mut io,
        "POST /v1/devices",
        &wrong_id,
        &registration(CLIENT),
        401,
    )
    .await;
    let registered = request(&mut io, "POST /v1/devices", "", &registration(CLIENT), 201).await;
    let auth = format!(
        "Authorization: Bearer {}\r\n",
        registered["auth_token"].as_str().unwrap()
    );
    request(&mut io, "GET /v1/directory", "", "", 401).await;
    request(&mut io, "GET /v1/directory", &auth, "", 200).await;
    request(&mut io, "GET /v1/session/ready", &auth, "", 503).await;
    journal.offline.store(true, Ordering::SeqCst);
    request(&mut io, "GET /v1/directory", &auth, "", 429).await;
    request(&mut io, "GET /v1/session/ready", &auth, "", 429).await;
    journal.offline.store(false, Ordering::SeqCst);
    domain.install(&snapshot(2, &[SERVER, CLIENT])).unwrap();
    request(&mut io, "GET /v1/directory", &auth, "", 200).await;
    let revoke = snapshot(4, &[SERVER]);
    journal.deny_advance.store(true, Ordering::SeqCst);
    assert_eq!(domain.install(&revoke), Err(ErrorCode::Busy));
    assert_eq!(journal.highest(scope().authority, NETWORK), Ok(2));
    request(&mut io, "GET /v1/directory", &auth, "", 409).await;
    let (a, b) = pair(agreement(SERVER), agreement(CLIENT), domain.clone()).await;
    assert!(a.is_err() && matches!(b, Err(ErrorCode::Rollback)));
    journal.deny_advance.store(false, Ordering::SeqCst);
    for version in [3, 4] {
        assert_eq!(
            domain.install(&snapshot(version, &[SERVER, CLIENT])),
            Err(ErrorCode::Rollback)
        );
    }
    assert_eq!(journal.highest(scope().authority, NETWORK), Ok(2));
    request(&mut io, "GET /v1/directory", &auth, "", 409).await;
    domain.install(&revoke).unwrap();
    assert_eq!(journal.highest(scope().authority, NETWORK), Ok(4));
    assert_eq!(
        domain.install(&snapshot(2, &[SERVER, CLIENT])),
        Err(ErrorCode::Rollback)
    );
    request(&mut io, "GET /v1/directory", &auth, "", 403).await;
    request(&mut io, "GET /v1/session/ready", &auth, "", 403).await;
    request(&mut io, "POST /v1/devices", "", &registration(CLIENT), 403).await;
    drop((io, tx));
    timeout(Duration::from_secs(3), app)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn prearranged_listener_serves_a_real_bound_session_and_stops() {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let stop = CancellationToken::new();
    let app = tokio::spawn(serve_prearranged(
        listener,
        state(),
        Arc::new(key(SERVER)),
        trust(),
        agreement(CLIENT),
        None,
        stop.clone(),
    ));
    let (client_key, client_trust) = (key(CLIENT), trust());
    let tls = connect(
        TcpStream::connect(addr).await.unwrap(),
        &client_key,
        &client_trust,
        agreement(SERVER),
    )
    .await
    .unwrap();
    let mut io = BufStream::new(tls);
    request(&mut io, "GET /healthz", "", "", 200).await;
    request(&mut io, "POST /v1/devices", "", &registration(CLIENT), 403).await;
    drop(io);
    stop.cancel();
    timeout(Duration::from_secs(2), app)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn no_enrollment_default_and_expiry_for_http_and_handshake() {
    let now = Arc::new(AtomicU64::new(system_clock()()));
    let mut domain = trust();
    let clock = now.clone();
    Arc::get_mut(&mut domain).unwrap().clock = Arc::new(move || clock.load(Ordering::SeqCst));
    let (client, server) = pair(agreement(SERVER), agreement(CLIENT), domain.clone()).await;
    let mut io = BufStream::new(client.unwrap());
    let (tx, rx) = mpsc::channel(1);
    tx.send(server.unwrap()).await.unwrap();
    let app = tokio::spawn(serve_bound(state(), domain.clone(), rx, None));
    request(&mut io, "POST /v1/devices", "", &registration(CLIENT), 403).await;
    now.fetch_add(1200, Ordering::SeqCst);
    request(&mut io, "GET /healthz", "", "", 410).await;
    request(&mut io, "GET /v1/session/ready", "", "", 410).await;
    let (a, b) = pair(agreement(SERVER), agreement(CLIENT), domain).await;
    assert!(a.is_err() && matches!(b, Err(ErrorCode::Expired)));
    drop((io, tx));
    timeout(Duration::from_secs(3), app)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
}

#[path = "durable_tests.rs"]
mod durable;

#[test]
fn prearranged_roster_requires_distinct_local_pins() {
    let server = key(SERVER);
    let a = agreement(CLIENT);
    let mut b = agreement(4);
    b.context.client = key(4).peer_id();
    b.context.session_id = SessionId([0x5b; 16]);
    assert!(PrearrangedPeers::new(&server, vec![a.clone(), b.clone()]).is_ok());
    let mut swapped = [a.clone(), b.clone()];
    let [left, right] = &mut swapped;
    std::mem::swap(&mut left.remote_cert, &mut right.remote_cert);
    assert!(matches!(
        PrearrangedPeers::new(&server, swapped.into()),
        Err(ErrorCode::Unauthenticated)
    ));
    assert!(matches!(
        PrearrangedPeers::new(&server, vec![]),
        Err(ErrorCode::InvalidLength)
    ));
    assert!(matches!(
        PrearrangedPeers::new(&server, vec![a.clone(); MAX_PREARRANGED_PEERS + 1]),
        Err(ErrorCode::InvalidLength)
    ));
    for duplicate in [
        Agreement {
            remote_cert: a.remote_cert.clone(),
            ..b.clone()
        },
        Agreement {
            context: BindContext {
                client: a.context.client,
                ..b.context
            },
            ..b.clone()
        },
        Agreement {
            context: BindContext {
                session_id: a.context.session_id,
                ..b.context
            },
            ..b.clone()
        },
    ] {
        assert!(matches!(
            PrearrangedPeers::new(&server, vec![a.clone(), duplicate]),
            Err(ErrorCode::InvalidFrame)
        ));
    }
    b.context.network_id[0] ^= 1;
    assert!(matches!(
        PrearrangedPeers::new(&server, vec![a, b]),
        Err(ErrorCode::Forbidden)
    ));
}

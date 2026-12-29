//! Two test processes with an authenticated resume after a complete QUIC disconnect; not a daemon.
//! Only public trust/endpoint metadata crosses the fixture directory. File
//! messages and exporter confirmations travel over distinct real QUIC streams.
#[path = "quinn_file_smoke/resume.rs"]
mod resume;
#[path = "quinn_file_smoke/striped.rs"]
mod striped;
use ara_core::{PeerSessionHandle, StreamPurpose};
use ara_identity::{AuthenticatedPeer, BindContext, DeviceKey, SnapshotVerifier};
use ara_proto::{
    ErrorCode, Message, PathId, PeerId, SessionId,
    control::{Member, NetworkSnapshot, SignedSnapshot},
    file::{BLOCK_SIZE, Block, File, FileMessage, Offer},
};
use ara_transfer::{
    TransferEngine, TransferEvent, TransferRequest, read_file_frame, receive_to_staging,
    write_file_frame,
};
use ara_transport::{BoundQuinnSession, QuinnSession};
use quinn::{
    Endpoint, RecvStream,
    crypto::rustls::{QuicClientConfig, QuicServerConfig},
};
use rustls::{
    ClientConfig, RootCertStore, ServerConfig, server::WebPkiClientVerifier, version::TLS13,
};
use sha2::{Digest, Sha256};
use std::{
    env, fs,
    io::{ErrorKind, Write},
    net::{Ipv4Addr, SocketAddr},
    path::{Path, PathBuf},
    process::{Child, Command},
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::{
    io::{AsyncRead, AsyncWrite, AsyncWriteExt},
    time::{sleep, timeout},
};

const CHILD: &str = "ARA_QUINN_FILE_SMOKE_RECEIVER";
#[derive(Clone, Copy)]
struct Link {
    windows: Ipv4Addr,
    guest: Ipv4Addr,
    bridge: Option<u128>,
}

const LOCAL: Link = Link {
    windows: Ipv4Addr::LOCALHOST,
    guest: Ipv4Addr::LOCALHOST,
    bridge: None,
};

// The launcher relays exactly three single-line public records. No paths,
// secret keys or file payloads can be selected by the other process.
struct Record(&'static str, &'static [(&'static str, usize)]);
const CLIENT: Record = Record(
    "client",
    &[
        ("client.id", 32),
        ("client.der", 1024),
        ("authority.id", 32),
        ("client.port", 2),
    ],
);
const SERVER: Record = Record(
    "server",
    &[("server.id", 32), ("server.der", 1024), ("port", 2)],
);
const SIGNED: Record = Record("snapshots", &[("denied", 1024), ("allowed", 1024)]);

fn valid_len(size: usize, limit: usize) -> bool {
    if limit == 1024 {
        (128..=limit).contains(&size)
    } else {
        size == limit
    }
}

fn emit(dir: &Path, nonce: u128, record: Record) {
    let mut line = format!("ARA1 {nonce:032x} {}", record.0);
    for &(name, limit) in record.1 {
        let bytes = fs::read(dir.join(name)).unwrap();
        assert!(valid_len(bytes.len(), limit));
        line.push(' ');
        line.push_str(&hex(&bytes));
    }
    println!("\n{line}");
    std::io::stdout().flush().unwrap();
}

fn lowercase_hex(s: &str) -> bool {
    s.bytes()
        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

async fn import(dir: &Path, nonce: u128, record: Record) {
    use std::io::BufRead;
    // A stalled launcher must not block the runtime's 30-second deadline.
    let (tx, rx) = tokio::sync::oneshot::channel();
    let reader = std::thread::spawn(move || {
        let mut line = String::new();
        std::io::Read::take(std::io::stdin().lock(), 4608)
            .read_line(&mut line)
            .unwrap();
        let _ = tx.send(line);
    });
    let line = rx.await.unwrap();
    reader.join().unwrap();
    let line = line
        .strip_suffix("\r\n")
        .or_else(|| line.strip_suffix('\n'))
        .unwrap();
    let prefix = format!("ARA1 {nonce:032x} {} ", record.0);
    let mut fields = line
        .strip_prefix(&prefix)
        .expect("unexpected bootstrap record")
        .split(' ');
    for &(name, limit) in record.1 {
        let s = fields.next().unwrap();
        assert!(s.len().is_multiple_of(2) && valid_len(s.len() / 2, limit) && lowercase_hex(s));
        let bytes: Vec<_> = (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect();
        publish(dir.join(name), bytes);
    }
    assert!(fields.next().is_none());
}

fn remote(dir: &Path, ip: Ipv4Addr, name: &str) -> SocketAddr {
    let port = u16::from_be_bytes(fs::read(dir.join(name)).unwrap().try_into().unwrap());
    assert_ne!(port, 0);
    SocketAddr::from((ip, port))
}
const DENY: u64 = 1;
const CORRUPT: u64 = 2;
const COPY: u64 = 3;
const OCCUPIED: u64 = 4;
const CANCEL: u64 = 5;
const RETRY: u64 = 6;

struct Run {
    dir: PathBuf,
    receiver: Option<Child>,
}

impl Drop for Run {
    fn drop(&mut self) {
        if let Some(child) = &mut self.receiver {
            let _ = child.kill();
            let _ = child.wait();
        }
        // This guard only exists after exclusive creation of this run's directory.
        if let Err(e) = fs::remove_dir_all(&self.dir) {
            eprintln!("fixture cleanup failed: {e}");
        }
    }
}

fn hex(hash: &[u8]) -> String {
    use std::fmt::Write;
    let mut text = String::with_capacity(hash.len() * 2);
    for byte in hash {
        write!(text, "{byte:02x}").unwrap();
    }
    text
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn peer(dir: &Path, name: &str) -> PeerId {
    PeerId(fs::read(dir.join(name)).unwrap().try_into().unwrap())
}

fn publish(path: PathBuf, bytes: impl AsRef<[u8]>) {
    fs::File::create_new(path)
        .unwrap()
        .write_all(bytes.as_ref())
        .unwrap();
}

fn roots(dir: &Path, name: &str) -> RootCertStore {
    let mut roots = RootCertStore::empty();
    roots.add(fs::read(dir.join(name)).unwrap().into()).unwrap();
    roots
}

fn apply(dir: &Path, trust: &mut SnapshotVerifier, name: &str) {
    let signed = SignedSnapshot::decode_frame(fs::read(dir.join(name)).unwrap().into()).unwrap();
    trust.apply(&signed, now()).unwrap();
}

fn allowed(trust: &SnapshotVerifier, id: PeerId) -> bool {
    trust
        .current(now())
        .unwrap()
        .members
        .iter()
        .any(|m| m.peer_id.as_ref() == id.0 && m.allow_files)
}

async fn bind(
    dir: &Path,
    key: &DeviceKey,
    session: QuinnSession,
    trust: &SnapshotVerifier,
    server: bool,
) -> Arc<BoundQuinnSession> {
    let context = BindContext {
        network_id: [1; 16],
        session_id: SessionId(peer(dir, "authority.id").0[..16].try_into().unwrap()),
        path_id: PathId(3),
        generation: 4,
        client: peer(dir, "client.id"),
        client_epoch: 5,
        server: peer(dir, "server.id"),
        server_epoch: 6,
    };
    let address = session.connection().remote_address();
    let bound = session
        .authorize(key, context, trust, Duration::from_secs(5))
        .await
        .unwrap();
    assert_eq!(
        bound.peer().peer_id(),
        if server {
            peer(dir, "client.id")
        } else {
            peer(dir, "server.id")
        }
    );
    println!(
        "pid={} TLS1.3 SessionBind verified over QUIC peer={address}",
        std::process::id()
    );
    Arc::new(bound)
}

fn file_handle(
    bound: Arc<BoundQuinnSession>,
    policy: impl Fn(&AuthenticatedPeer) -> Result<(), ErrorCode> + Send + Sync + 'static,
) -> PeerSessionHandle {
    PeerSessionHandle::from_file_quinn(bound, std::num::NonZeroUsize::new(2).unwrap(), policy)
}

async fn send(tx: &mut (impl AsyncWrite + Unpin), id: u64, body: File) {
    write_file_frame(
        tx,
        &FileMessage {
            transfer_id: id,
            body: Some(body),
        },
    )
    .await
    .unwrap();
}

async fn read(rx: &mut (impl AsyncRead + Unpin), id: u64) -> File {
    let frame = read_file_frame(rx).await.unwrap().unwrap();
    assert_eq!(frame.transfer_id, id);
    frame.body.unwrap()
}

async fn read_block(rx: &mut RecvStream, id: u64, offset: u32) -> bytes::Bytes {
    let File::Block(block) = read(rx, id).await else {
        panic!("missing data")
    };
    assert_eq!((block.chunk, block.offset), (0, offset));
    assert_eq!(block.data.len(), BLOCK_SIZE as usize);
    block.data
}

fn persist(path: &Path, offer: &Offer, data: &[u8]) -> File {
    assert_eq!(data.len() as u64, offer.size);
    if Sha256::digest(data)[..] != offer.sha256[..] {
        return File::Cancel(ErrorCode::InvalidFrame as i32);
    }
    let mut output = match fs::File::create_new(path) {
        Ok(file) => file,
        Err(e) if e.kind() == ErrorKind::AlreadyExists => {
            return File::Cancel(ErrorCode::Unspecified as i32);
        }
        Err(e) => panic!("create output: {e}"),
    };
    output.write_all(data).unwrap();
    output.sync_all().unwrap();
    drop(output);
    let reopened = fs::read(path).unwrap();
    assert_eq!(reopened, data);
    let hash = Sha256::digest(&reopened);
    assert_eq!(&hash[..], &offer.sha256[..]);
    println!(
        "receiver synced + reopened bytes={} sha256={}",
        reopened.len(),
        hex(&hash)
    );
    File::Complete(())
}

// A valid block is held only in RAM. The second credit is the receipt
// barrier, not a durable checkpoint or a resumable C6 acknowledgement.
async fn receive_retry(
    session: &quinn::Connection,
    trust: &SnapshotVerifier,
    sender: PeerId,
    existing: &Path,
) {
    let inbox = existing.parent().unwrap();
    let destination = inbox.join("retried.bin");
    let previous = fs::read(existing).unwrap();
    let unpublished = || {
        assert!(!destination.try_exists().unwrap());
        assert_eq!(fs::read(existing).unwrap(), previous);
        assert_eq!(fs::read_dir(inbox).unwrap().count(), 1);
    };
    let mut cancelled = None;
    for id in [CANCEL, RETRY] {
        let (mut tx, mut rx) = session.accept_bi().await.unwrap();
        let File::Offer(offer) = read(&mut rx, id).await else {
            panic!("expected two-block offer")
        };
        assert!(allowed(trust, sender));
        assert_eq!(offer.size, u64::from(2 * BLOCK_SIZE));
        if id == RETRY {
            let (old_stream, old_offer) = cancelled.take().unwrap();
            assert_ne!(tx.id(), old_stream);
            assert_eq!(offer, old_offer);
        }
        send(&mut tx, id, File::Accept(())).await;
        send(&mut tx, id, File::FileCredit(u64::from(BLOCK_SIZE))).await;
        let first = read_block(&mut rx, id, 0).await;
        assert!(first.iter().enumerate().all(|(i, &b)| b == i as u8));
        unpublished();
        println!(
            "receiver id={id} stream={:?} ram_bytes={} offset=0 sha256={} next_credit={}",
            tx.id(),
            first.len(),
            hex(&Sha256::digest(&first)),
            offer.size
        );
        send(&mut tx, id, File::FileCredit(offer.size)).await;
        if id == CANCEL {
            assert_eq!(
                read(&mut rx, id).await,
                File::Cancel(ErrorCode::Unspecified as i32)
            );
            assert!(read_file_frame(&mut rx).await.unwrap().is_none());
            drop(first);
            unpublished();
            cancelled = Some((tx.id(), offer));
            println!("receiver id={id} cancelled blocks=1 destination=absent existing=unchanged");
        } else {
            let last = read_block(&mut rx, id, BLOCK_SIZE).await;
            assert!(read_file_frame(&mut rx).await.unwrap().is_none());
            let data = [first, last].concat();
            let complete = persist(&destination, &offer, &data);
            assert_eq!(complete, File::Complete(()));
            assert_eq!(fs::read(existing).unwrap(), previous);
            assert_eq!(fs::read_dir(inbox).unwrap().count(), 2);
            println!("receiver id={id} retried offsets=0,{BLOCK_SIZE} existing=unchanged");
            send(&mut tx, id, complete).await;
        }
        tx.finish().unwrap();
    }
}

async fn send_retry(
    session: &quinn::Connection,
    trust: &SnapshotVerifier,
    recipient: PeerId,
    source: &Path,
) {
    let path = source.join("two-block.bin");
    let generated: Vec<_> = (0..2 * BLOCK_SIZE)
        .map(|i| if i < BLOCK_SIZE { i as u8 } else { !(i as u8) })
        .collect();
    publish(path.clone(), &generated);
    for id in [CANCEL, RETRY] {
        assert!(allowed(trust, recipient));
        let data = bytes::Bytes::from(fs::read(&path).unwrap());
        assert_eq!(&data[..], generated);
        let hash = Sha256::digest(&data);
        let (mut tx, mut rx) = session.open_bi().await.unwrap();
        send(
            &mut tx,
            id,
            File::Offer(Offer {
                display_name: "display-only.bin".into(),
                size: data.len() as u64,
                sha256: hash.to_vec().into(),
            }),
        )
        .await;
        assert_eq!(read(&mut rx, id).await, File::Accept(()));
        let mut sent = 0;
        for offset in [0, BLOCK_SIZE] {
            let end = offset + BLOCK_SIZE;
            assert_eq!(read(&mut rx, id).await, File::FileCredit(u64::from(end)));
            if id == CANCEL && offset == BLOCK_SIZE {
                send(&mut tx, id, File::Cancel(ErrorCode::Unspecified as i32)).await;
                break;
            }
            send(
                &mut tx,
                id,
                File::Block(Block {
                    chunk: 0,
                    offset,
                    data: data.slice(offset as usize..end as usize),
                }),
            )
            .await;
            sent = end;
        }
        tx.finish().unwrap();
        if id == RETRY {
            assert_eq!(read(&mut rx, id).await, File::Complete(()));
        }
        assert!(read_file_frame(&mut rx).await.unwrap().is_none());
        println!(
            "sender id={id} stream={:?} sent={sent} source_bytes={} sha256={}",
            tx.id(),
            data.len(),
            hex(&hash)
        );
    }
}

async fn receive(dir: PathBuf, link: Link) {
    if let Some(nonce) = link.bridge {
        import(&dir, nonce, CLIENT).await;
    }
    let inbox = dir.join("inbox");
    fs::create_dir(&inbox).unwrap();
    let output = inbox.join("received.bin");
    let key = DeviceKey::generate().unwrap();
    let (cert, private) = key.tls_identity().unwrap();
    publish(dir.join("server.id"), key.peer_id().0);
    publish(dir.join("server.der"), &cert);
    #[expect(deprecated, reason = "the workspace pins rustls to ring")]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let tls = ServerConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&TLS13])
        .unwrap()
        .with_client_cert_verifier(
            WebPkiClientVerifier::builder_with_provider(roots(&dir, "client.der").into(), provider)
                .build()
                .unwrap(),
        )
        .with_single_cert(vec![cert], private)
        .unwrap();
    let mut config =
        quinn::ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(tls).unwrap()));
    config.migration(false);
    let endpoint = Endpoint::server(config, (link.guest, 0).into()).unwrap();
    let expected = remote(&dir, link.windows, "client.port");
    println!(
        "receiver local={} expected={expected}",
        endpoint.local_addr().unwrap()
    );
    publish(
        dir.join("port"),
        endpoint.local_addr().unwrap().port().to_be_bytes(),
    );
    if let Some(nonce) = link.bridge {
        emit(&dir, nonce, SERVER);
        import(&dir, nonce, SIGNED).await;
    } else {
        fs::File::create_new(dir.join("ready")).unwrap();
    }
    let incoming = endpoint.accept().await.unwrap();
    if incoming.remote_address() != expected {
        incoming.ignore();
        panic!("unexpected source socket");
    }
    let session = QuinnSession::establish(incoming.accept().unwrap())
        .await
        .unwrap();
    assert_eq!(session.connection().remote_address(), expected);
    let mut trust = SnapshotVerifier::new(peer(&dir, "authority.id"), [1; 16], 0).unwrap();
    apply(&dir, &mut trust, "denied");
    let connection = session.connection().clone();
    let bound = bind(&dir, &key, session, &trust, true).await;
    let sender = bound.peer().peer_id();
    let mut original = None;
    for id in DENY..=OCCUPIED {
        if id == CORRUPT {
            apply(&dir, &mut trust, "allowed");
        }
        let (mut rx, mut tx) = bound.accept_stream().await.unwrap().into_inner();
        let File::Offer(offer) = read(&mut rx, id).await else {
            panic!("missing offer")
        };
        assert_eq!(offer.size, u64::from(BLOCK_SIZE));
        let response = if allowed(&trust, sender) {
            // This fixture owns the fresh private directory and local name. Never use the offer name.
            let temporary = inbox.join(format!("incoming-{id}.part"));
            let mut stage = tokio::fs::OpenOptions::new()
                .create_new(true)
                .read(true)
                .write(true)
                .open(&temporary)
                .await
                .unwrap();
            let result = receive_to_staging(&mut rx, &mut tx, id, &offer, &mut stage).await;
            drop(stage);
            let response = match result {
                // Linking a verified local file makes it visible without replacing a destination.
                Ok(()) => match fs::hard_link(&temporary, &output) {
                    Ok(()) => File::Complete(()),
                    Err(e) if e.kind() == ErrorKind::AlreadyExists => {
                        File::Cancel(ErrorCode::Unspecified as i32)
                    }
                    Err(e) => panic!("publish verified file: {e}"),
                },
                Err(e) => File::Cancel(e as i32),
            };
            fs::remove_file(temporary).unwrap();
            response
        } else {
            File::Cancel(ErrorCode::Forbidden as i32)
        };
        if id < COPY {
            assert!(!output.try_exists().unwrap());
        } else if id == COPY {
            original = Some(Sha256::digest(fs::read(&output).unwrap()));
        } else {
            let after = Sha256::digest(fs::read(&output).unwrap());
            assert_ne!(&after[..], &offer.sha256[..]);
            assert_eq!(Some(after), original);
        }
        send(&mut tx, id, response).await;
        tx.shutdown().await.unwrap();
        if id == DENY {
            assert!(read_file_frame(&mut rx).await.unwrap().is_none());
        }
    }
    receive_retry(&connection, &trust, sender, &output).await;
    assert!(allowed(&trust, sender));
    resume::receive(&bound, &inbox, &trust, true).await;
    let incoming = endpoint.accept().await.unwrap();
    assert_eq!(incoming.remote_address(), expected);
    let rebound = QuinnSession::establish(incoming.accept().unwrap())
        .await
        .unwrap();
    assert_ne!(connection.stable_id(), rebound.connection().stable_id());
    let rebound = bind(&dir, &key, rebound, &trust, true).await;
    assert_eq!(rebound.peer().peer_id(), sender);
    resume::receive(&rebound, &inbox, &trust, false).await;
    if link.bridge.is_none() {
        striped::receive(&rebound, &inbox, &trust).await;
        let trust = resume::receive_authorized(&rebound, &dir, &inbox, trust).await;
        resume::receive_with_live_sender(&rebound, &dir, &inbox, trust).await;
    }
    assert!(matches!(
        rebound.closed().await,
        quinn::ConnectionError::ApplicationClosed(_)
    ));
    endpoint.wait_idle().await;
}

async fn sender(run: &mut Run, nonce: u128, authority: DeviceKey, link: Link) {
    let dir = &run.dir;
    let key = DeviceKey::generate().unwrap();
    let (cert, private) = key.tls_identity().unwrap();
    publish(dir.join("client.id"), key.peer_id().0);
    publish(dir.join("client.der"), &cert);
    publish(dir.join("authority.id"), authority.peer_id().0);
    let endpoint = Endpoint::client((link.windows, 0).into()).unwrap();
    publish(
        dir.join("client.port"),
        endpoint.local_addr().unwrap().port().to_be_bytes(),
    );
    if let Some(token) = link.bridge {
        emit(dir, token, CLIENT);
        import(dir, token, SERVER).await;
    } else {
        let child = Command::new(env::current_exe().unwrap())
            .args(["--exact", "quinn_file_smoke", "--nocapture"])
            .env(CHILD, nonce.to_string())
            .spawn()
            .unwrap();
        run.receiver = Some(child);
        let child = run.receiver.as_mut().unwrap();
        while !dir.join("ready").try_exists().unwrap() {
            assert!(
                child.try_wait().unwrap().is_none(),
                "receiver exited before handshake"
            );
            sleep(Duration::from_millis(10)).await;
        }
    }
    let server = peer(dir, "server.id");
    for (name, version, grant) in [
        ("older", 1, true),
        ("denied", 2, false),
        ("allowed", 3, true),
        ("revoked", 4, false),
        ("restored", 5, true),
        ("recipient-revoked", 6, true),
        ("recipient-restored", 7, true),
        ("recipient-revoked-after-fin", 8, true),
    ] {
        if link.bridge.is_some() && !matches!(name, "denied" | "allowed") {
            continue;
        }
        let snapshot = NetworkSnapshot {
            network_id: vec![1; 16].into(),
            version,
            expires_at_unix_secs: now() + 120,
            members: [key.peer_id(), server]
                .iter()
                .enumerate()
                .map(|(i, id)| Member {
                    peer_id: id.0.to_vec().into(),
                    virtual_ip: vec![10, 0, 0, i as u8 + 1].into(),
                    allow_files: if i == 1 {
                        !name.starts_with("recipient-revoked")
                    } else {
                        grant
                    },
                })
                .collect(),
            subnet_cidr: None,
            denied_pairs: Vec::new(),
        };
        publish(
            dir.join(name),
            authority.sign_snapshot(&snapshot).unwrap().encode_to_vec(),
        );
    }
    if let Some(token) = link.bridge {
        emit(dir, token, SIGNED);
    }
    let mut trust = SnapshotVerifier::new(authority.peer_id(), [1; 16], 0).unwrap();
    apply(dir, &mut trust, "allowed");
    #[expect(deprecated, reason = "the workspace pins rustls to ring")]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let tls = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&TLS13])
        .unwrap()
        .with_root_certificates(roots(dir, "server.der"))
        .with_client_auth_cert(vec![cert], private)
        .unwrap();
    let config = quinn::ClientConfig::new(Arc::new(QuicClientConfig::try_from(tls).unwrap()));
    let remote = remote(dir, link.guest, "port");
    println!(
        "sender local={} expected={remote}",
        endpoint.local_addr().unwrap()
    );
    let session = QuinnSession::establish(
        endpoint
            .connect_with(config.clone(), remote, "peer.ara")
            .unwrap(),
    )
    .await
    .unwrap();
    assert_eq!(session.connection().remote_address(), remote);
    let connection = session.connection().clone();
    let trust = Arc::new(trust);
    let bound = bind(dir, &key, session, &trust, false).await;
    let recipient = bound.peer().peer_id();
    let source = dir.join("outbox");
    fs::create_dir(&source).unwrap();
    let policy = trust.clone();
    let handle = file_handle(bound, move |peer| policy.authorize_file(peer, now()));
    assert_eq!(handle.snapshot().peer_id, recipient);
    let mut events = handle.subscribe();
    assert_eq!(
        handle.try_send_ip(&ara_proto::IpPacket {
            flow_id: ara_proto::FlowId(9),
            class: ara_proto::TrafficClass::Realtime,
            payload: bytes::Bytes::from_static(b"not a file stream")
        }),
        Err(ErrorCode::NotFound)
    );
    for purpose in [StreamPurpose::Control, StreamPurpose::TcpSplit] {
        assert!(matches!(
            handle.open_stream(purpose).await,
            Err(ErrorCode::Forbidden)
        ));
    }
    let mut engine = TransferEngine::new(1);
    for (id, expected) in [
        (DENY, File::Cancel(ErrorCode::Forbidden as i32)),
        (CORRUPT, File::Cancel(ErrorCode::InvalidFrame as i32)),
        (COPY, File::Complete(())),
        (OCCUPIED, File::Cancel(ErrorCode::Unspecified as i32)),
    ] {
        assert!(allowed(&trust, recipient));
        let path = source.join(id.to_string());
        let mut generated: Vec<_> = (0..BLOCK_SIZE)
            .map(|i| ((37 * i) ^ (i >> 8)) as u8)
            .collect();
        if id == OCCUPIED {
            generated[0] ^= 1;
        }
        publish(path.clone(), &generated);
        let mut data = fs::read(&path).unwrap();
        assert_eq!(data, generated);
        let hash = Sha256::digest(&data);
        let size = data.len() as u64;
        let request = TransferRequest {
            display_name: "display-only.bin".into(),
            size,
            sha256: hash.into(),
        };
        assert_eq!(engine.offer(&handle, request).await.unwrap(), id);
        let mut event = engine.recv_peer_event(id).await.unwrap();
        if id != DENY {
            assert_eq!(event, TransferEvent::Accepted { transfer_id: id });
            assert_eq!(
                engine.recv_peer_event(id).await.unwrap(),
                TransferEvent::CreditUpdated {
                    transfer_id: id,
                    limit: size
                }
            );
            if id == CORRUPT {
                data[0] ^= 1;
            }
            engine.send_block(id, data.into()).await.unwrap();
            engine.finish_sending(id).await.unwrap();
            event = engine.recv_peer_event(id).await.unwrap();
        }
        let response = match event {
            TransferEvent::Completed { transfer_id } if transfer_id == id => File::Complete(()),
            TransferEvent::Cancelled {
                transfer_id,
                reason,
            } if transfer_id == id => File::Cancel(reason as i32),
            other => panic!("unexpected transfer event: {other:?}"),
        };
        assert_eq!(response, expected);
        assert_eq!(engine.active_count(), 0);
        println!(
            "case={id} source_bytes={size} sha256={} response={response:?}",
            hex(&hash)
        );
    }
    send_retry(&connection, &trust, recipient, &source).await;
    resume::interrupt(&handle, &connection, &source).await;
    assert_eq!(
        timeout(Duration::from_secs(2), events.recv())
            .await
            .unwrap()
            .unwrap(),
        ara_core::SessionEvent::Closed(ErrorCode::NotFound)
    );
    let next = QuinnSession::establish(endpoint.connect_with(config, remote, "peer.ara").unwrap())
        .await
        .unwrap();
    assert_ne!(connection.stable_id(), next.connection().stable_id());
    let next_connection = next.connection().clone();
    let mut trust = SnapshotVerifier::new(authority.peer_id(), [1; 16], 0).unwrap();
    apply(dir, &mut trust, "allowed");
    let bound = bind(dir, &key, next, &trust, false).await;
    assert_eq!(bound.peer().peer_id(), recipient);
    let trust = Arc::new(std::sync::RwLock::new(trust));
    let policy = trust.clone();
    let handle = file_handle(bound.clone(), move |peer| {
        policy.read().unwrap().authorize_file(peer, now())
    });
    resume::finish_source(&handle, &source).await;
    if link.bridge.is_none() {
        striped::transmit(&handle, &source).await;
        resume::send_authorized(&handle, &source).await;
        resume::send_with_live_policy(bound, dir, &source, trust).await;
    }
    next_connection.close(0u32.into(), b"done");
    endpoint.wait_idle().await;
    while let Some(child) = run.receiver.as_mut() {
        if let Some(status) = child.try_wait().unwrap() {
            assert!(status.success(), "receiver: {status}");
            run.receiver = None;
            break;
        }
        sleep(Duration::from_millis(10)).await;
    }
}

#[tokio::test]
async fn quinn_file_smoke() {
    let exe = env::current_exe().unwrap();
    let scratch = |nonce: u128| {
        exe.parent()
            .unwrap()
            .join(format!("ara-smoke-{nonce:032x}"))
    };
    let limit = Duration::from_secs(25);
    if let Ok(value) = env::var(CHILD) {
        timeout(limit, receive(scratch(value.parse().unwrap()), LOCAL))
            .await
            .unwrap();
        return;
    }
    let authority = DeviceKey::generate().unwrap();
    let nonce = u128::from_be_bytes(authority.peer_id().0[..16].try_into().unwrap());
    let dir = scratch(nonce);
    fs::create_dir(&dir).unwrap();
    let mut run = Run {
        dir: dir.clone(),
        receiver: None,
    };
    timeout(limit, sender(&mut run, nonce, authority, LOCAL))
        .await
        .unwrap();
    drop(run);
    assert!(!dir.try_exists().unwrap());
    println!(
        "denied without blocks; corrupt discarded; copy verified; existing preserved; scratch removed"
    );
}

/// For two independently started binaries. The launcher owns the nonce,
/// validates the exact interface pair and relays public records over stdio.
#[tokio::test]
#[ignore = "explicit paired Windows/WSL2 smoke, never automatic"]
async fn quinn_file_vm() {
    assert!(env::var_os(CHILD).is_none());
    let receiver = match env::var("ARA_VM_ROLE").unwrap().as_str() {
        "receiver" => true,
        "sender" => false,
        _ => panic!("invalid role"),
    };
    let windows: Ipv4Addr = env::var("ARA_VM_WINDOWS_IP").unwrap().parse().unwrap();
    let guest: Ipv4Addr = env::var("ARA_VM_WSL_IP").unwrap().parse().unwrap();
    if windows != Ipv4Addr::LOCALHOST || guest != Ipv4Addr::LOCALHOST {
        assert!(
            windows != guest && windows.octets()[..2] == guest.octets()[..2],
            "invalid private pair"
        );
        for ip in [windows, guest] {
            assert!(
                ip.is_private() && !matches!(ip.octets()[3], 0 | 255),
                "invalid private endpoint"
            );
        }
        assert!(
            env::consts::OS == if receiver { "linux" } else { "windows" },
            "wrong host for role"
        );
    }
    let token = env::var("ARA_VM_NONCE").unwrap();
    assert!(token.len() == 32 && lowercase_hex(&token), "invalid nonce");
    let nonce = u128::from_str_radix(&token, 16).unwrap();
    assert_ne!(nonce, 0);
    paired(windows, guest, nonce, receiver).await;
}

async fn paired(windows: Ipv4Addr, guest: Ipv4Addr, nonce: u128, receiver: bool) {
    let link = Link {
        windows,
        guest,
        bridge: Some(nonce),
    };
    let exe = env::current_exe().unwrap();
    let dir = exe
        .parent()
        .unwrap()
        .join(format!("ara-smoke-{nonce:032x}-{receiver}"));
    fs::create_dir(&dir).unwrap();
    let mut run = Run {
        dir: dir.clone(),
        receiver: None,
    };
    timeout(Duration::from_secs(30), async {
        if receiver {
            receive(dir.clone(), link).await;
        } else {
            sender(&mut run, nonce, DeviceKey::generate().unwrap(), link).await;
        }
    })
    .await
    .unwrap();
    drop(run);
    assert!(!dir.try_exists().unwrap());
    println!("receiver={receiver} verified and local scratch removed");
}

//! Trusted local auth lab: ignored same-process and separate Linux process cases.
//! No application data, cross-host or performance claim.
use crate::quic::{
    self,
    bootstrap::{Local, PublicPeer},
};
use ara_identity::{BindContext, DeviceKey, SnapshotVerifier, TlsSession};
use ara_proto::{
    Message, PathId, PeerId, SessionId,
    control::{Member, NetworkSnapshot, SignedSnapshot},
};
use ara_transport::QuinnSession;
use quinn::Endpoint;
use rustls::{pki_types::CertificateDer, server::ParsedCertificate};
use std::{
    io::{Error, ErrorKind, Result},
    net::SocketAddr,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, duplex},
    time::{Instant, timeout_at},
};

const TAG: &str = "C5_INDEPENDENT_AUTH_12";
const TTL: u64 = 20;
const MAX: usize = 2048;

fn require(ok: bool) -> Result<()> {
    ok.then_some(())
        .ok_or_else(|| ErrorKind::InvalidData.into())
}

fn unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

#[derive(Clone, Copy)]
struct Run([u8; 32]);

impl Run {
    fn network(self) -> [u8; 16] {
        self.0[..16].try_into().unwrap()
    }

    fn snapshot(self, ids: [PeerId; 2], expires: u64) -> NetworkSnapshot {
        NetworkSnapshot {
            network_id: self.network().to_vec().into(),
            version: 1,
            expires_at_unix_secs: expires,
            members: ids
                .iter()
                .enumerate()
                .map(|(i, id)| Member {
                    peer_id: id.0.to_vec().into(),
                    virtual_ip: vec![10, 0, 0, 1 + i as u8].into(),
                    allow_files: false,
                })
                .collect(),
            subnet_cidr: None,
            denied_pairs: Vec::new(),
        }
    }

    fn context(self, ids: [PeerId; 2], client: usize) -> BindContext {
        // Stable A/B epochs follow the business peers, not their TLS roles.
        let epochs = [3, 9];
        let generation = 1 + client as u64;
        BindContext {
            network_id: self.network(),
            session_id: SessionId(self.0[16..].try_into().unwrap()),
            path_id: PathId(2 * generation + client as u64),
            generation,
            client: ids[client],
            client_epoch: epochs[client],
            server: ids[1 - client],
            server_epoch: epochs[1 - client],
        }
    }
}

#[repr(u8)]
#[derive(Clone, Copy)]
enum Stage {
    Pin,
    Hello,
    Grant,
    Ready,
    Go,
    Verified,
    Release,
}

// Trusted setup I/O must deliver unbuffered writes and support write-half shutdown.
struct Pipe<T> {
    run: Run,
    side: usize,
    io: T,
}

impl Pipe<DuplexStream> {
    fn pair(run: Run, side: usize) -> [Self; 2] {
        let (a, b) = duplex(MAX);
        [a, b].map(|io| Self { run, side, io })
    }
}

impl<T: AsyncRead + AsyncWrite + Unpin> Pipe<T> {
    // Fixed transcript, no retries. Length covers just the body, not the 36-byte header.
    async fn send(&mut self, stage: Stage, data: &[u8]) -> Result<()> {
        require(data.len() <= MAX - 36)?;
        self.io.write_u16(data.len() as u16).await?;
        self.io.write_all(&[stage as u8, self.side as u8]).await?;
        self.io.write_all(&self.run.0).await?;
        self.io.write_all(data).await
    }

    async fn recv(&mut self, stage: Stage) -> Result<Vec<u8>> {
        let len = self.io.read_u16().await? as usize;
        require(len <= MAX - 36)?;
        let mut header = [0; 34];
        self.io.read_exact(&mut header).await?;
        require(header[..2] == [stage as u8, self.side as u8] && header[2..] == self.run.0)?;
        let mut body = vec![0; len];
        self.io.read_exact(&mut body).await?;
        Ok(body)
    }

    async fn eof(&mut self) -> Result<()> {
        require(self.io.read(&mut [0]).await? == 0)
    }
}

fn hello(public: &PublicPeer) -> Vec<u8> {
    [public.id.0.as_slice(), public.cert.as_ref()].concat()
}

fn peer(bytes: &[u8], authority: PeerId) -> Result<PublicPeer> {
    require((33..=1056).contains(&bytes.len()))?;
    let id = PeerId(bytes[..32].try_into().unwrap());
    let cert = CertificateDer::from(bytes[32..].to_vec());
    let parsed = ParsedCertificate::try_from(&cert).map_err(Error::other)?;
    // Canonical RFC 8410 Ed25519 SPKI, including the complete public key.
    let prefix = b"\x30\x2a\x30\x05\x06\x03\x2b\x65\x70\x03\x21\x00";
    require(
        id != authority
            && parsed
                .subject_public_key_info()
                .as_ref()
                .strip_prefix(prefix)
                == Some(id.0.as_slice()),
    )?;
    Ok(PublicPeer { id, cert })
}

fn grant(public: &PublicPeer, signed: &[u8]) -> Vec<u8> {
    let other = hello(public);
    [&(other.len() as u16).to_be_bytes()[..], &other, signed].concat()
}

fn ready(other: PeerId, local_port: u16) -> Vec<u8> {
    [other.0.as_slice(), &local_port.to_be_bytes()].concat()
}

fn port(data: &[u8]) -> Result<u16> {
    let value = u16::from_be_bytes(data.try_into().map_err(Error::other)?);
    require(value != 0)?;
    Ok(value)
}

async fn coordinate(
    mut a: Pipe<impl AsyncRead + AsyncWrite + Unpin>,
    mut b: Pipe<impl AsyncRead + AsyncWrite + Unpin>,
) -> Result<()> {
    let authority = DeviceKey::generate().map_err(Error::other)?;
    let signer = authority.peer_id();
    let expires = unix().checked_add(TTL).ok_or(ErrorKind::InvalidData)?;
    let pin = [signer.0.as_slice(), &expires.to_be_bytes()].concat();
    tokio::try_join!(a.send(Stage::Pin, &pin), b.send(Stage::Pin, &pin))?;
    let (ha, hb) = tokio::try_join!(a.recv(Stage::Hello), b.recv(Stage::Hello))?;
    let (pa, pb) = (peer(&ha, signer)?, peer(&hb, signer)?);
    require(pa.id != pb.id)?;
    let config = a.run.snapshot([pa.id, pb.id], expires);
    let signed = authority
        .sign_snapshot(&config)
        .map_err(Error::other)?
        .encode_to_vec();
    drop(authority);
    a.send(Stage::Grant, &grant(&pb, &signed)).await?;
    b.send(Stage::Grant, &grant(&pa, &signed)).await?;
    let (ra, rb) = tokio::try_join!(a.recv(Stage::Ready), b.recv(Stage::Ready))?;
    // The acknowledged peer IDs must be the ones just introduced by Grant.
    let ra = ra.strip_prefix(&pb.id.0).ok_or(ErrorKind::InvalidData)?;
    let rb = rb.strip_prefix(&pa.id.0).ok_or(ErrorKind::InvalidData)?;
    require(port(ra)? != port(rb)? && unix() < expires)?;
    tokio::try_join!(a.send(Stage::Go, rb), b.send(Stage::Go, ra))?;
    let (va, vb) = tokio::try_join!(a.recv(Stage::Verified), b.recv(Stage::Verified))?;
    require(va == rb && vb == ra)?;
    tokio::try_join!(a.eof(), b.eof())?;
    require(unix() < expires)?;
    tokio::try_join!(a.send(Stage::Release, &[]), b.send(Stage::Release, &[]))?;
    tokio::try_join!(a.io.shutdown(), b.io.shutdown())?;
    Ok(())
}

struct Enrollment {
    local: Local,
    other: PublicPeer,
    ids: [PeerId; 2],
    trust: SnapshotVerifier,
}

async fn enroll(pipe: &mut Pipe<impl AsyncRead + AsyncWrite + Unpin>) -> Result<Enrollment> {
    let pin = pipe.recv(Stage::Pin).await?;
    require(pin.len() == 40)?;
    let signer = PeerId(pin[..32].try_into().unwrap());
    let expires = u64::from_be_bytes(pin[32..].try_into().unwrap());
    require(matches!(expires.checked_sub(unix()), Some(1..=TTL)))?;
    let mut trust = SnapshotVerifier::new(signer, pipe.run.network(), 0).map_err(Error::other)?;
    let local = Local::new();
    let me = local.public().id;
    require(me != signer)?;
    pipe.send(Stage::Hello, &hello(local.public())).await?;
    let data = pipe.recv(Stage::Grant).await?;
    require(data.len() >= 2)?;
    let split = 2 + usize::from(u16::from_be_bytes(data[..2].try_into().unwrap()));
    require(split < data.len())?;
    let other = peer(&data[2..split], signer)?;
    require(other.id != me)?;
    let mut ids = [other.id; 2];
    ids[pipe.side] = me;
    let raw = &data[split..];
    let signed = SignedSnapshot::decode_frame(raw.to_vec().into()).map_err(Error::other)?;
    let applied = trust.apply(&signed, unix()).map_err(Error::other)?;
    let expected = pipe.run.snapshot(ids, expires);
    require(
        *applied == expected
            && signed.payload == expected.encode_to_vec()
            && signed.encode_to_vec() == raw,
    )?;
    Ok(Enrollment {
        local,
        other,
        ids,
        trust,
    })
}

fn address(port: u16) -> SocketAddr {
    ([127, 0, 0, 1], port).into()
}

fn checked_port(addr: SocketAddr) -> Result<u16> {
    require(addr.port() != 0 && addr == address(addr.port()))?;
    Ok(addr.port())
}

async fn handshakes(
    run: Run,
    side: usize,
    dest: SocketAddr,
    ep: &Endpoint,
    enrollment: &Enrollment,
) -> Result<Vec<QuinnSession>> {
    let Enrollment {
        local,
        other,
        ids,
        trust,
    } = enrollment;
    // Keep both authenticated connections live until the coordinator releases BOTH peers.
    let mut sessions = Vec::<QuinnSession>::with_capacity(2);
    for client in 0..2 {
        trust.current(unix()).map_err(Error::other)?;
        let context = run.context(*ids, client);
        let dial = side == client;
        let connecting = if dial {
            ep.connect(dest, "peer.ara").map_err(Error::other)?
        } else {
            let incoming = ep.accept().await.ok_or(ErrorKind::UnexpectedEof)?;
            if incoming.remote_address() != dest {
                incoming.ignore();
                return Err(ErrorKind::InvalidData.into());
            }
            incoming.accept().map_err(Error::other)?
        };
        let channel = QuinnSession::establish(connecting)
            .await
            .map_err(Error::other)?;
        let conn = channel.connection();
        require(conn.remote_address() == dest && (conn.side() == quinn::Side::Client) == dial)?;
        require(
            sessions
                .iter()
                .all(|s| s.connection().stable_id() != conn.stable_id()),
        )?;
        require(
            channel
                .handshake()
                .is_some_and(|(_, _, cert)| cert == other.cert),
        )?;
        sessions.push(quic::bind_side(channel, local, context, trust, unix).await);
    }
    trust.current(unix()).map_err(Error::other)?;
    require(sessions.iter().all(|s| {
        s.connection().close_reason().is_none() && s.connection().remote_address() == dest
    }))?;
    Ok(sessions)
}

async fn guarded<T: AsyncRead + Unpin, V>(
    io: &mut T,
    probe: Option<fn(&T) -> Result<()>>,
    work: impl Future<Output = Result<V>>,
) -> Result<V> {
    let Some(probe) = probe else {
        return work.await;
    };
    probe(io)?;
    let mut byte = [0];
    let result = tokio::select! {
        biased;
        read = io.read(&mut byte) => {
            read?;
            return Err(ErrorKind::InvalidData.into());
        }
        result = work => result?,
    };
    probe(io)?;
    Ok(result)
}

async fn endpoint(pipe: Pipe<impl AsyncRead + AsyncWrite + Unpin>) -> Result<usize> {
    checked_endpoint(pipe, None).await
}

async fn checked_endpoint<T: AsyncRead + AsyncWrite + Unpin>(
    mut pipe: Pipe<T>,
    probe: Option<fn(&T) -> Result<()>>,
) -> Result<usize> {
    let enrollment = enroll(&mut pipe).await?;
    let Enrollment {
        local,
        other,
        trust,
        ..
    } = &enrollment;
    trust.current(unix()).map_err(Error::other)?;
    let ep = local.endpoint(
        other,
        1280,
        |t| {
            t.max_concurrent_bidi_streams(1u32.into())
                .max_concurrent_uni_streams(0u32.into())
                .datagram_receive_buffer_size(None)
                .datagram_send_buffer_size(0);
        },
        |mut server, addr| {
            require(addr == address(0))?;
            server.migration(false).max_incoming(1);
            Endpoint::server(server, addr)
        },
    );
    let here = checked_port(ep.local_addr()?)?;
    pipe.send(Stage::Ready, &ready(other.id, here)).await?;
    let go = pipe.recv(Stage::Go).await?;
    let there = port(&go)?;
    require(there != here)?;
    let dest = address(there);
    let sessions = guarded(
        &mut pipe.io,
        probe,
        handshakes(pipe.run, pipe.side, dest, &ep, &enrollment),
    )
    .await?;
    pipe.send(Stage::Verified, &go).await?;
    pipe.io.shutdown().await?;
    require(pipe.recv(Stage::Release).await?.is_empty())?;
    pipe.eof().await?;
    trust.current(unix()).map_err(Error::other)?;
    ep.close(0u32.into(), b"retired");
    ep.wait_idle().await;
    Ok(sessions.len())
}

async fn bounded<T>(limit: Duration, work: impl Future<Output = Result<T>>) -> Result<T> {
    let deadline = Instant::now() + limit;
    let result = timeout_at(deadline, work)
        .await
        .map_err(|_| ErrorKind::TimedOut)??;
    if Instant::now() >= deadline {
        return Err(ErrorKind::TimedOut.into());
    }
    Ok(result)
}

#[test]
fn independent_auth() {
    let verified = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(bounded(Duration::from_secs(10), async {
            let mut run = Run([0; 32]);
            #[expect(deprecated, reason = "the workspace pins rustls to ring")]
            rustls::crypto::ring::default_provider()
                .secure_random
                .fill(&mut run.0)
                .unwrap();
            let [a, left] = Pipe::pair(run, 0);
            let [b, right] = Pipe::pair(run, 1);
            let (_, first, second) =
                tokio::try_join!(coordinate(a, b), endpoint(left), endpoint(right))?;
            require(first == 2 && second == 2)?;
            Ok(first + second)
        }))
        .unwrap();
    println!(
        "{TAG} scope=same_process_loopback endpoints=2 dial=A,B c1_verified={verified} auth_only=true"
    );
}

// Offline tests have no Tokio I/O driver, and never call endpoint().
fn offline(work: impl Future<Output = Result<()>>) {
    tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap()
        .block_on(bounded(Duration::from_secs(10), work))
        .unwrap();
}

#[test]
fn loopback_only() {
    assert_eq!(checked_port(address(7)).unwrap(), 7);
    for bad in ["127.0.0.1:0", "127.0.0.2:1", "0.0.0.0:1", "[::1]:1"] {
        assert!(checked_port(bad.parse().unwrap()).is_err());
    }
    assert!(port(&[0, 0]).is_err());
    assert!(port(&[0, 1, 0]).is_err());
}

#[test]
fn setup_script_preserves_business_roles() {
    // Exercise only the private control transcript with synthetic port echoes.
    async fn script(
        mut pipe: Pipe<impl AsyncRead + AsyncWrite + Unpin>,
        here: u16,
        there: u16,
    ) -> Result<[PeerId; 2]> {
        let identity = enroll(&mut pipe).await?;
        assert_eq!(identity.local.public().id, identity.ids[pipe.side]);
        assert_eq!(identity.other.id, identity.ids[1 - pipe.side]);
        pipe.send(Stage::Ready, &ready(identity.other.id, here))
            .await?;
        let go = pipe.recv(Stage::Go).await?;
        assert_eq!(port(&go)?, there);
        pipe.send(Stage::Verified, &go).await?;
        pipe.io.shutdown().await?;
        require(pipe.recv(Stage::Release).await?.is_empty())?;
        pipe.eof().await?;
        Ok(identity.ids)
    }
    offline(async {
        let run = Run([1; 32]);
        let [a, left] = Pipe::pair(run, 0);
        // Use a different I/O type for B and force short reads and writes in both directions.
        let (x, y) = duplex(1);
        let [b, right] = [x, y].map(|io| Pipe {
            run,
            side: 1,
            io: tokio::io::BufReader::with_capacity(1, io),
        });
        let (_, ids, other) =
            tokio::try_join!(coordinate(a, b), script(left, 7, 9), script(right, 9, 7))?;
        assert_eq!(ids, other);
        assert_ne!(ids[0], ids[1]);
        let [first, second] = [0, 1].map(|i| run.context(ids, i));
        assert_eq!([first.client, first.server], ids);
        assert_eq!([second.server, second.client], ids);
        assert_eq!(first.client_epoch, second.server_epoch);
        assert_eq!(first.server_epoch, second.client_epoch);
        assert_eq!(first.session_id, second.session_id);
        assert_ne!(first.generation, second.generation);
        assert_ne!(first.path_id, second.path_id);
        Ok(())
    });
}

#[test]
fn bad_frames_early_exit_and_stall_are_not_success() {
    offline(async {
        let pipe = || Pipe::pair(Run([2; 32]), 0);
        let [mut a, mut b] = pipe();
        assert!(a.send(Stage::Pin, &[0; MAX]).await.is_err());
        a.io.write_u16(u16::MAX).await?;
        assert!(b.recv(Stage::Pin).await.is_err());
        let [mut a, mut b] = pipe();
        a.io.write_u16(40).await?;
        a.io.shutdown().await?;
        assert_eq!(
            b.recv(Stage::Pin).await.unwrap_err().kind(),
            ErrorKind::UnexpectedEof
        );
        for problem in ["run", "side", "stage", "trailing"] {
            let [mut a, mut b] = pipe();
            if problem == "run" {
                a.run = Run([3; 32]);
            }
            if problem == "side" {
                a.side = 1;
            }
            a.send(Stage::Pin, &[1]).await?;
            if problem == "trailing" {
                assert!(b.eof().await.is_err());
            } else {
                let want = if problem == "stage" {
                    Stage::Grant
                } else {
                    Stage::Pin
                };
                assert!(b.recv(want).await.is_err());
            }
        }
        let [mut a, mut b] = pipe();
        a.send(Stage::Pin, &[0; 39]).await?;
        assert!(enroll(&mut b).await.is_err());
        for bad in [ready(PeerId([0; 32]), 7), vec![0, 7]] {
            let [a, mut left] = pipe();
            let [b, mut right] = Pipe::pair(Run([2; 32]), 1);
            let wrong_ack = async {
                let (_, y) = tokio::try_join!(enroll(&mut left), enroll(&mut right))?;
                left.send(Stage::Ready, &bad).await?;
                right.send(Stage::Ready, &ready(y.other.id, 9)).await
            };
            let (result, sent) = tokio::join!(coordinate(a, b), wrong_ack);
            sent?;
            assert_eq!(result.unwrap_err().kind(), ErrorKind::InvalidData);
        }
        let [a, _left] = pipe();
        let [b, _right] = Pipe::pair(Run([2; 32]), 1);
        let stalled = bounded(Duration::from_millis(20), coordinate(a, b)).await;
        assert_eq!(stalled.unwrap_err().kind(), ErrorKind::TimedOut);
        Ok(())
    });
}

#[test]
fn bad_certificates_and_grants_stop_at_enrollment() {
    offline(async {
        let run = Run([4; 32]);
        let authority = DeviceKey::generate().unwrap();
        let signer = authority.peer_id();
        let outsider = DeviceKey::generate().unwrap();
        let remote = Local::new();
        let peer_id = remote.public().id;
        let mut wrong = hello(remote.public());
        assert!(peer(&wrong, peer_id).is_err());
        wrong[0] ^= 1;
        assert!(peer(&wrong, signer).is_err());
        assert!(peer(&wrong[..33], signer).is_err());
        for case in [
            "network",
            "expired",
            "ttl",
            "version",
            "files",
            "extra",
            "missing",
            "substitution",
            "order",
            "issuer",
            "tamper",
            "junk",
            "length",
        ] {
            let [mut a, mut b] = Pipe::pair(run, 0);
            let expires = unix() + TTL;
            a.send(
                Stage::Pin,
                &[signer.0.as_slice(), &expires.to_be_bytes()].concat(),
            )
            .await?;
            let issue = async {
                let local = peer(&a.recv(Stage::Hello).await?, signer)?;
                let mut s = run.snapshot([local.id, peer_id], expires);
                match case {
                    "network" => s.network_id = vec![99; 16].into(),
                    "expired" => s.expires_at_unix_secs = unix(),
                    "ttl" => s.expires_at_unix_secs += 1,
                    "version" => s.version = 2,
                    "files" => s.members[1].allow_files = true,
                    "extra" => s.members.push(Member {
                        peer_id: outsider.peer_id().0.to_vec().into(),
                        virtual_ip: vec![10, 0, 0, 3].into(),
                        allow_files: false,
                    }),
                    "missing" => s.members.truncate(1),
                    "substitution" => s.members[1].peer_id = outsider.peer_id().0.to_vec().into(),
                    "order" => s.members.reverse(),
                    _ => {}
                }
                let key = if case == "issuer" {
                    &outsider
                } else {
                    &authority
                };
                let mut data = grant(
                    remote.public(),
                    &key.sign_snapshot(&s).unwrap().encode_to_vec(),
                );
                match case {
                    "tamper" => *data.last_mut().unwrap() ^= 1,
                    "junk" => data.extend([24, 1]),
                    "length" => data[0] = 255,
                    _ => {}
                }
                a.send(Stage::Grant, &data).await
            };
            let (issued, result) = tokio::join!(issue, enroll(&mut b));
            issued?;
            assert!(result.is_err(), "{case}");
        }
        Ok(())
    });
}

#[test]
fn guarded_handshake_rejects_early_control() {
    offline(async {
        for early_byte in [false, true] {
            let (mut control, mut writer) = duplex(1);
            if early_byte {
                writer.write_all(&[0]).await?;
            } else {
                writer.shutdown().await?;
            }
            let result = guarded(&mut control, Some(|_| Ok(())), async { Ok(()) }).await;
            assert_eq!(result.unwrap_err().kind(), ErrorKind::InvalidData);
        }
        let (mut control, mut writer) = duplex(1);
        let stopped = guarded(
            &mut control,
            Some(|_| Ok(())),
            std::future::pending::<Result<()>>(),
        );
        let (result, closed) = tokio::join!(stopped, async {
            tokio::task::yield_now().await;
            writer.shutdown().await
        });
        closed?;
        assert_eq!(result.unwrap_err().kind(), ErrorKind::InvalidData);
        let (mut control, _writer) = duplex(1);
        guarded(&mut control, Some(|_| Ok(())), async { Ok(()) }).await
    });
}

#[cfg(all(test, target_os = "linux"))]
mod linux {
    use super::*;
    use std::{
        env, fs,
        os::{
            linux::net::SocketAddrExt,
            unix::{
                fs::MetadataExt,
                net::{SocketAddr as Addr, UnixListener as Listener},
            },
        },
        panic::{AssertUnwindSafe, catch_unwind},
        process::{Child, Command, Stdio, id},
    };
    use tokio::net::{UnixListener, UnixStream};

    const GO: &str = "ARA_C5_LINUX_AUTH_GO";
    const LAB: &str = "C5_LINUX_PROCESS_AUTH_13";
    const ROLES: [&str; 2] = [
        "c5_lab::auth::linux::child_a",
        "c5_lab::auth::linux::child_b",
    ];

    fn argv(name: &'static str) -> [&'static str; 5] {
        [
            name,
            "--exact",
            "--ignored",
            "--nocapture",
            "--test-threads=1",
        ]
    }

    fn exact(name: &'static str, go: Option<&str>, args: impl Iterator<Item = String>) -> bool {
        go == Some(LAB) && args.eq(argv(name))
    }

    fn gate(name: &'static str) -> Result<()> {
        require(exact(
            name,
            env::var(GO).ok().as_deref(),
            env::args().skip(1),
        ))
    }

    fn rendezvous(parent: u32, side: usize) -> Result<Addr> {
        require(parent > 1 && side < 2)?;
        Addr::from_abstract_name(format!("ara.c5.13.{parent}.{side}").as_bytes())
    }

    fn listen(side: usize) -> Result<UnixListener> {
        let listener = Listener::bind_addr(&rendezvous(id(), side)?)?;
        listener.set_nonblocking(true)?;
        UnixListener::from_std(listener)
    }

    // Numeric kernel fields only. Refuse mixed real/effective/saved/fs credentials.
    fn field(status: &str, key: &str, width: usize) -> Result<u32> {
        let line = status
            .lines()
            .find_map(|s| s.strip_prefix(key))
            .ok_or(ErrorKind::InvalidData)?;
        let mut words = line.split_ascii_whitespace();
        let first = words.next().ok_or(ErrorKind::InvalidData)?;
        for _ in 1..width {
            require(words.next() == Some(first))?;
        }
        require(words.next().is_none())?;
        first.parse().map_err(Error::other)
    }

    fn direct_parent() -> Result<u32> {
        let status = fs::read_to_string("/proc/self/status")?;
        require(field(&status, "Pid:", 1)? == id())?;
        let parent = field(&status, "PPid:", 1)?;
        require(parent > 1 && parent != id())?;
        Ok(parent)
    }

    fn same_executable(pid: u32) -> Result<()> {
        let me = fs::metadata("/proc/self/exe")?;
        let peer = fs::metadata(format!("/proc/{pid}/exe"))?;
        require((me.dev(), me.ino()) == (peer.dev(), peer.ino()))
    }

    fn credentials(
        status: &str,
        expected: u32,
        pid: Option<i32>,
        uid: u32,
        gid: u32,
    ) -> Result<()> {
        require(
            expected > 1
                && pid.and_then(|p| u32::try_from(p).ok()) == Some(expected)
                && uid == field(status, "Uid:", 4)?
                && gid == field(status, "Gid:", 4)?,
        )
    }

    fn peer_identity(io: &UnixStream, expected: u32) -> Result<()> {
        let cred = io.peer_cred()?;
        let status = fs::read_to_string("/proc/self/status")?;
        require(field(&status, "Pid:", 1)? == id())?;
        credentials(&status, expected, cred.pid(), cred.uid(), cred.gid())?;
        same_executable(expected)
    }

    async fn accept(listener: UnixListener, child: &mut Child) -> Result<UnixStream> {
        let (io, _) = listener.accept().await?;
        peer_identity(&io, child.id())?;
        require(child.try_wait()?.is_none())?;
        Ok(io)
    }

    // The async readiness cache can lag actual bytes or EOF at a handshake boundary.
    fn quiet(io: &UnixStream) -> Result<()> {
        let socket = socket2::SockRef::from(io);
        match std::io::Read::read(&mut &*socket, &mut [0]) {
            Err(e) if e.kind() == ErrorKind::WouldBlock => Ok(()),
            Err(e) => Err(e),
            Ok(_) => Err(ErrorKind::InvalidData.into()),
        }
    }

    fn limited(seconds: u64, work: impl Future<Output = Result<()>>) -> Result<()> {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        let result = catch_unwind(AssertUnwindSafe(|| {
            rt.block_on(bounded(Duration::from_secs(seconds), work))
        }));
        rt.shutdown_background();
        result.map_err(|_| Error::other("auth lab panic"))?
    }

    async fn reap(children: &mut [Child]) -> Result<bool> {
        loop {
            let mut done = true;
            let mut success = true;
            let mut failure = None;
            for child in children.iter_mut() {
                match child.try_wait() {
                    Ok(Some(status)) => success &= status.success(),
                    Ok(None) => done = false,
                    Err(e) => failure = Some(e),
                }
            }
            if done {
                return failure.map_or(Ok(success), Err);
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    #[test]
    #[ignore = "Linux process authentication over abstract Unix sockets and loopback UDP"]
    fn parent() -> Result<()> {
        let mut children = Vec::with_capacity(2);
        let result = limited(10, async {
            let (left, right) = (listen(0)?, listen(1)?);
            for name in ROLES {
                children.push(
                    Command::new("/proc/self/exe")
                        .args(argv(name))
                        .env_clear()
                        .env(GO, LAB)
                        .stdin(Stdio::null())
                        .stdout(Stdio::null())
                        .stderr(Stdio::null())
                        .spawn()?,
                );
            }
            let [a, b] = children.as_mut_slice() else {
                return Err(ErrorKind::InvalidData.into());
            };
            let (mut first, mut second) = tokio::try_join!(accept(left, a), accept(right, b))?;
            let mut run = Run([0; 32]);
            #[expect(deprecated, reason = "the workspace pins rustls to ring")]
            rustls::crypto::ring::default_provider()
                .secure_random
                .fill(&mut run.0)
                .map_err(|_| Error::other("randomness unavailable"))?;
            require(a.try_wait()?.is_none() && b.try_wait()?.is_none())?;
            // Both role-specific connections are authenticated before the public Run prefix.
            tokio::try_join!(first.write_all(&run.0), second.write_all(&run.0))?;
            coordinate(
                Pipe {
                    run,
                    side: 0,
                    io: first,
                },
                Pipe {
                    run,
                    side: 1,
                    io: second,
                },
            )
            .await?;
            require(reap(&mut children).await?)
        });
        if let Err(error) = result {
            // The failed future has closed its channels. Never signal a PID or block on wait.
            limited(1, async { reap(&mut children).await.map(|_| ()) })
                .map_err(|_| Error::other("cleanup unconfirmed: external guard required"))?;
            return Err(error);
        }
        println!(
            "{LAB} scope=linux_same_host_loopback children=2 dial=A,B c1_verified=4 auth_only=true"
        );
        Ok(())
    }

    fn child(side: usize) -> Result<()> {
        gate(ROLES[side])?;
        limited(8, async {
            let parent = direct_parent()?;
            same_executable(parent)?;
            let addr = rendezvous(parent, side)?.into();
            let mut io = UnixStream::connect_addr(&addr).await?;
            peer_identity(&io, parent)?;
            require(direct_parent()? == parent)?;
            let mut run = Run([0; 32]);
            io.read_exact(&mut run.0).await?;
            require(direct_parent()? == parent)?;
            let verified = checked_endpoint(Pipe { run, side, io }, Some(quiet)).await?;
            require(verified == 2 && direct_parent()? == parent)
        })
    }

    #[test]
    #[ignore = "owned Linux auth child A only"]
    fn child_a() -> Result<()> {
        child(0)
    }

    #[test]
    #[ignore = "owned Linux auth child B only"]
    fn child_b() -> Result<()> {
        child(1)
    }

    #[test]
    fn offline_identity_fields_and_roles() {
        let status = "Pid:\t77\nPPid:\t42\nUid:\t33 33 33 33\nGid:\t3 1 3 3\n";
        assert_eq!(field(status, "PPid:", 1).unwrap(), 42);
        assert_eq!(field(status, "Uid:", 4).unwrap(), 33);
        assert!(field(status, "Gid:", 4).is_err());
        assert!(field(status, "Tid:", 1).is_err());
        assert!(field(status, "Uid:", 1).is_err());
        let good = status.replace("3 1 3 3", "3 3 3 3");
        assert!(credentials(&good, 42, Some(42), 33, 3).is_ok());
        for (pid, uid, gid) in [
            (None, 33, 3),
            (Some(77), 33, 3),
            (Some(42), 32, 3),
            (Some(42), 33, 2),
        ] {
            assert!(credentials(&good, 42, pid, uid, gid).is_err());
        }
        for role in ROLES {
            let args = || argv(role).into_iter().map(String::from);
            assert!(exact(role, Some(LAB), args()));
            assert!(!exact(role, Some(TAG), args()));
            assert!(!exact(role, None, args()));
            assert!(!exact(role, Some(LAB), args().skip(1)));
            assert!(!exact(role, Some(LAB), args().chain(["--list".into()])));
        }
        assert!(!exact(
            ROLES[0],
            Some(LAB),
            argv(ROLES[1]).into_iter().map(String::from)
        ));
    }
}

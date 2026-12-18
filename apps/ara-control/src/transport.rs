//! Prearranged C1 control sessions. No discovery, first-contact trust or public listener.
//! For the fixture profile both ends know the peer certificate and BindContext out of band.
//! After mutual TLS the client sends one C1 frame, the server verifies before replying,
//! then the client verifies before HTTP/1.1. Neither pins nor snapshots come from the wire.

use std::{
    fmt, io,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::{Arc, RwLock},
    time::Duration,
};

use ara_identity::{AuthenticatedPeer, BindContext, DeviceKey, SessionBinding, SnapshotVerifier};
use ara_proto::{
    ErrorCode, Message, PeerId,
    control::{Control, ControlMessage, SessionBind, SignedSnapshot},
};
use axum::{
    extract::{ConnectInfo, Request, connect_info::Connected},
    middleware::{self, Next},
    response::Response,
    serve::{IncomingStream, Listener},
};
use rustls::{
    ClientConfig, RootCertStore, ServerConfig, client::Resumption, crypto::ring,
    pki_types::CertificateDer, server::WebPkiClientVerifier, version::TLS13,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::TcpStream,
    sync::{Semaphore, mpsc},
    time::timeout,
};
use tokio_rustls::{TlsAcceptor, TlsConnector, client, server};
use tokio_util::sync::CancellationToken;

use crate::{
    Clock, ControlError, ControlState, PgStore, build_router,
    floor::{Floor, Operation, SignedFloor},
    system_clock,
};

const PROFILE: &[u8] = b"ara-control-fixture/1";
const PREFACE_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Clone, Copy)]
pub struct ControlScope {
    pub authority: PeerId,
    pub network_id: [u8; 16],
    pub server: PeerId,
}

/// The caller must supply durable storage keyed by (authority, network_id), not by connection.
/// Highest must be a nonblocking, current read; zero only on explicit first provisioning.
/// Advance must atomically reject non-increasing versions and persist before returning success.
pub trait VersionJournal: Send + Sync {
    fn highest(&self, authority: PeerId, network_id: [u8; 16]) -> Result<u64, ErrorCode>;
    fn advance(
        &self,
        authority: PeerId,
        network_id: [u8; 16],
        version: u64,
    ) -> Result<(), ErrorCode>;
}

#[derive(Default)]
struct SnapshotState {
    installed: Option<(u64, SnapshotVerifier)>,
    pending: Option<(u64, SignedSnapshot)>,
}

enum Source {
    Journal(Arc<dyn VersionJournal>),
    Durable {
        store: Arc<dyn SignedFloor>,
        checks: Semaphore,
    },
}

/// Share one instance per control scope. The local latch covers an update before
/// its first I/O; other instances cannot observe it until durable Stage commits.
pub struct ControlTrust {
    scope: ControlScope,
    source: Source,
    state: RwLock<SnapshotState>,
    clock: Clock,
}

impl ControlTrust {
    /// As in C1, a restart needs a signed snapshot newer than the durable high-water mark.
    pub fn load(
        scope: ControlScope,
        journal: Arc<dyn VersionJournal>,
        initial: &SignedSnapshot,
    ) -> Result<Self, ErrorCode> {
        let trust = Self::new(scope, Source::Journal(journal))?;
        trust.install(initial)?;
        Ok(trust)
    }

    /// Explicitly opt into a trusted, writable PG store and an independently pinned
    /// scope. No provisioning. A committed version cannot be loaded again; only
    /// the exact signed pending update or a strictly newer snapshot can recover.
    /// A shared floor rejects stale instances; it does not distribute snapshots.
    /// Each authorization samples the row, not a lease spanning later API writes.
    /// Per trust instance, admit at most the pool's configured maximum concurrent
    /// authorization reads. Excess checks fail Busy without waiting for a slot.
    /// This is not rate limiting or a reservation for writes or other instances.
    pub async fn load_durable(
        scope: ControlScope,
        store: PgStore,
        initial: &SignedSnapshot,
    ) -> Result<Self, ErrorCode> {
        let limit = usize::try_from(store.pool().options().get_max_connections())
            .map_err(|_| ErrorCode::Busy)?;
        Self::from_floor(scope, Arc::new(store), initial, limit).await
    }

    async fn from_floor(
        scope: ControlScope,
        floor: Arc<dyn SignedFloor>,
        initial: &SignedSnapshot,
        limit: usize,
    ) -> Result<Self, ErrorCode> {
        if !(1..=Semaphore::MAX_PERMITS).contains(&limit) {
            return Err(ErrorCode::Busy);
        }
        let trust = Self::new(
            scope,
            Source::Durable {
                store: floor,
                checks: Semaphore::new(limit),
            },
        )?;
        trust.install_durable(initial).await?;
        Ok(trust)
    }

    fn new(scope: ControlScope, source: Source) -> Result<Self, ErrorCode> {
        crate::model::validate_peer_public_key(scope.server, scope.authority)
            .map_err(|e| e.code)?;
        Ok(Self {
            scope,
            source,
            state: RwLock::new(SnapshotState::default()),
            clock: system_clock(),
        })
    }

    fn now(&self) -> Result<u64, ErrorCode> {
        let now = (self.clock)();
        (now != 0).then_some(now).ok_or(ErrorCode::Expired)
    }

    fn installed_version(&self) -> Result<Option<u64>, ErrorCode> {
        Ok(self
            .state
            .read()
            .map_err(|_| ErrorCode::Busy)?
            .installed
            .as_ref()
            .map(|(version, _)| *version))
    }

    /// Synchronous journals only. Revoking even the last endpoint must advance the floor.
    pub fn install(&self, signed: &SignedSnapshot) -> Result<(), ErrorCode> {
        let Source::Journal(journal) = &self.source else {
            return Err(ErrorCode::Forbidden);
        };
        let ControlScope {
            authority,
            network_id,
            ..
        } = self.scope;
        let installed = self.installed_version()?;
        let floor = journal.highest(authority, network_id)?;
        if installed.is_some_and(|live| live > floor) {
            return Err(ErrorCode::Rollback);
        }
        let (version, verifier) = self.prepare(signed, floor)?;
        journal.advance(authority, network_id, version)?;
        if journal.highest(authority, network_id)? != version {
            return Err(ErrorCode::Rollback);
        }
        self.publish(version, verifier)
    }

    /// For load_durable only. Cancellation or a failed write/readback leaves the
    /// local latch closed. A lost commit reply still requires a newer snapshot.
    pub async fn install_durable(&self, signed: &SignedSnapshot) -> Result<(), ErrorCode> {
        let Source::Durable { store, .. } = &self.source else {
            return Err(ErrorCode::Forbidden);
        };
        let installed = self.installed_version()?.unwrap_or(0);
        // Local preflight only. Both durable writes reverify against the actual
        // committed floor under the row lock; a missing row is never zero.
        let (v, verifier) = self.prepare(signed, installed)?;
        let run = |op| store.apply(self.scope.authority, self.scope.network_id, op);
        match run(Operation::Inspect).await? {
            Floor::Committed(n) if installed <= n && n < v => {}
            Floor::Pending(n) if installed < n && n <= v => {}
            _ => return Err(ErrorCode::Rollback),
        }
        if run(Operation::Stage(signed)).await? != Floor::Pending(v)
            || run(Operation::Commit(signed)).await? != Floor::Committed(v)
            || run(Operation::Inspect).await? != Floor::Committed(v)
        {
            return Err(ErrorCode::Rollback);
        }
        self.publish(v, verifier)
    }

    fn prepare(
        &self,
        signed: &SignedSnapshot,
        floor: u64,
    ) -> Result<(u64, SnapshotVerifier), ErrorCode> {
        let mut verifier =
            SnapshotVerifier::new(self.scope.authority, self.scope.network_id, floor)?;
        let version = verifier.apply(signed, self.now()?)?.version;
        {
            let mut state = self.state.write().map_err(|_| ErrorCode::Busy)?;
            if state
                .installed
                .as_ref()
                .is_some_and(|(live, _)| *live >= version)
                || state.pending.as_ref().is_some_and(|(min, original)| {
                    version < *min || (version == *min && original != signed)
                })
            {
                return Err(ErrorCode::Rollback);
            }
            verifier.current(self.now()?)?;
            // Deny old membership before I/O. Only this exact retry or a newer update can recover.
            state.pending = Some((version, signed.clone()));
        }

        Ok((version, verifier))
    }

    fn publish(&self, version: u64, verifier: SnapshotVerifier) -> Result<(), ErrorCode> {
        let mut state = self.state.write().map_err(|_| ErrorCode::Busy)?;
        if state.pending.as_ref().map(|(v, _)| *v) != Some(version) {
            return Err(ErrorCode::Rollback);
        }
        verifier.current(self.now()?)?;
        state.installed = Some((version, verifier));
        state.pending = None;
        Ok(())
    }

    async fn check<T>(
        &self,
        ctx: &BindContext,
        verify: impl FnOnce(&SnapshotVerifier, u64) -> Result<T, ErrorCode>,
    ) -> Result<T, ErrorCode> {
        let ControlScope {
            authority,
            network_id,
            server,
        } = self.scope;
        if ctx.network_id != network_id
            || ctx.server != server
            || ctx.client == server
            || ctx.client == authority
        {
            return Err(ErrorCode::Forbidden);
        }
        match &self.source {
            Source::Journal(j) => {
                self.check_local(ctx, || j.highest(authority, network_id), verify)
            }
            Source::Durable { store, checks } => {
                if self
                    .state
                    .read()
                    .map_err(|_| ErrorCode::Busy)?
                    .pending
                    .is_some()
                {
                    return Err(ErrorCode::Rollback);
                }
                // Inspect serializes with Stage/Commit, not the later HTTP mutation.
                // Recheck local latch, installed version and expiry after the await.
                let inspected = {
                    let _permit = checks.try_acquire().map_err(|_| ErrorCode::Busy)?;
                    store
                        .apply(authority, network_id, Operation::Inspect)
                        .await?
                };
                let Floor::Committed(version) = inspected else {
                    return Err(ErrorCode::Rollback);
                };
                self.check_local(ctx, || Ok(version), verify)
            }
        }
    }

    fn check_local<T>(
        &self,
        ctx: &BindContext,
        highest: impl FnOnce() -> Result<u64, ErrorCode>,
        verify: impl FnOnce(&SnapshotVerifier, u64) -> Result<T, ErrorCode>,
    ) -> Result<T, ErrorCode> {
        let state = self.state.read().map_err(|_| ErrorCode::Busy)?;
        if state.pending.is_some() {
            return Err(ErrorCode::Rollback);
        }
        let (_, verifier) = state.installed.as_ref().ok_or(ErrorCode::Forbidden)?;
        let now = self.now()?;
        let current = verifier.current(now)?;
        if highest()? != current.version {
            return Err(ErrorCode::Rollback);
        }
        for id in [ctx.client, self.scope.server] {
            if !current.members.iter().any(|m| m.peer_id[..] == id.0) {
                return Err(ErrorCode::Forbidden);
            }
        }
        verify(verifier, now)
    }

    async fn authorize(&self, ctx: &BindContext) -> Result<(), ErrorCode> {
        self.check(ctx, |_, _| Ok(())).await
    }

    async fn confirm(
        &self,
        ctx: &BindContext,
        binding: SessionBinding,
        received: SessionBind,
    ) -> Result<AuthenticatedPeer, ErrorCode> {
        self.check(ctx, |trust, now| binding.verify(&received, trust, now))
            .await
    }
}

/// Supplied by an already trusted session coordinator, never decoded from the remote Bind.
#[derive(Clone)]
pub struct Agreement {
    pub context: BindContext,
    pub remote_cert: CertificateDer<'static>,
}

fn fixture_peer(tcp: &TcpStream, local: PeerId, expected: PeerId) -> Result<SocketAddr, ErrorCode> {
    let peer = tcp.peer_addr().map_err(|_| ErrorCode::Unauthenticated)?;
    let addr = tcp.local_addr().map_err(|_| ErrorCode::Unauthenticated)?;
    let loopback = IpAddr::V4(Ipv4Addr::LOCALHOST);
    if peer.ip() != loopback || addr.ip() != loopback || local != expected {
        return Err(ErrorCode::Forbidden);
    }
    Ok(peer)
}

fn check_tls(session: &rustls::CommonState, remote: &CertificateDer<'_>) -> Result<(), ErrorCode> {
    if session.alpn_protocol() != Some(PROFILE) {
        return Err(ErrorCode::UnsupportedVersion);
    }
    if session.peer_certificates().and_then(|chain| chain.first()) != Some(remote) {
        return Err(ErrorCode::Unauthenticated);
    }
    Ok(())
}

#[expect(
    deprecated,
    reason = "Ara pins ring (no post-quantum support) and excludes aws-lc-rs"
)]
fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(ring::default_provider())
}

fn pinned(cert: CertificateDer<'static>) -> Result<RootCertStore, ErrorCode> {
    let mut roots = RootCertStore::empty();
    roots.add(cert).map_err(|_| ErrorCode::Crypto)?;
    Ok(roots)
}

fn server_config(
    key: &DeviceKey,
    cert: CertificateDer<'static>,
) -> Result<ServerConfig, ErrorCode> {
    let provider = provider();
    let verifier =
        WebPkiClientVerifier::builder_with_provider(Arc::new(pinned(cert)?), provider.clone())
            .build()
            .map_err(|_| ErrorCode::Crypto)?;
    let (leaf, private) = key.tls_identity()?;
    let mut cfg = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&TLS13])
        .map_err(|_| ErrorCode::Crypto)?
        .with_client_cert_verifier(verifier)
        .with_single_cert(vec![leaf], private)
        .map_err(|_| ErrorCode::Crypto)?;
    cfg.alpn_protocols = vec![PROFILE.to_vec()];
    cfg.max_early_data_size = 0;
    cfg.send_tls13_tickets = 0;
    Ok(cfg)
}

fn client_config(
    key: &DeviceKey,
    cert: CertificateDer<'static>,
) -> Result<ClientConfig, ErrorCode> {
    let (leaf, private) = key.tls_identity()?;
    let mut cfg = ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&TLS13])
        .map_err(|_| ErrorCode::Crypto)?
        .with_root_certificates(pinned(cert)?)
        .with_client_auth_cert(vec![leaf], private)
        .map_err(|_| ErrorCode::Crypto)?;
    cfg.alpn_protocols = vec![PROFILE.to_vec()];
    cfg.enable_early_data = false;
    cfg.resumption = Resumption::disabled();
    Ok(cfg)
}

async fn send(io: &mut (impl AsyncWrite + Unpin), message: SessionBind) -> Result<(), ErrorCode> {
    let encoded = ControlMessage {
        body: Some(Control::SessionBind(message)),
    }
    .encode_to_vec();
    io.write_u32(encoded.len() as u32)
        .await
        .map_err(|_| ErrorCode::InvalidFrame)?;
    io.write_all(&encoded)
        .await
        .map_err(|_| ErrorCode::InvalidFrame)?;
    io.flush().await.map_err(|_| ErrorCode::InvalidFrame)
}

async fn receive(io: &mut (impl AsyncRead + Unpin)) -> Result<SessionBind, ErrorCode> {
    let len = io.read_u32().await.map_err(|_| ErrorCode::InvalidFrame)? as usize;
    if !(1..=ControlMessage::MAX_LEN).contains(&len) {
        return Err(ErrorCode::InvalidLength);
    }
    let mut frame = vec![0; len];
    io.read_exact(&mut frame)
        .await
        .map_err(|_| ErrorCode::InvalidFrame)?;
    match ControlMessage::decode_frame(frame.into())? {
        Control::SessionBind(message) => Ok(message),
        _ => Err(ErrorCode::InvalidFrame),
    }
}

/// Consume an already connected socket. No HTTP data may be submitted before success.
pub async fn connect(
    tcp: TcpStream,
    key: &DeviceKey,
    trust: &ControlTrust,
    expected: Agreement,
) -> Result<client::TlsStream<TcpStream>, ErrorCode> {
    timeout(PREFACE_TIMEOUT, async {
        let ctx = expected.context;
        trust.authorize(&ctx).await?;
        fixture_peer(&tcp, key.peer_id(), ctx.client)?;
        let connector =
            TlsConnector::from(Arc::new(client_config(key, expected.remote_cert.clone())?));
        let name = "peer.ara".try_into().map_err(|_| ErrorCode::Crypto)?;
        let mut tls = connector
            .connect(name, tcp)
            .await
            .map_err(|_| ErrorCode::Unauthenticated)?;
        let session = tls.get_ref().1;
        check_tls(session, &expected.remote_cert)?;
        let binding = key.bind(session, ctx)?;
        send(&mut tls, binding.message()).await?;
        trust
            .confirm(&ctx, binding, receive(&mut tls).await?)
            .await?;
        Ok(tls)
    })
    .await
    .map_err(|_| ErrorCode::Busy)?
}

pub struct BoundSocket {
    tls: server::TlsStream<TcpStream>,
    trust: Arc<ControlTrust>,
    peer: AuthenticatedPeer,
    address: SocketAddr,
}

/// The authenticated identity stays inseparable from its own TLS stream until Axum dispatch.
pub async fn accept(
    tcp: TcpStream,
    key: &DeviceKey,
    trust: Arc<ControlTrust>,
    expected: Agreement,
) -> Result<BoundSocket, ErrorCode> {
    timeout(PREFACE_TIMEOUT, async {
        let ctx = expected.context;
        trust.authorize(&ctx).await?;
        let address = fixture_peer(&tcp, key.peer_id(), ctx.server)?;
        let acceptor =
            TlsAcceptor::from(Arc::new(server_config(key, expected.remote_cert.clone())?));
        let mut tls = acceptor
            .accept(tcp)
            .await
            .map_err(|_| ErrorCode::Unauthenticated)?;
        let session = tls.get_ref().1;
        check_tls(session, &expected.remote_cert)?;
        let binding = key.bind(session, ctx)?;
        let reply = binding.message();
        let peer = trust
            .confirm(&ctx, binding, receive(&mut tls).await?)
            .await?;
        send(&mut tls, reply).await?;
        Ok(BoundSocket {
            tls,
            trust,
            peer,
            address,
        })
    })
    .await
    .map_err(|_| ErrorCode::Busy)?
}

pub type RegistrationCheck = Arc<dyn Fn(&AuthenticatedPeer) -> Result<(), ErrorCode> + Send + Sync>;

#[derive(Clone)]
pub(crate) struct Connection {
    pub(crate) address: SocketAddr,
    peer: Arc<AuthenticatedPeer>,
    trust: Arc<ControlTrust>,
    registration: Option<RegistrationCheck>,
}

impl Connection {
    pub(crate) fn peer_id(&self) -> PeerId {
        self.peer.peer_id()
    }

    pub(crate) fn has_durable_floor_in(&self, pg: &PgStore) -> bool {
        matches!(&self.trust.source, Source::Durable { store, .. } if store.backed_by(pg))
    }

    pub(crate) async fn current(&self) -> Result<PeerId, ErrorCode> {
        self.trust.authorize(self.peer.context()).await?;
        Ok(self.peer.peer_id())
    }

    pub(crate) async fn registration(&self, claimed: PeerId) -> Result<(), ErrorCode> {
        if self.current().await? != claimed {
            return Err(ErrorCode::Unauthenticated);
        }
        self.registration.as_ref().ok_or(ErrorCode::Forbidden)?(&self.peer)
    }
}

impl fmt::Debug for Connection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.address.fmt(f)
    }
}

struct Incoming {
    queue: mpsc::Receiver<BoundSocket>,
    trust: Arc<ControlTrust>,
    registration: Option<RegistrationCheck>,
    stop: CancellationToken,
}

impl Listener for Incoming {
    type Io = server::TlsStream<TcpStream>;
    type Addr = Connection;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        while let Some(bound) = self.queue.recv().await {
            if Arc::ptr_eq(&self.trust, &bound.trust) {
                return (
                    bound.tls,
                    Connection {
                        address: bound.address,
                        peer: Arc::new(bound.peer),
                        trust: bound.trust,
                        registration: self.registration.clone(),
                    },
                );
            }
        }
        self.stop.cancel();
        std::future::pending().await
    }

    fn local_addr(&self) -> io::Result<Self::Addr> {
        Err(io::ErrorKind::Unsupported.into())
    }
}

impl Connected<IncomingStream<'_, Incoming>> for Connection {
    fn connect_info(stream: IncomingStream<'_, Incoming>) -> Self {
        stream.remote_addr().clone()
    }
}

async fn require_live_connection(
    ConnectInfo(connection): ConnectInfo<Connection>,
    req: Request,
    next: Next,
) -> Result<Response, ControlError> {
    connection
        .current()
        .await
        .map_err(ControlError::from_proto)?;
    Ok(next.run(req).await)
}

/// Serve an IPv4 loopback listener for one independently prearranged peer.
/// This does not negotiate agreements, issue certificates, or enroll by default.
pub async fn serve_prearranged(
    listener: tokio::net::TcpListener,
    state: ControlState,
    key: Arc<DeviceKey>,
    trust: Arc<ControlTrust>,
    agreement: Agreement,
    registration: Option<RegistrationCheck>,
    stop: CancellationToken,
) -> io::Result<()> {
    const PENDING: usize = 8;
    if listener.local_addr()?.ip() != IpAddr::V4(Ipv4Addr::LOCALHOST)
        || key.peer_id() != agreement.context.server
    {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    let (tx, rx) = mpsc::channel(PENDING);
    let server = serve_bound(state, trust.clone(), rx, registration);
    let intake = async move {
        let mut handshakes = tokio::task::JoinSet::new();
        loop {
            tokio::select! {
                _ = stop.cancelled() => return Ok(()),
                result = listener.accept(), if handshakes.len() < PENDING => {
                    let (tcp, _) = result?;
                    let (key, trust, agreement) = (key.clone(), trust.clone(), agreement.clone());
                    handshakes.spawn(async move { accept(tcp, &key, trust, agreement).await });
                }
                Some(result) = handshakes.join_next(), if !handshakes.is_empty() => {
                    if let Ok(bound) = result.map_err(io::Error::other)? {
                        tokio::select! {
                            _ = stop.cancelled() => return Ok(()),
                            result = tx.send(bound) => {
                                if result.is_err() {
                                    return Ok(());
                                }
                            }
                        }
                    }
                }
            }
        }
    };
    tokio::try_join!(intake, server)?;
    Ok(())
}

/// Consume a bounded queue of authenticated sockets, never a listening port. Dropping the
/// last sender starts graceful shutdown. Absence of an enrollment policy denies registration.
pub async fn serve_bound(
    state: ControlState,
    trust: Arc<ControlTrust>,
    queue: mpsc::Receiver<BoundSocket>,
    registration: Option<RegistrationCheck>,
) -> io::Result<()> {
    if state.isolated_development() || state.authority_peer_id() != trust.scope.authority {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    let stop = CancellationToken::new();
    let incoming = Incoming {
        queue,
        trust,
        registration,
        stop: stop.clone(),
    };
    let app = build_router(state)
        .layer(middleware::from_fn(require_live_connection))
        // Apply even when the transport rejects the session before routing.
        .layer(middleware::from_fn(crate::api::session_no_store))
        .into_make_service_with_connect_info::<Connection>();
    axum::serve(incoming, app)
        .with_graceful_shutdown(stop.cancelled_owned())
        .await
}

#[cfg(test)]
#[path = "transport_tests.rs"]
mod tests;

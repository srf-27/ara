use ara_identity::{DeviceKey, TlsSession, peer_id_from_certificate};
use ara_proto::{ErrorCode, Message, PathId, PeerId, SessionId};
use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use rustls::{
    CertificateError, ClientConfig, DigitallySignedStruct, DistinguishedName, PeerIncompatible,
    ProtocolVersion, RootCertStore, ServerConfig, Side, SignatureScheme,
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    crypto::{WebPkiSupportedAlgorithms, verify_tls13_signature},
    pki_types::{CertificateDer, ServerName, UnixTime},
    server::{
        WebPkiClientVerifier,
        danger::{ClientCertVerified, ClientCertVerifier},
    },
    version::TLS13,
};
use std::{
    collections::HashSet,
    net::SocketAddr,
    sync::{Arc, RwLock},
};

/// Dynamic allowlist of authorized room peers evaluated during TLS 1.3 mTLS handshakes.
pub type PeerAllowlist = Arc<RwLock<HashSet<PeerId>>>;

const ROOM_SESSION_LABEL: &[u8] = b"EXPORTER-Ara-Room-SessionId-v1";

#[derive(Debug)]
struct PeerIdCertVerifier {
    local_peer_id: PeerId,
    allowed: PeerAllowlist,
    algorithms: WebPkiSupportedAlgorithms,
}

impl PeerIdCertVerifier {
    fn verify_leaf(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
    ) -> Result<(), rustls::Error> {
        if !intermediates.is_empty() {
            return Err(rustls::Error::InvalidCertificate(
                CertificateError::UnknownIssuer,
            ));
        }
        let peer_id = peer_id_from_certificate(end_entity)
            .map_err(|_| rustls::Error::InvalidCertificate(CertificateError::BadEncoding))?;
        if peer_id == self.local_peer_id {
            return Err(rustls::Error::InvalidCertificate(
                CertificateError::ApplicationVerificationFailure,
            ));
        }
        let allowed = self.allowed.read().unwrap_or_else(|e| e.into_inner());
        if !allowed.contains(&peer_id) {
            return Err(rustls::Error::InvalidCertificate(
                CertificateError::UnknownIssuer,
            ));
        }
        Ok(())
    }

    fn check_tls13_scheme(scheme: SignatureScheme) -> Result<(), rustls::Error> {
        if scheme != SignatureScheme::ED25519 {
            return Err(rustls::Error::PeerIncompatible(
                PeerIncompatible::NoSignatureSchemesInCommon,
            ));
        }
        Ok(())
    }

    fn verify_ed25519_tls13(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Self::check_tls13_scheme(dss.scheme)?;
        verify_tls13_signature(message, cert, dss, &self.algorithms)
    }
}

impl ServerCertVerifier for PeerIdCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        if !matches!(server_name, ServerName::DnsName(n) if n.as_ref() == "peer.ara") {
            return Err(rustls::Error::InvalidCertificate(
                CertificateError::NotValidForName,
            ));
        }
        self.verify_leaf(end_entity, intermediates)?;
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::General("TLS 1.2 disabled".to_owned()))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.verify_ed25519_tls13(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ED25519]
    }
}

impl ClientCertVerifier for PeerIdCertVerifier {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn offer_client_auth(&self) -> bool {
        true
    }

    fn client_auth_mandatory(&self) -> bool {
        true
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> Result<ClientCertVerified, rustls::Error> {
        self.verify_leaf(end_entity, intermediates)?;
        Ok(ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::General("TLS 1.2 disabled".to_owned()))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.verify_ed25519_tls13(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ED25519]
    }
}

/// Build TLS 1.3 mTLS QUIC server and client configs keyed by a dynamic `PeerId` allowlist.
pub fn quinn_mesh_configs(
    key: &DeviceKey,
    allowed: PeerAllowlist,
    alpn: &[u8],
) -> Result<(quinn::ServerConfig, quinn::ClientConfig), ErrorCode> {
    let (cert, private_key) = key.tls_identity()?;
    #[expect(deprecated, reason = "workspace pins rustls to ring")]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let verifier = Arc::new(PeerIdCertVerifier {
        local_peer_id: key.peer_id(),
        allowed,
        algorithms: provider.signature_verification_algorithms,
    });
    let mut server_tls = ServerConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&TLS13])
        .map_err(|_| ErrorCode::Crypto)?
        .with_client_cert_verifier(verifier.clone())
        .with_single_cert(vec![cert.clone()], private_key.clone_key())
        .map_err(|_| ErrorCode::Crypto)?;
    use ara_proto::mux::{ALPN_FILE, ALPN_PEER_QB, ALPN_PEER_V2, ALPN_PEER_V3};
    let protocols = match alpn {
        ALPN_PEER_QB => vec![alpn.to_vec(), ALPN_PEER_V3.to_vec(), ALPN_PEER_V2.to_vec()],
        ALPN_PEER_V2 => vec![ALPN_PEER_V3.to_vec(), alpn.to_vec()],
        _ => vec![alpn.to_vec()],
    };
    server_tls.alpn_protocols = protocols.clone();
    if alpn == ALPN_PEER_QB {
        server_tls.alpn_protocols.push(ALPN_FILE.to_vec());
    }

    let mut client_tls = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&TLS13])
        .map_err(|_| ErrorCode::Crypto)?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_client_auth_cert(vec![cert], private_key)
        .map_err(|_| ErrorCode::Crypto)?;
    client_tls.alpn_protocols = protocols;

    let transport = ara_transport_config()?;

    let quic_server = QuicServerConfig::try_from(server_tls).map_err(|_| ErrorCode::Crypto)?;
    let mut server_cfg = quinn::ServerConfig::with_crypto(Arc::new(quic_server));
    server_cfg.transport_config(transport.clone());

    let quic_client = QuicClientConfig::try_from(client_tls).map_err(|_| ErrorCode::Crypto)?;
    let mut client_cfg = quinn::ClientConfig::new(Arc::new(quic_client));
    client_cfg.transport_config(transport);

    Ok((server_cfg, client_cfg))
}

pub const DATAGRAM_SEND_BUFFER_BYTES: usize = 2 * 1024 * 1024;

/// Shared high-throughput, low-bufferbloat QUIC transport configuration using `AraBbr`.
pub fn ara_transport_config() -> Result<Arc<quinn::TransportConfig>, ErrorCode> {
    let mut transport = quinn::TransportConfig::default();
    transport.congestion_controller_factory(Arc::new(crate::congestion::AraBbrConfig::default()));
    transport.keep_alive_interval(Some(Duration::from_secs(3)));
    transport.max_idle_timeout(Some(
        quinn::IdleTimeout::try_from(Duration::from_secs(12))
            .map_err(|_| ErrorCode::Unspecified)?,
    ));
    transport.initial_rtt(Duration::from_millis(40));
    transport.receive_window(quinn::VarInt::from_u32(16 * 1024 * 1024));
    // Cap per-stream RX window to 2 MiB so worst-case 50% alternating loss stays under quinn-proto MAX_CHUNKS=1024 (2 MiB / 2400 B = 873).
    transport.stream_receive_window(quinn::VarInt::from_u32(2 * 1024 * 1024));
    transport.send_window(8 * 1024 * 1024);
    transport.datagram_receive_buffer_size(Some(4 * 1024 * 1024));
    transport.datagram_send_buffer_size(DATAGRAM_SEND_BUFFER_BYTES);
    transport.max_concurrent_bidi_streams(128u32.into());
    transport.max_concurrent_uni_streams(0u32.into());
    let mut ack_cfg = quinn::AckFrequencyConfig::default();
    ack_cfg.ack_eliciting_threshold(quinn::VarInt::from_u32(4));
    ack_cfg.max_ack_delay(Some(Duration::from_millis(2)));
    transport.ack_frequency_config(Some(ack_cfg));
    // 1400 B + 28 B RelayHeader + 28 B IPv4/UDP = 1456 B (<= 1468 B cloud PMTU);
    // 1400 B + 28 B RelayHeader + 48 B IPv6/UDP = 1476 B (<= 1492 B PPPoE);
    // still leaves max_datagram_size() >= 1351 B for TUN_MTU (1350 B).
    transport.initial_mtu(1200);
    let mut mtu_cfg = quinn::MtuDiscoveryConfig::default();
    mtu_cfg.upper_bound(1400);
    transport.mtu_discovery_config(Some(mtu_cfg));
    Ok(Arc::new(transport))
}

/// Build a TLS 1.3 QUIC client config pinned to the peer's exact certificate and ALPN.
pub fn quinn_client_config(
    key: &DeviceKey,
    peer_cert_der: &[u8],
    alpn: &[u8],
) -> Result<quinn::ClientConfig, ErrorCode> {
    let (cert, private_key) = key.tls_identity()?;
    let mut roots = RootCertStore::empty();
    roots
        .add(CertificateDer::from(peer_cert_der.to_vec()))
        .map_err(|_| ErrorCode::Crypto)?;
    #[expect(deprecated, reason = "workspace pins rustls to ring")]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut tls = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&TLS13])
        .map_err(|_| ErrorCode::Crypto)?
        .with_root_certificates(roots)
        .with_client_auth_cert(vec![cert], private_key)
        .map_err(|_| ErrorCode::Crypto)?;
    tls.alpn_protocols = vec![alpn.to_vec()];
    let quic = QuicClientConfig::try_from(tls).map_err(|_| ErrorCode::Crypto)?;
    let mut client_cfg = quinn::ClientConfig::new(Arc::new(quic));
    client_cfg.transport_config(ara_transport_config()?);
    Ok(client_cfg)
}

/// Build a TLS 1.3 QUIC server config pinned to the client's exact certificate and ALPN.
pub fn quinn_server_config(
    key: &DeviceKey,
    client_cert_der: &[u8],
    alpn: &[u8],
) -> Result<quinn::ServerConfig, ErrorCode> {
    let (cert, private_key) = key.tls_identity()?;
    let mut roots = RootCertStore::empty();
    roots
        .add(CertificateDer::from(client_cert_der.to_vec()))
        .map_err(|_| ErrorCode::Crypto)?;
    #[expect(deprecated, reason = "workspace pins rustls to ring")]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let verifier = WebPkiClientVerifier::builder_with_provider(roots.into(), provider.clone())
        .build()
        .map_err(|_| ErrorCode::Crypto)?;
    let mut tls = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&TLS13])
        .map_err(|_| ErrorCode::Crypto)?
        .with_client_cert_verifier(verifier)
        .with_single_cert(vec![cert], private_key)
        .map_err(|_| ErrorCode::Crypto)?;
    tls.alpn_protocols = vec![alpn.to_vec()];
    let quic = QuicServerConfig::try_from(tls).map_err(|_| ErrorCode::Crypto)?;
    let mut server_cfg = quinn::ServerConfig::with_crypto(Arc::new(quic));
    server_cfg.transport_config(ara_transport_config()?);
    Ok(server_cfg)
}

#[cfg(windows)]
struct HighResTimerGuard(bool);

#[cfg(windows)]
#[link(name = "winmm")]
unsafe extern "system" {
    fn timeBeginPeriod(period: u32) -> u32;
    fn timeEndPeriod(period: u32) -> u32;
}

#[cfg(windows)]
impl HighResTimerGuard {
    fn acquire() -> Self {
        // Request 1 ms Windows timer resolution so quinn-proto's 2 ms pacer meets burst intervals.
        // SAFETY: timeBeginPeriod takes a plain u32 duration and has no pointer/aliasing preconditions.
        let rc = unsafe { timeBeginPeriod(1) };
        Self(rc == 0)
    }
}

#[cfg(windows)]
impl Drop for HighResTimerGuard {
    fn drop(&mut self) {
        if self.0 {
            // SAFETY: pairs strictly with a successful timeBeginPeriod(1) call in acquire().
            unsafe {
                let _ = timeEndPeriod(1);
            }
        }
    }
}

/// Multi-path peer QUIC endpoint supporting non-loopback or custom UDP sockets and ALPN negotiation.
pub struct PeerQuinnEndpoint {
    inner: quinn::Endpoint,
    #[cfg(windows)]
    _high_res_timer: HighResTimerGuard,
}

impl PeerQuinnEndpoint {
    fn harden_server_config(config: &mut quinn::ServerConfig) {
        config
            .max_incoming(32)
            .incoming_buffer_size(64 * 1024)
            .incoming_buffer_size_total(2 * 1024 * 1024)
            .migration(false)
            .preferred_address_v4(None)
            .preferred_address_v6(None);
    }

    pub fn client(local: SocketAddr, config: quinn::ClientConfig) -> Result<Self, ErrorCode> {
        let mut inner = quinn::Endpoint::client(local).map_err(|_| ErrorCode::NotFound)?;
        inner.set_default_client_config(config);
        Ok(Self {
            inner,
            #[cfg(windows)]
            _high_res_timer: HighResTimerGuard::acquire(),
        })
    }

    pub fn server(local: SocketAddr, mut config: quinn::ServerConfig) -> Result<Self, ErrorCode> {
        Self::harden_server_config(&mut config);
        let inner = quinn::Endpoint::server(config, local).map_err(|_| ErrorCode::NotFound)?;
        Ok(Self {
            inner,
            #[cfg(windows)]
            _high_res_timer: HighResTimerGuard::acquire(),
        })
    }

    pub fn dual(
        local: SocketAddr,
        mut server: quinn::ServerConfig,
        client: quinn::ClientConfig,
    ) -> Result<Self, ErrorCode> {
        Self::harden_server_config(&mut server);
        let mut inner = quinn::Endpoint::server(server, local).map_err(|_| ErrorCode::NotFound)?;
        inner.set_default_client_config(client);
        Ok(Self {
            inner,
            #[cfg(windows)]
            _high_res_timer: HighResTimerGuard::acquire(),
        })
    }

    pub fn from_socket(
        socket: Arc<dyn quinn::AsyncUdpSocket>,
        mut server: Option<quinn::ServerConfig>,
        client: Option<quinn::ClientConfig>,
    ) -> Result<Self, ErrorCode> {
        if let Some(cfg) = server.as_mut() {
            Self::harden_server_config(cfg);
        }
        let runtime = quinn::default_runtime().ok_or(ErrorCode::NotFound)?;
        let mut inner = quinn::Endpoint::new_with_abstract_socket(
            quinn::EndpointConfig::default(),
            server,
            socket,
            runtime,
        )
        .map_err(|_| ErrorCode::NotFound)?;
        if let Some(cfg) = client {
            inner.set_default_client_config(cfg);
        }
        Ok(Self {
            inner,
            #[cfg(windows)]
            _high_res_timer: HighResTimerGuard::acquire(),
        })
    }

    pub fn local_addr(&self) -> Result<SocketAddr, ErrorCode> {
        self.inner.local_addr().map_err(|_| ErrorCode::NotFound)
    }

    pub async fn connect(
        &self,
        remote: SocketAddr,
        timeout: Duration,
    ) -> Result<QuinnSession, ErrorCode> {
        self.connect_with_config(remote, timeout, None).await
    }

    pub async fn connect_with_config(
        &self,
        remote: SocketAddr,
        timeout: Duration,
        config: Option<quinn::ClientConfig>,
    ) -> Result<QuinnSession, ErrorCode> {
        let connecting = match config {
            Some(cfg) => self.inner.connect_with(cfg, remote, "peer.ara"),
            None => self.inner.connect(remote, "peer.ara"),
        }
        .map_err(|_| ErrorCode::NotFound)?;
        tokio::time::timeout(
            timeout.min(Duration::from_secs(30)),
            QuinnSession::establish(connecting),
        )
        .await
        .map_err(|_| ErrorCode::Expired)?
        .map_err(|_| ErrorCode::NotFound)
    }

    pub async fn accept(&self, timeout: Duration) -> Result<QuinnSession, ErrorCode> {
        tokio::time::timeout(timeout.min(Duration::from_secs(30)), async {
            let incoming = self.inner.accept().await.ok_or(ErrorCode::NotFound)?;
            let connecting = incoming.accept().map_err(|_| ErrorCode::NotFound)?;
            QuinnSession::establish(connecting)
                .await
                .map_err(|_| ErrorCode::NotFound)
        })
        .await
        .map_err(|_| ErrorCode::Expired)?
    }

    pub fn close(&self, reason: ErrorCode) {
        self.inner.close((reason as u32).into(), b"endpoint closed");
    }

    pub async fn wait_idle(&self) {
        self.inner.wait_idle().await;
    }

    /// Wait for the next incoming QUIC handshake without blocking on TLS completion.
    /// Returns `None` only when the endpoint itself is closed.
    pub async fn accept_incoming(&self) -> Option<PendingQuinnIncoming> {
        self.inner.accept().await.map(PendingQuinnIncoming)
    }
}

/// Unaccepted incoming QUIC connection that can be refused under load or established in a task.
pub struct PendingQuinnIncoming(quinn::Incoming);

impl PendingQuinnIncoming {
    pub fn refuse(self) {
        self.0.refuse();
    }

    pub async fn establish(self, timeout: Duration) -> Result<QuinnSession, ErrorCode> {
        let connecting = self.0.accept().map_err(|_| ErrorCode::NotFound)?;
        tokio::time::timeout(
            timeout.min(Duration::from_secs(30)),
            QuinnSession::establish(connecting),
        )
        .await
        .map_err(|_| ErrorCode::Expired)?
        .map_err(|_| ErrorCode::NotFound)
    }
}

/// One explicit loopback socket. No public raw endpoint or rebind access.
pub struct LoopbackQuinnEndpoint {
    inner: quinn::Endpoint,
    local: SocketAddr,
    server: bool,
}

impl LoopbackQuinnEndpoint {
    pub fn client(local: SocketAddr, config: quinn::ClientConfig) -> Result<Self, ErrorCode> {
        require_loopback(local)?;
        let mut inner = quinn::Endpoint::client(local).map_err(|_| ErrorCode::NotFound)?;
        inner.set_default_client_config(config);
        Self::new(inner, false)
    }

    pub fn server(local: SocketAddr, mut config: quinn::ServerConfig) -> Result<Self, ErrorCode> {
        require_loopback(local)?;
        config
            .max_incoming(1)
            .incoming_buffer_size(64 * 1024)
            .incoming_buffer_size_total(64 * 1024)
            .migration(false)
            .preferred_address_v4(None)
            .preferred_address_v6(None);
        let inner = quinn::Endpoint::server(config, local).map_err(|_| ErrorCode::NotFound)?;
        Self::new(inner, true)
    }

    fn new(inner: quinn::Endpoint, server: bool) -> Result<Self, ErrorCode> {
        let local = inner.local_addr().map_err(|_| ErrorCode::NotFound)?;
        require_loopback(local)?;
        Ok(Self {
            inner,
            local,
            server,
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local
    }
}

struct LoopbackProof {
    endpoint: LoopbackQuinnEndpoint,
    remote: SocketAddr,
}

impl LoopbackProof {
    fn check(&self, connection: &quinn::Connection) -> bool {
        let local = self.endpoint.local;
        local.ip().is_loopback()
            && self.remote.ip().is_loopback()
            && self.endpoint.inner.local_addr().ok() == Some(local)
            && connection.remote_address() == self.remote
            && connection.local_ip().is_none_or(|ip| ip == local.ip())
    }
}

/// Only Connecting.await guarantees establishment. A raw Connection may still be in 0-RTT.
pub struct QuinnSession(quinn::Connection, Option<LoopbackProof>);

impl QuinnSession {
    pub async fn establish(connecting: quinn::Connecting) -> Result<Self, quinn::ConnectionError> {
        connecting.await.map(|connection| Self(connection, None))
    }

    /// Establish through this verified loopback socket, rather than trying to infer
    /// the client socket address from a connection after its handshake.
    pub async fn connect_loopback(
        endpoint: LoopbackQuinnEndpoint,
        remote: SocketAddr,
        timeout: Duration,
    ) -> Result<Self, ErrorCode> {
        require_loopback(remote)?;
        if endpoint.server {
            return Err(ErrorCode::Forbidden);
        }
        let connecting = endpoint
            .inner
            .connect(remote, "peer.ara")
            .map_err(|_| ErrorCode::NotFound)?;
        tokio::time::timeout(
            timeout.min(Duration::from_secs(30)),
            establish_loopback(endpoint, remote, connecting),
        )
        .await
        .map_err(|_| ErrorCode::Expired)?
    }

    pub async fn accept_loopback(
        endpoint: LoopbackQuinnEndpoint,
        timeout: Duration,
    ) -> Result<Self, ErrorCode> {
        if !endpoint.server {
            return Err(ErrorCode::Forbidden);
        }
        tokio::time::timeout(timeout.min(Duration::from_secs(30)), async move {
            let incoming = endpoint.inner.accept().await.ok_or(ErrorCode::NotFound)?;
            let remote = incoming.remote_address();
            if !remote.ip().is_loopback() {
                incoming.refuse();
                return Err(ErrorCode::Forbidden);
            }
            let connecting = incoming.accept().map_err(|_| ErrorCode::NotFound)?;
            // This socket will never accept a second session.
            endpoint.inner.set_server_config(None);
            establish_loopback(endpoint, remote, connecting).await
        })
        .await
        .map_err(|_| ErrorCode::Expired)?
    }

    pub fn connection(&self) -> &quinn::Connection {
        &self.0
    }
}

fn require_loopback(addr: SocketAddr) -> Result<(), ErrorCode> {
    addr.ip()
        .is_loopback()
        .then_some(())
        .ok_or(ErrorCode::Forbidden)
}

async fn establish_loopback(
    endpoint: LoopbackQuinnEndpoint,
    remote: SocketAddr,
    connecting: quinn::Connecting,
) -> Result<QuinnSession, ErrorCode> {
    let connection = connecting.await.map_err(|_| ErrorCode::NotFound)?;
    let proof = LoopbackProof { endpoint, remote };
    if !proof.check(&connection) {
        connection.close(0u32.into(), b"local endpoint changed");
        return Err(ErrorCode::Forbidden);
    }
    Ok(QuinnSession(connection, Some(proof)))
}

impl TlsSession for QuinnSession {
    fn handshake(&self) -> Option<(Side, ProtocolVersion, CertificateDer<'_>)> {
        let side = match self.0.side() {
            quinn::Side::Client => Side::Client,
            quinn::Side::Server => Side::Server,
        };
        let chain = self
            .0
            .peer_identity()?
            .downcast::<Vec<CertificateDer<'static>>>()
            .ok()?;
        Some((side, ProtocolVersion::TLSv1_3, chain.into_iter().next()?))
    }

    fn export_binding(&self, label: &[u8], context: &[u8]) -> Result<[u8; 32], ErrorCode> {
        let mut out = [0; 32];
        self.0
            .export_keying_material(&mut out, label, context)
            .map_err(|_| ErrorCode::Crypto)?;
        Ok(out)
    }
}

use ara_identity::{AuthenticatedPeer, BindContext, SnapshotVerifier};
use ara_proto::control::{Control, ControlMessage};
use bytes::Bytes;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt, join};

use crate::{ReliableStream, TransportStatsSnapshot};

/// Direct QUIC I/O is exposed only after a verified SESSION_BIND on this connection.
pub struct BoundQuinnSession {
    connection: quinn::Connection,
    peer: AuthenticatedPeer,
    loopback: Option<LoopbackProof>,
}

impl QuinnSession {
    /// Extract and validate the authenticated peer's Ed25519 `PeerId` from the leaf certificate.
    pub fn peer_id(&self) -> Result<PeerId, ErrorCode> {
        let Some((_, ProtocolVersion::TLSv1_3, leaf)) = self.handshake() else {
            return Err(ErrorCode::Unauthenticated);
        };
        peer_id_from_certificate(&leaf)
    }

    /// Derive a fresh per-handshake `BindContext` identical on both dialer and acceptor.
    pub fn room_bind_context(
        &self,
        local_peer_id: PeerId,
        network_id: [u8; 16],
    ) -> Result<BindContext, ErrorCode> {
        let Some((side, ProtocolVersion::TLSv1_3, leaf)) = self.handshake() else {
            return Err(ErrorCode::Unauthenticated);
        };
        let remote = peer_id_from_certificate(&leaf)?;
        if remote == local_peer_id {
            return Err(ErrorCode::Unauthenticated);
        }
        let (client, server) = match side {
            Side::Client => (local_peer_id, remote),
            Side::Server => (remote, local_peer_id),
        };
        let exported = self.export_binding(ROOM_SESSION_LABEL, &network_id)?;
        let session_id = SessionId(exported[0..16].try_into().map_err(|_| ErrorCode::Crypto)?);
        let raw_path_id =
            u64::from_be_bytes(exported[16..24].try_into().map_err(|_| ErrorCode::Crypto)?);
        Ok(BindContext {
            network_id,
            session_id,
            path_id: PathId(raw_path_id | 1),
            generation: 1,
            client,
            client_epoch: 1,
            server,
            server_epoch: 1,
        })
    }

    async fn exchange_session_bind(
        &self,
        key: &DeviceKey,
        context: BindContext,
        timeout: Duration,
    ) -> Result<
        (
            ara_identity::SessionBinding,
            ara_proto::control::SessionBind,
            u64,
        ),
        ErrorCode,
    > {
        let connection = self.0.clone();
        tokio::time::timeout(timeout, async {
            let binding = key.bind(self, context)?;
            let (mut send, mut recv) = match connection.side() {
                quinn::Side::Client => connection.open_bi().await,
                quinn::Side::Server => connection.accept_bi().await,
            }
            .map_err(|_| ErrorCode::NotFound)?;
            let outgoing = ControlMessage {
                body: Some(Control::SessionBind(binding.message())),
            }
            .encode_to_vec();
            // Reading concurrently returns stream credit while both peers send their binding.
            let write = async {
                send.write_u32(outgoing.len() as u32)
                    .await
                    .map_err(|_| ErrorCode::NotFound)?;
                send.write_all(&outgoing)
                    .await
                    .map_err(|_| ErrorCode::NotFound)?;
                send.finish().map_err(|_| ErrorCode::NotFound)?;
                Ok(())
            };
            let read = async {
                let len = recv
                    .read_u32()
                    .await
                    .map_err(|_| ErrorCode::InvalidLength)? as usize;
                if !(1..=ControlMessage::MAX_LEN).contains(&len) {
                    return Err(ErrorCode::InvalidLength);
                }
                // This stream is exclusively the bind exchange: EOF must follow the declared body.
                let frame = recv
                    .read_to_end(len)
                    .await
                    .map_err(|_| ErrorCode::InvalidLength)?;
                if frame.len() != len {
                    return Err(ErrorCode::InvalidLength);
                }
                Ok(frame)
            };
            let ((), frame) = tokio::try_join!(write, read)?;
            let Control::SessionBind(message) = ControlMessage::decode_frame(frame.into())? else {
                return Err(ErrorCode::InvalidFrame);
            };
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_err(|_| ErrorCode::Expired)?
                .as_secs();
            Ok((binding, message, now))
        })
        .await
        .unwrap_or(Err(ErrorCode::Expired))
    }

    pub async fn authorize(
        self,
        key: &DeviceKey,
        context: BindContext,
        trust: &SnapshotVerifier,
        timeout: Duration,
    ) -> Result<BoundQuinnSession, ErrorCode> {
        let result = self
            .exchange_session_bind(key, context, timeout)
            .await
            .and_then(|(binding, message, now)| binding.verify(&message, trust, now));

        match result {
            Ok(peer) => Ok(BoundQuinnSession {
                connection: self.0,
                peer,
                loopback: self.1,
            }),
            Err(err) => {
                self.0.close(0u32.into(), b"session bind rejected");
                Err(err)
            }
        }
    }

    /// Authorize using a shared `RwLock<SnapshotVerifier>` without holding any lock across `.await`.
    pub async fn authorize_with_lock(
        self,
        key: &DeviceKey,
        context: BindContext,
        trust: &RwLock<SnapshotVerifier>,
        timeout: Duration,
    ) -> Result<BoundQuinnSession, ErrorCode> {
        let result = self
            .exchange_session_bind(key, context, timeout)
            .await
            .and_then(|(binding, message, now)| {
                let guard = trust.read().unwrap_or_else(|e| e.into_inner());
                binding.verify(&message, &guard, now)
            });

        match result {
            Ok(peer) => Ok(BoundQuinnSession {
                connection: self.0,
                peer,
                loopback: self.1,
            }),
            Err(err) => {
                self.0.close(0u32.into(), b"session bind rejected");
                Err(err)
            }
        }
    }
}

impl BoundQuinnSession {
    /// Resolve when this transport closes, even if no application stream is active.
    pub async fn closed(&self) -> quinn::ConnectionError {
        self.connection.closed().await
    }

    /// Return the connection close reason immediately, if the transport is closed.
    pub fn close_reason(&self) -> Option<quinn::ConnectionError> {
        self.connection.close_reason()
    }

    /// A live scope proof from the exact loopback endpoint that established this connection.
    pub fn is_loopback(&self) -> bool {
        self.loopback
            .as_ref()
            .is_some_and(|proof| proof.check(&self.connection))
    }

    pub fn is_closed(&self) -> bool {
        self.connection.close_reason().is_some()
    }

    pub fn close(&self, reason: ErrorCode) {
        self.connection
            .close((reason as u32).into(), b"session closed");
    }

    pub fn peer(&self) -> &AuthenticatedPeer {
        &self.peer
    }

    pub fn max_datagram_size(&self) -> Option<usize> {
        self.connection.max_datagram_size()
    }

    pub fn datagram_send_buffer_space(&self) -> usize {
        self.connection.datagram_send_buffer_space()
    }

    pub fn alpn(&self) -> Option<Vec<u8>> {
        self.connection
            .handshake_data()?
            .downcast::<quinn::crypto::rustls::HandshakeData>()
            .ok()
            .and_then(|data| data.protocol)
    }

    pub fn require_alpn(&self, expected: &[u8]) -> Result<(), ErrorCode> {
        if self.alpn().as_deref() == Some(expected) {
            Ok(())
        } else {
            Err(ErrorCode::UnsupportedVersion)
        }
    }

    pub fn is_peer_v3(&self) -> bool {
        matches!(
            self.alpn().as_deref(),
            Some(ara_proto::mux::ALPN_PEER_QB | ara_proto::mux::ALPN_PEER_V3)
        )
    }

    pub fn require_file_alpn(&self) -> Result<(), ErrorCode> {
        if self.alpn().as_deref() == Some(ara_proto::mux::ALPN_FILE) {
            Ok(())
        } else {
            self.require_peer_alpn()
        }
    }

    pub fn require_peer_alpn(&self) -> Result<(), ErrorCode> {
        match self.alpn().as_deref() {
            Some(
                ara_proto::mux::ALPN_PEER_QB
                | ara_proto::mux::ALPN_PEER_V3
                | ara_proto::mux::ALPN_PEER_V2,
            ) => Ok(()),
            _ => Err(ErrorCode::UnsupportedVersion),
        }
    }

    pub fn remote_address(&self) -> SocketAddr {
        self.connection.remote_address()
    }

    pub fn side(&self) -> quinn::Side {
        self.connection.side()
    }

    pub fn local_ip(&self) -> Option<std::net::IpAddr> {
        self.connection.local_ip()
    }

    pub fn rtt(&self) -> Duration {
        self.connection.rtt()
    }

    pub fn stats_snapshot(&self) -> TransportStatsSnapshot {
        let stats = self.connection.stats();
        TransportStatsSnapshot {
            rtt: stats.path.rtt,
            sent_packets: stats.path.sent_packets,
            udp_tx_datagrams: stats.udp_tx.datagrams,
            udp_tx_bytes: stats.udp_tx.bytes,
            udp_rx_datagrams: stats.udp_rx.datagrams,
            udp_rx_bytes: stats.udp_rx.bytes,
            lost_packets: stats.path.lost_packets,
            lost_bytes: stats.path.lost_bytes,
            cwnd: stats.path.cwnd,
        }
    }

    /// Queue a datagram once without evicting previously queued datagrams.
    pub fn try_send_datagram(&self, packet: Bytes) -> Result<(), ErrorCode> {
        let mut fut = std::pin::pin!(self.connection.send_datagram_wait(packet));
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        match std::future::Future::poll(fut.as_mut(), &mut cx) {
            std::task::Poll::Ready(Ok(())) => Ok(()),
            std::task::Poll::Pending => Err(ErrorCode::Busy),
            std::task::Poll::Ready(Err(err)) => Err(match err {
                quinn::SendDatagramError::TooLarge => ErrorCode::InvalidLength,
                quinn::SendDatagramError::ConnectionLost(_) => ErrorCode::NotFound,
                quinn::SendDatagramError::UnsupportedByPeer
                | quinn::SendDatagramError::Disabled => ErrorCode::Forbidden,
            }),
        }
    }

    /// Await buffer space without replacing an already-queued datagram.
    pub async fn send_datagram(&self, packet: Bytes) -> Result<(), quinn::SendDatagramError> {
        self.connection.send_datagram_wait(packet).await
    }

    /// Non-blocking poll for one already-queued datagram without suspending the task.
    pub fn try_read_datagram(&self) -> Result<Option<Bytes>, quinn::ConnectionError> {
        let mut fut = std::pin::pin!(self.connection.read_datagram());
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        match std::future::Future::poll(fut.as_mut(), &mut cx) {
            std::task::Poll::Ready(Ok(pkt)) => Ok(Some(pkt)),
            std::task::Poll::Ready(Err(err)) => Err(err),
            std::task::Poll::Pending => Ok(None),
        }
    }

    pub async fn read_datagram(&self) -> Result<Bytes, quinn::ConnectionError> {
        self.connection.read_datagram().await
    }

    pub async fn open_stream(&self) -> Result<ReliableStream, quinn::ConnectionError> {
        let (send, recv) = self.connection.open_bi().await?;
        Ok(join(Box::new(recv), Box::new(send)))
    }

    pub async fn open_stream_with_priority(
        &self,
        priority: i32,
    ) -> Result<ReliableStream, quinn::ConnectionError> {
        let (send, recv) = self.connection.open_bi().await?;
        let _ = send.set_priority(priority);
        Ok(join(Box::new(recv), Box::new(send)))
    }

    pub async fn accept_stream(&self) -> Result<ReliableStream, quinn::ConnectionError> {
        let (send, recv) = self.connection.accept_bi().await?;
        Ok(join(Box::new(recv), Box::new(send)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn peer_id_cert_verifier_rejects_bad_sni_self_intermediates_unlisted_and_bad_scheme() {
        let local = DeviceKey::generate().unwrap();
        let peer = DeviceKey::generate().unwrap();
        let extra = DeviceKey::generate().unwrap();
        let (local_cert, _) = local.tls_identity().unwrap();
        let (peer_cert, _) = peer.tls_identity().unwrap();
        let (extra_cert, _) = extra.tls_identity().unwrap();

        #[expect(deprecated, reason = "workspace pins rustls to ring")]
        let provider = rustls::crypto::ring::default_provider();
        let verifier = PeerIdCertVerifier {
            local_peer_id: local.peer_id(),
            allowed: Arc::new(RwLock::new(HashSet::from([peer.peer_id()]))),
            algorithms: provider.signature_verification_algorithms,
        };

        let wrong_sni = ServerName::try_from("wrong.ara").unwrap();
        let ok_sni = ServerName::try_from("peer.ara").unwrap();
        let now = UnixTime::now();
        assert!(matches!(
            verifier.verify_server_cert(&peer_cert, &[], &wrong_sni, &[], now),
            Err(rustls::Error::InvalidCertificate(
                CertificateError::NotValidForName
            ))
        ));
        assert!(matches!(
            verifier.verify_server_cert(&local_cert, &[], &ok_sni, &[], now),
            Err(rustls::Error::InvalidCertificate(
                CertificateError::ApplicationVerificationFailure
            ))
        ));
        assert!(matches!(
            verifier.verify_server_cert(
                &peer_cert,
                std::slice::from_ref(&extra_cert),
                &ok_sni,
                &[],
                now,
            ),
            Err(rustls::Error::InvalidCertificate(
                CertificateError::UnknownIssuer
            ))
        ));
        assert!(matches!(
            verifier.verify_server_cert(&extra_cert, &[], &ok_sni, &[], now),
            Err(rustls::Error::InvalidCertificate(
                CertificateError::UnknownIssuer
            ))
        ));
        assert!(matches!(
            verifier.verify_client_cert(&local_cert, &[], now),
            Err(rustls::Error::InvalidCertificate(
                CertificateError::ApplicationVerificationFailure
            ))
        ));
        assert!(matches!(
            verifier.verify_client_cert(&peer_cert, std::slice::from_ref(&extra_cert), now),
            Err(rustls::Error::InvalidCertificate(
                CertificateError::UnknownIssuer
            ))
        ));
        assert!(matches!(
            verifier.verify_client_cert(&extra_cert, &[], now),
            Err(rustls::Error::InvalidCertificate(
                CertificateError::UnknownIssuer
            ))
        ));
        assert_eq!(
            ServerCertVerifier::supported_verify_schemes(&verifier),
            vec![SignatureScheme::ED25519]
        );
        assert_eq!(
            ClientCertVerifier::supported_verify_schemes(&verifier),
            vec![SignatureScheme::ED25519]
        );
        assert!(matches!(
            PeerIdCertVerifier::check_tls13_scheme(SignatureScheme::ECDSA_NISTP256_SHA256),
            Err(rustls::Error::PeerIncompatible(
                PeerIncompatible::NoSignatureSchemesInCommon
            ))
        ));
        assert!(PeerIdCertVerifier::check_tls13_scheme(SignatureScheme::ED25519).is_ok());
    }

    #[tokio::test]
    async fn ara_transport_config_pmtud_fits_tun_mtu_and_caps_at_1400() {
        let a_key = DeviceKey::generate().unwrap();
        let b_key = DeviceKey::generate().unwrap();
        let allow_a: PeerAllowlist = Arc::new(RwLock::new(HashSet::from([b_key.peer_id()])));
        let allow_b: PeerAllowlist = Arc::new(RwLock::new(HashSet::from([a_key.peer_id()])));
        let (_srv_a, cli_a) =
            quinn_mesh_configs(&a_key, allow_a, ara_proto::mux::ALPN_PEER_V2).unwrap();
        let (srv_b, _cli_b) =
            quinn_mesh_configs(&b_key, allow_b, ara_proto::mux::ALPN_PEER_V2).unwrap();

        let ep_b = PeerQuinnEndpoint::server("127.0.0.1:0".parse().unwrap(), srv_b).unwrap();
        let ep_a = PeerQuinnEndpoint::client("127.0.0.1:0".parse().unwrap(), cli_a).unwrap();
        let b_addr = ep_b.local_addr().unwrap();

        let accept_task =
            tokio::spawn(async move { ep_b.accept(Duration::from_secs(5)).await.unwrap() });
        let sess_a = ep_a.connect(b_addr, Duration::from_secs(5)).await.unwrap();
        let sess_b = accept_task.await.unwrap();
        let conn_a = sess_a.connection();

        let target = 1351usize; // peer_tun::TUN_MTU (1350) + 1
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            if conn_a.max_datagram_size().is_some_and(|m| m >= target) {
                break;
            }
            if tokio::time::Instant::now() >= deadline {
                panic!(
                    "DPLPMTUD did not reach max_datagram_size >= {target}; got {:?} (mtu={})",
                    conn_a.max_datagram_size(),
                    conn_a.stats().path.current_mtu,
                );
            }
            let _ = conn_a.send_datagram(Bytes::from_static(b"probe"));
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert!(conn_a.stats().path.current_mtu <= 1400);
        conn_a.close(0u32.into(), b"done");
        sess_b.connection().close(0u32.into(), b"done");
    }
}

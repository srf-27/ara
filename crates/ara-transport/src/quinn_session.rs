use ara_identity::{DeviceKey, TlsSession};
use ara_proto::{ErrorCode, Message};
use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use rustls::{
    ClientConfig, ProtocolVersion, RootCertStore, ServerConfig, Side, pki_types::CertificateDer,
    server::WebPkiClientVerifier, version::TLS13,
};
use std::{net::SocketAddr, sync::Arc};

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
    Ok(quinn::ClientConfig::new(Arc::new(quic)))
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
    Ok(quinn::ServerConfig::with_crypto(Arc::new(quic)))
}

/// Multi-path peer QUIC endpoint supporting non-loopback or custom UDP sockets and ALPN negotiation.
pub struct PeerQuinnEndpoint {
    inner: quinn::Endpoint,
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
        Ok(Self { inner })
    }

    pub fn server(local: SocketAddr, mut config: quinn::ServerConfig) -> Result<Self, ErrorCode> {
        Self::harden_server_config(&mut config);
        let inner = quinn::Endpoint::server(config, local).map_err(|_| ErrorCode::NotFound)?;
        Ok(Self { inner })
    }

    pub fn dual(
        local: SocketAddr,
        mut server: quinn::ServerConfig,
        client: quinn::ClientConfig,
    ) -> Result<Self, ErrorCode> {
        Self::harden_server_config(&mut server);
        let mut inner = quinn::Endpoint::server(server, local).map_err(|_| ErrorCode::NotFound)?;
        inner.set_default_client_config(client);
        Ok(Self { inner })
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
        Ok(Self { inner })
    }

    pub fn local_addr(&self) -> Result<SocketAddr, ErrorCode> {
        self.inner.local_addr().map_err(|_| ErrorCode::NotFound)
    }

    pub async fn connect(
        &self,
        remote: SocketAddr,
        timeout: Duration,
    ) -> Result<QuinnSession, ErrorCode> {
        let connecting = self
            .inner
            .connect(remote, "peer.ara")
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
    pub async fn authorize(
        self,
        key: &DeviceKey,
        context: BindContext,
        trust: &SnapshotVerifier,
        timeout: Duration,
    ) -> Result<BoundQuinnSession, ErrorCode> {
        let connection = self.0.clone();
        let result = tokio::time::timeout(timeout, async {
            let binding = key.bind(&self, context)?;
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
            binding.verify(&message, trust, now)
        })
        .await
        .unwrap_or(Err(ErrorCode::Expired));

        match result {
            Ok(peer) => Ok(BoundQuinnSession {
                connection,
                peer,
                loopback: self.1,
            }),
            Err(err) => {
                connection.close(0u32.into(), b"session bind rejected");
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

    pub fn remote_address(&self) -> SocketAddr {
        self.connection.remote_address()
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
            udp_tx_datagrams: stats.udp_tx.datagrams,
            udp_tx_bytes: stats.udp_tx.bytes,
            udp_rx_datagrams: stats.udp_rx.datagrams,
            udp_rx_bytes: stats.udp_rx.bytes,
            lost_packets: stats.path.lost_packets,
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

    pub async fn read_datagram(&self) -> Result<Bytes, quinn::ConnectionError> {
        self.connection.read_datagram().await
    }

    pub async fn open_stream(&self) -> Result<ReliableStream, quinn::ConnectionError> {
        let (send, recv) = self.connection.open_bi().await?;
        Ok(join(Box::new(recv), Box::new(send)))
    }

    pub async fn accept_stream(&self) -> Result<ReliableStream, quinn::ConnectionError> {
        let (send, recv) = self.connection.accept_bi().await?;
        Ok(join(Box::new(recv), Box::new(send)))
    }
}

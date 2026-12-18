use ara_identity::TlsSession;
use ara_proto::{ErrorCode, Message};
use rustls::{ProtocolVersion, Side, pki_types::CertificateDer};
use std::net::SocketAddr;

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

use ara_identity::{AuthenticatedPeer, BindContext, DeviceKey, SnapshotVerifier};
use ara_proto::control::{Control, ControlMessage};
use bytes::Bytes;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt, join};

use crate::ReliableStream;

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

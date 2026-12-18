use ara_identity::TlsSession;
use ara_proto::{ErrorCode, Message};
use rustls::{ProtocolVersion, Side, pki_types::CertificateDer};

/// Only Connecting.await guarantees establishment. A raw Connection may still be in 0-RTT.
pub struct QuinnSession(quinn::Connection);

impl QuinnSession {
    pub async fn establish(connecting: quinn::Connecting) -> Result<Self, quinn::ConnectionError> {
        connecting.await.map(Self)
    }

    pub fn connection(&self) -> &quinn::Connection {
        &self.0
    }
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
            Ok(peer) => Ok(BoundQuinnSession { connection, peer }),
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

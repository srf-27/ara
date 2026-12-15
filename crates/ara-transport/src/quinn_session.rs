use ara_identity::TlsSession;
use ara_proto::ErrorCode;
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

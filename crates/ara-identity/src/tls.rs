use ara_proto::ErrorCode;
use rustls::{
    ClientConnection, CommonState, Connection, ProtocolVersion, ServerConnection, Side,
    pki_types::CertificateDer,
};

/// Trusted transport adapter. Both methods must use the same authenticated connection.
pub trait TlsSession {
    /// Local role, negotiated version and verified peer leaf. None until the handshake completes.
    fn handshake(&self) -> Option<(Side, ProtocolVersion, CertificateDer<'_>)>;

    /// Use the regular TLS exporter, never early keying material.
    fn export_binding(&self, label: &[u8], context: &[u8]) -> Result<[u8; 32], ErrorCode>;
}

fn handshake(
    state: &CommonState,
    side: Side,
) -> Option<(Side, ProtocolVersion, CertificateDer<'_>)> {
    if state.is_handshaking() {
        return None;
    }
    let leaf = state.peer_certificates()?.first()?;
    Some((
        side,
        state.protocol_version()?,
        CertificateDer::from(leaf.as_ref()),
    ))
}

impl TlsSession for ClientConnection {
    fn handshake(&self) -> Option<(Side, ProtocolVersion, CertificateDer<'_>)> {
        handshake(self, Side::Client)
    }

    fn export_binding(&self, label: &[u8], context: &[u8]) -> Result<[u8; 32], ErrorCode> {
        self.export_keying_material([0; 32], label, Some(context))
            .map_err(|_| ErrorCode::Crypto)
    }
}

impl TlsSession for ServerConnection {
    fn handshake(&self) -> Option<(Side, ProtocolVersion, CertificateDer<'_>)> {
        handshake(self, Side::Server)
    }

    fn export_binding(&self, label: &[u8], context: &[u8]) -> Result<[u8; 32], ErrorCode> {
        self.export_keying_material([0; 32], label, Some(context))
            .map_err(|_| ErrorCode::Crypto)
    }
}

impl TlsSession for Connection {
    fn handshake(&self) -> Option<(Side, ProtocolVersion, CertificateDer<'_>)> {
        match self {
            Self::Client(c) => c.handshake(),
            Self::Server(s) => s.handshake(),
        }
    }

    fn export_binding(&self, label: &[u8], context: &[u8]) -> Result<[u8; 32], ErrorCode> {
        self.export_keying_material([0; 32], label, Some(context))
            .map_err(|_| ErrorCode::Crypto)
    }
}

use ara_proto::{ErrorCode, PathId, PeerId, SessionId, VERSION, control::SessionBind};
use bytes::{Buf, BufMut, Bytes};
use ed25519_dalek::{VerifyingKey, pkcs8::DecodePublicKey};
use rustls::{ProtocolVersion, Side, server::ParsedCertificate};

use crate::{DeviceKey, SnapshotVerifier, TlsSession, hmac_sha256_128, verify_hmac_sha256_128};

const LABEL: &[u8] = b"EXPORTER-Ara-Session-Bind-v1";
const CLIENT: &[u8] = b"client";
const SERVER: &[u8] = b"server";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BindContext {
    pub network_id: [u8; 16],
    pub session_id: SessionId,
    pub path_id: PathId,
    pub generation: u64,
    pub client: PeerId,
    pub client_epoch: u64,
    pub server: PeerId,
    pub server_epoch: u64,
}

impl BindContext {
    pub fn encode(&self) -> [u8; SessionBind::CONTEXT_LEN] {
        let mut out = [0; SessionBind::CONTEXT_LEN];
        let mut buf = &mut out[..];
        buf.put_u8(VERSION);
        buf.put_slice(&self.network_id);
        buf.put_slice(&self.session_id.0);
        buf.put_u64(self.path_id.0);
        buf.put_u64(self.generation);
        buf.put_slice(&self.client.0);
        buf.put_u64(self.client_epoch);
        buf.put_slice(&self.server.0);
        buf.put_u64(self.server_epoch);
        out
    }

    /// Parsed fields are untrusted until matched against the local session and verified.
    pub fn decode(mut buf: &[u8]) -> Result<Self, ErrorCode> {
        fn array<const N: usize>(buf: &mut &[u8]) -> [u8; N] {
            let mut bytes = [0; N];
            buf.copy_to_slice(&mut bytes);
            bytes
        }
        if buf.len() != SessionBind::CONTEXT_LEN {
            return Err(ErrorCode::InvalidLength);
        }
        if buf.get_u8() != VERSION {
            return Err(ErrorCode::UnsupportedVersion);
        }
        Ok(Self {
            network_id: array(&mut buf),
            session_id: SessionId(array(&mut buf)),
            path_id: PathId(buf.get_u64()),
            generation: buf.get_u64(),
            client: PeerId(array(&mut buf)),
            client_epoch: buf.get_u64(),
            server: PeerId(array(&mut buf)),
            server_epoch: buf.get_u64(),
        })
    }
}

pub struct SessionBinding {
    context: BindContext,
    remote: PeerId,
    secret: [u8; 32],
    outbound: &'static [u8],
    inbound: &'static [u8],
}

impl DeviceKey {
    /// Use the completed mutual TLS connection and the locally expected session parameters.
    pub fn bind(
        &self,
        tls: &(impl TlsSession + ?Sized),
        context: BindContext,
    ) -> Result<SessionBinding, ErrorCode> {
        let Some((side, ProtocolVersion::TLSv1_3, leaf)) = tls.handshake() else {
            return Err(ErrorCode::Unauthenticated);
        };
        let (local, remote, outbound, inbound) = match side {
            Side::Client => (context.client, context.server, CLIENT, SERVER),
            Side::Server => (context.server, context.client, SERVER, CLIENT),
        };
        if local != self.peer_id() || remote == local {
            return Err(ErrorCode::Unauthenticated);
        }
        let cert = ParsedCertificate::try_from(&leaf).map_err(|_| ErrorCode::Unauthenticated)?;
        let key = VerifyingKey::from_public_key_der(cert.subject_public_key_info().as_ref())
            .map_err(|_| ErrorCode::Unauthenticated)?;
        if key.to_bytes() != remote.0 || key.is_weak() {
            return Err(ErrorCode::Unauthenticated);
        }
        let secret = tls.export_binding(LABEL, &context.encode())?;
        Ok(SessionBinding {
            context,
            remote,
            secret,
            outbound,
            inbound,
        })
    }
}

impl SessionBinding {
    pub fn message(&self) -> SessionBind {
        let confirmation = hmac_sha256_128(&self.secret, &[self.outbound]);
        SessionBind {
            context: Bytes::copy_from_slice(&self.context.encode()),
            confirmation: Bytes::copy_from_slice(&confirmation),
        }
    }

    pub fn verify(
        self,
        received: &SessionBind,
        trust: &SnapshotVerifier,
        now: u64,
    ) -> Result<AuthenticatedPeer, ErrorCode> {
        let context = self.context;
        if received.context.as_ref() != context.encode() {
            return Err(ErrorCode::Unauthenticated);
        }
        verify_hmac_sha256_128(&self.secret, &[self.inbound], &received.confirmation)?;
        let snapshot = trust.current(now)?;
        if snapshot.network_id.as_ref() != context.network_id
            || ![context.client, context.server]
                .iter()
                .all(|id| snapshot.members.iter().any(|m| m.peer_id.as_ref() == id.0))
        {
            return Err(ErrorCode::Forbidden);
        }
        Ok(AuthenticatedPeer {
            id: self.remote,
            context,
        })
    }
}

#[derive(Debug)]
pub struct AuthenticatedPeer {
    id: PeerId,
    context: BindContext,
}

impl AuthenticatedPeer {
    pub fn peer_id(&self) -> PeerId {
        self.id
    }

    pub fn context(&self) -> &BindContext {
        &self.context
    }
}

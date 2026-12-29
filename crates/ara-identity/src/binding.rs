use ara_proto::{ErrorCode, PathId, PeerId, SessionId, VERSION, control::SessionBind};
use bytes::{Buf, BufMut, Bytes};
use ed25519_dalek::{VerifyingKey, pkcs8::DecodePublicKey};
use rustls::{ProtocolVersion, Side, pki_types::CertificateDer, server::ParsedCertificate};
use std::sync::Arc;
use zeroize::Zeroize;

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

impl Drop for SessionBinding {
    fn drop(&mut self) {
        self.secret.zeroize();
    }
}

/// Extract and validate the Ed25519 device identity from a leaf certificate.
pub fn peer_id_from_certificate(leaf: &CertificateDer<'_>) -> Result<PeerId, ErrorCode> {
    let cert = ParsedCertificate::try_from(leaf).map_err(|_| ErrorCode::Unauthenticated)?;
    let key = VerifyingKey::from_public_key_der(cert.subject_public_key_info().as_ref())
        .map_err(|_| ErrorCode::Unauthenticated)?;
    if key.is_weak() {
        return Err(ErrorCode::Unauthenticated);
    }
    Ok(PeerId(key.to_bytes()))
}

/// Check the device identity in a leaf certificate. TLS still verifies proof of possession.
pub fn check_peer_certificate(
    leaf: &CertificateDer<'_>,
    expected: PeerId,
) -> Result<(), ErrorCode> {
    if peer_id_from_certificate(leaf)? != expected {
        return Err(ErrorCode::Unauthenticated);
    }
    Ok(())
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
        check_peer_certificate(&leaf, remote)?;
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
        let (_, snapshot_floor) = bound_members(trust, &context, now)?;
        Ok(AuthenticatedPeer {
            id: self.remote,
            context,
            authority: trust.authority_id(),
            snapshot_floor,
            source: trust.source().clone(),
        })
    }
}

fn bound_members<'a>(
    trust: &'a SnapshotVerifier,
    context: &BindContext,
    now: u64,
) -> Result<([&'a ara_proto::control::Member; 2], u64), ErrorCode> {
    let snapshot = trust.current(now)?;
    if snapshot.network_id.as_ref() != context.network_id {
        return Err(ErrorCode::Forbidden);
    }
    if !SnapshotVerifier::pair_allowed(snapshot, context.client, context.server) {
        return Err(ErrorCode::Forbidden);
    }
    let find = |peer: PeerId| {
        snapshot
            .members
            .iter()
            .find(|m| m.peer_id.as_ref() == peer.0)
            .ok_or(ErrorCode::Forbidden)
    };
    Ok((
        [find(context.client)?, find(context.server)?],
        snapshot.version,
    ))
}

impl SnapshotVerifier {
    fn live_members<'a>(
        &'a self,
        peer: &AuthenticatedPeer,
        now: u64,
    ) -> Result<[&'a ara_proto::control::Member; 2], ErrorCode> {
        if self.authority_id() != peer.authority {
            return Err(ErrorCode::Forbidden);
        }
        let (members, version) = bound_members(self, peer.context(), now)?;
        if version < peer.snapshot_floor {
            return Err(ErrorCode::Rollback);
        }
        // Equal signer, network, and version do not imply shared revocation state.
        if !Arc::ptr_eq(self.source(), &peer.source) {
            return Err(ErrorCode::Forbidden);
        }
        Ok(members)
    }

    /// Check file permission for the remote member using the live verifier used for C1.
    /// Moving that verifier is safe; another verifier requires rebinding the connection.
    pub fn authorize_file(&self, peer: &AuthenticatedPeer, now: u64) -> Result<(), ErrorCode> {
        let [client, server] = self.live_members(peer, now)?;
        let remote = if peer.peer_id() == peer.context().client {
            client
        } else {
            server
        };
        remote.allow_files.then_some(()).ok_or(ErrorCode::Forbidden)
    }

    /// Check that an explicitly approved address pair is still assigned to the bound peers.
    /// This does not confer route or directional ACL permission by itself.
    pub fn authorize_ipv4_pair(
        &self,
        peer: &AuthenticatedPeer,
        now: u64,
        local: std::net::Ipv4Addr,
        remote: std::net::Ipv4Addr,
    ) -> Result<(), ErrorCode> {
        let [client, server] = self.live_members(peer, now)?;
        let (here, there) = if peer.peer_id() == peer.context().client {
            (server, client)
        } else {
            (client, server)
        };
        if here.virtual_ip.as_ref() != local.octets()
            || there.virtual_ip.as_ref() != remote.octets()
        {
            return Err(ErrorCode::Forbidden);
        }
        Ok(())
    }

    /// Check the live snapshot's provenance, freshness and floor without scanning its members.
    /// A caller may skip revalidating an already approved pair only while this version is unchanged.
    pub fn bound_snapshot_version(
        &self,
        peer: &AuthenticatedPeer,
        now: u64,
    ) -> Result<u64, ErrorCode> {
        let snapshot = self.current(now)?;
        if self.authority_id() != peer.authority
            || !Arc::ptr_eq(self.source(), &peer.source)
            || snapshot.network_id.as_ref() != peer.context().network_id
        {
            return Err(ErrorCode::Forbidden);
        }
        if snapshot.version < peer.snapshot_floor {
            return Err(ErrorCode::Rollback);
        }
        if !SnapshotVerifier::pair_allowed(snapshot, peer.context().client, peer.context().server) {
            return Err(ErrorCode::Forbidden);
        }
        Ok(snapshot.version)
    }
}

#[derive(Debug)]
pub struct AuthenticatedPeer {
    id: PeerId,
    context: BindContext,
    authority: PeerId,
    snapshot_floor: u64,
    source: Arc<()>,
}

impl AuthenticatedPeer {
    pub fn peer_id(&self) -> PeerId {
        self.id
    }

    pub fn context(&self) -> &BindContext {
        &self.context
    }
}

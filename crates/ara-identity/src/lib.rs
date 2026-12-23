//! Ara device identity, certificate binding, and MAC invariants.

mod binding;
mod mac;
mod snapshot;
mod tls;

pub use binding::{
    AuthenticatedPeer, BindContext, SessionBinding, check_peer_certificate,
    peer_id_from_certificate,
};
pub use mac::{
    RelaySigner, ReplayWindow, blake3_keyed_128, hmac_sha256_128, sign_relay,
    verify_blake3_keyed_128, verify_hmac_sha256_128,
};
pub use snapshot::SnapshotVerifier;
pub use tls::TlsSession;

use ara_proto::{ErrorCode, PeerId};
use ed25519_dalek::{
    SigningKey, VerifyingKey,
    pkcs8::{DecodePrivateKey, EncodePrivateKey},
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

pub struct DeviceKey(SigningKey);

impl DeviceKey {
    pub fn generate() -> Result<Self, ErrorCode> {
        let pair =
            rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).map_err(|_| ErrorCode::Crypto)?;
        SigningKey::from_pkcs8_der(pair.serialized_der())
            .map(Self)
            .map_err(|_| ErrorCode::Crypto)
    }

    pub fn from_seed(seed: &[u8; 32]) -> Self {
        Self(SigningKey::from_bytes(seed))
    }

    pub fn peer_id(&self) -> PeerId {
        PeerId(self.0.verifying_key().to_bytes())
    }

    pub fn tls_identity(
        &self,
    ) -> Result<(CertificateDer<'static>, PrivateKeyDer<'static>), ErrorCode> {
        let der = self.0.to_pkcs8_der().map_err(|_| ErrorCode::Crypto)?;
        let key = PrivatePkcs8KeyDer::from(der.as_bytes().to_vec());
        let pair = rcgen::KeyPair::from_pkcs8_der_and_sign_algo(&key, &rcgen::PKCS_ED25519)
            .map_err(|_| ErrorCode::Crypto)?;
        let cert = rcgen::CertificateParams::new(vec!["peer.ara".to_owned()])
            .and_then(|params| params.self_signed(&pair))
            .map_err(|_| ErrorCode::Crypto)?;
        Ok((cert.der().clone(), key.into()))
    }
}

pub fn fill_secure_random(dest: &mut [u8]) -> Result<(), ErrorCode> {
    #[expect(deprecated, reason = "workspace pins rustls to ring")]
    rustls::crypto::ring::default_provider()
        .secure_random
        .fill(dest)
        .map_err(|_| ErrorCode::Crypto)
}

fn verifying_key(id: PeerId) -> Result<VerifyingKey, ErrorCode> {
    let key = VerifyingKey::from_bytes(&id.0).map_err(|_| ErrorCode::Unauthenticated)?;
    if key.is_weak() {
        return Err(ErrorCode::Unauthenticated);
    }
    Ok(key)
}

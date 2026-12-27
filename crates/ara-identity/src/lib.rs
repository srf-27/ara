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
    Signature, Signer, SigningKey, VerifyingKey,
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

    /// Sign `domain || msg` with this device's Ed25519 key.
    pub fn sign_domain_message(&self, domain: &[u8], msg: &[u8]) -> [u8; 64] {
        let mut buf = Vec::with_capacity(domain.len() + msg.len());
        buf.extend_from_slice(domain);
        buf.extend_from_slice(msg);
        self.0.sign(&buf).to_bytes()
    }

    pub fn tls_identity(
        &self,
    ) -> Result<(CertificateDer<'static>, PrivateKeyDer<'static>), ErrorCode> {
        self.tls_identity_for_sans(&["peer.ara".to_owned()])
    }

    /// Generate a self-signed TLS certificate carrying `sans` while keeping this key's `PeerId`.
    pub fn tls_identity_for_sans(
        &self,
        sans: &[String],
    ) -> Result<(CertificateDer<'static>, PrivateKeyDer<'static>), ErrorCode> {
        let mut names: Vec<String> = Vec::with_capacity(sans.len().max(1));
        for s in sans {
            let trimmed = s.trim();
            if !trimmed.is_empty() && !names.iter().any(|existing| existing == trimmed) {
                names.push(trimmed.to_owned());
            }
        }
        if names.is_empty() {
            names.push("peer.ara".to_owned());
        }
        let der = self.0.to_pkcs8_der().map_err(|_| ErrorCode::Crypto)?;
        let key = PrivatePkcs8KeyDer::from(der.as_bytes().to_vec());
        let pair = rcgen::KeyPair::from_pkcs8_der_and_sign_algo(&key, &rcgen::PKCS_ED25519)
            .map_err(|_| ErrorCode::Crypto)?;
        let cert = rcgen::CertificateParams::new(names)
            .and_then(|mut params| {
                // Prearranged TLS peers pin the exact DER across independent process starts.
                let now = std::time::SystemTime::now();
                let epoch = 90 * 86400;
                let elapsed = now
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_secs();
                let issued =
                    std::time::UNIX_EPOCH + std::time::Duration::from_secs(elapsed / epoch * epoch);
                params.not_before = (issued - std::time::Duration::from_secs(300)).into();
                params.not_after = (issued + std::time::Duration::from_secs(365 * 86400)).into();
                params.self_signed(&pair)
            })
            .map_err(|_| ErrorCode::Crypto)?;
        Ok((cert.der().clone(), key.into()))
    }
}

/// Read bounded PEM certificate chain and private key files without extra crates.
pub fn load_pem_cert_and_key(
    cert_path: &std::path::Path,
    key_path: &std::path::Path,
) -> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>), ErrorCode> {
    use std::io::Read;
    const MAX_PEM_BYTES: u64 = 64 * 1024;
    let read_bounded = |p: &std::path::Path| -> Result<String, ErrorCode> {
        let mut buf = String::new();
        std::fs::File::open(p)
            .and_then(|f| f.take(MAX_PEM_BYTES + 1).read_to_string(&mut buf))
            .map_err(|_| ErrorCode::NotFound)?;
        if buf.len() as u64 > MAX_PEM_BYTES {
            return Err(ErrorCode::InvalidLength);
        }
        Ok(buf)
    };
    let cert_pem = read_bounded(cert_path)?;
    let key_pem = read_bounded(key_path)?;
    let certs: Vec<CertificateDer<'static>> = parse_pem_blocks(&cert_pem, &["CERTIFICATE"])?
        .into_iter()
        .map(|(_, der)| CertificateDer::from(der))
        .collect();
    if certs.is_empty() {
        return Err(ErrorCode::InvalidFrame);
    }
    let keys = parse_pem_blocks(
        &key_pem,
        &["PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY"],
    )?;
    if keys.len() != 1 {
        return Err(ErrorCode::InvalidFrame);
    }
    let (label, der) = keys.into_iter().next().expect("checked len == 1");
    let key = match label.as_str() {
        "PRIVATE KEY" => PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(der)),
        "RSA PRIVATE KEY" => PrivateKeyDer::Pkcs1(der.into()),
        "EC PRIVATE KEY" => PrivateKeyDer::Sec1(der.into()),
        _ => return Err(ErrorCode::InvalidFrame),
    };
    Ok((certs, key))
}

fn parse_pem_blocks(pem: &str, allowed: &[&str]) -> Result<Vec<(String, Vec<u8>)>, ErrorCode> {
    let mut blocks = Vec::new();
    let mut current_label: Option<String> = None;
    let mut b64 = String::new();
    for raw_line in pem.lines() {
        let line = raw_line.trim();
        if let Some(rest) = line
            .strip_prefix("-----BEGIN ")
            .and_then(|s| s.strip_suffix("-----"))
        {
            if current_label.is_some() {
                return Err(ErrorCode::InvalidFrame);
            }
            if allowed.contains(&rest) {
                current_label = Some(rest.to_owned());
                b64.clear();
            }
        } else if let Some(rest) = line
            .strip_prefix("-----END ")
            .and_then(|s| s.strip_suffix("-----"))
        {
            if let Some(label) = current_label.take() {
                if label != rest {
                    return Err(ErrorCode::InvalidFrame);
                }
                blocks.push((label, decode_base64_std(&b64)?));
                b64.clear();
            }
        } else if current_label.is_some() && !line.is_empty() {
            b64.push_str(line);
        }
    }
    if current_label.is_some() {
        return Err(ErrorCode::InvalidFrame);
    }
    Ok(blocks)
}

fn decode_base64_std(input: &str) -> Result<Vec<u8>, ErrorCode> {
    let val = |b: u8| -> Result<u8, ErrorCode> {
        match b {
            b'A'..=b'Z' => Ok(b - b'A'),
            b'a'..=b'z' => Ok(b - b'a' + 26),
            b'0'..=b'9' => Ok(b - b'0' + 52),
            b'+' => Ok(62),
            b'/' => Ok(63),
            _ => Err(ErrorCode::InvalidFrame),
        }
    };
    let bytes = input.as_bytes();
    if bytes.is_empty() || !bytes.len().is_multiple_of(4) {
        return Err(ErrorCode::InvalidLength);
    }
    let mut out = Vec::with_capacity((bytes.len() / 4) * 3);
    for (idx, chunk) in bytes.chunks_exact(4).enumerate() {
        let is_last = idx + 1 == bytes.len() / 4;
        let a = u32::from(val(chunk[0])?);
        let b = u32::from(val(chunk[1])?);
        if chunk[2] == b'=' && chunk[3] == b'=' && is_last {
            out.push(((a << 2) | (b >> 4)) as u8);
        } else if chunk[3] == b'=' && is_last {
            let c = u32::from(val(chunk[2])?);
            out.push(((a << 2) | (b >> 4)) as u8);
            out.push((((b & 0x0f) << 4) | (c >> 2)) as u8);
        } else {
            let c = u32::from(val(chunk[2])?);
            let d = u32::from(val(chunk[3])?);
            out.push(((a << 2) | (b >> 4)) as u8);
            out.push((((b & 0x0f) << 4) | (c >> 2)) as u8);
            out.push((((c & 0x03) << 6) | d) as u8);
        }
    }
    Ok(out)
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

/// Strictly verify an Ed25519 signature over `domain || msg`, rejecting weak keys and malleability.
pub fn verify_peer_signature(
    peer: PeerId,
    domain: &[u8],
    msg: &[u8],
    sig_bytes: &[u8; 64],
) -> Result<(), ErrorCode> {
    let key = verifying_key(peer)?;
    let sig = Signature::from_bytes(sig_bytes);
    let mut buf = Vec::with_capacity(domain.len() + msg.len());
    buf.extend_from_slice(domain);
    buf.extend_from_slice(msg);
    key.verify_strict(&buf, &sig)
        .map_err(|_| ErrorCode::Unauthenticated)
}

//! Ed25519-signed release manifests, pinned public key resolution, and protocol checks.

use std::fmt;

use ara_proto::version::{Component, ProtocolRange, ProtocolSet, SemVer};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};

pub const MANIFEST_SCHEMA_VERSION: u32 = 1;
pub const SIGNING_DOMAIN: &[u8] = b"Ara-Release-Manifest-v1\0";
pub const GITHUB_REPO: &str = "srf-27/ara";
pub const GITHUB_DOWNLOAD_PREFIX: &str = "https://github.com/srf-27/ara/releases/download/";
pub const MAX_MANIFEST_BYTES: usize = 256 * 1024;
pub const MAX_BINARY_BYTES: u64 = 128 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpdateError {
    MissingPublicKey,
    InvalidKey(String),
    InvalidManifest(String),
    SignatureVerificationFailed(String),
    Http(String),
    ChecksumMismatch { expected: String, actual: String },
    SizeMismatch { expected: u64, actual: u64 },
    MissingAsset(String),
    SmokeCheckFailed(String),
    Io(String),
    InvalidTarget(String),
}

impl fmt::Display for UpdateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingPublicKey => f.write_str(
                "missing release signing public key (set ARA_UPDATE_PUBLIC_KEY_HEX or use an official release build)",
            ),
            Self::InvalidKey(msg) => write!(f, "invalid Ed25519 public/signing key: {msg}"),
            Self::InvalidManifest(msg) => write!(f, "invalid release manifest: {msg}"),
            Self::SignatureVerificationFailed(msg) => {
                write!(f, "release manifest signature verification failed: {msg}")
            }
            Self::Http(msg) => write!(f, "update HTTP error: {msg}"),
            Self::ChecksumMismatch { expected, actual } => {
                write!(f, "SHA-256 mismatch: expected {expected}, got {actual}")
            }
            Self::SizeMismatch { expected, actual } => {
                write!(f, "binary size mismatch: expected {expected}, got {actual}")
            }
            Self::MissingAsset(target) => {
                write!(f, "release manifest has no asset for target {target}")
            }
            Self::SmokeCheckFailed(msg) => write!(f, "candidate binary smoke check failed: {msg}"),
            Self::Io(msg) => write!(f, "update I/O error: {msg}"),
            Self::InvalidTarget(msg) => write!(f, "invalid install target: {msg}"),
        }
    }
}

impl std::error::Error for UpdateError {}

impl From<std::io::Error> for UpdateError {
    fn from(err: std::io::Error) -> Self {
        Self::Io(err.to_string())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManifestProtocols {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub control_api_min: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub control_api_max: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ipc_min: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ipc_max: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer_min: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer_max: Option<u32>,
}

fn parse_opt_range(
    name: &str,
    min: Option<u32>,
    max: Option<u32>,
) -> Result<Option<ProtocolRange>, UpdateError> {
    match (min, max) {
        (None, None) => Ok(None),
        (Some(lo), Some(hi)) => {
            let r = ProtocolRange::new(lo, hi);
            if r.is_valid() {
                Ok(Some(r))
            } else {
                Err(UpdateError::InvalidManifest(format!(
                    "invalid {name} range {lo}-{hi}"
                )))
            }
        }
        _ => Err(UpdateError::InvalidManifest(format!(
            "incomplete {name} range in manifest"
        ))),
    }
}

impl ManifestProtocols {
    pub fn from_protocol_set(set: ProtocolSet) -> Self {
        Self {
            control_api_min: set.control_api.map(|r| r.min),
            control_api_max: set.control_api.map(|r| r.max),
            ipc_min: set.ipc.map(|r| r.min),
            ipc_max: set.ipc.map(|r| r.max),
            peer_min: set.peer.map(|r| r.min),
            peer_max: set.peer.map(|r| r.max),
        }
    }

    pub fn to_protocol_set(&self) -> Result<ProtocolSet, UpdateError> {
        Ok(ProtocolSet {
            control_api: parse_opt_range(
                "control_api",
                self.control_api_min,
                self.control_api_max,
            )?,
            ipc: parse_opt_range("ipc", self.ipc_min, self.ipc_max)?,
            peer: parse_opt_range("peer", self.peer_min, self.peer_max)?,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseAsset {
    pub target: String,
    pub filename: String,
    pub url: String,
    pub sha256: String,
    pub size: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseManifest {
    pub schema_version: u32,
    pub component: String,
    pub version: String,
    pub tag: String,
    #[serde(default)]
    pub notes: String,
    pub protocols: ManifestProtocols,
    pub assets: Vec<ReleaseAsset>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedReleaseManifest {
    pub payload_json: String,
    pub public_key_hex: String,
    pub signature_hex: String,
}

pub fn manifest_url(component: Component) -> String {
    format!(
        "{GITHUB_DOWNLOAD_PREFIX}{}/manifest.json",
        component.channel_tag()
    )
}

pub fn asset_download_url(tag: &str, asset_name: &str) -> String {
    format!(
        "{GITHUB_DOWNLOAD_PREFIX}{}/{}",
        tag.replace('/', "%2F"),
        asset_name
    )
}

pub fn current_target_triple() -> &'static str {
    if cfg!(all(target_os = "linux", target_arch = "x86_64")) {
        "x86_64-unknown-linux-gnu"
    } else if cfg!(all(target_os = "linux", target_arch = "aarch64")) {
        "aarch64-unknown-linux-gnu"
    } else if cfg!(all(target_os = "windows", target_arch = "x86_64")) {
        "x86_64-pc-windows-msvc"
    } else if cfg!(all(target_os = "windows", target_arch = "aarch64")) {
        "aarch64-pc-windows-msvc"
    } else {
        "unknown"
    }
}

pub fn parse_hex_fixed<const N: usize>(raw: &str) -> Result<[u8; N], UpdateError> {
    let trimmed = raw.trim();
    if trimmed.len() != N * 2 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(UpdateError::InvalidKey(format!(
            "expected {} hex characters",
            N * 2
        )));
    }
    let decoded = hex::decode(trimmed).map_err(|e| UpdateError::InvalidKey(e.to_string()))?;
    decoded
        .try_into()
        .map_err(|_| UpdateError::InvalidKey("decoded byte length mismatch".to_owned()))
}

pub fn resolve_pinned_public_key(explicit_hex: Option<&str>) -> Result<[u8; 32], UpdateError> {
    let candidate = explicit_hex
        .filter(|s| !s.trim().is_empty())
        .map(str::to_owned)
        .or_else(|| {
            std::env::var("ARA_UPDATE_PUBLIC_KEY_HEX")
                .ok()
                .filter(|s| !s.trim().is_empty())
        })
        .or_else(|| {
            option_env!("ARA_UPDATE_PUBLIC_KEY_HEX")
                .filter(|s| !s.trim().is_empty())
                .map(str::to_owned)
        });
    let Some(hex_str) = candidate else {
        return Err(UpdateError::MissingPublicKey);
    };
    let bytes = parse_hex_fixed::<32>(&hex_str)?;
    let vk =
        VerifyingKey::from_bytes(&bytes).map_err(|e| UpdateError::InvalidKey(e.to_string()))?;
    if vk.is_weak() {
        return Err(UpdateError::InvalidKey(
            "weak Ed25519 public key rejected".to_owned(),
        ));
    }
    Ok(bytes)
}

fn is_allowed_asset_url(url: &str, allow_loopback_urls: bool) -> bool {
    if url.starts_with(GITHUB_DOWNLOAD_PREFIX) {
        return !url.contains("..") && !url.contains(['\r', '\n', ' ']);
    }
    if allow_loopback_urls
        && (url.starts_with("http://127.0.0.1:") || url.starts_with("http://[::1]:"))
    {
        return !url.contains(['\r', '\n', ' ']);
    }
    false
}

fn is_safe_filename(name: &str) -> bool {
    !name.is_empty()
        && name != "."
        && name != ".."
        && !name.contains(['/', '\\', ':', '\0', '\r', '\n'])
}

pub fn sign_manifest(
    manifest: &ReleaseManifest,
    seed: &[u8; 32],
) -> Result<SignedReleaseManifest, UpdateError> {
    let signing_key = SigningKey::from_bytes(seed);
    let public_key = signing_key.verifying_key();
    let payload_json =
        serde_json::to_string(manifest).map_err(|e| UpdateError::InvalidManifest(e.to_string()))?;
    if payload_json.len() > MAX_MANIFEST_BYTES {
        return Err(UpdateError::InvalidManifest(
            "manifest payload too large".to_owned(),
        ));
    }
    let mut message = Vec::with_capacity(SIGNING_DOMAIN.len() + payload_json.len());
    message.extend_from_slice(SIGNING_DOMAIN);
    message.extend_from_slice(payload_json.as_bytes());
    let signature: Signature = signing_key.sign(&message);
    Ok(SignedReleaseManifest {
        payload_json,
        public_key_hex: hex::encode(public_key.to_bytes()),
        signature_hex: hex::encode(signature.to_bytes()),
    })
}

pub fn verify_signed_manifest(
    raw: &[u8],
    expected_component: Component,
    pinned_pubkey: &[u8; 32],
    allow_loopback_urls: bool,
) -> Result<ReleaseManifest, UpdateError> {
    if raw.is_empty() || raw.len() > MAX_MANIFEST_BYTES {
        return Err(UpdateError::InvalidManifest(format!(
            "manifest size {} out of bounds (1..={MAX_MANIFEST_BYTES})",
            raw.len()
        )));
    }
    let signed: SignedReleaseManifest = serde_json::from_slice(raw)
        .map_err(|e| UpdateError::InvalidManifest(format!("malformed signed envelope: {e}")))?;

    let pubkey_bytes = parse_hex_fixed::<32>(&signed.public_key_hex)
        .map_err(|e| UpdateError::SignatureVerificationFailed(e.to_string()))?;
    if &pubkey_bytes != pinned_pubkey {
        return Err(UpdateError::SignatureVerificationFailed(
            "manifest signing key does not match pinned public key".to_owned(),
        ));
    }
    let verifying_key = VerifyingKey::from_bytes(pinned_pubkey)
        .map_err(|e| UpdateError::SignatureVerificationFailed(e.to_string()))?;
    if verifying_key.is_weak() {
        return Err(UpdateError::SignatureVerificationFailed(
            "weak Ed25519 public key rejected".to_owned(),
        ));
    }
    let sig_bytes = parse_hex_fixed::<64>(&signed.signature_hex)
        .map_err(|e| UpdateError::SignatureVerificationFailed(e.to_string()))?;
    let sig = Signature::from_bytes(&sig_bytes);

    let mut message = Vec::with_capacity(SIGNING_DOMAIN.len() + signed.payload_json.len());
    message.extend_from_slice(SIGNING_DOMAIN);
    message.extend_from_slice(signed.payload_json.as_bytes());
    verifying_key
        .verify_strict(&message, &sig)
        .map_err(|e| UpdateError::SignatureVerificationFailed(e.to_string()))?;

    let manifest: ReleaseManifest = serde_json::from_str(&signed.payload_json)
        .map_err(|e| UpdateError::InvalidManifest(format!("malformed payload JSON: {e}")))?;
    if manifest.schema_version != MANIFEST_SCHEMA_VERSION {
        return Err(UpdateError::InvalidManifest(format!(
            "unsupported schema_version {}",
            manifest.schema_version
        )));
    }
    if manifest.component != expected_component.as_str() {
        return Err(UpdateError::InvalidManifest(format!(
            "component mismatch: expected {}, got {}",
            expected_component, manifest.component
        )));
    }
    let parsed_ver = SemVer::parse(&manifest.version)
        .map_err(|e| UpdateError::InvalidManifest(e.to_string()))?;
    let expected_tag = format!("{}{}", expected_component.tag_prefix(), parsed_ver);
    if manifest.tag != expected_tag {
        return Err(UpdateError::InvalidManifest(format!(
            "tag mismatch: expected {expected_tag}, got {}",
            manifest.tag
        )));
    }
    let _ = manifest.protocols.to_protocol_set()?;
    if manifest.assets.is_empty() {
        return Err(UpdateError::InvalidManifest(
            "manifest contains no assets".to_owned(),
        ));
    }
    for asset in &manifest.assets {
        if asset.target.trim().is_empty() {
            return Err(UpdateError::InvalidManifest(
                "asset target is empty".to_owned(),
            ));
        }
        if !is_safe_filename(&asset.filename) {
            return Err(UpdateError::InvalidManifest(format!(
                "unsafe asset filename: {}",
                asset.filename
            )));
        }
        let _ = parse_hex_fixed::<32>(&asset.sha256).map_err(|_| {
            UpdateError::InvalidManifest(format!("invalid sha256 for asset {}", asset.filename))
        })?;
        if asset.size == 0 || asset.size > MAX_BINARY_BYTES {
            return Err(UpdateError::InvalidManifest(format!(
                "asset size {} out of bounds for {}",
                asset.size, asset.filename
            )));
        }
        if !is_allowed_asset_url(&asset.url, allow_loopback_urls) {
            return Err(UpdateError::InvalidManifest(format!(
                "disallowed asset download URL: {}",
                asset.url
            )));
        }
    }
    Ok(manifest)
}

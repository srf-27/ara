//! Ed25519-signed release manifests, pinned public key resolution, and protocol checks.

use std::collections::HashSet;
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
    /// Optional archive member path when the asset is a `.zip` or `.tar.gz` release bundle.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub archive_member: Option<String>,
    /// Expected SHA-256 of the extracted binary when `archive_member` is set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub binary_sha256: Option<String>,
    /// Optional installer kind (currently `"inno"` for Windows Inno Setup `setup.exe`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub installer: Option<String>,
}

impl ReleaseAsset {
    pub fn is_inno_installer(&self) -> bool {
        self.installer.as_deref() == Some("inno")
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseManifest {
    pub schema_version: u32,
    pub component: String,
    pub version: String,
    pub tag: String,
    #[serde(default)]
    pub notes: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at_unix_secs: Option<u64>,
    pub protocols: ManifestProtocols,
    pub assets: Vec<ReleaseAsset>,
    /// Optional per-component entries in a unified `vX.Y.Z` release manifest.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub components: Vec<ComponentEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComponentEntry {
    pub component: String,
    pub protocols: ManifestProtocols,
    pub assets: Vec<ReleaseAsset>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedReleaseManifest {
    pub payload_json: String,
    pub public_key_hex: String,
    pub signature_hex: String,
}

pub fn manifest_url(_component: Component) -> String {
    ara_proto::version::LATEST_MANIFEST_URL.to_owned()
}

pub fn asset_download_url(tag: &str, asset_name: &str) -> String {
    format!("{GITHUB_DOWNLOAD_PREFIX}{tag}/{asset_name}")
}

pub const fn target_triple_for(os: &str, arch: &str, env: &str) -> &'static str {
    match (os.as_bytes(), arch.as_bytes(), env.as_bytes()) {
        (b"linux", b"x86_64", b"musl") => "x86_64-unknown-linux-musl",
        (b"linux", b"x86_64", _) => "x86_64-unknown-linux-gnu",
        (b"linux", b"aarch64", b"musl") => "aarch64-unknown-linux-musl",
        (b"linux", b"aarch64", _) => "aarch64-unknown-linux-gnu",
        (b"windows", b"x86_64", _) => "x86_64-pc-windows-msvc",
        (b"windows", b"aarch64", _) => "aarch64-pc-windows-msvc",
        (b"macos", b"aarch64", _) => "aarch64-apple-darwin",
        (b"macos", b"x86_64", _) => "x86_64-apple-darwin",
        _ => "unknown",
    }
}

const fn current_target_env() -> &'static str {
    if cfg!(target_env = "musl") {
        "musl"
    } else if cfg!(target_env = "gnu") {
        "gnu"
    } else if cfg!(target_env = "msvc") {
        "msvc"
    } else {
        ""
    }
}

pub fn current_target_triple() -> &'static str {
    target_triple_for(
        std::env::consts::OS,
        std::env::consts::ARCH,
        current_target_env(),
    )
}

pub fn select_asset_for_target<'a>(
    manifest: &'a ReleaseManifest,
    target: &str,
) -> Result<&'a ReleaseAsset, UpdateError> {
    manifest
        .assets
        .iter()
        .find(|a| a.target == target)
        .ok_or_else(|| UpdateError::MissingAsset(target.to_owned()))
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
    // Compile-time embedded key takes precedence over runtime env so env cannot hijack official builds.
    let candidate = explicit_hex
        .filter(|s| !s.trim().is_empty())
        .map(str::to_owned)
        .or_else(|| {
            option_env!("ARA_UPDATE_PUBLIC_KEY_HEX")
                .filter(|s| !s.trim().is_empty())
                .map(str::to_owned)
        })
        .or_else(|| {
            std::env::var("ARA_UPDATE_PUBLIC_KEY_HEX")
                .ok()
                .filter(|s| !s.trim().is_empty())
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

pub fn is_safe_archive_member(member: &str) -> bool {
    if member.is_empty()
        || member.starts_with('/')
        || member.contains(['\\', ':', '\0', '\r', '\n'])
    {
        return false;
    }
    member
        .split('/')
        .all(|seg| !seg.is_empty() && seg != "." && seg != "..")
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
    resolve_verified_component_manifest(&manifest, expected_component, allow_loopback_urls)
}

/// Validate expiry, component entry, protocol ranges, and every asset of an already
/// signature-verified `ReleaseManifest` for `expected_component`.
pub fn resolve_verified_component_manifest(
    source_manifest: &ReleaseManifest,
    expected_component: Component,
    allow_loopback_urls: bool,
) -> Result<ReleaseManifest, UpdateError> {
    let mut manifest = source_manifest.clone();
    if manifest.schema_version != MANIFEST_SCHEMA_VERSION {
        return Err(UpdateError::InvalidManifest(format!(
            "unsupported schema_version {}",
            manifest.schema_version
        )));
    }
    let parsed_ver = SemVer::parse(&manifest.version)
        .map_err(|e| UpdateError::InvalidManifest(e.to_string()))?;
    let expected_tag = format!("{}{}", ara_proto::version::UNIFIED_TAG_PREFIX, parsed_ver);
    if manifest.tag != expected_tag {
        return Err(UpdateError::InvalidManifest(format!(
            "tag mismatch: expected {expected_tag}, got {}",
            manifest.tag
        )));
    }
    if let Some(expires_at) = manifest.expires_at_unix_secs {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        if expires_at <= now {
            return Err(UpdateError::InvalidManifest(
                "release manifest has expired".to_owned(),
            ));
        }
    }
    // In unified multi-component manifests (`component == "suite"`), resolve the requested entry.
    if !manifest.components.is_empty() {
        let entry = manifest
            .components
            .iter()
            .find(|c| c.component == expected_component.as_str())
            .cloned()
            .ok_or_else(|| {
                UpdateError::InvalidManifest(format!(
                    "unified manifest missing component {expected_component}"
                ))
            })?;
        manifest.component = entry.component;
        manifest.protocols = entry.protocols;
        manifest.assets = entry.assets;
    } else if manifest.component != expected_component.as_str() {
        return Err(UpdateError::InvalidManifest(format!(
            "component mismatch: expected {}, got {}",
            expected_component, manifest.component
        )));
    }
    let _ = manifest.protocols.to_protocol_set()?;
    if manifest.assets.is_empty() {
        return Err(UpdateError::InvalidManifest(
            "manifest contains no assets".to_owned(),
        ));
    }
    let mut seen_targets = HashSet::with_capacity(manifest.assets.len());
    for asset in &manifest.assets {
        if asset.target.trim().is_empty() {
            return Err(UpdateError::InvalidManifest(
                "asset target is empty".to_owned(),
            ));
        }
        if !seen_targets.insert(asset.target.as_str()) {
            return Err(UpdateError::InvalidManifest(format!(
                "duplicate asset target: {}",
                asset.target
            )));
        }
        if !is_safe_filename(&asset.filename) {
            return Err(UpdateError::InvalidManifest(format!(
                "unsafe asset filename: {}",
                asset.filename
            )));
        }
        if let Some(kind) = asset.installer.as_deref() {
            if kind != "inno" {
                return Err(UpdateError::InvalidManifest(format!(
                    "unsupported installer kind {kind} for {}",
                    asset.filename
                )));
            }
            if asset.archive_member.is_some() || asset.binary_sha256.is_some() {
                return Err(UpdateError::InvalidManifest(format!(
                    "installer asset {} must not specify archive_member or binary_sha256",
                    asset.filename
                )));
            }
            if !asset.filename.to_ascii_lowercase().ends_with(".exe") {
                return Err(UpdateError::InvalidManifest(format!(
                    "inno installer asset {} must be an .exe",
                    asset.filename
                )));
            }
        }
        if let Some(member) = asset.archive_member.as_deref() {
            if !is_safe_archive_member(member) {
                return Err(UpdateError::InvalidManifest(format!(
                    "unsafe archive member path: {member}"
                )));
            }
            let Some(bin_sha) = asset.binary_sha256.as_deref() else {
                return Err(UpdateError::InvalidManifest(format!(
                    "archive asset {} missing binary_sha256",
                    asset.filename
                )));
            };
            let _ = parse_hex_fixed::<32>(bin_sha).map_err(|_| {
                UpdateError::InvalidManifest(format!(
                    "invalid binary_sha256 for asset {}",
                    asset.filename
                ))
            })?;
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

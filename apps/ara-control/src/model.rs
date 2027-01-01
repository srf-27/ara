use std::{
    collections::HashSet,
    fmt,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
};

use ara_identity::{DeviceKey, SnapshotVerifier, hmac_sha256_128, verify_hmac_sha256_128};
use ara_proto::{
    ErrorCode, Message, PeerId,
    control::{Member, NetworkSnapshot, SignedSnapshot},
};
use axum::{
    Json,
    http::StatusCode,
    response::{IntoResponse, Response},
};
use bytes::Bytes;
use ipnet::IpNet;
use serde::{Deserialize, Serialize};

const DEVICE_TOKEN_DOMAIN: &[u8] = b"Ara-Control-Device-Token-v1\0";
const ROOM_CODE_DOMAIN: &[u8] = b"Ara-Control-Room-Code-v1\0";
const PASSKEY_DOMAIN: &[u8] = b"Ara-Control-Passkey-v1\0";

pub const DEFAULT_SNAPSHOT_TTL_SECS: u64 = 300;
pub const DEFAULT_OFFLINE_GRACE_SECS: u64 = 900;
pub const MIN_SNAPSHOT_TTL_SECS: u64 = 30;
pub const MAX_SNAPSHOT_TTL_SECS: u64 = 3_600;
pub const MAX_OFFLINE_GRACE_SECS: u64 = 86_400;
pub const DEFAULT_ROOM_CODE_TTL_SECS: u64 = 900;
pub const MIN_CANDIDATE_LEASE_SECS: u64 = 5;
pub const MAX_CANDIDATE_LEASE_SECS: u64 = 120;
pub const MAX_CANDIDATES_PER_PEER: usize = 16;
pub const MAX_SNAPSHOT_VERSION: u64 = (i64::MAX as u64) - 1_000_000;
pub const MAX_VERSION_STEP: u64 = 1_024;
pub const MAX_ROOM_CODE_ATTEMPTS: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ControlError {
    pub code: ErrorCode,
    pub status: StatusCode,
    pub message: &'static str,
}

impl ControlError {
    pub const fn new(code: ErrorCode, status: StatusCode, message: &'static str) -> Self {
        Self {
            code,
            status,
            message,
        }
    }

    pub const fn bad_request(code: ErrorCode, message: &'static str) -> Self {
        Self::new(code, StatusCode::BAD_REQUEST, message)
    }

    pub const fn unauthenticated(message: &'static str) -> Self {
        Self::new(
            ErrorCode::Unauthenticated,
            StatusCode::UNAUTHORIZED,
            message,
        )
    }

    pub const fn forbidden(message: &'static str) -> Self {
        Self::new(ErrorCode::Forbidden, StatusCode::FORBIDDEN, message)
    }

    pub const fn not_found(message: &'static str) -> Self {
        Self::new(ErrorCode::NotFound, StatusCode::NOT_FOUND, message)
    }

    pub const fn rollback(message: &'static str) -> Self {
        Self::new(ErrorCode::Rollback, StatusCode::CONFLICT, message)
    }

    pub const fn expired(message: &'static str) -> Self {
        Self::new(ErrorCode::Expired, StatusCode::GONE, message)
    }

    pub const fn busy(status: StatusCode, message: &'static str) -> Self {
        Self::new(ErrorCode::Busy, status, message)
    }

    pub const fn internal(message: &'static str) -> Self {
        Self::new(
            ErrorCode::Unspecified,
            StatusCode::INTERNAL_SERVER_ERROR,
            message,
        )
    }

    pub fn from_proto(code: ErrorCode) -> Self {
        match code {
            ErrorCode::InvalidLength | ErrorCode::InvalidFrame | ErrorCode::UnsupportedVersion => {
                Self::bad_request(code, "invalid protocol input")
            }
            ErrorCode::Unauthenticated => Self::unauthenticated("authentication failed"),
            ErrorCode::Forbidden => Self::forbidden("operation not permitted"),
            ErrorCode::NotFound => Self::not_found("resource not found"),
            ErrorCode::Rollback => Self::rollback("snapshot version rollback rejected"),
            ErrorCode::Expired => Self::expired("authorization window expired"),
            ErrorCode::Replay => Self::new(code, StatusCode::CONFLICT, "replay rejected"),
            ErrorCode::Busy => Self::busy(StatusCode::TOO_MANY_REQUESTS, "resource busy"),
            ErrorCode::Crypto | ErrorCode::Unspecified => Self::internal("internal control error"),
        }
    }
}

impl fmt::Display for ControlError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

impl std::error::Error for ControlError {}

#[derive(Serialize, Deserialize)]
pub struct ErrorBody {
    pub error_code: i32,
    pub error: String,
    pub message: String,
}

impl IntoResponse for ControlError {
    fn into_response(self) -> Response {
        let body = ErrorBody {
            error_code: self.code as i32,
            error: self.code.to_string(),
            message: self.message.to_owned(),
        };
        (self.status, Json(body)).into_response()
    }
}

/// Six-digit ASCII room join code whose `Debug` and `Display` always redact.
#[derive(Clone, PartialEq, Eq, Deserialize)]
#[serde(try_from = "String")]
pub struct RedactedRoomCode(String);

impl RedactedRoomCode {
    pub fn parse(raw: impl Into<String>) -> Result<Self, ControlError> {
        let s = raw.into();
        if s.len() != 6 || !s.bytes().all(|b| b.is_ascii_digit()) {
            return Err(ControlError::bad_request(
                ErrorCode::InvalidFrame,
                "invalid room code format",
            ));
        }
        Ok(Self(s))
    }

    pub fn generate() -> Result<Self, ControlError> {
        // Unbiased rejection sampling over [0, 1_000_000).
        const LIMIT: u32 = u32::MAX - (u32::MAX % 1_000_000);
        loop {
            let mut bytes = [0u8; 4];
            getrandom::fill(&mut bytes).map_err(|_| ControlError::internal("rng unavailable"))?;
            let sample = u32::from_be_bytes(bytes);
            if sample < LIMIT {
                return Ok(Self(format!("{:06}", sample % 1_000_000)));
            }
        }
    }

    pub(crate) fn as_bytes(&self) -> &[u8] {
        self.0.as_bytes()
    }

    /// Exposed exclusively when returning the newly minted room code to its creator.
    pub(crate) fn expose_once(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for RedactedRoomCode {
    type Error = &'static str;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::parse(value).map_err(|_| "room code must be 6 ASCII digits")
    }
}

impl fmt::Debug for RedactedRoomCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED_ROOM_CODE]")
    }
}

impl fmt::Display for RedactedRoomCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("******")
    }
}

pub fn random_bytes<const N: usize>() -> Result<[u8; N], ControlError> {
    let mut out = [0u8; N];
    getrandom::fill(&mut out).map_err(|_| ControlError::internal("rng unavailable"))?;
    Ok(out)
}

pub fn parse_hex_fixed<const N: usize>(
    input: &str,
    err: ControlError,
) -> Result<[u8; N], ControlError> {
    let bytes = hex::decode(input.trim()).map_err(|_| err.clone())?;
    bytes.try_into().map_err(|_| err)
}

pub fn parse_peer_id(input: &str) -> Result<PeerId, ControlError> {
    parse_hex_fixed::<32>(
        input,
        ControlError::bad_request(ErrorCode::InvalidLength, "peer_id must be 32-byte hex"),
    )
    .map(PeerId)
}

pub fn parse_network_id(input: &str) -> Result<[u8; 16], ControlError> {
    parse_hex_fixed::<16>(
        input,
        ControlError::bad_request(ErrorCode::InvalidLength, "network_id must be 16-byte hex"),
    )
}

/// Delegates Ed25519 curve & weak-key verification exclusively to `ara-identity`.
pub fn validate_peer_public_key(peer_id: PeerId, authority_id: PeerId) -> Result<(), ControlError> {
    if peer_id == authority_id {
        return Err(ControlError::forbidden(
            "control authority public key cannot be registered as peer",
        ));
    }
    SnapshotVerifier::new(peer_id, [0u8; 16], 0)
        .map(|_| ())
        .map_err(ControlError::from_proto)
}

pub fn compute_device_token(
    hmac_secret: &[u8; 32],
    peer_id: PeerId,
    credential_nonce: &[u8; 16],
) -> [u8; 16] {
    hmac_sha256_128(
        hmac_secret,
        &[DEVICE_TOKEN_DOMAIN, &peer_id.0, credential_nonce],
    )
}

pub fn verify_device_token(
    hmac_secret: &[u8; 32],
    peer_id: PeerId,
    credential_nonce: &[u8; 16],
    presented_tag: &[u8],
) -> Result<(), ControlError> {
    verify_hmac_sha256_128(
        hmac_secret,
        &[DEVICE_TOKEN_DOMAIN, &peer_id.0, credential_nonce],
        presented_tag,
    )
    .map_err(|_| ControlError::unauthenticated("invalid device token"))
}

pub fn compute_room_code_mac(hmac_secret: &[u8; 32], code: &RedactedRoomCode) -> [u8; 16] {
    hmac_sha256_128(hmac_secret, &[ROOM_CODE_DOMAIN, code.as_bytes()])
}

pub fn compute_passkey_mac(hmac_secret: &[u8; 32], secret: &[u8]) -> [u8; 16] {
    hmac_sha256_128(hmac_secret, &[PASSKEY_DOMAIN, secret])
}

pub fn is_allowed_overlay_v4(addr: Ipv4Addr) -> bool {
    let octets = addr.octets();
    // Permit CGNAT 100.64.0.0/10 (`100.64..=127.x.x`) and RFC 1918 private prefixes;
    // reject public WAN, loopback, link-local, multicast, and 0.0.0.0/8.
    let is_cgnat = octets[0] == 100 && (64..=127).contains(&octets[1]);
    is_cgnat || addr.is_private()
}

pub fn is_allowed_overlay_v6(addr: Ipv6Addr) -> bool {
    // Permit RFC 4193 Unique Local Addresses (`fc00::/7`).
    (addr.octets()[0] & 0xfe) == 0xfc
}

pub fn validate_subnet(subnet: IpNet) -> Result<IpNet, ControlError> {
    let trunc = subnet.trunc();
    match trunc {
        IpNet::V4(v4)
            if (8..=30).contains(&v4.prefix_len())
                && is_allowed_overlay_v4(v4.network())
                && is_allowed_overlay_v4(v4.broadcast()) =>
        {
            Ok(IpNet::V4(v4))
        }
        IpNet::V6(v6)
            if (48..=126).contains(&v6.prefix_len())
                && is_allowed_overlay_v6(v6.network())
                && is_allowed_overlay_v6(v6.broadcast()) =>
        {
            Ok(IpNet::V6(v6))
        }
        _ => Err(ControlError::bad_request(
            ErrorCode::InvalidFrame,
            "subnet must be within overlay CGNAT/RFC1918 (/8../30) or IPv6 ULA (/48../126)",
        )),
    }
}

pub fn default_room_subnet(network_id: &[u8; 16]) -> IpNet {
    // Carve a deterministic /24 inside CGNAT 100.64.0.0/10 (`100.64..127.x.0/24`).
    let second = 64 + (network_id[0] & 0x3f);
    let third = network_id[1];
    IpNet::new(IpAddr::V4(Ipv4Addr::new(100, second, third, 0)), 24)
        .expect("valid /24 overlay prefix")
}

pub fn format_virtual_ip(bytes: &[u8]) -> Result<IpAddr, ControlError> {
    match bytes.len() {
        4 => {
            let octets: [u8; 4] = bytes.try_into().expect("checked 4 bytes");
            Ok(IpAddr::V4(Ipv4Addr::from(octets)))
        }
        16 => {
            let octets: [u8; 16] = bytes.try_into().expect("checked 16 bytes");
            Ok(IpAddr::V6(Ipv6Addr::from(octets)))
        }
        _ => Err(ControlError::internal("corrupt virtual ip length")),
    }
}

/// Allocates the next unoccupied virtual IP in `subnet` in O(window) without scanning huge IPv6 ranges.
pub fn allocate_virtual_ip(
    subnet: IpNet,
    next_host_offset: u64,
    occupied: &HashSet<Vec<u8>>,
) -> Result<(Vec<u8>, u64), ControlError> {
    const MAX_SCAN_WINDOW: u128 = 65_536;
    let start = next_host_offset.max(1);
    match validate_subnet(subnet)? {
        IpNet::V4(v4) => {
            let net = u32::from(v4.network());
            let bcast = u32::from(v4.broadcast());
            let usable = u64::from((bcast - net).saturating_sub(1));
            if usable == 0 {
                return Err(ControlError::busy(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "virtual ip pool exhausted",
                ));
            }
            let window = usable.min(MAX_SCAN_WINDOW as u64);
            for step in 0..window {
                let offset = ((((start - 1) % usable) + step) % usable) + 1;
                let candidate = Ipv4Addr::from(net + offset as u32);
                let bytes = candidate.octets().to_vec();
                if !occupied.contains(&bytes) {
                    let next = (offset % usable) + 1;
                    return Ok((bytes, next));
                }
            }
            Err(ControlError::busy(
                StatusCode::SERVICE_UNAVAILABLE,
                "virtual ip pool exhausted",
            ))
        }
        IpNet::V6(v6) => {
            let net = u128::from(v6.network());
            let bcast = u128::from(v6.broadcast());
            // Skip subnet-router anycast (.0) and top address.
            let usable = (bcast - net).saturating_sub(1).min(MAX_SCAN_WINDOW);
            if usable == 0 {
                return Err(ControlError::busy(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "virtual ip pool exhausted",
                ));
            }
            let usable_u64 = usable as u64;
            for step in 0..usable_u64 {
                let offset = ((((start - 1) % usable_u64) + step) % usable_u64) + 1;
                let candidate = Ipv6Addr::from(net + u128::from(offset));
                let bytes = candidate.octets().to_vec();
                if !occupied.contains(&bytes) {
                    let next = (offset % usable_u64) + 1;
                    return Ok((bytes, next));
                }
            }
            Err(ControlError::busy(
                StatusCode::SERVICE_UNAVAILABLE,
                "virtual ip pool exhausted",
            ))
        }
    }
}

pub(crate) fn i64_from_u64(v: u64) -> Result<i64, ControlError> {
    i64::try_from(v)
        .map_err(|_| ControlError::bad_request(ErrorCode::InvalidFrame, "integer out of i64 range"))
}

pub fn validate_snapshot_windows(
    ttl_secs: u64,
    offline_grace_secs: u64,
) -> Result<(u64, u64), ControlError> {
    if !(MIN_SNAPSHOT_TTL_SECS..=MAX_SNAPSHOT_TTL_SECS).contains(&ttl_secs) {
        return Err(ControlError::bad_request(
            ErrorCode::InvalidFrame,
            "snapshot_ttl_secs out of bounds [30, 3600]",
        ));
    }
    if offline_grace_secs > MAX_OFFLINE_GRACE_SECS {
        return Err(ControlError::bad_request(
            ErrorCode::InvalidFrame,
            "offline_grace_secs exceeds 86400",
        ));
    }
    Ok((ttl_secs, offline_grace_secs))
}

#[derive(Debug, Clone)]
pub struct SnapshotMemberInput {
    pub peer_id: PeerId,
    pub virtual_ip: Vec<u8>,
    pub allow_files: bool,
    pub file_grant_expires_at_unix_secs: Option<u64>,
}

#[derive(Debug, Clone)]
pub struct PublishedSnapshot {
    pub network_id: [u8; 16],
    pub version: u64,
    pub issued_at_unix_secs: u64,
    pub refresh_after_unix_secs: u64,
    pub expires_at_unix_secs: u64,
    pub signed: SignedSnapshot,
    pub encoded_frame: Vec<u8>,
}

fn canonical_denied_pairs(
    members: &[SnapshotMemberInput],
    denied_pairs: &[(PeerId, PeerId)],
) -> Vec<ara_proto::control::DeniedPeerPair> {
    let active: HashSet<[u8; 32]> = members.iter().map(|m| m.peer_id.0).collect();
    let mut pairs: Vec<([u8; 32], [u8; 32])> = denied_pairs
        .iter()
        .filter_map(|(a, b)| {
            if a == b || !active.contains(&a.0) || !active.contains(&b.0) {
                return None;
            }
            Some(if a.0 <= b.0 { (a.0, b.0) } else { (b.0, a.0) })
        })
        .collect();
    pairs.sort_unstable();
    pairs.dedup();
    pairs
        .into_iter()
        .map(|(a, b)| ara_proto::control::DeniedPeerPair {
            peer_a: Bytes::copy_from_slice(&a),
            peer_b: Bytes::copy_from_slice(&b),
        })
        .collect()
}

impl PublishedSnapshot {
    /// Compare under the room lock: refresh when `refresh_after_unix_secs` passed or room state changed.
    pub(crate) fn refresh_if_stale(
        &self,
        authority_key: &DeviceKey,
        now: u64,
        windows: (u64, u64),
        subnet_cidr: &str,
        denied_pairs: &[(PeerId, PeerId)],
        mut active: Vec<SnapshotMemberInput>,
    ) -> Result<Option<Self>, ControlError> {
        if now == 0 {
            return Err(ControlError::expired("system clock unavailable"));
        }
        // Only reuse the cached snapshot before `refresh_after_unix_secs` so active rooms slide
        // forward automatically and never expire into HTTP 410.
        if self.refresh_after_unix_secs > now && self.expires_at_unix_secs > now {
            let corrupt = |_| ControlError::internal("invalid stored snapshot");
            let mut verifier = SnapshotVerifier::new(
                authority_key.peer_id(),
                self.network_id,
                self.version.saturating_sub(1),
            )
            .map_err(corrupt)?;
            let verified = verifier.apply(&self.signed, now).map_err(corrupt)?;
            if verified.version != self.version
                || verified.expires_at_unix_secs != self.expires_at_unix_secs
            {
                return Err(ControlError::internal("inconsistent snapshot metadata"));
            }
            let expected_denied = canonical_denied_pairs(&active, denied_pairs);
            // mint_and_verify_snapshot emits canonical peer order.
            active.sort_by_key(|member| member.peer_id.0);
            if verified.subnet_cidr.as_deref() == Some(subnet_cidr)
                && verified.denied_pairs == expected_denied
                && verified
                    .members
                    .iter()
                    .map(|member| {
                        (
                            member.peer_id.as_ref(),
                            member.virtual_ip.as_ref(),
                            member.allow_files,
                        )
                    })
                    .eq(active.iter().map(|member| {
                        let grant_active = member
                            .file_grant_expires_at_unix_secs
                            .is_none_or(|exp| exp > now);
                        (
                            member.peer_id.0.as_slice(),
                            member.virtual_ip.as_slice(),
                            member.allow_files && grant_active,
                        )
                    }))
            {
                return Ok(None);
            }
        }
        let next = self
            .version
            .checked_add(1)
            .ok_or_else(|| ControlError::internal("snapshot version overflow"))?;
        mint_and_verify_snapshot(
            authority_key,
            self.network_id,
            (self.version, next),
            now,
            windows,
            subnet_cidr,
            denied_pairs,
            active,
        )
        .map(Some)
    }
}

/// Mints a `SignedSnapshot` via `ara-identity` and verifies it through `SnapshotVerifier::apply`
/// to enforce signature, anti-rollback (`version > prev_highest_version`), expiry (`expires_at > now`),
/// key validity, and member/IP uniqueness before persisting.
#[allow(clippy::too_many_arguments)]
pub fn mint_and_verify_snapshot(
    authority_key: &DeviceKey,
    network_id: [u8; 16],
    (prev_highest_version, target_version): (u64, u64),
    now_unix_secs: u64,
    (ttl_secs, offline_grace_secs): (u64, u64),
    subnet_cidr: &str,
    denied_pairs: &[(PeerId, PeerId)],
    mut members: Vec<SnapshotMemberInput>,
) -> Result<PublishedSnapshot, ControlError> {
    let (ttl_secs, offline_grace_secs) = validate_snapshot_windows(ttl_secs, offline_grace_secs)?;
    if now_unix_secs == 0 {
        return Err(ControlError::expired("system clock unavailable"));
    }
    if target_version <= prev_highest_version {
        return Err(ControlError::rollback(
            "snapshot version must strictly exceed highest published version",
        ));
    }
    if target_version > MAX_SNAPSHOT_VERSION
        || target_version.saturating_sub(prev_highest_version) > MAX_VERSION_STEP
    {
        return Err(ControlError::bad_request(
            ErrorCode::InvalidFrame,
            "snapshot version jump exceeds allowed bounds",
        ));
    }
    let mut refresh_after_unix_secs = now_unix_secs
        .checked_add(ttl_secs)
        .ok_or_else(|| ControlError::bad_request(ErrorCode::InvalidFrame, "timestamp overflow"))?;
    let mut expires_at_unix_secs = refresh_after_unix_secs
        .checked_add(offline_grace_secs)
        .ok_or_else(|| ControlError::bad_request(ErrorCode::InvalidFrame, "timestamp overflow"))?;

    // Clamp snapshot lifetime to the earliest active temporary file grant so an expiring
    // `allow_files = true` grant never outlives its explicit TTL inside cached snapshots.
    for m in &members {
        if m.allow_files
            && let Some(grant_exp) = m.file_grant_expires_at_unix_secs
            && grant_exp > now_unix_secs
        {
            expires_at_unix_secs = expires_at_unix_secs.min(grant_exp);
        }
    }
    refresh_after_unix_secs = refresh_after_unix_secs.min(expires_at_unix_secs);
    i64_from_u64(expires_at_unix_secs)?;

    let canonical_denied = canonical_denied_pairs(&members, denied_pairs);
    members.sort_by_key(|a| a.peer_id.0);
    let proto_members = members
        .into_iter()
        .map(|m| {
            let grant_active = m
                .file_grant_expires_at_unix_secs
                .is_none_or(|exp| exp > now_unix_secs);
            Member {
                peer_id: Bytes::copy_from_slice(&m.peer_id.0),
                virtual_ip: Bytes::from(m.virtual_ip),
                allow_files: m.allow_files && grant_active,
            }
        })
        .collect();

    let snapshot = NetworkSnapshot {
        network_id: Bytes::copy_from_slice(&network_id),
        version: target_version,
        expires_at_unix_secs,
        members: proto_members,
        subnet_cidr: Some(subnet_cidr.to_owned()),
        denied_pairs: canonical_denied,
    };

    let signed = authority_key
        .sign_snapshot(&snapshot)
        .map_err(ControlError::from_proto)?;

    let mut verifier =
        SnapshotVerifier::new(authority_key.peer_id(), network_id, prev_highest_version)
            .map_err(ControlError::from_proto)?;
    verifier
        .apply(&signed, now_unix_secs)
        .map_err(ControlError::from_proto)?;

    let encoded_frame = signed.encode_to_vec();
    SignedSnapshot::decode_frame(Bytes::from(encoded_frame.clone()))
        .map_err(ControlError::from_proto)?;
    if encoded_frame.len() > ara_proto::control::MAX_CONTROL_SNAPSHOT_WIRE_BYTES {
        return Err(ControlError::bad_request(
            ErrorCode::InvalidLength,
            "room snapshot exceeds transport limit",
        ));
    }
    let envelope = SnapshotEnvelopeDto {
        network_id: hex::encode(network_id),
        version: target_version,
        issued_at_unix_secs: now_unix_secs,
        refresh_after_unix_secs,
        expires_at_unix_secs,
        authority_peer_id: hex::encode(authority_key.peer_id().0),
        signed_snapshot_hex: hex::encode(&encoded_frame),
    };
    let env_len = serde_json::to_vec(&envelope)
        .map_err(|_| ControlError::internal("failed to serialize snapshot envelope"))?
        .len();
    if env_len > ara_proto::control::MAX_CONTROL_JSON_RESPONSE_BYTES {
        return Err(ControlError::bad_request(
            ErrorCode::InvalidLength,
            "room snapshot exceeds transport limit",
        ));
    }

    Ok(PublishedSnapshot {
        network_id,
        version: target_version,
        issued_at_unix_secs: now_unix_secs,
        refresh_after_unix_secs,
        expires_at_unix_secs,
        signed,
        encoded_frame,
    })
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegisterDeviceRequest {
    pub peer_id: String,
    #[serde(default)]
    pub display_name: String,
    #[serde(default)]
    pub passkey_secret_hex: Option<String>,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct RegisterDeviceResponse {
    pub peer_id: String,
    pub auth_token: String,
    pub authority_peer_id: String,
    pub registered_at_unix_secs: u64,
}

impl fmt::Debug for RegisterDeviceResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RegisterDeviceResponse")
            .field("peer_id", &self.peer_id)
            .field("auth_token", &"[REDACTED]")
            .field("authority_peer_id", &self.authority_peer_id)
            .field("registered_at_unix_secs", &self.registered_at_unix_secs)
            .finish()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateRoomRequest {
    pub room_name: String,
    #[serde(default)]
    pub subnet_cidr: Option<String>,
    #[serde(default)]
    pub snapshot_ttl_secs: Option<u64>,
    #[serde(default)]
    pub offline_grace_secs: Option<u64>,
    #[serde(default)]
    pub room_code_ttl_secs: Option<u64>,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct CreateRoomResponse {
    pub network_id: String,
    pub room_name: String,
    pub room_code: String,
    pub room_code_expires_at_unix_secs: u64,
    pub subnet_cidr: String,
    pub virtual_ip: String,
    pub snapshot: SnapshotEnvelopeDto,
}

impl fmt::Debug for CreateRoomResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CreateRoomResponse")
            .field("network_id", &self.network_id)
            .field("room_name", &self.room_name)
            .field("room_code", &"[REDACTED_ROOM_CODE]")
            .field(
                "room_code_expires_at_unix_secs",
                &self.room_code_expires_at_unix_secs,
            )
            .field("subnet_cidr", &self.subnet_cidr)
            .field("virtual_ip", &self.virtual_ip)
            .field("snapshot", &self.snapshot)
            .finish()
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct JoinRoomRequest {
    pub room_code: RedactedRoomCode,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JoinRoomResponse {
    pub network_id: String,
    pub room_name: String,
    pub virtual_ip: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<String>,
    pub snapshot: SnapshotEnvelopeDto,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PublishSnapshotRequest {
    #[serde(default)]
    pub version: Option<u64>,
    #[serde(default)]
    pub snapshot_ttl_secs: Option<u64>,
    #[serde(default)]
    pub offline_grace_secs: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SnapshotEnvelopeDto {
    pub network_id: String,
    pub authority_peer_id: String,
    pub version: u64,
    pub issued_at_unix_secs: u64,
    pub refresh_after_unix_secs: u64,
    pub expires_at_unix_secs: u64,
    pub signed_snapshot_hex: String,
}

impl SnapshotEnvelopeDto {
    pub fn from_published(pub_snap: &PublishedSnapshot, authority_peer_id: PeerId) -> Self {
        Self {
            network_id: hex::encode(pub_snap.network_id),
            authority_peer_id: hex::encode(authority_peer_id.0),
            version: pub_snap.version,
            issued_at_unix_secs: pub_snap.issued_at_unix_secs,
            refresh_after_unix_secs: pub_snap.refresh_after_unix_secs,
            expires_at_unix_secs: pub_snap.expires_at_unix_secs,
            signed_snapshot_hex: hex::encode(&pub_snap.encoded_frame),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AclRuleDto {
    pub src_peer_id: String,
    pub dst_peer_id: String,
    pub allow_network: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileGrantEntryDto {
    pub target_peer_id: String,
    pub allow_files: bool,
    pub expires_at_unix_secs: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeleteAclRuleRequest {
    pub src_peer_id: String,
    pub dst_peer_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoomSummaryDto {
    pub network_id: String,
    pub room_name: String,
    pub role: String,
    pub virtual_ip: String,
    pub snapshot_version: u64,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct RotateRoomCodeResponse {
    pub room_code: String,
    pub room_code_expires_at_unix_secs: u64,
}

impl fmt::Debug for RotateRoomCodeResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RotateRoomCodeResponse")
            .field("room_code", &"[REDACTED_ROOM_CODE]")
            .field(
                "room_code_expires_at_unix_secs",
                &self.room_code_expires_at_unix_secs,
            )
            .finish()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RelayHeartbeatRequest {
    #[serde(default = "default_true")]
    pub healthy: bool,
    pub lease_ttl_secs: u64,
}

const fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileGrantRequest {
    pub target_peer_id: String,
    pub allow_files: bool,
    #[serde(default)]
    pub expires_at_unix_secs: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NatTransport {
    Udp,
    Quic,
    Tcp,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CandidateEndpoint {
    pub addr: SocketAddr,
    pub transport: NatTransport,
    pub priority: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpsertCandidatesRequest {
    pub generation: u64,
    pub ttl_secs: u64,
    pub candidates: Vec<CandidateEndpoint>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CandidateLeaseDto {
    pub peer_id: String,
    pub generation: u64,
    pub lease_expires_at_unix_secs: u64,
    pub candidates: Vec<CandidateEndpoint>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IngressEndpoint {
    pub ingress_id: String,
    pub region: String,
    pub endpoint_url: String,
    pub priority: i32,
    pub healthy: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayDirectoryEntry {
    pub relay_id: String,
    pub region: String,
    pub peer_id: String,
    pub udp_endpoint: String,
    pub tcp_endpoint: Option<String>,
    pub capacity_mbps: i32,
    pub healthy: bool,
    pub lease_expires_at_unix_secs: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayInterconnectPolicy {
    pub src_relay_id: String,
    pub dst_relay_id: String,
    pub interconnect_endpoint: String,
    pub route_cost: i32,
    pub max_bandwidth_mbps: i32,
    pub enabled: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirectoryResponse {
    pub region: String,
    pub authority_peer_id: String,
    pub ingresses: Vec<IngressEndpoint>,
    pub relays: Vec<RelayDirectoryEntry>,
    pub interconnect_policies: Vec<RelayInterconnectPolicy>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct BootstrapDirectoryConfig {
    #[serde(default)]
    pub ingresses: Vec<IngressEndpoint>,
    #[serde(default)]
    pub relays: Vec<RelayDirectoryEntry>,
    #[serde(default)]
    pub interconnect_policies: Vec<RelayInterconnectPolicy>,
}

impl BootstrapDirectoryConfig {
    pub(crate) fn validate(&self) -> Result<(), ControlError> {
        // Match 0001's char_length(btrim(...)) and PostgreSQL text columns.
        let valid = |s: &str, max| {
            !s.contains('\0') && (1..=max).contains(&s.trim_matches(' ').chars().count())
        };
        for i in &self.ingresses {
            if !valid(&i.ingress_id, 64)
                || !valid(&i.region, 64)
                || !valid(&i.endpoint_url, 256)
                || i.priority < 0
            {
                return Err(ControlError::bad_request(
                    ErrorCode::InvalidFrame,
                    "invalid ingress",
                ));
            }
        }
        for r in &self.relays {
            i64_from_u64(r.lease_expires_at_unix_secs)?;
            if !valid(&r.relay_id, 64)
                || !valid(&r.region, 64)
                || !valid(&r.udp_endpoint, 128)
                || r.tcp_endpoint.as_ref().is_some_and(|s| !valid(s, 128))
                || r.capacity_mbps <= 0
                || r.lease_expires_at_unix_secs == 0
            {
                return Err(ControlError::bad_request(
                    ErrorCode::InvalidFrame,
                    "invalid relay",
                ));
            }
        }
        for p in &self.interconnect_policies {
            if p.src_relay_id == p.dst_relay_id
                || p.max_bandwidth_mbps <= 0
                || p.route_cost < 0
                || !valid(&p.interconnect_endpoint, 128)
            {
                return Err(ControlError::bad_request(
                    ErrorCode::InvalidFrame,
                    "invalid relay interconnect policy",
                ));
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreatePasskeyRequest {
    #[serde(default)]
    pub label: String,
    #[serde(default)]
    pub ttl_secs: Option<u64>,
    #[serde(default)]
    pub max_uses: Option<u32>,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct CreatePasskeyResponse {
    pub key_id: String,
    pub kind: String,
    pub network_id: Option<String>,
    pub label: String,
    pub passkey_token: String,
    pub expires_at_unix_secs: Option<u64>,
    pub max_uses: Option<u32>,
    pub created_at_unix_secs: u64,
}

impl fmt::Debug for CreatePasskeyResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CreatePasskeyResponse")
            .field("key_id", &self.key_id)
            .field("kind", &self.kind)
            .field("network_id", &self.network_id)
            .field("label", &self.label)
            .field("passkey_token", &"[REDACTED_PASSKEY]")
            .field("expires_at_unix_secs", &self.expires_at_unix_secs)
            .field("max_uses", &self.max_uses)
            .field("created_at_unix_secs", &self.created_at_unix_secs)
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PasskeySummaryDto {
    pub key_id: String,
    pub kind: String,
    pub network_id: Option<String>,
    pub label: String,
    pub expires_at_unix_secs: Option<u64>,
    pub max_uses: Option<u32>,
    pub use_count: u32,
    pub created_at_unix_secs: u64,
    pub revoked_at_unix_secs: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceSummaryDto {
    pub peer_id: String,
    pub display_name: String,
    pub registered_at_unix_secs: u64,
    pub revoked_at_unix_secs: Option<u64>,
    pub tracked_by_passkey: bool,
}

#[derive(Clone, Deserialize)]
pub struct RedeemPasskeyRequest {
    pub peer_id: String,
    #[serde(default)]
    pub display_name: String,
    pub passkey_secret_hex: String,
}

impl fmt::Debug for RedeemPasskeyRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RedeemPasskeyRequest")
            .field("peer_id", &self.peer_id)
            .field("display_name", &self.display_name)
            .field("passkey_secret_hex", &"[REDACTED_PASSKEY]")
            .finish()
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub struct RedeemPasskeyResponse {
    pub kind: String,
    pub peer_id: String,
    pub auth_token: Option<String>,
    pub authority_peer_id: String,
    pub registered_at_unix_secs: u64,
    pub room: Option<JoinRoomResponse>,
}

impl fmt::Debug for RedeemPasskeyResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RedeemPasskeyResponse")
            .field("kind", &self.kind)
            .field("peer_id", &self.peer_id)
            .field(
                "auth_token",
                &self.auth_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("authority_peer_id", &self.authority_peer_id)
            .field("registered_at_unix_secs", &self.registered_at_unix_secs)
            .field("room", &self.room)
            .finish()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpsertRelayAllocationRequest {
    pub allocation_id: u64,
    #[serde(default)]
    pub relay_id: Option<String>,
    #[serde(default)]
    pub relay_udp_endpoint: Option<SocketAddr>,
    #[serde(default = "default_relay_alloc_ttl")]
    pub ttl_secs: u64,
    #[serde(default)]
    pub proof_boot_id_hex: Option<String>,
    #[serde(default)]
    pub proof_ttl_ms: Option<u64>,
    #[serde(default)]
    pub proof_mac_hex: Option<String>,
}

const fn default_relay_alloc_ttl() -> u64 {
    120
}

const fn default_relay_hops() -> u8 {
    1
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RequestRelayRouteRequest {
    pub target_peer_id: String,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct RelayRouteLeaseDto {
    pub route_id: String,
    pub relay_id: String,
    pub relay_udp_endpoint: SocketAddr,
    pub peer_id: String,
    pub tx_handle: u64,
    pub tx_key_hex: String,
    pub rx_handle: u64,
    pub rx_key_hex: String,
    pub expires_at_unix_secs: u64,
    #[serde(default = "default_relay_hops")]
    pub relay_hops: u8,
}

impl fmt::Debug for RelayRouteLeaseDto {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RelayRouteLeaseDto")
            .field("route_id", &self.route_id)
            .field("relay_id", &self.relay_id)
            .field("relay_udp_endpoint", &self.relay_udp_endpoint)
            .field("peer_id", &self.peer_id)
            .field("tx_handle", &self.tx_handle)
            .field("rx_handle", &self.rx_handle)
            .field("relay_hops", &self.relay_hops)
            .field("keys", &"[REDACTED]")
            .field("expires_at_unix_secs", &self.expires_at_unix_secs)
            .finish()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RequestTcpBridgeTicketRequest {
    pub target_peer_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replace_pair_id_hex: Option<String>,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct TcpBridgeTicketDto {
    pub pair_id_hex: String,
    pub peer_id: String,
    pub bridge_addr: SocketAddr,
    pub ticket_hex: String,
    pub expires_at_unix_secs: u64,
}

impl fmt::Debug for TcpBridgeTicketDto {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TcpBridgeTicketDto")
            .field("pair_id_hex", &self.pair_id_hex)
            .field("peer_id", &self.peer_id)
            .field("bridge_addr", &self.bridge_addr)
            .field("ticket", &"[REDACTED]")
            .field("expires_at_unix_secs", &self.expires_at_unix_secs)
            .finish()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetcheckResponse {
    pub region: String,
    pub authority_peer_id: String,
    pub observed_ip: String,
    pub public_https: bool,
    pub relay_udp_endpoint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer_relay_udp_endpoint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tcp_bridge_addr: Option<String>,
    pub server_time_unix_secs: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub challenge: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub challenge_sig_hex: Option<String>,
}

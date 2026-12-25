//! Contract 7 v2 extension for concurrent production writes, revisioned Policy CAS,
//! cross-generation operation status queries, and non-overlapping request ID range allocation.
//!
//! C7 v1 frames (`version = 1`, leading bytes `0x08 0x01`) remain unchanged. C7 v2 frames use
//! the same 4-byte big-endian length prefix and canonical Prost encoding with `version = 2`
//! (leading bytes `0x08 0x02`).

use bytes::Bytes;
use prost::{Message, Oneof};

use super::{MAX_REQUEST_LEN, MAX_RESPONSE_LEN, Mode, Policy};
use crate::ErrorCode;

pub const VERSION_V2: u32 = 2;
pub const MAX_RANGE_ALLOC_COUNT: u32 = 4096;
pub const MAX_STABLE_ID_LEN: usize = 128;
pub const MAX_GRANT_PATH_LEN: usize = 4096;
pub const FILE_GRANT_TOKEN_LEN: usize = 16;
pub const MAX_FILE_GRANT_TTL_SECS: u64 = 86_400;

/// Peek canonical Prost field 1 (`version: uint32`) before dispatching to v1 or v2 decoders.
pub fn peek_version(frame: &[u8]) -> Result<u32, ErrorCode> {
    if frame.len() < 2 {
        return Err(ErrorCode::InvalidFrame);
    }
    if frame[0] != 0x08 {
        return Err(ErrorCode::InvalidFrame);
    }
    match frame[1] {
        1 => Ok(1),
        2 => Ok(2),
        _ => Err(ErrorCode::UnsupportedVersion),
    }
}

#[derive(Clone, PartialEq, Message)]
pub struct EnvelopeV2 {
    #[prost(uint32, tag = "1")]
    pub version: u32,
    #[prost(uint64, tag = "2")]
    pub request_id: u64,
    #[prost(
        oneof = "BodyV2",
        tags = "3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16"
    )]
    pub body: Option<BodyV2>,
}

#[derive(Clone, PartialEq, Oneof)]
pub enum BodyV2 {
    #[prost(message, tag = "3")]
    Request(RequestV2),
    #[prost(enumeration = "ErrorCode", tag = "4")]
    Error(i32),
    #[prost(message, tag = "5")]
    PolicyState(PolicyState),
    #[prost(message, tag = "6")]
    OperationStatus(OperationStatus),
    #[prost(message, tag = "7")]
    RequestRange(RequestRange),
    #[prost(bytes = "bytes", tag = "8")]
    FileGrant(Bytes),
    #[prost(message, tag = "9")]
    Success(()),
    #[prost(message, tag = "10")]
    VersionInfo(VersionInfo),
    #[prost(string, tag = "11")]
    DiagnosticsText(String),
    #[prost(message, tag = "12")]
    IdentityInfo(IdentityInfo),
    #[prost(message, tag = "13")]
    CreatedPasskey(CreatedPasskeyInfo),
    #[prost(message, tag = "14")]
    PasskeyList(PasskeyList),
    #[prost(message, tag = "15")]
    PingResult(PingResult),
    #[prost(message, tag = "16")]
    NetStatus(NetStatus),
}

#[derive(Clone, PartialEq, Message)]
pub struct RequestV2 {
    #[prost(
        oneof = "CommandV2",
        tags = "10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24"
    )]
    pub command: Option<CommandV2>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, prost::Enumeration)]
#[repr(i32)]
pub enum GrantPurpose {
    Unspecified = 0,
    SendSource = 1,
    ReceiveDestination = 2,
}

#[derive(Clone, PartialEq, Message)]
pub struct IssueFileGrant {
    #[prost(enumeration = "GrantPurpose", tag = "1")]
    pub purpose: i32,
    #[prost(string, tag = "2")]
    pub path: String,
}

#[derive(Clone, PartialEq, Message)]
pub struct SetPeerFileGrant {
    /// 32-byte target peer ID; all-zero `[0u8; 32]` targets the caller's own device in the room.
    #[prost(bytes = "bytes", tag = "1")]
    pub peer_id: Bytes,
    #[prost(bool, tag = "2")]
    pub allow_files: bool,
    /// TTL in seconds when `allow_files == true` (0 uses daemon default 3600 s; max 86,400 s).
    /// Must be 0 when `allow_files == false`.
    #[prost(uint64, tag = "3")]
    pub ttl_secs: u64,
}

#[derive(Clone, PartialEq, Oneof)]
pub enum CommandV2 {
    #[prost(message, tag = "10")]
    GetPolicyState(()),
    #[prost(message, tag = "11")]
    SetPolicyCas(SetPolicyCas),
    #[prost(uint64, tag = "12")]
    QueryOperation(u64),
    #[prost(uint32, tag = "13")]
    AllocateRequestRange(u32),
    #[prost(message, tag = "14")]
    IssueFileGrant(IssueFileGrant),
    #[prost(message, tag = "15")]
    SetPeerFileGrant(SetPeerFileGrant),
    #[prost(message, tag = "16")]
    GetVersionInfo(()),
    #[prost(bytes = "bytes", tag = "17")]
    RedeemDiagnostics(Bytes),
    #[prost(message, tag = "18")]
    GetIdentityInfo(()),
    #[prost(string, tag = "19")]
    RedeemPasskey(String),
    #[prost(message, tag = "20")]
    CreateRoomPasskey(CreatePasskeyReq),
    #[prost(message, tag = "21")]
    ListRoomPasskeys(()),
    #[prost(string, tag = "22")]
    RevokeRoomPasskey(String),
    #[prost(bytes = "bytes", tag = "23")]
    PingPeer(Bytes),
    #[prost(message, tag = "24")]
    GetNetStatus(()),
}

pub const MAX_DIAGNOSTICS_TEXT_LEN: usize = 65_536;
pub const MAX_IDENTITY_PEERS: usize = 2_048;
pub const MAX_PASSKEY_LIST_ITEMS: usize = 256;
pub const MAX_PASSKEY_TTL_SECS: u64 = 365 * 24 * 3600;

#[derive(Clone, PartialEq, Message)]
pub struct CreatePasskeyReq {
    #[prost(string, tag = "1")]
    pub label: String,
    /// 0 means permanent (no expiration).
    #[prost(uint64, tag = "2")]
    pub ttl_secs: u64,
    /// 0 means unlimited uses.
    #[prost(uint32, tag = "3")]
    pub max_uses: u32,
}

#[derive(Clone, PartialEq, Message)]
pub struct CreatedPasskeyInfo {
    #[prost(string, tag = "1")]
    pub key_id_hex: String,
    #[prost(string, tag = "2")]
    pub token: String,
    #[prost(string, tag = "3")]
    pub file_document: String,
    #[prost(string, tag = "4")]
    pub label: String,
    #[prost(uint64, optional, tag = "5")]
    pub expires_at_unix_secs: Option<u64>,
    #[prost(uint32, optional, tag = "6")]
    pub max_uses: Option<u32>,
}

#[derive(Clone, PartialEq, Message)]
pub struct PasskeySummary {
    #[prost(string, tag = "1")]
    pub key_id_hex: String,
    #[prost(string, tag = "2")]
    pub kind: String,
    #[prost(string, tag = "3")]
    pub label: String,
    #[prost(uint32, tag = "4")]
    pub use_count: u32,
    #[prost(uint32, optional, tag = "5")]
    pub max_uses: Option<u32>,
    #[prost(uint64, optional, tag = "6")]
    pub expires_at_unix_secs: Option<u64>,
    #[prost(bool, tag = "7")]
    pub revoked: bool,
}

#[derive(Clone, PartialEq, Message)]
pub struct PasskeyList {
    #[prost(message, repeated, tag = "1")]
    pub items: Vec<PasskeySummary>,
}

#[derive(Clone, PartialEq, Message)]
pub struct PingResult {
    #[prost(bytes = "bytes", tag = "1")]
    pub peer_id: Bytes,
    #[prost(uint32, tag = "2")]
    pub rtt_ms: u32,
    #[prost(enumeration = "super::PathKind", tag = "3")]
    pub path: i32,
    #[prost(string, tag = "4")]
    pub remote_addr: String,
}

#[derive(Clone, PartialEq, Message)]
pub struct NetStatus {
    #[prost(bool, tag = "1")]
    pub tun_active: bool,
    #[prost(string, tag = "2")]
    pub tun_status: String,
    #[prost(bool, tag = "3")]
    pub relay_connected: bool,
    #[prost(string, optional, tag = "4")]
    pub relay_addr: Option<String>,
    #[prost(string, optional, tag = "5")]
    pub public_addr: Option<String>,
    #[prost(string, repeated, tag = "6")]
    pub local_addrs: Vec<String>,
}

#[derive(Clone, PartialEq, Message)]
pub struct PeerMeta {
    #[prost(bytes = "bytes", tag = "1")]
    pub peer_id: Bytes,
    #[prost(string, optional, tag = "2")]
    pub virtual_ip: Option<String>,
    #[prost(bool, tag = "3")]
    pub allow_files: bool,
}

#[derive(Clone, PartialEq, Message)]
pub struct IdentityInfo {
    #[prost(bytes = "bytes", tag = "1")]
    pub local_peer_id: Bytes,
    #[prost(string, optional, tag = "2")]
    pub local_virtual_ip: Option<String>,
    #[prost(string, optional, tag = "3")]
    pub room_code: Option<String>,
    #[prost(message, repeated, tag = "4")]
    pub peer_meta: Vec<PeerMeta>,
}

#[derive(Clone, PartialEq, Message)]
pub struct VersionInfo {
    #[prost(string, tag = "1")]
    pub component: String,
    #[prost(string, tag = "2")]
    pub component_version: String,
    #[prost(uint32, tag = "3")]
    pub ipc_min: u32,
    #[prost(uint32, tag = "4")]
    pub ipc_max: u32,
    #[prost(uint32, tag = "5")]
    pub control_api_min: u32,
    #[prost(uint32, tag = "6")]
    pub control_api_max: u32,
    #[prost(string, optional, tag = "7")]
    pub update_available: Option<String>,
}

#[derive(Clone, PartialEq, Message)]
pub struct SetPolicyCas {
    #[prost(uint64, tag = "1")]
    pub expected_revision: u64,
    #[prost(message, optional, tag = "2")]
    pub policy: Option<Policy>,
}

#[derive(Clone, PartialEq, Message)]
pub struct PolicyState {
    #[prost(uint64, tag = "1")]
    pub revision: u64,
    #[prost(message, optional, tag = "2")]
    pub preferred: Option<Policy>,
    #[prost(message, optional, tag = "3")]
    pub effective: Option<Policy>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, prost::Enumeration)]
#[repr(i32)]
pub enum OpState {
    NotFound = 0,
    Pending = 1,
    Unknown = 2,
    Completed = 3,
}

#[derive(Clone, PartialEq, Message)]
pub struct OperationStatus {
    #[prost(enumeration = "OpState", tag = "1")]
    pub state: i32,
    #[prost(string, optional, tag = "2")]
    pub stable_id: Option<String>,
    #[prost(enumeration = "ErrorCode", optional, tag = "3")]
    pub error_code: Option<i32>,
}

#[derive(Clone, PartialEq, Message)]
pub struct RequestRange {
    #[prost(uint64, tag = "1")]
    pub start: u64,
    #[prost(uint64, tag = "2")]
    pub end_inclusive: u64,
}

fn valid_policy(policy: &Policy) -> bool {
    Mode::try_from(policy.mode).is_ok()
}

fn valid_stable_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= MAX_STABLE_ID_LEN
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b':')
}

impl CommandV2 {
    fn valid(&self) -> bool {
        match self {
            Self::GetPolicyState(())
            | Self::GetVersionInfo(())
            | Self::GetIdentityInfo(())
            | Self::ListRoomPasskeys(())
            | Self::GetNetStatus(()) => true,
            Self::RedeemDiagnostics(token) => token.len() == FILE_GRANT_TOKEN_LEN,
            Self::RedeemPasskey(raw) => crate::passkey::parse_passkey_input(raw).is_ok(),
            Self::CreateRoomPasskey(req) => {
                req.label.chars().count() <= crate::passkey::MAX_PASSKEY_LABEL_LEN
                    && !req
                        .label
                        .chars()
                        .any(|c| c == '\0' || c == '\r' || c == '\n')
                    && req.ttl_secs <= MAX_PASSKEY_TTL_SECS
            }
            Self::RevokeRoomPasskey(key_id) => {
                key_id.len() == crate::passkey::PASSKEY_KEY_ID_LEN * 2
                    && key_id.bytes().all(|b| b.is_ascii_hexdigit())
            }
            Self::PingPeer(peer_id) => peer_id.len() == 32,
            Self::SetPolicyCas(cas) => cas.policy.as_ref().is_some_and(valid_policy),
            Self::QueryOperation(id) => *id != 0,
            Self::AllocateRequestRange(count) => (1..=MAX_RANGE_ALLOC_COUNT).contains(count),
            Self::IssueFileGrant(req) => {
                matches!(
                    GrantPurpose::try_from(req.purpose),
                    Ok(GrantPurpose::SendSource | GrantPurpose::ReceiveDestination)
                ) && !req.path.is_empty()
                    && req.path.len() <= MAX_GRANT_PATH_LEN
                    && !req.path.contains('\0')
                    && !req.path.contains('\r')
                    && !req.path.contains('\n')
            }
            Self::SetPeerFileGrant(req) => {
                req.peer_id.len() == 32
                    && if req.allow_files {
                        req.ttl_secs <= MAX_FILE_GRANT_TTL_SECS
                    } else {
                        req.ttl_secs == 0
                    }
            }
        }
    }
}

impl EnvelopeV2 {
    fn parse(frame: &[u8], limit: usize) -> Result<Self, ErrorCode> {
        if frame.len() > limit {
            return Err(ErrorCode::InvalidLength);
        }
        let envelope = Self::decode(frame).map_err(|_| ErrorCode::InvalidFrame)?;
        if envelope.version != VERSION_V2 {
            return Err(ErrorCode::UnsupportedVersion);
        }
        // Reject unknown fields, non-canonical varints, and duplicate oneof branches.
        if envelope.request_id == 0 || envelope.encode_to_vec() != frame {
            return Err(ErrorCode::InvalidFrame);
        }
        Ok(envelope)
    }

    pub fn decode_request(frame: &[u8]) -> Result<(u64, CommandV2), ErrorCode> {
        let envelope = Self::parse(frame, MAX_REQUEST_LEN)?;
        match envelope.body {
            Some(BodyV2::Request(RequestV2 { command: Some(cmd) })) if cmd.valid() => {
                Ok((envelope.request_id, cmd))
            }
            _ => Err(ErrorCode::InvalidFrame),
        }
    }

    pub fn decode_response(frame: &[u8]) -> Result<(u64, BodyV2), ErrorCode> {
        let envelope = Self::parse(frame, MAX_RESPONSE_LEN)?;
        let body = envelope.body.ok_or(ErrorCode::InvalidFrame)?;
        let valid = match &body {
            BodyV2::Request(_) => false,
            BodyV2::Error(code) => ErrorCode::try_from(*code).is_ok(),
            BodyV2::PolicyState(st) => {
                st.preferred.as_ref().is_some_and(valid_policy)
                    && st.effective.as_ref().is_some_and(valid_policy)
            }
            BodyV2::OperationStatus(op) => {
                let Ok(state) = OpState::try_from(op.state) else {
                    return Err(ErrorCode::InvalidFrame);
                };
                let sid_ok = op.stable_id.as_deref().is_none_or(valid_stable_id);
                let err_ok = op.error_code.is_none_or(|c| ErrorCode::try_from(c).is_ok());
                let consistent = match state {
                    OpState::NotFound | OpState::Pending | OpState::Unknown => {
                        op.stable_id.is_none() && op.error_code.is_none()
                    }
                    OpState::Completed => true,
                };
                sid_ok && err_ok && consistent
            }
            BodyV2::RequestRange(r) => r.start != 0 && r.end_inclusive >= r.start,
            BodyV2::FileGrant(token) => token.len() == FILE_GRANT_TOKEN_LEN,
            BodyV2::Success(()) => true,
            BodyV2::VersionInfo(v) => {
                crate::version::Component::parse(&v.component).is_some()
                    && crate::version::SemVer::parse(&v.component_version).is_ok()
                    && crate::version::ProtocolRange::new(v.ipc_min, v.ipc_max).is_valid()
                    && ((v.control_api_min == 0 && v.control_api_max == 0)
                        || crate::version::ProtocolRange::new(v.control_api_min, v.control_api_max)
                            .is_valid())
                    && v.update_available
                        .as_deref()
                        .is_none_or(|s| crate::version::SemVer::parse(s).is_ok())
            }
            BodyV2::DiagnosticsText(text) => text.len() <= MAX_DIAGNOSTICS_TEXT_LEN,
            BodyV2::IdentityInfo(info) => {
                info.local_peer_id.len() == 32
                    && info
                        .local_virtual_ip
                        .as_deref()
                        .is_none_or(|s| !s.is_empty() && s.len() <= 64)
                    && info
                        .room_code
                        .as_deref()
                        .is_none_or(|s| s.len() == 6 && s.bytes().all(|b| b.is_ascii_digit()))
                    && info.peer_meta.len() <= MAX_IDENTITY_PEERS
                    && info.peer_meta.iter().all(|pm| {
                        pm.peer_id.len() == 32
                            && pm
                                .virtual_ip
                                .as_deref()
                                .is_none_or(|s| !s.is_empty() && s.len() <= 64)
                    })
            }
            BodyV2::CreatedPasskey(p) => {
                p.key_id_hex.len() == crate::passkey::PASSKEY_KEY_ID_LEN * 2
                    && p.key_id_hex.bytes().all(|b| b.is_ascii_hexdigit())
                    && crate::passkey::PasskeyToken::decode_token(&p.token).is_ok()
                    && crate::passkey::parse_passkey_input(&p.file_document).is_ok()
                    && p.label.chars().count() <= crate::passkey::MAX_PASSKEY_LABEL_LEN
            }
            BodyV2::PasskeyList(list) => {
                list.items.len() <= MAX_PASSKEY_LIST_ITEMS
                    && list.items.iter().all(|item| {
                        item.key_id_hex.len() == crate::passkey::PASSKEY_KEY_ID_LEN * 2
                            && item.key_id_hex.bytes().all(|b| b.is_ascii_hexdigit())
                            && matches!(item.kind.as_str(), "enrollment" | "room")
                            && item.label.chars().count() <= crate::passkey::MAX_PASSKEY_LABEL_LEN
                    })
            }
            BodyV2::PingResult(p) => {
                p.peer_id.len() == 32
                    && super::PathKind::try_from(p.path).is_ok()
                    && p.remote_addr.len() <= 128
            }
            BodyV2::NetStatus(ns) => {
                ns.tun_status.len() <= 256
                    && ns.relay_addr.as_deref().is_none_or(|s| s.len() <= 128)
                    && ns.public_addr.as_deref().is_none_or(|s| s.len() <= 128)
                    && ns.local_addrs.len() <= 32
                    && ns.local_addrs.iter().all(|s| s.len() <= 128)
            }
        };
        if !valid {
            return Err(ErrorCode::InvalidFrame);
        }
        Ok((envelope.request_id, body))
    }
}

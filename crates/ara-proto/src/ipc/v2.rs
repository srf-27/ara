//! Contract 7 v2 extension for concurrent production writes, revisioned Policy CAS,
//! cross-generation operation status queries, and non-overlapping request ID range allocation.
//!
//! C7 v1 frames (`version = 1`, leading bytes `0x08 0x01`) remain unchanged. C7 v2 frames use
//! the same 4-byte big-endian length prefix and canonical Prost encoding with `version = 2`
//! (leading bytes `0x08 0x02`).

use prost::{Message, Oneof};

use super::{MAX_REQUEST_LEN, MAX_RESPONSE_LEN, Mode, Policy};
use crate::ErrorCode;

pub const VERSION_V2: u32 = 2;
pub const MAX_RANGE_ALLOC_COUNT: u32 = 4096;
pub const MAX_STABLE_ID_LEN: usize = 128;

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
    #[prost(oneof = "BodyV2", tags = "3, 4, 5, 6, 7")]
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
}

#[derive(Clone, PartialEq, Message)]
pub struct RequestV2 {
    #[prost(oneof = "CommandV2", tags = "10, 11, 12, 13")]
    pub command: Option<CommandV2>,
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
            Self::GetPolicyState(()) => true,
            Self::SetPolicyCas(cas) => cas.policy.as_ref().is_some_and(valid_policy),
            Self::QueryOperation(id) => *id != 0,
            Self::AllocateRequestRange(count) => (1..=MAX_RANGE_ALLOC_COUNT).contains(count),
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
        };
        if !valid {
            return Err(ErrorCode::InvalidFrame);
        }
        Ok((envelope.request_id, body))
    }
}

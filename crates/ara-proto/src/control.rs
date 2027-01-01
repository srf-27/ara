use bytes::Bytes;
use prost::{Message, Oneof};

use crate::ErrorCode;

#[derive(Clone, PartialEq, Message)]
pub struct ControlMessage {
    #[prost(oneof = "Control", tags = "1, 2, 3, 4")]
    pub body: Option<Control>,
}

#[derive(Clone, PartialEq, Oneof)]
pub enum Control {
    #[prost(message, tag = "1")]
    SessionBind(SessionBind),
    #[prost(uint64, tag = "2")]
    Probe(u64),
    #[prost(uint64, tag = "3")]
    ProbeAck(u64),
    #[prost(enumeration = "ErrorCode", tag = "4")]
    Close(i32),
}

#[derive(Clone, PartialEq, Message)]
pub struct SessionBind {
    #[prost(bytes = "bytes", tag = "1")]
    pub context: Bytes,
    #[prost(bytes = "bytes", tag = "2")]
    pub confirmation: Bytes,
}

/// Shared control-plane capacity limits aligned with v0.2.12 client receive bounds.
pub const MAX_ROOM_MEMBERS: usize = 1024;
pub const MAX_CONTROL_JSON_RESPONSE_BYTES: usize = 256 * 1024;
/// Keeps hex-encoded `SnapshotEnvelopeDto` JSON under `MAX_CONTROL_JSON_RESPONSE_BYTES` (256 KiB).
pub const MAX_CONTROL_SNAPSHOT_WIRE_BYTES: usize = 124 * 1024;
pub const MAX_CANDIDATES_PAGE_LIMIT: usize = 64;

#[derive(Clone, PartialEq, Message)]
pub struct SignedSnapshot {
    #[prost(bytes = "bytes", tag = "1")]
    pub payload: Bytes,
    #[prost(bytes = "bytes", tag = "2")]
    pub signature: Bytes,
}

impl SignedSnapshot {
    pub const MAX_PAYLOAD: usize = 1024 * 1024;
    pub const MAX_LEN: usize = Self::MAX_PAYLOAD + 4 + 2 + 64;

    pub fn decode_frame(frame: Bytes) -> Result<Self, ErrorCode> {
        if frame.len() > Self::MAX_LEN {
            return Err(ErrorCode::InvalidLength);
        }
        let signed = Self::decode(frame).map_err(|_| ErrorCode::InvalidFrame)?;
        if signed.payload.is_empty()
            || signed.payload.len() > Self::MAX_PAYLOAD
            || signed.signature.len() != 64
        {
            return Err(ErrorCode::InvalidLength);
        }
        Ok(signed)
    }
}

#[derive(Clone, PartialEq, Eq, Message)]
pub struct DeniedPeerPair {
    #[prost(bytes = "bytes", tag = "1")]
    pub peer_a: Bytes,
    #[prost(bytes = "bytes", tag = "2")]
    pub peer_b: Bytes,
}

#[derive(Clone, PartialEq, Message)]
pub struct NetworkSnapshot {
    #[prost(bytes = "bytes", tag = "1")]
    pub network_id: Bytes,
    #[prost(uint64, tag = "2")]
    pub version: u64,
    #[prost(uint64, tag = "3")]
    pub expires_at_unix_secs: u64,
    #[prost(message, repeated, tag = "4")]
    pub members: Vec<Member>,
    #[prost(string, optional, tag = "5")]
    pub subnet_cidr: Option<String>,
    #[prost(message, repeated, tag = "6")]
    pub denied_pairs: Vec<DeniedPeerPair>,
}

#[derive(Clone, PartialEq, Message)]
pub struct Member {
    #[prost(bytes = "bytes", tag = "1")]
    pub peer_id: Bytes,
    #[prost(bytes = "bytes", tag = "2")]
    pub virtual_ip: Bytes,
    #[prost(bool, tag = "3")]
    pub allow_files: bool,
}

impl ControlMessage {
    pub const MAX_LEN: usize = 64 * 1024;

    pub fn decode_frame(frame: Bytes) -> Result<Control, ErrorCode> {
        if frame.len() > Self::MAX_LEN {
            return Err(ErrorCode::InvalidLength);
        }
        let message = Self::decode(frame).map_err(|_| ErrorCode::InvalidFrame)?;
        let body = message.body.ok_or(ErrorCode::InvalidFrame)?;
        match &body {
            Control::SessionBind(bind)
                if bind.context.len() != SessionBind::CONTEXT_LEN
                    || bind.confirmation.len() != 16 =>
            {
                Err(ErrorCode::InvalidLength)
            }
            Control::Close(code) if ErrorCode::try_from(*code).is_err() => {
                Err(ErrorCode::InvalidFrame)
            }
            _ => Ok(body),
        }
    }
}

impl SessionBind {
    pub const CONTEXT_LEN: usize = 1 + 16 + 16 + 8 + 8 + 32 + 8 + 32 + 8;
}

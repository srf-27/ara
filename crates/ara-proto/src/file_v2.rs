//! Contract 6 v2 multi-stream file coordination framing.
//!
//! Strictly additive to v1 `crate::file::FileMessage`. Never feed version 2
//! coordination records (tag 10) into the v1 `FileMessage::decode_frame` decoder.

use bytes::{Buf, BufMut, Bytes};
use prost::{Message, Oneof};

use crate::{
    ErrorCode,
    file::{Block, File, FileMessage, HaveRanges, ManifestPage, Offer},
    mux::StreamHeader,
};

pub const MIN_LANES: u8 = 4;
pub const MAX_LANES: u8 = 8;
pub const STREAM_HEADER_LEN: usize = 18;
pub const CHUNKS_PER_PAGE: u64 = 2_048;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CoordStreamHeader {
    pub transfer_id: u64,
    pub attempt: u64,
    pub requested_lanes: u8,
}

impl CoordStreamHeader {
    pub fn validate(&self) -> Result<(), ErrorCode> {
        if self.transfer_id == 0
            || self.attempt == 0
            || !(MIN_LANES..=MAX_LANES).contains(&self.requested_lanes)
        {
            return Err(ErrorCode::InvalidFrame);
        }
        Ok(())
    }

    pub fn encode(&self) -> Result<[u8; STREAM_HEADER_LEN], ErrorCode> {
        self.validate()?;
        let mut out = [0u8; STREAM_HEADER_LEN];
        let mut slice = &mut out[..];
        slice.put_u8(StreamHeader::FileCoord.encode());
        slice.put_u64(self.transfer_id);
        slice.put_u64(self.attempt);
        slice.put_u8(self.requested_lanes);
        Ok(out)
    }

    pub fn decode(mut buf: &[u8]) -> Result<Self, ErrorCode> {
        if buf.len() != STREAM_HEADER_LEN {
            return Err(ErrorCode::InvalidLength);
        }
        if StreamHeader::decode(buf.get_u8())? != StreamHeader::FileCoord {
            return Err(ErrorCode::InvalidFrame);
        }
        let header = Self {
            transfer_id: buf.get_u64(),
            attempt: buf.get_u64(),
            requested_lanes: buf.get_u8(),
        };
        header.validate()?;
        Ok(header)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CoordLaneReply {
    Zero,
    Agreed(u8),
}

impl CoordLaneReply {
    pub fn encode_reply(self, requested_lanes: u8) -> Result<u8, ErrorCode> {
        if !(MIN_LANES..=MAX_LANES).contains(&requested_lanes) {
            return Err(ErrorCode::InvalidFrame);
        }
        match self {
            Self::Zero => Ok(0),
            Self::Agreed(n) if (MIN_LANES..=requested_lanes).contains(&n) => Ok(n),
            Self::Agreed(_) => Err(ErrorCode::InvalidFrame),
        }
    }

    pub fn decode_reply(byte: u8, requested_lanes: u8) -> Result<Self, ErrorCode> {
        if !(MIN_LANES..=MAX_LANES).contains(&requested_lanes) {
            return Err(ErrorCode::InvalidFrame);
        }
        if byte == 0 {
            Ok(Self::Zero)
        } else if (MIN_LANES..=requested_lanes).contains(&byte) {
            Ok(Self::Agreed(byte))
        } else {
            Err(ErrorCode::InvalidFrame)
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DataStreamHeader {
    pub transfer_id: u64,
    pub attempt: u64,
    pub lane: u8,
}

impl DataStreamHeader {
    pub fn validate(&self) -> Result<(), ErrorCode> {
        if self.transfer_id == 0 || self.attempt == 0 || self.lane >= MAX_LANES {
            return Err(ErrorCode::InvalidFrame);
        }
        Ok(())
    }

    pub fn validate_for(
        &self,
        transfer_id: u64,
        attempt: u64,
        agreed_lanes: u8,
    ) -> Result<(), ErrorCode> {
        self.validate()?;
        if agreed_lanes > MAX_LANES
            || self.transfer_id != transfer_id
            || self.attempt != attempt
            || self.lane >= agreed_lanes
        {
            return Err(ErrorCode::InvalidFrame);
        }
        Ok(())
    }

    pub fn encode(&self) -> Result<[u8; STREAM_HEADER_LEN], ErrorCode> {
        self.validate()?;
        let mut out = [0u8; STREAM_HEADER_LEN];
        let mut slice = &mut out[..];
        slice.put_u8(StreamHeader::FileData.encode());
        slice.put_u64(self.transfer_id);
        slice.put_u64(self.attempt);
        slice.put_u8(self.lane);
        Ok(out)
    }

    pub fn decode(mut buf: &[u8]) -> Result<Self, ErrorCode> {
        if buf.len() != STREAM_HEADER_LEN {
            return Err(ErrorCode::InvalidLength);
        }
        if StreamHeader::decode(buf.get_u8())? != StreamHeader::FileData {
            return Err(ErrorCode::InvalidFrame);
        }
        let header = Self {
            transfer_id: buf.get_u64(),
            attempt: buf.get_u64(),
            lane: buf.get_u8(),
        };
        header.validate()?;
        Ok(header)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, prost::Enumeration)]
#[repr(i32)]
pub enum CoordV2Action {
    Pause = 1,
    Resume = 2,
    VerifyExistingProgress = 3,
    FinalVerifyProgress = 4,
}

#[derive(Clone, Copy, PartialEq, Eq, Message)]
pub struct CoordV2Record {
    #[prost(uint32, tag = "1")]
    pub action: u32,
    #[prost(uint64, tag = "2")]
    pub value: u64,
}

impl CoordV2Record {
    pub fn pause() -> Self {
        Self {
            action: CoordV2Action::Pause as u32,
            value: 0,
        }
    }

    pub fn resume() -> Self {
        Self {
            action: CoordV2Action::Resume as u32,
            value: 0,
        }
    }

    pub fn verify_existing_progress(bytes: u64) -> Self {
        Self {
            action: CoordV2Action::VerifyExistingProgress as u32,
            value: bytes,
        }
    }

    pub fn final_verify_progress(bytes: u64) -> Self {
        Self {
            action: CoordV2Action::FinalVerifyProgress as u32,
            value: bytes,
        }
    }

    pub fn action_enum(&self) -> Result<CoordV2Action, ErrorCode> {
        let raw = i32::try_from(self.action).map_err(|_| ErrorCode::InvalidFrame)?;
        CoordV2Action::try_from(raw).map_err(|_| ErrorCode::InvalidFrame)
    }

    pub fn validate(&self) -> Result<CoordV2Action, ErrorCode> {
        let action = self.action_enum()?;
        match action {
            CoordV2Action::Pause | CoordV2Action::Resume => {
                if self.value != 0 {
                    return Err(ErrorCode::InvalidFrame);
                }
            }
            CoordV2Action::VerifyExistingProgress | CoordV2Action::FinalVerifyProgress => {
                if self.value == 0 {
                    return Err(ErrorCode::InvalidFrame);
                }
            }
        }
        Ok(action)
    }
}

#[derive(Clone, PartialEq, Message)]
struct RawCoordEnvelope {
    #[prost(uint64, tag = "1")]
    transfer_id: u64,
    #[prost(oneof = "RawCoordBody", tags = "2, 3, 4, 5, 6, 7, 8, 9, 10")]
    body: Option<RawCoordBody>,
}

#[derive(Clone, PartialEq, Oneof)]
enum RawCoordBody {
    #[prost(message, tag = "2")]
    Offer(Offer),
    #[prost(message, tag = "3")]
    Accept(()),
    #[prost(message, tag = "4")]
    ManifestPage(ManifestPage),
    #[prost(message, tag = "5")]
    HaveRanges(HaveRanges),
    #[prost(uint64, tag = "6")]
    FileCredit(u64),
    #[prost(message, tag = "7")]
    Block(Block),
    #[prost(message, tag = "8")]
    Complete(()),
    #[prost(enumeration = "ErrorCode", tag = "9")]
    Cancel(i32),
    #[prost(message, tag = "10")]
    V2(CoordV2Record),
}

#[derive(Clone, Debug, PartialEq)]
pub enum CoordFrame {
    V1(FileMessage),
    V2 {
        transfer_id: u64,
        record: CoordV2Record,
    },
}

impl CoordFrame {
    pub fn transfer_id(&self) -> u64 {
        match self {
            Self::V1(msg) => msg.transfer_id,
            Self::V2 { transfer_id, .. } => *transfer_id,
        }
    }

    pub fn encode_body(&self) -> Result<Bytes, ErrorCode> {
        let envelope = match self {
            Self::V1(msg) => {
                msg.validate_fields()?;
                let body = match msg.body.clone().ok_or(ErrorCode::InvalidFrame)? {
                    File::Offer(v) => RawCoordBody::Offer(v),
                    File::Accept(v) => RawCoordBody::Accept(v),
                    File::ManifestPage(v) => RawCoordBody::ManifestPage(v),
                    File::HaveRanges(v) => RawCoordBody::HaveRanges(v),
                    File::FileCredit(v) => RawCoordBody::FileCredit(v),
                    File::Block(v) => RawCoordBody::Block(v),
                    File::Complete(v) => RawCoordBody::Complete(v),
                    File::Cancel(v) => RawCoordBody::Cancel(v),
                };
                RawCoordEnvelope {
                    transfer_id: msg.transfer_id,
                    body: Some(body),
                }
            }
            Self::V2 {
                transfer_id,
                record,
            } => {
                if *transfer_id == 0 {
                    return Err(ErrorCode::InvalidFrame);
                }
                record.validate()?;
                RawCoordEnvelope {
                    transfer_id: *transfer_id,
                    body: Some(RawCoordBody::V2(*record)),
                }
            }
        };
        let len = envelope.encoded_len();
        if len == 0 {
            return Err(ErrorCode::InvalidFrame);
        }
        if len > FileMessage::MAX_LEN {
            return Err(ErrorCode::InvalidLength);
        }
        let mut out = Vec::with_capacity(len);
        envelope
            .encode(&mut out)
            .map_err(|_| ErrorCode::InvalidFrame)?;
        Ok(Bytes::from(out))
    }

    pub fn encode_prefixed(&self) -> Result<Bytes, ErrorCode> {
        let body = self.encode_body()?;
        let mut out = Vec::with_capacity(4 + body.len());
        out.extend_from_slice(&(body.len() as u32).to_be_bytes());
        out.extend_from_slice(&body);
        Ok(Bytes::from(out))
    }

    /// Decode one unprefixed coordination frame body.
    /// Rejects non-canonical Prost bytes (unknown tags, duplicates, mixed oneof,
    /// non-minimal varints, or explicit default `value = 0` on Pause/Resume).
    pub fn decode_body(frame: Bytes, allow_v2: bool) -> Result<Self, ErrorCode> {
        if frame.is_empty() {
            return Err(ErrorCode::InvalidFrame);
        }
        if frame.len() > FileMessage::MAX_LEN {
            return Err(ErrorCode::InvalidLength);
        }
        let raw = RawCoordEnvelope::decode(frame.as_ref()).map_err(|_| ErrorCode::InvalidFrame)?;
        if raw.transfer_id == 0 || raw.encode_to_vec() != frame.as_ref() {
            return Err(ErrorCode::InvalidFrame);
        }
        let body = raw.body.ok_or(ErrorCode::InvalidFrame)?;
        match body {
            RawCoordBody::V2(record) => {
                if !allow_v2 {
                    return Err(ErrorCode::InvalidFrame);
                }
                record.validate()?;
                Ok(Self::V2 {
                    transfer_id: raw.transfer_id,
                    record,
                })
            }
            other => {
                let v1_body = match other {
                    RawCoordBody::Offer(v) => File::Offer(v),
                    RawCoordBody::Accept(v) => File::Accept(v),
                    RawCoordBody::ManifestPage(v) => File::ManifestPage(v),
                    RawCoordBody::HaveRanges(v) => File::HaveRanges(v),
                    RawCoordBody::FileCredit(v) => File::FileCredit(v),
                    RawCoordBody::Block(v) => File::Block(v),
                    RawCoordBody::Complete(v) => File::Complete(v),
                    RawCoordBody::Cancel(v) => File::Cancel(v),
                    RawCoordBody::V2(_) => unreachable!(),
                };
                let msg = FileMessage {
                    transfer_id: raw.transfer_id,
                    body: Some(v1_body),
                };
                msg.validate_fields()?;
                Ok(Self::V1(msg))
            }
        }
    }
}

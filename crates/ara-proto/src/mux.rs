//! Contract 1 v2 production multiplexing framing.
//!
//! Strictly additive to v1: never feed these bytes into v1 `ControlMessage::decode_frame`.

use bytes::{Buf, BufMut, Bytes};
use prost::Message as _;

use crate::{
    ErrorCode, FlowId, OverlayHeader, PathId, PeerId,
    control::{Control, ControlMessage},
};

pub const ALPN_PEER_V2: &[u8] = b"ara-peer/2";
pub const ALPN_PEER_V3: &[u8] = b"ara-peer/3";
/// v3 framing with support for a separately authenticated file connection.
pub const ALPN_PEER_QB: &[u8] = b"ara-peer/3+qb";
pub const ALPN_FILE: &[u8] = b"ara-file/1";
pub const ALPN_TR_V2: &[u8] = b"ara-tr/2";
pub const ALPN_TB_V2: &[u8] = b"ara-tb/2";

pub const MAX_CONTROL_RECORD_LEN: usize = 65_536;
pub const MAX_CANDIDATES_PER_ROUND: usize = 4;
pub const MAX_FEEDBACK_BATCH: usize = 256;

const OP_PROBE: u8 = 0x01;
const OP_CANDIDATES: u8 = 0x02;
const OP_CONFIRM: u8 = 0x03;
const OP_DELIVERY_FEEDBACK: u8 = 0x04;
const OP_VERIFY_REQUEST: u8 = 0x05;
const OP_TR_OVERLAY: u8 = 0x06;

const CANDIDATE_KEY_LEN: usize = 32 + 8;
const CANDIDATES_HEADER_LEN: usize = 1 + 8 + 1 + 1;
const CONFIRM_LEN: usize = 1 + 8 + 1 + CANDIDATE_KEY_LEN;
const BATCH_HEADER_LEN: usize = 1 + 4 + 8 + 2 + 8;
const FEEDBACK_ENTRY_LEN: usize = 34;
const VERIFY_ENTRY_LEN: usize = 24;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum StreamHeader {
    Control = 0x01,
    FileCoord = 0x02,
    FileData = 0x03,
    Split = 0x04,
    BulkStream = 0x05,
    FolderCoord = 0x06,
}

impl StreamHeader {
    pub const fn encode(self) -> u8 {
        self as u8
    }

    pub fn decode(byte: u8) -> Result<Self, ErrorCode> {
        match byte {
            0x01 => Ok(Self::Control),
            0x02 => Ok(Self::FileCoord),
            0x03 => Ok(Self::FileData),
            0x04 => Ok(Self::Split),
            0x05 => Ok(Self::BulkStream),
            0x06 => Ok(Self::FolderCoord),
            _ => Err(ErrorCode::InvalidFrame),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SplitEndpoint {
    V4 { src: [u8; 4], dst: [u8; 4] },
    V6 { src: [u8; 16], dst: [u8; 16] },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SplitOpenHeader {
    pub flow_id: FlowId,
    pub endpoint: SplitEndpoint,
    pub src_port: u16,
    pub dst_port: u16,
}

impl SplitOpenHeader {
    pub const V4_LEN: usize = 18;
    pub const V6_LEN: usize = 42;

    pub fn encode(&self) -> Vec<u8> {
        let cap = match self.endpoint {
            SplitEndpoint::V4 { .. } => Self::V4_LEN,
            SplitEndpoint::V6 { .. } => Self::V6_LEN,
        };
        let mut out = Vec::with_capacity(cap);
        out.put_u8(StreamHeader::Split.encode());
        out.put_u32(self.flow_id.0);
        match self.endpoint {
            SplitEndpoint::V4 { src, dst } => {
                out.put_u8(4);
                out.put_slice(&src);
                out.put_slice(&dst);
            }
            SplitEndpoint::V6 { src, dst } => {
                out.put_u8(6);
                out.put_slice(&src);
                out.put_slice(&dst);
            }
        }
        out.put_u16(self.src_port);
        out.put_u16(self.dst_port);
        out
    }

    pub fn decode(mut buf: &[u8]) -> Result<Self, ErrorCode> {
        let Some(&lead) = buf.first() else {
            return Err(ErrorCode::InvalidLength);
        };
        if StreamHeader::decode(lead)? != StreamHeader::Split {
            return Err(ErrorCode::InvalidFrame);
        }
        if buf.len() < 6 {
            return Err(ErrorCode::InvalidLength);
        }
        buf.advance(1);
        let flow_id = FlowId(buf.get_u32());
        let family = buf.get_u8();
        let endpoint = match family {
            4 => {
                if buf.len() != 4 + 4 + 4 {
                    return Err(ErrorCode::InvalidLength);
                }
                let mut src = [0u8; 4];
                let mut dst = [0u8; 4];
                buf.copy_to_slice(&mut src);
                buf.copy_to_slice(&mut dst);
                SplitEndpoint::V4 { src, dst }
            }
            6 => {
                if buf.len() != 16 + 16 + 4 {
                    return Err(ErrorCode::InvalidLength);
                }
                let mut src = [0u8; 16];
                let mut dst = [0u8; 16];
                buf.copy_to_slice(&mut src);
                buf.copy_to_slice(&mut dst);
                SplitEndpoint::V6 { src, dst }
            }
            _ => return Err(ErrorCode::InvalidFrame),
        };
        let src_port = buf.get_u16();
        let dst_port = buf.get_u16();
        Ok(Self {
            flow_id,
            endpoint,
            src_port,
            dst_port,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SplitOpenReply {
    Ok,
    Err(ErrorCode),
}

impl SplitOpenReply {
    pub fn encode(self) -> Result<u8, ErrorCode> {
        match self {
            Self::Ok => Ok(0),
            Self::Err(ErrorCode::Unspecified) => Err(ErrorCode::InvalidFrame),
            Self::Err(code) => Ok(code as u8),
        }
    }

    pub fn decode(byte: u8) -> Result<Self, ErrorCode> {
        if byte == 0 {
            return Ok(Self::Ok);
        }
        let code = ErrorCode::try_from(i32::from(byte)).map_err(|_| ErrorCode::InvalidFrame)?;
        Ok(Self::Err(code))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum PathPurpose {
    Primary = 1,
    Standby = 2,
    Bulk = 3,
}

impl PathPurpose {
    pub fn decode(byte: u8) -> Result<Self, ErrorCode> {
        match byte {
            1 => Ok(Self::Primary),
            2 => Ok(Self::Standby),
            3 => Ok(Self::Bulk),
            _ => Err(ErrorCode::InvalidFrame),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct CandidateKey {
    pub initiator: PeerId,
    pub path_id: PathId,
}

impl Ord for CandidateKey {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.initiator
            .0
            .cmp(&other.initiator.0)
            .then_with(|| self.path_id.0.cmp(&other.path_id.0))
    }
}

impl PartialOrd for CandidateKey {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum DeliveryOutcome {
    Unknown = 0,
    Arrived = 1,
    Missed = 2,
}

impl DeliveryOutcome {
    pub fn decode(byte: u8) -> Result<Self, ErrorCode> {
        match byte {
            0 => Ok(Self::Unknown),
            1 => Ok(Self::Arrived),
            2 => Ok(Self::Missed),
            _ => Err(ErrorCode::InvalidFrame),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FeedbackPath {
    pub path_id: PathId,
    pub arrival_ns: u64,
    pub outcome: DeliveryOutcome,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FeedbackEntry {
    pub primary: FeedbackPath,
    pub backup: FeedbackPath,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VerifyEntry {
    pub primary: PathId,
    pub backup: PathId,
    pub planned_ns: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ControlRecord {
    Probe(u64),
    ProbeAck(u64),
    Candidates {
        round: u64,
        purpose: PathPurpose,
        items: Vec<CandidateKey>,
    },
    Confirm {
        round: u64,
        purpose: PathPurpose,
        winner: CandidateKey,
    },
    DeliveryFeedback {
        flow_id: FlowId,
        first_seq: u64,
        clock_epoch: u64,
        items: Vec<FeedbackEntry>,
    },
    VerifyRequest {
        flow_id: FlowId,
        first_seq: u64,
        clock_epoch: u64,
        items: Vec<VerifyEntry>,
    },
    TrOverlay(Bytes),
}

/// Validate the 4-byte big-endian control record length prefix before allocating.
pub fn decode_record_len(prefix: [u8; 4]) -> Result<usize, ErrorCode> {
    let len = u32::from_be_bytes(prefix) as usize;
    if !(1..=MAX_CONTROL_RECORD_LEN).contains(&len) {
        return Err(ErrorCode::InvalidLength);
    }
    Ok(len)
}

fn validate_feedback_path(path: FeedbackPath, is_backup: bool) -> Result<(), ErrorCode> {
    if is_backup && path.path_id.0 == 0 {
        if path.arrival_ns != 0 || path.outcome != DeliveryOutcome::Unknown {
            return Err(ErrorCode::InvalidFrame);
        }
        return Ok(());
    }
    if path.path_id.0 == 0 {
        return Err(ErrorCode::InvalidFrame);
    }
    if path.outcome != DeliveryOutcome::Arrived && path.arrival_ns != 0 {
        return Err(ErrorCode::InvalidFrame);
    }
    Ok(())
}

impl ControlRecord {
    pub fn encode_body(&self) -> Result<Vec<u8>, ErrorCode> {
        let mut out = Vec::new();
        match self {
            Self::Probe(id) => {
                if *id == 0 {
                    return Err(ErrorCode::InvalidFrame);
                }
                out.put_u8(OP_PROBE);
                let msg = ControlMessage {
                    body: Some(Control::Probe(*id)),
                };
                out.reserve(msg.encoded_len());
                msg.encode(&mut out).map_err(|_| ErrorCode::InvalidFrame)?;
            }
            Self::ProbeAck(id) => {
                if *id == 0 {
                    return Err(ErrorCode::InvalidFrame);
                }
                out.put_u8(OP_PROBE);
                let msg = ControlMessage {
                    body: Some(Control::ProbeAck(*id)),
                };
                out.reserve(msg.encoded_len());
                msg.encode(&mut out).map_err(|_| ErrorCode::InvalidFrame)?;
            }
            Self::Candidates {
                round,
                purpose,
                items,
            } => {
                if *round == 0 || items.is_empty() || items.len() > MAX_CANDIDATES_PER_ROUND {
                    return Err(ErrorCode::InvalidFrame);
                }
                for (i, item) in items.iter().enumerate() {
                    if item.path_id.0 == 0 || (i > 0 && items[i - 1] >= *item) {
                        return Err(ErrorCode::InvalidFrame);
                    }
                }
                out.reserve(CANDIDATES_HEADER_LEN + items.len() * CANDIDATE_KEY_LEN);
                out.put_u8(OP_CANDIDATES);
                out.put_u64(*round);
                out.put_u8(*purpose as u8);
                out.put_u8(items.len() as u8);
                for item in items {
                    out.put_slice(&item.initiator.0);
                    out.put_u64(item.path_id.0);
                }
            }
            Self::Confirm {
                round,
                purpose,
                winner,
            } => {
                if *round == 0 || winner.path_id.0 == 0 {
                    return Err(ErrorCode::InvalidFrame);
                }
                out.reserve(CONFIRM_LEN);
                out.put_u8(OP_CONFIRM);
                out.put_u64(*round);
                out.put_u8(*purpose as u8);
                out.put_slice(&winner.initiator.0);
                out.put_u64(winner.path_id.0);
            }
            Self::DeliveryFeedback {
                flow_id,
                first_seq,
                clock_epoch,
                items,
            } => {
                if items.is_empty() || items.len() > MAX_FEEDBACK_BATCH {
                    return Err(ErrorCode::InvalidFrame);
                }
                if first_seq.checked_add((items.len() - 1) as u64).is_none() {
                    return Err(ErrorCode::InvalidFrame);
                }
                for item in items {
                    validate_feedback_path(item.primary, false)?;
                    validate_feedback_path(item.backup, true)?;
                    if item.backup.path_id.0 != 0 && item.backup.path_id == item.primary.path_id {
                        return Err(ErrorCode::InvalidFrame);
                    }
                }
                out.reserve(BATCH_HEADER_LEN + items.len() * FEEDBACK_ENTRY_LEN);
                out.put_u8(OP_DELIVERY_FEEDBACK);
                out.put_u32(flow_id.0);
                out.put_u64(*first_seq);
                out.put_u16(items.len() as u16);
                out.put_u64(*clock_epoch);
                for item in items {
                    out.put_u64(item.primary.path_id.0);
                    out.put_u64(item.primary.arrival_ns);
                    out.put_u8(item.primary.outcome as u8);
                    out.put_u64(item.backup.path_id.0);
                    out.put_u64(item.backup.arrival_ns);
                    out.put_u8(item.backup.outcome as u8);
                }
            }
            Self::VerifyRequest {
                flow_id,
                first_seq,
                clock_epoch,
                items,
            } => {
                if items.is_empty() || items.len() > MAX_FEEDBACK_BATCH {
                    return Err(ErrorCode::InvalidFrame);
                }
                if first_seq.checked_add((items.len() - 1) as u64).is_none() {
                    return Err(ErrorCode::InvalidFrame);
                }
                for item in items {
                    if item.primary.0 == 0 || (item.backup.0 != 0 && item.backup == item.primary) {
                        return Err(ErrorCode::InvalidFrame);
                    }
                }
                out.reserve(BATCH_HEADER_LEN + items.len() * VERIFY_ENTRY_LEN);
                out.put_u8(OP_VERIFY_REQUEST);
                out.put_u32(flow_id.0);
                out.put_u64(*first_seq);
                out.put_u16(items.len() as u16);
                out.put_u64(*clock_epoch);
                for item in items {
                    out.put_u64(item.primary.0);
                    out.put_u64(item.backup.0);
                    out.put_u64(item.planned_ns);
                }
            }
            Self::TrOverlay(packet) => {
                OverlayHeader::decode_packet(packet)?;
                let body_len = 1usize
                    .checked_add(packet.len())
                    .ok_or(ErrorCode::InvalidLength)?;
                if body_len > MAX_CONTROL_RECORD_LEN {
                    return Err(ErrorCode::InvalidLength);
                }
                out.reserve(body_len);
                out.put_u8(OP_TR_OVERLAY);
                out.put_slice(packet);
            }
        }
        if !(1..=MAX_CONTROL_RECORD_LEN).contains(&out.len()) {
            return Err(ErrorCode::InvalidLength);
        }
        Ok(out)
    }

    pub fn encode_record(&self) -> Result<Vec<u8>, ErrorCode> {
        let body = self.encode_body()?;
        let mut out = Vec::with_capacity(4 + body.len());
        out.put_u32(body.len() as u32);
        out.put_slice(&body);
        Ok(out)
    }

    pub fn decode_record_body(mut body: &[u8], allow_tr_overlay: bool) -> Result<Self, ErrorCode> {
        if body.is_empty() || body.len() > MAX_CONTROL_RECORD_LEN {
            return Err(ErrorCode::InvalidLength);
        }
        let op = body.get_u8();
        match op {
            OP_PROBE => {
                let ctrl = ControlMessage::decode_frame(Bytes::copy_from_slice(body))?;
                match ctrl {
                    Control::Probe(id) if id > 0 => Ok(Self::Probe(id)),
                    Control::ProbeAck(id) if id > 0 => Ok(Self::ProbeAck(id)),
                    _ => Err(ErrorCode::InvalidFrame),
                }
            }
            OP_CANDIDATES => {
                if 1 + body.len() < CANDIDATES_HEADER_LEN {
                    return Err(ErrorCode::InvalidLength);
                }
                let round = body.get_u64();
                let purpose = PathPurpose::decode(body.get_u8())?;
                let count = usize::from(body.get_u8());
                if round == 0 || count == 0 || count > MAX_CANDIDATES_PER_ROUND {
                    return Err(ErrorCode::InvalidFrame);
                }
                let expected = count
                    .checked_mul(CANDIDATE_KEY_LEN)
                    .ok_or(ErrorCode::InvalidLength)?;
                if body.len() != expected {
                    return Err(ErrorCode::InvalidLength);
                }
                let mut items = Vec::with_capacity(count);
                for i in 0..count {
                    let mut raw_id = [0u8; 32];
                    body.copy_to_slice(&mut raw_id);
                    let path_id = PathId(body.get_u64());
                    let key = CandidateKey {
                        initiator: PeerId(raw_id),
                        path_id,
                    };
                    if path_id.0 == 0 || (i > 0 && items[i - 1] >= key) {
                        return Err(ErrorCode::InvalidFrame);
                    }
                    items.push(key);
                }
                Ok(Self::Candidates {
                    round,
                    purpose,
                    items,
                })
            }
            OP_CONFIRM => {
                if 1 + body.len() != CONFIRM_LEN {
                    return Err(ErrorCode::InvalidLength);
                }
                let round = body.get_u64();
                let purpose = PathPurpose::decode(body.get_u8())?;
                let mut raw_id = [0u8; 32];
                body.copy_to_slice(&mut raw_id);
                let path_id = PathId(body.get_u64());
                if round == 0 || path_id.0 == 0 {
                    return Err(ErrorCode::InvalidFrame);
                }
                Ok(Self::Confirm {
                    round,
                    purpose,
                    winner: CandidateKey {
                        initiator: PeerId(raw_id),
                        path_id,
                    },
                })
            }
            OP_DELIVERY_FEEDBACK => {
                if 1 + body.len() < BATCH_HEADER_LEN {
                    return Err(ErrorCode::InvalidLength);
                }
                let flow_id = FlowId(body.get_u32());
                let first_seq = body.get_u64();
                let count = usize::from(body.get_u16());
                let clock_epoch = body.get_u64();
                if count == 0 || count > MAX_FEEDBACK_BATCH {
                    return Err(ErrorCode::InvalidFrame);
                }
                if first_seq.checked_add((count - 1) as u64).is_none() {
                    return Err(ErrorCode::InvalidFrame);
                }
                let expected = count
                    .checked_mul(FEEDBACK_ENTRY_LEN)
                    .ok_or(ErrorCode::InvalidLength)?;
                if body.len() != expected {
                    return Err(ErrorCode::InvalidLength);
                }
                let mut items = Vec::with_capacity(count);
                for _ in 0..count {
                    let primary = FeedbackPath {
                        path_id: PathId(body.get_u64()),
                        arrival_ns: body.get_u64(),
                        outcome: DeliveryOutcome::decode(body.get_u8())?,
                    };
                    let backup = FeedbackPath {
                        path_id: PathId(body.get_u64()),
                        arrival_ns: body.get_u64(),
                        outcome: DeliveryOutcome::decode(body.get_u8())?,
                    };
                    validate_feedback_path(primary, false)?;
                    validate_feedback_path(backup, true)?;
                    if backup.path_id.0 != 0 && backup.path_id == primary.path_id {
                        return Err(ErrorCode::InvalidFrame);
                    }
                    items.push(FeedbackEntry { primary, backup });
                }
                Ok(Self::DeliveryFeedback {
                    flow_id,
                    first_seq,
                    clock_epoch,
                    items,
                })
            }
            OP_VERIFY_REQUEST => {
                if 1 + body.len() < BATCH_HEADER_LEN {
                    return Err(ErrorCode::InvalidLength);
                }
                let flow_id = FlowId(body.get_u32());
                let first_seq = body.get_u64();
                let count = usize::from(body.get_u16());
                let clock_epoch = body.get_u64();
                if count == 0 || count > MAX_FEEDBACK_BATCH {
                    return Err(ErrorCode::InvalidFrame);
                }
                if first_seq.checked_add((count - 1) as u64).is_none() {
                    return Err(ErrorCode::InvalidFrame);
                }
                let expected = count
                    .checked_mul(VERIFY_ENTRY_LEN)
                    .ok_or(ErrorCode::InvalidLength)?;
                if body.len() != expected {
                    return Err(ErrorCode::InvalidLength);
                }
                let mut items = Vec::with_capacity(count);
                for _ in 0..count {
                    let primary = PathId(body.get_u64());
                    let backup = PathId(body.get_u64());
                    let planned_ns = body.get_u64();
                    if primary.0 == 0 || (backup.0 != 0 && backup == primary) {
                        return Err(ErrorCode::InvalidFrame);
                    }
                    items.push(VerifyEntry {
                        primary,
                        backup,
                        planned_ns,
                    });
                }
                Ok(Self::VerifyRequest {
                    flow_id,
                    first_seq,
                    clock_epoch,
                    items,
                })
            }
            OP_TR_OVERLAY => {
                if !allow_tr_overlay {
                    return Err(ErrorCode::InvalidFrame);
                }
                OverlayHeader::decode_packet(body)?;
                Ok(Self::TrOverlay(Bytes::copy_from_slice(body)))
            }
            _ => Err(ErrorCode::InvalidFrame),
        }
    }
}

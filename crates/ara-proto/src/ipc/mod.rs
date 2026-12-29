//! Contract 7. All u64 values use protobuf uint64. JSON/TypeScript adapters
//! must use canonical unsigned decimal strings, never JS Number.

use bytes::Bytes;
use prost::{Message, Oneof};

use crate::{ErrorCode, VERSION};

pub mod v2;
pub mod v3;

pub const MAX_REQUEST_LEN: usize = 64 * 1024;
pub const MAX_RESPONSE_LEN: usize = 256 * 1024;

#[derive(Clone, PartialEq, Message)]
pub struct Envelope {
    #[prost(uint32, tag = "1")]
    pub version: u32,
    #[prost(uint64, tag = "2")]
    pub request_id: u64,
    #[prost(oneof = "Body", tags = "3, 4, 5, 6, 7, 8, 9")]
    pub body: Option<Body>,
}

#[derive(Clone, PartialEq, Oneof)]
pub enum Body {
    #[prost(message, tag = "3")]
    Request(Request),
    #[prost(message, tag = "4")]
    Success(()),
    #[prost(enumeration = "ErrorCode", tag = "5")]
    Error(i32),
    #[prost(message, tag = "6")]
    Snapshot(Snapshot),
    #[prost(string, tag = "7")]
    RoomCode(String),
    #[prost(uint64, tag = "8")]
    TransferId(u64),
    #[prost(bytes = "bytes", tag = "9")]
    DiagnosticsGrant(Bytes),
}

#[derive(Clone, PartialEq, Message)]
pub struct Request {
    #[prost(
        oneof = "Command",
        tags = "10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25"
    )]
    pub command: Option<Command>,
}

#[derive(Clone, PartialEq, Oneof)]
pub enum Command {
    #[prost(message, tag = "10")]
    GetSnapshot(()),
    #[prost(uint32, tag = "11")]
    SubscribeTelemetry(u32),
    #[prost(uint64, tag = "12")]
    AckTelemetry(u64),
    #[prost(message, tag = "13")]
    UnsubscribeTelemetry(()),
    #[prost(string, tag = "14")]
    CreateRoom(String),
    #[prost(string, tag = "15")]
    JoinRoom(String),
    #[prost(message, tag = "16")]
    LeaveRoom(()),
    #[prost(message, tag = "17")]
    SendFile(SendFile),
    #[prost(message, tag = "18")]
    AcceptFile(AcceptFile),
    #[prost(uint64, tag = "19")]
    DeclineFile(u64),
    #[prost(uint64, tag = "20")]
    PauseTransfer(u64),
    #[prost(uint64, tag = "21")]
    ResumeTransfer(u64),
    #[prost(uint64, tag = "22")]
    CancelTransfer(u64),
    #[prost(message, tag = "23")]
    SetPolicy(Policy),
    #[prost(message, tag = "24")]
    RepairNetwork(()),
    #[prost(message, tag = "25")]
    ExportDiagnostics(()),
}

#[derive(Clone, PartialEq, Message)]
pub struct SendFile {
    #[prost(bytes = "bytes", tag = "1")]
    pub peer_id: Bytes,
    #[prost(bytes = "bytes", tag = "2")]
    pub source_grant: Bytes,
}

#[derive(Clone, PartialEq, Message)]
pub struct AcceptFile {
    #[prost(uint64, tag = "1")]
    pub transfer_id: u64,
    #[prost(bytes = "bytes", tag = "2")]
    pub destination_grant: Bytes,
}

#[derive(Clone, PartialEq, Message)]
pub struct Policy {
    #[prost(enumeration = "Mode", tag = "1")]
    pub mode: i32,
    #[prost(bool, tag = "2")]
    pub tcp_split: bool,
    #[prost(bool, tag = "3")]
    pub redundancy: bool,
    #[prost(uint64, tag = "4")]
    pub file_bytes_per_sec: u64,
    #[prost(bool, tag = "5")]
    pub disable_offload: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, prost::Enumeration)]
#[repr(i32)]
pub enum Mode {
    Auto = 0,
    LowLatency = 1,
    Throughput = 2,
}

#[derive(Clone, PartialEq, Message)]
pub struct Snapshot {
    #[prost(uint64, tag = "1")]
    pub sequence: u64,
    #[prost(string, optional, tag = "2")]
    pub room_name: Option<String>,
    #[prost(message, repeated, tag = "3")]
    pub peers: Vec<PeerStatus>,
    #[prost(message, repeated, tag = "4")]
    pub transfers: Vec<TransferStatus>,
    #[prost(message, optional, tag = "5")]
    pub preferred: Option<Policy>,
    #[prost(message, optional, tag = "6")]
    pub effective: Option<Policy>,
    #[prost(uint64, tag = "7")]
    pub tx_bytes_per_sec: u64,
    #[prost(uint32, tag = "8")]
    pub game_p99_ms: u32,
}

#[derive(Clone, PartialEq, Message)]
pub struct PeerStatus {
    #[prost(bytes = "bytes", tag = "1")]
    pub peer_id: Bytes,
    #[prost(uint64, tag = "2")]
    pub path_id: u64,
    #[prost(enumeration = "PathKind", tag = "3")]
    pub path: i32,
    #[prost(uint32, tag = "4")]
    pub rtt_ms: u32,
    #[prost(uint32, tag = "5")]
    pub jitter_ms: u32,
    #[prost(uint32, tag = "6")]
    pub loss_ppm: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, prost::Enumeration)]
#[repr(i32)]
pub enum PathKind {
    Offline = 0,
    Direct = 1,
    UdpRelay = 2,
    RelayPair = 3,
    TcpRelay = 4,
}

#[derive(Clone, PartialEq, Message)]
pub struct TransferStatus {
    #[prost(uint64, tag = "1")]
    pub transfer_id: u64,
    #[prost(bytes = "bytes", tag = "2")]
    pub peer_id: Bytes,
    #[prost(string, tag = "3")]
    pub display_name: String,
    #[prost(uint64, tag = "4")]
    pub size: u64,
    #[prost(uint64, tag = "5")]
    pub persisted: u64,
    #[prost(uint64, tag = "6")]
    pub bytes_per_sec: u64,
    #[prost(bool, tag = "7")]
    pub incoming: bool,
    #[prost(enumeration = "TransferState", tag = "8")]
    pub state: i32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, prost::Enumeration)]
#[repr(i32)]
pub enum TransferState {
    Offered = 0,
    Active = 1,
    Paused = 2,
    Complete = 3,
    Cancelled = 4,
    Failed = 5,
    Expired = 6,
    Declined = 7,
    Queued = 8,
}

fn room_code(code: &str) -> bool {
    code.len() == 6 && code.bytes().all(|c| c.is_ascii_digit())
}

impl Command {
    fn valid(&self) -> bool {
        match self {
            Self::GetSnapshot(())
            | Self::UnsubscribeTelemetry(())
            | Self::LeaveRoom(())
            | Self::RepairNetwork(())
            | Self::ExportDiagnostics(()) => true,
            Self::SubscribeTelemetry(hz) => matches!(hz, 1 | 2),
            Self::CreateRoom(name) => !name.trim().is_empty(),
            Self::JoinRoom(code) => room_code(code),
            Self::SendFile(file) => file.peer_id.len() == 32 && file.source_grant.len() == 16,
            Self::AcceptFile(file) => file.transfer_id != 0 && file.destination_grant.len() == 16,
            Self::AckTelemetry(id)
            | Self::DeclineFile(id)
            | Self::PauseTransfer(id)
            | Self::ResumeTransfer(id)
            | Self::CancelTransfer(id) => *id != 0,
            Self::SetPolicy(policy) => Mode::try_from(policy.mode).is_ok(),
        }
    }
}

impl Envelope {
    fn parse(frame: &[u8], limit: usize) -> Result<Self, ErrorCode> {
        if frame.len() > limit {
            return Err(ErrorCode::InvalidLength);
        }
        let envelope = Self::decode(frame).map_err(|_| ErrorCode::InvalidFrame)?;
        if envelope.version != u32::from(VERSION) {
            return Err(ErrorCode::UnsupportedVersion);
        }
        // Prost normally drops unknown fields and merges repeated oneofs.
        if envelope.request_id == 0 || envelope.encode_to_vec() != frame {
            return Err(ErrorCode::InvalidFrame);
        }
        Ok(envelope)
    }

    pub fn decode_request(frame: &[u8]) -> Result<(u64, Command), ErrorCode> {
        let envelope = Self::parse(frame, MAX_REQUEST_LEN)?;
        match envelope.body {
            Some(Body::Request(Request { command: Some(cmd) })) if cmd.valid() => {
                Ok((envelope.request_id, cmd))
            }
            _ => Err(ErrorCode::InvalidFrame),
        }
    }

    pub fn decode_response(frame: &[u8]) -> Result<(u64, Body), ErrorCode> {
        let envelope = Self::parse(frame, MAX_RESPONSE_LEN)?;
        let body = envelope.body.ok_or(ErrorCode::InvalidFrame)?;
        let valid = match &body {
            Body::Request(_) => false,
            Body::Success(()) => true,
            Body::Error(code) => ErrorCode::try_from(*code).is_ok(),
            Body::RoomCode(code) => room_code(code),
            Body::TransferId(id) => *id != 0,
            Body::DiagnosticsGrant(grant) => grant.len() == 16,
            Body::Snapshot(s) => {
                s.sequence != 0
                    && s.peers.iter().all(|p| {
                        p.peer_id.len() == 32
                            && PathKind::try_from(p.path).is_ok()
                            && p.loss_ppm <= 1_000_000
                    })
                    && s.transfers.iter().all(|t| {
                        t.transfer_id != 0
                            && t.peer_id.len() == 32
                            && t.persisted <= t.size
                            && TransferState::try_from(t.state).is_ok()
                    })
                    && [&s.preferred, &s.effective]
                        .into_iter()
                        .flatten()
                        .all(|p| Mode::try_from(p.mode).is_ok())
            }
        };
        if !valid {
            return Err(ErrorCode::InvalidFrame);
        }
        Ok((envelope.request_id, body))
    }
}

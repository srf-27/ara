//! Ara zero-I/O wire protocol frames and Contract 7 IPC schema.

pub mod control;
pub mod file;
pub mod file_v2;
pub mod folder;
pub mod ipc;
pub mod mux;
pub mod passkey;
pub mod version;
mod wire;

pub use prost::Message;
pub use wire::{FragmentHeader, OverlayHeader, RelayHeader};

pub const VERSION: u8 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PeerId(pub [u8; 32]);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SessionId(pub [u8; 16]);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PathId(pub u64);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FlowId(pub u32);

#[derive(Debug, Clone, Copy, PartialEq, Eq, prost::Enumeration)]
#[repr(i32)]
pub enum TrafficClass {
    Control = 0,
    Realtime = 1,
    Interactive = 2,
    Bulk = 3,
}

pub type PacketBuffer = bytes::Bytes;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IpPacket {
    pub flow_id: FlowId,
    pub class: TrafficClass,
    pub payload: PacketBuffer,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, prost::Enumeration)]
#[repr(i32)]
pub enum ErrorCode {
    Unspecified = 0,
    InvalidLength = 1,
    UnsupportedVersion = 2,
    InvalidFrame = 3,
    Unauthenticated = 4,
    Forbidden = 5,
    Expired = 6,
    Rollback = 7,
    Replay = 8,
    Crypto = 9,
    Busy = 10,
    NotFound = 11,
}

impl std::fmt::Display for ErrorCode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for ErrorCode {}

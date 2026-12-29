//! Contract 7 v3 extension for calibrated latency, loss, and split traffic telemetry.
//!
//! C7 v1 (`version = 1`, `0x08 0x01`) and v2 (`version = 2`, `0x08 0x02`) remain byte-identical.
//! C7 v3 frames use the same 4-byte big-endian length prefix and canonical Prost encoding with
//! `version = 3` (`0x08 0x03`).

use bytes::Bytes;
use prost::{Message, Oneof};

use super::v2::{MAX_FILE_GRANT_TTL_SECS, MAX_GRANT_PATH_LEN, MAX_IDENTITY_PEERS};
use super::{MAX_REQUEST_LEN, MAX_RESPONSE_LEN, PathKind, TransferState};
use crate::ErrorCode;

pub const VERSION_V3: u32 = 3;
pub const MAX_SUBNET_CIDR_LEN: usize = 64;

#[derive(Clone, PartialEq, Message)]
pub struct EnvelopeV3 {
    #[prost(uint32, tag = "1")]
    pub version: u32,
    #[prost(uint64, tag = "2")]
    pub request_id: u64,
    #[prost(oneof = "BodyV3", tags = "3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13")]
    pub body: Option<BodyV3>,
}

#[derive(Clone, PartialEq, Oneof)]
pub enum BodyV3 {
    #[prost(message, tag = "3")]
    Request(RequestV3),
    #[prost(enumeration = "ErrorCode", tag = "4")]
    Error(i32),
    #[prost(message, tag = "5")]
    MetricsSnapshot(Box<MetricsSnapshot>),
    #[prost(string, tag = "6")]
    RoomCode(String),
    #[prost(message, tag = "7")]
    IdentityInfoV3(IdentityInfoV3),
    #[prost(message, tag = "8")]
    FileGrantBatchResult(FileGrantBatchResult),
    #[prost(bool, tag = "9")]
    LanDiscovery(bool),
    #[prost(bytes = "bytes", tag = "10")]
    FolderGrant(Bytes),
    #[prost(uint64, tag = "11")]
    FolderId(u64),
    #[prost(message, tag = "12")]
    FolderList(FolderList),
    #[prost(message, tag = "13")]
    Success(()),
}

#[derive(Clone, PartialEq, Message)]
pub struct RequestV3 {
    #[prost(
        oneof = "CommandV3",
        tags = "10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20"
    )]
    pub command: Option<CommandV3>,
}

#[derive(Clone, PartialEq, Message)]
pub struct CreateRoomV3 {
    #[prost(string, tag = "1")]
    pub room_name: String,
    #[prost(string, optional, tag = "2")]
    pub subnet_cidr: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, prost::Enumeration)]
#[repr(i32)]
pub enum FileGrantScope {
    SelfDevice = 0,
    Peer = 1,
    AllCurrentMembers = 2,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, prost::Enumeration)]
#[repr(i32)]
pub enum FileGrantTtlMode {
    Timed = 0,
    MembershipLifetime = 1,
    Revoke = 2,
}

#[derive(Clone, PartialEq, Message)]
pub struct SetPeerFileGrantV3 {
    #[prost(enumeration = "FileGrantScope", tag = "1")]
    pub scope: i32,
    #[prost(bytes = "bytes", tag = "2")]
    pub peer_id: Bytes,
    #[prost(bool, tag = "3")]
    pub allow_files: bool,
    #[prost(enumeration = "FileGrantTtlMode", tag = "4")]
    pub mode: i32,
    #[prost(uint64, tag = "5")]
    pub ttl_secs: u64,
}

#[derive(Clone, PartialEq, Message)]
pub struct FileGrantFailure {
    #[prost(bytes = "bytes", tag = "1")]
    pub peer_id: Bytes,
    #[prost(enumeration = "ErrorCode", tag = "2")]
    pub error_code: i32,
}

#[derive(Clone, PartialEq, Message)]
pub struct FileGrantBatchResult {
    #[prost(bytes = "bytes", repeated, tag = "1")]
    pub succeeded: Vec<Bytes>,
    #[prost(message, repeated, tag = "2")]
    pub failed: Vec<FileGrantFailure>,
}

#[derive(Clone, PartialEq, Message)]
pub struct PeerMetaV3 {
    #[prost(bytes = "bytes", tag = "1")]
    pub peer_id: Bytes,
    #[prost(string, optional, tag = "2")]
    pub virtual_ip: Option<String>,
    #[prost(bool, tag = "3")]
    pub allow_files: bool,
    #[prost(uint64, optional, tag = "4")]
    pub file_grant_expires_at_unix_secs: Option<u64>,
    #[prost(bool, tag = "5")]
    pub network_blocked: bool,
}

#[derive(Clone, PartialEq, Message)]
pub struct IdentityInfoV3 {
    #[prost(bytes = "bytes", tag = "1")]
    pub local_peer_id: Bytes,
    #[prost(string, optional, tag = "2")]
    pub local_virtual_ip: Option<String>,
    #[prost(bool, tag = "3")]
    pub local_allow_files: bool,
    #[prost(string, optional, tag = "4")]
    pub room_code: Option<String>,
    #[prost(string, optional, tag = "5")]
    pub subnet_cidr: Option<String>,
    #[prost(bool, tag = "6")]
    pub is_room_owner: bool,
    #[prost(message, repeated, tag = "7")]
    pub peer_meta: Vec<PeerMetaV3>,
    #[prost(bool, tag = "8")]
    pub lan_discovery_enabled: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, prost::Enumeration)]
#[repr(i32)]
pub enum FolderGrantPurpose {
    Unspecified = 0,
    SendFolderRoot = 1,
    ReceiveFolderRoot = 2,
}

#[derive(Clone, PartialEq, Message)]
pub struct IssueFolderGrant {
    #[prost(enumeration = "FolderGrantPurpose", tag = "1")]
    pub purpose: i32,
    #[prost(string, tag = "2")]
    pub path: String,
}

#[derive(Clone, PartialEq, Message)]
pub struct SendFolder {
    #[prost(bytes = "bytes", tag = "1")]
    pub peer_id: Bytes,
    #[prost(bytes = "bytes", tag = "2")]
    pub source_root_grant: Bytes,
}

#[derive(Clone, PartialEq, Message)]
pub struct AcceptFolder {
    #[prost(uint64, tag = "1")]
    pub folder_id: u64,
    #[prost(bytes = "bytes", tag = "2")]
    pub dest_root_grant: Bytes,
}

#[derive(Clone, PartialEq, Eq, Message)]
pub struct FolderStatus {
    #[prost(uint64, tag = "1")]
    pub folder_id: u64,
    #[prost(bytes = "bytes", tag = "2")]
    pub peer_id: Bytes,
    #[prost(string, tag = "3")]
    pub root_name: String,
    #[prost(uint32, tag = "4")]
    pub total_files: u32,
    #[prost(uint32, tag = "5")]
    pub completed_files: u32,
    #[prost(uint32, tag = "6")]
    pub failed_files: u32,
    #[prost(uint64, tag = "7")]
    pub total_bytes: u64,
    #[prost(uint64, tag = "8")]
    pub persisted_bytes: u64,
    #[prost(bool, tag = "9")]
    pub incoming: bool,
    #[prost(enumeration = "TransferState", tag = "10")]
    pub state: i32,
    #[prost(enumeration = "ErrorCode", optional, tag = "11")]
    pub error_code: Option<i32>,
}

#[derive(Clone, PartialEq, Eq, Message)]
pub struct FolderList {
    #[prost(message, repeated, tag = "1")]
    pub folders: Vec<FolderStatus>,
}

#[derive(Clone, PartialEq, Oneof)]
pub enum CommandV3 {
    #[prost(message, tag = "10")]
    GetMetricsSnapshot(()),
    #[prost(message, tag = "11")]
    CreateRoomV3(CreateRoomV3),
    #[prost(message, tag = "12")]
    GetIdentityInfoV3(()),
    #[prost(message, tag = "13")]
    SetPeerFileGrantV3(SetPeerFileGrantV3),
    #[prost(bool, tag = "14")]
    SetLanDiscovery(bool),
    #[prost(message, tag = "15")]
    IssueFolderGrant(IssueFolderGrant),
    #[prost(message, tag = "16")]
    SendFolder(SendFolder),
    #[prost(message, tag = "17")]
    AcceptFolder(AcceptFolder),
    #[prost(uint64, tag = "18")]
    DeclineFolder(u64),
    #[prost(uint64, tag = "19")]
    CancelFolder(u64),
    #[prost(message, tag = "20")]
    ListFolders(()),
}

#[derive(Clone, PartialEq, Eq, Message)]
pub struct PeerPathMetrics {
    #[prost(bytes = "bytes", tag = "1")]
    pub peer_id: Bytes,
    #[prost(uint64, tag = "2")]
    pub path_id: u64,
    #[prost(enumeration = "PathKind", tag = "3")]
    pub path: i32,
    #[prost(uint32, optional, tag = "4")]
    pub current_rtt_ms: Option<u32>,
    #[prost(uint32, tag = "5")]
    pub probe_sample_count: u32,
    #[prost(uint32, tag = "6")]
    pub probe_timeout_count: u32,
    #[prost(uint32, optional, tag = "7")]
    pub probe_timeout_rate_ppm: Option<u32>,
    #[prost(uint32, optional, tag = "8")]
    pub probe_rtt_p50_ms: Option<u32>,
    #[prost(uint32, optional, tag = "9")]
    pub probe_rtt_p95_ms: Option<u32>,
    #[prost(uint32, optional, tag = "10")]
    pub probe_rtt_p99_ms: Option<u32>,
    #[prost(uint32, optional, tag = "11")]
    pub probe_jitter_ms: Option<u32>,
    #[prost(uint32, optional, tag = "12")]
    pub transport_loss_ppm: Option<u32>,
}

/// Calibrated metrics snapshot. Optional values are `None` when no valid sample exists.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct MetricsSnapshot {
    #[prost(uint64, tag = "1")]
    pub room_epoch: u64,
    #[prost(uint32, tag = "2")]
    pub window_secs: u32,

    // Distribution of current RTTs across live primary sessions (distinct from probe/game RTT).
    #[prost(uint32, tag = "3")]
    pub node_rtt_count: u32,
    #[prost(uint32, optional, tag = "4")]
    pub node_rtt_p50_ms: Option<u32>,
    #[prost(uint32, optional, tag = "5")]
    pub node_rtt_p95_ms: Option<u32>,
    #[prost(uint32, optional, tag = "6")]
    pub node_rtt_p99_ms: Option<u32>,

    // Windowed nonce-matched probe RTT across peers/paths (timeouts kept in denominator).
    #[prost(uint32, tag = "7")]
    pub probe_sample_count: u32,
    #[prost(uint32, tag = "8")]
    pub probe_timeout_count: u32,
    #[prost(uint32, optional, tag = "9")]
    pub probe_timeout_rate_ppm: Option<u32>,
    #[prost(uint32, optional, tag = "10")]
    pub probe_rtt_p50_ms: Option<u32>,
    #[prost(uint32, optional, tag = "11")]
    pub probe_rtt_p95_ms: Option<u32>,
    #[prost(uint32, optional, tag = "12")]
    pub probe_rtt_p99_ms: Option<u32>,
    #[prost(uint32, optional, tag = "13")]
    pub probe_jitter_ms: Option<u32>,

    // Sequenced game packet latency (one-way populated only when clock error bound is known).
    #[prost(uint64, tag = "14")]
    pub game_sent_packets: u64,
    #[prost(uint64, tag = "15")]
    pub game_delivered_packets: u64,
    #[prost(uint64, tag = "16")]
    pub game_undelivered_packets: u64,
    #[prost(uint64, tag = "17")]
    pub game_expired_drops: u64,
    #[prost(uint32, optional, tag = "18")]
    pub game_rtt_p50_ms: Option<u32>,
    #[prost(uint32, optional, tag = "19")]
    pub game_rtt_p95_ms: Option<u32>,
    #[prost(uint32, optional, tag = "20")]
    pub game_rtt_p99_ms: Option<u32>,
    #[prost(uint32, optional, tag = "21")]
    pub game_one_way_p50_ms: Option<u32>,
    #[prost(uint32, optional, tag = "22")]
    pub game_one_way_p95_ms: Option<u32>,
    #[prost(uint32, optional, tag = "23")]
    pub game_one_way_p99_ms: Option<u32>,
    #[prost(uint32, optional, tag = "24")]
    pub game_clock_error_bound_ms: Option<u32>,

    // Application payload bytes and rates.
    #[prost(uint64, tag = "25")]
    pub app_tx_bytes: u64,
    #[prost(uint64, tag = "26")]
    pub app_rx_bytes: u64,
    #[prost(uint64, tag = "27")]
    pub app_tx_bps: u64,
    #[prost(uint64, tag = "28")]
    pub app_rx_bps: u64,

    // Tunnel QUIC bytes (summed from per-generation deltas) and rates.
    #[prost(uint64, tag = "29")]
    pub tunnel_primary_tx_bytes: u64,
    #[prost(uint64, tag = "30")]
    pub tunnel_primary_rx_bytes: u64,
    #[prost(uint64, tag = "31")]
    pub tunnel_standby_tx_bytes: u64,
    #[prost(uint64, tag = "32")]
    pub tunnel_standby_rx_bytes: u64,
    #[prost(uint64, tag = "33")]
    pub tunnel_file_tx_bytes: u64,
    #[prost(uint64, tag = "34")]
    pub tunnel_file_rx_bytes: u64,
    #[prost(uint64, tag = "35")]
    pub tunnel_tx_bps: u64,
    #[prost(uint64, tag = "36")]
    pub tunnel_rx_bps: u64,

    // Wire socket bytes and optional OS NIC bytes.
    #[prost(uint64, tag = "37")]
    pub wire_tx_bytes: u64,
    #[prost(uint64, tag = "38")]
    pub wire_rx_bytes: u64,
    #[prost(uint64, tag = "39")]
    pub wire_tx_bps: u64,
    #[prost(uint64, tag = "40")]
    pub wire_rx_bps: u64,
    #[prost(uint64, optional, tag = "41")]
    pub nic_tx_bytes: Option<u64>,
    #[prost(uint64, optional, tag = "42")]
    pub nic_rx_bytes: Option<u64>,
    #[prost(uint64, optional, tag = "43")]
    pub nic_tx_bps: Option<u64>,
    #[prost(uint64, optional, tag = "44")]
    pub nic_rx_bps: Option<u64>,

    // Overhead breakdown.
    #[prost(uint64, tag = "45")]
    pub retransmit_bytes: u64,
    #[prost(uint64, tag = "46")]
    pub redundancy_bytes: u64,
    #[prost(uint64, tag = "47")]
    pub fragment_overhead_bytes: u64,
    #[prost(uint64, tag = "48")]
    pub encapsulation_overhead_bytes: u64,
    #[prost(uint64, tag = "49")]
    pub relay_egress_bytes: u64,

    // Loss breakdown.
    #[prost(uint64, tag = "50")]
    pub transport_sent_packets: u64,
    #[prost(uint64, tag = "51")]
    pub transport_lost_packets: u64,
    #[prost(uint32, optional, tag = "52")]
    pub transport_loss_ppm: Option<u32>,
    #[prost(uint64, tag = "53")]
    pub app_sent_packets: u64,
    #[prost(uint64, tag = "54")]
    pub app_undelivered_packets: u64,
    #[prost(uint32, optional, tag = "55")]
    pub app_undelivered_ppm: Option<u32>,
    #[prost(uint64, tag = "56")]
    pub expired_drop_packets: u64,

    #[prost(message, repeated, tag = "57")]
    pub peers: Vec<PeerPathMetrics>,

    // Per-packet RX and split local-drop breakdown (PERF-01/02 Batch 6C).
    #[prost(uint64, tag = "58")]
    pub app_rx_packets: u64,
    #[prost(uint64, tag = "59")]
    pub tx_local_drop_packets: u64,
    #[prost(uint64, tag = "60")]
    pub rx_reassembly_drop_packets: u64,
    #[prost(uint64, tag = "61")]
    pub rx_tun_write_drop_packets: u64,
}

fn valid_opt_ppm(ppm: Option<u32>) -> bool {
    ppm.is_none_or(|v| v <= 1_000_000)
}

fn valid_peer_metrics(p: &PeerPathMetrics) -> bool {
    p.peer_id.len() == 32
        && PathKind::try_from(p.path).is_ok()
        && valid_opt_ppm(p.probe_timeout_rate_ppm)
        && valid_opt_ppm(p.transport_loss_ppm)
}

fn valid_metrics(m: &MetricsSnapshot) -> bool {
    valid_opt_ppm(m.probe_timeout_rate_ppm)
        && valid_opt_ppm(m.transport_loss_ppm)
        && valid_opt_ppm(m.app_undelivered_ppm)
        && m.peers.len() <= MAX_IDENTITY_PEERS
        && m.peers.iter().all(valid_peer_metrics)
}

fn valid_subnet_str(s: &str) -> bool {
    !s.is_empty() && s.len() <= MAX_SUBNET_CIDR_LEN && !s.contains('\0') && s.trim() == s
}

impl CommandV3 {
    fn valid(&self) -> bool {
        match self {
            Self::GetMetricsSnapshot(())
            | Self::GetIdentityInfoV3(())
            | Self::SetLanDiscovery(_)
            | Self::ListFolders(()) => true,
            Self::CreateRoomV3(req) => {
                !req.room_name.trim().is_empty()
                    && req.subnet_cidr.as_deref().is_none_or(valid_subnet_str)
            }
            Self::SetPeerFileGrantV3(req) => {
                let Ok(scope) = FileGrantScope::try_from(req.scope) else {
                    return false;
                };
                let Ok(mode) = FileGrantTtlMode::try_from(req.mode) else {
                    return false;
                };
                let id_ok = match scope {
                    FileGrantScope::SelfDevice | FileGrantScope::AllCurrentMembers => {
                        req.peer_id.is_empty() || req.peer_id.iter().all(|&b| b == 0)
                    }
                    FileGrantScope::Peer => {
                        req.peer_id.len() == 32 && req.peer_id.iter().any(|&b| b != 0)
                    }
                };
                let mode_ok = match mode {
                    FileGrantTtlMode::Timed => {
                        req.allow_files && req.ttl_secs <= MAX_FILE_GRANT_TTL_SECS
                    }
                    FileGrantTtlMode::MembershipLifetime => req.allow_files && req.ttl_secs == 0,
                    FileGrantTtlMode::Revoke => !req.allow_files && req.ttl_secs == 0,
                };
                id_ok && mode_ok
            }
            Self::IssueFolderGrant(req) => {
                matches!(
                    FolderGrantPurpose::try_from(req.purpose),
                    Ok(FolderGrantPurpose::SendFolderRoot | FolderGrantPurpose::ReceiveFolderRoot)
                ) && !req.path.is_empty()
                    && req.path.len() <= MAX_GRANT_PATH_LEN
                    && !req.path.contains('\0')
            }
            Self::SendFolder(req) => req.peer_id.len() == 32 && req.source_root_grant.len() == 16,
            Self::AcceptFolder(req) => req.folder_id != 0 && req.dest_root_grant.len() == 16,
            Self::DeclineFolder(id) | Self::CancelFolder(id) => *id != 0,
        }
    }
}

fn valid_identity_v3(info: &IdentityInfoV3) -> bool {
    info.local_peer_id.len() == 32
        && info
            .local_virtual_ip
            .as_deref()
            .is_none_or(|s| !s.is_empty() && s.len() <= 64)
        && info
            .room_code
            .as_deref()
            .is_none_or(|s| s.len() == 6 && s.bytes().all(|b| b.is_ascii_digit()))
        && info.subnet_cidr.as_deref().is_none_or(valid_subnet_str)
        && info.peer_meta.len() <= MAX_IDENTITY_PEERS
        && info.peer_meta.iter().all(|pm| {
            pm.peer_id.len() == 32
                && pm
                    .virtual_ip
                    .as_deref()
                    .is_none_or(|s| !s.is_empty() && s.len() <= 64)
        })
}

fn valid_batch_result(res: &FileGrantBatchResult) -> bool {
    res.succeeded.len().saturating_add(res.failed.len()) <= MAX_IDENTITY_PEERS
        && res.succeeded.iter().all(|id| id.len() == 32)
        && res
            .failed
            .iter()
            .all(|f| f.peer_id.len() == 32 && ErrorCode::try_from(f.error_code).is_ok())
}

fn valid_folder_status(f: &FolderStatus) -> bool {
    f.folder_id != 0
        && f.peer_id.len() == 32
        && !f.root_name.is_empty()
        && f.completed_files.saturating_add(f.failed_files) <= f.total_files
        && f.persisted_bytes <= f.total_bytes
        && TransferState::try_from(f.state).is_ok()
        && f.error_code.is_none_or(|c| ErrorCode::try_from(c).is_ok())
}

impl EnvelopeV3 {
    fn parse(frame: &[u8], limit: usize) -> Result<Self, ErrorCode> {
        if frame.len() > limit {
            return Err(ErrorCode::InvalidLength);
        }
        let envelope = Self::decode(frame).map_err(|_| ErrorCode::InvalidFrame)?;
        if envelope.version != VERSION_V3 {
            return Err(ErrorCode::UnsupportedVersion);
        }
        // Reject unknown fields, non-canonical varints, and duplicate oneof branches.
        if envelope.request_id == 0 || envelope.encode_to_vec() != frame {
            return Err(ErrorCode::InvalidFrame);
        }
        Ok(envelope)
    }

    pub fn decode_request(frame: &[u8]) -> Result<(u64, CommandV3), ErrorCode> {
        let envelope = Self::parse(frame, MAX_REQUEST_LEN)?;
        match envelope.body {
            Some(BodyV3::Request(RequestV3 { command: Some(cmd) })) if cmd.valid() => {
                Ok((envelope.request_id, cmd))
            }
            _ => Err(ErrorCode::InvalidFrame),
        }
    }

    pub fn decode_response(frame: &[u8]) -> Result<(u64, BodyV3), ErrorCode> {
        let envelope = Self::parse(frame, MAX_RESPONSE_LEN)?;
        let body = envelope.body.ok_or(ErrorCode::InvalidFrame)?;
        let valid = match &body {
            BodyV3::Request(_) => false,
            BodyV3::Error(code) => ErrorCode::try_from(*code).is_ok(),
            BodyV3::MetricsSnapshot(m) => valid_metrics(m),
            BodyV3::RoomCode(code) => code.len() == 6 && code.bytes().all(|b| b.is_ascii_digit()),
            BodyV3::IdentityInfoV3(info) => valid_identity_v3(info),
            BodyV3::FileGrantBatchResult(res) => valid_batch_result(res),
            BodyV3::LanDiscovery(_) | BodyV3::Success(()) => true,
            BodyV3::FolderGrant(tok) => tok.len() == 16,
            BodyV3::FolderId(id) => *id != 0,
            BodyV3::FolderList(list) => list.folders.iter().all(valid_folder_status),
        };
        if !valid {
            return Err(ErrorCode::InvalidFrame);
        }
        Ok((envelope.request_id, body))
    }
}

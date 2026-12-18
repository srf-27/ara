//! Contract 7 finite frontend DTOs.
//!
//! Frontend callers invoke narrow Tauri commands with these DTOs and never construct
//! raw IPC `Envelope`, `Body`, or `Request` frames. Every Rust `u64` crosses the
//! JSON/TypeScript boundary as a canonical unsigned decimal `string`.

use ara_proto::{ErrorCode as ProtoErrorCode, ipc as proto};
use bytes::Bytes;
use std::{fmt, path::Path};
use ts_rs::TS;

/// Canonical unsigned decimal string representation of a `u64` (`"0"`..=`"18446744073709551615"`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DecimalU64(String);

impl DecimalU64 {
    pub fn parse(input: &str) -> Result<Self, ProtoErrorCode> {
        let valid_syntax = input == "0"
            || (!input.is_empty()
                && !input.starts_with('0')
                && input.bytes().all(|b| b.is_ascii_digit()));
        if !valid_syntax {
            return Err(ProtoErrorCode::InvalidFrame);
        }
        input
            .parse::<u64>()
            .map_err(|_| ProtoErrorCode::InvalidFrame)?;
        Ok(Self(input.to_owned()))
    }

    pub fn parse_nonzero(input: &str) -> Result<Self, ProtoErrorCode> {
        let parsed = Self::parse(input)?;
        if parsed.0 == "0" {
            return Err(ProtoErrorCode::InvalidFrame);
        }
        Ok(parsed)
    }

    pub fn to_u64(&self) -> Result<u64, ProtoErrorCode> {
        Self::parse(&self.0)?;
        self.0
            .parse::<u64>()
            .map_err(|_| ProtoErrorCode::InvalidFrame)
    }

    pub fn to_nonzero_u64(&self) -> Result<u64, ProtoErrorCode> {
        let value = self.to_u64()?;
        if value == 0 {
            return Err(ProtoErrorCode::InvalidFrame);
        }
        Ok(value)
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl From<u64> for DecimalU64 {
    fn from(value: u64) -> Self {
        Self(value.to_string())
    }
}

impl fmt::Display for DecimalU64 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl TS for DecimalU64 {
    type WithoutGenerics = Self;
    type OptionInnerType = Self;

    fn name() -> String {
        "string".to_owned()
    }

    fn inline() -> String {
        "string".to_owned()
    }

    fn inline_flattened() -> String {
        panic!("DecimalU64 cannot be flattened")
    }

    fn decl() -> String {
        panic!("DecimalU64 cannot be declared")
    }

    fn decl_concrete() -> String {
        panic!("DecimalU64 cannot be declared")
    }
}

fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn decode_fixed_hex<const N: usize>(input: &str) -> Result<[u8; N], ProtoErrorCode> {
    if input.len() != N * 2 {
        return Err(ProtoErrorCode::InvalidFrame);
    }
    let hex_val = |b: u8| -> Result<u8, ProtoErrorCode> {
        match b {
            b'0'..=b'9' => Ok(b - b'0'),
            b'a'..=b'f' => Ok(b - b'a' + 10),
            b'A'..=b'F' => Ok(b - b'A' + 10),
            _ => Err(ProtoErrorCode::InvalidFrame),
        }
    };
    let raw = input.as_bytes();
    let mut out = [0u8; N];
    for (idx, slot) in out.iter_mut().enumerate() {
        let hi = hex_val(raw[idx * 2])?;
        let lo = hex_val(raw[idx * 2 + 1])?;
        *slot = (hi << 4) | lo;
    }
    Ok(out)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, TS)]
#[ts(export_to = "generated.ts")]
pub enum ErrorCode {
    Unspecified,
    InvalidLength,
    UnsupportedVersion,
    InvalidFrame,
    Unauthenticated,
    Forbidden,
    Expired,
    Rollback,
    Replay,
    Crypto,
    Busy,
    NotFound,
}

impl From<ProtoErrorCode> for ErrorCode {
    fn from(code: ProtoErrorCode) -> Self {
        match code {
            ProtoErrorCode::Unspecified => Self::Unspecified,
            ProtoErrorCode::InvalidLength => Self::InvalidLength,
            ProtoErrorCode::UnsupportedVersion => Self::UnsupportedVersion,
            ProtoErrorCode::InvalidFrame => Self::InvalidFrame,
            ProtoErrorCode::Unauthenticated => Self::Unauthenticated,
            ProtoErrorCode::Forbidden => Self::Forbidden,
            ProtoErrorCode::Expired => Self::Expired,
            ProtoErrorCode::Rollback => Self::Rollback,
            ProtoErrorCode::Replay => Self::Replay,
            ProtoErrorCode::Crypto => Self::Crypto,
            ProtoErrorCode::Busy => Self::Busy,
            ProtoErrorCode::NotFound => Self::NotFound,
        }
    }
}

impl From<ErrorCode> for ProtoErrorCode {
    fn from(code: ErrorCode) -> Self {
        match code {
            ErrorCode::Unspecified => Self::Unspecified,
            ErrorCode::InvalidLength => Self::InvalidLength,
            ErrorCode::UnsupportedVersion => Self::UnsupportedVersion,
            ErrorCode::InvalidFrame => Self::InvalidFrame,
            ErrorCode::Unauthenticated => Self::Unauthenticated,
            ErrorCode::Forbidden => Self::Forbidden,
            ErrorCode::Expired => Self::Expired,
            ErrorCode::Rollback => Self::Rollback,
            ErrorCode::Replay => Self::Replay,
            ErrorCode::Crypto => Self::Crypto,
            ErrorCode::Busy => Self::Busy,
            ErrorCode::NotFound => Self::NotFound,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, TS)]
#[ts(export_to = "generated.ts")]
pub enum Mode {
    Auto,
    LowLatency,
    Throughput,
}

impl TryFrom<i32> for Mode {
    type Error = ProtoErrorCode;

    fn try_from(raw: i32) -> Result<Self, Self::Error> {
        match proto::Mode::try_from(raw).map_err(|_| ProtoErrorCode::InvalidFrame)? {
            proto::Mode::Auto => Ok(Self::Auto),
            proto::Mode::LowLatency => Ok(Self::LowLatency),
            proto::Mode::Throughput => Ok(Self::Throughput),
        }
    }
}

impl From<Mode> for proto::Mode {
    fn from(mode: Mode) -> Self {
        match mode {
            Mode::Auto => Self::Auto,
            Mode::LowLatency => Self::LowLatency,
            Mode::Throughput => Self::Throughput,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, TS)]
#[ts(export_to = "generated.ts")]
pub enum PathKind {
    Offline,
    Direct,
    UdpRelay,
    RelayPair,
    TcpRelay,
}

impl TryFrom<i32> for PathKind {
    type Error = ProtoErrorCode;

    fn try_from(raw: i32) -> Result<Self, Self::Error> {
        match proto::PathKind::try_from(raw).map_err(|_| ProtoErrorCode::InvalidFrame)? {
            proto::PathKind::Offline => Ok(Self::Offline),
            proto::PathKind::Direct => Ok(Self::Direct),
            proto::PathKind::UdpRelay => Ok(Self::UdpRelay),
            proto::PathKind::RelayPair => Ok(Self::RelayPair),
            proto::PathKind::TcpRelay => Ok(Self::TcpRelay),
        }
    }
}

impl From<PathKind> for proto::PathKind {
    fn from(kind: PathKind) -> Self {
        match kind {
            PathKind::Offline => Self::Offline,
            PathKind::Direct => Self::Direct,
            PathKind::UdpRelay => Self::UdpRelay,
            PathKind::RelayPair => Self::RelayPair,
            PathKind::TcpRelay => Self::TcpRelay,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, TS)]
#[ts(export_to = "generated.ts")]
pub enum TransferState {
    Offered,
    Active,
    Paused,
    Complete,
    Cancelled,
    Failed,
}

impl TryFrom<i32> for TransferState {
    type Error = ProtoErrorCode;

    fn try_from(raw: i32) -> Result<Self, Self::Error> {
        match proto::TransferState::try_from(raw).map_err(|_| ProtoErrorCode::InvalidFrame)? {
            proto::TransferState::Offered => Ok(Self::Offered),
            proto::TransferState::Active => Ok(Self::Active),
            proto::TransferState::Paused => Ok(Self::Paused),
            proto::TransferState::Complete => Ok(Self::Complete),
            proto::TransferState::Cancelled => Ok(Self::Cancelled),
            proto::TransferState::Failed => Ok(Self::Failed),
        }
    }
}

impl From<TransferState> for proto::TransferState {
    fn from(state: TransferState) -> Self {
        match state {
            TransferState::Offered => Self::Offered,
            TransferState::Active => Self::Active,
            TransferState::Paused => Self::Paused,
            TransferState::Complete => Self::Complete,
            TransferState::Cancelled => Self::Cancelled,
            TransferState::Failed => Self::Failed,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, TS)]
#[ts(export_to = "generated.ts")]
pub struct Policy {
    pub mode: Mode,
    pub tcp_split: bool,
    pub redundancy: bool,
    pub file_bytes_per_sec: DecimalU64,
    pub disable_offload: bool,
}

impl TryFrom<proto::Policy> for Policy {
    type Error = ProtoErrorCode;

    fn try_from(value: proto::Policy) -> Result<Self, Self::Error> {
        Ok(Self {
            mode: Mode::try_from(value.mode)?,
            tcp_split: value.tcp_split,
            redundancy: value.redundancy,
            file_bytes_per_sec: DecimalU64::from(value.file_bytes_per_sec),
            disable_offload: value.disable_offload,
        })
    }
}

impl TryFrom<Policy> for proto::Policy {
    type Error = ProtoErrorCode;

    fn try_from(value: Policy) -> Result<Self, Self::Error> {
        Ok(Self {
            mode: proto::Mode::from(value.mode) as i32,
            tcp_split: value.tcp_split,
            redundancy: value.redundancy,
            file_bytes_per_sec: value.file_bytes_per_sec.to_u64()?,
            disable_offload: value.disable_offload,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, TS)]
#[ts(export_to = "generated.ts")]
pub struct PeerStatus {
    pub peer_id: String,
    pub path_id: DecimalU64,
    pub path: PathKind,
    pub rtt_ms: u32,
    pub jitter_ms: u32,
    pub loss_ppm: u32,
}

impl TryFrom<proto::PeerStatus> for PeerStatus {
    type Error = ProtoErrorCode;

    fn try_from(value: proto::PeerStatus) -> Result<Self, Self::Error> {
        if value.peer_id.len() != 32 || value.loss_ppm > 1_000_000 {
            return Err(ProtoErrorCode::InvalidFrame);
        }
        Ok(Self {
            peer_id: encode_hex(&value.peer_id),
            path_id: DecimalU64::from(value.path_id),
            path: PathKind::try_from(value.path)?,
            rtt_ms: value.rtt_ms,
            jitter_ms: value.jitter_ms,
            loss_ppm: value.loss_ppm,
        })
    }
}

impl TryFrom<PeerStatus> for proto::PeerStatus {
    type Error = ProtoErrorCode;

    fn try_from(value: PeerStatus) -> Result<Self, Self::Error> {
        if value.loss_ppm > 1_000_000 {
            return Err(ProtoErrorCode::InvalidFrame);
        }
        let peer = decode_fixed_hex::<32>(&value.peer_id)?;
        Ok(Self {
            peer_id: Bytes::copy_from_slice(&peer),
            path_id: value.path_id.to_u64()?,
            path: proto::PathKind::from(value.path) as i32,
            rtt_ms: value.rtt_ms,
            jitter_ms: value.jitter_ms,
            loss_ppm: value.loss_ppm,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, TS)]
#[ts(export_to = "generated.ts")]
pub struct TransferStatus {
    pub transfer_id: DecimalU64,
    pub peer_id: String,
    pub display_name: String,
    pub size: DecimalU64,
    pub persisted: DecimalU64,
    pub bytes_per_sec: DecimalU64,
    pub incoming: bool,
    pub state: TransferState,
}

impl TryFrom<proto::TransferStatus> for TransferStatus {
    type Error = ProtoErrorCode;

    fn try_from(value: proto::TransferStatus) -> Result<Self, Self::Error> {
        if value.transfer_id == 0 || value.peer_id.len() != 32 || value.persisted > value.size {
            return Err(ProtoErrorCode::InvalidFrame);
        }
        Ok(Self {
            transfer_id: DecimalU64::from(value.transfer_id),
            peer_id: encode_hex(&value.peer_id),
            display_name: value.display_name,
            size: DecimalU64::from(value.size),
            persisted: DecimalU64::from(value.persisted),
            bytes_per_sec: DecimalU64::from(value.bytes_per_sec),
            incoming: value.incoming,
            state: TransferState::try_from(value.state)?,
        })
    }
}

impl TryFrom<TransferStatus> for proto::TransferStatus {
    type Error = ProtoErrorCode;

    fn try_from(value: TransferStatus) -> Result<Self, Self::Error> {
        let transfer_id = value.transfer_id.to_nonzero_u64()?;
        let peer = decode_fixed_hex::<32>(&value.peer_id)?;
        let size = value.size.to_u64()?;
        let persisted = value.persisted.to_u64()?;
        if persisted > size {
            return Err(ProtoErrorCode::InvalidFrame);
        }
        Ok(Self {
            transfer_id,
            peer_id: Bytes::copy_from_slice(&peer),
            display_name: value.display_name,
            size,
            persisted,
            bytes_per_sec: value.bytes_per_sec.to_u64()?,
            incoming: value.incoming,
            state: proto::TransferState::from(value.state) as i32,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, TS)]
#[ts(export_to = "generated.ts")]
pub struct Snapshot {
    pub sequence: DecimalU64,
    pub room_name: Option<String>,
    pub peers: Vec<PeerStatus>,
    pub transfers: Vec<TransferStatus>,
    pub preferred: Option<Policy>,
    pub effective: Option<Policy>,
    pub tx_bytes_per_sec: DecimalU64,
    pub game_p99_ms: u32,
}

impl TryFrom<proto::Snapshot> for Snapshot {
    type Error = ProtoErrorCode;

    fn try_from(value: proto::Snapshot) -> Result<Self, Self::Error> {
        if value.sequence == 0 {
            return Err(ProtoErrorCode::InvalidFrame);
        }
        let peers = value
            .peers
            .into_iter()
            .map(PeerStatus::try_from)
            .collect::<Result<Vec<_>, _>>()?;
        let transfers = value
            .transfers
            .into_iter()
            .map(TransferStatus::try_from)
            .collect::<Result<Vec<_>, _>>()?;
        let preferred = value.preferred.map(Policy::try_from).transpose()?;
        let effective = value.effective.map(Policy::try_from).transpose()?;
        Ok(Self {
            sequence: DecimalU64::from(value.sequence),
            room_name: value.room_name,
            peers,
            transfers,
            preferred,
            effective,
            tx_bytes_per_sec: DecimalU64::from(value.tx_bytes_per_sec),
            game_p99_ms: value.game_p99_ms,
        })
    }
}

impl TryFrom<Snapshot> for proto::Snapshot {
    type Error = ProtoErrorCode;

    fn try_from(value: Snapshot) -> Result<Self, Self::Error> {
        let sequence = value.sequence.to_nonzero_u64()?;
        let peers = value
            .peers
            .into_iter()
            .map(proto::PeerStatus::try_from)
            .collect::<Result<Vec<_>, _>>()?;
        let transfers = value
            .transfers
            .into_iter()
            .map(proto::TransferStatus::try_from)
            .collect::<Result<Vec<_>, _>>()?;
        let preferred = value.preferred.map(proto::Policy::try_from).transpose()?;
        let effective = value.effective.map(proto::Policy::try_from).transpose()?;
        Ok(Self {
            sequence,
            room_name: value.room_name,
            peers,
            transfers,
            preferred,
            effective,
            tx_bytes_per_sec: value.tx_bytes_per_sec.to_u64()?,
            game_p99_ms: value.game_p99_ms,
        })
    }
}

#[derive(Clone, PartialEq, Eq, TS)]
#[ts(export_to = "generated.ts")]
pub struct SendFileRequest {
    pub peer_id: String,
    pub source_grant: String,
}

impl fmt::Debug for SendFileRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SendFileRequest")
            .field("peer_id", &self.peer_id)
            .finish_non_exhaustive()
    }
}

impl TryFrom<SendFileRequest> for proto::SendFile {
    type Error = ProtoErrorCode;

    fn try_from(value: SendFileRequest) -> Result<Self, Self::Error> {
        let peer = decode_fixed_hex::<32>(&value.peer_id)?;
        let grant = decode_fixed_hex::<16>(&value.source_grant)?;
        Ok(Self {
            peer_id: Bytes::copy_from_slice(&peer),
            source_grant: Bytes::copy_from_slice(&grant),
        })
    }
}

#[derive(Clone, PartialEq, Eq, TS)]
#[ts(export_to = "generated.ts")]
pub struct AcceptFileRequest {
    pub transfer_id: DecimalU64,
    pub destination_grant: String,
}

impl fmt::Debug for AcceptFileRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AcceptFileRequest")
            .field("transfer_id", &self.transfer_id)
            .finish_non_exhaustive()
    }
}

impl TryFrom<AcceptFileRequest> for proto::AcceptFile {
    type Error = ProtoErrorCode;

    fn try_from(value: AcceptFileRequest) -> Result<Self, Self::Error> {
        let transfer_id = value.transfer_id.to_nonzero_u64()?;
        let grant = decode_fixed_hex::<16>(&value.destination_grant)?;
        Ok(Self {
            transfer_id,
            destination_grant: Bytes::copy_from_slice(&grant),
        })
    }
}

pub fn export_bindings_to(out_dir: &Path) -> Result<(), ts_rs::ExportError> {
    AcceptFileRequest::export_all_to(out_dir)?;
    ErrorCode::export_all_to(out_dir)?;
    SendFileRequest::export_all_to(out_dir)?;
    Snapshot::export_all_to(out_dir)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn generated_types_dir() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../src/types")
    }

    const REGENERATE: &str = "cargo +1.95.0 test --locked -p ara-desktop --lib dto::tests::regenerate_bindings -- --ignored --exact";

    #[test]
    #[ignore = "explicitly regenerate the checked-in frontend bindings"]
    fn regenerate_bindings() {
        export_bindings_to(&generated_types_dir()).expect("ts-rs DTO export failed");
    }

    #[test]
    fn export_bindings() {
        // ts-rs overwrites its destination on first export. Never verify in the source tree.
        let out_dir = Path::new(env!("OUT_DIR")).join(format!("dto-{}", std::process::id()));
        std::fs::create_dir(&out_dir).expect("create isolated DTO export directory");
        export_bindings_to(&out_dir).expect("ts-rs DTO export failed");
        let path = out_dir.join("generated.ts");
        let generated = std::fs::read_to_string(&path).expect("read exported bindings");
        std::fs::remove_file(path).unwrap();
        std::fs::remove_dir(out_dir).unwrap();

        let checked_in = std::fs::read_to_string(generated_types_dir().join("generated.ts"))
            .unwrap_or_else(|e| panic!("cannot read generated.ts: {e}; run {REGENERATE}"));
        assert_eq!(
            checked_in.replace("\r\n", "\n"),
            generated.replace("\r\n", "\n"),
            "stale generated.ts; run {REGENERATE}"
        );
        assert!(
            !generated.contains("bigint"),
            "Contract 7 forbids bigint in generated DTOs; all u64 fields must be string"
        );
        for expected in [
            "export type AcceptFileRequest =",
            "export type ErrorCode =",
            "export type Mode =",
            "export type PathKind =",
            "export type PeerStatus =",
            "export type Policy =",
            "export type SendFileRequest =",
            "export type Snapshot =",
            "export type TransferState =",
            "export type TransferStatus =",
        ] {
            assert!(generated.contains(expected), "missing {expected}");
        }
    }

    #[test]
    fn decimal_u64_enforces_canonical_unsigned_decimal_strings() {
        assert_eq!(DecimalU64::from(0).as_str(), "0");
        assert_eq!(DecimalU64::from(u64::MAX).as_str(), "18446744073709551615");
        assert_eq!(DecimalU64::parse("0").unwrap().to_u64().unwrap(), 0);
        assert_eq!(
            DecimalU64::parse_nonzero("18446744073709551615")
                .unwrap()
                .to_nonzero_u64()
                .unwrap(),
            u64::MAX
        );
        assert_eq!(
            DecimalU64::parse_nonzero("0"),
            Err(ProtoErrorCode::InvalidFrame)
        );

        for invalid in [
            "",
            "00",
            "01",
            "+1",
            "-1",
            "-0",
            " 1",
            "1 ",
            "1.0",
            "1e5",
            "0x1",
            "18446744073709551616",
        ] {
            assert_eq!(
                DecimalU64::parse(invalid),
                Err(ProtoErrorCode::InvalidFrame),
                "must reject non-canonical u64 string {invalid:?}"
            );
        }
    }

    #[test]
    fn debug_omits_file_grants() {
        let send = SendFileRequest {
            peer_id: "11".repeat(32),
            source_grant: "a1".repeat(16),
        };
        let accept = AcceptFileRequest {
            transfer_id: DecimalU64::from(7),
            destination_grant: "b2".repeat(16),
        };
        for debug in [format!("{send:?}"), format!("{send:#?}")] {
            assert!(!debug.contains("a1a1"));
            assert!(debug.contains(&send.peer_id));
        }
        for debug in [format!("{accept:?}"), format!("{accept:#?}")] {
            assert!(!debug.contains("b2b2"));
            assert!(debug.contains("transfer_id"));
            assert!(debug.contains("\"7\""));
        }
    }

    #[test]
    fn snapshot_and_command_dtos_roundtrip_u64_max_losslessly() {
        let proto_snapshot = proto::Snapshot {
            sequence: u64::MAX,
            room_name: Some("squad-alpha".to_owned()),
            peers: vec![proto::PeerStatus {
                peer_id: Bytes::from(vec![0xaa; 32]),
                path_id: u64::MAX - 1,
                path: proto::PathKind::Direct as i32,
                rtt_ms: 12,
                jitter_ms: 1,
                loss_ppm: 500,
            }],
            transfers: vec![proto::TransferStatus {
                transfer_id: u64::MAX,
                peer_id: Bytes::from(vec![0xbb; 32]),
                display_name: "archive.tar.zst".to_owned(),
                size: u64::MAX,
                persisted: u64::MAX - 42,
                bytes_per_sec: 1_073_741_824,
                incoming: true,
                state: proto::TransferState::Active as i32,
            }],
            preferred: Some(proto::Policy {
                mode: proto::Mode::LowLatency as i32,
                tcp_split: true,
                redundancy: true,
                file_bytes_per_sec: u64::MAX,
                disable_offload: false,
            }),
            effective: None,
            tx_bytes_per_sec: 9_007_199_254_740_993, // 2^53 + 1 (unsafe for JS Number)
            game_p99_ms: 18,
        };

        let dto = Snapshot::try_from(proto_snapshot.clone()).unwrap();
        assert_eq!(dto.sequence.as_str(), "18446744073709551615");
        assert_eq!(dto.tx_bytes_per_sec.as_str(), "9007199254740993");
        assert_eq!(
            dto.transfers[0].persisted.as_str(),
            (u64::MAX - 42).to_string()
        );

        let roundtripped = proto::Snapshot::try_from(dto).unwrap();
        assert_eq!(roundtripped, proto_snapshot);

        let accept = AcceptFileRequest {
            transfer_id: DecimalU64::parse_nonzero("18446744073709551615").unwrap(),
            destination_grant: "00112233445566778899aabbccddeeff".to_owned(),
        };
        let proto_accept = proto::AcceptFile::try_from(accept).unwrap();
        assert_eq!(proto_accept.transfer_id, u64::MAX);
        assert_eq!(proto_accept.destination_grant.len(), 16);
    }
}

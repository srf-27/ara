//! Native u64 models, C7-compatible structures, validation helpers, and overflow-safe formatting.

use serde::{Deserialize, Serialize};

pub const MIB: u64 = 1024 * 1024;
#[cfg(feature = "test-harness")]
pub const SAFETY_LIMIT_BYTES_PER_SEC: u64 = 8 * MIB;
pub const MAX_HISTORY_SAMPLES: usize = 60;
pub const MAX_PATH_CHANGES: usize = 12;
pub const MAX_LOG_ENTRIES: usize = 2_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogLevel {
    Info,
    Warn,
    Error,
}

impl LogLevel {
    pub const fn tag(self) -> &'static str {
        match self {
            Self::Info => "INFO ",
            Self::Warn => "WARN ",
            Self::Error => "ERROR",
        }
    }

    pub const fn color(self, dark_mode: bool) -> egui::Color32 {
        if dark_mode {
            match self {
                Self::Info => egui::Color32::from_rgb(135, 195, 255),
                Self::Warn => egui::Color32::from_rgb(255, 185, 75),
                Self::Error => egui::Color32::from_rgb(255, 105, 97),
            }
        } else {
            match self {
                Self::Info => egui::Color32::from_rgb(0, 95, 185),
                Self::Warn => egui::Color32::from_rgb(175, 90, 0),
                Self::Error => egui::Color32::from_rgb(195, 25, 25),
            }
        }
    }
}

#[derive(Debug, Clone)]
pub struct LogEntry {
    pub time_label: String,
    pub level: LogLevel,
    pub target: &'static str,
    pub message: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum PathKind {
    Direct,
    UdpRelay,
    RelayPair,
    TcpRelay,
    Offline,
}

impl PathKind {
    pub const ALL: [Self; 5] = [
        Self::Direct,
        Self::UdpRelay,
        Self::RelayPair,
        Self::TcpRelay,
        Self::Offline,
    ];

    pub const fn label(self) -> &'static str {
        self.label_i18n(crate::i18n::Language::ZhCn)
    }

    pub const fn label_i18n(self, lang: crate::i18n::Language) -> &'static str {
        match (lang, self) {
            (crate::i18n::Language::ZhCn, Self::Direct) => "直连",
            (crate::i18n::Language::ZhCn, Self::UdpRelay) => "UDP 中继",
            (crate::i18n::Language::ZhCn, Self::RelayPair) => "双中继 R1→R2",
            (crate::i18n::Language::ZhCn, Self::TcpRelay) => "TCP 443 降级",
            (crate::i18n::Language::ZhCn, Self::Offline) => "离线",
            (crate::i18n::Language::EnUs, Self::Direct) => "Direct",
            (crate::i18n::Language::EnUs, Self::UdpRelay) => "UDP Relay",
            (crate::i18n::Language::EnUs, Self::RelayPair) => "Dual Relay",
            (crate::i18n::Language::EnUs, Self::TcpRelay) => "TCP 443",
            (crate::i18n::Language::EnUs, Self::Offline) => "Offline",
        }
    }

    pub const fn color(self, dark_mode: bool) -> egui::Color32 {
        if dark_mode {
            match self {
                Self::Direct => egui::Color32::from_rgb(80, 220, 120),
                Self::UdpRelay => egui::Color32::from_rgb(90, 170, 255),
                Self::RelayPair => egui::Color32::from_rgb(198, 120, 255),
                Self::TcpRelay => egui::Color32::from_rgb(255, 175, 64),
                Self::Offline => egui::Color32::from_rgb(130, 130, 130),
            }
        } else {
            match self {
                Self::Direct => egui::Color32::from_rgb(20, 135, 55),
                Self::UdpRelay => egui::Color32::from_rgb(0, 102, 204),
                Self::RelayPair => egui::Color32::from_rgb(130, 55, 175),
                Self::TcpRelay => egui::Color32::from_rgb(190, 95, 0),
                Self::Offline => egui::Color32::from_rgb(120, 120, 120),
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PolicyMode {
    Auto,
    LowLatency,
    Throughput,
}

impl PolicyMode {
    #[cfg(feature = "test-harness")]
    pub const fn label(self) -> &'static str {
        self.label_i18n(crate::i18n::Language::ZhCn)
    }

    pub const fn label_i18n(self, lang: crate::i18n::Language) -> &'static str {
        match (lang, self) {
            (crate::i18n::Language::ZhCn, Self::Auto) => "自动",
            (crate::i18n::Language::ZhCn, Self::LowLatency) => "低延迟",
            (crate::i18n::Language::ZhCn, Self::Throughput) => "吞吐优先",
            (crate::i18n::Language::EnUs, Self::Auto) => "Auto",
            (crate::i18n::Language::EnUs, Self::LowLatency) => "Low Latency",
            (crate::i18n::Language::EnUs, Self::Throughput) => "Throughput",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Policy {
    pub mode: PolicyMode,
    pub tcp_split: bool,
    pub redundancy: bool,
    pub file_bytes_per_sec: u64,
    pub disable_offload: bool,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            mode: PolicyMode::Auto,
            tcp_split: true,
            redundancy: true,
            file_bytes_per_sec: 0,
            disable_offload: false,
        }
    }
}

#[cfg(feature = "test-harness")]
impl Policy {
    /// Simulated effective policy for local demo mode.
    pub fn simulated_effective(self) -> Self {
        let cap = if self.file_bytes_per_sec > 0
            && self.file_bytes_per_sec < SAFETY_LIMIT_BYTES_PER_SEC
        {
            self.file_bytes_per_sec
        } else {
            SAFETY_LIMIT_BYTES_PER_SEC
        };
        Self {
            mode: self.mode,
            tcp_split: self.tcp_split && self.mode != PolicyMode::LowLatency,
            redundancy: false,
            disable_offload: true,
            file_bytes_per_sec: cap,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TransferState {
    Offered,
    Active,
    Paused,
    Complete,
    Cancelled,
    Failed,
    Expired,
    Declined,
    Queued,
}

impl TransferState {
    pub const fn label_i18n(self, lang: crate::i18n::Language) -> &'static str {
        match (lang, self) {
            (crate::i18n::Language::ZhCn, Self::Offered) => "待接受",
            (crate::i18n::Language::ZhCn, Self::Active) => "传输中",
            (crate::i18n::Language::ZhCn, Self::Paused) => "已暂停",
            (crate::i18n::Language::ZhCn, Self::Complete) => "已完成",
            (crate::i18n::Language::ZhCn, Self::Cancelled) => "已取消",
            (crate::i18n::Language::ZhCn, Self::Failed) => "失败",
            (crate::i18n::Language::ZhCn, Self::Expired) => "已过期",
            (crate::i18n::Language::ZhCn, Self::Declined) => "已拒绝",
            (crate::i18n::Language::ZhCn, Self::Queued) => "排队中",
            (crate::i18n::Language::EnUs, Self::Offered) => "Incoming",
            (crate::i18n::Language::EnUs, Self::Active) => "Active",
            (crate::i18n::Language::EnUs, Self::Paused) => "Paused",
            (crate::i18n::Language::EnUs, Self::Complete) => "Done",
            (crate::i18n::Language::EnUs, Self::Cancelled) => "Cancelled",
            (crate::i18n::Language::EnUs, Self::Failed) => "Failed",
            (crate::i18n::Language::EnUs, Self::Expired) => "Expired",
            (crate::i18n::Language::EnUs, Self::Declined) => "Declined",
            (crate::i18n::Language::EnUs, Self::Queued) => "Queued",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerStatus {
    pub peer_id: [u8; 32],
    pub peer_hex: String,
    pub label: String,
    pub path: PathKind,
    pub path_id: u64,
    pub rtt_ms: u32,
    pub jitter_ms: u32,
    pub loss_ppm: u32,
}

impl PeerStatus {
    /// Deterministically derive a room-scoped virtual overlay IPv4 (`10.100.x.y`) from `peer_id`.
    pub fn virtual_ip(&self) -> String {
        virtual_ip_from_peer_id(&self.peer_id)
    }
}

pub fn virtual_ip_from_peer_id(peer_id: &[u8; 32]) -> String {
    let hi = peer_id[30];
    let lo = peer_id[31];
    // Keep host octet in 2..=254 so 10.100.0.1 remains reserved for local node
    let host = if hi == 0 && lo < 2 {
        (lo.wrapping_add(2)).min(254)
    } else if lo == 0 || lo == 255 {
        2
    } else {
        lo
    };
    format!("10.100.{hi}.{host}")
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PathChange {
    pub sequence: u64,
    pub peer_label: String,
    pub from: PathKind,
    pub to: PathKind,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransferStatus {
    pub transfer_id: u64,
    pub peer_hex: String,
    pub display_name: String,
    pub size: u64,
    pub persisted: u64,
    pub incoming: bool,
    pub state: TransferState,
    pub bytes_per_sec: u64,
}

impl TransferStatus {
    pub fn progress_fraction(&self) -> f32 {
        if self.size == 0 {
            return if self.state == TransferState::Complete {
                1.0
            } else {
                0.0
            };
        }
        (self.persisted.min(self.size) as f64 / self.size as f64) as f32
    }

    pub fn chunks_done_total(&self) -> (u64, u64) {
        let p = transfer_progress(self.size, self.persisted, self.state);
        (p.chunks, p.total.max(1))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Progress {
    pub percent: u64,
    pub chunks: u64,
    pub total: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SortColumn {
    Member,
    Path,
    Latency,
    Jitter,
    Loss,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RateUnit {
    Kib,
    Mib,
}

impl RateUnit {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Kib => "KiB/s",
            Self::Mib => "MiB/s",
        }
    }

    pub const fn multiplier(self) -> u64 {
        match self {
            Self::Kib => 1024,
            Self::Mib => MIB,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum CloseBehavior {
    #[default]
    Ask,
    HideToTray,
    MiniBar,
    Quit,
}

impl CloseBehavior {
    pub const fn label_i18n(self, lang: crate::i18n::Language) -> &'static str {
        match (lang, self) {
            (crate::i18n::Language::ZhCn, Self::Ask) => "每次询问",
            (crate::i18n::Language::ZhCn, Self::HideToTray) => "隐藏到系统托盘",
            (crate::i18n::Language::ZhCn, Self::MiniBar) => "收起为迷你状态条",
            (crate::i18n::Language::ZhCn, Self::Quit) => "直接退出",
            (crate::i18n::Language::EnUs, Self::Ask) => "Ask every time",
            (crate::i18n::Language::EnUs, Self::HideToTray) => "Hide to tray",
            (crate::i18n::Language::EnUs, Self::MiniBar) => "Collapse to mini bar",
            (crate::i18n::Language::EnUs, Self::Quit) => "Quit Ara",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum ReceiveMode {
    #[default]
    Prompt,
    AutoAccept,
}

impl ReceiveMode {
    pub const fn label_i18n(self, lang: crate::i18n::Language) -> &'static str {
        match (lang, self) {
            (crate::i18n::Language::ZhCn, Self::Prompt) => "手动确认后接收",
            (crate::i18n::Language::ZhCn, Self::AutoAccept) => "自动接收（存入默认目录）",
            (crate::i18n::Language::EnUs, Self::Prompt) => "Ask before saving",
            (crate::i18n::Language::EnUs, Self::AutoAccept) => "Auto-accept to folder",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum FileConflictPolicy {
    #[default]
    AutoRename,
    Overwrite,
}

impl FileConflictPolicy {
    pub const fn label_i18n(self, lang: crate::i18n::Language) -> &'static str {
        match (lang, self) {
            (crate::i18n::Language::ZhCn, Self::AutoRename) => "自动重命名（保留原文件）",
            (crate::i18n::Language::ZhCn, Self::Overwrite) => "覆盖同名文件",
            (crate::i18n::Language::EnUs, Self::AutoRename) => "Auto-rename (keep both)",
            (crate::i18n::Language::EnUs, Self::Overwrite) => "Overwrite existing",
        }
    }
}

/// Strictly six ASCII digits, preserving leading zeros.
pub fn valid_room_code(code: &str) -> bool {
    code.len() == 6 && code.bytes().all(|b| b.is_ascii_digit())
}

pub fn normalize_room_code(raw: &str) -> String {
    raw.chars()
        .filter_map(|c| match c {
            '0'..='9' => Some(c),
            '０'..='９' => char::from_u32('0' as u32 + (c as u32 - '０' as u32)),
            _ => None,
        })
        .take(6)
        .collect()
}

pub fn format_room_code_grouped(code: &str) -> String {
    if code.len() == 6 {
        format!("{} {}", &code[..3], &code[3..])
    } else {
        code.to_owned()
    }
}

/// Canonical unsigned decimal `u64` (`"0"` or `[1-9][0-9]*`, no whitespace/sign/leading zero).
pub fn parse_canonical_u64(raw: &str) -> Option<u64> {
    let syntax_ok = raw == "0"
        || (!raw.is_empty() && !raw.starts_with('0') && raw.bytes().all(|b| b.is_ascii_digit()));
    if !syntax_ok {
        return None;
    }
    raw.parse::<u64>().ok()
}

/// Overflow-safe progress and 1 MiB chunk count.
pub fn transfer_progress(size: u64, persisted: u64, state: TransferState) -> Progress {
    let capped = persisted.min(size);
    let percent = if size == 0 {
        if state == TransferState::Complete {
            100
        } else {
            0
        }
    } else {
        ((u128::from(capped) * 100) / u128::from(size)) as u64
    };
    let mib = u128::from(MIB);
    let total = (u128::from(size)).div_ceil(mib) as u64;
    let chunks = if capped == size {
        total
    } else {
        (u128::from(capped) / mib) as u64
    };
    Progress {
        percent,
        chunks,
        total,
    }
}

/// Exact IEC byte formatting (truncates tenths, never rounds up).
pub fn format_iec_bytes(value: u64) -> String {
    const UNITS: [&str; 6] = ["KiB", "MiB", "GiB", "TiB", "PiB", "EiB"];
    if value < 1024 {
        return format!("{value} B");
    }
    let mut scale: u128 = 1024;
    for (idx, unit) in UNITS.iter().enumerate() {
        let next = scale * 1024;
        if idx + 1 == UNITS.len() || u128::from(value) < next {
            let whole = u128::from(value) / scale;
            let rem = u128::from(value) % scale;
            let tenths = (rem * 10) / scale;
            return format!("{whole}.{tenths} {unit}");
        }
        scale = next;
    }
    unreachable!()
}

pub fn format_rate(bytes_per_sec: u64) -> String {
    if bytes_per_sec == 0 {
        "0 B/s".to_owned()
    } else {
        format!("{}/s", format_iec_bytes(bytes_per_sec))
    }
}

pub fn format_loss_ppm(loss_ppm: u32) -> String {
    let pct = loss_ppm as f64 / 10_000.0;
    format!("{pct:.2}%")
}

/// Display byte weight: ASCII counts as 1, non-ASCII (e.g. CJK) counts as 2.
pub fn display_byte_len(s: &str) -> usize {
    s.chars().map(|c| if c.is_ascii() { 1 } else { 2 }).sum()
}

pub fn validate_username(s: &str) -> Result<(), &'static str> {
    let t = s.trim();
    if t.is_empty() {
        return Err("不能为空");
    }
    if !t
        .chars()
        .all(|c| c.is_alphanumeric() || c == '_' || c == '-')
    {
        return Err("仅支持中英文、数字及 _ -");
    }
    if display_byte_len(t) > 16 {
        return Err("超过 16 字节");
    }
    Ok(())
}

pub fn validate_server_name(s: &str) -> Result<(), &'static str> {
    let t = s.trim();
    if t.is_empty() {
        return Err("不能为空");
    }
    if display_byte_len(t) > 16 {
        return Err("超过 16 字节");
    }
    Ok(())
}

pub fn validate_control_url(s: &str) -> Result<(), &'static str> {
    let t = s.trim();
    if t.is_empty() {
        return Ok(());
    }
    if !(t.starts_with("http://") || t.starts_with("https://")) {
        return Err("须以 http:// 或 https:// 开头");
    }
    Ok(())
}

#[cfg(feature = "test-harness")]
pub fn peer_hex_from_index(index: usize) -> ([u8; 32], String, String) {
    let id_val = (index as u64) + 1;
    let mut bytes = [0u8; 32];
    bytes[24..].copy_from_slice(&id_val.to_be_bytes());
    let mut hex = String::with_capacity(64);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut hex, "{b:02x}");
    }
    let label = format!("{id_val:04}");
    (bytes, hex, label)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn control_url_allows_empty_for_standalone_mode() {
        assert_eq!(validate_control_url(""), Ok(()));
        assert_eq!(validate_control_url("   "), Ok(()));
        assert_eq!(validate_control_url("http://127.0.0.1:8080"), Ok(()));
        assert_eq!(validate_control_url("https://ctrl.example.com"), Ok(()));
        assert!(validate_control_url("ftp://example.com").is_err());
    }

    #[test]
    fn room_code_and_progress_helpers() {
        assert_eq!(normalize_room_code("０１２-3459"), "012345");
        assert!(valid_room_code("001234"));
        assert!(!valid_room_code("12345"));
        assert_eq!(parse_canonical_u64("0"), Some(0));
        assert_eq!(parse_canonical_u64("01"), None);
        assert_eq!(parse_canonical_u64("42"), Some(42));
        assert_eq!(format_iec_bytes(1536), "1.5 KiB");
        assert_eq!(
            transfer_progress(2 * MIB, MIB, TransferState::Active),
            Progress {
                percent: 50,
                chunks: 1,
                total: 2,
            }
        );
    }
}

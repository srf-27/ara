//! Unified production backend bridging live C7 v1+v2 IPC (`LiveC7Driver` + `OwnedDaemon`)
//! and local interactive Demo mode (`--dev` or Launcher demo button).

mod actions;
#[cfg(feature = "test-harness")]
mod demo;
mod diagnostics;
mod live;
mod updater;

pub use actions::{PasskeyPreview, TransferAction};
#[cfg(feature = "test-harness")]
pub use demo::DemoDataset;
pub use diagnostics::{ControlProbeState, DiagnosticsState};
pub use updater::{UpdatePhase, UpdateUiState};

use std::collections::{HashMap, HashSet, VecDeque};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, atomic::AtomicBool};

use ara_proto::{
    ipc::{v2::NetStatus, v3::MetricsSnapshot},
    version::ProtocolRange,
};

use crate::i18n::{Language, detect_system_language};
#[cfg(any(target_os = "linux", windows))]
use crate::launcher::OwnedDaemon;
#[cfg(any(target_os = "linux", windows))]
use crate::live_driver::{LiveC7Driver, LiveEndpoint};
use crate::model::{
    CloseBehavior, FileConflictPolicy, LogEntry, LogLevel, MAX_HISTORY_SAMPLES, MAX_PATH_CHANGES,
    MIB, PathChange, PathKind, PeerStatus, Policy, RateUnit, ReceiveMode, SortColumn,
    TransferStatus, validate_control_url, validate_server_name, validate_username,
};
use crate::prefs::UiPrefs;
use diagnostics::format_wall_clock_now;
#[cfg(any(target_os = "linux", windows))]
use live::DaemonLaunchResult;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AppScene {
    Offline,
    StartingDaemon,
    Lobby,
    InRoom,
    Reconnecting,
    Error,
}

impl AppScene {
    pub const fn label(self) -> &'static str {
        self.label_i18n(Language::ZhCn)
    }

    pub const fn label_i18n(self, lang: Language) -> &'static str {
        match (lang, self) {
            (Language::ZhCn, Self::Offline) => "未连接",
            (Language::ZhCn, Self::StartingDaemon) => "正在启动",
            (Language::ZhCn, Self::Lobby) => "大厅",
            (Language::ZhCn, Self::InRoom) => "已连接",
            (Language::ZhCn, Self::Reconnecting) => "正在重连",
            (Language::ZhCn, Self::Error) => "连接异常",
            (Language::EnUs, Self::Offline) => "Offline",
            (Language::EnUs, Self::StartingDaemon) => "Starting",
            (Language::EnUs, Self::Lobby) => "Lobby",
            (Language::EnUs, Self::InRoom) => "Connected",
            (Language::EnUs, Self::Reconnecting) => "Reconnecting",
            (Language::EnUs, Self::Error) => "Error",
        }
    }

    pub const fn is_frozen(self) -> bool {
        matches!(self, Self::Reconnecting | Self::Error)
    }
}

type PeerIndexCache = Option<(u64, String, Option<PathKind>, SortColumn, bool, Vec<usize>)>;

pub const MAX_DESKTOP_SEND_QUEUE: usize = 64;

pub struct AppBackend {
    #[cfg(feature = "test-harness")]
    pub dev_mode: bool,
    #[cfg(feature = "test-harness")]
    pub demo_mode: bool,
    pub scene: AppScene,

    // Persistent user preferences
    pub prefs: UiPrefs,

    // Editable fields with non-empty revert protection
    pub local_username: String,
    last_valid_username: String,
    pub server_name: String,
    last_valid_server_name: String,
    pub control_url: String,
    last_valid_control_url: String,
    pub authority_peer_id: Option<String>,
    pub authority_peer_id_input: String,
    pub authority_peer_id_error: Option<String>,
    pub daemon_config_dirty: bool,
    pub custom_state_dir: Option<PathBuf>,

    // Identity & runtime state
    pub local_peer_hex: String,
    local_virtual_ip: Option<String>,
    pub local_allow_files: bool,
    pub lan_discovery_enabled: bool,
    pub allow_exit: bool,
    pub app_route_mode: u32,
    pub exit_peer_id: Option<[u8; 32]>,
    pub dns_via_exit: bool,
    pub app_route_paths: Vec<String>,
    pub app_route_detail: Option<String>,
    pub app_route_dirty: bool,
    pub extra_lan_ports_input: String,
    pub allow_mdns: bool,
    pub lan_cfg_dirty: bool,
    pub room_subnet_cidr: Option<String>,
    pub peer_virtual_ips: HashMap<[u8; 32], String>,
    pub peer_network_blocked: HashMap<[u8; 32], bool>,
    pub peer_exit_capable: HashSet<[u8; 32]>,
    exit_pref_reapplied_gen: u64,
    lan_prefs_reapplied_key: Option<(u64, String)>,
    app_prefs_reapplied_key: Option<(u64, String)>,
    pub daemon_pid: Option<u64>,
    pub daemon_version: Option<String>,
    pub daemon_ipc_range: Option<ProtocolRange>,
    pub daemon_update_available: Option<String>,
    pub sequence: u64,
    pub policy_revision: Option<u64>,
    pub room_name: Option<String>,
    pub room_code: String,
    pub is_room_owner: bool,
    pub game_p99_ms: u32,
    pub tx_bytes_per_sec: u64,
    pub metrics: Option<MetricsSnapshot>,
    pub preferred: Policy,
    pub effective: Policy,
    last_synced_rate: Option<u64>,

    // Live driver + owned daemon
    #[cfg(any(target_os = "linux", windows))]
    owned_daemon: Option<OwnedDaemon>,
    #[cfg(any(target_os = "linux", windows))]
    live_driver: Option<LiveC7Driver>,
    #[cfg(any(target_os = "linux", windows))]
    daemon_launch_rx: Option<std::sync::mpsc::Receiver<DaemonLaunchResult>>,
    #[cfg(any(target_os = "linux", windows))]
    last_live_target: Option<(u64, LiveEndpoint)>,
    external_daemon: bool,
    stop_shared_on_exit: bool,
    connection_generation: u64,
    auto_reconnect_attempted: bool,
    auto_accepted_transfers: HashSet<u64>,
    notified_offers: HashSet<u64>,
    pub offer_first_seen: HashMap<u64, f64>,
    pub pending_offer_alert: Option<String>,

    // Peers & Transfers
    pub peers: Vec<PeerStatus>,
    pub peer_acl: HashMap<[u8; 32], bool>,
    pub peer_switch_notes: HashMap<[u8; 32], String>,
    pub transfers: Vec<TransferStatus>,
    pub saved_transfer_paths: HashMap<u64, PathBuf>,
    pub outbound_send_queue: VecDeque<([u8; 32], PathBuf)>,
    last_send_pump_seq: Option<u64>,
    pub p99_history: VecDeque<Option<u32>>,
    pub path_changes: VecDeque<PathChange>,

    // UI selection / filters / modals
    pub selected_peer_id: Option<[u8; 32]>,
    pub search_query: String,
    pub path_filter: Option<PathKind>,
    pub sort_col: SortColumn,
    pub sort_asc: bool,
    peer_index_cache: std::cell::RefCell<PeerIndexCache>,
    peer_cache_gen: u64,
    #[cfg(feature = "test-harness")]
    pub demo_dataset: DemoDataset,

    // Lobby / Create room / Policy inputs
    pub join_code_input: String,
    pub join_error: Option<String>,
    pending_join_code: Option<String>,
    pub expired_favorite_codes: HashSet<String>,
    pub replace_favorite_code: Option<String>,
    pub create_room_name: String,
    pub create_room_subnet: String,
    pub create_room_error: Option<String>,
    pub rate_input: String,
    pub rate_unit: RateUnit,
    pub rate_error: Option<String>,
    pub pending_cancel_transfer: Option<u64>,
    pub last_error: Option<String>,

    // Logs & Toast
    pub logs: VecDeque<LogEntry>,
    pub log_filter_level: Option<LogLevel>,
    pub log_search: String,
    pub log_auto_scroll: bool,
    pub log_wrap: bool,
    pub toast_msg: Option<(String, f64)>,

    // Diagnostics & Self-update
    pub diagnostics: DiagnosticsState,
    pub update_state: Arc<Mutex<UpdateUiState>>,
    pub auto_update_checked: bool,
    pub(crate) update_prompt_pending: Arc<AtomicBool>,
    pub(crate) exit_requested: Arc<AtomicBool>,

    // Server enrollment passkey quick-connect, Ping & live NetStatus
    pub passkey_input: String,
    pub passkey_preview: Option<PasskeyPreview>,
    pub passkey_error: Option<String>,
    pub peer_ping_results: HashMap<[u8; 32], (u32, PathKind)>,
    pub net_status: Option<NetStatus>,

    // Demo simulation clock (test-harness only)
    #[cfg(feature = "test-harness")]
    pub sim_running: bool,
    #[cfg(feature = "test-harness")]
    last_tick_secs: f64,
    #[cfg(feature = "test-harness")]
    next_transfer_id: u64,
    #[cfg(feature = "test-harness")]
    rng_state: u64,
}

#[inline]
pub(crate) fn parse_peer_hex_32(hex: &str) -> Option<[u8; 32]> {
    let s = hex.trim();
    if s.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, slot) in out.iter_mut().enumerate() {
        *slot = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(out)
}

impl AppBackend {
    #[inline]
    pub(crate) const fn is_demo_mode(&self) -> bool {
        #[cfg(feature = "test-harness")]
        {
            self.demo_mode
        }
        #[cfg(not(feature = "test-harness"))]
        {
            false
        }
    }

    pub fn new(#[allow(unused_variables)] dev_mode: bool) -> Self {
        let prefs = UiPrefs::load();
        let username = prefs.username.clone();
        let server_name = prefs.server_name.clone();
        let control_url = prefs.control_url.clone();
        let auth_input = prefs.authority_peer_id.trim().to_owned();
        let authority_peer_id = (!auth_input.is_empty()).then_some(auth_input.clone());
        let saved_app_route_mode = prefs.app_route_mode;
        let saved_app_route_paths = prefs.app_route_paths.clone();
        let saved_exit_peer_id = prefs.exit_peer_hex.as_deref().and_then(parse_peer_hex_32);
        let saved_dns_via_exit = prefs.dns_via_exit;
        let saved_allow_exit = prefs.allow_exit;
        let saved_extra_lan_ports = prefs.extra_lan_ports.clone();
        let saved_allow_mdns = prefs.allow_mdns;
        let preferred = Policy::default();
        let effective = preferred;

        let mut backend = Self {
            #[cfg(feature = "test-harness")]
            dev_mode,
            #[cfg(feature = "test-harness")]
            demo_mode: false,
            scene: AppScene::Offline,
            prefs,
            local_username: username.clone(),
            last_valid_username: username,
            server_name: server_name.clone(),
            last_valid_server_name: server_name,
            control_url: control_url.clone(),
            last_valid_control_url: control_url,
            authority_peer_id,
            authority_peer_id_input: auth_input,
            authority_peer_id_error: None,
            daemon_config_dirty: false,
            custom_state_dir: None,
            local_peer_hex: String::new(),
            local_virtual_ip: None,
            local_allow_files: false,
            lan_discovery_enabled: false,
            allow_exit: saved_allow_exit,
            app_route_mode: saved_app_route_mode,
            exit_peer_id: saved_exit_peer_id,
            dns_via_exit: saved_dns_via_exit,
            app_route_paths: saved_app_route_paths,
            app_route_detail: None,
            app_route_dirty: false,
            extra_lan_ports_input: saved_extra_lan_ports,
            allow_mdns: saved_allow_mdns,
            lan_cfg_dirty: false,
            room_subnet_cidr: None,
            peer_virtual_ips: HashMap::new(),
            peer_network_blocked: HashMap::new(),
            peer_exit_capable: HashSet::new(),
            exit_pref_reapplied_gen: 0,
            lan_prefs_reapplied_key: None,
            app_prefs_reapplied_key: None,
            daemon_pid: None,
            daemon_version: None,
            daemon_ipc_range: None,
            daemon_update_available: None,
            sequence: 0,
            policy_revision: None,
            room_name: None,
            room_code: String::new(),
            is_room_owner: false,
            game_p99_ms: 0,
            tx_bytes_per_sec: 0,
            metrics: None,
            preferred,
            effective,
            last_synced_rate: None,
            #[cfg(any(target_os = "linux", windows))]
            owned_daemon: None,
            #[cfg(any(target_os = "linux", windows))]
            live_driver: None,
            #[cfg(any(target_os = "linux", windows))]
            daemon_launch_rx: None,
            #[cfg(any(target_os = "linux", windows))]
            last_live_target: None,
            external_daemon: false,
            stop_shared_on_exit: false,
            connection_generation: 0,
            auto_reconnect_attempted: false,
            auto_accepted_transfers: HashSet::new(),
            notified_offers: HashSet::new(),
            offer_first_seen: HashMap::new(),
            pending_offer_alert: None,
            peers: Vec::new(),
            peer_acl: HashMap::new(),
            peer_switch_notes: HashMap::new(),
            transfers: Vec::new(),
            saved_transfer_paths: HashMap::new(),
            outbound_send_queue: VecDeque::new(),
            last_send_pump_seq: None,
            p99_history: VecDeque::with_capacity(MAX_HISTORY_SAMPLES),
            path_changes: VecDeque::with_capacity(MAX_PATH_CHANGES),
            selected_peer_id: None,
            search_query: String::new(),
            path_filter: None,
            sort_col: SortColumn::Latency,
            sort_asc: true,
            peer_index_cache: std::cell::RefCell::new(None),
            peer_cache_gen: 0,
            #[cfg(feature = "test-harness")]
            demo_dataset: DemoDataset::Normal,
            join_code_input: String::new(),
            join_error: None,
            pending_join_code: None,
            expired_favorite_codes: HashSet::new(),
            replace_favorite_code: None,
            create_room_name: "周末联机室".to_owned(),
            create_room_subnet: String::new(),
            create_room_error: None,
            rate_input: "0".to_owned(),
            rate_unit: RateUnit::Mib,
            rate_error: None,
            pending_cancel_transfer: None,
            last_error: None,
            logs: VecDeque::with_capacity(256),
            log_filter_level: None,
            log_search: String::new(),
            log_auto_scroll: true,
            log_wrap: false,
            toast_msg: None,
            diagnostics: DiagnosticsState::new(),
            update_state: Arc::new(Mutex::new(UpdateUiState::Idle)),
            auto_update_checked: false,
            update_prompt_pending: Arc::new(AtomicBool::new(false)),
            exit_requested: Arc::new(AtomicBool::new(false)),
            passkey_input: String::new(),
            passkey_preview: None,
            passkey_error: None,
            peer_ping_results: HashMap::new(),
            net_status: None,
            #[cfg(feature = "test-harness")]
            sim_running: true,
            #[cfg(feature = "test-harness")]
            last_tick_secs: 0.0,
            #[cfg(feature = "test-harness")]
            next_transfer_id: 9001,
            #[cfg(feature = "test-harness")]
            rng_state: 0x9E37_79B9_7F4A_7C15,
        };

        backend.push_log(
            LogLevel::Info,
            "ara::ui",
            format!(
                "Ara 桌面端就绪（TUN 权限：{}）",
                if backend.diagnostics.tun_elevated {
                    "已具备管理员权限"
                } else {
                    "标准用户权限"
                }
            ),
            0.0,
        );
        backend
    }

    pub fn local_short_id(&self) -> &str {
        if self.local_peer_hex.is_empty() {
            "—"
        } else {
            &self.local_peer_hex[..8.min(self.local_peer_hex.len())]
        }
    }

    pub fn local_virtual_ip(&self) -> Option<&str> {
        self.local_virtual_ip.as_deref()
    }

    pub fn peer_virtual_ip(&self, peer: &PeerStatus) -> String {
        self.peer_virtual_ips
            .get(&peer.peer_id)
            .cloned()
            .unwrap_or_else(|| peer.virtual_ip())
    }

    pub fn probe_p99_ms(&self) -> Option<u32> {
        if let Some(m) = &self.metrics {
            m.probe_rtt_p99_ms
        } else if self.peers.iter().any(|p| p.path != PathKind::Offline) && self.game_p99_ms > 0 {
            Some(self.game_p99_ms)
        } else {
            None
        }
    }

    pub fn language(&self) -> Language {
        self.prefs.language.unwrap_or_else(detect_system_language)
    }

    pub fn toggle_language(&mut self) {
        let next = self.language().toggle();
        self.prefs.language = Some(next);
        self.prefs.save();
    }

    pub fn nat_path_summary(&self) -> (&'static str, bool) {
        self.nat_path_summary_i18n(self.language())
    }

    pub fn nat_path_summary_i18n(&self, lang: Language) -> (&'static str, bool) {
        if self.room_name.is_none() || self.peers.is_empty() {
            return (lang.tr("待检测", "Pending"), false);
        }
        let online: Vec<&PeerStatus> = self
            .peers
            .iter()
            .filter(|p| p.path != PathKind::Offline)
            .collect();
        if online.is_empty() {
            return (lang.tr("无在线对端", "No online peers"), false);
        }
        let direct = online.iter().filter(|p| p.path == PathKind::Direct).count();
        if direct == online.len() {
            (lang.tr("直连畅通", "Direct OK"), true)
        } else if direct > 0 {
            (lang.tr("部分直连", "Partial direct"), true)
        } else {
            (lang.tr("中继回退", "Relayed"), false)
        }
    }

    pub fn commit_username_or_revert(&mut self) {
        if validate_username(&self.local_username).is_ok() {
            let trimmed = self.local_username.trim().to_owned();
            if trimmed != self.last_valid_username && self.scene != AppScene::Offline {
                self.daemon_config_dirty = true;
            }
            self.local_username = trimmed.clone();
            self.last_valid_username = trimmed.clone();
            self.prefs.username = trimmed;
            self.prefs.save();
        } else {
            self.local_username = self.last_valid_username.clone();
        }
    }

    pub fn commit_server_name_or_revert(&mut self) {
        if validate_server_name(&self.server_name).is_ok() {
            let trimmed = self.server_name.trim().to_owned();
            self.server_name = trimmed.clone();
            self.last_valid_server_name = trimmed.clone();
            self.prefs.server_name = trimmed;
            self.prefs.save();
        } else {
            self.server_name = self.last_valid_server_name.clone();
        }
    }

    pub fn commit_control_url_or_revert(&mut self) {
        if validate_control_url(&self.control_url).is_ok() {
            let trimmed = self.control_url.trim().to_owned();
            if trimmed != self.last_valid_control_url && self.scene != AppScene::Offline {
                self.daemon_config_dirty = true;
            }
            self.control_url = trimmed.clone();
            self.last_valid_control_url = trimmed.clone();
            self.prefs.control_url = trimmed;
            self.prefs.save();
        } else {
            self.control_url = self.last_valid_control_url.clone();
        }
    }

    pub fn commit_authority_peer_id(&mut self) {
        let trimmed = self.authority_peer_id_input.trim().to_owned();
        if trimmed.is_empty() {
            self.authority_peer_id_error = None;
            if self.authority_peer_id.is_some() && self.scene != AppScene::Offline {
                self.daemon_config_dirty = true;
            }
            self.authority_peer_id = None;
            self.authority_peer_id_input.clear();
            self.prefs.authority_peer_id.clear();
            self.prefs.save();
            return;
        }
        if trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
            let lower = trimmed.to_ascii_lowercase();
            self.authority_peer_id_error = None;
            if self.authority_peer_id.as_deref() != Some(lower.as_str())
                && self.scene != AppScene::Offline
            {
                self.daemon_config_dirty = true;
            }
            self.authority_peer_id = Some(lower.clone());
            self.authority_peer_id_input = lower.clone();
            self.prefs.authority_peer_id = lower;
            self.prefs.save();
        } else {
            self.authority_peer_id_error = Some("须为 64 位十六进制公钥，或留空".to_owned());
        }
    }

    fn sync_rate_input_from_policy(&mut self, bps: u64) {
        if self.last_synced_rate == Some(bps) {
            return;
        }
        self.last_synced_rate = Some(bps);
        if bps == 0 {
            self.rate_input = "0".to_owned();
            self.rate_unit = RateUnit::Mib;
        } else if bps.is_multiple_of(MIB) {
            self.rate_input = (bps / MIB).to_string();
            self.rate_unit = RateUnit::Mib;
        } else {
            self.rate_input = bps.div_ceil(1024).to_string();
            self.rate_unit = RateUnit::Kib;
        }
    }

    pub fn notify(&mut self, msg: impl Into<String>, now: f64) {
        self.toast_msg = Some((msg.into(), now + 3.0));
    }

    pub fn current_toast(&self, now: f64) -> Option<&str> {
        self.toast_msg
            .as_ref()
            .and_then(|(m, until)| (now < *until).then_some(m.as_str()))
    }

    pub fn push_log(
        &mut self,
        level: LogLevel,
        target: &'static str,
        message: impl Into<String>,
        _now: f64,
    ) {
        self.logs.push_back(LogEntry {
            time_label: format_wall_clock_now(),
            level,
            target,
            message: message.into(),
        });
        self.trim_logs_to_cap();
    }

    pub fn trim_logs_to_cap(&mut self) {
        let cap = self.prefs.log_max_entries.clamp(200, 5000);
        while self.logs.len() > cap {
            self.logs.pop_front();
        }
    }

    pub fn export_logs_text(&self) -> String {
        let mut out = String::new();
        for e in &self.logs {
            use std::fmt::Write;
            let _ = writeln!(
                &mut out,
                "[{}] {} {:<12} {}",
                e.time_label,
                e.level.tag(),
                e.target,
                e.message
            );
        }
        Self::sanitize_shareable_text(&out)
    }

    pub fn path_counts(&self) -> [usize; 5] {
        let mut counts = [0usize; 5];
        for p in &self.peers {
            counts[p.path as usize] += 1;
        }
        counts
    }

    pub fn filtered_sorted_peer_indices(&self) -> Vec<usize> {
        let q = self.search_query.trim().to_lowercase();
        if let Some((r#gen, ref cq, cf, cs, ca, ref cached)) = *self.peer_index_cache.borrow()
            && r#gen == self.peer_cache_gen
            && cq == &q
            && cf == self.path_filter
            && cs == self.sort_col
            && ca == self.sort_asc
            && cached.len() <= self.peers.len()
        {
            return cached.clone();
        }
        let mut indices: Vec<usize> = self
            .peers
            .iter()
            .enumerate()
            .filter(|(_, p)| {
                if let Some(pf) = self.path_filter
                    && p.path != pf
                {
                    return false;
                }
                if q.is_empty() {
                    return true;
                }
                p.label.to_lowercase().contains(&q)
                    || p.peer_hex.contains(&q)
                    || p.virtual_ip().contains(&q)
            })
            .map(|(i, _)| i)
            .collect();

        indices.sort_by(|&a, &b| {
            let pa = &self.peers[a];
            let pb = &self.peers[b];
            let ord = match self.sort_col {
                SortColumn::Member => pa.label.cmp(&pb.label),
                SortColumn::Path => (pa.path as u8).cmp(&(pb.path as u8)),
                SortColumn::Latency => {
                    let ra = if pa.path == PathKind::Offline {
                        u32::MAX
                    } else {
                        pa.rtt_ms
                    };
                    let rb = if pb.path == PathKind::Offline {
                        u32::MAX
                    } else {
                        pb.rtt_ms
                    };
                    ra.cmp(&rb)
                }
                SortColumn::Jitter => pa.jitter_ms.cmp(&pb.jitter_ms),
                SortColumn::Loss => pa.loss_ppm.cmp(&pb.loss_ppm),
            };
            if self.sort_asc { ord } else { ord.reverse() }
        });
        *self.peer_index_cache.borrow_mut() = Some((
            self.peer_cache_gen,
            q,
            self.path_filter,
            self.sort_col,
            self.sort_asc,
            indices.clone(),
        ));
        indices
    }

    pub fn set_close_behavior(&mut self, behavior: CloseBehavior) {
        self.prefs.close_behavior = behavior;
        self.prefs.save();
    }

    pub fn set_receive_mode(&mut self, mode: ReceiveMode) {
        self.prefs.receive_mode = mode;
        self.prefs.save();
    }

    pub fn set_conflict_policy(&mut self, policy: FileConflictPolicy) {
        self.prefs.file_conflict_policy = policy;
        self.prefs.save();
    }

    pub fn set_default_save_dir(&mut self, dir: String) {
        self.prefs.default_save_dir = dir;
        self.prefs.save();
    }
}

impl Drop for AppBackend {
    fn drop(&mut self) {
        self.stop_live_backend();
        #[cfg(any(target_os = "linux", windows))]
        {
            self.stop_attached_shared_daemon();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::diagnostics::parse_host_port;
    use super::*;
    use ara_proto::passkey::PasskeyToken;

    #[test]
    fn parse_host_port_handles_empty_and_ipv6() {
        assert!(parse_host_port("").is_err());
        assert!(parse_host_port("   ").is_err());
        assert_eq!(parse_host_port("http://[::1]"), Ok("[::1]:80".to_owned()));
        assert_eq!(
            parse_host_port("https://[::1]:8443/v1"),
            Ok("[::1]:8443".to_owned())
        );
        assert_eq!(
            parse_host_port("http://127.0.0.1:8080/healthz"),
            Ok("127.0.0.1:8080".to_owned())
        );
        assert!(parse_host_port("http://[::1").is_err());
        assert_eq!(
            parse_host_port("https://ctrl.example.com?foo=bar"),
            Ok("ctrl.example.com:443".to_owned())
        );
        assert_eq!(
            parse_host_port("http://ctrl.example.com#frag"),
            Ok("ctrl.example.com:80".to_owned())
        );
        assert!(parse_host_port("https://user@ctrl.example.com").is_err());
        assert!(parse_host_port("http://ctrl.example.com:notaport").is_err());
        assert!(parse_host_port("http://ctrl.example.com:99999").is_err());
        assert!(parse_host_port("http://:8080").is_err());
        assert!(parse_host_port("https://:pass@ctrl.example.com").is_err());
        assert_eq!(
            parse_host_port("HTTPS://CTRL.EXAMPLE.COM/v1"),
            Ok("ctrl.example.com:443".to_owned())
        );
    }

    #[test]
    fn ping_path_kind_mapping_preserves_relay_pair_and_dirty_flag_consumes() {
        assert_eq!(
            crate::ipc_driver::map_path_kind(ara_proto::ipc::PathKind::RelayPair as i32),
            Ok(PathKind::RelayPair)
        );
        let mut backend = AppBackend::new(false);
        backend.daemon_config_dirty = true;
        assert!(std::mem::take(&mut backend.daemon_config_dirty));
        assert!(!backend.daemon_config_dirty);
    }

    #[cfg(feature = "test-harness")]
    #[test]
    fn populate_demo_room_bumps_peer_cache_gen() {
        let mut backend = AppBackend::new(true);
        let before = backend.peer_cache_gen;
        backend.populate_demo_room();
        assert_ne!(backend.peer_cache_gen, before);
    }

    #[test]
    fn backend_defaults_fail_closed_and_syncs_rate_and_authority() {
        let mut backend = AppBackend::new(false);
        assert!(backend.local_peer_hex.is_empty());
        assert_eq!(backend.local_short_id(), "—");
        assert!(!backend.peer_allows_files(&[7u8; 32]));
        assert_eq!(backend.local_virtual_ip(), None);

        backend.sync_rate_input_from_policy(3 * MIB);
        assert_eq!(backend.rate_input, "3");
        assert_eq!(backend.rate_unit, RateUnit::Mib);
        backend.sync_rate_input_from_policy(512 * 1024);
        assert_eq!(backend.rate_input, "512");
        assert_eq!(backend.rate_unit, RateUnit::Kib);
        backend.sync_rate_input_from_policy(0);
        assert_eq!(backend.rate_input, "0");

        backend.authority_peer_id_input = "not-hex".to_owned();
        backend.commit_authority_peer_id();
        assert!(backend.authority_peer_id_error.is_some());
        assert!(backend.authority_peer_id.is_none());

        backend.authority_peer_id_input = "AB".repeat(32);
        backend.commit_authority_peer_id();
        assert!(backend.authority_peer_id_error.is_none());
        assert_eq!(backend.authority_peer_id, Some("ab".repeat(32)));
        let clock = format_wall_clock_now();
        assert_eq!(clock.len(), 8);
    }

    #[test]
    fn passkey_preview_and_prefs_never_persist_secret() {
        let mut backend = AppBackend::new(false);
        let auth = ara_proto::PeerId([0x33; 32]);
        let tok = PasskeyToken {
            version: 1,
            kind: ara_proto::passkey::PasskeyKind::Enrollment,
            control_url: "https://ctrl.example.com".to_owned(),
            authority_peer_id: auth,
            secret: vec![0x9a; ara_proto::passkey::PASSKEY_SECRET_LEN],
            key_id: [0x12; 8],
            label: "friend".to_owned(),
            expires_at_unix_secs: None,
            max_uses: Some(1),
        };
        let encoded = tok.encode_token().unwrap();
        backend.passkey_input = encoded.clone();
        backend.preview_passkey_input();
        assert_eq!(
            backend.passkey_preview.as_ref(),
            Some(&PasskeyPreview::from(&tok))
        );
        assert!(backend.passkey_error.is_none());

        backend.passkey_input =
            format!("{{\"format\":\"ara-passkey-v1\",\"token\":\"{encoded}\"}}");
        backend.preview_passkey_input();
        assert!(backend.passkey_preview.is_none());
        assert!(backend.passkey_error.is_some());

        let prefs_json = serde_json::to_string(&backend.prefs).unwrap();
        assert!(!prefs_json.contains(&tok.secret_hex()));
        assert!(!prefs_json.contains(&encoded));
        #[cfg(any(target_os = "linux", windows))]
        {
            backend.passkey_input = tok.encode_credential().unwrap();
            backend.control_url = tok.control_url.clone();
            backend.authority_peer_id_input.clear();
            backend.preview_passkey_input();
            assert!(backend.passkey_error.is_some());
            backend.authority_peer_id_input = ara_proto::passkey::encode_hex(&auth.0);
            backend.preview_passkey_input();
            assert_eq!(
                backend.passkey_preview.as_ref().unwrap().control_url,
                tok.control_url
            );
            assert!(
                !serde_json::to_string(&backend.prefs)
                    .unwrap()
                    .contains(&backend.passkey_input)
            );
        }
    }

    #[test]
    fn shareable_diagnostics_and_logs_redact_secrets_urls_and_user_paths() {
        let mut backend = AppBackend::new(false);
        backend.daemon_pid = Some(4242);
        backend.control_url = "https://secret.example.com:8443".to_owned();
        backend.room_name = Some("PrivateTeam".to_owned());
        backend.push_log(
            LogLevel::Info,
            "ara::test",
            "passkey=arakey1_ABCDEF123456 arakey-auth-SecretTest123 url=https://ctrl.example.com/a room_code=123456 win=C:\\Users\\Alice\\state nix=/home/bob/.local",
            1.0,
        );
        let diag = backend.format_diagnostics_report();
        assert!(!diag.contains("4242"));
        assert!(!diag.contains("secret.example.com"));
        assert!(!diag.contains("PrivateTeam"));

        let logs = backend.export_logs_text();
        assert!(!logs.contains("arakey1_ABCDEF123456"));
        assert!(!logs.contains("SecretTest123"));
        assert!(!logs.contains("ctrl.example.com"));
        assert!(!logs.contains("123456"));
        assert!(!logs.contains("Alice"));
        assert!(!logs.contains("/home/bob"));
        assert!(logs.contains("arakey1_[redacted]"));
        assert!(logs.contains("room_code=[redacted]"));
        assert!(logs.contains("C:\\Users\\[user]"));
        assert!(logs.contains("/home/[user]"));
    }

    #[cfg(any(target_os = "linux", windows))]
    #[test]
    fn stop_shared_on_exit_targets_only_default_user_endpoint() {
        let mut backend = AppBackend::new(false);
        backend.last_live_target = Some((0, LiveEndpoint::DefaultUser));
        backend.stop_shared_on_exit = true;
        assert!(backend.stop_attached_shared_daemon());
        assert!(!backend.stop_shared_on_exit);
        assert!(backend.last_live_target.is_none());

        #[cfg(windows)]
        let custom_ep = LiveEndpoint::NamedPipe(r"\\.\pipe\ara-isolated-test".to_owned());
        #[cfg(target_os = "linux")]
        let custom_ep = LiveEndpoint::UnixSocket(PathBuf::from("/tmp/ara-isolated-test.sock"));
        backend.last_live_target = Some((0, custom_ep));
        backend.stop_shared_on_exit = false;
        assert!(!backend.stop_attached_shared_daemon());
        assert!(backend.last_live_target.is_some());
    }

    #[test]
    fn imp02_create_room_validates_custom_subnet_and_rejects_legacy_daemon() {
        let mut backend = AppBackend::new(false);
        backend.create_room_name = "lab".to_owned();
        for bad in [
            "not-a-cidr",
            "10.200.0.1/24",
            "8.8.8.0/24",
            "2001:db8::/64",
            "10.0.0.0/31",
        ] {
            backend.create_room_subnet = bad.to_owned();
            assert!(!backend.create_room(1.0), "should reject {bad}");
            assert!(backend.create_room_error.is_some());
        }
        backend.daemon_ipc_range = Some(ara_proto::version::ProtocolRange::new(2, 2));
        backend.create_room_subnet = "10.200.0.0/24".to_owned();
        assert!(!backend.create_room(1.0));
        assert!(
            backend
                .create_room_error
                .as_deref()
                .is_some_and(|m| m.contains("v3"))
        );
    }

    #[test]
    fn imp01_non_owner_cannot_mutate_file_grants_and_send_error_rolls_back() {
        use ara_proto::ipc::v3::{FileGrantScope, FileGrantTtlMode};

        let peer = [0x42u8; 32];
        let mut backend = AppBackend::new(false);
        backend.is_room_owner = false;
        backend.local_allow_files = false;
        backend.peer_acl.insert(peer, false);

        backend.toggle_peer_acl(peer, 1.0);
        assert_eq!(backend.peer_acl.get(&peer).copied(), Some(false));
        assert!(!backend.set_file_grant(
            FileGrantScope::SelfDevice,
            None,
            true,
            FileGrantTtlMode::Timed,
            3600,
            2.0,
        ));
        assert!(!backend.local_allow_files);

        backend.is_room_owner = true;
        backend.live_driver = Some(crate::live_driver::LiveC7Driver::closed_for_test());
        assert!(!backend.set_file_grant(
            FileGrantScope::SelfDevice,
            None,
            true,
            FileGrantTtlMode::MembershipLifetime,
            0,
            3.0,
        ));
        assert!(!backend.local_allow_files);
        backend.toggle_peer_acl(peer, 4.0);
        assert_eq!(backend.peer_acl.get(&peer).copied(), Some(false));
    }

    #[cfg(feature = "test-harness")]
    #[test]
    fn imp06_desktop_bounded_send_queue_handles_multiselect_dirs_and_overflow() {
        let dir = std::env::temp_dir().join(format!(
            "ara-imp06-desktop-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let sub = dir.join("subdir");
        std::fs::create_dir_all(&sub).unwrap();
        let mut paths = vec![sub];
        for i in 0..70 {
            let p = dir.join(format!("f-{i}.bin"));
            std::fs::write(&p, b"ok").unwrap();
            paths.push(p);
        }

        let peer = [0x55u8; 32];
        let mut backend = AppBackend::new(true);
        backend.demo_mode = true;
        backend.room_name = Some("DemoRoom".to_owned());
        backend.lan_discovery_enabled = false;
        backend.set_lan_discovery(true, 0.5);
        assert!(backend.lan_discovery_enabled);
        backend.set_lan_discovery(false, 0.6);
        assert!(!backend.lan_discovery_enabled);

        backend.enqueue_send_files(peer, paths, 1.0);
        assert!(
            backend
                .logs
                .iter()
                .any(|l| l.message.contains("不支持发送文件夹")),
            "directory entry must be rejected instead of sent as folder"
        );
        assert!(
            backend
                .logs
                .iter()
                .any(|l| l.message.contains("发送队列已满")),
            "overflow beyond MAX_DESKTOP_SEND_QUEUE must warn"
        );
        assert_eq!(backend.transfers.len(), 4);
        assert_eq!(
            backend.outbound_send_queue.len(),
            MAX_DESKTOP_SEND_QUEUE - 4
        );

        backend.transfers[0].state = crate::model::TransferState::Complete;
        backend.transfers[1].state = crate::model::TransferState::Complete;
        backend.pump_send_queue(2.0);
        assert_eq!(backend.transfers.len(), 6);
        assert_eq!(
            backend.outbound_send_queue.len(),
            MAX_DESKTOP_SEND_QUEUE - 6
        );

        backend.set_lan_discovery(true, 2.5);
        assert!(backend.lan_discovery_enabled);
        backend.leave_room(3.0);
        assert!(!backend.lan_discovery_enabled);
        assert!(backend.outbound_send_queue.is_empty());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn imp10_auto_check_updates_pref_persists_and_gates_silent_check() {
        let defaults = crate::prefs::UiPrefs::default();
        assert!(defaults.auto_check_updates);

        let legacy: crate::prefs::UiPrefs = serde_json::from_str("{}").unwrap();
        assert!(legacy.auto_check_updates);

        let mut off = defaults;
        off.auto_check_updates = false;
        let encoded = serde_json::to_string(&off).unwrap();
        let decoded: crate::prefs::UiPrefs = serde_json::from_str(&encoded).unwrap();
        assert!(!decoded.auto_check_updates);
    }

    #[test]
    fn p15_room_switch_does_not_auto_enable_lan_discovery_from_global_prefs() {
        let mut backend = AppBackend::new(true);
        backend.room_name = Some("RoomA".to_owned());
        backend.prefs.lan_discovery_enabled = false;
        backend.set_lan_discovery(true, 1.0);
        assert!(
            !backend.prefs.lan_discovery_enabled,
            "per-room LAN discovery toggle must not persist global auto-enable"
        );
        backend.lan_discovery_enabled = true;
        backend.extra_lan_ports_input = "25565".to_owned();
        backend.apply_lan_discovery_config(1.5);
        assert!(
            !backend.prefs.lan_discovery_enabled,
            "applying LAN discovery ports must not persist global auto-enable"
        );
        assert_eq!(backend.prefs.extra_lan_ports, "25565");
    }
}

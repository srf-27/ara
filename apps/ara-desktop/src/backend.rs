//! Unified production backend bridging live C7 v1+v2 IPC (`LiveC7Driver` + `OwnedDaemon`)
//! and local interactive Demo mode (`--dev` or Launcher demo button).

use std::collections::{HashMap, HashSet, VecDeque};
use std::net::{TcpStream, ToSocketAddrs};
use std::path::PathBuf;
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, Ordering},
};
use std::time::Duration;

use ara_proto::{
    ipc::v2::NetStatus,
    passkey::{MAX_PASSKEY_INPUT_BYTES, PasskeyToken, parse_passkey_input},
    version::{Component, ProtocolRange, ProtocolSet, SemVer},
};

use crate::i18n::{Language, detect_system_language};
#[cfg(any(target_os = "linux", windows))]
use crate::launcher::{
    OwnedDaemon, default_state_dir, probe_running_shared_daemon, start_owned_daemon_with_opts,
    start_shared_daemon_with_opts, write_pending_passkey_file,
};
#[cfg(any(target_os = "linux", windows))]
use crate::live_driver::{LiveC7Driver, LiveCommand, LiveEndpoint};
use crate::model::{
    CloseBehavior, FileConflictPolicy, LogEntry, LogLevel, MAX_HISTORY_SAMPLES, MAX_PATH_CHANGES,
    MIB, PathChange, PathKind, PeerStatus, Policy, RateUnit, ReceiveMode, SortColumn,
    TransferState, TransferStatus, format_rate, normalize_room_code, parse_canonical_u64,
    valid_room_code, validate_control_url, validate_server_name, validate_username,
};
#[cfg(feature = "test-harness")]
use crate::model::{format_iec_bytes, peer_hex_from_index};
use crate::prefs::{UiPrefs, resolve_receive_path};
use crate::win_platform::is_process_elevated;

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

#[cfg(feature = "test-harness")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DemoDataset {
    Normal,
    WorstCase,
    Empty,
    Single,
    Huge1024,
}

#[cfg(feature = "test-harness")]
impl DemoDataset {
    pub const ALL: [Self; 5] = [
        Self::Normal,
        Self::WorstCase,
        Self::Empty,
        Self::Single,
        Self::Huge1024,
    ];

    pub const fn label_i18n(self, lang: Language) -> &'static str {
        match (lang, self) {
            (Language::ZhCn, Self::Normal) => "演示",
            (Language::ZhCn, Self::WorstCase) => "极端",
            (Language::ZhCn, Self::Empty) => "空",
            (Language::ZhCn, Self::Single) => "单行",
            (Language::ZhCn, Self::Huge1024) => "1024",
            (Language::EnUs, Self::Normal) => "Demo",
            (Language::EnUs, Self::WorstCase) => "Worst",
            (Language::EnUs, Self::Empty) => "Empty",
            (Language::EnUs, Self::Single) => "One",
            (Language::EnUs, Self::Huge1024) => "1,024",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransferAction {
    Accept,
    Decline,
    Pause,
    Resume,
    Cancel,
}

#[derive(Debug, Clone)]
pub enum ControlProbeState {
    Idle,
    Checking,
    Reachable { rtt_ms: u128, addr: String },
    Unreachable(String),
}

/// Redacted passkey metadata stored for UI preview without retaining the 24-byte secret.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PasskeyPreview {
    pub kind: ara_proto::passkey::PasskeyKind,
    pub control_url: String,
    pub authority_peer_id: ara_proto::PeerId,
    pub key_id: [u8; 8],
    pub label: String,
    pub expires_at_unix_secs: Option<u64>,
    pub max_uses: Option<u32>,
}

impl From<&PasskeyToken> for PasskeyPreview {
    fn from(tok: &PasskeyToken) -> Self {
        Self {
            kind: tok.kind,
            control_url: tok.control_url.clone(),
            authority_peer_id: tok.authority_peer_id,
            key_id: tok.key_id,
            label: tok.label.clone(),
            expires_at_unix_secs: tok.expires_at_unix_secs,
            max_uses: tok.max_uses,
        }
    }
}

#[derive(Debug, Clone)]
pub enum UpdateUiState {
    Idle,
    Checking,
    UpToDate,
    Available {
        version: String,
        notes: String,
        asset: ara_update::ReleaseAsset,
    },
    Incompatible {
        version: String,
        reason: String,
    },
    Downloading {
        version: String,
    },
    Error(String),
}

#[derive(Debug, Clone)]
pub struct DiagnosticsState {
    pub tun_elevated: bool,
    pub control_probe: Arc<Mutex<ControlProbeState>>,
    pub last_daemon_diag: Option<String>,
    pub last_checked_label: String,
}

impl DiagnosticsState {
    pub fn new() -> Self {
        Self {
            tun_elevated: is_process_elevated(),
            control_probe: Arc::new(Mutex::new(ControlProbeState::Idle)),
            last_daemon_diag: None,
            last_checked_label: "未检测".to_owned(),
        }
    }

    pub fn probe_state(&self) -> ControlProbeState {
        self.control_probe
            .lock()
            .map(|g| g.clone())
            .unwrap_or(ControlProbeState::Idle)
    }
}

#[cfg(any(target_os = "linux", windows))]
type DaemonLaunchResult = Result<OwnedDaemon, String>;

type PeerIndexCache = Option<(u64, String, Option<PathKind>, SortColumn, bool, Vec<usize>)>;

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
    pub peer_virtual_ips: HashMap<[u8; 32], String>,
    pub daemon_pid: Option<u64>,
    pub daemon_version: Option<String>,
    pub daemon_ipc_range: Option<ProtocolRange>,
    pub daemon_update_available: Option<String>,
    pub sequence: u64,
    pub policy_revision: Option<u64>,
    pub room_name: Option<String>,
    pub room_code: String,
    pub game_p99_ms: u32,
    pub tx_bytes_per_sec: u64,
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
    connection_generation: u64,
    auto_reconnect_attempted: bool,
    auto_accepted_transfers: HashSet<u64>,

    // Peers & Transfers
    pub peers: Vec<PeerStatus>,
    pub peer_acl: HashMap<[u8; 32], bool>,
    pub peer_switch_notes: HashMap<[u8; 32], String>,
    pub transfers: Vec<TransferStatus>,
    pub saved_transfer_paths: HashMap<u64, PathBuf>,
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
    pub stress_1024: bool,
    #[cfg(feature = "test-harness")]
    pub demo_dataset: DemoDataset,

    // Lobby / Create room / Policy inputs
    pub join_code_input: String,
    pub join_error: Option<String>,
    pending_join_code: Option<String>,
    pub expired_favorite_codes: HashSet<String>,
    pub replace_favorite_code: Option<String>,
    pub create_room_name: String,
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
    relaunch_ready: Arc<AtomicBool>,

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
            peer_virtual_ips: HashMap::new(),
            daemon_pid: None,
            daemon_version: None,
            daemon_ipc_range: None,
            daemon_update_available: None,
            sequence: 0,
            policy_revision: None,
            room_name: None,
            room_code: String::new(),
            game_p99_ms: 0,
            tx_bytes_per_sec: 0,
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
            connection_generation: 0,
            auto_reconnect_attempted: false,
            auto_accepted_transfers: HashSet::new(),
            peers: Vec::new(),
            peer_acl: HashMap::new(),
            peer_switch_notes: HashMap::new(),
            transfers: Vec::new(),
            saved_transfer_paths: HashMap::new(),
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
            stress_1024: false,
            #[cfg(feature = "test-harness")]
            demo_dataset: DemoDataset::Normal,
            join_code_input: String::new(),
            join_error: None,
            pending_join_code: None,
            expired_favorite_codes: HashSet::new(),
            replace_favorite_code: None,
            create_room_name: "周末联机室".to_owned(),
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
            relaunch_ready: Arc::new(AtomicBool::new(false)),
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

    #[cfg(any(target_os = "linux", windows))]
    pub fn attach_owned_daemon(
        &mut self,
        owned: OwnedDaemon,
        state_dir: PathBuf,
        control_url: Option<String>,
    ) {
        let pid = owned.pid();
        let ep = owned.endpoint();
        self.custom_state_dir = Some(state_dir);
        if let Some(url) = control_url {
            self.control_url = url.clone();
            self.last_valid_control_url = url;
        }
        self.external_daemon = false;
        self.owned_daemon = Some(owned);
        self.connect_live_driver(pid, ep, 0.0);
    }

    #[cfg(any(target_os = "linux", windows))]
    pub fn attach_live_daemon(&mut self, pid: u64, endpoint: LiveEndpoint) {
        self.external_daemon = true;
        self.last_live_target = Some((pid, endpoint.clone()));
        self.connect_live_driver(pid, endpoint, 0.0);
    }

    #[cfg(any(target_os = "linux", windows))]
    fn connect_live_driver(&mut self, pid: u64, endpoint: LiveEndpoint, now: f64) {
        #[cfg(feature = "test-harness")]
        {
            self.demo_mode = false;
        }
        self.last_live_target = Some((pid, endpoint.clone()));
        self.connection_generation = self.connection_generation.saturating_add(1);
        match LiveC7Driver::connect(pid, endpoint, self.connection_generation, None) {
            Ok(driver) => {
                self.live_driver = Some(driver);
                self.daemon_pid = Some(pid);
                self.scene = AppScene::StartingDaemon;
                self.last_error = None;
                self.push_log(
                    LogLevel::Info,
                    "ara::ipc",
                    format!("正在连接本机守护进程（PID {pid}，C7 v1+v2）"),
                    now,
                );
            }
            Err(err) => {
                self.scene = AppScene::Offline;
                self.last_error = Some(err.clone());
                self.push_log(LogLevel::Error, "ara::ipc", format!("连接失败：{err}"), now);
                self.notify("连接守护进程失败", now);
            }
        }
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

    pub fn reconnect(&mut self, now: f64) {
        #[cfg(any(target_os = "linux", windows))]
        if self.external_daemon
            && let Some((pid, ep)) = self.last_live_target.clone()
        {
            self.stop_live_backend();
            self.connect_live_driver(pid, ep, now);
            return;
        }
        self.start_daemon(now);
    }

    pub fn start_daemon(&mut self, now: f64) {
        self.commit_username_or_revert();
        self.commit_server_name_or_revert();
        self.commit_control_url_or_revert();
        self.commit_authority_peer_id();
        self.prefs
            .record_recent_server(&self.server_name, &self.control_url);
        self.last_error = None;
        self.auto_reconnect_attempted = false;
        self.daemon_config_dirty = false;
        self.external_daemon = false;

        #[cfg(any(target_os = "linux", windows))]
        {
            // When using the default shared state dir and config hasn't changed, attach to an
            // already-running shared `ara-client` daemon so GUI and CLI stay in sync.
            if self.custom_state_dir.is_none()
                && !self.daemon_config_dirty
                && let Some((pid, ep)) = probe_running_shared_daemon()
            {
                self.external_daemon = true;
                self.connect_live_driver(pid, ep, now);
                return;
            }
            self.stop_live_backend();
            let use_shared = self.custom_state_dir.is_none();
            let dir = match &self.custom_state_dir {
                Some(d) => d.clone(),
                None => match default_state_dir() {
                    Ok(d) => d,
                    Err(e) => {
                        let msg = e.to_string();
                        self.last_error = Some(msg.clone());
                        self.push_log(LogLevel::Error, "ara::daemon", msg, now);
                        return;
                    }
                },
            };
            let url = self.control_url.trim().to_owned();
            let auth = self.authority_peer_id.clone();
            let display_name = self.local_username.trim().to_owned();
            let enable_tun = self.prefs.enable_tun;
            let (tx, rx) = std::sync::mpsc::channel();
            self.daemon_launch_rx = Some(rx);
            self.scene = AppScene::StartingDaemon;
            self.push_log(LogLevel::Info, "ara::daemon", "正在启动本机守护进程…", now);
            std::thread::Builder::new()
                .name("ara-daemon-launch".to_owned())
                .spawn(move || {
                    let res = if use_shared {
                        start_shared_daemon_with_opts(
                            &dir,
                            (!url.is_empty()).then_some(url.as_str()),
                            auth.as_deref(),
                            (!display_name.is_empty()).then_some(display_name.as_str()),
                            None,
                            enable_tun,
                        )
                    } else {
                        start_owned_daemon_with_opts(
                            &dir,
                            (!url.is_empty()).then_some(url.as_str()),
                            auth.as_deref(),
                            (!display_name.is_empty()).then_some(display_name.as_str()),
                            None,
                            enable_tun,
                        )
                    }
                    .map_err(|e| e.to_string());
                    let _ = tx.send(res);
                })
                .ok();
        }
        #[cfg(all(feature = "test-harness", not(any(target_os = "linux", windows))))]
        {
            self.enter_demo_mode(now);
        }
    }

    #[cfg(feature = "test-harness")]
    pub fn enter_demo_mode(&mut self, now: f64) {
        self.stop_live_backend();
        self.demo_mode = true;
        self.local_peer_hex =
            "a4f90c128b3e47d1c502984e71a6f30bc2198de4407fa13b66e8d21990cc4a01".to_owned();
        self.local_virtual_ip = None;
        self.peer_virtual_ips.clear();
        self.daemon_pid = Some(18472);
        self.scene = AppScene::Lobby;
        self.room_name = None;
        self.room_code.clear();
        self.peers.clear();
        self.peer_cache_gen = self.peer_cache_gen.wrapping_add(1);
        self.transfers.clear();
        self.p99_history.clear();
        self.path_changes.clear();
        self.last_error = None;
        self.push_log(
            LogLevel::Info,
            "ara::demo",
            "已进入本地演示模式（无需真实守护进程）",
            now,
        );
        self.notify("已进入演示模式", now);
    }

    #[cfg(feature = "test-harness")]
    pub fn enter_demo_room(&mut self, now: f64) {
        if !self.demo_mode {
            self.enter_demo_mode(now);
        }
        self.scene = AppScene::InRoom;
        self.room_name = Some("山谷联机室".to_owned());
        self.room_code = "072491".to_owned();
        self.local_virtual_ip = Some("10.100.0.1".to_owned());
        self.populate_demo_room();
        self.push_log(
            LogLevel::Info,
            "ara::demo",
            "已加入演示房间「山谷联机室」（虚拟地址 10.100.0.1）",
            now,
        );
    }

    pub fn disconnect(&mut self, now: f64) {
        self.stop_live_backend();
        #[cfg(feature = "test-harness")]
        {
            self.demo_mode = false;
        }
        self.scene = AppScene::Offline;
        self.daemon_pid = None;
        self.daemon_config_dirty = false;
        self.external_daemon = false;
        self.local_peer_hex.clear();
        self.local_virtual_ip = None;
        self.peer_virtual_ips.clear();
        self.peer_acl.clear();
        self.room_name = None;
        self.room_code.clear();
        self.peers.clear();
        self.peer_cache_gen = self.peer_cache_gen.wrapping_add(1);
        self.transfers.clear();
        self.p99_history.clear();
        self.path_changes.clear();
        self.last_error = None;
        self.push_log(LogLevel::Info, "ara::ipc", "已断开本机服务连接", now);
    }

    fn stop_live_backend(&mut self) {
        #[cfg(any(target_os = "linux", windows))]
        {
            self.daemon_launch_rx = None;
            if let Some(drv) = self.live_driver.take() {
                drv.request_shutdown();
            }
            if let Some(owned) = self.owned_daemon.take() {
                owned.shutdown();
            }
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

    pub fn poll(&mut self, ctx: &egui::Context, now: f64) {
        #[cfg(feature = "test-harness")]
        if self.demo_mode {
            self.tick_demo(now);
            return;
        }

        #[cfg(any(target_os = "linux", windows))]
        {
            if let Some(rx) = &self.daemon_launch_rx {
                match rx.try_recv() {
                    Ok(Ok(owned)) => {
                        self.daemon_launch_rx = None;
                        let pid = owned.pid();
                        let ep = owned.endpoint();
                        self.owned_daemon = Some(owned);
                        self.connect_live_driver(pid, ep, now);
                    }
                    Ok(Err(msg)) => {
                        self.daemon_launch_rx = None;
                        self.scene = AppScene::Offline;
                        self.last_error = Some(msg.clone());
                        self.push_log(
                            LogLevel::Error,
                            "ara::daemon",
                            format!("启动本机服务失败：{msg}"),
                            now,
                        );
                        self.notify("启动本机服务失败", now);
                    }
                    Err(std::sync::mpsc::TryRecvError::Empty) => {
                        ctx.request_repaint_after(Duration::from_millis(50));
                        return;
                    }
                    Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                        self.daemon_launch_rx = None;
                        self.scene = AppScene::Offline;
                        self.last_error = Some("守护进程启动线程意外终止".to_owned());
                    }
                }
            }
            let mut snap_update = None;
            let mut replies = Vec::new();
            let mut meta_opt = None;
            let mut ping_res = None;

            if let Some(driver) = &mut self.live_driver {
                let wake_ctx = ctx.clone();
                driver.ensure_waker(move || {
                    Arc::new(move || {
                        wake_ctx.request_repaint();
                    })
                });
                snap_update = driver.take_latest_snapshot();
                while let Some(r) = driver.try_recv_reply() {
                    replies.push(r);
                }
                ping_res = driver.take_last_ping();
                meta_opt = Some(driver.meta());
            }
            if let Some(ping) = ping_res
                && let Ok(peer_id) = <[u8; 32]>::try_from(ping.peer_id.as_ref())
            {
                let path = match ara_proto::ipc::PathKind::try_from(ping.path) {
                    Ok(ara_proto::ipc::PathKind::Direct) => PathKind::Direct,
                    Ok(ara_proto::ipc::PathKind::UdpRelay) => PathKind::UdpRelay,
                    Ok(ara_proto::ipc::PathKind::TcpRelay) => PathKind::TcpRelay,
                    _ => PathKind::Offline,
                };
                self.peer_ping_results.insert(peer_id, (ping.rtt_ms, path));
                self.notify(format!("Ping: {} ms ({})", ping.rtt_ms, path.label()), now);
            }

            for reply in replies {
                if let Some(err) = reply.error {
                    if self.scene == AppScene::Lobby
                        && let Some(code) = self.pending_join_code.take()
                    {
                        self.join_error =
                            Some(format!("房间 [{code}] 无法加入（可能已超时关闭）：{err}"));
                        if self.prefs.is_favorite_room(&code) {
                            self.expired_favorite_codes.insert(code.clone());
                        }
                        if self.prefs.last_room_code.as_deref() == Some(code.as_str()) {
                            self.prefs.last_room_code = None;
                            self.prefs.save();
                        }
                    }
                    self.push_log(
                        LogLevel::Warn,
                        "ara::ipc",
                        format!("请求 #{} 失败：{err}", reply.request_id),
                        now,
                    );
                    self.notify(err, now);
                }
            }

            if let Some(meta) = meta_opt {
                self.policy_revision = meta.policy_revision;
                if meta.daemon_version.is_some() {
                    self.daemon_version = meta.daemon_version;
                }
                if meta.daemon_ipc_range.is_some() {
                    self.daemon_ipc_range = meta.daemon_ipc_range;
                }
                self.daemon_update_available = meta.daemon_update_available;
                if let Some(pref) = meta.preferred {
                    self.preferred = pref;
                    self.sync_rate_input_from_policy(pref.file_bytes_per_sec);
                }
                if let Some(eff) = meta.effective {
                    self.effective = eff;
                }
                if let Some(hex) = meta.local_peer_hex {
                    self.local_peer_hex = hex;
                }
                if meta.local_virtual_ip.is_some() || self.room_name.is_none() {
                    self.local_virtual_ip = meta.local_virtual_ip;
                }
                if let Some(code) = meta.room_code
                    && self.room_code.is_empty()
                {
                    self.room_code = code;
                }
                if !meta.peer_virtual_ips.is_empty() || self.peers.is_empty() {
                    self.peer_virtual_ips = meta.peer_virtual_ips;
                }
                if !meta.peer_allow_files.is_empty() || self.peers.is_empty() {
                    self.peer_acl = meta.peer_allow_files;
                }
                if meta.net_status.is_some() {
                    self.net_status = meta.net_status;
                }
                if let Some(code) = meta.created_room_code {
                    self.room_code = code.clone();
                    self.prefs.last_room_code = Some(code.clone());
                    if let Some(old_code) = self.replace_favorite_code.take() {
                        self.expired_favorite_codes.remove(&old_code);
                        let new_name = self.create_room_name.trim().to_owned();
                        self.prefs
                            .replace_favorite_code(&old_code, &code, &new_name);
                    } else {
                        self.prefs.save();
                    }
                    if let Some(driver) = &self.live_driver {
                        driver.clear_created_room_code();
                    }
                    self.push_log(
                        LogLevel::Info,
                        "ara::room",
                        "房间创建成功，已生成 6 位邀请码（出于隐私保护不写入日志）",
                        now,
                    );
                    self.notify("已创建房间，邀请码就绪", now);
                }
                if let Some(diag) = meta.diagnostics_status
                    && self.diagnostics.last_daemon_diag.as_deref() != Some(diag.as_str())
                {
                    self.diagnostics.last_daemon_diag = Some(diag.clone());
                    self.push_log(LogLevel::Info, "ara::diag", diag, now);
                }
                if let Some(reason) = meta.disconnected_reason {
                    if self.scene != AppScene::Error
                        && self.scene != AppScene::Reconnecting
                        && self.scene != AppScene::Offline
                    {
                        self.scene = match self.scene {
                            AppScene::InRoom | AppScene::Lobby => AppScene::Reconnecting,
                            _ => AppScene::Error,
                        };
                        self.last_error = Some(reason.clone());
                        self.push_log(
                            LogLevel::Error,
                            "ara::ipc",
                            format!("守护进程连接中断：{reason}"),
                            now,
                        );
                    }
                } else if meta.connected && self.scene == AppScene::StartingDaemon {
                    self.scene = if self.room_name.is_some() {
                        AppScene::InRoom
                    } else {
                        AppScene::Lobby
                    };
                    self.push_log(
                        LogLevel::Info,
                        "ara::ipc",
                        "已建立 C7 v1+v2 实时双向连接",
                        now,
                    );
                }
            }

            if let Some((_gen, snap)) = snap_update {
                self.apply_live_snapshot(snap, now);
            }

            // Optional auto-reconnect last room once on entering Lobby
            if self.scene == AppScene::Lobby
                && self.prefs.auto_reconnect_last_room
                && !self.auto_reconnect_attempted
            {
                self.auto_reconnect_attempted = true;
                if let Some(code) = self.prefs.last_room_code.clone()
                    && valid_room_code(&code)
                {
                    self.push_log(
                        LogLevel::Info,
                        "ara::room",
                        "正在自动重连上次加入的房间…",
                        now,
                    );
                    self.join_room_code(&code, now);
                }
            }
        }
    }

    #[cfg(any(target_os = "linux", windows))]
    fn apply_live_snapshot(&mut self, snap: crate::ipc_driver::SnapshotView, now: f64) {
        self.sequence = snap.sequence;
        self.game_p99_ms = snap.game_p99_ms;
        self.tx_bytes_per_sec = snap.tx_bytes_per_sec;
        if let Some(pref) = snap.preferred {
            self.preferred = pref;
            self.sync_rate_input_from_policy(pref.file_bytes_per_sec);
        }
        if let Some(eff) = snap.effective {
            self.effective = eff;
        }

        // Detect path switches against previous peers
        let prev_paths: HashMap<[u8; 32], PathKind> =
            self.peers.iter().map(|p| (p.peer_id, p.path)).collect();
        for p in &snap.peers {
            if let Some(&old_path) = prev_paths.get(&p.peer_id)
                && old_path != p.path
            {
                let note = format!("{} → {}", old_path.label(), p.path.label());
                self.peer_switch_notes.insert(p.peer_id, note.clone());
                self.path_changes.push_front(PathChange {
                    sequence: snap.sequence,
                    peer_label: p.label.clone(),
                    from: old_path,
                    to: p.path,
                });
                while self.path_changes.len() > MAX_PATH_CHANGES {
                    self.path_changes.pop_back();
                }
                self.push_log(
                    LogLevel::Info,
                    "ara::path",
                    format!("节点 {} 路径切换：{note}", p.label),
                    now,
                );
            }
        }

        self.peers = snap.peers;
        self.peer_cache_gen = self.peer_cache_gen.wrapping_add(1);
        self.transfers = snap.transfers;
        self.room_name = snap.room_name;

        if self.room_name.is_some() {
            if let Some(code) = self.pending_join_code.take() {
                self.expired_favorite_codes.remove(&code);
            }
            if self.scene != AppScene::Error && self.scene != AppScene::Reconnecting {
                self.scene = AppScene::InRoom;
            }
            if self.p99_history.len() >= MAX_HISTORY_SAMPLES {
                self.p99_history.pop_front();
            }
            self.p99_history.push_back(Some(self.game_p99_ms));
        } else if self.scene == AppScene::InRoom || self.scene == AppScene::StartingDaemon {
            self.scene = AppScene::Lobby;
        }

        // Auto-accept incoming offered transfers if configured
        if self.prefs.receive_mode == ReceiveMode::AutoAccept {
            let to_accept: Vec<(u64, String)> = self
                .transfers
                .iter()
                .filter(|t| {
                    t.incoming
                        && t.state == TransferState::Offered
                        && !self.auto_accepted_transfers.contains(&t.transfer_id)
                })
                .map(|t| (t.transfer_id, t.display_name.clone()))
                .collect();
            for (tid, name) in to_accept {
                self.auto_accepted_transfers.insert(tid);
                let dest = resolve_receive_path(
                    &self.prefs.default_save_dir,
                    &name,
                    self.prefs.file_conflict_policy,
                );
                self.accept_transfer(tid, dest, now);
            }
        }
    }

    pub fn create_room(&mut self, now: f64) -> bool {
        let name = self.create_room_name.trim().to_owned();
        if name.is_empty() {
            self.create_room_error = Some("房间名称不能为空".to_owned());
            return false;
        }
        self.create_room_error = None;

        #[cfg(feature = "test-harness")]
        if self.demo_mode {
            self.room_name = Some(name.clone());
            self.room_code = format!("{:06}", (self.next_u64() % 900_000) + 100_000);
            self.scene = AppScene::InRoom;
            self.populate_demo_room();
            self.prefs.last_room_code = Some(self.room_code.clone());
            if let Some(old_code) = self.replace_favorite_code.take() {
                self.expired_favorite_codes.remove(&old_code);
                self.prefs
                    .replace_favorite_code(&old_code, &self.room_code, &name);
            } else {
                self.prefs.save();
            }
            self.push_log(
                LogLevel::Info,
                "ara::room",
                format!("已创建演示房间「{name}」"),
                now,
            );
            return true;
        }

        #[cfg(any(target_os = "linux", windows))]
        if let Some(driver) = &self.live_driver {
            match driver.send(LiveCommand::CreateRoom(name.clone())) {
                Ok(()) => {
                    self.push_log(
                        LogLevel::Info,
                        "ara::room",
                        format!("正在创建房间「{name}」…"),
                        now,
                    );
                    return true;
                }
                Err(e) => {
                    self.create_room_error = Some(e.to_owned());
                    return false;
                }
            }
        }

        self.create_room_error = Some("未连接到本机服务".to_owned());
        false
    }

    pub fn join_room_code(&mut self, raw_code: &str, now: f64) -> bool {
        let code = normalize_room_code(raw_code);
        if !valid_room_code(&code) {
            self.join_error = Some("请输入 6 位数字房间码".to_owned());
            return false;
        }
        self.join_error = None;
        self.room_code = code.clone();
        self.prefs.last_room_code = Some(code.clone());
        self.prefs.save();

        #[cfg(feature = "test-harness")]
        if self.demo_mode {
            let fav_name = self
                .prefs
                .favorite_rooms
                .iter()
                .find(|r| r.code == code)
                .map(|r| r.name.clone())
                .unwrap_or_else(|| format!("联机室 {code}"));
            self.room_name = Some(fav_name.clone());
            self.scene = AppScene::InRoom;
            self.populate_demo_room();
            self.push_log(
                LogLevel::Info,
                "ara::room",
                format!("已加入演示房间「{fav_name}」"),
                now,
            );
            return true;
        }

        #[cfg(any(target_os = "linux", windows))]
        if let Some(driver) = &self.live_driver {
            self.pending_join_code = Some(code.clone());
            match driver.send(LiveCommand::JoinRoom(code)) {
                Ok(()) => {
                    self.push_log(LogLevel::Info, "ara::room", "正在加入房间…", now);
                    return true;
                }
                Err(e) => {
                    self.join_error = Some(e.to_owned());
                    return false;
                }
            }
        }

        self.join_error = Some("未连接到本机服务".to_owned());
        false
    }

    pub fn leave_room(&mut self, now: f64) {
        #[cfg(feature = "test-harness")]
        if self.demo_mode {
            self.room_name = None;
            self.room_code.clear();
            self.local_virtual_ip = None;
            self.peer_virtual_ips.clear();
            self.peers.clear();
            self.peer_cache_gen = self.peer_cache_gen.wrapping_add(1);
            self.transfers.clear();
            self.scene = AppScene::Lobby;
            self.push_log(LogLevel::Info, "ara::room", "已退出当前房间，返回大厅", now);
            return;
        }

        #[cfg(any(target_os = "linux", windows))]
        if let Some(driver) = &self.live_driver {
            let _ = driver.send(LiveCommand::LeaveRoom);
            self.room_code.clear();
            self.local_virtual_ip = None;
            self.peer_virtual_ips.clear();
            self.push_log(LogLevel::Info, "ara::room", "正在退出当前房间…", now);
        }
    }

    pub fn apply_policy(&mut self, now: f64) {
        let trimmed = self.rate_input.trim();
        let bytes_per_sec = if trimmed.is_empty() || trimmed == "0" {
            self.rate_error = None;
            0
        } else if let Some(val) = parse_canonical_u64(trimmed) {
            self.rate_error = None;
            val.saturating_mul(self.rate_unit.multiplier())
        } else {
            self.rate_error = Some("请输入有效非负整数".to_owned());
            return;
        };
        self.preferred.file_bytes_per_sec = bytes_per_sec;

        #[cfg(feature = "test-harness")]
        if self.demo_mode {
            self.effective = self.preferred.simulated_effective();
            self.push_log(
                LogLevel::Info,
                "ara::policy",
                format!(
                    "已更新传输策略：模式={}，限速={}",
                    self.preferred.mode.label(),
                    if bytes_per_sec == 0 {
                        "不限".to_owned()
                    } else {
                        format_rate(bytes_per_sec)
                    }
                ),
                now,
            );
            self.notify("已应用传输策略", now);
            return;
        }

        #[cfg(any(target_os = "linux", windows))]
        if let Some(driver) = &self.live_driver {
            let expected = self.policy_revision.unwrap_or(0);
            match driver.send(LiveCommand::SetPolicyCas {
                expected_revision: expected,
                policy: self.preferred,
            }) {
                Ok(()) => {
                    self.push_log(
                        LogLevel::Info,
                        "ara::policy",
                        format!("已提交策略更新（rev {expected}）"),
                        now,
                    );
                }
                Err(e) => self.notify(e, now),
            }
        }
    }

    pub fn send_file_path(&mut self, peer_id: [u8; 32], path: PathBuf, now: f64) {
        let display = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("file")
            .to_owned();
        #[cfg(feature = "test-harness")]
        if self.demo_mode {
            let size = std::fs::metadata(&path)
                .map(|m| m.len().max(MIB))
                .unwrap_or(64 * MIB);
            let peer_hex = self
                .peers
                .iter()
                .find(|p| p.peer_id == peer_id)
                .map(|p| p.peer_hex.clone())
                .unwrap_or_default();
            let tid = self.next_transfer_id;
            self.next_transfer_id += 1;
            self.saved_transfer_paths.insert(tid, path);
            self.transfers.insert(
                0,
                TransferStatus {
                    transfer_id: tid,
                    peer_hex,
                    display_name: display.clone(),
                    size,
                    persisted: 0,
                    incoming: false,
                    state: TransferState::Active,
                    bytes_per_sec: 4 * MIB,
                },
            );
            self.push_log(
                LogLevel::Info,
                "ara::xfer",
                format!("开始发送文件：{display} ({})", format_iec_bytes(size)),
                now,
            );
            self.notify("已发起文件传输", now);
            return;
        }

        #[cfg(any(target_os = "linux", windows))]
        if let Some(driver) = &self.live_driver {
            let source_path = path.to_string_lossy().into_owned();
            match driver.send(LiveCommand::SendFile {
                peer_id,
                source_path,
            }) {
                Ok(()) => {
                    self.push_log(
                        LogLevel::Info,
                        "ara::xfer",
                        format!("已提交文件发送请求：{display}"),
                        now,
                    );
                    self.notify("已提交发送请求", now);
                }
                Err(e) => self.notify(e, now),
            }
        }
    }

    pub fn accept_transfer(&mut self, transfer_id: u64, dest: PathBuf, now: f64) {
        self.saved_transfer_paths.insert(transfer_id, dest.clone());
        #[cfg(feature = "test-harness")]
        if self.demo_mode {
            if let Some(t) = self
                .transfers
                .iter_mut()
                .find(|t| t.transfer_id == transfer_id)
            {
                t.state = TransferState::Active;
                t.bytes_per_sec = 5 * MIB;
            }
            self.push_log(
                LogLevel::Info,
                "ara::xfer",
                format!("已接受传输 #{transfer_id}，保存至 {}", dest.display()),
                now,
            );
            return;
        }

        #[cfg(any(target_os = "linux", windows))]
        if let Some(driver) = &self.live_driver {
            let dest_path = dest.to_string_lossy().into_owned();
            match driver.send(LiveCommand::AcceptFile {
                transfer_id,
                dest_path: dest_path.clone(),
            }) {
                Ok(()) => {
                    self.push_log(
                        LogLevel::Info,
                        "ara::xfer",
                        format!("已接受传输 #{transfer_id} → {dest_path}"),
                        now,
                    );
                }
                Err(e) => self.notify(e, now),
            }
        }
    }

    pub fn apply_transfer_action(&mut self, transfer_id: u64, action: TransferAction, now: f64) {
        if action == TransferAction::Accept {
            let name = self
                .transfers
                .iter()
                .find(|t| t.transfer_id == transfer_id)
                .map(|t| t.display_name.clone())
                .unwrap_or_else(|| format!("transfer_{transfer_id}.bin"));
            let dest = resolve_receive_path(
                &self.prefs.default_save_dir,
                &name,
                self.prefs.file_conflict_policy,
            );
            self.accept_transfer(transfer_id, dest, now);
            return;
        }

        #[cfg(feature = "test-harness")]
        if self.demo_mode {
            if let Some(t) = self
                .transfers
                .iter_mut()
                .find(|t| t.transfer_id == transfer_id)
            {
                match action {
                    TransferAction::Decline | TransferAction::Cancel => {
                        t.state = TransferState::Cancelled;
                        t.bytes_per_sec = 0;
                    }
                    TransferAction::Pause => {
                        t.state = TransferState::Paused;
                        t.bytes_per_sec = 0;
                    }
                    TransferAction::Resume => {
                        t.state = TransferState::Active;
                        t.bytes_per_sec = 4 * MIB;
                    }
                    TransferAction::Accept => {}
                }
            }
            return;
        }

        #[cfg(any(target_os = "linux", windows))]
        if let Some(driver) = &self.live_driver {
            let cmd = match action {
                TransferAction::Decline => LiveCommand::DeclineFile(transfer_id),
                TransferAction::Pause => LiveCommand::PauseTransfer(transfer_id),
                TransferAction::Resume => LiveCommand::ResumeTransfer(transfer_id),
                TransferAction::Cancel => LiveCommand::CancelTransfer(transfer_id),
                TransferAction::Accept => return,
            };
            if let Err(e) = driver.send(cmd) {
                self.notify(e, now);
            }
        }
    }

    pub fn toggle_peer_acl(&mut self, peer_id: [u8; 32], now: f64) {
        let prev = self.peer_acl.get(&peer_id).copied();
        let next = !self.peer_allows_files(&peer_id);
        self.peer_acl.insert(peer_id, next);

        #[cfg(any(target_os = "linux", windows))]
        if !self.is_demo_mode()
            && let Some(driver) = &self.live_driver
            && let Err(e) = driver.send(LiveCommand::SetPeerFileGrant {
                peer_id,
                allow_files: next,
            })
        {
            match prev {
                Some(v) => {
                    self.peer_acl.insert(peer_id, v);
                }
                None => {
                    self.peer_acl.remove(&peer_id);
                }
            }
            self.notify(e, now);
            return;
        }

        self.push_log(
            LogLevel::Info,
            "ara::acl",
            format!("已{}节点的文件接收授权", if next { "开启" } else { "关闭" }),
            now,
        );
    }

    pub fn peer_allows_files(&self, peer_id: &[u8; 32]) -> bool {
        *self.peer_acl.get(peer_id).unwrap_or(&false)
    }

    pub fn preview_passkey_input(&mut self) {
        let trimmed = self.passkey_input.trim();
        if trimmed.is_empty() {
            self.passkey_preview = None;
            self.passkey_error = None;
            return;
        }
        match parse_passkey_input(trimmed) {
            Ok(tok) => {
                self.passkey_preview = Some(PasskeyPreview::from(&tok));
                self.passkey_error = None;
            }
            Err(_) => {
                self.passkey_preview = None;
                self.passkey_error =
                    Some("通行密钥格式无效（需 arakey1_... 或 .arakey JSON）".to_owned());
            }
        }
    }

    pub fn import_passkey_bytes(&mut self, bytes: &[u8], now: f64) {
        if bytes.len() > MAX_PASSKEY_INPUT_BYTES {
            self.passkey_error = Some("通行密钥文件超过 16 KiB 上限".to_owned());
            self.notify("通行密钥文件过大", now);
            return;
        }
        let Ok(text) = std::str::from_utf8(bytes) else {
            self.passkey_error = Some("通行密钥文件不是有效的 UTF-8 文本".to_owned());
            self.notify("文件编码无效", now);
            return;
        };
        match parse_passkey_input(text) {
            Ok(tok) => {
                self.passkey_input = text.to_owned();
                self.passkey_preview = Some(PasskeyPreview::from(&tok));
                self.passkey_error = None;
                self.notify("已解析 .arakey 通行密钥，正在连接…", now);
                self.connect_with_passkey(now);
            }
            Err(_) => {
                self.passkey_error = Some("无法识别的 .arakey 通行密钥文件".to_owned());
                self.notify("无效的通行密钥文件", now);
            }
        }
    }

    pub fn import_dropped_file(&mut self, path: &std::path::Path, now: f64) {
        use std::io::Read;
        let Ok(meta) = std::fs::symlink_metadata(path) else {
            self.passkey_error = Some("无法读取拖入的文件".to_owned());
            return;
        };
        if meta.file_type().is_symlink() || !meta.is_file() {
            self.passkey_error = Some("仅支持拖入普通 .arakey 文件".to_owned());
            return;
        }
        let mut buf = Vec::new();
        let Ok(file) = std::fs::File::open(path) else {
            self.passkey_error = Some("打开通行密钥文件失败".to_owned());
            return;
        };
        if file
            .take((MAX_PASSKEY_INPUT_BYTES + 1) as u64)
            .read_to_end(&mut buf)
            .is_err()
        {
            self.passkey_error = Some("读取通行密钥文件失败".to_owned());
            return;
        }
        self.import_passkey_bytes(&buf, now);
    }

    pub fn connect_with_passkey(&mut self, now: f64) {
        let raw = self.passkey_input.trim().to_owned();
        let tok = match parse_passkey_input(&raw) {
            Ok(t) => t,
            Err(_) => {
                self.passkey_preview = None;
                self.passkey_error = Some("通行密钥无效，请检查内容".to_owned());
                return;
            }
        };
        self.passkey_error = None;
        let target_url = tok.control_url.clone();
        let target_pin = ara_proto::passkey::encode_hex(&tok.authority_peer_id.0);
        // Clear plaintext passkey input immediately after extracting payload so secrets never linger.
        self.passkey_input.clear();
        self.passkey_preview = Some(PasskeyPreview::from(&tok));

        self.control_url = target_url.clone();
        self.last_valid_control_url = target_url.clone();
        self.authority_peer_id_input = target_pin.clone();
        self.authority_peer_id = Some(target_pin.clone());
        self.authority_peer_id_error = None;
        self.prefs.control_url = target_url.clone();
        self.prefs.authority_peer_id = target_pin.clone();
        self.prefs
            .record_recent_server(&self.server_name, &target_url);

        #[cfg(any(target_os = "linux", windows))]
        {
            self.stop_live_backend();
            let use_shared = self.custom_state_dir.is_none();
            let dir = match &self.custom_state_dir {
                Some(d) => d.clone(),
                None => match default_state_dir() {
                    Ok(d) => d,
                    Err(e) => {
                        self.last_error = Some(e.to_string());
                        return;
                    }
                },
            };
            let staged_path = match write_pending_passkey_file(&dir, &raw) {
                Ok(p) => p,
                Err(e) => {
                    self.passkey_error = Some(format!("写入临时密钥失败：{e}"));
                    return;
                }
            };
            let display_name = self.local_username.trim().to_owned();
            let enable_tun = self.prefs.enable_tun;
            let (tx, rx) = std::sync::mpsc::channel();
            self.daemon_launch_rx = Some(rx);
            self.scene = AppScene::StartingDaemon;
            self.push_log(
                LogLevel::Info,
                "ara::passkey",
                "正在使用通行密钥启动服务并连接…",
                now,
            );
            std::thread::Builder::new()
                .name("ara-daemon-launch".to_owned())
                .spawn(move || {
                    let res = if use_shared {
                        start_shared_daemon_with_opts(
                            &dir,
                            Some(target_url.as_str()),
                            Some(target_pin.as_str()),
                            (!display_name.is_empty()).then_some(display_name.as_str()),
                            Some(&staged_path),
                            enable_tun,
                        )
                    } else {
                        start_owned_daemon_with_opts(
                            &dir,
                            Some(target_url.as_str()),
                            Some(target_pin.as_str()),
                            (!display_name.is_empty()).then_some(display_name.as_str()),
                            Some(&staged_path),
                            enable_tun,
                        )
                    }
                    .map_err(|e| e.to_string());
                    let _ = tx.send(res);
                })
                .ok();
        }
    }

    pub fn ping_peer(&mut self, peer_id: [u8; 32], now: f64) {
        #[cfg(feature = "test-harness")]
        if self.demo_mode {
            if let Some(p) = self.peers.iter().find(|p| p.peer_id == peer_id) {
                self.peer_ping_results.insert(peer_id, (p.rtt_ms, p.path));
                self.notify(format!("Ping (演示): {} ms", p.rtt_ms), now);
            }
            return;
        }
        #[cfg(any(target_os = "linux", windows))]
        if let Some(driver) = &self.live_driver {
            match driver.send(LiveCommand::PingPeer(peer_id)) {
                Ok(()) => self.notify("正在发送 Ping 探测…", now),
                Err(e) => self.notify(e, now),
            }
        }
    }

    #[allow(dead_code)]
    pub fn refresh_net_status(&mut self) {
        #[cfg(any(target_os = "linux", windows))]
        if !self.is_demo_mode()
            && let Some(driver) = &self.live_driver
        {
            let _ = driver.send(LiveCommand::GetNetStatus);
        }
    }

    pub fn repair_network(&mut self, now: f64) {
        #[cfg(feature = "test-harness")]
        if self.demo_mode {
            self.push_log(
                LogLevel::Info,
                "ara::net",
                "已执行网络路径探测与隧道刷新（演示）",
                now,
            );
            self.notify("网络修复已完成", now);
            return;
        }
        #[cfg(any(target_os = "linux", windows))]
        if let Some(driver) = &self.live_driver {
            match driver.send(LiveCommand::RepairNetwork) {
                Ok(()) => {
                    self.push_log(LogLevel::Info, "ara::net", "已发送网络修复指令", now);
                    self.notify("正在修复网络连接…", now);
                }
                Err(e) => self.notify(e, now),
            }
        } else {
            self.notify("请先启动本机服务", now);
        }
    }

    pub fn export_diagnostics(&mut self, now: f64) {
        #[cfg(feature = "test-harness")]
        if self.demo_mode {
            self.diagnostics.last_daemon_diag =
                Some("已生成演示诊断快照（不含房间码与私钥）".to_owned());
            self.notify("已生成诊断快照", now);
            return;
        }
        #[cfg(any(target_os = "linux", windows))]
        if let Some(driver) = &self.live_driver {
            match driver.send(LiveCommand::ExportDiagnostics) {
                Ok(()) => {
                    self.push_log(LogLevel::Info, "ara::diag", "已请求守护进程导出诊断包", now);
                    self.notify("正在导出诊断包…", now);
                }
                Err(e) => self.notify(e, now),
            }
        } else {
            self.notify("未连接守护进程", now);
        }
    }

    pub fn run_diagnostics_check(&mut self, ctx: &egui::Context, now: f64) {
        self.diagnostics.tun_elevated = is_process_elevated();
        self.diagnostics.last_checked_label = format_wall_clock_now();
        let url = self.control_url.clone();
        let probe_arc = self.diagnostics.control_probe.clone();
        if let Ok(mut g) = probe_arc.lock() {
            *g = ControlProbeState::Checking;
        }
        let wake = ctx.clone();
        std::thread::spawn(move || {
            let result = probe_control_plane_tcp(&url);
            if let Ok(mut g) = probe_arc.lock() {
                *g = result;
            }
            wake.request_repaint();
        });
        self.push_log(
            LogLevel::Info,
            "ara::diag",
            "已触发本机与控制面连通性诊断",
            now,
        );
    }

    pub fn update_snapshot(&self) -> UpdateUiState {
        self.update_state
            .lock()
            .map(|g| g.clone())
            .unwrap_or(UpdateUiState::Idle)
    }

    pub fn take_relaunch_ready(&self) -> bool {
        self.relaunch_ready.swap(false, Ordering::AcqRel)
    }

    pub fn check_for_updates(&mut self, ctx: &egui::Context, now: f64, silent: bool) {
        if silent && self.is_demo_mode() {
            return;
        }
        let pubkey = match ara_update::resolve_pinned_public_key(None) {
            Ok(key) => key,
            Err(_) if silent => return,
            Err(_) => {
                if let Ok(mut g) = self.update_state.lock() {
                    *g = UpdateUiState::Error(
                        "当前本地构建未内置发布验签公钥（需通过正式 Release 构建或设置 ARA_UPDATE_PUBLIC_KEY_HEX）".to_owned(),
                    );
                }
                return;
            }
        };
        let Ok(current_version) = SemVer::parse(env!("CARGO_PKG_VERSION")) else {
            return;
        };
        if let Ok(mut g) = self.update_state.lock() {
            if matches!(
                *g,
                UpdateUiState::Checking | UpdateUiState::Downloading { .. }
            ) {
                return;
            }
            *g = UpdateUiState::Checking;
        }
        let peer_protocols = self.daemon_ipc_range.map(|ipc| ProtocolSet {
            control_api: None,
            ipc: Some(ipc),
            peer: None,
        });
        let cfg = ara_update::UpdateConfig::for_production(
            Component::Desktop,
            current_version,
            pubkey,
            peer_protocols,
        );
        let state_arc = self.update_state.clone();
        let wake = ctx.clone();
        if !silent {
            self.push_log(LogLevel::Info, "ui::updater", "正在检查新版本…", now);
        }
        std::thread::spawn(move || {
            let next = tokio::runtime::Builder::new_current_thread()
                .enable_io()
                .enable_time()
                .build()
                .map_err(|e| ara_update::UpdateError::Io(e.to_string()))
                .and_then(|rt| rt.block_on(ara_update::check_update(&cfg)));
            let ui_state = match next {
                Ok(ara_update::UpdateCheckResult::UpToDate { .. }) => UpdateUiState::UpToDate,
                Ok(ara_update::UpdateCheckResult::UpdateAvailable {
                    latest,
                    manifest,
                    asset,
                    ..
                }) => UpdateUiState::Available {
                    version: latest.to_string(),
                    notes: manifest.notes,
                    asset,
                },
                Ok(ara_update::UpdateCheckResult::Incompatible { latest, reason, .. }) => {
                    UpdateUiState::Incompatible {
                        version: latest.to_string(),
                        reason,
                    }
                }
                Err(e) if silent => {
                    let _ = e;
                    UpdateUiState::Idle
                }
                Err(e) => UpdateUiState::Error(format!("检查更新失败：{e}")),
            };
            if let Ok(mut g) = state_arc.lock() {
                *g = ui_state;
            }
            wake.request_repaint();
        });
    }

    pub fn apply_available_update(&mut self, ctx: &egui::Context, now: f64) {
        let UpdateUiState::Available { version, asset, .. } = self.update_snapshot() else {
            return;
        };
        let Ok(pubkey) = ara_update::resolve_pinned_public_key(None) else {
            self.notify("缺少发布验签公钥，无法执行更新", now);
            return;
        };
        let Ok(current_version) = SemVer::parse(env!("CARGO_PKG_VERSION")) else {
            return;
        };
        let Ok(target_version) = SemVer::parse(&version) else {
            return;
        };
        let Ok(exe_path) = std::env::current_exe() else {
            self.notify("无法定位当前程序路径", now);
            return;
        };
        if let Ok(mut g) = self.update_state.lock() {
            *g = UpdateUiState::Downloading {
                version: version.clone(),
            };
        }
        self.push_log(
            LogLevel::Info,
            "ui::updater",
            format!("正在下载并校验 Ara Desktop v{version}…"),
            now,
        );
        let peer_protocols = self.daemon_ipc_range.map(|ipc| ProtocolSet {
            control_api: None,
            ipc: Some(ipc),
            peer: None,
        });
        let cfg = ara_update::UpdateConfig::for_production(
            Component::Desktop,
            current_version,
            pubkey,
            peer_protocols,
        );
        let state_arc = self.update_state.clone();
        let relaunch_flag = self.relaunch_ready.clone();
        let wake = ctx.clone();
        std::thread::spawn(move || {
            let outcome = tokio::runtime::Builder::new_current_thread()
                .enable_io()
                .enable_time()
                .build()
                .map_err(|e| ara_update::UpdateError::Io(e.to_string()))
                .and_then(|rt| {
                    let staging = ara_update::create_private_staging_dir(&exe_path, "desktop")?;
                    let res = rt.block_on(async {
                        let staged = ara_update::download_and_stage(&cfg, &asset, &staging).await?;
                        ara_update::smoke_verify_binary(&staged, &target_version)?;
                        let expected_sha = asset.binary_sha256.as_deref().unwrap_or(&asset.sha256);
                        ara_update::install_binary_atomic_verified(
                            &exe_path,
                            &staged,
                            Some(expected_sha),
                        )?;
                        Ok::<(), ara_update::UpdateError>(())
                    });
                    let _ = std::fs::remove_dir_all(&staging);
                    res?;
                    crate::win_platform::release_single_instance_lock();
                    ara_update::spawn_relaunch(&exe_path, &["--wait-relaunch"])
                        .map_err(|e| ara_update::UpdateError::Io(e.to_string()))?;
                    Ok(())
                });
            match outcome {
                Ok(()) => {
                    relaunch_flag.store(true, Ordering::Release);
                }
                Err(err) => {
                    if let Ok(mut g) = state_arc.lock() {
                        *g = UpdateUiState::Error(format!("更新失败：{err}"));
                    }
                }
            }
            wake.request_repaint();
        });
    }

    pub fn sanitize_shareable_text(input: &str) -> String {
        let mut out = String::with_capacity(input.len());
        let mut i = 0usize;
        let bytes = input.as_bytes();
        while i < bytes.len() {
            let rest = &input[i..];
            if rest.starts_with("arakey1_") {
                out.push_str("arakey1_[redacted]");
                i += "arakey1_".len();
                while i < bytes.len()
                    && (bytes[i].is_ascii_alphanumeric() || matches!(bytes[i], b'_' | b'-'))
                {
                    i += 1;
                }
                continue;
            }
            if rest.starts_with("https://") || rest.starts_with("http://") {
                out.push_str("[url-redacted]");
                while i < bytes.len() && !bytes[i].is_ascii_whitespace() {
                    i += 1;
                }
                continue;
            }
            if rest.starts_with("room_code=")
                && rest.len() >= 16
                && rest.as_bytes()[10..16].iter().all(u8::is_ascii_digit)
            {
                out.push_str("room_code=[redacted]");
                i += 16;
                continue;
            }
            if bytes.len() - i >= 9 && bytes[i..i + 9].eq_ignore_ascii_case(b"c:\\users\\") {
                out.push_str(&input[i..i + 9]);
                out.push_str("[user]");
                i += 9;
                while i < bytes.len()
                    && !bytes[i].is_ascii_whitespace()
                    && !matches!(bytes[i], b'\\' | b'/')
                {
                    i += 1;
                }
                continue;
            }
            if rest.starts_with("/home/") {
                out.push_str("/home/[user]");
                i += 6;
                while i < bytes.len() && !bytes[i].is_ascii_whitespace() && bytes[i] != b'/' {
                    i += 1;
                }
                continue;
            }
            let ch = rest.chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
        }
        out
    }

    pub fn format_diagnostics_report(&self) -> String {
        let probe = match self.diagnostics.probe_state() {
            ControlProbeState::Idle => "未检测".to_owned(),
            ControlProbeState::Checking => "检测中…".to_owned(),
            ControlProbeState::Reachable { rtt_ms, .. } => {
                format!("可达（[redacted]，TCP 建连 {rtt_ms} ms）")
            }
            ControlProbeState::Unreachable(_) => "不可达（details redacted）".to_owned(),
        };
        let (nat_text, _) = self.nat_path_summary();
        let report = format!(
            "=== Ara 网络诊断报告 ===\n\
             版本: v{}\n\
             运行模式: {}\n\
             连接状态: {}\n\
             守护进程 PID: {}\n\
             控制面地址: {}\n\
             控制面探测: {}\n\
             虚拟网卡(TUN)权限: {}\n\
             房间状态: {}\n\
             在线节点数: {}\n\
             NAT/路径评估: {}\n\
             当前 P99 延迟: {} ms\n\
             当前上行速率: {}\n\
             最近检测时间: {}\n",
            env!("CARGO_PKG_VERSION"),
            if self.is_demo_mode() {
                "演示模式"
            } else {
                "实机 C7 IPC"
            },
            self.scene.label(),
            if self.daemon_pid.is_some() {
                "[redacted]"
            } else {
                "未启动"
            },
            if self.control_url.trim().is_empty() {
                "未配置（单机模式）"
            } else {
                "[redacted]"
            },
            probe,
            if self.diagnostics.tun_elevated {
                "就绪（管理员权限）"
            } else {
                "缺少管理员权限（建议提权重启）"
            },
            if self.room_name.is_some() {
                "已加入（名称已脱敏）"
            } else {
                "未加入"
            },
            self.peers.len(),
            nat_text,
            self.game_p99_ms,
            format_rate(self.tx_bytes_per_sec),
            self.diagnostics.last_checked_label,
        );
        Self::sanitize_shareable_text(&report)
    }

    #[cfg(windows)]
    pub fn set_window_hidden(&self, hidden: bool) {
        #[cfg(any(target_os = "linux", windows))]
        if !self.is_demo_mode()
            && let Some(driver) = &self.live_driver
        {
            let _ = driver.send(LiveCommand::SetHidden(hidden));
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

    #[cfg(feature = "test-harness")]
    pub fn apply_demo_dataset(&mut self, ds: DemoDataset, now: f64) {
        if !self.demo_mode {
            return;
        }
        self.demo_dataset = ds;
        self.stress_1024 = ds == DemoDataset::Huge1024;
        self.peer_cache_gen = self.peer_cache_gen.wrapping_add(1);
        self.peer_switch_notes.clear();
        self.path_changes.clear();
        match ds {
            DemoDataset::Normal => {
                self.room_name = Some("山谷联机室".to_owned());
                self.populate_demo_room();
            }
            DemoDataset::Empty => {
                self.room_name = Some("空房间".to_owned());
                self.peers.clear();
                self.peer_acl.clear();
                self.transfers.clear();
                self.p99_history.clear();
                self.game_p99_ms = 0;
                self.tx_bytes_per_sec = 0;
            }
            DemoDataset::Single => {
                self.room_name = Some("Single Peer Room".to_owned());
                let (peer_id, peer_hex, _) = peer_hex_from_index(0);
                self.peers = vec![PeerStatus {
                    peer_id,
                    peer_hex: peer_hex.clone(),
                    label: "Jo".to_owned(),
                    path: PathKind::Direct,
                    path_id: 1,
                    rtt_ms: 12,
                    jitter_ms: 1,
                    loss_ppm: 0,
                }];
                self.peer_acl = [(peer_id, true)].into_iter().collect();
                self.transfers = vec![TransferStatus {
                    transfer_id: 5001,
                    peer_hex,
                    display_name: "notes.txt".to_owned(),
                    size: 1024 * 1024,
                    persisted: 512 * 1024,
                    incoming: false,
                    state: TransferState::Active,
                    bytes_per_sec: 256 * 1024,
                }];
                self.p99_history = [Some(12), Some(13), Some(12)].into_iter().collect();
                self.game_p99_ms = 12;
                self.tx_bytes_per_sec = 256 * 1024;
            }
            DemoDataset::WorstCase => {
                self.room_name =
                    Some("超长房间名称-Northwind-Engineering-War-Room-2026".to_owned());
                let rows = [
                    (
                        "Aleksandra Wiśniewska-Kowalczyk",
                        PathKind::RelayPair,
                        9999,
                        888,
                        999_900,
                    ),
                    (
                        "星澜·极长昵称测试节点🚀-Northwind",
                        PathKind::TcpRelay,
                        1420,
                        320,
                        125_000,
                    ),
                    ("Jo", PathKind::Direct, 1, 0, 0),
                    (
                        "bartholomew.fitzgerald@northwind.example.com",
                        PathKind::UdpRelay,
                        250,
                        45,
                        5_000,
                    ),
                    ("离线测试节点-Offline", PathKind::Offline, 0, 0, 0),
                ];
                self.peers = rows
                    .iter()
                    .enumerate()
                    .map(|(i, (label, path, rtt, jit, loss))| {
                        let (peer_id, peer_hex, _) = peer_hex_from_index(i);
                        PeerStatus {
                            peer_id,
                            peer_hex,
                            label: (*label).to_owned(),
                            path: *path,
                            path_id: 9000 + i as u64,
                            rtt_ms: *rtt,
                            jitter_ms: *jit,
                            loss_ppm: *loss,
                        }
                    })
                    .collect();
                self.peer_switch_notes.insert(
                    self.peers[0].peer_id,
                    "Direct → Dual Relay (R1 → R2) due to symmetric NAT + 18% loss".to_owned(),
                );
                self.peer_acl = self
                    .peers
                    .iter()
                    .enumerate()
                    .map(|(i, p)| (p.peer_id, i % 2 == 0))
                    .collect();
                self.transfers = vec![
                    TransferStatus {
                        transfer_id: 6001,
                        peer_hex: self.peers[0].peer_hex.clone(),
                        display_name: "Q3-infrastructure-telemetry-export-final-v12-signed.tar.zst"
                            .to_owned(),
                        size: 48 * 1024 * MIB,
                        persisted: 12 * 1024 * MIB,
                        incoming: true,
                        state: TransferState::Active,
                        bytes_per_sec: 128 * MIB,
                    },
                    TransferStatus {
                        transfer_id: 6002,
                        peer_hex: self.peers[1].peer_hex.clone(),
                        display_name: "a".to_owned(),
                        size: 0,
                        persisted: 0,
                        incoming: true,
                        state: TransferState::Offered,
                        bytes_per_sec: 0,
                    },
                ];
                self.path_changes.push_front(PathChange {
                    sequence: 99_999,
                    peer_label: "Aleksandra Wiśniewska-Kowalczyk".to_owned(),
                    from: PathKind::Direct,
                    to: PathKind::RelayPair,
                });
                self.p99_history = [Some(12), None, Some(450), Some(9999), Some(240)]
                    .into_iter()
                    .collect();
                self.game_p99_ms = 9999;
                self.tx_bytes_per_sec = 128 * MIB;
                self.push_log(
                    LogLevel::Warn,
                    "ara::break_ui",
                    "Worst-case stress line: bartholomew.fitzgerald@northwind-industries-holdings.example.com /path/without/spaces/Q3-infrastructure-telemetry-export-final-v12.tar.zst",
                    now,
                );
                self.notify(
                    "Worst-case toast notification that is intentionally quite long to test clipping",
                    now,
                );
            }
            DemoDataset::Huge1024 => {
                self.room_name = Some("1,024 节点压测".to_owned());
                self.toggle_stress_1024(true, now);
            }
        }
    }

    #[cfg(feature = "test-harness")]
    pub fn toggle_stress_1024(&mut self, enable: bool, now: f64) {
        if !self.demo_mode {
            return;
        }
        self.stress_1024 = enable;
        self.demo_dataset = if enable {
            DemoDataset::Huge1024
        } else {
            DemoDataset::Normal
        };
        self.peer_cache_gen = self.peer_cache_gen.wrapping_add(1);
        if enable {
            self.peers = (0..1024usize)
                .map(|i| {
                    let (peer_id, peer_hex, label) = peer_hex_from_index(i);
                    let path = PathKind::ALL[i % 5];
                    PeerStatus {
                        peer_id,
                        peer_hex,
                        label: format!("node-{label}"),
                        path,
                        path_id: 2000 + i as u64,
                        rtt_ms: if path == PathKind::Offline {
                            0
                        } else {
                            10 + (i as u32 % 85)
                        },
                        jitter_ms: if path == PathKind::Offline {
                            0
                        } else {
                            1 + (i as u32 % 14)
                        },
                        loss_ppm: if path == PathKind::Offline {
                            0
                        } else {
                            (i as u32 % 12) * 500
                        },
                    }
                })
                .collect();
            self.push_log(
                LogLevel::Info,
                "ara::demo",
                "已切换至 1,024 节点压测视图",
                now,
            );
        } else {
            self.populate_demo_room();
        }
    }

    #[cfg(feature = "test-harness")]
    fn populate_demo_room(&mut self) {
        let names = ["阿澈", "云帆", "星澜", "晚风", "青禾"];
        self.peers = (0..5usize)
            .map(|i| {
                let (peer_id, peer_hex, _) = peer_hex_from_index(i);
                let path = PathKind::ALL[i];
                PeerStatus {
                    peer_id,
                    peer_hex,
                    label: names[i].to_owned(),
                    path,
                    path_id: 1001 + i as u64,
                    rtt_ms: if path == PathKind::Offline {
                        0
                    } else {
                        14 + i as u32 * 15
                    },
                    jitter_ms: if path == PathKind::Offline {
                        0
                    } else {
                        1 + i as u32 * 2
                    },
                    loss_ppm: if path == PathKind::Offline {
                        0
                    } else {
                        i as u32 * 1200
                    },
                }
            })
            .collect();
        self.local_virtual_ip = Some("10.100.0.1".to_owned());
        self.peer_virtual_ips.clear();
        self.peer_acl = self.peers.iter().map(|p| (p.peer_id, true)).collect();
        self.transfers = vec![
            TransferStatus {
                transfer_id: 4001,
                peer_hex: self.peers[0].peer_hex.clone(),
                display_name: "palworld_save_pack.zip".to_owned(),
                size: 128 * MIB,
                persisted: 74 * MIB,
                incoming: true,
                state: TransferState::Active,
                bytes_per_sec: 6 * MIB,
            },
            TransferStatus {
                transfer_id: 4002,
                peer_hex: self.peers[1].peer_hex.clone(),
                display_name: "shader_cache_v2.bin".to_owned(),
                size: 48 * MIB,
                persisted: 0,
                incoming: true,
                state: TransferState::Offered,
                bytes_per_sec: 0,
            },
            TransferStatus {
                transfer_id: 4003,
                peer_hex: self.peers[2].peer_hex.clone(),
                display_name: "replay_clip_01.mp4".to_owned(),
                size: 32 * MIB,
                persisted: 32 * MIB,
                incoming: false,
                state: TransferState::Complete,
                bytes_per_sec: 0,
            },
        ];
        self.game_p99_ms = 22;
        self.tx_bytes_per_sec = 6 * MIB;
        self.effective = self.preferred.simulated_effective();
        self.p99_history.clear();
        for ms in [26, 24, 23, 25, 22, 21, 22] {
            self.p99_history.push_back(Some(ms));
        }
    }

    #[cfg(feature = "test-harness")]
    fn tick_demo(&mut self, now: f64) {
        if !self.sim_running || self.scene != AppScene::InRoom {
            return;
        }
        if now - self.last_tick_secs < 1.0 {
            return;
        }
        self.last_tick_secs = now;
        self.sequence = self.sequence.saturating_add(1);

        let jitter = (self.next_u64() % 9) as i32 - 4;
        self.game_p99_ms = (22 + jitter).clamp(11, 68) as u32;
        if self.p99_history.len() >= MAX_HISTORY_SAMPLES {
            self.p99_history.pop_front();
        }
        self.p99_history.push_back(Some(self.game_p99_ms));

        let mut total_tx = 0u64;
        for t in &mut self.transfers {
            if t.state == TransferState::Active {
                let step = t.bytes_per_sec.max(2 * MIB);
                t.persisted = t.persisted.saturating_add(step).min(t.size);
                total_tx = total_tx.saturating_add(step);
                if t.persisted >= t.size {
                    t.state = TransferState::Complete;
                    t.bytes_per_sec = 0;
                }
            }
        }
        self.tx_bytes_per_sec = total_tx.max(384 * 1024);
    }

    #[cfg(feature = "test-harness")]
    fn next_u64(&mut self) -> u64 {
        let mut x = self.rng_state;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.rng_state = x;
        x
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
    }
}

fn format_wall_clock_now() -> String {
    #[cfg(windows)]
    {
        #[repr(C)]
        struct WinSystemTime {
            year: u16,
            month: u16,
            day_of_week: u16,
            day: u16,
            hour: u16,
            minute: u16,
            second: u16,
            milliseconds: u16,
        }
        unsafe extern "system" {
            fn GetLocalTime(lp_system_time: *mut WinSystemTime);
        }
        let mut st = WinSystemTime {
            year: 0,
            month: 0,
            day_of_week: 0,
            day: 0,
            hour: 0,
            minute: 0,
            second: 0,
            milliseconds: 0,
        };
        unsafe {
            GetLocalTime(&mut st);
        }
        format!("{:02}:{:02}:{:02}", st.hour, st.minute, st.second)
    }
    #[cfg(not(windows))]
    {
        let secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let h = (secs / 3600) % 24;
        let m = (secs / 60) % 60;
        let s = secs % 60;
        format!("{h:02}:{m:02}:{s:02}")
    }
}

fn parse_host_port(url: &str) -> Result<String, &'static str> {
    let trimmed = url.trim();
    if trimmed.is_empty() {
        return Err("未配置控制面地址（单机模式）");
    }
    let (rest, default_port) = trimmed
        .strip_prefix("https://")
        .map(|rest| (rest, 443u16))
        .or_else(|| trimmed.strip_prefix("http://").map(|rest| (rest, 80u16)))
        .ok_or("URL 格式无效")?;
    let authority = rest.split('/').next().unwrap_or("");
    if authority.is_empty() {
        return Err("缺少主机地址");
    }
    if let Some(after_open) = authority.strip_prefix('[') {
        let Some((ipv6, tail)) = after_open.split_once(']') else {
            return Err("IPv6 地址缺少闭合括号");
        };
        if ipv6.is_empty() {
            return Err("IPv6 地址为空");
        }
        if tail.is_empty() {
            Ok(format!("[{ipv6}]:{default_port}"))
        } else if let Some(port) = tail.strip_prefix(':') {
            if port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) {
                return Err("端口格式无效");
            }
            Ok(format!("[{ipv6}]:{port}"))
        } else {
            Err("IPv6 地址后缀无效")
        }
    } else if authority.contains(':') {
        Ok(authority.to_owned())
    } else {
        Ok(format!("{authority}:{default_port}"))
    }
}

fn probe_control_plane_tcp(url: &str) -> ControlProbeState {
    let host_port = match parse_host_port(url) {
        Ok(hp) => hp,
        Err(msg) => return ControlProbeState::Unreachable(msg.to_owned()),
    };
    let Ok(mut addrs) = host_port.to_socket_addrs() else {
        return ControlProbeState::Unreachable(format!("DNS 解析失败：{host_port}"));
    };
    let Some(addr) = addrs.next() else {
        return ControlProbeState::Unreachable("未解析到可用 IP".to_owned());
    };
    let t0 = std::time::Instant::now();
    match TcpStream::connect_timeout(&addr, Duration::from_millis(1500)) {
        Ok(_) => ControlProbeState::Reachable {
            rtt_ms: t0.elapsed().as_millis(),
            addr: addr.to_string(),
        },
        Err(e) => ControlProbeState::Unreachable(format!("{addr} ({e})")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
            secret: [0x9a; 24],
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

        let doc = tok.encode_file_document().unwrap();
        let parsed = parse_passkey_input(&doc).unwrap();
        assert_eq!(parsed, tok);

        let oversized = vec![b'a'; MAX_PASSKEY_INPUT_BYTES + 1];
        backend.import_passkey_bytes(&oversized, 1.0);
        assert!(backend.passkey_error.is_some());

        let prefs_json = serde_json::to_string(&backend.prefs).unwrap();
        assert!(!prefs_json.contains(&tok.secret_hex()));
        assert!(!prefs_json.contains(&encoded));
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
            "passkey=arakey1_ABCDEF123456 url=https://ctrl.example.com/a room_code=123456 win=C:\\Users\\Alice\\state nix=/home/bob/.local",
            1.0,
        );
        let diag = backend.format_diagnostics_report();
        assert!(!diag.contains("4242"));
        assert!(!diag.contains("secret.example.com"));
        assert!(!diag.contains("PrivateTeam"));

        let logs = backend.export_logs_text();
        assert!(!logs.contains("arakey1_ABCDEF123456"));
        assert!(!logs.contains("ctrl.example.com"));
        assert!(!logs.contains("123456"));
        assert!(!logs.contains("Alice"));
        assert!(!logs.contains("/home/bob"));
        assert!(logs.contains("arakey1_[redacted]"));
        assert!(logs.contains("room_code=[redacted]"));
        assert!(logs.contains("C:\\Users\\[user]"));
        assert!(logs.contains("/home/[user]"));
    }
}

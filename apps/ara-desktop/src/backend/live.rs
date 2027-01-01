#[cfg(any(target_os = "linux", windows))]
use std::{collections::HashMap, path::PathBuf, sync::Arc, time::Duration};

#[cfg(any(target_os = "linux", windows))]
use crate::launcher::{
    OwnedDaemon, default_state_dir, probe_running_shared_daemon, start_owned_daemon_with_opts,
    start_shared_daemon_with_opts,
};
#[cfg(windows)]
use crate::live_driver::LiveCommand;
#[cfg(any(target_os = "linux", windows))]
use crate::live_driver::{LiveC7Driver, LiveEndpoint};
use crate::model::{
    LogLevel, MAX_HISTORY_SAMPLES, MAX_PATH_CHANGES, PathChange, PathKind, ReceiveMode,
    TransferState, valid_room_code,
};
#[cfg(any(target_os = "linux", windows))]
use crate::prefs::resolve_receive_path_with_fallback;

use super::{AppBackend, AppScene};

#[cfg(any(target_os = "linux", windows))]
pub(super) type DaemonLaunchResult = Result<OwnedDaemon, String>;

impl AppBackend {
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
        self.stop_shared_on_exit = false;
        self.owned_daemon = Some(owned);
        self.connect_live_driver(pid, ep, 0.0);
    }

    #[cfg(any(target_os = "linux", windows))]
    pub fn attach_live_daemon(&mut self, pid: u64, endpoint: LiveEndpoint) {
        self.external_daemon = true;
        self.stop_shared_on_exit = false;
        self.connect_live_driver(pid, endpoint, 0.0);
    }

    #[cfg(any(target_os = "linux", windows))]
    fn connect_live_driver(&mut self, pid: u64, endpoint: LiveEndpoint, now: f64) {
        #[cfg(feature = "test-harness")]
        {
            self.demo_mode = false;
        }
        self.auto_accepted_transfers.clear();
        self.saved_transfer_paths.clear();
        self.outbound_send_queue.clear();
        self.last_send_pump_seq = None;
        self.lan_discovery_enabled = false;
        self.pending_cancel_transfer = None;
        self.transfers.clear();
        self.is_room_owner = false;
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

    #[cfg(any(target_os = "linux", windows))]
    pub(super) fn spawn_daemon_launch(
        &mut self,
        url: String,
        auth: Option<String>,
        passkey_raw: Option<String>,
        log_scope: &'static str,
        start_msg: &'static str,
        now: f64,
    ) {
        if self.daemon_launch_rx.is_some() {
            return;
        }
        self.stop_live_backend();
        let use_shared = self.custom_state_dir.is_none();
        if use_shared && self.stop_attached_shared_daemon() {
            let deadline = std::time::Instant::now() + Duration::from_secs(2);
            while std::time::Instant::now() < deadline && probe_running_shared_daemon().is_some() {
                std::thread::sleep(Duration::from_millis(50));
            }
        }
        let dir = match &self.custom_state_dir {
            Some(d) => d.clone(),
            None => match default_state_dir() {
                Ok(d) => d,
                Err(e) => {
                    let msg = e.to_string();
                    self.last_error = Some(msg.clone());
                    self.push_log(LogLevel::Error, log_scope, msg, now);
                    return;
                }
            },
        };
        let display_name = self.local_username.trim().to_owned();
        let enable_tun = self.prefs.enable_tun;
        let auto_check_updates = self.prefs.auto_check_updates;
        let (tx, rx) = std::sync::mpsc::channel();
        match std::thread::Builder::new()
            .name("ara-daemon-launch".to_owned())
            .spawn(move || {
                let res = if use_shared {
                    start_shared_daemon_with_opts(
                        &dir,
                        (!url.is_empty()).then_some(url.as_str()),
                        auth.as_deref(),
                        (!display_name.is_empty()).then_some(display_name.as_str()),
                        passkey_raw.as_deref(),
                        enable_tun,
                        auto_check_updates,
                    )
                } else {
                    start_owned_daemon_with_opts(
                        &dir,
                        (!url.is_empty()).then_some(url.as_str()),
                        auth.as_deref(),
                        (!display_name.is_empty()).then_some(display_name.as_str()),
                        passkey_raw.as_deref(),
                        enable_tun,
                        auto_check_updates,
                    )
                }
                .map_err(|e| e.to_string());
                let _ = tx.send(res);
            }) {
            Ok(_) => {
                self.daemon_launch_rx = Some(rx);
                self.scene = AppScene::StartingDaemon;
                self.push_log(LogLevel::Info, log_scope, start_msg, now);
            }
            Err(e) => {
                let msg = format!("启动线程创建失败：{e}");
                self.scene = AppScene::Error;
                self.last_error = Some(msg.clone());
                self.push_log(LogLevel::Error, log_scope, msg, now);
                self.notify("启动本机服务失败", now);
            }
        }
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
        let config_dirty = std::mem::take(&mut self.daemon_config_dirty);
        self.external_daemon = false;

        #[cfg(any(target_os = "linux", windows))]
        {
            // When using the default shared state dir and config hasn't changed, attach to an
            // already-running shared `ara-client` daemon so GUI and CLI stay in sync.
            if self.custom_state_dir.is_none()
                && !config_dirty
                && let Some((pid, ep)) = probe_running_shared_daemon()
            {
                self.external_daemon = true;
                self.stop_shared_on_exit = false;
                self.connect_live_driver(pid, ep, now);
                return;
            }
            let url = self.control_url.trim().to_owned();
            let auth = self.authority_peer_id.clone();
            self.spawn_daemon_launch(url, auth, None, "ara::daemon", "正在启动本机守护进程…", now);
        }
        #[cfg(not(any(target_os = "linux", windows)))]
        let _ = config_dirty;
        #[cfg(all(feature = "test-harness", not(any(target_os = "linux", windows))))]
        {
            self.enter_demo_mode(now);
        }
    }

    pub fn disconnect(&mut self, now: f64) {
        self.stop_live_backend();
        #[cfg(any(target_os = "linux", windows))]
        {
            self.stop_attached_shared_daemon();
        }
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
        self.local_allow_files = false;
        self.lan_discovery_enabled = false;
        self.allow_exit = false;
        self.app_route_detail = None;
        self.room_subnet_cidr = None;
        self.peer_virtual_ips.clear();
        self.peer_network_blocked.clear();
        self.peer_exit_capable.clear();
        self.exit_pref_reapplied_gen = 0;
        self.lan_prefs_reapplied_key = None;
        self.app_prefs_reapplied_key = None;
        self.peer_acl.clear();
        self.room_name = None;
        self.room_code.clear();
        self.peers.clear();
        self.peer_cache_gen = self.peer_cache_gen.wrapping_add(1);
        self.transfers.clear();
        self.offer_first_seen.clear();
        self.p99_history.clear();
        self.path_changes.clear();
        self.metrics = None;
        self.game_p99_ms = 0;
        self.tx_bytes_per_sec = 0;
        self.last_error = None;
        self.push_log(LogLevel::Info, "ara::ipc", "已断开本机服务连接", now);
    }

    pub(super) fn stop_live_backend(&mut self) {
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

    #[cfg(any(target_os = "linux", windows))]
    pub(super) fn stop_attached_shared_daemon(&mut self) -> bool {
        if !self.stop_shared_on_exit {
            return false;
        }
        self.stop_shared_on_exit = false;
        if let Some((pid, LiveEndpoint::DefaultUser)) = self.last_live_target.take()
            && let Ok(pid32) = u32::try_from(pid)
        {
            let _ = ara_client::ipc::signal_daemon_stop(pid32);
            return true;
        }
        false
    }

    #[cfg(any(target_os = "linux", windows))]
    fn new_offers(&mut self, transfers: &[crate::model::TransferStatus]) -> usize {
        self.notified_offers
            .retain(|id| transfers.iter().any(|t| t.transfer_id == *id));
        transfers
            .iter()
            .filter(|t| {
                t.incoming
                    && t.state == TransferState::Offered
                    && self.notified_offers.insert(t.transfer_id)
            })
            .count()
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
                let path = crate::ipc_driver::map_path_kind(ping.path).unwrap_or(PathKind::Offline);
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
                self.local_allow_files = meta.local_allow_files;
                self.lan_discovery_enabled = meta.lan_discovery_enabled;
                self.allow_exit = meta.allow_exit;
                if meta.app_route_policy_detail.is_some() {
                    self.app_route_detail = meta.app_route_policy_detail;
                }
                let app_reapplied = self
                    .app_prefs_reapplied_key
                    .as_ref()
                    .is_some_and(|(g, c)| *g == self.connection_generation && c == &self.room_code);
                if !self.app_route_dirty && (self.prefs.app_route_mode == 0 || app_reapplied) {
                    self.app_route_mode = meta.app_route_mode;
                    self.exit_peer_id = meta.exit_peer_id;
                    self.dns_via_exit = meta.dns_via_exit;
                    if !meta.app_route_paths.is_empty() || meta.app_route_mode == 0 {
                        self.app_route_paths = meta.app_route_paths;
                    }
                }
                let lan_reapplied = self
                    .lan_prefs_reapplied_key
                    .as_ref()
                    .is_some_and(|(g, c)| *g == self.connection_generation && c == &self.room_code);
                if !self.lan_cfg_dirty
                    && (lan_reapplied
                        || (self.prefs.extra_lan_ports.trim().is_empty() && !self.prefs.allow_mdns))
                {
                    self.allow_mdns = meta.allow_mdns;
                    self.extra_lan_ports_input = meta
                        .extra_lan_ports
                        .iter()
                        .map(u16::to_string)
                        .collect::<Vec<_>>()
                        .join(", ");
                }
                self.peer_exit_capable = meta.peer_exit_capable;
                let meta_connected = meta.connected;
                let meta_allow_exit = meta.allow_exit;
                if meta.subnet_cidr.is_some() || self.room_name.is_none() {
                    self.room_subnet_cidr = meta.subnet_cidr;
                }
                self.is_room_owner = meta.is_room_owner;
                if let Some(code) = meta.room_code {
                    self.room_code = code;
                }
                if !meta.peer_virtual_ips.is_empty() || self.peers.is_empty() {
                    self.peer_virtual_ips = meta.peer_virtual_ips;
                }
                if !meta.peer_allow_files.is_empty() || self.peers.is_empty() {
                    self.peer_acl = meta.peer_allow_files;
                }
                if !meta.peer_network_blocked.is_empty() || self.peers.is_empty() {
                    self.peer_network_blocked = meta.peer_network_blocked;
                }
                if meta.net_status.is_some() {
                    self.net_status = meta.net_status;
                }
                if meta.metrics.is_some() {
                    self.metrics = meta.metrics;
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
                if meta_connected && self.exit_pref_reapplied_gen != self.connection_generation {
                    self.exit_pref_reapplied_gen = self.connection_generation;
                    if self.prefs.allow_exit && !meta_allow_exit {
                        self.set_exit_service(true, now);
                    }
                }
            }

            if let Some((_gen, snap)) = snap_update {
                let incoming = self.new_offers(&snap.transfers);
                self.apply_live_snapshot(snap, now);
                if incoming > 0 {
                    let text = if self.language().is_en() {
                        format!("New file requests: {incoming}")
                    } else {
                        format!("收到 {incoming} 个文件请求")
                    };
                    self.notify(text.clone(), now);
                    self.pending_offer_alert = Some(text);
                    crate::win_platform::play_offer_alert(self.prefs.alert_volume, incoming);
                }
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

            if self.scene == AppScene::InRoom && !self.room_code.is_empty() {
                let lan_done = self
                    .lan_prefs_reapplied_key
                    .as_ref()
                    .is_some_and(|(g, c)| *g == self.connection_generation && c == &self.room_code);
                if !lan_done {
                    self.lan_prefs_reapplied_key =
                        Some((self.connection_generation, self.room_code.clone()));
                    if self.prefs.lan_discovery_enabled
                        || !self.prefs.extra_lan_ports.trim().is_empty()
                        || self.prefs.allow_mdns
                    {
                        self.lan_discovery_enabled = self.prefs.lan_discovery_enabled;
                        self.extra_lan_ports_input = self.prefs.extra_lan_ports.clone();
                        self.allow_mdns = self.prefs.allow_mdns;
                        self.apply_lan_discovery_config(now);
                    }
                }
                let app_done = self
                    .app_prefs_reapplied_key
                    .as_ref()
                    .is_some_and(|(g, c)| *g == self.connection_generation && c == &self.room_code);
                let tun_active = self.net_status.as_ref().is_some_and(|n| n.tun_active);
                if !app_done && self.prefs.app_route_mode != 0 && tun_active {
                    self.app_prefs_reapplied_key =
                        Some((self.connection_generation, self.room_code.clone()));
                    self.app_route_mode = self.prefs.app_route_mode;
                    self.app_route_paths = self.prefs.app_route_paths.clone();
                    self.exit_peer_id = self
                        .prefs
                        .exit_peer_hex
                        .as_deref()
                        .and_then(super::parse_peer_hex_32);
                    self.dns_via_exit = self.prefs.dns_via_exit;
                    self.apply_app_route_policy(now);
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
        self.offer_first_seen.retain(|id, _| {
            self.transfers
                .iter()
                .any(|t| t.transfer_id == *id && t.incoming && t.state == TransferState::Offered)
        });
        for t in &self.transfers {
            if t.incoming && t.state == TransferState::Offered {
                self.offer_first_seen.entry(t.transfer_id).or_insert(now);
            }
        }
        self.auto_accepted_transfers
            .retain(|id| self.transfers.iter().any(|t| t.transfer_id == *id));
        self.saved_transfer_paths
            .retain(|id, _| self.transfers.iter().any(|t| t.transfer_id == *id));
        self.peer_switch_notes
            .retain(|id, _| self.peers.iter().any(|p| p.peer_id == *id));
        self.peer_ping_results
            .retain(|id, _| self.peers.iter().any(|p| p.peer_id == *id));
        if snap.room_name.is_none() {
            self.room_code.clear();
            self.is_room_owner = false;
            self.local_virtual_ip = None;
            self.local_allow_files = false;
            self.lan_discovery_enabled = false;
            self.outbound_send_queue.clear();
            self.last_send_pump_seq = None;
            self.room_subnet_cidr = None;
            self.peer_network_blocked.clear();
            self.peer_exit_capable.clear();
            self.metrics = None;
        }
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
            self.p99_history.push_back(self.probe_p99_ms());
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
                let (dest, fallback) = resolve_receive_path_with_fallback(
                    &self.prefs.default_save_dir,
                    &name,
                    self.prefs.file_conflict_policy,
                );
                self.accept_transfer_with_fallback(tid, dest, fallback, now);
            }
        }
    }

    #[cfg(windows)]
    pub fn set_window_hidden(&self, hidden: bool) {
        if !self.is_demo_mode()
            && let Some(driver) = &self.live_driver
        {
            let _ = driver.send(LiveCommand::SetHidden(hidden));
        }
    }
}

#[cfg(all(test, any(target_os = "linux", windows)))]
#[test]
fn offer_notifications_deduplicate_replayed_snapshots() {
    let mut backend = AppBackend::new(false);
    let offer = |id, incoming| crate::model::TransferStatus {
        transfer_id: id,
        peer_hex: String::new(),
        display_name: String::new(),
        size: 1,
        persisted: 0,
        incoming,
        state: TransferState::Offered,
        bytes_per_sec: 0,
    };
    let pending = [offer(1, true), offer(2, true), offer(3, false)];
    assert_eq!(backend.new_offers(&pending), 2);
    assert_eq!(backend.new_offers(&pending), 0);
    assert_eq!(backend.new_offers(&[offer(2, true), offer(4, true)]), 1);
    assert_eq!(backend.notified_offers.len(), 2);
}

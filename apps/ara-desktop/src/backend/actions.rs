use std::path::PathBuf;

use ara_proto::passkey::PasskeyToken;

#[cfg(any(target_os = "linux", windows))]
use crate::live_driver::LiveCommand;
use crate::model::{LogLevel, normalize_room_code, parse_canonical_u64, valid_room_code};
#[cfg(feature = "test-harness")]
use crate::model::{MIB, TransferState, TransferStatus, format_iec_bytes, format_rate};
use crate::prefs::resolve_receive_path;

use super::AppBackend;
#[cfg(feature = "test-harness")]
use super::AppScene;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransferAction {
    Accept,
    Decline,
    Pause,
    Resume,
    Cancel,
}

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

impl AppBackend {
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

    #[cfg(any(target_os = "linux", windows))]
    pub fn set_app_routes(&mut self, paths: Vec<std::path::PathBuf>, now: f64) {
        let Some(paths) = paths
            .into_iter()
            .map(|p| p.into_os_string().into_string().ok())
            .collect::<Option<Vec<_>>>()
        else {
            self.notify("应用路径必须是有效的 Unicode", now);
            return;
        };
        if let Err(err) = self
            .live_driver
            .as_ref()
            .ok_or("请先连接守护进程并启用 TUN")
            .and_then(|driver| driver.send(LiveCommand::SetAppRoutes(paths)))
        {
            self.notify(err, now);
        }
    }

    #[cfg(any(target_os = "linux", windows))]
    pub fn last_app_route_result(&self) -> Option<ara_proto::ipc::v2::AppRouteStatus> {
        self.live_driver.as_ref()?.meta().app_routes
    }

    #[cfg(any(target_os = "linux", windows))]
    pub fn send_owner_action(&mut self, command: LiveCommand, now: f64) {
        if self.is_room_owner
            && let Some(driver) = &self.live_driver
            && let Err(e) = driver.send(command)
        {
            self.notify(e, now);
        }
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
            match driver.send(LiveCommand::LeaveRoom) {
                Ok(()) => {
                    self.push_log(LogLevel::Info, "ara::room", "正在退出当前房间…", now);
                }
                Err(e) => self.notify(e, now),
            }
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

    fn enrollment_token(&self, raw: &str) -> Result<PasskeyToken, ara_proto::ErrorCode> {
        #[cfg(any(target_os = "linux", windows))]
        return ara_client::control_client::parse_enrollment_input(
            raw,
            Some(self.control_url.trim()),
            Some(self.authority_peer_id_input.trim()),
        );
        #[cfg(not(any(target_os = "linux", windows)))]
        ara_proto::passkey::parse_passkey_input(raw)
    }

    pub fn preview_passkey_input(&mut self) {
        let trimmed = self.passkey_input.trim();
        if trimmed.is_empty() {
            self.passkey_preview = None;
            self.passkey_error = None;
            return;
        }
        match self.enrollment_token(trimmed) {
            Ok(tok) => {
                self.passkey_preview = Some(PasskeyPreview::from(&tok));
                self.passkey_error = None;
            }
            Err(_) => {
                self.passkey_preview = None;
                self.passkey_error =
                    Some("请检查密钥。arakey-auth- 需先设置服务器地址和可信公钥。".to_owned());
            }
        }
    }

    pub fn connect_with_passkey(&mut self, now: f64) {
        let raw = self.passkey_input.trim().to_owned();
        let tok = match self.enrollment_token(&raw) {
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
        self.spawn_daemon_launch(
            target_url,
            Some(target_pin),
            Some(raw),
            "ara::passkey",
            "正在使用通行密钥启动服务并连接…",
            now,
        );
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
}

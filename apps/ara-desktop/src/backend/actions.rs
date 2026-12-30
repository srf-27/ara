use std::path::PathBuf;

use ara_proto::passkey::PasskeyToken;

#[cfg(any(target_os = "linux", windows))]
use crate::live_driver::LiveCommand;
use crate::model::{
    LogLevel, TransferState, normalize_room_code, parse_canonical_u64, valid_room_code,
};
#[cfg(feature = "test-harness")]
use crate::model::{MIB, TransferStatus, format_iec_bytes, format_rate};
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

fn validate_overlay_subnet_input(raw: &str) -> Result<String, &'static str> {
    let s = raw.trim();
    let Some((ip_str, pfx_str)) = s.split_once('/') else {
        return Err("网段格式应为 CIDR（例如 10.200.0.0/24 或 fd00:200::/64）");
    };
    if pfx_str.is_empty()
        || !pfx_str.bytes().all(|b| b.is_ascii_digit())
        || (pfx_str.len() > 1 && pfx_str.starts_with('0'))
    {
        return Err("子网前缀长度无效");
    }
    let prefix: u8 = pfx_str.parse().map_err(|_| "子网前缀长度无效")?;
    if let Ok(v4) = ip_str.parse::<std::net::Ipv4Addr>() {
        if !(8..=30).contains(&prefix) {
            return Err("IPv4 子网前缀需在 /8 到 /30 之间");
        }
        let mask = u32::MAX << (32 - prefix);
        let net = u32::from(v4);
        let bcast = net | !mask;
        let allowed = |addr: u32| {
            let [a, b, _, _] = addr.to_be_bytes();
            (a == 100 && (64..=127).contains(&b))
                || a == 10
                || (a == 172 && (16..=31).contains(&b))
                || (a == 192 && b == 168)
        };
        if (net & mask) != net || s != format!("{v4}/{prefix}") {
            return Err("请填写规范网络地址（主机位为 0）");
        }
        if !allowed(net) || !allowed(bcast) {
            return Err("仅支持 100.64.0.0/10 或 RFC1918 私网网段");
        }
        return Ok(s.to_owned());
    }
    if let Ok(v6) = ip_str.parse::<std::net::Ipv6Addr>() {
        if !(48..=126).contains(&prefix) {
            return Err("IPv6 子网前缀需在 /48 到 /126 之间");
        }
        let mask = u128::MAX << (128 - prefix);
        let net = u128::from(v6);
        let bcast = net | !mask;
        if (net & mask) != net || s != format!("{v6}/{prefix}") {
            return Err("请填写规范 IPv6 ULA 网段（主机位为 0）");
        }
        if ((net >> 120) as u8 & 0xfe) != 0xfc || ((bcast >> 120) as u8 & 0xfe) != 0xfc {
            return Err("IPv6 仅支持 fc00::/7 ULA 网段");
        }
        return Ok(s.to_owned());
    }
    Err("网段格式应为 CIDR（例如 10.200.0.0/24 或 fd00:200::/64）")
}

impl AppBackend {
    pub fn create_room(&mut self, now: f64) -> bool {
        let name = self.create_room_name.trim().to_owned();
        if name.is_empty() {
            self.create_room_error = Some("房间名称不能为空".to_owned());
            return false;
        }
        let subnet_cidr = if self.create_room_subnet.trim().is_empty() {
            None
        } else {
            match validate_overlay_subnet_input(&self.create_room_subnet) {
                Ok(valid) => Some(valid),
                Err(msg) => {
                    self.create_room_error = Some(msg.to_owned());
                    return false;
                }
            }
        };
        if subnet_cidr.is_some() && self.daemon_ipc_range.is_some_and(|r| r.max < 3) {
            self.create_room_error =
                Some("当前守护进程不支持自定义网段（需要 C7 IPC v3）".to_owned());
            return false;
        }
        self.create_room_error = None;

        #[cfg(feature = "test-harness")]
        if self.demo_mode {
            self.room_name = Some(name.clone());
            self.room_subnet_cidr = subnet_cidr;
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
            match driver.send(LiveCommand::CreateRoom {
                name: name.clone(),
                subnet_cidr,
            }) {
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
    pub fn last_app_route_result(&self) -> Option<ara_proto::ipc::v2::AppRouteStatus> {
        self.live_driver.as_ref()?.meta().app_routes
    }

    pub fn apply_app_route_policy(&mut self, now: f64) {
        self.app_route_dirty = false;
        #[cfg(feature = "test-harness")]
        if self.demo_mode {
            self.app_route_detail = Some("已应用按应用路由策略（演示）".to_owned());
            self.notify("已应用按应用路由策略（演示）", now);
            return;
        }
        #[cfg(any(target_os = "linux", windows))]
        if let Some(driver) = &self.live_driver {
            let cmd = LiveCommand::SetAppRoutePolicyV3 {
                mode: self.app_route_mode,
                app_paths: self.app_route_paths.clone(),
                exit_peer_id: self.exit_peer_id,
                dns_via_exit: self.dns_via_exit,
            };
            match driver.send(cmd) {
                Ok(()) => self.notify("已提交按应用路由策略", now),
                Err(e) => self.notify(e, now),
            }
        } else {
            self.notify("请先连接守护进程并启用 TUN", now);
        }
    }

    pub fn set_exit_service(&mut self, allow_exit: bool, now: f64) {
        #[cfg(feature = "test-harness")]
        if self.demo_mode {
            self.allow_exit = allow_exit;
            self.notify(
                if allow_exit {
                    "已开启出口节点（演示）"
                } else {
                    "已关闭出口节点（演示）"
                },
                now,
            );
            return;
        }
        #[cfg(any(target_os = "linux", windows))]
        if let Some(driver) = &self.live_driver {
            match driver.send(LiveCommand::SetExitServiceV3 { allow_exit }) {
                Ok(()) => self.notify(
                    if allow_exit {
                        "已请求开启本机出口节点"
                    } else {
                        "已请求关闭本机出口节点"
                    },
                    now,
                ),
                Err(e) => self.notify(e, now),
            }
        } else {
            self.notify("请先连接守护进程", now);
        }
    }

    pub fn apply_lan_discovery_config(&mut self, now: f64) {
        let mut extra_udp_ports = Vec::new();
        for tok in self.extra_lan_ports_input.split([',', ' ', ';']) {
            let t = tok.trim();
            if t.is_empty() {
                continue;
            }
            match t.parse::<u16>() {
                Ok(p) if p != 0 => {
                    if !extra_udp_ports.contains(&p) && extra_udp_ports.len() < 64 {
                        extra_udp_ports.push(p);
                    }
                }
                _ => {
                    self.notify(format!("无效端口：{t}"), now);
                    return;
                }
            }
        }
        self.lan_cfg_dirty = false;
        #[cfg(feature = "test-harness")]
        if self.demo_mode {
            self.notify("已更新局域网发现端口（演示）", now);
            return;
        }
        #[cfg(any(target_os = "linux", windows))]
        if let Some(driver) = &self.live_driver {
            let cmd = LiveCommand::SetLanDiscoveryV3 {
                enabled: self.lan_discovery_enabled,
                extra_udp_ports,
                allow_mdns: self.allow_mdns,
            };
            match driver.send(cmd) {
                Ok(()) => self.notify("已提交局域网发现配置", now),
                Err(e) => self.notify(e, now),
            }
        } else {
            self.notify("请先加入房间", now);
        }
    }

    pub fn send_folder_path(&mut self, peer_id: [u8; 32], dir: PathBuf, now: f64) {
        let Some(source_dir) = dir.into_os_string().into_string().ok() else {
            self.notify("文件夹路径必须是有效的 Unicode", now);
            return;
        };
        #[cfg(feature = "test-harness")]
        if self.demo_mode {
            let msg = format!("已发送文件夹（演示）：{source_dir}");
            self.push_log(LogLevel::Info, "ara::xfer", msg.clone(), now);
            self.notify(msg, now);
            return;
        }
        #[cfg(any(target_os = "linux", windows))]
        if let Some(driver) = &self.live_driver {
            match driver.send(LiveCommand::SendFolder {
                peer_id,
                source_dir,
            }) {
                Ok(()) => self.notify("已提交文件夹发送请求", now),
                Err(e) => self.notify(e, now),
            }
        } else {
            self.notify("请先连接守护进程", now);
        }
    }

    pub fn accept_folder(&mut self, folder_id: u64, dest_dir: PathBuf, now: f64) {
        let Some(dest_str) = dest_dir.into_os_string().into_string().ok() else {
            self.notify("目标目录路径必须是有效的 Unicode", now);
            return;
        };
        #[cfg(any(target_os = "linux", windows))]
        if let Some(driver) = &self.live_driver {
            match driver.send(LiveCommand::AcceptFolder {
                folder_id,
                dest_dir: dest_str,
            }) {
                Ok(()) => self.notify("已接受文件夹接收", now),
                Err(e) => self.notify(e, now),
            }
        }
    }

    pub fn decline_folder(&mut self, folder_id: u64, now: f64) {
        #[cfg(any(target_os = "linux", windows))]
        if let Some(driver) = &self.live_driver
            && let Err(e) = driver.send(LiveCommand::DeclineFolder(folder_id))
        {
            self.notify(e, now);
        }
    }

    pub fn cancel_folder(&mut self, folder_id: u64, now: f64) {
        #[cfg(any(target_os = "linux", windows))]
        if let Some(driver) = &self.live_driver
            && let Err(e) = driver.send(LiveCommand::CancelFolder(folder_id))
        {
            self.notify(e, now);
        }
    }

    pub fn peer_network_allowed(&self, peer_id: &[u8; 32]) -> bool {
        !*self.peer_network_blocked.get(peer_id).unwrap_or(&false)
    }

    pub fn toggle_peer_network_acl(&mut self, peer_id: [u8; 32], now: f64) {
        let allow_network = !self.peer_network_allowed(&peer_id);
        #[cfg(feature = "test-harness")]
        if self.demo_mode {
            self.peer_network_blocked.insert(peer_id, !allow_network);
            self.notify(
                if allow_network {
                    "已允许网络互通（演示）"
                } else {
                    "已阻断网络互通（演示）"
                },
                now,
            );
            return;
        }
        #[cfg(any(target_os = "linux", windows))]
        if let Some(driver) = &self.live_driver {
            match driver.send(LiveCommand::SetPeerNetworkAcl {
                peer_id,
                allow_network,
            }) {
                Ok(()) => self.notify(
                    if allow_network {
                        "已请求允许该节点网络互通"
                    } else {
                        "已请求阻断该节点网络互通"
                    },
                    now,
                ),
                Err(e) => self.notify(e, now),
            }
        }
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
            self.outbound_send_queue.clear();
            self.last_send_pump_seq = None;
            self.lan_discovery_enabled = false;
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

    pub fn enqueue_send_files(&mut self, peer_id: [u8; 32], paths: Vec<PathBuf>, now: f64) {
        let mut dropped_overflow = 0usize;
        for path in paths {
            if path.is_dir() {
                self.send_folder_path(peer_id, path, now);
                continue;
            }
            if self.outbound_send_queue.len() >= super::MAX_DESKTOP_SEND_QUEUE {
                dropped_overflow += 1;
                continue;
            }
            self.outbound_send_queue.push_back((peer_id, path));
        }
        if dropped_overflow > 0 {
            let msg = format!(
                "发送队列已满（上限 {}），已忽略 {dropped_overflow} 个文件",
                super::MAX_DESKTOP_SEND_QUEUE
            );
            self.push_log(LogLevel::Warn, "ara::xfer", msg.clone(), now);
            self.notify(msg, now);
        }
        self.pump_send_queue(now);
    }

    pub fn pump_send_queue(&mut self, now: f64) {
        if self.outbound_send_queue.is_empty() {
            return;
        }
        let mut in_flight = self
            .transfers
            .iter()
            .filter(|t| {
                !t.incoming
                    && matches!(
                        t.state,
                        TransferState::Offered | TransferState::Active | TransferState::Paused
                    )
            })
            .count();
        if in_flight >= 4 {
            return;
        }
        let demo = self.is_demo_mode();
        if !demo && self.last_send_pump_seq == Some(self.sequence) {
            return;
        }
        let mut started = 0usize;
        while in_flight < 4 {
            let Some((peer_id, path)) = self.outbound_send_queue.pop_front() else {
                break;
            };
            self.send_file_path(peer_id, path, now);
            in_flight += 1;
            started += 1;
        }
        if !demo && started > 0 {
            self.last_send_pump_seq = Some(self.sequence);
        }
    }

    pub fn set_lan_discovery(&mut self, enabled: bool, now: f64) {
        if self.room_name.is_none() {
            self.notify("请先加入房间再开启局域网发现", now);
            return;
        }
        #[cfg(feature = "test-harness")]
        if self.demo_mode {
            self.lan_discovery_enabled = enabled;
            self.notify(
                if enabled {
                    "已开启局域网发现（演示）"
                } else {
                    "已关闭局域网发现（演示）"
                },
                now,
            );
            return;
        }
        #[cfg(any(target_os = "linux", windows))]
        if let Some(driver) = &self.live_driver {
            match driver.send(LiveCommand::SetLanDiscovery(enabled)) {
                Ok(()) => {
                    self.push_log(
                        LogLevel::Info,
                        "ara::net",
                        if enabled {
                            "已请求开启受控局域网发现"
                        } else {
                            "已请求关闭受控局域网发现"
                        },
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

    pub fn set_file_grant(
        &mut self,
        scope: ara_proto::ipc::v3::FileGrantScope,
        peer_id: Option<[u8; 32]>,
        allow_files: bool,
        mode: ara_proto::ipc::v3::FileGrantTtlMode,
        ttl_secs: u64,
        now: f64,
    ) -> bool {
        use ara_proto::ipc::v3::FileGrantScope;
        if !self.is_room_owner && !self.is_demo_mode() {
            self.notify("仅房主可修改文件传输授权", now);
            return false;
        }
        let prev_local = self.local_allow_files;
        let prev_acl = self.peer_acl.clone();
        match scope {
            FileGrantScope::SelfDevice => self.local_allow_files = allow_files,
            FileGrantScope::Peer => {
                if let Some(id) = peer_id {
                    self.peer_acl.insert(id, allow_files);
                }
            }
            FileGrantScope::AllCurrentMembers => {
                self.local_allow_files = allow_files;
                for peer in &self.peers {
                    self.peer_acl.insert(peer.peer_id, allow_files);
                }
            }
        }

        if !self.is_demo_mode() {
            #[cfg(any(target_os = "linux", windows))]
            if let Some(driver) = &self.live_driver {
                if let Err(e) = driver.send(LiveCommand::SetPeerFileGrantV3 {
                    scope,
                    peer_id,
                    allow_files,
                    mode,
                    ttl_secs,
                }) {
                    self.local_allow_files = prev_local;
                    self.peer_acl = prev_acl;
                    self.notify(e, now);
                    return false;
                }
            } else {
                self.local_allow_files = prev_local;
                self.peer_acl = prev_acl;
                self.notify("未连接到本机服务", now);
                return false;
            }
            #[cfg(not(any(target_os = "linux", windows)))]
            {
                self.local_allow_files = prev_local;
                self.peer_acl = prev_acl;
                self.notify("未连接到本机服务", now);
                return false;
            }
        }

        let target_label = match scope {
            FileGrantScope::SelfDevice => "本机",
            FileGrantScope::Peer => "节点",
            FileGrantScope::AllCurrentMembers => "当前所有成员",
        };
        self.push_log(
            LogLevel::Info,
            "ara::acl",
            format!(
                "已{}{target_label}的文件接收授权",
                if allow_files { "开启" } else { "关闭" }
            ),
            now,
        );
        true
    }

    pub fn toggle_peer_acl(&mut self, peer_id: [u8; 32], now: f64) {
        use ara_proto::ipc::v3::{FileGrantScope, FileGrantTtlMode};
        let next = !self.peer_allows_files(&peer_id);
        let (mode, ttl_secs) = if next {
            (FileGrantTtlMode::Timed, 3600)
        } else {
            (FileGrantTtlMode::Revoke, 0)
        };
        self.set_file_grant(
            FileGrantScope::Peer,
            Some(peer_id),
            next,
            mode,
            ttl_secs,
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

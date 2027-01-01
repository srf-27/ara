use std::path::PathBuf;

use egui::{Align, Layout, Ui};

use crate::backend::{UpdatePhase, UpdateUiState};
use crate::egui_official::click_to_copy;
use crate::i18n::Language;
use crate::model::{
    CloseBehavior, FileConflictPolicy, ReceiveMode, validate_control_url, validate_server_name,
    validate_username,
};
use crate::shared_views::settings_form_ui;
use crate::win_platform::open_folder_in_explorer;

use super::AraWorkbenchApp;

impl AraWorkbenchApp {
    pub(super) fn config_page_ui(&mut self, ui: &mut Ui) {
        let lang = self.backend.language();
        let now = ui.input(|i| i.time);
        let avail_w = ui.available_width();
        let card_inner_w = (avail_w - 64.0).max(260.0);

        egui::ScrollArea::vertical()
            .id_salt("ara_config_page_scroll")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                egui::Frame::NONE
                    .inner_margin(egui::Margin {
                        left: 12,
                        right: 12,
                        top: 10,
                        bottom: 14,
                    })
                    .show(ui, |ui| {
                        ui.with_layout(Layout::top_down(Align::LEFT), |ui| {
                            self.config_identity_card_ui(ui, lang, card_inner_w, now);
                            ui.add_space(12.0);
                            self.config_policy_card_ui(ui, lang, card_inner_w);
                            ui.add_space(12.0);
                            self.config_receive_card_ui(ui, lang, card_inner_w);
                            ui.add_space(12.0);
                            self.config_general_card_ui(ui, lang, card_inner_w);
                            ui.add_space(12.0);
                        });
                    });
            });
    }

    fn config_identity_card_ui(
        &mut self,
        ui: &mut Ui,
        lang: Language,
        card_inner_w: f32,
        now: f64,
    ) {
        let user_err = validate_username(&self.backend.local_username).err();
        let srv_err = validate_server_name(&self.backend.server_name).err();
        let url_err = validate_control_url(&self.backend.control_url).err();
        let mut copied_toast: Option<&str> = None;

        egui::Frame::group(ui.style())
            .inner_margin(egui::Margin::same(14))
            .show(ui, |ui| {
                ui.set_width(card_inner_w);
                ui.strong(lang.tr("本机与服务器", "Local & Server"));
                ui.separator();
                egui::Grid::new("ara_cfg_identity_grid")
                    .num_columns(2)
                    .spacing([16.0, 10.0])
                    .show(ui, |ui| {
                        ui.label(lang.tr("用户名", "Username"));
                        ui.vertical(|ui| {
                            ui.spacing_mut().item_spacing.y = 4.0;
                            let resp = ui.add(
                                egui::TextEdit::singleline(&mut self.backend.local_username)
                                    .desired_width(116.0)
                                    .hint_text(lang.tr("限 16 字节", "Max 16 B")),
                            );
                            if resp.lost_focus() {
                                self.backend.commit_username_or_revert();
                            }
                            if let Some(err) = user_err {
                                ui.colored_label(ui.visuals().error_fg_color, err);
                            }
                        });
                        ui.end_row();

                        ui.label(lang.tr("本机编号", "Local ID"));
                        let hex = &self.backend.local_peer_hex;
                        if hex.is_empty() {
                            ui.weak(lang.tr(
                                "未连接（启动本机服务后生成）",
                                "Offline (generated when started)",
                            ));
                        } else {
                            let id_text = format!(
                                "#{} ({}…{})",
                                self.backend.local_short_id(),
                                &hex[..8.min(hex.len())],
                                &hex[hex.len().saturating_sub(8)..]
                            );
                            if click_to_copy(
                                ui,
                                "cfg_local_id",
                                &id_text,
                                hex,
                                &format!(
                                    "{}\n{hex}",
                                    lang.tr(
                                        "点击复制完整公钥 / 节点 ID",
                                        "Click to copy full public key / peer ID"
                                    )
                                ),
                                lang.tr("已复制", "Copied"),
                            ) {
                                copied_toast = Some(lang.tr("已复制节点 ID", "Copied peer ID"));
                            }
                        }
                        ui.end_row();

                        ui.label(lang.tr("虚拟地址", "Virtual IP"));
                        if let Some(ip) = self.backend.local_virtual_ip() {
                            if click_to_copy(
                                ui,
                                "cfg_local_vip",
                                ip,
                                ip,
                                lang.tr("点击复制本机虚拟地址", "Click to copy virtual IP"),
                                lang.tr("已复制", "Copied"),
                            ) {
                                copied_toast =
                                    Some(lang.tr("已复制本机虚拟地址", "Copied virtual IP"));
                            }
                        } else {
                            ui.weak(lang.tr(
                                "未分配（加入房间后自动分配）",
                                "Unassigned (allocated in room)",
                            ));
                        }
                        ui.end_row();

                        ui.label(lang.tr("服务器名称", "Server name"));
                        ui.vertical(|ui| {
                            ui.spacing_mut().item_spacing.y = 4.0;
                            let resp = ui.add(
                                egui::TextEdit::singleline(&mut self.backend.server_name)
                                    .desired_width(116.0)
                                    .hint_text(lang.tr("限 16 字节", "Max 16 B")),
                            );
                            if resp.lost_focus() {
                                self.backend.commit_server_name_or_revert();
                            }
                            if let Some(err) = srv_err {
                                ui.colored_label(ui.visuals().error_fg_color, err);
                            }
                        });
                        ui.end_row();

                        ui.label(lang.tr("控制面地址", "Control URL"));
                        ui.vertical(|ui| {
                            ui.spacing_mut().item_spacing.y = 4.0;
                            let resp = ui.add(
                                egui::TextEdit::singleline(&mut self.backend.control_url)
                                    .desired_width(220.0)
                                    .char_limit(256)
                                    .hint_text(lang.tr(
                                        "https://ctrl.example.com 或 http://127.0.0.1:8080",
                                        "https://ctrl.example.com or http://127.0.0.1:8080",
                                    ))
                                    .font(egui::TextStyle::Monospace),
                            );
                            if resp.lost_focus() {
                                self.backend.commit_control_url_or_revert();
                            }
                            if let Some(err) = url_err {
                                ui.colored_label(ui.visuals().error_fg_color, err);
                            }
                        });
                        ui.end_row();

                        ui.label(lang.tr("权威公钥", "Authority key"));
                        ui.vertical(|ui| {
                            ui.spacing_mut().item_spacing.y = 4.0;
                            let resp = ui.add(
                                egui::TextEdit::singleline(
                                    &mut self.backend.authority_peer_id_input,
                                )
                                .desired_width(220.0)
                                .char_limit(64)
                                .hint_text(lang.tr(
                                    "可选：64 位十六进制 Ed25519 公钥",
                                    "Optional: 64-hex Ed25519 pubkey",
                                ))
                                .font(egui::TextStyle::Monospace),
                            );
                            if resp.lost_focus() {
                                self.backend.commit_authority_peer_id();
                            }
                            if let Some(err) = &self.backend.authority_peer_id_error {
                                ui.colored_label(ui.visuals().error_fg_color, err);
                            }
                            if self.backend.daemon_config_dirty {
                                ui.horizontal_wrapped(|ui| {
                                    ui.colored_label(
                                        ui.visuals().warn_fg_color,
                                        lang.tr(
                                            "修改将在重新启动本机服务后生效",
                                            "Restart local service to apply",
                                        ),
                                    );
                                    if ui
                                        .small_button(lang.tr("重启服务应用更改", "Restart service"))
                                        .clicked()
                                    {
                                        self.backend.start_daemon(now);
                                    }
                                });
                            }
                        });
                        ui.end_row();

                        ui.label(lang.tr("L3 虚拟网卡", "L3 TUN"));
                        ui.vertical(|ui| {
                            if ui
                                .checkbox(
                                    &mut self.backend.prefs.enable_tun,
                                    lang.tr(
                                        "启用 L3 虚拟网卡 (TUN，可选)",
                                        "Enable L3 virtual adapter (TUN, optional)",
                                    ),
                                )
                                .changed()
                            {
                                self.backend.prefs.save();
                                self.backend.daemon_config_dirty = true;
                            }
                            ui.weak(lang.tr(
                                "仅文件传输模式无需管理员权限；缺失 Wintun 或未提权时自动回退用户态模式",
                                "File-only mode needs no admin; falls back to userspace without admin or Wintun",
                            ));
                            #[cfg(windows)]
                            if self.backend.prefs.enable_tun && !self.backend.diagnostics.tun_elevated {
                                let ctx = ui.ctx().clone();
                                ui.horizontal_wrapped(|ui| {
                                    ui.colored_label(
                                        ui.visuals().warn_fg_color,
                                        lang.tr(
                                            "启用虚拟网卡需要管理员权限",
                                            "Enabling TUN requires elevation",
                                        ),
                                    );
                                    if ui
                                        .small_button(lang.tr("以管理员权限重启", "Restart as admin"))
                                        .clicked()
                                    {
                                        self.request_restart_as_admin(&ctx, now);
                                    }
                                });
                            }
                        });
                        ui.end_row();

                        #[cfg(any(target_os = "linux", windows))]
                        {
                            ui.label(lang.tr("按应用优先走 Ara", "Per-app routing"));
                            ui.vertical(|ui| {
                                let mode_label = |m: u32| match m {
                                    1 => lang.tr("仅局域网优先 (推荐)", "LAN Only (Recommended)"),
                                    2 => lang.tr("优先走出口节点", "Prefer Exit (Fail-Open)"),
                                    3 => lang.tr("严格走出口节点", "Strict Exit (Fail-Closed)"),
                                    _ => lang.tr("关闭", "Off"),
                                };
                                egui::ComboBox::from_id_salt("ara_app_route_mode_combo")
                                    .selected_text(mode_label(self.backend.app_route_mode))
                                    .width(210.0)
                                    .show_ui(ui, |ui| {
                                        #[cfg(windows)]
                                        let modes: &[u32] = &[0, 1, 2, 3];
                                        #[cfg(target_os = "linux")]
                                        let modes: &[u32] = &[0, 1, 3];
                                        for &m in modes {
                                            if ui
                                                .selectable_value(
                                                    &mut self.backend.app_route_mode,
                                                    m,
                                                    mode_label(m),
                                                )
                                                .changed()
                                            {
                                                self.backend.app_route_dirty = true;
                                            }
                                        }
                                    });
                                #[cfg(windows)]
                                {
                                    ui.weak(lang.tr(
                                        "无需付费证书：LAN Only 仅降低 ara0 跃点；Exit 模式按进程树分流。",
                                        "Zero-cert: LanOnly tunes ara0 metric; Exit modes split by PID tree.",
                                    ));
                                    if self.backend.app_route_mode >= 2 {
                                        ui.weak(lang.tr(
                                            "地址族能力：Windows 出口仅覆盖 IPv4 默认路由与 IPv4 DNS（IPv6 不会被接管或拦截）。",
                                            "Address families: Windows exit covers IPv4 default routes & IPv4 DNS only (IPv6 is not routed or blocked).",
                                        ));
                                    }
                                }
                                #[cfg(target_os = "linux")]
                                ui.weak(lang.tr(
                                    "Linux 按 cgroup v2 分流：LAN Only 仅房间网段走 ara0（公网直连）；Strict Exit 强制走出口节点。",
                                    "Linux cgroup v2: LanOnly routes room subnet only (internet direct); Strict Exit forces exit peer.",
                                ));
                                #[cfg(windows)]
                                let show_app_picker = self.backend.app_route_mode >= 2;
                                #[cfg(target_os = "linux")]
                                let show_app_picker =
                                    self.backend.app_route_mode == 1 || self.backend.app_route_mode == 3;
                                #[cfg(windows)]
                                if self.backend.app_route_mode == 1 {
                                    ui.weak(lang.tr(
                                        "仅局域网优先模式无需选择程序；切换至 Exit 模式后可添加 .exe 或游戏目录。",
                                        "LAN Only needs no program list; switch to Exit mode to pick .exe or game folders.",
                                    ));
                                }
                                if show_app_picker {
                                    ui.horizontal_wrapped(|ui| {
                                        if ui.small_button(lang.tr("添加程序…", "Add app…")).clicked()
                                            && let Some(paths) = rfd::FileDialog::new().pick_files()
                                        {
                                            for p in paths {
                                                let s = p.to_string_lossy().into_owned();
                                                if !self.backend.app_route_paths.contains(&s) {
                                                    self.backend.app_route_paths.push(s);
                                                    self.backend.app_route_dirty = true;
                                                }
                                            }
                                        }
                                        #[cfg(windows)]
                                        if ui.small_button(lang.tr("添加游戏目录…", "Add folder…")).clicked()
                                            && let Some(dir) = rfd::FileDialog::new().pick_folder()
                                        {
                                            let s = dir.to_string_lossy().into_owned();
                                            if !self.backend.app_route_paths.contains(&s) {
                                                self.backend.app_route_paths.push(s);
                                                self.backend.app_route_dirty = true;
                                            }
                                        }
                                        if ui.small_button(lang.tr("清空", "Clear")).clicked() {
                                            self.backend.app_route_paths.clear();
                                            self.backend.app_route_dirty = true;
                                        }
                                    });
                                    let mut remove_idx = None;
                                    for (idx, p) in self.backend.app_route_paths.iter().enumerate() {
                                        ui.horizontal(|ui| {
                                            if ui.small_button("✕").clicked() {
                                                remove_idx = Some(idx);
                                            }
                                            ui.add(egui::Label::new(p).truncate()).on_hover_text(p);
                                        });
                                    }
                                    if let Some(idx) = remove_idx {
                                        self.backend.app_route_paths.remove(idx);
                                        self.backend.app_route_dirty = true;
                                    }
                                }
                                if self.backend.app_route_mode >= 2 {
                                    let peer_tag = |id: &[u8; 32]| {
                                        if self.backend.peer_exit_capable.contains(id) {
                                            lang.tr("[出口]", "[Exit]")
                                        } else {
                                            lang.tr("[未开出口]", "[No exit]")
                                        }
                                    };
                                    let selected_exit_label = self
                                        .backend
                                        .exit_peer_id
                                        .and_then(|id| {
                                            self.backend
                                                .peers
                                                .iter()
                                                .find(|p| p.peer_id == id)
                                                .map(|p| format!("{} {}", p.label, peer_tag(&p.peer_id)))
                                        })
                                        .unwrap_or_else(|| {
                                            lang.tr("未选择出口节点", "Select exit peer").to_owned()
                                        });
                                    egui::ComboBox::from_id_salt("ara_exit_peer_combo")
                                        .selected_text(selected_exit_label)
                                        .width(230.0)
                                        .show_ui(ui, |ui| {
                                            if ui
                                                .selectable_value(
                                                    &mut self.backend.exit_peer_id,
                                                    None,
                                                    lang.tr("未选择", "None"),
                                                )
                                                .changed()
                                            {
                                                self.backend.app_route_dirty = true;
                                            }
                                            for p in &self.backend.peers {
                                                let item_label = format!(
                                                    "{} {}",
                                                    p.label,
                                                    peer_tag(&p.peer_id)
                                                );
                                                if ui
                                                    .selectable_value(
                                                        &mut self.backend.exit_peer_id,
                                                        Some(p.peer_id),
                                                        item_label,
                                                    )
                                                    .changed()
                                                {
                                                    self.backend.app_route_dirty = true;
                                                }
                                            }
                                        });
                                    if ui
                                        .checkbox(
                                            &mut self.backend.dns_via_exit,
                                            lang.tr("DNS 也走出口节点", "Route DNS via exit"),
                                        )
                                        .changed()
                                    {
                                        self.backend.app_route_dirty = true;
                                    }
                                }
                                ui.horizontal_wrapped(|ui| {
                                    if ui.button(lang.tr("应用路由策略", "Apply routing")).clicked() {
                                        self.backend.apply_app_route_policy(now);
                                    }
                                    if ui.button(lang.tr("关闭", "Disable")).clicked() {
                                        self.backend.app_route_mode = 0;
                                        self.backend.app_route_paths.clear();
                                        self.backend.apply_app_route_policy(now);
                                    }
                                });
                                if let Some(detail) = self.backend.app_route_detail.as_deref() {
                                    ui.weak(detail);
                                } else if let Some(status) = self.backend.last_app_route_result() {
                                    ui.weak(format!(
                                        "{} {}",
                                        lang.tr("上次操作", "Last action"),
                                        status.detail
                                    ))
                                    .on_hover_text(status.app_paths.join("\n"));
                                }
                            });
                            ui.end_row();

                            ui.label(lang.tr("出口节点服务", "Exit node"));
                            ui.vertical(|ui| {
                                let mut exit_on = self.backend.allow_exit;
                                if ui
                                    .checkbox(
                                        &mut exit_on,
                                        lang.tr(
                                            "允许本机作为房间出口节点 (默认关闭)",
                                            "Allow this device as room exit node (opt-in)",
                                        ),
                                    )
                                    .changed()
                                {
                                    self.backend.set_exit_service(exit_on, now);
                                }
                                ui.weak(lang.tr(
                                    "开启后授权成员可经本机访问公网；内网、环回与云元数据地址默认拦截。",
                                    "Authorized peers may reach the public internet; RFC1918/loopback/metadata blocked.",
                                ));
                            });
                            ui.end_row();

                            ui.label(lang.tr("局域网发现端口", "LAN discovery"));
                            ui.vertical(|ui| {
                                ui.horizontal_wrapped(|ui| {
                                    let resp = ui.add(
                                        egui::TextEdit::singleline(
                                            &mut self.backend.extra_lan_ports_input,
                                        )
                                        .desired_width(160.0)
                                        .hint_text("25565, 8211"),
                                    );
                                    if resp.changed() {
                                        self.backend.lan_cfg_dirty = true;
                                    }
                                    if ui
                                        .checkbox(
                                            &mut self.backend.allow_mdns,
                                            lang.tr("允许 mDNS (5353)", "Allow mDNS (5353)"),
                                        )
                                        .changed()
                                    {
                                        self.backend.lan_cfg_dirty = true;
                                    }
                                    if ui.small_button(lang.tr("应用", "Apply")).clicked() {
                                        self.backend.apply_lan_discovery_config(now);
                                    }
                                });
                                ui.weak(lang.tr(
                                    "最多 64 个自定义游戏 UDP 端口；53/67/68/137-139/1900/5355 始终拦截。",
                                    "Up to 64 custom UDP game ports; OS noise ports always blocked.",
                                ));
                            });
                            ui.end_row();
                        }
                    });
            });

        if let Some(msg) = copied_toast {
            self.backend.notify(msg, now);
        }
    }

    fn config_policy_card_ui(&mut self, ui: &mut Ui, lang: Language, card_inner_w: f32) {
        egui::Frame::group(ui.style())
            .inner_margin(egui::Margin::same(14))
            .show(ui, |ui| {
                ui.set_width(card_inner_w);
                ui.strong(lang.tr("传输策略", "Transport Policy"));
                ui.separator();
                settings_form_ui(ui, &mut self.backend);
            });
    }

    fn config_receive_card_ui(&mut self, ui: &mut Ui, lang: Language, card_inner_w: f32) {
        egui::Frame::group(ui.style())
            .inner_margin(egui::Margin::same(14))
            .show(ui, |ui| {
                ui.set_width(card_inner_w);
                ui.strong(lang.tr("文件接收设置", "File Receive"));
                ui.separator();
                egui::Grid::new("ara_cfg_file_grid")
                    .num_columns(2)
                    .spacing([16.0, 10.0])
                    .show(ui, |ui| {
                        ui.label(lang.tr("默认保存目录", "Default folder"));
                        ui.vertical(|ui| {
                            ui.spacing_mut().item_spacing.y = 6.0;
                            let mut pick_clicked = false;
                            let mut open_clicked = false;
                            if ui.available_width() >= 345.0 {
                                ui.horizontal(|ui| {
                                    ui.add(
                                        egui::TextEdit::singleline(
                                            &mut self.backend.prefs.default_save_dir,
                                        )
                                        .desired_width(220.0)
                                        .interactive(false),
                                    );
                                    pick_clicked =
                                        ui.small_button(lang.tr("选择目录…", "Browse…")).clicked();
                                    open_clicked =
                                        ui.small_button(lang.tr("打开", "Open")).clicked();
                                });
                            } else {
                                ui.add(
                                    egui::TextEdit::singleline(
                                        &mut self.backend.prefs.default_save_dir,
                                    )
                                    .desired_width(220.0)
                                    .interactive(false),
                                );
                                ui.horizontal(|ui| {
                                    pick_clicked =
                                        ui.small_button(lang.tr("选择目录…", "Browse…")).clicked();
                                    open_clicked =
                                        ui.small_button(lang.tr("打开", "Open")).clicked();
                                });
                                ui.add_space(2.0);
                            }
                            if pick_clicked
                                && let Some(dir) =
                                    rfd::FileDialog::new()
                                        .set_title(lang.tr(
                                            "选择默认接收目录",
                                            "Select default receive folder",
                                        ))
                                        .pick_folder()
                            {
                                self.backend
                                    .set_default_save_dir(dir.to_string_lossy().into_owned());
                            }
                            if open_clicked {
                                open_folder_in_explorer(&PathBuf::from(
                                    &self.backend.prefs.default_save_dir,
                                ));
                            }
                        });
                        ui.end_row();

                        ui.label(lang.tr("接收方式", "Receive mode"));
                        let mut recv_mode = self.backend.prefs.receive_mode;
                        egui::ComboBox::from_id_salt("ara_recv_mode_combo")
                            .selected_text(recv_mode.label_i18n(lang))
                            .width(200.0)
                            .show_ui(ui, |ui| {
                                for m in [ReceiveMode::Prompt, ReceiveMode::AutoAccept] {
                                    if ui
                                        .selectable_value(&mut recv_mode, m, m.label_i18n(lang))
                                        .changed()
                                    {
                                        self.backend.set_receive_mode(m);
                                    }
                                }
                            });
                        ui.end_row();

                        ui.label(lang.tr("收件提示音量", "Offer volume"));
                        if ui
                            .add(
                                egui::Slider::new(&mut self.backend.prefs.alert_volume, 0..=100)
                                    .suffix("%"),
                            )
                            .changed()
                        {
                            self.backend.prefs.save();
                        }
                        ui.end_row();
                        ui.label(lang.tr("同名文件处理", "Name conflict"));
                        let mut conflict = self.backend.prefs.file_conflict_policy;
                        egui::ComboBox::from_id_salt("ara_conflict_combo")
                            .selected_text(conflict.label_i18n(lang))
                            .width(200.0)
                            .show_ui(ui, |ui| {
                                for c in [
                                    FileConflictPolicy::AutoRename,
                                    FileConflictPolicy::Overwrite,
                                ] {
                                    if ui
                                        .selectable_value(&mut conflict, c, c.label_i18n(lang))
                                        .changed()
                                    {
                                        self.backend.set_conflict_policy(c);
                                    }
                                }
                            });
                        ui.end_row();
                    });
            });
    }

    // Card 4: 常规与安全 (NO auto-start on boot)
    fn config_general_card_ui(&mut self, ui: &mut Ui, lang: Language, card_inner_w: f32) {
        egui::Frame::group(ui.style())
            .inner_margin(egui::Margin::same(14))
            .show(ui, |ui| {
                ui.set_width(card_inner_w);
                ui.horizontal_wrapped(|ui| {
                    ui.strong(lang.tr("常规与安全", "General & Security"));
                    let now = ui.input(|i| i.time);
                    let version = concat!("Ara v", env!("CARGO_PKG_VERSION"));
                    if click_to_copy(
                        ui,
                        "cfg_version",
                        version,
                        version,
                        lang.tr("复制当前版本", "Copy version"),
                        lang.tr("已复制", "Copied"),
                    ) {
                        self.backend
                            .notify(lang.tr("已复制版本号", "Version copied"), now);
                    }
                    let update_state = self.backend.update_snapshot();
                    let busy = matches!(
                        update_state,
                        UpdateUiState::Checking | UpdateUiState::Updating { .. }
                    );
                    if ui
                        .add_enabled(
                            !busy,
                            egui::Button::new(lang.tr("检查更新", "Check updates")).small(),
                        )
                        .clicked()
                    {
                        self.backend.check_for_updates(ui.ctx(), now, false);
                    }
                    match update_state {
                        UpdateUiState::Checking => {
                            crate::egui_official::spinner(ui);
                            ui.weak(lang.tr("正在检查…", "Checking…"));
                        }
                        UpdateUiState::UpToDate => {
                            ui.colored_label(
                                crate::model::PathKind::Direct.color(ui.visuals().dark_mode),
                                lang.tr("已是最新版本", "Up to date"),
                            );
                        }
                        UpdateUiState::Available { version, .. } => {
                            if ui
                                .small_button(if lang.is_en() {
                                    format!("View v{version}")
                                } else {
                                    format!("查看更新 v{version}")
                                })
                                .clicked()
                            {
                                self.update_modal_open = true;
                            }
                        }
                        UpdateUiState::Updating {
                            phase,
                            downloaded_bytes,
                            total_bytes,
                            ..
                        } => {
                            let label = match phase {
                                UpdatePhase::Downloading => {
                                    let pct = if total_bytes > 0 {
                                        (downloaded_bytes as f32 / total_bytes as f32 * 100.0)
                                            .clamp(0.0, 100.0)
                                    } else {
                                        0.0
                                    };
                                    format!("⬇ {pct:.0}%")
                                }
                                UpdatePhase::Verifying => {
                                    lang.tr("⬇ 校验中", "⬇ Verifying").to_owned()
                                }
                                UpdatePhase::Installing => {
                                    lang.tr("⬇ 安装中", "⬇ Installing").to_owned()
                                }
                            };
                            if ui.small_button(label).clicked() {
                                self.update_modal_open = true;
                            }
                        }
                        UpdateUiState::Incompatible { version, reason } => {
                            ui.colored_label(
                                ui.visuals().warn_fg_color,
                                if lang.is_en() {
                                    format!("v{version} incompatible")
                                } else {
                                    format!("v{version} 协议不兼容")
                                },
                            )
                            .on_hover_text(reason);
                        }
                        UpdateUiState::Error { message, .. } => {
                            ui.colored_label(ui.visuals().error_fg_color, message);
                        }
                        UpdateUiState::Idle => {}
                    }
                });
                if self.backend.major_update_available() {
                    ui.colored_label(ui.visuals().warn_fg_color, lang.tr("检测到大版本更新，可能与现有数据不兼容。请先备份。", "Major upgrade available. Existing data may be incompatible. Back up first."));
                }
                ui.separator();
                egui::Grid::new("ara_cfg_diag_grid")
                    .num_columns(2)
                    .spacing([16.0, 10.0])
                    .show(ui, |ui| {
                        ui.label(lang.tr("关闭主窗口时", "On close"));
                        let mut cb = self.backend.prefs.close_behavior;
                        egui::ComboBox::from_id_salt("ara_close_behavior_combo")
                            .selected_text(cb.label_i18n(lang))
                            .width(156.0)
                            .show_ui(ui, |ui| {
                                let choices: &[CloseBehavior] = if cfg!(windows) {
                                    &[
                                        CloseBehavior::Ask,
                                        CloseBehavior::HideToTray,
                                        CloseBehavior::MiniBar,
                                        CloseBehavior::Quit,
                                    ]
                                } else {
                                    &[
                                        CloseBehavior::Ask,
                                        CloseBehavior::MiniBar,
                                        CloseBehavior::Quit,
                                    ]
                                };
                                for &b in choices {
                                    if ui
                                        .selectable_value(&mut cb, b, b.label_i18n(lang))
                                        .changed()
                                    {
                                        self.backend.set_close_behavior(b);
                                    }
                                }
                            });
                        ui.end_row();

                        ui.label(lang.tr("启动与重连", "Startup"));
                        ui.vertical(|ui| {
                            #[cfg(windows)]
                            if ui
                                .checkbox(
                                    &mut self.backend.prefs.start_hidden_to_tray,
                                    lang.tr(
                                        "启动时直接隐藏到系统托盘",
                                        "Start hidden to system tray",
                                    ),
                                )
                                .changed()
                            {
                                self.backend.prefs.save();
                            }
                            if ui
                                .checkbox(
                                    &mut self.backend.prefs.auto_reconnect_last_room,
                                    lang.tr(
                                        "连接服务后自动重连上次房间",
                                        "Auto-rejoin last room on connect",
                                    ),
                                )
                                .changed()
                            {
                                self.backend.prefs.save();
                            }
                            if ui
                                .checkbox(
                                    &mut self.backend.prefs.auto_check_updates,
                                    lang.tr(
                                        "启动时自动检查更新",
                                        "Automatically check for updates on startup",
                                    ),
                                )
                                .changed()
                            {
                                self.backend.prefs.save();
                                self.backend.daemon_config_dirty = true;
                            }
                        });
                        ui.end_row();

                        ui.label(lang.tr("内存日志上限", "Log buffer cap"));
                        ui.horizontal_wrapped(|ui| {
                            if ui
                                .add(
                                    egui::DragValue::new(&mut self.backend.prefs.log_max_entries)
                                        .range(200..=5000)
                                        .speed(50)
                                        .suffix(lang.tr(" 条", " rows")),
                                )
                                .changed()
                            {
                                self.backend.trim_logs_to_cap();
                                self.backend.prefs.save();
                            }
                            ui.weak(lang.tr(
                                "仅内存保存，手动导出才落盘",
                                "In-memory only; written on export",
                            ));
                        });
                        ui.end_row();

                        ui.label(lang.tr("敏感信息脱敏", "Redaction"));
                        ui.label(lang.tr(
                            "已启用（房间码与私钥不写入日志）",
                            "Enabled (room codes and keys omitted)",
                        ));
                        ui.end_row();
                    });
            });
    }
}

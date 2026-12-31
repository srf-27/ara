use egui::{Align, Layout, RichText, Sense, Ui, pos2, vec2};

use crate::ara_logo::paint_ara_wordmark;
use crate::backend::{AppScene, UpdatePhase, UpdateUiState};
use crate::egui_official::click_to_copy;
use crate::model::{PathKind, format_rate};
use crate::shared_views::{daemon_status_indicator, room_code_pill_ui};

use super::{AraWorkbenchApp, WorkspaceAnchor};

impl AraWorkbenchApp {
    pub(super) fn anchor_bar_ui(&mut self, ui: &mut Ui) {
        let lang = self.backend.language();
        let now = ui.input(|i| i.time);
        ui.horizontal_centered(|ui| {
            ui.spacing_mut().item_spacing.x = 6.0;
            ui.spacing_mut().button_padding = vec2(7.0, 4.0);

            egui::widgets::global_theme_preference_buttons(ui);
            if ui
                .small_button(lang.button_label())
                .on_hover_text(lang.switch_tooltip())
                .clicked()
            {
                self.backend.toggle_language();
            }
            ui.separator();

            ui.toggle_value(
                &mut self.service_panel_open,
                lang.tr("💻 本机服务", "💻 Local"),
            );
            ui.separator();

            ui.selectable_value(
                &mut self.active_anchor,
                WorkspaceAnchor::Logs,
                lang.tr("📋 日志", "📋 Logs"),
            );
            ui.selectable_value(
                &mut self.active_anchor,
                WorkspaceAnchor::Config,
                lang.tr("⚙ 配置", "⚙ Config"),
            );

            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                ui.spacing_mut().item_spacing.x = 6.0;
                room_code_pill_ui(ui, &mut self.backend);
                #[cfg(any(target_os = "linux", windows))]
                if self.backend.is_room_owner && self.backend.room_name.is_some() {
                    use crate::live_driver::LiveCommand;
                    ui.menu_button(lang.tr("房主管理", "Manage"), |ui| {
                        if ui.button(lang.tr("更换房间码", "Rotate code")).clicked() {
                            self.backend
                                .send_owner_action(LiveCommand::RotateRoomCode, now);
                            ui.close();
                        }
                        let mut kick = None;
                        ui.menu_button(lang.tr("移除成员", "Remove member"), |ui| {
                            for peer in &self.backend.peers {
                                if ui.button(&peer.label).clicked() {
                                    kick = Some(peer.peer_id);
                                    ui.close();
                                }
                            }
                        });
                        if let Some(id) = kick {
                            self.backend
                                .send_owner_action(LiveCommand::KickMember(id), now);
                        }
                        use ara_proto::ipc::v3::{FileGrantScope, FileGrantTtlMode};
                        let mut grant_action: Option<(
                            FileGrantScope,
                            bool,
                            FileGrantTtlMode,
                            u64,
                        )> = None;
                        let mut toggle_peer: Option<[u8; 32]> = None;
                        ui.menu_button(lang.tr("文件传输授权", "File transfers"), |ui| {
                            let self_state = if self.backend.local_allow_files {
                                lang.tr("本机：已允许", "Self: Allow")
                            } else {
                                lang.tr("本机：拒绝", "Self: Deny")
                            };
                            ui.weak(self_state);
                            if ui
                                .button(lang.tr("允许本机 1 小时", "Allow self 1h"))
                                .clicked()
                            {
                                grant_action = Some((
                                    FileGrantScope::SelfDevice,
                                    true,
                                    FileGrantTtlMode::Timed,
                                    3600,
                                ));
                                ui.close();
                            }
                            if ui
                                .button(lang.tr("允许本机（成员期内）", "Allow self (lifetime)"))
                                .clicked()
                            {
                                grant_action = Some((
                                    FileGrantScope::SelfDevice,
                                    true,
                                    FileGrantTtlMode::MembershipLifetime,
                                    0,
                                ));
                                ui.close();
                            }
                            if ui.button(lang.tr("撤销本机授权", "Revoke self")).clicked() {
                                grant_action = Some((
                                    FileGrantScope::SelfDevice,
                                    false,
                                    FileGrantTtlMode::Revoke,
                                    0,
                                ));
                                ui.close();
                            }
                            ui.separator();
                            if ui
                                .button(lang.tr("允许当前所有成员 1 小时", "Allow all current 1h"))
                                .clicked()
                            {
                                grant_action = Some((
                                    FileGrantScope::AllCurrentMembers,
                                    true,
                                    FileGrantTtlMode::Timed,
                                    3600,
                                ));
                                ui.close();
                            }
                            if ui
                                .button(lang.tr(
                                    "允许当前所有成员（成员期内）",
                                    "Allow all current (lifetime)",
                                ))
                                .clicked()
                            {
                                grant_action = Some((
                                    FileGrantScope::AllCurrentMembers,
                                    true,
                                    FileGrantTtlMode::MembershipLifetime,
                                    0,
                                ));
                                ui.close();
                            }
                            if ui
                                .button(lang.tr("撤销当前所有成员", "Revoke all current"))
                                .clicked()
                            {
                                grant_action = Some((
                                    FileGrantScope::AllCurrentMembers,
                                    false,
                                    FileGrantTtlMode::Revoke,
                                    0,
                                ));
                                ui.close();
                            }
                            if !self.backend.peers.is_empty() {
                                ui.separator();
                                for peer in &self.backend.peers {
                                    let allowed = self.backend.peer_allows_files(&peer.peer_id);
                                    let label = if allowed {
                                        format!("✓ {}", peer.label)
                                    } else {
                                        peer.label.clone()
                                    };
                                    if ui.button(label).clicked() {
                                        toggle_peer = Some(peer.peer_id);
                                        ui.close();
                                    }
                                }
                            }
                        });
                        if let Some((scope, allow, mode, ttl)) = grant_action {
                            self.backend
                                .set_file_grant(scope, None, allow, mode, ttl, now);
                        }
                        if let Some(id) = toggle_peer {
                            self.backend.toggle_peer_acl(id, now);
                        }
                        ui.menu_button(lang.tr("解散房间", "Delete room"), |ui| {
                            if ui
                                .button(lang.tr("确认永久解散", "Confirm permanent deletion"))
                                .clicked()
                            {
                                self.backend.send_owner_action(LiveCommand::DeleteRoom, now);
                                ui.close();
                            }
                        });
                    });
                }
                match self.backend.update_snapshot() {
                    UpdateUiState::Available { version, .. } => {
                        ui.separator();
                        if ui
                            .small_button(
                                RichText::new(format!(
                                    "{} v{version}",
                                    lang.tr("⬆ 新版本", "⬆ Update")
                                ))
                                .color(ui.visuals().selection.stroke.color),
                            )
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
                    } if !self.update_modal_open => {
                        ui.separator();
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
                            UpdatePhase::Verifying => lang.tr("⬇ 校验中", "⬇ Verifying").to_owned(),
                            UpdatePhase::Installing => {
                                lang.tr("⬇ 安装中", "⬇ Installing").to_owned()
                            }
                        };
                        if ui
                            .small_button(
                                RichText::new(label).color(ui.visuals().selection.stroke.color),
                            )
                            .clicked()
                        {
                            self.update_modal_open = true;
                        }
                    }
                    _ => {}
                }
                if let Some(toast) = self.backend.current_toast(now) {
                    ui.separator();
                    ui.add(
                        egui::Label::new(RichText::new(toast).italics())
                            .truncate()
                            .selectable(false),
                    )
                    .on_hover_text(toast);
                }
            });
        });
    }

    /// Left Panel: `本机服务` — Identity, Virtual IP, TUN privilege status, NAT status,
    /// Metrics, and action buttons (`🩺 网络诊断`, `🔧 修复网络`, `🛡 以管理员权限重启`).
    pub(super) fn service_panel_ui(&mut self, ui: &mut Ui, now: f64) {
        let lang = self.backend.language();
        let ctx = ui.ctx().clone();
        let dark = ui.visuals().dark_mode;
        ui.add_space(6.0);
        ui.vertical_centered(|ui| {
            ui.heading(lang.tr("本机服务", "Local Service"));
        });
        ui.separator();

        let footer_h = 48.0;
        let scroll_h = (ui.available_height() - footer_h).max(60.0);

        egui::ScrollArea::vertical()
            .id_salt("ara_left_service_scroll")
            .max_height(scroll_h)
            .auto_shrink([false, false])
            .show(ui, |ui| {
                egui::Grid::new("ara_identity_grid")
                    .num_columns(2)
                    .spacing([10.0, 5.0])
                    .show(ui, |ui| {
                        ui.weak(lang.tr("用户", "User"));
                        ui.add(
                            egui::Label::new(RichText::new(&self.backend.local_username).strong())
                                .truncate(),
                        )
                        .on_hover_text(&self.backend.local_username);
                        ui.end_row();

                        ui.weak(lang.tr("编号", "ID"));
                        if self.backend.local_peer_hex.is_empty() {
                            ui.weak("—");
                        } else {
                            let short = format!("#{}", self.backend.local_short_id());
                            if click_to_copy(
                                ui,
                                "svc_local_id",
                                &short,
                                &self.backend.local_peer_hex,
                                &format!(
                                    "{}\n{}",
                                    lang.tr("点击复制完整节点 ID", "Click to copy full peer ID"),
                                    self.backend.local_peer_hex
                                ),
                                lang.tr("已复制", "Copied"),
                            ) {
                                self.backend
                                    .notify(lang.tr("已复制节点 ID", "Copied peer ID"), now);
                            }
                        }
                        ui.end_row();

                        ui.weak(lang.tr("虚拟地址", "Virtual IP"));
                        let mut copied_toast: Option<&str> = None;
                        if let Some(ip) = self.backend.local_virtual_ip() {
                            if click_to_copy(
                                ui,
                                "svc_local_vip",
                                ip,
                                ip,
                                lang.tr("点击复制本机虚拟地址", "Click to copy virtual IP"),
                                lang.tr("已复制", "Copied"),
                            ) {
                                copied_toast =
                                    Some(lang.tr("已复制本机虚拟地址", "Copied virtual IP"));
                            }
                        } else {
                            ui.weak(lang.tr("未分配", "Unassigned"));
                        }
                        ui.end_row();

                        ui.weak(lang.tr("服务器", "Server"));
                        if self.backend.scene == AppScene::Offline {
                            ui.weak(lang.tr("未连接", "Offline"));
                        } else {
                            ui.add(egui::Label::new(&self.backend.server_name).truncate())
                                .on_hover_text(&self.backend.control_url);
                        }
                        ui.end_row();

                        ui.weak(lang.tr("状态", "Status"));
                        ui.horizontal(|ui| {
                            daemon_status_indicator(ui, &self.backend);
                        });
                        ui.end_row();

                        ui.weak(lang.tr("虚拟网卡", "TUN"));
                        if self.backend.diagnostics.tun_elevated {
                            ui.colored_label(
                                PathKind::Direct.color(dark),
                                lang.tr("就绪", "Ready"),
                            );
                        } else {
                            ui.colored_label(
                                ui.visuals().warn_fg_color,
                                lang.tr("需管理员权限", "Needs admin"),
                            )
                            .on_hover_text(lang.tr(
                                "Windows 创建虚拟网卡 (TUN) 需要管理员权限",
                                "Creating a virtual TUN adapter on Windows requires elevation",
                            ));
                        }
                        ui.end_row();

                        ui.weak(lang.tr("NAT/路径", "NAT/Path"));
                        let (nat_text, nat_good) = self.backend.nat_path_summary();
                        if nat_good {
                            ui.colored_label(PathKind::Direct.color(dark), nat_text);
                        } else {
                            ui.weak(nat_text);
                        }
                        ui.end_row();

                        let mut retry_tun = false;
                        if let Some(ns) = self.backend.net_status.as_ref() {
                            ui.weak(lang.tr("隧道模式", "Tunnel"));
                            ui.vertical(|ui| {
                                let label = if self.backend.prefs.enable_tun && !ns.tun_active {
                                    ui.colored_label(ui.visuals().warn_fg_color, &ns.tun_status)
                                } else {
                                    ui.add(egui::Label::new(&ns.tun_status).truncate())
                                };
                                label.on_hover_text(&ns.tun_status);
                                if self.backend.prefs.enable_tun
                                    && !ns.tun_active
                                    && ui.small_button(lang.tr("重试 TUN", "Retry TUN")).clicked()
                                {
                                    retry_tun = true;
                                }
                            });
                            ui.end_row();

                            if let Some(pub_addr) = &ns.public_addr {
                                ui.weak(lang.tr("公网映射", "Public"));
                                if click_to_copy(
                                    ui,
                                    "svc_pub_addr",
                                    pub_addr,
                                    pub_addr,
                                    lang.tr("点击复制公网地址", "Click to copy public endpoint"),
                                    lang.tr("已复制", "Copied"),
                                ) {
                                    copied_toast =
                                        Some(lang.tr("已复制公网地址", "Copied public endpoint"));
                                }
                                ui.end_row();
                            }
                            if let Some(relay_addr) = &ns.relay_addr {
                                ui.weak(lang.tr("中继节点", "Relay"));
                                if click_to_copy(
                                    ui,
                                    "svc_relay_addr",
                                    relay_addr,
                                    relay_addr,
                                    lang.tr("点击复制中继地址", "Click to copy relay endpoint"),
                                    lang.tr("已复制", "Copied"),
                                ) {
                                    copied_toast =
                                        Some(lang.tr("已复制中继地址", "Copied relay endpoint"));
                                }
                                ui.end_row();
                            }
                        }
                        if let Some(msg) = copied_toast {
                            self.backend.notify(msg, now);
                        }
                        if retry_tun {
                            self.backend.daemon_config_dirty = true;
                            self.backend.start_daemon(now);
                        }
                    });

                ui.separator();
                egui::Grid::new("ara_metrics_grid")
                    .num_columns(2)
                    .spacing([10.0, 3.0])
                    .show(ui, |ui| {
                        ui.weak("PID");
                        if let Some(pid) = self.backend.daemon_pid {
                            ui.monospace(format!("{pid}"));
                        } else {
                            ui.weak("—");
                        }
                        ui.end_row();

                        ui.weak(lang.tr("服务版本", "Version"));
                        if let Some(ver) = &self.backend.daemon_version {
                            ui.horizontal(|ui| {
                                ui.monospace(format!("v{ver}"));
                                if let Some(next) = &self.backend.daemon_update_available {
                                    ui.colored_label(
                                        ui.visuals().warn_fg_color,
                                        format!("→ v{next}"),
                                    );
                                }
                            });
                        } else {
                            ui.weak("—");
                        }
                        ui.end_row();

                        ui.weak("Probe P99");
                        let p99_text = self
                            .backend
                            .probe_p99_ms()
                            .map_or_else(|| "—".to_owned(), |ms| format!("{ms} ms"));
                        ui.monospace(p99_text);
                        ui.end_row();

                        if let Some(m) = &self.backend.metrics {
                            ui.weak("App TX/RX");
                            ui.monospace(format!(
                                "{} / {}",
                                format_rate(m.app_tx_bps),
                                format_rate(m.app_rx_bps)
                            ));
                            ui.end_row();

                            ui.weak("Tunnel TX");
                            ui.monospace(format_rate(m.tunnel_tx_bps));
                            ui.end_row();
                        } else {
                            ui.weak("TX");
                            ui.monospace(format_rate(self.backend.tx_bytes_per_sec));
                            ui.end_row();
                        }
                    });

                ui.separator();
                let half_w = ((ui.available_width() - 6.0) * 0.5).max(70.0);
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 6.0;
                    if ui
                        .add_sized(
                            [half_w, 24.0],
                            egui::Button::new(lang.tr("诊断", "Diagnose")),
                        )
                        .clicked()
                    {
                        self.win_diagnostics = true;
                        self.backend.run_diagnostics_check(&ctx, now);
                    }
                    if ui
                        .add_sized(
                            [half_w, 24.0],
                            egui::Button::new(lang.tr("修复网络", "Repair")),
                        )
                        .clicked()
                    {
                        self.backend.repair_network(now);
                    }
                });

                #[cfg(windows)]
                if !self.backend.diagnostics.tun_elevated {
                    ui.add_space(4.0);
                    let full_w = ui.available_width();
                    if ui
                        .add_sized(
                            [full_w, 24.0],
                            egui::Button::new(
                                RichText::new(lang.tr("以管理员权限重启", "Restart as admin"))
                                    .color(ui.visuals().warn_fg_color),
                            ),
                        )
                        .on_hover_text(lang.tr(
                            "Windows 创建虚拟网卡 (TUN) 需要管理员权限",
                            "Creating a virtual TUN adapter on Windows requires elevation",
                        ))
                        .clicked()
                    {
                        self.request_restart_as_admin(&ctx, now);
                    }
                }

                #[cfg(feature = "test-harness")]
                if self.backend.demo_mode {
                    ui.separator();
                    ui.checkbox(
                        &mut self.backend.sim_running,
                        lang.tr("实时遥测 (1 Hz)", "Live telemetry (1 Hz)"),
                    );
                    ui.horizontal_wrapped(|ui| {
                        for ds in crate::backend::DemoDataset::ALL {
                            if ui
                                .selectable_label(
                                    self.backend.demo_dataset == ds,
                                    ds.label_i18n(lang),
                                )
                                .clicked()
                            {
                                self.backend.apply_demo_dataset(ds, now);
                            }
                        }
                    });
                }
            });

        ui.with_layout(Layout::bottom_up(Align::Center), |ui| {
            ui.add_space(8.0);
            let w = ui.available_width();
            if ui
                .add_sized(
                    [w, 24.0],
                    egui::Button::new(lang.tr("重置界面内存", "Reset UI layout")),
                )
                .clicked()
            {
                ctx.memory_mut(|mem| *mem = Default::default());
                self.backend
                    .notify(lang.tr("已重置界面内存", "Reset UI layout"), now);
            }
            ui.add_space(4.0);
            ui.separator();
        });
    }

    pub(super) fn right_windows_panel_ui(&mut self, ui: &mut Ui, now: f64) {
        let lang = self.backend.language();
        let ctx = ui.ctx().clone();

        ui.add_space(8.0);
        ui.vertical_centered(|ui| {
            paint_ara_wordmark(ui, 152.0);
            ui.add_space(4.0);
            ui.toggle_value(&mut self.win_about, lang.tr("关于 Ara", "About Ara"));
        });
        ui.add_space(4.0);
        ui.separator();

        let footer_h = 84.0;
        let scroll_h = (ui.available_height() - footer_h).max(60.0);

        egui::ScrollArea::vertical()
            .id_salt("ara_right_windows_scroll")
            .max_height(scroll_h)
            .auto_shrink([false, false])
            .show(ui, |ui| {
                ui.spacing_mut().item_spacing.y = 3.0;

                aligned_window_toggle(
                    ui,
                    &mut self.win_members,
                    "📡",
                    lang.tr("房间成员", "Room Peers"),
                    Some(self.backend.peers.len()),
                );
                aligned_window_toggle(
                    ui,
                    &mut self.win_transfers,
                    "📦",
                    lang.tr("文件传输", "Transfers"),
                    Some(self.backend.transfers.len()),
                );
                aligned_window_toggle(
                    ui,
                    &mut self.win_quality,
                    "📈",
                    lang.tr("链路质量", "Link Quality"),
                    None,
                );
                aligned_window_toggle(
                    ui,
                    &mut self.win_inspector,
                    "🔍",
                    lang.tr("节点详情", "Inspector"),
                    None,
                );
                aligned_window_toggle(
                    ui,
                    &mut self.win_settings,
                    "⚙",
                    lang.tr("传输策略", "Policy"),
                    None,
                );
                let prev_diag = self.win_diagnostics;
                aligned_window_toggle(
                    ui,
                    &mut self.win_diagnostics,
                    "🩺",
                    lang.tr("网络诊断", "Diagnostics"),
                    None,
                );
                if !prev_diag && self.win_diagnostics {
                    self.backend.run_diagnostics_check(&ctx, now);
                }
            });

        let has_open_windows = self.any_open_windows(self.backend.room_name.is_some());
        ui.with_layout(Layout::bottom_up(Align::Center), |ui| {
            ui.add_space(8.0);
            let w = ui.available_width();
            ui.add_enabled_ui(has_open_windows, |ui| {
                if ui
                    .add_sized(
                        [w, 24.0],
                        egui::Button::new(lang.tr("整理窗口", "Organize windows")),
                    )
                    .clicked()
                {
                    ctx.memory_mut(|mem| mem.reset_areas());
                    self.organize_windows_pending = true;
                }
                ui.add_space(4.0);
                if ui
                    .add_sized(
                        [w, 24.0],
                        egui::Button::new(lang.tr("关闭所有窗口", "Close all windows")),
                    )
                    .clicked()
                {
                    self.set_all_windows(false);
                }
            });
            ui.add_space(4.0);
            ui.separator();
        });
    }

    fn any_open_windows(&self, in_room: bool) -> bool {
        self.win_about
            || self.win_diagnostics
            || (in_room
                && (self.win_members
                    || self.win_transfers
                    || self.win_quality
                    || self.win_inspector
                    || self.win_settings))
    }

    fn set_all_windows(&mut self, open: bool) {
        self.win_members = open;
        self.win_transfers = open;
        self.win_quality = open;
        self.win_inspector = open;
        self.win_settings = open;
        self.win_diagnostics = open;
        self.win_about = open;
    }
}

fn aligned_window_toggle(
    ui: &mut Ui,
    open: &mut bool,
    icon: &str,
    label: &str,
    count: Option<usize>,
) {
    let w = ui.available_width();
    let (rect, resp) = ui.allocate_exact_size(vec2(w, 24.0), Sense::click());
    if resp.clicked() {
        *open = !*open;
    }
    if ui.is_rect_visible(rect) {
        let visuals = ui.style().interact_selectable(&resp, *open);
        if *open || resp.hovered() {
            ui.painter().rect(
                rect,
                visuals.corner_radius,
                visuals.bg_fill,
                visuals.bg_stroke,
                egui::StrokeKind::Inside,
            );
        }
        let text_color = visuals.text_color();
        ui.painter().text(
            pos2(rect.left() + 14.0, rect.center().y),
            egui::Align2::CENTER_CENTER,
            icon,
            egui::FontId::proportional(13.5),
            text_color,
        );
        ui.painter().text(
            pos2(rect.left() + 30.0, rect.center().y),
            egui::Align2::LEFT_CENTER,
            label,
            egui::FontId::proportional(13.5),
            text_color,
        );
        if let Some(n) = count {
            ui.painter().text(
                pos2(rect.right() - 8.0, rect.center().y),
                egui::Align2::RIGHT_CENTER,
                format!("{n}"),
                egui::FontId::monospace(11.5),
                ui.visuals().weak_text_color(),
            );
        }
    }
}

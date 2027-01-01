use egui::viewport::{ResizeDirection, ViewportCommand};
use egui::{
    Align, Color32, CursorIcon, Layout, PointerButton, Rect, RichText, Sense, Stroke, Ui, pos2,
    vec2,
};

use crate::backend::{AppBackend, AppScene, UpdatePhase, UpdateUiState};
#[cfg(windows)]
use crate::model::LogLevel;
use crate::model::{CloseBehavior, format_iec_bytes, format_rate};
#[cfg(windows)]
use crate::tray::TrayAction;
use crate::win_platform::play_windows_alert_beep;
#[cfg(windows)]
use crate::win_platform::restart_as_admin;

use super::AraWorkbenchApp;
#[cfg(windows)]
use super::WorkspaceAnchor;

impl AraWorkbenchApp {
    #[cfg(windows)]
    pub(super) fn handle_tray_action(&mut self, ctx: &egui::Context, action: TrayAction, now: f64) {
        let restore_window = |ctx: &egui::Context, backend: &AppBackend| {
            ctx.send_viewport_cmd(ViewportCommand::Visible(true));
            ctx.send_viewport_cmd(ViewportCommand::Minimized(false));
            ctx.send_viewport_cmd(ViewportCommand::Focus);
            backend.set_window_hidden(false);
        };

        match action {
            TrayAction::ToggleConnection => {
                if self.backend.scene == AppScene::Offline {
                    self.backend.start_daemon(now);
                    restore_window(ctx, &self.backend);
                } else {
                    self.backend.disconnect(now);
                }
            }
            TrayAction::CopyLocalId => {
                let lang = self.backend.language();
                if let Some(ip) = self.backend.local_virtual_ip() {
                    ctx.copy_text(ip.to_owned());
                    self.backend
                        .notify(lang.tr("已复制本机虚拟地址", "Copied virtual IP"), now);
                } else {
                    ctx.copy_text(format!("#{}", self.backend.local_short_id()));
                    self.backend
                        .notify(lang.tr("已复制本机编号", "Copied local ID"), now);
                }
            }
            TrayAction::CopyRoomCode => {
                if !self.backend.room_code.is_empty() {
                    let lang = self.backend.language();
                    ctx.copy_text(self.backend.room_code.clone());
                    self.backend
                        .notify(lang.tr("已复制房间码", "Copied room code"), now);
                }
            }
            TrayAction::SetPolicyMode(mode) => {
                self.backend.preferred.mode = mode;
                self.backend.apply_policy(now);
            }
            TrayAction::ToggleTcpAccel => {
                self.backend.preferred.tcp_split = !self.backend.preferred.tcp_split;
                self.backend.apply_policy(now);
            }
            TrayAction::ToggleDualPath => {
                self.backend.preferred.redundancy = !self.backend.preferred.redundancy;
                self.backend.apply_policy(now);
            }
            TrayAction::OpenMembersWindow => {
                self.mini_mode = false;
                self.close_prompt_open = false;
                self.win_members = true;
                restore_window(ctx, &self.backend);
            }
            TrayAction::OpenTransfersWindow => {
                self.mini_mode = false;
                self.close_prompt_open = false;
                self.win_transfers = true;
                restore_window(ctx, &self.backend);
            }
            TrayAction::OpenQualityWindow => {
                self.mini_mode = false;
                self.close_prompt_open = false;
                self.win_quality = true;
                restore_window(ctx, &self.backend);
            }
            TrayAction::OpenDiagnosticsWindow => {
                self.mini_mode = false;
                self.close_prompt_open = false;
                self.win_diagnostics = true;
                self.backend.run_diagnostics_check(ctx, now);
                restore_window(ctx, &self.backend);
            }
            TrayAction::LeaveRoom => {
                self.mini_mode = false;
                if self.backend.room_name.is_some() {
                    self.backend.leave_room(now);
                }
                restore_window(ctx, &self.backend);
            }
            TrayAction::ShowWindow => {
                self.mini_mode = false;
                self.close_prompt_open = false;
                restore_window(ctx, &self.backend);
            }
            TrayAction::ShowMiniBar => {
                self.mini_mode = true;
                self.close_prompt_open = false;
                restore_window(ctx, &self.backend);
            }
            TrayAction::OpenPreferences => {
                self.mini_mode = false;
                self.close_prompt_open = false;
                self.active_anchor = WorkspaceAnchor::Config;
                restore_window(ctx, &self.backend);
            }
            TrayAction::Quit => {
                self.allow_close = true;
                ctx.send_viewport_cmd(ViewportCommand::Close);
            }
        }
    }

    #[cfg(windows)]
    fn hide_to_tray(&mut self, ctx: &egui::Context, now: f64) {
        self.close_prompt_open = false;
        ctx.send_viewport_cmd(ViewportCommand::Visible(false));
        self.backend.set_window_hidden(true);
        self.backend.push_log(
            LogLevel::Info,
            "ui::tray",
            "主窗口已隐藏到系统托盘（点击托盘图标可恢复）",
            now,
        );
    }

    pub(super) fn trigger_close_action(&mut self, ctx: &egui::Context, now: f64) {
        match self.backend.prefs.close_behavior {
            CloseBehavior::Ask => {
                self.close_remember = false;
                self.close_prompt_open = true;
            }
            CloseBehavior::HideToTray => {
                #[cfg(windows)]
                self.hide_to_tray(ctx, now);
                #[cfg(not(windows))]
                {
                    let _ = now;
                    self.mini_mode = true;
                }
            }
            CloseBehavior::MiniBar => self.mini_mode = true,
            CloseBehavior::Quit => {
                self.allow_close = true;
                ctx.send_viewport_cmd(ViewportCommand::Close);
            }
        }
    }

    #[cfg(windows)]
    pub(super) fn request_restart_as_admin(&mut self, ctx: &egui::Context, now: f64) {
        match restart_as_admin() {
            Ok(()) => {
                self.backend.disconnect(now);
                self.allow_close = true;
                ctx.send_viewport_cmd(ViewportCommand::Close);
            }
            Err(e) => self.backend.notify(e, now),
        }
    }

    pub(super) fn mini_bar_ui(&mut self, ui: &mut Ui, now: f64) {
        let lang = self.backend.language();
        let bar_rect = ui.max_rect();
        let drag_resp = ui.interact(
            bar_rect,
            ui.scope_id().with("ara_minibar_drag"),
            Sense::click_and_drag(),
        );
        if drag_resp.double_clicked() {
            self.mini_mode = false;
        }
        if drag_resp.drag_started_by(PointerButton::Primary) {
            ui.send_viewport_cmd(ViewportCommand::StartDrag);
        }
        drag_resp.context_menu(|ui| {
            self.minimize_context_menu_ui(ui, now);
        });

        ui.horizontal_centered(|ui| {
            ui.add_space(6.0);
            ui.strong("Ara");
            ui.separator();
            if let Some(room) = &self.backend.room_name {
                ui.label(room);
                let p99_text = self
                    .backend
                    .probe_p99_ms()
                    .map_or_else(|| "—".to_owned(), |ms| format!("{ms} ms"));
                ui.monospace(p99_text);
            } else {
                ui.weak(self.backend.scene.label_i18n(lang));
            }

            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                ui.spacing_mut().item_spacing.x = 2.0;
                if window_chrome_button(ui, ChromeIcon::Close, lang.tr("退出 Ara", "Quit Ara"))
                    .clicked()
                {
                    self.allow_close = true;
                    ui.send_viewport_cmd(ViewportCommand::Close);
                }
                if window_chrome_button(
                    ui,
                    ChromeIcon::Restore,
                    lang.tr("还原窗口", "Restore window"),
                )
                .clicked()
                {
                    self.mini_mode = false;
                }
            });
        });
    }

    fn minimize_context_menu_ui(&mut self, ui: &mut Ui, now: f64) {
        let lang = self.backend.language();
        let ctx = ui.ctx().clone();
        ui.strong(format!(
            "{}  #{}",
            self.backend.local_username,
            self.backend.local_short_id()
        ));
        if let Some(room) = &self.backend.room_name {
            let p99_text = self
                .backend
                .probe_p99_ms()
                .map_or_else(|| "—".to_owned(), |ms| format!("{ms} ms"));
            ui.weak(format!(
                "{}: {room} · P99 {p99_text} · TX {}",
                lang.tr("房间", "Room"),
                format_rate(self.backend.tx_bytes_per_sec)
            ));
        } else {
            ui.weak(format!(
                "{}: {}",
                lang.tr("状态", "Status"),
                self.backend.scene.label_i18n(lang)
            ));
        }
        ui.separator();

        if ui
            .button(lang.tr("还原完整窗口", "Restore window"))
            .clicked()
        {
            self.mini_mode = false;
            ui.close();
        }
        #[cfg(windows)]
        if ui
            .button(lang.tr("隐藏到系统托盘", "Hide to tray"))
            .clicked()
        {
            self.hide_to_tray(&ctx, now);
            ui.close();
        }
        if ui.button(lang.tr("最小化到任务栏", "Minimize")).clicked() {
            ui.send_viewport_cmd(ViewportCommand::Minimized(true));
            ui.close();
        }
        if self.backend.room_name.is_some() {
            ui.separator();
            if !self.backend.room_code.is_empty()
                && ui.button(lang.tr("复制房间码", "Copy room code")).clicked()
            {
                ctx.copy_text(self.backend.room_code.clone());
                self.backend
                    .notify(lang.tr("已复制房间码", "Copied room code"), now);
                ui.close();
            }
            if ui
                .button(lang.tr("返回大厅（切换房间）", "Back to lobby"))
                .clicked()
            {
                self.mini_mode = false;
                self.backend.leave_room(now);
                ui.close();
            }
        }
        ui.separator();
        if ui.button(lang.tr("退出 Ara", "Quit Ara")).clicked() {
            self.allow_close = true;
            ui.send_viewport_cmd(ViewportCommand::Close);
            ui.close();
        }
    }

    pub(super) fn window_title_bar_ui(
        &mut self,
        ui: &mut Ui,
        is_maximized: bool,
        compact: bool,
        now: f64,
    ) {
        let lang = self.backend.language();
        let ctx = ui.ctx().clone();
        let bar_rect = ui.max_rect();
        let drag_resp = ui.interact(
            bar_rect,
            ui.scope_id().with("ara_titlebar_drag"),
            Sense::click_and_drag(),
        );
        if drag_resp.double_clicked() && !compact {
            ui.send_viewport_cmd(ViewportCommand::Maximized(!is_maximized));
        }
        if drag_resp.drag_started_by(PointerButton::Primary) && !is_maximized {
            ui.send_viewport_cmd(ViewportCommand::StartDrag);
        }

        ui.horizontal_centered(|ui| {
            ui.add_space(10.0);
            ui.label(RichText::new("Ara").strong().size(13.5));

            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                ui.spacing_mut().item_spacing.x = 2.0;

                if window_chrome_button(ui, ChromeIcon::Close, lang.tr("关闭", "Close")).clicked()
                {
                    self.trigger_close_action(&ctx, now);
                }
                if !compact {
                    let max_icon = if is_maximized {
                        ChromeIcon::Restore
                    } else {
                        ChromeIcon::Maximize
                    };
                    if window_chrome_button(
                        ui,
                        max_icon,
                        if is_maximized {
                            lang.tr("还原", "Restore")
                        } else {
                            lang.tr("最大化", "Maximize")
                        },
                    )
                    .clicked()
                    {
                        ui.send_viewport_cmd(ViewportCommand::Maximized(!is_maximized));
                    }
                }
                let min_resp = window_chrome_button(
                    ui,
                    ChromeIcon::Minimize,
                    lang.tr(
                        "左键最小化，右键直接收起为迷你状态条",
                        "Click to minimize, right-click for mini bar",
                    ),
                );
                if min_resp.clicked() {
                    ui.send_viewport_cmd(ViewportCommand::Minimized(true));
                }
                if min_resp.secondary_clicked() {
                    self.mini_mode = true;
                }
            });
        });
    }

    pub(super) fn close_prompt_modal_ui(&mut self, ctx: &egui::Context, now: f64) {
        let lang = self.backend.language();
        let modal = egui::Modal::new(ctx.viewport_id().0.with("ara_close_modal")).show(ctx, |ui| {
            ui.set_width(268.0);

            let header_h = 22.0;
            let (header_rect, _) =
                ui.allocate_exact_size(vec2(ui.available_width(), header_h), Sense::hover());
            ui.painter().text(
                header_rect.center(),
                egui::Align2::CENTER_CENTER,
                lang.tr("关闭 Ara", "Close Ara"),
                egui::FontId::proportional(14.5),
                ui.visuals().strong_text_color(),
            );
            let close_rect = Rect::from_min_size(
                pos2(header_rect.right() - 22.0, header_rect.top()),
                vec2(22.0, header_h),
            );
            let close_resp = ui.interact(
                close_rect,
                ui.scope_id().with("ara_close_modal_x"),
                Sense::click(),
            );
            if close_resp.hovered() {
                ui.painter().rect_filled(
                    close_rect,
                    ui.visuals().widgets.hovered.corner_radius,
                    ui.visuals().widgets.hovered.bg_fill,
                );
            }
            let c = close_rect.center();
            let st = Stroke::new(1.3, ui.visuals().text_color());
            ui.painter()
                .line_segment([pos2(c.x - 4.0, c.y - 4.0), pos2(c.x + 4.0, c.y + 4.0)], st);
            ui.painter()
                .line_segment([pos2(c.x + 4.0, c.y - 4.0), pos2(c.x - 4.0, c.y + 4.0)], st);
            if close_resp.clicked() {
                self.close_prompt_open = false;
            }

            ui.separator();
            ui.vertical_centered(|ui| {
                ui.weak(lang.tr(
                    "请选择关闭主窗口后的行为",
                    "Choose what happens when closing",
                ));
            });
            ui.add_space(8.0);

            let w = ui.available_width();
            #[cfg(windows)]
            {
                if ui
                    .add_sized(
                        [w, 26.0],
                        egui::Button::new(lang.tr(
                            "隐藏到系统托盘（后台运行）",
                            "Hide to system tray (background)",
                        )),
                    )
                    .clicked()
                {
                    if self.close_remember {
                        self.backend.set_close_behavior(CloseBehavior::HideToTray);
                    }
                    self.hide_to_tray(ctx, now);
                }
                ui.add_space(4.0);
            }
            if ui
                .add_sized(
                    [w, 26.0],
                    egui::Button::new(lang.tr("收起为迷你状态条", "Switch to mini bar")),
                )
                .clicked()
            {
                if self.close_remember {
                    self.backend.set_close_behavior(CloseBehavior::MiniBar);
                }
                self.close_prompt_open = false;
                self.mini_mode = true;
            }
            ui.add_space(4.0);
            if ui
                .add_sized(
                    [w, 26.0],
                    egui::Button::new(
                        RichText::new(lang.tr("直接退出 Ara", "Quit Ara"))
                            .color(ui.visuals().error_fg_color),
                    ),
                )
                .clicked()
            {
                if self.close_remember {
                    self.backend.set_close_behavior(CloseBehavior::Quit);
                }
                self.close_prompt_open = false;
                self.allow_close = true;
                ctx.send_viewport_cmd(ViewportCommand::Close);
            }

            ui.add_space(8.0);
            ui.vertical_centered(|ui| {
                ui.checkbox(
                    &mut self.close_remember,
                    lang.tr("不再提示（记住本次选择）", "Don't ask again"),
                );
            });
        });

        if modal.backdrop_response.clicked() || modal.backdrop_response.secondary_clicked() {
            play_windows_alert_beep();
            self.close_modal_flash_until = now + 0.28;
        }
        if now < self.close_modal_flash_until {
            let phase = ((self.close_modal_flash_until - now) * 18.0) as i32;
            if phase % 2 == 0 {
                let flash_color = ctx.style_of(ctx.theme()).visuals.selection.stroke.color;
                ctx.debug_painter().rect_stroke(
                    modal.response.rect.expand(1.5),
                    8.0,
                    Stroke::new(2.0, flash_color),
                    egui::StrokeKind::Outside,
                );
            }
            ctx.request_repaint();
        }
    }

    pub(super) fn update_modal_ui(&mut self, ctx: &egui::Context, now: f64) {
        let lang = self.backend.language();
        let state = self.backend.update_snapshot();
        if matches!(state, UpdateUiState::Idle | UpdateUiState::UpToDate) {
            self.update_modal_open = false;
            return;
        }
        let is_major = self.backend.major_update_available();
        let close_locked = matches!(
            state,
            UpdateUiState::Updating {
                phase: UpdatePhase::Installing,
                ..
            }
        );
        let title = match &state {
            UpdateUiState::Available { .. } if is_major => {
                lang.tr("确认大版本升级", "Confirm Major Upgrade")
            }
            UpdateUiState::Available { .. } => lang.tr("发现新版本", "Update Available"),
            UpdateUiState::Updating { .. } => lang.tr("正在更新", "Updating Ara"),
            UpdateUiState::Error { .. } => lang.tr("更新失败", "Update Failed"),
            UpdateUiState::Incompatible { .. } => lang.tr("版本不兼容", "Incompatible Update"),
            UpdateUiState::Checking => lang.tr("检查更新", "Check Updates"),
            UpdateUiState::Idle | UpdateUiState::UpToDate => "",
        };

        let modal =
            egui::Modal::new(ctx.viewport_id().0.with("ara_update_modal")).show(ctx, |ui| {
                ui.set_width(276.0);

                let header_h = 22.0;
                let (header_rect, _) =
                    ui.allocate_exact_size(vec2(ui.available_width(), header_h), Sense::hover());
                ui.painter().text(
                    header_rect.center(),
                    egui::Align2::CENTER_CENTER,
                    title,
                    egui::FontId::proportional(14.5),
                    ui.visuals().strong_text_color(),
                );
                let close_rect = Rect::from_min_size(
                    pos2(header_rect.right() - 22.0, header_rect.top()),
                    vec2(22.0, header_h),
                );
                let close_sense = if close_locked {
                    Sense::hover()
                } else {
                    Sense::click()
                };
                let close_resp = ui.interact(
                    close_rect,
                    ui.scope_id().with("ara_update_modal_x"),
                    close_sense,
                );
                if !close_locked && close_resp.hovered() {
                    ui.painter().rect_filled(
                        close_rect,
                        ui.visuals().widgets.hovered.corner_radius,
                        ui.visuals().widgets.hovered.bg_fill,
                    );
                }
                let c = close_rect.center();
                let x_color = if close_locked {
                    ui.visuals().weak_text_color()
                } else {
                    ui.visuals().text_color()
                };
                let st = Stroke::new(1.3, x_color);
                ui.painter()
                    .line_segment([pos2(c.x - 4.0, c.y - 4.0), pos2(c.x + 4.0, c.y + 4.0)], st);
                ui.painter()
                    .line_segment([pos2(c.x + 4.0, c.y - 4.0), pos2(c.x - 4.0, c.y + 4.0)], st);
                if !close_locked && close_resp.clicked() {
                    self.update_modal_open = false;
                }

                ui.separator();
                let w = ui.available_width();
                let cur = env!("CARGO_PKG_VERSION");

                match state {
                    UpdateUiState::Available {
                        version,
                        notes,
                        asset,
                        ..
                    } => {
                        ui.vertical_centered(|ui| {
                            ui.horizontal_wrapped(|ui| {
                                ui.monospace(
                                    RichText::new(format!("v{cur} → v{version}")).strong(),
                                );
                                ui.weak(format!("· {}", format_iec_bytes(asset.size)));
                            });
                        });
                        if is_major {
                            ui.add_space(2.0);
                            ui.vertical_centered(|ui| {
                                ui.colored_label(
                                    ui.visuals().warn_fg_color,
                                    lang.tr(
                                        "大版本升级可能不兼容旧配置，请先备份。",
                                        "Major upgrades may break old settings. Back up first.",
                                    ),
                                );
                            });
                        }
                        ui.add_space(4.0);
                        egui::Frame::group(ui.style())
                            .inner_margin(egui::Margin::symmetric(10, 8))
                            .show(ui, |ui| {
                                ui.set_width(ui.available_width());
                                ui.strong(lang.tr("更新内容", "What's new"));
                                ui.add_space(2.0);
                                egui::ScrollArea::vertical()
                                    .id_salt("ara_update_notes_scroll")
                                    .max_height(112.0)
                                    .auto_shrink([false, true])
                                    .show(ui, |ui| {
                                        let lines: Vec<&str> = notes
                                            .lines()
                                            .map(str::trim)
                                            .filter(|l| !l.is_empty())
                                            .collect();
                                        if lines.is_empty() {
                                            ui.weak(lang.tr(
                                                "暂无详细更新说明。",
                                                "No release notes provided.",
                                            ));
                                        } else {
                                            for line in lines {
                                                let text = if line.starts_with('•')
                                                    || line.starts_with('-')
                                                    || line.starts_with('*')
                                                {
                                                    line.to_owned()
                                                } else {
                                                    format!("• {line}")
                                                };
                                                ui.add(egui::Label::new(text).wrap());
                                            }
                                        }
                                    });
                            });
                        if is_major {
                            ui.add_space(4.0);
                            ui.vertical_centered(|ui| {
                                ui.checkbox(
                                    &mut self.update_major_ack,
                                    lang.tr("我已备份，确认继续升级", "I have backed up my data"),
                                );
                            });
                        }
                        ui.add_space(6.0);
                        let can_start = !is_major || self.update_major_ack;
                        let sel_bg = ui.visuals().selection.bg_fill;
                        let sel_fg = ui.visuals().selection.stroke.color;
                        if ui
                            .add_enabled(
                                can_start,
                                egui::Button::new(
                                    RichText::new(lang.tr("立即更新", "Update Now")).color(sel_fg),
                                )
                                .fill(sel_bg)
                                .min_size(vec2(w, 26.0)),
                            )
                            .clicked()
                        {
                            self.backend.apply_available_update(ctx, now);
                        }
                        ui.add_space(4.0);
                        if ui
                            .add_sized([w, 26.0], egui::Button::new(lang.tr("稍后提醒", "Later")))
                            .clicked()
                        {
                            self.update_modal_open = false;
                        }
                    }
                    UpdateUiState::Updating {
                        version,
                        phase,
                        downloaded_bytes,
                        total_bytes,
                        bytes_per_sec,
                    } => {
                        ui.vertical_centered(|ui| {
                            ui.monospace(RichText::new(format!("v{cur} → v{version}")).strong());
                        });
                        ui.add_space(4.0);
                        let (frac, bar_text, sub_text) = match phase {
                            UpdatePhase::Downloading => {
                                let f = if total_bytes > 0 {
                                    (downloaded_bytes as f32 / total_bytes as f32).clamp(0.0, 1.0)
                                } else {
                                    0.0
                                };
                                let bar = format!(
                                    "{:.0}% · {} / {}",
                                    f * 100.0,
                                    format_iec_bytes(downloaded_bytes),
                                    format_iec_bytes(total_bytes)
                                );
                                let sub = if bytes_per_sec >= 1.0 && total_bytes > downloaded_bytes
                                {
                                    let eta_s = ((total_bytes - downloaded_bytes) as f64
                                        / bytes_per_sec)
                                        .ceil()
                                        .max(1.0)
                                        as u64;
                                    if lang.is_en() {
                                        format!(
                                            "{} · ETA ~{eta_s}s",
                                            format_rate(bytes_per_sec as u64)
                                        )
                                    } else {
                                        format!(
                                            "{} · 剩余约 {eta_s} 秒",
                                            format_rate(bytes_per_sec as u64)
                                        )
                                    }
                                } else {
                                    lang.tr("正在连接下载服务器…", "Connecting…").to_owned()
                                };
                                (f, bar, sub)
                            }
                            UpdatePhase::Verifying => (
                                0.95,
                                lang.tr("正在校验签名…", "Verifying signature…").to_owned(),
                                lang.tr("校验 Ed25519 与 SHA-256", "Verifying Ed25519 & SHA-256")
                                    .to_owned(),
                            ),
                            UpdatePhase::Installing => (
                                1.0,
                                lang.tr("正在静默安装…", "Installing silently…").to_owned(),
                                lang.tr("完成后自动重启 Ara", "Ara will restart automatically")
                                    .to_owned(),
                            ),
                        };
                        ui.add(
                            egui::ProgressBar::new(frac)
                                .desired_width(w)
                                .desired_height(20.0)
                                .animate(phase != UpdatePhase::Installing)
                                .text(bar_text),
                        );
                        ui.add_space(2.0);
                        ui.vertical_centered(|ui| {
                            ui.weak(sub_text);
                        });
                        ui.add_space(6.0);
                        let bg_label = if close_locked {
                            lang.tr("正在安装…", "Installing…")
                        } else {
                            lang.tr("后台更新", "Hide to background")
                        };
                        if ui
                            .add_enabled(
                                !close_locked,
                                egui::Button::new(bg_label).min_size(vec2(w, 26.0)),
                            )
                            .clicked()
                        {
                            self.update_modal_open = false;
                        }
                    }
                    UpdateUiState::Error { message, .. } => {
                        ui.add_space(2.0);
                        ui.vertical_centered(|ui| {
                            ui.add(
                                egui::Label::new(
                                    RichText::new(message).color(ui.visuals().error_fg_color),
                                )
                                .wrap(),
                            );
                            ui.add_space(2.0);
                            ui.weak(if lang.is_en() {
                                format!("Installed v{cur} is untouched")
                            } else {
                                format!("当前版本 v{cur} 未受影响")
                            });
                        });
                        ui.add_space(6.0);
                        let sel_bg = ui.visuals().selection.bg_fill;
                        let sel_fg = ui.visuals().selection.stroke.color;
                        if ui
                            .add_sized(
                                [w, 26.0],
                                egui::Button::new(
                                    RichText::new(lang.tr("重试更新", "Retry")).color(sel_fg),
                                )
                                .fill(sel_bg),
                            )
                            .clicked()
                        {
                            self.backend.retry_update(ctx, now);
                        }
                        ui.add_space(4.0);
                        if ui
                            .add_sized([w, 26.0], egui::Button::new(lang.tr("关闭", "Close")))
                            .clicked()
                        {
                            self.update_modal_open = false;
                        }
                    }
                    UpdateUiState::Incompatible { version, reason } => {
                        ui.vertical_centered(|ui| {
                            ui.colored_label(
                                ui.visuals().warn_fg_color,
                                if lang.is_en() {
                                    format!("v{version} is incompatible")
                                } else {
                                    format!("v{version} 协议不兼容")
                                },
                            );
                            ui.add_space(2.0);
                            ui.add(egui::Label::new(reason).wrap());
                        });
                        ui.add_space(6.0);
                        if ui
                            .add_sized([w, 26.0], egui::Button::new(lang.tr("关闭", "Close")))
                            .clicked()
                        {
                            self.update_modal_open = false;
                        }
                    }
                    UpdateUiState::Checking => {
                        ui.add_space(4.0);
                        ui.vertical_centered(|ui| {
                            crate::egui_official::spinner(ui);
                            ui.weak(lang.tr("正在检查新版本…", "Checking for updates…"));
                        });
                        ui.add_space(6.0);
                        if ui
                            .add_sized([w, 26.0], egui::Button::new(lang.tr("关闭", "Close")))
                            .clicked()
                        {
                            self.update_modal_open = false;
                        }
                    }
                    UpdateUiState::Idle | UpdateUiState::UpToDate => {}
                }
            });

        if modal.backdrop_response.clicked() || modal.backdrop_response.secondary_clicked() {
            play_windows_alert_beep();
            self.update_modal_flash_until = now + 0.28;
        }
        if now < self.update_modal_flash_until {
            let phase = ((self.update_modal_flash_until - now) * 18.0) as i32;
            if phase % 2 == 0 {
                let flash_color = ctx.style_of(ctx.theme()).visuals.selection.stroke.color;
                ctx.debug_painter().rect_stroke(
                    modal.response.rect.expand(1.5),
                    8.0,
                    Stroke::new(2.0, flash_color),
                    egui::StrokeKind::Outside,
                );
            }
            ctx.request_repaint();
        }
    }
}

#[derive(Clone, Copy)]
enum ChromeIcon {
    Minimize,
    Maximize,
    Restore,
    Close,
}

fn window_chrome_button(ui: &mut Ui, icon: ChromeIcon, tip: &str) -> egui::Response {
    let (rect, resp) = ui.allocate_exact_size(vec2(30.0, 24.0), Sense::click());
    if ui.is_rect_visible(rect) {
        let hovered = resp.hovered();
        if hovered {
            let fill = match icon {
                ChromeIcon::Close => Color32::from_rgb(205, 52, 52),
                _ => ui.visuals().widgets.hovered.bg_fill,
            };
            ui.painter().rect_filled(rect, 3.0, fill);
        }
        let stroke_color = if hovered && matches!(icon, ChromeIcon::Close) {
            Color32::WHITE
        } else {
            ui.visuals().text_color()
        };
        let st = Stroke::new(1.3, stroke_color);
        let c = rect.center();
        let p = ui.painter();
        match icon {
            ChromeIcon::Minimize => {
                p.line_segment([pos2(c.x - 5.0, c.y + 3.0), pos2(c.x + 5.0, c.y + 3.0)], st);
            }
            ChromeIcon::Maximize => {
                p.rect_stroke(
                    Rect::from_center_size(c, vec2(9.0, 9.0)),
                    0.0,
                    st,
                    egui::StrokeKind::Inside,
                );
            }
            ChromeIcon::Restore => {
                p.rect_stroke(
                    Rect::from_center_size(pos2(c.x - 1.5, c.y + 1.5), vec2(7.5, 7.5)),
                    0.0,
                    st,
                    egui::StrokeKind::Inside,
                );
                p.line_segment([pos2(c.x - 1.5, c.y - 4.0), pos2(c.x + 5.0, c.y - 4.0)], st);
                p.line_segment([pos2(c.x + 5.0, c.y - 4.0), pos2(c.x + 5.0, c.y + 2.5)], st);
            }
            ChromeIcon::Close => {
                p.line_segment([pos2(c.x - 4.5, c.y - 4.5), pos2(c.x + 4.5, c.y + 4.5)], st);
                p.line_segment([pos2(c.x + 4.5, c.y - 4.5), pos2(c.x - 4.5, c.y + 4.5)], st);
            }
        }
    }
    resp.on_hover_text(tip)
}

pub(super) fn handle_border_resize(ctx: &egui::Context, rect: Rect, margin: f32) {
    let Some(pos) = ctx.input(|i| i.pointer.hover_pos()) else {
        return;
    };
    let left = pos.x < rect.left() + margin;
    let right = pos.x > rect.right() - margin;
    let top = pos.y < rect.top() + margin;
    let bottom = pos.y > rect.bottom() - margin;

    let (dir, cursor) = match (left, right, top, bottom) {
        (true, _, true, _) => (
            Some(ResizeDirection::NorthWest),
            Some(CursorIcon::ResizeNwSe),
        ),
        (_, true, true, _) => (
            Some(ResizeDirection::NorthEast),
            Some(CursorIcon::ResizeNeSw),
        ),
        (true, _, _, true) => (
            Some(ResizeDirection::SouthWest),
            Some(CursorIcon::ResizeNeSw),
        ),
        (_, true, _, true) => (
            Some(ResizeDirection::SouthEast),
            Some(CursorIcon::ResizeNwSe),
        ),
        (true, _, _, _) => (
            Some(ResizeDirection::West),
            Some(CursorIcon::ResizeHorizontal),
        ),
        (_, true, _, _) => (
            Some(ResizeDirection::East),
            Some(CursorIcon::ResizeHorizontal),
        ),
        (_, _, true, _) => (
            Some(ResizeDirection::North),
            Some(CursorIcon::ResizeVertical),
        ),
        (_, _, _, true) => (
            Some(ResizeDirection::South),
            Some(CursorIcon::ResizeVertical),
        ),
        _ => (None, None),
    };

    if let Some(c) = cursor {
        ctx.set_cursor_icon(c);
    }
    if let Some(d) = dir
        && ctx.input(|i| i.pointer.primary_pressed())
    {
        ctx.send_viewport_cmd(ViewportCommand::BeginResize(d));
    }
}

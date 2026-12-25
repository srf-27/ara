//! Ara Production Native egui Workbench (`workbench.rs`):
//! - Stage 1 (Launcher, `460×340`, centered): Recent servers, validated identity, launch real daemon or demo.
//! - Stage 2 (Lobby, `480×430`, centered): Favorite rooms, 6-digit room code, create room.
//! - Stage 3 (Full Workbench, `1180×740`, `min 860×560`, centered):
//!   - Row 1: Minimal icon-free native titlebar with drag, maximize, right-click MiniBar, modal Close.
//!   - Row 2: Anchor bar (Theme | 本机服务 | 日志 / 配置 | Room pill & toast).
//!   - Left Panel (`本机服务`, 228px): Identity, Virtual IP, TUN privilege status, NAT/Path status,
//!     metrics, action buttons (`🩺 网络诊断`, `🔧 修复网络`, `🛡 以管理员权限重启`), bottom `重置界面内存`.
//!   - Right Panel (196px): Vector wordmark + `关于 Ara`, floating window toggles, `关闭所有窗口` + `整理窗口`.
//!   - Central Panel: `📋 日志` (single-row toolbar + wrap toggle) & `⚙ 配置` (Identity, Policy, File Receive, General).
//!   - Floating Windows: Members, Transfers, Quality, Peer Inspector, Policy, Diagnostics, About.

use std::path::PathBuf;

use egui::viewport::{ResizeDirection, ViewportCommand};
use egui::{
    Align, Color32, CursorIcon, Layout, PointerButton, Rect, RichText, Sense, Stroke, Ui, pos2,
    vec2,
};

use crate::ara_logo::{paint_ara_logo, paint_ara_wordmark};
use crate::backend::{AppBackend, AppScene, ControlProbeState, UpdateUiState};
use crate::egui_official::{click_to_copy, spoiler_strikethrough};
use crate::i18n::Language;
use crate::model::{
    CloseBehavior, FileConflictPolicy, LogLevel, PathKind, ReceiveMode, format_rate,
    normalize_room_code, validate_control_url, validate_server_name, validate_username,
};
use crate::shared_views::{
    daemon_status_indicator, frozen_banner_ui, peer_filter_bar_ui, peer_inspector_ui,
    peer_table_ui, quality_monitor_ui, room_code_pill_ui, settings_form_ui, shared_modals_ui,
    transfers_list_ui,
};
#[cfg(windows)]
use crate::tray::{AraTray, TrayAction};
#[cfg(windows)]
use crate::win_platform::restart_as_admin;
use crate::win_platform::{open_external_url, open_folder_in_explorer, play_windows_alert_beep};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WorkspaceAnchor {
    Logs,
    Config,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WindowMode {
    Launcher,
    Lobby,
    Workbench,
    MiniBar,
}

pub struct AraWorkbenchApp {
    pub backend: AppBackend,
    #[cfg(windows)]
    tray: Option<AraTray>,
    pub service_panel_open: bool,
    pub active_anchor: WorkspaceAnchor,
    pub win_members: bool,
    pub win_transfers: bool,
    pub win_quality: bool,
    pub win_settings: bool,
    pub win_inspector: bool,
    pub win_diagnostics: bool,
    pub win_about: bool,
    pub create_room_open: bool,
    pub close_prompt_open: bool,
    close_remember: bool,
    close_modal_flash_until: f64,
    organize_windows_pending: bool,
    mini_mode: bool,
    window_mode: WindowMode,
    initial_centered: bool,
    start_hidden_applied: bool,
    last_maximized: bool,
    allow_close: bool,
}

impl AraWorkbenchApp {
    pub fn new(backend: AppBackend, ctx: &egui::Context) -> Self {
        #[cfg(windows)]
        let tray = AraTray::new(ctx.clone());
        let _ = ctx;
        Self {
            backend,
            #[cfg(windows)]
            tray,
            service_panel_open: true,
            active_anchor: WorkspaceAnchor::Logs,
            win_members: false,
            win_transfers: false,
            win_quality: false,
            win_settings: false,
            win_inspector: false,
            win_diagnostics: false,
            win_about: false,
            create_room_open: false,
            close_prompt_open: false,
            close_remember: false,
            close_modal_flash_until: 0.0,
            organize_windows_pending: false,
            mini_mode: false,
            window_mode: WindowMode::Launcher,
            initial_centered: false,
            start_hidden_applied: false,
            last_maximized: false,
            allow_close: false,
        }
    }

    pub(crate) fn draw_ui(&mut self, ui: &mut Ui) {
        let ctx = ui.ctx().clone();
        let now = ui.input(|i| i.time);
        let screen_rect = ui.max_rect();
        let is_maximized = ui.input(|i| i.viewport().maximized.unwrap_or(false));
        let monitor_size = ui.input(|i| i.viewport().monitor_size);

        if ui.input(|i| i.viewport().close_requested()) && !self.allow_close {
            ctx.send_viewport_cmd(ViewportCommand::CancelClose);
            self.trigger_close_action(&ctx, now);
        }

        // Apply start-hidden-to-tray preference once on startup
        if !self.start_hidden_applied {
            self.start_hidden_applied = true;
            #[cfg(windows)]
            if self.backend.prefs.start_hidden_to_tray {
                ctx.send_viewport_cmd(ViewportCommand::Visible(false));
                self.backend.set_window_hidden(true);
            }
        }

        // Poll backend (live C7 IPC or demo tick)
        self.backend.poll(&ctx, now);

        // Window-wide `.arakey` file drag-and-drop handler
        let dropped = ctx.input(|i| i.raw.dropped_files.clone());
        for file in dropped {
            let path = file.path();
            if !path.as_os_str().is_empty() && path.is_file() {
                self.backend.import_dropped_file(path, now);
                break;
            }
            if let Ok(bytes) = file.bytes() {
                self.backend.import_passkey_bytes(&bytes, now);
                break;
            }
        }
        let hovering_file = ctx.input(|i| !i.raw.hovered_files.is_empty());

        // Trigger one silent background update check after startup.
        if !self.backend.auto_update_checked {
            self.backend.auto_update_checked = true;
            self.backend.check_for_updates(&ctx, now, true);
        }

        // Exit cleanly after a verified self-update spawns the new binary.
        if self.backend.take_relaunch_ready() {
            self.backend.disconnect(now);
            self.allow_close = true;
            ctx.send_viewport_cmd(ViewportCommand::Close);
            return;
        }

        // Drain & sync Windows system tray
        #[cfg(windows)]
        {
            let actions = self
                .tray
                .as_ref()
                .map(AraTray::drain_actions)
                .unwrap_or_default();
            for action in actions {
                self.handle_tray_action(&ctx, action, now);
            }
            if let Some(tray) = &mut self.tray {
                tray.sync_state(&self.backend);
            }
        }

        if self.last_maximized != is_maximized {
            self.last_maximized = is_maximized;
            ctx.request_repaint();
        }

        // Center on first frame when monitor size is available
        if !self.initial_centered
            && let Some(mon) = monitor_size
        {
            let (w, h) = mode_target_size(self.window_mode);
            ctx.send_viewport_cmd(ViewportCommand::OuterPosition(pos2(
                ((mon.x - w) * 0.5).max(0.0),
                ((mon.y - h) * 0.5).max(0.0),
            )));
            self.initial_centered = true;
        }

        let desired_mode = if self.mini_mode {
            WindowMode::MiniBar
        } else {
            match self.backend.scene {
                AppScene::Offline | AppScene::StartingDaemon => WindowMode::Launcher,
                AppScene::Lobby => WindowMode::Lobby,
                AppScene::InRoom | AppScene::Reconnecting | AppScene::Error => {
                    WindowMode::Workbench
                }
            }
        };

        if desired_mode != self.window_mode {
            self.window_mode = desired_mode;
            let (w, h) = mode_target_size(desired_mode);
            let (mw, mh) = mode_min_size(desired_mode);
            if desired_mode != WindowMode::Workbench {
                ctx.send_viewport_cmd(ViewportCommand::Maximized(false));
            }
            ctx.send_viewport_cmd(ViewportCommand::MinInnerSize(vec2(mw, mh)));
            ctx.send_viewport_cmd(ViewportCommand::InnerSize(vec2(w, h)));
            if let Some(mon) = monitor_size {
                let target_pos = if desired_mode == WindowMode::MiniBar {
                    pos2((mon.x - w - 24.0).max(0.0), (mon.y - h - 72.0).max(0.0))
                } else {
                    pos2(((mon.x - w) * 0.5).max(0.0), ((mon.y - h) * 0.5).max(0.0))
                };
                ctx.send_viewport_cmd(ViewportCommand::OuterPosition(target_pos));
            }
        }

        if desired_mode == WindowMode::MiniBar {
            egui::CentralPanel::default().show(ui, |ui| {
                self.mini_bar_ui(ui, now);
            });
            if hovering_file {
                paint_drop_overlay(&ctx, screen_rect, self.backend.language());
            }
            let stroke = ui.visuals().widgets.noninteractive.bg_stroke;
            ctx.debug_painter()
                .rect_stroke(screen_rect, 0.0, stroke, egui::StrokeKind::Inside);
            return;
        }

        let compact = matches!(desired_mode, WindowMode::Launcher | WindowMode::Lobby);

        egui::Panel::top("ara_window_title_bar")
            .exact_size(32.0)
            .show(ui, |ui| {
                self.window_title_bar_ui(ui, is_maximized, compact, now);
            });

        if compact {
            egui::CentralPanel::default().show(ui, |ui| match desired_mode {
                WindowMode::Launcher => self.compact_launcher_ui(ui),
                WindowMode::Lobby => self.compact_lobby_ui(ui),
                _ => {}
            });
            shared_modals_ui(&ctx, &mut self.backend, &mut self.create_room_open);
            if self.close_prompt_open {
                self.close_prompt_modal_ui(&ctx, now);
            }
            if hovering_file {
                paint_drop_overlay(&ctx, screen_rect, self.backend.language());
            }
            if !is_maximized {
                let stroke = ui.visuals().widgets.noninteractive.bg_stroke;
                ctx.debug_painter()
                    .rect_stroke(screen_rect, 0.0, stroke, egui::StrokeKind::Inside);
                handle_border_resize(&ctx, screen_rect, 6.0);
            }
            return;
        }

        egui::Panel::top("ara_anchor_bar")
            .exact_size(34.0)
            .show(ui, |ui| {
                self.anchor_bar_ui(ui);
            });

        if self.service_panel_open {
            egui::Panel::left("ara_service_panel")
                .resizable(false)
                .exact_size(220.0)
                .show(ui, |ui| {
                    self.service_panel_ui(ui, now);
                });
        }

        egui::Panel::right("ara_windows_panel")
            .resizable(false)
            .exact_size(196.0)
            .show(ui, |ui| {
                self.right_windows_panel_ui(ui, now);
            });

        egui::CentralPanel::default().show(ui, |ui| {
            frozen_banner_ui(ui, &mut self.backend);

            match self.active_anchor {
                WorkspaceAnchor::Logs => self.log_console_ui(ui),
                WorkspaceAnchor::Config => self.config_page_ui(ui),
            }
        });

        let lang = self.backend.language();
        let organize = self.organize_windows_pending;
        self.organize_windows_pending = false;
        let in_room = self.backend.room_name.is_some();
        let workspace_rect = Rect::from_min_max(
            pos2(
                screen_rect.left(),
                (screen_rect.top() + 66.0).min(screen_rect.bottom()),
            ),
            screen_rect.max,
        );
        let left_x = if self.service_panel_open { 220.0 } else { 0.0 } + 16.0;
        let top_y = 66.0 + 14.0;
        let right_x = (screen_rect.right() - 196.0 - 16.0).max(left_x + 320.0);
        let bottom_y = (screen_rect.bottom() - 16.0).max(top_y + 240.0);
        let open_count = usize::from(in_room && self.win_members)
            + usize::from(in_room && self.win_transfers)
            + usize::from(in_room && self.win_quality)
            + usize::from(in_room && self.win_inspector)
            + usize::from(in_room && self.win_settings)
            + usize::from(self.win_diagnostics)
            + usize::from(self.win_about);
        let mut slot_idx: usize = 0;
        let mut next_organized_pos = |win_w: f32, win_h: f32| -> Option<egui::Pos2> {
            if !organize {
                return None;
            }
            let pos = if open_count <= 1 {
                let cx = left_x + ((right_x - left_x - win_w) * 0.5).max(0.0);
                let cy = top_y + ((bottom_y - top_y - win_h) * 0.5).max(0.0);
                pos2(cx, cy)
            } else {
                let max_x = (right_x - win_w.min(right_x - left_x)).max(left_x);
                let max_y = (bottom_y - win_h.min(bottom_y - top_y)).max(top_y);
                let x = (left_x + slot_idx as f32 * 36.0).min(max_x);
                let y = (top_y + slot_idx as f32 * 32.0).min(max_y);
                pos2(x, y)
            };
            slot_idx += 1;
            Some(pos)
        };

        if in_room {
            if self.win_members {
                let mut open = self.win_members;
                let mut win = egui::Window::new(lang.tr("📡 房间成员", "📡 Room Peers"))
                    .id(egui::Id::unique("ara_win_members"))
                    .open(&mut open)
                    .constrain_to(workspace_rect)
                    .default_pos([left_x, top_y])
                    .default_size([740.0, 300.0])
                    .min_size([520.0, 200.0])
                    .resizable(true);
                if let Some(pos) = next_organized_pos(740.0, 300.0) {
                    win = win.current_pos(pos);
                }
                win.show(&ctx, |ui| {
                    peer_filter_bar_ui(ui, &mut self.backend);
                    ui.separator();
                    if peer_table_ui(ui, &mut self.backend, "ara_peers_table") {
                        self.win_inspector = true;
                    }
                });
                self.win_members = open;
            }

            if self.win_transfers {
                let mut open = self.win_transfers;
                let mut win = egui::Window::new(lang.tr("📦 文件传输", "📦 File Transfers"))
                    .id(egui::Id::unique("ara_win_transfers"))
                    .open(&mut open)
                    .constrain_to(workspace_rect)
                    .default_pos([left_x + 36.0, top_y + 32.0])
                    .default_size([520.0, 240.0])
                    .min_size([360.0, 160.0])
                    .resizable(true);
                if let Some(pos) = next_organized_pos(520.0, 240.0) {
                    win = win.current_pos(pos);
                }
                win.show(&ctx, |ui| {
                    transfers_list_ui(ui, &mut self.backend);
                });
                self.win_transfers = open;
            }

            if self.win_quality {
                let mut open = self.win_quality;
                let mut win = egui::Window::new(lang.tr("📈 链路质量", "📈 Link Quality"))
                    .id(egui::Id::unique("ara_win_quality"))
                    .open(&mut open)
                    .constrain_to(workspace_rect)
                    .default_pos([left_x + 72.0, top_y + 64.0])
                    .default_size([380.0, 340.0])
                    .min_size([300.0, 240.0])
                    .resizable(true);
                if let Some(pos) = next_organized_pos(380.0, 340.0) {
                    win = win.current_pos(pos);
                }
                win.show(&ctx, |ui| {
                    quality_monitor_ui(ui, &self.backend);
                });
                self.win_quality = open;
            }

            if self.win_inspector {
                let mut open = self.win_inspector;
                let mut win = egui::Window::new(lang.tr("🔍 节点详情", "🔍 Peer Inspector"))
                    .id(egui::Id::unique("ara_win_inspector"))
                    .open(&mut open)
                    .constrain_to(workspace_rect)
                    .default_pos([left_x + 108.0, top_y + 96.0])
                    .default_size([340.0, 270.0])
                    .min_size([280.0, 220.0])
                    .resizable(true);
                if let Some(pos) = next_organized_pos(340.0, 270.0) {
                    win = win.current_pos(pos);
                }
                win.show(&ctx, |ui| {
                    peer_inspector_ui(ui, &mut self.backend);
                });
                self.win_inspector = open;
            }

            if self.win_settings {
                let mut open = self.win_settings;
                let mut win = egui::Window::new(lang.tr("⚙ 传输策略", "⚙ Transport Policy"))
                    .id(egui::Id::unique("ara_win_settings"))
                    .open(&mut open)
                    .constrain_to(workspace_rect)
                    .default_pos([left_x + 144.0, top_y + 128.0])
                    .default_size([480.0, 290.0])
                    .min_size([380.0, 220.0])
                    .resizable(true);
                if let Some(pos) = next_organized_pos(480.0, 290.0) {
                    win = win.current_pos(pos);
                }
                win.show(&ctx, |ui| {
                    egui::ScrollArea::vertical().show(ui, |ui| {
                        settings_form_ui(ui, &mut self.backend);
                    });
                });
                self.win_settings = open;
            }
        }

        if self.win_diagnostics {
            let diag_pos = next_organized_pos(500.0, 340.0);
            self.diagnostics_window_ui(
                &ctx,
                now,
                diag_pos,
                pos2(left_x + 28.0, top_y + 24.0),
                workspace_rect,
            );
        }

        if self.win_about {
            let about_pos = next_organized_pos(560.0, 500.0);
            self.about_window_ui(
                &ctx,
                now,
                about_pos,
                pos2(left_x + 40.0, top_y + 20.0),
                workspace_rect,
            );
        }

        if self.close_prompt_open {
            self.close_prompt_modal_ui(&ctx, now);
        }

        shared_modals_ui(&ctx, &mut self.backend, &mut self.create_room_open);

        if hovering_file {
            paint_drop_overlay(&ctx, screen_rect, lang);
        }

        if !is_maximized {
            let stroke = ui.visuals().widgets.noninteractive.bg_stroke;
            ctx.debug_painter()
                .rect_stroke(screen_rect, 0.0, stroke, egui::StrokeKind::Inside);
            handle_border_resize(&ctx, screen_rect, 6.0);
        }

        #[cfg(feature = "test-harness")]
        if self.backend.demo_mode && self.backend.sim_running {
            ctx.request_repaint_after(std::time::Duration::from_millis(250));
        }
    }

    #[cfg(windows)]
    fn handle_tray_action(&mut self, ctx: &egui::Context, action: TrayAction, now: f64) {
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

    fn trigger_close_action(&mut self, ctx: &egui::Context, now: f64) {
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
                    let _ = (ctx, now);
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

    /// Stage 1: Compact Launcher window.
    fn compact_launcher_ui(&mut self, ui: &mut Ui) {
        let lang = self.backend.language();
        let now = ui.input(|i| i.time);
        ui.vertical_centered(|ui| {
            ui.add_space(6.0);
            paint_ara_wordmark(ui, 132.0);
            ui.add_space(8.0);

            egui::Frame::group(ui.style())
                .inner_margin(egui::Margin::same(14))
                .show(ui, |ui| {
                    ui.set_max_width(400.0);
                    ui.with_layout(Layout::top_down(Align::LEFT), |ui| {
                        if self.backend.scene == AppScene::StartingDaemon {
                            ui.add_space(16.0);
                            ui.vertical_centered(|ui| {
                                ui.spinner();
                                ui.add_space(8.0);
                                ui.strong(
                                    lang.tr("正在连接本机服务…", "Connecting to local service…"),
                                );
                            });
                            ui.add_space(16.0);
                        } else {
                            let user_err = validate_username(&self.backend.local_username).err();
                            let srv_err = validate_server_name(&self.backend.server_name).err();
                            let url_err = validate_control_url(&self.backend.control_url).err();
                            let all_valid =
                                user_err.is_none() && srv_err.is_none() && url_err.is_none();

                            egui::Grid::new("ara_compact_launcher_grid")
                                .num_columns(2)
                                .spacing([12.0, 8.0])
                                .show(ui, |ui| {
                                    ui.label(lang.tr("用户名", "Username"));
                                    ui.horizontal(|ui| {
                                        ui.add(
                                            egui::TextEdit::singleline(
                                                &mut self.backend.local_username,
                                            )
                                            .desired_width(88.0)
                                            .hint_text(lang.tr("限 16 字节", "Max 16 B")),
                                        );
                                        if let Some(err) = user_err {
                                            ui.colored_label(ui.visuals().error_fg_color, err);
                                        }
                                    });
                                    ui.end_row();

                                    ui.label(lang.tr("服务器名称", "Server name"));
                                    ui.horizontal(|ui| {
                                        ui.add(
                                            egui::TextEdit::singleline(
                                                &mut self.backend.server_name,
                                            )
                                            .desired_width(88.0)
                                            .hint_text(lang.tr("限 16 字节", "Max 16 B")),
                                        );
                                        if self.backend.prefs.recent_servers.len() > 1 {
                                            let recent = self.backend.prefs.recent_servers.clone();
                                            egui::ComboBox::from_id_salt("ara_recent_srv_combo")
                                                .selected_text(lang.tr("历史", "Recent"))
                                                .width(56.0)
                                                .show_ui(ui, |ui| {
                                                    for bm in &recent {
                                                        let label =
                                                            format!("{} ({})", bm.name, bm.url);
                                                        if ui
                                                            .selectable_label(
                                                                self.backend.control_url == bm.url,
                                                                label,
                                                            )
                                                            .clicked()
                                                        {
                                                            self.backend.server_name =
                                                                bm.name.clone();
                                                            self.backend.control_url =
                                                                bm.url.clone();
                                                        }
                                                    }
                                                });
                                        }
                                        if let Some(err) = srv_err {
                                            ui.colored_label(ui.visuals().error_fg_color, err);
                                        }
                                    });
                                    ui.end_row();

                                    ui.label(lang.tr("控制面地址", "Control URL"));
                                    ui.vertical(|ui| {
                                        ui.add(
                                            egui::TextEdit::singleline(
                                                &mut self.backend.control_url,
                                            )
                                            .desired_width(220.0)
                                            .char_limit(256)
                                            .hint_text(lang.tr(
                                                "https://ctrl.example.com 或 http://127.0.0.1:8080",
                                                "https://ctrl.example.com or http://127.0.0.1:8080",
                                            ))
                                            .font(egui::TextStyle::Monospace),
                                        );
                                        if let Some(err) = url_err {
                                            ui.colored_label(ui.visuals().error_fg_color, err);
                                        }
                                    });
                                    ui.end_row();
                                });

                            ui.add_space(6.0);
                            self.passkey_quick_connect_ui(ui, now);

                            if let Some(err) = &self.backend.last_error {
                                ui.add_space(6.0);
                                ui.colored_label(ui.visuals().error_fg_color, err);
                            }

                            ui.add_space(12.0);
                            ui.horizontal(|ui| {
                                ui.add_enabled_ui(all_valid, |ui| {
                                    if ui
                                        .add_sized(
                                            [120.0, 26.0],
                                            egui::Button::new(lang.tr("▶ 启动服务", "▶ Start")),
                                        )
                                        .clicked()
                                    {
                                        self.backend.start_daemon(now);
                                    }
                                });
                                #[cfg(feature = "test-harness")]
                                if ui
                                    .small_button(lang.tr("演示", "Demo"))
                                    .on_hover_text(lang.tr(
                                        "无需本机守护进程，体验完整交互界面",
                                        "Explore the UI without a local daemon",
                                    ))
                                    .clicked()
                                {
                                    self.backend.enter_demo_mode(now);
                                }
                                if let UpdateUiState::Available { version, .. } =
                                    self.backend.update_snapshot()
                                    && ui
                                        .small_button(format!(
                                            "{} v{version}",
                                            lang.tr("更新", "Update")
                                        ))
                                        .on_hover_text(lang.tr(
                                            "点击下载校验并自动重启",
                                            "Click to download, verify, and restart",
                                        ))
                                        .clicked()
                                {
                                    self.backend.apply_available_update(ui.ctx(), now);
                                }
                                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                    egui::widgets::global_theme_preference_buttons(ui);
                                    let lang = self.backend.language();
                                    if ui
                                        .small_button(lang.button_label())
                                        .on_hover_text(lang.switch_tooltip())
                                        .clicked()
                                    {
                                        self.backend.toggle_language();
                                    }
                                });
                            });
                        }
                    });
                });
        });
    }

    /// Stage 2: Compact Lobby window.
    fn compact_lobby_ui(&mut self, ui: &mut Ui) {
        let now = ui.input(|i| i.time);
        egui::Frame::NONE
            .inner_margin(egui::Margin::symmetric(14, 8))
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    daemon_status_indicator(ui, &self.backend);
                    ui.weak("·");
                    ui.add(egui::Label::new(RichText::new(&self.backend.server_name).strong()).truncate())
                        .on_hover_text(&self.backend.server_name);
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        let lang = self.backend.language();
                        if ui.small_button(lang.tr("断开", "Disconnect")).clicked() {
                            self.backend.disconnect(now);
                        }
                        if ui
                            .small_button(lang.button_label())
                            .on_hover_text(lang.switch_tooltip())
                            .clicked()
                        {
                            self.backend.toggle_language();
                        }
                    });
                });
                ui.separator();

                ui.strong(self.backend.language().tr("选择房间", "Select room"));
                ui.add_space(4.0);

                let favs = self.backend.prefs.favorite_rooms.clone();
                egui::Frame::group(ui.style())
                    .inner_margin(egui::Margin::same(6))
                    .show(ui, |ui| {
                        egui::ScrollArea::vertical()
                            .id_salt("ara_fav_rooms_scroll")
                            .max_height(112.0)
                            .auto_shrink([false, false])
                            .show(ui, |ui| {
                                if favs.is_empty() {
                                    ui.add_space(28.0);
                                    ui.vertical_centered(|ui| {
                                        ui.weak(self.backend.language().tr(
                                            "暂无收藏房间（加入房间后可点击顶部 ☆ 收藏）",
                                            "No favorite rooms yet (click ☆ after joining)",
                                        ));
                                    });
                                } else {
                                    for fav in &favs {
                                        let is_expired = self
                                            .backend
                                            .expired_favorite_codes
                                            .contains(&fav.code);
                                        ui.horizontal(|ui| {
                                            ui.with_layout(
                                                Layout::right_to_left(Align::Center),
                                                |ui| {
                                                    if ui.small_button("✕").clicked() {
                                                        self.backend
                                                            .expired_favorite_codes
                                                            .remove(&fav.code);
                                                        self.backend
                                                            .prefs
                                                            .remove_favorite_room(&fav.code);
                                                    }
                                                    if is_expired
                                                        && ui
                                                            .small_button(self.backend.language().tr("重建", "Recreate"))
                                                            .on_hover_text(self.backend.language().tr(
                                                                "以同名新建房间并自动更新收藏的房间码",
                                                                "Create a room with the same name and update this favorite",
                                                            ))
                                                            .clicked()
                                                    {
                                                        self.backend.create_room_name =
                                                            fav.name.clone();
                                                        self.backend.replace_favorite_code =
                                                            Some(fav.code.clone());
                                                        self.create_room_open = true;
                                                    }
                                                    let label = if is_expired {
                                                        format!(
                                                            "★ {}  [{}] ({})",
                                                            fav.name,
                                                            fav.code,
                                                            self.backend.language().tr("已失效", "Expired")
                                                        )
                                                    } else {
                                                        format!("★ {}  [{}]", fav.name, fav.code)
                                                    };
                                                    ui.with_layout(
                                                        Layout::left_to_right(Align::Center),
                                                        |ui| {
                                                            let resp = ui
                                                                .add(
                                                                    egui::Button::selectable(
                                                                        self.backend.join_code_input == fav.code,
                                                                        label.clone(),
                                                                    )
                                                                    .truncate(),
                                                                )
                                                                .on_hover_text(&fav.name);
                                                            if resp.clicked() {
                                                                self.backend.join_code_input = fav.code.clone();
                                                            }
                                                            if resp.double_clicked() {
                                                                self.backend.join_code_input = fav.code.clone();
                                                                self.backend.join_room_code(&fav.code, now);
                                                            }
                                                        },
                                                    );
                                                },
                                            );
                                        });
                                    }
                                }
                            });
                    });

                ui.add_space(6.0);

                if let Some(err) = self.backend.join_error.clone() {
                    ui.add_space(2.0);
                    ui.colored_label(ui.visuals().error_fg_color, &err);
                    let sel_code = self.backend.join_code_input.trim().to_owned();
                    if self.backend.expired_favorite_codes.contains(&sel_code) {
                        let lang = self.backend.language();
                        ui.horizontal(|ui| {
                            if ui
                                .small_button(lang.tr("以同名重建房间", "Recreate with same name"))
                                .clicked()
                                && let Some(fav) = self
                                    .backend
                                    .prefs
                                    .favorite_rooms
                                    .iter()
                                    .find(|r| r.code == sel_code)
                                    .cloned()
                            {
                                self.backend.create_room_name = fav.name;
                                self.backend.replace_favorite_code = Some(sel_code.clone());
                                self.create_room_open = true;
                            }
                            if ui
                                .small_button(lang.tr("移除该收藏", "Remove favorite"))
                                .clicked()
                            {
                                self.backend.expired_favorite_codes.remove(&sel_code);
                                self.backend.prefs.remove_favorite_room(&sel_code);
                                self.backend.join_error = None;
                            }
                        });
                    }
                }

                ui.add_space(8.0);
                let lang = self.backend.language();
                ui.horizontal(|ui| {
                    let can_join = self.backend.join_code_input.trim().len() == 6;
                    ui.add_enabled_ui(can_join, |ui| {
                        if ui
                            .add_sized(
                                [116.0, 26.0],
                                egui::Button::new(lang.tr("▶ 加入房间", "▶ Join room")),
                            )
                            .clicked()
                        {
                            let code = self.backend.join_code_input.clone();
                            self.backend.join_room_code(&code, now);
                        }
                    });
                    if ui.button(lang.tr("＋ 创建房间…", "＋ Create room…")).clicked() {
                        self.create_room_open = true;
                    }
                    #[cfg(feature = "test-harness")]
                    if self.backend.demo_mode
                        && self.backend.dev_mode
                        && ui.small_button(lang.tr("示例房间", "Sample room")).clicked()
                    {
                        self.backend.enter_demo_room(now);
                    }
                });

                ui.add_space(8.0);
                ui.separator();
                ui.horizontal(|ui| {
                    ui.label(lang.tr("房间码直连", "Room code"));
                    let resp = ui.add(
                        egui::TextEdit::singleline(&mut self.backend.join_code_input)
                            .desired_width(88.0)
                            .char_limit(6)
                            .hint_text(lang.tr("6 位数字", "6 digits"))
                            .font(egui::TextStyle::Monospace),
                    );
                    if resp.changed() {
                        self.backend.join_code_input =
                            normalize_room_code(&self.backend.join_code_input);
                    }
                    let enter = resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                    if ui.button(lang.tr("加入", "Join")).clicked() || enter {
                        let code = self.backend.join_code_input.clone();
                        self.backend.join_room_code(&code, now);
                    }
                });
            });
    }

    fn passkey_quick_connect_ui(&mut self, ui: &mut Ui, now: f64) {
        let lang = self.backend.language();
        ui.horizontal(|ui| {
            let resp = ui.add(
                egui::TextEdit::singleline(&mut self.backend.passkey_input)
                    .desired_width(184.0)
                    .password(true)
                    .hint_text(lang.tr(
                        "🔑 粘贴通行密钥或拖入 .arakey",
                        "🔑 Paste passkey or drop .arakey",
                    ))
                    .font(egui::TextStyle::Monospace),
            );
            if resp.changed() {
                self.backend.preview_passkey_input();
            }
            if ui
                .small_button(lang.tr("导入 .arakey…", "Import .arakey…"))
                .on_hover_text(lang.tr(
                    "选择 .arakey 通行密钥文件并自动连接",
                    "Pick an .arakey passkey file to connect",
                ))
                .clicked()
                && let Some(path) = rfd::FileDialog::new()
                    .set_title(lang.tr("选择 .arakey 通行密钥文件", "Select .arakey passkey file"))
                    .add_filter("Ara Passkey", &["arakey", "json", "txt"])
                    .pick_file()
            {
                self.backend.import_dropped_file(&path, now);
            }
            let can_connect = !self.backend.passkey_input.trim().is_empty();
            ui.add_enabled_ui(can_connect, |ui| {
                if ui.small_button(lang.tr("密钥连接", "Connect")).clicked() {
                    self.backend.connect_with_passkey(now);
                }
            });
        });
        if let Some(err) = &self.backend.passkey_error {
            ui.colored_label(ui.visuals().error_fg_color, err);
        } else if let Some(tok) = &self.backend.passkey_preview {
            let uses_lbl = match tok.max_uses {
                Some(1) => lang.tr("单次", "1 use").to_owned(),
                Some(m) => {
                    if lang.is_en() {
                        format!("{m} uses")
                    } else {
                        format!("限 {m} 次")
                    }
                }
                None => lang.tr("不限次", "Unlimited").to_owned(),
            };
            let exp_lbl = if tok.expires_at_unix_secs.is_some() {
                lang.tr("限时", "Expiring")
            } else {
                lang.tr("永久", "Never expires")
            };
            ui.weak(format!(
                "{}: {} · {exp_lbl} · {uses_lbl}",
                lang.tr("已识别：设备接入", "Detected: enrollment"),
                tok.control_url
            ));
        }
    }

    fn mini_bar_ui(&mut self, ui: &mut Ui, now: f64) {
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
                ui.monospace(format!("{} ms", self.backend.game_p99_ms));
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
            ui.weak(format!(
                "{}: {room} · P99 {} ms · TX {}",
                lang.tr("房间", "Room"),
                self.backend.game_p99_ms,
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

    fn window_title_bar_ui(&mut self, ui: &mut Ui, is_maximized: bool, compact: bool, now: f64) {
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

    fn close_prompt_modal_ui(&mut self, ctx: &egui::Context, now: f64) {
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

    fn anchor_bar_ui(&mut self, ui: &mut Ui) {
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
                if let UpdateUiState::Available { version, .. } = self.backend.update_snapshot() {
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
                        self.backend.apply_available_update(ui.ctx(), now);
                    }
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
    fn service_panel_ui(&mut self, ui: &mut Ui, now: f64) {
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
                        if let Some(ip) = self.backend.local_virtual_ip().map(str::to_owned) {
                            if click_to_copy(
                                ui,
                                "svc_local_vip",
                                &ip,
                                &ip,
                                lang.tr("点击复制本机虚拟地址", "Click to copy virtual IP"),
                                lang.tr("已复制", "Copied"),
                            ) {
                                self.backend.notify(
                                    lang.tr("已复制本机虚拟地址", "Copied virtual IP"),
                                    now,
                                );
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

                        if let Some(ns) = self.backend.net_status.clone() {
                            ui.weak(lang.tr("隧道模式", "Tunnel"));
                            ui.add(egui::Label::new(&ns.tun_status).truncate())
                                .on_hover_text(&ns.tun_status);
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
                                    self.backend.notify(
                                        lang.tr("已复制公网地址", "Copied public endpoint"),
                                        now,
                                    );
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
                                    self.backend.notify(
                                        lang.tr("已复制中继地址", "Copied relay endpoint"),
                                        now,
                                    );
                                }
                                ui.end_row();
                            }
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

                        ui.weak("P99");
                        ui.monospace(format!("{} ms", self.backend.game_p99_ms));
                        ui.end_row();

                        ui.weak("TX");
                        ui.monospace(format_rate(self.backend.tx_bytes_per_sec));
                        ui.end_row();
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
                        match restart_as_admin() {
                            Ok(()) => {
                                self.backend.disconnect(now);
                                self.allow_close = true;
                                ctx.send_viewport_cmd(ViewportCommand::Close);
                            }
                            Err(e) => {
                                self.backend.notify(e, now);
                            }
                        }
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

    fn right_windows_panel_ui(&mut self, ui: &mut Ui, now: f64) {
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

    fn log_console_ui(&mut self, ui: &mut Ui) {
        let now = ui.input(|i| i.time);
        let dark = ui.visuals().dark_mode;

        let lang = self.backend.language();
        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().item_spacing.x = 6.0;
            ui.strong(lang.tr("运行日志", "Logs"));
            ui.separator();

            let level_label = self
                .backend
                .log_filter_level
                .map_or(lang.tr("全部", "All"), LogLevel::tag);
            egui::ComboBox::from_id_salt("ara_log_level_filter")
                .selected_text(level_label)
                .width(66.0)
                .show_ui(ui, |ui| {
                    ui.selectable_value(
                        &mut self.backend.log_filter_level,
                        None,
                        lang.tr("全部", "All"),
                    );
                    ui.selectable_value(
                        &mut self.backend.log_filter_level,
                        Some(LogLevel::Info),
                        "INFO",
                    );
                    ui.selectable_value(
                        &mut self.backend.log_filter_level,
                        Some(LogLevel::Warn),
                        "WARN",
                    );
                    ui.selectable_value(
                        &mut self.backend.log_filter_level,
                        Some(LogLevel::Error),
                        "ERROR",
                    );
                });

            let search_w = (ui.available_width() - 210.0).clamp(64.0, 148.0);
            ui.add(
                egui::TextEdit::singleline(&mut self.backend.log_search)
                    .desired_width(search_w)
                    .char_limit(64)
                    .hint_text(lang.tr("筛选日志", "Filter logs")),
            );
            if !self.backend.log_search.is_empty() && ui.small_button("✕").clicked() {
                self.backend.log_search.clear();
            }

            ui.checkbox(
                &mut self.backend.log_auto_scroll,
                lang.tr("自动滚动", "Auto-scroll"),
            );
            ui.checkbox(&mut self.backend.log_wrap, lang.tr("自动换行", "Wrap"));
            if ui.small_button(lang.tr("清空", "Clear")).clicked() {
                self.backend.logs.clear();
            }
        });

        ui.separator();

        let footer_h = 54.0;
        let scroll_h = (ui.available_height() - footer_h).max(80.0);
        let q = self.backend.log_search.trim().to_lowercase();
        let mut shown_count = 0usize;

        egui::Frame::NONE
            .fill(ui.visuals().extreme_bg_color)
            .stroke(ui.visuals().widgets.noninteractive.bg_stroke)
            .inner_margin(egui::Margin::same(6))
            .show(ui, |ui| {
                let scroll = if self.backend.log_wrap {
                    egui::ScrollArea::vertical()
                } else {
                    egui::ScrollArea::both()
                };
                scroll
                    .id_salt("ara_central_log_scroll")
                    .max_height(scroll_h)
                    .auto_shrink([false, false])
                    .stick_to_bottom(self.backend.log_auto_scroll)
                    .show(ui, |ui| {
                        for entry in &self.backend.logs {
                            if let Some(lvl) = self.backend.log_filter_level
                                && entry.level != lvl
                            {
                                continue;
                            }
                            if !q.is_empty()
                                && !entry.message.to_lowercase().contains(&q)
                                && !entry.target.to_lowercase().contains(&q)
                            {
                                continue;
                            }
                            shown_count += 1;
                            let render_row = |ui: &mut Ui| {
                                ui.spacing_mut().item_spacing.x = 6.0;
                                ui.label(
                                    RichText::new(format!("[{}]", entry.time_label))
                                        .monospace()
                                        .weak(),
                                );
                                ui.label(
                                    RichText::new(entry.level.tag())
                                        .monospace()
                                        .color(entry.level.color(dark)),
                                );
                                ui.label(
                                    RichText::new(format!("{:<12}", entry.target))
                                        .monospace()
                                        .weak(),
                                );
                                ui.label(RichText::new(&entry.message).monospace());
                            };
                            if self.backend.log_wrap {
                                ui.horizontal_wrapped(render_row);
                            } else {
                                ui.horizontal(render_row);
                            }
                        }
                    });
            });

        ui.add_space(6.0);
        ui.horizontal(|ui| {
            ui.weak(if lang.is_en() {
                format!(
                    "In-memory logs: {shown_count} / {}",
                    self.backend.logs.len()
                )
            } else {
                format!("内存日志：{shown_count} / {} 条", self.backend.logs.len())
            });
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if ui
                    .button(lang.tr("💾 导出日志…", "💾 Export logs…"))
                    .clicked()
                    && let Some(path) = rfd::FileDialog::new()
                        .set_title(lang.tr("导出 Ara 运行日志", "Export Ara runtime logs"))
                        .set_file_name("ara-runtime.log")
                        .add_filter(lang.tr("日志文件", "Log files"), &["log", "txt"])
                        .save_file()
                {
                    let text = self.backend.export_logs_text();
                    match std::fs::write(&path, text) {
                        Ok(()) => self
                            .backend
                            .notify(lang.tr("已导出日志", "Exported logs"), now),
                        Err(e) => self.backend.notify(
                            if lang.is_en() {
                                format!("Export failed: {e}")
                            } else {
                                format!("导出失败：{e}")
                            },
                            now,
                        ),
                    }
                }
                if ui.button(lang.tr("复制日志", "Copy logs")).clicked() {
                    ui.ctx().copy_text(self.backend.export_logs_text());
                    self.backend
                        .notify(lang.tr("已复制日志", "Copied logs"), now);
                }
            });
        });
        ui.add_space(6.0);
    }

    fn config_page_ui(&mut self, ui: &mut Ui) {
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
                            let user_err = validate_username(&self.backend.local_username).err();
                            let srv_err = validate_server_name(&self.backend.server_name).err();
                            let url_err = validate_control_url(&self.backend.control_url).err();

                            // Card 1: 本机与服务器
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
                                                    egui::TextEdit::singleline(
                                                        &mut self.backend.local_username,
                                                    )
                                                    .desired_width(116.0)
                                                    .hint_text(lang.tr("限 16 字节", "Max 16 B")),
                                                );
                                                if resp.lost_focus() {
                                                    self.backend.commit_username_or_revert();
                                                }
                                                if let Some(err) = user_err {
                                                    ui.colored_label(
                                                        ui.visuals().error_fg_color,
                                                        err,
                                                    );
                                                }
                                            });
                                            ui.end_row();

                                            ui.label(self.backend.language().tr("本机编号", "Local ID"));
                                            let hex = &self.backend.local_peer_hex;
                                            if hex.is_empty() {
                                                ui.weak(self.backend.language().tr(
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
                                                let lang = self.backend.language();
                                                if click_to_copy(
                                                    ui,
                                                    "cfg_local_id",
                                                    &id_text,
                                                    hex,
                                                    &format!(
                                                        "{}\n{hex}",
                                                        lang.tr("点击复制完整公钥 / 节点 ID", "Click to copy full public key / peer ID")
                                                    ),
                                                    lang.tr("已复制", "Copied"),
                                                ) {
                                                    self.backend.notify(
                                                        lang.tr("已复制节点 ID", "Copied peer ID"),
                                                        now,
                                                    );
                                                }
                                            }
                                            ui.end_row();

                                            ui.label(self.backend.language().tr("虚拟地址", "Virtual IP"));
                                            if let Some(ip) =
                                                self.backend.local_virtual_ip().map(str::to_owned)
                                            {
                                                let lang = self.backend.language();
                                                if click_to_copy(
                                                    ui,
                                                    "cfg_local_vip",
                                                    &ip,
                                                    &ip,
                                                    lang.tr("点击复制本机虚拟地址", "Click to copy virtual IP"),
                                                    lang.tr("已复制", "Copied"),
                                                ) {
                                                    self.backend.notify(
                                                        lang.tr("已复制本机虚拟地址", "Copied virtual IP"),
                                                        now,
                                                    );
                                                }
                                            } else {
                                                ui.weak(self.backend.language().tr(
                                                    "未分配（加入房间后自动分配）",
                                                    "Unassigned (allocated in room)",
                                                ));
                                            }
                                            ui.end_row();

                                            ui.label(lang.tr("服务器名称", "Server name"));
                                            ui.vertical(|ui| {
                                                ui.spacing_mut().item_spacing.y = 4.0;
                                                let resp = ui.add(
                                                    egui::TextEdit::singleline(
                                                        &mut self.backend.server_name,
                                                    )
                                                    .desired_width(116.0)
                                                    .hint_text(lang.tr("限 16 字节", "Max 16 B")),
                                                );
                                                if resp.lost_focus() {
                                                    self.backend.commit_server_name_or_revert();
                                                }
                                                if let Some(err) = srv_err {
                                                    ui.colored_label(
                                                        ui.visuals().error_fg_color,
                                                        err,
                                                    );
                                                }
                                            });
                                            ui.end_row();

                                            ui.label(lang.tr("控制面地址", "Control URL"));
                                            ui.vertical(|ui| {
                                                ui.spacing_mut().item_spacing.y = 4.0;
                                                let resp = ui.add(
                                                    egui::TextEdit::singleline(
                                                        &mut self.backend.control_url,
                                                    )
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
                                                    ui.colored_label(
                                                        ui.visuals().error_fg_color,
                                                        err,
                                                    );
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
                                                if let Some(err) =
                                                    &self.backend.authority_peer_id_error
                                                {
                                                    ui.colored_label(
                                                        ui.visuals().error_fg_color,
                                                        err,
                                                    );
                                                }
                                                if self.backend.daemon_config_dirty {
                                                    ui.colored_label(
                                                        ui.visuals().warn_fg_color,
                                                        lang.tr(
                                                            "修改将在重新启动本机服务后生效",
                                                            "Restart local service to apply",
                                                        ),
                                                    );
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
                                                    "无管理员权限或缺失 WinTun 时自动回退到用户态模式",
                                                    "Falls back to userspace mode without admin or WinTun",
                                                ));
                                            });
                                            ui.end_row();
                                        });
                                });

                            ui.add_space(12.0);

                            // Card 2: 传输策略
                            egui::Frame::group(ui.style())
                                .inner_margin(egui::Margin::same(14))
                                .show(ui, |ui| {
                                    ui.set_width(card_inner_w);
                                    ui.strong(lang.tr("传输策略", "Transport Policy"));
                                    ui.separator();
                                    settings_form_ui(ui, &mut self.backend);
                                });

                            ui.add_space(12.0);

                            // Card 3: 文件接收设置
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
                                                                &mut self
                                                                    .backend
                                                                    .prefs
                                                                    .default_save_dir,
                                                            )
                                                            .desired_width(220.0)
                                                            .interactive(false),
                                                        );
                                                        pick_clicked = ui
                                                            .small_button(lang.tr(
                                                                "选择目录…",
                                                                "Browse…",
                                                            ))
                                                            .clicked();
                                                        open_clicked = ui
                                                            .small_button(lang.tr("打开", "Open"))
                                                            .clicked();
                                                    });
                                                } else {
                                                    ui.add(
                                                        egui::TextEdit::singleline(
                                                            &mut self
                                                                .backend
                                                                .prefs
                                                                .default_save_dir,
                                                        )
                                                        .desired_width(220.0)
                                                        .interactive(false),
                                                    );
                                                    ui.horizontal(|ui| {
                                                        pick_clicked = ui
                                                            .small_button(lang.tr(
                                                                "选择目录…",
                                                                "Browse…",
                                                            ))
                                                            .clicked();
                                                        open_clicked = ui
                                                            .small_button(lang.tr("打开", "Open"))
                                                            .clicked();
                                                    });
                                                    ui.add_space(2.0);
                                                }
                                                if pick_clicked
                                                    && let Some(dir) = rfd::FileDialog::new()
                                                        .set_title(lang.tr(
                                                            "选择默认接收目录",
                                                            "Select default receive folder",
                                                        ))
                                                        .pick_folder()
                                                {
                                                    self.backend.set_default_save_dir(
                                                        dir.to_string_lossy().into_owned(),
                                                    );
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
                                                    for m in [
                                                        ReceiveMode::Prompt,
                                                        ReceiveMode::AutoAccept,
                                                    ] {
                                                        if ui
                                                            .selectable_value(
                                                                &mut recv_mode,
                                                                m,
                                                                m.label_i18n(lang),
                                                            )
                                                            .changed()
                                                        {
                                                            self.backend.set_receive_mode(m);
                                                        }
                                                    }
                                                });
                                            ui.end_row();

                                            ui.label(lang.tr("同名文件处理", "Name conflict"));
                                            let mut conflict =
                                                self.backend.prefs.file_conflict_policy;
                                            egui::ComboBox::from_id_salt("ara_conflict_combo")
                                                .selected_text(conflict.label_i18n(lang))
                                                .width(200.0)
                                                .show_ui(ui, |ui| {
                                                    for c in [
                                                        FileConflictPolicy::AutoRename,
                                                        FileConflictPolicy::Overwrite,
                                                    ] {
                                                        if ui
                                                            .selectable_value(
                                                                &mut conflict,
                                                                c,
                                                                c.label_i18n(lang),
                                                            )
                                                            .changed()
                                                        {
                                                            self.backend.set_conflict_policy(c);
                                                        }
                                                    }
                                                });
                                            ui.end_row();
                                        });
                                });

                            ui.add_space(12.0);

                            // Card 4: 常规与安全 (NO auto-start on boot)
                            egui::Frame::group(ui.style())
                                .inner_margin(egui::Margin::same(14))
                                .show(ui, |ui| {
                                    ui.set_width(card_inner_w);
                                    ui.strong(lang.tr("常规与安全", "General & Security"));
                                    ui.separator();
                                    egui::Grid::new("ara_cfg_diag_grid")
                                        .num_columns(2)
                                        .spacing([16.0, 10.0])
                                        .show(ui, |ui| {
                                            ui.label(lang.tr("关闭主窗口时", "On close"));
                                            let mut cb = self.backend.prefs.close_behavior;
                                            egui::ComboBox::from_id_salt(
                                                "ara_close_behavior_combo",
                                            )
                                            .selected_text(cb.label_i18n(lang))
                                            .width(156.0)
                                            .show_ui(
                                                ui,
                                                |ui| {
                                                    let choices: &[CloseBehavior] = if cfg!(windows)
                                                    {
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
                                                            .selectable_value(
                                                                &mut cb,
                                                                b,
                                                                b.label_i18n(lang),
                                                            )
                                                            .changed()
                                                        {
                                                            self.backend.set_close_behavior(b);
                                                        }
                                                    }
                                                },
                                            );
                                            ui.end_row();

                                            ui.label(lang.tr("启动与重连", "Startup"));
                                            ui.vertical(|ui| {
                                                #[cfg(windows)]
                                                if ui
                                                    .checkbox(
                                                        &mut self
                                                            .backend
                                                            .prefs
                                                            .start_hidden_to_tray,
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
                                                        &mut self
                                                            .backend
                                                            .prefs
                                                            .auto_reconnect_last_room,
                                                        lang.tr(
                                                            "连接服务后自动重连上次房间",
                                                            "Auto-rejoin last room on connect",
                                                        ),
                                                    )
                                                    .changed()
                                                {
                                                    self.backend.prefs.save();
                                                }
                                            });
                                            ui.end_row();

                                            ui.label(lang.tr("内存日志上限", "Log buffer cap"));
                                            ui.horizontal_wrapped(|ui| {
                                                if ui
                                                    .add(
                                                        egui::DragValue::new(
                                                            &mut self.backend.prefs.log_max_entries,
                                                        )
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

                            ui.add_space(12.0);
                        });
                    });
            });
    }

    fn diagnostics_window_ui(
        &mut self,
        ctx: &egui::Context,
        now: f64,
        organize_pos: Option<egui::Pos2>,
        default_pos: egui::Pos2,
        workspace_rect: Rect,
    ) {
        let lang = self.backend.language();
        let mut open = self.win_diagnostics;
        let mut win = egui::Window::new(lang.tr("🩺 网络诊断", "🩺 Diagnostics"))
            .id(egui::Id::unique("ara_win_diagnostics"))
            .open(&mut open)
            .constrain_to(workspace_rect)
            .collapsible(false)
            .resizable(true)
            .default_pos(default_pos)
            .default_size([500.0, 340.0])
            .min_size([400.0, 260.0]);
        if let Some(pos) = organize_pos {
            win = win.current_pos(pos);
        }

        win.show(ctx, |ui| {
            egui::ScrollArea::vertical()
                .id_salt("ara_diag_scroll")
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    let dark = ui.visuals().dark_mode;
                    let ok_color = PathKind::Direct.color(dark);
                    let warn_color = ui.visuals().warn_fg_color;
                    let err_color = ui.visuals().error_fg_color;

                    egui::Grid::new("ara_diag_table")
                        .num_columns(2)
                        .spacing([14.0, 10.0])
                        .striped(true)
                        .show(ui, |ui| {
                            ui.strong(lang.tr("本机守护进程", "Local daemon"));
                            #[cfg(feature = "test-harness")]
                            let is_demo = self.backend.demo_mode;
                            #[cfg(not(feature = "test-harness"))]
                            let is_demo = false;
                            if is_demo {
                                ui.colored_label(
                                    warn_color,
                                    lang.tr(
                                        "本地演示模式（未连接真实守护进程）",
                                        "Local demo mode (no real daemon)",
                                    ),
                                );
                            } else if let Some(pid) = self.backend.daemon_pid {
                                let rev = self
                                    .backend
                                    .policy_revision
                                    .map_or_else(|| "—".to_owned(), |r| format!("rev {r}"));
                                ui.colored_label(
                                    ok_color,
                                    if lang.is_en() {
                                        format!("Connected (PID {pid} · policy {rev})")
                                    } else {
                                        format!("已连接（PID {pid} · 策略版本 {rev}）")
                                    },
                                );
                            } else {
                                ui.colored_label(err_color, lang.tr("未启动", "Not running"));
                            }
                            ui.end_row();

                            ui.strong(lang.tr("控制面连通性", "Control plane"));
                            match self.backend.diagnostics.probe_state() {
                                ControlProbeState::Idle => {
                                    ui.weak(lang.tr("尚未检测", "Not checked"));
                                }
                                ControlProbeState::Checking => {
                                    ui.horizontal(|ui| {
                                        ui.spinner();
                                        ui.weak(lang.tr(
                                            "正在探测 TCP 连通性…",
                                            "Probing TCP reachability…",
                                        ));
                                    });
                                }
                                ControlProbeState::Reachable { rtt_ms, addr } => {
                                    ui.colored_label(
                                        ok_color,
                                        format!(
                                            "{} · {addr} ({rtt_ms} ms)",
                                            lang.tr("可达", "Reachable")
                                        ),
                                    );
                                }
                                ControlProbeState::Unreachable(err) => {
                                    ui.colored_label(
                                        err_color,
                                        format!("{}: {err}", lang.tr("不可达", "Unreachable")),
                                    );
                                }
                            }
                            ui.end_row();

                            ui.strong(lang.tr("虚拟网卡 (TUN)", "Virtual NIC (TUN)"));
                            if self.backend.diagnostics.tun_elevated {
                                ui.colored_label(
                                    ok_color,
                                    lang.tr("就绪（已具备管理员权限）", "Ready (elevated)"),
                                );
                            } else {
                                ui.horizontal_wrapped(|ui| {
                                    ui.colored_label(
                                        warn_color,
                                        lang.tr("缺少管理员权限", "Needs admin"),
                                    );
                                    #[cfg(windows)]
                                    if ui
                                        .small_button(
                                            lang.tr("以管理员权限重启", "Restart as admin"),
                                        )
                                        .clicked()
                                    {
                                        match restart_as_admin() {
                                            Ok(()) => {
                                                self.backend.disconnect(now);
                                                self.allow_close = true;
                                                ctx.send_viewport_cmd(ViewportCommand::Close);
                                            }
                                            Err(e) => self.backend.notify(e, now),
                                        }
                                    }
                                });
                            }
                            ui.end_row();

                            ui.strong(lang.tr("NAT / 路径评估", "NAT / Path"));
                            let (nat_text, nat_good) = self.backend.nat_path_summary();
                            if nat_good {
                                ui.colored_label(ok_color, nat_text);
                            } else {
                                ui.colored_label(warn_color, nat_text);
                            }
                            ui.end_row();

                            ui.strong(lang.tr("最近检测时间", "Last checked"));
                            ui.monospace(&self.backend.diagnostics.last_checked_label);
                            ui.end_row();
                        });

                    if let Some(diag) = &self.backend.diagnostics.last_daemon_diag {
                        ui.add_space(8.0);
                        ui.weak(format!(
                            "{}: {diag}",
                            lang.tr("守护进程诊断", "Daemon diagnostics")
                        ));
                    }

                    ui.add_space(10.0);
                    ui.separator();
                    ui.horizontal_wrapped(|ui| {
                        if ui.button(lang.tr("🔄 重新检测", "🔄 Re-check")).clicked() {
                            self.backend.run_diagnostics_check(ctx, now);
                        }
                        if ui.button(lang.tr("📦 导出诊断包", "📦 Export")).clicked() {
                            self.backend.export_diagnostics(now);
                        }
                        if ui
                            .button(lang.tr("📋 复制诊断报告", "📋 Copy report"))
                            .clicked()
                        {
                            ctx.copy_text(self.backend.format_diagnostics_report());
                            self.backend
                                .notify(lang.tr("已复制诊断报告", "Copied report"), now);
                        }
                    });
                });
        });
        self.win_diagnostics = open;
    }

    fn about_window_ui(
        &mut self,
        ctx: &egui::Context,
        now: f64,
        organize_pos: Option<egui::Pos2>,
        default_pos: egui::Pos2,
        workspace_rect: Rect,
    ) {
        let lang = self.backend.language();
        let mut open = self.win_about;
        let mut win = egui::Window::new(lang.tr("关于 Ara", "About Ara"))
            .id(egui::Id::unique("ara_win_about"))
            .open(&mut open)
            .constrain_to(workspace_rect)
            .collapsible(false)
            .resizable(true)
            .default_pos(default_pos)
            .default_size([560.0, 500.0])
            .min_size([460.0, 360.0]);
        if let Some(pos) = organize_pos {
            win = win.current_pos(pos);
        }

        win.show(ctx, |ui| {
            egui::ScrollArea::vertical()
                .id_salt("ara_about_scroll")
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    ui.horizontal(|ui| {
                        paint_ara_logo(ui, 42.0);
                        ui.add_space(8.0);
                        ui.vertical(|ui| {
                            ui.heading("Ara");
                            ui.weak(lang.tr(
                                "面向弱网环境的纯 Rust 覆盖网络与点对点多流文件传输套件",
                                "Pure-Rust overlay networking & multi-stream P2P file transfer for weak links",
                            ));
                        });
                    });
                    ui.add_space(6.0);

                    egui::Grid::new("ara_about_meta")
                        .num_columns(2)
                        .spacing([14.0, 5.0])
                        .show(ui, |ui| {
                            ui.weak(lang.tr("版本", "Version"));
                            ui.horizontal_wrapped(|ui| {
                                ui.monospace(format!("v{}", env!("CARGO_PKG_VERSION")));
                                let update_state = self.backend.update_snapshot();
                                let busy = matches!(
                                    update_state,
                                    UpdateUiState::Checking | UpdateUiState::Downloading { .. }
                                );
                                if ui
                                    .add_enabled(
                                        !busy,
                                        egui::Button::new(lang.tr("检查更新", "Check updates"))
                                            .small(),
                                    )
                                    .clicked()
                                {
                                    self.backend.check_for_updates(ctx, now, false);
                                }
                                match update_state {
                                    UpdateUiState::Idle => {}
                                    UpdateUiState::Checking => {
                                        ui.spinner();
                                        ui.weak(lang.tr("正在检查…", "Checking…"));
                                    }
                                    UpdateUiState::UpToDate => {
                                        ui.colored_label(
                                            PathKind::Direct.color(ui.visuals().dark_mode),
                                            lang.tr("已是最新版本", "Up to date"),
                                        );
                                    }
                                    UpdateUiState::Available { version, notes, .. } => {
                                        if ui
                                            .small_button(if lang.is_en() {
                                                format!("Update to v{version}")
                                            } else {
                                                format!("立即更新至 v{version}")
                                            })
                                            .on_hover_text(notes)
                                            .clicked()
                                        {
                                            self.backend.apply_available_update(ctx, now);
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
                                    UpdateUiState::Downloading { version } => {
                                        ui.spinner();
                                        ui.weak(if lang.is_en() {
                                            format!("Updating to v{version}…")
                                        } else {
                                            format!("正在更新至 v{version}…")
                                        });
                                    }
                                    UpdateUiState::Error(err) => {
                                        ui.colored_label(ui.visuals().error_fg_color, err);
                                    }
                                }
                            });
                            ui.end_row();

                            ui.weak(lang.tr("工具链", "Toolchain"));
                            ui.monospace("Rust 1.95.0 (Edition 2024) · egui 0.38.1");
                            ui.end_row();

                            ui.weak(lang.tr("许可证", "License"));
                            ui.monospace("MIT OR Apache-2.0");
                            ui.end_row();
                        });

                    ui.add_space(10.0);

                    egui::Frame::group(ui.style())
                        .inner_margin(egui::Margin::same(12))
                        .show(ui, |ui| {
                            ui.set_width(ui.available_width());
                            ui.horizontal_wrapped(|ui| {
                                ui.spacing_mut().item_spacing.x = 2.0;
                                let color = ui.visuals().selection.stroke.color;
                                if lang.is_en() {
                                    ui.label(RichText::new("Repos we learned from ").strong().color(color));
                                    spoiler_strikethrough(
                                        ui,
                                        "about_spoiler_chao",
                                        "stole",
                                        14.0,
                                        "Click or hover to reveal",
                                    );
                                } else {
                                    ui.label(RichText::new("借鉴").strong().color(color));
                                    spoiler_strikethrough(
                                        ui,
                                        "about_spoiler_chao",
                                        "抄",
                                        14.0,
                                        "悬停或点击揭开",
                                    );
                                    ui.label(RichText::new("的仓库").strong().color(color));
                                }
                            });
                            ui.add_space(6.0);

                            const SPECIAL_THANKS: &[(&str, &str, &str, &str, &str)] = &[
                                (
                                    "egui",
                                    "egui / eframe",
                                    "提供原生即时模式 GUI 框架与官方演示界面设计参考",
                                    "Native immediate-mode GUI framework and workbench reference",
                                    "https://github.com/emilk/egui",
                                ),
                                (
                                    "tauri",
                                    "tray-icon & muda",
                                    "提供 Windows 原生系统托盘图标与右键分段菜单能力",
                                    "Native Windows system tray icon and context menus",
                                    "https://github.com/tauri-apps/tray-icon",
                                ),
                                (
                                    "tailscale",
                                    "Tailscale",
                                    "启发了 Windows 系统托盘状态图标与分段菜单交互",
                                    "Inspired the tray status icon and segmented menu UX",
                                    "https://github.com/tailscale/tailscale/blob/main/LICENSE",
                                ),
                                (
                                    "quinn",
                                    "Quinn & Rustls",
                                    "提供纯 Rust QUIC 多路复用传输与 TLS 1.3 加密底座",
                                    "Pure-Rust QUIC multiplexing and TLS 1.3 foundation",
                                    "https://github.com/quinn-rs/quinn",
                                ),
                                (
                                    "smoltcp",
                                    "smoltcp & tun-rs",
                                    "提供用户态 TCP/IP 协议栈与跨平台虚拟网卡支持",
                                    "Userspace TCP/IP stack and cross-platform TUN support",
                                    "https://github.com/smoltcp-rs/smoltcp",
                                ),
                            ];

                            for (idx, (icon_kind, name, desc_zh, desc_en, url)) in
                                SPECIAL_THANKS.iter().enumerate()
                            {
                                if idx > 0 {
                                    ui.add_space(6.0);
                                }
                                ui.horizontal(|ui| {
                                    paint_repo_icon(ui, icon_kind, 32.0);
                                    ui.add_space(6.0);
                                    let btn_label = lang.tr("GitHub 页面", "GitHub");
                                    let btn_w = 88.0;
                                    let text_w = (ui.available_width() - btn_w - 16.0).max(120.0);
                                    ui.allocate_ui(vec2(text_w, 0.0), |ui| {
                                        ui.vertical(|ui| {
                                            ui.strong(*name);
                                            ui.add(
                                                egui::Label::new(
                                                    RichText::new(lang.tr(desc_zh, desc_en))
                                                        .small()
                                                        .color(ui.visuals().weak_text_color()),
                                                )
                                                .wrap(),
                                            );
                                        });
                                    });
                                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                        if ui
                                            .add(egui::Button::new(btn_label).min_size(vec2(btn_w, 26.0)))
                                            .clicked()
                                        {
                                            open_external_url(url);
                                        }
                                    });
                                });
                            }
                        });

                    ui.add_space(10.0);

                    egui::Frame::group(ui.style())
                        .inner_margin(egui::Margin::same(12))
                        .show(ui, |ui| {
                            ui.set_width(ui.available_width());
                            egui::CollapsingHeader::new(
                                RichText::new(lang.tr(
                                    "许可与版权声明",
                                    "Licenses & Attributions",
                                ))
                                .strong()
                                .color(ui.visuals().selection.stroke.color),
                            )
                            .id_salt("ara_about_licenses")
                            .default_open(false)
                            .show(ui, |ui| {
                                ui.add_space(4.0);
                                const LICENSES: &[(&str, &str, &str, &str, &str)] = &[
                                    (
                                        "egui / eframe / egui_extras",
                                        "Copyright © Emil Ernerfeldt",
                                        "Licensed under the MIT License or Apache License, Version 2.0.",
                                        "https://github.com/emilk/egui",
                                        "https://github.com/emilk/egui/blob/main/LICENSE-MIT",
                                    ),
                                    (
                                        "tray-icon & muda",
                                        "Copyright © Tauri Programme within The Commons Conservancy",
                                        "Licensed under the MIT License or Apache License, Version 2.0.",
                                        "https://github.com/tauri-apps/tray-icon",
                                        "https://github.com/tauri-apps/tray-icon/blob/dev/LICENSE-MIT",
                                    ),
                                    (
                                        "rfd",
                                        "Copyright © PolyMeilex",
                                        "Licensed under the MIT License.",
                                        "https://github.com/PolyMeilex/rfd",
                                        "https://github.com/PolyMeilex/rfd/blob/master/Cargo.toml",
                                    ),
                                    (
                                        "Quinn",
                                        "Copyright © Benjamin Saunders, Dirkjan Ochtman, and contributors",
                                        "Licensed under the MIT License or Apache License, Version 2.0.",
                                        "https://github.com/quinn-rs/quinn",
                                        "https://github.com/quinn-rs/quinn/blob/main/README.md",
                                    ),
                                    (
                                        "Rustls",
                                        "Copyright © Joseph Birr-Pixton and contributors",
                                        "Licensed under the Apache License, Version 2.0, ISC License, or MIT License.",
                                        "https://github.com/rustls/rustls",
                                        "https://github.com/rustls/rustls/blob/main/LICENSE-MIT",
                                    ),
                                    (
                                        "Tokio",
                                        "Copyright © Tokio Contributors",
                                        "Licensed under the MIT License.",
                                        "https://tokio.rs/",
                                        "https://github.com/tokio-rs/tokio/blob/master/LICENSE",
                                    ),
                                    (
                                        "smoltcp",
                                        "Copyright © whitequark and contributors",
                                        "Licensed under the 0-Clause BSD License (0BSD).",
                                        "https://github.com/smoltcp-rs/smoltcp",
                                        "https://github.com/smoltcp-rs/smoltcp/blob/main/LICENSE-0BSD.txt",
                                    ),
                                    (
                                        "tun-rs",
                                        "Copyright © tun-rs Contributors",
                                        "Licensed under the Apache License, Version 2.0.",
                                        "https://github.com/tun-rs/tun-rs",
                                        "https://github.com/tun-rs/tun-rs/blob/main/README.md",
                                    ),
                                    (
                                        "yamux",
                                        "Copyright © Parity Technologies (UK) Ltd.",
                                        "Licensed under the MIT License or Apache License, Version 2.0.",
                                        "https://github.com/libp2p/rust-yamux",
                                        "https://github.com/libp2p/rust-yamux/blob/master/README.md",
                                    ),
                                    (
                                        "ed25519-dalek",
                                        "Copyright © Isis Agora Lovecruft & Henry de Valence",
                                        "Licensed under the BSD-3-Clause License.",
                                        "https://github.com/dalek-cryptography/curve25519-dalek",
                                        "https://github.com/dalek-cryptography/curve25519-dalek",
                                    ),
                                    (
                                        "BLAKE3",
                                        "Copyright © Jack O'Connor and Samuel Neves",
                                        "Licensed under the CC0 1.0 Universal or Apache License, Version 2.0.",
                                        "https://github.com/BLAKE3-team/BLAKE3",
                                        "https://github.com/BLAKE3-team/BLAKE3/blob/master/LICENSE_A2",
                                    ),
                                    (
                                        "Axum",
                                        "Copyright © Tokio Contributors",
                                        "Licensed under the MIT License.",
                                        "https://github.com/tokio-rs/axum",
                                        "https://github.com/tokio-rs/axum/blob/main/LICENSE",
                                    ),
                                    (
                                        "SQLx",
                                        "Copyright © LaunchBadge LLC",
                                        "Licensed under the MIT License or Apache License, Version 2.0.",
                                        "https://github.com/launchbadge/sqlx",
                                        "https://github.com/launchbadge/sqlx/blob/main/sqlx-cli/Cargo.toml",
                                    ),
                                    (
                                        "Prost",
                                        "Copyright © Dan Burkert and Tokio Contributors",
                                        "Licensed under the Apache License, Version 2.0.",
                                        "https://github.com/tokio-rs/prost",
                                        "https://github.com/tokio-rs/prost/blob/master/Cargo.toml",
                                    ),
                                    (
                                        "Tailscale (Tray UX Reference)",
                                        "Copyright © Tailscale Inc.",
                                        "Licensed under the BSD-3-Clause License.",
                                        "https://tailscale.com/docs/reference/tailscale-cli",
                                        "https://github.com/tailscale/tailscale/blob/main/LICENSE",
                                    ),
                                ];

                                egui::Grid::new("ara_license_grid")
                                    .num_columns(2)
                                    .spacing([14.0, 12.0])
                                    .show(ui, |ui| {
                                        for (name, copyright, license, site_url, license_url) in
                                            LICENSES
                                        {
                                            ui.add(egui::Label::new(RichText::new(*name).strong()).wrap());
                                            ui.vertical(|ui| {
                                                ui.label(*copyright);
                                                ui.weak(*license);
                                                ui.add_space(3.0);
                                                ui.horizontal(|ui| {
                                                    if ui
                                                        .add_sized(
                                                            [104.0, 24.0],
                                                            egui::Button::new(
                                                                lang.tr("查看来源网站", "Homepage"),
                                                            ),
                                                        )
                                                        .clicked()
                                                    {
                                                        open_external_url(site_url);
                                                    }
                                                    if ui
                                                        .add_sized(
                                                            [104.0, 24.0],
                                                            egui::Button::new(
                                                                lang.tr("查看许可文档", "License"),
                                                            ),
                                                        )
                                                        .clicked()
                                                    {
                                                        open_external_url(license_url);
                                                    }
                                                });
                                            });
                                            ui.end_row();
                                        }
                                    });
                            });
                        });
                });
        });
        self.win_about = open;
    }
}

impl eframe::App for AraWorkbenchApp {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        self.draw_ui(ui);
    }
}

fn paint_repo_icon(ui: &mut Ui, kind: &str, size: f32) {
    let (rect, _) = ui.allocate_exact_size(vec2(size, size), Sense::hover());
    let c = rect.center();
    let r = size * 0.46;
    let p = ui.painter();

    match kind {
        "egui" => {
            let mut pts = Vec::with_capacity(6);
            for i in 0..6 {
                let ang = std::f32::consts::FRAC_PI_3 * i as f32 - std::f32::consts::FRAC_PI_6;
                pts.push(pos2(c.x + r * ang.cos(), c.y + r * ang.sin()));
            }
            p.add(egui::Shape::convex_polygon(
                pts,
                Color32::from_rgb(24, 28, 36),
                Stroke::new(1.0, Color32::from_rgb(80, 175, 250)),
            ));
            let st = Stroke::new(1.7, Color32::WHITE);
            let arm = r * 0.48;
            p.line_segment([pos2(c.x - arm, c.y), pos2(c.x + arm, c.y)], st);
            p.line_segment([pos2(c.x, c.y - arm), pos2(c.x, c.y + arm)], st);
            p.circle_filled(c, 2.2, Color32::from_rgb(80, 175, 250));
        }
        "tauri" => {
            p.circle_filled(c, r, Color32::from_rgb(24, 32, 46));
            let cyan = Color32::from_rgb(36, 200, 219);
            let gold = Color32::from_rgb(255, 193, 49);
            p.circle_filled(pos2(c.x - r * 0.24, c.y - r * 0.24), r * 0.22, cyan);
            p.circle_filled(pos2(c.x + r * 0.24, c.y + r * 0.24), r * 0.22, gold);
            p.circle_stroke(
                pos2(c.x - r * 0.16, c.y - r * 0.16),
                r * 0.46,
                Stroke::new(1.8, cyan),
            );
            p.circle_stroke(
                pos2(c.x + r * 0.16, c.y + r * 0.16),
                r * 0.46,
                Stroke::new(1.8, gold),
            );
        }
        "tailscale" => {
            p.rect_filled(rect.shrink(1.0), 6.0, Color32::from_rgb(30, 32, 38));
            let step = r * 0.56;
            let dot_r = r * 0.16;
            for row in -1..=1 {
                for col in -1..=1 {
                    let lit = row == 0 || (row == 1 && col == 0);
                    let col_fill = if lit {
                        Color32::WHITE
                    } else {
                        Color32::from_rgb(105, 112, 126)
                    };
                    p.circle_filled(
                        pos2(c.x + col as f32 * step, c.y + row as f32 * step),
                        dot_r,
                        col_fill,
                    );
                }
            }
        }
        "quinn" => {
            let emerald = Color32::from_rgb(46, 184, 138);
            p.circle_filled(c, r, Color32::from_rgb(20, 42, 38));
            p.circle_stroke(c, r * 0.54, Stroke::new(2.4, emerald));
            p.line_segment(
                [
                    pos2(c.x + r * 0.18, c.y + r * 0.18),
                    pos2(c.x + r * 0.62, c.y + r * 0.62),
                ],
                Stroke::new(2.4, emerald),
            );
        }
        _ => {
            p.rect_filled(rect.shrink(1.0), 6.0, Color32::from_rgb(34, 28, 56));
            let violet = Color32::from_rgb(168, 120, 255);
            let sky = Color32::from_rgb(96, 196, 255);
            p.line_segment(
                [
                    pos2(c.x - r * 0.55, c.y - r * 0.25),
                    pos2(c.x, c.y - r * 0.55),
                ],
                Stroke::new(2.0, violet),
            );
            p.line_segment(
                [
                    pos2(c.x, c.y - r * 0.55),
                    pos2(c.x + r * 0.55, c.y - r * 0.25),
                ],
                Stroke::new(2.0, violet),
            );
            p.line_segment(
                [
                    pos2(c.x - r * 0.55, c.y + r * 0.25),
                    pos2(c.x, c.y + r * 0.55),
                ],
                Stroke::new(2.0, sky),
            );
            p.line_segment(
                [
                    pos2(c.x, c.y + r * 0.55),
                    pos2(c.x + r * 0.55, c.y + r * 0.25),
                ],
                Stroke::new(2.0, sky),
            );
        }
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

fn handle_border_resize(ctx: &egui::Context, rect: Rect, margin: f32) {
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

fn paint_drop_overlay(ctx: &egui::Context, screen_rect: Rect, lang: Language) {
    let painter = ctx.layer_painter(egui::LayerId::new(
        egui::Order::Foreground,
        egui::Id::unique("ara_drop_overlay"),
    ));
    painter.rect_filled(
        screen_rect,
        0.0,
        egui::Color32::from_rgba_unmultiplied(18, 48, 88, 175),
    );
    painter.rect_stroke(
        screen_rect.shrink(12.0),
        10.0,
        egui::Stroke::new(2.0, egui::Color32::from_rgb(110, 190, 255)),
        egui::StrokeKind::Inside,
    );
    painter.text(
        screen_rect.center(),
        egui::Align2::CENTER_CENTER,
        lang.tr(
            "释放 .arakey 通行密钥文件以自动连接",
            "Drop .arakey passkey file to connect",
        ),
        egui::FontId::proportional(18.0),
        egui::Color32::WHITE,
    );
}

fn mode_target_size(mode: WindowMode) -> (f32, f32) {
    match mode {
        WindowMode::Launcher => (460.0, 380.0),
        WindowMode::Lobby => (480.0, 440.0),
        WindowMode::Workbench => (1180.0, 740.0),
        WindowMode::MiniBar => (340.0, 44.0),
    }
}

fn mode_min_size(mode: WindowMode) -> (f32, f32) {
    match mode {
        WindowMode::Launcher => (420.0, 340.0),
        WindowMode::Lobby => (440.0, 380.0),
        WindowMode::Workbench => (860.0, 560.0),
        WindowMode::MiniBar => (280.0, 40.0),
    }
}

#[cfg(all(test, feature = "test-harness"))]
mod tests {
    use super::*;
    use crate::egui_official::configure_native_egui_fonts;

    #[test]
    fn workbench_renders_launcher_lobby_and_in_room_without_panic() {
        let ctx = egui::Context::default();
        configure_native_egui_fonts(&ctx);
        let mut backend = AppBackend::new(true);
        backend.auto_update_checked = true;
        backend.sim_running = false;
        let mut app = AraWorkbenchApp::new(backend, &ctx);
        let rect = egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(960.0, 640.0));

        // Launcher frame
        let mut out = ctx.run_ui(
            egui::RawInput {
                screen_rect: Some(rect),
                time: Some(0.0),
                ..Default::default()
            },
            |ui| app.draw_ui(ui),
        );
        out.textures_delta.clear();

        // Lobby frame
        app.backend.enter_demo_mode(0.1);
        let mut out = ctx.run_ui(
            egui::RawInput {
                screen_rect: Some(rect),
                time: Some(0.1),
                ..Default::default()
            },
            |ui| app.draw_ui(ui),
        );
        out.textures_delta.clear();

        // In-room workbench + config tab + floating windows
        app.backend.enter_demo_room(0.2);
        app.win_members = true;
        app.win_transfers = true;
        app.active_anchor = WorkspaceAnchor::Config;
        let mut out = ctx.run_ui(
            egui::RawInput {
                screen_rect: Some(rect),
                time: Some(0.2),
                ..Default::default()
            },
            |ui| app.draw_ui(ui),
        );
        out.textures_delta.clear();
    }

    #[test]
    fn break_ui_all_datasets_bilingual_and_resize_bounds() {
        let ctx = egui::Context::default();
        configure_native_egui_fonts(&ctx);
        let mut backend = AppBackend::new(true);
        backend.auto_update_checked = true;
        backend.sim_running = false;
        backend.enter_demo_room(0.0);
        let mut app = AraWorkbenchApp::new(backend, &ctx);
        app.win_members = true;
        app.win_transfers = true;
        app.win_quality = true;
        app.win_inspector = true;
        app.win_settings = true;
        app.win_diagnostics = true;
        app.win_about = true;

        let mut t = 0.0_f64;
        for ds in crate::backend::DemoDataset::ALL {
            app.backend.apply_demo_dataset(ds, t);
            if let Some(first) = app.backend.peers.first() {
                app.backend.selected_peer_id = Some(first.peer_id);
            }
            for lang in [Language::ZhCn, Language::EnUs] {
                app.backend.prefs.language = Some(lang);
                for (w, h) in [(860.0_f32, 560.0_f32), (1280.0, 800.0)] {
                    for dark in [true, false] {
                        ctx.set_theme(if dark {
                            egui::Theme::Dark
                        } else {
                            egui::Theme::Light
                        });
                        t += 0.016;
                        let rect = Rect::from_min_size(egui::Pos2::ZERO, vec2(w, h));
                        let mut out = ctx.run_ui(
                            egui::RawInput {
                                screen_rect: Some(rect),
                                time: Some(t),
                                ..Default::default()
                            },
                            |ui| app.draw_ui(ui),
                        );
                        out.textures_delta.clear();
                        assert!(
                            !crate::i18n::format_peer_count(lang, app.backend.peers.len())
                                .is_empty()
                        );
                    }
                }
            }
        }
    }
}

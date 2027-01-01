//! Ara Production Native egui Workbench (`workbench.rs`):
//! - Stage 1 (Launcher, `460×340`, centered): Recent servers, validated identity, launch real daemon or demo.
//! - Stage 2 (Lobby, `480×430`, centered): Favorite rooms, 6-digit room code, create room.
//! - Stage 3 (Full Workbench, `1180×740`, `min 860×560`, centered):
//!   - Row 1: Minimal icon-free native titlebar with drag, maximize, right-click MiniBar, modal Close.
//!   - Row 2: Anchor bar (Theme | 本机服务 | 日志 / 配置 | Room pill & toast).
//!   - Left Panel (`本机服务`, 220px): Identity, Virtual IP, TUN privilege status, NAT/Path status,
//!     metrics, action buttons (`🩺 网络诊断`, `🔧 修复网络`, `🛡 以管理员权限重启`), bottom `重置界面内存`.
//!   - Right Panel (196px): Vector wordmark + `关于 Ara`, floating window toggles, `关闭所有窗口` + `整理窗口`.
//!   - Central Panel: `📋 日志` (single-row toolbar + wrap toggle) & `⚙ 配置` (Identity, Policy, File Receive, General).
//!   - Floating Windows: Members, Transfers, Quality, Peer Inspector, Policy, Diagnostics, About.

mod about;
mod chrome;
mod config;
mod diagnostics;
mod logs;
mod panels;
mod stages;

use egui::viewport::ViewportCommand;
use egui::{Rect, Ui, pos2, vec2};

use crate::backend::{AppBackend, AppScene};
use crate::shared_views::{
    frozen_banner_ui, peer_filter_bar_ui, peer_inspector_ui, peer_table_ui, quality_monitor_ui,
    settings_form_ui, shared_modals_ui, transfers_list_ui,
};
#[cfg(windows)]
use crate::tray::AraTray;
use chrome::handle_border_resize;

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

fn resolve_drop_target(
    selected: Option<[u8; 32]>,
    peers: &[crate::model::PeerStatus],
) -> Result<[u8; 32], &'static str> {
    if let Some(id) = selected {
        return if peers
            .iter()
            .any(|p| p.peer_id == id && p.path != crate::model::PathKind::Offline)
        {
            Ok(id)
        } else {
            Err("当前选中的成员已离线，已取消拖放发送")
        };
    }
    let mut online = peers
        .iter()
        .filter(|p| p.path != crate::model::PathKind::Offline)
        .map(|p| p.peer_id);
    let Some(first) = online.next() else {
        return Err("请先选择一个在线成员再拖放发送");
    };
    if online.next().is_none() {
        Ok(first)
    } else {
        Err("请先选择一个在线成员再拖放发送")
    }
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
    pub update_modal_open: bool,
    update_major_ack: bool,
    update_modal_flash_until: f64,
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
            update_modal_open: false,
            update_major_ack: false,
            update_modal_flash_until: 0.0,
            organize_windows_pending: false,
            mini_mode: false,
            window_mode: WindowMode::Launcher,
            initial_centered: false,
            start_hidden_applied: false,
            last_maximized: false,
            allow_close: false,
        }
    }

    pub(crate) fn tick_logic(&mut self, ctx: &egui::Context, now: f64) {
        // Apply start-hidden-to-tray preference once on startup
        if !self.start_hidden_applied {
            self.start_hidden_applied = true;
            #[cfg(windows)]
            if self.backend.prefs.start_hidden_to_tray {
                ctx.send_viewport_cmd(ViewportCommand::Visible(false));
                self.backend.set_window_hidden(true);
            }
        }

        // An installer request and a verified relaunch share the same controlled exit.
        if self.backend.take_exit_requested() {
            self.allow_close = true;
            ctx.send_viewport_cmd(ViewportCommand::Close);
            return;
        }

        // Drain tray actions before close handling so TrayAction::Quit sets allow_close first.
        #[cfg(windows)]
        {
            let actions = self
                .tray
                .as_ref()
                .map(AraTray::drain_actions)
                .unwrap_or_default();
            for action in actions {
                self.handle_tray_action(ctx, action, now);
            }
        }

        if ctx.input(|i| i.viewport().close_requested()) && !self.allow_close {
            ctx.send_viewport_cmd(ViewportCommand::CancelClose);
            self.trigger_close_action(ctx, now);
        }

        // Poll backend (live C7 IPC or demo tick)
        self.backend.poll(ctx, now);
        self.backend.pump_send_queue(now);

        let dropped = ctx.input(|i| i.raw.dropped_files.clone());
        if !dropped.is_empty() && self.backend.scene == AppScene::InRoom {
            let paths: Vec<_> = dropped
                .into_iter()
                .map(|f| f.path().to_path_buf())
                .collect();
            if !paths.is_empty() {
                match resolve_drop_target(self.backend.selected_peer_id, &self.backend.peers) {
                    Ok(peer_id) => self.backend.enqueue_send_files(peer_id, paths, now),
                    Err(msg) => self.backend.notify(msg, now),
                }
            }
        }

        if let Some(text) = self.backend.pending_offer_alert.take() {
            #[cfg(windows)]
            if !self
                .tray
                .as_ref()
                .is_some_and(|tray| tray.notify_offer(&text))
            {
                ctx.send_viewport_cmd(ViewportCommand::RequestUserAttention(
                    egui::UserAttentionType::Critical,
                ));
            }
            #[cfg(target_os = "linux")]
            std::thread::spawn(move || {
                let _ = std::process::Command::new("notify-send")
                    .args([
                        "-a",
                        "Ara",
                        "-h",
                        "boolean:suppress-sound:true",
                        "Ara",
                        &text,
                    ])
                    .status();
            });
        }

        // Trigger one silent background update check after startup when enabled.
        if !self.backend.auto_update_checked {
            self.backend.auto_update_checked = true;
            if self.backend.prefs.auto_check_updates {
                self.backend.check_for_updates(ctx, now, true);
            }
        }
        if self.backend.take_update_prompt_pending() {
            self.update_modal_open = true;
            self.update_major_ack = false;
        }

        #[cfg(windows)]
        if let Some(tray) = &mut self.tray {
            tray.sync_state(&self.backend);
        }
    }

    #[cfg(feature = "test-harness")]
    pub(crate) fn draw_ui(&mut self, ui: &mut Ui) {
        let ctx = ui.ctx().clone();
        let now = ui.input(|i| i.time);
        self.tick_logic(&ctx, now);
        if self.allow_close {
            return;
        }
        self.draw_ui_only(ui);
    }

    fn draw_ui_only(&mut self, ui: &mut Ui) {
        let ctx = ui.ctx().clone();
        let now = ui.input(|i| i.time);
        let screen_rect = ui.max_rect();
        let is_maximized = ui.input(|i| i.viewport().maximized.unwrap_or(false));
        let monitor_size = ui.input(|i| i.viewport().monitor_size);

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
            if self.update_modal_open {
                self.update_modal_ui(&ctx, now);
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
        if self.update_modal_open {
            self.update_modal_ui(&ctx, now);
        }

        shared_modals_ui(&ctx, &mut self.backend, &mut self.create_room_open);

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
}

impl eframe::App for AraWorkbenchApp {
    fn logic(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        let now = ctx.input(|i| i.time);
        self.tick_logic(ctx, now);
    }

    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        if self.allow_close {
            return;
        }
        self.draw_ui_only(ui);
    }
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
    use crate::i18n::Language;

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

    #[test]
    fn hidden_logic_processes_offer_alert_and_installer_exit() {
        let ctx = egui::Context::default();
        let mut backend = AppBackend::new(true);
        backend.auto_update_checked = true;
        backend.sim_running = false;
        backend.pending_offer_alert = Some("New file requests: 1".to_owned());
        let mut app = AraWorkbenchApp::new(backend, &ctx);

        let logic_out = ctx.run_logic(
            &egui::RawInput {
                time: Some(1.0),
                ..Default::default()
            },
            |ctx| app.tick_logic(ctx, 1.0),
        );
        let _ = logic_out;
        assert!(app.backend.pending_offer_alert.is_none());
        assert!(!app.allow_close);

        app.backend
            .exit_requested
            .store(true, std::sync::atomic::Ordering::Release);
        let exit_out = ctx.run_logic(
            &egui::RawInput {
                time: Some(2.0),
                ..Default::default()
            },
            |ctx| app.tick_logic(ctx, 2.0),
        );
        assert!(app.allow_close);
        assert!(
            exit_out
                .viewport_commands
                .values()
                .flatten()
                .any(|cmd| matches!(cmd, ViewportCommand::Close))
        );
    }

    #[test]
    fn update_modal_renders_all_states_without_panic() {
        use crate::backend::{UpdatePhase, UpdateUiState};

        let ctx = egui::Context::default();
        configure_native_egui_fonts(&ctx);
        let mk_asset = |ver: &str| ara_update::ReleaseAsset {
            target: "x86_64-pc-windows-msvc".to_owned(),
            filename: format!("ara-v{ver}-windows-x86_64-setup.exe"),
            url: format!(
                "https://github.com/srf-27/ara/releases/download/v{ver}/ara-v{ver}-windows-x86_64-setup.exe"
            ),
            sha256: "ab".repeat(32),
            size: 7_130_316,
            archive_member: None,
            binary_sha256: None,
            installer: Some("inno".to_owned()),
        };

        let mk_manifest = |ver: &str| {
            Box::new(ara_update::ReleaseManifest {
                schema_version: ara_update::MANIFEST_SCHEMA_VERSION,
                component: "desktop".to_owned(),
                version: ver.to_owned(),
                tag: format!("v{ver}"),
                published_at: "2026-12-31T00:00:00Z".to_owned(),
                expires_at_unix_secs: None,
                notes: String::new(),
                protocols: ara_update::ManifestProtocols::default(),
                assets: vec![mk_asset(ver)],
                components: Vec::new(),
            })
        };

        let states = [
            UpdateUiState::Available {
                version: "0.2.12".to_owned(),
                notes: "• 弹窗式更新\n• 实时进度条".to_owned(),
                asset: mk_asset("0.2.12"),
                manifest: mk_manifest("0.2.12"),
            },
            UpdateUiState::Available {
                version: "1.0.0".to_owned(),
                notes: "• 大版本配置升级".to_owned(),
                asset: mk_asset("1.0.0"),
                manifest: mk_manifest("1.0.0"),
            },
            UpdateUiState::Updating {
                version: "0.2.12".to_owned(),
                phase: UpdatePhase::Downloading,
                downloaded_bytes: 3_500_000,
                total_bytes: 7_130_316,
                bytes_per_sec: 3_600_000.0,
            },
            UpdateUiState::Updating {
                version: "0.2.12".to_owned(),
                phase: UpdatePhase::Verifying,
                downloaded_bytes: 7_130_316,
                total_bytes: 7_130_316,
                bytes_per_sec: 0.0,
            },
            UpdateUiState::Updating {
                version: "0.2.12".to_owned(),
                phase: UpdatePhase::Installing,
                downloaded_bytes: 7_130_316,
                total_bytes: 7_130_316,
                bytes_per_sec: 0.0,
            },
            UpdateUiState::Error {
                message: "下载中断：TLS 连接超时".to_owned(),
                retry_available: Some((
                    "0.2.12".to_owned(),
                    "• 弹窗式更新".to_owned(),
                    mk_asset("0.2.12"),
                    mk_manifest("0.2.12"),
                )),
            },
            UpdateUiState::Incompatible {
                version: "0.9.0".to_owned(),
                reason: "IPC range mismatch".to_owned(),
            },
        ];

        let mut backend = AppBackend::new(true);
        backend.auto_update_checked = true;
        backend.sim_running = false;
        let mut app = AraWorkbenchApp::new(backend, &ctx);
        let mut t = 0.0_f64;

        for (in_room, size) in [(false, vec2(460.0, 380.0)), (true, vec2(960.0, 640.0))] {
            if in_room {
                app.backend.enter_demo_room(t);
            }
            for st in &states {
                *app.backend.update_state.lock().unwrap() = st.clone();
                app.update_modal_open = true;
                app.update_major_ack = false;
                for lang in [Language::ZhCn, Language::EnUs] {
                    app.backend.prefs.language = Some(lang);
                    for dark in [true, false] {
                        ctx.set_theme(if dark {
                            egui::Theme::Dark
                        } else {
                            egui::Theme::Light
                        });
                        t += 0.016;
                        let mut out = ctx.run_ui(
                            egui::RawInput {
                                screen_rect: Some(Rect::from_min_size(egui::Pos2::ZERO, size)),
                                time: Some(t),
                                ..Default::default()
                            },
                            |ui| app.draw_ui(ui),
                        );
                        out.textures_delta.clear();
                        assert!(app.update_modal_open);
                    }
                }
            }
        }
    }

    #[test]
    fn drop_target_never_redirects_offline_selected_peer_to_another_online_peer() {
        let a = [1u8; 32];
        let b = [2u8; 32];
        let mk = |id: [u8; 32], path| crate::model::PeerStatus {
            peer_id: id,
            peer_hex: ara_proto::passkey::encode_hex(&id),
            label: "p".to_owned(),
            path_id: 1,
            path,
            rtt_ms: 10,
            jitter_ms: 1,
            loss_ppm: 0,
        };
        let peers = vec![
            mk(a, crate::model::PathKind::Offline),
            mk(b, crate::model::PathKind::Direct),
        ];
        // Selected peer A went offline while B is the sole online peer: must refuse!
        assert!(resolve_drop_target(Some(a), &peers).is_err());
        // No peer selected and exactly one online peer: allowed.
        assert_eq!(resolve_drop_target(None, &peers), Ok(b));
        // Selected peer B is online: allowed.
        assert_eq!(resolve_drop_target(Some(b), &peers), Ok(b));
    }
}

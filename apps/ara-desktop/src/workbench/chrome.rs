use egui::viewport::{ResizeDirection, ViewportCommand};
use egui::{
    Align, Color32, CursorIcon, Layout, PointerButton, Rect, RichText, Sense, Stroke, Ui, pos2,
    vec2,
};

#[cfg(windows)]
use crate::backend::{AppBackend, AppScene};
#[cfg(windows)]
use crate::model::LogLevel;
use crate::model::{CloseBehavior, format_rate};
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

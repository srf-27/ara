//! Reusable native egui views & dialogs for Ara wired to `AppBackend`.

mod network;
mod peers;
mod transfers;

pub use network::{quality_monitor_ui, settings_form_ui};
pub use peers::{peer_filter_bar_ui, peer_inspector_ui, peer_table_ui};
pub use transfers::transfers_list_ui;

use egui::{Color32, RichText, Ui};

use crate::backend::{AppBackend, AppScene, TransferAction};
use crate::egui_official::{click_to_copy, status_dot};
use crate::model::{PathKind, format_room_code_grouped};

pub fn daemon_status_indicator(ui: &mut Ui, backend: &AppBackend) {
    let lang = backend.language();
    let dark = ui.visuals().dark_mode;
    let color = match backend.scene {
        AppScene::InRoom => PathKind::Direct.color(dark),
        AppScene::Lobby => PathKind::UdpRelay.color(dark),
        AppScene::StartingDaemon | AppScene::Reconnecting => ui.visuals().warn_fg_color,
        AppScene::Error => ui.visuals().error_fg_color,
        AppScene::Offline => Color32::GRAY,
    };
    status_dot(ui, color, 4.5);
    let mode_tag = if backend.is_demo_mode() {
        lang.tr(" (演示)", " (Demo)")
    } else {
        ""
    };
    ui.label(format!("{}{mode_tag}", backend.scene.label_i18n(lang)));
}

pub fn room_code_pill_ui(ui: &mut Ui, backend: &mut AppBackend) {
    let lang = backend.language();
    let now = ui.input(|i| i.time);
    let Some(room) = backend.room_name.as_deref() else {
        return;
    };
    let mut leave = false;
    let mut toggle_fav = false;
    let mut copied_code = false;
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 6.0;
        if ui
            .small_button(lang.tr("离开", "Leave"))
            .on_hover_text(lang.tr("返回大厅", "Back to lobby"))
            .clicked()
        {
            leave = true;
        }
        if !backend.room_code.is_empty() {
            let is_fav = backend.prefs.is_favorite_room(&backend.room_code);
            let fav_btn = if is_fav { "★" } else { "☆" };
            if ui
                .small_button(fav_btn)
                .on_hover_text(if is_fav {
                    lang.tr("取消收藏房间", "Remove from favorites")
                } else {
                    lang.tr("收藏该房间", "Favorite this room")
                })
                .clicked()
            {
                toggle_fav = true;
            }
            let grouped = format_room_code_grouped(&backend.room_code);
            if click_to_copy(
                ui,
                "room_code_copy",
                &grouped,
                &backend.room_code,
                lang.tr("点击复制 6 位房间码", "Click to copy 6-digit room code"),
                lang.tr("已复制", "Copied"),
            ) {
                copied_code = true;
            }
        }
        ui.add(
            egui::Label::new(RichText::new(room).strong())
                .truncate()
                .selectable(false),
        )
        .on_hover_text(room);
    });
    if leave {
        backend.leave_room(now);
    }
    if toggle_fav {
        let code = backend.room_code.clone();
        if backend.prefs.is_favorite_room(&code) {
            backend.prefs.remove_favorite_room(&code);
            backend.notify(lang.tr("已取消收藏房间", "Removed favorite room"), now);
        } else if let Some(room) = backend.room_name.clone() {
            backend.prefs.upsert_favorite_room(&room, &code, "");
            backend.notify(lang.tr("已收藏当前房间", "Room favorited"), now);
        }
    }
    if copied_code {
        backend.notify(lang.tr("已复制房间码", "Copied room code"), now);
    }
}

pub fn frozen_banner_ui(ui: &mut Ui, backend: &mut AppBackend) {
    if !backend.scene.is_frozen() {
        return;
    }
    let lang = backend.language();
    let now = ui.input(|i| i.time);
    let color = if backend.scene == AppScene::Reconnecting {
        ui.visuals().warn_fg_color
    } else {
        ui.visuals().error_fg_color
    };
    egui::Frame::group(ui.style())
        .stroke(egui::Stroke::new(1.0, color))
        .show(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                if backend.scene == AppScene::Reconnecting {
                    crate::egui_official::spinner(ui);
                    ui.colored_label(
                        color,
                        lang.tr(
                            "连接中断，正在重连（只读快照）",
                            "Connection lost, reconnecting (read-only snapshot)",
                        ),
                    );
                } else {
                    let fallback = lang.tr("服务连接异常（只读快照）", "Daemon error (read-only)");
                    let msg = backend.last_error.as_deref().unwrap_or(fallback);
                    ui.colored_label(color, format!("⚠ {msg}"));
                }
                if ui.button(lang.tr("重新连接", "Reconnect")).clicked() {
                    backend.reconnect(now);
                }
                if ui.button(lang.tr("断开", "Disconnect")).clicked() {
                    backend.disconnect(now);
                }
            });
        });
}

pub fn shared_modals_ui(
    ctx: &egui::Context,
    backend: &mut AppBackend,
    create_room_open: &mut bool,
) {
    let lang = backend.language();
    let now = ctx.input(|i| i.time);

    if *create_room_open {
        let mut open = *create_room_open;
        egui::Window::new(lang.tr("创建房间", "Create Room"))
            .id(egui::Id::unique("ara_modal_create_room"))
            .open(&mut open)
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
            .show(ctx, |ui| {
                egui::Grid::new("create_room_modal_grid")
                    .num_columns(2)
                    .spacing([10.0, 8.0])
                    .show(ui, |ui| {
                        ui.label(lang.tr("房间名称", "Room name"));
                        let resp = ui.add(
                            egui::TextEdit::singleline(&mut backend.create_room_name)
                                .desired_width(160.0)
                                .char_limit(16),
                        );
                        if resp.lost_focus()
                            && ui.input(|i| i.key_pressed(egui::Key::Enter))
                            && backend.create_room(now)
                        {
                            *create_room_open = false;
                        }
                        ui.end_row();
                        ui.label(lang.tr("子网 CIDR（可选）", "Subnet CIDR (optional)"));
                        let sub_resp = ui.add(
                            egui::TextEdit::singleline(&mut backend.create_room_subnet)
                                .desired_width(160.0)
                                .char_limit(64)
                                .hint_text(lang.tr(
                                    "留空自动分配，如 10.200.0.0/24",
                                    "Auto if empty, e.g. 10.200.0.0/24",
                                )),
                        );
                        if sub_resp.lost_focus()
                            && ui.input(|i| i.key_pressed(egui::Key::Enter))
                            && backend.create_room(now)
                        {
                            *create_room_open = false;
                        }
                        ui.end_row();
                    });
                if let Some(err) = &backend.create_room_error {
                    ui.colored_label(ui.visuals().error_fg_color, err);
                }
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    if ui.button(lang.tr("创建", "Create")).clicked() && backend.create_room(now)
                    {
                        *create_room_open = false;
                    }
                    if ui.button(lang.tr("取消", "Cancel")).clicked() {
                        *create_room_open = false;
                    }
                });
            });
        if !open {
            *create_room_open = false;
        }
    }

    if let Some(tid) = backend.pending_cancel_transfer {
        let mut open = true;
        egui::Window::new(lang.tr("确认取消传输", "Confirm Cancel"))
            .id(egui::Id::unique("ara_modal_cancel_transfer"))
            .open(&mut open)
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
            .show(ctx, |ui| {
                ui.label(lang.tr(
                    "该任务已写入部分数据，确认取消？",
                    "This transfer has persisted data. Cancel anyway?",
                ));
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    if ui
                        .button(
                            RichText::new(lang.tr("确认取消", "Cancel transfer"))
                                .color(ui.visuals().error_fg_color),
                        )
                        .clicked()
                    {
                        backend.apply_transfer_action(tid, TransferAction::Cancel, now);
                        backend.pending_cancel_transfer = None;
                    }
                    if ui.button(lang.tr("继续传输", "Keep going")).clicked() {
                        backend.pending_cancel_transfer = None;
                    }
                });
            });
        if !open {
            backend.pending_cancel_transfer = None;
        }
    }
}

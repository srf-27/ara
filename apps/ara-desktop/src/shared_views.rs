//! Reusable native egui views & dialogs for Ara wired to `AppBackend`.

use std::path::PathBuf;

use egui::{Color32, RichText, Ui};
use egui_extras::{Column, TableBuilder};

use crate::backend::{AppBackend, AppScene, TransferAction};
use crate::egui_official::{click_to_copy, p99_sparkline, path_bar, status_dot, toggle};
use crate::model::{
    PathKind, PolicyMode, RateUnit, SortColumn, TransferState, format_iec_bytes, format_loss_ppm,
    format_rate, format_room_code_grouped,
};
use crate::win_platform::open_folder_in_explorer;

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
    #[cfg(feature = "test-harness")]
    let mode_tag = if backend.demo_mode {
        lang.tr(" (演示)", " (Demo)")
    } else {
        ""
    };
    #[cfg(not(feature = "test-harness"))]
    let mode_tag = "";
    ui.label(format!("{}{mode_tag}", backend.scene.label_i18n(lang)));
}

pub fn room_code_pill_ui(ui: &mut Ui, backend: &mut AppBackend) {
    let lang = backend.language();
    let now = ui.input(|i| i.time);
    let Some(room) = backend.room_name.clone() else {
        return;
    };
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 6.0;
        if ui
            .small_button(lang.tr("离开", "Leave"))
            .on_hover_text(lang.tr("返回大厅", "Back to lobby"))
            .clicked()
        {
            backend.leave_room(now);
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
                if is_fav {
                    backend.prefs.remove_favorite_room(&backend.room_code);
                    backend.notify(lang.tr("已取消收藏房间", "Removed favorite room"), now);
                } else {
                    let code = backend.room_code.clone();
                    backend.prefs.upsert_favorite_room(&room, &code, "");
                    backend.notify(lang.tr("已收藏当前房间", "Room favorited"), now);
                }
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
                backend.notify(lang.tr("已复制房间码", "Copied room code"), now);
            }
        }
        ui.add(
            egui::Label::new(RichText::new(&room).strong())
                .truncate()
                .selectable(false),
        )
        .on_hover_text(&room);
    });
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
                    ui.spinner();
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

pub fn peer_filter_bar_ui(ui: &mut Ui, backend: &mut AppBackend) {
    let lang = backend.language();
    ui.horizontal_wrapped(|ui| {
        ui.add(
            egui::TextEdit::singleline(&mut backend.search_query)
                .desired_width(190.0)
                .hint_text(lang.tr("搜索成员 / 虚拟地址 / ID", "Search peer / VIP / ID")),
        );
        if !backend.search_query.is_empty() && ui.small_button("✕").clicked() {
            backend.search_query.clear();
        }

        let current_filter = backend
            .path_filter
            .map_or(lang.tr("全部路径", "All paths"), |k| k.label_i18n(lang));
        egui::ComboBox::from_id_salt("ara_path_filter_combo")
            .selected_text(current_filter)
            .width(116.0)
            .show_ui(ui, |ui| {
                ui.selectable_value(
                    &mut backend.path_filter,
                    None,
                    lang.tr("全部路径", "All paths"),
                );
                for kind in PathKind::ALL {
                    ui.selectable_value(
                        &mut backend.path_filter,
                        Some(kind),
                        kind.label_i18n(lang),
                    );
                }
            });

        ui.weak(crate::i18n::format_peer_count(lang, backend.peers.len()));

        #[cfg(feature = "test-harness")]
        if backend.demo_mode {
            let now = ui.input(|i| i.time);
            ui.separator();
            for ds in crate::backend::DemoDataset::ALL {
                if ui
                    .selectable_label(backend.demo_dataset == ds, ds.label_i18n(lang))
                    .clicked()
                {
                    backend.apply_demo_dataset(ds, now);
                }
            }
        }
    });
}

pub fn peer_table_ui(ui: &mut Ui, backend: &mut AppBackend, id_salt: &str) -> bool {
    let lang = backend.language();
    let now = ui.input(|i| i.time);
    let dark = ui.visuals().dark_mode;
    let indices = backend.filtered_sorted_peer_indices();
    let frozen = backend.scene.is_frozen();

    let mut open_inspector = false;
    let mut pending_toggle_acl: Option<[u8; 32]> = None;
    let mut pending_send_file: Option<[u8; 32]> = None;
    let mut pending_copy_hex: Option<String> = None;
    let mut pending_copy_ip: Option<String> = None;

    let mut sort_col = backend.sort_col;
    let mut sort_asc = backend.sort_asc;
    let mut sort_header = |ui: &mut Ui, label: &str, col: SortColumn| {
        let arrow = if sort_col == col {
            if sort_asc { " ▲" } else { " ▼" }
        } else {
            ""
        };
        if ui
            .add(egui::Button::new(RichText::new(format!("{label}{arrow}")).strong()).frame(false))
            .clicked()
        {
            if sort_col == col {
                sort_asc = !sort_asc;
            } else {
                sort_col = col;
                sort_asc = true;
            }
        }
    };

    if indices.is_empty() {
        ui.vertical_centered(|ui| {
            ui.add_space(24.0);
            ui.weak(lang.tr("暂无匹配成员", "No matching peers"));
        });
        return false;
    }

    // Wrap TableBuilder in horizontal ScrollArea so resizing the window narrower NEVER pushes
    // table content past the floating window frame or desyncs the titlebar.
    ui.push_id(id_salt, |ui| {
        egui::ScrollArea::horizontal()
            .id_salt("ara_peers_hscroll")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                let min_table_w = 720.0_f32;
                ui.set_min_width(min_table_w.min(ui.available_width().max(min_table_w)));
                TableBuilder::new(ui)
                    .striped(true)
                    .resizable(true)
                    .auto_shrink([false, false])
                    .cell_layout(egui::Layout::left_to_right(egui::Align::Center))
                    .sense(egui::Sense::click())
                    .column(Column::initial(148.0).at_least(96.0).clip(true))
                    .column(Column::initial(110.0).at_least(92.0).clip(true))
                    .column(Column::initial(112.0).at_least(88.0).clip(true))
                    .column(Column::initial(64.0).at_least(52.0))
                    .column(Column::initial(58.0).at_least(48.0))
                    .column(Column::initial(62.0).at_least(52.0))
                    .column(Column::initial(64.0).at_least(52.0).clip(true))
                    .column(Column::remainder().at_least(108.0))
                    .header(22.0, |mut header| {
                        header.col(|ui| {
                            sort_header(ui, lang.tr("成员", "Peer"), SortColumn::Member);
                        });
                        header.col(|ui| {
                            ui.strong(lang.tr("虚拟地址", "Virtual IP"));
                        });
                        header.col(|ui| {
                            sort_header(ui, lang.tr("路径", "Path"), SortColumn::Path);
                        });
                        header.col(|ui| {
                            sort_header(ui, lang.tr("延迟", "RTT"), SortColumn::Latency);
                        });
                        header.col(|ui| {
                            sort_header(ui, lang.tr("抖动", "Jitter"), SortColumn::Jitter);
                        });
                        header.col(|ui| {
                            sort_header(ui, lang.tr("丢包", "Loss"), SortColumn::Loss);
                        });
                        header.col(|ui| {
                            ui.strong(lang.tr("文件授权", "Files"));
                        });
                        header.col(|ui| {
                            ui.strong(lang.tr("操作", "Actions"));
                        });
                    })
                    .body(|body| {
                        body.rows(25.0, indices.len(), |mut row| {
                            let peer = &backend.peers[indices[row.index()]];
                            let peer_id = peer.peer_id;
                            let vip = backend.peer_virtual_ip(peer);
                            let allow = backend.peer_allows_files(&peer_id);
                            let row_idx = row.index();
                            let switch_note = backend.peer_switch_notes.get(&peer_id);
                            row.set_selected(backend.selected_peer_id == Some(peer_id));

                            row.col(|ui| {
                                if let Some(note) = switch_note {
                                    ui.label(RichText::new("↻").color(ui.visuals().warn_fg_color))
                                        .on_hover_text(note);
                                }
                                ui.add(egui::Label::new(&peer.label).truncate())
                                    .on_hover_text(&peer.label);
                            });
                            row.col(|ui| {
                                if click_to_copy(
                                    ui,
                                    ("peer_vip", row_idx),
                                    &vip,
                                    &vip,
                                    lang.tr("点击复制虚拟地址", "Click to copy virtual IP"),
                                    lang.tr("已复制", "Copied"),
                                ) {
                                    pending_copy_ip = Some(vip.clone());
                                }
                            });
                            row.col(|ui| {
                                status_dot(ui, peer.path.color(dark), 4.0);
                                let lbl = peer.path.label_i18n(lang);
                                ui.add(egui::Label::new(lbl).truncate()).on_hover_text(lbl);
                            });
                            row.col(|ui| {
                                if peer.path == PathKind::Offline {
                                    ui.weak("—");
                                } else {
                                    ui.monospace(format!("{} ms", peer.rtt_ms));
                                }
                            });
                            row.col(|ui| {
                                if peer.path == PathKind::Offline {
                                    ui.weak("—");
                                } else {
                                    ui.monospace(format!("{} ms", peer.jitter_ms));
                                }
                            });
                            row.col(|ui| {
                                if peer.path == PathKind::Offline {
                                    ui.weak("—");
                                } else {
                                    ui.monospace(format_loss_ppm(peer.loss_ppm));
                                }
                            });
                            row.col(|ui| {
                                if allow {
                                    ui.colored_label(
                                        PathKind::Direct.color(dark),
                                        lang.tr("已允许", "Allow"),
                                    );
                                } else {
                                    ui.weak(lang.tr("拒绝", "Deny"));
                                }
                            });
                            row.col(|ui| {
                                ui.add_enabled_ui(
                                    !frozen && peer.path != PathKind::Offline,
                                    |ui| {
                                        if ui.small_button(lang.tr("发送", "Send")).clicked() {
                                            pending_send_file = Some(peer_id);
                                        }
                                    },
                                );
                                if ui.small_button(lang.tr("详情", "Details")).clicked() {
                                    backend.selected_peer_id = Some(peer_id);
                                    open_inspector = true;
                                }
                            });

                            let resp = row.response();
                            if resp.clicked() {
                                backend.selected_peer_id = Some(peer_id);
                            }
                            if resp.double_clicked() {
                                backend.selected_peer_id = Some(peer_id);
                                open_inspector = true;
                            }
                            resp.context_menu(|ui| {
                                ui.label(RichText::new(&peer.label).strong());
                                ui.separator();
                                ui.add_enabled_ui(
                                    !frozen && peer.path != PathKind::Offline,
                                    |ui| {
                                        if ui.button(lang.tr("发送文件…", "Send file…")).clicked()
                                        {
                                            pending_send_file = Some(peer_id);
                                            ui.close();
                                        }
                                    },
                                );
                                ui.add_enabled_ui(!frozen, |ui| {
                                    let label = if allow {
                                        lang.tr("✓ 允许向我发送文件", "✓ Allow sending files to me")
                                    } else {
                                        lang.tr("允许向我发送文件", "Allow sending files to me")
                                    };
                                    if ui.button(label).clicked() {
                                        pending_toggle_acl = Some(peer_id);
                                        ui.close();
                                    }
                                });
                                if ui
                                    .button(lang.tr("连接详情", "Connection details"))
                                    .clicked()
                                {
                                    backend.selected_peer_id = Some(peer_id);
                                    open_inspector = true;
                                    ui.close();
                                }
                                if ui
                                    .button(lang.tr("复制虚拟地址", "Copy virtual IP"))
                                    .clicked()
                                {
                                    pending_copy_ip = Some(vip);
                                    ui.close();
                                }
                                if ui.button(lang.tr("复制节点 ID", "Copy peer ID")).clicked() {
                                    pending_copy_hex = Some(peer.peer_hex.clone());
                                    ui.close();
                                }
                            });
                        });
                    });
            });
    });

    backend.sort_col = sort_col;
    backend.sort_asc = sort_asc;

    if let Some(id) = pending_toggle_acl {
        backend.toggle_peer_acl(id, now);
    }
    if let Some(id) = pending_send_file
        && let Some(path) = rfd::FileDialog::new()
            .set_title(lang.tr("选择要发送的文件", "Select file to send"))
            .pick_file()
    {
        backend.send_file_path(id, path, now);
    }
    if let Some(ip) = pending_copy_ip {
        ui.ctx().copy_text(ip);
        backend.notify(lang.tr("已复制虚拟地址", "Copied virtual IP"), now);
    }
    if let Some(hex) = pending_copy_hex {
        ui.ctx().copy_text(hex);
        backend.notify(lang.tr("已复制节点 ID", "Copied peer ID"), now);
    }

    open_inspector
}

pub fn peer_inspector_ui(ui: &mut Ui, backend: &mut AppBackend) {
    let lang = backend.language();
    let now = ui.input(|i| i.time);
    let dark = ui.visuals().dark_mode;
    let frozen = backend.scene.is_frozen();

    let Some(peer_id) = backend.selected_peer_id else {
        ui.weak(lang.tr("未选择节点", "No peer selected"));
        return;
    };
    let Some(peer) = backend.peers.iter().find(|p| p.peer_id == peer_id).cloned() else {
        ui.weak(lang.tr("节点已离线", "Peer offline or left"));
        return;
    };
    let vip = backend.peer_virtual_ip(&peer);
    let allow = backend.peer_allows_files(&peer_id);
    let switch_note = backend.peer_switch_notes.get(&peer_id).cloned();

    egui::ScrollArea::vertical()
        .id_salt("ara_inspector_scroll")
        .auto_shrink([false, false])
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                status_dot(ui, peer.path.color(dark), 5.0);
                ui.add(egui::Label::new(RichText::new(&peer.label).strong()).truncate())
                    .on_hover_text(&peer.label);
                ui.weak(format!("· path #{}", peer.path_id));
            });
            ui.separator();

            egui::Grid::new("peer_inspector_grid")
                .num_columns(2)
                .spacing([12.0, 6.0])
                .striped(true)
                .show(ui, |ui| {
                    ui.label(lang.tr("虚拟地址", "Virtual IP"));
                    if click_to_copy(
                        ui,
                        "insp_vip",
                        &vip,
                        &vip,
                        lang.tr("点击复制虚拟地址", "Click to copy virtual IP"),
                        lang.tr("已复制", "Copied"),
                    ) {
                        backend.notify(lang.tr("已复制虚拟地址", "Copied virtual IP"), now);
                    }
                    ui.end_row();

                    ui.label(lang.tr("路径", "Path"));
                    ui.colored_label(peer.path.color(dark), peer.path.label_i18n(lang));
                    ui.end_row();

                    ui.label(lang.tr("RTT / 抖动", "RTT / Jitter"));
                    if peer.path == PathKind::Offline {
                        ui.weak("—");
                    } else {
                        ui.monospace(format!("{} ms / {} ms", peer.rtt_ms, peer.jitter_ms));
                    }
                    ui.end_row();

                    ui.label(lang.tr("丢包", "Loss"));
                    if peer.path == PathKind::Offline {
                        ui.weak("—");
                    } else {
                        ui.monospace(format_loss_ppm(peer.loss_ppm));
                    }
                    ui.end_row();

                    ui.label(lang.tr("节点 ID", "Peer ID"));
                    let short_hex = if peer.peer_hex.len() >= 64 {
                        format!("{}…{}", &peer.peer_hex[..8], &peer.peer_hex[56..])
                    } else {
                        peer.peer_hex.clone()
                    };
                    if click_to_copy(
                        ui,
                        "insp_peer_id",
                        &short_hex,
                        &peer.peer_hex,
                        &format!(
                            "{}\n{}",
                            lang.tr("点击复制完整节点 ID", "Click to copy full peer ID"),
                            peer.peer_hex
                        ),
                        lang.tr("已复制", "Copied"),
                    ) {
                        backend.notify(lang.tr("已复制节点 ID", "Copied peer ID"), now);
                    }
                    ui.end_row();

                    ui.label(lang.tr("文件授权", "File access"));
                    let mut allow_mut = allow;
                    ui.add_enabled_ui(!frozen, |ui| {
                        if ui.add(toggle(&mut allow_mut)).changed() {
                            backend.toggle_peer_acl(peer_id, now);
                        }
                    });
                    ui.end_row();
                });

            if let Some(note) = switch_note {
                ui.add_space(6.0);
                ui.colored_label(ui.visuals().warn_fg_color, format!("↻ {note}"));
            }

            ui.add_space(8.0);
            ui.horizontal_wrapped(|ui| {
                ui.add_enabled_ui(!frozen && peer.path != PathKind::Offline, |ui| {
                    if ui.button(lang.tr("发送文件…", "Send file…")).clicked()
                        && let Some(path) = rfd::FileDialog::new()
                            .set_title(lang.tr("选择要发送的文件", "Select file to send"))
                            .pick_file()
                    {
                        backend.send_file_path(peer_id, path, now);
                    }
                    if ui.button(lang.tr("Ping 测试", "Ping")).clicked() {
                        backend.ping_peer(peer_id, now);
                    }
                });
            });
            if let Some((rtt_ms, path_kind)) = backend.peer_ping_results.get(&peer_id).copied() {
                ui.add_space(4.0);
                ui.label(format!(
                    "{}: {rtt_ms} ms ({})",
                    lang.tr("最近 Ping", "Last ping"),
                    path_kind.label_i18n(lang)
                ));
            }
        });
}

pub fn transfers_list_ui(ui: &mut Ui, backend: &mut AppBackend) {
    let lang = backend.language();
    let now = ui.input(|i| i.time);
    let frozen = backend.scene.is_frozen();

    if backend.transfers.is_empty() {
        ui.weak(lang.tr("暂无传输任务", "No file transfers"));
        return;
    }

    let mut action_req: Option<(u64, TransferAction)> = None;
    let mut save_as_req: Option<(u64, String)> = None;
    let mut confirm_cancel_req: Option<u64> = None;
    let mut open_dir_req: Option<PathBuf> = None;

    egui::ScrollArea::vertical()
        .auto_shrink([false, false])
        .show(ui, |ui| {
            for t in &backend.transfers {
                let dir = if t.incoming { "↓" } else { "↑" };
                let (done_chunks, total_chunks) = t.chunks_done_total();
                let frac = t.progress_fraction();
                let peer_short = &t.peer_hex[..8.min(t.peer_hex.len())];

                egui::Frame::group(ui.style()).show(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.add(
                            egui::Label::new(
                                RichText::new(format!("{dir} {}", t.display_name)).strong(),
                            )
                            .truncate(),
                        )
                        .on_hover_text(&t.display_name);
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if t.state == TransferState::Active {
                                ui.monospace(format_rate(t.bytes_per_sec));
                            }
                            ui.label(format!("[{}]", t.state.label_i18n(lang)));
                            ui.weak(format!("#{peer_short}"));
                        });
                    });

                    let bar_text = format!(
                        "{} / {} ({:.0}% · {}/{} {})",
                        format_iec_bytes(t.persisted),
                        format_iec_bytes(t.size),
                        frac * 100.0,
                        done_chunks,
                        total_chunks,
                        lang.tr("块", "chunks")
                    );
                    ui.add(egui::ProgressBar::new(frac).text(bar_text));

                    ui.horizontal_wrapped(|ui| {
                        ui.add_enabled_ui(!frozen, |ui| match t.state {
                            TransferState::Offered => {
                                if ui.small_button(lang.tr("接受", "Accept")).clicked() {
                                    action_req = Some((t.transfer_id, TransferAction::Accept));
                                }
                                if ui.small_button(lang.tr("另存为…", "Save as…")).clicked()
                                {
                                    save_as_req = Some((t.transfer_id, t.display_name.clone()));
                                }
                                if ui.small_button(lang.tr("拒绝", "Decline")).clicked() {
                                    action_req = Some((t.transfer_id, TransferAction::Decline));
                                }
                            }
                            TransferState::Active => {
                                if ui.small_button(lang.tr("暂停", "Pause")).clicked() {
                                    action_req = Some((t.transfer_id, TransferAction::Pause));
                                }
                                if ui.small_button(lang.tr("取消", "Cancel")).clicked() {
                                    if t.persisted > 0 {
                                        confirm_cancel_req = Some(t.transfer_id);
                                    } else {
                                        action_req = Some((t.transfer_id, TransferAction::Cancel));
                                    }
                                }
                            }
                            TransferState::Paused => {
                                if ui.small_button(lang.tr("继续", "Resume")).clicked() {
                                    action_req = Some((t.transfer_id, TransferAction::Resume));
                                }
                                if ui.small_button(lang.tr("取消", "Cancel")).clicked() {
                                    if t.persisted > 0 {
                                        confirm_cancel_req = Some(t.transfer_id);
                                    } else {
                                        action_req = Some((t.transfer_id, TransferAction::Cancel));
                                    }
                                }
                            }
                            TransferState::Complete => {
                                ui.colored_label(
                                    PathKind::Direct.color(ui.visuals().dark_mode),
                                    lang.tr("✓ 校验通过", "✓ Verified"),
                                );
                                if ui
                                    .small_button(lang.tr("📂 打开所在文件夹", "📂 Open folder"))
                                    .clicked()
                                {
                                    let p = backend
                                        .saved_transfer_paths
                                        .get(&t.transfer_id)
                                        .cloned()
                                        .unwrap_or_else(|| {
                                            PathBuf::from(&backend.prefs.default_save_dir)
                                        });
                                    open_dir_req = Some(p);
                                }
                            }
                            TransferState::Cancelled => {
                                ui.weak(lang.tr("已取消", "Cancelled"));
                            }
                            TransferState::Failed => {
                                ui.colored_label(
                                    ui.visuals().error_fg_color,
                                    lang.tr("失败", "Failed"),
                                );
                            }
                        });
                    });
                });
                ui.add_space(4.0);
            }
        });

    if let Some((id, act)) = action_req {
        backend.apply_transfer_action(id, act, now);
    }
    if let Some((id, default_name)) = save_as_req
        && let Some(dest) = rfd::FileDialog::new()
            .set_title(lang.tr("选择保存位置", "Choose destination"))
            .set_file_name(
                ara_transfer::sanitize_display_name(&default_name)
                    .unwrap_or_else(|_| "ara_received_file".to_owned()),
            )
            .save_file()
    {
        backend.accept_transfer(id, dest, now);
    }
    if let Some(id) = confirm_cancel_req {
        backend.pending_cancel_transfer = Some(id);
    }
    if let Some(path) = open_dir_req {
        open_folder_in_explorer(&path);
    }
}

pub fn quality_monitor_ui(ui: &mut Ui, backend: &AppBackend) {
    let lang = backend.language();
    let dark = ui.visuals().dark_mode;
    egui::ScrollArea::vertical()
        .id_salt("ara_quality_scroll")
        .auto_shrink([false, false])
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.strong(lang.tr("P99 延迟趋势", "P99 Latency"));
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.monospace(format!("seq #{}", backend.sequence));
                });
            });
            p99_sparkline(ui, &backend.p99_history, 110.0);

            ui.add_space(8.0);
            ui.strong(lang.tr("路径分布", "Path distribution"));
            let counts = backend.path_counts();
            let total = backend.peers.len();
            for kind in PathKind::ALL {
                path_bar(
                    ui,
                    kind.label_i18n(lang),
                    counts[kind as usize],
                    total,
                    kind.color(dark),
                );
            }

            ui.add_space(8.0);
            ui.strong(lang.tr("路径切换记录", "Recent path switches"));
            if backend.path_changes.is_empty() {
                ui.weak(lang.tr("暂无记录", "No switches recorded"));
            } else {
                egui::Grid::new("path_changes_grid")
                    .num_columns(3)
                    .striped(true)
                    .spacing([10.0, 4.0])
                    .show(ui, |ui| {
                        for ch in backend.path_changes.iter().take(6) {
                            ui.monospace(format!("#{}", ch.sequence % 10_000));
                            ui.add(egui::Label::new(&ch.peer_label).truncate())
                                .on_hover_text(&ch.peer_label);
                            ui.horizontal(|ui| {
                                ui.colored_label(ch.from.color(dark), ch.from.label_i18n(lang));
                                ui.label("→");
                                ui.colored_label(ch.to.color(dark), ch.to.label_i18n(lang));
                            });
                            ui.end_row();
                        }
                    });
            }
        });
}

pub fn settings_form_ui(ui: &mut Ui, backend: &mut AppBackend) {
    let lang = backend.language();
    let now = ui.input(|i| i.time);
    let frozen = backend.scene.is_frozen();
    let warn = ui.visuals().warn_fg_color;
    let mut changed = false;

    ui.add_enabled_ui(!frozen, |ui| {
        egui::Grid::new("ara_settings_grid")
            .num_columns(2)
            .spacing([18.0, 10.0])
            .show(ui, |ui| {
                ui.label(lang.tr("连接模式", "Connection mode"));
                ui.horizontal_wrapped(|ui| {
                    for mode in [
                        PolicyMode::Auto,
                        PolicyMode::LowLatency,
                        PolicyMode::Throughput,
                    ] {
                        if ui
                            .selectable_value(
                                &mut backend.preferred.mode,
                                mode,
                                mode.label_i18n(lang),
                            )
                            .changed()
                        {
                            changed = true;
                        }
                    }
                });
                ui.end_row();

                ui.label(lang.tr("TCP 加速", "Split TCP"));
                ui.horizontal_wrapped(|ui| {
                    if ui.add(toggle(&mut backend.preferred.tcp_split)).changed() {
                        changed = true;
                    }
                    if backend.effective.tcp_split != backend.preferred.tcp_split {
                        ui.add_space(6.0);
                        ui.colored_label(
                            warn,
                            format!(
                                "{}: {}",
                                lang.tr("当前实际", "Effective"),
                                if backend.effective.tcp_split {
                                    lang.tr("开启", "On")
                                } else {
                                    lang.tr("关闭", "Off")
                                }
                            ),
                        );
                    }
                });
                ui.end_row();

                ui.label(lang.tr("双路冗余", "Dual-path redundancy"));
                ui.horizontal_wrapped(|ui| {
                    if ui.add(toggle(&mut backend.preferred.redundancy)).changed() {
                        changed = true;
                    }
                    if backend.effective.redundancy != backend.preferred.redundancy {
                        ui.add_space(6.0);
                        ui.colored_label(
                            warn,
                            format!(
                                "{}: {}",
                                lang.tr("当前实际", "Effective"),
                                if backend.effective.redundancy {
                                    lang.tr("开启", "On")
                                } else {
                                    lang.tr("关闭", "Off")
                                }
                            ),
                        );
                    }
                });
                ui.end_row();

                ui.label(lang.tr("硬件卸载", "Hardware offload"));
                let mut offload_on = !backend.preferred.disable_offload;
                ui.horizontal_wrapped(|ui| {
                    if ui.add(toggle(&mut offload_on)).changed() {
                        backend.preferred.disable_offload = !offload_on;
                        changed = true;
                    }
                    if backend.effective.disable_offload != backend.preferred.disable_offload {
                        ui.add_space(6.0);
                        ui.colored_label(
                            warn,
                            format!(
                                "{}: {}",
                                lang.tr("当前实际", "Effective"),
                                if backend.effective.disable_offload {
                                    lang.tr("禁用", "Disabled")
                                } else {
                                    lang.tr("启用", "Enabled")
                                }
                            ),
                        );
                    }
                });
                ui.end_row();

                ui.label(lang.tr("文件限速", "File rate limit"));
                ui.vertical(|ui| {
                    ui.spacing_mut().item_spacing.y = 6.0;
                    ui.horizontal_wrapped(|ui| {
                        let resp = ui.add(
                            egui::TextEdit::singleline(&mut backend.rate_input)
                                .desired_width(68.0)
                                .char_limit(6)
                                .hint_text(lang.tr("0=不限", "0=max"))
                                .font(egui::TextStyle::Monospace),
                        );
                        if resp.changed() {
                            backend.rate_input.retain(|c| c.is_ascii_digit());
                        }
                        if resp.lost_focus() && backend.rate_input.trim().is_empty() {
                            backend.rate_input = "0".to_owned();
                            changed = true;
                        }
                        egui::ComboBox::from_id_salt("ara_rate_unit_combo")
                            .selected_text(backend.rate_unit.label())
                            .width(66.0)
                            .show_ui(ui, |ui| {
                                if ui
                                    .selectable_value(
                                        &mut backend.rate_unit,
                                        RateUnit::Kib,
                                        "KiB/s",
                                    )
                                    .changed()
                                {
                                    changed = true;
                                }
                                if ui
                                    .selectable_value(
                                        &mut backend.rate_unit,
                                        RateUnit::Mib,
                                        "MiB/s",
                                    )
                                    .changed()
                                {
                                    changed = true;
                                }
                            });
                        if ui.button(lang.tr("应用", "Apply")).clicked()
                            || (resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)))
                        {
                            changed = true;
                        }
                        if let Some(err) = &backend.rate_error {
                            ui.colored_label(ui.visuals().error_fg_color, err);
                        } else if backend.effective.file_bytes_per_sec
                            != backend.preferred.file_bytes_per_sec
                        {
                            ui.colored_label(
                                warn,
                                format!(
                                    "{}: {}/s",
                                    lang.tr("当前实际", "Effective"),
                                    format_iec_bytes(backend.effective.file_bytes_per_sec)
                                ),
                            );
                        }
                    });
                });
                ui.end_row();
            });
    });

    if changed {
        backend.apply_policy(now);
    }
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

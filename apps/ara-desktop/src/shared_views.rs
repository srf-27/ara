//! Reusable native egui views & dialogs for Ara wired to `AppBackend`.

use std::path::PathBuf;

use egui::{Color32, RichText, Ui};
use egui_extras::{Column, TableBuilder};

use crate::backend::{AppBackend, AppScene, TransferAction};
use crate::egui_official::{p99_sparkline, path_bar, status_dot, toggle};
use crate::model::{
    PathKind, PolicyMode, RateUnit, SortColumn, TransferState, format_iec_bytes, format_loss_ppm,
    format_rate, format_room_code_grouped,
};
use crate::win_platform::open_folder_in_explorer;

pub fn daemon_status_indicator(ui: &mut Ui, backend: &AppBackend) {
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
    let mode_tag = if backend.demo_mode { " (演示)" } else { "" };
    #[cfg(not(feature = "test-harness"))]
    let mode_tag = "";
    ui.label(format!("{}{mode_tag}", backend.scene.label()));
}

pub fn room_code_pill_ui(ui: &mut Ui, backend: &mut AppBackend) {
    let now = ui.input(|i| i.time);
    let Some(room) = backend.room_name.clone() else {
        return;
    };
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 6.0;
        ui.strong(&room);
        if !backend.room_code.is_empty() {
            let grouped = format_room_code_grouped(&backend.room_code);
            if ui
                .small_button(format!("📋 {grouped}"))
                .on_hover_text("点击复制 6 位房间码")
                .clicked()
            {
                ui.ctx().copy_text(backend.room_code.clone());
                backend.notify("已复制房间码", now);
            }
            let is_fav = backend.prefs.is_favorite_room(&backend.room_code);
            let fav_btn = if is_fav { "★" } else { "☆" };
            if ui
                .small_button(fav_btn)
                .on_hover_text(if is_fav {
                    "取消收藏房间"
                } else {
                    "收藏该房间"
                })
                .clicked()
            {
                if is_fav {
                    backend.prefs.remove_favorite_room(&backend.room_code);
                    backend.notify("已取消收藏房间", now);
                } else {
                    let code = backend.room_code.clone();
                    backend.prefs.upsert_favorite_room(&room, &code, "");
                    backend.notify("已收藏当前房间", now);
                }
            }
        }
        if ui
            .small_button("🔑 通行密钥")
            .on_hover_text("生成/管理房间通行密钥")
            .clicked()
        {
            backend.passkey_modal_open = true;
            backend.refresh_room_passkeys();
        }
        if ui.small_button("离开").on_hover_text("返回大厅").clicked() {
            backend.leave_room(now);
        }
    });
}

pub fn frozen_banner_ui(ui: &mut Ui, backend: &mut AppBackend) {
    if !backend.scene.is_frozen() {
        return;
    }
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
                    ui.colored_label(color, "连接中断，正在重连（只读快照）");
                } else {
                    let msg = backend
                        .last_error
                        .as_deref()
                        .unwrap_or("服务连接异常（只读快照）");
                    ui.colored_label(color, format!("⚠ {msg}"));
                }
                if ui.button("重新连接").clicked() {
                    backend.reconnect(now);
                }
                if ui.button("断开").clicked() {
                    backend.disconnect(now);
                }
            });
        });
}

pub fn peer_filter_bar_ui(ui: &mut Ui, backend: &mut AppBackend) {
    ui.horizontal_wrapped(|ui| {
        ui.add(
            egui::TextEdit::singleline(&mut backend.search_query)
                .desired_width(190.0)
                .hint_text("搜索成员 / 虚拟地址 / ID"),
        );
        if !backend.search_query.is_empty() && ui.small_button("✕").clicked() {
            backend.search_query.clear();
        }

        let current_filter = backend.path_filter.map_or("全部路径", PathKind::label);
        egui::ComboBox::from_id_salt("ara_path_filter_combo")
            .selected_text(current_filter)
            .width(116.0)
            .show_ui(ui, |ui| {
                ui.selectable_value(&mut backend.path_filter, None, "全部路径");
                for kind in PathKind::ALL {
                    ui.selectable_value(&mut backend.path_filter, Some(kind), kind.label());
                }
            });

        #[cfg(feature = "test-harness")]
        if backend.demo_mode {
            let now = ui.input(|i| i.time);
            let mut stress = backend.stress_1024;
            if ui.checkbox(&mut stress, "1,024 节点").changed() {
                backend.toggle_stress_1024(stress, now);
            }
        }
    });
}

pub fn peer_table_ui(ui: &mut Ui, backend: &mut AppBackend, id_salt: &str) -> bool {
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

    ui.push_id(id_salt, |ui| {
        TableBuilder::new(ui)
            .striped(true)
            .resizable(true)
            .cell_layout(egui::Layout::left_to_right(egui::Align::Center))
            .sense(egui::Sense::click())
            .column(Column::initial(126.0).at_least(90.0).clip(true))
            .column(Column::initial(98.0).at_least(86.0).clip(true))
            .column(Column::initial(104.0).at_least(86.0).clip(true))
            .column(Column::initial(62.0).at_least(50.0))
            .column(Column::initial(54.0).at_least(46.0))
            .column(Column::initial(60.0).at_least(50.0))
            .column(Column::initial(58.0).at_least(48.0))
            .column(Column::remainder().at_least(96.0))
            .header(22.0, |mut header| {
                header.col(|ui| sort_header(ui, "成员", SortColumn::Member));
                header.col(|ui| {
                    ui.strong("虚拟地址");
                });
                header.col(|ui| sort_header(ui, "路径", SortColumn::Path));
                header.col(|ui| sort_header(ui, "延迟", SortColumn::Latency));
                header.col(|ui| sort_header(ui, "抖动", SortColumn::Jitter));
                header.col(|ui| sort_header(ui, "丢包", SortColumn::Loss));
                header.col(|ui| {
                    ui.strong("文件授权");
                });
                header.col(|ui| {
                    ui.strong("操作");
                });
            })
            .body(|body| {
                body.rows(24.0, indices.len(), |mut row| {
                    let peer = &backend.peers[indices[row.index()]];
                    let peer_id = peer.peer_id;
                    let vip = backend.peer_virtual_ip(peer);
                    let allow = backend.peer_allows_files(&peer_id);
                    let switch_note = backend.peer_switch_notes.get(&peer_id);
                    row.set_selected(backend.selected_peer_id == Some(peer_id));

                    row.col(|ui| {
                        ui.label(&peer.label);
                        if let Some(note) = switch_note {
                            ui.label(RichText::new("↻").color(ui.visuals().warn_fg_color))
                                .on_hover_text(note);
                        }
                    });
                    row.col(|ui| {
                        if ui
                            .add(egui::Button::new(RichText::new(&vip).monospace()).frame(false))
                            .on_hover_text("点击复制虚拟地址")
                            .clicked()
                        {
                            pending_copy_ip = Some(vip.clone());
                        }
                    });
                    row.col(|ui| {
                        status_dot(ui, peer.path.color(dark), 4.0);
                        ui.label(peer.path.label());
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
                            ui.colored_label(PathKind::Direct.color(dark), "已允许");
                        } else {
                            ui.weak("拒绝");
                        }
                    });
                    row.col(|ui| {
                        ui.add_enabled_ui(!frozen && peer.path != PathKind::Offline, |ui| {
                            if ui.small_button("发送").clicked() {
                                pending_send_file = Some(peer_id);
                            }
                        });
                        if ui.small_button("详情").clicked() {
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
                        ui.add_enabled_ui(!frozen && peer.path != PathKind::Offline, |ui| {
                            if ui.button("发送文件…").clicked() {
                                pending_send_file = Some(peer_id);
                                ui.close();
                            }
                        });
                        ui.add_enabled_ui(!frozen, |ui| {
                            let label = if allow {
                                "✓ 允许向我发送文件"
                            } else {
                                "允许向我发送文件"
                            };
                            if ui.button(label).clicked() {
                                pending_toggle_acl = Some(peer_id);
                                ui.close();
                            }
                        });
                        if ui.button("连接详情").clicked() {
                            backend.selected_peer_id = Some(peer_id);
                            open_inspector = true;
                            ui.close();
                        }
                        if ui.button("复制虚拟地址").clicked() {
                            pending_copy_ip = Some(vip);
                            ui.close();
                        }
                        if ui.button("复制节点 ID").clicked() {
                            pending_copy_hex = Some(peer.peer_hex.clone());
                            ui.close();
                        }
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
            .set_title("选择要发送的文件")
            .pick_file()
    {
        backend.send_file_path(id, path, now);
    }
    if let Some(ip) = pending_copy_ip {
        ui.ctx().copy_text(ip);
        backend.notify("已复制虚拟地址", now);
    }
    if let Some(hex) = pending_copy_hex {
        ui.ctx().copy_text(hex);
        backend.notify("已复制节点 ID", now);
    }

    open_inspector
}

pub fn peer_inspector_ui(ui: &mut Ui, backend: &mut AppBackend) {
    let now = ui.input(|i| i.time);
    let dark = ui.visuals().dark_mode;
    let frozen = backend.scene.is_frozen();

    let Some(peer_id) = backend.selected_peer_id else {
        ui.weak("未选择节点");
        return;
    };
    let Some(peer) = backend.peers.iter().find(|p| p.peer_id == peer_id).cloned() else {
        ui.weak("节点已离线");
        return;
    };
    let vip = backend.peer_virtual_ip(&peer);
    let allow = backend.peer_allows_files(&peer_id);
    let switch_note = backend.peer_switch_notes.get(&peer_id).cloned();

    ui.horizontal(|ui| {
        status_dot(ui, peer.path.color(dark), 5.0);
        ui.strong(&peer.label);
        ui.weak(format!("· path #{}", peer.path_id));
    });
    ui.separator();

    egui::Grid::new("peer_inspector_grid")
        .num_columns(2)
        .spacing([12.0, 6.0])
        .striped(true)
        .show(ui, |ui| {
            ui.label("虚拟地址");
            ui.horizontal(|ui| {
                ui.monospace(&vip);
                if ui.small_button("复制").clicked() {
                    ui.ctx().copy_text(vip.clone());
                    backend.notify("已复制虚拟地址", now);
                }
            });
            ui.end_row();

            ui.label("路径");
            ui.colored_label(peer.path.color(dark), peer.path.label());
            ui.end_row();

            ui.label("RTT / 抖动");
            if peer.path == PathKind::Offline {
                ui.weak("—");
            } else {
                ui.monospace(format!("{} ms / {} ms", peer.rtt_ms, peer.jitter_ms));
            }
            ui.end_row();

            ui.label("丢包");
            if peer.path == PathKind::Offline {
                ui.weak("—");
            } else {
                ui.monospace(format_loss_ppm(peer.loss_ppm));
            }
            ui.end_row();

            ui.label("节点 ID");
            ui.horizontal(|ui| {
                if peer.peer_hex.len() >= 64 {
                    ui.monospace(format!("{}…{}", &peer.peer_hex[..8], &peer.peer_hex[56..]));
                } else {
                    ui.monospace(&peer.peer_hex);
                }
                if ui.small_button("复制").clicked() {
                    ui.ctx().copy_text(peer.peer_hex.clone());
                    backend.notify("已复制节点 ID", now);
                }
            });
            ui.end_row();

            ui.label("文件授权");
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
    ui.horizontal(|ui| {
        ui.add_enabled_ui(!frozen && peer.path != PathKind::Offline, |ui| {
            if ui.button("发送文件…").clicked()
                && let Some(path) = rfd::FileDialog::new()
                    .set_title("选择要发送的文件")
                    .pick_file()
            {
                backend.send_file_path(peer_id, path, now);
            }
            if ui.button("Ping 测试").clicked() {
                backend.ping_peer(peer_id, now);
            }
        });
    });
    if let Some((rtt_ms, path_kind)) = backend.peer_ping_results.get(&peer_id).copied() {
        ui.add_space(4.0);
        ui.label(format!("最近 Ping：{rtt_ms} ms ({})", path_kind.label()));
    }
}

pub fn transfers_list_ui(ui: &mut Ui, backend: &mut AppBackend) {
    let now = ui.input(|i| i.time);
    let frozen = backend.scene.is_frozen();

    if backend.transfers.is_empty() {
        ui.weak("暂无传输任务");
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
                    ui.horizontal_wrapped(|ui| {
                        ui.strong(format!("{dir} {}", t.display_name));
                        ui.weak(format!("#{peer_short}"));
                        ui.label(format!("[{}]", t.state.label()));
                        if t.state == TransferState::Active {
                            ui.monospace(format_rate(t.bytes_per_sec));
                        }
                    });

                    let bar_text = format!(
                        "{} / {} ({:.0}% · {}/{} 块)",
                        format_iec_bytes(t.persisted),
                        format_iec_bytes(t.size),
                        frac * 100.0,
                        done_chunks,
                        total_chunks
                    );
                    ui.add(egui::ProgressBar::new(frac).text(bar_text));

                    ui.horizontal_wrapped(|ui| {
                        ui.add_enabled_ui(!frozen, |ui| match t.state {
                            TransferState::Offered => {
                                if ui.small_button("接受").clicked() {
                                    action_req = Some((t.transfer_id, TransferAction::Accept));
                                }
                                if ui.small_button("另存为…").clicked() {
                                    save_as_req = Some((t.transfer_id, t.display_name.clone()));
                                }
                                if ui.small_button("拒绝").clicked() {
                                    action_req = Some((t.transfer_id, TransferAction::Decline));
                                }
                            }
                            TransferState::Active => {
                                if ui.small_button("暂停").clicked() {
                                    action_req = Some((t.transfer_id, TransferAction::Pause));
                                }
                                if ui.small_button("取消").clicked() {
                                    if t.persisted > 0 {
                                        confirm_cancel_req = Some(t.transfer_id);
                                    } else {
                                        action_req = Some((t.transfer_id, TransferAction::Cancel));
                                    }
                                }
                            }
                            TransferState::Paused => {
                                if ui.small_button("继续").clicked() {
                                    action_req = Some((t.transfer_id, TransferAction::Resume));
                                }
                                if ui.small_button("取消").clicked() {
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
                                    "✓ 校验通过",
                                );
                                if ui.small_button("📂 打开所在文件夹").clicked() {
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
                                ui.weak("已取消");
                            }
                            TransferState::Failed => {
                                ui.colored_label(ui.visuals().error_fg_color, "失败");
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
            .set_title("选择保存位置")
            .set_file_name(&default_name)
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
    let dark = ui.visuals().dark_mode;
    ui.horizontal(|ui| {
        ui.strong("P99 延迟趋势");
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            ui.monospace(format!("seq #{}", backend.sequence));
        });
    });
    p99_sparkline(ui, &backend.p99_history, 110.0);

    ui.add_space(8.0);
    ui.strong("路径分布");
    let counts = backend.path_counts();
    let total = backend.peers.len();
    for kind in PathKind::ALL {
        path_bar(
            ui,
            kind.label(),
            counts[kind as usize],
            total,
            kind.color(dark),
        );
    }

    ui.add_space(8.0);
    ui.strong("路径切换记录");
    if backend.path_changes.is_empty() {
        ui.weak("暂无记录");
    } else {
        egui::Grid::new("path_changes_grid")
            .num_columns(3)
            .striped(true)
            .spacing([10.0, 4.0])
            .show(ui, |ui| {
                for ch in backend.path_changes.iter().take(6) {
                    ui.monospace(format!("#{}", ch.sequence % 10_000));
                    ui.label(&ch.peer_label);
                    ui.horizontal(|ui| {
                        ui.colored_label(ch.from.color(dark), ch.from.label());
                        ui.label("→");
                        ui.colored_label(ch.to.color(dark), ch.to.label());
                    });
                    ui.end_row();
                }
            });
    }
}

pub fn settings_form_ui(ui: &mut Ui, backend: &mut AppBackend) {
    let now = ui.input(|i| i.time);
    let frozen = backend.scene.is_frozen();
    let warn = ui.visuals().warn_fg_color;
    let mut changed = false;

    ui.add_enabled_ui(!frozen, |ui| {
        egui::Grid::new("ara_settings_grid")
            .num_columns(2)
            .spacing([18.0, 10.0])
            .show(ui, |ui| {
                ui.label("连接模式");
                ui.horizontal(|ui| {
                    for mode in [
                        PolicyMode::Auto,
                        PolicyMode::LowLatency,
                        PolicyMode::Throughput,
                    ] {
                        if ui
                            .selectable_value(&mut backend.preferred.mode, mode, mode.label())
                            .changed()
                        {
                            changed = true;
                        }
                    }
                });
                ui.end_row();

                ui.label("TCP 加速");
                ui.horizontal(|ui| {
                    if ui.add(toggle(&mut backend.preferred.tcp_split)).changed() {
                        changed = true;
                    }
                    if backend.effective.tcp_split != backend.preferred.tcp_split {
                        ui.add_space(6.0);
                        ui.add(
                            egui::Label::new(
                                RichText::new(format!(
                                    "当前实际：{}",
                                    if backend.effective.tcp_split {
                                        "开启"
                                    } else {
                                        "关闭"
                                    }
                                ))
                                .color(warn),
                            )
                            .wrap_mode(egui::TextWrapMode::Extend),
                        );
                    }
                });
                ui.end_row();

                ui.label("双路冗余");
                ui.horizontal(|ui| {
                    if ui.add(toggle(&mut backend.preferred.redundancy)).changed() {
                        changed = true;
                    }
                    if backend.effective.redundancy != backend.preferred.redundancy {
                        ui.add_space(6.0);
                        ui.add(
                            egui::Label::new(
                                RichText::new(format!(
                                    "当前实际：{}",
                                    if backend.effective.redundancy {
                                        "开启"
                                    } else {
                                        "关闭"
                                    }
                                ))
                                .color(warn),
                            )
                            .wrap_mode(egui::TextWrapMode::Extend),
                        );
                    }
                });
                ui.end_row();

                ui.label("硬件卸载");
                let mut offload_on = !backend.preferred.disable_offload;
                ui.horizontal(|ui| {
                    if ui.add(toggle(&mut offload_on)).changed() {
                        backend.preferred.disable_offload = !offload_on;
                        changed = true;
                    }
                    if backend.effective.disable_offload != backend.preferred.disable_offload {
                        ui.add_space(6.0);
                        ui.add(
                            egui::Label::new(
                                RichText::new(format!(
                                    "当前实际：{}",
                                    if backend.effective.disable_offload {
                                        "禁用"
                                    } else {
                                        "启用"
                                    }
                                ))
                                .color(warn),
                            )
                            .wrap_mode(egui::TextWrapMode::Extend),
                        );
                    }
                });
                ui.end_row();

                ui.label("文件限速");
                ui.vertical(|ui| {
                    ui.spacing_mut().item_spacing.y = 6.0;
                    ui.horizontal_wrapped(|ui| {
                        let resp = ui.add(
                            egui::TextEdit::singleline(&mut backend.rate_input)
                                .desired_width(68.0)
                                .char_limit(6)
                                .hint_text("0=不限")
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
                        if ui.button("应用").clicked()
                            || (resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)))
                        {
                            changed = true;
                        }
                        if let Some(err) = &backend.rate_error {
                            ui.add(
                                egui::Label::new(
                                    RichText::new(err).color(ui.visuals().error_fg_color),
                                )
                                .wrap_mode(egui::TextWrapMode::Extend),
                            );
                        } else if backend.effective.file_bytes_per_sec
                            != backend.preferred.file_bytes_per_sec
                        {
                            ui.add(
                                egui::Label::new(
                                    RichText::new(format!(
                                        "当前实际：{}/s",
                                        format_iec_bytes(backend.effective.file_bytes_per_sec)
                                    ))
                                    .color(warn),
                                )
                                .wrap_mode(egui::TextWrapMode::Extend),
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
    let now = ctx.input(|i| i.time);

    if *create_room_open {
        let mut open = *create_room_open;
        egui::Window::new("创建房间")
            .open(&mut open)
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
            .show(ctx, |ui| {
                egui::Grid::new("create_room_modal_grid")
                    .num_columns(2)
                    .spacing([10.0, 8.0])
                    .show(ui, |ui| {
                        ui.label("房间名称");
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
                    if ui.button("创建").clicked() && backend.create_room(now) {
                        *create_room_open = false;
                    }
                    if ui.button("取消").clicked() {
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
        egui::Window::new("确认取消传输")
            .open(&mut open)
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
            .show(ctx, |ui| {
                ui.label("该任务已写入部分数据，确认取消？");
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    if ui
                        .button(RichText::new("确认取消").color(ui.visuals().error_fg_color))
                        .clicked()
                    {
                        backend.apply_transfer_action(tid, TransferAction::Cancel, now);
                        backend.pending_cancel_transfer = None;
                    }
                    if ui.button("继续传输").clicked() {
                        backend.pending_cancel_transfer = None;
                    }
                });
            });
        if !open {
            backend.pending_cancel_transfer = None;
        }
    }
}

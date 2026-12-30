use egui::{RichText, Ui};
use egui_extras::{Column, TableBuilder};

use crate::backend::AppBackend;
use crate::egui_official::{click_to_copy, status_dot, toggle};
use crate::model::{PathKind, SortColumn, format_loss_ppm};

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
    let can_edit_acl = !frozen && (backend.is_room_owner || backend.is_demo_mode());
    let local_allow_files = backend.local_allow_files;

    let mut open_inspector = false;
    let mut pending_toggle_acl: Option<[u8; 32]> = None;
    let mut pending_toggle_net_acl: Option<[u8; 32]> = None;
    let mut pending_send_file: Option<[u8; 32]> = None;
    let mut pending_send_folder: Option<[u8; 32]> = None;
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
                ui.set_min_width(720.0);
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
                            let net_allowed = backend.peer_network_allowed(&peer_id);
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
                                        if ui
                                            .button(lang.tr("发送文件夹…", "Send folder…"))
                                            .clicked()
                                        {
                                            pending_send_folder = Some(peer_id);
                                            ui.close();
                                        }
                                    },
                                );
                                let self_label = if local_allow_files {
                                    lang.tr("本机接收授权：已允许", "Self receive: Allow")
                                } else {
                                    lang.tr("本机接收授权：拒绝", "Self receive: Deny")
                                };
                                ui.weak(self_label);
                                if can_edit_acl {
                                    let label = if allow {
                                        lang.tr(
                                            "✓ 允许该节点接收文件",
                                            "✓ Allow peer to receive files",
                                        )
                                    } else {
                                        lang.tr("允许该节点接收文件", "Allow peer to receive files")
                                    };
                                    if ui.button(label).clicked() {
                                        pending_toggle_acl = Some(peer_id);
                                        ui.close();
                                    }
                                    let net_label = if net_allowed {
                                        lang.tr("✓ 允许网络互通", "✓ Allow network traffic")
                                    } else {
                                        lang.tr("允许网络互通", "Allow network traffic")
                                    };
                                    if ui.button(net_label).clicked() {
                                        pending_toggle_net_acl = Some(peer_id);
                                        ui.close();
                                    }
                                } else {
                                    let label = if allow {
                                        lang.tr("对方接收授权：已允许", "Peer receive: Allow")
                                    } else {
                                        lang.tr("对方接收授权：拒绝", "Peer receive: Deny")
                                    };
                                    ui.weak(label);
                                }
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
    if let Some(id) = pending_toggle_net_acl {
        backend.toggle_peer_network_acl(id, now);
    }
    if let Some(id) = pending_send_file
        && let Some(paths) = rfd::FileDialog::new()
            .set_title(lang.tr("选择要发送的文件", "Select files to send"))
            .pick_files()
    {
        backend.enqueue_send_files(id, paths, now);
    }
    if let Some(id) = pending_send_folder
        && let Some(dir) = rfd::FileDialog::new()
            .set_title(lang.tr("选择要发送的文件夹", "Select folder to send"))
            .pick_folder()
    {
        backend.send_folder_path(id, dir, now);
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
    let Some(peer) = backend.peers.iter().find(|p| p.peer_id == peer_id) else {
        ui.weak(lang.tr("节点已离线", "Peer offline or left"));
        return;
    };
    let vip = backend.peer_virtual_ip(peer);
    let allow = backend.peer_allows_files(&peer_id);
    let net_allowed = backend.peer_network_allowed(&peer_id);
    let switch_note = backend.peer_switch_notes.get(&peer_id).map(String::as_str);
    let last_ping = backend.peer_ping_results.get(&peer_id).copied();
    let mut copied_toast: Option<&str> = None;
    let mut do_toggle_acl = false;
    let mut do_toggle_net_acl = false;
    let mut do_send_file = false;
    let mut do_send_folder = false;
    let mut do_ping = false;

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
                        copied_toast = Some(lang.tr("已复制虚拟地址", "Copied virtual IP"));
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
                        copied_toast = Some(lang.tr("已复制节点 ID", "Copied peer ID"));
                    }
                    ui.end_row();

                    ui.label(lang.tr("本机文件授权", "Self file access"));
                    if backend.local_allow_files {
                        ui.colored_label(PathKind::Direct.color(dark), lang.tr("已允许", "Allow"));
                    } else {
                        ui.weak(lang.tr("拒绝", "Deny"));
                    }
                    ui.end_row();

                    ui.label(lang.tr("节点文件授权", "Peer file access"));
                    let can_edit_acl = !frozen && (backend.is_room_owner || backend.is_demo_mode());
                    let mut allow_mut = allow;
                    ui.add_enabled_ui(can_edit_acl, |ui| {
                        if ui.add(toggle(&mut allow_mut)).changed() {
                            do_toggle_acl = true;
                        }
                    });
                    ui.end_row();

                    ui.label(lang.tr("允许网络互通", "Allow network"));
                    let mut net_mut = net_allowed;
                    ui.add_enabled_ui(can_edit_acl, |ui| {
                        if ui.add(toggle(&mut net_mut)).changed() {
                            do_toggle_net_acl = true;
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
                    if ui.button(lang.tr("发送文件…", "Send file…")).clicked() {
                        do_send_file = true;
                    }
                    if ui.button(lang.tr("发送文件夹…", "Send folder…")).clicked() {
                        do_send_folder = true;
                    }
                    if ui.button(lang.tr("Ping 测试", "Ping")).clicked() {
                        do_ping = true;
                    }
                });
            });
            if let Some((rtt_ms, path_kind)) = last_ping {
                ui.add_space(4.0);
                ui.label(format!(
                    "{}: {rtt_ms} ms ({})",
                    lang.tr("最近 Ping", "Last ping"),
                    path_kind.label_i18n(lang)
                ));
            }
        });

    if let Some(msg) = copied_toast {
        backend.notify(msg, now);
    }
    if do_toggle_acl {
        backend.toggle_peer_acl(peer_id, now);
    }
    if do_toggle_net_acl {
        backend.toggle_peer_network_acl(peer_id, now);
    }
    if do_send_file
        && let Some(paths) = rfd::FileDialog::new()
            .set_title(lang.tr("选择要发送的文件", "Select files to send"))
            .pick_files()
    {
        backend.enqueue_send_files(peer_id, paths, now);
    }
    if do_send_folder
        && let Some(dir) = rfd::FileDialog::new()
            .set_title(lang.tr("选择要发送的文件夹", "Select folder to send"))
            .pick_folder()
    {
        backend.send_folder_path(peer_id, dir, now);
    }
    if do_ping {
        backend.ping_peer(peer_id, now);
    }
}

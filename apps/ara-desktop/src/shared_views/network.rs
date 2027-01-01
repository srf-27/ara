use egui::Ui;

use crate::backend::AppBackend;
use crate::egui_official::{p99_sparkline, path_bar, toggle};
use crate::model::{PathKind, PolicyMode, RateUnit, format_iec_bytes, format_rate};

fn fmt_opt_ms(v: Option<u32>) -> String {
    v.map_or_else(|| "—".to_owned(), |n| format!("{n} ms"))
}

fn fmt_opt_pct_ppm(v: Option<u32>) -> String {
    v.map_or_else(
        || "—".to_owned(),
        |ppm| format!("{:.2}%", ppm as f64 / 10_000.0),
    )
}

pub fn quality_monitor_ui(ui: &mut Ui, backend: &AppBackend) {
    let lang = backend.language();
    let dark = ui.visuals().dark_mode;
    egui::ScrollArea::vertical()
        .id_salt("ara_quality_scroll")
        .auto_shrink([false, false])
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.strong(lang.tr("探测 RTT P99 趋势", "Probe RTT P99"));
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.monospace(format!("seq #{}", backend.sequence));
                });
            });
            p99_sparkline(ui, &backend.p99_history, 110.0);

            if let Some(m) = &backend.metrics {
                ui.add_space(6.0);
                egui::Grid::new("ara_calibrated_metrics_grid")
                    .num_columns(2)
                    .spacing([12.0, 3.0])
                    .show(ui, |ui| {
                        ui.weak(lang.tr("探测 RTT (P50/P95/P99)", "Probe RTT (P50/P95/P99)"));
                        ui.monospace(format!(
                            "{} / {} / {} (n={}, timeout={})",
                            fmt_opt_ms(m.probe_rtt_p50_ms),
                            fmt_opt_ms(m.probe_rtt_p95_ms),
                            fmt_opt_ms(m.probe_rtt_p99_ms),
                            m.probe_sample_count,
                            fmt_opt_pct_ppm(m.probe_timeout_rate_ppm),
                        ));
                        ui.end_row();

                        ui.weak(lang.tr("节点 RTT 分布 (P50/P95/P99)", "Node RTT dist"));
                        ui.monospace(format!(
                            "{} / {} / {} (nodes={})",
                            fmt_opt_ms(m.node_rtt_p50_ms),
                            fmt_opt_ms(m.node_rtt_p95_ms),
                            fmt_opt_ms(m.node_rtt_p99_ms),
                            m.node_rtt_count,
                        ));
                        ui.end_row();

                        ui.weak(lang.tr("应用有效 TX / RX", "App payload TX / RX"));
                        ui.monospace(format!(
                            "{} / {}",
                            format_rate(m.app_tx_bps),
                            format_rate(m.app_rx_bps),
                        ));
                        ui.end_row();

                        ui.weak(lang.tr("隧道 TX / RX", "Tunnel TX / RX"));
                        ui.monospace(format!(
                            "{} / {}",
                            format_rate(m.tunnel_tx_bps),
                            format_rate(m.tunnel_rx_bps),
                        ));
                        ui.end_row();

                        ui.weak(lang.tr("线路 TX / RX", "Wire TX / RX"));
                        ui.monospace(format!(
                            "{} / {}",
                            format_rate(m.wire_tx_bps),
                            format_rate(m.wire_rx_bps),
                        ));
                        ui.end_row();

                        ui.weak(lang.tr(
                            "开销 (丢包字节/冗余/分片/封装/中继)",
                            "Overhead (lost/red/frag/enc/relay)",
                        ));
                        ui.monospace(format!(
                            "{} / {} / {} / {} / {}",
                            format_iec_bytes(m.retransmit_bytes),
                            format_iec_bytes(m.redundancy_bytes),
                            format_iec_bytes(m.fragment_overhead_bytes),
                            format_iec_bytes(m.encapsulation_overhead_bytes),
                            format_iec_bytes(m.relay_egress_bytes),
                        ));
                        ui.end_row();

                        ui.weak(lang.tr("丢包 (传输/未交付/过期)", "Loss (tx/undeliv/exp)"));
                        ui.monospace(format!(
                            "{} / {} / {}",
                            fmt_opt_pct_ppm(m.transport_loss_ppm),
                            fmt_opt_pct_ppm(m.app_undelivered_ppm),
                            m.expired_drop_packets,
                        ));
                        ui.end_row();
                    });
            }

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

                ui.label(lang.tr("局域网发现", "LAN discovery"));
                let lan_supported =
                    backend.is_demo_mode() || backend.daemon_ipc_range.is_some_and(|r| r.max >= 3);
                let lan_enabled = !frozen && backend.room_name.is_some() && lan_supported;
                let mut lan_on = backend.lan_discovery_enabled;
                ui.horizontal_wrapped(|ui| {
                    ui.add_enabled_ui(lan_enabled, |ui| {
                        if ui.add(toggle(&mut lan_on)).changed() {
                            backend.set_lan_discovery(lan_on, now);
                        }
                    });
                    if backend.room_name.is_none() {
                        ui.weak(lang.tr("加入房间后可开启", "Join a room to enable"));
                    } else if !lan_supported {
                        ui.weak(lang.tr("需升级守护进程 (IPC v3)", "Requires daemon IPC v3"));
                    } else {
                        ui.weak(lang.tr(
                            "仅对当前房间生效，切房/退房后自动关闭（端口与 mDNS 偏好会保存）",
                            "Per-room only; resets off on room leave/switch (ports & mDNS prefs persist)",
                        ));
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

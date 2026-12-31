use egui::{Align, Color32, Layout, Rect, RichText, Sense, Stroke, Ui, pos2, vec2};

use crate::ara_logo::paint_ara_logo;
use crate::backend::{UpdatePhase, UpdateUiState};
use crate::egui_official::hover_easter_label;
use crate::model::PathKind;
use crate::win_platform::open_external_url;

use super::AraWorkbenchApp;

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

impl AraWorkbenchApp {
    pub(super) fn about_window_ui(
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
                                if self.backend.major_update_available() {
                                    ui.colored_label(ui.visuals().warn_fg_color, lang.tr("大版本升级可能导致数据丢失，请先备份。", "Major upgrade may cause data loss. Back up first."));
                                }
                                let update_state = self.backend.update_snapshot();
                                let busy = matches!(
                                    update_state,
                                    UpdateUiState::Checking | UpdateUiState::Updating { .. }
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
                                        crate::egui_official::spinner(ui);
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
                                                format!("View v{version}")
                                            } else {
                                                format!("查看更新 v{version}")
                                            })
                                            .on_hover_text(notes)
                                            .clicked()
                                        {
                                            self.update_modal_open = true;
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
                                    UpdateUiState::Updating {
                                        version,
                                        phase,
                                        downloaded_bytes,
                                        total_bytes,
                                        ..
                                    } => {
                                        let label = match phase {
                                            UpdatePhase::Downloading => {
                                                let pct = if total_bytes > 0 {
                                                    (downloaded_bytes as f32 / total_bytes as f32
                                                        * 100.0)
                                                        .clamp(0.0, 100.0)
                                                } else {
                                                    0.0
                                                };
                                                format!("v{version} · {pct:.0}%")
                                            }
                                            UpdatePhase::Verifying => {
                                                format!(
                                                    "v{version} · {}",
                                                    lang.tr("校验中", "Verifying")
                                                )
                                            }
                                            UpdatePhase::Installing => {
                                                format!(
                                                    "v{version} · {}",
                                                    lang.tr("安装中", "Installing")
                                                )
                                            }
                                        };
                                        if ui.small_button(label).clicked() {
                                            self.update_modal_open = true;
                                        }
                                    }
                                    UpdateUiState::Error { message, .. } => {
                                        ui.colored_label(ui.visuals().error_fg_color, message);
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
                                ui.spacing_mut().item_spacing.x = 0.0;
                                let color = ui.visuals().selection.stroke.color;
                                if lang.is_en() {
                                    ui.label(RichText::new("Repos we ").strong().color(color));
                                    hover_easter_label(
                                        ui,
                                        "about_hover_chao",
                                        "learned from",
                                        "stole(",
                                        color,
                                    );
                                } else {
                                    hover_easter_label(
                                        ui,
                                        "about_hover_chao",
                                        "借鉴",
                                        "抄(",
                                        color,
                                    );
                                    ui.label(RichText::new("的仓库").strong().color(color));
                                }
                            });
                            ui.add_space(6.0);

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

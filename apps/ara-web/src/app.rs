//! `egui.rs`-style full-viewport workbench showcasing Ara in WebAssembly and native preview.

use egui::{
    Align, Color32, CursorIcon, Layout, Pos2, Rect, RichText, Sense, Stroke, Ui, pos2, vec2,
};

use crate::i18n::{Lang, detect_initial_lang};
use crate::logo::{paint_emblem, paint_wordmark};
use crate::sim::{ActivePath, NetSim};

const GITHUB_URL: &str = "https://github.com/srf-27/ara";
const RELEASES_URL: &str = "https://github.com/srf-27/ara/releases/latest";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ActiveTab {
    Overview,
    Lab,
    Architecture,
    Download,
}

pub struct AraWebApp {
    lang: Lang,
    tab: ActiveTab,
    sim: NetSim,
    win_lab: bool,
    win_peers: bool,
    win_transfer: bool,
    win_quality: bool,
    win_passkey: bool,
    win_download: bool,
    win_about: bool,
    organize_pending: bool,
    last_time: f64,
}

impl AraWebApp {
    pub fn new(_ctx: &egui::Context) -> Self {
        Self {
            lang: detect_initial_lang(),
            tab: ActiveTab::Overview,
            sim: NetSim::default(),
            win_lab: true,
            win_peers: false,
            win_transfer: false,
            win_quality: false,
            win_passkey: false,
            win_download: false,
            win_about: false,
            organize_pending: false,
            last_time: 0.0,
        }
    }

    pub fn draw_ui(&mut self, ui: &mut Ui) {
        let ctx = ui.ctx().clone();
        let now = ui.input(|i| i.time);
        let dt = if self.last_time <= 0.0 {
            0.016
        } else {
            ((now - self.last_time) as f32).clamp(0.0, 0.1)
        };
        self.last_time = now;
        self.sim.step(now, dt);
        if self.win_lab || self.win_quality || self.win_transfer || self.tab == ActiveTab::Lab {
            ctx.request_repaint_after(std::time::Duration::from_millis(40));
        }

        let screen = ui.max_rect();
        egui::Panel::top("ara_web_topbar")
            .exact_size(40.0)
            .show(ui, |ui| self.top_bar(ui));

        let show_dock = screen.width() >= 760.0;
        if show_dock {
            egui::Panel::right("ara_web_dock")
                .resizable(false)
                .exact_size(204.0)
                .show(ui, |ui| self.right_dock(ui, &ctx));
        }

        egui::CentralPanel::default().show(ui, |ui| {
            egui::ScrollArea::vertical()
                .id_salt("ara_web_center_scroll")
                .auto_shrink([false, false])
                .show(ui, |ui| match self.tab {
                    ActiveTab::Overview => self.overview_page(ui),
                    ActiveTab::Lab => self.lab_controls_and_canvas(ui, 300.0),
                    ActiveTab::Architecture => self.architecture_page(ui),
                    ActiveTab::Download => self.download_page(ui),
                });
        });

        let workspace = Rect::from_min_max(
            pos2(screen.left(), (screen.top() + 40.0).min(screen.bottom())),
            pos2(
                if show_dock {
                    (screen.right() - 204.0).max(screen.left() + 260.0)
                } else {
                    screen.right()
                },
                screen.bottom(),
            ),
        );
        self.floating_windows(&ctx, workspace);
    }

    fn top_bar(&mut self, ui: &mut Ui) {
        let lang = self.lang;
        ui.horizontal_centered(|ui| {
            ui.spacing_mut().item_spacing.x = 8.0;
            paint_wordmark(ui, 92.0);
            ui.separator();

            ui.selectable_value(
                &mut self.tab,
                ActiveTab::Overview,
                lang.tr("概览", "Overview"),
            );
            ui.selectable_value(
                &mut self.tab,
                ActiveTab::Lab,
                lang.tr("弱网实验室", "Net Lab"),
            );
            ui.selectable_value(
                &mut self.tab,
                ActiveTab::Architecture,
                lang.tr("架构", "Architecture"),
            );
            ui.selectable_value(
                &mut self.tab,
                ActiveTab::Download,
                lang.tr("下载", "Download"),
            );

            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                ui.hyperlink_to(lang.tr("发行版", "Releases"), RELEASES_URL);
                ui.hyperlink_to("GitHub", GITHUB_URL);
                ui.separator();
                if ui.small_button(lang.button_label()).clicked() {
                    self.lang = self.lang.toggle();
                }
                egui::widgets::global_theme_preference_buttons(ui);
            });
        });
    }

    fn right_dock(&mut self, ui: &mut Ui, ctx: &egui::Context) {
        let lang = self.lang;
        ui.add_space(6.0);
        ui.vertical_centered(|ui| {
            ui.strong(lang.tr("交互窗口", "Interactive Windows"));
        });
        ui.separator();

        ui.toggle_value(
            &mut self.win_lab,
            lang.tr("📡 弱网拓扑实验室", "📡 Weak-Net Lab"),
        );
        ui.toggle_value(
            &mut self.win_peers,
            lang.tr("👥 房间成员表", "👥 Room Peers"),
        );
        ui.toggle_value(
            &mut self.win_transfer,
            lang.tr("📦 多流文件传输", "📦 Multi-Stream File"),
        );
        ui.toggle_value(
            &mut self.win_quality,
            lang.tr("📈 链路质量 P99", "📈 Link Quality P99"),
        );
        ui.toggle_value(
            &mut self.win_passkey,
            lang.tr("🔑 30m 通行密钥", "🔑 30m Passkey"),
        );
        ui.toggle_value(
            &mut self.win_download,
            lang.tr("⬇ 快速下载", "⬇ Quick Download"),
        );
        ui.toggle_value(&mut self.win_about, lang.tr("ℹ 关于 Ara", "ℹ About Ara"));

        ui.separator();
        if ui
            .add_sized(
                [ui.available_width(), 24.0],
                egui::Button::new(lang.tr("整理窗口", "Organize")),
            )
            .clicked()
        {
            ctx.memory_mut(|m| m.reset_areas());
            self.organize_pending = true;
        }
        if ui
            .add_sized(
                [ui.available_width(), 24.0],
                egui::Button::new(lang.tr("全部关闭", "Close all")),
            )
            .clicked()
        {
            self.win_lab = false;
            self.win_peers = false;
            self.win_transfer = false;
            self.win_quality = false;
            self.win_passkey = false;
            self.win_download = false;
            self.win_about = false;
        }
        ui.add_space(10.0);
        ui.weak(lang.tr(
            "本页面由 Rust + eframe + egui 编译为 WebAssembly 直接运行于浏览器。",
            "This entire site runs in WebAssembly, built with Rust + eframe + egui.",
        ));
    }

    fn overview_page(&mut self, ui: &mut Ui) {
        let lang = self.lang;
        ui.add_space(8.0);
        ui.horizontal_wrapped(|ui| {
            paint_emblem(ui, 56.0);
            ui.add_space(10.0);
            ui.vertical(|ui| {
                ui.heading(RichText::new("Ara").size(28.0));
                ui.label(lang.tr(
                    "面向弱网环境的纯 Rust 覆盖网络与点对点多流文件传输套件",
                    "Pure Rust overlay networking & multi-stream P2P file transfer for weak networks",
                ));
                ui.horizontal_wrapped(|ui| {
                    if ui
                        .button(lang.tr("⬇ 下载最新版本", "⬇ Download latest"))
                        .clicked()
                    {
                        self.tab = ActiveTab::Download;
                    }
                    if ui
                        .button(lang.tr("📡 打开弱网实验室", "📡 Open Net Lab"))
                        .clicked()
                    {
                        self.win_lab = true;
                    }
                    ui.hyperlink_to("GitHub ↗", GITHUB_URL);
                });
            });
        });

        ui.add_space(12.0);
        ui.separator();

        let cards = [
            (
                lang.tr("零 WebView 原生桌面", "Zero-WebView Native UI"),
                lang.tr(
                    "与本页同款 eframe + egui 打造，低权限窗口、中英热切换、点击即复制与 1,024+ 节点虚拟表。",
                    "Same eframe + egui engine as this site: low-privilege UI, live ZH/EN switch, click-to-copy, 1,024+ peer table.",
                ),
            ),
            (
                lang.tr("Desktop ↔ CLI 共享内核", "Shared Kernel & CLI"),
                lang.tr(
                    "ara-client daemon 作为单一共享内核，桌面与命令行免填 PID 自动连接并实时同步。",
                    "ara-client daemon serves both GUI and CLI over one user-scoped pipe/socket with auto-discovery.",
                ),
            ),
            (
                lang.tr("四级弱网多路径降级", "4-Tier Weak-Net Fallback"),
                lang.tr(
                    "mTLS 1.3 QUIC 直连 → UDP 加密中继 → R1→R2 双中继 → TCP 443 透明桥接。",
                    "Direct mTLS 1.3 QUIC → UDP Relay → Dual-Hop R1→R2 → TCP 443 transparent bridge.",
                ),
            ),
            (
                lang.tr("集中通行密钥 (30m 链接)", "Control Passkeys (30m URL)"),
                lang.tr(
                    "通行密钥仅由 ara-control 生成，支持临时 30 分钟下载链接，拖入 .arakey 即可接入。",
                    "Passkeys are minted solely by ara-control with 30-min download links; drop .arakey to connect.",
                ),
            ),
        ];

        ui.horizontal_wrapped(|ui| {
            for (title, body) in cards {
                egui::Frame::group(ui.style())
                    .inner_margin(egui::Margin::same(12))
                    .show(ui, |ui| {
                        ui.set_width(250.0);
                        ui.strong(title);
                        ui.add_space(4.0);
                        ui.add(egui::Label::new(body).wrap());
                    });
            }
        });

        ui.add_space(12.0);
        ui.weak(lang.tr(
            "提示：拖动右侧「交互窗口」中的任意浮窗，或在「弱网实验室」调整丢包 / NAT / UDP 封锁查看实时路径切换。",
            "Tip: Drag floating windows from the right dock or tweak loss / NAT / UDP blocking to watch live path failover.",
        ));
    }

    fn lab_controls_and_canvas(&mut self, ui: &mut Ui, height: f32) {
        let lang = self.lang;
        let path = self.sim.active_path();
        ui.horizontal_wrapped(|ui| {
            ui.add(
                egui::Slider::new(&mut self.sim.packet_loss_pct, 0.0..=30.0)
                    .text(lang.tr("丢包 %", "Loss %")),
            );
            ui.add(
                egui::Slider::new(&mut self.sim.base_rtt_ms, 5.0..=250.0)
                    .text(lang.tr("基础 RTT ms", "Base RTT ms")),
            );
            ui.checkbox(
                &mut self.sim.symmetric_nat,
                lang.tr("对称 NAT", "Symmetric NAT"),
            );
            ui.checkbox(
                &mut self.sim.cross_region,
                lang.tr("跨区域", "Cross-region"),
            );
            ui.checkbox(
                &mut self.sim.block_udp,
                lang.tr("封锁 UDP/QUIC", "Block UDP/QUIC"),
            );
            ui.checkbox(&mut self.sim.redundancy, lang.tr("双路冗余", "Redundancy"));
        });
        ui.horizontal_wrapped(|ui| {
            ui.label(lang.tr("当前路径：", "Active path:"));
            ui.colored_label(path.color(), path.label(lang));
            ui.separator();
            ui.monospace(format!("P99 ≈ {:.0} ms", self.sim.effective_rtt_ms()));
            ui.separator();
            ui.monospace(format!(
                "C6 v2 ≈ {:.1} MiB/s",
                self.sim.effective_throughput_mibs()
            ));
        });
        ui.add_space(6.0);
        paint_topology(ui, &self.sim, lang, height);
    }

    fn architecture_page(&mut self, ui: &mut Ui) {
        let lang = self.lang;
        ui.heading(lang.tr("系统架构", "Architecture"));
        ui.add_space(6.0);
        ui.label(lang.tr(
            "桌面端与 CLI 共享同一本机内核进程 ara-client daemon；控制面 ara-control 负责签名快照与 30 分钟通行密钥下载链接；数据面支持直连、UDP 加密中继与 TCP 443 透明桥接。",
            "Desktop and CLI share one local ara-client daemon kernel; ara-control issues signed snapshots and 30m passkey download links; data plane seamlessly falls back across QUIC, UDP relay, and TCP 443 bridge.",
        ));
        ui.add_space(10.0);
        paint_topology(ui, &self.sim, lang, 260.0);
        ui.add_space(10.0);
        egui::Grid::new("ara_arch_table")
            .num_columns(2)
            .striped(true)
            .spacing([18.0, 6.0])
            .show(ui, |ui| {
                for (bin, desc) in [
                    (
                        "ara-desktop",
                        lang.tr(
                            "原生 eframe + egui 窗口外壳（低权限、中英热切换、托盘）",
                            "Native eframe + egui GUI shell (low privilege, ZH/EN, tray)",
                        ),
                    ),
                    (
                        "ara-client",
                        lang.tr(
                            "共享本机内核 (daemon) 与无头 CLI (status/ping/netcheck/send/file)",
                            "Shared local daemon kernel & CLI (status/ping/netcheck/send/file)",
                        ),
                    ),
                    (
                        "ara-control",
                        lang.tr(
                            "控制面、Ed25519 防回滚快照与 30 分钟 .arakey 限时下载链接",
                            "Control plane, signed snapshots & 30m .arakey download URLs",
                        ),
                    ),
                    (
                        "ara-relayd",
                        lang.tr(
                            "动态 UDP 加密中继（支持 R1 → R2 静态批准跨区双跳）",
                            "Dynamic UDP encrypted relay (supports R1 → R2 dual-hop)",
                        ),
                    ),
                    (
                        "ara-tcp-bridge",
                        lang.tr(
                            "TCP 443 透明字节桥（不终止端到端 TLS）",
                            "TCP 443 transparent byte bridge (never terminates TLS)",
                        ),
                    ),
                ] {
                    ui.monospace(bin);
                    ui.label(desc);
                    ui.end_row();
                }
            });
    }

    fn download_page(&mut self, ui: &mut Ui) {
        let lang = self.lang;
        ui.heading(lang.tr("下载与快速开始", "Download & Quick Start"));
        ui.hyperlink_to(
            lang.tr(
                "前往 GitHub Releases 最新版 ↗",
                "Open latest GitHub Release ↗",
            ),
            RELEASES_URL,
        );
        ui.add_space(8.0);
        for (file, desc) in [
            (
                "ara-vX.Y.Z-windows-x86_64-setup.exe",
                lang.tr(
                    "Windows 安装器（默认当前用户免 UAC，可选加 PATH 与关联 .arakey）",
                    "Windows installer (per-user no-UAC default, PATH & .arakey association)",
                ),
            ),
            (
                "ara-vX.Y.Z-windows-x86_64-portable.zip",
                lang.tr(
                    "Windows 绿色便携包（ara-desktop.exe + ara-client.exe）",
                    "Windows portable ZIP (ara-desktop.exe + ara-client.exe)",
                ),
            ),
            (
                "ara-vX.Y.Z-linux-x86_64.tar.gz",
                lang.tr(
                    "Linux 客户端包（ara-desktop + ara-client）",
                    "Linux client archive (ara-desktop + ara-client)",
                ),
            ),
            (
                "ara-vX.Y.Z-server-linux-x86_64.tar.gz",
                lang.tr(
                    "Linux 服务端包（ara-control + ara-relayd + ara-tcp-bridge）",
                    "Linux server archive (ara-control + ara-relayd + ara-tcp-bridge)",
                ),
            ),
        ] {
            egui::Frame::group(ui.style()).show(ui, |ui| {
                ui.horizontal_wrapped(|ui| {
                    click_to_copy_chip(ui, file, file, file, lang);
                    ui.label(desc);
                });
            });
        }
        ui.add_space(10.0);
        ui.strong(lang.tr(
            "共享 CLI 速查（点击即复制）",
            "Shared CLI commands (click to copy)",
        ));
        for cmd in [
            "ara-client status",
            "ara-client netcheck",
            "ara-control --tls-self-signed --bind 0.0.0.0:8443 --bootstrap-passkey-file bootstrap.arakey",
        ] {
            click_to_copy_chip(ui, cmd, cmd, cmd, lang);
        }
    }

    fn floating_windows(&mut self, ctx: &egui::Context, workspace: Rect) {
        let lang = self.lang;
        let org = self.organize_pending;
        self.organize_pending = false;
        let mut slot = 0usize;
        let mut next_pos = || -> Option<Pos2> {
            if !org {
                return None;
            }
            let p = pos2(
                workspace.left() + 18.0 + (slot as f32) * 32.0,
                workspace.top() + 18.0 + (slot as f32) * 28.0,
            );
            slot += 1;
            Some(p)
        };

        if self.win_lab {
            let mut open = self.win_lab;
            let mut win = egui::Window::new(lang.tr("📡 弱网拓扑实验室", "📡 Weak-Net Lab"))
                .id(egui::Id::unique("web_win_lab"))
                .open(&mut open)
                .constrain_to(workspace)
                .default_pos([workspace.left() + 24.0, workspace.bottom() - 320.0])
                .default_size([560.0, 290.0])
                .min_size([360.0, 220.0]);
            if let Some(p) = next_pos() {
                win = win.current_pos(p);
            }
            win.show(ctx, |ui| {
                self.lab_controls_and_canvas(ui, 175.0);
            });
            self.win_lab = open;
        }

        if self.win_peers {
            let mut open = self.win_peers;
            let mut win = egui::Window::new(lang.tr("👥 房间成员表", "👥 Room Peers"))
                .id(egui::Id::unique("web_win_peers"))
                .open(&mut open)
                .constrain_to(workspace)
                .default_size([480.0, 210.0])
                .min_size([320.0, 150.0]);
            if let Some(p) = next_pos() {
                win = win.current_pos(p);
            }
            win.show(ctx, |ui| {
                egui::ScrollArea::horizontal()
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        egui::Grid::new("web_peers_grid")
                            .num_columns(4)
                            .striped(true)
                            .spacing([14.0, 6.0])
                            .show(ui, |ui| {
                                ui.strong(lang.tr("成员", "Peer"));
                                ui.strong(lang.tr("虚拟地址", "Virtual IP"));
                                ui.strong(lang.tr("路径", "Path"));
                                ui.strong(lang.tr("延迟", "RTT"));
                                ui.end_row();
                                for (name, ip, path, rtt) in [
                                    ("阿澈", "10.100.0.2", ActivePath::DirectQuic, 14),
                                    ("云帆", "10.100.0.3", ActivePath::UdpRelay, 29),
                                    ("星澜", "10.100.0.4", ActivePath::DualRelay, 62),
                                    ("晚风", "10.100.0.5", ActivePath::Tcp443Bridge, 88),
                                ] {
                                    ui.label(name);
                                    click_to_copy_chip(ui, ip, ip, ip, lang);
                                    ui.colored_label(path.color(), path.label(lang));
                                    ui.monospace(format!("{rtt} ms"));
                                    ui.end_row();
                                }
                            });
                    });
            });
            self.win_peers = open;
        }

        if self.win_transfer {
            let mut open = self.win_transfer;
            let mut win = egui::Window::new(lang.tr("📦 多流文件传输", "📦 Multi-Stream File"))
                .id(egui::Id::unique("web_win_transfer"))
                .open(&mut open)
                .constrain_to(workspace)
                .default_size([400.0, 170.0])
                .min_size([300.0, 140.0]);
            if let Some(p) = next_pos() {
                win = win.current_pos(p);
            }
            win.show(ctx, |ui| {
                ui.add(
                    egui::Slider::new(&mut self.sim.file_lanes, 1..=8)
                        .text(lang.tr("QUIC 并发流", "QUIC lanes")),
                );
                let prog = self.sim.file_progress;
                ui.add(egui::ProgressBar::new(prog).text(format!(
                    "demo-bundle.tar.zst · {:.0}% · {:.1} MiB/s",
                    prog * 100.0,
                    self.sim.effective_throughput_mibs()
                )));
                ui.weak(lang.tr(
                    "C6 v2 · 1 MiB 分块 / 64 KiB 分段 / SHA-256 原子发布",
                    "C6 v2 · 1 MiB chunks / 64 KiB slices / SHA-256 atomic commit",
                ));
            });
            self.win_transfer = open;
        }

        if self.win_quality {
            let mut open = self.win_quality;
            let mut win = egui::Window::new(lang.tr("📈 链路质量 P99", "📈 Link Quality P99"))
                .id(egui::Id::unique("web_win_quality"))
                .open(&mut open)
                .constrain_to(workspace)
                .default_size([380.0, 200.0])
                .min_size([260.0, 150.0]);
            if let Some(p) = next_pos() {
                win = win.current_pos(p);
            }
            win.show(ctx, |ui| {
                paint_sparkline(ui, &self.sim, 120.0);
            });
            self.win_quality = open;
        }

        if self.win_passkey {
            let mut open = self.win_passkey;
            let mut win = egui::Window::new(lang.tr("🔑 30m 通行密钥", "🔑 30m Passkey"))
                .id(egui::Id::unique("web_win_passkey"))
                .open(&mut open)
                .constrain_to(workspace)
                .default_size([430.0, 190.0])
                .min_size([300.0, 140.0]);
            if let Some(p) = next_pos() {
                win = win.current_pos(p);
            }
            win.show(ctx, |ui| {
                ui.label(lang.tr(
                    "1. 仅由 ara-control 生成，用于设备接入服务器",
                    "1. Issued exclusively by ara-control for server enrollment",
                ));
                ui.label(lang.tr(
                    "2. 启动或调用 ara-control passkey create --download-link 生成 30m 下载链接",
                    "2. Generates a temporary 30-min download link (/v1/passkeys/download/<tok>.arakey)",
                ));
                click_to_copy_chip(
                    ui,
                    "pk_demo",
                    "https://ctrl.example.com:8443/v1/passkeys/download/<32B-token>.arakey",
                    "ara-control passkey create --download-link --label team",
                    lang,
                );
                ui.label(lang.tr(
                    "3. 其他电脑下载后拖入桌面窗口（或双击 .arakey）即可连接",
                    "3. Other PCs download and drag-drop (or double-click) .arakey to connect",
                ));
            });
            self.win_passkey = open;
        }

        if self.win_download {
            let mut open = self.win_download;
            let mut win = egui::Window::new(lang.tr("⬇ 快速下载", "⬇ Quick Download"))
                .id(egui::Id::unique("web_win_download"))
                .open(&mut open)
                .constrain_to(workspace)
                .default_size([380.0, 170.0])
                .min_size([260.0, 130.0]);
            if let Some(p) = next_pos() {
                win = win.current_pos(p);
            }
            win.show(ctx, |ui| {
                ui.hyperlink_to("Windows setup.exe / portable.zip ↗", RELEASES_URL);
                ui.hyperlink_to("Linux client / server tar.gz ↗", RELEASES_URL);
                click_to_copy_chip(ui, "dl_cmd", "ara-client status", "ara-client status", lang);
            });
            self.win_download = open;
        }

        if self.win_about {
            let mut open = self.win_about;
            let mut win = egui::Window::new(lang.tr("ℹ 关于 Ara", "ℹ About Ara"))
                .id(egui::Id::unique("web_win_about"))
                .open(&mut open)
                .constrain_to(workspace)
                .default_size([400.0, 220.0])
                .min_size([280.0, 160.0]);
            if let Some(p) = next_pos() {
                win = win.current_pos(p);
            }
            win.show(ctx, |ui| {
                ui.horizontal(|ui| {
                    paint_emblem(ui, 36.0);
                    ui.vertical(|ui| {
                        ui.strong(format!("Ara v{}", env!("CARGO_PKG_VERSION")));
                        ui.weak("Rust 1.95.0 · eframe + egui 0.38.1 · MIT / Apache-2.0");
                    });
                });
                ui.separator();
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing.x = 2.0;
                    if lang.is_en() {
                        ui.strong("Repos we learned from ");
                        spoiler_chip(ui, "web_spoiler", "stole");
                    } else {
                        ui.strong("借鉴");
                        spoiler_chip(ui, "web_spoiler", "抄");
                        ui.strong("的仓库");
                    }
                });
                ui.hyperlink_to("egui / eframe", "https://github.com/emilk/egui");
                ui.hyperlink_to("Tailscale", "https://github.com/tailscale/tailscale");
                ui.hyperlink_to("Quinn & Rustls", "https://github.com/quinn-rs/quinn");
                ui.hyperlink_to("smoltcp & tun-rs", "https://github.com/smoltcp-rs/smoltcp");
            });
            self.win_about = open;
        }
    }
}

impl eframe::App for AraWebApp {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        self.draw_ui(ui);
    }
}

fn click_to_copy_chip(
    ui: &mut Ui,
    id_salt: impl std::hash::Hash + std::fmt::Debug,
    label: &str,
    value: &str,
    lang: Lang,
) {
    let now = ui.input(|i| i.time);
    let id = ui.scope_id().with(id_salt);
    let until = ui.ctx().data(|d| d.get_temp::<f64>(id).unwrap_or(-10.0));
    let copied = now < until;
    let text = if copied {
        format!("✓ {}", lang.tr("已复制", "Copied"))
    } else {
        label.to_owned()
    };
    let fg = if copied {
        Color32::from_rgb(52, 211, 153)
    } else {
        ui.visuals().text_color()
    };
    let resp = ui
        .add(egui::Label::new(RichText::new(text).monospace().color(fg)).sense(Sense::click()))
        .on_hover_cursor(CursorIcon::PointingHand)
        .on_hover_text(lang.tr("点击复制", "Click to copy"));
    if resp.clicked() {
        ui.ctx().copy_text(value.to_owned());
        ui.ctx().data_mut(|d| d.insert_temp(id, now + 1.2));
    }
}

fn spoiler_chip(ui: &mut Ui, id_salt: impl std::hash::Hash + std::fmt::Debug, text: &str) {
    let id = ui.scope_id().with(id_salt);
    let mut revealed = ui.ctx().data(|d| d.get_temp::<bool>(id).unwrap_or(false));
    let rich = RichText::new(text)
        .strong()
        .strikethrough()
        .color(ui.visuals().selection.stroke.color);
    let galley = egui::WidgetText::from(rich).into_galley(
        ui,
        Some(egui::TextWrapMode::Extend),
        f32::INFINITY,
        egui::TextStyle::Body,
    );
    let pad = vec2(3.0, 1.0);
    let (rect, resp) = ui.allocate_exact_size(galley.size() + pad * 2.0, Sense::click());
    let resp = resp.on_hover_cursor(CursorIcon::PointingHand);
    if resp.clicked() {
        revealed = !revealed;
        ui.ctx().data_mut(|d| d.insert_temp(id, revealed));
    }
    if ui.is_rect_visible(rect) {
        if revealed || resp.hovered() {
            ui.painter()
                .rect_filled(rect, 3.0, ui.visuals().faint_bg_color);
            ui.painter()
                .galley(rect.min + pad, galley, ui.visuals().selection.stroke.color);
        } else {
            ui.painter()
                .rect_filled(rect, 3.0, Color32::from_rgb(66, 70, 78));
        }
    }
}

fn paint_topology(ui: &mut Ui, sim: &NetSim, lang: Lang, height: f32) {
    let w = ui.available_width().max(260.0);
    let (rect, _) = ui.allocate_exact_size(vec2(w, height), Sense::hover());
    if !ui.is_rect_visible(rect) {
        return;
    }
    let p = ui.painter();
    let vis = ui.visuals();
    p.rect(
        rect,
        6.0,
        vis.extreme_bg_color,
        vis.widgets.noninteractive.bg_stroke,
        egui::StrokeKind::Inside,
    );

    let a = pos2(rect.left() + 58.0, rect.center().y);
    let b = pos2(rect.right() - 58.0, rect.center().y);
    let r1 = pos2(rect.center().x - w * 0.14, rect.top() + height * 0.25);
    let r2 = pos2(rect.center().x + w * 0.14, rect.top() + height * 0.25);
    let tcp = pos2(rect.center().x, rect.bottom() - height * 0.22);

    let active = sim.active_path();
    let dim = vis.weak_text_color().linear_multiply(0.35);

    let route_pts: Vec<Pos2> = match active {
        ActivePath::DirectQuic => vec![a, b],
        ActivePath::UdpRelay => vec![a, r1, b],
        ActivePath::DualRelay => vec![a, r1, r2, b],
        ActivePath::Tcp443Bridge => vec![a, tcp, b],
    };

    for seg in [
        [a, b],
        [a, r1],
        [r1, b],
        [r1, r2],
        [r2, b],
        [a, tcp],
        [tcp, b],
    ] {
        p.line_segment(seg, Stroke::new(1.5, dim));
    }
    p.add(egui::Shape::line(
        route_pts.clone(),
        Stroke::new(3.0, active.color()),
    ));

    // Animate packet dot traveling along active path segments.
    let segs = route_pts.len() - 1;
    let scaled = sim.phase() * segs as f32;
    let idx = (scaled.floor() as usize).min(segs - 1);
    let t = scaled - idx as f32;
    let pkt = pos2(
        egui::lerp(route_pts[idx].x..=route_pts[idx + 1].x, t),
        egui::lerp(route_pts[idx].y..=route_pts[idx + 1].y, t),
    );
    p.circle_filled(pkt, 5.5, Color32::WHITE);
    p.circle_stroke(pkt, 7.5, Stroke::new(1.5, active.color()));

    for (pos, title, col) in [
        (a, "Node A", Color32::from_rgb(56, 189, 248)),
        (b, "Node B", Color32::from_rgb(56, 189, 248)),
        (r1, "Relay R1", Color32::from_rgb(148, 163, 184)),
        (r2, "Relay R2", Color32::from_rgb(192, 132, 252)),
        (tcp, "TCP 443", Color32::from_rgb(251, 146, 60)),
    ] {
        p.circle_filled(pos, 16.0, col.linear_multiply(0.22));
        p.circle_stroke(pos, 16.0, Stroke::new(1.8, col));
        p.text(
            pos2(pos.x, pos.y + 24.0),
            egui::Align2::CENTER_TOP,
            title,
            egui::FontId::monospace(11.0),
            vis.text_color(),
        );
    }

    p.text(
        pos2(rect.left() + 10.0, rect.top() + 8.0),
        egui::Align2::LEFT_TOP,
        active.label(lang),
        egui::FontId::proportional(12.0),
        active.color(),
    );
}

fn paint_sparkline(ui: &mut Ui, sim: &NetSim, height: f32) {
    let w = ui.available_width().max(120.0);
    let (rect, _) = ui.allocate_exact_size(vec2(w, height), Sense::hover());
    if !ui.is_rect_visible(rect) {
        return;
    }
    let p = ui.painter();
    let vis = ui.visuals();
    p.rect(
        rect,
        4.0,
        vis.extreme_bg_color,
        vis.widgets.noninteractive.bg_stroke,
        egui::StrokeKind::Inside,
    );
    let inner = rect.shrink(10.0);
    let max_v = sim.p99_history.iter().copied().fold(40.0_f32, f32::max);
    let n = sim.p99_history.len().max(2);
    let pts: Vec<Pos2> = sim
        .p99_history
        .iter()
        .enumerate()
        .map(|(i, v)| {
            pos2(
                egui::lerp(inner.left()..=inner.right(), i as f32 / (n - 1) as f32),
                egui::lerp(inner.bottom()..=inner.top(), (*v / max_v).clamp(0.0, 1.0)),
            )
        })
        .collect();
    if pts.len() >= 2 {
        p.add(egui::Shape::line(
            pts,
            Stroke::new(2.0, sim.active_path().color()),
        ));
    }
    p.text(
        pos2(inner.right(), inner.top()),
        egui::Align2::RIGHT_TOP,
        format!("{:.0} ms / peak {:.0} ms", sim.effective_rtt_ms(), max_v),
        egui::FontId::monospace(11.0),
        vis.weak_text_color(),
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ara_web_renders_all_tabs_windows_languages_and_themes() {
        let ctx = egui::Context::default();
        let mut app = AraWebApp::new(&ctx);
        app.win_lab = true;
        app.win_peers = true;
        app.win_transfer = true;
        app.win_quality = true;
        app.win_passkey = true;
        app.win_download = true;
        app.win_about = true;

        let mut t = 0.0;
        for tab in [
            ActiveTab::Overview,
            ActiveTab::Lab,
            ActiveTab::Architecture,
            ActiveTab::Download,
        ] {
            app.tab = tab;
            for lang in [Lang::Zh, Lang::En] {
                app.lang = lang;
                for dark in [true, false] {
                    ctx.set_theme(if dark {
                        egui::Theme::Dark
                    } else {
                        egui::Theme::Light
                    });
                    t += 0.05;
                    let mut out = ctx.run_ui(
                        egui::RawInput {
                            screen_rect: Some(Rect::from_min_size(Pos2::ZERO, vec2(1240.0, 780.0))),
                            time: Some(t),
                            ..Default::default()
                        },
                        |ui| app.draw_ui(ui),
                    );
                    out.textures_delta.clear();
                }
            }
        }
    }
}

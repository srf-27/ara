//! `L1-A` 6-tab Ara web showcase (`eframe + egui` WebAssembly & native preview).

use egui::{
    Align, Color32, CursorIcon, Layout, Pos2, Rect, RichText, Sense, Stroke, Ui, pos2, vec2,
};

use crate::docs::{DocChapter, about_page, docs_page, hover_easter_label};
use crate::i18n::{Lang, detect_initial_lang};
use crate::logo::{paint_emblem, paint_wordmark};
use crate::shell::{MockShell, ShellEnv};
use crate::sim::{ActivePath, NetSim};

const GITHUB_URL: &str = "https://github.com/srf-27/ara";
const RELEASES_URL: &str = "https://github.com/srf-27/ara/releases/latest";
const TOPBAR_BREAKPOINT: f32 = 1040.0;
const SPLIT_BREAKPOINT: f32 = 820.0;
const CARD_TWO_COL_BREAKPOINT: f32 = 520.0;
const CARD_FOUR_COL_BREAKPOINT: f32 = 860.0;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ActiveTab {
    Overview,
    Lab,
    Docs,
    Architecture,
    Download,
    About,
}

impl ActiveTab {
    const ALL: [Self; 6] = [
        Self::Overview,
        Self::Lab,
        Self::Docs,
        Self::Architecture,
        Self::Download,
        Self::About,
    ];

    const fn label(self, lang: Lang) -> &'static str {
        match (lang, self) {
            (Lang::Zh, Self::Overview) => "概览",
            (Lang::Zh, Self::Lab) => "弱网实验室",
            (Lang::Zh, Self::Docs) => "文档",
            (Lang::Zh, Self::Architecture) => "系统架构",
            (Lang::Zh, Self::Download) => "下载",
            (Lang::Zh, Self::About) => "关于",
            (Lang::En, Self::Overview) => "Overview",
            (Lang::En, Self::Lab) => "Net Lab",
            (Lang::En, Self::Docs) => "Docs",
            (Lang::En, Self::Architecture) => "Architecture",
            (Lang::En, Self::Download) => "Download",
            (Lang::En, Self::About) => "About",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DataPreset {
    Demo,
    WorstCase,
    Empty,
    Single,
    Many1024,
}

impl DataPreset {
    const ALL: [Self; 5] = [
        Self::Demo,
        Self::WorstCase,
        Self::Empty,
        Self::Single,
        Self::Many1024,
    ];

    fn short_label(self) -> &'static str {
        match self {
            Self::Demo => "Demo",
            Self::WorstCase => "Worst",
            Self::Empty => "Empty",
            Self::Single => "1",
            Self::Many1024 => "1,024",
        }
    }

    #[cfg(any(target_arch = "wasm32", test))]
    fn parse_query(search: &str) -> Option<Self> {
        let mut enabled = false;
        let mut preset = Self::Demo;
        for pair in search.trim_start_matches('?').split('&') {
            if pair.is_empty() {
                continue;
            }
            let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
            match k {
                "break_ui" => enabled = v == "1" || v.eq_ignore_ascii_case("true"),
                "preset" => {
                    preset = match v {
                        "worst" => Self::WorstCase,
                        "empty" => Self::Empty,
                        "one" | "single" => Self::Single,
                        "many" | "1024" => Self::Many1024,
                        _ => Self::Demo,
                    };
                }
                _ => {}
            }
        }
        enabled.then_some(preset)
    }
}

pub(crate) struct PeerRow {
    pub(crate) name: String,
    pub(crate) ip: String,
    pub(crate) path: ActivePath,
    pub(crate) rtt_ms: Option<u32>,
}

#[derive(Debug, Clone)]
struct TopologyLayout {
    compact: bool,
    node_r: f32,
    font_size: f32,
    banner_rect: Rect,
    a: Pos2,
    b: Pos2,
    r1: Pos2,
    r2: Pos2,
    tcp: Pos2,
    labels: [(&'static str, Pos2, Rect, Color32); 5],
}

fn compute_topology_layout(rect: Rect, compact: bool) -> TopologyLayout {
    let banner_h = 26.0;
    let bottom_pad = 26.0;
    let node_r: f32 = if compact { 12.0 } else { 16.0 };
    let font_size: f32 = if compact { 10.0 } else { 11.0 };
    let label_gap = if compact { 4.0 } else { 6.0 };
    let label_h = font_size + 2.0;

    let top = rect.top() + banner_h;
    let bottom = (rect.bottom() - bottom_pad).max(top + 60.0);
    let edge_x = (node_r + if compact { 12.0 } else { 42.0 }).min(rect.width() * 0.25);

    let center_y = egui::lerp(top..=bottom, 0.50);
    let a = pos2(rect.left() + edge_x, center_y);
    let b = pos2(rect.right() - edge_x, center_y);

    let span_x = (b.x - a.x).max(60.0);
    let relay_dx = (span_x * 0.24)
        .max(node_r + if compact { 18.0 } else { 32.0 })
        .min(span_x * 0.34);
    let r1_y = (egui::lerp(top..=bottom, 0.16) + node_r * 0.35).max(top + node_r + 2.0);
    let tcp_y = (egui::lerp(top..=bottom, 0.84) - node_r * 0.35).min(bottom - node_r - 2.0);

    let r1 = pos2(rect.center().x - relay_dx, r1_y);
    let r2 = pos2(rect.center().x + relay_dx, r1_y);
    let tcp = pos2(rect.center().x, tcp_y);

    let (lbl_a, lbl_b, lbl_r1, lbl_r2, lbl_tcp) = if compact {
        ("A", "B", "R1", "R2", "TCP 443")
    } else {
        ("Node A", "Node B", "Relay R1", "Relay R2", "TCP 443")
    };

    let make_label = |text: &'static str, center: Pos2, col: Color32| {
        let lp = pos2(center.x, center.y + node_r + label_gap);
        let approx_w = (text.len() as f32) * (font_size * 0.62) + 4.0;
        let lrect = Rect::from_min_max(
            pos2(lp.x - approx_w * 0.5, lp.y),
            pos2(lp.x + approx_w * 0.5, lp.y + label_h),
        );
        (text, lp, lrect, col)
    };

    let banner_rect = Rect::from_min_max(
        pos2(rect.left() + 10.0, rect.top() + 5.0),
        pos2(
            (rect.right() - 10.0).max(rect.left() + 20.0),
            rect.top() + banner_h - 1.0,
        ),
    );

    TopologyLayout {
        compact,
        node_r,
        font_size,
        banner_rect,
        a,
        b,
        r1,
        r2,
        tcp,
        labels: [
            make_label(lbl_a, a, Color32::from_rgb(56, 189, 248)),
            make_label(lbl_b, b, Color32::from_rgb(56, 189, 248)),
            make_label(lbl_r1, r1, Color32::from_rgb(148, 163, 184)),
            make_label(lbl_r2, r2, Color32::from_rgb(192, 132, 252)),
            make_label(lbl_tcp, tcp, Color32::from_rgb(251, 146, 60)),
        ],
    }
}

fn truncate_middle(s: &str, max_chars: usize) -> String {
    let chars: Vec<char> = s.chars().collect();
    if chars.len() <= max_chars {
        return s.to_owned();
    }
    if max_chars <= 1 {
        return "…".to_owned();
    }
    if max_chars == 2 {
        return format!("{}…", chars[0]);
    }
    let keep = max_chars - 1;
    let head = keep.div_ceil(2);
    let tail = keep / 2;
    let mut out = String::with_capacity(max_chars * 4);
    for ch in &chars[..head] {
        out.push(*ch);
    }
    out.push('…');
    for ch in &chars[chars.len() - tail..] {
        out.push(*ch);
    }
    out
}

fn detect_break_ui_query() -> Option<DataPreset> {
    #[cfg(target_arch = "wasm32")]
    {
        let search = web_sys::window()?.location().search().ok()?;
        DataPreset::parse_query(&search)
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        None
    }
}

fn peers_for_preset(preset: DataPreset) -> Vec<PeerRow> {
    match preset {
        DataPreset::Demo => vec![
            PeerRow {
                name: "阿澈".to_owned(),
                ip: "10.100.0.2".to_owned(),
                path: ActivePath::DirectQuic,
                rtt_ms: Some(14),
            },
            PeerRow {
                name: "云帆".to_owned(),
                ip: "10.100.0.3".to_owned(),
                path: ActivePath::UdpRelay,
                rtt_ms: Some(29),
            },
            PeerRow {
                name: "星澜".to_owned(),
                ip: "10.100.0.4".to_owned(),
                path: ActivePath::DualRelay,
                rtt_ms: Some(62),
            },
            PeerRow {
                name: "晚风".to_owned(),
                ip: "10.100.0.5".to_owned(),
                path: ActivePath::Tcp443Bridge,
                rtt_ms: Some(88),
            },
        ],
        DataPreset::WorstCase => vec![
            PeerRow {
                name: "alexandra.bartholomew-chen-very-long-workstation-name-生产环境节点-🚀@corp.internal.example.com".to_owned(),
                ip: "fd7a:115c:a1e0::ffff:10.100.0.242".to_owned(),
                path: ActivePath::DirectQuic,
                rtt_ms: Some(14),
            },
            PeerRow {
                name: "A".to_owned(),
                ip: "10.100.0.3".to_owned(),
                path: ActivePath::UdpRelay,
                rtt_ms: Some(29),
            },
            PeerRow {
                name: "offline-relay-node".to_owned(),
                ip: "fe80::1ff:fe23:4567:890a%eth0".to_owned(),
                path: ActivePath::DualRelay,
                rtt_ms: None,
            },
            PeerRow {
                name: "跨区灾备网关节点·华东上海可用区三号机房备机".to_owned(),
                ip: "10.100.255.254".to_owned(),
                path: ActivePath::Tcp443Bridge,
                rtt_ms: Some(999),
            },
        ],
        DataPreset::Empty => Vec::new(),
        DataPreset::Single => vec![PeerRow {
            name: "单节点 / Solo Node".to_owned(),
            ip: "10.100.0.1".to_owned(),
            path: ActivePath::DirectQuic,
            rtt_ms: Some(11),
        }],
        DataPreset::Many1024 => {
            let paths = [
                ActivePath::DirectQuic,
                ActivePath::UdpRelay,
                ActivePath::DualRelay,
                ActivePath::Tcp443Bridge,
            ];
            (0..1024)
                .map(|i| {
                    let octet3 = (i / 254) + 1;
                    let octet4 = (i % 254) + 1;
                    PeerRow {
                        name: format!("node-{i:04}"),
                        ip: format!("10.100.{octet3}.{octet4}"),
                        path: paths[i % paths.len()],
                        rtt_ms: if i % 29 == 0 {
                            None
                        } else {
                            Some(8 + ((i * 17) % 180) as u32)
                        },
                    }
                })
                .collect()
        }
    }
}

pub struct AraWebApp {
    lang: Lang,
    tab: ActiveTab,
    doc_chapter: DocChapter,
    sim: NetSim,
    preset: DataPreset,
    break_ui_enabled: bool,
    peers: Vec<PeerRow>,
    shell: MockShell,
    last_time: f64,
    last_topbar_overlap: bool,
}

impl AraWebApp {
    pub fn new(_ctx: &egui::Context) -> Self {
        let initial_break_ui = detect_break_ui_query();
        let preset = initial_break_ui.unwrap_or(DataPreset::Demo);
        let mut app = Self {
            lang: detect_initial_lang(),
            tab: ActiveTab::Overview,
            doc_chapter: DocChapter::QuickStart,
            sim: NetSim::default(),
            preset,
            break_ui_enabled: initial_break_ui.is_some(),
            peers: Vec::new(),
            shell: MockShell::default(),
            last_time: 0.0,
            last_topbar_overlap: false,
        };
        app.apply_preset(preset);
        app
    }

    fn apply_preset(&mut self, preset: DataPreset) {
        self.preset = preset;
        self.peers = peers_for_preset(preset);
        self.shell.reset_transfer_override();
        match preset {
            DataPreset::WorstCase => {
                self.sim.packet_loss_pct = 30.0;
                self.sim.base_rtt_ms = 250.0;
                self.sim.symmetric_nat = true;
                self.sim.cross_region = true;
                self.sim.block_udp = true;
                self.sim.redundancy = false;
                self.sim.file_lanes = 8;
            }
            DataPreset::Empty => {
                self.sim.packet_loss_pct = 0.0;
                self.sim.base_rtt_ms = 5.0;
                self.sim.symmetric_nat = false;
                self.sim.cross_region = false;
                self.sim.block_udp = false;
                self.sim.redundancy = true;
                self.sim.file_progress = 0.0;
            }
            DataPreset::Demo | DataPreset::Single | DataPreset::Many1024 => {
                self.sim = NetSim::default();
            }
        }
    }

    fn active_filename(&self) -> &str {
        if let Some(f) = self.shell.active_transfer_file() {
            return f;
        }
        match self.preset {
            DataPreset::WorstCase => {
                "2026-12-26-prod-backup-cluster-east-asia-非常长的备份文件名-no-spaces-anywhere-v0.2.6-final-FINAL.tar.zst.enc"
            }
            DataPreset::Empty => "—",
            _ => "demo-bundle.tar.zst",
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
        if self.preset != DataPreset::Empty {
            self.sim.step(now, dt);
        }
        let shell_streaming = self.shell.tick(now, &mut self.sim, self.lang);

        if matches!(
            self.tab,
            ActiveTab::Overview | ActiveTab::Lab | ActiveTab::Architecture
        ) || shell_streaming
        {
            ctx.request_repaint_after(std::time::Duration::from_millis(40));
        }

        let screen = ui.max_rect();
        egui::Panel::top("ara_web_topbar").show(ui, |ui| self.top_bar(ui));

        egui::CentralPanel::default().show(ui, |ui| {
            let avail_w = ui.available_width();
            let pad_x = if avail_w < 520.0 { 4.0 } else { 16.0 };
            let content_w = (avail_w - pad_x * 2.0).clamp(200.0, 1160.0);
            egui::ScrollArea::vertical()
                .id_salt("ara_web_center_scroll")
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    egui::Frame::new()
                        .inner_margin(egui::Margin::symmetric(pad_x as i8, 10))
                        .show(ui, |ui| {
                            ui.set_width(content_w);
                            ui.set_max_width(content_w);
                            match self.tab {
                                ActiveTab::Overview => self.overview_page(ui, content_w),
                                ActiveTab::Lab => self.lab_full_page(ui, content_w),
                                ActiveTab::Docs => {
                                    docs_page(ui, &mut self.doc_chapter, self.lang, content_w)
                                }
                                ActiveTab::Architecture => self.architecture_page(ui, content_w),
                                ActiveTab::Download => self.download_page(ui, content_w),
                                ActiveTab::About => about_page(ui, self.lang, content_w, RELEASES_URL),
                            }
                            if self.break_ui_enabled {
                                ui.add_space(44.0);
                            }
                        });
                });
        });

        if self.break_ui_enabled {
            self.break_ui_pill(&ctx, screen);
        }
    }

    fn top_bar(&mut self, ui: &mut Ui) {
        let lang = self.lang;
        let panel_rect = ui.max_rect();
        let mut overlap = false;
        let path = self.sim.active_path();
        let path_pill = format!(
            "● {} · {:.0}ms",
            path_short(path),
            self.sim.effective_rtt_ms()
        );

        if ui.available_width() >= TOPBAR_BREAKPOINT {
            let mut left_max_x = panel_rect.left();
            let mut right_min_x = panel_rect.right();
            ui.horizontal_centered(|ui| {
                ui.spacing_mut().item_spacing.x = 8.0;
                left_max_x = left_max_x.max(paint_wordmark(ui, 88.0).rect.right());
                left_max_x = left_max_x.max(ui.separator().rect.right());
                for tab in ActiveTab::ALL {
                    left_max_x = left_max_x.max(
                        ui.selectable_value(&mut self.tab, tab, tab.label(lang))
                            .rect
                            .right(),
                    );
                }
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    right_min_x = right_min_x.min(
                        ui.hyperlink_to(lang.tr("发行版", "Releases"), RELEASES_URL)
                            .rect
                            .left(),
                    );
                    right_min_x =
                        right_min_x.min(ui.hyperlink_to("GitHub", GITHUB_URL).rect.left());
                    right_min_x = right_min_x.min(ui.separator().rect.left());
                    let lang_resp = ui.small_button(lang.button_label());
                    right_min_x = right_min_x.min(lang_resp.rect.left());
                    if lang_resp.clicked() {
                        self.lang = self.lang.toggle();
                    }
                    let theme_before = ui.cursor().right();
                    egui::widgets::global_theme_preference_buttons(ui);
                    let theme_after = ui.min_rect().left();
                    right_min_x = right_min_x.min(theme_before.min(theme_after));
                    let pill_resp = ui
                        .small_button(RichText::new(path_pill).monospace().color(path.color()))
                        .on_hover_text(lang.tr("前往弱网实验室", "Open Net Lab"));
                    right_min_x = right_min_x.min(pill_resp.rect.left());
                    if pill_resp.clicked() {
                        self.tab = ActiveTab::Lab;
                    }
                });
            });
            overlap =
                left_max_x > right_min_x + 0.5 || ui.min_rect().right() > panel_rect.right() + 2.0;
        } else {
            let mut left_max_x = panel_rect.left();
            let mut right_min_x = panel_rect.right();
            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing.y = 4.0;
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 6.0;
                    left_max_x = left_max_x.max(paint_wordmark(ui, 68.0).rect.right());
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        let dark = ui.visuals().dark_mode;
                        let theme_lbl = if dark { "☀" } else { "🌙" };
                        let theme_resp =
                            ui.add(egui::Button::new(theme_lbl).min_size(vec2(28.0, 26.0)));
                        right_min_x = right_min_x.min(theme_resp.rect.left());
                        if theme_resp
                            .on_hover_text(lang.tr("切换深/浅色主题", "Toggle light/dark theme"))
                            .clicked()
                        {
                            ui.ctx().set_theme(if dark {
                                egui::Theme::Light
                            } else {
                                egui::Theme::Dark
                            });
                        }
                        let lang_resp = ui
                            .add(egui::Button::new(lang.button_label()).min_size(vec2(0.0, 26.0)));
                        right_min_x = right_min_x.min(lang_resp.rect.left());
                        if lang_resp.clicked() {
                            self.lang = self.lang.toggle();
                        }
                    });
                });
                let row2_resp = ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing = vec2(6.0, 4.0);
                    for tab in ActiveTab::ALL {
                        if ui
                            .add(
                                egui::Button::selectable(self.tab == tab, tab.label(lang))
                                    .min_size(vec2(0.0, 26.0)),
                            )
                            .clicked()
                        {
                            self.tab = tab;
                        }
                    }
                });
                if row2_resp.response.rect.right() > panel_rect.right() + 2.0 {
                    overlap = true;
                }
            });
            if left_max_x > right_min_x + 0.5 || ui.min_rect().right() > panel_rect.right() + 2.0 {
                overlap = true;
            }
        }
        self.last_topbar_overlap = overlap;
    }

    fn overview_page(&mut self, ui: &mut Ui, content_w: f32) {
        let lang = self.lang;
        let stroke_pad = ui.style().visuals.widgets.noninteractive.bg_stroke.width * 2.0;

        // L1 Split Hero: left brand + single Download CTA; right live topology preview.
        if content_w >= SPLIT_BREAKPOINT {
            let gap = 16.0;
            let left_w = ((content_w - gap) * 0.41).floor();
            let right_w = content_w - gap - left_w;
            let right_inner = (right_w - 24.0 - stroke_pad).max(160.0);
            ui.horizontal_top(|ui| {
                ui.spacing_mut().item_spacing.x = gap;
                ui.vertical(|ui| {
                    ui.set_width(left_w);
                    ui.set_max_width(left_w);
                    ui.add_space(28.0);
                    self.overview_hero_left(ui, left_w);
                });
                egui::Frame::group(ui.style())
                    .inner_margin(egui::Margin::same(12))
                    .show(ui, |ui| {
                        ui.vertical(|ui| {
                            ui.set_width(right_inner);
                            ui.set_max_width(right_inner);
                            self.overview_topology_preview(ui, right_inner);
                        });
                    });
            });
        } else {
            self.overview_hero_left(ui, content_w);
            ui.add_space(10.0);
            let inner_w = (content_w - 24.0 - stroke_pad).max(120.0);
            egui::Frame::group(ui.style())
                .inner_margin(egui::Margin::same(12))
                .show(ui, |ui| {
                    ui.set_width(inner_w);
                    ui.set_max_width(inner_w);
                    self.overview_topology_preview(ui, inner_w);
                });
        }

        ui.add_space(14.0);

        // 4-column feature strip (4 cols >= 860, 2x2 >= 520, stacked < 520)
        let cards = [
            (
                lang.tr("零 WebView 原生桌面", "Zero-WebView Native UI"),
                lang.tr(
                    "与本页同款 eframe + egui 打造，低权限窗口、中英热切换、点击即复制与 1,024+ 节点虚拟表。",
                    "Same eframe + egui engine: low-privilege UI, live ZH/EN switch, click-to-copy, 1,024+ peer table.",
                ),
            ),
            (
                lang.tr("Desktop ↔ CLI 共享内核", "Shared Kernel & CLI"),
                lang.tr(
                    "ara-client daemon 作为单一共享内核，桌面与命令行免填 PID 自动连接并实时同步。",
                    "ara-client daemon serves both GUI and CLI over one user-scoped socket with auto-discovery.",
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

        let gap = 10.0;
        let cols = if content_w >= CARD_FOUR_COL_BREAKPOINT {
            4
        } else if content_w >= CARD_TWO_COL_BREAKPOINT {
            2
        } else {
            1
        };
        let col_w = ((content_w - gap * (cols - 1) as f32) / cols as f32).floor();
        let inner_w = (col_w - 24.0 - stroke_pad).max(80.0);
        for chunk in cards.chunks(cols) {
            if cols == 1 {
                for (title, body) in chunk {
                    egui::Frame::group(ui.style())
                        .inner_margin(egui::Margin::same(12))
                        .show(ui, |ui| {
                            ui.set_width(inner_w);
                            ui.strong(*title);
                            ui.add_space(4.0);
                            ui.add(egui::Label::new(*body).wrap());
                        });
                    ui.add_space(6.0);
                }
            } else {
                ui.horizontal_top(|ui| {
                    ui.spacing_mut().item_spacing.x = gap;
                    for (title, body) in chunk {
                        egui::Frame::group(ui.style())
                            .inner_margin(egui::Margin::same(12))
                            .show(ui, |ui| {
                                ui.vertical(|ui| {
                                    ui.set_width(inner_w);
                                    ui.set_max_width(inner_w);
                                    ui.strong(*title);
                                    ui.add_space(4.0);
                                    ui.add(egui::Label::new(*body).wrap());
                                });
                            });
                    }
                });
                ui.add_space(6.0);
            }
        }

        ui.add_space(8.0);

        // Compact About strip with hover "抄(" easter egg above "借鉴"
        let strip_w = (content_w - 24.0 - stroke_pad).max(100.0);
        egui::Frame::group(ui.style())
            .inner_margin(egui::Margin::same(12))
            .show(ui, |ui| {
                ui.set_width(strip_w);
                ui.set_max_width(strip_w);
                if strip_w >= 540.0 {
                    ui.horizontal_wrapped(|ui| {
                        ui.spacing_mut().item_spacing = vec2(8.0, 6.0);
                        paint_emblem(ui, 28.0);
                        ui.strong(format!("Ara v{}", env!("CARGO_PKG_VERSION")));
                        ui.add(
                            egui::Label::new(
                                RichText::new("Rust 1.95.0 · eframe + egui 0.38.1 · MIT / Apache-2.0")
                                    .weak(),
                            )
                            .wrap(),
                        );
                        ui.separator();
                        let color = ui.visuals().selection.stroke.color;
                        if lang.is_en() {
                            ui.label(RichText::new("Repos we ").strong().color(color));
                            hover_easter_label(ui, "ov_hover_chao", "learned from", "stole(", color);
                        } else {
                            hover_easter_label(ui, "ov_hover_chao", "借鉴", "抄(", color);
                            ui.label(RichText::new("的仓库").strong().color(color));
                        }
                        ui.hyperlink_to("egui", "https://github.com/emilk/egui");
                        ui.hyperlink_to("Tailscale", "https://github.com/tailscale/tailscale");
                        ui.hyperlink_to("Quinn", "https://github.com/quinn-rs/quinn");
                        ui.hyperlink_to("smoltcp", "https://github.com/smoltcp-rs/smoltcp");
                        if ui
                            .small_button(lang.tr("关于 Ara →", "About Ara →"))
                            .clicked()
                        {
                            self.tab = ActiveTab::About;
                        }
                    });
                } else {
                    ui.horizontal(|ui| {
                        paint_emblem(ui, 24.0);
                        ui.strong(format!("Ara v{}", env!("CARGO_PKG_VERSION")));
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if ui
                                .small_button(lang.tr("关于 Ara →", "About Ara →"))
                                .clicked()
                            {
                                self.tab = ActiveTab::About;
                            }
                        });
                    });
                    ui.add(
                        egui::Label::new(
                            RichText::new("Rust 1.95.0 · eframe + egui 0.38.1 · MIT / Apache-2.0")
                                .weak(),
                        )
                        .wrap(),
                    );
                    ui.horizontal_wrapped(|ui| {
                        ui.spacing_mut().item_spacing = vec2(6.0, 4.0);
                        let color = ui.visuals().selection.stroke.color;
                        if lang.is_en() {
                            ui.label(RichText::new("Repos we ").strong().color(color));
                            hover_easter_label(ui, "ov_hover_chao", "learned from", "stole(", color);
                        } else {
                            hover_easter_label(ui, "ov_hover_chao", "借鉴", "抄(", color);
                            ui.label(RichText::new("的仓库").strong().color(color));
                        }
                        ui.hyperlink_to("egui", "https://github.com/emilk/egui");
                        ui.hyperlink_to("Tailscale", "https://github.com/tailscale/tailscale");
                        ui.hyperlink_to("Quinn", "https://github.com/quinn-rs/quinn");
                        ui.hyperlink_to("smoltcp", "https://github.com/smoltcp-rs/smoltcp");
                    });
                }
            });
    }

    fn overview_hero_left(&mut self, ui: &mut Ui, avail_w: f32) {
        let lang = self.lang;
        let version = env!("CARGO_PKG_VERSION");
        let emblem_sz = if avail_w < 380.0 { 42.0 } else { 54.0 };
        ui.horizontal_top(|ui| {
            paint_emblem(ui, emblem_sz);
            ui.add_space(10.0);
            ui.vertical(|ui| {
                ui.set_max_width((avail_w - emblem_sz - 14.0).max(120.0));
                ui.horizontal(|ui| {
                    ui.heading(RichText::new("Ara").size(if avail_w < 380.0 { 26.0 } else { 30.0 }));
                    ui.monospace(
                        RichText::new(format!("v{version}")).color(Color32::from_rgb(56, 189, 248)),
                    );
                });
                ui.add(
                    egui::Label::new(lang.tr(
                        "面向弱网环境的纯 Rust 覆盖网络与点对点多流文件传输套件",
                        "Pure Rust overlay networking & multi-stream P2P file transfer for weak networks",
                    ))
                    .wrap(),
                );
            });
        });
        ui.add_space(10.0);
        if ui
            .add(
                egui::Button::new(lang.tr("⬇ 下载最新版本", "⬇ Download latest"))
                    .min_size(vec2(0.0, 30.0)),
            )
            .clicked()
        {
            self.tab = ActiveTab::Download;
        }
    }

    fn overview_topology_preview(&mut self, ui: &mut Ui, inner_w: f32) {
        let lang = self.lang;
        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().item_spacing = vec2(6.0, 4.0);
            ui.strong(lang.tr("实时弱网路径预览", "Live Weak-Net Path Preview"));
            self.preset_chips(ui);
        });
        ui.add_space(4.0);
        self.telemetry_strip(ui);
        ui.add_space(4.0);
        let h = if inner_w < 340.0 { 190.0 } else { 215.0 };
        paint_topology(ui, &self.sim, lang, h);
        ui.add_space(6.0);
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            let btn = egui::Button::new(
                RichText::new(lang.tr(
                    "进入完整弱网实验室与 Linux 终端 →",
                    "Launch Net Lab & Linux Shell →",
                ))
                .small(),
            )
            .wrap();
            if ui.add(btn).clicked() {
                self.tab = ActiveTab::Lab;
            }
        });
    }

    fn preset_chips(&mut self, ui: &mut Ui) {
        let lang = self.lang;
        let items = [
            (0, lang.tr("直连 QUIC", "Direct")),
            (1, lang.tr("对称 NAT", "NAT")),
            (2, lang.tr("跨区双跳", "Dual")),
            (3, lang.tr("封锁 UDP → 443", "UDP→443")),
            (4, lang.tr("30% 丢包", "30% Loss")),
        ];
        for (idx, lbl) in items {
            if ui.small_button(lbl).clicked() {
                match idx {
                    0 => {
                        self.sim.packet_loss_pct = 2.0;
                        self.sim.base_rtt_ms = 24.0;
                        self.sim.symmetric_nat = false;
                        self.sim.cross_region = false;
                        self.sim.block_udp = false;
                        self.sim.redundancy = true;
                        self.sim.file_lanes = 4;
                    }
                    1 => {
                        self.sim.packet_loss_pct = 3.0;
                        self.sim.base_rtt_ms = 28.0;
                        self.sim.symmetric_nat = true;
                        self.sim.cross_region = false;
                        self.sim.block_udp = false;
                        self.sim.redundancy = true;
                    }
                    2 => {
                        self.sim.packet_loss_pct = 5.0;
                        self.sim.base_rtt_ms = 45.0;
                        self.sim.symmetric_nat = true;
                        self.sim.cross_region = true;
                        self.sim.block_udp = false;
                        self.sim.redundancy = true;
                    }
                    3 => {
                        self.sim.packet_loss_pct = 4.0;
                        self.sim.base_rtt_ms = 30.0;
                        self.sim.symmetric_nat = true;
                        self.sim.cross_region = false;
                        self.sim.block_udp = true;
                        self.sim.redundancy = true;
                    }
                    _ => {
                        self.sim.packet_loss_pct = 30.0;
                        self.sim.base_rtt_ms = 110.0;
                        self.sim.symmetric_nat = true;
                        self.sim.cross_region = true;
                        self.sim.block_udp = false;
                        self.sim.redundancy = false;
                        self.sim.file_lanes = 8;
                    }
                }
            }
        }
    }

    fn telemetry_strip(&self, ui: &mut Ui) {
        let lang = self.lang;
        let path = self.sim.active_path();
        if ui.available_width() < 420.0 {
            ui.add(
                egui::Label::new(
                    RichText::new(format!(
                        "{} {}",
                        lang.tr("当前路径：", "Active path:"),
                        path.label(lang)
                    ))
                    .color(path.color()),
                )
                .wrap(),
            );
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing = vec2(6.0, 2.0);
                ui.monospace(format!("P99 ≈ {:.0} ms", self.sim.effective_rtt_ms()));
                ui.separator();
                ui.monospace(format!(
                    "C6 v2 ≈ {:.1} MiB/s",
                    self.sim.effective_throughput_mibs()
                ));
            });
        } else {
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing = vec2(6.0, 2.0);
                ui.label(lang.tr("当前路径：", "Active path:"));
                ui.add(
                    egui::Label::new(RichText::new(path.label(lang)).color(path.color())).wrap(),
                );
                ui.separator();
                ui.monospace(format!("P99 ≈ {:.0} ms", self.sim.effective_rtt_ms()));
                ui.separator();
                ui.monospace(format!(
                    "C6 v2 ≈ {:.1} MiB/s",
                    self.sim.effective_throughput_mibs()
                ));
            });
        }
    }

    /// `L1-A`: Balanced 7:5 dual-row Net Lab.
    fn lab_full_page(&mut self, ui: &mut Ui, content_w: f32) {
        let stroke_pad = ui.style().visuals.widgets.noninteractive.bg_stroke.width * 2.0;
        let gap = 12.0;
        let mut ping_ip: Option<String> = None;

        if content_w >= SPLIT_BREAKPOINT {
            let left_w = ((content_w - gap) * 0.583).floor();
            let right_w = content_w - gap - left_w;
            let left_inner = (left_w - 24.0 - stroke_pad).max(160.0);
            let right_inner = (right_w - 24.0 - stroke_pad).max(140.0);

            // Top row: Topology+Controls (7) | Transfer+P99 (5)
            ui.horizontal_top(|ui| {
                ui.spacing_mut().item_spacing.x = gap;
                egui::Frame::group(ui.style())
                    .inner_margin(egui::Margin::same(12))
                    .show(ui, |ui| {
                        ui.vertical(|ui| {
                            ui.set_width(left_inner);
                            ui.set_max_width(left_inner);
                            self.lab_controls_and_canvas(ui, left_inner, 215.0);
                        });
                    });
                ui.vertical(|ui| {
                    ui.set_width(right_w);
                    ui.set_max_width(right_w);
                    egui::Frame::group(ui.style())
                        .inner_margin(egui::Margin::same(12))
                        .show(ui, |ui| {
                            ui.vertical(|ui| {
                                ui.set_width(right_inner);
                                ui.set_max_width(right_inner);
                                self.transfer_widget(ui, right_inner);
                            });
                        });
                    ui.add_space(10.0);
                    egui::Frame::group(ui.style())
                        .inner_margin(egui::Margin::same(12))
                        .show(ui, |ui| {
                            ui.vertical(|ui| {
                                ui.set_width(right_inner);
                                ui.set_max_width(right_inner);
                                ui.strong(self.lang.tr("链路质量 P99", "Link Quality P99"));
                                ui.add_space(4.0);
                                paint_sparkline(ui, &self.sim, right_inner, 108.0);
                            });
                        });
                });
            });

            ui.add_space(10.0);

            // Bottom row: T1 Ubuntu Bash Shell (7) | Peers with ping button (5)
            ui.horizontal_top(|ui| {
                ui.spacing_mut().item_spacing.x = gap;
                ui.vertical(|ui| {
                    ui.set_width(left_w);
                    ui.set_max_width(left_w);
                    self.shell.ui(
                        ui,
                        ShellEnv {
                            sim: &mut self.sim,
                            peers: &self.peers,
                            preset: self.preset,
                            lang: self.lang,
                        },
                        left_w,
                        285.0,
                        "shell_lab",
                    );
                });
                egui::Frame::group(ui.style())
                    .inner_margin(egui::Margin::same(12))
                    .show(ui, |ui| {
                        ui.vertical(|ui| {
                            ui.set_width(right_inner);
                            ui.set_max_width(right_inner);
                            ping_ip = self.peer_list_widget(ui, right_inner, 265.0);
                        });
                    });
            });
        } else {
            let inner_w = (content_w - 20.0 - stroke_pad).max(120.0);
            egui::Frame::group(ui.style())
                .inner_margin(egui::Margin::same(10))
                .show(ui, |ui| {
                    ui.set_width(inner_w);
                    ui.set_max_width(inner_w);
                    self.lab_controls_and_canvas(ui, inner_w, 200.0);
                });
            ui.add_space(8.0);
            egui::Frame::group(ui.style())
                .inner_margin(egui::Margin::same(10))
                .show(ui, |ui| {
                    ui.set_width(inner_w);
                    ui.set_max_width(inner_w);
                    self.transfer_widget(ui, inner_w);
                });
            ui.add_space(8.0);
            egui::Frame::group(ui.style())
                .inner_margin(egui::Margin::same(10))
                .show(ui, |ui| {
                    ui.set_width(inner_w);
                    ui.set_max_width(inner_w);
                    ui.strong(self.lang.tr("链路质量 P99", "Link Quality P99"));
                    ui.add_space(4.0);
                    paint_sparkline(ui, &self.sim, inner_w, 104.0);
                });
            ui.add_space(8.0);
            self.shell.ui(
                ui,
                ShellEnv {
                    sim: &mut self.sim,
                    peers: &self.peers,
                    preset: self.preset,
                    lang: self.lang,
                },
                content_w,
                220.0,
                "shell_lab_m",
            );
            ui.add_space(8.0);
            egui::Frame::group(ui.style())
                .inner_margin(egui::Margin::same(10))
                .show(ui, |ui| {
                    ui.set_width(inner_w);
                    ui.set_max_width(inner_w);
                    ping_ip = self.peer_list_widget(ui, inner_w, 220.0);
                });
        }

        if let Some(ip) = ping_ip {
            let now = ui.input(|i| i.time);
            let cmd = format!("ara-client ping {ip}");
            self.shell
                .execute(&cmd, now, &mut self.sim, &self.peers, self.preset, self.lang);
        }
    }

    fn lab_controls_and_canvas(&mut self, ui: &mut Ui, avail_w: f32, height: f32) {
        let lang = self.lang;
        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().item_spacing = vec2(6.0, 4.0);
            ui.strong(lang.tr("弱网多路径拓扑", "Weak-Net Topology"));
            self.preset_chips(ui);
        });
        ui.add_space(4.0);
        let slider_w = (avail_w - 165.0).clamp(80.0, 175.0);
        ui.scope(|ui| {
            ui.spacing_mut().slider_width = slider_w;
            if avail_w >= 560.0 {
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing = vec2(10.0, 6.0);
                    ui.add(
                        egui::Slider::new(&mut self.sim.packet_loss_pct, 0.0..=30.0)
                            .text(lang.tr("丢包 %", "Loss %")),
                    );
                    ui.add(
                        egui::Slider::new(&mut self.sim.base_rtt_ms, 5.0..=250.0)
                            .text(lang.tr("基础 RTT ms", "Base RTT ms")),
                    );
                });
            } else {
                ui.vertical(|ui| {
                    ui.spacing_mut().item_spacing.y = 4.0;
                    ui.add(
                        egui::Slider::new(&mut self.sim.packet_loss_pct, 0.0..=30.0)
                            .text(lang.tr("丢包 %", "Loss %")),
                    );
                    ui.add(
                        egui::Slider::new(&mut self.sim.base_rtt_ms, 5.0..=250.0)
                            .text(lang.tr("基础 RTT ms", "Base RTT ms")),
                    );
                });
            }
            ui.add_space(4.0);
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing = vec2(10.0, 4.0);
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
        });
        self.telemetry_strip(ui);
        ui.add_space(6.0);
        paint_topology(ui, &self.sim, lang, height);
    }

    fn transfer_widget(&mut self, ui: &mut Ui, avail_w: f32) {
        let lang = self.lang;
        ui.strong(lang.tr("多流文件传输", "Multi-Stream File Transfer"));
        ui.add_space(4.0);
        let slider_w = (avail_w - 155.0).clamp(80.0, 175.0);
        ui.scope(|ui| {
            ui.spacing_mut().slider_width = slider_w;
            ui.add(
                egui::Slider::new(&mut self.sim.file_lanes, 1..=8)
                    .text(lang.tr("QUIC 并发流", "QUIC lanes")),
            );
        });
        let full_name = self.active_filename();
        let prog = if self.preset == DataPreset::Empty {
            0.0
        } else {
            self.sim.file_progress
        };
        let max_name_chars = ((avail_w - 140.0) / 8.5).clamp(10.0, 38.0) as usize;
        let short_name = truncate_middle(full_name, max_name_chars);
        let bar_text = if self.preset == DataPreset::Empty {
            lang.tr("当前无传输任务", "No active transfer").to_owned()
        } else {
            format!(
                "{short_name} · {:.0}% · {:.1} MiB/s",
                prog * 100.0,
                self.sim.effective_throughput_mibs()
            )
        };
        ui.add(
            egui::ProgressBar::new(prog)
                .desired_width(avail_w)
                .text(bar_text),
        )
        .on_hover_text(full_name);
        ui.add(
            egui::Label::new(
                RichText::new(lang.tr(
                    "C6 v2 · 1 MiB 分块 / 64 KiB 分段 / SHA-256 原子发布",
                    "C6 v2 · 1 MiB chunks / 64 KiB slices / SHA-256 atomic commit",
                ))
                .weak(),
            )
            .wrap(),
        );
    }

    fn peer_list_widget(&self, ui: &mut Ui, avail_w: f32, max_h: f32) -> Option<String> {
        let lang = self.lang;
        let count = self.peers.len();
        let heading = if lang.is_en() {
            if count == 1 {
                "Room Peers (1 peer)".to_owned()
            } else {
                format!("Room Peers ({count} peers)")
            }
        } else {
            format!("房间成员表（{count} 个节点）")
        };
        ui.strong(heading);
        ui.add_space(4.0);

        if count == 0 {
            ui.add(
                egui::Label::new(
                    RichText::new(lang.tr(
                        "暂无在线节点。加入房间或导入 .arakey 后将在此显示。",
                        "No peers online yet. Join a room or import .arakey to populate this list.",
                    ))
                    .weak(),
                )
                .wrap(),
            );
            return None;
        }

        let mut clicked_ping: Option<String> = None;
        let row_h = 56.0;
        egui::ScrollArea::vertical()
            .id_salt(("ara_peer_rows", self.preset))
            .max_height(max_h)
            .auto_shrink([false, true])
            .show_rows(ui, row_h, count, |ui, range| {
                for idx in range {
                    let peer = &self.peers[idx];
                    let rtt_text = match peer.rtt_ms {
                        Some(ms) => format!("{ms} ms"),
                        None => "—".to_owned(),
                    };
                    egui::Frame::new()
                        .fill(if idx % 2 == 1 {
                            ui.visuals().faint_bg_color
                        } else {
                            Color32::TRANSPARENT
                        })
                        .inner_margin(egui::Margin::symmetric(6, 4))
                        .show(ui, |ui| {
                            ui.set_width((avail_w - 16.0).max(100.0));
                            ui.horizontal(|ui| {
                                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                    if ui
                                        .small_button(RichText::new("ping").monospace())
                                        .clicked()
                                    {
                                        clicked_ping = Some(peer.ip.clone());
                                    }
                                    ui.monospace(&rtt_text);
                                    ui.with_layout(
                                        Layout::left_to_right(Align::Center),
                                        |ui| {
                                            ui.add(
                                                egui::Label::new(
                                                    RichText::new(&peer.name).strong(),
                                                )
                                                .truncate(),
                                            )
                                            .on_hover_text(&peer.name);
                                        },
                                    );
                                });
                            });
                            ui.horizontal_wrapped(|ui| {
                                ui.spacing_mut().item_spacing = vec2(6.0, 2.0);
                                click_to_copy_chip(
                                    ui,
                                    ("peer_ip", idx),
                                    &truncate_middle(&peer.ip, 24),
                                    &peer.ip,
                                    lang,
                                );
                                ui.add(
                                    egui::Label::new(
                                        RichText::new(peer.path.label(lang))
                                            .color(peer.path.color()),
                                    )
                                    .truncate(),
                                );
                            });
                        });
                }
            });
        clicked_ping
    }

    fn architecture_page(&mut self, ui: &mut Ui, content_w: f32) {
        let lang = self.lang;
        ui.heading(lang.tr("系统架构", "Architecture"));
        ui.add_space(6.0);
        ui.add(
            egui::Label::new(lang.tr(
                "桌面端与 CLI 共享同一本机内核进程 ara-client daemon；控制面 ara-control 负责签名快照与 30 分钟通行密钥下载链接；数据面支持直连、UDP 加密中继与 TCP 443 透明桥接。",
                "Desktop and CLI share one local ara-client daemon kernel; ara-control issues signed snapshots and 30m passkey download links; data plane falls back across QUIC, UDP relay, and TCP 443 bridge.",
            ))
            .wrap(),
        );
        ui.add_space(10.0);

        let stroke_pad = ui.style().visuals.widgets.noninteractive.bg_stroke.width * 2.0;
        let inner_w = (content_w - 24.0 - stroke_pad).max(120.0);
        egui::Frame::group(ui.style())
            .inner_margin(egui::Margin::same(12))
            .show(ui, |ui| {
                ui.set_width(inner_w);
                ui.set_max_width(inner_w);
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing = vec2(6.0, 4.0);
                    self.telemetry_strip(ui);
                    self.preset_chips(ui);
                });
                ui.add_space(6.0);
                let topo_h = if content_w < CARD_TWO_COL_BREAKPOINT {
                    210.0
                } else {
                    245.0
                };
                paint_topology(ui, &self.sim, lang, topo_h);
            });
        ui.add_space(10.0);

        let rows = [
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
        ];

        let table_inner = (content_w - 20.0 - stroke_pad).max(120.0);
        if content_w < CARD_TWO_COL_BREAKPOINT {
            for (bin, desc) in rows {
                egui::Frame::group(ui.style())
                    .inner_margin(egui::Margin::same(10))
                    .show(ui, |ui| {
                        ui.set_width(table_inner);
                        ui.monospace(RichText::new(bin).strong());
                        ui.add_space(2.0);
                        ui.add(egui::Label::new(desc).wrap());
                    });
                ui.add_space(4.0);
            }
        } else {
            let bin_w = 136.0;
            let desc_w = (table_inner - bin_w - 14.0).max(120.0);
            for (i, (bin, desc)) in rows.into_iter().enumerate() {
                egui::Frame::new()
                    .fill(if i % 2 == 1 {
                        ui.visuals().faint_bg_color
                    } else {
                        Color32::TRANSPARENT
                    })
                    .inner_margin(egui::Margin::symmetric(10, 6))
                    .show(ui, |ui| {
                        ui.set_width(table_inner);
                        ui.horizontal(|ui| {
                            ui.spacing_mut().item_spacing.x = 14.0;
                            ui.allocate_ui_with_layout(
                                vec2(bin_w, 20.0),
                                Layout::left_to_right(Align::TOP),
                                |ui| {
                                    ui.monospace(
                                        RichText::new(bin)
                                            .strong()
                                            .color(Color32::from_rgb(56, 189, 248)),
                                    );
                                },
                            );
                            ui.allocate_ui_with_layout(
                                vec2(desc_w, 20.0),
                                Layout::left_to_right(Align::TOP),
                                |ui| {
                                    ui.add(egui::Label::new(desc).wrap());
                                },
                            );
                        });
                    });
            }
        }
    }

    fn download_page(&mut self, ui: &mut Ui, content_w: f32) {
        let lang = self.lang;
        let ver = env!("CARGO_PKG_VERSION");
        ui.heading(lang.tr("下载与快速开始", "Download & Quick Start"));
        ui.hyperlink_to(
            lang.tr(
                "前往 GitHub Releases 最新版 ↗",
                "Open latest GitHub Release ↗",
            ),
            RELEASES_URL,
        );
        ui.add_space(8.0);

        let files = [
            (
                format!("ara-v{ver}-windows-x86_64-setup.exe"),
                lang.tr(
                    "Windows 安装器（默认当前用户免 UAC，可选加 PATH 与关联 .arakey）",
                    "Windows installer (per-user no-UAC default, PATH & .arakey association)",
                ),
            ),
            (
                format!("ara-v{ver}-windows-x86_64-portable.zip"),
                lang.tr(
                    "Windows 绿色便携包（ara-desktop.exe + ara-client.exe）",
                    "Windows portable ZIP (ara-desktop.exe + ara-client.exe)",
                ),
            ),
            (
                format!("ara-v{ver}-linux-x86_64.tar.gz"),
                lang.tr(
                    "Linux 客户端包（ara-desktop + ara-client，Ubuntu 22.04+）",
                    "Linux client archive (ara-desktop + ara-client, Ubuntu 22.04+)",
                ),
            ),
            (
                format!("ara-v{ver}-server-linux-x86_64.tar.gz"),
                lang.tr(
                    "Linux 服务端包（ara-control + ara-relayd + ara-tcp-bridge）",
                    "Linux server archive (ara-control + ara-relayd + ara-tcp-bridge)",
                ),
            ),
        ];

        let stroke_pad = ui.style().visuals.widgets.noninteractive.bg_stroke.width * 2.0;
        let inner_w = (content_w - 20.0 - stroke_pad).max(120.0);
        for (file, desc) in files {
            egui::Frame::group(ui.style())
                .inner_margin(egui::Margin::same(10))
                .show(ui, |ui| {
                    ui.set_width(inner_w);
                    click_to_copy_chip(ui, &file, &file, &file, lang);
                    ui.add_space(4.0);
                    ui.add(egui::Label::new(desc).wrap());
                });
            ui.add_space(6.0);
        }

        ui.add_space(8.0);
        ui.strong(lang.tr(
            "共享 CLI 速查（点击即复制）",
            "Shared CLI commands (click to copy)",
        ));
        ui.add_space(4.0);
        for cmd in [
            "ara-client status",
            "ara-client netcheck",
            "ara-control --tls-self-signed --bind 0.0.0.0:8443 --bootstrap-passkey-file bootstrap.arakey",
        ] {
            egui::Frame::new()
                .fill(ui.visuals().extreme_bg_color)
                .stroke(ui.visuals().widgets.noninteractive.bg_stroke)
                .corner_radius(6.0)
                .inner_margin(egui::Margin::symmetric(8, 6))
                .show(ui, |ui| {
                    ui.set_width((content_w - 16.0 - stroke_pad).max(120.0));
                    click_to_copy_chip(ui, cmd, cmd, cmd, lang);
                });
            ui.add_space(4.0);
        }
    }

    fn break_ui_pill(&mut self, ctx: &egui::Context, screen: Rect) {
        egui::Area::new(egui::Id::unique("ara_break_ui_pill"))
            .order(egui::Order::Foreground)
            .anchor(egui::Align2::CENTER_BOTTOM, vec2(0.0, -8.0))
            .show(ctx, |ui| {
                let max_w = (screen.width() - 16.0).max(180.0);
                egui::Frame::popup(ui.style())
                    .corner_radius(16.0)
                    .inner_margin(egui::Margin::symmetric(8, 4))
                    .show(ui, |ui| {
                        ui.set_max_width(max_w);
                        ui.horizontal_wrapped(|ui| {
                            ui.spacing_mut().item_spacing = vec2(4.0, 2.0);
                            ui.small(RichText::new("data:").weak());
                            for p in DataPreset::ALL {
                                if ui
                                    .selectable_label(self.preset == p, p.short_label())
                                    .clicked()
                                {
                                    self.apply_preset(p);
                                }
                            }
                        });
                    });
            });
    }
}

impl eframe::App for AraWebApp {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        self.draw_ui(ui);
    }
}

fn path_short(path: ActivePath) -> &'static str {
    match path {
        ActivePath::DirectQuic => "DirectQUIC",
        ActivePath::UdpRelay => "UdpRelay",
        ActivePath::DualRelay => "DualRelay",
        ActivePath::Tcp443Bridge => "TCP-443",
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
    let max_w = ui.available_width().max(40.0);
    let resp = egui::Frame::new()
        .fill(ui.visuals().faint_bg_color)
        .corner_radius(4.0)
        .inner_margin(egui::Margin::symmetric(6, 2))
        .show(ui, |ui| {
            ui.set_max_width((max_w - 12.0).max(28.0));
            ui.add(
                egui::Label::new(RichText::new(text).monospace().color(fg))
                    .wrap()
                    .sense(Sense::click()),
            )
        })
        .inner
        .on_hover_cursor(CursorIcon::PointingHand)
        .on_hover_text(lang.tr("点击复制", "Click to copy"));
    if resp.clicked() {
        ui.ctx().copy_text(value.to_owned());
        ui.ctx().data_mut(|d| d.insert_temp(id, now + 1.2));
    }
}

fn paint_topology(ui: &mut Ui, sim: &NetSim, lang: Lang, height: f32) {
    let w = ui.available_width().max(120.0);
    let (rect, _) = ui.allocate_exact_size(vec2(w, height), Sense::hover());
    if !ui.is_rect_visible(rect) {
        return;
    }
    let layout = compute_topology_layout(rect, w < 400.0);
    let p = ui.painter();
    let vis = ui.visuals();
    p.rect(
        rect,
        6.0,
        vis.extreme_bg_color,
        vis.widgets.noninteractive.bg_stroke,
        egui::StrokeKind::Inside,
    );

    let active = sim.active_path();
    let dim = vis.weak_text_color().linear_multiply(0.35);

    let route_pts: Vec<Pos2> = match active {
        ActivePath::DirectQuic => vec![layout.a, layout.b],
        ActivePath::UdpRelay => vec![layout.a, layout.r1, layout.b],
        ActivePath::DualRelay => vec![layout.a, layout.r1, layout.r2, layout.b],
        ActivePath::Tcp443Bridge => vec![layout.a, layout.tcp, layout.b],
    };

    for seg in [
        [layout.a, layout.b],
        [layout.a, layout.r1],
        [layout.r1, layout.b],
        [layout.r1, layout.r2],
        [layout.r2, layout.b],
        [layout.a, layout.tcp],
        [layout.tcp, layout.b],
    ] {
        p.line_segment(seg, Stroke::new(1.5, dim));
    }
    p.add(egui::Shape::line(
        route_pts.clone(),
        Stroke::new(3.0, active.color()),
    ));

    let segs = route_pts.len() - 1;
    let scaled = sim.phase() * segs as f32;
    let idx = (scaled.floor() as usize).min(segs - 1);
    let t = scaled - idx as f32;
    let pkt = pos2(
        egui::lerp(route_pts[idx].x..=route_pts[idx + 1].x, t),
        egui::lerp(route_pts[idx].y..=route_pts[idx + 1].y, t),
    );
    p.circle_filled(pkt, if layout.compact { 4.5 } else { 5.5 }, Color32::WHITE);
    p.circle_stroke(
        pkt,
        if layout.compact { 6.5 } else { 7.5 },
        Stroke::new(1.5, active.color()),
    );

    let centers = [layout.a, layout.b, layout.r1, layout.r2, layout.tcp];
    for (center, (title, lp, _, col)) in centers.into_iter().zip(layout.labels) {
        p.circle_filled(center, layout.node_r, col.linear_multiply(0.22));
        p.circle_stroke(center, layout.node_r, Stroke::new(1.8, col));
        p.text(
            lp,
            egui::Align2::CENTER_TOP,
            title,
            egui::FontId::monospace(layout.font_size),
            vis.text_color(),
        );
    }

    let banner_painter = p.with_clip_rect(layout.banner_rect);
    let max_banner_chars = ((layout.banner_rect.width() / 7.2).max(14.0)) as usize;
    let banner_text = truncate_middle(active.label(lang), max_banner_chars);
    banner_painter.text(
        layout.banner_rect.left_top(),
        egui::Align2::LEFT_TOP,
        banner_text,
        egui::FontId::proportional(if layout.compact { 11.0 } else { 12.0 }),
        active.color(),
    );
}

fn paint_sparkline(ui: &mut Ui, sim: &NetSim, width: f32, height: f32) {
    let w = width.max(120.0);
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
    p.with_clip_rect(inner).text(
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
    fn break_ui_query_parsing() {
        assert_eq!(DataPreset::parse_query(""), None);
        assert_eq!(DataPreset::parse_query("?preset=worst"), None);
        assert_eq!(
            DataPreset::parse_query("?break_ui=1"),
            Some(DataPreset::Demo)
        );
        assert_eq!(
            DataPreset::parse_query("?break_ui=1&preset=worst"),
            Some(DataPreset::WorstCase)
        );
        assert_eq!(
            DataPreset::parse_query("?foo=1&preset=empty&break_ui=true"),
            Some(DataPreset::Empty)
        );
        assert_eq!(
            DataPreset::parse_query("?break_ui=1&preset=one"),
            Some(DataPreset::Single)
        );
        assert_eq!(
            DataPreset::parse_query("?break_ui=1&preset=many"),
            Some(DataPreset::Many1024)
        );
    }

    #[test]
    fn truncate_middle_handles_ascii_cjk_and_emoji() {
        assert_eq!(truncate_middle("", 8), "");
        assert_eq!(truncate_middle("hello", 5), "hello");
        assert_eq!(truncate_middle("hello", 3), "h…o");
        let cjk = "非常长的备份文件名测试🚀终版.tar.zst";
        let out = truncate_middle(cjk, 12);
        assert!(out.chars().count() <= 12);
        assert!(out.contains('…'));
        assert!(out.starts_with("非常长"));
        assert!(out.ends_with(".zst"));
    }

    #[test]
    fn topology_layout_has_no_collisions_and_stays_contained() {
        for w in [240.0_f32, 280.0, 320.0, 375.0, 430.0, 760.0, 1240.0] {
            let h = if w < 560.0 { 220.0 } else { 260.0 };
            let rect = Rect::from_min_size(Pos2::ZERO, vec2(w, h));
            let layout = compute_topology_layout(rect, w < 400.0);
            let nodes = [layout.a, layout.b, layout.r1, layout.r2, layout.tcp];
            for (i, &c) in nodes.iter().enumerate() {
                assert!(
                    c.x - layout.node_r >= rect.left()
                        && c.x + layout.node_r <= rect.right()
                        && c.y - layout.node_r >= layout.banner_rect.bottom()
                        && c.y + layout.node_r <= rect.bottom(),
                    "node {i} out of bounds at w={w}: {c:?}"
                );
                for (j, &other) in nodes.iter().enumerate().skip(i + 1) {
                    assert!(
                        c.distance(other) > layout.node_r * 2.0 + 2.0,
                        "nodes {i} and {j} collide at w={w}"
                    );
                }
            }
            for (i, (_, _, lrect, _)) in layout.labels.iter().enumerate() {
                assert!(
                    lrect.left() >= rect.left() - 1.0
                        && lrect.right() <= rect.right() + 1.0
                        && lrect.bottom() <= rect.bottom() + 1.0,
                    "label {i} out of bounds at w={w}: {lrect:?}"
                );
                for (j, (_, _, other, _)) in layout.labels.iter().enumerate().skip(i + 1) {
                    assert!(
                        !lrect.intersects(*other),
                        "labels {i} and {j} overlap at w={w}: {lrect:?} vs {other:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn responsive_viewports_tabs_langs_themes_and_presets() {
        let viewports = [
            (320.0_f32, 568.0_f32),
            (375.0, 812.0),
            (430.0, 932.0),
            (768.0, 1024.0),
            (900.0, 700.0),
            (1280.0, 800.0),
        ];

        for (w, h) in viewports {
            let ctx = egui::Context::default();
            let mut app = AraWebApp::new(&ctx);
            app.break_ui_enabled = true;
            let screen = Rect::from_min_size(Pos2::ZERO, vec2(w, h));
            let mut t = 0.0;

            for preset in DataPreset::ALL {
                app.apply_preset(preset);
                for tab in ActiveTab::ALL {
                    app.tab = tab;
                    let chapters: &[DocChapter] = if tab == ActiveTab::Docs {
                        &DocChapter::ALL
                    } else {
                        &[DocChapter::QuickStart]
                    };
                    for &ch in chapters {
                        app.doc_chapter = ch;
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
                                        screen_rect: Some(screen),
                                        time: Some(t),
                                        ..Default::default()
                                    },
                                    |ui| app.draw_ui(ui),
                                );
                                out.textures_delta.clear();
                                assert!(
                                    !app.last_topbar_overlap,
                                    "topbar overlap at {w}x{h} tab={tab:?} lang={lang:?} dark={dark} preset={preset:?}"
                                );
                                let used = ctx.globally_used_rect();
                                assert!(
                                    used.right() <= screen.right() + 2.0,
                                    "horizontal overflow at {w}x{h} tab={tab:?} ch={ch:?} lang={lang:?} dark={dark} preset={preset:?}: used={} screen={}",
                                    used.right(),
                                    screen.right()
                                );
                            }
                        }
                    }
                }
            }
            t += 0.05;
            let mut out = ctx.run_ui(
                egui::RawInput {
                    screen_rect: Some(screen),
                    time: Some(t),
                    ..Default::default()
                },
                |ui| app.draw_ui(ui),
            );
            out.textures_delta.clear();
            let used = ctx.globally_used_rect();
            assert!(
                used.right() <= screen.right() + 2.0,
                "final frame horizontal overflow at {w}x{h}: used={} screen={}",
                used.right(),
                screen.right()
            );
        }
    }

    #[test]
    fn shell_worst_case_no_overflow_across_viewports() {
        for (w, h) in [
            (320.0_f32, 568.0_f32),
            (375.0, 812.0),
            (430.0, 932.0),
            (768.0, 1024.0),
            (1280.0, 800.0),
        ] {
            let ctx = egui::Context::default();
            let mut app = AraWebApp::new(&ctx);
            app.tab = ActiveTab::Lab;
            app.apply_preset(DataPreset::WorstCase);
            for cmd in [
                "help",
                "ara-client -help",
                "ip a",
                "ls -la /etc/ara",
                "ara-client status",
                "cat /etc/os-release",
            ] {
                app.shell
                    .execute(cmd, 0.0, &mut app.sim, &app.peers, app.preset, Lang::Zh);
            }
            let screen = Rect::from_min_size(Pos2::ZERO, vec2(w, h));
            let mut t = 0.2;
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
                            screen_rect: Some(screen),
                            time: Some(t),
                            ..Default::default()
                        },
                        |ui| app.draw_ui(ui),
                    );
                    out.textures_delta.clear();
                    assert!(
                        !app.last_topbar_overlap,
                        "topbar overlap with shell at {w}x{h} lang={lang:?} dark={dark}"
                    );
                    let used = ctx.globally_used_rect();
                    assert!(
                        used.right() <= screen.right() + 2.0,
                        "shell horizontal overflow at {w}x{h} lang={lang:?} dark={dark}: used={} screen={}",
                        used.right(),
                        screen.right()
                    );
                }
            }
        }
    }
}

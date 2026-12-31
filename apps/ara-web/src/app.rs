//! Authentic `egui.rs`-style native workbench showcase for Ara (`eframe + egui`).

use egui::{
    Align, Color32, CursorIcon, Layout, Pos2, Rect, RichText, Sense, Stroke, Ui, pos2, vec2,
};

use crate::docs::{DocChapter, about_page, changelog_page, docs_page};
use crate::i18n::{Lang, detect_initial_lang};
use crate::logo::paint_emblem;
use crate::shell::{MockShell, ShellEnv};
use crate::sim::{ActivePath, NetSim};

const GITHUB_URL: &str = "https://github.com/srf-27/ara";
const RELEASES_URL: &str = "https://github.com/srf-27/ara/releases/latest";
const NARROW_BREAKPOINT: f32 = 1200.0;
const FULL_THEME_BUTTONS_BREAKPOINT: f32 = 860.0;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WorkbenchWindow {
    Topology,
    Terminal,
    Peers,
    Docs,
    Changelog,
    About,
}

impl WorkbenchWindow {
    const ALL: [Self; 6] = [
        Self::Topology,
        Self::Terminal,
        Self::Peers,
        Self::Docs,
        Self::Changelog,
        Self::About,
    ];

    const fn title(self, lang: Lang) -> &'static str {
        match (lang, self) {
            (Lang::Zh, Self::Topology) => "弱网拓扑",
            (Lang::Zh, Self::Terminal) => "终端",
            (Lang::Zh, Self::Peers) => "房间成员 / P99 / 传输",
            (Lang::Zh, Self::Docs) => "部署与接入教程",
            (Lang::Zh, Self::Changelog) => "更新日志",
            (Lang::Zh, Self::About) => "关于 Ara",
            (Lang::En, Self::Topology) => "Weak-Net Topology",
            (Lang::En, Self::Terminal) => "Terminal",
            (Lang::En, Self::Peers) => "Peers, P99 & Transfers",
            (Lang::En, Self::Docs) => "Deploy & Access Guide",
            (Lang::En, Self::Changelog) => "Changelog",
            (Lang::En, Self::About) => "About Ara",
        }
    }

    const fn index(self) -> usize {
        match self {
            Self::Topology => 0,
            Self::Terminal => 1,
            Self::Peers => 2,
            Self::Docs => 3,
            Self::Changelog => 4,
            Self::About => 5,
        }
    }

    const fn short_label(self, lang: Lang) -> &'static str {
        match (lang, self) {
            (Lang::Zh, Self::Topology) => "拓扑",
            (Lang::Zh, Self::Terminal) => "终端",
            (Lang::Zh, Self::Peers) => "成员与传输",
            (Lang::Zh, Self::Docs) => "教程",
            (Lang::Zh, Self::Changelog) => "更新",
            (Lang::Zh, Self::About) => "关于",
            (Lang::En, Self::Topology) => "Topology",
            (Lang::En, Self::Terminal) => "Terminal",
            (Lang::En, Self::Peers) => "Peers & P99",
            (Lang::En, Self::Docs) => "Guide",
            (Lang::En, Self::Changelog) => "Updates",
            (Lang::En, Self::About) => "About",
        }
    }

    const fn id_key(self) -> &'static str {
        match self {
            Self::Topology => "ara_web_win_topology",
            Self::Terminal => "ara_web_win_terminal",
            Self::Peers => "ara_web_win_peers",
            Self::Docs => "ara_web_win_docs",
            Self::Changelog => "ara_web_win_changelog",
            Self::About => "ara_web_win_about",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NarrowView {
    Intro,
    Window(WorkbenchWindow),
}

impl NarrowView {
    const ALL: [Self; 7] = [
        Self::Intro,
        Self::Window(WorkbenchWindow::Topology),
        Self::Window(WorkbenchWindow::Terminal),
        Self::Window(WorkbenchWindow::Peers),
        Self::Window(WorkbenchWindow::Docs),
        Self::Window(WorkbenchWindow::Changelog),
        Self::Window(WorkbenchWindow::About),
    ];

    const fn short_label(self, lang: Lang) -> &'static str {
        match self {
            Self::Intro => lang.tr("简介", "Intro"),
            Self::Window(win) => win.short_label(lang),
        }
    }

    const fn id_key(self) -> &'static str {
        match self {
            Self::Intro => "ara_web_narrow_intro",
            Self::Window(win) => win.id_key(),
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

    #[cfg(any(all(target_arch = "wasm32", feature = "test-harness"), test))]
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
    #[cfg(all(target_arch = "wasm32", feature = "test-harness"))]
    {
        let search = web_sys::window()?.location().search().ok()?;
        DataPreset::parse_query(&search)
    }
    #[cfg(not(all(target_arch = "wasm32", feature = "test-harness")))]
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
    side_panel_open: bool,
    win_topology: bool,
    win_terminal: bool,
    win_peers: bool,
    win_docs: bool,
    win_changelog: bool,
    win_about: bool,
    narrow_active: NarrowView,
    organize_windows_pending: bool,
    doc_chapter: DocChapter,
    doc_drawer_open: bool,
    doc_scroll_to_top: bool,
    doc_pull_next: f32,
    doc_switch_cooldown_until: f64,
    sim: NetSim,
    preset: DataPreset,
    break_ui_enabled: bool,
    peers: Vec<PeerRow>,
    shell: MockShell,
    last_time: f64,
    last_topbar_overlap: bool,
    last_topbar_height: f32,
    last_window_rects: [Option<Rect>; 6],
}

impl AraWebApp {
    pub fn new(_ctx: &egui::Context) -> Self {
        let initial_break_ui = detect_break_ui_query();
        let preset = initial_break_ui.unwrap_or(DataPreset::Demo);
        let mut app = Self {
            lang: detect_initial_lang(),
            side_panel_open: true,
            win_topology: true,
            win_terminal: true,
            win_peers: false,
            win_docs: false,
            win_changelog: false,
            win_about: false,
            narrow_active: NarrowView::Window(WorkbenchWindow::Topology),
            organize_windows_pending: false,
            doc_chapter: DocChapter::QuickStart,
            doc_drawer_open: false,
            doc_scroll_to_top: false,
            doc_pull_next: 0.0,
            doc_switch_cooldown_until: -10.0,
            sim: NetSim::default(),
            preset,
            break_ui_enabled: initial_break_ui.is_some(),
            peers: Vec::new(),
            shell: MockShell::default(),
            last_time: 0.0,
            last_topbar_overlap: false,
            last_topbar_height: 0.0,
            last_window_rects: [None; 6],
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
                "2026-12-31-prod-backup-cluster-east-asia-非常长的备份文件名-no-spaces-anywhere-v0.2.11-final-FINAL.tar.zst.enc"
            }
            DataPreset::Empty => "—",
            _ => "demo-bundle.tar.zst",
        }
    }

    fn window_open_mut(&mut self, win: WorkbenchWindow) -> &mut bool {
        match win {
            WorkbenchWindow::Topology => &mut self.win_topology,
            WorkbenchWindow::Terminal => &mut self.win_terminal,
            WorkbenchWindow::Peers => &mut self.win_peers,
            WorkbenchWindow::Docs => &mut self.win_docs,
            WorkbenchWindow::Changelog => &mut self.win_changelog,
            WorkbenchWindow::About => &mut self.win_about,
        }
    }

    fn window_is_open(&self, win: WorkbenchWindow) -> bool {
        match win {
            WorkbenchWindow::Topology => self.win_topology,
            WorkbenchWindow::Terminal => self.win_terminal,
            WorkbenchWindow::Peers => self.win_peers,
            WorkbenchWindow::Docs => self.win_docs,
            WorkbenchWindow::Changelog => self.win_changelog,
            WorkbenchWindow::About => self.win_about,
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

        let screen = ui.max_rect();
        let narrow = screen.width() < NARROW_BREAKPOINT;
        if narrow {
            self.last_window_rects = [None; 6];
            self.organize_windows_pending = true;
            if self.narrow_active != NarrowView::Window(WorkbenchWindow::Docs) {
                self.doc_drawer_open = false;
                self.doc_pull_next = 0.0;
            }
        } else {
            self.doc_drawer_open = false;
            self.doc_pull_next = 0.0;
        }

        let animating = if narrow {
            matches!(
                self.narrow_active,
                NarrowView::Window(WorkbenchWindow::Topology | WorkbenchWindow::Peers)
            )
        } else {
            self.win_topology || self.win_peers
        };
        if animating || shell_streaming {
            ctx.request_repaint_after(std::time::Duration::from_millis(40));
        }

        let top_frame = egui::Frame::side_top_panel(&ctx.global_style())
            .inner_margin(egui::Margin::symmetric(8, 4));
        let top_resp = egui::Panel::top("ara_web_topbar")
            .frame(top_frame)
            .show(ui, |ui| self.top_bar(ui, narrow));
        self.last_topbar_height = top_resp.response.rect.height();

        if !narrow && self.side_panel_open {
            let side_w = 236.0;
            egui::Panel::left("ara_web_side_panel")
                .resizable(false)
                .exact_size(side_w)
                .show(ui, |ui| self.side_panel(ui));
        }

        let mut central_rect = screen;
        let mut ping_ip: Option<String> = None;

        egui::CentralPanel::default().show(ui, |ui| {
            central_rect = ui.max_rect();
            if narrow {
                let avail_w = ui.available_width();
                let pad_x = if avail_w < 480.0 { 4.0 } else { 10.0 };
                let content_w = (avail_w - pad_x * 2.0).max(160.0);
                let is_docs = self.narrow_active == NarrowView::Window(WorkbenchWindow::Docs);
                let mut scroll = egui::ScrollArea::vertical()
                    .id_salt(("ara_web_narrow_scroll", self.narrow_active.id_key()))
                    .auto_shrink([false, false]);
                if is_docs && self.doc_scroll_to_top {
                    scroll = scroll.vertical_scroll_offset(0.0);
                    self.doc_scroll_to_top = false;
                }
                let wheel_down = if is_docs && !self.doc_drawer_open {
                    ctx.input(|i| {
                        i.events.iter().fold(0.0_f32, |acc, ev| {
                            if let egui::Event::MouseWheel { unit, delta, .. } = ev {
                                let px = match unit {
                                    egui::MouseWheelUnit::Point => -delta.y,
                                    egui::MouseWheelUnit::Line => -delta.y * 24.0,
                                    egui::MouseWheelUnit::Page => -delta.y * 120.0,
                                };
                                acc + px.max(0.0)
                            } else {
                                acc
                            }
                        })
                    })
                } else {
                    0.0
                };
                let mut chapter_changed = false;
                let scroll_out = scroll.show(ui, |ui| {
                    let inner_avail = (ui.available_width() - pad_x * 2.0)
                        .min(content_w)
                        .floor()
                        .max(160.0);
                    egui::Frame::new()
                        .inner_margin(egui::Margin::symmetric(pad_x as i8, 8))
                        .show(ui, |ui| {
                            ui.set_width(inner_avail);
                            ui.set_max_width(inner_avail);
                            match self.narrow_active {
                                NarrowView::Intro => {
                                    egui::Frame::group(ui.style())
                                        .inner_margin(egui::Margin::same(12))
                                        .show(ui, |ui| {
                                            let w = ui.available_width().floor().max(100.0);
                                            ui.set_width(w);
                                            ui.set_max_width(w);
                                            self.render_ara_intro(ui, true);
                                        });
                                    ui.add_space(10.0);
                                    ui.horizontal_wrapped(|ui| {
                                        ui.spacing_mut().item_spacing.x = 4.0;
                                        ui.label(
                                            RichText::new("MIT / Apache-2.0 ·")
                                                .size(11.5)
                                                .weak(),
                                        );
                                        ui.add(egui::Hyperlink::from_label_and_url(
                                            RichText::new("egui").size(11.5).weak(),
                                            "https://github.com/emilk/egui",
                                        ));
                                    });
                                }
                                NarrowView::Window(win) => {
                                    let (ip, ch_changed) = self.render_window_body(
                                        ui,
                                        win,
                                        inner_avail,
                                        true,
                                        Some(central_rect),
                                    );
                                    if let Some(ip) = ip {
                                        ping_ip = Some(ip);
                                    }
                                    chapter_changed = ch_changed;
                                }
                            }
                            if self.break_ui_enabled {
                                ui.add_space(44.0);
                            }
                        });
                });
                if chapter_changed {
                    self.doc_scroll_to_top = true;
                    self.doc_pull_next = 0.0;
                    ctx.request_repaint();
                } else if is_docs && !self.doc_drawer_open {
                    const DOC_PULL_NEXT_THRESHOLD: f32 = 68.0;
                    let next_ch = (self.doc_chapter.index() + 1 < DocChapter::ALL.len())
                        .then(|| DocChapter::ALL[self.doc_chapter.index() + 1]);
                    let max_scroll_y =
                        (scroll_out.content_size.y - scroll_out.inner_rect.height()).max(0.0);
                    let at_bottom = scroll_out.state.clamped_offset().y >= max_scroll_y - 4.0;
                    let (pointer_down, drag_down) = ctx.input(|i| {
                        let down = i.pointer.primary_down();
                        let drag = if down
                            && i.pointer
                                .interact_pos()
                                .is_some_and(|p| scroll_out.inner_rect.contains(p))
                        {
                            (-i.pointer.delta().y).max(0.0)
                        } else {
                            0.0
                        };
                        (down, drag)
                    });
                    if now >= self.doc_switch_cooldown_until
                        && at_bottom
                        && let Some(target_ch) = next_ch
                    {
                        let pull = wheel_down.max(drag_down);
                        if pull > 0.0 {
                            self.doc_pull_next += pull;
                            ctx.request_repaint();
                        } else if !pointer_down && self.doc_pull_next > 0.0 {
                            self.doc_pull_next = (self.doc_pull_next - dt * 220.0).max(0.0);
                            if self.doc_pull_next > 0.0 {
                                ctx.request_repaint();
                            }
                        }
                        if self.doc_pull_next >= DOC_PULL_NEXT_THRESHOLD {
                            self.doc_chapter = target_ch;
                            self.doc_pull_next = 0.0;
                            self.doc_scroll_to_top = true;
                            self.doc_switch_cooldown_until = now + 0.45;
                            ctx.request_repaint();
                        }
                    } else if !at_bottom || next_ch.is_none() {
                        self.doc_pull_next = 0.0;
                    }
                }
            } else {
                let lang = self.lang;
                ui.vertical(|ui| {
                    ui.add_space(4.0);
                    ui.horizontal_wrapped(|ui| {
                        ui.label(
                            RichText::new(lang.tr(
                                "Ara 原生工作台 — 左侧勾选可开关交互窗口，支持拖拽、缩放与折叠。",
                                "Ara Native Workbench — toggle interactive windows from the left panel; drag, resize, or collapse freely.",
                            ))
                            .weak(),
                        );
                        if !self.win_topology
                            && !self.win_terminal
                            && !self.win_peers
                            && !self.win_docs
                            && !self.win_changelog
                            && !self.win_about
                            && ui
                                .button(lang.tr("恢复默认窗口", "Restore defaults"))
                                .clicked()
                        {
                            self.win_topology = true;
                            self.win_terminal = true;
                            self.organize_windows_pending = true;
                        }
                    });
                });
            }
        });

        if !narrow && let Some(ip) = self.draw_floating_windows(&ctx, central_rect) {
            ping_ip = Some(ip);
        }

        if let Some(ip) = ping_ip {
            let cmd = format!("ara-client ping {ip}");
            self.shell.execute(
                &cmd,
                now,
                &mut self.sim,
                &self.peers,
                self.preset,
                self.lang,
            );
            if narrow {
                self.narrow_active = NarrowView::Window(WorkbenchWindow::Terminal);
            } else {
                self.win_terminal = true;
            }
        }

        if self.break_ui_enabled {
            self.break_ui_pill(&ctx, screen);
        }
    }

    fn top_bar(&mut self, ui: &mut Ui, narrow: bool) {
        let lang = self.lang;
        let panel_rect = ui.max_rect();
        let mut overlap = false;

        if !narrow {
            let mut left_max_x = panel_rect.left();
            let mut right_min_x = panel_rect.right();
            egui::MenuBar::new().style(topbar_menu_style).ui(ui, |ui| {
                ui.spacing_mut().item_spacing.x = 6.0;
                let toggle_resp = ui
                    .add(egui::Button::selectable(self.side_panel_open, "☰"))
                    .on_hover_text(lang.tr("折叠/展开侧栏", "Toggle side panel"));
                left_max_x = left_max_x.max(toggle_resp.rect.right());
                if toggle_resp.clicked() {
                    self.side_panel_open = !self.side_panel_open;
                }
                left_max_x = left_max_x.max(paint_emblem(ui, 18.0).rect.right());
                left_max_x = left_max_x.max(ui.strong("Ara").rect.right());
                left_max_x = left_max_x.max(
                    ui.label(
                        RichText::new(format!("v{}", env!("CARGO_PKG_VERSION")))
                            .size(11.5)
                            .weak(),
                    )
                    .rect
                    .right(),
                );
                ui.add_space(4.0);
                let org_resp = ui.button(lang.tr("整理窗口", "Organize windows"));
                left_max_x = left_max_x.max(org_resp.rect.right());
                if org_resp.clicked() {
                    self.organize_windows_pending = true;
                }

                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    ui.spacing_mut().item_spacing.x = 6.0;
                    right_min_x = right_min_x.min(
                        ui.hyperlink_to(lang.tr("发行版", "Releases"), RELEASES_URL)
                            .rect
                            .left(),
                    );
                    right_min_x =
                        right_min_x.min(ui.hyperlink_to("GitHub", GITHUB_URL).rect.left());
                    ui.add_space(4.0);
                    let lang_resp = ui.button(lang.button_label());
                    right_min_x = right_min_x.min(lang_resp.rect.left());
                    if lang_resp.clicked() {
                        self.lang = self.lang.toggle();
                    }
                    if panel_rect.width() >= FULL_THEME_BUTTONS_BREAKPOINT {
                        let theme_resp = ui
                            .scope(|ui| {
                                egui::widgets::global_theme_preference_buttons(ui);
                            })
                            .response;
                        right_min_x = right_min_x.min(theme_resp.rect.left());
                    } else {
                        let dark = ui.visuals().dark_mode;
                        let theme_resp = ui.button(if dark { "☀" } else { "🌙" });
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
                    }
                });
            });
            overlap =
                left_max_x > right_min_x + 0.5 || ui.min_rect().right() > panel_rect.right() + 2.0;
        } else {
            ui.style_mut().spacing.button_padding = vec2(6.0, 2.0);
            ui.style_mut().spacing.interact_size.y = 24.0;
            let mut left_max_x = panel_rect.left();
            let mut right_min_x = panel_rect.right();
            let show_links_row1 = panel_rect.width() >= 360.0;
            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing.y = 4.0;
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 6.0;
                    left_max_x = left_max_x.max(paint_emblem(ui, 18.0).rect.right());
                    left_max_x = left_max_x.max(ui.strong("Ara").rect.right());
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        ui.spacing_mut().item_spacing.x = 6.0;
                        if show_links_row1 {
                            right_min_x = right_min_x.min(
                                ui.hyperlink_to(lang.tr("发行版", "Releases"), RELEASES_URL)
                                    .rect
                                    .left(),
                            );
                            right_min_x =
                                right_min_x.min(ui.hyperlink_to("GitHub", GITHUB_URL).rect.left());
                        }
                        let dark = ui.visuals().dark_mode;
                        let theme_resp = ui.button(if dark { "☀" } else { "🌙" });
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
                        let lang_resp = ui.button(lang.button_label());
                        right_min_x = right_min_x.min(lang_resp.rect.left());
                        if lang_resp.clicked() {
                            self.lang = self.lang.toggle();
                        }
                    });
                });
                let row2_resp = ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing = vec2(4.0, 4.0);
                    for view in NarrowView::ALL {
                        if ui
                            .add(egui::Button::selectable(
                                self.narrow_active == view,
                                view.short_label(lang),
                            ))
                            .clicked()
                        {
                            self.narrow_active = view;
                        }
                    }
                });
                if !show_links_row1 {
                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = 8.0;
                        ui.hyperlink_to("GitHub", GITHUB_URL);
                        ui.hyperlink_to(lang.tr("发行版", "Releases"), RELEASES_URL);
                    });
                }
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

    fn render_ara_intro(&mut self, ui: &mut Ui, narrow: bool) {
        let lang = self.lang;
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 6.0;
            paint_emblem(ui, 24.0);
            ui.strong(RichText::new("Ara").size(15.0));
            ui.label(
                RichText::new(format!("v{}", env!("CARGO_PKG_VERSION")))
                    .size(11.5)
                    .weak(),
            );
        });
        ui.add_space(4.0);
        ui.add(
            egui::Label::new(
                RichText::new(lang.tr(
                    "面向弱网环境的纯 Rust 覆盖网络与点对点多流文件传输套件。",
                    "Pure-Rust overlay networking & multi-stream P2P file transfer for weak networks.",
                ))
                .color(ui.visuals().weak_text_color()),
            )
            .wrap(),
        );
        ui.add_space(6.0);
        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().item_spacing = vec2(8.0, 4.0);
            if ui.button(lang.tr("更新日志", "Changelog")).clicked() {
                if narrow {
                    self.narrow_active = NarrowView::Window(WorkbenchWindow::Changelog);
                } else {
                    self.win_changelog = true;
                    ui.ctx().move_to_top(egui::LayerId::new(
                        egui::Order::Middle,
                        egui::Id::unique(WorkbenchWindow::Changelog.id_key()),
                    ));
                }
            }
            if ui.button(lang.tr("关于", "About")).clicked() {
                if narrow {
                    self.narrow_active = NarrowView::Window(WorkbenchWindow::About);
                } else {
                    self.win_about = true;
                    ui.ctx().move_to_top(egui::LayerId::new(
                        egui::Order::Middle,
                        egui::Id::unique(WorkbenchWindow::About.id_key()),
                    ));
                }
            }
            ui.hyperlink_to("GitHub", GITHUB_URL);
            ui.hyperlink_to(lang.tr("下载发行版", "Releases"), RELEASES_URL);
        });
    }

    fn side_panel(&mut self, ui: &mut Ui) {
        let lang = self.lang;
        let scroll_max_h = (ui.available_height() - 26.0).max(80.0);
        egui::ScrollArea::vertical()
            .id_salt("ara_web_side_scroll")
            .max_height(scroll_max_h)
            .auto_shrink([false, false])
            .show(ui, |ui| {
                let w = ui.available_width().floor().max(120.0);
                ui.set_max_width(w);
                ui.add_space(4.0);
                self.render_ara_intro(ui, false);
                ui.add_space(4.0);
                ui.separator();
                ui.add_space(2.0);
                ui.strong(lang.tr("交互窗口", "Windows"));
                for win in WorkbenchWindow::ALL {
                    let mut open = self.window_is_open(win);
                    if ui.checkbox(&mut open, win.title(lang)).changed() {
                        *self.window_open_mut(win) = open;
                    }
                }
                ui.add_space(4.0);
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing = vec2(6.0, 4.0);
                    if ui.button(lang.tr("整理窗口", "Organize")).clicked() {
                        self.organize_windows_pending = true;
                    }
                    if ui.button(lang.tr("全部关闭", "Close all")).clicked() {
                        self.win_topology = false;
                        self.win_terminal = false;
                        self.win_peers = false;
                        self.win_docs = false;
                        self.win_changelog = false;
                        self.win_about = false;
                    }
                });
            });

        ui.with_layout(Layout::bottom_up(Align::LEFT), |ui| {
            ui.add_space(2.0);
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing.x = 4.0;
                ui.label(RichText::new("MIT / Apache-2.0 ·").size(11.5).weak());
                ui.add(egui::Hyperlink::from_label_and_url(
                    RichText::new("egui").size(11.5).weak(),
                    "https://github.com/emilk/egui",
                ));
            });
        });
    }

    fn draw_floating_windows(&mut self, ctx: &egui::Context, central_rect: Rect) -> Option<String> {
        let lang = self.lang;
        let organize = self.organize_windows_pending;
        self.organize_windows_pending = false;

        let cw = central_rect.width().max(260.0);
        let ch = central_rect.height().max(220.0);
        let top_y = central_rect.top() + 36.0;
        let max_w = (cw - 24.0).max(220.0);
        let max_h = (ch - 48.0).max(180.0);
        let side_by_side = cw >= 920.0;

        let topo_def_w = if side_by_side {
            (cw * 0.49).clamp(360.0, 560.0)
        } else {
            540.0
        }
        .min(max_w);
        let topo_def_h = (ch * 0.64).clamp(320.0, 480.0).min(max_h);
        let term_def_w = if side_by_side {
            (cw - topo_def_w - 38.0).clamp(320.0, 580.0)
        } else {
            560.0
        }
        .min(max_w);
        let term_def_h = (ch * 0.64).clamp(300.0, 480.0).min(max_h);

        let mut slot: usize = 0;
        let mut next_pos = |win_w: f32, win_h: f32| -> Option<Pos2> {
            if !organize {
                return None;
            }
            let x_max = (central_rect.right() - win_w - 8.0).max(central_rect.left() + 8.0);
            let y_max = (central_rect.bottom() - win_h - 8.0).max(central_rect.top() + 8.0);
            let pos = if side_by_side && slot == 0 {
                pos2(central_rect.left() + 12.0, top_y)
            } else if side_by_side && slot == 1 {
                pos2((central_rect.left() + topo_def_w + 26.0).min(x_max), top_y)
            } else {
                let x = (central_rect.left() + 16.0 + (slot as f32) * 24.0).min(x_max);
                let y = (top_y + 4.0 + (slot as f32) * 28.0).min(y_max);
                pos2(x, y)
            };
            slot += 1;
            Some(pos)
        };

        self.last_window_rects = [None; 6];
        let mut ping_ip: Option<String> = None;

        for win_kind in WorkbenchWindow::ALL {
            if !self.window_is_open(win_kind) {
                continue;
            }
            let (def_w, def_h, def_pos) = match win_kind {
                WorkbenchWindow::Topology => (
                    topo_def_w,
                    topo_def_h,
                    pos2(central_rect.left() + 12.0, top_y),
                ),
                WorkbenchWindow::Terminal => {
                    let dp = if side_by_side {
                        pos2(
                            (central_rect.left() + topo_def_w + 26.0).min(
                                (central_rect.right() - term_def_w - 8.0)
                                    .max(central_rect.left() + 8.0),
                            ),
                            top_y,
                        )
                    } else {
                        pos2(central_rect.left() + 24.0, top_y + 30.0)
                    };
                    (term_def_w, term_def_h, dp)
                }
                WorkbenchWindow::Peers => (
                    520.0_f32.min(max_w),
                    480.0_f32.min(max_h),
                    pos2(central_rect.left() + 36.0, top_y + 44.0),
                ),
                WorkbenchWindow::Docs => (
                    760.0_f32.min(max_w),
                    540.0_f32.min(max_h),
                    pos2(central_rect.left() + 48.0, top_y + 24.0),
                ),
                WorkbenchWindow::Changelog => (
                    640.0_f32.min(max_w),
                    520.0_f32.min(max_h),
                    pos2(central_rect.left() + 54.0, top_y + 30.0),
                ),
                WorkbenchWindow::About => (
                    620.0_f32.min(max_w),
                    520.0_f32.min(max_h),
                    pos2(central_rect.left() + 60.0, top_y + 36.0),
                ),
            };
            let def_w = def_w.floor();
            let def_h = def_h.floor();
            let min_w = 220.0_f32.min(def_w).floor();
            let min_h = 160.0_f32.min(def_h).floor();

            let mut open = true;
            let mut win = egui::Window::new(win_kind.title(lang))
                .id(egui::Id::unique(win_kind.id_key()))
                .open(&mut open)
                .collapsible(true)
                .resizable(true)
                .constrain_to(central_rect)
                .default_pos(def_pos)
                .default_size([def_w, def_h])
                .min_size([min_w, min_h]);
            if let Some(pos) = next_pos(def_w, def_h) {
                win = win.current_pos(pos);
            }
            let resp = win.show(ctx, |ui| {
                if win_kind == WorkbenchWindow::Terminal {
                    self.shell.ui(
                        ui,
                        ShellEnv {
                            sim: &mut self.sim,
                            peers: &self.peers,
                            preset: self.preset,
                            lang: self.lang,
                        },
                        None,
                        "shell_workbench",
                    );
                } else {
                    let mut scroll = egui::ScrollArea::vertical()
                        .id_salt(("ara_web_win_scroll", win_kind.id_key()))
                        .auto_shrink([false, false]);
                    if win_kind == WorkbenchWindow::Docs && self.doc_scroll_to_top {
                        scroll = scroll.vertical_scroll_offset(0.0);
                        self.doc_scroll_to_top = false;
                    }
                    scroll.show(ui, |ui| {
                        let body_w = ui.available_width().floor().max(120.0);
                        ui.set_max_width(body_w);
                        let (ip, ch_changed) =
                            self.render_window_body(ui, win_kind, body_w, false, None);
                        if let Some(ip) = ip {
                            ping_ip = Some(ip);
                        }
                        if ch_changed {
                            self.doc_scroll_to_top = true;
                        }
                    });
                }
            });
            self.last_window_rects[win_kind.index()] = resp.map(|r| r.response.rect);
            *self.window_open_mut(win_kind) = open;
        }
        ping_ip
    }

    fn render_window_body(
        &mut self,
        ui: &mut Ui,
        win: WorkbenchWindow,
        avail_w: f32,
        narrow: bool,
        drawer_bounds: Option<Rect>,
    ) -> (Option<String>, bool) {
        let content_w = avail_w.max(160.0);
        match win {
            WorkbenchWindow::Topology => {
                let topo_h = if content_w < 340.0 { 190.0 } else { 220.0 };
                self.lab_controls_and_canvas(ui, content_w, topo_h);
                (None, false)
            }
            WorkbenchWindow::Terminal => {
                let scroll_h = if narrow { Some(280.0) } else { None };
                self.shell.ui(
                    ui,
                    ShellEnv {
                        sim: &mut self.sim,
                        peers: &self.peers,
                        preset: self.preset,
                        lang: self.lang,
                    },
                    scroll_h,
                    if narrow {
                        "shell_narrow"
                    } else {
                        "shell_workbench"
                    },
                );
                (None, false)
            }
            WorkbenchWindow::Peers => {
                self.transfer_widget(ui, content_w);
                ui.add_space(8.0);
                ui.separator();
                ui.strong(self.lang.tr("链路质量 P99", "Link Quality P99"));
                ui.add_space(4.0);
                paint_sparkline(ui, &self.sim, content_w, 108.0);
                ui.add_space(8.0);
                ui.separator();
                (self.peer_list_widget(ui, content_w, 240.0), false)
            }
            WorkbenchWindow::Docs => {
                let pull_progress = (self.doc_pull_next / 68.0).clamp(0.0, 1.0);
                let changed = docs_page(
                    ui,
                    &mut self.doc_chapter,
                    &mut self.doc_drawer_open,
                    pull_progress,
                    drawer_bounds,
                    self.lang,
                    content_w,
                );
                (None, changed)
            }
            WorkbenchWindow::Changelog => {
                changelog_page(ui, self.lang, content_w);
                (None, false)
            }
            WorkbenchWindow::About => {
                about_page(ui, self.lang, content_w, RELEASES_URL);
                (None, false)
            }
        }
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

    fn lab_controls_and_canvas(&mut self, ui: &mut Ui, avail_w: f32, height: f32) {
        let lang = self.lang;
        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().item_spacing = vec2(6.0, 4.0);
            self.preset_chips(ui);
        });
        ui.add_space(4.0);
        let two_col_sliders = avail_w >= 680.0;
        let slider_w = if two_col_sliders {
            ((avail_w - 300.0) * 0.5).clamp(80.0, 175.0)
        } else {
            (avail_w - 170.0).clamp(80.0, 175.0)
        };
        ui.scope(|ui| {
            ui.spacing_mut().slider_width = slider_w;
            if two_col_sliders {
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
        let w = ui.available_width().floor().min(avail_w).max(96.0);
        ui.add(egui::ProgressBar::new(prog).desired_width(w).text(bar_text))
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

    fn peer_list_widget(&self, ui: &mut Ui, _avail_w: f32, max_h: f32) -> Option<String> {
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
                        "暂无在线节点。加入房间或粘贴单行 arakey1_... 后将在此显示。",
                        "No peers online yet. Join a room or paste an arakey1_... token to populate this list.",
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
                            let row_inner = ui.available_width().floor().max(80.0);
                            ui.set_width(row_inner);
                            ui.set_max_width(row_inner);
                            ui.horizontal(|ui| {
                                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                    if ui.small_button(RichText::new("ping").monospace()).clicked()
                                    {
                                        clicked_ping = Some(peer.ip.clone());
                                    }
                                    ui.monospace(&rtt_text);
                                    ui.with_layout(Layout::left_to_right(Align::Center), |ui| {
                                        ui.add(
                                            egui::Label::new(RichText::new(&peer.name).strong())
                                                .truncate(),
                                        )
                                        .on_hover_text(&peer.name);
                                    });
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
                            ui.label(RichText::new("data:").size(11.5).weak());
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

fn topbar_menu_style(style: &mut egui::Style) {
    egui::containers::menu::menu_style(style);
    style.spacing.button_padding = vec2(6.0, 2.0);
    style.spacing.interact_size.y = 22.0;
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
    let w = ui.available_width().floor().max(120.0);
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
    let w = width.min(ui.available_width()).floor().max(120.0);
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
    fn responsive_workbench_narrow_and_wide_zero_overflow() {
        let narrow_viewports = [
            (320.0_f32, 568.0_f32),
            (375.0, 812.0),
            (430.0, 932.0),
            (639.0, 800.0),
            (640.0, 800.0),
            (768.0, 1024.0),
            (900.0, 700.0),
            (1024.0, 768.0),
            (1199.0, 800.0),
        ];
        for (w, h) in narrow_viewports {
            let ctx = egui::Context::default();
            let mut app = AraWebApp::new(&ctx);
            app.break_ui_enabled = true;
            let screen = Rect::from_min_size(Pos2::ZERO, vec2(w, h));
            let mut t = 0.0;

            for preset in DataPreset::ALL {
                app.apply_preset(preset);
                for view in NarrowView::ALL {
                    app.narrow_active = view;
                    let chapters: &[DocChapter] =
                        if view == NarrowView::Window(WorkbenchWindow::Docs) {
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
                                    "topbar overlap at {w}x{h} view={view:?} lang={lang:?} dark={dark} preset={preset:?}"
                                );
                                let used = ctx.globally_used_rect();
                                assert!(
                                    used.right() <= screen.right() + 2.0,
                                    "horizontal overflow at {w}x{h} view={view:?} ch={ch:?} lang={lang:?} dark={dark} preset={preset:?}: used={} screen={}",
                                    used.right(),
                                    screen.right()
                                );
                            }
                        }
                    }
                }
            }
        }

        let wide_viewports = [(1200.0_f32, 800.0_f32), (1280.0, 800.0), (1440.0, 900.0)];
        for (w, h) in wide_viewports {
            let ctx = egui::Context::default();
            let mut app = AraWebApp::new(&ctx);
            app.break_ui_enabled = true;
            let screen = Rect::from_min_size(Pos2::ZERO, vec2(w, h));
            let mut t = 0.0;

            for (side_open, all_open, organize) in [
                (true, false, false),
                (true, true, true),
                (false, true, true),
            ] {
                app.side_panel_open = side_open;
                app.win_topology = true;
                app.win_terminal = true;
                app.win_peers = all_open;
                app.win_docs = all_open;
                app.win_changelog = all_open;
                app.win_about = all_open;
                app.organize_windows_pending = organize;
                app.apply_preset(if all_open {
                    DataPreset::WorstCase
                } else {
                    DataPreset::Demo
                });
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
                            "topbar overlap at {w}x{h} side={side_open} all={all_open} lang={lang:?} dark={dark}"
                        );
                        assert!(
                            app.last_topbar_height <= 38.0,
                            "wide topbar too tall at {w}x{h} side={side_open} all={all_open} lang={lang:?} dark={dark}: {}",
                            app.last_topbar_height
                        );
                        let used = ctx.globally_used_rect();
                        assert!(
                            used.right() <= screen.right() + 2.0,
                            "horizontal overflow at {w}x{h} side={side_open} all={all_open} lang={lang:?} dark={dark}: used={} screen={}",
                            used.right(),
                            screen.right()
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn default_panels_do_not_overlap() {
        for w in [640., 768., 1024., 1200., 1280.] {
            let ctx = egui::Context::default();
            let mut app = AraWebApp::new(&ctx);
            for _ in 0..4 {
                let mut out = ctx.run_ui(
                    egui::RawInput {
                        screen_rect: Some(Rect::from_min_size(Pos2::ZERO, vec2(w, 800.))),
                        ..Default::default()
                    },
                    |ui| app.draw_ui(ui),
                );
                out.textures_delta.clear();
            }
            let panes: Vec<_> = app.last_window_rects.into_iter().flatten().collect();
            if w < NARROW_BREAKPOINT {
                assert!(panes.is_empty());
            } else {
                assert_eq!(panes.len(), 2);
                assert!(!panes[0].intersects(panes[1]), "overlap at {w}: {panes:?}");
            }
        }
    }

    #[test]
    fn sixty_frame_window_and_topbar_stability() {
        for (w, h) in [(1280.0_f32, 800.0_f32), (768.0, 1024.0), (1200.0, 800.0)] {
            for lang in [Lang::Zh, Lang::En] {
                for dark in [true, false] {
                    let ctx = egui::Context::default();
                    ctx.set_theme(if dark {
                        egui::Theme::Dark
                    } else {
                        egui::Theme::Light
                    });
                    let mut app = AraWebApp::new(&ctx);
                    app.lang = lang;
                    app.side_panel_open = true;
                    app.win_topology = true;
                    app.win_terminal = true;
                    app.win_peers = true;
                    app.win_docs = true;
                    app.win_changelog = true;
                    app.win_about = true;
                    app.organize_windows_pending = true;
                    for cmd in [
                        "ip -br a",
                        "cat /etc/os-release",
                        "ara-client status",
                        "help",
                    ] {
                        app.shell
                            .execute(cmd, 0.0, &mut app.sim, &app.peers, app.preset, lang);
                    }
                    let screen = Rect::from_min_size(Pos2::ZERO, vec2(w, h));
                    let mut base: Option<[Rect; 6]> = None;
                    let mut t = 0.0;
                    for frame in 0..60 {
                        t += 0.05;
                        if frame == 20 {
                            app.doc_chapter = DocChapter::Server;
                        } else if frame == 35 {
                            app.doc_chapter = DocChapter::Build;
                        }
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
                            "topbar overlap at {w}x{h} frame={frame} lang={lang:?} dark={dark}"
                        );
                        assert!(
                            app.last_topbar_height <= if w < NARROW_BREAKPOINT { 72. } else { 38. },
                            "topbar too tall at {w}x{h} frame={frame} lang={lang:?} dark={dark}: {}",
                            app.last_topbar_height
                        );
                        let used = ctx.globally_used_rect();
                        assert!(
                            used.right() <= screen.right() + 2.0,
                            "horizontal overflow at {w}x{h} frame={frame} lang={lang:?} dark={dark}: used={} screen={}",
                            used.right(),
                            screen.right()
                        );
                        if w < NARROW_BREAKPOINT {
                            assert!(app.last_window_rects.iter().all(Option::is_none));
                            continue;
                        }
                        if frame == 2 {
                            let rects = app
                                .last_window_rects
                                .map(|r| r.expect("all 5 windows must be open and report rects"));
                            base = Some(rects);
                        } else if frame >= 3 {
                            let b = base.unwrap();
                            for win in WorkbenchWindow::ALL {
                                let idx = win.index();
                                let cur = app.last_window_rects[idx]
                                    .expect("window rect missing during stability loop");
                                let dw = (cur.width() - b[idx].width()).abs();
                                let dh = (cur.height() - b[idx].height()).abs();
                                assert!(
                                    dw <= 0.5 && dh <= 0.5,
                                    "window {win:?} drifted at {w}x{h} frame={frame} lang={lang:?} dark={dark}: base={:?} cur={:?} (dw={dw}, dh={dh})",
                                    b[idx].size(),
                                    cur.size()
                                );
                            }
                        }
                    }
                }
            }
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
            app.narrow_active = NarrowView::Window(WorkbenchWindow::Terminal);
            app.win_terminal = true;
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

    #[test]
    fn mobile_docs_drawer_and_bottom_overscroll_switches_chapter() {
        let ctx = egui::Context::default();
        let mut app = AraWebApp::new(&ctx);
        app.narrow_active = NarrowView::Window(WorkbenchWindow::Docs);
        assert!(!app.doc_drawer_open, "docs drawer must start collapsed");

        for (w, h) in [(320.0_f32, 568.0_f32), (375.0, 812.0)] {
            app.doc_drawer_open = true;
            let screen = Rect::from_min_size(Pos2::ZERO, vec2(w, h));
            let mut out = ctx.run_ui(
                egui::RawInput {
                    screen_rect: Some(screen),
                    time: Some(0.1),
                    ..Default::default()
                },
                |ui| app.draw_ui(ui),
            );
            out.textures_delta.clear();
            let used = ctx.globally_used_rect();
            assert!(
                used.right() <= screen.right() + 2.0,
                "open docs drawer overflow at {w}x{h}: used={} screen={}",
                used.right(),
                screen.right()
            );
        }

        app.doc_drawer_open = false;
        app.doc_chapter = DocChapter::QuickStart;
        let screen = Rect::from_min_size(Pos2::ZERO, vec2(375.0, 812.0));
        let mut t = 0.2;
        for step in 0..40 {
            t += 0.05;
            let mut events = vec![egui::Event::MouseWheel {
                unit: egui::MouseWheelUnit::Point,
                delta: vec2(0.0, -400.0),
                phase: egui::TouchPhase::Move,
                source: egui::MouseWheelSource::Unknown,
                modifiers: egui::Modifiers::NONE,
            }];
            if step == 0 {
                events.insert(0, egui::Event::PointerMoved(pos2(180.0, 400.0)));
            }
            let mut out = ctx.run_ui(
                egui::RawInput {
                    screen_rect: Some(screen),
                    time: Some(t),
                    events,
                    ..Default::default()
                },
                |ui| app.draw_ui(ui),
            );
            out.textures_delta.clear();
            if app.doc_chapter == DocChapter::Cli {
                break;
            }
        }
        assert_eq!(
            app.doc_chapter,
            DocChapter::Cli,
            "scrolling down at bottom should advance to next chapter"
        );
    }
}

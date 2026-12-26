//! View-only interactive simulated shell for the Ara web showcase Net Lab.

use std::collections::VecDeque;

use egui::{Align, Color32, Layout, RichText, Sense, Ui, vec2};

use crate::app::{DataPreset, PeerRow};
use crate::i18n::Lang;
use crate::sim::{ActivePath, NetSim};

const MAX_OUTPUT_LINES: usize = 240;
const MAX_HISTORY: usize = 50;
const STREAM_INTERVAL_SECS: f64 = 0.35;
const VERSION: &str = env!("CARGO_PKG_VERSION");

const VIRTUAL_FILES: [(&str, &str, u64); 3] = [
    ("bootstrap.arakey", "-rw-------", 294),
    ("demo-bundle.tar.zst", "-rw-r--r--", 52_428_800),
    ("README.txt", "-rw-r--r--", 312),
];

const TOP_COMMANDS: [&str; 14] = [
    "ara-client",
    "ara-control",
    "ara-relayd",
    "ara-tcp-bridge",
    "sim",
    "set",
    "help",
    "clear",
    "history",
    "pwd",
    "whoami",
    "uname",
    "ls",
    "cat",
];

const SIM_KEYS: [&str; 8] = [
    "status",
    "loss",
    "rtt",
    "nat",
    "cross-region",
    "block-udp",
    "redundancy",
    "lanes",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LineTone {
    Prompt,
    Normal,
    Success,
    Info,
    Warn,
    Error,
    Muted,
}

impl LineTone {
    fn color(self, dark: bool) -> Color32 {
        if dark {
            match self {
                Self::Prompt => Color32::from_rgb(56, 189, 248),
                Self::Normal => Color32::from_rgb(226, 232, 240),
                Self::Success => Color32::from_rgb(52, 211, 153),
                Self::Info => Color32::from_rgb(125, 211, 252),
                Self::Warn => Color32::from_rgb(251, 191, 36),
                Self::Error => Color32::from_rgb(248, 113, 113),
                Self::Muted => Color32::from_rgb(148, 163, 184),
            }
        } else {
            match self {
                Self::Prompt => Color32::from_rgb(2, 132, 199),
                Self::Normal => Color32::from_rgb(15, 23, 42),
                Self::Success => Color32::from_rgb(4, 120, 87),
                Self::Info => Color32::from_rgb(3, 105, 161),
                Self::Warn => Color32::from_rgb(180, 83, 9),
                Self::Error => Color32::from_rgb(185, 28, 28),
                Self::Muted => Color32::from_rgb(71, 85, 105),
            }
        }
    }
}

#[derive(Debug, Clone)]
pub struct ShellLine {
    pub tone: LineTone,
    pub text: String,
}

enum ActiveStream {
    Ping {
        peer_id: String,
        peer_label: String,
        path: ActivePath,
        total: u32,
        sent: u32,
        received: u32,
        min_ms: u32,
        max_ms: u32,
        sum_ms: u32,
        loss_pct: f32,
        base_rtt_ms: f32,
        next_at: f64,
    },
    Send {
        peer_label: String,
        file: String,
        total_steps: u32,
        step: u32,
        size_mib: f32,
        lanes: u32,
        throughput_mibs: f32,
        next_at: f64,
    },
}

pub(crate) struct ShellEnv<'a> {
    pub sim: &'a mut NetSim,
    pub peers: &'a [PeerRow],
    pub preset: DataPreset,
    pub lang: Lang,
}

pub struct MockShell {
    input: String,
    lines: VecDeque<ShellLine>,
    history: Vec<String>,
    history_cursor: Option<usize>,
    draft_input: String,
    show_welcome: bool,
    active_stream: Option<ActiveStream>,
    passkey_counter: u32,
    ping_nonce: u32,
    active_transfer_file: Option<String>,
}

impl Default for MockShell {
    fn default() -> Self {
        Self {
            input: String::new(),
            lines: VecDeque::new(),
            history: Vec::new(),
            history_cursor: None,
            draft_input: String::new(),
            show_welcome: true,
            active_stream: None,
            passkey_counter: 0,
            ping_nonce: 0,
            active_transfer_file: None,
        }
    }
}

impl MockShell {
    pub fn is_streaming(&self) -> bool {
        self.active_stream.is_some()
    }

    pub fn active_transfer_file(&self) -> Option<&str> {
        self.active_transfer_file.as_deref()
    }

    pub fn reset_transfer_override(&mut self) {
        self.active_transfer_file = None;
    }

    pub fn clear(&mut self) {
        self.lines.clear();
        self.show_welcome = false;
        self.active_stream = None;
    }

    pub fn interrupt(&mut self, lang: Lang) {
        if self.active_stream.take().is_some() {
            self.push_line(
                LineTone::Warn,
                format!("^C {}", lang.tr("（已中断）", "(interrupted)")),
            );
        }
    }

    fn push_line(&mut self, tone: LineTone, text: impl Into<String>) {
        if self.lines.len() >= MAX_OUTPUT_LINES {
            self.lines.pop_front();
        }
        self.lines.push_back(ShellLine {
            tone,
            text: text.into(),
        });
    }

    fn push_multiline(&mut self, tone: LineTone, text: &str) {
        for line in text.lines() {
            self.push_line(tone, line);
        }
    }

    fn record_history(&mut self, cmd: &str) {
        if self.history.last().map(String::as_str) != Some(cmd) {
            if self.history.len() >= MAX_HISTORY {
                self.history.remove(0);
            }
            self.history.push(cmd.to_owned());
        }
        self.history_cursor = None;
        self.draft_input.clear();
    }

    pub fn history_prev(&mut self) {
        if self.history.is_empty() {
            return;
        }
        let next = match self.history_cursor {
            None => {
                self.draft_input = self.input.clone();
                self.history.len() - 1
            }
            Some(0) => 0,
            Some(idx) => idx - 1,
        };
        self.history_cursor = Some(next);
        self.input = self.history[next].clone();
    }

    pub fn history_next(&mut self) {
        let Some(cur) = self.history_cursor else {
            return;
        };
        if cur + 1 < self.history.len() {
            let next = cur + 1;
            self.history_cursor = Some(next);
            self.input = self.history[next].clone();
        } else {
            self.history_cursor = None;
            self.input = std::mem::take(&mut self.draft_input);
        }
    }

    pub fn complete(&mut self, peers: &[PeerRow]) {
        let trailing_space = self.input.ends_with(' ');
        let parts: Vec<&str> = self.input.split_whitespace().collect();
        if parts.is_empty() {
            self.input = "ara-client ".to_owned();
            return;
        }

        let (prefix_parts, partial) = if trailing_space {
            (parts.as_slice(), "")
        } else {
            (&parts[..parts.len() - 1], parts[parts.len() - 1])
        };

        let mut candidates: Vec<String> = Vec::new();
        match prefix_parts {
            [] => candidates.extend(TOP_COMMANDS.iter().map(|s| (*s).to_owned())),
            ["ara-client"] => candidates.extend(
                ["status", "ping", "netcheck", "send", "up", "--version"]
                    .iter()
                    .map(|s| (*s).to_owned()),
            ),
            ["ara-client", "ping"] | ["ara-client", "send"] => {
                candidates.extend(peers.iter().take(16).map(|p| p.ip.clone()));
            }
            ["ara-client", "send", _] | ["cat"] => {
                candidates.extend(VIRTUAL_FILES.iter().map(|(n, _, _)| (*n).to_owned()));
            }
            ["ara-control"] => {
                candidates.extend(["passkey", "--version"].iter().map(|s| (*s).to_owned()))
            }
            ["ara-control", "passkey"] => candidates.push("create".to_owned()),
            ["ara-control", "passkey", "create"] => candidates.extend(
                ["--download-link", "--label", "--once", "--ttl-secs"]
                    .iter()
                    .map(|s| (*s).to_owned()),
            ),
            ["sim"] | ["set"] => {
                candidates.extend(SIM_KEYS.iter().map(|s| (*s).to_owned()));
                candidates.push("reset".to_owned());
            }
            ["sim", key] | ["set", key]
                if matches!(
                    *key,
                    "nat"
                        | "cross-region"
                        | "cross"
                        | "block-udp"
                        | "udp-block"
                        | "redundancy"
                        | "dup"
                ) =>
            {
                candidates.extend(["on", "off"].iter().map(|s| (*s).to_owned()));
            }
            ["ara-relayd"] | ["ara-tcp-bridge"] => candidates.push("--version".to_owned()),
            ["help"] => candidates.extend(
                ["ara-client", "ara-control", "sim", "ls", "cat"]
                    .iter()
                    .map(|s| (*s).to_owned()),
            ),
            _ => {}
        }

        let matches: Vec<String> = candidates
            .into_iter()
            .filter(|c| c.starts_with(partial))
            .collect();
        if matches.is_empty() {
            return;
        }
        let replacement = if matches.len() == 1 {
            format!("{} ", matches[0])
        } else {
            longest_common_prefix(&matches)
        };
        if !replacement.is_empty() && replacement != partial {
            let mut next = prefix_parts.join(" ");
            if !next.is_empty() {
                next.push(' ');
            }
            next.push_str(&replacement);
            self.input = next;
        }
    }

    pub fn tick(&mut self, now: f64, sim: &mut NetSim, lang: Lang) -> bool {
        let Some(stream) = self.active_stream.as_mut() else {
            return false;
        };
        match stream {
            ActiveStream::Ping {
                peer_id,
                peer_label,
                path,
                total,
                sent,
                received,
                min_ms,
                max_ms,
                sum_ms,
                loss_pct,
                base_rtt_ms,
                next_at,
            } => {
                if now < *next_at {
                    return true;
                }
                *sent += 1;
                let seq = *sent;
                let lost = ((*loss_pct) >= 99.9)
                    || (((seq
                        .wrapping_mul(37)
                        .wrapping_add(self.ping_nonce.wrapping_mul(13)))
                        % 100) as f32
                        + 0.01
                        < *loss_pct);
                let line = if lost {
                    (
                        LineTone::Warn,
                        format!("timeout seq={seq} peer={peer_id} ({peer_label})"),
                    )
                } else {
                    let jitter = (((seq * 11 + self.ping_nonce * 7) % 7) as f32) - 3.0;
                    let rtt = (*base_rtt_ms + jitter).max(1.0).round() as u32;
                    *received += 1;
                    *min_ms = (*min_ms).min(rtt);
                    *max_ms = (*max_ms).max(rtt);
                    *sum_ms += rtt;
                    (
                        LineTone::Success,
                        format!("pong seq={seq} peer={peer_id} path={path:?} rtt_ms={rtt}"),
                    )
                };
                let done = *sent >= *total;
                let summary = if done {
                    let dropped = *sent - *received;
                    let loss = (dropped as f32 / (*sent as f32)) * 100.0;
                    if *received > 0 {
                        let avg = (*sum_ms as f32 / *received as f32).round() as u32;
                        Some((
                            LineTone::Info,
                            format!(
                                "--- {peer_label} (simulated): {sent} tx, {received} rx, {loss:.0}% loss, rtt min/avg/max={min_ms}/{avg}/{max_ms} ms ---"
                            ),
                        ))
                    } else {
                        Some((
                            LineTone::Warn,
                            format!("--- {peer_label} (simulated): {sent} tx, 0 rx, 100% loss ---"),
                        ))
                    }
                } else {
                    *next_at = now + STREAM_INTERVAL_SECS;
                    None
                };
                self.push_line(line.0, line.1);
                if let Some((tone, text)) = summary {
                    self.push_line(tone, text);
                    self.active_stream = None;
                    return false;
                }
                true
            }
            ActiveStream::Send {
                peer_label,
                file,
                total_steps,
                step,
                size_mib,
                lanes,
                throughput_mibs,
                next_at,
            } => {
                if now < *next_at {
                    return true;
                }
                *step += 1;
                let cur = *step;
                let total = *total_steps;
                let frac = (cur as f32 / total as f32).clamp(0.0, 1.0);
                sim.file_progress = frac;
                let sent_mib = *size_mib * frac;
                let chunks = (sent_mib.round() as u32).max(1);
                let line = format!(
                    "  [lane x{lanes}] {file} -> {peer_label}: {sent_mib:.1}/{size_mib:.1} MiB ({:.0}%) · {chunks} chunks · {throughput_mibs:.1} MiB/s",
                    frac * 100.0
                );
                let done = cur >= total;
                let finish_msg = if done {
                    let sha = fake_sha256_prefix(file, *lanes);
                    Some(format!(
                        "✓ {} sha256={sha}… ({file})",
                        lang.tr(
                            "模拟原子提交完成 (C6 v2)",
                            "Simulated atomic commit complete (C6 v2)"
                        )
                    ))
                } else {
                    *next_at = now + STREAM_INTERVAL_SECS;
                    None
                };
                self.push_line(LineTone::Info, line);
                if let Some(msg) = finish_msg {
                    self.push_line(LineTone::Success, msg);
                    self.active_stream = None;
                    return false;
                }
                true
            }
        }
    }

    pub fn execute(
        &mut self,
        raw: &str,
        now: f64,
        sim: &mut NetSim,
        peers: &[PeerRow],
        preset: DataPreset,
        lang: Lang,
    ) {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return;
        }
        // Cancel any previous streaming job before running a new command.
        if self.active_stream.is_some() {
            self.interrupt(lang);
        }
        self.record_history(trimmed);
        self.push_line(LineTone::Prompt, format!("$ {trimmed}"));

        let mut tokens = tokenize(trimmed);
        if tokens.first().map(String::as_str) == Some("$") {
            tokens.remove(0);
        }
        if tokens.is_empty() {
            return;
        }
        let refs: Vec<&str> = tokens.iter().map(String::as_str).collect();
        match refs[0] {
            "help" | "?" => self.cmd_help(&refs[1..], lang),
            "clear" | "cls" => self.clear(),
            "history" => self.cmd_history(),
            "pwd" => self.push_line(LineTone::Normal, "/home/ara-demo"),
            "whoami" => self.push_line(LineTone::Normal, "ara-demo (sandbox, view-only)"),
            "uname" => {
                let text = if refs.contains(&"-a") {
                    "AraOS wasm32-unknown-unknown 0.2.6-sim #1 Browser-Sandbox"
                } else {
                    "AraOS"
                };
                self.push_line(LineTone::Normal, text);
            }
            "ls" => self.cmd_ls(&refs[1..]),
            "cat" => self.cmd_cat(&refs[1..], lang),
            "sim" | "set" => self.cmd_sim(&refs[1..], sim, lang),
            "ara-client" => self.cmd_ara_client(&refs[1..], now, sim, peers, preset, lang),
            "ara-control" => self.cmd_ara_control(&refs[1..], lang),
            "ara-relayd" => {
                if refs.get(1) == Some(&"--version") || refs.get(1) == Some(&"-V") {
                    self.push_line(
                        LineTone::Normal,
                        format!("ara-relayd {VERSION} (simulated)"),
                    );
                } else {
                    self.push_line(
                        LineTone::Muted,
                        lang.tr(
                            "演示沙箱仅模拟 ara-relayd --version；实际请在 Linux 服务端运行。",
                            "Sandbox only simulates ara-relayd --version; run on a Linux server for real use.",
                        ),
                    );
                }
            }
            "ara-tcp-bridge" => {
                if refs.get(1) == Some(&"--version") || refs.get(1) == Some(&"-V") {
                    self.push_line(
                        LineTone::Normal,
                        format!("ara-tcp-bridge {VERSION} (simulated)"),
                    );
                } else {
                    self.push_line(
                        LineTone::Muted,
                        lang.tr(
                            "演示沙箱仅模拟 ara-tcp-bridge --version；实际请在 Linux 服务端运行。",
                            "Sandbox only simulates ara-tcp-bridge --version; run on a Linux server for real use.",
                        ),
                    );
                }
            }
            "sudo" | "rm" | "mv" | "cp" | "curl" | "wget" | "ssh" | "bash" | "sh" | "cmd"
            | "powershell" => {
                self.push_line(
                    LineTone::Warn,
                    format!(
                        "{}: {}",
                        refs[0],
                        lang.tr(
                            "只读模拟沙箱不支持该命令（无真实系统/网络权限）。输入 help 查看可用命令。",
                            "disabled in view-only browser sandbox (no real OS/network access). Type `help` for available commands.",
                        )
                    ),
                );
            }
            other => {
                self.push_line(
                    LineTone::Error,
                    format!(
                        "{other}: {}",
                        lang.tr(
                            "未找到命令。输入 help 查看模拟演示命令列表。",
                            "command not found. Type `help` for simulated commands.",
                        )
                    ),
                );
            }
        }
    }

    fn cmd_help(&mut self, args: &[&str], lang: Lang) {
        let topic = args.first().copied().unwrap_or("");
        match topic {
            "sim" | "set" => {
                self.push_multiline(
                    LineTone::Info,
                    lang.tr(
                        "sim status | sim reset\nsim loss <0..30>         # 设置丢包率 %\nsim rtt <5..250>         # 设置基础 RTT ms\nsim nat <on|off>         # 对称 NAT 开关\nsim cross-region <on|off># 跨区域双中继\nsim block-udp <on|off>   # 封锁 UDP/QUIC (降级 TCP 443)\nsim redundancy <on|off>  # 双路冗余\nsim lanes <1..8>         # QUIC 并发流数",
                        "sim status | sim reset\nsim loss <0..30>         # packet loss %\nsim rtt <5..250>         # base RTT ms\nsim nat <on|off>         # symmetric NAT\nsim cross-region <on|off># cross-region dual relay\nsim block-udp <on|off>   # block UDP/QUIC (TCP 443 fallback)\nsim redundancy <on|off>  # dual-path redundancy\nsim lanes <1..8>         # QUIC parallel lanes",
                    ),
                );
            }
            "ara-client" => {
                self.push_multiline(
                    LineTone::Info,
                    lang.tr(
                        "ara-client status\nara-client ping <peer|vip> [--count 1..10]\nara-client netcheck [--control-url URL] [--relay-addr IP:PORT]\nara-client send <peer|vip> <file>\nara-client up [--room-code CODE | --auth-key-file FILE]\nara-client --version",
                        "ara-client status\nara-client ping <peer|vip> [--count 1..10]\nara-client netcheck [--control-url URL] [--relay-addr IP:PORT]\nara-client send <peer|vip> <file>\nara-client up [--room-code CODE | --auth-key-file FILE]\nara-client --version",
                    ),
                );
            }
            "ara-control" => {
                self.push_multiline(
                    LineTone::Info,
                    lang.tr(
                        "ara-control passkey create [--download-link] [--label NAME] [--once] [--ttl-secs N]\nara-control --version",
                        "ara-control passkey create [--download-link] [--label NAME] [--once] [--ttl-secs N]\nara-control --version",
                    ),
                );
            }
            _ => {
                self.push_multiline(
                    LineTone::Info,
                    lang.tr(
                        "[模拟沙箱 — 所有命令仅在浏览器演示，不真实生效]\nAra 客户端: ara-client status | ping <ip> | netcheck | send <ip> <file> | up | --version\nAra 控制面: ara-control passkey create --download-link | --version\n版本查询:   ara-relayd --version | ara-tcp-bridge --version\n双向调参:   sim [status|loss|rtt|nat|cross-region|block-udp|redundancy|lanes|reset]（别名 set）\n只读文件:   ls [-l] | cat <bootstrap.arakey|README.txt|demo-bundle.tar.zst> | pwd | whoami | uname [-a]\n辅助操作:   help [ara-client|ara-control|sim] | history | clear（支持 ↑/↓ 历史、Tab 补全、Ctrl+C 中断）",
                        "[Simulated sandbox — view-only in browser, no real OS/network effect]\nAra client:  ara-client status | ping <ip> | netcheck | send <ip> <file> | up | --version\nAra control: ara-control passkey create --download-link | --version\nVersions:    ara-relayd --version | ara-tcp-bridge --version\nSim tuning:  sim [status|loss|rtt|nat|cross-region|block-udp|redundancy|lanes|reset] (alias: set)\nRead-only:   ls [-l] | cat <bootstrap.arakey|README.txt|demo-bundle.tar.zst> | pwd | whoami | uname [-a]\nUtilities:   help [ara-client|ara-control|sim] | history | clear (↑/↓ history, Tab complete, Ctrl+C stop)",
                    ),
                );
            }
        }
    }

    fn cmd_history(&mut self) {
        let lines: Vec<String> = self
            .history
            .iter()
            .enumerate()
            .map(|(i, c)| format!("{:>3}  {c}", i + 1))
            .collect();
        for l in lines {
            self.push_line(LineTone::Normal, l);
        }
    }

    fn cmd_ls(&mut self, args: &[&str]) {
        if args.contains(&"-l") || args.contains(&"-la") || args.contains(&"-al") {
            self.push_line(LineTone::Muted, "total 51204 (virtual sandbox)");
            for (name, mode, size) in VIRTUAL_FILES {
                self.push_line(
                    LineTone::Normal,
                    format!("{mode}  1 ara-demo ara-demo {size:>10} Dec 26 14:00 {name}"),
                );
            }
        } else {
            let names = VIRTUAL_FILES
                .iter()
                .map(|(n, _, _)| *n)
                .collect::<Vec<_>>()
                .join("  ");
            self.push_line(LineTone::Normal, names);
        }
    }

    fn cmd_cat(&mut self, args: &[&str], lang: Lang) {
        let Some(name) = args.first().copied() else {
            self.push_line(LineTone::Error, "cat: missing file operand (try `ls`)");
            return;
        };
        match name {
            "bootstrap.arakey" => {
                self.push_multiline(
                    LineTone::Normal,
                    "{\n  \"simulated\": true,\n  \"note\": \"VIEW-ONLY DEMO FILE — NOT A REAL CREDENTIAL\",\n  \"control_url\": \"https://ctrl.example.invalid:8443\",\n  \"passkey\": \"arakey1_DEMO_VIEW_ONLY_DO_NOT_USE\",\n  \"expires_in_secs\": 1800\n}",
                );
            }
            "README.txt" => {
                self.push_multiline(
                    LineTone::Normal,
                    lang.tr(
                        "欢迎来到 Ara 弱网实验室模拟终端。\n输入 `sim block-udp on` 可实时观察拓扑降级到 TCP 443 透明桥接。\n输入 `ara-client send 10.100.0.2 demo-bundle.tar.zst` 可驱动多流进度条。",
                        "Welcome to the Ara Net Lab simulated shell.\nTry `sim block-udp on` to watch topology failover to TCP 443 Bridge.\nTry `ara-client send 10.100.0.2 demo-bundle.tar.zst` to drive the transfer bar.",
                    ),
                );
            }
            "demo-bundle.tar.zst" => {
                self.push_line(
                    LineTone::Muted,
                    lang.tr(
                        "cat: demo-bundle.tar.zst 为虚拟二进制演示包 (50 MiB)，请使用 `ara-client send` 演示传输。",
                        "cat: demo-bundle.tar.zst is a virtual binary archive (50 MiB); use `ara-client send` to simulate transfer.",
                    ),
                );
            }
            other => {
                self.push_line(LineTone::Error, format!("cat: {other}: No such file"));
            }
        }
    }

    fn cmd_sim(&mut self, args: &[&str], sim: &mut NetSim, lang: Lang) {
        if args.is_empty() || args[0] == "status" {
            self.push_sim_summary(sim, lang);
            return;
        }
        let key = args[0];
        if key == "reset" {
            *sim = NetSim::default();
            self.active_transfer_file = None;
            self.push_line(
                LineTone::Success,
                lang.tr("已重置模拟参数为默认值。", "Simulator reset to defaults."),
            );
            self.push_sim_summary(sim, lang);
            return;
        }
        let Some(val) = args.get(1).copied() else {
            self.push_line(
                LineTone::Error,
                format!("sim {key}: missing value (see `help sim`)"),
            );
            return;
        };
        match key {
            "loss" => match val.parse::<f32>() {
                Ok(v) if (0.0..=30.0).contains(&v) => {
                    sim.packet_loss_pct = v;
                    self.push_sim_summary(sim, lang);
                }
                _ => self.push_line(LineTone::Error, "sim loss: expected number in 0..=30"),
            },
            "rtt" => match val.parse::<f32>() {
                Ok(v) if (5.0..=250.0).contains(&v) => {
                    sim.base_rtt_ms = v;
                    self.push_sim_summary(sim, lang);
                }
                _ => self.push_line(LineTone::Error, "sim rtt: expected number in 5..=250"),
            },
            "lanes" => match val.parse::<u32>() {
                Ok(v) if (1..=8).contains(&v) => {
                    sim.file_lanes = v;
                    self.push_sim_summary(sim, lang);
                }
                _ => self.push_line(LineTone::Error, "sim lanes: expected integer in 1..=8"),
            },
            "nat" => match parse_bool(val) {
                Some(b) => {
                    sim.symmetric_nat = b;
                    self.push_sim_summary(sim, lang);
                }
                None => self.push_line(LineTone::Error, "sim nat: expected on|off"),
            },
            "cross-region" | "cross" => match parse_bool(val) {
                Some(b) => {
                    sim.cross_region = b;
                    self.push_sim_summary(sim, lang);
                }
                None => self.push_line(LineTone::Error, "sim cross-region: expected on|off"),
            },
            "block-udp" | "udp-block" => match parse_bool(val) {
                Some(b) => {
                    sim.block_udp = b;
                    self.push_sim_summary(sim, lang);
                }
                None => self.push_line(LineTone::Error, "sim block-udp: expected on|off"),
            },
            "redundancy" | "dup" => match parse_bool(val) {
                Some(b) => {
                    sim.redundancy = b;
                    self.push_sim_summary(sim, lang);
                }
                None => self.push_line(LineTone::Error, "sim redundancy: expected on|off"),
            },
            other => {
                self.push_line(
                    LineTone::Error,
                    format!("sim: unknown key `{other}` (see `help sim`)"),
                );
            }
        }
    }

    fn push_sim_summary(&mut self, sim: &NetSim, lang: Lang) {
        let path = sim.active_path();
        self.push_line(
            LineTone::Info,
            format!(
                "loss={:.1}% rtt={:.0}ms nat={} cross={} block_udp={} redundancy={} lanes={} -> {} (P99≈{:.0}ms, {:.1} MiB/s)",
                sim.packet_loss_pct,
                sim.base_rtt_ms,
                on_off(sim.symmetric_nat),
                on_off(sim.cross_region),
                on_off(sim.block_udp),
                on_off(sim.redundancy),
                sim.file_lanes,
                path.label(lang),
                sim.effective_rtt_ms(),
                sim.effective_throughput_mibs()
            ),
        );
    }

    fn cmd_ara_client(
        &mut self,
        args: &[&str],
        now: f64,
        sim: &mut NetSim,
        peers: &[PeerRow],
        preset: DataPreset,
        lang: Lang,
    ) {
        let Some(sub) = args.first().copied() else {
            self.cmd_help(&["ara-client"], lang);
            return;
        };
        match sub {
            "--version" | "-V" => {
                self.push_line(
                    LineTone::Normal,
                    format!("ara-client {VERSION} (simulated)"),
                );
            }
            "status" => self.cmd_status(sim, peers, preset),
            "netcheck" => self.cmd_netcheck(&args[1..], sim),
            "ping" => self.cmd_ping(&args[1..], now, sim, peers, lang),
            "send" => self.cmd_send(&args[1..], now, sim, peers, lang),
            "up" => {
                let path = sim.active_path();
                self.push_line(
                    LineTone::Success,
                    format!(
                        "connected (simulated) room_code=482913 path={path:?} relay=udp://relay.example.invalid:51820"
                    ),
                );
            }
            other => {
                self.push_line(
                    LineTone::Error,
                    format!("ara-client: unknown subcommand `{other}` (try `help ara-client`)"),
                );
            }
        }
    }

    fn cmd_status(&mut self, sim: &NetSim, peers: &[PeerRow], preset: DataPreset) {
        let total = peers.len();
        let truncate = total > 8;
        let show = if truncate { 5 } else { total };
        let mut out = String::from("{\n");
        out.push_str("  \"simulated\": true,\n");
        out.push_str("  \"local_peer_id\": \"0a1b2c3d4e5f0001\",\n");
        out.push_str("  \"local_virtual_ip\": \"10.100.0.1\",\n");
        out.push_str(&format!(
            "  \"room_name\": \"{}\",\n",
            match preset {
                DataPreset::Empty => "offline",
                DataPreset::WorstCase => "weak-net-stress-room",
                _ => "ara-demo-room",
            }
        ));
        out.push_str(&format!(
            "  \"room_code\": {},\n",
            if total == 0 { "null" } else { "\"482913\"" }
        ));
        out.push_str("  \"peers\": [");
        if show > 0 {
            out.push('\n');
            for (idx, p) in peers.iter().take(show).enumerate() {
                let comma = if idx + 1 < show { "," } else { "" };
                let rtt = match p.rtt_ms {
                    Some(ms) => ms.to_string(),
                    None => "null".to_owned(),
                };
                let pid = format!("a{:07x}", idx + 2);
                out.push_str(&format!(
                    "    {{ \"peer_id\": \"{pid}\", \"display_name\": \"{}\", \"virtual_ip\": \"{}\", \"allow_files\": true, \"path\": \"{:?}\", \"rtt_ms\": {rtt} }}{comma}\n",
                    json_escape(&p.name),
                    json_escape(&p.ip),
                    p.path,
                ));
            }
            out.push_str("  ],\n");
        } else {
            out.push_str("],\n");
        }
        if truncate {
            out.push_str(&format!(
                "  \"peers_total\": {total},\n  \"peers_truncated\": true,\n"
            ));
        }
        let transfers = usize::from(self.active_stream.is_some());
        out.push_str(&format!("  \"transfers\": {transfers},\n"));
        out.push_str("  \"net\": {\n");
        out.push_str("    \"tun_active\": true,\n");
        out.push_str("    \"tun_status\": \"simulated\",\n");
        out.push_str(&format!(
            "    \"relay_connected\": {},\n",
            !matches!(sim.active_path(), ActivePath::DirectQuic)
        ));
        out.push_str(&format!(
            "    \"relay_addr\": \"{}\",\n",
            if sim.block_udp {
                "tcp://bridge.example.invalid:443"
            } else {
                "udp://relay.example.invalid:51820"
            }
        ));
        out.push_str("    \"public_addr\": \"203.0.113.42:51820\",\n");
        out.push_str("    \"local_addrs\": [\"192.0.2.15:51820\"]\n");
        out.push_str("  }\n}");
        self.push_multiline(LineTone::Normal, &out);
    }

    fn cmd_netcheck(&mut self, args: &[&str], sim: &NetSim) {
        let control_url =
            flag_value(args, "--control-url").unwrap_or("https://ctrl.example.invalid:8443");
        let relay_addr = flag_value(args, "--relay-addr").unwrap_or("203.0.113.10:51820");
        let nat_mode = if sim.symmetric_nat {
            "symmetric"
        } else {
            "cone"
        };
        let mut out = String::from("{\n");
        out.push_str("  \"simulated\": true,\n");
        out.push_str("  \"lan_ips\": [\"192.0.2.15\"],\n");
        out.push_str(&format!("  \"nat_mapping\": \"{nat_mode}\",\n"));
        out.push_str(&format!("  \"udp_blocked\": {},\n", sim.block_udp));
        out.push_str(&format!("  \"cross_region\": {},\n", sim.cross_region));
        out.push_str(&format!(
            "  \"recommended_path\": \"{:?}\",\n",
            sim.active_path()
        ));
        out.push_str("  \"control\": {\n");
        out.push_str(&format!("    \"url\": \"{}\",\n", json_escape(control_url)));
        out.push_str("    \"region\": \"r1\",\n");
        out.push_str("    \"observed_ip\": \"203.0.113.42\",\n");
        out.push_str("    \"public_https\": true,\n");
        out.push_str(&format!(
            "    \"relay_udp_endpoint\": \"{}\"\n",
            json_escape(relay_addr)
        ));
        out.push_str("  }\n}");
        self.push_multiline(LineTone::Normal, &out);
    }

    fn cmd_ping(&mut self, args: &[&str], now: f64, sim: &NetSim, peers: &[PeerRow], lang: Lang) {
        let Some(target) = first_positional(args, &["--count"]) else {
            self.push_line(
                LineTone::Error,
                "usage: ara-client ping <peer|vip> [--count 1..10]",
            );
            return;
        };
        let count = flag_value(args, "--count")
            .and_then(|v| v.parse::<u32>().ok())
            .unwrap_or(4)
            .clamp(1, 10);
        let Some((idx, peer)) = resolve_peer(peers, target) else {
            self.push_line(
                LineTone::Error,
                format!(
                    "ping: {} `{target}`",
                    lang.tr("未找到节点", "peer not found")
                ),
            );
            return;
        };
        self.ping_nonce = self.ping_nonce.wrapping_add(1);
        let peer_id = format!("a{:07x}", idx + 2);
        let label = format!("{} ({})", peer.name, peer.ip);
        let path = sim.active_path();
        self.push_line(
            LineTone::Muted,
            format!("PING {label} [{path:?}] count={count} (simulated, Ctrl+C to stop)"),
        );
        self.active_stream = Some(ActiveStream::Ping {
            peer_id,
            peer_label: label,
            path,
            total: count,
            sent: 0,
            received: 0,
            min_ms: u32::MAX,
            max_ms: 0,
            sum_ms: 0,
            loss_pct: sim.packet_loss_pct,
            base_rtt_ms: sim.effective_rtt_ms(),
            next_at: now,
        });
    }

    fn cmd_send(
        &mut self,
        args: &[&str],
        now: f64,
        sim: &mut NetSim,
        peers: &[PeerRow],
        lang: Lang,
    ) {
        if args.len() < 2 {
            self.push_line(LineTone::Error, "usage: ara-client send <peer|vip> <file>");
            return;
        }
        let target = args[0];
        let file = args[1].to_owned();
        let Some((_, peer)) = resolve_peer(peers, target) else {
            self.push_line(
                LineTone::Error,
                format!(
                    "send: {} `{target}`",
                    lang.tr("未找到节点", "peer not found")
                ),
            );
            return;
        };
        self.active_transfer_file = Some(file.clone());
        sim.file_progress = 0.0;
        let tp = sim.effective_throughput_mibs();
        self.push_line(
            LineTone::Muted,
            format!(
                "C6 v2 send `{file}` -> {} ({}) via {} (simulated)",
                peer.name,
                peer.ip,
                sim.active_path().label(lang)
            ),
        );
        self.active_stream = Some(ActiveStream::Send {
            peer_label: peer.ip.clone(),
            file,
            total_steps: 5,
            step: 0,
            size_mib: 50.0,
            lanes: sim.file_lanes,
            throughput_mibs: tp,
            next_at: now,
        });
    }

    fn cmd_ara_control(&mut self, args: &[&str], lang: Lang) {
        if args.first() == Some(&"--version") || args.first() == Some(&"-V") {
            self.push_line(
                LineTone::Normal,
                format!("ara-control {VERSION} (simulated)"),
            );
            return;
        }
        if args.len() >= 2 && args[0] == "passkey" && args[1] == "create" {
            self.passkey_counter += 1;
            let label = flag_value(&args[2..], "--label").unwrap_or("demo-peer");
            let ttl = flag_value(&args[2..], "--ttl-secs").unwrap_or("1800");
            let once = args[2..].contains(&"--once");
            let want_link = args[2..].contains(&"--download-link");
            self.push_line(
                LineTone::Success,
                format!(
                    "passkey_id=demo_pk_{:02} label={label} ttl_secs={ttl} once={once} (simulated)",
                    self.passkey_counter
                ),
            );
            if want_link {
                self.push_line(
                    LineTone::Info,
                    format!(
                        "download_url=https://ctrl.example.invalid:8443/v1/passkeys/download/demo_tok_{:02}_view_only.arakey (valid 30m, view-only demo)",
                        self.passkey_counter
                    ),
                );
            }
            return;
        }
        self.cmd_help(&["ara-control"], lang);
    }

    pub fn ui(
        &mut self,
        ui: &mut Ui,
        env: ShellEnv<'_>,
        avail_w: f32,
        scroll_h: f32,
        scroll_salt: &str,
    ) {
        let ShellEnv {
            sim,
            peers,
            preset,
            lang,
        } = env;
        let now = ui.input(|i| i.time);
        let dark = ui.visuals().dark_mode;

        // Header row (wraps cleanly on 320px).
        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().item_spacing = vec2(6.0, 4.0);
            ui.strong(lang.tr("💻 模拟终端", "💻 Mock Shell"));
            let badge_bg = if dark {
                Color32::from_rgb(30, 58, 95)
            } else {
                Color32::from_rgb(224, 242, 254)
            };
            let badge_fg = if dark {
                Color32::from_rgb(125, 211, 252)
            } else {
                Color32::from_rgb(3, 105, 161)
            };
            egui::Frame::new()
                .fill(badge_bg)
                .corner_radius(4.0)
                .inner_margin(egui::Margin::symmetric(5, 1))
                .show(ui, |ui| {
                    ui.small(
                        RichText::new(lang.tr("模拟演示 · 仅观看", "Simulated")).color(badge_fg),
                    );
                });
            if self.is_streaming()
                && ui
                    .small_button(lang.tr("停止", "Stop"))
                    .on_hover_text("Ctrl+C")
                    .clicked()
            {
                self.interrupt(lang);
            }
            if ui.small_button(lang.tr("复制", "Copy")).clicked() {
                let text = self
                    .lines
                    .iter()
                    .map(|l| l.text.as_str())
                    .collect::<Vec<_>>()
                    .join("\n");
                ui.ctx().copy_text(text);
            }
            if ui.small_button(lang.tr("清空", "Clear")).clicked() {
                self.clear();
            }
        });

        ui.add_space(4.0);

        // Quick-command chips with short labels so nothing overflows at 320px.
        let default_ip = peers.first().map(|p| p.ip.as_str()).unwrap_or("10.100.0.2");
        let ping_cmd = format!("ara-client ping {default_ip}");
        let send_cmd = format!("ara-client send {default_ip} demo-bundle.tar.zst");
        let block_cmd = if sim.block_udp {
            "sim block-udp off"
        } else {
            "sim block-udp on"
        };
        let quick: [(&str, &str); 9] = [
            ("status", "ara-client status"),
            ("ping", ping_cmd.as_str()),
            ("netcheck", "ara-client netcheck"),
            ("send", send_cmd.as_str()),
            ("passkey", "ara-control passkey create --download-link"),
            ("block-udp", block_cmd),
            ("reset", "sim reset"),
            ("ls", "ls"),
            ("help", "help"),
        ];
        let mut clicked_cmd: Option<String> = None;
        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().item_spacing = vec2(4.0, 4.0);
            for (short, full) in quick {
                if ui.small_button(short).on_hover_text(full).clicked() {
                    clicked_cmd = Some(full.to_owned());
                }
            }
        });
        if let Some(cmd) = clicked_cmd {
            self.execute(&cmd, now, sim, peers, preset, lang);
        }

        ui.add_space(4.0);

        // Output screen following the active Light / Dark theme.
        let inner_out_w = (avail_w - 16.0).max(120.0);
        egui::Frame::new()
            .fill(ui.visuals().extreme_bg_color)
            .stroke(ui.visuals().widgets.noninteractive.bg_stroke)
            .corner_radius(6.0)
            .inner_margin(egui::Margin::same(8))
            .show(ui, |ui| {
                ui.set_width(inner_out_w);
                ui.set_max_width(inner_out_w);
                egui::ScrollArea::vertical()
                    .id_salt(("ara_mock_shell_out", scroll_salt))
                    .max_height(scroll_h)
                    .min_scrolled_height(scroll_h)
                    .stick_to_bottom(true)
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        ui.set_width((inner_out_w - 8.0).max(100.0));
                        ui.set_max_width((inner_out_w - 8.0).max(100.0));
                        ui.spacing_mut().item_spacing.y = 2.0;
                        if self.show_welcome {
                            ui.add(
                                egui::Label::new(
                                    RichText::new(lang.tr(
                                        "Ara 弱网实验室模拟沙箱（所有命令仅用于演示观看，无真实系统/网络效果）",
                                        "Ara Net Lab simulated sandbox (view-only, no real OS/network effect).",
                                    ))
                                    .monospace()
                                    .color(LineTone::Muted.color(dark)),
                                )
                                .wrap(),
                            );
                            ui.add(
                                egui::Label::new(
                                    RichText::new(lang.tr(
                                        "输入 `help` 查看命令，或点击上方快捷胶囊；支持 ↑/↓ 历史、Tab 补全与 Ctrl+C 中断。",
                                        "Type `help` or click a chip above. Supports ↑/↓ history, Tab complete, and Ctrl+C.",
                                    ))
                                    .monospace()
                                    .color(LineTone::Muted.color(dark)),
                                )
                                .wrap(),
                            );
                        }
                        for line in &self.lines {
                            ui.add(
                                egui::Label::new(
                                    RichText::new(&line.text)
                                        .monospace()
                                        .color(line.tone.color(dark)),
                                )
                                .wrap()
                                .selectable(true),
                            );
                        }
                        if self.lines.is_empty() && !self.show_welcome {
                            ui.add(
                                egui::Label::new(
                                    RichText::new(lang.tr(
                                        "（输出已清空，输入 help 继续）",
                                        "(output cleared, type `help`)",
                                    ))
                                    .monospace()
                                    .color(LineTone::Muted.color(dark)),
                                )
                                .sense(Sense::hover())
                                .wrap(),
                            );
                        }
                    });
            });

        ui.add_space(4.0);

        // Input row bounded strictly to avail_w.
        let compact = avail_w < 380.0;
        let prompt = if compact { "$" } else { "ara@demo:~$" };
        let prompt_w = if compact { 12.0 } else { 86.0 };
        let run_w = 48.0;
        let input_w = (avail_w - prompt_w - run_w - 16.0).max(80.0);
        let mut submit = false;
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 6.0;
            ui.with_layout(Layout::left_to_right(Align::Center), |ui| {
                ui.monospace(RichText::new(prompt).color(LineTone::Prompt.color(dark)));
                let resp = ui.add(
                    egui::TextEdit::singleline(&mut self.input)
                        .id(egui::Id::unique(("ara_mock_shell_input", scroll_salt)))
                        .font(egui::TextStyle::Monospace)
                        .desired_width(input_w)
                        .lock_focus(true)
                        .hint_text(lang.tr("输入命令… (help)", "command… (help)")),
                );
                if resp.has_focus() {
                    let (up, down, tab, ctrl_c) = ui.ctx().input_mut(|i| {
                        (
                            i.consume_key(egui::Modifiers::NONE, egui::Key::ArrowUp),
                            i.consume_key(egui::Modifiers::NONE, egui::Key::ArrowDown),
                            i.consume_key(egui::Modifiers::NONE, egui::Key::Tab),
                            i.consume_key(egui::Modifiers::COMMAND, egui::Key::C)
                                || i.consume_key(egui::Modifiers::CTRL, egui::Key::C),
                        )
                    });
                    if up {
                        self.history_prev();
                    }
                    if down {
                        self.history_next();
                    }
                    if tab {
                        self.complete(peers);
                    }
                    if ctrl_c {
                        self.interrupt(lang);
                    }
                }
                if resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                    submit = true;
                    resp.request_focus();
                }
                if ui
                    .add(egui::Button::new(lang.tr("运行", "Run")).min_size(vec2(44.0, 24.0)))
                    .clicked()
                {
                    submit = true;
                }
            });
        });

        if submit {
            let cmd = std::mem::take(&mut self.input);
            self.execute(&cmd, now, sim, peers, preset, lang);
        }
    }
}

fn tokenize(input: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut quote: Option<char> = None;
    let mut chars = input.chars().peekable();
    while let Some(ch) = chars.next() {
        match quote {
            Some(q) if ch == q => quote = None,
            Some('"') if ch == '\\' => {
                if let Some(next) = chars.next() {
                    cur.push(next);
                }
            }
            Some(_) => cur.push(ch),
            None if ch == '\'' || ch == '"' => quote = Some(ch),
            None if ch.is_whitespace() => {
                if !cur.is_empty() {
                    out.push(std::mem::take(&mut cur));
                }
            }
            None => cur.push(ch),
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

fn resolve_peer<'a>(peers: &'a [PeerRow], target: &str) -> Option<(usize, &'a PeerRow)> {
    let lower = target.to_ascii_lowercase();
    peers.iter().enumerate().find(|(idx, p)| {
        let pid = format!("a{:07x}", idx + 2);
        p.ip == target || p.name.eq_ignore_ascii_case(target) || pid.starts_with(&lower)
    })
}

fn flag_value<'a>(args: &'a [&'a str], flag: &str) -> Option<&'a str> {
    let mut i = 0;
    while i < args.len() {
        if args[i] == flag {
            return args.get(i + 1).copied();
        }
        if let Some(rest) = args[i].strip_prefix(flag).and_then(|s| s.strip_prefix('=')) {
            return Some(rest);
        }
        i += 1;
    }
    None
}

fn first_positional<'a>(args: &'a [&'a str], value_flags: &[&str]) -> Option<&'a str> {
    let mut i = 0;
    while i < args.len() {
        let a = args[i];
        if value_flags.contains(&a) {
            i += 2;
            continue;
        }
        if a.starts_with('-') {
            i += 1;
            continue;
        }
        return Some(a);
    }
    None
}

fn parse_bool(s: &str) -> Option<bool> {
    match s.to_ascii_lowercase().as_str() {
        "on" | "true" | "1" | "yes" => Some(true),
        "off" | "false" | "0" | "no" => Some(false),
        _ => None,
    }
}

fn on_off(b: bool) -> &'static str {
    if b { "on" } else { "off" }
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

fn fake_sha256_prefix(file: &str, lanes: u32) -> String {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325 ^ u64::from(lanes);
    for b in file.bytes() {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    format!("{h:016x}")
}

fn longest_common_prefix(items: &[String]) -> String {
    let Some(first) = items.first() else {
        return String::new();
    };
    let mut len = first.chars().count();
    for item in &items[1..] {
        let common = first
            .chars()
            .zip(item.chars())
            .take_while(|(a, b)| a == b)
            .count();
        len = len.min(common);
    }
    first.chars().take(len).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn demo_peers() -> Vec<PeerRow> {
        vec![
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
        ]
    }

    fn joined(shell: &MockShell) -> String {
        shell
            .lines
            .iter()
            .map(|l| l.text.as_str())
            .collect::<Vec<_>>()
            .join("\n")
    }

    #[test]
    fn status_json_and_many_truncation() {
        let mut sh = MockShell::default();
        let mut sim = NetSim::default();
        let peers = demo_peers();
        sh.execute(
            "ara-client status",
            0.0,
            &mut sim,
            &peers,
            DataPreset::Demo,
            Lang::En,
        );
        let out = joined(&sh);
        assert!(out.contains("\"simulated\": true"));
        assert!(out.contains("\"10.100.0.2\""));
        assert!(!out.contains("peers_truncated"));

        sh.clear();
        sh.execute(
            "ara-client status",
            0.0,
            &mut sim,
            &[],
            DataPreset::Empty,
            Lang::Zh,
        );
        assert!(joined(&sh).contains("\"room_code\": null"));

        let many: Vec<PeerRow> = (0..1024)
            .map(|i| PeerRow {
                name: format!("node-{i:04}"),
                ip: format!("10.100.{}.{}", (i / 254) + 1, (i % 254) + 1),
                path: ActivePath::DirectQuic,
                rtt_ms: Some(12),
            })
            .collect();
        sh.clear();
        sh.execute(
            "ara-client status",
            0.0,
            &mut sim,
            &many,
            DataPreset::Many1024,
            Lang::En,
        );
        let many_out = joined(&sh);
        assert!(many_out.contains("\"peers_total\": 1024"));
        assert!(many_out.contains("\"peers_truncated\": true"));
    }

    #[test]
    fn netcheck_reflects_sim_state() {
        let mut sh = MockShell::default();
        let mut sim = NetSim::default();
        sim.symmetric_nat = true;
        sim.block_udp = true;
        sh.execute(
            "ara-client netcheck --control-url https://ctrl.test:8443",
            0.0,
            &mut sim,
            &[],
            DataPreset::Demo,
            Lang::En,
        );
        let out = joined(&sh);
        assert!(out.contains("\"nat_mapping\": \"symmetric\""));
        assert!(out.contains("\"udp_blocked\": true"));
        assert!(out.contains("Tcp443Bridge"));
        assert!(out.contains("https://ctrl.test:8443"));
    }

    #[test]
    fn sim_and_set_two_way_mutations_and_validation() {
        let mut sh = MockShell::default();
        let mut sim = NetSim::default();
        sh.execute(
            "sim loss 15",
            0.0,
            &mut sim,
            &[],
            DataPreset::Demo,
            Lang::En,
        );
        sh.execute(
            "set rtt 120",
            0.0,
            &mut sim,
            &[],
            DataPreset::Demo,
            Lang::En,
        );
        sh.execute("sim nat on", 0.0, &mut sim, &[], DataPreset::Demo, Lang::En);
        sh.execute(
            "sim cross-region on",
            0.0,
            &mut sim,
            &[],
            DataPreset::Demo,
            Lang::En,
        );
        sh.execute(
            "sim lanes 7",
            0.0,
            &mut sim,
            &[],
            DataPreset::Demo,
            Lang::En,
        );
        assert_eq!(sim.packet_loss_pct, 15.0);
        assert_eq!(sim.base_rtt_ms, 120.0);
        assert!(sim.symmetric_nat && sim.cross_region);
        assert_eq!(sim.active_path(), ActivePath::DualRelay);
        assert_eq!(sim.file_lanes, 7);

        sh.execute(
            "sim block-udp on",
            0.0,
            &mut sim,
            &[],
            DataPreset::Demo,
            Lang::En,
        );
        assert_eq!(sim.active_path(), ActivePath::Tcp443Bridge);

        sh.execute(
            "sim loss 99",
            0.0,
            &mut sim,
            &[],
            DataPreset::Demo,
            Lang::En,
        );
        assert_eq!(sim.packet_loss_pct, 15.0);
        assert!(joined(&sh).contains("expected number in 0..=30"));

        sh.execute("sim reset", 0.0, &mut sim, &[], DataPreset::Demo, Lang::En);
        assert_eq!(sim.packet_loss_pct, NetSim::default().packet_loss_pct);
        assert!(!sim.block_udp);
    }

    #[test]
    fn ping_streaming_loss_and_interrupt() {
        let mut sh = MockShell::default();
        let mut sim = NetSim::default();
        sim.packet_loss_pct = 0.0;
        let peers = demo_peers();
        sh.execute(
            "ara-client ping 10.100.0.2 --count 3",
            0.0,
            &mut sim,
            &peers,
            DataPreset::Demo,
            Lang::En,
        );
        assert!(sh.is_streaming());
        assert!(sh.tick(0.0, &mut sim, Lang::En));
        assert!(sh.tick(0.4, &mut sim, Lang::En));
        assert!(!sh.tick(0.8, &mut sim, Lang::En));
        assert!(!sh.is_streaming());
        assert!(joined(&sh).contains("3 tx, 3 rx, 0% loss"));

        // Interrupt mid-stream.
        sim.packet_loss_pct = 30.0;
        sh.execute(
            "ara-client ping 10.100.0.2 --count 5",
            1.0,
            &mut sim,
            &peers,
            DataPreset::Demo,
            Lang::En,
        );
        assert!(sh.tick(1.0, &mut sim, Lang::En));
        sh.interrupt(Lang::En);
        assert!(!sh.is_streaming());
        assert!(joined(&sh).contains("^C"));
    }

    #[test]
    fn send_streaming_updates_progress_and_filename() {
        let mut sh = MockShell::default();
        let mut sim = NetSim::default();
        let peers = demo_peers();
        sh.execute(
            "ara-client send 10.100.0.2 custom-release.tar.zst",
            0.0,
            &mut sim,
            &peers,
            DataPreset::Demo,
            Lang::En,
        );
        assert_eq!(sh.active_transfer_file(), Some("custom-release.tar.zst"));
        assert_eq!(sim.file_progress, 0.0);
        for i in 0..5 {
            sh.tick(i as f64 * 0.4, &mut sim, Lang::En);
        }
        assert!(!sh.is_streaming());
        assert!((sim.file_progress - 1.0).abs() < 0.001);
        assert!(joined(&sh).contains("sha256="));
    }

    #[test]
    fn passkey_builtins_restricted_and_unknown_commands() {
        let mut sh = MockShell::default();
        let mut sim = NetSim::default();
        sh.execute(
            "ara-control passkey create --download-link --label qa --once",
            0.0,
            &mut sim,
            &[],
            DataPreset::Demo,
            Lang::En,
        );
        sh.execute("ls -l", 0.0, &mut sim, &[], DataPreset::Demo, Lang::En);
        sh.execute(
            "cat bootstrap.arakey",
            0.0,
            &mut sim,
            &[],
            DataPreset::Demo,
            Lang::En,
        );
        sh.execute("whoami", 0.0, &mut sim, &[], DataPreset::Demo, Lang::En);
        sh.execute("uname -a", 0.0, &mut sim, &[], DataPreset::Demo, Lang::En);
        sh.execute("pwd", 0.0, &mut sim, &[], DataPreset::Demo, Lang::En);
        sh.execute(
            "sudo rm -rf /",
            0.0,
            &mut sim,
            &[],
            DataPreset::Demo,
            Lang::En,
        );
        sh.execute("foobar", 0.0, &mut sim, &[], DataPreset::Demo, Lang::En);
        sh.execute("history", 0.0, &mut sim, &[], DataPreset::Demo, Lang::En);
        sh.execute("help sim", 0.0, &mut sim, &[], DataPreset::Demo, Lang::En);
        let out = joined(&sh);
        assert!(out.contains("download_url=https://ctrl.example.invalid:8443"));
        assert!(out.contains("bootstrap.arakey"));
        assert!(out.contains("VIEW-ONLY DEMO FILE"));
        assert!(out.contains("ara-demo"));
        assert!(out.contains("AraOS wasm32-unknown-unknown"));
        assert!(out.contains("/home/ara-demo"));
        assert!(out.contains("view-only browser sandbox"));
        assert!(out.contains("command not found"));
        assert!(out.contains("sim loss"));

        sh.execute("clear", 0.0, &mut sim, &[], DataPreset::Demo, Lang::En);
        assert!(sh.lines.is_empty());
        assert!(!sh.show_welcome);
    }

    #[test]
    fn autocomplete_history_and_buffer_cap() {
        let mut sh = MockShell::default();
        let peers = demo_peers();
        sh.input = "ara-cli".to_owned();
        sh.complete(&peers);
        assert_eq!(sh.input, "ara-client ");
        sh.input.push_str("pi");
        sh.complete(&peers);
        assert_eq!(sh.input, "ara-client ping ");
        sh.input.push_str("10.100.0.3");
        let mut sim = NetSim::default();
        sh.execute("pwd", 0.0, &mut sim, &peers, DataPreset::Demo, Lang::En);
        sh.execute("whoami", 0.0, &mut sim, &peers, DataPreset::Demo, Lang::En);
        sh.input = "draft".to_owned();
        sh.history_prev();
        assert_eq!(sh.input, "whoami");
        sh.history_prev();
        assert_eq!(sh.input, "pwd");
        sh.history_next();
        assert_eq!(sh.input, "whoami");
        sh.history_next();
        assert_eq!(sh.input, "draft");

        for i in 0..300 {
            sh.push_line(LineTone::Normal, format!("line {i}"));
        }
        assert_eq!(sh.lines.len(), MAX_OUTPUT_LINES);
    }
}

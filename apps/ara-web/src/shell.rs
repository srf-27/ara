//! Realistic Ubuntu 24.04 LTS `T1` interactive bash shell for the Ara web Net Lab.

use std::collections::{BTreeMap, VecDeque};

use egui::text::{LayoutJob, TextFormat};
use egui::{Align, Color32, Layout, RichText, Sense, Ui, vec2};

use crate::app::{DataPreset, PeerRow};
use crate::i18n::Lang;
use crate::sim::{ActivePath, NetSim};

const MAX_OUTPUT_LINES: usize = 280;
const MAX_HISTORY: usize = 60;
const STREAM_INTERVAL_SECS: f64 = 0.34;
const VERSION: &str = env!("CARGO_PKG_VERSION");
const HOME: &str = "/home/ara";
const USER: &str = "ara";
const HOST: &str = "ubuntu";

const BASH_CMDS: [&str; 27] = [
    "cd",
    "ls",
    "pwd",
    "tree",
    "cat",
    "head",
    "tail",
    "grep",
    "wc",
    "sort",
    "echo",
    "whoami",
    "id",
    "hostname",
    "uname",
    "uptime",
    "date",
    "env",
    "which",
    "ps",
    "ip",
    "ss",
    "systemctl",
    "journalctl",
    "ping",
    "history",
    "clear",
];

const ALL_CMDS: [&str; 35] = [
    "ls",
    "cd",
    "pwd",
    "tree",
    "cat",
    "head",
    "tail",
    "grep",
    "wc",
    "sort",
    "echo",
    "whoami",
    "id",
    "hostname",
    "uname",
    "uptime",
    "date",
    "env",
    "which",
    "ps",
    "ip",
    "ss",
    "systemctl",
    "journalctl",
    "ping",
    "history",
    "clear",
    "help",
    "ara-client",
    "ara-control",
    "ara-relayd",
    "ara-tcp-bridge",
    "ara-desktop",
    "sim",
    "set",
];

const SIM_KEYS: [&str; 9] = [
    "status",
    "loss",
    "rtt",
    "nat",
    "cross-region",
    "block-udp",
    "redundancy",
    "lanes",
    "reset",
];

const RESTRICTED_CMDS: [&str; 17] = [
    "sudo", "rm", "mv", "cp", "chmod", "chown", "apt", "apt-get", "yum", "curl", "wget", "ssh",
    "scp", "reboot", "shutdown", "mount", "kill",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LineTone {
    Normal,
    Success,
    Info,
    Warn,
    Error,
    Muted,
    Dir,
    Exec,
    Key,
}

impl LineTone {
    fn color(self, dark: bool) -> Color32 {
        if dark {
            match self {
                Self::Normal => Color32::from_rgb(217, 226, 236),
                Self::Success => Color32::from_rgb(52, 211, 153),
                Self::Info => Color32::from_rgb(125, 211, 252),
                Self::Warn => Color32::from_rgb(251, 191, 36),
                Self::Error => Color32::from_rgb(248, 113, 113),
                Self::Muted => Color32::from_rgb(127, 143, 166),
                Self::Dir => Color32::from_rgb(56, 189, 248),
                Self::Exec => Color32::from_rgb(74, 222, 128),
                Self::Key => Color32::from_rgb(251, 191, 36),
            }
        } else {
            match self {
                Self::Normal => Color32::from_rgb(15, 23, 42),
                Self::Success => Color32::from_rgb(4, 120, 87),
                Self::Info => Color32::from_rgb(3, 105, 161),
                Self::Warn => Color32::from_rgb(180, 83, 9),
                Self::Error => Color32::from_rgb(185, 28, 28),
                Self::Muted => Color32::from_rgb(71, 85, 105),
                Self::Dir => Color32::from_rgb(2, 132, 199),
                Self::Exec => Color32::from_rgb(21, 128, 61),
                Self::Key => Color32::from_rgb(180, 83, 9),
            }
        }
    }
}

#[derive(Debug, Clone)]
pub struct Span {
    pub tone: LineTone,
    pub text: String,
}

#[derive(Debug, Clone)]
pub struct ShellLine {
    pub spans: Vec<Span>,
}

impl ShellLine {
    fn plain(tone: LineTone, text: impl Into<String>) -> Self {
        Self {
            spans: vec![Span {
                tone,
                text: text.into(),
            }],
        }
    }

    fn text(&self) -> String {
        let mut s = String::new();
        for sp in &self.spans {
            s.push_str(&sp.text);
        }
        s
    }
}

enum VfsEntry {
    Dir {
        mode: &'static str,
        owner: &'static str,
        group: &'static str,
        mtime: &'static str,
    },
    File {
        mode: &'static str,
        owner: &'static str,
        group: &'static str,
        size: u64,
        mtime: &'static str,
        exec: bool,
        content: String,
    },
    Bin {
        mode: &'static str,
        owner: &'static str,
        group: &'static str,
        size: u64,
        mtime: &'static str,
        exec: bool,
    },
}

impl VfsEntry {
    fn is_dir(&self) -> bool {
        matches!(self, Self::Dir { .. })
    }

    fn meta(
        &self,
    ) -> (
        &'static str,
        &'static str,
        &'static str,
        u64,
        &'static str,
        bool,
    ) {
        match self {
            Self::Dir {
                mode,
                owner,
                group,
                mtime,
            } => (mode, owner, group, 4096, mtime, false),
            Self::File {
                mode,
                owner,
                group,
                size,
                mtime,
                exec,
                ..
            } => (mode, owner, group, *size, mtime, *exec),
            Self::Bin {
                mode,
                owner,
                group,
                size,
                mtime,
                exec,
            } => (mode, owner, group, *size, mtime, *exec),
        }
    }
}

enum ActiveStream {
    Ping {
        ip: String,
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
        peer_ip: String,
        file: String,
        total_steps: u32,
        step: u32,
        size_mib: f32,
        lanes: u32,
        throughput_mibs: f32,
        next_at: f64,
    },
}

struct CmdResult {
    lines: Vec<ShellLine>,
    code: i32,
    stream: Option<ActiveStream>,
}

impl CmdResult {
    fn ok(lines: Vec<ShellLine>) -> Self {
        Self {
            lines,
            code: 0,
            stream: None,
        }
    }

    fn err(code: i32, msg: impl Into<String>) -> Self {
        Self {
            lines: vec![ShellLine::plain(LineTone::Error, msg)],
            code,
            stream: None,
        }
    }

    fn empty(code: i32) -> Self {
        Self {
            lines: Vec::new(),
            code,
            stream: None,
        }
    }
}

pub(crate) struct ShellEnv<'a> {
    pub sim: &'a mut NetSim,
    pub peers: &'a [PeerRow],
    pub preset: DataPreset,
    pub lang: Lang,
}

pub struct MockShell {
    input: String,
    cwd: String,
    prev_cwd: String,
    last_exit: i32,
    lines: VecDeque<ShellLine>,
    history: Vec<String>,
    history_cursor: Option<usize>,
    draft_input: String,
    active_stream: Option<ActiveStream>,
    passkey_counter: u32,
    ping_nonce: u32,
    active_transfer_file: Option<String>,
}

impl Default for MockShell {
    fn default() -> Self {
        let mut sh = Self {
            input: String::new(),
            cwd: HOME.to_owned(),
            prev_cwd: HOME.to_owned(),
            last_exit: 0,
            lines: VecDeque::new(),
            history: Vec::new(),
            history_cursor: None,
            draft_input: String::new(),
            active_stream: None,
            passkey_counter: 0,
            ping_nonce: 0,
            active_transfer_file: None,
        };
        sh.seed_ubuntu_motd();
        sh
    }
}

impl MockShell {
    fn seed_ubuntu_motd(&mut self) {
        self.push_line(
            LineTone::Normal,
            "Welcome to Ubuntu 24.04.1 LTS (GNU/Linux 6.8.0-49-generic x86_64)",
        );
        self.push_line(LineTone::Normal, "");
        self.push_line(
            LineTone::Muted,
            " * Documentation:  https://help.ubuntu.com",
        );
        self.push_line(
            LineTone::Muted,
            " * Management:     https://landscape.canonical.com",
        );
        self.push_line(LineTone::Muted, " * Support:        https://ubuntu.com/pro");
        self.push_line(LineTone::Normal, "");
        self.push_line(
            LineTone::Muted,
            "Last login: Sat Dec 26 17:10:02 2026 from 192.0.2.15",
        );
    }

    pub fn is_streaming(&self) -> bool {
        self.active_stream.is_some()
    }

    pub fn active_transfer_file(&self) -> Option<&str> {
        self.active_transfer_file.as_deref()
    }

    pub fn reset_transfer_override(&mut self) {
        self.active_transfer_file = None;
    }

    #[cfg(test)]
    pub fn clear(&mut self) {
        self.lines.clear();
        self.active_stream = None;
    }

    pub fn interrupt(&mut self, _lang: Lang) {
        if self.active_stream.take().is_some() {
            self.push_line(LineTone::Warn, "^C");
        }
    }

    fn push_shell_line(&mut self, line: ShellLine) {
        if self.lines.len() >= MAX_OUTPUT_LINES {
            self.lines.pop_front();
        }
        self.lines.push_back(line);
    }

    fn push_line(&mut self, tone: LineTone, text: impl Into<String>) {
        self.push_shell_line(ShellLine::plain(tone, text));
    }

    fn prompt_spans(&self, cmd_echo: &str) -> Vec<Span> {
        let cwd_disp = display_cwd(&self.cwd);
        let mut spans = vec![
            Span {
                tone: LineTone::Success,
                text: format!("{USER}@{HOST}"),
            },
            Span {
                tone: LineTone::Normal,
                text: ":".to_owned(),
            },
            Span {
                tone: LineTone::Dir,
                text: cwd_disp,
            },
            Span {
                tone: LineTone::Normal,
                text: "$ ".to_owned(),
            },
        ];
        if !cmd_echo.is_empty() {
            spans.push(Span {
                tone: LineTone::Normal,
                text: cmd_echo.to_owned(),
            });
        }
        spans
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

    pub fn complete(&mut self, sim: &NetSim, peers: &[PeerRow]) {
        let trailing_space = self.input.ends_with(' ');
        let parts: Vec<&str> = self.input.split_whitespace().collect();
        let last_tok = if trailing_space {
            ""
        } else {
            parts.last().copied().unwrap_or("")
        };
        let before = &self.input[..self.input.len() - last_tok.len()];
        let is_first = parts.is_empty() || (parts.len() == 1 && !trailing_space);

        let mut candidates: Vec<String> = Vec::new();
        if is_first && !last_tok.contains('/') {
            candidates.extend(
                ALL_CMDS
                    .iter()
                    .filter(|c| c.starts_with(last_tok))
                    .map(|s| (*s).to_owned()),
            );
        } else if parts.first() == Some(&"ara-client")
            && ((parts.len() == 1 && trailing_space) || (parts.len() == 2 && !trailing_space))
        {
            candidates.extend(
                [
                    "status",
                    "netcheck",
                    "ping",
                    "send",
                    "transfers",
                    "up",
                    "daemon",
                    "file",
                    "--help",
                    "--version",
                ]
                .iter()
                .filter(|c| c.starts_with(last_tok))
                .map(|s| (*s).to_owned()),
            );
        } else if parts.first() == Some(&"ara-control")
            && ((parts.len() == 1 && trailing_space) || (parts.len() == 2 && !trailing_space))
        {
            candidates.extend(
                ["passkey", "--help", "--version"]
                    .iter()
                    .filter(|c| c.starts_with(last_tok))
                    .map(|s| (*s).to_owned()),
            );
        } else if matches!(parts.first(), Some(&"sim" | &"set"))
            && ((parts.len() == 1 && trailing_space) || (parts.len() == 2 && !trailing_space))
        {
            candidates.extend(
                SIM_KEYS
                    .iter()
                    .filter(|c| c.starts_with(last_tok))
                    .map(|s| (*s).to_owned()),
            );
        } else if (parts.first() == Some(&"ping")
            || (parts.first() == Some(&"ara-client")
                && matches!(parts.get(1), Some(&"ping" | &"send"))))
            && ((trailing_space && last_tok.is_empty()) || !last_tok.contains('/'))
            && !last_tok.starts_with('-')
        {
            candidates.extend(
                peers
                    .iter()
                    .take(16)
                    .map(|p| p.ip.clone())
                    .filter(|ip| ip.starts_with(last_tok)),
            );
        }

        if candidates.is_empty() {
            let vfs = build_vfs(sim);
            let (dir_part, base_part) = match last_tok.rfind('/') {
                Some(idx) => (&last_tok[..=idx], &last_tok[idx + 1..]),
                None => ("", last_tok),
            };
            let dir_abs = if dir_part.is_empty() {
                self.cwd.clone()
            } else {
                resolve_path(dir_part, &self.cwd)
            };
            if vfs.get(&dir_abs).is_some_and(VfsEntry::is_dir) {
                for (name, entry) in list_dir_children(&vfs, &dir_abs) {
                    if name.starts_with(base_part) {
                        let suffix = if entry.is_dir() { "/" } else { "" };
                        candidates.push(format!("{dir_part}{name}{suffix}"));
                    }
                }
            }
        }

        if candidates.is_empty() {
            return;
        }
        if candidates.len() == 1 {
            let one = &candidates[0];
            let suffix = if one.ends_with('/') { "" } else { " " };
            self.input = format!("{before}{one}{suffix}");
            return;
        }
        let lcp = longest_common_prefix(&candidates);
        if lcp.len() > last_tok.len() {
            self.input = format!("{before}{lcp}");
            return;
        }
        let echo = self.input.clone();
        let prompt = self.prompt_spans(&echo);
        self.push_shell_line(ShellLine { spans: prompt });
        self.push_line(LineTone::Info, candidates.join("   "));
    }

    pub fn tick(&mut self, now: f64, sim: &mut NetSim, _lang: Lang) -> bool {
        let Some(stream) = self.active_stream.as_mut() else {
            return false;
        };
        match stream {
            ActiveStream::Ping {
                ip,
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
                let lost = (*loss_pct >= 99.9)
                    || (((seq
                        .wrapping_mul(37)
                        .wrapping_add(self.ping_nonce.wrapping_mul(13)))
                        % 100) as f32
                        + 0.01
                        < *loss_pct);
                let line = if lost {
                    (
                        LineTone::Warn,
                        format!("From {ip}: icmp_seq={seq} Destination Host Unreachable"),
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
                        format!(
                            "64 bytes from {ip}: icmp_seq={seq} ttl=64 path={} time={rtt} ms",
                            path_short(*path)
                        ),
                    )
                };
                let done = *sent >= *total;
                let stats = if done {
                    let dropped = *sent - *received;
                    let loss = (dropped as f32 / (*sent as f32)) * 100.0;
                    let mut out = vec![(LineTone::Info, format!("--- {ip} ping statistics ---"))];
                    if *received > 0 {
                        let avg = (*sum_ms as f32 / *received as f32).round() as u32;
                        out.push((
                            LineTone::Info,
                            format!(
                                "{sent} packets transmitted, {received} received, {loss:.0}% packet loss, rtt min/avg/max = {min_ms}/{avg}/{max_ms} ms"
                            ),
                        ));
                    } else {
                        out.push((
                            LineTone::Warn,
                            format!("{sent} packets transmitted, 0 received, 100% packet loss"),
                        ));
                    }
                    Some(out)
                } else {
                    *next_at = now + STREAM_INTERVAL_SECS;
                    None
                };
                self.push_line(line.0, line.1);
                if let Some(lines) = stats {
                    for (t, s) in lines {
                        self.push_line(t, s);
                    }
                    self.active_stream = None;
                    return false;
                }
                true
            }
            ActiveStream::Send {
                peer_ip,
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
                let line = format!(
                    "  [lane x{lanes}] {file} -> {peer_ip}: {sent_mib:.1}/{size_mib:.1} MiB ({:.0}%) · {throughput_mibs:.1} MiB/s",
                    frac * 100.0
                );
                let done = cur >= total;
                let finish = done.then(|| {
                    let sha = fake_sha256_prefix(file, *lanes);
                    format!("atomic commit complete (C6 v2) sha256={sha}… ({file})")
                });
                if !done {
                    *next_at = now + STREAM_INTERVAL_SECS;
                }
                self.push_line(LineTone::Info, line);
                if let Some(msg) = finish {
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
        raw_in: &str,
        now: f64,
        sim: &mut NetSim,
        peers: &[PeerRow],
        preset: DataPreset,
        lang: Lang,
    ) {
        if self.active_stream.is_some() {
            self.active_stream = None;
            self.push_line(LineTone::Warn, "^C");
        }
        let prompt = self.prompt_spans(raw_in);
        self.push_shell_line(ShellLine { spans: prompt });

        let mut raw = raw_in.to_owned();
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return;
        }
        if trimmed == "!!" {
            let Some(last) = self.history.last().cloned() else {
                self.push_line(LineTone::Error, "bash: !!: event not found");
                self.last_exit = 1;
                return;
            };
            self.push_line(LineTone::Muted, &last);
            raw = last;
        }
        self.record_history(raw.trim());

        let chain = split_top_level(&raw, &["&&", ";"]);
        let mut prev_sep: Option<&str> = None;
        for (part_text, sep) in chain {
            if part_text.is_empty() {
                prev_sep = sep;
                continue;
            }
            if prev_sep == Some("&&") && self.last_exit != 0 {
                prev_sep = sep;
                continue;
            }
            let stages = split_top_level(part_text, &["|"]);
            let stage_count = stages.len();
            let mut pipe_lines: Option<Vec<String>> = None;
            let mut last_res = CmdResult::empty(0);
            for (idx, (stage_text, _)) in stages.into_iter().enumerate() {
                if stage_text.is_empty() {
                    continue;
                }
                let tokens = self.tokenize_and_expand(stage_text);
                if tokens.is_empty() {
                    continue;
                }
                let refs: Vec<&str> = tokens.iter().map(String::as_str).collect();
                let res = self.run_single(
                    refs[0],
                    &refs[1..],
                    pipe_lines.as_deref(),
                    now,
                    sim,
                    peers,
                    preset,
                    lang,
                );
                pipe_lines = Some(res.lines.iter().map(ShellLine::text).collect());
                if res.stream.is_some() && idx + 1 == stage_count {
                    self.active_stream = res.stream;
                    last_res = CmdResult {
                        lines: res.lines,
                        code: res.code,
                        stream: None,
                    };
                } else {
                    last_res = res;
                }
            }
            self.last_exit = last_res.code;
            for line in last_res.lines {
                self.push_shell_line(line);
            }
            prev_sep = sep;
        }
    }

    fn tokenize_and_expand(&self, input: &str) -> Vec<String> {
        tokenize(input)
            .into_iter()
            .map(|tok| {
                if tok.contains('$') {
                    self.expand_vars(&tok)
                } else {
                    tok
                }
            })
            .collect()
    }

    fn expand_vars(&self, s: &str) -> String {
        let mut out = String::with_capacity(s.len());
        let mut chars = s.chars().peekable();
        while let Some(ch) = chars.next() {
            if ch != '$' {
                out.push(ch);
                continue;
            }
            let braced = chars.peek() == Some(&'{');
            if braced {
                chars.next();
            }
            let mut name = String::new();
            while let Some(&c) = chars.peek() {
                if c == '?' && name.is_empty() {
                    name.push(c);
                    chars.next();
                    break;
                }
                if c.is_ascii_alphanumeric() || c == '_' {
                    name.push(c);
                    chars.next();
                } else {
                    break;
                }
            }
            if braced && chars.peek() == Some(&'}') {
                chars.next();
            }
            if name.is_empty() {
                out.push('$');
            } else {
                match name.as_str() {
                    "?" => out.push_str(&self.last_exit.to_string()),
                    "USER" => out.push_str(USER),
                    "HOME" => out.push_str(HOME),
                    "PWD" => out.push_str(&self.cwd),
                    "HOSTNAME" => out.push_str(HOST),
                    "SHELL" => out.push_str("/bin/bash"),
                    "PATH" => out.push_str("/usr/local/bin:/usr/bin:/bin"),
                    _ => {}
                }
            }
        }
        out
    }

    #[allow(clippy::too_many_arguments)]
    fn run_single(
        &mut self,
        cmd: &str,
        args: &[&str],
        stdin: Option<&[String]>,
        now: f64,
        sim: &mut NetSim,
        peers: &[PeerRow],
        preset: DataPreset,
        lang: Lang,
    ) -> CmdResult {
        match cmd {
            "help" => cmd_bash_help(args),
            "clear" | "cls" => {
                self.lines.clear();
                CmdResult::empty(0)
            }
            "history" => {
                let lines = self
                    .history
                    .iter()
                    .enumerate()
                    .map(|(i, h)| ShellLine::plain(LineTone::Normal, format!("{:>4}  {h}", i + 1)))
                    .collect();
                CmdResult::ok(lines)
            }
            "pwd" => CmdResult::ok(vec![ShellLine::plain(LineTone::Normal, &self.cwd)]),
            "whoami" => CmdResult::ok(vec![ShellLine::plain(LineTone::Normal, USER)]),
            "hostname" => CmdResult::ok(vec![ShellLine::plain(LineTone::Normal, HOST)]),
            "id" => CmdResult::ok(vec![ShellLine::plain(
                LineTone::Normal,
                "uid=1000(ara) gid=1000(ara) groups=1000(ara),27(sudo),108(netdev),999(ara)",
            )]),
            "echo" => CmdResult::ok(vec![ShellLine::plain(LineTone::Normal, args.join(" "))]),
            "date" => CmdResult::ok(vec![ShellLine::plain(
                LineTone::Normal,
                "Sat Dec 26 18:00:00 CST 2026",
            )]),
            "uptime" => CmdResult::ok(vec![ShellLine::plain(
                LineTone::Normal,
                " 18:00:00 up 2:22,  1 user,  load average: 0.12, 0.08, 0.05",
            )]),
            "uname" => {
                let s = if args.contains(&"-a") {
                    "Linux ubuntu 6.8.0-49-generic #49-Ubuntu SMP PREEMPT_DYNAMIC x86_64 GNU/Linux"
                } else if args.contains(&"-r") {
                    "6.8.0-49-generic"
                } else if args.contains(&"-m") {
                    "x86_64"
                } else {
                    "Linux"
                };
                CmdResult::ok(vec![ShellLine::plain(LineTone::Normal, s)])
            }
            "env" => CmdResult::ok(vec![
                ShellLine::plain(LineTone::Normal, format!("USER={USER}")),
                ShellLine::plain(LineTone::Normal, format!("HOME={HOME}")),
                ShellLine::plain(LineTone::Normal, format!("PWD={}", self.cwd)),
                ShellLine::plain(LineTone::Normal, format!("HOSTNAME={HOST}")),
                ShellLine::plain(LineTone::Normal, "SHELL=/bin/bash"),
                ShellLine::plain(LineTone::Normal, "TERM=xterm-256color"),
                ShellLine::plain(LineTone::Normal, "LANG=C.UTF-8"),
                ShellLine::plain(LineTone::Normal, "PATH=/usr/local/bin:/usr/bin:/bin"),
            ]),
            "which" => cmd_which(args),
            "cd" => self.cmd_cd(args, sim),
            "ls" => cmd_ls(args, &self.cwd, sim),
            "tree" => cmd_tree(args, &self.cwd, sim),
            "cat" => cmd_cat(args, &self.cwd, sim, stdin),
            "head" => cmd_head_tail(args, &self.cwd, sim, stdin, true),
            "tail" => cmd_head_tail(args, &self.cwd, sim, stdin, false),
            "grep" => cmd_grep(args, &self.cwd, sim, stdin),
            "wc" => cmd_wc(args, &self.cwd, sim, stdin),
            "sort" => cmd_sort(args, &self.cwd, sim, stdin),
            "ps" => cmd_ps(args, sim),
            "ip" => cmd_ip(args, sim),
            "ss" => cmd_ss(sim),
            "systemctl" => cmd_systemctl(args, sim),
            "journalctl" => cmd_journalctl(sim),
            "ping" => self.cmd_ping(args, now, sim, peers),
            "sim" | "set" => self.cmd_sim(args, sim, lang),
            "ara-client" => self.cmd_ara_client(args, now, sim, peers, preset),
            "ara-control" => self.cmd_ara_control(args),
            "ara-relayd" => cmd_ara_relayd(args),
            "ara-tcp-bridge" => cmd_ara_tcp_bridge(args),
            "ara-desktop" => cmd_ara_desktop(args),
            other if RESTRICTED_CMDS.contains(&other) => CmdResult {
                lines: vec![ShellLine::plain(
                    LineTone::Warn,
                    format!("bash: {other}: Permission denied"),
                )],
                code: 126,
                stream: None,
            },
            other => CmdResult::err(127, format!("bash: {other}: command not found")),
        }
    }

    fn cmd_cd(&mut self, args: &[&str], sim: &NetSim) -> CmdResult {
        let vfs = build_vfs(sim);
        let target = args.first().copied().unwrap_or("~");
        let next = if target == "-" {
            self.prev_cwd.clone()
        } else {
            resolve_path(target, &self.cwd)
        };
        let Some(entry) = vfs.get(&next) else {
            return CmdResult::err(1, format!("bash: cd: {target}: No such file or directory"));
        };
        if !entry.is_dir() {
            return CmdResult::err(1, format!("bash: cd: {target}: Not a directory"));
        }
        self.prev_cwd = std::mem::replace(&mut self.cwd, next.clone());
        if target == "-" {
            CmdResult::ok(vec![ShellLine::plain(LineTone::Normal, next)])
        } else {
            CmdResult::empty(0)
        }
    }

    fn cmd_ping(&mut self, args: &[&str], now: f64, sim: &NetSim, peers: &[PeerRow]) -> CmdResult {
        let count = flag_value(args, "-c")
            .or_else(|| flag_value(args, "--count"))
            .and_then(|v| v.parse::<u32>().ok())
            .unwrap_or(4)
            .clamp(1, 10);
        let Some(target) = first_positional(args, &["-c", "--count"]) else {
            return CmdResult::err(2, "ping: usage error: Destination address required");
        };
        let Some((_, peer)) = resolve_peer(peers, target) else {
            return CmdResult::err(2, format!("ping: {target}: Name or service not known"));
        };
        self.ping_nonce = self.ping_nonce.wrapping_add(1);
        let path = sim.active_path();
        CmdResult {
            lines: vec![ShellLine::plain(
                LineTone::Muted,
                format!("PING {} ({}) 56(84) bytes of data.", peer.ip, peer.name),
            )],
            code: 0,
            stream: Some(ActiveStream::Ping {
                ip: peer.ip.clone(),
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
            }),
        }
    }

    fn cmd_sim(&mut self, args: &[&str], sim: &mut NetSim, lang: Lang) -> CmdResult {
        if args.is_empty() || args[0] == "status" {
            return CmdResult::ok(vec![sim_summary_line(sim, lang)]);
        }
        if is_help_flag(args[0]) {
            return CmdResult::ok(vec![
                ShellLine::plain(
                    LineTone::Info,
                    "Usage: sim <status|reset|loss|rtt|nat|cross-region|block-udp|redundancy|lanes> [value]",
                ),
                ShellLine::plain(
                    LineTone::Normal,
                    "  loss <0..30>            Packet loss percentage",
                ),
                ShellLine::plain(
                    LineTone::Normal,
                    "  rtt <5..250>            Base RTT in milliseconds",
                ),
                ShellLine::plain(LineTone::Normal, "  nat <on|off>            Symmetric NAT"),
                ShellLine::plain(
                    LineTone::Normal,
                    "  cross-region <on|off>   Cross-region dual relay (R1 -> R2)",
                ),
                ShellLine::plain(
                    LineTone::Normal,
                    "  block-udp <on|off>      Block UDP/QUIC (TCP 443 bridge)",
                ),
                ShellLine::plain(
                    LineTone::Normal,
                    "  redundancy <on|off>     Dual-path redundancy",
                ),
                ShellLine::plain(
                    LineTone::Normal,
                    "  lanes <1..8>            QUIC parallel transfer lanes",
                ),
                ShellLine::plain(
                    LineTone::Normal,
                    "  reset                   Restore defaults",
                ),
            ]);
        }
        let key = args[0];
        if key == "reset" {
            *sim = NetSim::default();
            self.active_transfer_file = None;
            return CmdResult::ok(vec![sim_summary_line(sim, lang)]);
        }
        let Some(val) = args.get(1).copied() else {
            return CmdResult::err(1, format!("sim: {key}: missing value (try `sim --help`)"));
        };
        match key {
            "loss" => match val.parse::<f32>() {
                Ok(v) if (0.0..=30.0).contains(&v) => {
                    sim.packet_loss_pct = v;
                    CmdResult::ok(vec![sim_summary_line(sim, lang)])
                }
                _ => CmdResult::err(1, "sim: loss: expected number in 0..=30"),
            },
            "rtt" => match val.parse::<f32>() {
                Ok(v) if (5.0..=250.0).contains(&v) => {
                    sim.base_rtt_ms = v;
                    CmdResult::ok(vec![sim_summary_line(sim, lang)])
                }
                _ => CmdResult::err(1, "sim: rtt: expected number in 5..=250"),
            },
            "lanes" => match val.parse::<u32>() {
                Ok(v) if (1..=8).contains(&v) => {
                    sim.file_lanes = v;
                    CmdResult::ok(vec![sim_summary_line(sim, lang)])
                }
                _ => CmdResult::err(1, "sim: lanes: expected integer in 1..=8"),
            },
            "nat" => match parse_bool(val) {
                Some(b) => {
                    sim.symmetric_nat = b;
                    CmdResult::ok(vec![sim_summary_line(sim, lang)])
                }
                None => CmdResult::err(1, "sim: nat: expected on|off"),
            },
            "cross-region" | "cross" => match parse_bool(val) {
                Some(b) => {
                    sim.cross_region = b;
                    CmdResult::ok(vec![sim_summary_line(sim, lang)])
                }
                None => CmdResult::err(1, "sim: cross-region: expected on|off"),
            },
            "block-udp" | "udp-block" => match parse_bool(val) {
                Some(b) => {
                    sim.block_udp = b;
                    CmdResult::ok(vec![sim_summary_line(sim, lang)])
                }
                None => CmdResult::err(1, "sim: block-udp: expected on|off"),
            },
            "redundancy" | "dup" => match parse_bool(val) {
                Some(b) => {
                    sim.redundancy = b;
                    CmdResult::ok(vec![sim_summary_line(sim, lang)])
                }
                None => CmdResult::err(1, "sim: redundancy: expected on|off"),
            },
            other => CmdResult::err(1, format!("sim: unknown key '{other}' (try `sim --help`)")),
        }
    }

    fn cmd_ara_client(
        &mut self,
        args: &[&str],
        now: f64,
        sim: &mut NetSim,
        peers: &[PeerRow],
        preset: DataPreset,
    ) -> CmdResult {
        if args.is_empty() || is_help_flag(args[0]) || args[0] == "help" {
            return cmd_ara_client_help(args.get(1).copied());
        }
        let sub = args[0];
        if args.get(1).is_some_and(|a| is_help_flag(a)) {
            return cmd_ara_client_help(Some(sub));
        }
        match sub {
            "--version" | "-V" => CmdResult::ok(vec![ShellLine::plain(
                LineTone::Normal,
                format!("ara-client {VERSION}"),
            )]),
            "status" => cmd_status(sim, peers, preset, self.active_stream.is_some()),
            "transfers" => {
                if let Some(f) = &self.active_transfer_file {
                    CmdResult::ok(vec![ShellLine::plain(
                        LineTone::Normal,
                        format!(
                            "active={f} progress={:.0}% lanes={}",
                            sim.file_progress * 100.0,
                            sim.file_lanes
                        ),
                    )])
                } else {
                    CmdResult::ok(vec![ShellLine::plain(
                        LineTone::Muted,
                        "no active transfers",
                    )])
                }
            }
            "netcheck" => cmd_netcheck(&args[1..], sim),
            "ping" => self.cmd_ping(&args[1..], now, sim, peers),
            "up" => CmdResult::ok(vec![ShellLine::plain(
                LineTone::Success,
                format!(
                    "connected room_code=482913 path={} dev=ara0",
                    path_short(sim.active_path())
                ),
            )]),
            "send" => {
                if args.len() < 3 {
                    return CmdResult::err(2, "usage: ara-client send <PEER_ID_OR_VIP> <FILE>");
                }
                let target = args[1];
                let file = args[2].to_owned();
                let Some((_, peer)) = resolve_peer(peers, target) else {
                    return CmdResult::err(1, format!("send: peer not found '{target}'"));
                };
                self.active_transfer_file = Some(file.clone());
                sim.file_progress = 0.0;
                let tp = sim.effective_throughput_mibs();
                CmdResult {
                    lines: vec![ShellLine::plain(
                        LineTone::Muted,
                        format!(
                            "C6 v2 send '{file}' -> {} ({}) via {}",
                            peer.name,
                            peer.ip,
                            path_short(sim.active_path())
                        ),
                    )],
                    code: 0,
                    stream: Some(ActiveStream::Send {
                        peer_ip: peer.ip.clone(),
                        file,
                        total_steps: 5,
                        step: 0,
                        size_mib: 50.0,
                        lanes: sim.file_lanes,
                        throughput_mibs: tp,
                        next_at: now,
                    }),
                }
            }
            other => CmdResult::err(
                2,
                format!(
                    "error: unrecognized subcommand '{other}'\n\nUsage: ara-client <COMMAND>\n\nFor more information, try '--help'."
                ),
            ),
        }
    }

    fn cmd_ara_control(&mut self, args: &[&str]) -> CmdResult {
        if args.is_empty() || is_help_flag(args[0]) || args[0] == "help" {
            return CmdResult::ok(vec![
                ShellLine::plain(
                    LineTone::Normal,
                    "Ara S4-1 multi-region active-active control plane",
                ),
                ShellLine::plain(LineTone::Normal, ""),
                ShellLine::plain(LineTone::Info, "Usage: ara-control [OPTIONS] [COMMAND]"),
                ShellLine::plain(LineTone::Normal, ""),
                ShellLine::plain(LineTone::Info, "Commands:"),
                ShellLine::plain(
                    LineTone::Normal,
                    "  passkey   Manage server enrollment passkeys (arakey1_...)",
                ),
                ShellLine::plain(
                    LineTone::Normal,
                    "  help      Print this message or the help of the given subcommand(s)",
                ),
                ShellLine::plain(LineTone::Normal, ""),
                ShellLine::plain(LineTone::Info, "Options:"),
                ShellLine::plain(
                    LineTone::Normal,
                    "      --bind <BIND>                        HTTPS listen address",
                ),
                ShellLine::plain(
                    LineTone::Normal,
                    "      --tls-self-signed                    Use self-signed TLS 1.3 cert",
                ),
                ShellLine::plain(
                    LineTone::Normal,
                    "      --tls-san <DNS_OR_IP>                Additional TLS SAN entry",
                ),
                ShellLine::plain(
                    LineTone::Normal,
                    "      --public-url <URL>                   Public HTTPS base URL",
                ),
                ShellLine::plain(
                    LineTone::Normal,
                    "      --bootstrap-passkey-file <PATH>      Write single-line arakey1_... at startup",
                ),
                ShellLine::plain(
                    LineTone::Normal,
                    "      --relay-udp-endpoint <IP:PORT>       Public UDP relay endpoint",
                ),
                ShellLine::plain(
                    LineTone::Normal,
                    "  -h, --help                               Print help",
                ),
                ShellLine::plain(
                    LineTone::Normal,
                    "  -V, --version                            Print version",
                ),
            ]);
        }
        if args[0] == "--version" || args[0] == "-V" {
            return CmdResult::ok(vec![ShellLine::plain(
                LineTone::Normal,
                format!("ara-control {VERSION}"),
            )]);
        }
        if args[0] == "passkey"
            && (args.get(1).is_none() || args.get(1).is_some_and(|a| is_help_flag(a)))
        {
            return CmdResult::ok(vec![
                ShellLine::plain(
                    LineTone::Info,
                    "Usage: ara-control passkey create [OPTIONS]",
                ),
                ShellLine::plain(LineTone::Normal, "      --control-url <URL>"),
                ShellLine::plain(LineTone::Normal, "      --authority-peer-id <HEX>"),
                ShellLine::plain(LineTone::Normal, "      --label <NAME>"),
                ShellLine::plain(LineTone::Normal, "      --ttl-secs <SECS>"),
                ShellLine::plain(LineTone::Normal, "      --once"),
            ]);
        }
        if args.len() >= 2 && args[0] == "passkey" && args[1] == "create" {
            if args.get(2).is_some_and(|a| is_help_flag(a)) {
                return self.cmd_ara_control(&["passkey", "--help"]);
            }
            self.passkey_counter += 1;
            let _label = flag_value(&args[2..], "--label").unwrap_or("ubuntu-peer");
            return CmdResult::ok(vec![ShellLine::plain(
                LineTone::Success,
                format!(
                    "arakey1_EXAMPLE_PASSKEY_{:04}_SINGLELINE",
                    self.passkey_counter
                ),
            )]);
        }
        CmdResult::err(
            2,
            format!(
                "error: unexpected argument '{}'\n\nFor more information, try '--help'.",
                args[0]
            ),
        )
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

        let tty_bg = if dark {
            Color32::from_rgb(10, 14, 20)
        } else {
            Color32::from_rgb(244, 247, 251)
        };
        let bar_bg = if dark {
            Color32::from_rgb(21, 27, 38)
        } else {
            Color32::from_rgb(229, 235, 243)
        };
        let border = ui.visuals().widgets.noninteractive.bg_stroke;
        let path = sim.active_path();
        let outer_w = avail_w.max(180.0);

        egui::Frame::new()
            .fill(tty_bg)
            .stroke(border)
            .corner_radius(7.0)
            .inner_margin(egui::Margin::ZERO)
            .show(ui, |ui| {
                ui.set_width(outer_w);
                ui.set_max_width(outer_w);
                ui.spacing_mut().item_spacing.y = 0.0;

                // Minimal T1 titlebar: dots + user@ubuntu: cwd | live path pill (+ ^C only while streaming)
                egui::Frame::new()
                    .fill(bar_bg)
                    .corner_radius(egui::CornerRadius {
                        nw: 7,
                        ne: 7,
                        sw: 0,
                        se: 0,
                    })
                    .inner_margin(egui::Margin::symmetric(10, 6))
                    .show(ui, |ui| {
                        ui.set_width((outer_w - 20.0).max(120.0));
                        ui.horizontal(|ui| {
                            ui.spacing_mut().item_spacing.x = 6.0;
                            let (dots_rect, _) =
                                ui.allocate_exact_size(vec2(38.0, 12.0), Sense::hover());
                            if ui.is_rect_visible(dots_rect) {
                                let p = ui.painter();
                                for (i, col) in [
                                    Color32::from_rgb(248, 113, 113),
                                    Color32::from_rgb(251, 191, 36),
                                    Color32::from_rgb(52, 211, 153),
                                ]
                                .into_iter()
                                .enumerate()
                                {
                                    p.circle_filled(
                                        egui::pos2(
                                            dots_rect.left() + 5.0 + (i as f32) * 13.0,
                                            dots_rect.center().y,
                                        ),
                                        4.2,
                                        col,
                                    );
                                }
                            }
                            let title = format!("{USER}@{HOST}: {}", display_cwd(&self.cwd));
                            ui.add(
                                egui::Label::new(
                                    RichText::new(title)
                                        .monospace()
                                        .size(12.0)
                                        .color(LineTone::Normal.color(dark)),
                                )
                                .truncate(),
                            );
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                if self.is_streaming()
                                    && ui
                                        .small_button(
                                            RichText::new("^C").color(LineTone::Warn.color(dark)),
                                        )
                                        .on_hover_text("Ctrl+C")
                                        .clicked()
                                {
                                    self.interrupt(lang);
                                }
                                let pill = format!(
                                    "● {} · {:.0}ms",
                                    path_short(path),
                                    sim.effective_rtt_ms()
                                );
                                egui::Frame::new()
                                    .fill(tty_bg)
                                    .stroke(border)
                                    .corner_radius(10.0)
                                    .inner_margin(egui::Margin::symmetric(7, 1))
                                    .show(ui, |ui| {
                                        ui.add(
                                            egui::Label::new(
                                                RichText::new(pill)
                                                    .monospace()
                                                    .size(11.0)
                                                    .color(path.color()),
                                            )
                                            .truncate(),
                                        );
                                    });
                            });
                        });
                    });

                // Subtle separator line between bar and viewport.
                let (sep_rect, _) = ui.allocate_exact_size(vec2(outer_w, 1.0), Sense::hover());
                ui.painter().rect_filled(sep_rect, 0.0, border.color);

                // Clickable terminal viewport with inline active prompt directly after output.
                let input_id = egui::Id::unique(("ara_tty_input", scroll_salt));
                let body_inner_w = (outer_w - 20.0).max(120.0);
                let mut bg_clicked = false;
                let mut submit = false;
                egui::Frame::new()
                    .fill(tty_bg)
                    .corner_radius(egui::CornerRadius {
                        nw: 0,
                        ne: 0,
                        sw: 7,
                        se: 7,
                    })
                    .inner_margin(egui::Margin::same(10))
                    .show(ui, |ui| {
                        ui.set_width(body_inner_w);
                        ui.set_max_width(body_inner_w);
                        let scroll_out = egui::ScrollArea::vertical()
                            .id_salt(("ara_tty_scroll", scroll_salt))
                            .max_height(scroll_h)
                            .min_scrolled_height(scroll_h)
                            .stick_to_bottom(true)
                            .auto_shrink([false, false])
                            .show(ui, |ui| {
                                let text_w = (body_inner_w - 8.0).max(100.0);
                                ui.set_width(text_w);
                                ui.set_max_width(text_w);
                                ui.spacing_mut().item_spacing.y = 2.0;
                                let font_id = egui::TextStyle::Monospace.resolve(ui.style());

                                for line in &self.lines {
                                    if line.spans.is_empty()
                                        || (line.spans.len() == 1 && line.spans[0].text.is_empty())
                                    {
                                        ui.add_space(6.0);
                                        continue;
                                    }
                                    let mut job = LayoutJob::default();
                                    job.wrap.max_width = text_w;
                                    for sp in &line.spans {
                                        job.append(
                                            &sp.text,
                                            0.0,
                                            TextFormat {
                                                font_id: font_id.clone(),
                                                color: sp.tone.color(dark),
                                                ..Default::default()
                                            },
                                        );
                                    }
                                    ui.add(egui::Label::new(job).selectable(true).wrap());
                                }

                                // Inline active prompt row.
                                let compact = text_w < 320.0;
                                let cwd_disp = display_cwd(&self.cwd);
                                let prompt_text = if compact {
                                    format!("{HOST}:{cwd_disp}$ ")
                                } else {
                                    format!("{USER}@{HOST}:{cwd_disp}$ ")
                                };
                                let prompt_approx_w = (prompt_text.chars().count() as f32) * 7.4;
                                let edit_w = (text_w - prompt_approx_w - 6.0).max(80.0);

                                ui.horizontal(|ui| {
                                    ui.spacing_mut().item_spacing.x = 0.0;
                                    let mut pjob = LayoutJob::default();
                                    let user_part = if compact {
                                        HOST.to_owned()
                                    } else {
                                        format!("{USER}@{HOST}")
                                    };
                                    pjob.append(
                                        &user_part,
                                        0.0,
                                        TextFormat {
                                            font_id: font_id.clone(),
                                            color: LineTone::Success.color(dark),
                                            ..Default::default()
                                        },
                                    );
                                    pjob.append(
                                        ":",
                                        0.0,
                                        TextFormat {
                                            font_id: font_id.clone(),
                                            color: LineTone::Normal.color(dark),
                                            ..Default::default()
                                        },
                                    );
                                    pjob.append(
                                        &cwd_disp,
                                        0.0,
                                        TextFormat {
                                            font_id: font_id.clone(),
                                            color: LineTone::Dir.color(dark),
                                            ..Default::default()
                                        },
                                    );
                                    pjob.append(
                                        "$ ",
                                        0.0,
                                        TextFormat {
                                            font_id: font_id.clone(),
                                            color: LineTone::Normal.color(dark),
                                            ..Default::default()
                                        },
                                    );
                                    ui.label(pjob);

                                    let resp = ui.add(
                                        egui::TextEdit::singleline(&mut self.input)
                                            .id(input_id)
                                            .frame(egui::Frame::new())
                                            .font(egui::TextStyle::Monospace)
                                            .text_color(LineTone::Normal.color(dark))
                                            .desired_width(edit_w)
                                            .lock_focus(true),
                                    );
                                    if resp.has_focus() {
                                        let (up, down, tab, ctrl_c, ctrl_l, ctrl_u) =
                                            ui.ctx().input_mut(|i| {
                                                (
                                                    i.consume_key(
                                                        egui::Modifiers::NONE,
                                                        egui::Key::ArrowUp,
                                                    ),
                                                    i.consume_key(
                                                        egui::Modifiers::NONE,
                                                        egui::Key::ArrowDown,
                                                    ),
                                                    i.consume_key(
                                                        egui::Modifiers::NONE,
                                                        egui::Key::Tab,
                                                    ),
                                                    i.consume_key(
                                                        egui::Modifiers::COMMAND,
                                                        egui::Key::C,
                                                    ) || i.consume_key(
                                                        egui::Modifiers::CTRL,
                                                        egui::Key::C,
                                                    ),
                                                    i.consume_key(
                                                        egui::Modifiers::COMMAND,
                                                        egui::Key::L,
                                                    ) || i.consume_key(
                                                        egui::Modifiers::CTRL,
                                                        egui::Key::L,
                                                    ),
                                                    i.consume_key(
                                                        egui::Modifiers::COMMAND,
                                                        egui::Key::U,
                                                    ) || i.consume_key(
                                                        egui::Modifiers::CTRL,
                                                        egui::Key::U,
                                                    ),
                                                )
                                            });
                                        if up {
                                            self.history_prev();
                                        }
                                        if down {
                                            self.history_next();
                                        }
                                        if tab {
                                            self.complete(sim, peers);
                                        }
                                        if ctrl_l {
                                            self.lines.clear();
                                        }
                                        if ctrl_u {
                                            self.input.clear();
                                        }
                                        if ctrl_c {
                                            if self.active_stream.take().is_some() {
                                                self.push_line(LineTone::Warn, "^C");
                                            } else {
                                                let mut spans = self.prompt_spans(&self.input);
                                                spans.push(Span {
                                                    tone: LineTone::Warn,
                                                    text: "^C".to_owned(),
                                                });
                                                self.push_shell_line(ShellLine { spans });
                                            }
                                            self.input.clear();
                                        }
                                    }
                                    if resp.lost_focus()
                                        && ui.input(|i| i.key_pressed(egui::Key::Enter))
                                    {
                                        submit = true;
                                        resp.request_focus();
                                    }
                                });
                            });

                        let click_hit = ui.input(|i| {
                            i.pointer.primary_clicked()
                                && i.pointer
                                    .interact_pos()
                                    .is_some_and(|p| scroll_out.inner_rect.contains(p))
                        });
                        if click_hit {
                            bg_clicked = true;
                        }
                    });

                if bg_clicked {
                    ui.ctx().memory_mut(|m| m.request_focus(input_id));
                }
                if submit {
                    let cmd = std::mem::take(&mut self.input);
                    self.execute(&cmd, now, sim, peers, preset, lang);
                    ui.ctx().memory_mut(|m| m.request_focus(input_id));
                }
            });
    }
}

fn is_help_flag(s: &str) -> bool {
    matches!(s, "-h" | "-help" | "--help")
}

fn path_short(path: ActivePath) -> &'static str {
    match path {
        ActivePath::DirectQuic => "DirectQUIC",
        ActivePath::UdpRelay => "UdpRelay",
        ActivePath::DualRelay => "DualRelay",
        ActivePath::Tcp443Bridge => "TCP-443",
    }
}

fn cmd_bash_help(args: &[&str]) -> CmdResult {
    let mut lines = vec![
        ShellLine::plain(
            LineTone::Normal,
            "GNU bash, version 5.2.21(1)-release (x86_64-pc-linux-gnu)",
        ),
        ShellLine::plain(
            LineTone::Normal,
            "These shell commands are defined internally.  Type `help' to see this list.",
        ),
        ShellLine::plain(LineTone::Normal, ""),
    ];
    if let Some(topic) = args.first().copied() {
        let detail = match topic {
            "cd" => "cd: cd [-L|-P] [dir]  Change the shell working directory.",
            "ls" => "ls: ls [-l|-a|-la|-lh] [FILE]  List directory contents.",
            "pwd" => "pwd: pwd  Print the name of the current working directory.",
            "cat" => "cat: cat [FILE]...  Concatenate FILE(s) to standard output.",
            "grep" => "grep: grep [-i|-v|-n] PATTERN [FILE]  Print lines matching PATTERN.",
            "ip" => "ip: ip [addr|route]  Show routing and network devices.",
            "ss" => "ss: ss [-tunap]  Dump socket statistics.",
            "ping" => "ping: ping [-c count] destination  Send ICMP echo requests.",
            "history" => "history: history  Display the history list with line numbers.",
            "clear" => "clear: clear  Clear the terminal screen.",
            _ => return CmdResult::err(1, format!("bash: help: no help topics match `{topic}`.")),
        };
        lines.push(ShellLine::plain(LineTone::Info, detail));
        return CmdResult::ok(lines);
    }
    let cols = [
        " cd [dir|-|~]          ls [-la|-lh] [path]     pwd",
        " tree [path]           cat [file]              head [-n N] [file]",
        " tail [-n N] [file]    grep [-ivn] pat [file]  wc [-lwc] [file]",
        " sort [file]           echo [arg...]           whoami / id",
        " hostname              uname [-a|-r|-m]        uptime / date",
        " env                   which cmd               ps [aux]",
        " ip [addr|route]       ss [-tunap]             systemctl status <unit>",
        " journalctl -u <unit>  ping [-c N] <host>      history / clear",
    ];
    for row in cols {
        lines.push(ShellLine::plain(LineTone::Normal, row));
    }
    lines.push(ShellLine::plain(LineTone::Normal, ""));
    let _ = BASH_CMDS.len();
    lines.push(ShellLine::plain(
        LineTone::Muted,
        "Shell syntax: pipes (|), lists (&&, ;), $VAR / $?, !!, Tab complete, Ctrl+C/L/U",
    ));
    CmdResult::ok(lines)
}

fn cmd_ara_client_help(sub: Option<&str>) -> CmdResult {
    let lines = match sub {
        Some("status") => vec![
            "Show live daemon status, room, virtual IPs, peers, and network path info",
            "",
            "Usage: ara-client status [OPTIONS]",
            "",
            "Options:",
            "      --reveal     Reveal the plaintext room code (redacted by default)",
            "      --redacted   Redact room name/code, truncate peer IDs, omit IPs",
            "  -h, --help       Print help",
        ],
        Some("ping") => vec![
            "Measure real end-to-end RTT to a peer over the live QUIC mesh",
            "",
            "Usage: ara-client ping <PEER_ID_OR_VIP> [OPTIONS]",
            "",
            "Options:",
            "  -c, --count <N>  Number of probes (1..10, default 4)",
            "  -h, --help       Print help",
        ],
        Some("netcheck") => vec![
            "Check control HTTPS, observed IP, reflexive UDP endpoint, and local LAN IPs",
            "",
            "Usage: ara-client netcheck [OPTIONS]",
            "",
            "Options:",
            "      --control-url <URL>       Control plane HTTPS endpoint",
            "      --relay-addr <IP:PORT>    Relay UDP endpoint",
            "  -h, --help                    Print help",
        ],
        Some("send") => vec![
            "Send a file to a peer through the running local daemon",
            "",
            "Usage: ara-client send <PEER_ID_OR_VIP> <FILE> [OPTIONS]",
            "",
            "Options:",
            "      --wait                Wait for completion and check exit code",
            "      --timeout-secs <N>    Transfer timeout in seconds",
            "  -h, --help                Print help",
        ],
        Some("up") => vec![
            "Tailscale-style one-step connect: redeem passkey or join/create room",
            "",
            "Usage: ara-client up [OPTIONS]",
            "",
            "Options:",
            "      --auth-key <TOKEN>    Single-line arakey1_... passkey",
            "      --auth-key-stdin      Read single-line arakey1_... from stdin",
            "      --room-code <CODE>    6-digit room code",
            "  -h, --help                Print help",
        ],
        _ => vec![
            "Ara client tools",
            "",
            "Usage: ara-client <COMMAND>",
            "",
            "Commands:",
            "  daemon     Run the per-user production C7 daemon",
            "  up         One-step connect: redeem passkey or join/create room",
            "  status     Show live daemon status, room, virtual IPs, and peers",
            "  transfers  List queued, active, and completed file transfers",
            "  ping       Measure end-to-end RTT to a peer over QUIC mesh",
            "  netcheck   Check control HTTPS, NAT mapping, and relay endpoint",
            "  send       Send a file to a peer through the local daemon",
            "  file       Headless C6 v2 multi-stream file transfer",
            "  help       Print this message or the help of a subcommand",
            "",
            "Options:",
            "  -h, --help     Print help",
            "  -V, --version  Print version",
        ],
    };
    CmdResult::ok(
        lines
            .into_iter()
            .map(|l| ShellLine::plain(LineTone::Normal, l))
            .collect(),
    )
}

fn cmd_ara_relayd(args: &[&str]) -> CmdResult {
    if args.is_empty() || is_help_flag(args[0]) {
        return CmdResult::ok(
            [
                "Ara UDP relay daemon (static loopback stdin mode or --dynamic mode)",
                "",
                "Usage: ara-relayd [OPTIONS]",
                "",
                "Options:",
                "      --bind <BIND>                  UDP listen address [default: 127.0.0.1:0]",
                "      --dynamic                      Enable dynamic allocation mode",
                "      --control-bind <ADDR>          Admin control TCP bind (loopback recommended)",
                "      --admin-key-file <PATH>        Path to 32-byte admin key file",
                "      --region <NAME>                Local relay region name (e.g. r1)",
                "      --peer-region <NAME=IP:PORT>   Approved peer region for dual-hop",
                "      --metrics-bind <ADDR>          Optional Prometheus metrics HTTP listener",
                "  -h, --help                         Print help",
                "  -V, --version                      Print version",
            ]
            .into_iter()
            .map(|l| ShellLine::plain(LineTone::Normal, l))
            .collect(),
        );
    }
    if args[0] == "--version" || args[0] == "-V" {
        return CmdResult::ok(vec![ShellLine::plain(
            LineTone::Normal,
            format!("ara-relayd {VERSION}"),
        )]);
    }
    CmdResult::err(1, "ara-relayd: try 'ara-relayd --help' for usage")
}

fn cmd_ara_tcp_bridge(args: &[&str]) -> CmdResult {
    if args.is_empty() || is_help_flag(args[0]) {
        return CmdResult::ok(
            [
                "Transparent TCP 443 byte bridge without TLS termination",
                "",
                "Usage: ara-tcp-bridge [OPTIONS]",
                "",
                "Options:",
                "      --bind <BIND>                Listen address [default: 127.0.0.1:443]",
                "      --paired                     Require one-time paired tickets",
                "      --ticket-key-file <PATH>     Path to 32-byte ticket key file",
                "      --write-timeout-secs <N>     Per-write timeout [default: 3]",
                "      --metrics-bind <ADDR>        Optional Prometheus metrics HTTP listener",
                "  -h, --help                       Print help",
                "  -V, --version                    Print version",
            ]
            .into_iter()
            .map(|l| ShellLine::plain(LineTone::Normal, l))
            .collect(),
        );
    }
    if args[0] == "--version" || args[0] == "-V" {
        return CmdResult::ok(vec![ShellLine::plain(
            LineTone::Normal,
            format!("ara-tcp-bridge {VERSION}"),
        )]);
    }
    CmdResult::err(1, "ara-tcp-bridge: try 'ara-tcp-bridge --help' for usage")
}

fn cmd_ara_desktop(args: &[&str]) -> CmdResult {
    if args.is_empty() || is_help_flag(args[0]) {
        return CmdResult::ok(
            [
                "Ara native eframe + egui desktop client",
                "",
                "Usage: ara-desktop [OPTIONS]",
                "",
                "Options:",
                "      --daemon-pid <PID>       Attach to an explicit ara-client daemon PID",
                "      --socket-path <PATH>     Override Linux IPC Unix socket path",
                "      --pipe-name <NAME>       Override Windows named pipe path",
                "      --offscreen-smoke        Run offscreen rendering smoke check",
                "  -h, --help                   Print help",
                "  -V, --version                Print version",
            ]
            .into_iter()
            .map(|l| ShellLine::plain(LineTone::Normal, l))
            .collect(),
        );
    }
    if args[0] == "--version" || args[0] == "-V" {
        return CmdResult::ok(vec![ShellLine::plain(
            LineTone::Normal,
            format!("ara-desktop {VERSION}"),
        )]);
    }
    CmdResult::err(
        1,
        "ara-desktop: cannot open display (try 'ara-desktop --help')",
    )
}

fn cmd_which(args: &[&str]) -> CmdResult {
    let Some(t) = args.first().copied() else {
        return CmdResult::empty(1);
    };
    if t.starts_with("ara-") {
        CmdResult::ok(vec![ShellLine::plain(
            LineTone::Normal,
            format!("/usr/local/bin/{t}"),
        )])
    } else if matches!(
        t,
        "ls" | "cat"
            | "head"
            | "tail"
            | "grep"
            | "wc"
            | "sort"
            | "ps"
            | "ip"
            | "ss"
            | "ping"
            | "systemctl"
            | "journalctl"
            | "tree"
            | "uname"
            | "id"
            | "whoami"
            | "hostname"
            | "date"
            | "uptime"
            | "env"
    ) {
        CmdResult::ok(vec![ShellLine::plain(
            LineTone::Normal,
            format!("/usr/bin/{t}"),
        )])
    } else {
        CmdResult::empty(1)
    }
}

fn sim_summary_line(sim: &NetSim, lang: Lang) -> ShellLine {
    let path = sim.active_path();
    ShellLine::plain(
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
    )
}

fn cmd_status(
    sim: &NetSim,
    peers: &[PeerRow],
    preset: DataPreset,
    has_transfer: bool,
) -> CmdResult {
    let total = peers.len();
    let truncate = total > 8;
    let show = if truncate { 5 } else { total };
    let mut out = String::from("{\n");
    out.push_str("  \"local_peer_id\": \"0a1b2c3d4e5f0001\",\n");
    out.push_str("  \"local_virtual_ip\": \"10.100.0.1\",\n");
    out.push_str(&format!(
        "  \"room_name\": \"{}\",\n",
        match preset {
            DataPreset::Empty => "offline",
            DataPreset::WorstCase => "weak-net-prod",
            _ => "ara-mesh-room",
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
    out.push_str(&format!(
        "  \"transfers\": {},\n",
        usize::from(has_transfer)
    ));
    out.push_str("  \"net\": {\n");
    out.push_str("    \"tun_active\": true,\n");
    out.push_str("    \"tun_name\": \"ara0\",\n");
    out.push_str(&format!(
        "    \"relay_connected\": {},\n",
        !matches!(sim.active_path(), ActivePath::DirectQuic)
    ));
    out.push_str(&format!(
        "    \"relay_addr\": \"{}\",\n",
        if sim.block_udp {
            "tcp://bridge.example.com:443"
        } else {
            "udp://relay.example.com:51820"
        }
    ));
    out.push_str("    \"public_addr\": \"203.0.113.42:51820\",\n");
    out.push_str("    \"local_addrs\": [\"192.0.2.15:51820\"]\n");
    out.push_str("  }\n}");
    CmdResult::ok(
        out.lines()
            .map(|l| ShellLine::plain(LineTone::Normal, l))
            .collect(),
    )
}

fn cmd_netcheck(args: &[&str], sim: &NetSim) -> CmdResult {
    let control_url = flag_value(args, "--control-url").unwrap_or("https://ctrl.example.com:8443");
    let relay_addr = flag_value(args, "--relay-addr").unwrap_or("203.0.113.10:51820");
    let nat_mode = if sim.symmetric_nat {
        "symmetric"
    } else {
        "cone"
    };
    let out = format!(
        "{{\n  \"lan_ips\": [\"192.0.2.15\"],\n  \"nat_mapping\": \"{nat_mode}\",\n  \"udp_blocked\": {},\n  \"cross_region\": {},\n  \"recommended_path\": \"{:?}\",\n  \"control\": {{\n    \"url\": \"{}\",\n    \"region\": \"r1\",\n    \"observed_ip\": \"203.0.113.42\",\n    \"public_https\": true,\n    \"relay_udp_endpoint\": \"{}\"\n  }}\n}}",
        sim.block_udp,
        sim.cross_region,
        sim.active_path(),
        json_escape(control_url),
        json_escape(relay_addr)
    );
    CmdResult::ok(
        out.lines()
            .map(|l| ShellLine::plain(LineTone::Normal, l))
            .collect(),
    )
}

fn client_log_text(sim: &NetSim) -> String {
    format!(
        "Dec 26 17:10:02 ubuntu ara-client[1428]: daemon ready ipc=/run/ara/1000/control.sock version={VERSION}\n\
Dec 26 17:10:04 ubuntu ara-client[1428]: tun device ara0 up addr=10.100.0.1/16 mtu=1380\n\
Dec 26 17:12:19 ubuntu ara-client[1428]: control snapshot verified seq=4821 sig=ed25519:ok peers=4\n\
Dec 26 17:20:41 ubuntu ara-client[1428]: path_probe nat={} cross_region={} udp_blocked={}\n\
Dec 26 17:25:03 ubuntu ara-client[1428]: active_path={} rtt_p99={:.0}ms loss={:.1}% redundancy={}\n\
Dec 26 17:28:11 ubuntu ara-client[1428]: c6v2 engine lanes={} est_throughput={:.1}MiB/s",
        if sim.symmetric_nat {
            "symmetric"
        } else {
            "cone"
        },
        sim.cross_region,
        sim.block_udp,
        path_short(sim.active_path()),
        sim.effective_rtt_ms(),
        sim.packet_loss_pct,
        sim.redundancy,
        sim.file_lanes,
        sim.effective_throughput_mibs()
    )
}

fn build_vfs(sim: &NetSim) -> BTreeMap<String, VfsEntry> {
    let mut m = BTreeMap::new();
    let dir = |mode, owner, group, mtime| VfsEntry::Dir {
        mode,
        owner,
        group,
        mtime,
    };
    let file = |mode, owner, group, mtime, exec, content: String| VfsEntry::File {
        mode,
        owner,
        group,
        size: content.len() as u64,
        mtime,
        exec,
        content,
    };

    m.insert(
        "/".to_owned(),
        dir("drwxr-xr-x", "root", "root", "Dec 26 14:00"),
    );
    m.insert(
        "/home".to_owned(),
        dir("drwxr-xr-x", "root", "root", "Dec 26 14:00"),
    );
    m.insert(
        "/home/ara".to_owned(),
        dir("drwxr-xr-x", "ara", "ara", "Dec 26 17:15"),
    );
    m.insert(
        "/home/ara/README.txt".to_owned(),
        file(
            "-rw-r--r--",
            "ara",
            "ara",
            "Dec 26 14:00",
            false,
            "Ara node workspace (Ubuntu 24.04.1 LTS)\n\
Check status:   ara-client status\n\
Network check:  ara-client netcheck\n\
Daemon logs:    journalctl -u ara-client\n\
CLI reference:  ara-client --help | ara-control --help"
                .to_owned(),
        ),
    );
    m.insert(
        "/home/ara/bootstrap.key".to_owned(),
        file(
            "-rw-------",
            "ara",
            "ara",
            "Dec 26 14:02",
            false,
            "arakey1_BOOTSTRAP_EXAMPLE_TOKEN".to_owned(),
        ),
    );
    m.insert(
        "/home/ara/demo-bundle.tar.zst".to_owned(),
        VfsEntry::Bin {
            mode: "-rw-r--r--",
            owner: "ara",
            group: "ara",
            size: 52_428_800,
            mtime: "Dec 26 14:05",
            exec: false,
        },
    );
    m.insert(
        "/home/ara/scripts".to_owned(),
        dir("drwxr-xr-x", "ara", "ara", "Dec 26 15:20"),
    );
    m.insert(
        "/home/ara/scripts/check-net.sh".to_owned(),
        file(
            "-rwxr-xr-x",
            "ara",
            "ara",
            "Dec 26 15:20",
            true,
            "#!/usr/bin/env bash\nset -euo pipefail\nip -brief addr show ara0\nara-client netcheck\nara-client ping 10.100.0.2 --count 4".to_owned(),
        ),
    );
    m.insert(
        "/etc".to_owned(),
        dir("drwxr-xr-x", "root", "root", "Dec 26 14:00"),
    );
    m.insert(
        "/etc/os-release".to_owned(),
        file(
            "-rw-r--r--",
            "root",
            "root",
            "Aug 27 2024",
            false,
            "PRETTY_NAME=\"Ubuntu 24.04.1 LTS\"\nNAME=\"Ubuntu\"\nVERSION_ID=\"24.04\"\nVERSION=\"24.04.1 LTS (Noble Numbat)\"\nID=ubuntu\nID_LIKE=debian\nHOME_URL=\"https://www.ubuntu.com/\"".to_owned(),
        ),
    );
    m.insert(
        "/etc/ara".to_owned(),
        dir("drwxr-xr-x", "root", "ara", "Dec 26 16:40"),
    );
    m.insert(
        "/etc/ara/client.toml".to_owned(),
        file(
            "-rw-r--r--",
            "root",
            "ara",
            "Dec 26 16:40",
            false,
            format!(
                "[daemon]\nipc_socket = \"/run/ara/1000/control.sock\"\ntun_name = \"ara0\"\nvirtual_ip = \"10.100.0.1/16\"\n\n[transport]\nredundancy = {}\nfile_lanes = {}\ntcp_bridge_fallback = \"auto\"",
                sim.redundancy, sim.file_lanes
            ),
        ),
    );
    m.insert(
        "/etc/ara/control.toml".to_owned(),
        file(
            "-rw-r-----",
            "root",
            "ara",
            "Dec 26 16:40",
            false,
            "[server]\nbind = \"0.0.0.0:8443\"\ntls_self_signed = true\n\n[passkeys]\ndefault_ttl_secs = 86400".to_owned(),
        ),
    );
    m.insert(
        "/etc/ara/relayd.toml".to_owned(),
        file(
            "-rw-r--r--",
            "root",
            "ara",
            "Dec 26 16:40",
            false,
            "[relay]\nlisten_udp = \"0.0.0.0:51820\"\nregion = \"r1\"\npeer_relays = [\"r2.example.com:51820\"]\ndual_hop_static_approval = true".to_owned(),
        ),
    );
    m.insert(
        "/var".to_owned(),
        dir("drwxr-xr-x", "root", "root", "Dec 26 14:00"),
    );
    m.insert(
        "/var/log".to_owned(),
        dir("drwxr-xr-x", "root", "root", "Dec 26 14:00"),
    );
    m.insert(
        "/var/log/ara".to_owned(),
        dir("drwxr-xr-x", "ara", "ara", "Dec 26 17:28"),
    );
    m.insert(
        "/var/log/ara/client.log".to_owned(),
        file(
            "-rw-r--r--",
            "ara",
            "ara",
            "Dec 26 17:28",
            false,
            client_log_text(sim),
        ),
    );
    m.insert(
        "/var/log/ara/relay.log".to_owned(),
        file(
            "-rw-r--r--",
            "ara",
            "ara",
            "Dec 26 17:28",
            false,
            if sim.block_udp {
                "Dec 26 17:24:50 ubuntu ara-tcp-bridge[1602]: udp probe timed out on 51820, switching to tcp/443\nDec 26 17:24:51 ubuntu ara-tcp-bridge[1602]: tunnel established remote=bridge.example.com:443 tls_passthrough=true".to_owned()
            } else {
                format!(
                    "Dec 26 17:15:10 ubuntu ara-relayd[1510]: mode={} relay_udp=203.0.113.10:51820\nDec 26 17:18:44 ubuntu ara-relayd[1510]: keepalive ok r1->r2 static_route=approved",
                    path_short(sim.active_path())
                )
            },
        ),
    );
    m.insert(
        "/usr".to_owned(),
        dir("drwxr-xr-x", "root", "root", "Dec 26 14:00"),
    );
    m.insert(
        "/usr/local".to_owned(),
        dir("drwxr-xr-x", "root", "root", "Dec 26 14:00"),
    );
    m.insert(
        "/usr/local/bin".to_owned(),
        dir("drwxr-xr-x", "root", "root", "Dec 26 14:00"),
    );
    for (bin, size) in [
        ("ara-client", 6_812_400),
        ("ara-control", 8_421_000),
        ("ara-relayd", 4_290_000),
        ("ara-tcp-bridge", 2_150_400),
        ("ara-desktop", 11_420_000),
    ] {
        m.insert(
            format!("/usr/local/bin/{bin}"),
            VfsEntry::Bin {
                mode: "-rwxr-xr-x",
                owner: "root",
                group: "root",
                size,
                mtime: "Dec 26 14:00",
                exec: true,
            },
        );
    }
    m.insert(
        "/proc".to_owned(),
        dir("dr-xr-xr-x", "root", "root", "Dec 26 14:00"),
    );
    m.insert(
        "/proc/version".to_owned(),
        file(
            "-r--r--r--",
            "root",
            "root",
            "Dec 26 14:00",
            false,
            "Linux version 6.8.0-49-generic (buildd@lcy02-amd64-080) (x86_64-linux-gnu-gcc-13) #49-Ubuntu SMP PREEMPT_DYNAMIC".to_owned(),
        ),
    );
    m
}

fn resolve_path(raw: &str, cwd: &str) -> String {
    let joined = if raw.is_empty() || raw == "~" {
        HOME.to_owned()
    } else if let Some(rest) = raw.strip_prefix("~/") {
        format!("{HOME}/{rest}")
    } else if raw.starts_with('/') {
        raw.to_owned()
    } else {
        format!("{cwd}/{raw}")
    };
    let mut parts: Vec<&str> = Vec::new();
    for seg in joined.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            parts.pop();
        } else {
            parts.push(seg);
        }
    }
    format!("/{}", parts.join("/"))
}

fn display_cwd(cwd: &str) -> String {
    if cwd == HOME {
        "~".to_owned()
    } else if let Some(rest) = cwd.strip_prefix("/home/ara/") {
        format!("~/{rest}")
    } else {
        cwd.to_owned()
    }
}

fn list_dir_children<'a>(
    vfs: &'a BTreeMap<String, VfsEntry>,
    dir_path: &str,
) -> Vec<(String, &'a VfsEntry)> {
    let prefix = if dir_path == "/" {
        "/".to_owned()
    } else {
        format!("{dir_path}/")
    };
    let mut out = Vec::new();
    for (k, v) in vfs {
        if k != dir_path
            && let Some(rest) = k.strip_prefix(&prefix)
            && !rest.contains('/')
        {
            out.push((rest.to_owned(), v));
        }
    }
    out
}

fn entry_span(name: &str, entry: &VfsEntry) -> Span {
    let (_, _, _, _, _, exec) = entry.meta();
    if entry.is_dir() {
        Span {
            tone: LineTone::Dir,
            text: format!("{name}/"),
        }
    } else if exec {
        Span {
            tone: LineTone::Exec,
            text: name.to_owned(),
        }
    } else if name.ends_with(".key") {
        Span {
            tone: LineTone::Key,
            text: name.to_owned(),
        }
    } else {
        Span {
            tone: LineTone::Normal,
            text: name.to_owned(),
        }
    }
}

fn cmd_ls(args: &[&str], cwd: &str, sim: &NetSim) -> CmdResult {
    let vfs = build_vfs(sim);
    let mut long_fmt = false;
    let mut show_all = false;
    let mut human = false;
    let mut path_arg: Option<&str> = None;
    for a in args {
        if a.starts_with('-') && a.len() > 1 {
            if a.contains('l') {
                long_fmt = true;
            }
            if a.contains('a') {
                show_all = true;
            }
            if a.contains('h') {
                human = true;
            }
        } else {
            path_arg = Some(*a);
        }
    }
    let abs = path_arg
        .map(|p| resolve_path(p, cwd))
        .unwrap_or_else(|| cwd.to_owned());
    let Some(node) = vfs.get(&abs) else {
        return CmdResult::err(
            2,
            format!(
                "ls: cannot access '{}': No such file or directory",
                path_arg.unwrap_or(".")
            ),
        );
    };
    if !node.is_dir() {
        let name = abs.rsplit('/').next().unwrap_or(&abs);
        if long_fmt {
            let (mode, owner, group, size, mtime, _) = node.meta();
            let sz = if human {
                format!("{:>5}", human_size(size))
            } else {
                format!("{size:>9}")
            };
            return CmdResult::ok(vec![ShellLine {
                spans: vec![
                    Span {
                        tone: LineTone::Muted,
                        text: format!("{mode} 1 {owner:<4} {group:<4} {sz} {mtime} "),
                    },
                    entry_span(name, node),
                ],
            }]);
        }
        return CmdResult::ok(vec![ShellLine {
            spans: vec![entry_span(name, node)],
        }]);
    }

    let (dot_mode, dot_owner, dot_group, _, dot_mtime, _) = node.meta();
    let dot_entry = VfsEntry::Dir {
        mode: dot_mode,
        owner: dot_owner,
        group: dot_group,
        mtime: dot_mtime,
    };
    let dotdot_entry = VfsEntry::Dir {
        mode: "drwxr-xr-x",
        owner: "root",
        group: "root",
        mtime: "Dec 26 14:00",
    };
    let mut entries = list_dir_children(&vfs, &abs);
    if show_all {
        entries.insert(0, ("..".to_owned(), &dotdot_entry));
        entries.insert(0, (".".to_owned(), &dot_entry));
    }
    if long_fmt {
        let mut out = vec![ShellLine::plain(
            LineTone::Muted,
            format!("total {}", (entries.len() * 4).max(4)),
        )];
        for (name, meta) in entries {
            let (mode, owner, group, size, mtime, _) = meta.meta();
            let sz = if human {
                format!("{:>5}", human_size(size))
            } else {
                format!("{size:>9}")
            };
            out.push(ShellLine {
                spans: vec![
                    Span {
                        tone: LineTone::Muted,
                        text: format!("{mode} 1 {owner:<4} {group:<4} {sz} {mtime} "),
                    },
                    entry_span(&name, meta),
                ],
            });
        }
        return CmdResult::ok(out);
    }
    let mut spans = Vec::new();
    for (idx, (name, meta)) in entries.into_iter().enumerate() {
        if idx > 0 {
            spans.push(Span {
                tone: LineTone::Normal,
                text: "  ".to_owned(),
            });
        }
        spans.push(entry_span(&name, meta));
    }
    CmdResult::ok(if spans.is_empty() {
        Vec::new()
    } else {
        vec![ShellLine { spans }]
    })
}

fn cmd_tree(args: &[&str], cwd: &str, sim: &NetSim) -> CmdResult {
    let vfs = build_vfs(sim);
    let abs = args
        .first()
        .map(|p| resolve_path(p, cwd))
        .unwrap_or_else(|| cwd.to_owned());
    if !vfs.get(&abs).is_some_and(VfsEntry::is_dir) {
        return CmdResult::err(
            1,
            format!(
                "tree: {}: Not a directory",
                args.first().copied().unwrap_or(".")
            ),
        );
    }
    let mut out = vec![ShellLine::plain(LineTone::Dir, display_cwd(&abs))];
    fn walk(vfs: &BTreeMap<String, VfsEntry>, root: &str, prefix: &str, out: &mut Vec<ShellLine>) {
        let children = list_dir_children(vfs, root);
        let len = children.len();
        for (idx, (name, entry)) in children.into_iter().enumerate() {
            let last = idx + 1 == len;
            let branch = if last { "└── " } else { "├── " };
            out.push(ShellLine {
                spans: vec![
                    Span {
                        tone: LineTone::Muted,
                        text: format!("{prefix}{branch}"),
                    },
                    entry_span(&name, entry),
                ],
            });
            if entry.is_dir() {
                let child = if root == "/" {
                    format!("/{name}")
                } else {
                    format!("{root}/{name}")
                };
                let next_prefix = format!("{prefix}{}", if last { "    " } else { "│   " });
                walk(vfs, &child, &next_prefix, out);
            }
        }
    }
    walk(&vfs, &abs, "", &mut out);
    CmdResult::ok(out)
}

fn read_vfs_lines(
    vfs: &BTreeMap<String, VfsEntry>,
    cwd: &str,
    arg_path: &str,
) -> Result<Vec<String>, String> {
    let abs = resolve_path(arg_path, cwd);
    let Some(node) = vfs.get(&abs) else {
        return Err(format!("{arg_path}: No such file or directory"));
    };
    match node {
        VfsEntry::Dir { .. } => Err(format!("{arg_path}: Is a directory")),
        VfsEntry::Bin { .. } => Err(format!("{arg_path}: binary file")),
        VfsEntry::File { content, .. } => Ok(content.lines().map(str::to_owned).collect()),
    }
}

fn cmd_cat(args: &[&str], cwd: &str, sim: &NetSim, stdin: Option<&[String]>) -> CmdResult {
    if args.is_empty() {
        return match stdin {
            Some(lines) => CmdResult::ok(
                lines
                    .iter()
                    .map(|l| ShellLine::plain(LineTone::Normal, l))
                    .collect(),
            ),
            None => CmdResult::err(1, "cat: missing file operand"),
        };
    }
    let vfs = build_vfs(sim);
    let mut out = Vec::new();
    for f in args {
        match read_vfs_lines(&vfs, cwd, f) {
            Ok(lines) => out.extend(
                lines
                    .into_iter()
                    .map(|l| ShellLine::plain(LineTone::Normal, l)),
            ),
            Err(e) => return CmdResult::err(1, format!("cat: {e}")),
        }
    }
    CmdResult::ok(out)
}

fn cmd_head_tail(
    args: &[&str],
    cwd: &str,
    sim: &NetSim,
    stdin: Option<&[String]>,
    is_head: bool,
) -> CmdResult {
    let name = if is_head { "head" } else { "tail" };
    let mut n = 10usize;
    let mut file_arg: Option<&str> = None;
    let mut i = 0;
    while i < args.len() {
        if args[i] == "-n" && i + 1 < args.len() {
            n = args[i + 1].parse::<usize>().unwrap_or(10);
            i += 2;
        } else if let Some(rest) = args[i].strip_prefix('-')
            && let Ok(parsed) = rest.parse::<usize>()
        {
            n = parsed;
            i += 1;
        } else {
            file_arg = Some(args[i]);
            i += 1;
        }
    }
    let vfs = build_vfs(sim);
    let owned: Vec<String>;
    let src: &[String] = if let Some(f) = file_arg {
        match read_vfs_lines(&vfs, cwd, f) {
            Ok(v) => {
                owned = v;
                &owned
            }
            Err(e) => return CmdResult::err(1, format!("{name}: {e}")),
        }
    } else if let Some(s) = stdin {
        s
    } else {
        return CmdResult::err(1, format!("{name}: missing input"));
    };
    let slice = if is_head {
        &src[..n.min(src.len())]
    } else {
        let start = src.len().saturating_sub(n);
        &src[start..]
    };
    CmdResult::ok(
        slice
            .iter()
            .map(|l| ShellLine::plain(LineTone::Normal, l))
            .collect(),
    )
}

fn cmd_grep(args: &[&str], cwd: &str, sim: &NetSim, stdin: Option<&[String]>) -> CmdResult {
    let mut icase = false;
    let mut invert = false;
    let mut show_num = false;
    let mut pos: Vec<&str> = Vec::new();
    for a in args {
        if a.starts_with('-') && a.len() > 1 {
            if a.contains('i') {
                icase = true;
            }
            if a.contains('v') {
                invert = true;
            }
            if a.contains('n') {
                show_num = true;
            }
        } else {
            pos.push(*a);
        }
    }
    let Some(pat) = pos.first().copied() else {
        return CmdResult::err(2, "usage: grep [-i|-v|-n] <pattern> [file]");
    };
    let vfs = build_vfs(sim);
    let owned: Vec<String>;
    let src: &[String] = if let Some(f) = pos.get(1).copied() {
        match read_vfs_lines(&vfs, cwd, f) {
            Ok(v) => {
                owned = v;
                &owned
            }
            Err(e) => return CmdResult::err(2, format!("grep: {e}")),
        }
    } else if let Some(s) = stdin {
        s
    } else {
        return CmdResult::err(2, "grep: missing input");
    };
    let needle = if icase {
        pat.to_lowercase()
    } else {
        pat.to_owned()
    };
    let mut out = Vec::new();
    for (idx, line) in src.iter().enumerate() {
        let hay = if icase {
            line.to_lowercase()
        } else {
            line.clone()
        };
        let found = hay.contains(&needle);
        if found == invert {
            continue;
        }
        let mut spans = Vec::new();
        if show_num {
            spans.push(Span {
                tone: LineTone::Success,
                text: format!("{}:", idx + 1),
            });
        }
        if !invert
            && !needle.is_empty()
            && let Some(byte_pos) = hay.find(&needle)
            && byte_pos + needle.len() <= line.len()
        {
            let before = &line[..byte_pos];
            let mid = &line[byte_pos..byte_pos + needle.len()];
            let after = &line[byte_pos + needle.len()..];
            if !before.is_empty() {
                spans.push(Span {
                    tone: LineTone::Normal,
                    text: before.to_owned(),
                });
            }
            spans.push(Span {
                tone: LineTone::Error,
                text: mid.to_owned(),
            });
            if !after.is_empty() {
                spans.push(Span {
                    tone: LineTone::Normal,
                    text: after.to_owned(),
                });
            }
        } else {
            spans.push(Span {
                tone: LineTone::Normal,
                text: line.clone(),
            });
        }
        out.push(ShellLine { spans });
    }
    let code = if out.is_empty() { 1 } else { 0 };
    CmdResult {
        lines: out,
        code,
        stream: None,
    }
}

fn cmd_wc(args: &[&str], cwd: &str, sim: &NetSim, stdin: Option<&[String]>) -> CmdResult {
    let flags: String = args
        .iter()
        .filter(|a| a.starts_with('-'))
        .copied()
        .collect();
    let file_arg = args.iter().find(|a| !a.starts_with('-')).copied();
    let vfs = build_vfs(sim);
    let owned: Vec<String>;
    let src: &[String] = if let Some(f) = file_arg {
        match read_vfs_lines(&vfs, cwd, f) {
            Ok(v) => {
                owned = v;
                &owned
            }
            Err(e) => return CmdResult::err(1, format!("wc: {e}")),
        }
    } else if let Some(s) = stdin {
        s
    } else {
        return CmdResult::err(1, "wc: missing input");
    };
    let line_cnt = src.len();
    let joined = src.join("\n");
    let word_cnt = joined.split_whitespace().count();
    let byte_cnt = joined.len() + usize::from(line_cnt > 0);
    let text = if flags.contains('l') {
        line_cnt.to_string()
    } else if flags.contains('w') {
        word_cnt.to_string()
    } else if flags.contains('c') {
        byte_cnt.to_string()
    } else {
        format!(
            "{line_cnt:>4} {word_cnt:>4} {byte_cnt:>5}{}",
            file_arg.map(|f| format!(" {f}")).unwrap_or_default()
        )
    };
    CmdResult::ok(vec![ShellLine::plain(LineTone::Normal, text)])
}

fn cmd_sort(args: &[&str], cwd: &str, sim: &NetSim, stdin: Option<&[String]>) -> CmdResult {
    let vfs = build_vfs(sim);
    let mut owned: Vec<String> = if let Some(f) = args.first().copied() {
        match read_vfs_lines(&vfs, cwd, f) {
            Ok(v) => v,
            Err(e) => return CmdResult::err(1, format!("sort: {e}")),
        }
    } else if let Some(s) = stdin {
        s.to_vec()
    } else {
        return CmdResult::err(1, "sort: missing input");
    };
    owned.sort();
    CmdResult::ok(
        owned
            .into_iter()
            .map(|l| ShellLine::plain(LineTone::Normal, l))
            .collect(),
    )
}

fn cmd_ps(args: &[&str], sim: &NetSim) -> CmdResult {
    let mut out = vec![
        ShellLine::plain(
            LineTone::Muted,
            "USER       PID %CPU %MEM    VSZ   RSS TTY      STAT START   TIME COMMAND",
        ),
        ShellLine::plain(
            LineTone::Normal,
            "root         1  0.0  0.1  21420  6212 ?        Ss   14:00   0:03 /sbin/init",
        ),
        ShellLine::plain(
            LineTone::Normal,
            "ara       1428  0.8  0.6 312440 24580 ?        Ssl  17:10   0:08 /usr/local/bin/ara-client daemon --config /etc/ara/client.toml",
        ),
        ShellLine::plain(
            LineTone::Normal,
            "ara       1510  0.3  0.3 184220 12440 ?        Ssl  17:15   0:02 /usr/local/bin/ara-relayd --config /etc/ara/relayd.toml",
        ),
    ];
    if sim.block_udp {
        out.push(ShellLine::plain(
            LineTone::Normal,
            "ara       1602  0.2  0.2 142100  8120 ?        Ssl  17:24   0:01 /usr/local/bin/ara-tcp-bridge --bind 443",
        ));
    }
    out.push(ShellLine::plain(
        LineTone::Normal,
        "ara       1744  0.1  0.1  14210  5120 pts/0    Ss   17:28   0:00 -bash",
    ));
    out.push(ShellLine::plain(
        LineTone::Normal,
        format!(
            "ara       1819  0.0  0.0  11380  3440 pts/0    R+   18:00   0:00 ps {}",
            args.join(" ")
        ),
    ));
    CmdResult::ok(out)
}

fn cmd_ip(args: &[&str], sim: &NetSim) -> CmdResult {
    let sub = args.first().copied().unwrap_or("addr");
    if sub == "r" || sub == "route" {
        return CmdResult::ok(vec![
            ShellLine::plain(
                LineTone::Normal,
                "default via 192.0.2.1 dev eth0 proto dhcp metric 100",
            ),
            ShellLine::plain(
                LineTone::Normal,
                "10.100.0.0/16 dev ara0 proto kernel scope link src 10.100.0.1",
            ),
            ShellLine::plain(
                LineTone::Normal,
                "192.0.2.0/24 dev eth0 proto kernel scope link src 192.0.2.15",
            ),
        ]);
    }
    if args.contains(&"-brief") {
        return CmdResult::ok(vec![
            ShellLine::plain(
                LineTone::Normal,
                "lo               UNKNOWN        127.0.0.1/8 ::1/128",
            ),
            ShellLine::plain(
                LineTone::Normal,
                "eth0             UP             192.0.2.15/24",
            ),
            ShellLine {
                spans: vec![
                    Span {
                        tone: LineTone::Success,
                        text: "ara0             UP             ".to_owned(),
                    },
                    Span {
                        tone: LineTone::Info,
                        text: "10.100.0.1/16".to_owned(),
                    },
                ],
            },
        ]);
    }
    let ps = path_short(sim.active_path());
    CmdResult::ok(vec![
        ShellLine::plain(
            LineTone::Normal,
            "1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 state UNKNOWN",
        ),
        ShellLine::plain(LineTone::Normal, "    inet 127.0.0.1/8 scope host lo"),
        ShellLine::plain(
            LineTone::Normal,
            "2: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 state UP",
        ),
        ShellLine::plain(
            LineTone::Normal,
            "    inet 192.0.2.15/24 brd 192.0.2.255 scope global eth0",
        ),
        ShellLine {
            spans: vec![
                Span {
                    tone: LineTone::Success,
                    text: "3: ara0:".to_owned(),
                },
                Span {
                    tone: LineTone::Normal,
                    text: " <POINTOPOINT,NOARP,UP,LOWER_UP> mtu 1380 state ".to_owned(),
                },
                Span {
                    tone: LineTone::Success,
                    text: "UP".to_owned(),
                },
                Span {
                    tone: LineTone::Info,
                    text: format!(" [{ps}]"),
                },
            ],
        },
        ShellLine {
            spans: vec![
                Span {
                    tone: LineTone::Normal,
                    text: "    inet ".to_owned(),
                },
                Span {
                    tone: LineTone::Info,
                    text: "10.100.0.1/16".to_owned(),
                },
                Span {
                    tone: LineTone::Normal,
                    text: " scope global ara0".to_owned(),
                },
            ],
        },
    ])
}

fn cmd_ss(sim: &NetSim) -> CmdResult {
    let active_line = if sim.block_udp {
        "tcp   ESTAB  0  0  192.0.2.15:49218    203.0.113.10:443    users:((\"ara-tcp-bridge\",pid=1602,fd=7))"
    } else {
        "udp   ESTAB  0  0  192.0.2.15:51820    203.0.113.10:51820  users:((\"ara-client\",pid=1428,fd=9))"
    };
    CmdResult::ok(vec![
        ShellLine::plain(
            LineTone::Muted,
            "Netid State  Recv-Q Send-Q Local Address:Port   Peer Address:Port   Process",
        ),
        ShellLine::plain(
            LineTone::Normal,
            "tcp   LISTEN 0  128  127.0.0.1:8443       0.0.0.0:*           users:((\"ara-control\",pid=1390,fd=6))",
        ),
        ShellLine::plain(
            if sim.block_udp {
                LineTone::Warn
            } else {
                LineTone::Success
            },
            active_line,
        ),
        ShellLine::plain(
            LineTone::Normal,
            "udp   UNCONN 0  0    0.0.0.0:51820        0.0.0.0:*           users:((\"ara-relayd\",pid=1510,fd=5))",
        ),
    ])
}

fn cmd_systemctl(args: &[&str], sim: &NetSim) -> CmdResult {
    if args.first() == Some(&"status") {
        let unit = args.get(1).copied().unwrap_or("ara-client");
        return CmdResult::ok(vec![
            ShellLine {
                spans: vec![
                    Span {
                        tone: LineTone::Success,
                        text: "● ".to_owned(),
                    },
                    Span {
                        tone: LineTone::Normal,
                        text: format!("{unit}.service - Ara Shared Overlay Kernel Daemon"),
                    },
                ],
            },
            ShellLine::plain(
                LineTone::Normal,
                format!("     Loaded: loaded (/etc/systemd/system/{unit}.service; enabled)"),
            ),
            ShellLine {
                spans: vec![
                    Span {
                        tone: LineTone::Normal,
                        text: "     Active: ".to_owned(),
                    },
                    Span {
                        tone: LineTone::Success,
                        text: "active (running)".to_owned(),
                    },
                    Span {
                        tone: LineTone::Normal,
                        text: " since Sat 2026-12-26 17:10:02 CST; 50min ago".to_owned(),
                    },
                ],
            },
            ShellLine::plain(LineTone::Normal, "   Main PID: 1428 (ara-client)"),
            ShellLine::plain(
                LineTone::Info,
                format!(
                    "     Status: path={} p99={:.0}ms c6v2≈{:.1}MiB/s",
                    path_short(sim.active_path()),
                    sim.effective_rtt_ms(),
                    sim.effective_throughput_mibs()
                ),
            ),
            ShellLine::plain(
                LineTone::Muted,
                "Dec 26 17:25:03 ubuntu ara-client[1428]: snapshot verified seq=4821 peers=4",
            ),
        ]);
    }
    CmdResult::err(1, "Failed to connect to bus: Permission denied")
}

fn cmd_journalctl(sim: &NetSim) -> CmdResult {
    CmdResult::ok(
        client_log_text(sim)
            .lines()
            .map(|l| ShellLine::plain(LineTone::Muted, l))
            .collect(),
    )
}

fn human_size(bytes: u64) -> String {
    if bytes >= 1024 * 1024 {
        format!("{:.1}M", bytes as f64 / (1024.0 * 1024.0))
    } else if bytes >= 1024 {
        format!("{:.1}K", bytes as f64 / 1024.0)
    } else {
        bytes.to_string()
    }
}

fn split_top_level<'a>(
    input: &'a str,
    seps: &[&'static str],
) -> Vec<(&'a str, Option<&'static str>)> {
    let mut parts = Vec::new();
    let bytes = input.as_bytes();
    let mut start = 0usize;
    let mut i = 0usize;
    let mut quote: Option<u8> = None;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = quote {
            if b == q && (i == 0 || bytes[i - 1] != b'\\') {
                quote = None;
            }
            i += 1;
            continue;
        }
        if b == b'\'' || b == b'"' {
            quote = Some(b);
            i += 1;
            continue;
        }
        let mut matched: Option<&'static str> = None;
        for sep in seps {
            if input[i..].starts_with(sep) {
                matched = Some(*sep);
                break;
            }
        }
        if let Some(sep) = matched {
            parts.push((input[start..i].trim(), Some(sep)));
            i += sep.len();
            start = i;
        } else {
            i += 1;
        }
    }
    let tail = input[start..].trim();
    if !tail.is_empty() || !parts.is_empty() {
        parts.push((tail, None));
    }
    parts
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
            None if ch == '\\' => {
                if let Some(next) = chars.next() {
                    cur.push(next);
                }
            }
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
    peers.iter().enumerate().find(|(idx, p)| {
        let pid = format!("a{:07x}", idx + 2);
        p.ip == target || p.name == target || pid.eq_ignore_ascii_case(target)
    })
}

fn flag_value<'a>(args: &[&'a str], flag: &str) -> Option<&'a str> {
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

fn first_positional<'a>(args: &[&'a str], flags_with_values: &[&str]) -> Option<&'a str> {
    let mut i = 0;
    while i < args.len() {
        let arg = args[i];
        if flags_with_values.contains(&arg) {
            i += 2;
            continue;
        }
        if arg.starts_with('-') {
            i += 1;
            continue;
        }
        return Some(arg);
    }
    None
}

fn parse_bool(s: &str) -> Option<bool> {
    match s.to_ascii_lowercase().as_str() {
        "on" | "1" | "true" | "yes" => Some(true),
        "off" | "0" | "false" | "no" => Some(false),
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
    let mut h: u32 = 2_166_136_261;
    for b in file.bytes().chain(lanes.to_le_bytes()) {
        h ^= b as u32;
        h = h.wrapping_mul(16_777_619);
    }
    format!("{h:08x}")
}

fn longest_common_prefix(items: &[String]) -> String {
    let Some(first) = items.first() else {
        return String::new();
    };
    let mut prefix = first.clone();
    for item in &items[1..] {
        let mut len = 0;
        for (a, b) in prefix.chars().zip(item.chars()) {
            if a == b {
                len += a.len_utf8();
            } else {
                break;
            }
        }
        prefix.truncate(len);
        if prefix.is_empty() {
            break;
        }
    }
    prefix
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
            .map(ShellLine::text)
            .collect::<Vec<_>>()
            .join("\n")
    }

    #[test]
    fn motd_and_outputs_hide_simulation_labels() {
        let mut sh = MockShell::default();
        let mut sim = NetSim::default();
        let peers = demo_peers();
        sh.execute(
            "uname -a",
            0.0,
            &mut sim,
            &peers,
            DataPreset::Demo,
            Lang::En,
        );
        sh.execute(
            "ara-client status",
            0.0,
            &mut sim,
            &peers,
            DataPreset::Demo,
            Lang::En,
        );
        sh.execute(
            "ara-client netcheck",
            0.0,
            &mut sim,
            &peers,
            DataPreset::Demo,
            Lang::En,
        );
        sh.execute(
            "systemctl status ara-client",
            0.0,
            &mut sim,
            &peers,
            DataPreset::Demo,
            Lang::En,
        );
        let out = joined(&sh).to_lowercase();
        assert!(out.contains("ubuntu 24.04.1 lts"));
        assert!(!out.contains("simulated"));
        assert!(!out.contains("sandbox"));
        assert!(!out.contains("view-only"));
    }

    #[test]
    fn help_shows_only_linux_and_ara_help_shows_cli() {
        let mut sh = MockShell::default();
        let mut sim = NetSim::default();
        sh.execute("help", 0.0, &mut sim, &[], DataPreset::Demo, Lang::Zh);
        let bash_help = joined(&sh);
        assert!(bash_help.contains("GNU bash"));
        assert!(bash_help.contains("ip [addr|route]"));
        assert!(!bash_help.contains("ara-client"));
        assert!(!bash_help.contains("ara-control"));
        assert!(!bash_help.contains("sim "));

        sh.clear();
        sh.execute(
            "ara-client -help",
            0.0,
            &mut sim,
            &[],
            DataPreset::Demo,
            Lang::En,
        );
        assert!(joined(&sh).contains("Usage: ara-client <COMMAND>"));

        sh.clear();
        sh.execute(
            "ara-control -help",
            0.0,
            &mut sim,
            &[],
            DataPreset::Demo,
            Lang::En,
        );
        assert!(joined(&sh).contains("Usage: ara-control [OPTIONS] [COMMAND]"));

        sh.clear();
        sh.execute(
            "ara-relayd --help",
            0.0,
            &mut sim,
            &[],
            DataPreset::Demo,
            Lang::En,
        );
        assert!(joined(&sh).contains("Usage: ara-relayd [OPTIONS]"));

        sh.clear();
        sh.execute(
            "ara-tcp-bridge -help",
            0.0,
            &mut sim,
            &[],
            DataPreset::Demo,
            Lang::En,
        );
        assert!(joined(&sh).contains("Usage: ara-tcp-bridge [OPTIONS]"));

        sh.clear();
        sh.execute(
            "ara-desktop -help",
            0.0,
            &mut sim,
            &[],
            DataPreset::Demo,
            Lang::En,
        );
        assert!(joined(&sh).contains("Usage: ara-desktop [OPTIONS]"));

        sh.clear();
        sh.execute(
            "ara-control passkey create --once",
            0.0,
            &mut sim,
            &[],
            DataPreset::Demo,
            Lang::En,
        );
        let pk_out = joined(&sh);
        assert!(pk_out.contains("arakey1_"));
        assert!(!pk_out.contains("download_url"));
        assert!(!pk_out.contains(".arakey"));
    }

    #[test]
    fn vfs_cd_pipes_chaining_and_vars() {
        let mut sh = MockShell::default();
        let mut sim = NetSim::default();
        let peers = demo_peers();
        sh.execute(
            "cd /etc/ara && pwd && ls -la",
            0.0,
            &mut sim,
            &peers,
            DataPreset::Demo,
            Lang::En,
        );
        let out = joined(&sh);
        assert!(out.contains("/etc/ara"));
        assert!(out.contains("client.toml"));

        sh.clear();
        sh.execute(
            "ara-client status | grep 10.100",
            0.0,
            &mut sim,
            &peers,
            DataPreset::Demo,
            Lang::En,
        );
        assert!(joined(&sh).contains("10.100.0.2"));

        sh.clear();
        sh.execute(
            "sim block-udp on && ss -tunap",
            0.0,
            &mut sim,
            &peers,
            DataPreset::Demo,
            Lang::En,
        );
        assert!(sim.block_udp);
        assert!(joined(&sh).contains("ara-tcp-bridge"));

        sh.clear();
        sh.execute(
            "cat /etc/os-release | grep PRETTY",
            0.0,
            &mut sim,
            &peers,
            DataPreset::Demo,
            Lang::En,
        );
        assert!(joined(&sh).contains("Ubuntu 24.04.1 LTS"));

        sh.clear();
        sh.execute(
            "nonexistent",
            0.0,
            &mut sim,
            &peers,
            DataPreset::Demo,
            Lang::En,
        );
        sh.execute("echo $?", 0.0, &mut sim, &peers, DataPreset::Demo, Lang::En);
        assert!(joined(&sh).contains("127"));
    }

    #[test]
    fn streaming_ping_send_interrupt_and_history_cap() {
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
        assert!(joined(&sh).contains("3 packets transmitted, 3 received, 0% packet loss"));

        sh.execute(
            "ara-client send 10.100.0.2 custom.tar.zst",
            1.0,
            &mut sim,
            &peers,
            DataPreset::Demo,
            Lang::En,
        );
        assert_eq!(sh.active_transfer_file(), Some("custom.tar.zst"));
        for i in 0..5 {
            sh.tick(1.0 + i as f64 * 0.4, &mut sim, Lang::En);
        }
        assert!(!sh.is_streaming());
        assert!((sim.file_progress - 1.0).abs() < 0.001);

        sh.execute("pwd", 2.0, &mut sim, &peers, DataPreset::Demo, Lang::En);
        sh.input = "draft".to_owned();
        sh.history_prev();
        assert_eq!(sh.input, "pwd");
        sh.history_next();
        assert_eq!(sh.input, "draft");

        sh.input = "cat /etc/os-rel".to_owned();
        sh.complete(&sim, &peers);
        assert_eq!(sh.input, "cat /etc/os-release ");

        for i in 0..320 {
            sh.push_line(LineTone::Normal, format!("line {i}"));
        }
        assert_eq!(sh.lines.len(), MAX_OUTPUT_LINES);
    }
}

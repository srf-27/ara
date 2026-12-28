//! Neutral interactive POSIX & Ara terminal shell for `ara-web`.

use std::collections::{BTreeMap, VecDeque};

use egui::text::{LayoutJob, TextFormat};
use egui::{Color32, Ui};

use crate::app::{DataPreset, PeerRow};
use crate::i18n::Lang;
use crate::sim::{ActivePath, NetSim};

const MAX_OUTPUT_LINES: usize = 280;
const MAX_HISTORY: usize = 60;
const STREAM_INTERVAL_SECS: f64 = 0.34;
const VERSION: &str = env!("CARGO_PKG_VERSION");
const HOME: &str = "/home/ara";
const USER: &str = "ara";
const HOST: &str = "demo";

const SHELL_CMDS: [&str; 17] = [
    "cd",
    "ls",
    "pwd",
    "cat",
    "grep",
    "echo",
    "whoami",
    "hostname",
    "uname",
    "ps",
    "ip",
    "ss",
    "systemctl",
    "journalctl",
    "ping",
    "history",
    "clear",
];

const ALL_CMDS: [&str; 25] = [
    "ls",
    "cd",
    "pwd",
    "cat",
    "grep",
    "echo",
    "whoami",
    "hostname",
    "uname",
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

const RESTRICTED_CMDS: [&str; 15] = [
    "mv", "cp", "chmod", "chown", "apt", "apt-get", "yum", "curl", "wget", "ssh", "scp", "reboot",
    "shutdown", "mount", "kill",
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
    #[cfg(test)]
    last_prompt_input_y_delta: f32,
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
            #[cfg(test)]
            last_prompt_input_y_delta: 0.0,
        };
        let mut sim = NetSim::default();
        sh.execute(
            "cat README.txt",
            0.0,
            &mut sim,
            &[],
            DataPreset::Demo,
            Lang::En,
        );
        sh
    }
}

impl MockShell {
    #[cfg(test)]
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
        let parts_raw: Vec<&str> = self.input.split_whitespace().collect();
        let last_tok = if trailing_space {
            ""
        } else {
            parts_raw.last().copied().unwrap_or("")
        };
        let before = &self.input[..self.input.len() - last_tok.len()];
        let first_lower = parts_raw
            .first()
            .map(|s| s.to_ascii_lowercase())
            .unwrap_or_default();
        let second_lower = parts_raw
            .get(1)
            .map(|s| s.to_ascii_lowercase())
            .unwrap_or_default();
        let last_lower = last_tok.to_ascii_lowercase();
        let is_first = parts_raw.is_empty() || (parts_raw.len() == 1 && !trailing_space);

        let mut candidates: Vec<String> = Vec::new();
        if is_first && !last_tok.contains('/') {
            candidates.extend(
                ALL_CMDS
                    .iter()
                    .filter(|c| c.starts_with(&last_lower))
                    .map(|s| (*s).to_owned()),
            );
        } else if first_lower == "ara-client"
            && ((parts_raw.len() == 1 && trailing_space)
                || (parts_raw.len() == 2 && !trailing_space))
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
                .filter(|c| c.starts_with(&last_lower))
                .map(|s| (*s).to_owned()),
            );
        } else if first_lower == "ara-control"
            && ((parts_raw.len() == 1 && trailing_space)
                || (parts_raw.len() == 2 && !trailing_space))
        {
            candidates.extend(
                ["passkey", "device", "--help", "--version"]
                    .iter()
                    .filter(|c| c.starts_with(&last_lower))
                    .map(|s| (*s).to_owned()),
            );
        } else if matches!(first_lower.as_str(), "sim" | "set")
            && ((parts_raw.len() == 1 && trailing_space)
                || (parts_raw.len() == 2 && !trailing_space))
        {
            candidates.extend(
                SIM_KEYS
                    .iter()
                    .filter(|c| c.starts_with(&last_lower))
                    .map(|s| (*s).to_owned()),
            );
        } else if (first_lower == "ping"
            || (first_lower == "ara-client" && matches!(second_lower.as_str(), "ping" | "send")))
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
        let cmd_lower = cmd.to_ascii_lowercase();
        match cmd_lower.as_str() {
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
            "echo" => CmdResult::ok(vec![ShellLine::plain(LineTone::Normal, args.join(" "))]),
            "uname" => cmd_uname(args),
            "cd" => self.cmd_cd(args, sim),
            "ls" => cmd_ls(args, &self.cwd, sim),
            "cat" => cmd_cat(args, &self.cwd, sim, stdin),
            "grep" => cmd_grep(args, &self.cwd, sim, stdin),
            "ps" => cmd_ps(args, sim),
            "ip" => cmd_ip(args, sim),
            "ss" => cmd_ss(sim),
            "systemctl" => cmd_systemctl(args, sim),
            "journalctl" => cmd_journalctl(args, sim),
            "ping" => self.cmd_ping(args, now, sim, peers),
            "sim" | "set" => self.cmd_sim(args, sim, lang),
            "ara-client" => self.cmd_ara_client(args, now, sim, peers, preset),
            "ara-control" => self.cmd_ara_control(args),
            "ara-relayd" => cmd_ara_relayd(args),
            "ara-tcp-bridge" => cmd_ara_tcp_bridge(args),
            "ara-desktop" => cmd_ara_desktop(args),
            "sudo" => cmd_sudo(args),
            "rm" => cmd_rm(args),
            "exit" | "logout" => CmdResult::ok(vec![ShellLine::plain(
                LineTone::Muted,
                "No shell to exit — close this window or run 'clear' instead.",
            )]),
            "vi" | "vim" | "nano" => CmdResult::ok(vec![ShellLine::plain(
                LineTone::Info,
                "Hint: entering vim inside a browser demo is a one-way trip. Try 'cat README.txt'.",
            )]),
            "sl" => CmdResult::ok(vec![ShellLine::plain(
                LineTone::Info,
                "Choo choo! You probably meant 'ls'.",
            )]),
            "neofetch" | "fastfetch" => CmdResult::ok(vec![
                ShellLine::plain(LineTone::Success, format!("{USER}@{HOST}")),
                ShellLine::plain(LineTone::Normal, "OS: Ara Web Demo (WASM / egui)"),
                ShellLine::plain(LineTone::Normal, "Mesh: ara0 10.100.0.1/16"),
                ShellLine::plain(
                    LineTone::Info,
                    format!("Path: {}", path_short(sim.active_path())),
                ),
                ShellLine::plain(LineTone::Normal, format!("Version: v{VERSION}")),
            ]),
            other if RESTRICTED_CMDS.contains(&other) => CmdResult {
                lines: vec![ShellLine::plain(
                    LineTone::Warn,
                    format!("bash: {cmd}: not available in demo terminal"),
                )],
                code: 126,
                stream: None,
            },
            _ => CmdResult::err(127, format!("bash: {cmd}: command not found")),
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
        if args.iter().any(|a| is_help_flag(a)) {
            return CmdResult::ok(vec![
                ShellLine::plain(LineTone::Info, "Usage: ping [-c count] <destination>"),
                ShellLine::plain(
                    LineTone::Normal,
                    "  -c, --count <N>  Number of probes (1..10, default 4)",
                ),
            ]);
        }
        let mut count: u32 = 4;
        let mut target: Option<&str> = None;
        let mut i = 0;
        while i < args.len() {
            let a = args[i];
            let al = a.to_ascii_lowercase();
            if al == "-c" || al == "--count" {
                if let Some(v) = args.get(i + 1).and_then(|s| s.parse::<u32>().ok()) {
                    count = v.clamp(1, 10);
                }
                i += 2;
                continue;
            }
            if let Some(rest) = al.strip_prefix("--count=") {
                if let Ok(v) = rest.parse::<u32>() {
                    count = v.clamp(1, 10);
                }
                i += 1;
                continue;
            }
            if let Some(rest) = al.strip_prefix("-c")
                && !rest.is_empty()
                && let Ok(v) = rest.parse::<u32>()
            {
                count = v.clamp(1, 10);
                i += 1;
                continue;
            }
            if !a.starts_with('-') && target.is_none() {
                target = Some(a);
            }
            i += 1;
        }
        let Some(target) = target else {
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
        if args.is_empty() || args[0].eq_ignore_ascii_case("status") {
            return CmdResult::ok(vec![sim_summary_line(sim, lang)]);
        }
        if args.iter().any(|a| is_help_flag(a)) {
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
        let key = args[0].to_ascii_lowercase();
        if key == "reset" {
            *sim = NetSim::default();
            self.active_transfer_file = None;
            return CmdResult::ok(vec![sim_summary_line(sim, lang)]);
        }
        let Some(val) = args.get(1).copied() else {
            return CmdResult::err(1, format!("sim: {key}: missing value (try `sim --help`)"));
        };
        match key.as_str() {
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
        if args.is_empty() || is_help_flag(args[0]) || args[0].eq_ignore_ascii_case("help") {
            return cmd_ara_client_help(args.get(1).copied());
        }
        let sub_lower = args[0].to_ascii_lowercase();
        if args.iter().skip(1).any(|a| is_help_flag(a)) {
            return cmd_ara_client_help(Some(&sub_lower));
        }
        if is_version_flag(args[0]) {
            return CmdResult::ok(vec![ShellLine::plain(
                LineTone::Normal,
                format!("ara-client {VERSION}"),
            )]);
        }
        match sub_lower.as_str() {
            "status" => cmd_status(&args[1..], sim, peers, preset, self.active_stream.is_some()),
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
                    "connected room_code=****** path={} dev=ara0 (use `ara-client status --reveal`)",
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
        if args.is_empty() || is_help_flag(args[0]) || args[0].eq_ignore_ascii_case("help") {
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
                    "  passkey   Manage server enrollment passkeys (arakey1_... / arakey-auth-...)",
                ),
                ShellLine::plain(
                    LineTone::Normal,
                    "  device    List or revoke enrolled devices",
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
        if is_version_flag(args[0]) {
            return CmdResult::ok(vec![ShellLine::plain(
                LineTone::Normal,
                format!("ara-control {VERSION}"),
            )]);
        }
        let sub = args[0].to_ascii_lowercase();
        let action = args.get(1).map(|s| s.to_ascii_lowercase());
        if sub == "passkey" {
            if action.is_none() || args.get(1).is_some_and(|a| is_help_flag(a)) {
                return CmdResult::ok(vec![
                    ShellLine::plain(
                        LineTone::Info,
                        "Usage: ara-control passkey <create|list|revoke> [OPTIONS]",
                    ),
                    ShellLine::plain(LineTone::Normal, "      --control-url <URL>"),
                    ShellLine::plain(LineTone::Normal, "      --authority-peer-id <HEX>"),
                    ShellLine::plain(LineTone::Normal, "      --label <NAME>"),
                    ShellLine::plain(LineTone::Normal, "      --ttl-secs <SECS>"),
                    ShellLine::plain(LineTone::Normal, "      --once"),
                    ShellLine::plain(
                        LineTone::Normal,
                        "      --credential-only   Emit compact 44-char arakey-auth-... token",
                    ),
                ]);
            }
            match action.as_deref() {
                Some("create") => {
                    if args.iter().skip(2).any(|a| is_help_flag(a)) {
                        return self.cmd_ara_control(&["passkey", "--help"]);
                    }
                    self.passkey_counter += 1;
                    let _label = flag_value(&args[2..], "--label").unwrap_or("demo-peer");
                    let cred_only = args[2..]
                        .iter()
                        .any(|a| a.eq_ignore_ascii_case("--credential-only"));
                    let token = if cred_only {
                        format!(
                            "arakey-auth-EXAMPLE{:04}PASSKEYDEMO0000000000",
                            self.passkey_counter
                        )
                    } else {
                        format!(
                            "arakey1_EXAMPLE_PASSKEY_{:04}_SINGLELINE",
                            self.passkey_counter
                        )
                    };
                    return CmdResult::ok(vec![ShellLine::plain(LineTone::Success, token)]);
                }
                Some("list") => {
                    return CmdResult::ok(vec![
                        ShellLine::plain(
                            LineTone::Muted,
                            "KEY_ID        LABEL          USES  EXPIRES",
                        ),
                        ShellLine::plain(
                            LineTone::Normal,
                            "pk-demo-0001  demo-peer       1/1  24h (active)",
                        ),
                    ]);
                }
                Some("revoke") => {
                    let key_id = flag_value(&args[2..], "--key-id").unwrap_or("pk-demo-0001");
                    return CmdResult::ok(vec![ShellLine::plain(
                        LineTone::Warn,
                        format!("revoked passkey {key_id} (demo state unchanged)"),
                    )]);
                }
                _ => {}
            }
        }
        if sub == "device" {
            if action.is_none() || args.get(1).is_some_and(|a| is_help_flag(a)) {
                return CmdResult::ok(vec![ShellLine::plain(
                    LineTone::Info,
                    "Usage: ara-control device <list [--legacy-untracked] | revoke --peer-id <HEX>>",
                )]);
            }
            match action.as_deref() {
                Some("list") => {
                    let only_legacy = args[2..]
                        .iter()
                        .any(|a| a.eq_ignore_ascii_case("--legacy-untracked"));
                    if only_legacy {
                        return CmdResult::ok(vec![ShellLine::plain(
                            LineTone::Muted,
                            "[] (0 legacy untracked devices in demo)",
                        )]);
                    }
                    return CmdResult::ok(vec![
                        ShellLine::plain(
                            LineTone::Muted,
                            "PEER_ID           NAME       TRACKED_BY_PASSKEY  REVOKED",
                        ),
                        ShellLine::plain(
                            LineTone::Normal,
                            "0a1b2c3d4e5f0001  demo-node  true                no",
                        ),
                        ShellLine::plain(
                            LineTone::Normal,
                            "a0000002          peer-02    true                no",
                        ),
                    ]);
                }
                Some("revoke") => {
                    let Some(peer_id) = flag_value(&args[2..], "--peer-id") else {
                        return CmdResult::err(
                            2,
                            "usage: ara-control device revoke --peer-id <64-hex>",
                        );
                    };
                    return CmdResult::ok(vec![ShellLine::plain(
                        LineTone::Warn,
                        format!("revoked device {peer_id} (demo: removed from active rooms)"),
                    )]);
                }
                _ => {}
            }
        }
        CmdResult::err(
            2,
            format!(
                "error: unexpected argument '{}'\n\nFor more information, try '--help'.",
                args[0]
            ),
        )
    }

    pub fn ui(&mut self, ui: &mut Ui, env: ShellEnv<'_>, scroll_h: Option<f32>, scroll_salt: &str) {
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
        let border = ui.visuals().widgets.noninteractive.bg_stroke;
        let input_id = egui::Id::unique(("ara_tty_input", scroll_salt));

        let mut frame = egui::Frame::new()
            .fill(tty_bg)
            .corner_radius(4.0)
            .inner_margin(egui::Margin::same(8));
        if scroll_h.is_some() {
            frame = frame.stroke(border);
        }

        let mut bg_clicked = false;
        let mut submit = false;
        frame.show(ui, |ui| {
            let target_h = scroll_h.unwrap_or_else(|| ui.available_height().floor().max(80.0));
            let scroll_out = egui::ScrollArea::vertical()
                .id_salt(("ara_tty_scroll", scroll_salt))
                .max_height(target_h)
                .min_scrolled_height(target_h.min(80.0))
                .stick_to_bottom(true)
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    let text_w = ui.available_width().floor().max(80.0);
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
                    let cwd_disp = display_cwd(&self.cwd);
                    let row_h = ui.fonts_mut(|f| f.row_height(&font_id));
                    let line_h = row_h + ui.spacing().extra_text_line_spacing;
                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = 0.0;
                        ui.spacing_mut().interact_size.y = line_h;
                        let mut pjob = LayoutJob::default();
                        let user_part = format!("{USER}@{HOST}");
                        pjob.append(
                            &user_part,
                            0.0,
                            TextFormat {
                                font_id: font_id.clone(),
                                color: LineTone::Success.color(dark),
                                line_height: Some(line_h),
                                ..Default::default()
                            },
                        );
                        pjob.append(
                            ":",
                            0.0,
                            TextFormat {
                                font_id: font_id.clone(),
                                color: LineTone::Normal.color(dark),
                                line_height: Some(line_h),
                                ..Default::default()
                            },
                        );
                        pjob.append(
                            &cwd_disp,
                            0.0,
                            TextFormat {
                                font_id: font_id.clone(),
                                color: LineTone::Dir.color(dark),
                                line_height: Some(line_h),
                                ..Default::default()
                            },
                        );
                        pjob.append(
                            "$ ",
                            0.0,
                            TextFormat {
                                font_id: font_id.clone(),
                                color: LineTone::Normal.color(dark),
                                line_height: Some(line_h),
                                ..Default::default()
                            },
                        );
                        let prompt_resp = ui.label(pjob);

                        let edit_w = (ui.available_width() - 2.0).max(24.0);
                        let edit_out = egui::TextEdit::singleline(&mut self.input)
                            .id(input_id)
                            .frame(egui::Frame::NONE)
                            .font(egui::TextStyle::Monospace)
                            .text_color(LineTone::Normal.color(dark))
                            .align(egui::Align2::LEFT_CENTER)
                            .desired_width(edit_w)
                            .lock_focus(true)
                            .show(ui);
                        #[cfg(test)]
                        {
                            self.last_prompt_input_y_delta =
                                prompt_resp.rect.top() - edit_out.galley_pos.y;
                        }
                        #[cfg(not(test))]
                        let _ = prompt_resp;
                        let resp = edit_out.response;
                        if resp.has_focus() {
                            let (up, down, tab, ctrl_c, ctrl_l, ctrl_u) = ui.ctx().input_mut(|i| {
                                (
                                    i.consume_key(egui::Modifiers::NONE, egui::Key::ArrowUp),
                                    i.consume_key(egui::Modifiers::NONE, egui::Key::ArrowDown),
                                    i.consume_key(egui::Modifiers::NONE, egui::Key::Tab),
                                    i.consume_key(egui::Modifiers::COMMAND, egui::Key::C)
                                        || i.consume_key(egui::Modifiers::CTRL, egui::Key::C),
                                    i.consume_key(egui::Modifiers::COMMAND, egui::Key::L)
                                        || i.consume_key(egui::Modifiers::CTRL, egui::Key::L),
                                    i.consume_key(egui::Modifiers::COMMAND, egui::Key::U)
                                        || i.consume_key(egui::Modifiers::CTRL, egui::Key::U),
                                )
                            });
                            let mut move_cursor_end = false;
                            if up {
                                self.history_prev();
                                move_cursor_end = true;
                            }
                            if down {
                                self.history_next();
                                move_cursor_end = true;
                            }
                            if tab {
                                self.complete(sim, peers);
                                move_cursor_end = true;
                            }
                            if move_cursor_end
                                && let Some(mut state) =
                                    egui::TextEdit::load_state(ui.ctx(), input_id)
                            {
                                let end = self.input.chars().count();
                                state
                                    .cursor
                                    .set_char_range(Some(egui::text::CCursorRange::one(
                                        egui::text::CCursor::new(end),
                                    )));
                                egui::TextEdit::store_state(ui.ctx(), input_id, state);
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
                        if resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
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
    }
}

fn is_help_flag(s: &str) -> bool {
    let lower = s.to_ascii_lowercase();
    matches!(lower.as_str(), "-h" | "-help" | "--help")
}

fn is_version_flag(s: &str) -> bool {
    let lower = s.to_ascii_lowercase();
    matches!(lower.as_str(), "-v" | "-version" | "--version" | "version")
}

fn cmd_uname(args: &[&str]) -> CmdResult {
    let mut show_s = false;
    let mut show_n = false;
    let mut show_r = false;
    let mut show_m = false;
    let mut show_o = false;
    for a in args {
        if let Some(flags) = a.strip_prefix('-') {
            for ch in flags.chars() {
                match ch {
                    'a' => {
                        show_s = true;
                        show_n = true;
                        show_r = true;
                        show_m = true;
                        show_o = true;
                    }
                    's' => show_s = true,
                    'n' => show_n = true,
                    'r' => show_r = true,
                    'm' => show_m = true,
                    'o' => show_o = true,
                    _ => {}
                }
            }
        }
    }
    if !(show_s || show_n || show_r || show_m || show_o) {
        show_s = true;
    }
    let mut parts = Vec::new();
    if show_s {
        parts.push("Linux");
    }
    if show_n {
        parts.push(HOST);
    }
    if show_r {
        parts.push("6.8.0");
    }
    if show_m {
        parts.push("x86_64");
    }
    if show_o {
        parts.push("GNU/Linux");
    }
    CmdResult::ok(vec![ShellLine::plain(LineTone::Normal, parts.join(" "))])
}

fn cmd_sudo(args: &[&str]) -> CmdResult {
    if args.is_empty() {
        return CmdResult::ok(vec![ShellLine::plain(
            LineTone::Info,
            "usage: sudo <command>  (hint: ara@demo runs in your browser — no root needed)",
        )]);
    }
    let joined_lower = args.join(" ").to_ascii_lowercase();
    if joined_lower == "make me a sandwich" {
        return CmdResult::ok(vec![ShellLine::plain(LineTone::Success, "Okay. 🥪")]);
    }
    let has_rm = args.iter().any(|a| a.eq_ignore_ascii_case("rm"));
    let has_rf = args.iter().any(|a| {
        let l = a.to_ascii_lowercase();
        l == "-rf" || l == "-fr" || l == "-r" || l == "-f"
    });
    let has_root = args.iter().any(|a| *a == "/" || *a == "/*");
    if has_rm && has_rf && has_root {
        return CmdResult::ok(vec![
            ShellLine::plain(LineTone::Muted, "[sudo] password for ara: ********"),
            ShellLine::plain(
                LineTone::Warn,
                "Nice try! Deleting / inside a WASM demo only tests your courage. ara0 is still up.",
            ),
        ]);
    }
    let first_lower = args[0].to_ascii_lowercase();
    if matches!(first_lower.as_str(), "su" | "-i" | "-s" | "bash" | "sh") {
        return CmdResult::ok(vec![
            ShellLine::plain(LineTone::Muted, "[sudo] password for ara: ********"),
            ShellLine::plain(
                LineTone::Warn,
                "ara is not in the sudoers file. This incident will be reported to ara0.",
            ),
        ]);
    }
    CmdResult::ok(vec![
        ShellLine::plain(LineTone::Muted, "[sudo] password for ara: ********"),
        ShellLine::plain(
            LineTone::Warn,
            "Permission denied: ara@demo is a browser demo — run ara-client, ara-control, or sim directly.",
        ),
    ])
}

fn cmd_rm(args: &[&str]) -> CmdResult {
    let has_rf = args.iter().any(|a| {
        let l = a.to_ascii_lowercase();
        l == "-rf" || l == "-fr"
    });
    let has_root = args.iter().any(|a| *a == "/" || *a == "/*" || *a == "*");
    if has_rf && has_root {
        return CmdResult::ok(vec![ShellLine::plain(
            LineTone::Warn,
            "Nice try! Your files are safe inside this read-only browser demo.",
        )]);
    }
    CmdResult::err(
        1,
        "rm: read-only demo filesystem (your files are safe here).",
    )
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
        ShellLine::plain(LineTone::Info, format!("Ara Demo Shell (ara@{HOST})")),
        ShellLine::plain(
            LineTone::Muted,
            "Available commands (type `<cmd> --help` for details):",
        ),
        ShellLine::plain(LineTone::Normal, ""),
    ];
    if let Some(topic) = args.first().copied() {
        let detail = match topic.to_ascii_lowercase().as_str() {
            "cd" => "cd [dir|-|~]  Change working directory.",
            "ls" => "ls [-l|-a|-la|-lh|-1|-F|--help] [FILE]  List directory contents.",
            "pwd" => "pwd  Print current working directory.",
            "cat" => "cat [-n] [FILE]...  Show file contents.",
            "grep" => "grep [-i|-v|-n] PATTERN [FILE]  Filter matching lines.",
            "ip" => "ip [-brief] [addr|route|link] [show <dev>]  Show interfaces & routes.",
            "ss" => "ss [-tunap]  Dump socket statistics.",
            "ps" => "ps [aux]  List running demo processes.",
            "ping" => "ping [-c count] <host>  Send ICMP echo requests.",
            "systemctl" => "systemctl [--user] status <unit>  Show service status.",
            "journalctl" => "journalctl [--user] [-u <unit>] [-n N]  Show service logs.",
            "history" => "history  Display command history.",
            "clear" => "clear  Clear terminal screen.",
            _ => return CmdResult::err(1, format!("bash: help: no help topics match `{topic}`.")),
        };
        lines.push(ShellLine::plain(LineTone::Info, detail));
        return CmdResult::ok(lines);
    }
    let cols = [
        " cd [dir|-|~]          ls [-la|-lh] [path]     pwd",
        " cat [-n] [file]       grep [-ivn] pat [file]  echo [arg...]",
        " whoami                hostname                uname [-a|-s|-r|-m]",
        " ps [aux]              ip [-br] [addr|route]   ss [-tunap]",
        " systemctl status <u>  journalctl -u <unit>    ping [-c N] <host>",
        " history               clear",
    ];
    for row in cols {
        lines.push(ShellLine::plain(LineTone::Normal, row));
    }
    lines.push(ShellLine::plain(LineTone::Normal, ""));
    let _ = SHELL_CMDS.len();
    lines.push(ShellLine::plain(
        LineTone::Info,
        "Ara products: ara-client  ara-control  ara-relayd  ara-tcp-bridge  ara-desktop  sim",
    ));
    lines.push(ShellLine::plain(
        LineTone::Muted,
        "Syntax: pipes (|), lists (&&, ;), $VAR / $?, !!, Tab complete, Ctrl+C/L/U",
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
    if args.is_empty() || args.iter().any(|a| is_help_flag(a)) {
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
    if is_version_flag(args[0]) {
        return CmdResult::ok(vec![ShellLine::plain(
            LineTone::Normal,
            format!("ara-relayd {VERSION}"),
        )]);
    }
    CmdResult::err(1, "ara-relayd: try 'ara-relayd --help' for usage")
}

fn cmd_ara_tcp_bridge(args: &[&str]) -> CmdResult {
    if args.is_empty() || args.iter().any(|a| is_help_flag(a)) {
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
    if is_version_flag(args[0]) {
        return CmdResult::ok(vec![ShellLine::plain(
            LineTone::Normal,
            format!("ara-tcp-bridge {VERSION}"),
        )]);
    }
    CmdResult::err(1, "ara-tcp-bridge: try 'ara-tcp-bridge --help' for usage")
}

fn cmd_ara_desktop(args: &[&str]) -> CmdResult {
    if args.is_empty() || args.iter().any(|a| is_help_flag(a)) {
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
    if is_version_flag(args[0]) {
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
    args: &[&str],
    sim: &NetSim,
    peers: &[PeerRow],
    preset: DataPreset,
    has_transfer: bool,
) -> CmdResult {
    let reveal = args.iter().any(|a| a.eq_ignore_ascii_case("--reveal"));
    let redacted = args.iter().any(|a| a.eq_ignore_ascii_case("--redacted"));
    let total = peers.len();
    let truncate = total > 8;
    let show = if truncate { 5 } else { total };
    let room_name = if redacted {
        "[redacted]"
    } else {
        match preset {
            DataPreset::Empty => "offline",
            DataPreset::WorstCase => "weak-net-prod",
            _ => "ara-mesh-room",
        }
    };
    let room_code = if total == 0 {
        "null"
    } else if reveal && !redacted {
        "\"482913\""
    } else {
        "\"******\""
    };
    let mut out = String::from("{\n");
    out.push_str("  \"local_peer_id\": \"0a1b2c3d4e5f0001\",\n");
    out.push_str("  \"local_virtual_ip\": \"10.100.0.1\",\n");
    out.push_str(&format!("  \"room_name\": \"{room_name}\",\n"));
    out.push_str(&format!("  \"room_code\": {room_code},\n"));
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
            let ip_field = if redacted {
                "[redacted]"
            } else {
                p.ip.as_str()
            };
            out.push_str(&format!(
                "    {{ \"peer_id\": \"{pid}\", \"display_name\": \"{}\", \"virtual_ip\": \"{}\", \"allow_files\": true, \"path\": \"{:?}\", \"rtt_ms\": {rtt} }}{comma}\n",
                json_escape(&p.name),
                json_escape(ip_field),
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
    if redacted {
        out.push_str(&format!(
            "    \"relay_addr\": \"{}\"\n",
            if sim.block_udp {
                "tcp://bridge.example.com:443"
            } else {
                "udp://relay.example.com:51820"
            }
        ));
    } else {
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
    }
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
        "Dec 26 17:10:02 {HOST} ara-client[1428]: daemon ready ipc=/run/ara/1000/control.sock version={VERSION}\n\
Dec 26 17:10:04 {HOST} ara-client[1428]: tun device ara0 up addr=10.100.0.1/16 mtu=1380\n\
Dec 26 17:12:19 {HOST} ara-client[1428]: control snapshot verified seq=4821 sig=ed25519:ok peers=4\n\
Dec 26 17:20:41 {HOST} ara-client[1428]: path_probe nat={} cross_region={} udp_blocked={}\n\
Dec 26 17:25:03 {HOST} ara-client[1428]: active_path={} rtt_p99={:.0}ms loss={:.1}% redundancy={}\n\
Dec 26 17:28:11 {HOST} ara-client[1428]: c6v2 engine lanes={} est_throughput={:.1}MiB/s",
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
            format!(
                "Ara Demo Terminal (v{VERSION})\n\n\
Products & commands you can test here:\n\
  ara-client      status | netcheck | ping <ip> | send <ip> <file> | transfers\n\
  ara-control     passkey create [--once] [--credential-only] | device list\n\
  ara-relayd      --help | --version  (UDP & dual-hop relay)\n\
  ara-tcp-bridge  --help | --version  (TCP 443 fallback bridge)\n\
  ara-desktop     --help | --version  (native egui desktop client)\n\
  sim             loss | rtt | nat | block-udp | cross-region | lanes | reset\n\n\
Try: ara-client status  |  ara-client ping 10.100.0.2  |  sim block-udp on\n\
Type `help` for built-in commands."
            ),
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
            "PRETTY_NAME=\"Linux 6.8 (x86_64)\"\nNAME=\"Linux\"\nVERSION_ID=\"6.8\"\nID=linux"
                .to_owned(),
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
                format!(
                    "Dec 26 17:24:50 {HOST} ara-tcp-bridge[1602]: udp probe timed out on 51820, switching to tcp/443\nDec 26 17:24:51 {HOST} ara-tcp-bridge[1602]: tunnel established remote=bridge.example.com:443 tls_passthrough=true"
                )
            } else {
                format!(
                    "Dec 26 17:15:10 {HOST} ara-relayd[1510]: mode={} relay_udp=203.0.113.10:51820\nDec 26 17:18:44 {HOST} ara-relayd[1510]: keepalive ok r1->r2 static_route=approved",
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
            "Linux version 6.8.0 (gcc 13.2.0) #1 SMP PREEMPT_DYNAMIC x86_64".to_owned(),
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
    if args.iter().any(|a| a.eq_ignore_ascii_case("--help")) {
        return CmdResult::ok(vec![
            ShellLine::plain(
                LineTone::Info,
                "Usage: ls [-l|-a|-A|-h|-1|-F|--help] [FILE]",
            ),
            ShellLine::plain(
                LineTone::Normal,
                "  -l  long format    -a  show dotfiles    -h  human sizes",
            ),
        ]);
    }
    let vfs = build_vfs(sim);
    let mut long_fmt = false;
    let mut show_all = false;
    let mut almost_all = false;
    let mut human = false;
    let mut one_per_line = false;
    let mut classify = false;
    let mut path_arg: Option<&str> = None;
    for a in args {
        if *a == "--all" {
            show_all = true;
        } else if *a == "--human-readable" {
            human = true;
        } else if a.starts_with('-') && a.len() > 1 {
            for ch in a[1..].chars() {
                match ch {
                    'l' => long_fmt = true,
                    'a' => show_all = true,
                    'A' => almost_all = true,
                    'h' => human = true,
                    '1' => one_per_line = true,
                    'F' => classify = true,
                    _ => return CmdResult::err(2, format!("ls: invalid option -- '{ch}'")),
                }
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
    let fmt_entry = |name: &str, entry: &VfsEntry| -> Span {
        let mut sp = entry_span(name, entry);
        if classify && !entry.is_dir() && entry.meta().5 {
            sp.text.push('*');
        }
        sp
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
                    fmt_entry(name, node),
                ],
            }]);
        }
        return CmdResult::ok(vec![ShellLine {
            spans: vec![fmt_entry(name, node)],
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
    } else if !almost_all {
        entries.retain(|(name, _)| !name.starts_with('.'));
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
                    fmt_entry(&name, meta),
                ],
            });
        }
        return CmdResult::ok(out);
    }
    if one_per_line {
        return CmdResult::ok(
            entries
                .into_iter()
                .map(|(name, meta)| ShellLine {
                    spans: vec![fmt_entry(&name, meta)],
                })
                .collect(),
        );
    }
    let mut spans = Vec::new();
    for (idx, (name, meta)) in entries.into_iter().enumerate() {
        if idx > 0 {
            spans.push(Span {
                tone: LineTone::Normal,
                text: "  ".to_owned(),
            });
        }
        spans.push(fmt_entry(&name, meta));
    }
    CmdResult::ok(if spans.is_empty() {
        Vec::new()
    } else {
        vec![ShellLine { spans }]
    })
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
    if args.iter().any(|a| is_help_flag(a)) {
        return CmdResult::ok(vec![ShellLine::plain(
            LineTone::Info,
            "Usage: cat [-n] [FILE]...",
        )]);
    }
    let mut line_nums = false;
    let mut files = Vec::new();
    for a in args {
        if *a == "-n" {
            line_nums = true;
        } else {
            files.push(*a);
        }
    }
    let fmt = |idx: usize, l: &str| {
        if line_nums {
            ShellLine {
                spans: vec![
                    Span {
                        tone: LineTone::Muted,
                        text: format!("{:>6}\t", idx + 1),
                    },
                    Span {
                        tone: LineTone::Normal,
                        text: l.to_owned(),
                    },
                ],
            }
        } else {
            ShellLine::plain(LineTone::Normal, l)
        }
    };
    if files.is_empty() {
        return match stdin {
            Some(lines) => {
                CmdResult::ok(lines.iter().enumerate().map(|(i, l)| fmt(i, l)).collect())
            }
            None => CmdResult::err(1, "cat: missing file operand"),
        };
    }
    let vfs = build_vfs(sim);
    let mut out = Vec::new();
    let mut seq = 0usize;
    for f in files {
        match read_vfs_lines(&vfs, cwd, f) {
            Ok(lines) => {
                for l in lines {
                    out.push(fmt(seq, &l));
                    seq += 1;
                }
            }
            Err(e) => return CmdResult::err(1, format!("cat: {e}")),
        }
    }
    CmdResult::ok(out)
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
        pat.to_ascii_lowercase()
    } else {
        pat.to_owned()
    };
    let mut out = Vec::new();
    for (idx, line) in src.iter().enumerate() {
        let hay = if icase {
            line.to_ascii_lowercase()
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
            && line.is_char_boundary(byte_pos)
            && line.is_char_boundary(byte_pos + needle.len())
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
            "ara       1428  0.8  0.6 312440 24580 ?        Ssl  17:10   0:08 /usr/local/bin/ara-client daemon --enable-tun",
        ),
        ShellLine::plain(
            LineTone::Normal,
            "ara       1510  0.3  0.3 184220 12440 ?        Ssl  17:15   0:02 /usr/local/bin/ara-relayd --dynamic --bind 0.0.0.0:51820 --region r1",
        ),
    ];
    if sim.block_udp {
        out.push(ShellLine::plain(
            LineTone::Normal,
            "ara       1602  0.2  0.2 142100  8120 ?        Ssl  17:24   0:01 /usr/local/bin/ara-tcp-bridge --paired --bind 0.0.0.0:443",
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
    if args.iter().any(|a| is_help_flag(a)) {
        return CmdResult::ok(vec![ShellLine::plain(
            LineTone::Info,
            "Usage: ip [-brief|-br|-4|-c] [addr|route|link] [show [dev] <iface>]",
        )]);
    }
    let mut brief = false;
    let mut pos = Vec::new();
    for a in args {
        let al = a.to_ascii_lowercase();
        if matches!(
            al.as_str(),
            "-brief" | "-br" | "--brief" | "-4" | "-c" | "--color" | "-color"
        ) {
            if matches!(al.as_str(), "-brief" | "-br" | "--brief") {
                brief = true;
            }
        } else if !a.starts_with('-') {
            pos.push(*a);
        }
    }
    let sub = pos
        .first()
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_else(|| "addr".to_owned());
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
    let iface_filter = pos
        .iter()
        .skip(1)
        .filter(|s| {
            let l = s.to_ascii_lowercase();
            l != "show" && l != "dev"
        })
        .copied()
        .next();
    let keep = |name: &str| iface_filter.is_none_or(|f| f.eq_ignore_ascii_case(name));
    if brief {
        let mut lines = Vec::new();
        if keep("lo") {
            lines.push(ShellLine::plain(
                LineTone::Normal,
                "lo               UNKNOWN        127.0.0.1/8 ::1/128",
            ));
        }
        if keep("eth0") {
            lines.push(ShellLine::plain(
                LineTone::Normal,
                "eth0             UP             192.0.2.15/24",
            ));
        }
        if keep("ara0") {
            lines.push(ShellLine {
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
            });
        }
        return if lines.is_empty() {
            CmdResult::err(
                1,
                format!(
                    "Device \"{}\" does not exist.",
                    iface_filter.unwrap_or_default()
                ),
            )
        } else {
            CmdResult::ok(lines)
        };
    }
    let ps = path_short(sim.active_path());
    let mut lines = Vec::new();
    if keep("lo") {
        lines.push(ShellLine::plain(
            LineTone::Normal,
            "1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 state UNKNOWN",
        ));
        if sub != "l" && sub != "link" {
            lines.push(ShellLine::plain(
                LineTone::Normal,
                "    inet 127.0.0.1/8 scope host lo",
            ));
        }
    }
    if keep("eth0") {
        lines.push(ShellLine::plain(
            LineTone::Normal,
            "2: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 state UP",
        ));
        if sub != "l" && sub != "link" {
            lines.push(ShellLine::plain(
                LineTone::Normal,
                "    inet 192.0.2.15/24 brd 192.0.2.255 scope global eth0",
            ));
        }
    }
    if keep("ara0") {
        lines.push(ShellLine {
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
        });
        if sub != "l" && sub != "link" {
            lines.push(ShellLine {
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
            });
        }
    }
    if lines.is_empty() {
        CmdResult::err(
            1,
            format!(
                "Device \"{}\" does not exist.",
                iface_filter.unwrap_or_default()
            ),
        )
    } else {
        CmdResult::ok(lines)
    }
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
    if args.iter().any(|a| is_help_flag(a)) {
        return CmdResult::ok(vec![ShellLine::plain(
            LineTone::Info,
            "Usage: systemctl [--user] status <ara-client|ara-control|ara-relayd|ara-tcp-bridge>",
        )]);
    }
    let pos: Vec<&str> = args
        .iter()
        .copied()
        .filter(|a| {
            !matches!(
                a.to_ascii_lowercase().as_str(),
                "--user" | "--no-pager" | "-l"
            )
        })
        .collect();
    if pos
        .first()
        .is_some_and(|s| s.eq_ignore_ascii_case("status"))
    {
        let unit = pos
            .get(1)
            .copied()
            .unwrap_or("ara-client")
            .trim_end_matches(".service");
        let (pid, desc) = match unit {
            "ara-control" => ("1390", "Ara HTTPS Control Plane"),
            "ara-relayd" => ("1510", "Ara Dynamic UDP Relay Daemon"),
            "ara-tcp-bridge" => ("1602", "Ara TCP 443 Fallback Bridge"),
            _ => ("1428", "Ara Shared Overlay Kernel Daemon"),
        };
        return CmdResult::ok(vec![
            ShellLine {
                spans: vec![
                    Span {
                        tone: LineTone::Success,
                        text: "● ".to_owned(),
                    },
                    Span {
                        tone: LineTone::Normal,
                        text: format!("{unit}.service - {desc}"),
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
            ShellLine::plain(LineTone::Normal, format!("   Main PID: {pid} ({unit})")),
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
                format!(
                    "Dec 26 17:25:03 {HOST} ara-client[1428]: snapshot verified seq=4821 peers=4"
                ),
            ),
        ]);
    }
    CmdResult::err(
        1,
        "Failed to connect to bus: not available in demo terminal",
    )
}

fn cmd_journalctl(args: &[&str], sim: &NetSim) -> CmdResult {
    if args.iter().any(|a| is_help_flag(a)) {
        return CmdResult::ok(vec![ShellLine::plain(
            LineTone::Info,
            "Usage: journalctl [--user] [-u <unit>] [-n N] [-f] [--no-pager]",
        )]);
    }
    let unit = flag_value(args, "-u")
        .or_else(|| flag_value(args, "--unit"))
        .unwrap_or("ara-client")
        .to_ascii_lowercase();
    let count = flag_value(args, "-n")
        .or_else(|| flag_value(args, "--lines"))
        .and_then(|v| v.parse::<usize>().ok());
    let raw = if unit.contains("relay") || unit.contains("bridge") {
        if sim.block_udp {
            format!(
                "Dec 26 17:24:50 {HOST} ara-tcp-bridge[1602]: udp probe timed out on 51820, switching to tcp/443\nDec 26 17:24:51 {HOST} ara-tcp-bridge[1602]: tunnel established remote=bridge.example.com:443 tls_passthrough=true"
            )
        } else {
            format!(
                "Dec 26 17:15:10 {HOST} ara-relayd[1510]: mode={} relay_udp=203.0.113.10:51820\nDec 26 17:18:44 {HOST} ara-relayd[1510]: keepalive ok r1->r2 static_route=approved",
                path_short(sim.active_path())
            )
        }
    } else {
        client_log_text(sim)
    };
    let all_lines: Vec<&str> = raw.lines().collect();
    let slice = match count {
        Some(n) => &all_lines[all_lines.len().saturating_sub(n)..],
        None => &all_lines[..],
    };
    CmdResult::ok(
        slice
            .iter()
            .map(|l| ShellLine::plain(LineTone::Muted, *l))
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
            if bytes[i..].starts_with(sep.as_bytes()) {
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
        if args[i].eq_ignore_ascii_case(flag) {
            return args.get(i + 1).copied();
        }
        if args[i].len() > flag.len()
            && args[i][..flag.len()].eq_ignore_ascii_case(flag)
            && args[i].as_bytes()[flag.len()] == b'='
        {
            return Some(&args[i][flag.len() + 1..]);
        }
        i += 1;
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
    fn starts_with_readme_and_uses_ara_demo_prompt() {
        let mut sh = MockShell::default();
        let initial = joined(&sh);
        assert!(initial.contains("ara@demo:~$ cat README.txt"));
        assert!(initial.contains("Products & commands you can test here:"));
        assert!(initial.contains("ara-client"));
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
            "cat /etc/os-release",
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
            "ara-client status --reveal",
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
            "systemctl --user status ara-client",
            0.0,
            &mut sim,
            &peers,
            DataPreset::Demo,
            Lang::En,
        );
        let out = joined(&sh).to_lowercase();
        assert!(out.contains("ara@demo:~$"));
        assert!(out.contains("linux demo 6.8.0"));
        assert!(out.contains("linux 6.8 (x86_64)"));
        assert!(out.contains("\"room_code\": \"******\""));
        assert!(out.contains("\"room_code\": \"482913\""));
        assert!(!out.contains("ubuntu"));
        assert!(!out.contains("canonical"));
    }

    #[test]
    fn help_is_trimmed_and_flags_are_case_insensitive() {
        let mut sh = MockShell::default();
        let mut sim = NetSim::default();
        sh.clear();
        sh.execute("help", 0.0, &mut sim, &[], DataPreset::Demo, Lang::Zh);
        let help_out = joined(&sh);
        assert!(help_out.contains("Ara Demo Shell (ara@demo)"));
        assert!(help_out.contains("ip [-br] [addr|route]"));
        assert!(help_out.contains("ara-client"));
        assert!(!help_out.contains("tree [path]"));
        assert!(!help_out.contains("uptime"));

        for bin in [
            "ara-client",
            "ara-control",
            "ara-relayd",
            "ara-tcp-bridge",
            "ara-desktop",
        ] {
            for flag in ["-v", "-V", "--version"] {
                sh.clear();
                sh.execute(
                    &format!("{bin} {flag}"),
                    0.0,
                    &mut sim,
                    &[],
                    DataPreset::Demo,
                    Lang::En,
                );
                assert!(
                    joined(&sh).contains(&format!("{bin} {VERSION}")),
                    "{bin} {flag} failed: {}",
                    joined(&sh)
                );
            }
        }

        sh.clear();
        sh.execute(
            "Ara-client -v",
            0.0,
            &mut sim,
            &[],
            DataPreset::Demo,
            Lang::En,
        );
        assert!(joined(&sh).contains(&format!("ara-client {VERSION}")));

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
            "ara-control passkey create --once",
            0.0,
            &mut sim,
            &[],
            DataPreset::Demo,
            Lang::En,
        );
        assert!(joined(&sh).contains("arakey1_"));

        sh.clear();
        sh.execute(
            "ara-control passkey create --credential-only",
            0.0,
            &mut sim,
            &[],
            DataPreset::Demo,
            Lang::En,
        );
        let short_key = joined(&sh).lines().last().unwrap().to_owned();
        assert!(short_key.starts_with("arakey-auth-"));
        assert_eq!(short_key.len(), 44);

        sh.clear();
        sh.execute(
            "ara-control device list",
            0.0,
            &mut sim,
            &[],
            DataPreset::Demo,
            Lang::En,
        );
        assert!(joined(&sh).contains("TRACKED_BY_PASSKEY"));

        sh.clear();
        sh.execute(
            "ip -brief addr show ara0",
            0.0,
            &mut sim,
            &[],
            DataPreset::Demo,
            Lang::En,
        );
        let ip_out = joined(&sh);
        assert!(ip_out.contains("ara0"));
        assert!(!ip_out.contains("eth0"));

        sh.clear();
        sh.execute("ls -h", 0.0, &mut sim, &[], DataPreset::Demo, Lang::En);
        assert!(joined(&sh).contains("README.txt"));
        assert!(!joined(&sh).contains("Usage: ls"));

        sh.clear();
        sh.execute("ls -z", 0.0, &mut sim, &[], DataPreset::Demo, Lang::En);
        assert!(joined(&sh).contains("invalid option"));
    }

    #[test]
    fn easter_eggs_and_cjk_grep_safe() {
        let mut sh = MockShell::default();
        let mut sim = NetSim::default();
        let peers = demo_peers();

        sh.clear();
        sh.execute("sudo ls", 0.0, &mut sim, &peers, DataPreset::Demo, Lang::En);
        assert!(joined(&sh).contains("browser demo"));

        sh.clear();
        sh.execute(
            "sudo rm -rf /",
            0.0,
            &mut sim,
            &peers,
            DataPreset::Demo,
            Lang::En,
        );
        assert!(joined(&sh).contains("courage"));

        sh.clear();
        sh.execute(
            "sudo make me a sandwich",
            0.0,
            &mut sim,
            &peers,
            DataPreset::Demo,
            Lang::En,
        );
        assert!(joined(&sh).contains("Okay."));

        sh.clear();
        sh.execute("exit", 0.0, &mut sim, &peers, DataPreset::Demo, Lang::En);
        assert!(joined(&sh).contains("No shell to exit"));

        sh.clear();
        sh.execute(
            "ara-client status | grep -i 阿澈",
            0.0,
            &mut sim,
            &peers,
            DataPreset::Demo,
            Lang::Zh,
        );
        assert!(joined(&sh).contains("阿澈"));

        sh.clear();
        sh.execute("Ls -la", 0.0, &mut sim, &peers, DataPreset::Demo, Lang::En);
        assert!(joined(&sh).contains("README.txt"));
    }

    #[test]
    fn prompt_and_input_are_vertically_aligned() {
        for dark in [true, false] {
            let ctx = egui::Context::default();
            ctx.set_theme(if dark {
                egui::Theme::Dark
            } else {
                egui::Theme::Light
            });
            let mut sh = MockShell {
                input: "ara-client status".to_owned(),
                ..Default::default()
            };
            let mut sim = NetSim::default();
            let peers = demo_peers();
            let screen = egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(640.0, 400.0));
            let mut out = ctx.run_ui(
                egui::RawInput {
                    screen_rect: Some(screen),
                    time: Some(0.1),
                    ..Default::default()
                },
                |ui| {
                    egui::CentralPanel::default().show(ui, |ui| {
                        sh.ui(
                            ui,
                            ShellEnv {
                                sim: &mut sim,
                                peers: &peers,
                                preset: DataPreset::Demo,
                                lang: Lang::En,
                            },
                            Some(300.0),
                            "align_test",
                        );
                    });
                },
            );
            out.textures_delta.clear();
            assert!(
                sh.last_prompt_input_y_delta.abs() <= 0.5,
                "prompt/input Y mismatch (dark={dark}): {}",
                sh.last_prompt_input_y_delta
            );
        }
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
        assert!(joined(&sh).contains("Linux 6.8 (x86_64)"));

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

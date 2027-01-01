use std::{
    net::{TcpStream, ToSocketAddrs},
    sync::{Arc, Mutex},
    time::Duration,
};

#[cfg(any(target_os = "linux", windows))]
use crate::live_driver::LiveCommand;
use crate::model::{LogLevel, format_rate};
use crate::win_platform::is_process_elevated;

use super::AppBackend;

#[derive(Debug, Clone)]
pub enum ControlProbeState {
    Idle,
    Checking,
    Reachable { rtt_ms: u128, addr: String },
    Unreachable(String),
}

#[derive(Debug, Clone)]
pub struct DiagnosticsState {
    pub tun_elevated: bool,
    pub control_probe: Arc<Mutex<ControlProbeState>>,
    pub last_daemon_diag: Option<String>,
    pub last_checked_label: String,
}

impl DiagnosticsState {
    pub fn new() -> Self {
        Self {
            tun_elevated: is_process_elevated(),
            control_probe: Arc::new(Mutex::new(ControlProbeState::Idle)),
            last_daemon_diag: None,
            last_checked_label: "未检测".to_owned(),
        }
    }

    pub fn probe_state(&self) -> ControlProbeState {
        self.control_probe
            .lock()
            .map(|g| g.clone())
            .unwrap_or(ControlProbeState::Idle)
    }
}

impl AppBackend {
    pub fn export_diagnostics(&mut self, now: f64) {
        #[cfg(feature = "test-harness")]
        if self.demo_mode {
            self.diagnostics.last_daemon_diag =
                Some("已生成演示诊断快照（不含房间码与私钥）".to_owned());
            self.notify("已生成诊断快照", now);
            return;
        }
        #[cfg(any(target_os = "linux", windows))]
        if let Some(driver) = &self.live_driver {
            match driver.send(LiveCommand::ExportDiagnostics) {
                Ok(()) => {
                    self.push_log(LogLevel::Info, "ara::diag", "已请求守护进程导出诊断包", now);
                    self.notify("正在导出诊断包…", now);
                }
                Err(e) => self.notify(e, now),
            }
        } else {
            self.notify("未连接守护进程", now);
        }
    }

    pub fn run_diagnostics_check(&mut self, ctx: &egui::Context, now: f64) {
        self.diagnostics.tun_elevated = is_process_elevated();
        self.diagnostics.last_checked_label = format_wall_clock_now();
        let url = self.control_url.clone();
        let probe_arc = self.diagnostics.control_probe.clone();
        if let Ok(mut g) = probe_arc.lock() {
            *g = ControlProbeState::Checking;
        }
        let wake = ctx.clone();
        std::thread::spawn(move || {
            let result = probe_control_plane_tcp(&url);
            if let Ok(mut g) = probe_arc.lock() {
                *g = result;
            }
            wake.request_repaint();
        });
        self.push_log(
            LogLevel::Info,
            "ara::diag",
            "已触发本机与控制面连通性诊断",
            now,
        );
    }

    pub fn sanitize_shareable_text(input: &str) -> String {
        let mut out = String::with_capacity(input.len());
        let mut i = 0usize;
        let bytes = input.as_bytes();
        while i < bytes.len() {
            let rest = &input[i..];
            if let Some(prefix) = [
                ara_proto::passkey::PASSKEY_PREFIX,
                ara_proto::passkey::CREDENTIAL_PREFIX,
            ]
            .into_iter()
            .find(|s| rest.starts_with(s))
            {
                out.push_str(prefix);
                out.push_str("[redacted]");
                i += prefix.len();
                while i < bytes.len()
                    && (bytes[i].is_ascii_alphanumeric() || matches!(bytes[i], b'_' | b'-'))
                {
                    i += 1;
                }
                continue;
            }
            if rest.starts_with("https://") || rest.starts_with("http://") {
                out.push_str("[url-redacted]");
                while i < bytes.len() && !bytes[i].is_ascii_whitespace() {
                    i += 1;
                }
                continue;
            }
            if rest.starts_with("room_code=")
                && rest.len() >= 16
                && rest.as_bytes()[10..16].iter().all(u8::is_ascii_digit)
            {
                out.push_str("room_code=[redacted]");
                i += 16;
                continue;
            }
            if bytes.len() - i >= 9 && bytes[i..i + 9].eq_ignore_ascii_case(b"c:\\users\\") {
                out.push_str(&input[i..i + 9]);
                out.push_str("[user]");
                i += 9;
                while i < bytes.len()
                    && !bytes[i].is_ascii_whitespace()
                    && !matches!(bytes[i], b'\\' | b'/')
                {
                    i += 1;
                }
                continue;
            }
            if rest.starts_with("/home/") {
                out.push_str("/home/[user]");
                i += 6;
                while i < bytes.len() && !bytes[i].is_ascii_whitespace() && bytes[i] != b'/' {
                    i += 1;
                }
                continue;
            }
            let ch = rest.chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
        }
        out
    }

    pub fn format_diagnostics_report(&self) -> String {
        let probe = match self.diagnostics.probe_state() {
            ControlProbeState::Idle => "未检测".to_owned(),
            ControlProbeState::Checking => "检测中…".to_owned(),
            ControlProbeState::Reachable { rtt_ms, .. } => {
                format!("可达（[redacted]，TCP 建连 {rtt_ms} ms）")
            }
            ControlProbeState::Unreachable(_) => "不可达（details redacted）".to_owned(),
        };
        let (nat_text, _) = self.nat_path_summary();
        let probe_p99 = self
            .probe_p99_ms()
            .map_or_else(|| "未知".to_owned(), |ms| format!("{ms} ms"));
        let calibrated_lines = if let Some(m) = &self.metrics {
            let opt_ms =
                |v: Option<u32>| v.map_or_else(|| "未知".to_owned(), |n| format!("{n} ms"));
            let opt_ppm = |v: Option<u32>| {
                v.map_or_else(
                    || "未知".to_owned(),
                    |n| format!("{:.2}%", n as f64 / 10_000.0),
                )
            };
            let opt_rate = |v: Option<u64>| v.map_or_else(|| "未知".to_owned(), format_rate);
            format!(
                "节点 RTT 分布 (P50/P95/P99): {} / {} / {} (nodes={})\n\
                 探测 RTT (P50/P95/P99): {} / {} / {} (samples={}, timeouts={}, rate={})\n\
                 应用有效速率 (TX/RX): {} / {}\n\
                 隧道速率 (TX/RX): {} / {}\n\
                 线路速率 (TX/RX): {} / {}\n\
                 网卡速率 (TX/RX): {} / {}\n\
                 开销 (丢包字节/冗余/分片/封装/中继): {} / {} / {} / {} / {} B\n\
                 丢包 (传输/应用未交付/过期丢弃): {} / {} / {}\n",
                opt_ms(m.node_rtt_p50_ms),
                opt_ms(m.node_rtt_p95_ms),
                opt_ms(m.node_rtt_p99_ms),
                m.node_rtt_count,
                opt_ms(m.probe_rtt_p50_ms),
                opt_ms(m.probe_rtt_p95_ms),
                opt_ms(m.probe_rtt_p99_ms),
                m.probe_sample_count,
                m.probe_timeout_count,
                opt_ppm(m.probe_timeout_rate_ppm),
                format_rate(m.app_tx_bps),
                format_rate(m.app_rx_bps),
                format_rate(m.tunnel_tx_bps),
                format_rate(m.tunnel_rx_bps),
                format_rate(m.wire_tx_bps),
                format_rate(m.wire_rx_bps),
                opt_rate(m.nic_tx_bps),
                opt_rate(m.nic_rx_bps),
                m.retransmit_bytes,
                m.redundancy_bytes,
                m.fragment_overhead_bytes,
                m.encapsulation_overhead_bytes,
                m.relay_egress_bytes,
                opt_ppm(m.transport_loss_ppm),
                opt_ppm(m.app_undelivered_ppm),
                m.expired_drop_packets,
            )
        } else {
            String::new()
        };
        let report = format!(
            "=== Ara 网络诊断报告 ===\n\
             版本: v{}\n\
             运行模式: {}\n\
             连接状态: {}\n\
             守护进程 PID: {}\n\
             控制面地址: {}\n\
             控制面探测: {}\n\
             虚拟网卡(TUN)权限: {}\n\
             房间状态: {}\n\
             在线节点数: {}\n\
             NAT/路径评估: {}\n\
             当前探测 P99 延迟: {}\n\
             当前隧道上行速率: {}\n\
             {}\
             最近检测时间: {}\n",
            env!("CARGO_PKG_VERSION"),
            if self.is_demo_mode() {
                "演示模式"
            } else {
                "实机 C7 IPC"
            },
            self.scene.label(),
            if self.daemon_pid.is_some() {
                "[redacted]"
            } else {
                "未启动"
            },
            if self.control_url.trim().is_empty() {
                "未配置（单机模式）"
            } else {
                "[redacted]"
            },
            probe,
            if self.diagnostics.tun_elevated {
                "就绪（管理员权限）"
            } else {
                "缺少管理员权限（建议提权重启）"
            },
            if self.room_name.is_some() {
                "已加入（名称已脱敏）"
            } else {
                "未加入"
            },
            self.peers.len(),
            nat_text,
            probe_p99,
            format_rate(self.tx_bytes_per_sec),
            calibrated_lines,
            self.diagnostics.last_checked_label,
        );
        Self::sanitize_shareable_text(&report)
    }
}

pub(super) fn format_wall_clock_now() -> String {
    chrono::Local::now().format("%H:%M:%S").to_string()
}

pub(super) fn parse_host_port(url: &str) -> Result<String, &'static str> {
    let trimmed = url.trim();
    if trimmed.is_empty() {
        return Err("未配置控制面地址（单机模式）");
    }
    let parsed = url::Url::parse(trimmed).map_err(|_| "URL 格式无效")?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err("URL 格式无效");
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("URL 不允许包含用户信息");
    }
    let host = parsed.host_str().ok_or("缺少主机地址")?;
    let port = parsed.port_or_known_default().ok_or("端口格式无效")?;
    Ok(format!("{host}:{port}"))
}

fn probe_addrs_tcp(raw_addrs: &[std::net::SocketAddr]) -> ControlProbeState {
    const MAX_CONNECT_ADDRS: usize = 16;
    let mut addrs = Vec::new();
    for &a in raw_addrs {
        if !addrs.contains(&a) {
            addrs.push(a);
            if addrs.len() >= MAX_CONNECT_ADDRS {
                break;
            }
        }
    }
    if addrs.is_empty() {
        return ControlProbeState::Unreachable("未解析到可用 IP".to_owned());
    }
    let deadline = std::time::Instant::now() + Duration::from_millis(3000);
    let min_slice = Duration::from_millis(500);
    let max_slice = Duration::from_millis(1500);
    let mut last_err = None;
    for (idx, addr) in addrs.iter().copied().enumerate() {
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        if remaining.is_zero() {
            break;
        }
        let rem_addrs = addrs.len() - idx;
        let slice = if rem_addrs > 1 {
            remaining
                .checked_div(rem_addrs as u32)
                .unwrap_or(remaining)
                .clamp(min_slice, max_slice)
                .min(remaining)
        } else {
            remaining.min(max_slice)
        };
        let t0 = std::time::Instant::now();
        match TcpStream::connect_timeout(&addr, slice) {
            Ok(_) => {
                return ControlProbeState::Reachable {
                    rtt_ms: t0.elapsed().as_millis(),
                    addr: addr.to_string(),
                };
            }
            Err(e) => last_err = Some(format!("{addr} ({e})")),
        }
    }
    ControlProbeState::Unreachable(last_err.unwrap_or_else(|| "连接超时".to_owned()))
}

fn probe_control_plane_tcp(url: &str) -> ControlProbeState {
    let host_port = match parse_host_port(url) {
        Ok(hp) => hp,
        Err(msg) => return ControlProbeState::Unreachable(msg.to_owned()),
    };
    let Ok(addrs) = host_port.to_socket_addrs() else {
        return ControlProbeState::Unreachable(format!("DNS 解析失败：{host_port}"));
    };
    let list: Vec<std::net::SocketAddr> = addrs.collect();
    probe_addrs_tcp(&list)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    #[test]
    fn c16_probe_addrs_tcp_fails_over_to_reachable_address() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let live_addr = listener.local_addr().unwrap();
        let closed_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let closed_addr = closed_listener.local_addr().unwrap();
        drop(closed_listener);

        match probe_addrs_tcp(&[closed_addr, live_addr]) {
            ControlProbeState::Reachable { addr, .. } => assert_eq!(addr, live_addr.to_string()),
            other => panic!("expected Reachable, got {other:?}"),
        }
        assert!(matches!(
            probe_addrs_tcp(&[closed_addr]),
            ControlProbeState::Unreachable(_)
        ));
    }
}

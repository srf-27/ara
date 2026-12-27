//! Optional L3 TUN adapter bridge (`--enable-tun`) with anti-spoofing virtual IP checks
//! and graceful degradation to user-space mode when unprivileged or Wintun is unavailable.

use std::{
    io::ErrorKind,
    net::IpAddr,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    thread,
    time::{SystemTime, UNIX_EPOCH},
};

use ara_platform::{
    DesiredNetwork, DeviceGeneration, OsTunDevice, TunDevice,
    app_routing::{AppRoutingSession, normalize_app_paths},
};
use ara_proto::PacketBuffer;
use etherparse::SlicedPacket;
use ipnet::IpNet;
use tokio::sync::mpsc;

pub const TUN_MTU: u16 = 1350;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TunStatus {
    pub active: bool,
    pub address: Option<String>,
    pub detail: String,
}

impl TunStatus {
    pub fn disabled(address: Option<String>) -> Self {
        Self {
            active: false,
            address,
            detail: "用户态模式（未启用 TUN）".to_owned(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppRouteSummary {
    pub active: bool,
    pub app_paths: Vec<String>,
    pub detail: String,
}

impl AppRouteSummary {
    fn disabled(detail: impl Into<String>) -> Self {
        Self {
            active: false,
            app_paths: Vec::new(),
            detail: detail.into(),
        }
    }
}

struct AppRouteState {
    session: Option<AppRoutingSession>,
    summary: AppRouteSummary,
}

pub struct OptionalTunBridge {
    tun: Arc<OsTunDevice>,
    local_ip: IpAddr,
    last_inject_warn_sec: AtomicU64,
    app_routing: Mutex<AppRouteState>,
}

/// Extract `(src_ip, dst_ip)` from a raw L3 IPv4/IPv6 packet.
pub fn parse_ip_endpoints(raw: &[u8]) -> Option<(IpAddr, IpAddr)> {
    let pkt = SlicedPacket::from_ip(raw).ok()?;
    match pkt.net? {
        etherparse::NetSlice::Ipv4(v4) => {
            let h = v4.header();
            Some((
                IpAddr::V4(h.source_addr()),
                IpAddr::V4(h.destination_addr()),
            ))
        }
        etherparse::NetSlice::Ipv6(v6) => {
            let h = v6.header();
            Some((
                IpAddr::V6(h.source_addr()),
                IpAddr::V6(h.destination_addr()),
            ))
        }
        _ => None,
    }
}

impl OptionalTunBridge {
    /// Attempt to open an OS L3 TUN adapter bound to `local_vip`.
    /// Never fails daemon startup: returns `(None, TunStatus { active: false, ... })` on error.
    pub fn try_open(local_vip: &str) -> (Option<(Self, mpsc::Receiver<PacketBuffer>)>, TunStatus) {
        let Ok(local_ip) = local_vip.parse::<IpAddr>() else {
            return (
                None,
                TunStatus {
                    active: false,
                    address: Some(local_vip.to_owned()),
                    detail: "用户态模式（虚拟 IP 无效）".to_owned(),
                },
            );
        };
        let prefix = match local_ip {
            IpAddr::V4(v4) if v4.octets()[0] == 100 && (64..=127).contains(&v4.octets()[1]) => 10,
            IpAddr::V4(_) => 24,
            IpAddr::V6(_) => 64,
        };
        let Ok(net) = IpNet::new(local_ip, prefix) else {
            return (None, TunStatus::disabled(Some(local_vip.to_owned())));
        };
        let desired = DesiredNetwork {
            addresses: vec![net],
            routes: vec![],
            mtu: TUN_MTU,
            disable_offload: !cfg!(target_os = "linux"),
        };
        let dev = match OsTunDevice::open(Some("ara0"), &desired, DeviceGeneration::INITIAL) {
            Ok(d) => Arc::new(d),
            Err(err) => {
                return (
                    None,
                    TunStatus {
                        active: false,
                        address: Some(local_vip.to_owned()),
                        detail: format!("用户态模式（TUN 不可用：{err}）"),
                    },
                );
            }
        };
        let (tx, rx) = mpsc::channel(128);
        let reader = dev.clone();
        thread::Builder::new()
            .name("ara-tun-rx".to_owned())
            .spawn(move || {
                let mut batch: Vec<PacketBuffer> = (0..32).map(|_| PacketBuffer::new()).collect();
                loop {
                    match reader.recv_batch(&mut batch) {
                        Ok(n) => {
                            for slot in &mut batch[..n] {
                                let pkt = std::mem::take(slot);
                                if tx.blocking_send(pkt).is_err() {
                                    return;
                                }
                            }
                        }
                        Err(e)
                            if matches!(
                                e.kind(),
                                std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                            ) =>
                        {
                            continue;
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::Interrupted => return,
                        Err(e) => {
                            tracing::warn!(error = %e, "tun rx loop encountered unexpected error");
                            return;
                        }
                    }
                }
            })
            .ok();
        let status = TunStatus {
            active: true,
            address: Some(local_vip.to_owned()),
            detail: format!("L3 TUN 已启用 (ara0, MTU {TUN_MTU})"),
        };
        (
            Some((
                Self {
                    tun: dev,
                    local_ip,
                    last_inject_warn_sec: AtomicU64::new(0),
                    app_routing: Mutex::new(AppRouteState {
                        session: None,
                        summary: AppRouteSummary::disabled("未启用按程序路由"),
                    }),
                },
                rx,
            )),
            status,
        )
    }

    pub fn mtu(&self) -> u16 {
        self.tun.mtu()
    }

    pub fn local_ip(&self) -> IpAddr {
        self.local_ip
    }

    /// Apply or tear down OS-level per-process forced routing for `app_paths` on this TUN device.
    ///
    /// Never panics and degrades gracefully when unprivileged (Administrator / `CAP_NET_ADMIN`).
    pub fn apply_app_routes(&self, enabled: bool, app_paths: &[String]) -> AppRouteSummary {
        let mut state = self.app_routing.lock().unwrap_or_else(|e| e.into_inner());

        if !enabled || app_paths.is_empty() {
            state.session = None;
            state.summary = AppRouteSummary::disabled(if !enabled {
                "未启用按程序路由"
            } else {
                "未选择需要强制路由的程序"
            });
            return state.summary.clone();
        }

        let normalized = match normalize_app_paths(app_paths) {
            Ok(paths) => paths,
            Err(err) => {
                return AppRouteSummary {
                    active: false,
                    app_paths: app_paths.to_vec(),
                    detail: format!("按程序路由路径无效，原设置不变：{err}"),
                };
            }
        };

        if let Some(existing) = &state.session
            && existing.app_paths() == normalized.as_slice()
        {
            return AppRouteSummary {
                active: true,
                app_paths: existing.app_path_strings(),
                detail: existing.summary_detail(),
            };
        }

        let previous = state
            .session
            .as_ref()
            .map(AppRoutingSession::app_path_strings);
        // Tear down any previous session before installing the updated set.
        state.session = None;

        let normalized_strings: Vec<String> = normalized
            .iter()
            .map(|p| p.to_string_lossy().into_owned())
            .collect();

        match AppRoutingSession::for_tun_device(&self.tun, self.local_ip, app_paths) {
            Ok(session) => {
                let summary = AppRouteSummary {
                    active: true,
                    app_paths: session.app_path_strings(),
                    detail: session.summary_detail(),
                };
                state.summary = summary.clone();
                state.session = Some(session);
                summary
            }
            Err(err) => {
                tracing::warn!(error = %err, "failed to apply OS per-app routing; degrading gracefully");
                let mut detail = match err.kind() {
                    ErrorKind::PermissionDenied => {
                        format!("按程序路由需要管理员/CAP_NET_ADMIN 权限（已降级）：{err}")
                    }
                    ErrorKind::Unsupported => format!("当前平台不支持按程序路由：{err}"),
                    _ => format!("按程序路由未能启用（已降级）：{err}"),
                };
                if let Some(paths) = previous {
                    match AppRoutingSession::for_tun_device(&self.tun, self.local_ip, &paths) {
                        Ok(session) => {
                            state.session = Some(session);
                            detail.push_str("。已恢复原设置");
                            return AppRouteSummary {
                                active: false,
                                app_paths: normalized_strings,
                                detail,
                            };
                        }
                        Err(rollback) => {
                            tracing::error!(%rollback,"failed to restore prior app routing rules");
                            detail.push_str("。恢复原设置失败，路由已关闭");
                        }
                    }
                }
                let summary = AppRouteSummary {
                    active: false,
                    app_paths: normalized_strings,
                    detail,
                };
                state.summary = summary.clone();
                summary
            }
        }
    }

    pub fn app_route_status(&self) -> AppRouteSummary {
        self.app_routing
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .summary
            .clone()
    }

    /// Inject a verified remote IP packet into the local TUN device.
    /// Drops spoofed packets whose source != `expected_src` or destination != `self.local_ip`.
    pub fn write_from_peer(&self, expected_src: IpAddr, payload: &[u8]) {
        if payload.is_empty() || payload.len() > usize::from(self.tun.mtu().max(TUN_MTU)) {
            return;
        }
        let Some((src, dst)) = parse_ip_endpoints(payload) else {
            return;
        };
        if src != expected_src || dst != self.local_ip {
            return;
        }
        let pkt = PacketBuffer::copy_from_slice(payload);
        if let Err(err) = self.tun.send_batch(&[pkt]) {
            metrics::counter!("ara_tun_rx_inject_errors_total").increment(1);
            let now_sec = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.as_secs());
            let prev = self.last_inject_warn_sec.load(Ordering::Relaxed);
            if now_sec > prev
                && self
                    .last_inject_warn_sec
                    .compare_exchange(prev, now_sec, Ordering::Relaxed, Ordering::Relaxed)
                    .is_ok()
            {
                tracing::warn!(error = %err, len = payload.len(), "failed to inject packet into TUN");
            }
        }
    }
}

impl Drop for OptionalTunBridge {
    fn drop(&mut self) {
        if let Ok(state) = self.app_routing.get_mut() {
            state.session = None;
        }
        let _ = self.tun.interrupt();
    }
}

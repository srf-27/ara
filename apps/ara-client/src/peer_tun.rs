//! Optional L3 TUN adapter bridge (`--enable-tun`) with anti-spoofing virtual IP checks
//! and graceful degradation to user-space mode when unprivileged or Wintun is unavailable.

use std::{
    io::ErrorKind,
    net::{IpAddr, Ipv4Addr},
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    thread,
    time::{Instant, SystemTime, UNIX_EPOCH},
};

use ara_platform::{
    DesiredNetwork, DeviceGeneration, OsTunDevice, TunDevice,
    app_routing::{AppRouteMode, AppRoutingSession, normalize_app_entries},
};
use ara_proto::PacketBuffer;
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

/// Result of attempting to apply an app-routing policy against the OS TUN device.
/// `summary.active` reflects whether the *requested* non-Off policy succeeded, while
/// `os_active` reflects the actual ground-truth OS state currently installed (new policy,
/// preserved/rolled-back prior policy, or `None` if OS routes are now Off).
#[derive(Debug, Clone)]
pub struct AppRouteApplyOutcome {
    pub summary: AppRouteSummary,
    pub os_active: Option<(
        crate::windows_bypass::AppRoutePolicyConfig,
        Option<(u32, Ipv4Addr)>,
    )>,
}

struct AppRouteState {
    session: Option<AppRoutingSession>,
    #[cfg(windows)]
    win_routes: Option<ara_platform::app_routing::windows_routes::WindowsRouteSession>,
    active_policy: Option<crate::windows_bypass::AppRoutePolicyConfig>,
    phys_uplink: Option<(u32, Ipv4Addr)>,
    summary: AppRouteSummary,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TunConfig {
    pub network_id: [u8; 16],
    pub local_ip: IpAddr,
    pub subnet_cidr: Option<IpNet>,
    pub peer_ips: Vec<IpAddr>,
    pub exclude_addrs: Vec<IpAddr>,
    pub disable_offload: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TunKey {
    pub network_id: [u8; 16],
    pub local_ip: IpAddr,
    pub subnet_cidr: Option<IpNet>,
    pub host_route_ips: Vec<IpAddr>,
    pub disable_offload: bool,
}

impl TunConfig {
    pub fn key(&self) -> TunKey {
        let mut host_route_ips = if self.subnet_cidr.is_none() {
            self.peer_ips
                .iter()
                .copied()
                .filter(|ip| ip.is_ipv4() == self.local_ip.is_ipv4() && *ip != self.local_ip)
                .collect()
        } else {
            Vec::new()
        };
        host_route_ips.sort();
        host_route_ips.dedup();
        TunKey {
            network_id: self.network_id,
            local_ip: self.local_ip,
            subnet_cidr: self.subnet_cidr,
            host_route_ips,
            disable_offload: self.disable_offload,
        }
    }
}

pub fn ipnets_overlap(a: IpNet, b: IpNet) -> bool {
    a.contains(&b.network()) || b.contains(&a.network())
}

/// Detect overlap against non-Ara local interface subnets or control/relay endpoint IPs.
pub fn detect_subnet_conflict(
    target: IpNet,
    local_prefixes: &[IpNet],
    exclude_addrs: &[IpAddr],
) -> Option<String> {
    for &existing in local_prefixes {
        if existing.prefix_len() > 0 && ipnets_overlap(target, existing) {
            return Some(format!("本机/其他隧道网段 {existing}"));
        }
    }
    for &addr in exclude_addrs {
        if !addr.is_loopback() && target.contains(&addr) {
            return Some(format!("控制面或中继地址 {addr}"));
        }
    }
    None
}

#[cfg(target_os = "linux")]
pub(crate) fn host_interface_prefixes(exclude_iface: &str) -> Vec<IpNet> {
    let mut out = Vec::new();
    let Ok(txt) = std::fs::read_to_string("/proc/net/route") else {
        return out;
    };
    for line in txt.lines().skip(1) {
        let mut cols = line.split_whitespace();
        let (Some(iface), Some(dest_hex), _, _, _, _, _, Some(mask_hex)) = (
            cols.next(),
            cols.next(),
            cols.next(),
            cols.next(),
            cols.next(),
            cols.next(),
            cols.next(),
            cols.next(),
        ) else {
            continue;
        };
        if iface == exclude_iface || iface == "lo" {
            continue;
        }
        let (Ok(dest_le), Ok(mask_le)) = (
            u32::from_str_radix(dest_hex, 16),
            u32::from_str_radix(mask_hex, 16),
        ) else {
            continue;
        };
        if mask_le == 0 {
            continue;
        }
        let dest = Ipv4Addr::from(dest_le.swap_bytes());
        let mask = mask_le.swap_bytes();
        let prefix = mask.count_ones() as u8;
        if let Ok(net) = ipnet::Ipv4Net::new(dest, prefix) {
            out.push(IpNet::V4(net.trunc()));
        }
    }
    out
}

#[cfg(windows)]
pub(crate) fn host_interface_prefixes(exclude_iface: &str) -> Vec<IpNet> {
    ara_platform::host_interface_prefixes(exclude_iface)
}

#[cfg(not(any(target_os = "linux", windows)))]
pub(crate) fn host_interface_prefixes(_exclude_iface: &str) -> Vec<IpNet> {
    Vec::new()
}

pub struct OptionalTunBridge {
    tun: Arc<OsTunDevice>,
    local_ip: IpAddr,
    subnet_cidr: Option<IpNet>,
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    lan_routes: Vec<IpNet>,
    directed_broadcast_v4: Option<Ipv4Addr>,
    last_inject_warn_sec: AtomicU64,
    app_routing: Mutex<AppRouteState>,
}

/// Extract `(src_ip, dst_ip)` from a raw L3 IPv4/IPv6 packet without full slice parsing.
pub fn parse_ip_endpoints(raw: &[u8]) -> Option<(IpAddr, IpAddr)> {
    let first = *raw.first()?;
    match first >> 4 {
        4 => {
            if raw.len() < 20 {
                return None;
            }
            let ihl = usize::from(first & 0x0f) * 4;
            let total_len = usize::from(u16::from_be_bytes([raw[2], raw[3]]));
            if ihl < 20 || total_len < ihl || total_len > raw.len() {
                return None;
            }
            Some((
                IpAddr::V4(Ipv4Addr::new(raw[12], raw[13], raw[14], raw[15])),
                IpAddr::V4(Ipv4Addr::new(raw[16], raw[17], raw[18], raw[19])),
            ))
        }
        6 => {
            if raw.len() < 40 {
                return None;
            }
            let payload_len = usize::from(u16::from_be_bytes([raw[4], raw[5]]));
            if 40usize.saturating_add(payload_len) > raw.len() {
                return None;
            }
            let src: [u8; 16] = raw[8..24].try_into().ok()?;
            let dst: [u8; 16] = raw[24..40].try_into().ok()?;
            Some((
                IpAddr::V6(std::net::Ipv6Addr::from(src)),
                IpAddr::V6(std::net::Ipv6Addr::from(dst)),
            ))
        }
        _ => None,
    }
}

pub type TunRxBatch = (Instant, Vec<PacketBuffer>);

impl OptionalTunBridge {
    /// Attempt to open an OS L3 TUN adapter bound to `local_vip` using a safe host prefix.
    /// Never fails daemon startup: returns `(None, TunStatus { active: false, ... })` on error.
    pub fn try_open(local_vip: &str) -> (Option<(Self, mpsc::Receiver<TunRxBatch>)>, TunStatus) {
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
        Self::try_open_with_config(&TunConfig {
            network_id: [0u8; 16],
            local_ip,
            subnet_cidr: None,
            peer_ips: Vec::new(),
            exclude_addrs: Vec::new(),
            disable_offload: false,
        })
    }

    /// Open an OS L3 TUN adapter scoped strictly to the signed room `subnet_cidr`, or
    /// `/32`/`/128` host routes for signed peers when connected to a legacy snapshot.
    pub fn try_open_with_config(
        cfg: &TunConfig,
    ) -> (Option<(Self, mpsc::Receiver<TunRxBatch>)>, TunStatus) {
        let local_ip = cfg.local_ip;
        let local_vip = local_ip.to_string();
        let (addr_net, routes, directed_broadcast_v4, mode_note) = match cfg.subnet_cidr {
            Some(subnet) => {
                if matches!(subnet, IpNet::V4(_)) != local_ip.is_ipv4()
                    || !subnet.contains(&local_ip)
                {
                    return (
                        None,
                        TunStatus {
                            active: false,
                            address: Some(local_vip),
                            detail: format!("用户态模式（房间网段 {subnet} 与本机 VIP 不匹配）"),
                        },
                    );
                }
                let local_prefixes = host_interface_prefixes("ara0");
                if let Some(reason) =
                    detect_subnet_conflict(subnet, &local_prefixes, &cfg.exclude_addrs)
                {
                    return (
                        None,
                        TunStatus {
                            active: false,
                            address: Some(local_vip),
                            detail: format!(
                                "网段冲突（{subnet} 与{reason}重叠），已保留用户态连接，请更换房间网段"
                            ),
                        },
                    );
                }
                let Ok(net) = IpNet::new(local_ip, subnet.prefix_len()) else {
                    return (None, TunStatus::disabled(Some(local_vip)));
                };
                let bcast = match subnet {
                    IpNet::V4(v4) if v4.prefix_len() < 31 => Some(v4.broadcast()),
                    _ => None,
                };
                (net, Vec::new(), bcast, format!("{subnet}"))
            }
            None => {
                let host_pfx = if local_ip.is_ipv4() { 32 } else { 128 };
                let Ok(net) = IpNet::new(local_ip, host_pfx) else {
                    return (None, TunStatus::disabled(Some(local_vip)));
                };
                let mut host_routes = Vec::new();
                for &peer_ip in &cfg.peer_ips {
                    if peer_ip.is_ipv4() == local_ip.is_ipv4()
                        && peer_ip != local_ip
                        && let Ok(r) = IpNet::new(peer_ip, host_pfx)
                        && !host_routes.contains(&r)
                    {
                        host_routes.push(r);
                    }
                }
                (
                    net,
                    host_routes,
                    None,
                    format!("兼容主机路由 /{host_pfx}，建议升级控制面"),
                )
            }
        };
        let desired = DesiredNetwork {
            addresses: vec![addr_net],
            routes,
            mtu: TUN_MTU,
            disable_offload: cfg.disable_offload,
        };
        let dev = match OsTunDevice::open(Some("ara0"), &desired, DeviceGeneration::INITIAL) {
            Ok(d) => Arc::new(d),
            Err(err) => {
                return (
                    None,
                    TunStatus {
                        active: false,
                        address: Some(local_vip),
                        detail: format!("用户态模式（TUN 不可用：{err}）"),
                    },
                );
            }
        };
        let offload_label = if dev.offload_active() {
            "offload=on"
        } else {
            "offload=off"
        };
        let (tx, rx) = mpsc::channel(4);
        let reader = dev.clone();
        if let Err(err) = thread::Builder::new()
            .name("ara-tun-rx".to_owned())
            .spawn(move || {
                let batch_cap = if cfg!(target_os = "linux") { 64 } else { 32 };
                let mut batch: Vec<PacketBuffer> =
                    (0..batch_cap).map(|_| PacketBuffer::new()).collect();
                loop {
                    match reader.recv_batch(&mut batch) {
                        Ok(n) if n > 0 => {
                            let rx_at = Instant::now();
                            let mut pkts = Vec::with_capacity(n);
                            for slot in &mut batch[..n] {
                                pkts.push(std::mem::take(slot));
                            }
                            if tx.blocking_send((rx_at, pkts)).is_err() {
                                return;
                            }
                        }
                        Ok(_) => continue,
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
        {
            return (
                None,
                TunStatus {
                    active: false,
                    address: Some(local_vip),
                    detail: format!("用户态模式（TUN 读取线程启动失败：{err}）"),
                },
            );
        }
        let lan_routes = match cfg.subnet_cidr {
            Some(subnet) => vec![subnet],
            None => desired.routes.clone(),
        };
        let status = TunStatus {
            active: true,
            address: Some(local_vip),
            detail: format!("L3 TUN 已启用 (ara0, {mode_note}, MTU {TUN_MTU}, {offload_label})"),
        };
        (
            Some((
                Self {
                    tun: dev,
                    local_ip,
                    subnet_cidr: cfg.subnet_cidr,
                    lan_routes,
                    directed_broadcast_v4,
                    last_inject_warn_sec: AtomicU64::new(0),
                    app_routing: Mutex::new(AppRouteState {
                        session: None,
                        #[cfg(windows)]
                        win_routes: None,
                        active_policy: None,
                        phys_uplink: None,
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

    pub fn disable_offload_effective(&self) -> bool {
        !self.tun.offload_active()
    }

    pub fn local_ip(&self) -> IpAddr {
        self.local_ip
    }

    pub fn subnet_cidr(&self) -> Option<IpNet> {
        self.subnet_cidr
    }

    pub fn directed_broadcast_v4(&self) -> Option<Ipv4Addr> {
        self.directed_broadcast_v4
    }

    pub fn teardown_routes(&self) {
        let mut state = self.app_routing.lock().unwrap_or_else(|e| e.into_inner());
        state.session = None;
        #[cfg(windows)]
        {
            state.win_routes = None;
        }
        state.active_policy = None;
        state.phys_uplink = None;
        state.summary = AppRouteSummary::disabled("未启用按程序路由");
        let _ = self.tun.interrupt();
    }

    /// Apply or tear down OS-level per-process forced routing for `app_paths` on this TUN device.
    ///
    /// Never panics and degrades gracefully when unprivileged (Administrator / `CAP_NET_ADMIN`).
    pub fn apply_app_routes(&self, enabled: bool, app_paths: &[String]) -> AppRouteSummary {
        let mode = if enabled && !app_paths.is_empty() {
            AppRouteMode::LanOnly
        } else {
            AppRouteMode::Off
        };
        self.apply_app_route_policy(
            &crate::windows_bypass::AppRoutePolicyConfig {
                mode,
                app_paths: app_paths.to_vec(),
                exit_peer_id: None,
                dns_via_exit: false,
            },
            &[],
        )
        .summary
    }

    /// Apply zero-cert Wintun route policy (Windows) or cgroup v2 + fwmark routing (Linux).
    pub fn apply_app_route_policy(
        &self,
        policy: &crate::windows_bypass::AppRoutePolicyConfig,
        bypass_ips: &[IpAddr],
    ) -> AppRouteApplyOutcome {
        let mut state = self.app_routing.lock().unwrap_or_else(|e| e.into_inner());
        let current_os_active = |s: &AppRouteState| {
            s.active_policy.clone().map(|p| (p, s.phys_uplink))
        };

        if policy.mode == AppRouteMode::Off {
            state.session = None;
            #[cfg(windows)]
            {
                state.win_routes = None;
            }
            state.active_policy = None;
            state.phys_uplink = None;
            state.summary = AppRouteSummary::disabled("未启用按程序路由");
            return AppRouteApplyOutcome {
                summary: state.summary.clone(),
                os_active: None,
            };
        }

        #[cfg(not(windows))]
        if policy.mode == AppRouteMode::PreferExit {
            let os_active = current_os_active(&state);
            return AppRouteApplyOutcome {
                summary: AppRouteSummary {
                    active: false,
                    app_paths: policy.app_paths.clone(),
                    detail: "Linux 不支持 PreferExit（仅 Windows 支持），请改用 StrictExit 或 LanOnly；原设置不变".to_owned(),
                },
                os_active,
            };
        }

        let normalized = if policy.app_paths.is_empty() {
            if cfg!(windows) && policy.mode == AppRouteMode::LanOnly {
                Vec::new()
            } else {
                let os_active = current_os_active(&state);
                return AppRouteApplyOutcome {
                    summary: AppRouteSummary::disabled("未选择需要优先路由的程序或文件夹"),
                    os_active,
                };
            }
        } else {
            let norm_res = if cfg!(windows) {
                normalize_app_entries(&policy.app_paths)
            } else {
                ara_platform::app_routing::normalize_app_paths(&policy.app_paths)
            };
            match norm_res {
                Ok(paths) => paths,
                Err(err) => {
                    let os_active = current_os_active(&state);
                    return AppRouteApplyOutcome {
                        summary: AppRouteSummary {
                            active: false,
                            app_paths: policy.app_paths.clone(),
                            detail: format!("按程序路由路径无效，原设置不变：{err}"),
                        },
                        os_active,
                    };
                }
            }
        };
        let normalized_strings: Vec<String> = normalized
            .iter()
            .map(|p| p.to_string_lossy().into_owned())
            .collect();

        let mut normalized_policy = policy.clone();
        normalized_policy.app_paths = normalized_strings.clone();

        #[cfg(windows)]
        {
            let _ = bypass_ips;
            let prev_policy = state.active_policy.clone();
            state.session = None;
            state.win_routes = None;
            state.active_policy = None;
            state.phys_uplink = None;

            let install_win = |pol: &crate::windows_bypass::AppRoutePolicyConfig| {
                match pol.mode {
                    AppRouteMode::LanOnly => {
                        ara_platform::app_routing::windows_routes::WindowsRouteSession::install_lan_only(&self.tun)
                            .map(|routes| (
                                routes,
                                None,
                                "已启用仅局域网优先（动态降低 ara0 跃点，不影响公网与 DNS，无需付费证书）".to_owned(),
                            ))
                    }
                    AppRouteMode::PreferExit | AppRouteMode::StrictExit => {
                        ara_platform::app_routing::windows_routes::WindowsRouteSession::install_split_default(
                            &self.tun,
                            pol.dns_via_exit,
                        )
                        .map(|(routes, uplink)| {
                            let mode_label = if pol.mode == AppRouteMode::StrictExit {
                                "严格出口"
                            } else {
                                "优先出口"
                            };
                            (
                                routes,
                                Some((uplink.if_index, uplink.local_v4)),
                                format!(
                                    "已启用按应用 {mode_label}（{} 个条目，物理出口 if#{}，仅覆盖 IPv4 默认路由与 IPv4 DNS（不接管 IPv6），无需付费证书）",
                                    pol.app_paths.len(),
                                    uplink.if_index
                                ),
                            )
                        })
                    }
                    AppRouteMode::Off => unreachable!(),
                }
            };

            match install_win(&normalized_policy) {
                Ok((routes, phys_uplink, detail)) => {
                    let summary = AppRouteSummary {
                        active: true,
                        app_paths: normalized_strings,
                        detail,
                    };
                    state.win_routes = Some(routes);
                    state.active_policy = Some(normalized_policy.clone());
                    state.phys_uplink = phys_uplink;
                    state.summary = summary.clone();
                    AppRouteApplyOutcome {
                        summary,
                        os_active: Some((normalized_policy, phys_uplink)),
                    }
                }
                Err(err) => {
                    tracing::warn!(error = %err, "failed to apply Windows app route policy");
                    let mut detail = if policy.mode == AppRouteMode::LanOnly {
                        format!("局域网优先设置失败（需要管理员权限）：{err}")
                    } else {
                        format!("按应用出口路由启用失败（需要管理员权限）：{err}")
                    };
                    if let Some(prev) = prev_policy {
                        match install_win(&prev) {
                            Ok((rb_routes, rb_phys, rb_detail)) => {
                                state.win_routes = Some(rb_routes);
                                state.active_policy = Some(prev.clone());
                                state.phys_uplink = rb_phys;
                                state.summary = AppRouteSummary {
                                    active: true,
                                    app_paths: prev.app_paths.clone(),
                                    detail: rb_detail,
                                };
                                detail.push_str("。已恢复原设置");
                                return AppRouteApplyOutcome {
                                    summary: AppRouteSummary {
                                        active: false,
                                        app_paths: normalized_strings,
                                        detail,
                                    },
                                    os_active: Some((prev, rb_phys)),
                                };
                            }
                            Err(rb_err) => {
                                tracing::error!(error = %rb_err, "failed to restore prior Windows app routing policy");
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
                    AppRouteApplyOutcome {
                        summary,
                        os_active: None,
                    }
                }
            }
        }

        #[cfg(not(windows))]
        {
            let _ = bypass_ips;
            if policy.mode == AppRouteMode::LanOnly && self.lan_routes.is_empty() {
                let os_active = current_os_active(&state);
                return AppRouteApplyOutcome {
                    summary: AppRouteSummary {
                        active: false,
                        app_paths: normalized_strings,
                        detail: "Linux 仅局域网模式需要至少一个房间路由网段；原设置不变".to_owned(),
                    },
                    os_active,
                };
            }
            if let Some(existing) = &state.session
                && existing.app_paths() == normalized.as_slice()
                && existing.mode() == policy.mode
                && existing.dns_via_exit() == policy.dns_via_exit
                && existing.lan_routes() == self.lan_routes.as_slice()
            {
                let summary = AppRouteSummary {
                    active: true,
                    app_paths: existing.app_path_strings(),
                    detail: existing.summary_detail(),
                };
                return AppRouteApplyOutcome {
                    summary,
                    os_active: current_os_active(&state),
                };
            }

            let previous = state.active_policy.clone();
            state.session = None;
            state.active_policy = None;
            state.phys_uplink = None;

            match AppRoutingSession::for_tun_device_with_policy(
                &self.tun,
                self.local_ip,
                &policy.app_paths,
                policy.mode,
                policy.dns_via_exit,
                self.lan_routes.clone(),
            ) {
                Ok(session) => {
                    let summary = AppRouteSummary {
                        active: true,
                        app_paths: session.app_path_strings(),
                        detail: session.summary_detail(),
                    };
                    normalized_policy.app_paths = summary.app_paths.clone();
                    state.summary = summary.clone();
                    state.session = Some(session);
                    state.active_policy = Some(normalized_policy.clone());
                    AppRouteApplyOutcome {
                        summary,
                        os_active: Some((normalized_policy, None)),
                    }
                }
                Err(err) => {
                    tracing::warn!(error = %err, "failed to apply OS per-app routing; degrading gracefully");
                    let mut detail = match err.kind() {
                        ErrorKind::PermissionDenied => {
                            format!("按程序路由需要管理员/CAP_NET_ADMIN 权限（已降级）：{err}")
                        }
                        ErrorKind::AddrInUse => format!("已有其他 Ara 实例占用按程序路由：{err}"),
                        ErrorKind::Unsupported => format!("当前平台不支持按程序路由：{err}"),
                        _ => format!("按程序路由未能启用（已降级）：{err}"),
                    };
                    if let Some(prev) = previous {
                        match AppRoutingSession::for_tun_device_with_policy(
                            &self.tun,
                            self.local_ip,
                            &prev.app_paths,
                            prev.mode,
                            prev.dns_via_exit,
                            self.lan_routes.clone(),
                        ) {
                            Ok(session) => {
                                state.summary = AppRouteSummary {
                                    active: true,
                                    app_paths: session.app_path_strings(),
                                    detail: session.summary_detail(),
                                };
                                state.session = Some(session);
                                state.active_policy = Some(prev.clone());
                                detail.push_str("。已恢复原设置");
                                return AppRouteApplyOutcome {
                                    summary: AppRouteSummary {
                                        active: false,
                                        app_paths: normalized_strings,
                                        detail,
                                    },
                                    os_active: Some((prev, None)),
                                };
                            }
                            Err(rollback) => {
                                tracing::error!(%rollback, "failed to restore prior app routing rules");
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
                    AppRouteApplyOutcome {
                        summary,
                        os_active: None,
                    }
                }
            }
        }
    }

    pub fn active_app_route_paths(&self) -> Vec<String> {
        let state = self.app_routing.lock().unwrap_or_else(|e| e.into_inner());
        if state.summary.active {
            state.summary.app_paths.clone()
        } else {
            Vec::new()
        }
    }

    pub fn app_route_status(&self) -> AppRouteSummary {
        self.app_routing
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .summary
            .clone()
    }

    /// Inject a verified remote IP packet into the local TUN device without copying.
    pub fn write_packet_from_peer(
        &self,
        expected_src: IpAddr,
        pkt: PacketBuffer,
    ) -> TunWriteOutcome {
        self.write_batch_from_peer(expected_src, &[pkt])
    }

    /// Inject a batch of verified remote IP packets into the local TUN device.
    /// Drops spoofed packets whose source != `expected_src` or destination != `self.local_ip`.
    pub fn write_batch_from_peer(
        &self,
        expected_src: IpAddr,
        pkts: &[PacketBuffer],
    ) -> TunWriteOutcome {
        if pkts.is_empty() {
            return TunWriteOutcome::default();
        }
        let max_len = usize::from(self.tun.mtu().max(TUN_MTU));
        let mut valid: Vec<PacketBuffer> = Vec::with_capacity(pkts.len());
        for pkt in pkts {
            if pkt.is_empty() || pkt.len() > max_len {
                continue;
            }
            let Some((src, dst)) = parse_ip_endpoints(pkt) else {
                continue;
            };
            if src != expected_src || dst != self.local_ip {
                continue;
            }
            valid.push(pkt.clone());
        }
        if valid.is_empty() {
            return TunWriteOutcome::default();
        }
        let (outcome, last_err) =
            inject_batch_with_retry(&valid, |slice| self.tun.send_batch(slice));
        if outcome.dropped_packets > 0 {
            metrics::counter!("ara_tun_rx_inject_errors_total").increment(outcome.dropped_packets);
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
                let err_detail = last_err
                    .as_ref()
                    .map_or_else(|| "short write".to_owned(), ToString::to_string);
                tracing::warn!(
                    error = %err_detail,
                    written = outcome.written_packets,
                    dropped = outcome.dropped_packets,
                    "failed to inject full packet batch into TUN"
                );
            }
        }
        outcome
    }

    /// Inject a verified remote IP packet slice into the local TUN device.
    pub fn write_from_peer(&self, expected_src: IpAddr, payload: &[u8]) {
        if payload.is_empty() || payload.len() > usize::from(self.tun.mtu().max(TUN_MTU)) {
            return;
        }
        let _ = self.write_packet_from_peer(expected_src, PacketBuffer::copy_from_slice(payload));
    }

    /// Inject one allowlisted IPv4 UDP LAN discovery packet without relaxing unicast checks.
    pub fn write_lan_discovery_from_peer(
        &self,
        expected_src: std::net::Ipv4Addr,
        pkt: PacketBuffer,
    ) {
        self.write_lan_discovery_from_peer_with_config(
            expected_src,
            pkt,
            &crate::lan_discovery::LanDiscoveryConfig::default(),
        );
    }

    pub fn write_lan_discovery_from_peer_with_config(
        &self,
        expected_src: std::net::Ipv4Addr,
        pkt: PacketBuffer,
        cfg: &crate::lan_discovery::LanDiscoveryConfig,
    ) {
        let max_len = usize::from(self.tun.mtu().max(TUN_MTU))
            .min(crate::lan_discovery::LAN_DISCOVERY_MAX_IP_BYTES);
        if pkt.is_empty() || pkt.len() > max_len {
            return;
        }
        if crate::lan_discovery::validate_lan_discovery_ipv4_with_config(
            &pkt,
            expected_src,
            self.directed_broadcast_v4,
            cfg,
        )
        .is_none()
        {
            return;
        }
        match self.tun.send_batch(&[pkt]) {
            Ok(n) if n > 0 => {}
            Ok(_) => {
                metrics::counter!("ara_tun_rx_inject_errors_total").increment(1);
                tracing::debug!("LAN discovery packet TUN write returned 0");
            }
            Err(err) => {
                metrics::counter!("ara_tun_rx_inject_errors_total").increment(1);
                tracing::debug!(error = %err, "failed to inject LAN discovery packet into TUN");
            }
        }
    }

    /// Inject one exit-node UDP reply synthesized as a valid L3 IP+UDP packet addressed to `self.local_ip`.
    pub fn write_exit_udp_packet(
        &self,
        src: std::net::SocketAddr,
        dst_port: u16,
        payload: &[u8],
    ) -> TunWriteOutcome {
        let Some(pkt) = crate::exit_nat::build_udp_ip_packet(
            src,
            std::net::SocketAddr::new(self.local_ip, dst_port),
            payload,
        ) else {
            return TunWriteOutcome::default();
        };
        if pkt.len() > usize::from(self.tun.mtu().max(TUN_MTU)) {
            return TunWriteOutcome::default();
        }
        let (outcome, _) = inject_batch_with_retry(&[pkt], |slice| self.tun.send_batch(slice));
        outcome
    }

    /// Inject locally synthesized `smoltcp` proxy reply packets (for active Exit/DirectBypass TCP flows).
    /// Only allows packets addressed to `self.local_ip`.
    pub fn write_local_proxy_batch(&self, pkts: &[PacketBuffer]) -> TunWriteOutcome {
        if pkts.is_empty() {
            return TunWriteOutcome::default();
        }
        let max_len = usize::from(self.tun.mtu().max(TUN_MTU));
        let valid: Vec<PacketBuffer> = pkts
            .iter()
            .filter(|pkt| {
                !pkt.is_empty()
                    && pkt.len() <= max_len
                    && parse_ip_endpoints(pkt).is_some_and(|(_, dst)| dst == self.local_ip)
            })
            .cloned()
            .collect();
        if valid.is_empty() {
            return TunWriteOutcome::default();
        }
        let (outcome, _) = inject_batch_with_retry(&valid, |slice| self.tun.send_batch(slice));
        outcome
    }

    pub fn tun_device(&self) -> &Arc<OsTunDevice> {
        &self.tun
    }
}

const MAX_TUN_WRITE_RETRIES: usize = 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct TunWriteOutcome {
    pub written_packets: u64,
    pub written_bytes: usize,
    pub dropped_packets: u64,
}

/// Retry only the unwritten suffix after partial writes or transient `Interrupted`/`WouldBlock`.
pub(crate) fn inject_batch_with_retry<F>(
    valid: &[PacketBuffer],
    mut send_fn: F,
) -> (TunWriteOutcome, Option<std::io::Error>)
where
    F: FnMut(&[PacketBuffer]) -> std::io::Result<usize>,
{
    let mut offset = 0usize;
    let mut retries = 0usize;
    let mut outcome = TunWriteOutcome::default();
    let mut last_err = None;
    while offset < valid.len() {
        match send_fn(&valid[offset..]) {
            Ok(n) if n > 0 => {
                let step = n.min(valid.len() - offset);
                outcome.written_packets = outcome.written_packets.saturating_add(step as u64);
                for pkt in &valid[offset..offset + step] {
                    outcome.written_bytes = outcome.written_bytes.saturating_add(pkt.len());
                }
                offset += step;
                if offset < valid.len() {
                    retries += 1;
                    if retries > MAX_TUN_WRITE_RETRIES {
                        break;
                    }
                }
            }
            Ok(_) => {
                retries += 1;
                if retries > MAX_TUN_WRITE_RETRIES {
                    break;
                }
            }
            Err(e) if matches!(e.kind(), ErrorKind::Interrupted | ErrorKind::WouldBlock) => {
                last_err = Some(e);
                retries += 1;
                if retries > MAX_TUN_WRITE_RETRIES {
                    break;
                }
            }
            Err(e) => {
                last_err = Some(e);
                break;
            }
        }
    }
    outcome.dropped_packets = (valid.len() - offset) as u64;
    (outcome, last_err)
}

impl Drop for OptionalTunBridge {
    fn drop(&mut self) {
        if let Ok(state) = self.app_routing.get_mut() {
            state.session = None;
            #[cfg(windows)]
            {
                state.win_routes = None;
            }
        }
        let _ = self.tun.interrupt();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io;

    fn sample_pkts(sizes: &[usize]) -> Vec<PacketBuffer> {
        sizes
            .iter()
            .enumerate()
            .map(|(i, &sz)| PacketBuffer::from(vec![(i + 1) as u8; sz]))
            .collect()
    }

    #[test]
    fn inject_batch_full_write_succeeds_once() {
        let pkts = sample_pkts(&[10, 20, 30]);
        let mut calls = 0usize;
        let (out, err) = inject_batch_with_retry(&pkts, |slice| {
            calls += 1;
            assert_eq!(slice.len(), 3);
            Ok(slice.len())
        });
        assert_eq!(calls, 1);
        assert!(err.is_none());
        assert_eq!(
            out,
            TunWriteOutcome {
                written_packets: 3,
                written_bytes: 60,
                dropped_packets: 0,
            }
        );
    }

    #[test]
    fn inject_batch_partial_write_retries_only_unwritten_suffix() {
        let pkts = sample_pkts(&[11, 22, 33, 44]);
        let mut seen: Vec<Vec<u8>> = Vec::new();
        let (out, err) = inject_batch_with_retry(&pkts, |slice| {
            seen.push(slice.iter().map(|p| p[0]).collect());
            if seen.len() == 1 {
                Ok(2)
            } else {
                Ok(slice.len())
            }
        });
        assert_eq!(seen, vec![vec![1, 2, 3, 4], vec![3, 4]]);
        assert!(err.is_none());
        assert_eq!(
            out,
            TunWriteOutcome {
                written_packets: 4,
                written_bytes: 110,
                dropped_packets: 0,
            }
        );
    }

    #[test]
    fn inject_batch_partial_write_retry_exhaustion_drops_suffix() {
        let pkts = sample_pkts(&[10, 20, 30, 40]);
        let mut calls = 0usize;
        let (out, err) = inject_batch_with_retry(&pkts, |slice| {
            calls += 1;
            if calls == 1 {
                Ok(1)
            } else {
                assert_eq!(slice.len(), 3);
                Ok(0)
            }
        });
        assert_eq!(calls, 3);
        assert!(err.is_none());
        assert_eq!(
            out,
            TunWriteOutcome {
                written_packets: 1,
                written_bytes: 10,
                dropped_packets: 3,
            }
        );
    }

    #[test]
    fn inject_batch_retries_transient_interrupted_and_would_block() {
        let pkts = sample_pkts(&[15, 25]);
        let mut calls = 0usize;
        let (out, err) = inject_batch_with_retry(&pkts, |slice| {
            calls += 1;
            match calls {
                1 => Err(io::Error::from(ErrorKind::Interrupted)),
                2 => Err(io::Error::from(ErrorKind::WouldBlock)),
                _ => Ok(slice.len()),
            }
        });
        assert_eq!(calls, 3);
        assert!(err.is_some());
        assert_eq!(
            out,
            TunWriteOutcome {
                written_packets: 2,
                written_bytes: 40,
                dropped_packets: 0,
            }
        );
    }

    #[test]
    fn inject_batch_fatal_error_drops_only_remaining_suffix() {
        let pkts = sample_pkts(&[12, 24, 36]);
        let mut calls = 0usize;
        let (out, err) = inject_batch_with_retry(&pkts, |slice| {
            calls += 1;
            if calls == 1 {
                Ok(1)
            } else {
                assert_eq!(slice.len(), 2);
                Err(io::Error::from(ErrorKind::BrokenPipe))
            }
        });
        assert_eq!(calls, 2);
        assert_eq!(err.unwrap().kind(), ErrorKind::BrokenPipe);
        assert_eq!(
            out,
            TunWriteOutcome {
                written_packets: 1,
                written_bytes: 12,
                dropped_packets: 2,
            }
        );
    }
}

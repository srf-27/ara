//! Controlled per-room IPv4 UDP LAN discovery allowlist and rate limiting (`IMP-03`).

use std::{
    collections::HashMap,
    net::Ipv4Addr,
    time::{Duration, Instant},
};

pub const LAN_DISCOVERY_MAX_IP_BYTES: usize = 1280;
pub const LAN_DISCOVERY_MAX_PPS_PER_SRC: u32 = 20;
pub const LAN_DISCOVERY_MAX_BYTES_PER_SEC: usize = 64 * 1024;
const MAX_TRACKED_SRCS: usize = 1024;

pub const MINECRAFT_JAVA_MCAST: Ipv4Addr = Ipv4Addr::new(224, 0, 2, 60);
pub const MINECRAFT_JAVA_PORT: u16 = 4445;
pub const MDNS_MCAST_V4: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 251);
pub const MDNS_PORT: u16 = 5353;
pub const LAN_DISCOVERY_MAX_EXTRA_PORTS: usize = 64;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LanDiscoveryConfig {
    pub extra_udp_ports: Vec<u16>,
    pub allow_mdns: bool,
}

pub fn is_blocked_os_noise_port(port: u16) -> bool {
    matches!(port, 0 | 53 | 67 | 68 | 137..=139 | 1900 | 5355)
}

pub fn sanitize_extra_ports(ports: &[u16]) -> Vec<u16> {
    let mut out = Vec::with_capacity(ports.len().min(LAN_DISCOVERY_MAX_EXTRA_PORTS));
    for &p in ports {
        if !is_blocked_os_noise_port(p) && !out.contains(&p) {
            out.push(p);
            if out.len() >= LAN_DISCOVERY_MAX_EXTRA_PORTS {
                break;
            }
        }
    }
    out
}

pub fn directed_broadcast_v4(subnet_cidr: Option<&str>) -> Option<Ipv4Addr> {
    let net: ipnet::IpNet = subnet_cidr?.parse().ok()?;
    match net {
        ipnet::IpNet::V4(v4) if v4.prefix_len() <= 30 => Some(v4.broadcast()),
        _ => None,
    }
}

pub fn is_allowed_game_udp_port(port: u16) -> bool {
    matches!(
        port,
        4445 | 6112 | 7777 | 19132 | 27015..=27020 | 34197 | 2302 | 3074 | 5777 | 28763
    )
}

/// Validates a raw IPv4 UDP LAN discovery packet before relay or TUN injection.
/// Returns `Some((src, dst, dst_port))` only for approved game multicast/broadcast traffic.
pub fn validate_lan_discovery_ipv4(
    raw: &[u8],
    expected_src: Ipv4Addr,
    directed_broadcast: Option<Ipv4Addr>,
) -> Option<(Ipv4Addr, Ipv4Addr, u16)> {
    validate_lan_discovery_ipv4_with_config(
        raw,
        expected_src,
        directed_broadcast,
        &LanDiscoveryConfig::default(),
    )
}

/// Validates a raw IPv4 UDP LAN discovery packet using default game ports plus opt-in extras/mDNS.
pub fn validate_lan_discovery_ipv4_with_config(
    raw: &[u8],
    expected_src: Ipv4Addr,
    directed_broadcast: Option<Ipv4Addr>,
    cfg: &LanDiscoveryConfig,
) -> Option<(Ipv4Addr, Ipv4Addr, u16)> {
    if raw.len() < 28 || raw.len() > LAN_DISCOVERY_MAX_IP_BYTES {
        return None;
    }
    if (raw[0] >> 4) != 4 {
        return None;
    }
    let ihl = usize::from(raw[0] & 0x0f) * 4;
    if ihl < 20 || ihl + 8 > raw.len() {
        return None;
    }
    let total_len = usize::from(u16::from_be_bytes([raw[2], raw[3]]));
    if total_len < ihl + 8 || total_len != raw.len() {
        return None;
    }
    // Reject fragmented packets (MF bit 0x2000 or non-zero fragment offset 0x1fff).
    let flags_frag = u16::from_be_bytes([raw[6], raw[7]]);
    if (flags_frag & 0x3fff) != 0 {
        return None;
    }
    if raw[9] != 17 {
        return None;
    }
    let src = Ipv4Addr::new(raw[12], raw[13], raw[14], raw[15]);
    if src != expected_src {
        return None;
    }
    let dst = Ipv4Addr::new(raw[16], raw[17], raw[18], raw[19]);
    let udp_len = usize::from(u16::from_be_bytes([raw[ihl + 4], raw[ihl + 5]]));
    if udp_len < 8 || ihl + udp_len != total_len {
        return None;
    }
    let dst_port = u16::from_be_bytes([raw[ihl + 2], raw[ihl + 3]]);
    if is_blocked_os_noise_port(dst_port) {
        return None;
    }
    let is_extra_port = cfg.extra_udp_ports.contains(&dst_port);
    let allowed = (dst == MINECRAFT_JAVA_MCAST && dst_port == MINECRAFT_JAVA_PORT)
        || (cfg.allow_mdns && dst == MDNS_MCAST_V4 && dst_port == MDNS_PORT)
        || ((dst == Ipv4Addr::BROADCAST || directed_broadcast == Some(dst))
            && (is_allowed_game_udp_port(dst_port) || is_extra_port));
    if !allowed {
        return None;
    }
    Some((src, dst, dst_port))
}

#[derive(Debug)]
pub struct LanDiscoveryLimiter {
    window_start: Instant,
    per_src_pkts: HashMap<Ipv4Addr, u32>,
    total_bytes: usize,
}

impl Default for LanDiscoveryLimiter {
    fn default() -> Self {
        Self::new(Instant::now())
    }
}

impl LanDiscoveryLimiter {
    pub fn new(now: Instant) -> Self {
        Self {
            window_start: now,
            per_src_pkts: HashMap::new(),
            total_bytes: 0,
        }
    }

    pub fn allow(&mut self, src: Ipv4Addr, charged_bytes: usize, now: Instant) -> bool {
        if now.saturating_duration_since(self.window_start) >= Duration::from_secs(1) {
            self.window_start = now;
            self.per_src_pkts.clear();
            self.total_bytes = 0;
        }
        if charged_bytes == 0 || charged_bytes > LAN_DISCOVERY_MAX_BYTES_PER_SEC {
            return false;
        }
        let Some(next_bytes) = self.total_bytes.checked_add(charged_bytes) else {
            return false;
        };
        if next_bytes > LAN_DISCOVERY_MAX_BYTES_PER_SEC {
            return false;
        }
        if !self.per_src_pkts.contains_key(&src) && self.per_src_pkts.len() >= MAX_TRACKED_SRCS {
            return false;
        }
        let count = self.per_src_pkts.entry(src).or_insert(0);
        if *count >= LAN_DISCOVERY_MAX_PPS_PER_SRC {
            return false;
        }
        *count += 1;
        self.total_bytes = next_bytes;
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_ipv4_udp(
        src: Ipv4Addr,
        dst: Ipv4Addr,
        src_port: u16,
        dst_port: u16,
        flags_frag: u16,
        proto: u8,
        payload_len: usize,
    ) -> Vec<u8> {
        let udp_len = (8 + payload_len) as u16;
        let total_len = 20 + udp_len;
        let mut pkt = vec![0u8; usize::from(total_len)];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&total_len.to_be_bytes());
        pkt[6..8].copy_from_slice(&flags_frag.to_be_bytes());
        pkt[8] = 64;
        pkt[9] = proto;
        pkt[12..16].copy_from_slice(&src.octets());
        pkt[16..20].copy_from_slice(&dst.octets());
        pkt[20..22].copy_from_slice(&src_port.to_be_bytes());
        pkt[22..24].copy_from_slice(&dst_port.to_be_bytes());
        pkt[24..26].copy_from_slice(&udp_len.to_be_bytes());
        pkt
    }

    #[test]
    fn validator_accepts_allowlisted_game_traffic_and_rejects_noise_or_spoofs() {
        let src = Ipv4Addr::new(10, 200, 0, 2);
        let other = Ipv4Addr::new(10, 200, 0, 9);
        let bcast = directed_broadcast_v4(Some("10.200.0.0/24"));
        assert_eq!(bcast, Some(Ipv4Addr::new(10, 200, 0, 255)));

        // Minecraft Java multicast and game broadcast ports pass.
        let mc = make_ipv4_udp(
            src,
            MINECRAFT_JAVA_MCAST,
            50000,
            MINECRAFT_JAVA_PORT,
            0,
            17,
            32,
        );
        assert_eq!(
            validate_lan_discovery_ipv4(&mc, src, bcast),
            Some((src, MINECRAFT_JAVA_MCAST, MINECRAFT_JAVA_PORT))
        );
        let bc = make_ipv4_udp(src, Ipv4Addr::BROADCAST, 50000, 27015, 0, 17, 24);
        assert!(validate_lan_discovery_ipv4(&bc, src, bcast).is_some());
        let dbc = make_ipv4_udp(src, Ipv4Addr::new(10, 200, 0, 255), 50000, 7777, 0, 17, 24);
        assert!(validate_lan_discovery_ipv4(&dbc, src, bcast).is_some());

        // Reject spoofed source, wrong multicast, OS noise, fragments, TCP, oversized, bad lengths.
        assert!(validate_lan_discovery_ipv4(&mc, other, bcast).is_none());
        let wrong_mc = make_ipv4_udp(src, Ipv4Addr::new(224, 0, 0, 251), 5353, 5353, 0, 17, 20);
        assert!(validate_lan_discovery_ipv4(&wrong_mc, src, bcast).is_none());
        let ssdp = make_ipv4_udp(src, Ipv4Addr::BROADCAST, 50000, 1900, 0, 17, 20);
        assert!(validate_lan_discovery_ipv4(&ssdp, src, bcast).is_none());
        let netbios = make_ipv4_udp(src, Ipv4Addr::BROADCAST, 137, 137, 0, 17, 20);
        assert!(validate_lan_discovery_ipv4(&netbios, src, bcast).is_none());
        let frag = make_ipv4_udp(src, Ipv4Addr::BROADCAST, 50000, 4445, 0x2000, 17, 20);
        assert!(validate_lan_discovery_ipv4(&frag, src, bcast).is_none());
        let tcp = make_ipv4_udp(src, Ipv4Addr::BROADCAST, 50000, 4445, 0, 6, 20);
        assert!(validate_lan_discovery_ipv4(&tcp, src, bcast).is_none());
        let big = make_ipv4_udp(src, Ipv4Addr::BROADCAST, 50000, 4445, 0, 17, 1300);
        assert!(validate_lan_discovery_ipv4(&big, src, bcast).is_none());
        let mut bad_len = mc.clone();
        bad_len.push(0);
        assert!(validate_lan_discovery_ipv4(&bad_len, src, bcast).is_none());
        let ipv6 = vec![0x60u8; 48];
        assert!(validate_lan_discovery_ipv4(&ipv6, src, bcast).is_none());
        let wrong_subnet_bcast =
            make_ipv4_udp(src, Ipv4Addr::new(10, 201, 0, 255), 50000, 7777, 0, 17, 24);
        assert!(validate_lan_discovery_ipv4(&wrong_subnet_bcast, src, bcast).is_none());
        // Wrong port on Minecraft multicast rejected.
        let mc_bad_port = make_ipv4_udp(src, MINECRAFT_JAVA_MCAST, 50000, 7777, 0, 17, 24);
        assert!(validate_lan_discovery_ipv4(&mc_bad_port, src, bcast).is_none());
    }

    #[test]
    fn limiter_enforces_pps_per_source_and_fanout_byte_budget() {
        let t0 = Instant::now();
        let src_a = Ipv4Addr::new(10, 200, 0, 1);
        let src_b = Ipv4Addr::new(10, 200, 0, 2);
        let mut lim = LanDiscoveryLimiter::new(t0);
        for _ in 0..LAN_DISCOVERY_MAX_PPS_PER_SRC {
            assert!(lim.allow(src_a, 100, t0));
        }
        assert!(!lim.allow(src_a, 100, t0));
        // Separate source still allowed while total byte budget remains.
        assert!(lim.allow(src_b, 100, t0));
        // Fan-out byte billing exhausts the 64 KiB/s cap.
        assert!(lim.allow(src_b, LAN_DISCOVERY_MAX_BYTES_PER_SEC - 2100, t0));
        assert!(!lim.allow(src_b, 1, t0));
        // Window resets after 1s.
        let t1 = t0 + Duration::from_secs(1);
        assert!(lim.allow(src_a, 1000, t1));
    }

    #[test]
    fn custom_lan_ports_mdns_and_os_noise_blocking() {
        let src = Ipv4Addr::new(10, 200, 0, 2);
        let bcast = directed_broadcast_v4(Some("10.200.0.0/24"));
        let mut raw_ports = vec![0u16, 53, 67, 68, 137, 138, 139, 1900, 5355, 8211, 8211];
        for p in 20000..20100 {
            raw_ports.push(p);
        }
        let sanitized = sanitize_extra_ports(&raw_ports);
        assert_eq!(sanitized.len(), LAN_DISCOVERY_MAX_EXTRA_PORTS);
        assert_eq!(sanitized[0], 8211);
        for blocked in [0u16, 53, 67, 68, 137, 138, 139, 1900, 5355] {
            assert!(!sanitized.contains(&blocked));
        }

        let cfg = LanDiscoveryConfig {
            extra_udp_ports: vec![8211, 1900, 53],
            allow_mdns: false,
        };
        let palworld = make_ipv4_udp(src, Ipv4Addr::BROADCAST, 50000, 8211, 0, 17, 24);
        assert!(validate_lan_discovery_ipv4(&palworld, src, bcast).is_none());
        assert!(validate_lan_discovery_ipv4_with_config(&palworld, src, bcast, &cfg).is_some());
        let ssdp = make_ipv4_udp(src, Ipv4Addr::BROADCAST, 50000, 1900, 0, 17, 20);
        assert!(validate_lan_discovery_ipv4_with_config(&ssdp, src, bcast, &cfg).is_none());
        let dns = make_ipv4_udp(src, Ipv4Addr::BROADCAST, 50000, 53, 0, 17, 20);
        assert!(validate_lan_discovery_ipv4_with_config(&dns, src, bcast, &cfg).is_none());

        let mdns = make_ipv4_udp(src, MDNS_MCAST_V4, MDNS_PORT, MDNS_PORT, 0, 17, 20);
        assert!(validate_lan_discovery_ipv4_with_config(&mdns, src, bcast, &cfg).is_none());
        let cfg_mdns = LanDiscoveryConfig {
            extra_udp_ports: Vec::new(),
            allow_mdns: true,
        };
        assert!(validate_lan_discovery_ipv4_with_config(&mdns, src, bcast, &cfg_mdns).is_some());
    }
}

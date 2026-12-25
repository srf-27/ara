//! Optional L3 TUN adapter bridge (`--enable-tun`) with anti-spoofing virtual IP checks
//! and graceful degradation to user-space mode when unprivileged or Wintun is unavailable.

use std::{net::IpAddr, sync::Arc, thread};

use ara_platform::{DesiredNetwork, DeviceGeneration, OsTunDevice, TunDevice};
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

pub struct OptionalTunBridge {
    tun: Arc<OsTunDevice>,
    local_ip: IpAddr,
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
            disable_offload: true,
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
                let mut batch = [
                    PacketBuffer::new(),
                    PacketBuffer::new(),
                    PacketBuffer::new(),
                    PacketBuffer::new(),
                ];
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
                        Err(e) if e.kind() == std::io::ErrorKind::Interrupted => return,
                        Err(_) => return,
                    }
                }
            })
            .ok();
        let status = TunStatus {
            active: true,
            address: Some(local_vip.to_owned()),
            detail: format!("L3 TUN 已启用 (ara0, MTU {TUN_MTU})"),
        };
        (Some((Self { tun: dev, local_ip }, rx)), status)
    }

    pub fn local_ip(&self) -> IpAddr {
        self.local_ip
    }

    /// Inject a verified remote IP packet into the local TUN device.
    /// Drops spoofed packets whose source != `expected_src` or destination != `self.local_ip`.
    pub fn write_from_peer(&self, expected_src: IpAddr, payload: &[u8]) {
        if payload.is_empty() || payload.len() > usize::from(TUN_MTU) {
            return;
        }
        let Some((src, dst)) = parse_ip_endpoints(payload) else {
            return;
        };
        if src != expected_src || dst != self.local_ip {
            return;
        }
        let pkt = PacketBuffer::copy_from_slice(payload);
        let _ = self.tun.send_batch(&[pkt]);
    }
}

impl Drop for OptionalTunBridge {
    fn drop(&mut self) {
        let _ = self.tun.interrupt();
    }
}

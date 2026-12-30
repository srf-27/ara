//! Zero-cert Windows Wintun route management (`LanOnly` metric tuning and split-default
//! `0.0.0.0/1` + `128.0.0.0/1` routing with RAII cleanup and big-endian `IP_UNICAST_IF` binding).

use std::{
    io,
    net::{IpAddr, Ipv4Addr},
    os::windows::io::RawSocket,
};

use windows::Win32::{
    NetworkManagement::{
        IpHelper::{
            ConvertInterfaceIndexToLuid, CreateIpForwardEntry2, DeleteIpForwardEntry2,
            FreeMibTable, GetBestRoute2, GetIpForwardTable2, GetIpInterfaceEntry,
            InitializeIpForwardEntry, MIB_IPFORWARD_ROW2, MIB_IPFORWARD_TABLE2,
            MIB_IPINTERFACE_ROW, SetIpInterfaceEntry,
        },
        Ndis::NET_LUID_LH,
    },
    Networking::WinSock::{
        AF_INET, IP_UNICAST_IF, IPPROTO_IP, IPPROTO_IPV6, IPV6_UNICAST_IF, SOCKADDR_INET, SOCKET,
        SOCKET_ERROR, setsockopt,
    },
};

use crate::OsTunDevice;

pub const ARA_TUN_METRIC_LOW: u32 = 15;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PhysicalUplink {
    pub if_index: u32,
    pub if_luid: u64,
    pub next_hop_v4: Ipv4Addr,
}

/// On Windows, `IP_UNICAST_IF` takes network (big-endian) byte order, while `IPV6_UNICAST_IF`
/// takes host byte order.
pub const fn unicast_if_bytes_v4(if_index: u32) -> [u8; 4] {
    if_index.to_be_bytes()
}

pub const fn unicast_if_bytes_v6(if_index: u32) -> [u8; 4] {
    if_index.to_ne_bytes()
}

pub fn bind_socket_to_interface(
    raw_socket: RawSocket,
    is_ipv6: bool,
    if_index: u32,
) -> io::Result<()> {
    let (level, optname, optval) = if is_ipv6 {
        (
            IPPROTO_IPV6.0,
            IPV6_UNICAST_IF,
            unicast_if_bytes_v6(if_index),
        )
    } else {
        (IPPROTO_IP.0, IP_UNICAST_IF, unicast_if_bytes_v4(if_index))
    };
    let rc = unsafe { setsockopt(SOCKET(raw_socket as usize), level, optname, Some(&optval)) };
    if rc == SOCKET_ERROR {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

pub fn discover_physical_uplink(exclude_luid: u64) -> io::Result<PhysicalUplink> {
    let mut dst = SOCKADDR_INET::default();
    dst.Ipv4.sin_family = AF_INET;
    dst.Ipv4.sin_addr.S_un.S_addr = u32::from_ne_bytes([1, 1, 1, 1]);
    let mut best_route = MIB_IPFORWARD_ROW2::default();
    let mut best_src = SOCKADDR_INET::default();
    let st = unsafe { GetBestRoute2(None, 0, None, &dst, 0, &mut best_route, &mut best_src) };
    if st.is_ok() && unsafe { best_route.InterfaceLuid.Value } != exclude_luid {
        let next_hop_octets = unsafe { best_route.NextHop.Ipv4.sin_addr.S_un.S_addr }.to_ne_bytes();
        return Ok(PhysicalUplink {
            if_index: best_route.InterfaceIndex,
            if_luid: unsafe { best_route.InterfaceLuid.Value },
            next_hop_v4: Ipv4Addr::from(next_hop_octets),
        });
    }

    let mut table_ptr: *mut MIB_IPFORWARD_TABLE2 = std::ptr::null_mut();
    unsafe { GetIpForwardTable2(AF_INET, &mut table_ptr).ok()? };
    let mut best: Option<(u32, PhysicalUplink)> = None;
    unsafe {
        let table = &*table_ptr;
        let rows = std::slice::from_raw_parts(table.Table.as_ptr(), table.NumEntries as usize);
        for row in rows {
            let luid = row.InterfaceLuid.Value;
            if row.DestinationPrefix.PrefixLength == 0
                && luid != exclude_luid
                && row.InterfaceIndex != 0
            {
                let nh = Ipv4Addr::from(row.NextHop.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes());
                let cand = PhysicalUplink {
                    if_index: row.InterfaceIndex,
                    if_luid: luid,
                    next_hop_v4: nh,
                };
                if best.is_none_or(|(m, _)| row.Metric < m) {
                    best = Some((row.Metric, cand));
                }
            }
        }
        FreeMibTable(table_ptr.cast());
    }
    best.map(|(_, u)| u).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::NotFound,
            "no active physical IPv4 default gateway found",
        )
    })
}

struct SavedMetric {
    luid: NET_LUID_LH,
    orig_metric: u32,
    orig_auto: bool,
}

unsafe impl Send for SavedMetric {}
unsafe impl Sync for SavedMetric {}

struct OwnedRoute(MIB_IPFORWARD_ROW2);

unsafe impl Send for OwnedRoute {}
unsafe impl Sync for OwnedRoute {}

/// RAII handle owning temporary Windows routes and `ara0` IPv4 metric override.
pub struct WindowsRouteSession {
    routes: Vec<OwnedRoute>,
    saved_metric: Option<SavedMetric>,
}

impl WindowsRouteSession {
    /// `LanOnly` mode: lower `ara0` IPv4 metric to 15 without hijacking default routes or WFP.
    pub fn install_lan_only(tun: &OsTunDevice) -> io::Result<Self> {
        let (_if_index, luid) = tun_index_and_luid(tun)?;
        let saved_metric = set_ipv4_metric(luid, ARA_TUN_METRIC_LOW)?;
        Ok(Self {
            routes: Vec::new(),
            saved_metric: Some(saved_metric),
        })
    }

    /// Split-default mode: keep OS `0.0.0.0/0` intact, add `/32` underlay bypass routes via the
    /// physical uplink, lower `ara0` metric, and install `0.0.0.0/1` + `128.0.0.0/1` on `ara0`.
    pub fn install_split_default(
        tun: &OsTunDevice,
        bypass_ips: &[IpAddr],
    ) -> io::Result<(Self, PhysicalUplink)> {
        let (tun_if_index, tun_luid) = tun_index_and_luid(tun)?;
        let uplink = discover_physical_uplink(unsafe { tun_luid.Value })?;
        let mut session = Self {
            routes: Vec::new(),
            saved_metric: None,
        };

        let mut seen = Vec::new();
        for &ip in bypass_ips {
            let IpAddr::V4(v4) = ip else {
                continue;
            };
            if v4.is_loopback() || v4.is_unspecified() || v4.is_multicast() || seen.contains(&v4) {
                continue;
            }
            seen.push(v4);
            let mut row = MIB_IPFORWARD_ROW2::default();
            unsafe { InitializeIpForwardEntry(&mut row) };
            row.InterfaceLuid = NET_LUID_LH {
                Value: uplink.if_luid,
            };
            row.InterfaceIndex = uplink.if_index;
            row.Metric = 5;
            row.DestinationPrefix.PrefixLength = 32;
            unsafe {
                row.DestinationPrefix.Prefix.Ipv4.sin_family = AF_INET;
                row.DestinationPrefix.Prefix.Ipv4.sin_addr.S_un.S_addr =
                    u32::from_ne_bytes(v4.octets());
                row.NextHop.Ipv4.sin_family = AF_INET;
                row.NextHop.Ipv4.sin_addr.S_un.S_addr =
                    u32::from_ne_bytes(uplink.next_hop_v4.octets());
                CreateIpForwardEntry2(&row).ok()?;
            }
            session.routes.push(OwnedRoute(row));
        }

        session.saved_metric = Some(set_ipv4_metric(tun_luid, ARA_TUN_METRIC_LOW)?);

        for prefix_first_octet in [0u8, 128u8] {
            let mut row = MIB_IPFORWARD_ROW2::default();
            unsafe { InitializeIpForwardEntry(&mut row) };
            row.InterfaceLuid = tun_luid;
            row.InterfaceIndex = tun_if_index;
            row.Metric = ARA_TUN_METRIC_LOW;
            row.DestinationPrefix.PrefixLength = 1;
            unsafe {
                row.DestinationPrefix.Prefix.Ipv4.sin_family = AF_INET;
                row.DestinationPrefix.Prefix.Ipv4.sin_addr.S_un.S_addr =
                    u32::from_ne_bytes([prefix_first_octet, 0, 0, 0]);
                row.NextHop.Ipv4.sin_family = AF_INET;
                CreateIpForwardEntry2(&row).ok()?;
            }
            session.routes.push(OwnedRoute(row));
        }

        Ok((session, uplink))
    }
}

impl Drop for WindowsRouteSession {
    fn drop(&mut self) {
        for OwnedRoute(row) in self.routes.drain(..).rev() {
            let _ = unsafe { DeleteIpForwardEntry2(&row) };
        }
        if let Some(saved) = self.saved_metric.take() {
            let mut iface = MIB_IPINTERFACE_ROW {
                Family: AF_INET,
                InterfaceLuid: saved.luid,
                ..Default::default()
            };
            if unsafe { GetIpInterfaceEntry(&mut iface) }.is_ok() {
                iface.UseAutomaticMetric = saved.orig_auto;
                iface.Metric = saved.orig_metric;
                // Required by MSDN for IPv4 SetIpInterfaceEntry calls.
                iface.SitePrefixLength = 0;
                let _ = unsafe { SetIpInterfaceEntry(&mut iface) };
            }
        }
    }
}

fn tun_index_and_luid(tun: &OsTunDevice) -> io::Result<(u32, NET_LUID_LH)> {
    let if_index = tun.if_index()?;
    let mut luid = NET_LUID_LH::default();
    unsafe { ConvertInterfaceIndexToLuid(if_index, &mut luid).ok()? };
    Ok((if_index, luid))
}

fn set_ipv4_metric(luid: NET_LUID_LH, metric: u32) -> io::Result<SavedMetric> {
    let mut iface = MIB_IPINTERFACE_ROW {
        Family: AF_INET,
        InterfaceLuid: luid,
        ..Default::default()
    };
    unsafe { GetIpInterfaceEntry(&mut iface).ok()? };
    let saved = SavedMetric {
        luid,
        orig_metric: iface.Metric,
        orig_auto: iface.UseAutomaticMetric,
    };
    iface.UseAutomaticMetric = false;
    iface.Metric = metric;
    // Required by MSDN for IPv4 SetIpInterfaceEntry calls.
    iface.SitePrefixLength = 0;
    unsafe { SetIpInterfaceEntry(&mut iface).ok()? };
    Ok(saved)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ip_unicast_if_byte_order_matches_windows_contract() {
        assert_eq!(unicast_if_bytes_v4(0x0102_0304), [0x01, 0x02, 0x03, 0x04]);
        assert_eq!(
            unicast_if_bytes_v6(0x0102_0304),
            0x0102_0304u32.to_ne_bytes()
        );
    }
}

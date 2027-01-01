//! Zero-cert Windows Wintun route management (`LanOnly` metric tuning and split-default
//! `0.0.0.0/1` + `128.0.0.0/1` routing with RAII cleanup and big-endian `IP_UNICAST_IF` binding).

use std::{
    io,
    net::Ipv4Addr,
    os::windows::{io::RawSocket, process::CommandExt},
};

const CREATE_NO_WINDOW: u32 = 0x0800_0000;

use windows::Win32::{
    NetworkManagement::{
        IpHelper::{
            ConvertInterfaceIndexToLuid, ConvertInterfaceLuidToGuid, CreateIpForwardEntry2,
            DeleteIpForwardEntry2, FreeMibTable, GetBestRoute2, GetIpForwardTable2,
            GetIpInterfaceEntry, ICMP_ECHO_REPLY, IP_OPTION_INFORMATION, IcmpCloseHandle,
            IcmpCreateFile, IcmpSendEcho2Ex, InitializeIpForwardEntry, MIB_IPFORWARD_ROW2,
            MIB_IPFORWARD_TABLE2, MIB_IPINTERFACE_ROW, SetIpInterfaceEntry,
        },
        Ndis::NET_LUID_LH,
    },
    Networking::WinSock::{
        AF_INET, IP_UNICAST_IF, IPPROTO_IP, IPPROTO_IPV6, IPV6_UNICAST_IF, SOCKADDR_INET, SOCKET,
        SOCKET_ERROR, setsockopt,
    },
    System::Registry::{
        HKEY, HKEY_LOCAL_MACHINE, KEY_READ, REG_DWORD, REG_SZ, REG_VALUE_TYPE, RegCloseKey,
        RegOpenKeyExW, RegQueryValueExW,
    },
};

use crate::OsTunDevice;

pub const ARA_TUN_METRIC_LOW: u32 = 15;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PhysicalUplink {
    pub if_index: u32,
    pub if_luid: u64,
    pub next_hop_v4: Ipv4Addr,
    pub local_v4: Ipv4Addr,
    pub metric: u32,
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

/// Keep an on-link peer reachable when the shared UDP socket is pinned to another NIC.
pub fn secondary_ipv4_links(uplink: u32) -> Vec<(ipnet::Ipv4Net, u32)> {
    let mut links: Vec<_> = crate::interface_networks("ara0")
        .into_iter()
        .filter_map(|(net, idx)| match net {
            ipnet::IpNet::V4(v4) if idx != 0 && v4.prefix_len() > 1 => Some((v4, idx)),
            _ => None,
        })
        .collect();
    links.sort_by_key(|(net, idx)| (std::cmp::Reverse(net.prefix_len()), *idx != uplink));
    links
}

pub fn send_on_ipv4_link(
    socket: RawSocket,
    destination: std::net::SocketAddr,
    bytes: &[u8],
    source: Ipv4Addr,
    if_index: u32,
) -> io::Result<usize> {
    use windows::Win32::Networking::WinSock::{
        CMSGHDR, IN_PKTINFO, IP_PKTINFO, SOCKADDR_IN, SOCKADDR_IN6, WSABUF, WSAMSG, WSASendMsg,
    };
    use windows::core::PSTR;

    #[repr(C)]
    struct PacketInfo {
        header: CMSGHDR,
        info: IN_PKTINFO,
    }
    let mut control = PacketInfo {
        header: CMSGHDR {
            cmsg_len: size_of::<PacketInfo>(),
            cmsg_level: IPPROTO_IP.0,
            cmsg_type: IP_PKTINFO,
        },
        info: IN_PKTINFO {
            ipi_addr: source.into(),
            ipi_ifindex: if_index,
        },
    };
    let mut addr = SOCKADDR_INET::from(destination);
    let mut buf = WSABUF {
        len: bytes
            .len()
            .try_into()
            .map_err(|_| io::ErrorKind::InvalidInput)?,
        buf: PSTR(bytes.as_ptr().cast_mut()),
    };
    let msg = WSAMSG {
        name: (&raw mut addr).cast(),
        namelen: if destination.is_ipv4() {
            size_of::<SOCKADDR_IN>()
        } else {
            size_of::<SOCKADDR_IN6>()
        } as i32,
        lpBuffers: &raw mut buf,
        dwBufferCount: 1,
        Control: WSABUF {
            len: size_of::<PacketInfo>() as u32,
            buf: PSTR((&raw mut control).cast()),
        },
        dwFlags: 0,
    };
    let mut sent = 0;
    // SAFETY: synchronous send only reads the payload and all descriptors live until it returns.
    if unsafe {
        WSASendMsg(
            SOCKET(socket as usize),
            &msg,
            0,
            Some(&mut sent),
            None,
            None,
        )
    } == SOCKET_ERROR
    {
        return Err(io::Error::last_os_error());
    }
    Ok(sent as usize)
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
        let local_octets = unsafe { best_src.Ipv4.sin_addr.S_un.S_addr }.to_ne_bytes();
        let metric = get_ipv4_metric(best_route.InterfaceLuid).unwrap_or(best_route.Metric);
        return Ok(PhysicalUplink {
            if_index: best_route.InterfaceIndex,
            if_luid: unsafe { best_route.InterfaceLuid.Value },
            next_hop_v4: Ipv4Addr::from(next_hop_octets),
            local_v4: Ipv4Addr::from(local_octets),
            metric,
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
                let metric = get_ipv4_metric(row.InterfaceLuid).unwrap_or(row.Metric);
                let cand = PhysicalUplink {
                    if_index: row.InterfaceIndex,
                    if_luid: luid,
                    next_hop_v4: nh,
                    local_v4: Ipv4Addr::UNSPECIFIED,
                    metric,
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

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum SavedIpv4Dns {
    Dhcp,
    StaticNone,
    Static(Vec<Ipv4Addr>),
}

pub(crate) fn parse_registry_dns_servers(raw: &str) -> io::Result<Vec<Ipv4Addr>> {
    let mut out = Vec::new();
    for tok in raw.split(|c: char| c == ',' || c.is_ascii_whitespace()) {
        let trimmed = tok.trim();
        if trimmed.is_empty() {
            continue;
        }
        let ip = trimmed.parse::<Ipv4Addr>().map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("invalid IPv4 DNS address in registry NameServer: {trimmed}"),
            )
        })?;
        out.push(ip);
    }
    Ok(out)
}

pub(crate) fn build_netsh_set_dns_commands(if_index: u32, servers: &[Ipv4Addr]) -> Vec<Vec<String>> {
    let name_arg = format!("name={if_index}");
    let Some((first, rest)) = servers.split_first() else {
        return vec![vec![
            "interface".into(),
            "ipv4".into(),
            "set".into(),
            "dnsservers".into(),
            name_arg,
            "source=static".into(),
            "address=none".into(),
            "validate=no".into(),
        ]];
    };
    let mut cmds = vec![vec![
        "interface".into(),
        "ipv4".into(),
        "set".into(),
        "dnsservers".into(),
        name_arg.clone(),
        "source=static".into(),
        format!("address={first}"),
        "register=primary".into(),
        "validate=no".into(),
    ]];
    for (idx, srv) in rest.iter().enumerate() {
        cmds.push(vec![
            "interface".into(),
            "ipv4".into(),
            "add".into(),
            "dnsservers".into(),
            name_arg.clone(),
            format!("address={srv}"),
            format!("index={}", idx + 2),
            "validate=no".into(),
        ]);
    }
    cmds
}

pub(crate) fn build_netsh_restore_dns_commands(
    if_index: u32,
    saved: &SavedIpv4Dns,
) -> Vec<Vec<String>> {
    let name_arg = format!("name={if_index}");
    match saved {
        SavedIpv4Dns::Dhcp => vec![vec![
            "interface".into(),
            "ipv4".into(),
            "set".into(),
            "dnsservers".into(),
            name_arg,
            "source=dhcp".into(),
        ]],
        SavedIpv4Dns::StaticNone => build_netsh_set_dns_commands(if_index, &[]),
        SavedIpv4Dns::Static(servers) => build_netsh_set_dns_commands(if_index, servers),
    }
}

fn run_netsh_checked(args: &[String]) -> io::Result<()> {
    let out = std::process::Command::new("netsh")
        .creation_flags(CREATE_NO_WINDOW)
        .args(args)
        .output()?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_owned();
        let stdout = String::from_utf8_lossy(&out.stdout).trim().to_owned();
        let detail = if !stderr.is_empty() { stderr } else { stdout };
        return Err(io::Error::other(format!(
            "netsh {} failed ({}): {detail}",
            args.join(" "),
            out.status
        )));
    }
    Ok(())
}

fn query_reg_value(key: HKEY, name: &str) -> io::Result<Option<(u32, Vec<u8>)>> {
    use windows::core::PCWSTR;
    let wide_name: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
    let mut val_type = REG_VALUE_TYPE::default();
    let mut len = 0u32;
    let rc = unsafe {
        RegQueryValueExW(
            key,
            PCWSTR(wide_name.as_ptr()),
            None,
            Some(&mut val_type),
            None,
            Some(&mut len),
        )
    };
    if rc.0 == 2 {
        return Ok(None);
    }
    if rc.is_err() {
        return Err(io::Error::other(format!("RegQueryValueExW({name}) size failed: {rc:?}")));
    }
    let mut buf = vec![0u8; len as usize];
    let rc = unsafe {
        RegQueryValueExW(
            key,
            PCWSTR(wide_name.as_ptr()),
            None,
            Some(&mut val_type),
            Some(buf.as_mut_ptr()),
            Some(&mut len),
        )
    };
    if rc.is_err() {
        return Err(io::Error::other(format!("RegQueryValueExW({name}) read failed: {rc:?}")));
    }
    buf.truncate(len as usize);
    Ok(Some((val_type.0, buf)))
}

pub(crate) fn read_ipv4_dns_config(luid: NET_LUID_LH) -> io::Result<SavedIpv4Dns> {
    use windows::core::{GUID, PCWSTR};
    let mut guid = GUID::zeroed();
    unsafe { ConvertInterfaceLuidToGuid(&luid, &mut guid).ok() }
        .map_err(|e| io::Error::other(format!("ConvertInterfaceLuidToGuid failed: {e}")))?;
    let guid_str = format!(
        "{{{:08X}-{:04X}-{:04X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}}}",
        guid.data1,
        guid.data2,
        guid.data3,
        guid.data4[0],
        guid.data4[1],
        guid.data4[2],
        guid.data4[3],
        guid.data4[4],
        guid.data4[5],
        guid.data4[6],
        guid.data4[7],
    );
    let subkey = format!(
        "SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters\\Interfaces\\{guid_str}"
    );
    let wide_subkey: Vec<u16> = subkey.encode_utf16().chain(std::iter::once(0)).collect();
    let mut hkey = HKEY::default();
    let rc = unsafe {
        RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            PCWSTR(wide_subkey.as_ptr()),
            None,
            KEY_READ,
            &mut hkey,
        )
    };
    if rc.is_err() {
        return Err(io::Error::other(format!("RegOpenKeyExW({subkey}) failed: {rc:?}")));
    }
    struct RegGuard(HKEY);
    impl Drop for RegGuard {
        fn drop(&mut self) {
            let _ = unsafe { RegCloseKey(self.0) };
        }
    }
    let _guard = RegGuard(hkey);

    let name_server = match query_reg_value(hkey, "NameServer")? {
        Some((ty, bytes)) if ty == REG_SZ.0 => {
            let units: Vec<u16> = bytes
                .chunks_exact(2)
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .take_while(|&u| u != 0)
                .collect();
            String::from_utf16(&units)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid UTF-16 NameServer"))?
        }
        Some(_) => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unexpected registry type for NameServer",
            ));
        }
        None => String::new(),
    };
    let servers = parse_registry_dns_servers(&name_server)?;
    if !servers.is_empty() {
        return Ok(SavedIpv4Dns::Static(servers));
    }
    let enable_dhcp = match query_reg_value(hkey, "EnableDHCP")? {
        Some((ty, bytes)) if ty == REG_DWORD.0 && bytes.len() >= 4 => {
            u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) != 0
        }
        _ => true,
    };
    Ok(if enable_dhcp {
        SavedIpv4Dns::Dhcp
    } else {
        SavedIpv4Dns::StaticNone
    })
}

/// RAII handle owning temporary Windows routes, `ara0` IPv4 metric override, and optional DNS.
pub struct WindowsRouteSession {
    routes: Vec<OwnedRoute>,
    saved_metric: Option<SavedMetric>,
    saved_dns: Option<(u32, SavedIpv4Dns)>,
}

impl WindowsRouteSession {
    /// `LanOnly` mode: lower `ara0` IPv4 metric below the physical uplink without hijacking default routes.
    pub fn install_lan_only(tun: &OsTunDevice) -> io::Result<Self> {
        let (_if_index, luid) = tun_index_and_luid(tun)?;
        let target_metric = discover_physical_uplink(unsafe { luid.Value })
            .ok()
            .map_or(ARA_TUN_METRIC_LOW, |u| {
                u.metric.saturating_sub(1).clamp(1, ARA_TUN_METRIC_LOW)
            });
        let saved_metric = set_ipv4_metric(luid, target_metric)?;
        Ok(Self {
            routes: Vec::new(),
            saved_metric: Some(saved_metric),
            saved_dns: None,
        })
    }

    /// Split-default mode: keep OS `0.0.0.0/0` intact and install `0.0.0.0/1` + `128.0.0.0/1`
    /// on `ara0`. Ara's own sockets bind to the physical uplink via `IP_UNICAST_IF`, so no `/32`
    /// bypass routes are ever left on the physical adapter.
    pub fn install_split_default(
        tun: &OsTunDevice,
        dns_via_exit: bool,
    ) -> io::Result<(Self, PhysicalUplink)> {
        let (tun_if_index, tun_luid) = tun_index_and_luid(tun)?;
        let uplink = discover_physical_uplink(unsafe { tun_luid.Value })?;
        let target_metric = uplink.metric.saturating_sub(1).clamp(1, ARA_TUN_METRIC_LOW);
        let mut session = Self {
            routes: Vec::new(),
            saved_metric: None,
            saved_dns: None,
        };

        session.saved_metric = Some(set_ipv4_metric(tun_luid, target_metric)?);

        for prefix_first_octet in [0u8, 128u8] {
            let mut row = MIB_IPFORWARD_ROW2::default();
            unsafe { InitializeIpForwardEntry(&mut row) };
            row.InterfaceLuid = tun_luid;
            row.InterfaceIndex = tun_if_index;
            row.Metric = target_metric;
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

        if dns_via_exit {
            let saved = read_ipv4_dns_config(tun_luid)?;
            session.saved_dns = Some((tun_if_index, saved));
            let servers = [Ipv4Addr::new(1, 1, 1, 1), Ipv4Addr::new(8, 8, 8, 8)];
            for args in build_netsh_set_dns_commands(tun_if_index, &servers) {
                run_netsh_checked(&args)?;
            }
        }

        Ok((session, uplink))
    }
}

impl Drop for WindowsRouteSession {
    fn drop(&mut self) {
        if let Some((if_index, saved)) = self.saved_dns.take() {
            for args in build_netsh_restore_dns_commands(if_index, &saved) {
                if let Err(err) = run_netsh_checked(&args) {
                    tracing::warn!(
                        if_index,
                        ?saved,
                        error = %err,
                        "failed to restore Windows IPv4 DNS settings"
                    );
                }
            }
        }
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

fn get_ipv4_metric(luid: NET_LUID_LH) -> Option<u32> {
    let mut iface = MIB_IPINTERFACE_ROW {
        Family: AF_INET,
        InterfaceLuid: luid,
        ..Default::default()
    };
    unsafe { GetIpInterfaceEntry(&mut iface) }
        .is_ok()
        .then_some(iface.Metric)
}

/// Send one IPv4 ICMP Echo Request directly from `src_ip` via Windows `IcmpSendEcho2Ex`
/// (bypassing Wintun split-default routes). Returns `(responder_ip, ttl, reply_payload)`.
pub fn send_icmp_echo_v4(
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
    ttl: u8,
    payload: &[u8],
    timeout_ms: u32,
) -> io::Result<(Ipv4Addr, u8, Vec<u8>)> {
    let req_len = u16::try_from(payload.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "ICMP payload too large"))?;
    let handle = unsafe { IcmpCreateFile() }
        .map_err(|e| io::Error::other(format!("IcmpCreateFile failed: {e}")))?;
    struct IcmpHandleGuard(windows::Win32::Foundation::HANDLE);
    impl Drop for IcmpHandleGuard {
        fn drop(&mut self) {
            let _ = unsafe { IcmpCloseHandle(self.0) };
        }
    }
    let _guard = IcmpHandleGuard(handle);

    let reply_size = std::mem::size_of::<ICMP_ECHO_REPLY>()
        .saturating_add(payload.len())
        .saturating_add(64);
    // Align backing buffer to 8 bytes so casting to `*const ICMP_ECHO_REPLY` is well-aligned.
    let mut reply_words = vec![0u64; reply_size.div_ceil(8)];
    let reply_byte_len = reply_words.len() * 8;
    let opts = IP_OPTION_INFORMATION {
        Ttl: if ttl == 0 { 64 } else { ttl },
        ..Default::default()
    };
    let src_net = u32::from_ne_bytes(src_ip.octets());
    let dst_net = u32::from_ne_bytes(dst_ip.octets());
    let count = unsafe {
        IcmpSendEcho2Ex(
            handle,
            None,
            None,
            None,
            src_net,
            dst_net,
            payload.as_ptr().cast(),
            req_len,
            Some(&opts),
            reply_words.as_mut_ptr().cast(),
            reply_byte_len as u32,
            timeout_ms.clamp(200, 5_000),
        )
    };
    if count == 0 {
        return Err(io::Error::last_os_error());
    }
    let reply_bytes =
        unsafe { std::slice::from_raw_parts(reply_words.as_ptr().cast::<u8>(), reply_byte_len) };
    let reply = unsafe { &*(reply_bytes.as_ptr() as *const ICMP_ECHO_REPLY) };
    if reply.Status != 0 {
        return Err(io::Error::new(
            io::ErrorKind::TimedOut,
            format!("ICMP echo status {}", reply.Status),
        ));
    }
    let responder = Ipv4Addr::from(reply.Address.to_ne_bytes());
    let data_len = usize::from(reply.DataSize);
    let data = if data_len > 0 && !reply.Data.is_null() {
        let base = reply_bytes.as_ptr() as usize;
        let ptr = reply.Data as usize;
        if ptr >= base && ptr.saturating_add(data_len) <= base.saturating_add(reply_bytes.len()) {
            let off = ptr - base;
            reply_bytes[off..off + data_len].to_vec()
        } else {
            Vec::new()
        }
    } else {
        Vec::new()
    };
    Ok((responder, reply.Options.Ttl, data))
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

    #[test]
    fn windows_live_icmp_echo_loopback_and_uplink_discovery() {
        let (responder, ttl, payload) = send_icmp_echo_v4(
            Ipv4Addr::LOCALHOST,
            Ipv4Addr::LOCALHOST,
            64,
            b"ara-icmp-selftest",
            1_500,
        )
        .expect("loopback IcmpSendEcho2Ex must succeed");
        assert_eq!(responder, Ipv4Addr::LOCALHOST);
        assert!(ttl > 0);
        assert_eq!(payload, b"ara-icmp-selftest");

        if let Ok(u) = discover_physical_uplink(0) {
            assert!(u.if_index > 0);
            assert_ne!(u.if_luid, 0);
            let luid = NET_LUID_LH { Value: u.if_luid };
            // Read-only smoke check against the real Windows registry.
            let _ = read_ipv4_dns_config(luid).expect("read_ipv4_dns_config on uplink");
        }
    }

    #[test]
    fn parse_registry_dns_servers_handles_separators_and_rejects_bad_ip() {
        assert!(parse_registry_dns_servers("").unwrap().is_empty());
        assert!(parse_registry_dns_servers("  ,  ").unwrap().is_empty());
        assert_eq!(
            parse_registry_dns_servers("1.1.1.1, 8.8.8.8  9.9.9.9").unwrap(),
            vec![
                Ipv4Addr::new(1, 1, 1, 1),
                Ipv4Addr::new(8, 8, 8, 8),
                Ipv4Addr::new(9, 9, 9, 9),
            ]
        );
        assert!(parse_registry_dns_servers("1.1.1.1 not-an-ip").is_err());
    }

    #[test]
    fn netsh_dns_commands_use_locale_invariant_english_and_numeric_index() {
        let set_cmds = build_netsh_set_dns_commands(
            17,
            &[Ipv4Addr::new(1, 1, 1, 1), Ipv4Addr::new(8, 8, 8, 8)],
        );
        assert_eq!(set_cmds.len(), 2);
        assert_eq!(
            set_cmds[0],
            vec![
                "interface",
                "ipv4",
                "set",
                "dnsservers",
                "name=17",
                "source=static",
                "address=1.1.1.1",
                "register=primary",
                "validate=no",
            ]
        );
        assert_eq!(
            set_cmds[1],
            vec![
                "interface",
                "ipv4",
                "add",
                "dnsservers",
                "name=17",
                "address=8.8.8.8",
                "index=2",
                "validate=no",
            ]
        );
        assert_eq!(
            build_netsh_restore_dns_commands(17, &SavedIpv4Dns::Dhcp),
            vec![vec![
                "interface",
                "ipv4",
                "set",
                "dnsservers",
                "name=17",
                "source=dhcp",
            ]]
        );
        assert_eq!(
            build_netsh_restore_dns_commands(17, &SavedIpv4Dns::StaticNone),
            vec![vec![
                "interface",
                "ipv4",
                "set",
                "dnsservers",
                "name=17",
                "source=static",
                "address=none",
                "validate=no",
            ]]
        );
        assert_eq!(
            build_netsh_restore_dns_commands(
                17,
                &SavedIpv4Dns::Static(vec![Ipv4Addr::new(10, 0, 0, 1)]),
            )[0][6],
            "address=10.0.0.1"
        );
    }
}

//! Dual direct + `ara-relayd` UDP socket adapter implementing `quinn::AsyncUdpSocket`.
//!
//! Direct peer packets apply a 0-byte QUIC v1 Initial Long-Header DPI mask on non-loopback WAN
//! traffic (1-RTT Short-Header packets pass through untouched with zero copy). Packets addressed
//! to synthetic `198.18.x.y` relay addresses are wrapped with `RelayHeader` (28 B) signed via
//! atomic counters into a stack buffer and verified on ingress with per-route `ReplayWindow`.
//! `ARACTRL1` and `ARAPUNCH` packets are intercepted without spawning a second socket.

use std::{
    collections::{HashMap, VecDeque},
    fmt,
    io::{self, IoSliceMut},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6},
    pin::Pin,
    sync::{
        Arc, Mutex, RwLock,
        atomic::{AtomicU32, AtomicU64, Ordering},
    },
    task::{Context, Poll, Waker},
    time::Duration,
};

use ara_identity::{RelaySigner, ReplayWindow, fill_secure_random};
use ara_proto::{ErrorCode, PeerId, RelayHeader};
use quinn::{
    AsyncUdpSocket, UdpPoller,
    udp::{RecvMeta, Transmit},
};
use socket2::{Domain, Protocol, Socket, Type};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, ReadBuf},
    net::{TcpStream, UdpSocket as TokioUdpSocket},
    sync::{mpsc, oneshot},
    task::AbortHandle,
    time::timeout,
};

const UDP_CTRL_MAGIC: &[u8; 8] = b"ARACTRL1";
const UDP_PUNCH_MAGIC: &[u8; 8] = b"ARAPUNCH";
const UDP_REQ_CHALLENGE: u8 = 0x01;
const UDP_REQ_CONFIRM: u8 = 0x02;
const UDP_REQ_REFLEXIVE: u8 = 0x03;
const UDP_RESP_CHALLENGE: u8 = 0x81;
const UDP_RESP_CONFIRM_OK: u8 = 0x82;
const UDP_RESP_REFLEXIVE: u8 = 0x83;
const UDP_CHALLENGE_REQ_LEN: usize = 41;
const UDP_CHALLENGE_RESP_LEN: usize = 41;
const UDP_CONFIRM_REQ_LEN: usize = 73;
const UDP_CONFIRM_RESP_LEN: usize = 57;
const UDP_REFLEXIVE_REQ_LEN: usize = 40;
const UDP_REFLEXIVE_RESP_LEN: usize = 36;
const UDP_PUNCH_LEN: usize = 16;
const MAX_RELAY_ROUTES: usize = 256;
const MAX_PENDING_CTRL: usize = 64;
const QUIC_V1_VERSION: [u8; 4] = [0x00, 0x00, 0x00, 0x01];
const ARA_DPI_MASK_VERSION: [u8; 4] = [0x61, 0x72, 0x61, 0x01];

/// Verified allocation lease returned by `ara-relayd --dynamic`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RelayAllocationLease {
    pub allocation_id: u64,
    pub ttl_ms: u64,
    pub boot_id: [u8; 16],
    pub proof_mac: [u8; 16],
}

struct RelayRouteEntry {
    _peer_id: PeerId,
    relay_udp: SocketAddr,
    relay_hops: u8,
    key_fingerprint: [u8; 32],
    signer: RelaySigner,
    tx_counter: AtomicU32,
    rx_handle: u64,
    rx_window: Mutex<ReplayWindow>,
}

fn relay_key_fingerprint(tx_key: &[u8; 32], rx_key: &[u8; 32]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(tx_key);
    hasher.update(rx_key);
    *hasher.finalize().as_bytes()
}

struct TcpBridgeRouteEntry {
    pair_id: [u8; 16],
    dead: Arc<std::sync::atomic::AtomicBool>,
    tx: mpsc::Sender<Vec<u8>>,
    rx_queue: Arc<Mutex<VecDeque<Vec<u8>>>>,
    reader_abort: AbortHandle,
    writer_abort: AbortHandle,
}

impl Drop for TcpBridgeRouteEntry {
    fn drop(&mut self) {
        self.reader_abort.abort();
        self.writer_abort.abort();
    }
}

#[derive(Default)]
struct Routes {
    by_rx_handle: HashMap<u64, SocketAddr>,
    prev_rx_by_handle: HashMap<u64, (SocketAddr, Arc<RelayRouteEntry>)>,
    prev_rx_handle_by_peer: HashMap<PeerId, u64>,
    synth_by_peer: HashMap<PeerId, SocketAddr>,
    entries: HashMap<SocketAddr, Arc<RelayRouteEntry>>,
    tcp_synth_by_peer: HashMap<PeerId, SocketAddr>,
    tcp_entries: HashMap<SocketAddr, Arc<TcpBridgeRouteEntry>>,
    known_relays: HashMap<SocketAddr, usize>,
    next_synth_id: u32,
    next_tcp_id: u32,
}

impl Routes {
    fn add_relay_addr(&mut self, addr: SocketAddr) {
        *self.known_relays.entry(addr).or_insert(0) += 1;
    }

    fn remove_relay_addr(&mut self, addr: SocketAddr) {
        if let Some(cnt) = self.known_relays.get_mut(&addr) {
            *cnt = cnt.saturating_sub(1);
            if *cnt == 0 {
                self.known_relays.remove(&addr);
            }
        }
    }

    fn drop_prev_rx_for_peer(&mut self, peer_id: PeerId) {
        if let Some(old_h) = self.prev_rx_handle_by_peer.remove(&peer_id)
            && let Some((_, old_entry)) = self.prev_rx_by_handle.remove(&old_h)
        {
            self.remove_relay_addr(old_entry.relay_udp);
        }
    }
}

struct ChallengeReply {
    nonce: u64,
    expiry_ms: u64,
    token: [u8; 16],
}

struct PendingEntry<T> {
    expected_from: SocketAddr,
    tx: oneshot::Sender<T>,
}

#[derive(Default)]
struct PendingCtrl {
    reflexive: HashMap<u64, PendingEntry<SocketAddr>>,
    challenges: HashMap<PeerId, PendingEntry<ChallengeReply>>,
    confirms: HashMap<PeerId, PendingEntry<RelayAllocationLease>>,
}

pub struct RelayMuxUdpSocket {
    udp: Arc<TokioUdpSocket>,
    local_addr: SocketAddr,
    dual_stack: bool,
    bind_if_index: Arc<AtomicU32>,
    #[cfg(windows)]
    lan_links: RwLock<Vec<(ipnet::Ipv4Net, u32)>>,
    routes: Arc<RwLock<Routes>>,
    pending: Mutex<PendingCtrl>,
    known_ctrl_relay: Mutex<Option<SocketAddr>>,
    tcp_rx_waker: Arc<Mutex<Option<Waker>>>,
    tcp_route_count: Arc<std::sync::atomic::AtomicUsize>,
    tcp_rx_pending: Arc<std::sync::atomic::AtomicUsize>,
    tcp_rr_cursor: std::sync::atomic::AtomicUsize,
    tcp_close_notify: Mutex<Option<Arc<tokio::sync::Notify>>>,
    may_fragment: bool,
    wire_tx_bytes: AtomicU64,
    wire_rx_bytes: AtomicU64,
    relay_encap_bytes: AtomicU64,
    relay_egress_bytes: AtomicU64,
    tcp_bridge_tx_bytes: AtomicU64,
    tcp_bridge_rx_bytes: AtomicU64,
}

impl fmt::Debug for RelayMuxUdpSocket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RelayMuxUdpSocket")
            .field("local_addr", &self.local_addr)
            .finish()
    }
}

pub fn is_synthetic_relay_addr(addr: SocketAddr) -> bool {
    match unmap_rx_addr(addr).ip() {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            o[0] == 198 && (o[1] == 18 || o[1] == 19)
        }
        IpAddr::V6(_) => false,
    }
}

pub fn is_tcp_bridge_synth_addr(addr: SocketAddr) -> bool {
    match unmap_rx_addr(addr).ip() {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            o[0] == 198 && o[1] == 19
        }
        IpAddr::V6(_) => false,
    }
}

fn is_usable_lan_candidate_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            // Exclude Ara TUN VIP range (CGNAT 100.64.0.0/10) and synthetic relay 198.18.0.0/15.
            let is_cgnat_vip = o[0] == 100 && (64..=127).contains(&o[1]);
            let is_synth = o[0] == 198 && (o[1] == 18 || o[1] == 19);
            !v4.is_unspecified()
                && !v4.is_loopback()
                && !v4.is_link_local()
                && !v4.is_broadcast()
                && !v4.is_multicast()
                && !is_cgnat_vip
                && !is_synth
        }
        IpAddr::V6(v6) => {
            let is_link_local = (v6.segments()[0] & 0xffc0) == 0xfe80;
            !v6.is_unspecified()
                && !v6.is_loopback()
                && !v6.is_multicast()
                && !is_link_local
                && v6.to_ipv4_mapped().is_none()
        }
    }
}

fn push_candidate_ip(out: &mut Vec<IpAddr>, ip: IpAddr) {
    if is_usable_lan_candidate_ip(ip) && !out.contains(&ip) {
        out.push(ip);
    }
}

fn probe_route_local_ip(target: SocketAddr) -> Option<IpAddr> {
    let target = if target.port() == 0 {
        SocketAddr::new(target.ip(), 53)
    } else {
        target
    };
    let bind_addr = match target {
        SocketAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
        SocketAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
    };
    let sock = std::net::UdpSocket::bind(bind_addr).ok()?;
    sock.connect(target).ok()?;
    Some(sock.local_addr().ok()?.ip())
}

#[cfg(target_os = "linux")]
fn enumerate_interface_ips(out: &mut Vec<IpAddr>) {
    let mut head: *mut libc::ifaddrs = std::ptr::null_mut();
    // SAFETY: `head` is a valid out-pointer; on success `getifaddrs` allocates a list freed by `freeifaddrs`.
    if unsafe { libc::getifaddrs(&raw mut head) } != 0 || head.is_null() {
        return;
    }
    struct IfAddrsGuard(*mut libc::ifaddrs);
    impl Drop for IfAddrsGuard {
        fn drop(&mut self) {
            // SAFETY: pointer was returned by a successful `getifaddrs` call.
            unsafe { libc::freeifaddrs(self.0) };
        }
    }
    let _guard = IfAddrsGuard(head);
    let mut cur = head;
    let mut steps = 0usize;
    while !cur.is_null() && steps < 1024 {
        steps += 1;
        // SAFETY: `cur` points to an initialized `ifaddrs` node owned by `_guard`.
        let (next, flags, addr) = unsafe { ((*cur).ifa_next, (*cur).ifa_flags, (*cur).ifa_addr) };
        cur = next;
        let up = (flags & libc::IFF_UP as libc::c_uint) != 0;
        let running = (flags & libc::IFF_RUNNING as libc::c_uint) != 0;
        let loopback = (flags & libc::IFF_LOOPBACK as libc::c_uint) != 0;
        if !up || !running || loopback || addr.is_null() {
            continue;
        }
        // SAFETY: `addr` is non-null; `sa_family` selects the concrete sockaddr layout.
        let family = unsafe { (*addr).sa_family } as libc::c_int;
        let ip = match family {
            libc::AF_INET => {
                // SAFETY: `AF_INET` guarantees a `sockaddr_in` payload at `addr`.
                let sa = unsafe { std::ptr::read_unaligned(addr.cast::<libc::sockaddr_in>()) };
                IpAddr::V4(Ipv4Addr::from(sa.sin_addr.s_addr.to_ne_bytes()))
            }
            libc::AF_INET6 => {
                // SAFETY: `AF_INET6` guarantees a `sockaddr_in6` payload at `addr`.
                let sa = unsafe { std::ptr::read_unaligned(addr.cast::<libc::sockaddr_in6>()) };
                IpAddr::V6(Ipv6Addr::from(sa.sin6_addr.s6_addr))
            }
            _ => continue,
        };
        push_candidate_ip(out, ip);
    }
}

#[cfg(windows)]
fn enumerate_interface_ips(out: &mut Vec<IpAddr>) {
    #[repr(C)]
    #[derive(Clone, Copy)]
    struct SocketAddress {
        lp_sockaddr: *const u8,
        i_sockaddr_length: i32,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct IpAdapterUnicastAddressHead {
        _alignment: u64,
        next: *mut IpAdapterUnicastAddressHead,
        address: SocketAddress,
        _prefix_origin: i32,
        _suffix_origin: i32,
        dad_state: i32,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct IpAdapterAddressesHead {
        _alignment: u64,
        next: *mut IpAdapterAddressesHead,
        _adapter_name: *mut u8,
        first_unicast_address: *mut IpAdapterUnicastAddressHead,
        _first_anycast: *mut std::ffi::c_void,
        _first_multicast: *mut std::ffi::c_void,
        _first_dns: *mut std::ffi::c_void,
        _dns_suffix: *mut u16,
        _description: *mut u16,
        _friendly_name: *mut u16,
        _physical_address: [u8; 8],
        _physical_address_length: u32,
        _flags: u32,
        _mtu: u32,
        if_type: u32,
        oper_status: i32,
    }

    #[link(name = "iphlpapi")]
    unsafe extern "system" {
        fn GetAdaptersAddresses(
            family: u32,
            flags: u32,
            reserved: *const std::ffi::c_void,
            adapter_addresses: *mut IpAdapterAddressesHead,
            size_pointer: *mut u32,
        ) -> u32;
    }

    const AF_UNSPEC: u32 = 0;
    const AF_INET: u16 = 2;
    const AF_INET6: u16 = 23;
    const NO_ERROR: u32 = 0;
    const ERROR_BUFFER_OVERFLOW: u32 = 111;
    // Skip anycast (2) | multicast (4) | dns (8) | friendly name (32).
    const GAA_FLAGS: u32 = 2 | 4 | 8 | 32;
    const IF_TYPE_SOFTWARE_LOOPBACK: u32 = 24;
    const IF_OPER_STATUS_UP: i32 = 1;
    const IP_DAD_STATE_PREFERRED: i32 = 4;
    const MAX_BUF_BYTES: usize = 4 * 1024 * 1024;

    let mut buf_len: u32 = 16 * 1024;
    let mut buf: Vec<u64> = Vec::new();
    let mut ok = false;
    for _ in 0..3 {
        let needed = buf_len as usize;
        if needed == 0 || needed > MAX_BUF_BYTES {
            return;
        }
        buf.resize(needed.div_ceil(std::mem::size_of::<u64>()), 0);
        // SAFETY: `buf` is 8-byte aligned and at least `buf_len` bytes long; `GetAdaptersAddresses`
        // either fills it and returns `NO_ERROR` or writes the required byte count into `buf_len`.
        let rc = unsafe {
            GetAdaptersAddresses(
                AF_UNSPEC,
                GAA_FLAGS,
                std::ptr::null(),
                buf.as_mut_ptr().cast::<IpAdapterAddressesHead>(),
                &raw mut buf_len,
            )
        };
        if rc == NO_ERROR {
            ok = true;
            break;
        }
        if rc != ERROR_BUFFER_OVERFLOW {
            return;
        }
    }
    if !ok || (buf_len as usize) < std::mem::size_of::<IpAdapterAddressesHead>() {
        return;
    }

    let mut cur = buf.as_ptr().cast::<IpAdapterAddressesHead>();
    let mut adapters = 0usize;
    while !cur.is_null() && adapters < 256 {
        adapters += 1;
        // SAFETY: `cur` walks the linked list initialized by `GetAdaptersAddresses` inside `buf`.
        let adapter = unsafe { std::ptr::read_unaligned(cur) };
        cur = adapter.next;
        if adapter.oper_status != IF_OPER_STATUS_UP || adapter.if_type == IF_TYPE_SOFTWARE_LOOPBACK
        {
            continue;
        }
        let mut ua = adapter.first_unicast_address;
        let mut addrs = 0usize;
        while !ua.is_null() && addrs < 64 {
            addrs += 1;
            // SAFETY: `ua` walks the unicast list initialized by `GetAdaptersAddresses` inside `buf`.
            let entry = unsafe { std::ptr::read_unaligned(ua) };
            ua = entry.next;
            if entry.dad_state != IP_DAD_STATE_PREFERRED {
                continue;
            }
            let sa = entry.address;
            if sa.lp_sockaddr.is_null() || sa.i_sockaddr_length < 2 {
                continue;
            }
            // SAFETY: `lp_sockaddr` points to `i_sockaddr_length` bytes inside `buf`.
            let bytes = unsafe {
                std::slice::from_raw_parts(sa.lp_sockaddr, sa.i_sockaddr_length as usize)
            };
            let family = u16::from_ne_bytes([bytes[0], bytes[1]]);
            let ip = match family {
                AF_INET if bytes.len() >= 8 => {
                    IpAddr::V4(Ipv4Addr::new(bytes[4], bytes[5], bytes[6], bytes[7]))
                }
                AF_INET6 if bytes.len() >= 24 => {
                    let octets: [u8; 16] = bytes[8..24].try_into().expect("16 bytes");
                    IpAddr::V6(Ipv6Addr::from(octets))
                }
                _ => continue,
            };
            push_candidate_ip(out, ip);
        }
    }
}

#[cfg(not(any(target_os = "linux", windows)))]
fn enumerate_interface_ips(_out: &mut Vec<IpAddr>) {}

/// Best-effort local non-loopback LAN IP discovery without sending any network packets.
/// Prioritizes route-selected local IPs for `extra_targets` (e.g. control/relay endpoints),
/// then default/RFC1918 route probes, then all active non-loopback OS interfaces.
pub fn discover_local_lan_ips_for(extra_targets: &[SocketAddr]) -> Vec<IpAddr> {
    const DEFAULT_PROBES: [SocketAddr; 5] = [
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 53),
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 53),
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), 53),
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(172, 16, 0, 1)), 53),
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 0, 1)), 53),
    ];
    let mut out = Vec::new();
    for &target in extra_targets {
        if let Some(ip) = probe_route_local_ip(target) {
            push_candidate_ip(&mut out, ip);
        }
    }
    for target in DEFAULT_PROBES {
        if let Some(ip) = probe_route_local_ip(target) {
            push_candidate_ip(&mut out, ip);
        }
    }
    enumerate_interface_ips(&mut out);
    out
}

/// Best-effort local non-loopback LAN IP discovery without sending any network packets.
pub fn discover_local_lan_ips() -> Vec<IpAddr> {
    discover_local_lan_ips_for(&[])
}

fn random_nonzero_u64() -> Result<u64, ErrorCode> {
    let mut buf = [0u8; 8];
    loop {
        fill_secure_random(&mut buf)?;
        let v = u64::from_be_bytes(buf);
        if v != 0 {
            return Ok(v);
        }
    }
}

fn next_tx_counter(counter: &AtomicU32) -> io::Result<u32> {
    counter
        .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |c| {
            (c < u32::MAX).then_some(c + 1)
        })
        .map_err(|_| {
            io::Error::new(
                io::ErrorKind::PermissionDenied,
                "relay route counter exhausted",
            )
        })
}

fn mask_long_header_if_wan(
    dest: SocketAddr,
    chunk: &[u8],
    stack: &mut [u8; 2048],
) -> Option<usize> {
    // Only mask non-loopback QUIC v1 Long-Header packets; 1-RTT Short Headers pass zero-copy.
    if dest.ip().is_loopback()
        || chunk.len() < 5
        || chunk.len() > stack.len()
        || (chunk[0] & 0x80) == 0
        || chunk[1..5] != QUIC_V1_VERSION
    {
        return None;
    }
    stack[..chunk.len()].copy_from_slice(chunk);
    stack[1..5].copy_from_slice(&ARA_DPI_MASK_VERSION);
    Some(chunk.len())
}

fn unmask_long_header_if_wan(from: SocketAddr, payload: &mut [u8]) {
    if !from.ip().is_loopback()
        && payload.len() >= 5
        && (payload[0] & 0x80) != 0
        && payload[1..5] == ARA_DPI_MASK_VERSION
    {
        payload[1..5].copy_from_slice(&QUIC_V1_VERSION);
    }
}

/// Enable IP Don't-Fragment so Quinn enables DPLPMTUD instead of freezing MTU at 1200.
/// Do not wrap with `quinn::udp::UdpSocketState`, which turns on Linux `UDP_GRO`.
#[cfg(target_os = "linux")]
fn configure_dont_fragment(sock: &Socket, is_ipv4: bool) -> bool {
    use std::os::fd::AsRawFd;
    let fd = sock.as_raw_fd();
    let set_i32 = |level: libc::c_int, opt: libc::c_int, val: libc::c_int| unsafe {
        libc::setsockopt(
            fd,
            level,
            opt,
            (&raw const val).cast::<libc::c_void>(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        ) == 0
    };
    if is_ipv4 {
        set_i32(
            libc::IPPROTO_IP,
            libc::IP_MTU_DISCOVER,
            libc::IP_PMTUDISC_PROBE,
        ) || set_i32(
            libc::IPPROTO_IP,
            libc::IP_MTU_DISCOVER,
            libc::IP_PMTUDISC_DO,
        )
    } else {
        let v6_ok = (set_i32(
            libc::IPPROTO_IPV6,
            libc::IPV6_MTU_DISCOVER,
            libc::IPV6_PMTUDISC_PROBE,
        ) || set_i32(
            libc::IPPROTO_IPV6,
            libc::IPV6_MTU_DISCOVER,
            libc::IPV6_PMTUDISC_DO,
        )) && set_i32(libc::IPPROTO_IPV6, libc::IPV6_DONTFRAG, 1);
        let _ = set_i32(
            libc::IPPROTO_IP,
            libc::IP_MTU_DISCOVER,
            libc::IP_PMTUDISC_PROBE,
        ) || set_i32(
            libc::IPPROTO_IP,
            libc::IP_MTU_DISCOVER,
            libc::IP_PMTUDISC_DO,
        );
        v6_ok
    }
}

#[cfg(windows)]
fn configure_dont_fragment(sock: &Socket, is_ipv4: bool) -> bool {
    use std::os::windows::io::AsRawSocket;
    #[link(name = "ws2_32")]
    unsafe extern "system" {
        fn setsockopt(s: usize, level: i32, optname: i32, optval: *const u8, optlen: i32) -> i32;
    }
    const IPPROTO_IP: i32 = 0;
    const IPPROTO_IPV6: i32 = 41;
    const IP_DONTFRAGMENT: i32 = 14;
    const IPV6_DONTFRAG: i32 = 14;
    let raw = sock.as_raw_socket() as usize;
    let val: i32 = 1;
    let set = |level: i32, opt: i32| unsafe {
        setsockopt(
            raw,
            level,
            opt,
            (&raw const val).cast::<u8>(),
            std::mem::size_of::<i32>() as i32,
        ) == 0
    };
    if is_ipv4 {
        set(IPPROTO_IP, IP_DONTFRAGMENT)
    } else {
        let v6_ok = set(IPPROTO_IPV6, IPV6_DONTFRAG);
        let _ = set(IPPROTO_IP, IP_DONTFRAGMENT);
        v6_ok
    }
}

#[cfg(not(any(target_os = "linux", windows)))]
fn configure_dont_fragment(_sock: &Socket, _is_ipv4: bool) -> bool {
    false
}

const TCP_BRIDGE_STATUS_OK: u8 = 0x00;
const TCP_BRIDGE_STATUS_EXPIRED: u8 = 0x01;
const TCP_BRIDGE_STATUS_CAPACITY: u8 = 0x02;
const TCP_BRIDGE_STATUS_CONFLICT: u8 = 0x03;

/// Structured failure reason returned by `ara-tcp-bridge --paired`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TcpBridgeConnectError {
    Expired,
    Conflict,
    Capacity,
    InvalidTicket,
    Unreachable,
    Rejected(u8),
}

impl RelayMuxUdpSocket {
    pub fn bind(bind_addr: SocketAddr) -> io::Result<Arc<Self>> {
        let sock = Socket::new(
            Domain::for_address(bind_addr),
            Type::DGRAM,
            Some(Protocol::UDP),
        )?;
        sock.set_nonblocking(true)?;
        let dual_stack = if bind_addr.is_ipv6() && bind_addr.ip().is_unspecified() {
            let _ = sock.set_only_v6(false);
            sock.only_v6().map(|only| !only).unwrap_or(false)
        } else {
            false
        };
        let df_ok = configure_dont_fragment(&sock, bind_addr.is_ipv4());
        for size in [
            8 * 1024 * 1024,
            4 * 1024 * 1024,
            2 * 1024 * 1024,
            1024 * 1024,
        ] {
            if sock.set_recv_buffer_size(size).is_ok() {
                break;
            }
        }
        for size in [
            8 * 1024 * 1024,
            4 * 1024 * 1024,
            2 * 1024 * 1024,
            1024 * 1024,
        ] {
            if sock.set_send_buffer_size(size).is_ok() {
                break;
            }
        }
        sock.bind(&bind_addr.into())?;
        let std_sock: std::net::UdpSocket = sock.into();
        let local_addr = std_sock.local_addr()?;
        let udp = Arc::new(TokioUdpSocket::from_std(std_sock)?);
        Ok(Arc::new(Self {
            udp,
            local_addr,
            dual_stack,
            bind_if_index: Arc::new(AtomicU32::new(0)),
            #[cfg(windows)]
            lan_links: RwLock::default(),
            routes: Arc::new(RwLock::new(Routes::default())),
            pending: Mutex::new(PendingCtrl::default()),
            known_ctrl_relay: Mutex::new(None),
            tcp_rx_waker: Arc::new(Mutex::new(None)),
            tcp_route_count: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            tcp_rx_pending: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            tcp_rr_cursor: std::sync::atomic::AtomicUsize::new(0),
            tcp_close_notify: Mutex::new(None),
            may_fragment: !df_ok,
            wire_tx_bytes: AtomicU64::new(0),
            wire_rx_bytes: AtomicU64::new(0),
            relay_encap_bytes: AtomicU64::new(0),
            relay_egress_bytes: AtomicU64::new(0),
            tcp_bridge_tx_bytes: AtomicU64::new(0),
            tcp_bridge_rx_bytes: AtomicU64::new(0),
        }))
    }

    /// Bind Ara's underlay UDP and future TCP-bridge sockets to the physical NIC on Windows
    /// so newly discovered peers and relays never loop back into Wintun split-default routes.
    pub fn set_physical_uplink(&self, if_index: Option<u32>) {
        let idx = if_index.unwrap_or(0);
        self.bind_if_index.store(idx, Ordering::Release);
        #[cfg(windows)]
        {
            use std::os::windows::io::AsRawSocket;
            self.refresh_lan_links();
            let raw = self.udp.as_raw_socket();
            if self.local_addr.is_ipv6() {
                let _ = ara_platform::app_routing::windows_routes::bind_socket_to_interface(
                    raw, true, idx,
                );
                if self.dual_stack {
                    let _ = ara_platform::app_routing::windows_routes::bind_socket_to_interface(
                        raw, false, idx,
                    );
                }
            } else {
                let _ = ara_platform::app_routing::windows_routes::bind_socket_to_interface(
                    raw, false, idx,
                );
            }
        }
    }

    #[cfg(windows)]
    pub(crate) fn refresh_lan_links(&self) {
        let idx = self.bind_if_index.load(Ordering::Acquire);
        let links = if idx == 0 {
            Vec::new()
        } else {
            ara_platform::app_routing::windows_routes::secondary_ipv4_links(idx)
        };
        *self.lan_links.write().unwrap_or_else(|e| e.into_inner()) = links;
    }

    fn try_send_direct(&self, buf: &[u8], dest: SocketAddr) -> io::Result<usize> {
        let target = self.map_tx_addr(dest);
        #[cfg(windows)]
        {
            use std::os::windows::io::AsRawSocket;
            let uplink = self.bind_if_index.load(Ordering::Acquire);
            if uplink != 0
                && let SocketAddr::V4(v4) = unmap_rx_addr(dest)
                && let Some((net, idx)) = self
                    .lan_links
                    .read()
                    .unwrap_or_else(|e| e.into_inner())
                    .iter()
                    .copied()
                    .find(|(net, _)| net.contains(v4.ip()))
                && idx != uplink
            {
                return self.udp.try_io(tokio::io::Interest::WRITABLE, || {
                    ara_platform::app_routing::windows_routes::send_on_ipv4_link(
                        self.udp.as_raw_socket(),
                        target,
                        buf,
                        net.addr(),
                        idx,
                    )
                });
            }
        }
        self.udp.try_send_to(buf, target)
    }

    pub fn traffic_counters_snapshot(&self) -> crate::metrics_collector::WireCountersSnapshot {
        crate::metrics_collector::WireCountersSnapshot {
            wire_tx_bytes: self.wire_tx_bytes.load(Ordering::Relaxed),
            wire_rx_bytes: self.wire_rx_bytes.load(Ordering::Relaxed),
            relay_encap_bytes: self.relay_encap_bytes.load(Ordering::Relaxed),
            relay_egress_bytes: self.relay_egress_bytes.load(Ordering::Relaxed),
            tcp_bridge_tx_bytes: self.tcp_bridge_tx_bytes.load(Ordering::Relaxed),
            tcp_bridge_rx_bytes: self.tcp_bridge_rx_bytes.load(Ordering::Relaxed),
        }
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn is_dual_stack(&self) -> bool {
        self.dual_stack
    }

    pub fn can_reach_addr(&self, addr: SocketAddr) -> bool {
        addr.is_ipv4() == self.local_addr.is_ipv4()
            || (self.local_addr.is_ipv6() && self.dual_stack)
    }

    fn map_tx_addr(&self, addr: SocketAddr) -> SocketAddr {
        match (self.dual_stack, addr) {
            (true, SocketAddr::V4(v4)) => {
                SocketAddr::V6(SocketAddrV6::new(v4.ip().to_ipv6_mapped(), v4.port(), 0, 0))
            }
            _ => addr,
        }
    }

    fn map_quinn_rx_addr(&self, addr: SocketAddr) -> SocketAddr {
        if self.local_addr.is_ipv6()
            && let SocketAddr::V4(v4) = addr
        {
            return SocketAddr::V6(SocketAddrV6::new(v4.ip().to_ipv6_mapped(), v4.port(), 0, 0));
        }
        addr
    }

    /// Send a 16-byte UDP NAT hole-punch probe (`ARAPUNCH || token`) from this exact socket.
    pub async fn send_hole_punch(&self, target: SocketAddr, token: [u8; 8]) -> io::Result<()> {
        let mut pkt = [0u8; UDP_PUNCH_LEN];
        pkt[..8].copy_from_slice(UDP_PUNCH_MAGIC);
        pkt[8..16].copy_from_slice(&token);
        loop {
            self.udp.writable().await?;
            match self.try_send_direct(&pkt, target) {
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                result => return result.map(|_| ()),
            }
        }
    }

    /// Install or replace the bidirectional relay mapping for `peer_id`.
    /// Returns the synthetic `198.18.x.y:<port>` address Quinn dials.
    pub fn install_relay_route(
        &self,
        peer_id: PeerId,
        relay_udp: SocketAddr,
        tx_handle: u64,
        tx_key: [u8; 32],
        rx_handle: u64,
        rx_key: [u8; 32],
    ) -> Result<SocketAddr, ErrorCode> {
        self.install_relay_route_with_hops(
            peer_id, relay_udp, tx_handle, tx_key, rx_handle, rx_key, 1,
        )
    }

    #[expect(clippy::too_many_arguments)]
    pub fn install_relay_route_with_hops(
        &self,
        peer_id: PeerId,
        relay_udp: SocketAddr,
        tx_handle: u64,
        tx_key: [u8; 32],
        rx_handle: u64,
        rx_key: [u8; 32],
        relay_hops: u8,
    ) -> Result<SocketAddr, ErrorCode> {
        let key_fingerprint = relay_key_fingerprint(&tx_key, &rx_key);
        let mut guard = self.routes.write().unwrap_or_else(|e| e.into_inner());
        if let Some(prev_synth) = guard.synth_by_peer.get(&peer_id).copied()
            && let Some(prev) = guard.entries.get(&prev_synth)
            && prev.signer.handle() == tx_handle
            && prev.rx_handle == rx_handle
            && prev.key_fingerprint == key_fingerprint
            && prev.relay_udp == relay_udp
            && prev.relay_hops == relay_hops
        {
            return Ok(prev_synth);
        }
        // On handle/key rotation for an existing peer, preserve `prev_synth` so live QUIC
        // connections keep transmitting without disconnect, and retain the prior RX handle
        // briefly to accept in-flight packets sent before the remote peer observes the new route.
        let synth = if let Some(prev_synth) = guard.synth_by_peer.get(&peer_id).copied() {
            if let Some(old) = guard.entries.remove(&prev_synth) {
                guard.by_rx_handle.remove(&old.rx_handle);
                guard.drop_prev_rx_for_peer(peer_id);
                if old.rx_handle != rx_handle {
                    guard.prev_rx_handle_by_peer.insert(peer_id, old.rx_handle);
                    guard
                        .prev_rx_by_handle
                        .insert(old.rx_handle, (prev_synth, old));
                } else {
                    guard.remove_relay_addr(old.relay_udp);
                }
            }
            prev_synth
        } else {
            if guard.entries.len() >= MAX_RELAY_ROUTES {
                return Err(ErrorCode::Busy);
            }
            let id = guard.next_synth_id.wrapping_add(1).max(1);
            guard.next_synth_id = id;
            let synth_ip = Ipv4Addr::new(198, 18, ((id >> 8) & 0xff) as u8, (id & 0xff) as u8);
            let synth_port = 40_000u16.wrapping_add((id % 20_000) as u16);
            let synth = SocketAddr::new(IpAddr::V4(synth_ip), synth_port);
            guard.synth_by_peer.insert(peer_id, synth);
            synth
        };
        if let Some((_, evicted)) = guard.prev_rx_by_handle.remove(&rx_handle) {
            guard.remove_relay_addr(evicted.relay_udp);
        }
        guard.by_rx_handle.insert(rx_handle, synth);
        guard.add_relay_addr(relay_udp);
        guard.entries.insert(
            synth,
            Arc::new(RelayRouteEntry {
                _peer_id: peer_id,
                relay_udp,
                relay_hops,
                key_fingerprint,
                signer: RelaySigner::new(tx_handle, tx_key),
                tx_counter: AtomicU32::new(0),
                rx_handle,
                rx_window: Mutex::new(ReplayWindow::new(rx_handle, rx_key)),
            }),
        );
        Ok(synth)
    }

    pub fn relay_hops_for_addr(&self, addr: SocketAddr) -> Option<u8> {
        self.routes
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .entries
            .get(&unmap_rx_addr(addr))
            .map(|e| e.relay_hops)
    }

    pub fn tcp_bridge_synth_addr_for(&self, peer_id: PeerId) -> Option<SocketAddr> {
        self.routes
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .tcp_synth_by_peer
            .get(&peer_id)
            .copied()
    }

    pub fn set_tcp_close_notify(&self, notify: Arc<tokio::sync::Notify>) {
        *self
            .tcp_close_notify
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = Some(notify);
    }

    pub fn has_live_tcp_bridge_route(&self, peer_id: PeerId) -> bool {
        let guard = self.routes.read().unwrap_or_else(|e| e.into_inner());
        guard.tcp_synth_by_peer.get(&peer_id).is_some_and(|synth| {
            guard
                .tcp_entries
                .get(synth)
                .is_some_and(|entry| !entry.dead.load(Ordering::Acquire) && !entry.tx.is_closed())
        })
    }

    /// Connect to `ara-tcp-bridge --paired`, present a 51-byte ticket, verify the 0x00 ack,
    /// and mount length-prefixed framing behind a synthetic `198.19.x.y:<port>` address.
    pub async fn install_tcp_bridge_route(
        &self,
        peer_id: PeerId,
        bridge_addr: SocketAddr,
        pair_id: [u8; 16],
        ticket: &[u8],
    ) -> Result<SocketAddr, TcpBridgeConnectError> {
        if ticket.len() != 51 {
            return Err(TcpBridgeConnectError::InvalidTicket);
        }
        {
            let guard = self.routes.read().unwrap_or_else(|e| e.into_inner());
            if let Some(synth) = guard.tcp_synth_by_peer.get(&peer_id).copied()
                && let Some(entry) = guard.tcp_entries.get(&synth)
                && entry.pair_id == pair_id
                && !entry.dead.load(Ordering::Acquire)
                && !entry.tx.is_closed()
            {
                return Ok(synth);
            }
        }
        let bind_if = self.bind_if_index.load(Ordering::Acquire);
        let mut tcp = timeout(Duration::from_secs(5), async {
            #[cfg(windows)]
            if bind_if > 0 && !bridge_addr.ip().is_loopback() {
                use std::os::windows::io::AsRawSocket;
                let sock = if bridge_addr.is_ipv6() {
                    tokio::net::TcpSocket::new_v6()?
                } else {
                    tokio::net::TcpSocket::new_v4()?
                };
                ara_platform::app_routing::windows_routes::bind_socket_to_interface(
                    sock.as_raw_socket(),
                    bridge_addr.is_ipv6(),
                    bind_if,
                )?;
                return sock.connect(bridge_addr).await;
            }
            let _ = bind_if;
            TcpStream::connect(bridge_addr).await
        })
        .await
        .map_err(|_| TcpBridgeConnectError::Expired)?
        .map_err(|_| TcpBridgeConnectError::Unreachable)?;
        let _ = tcp.set_nodelay(true);
        timeout(Duration::from_secs(5), tcp.write_all(ticket))
            .await
            .map_err(|_| TcpBridgeConnectError::Expired)?
            .map_err(|_| TcpBridgeConnectError::Unreachable)?;
        let _ = timeout(Duration::from_secs(5), tcp.flush()).await;
        let mut ack = [0u8; 1];
        timeout(Duration::from_secs(16), tcp.read_exact(&mut ack))
            .await
            .map_err(|_| TcpBridgeConnectError::Expired)?
            .map_err(|_| TcpBridgeConnectError::Unreachable)?;
        match ack[0] {
            TCP_BRIDGE_STATUS_OK => {}
            TCP_BRIDGE_STATUS_EXPIRED => return Err(TcpBridgeConnectError::Expired),
            TCP_BRIDGE_STATUS_CAPACITY => return Err(TcpBridgeConnectError::Capacity),
            TCP_BRIDGE_STATUS_CONFLICT => return Err(TcpBridgeConnectError::Conflict),
            other => return Err(TcpBridgeConnectError::Rejected(other)),
        }

        let synth = {
            let mut guard = self.routes.write().unwrap_or_else(|e| e.into_inner());
            if guard.tcp_entries.len() >= MAX_RELAY_ROUTES {
                return Err(TcpBridgeConnectError::Capacity);
            }
            let id = guard.next_tcp_id.wrapping_add(1).max(1);
            guard.next_tcp_id = id;
            let synth_ip = Ipv4Addr::new(198, 19, ((id >> 8) & 0xff) as u8, (id & 0xff) as u8);
            let synth_port = 40_000u16.wrapping_add((id % 20_000) as u16);
            SocketAddr::new(IpAddr::V4(synth_ip), synth_port)
        };

        let (mut rd, mut wr) = tcp.into_split();
        let (tx, mut rx) = mpsc::channel::<Vec<u8>>(256);
        let rx_queue = Arc::new(Mutex::new(VecDeque::<Vec<u8>>::with_capacity(64)));
        let rx_queue_r = rx_queue.clone();
        let rx_queue_d = rx_queue.clone();
        let waker_r = self.tcp_rx_waker.clone();
        let route_count_d = self.tcp_route_count.clone();
        let rx_pending_r = self.tcp_rx_pending.clone();
        let rx_pending_d = self.tcp_rx_pending.clone();
        let dead = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let close_notify = self
            .tcp_close_notify
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let mark_dead = move |routes: &Arc<RwLock<Routes>>,
                              dead: &Arc<std::sync::atomic::AtomicBool>,
                              notify: &Option<Arc<tokio::sync::Notify>>| {
            dead.store(true, Ordering::Release);
            let mut removed = false;
            {
                let mut guard = routes.write().unwrap_or_else(|e| e.into_inner());
                if guard
                    .tcp_entries
                    .get(&synth)
                    .is_some_and(|e| Arc::ptr_eq(&e.dead, dead))
                {
                    guard.tcp_entries.remove(&synth);
                    if guard.tcp_synth_by_peer.get(&peer_id) == Some(&synth) {
                        guard.tcp_synth_by_peer.remove(&peer_id);
                    }
                    route_count_d.store(guard.tcp_entries.len(), Ordering::SeqCst);
                    removed = true;
                }
            }
            if removed {
                let mut q = rx_queue_d.lock().unwrap_or_else(|e| e.into_inner());
                let dropped = q.len();
                q.clear();
                drop(q);
                if dropped > 0 {
                    let _ = rx_pending_d.fetch_update(Ordering::SeqCst, Ordering::SeqCst, |c| {
                        Some(c.saturating_sub(dropped))
                    });
                }
            }
            if let Some(n) = notify {
                n.notify_waiters();
            }
        };
        let routes_w = self.routes.clone();
        let dead_w = dead.clone();
        let notify_w = close_notify.clone();
        let mark_dead_w = mark_dead.clone();
        let writer = tokio::spawn(async move {
            let mut frame_buf = Vec::with_capacity(2050);
            while let Some(pkt) = rx.recv().await {
                if pkt.is_empty() || pkt.len() > 2048 {
                    continue;
                }
                frame_buf.clear();
                frame_buf.extend_from_slice(&(pkt.len() as u16).to_be_bytes());
                frame_buf.extend_from_slice(&pkt);
                if wr.write_all(&frame_buf).await.is_err() {
                    break;
                }
            }
            mark_dead_w(&routes_w, &dead_w, &notify_w);
        });
        let routes_r = self.routes.clone();
        let dead_r = dead.clone();
        let notify_r = close_notify;
        let reader = tokio::spawn(async move {
            let mut len_buf = [0u8; 2];
            loop {
                if rd.read_exact(&mut len_buf).await.is_err() {
                    break;
                }
                let n = usize::from(u16::from_be_bytes(len_buf));
                if n == 0 || n > 2048 {
                    break;
                }
                let mut pkt = vec![0u8; n];
                if rd.read_exact(&mut pkt).await.is_err() {
                    break;
                }
                let mut evicted = false;
                {
                    let mut q = rx_queue_r.lock().unwrap_or_else(|e| e.into_inner());
                    if q.len() >= 512 {
                        q.pop_front();
                        evicted = true;
                    }
                    q.push_back(pkt);
                }
                if !evicted {
                    rx_pending_r.fetch_add(1, Ordering::SeqCst);
                }
                if let Some(w) = waker_r.lock().unwrap_or_else(|e| e.into_inner()).take() {
                    w.wake();
                }
            }
            mark_dead(&routes_r, &dead_r, &notify_r);
        });

        let mut guard = self.routes.write().unwrap_or_else(|e| e.into_inner());
        if let Some(prev_synth) = guard.tcp_synth_by_peer.remove(&peer_id)
            && let Some(prev) = guard.tcp_entries.remove(&prev_synth)
        {
            let dropped = prev
                .rx_queue
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .len();
            if dropped > 0 {
                let _ = self
                    .tcp_rx_pending
                    .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |c| {
                        Some(c.saturating_sub(dropped))
                    });
            }
        }
        if guard.tcp_entries.len() >= MAX_RELAY_ROUTES {
            reader.abort();
            writer.abort();
            return Err(TcpBridgeConnectError::Capacity);
        }
        let entry = Arc::new(TcpBridgeRouteEntry {
            pair_id,
            dead,
            tx,
            rx_queue,
            reader_abort: reader.abort_handle(),
            writer_abort: writer.abort_handle(),
        });
        guard.tcp_synth_by_peer.insert(peer_id, synth);
        guard.tcp_entries.insert(synth, entry);
        self.tcp_route_count
            .store(guard.tcp_entries.len(), Ordering::SeqCst);
        drop(guard);
        if let Some(w) = self
            .tcp_rx_waker
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
        {
            w.wake();
        }
        Ok(synth)
    }

    pub fn remove_tcp_bridge_route_if_synth(
        &self,
        peer_id: PeerId,
        expected_synth: SocketAddr,
    ) -> bool {
        let mut guard = self.routes.write().unwrap_or_else(|e| e.into_inner());
        if guard.tcp_synth_by_peer.get(&peer_id) != Some(&expected_synth) {
            return false;
        }
        guard.tcp_synth_by_peer.remove(&peer_id);
        let removed = guard.tcp_entries.remove(&expected_synth);
        self.tcp_route_count
            .store(guard.tcp_entries.len(), Ordering::SeqCst);
        drop(guard);
        if let Some(old) = removed {
            let dropped = old.rx_queue.lock().unwrap_or_else(|e| e.into_inner()).len();
            if dropped > 0 {
                let _ = self
                    .tcp_rx_pending
                    .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |c| {
                        Some(c.saturating_sub(dropped))
                    });
            }
            return true;
        }
        false
    }

    pub fn remove_relay_route(&self, peer_id: PeerId) {
        let mut guard = self.routes.write().unwrap_or_else(|e| e.into_inner());
        if let Some(synth) = guard.synth_by_peer.remove(&peer_id)
            && let Some(old) = guard.entries.remove(&synth)
        {
            guard.by_rx_handle.remove(&old.rx_handle);
            guard.remove_relay_addr(old.relay_udp);
        }
        guard.drop_prev_rx_for_peer(peer_id);
        if let Some(synth) = guard.tcp_synth_by_peer.remove(&peer_id)
            && let Some(old) = guard.tcp_entries.remove(&synth)
        {
            let dropped = old.rx_queue.lock().unwrap_or_else(|e| e.into_inner()).len();
            if dropped > 0 {
                let _ = self
                    .tcp_rx_pending
                    .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |c| {
                        Some(c.saturating_sub(dropped))
                    });
            }
            self.tcp_route_count
                .store(guard.tcp_entries.len(), Ordering::SeqCst);
        }
    }

    pub fn retain_routes(&self, keep: &std::collections::HashSet<PeerId>) {
        let mut guard = self.routes.write().unwrap_or_else(|e| e.into_inner());
        let departed: Vec<PeerId> = guard
            .synth_by_peer
            .keys()
            .copied()
            .filter(|peer_id| !keep.contains(peer_id))
            .collect();
        for peer_id in departed {
            if let Some(synth) = guard.synth_by_peer.remove(&peer_id)
                && let Some(old) = guard.entries.remove(&synth)
            {
                guard.by_rx_handle.remove(&old.rx_handle);
                guard.remove_relay_addr(old.relay_udp);
            }
            guard.drop_prev_rx_for_peer(peer_id);
        }
        let departed_tcp: Vec<PeerId> = guard
            .tcp_synth_by_peer
            .keys()
            .copied()
            .filter(|peer_id| !keep.contains(peer_id))
            .collect();
        let mut dropped_total = 0usize;
        for peer_id in departed_tcp {
            if let Some(synth) = guard.tcp_synth_by_peer.remove(&peer_id)
                && let Some(old) = guard.tcp_entries.remove(&synth)
            {
                dropped_total += old.rx_queue.lock().unwrap_or_else(|e| e.into_inner()).len();
            }
        }
        if dropped_total > 0 {
            let _ = self
                .tcp_rx_pending
                .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |c| {
                    Some(c.saturating_sub(dropped_total))
                });
        }
        self.tcp_route_count
            .store(guard.tcp_entries.len(), Ordering::SeqCst);
    }

    pub fn synthetic_addr_for(&self, peer_id: PeerId) -> Option<SocketAddr> {
        self.routes
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .synth_by_peer
            .get(&peer_id)
            .copied()
    }

    pub fn clear_routes(&self) {
        let mut guard = self.routes.write().unwrap_or_else(|e| e.into_inner());
        guard.by_rx_handle.clear();
        guard.prev_rx_by_handle.clear();
        guard.prev_rx_handle_by_peer.clear();
        guard.synth_by_peer.clear();
        guard.entries.clear();
        guard.tcp_synth_by_peer.clear();
        guard.tcp_entries.clear();
        guard.known_relays.clear();
        self.tcp_route_count.store(0, Ordering::SeqCst);
        self.tcp_rx_pending.store(0, Ordering::SeqCst);
    }

    /// Ask `ara-relayd` for this socket's observed public `(ip, port)` via `UDP_REQ_REFLEXIVE`.
    pub async fn discover_reflexive_addr(
        &self,
        relay_addr: SocketAddr,
        wait: Duration,
    ) -> Result<SocketAddr, ErrorCode> {
        *self
            .known_ctrl_relay
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = Some(relay_addr);
        let nonce = random_nonzero_u64()?;
        let (tx, rx) = oneshot::channel();
        {
            let mut pending = self.pending.lock().unwrap_or_else(|e| e.into_inner());
            if pending.reflexive.len() >= MAX_PENDING_CTRL {
                pending.reflexive.clear();
            }
            pending.reflexive.insert(
                nonce,
                PendingEntry {
                    expected_from: relay_addr,
                    tx,
                },
            );
        }
        let mut req = [0u8; UDP_REFLEXIVE_REQ_LEN];
        req[..8].copy_from_slice(UDP_CTRL_MAGIC);
        req[8] = UDP_REQ_REFLEXIVE;
        req[9..17].copy_from_slice(&nonce.to_be_bytes());
        if self
            .udp
            .send_to(&req, self.map_tx_addr(relay_addr))
            .await
            .is_err()
        {
            self.pending
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .reflexive
                .remove(&nonce);
            return Err(ErrorCode::NotFound);
        }
        match timeout(wait, rx).await {
            Ok(Ok(addr)) => Ok(addr),
            _ => {
                self.pending
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .reflexive
                    .remove(&nonce);
                Err(ErrorCode::Expired)
            }
        }
    }

    /// Perform the stateless challenge/confirm handshake with `ara-relayd` from this exact UDP socket.
    pub async fn allocate_on_relay(
        &self,
        relay_addr: SocketAddr,
        peer_id: PeerId,
        wait: Duration,
    ) -> Result<RelayAllocationLease, ErrorCode> {
        *self
            .known_ctrl_relay
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = Some(relay_addr);
        let (ch_tx, ch_rx) = oneshot::channel();
        {
            let mut pending = self.pending.lock().unwrap_or_else(|e| e.into_inner());
            if pending.challenges.len() >= MAX_PENDING_CTRL {
                pending.challenges.clear();
            }
            pending.challenges.insert(
                peer_id,
                PendingEntry {
                    expected_from: relay_addr,
                    tx: ch_tx,
                },
            );
        }
        let mut ch_req = [0u8; UDP_CHALLENGE_REQ_LEN];
        ch_req[..8].copy_from_slice(UDP_CTRL_MAGIC);
        ch_req[8] = UDP_REQ_CHALLENGE;
        ch_req[9..41].copy_from_slice(&peer_id.0);
        if self
            .udp
            .send_to(&ch_req, self.map_tx_addr(relay_addr))
            .await
            .is_err()
        {
            self.pending
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .challenges
                .remove(&peer_id);
            return Err(ErrorCode::NotFound);
        }
        let ch = match timeout(wait, ch_rx).await {
            Ok(Ok(c)) => c,
            _ => {
                self.pending
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .challenges
                    .remove(&peer_id);
                return Err(ErrorCode::Expired);
            }
        };

        let (ok_tx, ok_rx) = oneshot::channel();
        {
            let mut pending = self.pending.lock().unwrap_or_else(|e| e.into_inner());
            if pending.confirms.len() >= MAX_PENDING_CTRL {
                pending.confirms.clear();
            }
            pending.confirms.insert(
                peer_id,
                PendingEntry {
                    expected_from: relay_addr,
                    tx: ok_tx,
                },
            );
        }
        let mut cfm_req = [0u8; UDP_CONFIRM_REQ_LEN];
        cfm_req[..8].copy_from_slice(UDP_CTRL_MAGIC);
        cfm_req[8] = UDP_REQ_CONFIRM;
        cfm_req[9..41].copy_from_slice(&peer_id.0);
        cfm_req[41..49].copy_from_slice(&ch.nonce.to_be_bytes());
        cfm_req[49..57].copy_from_slice(&ch.expiry_ms.to_be_bytes());
        cfm_req[57..73].copy_from_slice(&ch.token);
        if self
            .udp
            .send_to(&cfm_req, self.map_tx_addr(relay_addr))
            .await
            .is_err()
        {
            self.pending
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .confirms
                .remove(&peer_id);
            return Err(ErrorCode::NotFound);
        }
        match timeout(wait, ok_rx).await {
            Ok(Ok(lease)) => Ok(lease),
            _ => {
                self.pending
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .confirms
                    .remove(&peer_id);
                Err(ErrorCode::Expired)
            }
        }
    }

    fn handle_ctrl_reply(&self, from: SocketAddr, pkt: &[u8]) {
        if pkt.len() < 9 || &pkt[..8] != UDP_CTRL_MAGIC {
            return;
        }
        match pkt[8] {
            UDP_RESP_REFLEXIVE if pkt.len() == UDP_REFLEXIVE_RESP_LEN => {
                let nonce = u64::from_be_bytes(pkt[9..17].try_into().expect("8 bytes"));
                let ip = match pkt[17] {
                    4 => {
                        let b: [u8; 4] = pkt[18..22].try_into().expect("4 bytes");
                        IpAddr::V4(Ipv4Addr::from(b))
                    }
                    6 => {
                        let b: [u8; 16] = pkt[18..34].try_into().expect("16 bytes");
                        IpAddr::V6(Ipv6Addr::from(b))
                    }
                    _ => return,
                };
                let port = u16::from_be_bytes(pkt[34..36].try_into().expect("2 bytes"));
                let mut pending = self.pending.lock().unwrap_or_else(|e| e.into_inner());
                if pending
                    .reflexive
                    .get(&nonce)
                    .is_some_and(|e| e.expected_from == from)
                    && let Some(entry) = pending.reflexive.remove(&nonce)
                {
                    let _ = entry.tx.send(SocketAddr::new(ip, port));
                }
            }
            UDP_RESP_CHALLENGE if pkt.len() == UDP_CHALLENGE_RESP_LEN => {
                let nonce = u64::from_be_bytes(pkt[9..17].try_into().expect("8 bytes"));
                let expiry_ms = u64::from_be_bytes(pkt[17..25].try_into().expect("8 bytes"));
                let mut token = [0u8; 16];
                token.copy_from_slice(&pkt[25..41]);
                let mut pending = self.pending.lock().unwrap_or_else(|e| e.into_inner());
                // Match strictly by expected relay source address; never pop unrelated entries.
                let matching_peer = pending
                    .challenges
                    .iter()
                    .find(|(_, e)| e.expected_from == from)
                    .map(|(p, _)| *p);
                if let Some(peer) = matching_peer
                    && let Some(entry) = pending.challenges.remove(&peer)
                {
                    let _ = entry.tx.send(ChallengeReply {
                        nonce,
                        expiry_ms,
                        token,
                    });
                }
            }
            UDP_RESP_CONFIRM_OK if pkt.len() == UDP_CONFIRM_RESP_LEN => {
                let allocation_id = u64::from_be_bytes(pkt[9..17].try_into().expect("8 bytes"));
                let ttl_ms = u64::from_be_bytes(pkt[17..25].try_into().expect("8 bytes"));
                let mut boot_id = [0u8; 16];
                boot_id.copy_from_slice(&pkt[25..41]);
                let mut proof_mac = [0u8; 16];
                proof_mac.copy_from_slice(&pkt[41..57]);
                let mut pending = self.pending.lock().unwrap_or_else(|e| e.into_inner());
                let matching_peer = pending
                    .confirms
                    .iter()
                    .find(|(_, e)| e.expected_from == from)
                    .map(|(p, _)| *p);
                if let Some(peer) = matching_peer
                    && let Some(entry) = pending.confirms.remove(&peer)
                {
                    let _ = entry.tx.send(RelayAllocationLease {
                        allocation_id,
                        ttl_ms,
                        boot_id,
                        proof_mac,
                    });
                }
            }
            _ => {}
        }
    }

    fn process_incoming_packet(
        &self,
        from: SocketAddr,
        data: &[u8],
        out_buf: &mut IoSliceMut<'_>,
    ) -> Option<RecvMeta> {
        if data.len() >= UDP_CTRL_MAGIC.len() && &data[..UDP_CTRL_MAGIC.len()] == UDP_CTRL_MAGIC {
            self.handle_ctrl_reply(from, data);
            return None;
        }
        if data.len() >= UDP_PUNCH_MAGIC.len() && &data[..UDP_PUNCH_MAGIC.len()] == UDP_PUNCH_MAGIC
        {
            return None;
        }
        let is_known_relay = self
            .known_ctrl_relay
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_some_and(|r| r == from)
            || self
                .routes
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .known_relays
                .contains_key(&from);
        if data.len() > RelayHeader::LEN
            && let Ok(hdr) = RelayHeader::decode(&data[..RelayHeader::LEN])
        {
            let entry_opt = {
                let guard = self.routes.read().unwrap_or_else(|e| e.into_inner());
                guard
                    .by_rx_handle
                    .get(&hdr.route_handle)
                    .copied()
                    .and_then(|synth| guard.entries.get(&synth).cloned().map(|e| (synth, e)))
                    .or_else(|| guard.prev_rx_by_handle.get(&hdr.route_handle).cloned())
            };
            if let Some((synth, entry)) = entry_opt
                && entry.relay_udp == from
                && entry
                    .rx_window
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .verify(&hdr, &data[RelayHeader::LEN..])
                    .is_ok()
            {
                let payload = &data[RelayHeader::LEN..];
                let take = payload.len().min(out_buf.len());
                out_buf[..take].copy_from_slice(&payload[..take]);
                self.wire_rx_bytes
                    .fetch_add(data.len() as u64, Ordering::Relaxed);
                self.relay_encap_bytes
                    .fetch_add(RelayHeader::LEN as u64, Ordering::Relaxed);
                return Some(RecvMeta {
                    addr: self.map_quinn_rx_addr(synth),
                    len: take,
                    stride: take,
                    ecn: None,
                    dst_ip: None,
                });
            }
        }
        // Drop unverified packets originating from any known relay address or spoofed synthetic IP.
        if is_known_relay || is_synthetic_relay_addr(from) {
            return None;
        }
        let take = data.len().min(out_buf.len());
        out_buf[..take].copy_from_slice(&data[..take]);
        unmask_long_header_if_wan(from, &mut out_buf[..take]);
        self.wire_rx_bytes
            .fetch_add(data.len() as u64, Ordering::Relaxed);
        Some(RecvMeta {
            addr: self.map_quinn_rx_addr(from),
            len: take,
            stride: take,
            ecn: None,
            dst_ip: None,
        })
    }
}

struct RelayUdpPoller {
    udp: Arc<TokioUdpSocket>,
}

impl fmt::Debug for RelayUdpPoller {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RelayUdpPoller").finish_non_exhaustive()
    }
}

impl UdpPoller for RelayUdpPoller {
    fn poll_writable(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.udp.poll_send_ready(cx)
    }
}

/// Match `quinn-udp` send-side error handling: only `WouldBlock` propagates back to Quinn;
/// other OS send errors (EMSGSIZE, EPERM, ENETUNREACH, WSAECONNRESET, etc.) drop this datagram
/// so `ConnectionDriver` stays alive and recovers when the link returns.
fn is_ignorable_udp_send_error(err: &io::Error) -> bool {
    err.kind() != io::ErrorKind::WouldBlock
}

fn is_transient_udp_recv_error(err: &io::Error) -> bool {
    if matches!(
        err.kind(),
        io::ErrorKind::Interrupted
            | io::ErrorKind::ConnectionRefused
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::NetworkUnreachable
            | io::ErrorKind::HostUnreachable
            | io::ErrorKind::PermissionDenied
    ) {
        return true;
    }
    #[cfg(target_os = "linux")]
    {
        err.raw_os_error() == Some(libc::EMSGSIZE)
    }
    #[cfg(windows)]
    {
        matches!(err.raw_os_error(), Some(10040 | 10052 | 10054))
    }
    #[cfg(not(any(target_os = "linux", windows)))]
    {
        false
    }
}

pub(crate) fn unmap_rx_addr(addr: SocketAddr) -> SocketAddr {
    match addr {
        SocketAddr::V6(v6) => match v6.ip().to_ipv4_mapped() {
            Some(v4) => SocketAddr::V4(SocketAddrV4::new(v4, v6.port())),
            None => addr,
        },
        v4 => v4,
    }
}

fn map_udp_send_result(res: io::Result<usize>) -> io::Result<bool> {
    match res {
        Ok(_) => Ok(true),
        Err(err) if is_ignorable_udp_send_error(&err) => {
            tracing::debug!(
                error = %err,
                "dropping UDP datagram after non-fatal OS send error"
            );
            Ok(false)
        }
        Err(err) => Err(err),
    }
}

impl AsyncUdpSocket for RelayMuxUdpSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(RelayUdpPoller {
            udp: self.udp.clone(),
        })
    }

    fn try_send(&self, transmit: &Transmit) -> io::Result<()> {
        let dest = unmap_rx_addr(transmit.destination);
        let seg_size = transmit
            .segment_size
            .unwrap_or(transmit.contents.len())
            .max(1);
        let mut stack = [0u8; 2048];
        // Direct UDP packets do not need a relay lookup.
        if !is_synthetic_relay_addr(dest) {
            for chunk in transmit.contents.chunks(seg_size) {
                let slice = match mask_long_header_if_wan(dest, chunk, &mut stack) {
                    Some(n) => &stack[..n],
                    None => chunk,
                };
                if map_udp_send_result(self.try_send_direct(slice, dest))? {
                    self.wire_tx_bytes
                        .fetch_add(slice.len() as u64, Ordering::Relaxed);
                }
            }
            return Ok(());
        }
        let (route, tcp_route) = {
            let guard = self.routes.read().unwrap_or_else(|e| e.into_inner());
            (
                guard.entries.get(&dest).cloned(),
                guard.tcp_entries.get(&dest).cloned(),
            )
        };
        if let Some(entry) = tcp_route {
            if entry.dead.load(Ordering::Acquire) {
                return Err(io::Error::new(
                    io::ErrorKind::NotConnected,
                    "tcp bridge route closed",
                ));
            }
            for chunk in transmit.contents.chunks(seg_size) {
                match entry.tx.try_send(chunk.to_vec()) {
                    Ok(()) => {
                        self.tcp_bridge_tx_bytes
                            .fetch_add(chunk.len() as u64, Ordering::Relaxed);
                    }
                    Err(mpsc::error::TrySendError::Full(_)) => {
                        // Drop only this congested TCP-bridge datagram so QUIC loss recovery backs
                        // off this peer without stalling Direct UDP or other peers on the socket.
                        metrics::counter!("ara_tcp_bridge_tx_drops_total").increment(1);
                        return Ok(());
                    }
                    Err(mpsc::error::TrySendError::Closed(_)) => {
                        return Err(io::Error::new(
                            io::ErrorKind::NotConnected,
                            "tcp bridge route closed",
                        ));
                    }
                }
            }
            return Ok(());
        }
        if let Some(entry) = route {
            for chunk in transmit.contents.chunks(seg_size) {
                let frame_len = RelayHeader::LEN + chunk.len();
                if frame_len > stack.len() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "relay datagram exceeds buffer",
                    ));
                }
                let ctr = next_tx_counter(&entry.tx_counter)?;
                let hdr = entry.signer.sign(ctr, chunk);
                stack[..RelayHeader::LEN].copy_from_slice(&hdr.encode());
                stack[RelayHeader::LEN..frame_len].copy_from_slice(chunk);
                if map_udp_send_result(
                    self.udp
                        .try_send_to(&stack[..frame_len], self.map_tx_addr(entry.relay_udp)),
                )? {
                    let hops = u64::from(entry.relay_hops.max(1));
                    self.wire_tx_bytes
                        .fetch_add(frame_len as u64, Ordering::Relaxed);
                    self.relay_encap_bytes
                        .fetch_add(RelayHeader::LEN as u64, Ordering::Relaxed);
                    self.relay_egress_bytes
                        .fetch_add((frame_len as u64).saturating_mul(hops), Ordering::Relaxed);
                }
            }
            return Ok(());
        }
        Err(io::Error::new(
            io::ErrorKind::NotConnected,
            "missing relay route",
        ))
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let cap = bufs.len().min(meta.len()).min(32);
        if cap == 0 {
            return Poll::Ready(Ok(0));
        }
        let mut scratch = [0u8; 2048];
        let mut retried_after_waker = false;
        'outer: loop {
            let mut count = 0usize;
            let mut tcp_more_pending = false;
            if self.tcp_route_count.load(Ordering::SeqCst) > 0
                && self.tcp_rx_pending.load(Ordering::SeqCst) > 0
            {
                let tcp_cap = (cap / 2).max(1);
                let guard = self.routes.read().unwrap_or_else(|e| e.into_inner());
                let entry_count = guard.tcp_entries.len();
                if entry_count > 0 {
                    let start = self.tcp_rr_cursor.fetch_add(1, Ordering::Relaxed) % entry_count;
                    let mut popped_tcp = 0usize;
                    for (&synth, entry) in guard
                        .tcp_entries
                        .iter()
                        .skip(start)
                        .chain(guard.tcp_entries.iter().take(start))
                    {
                        if count >= tcp_cap {
                            break;
                        }
                        let mut q = entry.rx_queue.lock().unwrap_or_else(|e| e.into_inner());
                        while count < tcp_cap {
                            let Some(pkt) = q.pop_front() else {
                                break;
                            };
                            let take = pkt.len().min(bufs[count].len());
                            bufs[count][..take].copy_from_slice(&pkt[..take]);
                            self.tcp_bridge_rx_bytes
                                .fetch_add(pkt.len() as u64, Ordering::Relaxed);
                            meta[count] = RecvMeta {
                                addr: self.map_quinn_rx_addr(synth),
                                len: take,
                                stride: take,
                                ecn: None,
                                dst_ip: None,
                            };
                            count += 1;
                            popped_tcp += 1;
                        }
                    }
                    if popped_tcp > 0 {
                        let prev = self
                            .tcp_rx_pending
                            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |c| {
                                Some(c.saturating_sub(popped_tcp))
                            })
                            .unwrap_or(0);
                        tcp_more_pending = prev > popped_tcp;
                    } else {
                        tcp_more_pending = self.tcp_rx_pending.load(Ordering::SeqCst) > 0;
                    }
                }
            }
            loop {
                while count < cap {
                    let (len, from) = if count == 0 {
                        let mut rb = ReadBuf::new(&mut scratch);
                        match self.udp.poll_recv_from(cx, &mut rb) {
                            Poll::Ready(Ok(addr)) => (rb.filled().len(), unmap_rx_addr(addr)),
                            Poll::Ready(Err(err)) if is_transient_udp_recv_error(&err) => {
                                continue;
                            }
                            Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                            Poll::Pending => {
                                *self.tcp_rx_waker.lock().unwrap_or_else(|e| e.into_inner()) =
                                    Some(cx.waker().clone());
                                if !retried_after_waker
                                    && self.tcp_route_count.load(Ordering::SeqCst) > 0
                                    && self.tcp_rx_pending.load(Ordering::SeqCst) > 0
                                {
                                    retried_after_waker = true;
                                    continue 'outer;
                                }
                                return Poll::Pending;
                            }
                        }
                    } else {
                        match self.udp.try_recv_from(&mut scratch) {
                            Ok((n, addr)) => (n, unmap_rx_addr(addr)),
                            Err(err) if err.kind() == io::ErrorKind::WouldBlock => break,
                            Err(err) if is_transient_udp_recv_error(&err) => {
                                continue;
                            }
                            Err(_) => break,
                        }
                    };
                    if let Some(m) =
                        self.process_incoming_packet(from, &scratch[..len], &mut bufs[count])
                    {
                        meta[count] = m;
                        count += 1;
                    }
                }
                if count > 0 {
                    if tcp_more_pending {
                        cx.waker().wake_by_ref();
                    }
                    return Poll::Ready(Ok(count));
                }
            }
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.local_addr)
    }

    fn may_fragment(&self) -> bool {
        self.may_fragment
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(windows)]
    #[tokio::test]
    async fn pinned_udp_keeps_its_port_on_another_ipv4_link() {
        use ara_platform::app_routing::windows_routes::secondary_ipv4_links;

        let Some((link, _)) = secondary_ipv4_links(1).into_iter().next() else {
            return;
        };
        let peer = TokioUdpSocket::bind((link.addr(), 0)).await.unwrap();
        let target = peer.local_addr().unwrap();
        for bind in ["0.0.0.0:0", "[::]:0"] {
            let sender = RelayMuxUdpSocket::bind(bind.parse().unwrap()).unwrap();
            if !sender.can_reach_addr(target) {
                continue;
            }
            sender.set_physical_uplink(Some(1));
            sender.send_hole_punch(target, [7; 8]).await.unwrap();
            let mut buf = [0; UDP_PUNCH_LEN];
            let (len, src) = timeout(Duration::from_secs(2), peer.recv_from(&mut buf))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(len, UDP_PUNCH_LEN);
            assert_eq!(&buf[8..], &[7; 8]);
            assert_eq!(src, SocketAddr::new(target.ip(), sender.local_addr.port()));
            sender.set_physical_uplink(None);
            assert!(sender.lan_links.read().unwrap().is_empty());
        }
    }

    #[test]
    fn wan_dpi_mask_roundtrips_long_header_and_skips_short_header() {
        let wan: SocketAddr = "203.0.113.10:51820".parse().unwrap();
        let lo: SocketAddr = "127.0.0.1:51820".parse().unwrap();
        let mut stack = [0u8; 2048];

        let mut initial = vec![0xc3, 0x00, 0x00, 0x00, 0x01, 0x08, 0xaa, 0xbb];
        let masked_len = mask_long_header_if_wan(wan, &initial, &mut stack).expect("masked");
        assert_eq!(&stack[1..5], &ARA_DPI_MASK_VERSION);
        unmask_long_header_if_wan(wan, &mut stack[..masked_len]);
        assert_eq!(&stack[..masked_len], &initial[..]);

        // Loopback stays unmodified so local raw Quinn tests remain compatible.
        assert!(mask_long_header_if_wan(lo, &initial, &mut stack).is_none());

        // 1-RTT Short-Header packets have high bit 0 -> zero-copy bypass.
        let short_hdr = vec![0x40, 0x00, 0x00, 0x00, 0x01, 0x99];
        assert!(mask_long_header_if_wan(wan, &short_hdr, &mut stack).is_none());
        initial[0] = 0x40;
        assert!(mask_long_header_if_wan(wan, &initial, &mut stack).is_none());
    }

    #[tokio::test]
    async fn process_incoming_drops_spoofed_synthetic_relay_source() {
        let sock = RelayMuxUdpSocket::bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let spoof: SocketAddr = "198.18.0.1:51820".parse().unwrap();
        let mut out = [0u8; 2048];
        let mut slice = IoSliceMut::new(&mut out);
        assert!(
            sock.process_incoming_packet(spoof, &[0x40; 64], &mut slice)
                .is_none()
        );
    }

    #[tokio::test]
    async fn relay_socket_enables_dont_fragment_and_pmtud_grows_above_tun_mtu() {
        use ara_identity::DeviceKey;
        use ara_proto::mux::ALPN_PEER_V2;
        use ara_transport::{PeerAllowlist, quinn_mesh_configs};

        let a_key = DeviceKey::generate().unwrap();
        let b_key = DeviceKey::generate().unwrap();
        let allow_a: PeerAllowlist = Arc::new(RwLock::new(std::collections::HashSet::from([
            b_key.peer_id(),
        ])));
        let allow_b: PeerAllowlist = Arc::new(RwLock::new(std::collections::HashSet::from([
            a_key.peer_id(),
        ])));
        let (srv_a, cli_a) = quinn_mesh_configs(&a_key, allow_a, ALPN_PEER_V2).unwrap();
        let (srv_b, _cli_b) = quinn_mesh_configs(&b_key, allow_b, ALPN_PEER_V2).unwrap();

        let sock_a = RelayMuxUdpSocket::bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let sock_b = RelayMuxUdpSocket::bind("127.0.0.1:0".parse().unwrap()).unwrap();
        assert!(
            !sock_a.may_fragment(),
            "DF must be enabled so Quinn runs DPLPMTUD"
        );
        assert!(
            !sock_b.may_fragment(),
            "DF must be enabled so Quinn runs DPLPMTUD"
        );

        let runtime = quinn::default_runtime().unwrap();
        let mut ep_a = quinn::Endpoint::new_with_abstract_socket(
            quinn::EndpointConfig::default(),
            Some(srv_a),
            sock_a,
            runtime.clone(),
        )
        .unwrap();
        ep_a.set_default_client_config(cli_a);
        let ep_b = quinn::Endpoint::new_with_abstract_socket(
            quinn::EndpointConfig::default(),
            Some(srv_b),
            sock_b,
            runtime,
        )
        .unwrap();
        let b_addr = ep_b.local_addr().unwrap();
        let accept_task = tokio::spawn(async move {
            let inc = ep_b.accept().await.unwrap();
            inc.await.unwrap()
        });
        let conn_a = ep_a.connect(b_addr, "peer.ara").unwrap().await.unwrap();
        let conn_b = accept_task.await.unwrap();
        let target = usize::from(crate::peer_tun::TUN_MTU) + 1;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(6);
        loop {
            if conn_a.max_datagram_size().is_some_and(|m| m >= target) {
                break;
            }
            if tokio::time::Instant::now() >= deadline {
                panic!(
                    "DPLPMTUD did not grow max_datagram_size to >= {target}; got {:?}",
                    conn_a.max_datagram_size()
                );
            }
            let _ = conn_a.send_datagram(bytes::Bytes::from_static(b"probe"));
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        conn_a.close(0u32.into(), b"done");
        conn_b.close(0u32.into(), b"done");
    }

    #[test]
    fn udp_send_result_propagates_only_would_block_and_drops_os_errors() {
        #[cfg(target_os = "linux")]
        {
            let emsgsize = io::Error::from_raw_os_error(libc::EMSGSIZE);
            let eperm = io::Error::from_raw_os_error(libc::EPERM);
            let eagain = io::Error::from_raw_os_error(libc::EAGAIN);
            assert!(is_ignorable_udp_send_error(&emsgsize));
            assert!(is_ignorable_udp_send_error(&eperm));
            assert!(!map_udp_send_result(Err(emsgsize)).unwrap());
            assert!(!map_udp_send_result(Err(eperm)).unwrap());
            assert!(!is_ignorable_udp_send_error(&eagain));
            assert!(is_transient_udp_recv_error(&io::Error::from_raw_os_error(
                libc::EMSGSIZE
            )));
        }
        #[cfg(windows)]
        {
            let wsa_emsgsize = io::Error::from_raw_os_error(10040);
            let wsa_connreset = io::Error::from_raw_os_error(10054);
            let wsa_netreset = io::Error::from_raw_os_error(10052);
            let wsa_wouldblock = io::Error::from_raw_os_error(10035);
            assert!(is_ignorable_udp_send_error(&wsa_emsgsize));
            assert!(is_ignorable_udp_send_error(&wsa_connreset));
            assert!(!map_udp_send_result(Err(wsa_emsgsize)).unwrap());
            assert!(!map_udp_send_result(Err(wsa_connreset)).unwrap());
            assert!(!is_ignorable_udp_send_error(&wsa_wouldblock));
            assert!(is_transient_udp_recv_error(&io::Error::from_raw_os_error(
                10040
            )));
            assert!(is_transient_udp_recv_error(&wsa_netreset));
            assert!(is_transient_udp_recv_error(&io::Error::from_raw_os_error(
                10054
            )));
        }
        let would_block = io::Error::from(io::ErrorKind::WouldBlock);
        assert!(!is_ignorable_udp_send_error(&would_block));
        assert_eq!(
            map_udp_send_result(Err(would_block)).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        for kind in [
            io::ErrorKind::PermissionDenied,
            io::ErrorKind::NetworkUnreachable,
            io::ErrorKind::HostUnreachable,
        ] {
            let err = io::Error::from(kind);
            assert!(is_ignorable_udp_send_error(&err));
            assert!(!map_udp_send_result(Err(err)).unwrap());
        }
        assert!(map_udp_send_result(Ok(1200)).unwrap());
        for kind in [
            io::ErrorKind::ConnectionReset,
            io::ErrorKind::ConnectionRefused,
            io::ErrorKind::PermissionDenied,
            io::ErrorKind::Interrupted,
        ] {
            assert!(is_transient_udp_recv_error(&io::Error::from(kind)));
        }
        assert!(!is_transient_udp_recv_error(&io::Error::from(
            io::ErrorKind::Other
        )));
        assert!(!is_transient_udp_recv_error(&io::Error::from(
            io::ErrorKind::InvalidInput
        )));
    }

    #[tokio::test]
    async fn try_send_swallows_os_emsgsize_on_direct_and_supports_relay_1400_frame() {
        let sender = RelayMuxUdpSocket::bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let peer = TokioUdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer_addr = peer.local_addr().unwrap();

        // Prime Tokio readiness (Quinn polls `create_io_poller` before `try_send`).
        sender.udp.writable().await.unwrap();

        // >65507 B triggers real OS EMSGSIZE / WSAEMSGSIZE even on loopback; try_send must swallow it.
        let oversized = vec![0x40u8; 70_000];
        let direct_tx = Transmit {
            destination: peer_addr,
            ecn: None,
            contents: &oversized,
            segment_size: None,
            src_ip: None,
        };
        let res = sender.try_send(&direct_tx);
        assert!(
            res.is_ok(),
            "oversized direct datagram must be swallowed (EMSGSIZE/WSAEMSGSIZE), got: {res:?}"
        );

        // Relay path: 1400 B QUIC payload + 28 B RelayHeader = 1428 B arrives signed at relay_udp.
        let peer_id = PeerId([0x42; 32]);
        let synth = sender
            .install_relay_route(peer_id, peer_addr, 7, [0x11; 32], 9, [0x22; 32])
            .unwrap();
        let relay_payload = vec![0x40u8; 1400];
        let relay_tx = Transmit {
            destination: synth,
            ecn: None,
            contents: &relay_payload,
            segment_size: None,
            src_ip: None,
        };
        assert!(sender.try_send(&relay_tx).is_ok());
        let mut rx_buf = [0u8; 2048];
        let (n, _) = tokio::time::timeout(Duration::from_secs(2), peer.recv_from(&mut rx_buf))
            .await
            .expect("relay packet timeout")
            .unwrap();
        assert_eq!(n, RelayHeader::LEN + relay_payload.len());
        let hdr = RelayHeader::decode(&rx_buf[..RelayHeader::LEN]).unwrap();
        assert_eq!(hdr.route_handle, 7);
    }

    #[test]
    fn discover_local_lan_ips_for_filters_invalid_dedups_and_prioritizes_target() {
        for rejected in [
            "0.0.0.0",
            "127.0.0.1",
            "169.254.1.2",
            "100.64.0.1",
            "100.127.255.254",
            "198.18.0.1",
            "198.19.0.1",
            "224.0.0.1",
            "255.255.255.255",
            "::",
            "::1",
            "fe80::1",
            "ff02::1",
            "::ffff:192.168.1.1",
        ] {
            let ip: IpAddr = rejected.parse().unwrap();
            assert!(
                !is_usable_lan_candidate_ip(ip),
                "{rejected} must be filtered"
            );
        }
        for accepted in [
            "192.168.1.10",
            "172.24.16.1",
            "10.0.0.5",
            "100.63.0.1",
            "100.128.0.1",
            "fd00::1",
            "2001:db8::1",
        ] {
            let ip: IpAddr = accepted.parse().unwrap();
            assert!(
                is_usable_lan_candidate_ip(ip),
                "{accepted} must be accepted"
            );
        }

        let targets: Vec<SocketAddr> = vec![
            "127.0.0.1:8443".parse().unwrap(),
            "[::1]:8443".parse().unwrap(),
            "0.0.0.0:8443".parse().unwrap(),
            "8.8.8.8:53".parse().unwrap(),
            "8.8.8.8:53".parse().unwrap(),
        ];
        let discovered = discover_local_lan_ips_for(&targets);
        let mut seen = std::collections::HashSet::new();
        for &ip in &discovered {
            assert!(is_usable_lan_candidate_ip(ip), "unexpected candidate {ip}");
            assert!(seen.insert(ip), "duplicate candidate {ip}");
        }

        // If the host has any usable interface IP, probing a target on it must include and prioritize it.
        if let Some(&last_ip) = discovered.last() {
            let target = SocketAddr::new(last_ip, 8443);
            if let Some(expected) =
                probe_route_local_ip(target).filter(|ip| is_usable_lan_candidate_ip(*ip))
            {
                let prioritized = discover_local_lan_ips_for(&[target, target]);
                assert_eq!(prioritized.first().copied(), Some(expected));
                let uniq: std::collections::HashSet<_> = prioritized.iter().copied().collect();
                assert_eq!(
                    uniq.len(),
                    prioritized.len(),
                    "duplicates in prioritized list"
                );
            }
        }
    }

    #[tokio::test]
    async fn same_handle_renewal_preserves_tx_counter_and_replay_window() {
        let sock = RelayMuxUdpSocket::bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let relay = TokioUdpSocket::bind("127.0.0.1:0").await.unwrap();
        let relay_addr = relay.local_addr().unwrap();
        sock.udp.writable().await.unwrap();

        let peer_id = PeerId([0x33; 32]);
        let tx_key = [0x11; 32];
        let rx_key = [0x22; 32];
        let synth = sock
            .install_relay_route_with_hops(peer_id, relay_addr, 70, tx_key, 90, rx_key, 1)
            .unwrap();

        let send_and_read_ctr = |expected_ctr: u32| {
            let sock = sock.clone();
            let relay = &relay;
            async move {
                let payload = [0x40u8; 32];
                let tx = Transmit {
                    destination: synth,
                    ecn: None,
                    contents: &payload,
                    segment_size: None,
                    src_ip: None,
                };
                sock.try_send(&tx).unwrap();
                let mut buf = [0u8; 256];
                let (n, _) =
                    tokio::time::timeout(Duration::from_secs(2), relay.recv_from(&mut buf))
                        .await
                        .unwrap()
                        .unwrap();
                assert_eq!(n, RelayHeader::LEN + payload.len());
                let hdr = RelayHeader::decode(&buf[..RelayHeader::LEN]).unwrap();
                assert_eq!(hdr.route_handle, 70);
                assert_eq!(hdr.counter, expected_ctr);
            }
        };

        send_and_read_ctr(0).await;
        send_and_read_ctr(1).await;

        // Accept an authenticated inbound packet on rx_handle=90, counter=5.
        let signer = RelaySigner::new(90, rx_key);
        let in_payload = b"hello-in";
        let sign_frame = |ctr: u32| {
            let hdr = signer.sign(ctr, in_payload);
            let mut f = Vec::with_capacity(RelayHeader::LEN + in_payload.len());
            f.extend_from_slice(&hdr.encode());
            f.extend_from_slice(in_payload);
            f
        };
        let mut out = [0u8; 256];
        let mut slice = IoSliceMut::new(&mut out);
        assert!(
            sock.process_incoming_packet(relay_addr, &sign_frame(5), &mut slice)
                .is_some()
        );

        // In-place renewal with identical handles & keys must keep synth, tx_counter, and rx_window.
        let synth_renewed = sock
            .install_relay_route_with_hops(peer_id, relay_addr, 70, tx_key, 90, rx_key, 1)
            .unwrap();
        assert_eq!(synth_renewed, synth);
        send_and_read_ctr(2).await;

        let mut slice2 = IoSliceMut::new(&mut out);
        assert!(
            sock.process_incoming_packet(relay_addr, &sign_frame(5), &mut slice2)
                .is_none(),
            "replay window must reject counter 5 after in-place renewal"
        );
        let mut slice3 = IoSliceMut::new(&mut out);
        assert!(
            sock.process_incoming_packet(relay_addr, &sign_frame(6), &mut slice3)
                .is_some()
        );
    }

    #[tokio::test]
    async fn rotated_handles_preserve_synth_and_accept_inflight_prev_rx() {
        let sock = RelayMuxUdpSocket::bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let relay = TokioUdpSocket::bind("127.0.0.1:0").await.unwrap();
        let relay_addr = relay.local_addr().unwrap();
        sock.udp.writable().await.unwrap();

        let peer_id = PeerId([0x44; 32]);
        let tx_k1 = [0x11; 32];
        let rx_k1 = [0x22; 32];
        let tx_k2 = [0x33; 32];
        let rx_k2 = [0x44; 32];

        let synth1 = sock
            .install_relay_route_with_hops(peer_id, relay_addr, 11, tx_k1, 12, rx_k1, 1)
            .unwrap();
        let synth2 = sock
            .install_relay_route_with_hops(peer_id, relay_addr, 21, tx_k2, 22, rx_k2, 1)
            .unwrap();
        assert_eq!(
            synth2, synth1,
            "handle rotation must keep existing synthetic addr for live QUIC sessions"
        );

        // Outbound packet on synth1 must sign with the new tx_handle=21 starting at counter=0.
        let payload = [0x40u8; 24];
        sock.try_send(&Transmit {
            destination: synth1,
            ecn: None,
            contents: &payload,
            segment_size: None,
            src_ip: None,
        })
        .unwrap();
        let mut buf = [0u8; 256];
        let (n, _) = tokio::time::timeout(Duration::from_secs(2), relay.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(n, RelayHeader::LEN + payload.len());
        let hdr = RelayHeader::decode(&buf[..RelayHeader::LEN]).unwrap();
        assert_eq!(hdr.route_handle, 21);
        assert_eq!(hdr.counter, 0);

        // Both in-flight packets on old rx_handle=12 and new packets on rx_handle=22 map to synth1.
        let mut out = [0u8; 256];
        for (h, k) in [(12u64, rx_k1), (22u64, rx_k2)] {
            let signer = RelaySigner::new(h, k);
            let mut f = Vec::new();
            f.extend_from_slice(&signer.sign(1, b"pkt").encode());
            f.extend_from_slice(b"pkt");
            let mut slice = IoSliceMut::new(&mut out);
            let meta = sock
                .process_incoming_packet(relay_addr, &f, &mut slice)
                .expect("packet must be accepted");
            assert_eq!(meta.addr, synth1);
            assert_eq!(meta.len, 3);
        }
    }

    #[tokio::test]
    async fn perf04_tcp_backpressure_poller_waits_without_spin_and_fair_poll_recv() {
        let sock = RelayMuxUdpSocket::bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let peer = PeerId([0x77; 32]);
        let synth: SocketAddr = "198.19.0.1:40001".parse().unwrap();
        // Polling while no TCP route exists must still register tcp_rx_waker on Pending.
        {
            let pre_woke = Arc::new(std::sync::atomic::AtomicBool::new(false));
            struct PreWaker(Arc<std::sync::atomic::AtomicBool>);
            impl std::task::Wake for PreWaker {
                fn wake(self: Arc<Self>) {
                    self.0.store(true, Ordering::Release);
                }
            }
            let pre_waker = Waker::from(Arc::new(PreWaker(pre_woke.clone())));
            let mut pre_cx = Context::from_waker(&pre_waker);
            let mut meta = [RecvMeta::default(); 4];
            let mut bufs: Vec<[u8; 64]> = vec![[0u8; 64]; 4];
            let mut slices: Vec<IoSliceMut<'_>> =
                bufs.iter_mut().map(|b| IoSliceMut::new(b)).collect();
            assert!(matches!(
                sock.poll_recv(&mut pre_cx, &mut slices, &mut meta),
                Poll::Pending
            ));
            if let Some(w) = sock.tcp_rx_waker.lock().unwrap().take() {
                w.wake();
            }
            assert!(pre_woke.load(Ordering::Acquire));
        }
        let (tx, _rx) = mpsc::channel::<Vec<u8>>(1);
        let dummy_r = tokio::spawn(std::future::pending::<()>());
        let dummy_w = tokio::spawn(std::future::pending::<()>());
        let rx_queue = Arc::new(Mutex::new(VecDeque::new()));
        {
            let mut q = rx_queue.lock().unwrap();
            for i in 0..16u8 {
                q.push_back(vec![0xaa, i]);
            }
        }
        {
            let mut guard = sock.routes.write().unwrap();
            guard.tcp_synth_by_peer.insert(peer, synth);
            guard.tcp_entries.insert(
                synth,
                Arc::new(TcpBridgeRouteEntry {
                    pair_id: [1; 16],
                    dead: Arc::new(std::sync::atomic::AtomicBool::new(false)),
                    tx,
                    rx_queue,
                    reader_abort: dummy_r.abort_handle(),
                    writer_abort: dummy_w.abort_handle(),
                }),
            );
            sock.tcp_route_count.store(1, Ordering::Release);
            sock.tcp_rx_pending.store(16, Ordering::Release);
        }

        // Fill the 1-slot TCP bridge channel; the second congested datagram must drop cleanly.
        let tcp_tx = Transmit {
            destination: synth,
            ecn: None,
            contents: b"tcp-pkt",
            segment_size: None,
            src_ip: None,
        };
        assert!(sock.try_send(&tcp_tx).is_ok());
        assert!(sock.try_send(&tcp_tx).is_ok());

        // A full TCP bridge channel must never stall RelayUdpPoller::poll_writable for UDP peers.
        let mut poller = sock.clone().create_io_poller();
        let woke = Arc::new(std::sync::atomic::AtomicBool::new(false));
        struct FlagWaker(Arc<std::sync::atomic::AtomicBool>);
        impl std::task::Wake for FlagWaker {
            fn wake(self: Arc<Self>) {
                self.0.store(true, Ordering::Release);
            }
        }
        let waker = Waker::from(Arc::new(FlagWaker(woke.clone())));
        let mut cx = Context::from_waker(&waker);
        tokio::time::timeout(
            Duration::from_secs(1),
            std::future::poll_fn(|cx| poller.as_mut().poll_writable(cx)),
        )
        .await
        .expect("poller stays writable independently of TCP bridge saturation")
        .unwrap();

        // Send 2 UDP packets; poll_recv with cap=8 must cap TCP at 4 and deliver both UDP packets.
        let sender = TokUdpSocketExt::bind().await;
        let target = sock.local_addr();
        sender.send_to(b"u1", target).await.unwrap();
        sender.send_to(b"u2", target).await.unwrap();
        tokio::time::sleep(Duration::from_millis(20)).await;
        let mut meta = [RecvMeta::default(); 8];
        let mut bufs: Vec<[u8; 64]> = vec![[0u8; 64]; 8];
        let mut slices: Vec<IoSliceMut<'_>> = bufs.iter_mut().map(|b| IoSliceMut::new(b)).collect();
        let n = match sock.poll_recv(&mut cx, &mut slices, &mut meta) {
            Poll::Ready(Ok(n)) => n,
            other => panic!("expected Ready batch, got {other:?}"),
        };
        let tcp_n = meta[..n].iter().filter(|m| m.addr == synth).count();
        let udp_n = meta[..n].iter().filter(|m| m.addr != synth).count();
        assert_eq!(tcp_n, 4);
        assert_eq!(udp_n, 2);
        dummy_r.abort();
        dummy_w.abort();
    }

    struct TokUdpSocketExt;
    impl TokUdpSocketExt {
        async fn bind() -> TokioUdpSocket {
            TokioUdpSocket::bind("127.0.0.1:0").await.unwrap()
        }
    }

    #[test]
    fn synthetic_addr_checks_accept_ipv4_and_ipv4_mapped_ipv6() {
        let udp_v4: SocketAddr = "198.18.0.1:40001".parse().unwrap();
        let udp_mapped: SocketAddr = "[::ffff:198.18.0.1]:40001".parse().unwrap();
        let tcp_v4: SocketAddr = "198.19.0.1:40001".parse().unwrap();
        let tcp_mapped: SocketAddr = "[::ffff:198.19.0.1]:40001".parse().unwrap();
        assert!(is_synthetic_relay_addr(udp_v4));
        assert!(is_synthetic_relay_addr(udp_mapped));
        assert!(!is_tcp_bridge_synth_addr(udp_v4));
        assert!(!is_tcp_bridge_synth_addr(udp_mapped));
        assert!(is_synthetic_relay_addr(tcp_v4));
        assert!(is_synthetic_relay_addr(tcp_mapped));
        assert!(is_tcp_bridge_synth_addr(tcp_v4));
        assert!(is_tcp_bridge_synth_addr(tcp_mapped));
    }

    #[tokio::test]
    async fn r05_install_tcp_bridge_route_distinguishes_expired_capacity_conflict() {
        let sock = RelayMuxUdpSocket::bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let peer = PeerId([0x55; 32]);
        let ticket = [0x01u8; 51];
        assert_eq!(TCP_BRIDGE_STATUS_OK, ara_relay::tcp_bridge::STATUS_OK);
        assert_eq!(TCP_BRIDGE_STATUS_EXPIRED, ara_relay::tcp_bridge::STATUS_EXPIRED);
        assert_eq!(TCP_BRIDGE_STATUS_CAPACITY, ara_relay::tcp_bridge::STATUS_CAPACITY);
        assert_eq!(TCP_BRIDGE_STATUS_CONFLICT, ara_relay::tcp_bridge::STATUS_CONFLICT);
        for (status, expected) in [
            (
                ara_relay::tcp_bridge::STATUS_EXPIRED,
                TcpBridgeConnectError::Expired,
            ),
            (
                ara_relay::tcp_bridge::STATUS_CAPACITY,
                TcpBridgeConnectError::Capacity,
            ),
            (
                ara_relay::tcp_bridge::STATUS_CONFLICT,
                TcpBridgeConnectError::Conflict,
            ),
        ] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let srv = tokio::spawn(async move {
                let (mut s, _) = listener.accept().await.unwrap();
                let mut buf = [0u8; 51];
                let _ = s.read_exact(&mut buf).await;
                let _ = s.write_all(&[status]).await;
            });
            let err = sock
                .install_tcp_bridge_route(peer, addr, [0x11; 16], &ticket)
                .await
                .unwrap_err();
            assert_eq!(err, expected);
            let _ = srv.await;
        }
    }

    #[tokio::test]
    async fn r11_remove_tcp_bridge_route_if_synth_only_removes_matching_synth() {
        let sock = RelayMuxUdpSocket::bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let peer = PeerId([0x66; 32]);
        let synth: SocketAddr = "198.19.0.9:40009".parse().unwrap();
        let other: SocketAddr = "198.19.0.10:40010".parse().unwrap();
        let (tx, _rx) = mpsc::channel(4);
        let dummy_r = tokio::spawn(async {});
        let dummy_w = tokio::spawn(async {});
        let rx_queue = Arc::new(Mutex::new(VecDeque::from([vec![1u8, 2, 3]])));
        {
            let mut guard = sock.routes.write().unwrap();
            guard.tcp_synth_by_peer.insert(peer, synth);
            guard.tcp_entries.insert(
                synth,
                Arc::new(TcpBridgeRouteEntry {
                    pair_id: [2; 16],
                    dead: Arc::new(std::sync::atomic::AtomicBool::new(false)),
                    tx,
                    rx_queue,
                    reader_abort: dummy_r.abort_handle(),
                    writer_abort: dummy_w.abort_handle(),
                }),
            );
            sock.tcp_route_count.store(1, Ordering::Release);
            sock.tcp_rx_pending.store(1, Ordering::Release);
        }
        assert!(!sock.remove_tcp_bridge_route_if_synth(peer, other));
        assert!(sock.has_live_tcp_bridge_route(peer));
        assert!(sock.remove_tcp_bridge_route_if_synth(peer, synth));
        assert!(!sock.has_live_tcp_bridge_route(peer));
        assert_eq!(sock.tcp_route_count.load(Ordering::Acquire), 0);
        assert_eq!(sock.tcp_rx_pending.load(Ordering::Acquire), 0);
    }
}

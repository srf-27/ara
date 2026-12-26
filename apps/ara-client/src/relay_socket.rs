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
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    pin::Pin,
    sync::{
        Arc, Mutex, RwLock,
        atomic::{AtomicU32, Ordering},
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
    signer: RelaySigner,
    tx_counter: AtomicU32,
    rx_handle: u64,
    rx_window: Mutex<ReplayWindow>,
}

struct TcpBridgeRouteEntry {
    pair_id: [u8; 16],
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
    routes: RwLock<Routes>,
    pending: Mutex<PendingCtrl>,
    known_ctrl_relay: Mutex<Option<SocketAddr>>,
    tcp_rx_waker: Arc<Mutex<Option<Waker>>>,
    may_fragment: bool,
}

impl fmt::Debug for RelayMuxUdpSocket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RelayMuxUdpSocket")
            .field("local_addr", &self.local_addr)
            .finish()
    }
}

pub fn is_synthetic_relay_addr(addr: SocketAddr) -> bool {
    match addr.ip() {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            o[0] == 198 && (o[1] == 18 || o[1] == 19)
        }
        IpAddr::V6(_) => false,
    }
}

pub fn is_tcp_bridge_synth_addr(addr: SocketAddr) -> bool {
    match addr.ip() {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            o[0] == 198 && o[1] == 19
        }
        IpAddr::V6(_) => false,
    }
}

/// Best-effort local non-loopback LAN IP discovery without sending any network packets.
pub fn discover_local_lan_ips() -> Vec<IpAddr> {
    let mut out = Vec::new();
    for probe in ["8.8.8.8:53", "1.1.1.1:53"] {
        if let Ok(sock) = std::net::UdpSocket::bind("0.0.0.0:0")
            && sock.connect(probe).is_ok()
            && let Ok(addr) = sock.local_addr()
        {
            let ip = addr.ip();
            if !ip.is_unspecified() && !ip.is_loopback() && !out.contains(&ip) {
                out.push(ip);
            }
        }
    }
    out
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

impl RelayMuxUdpSocket {
    pub fn bind(bind_addr: SocketAddr) -> io::Result<Arc<Self>> {
        let sock = Socket::new(
            Domain::for_address(bind_addr),
            Type::DGRAM,
            Some(Protocol::UDP),
        )?;
        sock.set_nonblocking(true)?;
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
            routes: RwLock::new(Routes::default()),
            pending: Mutex::new(PendingCtrl::default()),
            known_ctrl_relay: Mutex::new(None),
            tcp_rx_waker: Arc::new(Mutex::new(None)),
            may_fragment: !df_ok,
        }))
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Send a 16-byte UDP NAT hole-punch probe (`ARAPUNCH || token`) from this exact socket.
    pub async fn send_hole_punch(&self, target: SocketAddr, token: [u8; 8]) -> io::Result<()> {
        let mut pkt = [0u8; UDP_PUNCH_LEN];
        pkt[..8].copy_from_slice(UDP_PUNCH_MAGIC);
        pkt[8..16].copy_from_slice(&token);
        let _ = self.udp.send_to(&pkt, target).await?;
        Ok(())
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
        let mut guard = self.routes.write().unwrap_or_else(|e| e.into_inner());
        if let Some(prev_synth) = guard.synth_by_peer.get(&peer_id).copied()
            && let Some(prev) = guard.entries.get(&prev_synth)
            && prev.signer.handle() == tx_handle
            && prev.rx_handle == rx_handle
            && prev.relay_udp == relay_udp
            && prev.relay_hops == relay_hops
        {
            return Ok(prev_synth);
        }
        if let Some(prev_synth) = guard.synth_by_peer.remove(&peer_id)
            && let Some(old) = guard.entries.remove(&prev_synth)
        {
            guard.by_rx_handle.remove(&old.rx_handle);
            guard.remove_relay_addr(old.relay_udp);
        }
        if guard.entries.len() >= MAX_RELAY_ROUTES {
            return Err(ErrorCode::Busy);
        }
        let id = guard.next_synth_id.wrapping_add(1).max(1);
        guard.next_synth_id = id;
        let synth_ip = Ipv4Addr::new(198, 18, ((id >> 8) & 0xff) as u8, (id & 0xff) as u8);
        let synth_port = 40_000u16.wrapping_add((id % 20_000) as u16);
        let synth = SocketAddr::new(IpAddr::V4(synth_ip), synth_port);
        guard.synth_by_peer.insert(peer_id, synth);
        guard.by_rx_handle.insert(rx_handle, synth);
        guard.add_relay_addr(relay_udp);
        guard.entries.insert(
            synth,
            Arc::new(RelayRouteEntry {
                _peer_id: peer_id,
                relay_udp,
                relay_hops,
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
            .get(&addr)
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

    /// Connect to `ara-tcp-bridge --paired`, present a 51-byte ticket, verify the 0x00 ack,
    /// and mount length-prefixed framing behind a synthetic `198.19.x.y:<port>` address.
    pub async fn install_tcp_bridge_route(
        &self,
        peer_id: PeerId,
        bridge_addr: SocketAddr,
        pair_id: [u8; 16],
        ticket: &[u8],
    ) -> Result<SocketAddr, ErrorCode> {
        if ticket.len() != 51 {
            return Err(ErrorCode::InvalidLength);
        }
        {
            let guard = self.routes.read().unwrap_or_else(|e| e.into_inner());
            if let Some(synth) = guard.tcp_synth_by_peer.get(&peer_id).copied()
                && let Some(entry) = guard.tcp_entries.get(&synth)
                && entry.pair_id == pair_id
                && !entry.tx.is_closed()
            {
                return Ok(synth);
            }
        }
        let mut tcp = timeout(Duration::from_secs(5), TcpStream::connect(bridge_addr))
            .await
            .map_err(|_| ErrorCode::Expired)?
            .map_err(|_| ErrorCode::NotFound)?;
        let _ = tcp.set_nodelay(true);
        timeout(Duration::from_secs(5), tcp.write_all(ticket))
            .await
            .map_err(|_| ErrorCode::Expired)?
            .map_err(|_| ErrorCode::NotFound)?;
        let _ = timeout(Duration::from_secs(5), tcp.flush()).await;
        let mut ack = [0u8; 1];
        timeout(Duration::from_secs(12), tcp.read_exact(&mut ack))
            .await
            .map_err(|_| ErrorCode::Expired)?
            .map_err(|_| ErrorCode::NotFound)?;
        if ack[0] != 0x00 {
            return Err(ErrorCode::Forbidden);
        }

        let (mut rd, mut wr) = tcp.into_split();
        let (tx, mut rx) = mpsc::channel::<Vec<u8>>(256);
        let rx_queue = Arc::new(Mutex::new(VecDeque::<Vec<u8>>::with_capacity(64)));
        let rx_queue_r = rx_queue.clone();
        let waker_r = self.tcp_rx_waker.clone();

        let writer = tokio::spawn(async move {
            while let Some(pkt) = rx.recv().await {
                if pkt.is_empty() || pkt.len() > 2048 {
                    continue;
                }
                let len_be = (pkt.len() as u16).to_be_bytes();
                if wr.write_all(&len_be).await.is_err()
                    || wr.write_all(&pkt).await.is_err()
                    || wr.flush().await.is_err()
                {
                    break;
                }
            }
        });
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
                {
                    let mut q = rx_queue_r.lock().unwrap_or_else(|e| e.into_inner());
                    if q.len() >= 512 {
                        q.pop_front();
                    }
                    q.push_back(pkt);
                }
                if let Some(w) = waker_r.lock().unwrap_or_else(|e| e.into_inner()).take() {
                    w.wake();
                }
            }
        });

        let mut guard = self.routes.write().unwrap_or_else(|e| e.into_inner());
        if let Some(prev_synth) = guard.tcp_synth_by_peer.remove(&peer_id) {
            guard.tcp_entries.remove(&prev_synth);
        }
        if guard.tcp_entries.len() >= MAX_RELAY_ROUTES {
            reader.abort();
            writer.abort();
            return Err(ErrorCode::Busy);
        }
        let id = guard.next_tcp_id.wrapping_add(1).max(1);
        guard.next_tcp_id = id;
        let synth_ip = Ipv4Addr::new(198, 19, ((id >> 8) & 0xff) as u8, (id & 0xff) as u8);
        let synth_port = 40_000u16.wrapping_add((id % 20_000) as u16);
        let synth = SocketAddr::new(IpAddr::V4(synth_ip), synth_port);
        let entry = Arc::new(TcpBridgeRouteEntry {
            pair_id,
            tx,
            rx_queue,
            reader_abort: reader.abort_handle(),
            writer_abort: writer.abort_handle(),
        });
        guard.tcp_synth_by_peer.insert(peer_id, synth);
        guard.tcp_entries.insert(synth, entry);
        Ok(synth)
    }

    pub fn remove_relay_route(&self, peer_id: PeerId) {
        let mut guard = self.routes.write().unwrap_or_else(|e| e.into_inner());
        if let Some(synth) = guard.synth_by_peer.remove(&peer_id)
            && let Some(old) = guard.entries.remove(&synth)
        {
            guard.by_rx_handle.remove(&old.rx_handle);
            guard.remove_relay_addr(old.relay_udp);
        }
        if let Some(synth) = guard.tcp_synth_by_peer.remove(&peer_id) {
            guard.tcp_entries.remove(&synth);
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
        }
        let departed_tcp: Vec<PeerId> = guard
            .tcp_synth_by_peer
            .keys()
            .copied()
            .filter(|peer_id| !keep.contains(peer_id))
            .collect();
        for peer_id in departed_tcp {
            if let Some(synth) = guard.tcp_synth_by_peer.remove(&peer_id) {
                guard.tcp_entries.remove(&synth);
            }
        }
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
        guard.synth_by_peer.clear();
        guard.entries.clear();
        guard.tcp_synth_by_peer.clear();
        guard.tcp_entries.clear();
        guard.known_relays.clear();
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
        if self.udp.send_to(&req, relay_addr).await.is_err() {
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
        if self.udp.send_to(&ch_req, relay_addr).await.is_err() {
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
        if self.udp.send_to(&cfm_req, relay_addr).await.is_err() {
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
                return Some(RecvMeta {
                    addr: synth,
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
        Some(RecvMeta {
            addr: from,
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
        // Zero-allocation readiness polling.
        self.udp.poll_send_ready(cx)
    }
}

impl AsyncUdpSocket for RelayMuxUdpSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(RelayUdpPoller {
            udp: self.udp.clone(),
        })
    }

    fn try_send(&self, transmit: &Transmit) -> io::Result<()> {
        let seg_size = transmit
            .segment_size
            .unwrap_or(transmit.contents.len())
            .max(1);
        let (route, tcp_route) = {
            let guard = self.routes.read().unwrap_or_else(|e| e.into_inner());
            (
                guard.entries.get(&transmit.destination).cloned(),
                guard.tcp_entries.get(&transmit.destination).cloned(),
            )
        };
        if let Some(entry) = tcp_route {
            for chunk in transmit.contents.chunks(seg_size) {
                match entry.tx.try_send(chunk.to_vec()) {
                    Ok(()) => {}
                    Err(mpsc::error::TrySendError::Full(_)) => {
                        return Err(io::Error::from(io::ErrorKind::WouldBlock));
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
        let mut stack = [0u8; 2048];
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
                let _ = self.udp.try_send_to(&stack[..frame_len], entry.relay_udp)?;
            }
            return Ok(());
        }
        if is_synthetic_relay_addr(transmit.destination) {
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "missing relay route",
            ));
        }
        for chunk in transmit.contents.chunks(seg_size) {
            let slice = match mask_long_header_if_wan(transmit.destination, chunk, &mut stack) {
                Some(n) => &stack[..n],
                None => chunk,
            };
            match self.udp.try_send_to(slice, transmit.destination) {
                Ok(_) => {}
                Err(err) if cfg!(windows) && err.raw_os_error() == Some(10054) => {}
                Err(err) => return Err(err),
            }
        }
        Ok(())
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
        let mut count = 0usize;
        *self.tcp_rx_waker.lock().unwrap_or_else(|e| e.into_inner()) = Some(cx.waker().clone());
        {
            let guard = self.routes.read().unwrap_or_else(|e| e.into_inner());
            for (&synth, entry) in &guard.tcp_entries {
                if count >= cap {
                    break;
                }
                let mut q = entry.rx_queue.lock().unwrap_or_else(|e| e.into_inner());
                while count < cap {
                    let Some(pkt) = q.pop_front() else {
                        break;
                    };
                    let take = pkt.len().min(bufs[count].len());
                    bufs[count][..take].copy_from_slice(&pkt[..take]);
                    meta[count] = RecvMeta {
                        addr: synth,
                        len: take,
                        stride: take,
                        ecn: None,
                        dst_ip: None,
                    };
                    count += 1;
                }
            }
        }
        if count >= cap {
            return Poll::Ready(Ok(count));
        }
        loop {
            while count < cap {
                let (len, from) = if count == 0 {
                    let mut rb = ReadBuf::new(&mut scratch);
                    match self.udp.poll_recv_from(cx, &mut rb) {
                        Poll::Ready(Ok(addr)) => (rb.filled().len(), addr),
                        Poll::Ready(Err(err))
                            if cfg!(windows)
                                && matches!(err.raw_os_error(), Some(10040 | 10054)) =>
                        {
                            continue;
                        }
                        Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                        Poll::Pending => return Poll::Pending,
                    }
                } else {
                    match self.udp.try_recv_from(&mut scratch) {
                        Ok((n, addr)) => (n, addr),
                        Err(err) if err.kind() == io::ErrorKind::WouldBlock => break,
                        Err(err)
                            if cfg!(windows)
                                && matches!(err.raw_os_error(), Some(10040 | 10054)) =>
                        {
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
                return Poll::Ready(Ok(count));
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

    #[test]
    fn wan_dpi_mask_roundtrips_long_header_and_skips_short_header() {
        let wan: SocketAddr = "114.55.224.84:51820".parse().unwrap();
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
}

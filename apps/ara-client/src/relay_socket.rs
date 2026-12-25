//! Dual direct + `ara-relayd` UDP socket adapter implementing `quinn::AsyncUdpSocket`.
//!
//! Direct peer packets pass through untouched. Packets addressed to synthetic `198.18.x.y`
//! relay addresses are wrapped with `RelayHeader` (28B) signed by `RelaySigner` and verified
//! on ingress with `ReplayWindow`. `ARACTRL1` packets are intercepted for reflexive discovery
//! and relay allocation without spawning a second socket or recv loop.

use std::{
    collections::HashMap,
    fmt,
    future::Future,
    io::{self, IoSliceMut},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket as StdUdpSocket},
    pin::Pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    task::{Context, Poll},
    time::Duration,
};

use ara_identity::{RelaySigner, ReplayWindow};
use ara_proto::{ErrorCode, PeerId, RelayHeader};
use quinn::{
    AsyncUdpSocket, UdpPoller,
    udp::{RecvMeta, Transmit},
};
use tokio::{io::ReadBuf, net::UdpSocket as TokioUdpSocket, sync::oneshot, time::timeout};

const UDP_CTRL_MAGIC: &[u8; 8] = b"ARACTRL1";
const UDP_REQ_CHALLENGE: u8 = 0x01;
const UDP_REQ_CONFIRM: u8 = 0x02;
const UDP_REQ_REFLEXIVE: u8 = 0x03;
const UDP_RESP_CHALLENGE: u8 = 0x81;
const UDP_RESP_CONFIRM_OK: u8 = 0x82;
const UDP_RESP_REFLEXIVE: u8 = 0x83;
const UDP_CHALLENGE_REQ_LEN: usize = 41;
const UDP_CHALLENGE_RESP_LEN: usize = 41;
const UDP_CONFIRM_REQ_LEN: usize = 73;
const UDP_CONFIRM_RESP_LEN: usize = 25;
const UDP_REFLEXIVE_REQ_LEN: usize = 40;
const UDP_REFLEXIVE_RESP_LEN: usize = 36;
const MAX_RELAY_ROUTES: usize = 256;
const MAX_PENDING_CTRL: usize = 64;

struct RelayRouteState {
    peer_id: PeerId,
    relay_udp: SocketAddr,
    tx_handle: u64,
    signer: RelaySigner,
    tx_counter: u32,
    rx_handle: u64,
    rx_window: ReplayWindow,
}

#[derive(Default)]
struct Routes {
    by_synth: HashMap<SocketAddr, u64>,
    by_rx_handle: HashMap<u64, SocketAddr>,
    synth_by_peer: HashMap<PeerId, SocketAddr>,
    entries: HashMap<SocketAddr, RelayRouteState>,
    next_synth_id: u32,
}

struct ChallengeReply {
    nonce: u64,
    expiry_ms: u64,
    token: [u8; 16],
}

#[derive(Default)]
struct PendingCtrl {
    reflexive: HashMap<u64, oneshot::Sender<SocketAddr>>,
    challenges: HashMap<PeerId, oneshot::Sender<ChallengeReply>>,
    confirms: HashMap<PeerId, oneshot::Sender<(u64, u64)>>,
}

pub struct RelayMuxUdpSocket {
    udp: Arc<TokioUdpSocket>,
    local_addr: SocketAddr,
    routes: Mutex<Routes>,
    pending: Mutex<PendingCtrl>,
    next_nonce: AtomicU64,
    recv_scratch: Mutex<Vec<u8>>,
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

/// Best-effort local non-loopback LAN IP discovery without sending any network packets.
pub fn discover_local_lan_ips() -> Vec<IpAddr> {
    let mut out = Vec::new();
    for probe in ["8.8.8.8:53", "1.1.1.1:53"] {
        if let Ok(sock) = StdUdpSocket::bind("0.0.0.0:0")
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

impl RelayMuxUdpSocket {
    pub fn bind(bind_addr: SocketAddr) -> io::Result<Arc<Self>> {
        let std_sock = StdUdpSocket::bind(bind_addr)?;
        std_sock.set_nonblocking(true)?;
        let local_addr = std_sock.local_addr()?;
        let udp = Arc::new(TokioUdpSocket::from_std(std_sock)?);
        Ok(Arc::new(Self {
            udp,
            local_addr,
            routes: Mutex::new(Routes::default()),
            pending: Mutex::new(PendingCtrl::default()),
            next_nonce: AtomicU64::new(1),
            recv_scratch: Mutex::new(vec![0u8; 2048]),
        }))
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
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
        let mut guard = self.routes.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(prev_synth) = guard.synth_by_peer.get(&peer_id).copied()
            && let Some(prev) = guard.entries.get(&prev_synth)
            && prev.tx_handle == tx_handle
            && prev.rx_handle == rx_handle
            && prev.relay_udp == relay_udp
        {
            return Ok(prev_synth);
        }
        if let Some(prev_synth) = guard.synth_by_peer.remove(&peer_id)
            && let Some(old) = guard.entries.remove(&prev_synth)
        {
            guard.by_synth.remove(&prev_synth);
            guard.by_rx_handle.remove(&old.rx_handle);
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
        guard.by_synth.insert(synth, tx_handle);
        guard.by_rx_handle.insert(rx_handle, synth);
        guard.entries.insert(
            synth,
            RelayRouteState {
                peer_id,
                relay_udp,
                tx_handle,
                signer: RelaySigner::new(tx_handle, tx_key),
                tx_counter: 0,
                rx_handle,
                rx_window: ReplayWindow::new(rx_handle, rx_key),
            },
        );
        Ok(synth)
    }

    pub fn remove_relay_route(&self, peer_id: PeerId) {
        let mut guard = self.routes.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(synth) = guard.synth_by_peer.remove(&peer_id)
            && let Some(old) = guard.entries.remove(&synth)
        {
            guard.by_synth.remove(&synth);
            guard.by_rx_handle.remove(&old.rx_handle);
        }
    }

    pub fn synthetic_addr_for(&self, peer_id: PeerId) -> Option<SocketAddr> {
        self.routes
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .synth_by_peer
            .get(&peer_id)
            .copied()
    }

    pub fn clear_routes(&self) {
        let mut guard = self.routes.lock().unwrap_or_else(|e| e.into_inner());
        guard.by_synth.clear();
        guard.by_rx_handle.clear();
        guard.synth_by_peer.clear();
        guard.entries.clear();
    }

    /// Ask `ara-relayd` for this socket's observed public `(ip, port)` via `UDP_REQ_REFLEXIVE`.
    pub async fn discover_reflexive_addr(
        &self,
        relay_addr: SocketAddr,
        wait: Duration,
    ) -> Result<SocketAddr, ErrorCode> {
        let nonce = self.next_nonce.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = oneshot::channel();
        {
            let mut pending = self.pending.lock().unwrap_or_else(|e| e.into_inner());
            if pending.reflexive.len() >= MAX_PENDING_CTRL {
                pending.reflexive.clear();
            }
            pending.reflexive.insert(nonce, tx);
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
    ) -> Result<(u64, u64), ErrorCode> {
        let (ch_tx, ch_rx) = oneshot::channel();
        {
            let mut pending = self.pending.lock().unwrap_or_else(|e| e.into_inner());
            pending.challenges.insert(peer_id, ch_tx);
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
            pending.confirms.insert(peer_id, ok_tx);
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
            Ok(Ok(pair)) => Ok(pair),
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

    fn handle_ctrl_reply(&self, pkt: &[u8]) {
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
                let tx = self
                    .pending
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .reflexive
                    .remove(&nonce);
                if let Some(tx) = tx {
                    let _ = tx.send(SocketAddr::new(ip, port));
                }
            }
            UDP_RESP_CHALLENGE if pkt.len() == UDP_CHALLENGE_RESP_LEN => {
                let nonce = u64::from_be_bytes(pkt[9..17].try_into().expect("8 bytes"));
                let expiry_ms = u64::from_be_bytes(pkt[17..25].try_into().expect("8 bytes"));
                let mut token = [0u8; 16];
                token.copy_from_slice(&pkt[25..41]);
                let mut pending = self.pending.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(peer) = pending.challenges.keys().next().copied()
                    && let Some(tx) = pending.challenges.remove(&peer)
                {
                    let _ = tx.send(ChallengeReply {
                        nonce,
                        expiry_ms,
                        token,
                    });
                }
            }
            UDP_RESP_CONFIRM_OK if pkt.len() == UDP_CONFIRM_RESP_LEN => {
                let alloc_id = u64::from_be_bytes(pkt[9..17].try_into().expect("8 bytes"));
                let ttl_ms = u64::from_be_bytes(pkt[17..25].try_into().expect("8 bytes"));
                let mut pending = self.pending.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(peer) = pending.confirms.keys().next().copied()
                    && let Some(tx) = pending.confirms.remove(&peer)
                {
                    let _ = tx.send((alloc_id, ttl_ms));
                }
            }
            _ => {}
        }
    }
}

struct RelayUdpPoller {
    udp: Arc<TokioUdpSocket>,
    fut: Option<Pin<Box<dyn Future<Output = io::Result<()>> + Send + Sync>>>,
}

impl fmt::Debug for RelayUdpPoller {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RelayUdpPoller").finish_non_exhaustive()
    }
}

impl UdpPoller for RelayUdpPoller {
    fn poll_writable(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.fut.is_none() {
            let sock = self.udp.clone();
            self.fut = Some(Box::pin(async move { sock.writable().await }));
        }
        let res = self
            .fut
            .as_mut()
            .expect("poller initialized")
            .as_mut()
            .poll(cx);
        if res.is_ready() {
            self.fut = None;
        }
        res
    }
}

impl AsyncUdpSocket for RelayMuxUdpSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(RelayUdpPoller {
            udp: self.udp.clone(),
            fut: None,
        })
    }

    fn try_send(&self, transmit: &Transmit) -> io::Result<()> {
        let seg_size = transmit
            .segment_size
            .unwrap_or(transmit.contents.len())
            .max(1);
        let relay_dest = {
            let guard = self.routes.lock().unwrap_or_else(|e| e.into_inner());
            guard
                .entries
                .get(&transmit.destination)
                .map(|r| r.relay_udp)
        };
        if let Some(relay_udp) = relay_dest {
            for chunk in transmit.contents.chunks(seg_size) {
                let (hdr, _peer) = {
                    let mut guard = self.routes.lock().unwrap_or_else(|e| e.into_inner());
                    let Some(route) = guard.entries.get_mut(&transmit.destination) else {
                        return Ok(());
                    };
                    if route.tx_counter == u32::MAX {
                        return Err(io::Error::new(
                            io::ErrorKind::PermissionDenied,
                            "relay route counter exhausted",
                        ));
                    }
                    let ctr = route.tx_counter;
                    route.tx_counter = ctr + 1;
                    (route.signer.sign(ctr, chunk), route.peer_id)
                };
                let mut frame = Vec::with_capacity(RelayHeader::LEN + chunk.len());
                frame.extend_from_slice(&hdr.encode());
                frame.extend_from_slice(chunk);
                let _ = self.udp.try_send_to(&frame, relay_udp)?;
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
            match self.udp.try_send_to(chunk, transmit.destination) {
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
        if bufs.is_empty() || meta.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let mut scratch = self.recv_scratch.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            let mut rb = ReadBuf::new(&mut scratch);
            let from = match self.udp.poll_recv_from(cx, &mut rb) {
                Poll::Ready(Ok(addr)) => addr,
                Poll::Ready(Err(err))
                    if cfg!(windows) && matches!(err.raw_os_error(), Some(10040 | 10054)) =>
                {
                    continue;
                }
                Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                Poll::Pending => return Poll::Pending,
            };
            let data = rb.filled();
            if data.len() >= UDP_CTRL_MAGIC.len() && &data[..UDP_CTRL_MAGIC.len()] == UDP_CTRL_MAGIC
            {
                self.handle_ctrl_reply(data);
                continue;
            }
            if data.len() > RelayHeader::LEN
                && let Ok(hdr) = RelayHeader::decode(&data[..RelayHeader::LEN])
            {
                let maybe_synth = {
                    let mut guard = self.routes.lock().unwrap_or_else(|e| e.into_inner());
                    if let Some(synth) = guard.by_rx_handle.get(&hdr.route_handle).copied()
                        && let Some(route) = guard.entries.get_mut(&synth)
                        && route.relay_udp == from
                        && route
                            .rx_window
                            .verify(&hdr, &data[RelayHeader::LEN..])
                            .is_ok()
                    {
                        Some(synth)
                    } else {
                        None
                    }
                };
                if let Some(synth) = maybe_synth {
                    let payload = &data[RelayHeader::LEN..];
                    let take = payload.len().min(bufs[0].len());
                    bufs[0][..take].copy_from_slice(&payload[..take]);
                    meta[0] = RecvMeta {
                        addr: synth,
                        len: take,
                        stride: take,
                        ecn: None,
                        dst_ip: None,
                    };
                    return Poll::Ready(Ok(1));
                }
            }
            let take = data.len().min(bufs[0].len());
            bufs[0][..take].copy_from_slice(&data[..take]);
            meta[0] = RecvMeta {
                addr: from,
                len: take,
                stride: take,
                ecn: None,
                dst_ip: None,
            };
            return Poll::Ready(Ok(1));
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.local_addr)
    }
}

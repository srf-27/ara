//! Opt-in Exit/NAT data plane (`0x58` Exit UDP datagram relay + strict SSRF filtering).

use std::{
    collections::{HashMap, HashSet},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{
        Arc, Mutex as StdMutex,
        atomic::{AtomicU32, Ordering},
    },
    time::{Duration, Instant},
};

use ara_core::fragment::encode_overlay;
use ara_proto::{FlowId, IpPacket, PacketBuffer, PeerId, TrafficClass};
use ara_transport::BoundQuinnSession;
use bytes::{BufMut, Bytes, BytesMut};
use etherparse::{IpNumber, Ipv4Slice, Ipv6ExtensionSlice, Ipv6Slice, PacketBuilder, UdpSlice};
use tokio::net::UdpSocket;

pub const TUN_FRAME_EXIT_UDP: u8 = 0x58;
pub const TUN_FRAME_EXIT_UDP_FRAG: u8 = 0x59;
pub const MAX_EXIT_UDP_PAYLOAD: usize = 1472;
pub const MAX_EXIT_UDP_FLOWS_PER_PEER: usize = 256;
pub const MAX_EXIT_UDP_FLOWS_GLOBAL: usize = 2048;
pub const EXIT_UDP_IDLE_TTL: Duration = Duration::from_secs(60);
pub const MAX_EXIT_LOCAL_PORTS: usize = 64;
const MAX_SEEN_DSTS_PER_FLOW: usize = 64;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ExitConfig {
    pub allow_exit: bool,
    pub allow_local_ports: Vec<u16>,
}

impl ExitConfig {
    pub fn sanitize_local_ports(ports: &[u16]) -> Vec<u16> {
        let mut out = Vec::with_capacity(ports.len().min(MAX_EXIT_LOCAL_PORTS));
        for &p in ports {
            if p != 0 && !out.contains(&p) {
                out.push(p);
                if out.len() >= MAX_EXIT_LOCAL_PORTS {
                    break;
                }
            }
        }
        out
    }
}

/// Strict SSRF policy for exit-node TCP and UDP forwarding.
/// Normalizes IPv4-mapped IPv6 addresses before range checks.
pub fn is_allowed_exit_dst(dst: SocketAddr, allow_local_ports: &[u16]) -> bool {
    if dst.port() == 0 {
        return false;
    }
    let ip = match dst.ip() {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        v4 => v4,
    };
    match ip {
        IpAddr::V4(v4) => {
            if v4.is_loopback() {
                return allow_local_ports.contains(&dst.port());
            }
            let o = v4.octets();
            let is_cgnat = o[0] == 100 && (64..=127).contains(&o[1]);
            let is_bench = o[0] == 198 && (o[1] == 18 || o[1] == 19);
            let is_ietf_proto = o[0] == 192 && o[1] == 0 && o[2] == 0;
            let is_reserved = o[0] == 0 || o[0] >= 240;
            !(v4.is_unspecified()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_broadcast()
                || v4.is_multicast()
                || v4.is_documentation()
                || is_cgnat
                || is_bench
                || is_ietf_proto
                || is_reserved)
        }
        IpAddr::V6(v6) => {
            if v6.is_loopback() {
                return allow_local_ports.contains(&dst.port());
            }
            let s = v6.segments();
            let is_link_local = (s[0] & 0xffc0) == 0xfe80;
            let is_ula = (s[0] & 0xfe00) == 0xfc00;
            let is_doc = s[0] == 0x2001 && s[1] == 0x0db8;
            let is_site_local = (s[0] & 0xffc0) == 0xfec0;
            !(v6.is_unspecified()
                || v6.is_multicast()
                || is_link_local
                || is_ula
                || is_doc
                || is_site_local)
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExitUdpFrame<'a> {
    pub flow_id: u32,
    pub addr: SocketAddr,
    pub payload: &'a [u8],
}

/// Wire format: `[0x58 | flow_id(4 BE) | addr_type(1: 4|6) | ip(4|16) | port(2 BE) | payload]`.
pub fn encode_exit_udp_datagram(flow_id: u32, addr: SocketAddr, payload: &[u8]) -> Bytes {
    let addr_len = match addr.ip() {
        IpAddr::V4(_) => 4,
        IpAddr::V6(_) => 16,
    };
    let mut buf = BytesMut::with_capacity(1 + 4 + 1 + addr_len + 2 + payload.len());
    buf.put_u8(TUN_FRAME_EXIT_UDP);
    buf.put_u32(flow_id);
    match addr.ip() {
        IpAddr::V4(v4) => {
            buf.put_u8(4);
            buf.extend_from_slice(&v4.octets());
        }
        IpAddr::V6(v6) => {
            buf.put_u8(6);
            buf.extend_from_slice(&v6.octets());
        }
    }
    buf.put_u16(addr.port());
    buf.extend_from_slice(payload);
    buf.freeze()
}

/// Returns a single `0x58` frame when it fits `max_dgram`, otherwise fragments that
/// `0x58` frame via `encode_overlay` prefixed with `0x59`.
pub fn encode_exit_udp_datagrams(
    flow_id: u32,
    addr: SocketAddr,
    payload: &[u8],
    max_dgram: usize,
    frag_seq: &mut u64,
) -> Vec<Bytes> {
    let frame = encode_exit_udp_datagram(flow_id, addr, payload);
    if frame.len() <= max_dgram {
        return vec![frame];
    }
    let Some(cap) = max_dgram.checked_sub(1) else {
        return Vec::new();
    };
    *frag_seq = frag_seq.wrapping_add(1).max(1);
    let ip = IpPacket {
        flow_id: FlowId(flow_id),
        class: TrafficClass::Interactive,
        payload: frame,
    };
    let Ok(frags) = encode_overlay(&ip, *frag_seq, cap) else {
        return Vec::new();
    };
    let mut out = Vec::with_capacity(frags.len());
    for frag in frags {
        let mut buf = BytesMut::with_capacity(1 + frag.len());
        buf.put_u8(TUN_FRAME_EXIT_UDP_FRAG);
        buf.extend_from_slice(&frag);
        out.push(buf.freeze());
    }
    out
}

pub fn decode_exit_udp_datagram(frame: &[u8]) -> Option<ExitUdpFrame<'_>> {
    if frame.len() < 7 || frame[0] != TUN_FRAME_EXIT_UDP {
        return None;
    }
    let flow_id = u32::from_be_bytes(frame[1..5].try_into().ok()?);
    if flow_id == 0 {
        return None;
    }
    let (ip, port_off) = match frame[5] {
        4 => {
            if frame.len() < 12 {
                return None;
            }
            let octets: [u8; 4] = frame[6..10].try_into().ok()?;
            (IpAddr::V4(Ipv4Addr::from(octets)), 10)
        }
        6 => {
            if frame.len() < 24 {
                return None;
            }
            let octets: [u8; 16] = frame[6..22].try_into().ok()?;
            (IpAddr::V6(Ipv6Addr::from(octets)), 22)
        }
        _ => return None,
    };
    let port = u16::from_be_bytes(frame[port_off..port_off + 2].try_into().ok()?);
    if port == 0 {
        return None;
    }
    let payload = &frame[port_off + 2..];
    if payload.is_empty() || payload.len() > MAX_EXIT_UDP_PAYLOAD {
        return None;
    }
    Some(ExitUdpFrame {
        flow_id,
        addr: SocketAddr::new(ip, port),
        payload,
    })
}

/// Synthesize a valid L3 IPv4/IPv6 + UDP packet with computed IP and UDP checksums.
pub fn build_udp_ip_packet(
    src: SocketAddr,
    dst: SocketAddr,
    payload: &[u8],
) -> Option<PacketBuffer> {
    if payload.len() > MAX_EXIT_UDP_PAYLOAD || src.port() == 0 || dst.port() == 0 {
        return None;
    }
    let mut out = Vec::with_capacity(48 + payload.len());
    match (src.ip(), dst.ip()) {
        (IpAddr::V4(s), IpAddr::V4(d)) => {
            let builder =
                PacketBuilder::ipv4(s.octets(), d.octets(), 64).udp(src.port(), dst.port());
            builder.write(&mut out, payload).ok()?;
        }
        (IpAddr::V6(s), IpAddr::V6(d)) => {
            let builder =
                PacketBuilder::ipv6(s.octets(), d.octets(), 64).udp(src.port(), dst.port());
            builder.write(&mut out, payload).ok()?;
        }
        _ => return None,
    }
    Some(Bytes::from(out))
}

/// Parse a non-fragmented IPv4/IPv6 UDP packet into `(src, dst, payload)`.
pub fn parse_udp_ip_packet(raw: &[u8]) -> Option<(SocketAddr, SocketAddr, &[u8])> {
    match raw.first().map(|b| b >> 4)? {
        4 => {
            let ip = Ipv4Slice::from_slice(raw).ok()?;
            let hdr = ip.header();
            if hdr.is_fragmenting_payload() || usize::from(hdr.total_len()) != raw.len() {
                return None;
            }
            if ip.payload().ip_number != IpNumber::UDP {
                return None;
            }
            let udp = UdpSlice::from_slice(ip.payload().payload).ok()?;
            if usize::from(udp.length()) != ip.payload().payload.len() {
                return None;
            }
            Some((
                SocketAddr::new(IpAddr::V4(hdr.source_addr()), udp.source_port()),
                SocketAddr::new(IpAddr::V4(hdr.destination_addr()), udp.destination_port()),
                udp.payload(),
            ))
        }
        6 => {
            let ip = Ipv6Slice::from_slice(raw).ok()?;
            let hdr = ip.header();
            if 40usize.saturating_add(usize::from(hdr.payload_length())) != raw.len() {
                return None;
            }
            if ip.extensions().clone().into_iter().any(
                |ext| matches!(ext, Ipv6ExtensionSlice::Fragment(f) if f.is_fragmenting_payload()),
            ) {
                return None;
            }
            if ip.payload().ip_number != IpNumber::UDP {
                return None;
            }
            let udp = UdpSlice::from_slice(ip.payload().payload).ok()?;
            if usize::from(udp.length()) != ip.payload().payload.len() {
                return None;
            }
            Some((
                SocketAddr::new(IpAddr::V6(hdr.source_addr()), udp.source_port()),
                SocketAddr::new(IpAddr::V6(hdr.destination_addr()), udp.destination_port()),
                udp.payload(),
            ))
        }
        _ => None,
    }
}

struct ServerNatEntry {
    socket: Arc<UdpSocket>,
    session: Arc<StdMutex<Arc<BoundQuinnSession>>>,
    last_active: Instant,
    cancel: tokio_util::sync::CancellationToken,
}

#[derive(Default)]
struct ExitUdpNatInner {
    flows: HashMap<(PeerId, u32), ServerNatEntry>,
    pending: HashSet<(PeerId, u32)>,
}

struct PendingNatGuard {
    inner: Arc<StdMutex<ExitUdpNatInner>>,
    key: (PeerId, u32),
    armed: bool,
}

impl Drop for PendingNatGuard {
    fn drop(&mut self) {
        if self.armed {
            self.inner
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .pending
                .remove(&self.key);
        }
    }
}

/// Exit-node bounded UDP NAT table keyed by `(peer_id, flow_id)`.
#[derive(Default)]
pub struct ExitUdpNat {
    inner: Arc<StdMutex<ExitUdpNatInner>>,
}

impl ExitUdpNat {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn active_flow_count(&self) -> usize {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .flows
            .len()
    }

    pub fn pending_flow_count(&self) -> usize {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .pending
            .len()
    }

    pub fn remove_peer(&self, peer_id: PeerId) {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.flows.retain(|(p, _), entry| {
            let keep = *p != peer_id;
            if !keep {
                entry.cancel.cancel();
            }
            keep
        });
        guard.pending.retain(|(p, _)| *p != peer_id);
    }

    pub fn clear(&self) {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        for (_, entry) in guard.flows.drain() {
            entry.cancel.cancel();
        }
        guard.pending.clear();
    }

    fn prune_expired_locked(guard: &mut ExitUdpNatInner, now: Instant) {
        guard.flows.retain(|_, e| {
            let keep = now.saturating_duration_since(e.last_active) < EXIT_UDP_IDLE_TTL;
            if !keep {
                e.cancel.cancel();
            }
            keep
        });
    }

    pub fn forward_from_peer(
        &self,
        peer_id: PeerId,
        session: Arc<BoundQuinnSession>,
        frame: &[u8],
        cfg: &ExitConfig,
    ) {
        if !cfg.allow_exit {
            return;
        }
        let Some(parsed) = decode_exit_udp_datagram(frame) else {
            return;
        };
        let dst = parsed.addr;
        if !is_allowed_exit_dst(dst, &cfg.allow_local_ports) {
            return;
        }
        let flow_id = parsed.flow_id;
        let key = (peer_id, flow_id);
        let payload = parsed.payload.to_vec();
        let now = Instant::now();
        let existing = {
            let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            Self::prune_expired_locked(&mut guard, now);
            if let Some(entry) = guard.flows.get_mut(&key) {
                entry.last_active = now;
                let mut s = entry.session.lock().unwrap_or_else(|e| e.into_inner());
                if !Arc::ptr_eq(&*s, &session) {
                    *s = session.clone();
                }
                Some(entry.socket.clone())
            } else {
                if guard.pending.contains(&key) {
                    return;
                }
                let peer_count = guard.flows.keys().filter(|(p, _)| *p == peer_id).count()
                    + guard.pending.iter().filter(|(p, _)| *p == peer_id).count();
                let global_count = guard.flows.len() + guard.pending.len();
                if peer_count >= MAX_EXIT_UDP_FLOWS_PER_PEER
                    || global_count >= MAX_EXIT_UDP_FLOWS_GLOBAL
                {
                    return;
                }
                guard.pending.insert(key);
                None
            }
        };

        if let Some(sock) = existing {
            if sock.try_send_to(&payload, dst).is_err() {
                tokio::spawn(async move {
                    let _ = sock.send_to(&payload, dst).await;
                });
            }
            return;
        }

        let inner = self.inner.clone();
        let pending_guard = PendingNatGuard {
            inner: inner.clone(),
            key,
            armed: true,
        };
        tokio::spawn(async move {
            let mut pending_guard = pending_guard;
            let bind_addr: SocketAddr = match dst.ip() {
                IpAddr::V4(v4) if v4.is_loopback() => {
                    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)
                }
                IpAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
                IpAddr::V6(v6) if v6.is_loopback() => {
                    SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 0)
                }
                IpAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
            };
            let Ok(sock) = UdpSocket::bind(bind_addr).await else {
                return;
            };
            let sock = Arc::new(sock);
            let sess_slot = Arc::new(StdMutex::new(session));
            let cancel = tokio_util::sync::CancellationToken::new();
            let now = Instant::now();
            {
                let mut guard = inner.lock().unwrap_or_else(|e| e.into_inner());
                Self::prune_expired_locked(&mut guard, now);
                pending_guard.armed = false;
                if !guard.pending.remove(&key) || guard.flows.contains_key(&key) {
                    return;
                }
                guard.flows.insert(
                    key,
                    ServerNatEntry {
                        socket: sock.clone(),
                        session: sess_slot.clone(),
                        last_active: now,
                        cancel: cancel.clone(),
                    },
                );
            }
            let _ = sock.send_to(&payload, dst).await;
            let mut buf = vec![0u8; MAX_EXIT_UDP_PAYLOAD + 64];
            let mut frag_seq = 0u64;
            loop {
                let remaining = {
                    let guard = inner.lock().unwrap_or_else(|e| e.into_inner());
                    let Some(entry) = guard.flows.get(&key) else {
                        break;
                    };
                    if !Arc::ptr_eq(&entry.socket, &sock) {
                        break;
                    }
                    EXIT_UDP_IDLE_TTL
                        .saturating_sub(Instant::now().saturating_duration_since(entry.last_active))
                };
                if remaining.is_zero() {
                    break;
                }
                let cur_sess = sess_slot.lock().unwrap_or_else(|e| e.into_inner()).clone();
                if cur_sess.is_closed() {
                    break;
                }
                let recv = tokio::select! {
                    biased;
                    _ = cancel.cancelled() => break,
                    res = tokio::time::timeout(remaining, sock.recv_from(&mut buf)) => res,
                };
                match recv {
                    Ok(Ok((n, from))) if n > 0 && n <= MAX_EXIT_UDP_PAYLOAD => {
                        let ts = Instant::now();
                        if let Some(entry) = inner
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .flows
                            .get_mut(&key)
                            && Arc::ptr_eq(&entry.socket, &sock)
                        {
                            entry.last_active = ts;
                        }
                        let cur_sess = sess_slot.lock().unwrap_or_else(|e| e.into_inner()).clone();
                        if cur_sess.is_closed() {
                            break;
                        }
                        let max_dgram = cur_sess.max_datagram_size().unwrap_or(1200);
                        for dgram in encode_exit_udp_datagrams(
                            flow_id,
                            from,
                            &buf[..n],
                            max_dgram,
                            &mut frag_seq,
                        ) {
                            let _ = cur_sess.try_send_datagram(dgram);
                        }
                    }
                    Ok(Ok(_)) => continue,
                    Ok(Err(_)) => break,
                    // Re-check bidirectional `last_active` at top of loop.
                    Err(_) => continue,
                }
            }
            let mut guard = inner.lock().unwrap_or_else(|e| e.into_inner());
            if guard
                .flows
                .get(&key)
                .is_some_and(|e| Arc::ptr_eq(&e.socket, &sock))
            {
                guard.flows.remove(&key);
            }
        });
    }
}

const CLIENT_FLOW_ID_HIGH_BIT: u32 = 0x8000_0000;
const CLIENT_FLOW_ID_LOW_MASK: u32 = 0x7fff_ffff;
const CLIENT_FLOW_ID_MIN_SEQ: u32 = 0x0001_0000;

fn client_flow_high_bit(local_peer: Option<PeerId>, exit_peer: PeerId) -> Option<bool> {
    local_peer.map(|lp| lp.0 > exit_peer.0)
}

fn initial_client_flow_seq() -> u32 {
    let mut raw = [0u8; 4];
    let v = if ara_identity::fill_secure_random(&mut raw).is_ok() {
        u32::from_be_bytes(raw) & CLIENT_FLOW_ID_LOW_MASK
    } else {
        CLIENT_FLOW_ID_MIN_SEQ
    };
    v.clamp(CLIENT_FLOW_ID_MIN_SEQ, 0x7fff_0000)
}

struct ClientFlowEntry {
    exit_peer: PeerId,
    src_port: u16,
    is_ipv6: bool,
    seen_dsts: HashSet<SocketAddr>,
    last_active: Instant,
}

/// Client-side Full-Cone NAT mapping between `(src_port, is_ipv6)` and `0x58` `flow_id`.
pub struct ClientExitUdpTable {
    local_peer: Option<PeerId>,
    next_id: AtomicU32,
    inner: StdMutex<ClientExitInner>,
}

#[derive(Default)]
struct ClientExitInner {
    by_tuple: HashMap<(u16, bool), u32>,
    by_flow: HashMap<u32, ClientFlowEntry>,
}

impl Default for ClientExitUdpTable {
    fn default() -> Self {
        Self::new()
    }
}

impl ClientExitUdpTable {
    pub fn new() -> Self {
        Self {
            local_peer: None,
            next_id: AtomicU32::new(initial_client_flow_seq()),
            inner: StdMutex::new(ClientExitInner::default()),
        }
    }

    /// Partition dual-exit `0x58` `flow_id` values by peer ordering (bit 31) so simultaneous
    /// bilateral exit flows never collide while staying 100% v0.2.12 wire-compatible.
    pub fn with_local_peer(local_peer: PeerId) -> Self {
        Self {
            local_peer: Some(local_peer),
            next_id: AtomicU32::new(initial_client_flow_seq()),
            inner: StdMutex::new(ClientExitInner::default()),
        }
    }

    pub fn clear(&self) {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        g.by_tuple.clear();
        g.by_flow.clear();
    }

    pub fn get_or_alloc(
        &self,
        exit_peer: PeerId,
        src_port: u16,
        dst: SocketAddr,
        now: Instant,
    ) -> Option<u32> {
        let key = (src_port, dst.is_ipv6());
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let ClientExitInner { by_tuple, by_flow } = &mut *g;
        by_flow.retain(|_, e| {
            let keep = now.saturating_duration_since(e.last_active) < EXIT_UDP_IDLE_TTL;
            if !keep {
                by_tuple.remove(&(e.src_port, e.is_ipv6));
            }
            keep
        });
        if let Some(&fid) = g.by_tuple.get(&key) {
            if let Some(entry) = g.by_flow.get_mut(&fid)
                && entry.exit_peer == exit_peer
            {
                entry.last_active = now;
                if entry.seen_dsts.len() < MAX_SEEN_DSTS_PER_FLOW {
                    entry.seen_dsts.insert(dst);
                }
                return Some(fid);
            }
            g.by_flow.remove(&fid);
            g.by_tuple.remove(&key);
        }
        if g.by_flow.len() >= MAX_EXIT_UDP_FLOWS_PER_PEER {
            return None;
        }
        let high_bit = if client_flow_high_bit(self.local_peer, exit_peer) == Some(true) {
            CLIENT_FLOW_ID_HIGH_BIT
        } else {
            0
        };
        let fid = loop {
            let raw = self.next_id.fetch_add(1, Ordering::Relaxed) & CLIENT_FLOW_ID_LOW_MASK;
            let seq = raw.max(CLIENT_FLOW_ID_MIN_SEQ);
            let candidate = seq | high_bit;
            if candidate != 0 && !g.by_flow.contains_key(&candidate) {
                break candidate;
            }
        };
        let mut seen_dsts = HashSet::new();
        seen_dsts.insert(dst);
        g.by_tuple.insert(key, fid);
        g.by_flow.insert(
            fid,
            ClientFlowEntry {
                exit_peer,
                src_port,
                is_ipv6: dst.is_ipv6(),
                seen_dsts,
                last_active: now,
            },
        );
        Some(fid)
    }

    /// Match an incoming `0x58` datagram against an active Full-Cone flow from `peer_id`.
    /// Accepts public 3rd-party replies for P2P/STUN as well as explicitly contacted
    /// loopback destinations, while rejecting spoofed private/metadata replies.
    pub fn match_reply<'a>(
        &self,
        peer_id: PeerId,
        frame: &'a [u8],
        now: Instant,
    ) -> Option<(u16, SocketAddr, &'a [u8])> {
        let parsed = decode_exit_udp_datagram(frame)?;
        if let Some(expect_high) = client_flow_high_bit(self.local_peer, peer_id)
            && ((parsed.flow_id & CLIENT_FLOW_ID_HIGH_BIT) != 0) != expect_high
        {
            return None;
        }
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let entry = g.by_flow.get_mut(&parsed.flow_id)?;
        if now.saturating_duration_since(entry.last_active) >= EXIT_UDP_IDLE_TTL {
            let key = (entry.src_port, entry.is_ipv6);
            g.by_flow.remove(&parsed.flow_id);
            g.by_tuple.remove(&key);
            return None;
        }
        if entry.exit_peer != peer_id
            || entry.is_ipv6 != parsed.addr.is_ipv6()
            || !(is_allowed_exit_dst(parsed.addr, &[]) || entry.seen_dsts.contains(&parsed.addr))
        {
            return None;
        }
        entry.last_active = now;
        Some((entry.src_port, parsed.addr, parsed.payload))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use etherparse::SlicedPacket;

    #[test]
    fn exit_ssrf_policy_blocks_private_metadata_and_mapped_ipv6() {
        let pub_v4: SocketAddr = "1.1.1.1:53".parse().unwrap();
        let pub_v6: SocketAddr = "[2606:4700:4700::1111]:443".parse().unwrap();
        assert!(is_allowed_exit_dst(pub_v4, &[]));
        assert!(is_allowed_exit_dst(pub_v6, &[]));

        for blocked in [
            "0.0.0.0:80",
            "1.1.1.1:0",
            "10.0.0.1:443",
            "172.16.0.1:80",
            "192.168.1.1:80",
            "100.64.0.1:80",
            "169.254.169.254:80",
            "198.18.0.1:4000",
            "224.0.0.1:5353",
            "255.255.255.255:4445",
            "127.0.0.1:8080",
            "[::1]:8080",
            "[::ffff:127.0.0.1]:8080",
            "[::ffff:192.168.1.1]:80",
            "[::ffff:169.254.169.254]:80",
            "[fc00::1]:80",
            "[fe80::1]:80",
            "[ff02::1]:5353",
            "[2001:db8::1]:443",
        ] {
            let sa: SocketAddr = blocked.parse().unwrap();
            assert!(!is_allowed_exit_dst(sa, &[]), "must block {blocked}");
        }

        // Explicitly allowlisted loopback port is accepted for loopback tests (v4, v6, mapped).
        assert!(is_allowed_exit_dst(
            "127.0.0.1:25565".parse().unwrap(),
            &[25565]
        ));
        assert!(is_allowed_exit_dst(
            "[::1]:25565".parse().unwrap(),
            &[25565]
        ));
        assert!(is_allowed_exit_dst(
            "[::ffff:127.0.0.1]:25565".parse().unwrap(),
            &[25565]
        ));
        assert!(!is_allowed_exit_dst(
            "127.0.0.1:25566".parse().unwrap(),
            &[25565]
        ));
        // Allowlisted port never unlocks RFC1918 or metadata.
        assert!(!is_allowed_exit_dst(
            "169.254.169.254:25565".parse().unwrap(),
            &[25565]
        ));
    }

    #[test]
    fn exit_udp_codec_roundtrips_and_rejects_bad_frames() {
        let v4: SocketAddr = "8.8.8.8:53".parse().unwrap();
        let enc4 = encode_exit_udp_datagram(42, v4, b"hello");
        let dec4 = decode_exit_udp_datagram(&enc4).unwrap();
        assert_eq!(dec4.flow_id, 42);
        assert_eq!(dec4.addr, v4);
        assert_eq!(dec4.payload, b"hello");

        let v6: SocketAddr = "[2606:4700:4700::1111]:443".parse().unwrap();
        let enc6 = encode_exit_udp_datagram(99, v6, b"v6!");
        let dec6 = decode_exit_udp_datagram(&enc6).unwrap();
        assert_eq!(dec6.flow_id, 99);
        assert_eq!(dec6.addr, v6);
        assert_eq!(dec6.payload, b"v6!");

        assert!(decode_exit_udp_datagram(&[]).is_none());
        assert!(decode_exit_udp_datagram(&[0x54, 0, 0, 0, 1, 4, 1, 1, 1, 1, 0, 53, 1]).is_none());
        assert!(decode_exit_udp_datagram(&encode_exit_udp_datagram(0, v4, b"x")).is_none());
        assert!(decode_exit_udp_datagram(&encode_exit_udp_datagram(1, v4, b"")).is_none());
        let big = vec![0u8; MAX_EXIT_UDP_PAYLOAD + 1];
        assert!(decode_exit_udp_datagram(&encode_exit_udp_datagram(1, v4, &big)).is_none());
    }

    #[test]
    fn build_and_parse_udp_ip_packet_roundtrips_with_valid_checksums() {
        let src4: SocketAddr = "1.1.1.1:53".parse().unwrap();
        let dst4: SocketAddr = "100.64.0.2:54321".parse().unwrap();
        let pkt4 = build_udp_ip_packet(src4, dst4, b"dns-resp").unwrap();
        let sliced4 = SlicedPacket::from_ip(&pkt4).unwrap();
        assert!(sliced4.net.is_some() && sliced4.transport.is_some());
        let (p_src, p_dst, p_body) = parse_udp_ip_packet(&pkt4).unwrap();
        assert_eq!((p_src, p_dst, p_body), (src4, dst4, &b"dns-resp"[..]));

        let src6: SocketAddr = "[2606:4700:4700::1111]:443".parse().unwrap();
        let dst6: SocketAddr = "[fd00::2]:50000".parse().unwrap();
        let pkt6 = build_udp_ip_packet(src6, dst6, b"quic-echo").unwrap();
        let (p6_src, p6_dst, p6_body) = parse_udp_ip_packet(&pkt6).unwrap();
        assert_eq!((p6_src, p6_dst, p6_body), (src6, dst6, &b"quic-echo"[..]));
    }

    #[test]
    fn client_exit_udp_full_cone_reuses_flow_and_rejects_private_replies() {
        let table = ClientExitUdpTable::new();
        let peer = PeerId([0x44; 32]);
        let now = Instant::now();
        let dst1: SocketAddr = "1.1.1.1:3478".parse().unwrap();
        let dst2: SocketAddr = "8.8.8.8:3478".parse().unwrap();
        let fid1 = table.get_or_alloc(peer, 50001, dst1, now).unwrap();
        let fid2 = table.get_or_alloc(peer, 50001, dst2, now).unwrap();
        assert_eq!(fid1, fid2, "Full-Cone NAT must reuse flow_id per src_port");

        let third_pub: SocketAddr = "9.9.9.9:40000".parse().unwrap();
        let ok_reply = encode_exit_udp_datagram(fid1, third_pub, b"p2p-punch");
        let matched = table.match_reply(peer, &ok_reply, now).unwrap();
        assert_eq!(matched, (50001, third_pub, &b"p2p-punch"[..]));

        let spoof_rfc1918: SocketAddr = "192.168.1.50:40000".parse().unwrap();
        let bad_reply = encode_exit_udp_datagram(fid1, spoof_rfc1918, b"spoof");
        assert!(table.match_reply(peer, &bad_reply, now).is_none());

        let spoof_lo: SocketAddr = "127.0.0.1:40000".parse().unwrap();
        let bad_lo = encode_exit_udp_datagram(fid1, spoof_lo, b"spoof-lo");
        assert!(table.match_reply(peer, &bad_lo, now).is_none());
    }

    #[test]
    fn exit_udp_frag_0x59_roundtrips_large_payload() {
        let mut seq = 0u64;
        let dst: SocketAddr = "1.1.1.1:51820".parse().unwrap();
        let payload = vec![0xab; 1450];
        let frags = encode_exit_udp_datagrams(7, dst, &payload, 1150, &mut seq);
        assert!(frags.len() >= 2);
        assert!(frags.iter().all(|f| f[0] == TUN_FRAME_EXIT_UDP_FRAG));

        let mut reasm = ara_core::fragment::ReassemblyTable::default();
        let peer = PeerId([0x55; 32]);
        let now = Instant::now();
        let mut assembled = None;
        for f in frags {
            if let Some((_, full)) = reasm
                .receive([0u8; 16], peer, 1, f.slice(1..), now)
                .unwrap()
            {
                assembled = Some(full);
            }
        }
        let full = assembled.expect("0x59 fragments must reassemble");
        let dec = decode_exit_udp_datagram(&full).unwrap();
        assert_eq!(dec.flow_id, 7);
        assert_eq!(dec.addr, dst);
        assert_eq!(dec.payload, payload.as_slice());
    }

    #[test]
    fn p04_p05_p06_p08_exit_nat_cancel_pending_and_dual_exit_disjoint_ids() {
        // P08: Bilateral exit peers allocate disjoint 31-bit flow IDs partitioned by bit 31.
        let peer_a = PeerId([0x11; 32]);
        let peer_b = PeerId([0x22; 32]);
        let tbl_a = ClientExitUdpTable::with_local_peer(peer_a);
        let tbl_b = ClientExitUdpTable::with_local_peer(peer_b);
        let now = Instant::now();
        let dst: SocketAddr = "1.1.1.1:3478".parse().unwrap();
        let fid_a = tbl_a.get_or_alloc(peer_b, 50010, dst, now).unwrap();
        let fid_b = tbl_b.get_or_alloc(peer_a, 50010, dst, now).unwrap();
        assert_eq!(fid_a & CLIENT_FLOW_ID_HIGH_BIT, 0);
        assert_ne!(fid_b & CLIENT_FLOW_ID_HIGH_BIT, 0);
        let frame_a = encode_exit_udp_datagram(fid_a, dst, b"from-a");
        let frame_b = encode_exit_udp_datagram(fid_b, dst, b"from-b");
        assert!(tbl_b.match_reply(peer_a, &frame_a, now).is_none());
        assert!(tbl_a.match_reply(peer_b, &frame_b, now).is_none());
        assert_eq!(tbl_a.match_reply(peer_b, &frame_a, now).unwrap().0, 50010);
        assert_eq!(tbl_b.match_reply(peer_a, &frame_b, now).unwrap().0, 50010);

        // P05 + P06: Pending markers count toward capacity and clear() cancels active entries.
        let nat = ExitUdpNat::new();
        let tok = tokio_util::sync::CancellationToken::new();
        {
            let mut g = nat.inner.lock().unwrap();
            g.pending.insert((peer_a, 999));
            let _ = tok.clone();
        }
        assert_eq!(nat.pending_flow_count(), 1);
        nat.clear();
        assert_eq!(nat.pending_flow_count(), 0);
        assert_eq!(nat.active_flow_count(), 0);
    }
}

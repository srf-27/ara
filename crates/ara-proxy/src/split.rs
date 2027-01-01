//! S3-3 production TCP Split ingress, policy engine, sharded smoltcp stack, and remote connector (Contract 5).

use std::{
    collections::{HashMap, HashSet, VecDeque, hash_map::DefaultHasher},
    hash::{Hash, Hasher},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    time::{Duration, Instant},
};

use ara_core::scheduler::{MemoryPool, MemoryReservation, SharedMemoryBudget};
use ara_proto::{
    ErrorCode, FlowId, IpPacket, PeerId, TrafficClass,
    mux::{SplitEndpoint, SplitOpenHeader, SplitOpenReply, StreamHeader},
};
use ara_transport::ReliableStream;
use bytes::Bytes;
use etherparse::{IpNumber, Ipv4Slice, Ipv6ExtensionSlice, Ipv6Slice, TcpSlice};
use smoltcp::{
    iface::{Config, Interface, SocketHandle, SocketSet},
    phy::{self, Device, DeviceCapabilities, Medium},
    socket::tcp::{RecvError, Socket, SocketBuffer, State},
    time::Instant as Tick,
    wire::{HardwareAddress, IpAddress, IpCidr, Ipv4Address, Ipv6Address},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
};

use crate::{TcpDisposition, TcpSplitIngress};

pub const SPLIT_MAX_FLOWS_PER_PEER: usize = 128;
pub const SPLIT_MAX_GLOBAL_FLOWS: usize = 1024;
pub const SPLIT_PER_FLOW_DIR_RING_BYTES: usize = 48 * 1024;
pub const SHARD_TARGET_FLOWS: usize = 64;
pub const SHARD_MAX_FLOWS: usize = 128;
pub const SPLIT_MAX_SHARDS: usize = 256;
pub const MAX_IP_FRAG_TRACK: usize = 64;
pub const IP_FRAG_TTL: Duration = Duration::from_millis(500);
pub const TOMBSTONE_TTL: Duration = Duration::from_secs(120);
pub const MAX_TOMBSTONES_PER_SCOPE: usize = 1024;
pub const MAX_RAW_FLOWS_PER_SCOPE: usize = 1024;
pub const SPLIT_MTU: usize = 1200;
pub const MAX_PENDING_TX_PACKETS: usize = 256;
pub const MAX_PENDING_OPENS: usize = 128;

const POLICY_HIGH_LOSS_SECS: u32 = 3;
const POLICY_LOSS2_RTT80_SECS: u32 = 5;
const POLICY_RECOVER_SECS: u32 = 30;
const POLICY_RTT_THRESHOLD: Duration = Duration::from_millis(80);

/// One settled, non-overlapping 1 s window feeding `SplitPolicyEngine`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SplitPolicyWindow {
    pub window_sec: u64,
    pub sent_packets: u64,
    pub lost_packets: u64,
    pub avg_rtt: Option<Duration>,
    pub tcp_degraded: bool,
}

/// First-SYN TCP Split decision engine using exact integer cross-multiplication.
#[derive(Debug, Default, Clone)]
pub struct SplitPolicyEngine {
    last_window_sec: Option<u64>,
    high_loss_5_streak: u32,
    loss2_rtt80_streak: u32,
    low_loss_streak: u32,
    split_active: bool,
    last_degraded: bool,
    force_raw: bool,
}

impl SplitPolicyEngine {
    pub fn reset_generation(&mut self) {
        let force_raw = self.force_raw;
        *self = Self {
            force_raw,
            ..Self::default()
        };
    }

    pub fn set_force_raw(&mut self, force_raw: bool) {
        self.force_raw = force_raw;
    }

    pub fn is_split_active(&self) -> bool {
        self.split_active
    }

    pub fn should_split_new_syn(&self, user_allows_split: bool) -> bool {
        user_allows_split && !self.force_raw && (self.split_active || self.last_degraded)
    }

    pub fn record_window(&mut self, window: SplitPolicyWindow) -> bool {
        if window.sent_packets == 0 || window.lost_packets > window.sent_packets {
            self.last_window_sec = None;
            self.high_loss_5_streak = 0;
            self.loss2_rtt80_streak = 0;
            self.low_loss_streak = 0;
            self.last_degraded = window.tcp_degraded;
            if window.tcp_degraded {
                self.split_active = true;
            }
            return self.split_active;
        }
        if let Some(prev) = self.last_window_sec {
            if window.window_sec <= prev {
                return self.split_active;
            }
            if window.window_sec != prev.saturating_add(1) {
                self.high_loss_5_streak = 0;
                self.loss2_rtt80_streak = 0;
                self.low_loss_streak = 0;
            }
        }
        self.last_window_sec = Some(window.window_sec);
        self.last_degraded = window.tcp_degraded;

        let lost = u128::from(window.lost_packets);
        let sent = u128::from(window.sent_packets);
        if lost * 100 >= sent * 5 {
            self.high_loss_5_streak = self.high_loss_5_streak.saturating_add(1);
        } else {
            self.high_loss_5_streak = 0;
        }
        if lost * 100 >= sent * 2 && window.avg_rtt.is_some_and(|r| r >= POLICY_RTT_THRESHOLD) {
            self.loss2_rtt80_streak = self.loss2_rtt80_streak.saturating_add(1);
        } else {
            self.loss2_rtt80_streak = 0;
        }
        if !window.tcp_degraded && lost * 100 < sent {
            self.low_loss_streak = self.low_loss_streak.saturating_add(1);
        } else {
            self.low_loss_streak = 0;
        }

        if window.tcp_degraded
            || self.high_loss_5_streak >= POLICY_HIGH_LOSS_SECS
            || self.loss2_rtt80_streak >= POLICY_LOSS2_RTT80_SECS
        {
            self.split_active = true;
        } else if self.split_active
            && !window.tcp_degraded
            && self.low_loss_streak >= POLICY_RECOVER_SECS
        {
            self.split_active = false;
        }
        self.split_active
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FlowScope {
    pub network_id: [u8; 16],
    pub peer_id: PeerId,
    pub generation: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct FlowTupleKey {
    scope: FlowScope,
    src_ip: IpAddr,
    dst_ip: IpAddr,
    src_port: u16,
    dst_port: u16,
}

impl FlowTupleKey {
    fn canonical_pair(scope: FlowScope, src: SocketAddr, dst: SocketAddr) -> (Self, Self) {
        let fwd = Self {
            scope,
            src_ip: src.ip(),
            dst_ip: dst.ip(),
            src_port: src.port(),
            dst_port: dst.port(),
        };
        let rev = Self {
            scope,
            src_ip: dst.ip(),
            dst_ip: src.ip(),
            src_port: dst.port(),
            dst_port: src.port(),
        };
        (fwd, rev)
    }

    fn shard_hash(&self) -> u64 {
        let a = (self.src_ip, self.src_port);
        let b = (self.dst_ip, self.dst_port);
        let (lo, hi) = if a <= b { (a, b) } else { (b, a) };
        let mut h = DefaultHasher::new();
        self.scope.hash(&mut h);
        lo.hash(&mut h);
        hi.hash(&mut h);
        h.finish()
    }
}

pub trait SplitAccessPolicy {
    fn allows_flow(
        &self,
        scope: FlowScope,
        src: SocketAddr,
        dst: SocketAddr,
    ) -> Result<(), ErrorCode>;
    fn user_allows_split(&self, scope: FlowScope, dst: SocketAddr) -> bool;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingSplitOpen {
    pub scope: FlowScope,
    pub header: SplitOpenHeader,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FlowKind {
    Raw,
    Split {
        shard: usize,
        handle: SocketHandle,
        open_accepted: bool,
        local_fin_seen: bool,
    },
    Rejected(ErrorCode),
    Closed(ErrorCode),
}

struct FlowRecord {
    scope: FlowScope,
    fwd: FlowTupleKey,
    rev: FlowTupleKey,
    kind: FlowKind,
    reservation: Option<MemoryReservation>,
    tombstone_until: Option<Instant>,
}

struct FragKey {
    scope: FlowScope,
    src: IpAddr,
    dst: IpAddr,
    id: u32,
}

impl PartialEq for FragKey {
    fn eq(&self, other: &Self) -> bool {
        self.scope == other.scope
            && self.src == other.src
            && self.dst == other.dst
            && self.id == other.id
    }
}
impl Eq for FragKey {}
impl Hash for FragKey {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.scope.hash(state);
        self.src.hash(state);
        self.dst.hash(state);
        self.id.hash(state);
    }
}

struct ParsedTcp {
    src: SocketAddr,
    dst: SocketAddr,
    is_first_syn: bool,
    is_rst: bool,
}

enum PacketParse {
    Tcp(ParsedTcp),
    NotTcp,
    IndeterminateFragment { key: FragKey },
    Invalid,
}

fn parse_packet(scope: FlowScope, payload: &[u8]) -> PacketParse {
    let version = payload.first().map(|b| b >> 4);
    match version {
        Some(4) => {
            let Ok(ip) = Ipv4Slice::from_slice(payload) else {
                return PacketParse::Invalid;
            };
            let hdr = ip.header();
            if usize::from(hdr.total_len()) != payload.len() {
                return PacketParse::Invalid;
            }
            if hdr.protocol() != IpNumber::TCP {
                return PacketParse::NotTcp;
            }
            if hdr.is_fragmenting_payload() {
                return PacketParse::IndeterminateFragment {
                    key: FragKey {
                        scope,
                        src: IpAddr::V4(hdr.source_addr()),
                        dst: IpAddr::V4(hdr.destination_addr()),
                        id: u32::from(hdr.identification()),
                    },
                };
            }
            let Ok(tcp) = TcpSlice::from_slice(ip.payload().payload) else {
                return PacketParse::Invalid;
            };
            PacketParse::Tcp(ParsedTcp {
                src: SocketAddr::new(IpAddr::V4(hdr.source_addr()), tcp.source_port()),
                dst: SocketAddr::new(IpAddr::V4(hdr.destination_addr()), tcp.destination_port()),
                is_first_syn: tcp.syn() && !tcp.ack() && !tcp.rst() && !tcp.fin(),
                is_rst: tcp.rst(),
            })
        }
        Some(6) => {
            let Ok(ip) = Ipv6Slice::from_slice(payload) else {
                return PacketParse::Invalid;
            };
            let hdr = ip.header();
            if 40usize.saturating_add(usize::from(hdr.payload_length())) != payload.len() {
                return PacketParse::Invalid;
            }
            if let Some(id) = ip
                .extensions()
                .clone()
                .into_iter()
                .find_map(|ext| match ext {
                    Ipv6ExtensionSlice::Fragment(frag) if frag.is_fragmenting_payload() => {
                        Some(frag.identification())
                    }
                    _ => None,
                })
            {
                return PacketParse::IndeterminateFragment {
                    key: FragKey {
                        scope,
                        src: IpAddr::V6(hdr.source_addr()),
                        dst: IpAddr::V6(hdr.destination_addr()),
                        id,
                    },
                };
            }
            if ip.payload().ip_number != IpNumber::TCP {
                return PacketParse::NotTcp;
            }
            let Ok(tcp) = TcpSlice::from_slice(ip.payload().payload) else {
                return PacketParse::Invalid;
            };
            PacketParse::Tcp(ParsedTcp {
                src: SocketAddr::new(IpAddr::V6(hdr.source_addr()), tcp.source_port()),
                dst: SocketAddr::new(IpAddr::V6(hdr.destination_addr()), tcp.destination_port()),
                is_first_syn: tcp.syn() && !tcp.ack() && !tcp.rst() && !tcp.fin(),
                is_rst: tcp.rst(),
            })
        }
        _ => PacketParse::Invalid,
    }
}

fn to_split_open_header(
    flow_id: FlowId,
    src: SocketAddr,
    dst: SocketAddr,
) -> Result<SplitOpenHeader, ErrorCode> {
    let endpoint = match (src.ip(), dst.ip()) {
        (IpAddr::V4(s), IpAddr::V4(d)) => SplitEndpoint::V4 {
            src: s.octets(),
            dst: d.octets(),
        },
        (IpAddr::V6(s), IpAddr::V6(d)) => SplitEndpoint::V6 {
            src: s.octets(),
            dst: d.octets(),
        },
        _ => return Err(ErrorCode::InvalidFrame),
    };
    Ok(SplitOpenHeader {
        flow_id,
        endpoint,
        src_port: src.port(),
        dst_port: dst.port(),
    })
}

struct ShardDevice {
    rx: VecDeque<Vec<u8>>,
    tx: VecDeque<Bytes>,
    mtu: usize,
}

struct RxTok(Vec<u8>);
struct TxTok<'a>(&'a mut VecDeque<Bytes>);

impl phy::RxToken for RxTok {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        f(&self.0)
    }
}

impl phy::TxToken for TxTok<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        let mut buf = vec![0u8; len];
        let out = f(&mut buf);
        if self.0.len() < MAX_PENDING_TX_PACKETS {
            self.0.push_back(Bytes::from(buf));
        }
        out
    }
}

impl Device for ShardDevice {
    type RxToken<'a>
        = RxTok
    where
        Self: 'a;
    type TxToken<'a>
        = TxTok<'a>
    where
        Self: 'a;

    fn receive(&mut self, _timestamp: Tick) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let frame = self.rx.pop_front()?;
        Some((RxTok(frame), TxTok(&mut self.tx)))
    }

    fn transmit(&mut self, _timestamp: Tick) -> Option<Self::TxToken<'_>> {
        (self.tx.len() < MAX_PENDING_TX_PACKETS).then_some(TxTok(&mut self.tx))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = self.mtu;
        caps
    }
}

struct SplitShard {
    scope: FlowScope,
    device: ShardDevice,
    iface: Interface,
    sockets: SocketSet<'static>,
    live_flows: usize,
    cached_poll_at: Option<Tick>,
}

impl SplitShard {
    fn new(scope: FlowScope, now_tick: Tick) -> Self {
        let mut device = ShardDevice {
            rx: VecDeque::new(),
            tx: VecDeque::new(),
            mtu: SPLIT_MTU,
        };
        let mut iface = Interface::new(Config::new(HardwareAddress::Ip), &mut device, now_tick);
        iface.set_any_ip(true);
        iface.update_ip_addrs(|ips| {
            let _ = ips.push(IpCidr::new(
                IpAddress::Ipv4(Ipv4Address::new(192, 0, 2, 1)),
                32,
            ));
            let _ = ips.push(IpCidr::new(
                IpAddress::Ipv6(Ipv6Address::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1)),
                128,
            ));
        });
        let _ = iface
            .routes_mut()
            .add_default_ipv4_route(Ipv4Address::new(192, 0, 2, 1));
        let _ = iface
            .routes_mut()
            .add_default_ipv6_route(Ipv6Address::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1));
        Self {
            scope,
            device,
            iface,
            sockets: SocketSet::new(Vec::new()),
            live_flows: 0,
            cached_poll_at: None,
        }
    }

    fn poll(&mut self, tick: Tick) {
        for _ in 0..8 {
            let _ = self.iface.poll(tick, &mut self.device, &mut self.sockets);
            self.cached_poll_at = self.iface.poll_at(tick, &self.sockets);
            if self.device.rx.is_empty() && self.cached_poll_at.is_none_or(|at| at > tick) {
                break;
            }
        }
    }
}

/// Production TCP Split ingress implementing Contract 5 (`TcpSplitIngress`).
/// Owns bounded sharded `smoltcp` TCP legs, policy engine, tombstones, and parent-budget reservations.
pub struct ProductionTcpSplitIngress<A> {
    epoch_instant: Instant,
    active_scope: FlowScope,
    access: A,
    policy: SplitPolicyEngine,
    peer_policies: HashMap<PeerId, SplitPolicyEngine>,
    budget: SharedMemoryBudget,
    ring_bytes_per_dir: usize,
    max_flows_per_peer: usize,
    next_flow_id: u32,
    flows: HashMap<FlowId, FlowRecord>,
    index: HashMap<FlowTupleKey, FlowId>,
    live_by_peer: HashMap<PeerId, usize>,
    raw_by_scope: HashMap<FlowScope, usize>,
    tombstones_by_scope: HashMap<FlowScope, usize>,
    paused_scopes: HashMap<FlowScope, bool>,
    frags: HashMap<FragKey, Instant>,
    shards: Vec<SplitShard>,
    pending_opens: VecDeque<PendingSplitOpen>,
    pending_tx: VecDeque<IpPacket>,
}

impl<A> Drop for ProductionTcpSplitIngress<A> {
    fn drop(&mut self) {
        for (_, mut rec) in self.flows.drain() {
            if let Some(res) = rec.reservation.take() {
                let _ = self.budget.release(res);
            }
        }
    }
}

impl<A: SplitAccessPolicy> ProductionTcpSplitIngress<A> {
    pub fn new(active_scope: FlowScope, access: A, now: Instant) -> Self {
        Self::with_ring_bytes(active_scope, access, SPLIT_PER_FLOW_DIR_RING_BYTES, now)
    }

    pub fn with_ring_bytes(
        active_scope: FlowScope,
        access: A,
        ring_bytes_per_dir: usize,
        now: Instant,
    ) -> Self {
        assert!(
            ring_bytes_per_dir > 0,
            "ring_bytes_per_dir must be positive"
        );
        Self {
            epoch_instant: now,
            active_scope,
            access,
            policy: SplitPolicyEngine::default(),
            peer_policies: HashMap::new(),
            budget: SharedMemoryBudget::new(),
            ring_bytes_per_dir,
            max_flows_per_peer: SPLIT_MAX_FLOWS_PER_PEER,
            next_flow_id: 1,
            flows: HashMap::new(),
            index: HashMap::new(),
            live_by_peer: HashMap::new(),
            raw_by_scope: HashMap::new(),
            tombstones_by_scope: HashMap::new(),
            paused_scopes: HashMap::new(),
            frags: HashMap::new(),
            shards: Vec::new(),
            pending_opens: VecDeque::new(),
            pending_tx: VecDeque::new(),
        }
    }

    pub fn with_shared_budget(mut self, budget: SharedMemoryBudget) -> Self {
        assert!(
            self.flows.is_empty(),
            "cannot swap shared budget after flows exist"
        );
        self.budget = budget;
        self
    }

    pub fn with_max_flows_per_peer(mut self, max_flows: usize) -> Self {
        self.max_flows_per_peer = max_flows.clamp(1, SPLIT_MAX_GLOBAL_FLOWS);
        self
    }

    pub fn shard_count(&self) -> usize {
        self.shards.len()
    }

    pub fn has_managed_tuple(&self, scope: FlowScope, src: SocketAddr, dst: SocketAddr) -> bool {
        let (fwd, _) = FlowTupleKey::canonical_pair(scope, src, dst);
        self.index
            .get(&fwd)
            .and_then(|id| self.flows.get(id))
            .is_some_and(|rec| !matches!(rec.kind, FlowKind::Raw))
    }

    pub fn is_flow_closed(&self, flow_id: FlowId) -> bool {
        match self.flows.get(&flow_id).map(|r| r.kind) {
            None | Some(FlowKind::Closed(_)) | Some(FlowKind::Rejected(_)) => true,
            Some(FlowKind::Raw) => false,
            Some(FlowKind::Split { shard, handle, .. }) => self.shards.get(shard).is_none_or(|sh| {
                let sock = sh.sockets.get::<Socket>(handle);
                sock.state() == State::Closed && !sock.can_recv()
            }),
        }
    }

    pub fn set_active_scope(&mut self, scope: FlowScope) {
        if scope.generation != self.active_scope.generation {
            self.policy.reset_generation();
            self.peer_policies.clear();
        }
        self.active_scope = scope;
    }

    pub fn policy(&self) -> &SplitPolicyEngine {
        &self.policy
    }

    pub fn policy_mut(&mut self) -> &mut SplitPolicyEngine {
        &mut self.policy
    }

    pub fn set_force_raw(&mut self, force_raw: bool) {
        self.policy.set_force_raw(force_raw);
        for p in self.peer_policies.values_mut() {
            p.set_force_raw(force_raw);
        }
    }

    pub fn record_peer_window(&mut self, peer_id: PeerId, window: SplitPolicyWindow) -> bool {
        let force_raw = self.policy.force_raw;
        let engine = self.peer_policies.entry(peer_id).or_insert_with(|| {
            let mut e = SplitPolicyEngine::default();
            e.set_force_raw(force_raw);
            e
        });
        engine.record_window(window)
    }

    pub fn reset_peer_policy(&mut self, peer_id: PeerId) {
        self.peer_policies.remove(&peer_id);
    }

    pub fn retain_peer_policies(&mut self, keep: &HashSet<PeerId>) {
        self.peer_policies.retain(|peer, _| keep.contains(peer));
    }

    pub fn reset_all_policies(&mut self) {
        self.policy.reset_generation();
        self.peer_policies.clear();
    }

    /// Return the earliest deadline across all smoltcp shards and pending TCP packets (capped to 50 ms idle).
    pub fn next_deadline(&self, now: Instant) -> Option<Duration> {
        if !self.pending_tx.is_empty() {
            return Some(Duration::ZERO);
        }
        let tick = self.tick(now);
        let mut best: Option<Duration> = None;
        for shard in &self.shards {
            if !shard.device.rx.is_empty() {
                return Some(Duration::ZERO);
            }
            if let Some(poll_at) = shard.cached_poll_at {
                let wait = if poll_at <= tick {
                    Duration::ZERO
                } else {
                    Duration::from_micros((poll_at - tick).total_micros())
                };
                best = Some(best.map_or(wait, |b| b.min(wait)));
            }
        }
        best
    }

    pub fn peer_split_active(&self, peer_id: PeerId) -> bool {
        self.peer_policies
            .get(&peer_id)
            .unwrap_or(&self.policy)
            .is_split_active()
    }

    pub fn budget_used_bytes(&self) -> usize {
        self.budget.total_used()
    }

    pub fn live_split_flows(&self) -> usize {
        self.flows
            .values()
            .filter(|f| matches!(f.kind, FlowKind::Split { .. }))
            .count()
    }

    pub fn is_scope_paused(&self, scope: FlowScope) -> bool {
        self.paused_scopes.get(&scope).copied().unwrap_or(false)
    }

    pub fn pop_pending_open(&mut self) -> Option<PendingSplitOpen> {
        self.pending_opens.pop_front()
    }

    fn tick(&self, now: Instant) -> Tick {
        let us = now
            .saturating_duration_since(self.epoch_instant)
            .as_micros()
            .min(i64::MAX as u128) as i64;
        Tick::from_micros(us)
    }

    fn tick_to_instant(&self, tick: Tick) -> Instant {
        self.epoch_instant + Duration::from_micros(tick.total_micros().max(0) as u64)
    }

    fn expire_state(&mut self, now: Instant) {
        self.frags
            .retain(|_, started| now.saturating_duration_since(*started) < IP_FRAG_TTL);
        let expired_ids: Vec<FlowId> = self
            .flows
            .iter()
            .filter(|(_, rec)| rec.tombstone_until.is_some_and(|until| now >= until))
            .map(|(&id, _)| id)
            .collect();
        for id in expired_ids {
            if let Some(rec) = self.flows.remove(&id) {
                self.index.remove(&rec.fwd);
                self.index.remove(&rec.rev);
                match rec.kind {
                    FlowKind::Rejected(_) | FlowKind::Closed(_) => {
                        if let Some(cnt) = self.tombstones_by_scope.get_mut(&rec.scope) {
                            *cnt = cnt.saturating_sub(1);
                            if *cnt == 0 {
                                self.tombstones_by_scope.remove(&rec.scope);
                                if self.next_flow_id != u32::MAX {
                                    self.paused_scopes.remove(&rec.scope);
                                }
                            }
                        }
                    }
                    FlowKind::Raw => {
                        if let Some(cnt) = self.raw_by_scope.get_mut(&rec.scope) {
                            *cnt = cnt.saturating_sub(1);
                            if *cnt == 0 {
                                self.raw_by_scope.remove(&rec.scope);
                            }
                        }
                    }
                    FlowKind::Split { .. } => {}
                }
            }
        }
    }

    fn pick_or_create_shard(
        &mut self,
        scope: FlowScope,
        key: &FlowTupleKey,
        tick: Tick,
    ) -> Result<usize, ErrorCode> {
        let n = self.shards.len();
        if n > 0 {
            let first = key.shard_hash() as usize % n;
            // First fill existing shards belonging to this exact scope up to SHARD_TARGET_FLOWS (64).
            for step in 0..n {
                let idx = (first + step) % n;
                if self.shards[idx].scope == scope
                    && self.shards[idx].live_flows < SHARD_TARGET_FLOWS
                {
                    return Ok(idx);
                }
            }
            // Reuse any drained empty shard whose TX queue is flushed so scope isolation stays strict.
            if let Some(idx) = self
                .shards
                .iter()
                .position(|sh| sh.live_flows == 0 && sh.device.tx.is_empty())
            {
                self.shards[idx] = SplitShard::new(scope, tick);
                return Ok(idx);
            }
        }
        if self.shards.len() < SPLIT_MAX_SHARDS {
            self.shards.push(SplitShard::new(scope, tick));
            return Ok(self.shards.len() - 1);
        }
        // Only stretch this scope's shards from 64 to 128 when global shard cap is reached.
        let first = key.shard_hash() as usize % self.shards.len();
        for step in 0..self.shards.len() {
            let idx = (first + step) % self.shards.len();
            if self.shards[idx].scope == scope && self.shards[idx].live_flows < SHARD_MAX_FLOWS {
                return Ok(idx);
            }
        }
        Err(ErrorCode::Busy)
    }

    fn record_tombstone(
        &mut self,
        scope: FlowScope,
        fwd: FlowTupleKey,
        rev: FlowTupleKey,
        kind: FlowKind,
        now: Instant,
    ) -> Result<FlowId, ErrorCode> {
        let count = self.tombstones_by_scope.get(&scope).copied().unwrap_or(0);
        if count >= MAX_TOMBSTONES_PER_SCOPE {
            self.paused_scopes.insert(scope, true);
            return Err(ErrorCode::Busy);
        }
        let Some(flow_id) = self.alloc_flow_id() else {
            self.paused_scopes.insert(scope, true);
            return Err(ErrorCode::Busy);
        };
        self.index.insert(fwd, flow_id);
        self.index.insert(rev, flow_id);
        self.flows.insert(
            flow_id,
            FlowRecord {
                scope,
                fwd,
                rev,
                kind,
                reservation: None,
                tombstone_until: Some(now + TOMBSTONE_TTL),
            },
        );
        *self.tombstones_by_scope.entry(scope).or_default() += 1;
        Ok(flow_id)
    }

    fn alloc_flow_id(&mut self) -> Option<FlowId> {
        let id = self.next_flow_id;
        self.next_flow_id = id.checked_add(1)?;
        Some(FlowId(id))
    }

    fn transition_to_tombstone(&mut self, flow_id: FlowId, kind: FlowKind, now: Instant) {
        let Some(rec) = self.flows.get_mut(&flow_id) else {
            return;
        };
        let old_kind = rec.kind;
        if let FlowKind::Split { shard, handle, .. } = old_kind {
            if let Some(sh) = self.shards.get_mut(shard) {
                if sh.sockets.iter().any(|(h, _)| h == handle) {
                    sh.sockets.remove(handle);
                }
                sh.live_flows = sh.live_flows.saturating_sub(1);
            }
            if let Some(cnt) = self.live_by_peer.get_mut(&rec.scope.peer_id) {
                *cnt = cnt.saturating_sub(1);
                if *cnt == 0 {
                    self.live_by_peer.remove(&rec.scope.peer_id);
                }
            }
        }
        if let FlowKind::Raw = old_kind
            && let Some(cnt) = self.raw_by_scope.get_mut(&rec.scope)
        {
            *cnt = cnt.saturating_sub(1);
            if *cnt == 0 {
                self.raw_by_scope.remove(&rec.scope);
            }
        }
        if let Some(res) = rec.reservation.take() {
            let _ = self.budget.release(res);
        }
        rec.kind = kind;
        rec.tombstone_until = Some(now + TOMBSTONE_TTL);
        if !matches!(old_kind, FlowKind::Rejected(_) | FlowKind::Closed(_)) {
            *self.tombstones_by_scope.entry(rec.scope).or_default() += 1;
        }
    }

    fn drain_shard_tx(&mut self, shard_idx: usize) {
        let shard_scope = self.shards[shard_idx].scope;
        while let Some(payload) = self.shards[shard_idx].device.tx.pop_front() {
            let flow_id = match parse_packet(shard_scope, &payload) {
                PacketParse::Tcp(t) => {
                    let probe = FlowTupleKey {
                        scope: shard_scope,
                        src_ip: t.src.ip(),
                        dst_ip: t.dst.ip(),
                        src_port: t.src.port(),
                        dst_port: t.dst.port(),
                    };
                    self.index.get(&probe).copied().unwrap_or(FlowId(0))
                }
                _ => FlowId(0),
            };
            if self.pending_tx.len() < MAX_PENDING_TX_PACKETS {
                self.pending_tx.push_back(IpPacket {
                    flow_id,
                    class: TrafficClass::Interactive,
                    payload,
                });
            }
        }
    }

    fn reap_closed_sockets(&mut self, now: Instant) {
        let closed: Vec<FlowId> = self
            .flows
            .iter()
            .filter_map(|(&id, rec)| {
                let FlowKind::Split { shard, handle, .. } = rec.kind else {
                    return None;
                };
                let sock = self.shards.get(shard)?.sockets.get::<Socket>(handle);
                (sock.state() == State::Closed && !sock.can_recv()).then_some(id)
            })
            .collect();
        for id in closed {
            self.transition_to_tombstone(id, FlowKind::Closed(ErrorCode::Unspecified), now);
        }
    }

    pub fn notify_open_result(&mut self, flow_id: FlowId, reply: SplitOpenReply, now: Instant) {
        let tick = self.tick(now);
        match reply {
            SplitOpenReply::Ok => {
                if let Some(rec) = self.flows.get_mut(&flow_id)
                    && let FlowKind::Split { open_accepted, .. } = &mut rec.kind
                {
                    *open_accepted = true;
                }
            }
            SplitOpenReply::Err(code) => {
                let shard_handle = self.flows.get(&flow_id).and_then(|rec| match rec.kind {
                    FlowKind::Split { shard, handle, .. } => Some((shard, handle)),
                    _ => None,
                });
                if let Some((shard, handle)) = shard_handle {
                    if let Some(sh) = self.shards.get_mut(shard) {
                        sh.sockets.get_mut::<Socket>(handle).abort();
                        sh.poll(tick);
                    }
                    self.drain_shard_tx(shard);
                }
                self.transition_to_tombstone(flow_id, FlowKind::Rejected(code), now);
            }
        }
    }

    pub fn read_from_local(
        &mut self,
        flow_id: FlowId,
        dst: &mut [u8],
        now: Instant,
    ) -> Result<Option<usize>, ErrorCode> {
        let tick = self.tick(now);
        let (shard, handle, open_accepted) = {
            let rec = self.flows.get(&flow_id).ok_or(ErrorCode::NotFound)?;
            match rec.kind {
                FlowKind::Split {
                    shard,
                    handle,
                    open_accepted,
                    ..
                } => (shard, handle, open_accepted),
                FlowKind::Rejected(code) | FlowKind::Closed(code) => return Err(code),
                FlowKind::Raw => return Err(ErrorCode::InvalidFrame),
            }
        };
        if !open_accepted {
            return Ok(Some(0));
        }
        let sh = self.shards.get_mut(shard).ok_or(ErrorCode::NotFound)?;
        let sock = sh.sockets.get_mut::<Socket>(handle);
        if sock.can_recv() {
            let n = sock.recv_slice(dst).map_err(|_| ErrorCode::NotFound)?;
            sh.poll(tick);
            self.drain_shard_tx(shard);
            return Ok(Some(n));
        }
        match sock.recv_slice(&mut []) {
            Ok(_) => Ok(Some(0)),
            Err(RecvError::Finished) => {
                if let Some(rec) = self.flows.get_mut(&flow_id)
                    && let FlowKind::Split { local_fin_seen, .. } = &mut rec.kind
                {
                    *local_fin_seen = true;
                }
                Ok(None) // Local sender sent FIN (half-close EOF).
            }
            Err(RecvError::InvalidState) => {
                if sock.state() == State::SynReceived || sock.state() == State::Listen {
                    Ok(Some(0))
                } else {
                    Ok(None)
                }
            }
        }
    }

    pub fn write_to_local(
        &mut self,
        flow_id: FlowId,
        data: &[u8],
        now: Instant,
    ) -> Result<usize, ErrorCode> {
        let tick = self.tick(now);
        let (shard, handle) = {
            let rec = self.flows.get(&flow_id).ok_or(ErrorCode::NotFound)?;
            match rec.kind {
                FlowKind::Split { shard, handle, .. } => (shard, handle),
                FlowKind::Rejected(code) | FlowKind::Closed(code) => return Err(code),
                FlowKind::Raw => return Err(ErrorCode::InvalidFrame),
            }
        };
        let sh = self.shards.get_mut(shard).ok_or(ErrorCode::NotFound)?;
        let sock = sh.sockets.get_mut::<Socket>(handle);
        if !sock.can_send() {
            if !sock.may_send() {
                return Err(ErrorCode::NotFound);
            }
            return Ok(0);
        }
        let n = sock.send_slice(data).map_err(|_| ErrorCode::NotFound)?;
        sh.poll(tick);
        self.drain_shard_tx(shard);
        Ok(n)
    }

    /// Half-close only the local write direction (sends TCP FIN toward the local app).
    pub fn close_local_write(&mut self, flow_id: FlowId, now: Instant) -> Result<(), ErrorCode> {
        let tick = self.tick(now);
        let (shard, handle) = {
            let rec = self.flows.get(&flow_id).ok_or(ErrorCode::NotFound)?;
            match rec.kind {
                FlowKind::Split { shard, handle, .. } => (shard, handle),
                _ => return Err(ErrorCode::NotFound),
            }
        };
        if let Some(sh) = self.shards.get_mut(shard) {
            sh.sockets.get_mut::<Socket>(handle).close();
            sh.poll(tick);
        }
        self.drain_shard_tx(shard);
        Ok(())
    }

    /// Abort both directions with RST and release all buffers and flow slots.
    pub fn abort_flow(&mut self, flow_id: FlowId, reason: ErrorCode, now: Instant) {
        let tick = self.tick(now);
        let shard_handle = self.flows.get(&flow_id).and_then(|rec| match rec.kind {
            FlowKind::Split { shard, handle, .. } => Some((shard, handle)),
            _ => None,
        });
        if let Some((shard, handle)) = shard_handle {
            if let Some(sh) = self.shards.get_mut(shard) {
                sh.sockets.get_mut::<Socket>(handle).abort();
                sh.poll(tick);
            }
            self.drain_shard_tx(shard);
        }
        self.transition_to_tombstone(flow_id, FlowKind::Closed(reason), now);
    }

    pub fn revoke_scope(&mut self, scope: FlowScope, reason: ErrorCode, now: Instant) {
        let ids: Vec<FlowId> = self
            .flows
            .iter()
            .filter(|(_, rec)| {
                rec.scope == scope && matches!(rec.kind, FlowKind::Split { .. } | FlowKind::Raw)
            })
            .map(|(&id, _)| id)
            .collect();
        for id in ids {
            self.abort_flow(id, reason, now);
        }
        self.pending_opens.retain(|o| o.scope != scope);
        if self.tombstones_by_scope.get(&scope).copied().unwrap_or(0) < MAX_TOMBSTONES_PER_SCOPE {
            self.paused_scopes.remove(&scope);
        }
    }
}

impl<A: SplitAccessPolicy> TcpSplitIngress for ProductionTcpSplitIngress<A> {
    fn ingest(&mut self, packet: &IpPacket, now: Instant) -> TcpDisposition {
        self.expire_state(now);
        let scope = self.active_scope;
        let parsed = match parse_packet(scope, &packet.payload) {
            PacketParse::NotTcp => return TcpDisposition::Bypass,
            PacketParse::IndeterminateFragment { key } => {
                if !self.frags.contains_key(&key) && self.frags.len() < MAX_IP_FRAG_TRACK {
                    self.frags.insert(key, now);
                }
                return TcpDisposition::Rejected(ErrorCode::InvalidFrame);
            }
            PacketParse::Invalid => return TcpDisposition::Rejected(ErrorCode::InvalidFrame),
            PacketParse::Tcp(t) => t,
        };

        let (fwd, rev) = FlowTupleKey::canonical_pair(scope, parsed.src, parsed.dst);
        if let Some(&flow_id) = self.index.get(&fwd) {
            let kind = self.flows[&flow_id].kind;
            return match kind {
                FlowKind::Raw => {
                    if let Some(rec) = self.flows.get_mut(&flow_id) {
                        rec.tombstone_until = Some(now + TOMBSTONE_TTL);
                    }
                    TcpDisposition::Bypass
                }
                FlowKind::Split { shard, .. } => {
                    let tick = self.tick(now);
                    if let Some(sh) = self.shards.get_mut(shard) {
                        if sh.device.rx.len() >= MAX_PENDING_TX_PACKETS {
                            return TcpDisposition::Rejected(ErrorCode::Busy);
                        }
                        sh.device.rx.push_back(packet.payload.to_vec());
                        sh.poll(tick);
                    }
                    self.drain_shard_tx(shard);
                    if parsed.is_rst {
                        self.transition_to_tombstone(
                            flow_id,
                            FlowKind::Closed(ErrorCode::NotFound),
                            now,
                        );
                    } else {
                        self.reap_closed_sockets(now);
                    }
                    TcpDisposition::Consumed
                }
                FlowKind::Rejected(code) | FlowKind::Closed(code) => TcpDisposition::Rejected(code),
            };
        }

        // Non-first packet without a registered flow record must NEVER bypass.
        if !parsed.is_first_syn {
            return TcpDisposition::Rejected(ErrorCode::InvalidFrame);
        }
        // Scope admission paused due to tombstone exhaustion blocks new Raw & Split flows.
        if self.is_scope_paused(scope) {
            return TcpDisposition::Rejected(ErrorCode::Busy);
        }
        if let Err(code) = self.access.allows_flow(scope, parsed.src, parsed.dst) {
            let _ = self.record_tombstone(scope, fwd, rev, FlowKind::Rejected(code), now);
            return TcpDisposition::Rejected(code);
        }

        if !self
            .peer_policies
            .get(&scope.peer_id)
            .unwrap_or(&self.policy)
            .should_split_new_syn(self.access.user_allows_split(scope, parsed.dst))
        {
            if self.raw_by_scope.get(&scope).copied().unwrap_or(0) >= MAX_RAW_FLOWS_PER_SCOPE {
                return TcpDisposition::Rejected(ErrorCode::Busy);
            }
            let Some(flow_id) = self.alloc_flow_id() else {
                return TcpDisposition::Rejected(ErrorCode::Busy);
            };
            self.index.insert(fwd, flow_id);
            self.index.insert(rev, flow_id);
            *self.raw_by_scope.entry(scope).or_default() += 1;
            self.flows.insert(
                flow_id,
                FlowRecord {
                    scope,
                    fwd,
                    rev,
                    kind: FlowKind::Raw,
                    reservation: None,
                    tombstone_until: Some(now + TOMBSTONE_TTL),
                },
            );
            return TcpDisposition::Bypass;
        }

        // Atomic pre-reservation for Split: global flows, per-peer flows, pending opens, parent budget.
        let peer_live = self.live_by_peer.get(&scope.peer_id).copied().unwrap_or(0);
        if self.live_split_flows() >= SPLIT_MAX_GLOBAL_FLOWS
            || peer_live >= self.max_flows_per_peer
            || self.pending_opens.len() >= MAX_PENDING_OPENS
        {
            let _ =
                self.record_tombstone(scope, fwd, rev, FlowKind::Rejected(ErrorCode::Busy), now);
            return TcpDisposition::Rejected(ErrorCode::Busy);
        }
        let ring_total = self.ring_bytes_per_dir.saturating_mul(2);
        let reservation = match self.budget.reserve(MemoryPool::Split, ring_total) {
            Ok(r) => r,
            Err(code) => {
                let _ = self.record_tombstone(scope, fwd, rev, FlowKind::Rejected(code), now);
                return TcpDisposition::Rejected(code);
            }
        };
        let tick = self.tick(now);
        let shard_idx = match self.pick_or_create_shard(scope, &fwd, tick) {
            Ok(idx) => idx,
            Err(code) => {
                let _ = self.budget.release(reservation);
                let _ = self.record_tombstone(scope, fwd, rev, FlowKind::Rejected(code), now);
                return TcpDisposition::Rejected(code);
            }
        };
        let Ok(header_base) =
            to_split_open_header(FlowId(self.next_flow_id), parsed.src, parsed.dst)
        else {
            let _ = self.budget.release(reservation);
            let _ = self.record_tombstone(
                scope,
                fwd,
                rev,
                FlowKind::Rejected(ErrorCode::InvalidFrame),
                now,
            );
            return TcpDisposition::Rejected(ErrorCode::InvalidFrame);
        };
        let Some(flow_id) = self.alloc_flow_id() else {
            let _ = self.budget.release(reservation);
            return TcpDisposition::Rejected(ErrorCode::Busy);
        };
        let mut header = header_base;
        header.flow_id = flow_id;

        let mut sock = Socket::new(
            SocketBuffer::new(vec![0u8; self.ring_bytes_per_dir]),
            SocketBuffer::new(vec![0u8; self.ring_bytes_per_dir]),
        );
        sock.set_ack_delay(None);
        if sock.listen((parsed.dst.ip(), parsed.dst.port())).is_err() {
            let _ = self.budget.release(reservation);
            let _ = self.record_tombstone(
                scope,
                fwd,
                rev,
                FlowKind::Rejected(ErrorCode::InvalidFrame),
                now,
            );
            return TcpDisposition::Rejected(ErrorCode::InvalidFrame);
        }
        let sh = &mut self.shards[shard_idx];
        let handle = sh.sockets.add(sock);
        sh.live_flows += 1;
        // Register index & flow record BEFORE polling/draining so the initial SYN-ACK carries flow_id.
        self.index.insert(fwd, flow_id);
        self.index.insert(rev, flow_id);
        *self.live_by_peer.entry(scope.peer_id).or_default() += 1;
        self.pending_opens
            .push_back(PendingSplitOpen { scope, header });
        self.flows.insert(
            flow_id,
            FlowRecord {
                scope,
                fwd,
                rev,
                kind: FlowKind::Split {
                    shard: shard_idx,
                    handle,
                    open_accepted: false,
                    local_fin_seen: false,
                },
                reservation: Some(reservation),
                tombstone_until: None,
            },
        );
        let sh = &mut self.shards[shard_idx];
        sh.device.rx.push_back(packet.payload.to_vec());
        sh.poll(tick);
        self.drain_shard_tx(shard_idx);
        TcpDisposition::Consumed
    }

    fn poll(&mut self, now: Instant) -> Option<IpPacket> {
        self.expire_state(now);
        let tick = self.tick(now);
        for shard_idx in 0..self.shards.len() {
            self.shards[shard_idx].poll(tick);
            self.drain_shard_tx(shard_idx);
        }
        self.reap_closed_sockets(now);
        self.pending_tx.pop_front()
    }

    fn next_deadline(&self) -> Option<Instant> {
        if !self.pending_tx.is_empty() {
            return Some(self.epoch_instant);
        }
        let mut earliest: Option<Instant> = None;
        for sh in &self.shards {
            if let Some(until) = sh.device.rx.front().map(|_| self.epoch_instant) {
                earliest = Some(earliest.map_or(until, |e| e.min(until)));
            }
            if let Some(tick) = sh.cached_poll_at {
                let until = self.tick_to_instant(tick);
                earliest = Some(earliest.map_or(until, |e| e.min(until)));
            }
        }
        for rec in self.flows.values() {
            if let Some(until) = rec.tombstone_until {
                earliest = Some(earliest.map_or(until, |e| e.min(until)));
            }
        }
        for &started in self.frags.values() {
            let until = started + IP_FRAG_TTL;
            earliest = Some(earliest.map_or(until, |e| e.min(until)));
        }
        earliest
    }
}

/// Default production anti-loopback / target sanity check for `RemoteSplitConnector`.
pub fn is_valid_remote_target(dst: SocketAddr) -> bool {
    if dst.port() == 0 {
        return false;
    }
    let ip = match dst.ip() {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
        v4 => v4,
    };
    match ip {
        IpAddr::V4(v4) => {
            !v4.is_loopback() && !v4.is_unspecified() && !v4.is_multicast() && !v4.is_broadcast()
        }
        IpAddr::V6(v6) => !v6.is_loopback() && !v6.is_unspecified() && !v6.is_multicast(),
    }
}

/// Server-side Split stream connector enforcing target authorization and bidirectional half-close.
pub struct RemoteSplitConnector;

impl RemoteSplitConnector {
    pub async fn serve_split_stream<F>(
        mut stream: ReliableStream,
        peer_id: PeerId,
        allow_target: F,
        connect_timeout: Duration,
    ) -> Result<(u64, u64), ErrorCode>
    where
        F: Fn(PeerId, SocketAddr) -> Result<(), ErrorCode>,
    {
        let open = tokio::time::timeout(connect_timeout, async {
            let mut tag = [0u8; 1];
            stream
                .read_exact(&mut tag)
                .await
                .map_err(|_| ErrorCode::InvalidLength)?;
            if StreamHeader::decode(tag[0])? != StreamHeader::Split {
                return Err(ErrorCode::InvalidFrame);
            }
            let mut prefix = [0u8; 5];
            stream
                .read_exact(&mut prefix)
                .await
                .map_err(|_| ErrorCode::InvalidLength)?;
            let total_len = match prefix[4] {
                4 => SplitOpenHeader::V4_LEN,
                6 => SplitOpenHeader::V6_LEN,
                _ => return Err(ErrorCode::InvalidFrame),
            };
            let mut full = Vec::with_capacity(total_len);
            full.push(tag[0]);
            full.extend_from_slice(&prefix);
            let mut rest = vec![0u8; total_len - 6];
            stream
                .read_exact(&mut rest)
                .await
                .map_err(|_| ErrorCode::InvalidLength)?;
            full.extend_from_slice(&rest);
            SplitOpenHeader::decode(&full)
        })
        .await
        .map_err(|_| ErrorCode::Expired)??;
        let dst = match open.endpoint {
            SplitEndpoint::V4 { dst, .. } => {
                SocketAddr::new(IpAddr::V4(Ipv4Addr::from(dst)), open.dst_port)
            }
            SplitEndpoint::V6 { dst, .. } => {
                SocketAddr::new(IpAddr::V6(Ipv6Addr::from(dst)), open.dst_port)
            }
        };
        if let Err(code) = allow_target(peer_id, dst) {
            let reply = SplitOpenReply::Err(code)
                .encode()
                .unwrap_or(ErrorCode::Forbidden as u8);
            let _ = stream.write_all(&[reply]).await;
            let _ = stream.shutdown().await;
            return Err(code);
        }
        let tcp = match tokio::time::timeout(connect_timeout, TcpStream::connect(dst)).await {
            Ok(Ok(tcp)) => tcp,
            Ok(Err(_)) => {
                let _ = stream
                    .write_all(&[SplitOpenReply::Err(ErrorCode::NotFound).encode().unwrap()])
                    .await;
                let _ = stream.shutdown().await;
                return Err(ErrorCode::NotFound);
            }
            Err(_) => {
                let _ = stream
                    .write_all(&[SplitOpenReply::Err(ErrorCode::Expired).encode().unwrap()])
                    .await;
                let _ = stream.shutdown().await;
                return Err(ErrorCode::Expired);
            }
        };
        stream
            .write_all(&[SplitOpenReply::Ok.encode().unwrap()])
            .await
            .map_err(|_| ErrorCode::NotFound)?;

        let (mut s_rx, mut s_tx) = stream.into_inner();
        let (mut t_rx, mut t_tx) = tcp.into_split();
        let up = async {
            let n = tokio::io::copy(&mut s_rx, &mut t_tx).await?;
            t_tx.shutdown().await?;
            Ok::<u64, std::io::Error>(n)
        };
        let down = async {
            let n = tokio::io::copy(&mut t_rx, &mut s_tx).await?;
            s_tx.shutdown().await?;
            Ok::<u64, std::io::Error>(n)
        };
        let (u, d) = tokio::try_join!(up, down).map_err(|_| ErrorCode::NotFound)?;
        Ok((u, d))
    }
}

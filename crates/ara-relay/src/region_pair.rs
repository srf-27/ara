//! Controlled static single-hop inter-region relay forwarding (`R1 -> R2`).
//!
//! Security invariant: a relay receiving traffic from a peer region (`R1`) may only
//! deliver to a locally verified client allocation and is strictly forbidden from
//! forwarding to a third relay (`R2 -> R3` is structurally and dynamically rejected).

use crate::{
    ByteBudget, MAX_FRAME,
    allocation::{ROUTE_TTL, RelayEngine},
};
use ara_identity::{RelaySigner, ReplayWindow};
use ara_proto::{ErrorCode, RelayHeader};
use std::{
    collections::{HashMap, HashSet},
    net::{IpAddr, Ipv6Addr, SocketAddr},
    num::NonZeroU32,
    time::Instant,
};

fn synthetic_route_fair_target(outgoing_handle: u64) -> SocketAddr {
    let hb = outgoing_handle.to_be_bytes();
    let ip = Ipv6Addr::from([
        0xfd, 0x00, 0x72, 0x74, 0, 0, 0, 0, hb[0], hb[1], hb[2], hb[3], hb[4], hb[5], hb[6], hb[7],
    ]);
    SocketAddr::new(IpAddr::V6(ip), 1)
}

pub const MAX_REGION_ID_LEN: usize = 64;
pub const DEFAULT_MAX_CROSS_REGION_ROUTES: usize = 65_536;

/// Validated non-empty region identifier.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct RegionId(String);

impl RegionId {
    pub fn new(raw: impl Into<String>) -> Result<Self, ErrorCode> {
        let s = raw.into();
        if s.is_empty()
            || s.len() > MAX_REGION_ID_LEN
            || !s
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        {
            return Err(ErrorCode::InvalidFrame);
        }
        Ok(Self(s))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// One statically configured peer region relay endpoint.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RegionPeer {
    pub region: RegionId,
    pub addr: SocketAddr,
}

#[derive(Clone, Copy, Debug)]
pub struct RegionBridgeConfig {
    pub max_routes: usize,
    pub global_bytes_per_sec: NonZeroU32,
}

impl Default for RegionBridgeConfig {
    fn default() -> Self {
        Self {
            max_routes: DEFAULT_MAX_CROSS_REGION_ROUTES,
            global_bytes_per_sec: NonZeroU32::new(1_000_000_000).expect("non-zero"),
        }
    }
}

/// Install an outbound cross-region leg on `R1` (`verified local client -> static peer R2`).
#[derive(Clone, Debug)]
pub struct OutboundPeerRouteInstall {
    pub source_allocation: u64,
    pub dest_region: RegionId,
    pub final_destination: Option<SocketAddr>,
    pub incoming_handle: u64,
    pub incoming_key: [u8; 32],
    pub outgoing_handle: u64,
    pub outgoing_key: [u8; 32],
    pub bytes_per_second: NonZeroU32,
}

/// Install an inbound cross-region leg on `R2` (`static peer R1 -> verified local client`).
#[derive(Clone, Debug)]
pub struct InboundPeerRouteInstall {
    pub source_region: RegionId,
    pub dest_allocation: u64,
    pub incoming_handle: u64,
    pub incoming_key: [u8; 32],
    pub outgoing_handle: u64,
    pub outgoing_key: [u8; 32],
    pub bytes_per_second: NonZeroU32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CrossRegionLeg {
    /// Local verified client -> remote static peer relay (`R1 -> R2`).
    ClientToPeerRelay,
    /// Remote static peer relay -> local verified client (`R2 -> Client`).
    PeerRelayToClient,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CrossRegionRouteLease {
    pub leg: CrossRegionLeg,
    pub incoming_handle: u64,
    pub source: SocketAddr,
    pub destination: SocketAddr,
    pub expires_at: Instant,
}

struct CrossRegionRoute {
    leg: CrossRegionLeg,
    local_allocation: u64,
    source: SocketAddr,
    destination: SocketAddr,
    final_destination: Option<SocketAddr>,
    incoming: ReplayWindow,
    outgoing_handle: u64,
    outgoing: RelaySigner,
    outgoing_counter: u32,
    budget: ByteBudget,
    expires_at: Instant,
    generation: u64,
}

/// Static region-pair bridge enforcing single-hop `R1 -> R2` forwarding and zero re-relaying.
pub struct StaticRegionBridge {
    local_region: RegionId,
    peers: HashMap<RegionId, SocketAddr>,
    peer_addrs: HashSet<SocketAddr>,
    routes: HashMap<u64, CrossRegionRoute>,
    active_handles: HashSet<u64>,
    next_generation: u64,
    global_budget: ByteBudget,
    max_routes: usize,
}

impl StaticRegionBridge {
    pub fn new(
        local_region: RegionId,
        allowed_peers: Vec<RegionPeer>,
        config: RegionBridgeConfig,
        now: Instant,
    ) -> Result<Self, ErrorCode> {
        if config.max_routes == 0 || config.global_bytes_per_sec.get() < MAX_FRAME as u32 {
            return Err(ErrorCode::InvalidFrame);
        }
        let mut peers = HashMap::with_capacity(allowed_peers.len());
        let mut peer_addrs = HashSet::with_capacity(allowed_peers.len());
        for peer in allowed_peers {
            if peer.region == local_region
                || peer.addr.port() == 0
                || peers.contains_key(&peer.region)
                || !peer_addrs.insert(peer.addr)
            {
                return Err(ErrorCode::InvalidFrame);
            }
            peers.insert(peer.region, peer.addr);
        }
        Ok(Self {
            local_region,
            peers,
            peer_addrs,
            routes: HashMap::new(),
            active_handles: HashSet::new(),
            next_generation: 1,
            global_budget: ByteBudget::new(config.global_bytes_per_sec, now),
            max_routes: config.max_routes,
        })
    }

    pub fn local_region(&self) -> &RegionId {
        &self.local_region
    }

    pub fn route_count(&self) -> usize {
        self.routes.len()
    }

    pub fn is_peer_relay_addr(&self, addr: SocketAddr) -> bool {
        self.peer_addrs.contains(&addr)
    }

    pub fn has_handle(&self, handle: u64) -> bool {
        self.active_handles.contains(&handle)
    }

    pub fn route_generation(&self, incoming_handle: u64) -> Option<u64> {
        self.routes.get(&incoming_handle).map(|r| r.generation)
    }

    pub fn is_route_live(
        &self,
        incoming_handle: u64,
        generation: u64,
        engine: &RelayEngine,
        now: Instant,
    ) -> bool {
        let Some(route) = self.routes.get(&incoming_handle) else {
            return false;
        };
        if route.generation != generation || now >= route.expires_at {
            return false;
        }
        engine
            .allocation_info(route.local_allocation)
            .is_some_and(|(addr, exp)| {
                now < exp
                    && match route.leg {
                        CrossRegionLeg::ClientToPeerRelay => addr == route.source,
                        CrossRegionLeg::PeerRelayToClient => addr == route.destination,
                    }
            })
    }

    pub fn renew_route(
        &mut self,
        engine: &RelayEngine,
        handle: u64,
        auth_exp: Option<Instant>,
        now: Instant,
    ) -> Result<Instant, ErrorCode> {
        let generation = self.route_generation(handle).ok_or(ErrorCode::NotFound)?;
        if !self.is_route_live(handle, generation, engine, now) {
            return Err(ErrorCode::Expired);
        }
        let route = self.routes.get_mut(&handle).ok_or(ErrorCode::NotFound)?;
        let (_, alloc_exp) = engine
            .allocation_info(route.local_allocation)
            .ok_or(ErrorCode::Expired)?;
        let exp = (now + ROUTE_TTL)
            .min(alloc_exp)
            .min(auth_exp.unwrap_or(alloc_exp));
        if exp <= now || route.outgoing_counter == u32::MAX {
            return Err(ErrorCode::Expired);
        }
        route.expires_at = exp;
        Ok(exp)
    }

    pub fn revoke_route(&mut self, incoming_handle: u64) -> bool {
        let Some(route) = self.routes.remove(&incoming_handle) else {
            return false;
        };
        self.active_handles.remove(&incoming_handle);
        self.active_handles.remove(&route.outgoing_handle);
        true
    }

    /// Install an `R1 -> R2` leg from a verified local client allocation to an allowed peer region.
    pub fn install_outbound(
        &mut self,
        engine: &RelayEngine,
        req: OutboundPeerRouteInstall,
        now: Instant,
    ) -> Result<CrossRegionRouteLease, ErrorCode> {
        self.validate_common(
            req.incoming_handle,
            &req.incoming_key,
            req.outgoing_handle,
            &req.outgoing_key,
            req.bytes_per_second,
            engine,
            now,
        )?;
        let &dest_relay = self
            .peers
            .get(&req.dest_region)
            .ok_or(ErrorCode::Forbidden)?;
        let (source_addr, alloc_exp) = engine
            .allocation_info(req.source_allocation)
            .ok_or(ErrorCode::Unauthenticated)?;
        if now >= alloc_exp {
            return Err(ErrorCode::Expired);
        }
        // Hard anti-chaining guard: traffic from any configured peer relay cannot enter an outbound
        // cross-region leg (prevents R1 -> R2 -> R3 third-hop forwarding).
        if source_addr == dest_relay || self.peer_addrs.contains(&source_addr) {
            return Err(ErrorCode::Forbidden);
        }
        if req.final_destination.is_some_and(|addr| addr.port() == 0) {
            return Err(ErrorCode::InvalidFrame);
        }
        let expires_at = (now + ROUTE_TTL).min(alloc_exp);
        self.insert_route(
            CrossRegionLeg::ClientToPeerRelay,
            req.source_allocation,
            source_addr,
            dest_relay,
            req.final_destination,
            req.incoming_handle,
            req.incoming_key,
            req.outgoing_handle,
            req.outgoing_key,
            req.bytes_per_second,
            expires_at,
            now,
        )
    }

    /// Install an `R2 -> Client` terminal leg from an allowed peer region to a verified local client.
    pub fn install_inbound(
        &mut self,
        engine: &RelayEngine,
        req: InboundPeerRouteInstall,
        now: Instant,
    ) -> Result<CrossRegionRouteLease, ErrorCode> {
        self.validate_common(
            req.incoming_handle,
            &req.incoming_key,
            req.outgoing_handle,
            &req.outgoing_key,
            req.bytes_per_second,
            engine,
            now,
        )?;
        let &source_relay = self
            .peers
            .get(&req.source_region)
            .ok_or(ErrorCode::Forbidden)?;
        let (dest_addr, alloc_exp) = engine
            .allocation_info(req.dest_allocation)
            .ok_or(ErrorCode::Unauthenticated)?;
        if now >= alloc_exp {
            return Err(ErrorCode::Expired);
        }
        // Hard anti-chaining guard: inbound inter-region frames must terminate at a non-relay client.
        if dest_addr == source_relay || self.peer_addrs.contains(&dest_addr) {
            return Err(ErrorCode::Forbidden);
        }
        let expires_at = (now + ROUTE_TTL).min(alloc_exp);
        self.insert_route(
            CrossRegionLeg::PeerRelayToClient,
            req.dest_allocation,
            source_relay,
            dest_addr,
            None,
            req.incoming_handle,
            req.incoming_key,
            req.outgoing_handle,
            req.outgoing_key,
            req.bytes_per_second,
            expires_at,
            now,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn validate_common(
        &mut self,
        incoming_handle: u64,
        incoming_key: &[u8; 32],
        outgoing_handle: u64,
        outgoing_key: &[u8; 32],
        bytes_per_second: NonZeroU32,
        engine: &RelayEngine,
        now: Instant,
    ) -> Result<(), ErrorCode> {
        if incoming_handle == outgoing_handle
            || incoming_key == outgoing_key
            || bytes_per_second.get() < MAX_FRAME as u32
        {
            return Err(ErrorCode::InvalidFrame);
        }
        if self.routes.len() >= self.max_routes {
            self.sweep_expired(engine, now);
            if self.routes.len() >= self.max_routes {
                return Err(ErrorCode::Busy);
            }
        }
        if self.active_handles.contains(&incoming_handle)
            || self.active_handles.contains(&outgoing_handle)
        {
            return Err(ErrorCode::InvalidFrame);
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn insert_route(
        &mut self,
        leg: CrossRegionLeg,
        local_allocation: u64,
        source: SocketAddr,
        destination: SocketAddr,
        final_destination: Option<SocketAddr>,
        incoming_handle: u64,
        incoming_key: [u8; 32],
        outgoing_handle: u64,
        outgoing_key: [u8; 32],
        bytes_per_second: NonZeroU32,
        expires_at: Instant,
        now: Instant,
    ) -> Result<CrossRegionRouteLease, ErrorCode> {
        let generation = self.next_generation;
        self.next_generation = generation.checked_add(1).ok_or(ErrorCode::Busy)?;
        self.active_handles.insert(incoming_handle);
        self.active_handles.insert(outgoing_handle);
        self.routes.insert(
            incoming_handle,
            CrossRegionRoute {
                leg,
                local_allocation,
                source,
                destination,
                final_destination,
                incoming: ReplayWindow::new(incoming_handle, incoming_key),
                outgoing_handle,
                outgoing: RelaySigner::new(outgoing_handle, outgoing_key),
                outgoing_counter: 0,
                budget: ByteBudget::new(bytes_per_second, now),
                expires_at,
                generation,
            },
        );
        Ok(CrossRegionRouteLease {
            leg,
            incoming_handle,
            source,
            destination,
            expires_at,
        })
    }

    /// Authenticate, replay-check, enforce anti-chaining invariants, and re-sign one 28 B frame.
    pub fn forward(
        &mut self,
        engine: &RelayEngine,
        from: SocketAddr,
        frame: &mut [u8],
        now: Instant,
    ) -> Result<SocketAddr, ErrorCode> {
        self.forward_with_target(engine, from, frame, now)
            .map(|(next_hop, _)| next_hop)
    }

    /// Forward one frame and return `(next_hop, final_target)` so R1 can isolate slow final
    /// destinations sharing the same peer relay address without inspecting inner payloads.
    pub fn forward_with_target(
        &mut self,
        engine: &RelayEngine,
        from: SocketAddr,
        frame: &mut [u8],
        now: Instant,
    ) -> Result<(SocketAddr, SocketAddr), ErrorCode> {
        self.forward_with_meta(engine, from, frame, now)
            .map(|(nh, final_target, _, _)| (nh, final_target))
    }

    /// Same as `forward_with_target`, returning `(next_hop, final_target, incoming_handle, generation)`.
    pub fn forward_with_meta(
        &mut self,
        engine: &RelayEngine,
        from: SocketAddr,
        frame: &mut [u8],
        now: Instant,
    ) -> Result<(SocketAddr, SocketAddr, u64, u64), ErrorCode> {
        let (route, head, payload, incoming, len) =
            Self::validate_forward_inputs(&mut self.routes, &self.peer_addrs, from, frame)?;
        let alloc_live = Self::is_alloc_live(engine, route, now);
        if !alloc_live || now >= route.expires_at || route.outgoing_counter == u32::MAX {
            return Err(ErrorCode::Expired);
        }
        route.incoming.verify(&incoming, payload)?;
        if !ByteBudget::take_pair(&mut route.budget, &mut self.global_budget, len, now) {
            return Err(ErrorCode::Busy);
        }
        Ok(Self::finish_forward(route, head, payload, incoming.route_handle))
    }

    /// Same as `forward_with_meta`, additionally debiting `engine`'s node-wide global budget so
    /// mixed local and cross-region forwarding cannot exceed the node's configured byte ceiling.
    pub fn forward_with_meta_shared(
        &mut self,
        engine: &mut RelayEngine,
        from: SocketAddr,
        frame: &mut [u8],
        now: Instant,
    ) -> Result<(SocketAddr, SocketAddr, u64, u64), ErrorCode> {
        let (route, head, payload, incoming, len) =
            Self::validate_forward_inputs(&mut self.routes, &self.peer_addrs, from, frame)?;
        let alloc_live = Self::is_alloc_live(engine, route, now);
        if !alloc_live || now >= route.expires_at || route.outgoing_counter == u32::MAX {
            return Err(ErrorCode::Expired);
        }
        route.incoming.verify(&incoming, payload)?;
        if !engine.take_with_global_budget(&mut route.budget, &mut self.global_budget, len, now) {
            return Err(ErrorCode::Busy);
        }
        Ok(Self::finish_forward(route, head, payload, incoming.route_handle))
    }

    fn validate_forward_inputs<'a, 'b>(
        routes: &'b mut HashMap<u64, CrossRegionRoute>,
        peer_addrs: &HashSet<SocketAddr>,
        from: SocketAddr,
        frame: &'a mut [u8],
    ) -> Result<
        (
            &'b mut CrossRegionRoute,
            &'a mut [u8],
            &'a mut [u8],
            RelayHeader,
            u32,
        ),
        ErrorCode,
    > {
        if !(RelayHeader::LEN + 1..=MAX_FRAME).contains(&frame.len()) {
            return Err(ErrorCode::InvalidLength);
        }
        let len = frame.len() as u32;
        let (head, payload) = frame.split_at_mut(RelayHeader::LEN);
        let incoming = RelayHeader::decode(head)?;
        let route = routes
            .get_mut(&incoming.route_handle)
            .ok_or(ErrorCode::NotFound)?;
        if from != route.source {
            return Err(ErrorCode::Forbidden);
        }
        // Defense-in-depth: an inbound inter-region packet can never target a peer relay address.
        if route.leg == CrossRegionLeg::PeerRelayToClient && peer_addrs.contains(&route.destination)
        {
            return Err(ErrorCode::Forbidden);
        }
        Ok((route, head, payload, incoming, len))
    }

    fn is_alloc_live(engine: &RelayEngine, route: &CrossRegionRoute, now: Instant) -> bool {
        engine
            .allocation_info(route.local_allocation)
            .is_some_and(|(addr, exp)| {
                now < exp
                    && match route.leg {
                        CrossRegionLeg::ClientToPeerRelay => addr == route.source,
                        CrossRegionLeg::PeerRelayToClient => addr == route.destination,
                    }
            })
    }

    fn finish_forward(
        route: &mut CrossRegionRoute,
        head: &mut [u8],
        payload: &[u8],
        incoming_handle: u64,
    ) -> (SocketAddr, SocketAddr, u64, u64) {
        let outgoing = route.outgoing.sign(route.outgoing_counter, payload);
        route.outgoing_counter += 1;
        head.copy_from_slice(&outgoing.encode());
        let final_target = match route.leg {
            CrossRegionLeg::ClientToPeerRelay => route
                .final_destination
                .unwrap_or_else(|| synthetic_route_fair_target(route.outgoing_handle)),
            CrossRegionLeg::PeerRelayToClient => route.destination,
        };
        (
            route.destination,
            final_target,
            incoming_handle,
            route.generation,
        )
    }

    /// Evict expired or orphaned cross-region routes and free their handles.
    pub fn sweep_expired(&mut self, engine: &RelayEngine, now: Instant) -> usize {
        let mut evicted = 0;
        let active_handles = &mut self.active_handles;
        self.routes.retain(|&in_handle, route| {
            let live = now < route.expires_at
                && engine
                    .allocation_info(route.local_allocation)
                    .is_some_and(|(_, exp)| now < exp);
            if !live {
                evicted += 1;
                active_handles.remove(&in_handle);
                active_handles.remove(&route.outgoing_handle);
            }
            live
        });
        evicted
    }
}

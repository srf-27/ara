//! Lightweight relay allocations (120 s), stateless address verification,
//! bounded route leases (60 s), and memory-bounded per-IP control rate limiting.
use crate::{BoundedIpLimiter, ByteBudget, MAX_FRAME, MAX_LIMITER_KEYS};
use ara_identity::{RelaySigner, ReplayWindow};
use ara_proto::{ErrorCode, PeerId, RelayHeader};
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use std::{
    collections::{HashMap, HashSet},
    net::{IpAddr, SocketAddr},
    num::NonZeroU32,
    time::{Duration, Instant},
};
use zeroize::Zeroize;

type HmacSha256 = Hmac<Sha256>;

pub const ALLOCATION_TTL: Duration = Duration::from_secs(120);
pub const ROUTE_TTL: Duration = Duration::from_secs(60);
pub const CHALLENGE_TTL: Duration = Duration::from_secs(15);
pub const DEFAULT_MAX_ALLOCATIONS: usize = 100_000;
pub const DEFAULT_MAX_ALLOCATIONS_PER_IP: usize = 64;
pub const DEFAULT_MAX_ROUTES: usize = 500_000;

fn random_nonzero_u64() -> Result<u64, ErrorCode> {
    let mut buf = [0u8; 8];
    loop {
        getrandom::fill(&mut buf).map_err(|_| ErrorCode::Busy)?;
        let val = u64::from_be_bytes(buf);
        if val != 0 {
            return Ok(val);
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub struct RelayEngineConfig {
    pub max_allocations: usize,
    pub max_allocations_per_ip: usize,
    pub max_routes: usize,
    pub control_ops_per_sec: NonZeroU32,
    pub global_bytes_per_sec: NonZeroU32,
}

impl Default for RelayEngineConfig {
    fn default() -> Self {
        Self {
            max_allocations: DEFAULT_MAX_ALLOCATIONS,
            max_allocations_per_ip: DEFAULT_MAX_ALLOCATIONS_PER_IP,
            max_routes: DEFAULT_MAX_ROUTES,
            control_ops_per_sec: NonZeroU32::new(16).expect("non-zero"),
            global_bytes_per_sec: NonZeroU32::new(1_000_000_000).expect("non-zero"),
        }
    }
}

/// Stateless address-ownership challenge; unverified callers hold zero server state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AddressChallenge {
    pub nonce: u64,
    pub expires_at: Instant,
    pub token: [u8; 16],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AllocationLease {
    pub allocation_id: u64,
    pub peer: PeerId,
    pub verified_addr: SocketAddr,
    pub expires_at: Instant,
}

#[derive(Clone, Copy, Debug)]
pub struct RouteInstall {
    pub source_allocation: u64,
    pub dest_allocation: u64,
    pub incoming_handle: u64,
    pub incoming_key: [u8; 32],
    pub outgoing_handle: u64,
    pub outgoing_key: [u8; 32],
    pub bytes_per_second: NonZeroU32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RouteLease {
    pub incoming_handle: u64,
    pub source: SocketAddr,
    pub destination: SocketAddr,
    pub expires_at: Instant,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RelayStats {
    pub forwarded: u64,
    pub rejected_invalid_len: u64,
    pub rejected_not_found: u64,
    pub rejected_forbidden: u64,
    pub rejected_expired: u64,
    pub rejected_unauthenticated: u64,
    pub rejected_replay: u64,
    pub rejected_busy: u64,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SweepStats {
    pub expired_allocations: usize,
    pub expired_routes: usize,
}

#[derive(Clone, Copy, Debug)]
pub struct RouteKeyRotation {
    pub old_incoming_handle: u64,
    pub new_incoming_handle: u64,
    pub new_incoming_key: [u8; 32],
    pub new_outgoing_handle: u64,
    pub new_outgoing_key: [u8; 32],
}

struct Allocation {
    peer: PeerId,
    verified_addr: SocketAddr,
    expires_at: Instant,
    auth_expires_at: Option<Instant>,
    generation: u64,
}

struct DynamicRoute {
    source_allocation: u64,
    dest_allocation: u64,
    source: SocketAddr,
    destination: SocketAddr,
    incoming_key: [u8; 32],
    outgoing_key: [u8; 32],
    incoming: ReplayWindow,
    outgoing_handle: u64,
    outgoing: RelaySigner,
    outgoing_counter: u32,
    budget: ByteBudget,
    expires_at: Instant,
    auth_expires_at: Option<Instant>,
    generation: u64,
}

impl Drop for DynamicRoute {
    fn drop(&mut self) {
        self.incoming_key.zeroize();
        self.outgoing_key.zeroize();
    }
}

/// Stateful relay engine enforcing address validation before any forwarding.
pub struct RelayEngine {
    challenge_secret: [u8; 32],
    epoch_origin: Instant,
    next_generation: u64,
    config: RelayEngineConfig,
    control_limiter: BoundedIpLimiter,
    allocations: HashMap<u64, Allocation>,
    allocations_by_ip: HashMap<IpAddr, usize>,
    used_challenges: HashMap<u64, Instant>,
    routes: HashMap<u64, DynamicRoute>,
    active_handles: HashSet<u64>,
    global_budget: ByteBudget,
    stats: RelayStats,
}

impl Drop for RelayEngine {
    fn drop(&mut self) {
        self.challenge_secret.zeroize();
    }
}

impl RelayEngine {
    pub fn new(
        challenge_secret: [u8; 32],
        config: RelayEngineConfig,
        now: Instant,
    ) -> Result<Self, ErrorCode> {
        if config.max_allocations == 0
            || config.max_allocations_per_ip == 0
            || config.max_routes == 0
            || config.global_bytes_per_sec.get() < MAX_FRAME as u32
        {
            return Err(ErrorCode::InvalidFrame);
        }
        Ok(Self {
            challenge_secret,
            epoch_origin: now,
            next_generation: 1,
            control_limiter: BoundedIpLimiter::new(
                config.control_ops_per_sec,
                MAX_LIMITER_KEYS,
                now,
            ),
            allocations: HashMap::new(),
            allocations_by_ip: HashMap::new(),
            used_challenges: HashMap::new(),
            routes: HashMap::new(),
            active_handles: HashSet::new(),
            global_budget: ByteBudget::new(config.global_bytes_per_sec, now),
            stats: RelayStats::default(),
            config,
        })
    }

    pub fn allocation_count(&self) -> usize {
        self.allocations.len()
    }

    pub fn route_count(&self) -> usize {
        self.routes.len()
    }

    pub fn stats(&self) -> RelayStats {
        self.stats
    }

    /// Atomically consume `bytes` from a route budget, a bridge sub-budget, and this engine's
    /// node-wide global budget so local and cross-region forwarding share one aggregate ceiling.
    pub(crate) fn take_with_global_budget(
        &mut self,
        route_budget: &mut ByteBudget,
        sub_global: &mut ByteBudget,
        bytes: u32,
        now: Instant,
    ) -> bool {
        ByteBudget::take_triple(route_budget, sub_global, &mut self.global_budget, bytes, now)
    }

    /// Look up the verified socket address and expiry of a live or recorded allocation.
    pub fn allocation_info(&self, allocation_id: u64) -> Option<(SocketAddr, Instant)> {
        self.allocations
            .get(&allocation_id)
            .map(|a| (a.verified_addr, a.expires_at))
    }

    pub fn allocation_generation(&self, allocation_id: u64) -> Option<u64> {
        self.allocations.get(&allocation_id).map(|a| a.generation)
    }

    pub fn route_generation(&self, incoming_handle: u64) -> Option<u64> {
        self.routes.get(&incoming_handle).map(|r| r.generation)
    }

    pub fn has_handle(&self, handle: u64) -> bool {
        self.active_handles.contains(&handle)
    }

    /// Enforce the bounded per-IP control rate limiter for stateless reflexive queries.
    pub fn check_control_rate(&mut self, ip: IpAddr, now: Instant) -> Result<(), ErrorCode> {
        if self.control_limiter.check_key(ip, now) {
            Ok(())
        } else {
            Err(ErrorCode::Busy)
        }
    }

    pub fn allocation_peer(&self, allocation_id: u64) -> Option<PeerId> {
        self.allocations.get(&allocation_id).map(|a| a.peer)
    }

    pub fn is_route_live(&self, incoming_handle: u64, generation: u64, now: Instant) -> bool {
        let Some(route) = self.routes.get(&incoming_handle) else {
            return false;
        };
        if route.generation != generation || now >= route.expires_at {
            return false;
        }
        let src_live = self
            .allocations
            .get(&route.source_allocation)
            .is_some_and(|a| now < a.expires_at);
        let dst_live = self
            .allocations
            .get(&route.dest_allocation)
            .is_some_and(|a| now < a.expires_at);
        src_live && dst_live
    }

    fn alloc_generation(&mut self) -> Result<u64, ErrorCode> {
        let route_gen = self.next_generation;
        self.next_generation = route_gen.checked_add(1).ok_or(ErrorCode::Busy)?;
        Ok(route_gen)
    }

    fn compute_token(
        &self,
        peer: PeerId,
        addr: SocketAddr,
        nonce: u64,
        expires_at: Instant,
    ) -> [u8; 16] {
        let mut mac =
            HmacSha256::new_from_slice(&self.challenge_secret).expect("HMAC accepts 32-byte key");
        mac.update(b"Ara-Relay-Addr-Challenge-v1\0");
        mac.update(&peer.0);
        match addr {
            SocketAddr::V4(v4) => {
                mac.update(&[4]);
                mac.update(&v4.ip().octets());
                mac.update(&v4.port().to_be_bytes());
            }
            SocketAddr::V6(v6) => {
                mac.update(&[6]);
                mac.update(&v6.ip().octets());
                mac.update(&v6.port().to_be_bytes());
            }
        }
        mac.update(&nonce.to_be_bytes());
        let expiry_ms = expires_at
            .saturating_duration_since(self.epoch_origin)
            .as_millis() as u64;
        mac.update(&expiry_ms.to_be_bytes());
        let full = mac.finalize().into_bytes();
        let mut out = [0u8; 16];
        out.copy_from_slice(&full[..16]);
        out
    }

    /// Issue a stateless address-ownership challenge without allocating server memory.
    pub fn issue_challenge(
        &mut self,
        peer: PeerId,
        observed_addr: SocketAddr,
        now: Instant,
    ) -> Result<AddressChallenge, ErrorCode> {
        if observed_addr.port() == 0 {
            return Err(ErrorCode::InvalidFrame);
        }
        if !self.control_limiter.check_key(observed_addr.ip(), now) {
            return Err(ErrorCode::Busy);
        }
        let nonce = random_nonzero_u64()?;
        let expires_at = now + CHALLENGE_TTL;
        let token = self.compute_token(peer, observed_addr, nonce, expires_at);
        Ok(AddressChallenge {
            nonce,
            expires_at,
            token,
        })
    }

    /// Verify the returned challenge from the exact observed address and grant a 120 s allocation.
    pub fn confirm_allocation(
        &mut self,
        peer: PeerId,
        observed_addr: SocketAddr,
        challenge: &AddressChallenge,
        now: Instant,
    ) -> Result<AllocationLease, ErrorCode> {
        self.confirm_allocation_with_expiry(peer, observed_addr, challenge, None, now)
    }

    /// Same as `confirm_allocation`, additionally capping the lease at `auth_expires_at`.
    pub fn confirm_allocation_with_expiry(
        &mut self,
        peer: PeerId,
        observed_addr: SocketAddr,
        challenge: &AddressChallenge,
        auth_expires_at: Option<Instant>,
        now: Instant,
    ) -> Result<AllocationLease, ErrorCode> {
        if observed_addr.port() == 0 {
            return Err(ErrorCode::InvalidFrame);
        }
        if !self.control_limiter.check_key(observed_addr.ip(), now) {
            return Err(ErrorCode::Busy);
        }
        if now >= challenge.expires_at || auth_expires_at.is_some_and(|lim| now >= lim) {
            return Err(ErrorCode::Expired);
        }
        let expected =
            self.compute_token(peer, observed_addr, challenge.nonce, challenge.expires_at);
        // Constant-time comparison via hmac's own verification primitive.
        let mut mac =
            HmacSha256::new_from_slice(&self.challenge_secret).expect("HMAC accepts 32-byte key");
        mac.update(&expected);
        let expected_tag = mac.finalize().into_bytes();
        let mut check =
            HmacSha256::new_from_slice(&self.challenge_secret).expect("HMAC accepts 32-byte key");
        check.update(&challenge.token);
        if check.verify_slice(&expected_tag).is_err() {
            return Err(ErrorCode::Unauthenticated);
        }
        // Single-use challenge enforcement stops one solved challenge from minting repeated allocations.
        if let Some(&exp) = self.used_challenges.get(&challenge.nonce) {
            if now < exp {
                return Err(ErrorCode::Replay);
            }
            self.used_challenges.remove(&challenge.nonce);
        }
        let max_used = self
            .config
            .max_allocations
            .saturating_mul(2)
            .clamp(1024, 262_144);
        if self.used_challenges.len() >= max_used {
            self.used_challenges.retain(|_, &mut exp| now < exp);
            if self.used_challenges.len() >= max_used {
                return Err(ErrorCode::Busy);
            }
        }

        let ip = observed_addr.ip();
        if self.allocations.len() >= self.config.max_allocations
            || self.allocations_by_ip.get(&ip).copied().unwrap_or(0)
                >= self.config.max_allocations_per_ip
        {
            self.sweep_expired(now);
            if self.allocations.len() >= self.config.max_allocations
                || self.allocations_by_ip.get(&ip).copied().unwrap_or(0)
                    >= self.config.max_allocations_per_ip
            {
                return Err(ErrorCode::Busy);
            }
        }
        let mut allocation_id = random_nonzero_u64()?;
        while self.allocations.contains_key(&allocation_id) {
            allocation_id = random_nonzero_u64()?;
        }
        let generation = self.alloc_generation()?;
        let expires_at =
            auth_expires_at.map_or(now + ALLOCATION_TTL, |lim| (now + ALLOCATION_TTL).min(lim));
        self.used_challenges
            .insert(challenge.nonce, challenge.expires_at);
        *self.allocations_by_ip.entry(ip).or_insert(0) += 1;
        self.allocations.insert(
            allocation_id,
            Allocation {
                peer,
                verified_addr: observed_addr,
                expires_at,
                auth_expires_at,
                generation,
            },
        );
        Ok(AllocationLease {
            allocation_id,
            peer,
            verified_addr: observed_addr,
            expires_at,
        })
    }

    /// Keep live routes bound to the original ID after a fresh UDP address challenge.
    pub fn refresh_verified_allocation(
        &mut self,
        current: u64,
        fresh: u64,
        peer: PeerId,
        now: Instant,
    ) -> Result<Duration, ErrorCode> {
        let proof = self.allocations.get(&fresh).ok_or(ErrorCode::NotFound)?;
        if proof.peer != peer || proof.auth_expires_at.is_some() {
            return Err(ErrorCode::Forbidden);
        }
        let (addr, expiry) = (proof.verified_addr, proof.expires_at);
        let live = self
            .allocations
            .get_mut(&current)
            .ok_or(ErrorCode::NotFound)?;
        if live.peer != peer || live.verified_addr != addr || live.auth_expires_at.is_some() {
            return Err(ErrorCode::Forbidden);
        }
        if live.expires_at <= now || expiry <= now {
            return Err(ErrorCode::Expired);
        }
        live.expires_at = live.expires_at.max(expiry);
        Ok(live.expires_at.duration_since(now))
    }

    /// Renew an existing live allocation for another 120 s from its verified peer and address.
    pub fn renew_allocation(
        &mut self,
        allocation_id: u64,
        peer: PeerId,
        observed_addr: SocketAddr,
        now: Instant,
    ) -> Result<Instant, ErrorCode> {
        self.renew_allocation_with_expiry(allocation_id, peer, observed_addr, None, now)
    }

    /// Renew an existing live allocation, re-verifying peer/address and capping at authorization expiry.
    pub fn renew_allocation_with_expiry(
        &mut self,
        allocation_id: u64,
        peer: PeerId,
        observed_addr: SocketAddr,
        auth_expires_at: Option<Instant>,
        now: Instant,
    ) -> Result<Instant, ErrorCode> {
        if !self.control_limiter.check_key(observed_addr.ip(), now) {
            return Err(ErrorCode::Busy);
        }
        let alloc = self
            .allocations
            .get_mut(&allocation_id)
            .ok_or(ErrorCode::NotFound)?;
        let effective_auth = auth_expires_at.or(alloc.auth_expires_at);
        if now >= alloc.expires_at || effective_auth.is_some_and(|lim| now >= lim) {
            return Err(ErrorCode::Expired);
        }
        if alloc.peer != peer || alloc.verified_addr != observed_addr {
            return Err(ErrorCode::Forbidden);
        }
        alloc.auth_expires_at = effective_auth;
        alloc.expires_at =
            effective_auth.map_or(now + ALLOCATION_TTL, |lim| (now + ALLOCATION_TTL).min(lim));
        Ok(alloc.expires_at)
    }

    /// Install a 60 s forwarding route strictly between two live, address-verified allocations.
    pub fn install_route(
        &mut self,
        req: RouteInstall,
        now: Instant,
    ) -> Result<RouteLease, ErrorCode> {
        self.install_route_with_expiry(req, None, now)
    }

    /// Install a route after verifying both allocation endpoints belong to the expected peers.
    pub fn install_route_bound_with_expiry(
        &mut self,
        req: RouteInstall,
        expected_src_peer: PeerId,
        expected_dst_peer: PeerId,
        auth_expires_at: Option<Instant>,
        now: Instant,
    ) -> Result<RouteLease, ErrorCode> {
        let src_peer = self
            .allocations
            .get(&req.source_allocation)
            .map(|a| a.peer)
            .ok_or(ErrorCode::Unauthenticated)?;
        let dst_peer = self
            .allocations
            .get(&req.dest_allocation)
            .map(|a| a.peer)
            .ok_or(ErrorCode::Unauthenticated)?;
        if src_peer != expected_src_peer || dst_peer != expected_dst_peer {
            return Err(ErrorCode::Forbidden);
        }
        self.install_route_with_expiry(req, auth_expires_at, now)
    }

    /// Same as `install_route`, additionally capping the lease at `auth_expires_at`.
    pub fn install_route_with_expiry(
        &mut self,
        req: RouteInstall,
        auth_expires_at: Option<Instant>,
        now: Instant,
    ) -> Result<RouteLease, ErrorCode> {
        if req.source_allocation == req.dest_allocation
            || req.incoming_handle == req.outgoing_handle
            || req.incoming_key == req.outgoing_key
            || req.bytes_per_second.get() < MAX_FRAME as u32
        {
            return Err(ErrorCode::InvalidFrame);
        }
        let (source, src_exp) = self
            .allocations
            .get(&req.source_allocation)
            .map(|a| (a.verified_addr, a.expires_at))
            .ok_or(ErrorCode::Unauthenticated)?;
        let (destination, dst_exp) = self
            .allocations
            .get(&req.dest_allocation)
            .map(|a| (a.verified_addr, a.expires_at))
            .ok_or(ErrorCode::Unauthenticated)?;
        if now >= src_exp || now >= dst_exp || auth_expires_at.is_some_and(|lim| now >= lim) {
            return Err(ErrorCode::Expired);
        }
        if source == destination {
            return Err(ErrorCode::InvalidFrame);
        }
        if self.routes.len() >= self.config.max_routes {
            self.sweep_expired(now);
            if self.routes.len() >= self.config.max_routes {
                return Err(ErrorCode::Busy);
            }
        }
        if self.active_handles.contains(&req.incoming_handle)
            || self.active_handles.contains(&req.outgoing_handle)
        {
            return Err(ErrorCode::InvalidFrame);
        }

        let generation = self.alloc_generation()?;
        let base_exp = (now + ROUTE_TTL).min(src_exp).min(dst_exp);
        let expires_at = auth_expires_at.map_or(base_exp, |lim| base_exp.min(lim));
        self.active_handles.insert(req.incoming_handle);
        self.active_handles.insert(req.outgoing_handle);
        self.routes.insert(
            req.incoming_handle,
            DynamicRoute {
                source_allocation: req.source_allocation,
                dest_allocation: req.dest_allocation,
                source,
                destination,
                incoming_key: req.incoming_key,
                outgoing_key: req.outgoing_key,
                incoming: ReplayWindow::new(req.incoming_handle, req.incoming_key),
                outgoing_handle: req.outgoing_handle,
                outgoing: RelaySigner::new(req.outgoing_handle, req.outgoing_key),
                outgoing_counter: 0,
                budget: ByteBudget::new(req.bytes_per_second, now),
                expires_at,
                auth_expires_at,
                generation,
            },
        );
        Ok(RouteLease {
            incoming_handle: req.incoming_handle,
            source,
            destination,
            expires_at,
        })
    }

    /// Renew a route up to 60 s, bounded by both underlying allocation expiries.
    pub fn renew_route(
        &mut self,
        incoming_handle: u64,
        now: Instant,
    ) -> Result<Instant, ErrorCode> {
        self.renew_route_with_expiry(incoming_handle, None, now)
    }

    /// Renew a route preserving its replay window and outgoing counter, capped at auth expiry.
    pub fn renew_route_with_expiry(
        &mut self,
        incoming_handle: u64,
        auth_expires_at: Option<Instant>,
        now: Instant,
    ) -> Result<Instant, ErrorCode> {
        let (src_id, dst_id, old_auth) = {
            let route = self
                .routes
                .get(&incoming_handle)
                .ok_or(ErrorCode::NotFound)?;
            if now >= route.expires_at || route.outgoing_counter == u32::MAX {
                return Err(ErrorCode::Expired);
            }
            (
                route.source_allocation,
                route.dest_allocation,
                route.auth_expires_at,
            )
        };
        let effective_auth = auth_expires_at.or(old_auth);
        if effective_auth.is_some_and(|lim| now >= lim) {
            return Err(ErrorCode::Expired);
        }
        let src_exp = self
            .allocations
            .get(&src_id)
            .ok_or(ErrorCode::Expired)?
            .expires_at;
        let dst_exp = self
            .allocations
            .get(&dst_id)
            .ok_or(ErrorCode::Expired)?
            .expires_at;
        if now >= src_exp || now >= dst_exp {
            return Err(ErrorCode::Expired);
        }
        let base_exp = (now + ROUTE_TTL).min(src_exp).min(dst_exp);
        let new_expiry = effective_auth.map_or(base_exp, |lim| base_exp.min(lim));
        let route = self
            .routes
            .get_mut(&incoming_handle)
            .ok_or(ErrorCode::NotFound)?;
        route.auth_expires_at = effective_auth;
        route.expires_at = new_expiry;
        Ok(new_expiry)
    }

    /// Atomically replace a route with fresh handles, keys, replay window, and counter 0,
    /// retiring the old route immediately without reusing old key/counter state.
    pub fn rotate_route_keys(
        &mut self,
        req: RouteKeyRotation,
        auth_expires_at: Option<Instant>,
        now: Instant,
    ) -> Result<RouteLease, ErrorCode> {
        if req.new_incoming_handle == req.new_outgoing_handle
            || req.new_incoming_key == req.new_outgoing_key
            || self.active_handles.contains(&req.new_incoming_handle)
            || self.active_handles.contains(&req.new_outgoing_handle)
        {
            return Err(ErrorCode::InvalidFrame);
        }
        let (src_id, dst_id, source, destination, budget, old_auth, old_in_key, old_out_key) = {
            let old = self
                .routes
                .get(&req.old_incoming_handle)
                .ok_or(ErrorCode::NotFound)?;
            if now >= old.expires_at {
                return Err(ErrorCode::Expired);
            }
            (
                old.source_allocation,
                old.dest_allocation,
                old.source,
                old.destination,
                old.budget,
                old.auth_expires_at,
                old.incoming_key,
                old.outgoing_key,
            )
        };
        if req.new_incoming_key == old_in_key
            || req.new_incoming_key == old_out_key
            || req.new_outgoing_key == old_in_key
            || req.new_outgoing_key == old_out_key
        {
            return Err(ErrorCode::InvalidFrame);
        }
        let effective_auth = auth_expires_at.or(old_auth);
        let src_exp = self
            .allocations
            .get(&src_id)
            .ok_or(ErrorCode::Expired)?
            .expires_at;
        let dst_exp = self
            .allocations
            .get(&dst_id)
            .ok_or(ErrorCode::Expired)?
            .expires_at;
        if now >= src_exp || now >= dst_exp || effective_auth.is_some_and(|lim| now >= lim) {
            return Err(ErrorCode::Expired);
        }
        let generation = self.alloc_generation()?;
        let base_exp = (now + ROUTE_TTL).min(src_exp).min(dst_exp);
        let expires_at = effective_auth.map_or(base_exp, |lim| base_exp.min(lim));
        let old = self
            .routes
            .remove(&req.old_incoming_handle)
            .expect("old route verified above");
        self.active_handles.remove(&req.old_incoming_handle);
        self.active_handles.remove(&old.outgoing_handle);

        self.active_handles.insert(req.new_incoming_handle);
        self.active_handles.insert(req.new_outgoing_handle);
        self.routes.insert(
            req.new_incoming_handle,
            DynamicRoute {
                source_allocation: src_id,
                dest_allocation: dst_id,
                source,
                destination,
                incoming_key: req.new_incoming_key,
                outgoing_key: req.new_outgoing_key,
                incoming: ReplayWindow::new(req.new_incoming_handle, req.new_incoming_key),
                outgoing_handle: req.new_outgoing_handle,
                outgoing: RelaySigner::new(req.new_outgoing_handle, req.new_outgoing_key),
                outgoing_counter: 0,
                budget,
                expires_at,
                auth_expires_at: effective_auth,
                generation,
            },
        );
        Ok(RouteLease {
            incoming_handle: req.new_incoming_handle,
            source,
            destination,
            expires_at,
        })
    }

    /// Revoke an allocation only when `generation` matches so stale cleanup never deletes a newer mapping.
    pub fn revoke_allocation_generation(&mut self, allocation_id: u64, generation: u64) -> bool {
        if self
            .allocations
            .get(&allocation_id)
            .is_none_or(|a| a.generation != generation)
        {
            return false;
        }
        self.revoke_allocation(allocation_id)
    }

    /// Revoke a live allocation and immediately evict all dependent routes and handles.
    pub fn revoke_allocation(&mut self, allocation_id: u64) -> bool {
        let Some(removed) = self.allocations.remove(&allocation_id) else {
            return false;
        };
        let ip = removed.verified_addr.ip();
        if let Some(count) = self.allocations_by_ip.get_mut(&ip) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                self.allocations_by_ip.remove(&ip);
            }
        }
        let active_handles = &mut self.active_handles;
        self.routes.retain(|&in_handle, route| {
            let keep =
                route.source_allocation != allocation_id && route.dest_allocation != allocation_id;
            if !keep {
                active_handles.remove(&in_handle);
                active_handles.remove(&route.outgoing_handle);
            }
            keep
        });
        true
    }

    /// Revoke a route only when `generation` matches so stale cleanup never deletes a newer mapping.
    pub fn revoke_route_generation(&mut self, incoming_handle: u64, generation: u64) -> bool {
        if self
            .routes
            .get(&incoming_handle)
            .is_none_or(|r| r.generation != generation)
        {
            return false;
        }
        self.revoke_route(incoming_handle)
    }

    /// Revoke one live route immediately and release its inbound/outbound handles.
    pub fn revoke_route(&mut self, incoming_handle: u64) -> bool {
        let Some(route) = self.routes.remove(&incoming_handle) else {
            return false;
        };
        self.active_handles.remove(&incoming_handle);
        self.active_handles.remove(&route.outgoing_handle);
        true
    }

    /// Authenticate, replay-check, meter, and re-sign one 28 B relay datagram in place.
    pub fn forward(
        &mut self,
        from: SocketAddr,
        frame: &mut [u8],
        now: Instant,
    ) -> Result<SocketAddr, ErrorCode> {
        self.forward_with_meta(from, frame, now)
            .map(|(destination, _, _)| destination)
    }

    /// Same as `forward`, returning `(destination, incoming_handle, generation)` for egress re-validation.
    pub fn forward_with_meta(
        &mut self,
        from: SocketAddr,
        frame: &mut [u8],
        now: Instant,
    ) -> Result<(SocketAddr, u64, u64), ErrorCode> {
        if !(RelayHeader::LEN + 1..=MAX_FRAME).contains(&frame.len()) {
            self.stats.rejected_invalid_len += 1;
            return Err(ErrorCode::InvalidLength);
        }
        let len = frame.len() as u32;
        let (head, payload) = frame.split_at_mut(RelayHeader::LEN);
        let incoming = match RelayHeader::decode(head) {
            Ok(header) => header,
            Err(err) => {
                self.stats.rejected_invalid_len += 1;
                return Err(err);
            }
        };
        let Some(route) = self.routes.get_mut(&incoming.route_handle) else {
            self.stats.rejected_not_found += 1;
            return Err(ErrorCode::NotFound);
        };
        if from != route.source {
            self.stats.rejected_forbidden += 1;
            return Err(ErrorCode::Forbidden);
        }
        let src_live = self
            .allocations
            .get(&route.source_allocation)
            .is_some_and(|a| now < a.expires_at);
        let dst_live = self
            .allocations
            .get(&route.dest_allocation)
            .is_some_and(|a| now < a.expires_at);
        if !src_live || !dst_live || now >= route.expires_at || route.outgoing_counter == u32::MAX {
            self.stats.rejected_expired += 1;
            return Err(ErrorCode::Expired);
        }
        if let Err(err) = route.incoming.verify(&incoming, payload) {
            match err {
                ErrorCode::Replay => self.stats.rejected_replay += 1,
                _ => self.stats.rejected_unauthenticated += 1,
            }
            return Err(err);
        }
        if !ByteBudget::take_pair(&mut route.budget, &mut self.global_budget, len, now) {
            self.stats.rejected_busy += 1;
            return Err(ErrorCode::Busy);
        }
        let outgoing = route.outgoing.sign(route.outgoing_counter, payload);
        route.outgoing_counter += 1;
        head.copy_from_slice(&outgoing.encode());
        self.stats.forwarded += 1;
        Ok((route.destination, incoming.route_handle, route.generation))
    }

    /// Evict expired allocations and any expired or orphaned routes.
    pub fn sweep_expired(&mut self, now: Instant) -> SweepStats {
        let mut stats = SweepStats::default();
        let by_ip = &mut self.allocations_by_ip;
        self.allocations.retain(|_, alloc| {
            if now >= alloc.expires_at {
                stats.expired_allocations += 1;
                let ip = alloc.verified_addr.ip();
                if let Some(count) = by_ip.get_mut(&ip) {
                    *count = count.saturating_sub(1);
                    if *count == 0 {
                        by_ip.remove(&ip);
                    }
                }
                false
            } else {
                true
            }
        });
        self.used_challenges.retain(|_, &mut exp| now < exp);
        let allocations = &self.allocations;
        let active_handles = &mut self.active_handles;
        self.routes.retain(|&in_handle, route| {
            let live = now < route.expires_at
                && allocations.contains_key(&route.source_allocation)
                && allocations.contains_key(&route.dest_allocation);
            if !live {
                stats.expired_routes += 1;
                active_handles.remove(&in_handle);
                active_handles.remove(&route.outgoing_handle);
            }
            live
        });
        stats
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ara_identity::sign_relay;

    #[test]
    fn outgoing_counter_exhaustion_rejects_without_wraparound_or_renewal() {
        let t0 = Instant::now();
        let mut engine = RelayEngine::new([0x21; 32], RelayEngineConfig::default(), t0).unwrap();
        let peer_a = PeerId([1; 32]);
        let peer_b = PeerId([2; 32]);
        let addr_a = SocketAddr::from(([198, 51, 100, 1], 40001));
        let addr_b = SocketAddr::from(([198, 51, 100, 2], 40002));
        let ca = engine.issue_challenge(peer_a, addr_a, t0).unwrap();
        let aa = engine.confirm_allocation(peer_a, addr_a, &ca, t0).unwrap();
        let cb = engine.issue_challenge(peer_b, addr_b, t0).unwrap();
        let ab = engine.confirm_allocation(peer_b, addr_b, &cb, t0).unwrap();
        engine
            .install_route(
                RouteInstall {
                    source_allocation: aa.allocation_id,
                    dest_allocation: ab.allocation_id,
                    incoming_handle: 7,
                    incoming_key: [0x11; 32],
                    outgoing_handle: 8,
                    outgoing_key: [0x22; 32],
                    bytes_per_second: NonZeroU32::new(100_000).unwrap(),
                },
                t0,
            )
            .unwrap();
        engine.routes.get_mut(&7).unwrap().outgoing_counter = u32::MAX;
        assert_eq!(engine.renew_route(7, t0), Err(ErrorCode::Expired));
        let payload = b"exhaust";
        let mut frame = sign_relay(&[0x11; 32], 7, 0, payload).encode().to_vec();
        frame.extend_from_slice(payload);
        assert_eq!(
            engine.forward(addr_a, &mut frame, t0),
            Err(ErrorCode::Expired)
        );
        assert_eq!(engine.routes.get(&7).unwrap().outgoing_counter, u32::MAX);
        assert_eq!(engine.stats().rejected_expired, 1);
        assert_eq!(engine.stats().forwarded, 0);

        // Signing the last valid packet at u32::MAX - 1 advances counter to u32::MAX;
        // is_route_live must stay true so egress does NOT falsely drop that valid packet.
        let g = engine.route_generation(7).unwrap();
        engine.routes.get_mut(&7).unwrap().outgoing_counter = u32::MAX - 1;
        let mut last = sign_relay(&[0x11; 32], 7, 1, payload).encode().to_vec();
        last.extend_from_slice(payload);
        let (_, h, rg) = engine.forward_with_meta(addr_a, &mut last, t0).unwrap();
        assert_eq!((h, rg), (7, g));
        assert_eq!(engine.routes.get(&7).unwrap().outgoing_counter, u32::MAX);
        assert!(engine.is_route_live(7, g, t0));
        assert_eq!(engine.renew_route(7, t0), Err(ErrorCode::Expired));
    }
}

//! Lightweight relay allocations (120 s), stateless address verification,
//! bounded route leases (60 s), and per-IP governor control rate limiting.
use crate::{ByteBudget, MAX_FRAME};
use ara_identity::{RelaySigner, ReplayWindow};
use ara_proto::{ErrorCode, PeerId, RelayHeader};
use governor::{DefaultKeyedRateLimiter, Quota, RateLimiter};
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use std::{
    collections::{HashMap, HashSet},
    net::{IpAddr, SocketAddr},
    num::NonZeroU32,
    time::{Duration, Instant},
};

type HmacSha256 = Hmac<Sha256>;

pub const ALLOCATION_TTL: Duration = Duration::from_secs(120);
pub const ROUTE_TTL: Duration = Duration::from_secs(60);
pub const CHALLENGE_TTL: Duration = Duration::from_secs(15);
pub const DEFAULT_MAX_ALLOCATIONS: usize = 65_536;
pub const DEFAULT_MAX_ROUTES: usize = 131_072;

#[derive(Clone, Copy, Debug)]
pub struct RelayEngineConfig {
    pub max_allocations: usize,
    pub max_routes: usize,
    pub control_ops_per_sec: NonZeroU32,
    pub global_bytes_per_sec: NonZeroU32,
}

impl Default for RelayEngineConfig {
    fn default() -> Self {
        Self {
            max_allocations: DEFAULT_MAX_ALLOCATIONS,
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
pub struct SweepStats {
    pub expired_allocations: usize,
    pub expired_routes: usize,
}

struct Allocation {
    peer: PeerId,
    verified_addr: SocketAddr,
    expires_at: Instant,
}

struct DynamicRoute {
    source_allocation: u64,
    dest_allocation: u64,
    source: SocketAddr,
    destination: SocketAddr,
    incoming: ReplayWindow,
    outgoing_handle: u64,
    outgoing: RelaySigner,
    outgoing_counter: u32,
    budget: ByteBudget,
    expires_at: Instant,
}

/// Stateful relay engine enforcing address validation before any forwarding.
pub struct RelayEngine {
    challenge_secret: [u8; 32],
    epoch_origin: Instant,
    next_nonce: u64,
    next_allocation_id: u64,
    config: RelayEngineConfig,
    control_limiter: DefaultKeyedRateLimiter<IpAddr>,
    allocations: HashMap<u64, Allocation>,
    routes: HashMap<u64, DynamicRoute>,
    active_handles: HashSet<u64>,
    global_budget: ByteBudget,
}

impl RelayEngine {
    pub fn new(
        challenge_secret: [u8; 32],
        config: RelayEngineConfig,
        now: Instant,
    ) -> Result<Self, ErrorCode> {
        if config.max_allocations == 0
            || config.max_routes == 0
            || config.global_bytes_per_sec.get() < MAX_FRAME as u32
        {
            return Err(ErrorCode::InvalidFrame);
        }
        Ok(Self {
            challenge_secret,
            epoch_origin: now,
            next_nonce: 1,
            next_allocation_id: 1,
            control_limiter: RateLimiter::keyed(Quota::per_second(config.control_ops_per_sec)),
            allocations: HashMap::new(),
            routes: HashMap::new(),
            active_handles: HashSet::new(),
            global_budget: ByteBudget::new(config.global_bytes_per_sec, now),
            config,
        })
    }

    pub fn allocation_count(&self) -> usize {
        self.allocations.len()
    }

    pub fn route_count(&self) -> usize {
        self.routes.len()
    }

    /// Look up the verified socket address and expiry of a live or recorded allocation.
    pub fn allocation_info(&self, allocation_id: u64) -> Option<(SocketAddr, Instant)> {
        self.allocations
            .get(&allocation_id)
            .map(|a| (a.verified_addr, a.expires_at))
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
        if self.control_limiter.check_key(&observed_addr.ip()).is_err() {
            return Err(ErrorCode::Busy);
        }
        let nonce = self.next_nonce;
        self.next_nonce = self.next_nonce.wrapping_add(1).max(1);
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
        if observed_addr.port() == 0 {
            return Err(ErrorCode::InvalidFrame);
        }
        if self.control_limiter.check_key(&observed_addr.ip()).is_err() {
            return Err(ErrorCode::Busy);
        }
        if now >= challenge.expires_at {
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

        if self.allocations.len() >= self.config.max_allocations {
            self.sweep_expired(now);
            if self.allocations.len() >= self.config.max_allocations {
                return Err(ErrorCode::Busy);
            }
        }
        let allocation_id = self.next_allocation_id;
        self.next_allocation_id = self
            .next_allocation_id
            .checked_add(1)
            .ok_or(ErrorCode::Busy)?;
        let expires_at = now + ALLOCATION_TTL;
        self.allocations.insert(
            allocation_id,
            Allocation {
                peer,
                verified_addr: observed_addr,
                expires_at,
            },
        );
        Ok(AllocationLease {
            allocation_id,
            peer,
            verified_addr: observed_addr,
            expires_at,
        })
    }

    /// Renew an existing live allocation for another 120 s from its verified peer and address.
    pub fn renew_allocation(
        &mut self,
        allocation_id: u64,
        peer: PeerId,
        observed_addr: SocketAddr,
        now: Instant,
    ) -> Result<Instant, ErrorCode> {
        if self.control_limiter.check_key(&observed_addr.ip()).is_err() {
            return Err(ErrorCode::Busy);
        }
        let alloc = self
            .allocations
            .get_mut(&allocation_id)
            .ok_or(ErrorCode::NotFound)?;
        if now >= alloc.expires_at {
            return Err(ErrorCode::Expired);
        }
        if alloc.peer != peer || alloc.verified_addr != observed_addr {
            return Err(ErrorCode::Forbidden);
        }
        alloc.expires_at = now + ALLOCATION_TTL;
        Ok(alloc.expires_at)
    }

    /// Install a 60 s forwarding route strictly between two live, address-verified allocations.
    pub fn install_route(
        &mut self,
        req: RouteInstall,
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
        if now >= src_exp || now >= dst_exp {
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

        let expires_at = (now + ROUTE_TTL).min(src_exp).min(dst_exp);
        self.active_handles.insert(req.incoming_handle);
        self.active_handles.insert(req.outgoing_handle);
        self.routes.insert(
            req.incoming_handle,
            DynamicRoute {
                source_allocation: req.source_allocation,
                dest_allocation: req.dest_allocation,
                source,
                destination,
                incoming: ReplayWindow::new(req.incoming_handle, req.incoming_key),
                outgoing_handle: req.outgoing_handle,
                outgoing: RelaySigner::new(req.outgoing_handle, req.outgoing_key),
                outgoing_counter: 0,
                budget: ByteBudget::new(req.bytes_per_second, now),
                expires_at,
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
        let (src_id, dst_id, counter) = {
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
                route.outgoing_counter,
            )
        };
        if counter == u32::MAX {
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
        let new_expiry = (now + ROUTE_TTL).min(src_exp).min(dst_exp);
        let route = self
            .routes
            .get_mut(&incoming_handle)
            .ok_or(ErrorCode::NotFound)?;
        route.expires_at = new_expiry;
        Ok(new_expiry)
    }

    /// Authenticate, replay-check, meter, and re-sign one 28 B relay datagram in place.
    pub fn forward(
        &mut self,
        from: SocketAddr,
        frame: &mut [u8],
        now: Instant,
    ) -> Result<SocketAddr, ErrorCode> {
        if !(RelayHeader::LEN + 1..=MAX_FRAME).contains(&frame.len()) {
            return Err(ErrorCode::InvalidLength);
        }
        let len = frame.len() as u32;
        let (head, payload) = frame.split_at_mut(RelayHeader::LEN);
        let incoming = RelayHeader::decode(head)?;
        let route = self
            .routes
            .get_mut(&incoming.route_handle)
            .ok_or(ErrorCode::NotFound)?;
        if from != route.source {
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
            return Err(ErrorCode::Expired);
        }
        route.incoming.verify(&incoming, payload)?;
        if !route.budget.take(len, now) || !self.global_budget.take(len, now) {
            return Err(ErrorCode::Busy);
        }
        let outgoing = route.outgoing.sign(route.outgoing_counter, payload);
        route.outgoing_counter += 1;
        head.copy_from_slice(&outgoing.encode());
        Ok(route.destination)
    }

    /// Evict expired allocations and any expired or orphaned routes.
    pub fn sweep_expired(&mut self, now: Instant) -> SweepStats {
        let mut stats = SweepStats::default();
        self.allocations.retain(|_, alloc| {
            if now >= alloc.expires_at {
                stats.expired_allocations += 1;
                false
            } else {
                true
            }
        });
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

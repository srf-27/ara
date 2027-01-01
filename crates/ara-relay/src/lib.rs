//! Bounded single-hop forwarding of authenticated UDP datagrams.
pub mod allocation;
pub mod egress;
pub mod region_pair;
pub mod tcp_bridge;

use ara_identity::{RelaySigner, ReplayWindow};
use ara_proto::{ErrorCode, RelayHeader};
use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    num::NonZeroU32,
    time::{Duration, Instant},
};

/// 28 B `RelayHeader` + 1444 B QUIC datagram = 1472 B UDP payload (1500 B IPv4 MTU, zero fragmentation).
pub const MAX_FRAME: usize = RelayHeader::LEN + 1444;
pub const MAX_LIMITER_KEYS: usize = 65_536;

/// Memory-bounded per-IP token-bucket rate limiter with overflow fallback so spoofed-IP
/// floods cannot grow memory past `max_keys` or starve already-tracked peers.
pub struct BoundedIpLimiter {
    rate: NonZeroU32,
    max_keys: usize,
    buckets: HashMap<IpAddr, ByteBudget>,
    overflow: ByteBudget,
}

impl BoundedIpLimiter {
    pub fn new(rate: NonZeroU32, max_keys: usize, now: Instant) -> Self {
        let max_keys = max_keys.max(1);
        let overflow_rate = rate.saturating_mul(NonZeroU32::new(16).expect("non-zero"));
        Self {
            rate,
            max_keys,
            buckets: HashMap::new(),
            overflow: ByteBudget::new(overflow_rate, now),
        }
    }

    pub fn check_key(&mut self, ip: IpAddr, now: Instant) -> bool {
        if let Some(bucket) = self.buckets.get_mut(&ip) {
            return bucket.take(1, now);
        }
        if self.buckets.len() >= self.max_keys {
            self.buckets
                .retain(|_, b| now.saturating_duration_since(b.at) < Duration::from_secs(2));
            if self.buckets.len() > self.max_keys / 2 && self.buckets.capacity() > self.max_keys * 2
            {
                self.buckets.shrink_to_fit();
            }
            if self.buckets.len() >= self.max_keys {
                return self.overflow.take(1, now);
            }
        }
        let mut bucket = ByteBudget::new(self.rate, now);
        let ok = bucket.take(1, now);
        self.buckets.insert(ip, bucket);
        ok
    }

    pub fn tracked_keys(&self) -> usize {
        self.buckets.len()
    }
}

pub struct VerifiedRoute {
    pub source: SocketAddr,
    pub destination: SocketAddr,
    pub incoming_handle: u64,
    pub incoming_key: [u8; 32],
    pub outgoing_handle: u64,
    pub outgoing_key: [u8; 32],
}

struct Route {
    source: SocketAddr,
    destination: SocketAddr,
    incoming: ReplayWindow,
    outgoing: RelaySigner,
    outgoing_counter: u32,
    expires: Instant,
}

#[derive(Clone, Copy)]
pub(crate) struct ByteBudget {
    rate: u64,
    credit: u64,
    at: Instant,
}

impl ByteBudget {
    // A byte costs 1e9 units; every elapsed nanosecond adds rate units.
    // Rate fits u32 and refill is capped at one burst, so even two full bursts fit u64.
    const SCALE: u64 = 1_000_000_000;

    pub(crate) fn new(rate: NonZeroU32, at: Instant) -> Self {
        let rate = u64::from(rate.get());
        Self {
            rate,
            credit: rate * Self::SCALE,
            at,
        }
    }

    fn refill(&mut self, now: Instant) {
        let elapsed = now
            .saturating_duration_since(self.at)
            .min(Duration::from_secs(1));
        self.at = self.at.max(now);
        self.credit =
            (self.credit + self.rate * elapsed.as_nanos() as u64).min(self.rate * Self::SCALE);
    }

    pub(crate) fn take(&mut self, bytes: u32, now: Instant) -> bool {
        self.refill(now);
        if let Some(remaining) = self.credit.checked_sub(u64::from(bytes) * Self::SCALE) {
            self.credit = remaining;
            true
        } else {
            false
        }
    }

    pub(crate) fn take_pair(a: &mut Self, b: &mut Self, bytes: u32, now: Instant) -> bool {
        a.refill(now);
        b.refill(now);
        let cost = u64::from(bytes) * Self::SCALE;
        if let (Some(rem_a), Some(rem_b)) = (a.credit.checked_sub(cost), b.credit.checked_sub(cost))
        {
            a.credit = rem_a;
            b.credit = rem_b;
            true
        } else {
            false
        }
    }

    pub(crate) fn take_triple(
        a: &mut Self,
        b: &mut Self,
        c: &mut Self,
        bytes: u32,
        now: Instant,
    ) -> bool {
        a.refill(now);
        b.refill(now);
        c.refill(now);
        let cost = u64::from(bytes) * Self::SCALE;
        if let (Some(rem_a), Some(rem_b), Some(rem_c)) = (
            a.credit.checked_sub(cost),
            b.credit.checked_sub(cost),
            c.credit.checked_sub(cost),
        ) {
            a.credit = rem_a;
            b.credit = rem_b;
            c.credit = rem_c;
            true
        } else {
            false
        }
    }
}

pub struct Relay {
    routes: HashMap<u64, Route>,
    budget: ByteBudget,
}

impl Relay {
    /// Accepts a fixed set of already-verified address/key bindings for this session.
    pub fn new(
        bindings: Vec<VerifiedRoute>,
        bytes_per_second: NonZeroU32,
        now: Instant,
    ) -> Result<Self, ErrorCode> {
        if bindings.is_empty() || bindings.len() > 1024 || bytes_per_second.get() < MAX_FRAME as u32
        {
            return Err(ErrorCode::InvalidFrame);
        }
        let mut routes = HashMap::with_capacity(bindings.len());
        let mut handles = std::collections::HashSet::new();
        let mut keys = std::collections::HashSet::new();
        for binding in bindings {
            if binding.source == binding.destination
                || binding.source.port() == 0
                || binding.destination.port() == 0
                || !handles.insert(binding.incoming_handle)
                || !handles.insert(binding.outgoing_handle)
                || !keys.insert(binding.incoming_key)
                || !keys.insert(binding.outgoing_key)
            {
                return Err(ErrorCode::InvalidFrame);
            }
            routes.insert(
                binding.incoming_handle,
                Route {
                    source: binding.source,
                    destination: binding.destination,
                    incoming: ReplayWindow::new(binding.incoming_handle, binding.incoming_key),
                    outgoing: RelaySigner::new(binding.outgoing_handle, binding.outgoing_key),
                    outgoing_counter: 0,
                    expires: now + Duration::from_secs(60),
                },
            );
        }
        Ok(Self {
            routes,
            budget: ByteBudget::new(bytes_per_second, now),
        })
    }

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
        if now >= route.expires || route.outgoing_counter == u32::MAX {
            return Err(ErrorCode::Expired);
        }
        route.incoming.verify(&incoming, payload)?;
        if !self.budget.take(len, now) {
            return Err(ErrorCode::Busy);
        }
        let outgoing = route.outgoing.sign(route.outgoing_counter, payload);
        route.outgoing_counter += 1;
        head.copy_from_slice(&outgoing.encode());
        Ok(route.destination)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn byte_quota_is_exact_across_rounding_boundaries_and_full_u32_range() {
        let start = Instant::now();
        let half = start + Duration::from_millis(500);
        let whole = start + Duration::from_secs(1);
        let idle = start + Duration::from_secs(86_400);
        for rate in [
            MAX_FRAME as u32,
            750_000_000,
            1_000_000_000,
            1_250_000_000,
            u32::MAX,
        ] {
            let mut budget = ByteBudget::new(NonZeroU32::new(rate).unwrap(), start);
            assert!(budget.take(rate, start));
            assert!(!budget.take(rate / 2 + 1, half));
            assert!(budget.take(rate / 2, half));
            assert!(!budget.take(1, start));
            assert!(!budget.take(1, half));
            assert!(budget.take(rate - rate / 2, whole));
            assert!(!budget.take(1, whole));
            assert!(budget.take(rate, idle));
            assert!(!budget.take(1, idle));
        }
    }

    #[test]
    fn byte_quota_pair_is_atomic() {
        let start = Instant::now();
        let mut route = ByteBudget::new(NonZeroU32::new(2_000).unwrap(), start);
        let mut global = ByteBudget::new(NonZeroU32::new(1_500).unwrap(), start);
        // Global insufficient: route budget must remain untouched.
        assert!(!ByteBudget::take_pair(
            &mut route,
            &mut global,
            1_600,
            start
        ));
        assert!(route.take(2_000, start));
        assert!(global.take(1_500, start));

        let mut route2 = ByteBudget::new(NonZeroU32::new(1_500).unwrap(), start);
        let mut global2 = ByteBudget::new(NonZeroU32::new(2_000).unwrap(), start);
        // Route insufficient: global budget must remain untouched.
        assert!(!ByteBudget::take_pair(
            &mut route2,
            &mut global2,
            1_600,
            start
        ));
        assert!(global2.take(2_000, start));
        assert!(route2.take(1_500, start));

        let mut route3 = ByteBudget::new(NonZeroU32::new(2_000).unwrap(), start);
        let mut global3 = ByteBudget::new(NonZeroU32::new(2_000).unwrap(), start);
        assert!(ByteBudget::take_pair(
            &mut route3,
            &mut global3,
            1_200,
            start
        ));
        assert!(route3.take(800, start));
        assert!(!route3.take(1, start));
        assert!(global3.take(800, start));
        assert!(!global3.take(1, start));
    }
}

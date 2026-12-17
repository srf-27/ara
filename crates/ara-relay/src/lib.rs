//! Bounded single-hop forwarding of authenticated UDP datagrams.
use ara_identity::{ReplayWindow, sign_relay};
use ara_proto::{ErrorCode, RelayHeader};
use governor::{DefaultDirectRateLimiter, Quota, RateLimiter};
use std::{
    collections::HashMap,
    net::SocketAddr,
    num::NonZeroU32,
    time::{Duration, Instant},
};

pub const MAX_FRAME: usize = RelayHeader::LEN + 1400;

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
    outgoing_handle: u64,
    outgoing_key: [u8; 32],
    outgoing_counter: u32,
    expires: Instant,
}

pub struct Relay {
    routes: HashMap<u64, Route>,
    budget: DefaultDirectRateLimiter,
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
                    outgoing_handle: binding.outgoing_handle,
                    outgoing_key: binding.outgoing_key,
                    outgoing_counter: 0,
                    expires: now + Duration::from_secs(60),
                },
            );
        }
        Ok(Self {
            routes,
            budget: RateLimiter::direct(Quota::per_second(bytes_per_second)),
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
        let len = NonZeroU32::new(frame.len() as u32).expect("validated bounded length");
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
        if !matches!(self.budget.check_n(len), Ok(Ok(()))) {
            return Err(ErrorCode::Busy);
        }
        let outgoing = sign_relay(
            &route.outgoing_key,
            route.outgoing_handle,
            route.outgoing_counter,
            payload,
        );
        route.outgoing_counter += 1;
        head.copy_from_slice(&outgoing.encode());
        Ok(route.destination)
    }
}

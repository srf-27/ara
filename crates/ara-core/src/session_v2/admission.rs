use std::{
    collections::HashMap,
    sync::atomic::{AtomicU64, Ordering},
};

use ara_proto::{ErrorCode, PeerId};

static NEXT_POOL_ID: AtomicU64 = AtomicU64::new(1);

pub const MAX_ACTIVE_PEERS: usize = 256;
pub const PER_PEER_STEADY_CONNS: usize = 3;
pub const PER_PEER_SWITCH_CONNS: usize = 4;
pub const GLOBAL_STEADY_CONNS: usize = 480;
pub const GLOBAL_RESERVED_SWITCH_CONNS: usize = 32;
pub const GLOBAL_CONNS: usize = GLOBAL_STEADY_CONNS + GLOBAL_RESERVED_SWITCH_CONNS;
pub const GLOBAL_HANDSHAKES: usize = 32;

/// Bounded device-level connection and handshake admission table matching design.md:83.
#[derive(Debug)]
pub struct PeerPoolAdmission {
    pool_id: u64,
    per_peer: HashMap<PeerId, (usize, usize)>, // (steady, switch)
    steady_total: usize,
    switch_total: usize,
    handshakes: usize,
}

impl Default for PeerPoolAdmission {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SlotKind {
    Steady,
    Switch,
}

#[derive(Debug, PartialEq, Eq)]
pub struct PoolPermit {
    pool_id: u64,
    pub(super) peer_id: PeerId,
    kind: SlotKind,
}

#[derive(Debug, PartialEq, Eq)]
pub struct HandshakePermit {
    pool_id: u64,
    peer_id: PeerId,
}

impl PeerPoolAdmission {
    pub fn new() -> Self {
        Self {
            pool_id: NEXT_POOL_ID.fetch_add(1, Ordering::Relaxed),
            per_peer: HashMap::new(),
            steady_total: 0,
            switch_total: 0,
            handshakes: 0,
        }
    }

    pub fn active_peers(&self) -> usize {
        self.per_peer.len()
    }

    pub fn steady_total(&self) -> usize {
        self.steady_total
    }

    pub fn switch_total(&self) -> usize {
        self.switch_total
    }

    pub fn handshakes(&self) -> usize {
        self.handshakes
    }

    pub fn acquire_slot(
        &mut self,
        peer_id: PeerId,
        kind: SlotKind,
    ) -> Result<PoolPermit, ErrorCode> {
        let existing = self.per_peer.get(&peer_id).copied().unwrap_or((0, 0));
        if existing == (0, 0) && self.per_peer.len() >= MAX_ACTIVE_PEERS {
            return Err(ErrorCode::Busy);
        }
        let peer_total = existing.0 + existing.1;
        match kind {
            SlotKind::Steady => {
                if existing.0 >= PER_PEER_STEADY_CONNS
                    || peer_total >= PER_PEER_SWITCH_CONNS
                    || self.steady_total >= GLOBAL_STEADY_CONNS
                {
                    return Err(ErrorCode::Busy);
                }
                self.steady_total += 1;
                self.per_peer.insert(peer_id, (existing.0 + 1, existing.1));
            }
            SlotKind::Switch => {
                if peer_total >= PER_PEER_SWITCH_CONNS
                    || self.switch_total >= GLOBAL_RESERVED_SWITCH_CONNS
                {
                    return Err(ErrorCode::Busy);
                }
                self.switch_total += 1;
                self.per_peer.insert(peer_id, (existing.0, existing.1 + 1));
            }
        }
        Ok(PoolPermit {
            pool_id: self.pool_id,
            peer_id,
            kind,
        })
    }

    /// Return a reserved switch slot to the steady pool once the replaced path finishes draining.
    pub fn promote_switch_to_steady(
        &mut self,
        permit: PoolPermit,
    ) -> Result<PoolPermit, (PoolPermit, ErrorCode)> {
        if permit.pool_id != self.pool_id {
            return Err((permit, ErrorCode::Forbidden));
        }
        if permit.kind != SlotKind::Switch {
            return Err((permit, ErrorCode::InvalidFrame));
        }
        let Some(counts) = self.per_peer.get_mut(&permit.peer_id) else {
            return Err((permit, ErrorCode::NotFound));
        };
        if counts.1 == 0 {
            return Err((permit, ErrorCode::NotFound));
        }
        if counts.0 >= PER_PEER_STEADY_CONNS || self.steady_total >= GLOBAL_STEADY_CONNS {
            return Err((permit, ErrorCode::Busy));
        }
        counts.1 -= 1;
        counts.0 += 1;
        self.switch_total -= 1;
        self.steady_total += 1;
        Ok(PoolPermit {
            pool_id: self.pool_id,
            peer_id: permit.peer_id,
            kind: SlotKind::Steady,
        })
    }

    pub fn release_slot(&mut self, permit: PoolPermit) -> bool {
        if permit.pool_id != self.pool_id {
            return false;
        }
        let Some(counts) = self.per_peer.get_mut(&permit.peer_id) else {
            return false;
        };
        match permit.kind {
            SlotKind::Steady => {
                if counts.0 == 0 {
                    return false;
                }
                counts.0 -= 1;
                self.steady_total -= 1;
            }
            SlotKind::Switch => {
                if counts.1 == 0 {
                    return false;
                }
                counts.1 -= 1;
                self.switch_total -= 1;
            }
        }
        if *counts == (0, 0) {
            self.per_peer.remove(&permit.peer_id);
        }
        true
    }

    pub fn acquire_handshake(&mut self, peer_id: PeerId) -> Result<HandshakePermit, ErrorCode> {
        if self.handshakes >= GLOBAL_HANDSHAKES {
            return Err(ErrorCode::Busy);
        }
        self.handshakes += 1;
        Ok(HandshakePermit {
            pool_id: self.pool_id,
            peer_id,
        })
    }

    pub fn release_handshake(&mut self, permit: HandshakePermit) -> bool {
        if permit.pool_id != self.pool_id || self.handshakes == 0 {
            return false;
        }
        self.handshakes -= 1;
        true
    }
}

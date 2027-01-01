//! Control-plane broker for `ara-relayd --dynamic`.
//! Tracks per-room UDP allocations and installs bound symmetric routes via `CMD_INSTALL_ROUTE_BOUND`.

use std::{
    collections::{HashMap, VecDeque},
    fmt,
    net::{IpAddr, Ipv6Addr, SocketAddr},
    sync::{
        Arc, Mutex, Weak,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use ara_identity::{hmac_sha256_128, verify_hmac_sha256_128};
use ara_proto::{ErrorCode, PeerId};
use axum::http::StatusCode;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    time::timeout,
};
use zeroize::Zeroize;

use crate::model::{ControlError, RelayRouteLeaseDto, TcpBridgeTicketDto, random_bytes};
use ara_relay::tcp_bridge::{BridgeTicket, PairRole, TicketKind};

const CMD_RENEW_ROUTE: u8 = 0x03;
const CMD_REVOKE_ROUTE: u8 = 0x06;
const CMD_INSTALL_OUTBOUND_REGION: u8 = 0x07;
const CMD_INSTALL_INBOUND_REGION: u8 = 0x08;
const CMD_REVOKE_BRIDGE_ROUTE: u8 = 0x0a;
const CMD_INSTALL_ROUTE_BOUND: u8 = 0x0d;
const CMD_REFRESH_VERIFIED_ALLOCATION: u8 = 0x0e;
const TCP_BRIDGE_TICKET_TTL_SECS: u64 = 30;
const UDP_ALLOC_PROOF_DOMAIN: &[u8] = b"Ara-Relay-Alloc-Proof-v1\0";
const CTRL_REQ_DOMAIN: &[u8] = b"Ara-Relay-Ctrl-Req-v1\0";
const CTRL_RESP_DOMAIN: &[u8] = b"Ara-Relay-Ctrl-Resp-v1\0";
const CTRL_BOOT_ID_LEN: usize = 16;
const CTRL_NONCE_LEN: usize = 8;
const CTRL_MAC_LEN: usize = 16;
const UDP_CTRL_MAGIC_HANDLE: u64 = u64::from_be_bytes(*b"ARACTRL1");
const IO_TIMEOUT: Duration = Duration::from_secs(5);
const ALLOC_LEASE_SECS: u64 = 120;
const ROUTE_LEASE_SECS: u64 = 55;
// Renew in place during the entire second half of the 55s route lease so client
// renewals (triggered at <=22s remaining) never miss the broker window.
const ROUTE_REFRESH_MARGIN_SECS: u64 = ROUTE_LEASE_SECS / 2;
const ROUTE_BYTES_PER_SEC: u32 = 500_000_000;
const MAX_BROKER_ALLOCATIONS: usize = 1_024;
const MAX_ALLOCATIONS_PER_NETWORK: usize = 256;
const MAX_BROKER_ROUTES: usize = 8_192;
const MAX_ROUTES_PER_NETWORK: usize = 2_048;

#[derive(Clone, Copy)]
pub struct AllocationProof {
    pub boot_id: [u8; CTRL_BOOT_ID_LEN],
    pub ttl_ms: u64,
    pub mac: [u8; CTRL_MAC_LEN],
}

#[derive(Clone)]
pub struct RelayControlConfig {
    pub relay_id: String,
    pub relay_udp_endpoint: SocketAddr,
    pub control_addr: SocketAddr,
    pub admin_key: [u8; 32],
}

impl fmt::Debug for RelayControlConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RelayControlConfig")
            .field("relay_id", &self.relay_id)
            .field("relay_udp_endpoint", &self.relay_udp_endpoint)
            .field("control_addr", &self.control_addr)
            .field("admin_key", &"[REDACTED]")
            .finish()
    }
}

#[derive(Clone)]
pub struct RelayNodeConfig {
    pub relay_id: String,
    pub region: String,
    pub relay_udp_endpoint: SocketAddr,
    pub control_addr: SocketAddr,
    pub admin_key: [u8; 32],
}

impl Drop for RelayNodeConfig {
    fn drop(&mut self) {
        self.admin_key.zeroize();
    }
}

#[derive(Clone, Copy)]
struct AllocEntry {
    allocation_id: u64,
    relay_idx: usize,
    alloc_gen: u64,
    expires_at_unix_secs: u64,
}

#[derive(Clone)]
struct HalfRoute {
    tx_handle: u64,
    tx_key: [u8; 32],
    rx_handle: u64,
    rx_key: [u8; 32],
}

impl Drop for HalfRoute {
    fn drop(&mut self) {
        self.tx_key.zeroize();
        self.rx_key.zeroize();
    }
}

#[derive(Clone)]
struct RouteEntry {
    route_id: String,
    low_peer: PeerId,
    high_peer: PeerId,
    low_alloc_id: u64,
    high_alloc_id: u64,
    low_node: usize,
    high_node: usize,
    relay_hops: u8,
    fwd_bridge_handle: Option<u64>,
    rev_bridge_handle: Option<u64>,
    low_half: HalfRoute,
    high_half: HalfRoute,
    expires_at_unix_secs: u64,
}

type RouteKey = ([u8; 16], PeerId, PeerId);

struct BrokerInner {
    allocations: HashMap<([u8; 16], PeerId), AllocEntry>,
    routes: HashMap<RouteKey, RouteEntry>,
    next_alloc_gen: u64,
    last_node_nonces: [u64; 2],
    relay_boot_ids: [Option<[u8; CTRL_BOOT_ID_LEN]>; 2],
}

pub struct RelayBroker {
    nodes: Vec<RelayNodeConfig>,
    inner: Mutex<BrokerInner>,
    pair_locks: Mutex<HashMap<RouteKey, Weak<tokio::sync::Mutex<()>>>>,
}

impl RelayBroker {
    pub fn new(cfg: RelayControlConfig) -> Result<Self, ControlError> {
        let primary = RelayNodeConfig {
            relay_id: cfg.relay_id,
            region: "region-a".to_owned(),
            relay_udp_endpoint: cfg.relay_udp_endpoint,
            control_addr: cfg.control_addr,
            admin_key: cfg.admin_key,
        };
        Self::new_with_peer(primary, None)
    }

    pub fn new_with_peer(
        primary: RelayNodeConfig,
        peer: Option<RelayNodeConfig>,
    ) -> Result<Self, ControlError> {
        let mut nodes = vec![primary];
        if let Some(p) = peer {
            if p.relay_id == nodes[0].relay_id || p.region == nodes[0].region {
                return Err(ControlError::bad_request(
                    ErrorCode::InvalidFrame,
                    "peer relay must have distinct relay_id and region",
                ));
            }
            nodes.push(p);
        }
        for n in &nodes {
            if n.relay_udp_endpoint.port() == 0 {
                return Err(ControlError::bad_request(
                    ErrorCode::InvalidFrame,
                    "relay udp endpoint port must be non-zero",
                ));
            }
            if !n.control_addr.ip().is_loopback() {
                return Err(ControlError::bad_request(
                    ErrorCode::Forbidden,
                    "relay control address must be loopback",
                ));
            }
        }
        let init_nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_micros()
            .max(1) as u64;
        Ok(Self {
            nodes,
            inner: Mutex::new(BrokerInner {
                allocations: HashMap::new(),
                routes: HashMap::new(),
                next_alloc_gen: 1,
                last_node_nonces: [init_nonce, init_nonce],
                relay_boot_ids: [None, None],
            }),
            pair_locks: Mutex::new(HashMap::new()),
        })
    }

    pub fn relay_udp_endpoint(&self) -> SocketAddr {
        self.nodes[0].relay_udp_endpoint
    }

    pub fn peer_relay_udp_endpoint(&self) -> Option<SocketAddr> {
        self.nodes.get(1).map(|n| n.relay_udp_endpoint)
    }

    pub fn relay_id(&self) -> &str {
        &self.nodes[0].relay_id
    }

    pub fn resolve_node(
        &self,
        relay_id: Option<&str>,
        relay_udp_endpoint: Option<SocketAddr>,
    ) -> Result<(usize, &str, SocketAddr), ControlError> {
        if let Some(id) = relay_id.map(str::trim).filter(|s| !s.is_empty()) {
            return self
                .nodes
                .iter()
                .enumerate()
                .find(|(_, n)| n.relay_id == id)
                .map(|(i, n)| (i, n.relay_id.as_str(), n.relay_udp_endpoint))
                .ok_or_else(|| ControlError::not_found("unknown relay_id"));
        }
        if let Some(ep) = relay_udp_endpoint {
            return self
                .nodes
                .iter()
                .enumerate()
                .find(|(_, n)| n.relay_udp_endpoint == ep)
                .map(|(i, n)| (i, n.relay_id.as_str(), n.relay_udp_endpoint))
                .ok_or_else(|| ControlError::not_found("unknown relay_udp_endpoint"));
        }
        Ok((0, &self.nodes[0].relay_id, self.nodes[0].relay_udp_endpoint))
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, BrokerInner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn pair_lock(&self, key: RouteKey) -> Arc<tokio::sync::Mutex<()>> {
        let mut guard = self.pair_locks.lock().unwrap_or_else(|e| e.into_inner());
        if guard.len() > 256 {
            guard.retain(|_, w| w.strong_count() > 0);
        }
        if let Some(existing) = guard.get(&key).and_then(Weak::upgrade) {
            return existing;
        }
        let mutex = Arc::new(tokio::sync::Mutex::new(()));
        guard.insert(key, Arc::downgrade(&mutex));
        mutex
    }

    fn next_nonce(&self, node_idx: usize) -> u64 {
        let mut guard = self.lock();
        let slot = &mut guard.last_node_nonces[node_idx];
        let next = slot.saturating_add(1).max(1);
        *slot = next;
        next
    }

    pub async fn sync_boot_id_if_needed(
        &self,
        presented: &[u8; CTRL_BOOT_ID_LEN],
    ) -> Result<(), ControlError> {
        self.sync_boot_id_if_needed_on(0, presented).await
    }

    pub async fn sync_boot_id_if_needed_on(
        &self,
        node_idx: usize,
        presented: &[u8; CTRL_BOOT_ID_LEN],
    ) -> Result<(), ControlError> {
        if self.lock().relay_boot_ids[node_idx] == Some(*presented) {
            return Ok(());
        }
        let mut stream = timeout(
            IO_TIMEOUT,
            TcpStream::connect(self.nodes[node_idx].control_addr),
        )
        .await
        .map_err(|_| ControlError::busy(StatusCode::BAD_GATEWAY, "relay control timeout"))?
        .map_err(|_| ControlError::busy(StatusCode::BAD_GATEWAY, "relay control unreachable"))?;
        let mut live_boot_id = [0u8; CTRL_BOOT_ID_LEN];
        timeout(IO_TIMEOUT, stream.read_exact(&mut live_boot_id))
            .await
            .map_err(|_| ControlError::busy(StatusCode::BAD_GATEWAY, "relay boot_id timeout"))?
            .map_err(|_| ControlError::busy(StatusCode::BAD_GATEWAY, "relay boot_id failed"))?;
        self.lock().relay_boot_ids[node_idx] = Some(live_boot_id);
        Ok(())
    }

    pub fn verify_allocation_proof_mac(
        &self,
        peer_id: PeerId,
        allocation_id: u64,
        proof: &AllocationProof,
    ) -> Result<(), ControlError> {
        self.verify_allocation_proof_mac_on(0, peer_id, allocation_id, proof)
    }

    pub fn verify_allocation_proof_mac_on(
        &self,
        node_idx: usize,
        peer_id: PeerId,
        allocation_id: u64,
        proof: &AllocationProof,
    ) -> Result<(), ControlError> {
        let alloc_id_be = allocation_id.to_be_bytes();
        let ttl_ms_be = proof.ttl_ms.to_be_bytes();
        verify_hmac_sha256_128(
            &self.nodes[node_idx].admin_key,
            &[
                UDP_ALLOC_PROOF_DOMAIN,
                &proof.boot_id,
                &peer_id.0,
                &alloc_id_be,
                &ttl_ms_be,
            ],
            &proof.mac,
        )
        .map_err(|_| ControlError::unauthenticated("invalid relay allocation proof"))
    }

    pub fn verify_allocation_proof(
        &self,
        peer_id: PeerId,
        allocation_id: u64,
        proof: &AllocationProof,
    ) -> Result<(), ControlError> {
        self.verify_allocation_proof_on(0, peer_id, allocation_id, proof)
    }

    pub fn verify_allocation_proof_on(
        &self,
        node_idx: usize,
        peer_id: PeerId,
        allocation_id: u64,
        proof: &AllocationProof,
    ) -> Result<(), ControlError> {
        if let Some(expected) = self.lock().relay_boot_ids[node_idx]
            && proof.boot_id != expected
        {
            return Err(ControlError::unauthenticated(
                "stale or mismatched relay boot_id",
            ));
        }
        self.verify_allocation_proof_mac_on(node_idx, peer_id, allocation_id, proof)
    }

    #[expect(clippy::too_many_arguments)]
    pub fn upsert_allocation(
        &self,
        network_id: [u8; 16],
        peer_id: PeerId,
        allocation_id: u64,
        ttl_secs: u64,
        proof: Option<AllocationProof>,
        require_proof: bool,
        now: u64,
    ) -> Result<u64, ControlError> {
        self.upsert_allocation_on(
            0,
            network_id,
            peer_id,
            allocation_id,
            ttl_secs,
            proof,
            require_proof,
            now,
        )
    }

    #[expect(clippy::too_many_arguments)]
    pub fn upsert_allocation_on(
        &self,
        node_idx: usize,
        network_id: [u8; 16],
        peer_id: PeerId,
        allocation_id: u64,
        ttl_secs: u64,
        proof: Option<AllocationProof>,
        require_proof: bool,
        now: u64,
    ) -> Result<u64, ControlError> {
        self.upsert_allocation_on_inner(
            node_idx,
            network_id,
            peer_id,
            allocation_id,
            ttl_secs,
            proof,
            require_proof,
            now,
        )
        .map(|(exp, _)| exp)
    }

    #[expect(clippy::too_many_arguments)]
    pub async fn upsert_allocation_on_synced(
        &self,
        node_idx: usize,
        network_id: [u8; 16],
        peer_id: PeerId,
        allocation_id: u64,
        ttl_secs: u64,
        proof: Option<AllocationProof>,
        require_proof: bool,
        now: u64,
    ) -> Result<u64, ControlError> {
        let (exp, displaced) = self.upsert_allocation_on_inner(
            node_idx,
            network_id,
            peer_id,
            allocation_id,
            ttl_secs,
            proof,
            require_proof,
            now,
        )?;
        for entry in displaced {
            self.revoke_route_handles(&entry).await;
        }
        Ok(exp)
    }

    #[expect(clippy::too_many_arguments)]
    fn upsert_allocation_on_inner(
        &self,
        node_idx: usize,
        network_id: [u8; 16],
        peer_id: PeerId,
        allocation_id: u64,
        ttl_secs: u64,
        proof: Option<AllocationProof>,
        require_proof: bool,
        now: u64,
    ) -> Result<(u64, Vec<RouteEntry>), ControlError> {
        if allocation_id == 0 {
            return Err(ControlError::bad_request(
                ErrorCode::InvalidFrame,
                "allocation_id must be non-zero",
            ));
        }
        let max_ttl = match (&proof, require_proof) {
            (Some(p), _) => {
                self.verify_allocation_proof_on(node_idx, peer_id, allocation_id, p)?;
                (p.ttl_ms / 1_000).clamp(1, ALLOC_LEASE_SECS)
            }
            (None, true) => {
                return Err(ControlError::unauthenticated(
                    "relay allocation proof required",
                ));
            }
            (None, false) => ALLOC_LEASE_SECS,
        };
        let ttl = ttl_secs.clamp(10, ALLOC_LEASE_SECS).min(max_ttl);
        let expires_at = now.saturating_add(ttl);
        let mut guard = self.lock();
        guard
            .allocations
            .retain(|_, v| v.expires_at_unix_secs > now);
        // Prevent any peer from claiming an allocation_id already registered to another peer or room on the same node.
        if guard.allocations.iter().any(|((nid, pid), entry)| {
            entry.relay_idx == node_idx
                && entry.allocation_id == allocation_id
                && (*nid != network_id || *pid != peer_id)
        }) {
            return Err(ControlError::forbidden(
                "allocation_id already bound to another peer",
            ));
        }
        let is_new = !guard.allocations.contains_key(&(network_id, peer_id));
        if is_new {
            if guard.allocations.len() >= MAX_BROKER_ALLOCATIONS {
                return Err(ControlError::busy(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "relay allocation table full",
                ));
            }
            let room_count = guard
                .allocations
                .keys()
                .filter(|(nid, _)| *nid == network_id)
                .count();
            if room_count >= MAX_ALLOCATIONS_PER_NETWORK {
                return Err(ControlError::busy(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "room relay allocation quota exceeded",
                ));
            }
        }
        let (effective_expires_at, alloc_gen) = match guard.allocations.get(&(network_id, peer_id)) {
            Some(existing)
                if existing.allocation_id == allocation_id && existing.relay_idx == node_idx =>
            {
                // Re-upserting the same UDP-confirmed allocation_id with a cached proof does not
                // extend its real expiry on `ara-relayd`, so never hallucinate a longer lease.
                let exp = if proof.is_some() {
                    expires_at.min(existing.expires_at_unix_secs)
                } else {
                    expires_at
                };
                (exp, existing.alloc_gen)
            }
            _ => {
                let g = guard.next_alloc_gen.max(1);
                guard.next_alloc_gen = g.saturating_add(1).max(1);
                (expires_at, g)
            }
        };
        let prev = guard.allocations.insert(
            (network_id, peer_id),
            AllocEntry {
                allocation_id,
                relay_idx: node_idx,
                alloc_gen,
                expires_at_unix_secs: effective_expires_at,
            },
        );
        let displaced = if prev.is_some_and(|p| p.allocation_id != allocation_id || p.relay_idx != node_idx) {
            let keys: Vec<RouteKey> = guard
                .routes
                .keys()
                .copied()
                .filter(|(nid, a, b)| *nid == network_id && (*a == peer_id || *b == peer_id))
                .collect();
            keys.into_iter()
                .filter_map(|k| guard.routes.remove(&k))
                .collect()
        } else {
            Vec::new()
        };
        Ok((effective_expires_at, displaced))
    }

    pub async fn revoke_peer_routes(&self, network_id: [u8; 16], peer_id: PeerId) {
        let removed: Vec<RouteEntry> = {
            let mut guard = self.lock();
            guard.allocations.remove(&(network_id, peer_id));
            let keys: Vec<_> = guard
                .routes
                .keys()
                .copied()
                .filter(|(nid, a, b)| *nid == network_id && (*a == peer_id || *b == peer_id))
                .collect();
            keys.into_iter()
                .filter_map(|k| guard.routes.remove(&k))
                .collect()
        };
        for entry in removed {
            self.revoke_route_handles(&entry).await;
        }
    }

    pub async fn revoke_device_routes(&self, peer_id: PeerId) {
        let removed: Vec<RouteEntry> = {
            let mut guard = self.lock();
            guard.allocations.retain(|(_, pid), _| *pid != peer_id);
            let keys: Vec<_> = guard
                .routes
                .keys()
                .copied()
                .filter(|(_, a, b)| *a == peer_id || *b == peer_id)
                .collect();
            keys.into_iter()
                .filter_map(|k| guard.routes.remove(&k))
                .collect()
        };
        for entry in removed {
            self.revoke_route_handles(&entry).await;
        }
    }

    pub async fn revoke_room_routes(&self, network_id: [u8; 16]) {
        let removed: Vec<RouteEntry> = {
            let mut guard = self.lock();
            guard.allocations.retain(|(nid, _), _| *nid != network_id);
            let keys: Vec<_> = guard
                .routes
                .keys()
                .copied()
                .filter(|(nid, _, _)| *nid == network_id)
                .collect();
            keys.into_iter()
                .filter_map(|k| guard.routes.remove(&k))
                .collect()
        };
        for entry in removed {
            self.revoke_route_handles(&entry).await;
        }
    }

    pub async fn revoke_pair_route(&self, network_id: [u8; 16], a: PeerId, b: PeerId) {
        let (low, high) = if a.0 <= b.0 { (a, b) } else { (b, a) };
        let key = (network_id, low, high);
        let pair_mutex = self.pair_lock(key);
        let _pair_guard = pair_mutex.lock().await;
        let entry = self.lock().routes.remove(&key);
        if let Some(entry) = entry {
            self.revoke_route_handles(&entry).await;
        }
    }

    async fn revoke_route_handles(&self, entry: &RouteEntry) {
        if entry.relay_hops == 2 {
            let _ = self
                .revoke_bridge_one_way(entry.low_node, entry.low_half.tx_handle)
                .await;
            if let Some(h) = entry.fwd_bridge_handle {
                let _ = self.revoke_bridge_one_way(entry.high_node, h).await;
            }
            let _ = self
                .revoke_bridge_one_way(entry.high_node, entry.high_half.tx_handle)
                .await;
            if let Some(h) = entry.rev_bridge_handle {
                let _ = self.revoke_bridge_one_way(entry.low_node, h).await;
            }
        } else {
            let _ = self
                .revoke_one_way(entry.low_node, entry.low_half.tx_handle)
                .await;
            let _ = self
                .revoke_one_way(entry.high_node, entry.high_half.tx_handle)
                .await;
        }
    }

    pub fn list_routes_for_peer(
        &self,
        network_id: [u8; 16],
        peer_id: PeerId,
        now: u64,
    ) -> Vec<RelayRouteLeaseDto> {
        let mut guard = self.lock();
        guard.routes.retain(|_, v| v.expires_at_unix_secs > now);
        guard
            .routes
            .iter()
            .filter(|((nid, a, b), _)| *nid == network_id && (*a == peer_id || *b == peer_id))
            .map(|(_, entry)| self.dto_for(entry, peer_id))
            .collect()
    }

    pub async fn ensure_route(
        &self,
        network_id: [u8; 16],
        caller: PeerId,
        target: PeerId,
        now: u64,
    ) -> Result<RelayRouteLeaseDto, ControlError> {
        if caller == target {
            return Err(ControlError::bad_request(
                ErrorCode::InvalidFrame,
                "cannot install relay route to self",
            ));
        }
        let (low_peer, high_peer) = if caller.0 <= target.0 {
            (caller, target)
        } else {
            (target, caller)
        };
        let key = (network_id, low_peer, high_peer);
        let pair_mutex = self.pair_lock(key);
        let _pair_guard = pair_mutex.lock().await;

        let (low_alloc, high_alloc, renewable_existing) = {
            let mut guard = self.lock();
            guard
                .allocations
                .retain(|_, v| v.expires_at_unix_secs > now);
            guard.routes.retain(|_, v| v.expires_at_unix_secs > now);
            let low_alloc = guard
                .allocations
                .get(&(network_id, low_peer))
                .copied()
                .ok_or_else(|| ControlError::not_found("peer has no active relay allocation"))?;
            let high_alloc = guard
                .allocations
                .get(&(network_id, high_peer))
                .copied()
                .ok_or_else(|| {
                    ControlError::not_found("target peer has no active relay allocation")
                })?;
            if let Some(existing) = guard.routes.get(&key)
                && existing.low_alloc_id == low_alloc.allocation_id
                && existing.high_alloc_id == high_alloc.allocation_id
                && existing.low_node == low_alloc.relay_idx
                && existing.high_node == high_alloc.relay_idx
            {
                if existing.expires_at_unix_secs > now.saturating_add(ROUTE_REFRESH_MARGIN_SECS) {
                    return Ok(self.dto_for(existing, caller));
                }
                (low_alloc, high_alloc, Some(existing.clone()))
            } else {
                if low_alloc.relay_idx == high_alloc.relay_idx
                    && low_alloc.allocation_id == high_alloc.allocation_id
                {
                    return Err(ControlError::bad_request(
                        ErrorCode::InvalidFrame,
                        "peers share the same relay allocation",
                    ));
                }
                if guard.routes.len() >= MAX_BROKER_ROUTES && !guard.routes.contains_key(&key) {
                    return Err(ControlError::busy(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "relay route table full",
                    ));
                }
                if !guard.routes.contains_key(&key) {
                    let room_routes = guard
                        .routes
                        .keys()
                        .filter(|(nid, _, _)| *nid == network_id)
                        .count();
                    if room_routes >= MAX_ROUTES_PER_NETWORK {
                        return Err(ControlError::busy(
                            StatusCode::SERVICE_UNAVAILABLE,
                            "room relay route quota exceeded",
                        ));
                    }
                }
                (low_alloc, high_alloc, None)
            }
        };

        let ttl_secs = ROUTE_LEASE_SECS
            .min(low_alloc.expires_at_unix_secs.saturating_sub(now))
            .min(high_alloc.expires_at_unix_secs.saturating_sub(now))
            .max(1);
        let ttl_ms = ttl_secs.saturating_mul(1_000);

        let mut stale_failed_renew = None;
        if let Some(mut existing) = renewable_existing {
            let legs = [
                (existing.low_node, Some(existing.low_half.tx_handle)),
                (existing.high_node, Some(existing.high_half.tx_handle)),
                (existing.high_node, existing.fwd_bridge_handle),
                (existing.low_node, existing.rev_bridge_handle),
            ];
            let mut renewed = true;
            for (node, handle) in legs {
                if let Some(h) = handle
                    && self.renew_one_way(node, h, ttl_ms).await.is_err()
                {
                    renewed = false;
                    break;
                }
            }
            if renewed {
                existing.expires_at_unix_secs = now.saturating_add(ttl_secs);
                let dto = self.dto_for(&existing, caller);
                let committed = {
                    let mut guard = self.lock();
                    let allocs_match = guard.allocations.get(&(network_id, low_peer)).is_some_and(|a| {
                        a.allocation_id == low_alloc.allocation_id
                            && a.relay_idx == low_alloc.relay_idx
                            && a.alloc_gen == low_alloc.alloc_gen
                            && a.expires_at_unix_secs > now
                    }) && guard.allocations.get(&(network_id, high_peer)).is_some_and(|a| {
                        a.allocation_id == high_alloc.allocation_id
                            && a.relay_idx == high_alloc.relay_idx
                            && a.alloc_gen == high_alloc.alloc_gen
                            && a.expires_at_unix_secs > now
                    });
                    let route_match = guard
                        .routes
                        .get(&key)
                        .is_some_and(|r| r.route_id == existing.route_id);
                    if allocs_match && route_match {
                        guard.routes.insert(key, existing.clone());
                        true
                    } else {
                        false
                    }
                };
                if committed {
                    return Ok(dto);
                }
                self.revoke_route_handles(&existing).await;
                return Err(ControlError::not_found(
                    "relay allocation changed during route renewal",
                ));
            }
            stale_failed_renew = Some(existing);
        }

        let cross_region = low_alloc.relay_idx != high_alloc.relay_idx;
        let low_tx_h = random_handle()?;
        let high_rx_h = random_handle_distinct(&[low_tx_h])?;
        let high_tx_h = random_handle_distinct(&[low_tx_h, high_rx_h])?;
        let low_rx_h = random_handle_distinct(&[low_tx_h, high_rx_h, high_tx_h])?;
        let mut low_tx_k = random_bytes::<32>()?;
        let mut high_rx_k = random_bytes::<32>()?;
        let mut high_tx_k = random_bytes::<32>()?;
        let mut low_rx_k = random_bytes::<32>()?;
        let route_id = hex::encode(random_bytes::<8>()?);
        let (relay_hops, fwd_bridge_handle, rev_bridge_handle, install_res) = if cross_region {
            let fwd_h = random_handle_distinct(&[low_tx_h, high_rx_h, high_tx_h, low_rx_h])?;
            let rev_h = random_handle_distinct(&[low_tx_h, high_rx_h, high_tx_h, low_rx_h, fwd_h])?;
            let mut fwd_k = random_bytes::<32>()?;
            let mut rev_k = random_bytes::<32>()?;
            let low_region = self.nodes[low_alloc.relay_idx].region.clone();
            let high_region = self.nodes[high_alloc.relay_idx].region.clone();
            let high_fair_target = fair_target_for_peer(high_peer, high_alloc.allocation_id);
            let low_fair_target = fair_target_for_peer(low_peer, low_alloc.allocation_id);
            let mut res = self
                .install_outbound_region(
                    low_alloc.relay_idx,
                    low_alloc.allocation_id,
                    &high_region,
                    high_fair_target,
                    low_tx_h,
                    &low_tx_k,
                    fwd_h,
                    &fwd_k,
                )
                .await;
            if res.is_ok() {
                res = self
                    .install_inbound_region(
                        high_alloc.relay_idx,
                        high_alloc.allocation_id,
                        &low_region,
                        fwd_h,
                        &fwd_k,
                        high_rx_h,
                        &high_rx_k,
                    )
                    .await;
                if res.is_err() {
                    let _ = self
                        .revoke_bridge_one_way(low_alloc.relay_idx, low_tx_h)
                        .await;
                }
            }
            if res.is_ok() {
                res = self
                    .install_outbound_region(
                        high_alloc.relay_idx,
                        high_alloc.allocation_id,
                        &low_region,
                        low_fair_target,
                        high_tx_h,
                        &high_tx_k,
                        rev_h,
                        &rev_k,
                    )
                    .await;
                if res.is_err() {
                    let _ = self
                        .revoke_bridge_one_way(low_alloc.relay_idx, low_tx_h)
                        .await;
                    let _ = self
                        .revoke_bridge_one_way(high_alloc.relay_idx, fwd_h)
                        .await;
                }
            }
            if res.is_ok() {
                res = self
                    .install_inbound_region(
                        low_alloc.relay_idx,
                        low_alloc.allocation_id,
                        &high_region,
                        rev_h,
                        &rev_k,
                        low_rx_h,
                        &low_rx_k,
                    )
                    .await;
                if res.is_err() {
                    let _ = self
                        .revoke_bridge_one_way(low_alloc.relay_idx, low_tx_h)
                        .await;
                    let _ = self
                        .revoke_bridge_one_way(high_alloc.relay_idx, fwd_h)
                        .await;
                    let _ = self
                        .revoke_bridge_one_way(high_alloc.relay_idx, high_tx_h)
                        .await;
                }
            }
            fwd_k.zeroize();
            rev_k.zeroize();
            (2u8, Some(fwd_h), Some(rev_h), res)
        } else {
            let node_idx = low_alloc.relay_idx;
            let half1_res = self
                .install_one_way_bound(
                    node_idx,
                    low_alloc.allocation_id,
                    high_alloc.allocation_id,
                    low_peer,
                    high_peer,
                    low_tx_h,
                    &low_tx_k,
                    high_rx_h,
                    &high_rx_k,
                    ttl_ms,
                )
                .await;
            let res = match half1_res {
                Ok(()) => {
                    let half2_res = self
                        .install_one_way_bound(
                            node_idx,
                            high_alloc.allocation_id,
                            low_alloc.allocation_id,
                            high_peer,
                            low_peer,
                            high_tx_h,
                            &high_tx_k,
                            low_rx_h,
                            &low_rx_k,
                            ttl_ms,
                        )
                        .await;
                    if half2_res.is_err() {
                        let _ = self.revoke_one_way(node_idx, low_tx_h).await;
                    }
                    half2_res
                }
                Err(err) => Err(err),
            };
            (1u8, None, None, res)
        };
        if let Err(err) = install_res {
            low_tx_k.zeroize();
            high_rx_k.zeroize();
            high_tx_k.zeroize();
            low_rx_k.zeroize();
            return Err(err);
        }

        let entry = RouteEntry {
            route_id,
            low_peer,
            high_peer,
            low_alloc_id: low_alloc.allocation_id,
            high_alloc_id: high_alloc.allocation_id,
            low_node: low_alloc.relay_idx,
            high_node: high_alloc.relay_idx,
            relay_hops,
            fwd_bridge_handle,
            rev_bridge_handle,
            low_half: HalfRoute {
                tx_handle: low_tx_h,
                tx_key: low_tx_k,
                rx_handle: low_rx_h,
                rx_key: low_rx_k,
            },
            high_half: HalfRoute {
                tx_handle: high_tx_h,
                tx_key: high_tx_k,
                rx_handle: high_rx_h,
                rx_key: high_rx_k,
            },
            expires_at_unix_secs: now.saturating_add(ttl_secs),
        };
        low_tx_k.zeroize();
        high_rx_k.zeroize();
        high_tx_k.zeroize();
        low_rx_k.zeroize();
        let dto = self.dto_for(&entry, caller);
        let committed = {
            let mut guard = self.lock();
            let allocs_match = guard.allocations.get(&(network_id, low_peer)).is_some_and(|a| {
                a.allocation_id == low_alloc.allocation_id
                    && a.relay_idx == low_alloc.relay_idx
                    && a.alloc_gen == low_alloc.alloc_gen
                    && a.expires_at_unix_secs > now
            }) && guard.allocations.get(&(network_id, high_peer)).is_some_and(|a| {
                a.allocation_id == high_alloc.allocation_id
                    && a.relay_idx == high_alloc.relay_idx
                    && a.alloc_gen == high_alloc.alloc_gen
                    && a.expires_at_unix_secs > now
            });
            if allocs_match {
                guard.routes.insert(key, entry.clone());
                true
            } else {
                false
            }
        };
        if !committed {
            self.revoke_route_handles(&entry).await;
            if let Some(old) = stale_failed_renew {
                self.revoke_route_handles(&old).await;
            }
            return Err(ControlError::not_found(
                "relay allocation changed during route installation",
            ));
        }
        // Revoke stale broken handles only AFTER the replacement route is installed.
        if let Some(old) = stale_failed_renew {
            self.revoke_route_handles(&old).await;
        }
        Ok(dto)
    }

    fn dto_for(&self, entry: &RouteEntry, caller: PeerId) -> RelayRouteLeaseDto {
        let (half, peer, node_idx) = if caller == entry.low_peer {
            (&entry.low_half, entry.high_peer, entry.low_node)
        } else {
            (&entry.high_half, entry.low_peer, entry.high_node)
        };
        let node = &self.nodes[node_idx];
        RelayRouteLeaseDto {
            route_id: entry.route_id.clone(),
            relay_id: node.relay_id.clone(),
            relay_udp_endpoint: node.relay_udp_endpoint,
            peer_id: hex::encode(peer.0),
            tx_handle: half.tx_handle,
            tx_key_hex: hex::encode(half.tx_key),
            rx_handle: half.rx_handle,
            rx_key_hex: hex::encode(half.rx_key),
            expires_at_unix_secs: entry.expires_at_unix_secs,
            relay_hops: entry.relay_hops,
        }
    }

    #[expect(clippy::too_many_arguments)]
    async fn install_one_way_bound(
        &self,
        node_idx: usize,
        src_alloc: u64,
        dst_alloc: u64,
        src_peer: PeerId,
        dst_peer: PeerId,
        in_handle: u64,
        in_key: &[u8; 32],
        out_handle: u64,
        out_key: &[u8; 32],
        auth_ttl_ms: u64,
    ) -> Result<(), ControlError> {
        let mut body = Vec::with_capacity(1 + 8 + 8 + 32 + 32 + 8 + 32 + 8 + 32 + 4 + 8);
        body.push(CMD_INSTALL_ROUTE_BOUND);
        body.extend_from_slice(&src_alloc.to_be_bytes());
        body.extend_from_slice(&dst_alloc.to_be_bytes());
        body.extend_from_slice(&src_peer.0);
        body.extend_from_slice(&dst_peer.0);
        body.extend_from_slice(&in_handle.to_be_bytes());
        body.extend_from_slice(in_key);
        body.extend_from_slice(&out_handle.to_be_bytes());
        body.extend_from_slice(out_key);
        body.extend_from_slice(&ROUTE_BYTES_PER_SEC.to_be_bytes());
        body.extend_from_slice(&auth_ttl_ms.to_be_bytes());
        let res = self.send_control_cmd(node_idx, &body).await;
        body.zeroize();
        res
    }

    #[expect(clippy::too_many_arguments)]
    async fn install_outbound_region(
        &self,
        node_idx: usize,
        src_alloc: u64,
        dest_region: &str,
        final_destination: SocketAddr,
        in_handle: u64,
        in_key: &[u8; 32],
        out_handle: u64,
        out_key: &[u8; 32],
    ) -> Result<(), ControlError> {
        let rb = dest_region.as_bytes();
        let mut body = Vec::with_capacity(1 + 8 + 1 + rb.len() + 1 + 1 + 16 + 2 + 8 + 32 + 8 + 32 + 4);
        body.push(CMD_INSTALL_OUTBOUND_REGION);
        body.extend_from_slice(&src_alloc.to_be_bytes());
        body.push(rb.len() as u8);
        body.extend_from_slice(rb);
        body.push(1);
        match final_destination.ip() {
            IpAddr::V4(v4) => {
                body.push(4);
                body.extend_from_slice(&v4.octets());
            }
            IpAddr::V6(v6) => {
                body.push(6);
                body.extend_from_slice(&v6.octets());
            }
        }
        body.extend_from_slice(&final_destination.port().to_be_bytes());
        body.extend_from_slice(&in_handle.to_be_bytes());
        body.extend_from_slice(in_key);
        body.extend_from_slice(&out_handle.to_be_bytes());
        body.extend_from_slice(out_key);
        body.extend_from_slice(&ROUTE_BYTES_PER_SEC.to_be_bytes());
        let res = self.send_control_cmd(node_idx, &body).await;
        body.zeroize();
        res
    }

    #[expect(clippy::too_many_arguments)]
    async fn install_inbound_region(
        &self,
        node_idx: usize,
        dst_alloc: u64,
        source_region: &str,
        in_handle: u64,
        in_key: &[u8; 32],
        out_handle: u64,
        out_key: &[u8; 32],
    ) -> Result<(), ControlError> {
        let rb = source_region.as_bytes();
        let mut body = Vec::with_capacity(1 + 8 + 1 + rb.len() + 8 + 32 + 8 + 32 + 4);
        body.push(CMD_INSTALL_INBOUND_REGION);
        body.extend_from_slice(&dst_alloc.to_be_bytes());
        body.push(rb.len() as u8);
        body.extend_from_slice(rb);
        body.extend_from_slice(&in_handle.to_be_bytes());
        body.extend_from_slice(in_key);
        body.extend_from_slice(&out_handle.to_be_bytes());
        body.extend_from_slice(out_key);
        body.extend_from_slice(&ROUTE_BYTES_PER_SEC.to_be_bytes());
        let res = self.send_control_cmd(node_idx, &body).await;
        body.zeroize();
        res
    }

    async fn renew_one_way(
        &self,
        node_idx: usize,
        in_handle: u64,
        auth_ttl_ms: u64,
    ) -> Result<(), ControlError> {
        let mut body = Vec::with_capacity(1 + 8 + 8);
        body.push(CMD_RENEW_ROUTE);
        body.extend_from_slice(&in_handle.to_be_bytes());
        body.extend_from_slice(&auth_ttl_ms.to_be_bytes());
        self.send_control_cmd(node_idx, &body).await
    }

    async fn revoke_one_way(&self, node_idx: usize, in_handle: u64) -> Result<(), ControlError> {
        let mut body = Vec::with_capacity(1 + 8);
        body.push(CMD_REVOKE_ROUTE);
        body.extend_from_slice(&in_handle.to_be_bytes());
        self.send_control_cmd(node_idx, &body).await
    }

    async fn revoke_bridge_one_way(
        &self,
        node_idx: usize,
        in_handle: u64,
    ) -> Result<(), ControlError> {
        let mut body = Vec::with_capacity(1 + 8);
        body.push(CMD_REVOKE_BRIDGE_ROUTE);
        body.extend_from_slice(&in_handle.to_be_bytes());
        self.send_control_cmd(node_idx, &body).await
    }

    async fn send_control_cmd(&self, node_idx: usize, body: &[u8]) -> Result<(), ControlError> {
        self.control_reply(node_idx, body).await.map(|_| ())
    }

    // A rotated UDP proof changes neither peer nor endpoint on a stable path. Preserve both
    // route halves only when the relay authenticates that binding and returns its actual TTL.
    pub(crate) async fn refresh_live_binding(
        &self,
        node: usize,
        network: [u8; 16],
        peer: PeerId,
        fresh: u64,
        requested: u64,
        now: u64,
    ) -> Option<u64> {
        let key = (network, peer);
        let previous = *self.lock().allocations.get(&key)?;
        if previous.relay_idx != node
            || previous.allocation_id == fresh
            || previous.expires_at_unix_secs <= now
        {
            return None;
        }
        let mut body = vec![CMD_REFRESH_VERIFIED_ALLOCATION];
        body.extend_from_slice(&previous.allocation_id.to_be_bytes());
        body.extend_from_slice(&fresh.to_be_bytes());
        body.extend_from_slice(&peer.0);
        let reply = self.control_reply(node, &body).await.ok()?;
        let remaining = u64::from_be_bytes(reply.try_into().ok()?) / 1000;
        let expiry = now.saturating_add(remaining.min(requested.clamp(10, ALLOC_LEASE_SECS)));
        let mut guard = self.lock();
        let live = guard.allocations.get_mut(&key)?;
        if live.allocation_id != previous.allocation_id || live.relay_idx != node {
            return None;
        }
        live.expires_at_unix_secs = live.expires_at_unix_secs.max(expiry);
        Some(live.expires_at_unix_secs)
    }

    async fn control_reply(&self, node_idx: usize, body: &[u8]) -> Result<Vec<u8>, ControlError> {
        let node = &self.nodes[node_idx];
        let mut stream = timeout(IO_TIMEOUT, TcpStream::connect(node.control_addr))
            .await
            .map_err(|_| ControlError::busy(StatusCode::BAD_GATEWAY, "relay control timeout"))?
            .map_err(|_| {
                ControlError::busy(StatusCode::BAD_GATEWAY, "relay control unreachable")
            })?;

        let mut boot_id = [0u8; CTRL_BOOT_ID_LEN];
        timeout(IO_TIMEOUT, stream.read_exact(&mut boot_id))
            .await
            .map_err(|_| ControlError::busy(StatusCode::BAD_GATEWAY, "relay boot_id timeout"))?
            .map_err(|_| ControlError::busy(StatusCode::BAD_GATEWAY, "relay boot_id failed"))?;

        // Allocate per-node nonce right before MAC/write so connect latency never reorders nonces.
        let nonce = self.next_nonce(node_idx);
        let nonce_bytes = nonce.to_be_bytes();

        let mac = hmac_sha256_128(
            &node.admin_key,
            &[CTRL_REQ_DOMAIN, &boot_id, &nonce_bytes, body],
        );
        let frame_len = (CTRL_BOOT_ID_LEN + CTRL_NONCE_LEN + body.len() + CTRL_MAC_LEN) as u32;
        let mut out = Vec::with_capacity(4 + frame_len as usize);
        out.extend_from_slice(&frame_len.to_be_bytes());
        out.extend_from_slice(&boot_id);
        out.extend_from_slice(&nonce_bytes);
        out.extend_from_slice(body);
        out.extend_from_slice(&mac);

        let write_res = timeout(IO_TIMEOUT, stream.write_all(&out))
            .await
            .map_err(|_| ControlError::busy(StatusCode::BAD_GATEWAY, "relay control write failed"))?
            .map_err(|_| ControlError::busy(StatusCode::BAD_GATEWAY, "relay control write error"));
        out.zeroize();
        write_res?;
        let _ = timeout(IO_TIMEOUT, stream.flush()).await;

        let mut prefix = [0u8; 4];
        timeout(IO_TIMEOUT, stream.read_exact(&mut prefix))
            .await
            .map_err(|_| ControlError::busy(StatusCode::BAD_GATEWAY, "relay control read timeout"))?
            .map_err(|_| ControlError::busy(StatusCode::BAD_GATEWAY, "relay control read error"))?;
        let resp_len = u32::from_be_bytes(prefix) as usize;
        if !(CTRL_BOOT_ID_LEN + CTRL_NONCE_LEN + 1 + CTRL_MAC_LEN..=4096).contains(&resp_len) {
            return Err(ControlError::busy(
                StatusCode::BAD_GATEWAY,
                "invalid relay control response length",
            ));
        }
        let mut frame = vec![0u8; resp_len];
        timeout(IO_TIMEOUT, stream.read_exact(&mut frame))
            .await
            .map_err(|_| ControlError::busy(StatusCode::BAD_GATEWAY, "relay response timeout"))?
            .map_err(|_| ControlError::busy(StatusCode::BAD_GATEWAY, "relay response error"))?;

        let resp_boot = &frame[..CTRL_BOOT_ID_LEN];
        let rest = &frame[CTRL_BOOT_ID_LEN..];
        let resp_nonce = &rest[..CTRL_NONCE_LEN];
        let mac_off = rest.len() - CTRL_MAC_LEN;
        let payload = &rest[CTRL_NONCE_LEN..mac_off];
        let resp_mac = &rest[mac_off..];
        if resp_boot != boot_id || resp_nonce != nonce_bytes {
            return Err(ControlError::busy(
                StatusCode::BAD_GATEWAY,
                "relay control response mismatch",
            ));
        }
        verify_hmac_sha256_128(
            &node.admin_key,
            &[CTRL_RESP_DOMAIN, resp_boot, resp_nonce, payload],
            resp_mac,
        )
        .map_err(|_| {
            ControlError::busy(
                StatusCode::BAD_GATEWAY,
                "relay control response authentication failed",
            )
        })?;
        if payload[0] != 0 {
            return Err(ControlError::busy(
                StatusCode::BAD_GATEWAY,
                "relay rejected route installation",
            ));
        }
        self.lock().relay_boot_ids[node_idx] = Some(boot_id);
        Ok(payload[1..].to_vec())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TcpPairState {
    PendingPeer { issued_to: PeerId },
    Paired,
    Consumed,
}

#[derive(Clone)]
struct TcpPairEntry {
    pair_id: [u8; 16],
    low_peer: PeerId,
    high_peer: PeerId,
    low_ticket: [u8; ara_relay::tcp_bridge::BRIDGE_TICKET_LEN],
    high_ticket: [u8; ara_relay::tcp_bridge::BRIDGE_TICKET_LEN],
    expires_at_unix_secs: u64,
    state: TcpPairState,
}

type TcpPairKey = ([u8; 16], PeerId, PeerId);

const MAX_RETIRED_BOOT_IDS: usize = 256;
const TCP_BRIDGE_BOOT_ID_CACHE_TTL: Duration = Duration::from_secs(1);

struct TcpBridgeBrokerState {
    boot_id: Option<u64>,
    confirmed: bool,
    last_confirmed_at: Option<Instant>,
    last_refresh_seq: u64,
    retired_boot_ids: VecDeque<u64>,
    pairs: HashMap<TcpPairKey, TcpPairEntry>,
}

/// Control-plane ticket broker for paired `ara-tcp-bridge --paired` fallback paths.
pub struct TcpBridgeBroker {
    bridge_addr: SocketAddr,
    control_addr: Option<SocketAddr>,
    ticket_key: [u8; 32],
    next_refresh_seq: AtomicU64,
    state: Mutex<TcpBridgeBrokerState>,
}

impl Drop for TcpBridgeBroker {
    fn drop(&mut self) {
        self.ticket_key.zeroize();
    }
}

impl TcpBridgeBroker {
    pub fn new(
        bridge_addr: SocketAddr,
        ticket_key: [u8; 32],
        boot_id: u64,
    ) -> Result<Self, ControlError> {
        if bridge_addr.port() == 0 || boot_id == 0 {
            return Err(ControlError::bad_request(
                ErrorCode::InvalidFrame,
                "invalid tcp bridge broker configuration",
            ));
        }
        Ok(Self {
            bridge_addr,
            control_addr: None,
            ticket_key,
            next_refresh_seq: AtomicU64::new(0),
            state: Mutex::new(TcpBridgeBrokerState {
                boot_id: Some(boot_id),
                confirmed: true,
                last_confirmed_at: Some(Instant::now()),
                last_refresh_seq: 0,
                retired_boot_ids: VecDeque::new(),
                pairs: HashMap::new(),
            }),
        })
    }

    pub fn new_dynamic(
        bridge_addr: SocketAddr,
        control_addr: SocketAddr,
        ticket_key: [u8; 32],
    ) -> Result<Self, ControlError> {
        if bridge_addr.port() == 0 || control_addr.port() == 0 {
            return Err(ControlError::bad_request(
                ErrorCode::InvalidFrame,
                "invalid tcp bridge broker configuration",
            ));
        }
        if !control_addr.ip().is_loopback() {
            return Err(ControlError::forbidden(
                "tcp bridge control address must be loopback",
            ));
        }
        Ok(Self {
            bridge_addr,
            control_addr: Some(control_addr),
            ticket_key,
            next_refresh_seq: AtomicU64::new(0),
            state: Mutex::new(TcpBridgeBrokerState {
                boot_id: None,
                confirmed: false,
                last_confirmed_at: None,
                last_refresh_seq: 0,
                retired_boot_ids: VecDeque::new(),
                pairs: HashMap::new(),
            }),
        })
    }

    pub fn bridge_addr(&self) -> SocketAddr {
        self.bridge_addr
    }

    pub fn current_boot_id(&self) -> Option<u64> {
        let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if guard.confirmed { guard.boot_id } else { None }
    }

    pub fn apply_refresh_result(
        &self,
        seq: u64,
        res: Result<u64, ControlError>,
    ) -> Result<u64, ControlError> {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if seq <= guard.last_refresh_seq {
            return match (guard.confirmed, guard.boot_id) {
                (true, Some(id)) => Ok(id),
                _ => Err(ControlError::busy(
                    StatusCode::BAD_GATEWAY,
                    "stale tcp bridge boot_id refresh",
                )),
            };
        }
        guard.last_refresh_seq = seq;
        match res {
            Err(err) => {
                guard.pairs.clear();
                guard.confirmed = false;
                guard.last_confirmed_at = None;
                Err(err)
            }
            Ok(0) => {
                guard.pairs.clear();
                guard.confirmed = false;
                guard.last_confirmed_at = None;
                Err(ControlError::busy(
                    StatusCode::BAD_GATEWAY,
                    "tcp bridge returned zero boot_id",
                ))
            }
            Ok(new_boot_id) => {
                if guard.boot_id != Some(new_boot_id) {
                    if guard.retired_boot_ids.contains(&new_boot_id) {
                        guard.pairs.clear();
                        guard.confirmed = false;
                        guard.last_confirmed_at = None;
                        return Err(ControlError::busy(
                            StatusCode::BAD_GATEWAY,
                            "tcp bridge returned retired boot_id",
                        ));
                    }
                    if let Some(old) = guard.boot_id {
                        if guard.retired_boot_ids.len() >= MAX_RETIRED_BOOT_IDS {
                            guard.retired_boot_ids.pop_front();
                        }
                        guard.retired_boot_ids.push_back(old);
                    }
                    guard.boot_id = Some(new_boot_id);
                    guard.pairs.clear();
                }
                guard.confirmed = true;
                guard.last_confirmed_at = Some(Instant::now());
                Ok(new_boot_id)
            }
        }
    }

    pub async fn refresh_boot_id(&self) -> Result<u64, ControlError> {
        let Some(control_addr) = self.control_addr else {
            let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            return guard.boot_id.ok_or_else(|| {
                ControlError::busy(StatusCode::BAD_GATEWAY, "tcp bridge boot_id unavailable")
            });
        };
        let seq = self.next_refresh_seq.fetch_add(1, Ordering::Relaxed) + 1;
        let res = ara_relay::tcp_bridge::query_paired_bridge_boot_id(
            control_addr,
            &self.ticket_key,
            Duration::from_secs(2),
        )
        .await
        .map_err(|_| {
            ControlError::busy(StatusCode::BAD_GATEWAY, "tcp bridge boot_id query failed")
        });
        self.apply_refresh_result(seq, res)
    }

    pub async fn ensure_fresh_boot_id(&self) -> Result<u64, ControlError> {
        if self.control_addr.is_none() {
            let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            return guard.boot_id.ok_or_else(|| {
                ControlError::busy(StatusCode::BAD_GATEWAY, "tcp bridge boot_id unavailable")
            });
        }
        {
            let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if guard.confirmed
                && let Some(id) = guard.boot_id
                && guard
                    .last_confirmed_at
                    .is_some_and(|t| t.elapsed() < TCP_BRIDGE_BOOT_ID_CACHE_TTL)
            {
                return Ok(id);
            }
        }
        self.refresh_boot_id().await
    }

    pub fn revoke_pair(&self, network_id: [u8; 16], a: PeerId, b: PeerId) {
        let (low_peer, high_peer) = if a.0 <= b.0 { (a, b) } else { (b, a) };
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        guard.pairs.remove(&(network_id, low_peer, high_peer));
    }

    pub fn revoke_peer(&self, network_id: [u8; 16], peer_id: PeerId) {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        guard
            .pairs
            .retain(|(nid, a, b), _| !(*nid == network_id && (*a == peer_id || *b == peer_id)));
    }

    pub fn revoke_device(&self, peer_id: PeerId) {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        guard
            .pairs
            .retain(|(_, a, b), _| *a != peer_id && *b != peer_id);
    }

    pub fn revoke_room(&self, network_id: [u8; 16]) {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        guard.pairs.retain(|(nid, _, _), _| *nid != network_id);
    }

    pub fn mark_pair_consumed(
        &self,
        network_id: [u8; 16],
        a: PeerId,
        b: PeerId,
        pair_id: [u8; 16],
    ) {
        let (low_peer, high_peer) = if a.0 <= b.0 { (a, b) } else { (b, a) };
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(entry) = guard.pairs.get_mut(&(network_id, low_peer, high_peer))
            && entry.pair_id == pair_id
        {
            entry.state = TcpPairState::Consumed;
        }
    }

    pub async fn ensure_pair_synced(
        &self,
        network_id: [u8; 16],
        caller: PeerId,
        target: PeerId,
        now: u64,
    ) -> Result<TcpBridgeTicketDto, ControlError> {
        self.ensure_pair_synced_with_replace(network_id, caller, target, None, now)
            .await
    }

    pub async fn ensure_pair_synced_with_replace(
        &self,
        network_id: [u8; 16],
        caller: PeerId,
        target: PeerId,
        replace_pair_id: Option<[u8; 16]>,
        now: u64,
    ) -> Result<TcpBridgeTicketDto, ControlError> {
        self.ensure_fresh_boot_id().await?;
        self.ensure_pair_with_replace(network_id, caller, target, replace_pair_id, now)
    }

    pub fn ensure_pair(
        &self,
        network_id: [u8; 16],
        caller: PeerId,
        target: PeerId,
        now: u64,
    ) -> Result<TcpBridgeTicketDto, ControlError> {
        self.ensure_pair_with_replace(network_id, caller, target, None, now)
    }

    pub fn ensure_pair_with_replace(
        &self,
        network_id: [u8; 16],
        caller: PeerId,
        target: PeerId,
        replace_pair_id: Option<[u8; 16]>,
        now: u64,
    ) -> Result<TcpBridgeTicketDto, ControlError> {
        if caller == target {
            return Err(ControlError::bad_request(
                ErrorCode::InvalidFrame,
                "cannot create tcp bridge pair to self",
            ));
        }
        let (low_peer, high_peer) = if caller.0 <= target.0 {
            (caller, target)
        } else {
            (target, caller)
        };
        let key = (network_id, low_peer, high_peer);
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let boot_id = match (guard.confirmed, guard.boot_id) {
            (true, Some(id)) => id,
            _ => {
                return Err(ControlError::busy(
                    StatusCode::BAD_GATEWAY,
                    "tcp bridge boot_id unconfirmed",
                ));
            }
        };
        guard.pairs.retain(|_, v| v.expires_at_unix_secs > now);
        if let Some(existing) = guard.pairs.get_mut(&key)
            && existing.expires_at_unix_secs > now.saturating_add(5)
            && replace_pair_id != Some(existing.pair_id)
            && let TcpPairState::PendingPeer { issued_to } = existing.state
        {
            if caller != issued_to {
                existing.state = TcpPairState::Paired;
            }
            return Ok(self.dto_for(existing, caller));
        }
        let pair_id = random_bytes::<16>()?;
        let expires_at = now.saturating_add(TCP_BRIDGE_TICKET_TTL_SECS);
        let low_ticket = BridgeTicket::sign(
            &self.ticket_key,
            boot_id,
            TicketKind::BridgeTr,
            PairRole::SideA,
            pair_id,
            expires_at,
        )
        .map_err(ControlError::from_proto)?
        .encode();
        let high_ticket = BridgeTicket::sign(
            &self.ticket_key,
            boot_id,
            TicketKind::BridgeTr,
            PairRole::SideB,
            pair_id,
            expires_at,
        )
        .map_err(ControlError::from_proto)?
        .encode();
        let entry = TcpPairEntry {
            pair_id,
            low_peer,
            high_peer,
            low_ticket,
            high_ticket,
            expires_at_unix_secs: expires_at,
            state: TcpPairState::PendingPeer { issued_to: caller },
        };
        let dto = self.dto_for(&entry, caller);
        guard.pairs.insert(key, entry);
        Ok(dto)
    }

    pub async fn list_pairs_for_peer_synced(
        &self,
        network_id: [u8; 16],
        peer_id: PeerId,
        now: u64,
    ) -> Result<Vec<TcpBridgeTicketDto>, ControlError> {
        self.ensure_fresh_boot_id().await?;
        Ok(self.list_pairs_for_peer(network_id, peer_id, now))
    }

    pub fn list_pairs_for_peer(
        &self,
        network_id: [u8; 16],
        peer_id: PeerId,
        now: u64,
    ) -> Vec<TcpBridgeTicketDto> {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if !guard.confirmed {
            guard.pairs.clear();
            return Vec::new();
        }
        guard.pairs.retain(|_, v| v.expires_at_unix_secs > now);
        guard
            .pairs
            .iter_mut()
            .filter(|((nid, a, b), _)| *nid == network_id && (*a == peer_id || *b == peer_id))
            .filter_map(|(_, entry)| match entry.state {
                TcpPairState::Consumed => None,
                TcpPairState::PendingPeer { issued_to } => {
                    if peer_id != issued_to {
                        entry.state = TcpPairState::Paired;
                    }
                    Some(self.dto_for(entry, peer_id))
                }
                TcpPairState::Paired => Some(self.dto_for(entry, peer_id)),
            })
            .collect()
    }

    fn dto_for(&self, entry: &TcpPairEntry, caller: PeerId) -> TcpBridgeTicketDto {
        let (peer, ticket) = if caller == entry.low_peer {
            (entry.high_peer, &entry.low_ticket)
        } else {
            (entry.low_peer, &entry.high_ticket)
        };
        TcpBridgeTicketDto {
            pair_id_hex: hex::encode(entry.pair_id),
            peer_id: hex::encode(peer.0),
            bridge_addr: self.bridge_addr,
            ticket_hex: hex::encode(ticket),
            expires_at_unix_secs: entry.expires_at_unix_secs,
        }
    }
}

fn fair_target_for_peer(peer_id: PeerId, alloc_id: u64) -> SocketAddr {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"Ara-Relay-FairTarget-v1\0");
    hasher.update(&peer_id.0);
    hasher.update(&alloc_id.to_be_bytes());
    let h = hasher.finalize();
    let hb = h.as_bytes();
    let mut v6 = [0u8; 16];
    v6[0] = 0xfd;
    v6[1] = 0x00;
    v6[2..16].copy_from_slice(&hb[..14]);
    let port = u16::from_be_bytes([hb[14], hb[15]]).max(1);
    SocketAddr::new(IpAddr::V6(Ipv6Addr::from(v6)), port)
}

fn random_handle() -> Result<u64, ControlError> {
    loop {
        let b = random_bytes::<8>()?;
        let h = u64::from_be_bytes(b);
        if h != 0 && h != UDP_CTRL_MAGIC_HANDLE {
            return Ok(h);
        }
    }
}

fn random_handle_distinct(used: &[u64]) -> Result<u64, ControlError> {
    loop {
        let h = random_handle()?;
        if !used.contains(&h) {
            return Ok(h);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use tokio::net::TcpListener;

    async fn spawn_mock_relay_ctrl(
        admin_key: [u8; 32],
        boot_id: [u8; CTRL_BOOT_ID_LEN],
        fail_renew_at: Option<usize>,
    ) -> (SocketAddr, Arc<Mutex<Vec<(u8, u64)>>>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let log: Arc<Mutex<Vec<(u8, u64)>>> = Arc::new(Mutex::new(Vec::new()));
        let log_srv = log.clone();
        tokio::spawn(async move {
            let mut renew_calls = 0usize;
            while let Ok((mut stream, _)) = listener.accept().await {
                if stream.write_all(&boot_id).await.is_err() {
                    continue;
                }
                let mut prefix = [0u8; 4];
                if stream.read_exact(&mut prefix).await.is_err() {
                    continue;
                }
                let frame_len = u32::from_be_bytes(prefix) as usize;
                let mut frame = vec![0u8; frame_len];
                if stream.read_exact(&mut frame).await.is_err() {
                    continue;
                }
                let req_boot = &frame[..CTRL_BOOT_ID_LEN];
                let rest = &frame[CTRL_BOOT_ID_LEN..];
                let req_nonce = &rest[..CTRL_NONCE_LEN];
                let mac_off = rest.len() - CTRL_MAC_LEN;
                let body = &rest[CTRL_NONCE_LEN..mac_off];
                let req_mac = &rest[mac_off..];
                verify_hmac_sha256_128(
                    &admin_key,
                    &[CTRL_REQ_DOMAIN, req_boot, req_nonce, body],
                    req_mac,
                )
                .expect("valid request mac");

                let cmd = body[0];
                let handle = match cmd {
                    CMD_INSTALL_ROUTE_BOUND if body.len() >= 1 + 8 + 8 + 32 + 32 + 8 => {
                        u64::from_be_bytes(body[81..89].try_into().unwrap())
                    }
                    CMD_RENEW_ROUTE | CMD_REVOKE_ROUTE if body.len() >= 9 => {
                        u64::from_be_bytes(body[1..9].try_into().unwrap())
                    }
                    _ => 0,
                };
                log_srv.lock().unwrap().push((cmd, handle));

                let status = if cmd == CMD_RENEW_ROUTE {
                    renew_calls += 1;
                    if fail_renew_at == Some(renew_calls) {
                        1u8
                    } else {
                        0u8
                    }
                } else {
                    0u8
                };
                let resp_payload = [status];
                let resp_mac = hmac_sha256_128(
                    &admin_key,
                    &[CTRL_RESP_DOMAIN, req_boot, req_nonce, &resp_payload],
                );
                let resp_len =
                    (CTRL_BOOT_ID_LEN + CTRL_NONCE_LEN + resp_payload.len() + CTRL_MAC_LEN) as u32;
                let mut out = Vec::with_capacity(4 + resp_len as usize);
                out.extend_from_slice(&resp_len.to_be_bytes());
                out.extend_from_slice(req_boot);
                out.extend_from_slice(req_nonce);
                out.extend_from_slice(&resp_payload);
                out.extend_from_slice(&resp_mac);
                let _ = stream.write_all(&out).await;
            }
        });
        (addr, log)
    }

    fn make_proof(
        admin_key: &[u8; 32],
        boot_id: [u8; CTRL_BOOT_ID_LEN],
        peer_id: PeerId,
        allocation_id: u64,
        ttl_ms: u64,
    ) -> AllocationProof {
        let mac = hmac_sha256_128(
            admin_key,
            &[
                UDP_ALLOC_PROOF_DOMAIN,
                &boot_id,
                &peer_id.0,
                &allocation_id.to_be_bytes(),
                &ttl_ms.to_be_bytes(),
            ],
        );
        AllocationProof {
            boot_id,
            ttl_ms,
            mac,
        }
    }

    #[tokio::test]
    async fn ensure_route_renews_in_place_across_multiple_lease_cycles_without_rotating_handles() {
        let admin_key = [0x42u8; 32];
        let boot_id = [0x11u8; CTRL_BOOT_ID_LEN];
        let (ctrl_addr, log) = spawn_mock_relay_ctrl(admin_key, boot_id, None).await;
        let broker = RelayBroker::new(RelayControlConfig {
            relay_id: "r1".to_owned(),
            relay_udp_endpoint: "127.0.0.1:41000".parse().unwrap(),
            control_addr: ctrl_addr,
            admin_key,
        })
        .unwrap();

        let net = [9u8; 16];
        let low = PeerId([1u8; 32]);
        let high = PeerId([2u8; 32]);
        let t0 = 10_000u64;

        // Re-upserting same allocation_id with a cached proof must NOT hallucinate extended expiry.
        let proof_low = make_proof(&admin_key, boot_id, low, 1001, 120_000);
        let exp0 = broker
            .upsert_allocation(net, low, 1001, 120, Some(proof_low), true, t0)
            .unwrap();
        assert_eq!(exp0, t0 + 120);
        let exp_cached = broker
            .upsert_allocation(net, low, 1001, 120, Some(proof_low), true, t0 + 25)
            .unwrap();
        assert_eq!(exp_cached, t0 + 120);

        // Register allocations without proof so we can advance clock across 4 consecutive 55s route cycles.
        broker
            .upsert_allocation(net, low, 1001, 120, None, false, t0)
            .unwrap();
        broker
            .upsert_allocation(net, high, 2002, 120, None, false, t0)
            .unwrap();

        let initial = broker.ensure_route(net, low, high, t0).await.unwrap();
        assert_eq!(initial.expires_at_unix_secs, t0 + ROUTE_LEASE_SECS);
        assert_eq!(log.lock().unwrap().len(), 2);

        // At t0+20 (remaining=35s > 27s): cached route returned without CMD_RENEW_ROUTE.
        let cached = broker.ensure_route(net, low, high, t0 + 20).await.unwrap();
        assert_eq!(cached.tx_handle, initial.tx_handle);
        assert_eq!(cached.rx_handle, initial.rx_handle);
        assert_eq!(cached.expires_at_unix_secs, initial.expires_at_unix_secs);
        assert_eq!(log.lock().unwrap().len(), 2);

        // Across 4 consecutive renewal cycles (t0+28, t0+56, t0+84, t0+112), CMD_RENEW_ROUTE keeps
        // identical route_id, handles, and keys without ever rotating or revoking.
        let mut t = t0;
        for cycle in 1..=4u64 {
            t += 28;
            broker
                .upsert_allocation(net, low, 1001, 120, None, false, t)
                .unwrap();
            broker
                .upsert_allocation(net, high, 2002, 120, None, false, t)
                .unwrap();
            let renewed = broker.ensure_route(net, low, high, t).await.unwrap();
            assert_eq!(renewed.route_id, initial.route_id, "cycle {cycle}");
            assert_eq!(renewed.tx_handle, initial.tx_handle, "cycle {cycle}");
            assert_eq!(renewed.rx_handle, initial.rx_handle, "cycle {cycle}");
            assert_eq!(renewed.tx_key_hex, initial.tx_key_hex, "cycle {cycle}");
            assert_eq!(renewed.rx_key_hex, initial.rx_key_hex, "cycle {cycle}");
            assert_eq!(renewed.expires_at_unix_secs, t + ROUTE_LEASE_SECS);
        }

        let cmds = log.lock().unwrap().clone();
        assert_eq!(
            cmds.iter()
                .filter(|(c, _)| *c == CMD_INSTALL_ROUTE_BOUND)
                .count(),
            2
        );
        assert_eq!(
            cmds.iter().filter(|(c, _)| *c == CMD_RENEW_ROUTE).count(),
            8
        );
        assert_eq!(
            cmds.iter().filter(|(c, _)| *c == CMD_REVOKE_ROUTE).count(),
            0
        );
    }

    #[tokio::test]
    async fn ensure_route_failed_renewal_installs_new_handles_before_revoking_old() {
        let admin_key = [0x55u8; 32];
        let boot_id = [0x22u8; CTRL_BOOT_ID_LEN];
        // Fail the 2nd CMD_RENEW_ROUTE call so the 1st leg succeeded and the 2nd failed.
        let (ctrl_addr, log) = spawn_mock_relay_ctrl(admin_key, boot_id, Some(2)).await;
        let broker = RelayBroker::new(RelayControlConfig {
            relay_id: "r1".to_owned(),
            relay_udp_endpoint: "127.0.0.1:41001".parse().unwrap(),
            control_addr: ctrl_addr,
            admin_key,
        })
        .unwrap();

        let net = [7u8; 16];
        let low = PeerId([3u8; 32]);
        let high = PeerId([4u8; 32]);
        let t0 = 20_000u64;
        broker
            .upsert_allocation(net, low, 10, 120, None, false, t0)
            .unwrap();
        broker
            .upsert_allocation(net, high, 20, 120, None, false, t0)
            .unwrap();

        let first = broker.ensure_route(net, low, high, t0).await.unwrap();
        let replaced = broker.ensure_route(net, low, high, t0 + 30).await.unwrap();
        assert_ne!(replaced.tx_handle, first.tx_handle);
        assert_ne!(replaced.rx_handle, first.rx_handle);

        let cmds: Vec<u8> = log.lock().unwrap().iter().map(|(c, _)| *c).collect();
        // Order must be: 2x initial install, 2x failed renew, 2x NEW install, THEN 2x old revoke.
        assert_eq!(
            cmds,
            vec![
                CMD_INSTALL_ROUTE_BOUND,
                CMD_INSTALL_ROUTE_BOUND,
                CMD_RENEW_ROUTE,
                CMD_RENEW_ROUTE,
                CMD_INSTALL_ROUTE_BOUND,
                CMD_INSTALL_ROUTE_BOUND,
                CMD_REVOKE_ROUTE,
                CMD_REVOKE_ROUTE,
            ]
        );
    }

    async fn spawn_capture_relay_ctrl(
        admin_key: [u8; 32],
        boot_id: [u8; CTRL_BOOT_ID_LEN],
        delay: Duration,
    ) -> (SocketAddr, Arc<Mutex<Vec<(u64, Vec<u8>)>>>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let log: Arc<Mutex<Vec<(u64, Vec<u8>)>>> = Arc::new(Mutex::new(Vec::new()));
        let log_srv = log.clone();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let log_c = log_srv.clone();
                tokio::spawn(async move {
                    if stream.write_all(&boot_id).await.is_err() {
                        return;
                    }
                    let mut prefix = [0u8; 4];
                    if stream.read_exact(&mut prefix).await.is_err() {
                        return;
                    }
                    let frame_len = u32::from_be_bytes(prefix) as usize;
                    let mut frame = vec![0u8; frame_len];
                    if stream.read_exact(&mut frame).await.is_err() {
                        return;
                    }
                    let req_boot = &frame[..CTRL_BOOT_ID_LEN];
                    let rest = &frame[CTRL_BOOT_ID_LEN..];
                    let req_nonce = &rest[..CTRL_NONCE_LEN];
                    let mac_off = rest.len() - CTRL_MAC_LEN;
                    let body = &rest[CTRL_NONCE_LEN..mac_off];
                    let req_mac = &rest[mac_off..];
                    verify_hmac_sha256_128(
                        &admin_key,
                        &[CTRL_REQ_DOMAIN, req_boot, req_nonce, body],
                        req_mac,
                    )
                    .unwrap();
                    let nonce = u64::from_be_bytes(req_nonce.try_into().unwrap());
                    log_c.lock().unwrap().push((nonce, body.to_vec()));
                    if !delay.is_zero() {
                        tokio::time::sleep(delay).await;
                    }
                    let resp_payload = [0u8];
                    let resp_mac = hmac_sha256_128(
                        &admin_key,
                        &[CTRL_RESP_DOMAIN, req_boot, req_nonce, &resp_payload],
                    );
                    let resp_len = (CTRL_BOOT_ID_LEN + CTRL_NONCE_LEN + 1 + CTRL_MAC_LEN) as u32;
                    let mut out = Vec::with_capacity(4 + resp_len as usize);
                    out.extend_from_slice(&resp_len.to_be_bytes());
                    out.extend_from_slice(req_boot);
                    out.extend_from_slice(req_nonce);
                    out.extend_from_slice(&resp_payload);
                    out.extend_from_slice(&resp_mac);
                    let _ = stream.write_all(&out).await;
                });
            }
        });
        (addr, log)
    }

    #[tokio::test]
    async fn r01_concurrent_ensure_route_serializes_and_returns_identical_handles() {
        let admin_key = [0x61; 32];
        let (ctrl_addr, log) =
            spawn_capture_relay_ctrl(admin_key, [0x62; 16], Duration::from_millis(60)).await;
        let broker = Arc::new(
            RelayBroker::new(RelayControlConfig {
                relay_id: "r1".to_owned(),
                relay_udp_endpoint: "127.0.0.1:41100".parse().unwrap(),
                control_addr: ctrl_addr,
                admin_key,
            })
            .unwrap(),
        );
        let net = [0x11; 16];
        let a = PeerId([1; 32]);
        let b = PeerId([2; 32]);
        let t0 = 50_000u64;
        broker.upsert_allocation(net, a, 10, 120, None, false, t0).unwrap();
        broker.upsert_allocation(net, b, 20, 120, None, false, t0).unwrap();
        let (r1, r2) = tokio::join!(
            broker.ensure_route(net, a, b, t0),
            broker.ensure_route(net, b, a, t0),
        );
        let r1 = r1.unwrap();
        let r2 = r2.unwrap();
        assert_eq!(r1.route_id, r2.route_id);
        let r1_again = broker.ensure_route(net, a, b, t0).await.unwrap();
        let r2_again = broker.ensure_route(net, b, a, t0).await.unwrap();
        assert_eq!(r1.tx_handle, r1_again.tx_handle);
        assert_eq!(r1.rx_handle, r1_again.rx_handle);
        assert_eq!(r2.tx_handle, r2_again.tx_handle);
        assert_eq!(r2.rx_handle, r2_again.rx_handle);
        assert_eq!(
            log.lock()
                .unwrap()
                .iter()
                .filter(|(_, body)| body[0] == CMD_INSTALL_ROUTE_BOUND)
                .count(),
            2
        );
    }

    #[tokio::test]
    async fn r02_allocation_migration_during_install_aborts_and_revokes_stale_handles() {
        let admin_key = [0x63; 32];
        let (ctrl_addr, log) =
            spawn_capture_relay_ctrl(admin_key, [0x64; 16], Duration::from_millis(80)).await;
        let broker = Arc::new(
            RelayBroker::new(RelayControlConfig {
                relay_id: "r1".to_owned(),
                relay_udp_endpoint: "127.0.0.1:41101".parse().unwrap(),
                control_addr: ctrl_addr,
                admin_key,
            })
            .unwrap(),
        );
        let net = [0x12; 16];
        let a = PeerId([1; 32]);
        let b = PeerId([2; 32]);
        let t0 = 60_000u64;
        broker.upsert_allocation(net, a, 100, 120, None, false, t0).unwrap();
        broker.upsert_allocation(net, b, 200, 120, None, false, t0).unwrap();
        let b_clone = broker.clone();
        let task = tokio::spawn(async move { b_clone.ensure_route(net, a, b, t0).await });
        tokio::time::sleep(Duration::from_millis(25)).await;
        // Migrate peer A while install is in flight.
        broker
            .upsert_allocation_on_synced(0, net, a, 101, 120, None, false, t0)
            .await
            .unwrap();
        assert!(task.await.unwrap().is_err());
        let cmds: Vec<u8> = log.lock().unwrap().iter().map(|(_, body)| body[0]).collect();
        assert_eq!(cmds.iter().filter(|&&c| c == CMD_INSTALL_ROUTE_BOUND).count(), 2);
        assert_eq!(cmds.iter().filter(|&&c| c == CMD_REVOKE_ROUTE).count(), 2);
        assert!(broker.list_routes_for_peer(net, a, t0).is_empty());

        // Displaced route handles are revoked by upsert_allocation_on_synced.
        let r = broker.ensure_route(net, a, b, t0).await.unwrap();
        let rev_before = log
            .lock()
            .unwrap()
            .iter()
            .filter(|(_, body)| body[0] == CMD_REVOKE_ROUTE)
            .count();
        broker
            .upsert_allocation_on_synced(0, net, a, 102, 120, None, false, t0)
            .await
            .unwrap();
        let rev_after = log
            .lock()
            .unwrap()
            .iter()
            .filter(|(_, body)| body[0] == CMD_REVOKE_ROUTE)
            .count();
        assert_eq!(rev_after - rev_before, 2);
        assert!(broker.list_routes_for_peer(net, a, t0).is_empty());
        let _ = r;
    }

    #[tokio::test]
    async fn r03_per_node_contiguous_nonces_and_r08_outbound_final_targets() {
        let admin_key = [0x65; 32];
        let (addr1, log1) = spawn_capture_relay_ctrl(admin_key, [0x66; 16], Duration::ZERO).await;
        let (addr2, log2) = spawn_capture_relay_ctrl(admin_key, [0x67; 16], Duration::ZERO).await;
        let broker = Arc::new(
            RelayBroker::new_with_peer(
                RelayNodeConfig {
                    relay_id: "r1".to_owned(),
                    region: "reg-1".to_owned(),
                    relay_udp_endpoint: "127.0.0.1:41200".parse().unwrap(),
                    control_addr: addr1,
                    admin_key,
                },
                Some(RelayNodeConfig {
                    relay_id: "r2".to_owned(),
                    region: "reg-2".to_owned(),
                    relay_udp_endpoint: "127.0.0.1:41201".parse().unwrap(),
                    control_addr: addr2,
                    admin_key,
                }),
            )
            .unwrap(),
        );
        // Burst 6 commands per node concurrently; per-node nonces must be strictly contiguous +1.
        let mut futs = Vec::new();
        for _ in 0..6 {
            let b1 = broker.clone();
            let b2 = broker.clone();
            futs.push(tokio::spawn(async move {
                b1.send_control_cmd(0, &[CMD_REVOKE_ROUTE, 0, 0, 0, 0, 0, 0, 0, 1])
                    .await
                    .unwrap();
            }));
            futs.push(tokio::spawn(async move {
                b2.send_control_cmd(1, &[CMD_REVOKE_ROUTE, 0, 0, 0, 0, 0, 0, 0, 2])
                    .await
                    .unwrap();
            }));
        }
        for f in futs {
            f.await.unwrap();
        }
        for log in [&log1, &log2] {
            let mut nonces: Vec<u64> = log.lock().unwrap().iter().map(|(n, _)| *n).collect();
            nonces.sort_unstable();
            assert_eq!(nonces.len(), 6);
            for w in nonces.windows(2) {
                assert_eq!(w[1], w[0] + 1);
            }
        }

        // R08: cross-region outbound commands must encode has_final = 1 and distinct targets.
        let net = [0x13; 16];
        let p_a = PeerId([1; 32]);
        let p_b = PeerId([2; 32]);
        let p_c = PeerId([3; 32]);
        let t0 = 70_000u64;
        broker.upsert_allocation_on(0, net, p_a, 1, 120, None, false, t0).unwrap();
        broker.upsert_allocation_on(1, net, p_b, 2, 120, None, false, t0).unwrap();
        broker.upsert_allocation_on(1, net, p_c, 3, 120, None, false, t0).unwrap();
        broker.ensure_route(net, p_a, p_b, t0).await.unwrap();
        broker.ensure_route(net, p_a, p_c, t0).await.unwrap();
        let out_targets: Vec<Vec<u8>> = log1
            .lock()
            .unwrap()
            .iter()
            .filter(|(_, body)| body[0] == CMD_INSTALL_OUTBOUND_REGION)
            .map(|(_, body)| {
                let rlen = body[9] as usize;
                let flag = body[10 + rlen];
                assert_eq!(flag, 1, "outbound region must carry final_destination");
                body[11 + rlen..11 + rlen + 1 + 16 + 2].to_vec()
            })
            .collect();
        assert_eq!(out_targets.len(), 2);
        assert_ne!(out_targets[0], out_targets[1]);
    }

    #[test]
    fn r04_tcp_bridge_broker_rotates_ticket_after_paired_or_explicit_replace() {
        let broker = TcpBridgeBroker::new("127.0.0.1:4443".parse().unwrap(), [0x44; 32], 55).unwrap();
        let net = [0x14; 16];
        let a = PeerId([1; 32]);
        let b = PeerId([2; 32]);
        let t0 = 80_000u64;
        let p1 = broker.ensure_pair(net, a, b, t0).unwrap();
        // Same initiator retrying before peer fetches gets PendingPeer p1.
        let p1_retry = broker.ensure_pair(net, a, b, t0 + 1).unwrap();
        assert_eq!(p1_retry.pair_id_hex, p1.pair_id_hex);
        // Peer B fetches via list_pairs_for_peer -> transitions to Paired.
        let list_b = broker.list_pairs_for_peer(net, b, t0 + 1);
        assert_eq!(list_b.len(), 1);
        assert_eq!(list_b[0].pair_id_hex, p1.pair_id_hex);
        // Reconnect by A rotates to fresh p2.
        let p2 = broker.ensure_pair(net, a, b, t0 + 2).unwrap();
        assert_ne!(p2.pair_id_hex, p1.pair_id_hex);
        // Explicit replace mints p3 even while PendingPeer.
        let p2_id: [u8; 16] = hex::decode(&p2.pair_id_hex).unwrap().try_into().unwrap();
        let p3 = broker
            .ensure_pair_with_replace(net, a, b, Some(p2_id), t0 + 2)
            .unwrap();
        assert_ne!(p3.pair_id_hex, p2.pair_id_hex);
        // Consumed ticket is hidden from list_pairs_for_peer.
        let p3_id: [u8; 16] = hex::decode(&p3.pair_id_hex).unwrap().try_into().unwrap();
        broker.mark_pair_consumed(net, a, b, p3_id);
        assert!(broker.list_pairs_for_peer(net, b, t0 + 2).is_empty());
    }
}

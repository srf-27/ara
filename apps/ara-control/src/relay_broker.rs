//! Control-plane broker for `ara-relayd --dynamic`.
//! Tracks per-room UDP allocations and installs bound symmetric routes via `CMD_INSTALL_ROUTE_BOUND`.

use std::{
    collections::HashMap,
    fmt,
    net::SocketAddr,
    sync::Mutex,
    time::{Duration, SystemTime, UNIX_EPOCH},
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
const ROUTE_REFRESH_MARGIN_SECS: u64 = 15;
const ROUTE_BYTES_PER_SEC: u32 = 500_000_000;
const MAX_BROKER_ALLOCATIONS: usize = 1_024;
const MAX_ALLOCATIONS_PER_NETWORK: usize = 256;
const MAX_BROKER_ROUTES: usize = 2_048;
const MAX_ROUTES_PER_NETWORK: usize = 512;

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

#[derive(Default)]
struct BrokerInner {
    allocations: HashMap<([u8; 16], PeerId), AllocEntry>,
    routes: HashMap<([u8; 16], PeerId, PeerId), RouteEntry>,
    last_nonce: u64,
    relay_boot_ids: [Option<[u8; CTRL_BOOT_ID_LEN]>; 2],
}

pub struct RelayBroker {
    nodes: Vec<RelayNodeConfig>,
    inner: Mutex<BrokerInner>,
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
        Ok(Self {
            nodes,
            inner: Mutex::new(BrokerInner::default()),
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

    fn next_nonce(&self) -> u64 {
        let now_micros = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_micros() as u64;
        let mut guard = self.lock();
        let next = guard.last_nonce.max(now_micros).saturating_add(1).max(1);
        guard.last_nonce = next;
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
        let prev = guard.allocations.insert(
            (network_id, peer_id),
            AllocEntry {
                allocation_id,
                relay_idx: node_idx,
                expires_at_unix_secs: expires_at,
            },
        );
        if prev.is_some_and(|p| p.allocation_id != allocation_id || p.relay_idx != node_idx) {
            guard
                .routes
                .retain(|(nid, a, b), _| !(*nid == network_id && (*a == peer_id || *b == peer_id)));
        }
        Ok(expires_at)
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
        let entry = self.lock().routes.remove(&(network_id, low, high));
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

        // Renew existing same-region handles in place when allocations match so replay windows stay live.
        if let Some(mut existing) = renewable_existing
            && existing.relay_hops == 1
            && self
                .renew_one_way(existing.low_node, existing.low_half.tx_handle, ttl_ms)
                .await
                .is_ok()
            && self
                .renew_one_way(existing.high_node, existing.high_half.tx_handle, ttl_ms)
                .await
                .is_ok()
        {
            existing.expires_at_unix_secs = now.saturating_add(ttl_secs);
            let dto = self.dto_for(&existing, caller);
            self.lock().routes.insert(key, existing);
            return Ok(dto);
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
            let mut res = self
                .install_outbound_region(
                    low_alloc.relay_idx,
                    low_alloc.allocation_id,
                    &high_region,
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
        self.lock().routes.insert(key, entry);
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
        in_handle: u64,
        in_key: &[u8; 32],
        out_handle: u64,
        out_key: &[u8; 32],
    ) -> Result<(), ControlError> {
        let rb = dest_region.as_bytes();
        let mut body = Vec::with_capacity(1 + 8 + 1 + rb.len() + 1 + 8 + 32 + 8 + 32 + 4);
        body.push(CMD_INSTALL_OUTBOUND_REGION);
        body.extend_from_slice(&src_alloc.to_be_bytes());
        body.push(rb.len() as u8);
        body.extend_from_slice(rb);
        body.push(0); // has_final = None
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
        let node = &self.nodes[node_idx];
        let nonce = self.next_nonce();
        let nonce_bytes = nonce.to_be_bytes();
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
        Ok(())
    }
}

#[derive(Clone)]
struct TcpPairEntry {
    pair_id: [u8; 16],
    low_peer: PeerId,
    high_peer: PeerId,
    low_ticket: [u8; ara_relay::tcp_bridge::BRIDGE_TICKET_LEN],
    high_ticket: [u8; ara_relay::tcp_bridge::BRIDGE_TICKET_LEN],
    expires_at_unix_secs: u64,
}

type TcpPairKey = ([u8; 16], PeerId, PeerId);

/// Control-plane ticket broker for paired `ara-tcp-bridge --paired` fallback paths.
pub struct TcpBridgeBroker {
    bridge_addr: SocketAddr,
    ticket_key: [u8; 32],
    boot_id: u64,
    pairs: Mutex<HashMap<TcpPairKey, TcpPairEntry>>,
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
            ticket_key,
            boot_id,
            pairs: Mutex::new(HashMap::new()),
        })
    }

    pub fn bridge_addr(&self) -> SocketAddr {
        self.bridge_addr
    }

    pub fn ensure_pair(
        &self,
        network_id: [u8; 16],
        caller: PeerId,
        target: PeerId,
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
        let mut guard = self.pairs.lock().unwrap_or_else(|e| e.into_inner());
        guard.retain(|_, v| v.expires_at_unix_secs > now);
        if let Some(existing) = guard.get(&key)
            && existing.expires_at_unix_secs > now.saturating_add(5)
        {
            return Ok(self.dto_for(existing, caller));
        }
        let pair_id = random_bytes::<16>()?;
        let expires_at = now.saturating_add(TCP_BRIDGE_TICKET_TTL_SECS);
        let low_ticket = BridgeTicket::sign(
            &self.ticket_key,
            self.boot_id,
            TicketKind::BridgeTr,
            PairRole::SideA,
            pair_id,
            expires_at,
        )
        .map_err(ControlError::from_proto)?
        .encode();
        let high_ticket = BridgeTicket::sign(
            &self.ticket_key,
            self.boot_id,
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
        };
        let dto = self.dto_for(&entry, caller);
        guard.insert(key, entry);
        Ok(dto)
    }

    pub fn list_pairs_for_peer(
        &self,
        network_id: [u8; 16],
        peer_id: PeerId,
        now: u64,
    ) -> Vec<TcpBridgeTicketDto> {
        let mut guard = self.pairs.lock().unwrap_or_else(|e| e.into_inner());
        guard.retain(|_, v| v.expires_at_unix_secs > now);
        guard
            .iter()
            .filter(|((nid, a, b), _)| *nid == network_id && (*a == peer_id || *b == peer_id))
            .map(|(_, entry)| self.dto_for(entry, peer_id))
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

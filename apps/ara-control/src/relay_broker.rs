//! Control-plane broker for `ara-relayd --dynamic`.
//! Tracks per-room UDP allocations and installs symmetric bidirectional routes via `CMD_INSTALL_ROUTE`.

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

use crate::model::{ControlError, RelayRouteLeaseDto, random_bytes};

const CMD_INSTALL_ROUTE: u8 = 0x01;
const CTRL_REQ_DOMAIN: &[u8] = b"Ara-Relay-Ctrl-Req-v1\0";
const CTRL_RESP_DOMAIN: &[u8] = b"Ara-Relay-Ctrl-Resp-v1\0";
const CTRL_BOOT_ID_LEN: usize = 16;
const CTRL_NONCE_LEN: usize = 8;
const CTRL_MAC_LEN: usize = 16;
const UDP_CTRL_MAGIC_HANDLE: u64 = u64::from_be_bytes(*b"ARACTRL1");
const IO_TIMEOUT: Duration = Duration::from_secs(5);
const ALLOC_LEASE_SECS: u64 = 120;
const ROUTE_LEASE_SECS: u64 = 55;
const ROUTE_REFRESH_MARGIN_SECS: u64 = 10;
const ROUTE_BYTES_PER_SEC: u32 = 20_000_000;
const MAX_BROKER_ALLOCATIONS: usize = 1_024;
const MAX_BROKER_ROUTES: usize = 2_048;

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

#[derive(Clone, Copy)]
struct AllocEntry {
    allocation_id: u64,
    expires_at_unix_secs: u64,
}

#[derive(Clone)]
struct HalfRoute {
    tx_handle: u64,
    tx_key: [u8; 32],
    rx_handle: u64,
    rx_key: [u8; 32],
}

#[derive(Clone)]
struct RouteEntry {
    route_id: String,
    low_peer: PeerId,
    high_peer: PeerId,
    low_half: HalfRoute,
    high_half: HalfRoute,
    expires_at_unix_secs: u64,
}

#[derive(Default)]
struct BrokerInner {
    allocations: HashMap<([u8; 16], PeerId), AllocEntry>,
    routes: HashMap<([u8; 16], PeerId, PeerId), RouteEntry>,
    last_nonce: u64,
}

pub struct RelayBroker {
    cfg: RelayControlConfig,
    inner: Mutex<BrokerInner>,
}

impl RelayBroker {
    pub fn new(cfg: RelayControlConfig) -> Result<Self, ControlError> {
        if cfg.relay_udp_endpoint.port() == 0 {
            return Err(ControlError::bad_request(
                ErrorCode::InvalidFrame,
                "relay udp endpoint port must be non-zero",
            ));
        }
        if !cfg.control_addr.ip().is_loopback() {
            return Err(ControlError::bad_request(
                ErrorCode::Forbidden,
                "relay control address must be loopback",
            ));
        }
        Ok(Self {
            cfg,
            inner: Mutex::new(BrokerInner::default()),
        })
    }

    pub fn relay_udp_endpoint(&self) -> SocketAddr {
        self.cfg.relay_udp_endpoint
    }

    pub fn relay_id(&self) -> &str {
        &self.cfg.relay_id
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

    pub fn upsert_allocation(
        &self,
        network_id: [u8; 16],
        peer_id: PeerId,
        allocation_id: u64,
        ttl_secs: u64,
        now: u64,
    ) -> Result<u64, ControlError> {
        if allocation_id == 0 {
            return Err(ControlError::bad_request(
                ErrorCode::InvalidFrame,
                "allocation_id must be non-zero",
            ));
        }
        let ttl = ttl_secs.clamp(10, ALLOC_LEASE_SECS);
        let expires_at = now.saturating_add(ttl);
        let mut guard = self.lock();
        guard
            .allocations
            .retain(|_, v| v.expires_at_unix_secs > now);
        if guard.allocations.len() >= MAX_BROKER_ALLOCATIONS
            && !guard.allocations.contains_key(&(network_id, peer_id))
        {
            return Err(ControlError::busy(
                StatusCode::SERVICE_UNAVAILABLE,
                "relay allocation table full",
            ));
        }
        let prev = guard.allocations.insert(
            (network_id, peer_id),
            AllocEntry {
                allocation_id,
                expires_at_unix_secs: expires_at,
            },
        );
        if prev.is_some_and(|p| p.allocation_id != allocation_id) {
            guard
                .routes
                .retain(|(nid, a, b), _| !(*nid == network_id && (*a == peer_id || *b == peer_id)));
        }
        Ok(expires_at)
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

        let (low_alloc, high_alloc) = {
            let mut guard = self.lock();
            guard
                .allocations
                .retain(|_, v| v.expires_at_unix_secs > now);
            guard.routes.retain(|_, v| v.expires_at_unix_secs > now);
            if let Some(existing) = guard.routes.get(&key)
                && existing.expires_at_unix_secs > now.saturating_add(ROUTE_REFRESH_MARGIN_SECS)
            {
                return Ok(self.dto_for(existing, caller));
            }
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
            if low_alloc.allocation_id == high_alloc.allocation_id {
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
            (low_alloc, high_alloc)
        };

        let low_tx_h = random_handle()?;
        let high_rx_h = random_handle_distinct(&[low_tx_h])?;
        let high_tx_h = random_handle_distinct(&[low_tx_h, high_rx_h])?;
        let low_rx_h = random_handle_distinct(&[low_tx_h, high_rx_h, high_tx_h])?;
        let low_tx_k = random_bytes::<32>()?;
        let high_rx_k = random_bytes::<32>()?;
        let high_tx_k = random_bytes::<32>()?;
        let low_rx_k = random_bytes::<32>()?;
        let route_id = hex::encode(random_bytes::<8>()?);

        let ttl_secs = ROUTE_LEASE_SECS
            .min(low_alloc.expires_at_unix_secs.saturating_sub(now))
            .min(high_alloc.expires_at_unix_secs.saturating_sub(now))
            .max(1);
        let ttl_ms = ttl_secs.saturating_mul(1_000);

        self.install_one_way(
            low_alloc.allocation_id,
            high_alloc.allocation_id,
            low_tx_h,
            &low_tx_k,
            high_rx_h,
            &high_rx_k,
            ttl_ms,
        )
        .await?;
        self.install_one_way(
            high_alloc.allocation_id,
            low_alloc.allocation_id,
            high_tx_h,
            &high_tx_k,
            low_rx_h,
            &low_rx_k,
            ttl_ms,
        )
        .await?;

        let entry = RouteEntry {
            route_id,
            low_peer,
            high_peer,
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
        let dto = self.dto_for(&entry, caller);
        self.lock().routes.insert(key, entry);
        Ok(dto)
    }

    fn dto_for(&self, entry: &RouteEntry, caller: PeerId) -> RelayRouteLeaseDto {
        let (half, peer) = if caller == entry.low_peer {
            (&entry.low_half, entry.high_peer)
        } else {
            (&entry.high_half, entry.low_peer)
        };
        RelayRouteLeaseDto {
            route_id: entry.route_id.clone(),
            relay_id: self.cfg.relay_id.clone(),
            relay_udp_endpoint: self.cfg.relay_udp_endpoint,
            peer_id: hex::encode(peer.0),
            tx_handle: half.tx_handle,
            tx_key_hex: hex::encode(half.tx_key),
            rx_handle: half.rx_handle,
            rx_key_hex: hex::encode(half.rx_key),
            expires_at_unix_secs: entry.expires_at_unix_secs,
        }
    }

    #[expect(clippy::too_many_arguments)]
    async fn install_one_way(
        &self,
        src_alloc: u64,
        dst_alloc: u64,
        in_handle: u64,
        in_key: &[u8; 32],
        out_handle: u64,
        out_key: &[u8; 32],
        auth_ttl_ms: u64,
    ) -> Result<(), ControlError> {
        let mut body = Vec::with_capacity(1 + 8 + 8 + 8 + 32 + 8 + 32 + 4 + 8);
        body.push(CMD_INSTALL_ROUTE);
        body.extend_from_slice(&src_alloc.to_be_bytes());
        body.extend_from_slice(&dst_alloc.to_be_bytes());
        body.extend_from_slice(&in_handle.to_be_bytes());
        body.extend_from_slice(in_key);
        body.extend_from_slice(&out_handle.to_be_bytes());
        body.extend_from_slice(out_key);
        body.extend_from_slice(&ROUTE_BYTES_PER_SEC.to_be_bytes());
        body.extend_from_slice(&auth_ttl_ms.to_be_bytes());

        let nonce = self.next_nonce();
        let nonce_bytes = nonce.to_be_bytes();
        let mut stream = timeout(IO_TIMEOUT, TcpStream::connect(self.cfg.control_addr))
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
            &self.cfg.admin_key,
            &[CTRL_REQ_DOMAIN, &boot_id, &nonce_bytes, &body],
        );
        let frame_len = (CTRL_BOOT_ID_LEN + CTRL_NONCE_LEN + body.len() + CTRL_MAC_LEN) as u32;
        let mut out = Vec::with_capacity(4 + frame_len as usize);
        out.extend_from_slice(&frame_len.to_be_bytes());
        out.extend_from_slice(&boot_id);
        out.extend_from_slice(&nonce_bytes);
        out.extend_from_slice(&body);
        out.extend_from_slice(&mac);

        timeout(IO_TIMEOUT, stream.write_all(&out))
            .await
            .map_err(|_| ControlError::busy(StatusCode::BAD_GATEWAY, "relay control write failed"))?
            .map_err(|_| {
                ControlError::busy(StatusCode::BAD_GATEWAY, "relay control write error")
            })?;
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
            &self.cfg.admin_key,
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
        Ok(())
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

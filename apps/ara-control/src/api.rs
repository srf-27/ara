use std::{
    collections::HashSet,
    net::SocketAddr,
    num::NonZeroU32,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use ara_identity::{DeviceKey, verify_peer_signature};
use ara_proto::{
    ErrorCode, PeerId,
    passkey::{PASSKEY_KEY_ID_LEN, PASSKEY_LEGACY_SECRET_LEN, PASSKEY_SECRET_LEN},
    version::{CONTROL_API_RANGE, Component, ProtocolRange},
};
use axum::{
    Json, Router,
    body::Bytes,
    extract::{
        ConnectInfo, DefaultBodyLimit, FromRequestParts, MatchedPath, Path, Query, Request, State,
        rejection::JsonRejection,
    },
    http::{HeaderMap, HeaderValue, StatusCode, header, request::Parts},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{delete, get, post, put},
};
use governor::{DefaultKeyedRateLimiter, Quota, RateLimiter, clock::Clock as _};
use ipnet::IpNet;
use metrics::{counter, histogram};
use metrics_exporter_prometheus::PrometheusHandle;
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use tracing::{info, warn};
use zeroize::Zeroize;

use crate::{
    idempotency::{HEADER_IDEMPOTENCY_REPLAYED, extract_idempotency_key},
    model::{
        AclRuleDto, CandidateLeaseDto, ControlError, CreatePasskeyRequest, CreateRoomRequest,
        DeleteAclRuleRequest, DirectoryResponse, FileGrantEntryDto, FileGrantRequest,
        JoinRoomRequest, NetcheckResponse, PublishSnapshotRequest, RedeemPasskeyRequest,
        RegisterDeviceRequest, RelayDirectoryEntry, RelayHeartbeatRequest, RelayRouteLeaseDto,
        RequestRelayRouteRequest, RoomSummaryDto, RotateRoomCodeResponse, SnapshotEnvelopeDto,
        UpsertCandidatesRequest, UpsertRelayAllocationRequest, parse_hex_fixed, parse_network_id,
        parse_peer_id,
    },
    relay_broker::{AllocationProof, RelayBroker},
    store::{Clock, Store, system_clock},
    transport::Connection,
};

pub const HEADER_PEER_ID: &str = "x-ara-peer-id";
pub const HEADER_API_RANGE: &str = "x-ara-api-range";
pub const HEADER_COMPONENT: &str = "x-ara-component";
pub const HEADER_VERSION: &str = "x-ara-version";
pub const HEADER_POP_TS: &str = "x-ara-pop-ts";
pub const HEADER_POP_SIG: &str = "x-ara-pop-sig";
pub const CONTROL_POP_DOMAIN: &[u8] = b"Ara-Control-Pop-v1\0";
pub const CONTROL_NETCHECK_DOMAIN: &[u8] = b"Ara-Control-Netcheck-v1\0";
const MAX_POP_SKEW_SECS: u64 = 300;
const VERSION_PATH: &str = "/v1/version";
const MAX_CONTROL_BODY_BYTES: usize = 64 * 1024;
const LIMITER_HOUSEKEEPING_INTERVAL: u64 = 1_024;
const MAX_RATE_LIMIT_KEYS: usize = 65_536;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
const EARLY_REJECT_DRAIN_BYTES: usize = 4096;
const EARLY_REJECT_DRAIN_TIMEOUT: Duration = Duration::from_millis(50);
const SESSION_READY_PATH: &str = "/v1/session/ready";

#[derive(Debug, Clone)]
pub struct RateLimitConfig {
    pub api_per_second: NonZeroU32,
    pub api_burst: NonZeroU32,
    pub join_per_minute: NonZeroU32,
    pub join_burst: NonZeroU32,
}

impl Default for RateLimitConfig {
    fn default() -> Self {
        Self {
            api_per_second: NonZeroU32::new(60).expect("non-zero"),
            api_burst: NonZeroU32::new(120).expect("non-zero"),
            join_per_minute: NonZeroU32::new(10).expect("non-zero"),
            join_burst: NonZeroU32::new(5).expect("non-zero"),
        }
    }
}

pub struct ControlConfig {
    pub region: String,
    pub authority_key: Arc<DeviceKey>,
    pub hmac_secret: [u8; 32],
    pub rate_limit: RateLimitConfig,
    pub clock: Clock,
    pub prometheus: Option<PrometheusHandle>,
    /// Disposable fixtures only. Cannot be enabled by an HTTP client.
    pub isolated_development: bool,
    /// True only when the listener terminates TLS 1.3 HTTPS directly.
    pub public_https: bool,
    /// When true, registering a brand-new device requires an enrollment passkey.
    pub require_passkey: bool,
    /// Public base URL embedded in minted `arakey1_...` passkey tokens.
    pub public_url: Option<String>,
    /// Optional dynamic `ara-relayd` control broker.
    pub relay_broker: Option<Arc<RelayBroker>>,
    /// Optional paired TCP 443 bridge ticket broker.
    pub tcp_bridge_broker: Option<Arc<crate::relay_broker::TcpBridgeBroker>>,
}

impl ControlConfig {
    pub fn new(region: impl Into<String>, authority_key: DeviceKey, hmac_secret: [u8; 32]) -> Self {
        Self {
            region: region.into(),
            authority_key: Arc::new(authority_key),
            hmac_secret,
            rate_limit: RateLimitConfig::default(),
            clock: system_clock(),
            prometheus: None,
            isolated_development: false,
            public_https: false,
            require_passkey: false,
            public_url: None,
            relay_broker: None,
            tcp_bridge_broker: None,
        }
    }
}

#[derive(Clone)]
pub struct ControlState {
    inner: Arc<ControlInner>,
}

struct ControlInner {
    region: String,
    authority_key: Arc<DeviceKey>,
    hmac_secret: [u8; 32],
    store: Store,
    clock: Clock,
    api_limiter: Mutex<RateBuckets>,
    join_limiter: Mutex<RateBuckets>,
    isolated_development: bool,
    public_https: bool,
    require_passkey: bool,
    public_url: Option<String>,
    relay_broker: Option<Arc<RelayBroker>>,
    tcp_bridge_broker: Option<Arc<crate::relay_broker::TcpBridgeBroker>>,
    prometheus: Option<PrometheusHandle>,
    available_update: std::sync::RwLock<Option<String>>,
}

impl Drop for ControlInner {
    fn drop(&mut self) {
        self.hmac_secret.zeroize();
    }
}

struct RateBuckets {
    limiter: DefaultKeyedRateLimiter<Arc<str>>,
    keys: HashSet<Arc<str>>,
    checks: u64,
}

impl RateBuckets {
    fn new(quota: Quota) -> Self {
        Self {
            limiter: RateLimiter::keyed(quota),
            keys: HashSet::new(),
            checks: 0,
        }
    }

    fn check(&mut self, key: &str) -> Result<(), Duration> {
        self.checks = self.checks.wrapping_add(1);
        if self.checks.is_multiple_of(LIMITER_HOUSEKEEPING_INTERVAL) {
            self.limiter.retain_recent();
            // Governor holds the only other reference until it evicts a bucket.
            self.keys.retain(|k| Arc::strong_count(k) > 1);
            self.limiter.shrink_to_fit();
        }
        let key = if let Some(existing) = self.keys.get(key) {
            existing.clone()
        } else if self.keys.len() < MAX_RATE_LIMIT_KEYS - 1 {
            let key = Arc::<str>::from(key);
            self.keys.insert(key.clone());
            key
        } else {
            Arc::from("__overflow__")
        };
        self.limiter
            .check_key(&key)
            .map_err(|until| until.wait_time_from(self.limiter.clock().now()))
    }
}

impl ControlState {
    pub fn new(store: Store, cfg: ControlConfig) -> Self {
        let api_quota =
            Quota::per_second(cfg.rate_limit.api_per_second).allow_burst(cfg.rate_limit.api_burst);
        let join_quota = Quota::per_minute(cfg.rate_limit.join_per_minute)
            .allow_burst(cfg.rate_limit.join_burst);
        Self {
            inner: Arc::new(ControlInner {
                region: cfg.region,
                authority_key: cfg.authority_key,
                hmac_secret: cfg.hmac_secret,
                store,
                clock: cfg.clock,
                api_limiter: Mutex::new(RateBuckets::new(api_quota)),
                join_limiter: Mutex::new(RateBuckets::new(join_quota)),
                prometheus: cfg.prometheus,
                isolated_development: cfg.isolated_development,
                public_https: cfg.public_https,
                require_passkey: cfg.require_passkey,
                public_url: cfg.public_url,
                relay_broker: cfg.relay_broker,
                tcp_bridge_broker: cfg.tcp_bridge_broker,
                available_update: std::sync::RwLock::new(None),
            }),
        }
    }

    fn trust_direct_http(&self) -> bool {
        self.inner.isolated_development || self.inner.public_https
    }

    fn control_url(&self) -> String {
        self.inner
            .public_url
            .clone()
            .unwrap_or_else(|| "http://127.0.0.1:8080".to_owned())
    }

    pub fn set_available_update(&self, version: Option<String>) {
        *self
            .inner
            .available_update
            .write()
            .unwrap_or_else(|e| e.into_inner()) = version;
    }

    pub fn available_update(&self) -> Option<String> {
        self.inner
            .available_update
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub(crate) fn isolated_development(&self) -> bool {
        self.inner.isolated_development
    }

    pub fn now(&self) -> u64 {
        (self.inner.clock)()
    }

    pub fn authority_peer_id(&self) -> PeerId {
        self.inner.authority_key.peer_id()
    }

    pub async fn collect_idle_rooms(&self, ttl: u64) -> Result<usize, ControlError> {
        if ttl == 0 {
            return Ok(0);
        }
        let removed = self
            .inner
            .store
            .remove_expired_rooms(self.now().saturating_sub(ttl))
            .await?;
        if let Some(broker) = &self.inner.relay_broker {
            for id in &removed {
                broker.revoke_room_routes(*id).await;
            }
        }
        Ok(removed.len())
    }

    pub fn store(&self) -> &Store {
        &self.inner.store
    }

    fn check_rate_limit(&self, key: &str, is_join: bool) -> Result<(), Response> {
        let limiter = if is_join {
            &self.inner.join_limiter
        } else {
            &self.inner.api_limiter
        };
        let scope = if is_join { "room_join" } else { "api" };
        let result = limiter.lock().unwrap_or_else(|e| e.into_inner()).check(key);
        if let Err(wait) = result {
            counter!("ara_control_rate_limited_total", "scope" => scope).increment(1);
            let wait_secs = wait.as_secs().max(1);
            let mut resp = ControlError::busy(
                StatusCode::TOO_MANY_REQUESTS,
                "rate limit exceeded; back off before retrying",
            )
            .into_response();
            if let Ok(val) = HeaderValue::from_str(&wait_secs.to_string()) {
                resp.headers_mut().insert(header::RETRY_AFTER, val);
            }
            return Err(resp);
        }
        Ok(())
    }
}

pub fn build_router(state: ControlState) -> Router {
    let join_routes = Router::new()
        .route("/v1/rooms/join", post(join_room))
        .route("/v1/passkeys/redeem", post(redeem_passkey))
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            join_rate_limit_middleware,
        ));

    let v1_routes = Router::new()
        .route("/v1/devices", post(register_device).get(list_devices))
        .route("/v1/devices/{peer_id}", delete(revoke_device))
        .route(
            "/v1/passkeys",
            post(create_enrollment_passkey).get(list_enrollment_passkeys),
        )
        .route("/v1/passkeys/{key_id}", delete(revoke_enrollment_passkey))
        .route("/v1/rooms", post(create_room).get(list_rooms))
        .route(
            "/v1/rooms/{network_id}/relay-allocation",
            put(upsert_relay_allocation),
        )
        .route(
            "/v1/rooms/{network_id}/relay-routes",
            post(request_relay_route).get(list_relay_routes),
        )
        .route(
            "/v1/rooms/{network_id}/tcp-bridge-tickets",
            post(request_tcp_bridge_ticket).get(list_tcp_bridge_tickets),
        )
        .route("/v1/rooms/{network_id}", delete(delete_room))
        .route("/v1/rooms/{network_id}/leave", post(leave_room))
        .route(
            "/v1/rooms/{network_id}/room-code/rotate",
            post(rotate_room_code),
        )
        .route(SESSION_READY_PATH, get(session_ready))
        .route("/v1/rooms/{network_id}/snapshots", post(publish_snapshot))
        .route(
            "/v1/rooms/{network_id}/snapshots/latest",
            get(get_latest_snapshot),
        )
        .route(
            "/v1/rooms/{network_id}/snapshots/latest.pb",
            get(get_latest_snapshot_pb),
        )
        .route(
            "/v1/rooms/{network_id}/acl",
            put(set_acl_rule)
                .get(list_acl_rules)
                .delete(delete_acl_rule),
        )
        .route(
            "/v1/rooms/{network_id}/file-grants",
            put(set_file_grant).get(list_file_grants),
        )
        .route(
            "/v1/rooms/{network_id}/members/{peer_id}",
            delete(revoke_member),
        )
        .route(
            "/v1/rooms/{network_id}/candidates",
            put(upsert_candidates).get(list_candidates),
        )
        .route("/v1/directory", get(get_directory))
        .route(
            "/v1/directory/relays/{relay_id}/heartbeat",
            post(heartbeat_relay),
        )
        .merge(join_routes)
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            api_rate_limit_middleware,
        ));

    let metrics_route = Router::new()
        .route("/metrics", get(scrape_metrics))
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            metrics_rate_limit_middleware,
        ));

    let public_limited_routes = Router::new()
        .route(VERSION_PATH, get(version_info))
        .route("/v1/netcheck", get(netcheck))
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            public_rate_limit_middleware,
        ));

    Router::new()
        .route("/healthz", get(healthz))
        .route("/readyz", get(readyz))
        .merge(public_limited_routes)
        .merge(metrics_route)
        .merge(v1_routes)
        .layer(DefaultBodyLimit::max(MAX_CONTROL_BODY_BYTES))
        .layer(middleware::from_fn(version_compat_middleware))
        .layer(middleware::from_fn(timeout_middleware))
        .layer(middleware::from_fn(metrics_middleware))
        .layer(middleware::from_fn(session_no_store))
        .with_state(state)
}

#[test]
fn saturated_join_limit_preserves_existing_buckets_and_bounds_overflow() {
    let mut config = ControlConfig::new("test", DeviceKey::from_seed(&[1; 32]), [2; 32]);
    config.rate_limit.join_per_minute = NonZeroU32::MIN;
    config.rate_limit.join_burst = NonZeroU32::MIN;
    let state = ControlState::new(Store::Memory(crate::MemStore::new()), config);
    for i in 0..MAX_RATE_LIMIT_KEYS {
        state.check_rate_limit(&format!("conn:{i}"), true).unwrap();
    }
    for key in ["conn:0", "conn:new", "conn:another"] {
        assert_eq!(
            state.check_rate_limit(key, true).unwrap_err().status(),
            StatusCode::TOO_MANY_REQUESTS
        );
    }
    let buckets = state.inner.join_limiter.lock().unwrap();
    assert_eq!(buckets.limiter.len(), MAX_RATE_LIMIT_KEYS);
    assert_eq!(buckets.keys.len(), MAX_RATE_LIMIT_KEYS - 1);
}

#[test]
fn housekeeping_releases_idle_keys() {
    let mut buckets = RateBuckets::new(Quota::per_second(NonZeroU32::new(1000).unwrap()));
    buckets.check("ip:old").unwrap();
    std::thread::sleep(Duration::from_millis(5));
    buckets.checks = LIMITER_HOUSEKEEPING_INTERVAL - 1;
    buckets.check("ip:new").unwrap();
    assert_eq!(buckets.keys.len(), 1);
    assert!(buckets.keys.contains("ip:new"));
}

#[cfg(test)]
#[tokio::test]
async fn join_rate_limit_returns_429_without_tcp_reset_on_split_writes() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut config = ControlConfig::new("test", DeviceKey::from_seed(&[3; 32]), [4; 32]);
    config.isolated_development = true;
    let state = ControlState::new(Store::Memory(crate::MemStore::new()), config);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            build_router(state).into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await;
    });
    let body = br#"{"room_code":"000000"}"#;
    let headers = format!(
        "POST /v1/rooms/join HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
        body.len()
    );
    for i in 0..8 {
        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        stream.write_all(headers.as_bytes()).await.unwrap();
        stream.flush().await.unwrap();
        stream.write_all(body).await.unwrap();
        stream.flush().await.unwrap();
        let mut resp = Vec::new();
        stream.read_to_end(&mut resp).await.expect("no TCP reset");
        let text = String::from_utf8_lossy(&resp);
        if i < 5 {
            assert!(
                text.starts_with("HTTP/1.1 401 "),
                "request {i} expected 401, got {text:?}"
            );
        } else {
            let lower = text.to_ascii_lowercase();
            assert!(
                text.starts_with("HTTP/1.1 429 "),
                "request {i} expected 429, got {text:?}"
            );
            assert!(
                lower.contains("\r\nretry-after:"),
                "request {i} missing retry-after: {text:?}"
            );
            assert!(
                text.contains("\"error_code\":10"),
                "request {i} missing error_code 10: {text:?}"
            );
        }
    }
    server.abort();
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    let ha = blake3::hash(a);
    let hb = blake3::hash(b);
    bool::from(ha.as_bytes().ct_eq(hb.as_bytes()))
}

fn admin_token_matches(headers: &HeaderMap, env_key: &str) -> bool {
    let Ok(expected) = std::env::var(env_key) else {
        return false;
    };
    let expected = expected.trim();
    if expected.is_empty() {
        return false;
    }
    let Some(val) = headers.get(header::AUTHORIZATION) else {
        return false;
    };
    let Ok(raw) = val.to_str() else {
        return false;
    };
    let Some(token) = raw
        .strip_prefix("Bearer ")
        .or_else(|| raw.strip_prefix("bearer "))
    else {
        return false;
    };
    ct_eq(token.trim().as_bytes(), expected.as_bytes())
}

fn trusted_proxy_cidrs() -> Vec<IpNet> {
    std::env::var("ARA_CONTROL_TRUSTED_PROXY_CIDRS")
        .ok()
        .map(|raw| {
            raw.split(',')
                .filter_map(|s| s.trim().parse::<IpNet>().ok())
                .collect()
        })
        .unwrap_or_default()
}

fn resolved_client_ip(req: &Request) -> Option<std::net::IpAddr> {
    let peer_ip = req.extensions().get::<ConnectInfo<SocketAddr>>()?.0.ip();
    let cidrs = trusted_proxy_cidrs();
    if !cidrs.is_empty()
        && cidrs.iter().any(|c| c.contains(&peer_ip))
        && let Some(xff) = req
            .headers()
            .get("x-forwarded-for")
            .and_then(|v| v.to_str().ok())
    {
        let mut last_valid = None;
        for part in xff.split(',').rev() {
            if let Ok(ip) = part.trim().parse::<std::net::IpAddr>() {
                last_valid = Some(ip);
                if !cidrs.iter().any(|c| c.contains(&ip)) {
                    return Some(ip);
                }
            }
        }
        if let Some(ip) = last_valid {
            return Some(ip);
        }
    }
    Some(peer_ip)
}

fn rate_limit_socket_key(req: &Request) -> String {
    if let Some(ConnectInfo(connection)) = req.extensions().get::<ConnectInfo<Connection>>() {
        return format!("conn:{}", hex::encode(connection.peer_id().0));
    }
    resolved_client_ip(req)
        .map(|ip| format!("ip:{ip}"))
        .unwrap_or_else(|| "ip:local".to_owned())
}

async fn public_rate_limit_middleware(
    State(state): State<ControlState>,
    req: Request,
    next: Next,
) -> Response {
    let key = rate_limit_socket_key(&req);
    if let Err(resp) = state.check_rate_limit(&key, false) {
        return resp;
    }
    next.run(req).await
}

async fn metrics_rate_limit_middleware(
    State(state): State<ControlState>,
    req: Request,
    next: Next,
) -> Response {
    let key = rate_limit_socket_key(&req);
    if let Err(resp) = state.check_rate_limit(&key, false) {
        return resp;
    }
    if !admin_token_matches(req.headers(), "ARA_CONTROL_METRICS_TOKEN") {
        return ControlError::unauthenticated("metrics bearer token required").into_response();
    }
    next.run(req).await
}

async fn timeout_middleware(req: Request, next: Next) -> Response {
    match tokio::time::timeout(REQUEST_TIMEOUT, next.run(req)).await {
        Ok(resp) => resp,
        Err(_) => {
            ControlError::busy(StatusCode::GATEWAY_TIMEOUT, "request timed out").into_response()
        }
    }
}

/// Drain a small queued request body before returning an early HTTP error (429/401)
/// so HTTP/1.1 clients receive the status and `Retry-After` instead of TCP RST on close.
async fn drain_small_body(req: Request) {
    let _ = tokio::time::timeout(
        EARLY_REJECT_DRAIN_TIMEOUT,
        axum::body::to_bytes(req.into_body(), EARLY_REJECT_DRAIN_BYTES),
    )
    .await;
}

async fn api_rate_limit_middleware(
    State(state): State<ControlState>,
    req: Request,
    next: Next,
) -> Response {
    // Use the C1 identity or socket IP, never a caller-supplied header.
    let key = rate_limit_socket_key(&req);
    if let Err(resp) = state.check_rate_limit(&key, false) {
        drain_small_body(req).await;
        return resp;
    }
    if !state.trust_direct_http()
        && (req.extensions().get::<ConnectInfo<Connection>>().is_none()
            || req.headers().contains_key(HEADER_PEER_ID))
    {
        drain_small_body(req).await;
        return ControlError::unauthenticated("verified device connection required")
            .into_response();
    }
    next.run(req).await
}

async fn join_rate_limit_middleware(
    State(state): State<ControlState>,
    req: Request,
    next: Next,
) -> Response {
    let key = rate_limit_socket_key(&req);
    if let Err(resp) = state.check_rate_limit(&key, true) {
        warn!("room join rate limit triggered");
        drain_small_body(req).await;
        return resp;
    }
    next.run(req).await
}

async fn metrics_middleware(req: Request, next: Next) -> Response {
    let start = Instant::now();
    let route = req
        .extensions()
        .get::<MatchedPath>()
        .map(|p| p.as_str().to_owned())
        .unwrap_or_else(|| "unmatched".to_owned());
    let method: &'static str = match *req.method() {
        axum::http::Method::GET => "GET",
        axum::http::Method::POST => "POST",
        axum::http::Method::PUT => "PUT",
        axum::http::Method::DELETE => "DELETE",
        _ => "OTHER",
    };

    let resp = next.run(req).await;
    let status = resp.status().as_u16().to_string();
    counter!(
        "ara_control_requests_total",
        "method" => method,
        "route" => route.clone(),
        "status" => status
    )
    .increment(1);
    histogram!("ara_control_request_duration_seconds", "route" => route)
        .record(start.elapsed().as_secs_f64());
    resp
}

fn extract_optional_bearer(headers: &HeaderMap) -> Result<Option<[u8; 16]>, ControlError> {
    let Some(val) = headers.get(header::AUTHORIZATION) else {
        return Ok(None);
    };
    let raw = val
        .to_str()
        .map_err(|_| ControlError::unauthenticated("malformed authorization header"))?;
    let token_hex = raw
        .strip_prefix("Bearer ")
        .or_else(|| raw.strip_prefix("bearer "))
        .ok_or_else(|| ControlError::unauthenticated("bearer scheme required"))?;
    let bytes = parse_hex_fixed::<16>(
        token_hex,
        ControlError::unauthenticated("bearer token must be 16-byte hex"),
    )?;
    Ok(Some(bytes))
}

struct Credentials {
    headers: HeaderMap,
    connection: Option<Connection>,
}

impl FromRequestParts<ControlState> for Credentials {
    type Rejection = ControlError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &ControlState,
    ) -> Result<Self, ControlError> {
        let connection = if state.trust_direct_http() {
            None
        } else {
            let ConnectInfo(connection) = parts
                .extensions
                .get::<ConnectInfo<Connection>>()
                .ok_or_else(|| {
                    ControlError::unauthenticated("verified device connection required")
                })?;
            Some(connection.clone())
        };
        Ok(Self {
            headers: parts.headers.clone(),
            connection,
        })
    }
}

async fn authenticate_caller(
    state: &ControlState,
    credentials: &Credentials,
) -> Result<PeerId, ControlError> {
    // Recheck after body extraction: a slow request may outlive its membership.
    let peer_id = if let Some(connection) = &credentials.connection {
        connection
            .current()
            .await
            .map_err(ControlError::from_proto)?
    } else {
        let raw_peer = credentials
            .headers
            .get(HEADER_PEER_ID)
            .and_then(|v| v.to_str().ok())
            .ok_or_else(|| ControlError::unauthenticated("missing x-ara-peer-id header"))?;
        parse_peer_id(raw_peer)
            .map_err(|_| ControlError::unauthenticated("invalid x-ara-peer-id header"))?
    };
    let token = extract_optional_bearer(&credentials.headers)?
        .ok_or_else(|| ControlError::unauthenticated("missing bearer token"))?;
    state
        .inner
        .store
        .authenticate_device(peer_id, &token, &state.inner.hmac_secret)
        .await?;
    Ok(peer_id)
}

#[derive(Serialize)]
struct VersionBody {
    component: &'static str,
    version: &'static str,
    api_min: u32,
    api_max: u32,
    update_available: Option<String>,
}

async fn version_info(State(state): State<ControlState>) -> impl IntoResponse {
    Json(VersionBody {
        component: Component::Control.as_str(),
        version: env!("CARGO_PKG_VERSION"),
        api_min: CONTROL_API_RANGE.min,
        api_max: CONTROL_API_RANGE.max,
        update_available: state.available_update(),
    })
}

fn negotiated_api_version(headers: &HeaderMap) -> Result<u32, ControlError> {
    let Some(raw_hdr) = headers.get(HEADER_API_RANGE) else {
        return Ok(1);
    };
    let range = raw_hdr
        .to_str()
        .ok()
        .and_then(ProtocolRange::parse_header)
        .ok_or_else(|| {
            ControlError::bad_request(ErrorCode::InvalidFrame, "invalid x-ara-api-range header")
        })?;
    CONTROL_API_RANGE
        .negotiate_named("control_api", range)
        .map_err(|_| {
            ControlError::new(
                ErrorCode::UnsupportedVersion,
                StatusCode::UPGRADE_REQUIRED,
                "incompatible control_api version",
            )
        })
}

async fn ensure_acl_capable_client(
    state: &ControlState,
    headers: &HeaderMap,
    network_id: [u8; 16],
) -> Result<(), ControlError> {
    if negotiated_api_version(headers)? < 2
        && state
            .inner
            .store
            .room_has_network_denies(network_id)
            .await?
    {
        return Err(ControlError::new(
            ErrorCode::UnsupportedVersion,
            StatusCode::UPGRADE_REQUIRED,
            "client upgrade required to enforce room network ACLs",
        ));
    }
    Ok(())
}

async fn version_compat_middleware(req: Request, next: Next) -> Response {
    let path = req.uri().path();
    let check_api = path.starts_with("/v1/") && path != VERSION_PATH;
    if check_api && let Some(raw_hdr) = req.headers().get(HEADER_API_RANGE) {
        let Some(range) = raw_hdr.to_str().ok().and_then(ProtocolRange::parse_header) else {
            let mut resp = (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({
                    "error_code": ErrorCode::InvalidFrame as i32,
                    "message": "invalid x-ara-api-range header"
                })),
            )
                .into_response();
            attach_version_headers(&mut resp);
            return resp;
        };
        if let Err(err) = CONTROL_API_RANGE.negotiate_named("control_api", range) {
            let mut resp = (
                StatusCode::UPGRADE_REQUIRED,
                Json(serde_json::json!({
                    "error_code": ErrorCode::UnsupportedVersion as i32,
                    "message": err.to_string()
                })),
            )
                .into_response();
            attach_version_headers(&mut resp);
            return resp;
        }
    }
    let mut resp = next.run(req).await;
    attach_version_headers(&mut resp);
    resp
}

fn attach_version_headers(resp: &mut Response) {
    let headers = resp.headers_mut();
    headers.insert(
        HEADER_COMPONENT,
        HeaderValue::from_static(Component::Control.as_str()),
    );
    headers.insert(
        HEADER_VERSION,
        HeaderValue::from_static(env!("CARGO_PKG_VERSION")),
    );
    if let Ok(val) = HeaderValue::from_str(&CONTROL_API_RANGE.format_header()) {
        headers.insert(HEADER_API_RANGE, val);
    }
}

#[derive(Serialize)]
struct HealthBody {
    status: &'static str,
    region: String,
}

async fn healthz(State(state): State<ControlState>) -> impl IntoResponse {
    Json(HealthBody {
        status: "ok",
        region: state.inner.region.clone(),
    })
}

async fn readyz(State(state): State<ControlState>) -> Result<impl IntoResponse, ControlError> {
    if !state.trust_direct_http() {
        return Err(ControlError::busy(
            StatusCode::SERVICE_UNAVAILABLE,
            "verified transport required",
        ));
    }
    state.inner.store.health_check().await.map_err(|err| {
        warn!(error = %err.message, "control store health check failed");
        ControlError::busy(StatusCode::SERVICE_UNAVAILABLE, "control store unavailable")
    })?;
    Ok(Json(HealthBody {
        status: "ready",
        region: state.inner.region.clone(),
    }))
}

/// This is a peer-scoped diagnostic, not the public /readyz or a write probe.
async fn session_ready(
    State(state): State<ControlState>,
    credentials: Credentials,
) -> Result<impl IntoResponse, ControlError> {
    let unavailable = || {
        ControlError::busy(
            StatusCode::SERVICE_UNAVAILABLE,
            "session readiness unavailable",
        )
    };
    let (Some(connection), Store::Postgres(pg)) = (&credentials.connection, state.store()) else {
        return Err(unavailable());
    };
    if !connection.has_durable_floor_in(pg) {
        return Err(unavailable());
    }
    authenticate_caller(&state, &credentials).await?;
    pg.health_check().await.map_err(|_| unavailable())?;
    // Recheck expiry, membership and the durable floor after waiting for the DB.
    connection
        .current()
        .await
        .map_err(ControlError::from_proto)?;
    Ok(Json(serde_json::json!({"status":"session-ready"})))
}

pub(crate) async fn session_no_store(request: Request, next: Next) -> Response {
    let session_probe = request.uri().path() == SESSION_READY_PATH;
    let mut response = next.run(request).await;
    if session_probe {
        response
            .headers_mut()
            .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    }
    response
}

async fn scrape_metrics(State(state): State<ControlState>) -> Response {
    match &state.inner.prometheus {
        Some(handle) => (
            StatusCode::OK,
            [(
                header::CONTENT_TYPE,
                "text/plain; version=0.0.4; charset=utf-8",
            )],
            handle.render(),
        )
            .into_response(),
        None => (StatusCode::OK, "# prometheus recorder not installed\n").into_response(),
    }
}

fn replay_status(default: StatusCode, stored: Option<u16>) -> StatusCode {
    stored
        .and_then(|c| StatusCode::from_u16(c).ok())
        .unwrap_or(default)
}

fn with_replay_header(mut resp: Response, replayed: bool) -> Response {
    if replayed {
        resp.headers_mut().insert(
            HEADER_IDEMPOTENCY_REPLAYED,
            HeaderValue::from_static("true"),
        );
    }
    resp
}

fn verify_pop_headers(
    state: &ControlState,
    headers: &HeaderMap,
    peer_id: PeerId,
    method: &str,
    path: &str,
    body: &[u8],
    now: u64,
) -> Result<(), ControlError> {
    let ts_hdr = headers.get(HEADER_POP_TS);
    let sig_hdr = headers.get(HEADER_POP_SIG);
    if ts_hdr.is_none() && sig_hdr.is_none() {
        if state.inner.public_https {
            return Err(ControlError::unauthenticated(
                "Ed25519 proof-of-possession headers required",
            ));
        }
        return Ok(());
    }
    let ts_raw = ts_hdr
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| ControlError::unauthenticated("missing x-ara-pop-ts header"))?;
    let ts: u64 = ts_raw
        .trim()
        .parse()
        .map_err(|_| ControlError::unauthenticated("invalid x-ara-pop-ts header"))?;
    if now.abs_diff(ts) > MAX_POP_SKEW_SECS {
        return Err(ControlError::expired(
            "proof-of-possession timestamp expired",
        ));
    }
    let sig_raw = sig_hdr
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| ControlError::unauthenticated("missing x-ara-pop-sig header"))?;
    let sig = parse_hex_fixed::<64>(
        sig_raw,
        ControlError::unauthenticated("x-ara-pop-sig must be 64-byte hex"),
    )?;
    let body_hash = blake3::hash(body);
    let msg = format!("{method}\n{path}\n{ts}\n{}", body_hash.to_hex());
    verify_peer_signature(peer_id, CONTROL_POP_DOMAIN, msg.as_bytes(), &sig)
        .map_err(|_| ControlError::unauthenticated("invalid Ed25519 proof-of-possession signature"))
}

async fn register_device(
    State(state): State<ControlState>,
    credentials: Credentials,
    body_bytes: Bytes,
) -> Result<Response, ControlError> {
    let req: RegisterDeviceRequest = serde_json::from_slice(&body_bytes).map_err(|_| {
        ControlError::bad_request(ErrorCode::InvalidFrame, "invalid register device request")
    })?;
    let idem_key = extract_idempotency_key(&credentials.headers)?;
    let peer_id = parse_peer_id(&req.peer_id)?;
    let now = state.now();
    verify_pop_headers(
        &state,
        &credentials.headers,
        peer_id,
        "POST",
        "/v1/devices",
        &body_bytes,
        now,
    )?;
    if let Some(connection) = &credentials.connection {
        connection
            .registration(peer_id)
            .await
            .map_err(ControlError::from_proto)?;
    }
    let presented = extract_optional_bearer(&credentials.headers)?;
    let enrollment_secret = req
        .passkey_secret_hex
        .as_deref()
        .map(parse_passkey_secret_hex)
        .transpose()?;
    let outcome = state
        .inner
        .store
        .register_device_with_passkey(
            peer_id,
            &req.display_name,
            presented.as_ref().map(|t| &t[..]),
            state.inner.require_passkey,
            enrollment_secret.as_ref().map(|s| &s[..]),
            state.authority_peer_id(),
            &state.inner.hmac_secret,
            now,
            idem_key.as_ref(),
        )
        .await?;
    if !outcome.replayed {
        info!(peer_id = %outcome.value.peer_id, region = %state.inner.region, "device registered");
    }
    Ok(with_replay_header(
        (
            replay_status(StatusCode::CREATED, outcome.status_code),
            Json(outcome.value),
        )
            .into_response(),
        outcome.replayed,
    ))
}

async fn create_room(
    State(state): State<ControlState>,
    credentials: Credentials,
    Json(req): Json<CreateRoomRequest>,
) -> Result<Response, ControlError> {
    let idem_key = extract_idempotency_key(&credentials.headers)?;
    let caller = authenticate_caller(&state, &credentials).await?;
    let now = state.now();
    let outcome = state
        .inner
        .store
        .create_room_idempotent(
            caller,
            req,
            &state.inner.authority_key,
            &state.inner.hmac_secret,
            now,
            idem_key.as_ref(),
        )
        .await?;
    if !outcome.replayed {
        counter!("ara_control_snapshots_published_total").increment(1);
        // Security invariant: room_code is intentionally omitted from structured logs.
        info!(
            network_id = %outcome.value.network_id,
            owner_peer_id = %hex::encode(caller.0),
            version = outcome.value.snapshot.version,
            "room created"
        );
    }
    Ok(with_replay_header(
        (
            replay_status(StatusCode::CREATED, outcome.status_code),
            Json(outcome.value),
        )
            .into_response(),
        outcome.replayed,
    ))
}

async fn join_room(
    State(state): State<ControlState>,
    credentials: Credentials,
    body: Result<Json<JoinRoomRequest>, JsonRejection>,
) -> Result<Response, ControlError> {
    // Axum's default rejection response logs and echoes deserializer input on TRACE.
    let Json(req) = body.map_err(|err| {
        ControlError::new(
            ErrorCode::InvalidFrame,
            err.status(),
            "invalid room join request",
        )
    })?;
    let idem_key = extract_idempotency_key(&credentials.headers)?;
    let caller = authenticate_caller(&state, &credentials).await?;
    // Bound connections already paid the peer quota in join_rate_limit_middleware.
    if credentials.connection.is_none()
        && let Err(resp) = state.check_rate_limit(&format!("peer:{}", hex::encode(caller.0)), true)
    {
        warn!("authenticated peer room join rate limit triggered");
        return Ok(resp);
    }
    let now = state.now();
    if negotiated_api_version(&credentials.headers)? < 2
        && state
            .inner
            .store
            .room_code_has_network_denies(&req.room_code, &state.inner.hmac_secret)
            .await?
    {
        return Err(ControlError::new(
            ErrorCode::UnsupportedVersion,
            StatusCode::UPGRADE_REQUIRED,
            "client upgrade required to enforce room network ACLs",
        ));
    }
    // Security invariant: `req.room_code` implements redacted Debug/Display and is never logged.
    let outcome = state
        .inner
        .store
        .join_room_idempotent(
            caller,
            &req.room_code,
            &state.inner.authority_key,
            &state.inner.hmac_secret,
            now,
            idem_key.as_ref(),
        )
        .await
        .inspect_err(|err| {
            warn!(
                peer_id = %hex::encode(caller.0),
                code = %err.code,
                "room join rejected"
            );
        })?;
    if !outcome.replayed {
        counter!("ara_control_snapshots_published_total").increment(1);
        info!(
            network_id = %outcome.value.network_id,
            peer_id = %hex::encode(caller.0),
            virtual_ip = %outcome.value.virtual_ip,
            version = outcome.value.snapshot.version,
            "member joined room"
        );
    }
    Ok(with_replay_header(
        (
            replay_status(StatusCode::OK, outcome.status_code),
            Json(outcome.value),
        )
            .into_response(),
        outcome.replayed,
    ))
}

async fn publish_snapshot(
    State(state): State<ControlState>,
    credentials: Credentials,
    Path(network_id_hex): Path<String>,
    body: Option<Json<PublishSnapshotRequest>>,
) -> Result<Response, ControlError> {
    let idem_key = extract_idempotency_key(&credentials.headers)?;
    let caller = authenticate_caller(&state, &credentials).await?;
    let network_id = parse_network_id(&network_id_hex)?;
    let req = body.map(|Json(r)| r).unwrap_or_default();
    let now = state.now();
    let outcome = state
        .inner
        .store
        .publish_snapshot_envelope_idempotent(
            caller,
            network_id,
            req,
            &state.inner.authority_key,
            now,
            idem_key.as_ref(),
        )
        .await?;
    if !outcome.replayed {
        counter!("ara_control_snapshots_published_total").increment(1);
    }
    Ok(with_replay_header(
        (
            replay_status(StatusCode::OK, outcome.status_code),
            Json(outcome.value),
        )
            .into_response(),
        outcome.replayed,
    ))
}

async fn get_latest_snapshot(
    State(state): State<ControlState>,
    credentials: Credentials,
    Path(network_id_hex): Path<String>,
) -> Result<Json<SnapshotEnvelopeDto>, ControlError> {
    let caller = authenticate_caller(&state, &credentials).await?;
    let network_id = parse_network_id(&network_id_hex)?;
    ensure_acl_capable_client(&state, &credentials.headers, network_id).await?;
    let now = state.now();
    let published = state
        .inner
        .store
        .get_latest_snapshot(caller, network_id, &state.inner.authority_key, now)
        .await?;
    Ok(Json(SnapshotEnvelopeDto::from_published(
        &published,
        state.authority_peer_id(),
    )))
}

async fn get_latest_snapshot_pb(
    State(state): State<ControlState>,
    credentials: Credentials,
    Path(network_id_hex): Path<String>,
) -> Result<Response, ControlError> {
    let caller = authenticate_caller(&state, &credentials).await?;
    let network_id = parse_network_id(&network_id_hex)?;
    ensure_acl_capable_client(&state, &credentials.headers, network_id).await?;
    let now = state.now();
    let published = state
        .inner
        .store
        .get_latest_snapshot(caller, network_id, &state.inner.authority_key, now)
        .await?;
    Ok((
        StatusCode::OK,
        [(header::CONTENT_TYPE, "application/octet-stream")],
        published.encoded_frame,
    )
        .into_response())
}

async fn set_acl_rule(
    State(state): State<ControlState>,
    credentials: Credentials,
    Path(network_id_hex): Path<String>,
    Json(rule): Json<AclRuleDto>,
) -> Result<Response, ControlError> {
    let idem_key = extract_idempotency_key(&credentials.headers)?;
    let caller = authenticate_caller(&state, &credentials).await?;
    let network_id = parse_network_id(&network_id_hex)?;
    let now = state.now();
    let outcome = state
        .inner
        .store
        .set_acl_rule_idempotent(
            caller,
            network_id,
            rule.clone(),
            &state.inner.authority_key,
            now,
            idem_key.as_ref(),
        )
        .await?;
    if !rule.allow_network
        && let (Ok(src), Ok(dst)) = (
            parse_peer_id(&rule.src_peer_id),
            parse_peer_id(&rule.dst_peer_id),
        )
    {
        if let Some(broker) = &state.inner.relay_broker {
            broker.revoke_pair_route(network_id, src, dst).await;
        }
        if let Some(tcp_broker) = &state.inner.tcp_bridge_broker {
            tcp_broker.revoke_pair(network_id, src, dst);
        }
    }
    Ok(with_replay_header(
        replay_status(StatusCode::NO_CONTENT, outcome.status_code).into_response(),
        outcome.replayed,
    ))
}

async fn list_acl_rules(
    State(state): State<ControlState>,
    credentials: Credentials,
    Path(network_id_hex): Path<String>,
) -> Result<Json<Vec<AclRuleDto>>, ControlError> {
    let caller = authenticate_caller(&state, &credentials).await?;
    let network_id = parse_network_id(&network_id_hex)?;
    let rules = state.inner.store.list_acl_rules(caller, network_id).await?;
    Ok(Json(rules))
}

async fn set_file_grant(
    State(state): State<ControlState>,
    credentials: Credentials,
    Path(network_id_hex): Path<String>,
    Json(req): Json<FileGrantRequest>,
) -> Result<Response, ControlError> {
    let idem_key = extract_idempotency_key(&credentials.headers)?;
    let caller = authenticate_caller(&state, &credentials).await?;
    let network_id = parse_network_id(&network_id_hex)?;
    let now = state.now();
    let outcome = state
        .inner
        .store
        .set_file_grant_envelope_idempotent(
            caller,
            network_id,
            req,
            &state.inner.authority_key,
            now,
            idem_key.as_ref(),
        )
        .await?;
    if !outcome.replayed {
        counter!("ara_control_snapshots_published_total").increment(1);
    }
    Ok(with_replay_header(
        (
            replay_status(StatusCode::OK, outcome.status_code),
            Json(outcome.value),
        )
            .into_response(),
        outcome.replayed,
    ))
}

async fn revoke_member(
    State(state): State<ControlState>,
    credentials: Credentials,
    Path((network_id_hex, target_peer_hex)): Path<(String, String)>,
) -> Result<Response, ControlError> {
    let idem_key = extract_idempotency_key(&credentials.headers)?;
    let caller = authenticate_caller(&state, &credentials).await?;
    let network_id = parse_network_id(&network_id_hex)?;
    let target = parse_peer_id(&target_peer_hex)?;
    let now = state.now();
    let outcome = state
        .inner
        .store
        .revoke_member_envelope_idempotent(
            caller,
            network_id,
            target,
            &state.inner.authority_key,
            now,
            idem_key.as_ref(),
        )
        .await?;
    if !outcome.replayed {
        counter!("ara_control_snapshots_published_total").increment(1);
    }
    if let Some(broker) = &state.inner.relay_broker {
        broker.revoke_peer_routes(network_id, target).await;
    }
    Ok(with_replay_header(
        (
            replay_status(StatusCode::OK, outcome.status_code),
            Json(outcome.value),
        )
            .into_response(),
        outcome.replayed,
    ))
}

async fn upsert_candidates(
    State(state): State<ControlState>,
    credentials: Credentials,
    Path(network_id_hex): Path<String>,
    Json(req): Json<UpsertCandidatesRequest>,
) -> Result<Response, ControlError> {
    let idem_key = extract_idempotency_key(&credentials.headers)?;
    let caller = authenticate_caller(&state, &credentials).await?;
    let network_id = parse_network_id(&network_id_hex)?;
    ensure_acl_capable_client(&state, &credentials.headers, network_id).await?;
    let now = state.now();
    let outcome = state
        .inner
        .store
        .upsert_candidates_idempotent(caller, network_id, req, now, idem_key.as_ref())
        .await?;
    Ok(with_replay_header(
        (
            replay_status(StatusCode::OK, outcome.status_code),
            Json(outcome.value),
        )
            .into_response(),
        outcome.replayed,
    ))
}

async fn list_candidates(
    State(state): State<ControlState>,
    credentials: Credentials,
    Path(network_id_hex): Path<String>,
) -> Result<Json<Vec<CandidateLeaseDto>>, ControlError> {
    let caller = authenticate_caller(&state, &credentials).await?;
    let network_id = parse_network_id(&network_id_hex)?;
    ensure_acl_capable_client(&state, &credentials.headers, network_id).await?;
    let now = state.now();
    let list = state
        .inner
        .store
        .list_candidates(caller, network_id, now)
        .await?;
    Ok(Json(list))
}

async fn get_directory(
    State(state): State<ControlState>,
    credentials: Credentials,
) -> Result<Json<DirectoryResponse>, ControlError> {
    let _caller = authenticate_caller(&state, &credentials).await?;
    let now = state.now();
    let dir = state
        .inner
        .store
        .get_directory(&state.inner.region, state.authority_peer_id(), now)
        .await?;
    if dir.ingresses.is_empty() && dir.relays.is_empty() {
        tracing::debug!(error_code = ?ErrorCode::NotFound, "directory queried while empty");
    }
    Ok(Json(dir))
}

async fn list_devices(
    State(state): State<ControlState>,
    credentials: Credentials,
) -> Result<Json<Vec<crate::model::DeviceSummaryDto>>, ControlError> {
    require_admin(&state, &credentials.headers)?;
    Ok(Json(state.inner.store.list_devices().await?))
}

async fn revoke_device(
    State(state): State<ControlState>,
    credentials: Credentials,
    Path(target_peer_hex): Path<String>,
) -> Result<StatusCode, ControlError> {
    let target = parse_peer_id(&target_peer_hex)?;
    let is_admin = state.inner.isolated_development
        || admin_token_matches(&credentials.headers, "ARA_CONTROL_ADMIN_TOKEN");
    if !is_admin {
        let caller = authenticate_caller(&state, &credentials).await?;
        if caller != target {
            return Err(ControlError::forbidden(
                "admin token or self identity required to revoke device",
            ));
        }
    }
    let now = state.now();
    let bumped = state
        .inner
        .store
        .revoke_device(target, &state.inner.authority_key, now)
        .await?;
    if bumped > 0 {
        counter!("ara_control_snapshots_published_total").increment(bumped);
    }
    if let Some(broker) = &state.inner.relay_broker {
        broker.revoke_device_routes(target).await;
    }
    Ok(StatusCode::NO_CONTENT)
}

async fn list_rooms(
    State(state): State<ControlState>,
    credentials: Credentials,
) -> Result<Json<Vec<RoomSummaryDto>>, ControlError> {
    let caller = authenticate_caller(&state, &credentials).await?;
    let rooms = state.inner.store.list_rooms(caller).await?;
    Ok(Json(rooms))
}

async fn leave_room(
    State(state): State<ControlState>,
    credentials: Credentials,
    Path(network_id_hex): Path<String>,
) -> Result<Response, ControlError> {
    let caller = authenticate_caller(&state, &credentials).await?;
    let network_id = parse_network_id(&network_id_hex)?;
    let now = state.now();
    let resp = state
        .inner
        .store
        .leave_room(caller, network_id, &state.inner.authority_key, now)
        .await?;
    if let Some(broker) = &state.inner.relay_broker {
        broker.revoke_peer_routes(network_id, caller).await;
    }
    match resp {
        Some(dto) => {
            counter!("ara_control_snapshots_published_total").increment(1);
            Ok(Json(dto).into_response())
        }
        None => Ok(StatusCode::NO_CONTENT.into_response()),
    }
}

async fn delete_room(
    State(state): State<ControlState>,
    credentials: Credentials,
    Path(network_id_hex): Path<String>,
) -> Result<StatusCode, ControlError> {
    let caller = authenticate_caller(&state, &credentials).await?;
    let network_id = parse_network_id(&network_id_hex)?;
    state.inner.store.delete_room(caller, network_id).await?;
    if let Some(broker) = &state.inner.relay_broker {
        broker.revoke_room_routes(network_id).await;
    }
    Ok(StatusCode::NO_CONTENT)
}

async fn rotate_room_code(
    State(state): State<ControlState>,
    credentials: Credentials,
    Path(network_id_hex): Path<String>,
) -> Result<Json<RotateRoomCodeResponse>, ControlError> {
    let caller = authenticate_caller(&state, &credentials).await?;
    let network_id = parse_network_id(&network_id_hex)?;
    let now = state.now();
    let resp = state
        .inner
        .store
        .rotate_room_code(caller, network_id, &state.inner.hmac_secret, now)
        .await?;
    Ok(Json(resp))
}

async fn delete_acl_rule(
    State(state): State<ControlState>,
    credentials: Credentials,
    Path(network_id_hex): Path<String>,
    Json(req): Json<DeleteAclRuleRequest>,
) -> Result<StatusCode, ControlError> {
    let caller = authenticate_caller(&state, &credentials).await?;
    let network_id = parse_network_id(&network_id_hex)?;
    state
        .inner
        .store
        .delete_acl_rule(
            caller,
            network_id,
            req,
            &state.inner.authority_key,
            state.now(),
        )
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn list_file_grants(
    State(state): State<ControlState>,
    credentials: Credentials,
    Path(network_id_hex): Path<String>,
) -> Result<Json<Vec<FileGrantEntryDto>>, ControlError> {
    let caller = authenticate_caller(&state, &credentials).await?;
    let network_id = parse_network_id(&network_id_hex)?;
    let grants = state
        .inner
        .store
        .list_file_grants(caller, network_id)
        .await?;
    Ok(Json(grants))
}

async fn heartbeat_relay(
    State(state): State<ControlState>,
    credentials: Credentials,
    Path(relay_id): Path<String>,
    Json(req): Json<RelayHeartbeatRequest>,
) -> Result<Json<RelayDirectoryEntry>, ControlError> {
    let is_admin = state.inner.isolated_development
        || admin_token_matches(&credentials.headers, "ARA_CONTROL_ADMIN_TOKEN");
    if !is_admin {
        return Err(ControlError::unauthenticated("admin bearer token required"));
    }
    let now = state.now();
    let entry = state
        .inner
        .store
        .heartbeat_relay(&relay_id, req, now)
        .await?;
    Ok(Json(entry))
}

fn require_admin(state: &ControlState, headers: &HeaderMap) -> Result<(), ControlError> {
    if state.inner.isolated_development || admin_token_matches(headers, "ARA_CONTROL_ADMIN_TOKEN") {
        Ok(())
    } else {
        Err(ControlError::unauthenticated("admin bearer token required"))
    }
}

fn parse_passkey_id(raw: &str) -> Result<[u8; PASSKEY_KEY_ID_LEN], ControlError> {
    parse_hex_fixed::<PASSKEY_KEY_ID_LEN>(
        raw,
        ControlError::bad_request(ErrorCode::InvalidLength, "key_id must be 8-byte hex"),
    )
}

fn parse_passkey_secret_hex(raw: &str) -> Result<Vec<u8>, ControlError> {
    let bytes = hex::decode(raw.trim()).map_err(|_| {
        ControlError::bad_request(
            ErrorCode::InvalidLength,
            "passkey_secret_hex must be 16- or 24-byte hex",
        )
    })?;
    if !matches!(bytes.len(), PASSKEY_SECRET_LEN | PASSKEY_LEGACY_SECRET_LEN) {
        return Err(ControlError::bad_request(
            ErrorCode::InvalidLength,
            "passkey_secret_hex must be 16- or 24-byte hex",
        ));
    }
    Ok(bytes)
}

#[derive(Deserialize)]
struct NetcheckQuery {
    challenge: Option<String>,
}

async fn netcheck(
    State(state): State<ControlState>,
    Query(query): Query<NetcheckQuery>,
    req: Request,
) -> Result<Json<NetcheckResponse>, ControlError> {
    let observed_ip = resolved_client_ip(&req)
        .map(|ip| ip.to_string())
        .unwrap_or_else(|| "127.0.0.1".to_owned());
    let (challenge, challenge_sig_hex) = match query.challenge.as_deref().map(str::trim) {
        Some(raw) if !raw.is_empty() => {
            let bytes = parse_hex_fixed::<16>(
                raw,
                ControlError::bad_request(
                    ErrorCode::InvalidLength,
                    "challenge must be 16-byte hex (32 hex chars)",
                ),
            )?;
            let sig = state
                .inner
                .authority_key
                .sign_domain_message(CONTROL_NETCHECK_DOMAIN, &bytes);
            (Some(hex::encode(bytes)), Some(hex::encode(sig)))
        }
        _ => (None, None),
    };
    Ok(Json(NetcheckResponse {
        region: state.inner.region.clone(),
        authority_peer_id: hex::encode(state.authority_peer_id().0),
        observed_ip,
        public_https: state.inner.public_https,
        relay_udp_endpoint: state
            .inner
            .relay_broker
            .as_ref()
            .map(|b| b.relay_udp_endpoint().to_string()),
        peer_relay_udp_endpoint: state
            .inner
            .relay_broker
            .as_ref()
            .and_then(|b| b.peer_relay_udp_endpoint())
            .map(|a| a.to_string()),
        tcp_bridge_addr: state
            .inner
            .tcp_bridge_broker
            .as_ref()
            .map(|b| b.bridge_addr().to_string()),
        server_time_unix_secs: state.now(),
        challenge,
        challenge_sig_hex,
    }))
}

async fn create_enrollment_passkey(
    State(state): State<ControlState>,
    credentials: Credentials,
    Json(req): Json<CreatePasskeyRequest>,
) -> Result<impl IntoResponse, ControlError> {
    require_admin(&state, &credentials.headers)?;
    let created = state
        .inner
        .store
        .create_passkey(
            None,
            None,
            req,
            &state.control_url(),
            state.authority_peer_id(),
            &state.inner.hmac_secret,
            state.now(),
        )
        .await?;
    info!(
        key_id = %created.key_id,
        kind = "enrollment",
        "passkey created"
    );
    Ok((StatusCode::CREATED, Json(created)))
}

async fn list_enrollment_passkeys(
    State(state): State<ControlState>,
    credentials: Credentials,
) -> Result<Json<Vec<crate::model::PasskeySummaryDto>>, ControlError> {
    require_admin(&state, &credentials.headers)?;
    Ok(Json(state.inner.store.list_passkeys(None, None).await?))
}

async fn revoke_enrollment_passkey(
    State(state): State<ControlState>,
    credentials: Credentials,
    Path(key_id_hex): Path<String>,
) -> Result<Response, ControlError> {
    require_admin(&state, &credentials.headers)?;
    let key_id = parse_passkey_id(&key_id_hex)?;
    let outcome = state
        .inner
        .store
        .revoke_passkey(None, None, key_id, &state.inner.authority_key, state.now())
        .await?;
    if outcome.snapshots_bumped > 0 {
        counter!("ara_control_snapshots_published_total").increment(outcome.snapshots_bumped);
    }
    if let Some(broker) = &state.inner.relay_broker {
        for peer_id in &outcome.revoked_peers {
            broker.revoke_device_routes(*peer_id).await;
        }
    }
    let mut resp = StatusCode::NO_CONTENT.into_response();
    if outcome.untracked_redemptions > 0 {
        warn!(
            key_id = %key_id_hex,
            untracked_redemptions = outcome.untracked_redemptions,
            "revoked passkey has untracked pre-0008 redemptions; inspect via `ara-control device list --legacy-untracked` and revoke affected devices via `ara-control device revoke`"
        );
        if let Ok(val) = HeaderValue::from_str(&outcome.untracked_redemptions.to_string()) {
            resp.headers_mut()
                .insert("x-ara-untracked-redemptions", val);
        }
    }
    Ok(resp)
}

async fn redeem_passkey(
    State(state): State<ControlState>,
    credentials: Credentials,
    body_bytes: Bytes,
) -> Result<Response, ControlError> {
    let req: RedeemPasskeyRequest = serde_json::from_slice(&body_bytes).map_err(|_| {
        ControlError::bad_request(ErrorCode::InvalidFrame, "invalid passkey redeem request")
    })?;
    let api_ver = negotiated_api_version(&credentials.headers)?;
    let peer_id = parse_peer_id(&req.peer_id)?;
    let now = state.now();
    verify_pop_headers(
        &state,
        &credentials.headers,
        peer_id,
        "POST",
        "/v1/passkeys/redeem",
        &body_bytes,
        now,
    )?;
    if let Some(connection) = &credentials.connection {
        connection
            .registration(peer_id)
            .await
            .map_err(ControlError::from_proto)?;
    }
    let secret = parse_passkey_secret_hex(&req.passkey_secret_hex)?;
    let presented = extract_optional_bearer(&credentials.headers)?;
    let restrict_new = state.inner.require_passkey;
    let resp = state
        .inner
        .store
        .redeem_passkey_with_policy(
            peer_id,
            &req.display_name,
            presented.as_ref().map(|t| &t[..]),
            &secret,
            &state.inner.authority_key,
            &state.inner.hmac_secret,
            restrict_new,
            now,
        )
        .await?;
    if api_ver < 2
        && let Some(ref room) = resp.room
        && state
            .inner
            .store
            .room_has_network_denies(parse_network_id(&room.network_id)?)
            .await?
    {
        return Err(ControlError::new(
            ErrorCode::UnsupportedVersion,
            StatusCode::UPGRADE_REQUIRED,
            "client upgrade required to enforce room network ACLs",
        ));
    }
    if resp.room.is_some() {
        counter!("ara_control_snapshots_published_total").increment(1);
    }
    info!(peer_id = %resp.peer_id, kind = %resp.kind, "passkey redeemed");
    Ok((StatusCode::OK, Json(resp)).into_response())
}

fn is_acl_blocked(rules: &[AclRuleDto], a_hex: &str, b_hex: &str) -> bool {
    rules.iter().any(|r| {
        !r.allow_network
            && ((r.src_peer_id == a_hex && r.dst_peer_id == b_hex)
                || (r.src_peer_id == b_hex && r.dst_peer_id == a_hex))
    })
}

async fn upsert_relay_allocation(
    State(state): State<ControlState>,
    credentials: Credentials,
    Path(network_id_hex): Path<String>,
    Json(req): Json<UpsertRelayAllocationRequest>,
) -> Result<Json<serde_json::Value>, ControlError> {
    let caller = authenticate_caller(&state, &credentials).await?;
    let network_id = parse_network_id(&network_id_hex)?;
    let _ = state.inner.store.list_acl_rules(caller, network_id).await?;
    let broker = state
        .inner
        .relay_broker
        .as_ref()
        .ok_or_else(|| ControlError::not_found("relay broker not configured"))?;
    let proof = match (
        req.proof_boot_id_hex.as_deref(),
        req.proof_ttl_ms,
        req.proof_mac_hex.as_deref(),
    ) {
        (Some(boot_hex), Some(ttl_ms), Some(mac_hex)) => Some(AllocationProof {
            boot_id: parse_hex_fixed::<16>(
                boot_hex,
                ControlError::bad_request(
                    ErrorCode::InvalidLength,
                    "proof_boot_id_hex must be 16-byte hex",
                ),
            )?,
            ttl_ms,
            mac: parse_hex_fixed::<16>(
                mac_hex,
                ControlError::bad_request(
                    ErrorCode::InvalidLength,
                    "proof_mac_hex must be 16-byte hex",
                ),
            )?,
        }),
        (None, None, None) => None,
        _ => {
            return Err(ControlError::bad_request(
                ErrorCode::InvalidFrame,
                "incomplete relay allocation proof fields",
            ));
        }
    };
    let (node_idx, relay_id, relay_ep) =
        broker.resolve_node(req.relay_id.as_deref(), req.relay_udp_endpoint)?;
    let relay_id = relay_id.to_owned();
    if let Some(ref p) = proof {
        broker.verify_allocation_proof_mac_on(node_idx, caller, req.allocation_id, p)?;
        broker
            .sync_boot_id_if_needed_on(node_idx, &p.boot_id)
            .await?;
    }
    let expires = if proof.is_some()
        && let Some(expiry) = broker
            .refresh_live_binding(
                node_idx,
                network_id,
                caller,
                req.allocation_id,
                req.ttl_secs,
                state.now(),
            )
            .await
    {
        expiry
    } else {
        broker.upsert_allocation_on(
            node_idx,
            network_id,
            caller,
            req.allocation_id,
            req.ttl_secs,
            proof,
            !state.inner.isolated_development,
            state.now(),
        )?
    };
    Ok(Json(serde_json::json!({
        "relay_id": relay_id,
        "relay_udp_endpoint": relay_ep.to_string(),
        "expires_at_unix_secs": expires,
    })))
}

async fn request_relay_route(
    State(state): State<ControlState>,
    credentials: Credentials,
    Path(network_id_hex): Path<String>,
    Json(req): Json<RequestRelayRouteRequest>,
) -> Result<Json<RelayRouteLeaseDto>, ControlError> {
    let caller = authenticate_caller(&state, &credentials).await?;
    let network_id = parse_network_id(&network_id_hex)?;
    ensure_acl_capable_client(&state, &credentials.headers, network_id).await?;
    let target = parse_peer_id(&req.target_peer_id)?;
    let rules = state.inner.store.list_acl_rules(caller, network_id).await?;
    let caller_hex = hex::encode(caller.0);
    let target_hex = hex::encode(target.0);
    if is_acl_blocked(&rules, &caller_hex, &target_hex) {
        return Err(ControlError::forbidden("relay route blocked by room acl"));
    }
    let snap = state
        .inner
        .store
        .get_latest_snapshot(caller, network_id, &state.inner.authority_key, state.now())
        .await?;
    let mut verifier = ara_identity::SnapshotVerifier::new(
        state.authority_peer_id(),
        network_id,
        snap.version.saturating_sub(1),
    )
    .map_err(ControlError::from_proto)?;
    let verified = verifier
        .apply(&snap.signed, state.now())
        .map_err(ControlError::from_proto)?;
    if !verified
        .members
        .iter()
        .any(|m| m.peer_id.as_ref() == target.0.as_slice())
    {
        return Err(ControlError::forbidden(
            "target peer is not an active member",
        ));
    }
    let broker = state
        .inner
        .relay_broker
        .as_ref()
        .ok_or_else(|| ControlError::not_found("relay broker not configured"))?;
    let lease = broker
        .ensure_route(network_id, caller, target, state.now())
        .await?;
    Ok(Json(lease))
}

async fn list_relay_routes(
    State(state): State<ControlState>,
    credentials: Credentials,
    Path(network_id_hex): Path<String>,
) -> Result<Json<Vec<RelayRouteLeaseDto>>, ControlError> {
    let caller = authenticate_caller(&state, &credentials).await?;
    let network_id = parse_network_id(&network_id_hex)?;
    ensure_acl_capable_client(&state, &credentials.headers, network_id).await?;
    let rules = state.inner.store.list_acl_rules(caller, network_id).await?;
    let Some(broker) = state.inner.relay_broker.as_ref() else {
        return Ok(Json(Vec::new()));
    };
    let caller_hex = hex::encode(caller.0);
    let routes = broker
        .list_routes_for_peer(network_id, caller, state.now())
        .into_iter()
        .filter(|r| !is_acl_blocked(&rules, &caller_hex, &r.peer_id))
        .collect();
    Ok(Json(routes))
}

async fn request_tcp_bridge_ticket(
    State(state): State<ControlState>,
    credentials: Credentials,
    Path(network_id_hex): Path<String>,
    Json(req): Json<crate::model::RequestTcpBridgeTicketRequest>,
) -> Result<Json<crate::model::TcpBridgeTicketDto>, ControlError> {
    let caller = authenticate_caller(&state, &credentials).await?;
    let network_id = parse_network_id(&network_id_hex)?;
    ensure_acl_capable_client(&state, &credentials.headers, network_id).await?;
    let target = parse_peer_id(&req.target_peer_id)?;
    let rules = state.inner.store.list_acl_rules(caller, network_id).await?;
    let caller_hex = hex::encode(caller.0);
    let target_hex = hex::encode(target.0);
    if is_acl_blocked(&rules, &caller_hex, &target_hex) {
        return Err(ControlError::forbidden(
            "tcp bridge ticket blocked by room acl",
        ));
    }
    let snap = state
        .inner
        .store
        .get_latest_snapshot(caller, network_id, &state.inner.authority_key, state.now())
        .await?;
    let mut verifier = ara_identity::SnapshotVerifier::new(
        state.authority_peer_id(),
        network_id,
        snap.version.saturating_sub(1),
    )
    .map_err(ControlError::from_proto)?;
    let verified = verifier
        .apply(&snap.signed, state.now())
        .map_err(ControlError::from_proto)?;
    if !verified
        .members
        .iter()
        .any(|m| m.peer_id.as_ref() == target.0.as_slice())
    {
        return Err(ControlError::forbidden(
            "target peer is not an active member",
        ));
    }
    let broker = state
        .inner
        .tcp_bridge_broker
        .as_ref()
        .ok_or_else(|| ControlError::not_found("tcp bridge broker not configured"))?;
    Ok(Json(
        broker
            .ensure_pair_synced(network_id, caller, target, state.now())
            .await?,
    ))
}

async fn list_tcp_bridge_tickets(
    State(state): State<ControlState>,
    credentials: Credentials,
    Path(network_id_hex): Path<String>,
) -> Result<Json<Vec<crate::model::TcpBridgeTicketDto>>, ControlError> {
    let caller = authenticate_caller(&state, &credentials).await?;
    let network_id = parse_network_id(&network_id_hex)?;
    ensure_acl_capable_client(&state, &credentials.headers, network_id).await?;
    let rules = state.inner.store.list_acl_rules(caller, network_id).await?;
    let Some(broker) = state.inner.tcp_bridge_broker.as_ref() else {
        return Ok(Json(Vec::new()));
    };
    let caller_hex = hex::encode(caller.0);
    let tickets = broker
        .list_pairs_for_peer_synced(network_id, caller, state.now())
        .await?
        .into_iter()
        .filter(|t| !is_acl_blocked(&rules, &caller_hex, &t.peer_id))
        .collect();
    Ok(Json(tickets))
}

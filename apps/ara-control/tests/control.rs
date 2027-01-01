use std::{
    collections::HashSet,
    io::{self, Write},
    net::{IpAddr, SocketAddr},
    num::NonZeroU32,
    str::FromStr,
    sync::{
        Arc, Mutex, OnceLock,
        atomic::{AtomicU64, Ordering},
    },
};

use ara_control::{
    ControlConfig, ControlState, RateLimitConfig, SqliteStore, Store, build_router,
    model::{
        AclRuleDto, BootstrapDirectoryConfig, CandidateEndpoint, CandidateLeaseDto,
        CreateRoomRequest, CreateRoomResponse, DirectoryResponse, ErrorBody, FileGrantRequest,
        IngressEndpoint, JoinRoomResponse, NatTransport, PublishSnapshotRequest, RedactedRoomCode,
        RegisterDeviceRequest, RegisterDeviceResponse, RelayDirectoryEntry,
        RelayInterconnectPolicy, SnapshotEnvelopeDto, UpsertCandidatesRequest, parse_network_id,
    },
};
use ara_identity::{DeviceKey, SnapshotVerifier};
use ara_proto::{ErrorCode, control::SignedSnapshot};
use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Method, Request, StatusCode, header},
};
use bytes::Bytes;
use ipnet::IpNet;
use serde::{Serialize, de::DeserializeOwned};
use tokio::net::TcpListener;
use tower::ServiceExt;
use tracing_subscriber::fmt::MakeWriter;

fn sample_bootstrap_directory() -> BootstrapDirectoryConfig {
    let relay_a = hex::encode(DeviceKey::from_seed(&[0xA1; 32]).peer_id().0);
    let relay_b = hex::encode(DeviceKey::from_seed(&[0xA2; 32]).peer_id().0);
    BootstrapDirectoryConfig {
        ingresses: vec![
            IngressEndpoint {
                ingress_id: "ing-a-1".to_owned(),
                region: "region-a".to_owned(),
                endpoint_url: "https://ctrl-a1.example.com:8443".to_owned(),
                priority: 10,
                healthy: true,
            },
            IngressEndpoint {
                ingress_id: "ing-b-2".to_owned(),
                region: "region-b".to_owned(),
                endpoint_url: "https://ctrl-b2.example.com:8443".to_owned(),
                priority: 20,
                healthy: true,
            },
        ],
        relays: vec![
            RelayDirectoryEntry {
                relay_id: "relay-a".to_owned(),
                region: "region-a".to_owned(),
                peer_id: relay_a,
                udp_endpoint: "198.51.100.10:4443".to_owned(),
                tcp_endpoint: Some("198.51.100.10:443".to_owned()),
                capacity_mbps: 1000,
                healthy: true,
                lease_expires_at_unix_secs: 2_000_000_000,
            },
            RelayDirectoryEntry {
                relay_id: "relay-b".to_owned(),
                region: "region-b".to_owned(),
                peer_id: relay_b,
                udp_endpoint: "203.0.113.10:4443".to_owned(),
                tcp_endpoint: Some("203.0.113.10:443".to_owned()),
                capacity_mbps: 1000,
                healthy: true,
                lease_expires_at_unix_secs: 2_000_000_000,
            },
        ],
        interconnect_policies: vec![
            RelayInterconnectPolicy {
                src_relay_id: "relay-a".to_owned(),
                dst_relay_id: "relay-b".to_owned(),
                interconnect_endpoint: "203.0.113.10:5443".to_owned(),
                route_cost: 10,
                max_bandwidth_mbps: 500,
                enabled: true,
            },
            RelayInterconnectPolicy {
                src_relay_id: "relay-b".to_owned(),
                dst_relay_id: "relay-a".to_owned(),
                interconnect_endpoint: "198.51.100.10:5443".to_owned(),
                route_cost: 10,
                max_bandwidth_mbps: 500,
                enabled: true,
            },
        ],
    }
}

struct TestHarness {
    state: ControlState,
    app: Router,
    authority_key: DeviceKey,
    now: Arc<AtomicU64>,
}

impl TestHarness {
    async fn new() -> Self {
        Self::with_rate_limit(RateLimitConfig {
            api_per_second: NonZeroU32::new(1_000).unwrap(),
            api_burst: NonZeroU32::new(2_000).unwrap(),
            join_per_minute: NonZeroU32::new(1_000).unwrap(),
            join_burst: NonZeroU32::new(1_000).unwrap(),
        })
        .await
    }

    async fn with_rate_limit(rate_limit: RateLimitConfig) -> Self {
        Self::with_store_and_rate_limit(Store::open_in_memory().await.unwrap(), rate_limit)
    }

    fn with_store_and_rate_limit(store: Store, rate_limit: RateLimitConfig) -> Self {
        let _ = global_log_writer();
        let authority_key = DeviceKey::from_seed(&[0xA5; 32]);
        let verifier_copy = DeviceKey::from_seed(&[0xA5; 32]);
        let now = Arc::new(AtomicU64::new(1_700_000_000));
        let clock_now = Arc::clone(&now);
        let mut cfg = ControlConfig::new("region-a", authority_key, [0x5A; 32]);
        cfg.isolated_development = true;
        cfg.rate_limit = rate_limit;
        cfg.clock = Arc::new(move || clock_now.load(Ordering::SeqCst));
        let state = ControlState::new(store, cfg);
        Self {
            app: build_router(state.clone()),
            state,
            authority_key: verifier_copy,
            now,
        }
    }

    fn advance_secs(&self, delta: u64) -> u64 {
        self.now.fetch_add(delta, Ordering::SeqCst) + delta
    }

    async fn call_json<B: Serialize>(
        &self,
        method: Method,
        uri: &str,
        auth: Option<(&str, &str)>,
        body: Option<&B>,
    ) -> (StatusCode, axum::http::HeaderMap, Bytes) {
        let mut builder = Request::builder().method(method).uri(uri);
        if let Some((peer_hex, token_hex)) = auth {
            builder = builder
                .header("x-ara-peer-id", peer_hex)
                .header(header::AUTHORIZATION, format!("Bearer {token_hex}"));
        }
        let req_body = match body {
            Some(payload) => {
                builder = builder.header(header::CONTENT_TYPE, "application/json");
                Body::from(serde_json::to_vec(payload).expect("serialize request"))
            }
            None => Body::empty(),
        };
        let req = builder.body(req_body).expect("build request");
        let resp = self.app.clone().oneshot(req).await.expect("oneshot");
        let status = resp.status();
        let headers = resp.headers().clone();
        let bytes = to_bytes(resp.into_body(), 2 * 1024 * 1024)
            .await
            .expect("read body");
        (status, headers, bytes)
    }

    async fn register_seed(
        &self,
        seed_byte: u8,
        name: &str,
    ) -> (DeviceKey, RegisterDeviceResponse) {
        let mut seed = [0u8; 32];
        seed[0] = seed_byte;
        seed[31] = seed_byte ^ 0x7f;
        let key = DeviceKey::from_seed(&seed);
        let peer_hex = hex::encode(key.peer_id().0);
        let (status, _, bytes) = self
            .call_json(
                Method::POST,
                "/v1/devices",
                None,
                Some(&RegisterDeviceRequest {
                    peer_id: peer_hex,
                    display_name: name.to_owned(),
                    passkey_secret_hex: None,
                }),
            )
            .await;
        assert_eq!(status, StatusCode::CREATED);
        let parsed: RegisterDeviceResponse = serde_json::from_slice(&bytes).unwrap();
        (key, parsed)
    }
}

fn decode_json<T: DeserializeOwned>(bytes: &Bytes) -> T {
    serde_json::from_slice(bytes).expect("decode json body")
}

fn decode_signed_snapshot(hex_frame: &str) -> SignedSnapshot {
    let raw = hex::decode(hex_frame).expect("valid snapshot hex");
    SignedSnapshot::decode_frame(Bytes::from(raw)).expect("valid SignedSnapshot frame")
}

#[tokio::test]
async fn sqlite_file_persistence_rollback_guard_and_bootstrap_directory() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("control.db");
    let authority = DeviceKey::from_seed(&[0x99; 32]);
    let bootstrap = sample_bootstrap_directory();

    let store = SqliteStore::open_file(&db_path)
        .await
        .expect("open sqlite file");
    reject_invalid_directory(&store, &authority, &bootstrap).await;
    store
        .seed_directory(&bootstrap, authority.peer_id(), 1_700_000_000)
        .await
        .expect("seed bootstrap directory with RFC 8032 relay keys");

    let owner = DeviceKey::from_seed(&[0x88; 32]).peer_id();
    let reg = store
        .register_device(
            owner,
            "owner",
            None,
            authority.peer_id(),
            &[0x11; 32],
            1_700_000_000,
        )
        .await
        .expect("register owner");
    let room = store
        .create_room(
            owner,
            CreateRoomRequest {
                room_name: "persist-room".to_owned(),
                subnet_cidr: Some("100.64.250.0/28".to_owned()),
                snapshot_ttl_secs: Some(120),
                offline_grace_secs: Some(300),
                room_code_ttl_secs: None,
            },
            &authority,
            &[0x11; 32],
            1_700_000_000,
        )
        .await
        .expect("create room");
    let net_id = parse_network_id(&room.network_id).unwrap();

    // Anti-rollback trigger rejects inserting a duplicate/lower snapshot version.
    let dup = store
        .publish_snapshot(
            owner,
            net_id,
            ara_control::model::PublishSnapshotRequest {
                version: Some(1),
                snapshot_ttl_secs: None,
                offline_grace_secs: None,
            },
            &authority,
            1_700_000_001,
        )
        .await;
    assert!(dup.is_err());

    // Squatting a seeded relay PeerId via device registration must be rejected.
    let relay_pid = ara_control::model::parse_peer_id(&bootstrap.relays[0].peer_id).unwrap();
    let squat_err = store
        .register_device(
            relay_pid,
            "squatter",
            None,
            authority.peer_id(),
            &[0x11; 32],
            1_700_000_000,
        )
        .await
        .unwrap_err();
    assert_eq!(squat_err.code, ErrorCode::Forbidden);
    store.close().await;
    drop(store);

    // Reopen from disk and confirm directory, device, and room persisted.
    let reopened = SqliteStore::open_file(&db_path)
        .await
        .expect("reopen sqlite file");
    reopened
        .authenticate_device(owner, &hex::decode(&reg.auth_token).unwrap(), &[0x11; 32])
        .await
        .expect("device persists across reopen");
    assert_eq!(reopened.list_rooms(owner).await.unwrap().len(), 1);
    let dir = reopened
        .get_directory("region-b", authority.peer_id(), 1_700_000_000)
        .await
        .expect("get directory");
    assert_eq!(dir.ingresses.len(), 2);
    assert_eq!(dir.ingresses[0].region, "region-b");
    assert_eq!(dir.relays.len(), 2);
    assert_eq!(dir.interconnect_policies.len(), 2);
}

async fn reject_invalid_directory(
    store: &Store,
    authority: &DeviceKey,
    cfg: &BootstrapDirectoryConfig,
) {
    for bad in 0..4 {
        let mut cfg = cfg.clone();
        match bad {
            0 => cfg.ingresses[0].priority = -1,
            1 => cfg.relays[0].lease_expires_at_unix_secs = u64::MAX,
            2 => cfg.relays[0].region = " ".into(),
            _ => cfg.interconnect_policies[0].route_cost = -1,
        }
        assert_eq!(
            store
                .seed_directory(&cfg, authority.peer_id(), 1)
                .await
                .unwrap_err()
                .code,
            ErrorCode::InvalidFrame
        );
    }
}

#[tokio::test]
async fn concurrent_virtual_ip_uniqueness_and_pool_exhaustion() {
    let harness = Arc::new(TestHarness::new().await);
    let (_, owner_reg) = harness.register_seed(1, "owner").await;

    let (status, _, room_bytes) = harness
        .call_json(
            Method::POST,
            "/v1/rooms",
            Some((&owner_reg.peer_id, &owner_reg.auth_token)),
            Some(&CreateRoomRequest {
                room_name: "lan-party".to_owned(),
                subnet_cidr: Some("100.64.10.0/26".to_owned()),
                snapshot_ttl_secs: Some(300),
                offline_grace_secs: Some(600),
                room_code_ttl_secs: Some(600),
            }),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED);
    let created: CreateRoomResponse = decode_json(&room_bytes);
    let subnet = IpNet::from_str(&created.subnet_cidr).unwrap();
    let room_code = created.room_code.clone();

    const CONCURRENT_PEERS: u8 = 48;
    let mut peer_regs = Vec::with_capacity(usize::from(CONCURRENT_PEERS));
    for idx in 2..=(CONCURRENT_PEERS + 1) {
        let (_, reg) = harness.register_seed(idx, &format!("peer-{idx}")).await;
        peer_regs.push(reg);
    }

    let barrier = Arc::new(tokio::sync::Barrier::new(peer_regs.len()));
    let mut tasks = Vec::with_capacity(peer_regs.len());
    for reg in peer_regs {
        let h = Arc::clone(&harness);
        let b = Arc::clone(&barrier);
        let code = room_code.clone();
        tasks.push(tokio::spawn(async move {
            b.wait().await;
            let body = serde_json::json!({ "room_code": code });
            let (st, _, bytes) = h
                .call_json(
                    Method::POST,
                    "/v1/rooms/join",
                    Some((&reg.peer_id, &reg.auth_token)),
                    Some(&body),
                )
                .await;
            assert_eq!(st, StatusCode::OK);
            let joined: JoinRoomResponse = decode_json(&bytes);
            (reg, joined)
        }));
    }

    let mut assigned_ips = HashSet::new();
    let owner_ip: IpAddr = created.virtual_ip.parse().unwrap();
    assert!(subnet.contains(&owner_ip));
    assigned_ips.insert(owner_ip);

    for task in tasks {
        let (reg, joined) = task.await.expect("join task");
        let ip: IpAddr = joined.virtual_ip.parse().expect("valid virtual ip");
        assert!(subnet.contains(&ip));
        assert!(
            assigned_ips.insert(ip),
            "duplicate virtual IP allocated under concurrency: {ip}"
        );

        // Idempotent retry by the same peer preserves the exact same virtual IP.
        let body = serde_json::json!({ "room_code": room_code });
        let (st2, _, bytes2) = harness
            .call_json(
                Method::POST,
                "/v1/rooms/join",
                Some((&reg.peer_id, &reg.auth_token)),
                Some(&body),
            )
            .await;
        assert_eq!(st2, StatusCode::OK);
        let joined_again: JoinRoomResponse = decode_json(&bytes2);
        assert_eq!(joined_again.virtual_ip, joined.virtual_ip);
    }
    assert_eq!(assigned_ips.len(), usize::from(CONCURRENT_PEERS) + 1);

    // Fetch raw protobuf SignedSnapshot and verify through `ara-identity::SnapshotVerifier`.
    let pb_uri = format!("/v1/rooms/{}/snapshots/latest.pb", created.network_id);
    let (pb_status, _, pb_bytes) = harness
        .call_json::<()>(
            Method::GET,
            &pb_uri,
            Some((&owner_reg.peer_id, &owner_reg.auth_token)),
            None,
        )
        .await;
    assert_eq!(pb_status, StatusCode::OK);
    let signed = SignedSnapshot::decode_frame(pb_bytes).expect("valid protobuf frame");
    let net_id = parse_network_id(&created.network_id).unwrap();
    let mut verifier =
        SnapshotVerifier::new(harness.authority_key.peer_id(), net_id, 0).expect("init verifier");
    let verified = verifier
        .apply(&signed, harness.now.load(Ordering::SeqCst))
        .expect("SnapshotVerifier accepts concurrent join snapshot");
    assert_eq!(verified.members.len(), usize::from(CONCURRENT_PEERS) + 1);
    assert_eq!(verified.version, u64::from(CONCURRENT_PEERS) + 1);

    // Also verify deterministic exhaustion on a /30 subnet (only 2 usable host IPs).
    let (st30, _, tiny_bytes) = harness
        .call_json(
            Method::POST,
            "/v1/rooms",
            Some((&owner_reg.peer_id, &owner_reg.auth_token)),
            Some(&CreateRoomRequest {
                room_name: "tiny-30".to_owned(),
                subnet_cidr: Some("100.64.99.0/30".to_owned()),
                snapshot_ttl_secs: None,
                offline_grace_secs: None,
                room_code_ttl_secs: None,
            }),
        )
        .await;
    assert_eq!(st30, StatusCode::CREATED);
    let tiny_room: CreateRoomResponse = decode_json(&tiny_bytes);
    let (_, p_ok) = harness.register_seed(200, "p-ok").await;
    let (_, p_overflow) = harness.register_seed(201, "p-overflow").await;

    let join_body = serde_json::json!({ "room_code": tiny_room.room_code });
    let (st_ok, _, _) = harness
        .call_json(
            Method::POST,
            "/v1/rooms/join",
            Some((&p_ok.peer_id, &p_ok.auth_token)),
            Some(&join_body),
        )
        .await;
    assert_eq!(st_ok, StatusCode::OK);

    let (st_full, _, err_bytes) = harness
        .call_json(
            Method::POST,
            "/v1/rooms/join",
            Some((&p_overflow.peer_id, &p_overflow.auth_token)),
            Some(&join_body),
        )
        .await;
    assert_eq!(st_full, StatusCode::SERVICE_UNAVAILABLE);
    let err: ErrorBody = decode_json(&err_bytes);
    assert_eq!(err.error_code, ErrorCode::Busy as i32);
}

#[tokio::test]
async fn snapshot_version_anti_rollback_matches_snapshot_verifier() {
    let harness = TestHarness::new().await;
    let (_, owner) = harness.register_seed(10, "owner").await;
    let (_, member) = harness.register_seed(11, "member").await;

    let (_, _, create_bytes) = harness
        .call_json(
            Method::POST,
            "/v1/rooms",
            Some((&owner.peer_id, &owner.auth_token)),
            Some(&CreateRoomRequest {
                room_name: "anti-rollback".to_owned(),
                subnet_cidr: None,
                snapshot_ttl_secs: Some(120),
                offline_grace_secs: Some(300),
                room_code_ttl_secs: None,
            }),
        )
        .await;
    let room: CreateRoomResponse = decode_json(&create_bytes);
    assert_eq!(room.snapshot.version, 1);

    let net_id = parse_network_id(&room.network_id).unwrap();
    let mut verifier = SnapshotVerifier::new(harness.authority_key.peer_id(), net_id, 0).unwrap();
    let s1 = decode_signed_snapshot(&room.snapshot.signed_snapshot_hex);
    let now = harness.now.load(Ordering::SeqCst);
    assert_eq!(verifier.apply(&s1, now).unwrap().version, 1);

    let (_, _, join_bytes) = harness
        .call_json(
            Method::POST,
            "/v1/rooms/join",
            Some((&member.peer_id, &member.auth_token)),
            Some(&serde_json::json!({ "room_code": room.room_code })),
        )
        .await;
    let joined: JoinRoomResponse = decode_json(&join_bytes);
    assert_eq!(joined.snapshot.version, 2);
    let s2 = decode_signed_snapshot(&joined.snapshot.signed_snapshot_hex);
    assert_eq!(verifier.apply(&s2, now).unwrap().version, 2);
    // Replaying s1 or s2 into SnapshotVerifier yields ErrorCode::Rollback.
    assert_eq!(verifier.apply(&s1, now), Err(ErrorCode::Rollback));
    assert_eq!(verifier.apply(&s2, now), Err(ErrorCode::Rollback));

    // Control API rejects equal (v2) and older (v1) versions with 409 Conflict + ErrorCode::Rollback.
    let pub_uri = format!("/v1/rooms/{}/snapshots", room.network_id);
    for stale_ver in [1_u64, 2_u64] {
        let (st, _, err_bytes) = harness
            .call_json(
                Method::POST,
                &pub_uri,
                Some((&owner.peer_id, &owner.auth_token)),
                Some(&PublishSnapshotRequest {
                    version: Some(stale_ver),
                    snapshot_ttl_secs: None,
                    offline_grace_secs: None,
                }),
            )
            .await;
        assert_eq!(st, StatusCode::CONFLICT);
        let err: ErrorBody = decode_json(&err_bytes);
        assert_eq!(err.error_code, ErrorCode::Rollback as i32);
    }

    // Explicitly publishing version 5 succeeds monotonically; subsequent version 4 is rejected.
    let (st_ok, _, v5_bytes) = harness
        .call_json(
            Method::POST,
            &pub_uri,
            Some((&owner.peer_id, &owner.auth_token)),
            Some(&PublishSnapshotRequest {
                version: Some(5),
                snapshot_ttl_secs: None,
                offline_grace_secs: None,
            }),
        )
        .await;
    assert_eq!(st_ok, StatusCode::OK);
    let snap5: SnapshotEnvelopeDto = decode_json(&v5_bytes);
    assert_eq!(snap5.version, 5);
    let s5 = decode_signed_snapshot(&snap5.signed_snapshot_hex);
    assert_eq!(verifier.apply(&s5, now).unwrap().version, 5);

    let (st_v4, _, err_v4) = harness
        .call_json(
            Method::POST,
            &pub_uri,
            Some((&owner.peer_id, &owner.auth_token)),
            Some(&PublishSnapshotRequest {
                version: Some(4),
                snapshot_ttl_secs: None,
                offline_grace_secs: None,
            }),
        )
        .await;
    assert_eq!(st_v4, StatusCode::CONFLICT);
    assert_eq!(
        decode_json::<ErrorBody>(&err_v4).error_code,
        ErrorCode::Rollback as i32
    );
}

#[tokio::test]
async fn offline_authorization_window_expiration_and_file_grant_ttl() {
    let harness = TestHarness::new().await;
    let (_, owner) = harness.register_seed(20, "owner").await;
    let (member_key, member) = harness.register_seed(21, "member").await;
    let (_, late_peer) = harness.register_seed(22, "late-peer").await;

    let t0 = harness.now.load(Ordering::SeqCst);
    let (_, _, create_bytes) = harness
        .call_json(
            Method::POST,
            "/v1/rooms",
            Some((&owner.peer_id, &owner.auth_token)),
            Some(&CreateRoomRequest {
                room_name: "offline-window".to_owned(),
                subnet_cidr: None,
                snapshot_ttl_secs: Some(60),
                offline_grace_secs: Some(120),
                room_code_ttl_secs: Some(90),
            }),
        )
        .await;
    let room: CreateRoomResponse = decode_json(&create_bytes);
    assert_eq!(room.snapshot.refresh_after_unix_secs, t0 + 60);
    assert_eq!(room.snapshot.expires_at_unix_secs, t0 + 180);

    let (_, _, join_bytes) = harness
        .call_json(
            Method::POST,
            "/v1/rooms/join",
            Some((&member.peer_id, &member.auth_token)),
            Some(&serde_json::json!({ "room_code": room.room_code })),
        )
        .await;
    let joined: JoinRoomResponse = decode_json(&join_bytes);

    let net_id = parse_network_id(&room.network_id).unwrap();
    let mut verifier = SnapshotVerifier::new(harness.authority_key.peer_id(), net_id, 0).unwrap();
    let joined_signed = decode_signed_snapshot(&joined.snapshot.signed_snapshot_hex);
    assert_eq!(verifier.apply(&joined_signed, t0).unwrap().version, 2);

    // 1. Advance to t0 + 95:
    // - Past snapshot_ttl_secs (60s), still inside offline_grace_secs (expires at t0 + 180) -> VALID!
    // - Past room_code_ttl_secs (90s) -> late_peer joining with expired room code -> 410 Gone (Expired)!
    let t_grace = harness.advance_secs(95);
    assert!(verifier.current(t_grace).is_ok());

    let latest_uri = format!("/v1/rooms/{}/snapshots/latest", room.network_id);
    let (st_in_grace, _, _) = harness
        .call_json::<()>(
            Method::GET,
            &latest_uri,
            Some((&member.peer_id, &member.auth_token)),
            None,
        )
        .await;
    assert_eq!(st_in_grace, StatusCode::OK);

    let (st_code_exp, _, code_err_bytes) = harness
        .call_json(
            Method::POST,
            "/v1/rooms/join",
            Some((&late_peer.peer_id, &late_peer.auth_token)),
            Some(&serde_json::json!({ "room_code": room.room_code })),
        )
        .await;
    assert_eq!(st_code_exp, StatusCode::GONE);
    assert_eq!(
        decode_json::<ErrorBody>(&code_err_bytes).error_code,
        ErrorCode::Expired as i32
    );

    // 2. Advance to exact expiration boundary t0 + 180 (`expires_at_unix_secs <= now`):
    // Offline SnapshotVerifier still rejects stale cached snapshots, while ara-control performs
    // sliding renewal on GET /snapshots/latest (no 20-minute 410 room self-destruct!).
    let t_expired = harness.advance_secs(85);
    assert_eq!(t_expired, t0 + 180);
    assert_eq!(verifier.current(t_expired), Err(ErrorCode::Expired));
    assert_eq!(
        verifier.apply(&joined_signed, t_expired),
        Err(ErrorCode::Rollback)
    );

    let (st_snap_renewed, _, renewed_bytes) = harness
        .call_json::<()>(
            Method::GET,
            &latest_uri,
            Some((&member.peer_id, &member.auth_token)),
            None,
        )
        .await;
    assert_eq!(st_snap_renewed, StatusCode::OK);
    let renewed_dto: SnapshotEnvelopeDto = decode_json(&renewed_bytes);
    assert!(renewed_dto.version > 2);
    assert!(renewed_dto.expires_at_unix_secs > t_expired);
    let renewed_signed = decode_signed_snapshot(&renewed_dto.signed_snapshot_hex);
    assert_eq!(
        verifier.apply(&renewed_signed, t_expired).unwrap().version,
        renewed_dto.version
    );

    // `?since_version=<current>` returns 304 Not Modified while fresh.
    let (st_304, _, _) = harness
        .call_json::<()>(
            Method::GET,
            &format!("{latest_uri}.pb?since_version={}", renewed_dto.version),
            Some((&member.peer_id, &member.auth_token)),
            None,
        )
        .await;
    assert_eq!(st_304, StatusCode::NOT_MODIFIED);

    // 3. Grant short-lived independent file permission expiring at t_expired + 40 (shorter than 60+120=180s):
    // SignedSnapshot.expires_at_unix_secs is clamped to t_expired + 40 so `allow_files = true` never outlives grant TTL!
    let grant_uri = format!("/v1/rooms/{}/file-grants", room.network_id);
    let (st_grant, _, grant_bytes) = harness
        .call_json(
            Method::PUT,
            &grant_uri,
            Some((&owner.peer_id, &owner.auth_token)),
            Some(&FileGrantRequest {
                target_peer_id: member.peer_id.clone(),
                allow_files: true,
                expires_at_unix_secs: Some(t_expired + 40),
            }),
        )
        .await;
    assert_eq!(st_grant, StatusCode::OK);
    let snap_with_files: SnapshotEnvelopeDto = decode_json(&grant_bytes);
    assert_eq!(snap_with_files.expires_at_unix_secs, t_expired + 40);

    let decoded = decode_signed_snapshot(&snap_with_files.signed_snapshot_hex);
    let applied = verifier.apply(&decoded, t_expired).unwrap();
    let member_entry = applied
        .members
        .iter()
        .find(|m| m.peer_id.as_ref() == member_key.peer_id().0)
        .unwrap();
    assert!(member_entry.allow_files);

    // Advance 40s to grant expiry: clamped snapshot immediately expires on client verifier,
    // while GET /snapshots/latest auto-refreshes inside the room's full window instead of returning 410.
    let t_grant_expired = harness.advance_secs(40);
    assert_eq!(verifier.current(t_grant_expired), Err(ErrorCode::Expired));
    let (st_latest_after_grant, _, latest_bytes) = harness
        .call_json::<()>(
            Method::GET,
            &latest_uri,
            Some((&member.peer_id, &member.auth_token)),
            None,
        )
        .await;
    assert_eq!(st_latest_after_grant, StatusCode::OK);
    let latest_dto: SnapshotEnvelopeDto = decode_json(&latest_bytes);
    let latest_signed = decode_signed_snapshot(&latest_dto.signed_snapshot_hex);
    let latest_net = verifier.apply(&latest_signed, t_grant_expired).unwrap();
    let latest_member = latest_net
        .members
        .iter()
        .find(|m| m.peer_id.as_ref() == member_key.peer_id().0)
        .unwrap();
    assert!(
        !latest_member.allow_files,
        "GET /snapshots/latest must auto-refresh and clear expired file grant"
    );

    // Refreshing snapshot mints v4 where `allow_files` automatically reverts to false!
    let pub_uri = format!("/v1/rooms/{}/snapshots", room.network_id);
    let (st_refresh, _, ref_bytes) = harness
        .call_json(
            Method::POST,
            &pub_uri,
            Some((&member.peer_id, &member.auth_token)),
            Some(&PublishSnapshotRequest::default()),
        )
        .await;
    assert_eq!(st_refresh, StatusCode::OK);
    let refreshed_dto: SnapshotEnvelopeDto = decode_json(&ref_bytes);
    let refreshed_signed = decode_signed_snapshot(&refreshed_dto.signed_snapshot_hex);
    let refreshed_net = verifier.apply(&refreshed_signed, t_grant_expired).unwrap();
    let refreshed_member = refreshed_net
        .members
        .iter()
        .find(|m| m.peer_id.as_ref() == member_key.peer_id().0)
        .unwrap();
    assert!(
        !refreshed_member.allow_files,
        "expired file grant must clear allow_files on refreshed snapshot"
    );
}

#[tokio::test]
async fn unauthorized_access_and_privilege_escalation_rejected() {
    let harness = TestHarness::new().await;
    let (_, owner) = harness.register_seed(30, "owner").await;
    let (member_key, member) = harness.register_seed(31, "member").await;
    let (_, outsider) = harness.register_seed(32, "outsider").await;

    // 1. Weak Ed25519 key (all zeros = small-order identity point) is rejected via ara-identity.
    let (st_weak, _, weak_err) = harness
        .call_json(
            Method::POST,
            "/v1/devices",
            None,
            Some(&RegisterDeviceRequest {
                peer_id: "00".repeat(32),
                display_name: "weak".to_owned(),
                passkey_secret_hex: None,
            }),
        )
        .await;
    assert_eq!(st_weak, StatusCode::UNAUTHORIZED);
    assert_eq!(
        decode_json::<ErrorBody>(&weak_err).error_code,
        ErrorCode::Unauthenticated as i32
    );

    // 2. Control authority public key cannot be registered as a peer device.
    let (st_auth_key, _, auth_key_err) = harness
        .call_json(
            Method::POST,
            "/v1/devices",
            None,
            Some(&RegisterDeviceRequest {
                peer_id: hex::encode(harness.authority_key.peer_id().0),
                display_name: "authority-impersonator".to_owned(),
                passkey_secret_hex: None,
            }),
        )
        .await;
    assert_eq!(st_auth_key, StatusCode::FORBIDDEN);
    assert_eq!(
        decode_json::<ErrorBody>(&auth_key_err).error_code,
        ErrorCode::Forbidden as i32
    );

    // 3. Re-registering an already-registered PeerId without its bearer token is blocked.
    let (st_hijack, _, hijack_err) = harness
        .call_json(
            Method::POST,
            "/v1/devices",
            None,
            Some(&RegisterDeviceRequest {
                peer_id: owner.peer_id.clone(),
                display_name: "hijacker".to_owned(),
                passkey_secret_hex: None,
            }),
        )
        .await;
    assert_eq!(st_hijack, StatusCode::FORBIDDEN);
    assert_eq!(
        decode_json::<ErrorBody>(&hijack_err).error_code,
        ErrorCode::Forbidden as i32
    );

    // 4. Forged bearer token is rejected with 401 Unauthorized.
    let (st_forged, _, _) = harness
        .call_json(
            Method::POST,
            "/v1/rooms",
            Some((&owner.peer_id, &"ff".repeat(16))),
            Some(&CreateRoomRequest {
                room_name: "forged".to_owned(),
                subnet_cidr: None,
                snapshot_ttl_secs: None,
                offline_grace_secs: None,
                room_code_ttl_secs: None,
            }),
        )
        .await;
    assert_eq!(st_forged, StatusCode::UNAUTHORIZED);

    // Create room as owner and join as member.
    let (_, _, room_bytes) = harness
        .call_json(
            Method::POST,
            "/v1/rooms",
            Some((&owner.peer_id, &owner.auth_token)),
            Some(&CreateRoomRequest {
                room_name: "authz-room".to_owned(),
                subnet_cidr: None,
                snapshot_ttl_secs: None,
                offline_grace_secs: None,
                room_code_ttl_secs: None,
            }),
        )
        .await;
    let room: CreateRoomResponse = decode_json(&room_bytes);
    let (st_join, _, _) = harness
        .call_json(
            Method::POST,
            "/v1/rooms/join",
            Some((&member.peer_id, &member.auth_token)),
            Some(&serde_json::json!({ "room_code": room.room_code })),
        )
        .await;
    assert_eq!(st_join, StatusCode::OK);

    // 5. Outsider (authenticated, non-member) is forbidden from all room endpoints.
    let snap_uri = format!("/v1/rooms/{}/snapshots/latest", room.network_id);
    let cand_uri = format!("/v1/rooms/{}/candidates", room.network_id);
    let acl_uri = format!("/v1/rooms/{}/acl", room.network_id);
    for (method, uri) in [
        (Method::GET, snap_uri.as_str()),
        (Method::GET, cand_uri.as_str()),
        (Method::GET, acl_uri.as_str()),
    ] {
        let (st, _, err_b) = harness
            .call_json::<()>(
                method,
                uri,
                Some((&outsider.peer_id, &outsider.auth_token)),
                None,
            )
            .await;
        assert_eq!(st, StatusCode::FORBIDDEN);
        assert_eq!(
            decode_json::<ErrorBody>(&err_b).error_code,
            ErrorCode::Forbidden as i32
        );
    }

    // 6. Regular room member cannot mutate ACLs, grant file permissions, override room TTL, or revoke owner.
    let (st_acl, _, _) = harness
        .call_json(
            Method::PUT,
            &acl_uri,
            Some((&member.peer_id, &member.auth_token)),
            Some(&AclRuleDto {
                src_peer_id: member.peer_id.clone(),
                dst_peer_id: owner.peer_id.clone(),
                allow_network: false,
            }),
        )
        .await;
    assert_eq!(st_acl, StatusCode::FORBIDDEN);

    let grant_uri = format!("/v1/rooms/{}/file-grants", room.network_id);
    let (st_fg, _, _) = harness
        .call_json(
            Method::PUT,
            &grant_uri,
            Some((&member.peer_id, &member.auth_token)),
            Some(&FileGrantRequest {
                target_peer_id: member.peer_id.clone(),
                allow_files: true,
                expires_at_unix_secs: None,
            }),
        )
        .await;
    assert_eq!(st_fg, StatusCode::FORBIDDEN);

    let pub_uri = format!("/v1/rooms/{}/snapshots", room.network_id);
    let (st_ttl_override, _, _) = harness
        .call_json(
            Method::POST,
            &pub_uri,
            Some((&member.peer_id, &member.auth_token)),
            Some(&PublishSnapshotRequest {
                version: None,
                snapshot_ttl_secs: Some(600),
                offline_grace_secs: None,
            }),
        )
        .await;
    assert_eq!(st_ttl_override, StatusCode::FORBIDDEN);

    let (st_ver_jump_member, _, _) = harness
        .call_json(
            Method::POST,
            &pub_uri,
            Some((&member.peer_id, &member.auth_token)),
            Some(&PublishSnapshotRequest {
                version: Some(999),
                snapshot_ttl_secs: None,
                offline_grace_secs: None,
            }),
        )
        .await;
    assert_eq!(st_ver_jump_member, StatusCode::FORBIDDEN);

    let (st_ver_overflow_owner, _, _) = harness
        .call_json(
            Method::POST,
            &pub_uri,
            Some((&owner.peer_id, &owner.auth_token)),
            Some(&PublishSnapshotRequest {
                version: Some(u64::MAX),
                snapshot_ttl_secs: None,
                offline_grace_secs: None,
            }),
        )
        .await;
    assert_eq!(st_ver_overflow_owner, StatusCode::BAD_REQUEST);

    for bad_cidr in ["127.0.0.0/24", "8.8.8.0/24", "0.0.0.0/0"] {
        let (st_bad_sub, _, _) = harness
            .call_json(
                Method::POST,
                "/v1/rooms",
                Some((&owner.peer_id, &owner.auth_token)),
                Some(&CreateRoomRequest {
                    room_name: "bad-subnet".to_owned(),
                    subnet_cidr: Some(bad_cidr.to_owned()),
                    snapshot_ttl_secs: None,
                    offline_grace_secs: None,
                    room_code_ttl_secs: None,
                }),
            )
            .await;
        assert_eq!(st_bad_sub, StatusCode::BAD_REQUEST);
    }

    let kick_owner_uri = format!("/v1/rooms/{}/members/{}", room.network_id, owner.peer_id);
    let (st_kick, _, _) = harness
        .call_json::<()>(
            Method::DELETE,
            &kick_owner_uri,
            Some((&member.peer_id, &member.auth_token)),
            None,
        )
        .await;
    assert_eq!(st_kick, StatusCode::FORBIDDEN);

    let leave = format!("/v1/rooms/{}/leave", room.network_id);
    let (status, _, _) = harness
        .call_json::<()>(
            Method::POST,
            &leave,
            Some((&owner.peer_id, &owner.auth_token)),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT);
    let (status, _, _) = harness
        .call_json::<()>(
            Method::POST,
            &leave,
            Some((&member.peer_id, &member.auth_token)),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _, _) = harness
        .call_json(
            Method::POST,
            "/v1/rooms/join",
            Some((&member.peer_id, &member.auth_token)),
            Some(&serde_json::json!({"room_code":room.room_code})),
        )
        .await;
    assert_eq!(status, StatusCode::OK);

    // 7. Owner revokes member -> member is excluded from new snapshot and loses all room access.
    let kick_member_uri = format!("/v1/rooms/{}/members/{}", room.network_id, member.peer_id);
    let (st_revoke, _, rev_bytes) = harness
        .call_json::<()>(
            Method::DELETE,
            &kick_member_uri,
            Some((&owner.peer_id, &owner.auth_token)),
            None,
        )
        .await;
    assert_eq!(st_revoke, StatusCode::OK);
    let rev_dto: SnapshotEnvelopeDto = decode_json(&rev_bytes);
    let rev_signed = decode_signed_snapshot(&rev_dto.signed_snapshot_hex);
    let net_id = parse_network_id(&room.network_id).unwrap();
    let mut verifier = SnapshotVerifier::new(harness.authority_key.peer_id(), net_id, 0).unwrap();
    let verified = verifier
        .apply(&rev_signed, harness.now.load(Ordering::SeqCst))
        .unwrap();
    assert!(
        verified
            .members
            .iter()
            .all(|m| m.peer_id.as_ref() != member_key.peer_id().0),
        "revoked member must not remain in SignedSnapshot"
    );

    let owner_auth = Some((owner.peer_id.as_str(), owner.auth_token.as_str()));
    let (again, _, _) = harness
        .call_json::<()>(Method::DELETE, &kick_member_uri, owner_auth, None)
        .await;
    assert_eq!(again, StatusCode::FORBIDDEN);
    let (ok, _, after) = harness
        .call_json::<()>(Method::GET, &snap_uri, owner_auth, None)
        .await;
    assert_eq!(ok, StatusCode::OK);
    assert_eq!(
        decode_json::<SnapshotEnvelopeDto>(&after).version,
        rev_dto.version
    );

    let (st_after_rev, _, _) = harness
        .call_json::<()>(
            Method::GET,
            &snap_uri,
            Some((&member.peer_id, &member.auth_token)),
            None,
        )
        .await;
    assert_eq!(st_after_rev, StatusCode::FORBIDDEN);

    let (st_rejoin, _, _) = harness
        .call_json(
            Method::POST,
            "/v1/rooms/join",
            Some((&member.peer_id, &member.auth_token)),
            Some(&serde_json::json!({ "room_code": room.room_code })),
        )
        .await;
    assert_eq!(st_rejoin, StatusCode::FORBIDDEN);
    assert_eq!(harness.state.collect_idle_rooms(60).await.unwrap(), 0);
    harness.advance_secs(365 * 86400);
    assert_eq!(harness.state.collect_idle_rooms(0).await.unwrap(), 0);
    assert!(harness.state.collect_idle_rooms(60).await.unwrap() > 0);
    assert_eq!(harness.state.collect_idle_rooms(60).await.unwrap(), 0);
}

#[derive(Clone, Default)]
struct VecLogWriter(Arc<Mutex<Vec<u8>>>);

struct BufferGuard(Arc<Mutex<Vec<u8>>>);

impl Write for BufferGuard {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl<'a> MakeWriter<'a> for VecLogWriter {
    type Writer = BufferGuard;

    fn make_writer(&'a self) -> Self::Writer {
        BufferGuard(Arc::clone(&self.0))
    }
}

fn global_log_writer() -> &'static VecLogWriter {
    static WRITER: OnceLock<VecLogWriter> = OnceLock::new();
    WRITER.get_or_init(|| {
        let writer = VecLogWriter::default();
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::TRACE)
            .with_ansi(false)
            .with_writer(writer.clone())
            .finish();
        let _ = tracing::subscriber::set_global_default(subscriber);
        writer
    })
}

#[tokio::test]
async fn room_code_is_redacted_and_never_written_to_logs() {
    let writer = global_log_writer();

    let code = RedactedRoomCode::parse("482915").unwrap();
    assert!(!format!("{code:?}").contains("482915"));
    assert!(!format!("{code}").contains("482915"));

    let harness = TestHarness::new().await;
    let (_, owner) = harness.register_seed(40, "owner").await;
    let (_, joiner) = harness.register_seed(41, "joiner").await;
    assert!(!format!("{owner:?}").contains(&owner.auth_token));

    let (_, _, create_bytes) = harness
        .call_json(
            Method::POST,
            "/v1/rooms",
            Some((&owner.peer_id, &owner.auth_token)),
            Some(&CreateRoomRequest {
                room_name: "redacted-room-audit".to_owned(),
                subnet_cidr: None,
                snapshot_ttl_secs: None,
                offline_grace_secs: None,
                room_code_ttl_secs: None,
            }),
        )
        .await;
    let room: CreateRoomResponse = decode_json(&create_bytes);
    let secret_code = room.room_code.clone();
    assert!(!format!("{room:?}").contains(&secret_code));

    let start_offset = writer.0.lock().unwrap().len();

    let (st_ok, _, _) = harness
        .call_json(
            Method::POST,
            "/v1/rooms/join",
            Some((&joiner.peer_id, &joiner.auth_token)),
            Some(&serde_json::json!({ "room_code": secret_code })),
        )
        .await;
    assert_eq!(st_ok, StatusCode::OK);

    let wrong_code = if secret_code == "918273" {
        "372819"
    } else {
        "918273"
    };
    let (st_bad, _, err_bytes) = harness
        .call_json(
            Method::POST,
            "/v1/rooms/join",
            Some((&joiner.peer_id, &joiner.auth_token)),
            Some(&serde_json::json!({ "room_code": wrong_code })),
        )
        .await;
    assert_eq!(st_bad, StatusCode::NOT_FOUND);
    let err_text = String::from_utf8_lossy(&err_bytes);
    assert!(!err_text.contains(wrong_code));

    for invalid in [
        serde_json::json!(643782),
        serde_json::json!({"nested": "643782"}),
    ] {
        let (status, _, response) = harness
            .call_json(
                Method::POST,
                "/v1/rooms/join",
                Some((&joiner.peer_id, &joiner.auth_token)),
                Some(&serde_json::json!({"room_code": invalid})),
            )
            .await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
        assert!(!String::from_utf8_lossy(&response).contains("643782"));
        assert_eq!(
            decode_json::<ErrorBody>(&response).message,
            "invalid room join request"
        );
    }

    let full_logs = String::from_utf8(writer.0.lock().unwrap().clone()).unwrap();
    let slice_logs = &full_logs[start_offset..];
    assert!(!slice_logs.contains("643782"));
    assert!(
        full_logs.contains("room created") && slice_logs.contains("member joined room"),
        "expected structured control events in captured logs, got: {full_logs}"
    );
    assert!(
        !slice_logs.contains(&secret_code),
        "plaintext room_code leaked into logs: {slice_logs}"
    );
    assert!(
        !slice_logs.contains(wrong_code),
        "rejected room_code leaked into logs: {slice_logs}"
    );
}

#[tokio::test]
async fn multi_region_single_instance_failover_nat_lease_rebuild_and_directory() {
    let shared_store = Store::open_in_memory().await.unwrap();
    let now = Arc::new(AtomicU64::new(1_700_000_000));
    let mut bootstrap = sample_bootstrap_directory();

    let authority_a = DeviceKey::from_seed(&[0x77; 32]);
    let authority_b = DeviceKey::from_seed(&[0x77; 32]);
    let authority_id = authority_a.peer_id();
    let hmac_secret = [0x33; 32];

    let listener_a = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr_a = listener_a.local_addr().unwrap();
    let listener_b = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr_b = listener_b.local_addr().unwrap();

    bootstrap.ingresses[0].endpoint_url = format!("http://{addr_a}");
    bootstrap.ingresses[1].endpoint_url = format!("http://{addr_b}");
    shared_store
        .seed_directory(&bootstrap, authority_id, now.load(Ordering::SeqCst))
        .await
        .unwrap();

    let clock_a = Arc::clone(&now);
    let mut cfg_a = ControlConfig::new("region-a", authority_a, hmac_secret);
    cfg_a.isolated_development = true;
    cfg_a.clock = Arc::new(move || clock_a.load(Ordering::SeqCst));
    let app_a = build_router(ControlState::new(shared_store.clone(), cfg_a));

    let clock_b = Arc::clone(&now);
    let mut cfg_b = ControlConfig::new("region-b", authority_b, hmac_secret);
    cfg_b.isolated_development = true;
    cfg_b.clock = Arc::new(move || clock_b.load(Ordering::SeqCst));
    let app_b = build_router(ControlState::new(shared_store.clone(), cfg_b));

    let (shutdown_a_tx, shutdown_a_rx) = tokio::sync::oneshot::channel::<()>();
    let server_a = tokio::spawn(async move {
        axum::serve(
            listener_a,
            app_a.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .with_graceful_shutdown(async {
            let _ = shutdown_a_rx.await;
        })
        .await
        .unwrap();
    });
    let (_shutdown_b_tx, shutdown_b_rx) = tokio::sync::oneshot::channel::<()>();
    let _server_b = tokio::spawn(async move {
        axum::serve(
            listener_b,
            app_b.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .with_graceful_shutdown(async {
            let _ = shutdown_b_rx.await;
        })
        .await
        .unwrap();
    });

    // Helper using hyper-free raw HTTP/1.1 over tokio::net::TcpStream for real socket ConnectInfo testing.
    async fn http_call(
        addr: SocketAddr,
        method: &str,
        path: &str,
        auth: Option<(&str, &str)>,
        json_body: Option<String>,
    ) -> (u16, Bytes) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        let body = json_body.unwrap_or_default();
        let mut req = format!(
            "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\nX-Ara-Api-Range: 1-2\r\nContent-Length: {}\r\n",
            body.len()
        );
        if !body.is_empty() {
            req.push_str("Content-Type: application/json\r\n");
        }
        if let Some((peer, tok)) = auth {
            req.push_str(&format!(
                "x-ara-peer-id: {peer}\r\nAuthorization: Bearer {tok}\r\n"
            ));
        }
        req.push_str("\r\n");
        req.push_str(&body);
        stream.write_all(req.as_bytes()).await.unwrap();
        let mut raw = Vec::new();
        stream.read_to_end(&mut raw).await.unwrap();
        let split = raw
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .expect("http header terminator");
        let head = std::str::from_utf8(&raw[..split]).unwrap();
        let status: u16 = head
            .lines()
            .next()
            .unwrap()
            .split_whitespace()
            .nth(1)
            .unwrap()
            .parse()
            .unwrap();
        (status, Bytes::copy_from_slice(&raw[split + 4..]))
    }

    let key_a = DeviceKey::from_seed(&[0x51; 32]);
    let key_b = DeviceKey::from_seed(&[0x52; 32]);

    let (st_reg_a, bytes_a) = http_call(
        addr_a,
        "POST",
        "/v1/devices",
        None,
        Some(
            serde_json::to_string(&RegisterDeviceRequest {
                peer_id: hex::encode(key_a.peer_id().0),
                display_name: "peer-a".to_owned(),
                passkey_secret_hex: None,
            })
            .unwrap(),
        ),
    )
    .await;
    assert_eq!(st_reg_a, 201);
    let reg_a: RegisterDeviceResponse = decode_json(&bytes_a);

    let (st_reg_b, bytes_b) = http_call(
        addr_b,
        "POST",
        "/v1/devices",
        None,
        Some(
            serde_json::to_string(&RegisterDeviceRequest {
                peer_id: hex::encode(key_b.peer_id().0),
                display_name: "peer-b".to_owned(),
                passkey_secret_hex: None,
            })
            .unwrap(),
        ),
    )
    .await;
    assert_eq!(st_reg_b, 201);
    let reg_b: RegisterDeviceResponse = decode_json(&bytes_b);

    // Fetch multi-ingress & R1<->R2 Relay directory from Region A.
    let (st_dir, dir_bytes) = http_call(
        addr_a,
        "GET",
        "/v1/directory",
        Some((&reg_a.peer_id, &reg_a.auth_token)),
        None,
    )
    .await;
    assert_eq!(st_dir, 200);
    let dir: DirectoryResponse = decode_json(&dir_bytes);
    assert_eq!(dir.ingresses[0].region, "region-a");
    assert_eq!(dir.ingresses[1].region, "region-b");
    assert_eq!(dir.relays.len(), 2);
    assert_eq!(dir.interconnect_policies.len(), 2);

    // Create room & join on Region A, exchange NAT candidate leases.
    let (_, room_bytes) = http_call(
        addr_a,
        "POST",
        "/v1/rooms",
        Some((&reg_a.peer_id, &reg_a.auth_token)),
        Some(
            serde_json::to_string(&CreateRoomRequest {
                room_name: "failover-room".to_owned(),
                subnet_cidr: None,
                snapshot_ttl_secs: Some(120),
                offline_grace_secs: Some(600),
                room_code_ttl_secs: None,
            })
            .unwrap(),
        ),
    )
    .await;
    let room: CreateRoomResponse = decode_json(&room_bytes);

    let (_, join_bytes) = http_call(
        addr_a,
        "POST",
        "/v1/rooms/join",
        Some((&reg_b.peer_id, &reg_b.auth_token)),
        Some(serde_json::json!({ "room_code": room.room_code }).to_string()),
    )
    .await;
    let joined: JoinRoomResponse = decode_json(&join_bytes);
    assert_eq!(joined.snapshot.version, 2);

    let net_id = parse_network_id(&room.network_id).unwrap();
    let mut peer_verifier = SnapshotVerifier::new(authority_id, net_id, 0).unwrap();
    let snap_v2 = decode_signed_snapshot(&joined.snapshot.signed_snapshot_hex);
    peer_verifier
        .apply(&snap_v2, now.load(Ordering::SeqCst))
        .expect("peer applies v2 before failover");

    let cand_path = format!("/v1/rooms/{}/candidates", room.network_id);
    let (st_c1, _) = http_call(
        addr_a,
        "PUT",
        &cand_path,
        Some((&reg_a.peer_id, &reg_a.auth_token)),
        Some(
            serde_json::to_string(&UpsertCandidatesRequest {
                generation: 1,
                ttl_secs: 20,
                candidates: vec![CandidateEndpoint {
                    addr: "198.51.100.50:51820".parse().unwrap(),
                    transport: NatTransport::Quic,
                    priority: 100,
                }],
            })
            .unwrap(),
        ),
    )
    .await;
    assert_eq!(st_c1, 200);

    // Simulate single-instance crash of Region A (`ara-control-a`)!
    let _ = shutdown_a_tx.send(());
    server_a.await.unwrap();
    // A refused loopback connect can take over two seconds on Windows.
    tokio::time::timeout(std::time::Duration::from_secs(10), async {
        while tokio::net::TcpStream::connect(addr_a).await.is_ok() {
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("region A listener remained reachable after shutdown");

    // Advance beyond the NAT lease, but within the signed snapshot grace period.
    let t_failover = now.fetch_add(30, Ordering::SeqCst) + 30;
    assert!(
        peer_verifier.current(t_failover).is_ok(),
        "signed snapshot must remain valid in the verifier during the control outage"
    );

    // Fail over to Region B (`addr_b` from `dir.ingresses[1]`): expired lease was pruned, rebuild lease cleanly!
    let (st_list_empty, empty_bytes) = http_call(
        addr_b,
        "GET",
        &cand_path,
        Some((&reg_b.peer_id, &reg_b.auth_token)),
        None,
    )
    .await;
    assert_eq!(st_list_empty, 200);
    let empty_leases: Vec<CandidateLeaseDto> = decode_json(&empty_bytes);
    assert!(empty_leases.is_empty());

    let (st_rebuild, _) = http_call(
        addr_b,
        "PUT",
        &cand_path,
        Some((&reg_a.peer_id, &reg_a.auth_token)),
        Some(
            serde_json::to_string(&UpsertCandidatesRequest {
                generation: 2,
                ttl_secs: 30,
                candidates: vec![CandidateEndpoint {
                    addr: "198.51.100.51:51820".parse().unwrap(),
                    transport: NatTransport::Quic,
                    priority: 110,
                }],
            })
            .unwrap(),
        ),
    )
    .await;
    assert_eq!(st_rebuild, 200);

    let (st_list_rebuilt, rebuilt_bytes) = http_call(
        addr_b,
        "GET",
        &cand_path,
        Some((&reg_b.peer_id, &reg_b.auth_token)),
        None,
    )
    .await;
    assert_eq!(st_list_rebuilt, 200);
    let rebuilt_leases: Vec<CandidateLeaseDto> = decode_json(&rebuilt_bytes);
    assert_eq!(rebuilt_leases.len(), 1);
    assert_eq!(rebuilt_leases[0].generation, 2);

    // Verify ACL deny rule hides NAT candidates between blocked peers.
    let acl_path = format!("/v1/rooms/{}/acl", room.network_id);
    let (st_deny, _) = http_call(
        addr_b,
        "PUT",
        &acl_path,
        Some((&reg_a.peer_id, &reg_a.auth_token)),
        Some(
            serde_json::to_string(&AclRuleDto {
                src_peer_id: reg_b.peer_id.clone(),
                dst_peer_id: reg_a.peer_id.clone(),
                allow_network: false,
            })
            .unwrap(),
        ),
    )
    .await;
    assert_eq!(st_deny, 204);

    let (_, filtered_bytes) = http_call(
        addr_b,
        "GET",
        &cand_path,
        Some((&reg_b.peer_id, &reg_b.auth_token)),
        None,
    )
    .await;
    let filtered_leases: Vec<CandidateLeaseDto> = decode_json(&filtered_bytes);
    assert!(filtered_leases.is_empty());

    // Publish monotonic snapshot v4 on Region B (v3 was minted by ACL deny) and verify with SnapshotVerifier!
    let pub_path = format!("/v1/rooms/{}/snapshots", room.network_id);
    let (st_v3, v3_bytes) = http_call(
        addr_b,
        "POST",
        &pub_path,
        Some((&reg_a.peer_id, &reg_a.auth_token)),
        Some("{}".to_owned()),
    )
    .await;
    assert_eq!(st_v3, 200);
    let snap_v3_dto: SnapshotEnvelopeDto = decode_json(&v3_bytes);
    assert_eq!(snap_v3_dto.version, 4);
    let snap_v3 = decode_signed_snapshot(&snap_v3_dto.signed_snapshot_hex);
    assert_eq!(
        peer_verifier.apply(&snap_v3, t_failover).unwrap().version,
        4
    );
}

#[tokio::test]
async fn governor_rate_limiter_throttles_bursts_with_retry_after() {
    let harness = TestHarness::with_rate_limit(RateLimitConfig {
        api_per_second: NonZeroU32::new(1).unwrap(),
        api_burst: NonZeroU32::new(5).unwrap(),
        join_per_minute: NonZeroU32::new(1).unwrap(),
        join_burst: NonZeroU32::new(2).unwrap(),
    })
    .await;
    let (_, peer) = harness.register_seed(60, "rate-limited-peer").await;

    // Join endpoint has burst = 2: first 2 attempts execute (returning 404 for unknown code), 3rd gets 429,
    // even if a caller attempts to rotate a different `x-ara-peer-id` header!
    let (_, other_peer) = harness.register_seed(61, "other-peer").await;
    for attempt in 1..=3 {
        let auth = if attempt == 3 {
            (&other_peer.peer_id, &other_peer.auth_token)
        } else {
            (&peer.peer_id, &peer.auth_token)
        };
        let (st, headers, bytes) = harness
            .call_json(
                Method::POST,
                "/v1/rooms/join",
                Some((auth.0, auth.1)),
                Some(&serde_json::json!({ "room_code": "000000" })),
            )
            .await;
        if attempt <= 2 {
            assert_eq!(st, StatusCode::NOT_FOUND);
        } else {
            assert_eq!(st, StatusCode::TOO_MANY_REQUESTS);
            assert!(headers.contains_key(header::RETRY_AFTER));
            let err: ErrorBody = decode_json(&bytes);
            assert_eq!(err.error_code, ErrorCode::Busy as i32);
        }
    }
}

#[tokio::test]
async fn readiness_requires_verified_transport_or_explicit_isolation() {
    for (isolated, expected) in [
        (false, StatusCode::SERVICE_UNAVAILABLE),
        (true, StatusCode::OK),
    ] {
        let mut cfg = ControlConfig::new("probe", DeviceKey::from_seed(&[2; 32]), [1; 32]);
        cfg.isolated_development = isolated;
        let app = build_router(ControlState::new(
            Store::open_in_memory().await.unwrap(),
            cfg,
        ));
        for (path, status) in [("/healthz", StatusCode::OK), ("/readyz", expected)] {
            let probe = Request::get(path)
                .header("x-forwarded-client-cert", "untrusted")
                .body(Body::empty())
                .unwrap();
            assert_eq!(app.clone().oneshot(probe).await.unwrap().status(), status);
        }
    }
    let closed = Store::open_in_memory().await.unwrap();
    closed.close().await;
    let mut cfg = ControlConfig::new("probe", DeviceKey::from_seed(&[2; 32]), [1; 32]);
    cfg.isolated_development = true;
    let app = build_router(ControlState::new(closed, cfg));
    let req = Request::get("/readyz").body(Body::empty()).unwrap();
    assert_eq!(
        app.oneshot(req).await.unwrap().status(),
        StatusCode::SERVICE_UNAVAILABLE
    );
}

#[tokio::test]
async fn untrusted_public_key_cannot_enroll_by_default() {
    let cfg = ControlConfig::new("secure", DeviceKey::from_seed(&[2; 32]), [1; 32]);
    let app = build_router(ControlState::new(
        Store::open_in_memory().await.unwrap(),
        cfg,
    ));
    let peer_id = hex::encode(DeviceKey::from_seed(&[3; 32]).peer_id().0);
    let req = Request::post("/v1/devices")
        .header(header::CONTENT_TYPE, "application/json")
        .header("x-ara-peer-id", &peer_id)
        .header("x-forwarded-client-cert", &peer_id)
        .body(Body::from(
            serde_json::json!({"peer_id":peer_id,"display_name":"test"}).to_string(),
        ))
        .unwrap();
    let resp = app.oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn failed_seed_is_atomic_even_when_a_device_claims_the_last_relay() {
    let auth = DeviceKey::from_seed(&[99; 32]).peer_id();
    let store = Store::open_in_memory().await.unwrap();
    let cfg = sample_bootstrap_directory();
    let collision = ara_control::model::parse_peer_id(&cfg.relays[1].peer_id).unwrap();
    store
        .register_device(collision, "device", None, auth, &[11; 32], 100)
        .await
        .unwrap();
    assert_eq!(
        store
            .seed_directory(&cfg, auth, 100)
            .await
            .unwrap_err()
            .code,
        ErrorCode::Forbidden
    );
    let directory = store.get_directory("region-a", auth, 100).await.unwrap();
    assert!(directory.ingresses.is_empty());
    assert!(directory.relays.is_empty());
    assert!(directory.interconnect_policies.is_empty());
    let mut bad_policy = cfg;
    bad_policy.relays.truncate(1);
    assert_eq!(
        store
            .seed_directory(&bad_policy, auth, 100)
            .await
            .unwrap_err()
            .code,
        ErrorCode::NotFound
    );
    assert_eq!(
        store.get_directory("region-a", auth, 100).await.unwrap(),
        directory
    );
}

#[tokio::test]
async fn failed_snapshot_does_not_commit_grant_or_revocation() {
    let h = TestHarness::new().await;
    let (_, owner) = h.register_seed(1, "owner").await;
    let (peer_key, peer) = h.register_seed(2, "member").await;
    let owner_auth = Some((owner.peer_id.as_str(), owner.auth_token.as_str()));
    let peer_auth = Some((peer.peer_id.as_str(), peer.auth_token.as_str()));
    let (_, _, raw) = h
        .call_json(
            Method::POST,
            "/v1/rooms",
            owner_auth,
            Some(&serde_json::json!({"room_name":"rollback"})),
        )
        .await;
    let room: CreateRoomResponse = decode_json(&raw);
    let (joined, _, _) = h
        .call_json(
            Method::POST,
            "/v1/rooms/join",
            peer_auth,
            Some(&serde_json::json!({"room_code":room.room_code})),
        )
        .await;
    assert_eq!(joined, StatusCode::OK);
    let endpoint = format!("/v1/rooms/{}", room.network_id);
    let now = h.now.swap(u64::MAX, Ordering::SeqCst);
    let (grant, _, _) = h
        .call_json(
            Method::PUT,
            &format!("{endpoint}/file-grants"),
            owner_auth,
            Some(&FileGrantRequest {
                target_peer_id: peer.peer_id.clone(),
                allow_files: true,
                expires_at_unix_secs: None,
            }),
        )
        .await;
    assert!(!grant.is_success());
    h.now.store(now, Ordering::SeqCst);
    let (_, _, bytes) = h
        .call_json(
            Method::POST,
            &format!("{endpoint}/snapshots"),
            owner_auth,
            Some(&serde_json::json!({})),
        )
        .await;
    let envelope: SnapshotEnvelopeDto = decode_json(&bytes);
    let net = parse_network_id(&room.network_id).unwrap();
    let mut verifier = SnapshotVerifier::new(h.authority_key.peer_id(), net, 0).unwrap();
    let snapshot = verifier
        .apply(&decode_signed_snapshot(&envelope.signed_snapshot_hex), now)
        .unwrap();
    assert!(
        !snapshot
            .members
            .iter()
            .find(|m| m.peer_id[..] == peer_key.peer_id().0)
            .unwrap()
            .allow_files
    );
    h.now.store(u64::MAX, Ordering::SeqCst);
    let (revoked, _, _) = h
        .call_json::<()>(
            Method::DELETE,
            &format!("{endpoint}/members/{}", peer.peer_id),
            owner_auth,
            None,
        )
        .await;
    assert!(!revoked.is_success());
    h.now.store(now, Ordering::SeqCst);
    let (status, _, _) = h
        .call_json::<()>(
            Method::GET,
            &format!("{endpoint}/snapshots/latest"),
            peer_auth,
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn version_endpoint_and_cross_version_compatibility() {
    let harness = TestHarness::new().await;
    let app = harness.app;

    let ver_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/v1/version")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ver_resp.status(), StatusCode::OK);
    assert_eq!(
        ver_resp.headers().get("x-ara-component").unwrap(),
        "control"
    );
    assert_eq!(
        ver_resp.headers().get("x-ara-version").unwrap(),
        env!("CARGO_PKG_VERSION")
    );
    assert_eq!(ver_resp.headers().get("x-ara-api-range").unwrap(), "1-2");
    let body = axum::body::to_bytes(ver_resp.into_body(), 4096)
        .await
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(json["component"], "control");
    assert_eq!(json["api_min"], 1);
    assert_eq!(json["api_max"], 2);

    // Cross-version client supporting API 1-2 connects cleanly.
    let key = DeviceKey::from_seed(&[0x55; 32]);
    let peer_hex = hex::encode(key.peer_id().0);
    let ok_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/devices")
                .header("content-type", "application/json")
                .header("x-ara-client-version", "0.9.0")
                .header("x-ara-api-range", "1-2")
                .body(Body::from(
                    serde_json::to_vec(&serde_json::json!({
                        "peer_id": peer_hex,
                        "display_name": "cross-ver"
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ok_resp.status(), StatusCode::CREATED);

    // Conflicting API range (3-4 vs control 1-2) returns 426 Upgrade Required.
    let conflict_resp = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/devices")
                .header("content-type", "application/json")
                .header("x-ara-api-range", "3-4")
                .body(Body::from(
                    serde_json::to_vec(&serde_json::json!({
                        "peer_id": peer_hex,
                        "display_name": "conflict"
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(conflict_resp.status(), StatusCode::UPGRADE_REQUIRED);
}

#[tokio::test]
async fn new_control_endpoints_and_acl_cleanup_on_revoke() {
    use ara_control::model::{BootstrapDirectoryConfig, DeleteAclRuleRequest, RelayDirectoryEntry};

    let store = Store::open_in_memory().await.unwrap();
    let harness = TestHarness::with_store_and_rate_limit(
        store.clone(),
        RateLimitConfig {
            api_per_second: NonZeroU32::new(1_000).unwrap(),
            api_burst: NonZeroU32::new(2_000).unwrap(),
            join_per_minute: NonZeroU32::new(1_000).unwrap(),
            join_burst: NonZeroU32::new(1_000).unwrap(),
        },
    );
    let (_, owner) = harness.register_seed(1, "owner").await;
    let (_, member) = harness.register_seed(2, "member").await;
    let (_, other) = harness.register_seed(3, "other").await;
    let owner_auth = (owner.peer_id.as_str(), owner.auth_token.as_str());
    let member_auth = (member.peer_id.as_str(), member.auth_token.as_str());
    let other_auth = (other.peer_id.as_str(), other.auth_token.as_str());
    let auth_id = harness.authority_key.peer_id();
    let now = harness.now.load(Ordering::SeqCst);

    // Seed one relay so heartbeat endpoint has a target.
    store
        .seed_directory(
            &BootstrapDirectoryConfig {
                relays: vec![RelayDirectoryEntry {
                    relay_id: "r1".to_owned(),
                    region: "us-east".to_owned(),
                    peer_id: hex::encode(DeviceKey::from_seed(&[0x77; 32]).peer_id().0),
                    udp_endpoint: "127.0.0.1:4000".to_owned(),
                    tcp_endpoint: None,
                    capacity_mbps: 100,
                    healthy: true,
                    lease_expires_at_unix_secs: now + 60,
                }],
                ..Default::default()
            },
            auth_id,
            now,
        )
        .await
        .unwrap();

    // Create room, rotate code, join member via rotated code.
    let (st, _, raw) = harness
        .call_json(
            Method::POST,
            "/v1/rooms",
            Some(owner_auth),
            Some(&serde_json::json!({ "room_name": "ops" })),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);
    let created: serde_json::Value = decode_json(&raw);
    let nid = created["network_id"].as_str().unwrap().to_owned();
    let old_code = created["room_code"].as_str().unwrap().to_owned();

    let (st, _, raw) = harness
        .call_json::<serde_json::Value>(
            Method::POST,
            &format!("/v1/rooms/{nid}/room-code/rotate"),
            Some(owner_auth),
            None,
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    let rotated: serde_json::Value = decode_json(&raw);
    let new_code = rotated["room_code"].as_str().unwrap().to_owned();
    assert_ne!(old_code, new_code);

    let (st, _, _) = harness
        .call_json(
            Method::POST,
            "/v1/rooms/join",
            Some(member_auth),
            Some(&serde_json::json!({ "room_code": old_code })),
        )
        .await;
    assert_eq!(st, StatusCode::NOT_FOUND);

    let (st, _, _) = harness
        .call_json(
            Method::POST,
            "/v1/rooms/join",
            Some(member_auth),
            Some(&serde_json::json!({ "room_code": new_code })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);

    // List rooms for member.
    let (st, _, raw) = harness
        .call_json::<serde_json::Value>(Method::GET, "/v1/rooms", Some(member_auth), None)
        .await;
    assert_eq!(st, StatusCode::OK);
    let rooms: serde_json::Value = decode_json(&raw);
    assert_eq!(rooms.as_array().unwrap().len(), 1);

    // Set ACL rule, list file grants, revoke member and verify ACL cleanup.
    let (st, _, _) = harness
        .call_json(
            Method::PUT,
            &format!("/v1/rooms/{nid}/acl"),
            Some(owner_auth),
            Some(&serde_json::json!({
                "src_peer_id": owner.peer_id,
                "dst_peer_id": member.peer_id,
                "allow_network": false
            })),
        )
        .await;
    assert_eq!(st, StatusCode::NO_CONTENT);

    let (st, _, raw) = harness
        .call_json::<serde_json::Value>(
            Method::GET,
            &format!("/v1/rooms/{nid}/file-grants"),
            Some(owner_auth),
            None,
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    let grants: serde_json::Value = decode_json(&raw);
    assert_eq!(grants.as_array().unwrap().len(), 2);

    let (st, _, _) = harness
        .call_json::<serde_json::Value>(
            Method::DELETE,
            &format!("/v1/rooms/{nid}/members/{}", member.peer_id),
            Some(owner_auth),
            None,
        )
        .await;
    assert_eq!(st, StatusCode::OK);

    let (st, _, raw) = harness
        .call_json::<serde_json::Value>(
            Method::GET,
            &format!("/v1/rooms/{nid}/acl"),
            Some(owner_auth),
            None,
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    let acl_after: serde_json::Value = decode_json(&raw);
    assert!(acl_after.as_array().unwrap().is_empty());

    // Other joins, owner sets and deletes an explicit ACL rule, other voluntarily leaves, then owner deletes room.
    let (st, _, _) = harness
        .call_json(
            Method::POST,
            "/v1/rooms/join",
            Some(other_auth),
            Some(&serde_json::json!({ "room_code": new_code })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    let (st, _, _) = harness
        .call_json(
            Method::PUT,
            &format!("/v1/rooms/{nid}/acl"),
            Some(owner_auth),
            Some(&serde_json::json!({
                "src_peer_id": owner.peer_id,
                "dst_peer_id": other.peer_id,
                "allow_network": true
            })),
        )
        .await;
    assert_eq!(st, StatusCode::NO_CONTENT);
    let del_acl = DeleteAclRuleRequest {
        src_peer_id: owner.peer_id.clone(),
        dst_peer_id: other.peer_id.clone(),
    };
    let (st, _, _) = harness
        .call_json(
            Method::DELETE,
            &format!("/v1/rooms/{nid}/acl"),
            Some(owner_auth),
            Some(&del_acl),
        )
        .await;
    assert_eq!(st, StatusCode::NO_CONTENT);
    let (st, _, _) = harness
        .call_json::<serde_json::Value>(
            Method::POST,
            &format!("/v1/rooms/{nid}/leave"),
            Some(other_auth),
            None,
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    let (st, _, _) = harness
        .call_json::<serde_json::Value>(
            Method::DELETE,
            &format!("/v1/rooms/{nid}"),
            Some(owner_auth),
            None,
        )
        .await;
    assert_eq!(st, StatusCode::NO_CONTENT);

    // Relay heartbeat extends lease.
    let (st, _, raw) = harness
        .call_json(
            Method::POST,
            "/v1/directory/relays/r1/heartbeat",
            None,
            Some(&serde_json::json!({ "healthy": true, "lease_ttl_secs": 300 })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    let hb: serde_json::Value = decode_json(&raw);
    assert_eq!(
        hb["lease_expires_at_unix_secs"].as_u64().unwrap(),
        now + 300
    );

    // Device global revoke blocks subsequent auth calls.
    let (st, _, _) = harness
        .call_json::<serde_json::Value>(
            Method::DELETE,
            &format!("/v1/devices/{}", other.peer_id),
            Some(other_auth),
            None,
        )
        .await;
    assert_eq!(st, StatusCode::NO_CONTENT);
    let (st, _, _) = harness
        .call_json::<serde_json::Value>(Method::GET, "/v1/rooms", Some(other_auth), None)
        .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn sqlite_idempotency_evicts_instead_of_wedging() {
    use ara_control::idempotency::{IdempotencyKey, MAX_IDEMPOTENCY_ENTRIES};
    let store = Store::open_in_memory().await.unwrap();
    let auth = DeviceKey::from_seed(&[0x91; 32]);
    let secret = [0x93; 32];
    for i in 0..=MAX_IDEMPOTENCY_ENTRIES {
        let key = IdempotencyKey::parse(&format!("ev-{i}")).unwrap();
        let mut seed = [0u8; 32];
        seed[..8].copy_from_slice(&(i as u64).to_le_bytes());
        seed[31] = 0xaa;
        let p = DeviceKey::from_seed(&seed).peer_id();
        store
            .register_device_idempotent(
                p,
                "ev",
                None,
                auth.peer_id(),
                &secret,
                100 + i as u64,
                Some(&key),
            )
            .await
            .unwrap();
    }
}

#[tokio::test]
async fn passkey_lifecycle_enrollment_limits_expiry_revoke_and_hijack_guard() {
    use ara_control::model::{
        CreatePasskeyRequest, CreatePasskeyResponse, PasskeySummaryDto, RedeemPasskeyResponse,
    };
    use ara_proto::passkey::{PasskeyToken, encode_hex, parse_passkey_input};

    let authority_key = DeviceKey::from_seed(&[0xB1; 32]);
    let authority_id = authority_key.peer_id();
    let hmac_secret = [0xC2; 32];
    let now = Arc::new(AtomicU64::new(1_700_000_000));
    let clock_now = Arc::clone(&now);
    let mut cfg = ControlConfig::new("region-pk", authority_key, hmac_secret);
    cfg.isolated_development = true;
    cfg.public_https = true;
    cfg.require_passkey = true;
    cfg.public_url = Some("https://ctrl.example.com:8443".to_owned());
    cfg.clock = Arc::new(move || clock_now.load(Ordering::SeqCst));
    cfg.rate_limit = RateLimitConfig {
        api_per_second: NonZeroU32::new(1_000).unwrap(),
        api_burst: NonZeroU32::new(2_000).unwrap(),
        join_per_minute: NonZeroU32::new(1_000).unwrap(),
        join_burst: NonZeroU32::new(1_000).unwrap(),
    };
    let state = ControlState::new(Store::open_in_memory().await.unwrap(), cfg);
    let app = build_router(state.clone());

    let call =
        |method: Method, uri: String, auth: Option<(String, String)>, body: Option<Vec<u8>>| {
            let app = app.clone();
            let now_val = now.load(Ordering::SeqCst);
            async move {
                let mut b = Request::builder().method(method.clone()).uri(&uri);
                if let Some((pid, tok)) = auth {
                    b = b
                        .header("x-ara-peer-id", pid)
                        .header(header::AUTHORIZATION, format!("Bearer {tok}"));
                }
                let req_body = match body {
                    Some(bytes) => {
                        if matches!(uri.as_str(), "/v1/devices" | "/v1/passkeys/redeem")
                            && let Ok(v) = serde_json::from_slice::<serde_json::Value>(&bytes)
                            && let Some(peer_hex) = v.get("peer_id").and_then(|x| x.as_str())
                        {
                            let signer = (1u8..=5u8).find_map(|sb| {
                                let mut s = [0u8; 32];
                                s[0] = sb;
                                s[31] = sb ^ 0x55;
                                let dk = DeviceKey::from_seed(&s);
                                (encode_hex(&dk.peer_id().0) == peer_hex).then_some(dk)
                            });
                            if let Some(dk) = signer {
                                let msg = format!(
                                    "{}\n{}\n{now_val}\n{}",
                                    method.as_str(),
                                    uri,
                                    blake3::hash(&bytes).to_hex()
                                );
                                let sig =
                                    dk.sign_domain_message(b"Ara-Control-Pop-v1\0", msg.as_bytes());
                                b = b
                                    .header("x-ara-pop-ts", now_val.to_string())
                                    .header("x-ara-pop-sig", encode_hex(&sig));
                            }
                        }
                        b = b.header(header::CONTENT_TYPE, "application/json");
                        Body::from(bytes)
                    }
                    None => Body::empty(),
                };
                let resp = app.oneshot(b.body(req_body).unwrap()).await.unwrap();
                let status = resp.status();
                let bytes = to_bytes(resp.into_body(), 1024 * 1024).await.unwrap();
                (status, bytes)
            }
        };

    let seed_key = |seed_byte: u8| {
        let mut seed = [0u8; 32];
        seed[0] = seed_byte;
        seed[31] = seed_byte ^ 0x55;
        DeviceKey::from_seed(&seed)
    };
    let peer_a = seed_key(1);
    let peer_b = seed_key(2);
    let peer_c = seed_key(3);
    let peer_d = seed_key(4);
    let peer_e = seed_key(5);
    let peer_a_hex = encode_hex(&peer_a.peer_id().0);
    let peer_b_hex = encode_hex(&peer_b.peer_id().0);
    let peer_c_hex = encode_hex(&peer_c.peer_id().0);
    let peer_d_hex = encode_hex(&peer_d.peer_id().0);
    let peer_e_hex = encode_hex(&peer_e.peer_id().0);

    // 1. Open registration is blocked when require_passkey = true.
    let (st, _) = call(
        Method::POST,
        "/v1/devices".to_owned(),
        None,
        Some(
            serde_json::to_vec(&RegisterDeviceRequest {
                peer_id: peer_a_hex.clone(),
                display_name: "a".to_owned(),
                passkey_secret_hex: None,
            })
            .unwrap(),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    // 2. Single-use enrollment passkey + redacted Debug + single-line token roundtrip.
    let enroll1 = state
        .store()
        .create_passkey(
            None,
            None,
            CreatePasskeyRequest {
                label: "enroll-once".to_owned(),
                ttl_secs: Some(300),
                max_uses: Some(1),
            },
            "https://ctrl.example.com:8443",
            authority_id,
            &hmac_secret,
            now.load(Ordering::SeqCst),
        )
        .await
        .unwrap();
    let dbg = format!("{enroll1:?}");
    assert!(!dbg.contains(&enroll1.passkey_token));
    let parsed_tok = PasskeyToken::decode_token(&enroll1.passkey_token).unwrap();
    assert_eq!(
        parse_passkey_input(&enroll1.passkey_token).unwrap(),
        parsed_tok
    );

    let (st, bytes) = call(
        Method::POST,
        "/v1/passkeys/redeem".to_owned(),
        None,
        Some(
            serde_json::to_vec(&serde_json::json!({
                "peer_id": peer_a_hex,
                "display_name": "alpha",
                "passkey_secret_hex": parsed_tok.secret_hex(),
            }))
            .unwrap(),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let redeemed_a: RedeemPasskeyResponse = decode_json(&bytes);
    let tok_a = redeemed_a.auth_token.clone().expect("auth_token");
    assert!(redeemed_a.room.is_none());

    // Exhausted single-use enrollment passkey cannot register peer B.
    let (st, _) = call(
        Method::POST,
        "/v1/passkeys/redeem".to_owned(),
        None,
        Some(
            serde_json::to_vec(&serde_json::json!({
                "peer_id": peer_b_hex,
                "display_name": "beta",
                "passkey_secret_hex": parsed_tok.secret_hex(),
            }))
            .unwrap(),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // 3. Device hijack guard: redeeming a valid passkey for existing peer A without Bearer token fails.
    let enroll2 = state
        .store()
        .create_passkey(
            None,
            None,
            CreatePasskeyRequest {
                label: "enroll-second".to_owned(),
                ttl_secs: Some(300),
                max_uses: Some(2),
            },
            "https://ctrl.example.com:8443",
            authority_id,
            &hmac_secret,
            now.load(Ordering::SeqCst),
        )
        .await
        .unwrap();
    let tok2 = parse_passkey_input(&enroll2.passkey_token).unwrap();
    let (st, _) = call(
        Method::POST,
        "/v1/passkeys/redeem".to_owned(),
        None,
        Some(
            serde_json::to_vec(&serde_json::json!({
                "peer_id": peer_a_hex,
                "display_name": "hijack",
                "passkey_secret_hex": tok2.secret_hex(),
            }))
            .unwrap(),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // 4. Enrollment passkey with 2 uses; download route is completely removed.
    let (st, pk_bytes) = call(
        Method::POST,
        "/v1/passkeys".to_owned(),
        None,
        Some(
            serde_json::to_vec(&CreatePasskeyRequest {
                label: "friends".to_owned(),
                ttl_secs: Some(300),
                max_uses: Some(2),
            })
            .unwrap(),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let enroll_pk: CreatePasskeyResponse = decode_json(&pk_bytes);
    let enroll_tok = PasskeyToken::decode_token(&enroll_pk.passkey_token).unwrap();
    let (st, _) = call(
        Method::GET,
        "/v1/passkeys/download/nonexistent-token".to_owned(),
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::NOT_FOUND);

    // Peer B and Peer C enroll with the 2-use enrollment passkey.
    let (st, b_bytes) = call(
        Method::POST,
        "/v1/passkeys/redeem".to_owned(),
        None,
        Some(
            serde_json::to_vec(&serde_json::json!({
                "peer_id": peer_b_hex,
                "display_name": "beta",
                "passkey_secret_hex": enroll_tok.secret_hex(),
            }))
            .unwrap(),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let redeemed_b: RedeemPasskeyResponse = decode_json(&b_bytes);
    let _tok_b = redeemed_b.auth_token.expect("b token");
    assert!(redeemed_b.room.is_none());

    let (st, c_bytes) = call(
        Method::POST,
        "/v1/passkeys/redeem".to_owned(),
        None,
        Some(
            serde_json::to_vec(&serde_json::json!({
                "peer_id": peer_c_hex,
                "display_name": "gamma",
                "passkey_secret_hex": enroll_tok.secret_hex(),
            }))
            .unwrap(),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let redeemed_c: RedeemPasskeyResponse = decode_json(&c_bytes);
    assert!(redeemed_c.room.is_none());

    // Third use by Peer D fails (usage limit reached).
    let (st, _) = call(
        Method::POST,
        "/v1/passkeys/redeem".to_owned(),
        None,
        Some(
            serde_json::to_vec(&serde_json::json!({
                "peer_id": peer_d_hex,
                "display_name": "delta",
                "passkey_secret_hex": enroll_tok.secret_hex(),
            }))
            .unwrap(),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    let (st, list_bytes) = call(Method::GET, "/v1/passkeys".to_owned(), None, None).await;
    assert_eq!(st, StatusCode::OK);
    let listed: Vec<PasskeySummaryDto> = decode_json(&list_bytes);
    assert!(
        listed
            .iter()
            .any(|p| p.key_id == enroll_pk.key_id && p.use_count == 2)
    );

    // Room passkey endpoint is completely removed.
    let (st, _) = call(
        Method::POST,
        "/v1/rooms/00000000000000000000000000000000/passkeys".to_owned(),
        Some((peer_a_hex.clone(), tok_a.clone())),
        Some(b"{}".to_vec()),
    )
    .await;
    assert_eq!(st, StatusCode::NOT_FOUND);

    // 5. Expiring passkey rejects after TTL elapses.
    let (st, exp_bytes) = call(
        Method::POST,
        "/v1/passkeys".to_owned(),
        None,
        Some(
            serde_json::to_vec(&CreatePasskeyRequest {
                label: "short".to_owned(),
                ttl_secs: Some(60),
                max_uses: None,
            })
            .unwrap(),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let exp_pk: CreatePasskeyResponse = decode_json(&exp_bytes);
    let exp_tok = PasskeyToken::decode_token(&exp_pk.passkey_token).unwrap();

    // 6. Permanent unlimited passkey survives long clock jump until explicitly revoked.
    let (st, perm_bytes) = call(
        Method::POST,
        "/v1/passkeys".to_owned(),
        None,
        Some(
            serde_json::to_vec(&CreatePasskeyRequest {
                label: "perm".to_owned(),
                ttl_secs: None,
                max_uses: None,
            })
            .unwrap(),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let perm_pk: CreatePasskeyResponse = decode_json(&perm_bytes);
    let perm_tok = PasskeyToken::decode_token(&perm_pk.passkey_token).unwrap();

    now.fetch_add(61, Ordering::SeqCst);
    let (st, err_bytes) = call(
        Method::POST,
        "/v1/passkeys/redeem".to_owned(),
        None,
        Some(
            serde_json::to_vec(&serde_json::json!({
                "peer_id": peer_d_hex,
                "display_name": "delta",
                "passkey_secret_hex": exp_tok.secret_hex(),
            }))
            .unwrap(),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::GONE);
    assert_eq!(
        decode_json::<ErrorBody>(&err_bytes).error_code,
        ErrorCode::Expired as i32
    );

    now.fetch_add(100_000, Ordering::SeqCst);
    let (st, d_bytes) = call(
        Method::POST,
        "/v1/passkeys/redeem".to_owned(),
        None,
        Some(
            serde_json::to_vec(&serde_json::json!({
                "peer_id": peer_d_hex,
                "display_name": "delta",
                "passkey_secret_hex": perm_tok.secret_hex(),
            }))
            .unwrap(),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(
        decode_json::<RedeemPasskeyResponse>(&d_bytes)
            .room
            .is_none()
    );

    // Revoke permanent passkey and ensure subsequent redeem fails.
    let (st, _) = call(
        Method::DELETE,
        format!("/v1/passkeys/{}", perm_pk.key_id),
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::NO_CONTENT);

    let (st, _) = call(
        Method::POST,
        "/v1/passkeys/redeem".to_owned(),
        None,
        Some(
            serde_json::to_vec(&serde_json::json!({
                "peer_id": peer_e_hex,
                "display_name": "echo",
                "passkey_secret_hex": perm_tok.secret_hex(),
            }))
            .unwrap(),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn public_https_readiness_gate() {
    use ara_control::model::NetcheckResponse;

    let mut cfg_tls =
        ControlConfig::new("region-tls", DeviceKey::from_seed(&[0xD1; 32]), [0xD2; 32]);
    cfg_tls.isolated_development = false;
    cfg_tls.public_https = true;
    let app_tls = build_router(ControlState::new(
        Store::open_in_memory().await.unwrap(),
        cfg_tls,
    ));

    let resp = app_tls
        .clone()
        .oneshot(
            Request::builder()
                .uri("/readyz")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    let resp_nc = app_tls
        .oneshot(
            Request::builder()
                .uri("/v1/netcheck")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_nc.status(), StatusCode::OK);
    let nc: NetcheckResponse =
        decode_json(&to_bytes(resp_nc.into_body(), 1024 * 64).await.unwrap());
    assert!(nc.public_https);

    let mut cfg_plain = ControlConfig::new(
        "region-plain",
        DeviceKey::from_seed(&[0xD3; 32]),
        [0xD4; 32],
    );
    cfg_plain.isolated_development = false;
    cfg_plain.public_https = false;
    let app_plain = build_router(ControlState::new(
        Store::open_in_memory().await.unwrap(),
        cfg_plain,
    ));

    let resp_plain = app_plain
        .oneshot(
            Request::builder()
                .uri("/readyz")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_plain.status(), StatusCode::SERVICE_UNAVAILABLE);
}

struct ControlChild(std::process::Child);
impl Drop for ControlChild {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[tokio::test]
async fn bootstrap_passkey_cli_defaults_and_no_secret_in_logs() {
    use std::process::{Command, Stdio};

    let dir = std::env::temp_dir().join(format!("ara-ctl-boot-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let pk_path = dir.join("boot.key");
    let bin = env!("CARGO_BIN_EXE_ara-control");

    // Removed download-link flag must fail CLI parsing.
    let bad = Command::new(bin)
        .args([
            "--bind",
            "127.0.0.1:0",
            "--bootstrap-passkey-file",
            pk_path.to_str().unwrap(),
            "--bootstrap-download-link",
            "--update-check-interval-secs",
            "0",
        ])
        .env("NO_COLOR", "1")
        .env("ARA_CONTROL_MODE", "isolated-development")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    assert!(!bad.status.success());

    let mut child = ControlChild(
        Command::new(bin)
            .arg("--signal-ready")
            .env("RUST_LOG", "warn")
            .args([
                "--bind",
                "127.0.0.1:0",
                "--bootstrap-passkey-file",
                pk_path.to_str().unwrap(),
                "--update-check-interval-secs",
                "0",
            ])
            .env("NO_COLOR", "1")
            .env("ARA_CONTROL_MODE", "isolated-development")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    );

    let (_bind, _auth) = {
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
        let mut logs = String::new();
        let stdout = child.0.stdout.take().unwrap();
        let stderr = child.0.stderr.take().unwrap();
        let (tx, mut rx) = tokio::sync::mpsc::channel::<String>(64);
        for stream in [
            Box::new(stdout) as Box<dyn std::io::Read + Send>,
            Box::new(stderr) as Box<dyn std::io::Read + Send>,
        ] {
            let tx_c = tx.clone();
            std::thread::spawn(move || {
                use std::io::{BufRead, BufReader};
                for line in BufReader::new(stream).lines().map_while(Result::ok) {
                    if tx_c.blocking_send(line).is_err() {
                        break;
                    }
                }
            });
        }
        drop(tx);
        let mut found = None;
        while tokio::time::Instant::now() < deadline {
            if let Ok(Some(line)) =
                tokio::time::timeout(std::time::Duration::from_millis(200), rx.recv()).await
            {
                logs.push_str(&line);
                logs.push('\n');
                if line.contains("ARA_READY")
                    && let Some(b) = line
                        .split("bind=")
                        .nth(1)
                        .and_then(|s| s.split_whitespace().next())
                {
                    let a = line
                        .split("authority_peer_id=")
                        .nth(1)
                        .and_then(|s| s.split_whitespace().next())
                        .unwrap_or("")
                        .to_owned();
                    found = Some((b.to_owned(), a));
                    break;
                }
            }
        }
        assert!(
            !logs.contains("arakey1_"),
            "bootstrap logs leaked passkey token: {logs}"
        );
        found.expect("ARA_READY log")
    };

    let raw_pk = std::fs::read_to_string(&pk_path).unwrap();
    assert_eq!(
        raw_pk.lines().count(),
        1,
        "bootstrap file must be a single line"
    );
    let tok = ara_proto::passkey::PasskeyToken::decode_token(raw_pk.trim()).unwrap();
    assert!(tok.expires_at_unix_secs.is_some());
    assert_eq!(tok.max_uses, Some(1));

    drop(child);
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn operator_passkey_create_loopback_https_pin_enforcement() {
    use std::process::{Command, Stdio};

    let bin = env!("CARGO_BIN_EXE_ara-control");
    let admin_tok = "0123456789abcdef0123456789abcdef";

    let mut child = ControlChild(
        Command::new(bin)
            .arg("--signal-ready")
            .env("RUST_LOG", "warn")
            .args([
                "--bind",
                "127.0.0.1:0",
                "--tls-self-signed",
                "--update-check-interval-secs",
                "0",
            ])
            .env("NO_COLOR", "1")
            .env("ARA_CONTROL_ADMIN_TOKEN", admin_tok)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    );

    let (bind, auth) = {
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
        let stdout = child.0.stdout.take().unwrap();
        let stderr = child.0.stderr.take().unwrap();
        let (tx, mut rx) = tokio::sync::mpsc::channel::<String>(64);
        for stream in [
            Box::new(stdout) as Box<dyn std::io::Read + Send>,
            Box::new(stderr) as Box<dyn std::io::Read + Send>,
        ] {
            let tx_c = tx.clone();
            std::thread::spawn(move || {
                use std::io::{BufRead, BufReader};
                for line in BufReader::new(stream).lines().map_while(Result::ok) {
                    if tx_c.blocking_send(line).is_err() {
                        break;
                    }
                }
            });
        }
        drop(tx);
        let mut found = None;
        while tokio::time::Instant::now() < deadline {
            if let Ok(Some(line)) =
                tokio::time::timeout(std::time::Duration::from_millis(200), rx.recv()).await
                && line.contains("ARA_READY")
                && let Some(b) = line
                    .split("bind=")
                    .nth(1)
                    .and_then(|s| s.split_whitespace().next())
                && let Some(a) = line
                    .split("authority_peer_id=")
                    .nth(1)
                    .and_then(|s| s.split_whitespace().next())
            {
                found = Some((b.to_owned(), a.to_owned()));
                break;
            }
        }
        found.expect("ARA_READY log")
    };
    let url = format!("https://{bind}");

    // Missing or wrong pin must fail.
    for extra in [None, Some("00".repeat(32))] {
        let mut cmd = Command::new(bin);
        cmd.args(["passkey", "create", "--control-url", &url, "--once"])
            .env("ARA_CONTROL_ADMIN_TOKEN", admin_tok);
        if let Some(pin) = extra {
            cmd.args(["--authority-peer-id", &pin]);
        }
        assert!(!cmd.output().unwrap().status.success());
    }

    // Removed --out / --download-link flags must fail CLI parsing.
    for removed in ["--out", "--download-link"] {
        let mut cmd = Command::new(bin);
        cmd.args(["passkey", "create", "--control-url", &url, removed])
            .env("ARA_CONTROL_ADMIN_TOKEN", admin_tok);
        assert!(!cmd.output().unwrap().status.success());
    }

    // Correct pin succeeds and outputs a single-line `arakey1_...` token directly.
    let ok = Command::new(bin)
        .args([
            "passkey",
            "create",
            "--control-url",
            &url,
            "--authority-peer-id",
            &auth,
            "--once",
        ])
        .env("ARA_CONTROL_ADMIN_TOKEN", admin_tok)
        .output()
        .unwrap();
    assert!(
        ok.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&ok.stderr)
    );
    let stdout = String::from_utf8(ok.stdout).unwrap();
    assert_eq!(
        stdout.lines().count(),
        1,
        "expected single-line token, got: {stdout:?}"
    );
    let tok_str = stdout.trim();
    assert!(tok_str.starts_with(ara_proto::passkey::PASSKEY_PREFIX));
    let token = ara_proto::passkey::PasskeyToken::decode_token(tok_str).unwrap();
    for action in ["list", "revoke"] {
        let mut cmd = Command::new(bin);
        cmd.args([
            "passkey",
            action,
            "--control-url",
            &url,
            "--authority-peer-id",
            &auth,
        ])
        .env("ARA_CONTROL_ADMIN_TOKEN", admin_tok);
        if action == "revoke" {
            cmd.args(["--key-id", &hex::encode(token.key_id)]);
        }
        let out = cmd.output().unwrap();
        assert!(out.status.success(), "{:?}", out);
        if action == "list" {
            assert!(String::from_utf8_lossy(&out.stdout).contains(&hex::encode(token.key_id)));
        }
    }

    drop(child);
}

#[tokio::test]
async fn revoking_enrollment_passkey_revokes_derived_devices_and_bumps_room_snapshots() {
    use ara_control::model::{
        CreatePasskeyRequest, CreatePasskeyResponse, FileGrantEntryDto, RedeemPasskeyResponse,
    };
    use ara_proto::passkey::{PasskeyToken, encode_hex};

    let authority_key = DeviceKey::from_seed(&[0xE1; 32]);
    let authority_id = authority_key.peer_id();
    let hmac_secret = [0xE2; 32];
    let now = Arc::new(AtomicU64::new(1_700_000_000));
    let clock_now = Arc::clone(&now);
    let mut cfg = ControlConfig::new("region-f15", authority_key, hmac_secret);
    cfg.isolated_development = true;
    cfg.public_https = true;
    cfg.require_passkey = true;
    cfg.public_url = Some("https://ctrl.example.com:8443".to_owned());
    cfg.clock = Arc::new(move || clock_now.load(Ordering::SeqCst));
    cfg.rate_limit = RateLimitConfig {
        api_per_second: NonZeroU32::new(1_000).unwrap(),
        api_burst: NonZeroU32::new(2_000).unwrap(),
        join_per_minute: NonZeroU32::new(1_000).unwrap(),
        join_burst: NonZeroU32::new(1_000).unwrap(),
    };
    let state = ControlState::new(Store::open_in_memory().await.unwrap(), cfg);
    let app = build_router(state.clone());

    let seed_key = |seed_byte: u8| {
        let mut seed = [0u8; 32];
        seed[0] = seed_byte;
        seed[31] = seed_byte ^ 0x33;
        DeviceKey::from_seed(&seed)
    };
    let peer_a = seed_key(1);
    let peer_b = seed_key(2);
    let peer_c = seed_key(3);
    let peer_d = seed_key(4);
    let peer_a_hex = encode_hex(&peer_a.peer_id().0);
    let peer_b_hex = encode_hex(&peer_b.peer_id().0);
    let peer_c_hex = encode_hex(&peer_c.peer_id().0);
    let peer_d_hex = encode_hex(&peer_d.peer_id().0);

    let call =
        |method: Method, uri: String, auth: Option<(String, String)>, body: Option<Vec<u8>>| {
            let app = app.clone();
            let now_val = now.load(Ordering::SeqCst);
            async move {
                let mut b = Request::builder().method(method.clone()).uri(&uri);
                if let Some((pid, tok)) = auth {
                    b = b
                        .header("x-ara-peer-id", pid)
                        .header(header::AUTHORIZATION, format!("Bearer {tok}"));
                }
                let req_body = match body {
                    Some(bytes) => {
                        if matches!(uri.as_str(), "/v1/devices" | "/v1/passkeys/redeem")
                            && let Ok(v) = serde_json::from_slice::<serde_json::Value>(&bytes)
                            && let Some(peer_hex) = v.get("peer_id").and_then(|x| x.as_str())
                        {
                            let signer = (1u8..=4u8).find_map(|sb| {
                                let mut s = [0u8; 32];
                                s[0] = sb;
                                s[31] = sb ^ 0x33;
                                let dk = DeviceKey::from_seed(&s);
                                (encode_hex(&dk.peer_id().0) == peer_hex).then_some(dk)
                            });
                            if let Some(dk) = signer {
                                let msg = format!(
                                    "{}\n{}\n{now_val}\n{}",
                                    method.as_str(),
                                    uri,
                                    blake3::hash(&bytes).to_hex()
                                );
                                let sig =
                                    dk.sign_domain_message(b"Ara-Control-Pop-v1\0", msg.as_bytes());
                                b = b
                                    .header("x-ara-pop-ts", now_val.to_string())
                                    .header("x-ara-pop-sig", encode_hex(&sig));
                            }
                        }
                        b = b.header(header::CONTENT_TYPE, "application/json");
                        Body::from(bytes)
                    }
                    None => Body::empty(),
                };
                let resp = app.oneshot(b.body(req_body).unwrap()).await.unwrap();
                let status = resp.status();
                let bytes = to_bytes(resp.into_body(), 1024 * 1024).await.unwrap();
                (status, bytes)
            }
        };

    // Mint 3 enrollment passkeys: pk1 (2 uses for A + D), pk2 (1 use for B), pk3 (1 use for C).
    let create_pk = |label: &str, max_uses: u32| {
        let fut = call(
            Method::POST,
            "/v1/passkeys".to_owned(),
            None,
            Some(
                serde_json::to_vec(&CreatePasskeyRequest {
                    label: label.to_owned(),
                    ttl_secs: Some(600),
                    max_uses: Some(max_uses),
                })
                .unwrap(),
            ),
        );
        async move {
            let (st, bytes) = fut.await;
            assert_eq!(st, StatusCode::CREATED);
            let resp: CreatePasskeyResponse = decode_json(&bytes);
            let tok = PasskeyToken::decode_token(&resp.passkey_token).unwrap();
            (resp, tok)
        }
    };
    let (pk1, pk1_tok) = create_pk("pk-ad", 2).await;
    let (pk2, pk2_tok) = create_pk("pk-owner-b", 1).await;
    let (pk3, pk3_tok) = create_pk("pk-c", 1).await;

    // Enroll A via /v1/passkeys/redeem, D via /v1/devices with passkey_secret_hex, and B via /v1/passkeys/redeem.
    let (st, a_bytes) = call(
        Method::POST,
        "/v1/passkeys/redeem".to_owned(),
        None,
        Some(
            serde_json::to_vec(&serde_json::json!({
                "peer_id": peer_a_hex,
                "display_name": "alpha",
                "passkey_secret_hex": pk1_tok.secret_hex(),
            }))
            .unwrap(),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let tok_a = decode_json::<RedeemPasskeyResponse>(&a_bytes)
        .auth_token
        .expect("tok_a");

    let (st, d_bytes) = call(
        Method::POST,
        "/v1/devices".to_owned(),
        None,
        Some(
            serde_json::to_vec(&RegisterDeviceRequest {
                peer_id: peer_d_hex.clone(),
                display_name: "delta".to_owned(),
                passkey_secret_hex: Some(pk1_tok.secret_hex()),
            })
            .unwrap(),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let tok_d = decode_json::<RegisterDeviceResponse>(&d_bytes).auth_token;

    let (st, b_bytes) = call(
        Method::POST,
        "/v1/passkeys/redeem".to_owned(),
        None,
        Some(
            serde_json::to_vec(&serde_json::json!({
                "peer_id": peer_b_hex,
                "display_name": "beta",
                "passkey_secret_hex": pk2_tok.secret_hex(),
            }))
            .unwrap(),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let tok_b = decode_json::<RedeemPasskeyResponse>(&b_bytes)
        .auth_token
        .expect("tok_b");

    let auth_a = (peer_a_hex.clone(), tok_a);
    let auth_b = (peer_b_hex.clone(), tok_b);
    let auth_d = (peer_d_hex.clone(), tok_d);

    // Device B creates a room; Device A and Device D join it.
    let (st, room_bytes) = call(
        Method::POST,
        "/v1/rooms".to_owned(),
        Some(auth_b.clone()),
        Some(
            serde_json::to_vec(&CreateRoomRequest {
                room_name: "f15-room".to_owned(),
                subnet_cidr: Some("100.64.220.0/28".to_owned()),
                snapshot_ttl_secs: Some(300),
                offline_grace_secs: Some(600),
                room_code_ttl_secs: None,
            })
            .unwrap(),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let room: CreateRoomResponse = decode_json(&room_bytes);
    let nid = room.network_id.clone();
    let net_id = parse_network_id(&nid).unwrap();

    for auth in [&auth_a, &auth_d] {
        let (st, _) = call(
            Method::POST,
            "/v1/rooms/join".to_owned(),
            Some(auth.clone()),
            Some(serde_json::to_vec(&serde_json::json!({ "room_code": room.room_code })).unwrap()),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
    }

    // Device A publishes NAT candidates; Device B adds an ACL rule and file grant for A.
    let (st, _) = call(
        Method::PUT,
        format!("/v1/rooms/{nid}/candidates"),
        Some(auth_a.clone()),
        Some(
            serde_json::to_vec(&UpsertCandidatesRequest {
                generation: 1,
                ttl_secs: 60,
                candidates: vec![CandidateEndpoint {
                    addr: "203.0.113.10:51820".parse().unwrap(),
                    transport: NatTransport::Quic,
                    priority: 100,
                }],
            })
            .unwrap(),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let (st, _) = call(
        Method::PUT,
        format!("/v1/rooms/{nid}/acl"),
        Some(auth_b.clone()),
        Some(
            serde_json::to_vec(&AclRuleDto {
                src_peer_id: peer_b_hex.clone(),
                dst_peer_id: peer_a_hex.clone(),
                allow_network: false,
            })
            .unwrap(),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::NO_CONTENT);
    let (st, grant_bytes) = call(
        Method::PUT,
        format!("/v1/rooms/{nid}/file-grants"),
        Some(auth_b.clone()),
        Some(
            serde_json::to_vec(&FileGrantRequest {
                target_peer_id: peer_a_hex.clone(),
                allow_files: true,
                expires_at_unix_secs: Some(now.load(Ordering::SeqCst) + 300),
            })
            .unwrap(),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let pre_revoke_snap: SnapshotEnvelopeDto = decode_json(&grant_bytes);
    assert_eq!(pre_revoke_snap.version, 5);

    // Revoke pk1 -> must immediately revoke BOTH Device A and Device D, clean room artifacts, and bump snapshot once.
    now.fetch_add(1, Ordering::SeqCst);
    let (st, _) = call(
        Method::DELETE,
        format!("/v1/passkeys/{}", pk1.key_id),
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::NO_CONTENT);

    // Device A and Device D are immediately rejected on authenticated endpoints.
    for revoked_auth in [&auth_a, &auth_d] {
        let (st, _) = call(
            Method::GET,
            "/v1/rooms".to_owned(),
            Some(revoked_auth.clone()),
            None,
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN);
        let (st, _) = call(
            Method::GET,
            format!("/v1/rooms/{nid}/snapshots/latest"),
            Some(revoked_auth.clone()),
            None,
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN);
    }

    // Device B immediately observes bumped snapshot v6 containing ONLY Device B.
    let (st, snap_bytes) = call(
        Method::GET,
        format!("/v1/rooms/{nid}/snapshots/latest"),
        Some(auth_b.clone()),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let post_revoke_snap: SnapshotEnvelopeDto = decode_json(&snap_bytes);
    assert_eq!(post_revoke_snap.version, 6);
    let signed = SignedSnapshot::decode_frame(Bytes::from(
        hex::decode(&post_revoke_snap.signed_snapshot_hex).unwrap(),
    ))
    .unwrap();
    let mut verifier = SnapshotVerifier::new(authority_id, net_id, 5).unwrap();
    let verified = verifier.apply(&signed, now.load(Ordering::SeqCst)).unwrap();
    assert_eq!(verified.members.len(), 1);
    assert_eq!(
        verified.members[0].peer_id.as_ref(),
        &peer_b.peer_id().0[..]
    );

    // Device A's NAT candidates, ACL rules, and file grants are cleaned up.
    let (st, cand_bytes) = call(
        Method::GET,
        format!("/v1/rooms/{nid}/candidates"),
        Some(auth_b.clone()),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let cands: Vec<CandidateLeaseDto> = decode_json(&cand_bytes);
    assert!(cands.is_empty());

    let (st, acl_bytes) = call(
        Method::GET,
        format!("/v1/rooms/{nid}/acl"),
        Some(auth_b.clone()),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let acls: Vec<AclRuleDto> = decode_json(&acl_bytes);
    assert!(acls.is_empty());

    let (st, fg_bytes) = call(
        Method::GET,
        format!("/v1/rooms/{nid}/file-grants"),
        Some(auth_b.clone()),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let fgs: Vec<FileGrantEntryDto> = decode_json(&fg_bytes);
    assert!(!fgs.iter().any(|g| g.target_peer_id == peer_a_hex));

    // Repeat DELETE /v1/passkeys/{pk1} is idempotent and does not bump snapshot version again.
    let (st, _) = call(
        Method::DELETE,
        format!("/v1/passkeys/{}", pk1.key_id),
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::NO_CONTENT);
    let (st, snap_bytes_repeat) = call(
        Method::GET,
        format!("/v1/rooms/{nid}/snapshots/latest"),
        Some(auth_b.clone()),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(
        decode_json::<SnapshotEnvelopeDto>(&snap_bytes_repeat).version,
        6
    );

    // Revoking the room owner's enrollment passkey also evicts the owner and bumps the snapshot for remaining members.
    let (st, c_bytes) = call(
        Method::POST,
        "/v1/passkeys/redeem".to_owned(),
        None,
        Some(
            serde_json::to_vec(&serde_json::json!({
                "peer_id": peer_c_hex,
                "display_name": "gamma",
                "passkey_secret_hex": pk3_tok.secret_hex(),
            }))
            .unwrap(),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let tok_c = decode_json::<RedeemPasskeyResponse>(&c_bytes)
        .auth_token
        .expect("tok_c");
    let auth_c = (peer_c_hex.clone(), tok_c);
    let (st, _) = call(
        Method::POST,
        "/v1/rooms/join".to_owned(),
        Some(auth_c.clone()),
        Some(serde_json::to_vec(&serde_json::json!({ "room_code": room.room_code })).unwrap()),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    now.fetch_add(1, Ordering::SeqCst);
    let (st, _) = call(
        Method::DELETE,
        format!("/v1/passkeys/{}", pk2.key_id),
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::NO_CONTENT);

    let (st, _) = call(
        Method::GET,
        "/v1/rooms".to_owned(),
        Some(auth_b.clone()),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    let (st, c_snap_bytes) = call(
        Method::GET,
        format!("/v1/rooms/{nid}/snapshots/latest"),
        Some(auth_c.clone()),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let c_snap: SnapshotEnvelopeDto = decode_json(&c_snap_bytes);
    assert_eq!(c_snap.version, 8);
    let signed_c = SignedSnapshot::decode_frame(Bytes::from(
        hex::decode(&c_snap.signed_snapshot_hex).unwrap(),
    ))
    .unwrap();
    let mut verifier_c = SnapshotVerifier::new(authority_id, net_id, 7).unwrap();
    let verified_c = verifier_c
        .apply(&signed_c, now.load(Ordering::SeqCst))
        .unwrap();
    assert_eq!(verified_c.members.len(), 1);
    assert_eq!(
        verified_c.members[0].peer_id.as_ref(),
        &peer_c.peer_id().0[..]
    );

    // Revoking the final remaining member's passkey directly returns RevokePasskeyOutcome and bumps to an empty snapshot cleanly.
    let authority_for_direct = DeviceKey::from_seed(&[0xE1; 32]);
    let pk3_id = ara_control::model::parse_hex_fixed::<8>(
        &pk3.key_id,
        ara_control::ControlError::internal("key_id"),
    )
    .unwrap();
    let outcome = state
        .store()
        .revoke_passkey(
            None,
            None,
            pk3_id,
            &authority_for_direct,
            now.load(Ordering::SeqCst) + 1,
        )
        .await
        .unwrap();
    assert_eq!(outcome.revoked_peers, vec![peer_c.peer_id()]);
    assert_eq!(outcome.snapshots_bumped, 1);

    let repeat = state
        .store()
        .revoke_passkey(
            None,
            None,
            pk3_id,
            &authority_for_direct,
            now.load(Ordering::SeqCst) + 2,
        )
        .await
        .unwrap();
    assert_eq!(repeat.revoked_peers, vec![peer_c.peer_id()]);
    assert_eq!(repeat.snapshots_bumped, 0);
}

#[tokio::test]
async fn revoke_device_immediately_removes_peer_from_rooms_and_bumps_snapshots() {
    use ara_control::model::{CreateRoomResponse, JoinRoomResponse};
    use ara_proto::passkey::encode_hex;

    let authority_key = DeviceKey::from_seed(&[0xF1; 32]);
    let authority_id = authority_key.peer_id();
    let hmac_secret = [0xF2; 32];
    let now = Arc::new(AtomicU64::new(1_700_000_000));
    let clock_now = Arc::clone(&now);
    let mut cfg = ControlConfig::new("region-devrev", authority_key, hmac_secret);
    cfg.isolated_development = true;
    cfg.clock = Arc::new(move || clock_now.load(Ordering::SeqCst));
    let state = ControlState::new(Store::open_in_memory().await.unwrap(), cfg);
    let app = build_router(state.clone());

    let owner = DeviceKey::from_seed(&[0x11; 32]);
    let member = DeviceKey::from_seed(&[0x22; 32]);
    let owner_hex = encode_hex(&owner.peer_id().0);
    let member_hex = encode_hex(&member.peer_id().0);

    let call =
        |method: Method, uri: String, auth: Option<(String, String)>, body: Option<Vec<u8>>| {
            let app = app.clone();
            let now_val = now.load(Ordering::SeqCst);
            async move {
                let mut b = Request::builder().method(method.clone()).uri(&uri);
                if let Some((pid, tok)) = auth {
                    b = b
                        .header("x-ara-peer-id", pid)
                        .header(header::AUTHORIZATION, format!("Bearer {tok}"));
                }
                let req_body = match body {
                    Some(bytes) => {
                        if uri == "/v1/devices"
                            && let Ok(v) = serde_json::from_slice::<serde_json::Value>(&bytes)
                            && let Some(peer_hex) = v.get("peer_id").and_then(|x| x.as_str())
                        {
                            let signer = [
                                DeviceKey::from_seed(&[0x11; 32]),
                                DeviceKey::from_seed(&[0x22; 32]),
                            ]
                            .into_iter()
                            .find(|dk| encode_hex(&dk.peer_id().0) == peer_hex);
                            if let Some(dk) = signer {
                                let msg = format!(
                                    "{}\n{}\n{now_val}\n{}",
                                    method.as_str(),
                                    uri,
                                    blake3::hash(&bytes).to_hex()
                                );
                                let sig =
                                    dk.sign_domain_message(b"Ara-Control-Pop-v1\0", msg.as_bytes());
                                b = b
                                    .header("x-ara-pop-ts", now_val.to_string())
                                    .header("x-ara-pop-sig", encode_hex(&sig));
                            }
                        }
                        b = b.header(header::CONTENT_TYPE, "application/json");
                        Body::from(bytes)
                    }
                    None => Body::empty(),
                };
                let resp = app.oneshot(b.body(req_body).unwrap()).await.unwrap();
                let status = resp.status();
                let bytes = to_bytes(resp.into_body(), 1024 * 1024).await.unwrap();
                (status, bytes)
            }
        };

    let (st, o_bytes) = call(
        Method::POST,
        "/v1/devices".to_owned(),
        None,
        Some(
            serde_json::to_vec(&serde_json::json!({"peer_id": owner_hex, "display_name": "owner"}))
                .unwrap(),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let owner_reg: RegisterDeviceResponse = decode_json(&o_bytes);
    let auth_owner = (owner_hex.clone(), owner_reg.auth_token);

    let (st, m_bytes) = call(
        Method::POST,
        "/v1/devices".to_owned(),
        None,
        Some(
            serde_json::to_vec(
                &serde_json::json!({"peer_id": member_hex, "display_name": "member"}),
            )
            .unwrap(),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let member_reg: RegisterDeviceResponse = decode_json(&m_bytes);
    let auth_member = (member_hex.clone(), member_reg.auth_token);

    let (st, c_bytes) = call(
        Method::POST,
        "/v1/rooms".to_owned(),
        Some(auth_owner.clone()),
        Some(serde_json::to_vec(&serde_json::json!({"room_name": "devrev"})).unwrap()),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let created: CreateRoomResponse = decode_json(&c_bytes);
    let nid = created.network_id.clone();
    let net_id: [u8; 16] = hex::decode(&nid).unwrap().try_into().unwrap();

    let (st, j_bytes) = call(
        Method::POST,
        "/v1/rooms/join".to_owned(),
        Some(auth_member.clone()),
        Some(serde_json::to_vec(&serde_json::json!({"room_code": created.room_code})).unwrap()),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let joined: JoinRoomResponse = decode_json(&j_bytes);
    let v1 = joined.snapshot.version;

    now.fetch_add(1, Ordering::SeqCst);
    let (st, _) = call(
        Method::DELETE,
        format!("/v1/devices/{member_hex}"),
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::NO_CONTENT);

    let (st, s_bytes) = call(
        Method::GET,
        format!("/v1/rooms/{nid}/snapshots/latest"),
        Some(auth_owner),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let after: SnapshotEnvelopeDto = decode_json(&s_bytes);
    assert!(
        after.version > v1,
        "expected snapshot bump after revoke_device"
    );
    let signed = SignedSnapshot::decode_frame(Bytes::from(
        hex::decode(&after.signed_snapshot_hex).unwrap(),
    ))
    .unwrap();
    let mut verifier = SnapshotVerifier::new(authority_id, net_id, v1).unwrap();
    let verified = verifier.apply(&signed, now.load(Ordering::SeqCst)).unwrap();
    assert_eq!(verified.members.len(), 1);
    assert_eq!(verified.members[0].peer_id.as_ref(), &owner.peer_id().0[..]);

    let (st, _) = call(
        Method::GET,
        format!("/v1/rooms/{nid}/snapshots/latest"),
        Some(auth_member),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn admin_device_list_tracks_passkey_provenance_and_flags_legacy_untracked() {
    use ara_control::model::{CreatePasskeyRequest, CreatePasskeyResponse, DeviceSummaryDto};
    use ara_proto::passkey::{PasskeyToken, encode_hex};

    let authority_key = DeviceKey::from_seed(&[0xF3; 32]);
    let hmac_secret = [0xF4; 32];
    let now = Arc::new(AtomicU64::new(1_700_000_000));
    let clock_now = Arc::clone(&now);

    // Non-isolated control must reject unauthenticated GET /v1/devices.
    let mut strict_cfg = ControlConfig::new(
        "region-strict",
        DeviceKey::from_seed(&[0xF3; 32]),
        hmac_secret,
    );
    strict_cfg.isolated_development = false;
    strict_cfg.public_https = true;
    strict_cfg.require_passkey = true;
    strict_cfg.clock = Arc::new(move || clock_now.load(Ordering::SeqCst));
    let strict_app = build_router(ControlState::new(
        Store::open_in_memory().await.unwrap(),
        strict_cfg,
    ));
    let unauth = strict_app
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/v1/devices")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert!(
        matches!(
            unauth.status(),
            StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN
        ),
        "unexpected unauth GET /v1/devices status: {}",
        unauth.status()
    );

    let clock_now2 = Arc::clone(&now);
    let mut cfg = ControlConfig::new("region-list", authority_key, hmac_secret);
    cfg.isolated_development = true;
    cfg.public_https = true;
    cfg.require_passkey = false;
    cfg.public_url = Some("https://ctrl.example.com:8443".to_owned());
    cfg.clock = Arc::new(move || clock_now2.load(Ordering::SeqCst));
    let app = build_router(ControlState::new(
        Store::open_in_memory().await.unwrap(),
        cfg,
    ));

    let legacy = DeviceKey::from_seed(&[0x31; 32]);
    let tracked = DeviceKey::from_seed(&[0x32; 32]);
    let legacy_hex = encode_hex(&legacy.peer_id().0);
    let tracked_hex = encode_hex(&tracked.peer_id().0);

    let sign_post = |uri: &str, signer: &DeviceKey, body: Vec<u8>| {
        let now_val = now.load(Ordering::SeqCst);
        let msg = format!("POST\n{uri}\n{now_val}\n{}", blake3::hash(&body).to_hex());
        let sig = signer.sign_domain_message(b"Ara-Control-Pop-v1\0", msg.as_bytes());
        Request::builder()
            .method(Method::POST)
            .uri(uri)
            .header(header::CONTENT_TYPE, "application/json")
            .header("x-ara-pop-ts", now_val.to_string())
            .header("x-ara-pop-sig", encode_hex(&sig))
            .body(Body::from(body))
            .unwrap()
    };

    let reg_resp = app
        .clone()
        .oneshot(sign_post(
            "/v1/devices",
            &legacy,
            serde_json::to_vec(
                &serde_json::json!({"peer_id": legacy_hex, "display_name": "legacy"}),
            )
            .unwrap(),
        ))
        .await
        .unwrap();
    assert_eq!(reg_resp.status(), StatusCode::CREATED);

    let pk_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/passkeys")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::to_vec(&CreatePasskeyRequest {
                        label: "tracked".to_owned(),
                        ttl_secs: Some(3600),
                        max_uses: Some(1),
                    })
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(pk_resp.status(), StatusCode::CREATED);
    let pk: CreatePasskeyResponse =
        decode_json(&to_bytes(pk_resp.into_body(), 1024 * 1024).await.unwrap());
    let pk_tok = PasskeyToken::decode_token(&pk.passkey_token).unwrap();

    let redeem_resp = app
        .clone()
        .oneshot(sign_post(
            "/v1/passkeys/redeem",
            &tracked,
            serde_json::to_vec(&serde_json::json!({
                "peer_id": tracked_hex,
                "display_name": "tracked",
                "passkey_secret_hex": encode_hex(&pk_tok.secret),
            }))
            .unwrap(),
        ))
        .await
        .unwrap();
    assert_eq!(redeem_resp.status(), StatusCode::OK);

    let list_resp = app
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/v1/devices")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(list_resp.status(), StatusCode::OK);
    let devices: Vec<DeviceSummaryDto> =
        decode_json(&to_bytes(list_resp.into_body(), 1024 * 1024).await.unwrap());
    let d_legacy = devices.iter().find(|d| d.peer_id == legacy_hex).unwrap();
    let d_tracked = devices.iter().find(|d| d.peer_id == tracked_hex).unwrap();
    assert!(!d_legacy.tracked_by_passkey);
    assert!(d_tracked.tracked_by_passkey);
}

#[tokio::test]
async fn imp12_acl_snapshot_refresh_revoke_and_426_gate() {
    use ara_control::relay_broker::TcpBridgeBroker;
    use ara_proto::PeerId;

    let store = Store::open_in_memory().await.unwrap();
    let harness = TestHarness::with_store_and_rate_limit(
        store,
        RateLimitConfig {
            api_per_second: NonZeroU32::new(1_000).unwrap(),
            api_burst: NonZeroU32::new(2_000).unwrap(),
            join_per_minute: NonZeroU32::new(1_000).unwrap(),
            join_burst: NonZeroU32::new(1_000).unwrap(),
        },
    );
    let (key_a, dev_a) = harness.register_seed(10, "a").await;
    let (key_b, dev_b) = harness.register_seed(11, "b").await;
    let (_, dev_c) = harness.register_seed(12, "c").await;
    let auth_a = (dev_a.peer_id.as_str(), dev_a.auth_token.as_str());
    let auth_b = (dev_b.peer_id.as_str(), dev_b.auth_token.as_str());
    let auth_c = (dev_c.peer_id.as_str(), dev_c.auth_token.as_str());

    let (st, _, raw) = harness
        .call_json(
            Method::POST,
            "/v1/rooms",
            Some(auth_a),
            Some(&serde_json::json!({ "room_name": "acl-lab" })),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);
    let created: CreateRoomResponse = decode_json(&raw);
    let nid = created.network_id.clone();
    let room_code = created.room_code.clone();
    let initial_snap = decode_signed_snapshot(&created.snapshot.signed_snapshot_hex);
    let mut verifier = SnapshotVerifier::new(
        harness.authority_key.peer_id(),
        parse_network_id(&nid).unwrap(),
        0,
    )
    .unwrap();
    let v1 = verifier
        .apply(&initial_snap, harness.now.load(Ordering::SeqCst))
        .unwrap();
    assert!(v1.denied_pairs.is_empty());

    for auth in [auth_b, auth_c] {
        let (st, _, _) = harness
            .call_json(
                Method::POST,
                "/v1/rooms/join",
                Some(auth),
                Some(&serde_json::json!({ "room_code": room_code })),
            )
            .await;
        assert_eq!(st, StatusCode::OK);
    }

    // Set deny A -> B; verify signed snapshot bumps immediately with canonical denied pair.
    let (st, _, _) = harness
        .call_json(
            Method::PUT,
            &format!("/v1/rooms/{nid}/acl"),
            Some(auth_a),
            Some(&serde_json::json!({
                "src_peer_id": dev_a.peer_id,
                "dst_peer_id": dev_b.peer_id,
                "allow_network": false,
            })),
        )
        .await;
    assert_eq!(st, StatusCode::NO_CONTENT);

    let call_with_api = |method: Method,
                         uri: &str,
                         auth: (&str, &str),
                         api: &str,
                         body: Option<serde_json::Value>| {
        let app = harness.app.clone();
        let (p, t) = (auth.0.to_owned(), auth.1.to_owned());
        let uri = uri.to_owned();
        let api = api.to_owned();
        async move {
            let mut b = Request::builder()
                .method(method)
                .uri(uri)
                .header("x-ara-peer-id", p)
                .header(header::AUTHORIZATION, format!("Bearer {t}"))
                .header("x-ara-api-range", api);
            let req_body = match body {
                Some(v) => {
                    b = b.header(header::CONTENT_TYPE, "application/json");
                    Body::from(serde_json::to_vec(&v).unwrap())
                }
                None => Body::empty(),
            };
            let resp = app.oneshot(b.body(req_body).unwrap()).await.unwrap();
            let status = resp.status();
            let bytes = to_bytes(resp.into_body(), 1024 * 1024).await.unwrap();
            (status, bytes)
        }
    };

    // Legacy api=1 clients receive 426 Upgrade Required on every protected endpoint while deny exists.
    for (method, uri, body) in [
        (
            Method::POST,
            "/v1/rooms/join".to_owned(),
            Some(serde_json::json!({ "room_code": room_code })),
        ),
        (
            Method::GET,
            format!("/v1/rooms/{nid}/snapshots/latest"),
            None,
        ),
        (
            Method::GET,
            format!("/v1/rooms/{nid}/snapshots/latest.pb"),
            None,
        ),
        (
            Method::POST,
            format!("/v1/rooms/{nid}/snapshots"),
            Some(serde_json::json!({})),
        ),
        (Method::GET, format!("/v1/rooms/{nid}/candidates"), None),
        (
            Method::PUT,
            format!("/v1/rooms/{nid}/candidates"),
            Some(serde_json::json!({
                "generation": 1,
                "ttl_secs": 30,
                "candidates": [{ "addr": "127.0.0.1:41000", "transport": "quic", "priority": 100 }]
            })),
        ),
        (Method::GET, format!("/v1/rooms/{nid}/relay-routes"), None),
        (
            Method::POST,
            format!("/v1/rooms/{nid}/relay-routes"),
            Some(serde_json::json!({ "target_peer_id": dev_c.peer_id })),
        ),
        (
            Method::GET,
            format!("/v1/rooms/{nid}/tcp-bridge-tickets"),
            None,
        ),
        (
            Method::POST,
            format!("/v1/rooms/{nid}/tcp-bridge-tickets"),
            Some(serde_json::json!({ "target_peer_id": dev_c.peer_id })),
        ),
    ] {
        let (st, _) = call_with_api(method.clone(), &uri, auth_b, "1-1", body).await;
        assert_eq!(
            st,
            StatusCode::UPGRADE_REQUIRED,
            "expected 426 for {method} {uri}"
        );
    }

    // api=2 reads the signed snapshot containing canonical denied pair (A, B).
    let (st, raw) = call_with_api(
        Method::GET,
        &format!("/v1/rooms/{nid}/snapshots/latest"),
        auth_b,
        "1-2",
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let env: SnapshotEnvelopeDto = decode_json(&raw);
    let snap2 = decode_signed_snapshot(&env.signed_snapshot_hex);
    let v2 = verifier
        .apply(&snap2, harness.now.load(Ordering::SeqCst))
        .unwrap();
    assert_eq!(v2.denied_pairs.len(), 1);
    let (lo, hi) = if key_a.peer_id().0 < key_b.peer_id().0 {
        (key_a.peer_id().0, key_b.peer_id().0)
    } else {
        (key_b.peer_id().0, key_a.peer_id().0)
    };
    assert_eq!(v2.denied_pairs[0].peer_a.as_ref(), &lo);
    assert_eq!(v2.denied_pairs[0].peer_b.as_ref(), &hi);

    // Refresh preserves denied_pairs.
    harness.advance_secs(120);
    let (st, raw) = call_with_api(
        Method::POST,
        &format!("/v1/rooms/{nid}/snapshots"),
        auth_a,
        "1-2",
        Some(serde_json::json!({})),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let env_ref: SnapshotEnvelopeDto = decode_json(&raw);
    let snap_ref = decode_signed_snapshot(&env_ref.signed_snapshot_hex);
    let v_ref = verifier
        .apply(&snap_ref, harness.now.load(Ordering::SeqCst))
        .unwrap();
    assert_eq!(v_ref.denied_pairs.len(), 1);

    // TcpBridgeBroker::revoke_pair drops only the denied pair.
    let net_bytes = parse_network_id(&nid).unwrap();
    let broker = TcpBridgeBroker::new("127.0.0.1:4443".parse().unwrap(), [0x33; 32], 99).unwrap();
    let now = harness.now.load(Ordering::SeqCst);
    let pa = PeerId(key_a.peer_id().0);
    let pb = PeerId(key_b.peer_id().0);
    let pc = PeerId(dev_c_peer_id(&dev_c.peer_id));
    broker.ensure_pair(net_bytes, pa, pb, now).unwrap();
    broker.ensure_pair(net_bytes, pa, pc, now).unwrap();
    broker.revoke_pair(net_bytes, pa, pb);
    assert!(broker.list_pairs_for_peer(net_bytes, pb, now).is_empty());
    assert_eq!(broker.list_pairs_for_peer(net_bytes, pc, now).len(), 1);

    // Delete deny rule -> denied_pairs clears and legacy api=1 succeeds again.
    let (st, _, _) = harness
        .call_json(
            Method::DELETE,
            &format!("/v1/rooms/{nid}/acl"),
            Some(auth_a),
            Some(&serde_json::json!({
                "src_peer_id": dev_a.peer_id,
                "dst_peer_id": dev_b.peer_id,
            })),
        )
        .await;
    assert_eq!(st, StatusCode::NO_CONTENT);

    let (st, raw) = call_with_api(
        Method::GET,
        &format!("/v1/rooms/{nid}/snapshots/latest"),
        auth_b,
        "1-1",
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let env_clr: SnapshotEnvelopeDto = decode_json(&raw);
    let snap_clr = decode_signed_snapshot(&env_clr.signed_snapshot_hex);
    let v_clr = verifier
        .apply(&snap_clr, harness.now.load(Ordering::SeqCst))
        .unwrap();
    assert!(v_clr.denied_pairs.is_empty());
}

fn dev_c_peer_id(hex_id: &str) -> [u8; 32] {
    hex::decode(hex_id).unwrap().try_into().unwrap()
}

#[tokio::test]
async fn imp02_subnet_cidr_embedded_across_create_join_refresh() {
    let harness = TestHarness::new().await;
    let (_, owner) = harness.register_seed(20, "owner").await;
    let (_, guest) = harness.register_seed(21, "guest").await;
    let owner_auth = (owner.peer_id.as_str(), owner.auth_token.as_str());
    let guest_auth = (guest.peer_id.as_str(), guest.auth_token.as_str());

    for req_subnet in [
        None,
        Some("10.200.1.16/28"),
        Some("fd00:200::/60"),
        Some("fd00:201::/112"),
    ] {
        let mut body = serde_json::json!({ "room_name": "sub" });
        if let Some(s) = req_subnet {
            body["subnet_cidr"] = serde_json::json!(s);
        }
        let (st, _, raw) = harness
            .call_json(Method::POST, "/v1/rooms", Some(owner_auth), Some(&body))
            .await;
        assert_eq!(st, StatusCode::CREATED, "subnet={req_subnet:?}");
        let created: CreateRoomResponse = decode_json(&raw);
        let nid = parse_network_id(&created.network_id).unwrap();
        let mut verifier = SnapshotVerifier::new(harness.authority_key.peer_id(), nid, 0).unwrap();
        let s1 = verifier
            .apply(
                &decode_signed_snapshot(&created.snapshot.signed_snapshot_hex),
                harness.now.load(Ordering::SeqCst),
            )
            .unwrap();
        let expected_cidr = s1.subnet_cidr.clone().expect("subnet_cidr must be signed");
        if let Some(want) = req_subnet {
            assert_eq!(expected_cidr, want);
        } else {
            assert!(
                expected_cidr.ends_with("/24"),
                "default must be /24, got {expected_cidr}"
            );
        }

        let (st, _, raw) = harness
            .call_json(
                Method::POST,
                "/v1/rooms/join",
                Some(guest_auth),
                Some(&serde_json::json!({ "room_code": created.room_code })),
            )
            .await;
        assert_eq!(st, StatusCode::OK);
        let joined: JoinRoomResponse = decode_json(&raw);
        let s2 = verifier
            .apply(
                &decode_signed_snapshot(&joined.snapshot.signed_snapshot_hex),
                harness.now.load(Ordering::SeqCst),
            )
            .unwrap();
        assert_eq!(s2.subnet_cidr.as_deref(), Some(expected_cidr.as_str()));

        harness.advance_secs(120);
        let (st, _, raw) = harness
            .call_json(
                Method::POST,
                &format!("/v1/rooms/{}/snapshots", created.network_id),
                Some(owner_auth),
                Some(&serde_json::json!({})),
            )
            .await;
        assert_eq!(st, StatusCode::OK);
        let env: SnapshotEnvelopeDto = decode_json(&raw);
        let s3 = verifier
            .apply(
                &decode_signed_snapshot(&env.signed_snapshot_hex),
                harness.now.load(Ordering::SeqCst),
            )
            .unwrap();
        assert_eq!(s3.subnet_cidr.as_deref(), Some(expected_cidr.as_str()));
    }
}

#[tokio::test]
async fn imp05_tcp_bridge_broker_dynamic_boot_id_security_and_ordering() {
    use ara_control::relay_broker::TcpBridgeBroker;
    use ara_relay::tcp_bridge::{
        BOOT_ID_REQ_DOMAIN, BOOT_ID_REQ_LEN, BOOT_ID_RESP_LEN, PairedTcpBridgeConfig,
        PairedTcpBridgeServer, query_paired_bridge_boot_id,
    };
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpStream,
        sync::watch,
    };

    let secret = [0x61u8; 32];
    let wrong_secret = [0x62u8; 32];
    let mut bad_cfg = PairedTcpBridgeConfig::new(secret);
    bad_cfg.control_bind = Some("0.0.0.0:0".parse().unwrap());
    assert!(bad_cfg.validate().is_err());

    let mut cfg = PairedTcpBridgeConfig::new(secret);
    cfg.control_bind = Some("127.0.0.1:0".parse().unwrap());
    let server = PairedTcpBridgeServer::bind("127.0.0.1:0".parse().unwrap(), cfg)
        .await
        .unwrap();
    let bridge_addr = server.local_addr().unwrap();
    let ctrl_addr = server.control_local_addr().unwrap().unwrap();
    let boot_1 = server.boot_id();
    let (stop_tx, stop_rx) = watch::channel(false);
    let srv_task = tokio::spawn(server.serve(stop_rx));

    // Reject non-loopback control_addr in broker.
    assert!(
        TcpBridgeBroker::new_dynamic(bridge_addr, "203.0.113.1:9000".parse().unwrap(), secret)
            .is_err()
    );

    // Valid secret succeeds; wrong secret fails; tampered MAC gets no valid reply.
    assert_eq!(
        query_paired_bridge_boot_id(ctrl_addr, &secret, std::time::Duration::from_secs(2))
            .await
            .unwrap(),
        boot_1
    );
    assert!(
        query_paired_bridge_boot_id(ctrl_addr, &wrong_secret, std::time::Duration::from_secs(2))
            .await
            .is_err()
    );
    {
        let mut s = TcpStream::connect(ctrl_addr).await.unwrap();
        let mut bad_req = [0u8; BOOT_ID_REQ_LEN];
        bad_req[0] = 1;
        let mac = ara_identity::hmac_sha256_128(&secret, &[BOOT_ID_REQ_DOMAIN, &bad_req[..17]]);
        bad_req[17..].copy_from_slice(&mac);
        bad_req[20] ^= 0xff;
        s.write_all(&bad_req).await.unwrap();
        let mut buf = [0u8; BOOT_ID_RESP_LEN];
        let res = tokio::time::timeout(
            std::time::Duration::from_millis(500),
            s.read_exact(&mut buf),
        )
        .await;
        assert!(!matches!(res, Ok(Ok(_))));
    }

    let broker = TcpBridgeBroker::new_dynamic(bridge_addr, ctrl_addr, secret).unwrap();
    let net = [0x99u8; 16];
    let peer_a = ara_proto::PeerId([1u8; 32]);
    let peer_b = ara_proto::PeerId([2u8; 32]);
    assert!(broker.ensure_pair(net, peer_a, peer_b, 1000).is_err());

    let got = broker.refresh_boot_id().await.unwrap();
    assert_eq!(got, boot_1);
    let p1 = broker.ensure_pair(net, peer_a, peer_b, 1000).unwrap();
    assert_eq!(broker.current_boot_id(), Some(boot_1));

    // Ordering & security checks via apply_refresh_result.
    let boot_2 = boot_1.wrapping_add(1).max(2);
    let boot_3 = boot_2.wrapping_add(1).max(3);
    // Out-of-order stale seq ignored.
    assert_eq!(broker.apply_refresh_result(1, Ok(boot_2)).unwrap(), boot_1);
    assert_eq!(broker.current_boot_id(), Some(boot_1));
    assert_eq!(
        broker.list_pairs_for_peer(net, peer_a, 1000)[0].pair_id_hex,
        p1.pair_id_hex
    );
    // Zero boot_id rejected & clears cached pairs.
    assert!(broker.apply_refresh_result(10, Ok(0)).is_err());
    assert_eq!(broker.current_boot_id(), None);
    assert!(broker.list_pairs_for_peer(net, peer_a, 1000).is_empty());
    // Rotate to boot_2 -> retires boot_1.
    assert_eq!(broker.apply_refresh_result(11, Ok(boot_2)).unwrap(), boot_2);
    let _p2 = broker.ensure_pair(net, peer_a, peer_b, 1000).unwrap();
    // Retired boot_1 rejected & clears pairs.
    assert!(broker.apply_refresh_result(12, Ok(boot_1)).is_err());
    assert_eq!(broker.current_boot_id(), None);
    assert!(broker.list_pairs_for_peer(net, peer_a, 1000).is_empty());
    // Fresh boot_3 recovers.
    assert_eq!(broker.apply_refresh_result(13, Ok(boot_3)).unwrap(), boot_3);
    assert!(broker.ensure_pair(net, peer_a, peer_b, 1000).is_ok());

    let _ = stop_tx.send(true);
    let _ = srv_task.await;
}

#[tokio::test]
async fn imp07_room_code_expiry_rotate_idle_gc_and_member_recovery() {
    let harness = TestHarness::new().await;
    let (_, owner) = harness.register_seed(1, "owner").await;
    let (_, member) = harness.register_seed(2, "member").await;
    let (_, outsider) = harness.register_seed(3, "outsider").await;
    let (_, revoked) = harness.register_seed(4, "revoked").await;
    let start_now = harness.state.now();

    // Room code TTL clamps to [30, 86400]; clean up temporary rooms before idle GC checks.
    for (raw_ttl, expected_ttl) in [(29, 30), (86_401, 86_400)] {
        let (st, _, body) = harness
            .call_json(
                Method::POST,
                "/v1/rooms",
                Some((&owner.peer_id, &owner.auth_token)),
                Some(&CreateRoomRequest {
                    room_name: "clamp-code-ttl".to_owned(),
                    subnet_cidr: None,
                    snapshot_ttl_secs: None,
                    offline_grace_secs: None,
                    room_code_ttl_secs: Some(raw_ttl),
                }),
            )
            .await;
        assert_eq!(st, StatusCode::CREATED, "ttl={raw_ttl} should clamp");
        let tmp_room: CreateRoomResponse = decode_json(&body);
        assert_eq!(
            tmp_room.room_code_expires_at_unix_secs,
            start_now + expected_ttl
        );
        let (del_st, _, _) = harness
            .call_json::<()>(
                Method::DELETE,
                &format!("/v1/rooms/{}", tmp_room.network_id),
                Some((&owner.peer_id, &owner.auth_token)),
                None,
            )
            .await;
        assert_eq!(del_st, StatusCode::NO_CONTENT);
    }

    // Default room_code_ttl_secs is 900s.
    let (st_create, _, body_create) = harness
        .call_json(
            Method::POST,
            "/v1/rooms",
            Some((&owner.peer_id, &owner.auth_token)),
            Some(&CreateRoomRequest {
                room_name: "imp07-room".to_owned(),
                subnet_cidr: None,
                snapshot_ttl_secs: Some(300),
                offline_grace_secs: Some(900),
                room_code_ttl_secs: None,
            }),
        )
        .await;
    assert_eq!(st_create, StatusCode::CREATED);
    let room: CreateRoomResponse = decode_json(&body_create);
    assert_eq!(room.room_code_expires_at_unix_secs, start_now + 900);

    // Join member and revoked peer, then revoke one.
    for dev in [&member, &revoked] {
        let (st, _, _) = harness
            .call_json(
                Method::POST,
                "/v1/rooms/join",
                Some((&dev.peer_id, &dev.auth_token)),
                Some(&serde_json::json!({ "room_code": room.room_code })),
            )
            .await;
        assert_eq!(st, StatusCode::OK);
    }
    let (st_rev, _, _) = harness
        .call_json::<()>(
            Method::DELETE,
            &format!("/v1/rooms/{}/members/{}", room.network_id, revoked.peer_id),
            Some((&owner.peer_id, &owner.auth_token)),
            None,
        )
        .await;
    assert_eq!(st_rev, StatusCode::OK);

    // Short 60s file grant truncates snapshot expires_at but MUST NOT cause early idle GC.
    let (st_fg, _, _) = harness
        .call_json(
            Method::PUT,
            &format!("/v1/rooms/{}/file-grants", room.network_id),
            Some((&owner.peer_id, &owner.auth_token)),
            Some(&serde_json::json!({
                "target_peer_id": member.peer_id,
                "allow_files": true,
                "expires_at_unix_secs": start_now + 60
            })),
        )
        .await;
    assert_eq!(st_fg, StatusCode::OK);

    // Advance past room code expiry (901s): outsider rejected with 410, member recovers, revoked stays 403.
    harness.advance_secs(901);
    let (st_out, _, _) = harness
        .call_json(
            Method::POST,
            "/v1/rooms/join",
            Some((&outsider.peer_id, &outsider.auth_token)),
            Some(&serde_json::json!({ "room_code": room.room_code })),
        )
        .await;
    assert_eq!(st_out, StatusCode::GONE);

    let (st_list, _, body_list) = harness
        .call_json::<()>(
            Method::GET,
            "/v1/rooms",
            Some((&member.peer_id, &member.auth_token)),
            None,
        )
        .await;
    assert_eq!(st_list, StatusCode::OK);
    assert!(String::from_utf8_lossy(&body_list).contains(&room.network_id));
    let (st_snap, _, _) = harness
        .call_json::<()>(
            Method::GET,
            &format!("/v1/rooms/{}/snapshots/latest", room.network_id),
            Some((&member.peer_id, &member.auth_token)),
            None,
        )
        .await;
    assert_eq!(st_snap, StatusCode::OK);
    let (st_rev_snap, _, _) = harness
        .call_json::<()>(
            Method::GET,
            &format!("/v1/rooms/{}/snapshots/latest", room.network_id),
            Some((&revoked.peer_id, &revoked.auth_token)),
            None,
        )
        .await;
    assert_eq!(st_rev_snap, StatusCode::FORBIDDEN);

    // Rotate invalidates old code and lets outsider join with the new code.
    let (st_rot, _, body_rot) = harness
        .call_json::<()>(
            Method::POST,
            &format!("/v1/rooms/{}/room-code/rotate", room.network_id),
            Some((&owner.peer_id, &owner.auth_token)),
            None,
        )
        .await;
    assert_eq!(st_rot, StatusCode::OK);
    let rotated: serde_json::Value = decode_json(&body_rot);
    let new_code = rotated["room_code"].as_str().unwrap();
    let (st_old, _, _) = harness
        .call_json(
            Method::POST,
            "/v1/rooms/join",
            Some((&outsider.peer_id, &outsider.auth_token)),
            Some(&serde_json::json!({ "room_code": room.room_code })),
        )
        .await;
    assert!(matches!(st_old, StatusCode::NOT_FOUND | StatusCode::GONE));
    let (st_new, _, _) = harness
        .call_json(
            Method::POST,
            "/v1/rooms/join",
            Some((&outsider.peer_id, &outsider.auth_token)),
            Some(&serde_json::json!({ "room_code": new_code })),
        )
        .await;
    assert_eq!(st_new, StatusCode::OK);

    // Full lease window is snapshot_ttl (300) + offline_grace (900) = 1200s from last snapshot.
    // Even after 4000s (well past truncated 60s grant + 3600s idle), room must survive!
    harness.advance_secs(4000);
    assert_eq!(harness.state.collect_idle_rooms(3600).await.unwrap(), 0);
    // Past full lease + 3600s: ttl=0 disables GC globally, ttl=3600 reaps it.
    harness.advance_secs(1200);
    assert_eq!(harness.state.collect_idle_rooms(0).await.unwrap(), 0);
    assert_eq!(harness.state.collect_idle_rooms(3600).await.unwrap(), 1);
}

#[tokio::test]
async fn sqlite_snapshot_pruning_keeps_latest_eight_and_preserves_rollback_guard() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("prune.db");
    let authority = DeviceKey::from_seed(&[0x77; 32]);
    let store = SqliteStore::open_file(&db_path)
        .await
        .expect("open sqlite file");
    let owner = DeviceKey::from_seed(&[0x78; 32]).peer_id();
    store
        .register_device(
            owner,
            "owner",
            None,
            authority.peer_id(),
            &[0x12; 32],
            1_700_000_000,
        )
        .await
        .unwrap();
    let room = store
        .create_room(
            owner,
            CreateRoomRequest {
                room_name: "prune-room".to_owned(),
                subnet_cidr: Some("100.64.251.0/28".to_owned()),
                snapshot_ttl_secs: Some(120),
                offline_grace_secs: Some(300),
                room_code_ttl_secs: None,
            },
            &authority,
            &[0x12; 32],
            1_700_000_000,
        )
        .await
        .unwrap();
    let net_id = parse_network_id(&room.network_id).unwrap();

    for step in 1..=12u64 {
        store
            .publish_snapshot(
                owner,
                net_id,
                PublishSnapshotRequest {
                    version: None,
                    snapshot_ttl_secs: None,
                    offline_grace_secs: None,
                },
                &authority,
                1_700_000_000 + step,
            )
            .await
            .unwrap();
    }

    // Anti-rollback must still reject older versions (even already-pruned version 1).
    let rollback = store
        .publish_snapshot(
            owner,
            net_id,
            PublishSnapshotRequest {
                version: Some(1),
                snapshot_ttl_secs: None,
                offline_grace_secs: None,
            },
            &authority,
            1_700_000_020,
        )
        .await;
    assert!(rollback.is_err());

    let pool = sqlx::SqlitePool::connect_with(
        sqlx::sqlite::SqliteConnectOptions::new().filename(&db_path),
    )
    .await
    .unwrap();
    let (count, min_ver, max_ver): (i64, i64, i64) = sqlx::query_as(
        "SELECT COUNT(*), MIN(version), MAX(version) FROM room_snapshots WHERE network_id = ?",
    )
    .bind(&net_id[..])
    .fetch_one(&pool)
    .await
    .unwrap();
    pool.close().await;
    store.close().await;
    assert_eq!(count, 8, "room_snapshots must retain at most 8 latest rows");
    assert_eq!(max_ver, 13);
    assert_eq!(min_ver, 6);
}

#[cfg(unix)]
#[tokio::test]
async fn p1_sqlite_open_file_rejects_world_readable_parent_dir_without_chmod() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().expect("tempdir");
    let existing = dir.path().join("existing-0755");
    std::fs::create_dir(&existing).unwrap();
    std::fs::set_permissions(&existing, std::fs::Permissions::from_mode(0o755)).unwrap();

    let err = SqliteStore::open_file(&existing.join("control.db"))
        .await
        .err()
        .expect("0755 existing parent dir must be rejected");
    assert_eq!(err.code, ErrorCode::Forbidden);
    let mode = std::fs::metadata(&existing).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o755, "open_file must not chmod pre-existing directory");

    let created = dir.path().join("new-private");
    let store = SqliteStore::open_file(&created.join("control.db"))
        .await
        .expect("new dir should be created with 0700");
    let created_mode = std::fs::metadata(&created).unwrap().permissions().mode() & 0o777;
    assert_eq!(created_mode, 0o700);
    store.close().await;
}

#[tokio::test]
async fn p1_bootstrap_passkey_reuse_quota_and_rollback_on_persist_failure() {
    use ara_control::model::CreatePasskeyRequest;
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("bootstrap.db");
    let store = SqliteStore::open_file(&db_path).await.unwrap();
    let authority = DeviceKey::from_seed(&[0x66; 32]);
    let hmac = [0x67; 32];
    let now = 1_700_000_000u64;

    // 1. Persist failure rolls back DB row without consuming quota.
    let fail = store
        .create_bootstrap_passkey(
            CreatePasskeyRequest {
                label: "boot".to_owned(),
                ttl_secs: Some(3600),
                max_uses: Some(1),
            },
            "http://127.0.0.1:8080",
            authority.peer_id(),
            &hmac,
            now,
            |_| Err(io::Error::new(io::ErrorKind::PermissionDenied, "disk ro")),
        )
        .await;
    assert!(fail.is_err());
    assert!(store.list_passkeys(None, None).await.unwrap().is_empty());

    // 2. Successful creation is recognized by has_valid_bootstrap_passkey for restart reuse.
    let created = store
        .create_bootstrap_passkey(
            CreatePasskeyRequest {
                label: "boot".to_owned(),
                ttl_secs: Some(3600),
                max_uses: Some(1),
            },
            "http://127.0.0.1:8080",
            authority.peer_id(),
            &hmac,
            now,
            |_| Ok(()),
        )
        .await
        .unwrap();
    let parsed = ara_proto::passkey::parse_passkey_input(&created.passkey_token).unwrap();
    assert!(
        store
            .has_valid_bootstrap_passkey(
                parsed.key_id,
                &parsed.secret,
                &hmac,
                false,
                Some(1),
                now,
            )
            .await
            .unwrap()
    );
    assert!(
        !store
            .has_valid_bootstrap_passkey(
                parsed.key_id,
                &parsed.secret,
                &hmac,
                false,
                Some(1),
                now + 3601,
            )
            .await
            .unwrap()
    );

    // 3. 256 expired/exhausted passkeys do NOT block creating a new redeemable passkey.
    let pool = sqlx::SqlitePool::connect_with(
        sqlx::sqlite::SqliteConnectOptions::new().filename(&db_path),
    )
    .await
    .unwrap();
    for i in 0..256u32 {
        let mut kid = [0u8; 8];
        kid[..4].copy_from_slice(&i.to_be_bytes());
        kid[7] = 0xee;
        let mut mac = [0x11u8; 16];
        mac[..4].copy_from_slice(&i.to_be_bytes());
        let (exp, max_u, used) = if i % 2 == 0 {
            (Some((now - 10) as i64), Some(1i64), 0i64)
        } else {
            (Some((now + 3600) as i64), Some(1i64), 1i64)
        };
        sqlx::query(
            "INSERT INTO passkeys (key_id, kind, network_id, secret_mac, label, expires_at_unix_secs, max_uses, use_count, created_at_unix_secs)
             VALUES (?, 'enrollment', NULL, ?, 'old', ?, ?, ?, ?)",
        )
        .bind(&kid[..])
        .bind(&mac[..])
        .bind(exp)
        .bind(max_u)
        .bind(used)
        .bind((now - 100) as i64)
        .execute(&pool)
        .await
        .unwrap();
    }
    pool.close().await;

    let after_expired = store
        .create_passkey(
            None,
            None,
            CreatePasskeyRequest {
                label: "fresh".to_owned(),
                ttl_secs: Some(3600),
                max_uses: Some(1),
            },
            "http://127.0.0.1:8080",
            authority.peer_id(),
            &hmac,
            now,
        )
        .await;
    assert!(after_expired.is_ok(), "expired/exhausted keys must not consume quota: {after_expired:?}");
    store.close().await;
}

#[tokio::test]
async fn p1_member_cap_oversized_acl_precommit_and_paginated_candidates_sql_acl() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("cap-page.db");
    let sqlite = SqliteStore::open_file(&db_path).await.unwrap();
    let harness = TestHarness::with_store_and_rate_limit(
        sqlite,
        RateLimitConfig {
            api_per_second: NonZeroU32::new(10_000).unwrap(),
            api_burst: NonZeroU32::new(10_000).unwrap(),
            join_per_minute: NonZeroU32::new(10_000).unwrap(),
            join_burst: NonZeroU32::new(10_000).unwrap(),
        },
    );
    let (_, owner) = harness.register_seed(1, "owner").await;
    let owner_auth = Some((owner.peer_id.as_str(), owner.auth_token.as_str()));

    let (_, _, create_bytes) = harness
        .call_json(
            Method::POST,
            "/v1/rooms",
            owner_auth,
            Some(&CreateRoomRequest {
                room_name: "p1-page-room".to_owned(),
                subnet_cidr: Some("100.64.0.0/20".to_owned()),
                snapshot_ttl_secs: None,
                offline_grace_secs: None,
                room_code_ttl_secs: None,
            }),
        )
        .await;
    let room: CreateRoomResponse = decode_json(&create_bytes);
    let net_id = parse_network_id(&room.network_id).unwrap();

    // Register 5 peers, join them, upsert candidates, and deny 2 of them against owner.
    let mut peers = Vec::new();
    for s in 10..15u8 {
        let (_, p) = harness.register_seed(s, &format!("p{s}")).await;
        let (st, _, _) = harness
            .call_json(
                Method::POST,
                "/v1/rooms/join",
                Some((&p.peer_id, &p.auth_token)),
                Some(&serde_json::json!({ "room_code": room.room_code })),
            )
            .await;
        assert_eq!(st, StatusCode::OK);
        let (st_c, _, _) = harness
            .call_json(
                Method::PUT,
                &format!("/v1/rooms/{}/candidates", room.network_id),
                Some((&p.peer_id, &p.auth_token)),
                Some(&UpsertCandidatesRequest {
                    generation: 1,
                    ttl_secs: 600,
                    candidates: vec![CandidateEndpoint {
                        addr: format!("198.51.100.{s}:5000").parse().unwrap(),
                        transport: NatTransport::Quic,
                        priority: 100,
                    }],
                }),
            )
            .await;
        assert_eq!(st_c, StatusCode::OK);
        peers.push(p);
    }
    peers.sort_by(|a, b| a.peer_id.cmp(&b.peer_id));
    for denied in [&peers[0], &peers[2]] {
        let (st_acl, _, _) = harness
            .call_json(
                Method::PUT,
                &format!("/v1/rooms/{}/acl", room.network_id),
                owner_auth,
                Some(&AclRuleDto {
                    src_peer_id: owner.peer_id.clone(),
                    dst_peer_id: denied.peer_id.clone(),
                    allow_network: false,
                }),
            )
            .await;
        assert_eq!(st_acl, StatusCode::NO_CONTENT);
    }

    // Paginate with limit=2: page 1 must return 2 allowed peers (no short page from denied peers!).
    let req1 = Request::builder()
        .method(Method::GET)
        .uri(format!("/v1/rooms/{}/candidates?limit=2", room.network_id))
        .header("x-ara-peer-id", &owner.peer_id)
        .header(header::AUTHORIZATION, format!("Bearer {}", owner.auth_token))
        .header("x-ara-api-range", "1-2")
        .body(Body::empty())
        .unwrap();
    let resp1 = harness.app.clone().oneshot(req1).await.unwrap();
    assert_eq!(resp1.status(), StatusCode::OK);
    let cursor1 = resp1
        .headers()
        .get("x-ara-next-cursor")
        .map(|v| v.to_str().unwrap().to_owned())
        .expect("page 1 should include x-ara-next-cursor");
    let page1: Vec<CandidateLeaseDto> =
        decode_json(&to_bytes(resp1.into_body(), 1024 * 1024).await.unwrap());
    assert_eq!(page1.len(), 2);
    assert!(!page1.iter().any(|c| c.peer_id == peers[0].peer_id || c.peer_id == peers[2].peer_id));

    let req2 = Request::builder()
        .method(Method::GET)
        .uri(format!(
            "/v1/rooms/{}/candidates?after_peer_id={cursor1}&limit=2",
            room.network_id
        ))
        .header("x-ara-peer-id", &owner.peer_id)
        .header(header::AUTHORIZATION, format!("Bearer {}", owner.auth_token))
        .header("x-ara-api-range", "1-2")
        .body(Body::empty())
        .unwrap();
    let resp2 = harness.app.clone().oneshot(req2).await.unwrap();
    assert_eq!(resp2.status(), StatusCode::OK);
    assert!(resp2.headers().get("x-ara-next-cursor").is_none());
    let page2: Vec<CandidateLeaseDto> =
        decode_json(&to_bytes(resp2.into_body(), 1024 * 1024).await.unwrap());
    assert_eq!(page2.len(), 1);

    // Seed up to MAX_ROOM_MEMBERS (1024) via SQLite and verify the 1025th join is rejected.
    let pool = sqlx::SqlitePool::connect_with(
        sqlx::sqlite::SqliteConnectOptions::new().filename(&db_path),
    )
    .await
    .unwrap();
    let cur_count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM room_members WHERE network_id = ? AND revoked_at_unix_secs IS NULL",
    )
    .bind(&net_id[..])
    .fetch_one(&pool)
    .await
    .unwrap();
    let mut tx = pool.begin().await.unwrap();
    for i in (cur_count as usize)..ara_proto::control::MAX_ROOM_MEMBERS {
        let mut pid = [0u8; 32];
        pid[..4].copy_from_slice(&(i as u32 + 1000).to_be_bytes());
        let nonce = [0x22u8; 16];
        let vip = [100, 64, ((i >> 8) as u8) + 1, (i & 0xff) as u8];
        sqlx::query(
            "INSERT INTO devices (peer_id, credential_nonce, display_name, registered_at_unix_secs) VALUES (?, ?, 'm', 1700000000)",
        )
        .bind(&pid[..])
        .bind(&nonce[..])
        .execute(&mut *tx)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO room_members (network_id, peer_id, virtual_ip, allow_files, joined_at_unix_secs) VALUES (?, ?, ?, 0, 1700000000)",
        )
        .bind(&net_id[..])
        .bind(&pid[..])
        .bind(&vip[..])
        .execute(&mut *tx)
        .await
        .unwrap();
    }
    tx.commit().await.unwrap();
    pool.close().await;

    let (_, extra) = harness.register_seed(250, "extra").await;
    let join_req = Request::builder()
        .method(Method::POST)
        .uri("/v1/rooms/join")
        .header("x-ara-peer-id", &extra.peer_id)
        .header(header::AUTHORIZATION, format!("Bearer {}", extra.auth_token))
        .header("x-ara-api-range", "1-2")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            serde_json::to_vec(&serde_json::json!({ "room_code": room.room_code })).unwrap(),
        ))
        .unwrap();
    let join_resp = harness.app.clone().oneshot(join_req).await.unwrap();
    assert_eq!(join_resp.status(), StatusCode::CONFLICT);
}

#[test]
fn p1_oversized_acl_snapshot_rejected_precommit() {
    use ara_control::model::{SnapshotMemberInput, mint_and_verify_snapshot};
    let authority = DeviceKey::from_seed(&[0x88; 32]);
    let net_id = [0x89u8; 16];
    let mut members = Vec::new();
    for i in 0..80u32 {
        let mut seed = [0u8; 32];
        seed[..4].copy_from_slice(&(i + 1).to_be_bytes());
        let key = DeviceKey::from_seed(&seed);
        members.push(SnapshotMemberInput {
            peer_id: key.peer_id(),
            virtual_ip: vec![100, 64, (i >> 8) as u8, (i & 0xff) as u8 + 1],
            allow_files: false,
            file_grant_expires_at_unix_secs: None,
        });
    }
    // 80 * 79 / 2 = 3160 denied pairs (~200+ KiB) exceeds MAX_CONTROL_SNAPSHOT_WIRE_BYTES (124 KiB).
    let mut denied = Vec::new();
    for i in 0..members.len() {
        for j in (i + 1)..members.len() {
            denied.push((members[i].peer_id, members[j].peer_id));
        }
    }
    let res = mint_and_verify_snapshot(
        &authority,
        net_id,
        (0, 1),
        1_700_000_000,
        (300, 300),
        "100.64.0.0/20",
        &denied,
        members,
    );
    assert!(res.is_err(), "oversized ACL snapshot must be rejected pre-commit");
}

#[tokio::test]
async fn c01_c02_enrollment_re_redeem_idempotent_and_untracked_header() {
    use ara_control::model::{CreatePasskeyRequest, PasskeySummaryDto, RedeemPasskeyResponse};
    use ara_proto::passkey::{PasskeyToken, encode_hex};

    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("c01.db");
    let store = SqliteStore::open_file(&db_path).await.unwrap();
    let authority_key = DeviceKey::from_seed(&[0xC1; 32]);
    let authority_id = authority_key.peer_id();
    let hmac_secret = [0xC2; 32];
    let now = Arc::new(AtomicU64::new(1_700_000_000));
    let clock_now = Arc::clone(&now);
    let mut cfg = ControlConfig::new("region-c01", authority_key, hmac_secret);
    cfg.isolated_development = true;
    cfg.public_https = true;
    cfg.require_passkey = true;
    cfg.public_url = Some("https://ctrl.example.com:8443".to_owned());
    cfg.clock = Arc::new(move || clock_now.load(Ordering::SeqCst));
    cfg.rate_limit = RateLimitConfig {
        api_per_second: NonZeroU32::new(1_000).unwrap(),
        api_burst: NonZeroU32::new(2_000).unwrap(),
        join_per_minute: NonZeroU32::new(1_000).unwrap(),
        join_burst: NonZeroU32::new(1_000).unwrap(),
    };
    let state = ControlState::new(store, cfg);
    let app = build_router(state.clone());

    let seed_key = |sb: u8| {
        let mut s = [0u8; 32];
        s[0] = sb;
        s[31] = sb ^ 0xA5;
        DeviceKey::from_seed(&s)
    };
    let peer_a = seed_key(1);
    let peer_b = seed_key(2);
    let peer_c = seed_key(3);
    let peer_d = seed_key(4);

    let call = |method: Method,
                uri: String,
                auth: Option<(&str, &str)>,
                signer: Option<&DeviceKey>,
                body: Option<Vec<u8>>| {
        let app = app.clone();
        let now_val = now.load(Ordering::SeqCst);
        let auth = auth.map(|(p, t)| (p.to_owned(), t.to_owned()));
        let pop_sig = match (&body, signer) {
            (Some(bytes), Some(dk)) => {
                let msg = format!(
                    "{}\n{}\n{now_val}\n{}",
                    method.as_str(),
                    uri,
                    blake3::hash(bytes).to_hex()
                );
                Some((
                    now_val.to_string(),
                    encode_hex(&dk.sign_domain_message(b"Ara-Control-Pop-v1\0", msg.as_bytes())),
                ))
            }
            _ => None,
        };
        async move {
            let mut b = Request::builder().method(method).uri(&uri);
            if let Some((pid, tok)) = auth {
                b = b
                    .header("x-ara-peer-id", pid)
                    .header(header::AUTHORIZATION, format!("Bearer {tok}"));
            }
            if let Some((ts, sig)) = pop_sig {
                b = b
                    .header("x-ara-pop-ts", ts)
                    .header("x-ara-pop-sig", sig);
            }
            let req_body = match body {
                Some(bytes) => {
                    b = b.header(header::CONTENT_TYPE, "application/json");
                    Body::from(bytes)
                }
                None => Body::empty(),
            };
            let resp = app.oneshot(b.body(req_body).unwrap()).await.unwrap();
            let status = resp.status();
            let headers = resp.headers().clone();
            let bytes = to_bytes(resp.into_body(), 1024 * 1024).await.unwrap();
            (status, headers, bytes)
        }
    };

    let make_pk = |label: &str, max_uses: u32| {
        let store = state.store().clone();
        let label = label.to_owned();
        let ts = now.load(Ordering::SeqCst);
        async move {
            let created = store
                .create_passkey(
                    None,
                    None,
                    CreatePasskeyRequest {
                        label,
                        ttl_secs: Some(600),
                        max_uses: Some(max_uses),
                    },
                    "https://ctrl.example.com:8443",
                    authority_id,
                    &hmac_secret,
                    ts,
                )
                .await
                .unwrap();
            let tok = PasskeyToken::decode_token(&created.passkey_token).unwrap();
            (created, tok)
        }
    };
    let get_use_count = |key_id: &str| {
        let store = state.store().clone();
        let key_id = key_id.to_owned();
        async move {
            let list: Vec<PasskeySummaryDto> = store.list_passkeys(None, None).await.unwrap();
            list.into_iter()
                .find(|p| p.key_id == key_id)
                .unwrap()
                .use_count
        }
    };

    // (a) Single-use enrollment passkey re-redeemed by same device is idempotent and untracked=0.
    let (pk1, pk1_tok) = make_pk("pk1", 1).await;
    let body_a = serde_json::to_vec(&serde_json::json!({
        "peer_id": encode_hex(&peer_a.peer_id().0),
        "display_name": "alpha",
        "passkey_secret_hex": pk1_tok.secret_hex(),
    }))
    .unwrap();
    let (st, _, raw) = call(
        Method::POST,
        "/v1/passkeys/redeem".to_owned(),
        None,
        Some(&peer_a),
        Some(body_a.clone()),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let tok_a = decode_json::<RedeemPasskeyResponse>(&raw)
        .auth_token
        .expect("tok_a");
    let peer_a_hex = encode_hex(&peer_a.peer_id().0);
    let (st, _, _) = call(
        Method::POST,
        "/v1/passkeys/redeem".to_owned(),
        Some((&peer_a_hex, &tok_a)),
        Some(&peer_a),
        Some(body_a),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(get_use_count(&pk1.key_id).await, 1);
    let (st, hdrs, _) = call(
        Method::DELETE,
        format!("/v1/passkeys/{}", pk1.key_id),
        None,
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::NO_CONTENT);
    assert!(hdrs.get("x-ara-untracked-redemptions").is_none());

    // (b) Enrolled device B redeeming different enrollment key pk2 -> 403, use_count stays 0.
    let (pk2, pk2_tok) = make_pk("pk2", 1).await;
    let (_pk3, pk3_tok) = make_pk("pk3", 1).await;
    let peer_b_hex = encode_hex(&peer_b.peer_id().0);
    let (st, _, raw) = call(
        Method::POST,
        "/v1/passkeys/redeem".to_owned(),
        None,
        Some(&peer_b),
        Some(
            serde_json::to_vec(&serde_json::json!({
                "peer_id": peer_b_hex,
                "display_name": "beta",
                "passkey_secret_hex": pk3_tok.secret_hex(),
            }))
            .unwrap(),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let tok_b = decode_json::<RedeemPasskeyResponse>(&raw)
        .auth_token
        .expect("tok_b");
    let (st, _, _) = call(
        Method::POST,
        "/v1/passkeys/redeem".to_owned(),
        Some((&peer_b_hex, &tok_b)),
        Some(&peer_b),
        Some(
            serde_json::to_vec(&serde_json::json!({
                "peer_id": peer_b_hex,
                "display_name": "beta",
                "passkey_secret_hex": pk2_tok.secret_hex(),
            }))
            .unwrap(),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    assert_eq!(get_use_count(&pk2.key_id).await, 0);

    // (c) Open-enrolled device C redeeming pk2 -> 403, use_count stays 0.
    let reg_c = state
        .store()
        .register_device(
            peer_c.peer_id(),
            "gamma",
            None,
            authority_id,
            &hmac_secret,
            now.load(Ordering::SeqCst),
        )
        .await
        .unwrap();
    let (st, _, _) = call(
        Method::POST,
        "/v1/passkeys/redeem".to_owned(),
        Some((&reg_c.peer_id, &reg_c.auth_token)),
        Some(&peer_c),
        Some(
            serde_json::to_vec(&serde_json::json!({
                "peer_id": reg_c.peer_id,
                "display_name": "gamma",
                "passkey_secret_hex": pk2_tok.secret_hex(),
            }))
            .unwrap(),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    assert_eq!(get_use_count(&pk2.key_id).await, 0);

    // (d) Legacy/skewed DB row (use_count=2, 1 redemption row) emits x-ara-untracked-redemptions: 1.
    let (pk4, pk4_tok) = make_pk("pk4", 3).await;
    let peer_d_hex = encode_hex(&peer_d.peer_id().0);
    let (st, _, _) = call(
        Method::POST,
        "/v1/passkeys/redeem".to_owned(),
        None,
        Some(&peer_d),
        Some(
            serde_json::to_vec(&serde_json::json!({
                "peer_id": peer_d_hex,
                "display_name": "delta",
                "passkey_secret_hex": pk4_tok.secret_hex(),
            }))
            .unwrap(),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let pool = sqlx::SqlitePool::connect_with(
        sqlx::sqlite::SqliteConnectOptions::new().filename(&db_path),
    )
    .await
    .unwrap();
    let pk4_id = hex::decode(&pk4.key_id).unwrap();
    sqlx::query("UPDATE passkeys SET use_count = 2 WHERE key_id = ?")
        .bind(&pk4_id[..])
        .execute(&pool)
        .await
        .unwrap();
    pool.close().await;
    let (st, hdrs, _) = call(
        Method::DELETE,
        format!("/v1/passkeys/{}", pk4.key_id),
        None,
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::NO_CONTENT);
    assert_eq!(
        hdrs.get("x-ara-untracked-redemptions")
            .and_then(|v| v.to_str().ok()),
        Some("1")
    );
    state.store().close().await;
}

#[tokio::test]
async fn c04_acl_deny_replay_skips_broker_revoke_when_pair_allowed() {
    use ara_control::relay_broker::TcpBridgeBroker;
    use ara_proto::PeerId;

    let broker = Arc::new(
        TcpBridgeBroker::new("127.0.0.1:4443".parse().unwrap(), [0x44; 32], 77).unwrap(),
    );
    let authority_key = DeviceKey::from_seed(&[0xC4; 32]);
    let now = Arc::new(AtomicU64::new(1_700_000_000));
    let clock_now = Arc::clone(&now);
    let mut cfg = ControlConfig::new("region-c04", authority_key, [0x5A; 32]);
    cfg.isolated_development = true;
    cfg.tcp_bridge_broker = Some(broker.clone());
    cfg.clock = Arc::new(move || clock_now.load(Ordering::SeqCst));
    cfg.rate_limit = RateLimitConfig {
        api_per_second: NonZeroU32::new(1_000).unwrap(),
        api_burst: NonZeroU32::new(2_000).unwrap(),
        join_per_minute: NonZeroU32::new(1_000).unwrap(),
        join_burst: NonZeroU32::new(1_000).unwrap(),
    };
    let state = ControlState::new(Store::open_in_memory().await.unwrap(), cfg);
    let app = build_router(state.clone());

    let reg = |seed: u8, name: &str| {
        let store = state.store().clone();
        let auth_id = DeviceKey::from_seed(&[0xC4; 32]).peer_id();
        let name = name.to_owned();
        let ts = now.load(Ordering::SeqCst);
        async move {
            let dk = DeviceKey::from_seed(&[seed; 32]);
            let resp = store
                .register_device(dk.peer_id(), &name, None, auth_id, &[0x5A; 32], ts)
                .await
                .unwrap();
            (dk, resp)
        }
    };
    let (key_a, dev_a) = reg(1, "a").await;
    let (key_b, dev_b) = reg(2, "b").await;

    let call = |method: Method,
                uri: &str,
                auth: (&str, &str),
                idem: Option<&str>,
                body: serde_json::Value| {
        let app = app.clone();
        let (p, t) = (auth.0.to_owned(), auth.1.to_owned());
        let uri = uri.to_owned();
        let idem = idem.map(str::to_owned);
        async move {
            let mut b = Request::builder()
                .method(method)
                .uri(uri)
                .header("x-ara-peer-id", p)
                .header(header::AUTHORIZATION, format!("Bearer {t}"))
                .header("x-ara-api-range", "1-2")
                .header(header::CONTENT_TYPE, "application/json");
            if let Some(k) = idem {
                b = b.header("idempotency-key", k);
            }
            let resp = app
                .oneshot(b.body(Body::from(serde_json::to_vec(&body).unwrap())).unwrap())
                .await
                .unwrap();
            let status = resp.status();
            let headers = resp.headers().clone();
            let bytes = to_bytes(resp.into_body(), 1024 * 1024).await.unwrap();
            (status, headers, bytes)
        }
    };
    let auth_a = (dev_a.peer_id.as_str(), dev_a.auth_token.as_str());
    let auth_b = (dev_b.peer_id.as_str(), dev_b.auth_token.as_str());
    let (st, _, raw) = call(
        Method::POST,
        "/v1/rooms",
        auth_a,
        None,
        serde_json::json!({ "room_name": "c04" }),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let room: CreateRoomResponse = decode_json(&raw);
    let nid = room.network_id.clone();
    let net_bytes = parse_network_id(&nid).unwrap();
    let (st, _, _) = call(
        Method::POST,
        "/v1/rooms/join",
        auth_b,
        None,
        serde_json::json!({ "room_code": room.room_code }),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let pa = PeerId(key_a.peer_id().0);
    let pb = PeerId(key_b.peer_id().0);
    let deny_key = "11111111111111111111111111111111";
    let deny_body = serde_json::json!({
        "src_peer_id": dev_a.peer_id,
        "dst_peer_id": dev_b.peer_id,
        "allow_network": false,
    });
    let (st, _, _) = call(
        Method::PUT,
        &format!("/v1/rooms/{nid}/acl"),
        auth_a,
        Some(deny_key),
        deny_body.clone(),
    )
    .await;
    assert_eq!(st, StatusCode::NO_CONTENT);

    // Replay while still denied MUST revoke the pair in the broker.
    let ts = now.load(Ordering::SeqCst);
    broker.ensure_pair(net_bytes, pa, pb, ts).unwrap();
    assert_eq!(broker.list_pairs_for_peer(net_bytes, pb, ts).len(), 1);
    let (st, hdrs, _) = call(
        Method::PUT,
        &format!("/v1/rooms/{nid}/acl"),
        auth_a,
        Some(deny_key),
        deny_body.clone(),
    )
    .await;
    assert_eq!(st, StatusCode::NO_CONTENT);
    assert_eq!(
        hdrs.get("idempotency-replayed")
            .and_then(|v| v.to_str().ok()),
        Some("true")
    );
    assert!(broker.list_pairs_for_peer(net_bytes, pb, ts).is_empty());

    // Delete deny rule, re-establish pair, replay old deny key -> MUST NOT revoke allowed pair.
    let (st, _, _) = call(
        Method::DELETE,
        &format!("/v1/rooms/{nid}/acl"),
        auth_a,
        None,
        serde_json::json!({
            "src_peer_id": dev_a.peer_id,
            "dst_peer_id": dev_b.peer_id,
        }),
    )
    .await;
    assert_eq!(st, StatusCode::NO_CONTENT);
    broker.ensure_pair(net_bytes, pa, pb, ts).unwrap();
    assert_eq!(broker.list_pairs_for_peer(net_bytes, pb, ts).len(), 1);
    let (st, hdrs, _) = call(
        Method::PUT,
        &format!("/v1/rooms/{nid}/acl"),
        auth_a,
        Some(deny_key),
        deny_body,
    )
    .await;
    assert_eq!(st, StatusCode::NO_CONTENT);
    assert_eq!(
        hdrs.get("idempotency-replayed")
            .and_then(|v| v.to_str().ok()),
        Some("true")
    );
    assert_eq!(broker.list_pairs_for_peer(net_bytes, pb, ts).len(), 1);
}

#[tokio::test]
async fn c05_rejoin_refreshes_expired_temporary_file_grant() {
    let harness = TestHarness::new().await;
    let (_, owner) = harness.register_seed(1, "owner").await;
    let (key_b, member) = harness.register_seed(2, "member").await;
    let auth_a = (owner.peer_id.as_str(), owner.auth_token.as_str());
    let auth_b = (member.peer_id.as_str(), member.auth_token.as_str());
    let t0 = harness.now.load(Ordering::SeqCst);

    let (st, _, raw) = harness
        .call_json(
            Method::POST,
            "/v1/rooms",
            Some(auth_a),
            Some(&CreateRoomRequest {
                room_name: "c05".to_owned(),
                subnet_cidr: None,
                snapshot_ttl_secs: Some(300),
                offline_grace_secs: Some(600),
                room_code_ttl_secs: None,
            }),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);
    let room: CreateRoomResponse = decode_json(&raw);
    let nid = parse_network_id(&room.network_id).unwrap();

    let (st, _, _) = harness
        .call_json(
            Method::POST,
            "/v1/rooms/join",
            Some(auth_b),
            Some(&serde_json::json!({ "room_code": room.room_code })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    let (st, _, _) = harness
        .call_json(
            Method::PUT,
            &format!("/v1/rooms/{}/file-grants", room.network_id),
            Some(auth_a),
            Some(&FileGrantRequest {
                target_peer_id: member.peer_id.clone(),
                allow_files: true,
                expires_at_unix_secs: Some(t0 + 30),
            }),
        )
        .await;
    assert_eq!(st, StatusCode::OK);

    harness.advance_secs(31);
    let now_ts = harness.now.load(Ordering::SeqCst);
    let (st, _, raw) = harness
        .call_json(
            Method::POST,
            "/v1/rooms/join",
            Some(auth_b),
            Some(&serde_json::json!({ "room_code": room.room_code })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    let joined: JoinRoomResponse = decode_json(&raw);
    let snap = decode_signed_snapshot(&joined.snapshot.signed_snapshot_hex);
    let mut verifier = SnapshotVerifier::new(harness.authority_key.peer_id(), nid, 0).unwrap();
    let verified = verifier.apply(&snap, now_ts).unwrap();
    assert!(verified.expires_at_unix_secs > now_ts);
    let mb = verified
        .members
        .iter()
        .find(|m| m.peer_id.as_ref() == &key_b.peer_id().0[..])
        .unwrap();
    assert!(!mb.allow_files);
}

#[tokio::test]
async fn c08_revoke_owner_transfers_or_freezes_room_and_c11_join_role() {
    use ara_control::model::{CreatePasskeyRequest, RedeemPasskeyResponse, RoomSummaryDto};
    use ara_proto::passkey::{PasskeyToken, encode_hex};

    let harness = TestHarness::new().await;
    let (key_a, owner) = harness.register_seed(1, "owner").await;
    let (_, peer_b) = harness.register_seed(2, "b").await;
    let (_, peer_c) = harness.register_seed(3, "c").await;
    let auth_a = (owner.peer_id.as_str(), owner.auth_token.as_str());
    let auth_b = (peer_b.peer_id.as_str(), peer_b.auth_token.as_str());
    let auth_c = (peer_c.peer_id.as_str(), peer_c.auth_token.as_str());

    let (st, _, raw) = harness
        .call_json(
            Method::POST,
            "/v1/rooms",
            Some(auth_a),
            Some(&serde_json::json!({ "room_name": "c08-transfer" })),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);
    let room: CreateRoomResponse = decode_json(&raw);
    let nid = room.network_id.clone();

    harness.advance_secs(1);
    let (st, _, raw) = harness
        .call_json(
            Method::POST,
            "/v1/rooms/join",
            Some(auth_b),
            Some(&serde_json::json!({ "room_code": room.room_code })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(decode_json::<JoinRoomResponse>(&raw).role.as_deref(), Some("member"));

    // C11: owner rejoining gets role="owner".
    let (st, _, raw) = harness
        .call_json(
            Method::POST,
            "/v1/rooms/join",
            Some(auth_a),
            Some(&serde_json::json!({ "room_code": room.room_code })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(decode_json::<JoinRoomResponse>(&raw).role.as_deref(), Some("owner"));

    harness.advance_secs(1);
    let (st, _, _) = harness
        .call_json(
            Method::POST,
            "/v1/rooms/join",
            Some(auth_c),
            Some(&serde_json::json!({ "room_code": room.room_code })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);

    // Revoke A -> ownership transfers to earliest member B, old room code rejected, B has owner powers.
    harness
        .state
        .store()
        .revoke_device(
            key_a.peer_id(),
            &harness.authority_key,
            harness.now.load(Ordering::SeqCst),
        )
        .await
        .unwrap();
    let (_, _, raw_b) = harness
        .call_json::<()>(Method::GET, "/v1/rooms", Some(auth_b), None)
        .await;
    let rooms_b: Vec<RoomSummaryDto> = decode_json(&raw_b);
    assert_eq!(rooms_b.iter().find(|r| r.network_id == nid).unwrap().role, "owner");
    let (_, _, raw_c) = harness
        .call_json::<()>(Method::GET, "/v1/rooms", Some(auth_c), None)
        .await;
    let rooms_c: Vec<RoomSummaryDto> = decode_json(&raw_c);
    assert_eq!(rooms_c.iter().find(|r| r.network_id == nid).unwrap().role, "member");
    let (st, _, _) = harness
        .call_json(
            Method::POST,
            "/v1/rooms/join",
            Some(auth_c),
            Some(&serde_json::json!({ "room_code": room.room_code })),
        )
        .await;
    assert_eq!(st, StatusCode::NOT_FOUND);
    let (st, _, _) = harness
        .call_json::<()>(
            Method::POST,
            &format!("/v1/rooms/{nid}/room-code/rotate"),
            Some(auth_b),
            None,
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    let (st, _, _) = harness
        .call_json(
            Method::PUT,
            &format!("/v1/rooms/{nid}/acl"),
            Some(auth_b),
            Some(&serde_json::json!({
                "src_peer_id": peer_b.peer_id,
                "dst_peer_id": peer_c.peer_id,
                "allow_network": false,
            })),
        )
        .await;
    assert_eq!(st, StatusCode::NO_CONTENT);
    let (st, _, _) = harness
        .call_json::<()>(Method::DELETE, &format!("/v1/rooms/{nid}"), Some(auth_b), None)
        .await;
    assert_eq!(st, StatusCode::NO_CONTENT);

    // Multi-peer passkey revocation transfers directly past revoked peers (A+B share pk1, C uses pk2).
    let authority_key = DeviceKey::from_seed(&[0xC8; 32]);
    let auth_id = authority_key.peer_id();
    let hmac = [0xC9; 32];
    let now = Arc::new(AtomicU64::new(1_700_000_000));
    let clock_now = Arc::clone(&now);
    let mut cfg = ControlConfig::new("region-c08", authority_key, hmac);
    cfg.isolated_development = true;
    cfg.public_https = true;
    cfg.require_passkey = true;
    cfg.public_url = Some("https://ctrl.example.com:8443".to_owned());
    cfg.clock = Arc::new(move || clock_now.load(Ordering::SeqCst));
    let state = ControlState::new(Store::open_in_memory().await.unwrap(), cfg);
    let app = build_router(state.clone());

    let pk1 = state
        .store()
        .create_passkey(
            None,
            None,
            CreatePasskeyRequest {
                label: "pk1".to_owned(),
                ttl_secs: Some(600),
                max_uses: Some(2),
            },
            "https://ctrl.example.com:8443",
            auth_id,
            &hmac,
            now.load(Ordering::SeqCst),
        )
        .await
        .unwrap();
    let pk2 = state
        .store()
        .create_passkey(
            None,
            None,
            CreatePasskeyRequest {
                label: "pk2".to_owned(),
                ttl_secs: Some(600),
                max_uses: Some(1),
            },
            "https://ctrl.example.com:8443",
            auth_id,
            &hmac,
            now.load(Ordering::SeqCst),
        )
        .await
        .unwrap();
    let pk1_tok = PasskeyToken::decode_token(&pk1.passkey_token).unwrap();
    let pk2_tok = PasskeyToken::decode_token(&pk2.passkey_token).unwrap();
    let enroll = |sb: u8, secret: String| {
        let store = state.store().clone();
        let ts = now.load(Ordering::SeqCst);
        async move {
            let dk = DeviceKey::from_seed(&[sb; 32]);
            let sec = hex::decode(secret).unwrap();
            let resp: RedeemPasskeyResponse = store
                .redeem_passkey(
                    dk.peer_id(),
                    &format!("p{sb}"),
                    None,
                    &sec,
                    &DeviceKey::from_seed(&[0xC8; 32]),
                    &hmac,
                    ts,
                )
                .await
                .unwrap();
            let pid_hex = encode_hex(&dk.peer_id().0);
            (dk, pid_hex, resp.auth_token.unwrap())
        }
    };
    let (_ka, pa_h, ta) = enroll(11, pk1_tok.secret_hex()).await;
    let (_kb, _pb_h, tb) = enroll(12, pk1_tok.secret_hex()).await;
    let (_kc, pc_h, tc) = enroll(13, pk2_tok.secret_hex()).await;
    let req_app = |method: Method, uri: &str, auth: (&str, &str), body: Option<serde_json::Value>| {
        let app = app.clone();
        let (p, t) = (auth.0.to_owned(), auth.1.to_owned());
        let uri = uri.to_owned();
        async move {
            let mut b = Request::builder()
                .method(method)
                .uri(uri)
                .header("x-ara-peer-id", p)
                .header(header::AUTHORIZATION, format!("Bearer {t}"));
            let req_body = match body {
                Some(v) => {
                    b = b.header(header::CONTENT_TYPE, "application/json");
                    Body::from(serde_json::to_vec(&v).unwrap())
                }
                None => Body::empty(),
            };
            let resp = app.oneshot(b.body(req_body).unwrap()).await.unwrap();
            (resp.status(), to_bytes(resp.into_body(), 1024 * 1024).await.unwrap())
        }
    };
    let (st, raw) = req_app(
        Method::POST,
        "/v1/rooms",
        (&pa_h, &ta),
        Some(serde_json::json!({ "room_name": "multi" })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let mroom: CreateRoomResponse = decode_json(&raw);
    for (p, t) in [(encode_hex(&_kb.peer_id().0), &tb), (pc_h.clone(), &tc)] {
        now.fetch_add(1, Ordering::SeqCst);
        let (st, _) = req_app(
            Method::POST,
            "/v1/rooms/join",
            (&p, t),
            Some(serde_json::json!({ "room_code": mroom.room_code })),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
    }
    let pk1_id: [u8; 8] = hex::decode(&pk1.key_id).unwrap().try_into().unwrap();
    state
        .store()
        .revoke_passkey(
            None,
            None,
            pk1_id,
            &DeviceKey::from_seed(&[0xC8; 32]),
            now.load(Ordering::SeqCst) + 1,
        )
        .await
        .unwrap();
    let (_, raw_c) = req_app(Method::GET, "/v1/rooms", (&pc_h, &tc), None).await;
    let rooms_c: Vec<RoomSummaryDto> = decode_json(&raw_c);
    assert_eq!(
        rooms_c
            .iter()
            .find(|r| r.network_id == mroom.network_id)
            .unwrap()
            .role,
        "owner"
    );
    let (st, _) = req_app(
        Method::POST,
        "/v1/rooms/join",
        (&pc_h, &tc),
        Some(serde_json::json!({ "room_code": mroom.room_code })),
    )
    .await;
    assert_eq!(st, StatusCode::NOT_FOUND);

    // Revoking sole remaining owner freezes room (old code rejected) and bumps empty snapshot.
    let (st, raw) = req_app(
        Method::POST,
        "/v1/rooms",
        (&pc_h, &tc),
        Some(serde_json::json!({ "room_name": "solo" })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let solo: CreateRoomResponse = decode_json(&raw);
    let bumped = state
        .store()
        .revoke_device(
            _kc.peer_id(),
            &DeviceKey::from_seed(&[0xC8; 32]),
            now.load(Ordering::SeqCst) + 2,
        )
        .await
        .unwrap();
    assert_eq!(bumped, 2); // multi + solo
    let (_, outsider) = {
        let dk = DeviceKey::from_seed(&[99u8; 32]);
        let r = state
            .store()
            .register_device(dk.peer_id(), "out", None, auth_id, &hmac, now.load(Ordering::SeqCst))
            .await
            .unwrap();
        (dk, r)
    };
    let (st, _) = req_app(
        Method::POST,
        "/v1/rooms/join",
        (&outsider.peer_id, &outsider.auth_token),
        Some(serde_json::json!({ "room_code": solo.room_code })),
    )
    .await;
    assert_eq!(st, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn r06_tcp_bridge_tickets_revoked_across_all_member_room_and_passkey_lifecycles() {
    use ara_control::model::CreatePasskeyRequest;
    use ara_control::relay_broker::TcpBridgeBroker;
    use ara_proto::{PeerId, passkey::PasskeyToken};

    let broker = Arc::new(
        TcpBridgeBroker::new("127.0.0.1:4443".parse().unwrap(), [0x55; 32], 88).unwrap(),
    );
    let authority_key = DeviceKey::from_seed(&[0xD1; 32]);
    let auth_id = authority_key.peer_id();
    let hmac = [0xD2; 32];
    let now = Arc::new(AtomicU64::new(1_700_000_000));
    let clock_now = Arc::clone(&now);
    let mut cfg = ControlConfig::new("region-r06", authority_key, hmac);
    cfg.isolated_development = true;
    cfg.public_https = true;
    cfg.public_url = Some("https://ctrl.example.com:8443".to_owned());
    cfg.tcp_bridge_broker = Some(broker.clone());
    cfg.clock = Arc::new(move || clock_now.load(Ordering::SeqCst));
    cfg.rate_limit = RateLimitConfig {
        api_per_second: NonZeroU32::new(1_000).unwrap(),
        api_burst: NonZeroU32::new(2_000).unwrap(),
        join_per_minute: NonZeroU32::new(1_000).unwrap(),
        join_burst: NonZeroU32::new(1_000).unwrap(),
    };
    let state = ControlState::new(Store::open_in_memory().await.unwrap(), cfg);
    let app = build_router(state.clone());

    let reg = |seed: u8| {
        let store = state.store().clone();
        let ts = now.load(Ordering::SeqCst);
        async move {
            let dk = DeviceKey::from_seed(&[seed; 32]);
            let r = store
                .register_device(dk.peer_id(), &format!("p{seed}"), None, auth_id, &hmac, ts)
                .await
                .unwrap();
            (PeerId(dk.peer_id().0), r)
        }
    };
    let (pa, dev_a) = reg(1).await;
    let (pb, dev_b) = reg(2).await;
    let (pc, dev_c) = reg(3).await;
    let (pd, dev_d) = reg(4).await;

    let call = |method: Method, uri: &str, auth: Option<(&str, &str)>, body: Option<serde_json::Value>| {
        let app = app.clone();
        let uri = uri.to_owned();
        let auth = auth.map(|(p, t)| (p.to_owned(), t.to_owned()));
        async move {
            let mut b = Request::builder().method(method).uri(uri);
            if let Some((p, t)) = auth {
                b = b
                    .header("x-ara-peer-id", p)
                    .header(header::AUTHORIZATION, format!("Bearer {t}"));
            }
            let req_body = match body {
                Some(v) => {
                    b = b.header(header::CONTENT_TYPE, "application/json");
                    Body::from(serde_json::to_vec(&v).unwrap())
                }
                None => Body::empty(),
            };
            let resp = app.oneshot(b.body(req_body).unwrap()).await.unwrap();
            (resp.status(), to_bytes(resp.into_body(), 1024 * 1024).await.unwrap())
        }
    };
    let auth_a = (dev_a.peer_id.as_str(), dev_a.auth_token.as_str());
    let auth_b = (dev_b.peer_id.as_str(), dev_b.auth_token.as_str());
    let auth_c = (dev_c.peer_id.as_str(), dev_c.auth_token.as_str());
    let auth_d = (dev_d.peer_id.as_str(), dev_d.auth_token.as_str());

    let (st, raw) = call(Method::POST, "/v1/rooms", Some(auth_a), Some(serde_json::json!({ "room_name": "r06", "snapshot_ttl_secs": 300, "offline_grace_secs": 600 }))).await;
    assert_eq!(st, StatusCode::CREATED);
    let room: CreateRoomResponse = decode_json(&raw);
    let nid = parse_network_id(&room.network_id).unwrap();
    for auth in [auth_b, auth_c, auth_d] {
        let (st, _) = call(Method::POST, "/v1/rooms/join", Some(auth), Some(serde_json::json!({ "room_code": room.room_code }))).await;
        assert_eq!(st, StatusCode::OK);
    }
    let ts = now.load(Ordering::SeqCst);

    // leave_room clears caller's pairs.
    broker.ensure_pair(nid, pa, pb, ts).unwrap();
    let (st, _) = call(Method::POST, &format!("/v1/rooms/{}/leave", room.network_id), Some(auth_b), None).await;
    assert_eq!(st, StatusCode::OK);
    assert!(broker.list_pairs_for_peer(nid, pb, ts).is_empty());

    // revoke_member clears target's pairs.
    broker.ensure_pair(nid, pa, pc, ts).unwrap();
    let (st, _) = call(Method::DELETE, &format!("/v1/rooms/{}/members/{}", room.network_id, dev_c.peer_id), Some(auth_a), None).await;
    assert_eq!(st, StatusCode::OK);
    assert!(broker.list_pairs_for_peer(nid, pc, ts).is_empty());

    // revoke_device clears target's pairs.
    broker.ensure_pair(nid, pa, pd, ts).unwrap();
    let (st, _) = call(Method::DELETE, &format!("/v1/devices/{}", dev_d.peer_id), None, None).await;
    assert_eq!(st, StatusCode::NO_CONTENT);
    assert!(broker.list_pairs_for_peer(nid, pd, ts).is_empty());

    // revoke_passkey clears derived device's pairs.
    let pk = state
        .store()
        .create_passkey(
            None,
            None,
            CreatePasskeyRequest { label: "r06".to_owned(), ttl_secs: Some(600), max_uses: Some(1) },
            "https://ctrl.example.com:8443",
            auth_id,
            &hmac,
            ts,
        )
        .await
        .unwrap();
    let pk_tok = PasskeyToken::decode_token(&pk.passkey_token).unwrap();
    let pe_key = DeviceKey::from_seed(&[5; 32]);
    let pe = PeerId(pe_key.peer_id().0);
    let pe_reg = state
        .store()
        .redeem_passkey(pe_key.peer_id(), "pe", None, &hex::decode(pk_tok.secret_hex()).unwrap(), &DeviceKey::from_seed(&[0xD1; 32]), &hmac, ts)
        .await
        .unwrap();
    let (st, _) = call(Method::POST, "/v1/rooms/join", Some((&pe_reg.peer_id, pe_reg.auth_token.as_deref().unwrap())), Some(serde_json::json!({ "room_code": room.room_code }))).await;
    assert_eq!(st, StatusCode::OK);
    broker.ensure_pair(nid, pa, pe, ts).unwrap();
    let (st, _) = call(Method::DELETE, &format!("/v1/passkeys/{}", pk.key_id), None, None).await;
    assert_eq!(st, StatusCode::NO_CONTENT);
    assert!(broker.list_pairs_for_peer(nid, pe, ts).is_empty());

    // delete_room clears room pairs.
    broker.ensure_pair(nid, pa, pb, ts).unwrap();
    let (st, _) = call(Method::DELETE, &format!("/v1/rooms/{}", room.network_id), Some(auth_a), None).await;
    assert_eq!(st, StatusCode::NO_CONTENT);
    assert!(broker.list_pairs_for_peer(nid, pa, ts).is_empty());

    // collect_idle_rooms clears room pairs.
    let (st, raw2) = call(Method::POST, "/v1/rooms", Some(auth_a), Some(serde_json::json!({ "room_name": "r06-gc", "snapshot_ttl_secs": 120, "offline_grace_secs": 300 }))).await;
    assert_eq!(st, StatusCode::CREATED);
    let room2: CreateRoomResponse = decode_json(&raw2);
    let nid2 = parse_network_id(&room2.network_id).unwrap();
    broker.ensure_pair(nid2, pa, pb, ts).unwrap();
    now.fetch_add(10_000, Ordering::SeqCst);
    assert_eq!(state.collect_idle_rooms(60).await.unwrap(), 1);
    assert!(broker.list_pairs_for_peer(nid2, pa, ts + 10_000).is_empty());
}

//! S4-1 transactional write-idempotency tests (MemStore HTTP + optional live PostgreSQL).

use std::{
    path::Path,
    str::FromStr,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};

use ara_control::{
    ControlConfig, ControlState, MemStore, PgStore, RateLimitConfig, Store, build_router,
    idempotency::{HEADER_IDEMPOTENCY_KEY, HEADER_IDEMPOTENCY_REPLAYED},
    model::{
        AclRuleDto, CreateRoomRequest, CreateRoomResponse, FileGrantRequest, JoinRoomResponse,
        RegisterDeviceRequest, RegisterDeviceResponse, SnapshotEnvelopeDto,
    },
};
use ara_identity::DeviceKey;
use axum::{
    body::{Body, to_bytes},
    http::{Method, Request, StatusCode, header},
};
use serde::{Serialize, de::DeserializeOwned};
use tower::ServiceExt;

struct IdemHarness {
    app: axum::Router,
    store: Store,
    now: Arc<AtomicU64>,
}

impl IdemHarness {
    fn new(store: Store) -> Self {
        let now = Arc::new(AtomicU64::new(1_700_000_000));
        let clock_now = Arc::clone(&now);
        let mut config = ControlConfig::new("idem-test", DeviceKey::from_seed(&[41; 32]), [42; 32]);
        config.isolated_development = true;
        config.rate_limit = RateLimitConfig {
            api_per_second: std::num::NonZeroU32::new(10_000).unwrap(),
            api_burst: std::num::NonZeroU32::new(10_000).unwrap(),
            join_per_minute: std::num::NonZeroU32::new(10_000).unwrap(),
            join_burst: std::num::NonZeroU32::new(10_000).unwrap(),
        };
        config.clock = Arc::new(move || clock_now.load(Ordering::SeqCst));
        let state = ControlState::new(store.clone(), config);
        Self {
            app: build_router(state),
            store,
            now,
        }
    }

    async fn call<B: Serialize>(
        &self,
        method: Method,
        uri: &str,
        auth: Option<(&str, &str)>,
        idem_key: Option<&str>,
        body: Option<&B>,
    ) -> (StatusCode, axum::http::HeaderMap, bytes::Bytes) {
        let mut builder = Request::builder().method(method).uri(uri);
        if let Some((peer_hex, token_hex)) = auth {
            builder = builder
                .header("x-ara-peer-id", peer_hex)
                .header(header::AUTHORIZATION, format!("Bearer {token_hex}"));
        }
        if let Some(k) = idem_key {
            builder = builder.header(HEADER_IDEMPOTENCY_KEY, k);
        }
        let body = match body {
            Some(payload) => {
                builder = builder.header(header::CONTENT_TYPE, "application/json");
                Body::from(serde_json::to_vec(payload).unwrap())
            }
            None => Body::empty(),
        };
        let resp = self
            .app
            .clone()
            .oneshot(builder.body(body).unwrap())
            .await
            .unwrap();
        let status = resp.status();
        let headers = resp.headers().clone();
        let bytes = to_bytes(resp.into_body(), 2 * 1024 * 1024).await.unwrap();
        (status, headers, bytes)
    }

    async fn register(
        &self,
        seed: u8,
        name: &str,
        idem: Option<&str>,
    ) -> (StatusCode, axum::http::HeaderMap, bytes::Bytes) {
        let key = DeviceKey::from_seed(&[seed; 32]);
        let req = RegisterDeviceRequest {
            peer_id: hex::encode(key.peer_id().0),
            display_name: name.to_owned(),
            passkey_secret_hex: None,
        };
        self.call(Method::POST, "/v1/devices", None, idem, Some(&req))
            .await
    }
}

fn decode<T: DeserializeOwned>(bytes: &[u8]) -> T {
    serde_json::from_slice(bytes).unwrap()
}

async fn exercise_idempotency_suite(h: &IdemHarness) -> (String, String, String, String, String) {
    // Bad header values are rejected before mutating state.
    let (st, _, _) = h.register(1, "owner", Some("bad key with space")).await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    let (st, _, _) = h.register(1, "owner", Some("")).await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    // Registration with Idempotency-Key succeeds; replay without token is denied; replay with token returns same identity.
    let (st, hdr, b) = h.register(1, "owner", Some("reg-owner-1")).await;
    assert_eq!(st, StatusCode::CREATED);
    assert!(hdr.get(HEADER_IDEMPOTENCY_REPLAYED).is_none());
    let owner: RegisterDeviceResponse = decode(&b);

    let (st, _, _) = h.register(1, "owner", Some("reg-owner-1")).await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    let owner_key = DeviceKey::from_seed(&[1; 32]);
    let req_reg = RegisterDeviceRequest {
        peer_id: hex::encode(owner_key.peer_id().0),
        display_name: "owner".to_owned(),
        passkey_secret_hex: None,
    };
    let (st, hdr, b) = h
        .call(
            Method::POST,
            "/v1/devices",
            Some((&owner.peer_id, &owner.auth_token)),
            Some("reg-owner-1"),
            Some(&req_reg),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);
    assert_eq!(hdr.get(HEADER_IDEMPOTENCY_REPLAYED).unwrap(), "true");
    let owner_replay: RegisterDeviceResponse = decode(&b);
    assert_eq!(owner_replay.auth_token, owner.auth_token);

    // Reusing registration key with different display_name conflicts (409 Replay).
    let req_conflict = RegisterDeviceRequest {
        peer_id: hex::encode(owner_key.peer_id().0),
        display_name: "other-name".to_owned(),
        passkey_secret_hex: None,
    };
    let (st, _, _) = h
        .call(
            Method::POST,
            "/v1/devices",
            Some((&owner.peer_id, &owner.auth_token)),
            Some("reg-owner-1"),
            Some(&req_conflict),
        )
        .await;
    assert_eq!(st, StatusCode::CONFLICT);

    // create_room retry returns exact same network_id with room_code redacted.
    let create_req = CreateRoomRequest {
        room_name: "room-idem".to_owned(),
        subnet_cidr: Some("100.64.210.0/28".to_owned()),
        snapshot_ttl_secs: Some(120),
        offline_grace_secs: Some(300),
        room_code_ttl_secs: Some(600),
    };
    let (st, hdr, b) = h
        .call(
            Method::POST,
            "/v1/rooms",
            Some((&owner.peer_id, &owner.auth_token)),
            Some("create-1"),
            Some(&create_req),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);
    assert!(hdr.get(HEADER_IDEMPOTENCY_REPLAYED).is_none());
    let created: CreateRoomResponse = decode(&b);
    assert_eq!(created.room_code.len(), 6);

    let (st, hdr, b) = h
        .call(
            Method::POST,
            "/v1/rooms",
            Some((&owner.peer_id, &owner.auth_token)),
            Some("create-1"),
            Some(&create_req),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);
    assert_eq!(hdr.get(HEADER_IDEMPOTENCY_REPLAYED).unwrap(), "true");
    let created_replay: CreateRoomResponse = decode(&b);
    assert_eq!(created_replay.network_id, created.network_id);
    assert_eq!(created_replay.virtual_ip, created.virtual_ip);
    assert_eq!(created_replay.room_code, "");

    // Reusing create-1 for a different room name returns 409 Conflict.
    let mut create_diff = create_req.clone();
    create_diff.room_name = "room-other".to_owned();
    let (st, _, _) = h
        .call(
            Method::POST,
            "/v1/rooms",
            Some((&owner.peer_id, &owner.auth_token)),
            Some("create-1"),
            Some(&create_diff),
        )
        .await;
    assert_eq!(st, StatusCode::CONFLICT);

    // Peer joins room; retry returns identical IP and snapshot version without bumping.
    let (st, _, b) = h.register(2, "member", None).await;
    assert_eq!(st, StatusCode::CREATED);
    let member: RegisterDeviceResponse = decode(&b);
    let join_body = serde_json::json!({ "room_code": created.room_code });
    let (st, _, b) = h
        .call(
            Method::POST,
            "/v1/rooms/join",
            Some((&member.peer_id, &member.auth_token)),
            Some("join-1"),
            Some(&join_body),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    let joined: JoinRoomResponse = decode(&b);

    let (st, hdr, b) = h
        .call(
            Method::POST,
            "/v1/rooms/join",
            Some((&member.peer_id, &member.auth_token)),
            Some("join-1"),
            Some(&join_body),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(hdr.get(HEADER_IDEMPOTENCY_REPLAYED).unwrap(), "true");
    let joined_replay: JoinRoomResponse = decode(&b);
    assert_eq!(joined_replay.virtual_ip, joined.virtual_ip);
    assert_eq!(joined_replay.snapshot.version, joined.snapshot.version);

    // Cross-operation reuse of join-1 on publish_snapshot fails with 409 Conflict (ErrorCode::Replay).
    let (st, _, body) = h
        .call::<serde_json::Value>(
            Method::POST,
            &format!("/v1/rooms/{}/snapshots", created.network_id),
            Some((&member.peer_id, &member.auth_token)),
            Some("join-1"),
            None,
        )
        .await;
    assert_eq!(st, StatusCode::CONFLICT);
    let err_json: serde_json::Value = decode(&body);
    assert_eq!(err_json["error"], "Replay");
    assert_eq!(err_json["error_code"], 8);

    // Different operators share independent key namespaces (owner can reuse "join-1" on publish_snapshot).
    let (st, _, _) = h
        .call::<serde_json::Value>(
            Method::POST,
            &format!("/v1/rooms/{}/snapshots", created.network_id),
            Some((&owner.peer_id, &owner.auth_token)),
            Some("join-1"),
            None,
        )
        .await;
    assert_eq!(st, StatusCode::OK);

    // Header validation: duplicate, >128B, and non-ASCII rejected.
    let long_key = "a".repeat(129);
    let (st, _, _) = h.register(3, "too-long", Some(&long_key)).await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    let dup_req = Request::builder()
        .method(Method::POST)
        .uri("/v1/devices")
        .header(header::CONTENT_TYPE, "application/json")
        .header(HEADER_IDEMPOTENCY_KEY, "k1")
        .header(HEADER_IDEMPOTENCY_KEY, "k2")
        .body(Body::from(
            serde_json::to_vec(&RegisterDeviceRequest {
                peer_id: hex::encode(DeviceKey::from_seed(&[3; 32]).peer_id().0),
                display_name: "dup".to_owned(),
                passkey_secret_hex: None,
            })
            .unwrap(),
        ))
        .unwrap();
    assert_eq!(
        h.app.clone().oneshot(dup_req).await.unwrap().status(),
        StatusCode::BAD_REQUEST
    );

    // set_acl_rule & set_file_grant idempotent replay.
    let acl = AclRuleDto {
        src_peer_id: owner.peer_id.clone(),
        dst_peer_id: member.peer_id.clone(),
        allow_network: false,
    };
    let (st, _, _) = h
        .call(
            Method::PUT,
            &format!("/v1/rooms/{}/acl", created.network_id),
            Some((&owner.peer_id, &owner.auth_token)),
            Some("acl-1"),
            Some(&acl),
        )
        .await;
    assert_eq!(st, StatusCode::NO_CONTENT);
    let (st, hdr, _) = h
        .call(
            Method::PUT,
            &format!("/v1/rooms/{}/acl", created.network_id),
            Some((&owner.peer_id, &owner.auth_token)),
            Some("acl-1"),
            Some(&acl),
        )
        .await;
    assert_eq!(st, StatusCode::NO_CONTENT);
    assert_eq!(hdr.get(HEADER_IDEMPOTENCY_REPLAYED).unwrap(), "true");

    let grant = FileGrantRequest {
        target_peer_id: member.peer_id.clone(),
        allow_files: true,
        expires_at_unix_secs: Some(h.now.load(Ordering::SeqCst) + 300),
    };
    let (st, _, b1) = h
        .call(
            Method::PUT,
            &format!("/v1/rooms/{}/file-grants", created.network_id),
            Some((&owner.peer_id, &owner.auth_token)),
            Some("grant-1"),
            Some(&grant),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    let g1: SnapshotEnvelopeDto = decode(&b1);
    let (st, hdr, b2) = h
        .call(
            Method::PUT,
            &format!("/v1/rooms/{}/file-grants", created.network_id),
            Some((&owner.peer_id, &owner.auth_token)),
            Some("grant-1"),
            Some(&grant),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(hdr.get(HEADER_IDEMPOTENCY_REPLAYED).unwrap(), "true");
    assert_eq!(decode::<SnapshotEnvelopeDto>(&b2).version, g1.version);

    // Revoke member; member replaying old join-1 must NOW be denied (403 Forbidden)!
    let (st, _, _) = h
        .call::<serde_json::Value>(
            Method::DELETE,
            &format!(
                "/v1/rooms/{}/members/{}",
                created.network_id, member.peer_id
            ),
            Some((&owner.peer_id, &owner.auth_token)),
            Some("revoke-1"),
            None,
        )
        .await;
    assert_eq!(st, StatusCode::OK);

    let (st, _, _) = h
        .call(
            Method::POST,
            "/v1/rooms/join",
            Some((&member.peer_id, &member.auth_token)),
            Some("join-1"),
            Some(&join_body),
        )
        .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    let _ = &h.store;
    (
        created.network_id,
        created.room_code,
        owner.auth_token,
        member.peer_id,
        member.auth_token,
    )
}

#[tokio::test]
async fn memstore_http_idempotency_enforces_replay_conflict_redaction_and_revocation() {
    let h = IdemHarness::new(Store::Memory(MemStore::new()));
    let _ = exercise_idempotency_suite(&h).await;
}

#[tokio::test]
#[ignore = "requires disposable local ara_test_* PostgreSQL database"]
async fn postgres_http_idempotency_and_no_plaintext_secret_storage() {
    let db_url = std::env::var("ARA_TEST_DATABASE_URL").expect("ARA_TEST_DATABASE_URL required");
    let options = sqlx::postgres::PgConnectOptions::from_str(&db_url).unwrap();
    assert!(matches!(
        options.get_host(),
        "127.0.0.1" | "::1" | "localhost"
    ));
    assert!(
        options
            .get_database()
            .is_some_and(|db| db.starts_with("ara_test_"))
    );
    let admin = sqlx::postgres::PgPoolOptions::new()
        .max_connections(1)
        .connect_with(options.clone())
        .await
        .unwrap();
    let schema = format!(
        "ara_idem_{}",
        hex::encode(ara_control::model::random_bytes::<16>().unwrap())
    );
    sqlx::query(sqlx::AssertSqlSafe(format!("CREATE SCHEMA {schema}")))
        .execute(&admin)
        .await
        .unwrap();
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(8)
        .connect_with(options.options([("search_path", schema.as_str())]))
        .await
        .unwrap();
    let pg = PgStore::new(pool.clone());
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .unwrap();
    pg.migrate(&root.join("migrations")).await.unwrap();

    let h = IdemHarness::new(Store::Postgres(pg));
    let (network_id, room_code, owner_token, member_peer, member_token) =
        exercise_idempotency_suite(&h).await;

    // Verify neither plaintext room_code nor auth_token was persisted in control_write_idempotency.
    let rows: Vec<Vec<u8>> =
        sqlx::query_scalar("SELECT response_body FROM control_write_idempotency")
            .fetch_all(&pool)
            .await
            .unwrap();
    assert!(rows.len() >= 5);
    for body in rows {
        let s = String::from_utf8_lossy(&body);
        assert!(!s.contains(&room_code), "plaintext room_code leaked in DB");
        assert!(!s.contains(&owner_token), "bearer auth_token leaked in DB");
    }

    // Deleted room must fail closed (404) on join_room replay, never returning cached JoinRoomResponse.
    let nid_bytes = hex::decode(&network_id).unwrap();
    sqlx::query("DELETE FROM rooms WHERE network_id = $1")
        .bind(&nid_bytes)
        .execute(&pool)
        .await
        .unwrap();
    let join_body = serde_json::json!({ "room_code": room_code });
    let (st, _, _) = h
        .call(
            Method::POST,
            "/v1/rooms/join",
            Some((&member_peer, &member_token)),
            Some("join-1"),
            Some(&join_body),
        )
        .await;
    assert_eq!(st, StatusCode::NOT_FOUND);

    // Corrupt stored network_id must fail closed (500), never skipping membership verification.
    let corrupt_body = serde_json::to_vec(&serde_json::json!({
        "network_id": "not-hex",
        "room_name": "x",
        "virtual_ip": "100.64.0.2",
        "snapshot": {
            "network_id": "00", "authority_peer_id": "00", "version": 1,
            "issued_at_unix_secs": 0, "refresh_after_unix_secs": 1, "expires_at_unix_secs": 2,
            "signed_snapshot_hex": "00"
        }
    }))
    .unwrap();
    let m_bytes = hex::decode(&member_peer).unwrap();
    sqlx::query("UPDATE control_write_idempotency SET response_body = $3 WHERE operator_peer_id = $1 AND request_id = $2")
        .bind(&m_bytes)
        .bind("join-1")
        .bind(&corrupt_body)
        .execute(&pool)
        .await
        .unwrap();
    let (st, _, _) = h
        .call(
            Method::POST,
            "/v1/rooms/join",
            Some((&member_peer, &member_token)),
            Some("join-1"),
            Some(&join_body),
        )
        .await;
    assert_eq!(st, StatusCode::INTERNAL_SERVER_ERROR);

    sqlx::query(sqlx::AssertSqlSafe(format!("DROP SCHEMA {schema} CASCADE")))
        .execute(&admin)
        .await
        .unwrap();
}

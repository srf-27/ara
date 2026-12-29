use std::{borrow::Cow, collections::HashSet, path::Path, str::FromStr, sync::Arc};

use ara_identity::DeviceKey;
use ara_proto::{
    ErrorCode, Message, PeerId,
    control::SignedSnapshot,
    passkey::{PASSKEY_KEY_ID_LEN, PASSKEY_SECRET_LEN, PasskeyKind},
};
use axum::http::StatusCode;
use bytes::Bytes;
use ipnet::IpNet;
use sqlx::{
    PgConnection, PgPool, Row, SqlSafeStr,
    migrate::{Migration, MigrationType, Migrator},
    postgres::PgPoolOptions,
};

use crate::{
    idempotency::{
        IDEMPOTENCY_TTL_SECS, IdempotencyKey, IdempotentContext, IdempotentOutcome,
        StoredIdempotency, advisory_lock_key, encode_json_bounded, opt_str_bytes, opt_u64_bytes,
    },
    model::{
        AclRuleDto, BootstrapDirectoryConfig, CandidateEndpoint, CandidateLeaseDto, ControlError,
        CreatePasskeyRequest, CreatePasskeyResponse, CreateRoomRequest, CreateRoomResponse,
        DEFAULT_OFFLINE_GRACE_SECS, DEFAULT_ROOM_CODE_TTL_SECS, DEFAULT_SNAPSHOT_TTL_SECS,
        DeleteAclRuleRequest, DeviceSummaryDto, DirectoryResponse, FileGrantEntryDto,
        FileGrantRequest, IngressEndpoint, JoinRoomResponse, MAX_ROOM_CODE_ATTEMPTS,
        PasskeySummaryDto, PublishSnapshotRequest, PublishedSnapshot, RedactedRoomCode,
        RedeemPasskeyResponse, RegisterDeviceResponse, RelayDirectoryEntry, RelayHeartbeatRequest,
        RelayInterconnectPolicy, RoomSummaryDto, RotateRoomCodeResponse, SnapshotEnvelopeDto,
        SnapshotMemberInput, UpsertCandidatesRequest, allocate_virtual_ip, compute_device_token,
        compute_passkey_mac, compute_room_code_mac, default_room_subnet, format_virtual_ip,
        i64_from_u64, mint_and_verify_snapshot, parse_network_id, parse_peer_id, random_bytes,
        validate_peer_public_key, validate_snapshot_windows, validate_subnet, verify_device_token,
    },
    store::{
        MAX_PASSKEYS_PER_SCOPE, RevokePasskeyOutcome, build_created_passkey_response,
        validate_candidates_req, validate_display_name, validate_passkey_create_req,
        validate_room_name,
    },
};

const EMBEDDED_MIGRATIONS: &[(i64, &str, &str)] = &[
    (
        1,
        "control schema",
        include_str!("../../../migrations/0001_control_schema.sql"),
    ),
    (
        2,
        "role and code claims",
        include_str!("../../../migrations/0002_role_and_code_claims.sql"),
    ),
    (
        3,
        "control snapshot floors",
        include_str!("../../../migrations/0003_control_snapshot_floors.sql"),
    ),
    (
        4,
        "control committed snapshot proof",
        include_str!("../../../migrations/0004_control_committed_snapshot_proof.sql"),
    ),
    (
        5,
        "control write idempotency",
        include_str!("../../../migrations/0005_control_write_idempotency.sql"),
    ),
    (
        6,
        "control ops and idempotency idx",
        include_str!("../../../migrations/0006_control_ops_and_idempotency_idx.sql"),
    ),
    (
        7,
        "passkeys",
        include_str!("../../../migrations/0007_passkeys.sql"),
    ),
    (
        8,
        "passkey redemptions",
        include_str!("../../../migrations/0008_passkey_redemptions.sql"),
    ),
];

#[derive(Clone)]
pub struct PgStore {
    pool: PgPool,
    identity: Arc<()>,
}

fn db_err(err: sqlx::Error) -> ControlError {
    tracing::warn!(error = %err, "control database operation failed");
    ControlError::internal("database operation failed")
}

fn u64_from_i64(v: i64) -> Result<u64, ControlError> {
    u64::try_from(v).map_err(|_| ControlError::internal("negative unsigned column in database"))
}

// Serialize even same-role enrollment (including the first registration), with
// the FK in 0002 as a backstop against writes outside these two entry points.
async fn claim_role(
    conn: &mut PgConnection,
    peer: PeerId,
    role: &'static str,
) -> Result<(), ControlError> {
    let written = sqlx::query(
        "INSERT INTO peer_roles(peer_id,role) VALUES ($1,$2)
        ON CONFLICT (peer_id) DO UPDATE SET role=EXCLUDED.role
        WHERE peer_roles.role=EXCLUDED.role",
    )
    .bind(&peer.0[..])
    .bind(role)
    .execute(conn)
    .await
    .map_err(db_err)?;
    if written.rows_affected() != 1 {
        return Err(ControlError::forbidden(
            "peer key is reserved for another role",
        ));
    }
    Ok(())
}

async fn ensure_active_device_tx(
    conn: &mut PgConnection,
    peer: PeerId,
) -> Result<(), ControlError> {
    sqlx::query(
        "SELECT 1 FROM devices WHERE peer_id=$1 AND revoked_at_unix_secs IS NULL FOR SHARE",
    )
    .bind(&peer.0[..])
    .fetch_optional(conn)
    .await
    .map_err(db_err)?
    .ok_or_else(|| ControlError::forbidden("device is not active"))?;
    Ok(())
}

impl PgStore {
    pub fn new(pool: PgPool) -> Self {
        Self {
            pool,
            identity: Arc::new(()),
        }
    }

    pub(crate) fn same_store(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.identity, &other.identity)
    }

    pub async fn connect(database_url: &str, max_connections: u32) -> Result<Self, ControlError> {
        let pool = PgPoolOptions::new()
            .max_connections(max_connections.max(2))
            .acquire_timeout(std::time::Duration::from_secs(5))
            .connect(database_url)
            .await
            .map_err(db_err)?;
        Ok(Self::new(pool))
    }

    pub fn embedded_migrator() -> Migrator {
        Migrator::with_migrations(
            EMBEDDED_MIGRATIONS
                .iter()
                .map(|&(version, description, sql)| {
                    Migration::new(
                        version,
                        Cow::Borrowed(description),
                        MigrationType::Simple,
                        sql.into_sql_str(),
                        sql.starts_with("-- no-transaction"),
                    )
                })
                .collect(),
        )
    }

    pub async fn resolve_migrator(
        explicit_dir: Option<&Path>,
        default_dir: &Path,
    ) -> Result<Migrator, ControlError> {
        if let Some(dir) = explicit_dir {
            return Migrator::new(dir).await.map_err(|err| {
                tracing::warn!(error = %err, dir = %dir.display(), "failed to load migrations");
                ControlError::internal("failed to load migrations")
            });
        }
        if default_dir.is_dir() {
            return Migrator::new(default_dir).await.map_err(|err| {
                tracing::warn!(error = %err, dir = %default_dir.display(), "failed to load migrations");
                ControlError::internal("failed to load migrations")
            });
        }
        tracing::info!(
            default_dir = %default_dir.display(),
            "default migrations directory not found; using embedded migrations"
        );
        Ok(Self::embedded_migrator())
    }

    pub async fn migrate(&self, migrations_dir: &Path) -> Result<(), ControlError> {
        let migrator = Migrator::new(migrations_dir).await.map_err(|err| {
            tracing::warn!(error = %err, dir = %migrations_dir.display(), "failed to load migrations");
            ControlError::internal("failed to load migrations")
        })?;
        migrator.run(&self.pool).await.map_err(|err| {
            tracing::warn!(error = %err, dir = %migrations_dir.display(), "failed to execute migrations");
            ControlError::internal("failed to execute migrations")
        })
    }

    pub async fn migrate_or_embedded(
        &self,
        explicit_dir: Option<&Path>,
    ) -> Result<(), ControlError> {
        let migrator = Self::resolve_migrator(explicit_dir, Path::new("migrations")).await?;
        migrator.run(&self.pool).await.map_err(|err| {
            tracing::warn!(error = %err, "failed to execute migrations");
            ControlError::internal("failed to execute migrations")
        })
    }

    pub fn pool(&self) -> &PgPool {
        &self.pool
    }

    pub async fn health_check(&self) -> Result<(), ControlError> {
        let writable = sqlx::query_scalar::<_, bool>(
            "SELECT NOT pg_is_in_recovery() AND current_setting('transaction_read_only')='off'",
        )
        .fetch_one(&self.pool)
        .await
        .map_err(db_err)?;
        if writable {
            Ok(())
        } else {
            Err(ControlError::internal("database is not writable"))
        }
    }

    pub async fn seed_directory(
        &self,
        cfg: &BootstrapDirectoryConfig,
        authority_id: PeerId,
        now: u64,
    ) -> Result<(), ControlError> {
        let now_i64 = i64_from_u64(now)?;
        cfg.validate()?;
        let mut ingresses = cfg.ingresses.clone();
        ingresses.sort_by(|a, b| a.ingress_id.cmp(&b.ingress_id));
        let mut relays = Vec::with_capacity(cfg.relays.len());
        for relay in &cfg.relays {
            let pid = parse_peer_id(&relay.peer_id)?;
            validate_peer_public_key(pid, authority_id)?;
            let lease_exp = i64_from_u64(relay.lease_expires_at_unix_secs)?;
            relays.push((pid, lease_exp, relay));
        }
        // Deterministic lock acquisition order prevents concurrent seed deadlocks.
        relays.sort_by(|a, b| {
            a.0.0
                .cmp(&b.0.0)
                .then_with(|| a.2.relay_id.cmp(&b.2.relay_id))
        });
        let mut policies = cfg.interconnect_policies.clone();
        policies.sort_by(|a, b| {
            a.src_relay_id
                .cmp(&b.src_relay_id)
                .then_with(|| a.dst_relay_id.cmp(&b.dst_relay_id))
        });

        let mut tx = self.pool.begin().await.map_err(db_err)?;

        for ingress in &ingresses {
            sqlx::query(
                "INSERT INTO control_ingresses (ingress_id, region, endpoint_url, priority, healthy, updated_at_unix_secs)
                 VALUES ($1, $2, $3, $4, $5, $6)
                 ON CONFLICT (ingress_id) DO UPDATE
                 SET region = EXCLUDED.region,
                     endpoint_url = EXCLUDED.endpoint_url,
                     priority = EXCLUDED.priority,
                     healthy = EXCLUDED.healthy,
                     updated_at_unix_secs = EXCLUDED.updated_at_unix_secs",
            )
            .bind(&ingress.ingress_id)
            .bind(&ingress.region)
            .bind(&ingress.endpoint_url)
            .bind(ingress.priority)
            .bind(ingress.healthy)
            .bind(now_i64)
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;
        }

        for (pid, lease_exp, relay) in relays {
            claim_role(&mut tx, pid, "relay").await?;
            sqlx::query(
                "INSERT INTO relay_nodes (relay_id, region, peer_id, udp_endpoint, tcp_endpoint, capacity_mbps, healthy, lease_expires_at_unix_secs, updated_at_unix_secs)
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
                 ON CONFLICT (relay_id) DO UPDATE
                 SET region = EXCLUDED.region,
                     peer_id = EXCLUDED.peer_id,
                     udp_endpoint = EXCLUDED.udp_endpoint,
                     tcp_endpoint = EXCLUDED.tcp_endpoint,
                     capacity_mbps = EXCLUDED.capacity_mbps,
                     healthy = EXCLUDED.healthy,
                     lease_expires_at_unix_secs = EXCLUDED.lease_expires_at_unix_secs,
                     updated_at_unix_secs = EXCLUDED.updated_at_unix_secs",
            )
            .bind(&relay.relay_id)
            .bind(&relay.region)
            .bind(&pid.0[..])
            .bind(&relay.udp_endpoint)
            .bind(&relay.tcp_endpoint)
            .bind(relay.capacity_mbps)
            .bind(relay.healthy)
            .bind(lease_exp)
            .bind(now_i64)
            .execute(&mut *tx)
            .await
            .map_err(|err| {
                if let sqlx::Error::Database(ref db) = err
                    && db.code().as_deref() == Some("23505")
                {
                    return ControlError::forbidden("duplicate or device-claimed relay peer_id");
                }
                db_err(err)
            })?;
        }

        for policy in &policies {
            sqlx::query(
                "INSERT INTO relay_interconnect_policies
                 (src_relay_id, dst_relay_id, interconnect_endpoint, route_cost, max_bandwidth_mbps, enabled, updated_at_unix_secs)
                 VALUES ($1, $2, $3, $4, $5, $6, $7)
                 ON CONFLICT (src_relay_id, dst_relay_id) DO UPDATE
                 SET interconnect_endpoint = EXCLUDED.interconnect_endpoint,
                     route_cost = EXCLUDED.route_cost,
                     max_bandwidth_mbps = EXCLUDED.max_bandwidth_mbps,
                     enabled = EXCLUDED.enabled,
                     updated_at_unix_secs = EXCLUDED.updated_at_unix_secs",
            )
            .bind(&policy.src_relay_id)
            .bind(&policy.dst_relay_id)
            .bind(&policy.interconnect_endpoint)
            .bind(policy.route_cost)
            .bind(policy.max_bandwidth_mbps)
            .bind(policy.enabled)
            .bind(now_i64)
            .execute(&mut *tx)
            .await
            .map_err(|err| {
                if let sqlx::Error::Database(ref db) = err
                    && db.code().as_deref() == Some("23503")
                {
                    return ControlError::not_found(
                        "interconnect policy references unknown relay_id",
                    );
                }
                db_err(err)
            })?;
        }

        tx.commit().await.map_err(db_err)
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "idempotent device registration passes explicit auth and replay fields"
    )]
    pub async fn register_device_idempotent(
        &self,
        peer_id: PeerId,
        display_name: &str,
        presented_token: Option<&[u8]>,
        authority_id: PeerId,
        hmac_secret: &[u8; 32],
        now: u64,
        idem_key: Option<&IdempotencyKey>,
    ) -> Result<IdempotentOutcome<RegisterDeviceResponse>, ControlError> {
        self.register_device_with_passkey(
            peer_id,
            display_name,
            presented_token,
            false,
            None,
            authority_id,
            hmac_secret,
            now,
            idem_key,
        )
        .await
    }

    #[expect(clippy::too_many_arguments)]
    pub async fn register_device_with_passkey(
        &self,
        peer_id: PeerId,
        display_name: &str,
        presented_token: Option<&[u8]>,
        require_enrollment_passkey: bool,
        enrollment_secret: Option<&[u8]>,
        authority_id: PeerId,
        hmac_secret: &[u8; 32],
        now: u64,
        idem_key: Option<&IdempotencyKey>,
    ) -> Result<IdempotentOutcome<RegisterDeviceResponse>, ControlError> {
        validate_peer_public_key(peer_id, authority_id)?;
        let display_name = validate_display_name(display_name)?.to_owned();
        let now_i64 = i64_from_u64(now)?;
        let scope = hex::encode(peer_id.0);
        let ctx = idem_key.map(|k| {
            IdempotentContext::new(k, "register_device", &scope, &[display_name.as_bytes()])
        });

        let mut tx = self.pool.begin().await.map_err(db_err)?;
        if let Some(ref c) = ctx {
            acquire_pg_idem_lock(&mut tx, peer_id, c.key).await?;
        }
        claim_role(&mut tx, peer_id, "device").await?;
        let existing = sqlx::query(
            "SELECT credential_nonce, registered_at_unix_secs, revoked_at_unix_secs
             FROM devices WHERE peer_id = $1 FOR UPDATE",
        )
        .bind(&peer_id.0[..])
        .fetch_optional(&mut *tx)
        .await
        .map_err(db_err)?;

        if let Some(row) = existing {
            let revoked: Option<i64> = row.try_get("revoked_at_unix_secs").map_err(db_err)?;
            if revoked.is_some() {
                return Err(ControlError::forbidden("device identity is revoked"));
            }
            let nonce_vec: Vec<u8> = row.try_get("credential_nonce").map_err(db_err)?;
            let nonce: [u8; 16] = nonce_vec
                .try_into()
                .map_err(|_| ControlError::internal("corrupt credential_nonce"))?;
            let Some(tag) = presented_token else {
                return Err(ControlError::forbidden(
                    "peer_id already registered; valid bearer token required",
                ));
            };
            verify_device_token(hmac_secret, peer_id, &nonce, tag)?;
            if let Some(ref c) = ctx
                && let Some(stored) = check_pg_idem(&mut tx, peer_id, c).await?
            {
                let mut resp: RegisterDeviceResponse = stored.decode_json()?;
                resp.auth_token = hex::encode(compute_device_token(hmac_secret, peer_id, &nonce));
                tx.commit().await.map_err(db_err)?;
                return Ok(IdempotentOutcome::replayed_status(
                    resp,
                    stored.response_status,
                ));
            }
            sqlx::query("UPDATE devices SET display_name = $2 WHERE peer_id = $1")
                .bind(&peer_id.0[..])
                .bind(&display_name)
                .execute(&mut *tx)
                .await
                .map_err(db_err)?;
            let reg_at = u64_from_i64(row.try_get("registered_at_unix_secs").map_err(db_err)?)?;
            let token = compute_device_token(hmac_secret, peer_id, &nonce);
            let resp = RegisterDeviceResponse {
                peer_id: scope.clone(),
                auth_token: hex::encode(token),
                authority_peer_id: hex::encode(authority_id.0),
                registered_at_unix_secs: reg_at,
            };
            if let Some(ref c) = ctx {
                let mut stored_resp = resp.clone();
                stored_resp.auth_token.clear();
                save_pg_idem(
                    &mut tx,
                    peer_id,
                    c,
                    201,
                    &encode_json_bounded(&stored_resp)?,
                    now_i64,
                )
                .await?;
            }
            tx.commit().await.map_err(db_err)?;
            return Ok(IdempotentOutcome::fresh(resp));
        }

        if let Some(ref c) = ctx
            && check_pg_idem(&mut tx, peer_id, c).await?.is_some()
        {
            return Err(ControlError::new(
                ErrorCode::Replay,
                StatusCode::CONFLICT,
                "idempotency key already bound to missing device",
            ));
        }
        let enrollment_key_id = if require_enrollment_passkey {
            let secret = enrollment_secret.ok_or_else(|| {
                ControlError::unauthenticated("enrollment passkey required to register new device")
            })?;
            let mac = compute_passkey_mac(hmac_secret, secret);
            let pk_row = sqlx::query(
                "SELECT key_id, kind, expires_at_unix_secs, max_uses, use_count, revoked_at_unix_secs
                 FROM passkeys WHERE secret_mac = $1 FOR UPDATE",
            )
            .bind(&mac[..])
            .fetch_optional(&mut *tx)
            .await
            .map_err(db_err)?
            .ok_or_else(|| ControlError::unauthenticated("invalid enrollment passkey"))?;
            let kind: String = pk_row.try_get("kind").map_err(db_err)?;
            if kind != "enrollment" {
                return Err(ControlError::forbidden("enrollment passkey required"));
            }
            let revoked: Option<i64> = pk_row.try_get("revoked_at_unix_secs").map_err(db_err)?;
            if revoked.is_some() {
                return Err(ControlError::forbidden("passkey has been revoked"));
            }
            let exp: Option<i64> = pk_row.try_get("expires_at_unix_secs").map_err(db_err)?;
            if exp.is_some_and(|e| e <= now_i64) {
                return Err(ControlError::expired("passkey has expired"));
            }
            let max_uses: Option<i32> = pk_row.try_get("max_uses").map_err(db_err)?;
            let use_count: i32 = pk_row.try_get("use_count").map_err(db_err)?;
            if max_uses.is_some_and(|m| use_count >= m) {
                return Err(ControlError::forbidden("passkey usage limit reached"));
            }
            let key_id: Vec<u8> = pk_row.try_get("key_id").map_err(db_err)?;
            sqlx::query("UPDATE passkeys SET use_count = use_count + 1 WHERE key_id = $1")
                .bind(&key_id[..])
                .execute(&mut *tx)
                .await
                .map_err(db_err)?;
            Some(key_id)
        } else {
            None
        };
        let nonce = random_bytes::<16>()?;
        sqlx::query(
            "INSERT INTO devices (peer_id, credential_nonce, display_name, registered_at_unix_secs)
             VALUES ($1, $2, $3, $4)",
        )
        .bind(&peer_id.0[..])
        .bind(&nonce[..])
        .bind(&display_name)
        .bind(now_i64)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
        if let Some(key_id) = enrollment_key_id {
            record_passkey_redemption_tx(&mut tx, &key_id, peer_id, now_i64).await?;
        }

        let token = compute_device_token(hmac_secret, peer_id, &nonce);
        let resp = RegisterDeviceResponse {
            peer_id: scope.clone(),
            auth_token: hex::encode(token),
            authority_peer_id: hex::encode(authority_id.0),
            registered_at_unix_secs: now,
        };
        if let Some(ref c) = ctx {
            let mut stored_resp = resp.clone();
            stored_resp.auth_token.clear();
            save_pg_idem(
                &mut tx,
                peer_id,
                c,
                201,
                &encode_json_bounded(&stored_resp)?,
                now_i64,
            )
            .await?;
        }
        tx.commit().await.map_err(db_err)?;
        Ok(IdempotentOutcome::fresh(resp))
    }

    pub async fn register_device(
        &self,
        peer_id: PeerId,
        display_name: &str,
        presented_token: Option<&[u8]>,
        authority_id: PeerId,
        hmac_secret: &[u8; 32],
        now: u64,
    ) -> Result<RegisterDeviceResponse, ControlError> {
        Ok(self
            .register_device_idempotent(
                peer_id,
                display_name,
                presented_token,
                authority_id,
                hmac_secret,
                now,
                None,
            )
            .await?
            .value)
    }

    pub async fn authenticate_device(
        &self,
        peer_id: PeerId,
        presented_token: &[u8],
        hmac_secret: &[u8; 32],
    ) -> Result<(), ControlError> {
        let row = sqlx::query(
            "SELECT credential_nonce, revoked_at_unix_secs FROM devices WHERE peer_id = $1",
        )
        .bind(&peer_id.0[..])
        .fetch_optional(&self.pool)
        .await
        .map_err(db_err)?
        .ok_or_else(|| ControlError::unauthenticated("unknown device peer_id"))?;

        let revoked: Option<i64> = row.try_get("revoked_at_unix_secs").map_err(db_err)?;
        if revoked.is_some() {
            return Err(ControlError::forbidden("device identity is revoked"));
        }
        let nonce_vec: Vec<u8> = row.try_get("credential_nonce").map_err(db_err)?;
        let nonce: [u8; 16] = nonce_vec
            .try_into()
            .map_err(|_| ControlError::internal("corrupt credential_nonce"))?;
        verify_device_token(hmac_secret, peer_id, &nonce, presented_token)
    }

    pub async fn create_room_idempotent(
        &self,
        owner: PeerId,
        req: CreateRoomRequest,
        authority_key: &DeviceKey,
        hmac_secret: &[u8; 32],
        now: u64,
        idem_key: Option<&IdempotencyKey>,
    ) -> Result<IdempotentOutcome<CreateRoomResponse>, ControlError> {
        let room_name = validate_room_name(&req.room_name)?.to_owned();
        let ttl_secs = req.snapshot_ttl_secs.unwrap_or(DEFAULT_SNAPSHOT_TTL_SECS);
        let grace_secs = req.offline_grace_secs.unwrap_or(DEFAULT_OFFLINE_GRACE_SECS);
        validate_snapshot_windows(ttl_secs, grace_secs)?;
        let code_ttl = req
            .room_code_ttl_secs
            .unwrap_or(DEFAULT_ROOM_CODE_TTL_SECS)
            .clamp(30, 86_400);
        let explicit_subnet = match &req.subnet_cidr {
            Some(raw) => {
                let parsed = IpNet::from_str(raw.trim()).map_err(|_| {
                    ControlError::bad_request(ErrorCode::InvalidFrame, "invalid subnet_cidr")
                })?;
                Some(validate_subnet(parsed)?)
            }
            None => None,
        };
        let ctx = idem_key.map(|k| {
            let sub_b = opt_str_bytes(req.subnet_cidr.as_deref());
            let ttl_b = opt_u64_bytes(req.snapshot_ttl_secs);
            let grace_b = opt_u64_bytes(req.offline_grace_secs);
            let cttl_b = opt_u64_bytes(req.room_code_ttl_secs);
            IdempotentContext::new(
                k,
                "create_room",
                "",
                &[room_name.as_bytes(), sub_b, &ttl_b, &grace_b, &cttl_b],
            )
        });

        let mut tx = self.pool.begin().await.map_err(db_err)?;
        if let Some(ref c) = ctx {
            acquire_pg_idem_lock(&mut tx, owner, c.key).await?;
        }
        ensure_active_device_tx(&mut tx, owner).await?;
        if let Some(ref c) = ctx
            && let Some(stored) = check_pg_idem(&mut tx, owner, c).await?
        {
            tx.commit().await.map_err(db_err)?;
            return Ok(IdempotentOutcome::replayed_status(
                stored.decode_json()?,
                stored.response_status,
            ));
        }

        let network_id = random_bytes::<16>()?;
        let subnet = explicit_subnet.unwrap_or_else(|| default_room_subnet(&network_id));
        let occupied = HashSet::new();
        let (owner_ip, next_offset) = allocate_virtual_ip(subnet, 1, &occupied)?;
        let owner_ip_str = format_virtual_ip(&owner_ip)?.to_string();

        let subnet_str = subnet.to_string();
        let published = mint_and_verify_snapshot(
            authority_key,
            network_id,
            (0, 1),
            now,
            (ttl_secs, grace_secs),
            &subnet_str,
            &[],
            vec![SnapshotMemberInput {
                peer_id: owner,
                virtual_ip: owner_ip.clone(),
                allow_files: false,
                file_grant_expires_at_unix_secs: None,
            }],
        )?;

        let code_expires = now.checked_add(code_ttl).ok_or_else(|| {
            ControlError::bad_request(ErrorCode::InvalidFrame, "timestamp overflow")
        })?;
        let subnet_str = subnet.to_string();
        sqlx::query(
            "INSERT INTO rooms
             (network_id, room_name, owner_peer_id, room_code_expires_at_unix_secs,
              subnet_cidr, next_host_offset, snapshot_version, snapshot_ttl_secs, offline_grace_secs, created_at_unix_secs)
             VALUES ($1, $2, $3, $4, $5::cidr, $6, 1, $7, $8, $9)",
        )
        .bind(&network_id[..])
        .bind(&room_name)
        .bind(&owner.0[..])
        .bind(i64_from_u64(code_expires)?)
        .bind(&subnet_str)
        .bind(i64_from_u64(next_offset)?)
        .bind(i64_from_u64(ttl_secs)?)
        .bind(i64_from_u64(grace_secs)?)
        .bind(i64_from_u64(now)?)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;

        let mut found_code = None;
        for _ in 0..MAX_ROOM_CODE_ATTEMPTS {
            let candidate = RedactedRoomCode::generate()?;
            let mac = compute_room_code_mac(hmac_secret, &candidate);
            if sqlx::query_scalar::<_, bool>("SELECT try_assign_room_code($1,$2,$3)")
                .bind(&network_id[..])
                .bind(&mac[..])
                .bind(i64_from_u64(now)?)
                .fetch_one(&mut *tx)
                .await
                .map_err(db_err)?
            {
                found_code = Some(candidate);
                break;
            }
        }
        let code = found_code.ok_or_else(|| {
            ControlError::busy(
                StatusCode::SERVICE_UNAVAILABLE,
                "room code allocation saturated",
            )
        })?;

        sqlx::query(
            "INSERT INTO room_members (network_id, peer_id, role, virtual_ip, allow_files, joined_at_unix_secs)
             VALUES ($1, $2, 'owner', $3, FALSE, $4)",
        )
        .bind(&network_id[..])
        .bind(&owner.0[..])
        .bind(&owner_ip)
        .bind(i64_from_u64(now)?)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;

        insert_snapshot_tx(&mut tx, &published).await?;
        let resp = CreateRoomResponse {
            network_id: hex::encode(network_id),
            room_name,
            room_code: code.expose_once().to_owned(),
            room_code_expires_at_unix_secs: code_expires,
            subnet_cidr: subnet_str,
            virtual_ip: owner_ip_str,
            snapshot: SnapshotEnvelopeDto::from_published(&published, authority_key.peer_id()),
        };
        if let Some(ref c) = ctx {
            // Never persist plaintext room_code (0001_control_schema.sql invariant #1).
            let mut stored_resp = resp.clone();
            stored_resp.room_code.clear();
            save_pg_idem(
                &mut tx,
                owner,
                c,
                201,
                &encode_json_bounded(&stored_resp)?,
                i64_from_u64(now)?,
            )
            .await?;
        }
        tx.commit().await.map_err(db_err)?;
        Ok(IdempotentOutcome::fresh(resp))
    }

    pub async fn create_room(
        &self,
        owner: PeerId,
        req: CreateRoomRequest,
        authority_key: &DeviceKey,
        hmac_secret: &[u8; 32],
        now: u64,
    ) -> Result<CreateRoomResponse, ControlError> {
        Ok(self
            .create_room_idempotent(owner, req, authority_key, hmac_secret, now, None)
            .await?
            .value)
    }

    pub async fn join_room_idempotent(
        &self,
        peer: PeerId,
        code: &RedactedRoomCode,
        authority_key: &DeviceKey,
        hmac_secret: &[u8; 32],
        now: u64,
        idem_key: Option<&IdempotencyKey>,
    ) -> Result<IdempotentOutcome<JoinRoomResponse>, ControlError> {
        let code_mac = compute_room_code_mac(hmac_secret, code);
        let ctx = idem_key.map(|k| IdempotentContext::new(k, "join_room", "", &[&code_mac[..]]));
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        if let Some(ref c) = ctx {
            acquire_pg_idem_lock(&mut tx, peer, c.key).await?;
        }

        ensure_active_device_tx(&mut tx, peer).await?;
        if let Some(ref c) = ctx
            && let Some(stored) = check_pg_idem(&mut tx, peer, c).await?
        {
            let replay: JoinRoomResponse = stored.decode_json()?;
            let nid = parse_network_id(&replay.network_id)
                .map_err(|_| ControlError::internal("corrupt stored idempotency response"))?;
            let room_exists: Option<i32> =
                sqlx::query_scalar("SELECT 1 FROM rooms WHERE network_id = $1 FOR SHARE")
                    .bind(&nid[..])
                    .fetch_optional(&mut *tx)
                    .await
                    .map_err(db_err)?;
            if room_exists.is_none() {
                return Err(ControlError::not_found("room no longer exists"));
            }
            ensure_active_member_tx(&mut tx, nid, peer).await?;
            tx.commit().await.map_err(db_err)?;
            return Ok(IdempotentOutcome::replayed_status(
                replay,
                stored.response_status,
            ));
        }
        // Row-level `FOR UPDATE` serializes concurrent IP allocations and snapshot version bumps per room.
        let room_row = sqlx::query(
            "SELECT network_id, room_name, room_code_expires_at_unix_secs,
                    subnet_cidr::text AS subnet_cidr, next_host_offset,
                    snapshot_version, snapshot_ttl_secs, offline_grace_secs
             FROM rooms
             WHERE room_code_mac = $1
             FOR UPDATE",
        )
        .bind(&code_mac[..])
        .fetch_optional(&mut *tx)
        .await
        .map_err(db_err)?
        .ok_or_else(|| ControlError::not_found("invalid or expired room code"))?;

        let code_expires = u64_from_i64(
            room_row
                .try_get("room_code_expires_at_unix_secs")
                .map_err(db_err)?,
        )?;
        if code_expires <= now {
            return Err(ControlError::expired("room join code expired"));
        }

        let net_vec: Vec<u8> = room_row.try_get("network_id").map_err(db_err)?;
        let network_id: [u8; 16] = net_vec
            .try_into()
            .map_err(|_| ControlError::internal("corrupt network_id"))?;
        let room_name: String = room_row.try_get("room_name").map_err(db_err)?;
        let subnet_str: String = room_row.try_get("subnet_cidr").map_err(db_err)?;
        let subnet = IpNet::from_str(&subnet_str)
            .map_err(|_| ControlError::internal("corrupt room subnet_cidr"))?;
        let next_host_offset = u64_from_i64(room_row.try_get("next_host_offset").map_err(db_err)?)?;
        let prev_version = u64_from_i64(room_row.try_get("snapshot_version").map_err(db_err)?)?;
        let ttl_secs = u64_from_i64(room_row.try_get("snapshot_ttl_secs").map_err(db_err)?)?;
        let grace_secs = u64_from_i64(room_row.try_get("offline_grace_secs").map_err(db_err)?)?;

        let existing = sqlx::query(
            "SELECT virtual_ip, revoked_at_unix_secs
             FROM room_members
             WHERE network_id = $1 AND peer_id = $2",
        )
        .bind(&network_id[..])
        .bind(&peer.0[..])
        .fetch_optional(&mut *tx)
        .await
        .map_err(db_err)?;

        if let Some(m) = existing {
            let revoked: Option<i64> = m.try_get("revoked_at_unix_secs").map_err(db_err)?;
            if revoked.is_some() {
                return Err(ControlError::forbidden("member has been revoked from room"));
            }
            let vip: Vec<u8> = m.try_get("virtual_ip").map_err(db_err)?;
            let vip_str = format_virtual_ip(&vip)?.to_string();
            let latest = load_snapshot_tx(&mut tx, network_id, prev_version).await?;
            let current =
                refresh_if_stale_tx(&mut tx, latest, authority_key, (ttl_secs, grace_secs), now)
                    .await?;
            let resp = JoinRoomResponse {
                network_id: hex::encode(network_id),
                room_name,
                virtual_ip: vip_str,
                snapshot: SnapshotEnvelopeDto::from_published(&current, authority_key.peer_id()),
            };
            if let Some(ref c) = ctx {
                save_pg_idem(
                    &mut tx,
                    peer,
                    c,
                    200,
                    &encode_json_bounded(&resp)?,
                    i64_from_u64(now)?,
                )
                .await?;
            }
            tx.commit().await.map_err(db_err)?;
            return Ok(IdempotentOutcome::fresh(resp));
        }

        let occupied_rows =
            sqlx::query("SELECT virtual_ip FROM room_members WHERE network_id = $1")
                .bind(&network_id[..])
                .fetch_all(&mut *tx)
                .await
                .map_err(db_err)?;
        let mut occupied = HashSet::with_capacity(occupied_rows.len());
        for r in occupied_rows {
            let ip: Vec<u8> = r.try_get("virtual_ip").map_err(db_err)?;
            occupied.insert(ip);
        }

        let (assigned_ip, updated_offset) =
            allocate_virtual_ip(subnet, next_host_offset, &occupied)?;
        let assigned_ip_str = format_virtual_ip(&assigned_ip)?.to_string();

        sqlx::query(
            "INSERT INTO room_members (network_id, peer_id, role, virtual_ip, allow_files, joined_at_unix_secs)
             VALUES ($1, $2, 'member', $3, FALSE, $4)",
        )
        .bind(&network_id[..])
        .bind(&peer.0[..])
        .bind(&assigned_ip)
        .bind(i64_from_u64(now)?)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;

        let members = load_active_members_tx(&mut tx, network_id).await?;
        let next_ver = prev_version + 1;
        let (subnet_str, denied) = load_room_subnet_and_denied_tx(&mut tx, network_id).await?;
        let published = mint_and_verify_snapshot(
            authority_key,
            network_id,
            (prev_version, next_ver),
            now,
            (ttl_secs, grace_secs),
            &subnet_str,
            &denied,
            members,
        )?;

        let updated = sqlx::query(
            "UPDATE rooms
             SET next_host_offset = $2, snapshot_version = $3
             WHERE network_id = $1 AND snapshot_version = $4",
        )
        .bind(&network_id[..])
        .bind(i64_from_u64(updated_offset)?)
        .bind(i64_from_u64(next_ver)?)
        .bind(i64_from_u64(prev_version)?)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
        if updated.rows_affected() != 1 {
            return Err(ControlError::rollback(
                "concurrent snapshot version conflict",
            ));
        }

        insert_snapshot_tx(&mut tx, &published).await?;
        let resp = JoinRoomResponse {
            network_id: hex::encode(network_id),
            room_name,
            virtual_ip: assigned_ip_str,
            snapshot: SnapshotEnvelopeDto::from_published(&published, authority_key.peer_id()),
        };
        if let Some(ref c) = ctx {
            save_pg_idem(
                &mut tx,
                peer,
                c,
                200,
                &encode_json_bounded(&resp)?,
                i64_from_u64(now)?,
            )
            .await?;
        }
        tx.commit().await.map_err(db_err)?;
        Ok(IdempotentOutcome::fresh(resp))
    }

    pub async fn join_room(
        &self,
        peer: PeerId,
        code: &RedactedRoomCode,
        authority_key: &DeviceKey,
        hmac_secret: &[u8; 32],
        now: u64,
    ) -> Result<JoinRoomResponse, ControlError> {
        Ok(self
            .join_room_idempotent(peer, code, authority_key, hmac_secret, now, None)
            .await?
            .value)
    }

    async fn publish_snapshot_inner(
        &self,
        caller: PeerId,
        network_id: [u8; 16],
        req: PublishSnapshotRequest,
        authority_key: &DeviceKey,
        now: u64,
        idem_key: Option<&IdempotencyKey>,
    ) -> Result<
        (
            Option<PublishedSnapshot>,
            IdempotentOutcome<SnapshotEnvelopeDto>,
        ),
        ControlError,
    > {
        let scope = hex::encode(network_id);
        let ctx = idem_key.map(|k| {
            let v_b = opt_u64_bytes(req.version);
            let t_b = opt_u64_bytes(req.snapshot_ttl_secs);
            let g_b = opt_u64_bytes(req.offline_grace_secs);
            IdempotentContext::new(k, "publish_snapshot", &scope, &[&v_b, &t_b, &g_b])
        });
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        if let Some(ref c) = ctx {
            acquire_pg_idem_lock(&mut tx, caller, c.key).await?;
        }
        let room_meta = lock_room_and_check_member_tx(&mut tx, network_id, caller).await?;
        if let Some(ref c) = ctx
            && let Some(stored) = check_pg_idem(&mut tx, caller, c).await?
        {
            tx.commit().await.map_err(db_err)?;
            return Ok((
                None,
                IdempotentOutcome::replayed_status(stored.decode_json()?, stored.response_status),
            ));
        }

        if (req.version.is_some()
            || req.snapshot_ttl_secs.is_some()
            || req.offline_grace_secs.is_some())
            && room_meta.owner_peer_id != caller
        {
            return Err(ControlError::forbidden(
                "only room owner may specify explicit version or override ttl/grace",
            ));
        }

        let ttl = req.snapshot_ttl_secs.unwrap_or(room_meta.ttl_secs);
        let grace = req.offline_grace_secs.unwrap_or(room_meta.grace_secs);
        validate_snapshot_windows(ttl, grace)?;

        let default_next = room_meta
            .snapshot_version
            .checked_add(1)
            .ok_or_else(|| ControlError::internal("snapshot version overflow"))?;
        let target_version = req.version.unwrap_or(default_next);
        if target_version <= room_meta.snapshot_version {
            return Err(ControlError::rollback(
                "snapshot version must strictly increase",
            ));
        }

        let members = load_active_members_tx(&mut tx, network_id).await?;
        let (subnet_str, denied) = load_room_subnet_and_denied_tx(&mut tx, network_id).await?;
        let published = mint_and_verify_snapshot(
            authority_key,
            network_id,
            (room_meta.snapshot_version, target_version),
            now,
            (ttl, grace),
            &subnet_str,
            &denied,
            members,
        )?;

        let updated = sqlx::query(
            "UPDATE rooms
             SET snapshot_version = $2, snapshot_ttl_secs = $3, offline_grace_secs = $4
             WHERE network_id = $1 AND snapshot_version < $2",
        )
        .bind(&network_id[..])
        .bind(i64_from_u64(target_version)?)
        .bind(i64_from_u64(ttl)?)
        .bind(i64_from_u64(grace)?)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
        if updated.rows_affected() != 1 {
            return Err(ControlError::rollback("snapshot version rollback rejected"));
        }

        insert_snapshot_tx(&mut tx, &published).await?;
        let dto = SnapshotEnvelopeDto::from_published(&published, authority_key.peer_id());
        if let Some(ref c) = ctx {
            save_pg_idem(
                &mut tx,
                caller,
                c,
                200,
                &encode_json_bounded(&dto)?,
                i64_from_u64(now)?,
            )
            .await?;
        }
        tx.commit().await.map_err(db_err)?;
        Ok((Some(published), IdempotentOutcome::fresh(dto)))
    }

    pub async fn publish_snapshot_envelope_idempotent(
        &self,
        caller: PeerId,
        network_id: [u8; 16],
        req: PublishSnapshotRequest,
        authority_key: &DeviceKey,
        now: u64,
        idem_key: Option<&IdempotencyKey>,
    ) -> Result<IdempotentOutcome<SnapshotEnvelopeDto>, ControlError> {
        Ok(self
            .publish_snapshot_inner(caller, network_id, req, authority_key, now, idem_key)
            .await?
            .1)
    }

    pub async fn publish_snapshot(
        &self,
        caller: PeerId,
        network_id: [u8; 16],
        req: PublishSnapshotRequest,
        authority_key: &DeviceKey,
        now: u64,
    ) -> Result<PublishedSnapshot, ControlError> {
        Ok(self
            .publish_snapshot_inner(caller, network_id, req, authority_key, now, None)
            .await?
            .0
            .expect("fresh publish returns snapshot"))
    }

    pub async fn get_latest_snapshot(
        &self,
        caller: PeerId,
        network_id: [u8; 16],
        authority_key: &DeviceKey,
        now: u64,
    ) -> Result<PublishedSnapshot, ControlError> {
        // Fast path: read-only transaction compatible with read replicas when snapshot is still fresh.
        {
            let mut ro = self.pool.begin().await.map_err(db_err)?;
            sqlx::raw_sql("SET TRANSACTION READ ONLY")
                .execute(&mut *ro)
                .await
                .map_err(db_err)?;
            let room_meta = check_room_member_ro_tx(&mut ro, network_id, caller).await?;
            let snap = load_snapshot_tx(&mut ro, network_id, room_meta.snapshot_version).await?;
            // Force a write-path refresh immediately if any room member's device was globally revoked.
            let has_revoked_member: bool = sqlx::query_scalar(
                "SELECT EXISTS (
                    SELECT 1 FROM room_members m
                    JOIN devices d ON d.peer_id = m.peer_id
                    WHERE m.network_id = $1
                      AND m.revoked_at_unix_secs IS NULL
                      AND d.revoked_at_unix_secs IS NOT NULL
                )",
            )
            .bind(&network_id[..])
            .fetch_one(&mut *ro)
            .await
            .map_err(db_err)?;
            ro.commit().await.map_err(db_err)?;
            let room_window_end = snap
                .issued_at_unix_secs
                .saturating_add(room_meta.ttl_secs)
                .saturating_add(room_meta.grace_secs);
            if room_window_end <= now {
                return Err(ControlError::expired(
                    "offline authorization window expired; refresh snapshot required",
                ));
            }
            if !has_revoked_member
                && snap.expires_at_unix_secs > now
                && snap.refresh_after_unix_secs > now
            {
                return Ok(snap);
            }
        }
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        let room_meta = lock_room_and_check_member_tx(&mut tx, network_id, caller).await?;
        let snap = load_snapshot_tx(&mut tx, network_id, room_meta.snapshot_version).await?;
        let room_window_end = snap
            .issued_at_unix_secs
            .saturating_add(room_meta.ttl_secs)
            .saturating_add(room_meta.grace_secs);
        if room_window_end <= now {
            return Err(ControlError::expired(
                "offline authorization window expired; refresh snapshot required",
            ));
        }
        let current = refresh_if_stale_tx(
            &mut tx,
            snap,
            authority_key,
            (room_meta.ttl_secs, room_meta.grace_secs),
            now,
        )
        .await?;
        tx.commit().await.map_err(db_err)?;
        Ok(current)
    }

    pub async fn set_acl_rule_idempotent(
        &self,
        caller: PeerId,
        network_id: [u8; 16],
        rule: AclRuleDto,
        authority_key: &DeviceKey,
        now: u64,
        idem_key: Option<&IdempotencyKey>,
    ) -> Result<IdempotentOutcome<()>, ControlError> {
        let src = parse_peer_id(&rule.src_peer_id)?;
        let dst = parse_peer_id(&rule.dst_peer_id)?;
        if src == dst {
            return Err(ControlError::bad_request(
                ErrorCode::InvalidFrame,
                "acl src_peer_id and dst_peer_id must differ",
            ));
        }
        let scope = hex::encode(network_id);
        let allow_b = [u8::from(rule.allow_network)];
        let ctx = idem_key.map(|k| {
            IdempotentContext::new(k, "set_acl_rule", &scope, &[&src.0, &dst.0, &allow_b])
        });

        let mut tx = self.pool.begin().await.map_err(db_err)?;
        if let Some(ref c) = ctx {
            acquire_pg_idem_lock(&mut tx, caller, c.key).await?;
        }
        let room_meta = lock_room_and_check_member_tx(&mut tx, network_id, caller).await?;
        if room_meta.owner_peer_id != caller {
            return Err(ControlError::forbidden("room owner privilege required"));
        }
        if let Some(ref c) = ctx
            && let Some(stored) = check_pg_idem(&mut tx, caller, c).await?
        {
            tx.commit().await.map_err(db_err)?;
            return Ok(IdempotentOutcome::replayed_status(
                (),
                stored.response_status,
            ));
        }
        ensure_active_member_tx(&mut tx, network_id, src).await?;
        ensure_active_member_tx(&mut tx, network_id, dst).await?;

        let (subnet_str, prev_denied) = load_room_subnet_and_denied_tx(&mut tx, network_id).await?;
        let now_i64 = i64_from_u64(now)?;
        sqlx::query(
            "INSERT INTO room_acl_rules (network_id, src_peer_id, dst_peer_id, allow_network, updated_by_peer_id, updated_at_unix_secs)
             VALUES ($1, $2, $3, $4, $5, $6)
             ON CONFLICT (network_id, src_peer_id, dst_peer_id) DO UPDATE
             SET allow_network = EXCLUDED.allow_network,
                 updated_by_peer_id = EXCLUDED.updated_by_peer_id,
                 updated_at_unix_secs = EXCLUDED.updated_at_unix_secs",
        )
        .bind(&network_id[..])
        .bind(&src.0[..])
        .bind(&dst.0[..])
        .bind(rule.allow_network)
        .bind(&caller.0[..])
        .bind(now_i64)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
        let (_, new_denied) = load_room_subnet_and_denied_tx(&mut tx, network_id).await?;
        if new_denied != prev_denied {
            let members = load_active_members_tx(&mut tx, network_id).await?;
            let next_ver = room_meta
                .snapshot_version
                .checked_add(1)
                .ok_or_else(|| ControlError::internal("snapshot version overflow"))?;
            let published = mint_and_verify_snapshot(
                authority_key,
                network_id,
                (room_meta.snapshot_version, next_ver),
                now,
                (room_meta.ttl_secs, room_meta.grace_secs),
                &subnet_str,
                &new_denied,
                members,
            )?;
            advance_room_version_tx(&mut tx, network_id, room_meta.snapshot_version, next_ver)
                .await?;
            insert_snapshot_tx(&mut tx, &published).await?;
        }
        if let Some(ref c) = ctx {
            save_pg_idem(&mut tx, caller, c, 204, &[], now_i64).await?;
        }
        tx.commit().await.map_err(db_err)?;
        Ok(IdempotentOutcome::fresh(()))
    }

    pub async fn set_acl_rule(
        &self,
        caller: PeerId,
        network_id: [u8; 16],
        rule: AclRuleDto,
        authority_key: &DeviceKey,
        now: u64,
    ) -> Result<(), ControlError> {
        self.set_acl_rule_idempotent(caller, network_id, rule, authority_key, now, None)
            .await?;
        Ok(())
    }

    pub async fn room_has_network_denies(
        &self,
        network_id: [u8; 16],
    ) -> Result<bool, ControlError> {
        let row = sqlx::query(
            "SELECT EXISTS(SELECT 1 FROM room_acl_rules WHERE network_id = $1 AND NOT allow_network) AS has_deny",
        )
        .bind(&network_id[..])
        .fetch_one(&self.pool)
        .await
        .map_err(db_err)?;
        row.try_get("has_deny").map_err(db_err)
    }

    pub async fn room_code_has_network_denies(
        &self,
        code_mac: &[u8; 16],
    ) -> Result<bool, ControlError> {
        let row = sqlx::query(
            "SELECT EXISTS(
                SELECT 1 FROM rooms r
                JOIN room_acl_rules a ON a.network_id = r.network_id
                WHERE r.room_code_mac = $1 AND NOT a.allow_network
            ) AS has_deny",
        )
        .bind(&code_mac[..])
        .fetch_one(&self.pool)
        .await
        .map_err(db_err)?;
        row.try_get("has_deny").map_err(db_err)
    }

    pub async fn list_acl_rules(
        &self,
        caller: PeerId,
        network_id: [u8; 16],
    ) -> Result<Vec<AclRuleDto>, ControlError> {
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        sqlx::raw_sql("SET TRANSACTION READ ONLY")
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;
        let _ = check_room_member_ro_tx(&mut tx, network_id, caller).await?;
        let rows = sqlx::query(
            "SELECT src_peer_id, dst_peer_id, allow_network
             FROM room_acl_rules
             WHERE network_id = $1
             ORDER BY src_peer_id, dst_peer_id",
        )
        .bind(&network_id[..])
        .fetch_all(&mut *tx)
        .await
        .map_err(db_err)?;
        tx.commit().await.map_err(db_err)?;

        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            let src: Vec<u8> = r.try_get("src_peer_id").map_err(db_err)?;
            let dst: Vec<u8> = r.try_get("dst_peer_id").map_err(db_err)?;
            let allow: bool = r.try_get("allow_network").map_err(db_err)?;
            out.push(AclRuleDto {
                src_peer_id: hex::encode(src),
                dst_peer_id: hex::encode(dst),
                allow_network: allow,
            });
        }
        Ok(out)
    }

    async fn set_file_grant_inner(
        &self,
        caller: PeerId,
        network_id: [u8; 16],
        req: FileGrantRequest,
        authority_key: &DeviceKey,
        now: u64,
        idem_key: Option<&IdempotencyKey>,
    ) -> Result<
        (
            Option<PublishedSnapshot>,
            IdempotentOutcome<SnapshotEnvelopeDto>,
        ),
        ControlError,
    > {
        let target = parse_peer_id(&req.target_peer_id)?;
        let expires_at = if req.allow_files {
            if req.expires_at_unix_secs.is_some_and(|exp| exp <= now) {
                return Err(ControlError::expired(
                    "file grant expires_at_unix_secs must be in the future",
                ));
            }
            req.expires_at_unix_secs
        } else {
            None
        };
        let scope = hex::encode(network_id);
        let allow_b = [u8::from(req.allow_files)];
        let exp_b = opt_u64_bytes(req.expires_at_unix_secs);
        let ctx = idem_key.map(|k| {
            IdempotentContext::new(k, "set_file_grant", &scope, &[&target.0, &allow_b, &exp_b])
        });

        let mut tx = self.pool.begin().await.map_err(db_err)?;
        if let Some(ref c) = ctx {
            acquire_pg_idem_lock(&mut tx, caller, c.key).await?;
        }
        let room_meta = lock_room_and_check_member_tx(&mut tx, network_id, caller).await?;
        if room_meta.owner_peer_id != caller {
            return Err(ControlError::forbidden("room owner privilege required"));
        }
        if let Some(ref c) = ctx
            && let Some(stored) = check_pg_idem(&mut tx, caller, c).await?
        {
            tx.commit().await.map_err(db_err)?;
            return Ok((
                None,
                IdempotentOutcome::replayed_status(stored.decode_json()?, stored.response_status),
            ));
        }
        ensure_active_member_tx(&mut tx, network_id, target).await?;

        let exp_i64 = expires_at.map(i64_from_u64).transpose()?;
        sqlx::query(
            "UPDATE room_members
             SET allow_files = $3, file_grant_expires_at_unix_secs = $4
             WHERE network_id = $1 AND peer_id = $2",
        )
        .bind(&network_id[..])
        .bind(&target.0[..])
        .bind(req.allow_files)
        .bind(exp_i64)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;

        let now_i64 = i64_from_u64(now)?;
        sqlx::query(
            "INSERT INTO room_file_grants (network_id, target_peer_id, granted_by_peer_id, allow_files, expires_at_unix_secs, updated_at_unix_secs)
             VALUES ($1, $2, $3, $4, $5, $6)
             ON CONFLICT (network_id, target_peer_id) DO UPDATE
             SET granted_by_peer_id = EXCLUDED.granted_by_peer_id,
                 allow_files = EXCLUDED.allow_files,
                 expires_at_unix_secs = EXCLUDED.expires_at_unix_secs,
                 updated_at_unix_secs = EXCLUDED.updated_at_unix_secs",
        )
        .bind(&network_id[..])
        .bind(&target.0[..])
        .bind(&caller.0[..])
        .bind(req.allow_files)
        .bind(exp_i64)
        .bind(now_i64)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;

        let members = load_active_members_tx(&mut tx, network_id).await?;
        let next_ver = room_meta.snapshot_version + 1;
        let (subnet_str, denied) = load_room_subnet_and_denied_tx(&mut tx, network_id).await?;
        let published = mint_and_verify_snapshot(
            authority_key,
            network_id,
            (room_meta.snapshot_version, next_ver),
            now,
            (room_meta.ttl_secs, room_meta.grace_secs),
            &subnet_str,
            &denied,
            members,
        )?;
        advance_room_version_tx(&mut tx, network_id, room_meta.snapshot_version, next_ver).await?;
        insert_snapshot_tx(&mut tx, &published).await?;
        let dto = SnapshotEnvelopeDto::from_published(&published, authority_key.peer_id());
        if let Some(ref c) = ctx {
            save_pg_idem(
                &mut tx,
                caller,
                c,
                200,
                &encode_json_bounded(&dto)?,
                now_i64,
            )
            .await?;
        }
        tx.commit().await.map_err(db_err)?;
        Ok((Some(published), IdempotentOutcome::fresh(dto)))
    }

    pub async fn set_file_grant_envelope_idempotent(
        &self,
        caller: PeerId,
        network_id: [u8; 16],
        req: FileGrantRequest,
        authority_key: &DeviceKey,
        now: u64,
        idem_key: Option<&IdempotencyKey>,
    ) -> Result<IdempotentOutcome<SnapshotEnvelopeDto>, ControlError> {
        Ok(self
            .set_file_grant_inner(caller, network_id, req, authority_key, now, idem_key)
            .await?
            .1)
    }

    pub async fn set_file_grant(
        &self,
        caller: PeerId,
        network_id: [u8; 16],
        req: FileGrantRequest,
        authority_key: &DeviceKey,
        now: u64,
    ) -> Result<PublishedSnapshot, ControlError> {
        Ok(self
            .set_file_grant_inner(caller, network_id, req, authority_key, now, None)
            .await?
            .0
            .expect("fresh file grant returns snapshot"))
    }

    async fn revoke_member_inner(
        &self,
        caller: PeerId,
        network_id: [u8; 16],
        target: PeerId,
        authority_key: &DeviceKey,
        now: u64,
        idem_key: Option<&IdempotencyKey>,
    ) -> Result<
        (
            Option<PublishedSnapshot>,
            IdempotentOutcome<SnapshotEnvelopeDto>,
        ),
        ControlError,
    > {
        let scope = hex::encode(network_id);
        let ctx =
            idem_key.map(|k| IdempotentContext::new(k, "revoke_member", &scope, &[&target.0]));
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        if let Some(ref c) = ctx {
            acquire_pg_idem_lock(&mut tx, caller, c.key).await?;
        }
        let room_meta = lock_room_and_check_member_tx(&mut tx, network_id, caller).await?;
        if room_meta.owner_peer_id != caller {
            return Err(ControlError::forbidden("room owner privilege required"));
        }
        if let Some(ref c) = ctx
            && let Some(stored) = check_pg_idem(&mut tx, caller, c).await?
        {
            tx.commit().await.map_err(db_err)?;
            return Ok((
                None,
                IdempotentOutcome::replayed_status(stored.decode_json()?, stored.response_status),
            ));
        }
        if target == room_meta.owner_peer_id {
            return Err(ControlError::forbidden("room owner cannot be revoked"));
        }

        let now_i64 = i64_from_u64(now)?;
        let updated = sqlx::query(
            "UPDATE room_members
             SET revoked_at_unix_secs = $3, allow_files = FALSE, file_grant_expires_at_unix_secs = NULL
             WHERE network_id = $1 AND peer_id = $2 AND revoked_at_unix_secs IS NULL",
        )
        .bind(&network_id[..])
        .bind(&target.0[..])
        .bind(now_i64)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
        if updated.rows_affected() == 0 {
            return Err(ControlError::forbidden("target is not an active member"));
        }

        sqlx::query(
            "UPDATE room_file_grants
             SET allow_files = FALSE, expires_at_unix_secs = NULL, updated_at_unix_secs = $3
             WHERE network_id = $1 AND target_peer_id = $2",
        )
        .bind(&network_id[..])
        .bind(&target.0[..])
        .bind(now_i64)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;

        sqlx::query("DELETE FROM nat_candidate_leases WHERE network_id = $1 AND peer_id = $2")
            .bind(&network_id[..])
            .bind(&target.0[..])
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;

        sqlx::query(
            "DELETE FROM room_acl_rules WHERE network_id = $1 AND (src_peer_id = $2 OR dst_peer_id = $2)",
        )
        .bind(&network_id[..])
        .bind(&target.0[..])
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;

        let members = load_active_members_tx(&mut tx, network_id).await?;
        let next_ver = room_meta.snapshot_version + 1;
        let (subnet_str, denied) = load_room_subnet_and_denied_tx(&mut tx, network_id).await?;
        let published = mint_and_verify_snapshot(
            authority_key,
            network_id,
            (room_meta.snapshot_version, next_ver),
            now,
            (room_meta.ttl_secs, room_meta.grace_secs),
            &subnet_str,
            &denied,
            members,
        )?;
        advance_room_version_tx(&mut tx, network_id, room_meta.snapshot_version, next_ver).await?;
        insert_snapshot_tx(&mut tx, &published).await?;
        let dto = SnapshotEnvelopeDto::from_published(&published, authority_key.peer_id());
        if let Some(ref c) = ctx {
            save_pg_idem(
                &mut tx,
                caller,
                c,
                200,
                &encode_json_bounded(&dto)?,
                now_i64,
            )
            .await?;
        }
        tx.commit().await.map_err(db_err)?;
        Ok((Some(published), IdempotentOutcome::fresh(dto)))
    }

    pub async fn revoke_member_envelope_idempotent(
        &self,
        caller: PeerId,
        network_id: [u8; 16],
        target: PeerId,
        authority_key: &DeviceKey,
        now: u64,
        idem_key: Option<&IdempotencyKey>,
    ) -> Result<IdempotentOutcome<SnapshotEnvelopeDto>, ControlError> {
        Ok(self
            .revoke_member_inner(caller, network_id, target, authority_key, now, idem_key)
            .await?
            .1)
    }

    pub async fn revoke_member(
        &self,
        caller: PeerId,
        network_id: [u8; 16],
        target: PeerId,
        authority_key: &DeviceKey,
        now: u64,
    ) -> Result<PublishedSnapshot, ControlError> {
        Ok(self
            .revoke_member_inner(caller, network_id, target, authority_key, now, None)
            .await?
            .0
            .expect("fresh revoke returns snapshot"))
    }

    pub async fn upsert_candidates_idempotent(
        &self,
        caller: PeerId,
        network_id: [u8; 16],
        req: UpsertCandidatesRequest,
        now: u64,
        idem_key: Option<&IdempotencyKey>,
    ) -> Result<IdempotentOutcome<CandidateLeaseDto>, ControlError> {
        validate_candidates_req(&req)?;
        let scope = hex::encode(network_id);
        let cand_json = serde_json::to_vec(&req.candidates)
            .map_err(|_| ControlError::internal("failed to serialize candidates"))?;
        let gen_b = req.generation.to_le_bytes();
        let ttl_b = req.ttl_secs.to_le_bytes();
        let ctx = idem_key.map(|k| {
            IdempotentContext::new(
                k,
                "upsert_candidates",
                &scope,
                &[&gen_b, &ttl_b, &cand_json],
            )
        });
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        if let Some(ref c) = ctx {
            acquire_pg_idem_lock(&mut tx, caller, c.key).await?;
        }
        let _ = lock_room_and_check_member_tx(&mut tx, network_id, caller).await?;
        if let Some(ref c) = ctx
            && let Some(stored) = check_pg_idem(&mut tx, caller, c).await?
        {
            tx.commit().await.map_err(db_err)?;
            return Ok(IdempotentOutcome::replayed_status(
                stored.decode_json()?,
                stored.response_status,
            ));
        }

        let existing = sqlx::query(
            "SELECT generation, lease_expires_at_unix_secs
             FROM nat_candidate_leases
             WHERE network_id = $1 AND peer_id = $2
             FOR UPDATE",
        )
        .bind(&network_id[..])
        .bind(&caller.0[..])
        .fetch_optional(&mut *tx)
        .await
        .map_err(db_err)?;

        if let Some(row) = existing {
            let cur_gen = u64_from_i64(row.try_get("generation").map_err(db_err)?)?;
            let cur_exp = u64_from_i64(row.try_get("lease_expires_at_unix_secs").map_err(db_err)?)?;
            if cur_exp > now && req.generation < cur_gen {
                return Err(ControlError::rollback(
                    "candidate lease generation cannot move backwards while active",
                ));
            }
        }

        let expires = now.checked_add(req.ttl_secs).ok_or_else(|| {
            ControlError::bad_request(ErrorCode::InvalidFrame, "timestamp overflow")
        })?;
        let now_i64 = i64_from_u64(now)?;
        sqlx::query(
            "DELETE FROM nat_candidate_leases WHERE network_id = $1 AND lease_expires_at_unix_secs <= $2",
        )
        .bind(&network_id[..])
        .bind(now_i64)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
        let json_str = serde_json::to_string(&req.candidates)
            .map_err(|_| ControlError::internal("failed to serialize candidates"))?;
        sqlx::query(
            "INSERT INTO nat_candidate_leases
             (network_id, peer_id, generation, candidates_json, lease_expires_at_unix_secs, updated_at_unix_secs)
             VALUES ($1, $2, $3, $4::jsonb, $5, $6)
             ON CONFLICT (network_id, peer_id) DO UPDATE
             SET generation = EXCLUDED.generation,
                 candidates_json = EXCLUDED.candidates_json,
                 lease_expires_at_unix_secs = EXCLUDED.lease_expires_at_unix_secs,
                 updated_at_unix_secs = EXCLUDED.updated_at_unix_secs",
        )
        .bind(&network_id[..])
        .bind(&caller.0[..])
        .bind(i64_from_u64(req.generation)?)
        .bind(&json_str)
        .bind(i64_from_u64(expires)?)
        .bind(now_i64)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;

        let dto = CandidateLeaseDto {
            peer_id: hex::encode(caller.0),
            generation: req.generation,
            lease_expires_at_unix_secs: expires,
            candidates: req.candidates,
        };
        if let Some(ref c) = ctx {
            save_pg_idem(
                &mut tx,
                caller,
                c,
                200,
                &encode_json_bounded(&dto)?,
                now_i64,
            )
            .await?;
        }
        tx.commit().await.map_err(db_err)?;
        Ok(IdempotentOutcome::fresh(dto))
    }

    pub async fn upsert_candidates(
        &self,
        caller: PeerId,
        network_id: [u8; 16],
        req: UpsertCandidatesRequest,
        now: u64,
    ) -> Result<CandidateLeaseDto, ControlError> {
        Ok(self
            .upsert_candidates_idempotent(caller, network_id, req, now, None)
            .await?
            .value)
    }

    pub async fn list_candidates(
        &self,
        caller: PeerId,
        network_id: [u8; 16],
        now: u64,
    ) -> Result<Vec<CandidateLeaseDto>, ControlError> {
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        sqlx::raw_sql("SET TRANSACTION READ ONLY")
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;
        let _ = check_room_member_ro_tx(&mut tx, network_id, caller).await?;

        let rows = sqlx::query(
            "SELECT l.peer_id, l.generation, l.candidates_json::text AS candidates_json, l.lease_expires_at_unix_secs
             FROM nat_candidate_leases l
             JOIN room_members m ON m.network_id = l.network_id AND m.peer_id = l.peer_id
             JOIN devices d ON d.peer_id=m.peer_id AND d.revoked_at_unix_secs IS NULL
             WHERE l.network_id = $1
               AND l.lease_expires_at_unix_secs > $2
               AND m.revoked_at_unix_secs IS NULL
               AND (
                   l.peer_id = $3
                   OR (
                       NOT EXISTS (
                           SELECT 1 FROM room_acl_rules a
                           WHERE a.network_id = $1 AND a.src_peer_id = $3 AND a.dst_peer_id = l.peer_id AND a.allow_network = FALSE
                       )
                       AND NOT EXISTS (
                           SELECT 1 FROM room_acl_rules b
                           WHERE b.network_id = $1 AND b.src_peer_id = l.peer_id AND b.dst_peer_id = $3 AND b.allow_network = FALSE
                       )
                   )
               )
             ORDER BY l.peer_id",
        )
        .bind(&network_id[..])
        .bind(i64_from_u64(now)?)
        .bind(&caller.0[..])
        .fetch_all(&mut *tx)
        .await
        .map_err(db_err)?;
        tx.commit().await.map_err(db_err)?;

        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            let pid: Vec<u8> = r.try_get("peer_id").map_err(db_err)?;
            let generation = u64_from_i64(r.try_get("generation").map_err(db_err)?)?;
            let exp = u64_from_i64(r.try_get("lease_expires_at_unix_secs").map_err(db_err)?)?;
            let json_text: String = r.try_get("candidates_json").map_err(db_err)?;
            let candidates: Vec<CandidateEndpoint> = serde_json::from_str(&json_text)
                .map_err(|_| ControlError::internal("corrupt candidates_json"))?;
            out.push(CandidateLeaseDto {
                peer_id: hex::encode(pid),
                generation,
                lease_expires_at_unix_secs: exp,
                candidates,
            });
        }
        Ok(out)
    }

    pub async fn get_directory(
        &self,
        local_region: &str,
        authority_id: PeerId,
        now: u64,
    ) -> Result<DirectoryResponse, ControlError> {
        let now_i64 = i64_from_u64(now)?;
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        sqlx::raw_sql("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;
        let ingress_rows = sqlx::query(
            "SELECT ingress_id, region, endpoint_url, priority, healthy
             FROM control_ingresses
             WHERE healthy = TRUE",
        )
        .fetch_all(&mut *tx)
        .await
        .map_err(db_err)?;

        let mut ingresses = Vec::with_capacity(ingress_rows.len());
        for r in ingress_rows {
            ingresses.push(IngressEndpoint {
                ingress_id: r.try_get("ingress_id").map_err(db_err)?,
                region: r.try_get("region").map_err(db_err)?,
                endpoint_url: r.try_get("endpoint_url").map_err(db_err)?,
                priority: r.try_get("priority").map_err(db_err)?,
                healthy: r.try_get("healthy").map_err(db_err)?,
            });
        }
        ingresses.sort_by(|a, b| {
            let a_local = a.region == local_region;
            let b_local = b.region == local_region;
            b_local
                .cmp(&a_local)
                .then_with(|| a.priority.cmp(&b.priority))
                .then_with(|| a.ingress_id.cmp(&b.ingress_id))
        });

        let relay_rows = sqlx::query(
            "SELECT relay_id, region, peer_id, udp_endpoint, tcp_endpoint, capacity_mbps, healthy, lease_expires_at_unix_secs
             FROM relay_nodes
             WHERE healthy = TRUE AND lease_expires_at_unix_secs > $1",
        )
        .bind(now_i64)
        .fetch_all(&mut *tx)
        .await
        .map_err(db_err)?;

        let mut relays = Vec::with_capacity(relay_rows.len());
        let mut active_ids = HashSet::with_capacity(relay_rows.len());
        for r in relay_rows {
            let relay_id: String = r.try_get("relay_id").map_err(db_err)?;
            let pid: Vec<u8> = r.try_get("peer_id").map_err(db_err)?;
            let exp = u64_from_i64(r.try_get("lease_expires_at_unix_secs").map_err(db_err)?)?;
            active_ids.insert(relay_id.clone());
            relays.push(RelayDirectoryEntry {
                relay_id,
                region: r.try_get("region").map_err(db_err)?,
                peer_id: hex::encode(pid),
                udp_endpoint: r.try_get("udp_endpoint").map_err(db_err)?,
                tcp_endpoint: r.try_get("tcp_endpoint").map_err(db_err)?,
                capacity_mbps: r.try_get("capacity_mbps").map_err(db_err)?,
                healthy: r.try_get("healthy").map_err(db_err)?,
                lease_expires_at_unix_secs: exp,
            });
        }
        relays.sort_by(|a, b| {
            let a_local = a.region == local_region;
            let b_local = b.region == local_region;
            b_local
                .cmp(&a_local)
                .then_with(|| a.relay_id.cmp(&b.relay_id))
        });

        let policy_rows = sqlx::query(
            "SELECT src_relay_id, dst_relay_id, interconnect_endpoint, route_cost, max_bandwidth_mbps, enabled
             FROM relay_interconnect_policies
             WHERE enabled = TRUE
             ORDER BY src_relay_id, dst_relay_id",
        )
        .fetch_all(&mut *tx)
        .await
        .map_err(db_err)?;
        tx.commit().await.map_err(db_err)?;

        let mut interconnect_policies = Vec::new();
        for r in policy_rows {
            let src: String = r.try_get("src_relay_id").map_err(db_err)?;
            let dst: String = r.try_get("dst_relay_id").map_err(db_err)?;
            if active_ids.contains(&src) && active_ids.contains(&dst) {
                interconnect_policies.push(RelayInterconnectPolicy {
                    src_relay_id: src,
                    dst_relay_id: dst,
                    interconnect_endpoint: r.try_get("interconnect_endpoint").map_err(db_err)?,
                    route_cost: r.try_get("route_cost").map_err(db_err)?,
                    max_bandwidth_mbps: r.try_get("max_bandwidth_mbps").map_err(db_err)?,
                    enabled: r.try_get("enabled").map_err(db_err)?,
                });
            }
        }

        Ok(DirectoryResponse {
            region: local_region.to_owned(),
            authority_peer_id: hex::encode(authority_id.0),
            ingresses,
            relays,
            interconnect_policies,
        })
    }

    pub async fn list_devices(&self) -> Result<Vec<DeviceSummaryDto>, ControlError> {
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        sqlx::raw_sql("SET TRANSACTION READ ONLY")
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;
        let rows = sqlx::query(
            "SELECT d.peer_id, d.display_name, d.registered_at_unix_secs, d.revoked_at_unix_secs,
                    EXISTS (SELECT 1 FROM passkey_redemptions r WHERE r.peer_id = d.peer_id) AS tracked_by_passkey
             FROM devices d
             ORDER BY d.registered_at_unix_secs ASC, d.peer_id ASC",
        )
        .fetch_all(&mut *tx)
        .await
        .map_err(db_err)?;
        tx.commit().await.map_err(db_err)?;
        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            let pid: Vec<u8> = r.try_get("peer_id").map_err(db_err)?;
            let revoked: Option<i64> = r.try_get("revoked_at_unix_secs").map_err(db_err)?;
            out.push(DeviceSummaryDto {
                peer_id: hex::encode(pid),
                display_name: r.try_get("display_name").map_err(db_err)?,
                registered_at_unix_secs: u64_from_i64(
                    r.try_get("registered_at_unix_secs").map_err(db_err)?,
                )?,
                revoked_at_unix_secs: revoked.map(u64_from_i64).transpose()?,
                tracked_by_passkey: r.try_get("tracked_by_passkey").map_err(db_err)?,
            });
        }
        Ok(out)
    }

    pub async fn legacy_untracked_redemption_counts(&self) -> Result<(i64, i64), ControlError> {
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        sqlx::raw_sql("SET TRANSACTION READ ONLY")
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;
        let row = sqlx::query(
            "SELECT
                COALESCE((
                    SELECT SUM(GREATEST(p.use_count - (
                        SELECT COUNT(*) FROM passkey_redemptions r WHERE r.key_id = p.key_id
                    ), 0))::BIGINT
                    FROM passkeys p
                ), 0) AS untracked_uses,
                (
                    SELECT COUNT(*)::BIGINT
                    FROM devices d
                    WHERE d.revoked_at_unix_secs IS NULL
                      AND NOT EXISTS (
                          SELECT 1 FROM passkey_redemptions r WHERE r.peer_id = d.peer_id
                      )
                ) AS untracked_active_devices",
        )
        .fetch_one(&mut *tx)
        .await
        .map_err(db_err)?;
        tx.commit().await.map_err(db_err)?;
        let untracked_uses: i64 = row.try_get("untracked_uses").map_err(db_err)?;
        let untracked_active_devices: i64 =
            row.try_get("untracked_active_devices").map_err(db_err)?;
        Ok((untracked_uses, untracked_active_devices))
    }

    pub async fn revoke_device(
        &self,
        target: PeerId,
        authority_key: &DeviceKey,
        now: u64,
    ) -> Result<u64, ControlError> {
        let now_i64 = i64_from_u64(now)?;
        let peer_bytes = vec![target.0.to_vec()];
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        // Lock affected rooms before updating devices to match rooms -> devices lock order.
        let mut rooms = lock_affected_rooms_tx(&mut tx, &peer_bytes, &[]).await?;
        let updated = sqlx::query(
            "UPDATE devices
             SET revoked_at_unix_secs = COALESCE(revoked_at_unix_secs, GREATEST($2, registered_at_unix_secs))
             WHERE peer_id = $1",
        )
        .bind(&target.0[..])
        .bind(now_i64)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
        if updated.rows_affected() == 0 {
            return Err(ControlError::not_found("device not found"));
        }
        sqlx::query("DELETE FROM nat_candidate_leases WHERE peer_id = $1")
            .bind(&target.0[..])
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;
        let locked_nids: Vec<Vec<u8>> = rooms.iter().map(|r| r.network_id.to_vec()).collect();
        let late_rooms = lock_affected_rooms_tx(&mut tx, &peer_bytes, &locked_nids).await?;
        rooms.extend(late_rooms);
        rooms.sort_by_key(|r| r.network_id);

        let mut snapshots_bumped = 0u64;
        for room in rooms {
            if revoke_room_peers_tx(
                &mut tx,
                room.network_id,
                (room.snapshot_version, room.ttl_secs, room.grace_secs),
                &peer_bytes,
                authority_key,
                now,
                now_i64,
            )
            .await?
            {
                snapshots_bumped += 1;
            }
        }
        tx.commit().await.map_err(db_err)?;
        Ok(snapshots_bumped)
    }

    pub async fn list_rooms(&self, caller: PeerId) -> Result<Vec<RoomSummaryDto>, ControlError> {
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        sqlx::raw_sql("SET TRANSACTION READ ONLY")
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;
        sqlx::query("SELECT 1 FROM devices WHERE peer_id = $1 AND revoked_at_unix_secs IS NULL")
            .bind(&caller.0[..])
            .fetch_optional(&mut *tx)
            .await
            .map_err(db_err)?
            .ok_or_else(|| ControlError::forbidden("device is not active"))?;
        let rows = sqlx::query(
            "SELECT r.network_id, r.room_name, m.role, m.virtual_ip, r.snapshot_version
             FROM rooms r
             JOIN room_members m ON m.network_id = r.network_id
             WHERE m.peer_id = $1 AND m.revoked_at_unix_secs IS NULL
             ORDER BY r.network_id",
        )
        .bind(&caller.0[..])
        .fetch_all(&mut *tx)
        .await
        .map_err(db_err)?;
        tx.commit().await.map_err(db_err)?;
        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            let nid: Vec<u8> = r.try_get("network_id").map_err(db_err)?;
            let vip: Vec<u8> = r.try_get("virtual_ip").map_err(db_err)?;
            out.push(RoomSummaryDto {
                network_id: hex::encode(nid),
                room_name: r.try_get("room_name").map_err(db_err)?,
                role: r.try_get("role").map_err(db_err)?,
                virtual_ip: format_virtual_ip(&vip)?.to_string(),
                snapshot_version: u64_from_i64(r.try_get("snapshot_version").map_err(db_err)?)?,
            });
        }
        Ok(out)
    }

    pub async fn leave_room(
        &self,
        caller: PeerId,
        network_id: [u8; 16],
        authority_key: &DeviceKey,
        now: u64,
    ) -> Result<Option<SnapshotEnvelopeDto>, ControlError> {
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        let room_meta = lock_room_and_check_member_tx(&mut tx, network_id, caller).await?;
        if caller == room_meta.owner_peer_id {
            let others: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM room_members
                 WHERE network_id = $1 AND peer_id <> $2 AND revoked_at_unix_secs IS NULL",
            )
            .bind(&network_id[..])
            .bind(&caller.0[..])
            .fetch_one(&mut *tx)
            .await
            .map_err(db_err)?;
            if others > 0 {
                return Err(ControlError::new(
                    ErrorCode::Busy,
                    StatusCode::CONFLICT,
                    "room owner cannot leave while other active members remain",
                ));
            }
            sqlx::query("DELETE FROM rooms WHERE network_id = $1")
                .bind(&network_id[..])
                .execute(&mut *tx)
                .await
                .map_err(db_err)?;
            tx.commit().await.map_err(db_err)?;
            return Ok(None);
        }
        for sql in [
            "DELETE FROM room_members WHERE network_id = $1 AND peer_id = $2",
            "DELETE FROM room_file_grants WHERE network_id = $1 AND target_peer_id = $2",
        ] {
            sqlx::query(sql)
                .bind(&network_id[..])
                .bind(&caller.0[..])
                .execute(&mut *tx)
                .await
                .map_err(db_err)?;
        }
        sqlx::query("DELETE FROM nat_candidate_leases WHERE network_id = $1 AND peer_id = $2")
            .bind(&network_id[..])
            .bind(&caller.0[..])
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;
        sqlx::query(
            "DELETE FROM room_acl_rules WHERE network_id = $1 AND allow_network AND (src_peer_id = $2 OR dst_peer_id = $2)",
        )
        .bind(&network_id[..])
        .bind(&caller.0[..])
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
        let members = load_active_members_tx(&mut tx, network_id).await?;
        let next_ver = room_meta.snapshot_version + 1;
        let (subnet_str, denied) = load_room_subnet_and_denied_tx(&mut tx, network_id).await?;
        let published = mint_and_verify_snapshot(
            authority_key,
            network_id,
            (room_meta.snapshot_version, next_ver),
            now,
            (room_meta.ttl_secs, room_meta.grace_secs),
            &subnet_str,
            &denied,
            members,
        )?;
        advance_room_version_tx(&mut tx, network_id, room_meta.snapshot_version, next_ver).await?;
        insert_snapshot_tx(&mut tx, &published).await?;
        tx.commit().await.map_err(db_err)?;
        Ok(Some(SnapshotEnvelopeDto::from_published(
            &published,
            authority_key.peer_id(),
        )))
    }

    pub(crate) async fn remove_expired_rooms(
        &self,
        cutoff: u64,
    ) -> Result<Vec<[u8; 16]>, ControlError> {
        let ids: Vec<Vec<u8>> = sqlx::query_scalar(
            "DELETE FROM rooms r USING room_snapshots s
             WHERE s.network_id=r.network_id AND s.version=r.snapshot_version
             AND (s.issued_at_unix_secs + r.snapshot_ttl_secs + r.offline_grace_secs) <= $1
             RETURNING r.network_id",
        )
        .bind(i64_from_u64(cutoff)?)
        .fetch_all(&self.pool)
        .await
        .map_err(db_err)?;
        ids.into_iter()
            .map(|id| {
                id.try_into()
                    .map_err(|_| ControlError::internal("invalid network id"))
            })
            .collect()
    }

    pub async fn delete_room(
        &self,
        caller: PeerId,
        network_id: [u8; 16],
    ) -> Result<(), ControlError> {
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        let room_meta = lock_room_and_check_member_tx(&mut tx, network_id, caller).await?;
        if room_meta.owner_peer_id != caller {
            return Err(ControlError::forbidden("room owner privilege required"));
        }
        sqlx::query("DELETE FROM rooms WHERE network_id = $1")
            .bind(&network_id[..])
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;
        tx.commit().await.map_err(db_err)?;
        Ok(())
    }

    pub async fn rotate_room_code(
        &self,
        caller: PeerId,
        network_id: [u8; 16],
        hmac_secret: &[u8; 32],
        now: u64,
    ) -> Result<RotateRoomCodeResponse, ControlError> {
        let expires = now.checked_add(DEFAULT_ROOM_CODE_TTL_SECS).ok_or_else(|| {
            ControlError::bad_request(ErrorCode::InvalidFrame, "timestamp overflow")
        })?;
        let expires_i64 = i64_from_u64(expires)?;
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        let room_meta = lock_room_and_check_member_tx(&mut tx, network_id, caller).await?;
        if room_meta.owner_peer_id != caller {
            return Err(ControlError::forbidden("room owner privilege required"));
        }
        sqlx::query(
            "UPDATE rooms SET room_code_mac = NULL, room_code_expires_at_unix_secs = $2 WHERE network_id = $1",
        )
        .bind(&network_id[..])
        .bind(expires_i64)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
        let mut found_code = None;
        for _ in 0..MAX_ROOM_CODE_ATTEMPTS {
            let candidate = RedactedRoomCode::generate()?;
            let mac = compute_room_code_mac(hmac_secret, &candidate);
            if sqlx::query_scalar::<_, bool>("SELECT try_assign_room_code($1,$2,$3)")
                .bind(&network_id[..])
                .bind(&mac[..])
                .bind(i64_from_u64(now)?)
                .fetch_one(&mut *tx)
                .await
                .map_err(db_err)?
            {
                found_code = Some(candidate);
                break;
            }
        }
        let code = found_code.ok_or_else(|| {
            ControlError::busy(
                StatusCode::SERVICE_UNAVAILABLE,
                "room code allocation saturated",
            )
        })?;
        tx.commit().await.map_err(db_err)?;
        Ok(RotateRoomCodeResponse {
            room_code: code.expose_once().to_owned(),
            room_code_expires_at_unix_secs: expires,
        })
    }

    pub async fn delete_acl_rule(
        &self,
        caller: PeerId,
        network_id: [u8; 16],
        req: DeleteAclRuleRequest,
        authority_key: &DeviceKey,
        now: u64,
    ) -> Result<(), ControlError> {
        let src = parse_peer_id(&req.src_peer_id)?;
        let dst = parse_peer_id(&req.dst_peer_id)?;
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        let room_meta = lock_room_and_check_member_tx(&mut tx, network_id, caller).await?;
        if room_meta.owner_peer_id != caller {
            return Err(ControlError::forbidden("room owner privilege required"));
        }
        let (subnet_str, prev_denied) = load_room_subnet_and_denied_tx(&mut tx, network_id).await?;
        sqlx::query(
            "DELETE FROM room_acl_rules WHERE network_id = $1 AND src_peer_id = $2 AND dst_peer_id = $3",
        )
        .bind(&network_id[..])
        .bind(&src.0[..])
        .bind(&dst.0[..])
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
        let (_, new_denied) = load_room_subnet_and_denied_tx(&mut tx, network_id).await?;
        if new_denied != prev_denied {
            let members = load_active_members_tx(&mut tx, network_id).await?;
            let next_ver = room_meta
                .snapshot_version
                .checked_add(1)
                .ok_or_else(|| ControlError::internal("snapshot version overflow"))?;
            let published = mint_and_verify_snapshot(
                authority_key,
                network_id,
                (room_meta.snapshot_version, next_ver),
                now,
                (room_meta.ttl_secs, room_meta.grace_secs),
                &subnet_str,
                &new_denied,
                members,
            )?;
            advance_room_version_tx(&mut tx, network_id, room_meta.snapshot_version, next_ver)
                .await?;
            insert_snapshot_tx(&mut tx, &published).await?;
        }
        tx.commit().await.map_err(db_err)?;
        Ok(())
    }

    pub async fn list_file_grants(
        &self,
        caller: PeerId,
        network_id: [u8; 16],
    ) -> Result<Vec<FileGrantEntryDto>, ControlError> {
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        sqlx::raw_sql("SET TRANSACTION READ ONLY")
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;
        let _ = check_room_member_ro_tx(&mut tx, network_id, caller).await?;
        let rows = sqlx::query(
            "SELECT target_peer_id, allow_files, expires_at_unix_secs
             FROM room_file_grants
             WHERE network_id = $1
             ORDER BY target_peer_id",
        )
        .bind(&network_id[..])
        .fetch_all(&mut *tx)
        .await
        .map_err(db_err)?;
        tx.commit().await.map_err(db_err)?;
        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            let tid: Vec<u8> = r.try_get("target_peer_id").map_err(db_err)?;
            let exp: Option<i64> = r.try_get("expires_at_unix_secs").map_err(db_err)?;
            out.push(FileGrantEntryDto {
                target_peer_id: hex::encode(tid),
                allow_files: r.try_get("allow_files").map_err(db_err)?,
                expires_at_unix_secs: exp.map(u64_from_i64).transpose()?,
            });
        }
        Ok(out)
    }

    pub async fn heartbeat_relay(
        &self,
        relay_id: &str,
        req: RelayHeartbeatRequest,
        now: u64,
    ) -> Result<RelayDirectoryEntry, ControlError> {
        if req.lease_ttl_secs == 0 || req.lease_ttl_secs > 86_400 {
            return Err(ControlError::bad_request(
                ErrorCode::InvalidFrame,
                "lease_ttl_secs must be in 1..=86400",
            ));
        }
        let expires = now.checked_add(req.lease_ttl_secs).ok_or_else(|| {
            ControlError::bad_request(ErrorCode::InvalidFrame, "timestamp overflow")
        })?;
        let expires_i64 = i64_from_u64(expires)?;
        let row = sqlx::query(
            "UPDATE relay_nodes
             SET healthy = $2, lease_expires_at_unix_secs = $3
             WHERE relay_id = $1
             RETURNING relay_id, region, peer_id, udp_endpoint, tcp_endpoint, capacity_mbps, healthy, lease_expires_at_unix_secs",
        )
        .bind(relay_id)
        .bind(req.healthy)
        .bind(expires_i64)
        .fetch_optional(&self.pool)
        .await
        .map_err(db_err)?
        .ok_or_else(|| ControlError::not_found("relay not found"))?;
        let pid: Vec<u8> = row.try_get("peer_id").map_err(db_err)?;
        Ok(RelayDirectoryEntry {
            relay_id: row.try_get("relay_id").map_err(db_err)?,
            region: row.try_get("region").map_err(db_err)?,
            peer_id: hex::encode(pid),
            udp_endpoint: row.try_get("udp_endpoint").map_err(db_err)?,
            tcp_endpoint: row.try_get("tcp_endpoint").map_err(db_err)?,
            capacity_mbps: row.try_get("capacity_mbps").map_err(db_err)?,
            healthy: row.try_get("healthy").map_err(db_err)?,
            lease_expires_at_unix_secs: u64_from_i64(
                row.try_get("lease_expires_at_unix_secs").map_err(db_err)?,
            )?,
        })
    }

    #[expect(clippy::too_many_arguments)]
    pub async fn create_passkey(
        &self,
        caller: Option<PeerId>,
        network_id: Option<[u8; 16]>,
        req: CreatePasskeyRequest,
        control_url: &str,
        authority_peer_id: PeerId,
        hmac_secret: &[u8; 32],
        now: u64,
    ) -> Result<CreatePasskeyResponse, ControlError> {
        if network_id.is_some() || caller.is_some() {
            return Err(ControlError::forbidden(
                "passkeys are issued exclusively by ara-control for server enrollment",
            ));
        }
        let (label, expires_at, max_uses) = validate_passkey_create_req(&req, now)?;
        let kind = PasskeyKind::Enrollment;
        let key_id = random_bytes::<PASSKEY_KEY_ID_LEN>()?;
        let secret = random_bytes::<PASSKEY_SECRET_LEN>()?;
        let secret_mac = compute_passkey_mac(hmac_secret, &secret);
        let resp = build_created_passkey_response(
            kind,
            network_id,
            key_id,
            secret,
            label.clone(),
            expires_at,
            max_uses,
            now,
            control_url,
            authority_peer_id,
        )?;
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        if let Some(nid) = network_id {
            let caller =
                caller.ok_or_else(|| ControlError::forbidden("room owner privilege required"))?;
            let meta = lock_room_and_check_member_tx(&mut tx, nid, caller).await?;
            if meta.owner_peer_id != caller {
                return Err(ControlError::forbidden("room owner privilege required"));
            }
        }
        let count: i64 = if let Some(nid) = network_id {
            sqlx::query_scalar("SELECT COUNT(*) FROM passkeys WHERE network_id = $1")
                .bind(&nid[..])
                .fetch_one(&mut *tx)
                .await
                .map_err(db_err)?
        } else {
            sqlx::query_scalar("SELECT COUNT(*) FROM passkeys WHERE network_id IS NULL")
                .fetch_one(&mut *tx)
                .await
                .map_err(db_err)?
        };
        if count as usize >= MAX_PASSKEYS_PER_SCOPE {
            return Err(ControlError::busy(
                StatusCode::TOO_MANY_REQUESTS,
                "passkey limit reached",
            ));
        }
        sqlx::query(
            "INSERT INTO passkeys
             (key_id, kind, network_id, created_by_peer_id, label, secret_mac, expires_at_unix_secs, max_uses, use_count, created_at_unix_secs)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, 0, $9)",
        )
        .bind(&key_id[..])
        .bind(if network_id.is_some() {
            "room"
        } else {
            "enrollment"
        })
        .bind(network_id.as_ref().map(|n| &n[..]))
        .bind(caller.as_ref().map(|p| &p.0[..]))
        .bind(&label)
        .bind(&secret_mac[..])
        .bind(expires_at.map(i64_from_u64).transpose()?)
        .bind(max_uses.map(|m| m as i32))
        .bind(i64_from_u64(now)?)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
        tx.commit().await.map_err(db_err)?;
        Ok(resp)
    }

    pub async fn list_passkeys(
        &self,
        caller: Option<PeerId>,
        network_id: Option<[u8; 16]>,
    ) -> Result<Vec<PasskeySummaryDto>, ControlError> {
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        sqlx::raw_sql("SET TRANSACTION READ ONLY")
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;
        if let Some(nid) = network_id {
            let caller =
                caller.ok_or_else(|| ControlError::forbidden("room owner privilege required"))?;
            let meta = check_room_member_ro_tx(&mut tx, nid, caller).await?;
            if meta.owner_peer_id != caller {
                return Err(ControlError::forbidden("room owner privilege required"));
            }
        }
        let rows = if let Some(nid) = network_id {
            sqlx::query(
                "SELECT key_id, kind, network_id, label, expires_at_unix_secs, max_uses, use_count, created_at_unix_secs, revoked_at_unix_secs
                 FROM passkeys WHERE network_id = $1
                 ORDER BY created_at_unix_secs DESC, key_id ASC",
            )
            .bind(&nid[..])
            .fetch_all(&mut *tx)
            .await
            .map_err(db_err)?
        } else {
            sqlx::query(
                "SELECT key_id, kind, network_id, label, expires_at_unix_secs, max_uses, use_count, created_at_unix_secs, revoked_at_unix_secs
                 FROM passkeys WHERE network_id IS NULL
                 ORDER BY created_at_unix_secs DESC, key_id ASC",
            )
            .fetch_all(&mut *tx)
            .await
            .map_err(db_err)?
        };
        tx.commit().await.map_err(db_err)?;
        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            let kid: Vec<u8> = r.try_get("key_id").map_err(db_err)?;
            let nid: Option<Vec<u8>> = r.try_get("network_id").map_err(db_err)?;
            let exp: Option<i64> = r.try_get("expires_at_unix_secs").map_err(db_err)?;
            let max_u: Option<i32> = r.try_get("max_uses").map_err(db_err)?;
            let use_c: i32 = r.try_get("use_count").map_err(db_err)?;
            let rev: Option<i64> = r.try_get("revoked_at_unix_secs").map_err(db_err)?;
            out.push(PasskeySummaryDto {
                key_id: hex::encode(kid),
                kind: r.try_get("kind").map_err(db_err)?,
                network_id: nid.map(hex::encode),
                label: r.try_get("label").map_err(db_err)?,
                expires_at_unix_secs: exp.map(u64_from_i64).transpose()?,
                max_uses: max_u.map(|m| m as u32),
                use_count: use_c.max(0) as u32,
                created_at_unix_secs: u64_from_i64(
                    r.try_get("created_at_unix_secs").map_err(db_err)?,
                )?,
                revoked_at_unix_secs: rev.map(u64_from_i64).transpose()?,
            });
        }
        Ok(out)
    }

    pub async fn revoke_passkey(
        &self,
        caller: Option<PeerId>,
        network_id: Option<[u8; 16]>,
        key_id: [u8; PASSKEY_KEY_ID_LEN],
        authority_key: &DeviceKey,
        now: u64,
    ) -> Result<RevokePasskeyOutcome, ControlError> {
        let now_i64 = i64_from_u64(now)?;
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        if let Some(nid) = network_id {
            let caller =
                caller.ok_or_else(|| ControlError::forbidden("room owner privilege required"))?;
            let meta = lock_room_and_check_member_tx(&mut tx, nid, caller).await?;
            if meta.owner_peer_id != caller {
                return Err(ControlError::forbidden("room owner privilege required"));
            }
            let pk_row = sqlx::query(
                "UPDATE passkeys SET revoked_at_unix_secs = COALESCE(revoked_at_unix_secs, $3)
                 WHERE key_id = $1 AND network_id = $2
                 RETURNING use_count",
            )
            .bind(&key_id[..])
            .bind(&nid[..])
            .bind(now_i64)
            .fetch_optional(&mut *tx)
            .await
            .map_err(db_err)?
            .ok_or_else(|| ControlError::not_found("passkey not found"))?;
            let use_count: i32 = pk_row.try_get("use_count").map_err(db_err)?;
            let mut revoked_peers = load_passkey_redemptions_tx(&mut tx, key_id).await?;
            let untracked_redemptions = u32::try_from(use_count.max(0))
                .unwrap_or(u32::MAX)
                .saturating_sub(revoked_peers.len() as u32);
            revoked_peers.retain(|p| *p != meta.owner_peer_id);
            let snapshots_bumped = if revoked_peers.is_empty() {
                0
            } else {
                let peer_bytes: Vec<Vec<u8>> = revoked_peers.iter().map(|p| p.0.to_vec()).collect();
                let bumped = revoke_room_peers_tx(
                    &mut tx,
                    nid,
                    (meta.snapshot_version, meta.ttl_secs, meta.grace_secs),
                    &peer_bytes,
                    authority_key,
                    now,
                    now_i64,
                )
                .await?;
                u64::from(bumped)
            };
            tx.commit().await.map_err(db_err)?;
            return Ok(RevokePasskeyOutcome {
                revoked_peers,
                snapshots_bumped,
                untracked_redemptions,
            });
        }

        let pk_row = sqlx::query(
            "UPDATE passkeys SET revoked_at_unix_secs = COALESCE(revoked_at_unix_secs, $2)
             WHERE key_id = $1 AND network_id IS NULL
             RETURNING use_count",
        )
        .bind(&key_id[..])
        .bind(now_i64)
        .fetch_optional(&mut *tx)
        .await
        .map_err(db_err)?
        .ok_or_else(|| ControlError::not_found("passkey not found"))?;
        let use_count: i32 = pk_row.try_get("use_count").map_err(db_err)?;

        let revoked_peers = load_passkey_redemptions_tx(&mut tx, key_id).await?;
        let untracked_redemptions = u32::try_from(use_count.max(0))
            .unwrap_or(u32::MAX)
            .saturating_sub(revoked_peers.len() as u32);
        let mut snapshots_bumped = 0u64;
        if !revoked_peers.is_empty() {
            let peer_bytes: Vec<Vec<u8>> = revoked_peers.iter().map(|p| p.0.to_vec()).collect();
            // Lock affected rooms before updating devices to match rooms -> devices lock order.
            let mut rooms = lock_affected_rooms_tx(&mut tx, &peer_bytes, &[]).await?;
            sqlx::query(
                "UPDATE devices
                 SET revoked_at_unix_secs = COALESCE(revoked_at_unix_secs, GREATEST($2, registered_at_unix_secs))
                 WHERE peer_id = ANY($1)",
            )
            .bind(&peer_bytes)
            .bind(now_i64)
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;
            sqlx::query("DELETE FROM nat_candidate_leases WHERE peer_id = ANY($1)")
                .bind(&peer_bytes)
                .execute(&mut *tx)
                .await
                .map_err(db_err)?;

            let locked_nids: Vec<Vec<u8>> = rooms.iter().map(|r| r.network_id.to_vec()).collect();
            let late_rooms = lock_affected_rooms_tx(&mut tx, &peer_bytes, &locked_nids).await?;
            rooms.extend(late_rooms);
            rooms.sort_by_key(|r| r.network_id);

            for room in rooms {
                if revoke_room_peers_tx(
                    &mut tx,
                    room.network_id,
                    (room.snapshot_version, room.ttl_secs, room.grace_secs),
                    &peer_bytes,
                    authority_key,
                    now,
                    now_i64,
                )
                .await?
                {
                    snapshots_bumped += 1;
                }
            }
        }
        tx.commit().await.map_err(db_err)?;
        Ok(RevokePasskeyOutcome {
            revoked_peers,
            snapshots_bumped,
            untracked_redemptions,
        })
    }

    #[expect(clippy::too_many_arguments)]
    pub async fn redeem_passkey_with_policy(
        &self,
        peer_id: PeerId,
        display_name: &str,
        presented_token: Option<&[u8]>,
        secret: &[u8],
        authority_key: &DeviceKey,
        hmac_secret: &[u8; 32],
        restrict_new_device_to_enrollment: bool,
        now: u64,
    ) -> Result<RedeemPasskeyResponse, ControlError> {
        validate_peer_public_key(peer_id, authority_key.peer_id())?;
        let display_name = validate_display_name(display_name)?.to_owned();
        let now_i64 = i64_from_u64(now)?;
        let mac = compute_passkey_mac(hmac_secret, secret);

        let mut tx = self.pool.begin().await.map_err(db_err)?;
        claim_role(&mut tx, peer_id, "device").await?;
        let pk_row = sqlx::query(
            "SELECT key_id, kind, network_id, expires_at_unix_secs, max_uses, use_count, revoked_at_unix_secs
             FROM passkeys WHERE secret_mac = $1 FOR UPDATE",
        )
        .bind(&mac[..])
        .fetch_optional(&mut *tx)
        .await
        .map_err(db_err)?
        .ok_or_else(|| ControlError::unauthenticated("invalid passkey"))?;

        let key_id: Vec<u8> = pk_row.try_get("key_id").map_err(db_err)?;
        let kind: String = pk_row.try_get("kind").map_err(db_err)?;
        let net_opt: Option<Vec<u8>> = pk_row.try_get("network_id").map_err(db_err)?;
        let exp: Option<i64> = pk_row.try_get("expires_at_unix_secs").map_err(db_err)?;
        let max_uses: Option<i32> = pk_row.try_get("max_uses").map_err(db_err)?;
        let use_count: i32 = pk_row.try_get("use_count").map_err(db_err)?;
        let revoked: Option<i64> = pk_row.try_get("revoked_at_unix_secs").map_err(db_err)?;
        if revoked.is_some() {
            return Err(ControlError::forbidden("passkey has been revoked"));
        }
        if exp.is_some_and(|e| e <= now_i64) {
            return Err(ControlError::expired("passkey has expired"));
        }
        if max_uses.is_some_and(|m| use_count >= m) {
            return Err(ControlError::forbidden("passkey usage limit reached"));
        }

        let existing_dev = sqlx::query(
            "SELECT credential_nonce, registered_at_unix_secs, revoked_at_unix_secs
             FROM devices WHERE peer_id = $1 FOR UPDATE",
        )
        .bind(&peer_id.0[..])
        .fetch_optional(&mut *tx)
        .await
        .map_err(db_err)?;

        let (nonce, reg_at) = if let Some(row) = existing_dev {
            let dev_rev: Option<i64> = row.try_get("revoked_at_unix_secs").map_err(db_err)?;
            if dev_rev.is_some() {
                return Err(ControlError::forbidden("device identity is revoked"));
            }
            let nonce_vec: Vec<u8> = row.try_get("credential_nonce").map_err(db_err)?;
            let nonce: [u8; 16] = nonce_vec
                .try_into()
                .map_err(|_| ControlError::internal("corrupt credential_nonce"))?;
            let Some(tag) = presented_token else {
                return Err(ControlError::forbidden(
                    "peer_id already registered; valid bearer token required",
                ));
            };
            verify_device_token(hmac_secret, peer_id, &nonce, tag)?;
            sqlx::query("UPDATE devices SET display_name = $2 WHERE peer_id = $1")
                .bind(&peer_id.0[..])
                .bind(&display_name)
                .execute(&mut *tx)
                .await
                .map_err(db_err)?;
            (
                nonce,
                u64_from_i64(row.try_get("registered_at_unix_secs").map_err(db_err)?)?,
            )
        } else {
            if restrict_new_device_to_enrollment && kind != "enrollment" {
                return Err(ControlError::forbidden(
                    "enrollment passkey required to register new device",
                ));
            }
            let nonce = random_bytes::<16>()?;
            sqlx::query(
                "INSERT INTO devices (peer_id, credential_nonce, display_name, registered_at_unix_secs)
                 VALUES ($1, $2, $3, $4)",
            )
            .bind(&peer_id.0[..])
            .bind(&nonce[..])
            .bind(&display_name)
            .bind(now_i64)
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;
            (nonce, now)
        };

        let room_resp = if kind == "room" {
            let net_vec = net_opt.ok_or_else(|| ControlError::internal("corrupt room passkey"))?;
            let network_id: [u8; 16] = net_vec
                .try_into()
                .map_err(|_| ControlError::internal("corrupt network_id"))?;
            let room_row = sqlx::query(
                "SELECT room_name, subnet_cidr::text AS subnet_cidr, next_host_offset,
                        snapshot_version, snapshot_ttl_secs, offline_grace_secs
                 FROM rooms WHERE network_id = $1 FOR UPDATE",
            )
            .bind(&network_id[..])
            .fetch_optional(&mut *tx)
            .await
            .map_err(db_err)?
            .ok_or_else(|| ControlError::not_found("room no longer exists"))?;
            let room_name: String = room_row.try_get("room_name").map_err(db_err)?;
            let subnet_str: String = room_row.try_get("subnet_cidr").map_err(db_err)?;
            let subnet = IpNet::from_str(&subnet_str)
                .map_err(|_| ControlError::internal("corrupt room subnet_cidr"))?;
            let next_host_offset =
                u64_from_i64(room_row.try_get("next_host_offset").map_err(db_err)?)?;
            let prev_version = u64_from_i64(room_row.try_get("snapshot_version").map_err(db_err)?)?;
            let ttl_secs = u64_from_i64(room_row.try_get("snapshot_ttl_secs").map_err(db_err)?)?;
            let grace_secs = u64_from_i64(room_row.try_get("offline_grace_secs").map_err(db_err)?)?;

            let existing_m = sqlx::query(
                "SELECT virtual_ip, revoked_at_unix_secs FROM room_members WHERE network_id = $1 AND peer_id = $2",
            )
            .bind(&network_id[..])
            .bind(&peer_id.0[..])
            .fetch_optional(&mut *tx)
            .await
            .map_err(db_err)?;
            if let Some(m) = existing_m {
                let rev: Option<i64> = m.try_get("revoked_at_unix_secs").map_err(db_err)?;
                if rev.is_some() {
                    return Err(ControlError::forbidden("member has been revoked from room"));
                }
                let vip: Vec<u8> = m.try_get("virtual_ip").map_err(db_err)?;
                let vip_str = format_virtual_ip(&vip)?.to_string();
                let latest = load_snapshot_tx(&mut tx, network_id, prev_version).await?;
                let current = refresh_if_stale_tx(
                    &mut tx,
                    latest,
                    authority_key,
                    (ttl_secs, grace_secs),
                    now,
                )
                .await?;
                Some(JoinRoomResponse {
                    network_id: hex::encode(network_id),
                    room_name,
                    virtual_ip: vip_str,
                    snapshot: SnapshotEnvelopeDto::from_published(
                        &current,
                        authority_key.peer_id(),
                    ),
                })
            } else {
                let occupied_rows =
                    sqlx::query("SELECT virtual_ip FROM room_members WHERE network_id = $1")
                        .bind(&network_id[..])
                        .fetch_all(&mut *tx)
                        .await
                        .map_err(db_err)?;
                let mut occupied = HashSet::with_capacity(occupied_rows.len());
                for r in occupied_rows {
                    let ip: Vec<u8> = r.try_get("virtual_ip").map_err(db_err)?;
                    occupied.insert(ip);
                }
                let (assigned_ip, updated_offset) =
                    allocate_virtual_ip(subnet, next_host_offset, &occupied)?;
                let assigned_ip_str = format_virtual_ip(&assigned_ip)?.to_string();
                sqlx::query(
                    "INSERT INTO room_members (network_id, peer_id, role, virtual_ip, allow_files, joined_at_unix_secs)
                     VALUES ($1, $2, 'member', $3, FALSE, $4)",
                )
                .bind(&network_id[..])
                .bind(&peer_id.0[..])
                .bind(&assigned_ip)
                .bind(now_i64)
                .execute(&mut *tx)
                .await
                .map_err(db_err)?;
                let members = load_active_members_tx(&mut tx, network_id).await?;
                let next_ver = prev_version + 1;
                let (subnet_str, denied) =
                    load_room_subnet_and_denied_tx(&mut tx, network_id).await?;
                let published = mint_and_verify_snapshot(
                    authority_key,
                    network_id,
                    (prev_version, next_ver),
                    now,
                    (ttl_secs, grace_secs),
                    &subnet_str,
                    &denied,
                    members,
                )?;
                let updated = sqlx::query(
                    "UPDATE rooms SET next_host_offset = $2, snapshot_version = $3
                     WHERE network_id = $1 AND snapshot_version = $4",
                )
                .bind(&network_id[..])
                .bind(i64_from_u64(updated_offset)?)
                .bind(i64_from_u64(next_ver)?)
                .bind(i64_from_u64(prev_version)?)
                .execute(&mut *tx)
                .await
                .map_err(db_err)?;
                if updated.rows_affected() != 1 {
                    return Err(ControlError::rollback(
                        "concurrent snapshot version conflict",
                    ));
                }
                insert_snapshot_tx(&mut tx, &published).await?;
                Some(JoinRoomResponse {
                    network_id: hex::encode(network_id),
                    room_name,
                    virtual_ip: assigned_ip_str,
                    snapshot: SnapshotEnvelopeDto::from_published(
                        &published,
                        authority_key.peer_id(),
                    ),
                })
            }
        } else {
            None
        };

        sqlx::query("UPDATE passkeys SET use_count = use_count + 1 WHERE key_id = $1")
            .bind(&key_id[..])
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;
        record_passkey_redemption_tx(&mut tx, &key_id, peer_id, now_i64).await?;
        tx.commit().await.map_err(db_err)?;

        let token = compute_device_token(hmac_secret, peer_id, &nonce);
        Ok(RedeemPasskeyResponse {
            kind,
            peer_id: hex::encode(peer_id.0),
            auth_token: Some(hex::encode(token)),
            authority_peer_id: hex::encode(authority_key.peer_id().0),
            registered_at_unix_secs: reg_at,
            room: room_resp,
        })
    }
}

struct LockedRoomMeta {
    owner_peer_id: PeerId,
    snapshot_version: u64,
    ttl_secs: u64,
    grace_secs: u64,
}

struct LockedRoomSnapshot {
    network_id: [u8; 16],
    snapshot_version: u64,
    ttl_secs: u64,
    grace_secs: u64,
}

async fn record_passkey_redemption_tx(
    conn: &mut PgConnection,
    key_id: &[u8],
    peer_id: PeerId,
    now_i64: i64,
) -> Result<(), ControlError> {
    sqlx::query(
        "INSERT INTO passkey_redemptions (key_id, peer_id, redeemed_at_unix_secs)
         VALUES ($1, $2, $3)
         ON CONFLICT (key_id, peer_id) DO NOTHING",
    )
    .bind(key_id)
    .bind(&peer_id.0[..])
    .bind(now_i64)
    .execute(&mut *conn)
    .await
    .map_err(db_err)?;
    Ok(())
}

async fn load_passkey_redemptions_tx(
    conn: &mut PgConnection,
    key_id: [u8; PASSKEY_KEY_ID_LEN],
) -> Result<Vec<PeerId>, ControlError> {
    let rows = sqlx::query(
        "SELECT peer_id FROM passkey_redemptions WHERE key_id = $1 ORDER BY peer_id ASC",
    )
    .bind(&key_id[..])
    .fetch_all(&mut *conn)
    .await
    .map_err(db_err)?;
    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        let pid_vec: Vec<u8> = row.try_get("peer_id").map_err(db_err)?;
        let peer_id = PeerId(
            pid_vec
                .try_into()
                .map_err(|_| ControlError::internal("corrupt redemption peer_id"))?,
        );
        out.push(peer_id);
    }
    Ok(out)
}

async fn lock_affected_rooms_tx(
    conn: &mut PgConnection,
    peer_bytes: &[Vec<u8>],
    exclude_nids: &[Vec<u8>],
) -> Result<Vec<LockedRoomSnapshot>, ControlError> {
    let rows = if exclude_nids.is_empty() {
        sqlx::query(
            "SELECT r.network_id, r.snapshot_version, r.snapshot_ttl_secs, r.offline_grace_secs
             FROM rooms r
             WHERE EXISTS (
                 SELECT 1 FROM room_members m
                 WHERE m.network_id = r.network_id
                   AND m.peer_id = ANY($1)
                   AND m.revoked_at_unix_secs IS NULL
             )
             ORDER BY r.network_id ASC
             FOR UPDATE",
        )
        .bind(peer_bytes)
        .fetch_all(&mut *conn)
        .await
        .map_err(db_err)?
    } else {
        sqlx::query(
            "SELECT r.network_id, r.snapshot_version, r.snapshot_ttl_secs, r.offline_grace_secs
             FROM rooms r
             WHERE EXISTS (
                 SELECT 1 FROM room_members m
                 WHERE m.network_id = r.network_id
                   AND m.peer_id = ANY($1)
                   AND m.revoked_at_unix_secs IS NULL
             )
               AND NOT (r.network_id = ANY($2))
             ORDER BY r.network_id ASC
             FOR UPDATE",
        )
        .bind(peer_bytes)
        .bind(exclude_nids)
        .fetch_all(&mut *conn)
        .await
        .map_err(db_err)?
    };
    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        let nid_vec: Vec<u8> = row.try_get("network_id").map_err(db_err)?;
        let network_id: [u8; 16] = nid_vec
            .try_into()
            .map_err(|_| ControlError::internal("corrupt network_id"))?;
        out.push(LockedRoomSnapshot {
            network_id,
            snapshot_version: u64_from_i64(row.try_get("snapshot_version").map_err(db_err)?)?,
            ttl_secs: u64_from_i64(row.try_get("snapshot_ttl_secs").map_err(db_err)?)?,
            grace_secs: u64_from_i64(row.try_get("offline_grace_secs").map_err(db_err)?)?,
        });
    }
    Ok(out)
}

async fn revoke_room_peers_tx(
    conn: &mut PgConnection,
    network_id: [u8; 16],
    (prev_ver, ttl_secs, grace_secs): (u64, u64, u64),
    peer_bytes: &[Vec<u8>],
    authority_key: &DeviceKey,
    now: u64,
    now_i64: i64,
) -> Result<bool, ControlError> {
    let updated = sqlx::query(
        "UPDATE room_members
         SET revoked_at_unix_secs = $3, allow_files = FALSE, file_grant_expires_at_unix_secs = NULL
         WHERE network_id = $1 AND peer_id = ANY($2) AND revoked_at_unix_secs IS NULL",
    )
    .bind(&network_id[..])
    .bind(peer_bytes)
    .bind(now_i64)
    .execute(&mut *conn)
    .await
    .map_err(db_err)?;
    sqlx::query("DELETE FROM nat_candidate_leases WHERE network_id = $1 AND peer_id = ANY($2)")
        .bind(&network_id[..])
        .bind(peer_bytes)
        .execute(&mut *conn)
        .await
        .map_err(db_err)?;
    if updated.rows_affected() == 0 {
        return Ok(false);
    }
    sqlx::query(
        "UPDATE room_file_grants
         SET allow_files = FALSE, expires_at_unix_secs = NULL, updated_at_unix_secs = $3
         WHERE network_id = $1 AND target_peer_id = ANY($2)",
    )
    .bind(&network_id[..])
    .bind(peer_bytes)
    .bind(now_i64)
    .execute(&mut *conn)
    .await
    .map_err(db_err)?;
    sqlx::query(
        "DELETE FROM room_acl_rules
         WHERE network_id = $1 AND (src_peer_id = ANY($2) OR dst_peer_id = ANY($2))",
    )
    .bind(&network_id[..])
    .bind(peer_bytes)
    .execute(&mut *conn)
    .await
    .map_err(db_err)?;

    let members = load_active_members_tx(&mut *conn, network_id).await?;
    let next_ver = prev_ver
        .checked_add(1)
        .ok_or_else(|| ControlError::internal("snapshot version overflow"))?;
    let (subnet_str, denied) = load_room_subnet_and_denied_tx(&mut *conn, network_id).await?;
    let published = mint_and_verify_snapshot(
        authority_key,
        network_id,
        (prev_ver, next_ver),
        now,
        (ttl_secs, grace_secs),
        &subnet_str,
        &denied,
        members,
    )?;
    advance_room_version_tx(&mut *conn, network_id, prev_ver, next_ver).await?;
    insert_snapshot_tx(&mut *conn, &published).await?;
    Ok(true)
}

async fn acquire_pg_idem_lock(
    conn: &mut PgConnection,
    operator: PeerId,
    key: &IdempotencyKey,
) -> Result<(), ControlError> {
    let lock = advisory_lock_key(operator, key);
    let acquired: bool = sqlx::query_scalar("SELECT pg_try_advisory_xact_lock($1)")
        .bind(lock)
        .fetch_one(&mut *conn)
        .await
        .map_err(db_err)?;
    if !acquired {
        return Err(ControlError::busy(
            StatusCode::SERVICE_UNAVAILABLE,
            "idempotent request already in flight",
        ));
    }
    Ok(())
}

async fn check_pg_idem(
    conn: &mut PgConnection,
    operator: PeerId,
    ctx: &IdempotentContext<'_>,
) -> Result<Option<StoredIdempotency>, ControlError> {
    let row = sqlx::query(
        "SELECT operation, scope_key, request_digest, response_status, response_body, created_at_unix_secs
         FROM control_write_idempotency
         WHERE operator_peer_id = $1 AND request_id = $2",
    )
    .bind(&operator.0[..])
    .bind(ctx.key.as_str())
    .fetch_optional(&mut *conn)
    .await
    .map_err(db_err)?;
    let Some(row) = row else {
        return Ok(None);
    };
    let digest_vec: Vec<u8> = row.try_get("request_digest").map_err(db_err)?;
    let digest: [u8; 32] = digest_vec
        .try_into()
        .map_err(|_| ControlError::internal("corrupt idempotency digest"))?;
    let status_i32: i32 = row.try_get("response_status").map_err(db_err)?;
    let status = u16::try_from(status_i32).map_err(|_| ControlError::internal("corrupt status"))?;
    let created_at_unix_secs = u64_from_i64(row.try_get("created_at_unix_secs").map_err(db_err)?)?;
    let stored = StoredIdempotency {
        operation: row.try_get("operation").map_err(db_err)?,
        scope_key: row.try_get("scope_key").map_err(db_err)?,
        request_digest: digest,
        response_status: status,
        response_body: row.try_get("response_body").map_err(db_err)?,
        created_at_unix_secs,
    };
    stored.verify_match(ctx)?;
    Ok(Some(stored))
}

async fn save_pg_idem(
    conn: &mut PgConnection,
    operator: PeerId,
    ctx: &IdempotentContext<'_>,
    status: u16,
    body: &[u8],
    now_i64: i64,
) -> Result<(), ControlError> {
    let cutoff = now_i64.saturating_sub(IDEMPOTENCY_TTL_SECS as i64);
    sqlx::query("DELETE FROM control_write_idempotency WHERE created_at_unix_secs < $1")
        .bind(cutoff)
        .execute(&mut *conn)
        .await
        .map_err(db_err)?;
    sqlx::query(
        "INSERT INTO control_write_idempotency
         (operator_peer_id, request_id, operation, scope_key, request_digest, response_status, response_body, created_at_unix_secs)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
    )
    .bind(&operator.0[..])
    .bind(ctx.key.as_str())
    .bind(ctx.operation)
    .bind(ctx.scope_key)
    .bind(&ctx.digest[..])
    .bind(i32::from(status))
    .bind(body)
    .bind(now_i64)
    .execute(&mut *conn)
    .await
    .map_err(db_err)?;
    Ok(())
}

async fn check_room_member_ro_tx(
    conn: &mut PgConnection,
    network_id: [u8; 16],
    caller: PeerId,
) -> Result<LockedRoomMeta, ControlError> {
    let row = sqlx::query(
        "SELECT owner_peer_id, snapshot_version, snapshot_ttl_secs, offline_grace_secs
         FROM rooms
         WHERE network_id = $1",
    )
    .bind(&network_id[..])
    .fetch_optional(&mut *conn)
    .await
    .map_err(db_err)?
    .ok_or_else(|| ControlError::not_found("room not found"))?;
    sqlx::query("SELECT 1 FROM devices WHERE peer_id = $1 AND revoked_at_unix_secs IS NULL")
        .bind(&caller.0[..])
        .fetch_optional(&mut *conn)
        .await
        .map_err(db_err)?
        .ok_or_else(|| ControlError::forbidden("device is not active"))?;
    let member = sqlx::query(
        "SELECT revoked_at_unix_secs FROM room_members WHERE network_id = $1 AND peer_id = $2",
    )
    .bind(&network_id[..])
    .bind(&caller.0[..])
    .fetch_optional(&mut *conn)
    .await
    .map_err(db_err)?
    .ok_or_else(|| ControlError::forbidden("caller is not a member of this room"))?;
    if member
        .try_get::<Option<i64>, _>("revoked_at_unix_secs")
        .map_err(db_err)?
        .is_some()
    {
        return Err(ControlError::forbidden("member access has been revoked"));
    }
    let owner_vec: Vec<u8> = row.try_get("owner_peer_id").map_err(db_err)?;
    let owner_peer_id = PeerId(
        owner_vec
            .try_into()
            .map_err(|_| ControlError::internal("corrupt owner_peer_id"))?,
    );
    Ok(LockedRoomMeta {
        owner_peer_id,
        snapshot_version: u64_from_i64(row.try_get("snapshot_version").map_err(db_err)?)?,
        ttl_secs: u64_from_i64(row.try_get("snapshot_ttl_secs").map_err(db_err)?)?,
        grace_secs: u64_from_i64(row.try_get("offline_grace_secs").map_err(db_err)?)?,
    })
}

async fn lock_room_and_check_member_tx(
    conn: &mut PgConnection,
    network_id: [u8; 16],
    caller: PeerId,
) -> Result<LockedRoomMeta, ControlError> {
    let row = sqlx::query(
        "SELECT owner_peer_id, snapshot_version, snapshot_ttl_secs, offline_grace_secs
         FROM rooms
         WHERE network_id = $1
         FOR UPDATE",
    )
    .bind(&network_id[..])
    .fetch_optional(&mut *conn)
    .await
    .map_err(db_err)?
    .ok_or_else(|| ControlError::not_found("room not found"))?;

    ensure_active_member_tx(&mut *conn, network_id, caller).await?;

    let owner_vec: Vec<u8> = row.try_get("owner_peer_id").map_err(db_err)?;
    let owner_peer_id = PeerId(
        owner_vec
            .try_into()
            .map_err(|_| ControlError::internal("corrupt owner_peer_id"))?,
    );
    Ok(LockedRoomMeta {
        owner_peer_id,
        snapshot_version: u64_from_i64(row.try_get("snapshot_version").map_err(db_err)?)?,
        ttl_secs: u64_from_i64(row.try_get("snapshot_ttl_secs").map_err(db_err)?)?,
        grace_secs: u64_from_i64(row.try_get("offline_grace_secs").map_err(db_err)?)?,
    })
}

async fn ensure_active_member_tx(
    conn: &mut PgConnection,
    network_id: [u8; 16],
    peer: PeerId,
) -> Result<(), ControlError> {
    ensure_active_device_tx(conn, peer).await?;
    let row = sqlx::query(
        "SELECT revoked_at_unix_secs FROM room_members WHERE network_id = $1 AND peer_id = $2",
    )
    .bind(&network_id[..])
    .bind(&peer.0[..])
    .fetch_optional(&mut *conn)
    .await
    .map_err(db_err)?
    .ok_or_else(|| ControlError::forbidden("caller is not a member of this room"))?;

    let revoked: Option<i64> = row.try_get("revoked_at_unix_secs").map_err(db_err)?;
    if revoked.is_some() {
        return Err(ControlError::forbidden("member access has been revoked"));
    }
    Ok(())
}

async fn load_active_members_tx(
    conn: &mut PgConnection,
    network_id: [u8; 16],
) -> Result<Vec<SnapshotMemberInput>, ControlError> {
    let rows = sqlx::query(
        "SELECT m.peer_id, m.virtual_ip, m.allow_files, m.file_grant_expires_at_unix_secs
         FROM room_members m JOIN devices d ON d.peer_id=m.peer_id
         WHERE m.network_id = $1 AND m.revoked_at_unix_secs IS NULL AND d.revoked_at_unix_secs IS NULL
         FOR SHARE OF d",
    )
    .bind(&network_id[..])
    .fetch_all(&mut *conn)
    .await
    .map_err(db_err)?;

    let mut out = Vec::with_capacity(rows.len());
    for r in rows {
        let pid_vec: Vec<u8> = r.try_get("peer_id").map_err(db_err)?;
        let peer_id = PeerId(
            pid_vec
                .try_into()
                .map_err(|_| ControlError::internal("corrupt member peer_id"))?,
        );
        let virtual_ip: Vec<u8> = r.try_get("virtual_ip").map_err(db_err)?;
        let allow_files: bool = r.try_get("allow_files").map_err(db_err)?;
        let exp_opt: Option<i64> = r
            .try_get("file_grant_expires_at_unix_secs")
            .map_err(db_err)?;
        out.push(SnapshotMemberInput {
            peer_id,
            virtual_ip,
            allow_files,
            file_grant_expires_at_unix_secs: exp_opt.map(u64_from_i64).transpose()?,
        });
    }
    Ok(out)
}

async fn advance_room_version_tx(
    conn: &mut PgConnection,
    network_id: [u8; 16],
    prev_version: u64,
    next_version: u64,
) -> Result<(), ControlError> {
    let res = sqlx::query(
        "UPDATE rooms SET snapshot_version = $2 WHERE network_id = $1 AND snapshot_version = $3",
    )
    .bind(&network_id[..])
    .bind(i64_from_u64(next_version)?)
    .bind(i64_from_u64(prev_version)?)
    .execute(&mut *conn)
    .await
    .map_err(db_err)?;
    if res.rows_affected() != 1 {
        return Err(ControlError::rollback("snapshot version rollback rejected"));
    }
    Ok(())
}

async fn load_room_subnet_and_denied_tx(
    conn: &mut PgConnection,
    network_id: [u8; 16],
) -> Result<(String, Vec<(PeerId, PeerId)>), ControlError> {
    let sub_row =
        sqlx::query("SELECT subnet_cidr::text AS subnet_cidr FROM rooms WHERE network_id = $1")
            .bind(&network_id[..])
            .fetch_one(&mut *conn)
            .await
            .map_err(db_err)?;
    let subnet_str: String = sub_row.try_get("subnet_cidr").map_err(db_err)?;
    let subnet_str = subnet_str
        .parse::<ipnet::IpNet>()
        .map_err(|_| ControlError::internal("corrupt room subnet_cidr"))?
        .trunc()
        .to_string();
    let denied_rows = sqlx::query(
        "SELECT src_peer_id, dst_peer_id FROM room_acl_rules
         WHERE network_id = $1 AND NOT allow_network
         ORDER BY src_peer_id, dst_peer_id",
    )
    .bind(&network_id[..])
    .fetch_all(&mut *conn)
    .await
    .map_err(db_err)?;
    let mut denied = Vec::with_capacity(denied_rows.len());
    for r in denied_rows {
        let s: Vec<u8> = r.try_get("src_peer_id").map_err(db_err)?;
        let d: Vec<u8> = r.try_get("dst_peer_id").map_err(db_err)?;
        let sp: [u8; 32] = s
            .try_into()
            .map_err(|_| ControlError::internal("corrupt acl src_peer_id"))?;
        let dp: [u8; 32] = d
            .try_into()
            .map_err(|_| ControlError::internal("corrupt acl dst_peer_id"))?;
        denied.push((PeerId(sp), PeerId(dp)));
    }
    Ok((subnet_str, denied))
}

async fn insert_snapshot_tx(
    conn: &mut PgConnection,
    snap: &PublishedSnapshot,
) -> Result<(), ControlError> {
    sqlx::query(
        "INSERT INTO room_snapshots
         (network_id, version, issued_at_unix_secs, refresh_after_unix_secs, expires_at_unix_secs, payload, signature)
         VALUES ($1, $2, $3, $4, $5, $6, $7)",
    )
    .bind(&snap.network_id[..])
    .bind(i64_from_u64(snap.version)?)
    .bind(i64_from_u64(snap.issued_at_unix_secs)?)
    .bind(i64_from_u64(snap.refresh_after_unix_secs)?)
    .bind(i64_from_u64(snap.expires_at_unix_secs)?)
    .bind(&snap.signed.payload[..])
    .bind(&snap.signed.signature[..])
    .execute(&mut *conn)
    .await
    .map_err(db_err)?;
    Ok(())
}

// The caller holds the room FOR UPDATE. Keep active device share locks through commit.
async fn refresh_if_stale_tx(
    conn: &mut PgConnection,
    latest: PublishedSnapshot,
    authority_key: &DeviceKey,
    windows: (u64, u64),
    now: u64,
) -> Result<PublishedSnapshot, ControlError> {
    let active = load_active_members_tx(conn, latest.network_id).await?;
    let (subnet_str, denied) = load_room_subnet_and_denied_tx(conn, latest.network_id).await?;
    let Some(next) =
        latest.refresh_if_stale(authority_key, now, windows, &subnet_str, &denied, active)?
    else {
        return Ok(latest);
    };
    advance_room_version_tx(conn, latest.network_id, latest.version, next.version).await?;
    insert_snapshot_tx(conn, &next).await?;
    Ok(next)
}

async fn load_snapshot_tx(
    conn: &mut PgConnection,
    network_id: [u8; 16],
    version: u64,
) -> Result<PublishedSnapshot, ControlError> {
    let row = sqlx::query(
        "SELECT issued_at_unix_secs, refresh_after_unix_secs, expires_at_unix_secs, payload, signature
         FROM room_snapshots
         WHERE network_id = $1 AND version = $2",
    )
    .bind(&network_id[..])
    .bind(i64_from_u64(version)?)
    .fetch_optional(&mut *conn)
    .await
    .map_err(db_err)?
    .ok_or_else(|| ControlError::not_found("snapshot version not found"))?;

    let payload: Vec<u8> = row.try_get("payload").map_err(db_err)?;
    let signature: Vec<u8> = row.try_get("signature").map_err(db_err)?;
    let signed = SignedSnapshot {
        payload: Bytes::from(payload),
        signature: Bytes::from(signature),
    };
    let encoded_frame = signed.encode_to_vec();

    Ok(PublishedSnapshot {
        network_id,
        version,
        issued_at_unix_secs: u64_from_i64(row.try_get("issued_at_unix_secs").map_err(db_err)?)?,
        refresh_after_unix_secs: u64_from_i64(
            row.try_get("refresh_after_unix_secs").map_err(db_err)?,
        )?,
        expires_at_unix_secs: u64_from_i64(row.try_get("expires_at_unix_secs").map_err(db_err)?)?,
        signed,
        encoded_frame,
    })
}

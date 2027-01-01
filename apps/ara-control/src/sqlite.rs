//! Unified embedded SQLite control-plane store (WAL mode on disk, single-connection `:memory:`).
//!
//! Replaces both `PgStore` and the duplicated `MemStore` with one transactional SQLite backend.
//! All write transactions serialize through `write_lock` to avoid `SQLITE_BUSY` contention.

use std::{
    collections::{BTreeMap, HashMap, HashSet},
    path::Path,
    str::FromStr,
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use ara_identity::DeviceKey;
use ara_proto::{
    ErrorCode, PeerId,
    control::SignedSnapshot,
    passkey::{PASSKEY_KEY_ID_LEN, PASSKEY_SECRET_LEN, PASSKEY_VERSION, PasskeyKind, PasskeyToken},
};
use bytes::Bytes;
use ipnet::IpNet;
use sqlx::{
    Row, Sqlite, SqlitePool, Transaction,
    sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions, SqliteSynchronous},
};
use tokio::sync::Mutex;

use crate::{
    idempotency::{
        IDEMPOTENCY_TTL_SECS, IdempotencyKey, IdempotentContext, IdempotentOutcome,
        MAX_IDEMPOTENCY_ENTRIES, encode_json_bounded, opt_str_bytes, opt_u64_bytes,
    },
    model::{
        AclRuleDto, BootstrapDirectoryConfig, CandidateEndpoint, CandidateLeaseDto, ControlError,
        CreatePasskeyRequest, CreatePasskeyResponse, CreateRoomRequest, CreateRoomResponse,
        DEFAULT_OFFLINE_GRACE_SECS, DEFAULT_ROOM_CODE_TTL_SECS, DEFAULT_SNAPSHOT_TTL_SECS,
        DeleteAclRuleRequest, DeviceSummaryDto, DirectoryResponse, FileGrantEntryDto,
        FileGrantRequest, IngressEndpoint, JoinRoomResponse, MAX_CANDIDATE_LEASE_SECS,
        MAX_CANDIDATES_PER_PEER, MAX_ROOM_CODE_ATTEMPTS, MIN_CANDIDATE_LEASE_SECS,
        PasskeySummaryDto, PublishSnapshotRequest, PublishedSnapshot, RedactedRoomCode,
        RedeemPasskeyResponse, RegisterDeviceResponse, RelayDirectoryEntry, RelayHeartbeatRequest,
        RelayInterconnectPolicy, RoomSummaryDto, RotateRoomCodeResponse, SnapshotEnvelopeDto,
        SnapshotMemberInput, UpsertCandidatesRequest, allocate_virtual_ip, compute_device_token,
        compute_passkey_mac, compute_room_code_mac, default_room_subnet, format_virtual_ip,
        i64_from_u64, mint_and_verify_snapshot, parse_network_id, parse_peer_id, random_bytes,
        validate_peer_public_key, validate_snapshot_windows, validate_subnet, verify_device_token,
    },
    store::{
        MAX_IDEMPOTENCY_PER_PRINCIPAL, MAX_PASSKEYS_PER_SCOPE, RevokePasskeyOutcome,
        validate_passkey_create_req,
    },
};

pub type Clock = Arc<dyn Fn() -> u64 + Send + Sync>;

pub fn system_clock() -> Clock {
    Arc::new(|| {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs()
    })
}

const SCHEMA_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS peer_roles (
    peer_id BLOB PRIMARY KEY CHECK (length(peer_id) = 32),
    role TEXT NOT NULL CHECK (role IN ('device', 'relay'))
);

CREATE TABLE IF NOT EXISTS devices (
    peer_id BLOB PRIMARY KEY CHECK (length(peer_id) = 32),
    credential_nonce BLOB NOT NULL CHECK (length(credential_nonce) = 16),
    display_name TEXT NOT NULL DEFAULT '',
    registered_at_unix_secs INTEGER NOT NULL,
    revoked_at_unix_secs INTEGER
);

CREATE TABLE IF NOT EXISTS rooms (
    network_id BLOB PRIMARY KEY CHECK (length(network_id) = 16),
    room_name TEXT NOT NULL,
    owner_peer_id BLOB NOT NULL REFERENCES devices(peer_id),
    room_code_mac BLOB CHECK (room_code_mac IS NULL OR length(room_code_mac) = 16),
    room_code_expires_at_unix_secs INTEGER NOT NULL DEFAULT 0,
    subnet_cidr TEXT NOT NULL,
    next_host_offset INTEGER NOT NULL DEFAULT 1,
    snapshot_ttl_secs INTEGER NOT NULL,
    offline_grace_secs INTEGER NOT NULL,
    snapshot_version INTEGER NOT NULL DEFAULT 1,
    created_at_unix_secs INTEGER NOT NULL
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_rooms_active_code_mac
    ON rooms(room_code_mac) WHERE room_code_mac IS NOT NULL;

CREATE TABLE IF NOT EXISTS room_members (
    network_id BLOB NOT NULL REFERENCES rooms(network_id) ON DELETE CASCADE,
    peer_id BLOB NOT NULL REFERENCES devices(peer_id),
    virtual_ip BLOB NOT NULL CHECK (length(virtual_ip) IN (4, 16)),
    allow_files INTEGER NOT NULL DEFAULT 0,
    file_grant_expires_at_unix_secs INTEGER,
    joined_at_unix_secs INTEGER NOT NULL,
    revoked_at_unix_secs INTEGER,
    PRIMARY KEY (network_id, peer_id)
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_room_members_active_ip
    ON room_members(network_id, virtual_ip) WHERE revoked_at_unix_secs IS NULL;

CREATE TABLE IF NOT EXISTS room_snapshots (
    network_id BLOB NOT NULL REFERENCES rooms(network_id) ON DELETE CASCADE,
    version INTEGER NOT NULL CHECK (version > 0),
    issued_at_unix_secs INTEGER NOT NULL,
    refresh_after_unix_secs INTEGER NOT NULL,
    expires_at_unix_secs INTEGER NOT NULL,
    encoded_frame BLOB NOT NULL,
    PRIMARY KEY (network_id, version)
);

CREATE TRIGGER IF NOT EXISTS trg_room_snapshots_no_rollback
BEFORE INSERT ON room_snapshots
WHEN NEW.version <= COALESCE((SELECT MAX(version) FROM room_snapshots WHERE network_id = NEW.network_id), 0)
BEGIN
    SELECT RAISE(ABORT, 'snapshot version rollback rejected');
END;

CREATE TABLE IF NOT EXISTS room_acl_rules (
    network_id BLOB NOT NULL REFERENCES rooms(network_id) ON DELETE CASCADE,
    src_peer_id BLOB NOT NULL CHECK (length(src_peer_id) = 32),
    dst_peer_id BLOB NOT NULL CHECK (length(dst_peer_id) = 32),
    allow_network INTEGER NOT NULL DEFAULT 1,
    PRIMARY KEY (network_id, src_peer_id, dst_peer_id)
);

CREATE TABLE IF NOT EXISTS nat_candidate_leases (
    network_id BLOB NOT NULL REFERENCES rooms(network_id) ON DELETE CASCADE,
    peer_id BLOB NOT NULL REFERENCES devices(peer_id),
    generation INTEGER NOT NULL,
    lease_expires_at_unix_secs INTEGER NOT NULL,
    candidates_json TEXT NOT NULL,
    PRIMARY KEY (network_id, peer_id)
);

CREATE TABLE IF NOT EXISTS passkeys (
    key_id BLOB PRIMARY KEY CHECK (length(key_id) = 8),
    kind TEXT NOT NULL CHECK (kind IN ('enrollment', 'room')),
    network_id BLOB REFERENCES rooms(network_id) ON DELETE CASCADE,
    secret_mac BLOB NOT NULL UNIQUE CHECK (length(secret_mac) = 16),
    label TEXT NOT NULL DEFAULT '',
    expires_at_unix_secs INTEGER,
    max_uses INTEGER,
    use_count INTEGER NOT NULL DEFAULT 0,
    created_at_unix_secs INTEGER NOT NULL,
    revoked_at_unix_secs INTEGER
);

CREATE TABLE IF NOT EXISTS passkey_redemptions (
    key_id BLOB NOT NULL REFERENCES passkeys(key_id) ON DELETE CASCADE,
    peer_id BLOB NOT NULL REFERENCES devices(peer_id),
    redeemed_at_unix_secs INTEGER NOT NULL,
    PRIMARY KEY (key_id, peer_id)
);

CREATE TABLE IF NOT EXISTS ingress_endpoints (
    ingress_id TEXT PRIMARY KEY,
    region TEXT NOT NULL,
    endpoint_url TEXT NOT NULL,
    priority INTEGER NOT NULL DEFAULT 0,
    healthy INTEGER NOT NULL DEFAULT 1
);

CREATE TABLE IF NOT EXISTS relay_directory (
    relay_id TEXT PRIMARY KEY,
    region TEXT NOT NULL,
    peer_id BLOB NOT NULL CHECK (length(peer_id) = 32),
    udp_endpoint TEXT NOT NULL,
    tcp_endpoint TEXT,
    capacity_mbps INTEGER NOT NULL,
    healthy INTEGER NOT NULL DEFAULT 1,
    lease_expires_at_unix_secs INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS relay_interconnect_policies (
    src_relay_id TEXT NOT NULL,
    dst_relay_id TEXT NOT NULL,
    interconnect_endpoint TEXT NOT NULL,
    route_cost INTEGER NOT NULL DEFAULT 0,
    max_bandwidth_mbps INTEGER NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1,
    PRIMARY KEY (src_relay_id, dst_relay_id)
);

CREATE TABLE IF NOT EXISTS control_write_idempotency (
    scope_key TEXT NOT NULL,
    idem_key TEXT NOT NULL,
    operation TEXT NOT NULL,
    digest BLOB NOT NULL CHECK (length(digest) = 32),
    response_json BLOB NOT NULL,
    created_at_unix_secs INTEGER NOT NULL,
    expires_at_unix_secs INTEGER NOT NULL,
    PRIMARY KEY (scope_key, idem_key)
);
"#;

#[derive(Clone)]
pub struct SqliteStore {
    pool: SqlitePool,
    write_lock: Arc<Mutex<()>>,
}

pub type Store = SqliteStore;

fn db_err(err: sqlx::Error) -> ControlError {
    tracing::warn!(error = %err, "sqlite control store error");
    ControlError::internal("control database error")
}

fn vec_to_arr<const N: usize>(bytes: &[u8]) -> Result<[u8; N], ControlError> {
    bytes
        .try_into()
        .map_err(|_| ControlError::internal("corrupt fixed-width column in sqlite"))
}

fn peer_from_bytes(bytes: &[u8]) -> Result<PeerId, ControlError> {
    Ok(PeerId(vec_to_arr::<32>(bytes)?))
}

fn u64_from_i64(v: i64) -> Result<u64, ControlError> {
    u64::try_from(v).map_err(|_| ControlError::internal("negative integer in sqlite"))
}

fn opt_i64(v: Option<u64>) -> Result<Option<i64>, ControlError> {
    v.map(i64_from_u64).transpose()
}

fn opt_u64(v: Option<i64>) -> Result<Option<u64>, ControlError> {
    v.map(u64_from_i64).transpose()
}

fn scope_for_peer(peer: PeerId) -> String {
    format!("peer:{}", hex::encode(peer.0))
}

fn is_unique_violation(err: &sqlx::Error) -> bool {
    matches!(err, sqlx::Error::Database(db) if db.is_unique_violation())
}

fn u64_to_i64_ceil(v: u64) -> i64 {
    i64::try_from(v).unwrap_or(i64::MAX)
}

impl SqliteStore {
    /// Open an isolated single-connection in-memory SQLite database.
    pub async fn open_in_memory() -> Result<Self, ControlError> {
        let opts = SqliteConnectOptions::from_str("sqlite::memory:")
            .map_err(db_err)?
            .foreign_keys(true)
            .busy_timeout(Duration::from_secs(5));
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(opts)
            .await
            .map_err(db_err)?;
        let store = Self {
            pool,
            write_lock: Arc::new(Mutex::new(())),
        };
        store.init_schema().await?;
        Ok(store)
    }

    /// Open (or create) a persistent WAL-mode SQLite database at `path`.
    pub async fn open_file(path: &Path) -> Result<Self, ControlError> {
        #[cfg(unix)]
        use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};

        #[cfg(unix)]
        fn current_euid() -> u32 {
            unsafe extern "C" {
                fn geteuid() -> u32;
            }
            // SAFETY: geteuid takes no arguments and has no side effects.
            unsafe { geteuid() }
        }

        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            match std::fs::symlink_metadata(parent) {
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                    let mut builder = std::fs::DirBuilder::new();
                    builder.recursive(true);
                    #[cfg(unix)]
                    builder.mode(0o700);
                    builder
                        .create(parent)
                        .map_err(|_| ControlError::internal("cannot create db directory"))?;
                    #[cfg(unix)]
                    std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700))
                        .map_err(|_| {
                            ControlError::internal("cannot set permissions on new db directory")
                        })?;
                }
                Ok(meta) => {
                    if meta.file_type().is_symlink() || !meta.is_dir() {
                        return Err(ControlError::forbidden(
                            "db parent path must be a non-symlink directory",
                        ));
                    }
                    #[cfg(unix)]
                    {
                        let euid = current_euid();
                        if meta.uid() != euid || (meta.mode() & 0o077) != 0 {
                            tracing::warn!(
                                path = %parent.display(),
                                uid = meta.uid(),
                                euid,
                                mode = format_args!("{:o}", meta.mode() & 0o777),
                                "refusing to use non-private pre-existing db parent directory"
                            );
                            return Err(ControlError::forbidden(
                                "db parent directory must be owner-only (0700)",
                            ));
                        }
                    }
                }
                Err(_) => {
                    return Err(ControlError::internal("cannot inspect db directory"));
                }
            }
        }
        match std::fs::symlink_metadata(path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.is_file() {
                    return Err(ControlError::forbidden(
                        "db path must be a regular non-symlink file",
                    ));
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                #[cfg(unix)]
                {
                    let file = std::fs::OpenOptions::new()
                        .create_new(true)
                        .read(true)
                        .write(true)
                        .mode(0o600)
                        .open(path)
                        .map_err(|_| ControlError::internal("cannot create db file"))?;
                    file.set_permissions(std::fs::Permissions::from_mode(0o600))
                        .map_err(|_| ControlError::internal("cannot set db file permissions"))?;
                }
            }
            Err(_) => {
                return Err(ControlError::internal("cannot inspect db file"));
            }
        }
        let opts = SqliteConnectOptions::new()
            .filename(path)
            .create_if_missing(true)
            .journal_mode(SqliteJournalMode::Wal)
            .synchronous(SqliteSynchronous::Normal)
            .foreign_keys(true)
            .busy_timeout(Duration::from_secs(5));
        let pool = SqlitePoolOptions::new()
            .max_connections(4)
            .connect_with(opts)
            .await
            .map_err(db_err)?;
        let store = Self {
            pool,
            write_lock: Arc::new(Mutex::new(())),
        };
        store.init_schema().await?;
        #[cfg(unix)]
        {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
                .map_err(|_| ControlError::internal("cannot set db file permissions"))?;
            for suffix in ["-wal", "-shm"] {
                let mut sidecar = path.as_os_str().to_os_string();
                sidecar.push(suffix);
                let sidecar_path = Path::new(&sidecar);
                match std::fs::symlink_metadata(sidecar_path) {
                    Ok(meta) if !meta.file_type().is_symlink() && meta.is_file() => {
                        std::fs::set_permissions(
                            sidecar_path,
                            std::fs::Permissions::from_mode(0o600),
                        )
                        .map_err(|_| {
                            ControlError::internal("cannot set db sidecar permissions")
                        })?;
                    }
                    Ok(_) => {
                        return Err(ControlError::forbidden(
                            "db sidecar path must be a regular non-symlink file",
                        ));
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                    Err(_) => {
                        return Err(ControlError::internal("cannot inspect db sidecar file"));
                    }
                }
            }
        }
        Ok(store)
    }

    async fn init_schema(&self) -> Result<(), ControlError> {
        let _w = self.write_lock.lock().await;
        sqlx::raw_sql(SCHEMA_SQL)
            .execute(&self.pool)
            .await
            .map_err(db_err)?;
        Ok(())
    }

    pub async fn health_check(&self) -> Result<(), ControlError> {
        sqlx::query_scalar::<_, i64>("SELECT 1")
            .fetch_one(&self.pool)
            .await
            .map_err(db_err)?;
        Ok(())
    }

    pub async fn close(&self) {
        self.pool.close().await;
    }

    async fn check_idempotency<T: serde::de::DeserializeOwned>(
        tx: &mut Transaction<'_, Sqlite>,
        ctx: &IdempotentContext<'_>,
        now: u64,
    ) -> Result<Option<T>, ControlError> {
        sqlx::query("DELETE FROM control_write_idempotency WHERE expires_at_unix_secs <= ?")
            .bind(u64_to_i64_ceil(now))
            .execute(&mut **tx)
            .await
            .map_err(db_err)?;
        let row = sqlx::query(
            "SELECT operation, digest, response_json FROM control_write_idempotency
             WHERE scope_key = ? AND idem_key = ?",
        )
        .bind(ctx.scope_key)
        .bind(ctx.key.as_str())
        .fetch_optional(&mut **tx)
        .await
        .map_err(db_err)?;
        let Some(row) = row else {
            return Ok(None);
        };
        let op: String = row.get("operation");
        let digest: Vec<u8> = row.get("digest");
        let body: Vec<u8> = row.get("response_json");
        if op != ctx.operation || digest.as_slice() != ctx.digest.as_slice() {
            return Err(ControlError::new(
                ErrorCode::Replay,
                axum::http::StatusCode::CONFLICT,
                "idempotency-key reused with different request payload",
            ));
        }
        let value = serde_json::from_slice(&body)
            .map_err(|_| ControlError::internal("corrupt idempotency record"))?;
        Ok(Some(value))
    }

    async fn store_idempotency<T: serde::Serialize>(
        tx: &mut Transaction<'_, Sqlite>,
        ctx: &IdempotentContext<'_>,
        value: &T,
        now: u64,
    ) -> Result<(), ControlError> {
        let payload = encode_json_bounded(value)?;
        let count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM control_write_idempotency WHERE scope_key = ?",
        )
        .bind(ctx.scope_key)
        .fetch_one(&mut **tx)
        .await
        .map_err(db_err)?;
        if count as usize >= MAX_IDEMPOTENCY_PER_PRINCIPAL {
            sqlx::query(
                "DELETE FROM control_write_idempotency WHERE rowid IN (
                    SELECT rowid FROM control_write_idempotency
                    WHERE scope_key = ? ORDER BY created_at_unix_secs ASC, rowid ASC LIMIT 1
                )",
            )
            .bind(ctx.scope_key)
            .execute(&mut **tx)
            .await
            .map_err(db_err)?;
        }
        let total: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM control_write_idempotency")
            .fetch_one(&mut **tx)
            .await
            .map_err(db_err)?;
        if total as usize >= MAX_IDEMPOTENCY_ENTRIES {
            sqlx::query(
                "DELETE FROM control_write_idempotency WHERE rowid IN (
                    SELECT rowid FROM control_write_idempotency
                    ORDER BY created_at_unix_secs ASC, rowid ASC LIMIT 1
                )",
            )
            .execute(&mut **tx)
            .await
            .map_err(db_err)?;
        }
        let expires = now.saturating_add(IDEMPOTENCY_TTL_SECS);
        sqlx::query(
            "INSERT INTO control_write_idempotency
                (scope_key, idem_key, operation, digest, response_json, created_at_unix_secs, expires_at_unix_secs)
             VALUES (?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(ctx.scope_key)
        .bind(ctx.key.as_str())
        .bind(ctx.operation)
        .bind(&ctx.digest[..])
        .bind(&payload)
        .bind(i64_from_u64(now)?)
        .bind(u64_to_i64_ceil(expires))
        .execute(&mut **tx)
        .await
        .map_err(db_err)?;
        Ok(())
    }

    async fn claim_role(
        tx: &mut Transaction<'_, Sqlite>,
        peer_id: PeerId,
        role: &str,
    ) -> Result<(), ControlError> {
        let existing: Option<String> =
            sqlx::query_scalar("SELECT role FROM peer_roles WHERE peer_id = ?")
                .bind(&peer_id.0[..])
                .fetch_optional(&mut **tx)
                .await
                .map_err(db_err)?;
        match existing {
            Some(r) if r == role => Ok(()),
            Some(_) => Err(ControlError::forbidden(
                "peer_id is already assigned a different role",
            )),
            None => {
                sqlx::query("INSERT INTO peer_roles (peer_id, role) VALUES (?, ?)")
                    .bind(&peer_id.0[..])
                    .bind(role)
                    .execute(&mut **tx)
                    .await
                    .map_err(db_err)?;
                Ok(())
            }
        }
    }

    pub async fn seed_directory(
        &self,
        cfg: &BootstrapDirectoryConfig,
        authority_id: PeerId,
        _now: u64,
    ) -> Result<(), ControlError> {
        cfg.validate()?;
        let _w = self.write_lock.lock().await;
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        for r in &cfg.relays {
            let pid = parse_peer_id(&r.peer_id)?;
            validate_peer_public_key(pid, authority_id)?;
            Self::claim_role(&mut tx, pid, "relay").await?;
        }
        let relay_ids: HashSet<&str> = cfg.relays.iter().map(|r| r.relay_id.as_str()).collect();
        for p in &cfg.interconnect_policies {
            if !relay_ids.contains(p.src_relay_id.as_str())
                || !relay_ids.contains(p.dst_relay_id.as_str())
            {
                let exists_src: i64 =
                    sqlx::query_scalar("SELECT COUNT(*) FROM relay_directory WHERE relay_id = ?")
                        .bind(&p.src_relay_id)
                        .fetch_one(&mut *tx)
                        .await
                        .map_err(db_err)?;
                let exists_dst: i64 =
                    sqlx::query_scalar("SELECT COUNT(*) FROM relay_directory WHERE relay_id = ?")
                        .bind(&p.dst_relay_id)
                        .fetch_one(&mut *tx)
                        .await
                        .map_err(db_err)?;
                if (!relay_ids.contains(p.src_relay_id.as_str()) && exists_src == 0)
                    || (!relay_ids.contains(p.dst_relay_id.as_str()) && exists_dst == 0)
                {
                    return Err(ControlError::not_found(
                        "interconnect policy references unknown relay",
                    ));
                }
            }
        }
        for i in &cfg.ingresses {
            sqlx::query(
                "INSERT INTO ingress_endpoints (ingress_id, region, endpoint_url, priority, healthy)
                 VALUES (?, ?, ?, ?, ?)
                 ON CONFLICT(ingress_id) DO UPDATE SET
                   region = excluded.region, endpoint_url = excluded.endpoint_url,
                   priority = excluded.priority, healthy = excluded.healthy",
            )
            .bind(&i.ingress_id)
            .bind(&i.region)
            .bind(&i.endpoint_url)
            .bind(i.priority)
            .bind(i64::from(i.healthy))
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;
        }
        for r in &cfg.relays {
            let pid = parse_peer_id(&r.peer_id)?;
            sqlx::query(
                "INSERT INTO relay_directory
                   (relay_id, region, peer_id, udp_endpoint, tcp_endpoint, capacity_mbps, healthy, lease_expires_at_unix_secs)
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                 ON CONFLICT(relay_id) DO UPDATE SET
                   region = excluded.region, peer_id = excluded.peer_id,
                   udp_endpoint = excluded.udp_endpoint, tcp_endpoint = excluded.tcp_endpoint,
                   capacity_mbps = excluded.capacity_mbps, healthy = excluded.healthy,
                   lease_expires_at_unix_secs = excluded.lease_expires_at_unix_secs",
            )
            .bind(&r.relay_id)
            .bind(&r.region)
            .bind(&pid.0[..])
            .bind(&r.udp_endpoint)
            .bind(&r.tcp_endpoint)
            .bind(r.capacity_mbps)
            .bind(i64::from(r.healthy))
            .bind(i64_from_u64(r.lease_expires_at_unix_secs)?)
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;
        }
        for p in &cfg.interconnect_policies {
            sqlx::query(
                "INSERT INTO relay_interconnect_policies
                   (src_relay_id, dst_relay_id, interconnect_endpoint, route_cost, max_bandwidth_mbps, enabled)
                 VALUES (?, ?, ?, ?, ?, ?)
                 ON CONFLICT(src_relay_id, dst_relay_id) DO UPDATE SET
                   interconnect_endpoint = excluded.interconnect_endpoint,
                   route_cost = excluded.route_cost,
                   max_bandwidth_mbps = excluded.max_bandwidth_mbps,
                   enabled = excluded.enabled",
            )
            .bind(&p.src_relay_id)
            .bind(&p.dst_relay_id)
            .bind(&p.interconnect_endpoint)
            .bind(p.route_cost)
            .bind(p.max_bandwidth_mbps)
            .bind(i64::from(p.enabled))
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;
        }
        tx.commit().await.map_err(db_err)?;
        Ok(())
    }

    async fn load_active_members_tx(
        tx: &mut Transaction<'_, Sqlite>,
        network_id: [u8; 16],
    ) -> Result<Vec<SnapshotMemberInput>, ControlError> {
        let rows = sqlx::query(
            "SELECT m.peer_id, m.virtual_ip, m.allow_files, m.file_grant_expires_at_unix_secs
             FROM room_members m
             JOIN devices d ON d.peer_id = m.peer_id
             WHERE m.network_id = ? AND m.revoked_at_unix_secs IS NULL AND d.revoked_at_unix_secs IS NULL
             ORDER BY m.peer_id ASC",
        )
        .bind(&network_id[..])
        .fetch_all(&mut **tx)
        .await
        .map_err(db_err)?;
        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            let pid_b: Vec<u8> = row.get("peer_id");
            let vip: Vec<u8> = row.get("virtual_ip");
            let allow_i: i64 = row.get("allow_files");
            let exp_i: Option<i64> = row.get("file_grant_expires_at_unix_secs");
            out.push(SnapshotMemberInput {
                peer_id: peer_from_bytes(&pid_b)?,
                virtual_ip: vip,
                allow_files: allow_i != 0,
                file_grant_expires_at_unix_secs: opt_u64(exp_i)?,
            });
        }
        Ok(out)
    }

    async fn load_denied_pairs_tx(
        tx: &mut Transaction<'_, Sqlite>,
        network_id: [u8; 16],
    ) -> Result<Vec<(PeerId, PeerId)>, ControlError> {
        let rows = sqlx::query(
            "SELECT src_peer_id, dst_peer_id FROM room_acl_rules
             WHERE network_id = ? AND allow_network = 0",
        )
        .bind(&network_id[..])
        .fetch_all(&mut **tx)
        .await
        .map_err(db_err)?;
        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            let a: Vec<u8> = row.get("src_peer_id");
            let b: Vec<u8> = row.get("dst_peer_id");
            out.push((peer_from_bytes(&a)?, peer_from_bytes(&b)?));
        }
        Ok(out)
    }

    async fn load_snapshot_tx(
        tx: &mut Transaction<'_, Sqlite>,
        network_id: [u8; 16],
        version: u64,
    ) -> Result<PublishedSnapshot, ControlError> {
        let row = sqlx::query(
            "SELECT version, issued_at_unix_secs, refresh_after_unix_secs, expires_at_unix_secs, encoded_frame
             FROM room_snapshots WHERE network_id = ? AND version = ?",
        )
        .bind(&network_id[..])
        .bind(i64_from_u64(version)?)
        .fetch_optional(&mut **tx)
        .await
        .map_err(db_err)?
        .ok_or_else(|| ControlError::not_found("snapshot not found"))?;
        let encoded_frame: Vec<u8> = row.get("encoded_frame");
        let signed = SignedSnapshot::decode_frame(Bytes::from(encoded_frame.clone()))
            .map_err(ControlError::from_proto)?;
        Ok(PublishedSnapshot {
            network_id,
            version: u64_from_i64(row.get("version"))?,
            issued_at_unix_secs: u64_from_i64(row.get("issued_at_unix_secs"))?,
            refresh_after_unix_secs: u64_from_i64(row.get("refresh_after_unix_secs"))?,
            expires_at_unix_secs: u64_from_i64(row.get("expires_at_unix_secs"))?,
            signed,
            encoded_frame,
        })
    }

    async fn save_snapshot_tx(
        tx: &mut Transaction<'_, Sqlite>,
        snap: &PublishedSnapshot,
    ) -> Result<(), ControlError> {
        sqlx::query(
            "INSERT INTO room_snapshots
               (network_id, version, issued_at_unix_secs, refresh_after_unix_secs, expires_at_unix_secs, encoded_frame)
             VALUES (?, ?, ?, ?, ?, ?)",
        )
        .bind(&snap.network_id[..])
        .bind(i64_from_u64(snap.version)?)
        .bind(i64_from_u64(snap.issued_at_unix_secs)?)
        .bind(i64_from_u64(snap.refresh_after_unix_secs)?)
        .bind(i64_from_u64(snap.expires_at_unix_secs)?)
        .bind(&snap.encoded_frame)
        .execute(&mut **tx)
        .await
        .map_err(db_err)?;
        sqlx::query("UPDATE rooms SET snapshot_version = ? WHERE network_id = ?")
            .bind(i64_from_u64(snap.version)?)
            .bind(&snap.network_id[..])
            .execute(&mut **tx)
            .await
            .map_err(db_err)?;
        // Keep only the latest 8 signed snapshots per room so sliding refreshes do not grow unbounded.
        let cutoff = snap.version.saturating_sub(7);
        sqlx::query("DELETE FROM room_snapshots WHERE network_id = ? AND version < ?")
            .bind(&snap.network_id[..])
            .bind(i64_from_u64(cutoff)?)
            .execute(&mut **tx)
            .await
            .map_err(db_err)?;
        Ok(())
    }

    async fn room_meta_tx(
        tx: &mut Transaction<'_, Sqlite>,
        network_id: [u8; 16],
    ) -> Result<(String, PeerId, String, u64, u64, u64, u64), ControlError> {
        let row = sqlx::query(
            "SELECT room_name, owner_peer_id, subnet_cidr, next_host_offset, snapshot_ttl_secs, offline_grace_secs, snapshot_version
             FROM rooms WHERE network_id = ?",
        )
        .bind(&network_id[..])
        .fetch_optional(&mut **tx)
        .await
        .map_err(db_err)?
        .ok_or_else(|| ControlError::not_found("room not found"))?;
        let owner_b: Vec<u8> = row.get("owner_peer_id");
        Ok((
            row.get("room_name"),
            peer_from_bytes(&owner_b)?,
            row.get("subnet_cidr"),
            u64_from_i64(row.get("next_host_offset"))?,
            u64_from_i64(row.get("snapshot_ttl_secs"))?,
            u64_from_i64(row.get("offline_grace_secs"))?,
            u64_from_i64(row.get("snapshot_version"))?,
        ))
    }

    async fn ensure_active_member_tx(
        tx: &mut Transaction<'_, Sqlite>,
        network_id: [u8; 16],
        peer: PeerId,
    ) -> Result<(), ControlError> {
        let row = sqlx::query(
            "SELECT m.revoked_at_unix_secs AS mr, d.revoked_at_unix_secs AS dr
             FROM room_members m
             JOIN devices d ON d.peer_id = m.peer_id
             WHERE m.network_id = ? AND m.peer_id = ?",
        )
        .bind(&network_id[..])
        .bind(&peer.0[..])
        .fetch_optional(&mut **tx)
        .await
        .map_err(db_err)?;
        match row {
            Some(r) => {
                let mr: Option<i64> = r.get("mr");
                let dr: Option<i64> = r.get("dr");
                if mr.is_some() || dr.is_some() {
                    Err(ControlError::forbidden("member or device revoked"))
                } else {
                    Ok(())
                }
            }
            None => Err(ControlError::forbidden("not a room member")),
        }
    }

    #[expect(clippy::too_many_arguments)]
    async fn mint_and_save_tx(
        tx: &mut Transaction<'_, Sqlite>,
        network_id: [u8; 16],
        prev_ver: u64,
        target_ver: u64,
        windows: (u64, u64),
        subnet_cidr: &str,
        authority_key: &DeviceKey,
        now: u64,
    ) -> Result<PublishedSnapshot, ControlError> {
        let members = Self::load_active_members_tx(tx, network_id).await?;
        let denied = Self::load_denied_pairs_tx(tx, network_id).await?;
        let published = mint_and_verify_snapshot(
            authority_key,
            network_id,
            (prev_ver, target_ver),
            now,
            windows,
            subnet_cidr,
            &denied,
            members,
        )?;
        Self::save_snapshot_tx(tx, &published).await?;
        Ok(published)
    }

    async fn authenticate_device_tx(
        tx: &mut Transaction<'_, Sqlite>,
        peer_id: PeerId,
        presented_token: &[u8],
        hmac_secret: &[u8; 32],
    ) -> Result<(), ControlError> {
        let row = sqlx::query(
            "SELECT credential_nonce, revoked_at_unix_secs FROM devices WHERE peer_id = ?",
        )
        .bind(&peer_id.0[..])
        .fetch_optional(&mut **tx)
        .await
        .map_err(db_err)?
        .ok_or_else(|| ControlError::unauthenticated("unknown device"))?;
        let revoked: Option<i64> = row.get("revoked_at_unix_secs");
        if revoked.is_some() {
            return Err(ControlError::forbidden("device revoked"));
        }
        let nonce_b: Vec<u8> = row.get("credential_nonce");
        let nonce = vec_to_arr::<16>(&nonce_b)?;
        verify_device_token(hmac_secret, peer_id, &nonce, presented_token)
    }

    pub async fn authenticate_device(
        &self,
        peer_id: PeerId,
        presented_token: &[u8],
        hmac_secret: &[u8; 32],
    ) -> Result<(), ControlError> {
        let row = sqlx::query(
            "SELECT credential_nonce, revoked_at_unix_secs FROM devices WHERE peer_id = ?",
        )
        .bind(&peer_id.0[..])
        .fetch_optional(&self.pool)
        .await
        .map_err(db_err)?
        .ok_or_else(|| ControlError::unauthenticated("unknown device"))?;
        let revoked: Option<i64> = row.get("revoked_at_unix_secs");
        if revoked.is_some() {
            return Err(ControlError::forbidden("device revoked"));
        }
        let nonce_b: Vec<u8> = row.get("credential_nonce");
        let nonce = vec_to_arr::<16>(&nonce_b)?;
        verify_device_token(hmac_secret, peer_id, &nonce, presented_token)
    }

    async fn lookup_passkey_tx(
        tx: &mut Transaction<'_, Sqlite>,
        secret: &[u8],
        hmac_secret: &[u8; 32],
        expected_kind: Option<&str>,
        now: u64,
    ) -> Result<
        (
            [u8; PASSKEY_KEY_ID_LEN],
            String,
            Option<[u8; 16]>,
            Option<i64>,
            i64,
        ),
        ControlError,
    > {
        let mac = compute_passkey_mac(hmac_secret, secret);
        let row = sqlx::query(
            "SELECT key_id, kind, network_id, expires_at_unix_secs, max_uses, use_count, revoked_at_unix_secs
             FROM passkeys WHERE secret_mac = ?",
        )
        .bind(&mac[..])
        .fetch_optional(&mut **tx)
        .await
        .map_err(db_err)?
        .ok_or_else(|| ControlError::unauthenticated("invalid passkey"))?;
        let key_id_b: Vec<u8> = row.get("key_id");
        let key_id = vec_to_arr::<PASSKEY_KEY_ID_LEN>(&key_id_b)?;
        let kind: String = row.get("kind");
        if let Some(exp_kind) = expected_kind
            && kind != exp_kind
        {
            return Err(ControlError::forbidden("passkey kind mismatch"));
        }
        let revoked: Option<i64> = row.get("revoked_at_unix_secs");
        if revoked.is_some() {
            return Err(ControlError::forbidden("passkey revoked"));
        }
        let expires: Option<i64> = row.get("expires_at_unix_secs");
        if let Some(exp) = opt_u64(expires)?
            && exp <= now
        {
            return Err(ControlError::expired("passkey expired"));
        }
        let max_uses: Option<i64> = row.get("max_uses");
        let use_count: i64 = row.get("use_count");
        let net_opt: Option<Vec<u8>> = row.get("network_id");
        let net_id = net_opt.as_deref().map(vec_to_arr::<16>).transpose()?;
        Ok((key_id, kind, net_id, max_uses, use_count))
    }

    async fn record_passkey_use_tx(
        tx: &mut Transaction<'_, Sqlite>,
        key_id: [u8; PASSKEY_KEY_ID_LEN],
        peer_id: PeerId,
        max_uses: Option<i64>,
        use_count: i64,
        now: u64,
    ) -> Result<(), ControlError> {
        if let Some(max) = max_uses
            && use_count >= max
        {
            return Err(ControlError::forbidden("passkey max uses reached"));
        }
        sqlx::query("UPDATE passkeys SET use_count = use_count + 1 WHERE key_id = ?")
            .bind(&key_id[..])
            .execute(&mut **tx)
            .await
            .map_err(db_err)?;
        sqlx::query(
            "INSERT INTO passkey_redemptions (key_id, peer_id, redeemed_at_unix_secs)
             VALUES (?, ?, ?)",
        )
        .bind(&key_id[..])
        .bind(&peer_id.0[..])
        .bind(i64_from_u64(now)?)
        .execute(&mut **tx)
        .await
        .map_err(db_err)?;
        Ok(())
    }

    #[expect(clippy::too_many_arguments)]
    async fn upsert_device_tx(
        tx: &mut Transaction<'_, Sqlite>,
        peer_id: PeerId,
        display_name: &str,
        presented_token: Option<&[u8]>,
        require_enrollment_passkey: bool,
        enrollment_secret: Option<&[u8]>,
        authority_id: PeerId,
        hmac_secret: &[u8; 32],
        now: u64,
    ) -> Result<RegisterDeviceResponse, ControlError> {
        validate_peer_public_key(peer_id, authority_id)?;
        Self::claim_role(tx, peer_id, "device").await?;
        let existing = sqlx::query(
            "SELECT credential_nonce, display_name, registered_at_unix_secs, revoked_at_unix_secs
             FROM devices WHERE peer_id = ?",
        )
        .bind(&peer_id.0[..])
        .fetch_optional(&mut **tx)
        .await
        .map_err(db_err)?;
        if let Some(row) = existing {
            let revoked: Option<i64> = row.get("revoked_at_unix_secs");
            if revoked.is_some() {
                return Err(ControlError::forbidden("device revoked"));
            }
            let nonce_b: Vec<u8> = row.get("credential_nonce");
            let nonce = vec_to_arr::<16>(&nonce_b)?;
            let reg_at = u64_from_i64(row.get("registered_at_unix_secs"))?;
            let token = presented_token
                .ok_or_else(|| ControlError::forbidden("existing device requires token"))?;
            verify_device_token(hmac_secret, peer_id, &nonce, token)?;
            if !display_name.trim().is_empty() {
                sqlx::query("UPDATE devices SET display_name = ? WHERE peer_id = ?")
                    .bind(display_name.trim())
                    .bind(&peer_id.0[..])
                    .execute(&mut **tx)
                    .await
                    .map_err(db_err)?;
            }
            let tok = compute_device_token(hmac_secret, peer_id, &nonce);
            return Ok(RegisterDeviceResponse {
                peer_id: hex::encode(peer_id.0),
                auth_token: hex::encode(tok),
                authority_peer_id: hex::encode(authority_id.0),
                registered_at_unix_secs: reg_at,
            });
        }
        let mut redeemed_passkey = None;
        if let Some(secret) = enrollment_secret {
            let (kid, _, _, max_uses, use_count) =
                Self::lookup_passkey_tx(tx, secret, hmac_secret, Some("enrollment"), now).await?;
            if let Some(max) = max_uses
                && use_count >= max
            {
                return Err(ControlError::forbidden("passkey max uses reached"));
            }
            redeemed_passkey = Some((kid, max_uses, use_count));
        } else if require_enrollment_passkey {
            return Err(ControlError::unauthenticated("enrollment passkey required"));
        }
        let nonce = random_bytes::<16>()?;
        sqlx::query(
            "INSERT INTO devices (peer_id, credential_nonce, display_name, registered_at_unix_secs)
             VALUES (?, ?, ?, ?)",
        )
        .bind(&peer_id.0[..])
        .bind(&nonce[..])
        .bind(display_name.trim())
        .bind(i64_from_u64(now)?)
        .execute(&mut **tx)
        .await
        .map_err(db_err)?;
        if let Some((kid, max_uses, use_count)) = redeemed_passkey {
            Self::record_passkey_use_tx(tx, kid, peer_id, max_uses, use_count, now).await?;
        }
        let tok = compute_device_token(hmac_secret, peer_id, &nonce);
        Ok(RegisterDeviceResponse {
            peer_id: hex::encode(peer_id.0),
            auth_token: hex::encode(tok),
            authority_peer_id: hex::encode(authority_id.0),
            registered_at_unix_secs: now,
        })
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
        let _w = self.write_lock.lock().await;
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        let scope = scope_for_peer(peer_id);
        let ctx = idem_key.map(|key| {
            let passkey_tag = enrollment_secret.map(|s| compute_passkey_mac(hmac_secret, s));
            IdempotentContext::new(
                key,
                "register_device",
                &scope,
                &[
                    &peer_id.0,
                    display_name.trim().as_bytes(),
                    passkey_tag.as_ref().map_or(&[], |m| &m[..]),
                ],
            )
        });
        if let Some(c) = &ctx
            && let Some(mut cached) =
                Self::check_idempotency::<RegisterDeviceResponse>(&mut tx, c, now).await?
        {
            let row = sqlx::query(
                "SELECT credential_nonce, revoked_at_unix_secs FROM devices WHERE peer_id = ?",
            )
            .bind(&peer_id.0[..])
            .fetch_optional(&mut *tx)
            .await
            .map_err(db_err)?
            .ok_or_else(|| ControlError::unauthenticated("unknown device"))?;
            let revoked: Option<i64> = row.get("revoked_at_unix_secs");
            if revoked.is_some() {
                return Err(ControlError::forbidden("device revoked"));
            }
            let nonce_b: Vec<u8> = row.get("credential_nonce");
            let nonce = vec_to_arr::<16>(&nonce_b)?;
            let token = presented_token.ok_or_else(|| {
                ControlError::forbidden(
                    "idempotent device registration replay requires bearer token",
                )
            })?;
            verify_device_token(hmac_secret, peer_id, &nonce, token)?;
            cached.auth_token = hex::encode(compute_device_token(hmac_secret, peer_id, &nonce));
            tx.commit().await.map_err(db_err)?;
            return Ok(IdempotentOutcome::replayed(cached));
        }
        let resp = Self::upsert_device_tx(
            &mut tx,
            peer_id,
            display_name,
            presented_token,
            require_enrollment_passkey,
            enrollment_secret,
            authority_id,
            hmac_secret,
            now,
        )
        .await?;
        if let Some(c) = &ctx {
            let mut stored = resp.clone();
            stored.auth_token.clear();
            Self::store_idempotency(&mut tx, c, &stored, now).await?;
        }
        tx.commit().await.map_err(db_err)?;
        Ok(IdempotentOutcome::fresh(resp))
    }

    #[expect(clippy::too_many_arguments)]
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

    async fn allocate_unique_room_code_tx(
        tx: &mut Transaction<'_, Sqlite>,
        hmac_secret: &[u8; 32],
        now: u64,
    ) -> Result<(RedactedRoomCode, [u8; 16]), ControlError> {
        sqlx::query(
            "UPDATE rooms SET room_code_mac = NULL
             WHERE room_code_mac IS NOT NULL AND room_code_expires_at_unix_secs <= ?",
        )
        .bind(i64_from_u64(now)?)
        .execute(&mut **tx)
        .await
        .map_err(db_err)?;
        for _ in 0..MAX_ROOM_CODE_ATTEMPTS {
            let code = RedactedRoomCode::generate()?;
            let mac = compute_room_code_mac(hmac_secret, &code);
            let exists: i64 =
                sqlx::query_scalar("SELECT COUNT(*) FROM rooms WHERE room_code_mac = ?")
                    .bind(&mac[..])
                    .fetch_one(&mut **tx)
                    .await
                    .map_err(db_err)?;
            if exists == 0 {
                return Ok((code, mac));
            }
        }
        Err(ControlError::busy(
            axum::http::StatusCode::SERVICE_UNAVAILABLE,
            "unable to allocate unique room code",
        ))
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
        let _w = self.write_lock.lock().await;
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        let room_name = req.room_name.trim().to_owned();
        if room_name.is_empty() || room_name.chars().count() > 64 {
            return Err(ControlError::bad_request(
                ErrorCode::InvalidFrame,
                "invalid room name",
            ));
        }
        let ttl = req.snapshot_ttl_secs.unwrap_or(DEFAULT_SNAPSHOT_TTL_SECS);
        let grace = req.offline_grace_secs.unwrap_or(DEFAULT_OFFLINE_GRACE_SECS);
        validate_snapshot_windows(ttl, grace)?;
        let code_ttl = req
            .room_code_ttl_secs
            .unwrap_or(DEFAULT_ROOM_CODE_TTL_SECS)
            .clamp(30, 86_400);
        let scope = scope_for_peer(owner);
        let ctx = idem_key.map(|key| {
            IdempotentContext::new(
                key,
                "create_room",
                &scope,
                &[
                    room_name.as_bytes(),
                    opt_str_bytes(req.subnet_cidr.as_deref()),
                    &opt_u64_bytes(req.snapshot_ttl_secs),
                    &opt_u64_bytes(req.offline_grace_secs),
                    &opt_u64_bytes(req.room_code_ttl_secs),
                ],
            )
        });
        if let Some(c) = &ctx
            && let Some(cached) =
                Self::check_idempotency::<CreateRoomResponse>(&mut tx, c, now).await?
        {
            tx.commit().await.map_err(db_err)?;
            return Ok(IdempotentOutcome::replayed(cached));
        }
        let network_id = random_bytes::<16>()?;
        let subnet = match req
            .subnet_cidr
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(raw) => {
                let parsed = IpNet::from_str(raw).map_err(|_| {
                    ControlError::bad_request(ErrorCode::InvalidFrame, "invalid subnet_cidr")
                })?;
                validate_subnet(parsed)?
            }
            None => default_room_subnet(&network_id),
        };
        let subnet_str = subnet.to_string();
        let (vip, next_offset) = allocate_virtual_ip(subnet, 1, &HashSet::new())?;
        let (code, code_mac) =
            Self::allocate_unique_room_code_tx(&mut tx, hmac_secret, now).await?;
        let code_exp = now.saturating_add(code_ttl);
        sqlx::query(
            "INSERT INTO rooms
               (network_id, room_name, owner_peer_id, room_code_mac, room_code_expires_at_unix_secs,
                subnet_cidr, next_host_offset, snapshot_ttl_secs, offline_grace_secs, snapshot_version, created_at_unix_secs)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?)",
        )
        .bind(&network_id[..])
        .bind(&room_name)
        .bind(&owner.0[..])
        .bind(&code_mac[..])
        .bind(i64_from_u64(code_exp)?)
        .bind(&subnet_str)
        .bind(i64_from_u64(next_offset)?)
        .bind(i64_from_u64(ttl)?)
        .bind(i64_from_u64(grace)?)
        .bind(i64_from_u64(now)?)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
        sqlx::query(
            "INSERT INTO room_members (network_id, peer_id, virtual_ip, allow_files, joined_at_unix_secs)
             VALUES (?, ?, ?, 0, ?)",
        )
        .bind(&network_id[..])
        .bind(&owner.0[..])
        .bind(&vip)
        .bind(i64_from_u64(now)?)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
        let published = Self::mint_and_save_tx(
            &mut tx,
            network_id,
            0,
            1,
            (ttl, grace),
            &subnet_str,
            authority_key,
            now,
        )
        .await?;
        let resp = CreateRoomResponse {
            network_id: hex::encode(network_id),
            room_name,
            room_code: code.expose_once().to_owned(),
            room_code_expires_at_unix_secs: code_exp,
            subnet_cidr: subnet_str,
            virtual_ip: format_virtual_ip(&vip)?.to_string(),
            snapshot: SnapshotEnvelopeDto::from_published(&published, authority_key.peer_id()),
        };
        if let Some(c) = &ctx {
            let mut stored = resp.clone();
            stored.room_code.clear();
            Self::store_idempotency(&mut tx, c, &stored, now).await?;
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

    #[expect(clippy::too_many_arguments)]
    async fn refresh_latest_snapshot_tx(
        tx: &mut Transaction<'_, Sqlite>,
        network_id: [u8; 16],
        snap_ver: u64,
        windows: (u64, u64),
        subnet_str: &str,
        authority_key: &DeviceKey,
        now: u64,
    ) -> Result<PublishedSnapshot, ControlError> {
        let snap = Self::load_snapshot_tx(tx, network_id, snap_ver).await?;
        let members = Self::load_active_members_tx(tx, network_id).await?;
        let denied = Self::load_denied_pairs_tx(tx, network_id).await?;
        match snap.refresh_if_stale(authority_key, now, windows, subnet_str, &denied, members)? {
            Some(next) => {
                Self::save_snapshot_tx(tx, &next).await?;
                Ok(next)
            }
            None => Ok(snap),
        }
    }

    async fn join_room_by_network_tx(
        tx: &mut Transaction<'_, Sqlite>,
        peer: PeerId,
        network_id: [u8; 16],
        authority_key: &DeviceKey,
        now: u64,
    ) -> Result<JoinRoomResponse, ControlError> {
        let (room_name, owner, subnet_str, next_offset, ttl, grace, snap_ver) =
            Self::room_meta_tx(tx, network_id).await?;
        let role = Some(if owner == peer { "owner" } else { "member" }.to_owned());
        let existing = sqlx::query(
            "SELECT virtual_ip, revoked_at_unix_secs FROM room_members WHERE network_id = ? AND peer_id = ?",
        )
        .bind(&network_id[..])
        .bind(&peer.0[..])
        .fetch_optional(&mut **tx)
        .await
        .map_err(db_err)?;
        if let Some(row) = existing {
            let revoked: Option<i64> = row.get("revoked_at_unix_secs");
            if revoked.is_some() {
                return Err(ControlError::forbidden("member was revoked from this room"));
            }
            let vip: Vec<u8> = row.get("virtual_ip");
            let published = Self::refresh_latest_snapshot_tx(
                tx,
                network_id,
                snap_ver,
                (ttl, grace),
                &subnet_str,
                authority_key,
                now,
            )
            .await?;
            return Ok(JoinRoomResponse {
                network_id: hex::encode(network_id),
                room_name,
                virtual_ip: format_virtual_ip(&vip)?.to_string(),
                role,
                snapshot: SnapshotEnvelopeDto::from_published(&published, authority_key.peer_id()),
            });
        }
        let occupied_rows = sqlx::query(
            "SELECT virtual_ip FROM room_members WHERE network_id = ? AND revoked_at_unix_secs IS NULL",
        )
        .bind(&network_id[..])
        .fetch_all(&mut **tx)
        .await
        .map_err(db_err)?;
        if occupied_rows.len() >= ara_proto::control::MAX_ROOM_MEMBERS {
            return Err(ControlError::busy(
                axum::http::StatusCode::CONFLICT,
                "room member limit reached",
            ));
        }
        let occupied: HashSet<Vec<u8>> = occupied_rows
            .into_iter()
            .map(|r| r.get::<Vec<u8>, _>("virtual_ip"))
            .collect();
        let subnet = IpNet::from_str(&subnet_str)
            .map_err(|_| ControlError::internal("corrupt room subnet"))?;
        let (vip, new_offset) = allocate_virtual_ip(subnet, next_offset, &occupied)?;
        sqlx::query("UPDATE rooms SET next_host_offset = ? WHERE network_id = ?")
            .bind(i64_from_u64(new_offset)?)
            .bind(&network_id[..])
            .execute(&mut **tx)
            .await
            .map_err(db_err)?;
        sqlx::query(
            "INSERT INTO room_members (network_id, peer_id, virtual_ip, allow_files, joined_at_unix_secs)
             VALUES (?, ?, ?, 0, ?)",
        )
        .bind(&network_id[..])
        .bind(&peer.0[..])
        .bind(&vip)
        .bind(i64_from_u64(now)?)
        .execute(&mut **tx)
        .await
        .map_err(db_err)?;
        let published = Self::mint_and_save_tx(
            tx,
            network_id,
            snap_ver,
            snap_ver + 1,
            (ttl, grace),
            &subnet_str,
            authority_key,
            now,
        )
        .await?;
        Ok(JoinRoomResponse {
            network_id: hex::encode(network_id),
            room_name,
            virtual_ip: format_virtual_ip(&vip)?.to_string(),
            role,
            snapshot: SnapshotEnvelopeDto::from_published(&published, authority_key.peer_id()),
        })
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
        let _w = self.write_lock.lock().await;
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        let mac = compute_room_code_mac(hmac_secret, code);
        let scope = scope_for_peer(peer);
        let ctx = idem_key.map(|key| IdempotentContext::new(key, "join_room", &scope, &[&mac]));
        if let Some(c) = &ctx
            && let Some(cached) =
                Self::check_idempotency::<JoinRoomResponse>(&mut tx, c, now).await?
        {
            let net_id = parse_network_id(&cached.network_id)?;
            Self::room_meta_tx(&mut tx, net_id).await?;
            let member_row = sqlx::query(
                "SELECT revoked_at_unix_secs FROM room_members WHERE network_id = ? AND peer_id = ?",
            )
            .bind(&net_id[..])
            .bind(&peer.0[..])
            .fetch_optional(&mut *tx)
            .await
            .map_err(db_err)?
            .ok_or_else(|| ControlError::not_found("member not found in room"))?;
            let revoked: Option<i64> = member_row.get("revoked_at_unix_secs");
            if revoked.is_some() {
                return Err(ControlError::forbidden("member was revoked from this room"));
            }
            tx.commit().await.map_err(db_err)?;
            return Ok(IdempotentOutcome::replayed(cached));
        }
        let row = sqlx::query(
            "SELECT network_id, room_code_expires_at_unix_secs FROM rooms WHERE room_code_mac = ?",
        )
        .bind(&mac[..])
        .fetch_optional(&mut *tx)
        .await
        .map_err(db_err)?
        .ok_or_else(|| ControlError::not_found("invalid or expired room code"))?;
        let exp = u64_from_i64(row.get("room_code_expires_at_unix_secs"))?;
        if exp <= now {
            return Err(ControlError::expired("room code expired"));
        }
        let net_b: Vec<u8> = row.get("network_id");
        let network_id = vec_to_arr::<16>(&net_b)?;
        let resp =
            Self::join_room_by_network_tx(&mut tx, peer, network_id, authority_key, now).await?;
        if let Some(c) = &ctx {
            Self::store_idempotency(&mut tx, c, &resp, now).await?;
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
        let _w = self.write_lock.lock().await;
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        Self::ensure_active_member_tx(&mut tx, network_id, caller).await?;
        let (_, owner, subnet_str, _, cur_ttl, cur_grace, snap_ver) =
            Self::room_meta_tx(&mut tx, network_id).await?;
        let scope = scope_for_peer(caller);
        let ctx = idem_key.map(|key| {
            IdempotentContext::new(
                key,
                "publish_snapshot",
                &scope,
                &[
                    &network_id,
                    &opt_u64_bytes(req.version),
                    &opt_u64_bytes(req.snapshot_ttl_secs),
                    &opt_u64_bytes(req.offline_grace_secs),
                ],
            )
        });
        if let Some(c) = &ctx
            && let Some(cached) =
                Self::check_idempotency::<SnapshotEnvelopeDto>(&mut tx, c, now).await?
        {
            tx.commit().await.map_err(db_err)?;
            return Ok((None, IdempotentOutcome::replayed(cached)));
        }
        if (req.version.is_some()
            || req.snapshot_ttl_secs.is_some()
            || req.offline_grace_secs.is_some())
            && owner != caller
        {
            return Err(ControlError::forbidden(
                "only room owner may specify explicit version or override ttl/grace",
            ));
        }
        let ttl = req.snapshot_ttl_secs.unwrap_or(cur_ttl);
        let grace = req.offline_grace_secs.unwrap_or(cur_grace);
        validate_snapshot_windows(ttl, grace)?;
        let target = req.version.unwrap_or(snap_ver + 1);
        let published = Self::mint_and_save_tx(
            &mut tx,
            network_id,
            snap_ver,
            target,
            (ttl, grace),
            &subnet_str,
            authority_key,
            now,
        )
        .await?;
        sqlx::query(
            "UPDATE rooms SET snapshot_ttl_secs = ?, offline_grace_secs = ? WHERE network_id = ?",
        )
        .bind(i64_from_u64(ttl)?)
        .bind(i64_from_u64(grace)?)
        .bind(&network_id[..])
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
        let env = SnapshotEnvelopeDto::from_published(&published, authority_key.peer_id());
        if let Some(c) = &ctx {
            Self::store_idempotency(&mut tx, c, &env, now).await?;
        }
        tx.commit().await.map_err(db_err)?;
        Ok((Some(published), IdempotentOutcome::fresh(env)))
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

    /// Fetch the latest signed snapshot for an active member, **sliding** the snapshot
    /// forward whenever `refresh_after_unix_secs <= now` (or membership/ACL changed)
    /// so active rooms never hit HTTP 410 just because members didn't change.
    pub async fn get_latest_snapshot(
        &self,
        caller: PeerId,
        network_id: [u8; 16],
        authority_key: &DeviceKey,
        now: u64,
    ) -> Result<PublishedSnapshot, ControlError> {
        // Fast read path when snapshot hasn't reached refresh_after and no member was globally revoked.
        {
            let mut tx = self.pool.begin().await.map_err(db_err)?;
            Self::ensure_active_member_tx(&mut tx, network_id, caller).await?;
            let (_, _, _, _, _, _, snap_ver) = Self::room_meta_tx(&mut tx, network_id).await?;
            let snap = Self::load_snapshot_tx(&mut tx, network_id, snap_ver).await?;
            let has_revoked: i64 = sqlx::query_scalar(
                "SELECT EXISTS (
                    SELECT 1 FROM room_members m
                    JOIN devices d ON d.peer_id = m.peer_id
                    WHERE m.network_id = ?
                      AND m.revoked_at_unix_secs IS NULL
                      AND d.revoked_at_unix_secs IS NOT NULL
                )",
            )
            .bind(&network_id[..])
            .fetch_one(&mut *tx)
            .await
            .map_err(db_err)?;
            tx.commit().await.map_err(db_err)?;
            if has_revoked == 0
                && snap.expires_at_unix_secs > now
                && snap.refresh_after_unix_secs > now
            {
                return Ok(snap);
            }
        }
        let _w = self.write_lock.lock().await;
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        Self::ensure_active_member_tx(&mut tx, network_id, caller).await?;
        let (_, _, subnet_str, _, ttl, grace, snap_ver) =
            Self::room_meta_tx(&mut tx, network_id).await?;
        let current = Self::refresh_latest_snapshot_tx(
            &mut tx,
            network_id,
            snap_ver,
            (ttl, grace),
            &subnet_str,
            authority_key,
            now,
        )
        .await?;
        tx.commit().await.map_err(db_err)?;
        Ok(current)
    }

    pub async fn is_pair_network_denied(
        &self,
        network_id: [u8; 16],
        a: PeerId,
        b: PeerId,
    ) -> Result<bool, ControlError> {
        let denied: i64 = sqlx::query_scalar(
            "SELECT EXISTS(
                SELECT 1 FROM room_acl_rules
                WHERE network_id = ?
                  AND allow_network = 0
                  AND ((src_peer_id = ? AND dst_peer_id = ?)
                    OR (src_peer_id = ? AND dst_peer_id = ?))
            )",
        )
        .bind(&network_id[..])
        .bind(&a.0[..])
        .bind(&b.0[..])
        .bind(&b.0[..])
        .bind(&a.0[..])
        .fetch_one(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(denied != 0)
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
                "src and dst peer_id must differ",
            ));
        }
        let _w = self.write_lock.lock().await;
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        let (_, owner, subnet_str, _, ttl, grace, snap_ver) =
            Self::room_meta_tx(&mut tx, network_id).await?;
        if owner != caller {
            return Err(ControlError::forbidden(
                "only room owner may edit ACL rules",
            ));
        }
        let scope = scope_for_peer(caller);
        let ctx = idem_key.map(|key| {
            IdempotentContext::new(
                key,
                "set_acl_rule",
                &scope,
                &[&network_id, &src.0, &dst.0, &[u8::from(rule.allow_network)]],
            )
        });
        if let Some(c) = &ctx
            && Self::check_idempotency::<serde_json::Value>(&mut tx, c, now)
                .await?
                .is_some()
        {
            tx.commit().await.map_err(db_err)?;
            return Ok(IdempotentOutcome::replayed(()));
        }
        sqlx::query(
            "INSERT INTO room_acl_rules (network_id, src_peer_id, dst_peer_id, allow_network)
             VALUES (?, ?, ?, ?)
             ON CONFLICT(network_id, src_peer_id, dst_peer_id) DO UPDATE SET allow_network = excluded.allow_network",
        )
        .bind(&network_id[..])
        .bind(&src.0[..])
        .bind(&dst.0[..])
        .bind(i64::from(rule.allow_network))
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
        Self::mint_and_save_tx(
            &mut tx,
            network_id,
            snap_ver,
            snap_ver + 1,
            (ttl, grace),
            &subnet_str,
            authority_key,
            now,
        )
        .await?;
        if let Some(c) = &ctx {
            Self::store_idempotency(&mut tx, c, &serde_json::json!({"ok": true}), now).await?;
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
        let count: i64 = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM room_acl_rules WHERE network_id = ? AND allow_network = 0)",
        )
        .bind(&network_id[..])
        .fetch_one(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(count != 0)
    }

    pub async fn room_code_has_network_denies(
        &self,
        code: &RedactedRoomCode,
        hmac_secret: &[u8; 32],
    ) -> Result<bool, ControlError> {
        let mac = compute_room_code_mac(hmac_secret, code);
        let count: i64 = sqlx::query_scalar(
            "SELECT EXISTS(
                SELECT 1 FROM rooms r
                JOIN room_acl_rules a ON a.network_id = r.network_id
                WHERE r.room_code_mac = ? AND a.allow_network = 0
            )",
        )
        .bind(&mac[..])
        .fetch_one(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(count != 0)
    }

    pub async fn list_acl_rules(
        &self,
        caller: PeerId,
        network_id: [u8; 16],
    ) -> Result<Vec<AclRuleDto>, ControlError> {
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        Self::ensure_active_member_tx(&mut tx, network_id, caller).await?;
        let rows = sqlx::query(
            "SELECT src_peer_id, dst_peer_id, allow_network FROM room_acl_rules
             WHERE network_id = ? ORDER BY src_peer_id ASC, dst_peer_id ASC",
        )
        .bind(&network_id[..])
        .fetch_all(&mut *tx)
        .await
        .map_err(db_err)?;
        tx.commit().await.map_err(db_err)?;
        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            let s: Vec<u8> = r.get("src_peer_id");
            let d: Vec<u8> = r.get("dst_peer_id");
            let allow: i64 = r.get("allow_network");
            out.push(AclRuleDto {
                src_peer_id: hex::encode(s),
                dst_peer_id: hex::encode(d),
                allow_network: allow != 0,
            });
        }
        Ok(out)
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
        let _w = self.write_lock.lock().await;
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        let (_, owner, subnet_str, _, ttl, grace, snap_ver) =
            Self::room_meta_tx(&mut tx, network_id).await?;
        if owner != caller {
            return Err(ControlError::forbidden(
                "only room owner may delete ACL rules",
            ));
        }
        let res = sqlx::query(
            "DELETE FROM room_acl_rules WHERE network_id = ? AND src_peer_id = ? AND dst_peer_id = ?",
        )
        .bind(&network_id[..])
        .bind(&src.0[..])
        .bind(&dst.0[..])
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
        if res.rows_affected() > 0 {
            Self::mint_and_save_tx(
                &mut tx,
                network_id,
                snap_ver,
                snap_ver + 1,
                (ttl, grace),
                &subnet_str,
                authority_key,
                now,
            )
            .await?;
        }
        tx.commit().await.map_err(db_err)?;
        Ok(())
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
        if req.allow_files
            && let Some(exp) = req.expires_at_unix_secs
            && exp <= now
        {
            return Err(ControlError::expired("file grant expiry already passed"));
        }
        let _w = self.write_lock.lock().await;
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        let (_, owner, subnet_str, _, ttl, grace, snap_ver) =
            Self::room_meta_tx(&mut tx, network_id).await?;
        if owner != caller {
            return Err(ControlError::forbidden("only room owner may grant files"));
        }
        let scope = scope_for_peer(caller);
        let ctx = idem_key.map(|key| {
            IdempotentContext::new(
                key,
                "set_file_grant",
                &scope,
                &[
                    &network_id,
                    &target.0,
                    &[u8::from(req.allow_files)],
                    &opt_u64_bytes(req.expires_at_unix_secs),
                ],
            )
        });
        if let Some(c) = &ctx
            && let Some(cached) =
                Self::check_idempotency::<SnapshotEnvelopeDto>(&mut tx, c, now).await?
        {
            tx.commit().await.map_err(db_err)?;
            return Ok((None, IdempotentOutcome::replayed(cached)));
        }
        Self::ensure_active_member_tx(&mut tx, network_id, target).await?;
        let exp_col = if req.allow_files {
            opt_i64(req.expires_at_unix_secs)?
        } else {
            None
        };
        sqlx::query(
            "UPDATE room_members SET allow_files = ?, file_grant_expires_at_unix_secs = ?
             WHERE network_id = ? AND peer_id = ?",
        )
        .bind(i64::from(req.allow_files))
        .bind(exp_col)
        .bind(&network_id[..])
        .bind(&target.0[..])
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
        let published = Self::mint_and_save_tx(
            &mut tx,
            network_id,
            snap_ver,
            snap_ver + 1,
            (ttl, grace),
            &subnet_str,
            authority_key,
            now,
        )
        .await?;
        let env = SnapshotEnvelopeDto::from_published(&published, authority_key.peer_id());
        if let Some(c) = &ctx {
            Self::store_idempotency(&mut tx, c, &env, now).await?;
        }
        tx.commit().await.map_err(db_err)?;
        Ok((Some(published), IdempotentOutcome::fresh(env)))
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
            .expect("fresh grant returns snapshot"))
    }

    pub async fn list_file_grants(
        &self,
        caller: PeerId,
        network_id: [u8; 16],
    ) -> Result<Vec<FileGrantEntryDto>, ControlError> {
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        Self::ensure_active_member_tx(&mut tx, network_id, caller).await?;
        let rows = sqlx::query(
            "SELECT peer_id, allow_files, file_grant_expires_at_unix_secs
             FROM room_members WHERE network_id = ? AND revoked_at_unix_secs IS NULL
             ORDER BY peer_id ASC",
        )
        .bind(&network_id[..])
        .fetch_all(&mut *tx)
        .await
        .map_err(db_err)?;
        tx.commit().await.map_err(db_err)?;
        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            let pid: Vec<u8> = r.get("peer_id");
            let allow: i64 = r.get("allow_files");
            let exp: Option<i64> = r.get("file_grant_expires_at_unix_secs");
            out.push(FileGrantEntryDto {
                target_peer_id: hex::encode(pid),
                allow_files: allow != 0,
                expires_at_unix_secs: opt_u64(exp)?,
            });
        }
        Ok(out)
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
        let _w = self.write_lock.lock().await;
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        let (_, owner, subnet_str, _, ttl, grace, snap_ver) =
            Self::room_meta_tx(&mut tx, network_id).await?;
        if owner != caller {
            return Err(ControlError::forbidden(
                "only room owner may revoke members",
            ));
        }
        if target == owner {
            return Err(ControlError::forbidden("cannot revoke room owner"));
        }
        let scope = scope_for_peer(caller);
        let ctx = idem_key.map(|key| {
            IdempotentContext::new(key, "revoke_member", &scope, &[&network_id, &target.0])
        });
        if let Some(c) = &ctx
            && let Some(cached) =
                Self::check_idempotency::<SnapshotEnvelopeDto>(&mut tx, c, now).await?
        {
            tx.commit().await.map_err(db_err)?;
            return Ok((None, IdempotentOutcome::replayed(cached)));
        }
        let res = sqlx::query(
            "UPDATE room_members SET revoked_at_unix_secs = ?, allow_files = 0, file_grant_expires_at_unix_secs = NULL
             WHERE network_id = ? AND peer_id = ? AND revoked_at_unix_secs IS NULL",
        )
        .bind(i64_from_u64(now)?)
        .bind(&network_id[..])
        .bind(&target.0[..])
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
        if res.rows_affected() == 0 {
            return Err(ControlError::forbidden(
                "member not found or already revoked",
            ));
        }
        sqlx::query("DELETE FROM nat_candidate_leases WHERE network_id = ? AND peer_id = ?")
            .bind(&network_id[..])
            .bind(&target.0[..])
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;
        sqlx::query(
            "DELETE FROM room_acl_rules WHERE network_id = ? AND (src_peer_id = ? OR dst_peer_id = ?)",
        )
        .bind(&network_id[..])
        .bind(&target.0[..])
        .bind(&target.0[..])
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
        let published = Self::mint_and_save_tx(
            &mut tx,
            network_id,
            snap_ver,
            snap_ver + 1,
            (ttl, grace),
            &subnet_str,
            authority_key,
            now,
        )
        .await?;
        let env = SnapshotEnvelopeDto::from_published(&published, authority_key.peer_id());
        if let Some(c) = &ctx {
            Self::store_idempotency(&mut tx, c, &env, now).await?;
        }
        tx.commit().await.map_err(db_err)?;
        Ok((Some(published), IdempotentOutcome::fresh(env)))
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
        if req.candidates.len() > MAX_CANDIDATES_PER_PEER {
            return Err(ControlError::bad_request(
                ErrorCode::InvalidLength,
                "too many candidates",
            ));
        }
        let ttl = req
            .ttl_secs
            .clamp(MIN_CANDIDATE_LEASE_SECS, MAX_CANDIDATE_LEASE_SECS);
        let _w = self.write_lock.lock().await;
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        Self::ensure_active_member_tx(&mut tx, network_id, caller).await?;
        let json = serde_json::to_string(&req.candidates)
            .map_err(|_| ControlError::internal("failed to encode candidates"))?;
        let scope = scope_for_peer(caller);
        let ctx = idem_key.map(|key| {
            IdempotentContext::new(
                key,
                "upsert_candidates",
                &scope,
                &[
                    &network_id,
                    &req.generation.to_be_bytes(),
                    &ttl.to_be_bytes(),
                    json.as_bytes(),
                ],
            )
        });
        if let Some(c) = &ctx
            && let Some(cached) =
                Self::check_idempotency::<CandidateLeaseDto>(&mut tx, c, now).await?
        {
            tx.commit().await.map_err(db_err)?;
            return Ok(IdempotentOutcome::replayed(cached));
        }
        let prev_gen: Option<i64> = sqlx::query_scalar(
            "SELECT generation FROM nat_candidate_leases WHERE network_id = ? AND peer_id = ?",
        )
        .bind(&network_id[..])
        .bind(&caller.0[..])
        .fetch_optional(&mut *tx)
        .await
        .map_err(db_err)?;
        if let Some(pg) = prev_gen
            && req.generation < u64_from_i64(pg)?
        {
            return Err(ControlError::rollback("candidate generation rollback"));
        }
        let exp = now.saturating_add(ttl);
        sqlx::query(
            "INSERT INTO nat_candidate_leases (network_id, peer_id, generation, lease_expires_at_unix_secs, candidates_json)
             VALUES (?, ?, ?, ?, ?)
             ON CONFLICT(network_id, peer_id) DO UPDATE SET
               generation = excluded.generation,
               lease_expires_at_unix_secs = excluded.lease_expires_at_unix_secs,
               candidates_json = excluded.candidates_json",
        )
        .bind(&network_id[..])
        .bind(&caller.0[..])
        .bind(i64_from_u64(req.generation)?)
        .bind(i64_from_u64(exp)?)
        .bind(&json)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
        let dto = CandidateLeaseDto {
            peer_id: hex::encode(caller.0),
            generation: req.generation,
            lease_expires_at_unix_secs: exp,
            candidates: req.candidates,
        };
        if let Some(c) = &ctx {
            Self::store_idempotency(&mut tx, c, &dto, now).await?;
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
        let (list, _) = self
            .list_candidates_paginated(caller, network_id, None, None, now)
            .await?;
        Ok(list)
    }

    pub async fn list_candidates_paginated(
        &self,
        caller: PeerId,
        network_id: [u8; 16],
        after_peer_id: Option<PeerId>,
        limit: Option<usize>,
        now: u64,
    ) -> Result<(Vec<CandidateLeaseDto>, Option<String>), ControlError> {
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        Self::ensure_active_member_tx(&mut tx, network_id, caller).await?;
        if let Some(req_limit) = limit {
            let effective = req_limit.clamp(1, ara_proto::control::MAX_CANDIDATES_PAGE_LIMIT);
            let fetch_len = i64::try_from(effective + 1).unwrap_or(i64::MAX);
            let mut qb = sqlx::QueryBuilder::<Sqlite>::new(
                "SELECT l.peer_id, l.generation, l.lease_expires_at_unix_secs, l.candidates_json
                 FROM nat_candidate_leases l
                 JOIN room_members m ON m.network_id = l.network_id AND m.peer_id = l.peer_id
                 JOIN devices d ON d.peer_id = l.peer_id
                 WHERE l.network_id = ",
            );
            qb.push_bind(&network_id[..])
                .push(" AND l.lease_expires_at_unix_secs > ")
                .push_bind(i64_from_u64(now)?)
                .push(" AND m.revoked_at_unix_secs IS NULL AND d.revoked_at_unix_secs IS NULL")
                .push(
                    " AND NOT EXISTS (
                        SELECT 1 FROM room_acl_rules r
                        WHERE r.network_id = l.network_id
                          AND r.allow_network = 0
                          AND ((r.src_peer_id = ",
                )
                .push_bind(&caller.0[..])
                .push(" AND r.dst_peer_id = l.peer_id) OR (r.src_peer_id = l.peer_id AND r.dst_peer_id = ")
                .push_bind(&caller.0[..])
                .push(")))");
            if let Some(after) = after_peer_id {
                qb.push(" AND l.peer_id > ").push_bind(&after.0[..]);
            }
            qb.push(" ORDER BY l.peer_id ASC LIMIT ")
                .push_bind(fetch_len);
            let mut rows = qb.build().fetch_all(&mut *tx).await.map_err(db_err)?;
            tx.commit().await.map_err(db_err)?;
            let has_more = rows.len() > effective;
            if has_more {
                rows.truncate(effective);
            }
            let mut out = Vec::with_capacity(rows.len());
            let mut last_hex = None;
            for r in rows {
                let pid_b: Vec<u8> = r.get("peer_id");
                let pid = peer_from_bytes(&pid_b)?;
                let pid_hex = hex::encode(pid.0);
                last_hex = Some(pid_hex.clone());
                let json: String = r.get("candidates_json");
                let candidates: Vec<CandidateEndpoint> =
                    serde_json::from_str(&json).unwrap_or_default();
                out.push(CandidateLeaseDto {
                    peer_id: pid_hex,
                    generation: u64_from_i64(r.get("generation"))?,
                    lease_expires_at_unix_secs: u64_from_i64(r.get("lease_expires_at_unix_secs"))?,
                    candidates,
                });
            }
            let cursor = if has_more { last_hex } else { None };
            Ok((out, cursor))
        } else {
            let denied = Self::load_denied_pairs_tx(&mut tx, network_id).await?;
            let blocked: HashSet<PeerId> = denied
                .into_iter()
                .filter_map(|(a, b)| {
                    if a == caller {
                        Some(b)
                    } else if b == caller {
                        Some(a)
                    } else {
                        None
                    }
                })
                .collect();
            let rows = sqlx::query(
                "SELECT l.peer_id, l.generation, l.lease_expires_at_unix_secs, l.candidates_json
                 FROM nat_candidate_leases l
                 JOIN room_members m ON m.network_id = l.network_id AND m.peer_id = l.peer_id
                 JOIN devices d ON d.peer_id = l.peer_id
                 WHERE l.network_id = ?
                   AND l.lease_expires_at_unix_secs > ?
                   AND m.revoked_at_unix_secs IS NULL
                   AND d.revoked_at_unix_secs IS NULL
                 ORDER BY l.peer_id ASC",
            )
            .bind(&network_id[..])
            .bind(i64_from_u64(now)?)
            .fetch_all(&mut *tx)
            .await
            .map_err(db_err)?;
            tx.commit().await.map_err(db_err)?;
            let mut out = Vec::new();
            for r in rows {
                let pid_b: Vec<u8> = r.get("peer_id");
                let pid = peer_from_bytes(&pid_b)?;
                if blocked.contains(&pid) {
                    continue;
                }
                let json: String = r.get("candidates_json");
                let candidates: Vec<CandidateEndpoint> =
                    serde_json::from_str(&json).unwrap_or_default();
                out.push(CandidateLeaseDto {
                    peer_id: hex::encode(pid.0),
                    generation: u64_from_i64(r.get("generation"))?,
                    lease_expires_at_unix_secs: u64_from_i64(r.get("lease_expires_at_unix_secs"))?,
                    candidates,
                });
            }
            Ok((out, None))
        }
    }

    pub async fn get_directory(
        &self,
        local_region: &str,
        authority_id: PeerId,
        now: u64,
    ) -> Result<DirectoryResponse, ControlError> {
        let ing_rows = sqlx::query(
            "SELECT ingress_id, region, endpoint_url, priority, healthy FROM ingress_endpoints ORDER BY priority ASC, ingress_id ASC",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(db_err)?;
        let mut ingresses: Vec<IngressEndpoint> = ing_rows
            .into_iter()
            .map(|r| IngressEndpoint {
                ingress_id: r.get("ingress_id"),
                region: r.get("region"),
                endpoint_url: r.get("endpoint_url"),
                priority: r.get("priority"),
                healthy: r.get::<i64, _>("healthy") != 0,
            })
            .collect();
        ingresses.sort_by(|a, b| {
            (a.region != local_region)
                .cmp(&(b.region != local_region))
                .then(a.priority.cmp(&b.priority))
                .then(a.ingress_id.cmp(&b.ingress_id))
        });
        let rel_rows = sqlx::query(
            "SELECT relay_id, region, peer_id, udp_endpoint, tcp_endpoint, capacity_mbps, healthy, lease_expires_at_unix_secs
             FROM relay_directory ORDER BY relay_id ASC",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(db_err)?;
        let mut relays = Vec::with_capacity(rel_rows.len());
        for r in rel_rows {
            let pid_b: Vec<u8> = r.get("peer_id");
            let lease_exp = u64_from_i64(r.get("lease_expires_at_unix_secs"))?;
            relays.push(RelayDirectoryEntry {
                relay_id: r.get("relay_id"),
                region: r.get("region"),
                peer_id: hex::encode(pid_b),
                udp_endpoint: r.get("udp_endpoint"),
                tcp_endpoint: r.get("tcp_endpoint"),
                capacity_mbps: r.get("capacity_mbps"),
                healthy: r.get::<i64, _>("healthy") != 0 && lease_exp > now,
                lease_expires_at_unix_secs: lease_exp,
            });
        }
        let pol_rows = sqlx::query(
            "SELECT src_relay_id, dst_relay_id, interconnect_endpoint, route_cost, max_bandwidth_mbps, enabled
             FROM relay_interconnect_policies ORDER BY src_relay_id ASC, dst_relay_id ASC",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(db_err)?;
        let interconnect_policies = pol_rows
            .into_iter()
            .map(|r| RelayInterconnectPolicy {
                src_relay_id: r.get("src_relay_id"),
                dst_relay_id: r.get("dst_relay_id"),
                interconnect_endpoint: r.get("interconnect_endpoint"),
                route_cost: r.get("route_cost"),
                max_bandwidth_mbps: r.get("max_bandwidth_mbps"),
                enabled: r.get::<i64, _>("enabled") != 0,
            })
            .collect();
        Ok(DirectoryResponse {
            region: local_region.to_owned(),
            authority_peer_id: hex::encode(authority_id.0),
            ingresses,
            relays,
            interconnect_policies,
        })
    }

    pub async fn heartbeat_relay(
        &self,
        relay_id: &str,
        req: RelayHeartbeatRequest,
        now: u64,
    ) -> Result<RelayDirectoryEntry, ControlError> {
        let _w = self.write_lock.lock().await;
        let lease_exp = now.saturating_add(req.lease_ttl_secs.clamp(5, 300));
        let res = sqlx::query(
            "UPDATE relay_directory SET healthy = ?, lease_expires_at_unix_secs = ? WHERE relay_id = ?",
        )
        .bind(i64::from(req.healthy))
        .bind(i64_from_u64(lease_exp)?)
        .bind(relay_id)
        .execute(&self.pool)
        .await
        .map_err(db_err)?;
        if res.rows_affected() == 0 {
            return Err(ControlError::not_found("relay not found"));
        }
        let r = sqlx::query(
            "SELECT relay_id, region, peer_id, udp_endpoint, tcp_endpoint, capacity_mbps, healthy, lease_expires_at_unix_secs
             FROM relay_directory WHERE relay_id = ?",
        )
        .bind(relay_id)
        .fetch_one(&self.pool)
        .await
        .map_err(db_err)?;
        let pid_b: Vec<u8> = r.get("peer_id");
        Ok(RelayDirectoryEntry {
            relay_id: r.get("relay_id"),
            region: r.get("region"),
            peer_id: hex::encode(pid_b),
            udp_endpoint: r.get("udp_endpoint"),
            tcp_endpoint: r.get("tcp_endpoint"),
            capacity_mbps: r.get("capacity_mbps"),
            healthy: r.get::<i64, _>("healthy") != 0,
            lease_expires_at_unix_secs: u64_from_i64(r.get("lease_expires_at_unix_secs"))?,
        })
    }

    pub async fn list_devices(&self) -> Result<Vec<DeviceSummaryDto>, ControlError> {
        let rows = sqlx::query(
            "SELECT d.peer_id, d.display_name, d.registered_at_unix_secs, d.revoked_at_unix_secs,
                    EXISTS(SELECT 1 FROM passkey_redemptions pr WHERE pr.peer_id = d.peer_id) AS tracked
             FROM devices d ORDER BY d.registered_at_unix_secs ASC",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(db_err)?;
        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            let pid_b: Vec<u8> = r.get("peer_id");
            out.push(DeviceSummaryDto {
                peer_id: hex::encode(pid_b),
                display_name: r.get("display_name"),
                registered_at_unix_secs: u64_from_i64(r.get("registered_at_unix_secs"))?,
                revoked_at_unix_secs: opt_u64(r.get("revoked_at_unix_secs"))?,
                tracked_by_passkey: r.get::<i64, _>("tracked") != 0,
            });
        }
        Ok(out)
    }

    async fn revoke_device_inner_tx(
        tx: &mut Transaction<'_, Sqlite>,
        target: PeerId,
        now: u64,
    ) -> Result<Vec<[u8; 16]>, ControlError> {
        let res = sqlx::query(
            "UPDATE devices SET revoked_at_unix_secs = ? WHERE peer_id = ? AND revoked_at_unix_secs IS NULL",
        )
        .bind(i64_from_u64(now)?)
        .bind(&target.0[..])
        .execute(&mut **tx)
        .await
        .map_err(db_err)?;
        if res.rows_affected() == 0 {
            let exists: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM devices WHERE peer_id = ?")
                .bind(&target.0[..])
                .fetch_one(&mut **tx)
                .await
                .map_err(db_err)?;
            if exists == 0 {
                return Err(ControlError::not_found("device not found"));
            }
            return Ok(Vec::new());
        }
        sqlx::query("DELETE FROM nat_candidate_leases WHERE peer_id = ?")
            .bind(&target.0[..])
            .execute(&mut **tx)
            .await
            .map_err(db_err)?;
        sqlx::query("DELETE FROM room_acl_rules WHERE src_peer_id = ? OR dst_peer_id = ?")
            .bind(&target.0[..])
            .bind(&target.0[..])
            .execute(&mut **tx)
            .await
            .map_err(db_err)?;
        let room_rows = sqlx::query(
            "SELECT network_id FROM room_members WHERE peer_id = ? AND revoked_at_unix_secs IS NULL
             UNION
             SELECT network_id FROM rooms WHERE owner_peer_id = ?",
        )
        .bind(&target.0[..])
        .bind(&target.0[..])
        .fetch_all(&mut **tx)
        .await
        .map_err(db_err)?;
        sqlx::query(
            "UPDATE room_members SET revoked_at_unix_secs = ?, allow_files = 0, file_grant_expires_at_unix_secs = NULL
             WHERE peer_id = ? AND revoked_at_unix_secs IS NULL",
        )
        .bind(i64_from_u64(now)?)
        .bind(&target.0[..])
        .execute(&mut **tx)
        .await
        .map_err(db_err)?;
        let mut rooms = Vec::with_capacity(room_rows.len());
        for row in room_rows {
            let net_b: Vec<u8> = row.get("network_id");
            rooms.push(vec_to_arr::<16>(&net_b)?);
        }
        Ok(rooms)
    }

    async fn reconcile_revoked_room_owners_tx(
        tx: &mut Transaction<'_, Sqlite>,
        rooms: &std::collections::BTreeSet<[u8; 16]>,
    ) -> Result<(), ControlError> {
        for &network_id in rooms {
            let owner_revoked: Option<i64> = sqlx::query_scalar(
                "SELECT d.revoked_at_unix_secs
                 FROM rooms r
                 JOIN devices d ON d.peer_id = r.owner_peer_id
                 WHERE r.network_id = ?",
            )
            .bind(&network_id[..])
            .fetch_optional(&mut **tx)
            .await
            .map_err(db_err)?
            .flatten();
            if owner_revoked.is_none() {
                continue;
            }
            let successor: Option<Vec<u8>> = sqlx::query_scalar(
                "SELECT m.peer_id
                 FROM room_members m
                 JOIN devices d ON d.peer_id = m.peer_id
                 WHERE m.network_id = ?
                   AND m.revoked_at_unix_secs IS NULL
                   AND d.revoked_at_unix_secs IS NULL
                 ORDER BY m.joined_at_unix_secs ASC, m.peer_id ASC
                 LIMIT 1",
            )
            .bind(&network_id[..])
            .fetch_optional(&mut **tx)
            .await
            .map_err(db_err)?;
            if let Some(next_owner) = successor {
                sqlx::query(
                    "UPDATE rooms
                     SET owner_peer_id = ?, room_code_mac = NULL, room_code_expires_at_unix_secs = 0
                     WHERE network_id = ?",
                )
                .bind(&next_owner[..])
                .bind(&network_id[..])
                .execute(&mut **tx)
                .await
                .map_err(db_err)?;
            } else {
                // Freeze empty room (invalidate code); keep row so empty snapshot bumps and GC reaps it.
                sqlx::query(
                    "UPDATE rooms
                     SET room_code_mac = NULL, room_code_expires_at_unix_secs = 0
                     WHERE network_id = ?",
                )
                .bind(&network_id[..])
                .execute(&mut **tx)
                .await
                .map_err(db_err)?;
            }
        }
        Ok(())
    }

    async fn bump_rooms_tx(
        tx: &mut Transaction<'_, Sqlite>,
        rooms: impl IntoIterator<Item = [u8; 16]>,
        authority_key: &DeviceKey,
        now: u64,
    ) -> Result<u64, ControlError> {
        let mut bumped = 0u64;
        for network_id in rooms {
            let (_, _, subnet_str, _, ttl, grace, snap_ver) =
                Self::room_meta_tx(tx, network_id).await?;
            Self::mint_and_save_tx(
                tx,
                network_id,
                snap_ver,
                snap_ver + 1,
                (ttl, grace),
                &subnet_str,
                authority_key,
                now,
            )
            .await?;
            bumped += 1;
        }
        Ok(bumped)
    }

    pub async fn revoke_device(
        &self,
        target: PeerId,
        authority_key: &DeviceKey,
        now: u64,
    ) -> Result<u64, ControlError> {
        let _w = self.write_lock.lock().await;
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        let affected_rooms: std::collections::BTreeSet<[u8; 16]> =
            Self::revoke_device_inner_tx(&mut tx, target, now)
                .await?
                .into_iter()
                .collect();
        Self::reconcile_revoked_room_owners_tx(&mut tx, &affected_rooms).await?;
        let bumped = Self::bump_rooms_tx(&mut tx, affected_rooms, authority_key, now).await?;
        tx.commit().await.map_err(db_err)?;
        Ok(bumped)
    }

    pub async fn list_rooms(&self, caller: PeerId) -> Result<Vec<RoomSummaryDto>, ControlError> {
        let rows = sqlx::query(
            "SELECT r.network_id, r.room_name, r.owner_peer_id, r.snapshot_version, m.virtual_ip
             FROM rooms r
             JOIN room_members m ON m.network_id = r.network_id
             WHERE m.peer_id = ? AND m.revoked_at_unix_secs IS NULL
             ORDER BY r.created_at_unix_secs ASC",
        )
        .bind(&caller.0[..])
        .fetch_all(&self.pool)
        .await
        .map_err(db_err)?;
        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            let net_b: Vec<u8> = r.get("network_id");
            let owner_b: Vec<u8> = r.get("owner_peer_id");
            let vip_b: Vec<u8> = r.get("virtual_ip");
            let role = if owner_b.as_slice() == caller.0.as_slice() {
                "owner"
            } else {
                "member"
            };
            out.push(RoomSummaryDto {
                network_id: hex::encode(net_b),
                room_name: r.get("room_name"),
                role: role.to_owned(),
                virtual_ip: format_virtual_ip(&vip_b)?.to_string(),
                snapshot_version: u64_from_i64(r.get("snapshot_version"))?,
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
        let _w = self.write_lock.lock().await;
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        Self::ensure_active_member_tx(&mut tx, network_id, caller).await?;
        let (_, owner, subnet_str, _, ttl, grace, snap_ver) =
            Self::room_meta_tx(&mut tx, network_id).await?;
        let other_active: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM room_members
             WHERE network_id = ? AND peer_id != ? AND revoked_at_unix_secs IS NULL",
        )
        .bind(&network_id[..])
        .bind(&caller.0[..])
        .fetch_one(&mut *tx)
        .await
        .map_err(db_err)?;
        if owner == caller && other_active > 0 {
            return Err(ControlError::new(
                ErrorCode::Busy,
                axum::http::StatusCode::CONFLICT,
                "room owner cannot leave while other active members remain; delete room instead",
            ));
        }
        if other_active == 0 {
            sqlx::query("DELETE FROM rooms WHERE network_id = ?")
                .bind(&network_id[..])
                .execute(&mut *tx)
                .await
                .map_err(db_err)?;
            tx.commit().await.map_err(db_err)?;
            return Ok(None);
        }
        // Delete member row on voluntary leave so they can rejoin with the room code while ACL denies stay intact.
        sqlx::query("DELETE FROM room_members WHERE network_id = ? AND peer_id = ?")
            .bind(&network_id[..])
            .bind(&caller.0[..])
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;
        sqlx::query("DELETE FROM nat_candidate_leases WHERE network_id = ? AND peer_id = ?")
            .bind(&network_id[..])
            .bind(&caller.0[..])
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;
        let published = Self::mint_and_save_tx(
            &mut tx,
            network_id,
            snap_ver,
            snap_ver + 1,
            (ttl, grace),
            &subnet_str,
            authority_key,
            now,
        )
        .await?;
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
        let _w = self.write_lock.lock().await;
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        let rows = sqlx::query(
            "SELECT r.network_id
             FROM rooms r
             JOIN room_snapshots s ON s.network_id = r.network_id AND s.version = r.snapshot_version
             WHERE (s.issued_at_unix_secs + r.snapshot_ttl_secs + r.offline_grace_secs) <= ?",
        )
        .bind(u64_to_i64_ceil(cutoff))
        .fetch_all(&mut *tx)
        .await
        .map_err(db_err)?;
        let mut removed = Vec::with_capacity(rows.len());
        for row in rows {
            let net_b: Vec<u8> = row.get("network_id");
            let id = vec_to_arr::<16>(&net_b)?;
            sqlx::query("DELETE FROM rooms WHERE network_id = ?")
                .bind(&id[..])
                .execute(&mut *tx)
                .await
                .map_err(db_err)?;
            removed.push(id);
        }
        tx.commit().await.map_err(db_err)?;
        Ok(removed)
    }

    pub async fn delete_room(
        &self,
        caller: PeerId,
        network_id: [u8; 16],
    ) -> Result<(), ControlError> {
        let _w = self.write_lock.lock().await;
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        let (_, owner, _, _, _, _, _) = Self::room_meta_tx(&mut tx, network_id).await?;
        if owner != caller {
            return Err(ControlError::forbidden("only room owner may delete room"));
        }
        sqlx::query("DELETE FROM rooms WHERE network_id = ?")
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
        let _w = self.write_lock.lock().await;
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        let (_, owner, _, _, _, _, _) = Self::room_meta_tx(&mut tx, network_id).await?;
        if owner != caller {
            return Err(ControlError::forbidden(
                "only room owner may rotate room code",
            ));
        }
        let (code, code_mac) =
            Self::allocate_unique_room_code_tx(&mut tx, hmac_secret, now).await?;
        let exp = now.saturating_add(DEFAULT_ROOM_CODE_TTL_SECS);
        sqlx::query(
            "UPDATE rooms SET room_code_mac = ?, room_code_expires_at_unix_secs = ? WHERE network_id = ?",
        )
        .bind(&code_mac[..])
        .bind(i64_from_u64(exp)?)
        .bind(&network_id[..])
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
        tx.commit().await.map_err(db_err)?;
        Ok(RotateRoomCodeResponse {
            room_code: code.expose_once().to_owned(),
            room_code_expires_at_unix_secs: exp,
        })
    }

    pub async fn has_valid_bootstrap_passkey(
        &self,
        key_id: [u8; PASSKEY_KEY_ID_LEN],
        secret: &[u8],
        hmac_secret: &[u8; 32],
        permanent: bool,
        expected_max_uses: Option<u32>,
        now: u64,
    ) -> Result<bool, ControlError> {
        use subtle::ConstantTimeEq;
        let row = sqlx::query(
            "SELECT kind, secret_mac, expires_at_unix_secs, max_uses, use_count, revoked_at_unix_secs
             FROM passkeys WHERE key_id = ?",
        )
        .bind(&key_id[..])
        .fetch_optional(&self.pool)
        .await
        .map_err(db_err)?;
        let Some(row) = row else {
            return Ok(false);
        };
        let kind: String = row.get("kind");
        if kind != "enrollment" {
            return Ok(false);
        }
        let revoked: Option<i64> = row.get("revoked_at_unix_secs");
        if revoked.is_some() {
            return Ok(false);
        }
        let expires_at = opt_u64(row.get("expires_at_unix_secs"))?;
        if expires_at.is_none() != permanent || expires_at.is_some_and(|exp| exp <= now) {
            return Ok(false);
        }
        let max_uses: Option<u32> = row
            .get::<Option<i64>, _>("max_uses")
            .map(|v| v.max(0) as u32);
        let use_count = row.get::<i64, _>("use_count").max(0) as u32;
        if max_uses != expected_max_uses || max_uses.is_some_and(|m| use_count >= m) {
            return Ok(false);
        }
        let stored_mac: Vec<u8> = row.get("secret_mac");
        let computed = compute_passkey_mac(hmac_secret, secret);
        Ok(stored_mac.len() == computed.len() && bool::from(stored_mac.ct_eq(&computed[..])))
    }

    pub async fn create_bootstrap_passkey(
        &self,
        req: CreatePasskeyRequest,
        control_url: &str,
        authority_peer_id: PeerId,
        hmac_secret: &[u8; 32],
        now: u64,
        persist_token: impl FnOnce(&str) -> std::io::Result<()>,
    ) -> Result<CreatePasskeyResponse, ControlError> {
        self.create_passkey_inner(
            req,
            control_url,
            authority_peer_id,
            hmac_secret,
            now,
            Some(persist_token),
        )
        .await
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
                "room passkeys are disabled; use enrollment passkeys",
            ));
        }
        self.create_passkey_inner::<fn(&str) -> std::io::Result<()>>(
            req,
            control_url,
            authority_peer_id,
            hmac_secret,
            now,
            None,
        )
        .await
    }

    async fn create_passkey_inner<F>(
        &self,
        req: CreatePasskeyRequest,
        control_url: &str,
        authority_peer_id: PeerId,
        hmac_secret: &[u8; 32],
        now: u64,
        persist_token: Option<F>,
    ) -> Result<CreatePasskeyResponse, ControlError>
    where
        F: FnOnce(&str) -> std::io::Result<()>,
    {
        let (label, expires_at, max_uses) = validate_passkey_create_req(&req, now)?;
        let _w = self.write_lock.lock().await;
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        // Count only currently redeemable enrollment passkeys so expired/exhausted history
        // (kept for revocation provenance) never wedges server startup or issuance.
        let active_count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM passkeys
             WHERE kind = 'enrollment'
               AND revoked_at_unix_secs IS NULL
               AND (expires_at_unix_secs IS NULL OR expires_at_unix_secs > ?)
               AND (max_uses IS NULL OR use_count < max_uses)",
        )
        .bind(i64_from_u64(now)?)
        .fetch_one(&mut *tx)
        .await
        .map_err(db_err)?;
        if active_count as usize >= MAX_PASSKEYS_PER_SCOPE {
            return Err(ControlError::busy(
                axum::http::StatusCode::TOO_MANY_REQUESTS,
                "passkey limit reached",
            ));
        }
        let key_id = random_bytes::<PASSKEY_KEY_ID_LEN>()?;
        let secret = random_bytes::<PASSKEY_SECRET_LEN>()?;
        let secret_mac = compute_passkey_mac(hmac_secret, &secret);
        let canonical_url = ara_proto::passkey::parse_control_url(control_url)
            .map_err(ControlError::from_proto)?
            .canonical_url;
        let token = PasskeyToken {
            version: PASSKEY_VERSION,
            kind: PasskeyKind::Enrollment,
            control_url: canonical_url,
            authority_peer_id,
            key_id,
            secret: secret.to_vec(),
            label: label.clone(),
            expires_at_unix_secs: expires_at,
            max_uses,
        };
        let encoded = token.encode_token().map_err(ControlError::from_proto)?;
        let ins = sqlx::query(
            "INSERT INTO passkeys (key_id, kind, network_id, secret_mac, label, expires_at_unix_secs, max_uses, use_count, created_at_unix_secs)
             VALUES (?, 'enrollment', NULL, ?, ?, ?, ?, 0, ?)",
        )
        .bind(&key_id[..])
        .bind(&secret_mac[..])
        .bind(&label)
        .bind(opt_i64(expires_at)?)
        .bind(max_uses.map(i64::from))
        .bind(i64_from_u64(now)?)
        .execute(&mut *tx)
        .await;
        if let Err(err) = ins {
            if is_unique_violation(&err) {
                return Err(ControlError::busy(
                    axum::http::StatusCode::CONFLICT,
                    "passkey collision; retry",
                ));
            }
            return Err(db_err(err));
        }
        if let Some(persist) = persist_token {
            persist(&encoded).map_err(|err| {
                tracing::error!(error = %err, "failed to write bootstrap passkey file");
                ControlError::internal("failed to write bootstrap passkey file")
            })?;
        }
        tx.commit().await.map_err(db_err)?;
        Ok(CreatePasskeyResponse {
            key_id: hex::encode(key_id),
            kind: "enrollment".to_owned(),
            network_id: None,
            label,
            passkey_token: encoded,
            expires_at_unix_secs: expires_at,
            max_uses,
            created_at_unix_secs: now,
        })
    }

    pub async fn list_passkeys(
        &self,
        _caller: Option<PeerId>,
        _network_id: Option<[u8; 16]>,
    ) -> Result<Vec<PasskeySummaryDto>, ControlError> {
        let rows = sqlx::query(
            "SELECT key_id, kind, network_id, label, expires_at_unix_secs, max_uses, use_count, created_at_unix_secs, revoked_at_unix_secs
             FROM passkeys ORDER BY created_at_unix_secs DESC, key_id ASC",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(db_err)?;
        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            let kid: Vec<u8> = r.get("key_id");
            let net: Option<Vec<u8>> = r.get("network_id");
            let max_u: Option<i64> = r.get("max_uses");
            out.push(PasskeySummaryDto {
                key_id: hex::encode(kid),
                kind: r.get("kind"),
                network_id: net.map(hex::encode),
                label: r.get("label"),
                expires_at_unix_secs: opt_u64(r.get("expires_at_unix_secs"))?,
                max_uses: max_u.map(|v| v.max(0) as u32),
                use_count: r.get::<i64, _>("use_count").max(0) as u32,
                created_at_unix_secs: u64_from_i64(r.get("created_at_unix_secs"))?,
                revoked_at_unix_secs: opt_u64(r.get("revoked_at_unix_secs"))?,
            });
        }
        Ok(out)
    }

    pub async fn revoke_passkey(
        &self,
        _caller: Option<PeerId>,
        _network_id: Option<[u8; 16]>,
        key_id: [u8; PASSKEY_KEY_ID_LEN],
        authority_key: &DeviceKey,
        now: u64,
    ) -> Result<RevokePasskeyOutcome, ControlError> {
        let _w = self.write_lock.lock().await;
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        let row =
            sqlx::query("SELECT use_count, revoked_at_unix_secs FROM passkeys WHERE key_id = ?")
                .bind(&key_id[..])
                .fetch_optional(&mut *tx)
                .await
                .map_err(db_err)?
                .ok_or_else(|| ControlError::not_found("passkey not found"))?;
        let use_count = row.get::<i64, _>("use_count").max(0) as u32;
        let already_revoked: Option<i64> = row.get("revoked_at_unix_secs");
        if already_revoked.is_none() {
            sqlx::query("UPDATE passkeys SET revoked_at_unix_secs = ? WHERE key_id = ?")
                .bind(i64_from_u64(now)?)
                .bind(&key_id[..])
                .execute(&mut *tx)
                .await
                .map_err(db_err)?;
        }
        let redeemed_rows = sqlx::query("SELECT peer_id FROM passkey_redemptions WHERE key_id = ?")
            .bind(&key_id[..])
            .fetch_all(&mut *tx)
            .await
            .map_err(db_err)?;
        let untracked = use_count.saturating_sub(redeemed_rows.len() as u32);
        let mut revoked_peers = Vec::new();
        let mut affected_rooms = std::collections::BTreeSet::new();
        for r in redeemed_rows {
            let pid_b: Vec<u8> = r.get("peer_id");
            let pid = peer_from_bytes(&pid_b)?;
            for net_id in Self::revoke_device_inner_tx(&mut tx, pid, now).await? {
                affected_rooms.insert(net_id);
            }
            revoked_peers.push(pid);
        }
        Self::reconcile_revoked_room_owners_tx(&mut tx, &affected_rooms).await?;
        let snapshots_bumped =
            Self::bump_rooms_tx(&mut tx, affected_rooms, authority_key, now).await?;
        tx.commit().await.map_err(db_err)?;
        Ok(RevokePasskeyOutcome {
            revoked_peers,
            snapshots_bumped,
            untracked_redemptions: untracked,
        })
    }

    #[expect(clippy::too_many_arguments)]
    pub async fn redeem_passkey(
        &self,
        peer_id: PeerId,
        display_name: &str,
        presented_token: Option<&[u8]>,
        secret: &[u8],
        authority_key: &DeviceKey,
        hmac_secret: &[u8; 32],
        now: u64,
    ) -> Result<RedeemPasskeyResponse, ControlError> {
        self.redeem_passkey_with_policy(
            peer_id,
            display_name,
            presented_token,
            secret,
            authority_key,
            hmac_secret,
            false,
            now,
        )
        .await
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
        _restrict_new_device_to_enrollment: bool,
        now: u64,
    ) -> Result<RedeemPasskeyResponse, ControlError> {
        let _w = self.write_lock.lock().await;
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        // Check if existing device is re-authenticating or new device is enrolling.
        let dev_exists: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM devices WHERE peer_id = ?")
            .bind(&peer_id.0[..])
            .fetch_one(&mut *tx)
            .await
            .map_err(db_err)?;
        let (reg, room) = if dev_exists > 0 {
            let tok = presented_token
                .ok_or_else(|| ControlError::forbidden("existing device requires token"))?;
            Self::authenticate_device_tx(&mut tx, peer_id, tok, hmac_secret).await?;
            let (key_id, kind, net_opt, max_uses, use_count) =
                Self::lookup_passkey_tx(&mut tx, secret, hmac_secret, None, now).await?;
            let already_redeemed: i64 = sqlx::query_scalar(
                "SELECT EXISTS(SELECT 1 FROM passkey_redemptions WHERE key_id = ? AND peer_id = ?)",
            )
            .bind(&key_id[..])
            .bind(&peer_id.0[..])
            .fetch_one(&mut *tx)
            .await
            .map_err(db_err)?;
            let room = if kind == "enrollment" {
                if already_redeemed == 0 {
                    return Err(ControlError::forbidden("device already enrolled"));
                }
                None
            } else if kind == "room"
                && let Some(nid) = net_opt
            {
                if already_redeemed == 0 {
                    Self::record_passkey_use_tx(&mut tx, key_id, peer_id, max_uses, use_count, now)
                        .await?;
                }
                Some(
                    Self::join_room_by_network_tx(&mut tx, peer_id, nid, authority_key, now)
                        .await?,
                )
            } else {
                return Err(ControlError::forbidden("unsupported passkey kind"));
            };
            let reg_row =
                sqlx::query("SELECT registered_at_unix_secs FROM devices WHERE peer_id = ?")
                    .bind(&peer_id.0[..])
                    .fetch_one(&mut *tx)
                    .await
                    .map_err(db_err)?;
            (
                RegisterDeviceResponse {
                    peer_id: hex::encode(peer_id.0),
                    auth_token: hex::encode(tok),
                    authority_peer_id: hex::encode(authority_key.peer_id().0),
                    registered_at_unix_secs: u64_from_i64(reg_row.get("registered_at_unix_secs"))?,
                },
                room,
            )
        } else {
            let reg = Self::upsert_device_tx(
                &mut tx,
                peer_id,
                display_name,
                presented_token,
                true,
                Some(secret),
                authority_key.peer_id(),
                hmac_secret,
                now,
            )
            .await?;
            (reg, None)
        };
        tx.commit().await.map_err(db_err)?;
        Ok(RedeemPasskeyResponse {
            kind: if room.is_some() {
                "room".to_owned()
            } else {
                "enrollment".to_owned()
            },
            peer_id: reg.peer_id,
            auth_token: Some(reg.auth_token),
            authority_peer_id: reg.authority_peer_id,
            registered_at_unix_secs: reg.registered_at_unix_secs,
            room,
        })
    }
}

// Keep unused imports clean for helper checks.
#[allow(dead_code)]
fn _assert_types(_: BTreeMap<(), ()>, _: HashMap<(), ()>) {}
#[allow(dead_code)]
fn _assert_fns() {
    let _ = (parse_network_id,);
}

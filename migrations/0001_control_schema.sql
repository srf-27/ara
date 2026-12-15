-- Ara S4-1 Control Plane Schema (PostgreSQL 16+)
-- Invariants:
-- 1. Plaintext room codes are NEVER stored; only 16-byte HMAC-SHA256-128 digests (room_code_mac).
-- 2. Virtual IP allocation serializes per room via SELECT ... FOR UPDATE on `rooms` and enforces
--    storage-level uniqueness via UNIQUE (network_id, virtual_ip).
-- 3. Snapshot versions are strictly monotonic per network_id (anti-rollback enforced by both
--    `rooms.snapshot_version` guard and `trg_room_snapshots_no_rollback`).
-- 4. File transfer authorization (`room_file_grants` / `room_members.allow_files`) is independent
--    from overlay L3 membership and directional `room_acl_rules`.

CREATE TABLE IF NOT EXISTS devices (
    peer_id                 BYTEA PRIMARY KEY CHECK (octet_length(peer_id) = 32),
    credential_nonce        BYTEA NOT NULL CHECK (octet_length(credential_nonce) = 16),
    display_name            TEXT NOT NULL DEFAULT '' CHECK (char_length(display_name) <= 128),
    registered_at_unix_secs BIGINT NOT NULL CHECK (registered_at_unix_secs >= 0),
    revoked_at_unix_secs    BIGINT CHECK (
        revoked_at_unix_secs IS NULL OR revoked_at_unix_secs >= registered_at_unix_secs
    )
);

CREATE TABLE IF NOT EXISTS rooms (
    network_id                    BYTEA PRIMARY KEY CHECK (octet_length(network_id) = 16),
    room_name                     TEXT NOT NULL CHECK (char_length(btrim(room_name)) BETWEEN 1 AND 128),
    owner_peer_id                 BYTEA NOT NULL REFERENCES devices(peer_id),
    room_code_mac                 BYTEA NOT NULL UNIQUE CHECK (octet_length(room_code_mac) = 16),
    room_code_expires_at_unix_secs BIGINT NOT NULL CHECK (room_code_expires_at_unix_secs > 0),
    subnet_cidr                   CIDR NOT NULL,
    next_host_offset              BIGINT NOT NULL DEFAULT 1 CHECK (next_host_offset >= 1),
    snapshot_version              BIGINT NOT NULL DEFAULT 0 CHECK (snapshot_version >= 0),
    snapshot_ttl_secs             BIGINT NOT NULL DEFAULT 300 CHECK (snapshot_ttl_secs BETWEEN 30 AND 3600),
    offline_grace_secs            BIGINT NOT NULL DEFAULT 900 CHECK (offline_grace_secs BETWEEN 0 AND 86400),
    created_at_unix_secs          BIGINT NOT NULL CHECK (created_at_unix_secs >= 0)
);

CREATE TABLE IF NOT EXISTS room_members (
    network_id                     BYTEA NOT NULL REFERENCES rooms(network_id) ON DELETE CASCADE,
    peer_id                        BYTEA NOT NULL REFERENCES devices(peer_id),
    role                           TEXT NOT NULL CHECK (role IN ('owner', 'member')),
    virtual_ip                     BYTEA NOT NULL CHECK (octet_length(virtual_ip) IN (4, 16)),
    allow_files                    BOOLEAN NOT NULL DEFAULT FALSE,
    file_grant_expires_at_unix_secs BIGINT CHECK (
        file_grant_expires_at_unix_secs IS NULL OR file_grant_expires_at_unix_secs > 0
    ),
    joined_at_unix_secs            BIGINT NOT NULL CHECK (joined_at_unix_secs >= 0),
    revoked_at_unix_secs           BIGINT,
    PRIMARY KEY (network_id, peer_id),
    CONSTRAINT uq_room_member_virtual_ip UNIQUE (network_id, virtual_ip)
);

CREATE INDEX IF NOT EXISTS idx_room_members_active
    ON room_members (network_id)
    WHERE revoked_at_unix_secs IS NULL;

CREATE TABLE IF NOT EXISTS room_acl_rules (
    network_id           BYTEA NOT NULL REFERENCES rooms(network_id) ON DELETE CASCADE,
    src_peer_id          BYTEA NOT NULL REFERENCES devices(peer_id),
    dst_peer_id          BYTEA NOT NULL REFERENCES devices(peer_id),
    allow_network        BOOLEAN NOT NULL DEFAULT TRUE,
    updated_by_peer_id   BYTEA NOT NULL REFERENCES devices(peer_id),
    updated_at_unix_secs BIGINT NOT NULL CHECK (updated_at_unix_secs >= 0),
    PRIMARY KEY (network_id, src_peer_id, dst_peer_id),
    CONSTRAINT chk_acl_distinct_peers CHECK (src_peer_id <> dst_peer_id)
);

CREATE TABLE IF NOT EXISTS room_file_grants (
    network_id           BYTEA NOT NULL REFERENCES rooms(network_id) ON DELETE CASCADE,
    target_peer_id       BYTEA NOT NULL REFERENCES devices(peer_id),
    granted_by_peer_id   BYTEA NOT NULL REFERENCES devices(peer_id),
    allow_files          BOOLEAN NOT NULL,
    expires_at_unix_secs BIGINT CHECK (expires_at_unix_secs IS NULL OR expires_at_unix_secs > 0),
    updated_at_unix_secs BIGINT NOT NULL CHECK (updated_at_unix_secs >= 0),
    PRIMARY KEY (network_id, target_peer_id)
);

CREATE TABLE IF NOT EXISTS room_snapshots (
    network_id              BYTEA NOT NULL REFERENCES rooms(network_id) ON DELETE CASCADE,
    version                 BIGINT NOT NULL CHECK (version > 0),
    issued_at_unix_secs     BIGINT NOT NULL CHECK (issued_at_unix_secs >= 0),
    refresh_after_unix_secs BIGINT NOT NULL CHECK (refresh_after_unix_secs > issued_at_unix_secs),
    expires_at_unix_secs    BIGINT NOT NULL CHECK (expires_at_unix_secs >= refresh_after_unix_secs),
    payload                 BYTEA NOT NULL CHECK (octet_length(payload) BETWEEN 1 AND 1048576),
    signature               BYTEA NOT NULL CHECK (octet_length(signature) = 64),
    PRIMARY KEY (network_id, version)
);

CREATE OR REPLACE FUNCTION enforce_monotonic_snapshot_version()
RETURNS TRIGGER AS $$
DECLARE
    current_max BIGINT;
BEGIN
    SELECT COALESCE(MAX(version), 0)
      INTO current_max
      FROM room_snapshots
     WHERE network_id = NEW.network_id;

    IF NEW.version <= current_max THEN
        RAISE EXCEPTION 'snapshot rollback rejected for network_id: % <= %', NEW.version, current_max
            USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_room_snapshots_no_rollback ON room_snapshots;
CREATE TRIGGER trg_room_snapshots_no_rollback
    BEFORE INSERT OR UPDATE ON room_snapshots
    FOR EACH ROW
    EXECUTE FUNCTION enforce_monotonic_snapshot_version();

CREATE TABLE IF NOT EXISTS nat_candidate_leases (
    network_id                 BYTEA NOT NULL REFERENCES rooms(network_id) ON DELETE CASCADE,
    peer_id                    BYTEA NOT NULL REFERENCES devices(peer_id) ON DELETE CASCADE,
    generation                 BIGINT NOT NULL CHECK (generation >= 0),
    candidates_json            JSONB NOT NULL,
    lease_expires_at_unix_secs BIGINT NOT NULL CHECK (lease_expires_at_unix_secs > 0),
    updated_at_unix_secs       BIGINT NOT NULL CHECK (updated_at_unix_secs >= 0),
    PRIMARY KEY (network_id, peer_id)
);

CREATE INDEX IF NOT EXISTS idx_nat_candidate_leases_expiry
    ON nat_candidate_leases (network_id, lease_expires_at_unix_secs);

CREATE TABLE IF NOT EXISTS control_ingresses (
    ingress_id           TEXT PRIMARY KEY CHECK (char_length(btrim(ingress_id)) BETWEEN 1 AND 64),
    region               TEXT NOT NULL CHECK (char_length(btrim(region)) BETWEEN 1 AND 64),
    endpoint_url         TEXT NOT NULL CHECK (char_length(btrim(endpoint_url)) BETWEEN 1 AND 256),
    priority             INTEGER NOT NULL DEFAULT 100 CHECK (priority >= 0),
    healthy              BOOLEAN NOT NULL DEFAULT TRUE,
    updated_at_unix_secs BIGINT NOT NULL CHECK (updated_at_unix_secs >= 0)
);

CREATE TABLE IF NOT EXISTS relay_nodes (
    relay_id                   TEXT PRIMARY KEY CHECK (char_length(btrim(relay_id)) BETWEEN 1 AND 64),
    region                     TEXT NOT NULL CHECK (char_length(btrim(region)) BETWEEN 1 AND 64),
    peer_id                    BYTEA NOT NULL UNIQUE CHECK (octet_length(peer_id) = 32),
    udp_endpoint               TEXT NOT NULL CHECK (char_length(btrim(udp_endpoint)) BETWEEN 1 AND 128),
    tcp_endpoint               TEXT CHECK (
        tcp_endpoint IS NULL OR char_length(btrim(tcp_endpoint)) BETWEEN 1 AND 128
    ),
    capacity_mbps              INTEGER NOT NULL CHECK (capacity_mbps > 0),
    healthy                    BOOLEAN NOT NULL DEFAULT TRUE,
    lease_expires_at_unix_secs BIGINT NOT NULL CHECK (lease_expires_at_unix_secs > 0),
    updated_at_unix_secs       BIGINT NOT NULL CHECK (updated_at_unix_secs >= 0)
);

CREATE TABLE IF NOT EXISTS relay_interconnect_policies (
    src_relay_id          TEXT NOT NULL REFERENCES relay_nodes(relay_id) ON DELETE CASCADE,
    dst_relay_id          TEXT NOT NULL REFERENCES relay_nodes(relay_id) ON DELETE CASCADE,
    interconnect_endpoint TEXT NOT NULL CHECK (char_length(btrim(interconnect_endpoint)) BETWEEN 1 AND 128),
    route_cost            INTEGER NOT NULL DEFAULT 10 CHECK (route_cost >= 0),
    max_bandwidth_mbps    INTEGER NOT NULL CHECK (max_bandwidth_mbps > 0),
    enabled               BOOLEAN NOT NULL DEFAULT TRUE,
    updated_at_unix_secs  BIGINT NOT NULL CHECK (updated_at_unix_secs >= 0),
    PRIMARY KEY (src_relay_id, dst_relay_id),
    CONSTRAINT chk_relay_interconnect_distinct CHECK (src_relay_id <> dst_relay_id)
);

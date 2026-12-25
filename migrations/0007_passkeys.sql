-- Tailscale-style enrollment & room passkeys (0.2.0).
-- Invariant: plaintext passkey secrets are NEVER stored; only 16-byte HMAC-SHA256-128 digests.

CREATE TABLE IF NOT EXISTS passkeys (
    key_id               BYTEA PRIMARY KEY CHECK (octet_length(key_id) = 8),
    kind                 TEXT NOT NULL CHECK (kind IN ('enrollment', 'room')),
    network_id           BYTEA REFERENCES rooms(network_id) ON DELETE CASCADE,
    created_by_peer_id   BYTEA CHECK (created_by_peer_id IS NULL OR octet_length(created_by_peer_id) = 32),
    label                TEXT NOT NULL DEFAULT '' CHECK (char_length(label) <= 128),
    secret_mac           BYTEA NOT NULL UNIQUE CHECK (octet_length(secret_mac) = 16),
    expires_at_unix_secs BIGINT CHECK (expires_at_unix_secs IS NULL OR expires_at_unix_secs > 0),
    max_uses             INTEGER CHECK (max_uses IS NULL OR max_uses > 0),
    use_count            INTEGER NOT NULL DEFAULT 0 CHECK (use_count >= 0),
    created_at_unix_secs BIGINT NOT NULL CHECK (created_at_unix_secs >= 0),
    revoked_at_unix_secs BIGINT,
    CHECK (
        (kind = 'enrollment' AND network_id IS NULL)
        OR (kind = 'room' AND network_id IS NOT NULL)
    )
);

CREATE INDEX IF NOT EXISTS idx_passkeys_network
    ON passkeys (network_id, created_at_unix_secs DESC)
    WHERE network_id IS NOT NULL;

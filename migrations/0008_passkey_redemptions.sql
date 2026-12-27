-- Track passkey redemption provenance so revoking a passkey cascades to derived devices.

CREATE TABLE IF NOT EXISTS passkey_redemptions (
    key_id                BYTEA NOT NULL REFERENCES passkeys(key_id) ON DELETE CASCADE CHECK (octet_length(key_id) = 8),
    peer_id               BYTEA NOT NULL CHECK (octet_length(peer_id) = 32),
    redeemed_at_unix_secs BIGINT NOT NULL CHECK (redeemed_at_unix_secs >= 0),
    PRIMARY KEY (key_id, peer_id)
);

CREATE INDEX IF NOT EXISTS idx_passkey_redemptions_key_id
    ON passkey_redemptions (key_id);

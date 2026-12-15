-- Not rooms.snapshot_version. Only a trusted operator may provision a new
-- authority/network pair with an explicit eight-byte zero committed floor.
-- Fixed-width big-endian bytea preserves the complete unsigned C1 order.
CREATE TABLE control_snapshot_floors (
    authority     BYTEA NOT NULL CHECK (octet_length(authority) = 32),
    network_id    BYTEA NOT NULL CHECK (octet_length(network_id) = 16),
    committed_be  BYTEA NOT NULL CHECK (octet_length(committed_be) = 8),
    pending_be    BYTEA,
    payload       BYTEA,
    signature     BYTEA,
    PRIMARY KEY (authority, network_id),
    CHECK (
        (pending_be IS NULL AND payload IS NULL AND signature IS NULL)
        OR
        (pending_be IS NOT NULL AND octet_length(pending_be) = 8
            AND pending_be > committed_be
            AND payload IS NOT NULL AND octet_length(payload) BETWEEN 1 AND 1048576
            AND signature IS NOT NULL AND octet_length(signature) = 64)
    )
);

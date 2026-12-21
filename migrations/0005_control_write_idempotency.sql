-- Ara S4-1 transactional write idempotency (services.md "一次写入").
-- Security invariants:
-- 1. Keyed by (operator_peer_id, request_id); callers never share key namespaces.
-- 2. Only BLAKE3 request digests are stored; plaintext room codes and bearer tokens
--    must NEVER be persisted in `response_body` or `request_digest`.
-- 3. Checked and inserted inside the same database transaction as the mutation.

CREATE TABLE IF NOT EXISTS control_write_idempotency (
    operator_peer_id     BYTEA NOT NULL CHECK (octet_length(operator_peer_id) = 32),
    request_id           TEXT NOT NULL CHECK (char_length(request_id) BETWEEN 1 AND 128),
    operation            TEXT NOT NULL CHECK (char_length(btrim(operation)) BETWEEN 1 AND 64),
    scope_key            TEXT NOT NULL CHECK (char_length(scope_key) <= 160),
    request_digest       BYTEA NOT NULL CHECK (octet_length(request_digest) = 32),
    response_status      INTEGER NOT NULL CHECK (response_status BETWEEN 200 AND 299),
    response_body        BYTEA NOT NULL CHECK (octet_length(response_body) <= 1048576),
    created_at_unix_secs BIGINT NOT NULL CHECK (created_at_unix_secs >= 0),
    PRIMARY KEY (operator_peer_id, request_id)
);

-- Index created_at_unix_secs for bounded TTL pruning on control_write_idempotency.
CREATE INDEX IF NOT EXISTS idx_control_write_idempotency_created_at
    ON control_write_idempotency (created_at_unix_secs);

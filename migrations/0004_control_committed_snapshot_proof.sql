-- Existing rows intentionally have no committed snapshot proof. Only a
-- successful newer Stage/Commit can add one; never infer it from a version.
ALTER TABLE control_snapshot_floors
    ADD COLUMN committed_digest BYTEA,
    ADD COLUMN committed_payload BYTEA,
    ADD COLUMN committed_signature BYTEA,
    ADD CONSTRAINT control_snapshot_committed_proof CHECK (
        (committed_digest IS NULL AND committed_payload IS NULL AND committed_signature IS NULL)
        OR (
            committed_be > '\x0000000000000000'::bytea
            AND committed_digest IS NOT NULL AND octet_length(committed_digest) = 32
            AND committed_payload IS NOT NULL AND octet_length(committed_payload) BETWEEN 1 AND 1048576
            AND committed_signature IS NOT NULL AND octet_length(committed_signature) = 64
        )
    );

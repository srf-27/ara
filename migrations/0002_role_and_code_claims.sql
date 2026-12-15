-- The role is immutable even after relay rotation. Refuse ambiguous legacy data
-- rather than guessing who should own a key used for both purposes.
CREATE TABLE peer_roles (
    peer_id BYTEA PRIMARY KEY CHECK (octet_length(peer_id) = 32),
    role TEXT NOT NULL CHECK (role IN ('device', 'relay')),
    UNIQUE (peer_id, role)
);
INSERT INTO peer_roles SELECT peer_id, 'device' FROM devices;
INSERT INTO peer_roles SELECT peer_id, 'relay' FROM relay_nodes;
ALTER TABLE devices ADD COLUMN peer_role TEXT GENERATED ALWAYS AS ('device'::text) STORED,
    ADD FOREIGN KEY (peer_id,peer_role) REFERENCES peer_roles(peer_id,role);
ALTER TABLE relay_nodes ADD COLUMN peer_role TEXT GENERATED ALWAYS AS ('relay'::text) STORED,
    ADD FOREIGN KEY (peer_id,peer_role) REFERENCES peer_roles(peer_id,role);

-- Only a live invitation needs a unique digest. Keep the room, membership and
-- snapshot history when relinquishing an expired invitation.
ALTER TABLE rooms ALTER COLUMN room_code_mac DROP NOT NULL;

CREATE FUNCTION try_assign_room_code(target BYTEA, digest BYTEA, at_secs BIGINT)
RETURNS BOOLEAN LANGUAGE plpgsql AS $$
BEGIN
    PERFORM 1 FROM rooms WHERE network_id = target AND room_code_mac IS NULL
        AND room_code_expires_at_unix_secs > at_secs FOR UPDATE;
    IF NOT FOUND OR digest IS NULL THEN
        RETURN FALSE;
    END IF;
    UPDATE rooms SET room_code_mac = NULL WHERE room_code_mac = digest
        AND room_code_expires_at_unix_secs <= at_secs;
    UPDATE rooms SET room_code_mac = digest WHERE network_id = target;
    RETURN TRUE;
EXCEPTION WHEN unique_violation THEN
    -- PL/pgSQL rolls back this attempt, not the caller's room transaction.
    RETURN FALSE;
END;
$$;

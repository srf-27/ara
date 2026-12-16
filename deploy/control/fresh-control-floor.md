# Allocate a fresh C1 control domain

`ara-control provision-fresh-floor --authority-public-key <32-byte-public-key-hex>`

Supply `ARA_CONTROL_PROVISION_DATABASE_URL` from an operator-controlled secret source.
Verify independently that it points to the intended writable primary with migration
0003 already applied and that the public key is the intended pinned authority.
Use a separate provisioning login with CONNECT on the intended database and USAGE
on the trusted schema. The tested table privileges on control_snapshot_floors are
INSERT (authority, network_id, committed_be) and SELECT (authority, network_id)
for the conflict target. The command does not need UPDATE, DELETE, full-table SELECT,
migration privileges, runtime credentials, or the authority's private seed. It does
not apply migrations, seed directory state, start a listener, or accept a network ID.

A successful line contains the public `authority_peer_id` and newly allocated random
`network_id`. Record both through the independent provisioning channel and pin them
in every participant of this new control domain before issuing its first signed
snapshot with a positive version. This initializes only the version-zero floor.
First enrollment authorization, server identity pinning, and snapshot distribution
are separate requirements; this command does not enable the production listener.

Do not use this command to recover a lost database, a missing floor on an existing
domain, or a lost command result. The command does not accept a network ID, and
an existing (authority, network_id) pair stays unchanged. A failed or lost result
may still have inserted a fresh row; inspect the
operator database and provisioning records instead of blindly retrying. For an
existing domain, recover the independently trusted monotonic floor before serving;
if that is not possible, keep that domain closed and use a deliberately new scope
with separately verified participant pins. Restore/failover of the journal must not
lower the highest previously accepted floor.

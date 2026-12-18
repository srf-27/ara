# Allocate a fresh C1 control domain

`ara-control provision-fresh-floor --authority-public-key <32-byte-public-key-hex>`

Supply `ARA_CONTROL_PROVISION_DATABASE_URL` from an operator-controlled secret source.
Verify independently that it points to the intended writable primary with migration
0003 already applied and that the public key is the intended pinned authority.
Provisioning needs only 0003. Apply [migration 0004](../../migrations/0004_control_committed_snapshot_proof.sql)
before running an ingress or the Linux session probe.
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

## Inspect one prearranged session

From an already bound C1/mTLS session, a preregistered device may send
`GET /v1/session/ready` with its existing bearer token. HTTP 200 contains only
`{"status":"session-ready"}`; responses to this diagnostic are not cacheable.

This is a point-in-time check: the request must still have a valid signed
membership and the current committed floor, and its API and floor must share
the same PostgreSQL store. PostgreSQL must report it is not in recovery and
that the checked transaction is not read-only. The check does not attempt a
write, certify write commit or replication, grant enrollment, or imply HA.
Ordinary `/readyz` still returns 503 outside isolated development, including
when the caller has a bound C1 session.

### Linux operator probe (one loopback listener)

Run `ara-control probe-session-ready --port <port>` with a private anonymous
stdin pipe from an already trusted credential provider. The bounded JSON fields
are `authority_public_key_hex`, `bind_context_hex`, `server_cert_der_hex`,
`client_seed_hex`, `bearer_hex`, and `database` with `port`, `username`, `name`,
`password`, and `ca_pem`. Do not put the profile or credentials on the command
line, in shell history, or in logs. SQLx `PG*` connection overrides are rejected.

The proof database must be an independently provisioned loopback primary with a
SELECT-only account on the relevant `public.control_snapshot_floors` columns.
Configure its TLS certificate for the fixed reserve name `proof-db.ara.invalid`.
SQLx VerifyFull verifies that name and adds `ca_pem` to its built-in WebPKI roots;
this is not an exclusive CA pin. It never falls back to plaintext or writes the
floor. The C1 ingress certificate is independently exact-leaf pinned. Success
prints only `session-ready`; failure exits nonzero. This does not change ordinary
`/readyz`, configure HAProxy, or establish production HA.

## One loopback listener for prearranged peers

Use `ara-control --prearranged-profile --bind 127.0.0.1:<port>` only with an
already provisioned durable PostgreSQL floor. Keep the authority key, server
device key and device credentials separate. Supply the bounded public JSON on
stdin and close stdin. The original single-peer form still works. For a
roster, provide:

```json
{
  "signed_snapshot_hex": "<authority-signed snapshot frame>",
  "peers": [
    {
      "bind_context_hex": "<local C1 context for client A>",
      "client_cert_der_hex": "<pinned client A DER>"
    },
    {
      "bind_context_hex": "<local C1 context for client B>",
      "client_cert_der_hex": "<pinned client B DER>"
    }
  ]
}
```

Use one network, authority and server identity for the entire roster. There
may be at most eight entries, with distinct client identities, exact leaf
certificates and session IDs. Before advancing the durable floor, the launcher
checks that the signed snapshot includes the server and every pinned client
and that each leaf certificate matches its client's C1 identity.
The server selects the local context by the exact
client leaf after verified mutual TLS, not by a request header, source
address or the peer's proposed C1 context. The original C1 exporter, member,
epoch and durable floor checks remain in force; HTTP bearer rules and denial
of first-use registration are unchanged. The loopback listener allows eight
concurrent handshakes and at most 32 in-flight or live connections. This is
not a public listener, enrollment mechanism, or HA ingress.

## Keep live local ingresses on the same signed commit

Apply migration 0004 explicitly before deploying this version. It adds three
nullable columns to the existing floor row and does not backfill old rows or
grant privileges. An old row without proof, an old schema, or unavailable
proof permissions does not authorize a warm refresh. The scope may only be
renewed by a strictly newer, authority-signed commit through the existing
Stage/Commit path; never infer proof from the version number or recreate the
floor.

Do not mix pre-0004 writer binaries with these writers for the same floor.
An older writer may advance the version while leaving the previous proof
behind; new ingresses refuse that disagreement rather than silently reusing
it. Remove the old writer, then use a strictly newer authority-signed commit
through an upgraded writer to restore a matching version and proof.

The trusted control runtime and the optional read-only probe need SELECT
on committed_digest, committed_payload and committed_signature. A runtime that performs
Stage/Commit also needs UPDATE on these three columns, in addition to its
existing permissions on the original floor columns. Apply grants explicitly
under the operator's existing deployment policy; the application and
migration do not grant them. The separate provisioning login continues to
insert the original three columns only and does not need SELECT or UPDATE on
committed proof. Keep database parameter logging off and the floor
database/schema trusted.

A running, successfully initialized ingress can follow a strictly newer
committed proof for its pinned authority/network. The floor stores the
original payload/signature and scope-bound fingerprint in the same
transaction as the committed version. The follower checks the fingerprint,
re-verifies the exact signature/scope/version/expiry, and samples the floor
again before authorizing the pinned C1 peer. Pending, missing or mismatched
proof cannot open the latch; removal of either endpoint from the signed
membership denies the connection. Older and equal-version cold starts
remain refused. This is local signed-state convergence, not onboarding,
public ingress, or a cross-region HA guarantee.

//! Async storage only. Use a trusted writable database with parameter logging off.
//! A floor is never a grant. Pending denies all use, including after restart;
//! committed requires a strictly newer signed snapshot on C1 load.

use std::time::Duration;

use ara_identity::SnapshotVerifier;
use ara_proto::{ErrorCode, PeerId, control::SignedSnapshot};
use sha2::{Digest, Sha256};
use sqlx::{Row, postgres::PgRow};
use tokio::time::timeout;

use crate::{PgStore, model::random_bytes, system_clock};

#[derive(Debug, PartialEq)]
pub(crate) enum Floor {
    /// A legacy value without bound snapshot bytes; never authorizes a request.
    Committed(u64),
    Bound(u64, [u8; 32]),
    Pending(u64),
}

pub(crate) fn snapshot_digest(
    authority: PeerId,
    network_id: [u8; 16],
    version: u64,
    frame: &SignedSnapshot,
) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(b"Ara-Control-Committed-Snapshot-v1\0");
    hash.update(authority.0);
    hash.update(network_id);
    hash.update(version.to_be_bytes());
    hash.update((frame.payload.len() as u64).to_be_bytes());
    hash.update(&frame.payload);
    hash.update(&frame.signature);
    hash.finalize().into()
}

#[derive(Clone, Copy)]
pub(crate) enum Operation<'a> {
    Inspect,
    Stage(&'a SignedSnapshot),
    Commit(&'a SignedSnapshot),
}

pub(crate) type Reply<'a> =
    std::pin::Pin<Box<dyn Future<Output = Result<Floor, ErrorCode>> + Send + 'a>>;

pub(crate) type SnapshotReply<'a> =
    std::pin::Pin<Box<dyn Future<Output = Result<SignedSnapshot, ErrorCode>> + Send + 'a>>;

pub(crate) trait SignedFloor: Send + Sync {
    fn fetch_committed<'a>(
        &'a self,
        authority: PeerId,
        network_id: [u8; 16],
        version: u64,
        digest: [u8; 32],
    ) -> SnapshotReply<'a>;

    fn backed_by(&self, _pg: &PgStore) -> bool {
        false
    }

    fn apply<'a>(&'a self, authority: PeerId, network_id: [u8; 16], op: Operation<'a>)
    -> Reply<'a>;
}

impl SignedFloor for PgStore {
    fn fetch_committed<'a>(
        &'a self,
        authority: PeerId,
        network_id: [u8; 16],
        version: u64,
        digest: [u8; 32],
    ) -> SnapshotReply<'a> {
        Box::pin(self.read_committed_frame(authority, network_id, version, digest))
    }

    fn backed_by(&self, pg: &PgStore) -> bool {
        self.same_store(pg)
    }

    fn apply<'a>(
        &'a self,
        authority: PeerId,
        network_id: [u8; 16],
        op: Operation<'a>,
    ) -> Reply<'a> {
        Box::pin(self.control_floor(authority, network_id, op))
    }
}

#[cfg_attr(test, derive(Clone))]
struct Stored {
    committed: u64,
    committed_digest: Option<[u8; 32]>,
    #[cfg(test)]
    committed_frame: Option<SignedSnapshot>,
    pending: Option<(u64, SignedSnapshot)>,
}

fn version(bytes: Vec<u8>) -> Result<u64, ErrorCode> {
    Ok(u64::from_be_bytes(
        bytes.try_into().map_err(|_| ErrorCode::Busy)?,
    ))
}

fn unavailable(err: sqlx::Error) -> ErrorCode {
    tracing::warn!(error = %err, "control floor database error");
    ErrorCode::Busy
}

fn committed_digest(row: &PgRow, current: u64) -> Result<Option<[u8; 32]>, ErrorCode> {
    let raw: Option<Vec<u8>> = row.try_get("committed_digest").map_err(unavailable)?;
    let has_payload: bool = row.try_get("has_payload").map_err(unavailable)?;
    let has_signature: bool = row.try_get("has_signature").map_err(unavailable)?;
    match (raw, has_payload, has_signature) {
        (None, false, false) => Ok(None),
        (Some(d), true, true) if current != 0 => {
            Ok(Some(d.try_into().map_err(|_| ErrorCode::Busy)?))
        }
        _ => Err(ErrorCode::Busy),
    }
}

fn inspect(row: PgRow) -> Result<Floor, ErrorCode> {
    let committed = version(row.try_get("committed_be").map_err(unavailable)?)?;
    if let Some(pending) = row
        .try_get::<Option<Vec<u8>>, _>("pending_be")
        .map_err(unavailable)?
    {
        let pending = version(pending)?;
        if pending <= committed {
            return Err(ErrorCode::Busy);
        }
        return Ok(Floor::Pending(pending));
    }
    Ok(match committed_digest(&row, committed)? {
        Some(digest) => Floor::Bound(committed, digest),
        None => Floor::Committed(committed),
    })
}

impl Stored {
    fn read(row: PgRow) -> Result<Self, ErrorCode> {
        let committed = version(row.try_get("committed_be").map_err(unavailable)?)?;
        let pending: Option<Vec<u8>> = row.try_get("pending_be").map_err(unavailable)?;
        let payload: Option<Vec<u8>> = row.try_get("payload").map_err(unavailable)?;
        let signature: Option<Vec<u8>> = row.try_get("signature").map_err(unavailable)?;
        let pending = match (pending, payload, signature) {
            (None, None, None) => None,
            (Some(v), Some(payload), Some(signature))
                if (1..=SignedSnapshot::MAX_PAYLOAD).contains(&payload.len())
                    && signature.len() == 64 =>
            {
                let v = version(v)?;
                if v <= committed {
                    return Err(ErrorCode::Busy);
                }
                Some((
                    v,
                    SignedSnapshot {
                        payload: payload.into(),
                        signature: signature.into(),
                    },
                ))
            }
            _ => return Err(ErrorCode::Busy),
        };
        Ok(Self {
            committed,
            committed_digest: committed_digest(&row, committed)?,
            #[cfg(test)]
            committed_frame: None,
            pending,
        })
    }

    fn floor(&self) -> Floor {
        match &self.pending {
            Some((v, _)) => Floor::Pending(*v),
            None => match self.committed_digest {
                Some(digest) => Floor::Bound(self.committed, digest),
                None => Floor::Committed(self.committed),
            },
        }
    }

    fn transition(
        row: Option<Self>,
        authority: PeerId,
        network_id: [u8; 16],
        op: Operation<'_>,
        now: u64,
    ) -> Result<Self, ErrorCode> {
        let mut row = row.ok_or(ErrorCode::NotFound)?;
        let mut verifier = SnapshotVerifier::new(authority, network_id, row.committed)?;
        let signed = match op {
            Operation::Inspect => return Ok(row),
            Operation::Stage(s) | Operation::Commit(s) => s,
        };
        if now == 0 {
            return Err(ErrorCode::Expired);
        }
        // Both steps verify the original, including on recovery. Never trust stored
        // bytes as an authenticated request or reopen an already committed version.
        let v = verifier.apply(signed, now)?.version;
        let exact = row
            .pending
            .as_ref()
            .is_some_and(|(p, original)| *p == v && original == signed);
        if matches!(op, Operation::Commit(_)) {
            if !exact {
                return Err(ErrorCode::Rollback);
            }
            row.committed = v;
            row.committed_digest = Some(snapshot_digest(authority, network_id, v, signed));
            #[cfg(test)]
            {
                row.committed_frame = Some(signed.clone());
            }
            row.pending = None;
        } else {
            if !exact && row.pending.as_ref().is_some_and(|(p, _)| v <= *p) {
                return Err(ErrorCode::Rollback);
            }
            row.pending = Some((v, signed.clone()));
        }
        Ok(row)
    }
}

#[cfg(target_os = "linux")]
pub(crate) struct ProbeHead {
    pub(crate) version: u64,
    pub(crate) digest: [u8; 32],
    pub(crate) signed: SignedSnapshot,
}

/// A dedicated probe read: one committed row on the trusted primary, no row
/// locks or write privileges. Ingress still uses the separate Stage/Commit path.
#[cfg(target_os = "linux")]
pub(crate) async fn read_probe_head(
    pool: &sqlx::PgPool,
    authority: PeerId,
    network_id: [u8; 16],
) -> Result<ProbeHead, ErrorCode> {
    timeout(Duration::from_secs(5), async {
        let mut tx = pool.begin().await.map_err(unavailable)?;
        sqlx::raw_sql(
            "SET TRANSACTION READ ONLY;
             SET LOCAL statement_timeout = '4s';",
        )
        .execute(&mut *tx)
        .await
        .map_err(unavailable)?;
        let (committed, digest, payload, signature): (Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>) =
            sqlx::query_as(
                "SELECT committed_be, committed_digest, committed_payload, committed_signature
                 FROM public.control_snapshot_floors
                 WHERE authority=$1 AND network_id=$2 AND NOT pg_catalog.pg_is_in_recovery()
                   AND NOT pg_catalog.has_any_column_privilege(current_user, 'public.control_snapshot_floors', 'INSERT,UPDATE')
                   AND NOT pg_catalog.has_table_privilege(current_user, 'public.control_snapshot_floors', 'DELETE,TRUNCATE')
                   AND pending_be IS NULL AND payload IS NULL AND signature IS NULL
                   AND pg_catalog.octet_length(committed_digest)=32
                   AND pg_catalog.octet_length(committed_payload) BETWEEN 1 AND $3
                   AND pg_catalog.octet_length(committed_signature)=64",
            )
            .bind(&authority.0[..])
            .bind(&network_id[..])
            .bind(SignedSnapshot::MAX_PAYLOAD as i32)
            .fetch_optional(&mut *tx)
            .await
            .map_err(unavailable)?
            .ok_or(ErrorCode::Rollback)?;
        tx.commit().await.map_err(unavailable)?;
        let version = version(committed)?;
        let digest: [u8; 32] = digest.try_into().map_err(|_| ErrorCode::Rollback)?;
        let signed = SignedSnapshot {
            payload: payload.into(),
            signature: signature.into(),
        };
        if version == 0 || snapshot_digest(authority, network_id, version, &signed) != digest {
            return Err(ErrorCode::Rollback);
        }
        Ok(ProbeHead {
            version,
            digest,
            signed,
        })
    })
    .await
    .map_err(|_| ErrorCode::Busy)?
}

impl PgStore {
    /// For an operator with an already migrated writable database. Allocate a fresh
    /// scope, never recreate a missing floor for a previously issued network ID.
    /// The returned public ID must be pinned out of band before the first snapshot.
    pub async fn provision_fresh_control_floor(
        &self,
        authority: PeerId,
    ) -> Result<[u8; 16], ErrorCode> {
        let network_id = random_bytes::<16>().map_err(|e| e.code)?;
        SnapshotVerifier::new(authority, network_id, 0)?;
        if network_id == [0; 16] {
            return Err(ErrorCode::Crypto);
        }
        self.insert_fresh_control_floor(authority, network_id)
            .await?;
        Ok(network_id)
    }

    async fn insert_fresh_control_floor(
        &self,
        authority: PeerId,
        network_id: [u8; 16],
    ) -> Result<(), ErrorCode> {
        timeout(Duration::from_secs(5), async {
            let mut tx = self.pool().begin().await.map_err(unavailable)?;
            sqlx::raw_sql(
                "SET LOCAL synchronous_commit = on;
                 SET LOCAL lock_timeout = '3s';
                 SET LOCAL statement_timeout = '4s';",
            )
            .execute(&mut *tx)
            .await
            .map_err(unavailable)?;
            let written = sqlx::query(
                "INSERT INTO control_snapshot_floors(authority, network_id, committed_be)
                 VALUES ($1,$2,$3) ON CONFLICT (authority, network_id) DO NOTHING",
            )
            .bind(&authority.0[..])
            .bind(&network_id[..])
            .bind(&[0u8; 8][..])
            .execute(&mut *tx)
            .await
            .map_err(unavailable)?;
            if written.rows_affected() != 1 {
                return Err(ErrorCode::Rollback);
            }
            tx.commit().await.map_err(unavailable)?;
            Ok(())
        })
        .await
        .map_err(|_| ErrorCode::Busy)?
    }

    /// Read only the exact proof observed by an already running follower.
    /// The SQL guard is not an authorization: the caller verifies the digest,
    /// original authority signature, scope, expiry and observed version again.
    async fn read_committed_frame(
        &self,
        authority: PeerId,
        network_id: [u8; 16],
        observed: u64,
        digest: [u8; 32],
    ) -> Result<SignedSnapshot, ErrorCode> {
        timeout(Duration::from_secs(5), async {
            let mut tx = self.pool().begin().await.map_err(unavailable)?;
            sqlx::raw_sql("SET LOCAL lock_timeout = '3s'; SET LOCAL statement_timeout = '4s';")
                .execute(&mut *tx)
                .await
                .map_err(unavailable)?;
            let (payload, signature): (Vec<u8>, Vec<u8>) = sqlx::query_as(
                "SELECT committed_payload, committed_signature FROM control_snapshot_floors
                 WHERE authority=$1 AND network_id=$2 AND committed_be=$3 AND committed_digest=$4
                   AND pending_be IS NULL FOR SHARE",
            )
            .bind(&authority.0[..])
            .bind(&network_id[..])
            .bind(&observed.to_be_bytes()[..])
            .bind(&digest[..])
            .fetch_optional(&mut *tx)
            .await
            .map_err(unavailable)?
            .ok_or(ErrorCode::Rollback)?;
            tx.commit().await.map_err(unavailable)?;
            if !(1..=SignedSnapshot::MAX_PAYLOAD).contains(&payload.len()) || signature.len() != 64
            {
                return Err(ErrorCode::Busy);
            }
            Ok(SignedSnapshot {
                payload: payload.into(),
                signature: signature.into(),
            })
        })
        .await
        .map_err(|_| ErrorCode::Busy)?
    }

    /// Supply independently pinned scope, not values from the request. Each step
    /// commits separately. On any error deny use; a timeout may have committed.
    pub(crate) async fn control_floor(
        &self,
        authority: PeerId,
        network_id: [u8; 16],
        op: Operation<'_>,
    ) -> Result<Floor, ErrorCode> {
        timeout(Duration::from_secs(5), async {
            let mut tx = self.pool().begin().await.map_err(unavailable)?;
            sqlx::raw_sql(
                "SET LOCAL synchronous_commit = on;
                 SET LOCAL lock_timeout = '3s';
                 SET LOCAL statement_timeout = '4s';",
            )
            .execute(&mut *tx)
            .await
            .map_err(unavailable)?;
            if matches!(op, Operation::Inspect) {
                let row = sqlx::query(
                    "SELECT committed_be, pending_be, committed_digest,
                            committed_payload IS NOT NULL AS has_payload,
                            committed_signature IS NOT NULL AS has_signature
                     FROM control_snapshot_floors WHERE authority=$1 AND network_id=$2 FOR SHARE",
                )
                .bind(&authority.0[..])
                .bind(&network_id[..])
                .fetch_optional(&mut *tx)
                .await
                .map_err(unavailable)?
                .ok_or(ErrorCode::NotFound)?;
                let head = inspect(row)?;
                tx.commit().await.map_err(unavailable)?;
                return Ok(head);
            }
            let select_sql =
                "SELECT committed_be, pending_be, payload, signature, committed_digest,
                        committed_payload IS NOT NULL AS has_payload,
                        committed_signature IS NOT NULL AS has_signature
                 FROM control_snapshot_floors WHERE authority=$1 AND network_id=$2 FOR UPDATE";
            let row = sqlx::query(select_sql)
                .bind(&authority.0[..])
                .bind(&network_id[..])
                .fetch_optional(&mut *tx)
                .await
                .map_err(unavailable)?
                .map(Stored::read)
                .transpose()?;
            let next = Stored::transition(row, authority, network_id, op, system_clock()())?;
            {
                let pending = next.pending.as_ref();
                let committed_frame = match op {
                    Operation::Commit(frame) => Some(frame),
                    _ => None,
                };
                let result = sqlx::query(
                    "UPDATE control_snapshot_floors
                     SET committed_be=$3, pending_be=$4, payload=$5, signature=$6,
                         committed_digest=COALESCE($7, committed_digest),
                         committed_payload=COALESCE($8, committed_payload),
                         committed_signature=COALESCE($9, committed_signature)
                     WHERE authority=$1 AND network_id=$2",
                )
                .bind(&authority.0[..])
                .bind(&network_id[..])
                .bind(&next.committed.to_be_bytes()[..])
                .bind(pending.map(|(v, _)| v.to_be_bytes().to_vec()))
                .bind(pending.map(|(_, s)| s.payload.as_ref()))
                .bind(pending.map(|(_, s)| s.signature.as_ref()))
                .bind(
                    committed_frame
                        .and(next.committed_digest.as_ref())
                        .map(|d| &d[..]),
                )
                .bind(committed_frame.map(|s| s.payload.as_ref()))
                .bind(committed_frame.map(|s| s.signature.as_ref()))
                .execute(&mut *tx)
                .await
                .map_err(unavailable)?;
                if result.rows_affected() != 1 {
                    return Err(ErrorCode::Busy);
                }
            }
            tx.commit().await.map_err(unavailable)?;
            Ok(next.floor())
        })
        .await
        .map_err(|_| ErrorCode::Busy)?
    }
}

#[cfg(test)]
#[path = "floor_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "floor_memory.rs"]
pub(crate) mod memory;

#[cfg(all(test, target_os = "linux"))]
pub(crate) use tests::with_unix_floor;

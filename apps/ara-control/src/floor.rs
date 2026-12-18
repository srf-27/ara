//! Async storage only. Use a trusted writable database with parameter logging off.
//! A floor is never a grant. Pending denies all use, including after restart;
//! committed requires a strictly newer signed snapshot on C1 load.

use std::time::Duration;

use ara_identity::SnapshotVerifier;
use ara_proto::{ErrorCode, PeerId, control::SignedSnapshot};
use sqlx::{Row, postgres::PgRow};
use tokio::time::timeout;

use crate::{PgStore, model::random_bytes, system_clock};

#[derive(Debug, PartialEq)]
pub(crate) enum Floor {
    Committed(u64),
    Pending(u64),
}

#[derive(Clone, Copy)]
pub(crate) enum Operation<'a> {
    Inspect,
    Stage(&'a SignedSnapshot),
    Commit(&'a SignedSnapshot),
}

pub(crate) type Reply<'a> =
    std::pin::Pin<Box<dyn Future<Output = Result<Floor, ErrorCode>> + Send + 'a>>;

pub(crate) trait SignedFloor: Send + Sync {
    fn backed_by(&self, _pg: &PgStore) -> bool {
        false
    }

    fn apply<'a>(&'a self, authority: PeerId, network_id: [u8; 16], op: Operation<'a>)
    -> Reply<'a>;
}

impl SignedFloor for PgStore {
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
    pending: Option<(u64, SignedSnapshot)>,
}

fn version(bytes: Vec<u8>) -> Result<u64, ErrorCode> {
    Ok(u64::from_be_bytes(
        bytes.try_into().map_err(|_| ErrorCode::Busy)?,
    ))
}

fn unavailable(_: sqlx::Error) -> ErrorCode {
    ErrorCode::Busy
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
        Ok(Self { committed, pending })
    }

    fn floor(&self) -> Floor {
        match &self.pending {
            Some((v, _)) => Floor::Pending(*v),
            None => Floor::Committed(self.committed),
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
            let select_sql = if matches!(op, Operation::Inspect) {
                "SELECT committed_be, pending_be, payload, signature
                 FROM control_snapshot_floors WHERE authority=$1 AND network_id=$2 FOR SHARE"
            } else {
                "SELECT committed_be, pending_be, payload, signature
                 FROM control_snapshot_floors WHERE authority=$1 AND network_id=$2 FOR UPDATE"
            };
            let row = sqlx::query(select_sql)
                .bind(&authority.0[..])
                .bind(&network_id[..])
                .fetch_optional(&mut *tx)
                .await
                .map_err(unavailable)?
                .map(Stored::read)
                .transpose()?;
            let next = Stored::transition(row, authority, network_id, op, system_clock()())?;
            if !matches!(op, Operation::Inspect) {
                let pending = next.pending.as_ref();
                let result = sqlx::query(
                    "UPDATE control_snapshot_floors
                     SET committed_be=$3, pending_be=$4, payload=$5, signature=$6
                     WHERE authority=$1 AND network_id=$2",
                )
                .bind(&authority.0[..])
                .bind(&network_id[..])
                .bind(&next.committed.to_be_bytes()[..])
                .bind(pending.map(|(v, _)| v.to_be_bytes().to_vec()))
                .bind(pending.map(|(_, s)| s.payload.as_ref()))
                .bind(pending.map(|(_, s)| s.signature.as_ref()))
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

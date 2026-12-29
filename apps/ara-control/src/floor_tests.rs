use std::path::Path;

use ara_identity::DeviceKey;
use ara_proto::control::NetworkSnapshot;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};

use super::*;
use Floor::{Bound, Committed, Pending};
use Operation::{Commit, Inspect, Stage};

const NET: [u8; 16] = [7; 16];
const HIGH: u64 = 1 << 63;

fn authority() -> PeerId {
    DeviceKey::from_seed(&[1; 32]).peer_id()
}

fn snapshot(version: u64, expiry: u64) -> SignedSnapshot {
    DeviceKey::from_seed(&[1; 32])
        .sign_snapshot(&NetworkSnapshot {
            network_id: NET.to_vec().into(),
            version,
            expires_at_unix_secs: expiry,
            members: Vec::new(), // Revocation of the last endpoint must still advance.
            subnet_cidr: None,
            denied_pairs: Vec::new(),
        })
        .unwrap()
}

fn initial(committed: u64) -> Stored {
    Stored {
        committed,
        committed_digest: None,
        committed_frame: None,
        pending: None,
    }
}

#[test]
fn explicit_zero_missing_and_unsigned_order() {
    let zero = snapshot(0, 20);
    let inspect = |row| Stored::transition(row, authority(), NET, Inspect, 10).map(|s| s.floor());
    assert_eq!(inspect(None), Err(ErrorCode::NotFound));
    assert_eq!(inspect(Some(initial(0))), Ok(Committed(0)));
    assert_eq!(
        Stored::transition(None, authority(), NET, Stage(&zero), 10).err(),
        Some(ErrorCode::NotFound)
    );
    assert_eq!(
        Stored::transition(Some(initial(0)), authority(), NET, Stage(&zero), 10).err(),
        Some(ErrorCode::Rollback)
    );
    let versions = [0, 1, HIGH - 1, HIGH, u64::MAX];
    let ordered = versions.map(u64::to_be_bytes);
    assert!(ordered.is_sorted());
    for (expected, bytes) in versions.into_iter().zip(ordered) {
        assert_eq!(version(bytes.to_vec()), Ok(expected));
    }
    for len in [0, 7, 9] {
        assert_eq!(version(vec![0; len]), Err(ErrorCode::Busy));
    }
}

#[test]
fn pending_is_an_exact_latch_not_an_alternate_c1_load() {
    let old = snapshot(HIGH - 1, 20);
    let a = snapshot(HIGH, 20);
    let b = snapshot(HIGH, 21);
    let max = snapshot(u64::MAX, 22);
    let start = || Stored::transition(Some(initial(1)), authority(), NET, Stage(&a), 10).unwrap();
    let try_op =
        |op| Stored::transition(Some(start()), authority(), NET, op, 10).map(|s| s.floor());
    for op in [
        Stage(&old),
        Commit(&old),
        Stage(&b),
        Commit(&b),
        Commit(&max),
    ] {
        assert_eq!(try_op(op), Err(ErrorCode::Rollback));
    }
    assert_eq!(try_op(Stage(&a)), Ok(Pending(HIGH)));
    let chosen = snapshot_digest(authority(), NET, HIGH, &a);
    let different = snapshot_digest(authority(), NET, HIGH, &b);
    assert_ne!(chosen, different);
    assert_eq!(try_op(Commit(&a)), Ok(Bound(HIGH, chosen)));
    assert_eq!(
        Stored::transition(Some(start()), authority(), NET, Commit(&a), 20).err(),
        Some(ErrorCode::Expired)
    );
    let delayed = Stored::transition(Some(start()), authority(), NET, Stage(&max), 10).unwrap();
    assert_eq!(
        Stored::transition(Some(delayed), authority(), NET, Commit(&a), 11).err(),
        Some(ErrorCode::Rollback)
    );
    let newer = Stored::transition(Some(start()), authority(), NET, Stage(&max), 21).unwrap();
    let done = Stored::transition(Some(newer), authority(), NET, Commit(&max), 21).unwrap();
    assert_eq!(
        done.floor(),
        Bound(u64::MAX, snapshot_digest(authority(), NET, u64::MAX, &max))
    );
    assert_eq!(done.committed_frame, Some(max.clone()));
    for op in [Stage(&max), Commit(&max)] {
        assert_eq!(
            Stored::transition(Some(initial(done.committed)), authority(), NET, op, 21).err(),
            Some(ErrorCode::Rollback)
        );
    }
}

#[test]
fn neither_caller_nor_database_bytes_authenticate_a_request() {
    let s = snapshot(1, 20);
    let other = DeviceKey::from_seed(&[2; 32]).peer_id();
    let stage = |id, net, now| Stored::transition(Some(initial(0)), id, net, Stage(&s), now).err();
    assert_eq!(stage(other, NET, 10), Some(ErrorCode::Unauthenticated));
    assert_eq!(stage(authority(), [8; 16], 10), Some(ErrorCode::Forbidden));
    assert_eq!(stage(authority(), NET, 0), Some(ErrorCode::Expired));
    assert_eq!(stage(authority(), NET, 20), Some(ErrorCode::Expired));
    let forged = SignedSnapshot {
        signature: snapshot(2, 20).signature,
        ..s
    };
    for op in [Stage(&forged), Commit(&forged)] {
        let corrupt = Stored {
            committed: 0,
            committed_digest: None,
            committed_frame: None,
            pending: Some((1, forged.clone())),
        };
        assert_eq!(
            Stored::transition(Some(corrupt), authority(), NET, op, 10).err(),
            Some(ErrorCode::Unauthenticated)
        );
    }
}

const MIGRATIONS: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../migrations");

#[tokio::test]
async fn migration_resolves_an_independent_scoped_floor() {
    let migrations = crate::load_migrator(Path::new(MIGRATIONS)).await.unwrap();
    let sql = &migrations
        .migrations
        .iter()
        .find(|m| m.version == 3)
        .unwrap()
        .sql;
    for clause in [
        "CREATE TABLE control_snapshot_floors",
        "PRIMARY KEY (authority, network_id)",
        "octet_length(committed_be) = 8",
        "octet_length(pending_be) = 8",
        "pending_be > committed_be",
        "octet_length(payload) BETWEEN 1 AND 1048576",
        "octet_length(signature) = 64",
    ] {
        assert!(sql.as_ref().contains(clause), "{clause}");
    }
}

#[tokio::test]
async fn closed_pool_is_not_an_unprovisioned_or_zero_floor() {
    let pool = PgPoolOptions::new().connect_lazy_with(PgConnectOptions::new_without_pgpass());
    pool.close().await;
    let pg = PgStore::new(pool);
    assert_eq!(
        pg.provision_fresh_control_floor(authority()).await,
        Err(ErrorCode::Busy)
    );
    assert_eq!(
        pg.provision_fresh_control_floor(PeerId([0; 32])).await,
        Err(ErrorCode::Unauthenticated)
    );
    assert_eq!(
        pg.control_floor(authority(), NET, Inspect).await,
        Err(ErrorCode::Busy)
    );
}

async fn open(options: &PgConnectOptions) -> PgStore {
    PgStore::new(
        PgPoolOptions::new()
            .max_connections(1)
            .connect_with(options.clone())
            .await
            .unwrap(),
    )
}

async fn provision(pg: &PgStore, key: PeerId, net: [u8; 16]) {
    pg.insert_fresh_control_floor(key, net).await.unwrap();
}

async fn exercise(options: PgConnectOptions) {
    let first = open(&options).await;
    let id = authority();
    assert_eq!(
        first.provision_fresh_control_floor(id).await,
        Err(ErrorCode::Busy)
    );
    first.migrate(Path::new(MIGRATIONS)).await.unwrap();
    let second = open(&options).await;
    let generated = first.provision_fresh_control_floor(id).await.unwrap();
    assert_ne!(generated, [0; 16]);
    assert_eq!(
        second.control_floor(id, generated, Inspect).await,
        Ok(Committed(0))
    );
    let other = DeviceKey::from_seed(&[2; 32]).peer_id();
    let a = snapshot(HIGH - 1, u64::MAX);
    let conflict = snapshot(HIGH - 1, u64::MAX - 1);
    let b = snapshot(HIGH, u64::MAX);
    let max = snapshot(u64::MAX, u64::MAX);
    assert_eq!(
        first.control_floor(id, NET, Stage(&a)).await,
        Err(ErrorCode::NotFound)
    );
    let raced = tokio::join!(
        first.insert_fresh_control_floor(id, NET),
        second.insert_fresh_control_floor(id, NET)
    );
    assert!(matches!(
        raced,
        (Ok(()), Err(ErrorCode::Rollback)) | (Err(ErrorCode::Rollback), Ok(()))
    ));
    for (key, net) in [(id, [8; 16]), (other, NET)] {
        provision(&first, key, net).await;
    }
    assert_eq!(
        first.control_floor(id, NET, Commit(&a)).await,
        Err(ErrorCode::Rollback)
    );
    assert_eq!(
        first.control_floor(id, NET, Stage(&a)).await,
        Ok(Pending(HIGH - 1))
    );
    assert_eq!(
        second.insert_fresh_control_floor(id, NET).await,
        Err(ErrorCode::Rollback)
    );
    first.pool().close().await;
    assert_eq!(
        second.control_floor(id, [8; 16], Inspect).await,
        Ok(Committed(0))
    );
    assert_eq!(
        second.control_floor(other, NET, Inspect).await,
        Ok(Committed(0))
    );
    second.pool().close().await;

    let left = open(&options).await;
    let right = open(&options).await;
    assert_eq!(
        left.control_floor(id, NET, Inspect).await,
        Ok(Pending(HIGH - 1))
    );
    let mut reader = left.pool().begin().await.unwrap();
    sqlx::query("SELECT committed_be FROM control_snapshot_floors WHERE network_id=$1 FOR SHARE")
        .bind(&NET[..])
        .fetch_one(&mut *reader)
        .await
        .unwrap();
    assert_eq!(
        right.control_floor(id, NET, Inspect).await,
        Ok(Pending(HIGH - 1))
    );
    assert!(
        timeout(
            Duration::from_millis(200),
            right.control_floor(id, NET, Stage(&b))
        )
        .await
        .is_err()
    );
    reader.rollback().await.unwrap();
    assert_eq!(
        right.control_floor(id, NET, Inspect).await,
        Ok(Pending(HIGH - 1))
    );
    for op in [Stage(&conflict), Commit(&conflict)] {
        assert_eq!(
            right.control_floor(id, NET, op).await,
            Err(ErrorCode::Rollback)
        );
    }
    assert_eq!(
        left.control_floor(id, NET, Stage(&a)).await,
        Ok(Pending(HIGH - 1))
    );
    assert_eq!(
        right.control_floor(id, NET, Commit(&a)).await,
        Ok(Bound(HIGH - 1, snapshot_digest(id, NET, HIGH - 1, &a)))
    );
    assert_eq!(
        left.control_floor(id, NET, Commit(&a)).await,
        Err(ErrorCode::Rollback)
    );
    let (low, high) = tokio::join!(
        left.control_floor(id, NET, Stage(&b)),
        right.control_floor(id, NET, Stage(&max))
    );
    assert!(matches!(low, Ok(Pending(HIGH)) | Err(ErrorCode::Rollback)));
    assert_eq!(high, Ok(Pending(u64::MAX)));
    for op in [Stage(&b), Commit(&b)] {
        assert_eq!(
            left.control_floor(id, NET, op).await,
            Err(ErrorCode::Rollback)
        );
    }
    assert_eq!(
        right.control_floor(id, NET, Commit(&max)).await,
        Ok(Bound(u64::MAX, snapshot_digest(id, NET, u64::MAX, &max)))
    );
    left.pool().close().await;
    right.pool().close().await;

    let restarted = open(&options).await;
    assert_eq!(
        restarted.insert_fresh_control_floor(id, NET).await,
        Err(ErrorCode::Rollback)
    );
    assert_eq!(
        restarted.control_floor(id, NET, Inspect).await,
        Ok(Bound(u64::MAX, snapshot_digest(id, NET, u64::MAX, &max)))
    );
    for op in [Stage(&max), Commit(&max), Commit(&b)] {
        assert_eq!(
            restarted.control_floor(id, NET, op).await,
            Err(ErrorCode::Rollback)
        );
    }
    sqlx::raw_sql("SET default_transaction_read_only = on")
        .execute(restarted.pool())
        .await
        .unwrap();
    assert_eq!(
        restarted.provision_fresh_control_floor(id).await,
        Err(ErrorCode::Busy)
    );
    restarted.pool().close().await;
}

// No URL, user override, passfile or inherited SQLx startup options in the Unix lab.
fn unix_socket_dir(root: &str, present: impl Fn(&str) -> bool) -> Option<String> {
    let suffix = root.strip_prefix("/tmp/ara-pg-floor.")?;
    if !(6..=32).contains(&suffix.len())
        || !suffix.bytes().all(|c| c.is_ascii_alphanumeric())
        || [
            "ARA_TEST_DATABASE_URL",
            "PGHOST",
            "PGHOSTADDR",
            "PGPORT",
            "PGDATABASE",
            "PGUSER",
            "PGPASSWORD",
            "PGPASSFILE",
            "PGOPTIONS",
            "PGAPPNAME",
            "PGSSLMODE",
            "PGSSLROOTCERT",
            "PGSSLCERT",
            "PGSSLKEY",
        ]
        .into_iter()
        .any(present)
    {
        return None;
    }
    Some(format!("{root}/sock"))
}

#[test]
fn unix_lab_rejects_redirection_and_mixed_configuration() {
    const ROOT: &str = "/tmp/ara-pg-floor.abc123";
    assert_eq!(
        unix_socket_dir(ROOT, |_| false).as_deref(),
        Some("/tmp/ara-pg-floor.abc123/sock")
    );
    for root in [
        "",
        "ara-pg-floor.abc123",
        "/var/tmp/ara-pg-floor.abc123",
        "/tmp/ara-pg-floor.",
        "/tmp/ara-pg-floor.abc123/../other",
        "/tmp/ara-pg-floor.abc123/sock",
        "/tmp/ara-pg-floor.abc123?hostaddr=127.0.0.1",
        "postgres://localhost/ara_test_floor",
    ] {
        assert!(unix_socket_dir(root, |_| false).is_none());
    }
    for key in [
        "ARA_TEST_DATABASE_URL",
        "PGHOSTADDR",
        "PGUSER",
        "PGPASSWORD",
        "PGOPTIONS",
    ] {
        assert!(unix_socket_dir(ROOT, |name| name == key).is_none());
    }
}

fn trusted_parents(uid: u32, top: Option<(u32, u32)>, tmp: Option<(u32, u32)>) -> bool {
    if uid == 0 {
        return false;
    }
    match (top, tmp) {
        // Standard host: root controls both directories and sticky /tmp protects other users' entries.
        (Some((0, root_mode)), Some((0, tmp_mode))) => {
            root_mode & 0o022 == 0 && tmp_mode & 0o1000 != 0
        }
        // Private cloud mounts: only our non-root UID can write either parent.
        (Some((a, 0o755)), Some((b, 0o755))) => a == uid && b == uid,
        _ => false,
    }
}

#[test]
fn unix_lab_requires_one_complete_parent_profile() {
    let top = Some((0, 0o755));
    let sticky = Some((0, 0o1777));
    let private = Some((1000, 0o755));
    assert!(trusted_parents(1000, top, sticky));
    assert!(trusted_parents(1000, private, private));
    assert!(!trusted_parents(0, top, sticky));
    for (a, b) in [
        (top, top),
        (Some((0, 0o775)), sticky),
        (top, private),
        (private, sticky),
        (Some((1001, 0o755)), Some((1001, 0o755))),
        (Some((1000, 0o775)), private),
        (private, Some((1000, 0o757))),
        (private, Some((1000, 0o1777))),
        (None, private),
        (top, None),
    ] {
        assert!(!trusted_parents(1000, a, b));
    }
}

#[cfg(target_os = "linux")]
fn canonical_parent(path: &str) -> Option<(u32, u32)> {
    use std::{ffi::OsStr, fs, os::unix::fs::MetadataExt};

    let meta = fs::symlink_metadata(path).ok()?;
    (meta.is_dir() && fs::canonicalize(path).ok()?.as_os_str() == OsStr::new(path))
        .then_some((meta.uid(), meta.mode() & 0o7777))
}

#[cfg(target_os = "linux")]
#[test]
fn unix_lab_rejects_aliases_and_symlink_parents() {
    assert!(canonical_parent("/tmp/..").is_none());
    assert!(canonical_parent("/proc/self").is_none());
}

#[cfg(target_os = "linux")]
fn lab_options() -> PgConnectOptions {
    use std::{
        fs,
        os::unix::fs::{FileTypeExt, MetadataExt},
    };

    let root = std::env::var("ARA_TEST_PG_UNIX_ROOT").unwrap_or_default();
    let dir =
        unix_socket_dir(&root, |key| std::env::var_os(key).is_some()).expect("invalid Unix lab");
    let uid = fs::metadata("/proc/self").unwrap().uid();
    assert!(trusted_parents(
        uid,
        canonical_parent("/"),
        canonical_parent("/tmp")
    ));
    for path in [&root, &dir] {
        let meta = fs::symlink_metadata(path).unwrap();
        assert!(meta.is_dir() && meta.uid() == uid && meta.mode() & 0o7777 == 0o700);
    }
    let socket = fs::symlink_metadata(Path::new(&dir).join(".s.PGSQL.55497")).unwrap();
    assert!(socket.file_type().is_socket() && socket.uid() == uid && socket.nlink() == 1);

    PgConnectOptions::new_without_pgpass()
        .host(&dir)
        .socket(&dir)
        .port(55497)
        .database("ara_test_floor")
        .username("ara_floor_lab")
}

#[cfg(not(target_os = "linux"))]
fn lab_options() -> PgConnectOptions {
    assert!(std::env::var_os("ARA_TEST_PG_UNIX_ROOT").is_none());
    let options = std::env::var("ARA_TEST_DATABASE_URL")
        .ok()
        .and_then(|s| s.parse::<PgConnectOptions>().ok())
        .expect("dedicated test URL required");
    assert!(options.get_host() == "127.0.0.1");
    assert!(options.get_socket().is_none() && options.get_options().is_none());
    assert!(
        options
            .get_database()
            .is_some_and(|name| name.starts_with("ara_test_"))
    );
    options.hostaddr(std::net::Ipv4Addr::LOCALHOST)
}

#[tokio::test]
#[ignore = "requires an explicitly approved disposable local ara_test_* PostgreSQL database"]
async fn optional_live_control_floor() {
    in_lab(exercise).await;
}

async fn in_lab<F>(exercise: impl FnOnce(PgConnectOptions) -> F)
where
    F: Future<Output = ()> + Send + 'static,
{
    let options = lab_options();
    let admin = open(&options).await;
    let db: String = sqlx::query_scalar("SELECT current_database()")
        .fetch_one(admin.pool())
        .await
        .unwrap();
    assert_eq!(Some(db.as_str()), options.get_database());
    #[cfg(target_os = "linux")]
    assert!(
        sqlx::query_scalar::<_, bool>(
            "SELECT inet_client_addr() IS NULL AND inet_server_addr() IS NULL
            AND current_user = 'ara_floor_lab' AND current_setting('port') = '55497'
            AND current_setting('listen_addresses') = ''",
        )
        .fetch_one(admin.pool())
        .await
        .unwrap()
    );
    let schema = format!(
        "ara_floor_{}",
        hex::encode(crate::model::random_bytes::<16>().unwrap())
    );
    sqlx::query(sqlx::AssertSqlSafe(format!("CREATE SCHEMA {schema}")))
        .execute(admin.pool())
        .await
        .unwrap();
    let test = tokio::spawn(exercise(
        options.options([("search_path", schema.as_str())]),
    ))
    .await;
    sqlx::query(sqlx::AssertSqlSafe(format!("DROP SCHEMA {schema} CASCADE")))
        .execute(admin.pool())
        .await
        .unwrap();
    admin.pool().close().await;
    test.unwrap();
}

#[cfg(target_os = "linux")]
pub(crate) async fn with_unix_floor<F>(check: fn(PgStore, PgStore) -> F)
where
    F: Future<Output = ()> + Send + 'static,
{
    in_lab(move |options| async move {
        let left = open(&options).await;
        left.migrate(Path::new(MIGRATIONS)).await.unwrap();
        provision(&left, authority(), NET).await;
        let right = open(&options).await;
        // Join even a panicking check before closing pools and dropping the schema.
        let result = tokio::spawn(timeout(
            Duration::from_secs(60),
            check(left.clone(), right.clone()),
        ))
        .await;
        left.pool().close().await;
        right.pool().close().await;
        result.unwrap().expect("bridge check timed out");
    })
    .await;
}

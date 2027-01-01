//! S6-2 integration tests for production C7 service boundaries, framing, replay/dedupe,
//! persisted ID ranges, single-subscription telemetry coalescing, revisioned Policy CAS,
//! single-use grants, and sanitized diagnostics export.

use std::{
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use ara_client::ipc::{
    C7Backend, C7Service, CachedWriteOutcome, ConnectionState, FileGrantPurpose, FileGrantStore,
    MAX_WRITE_ENTRIES, OperationQueryResult, PolicyRevisionStore, RequestRangeAllocator,
    SanitizedDiagnostics, ServiceCapabilities, WriteDedupeTable, encode_c7_request,
    read_c7_frame_buffered_with_deadline, read_c7_response, serve_c7_connection, write_c7_frame,
};
use ara_proto::{
    ErrorCode, SessionId,
    ipc::{AcceptFile, Body, Command, MAX_REQUEST_LEN, Mode, Policy, SendFile, Snapshot},
};
use tokio::{io::AsyncWriteExt, sync::Mutex};

struct FakeBackend {
    authorized: bool,
    seq: u64,
    room_creates: Arc<AtomicUsize>,
    file_sends: Arc<AtomicUsize>,
    file_accepts: Arc<AtomicUsize>,
    policy_applies: Arc<AtomicUsize>,
    repairs: Arc<AtomicUsize>,
    diag_dir: PathBuf,
    fail_diag: bool,
    fail_apply_policy: Option<ErrorCode>,
    room_code: String,
    policy: Policy,
}

impl FakeBackend {
    fn new(diag_dir: PathBuf) -> Self {
        Self {
            authorized: true,
            seq: 1,
            room_creates: Arc::new(AtomicUsize::new(0)),
            file_sends: Arc::new(AtomicUsize::new(0)),
            file_accepts: Arc::new(AtomicUsize::new(0)),
            policy_applies: Arc::new(AtomicUsize::new(0)),
            repairs: Arc::new(AtomicUsize::new(0)),
            diag_dir,
            fail_diag: false,
            fail_apply_policy: None,
            room_code: "004219".to_owned(),
            policy: Policy {
                mode: Mode::Auto as i32,
                tcp_split: true,
                redundancy: true,
                file_bytes_per_sec: 0,
                disable_offload: false,
            },
        }
    }
}

impl C7Backend for FakeBackend {
    fn authorize_user(&self, _principal: [u8; 32]) -> Result<(), ErrorCode> {
        if self.authorized {
            Ok(())
        } else {
            Err(ErrorCode::Forbidden)
        }
    }

    fn snapshot(&mut self) -> Snapshot {
        let s = self.seq;
        self.seq = self.seq.saturating_add(1);
        Snapshot {
            sequence: s,
            room_name: Some("lab".to_owned()),
            preferred: Some(self.policy.clone()),
            effective: Some(self.policy.clone()),
            ..Snapshot::default()
        }
    }

    fn create_room(&mut self, name: &str) -> Result<String, ErrorCode> {
        if name.trim().is_empty() {
            return Err(ErrorCode::InvalidFrame);
        }
        self.room_creates.fetch_add(1, Ordering::SeqCst);
        Ok(self.room_code.clone())
    }

    fn join_room(&mut self, _code: &str) -> Result<(), ErrorCode> {
        Ok(())
    }

    fn leave_room(&mut self) -> Result<(), ErrorCode> {
        Ok(())
    }

    fn send_file(
        &mut self,
        _peer_id: [u8; 32],
        _grant: ara_client::ipc::RedeemedGrant,
    ) -> Result<u64, ErrorCode> {
        self.file_sends.fetch_add(1, Ordering::SeqCst);
        Ok(9_007_199_254_740_997)
    }

    fn accept_file(
        &mut self,
        _transfer_id: u64,
        _grant: ara_client::ipc::RedeemedGrant,
    ) -> Result<(), ErrorCode> {
        self.file_accepts.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }

    fn decline_file(&mut self, _transfer_id: u64) -> Result<(), ErrorCode> {
        Ok(())
    }

    fn pause_transfer(&mut self, _transfer_id: u64) -> Result<(), ErrorCode> {
        Ok(())
    }

    fn resume_transfer(&mut self, _transfer_id: u64) -> Result<(), ErrorCode> {
        Ok(())
    }

    fn cancel_transfer(&mut self, _transfer_id: u64) -> Result<(), ErrorCode> {
        Ok(())
    }

    fn apply_policy(&mut self, next: Policy) -> Result<Policy, ErrorCode> {
        if let Some(err) = self.fail_apply_policy {
            return Err(err);
        }
        self.policy_applies.fetch_add(1, Ordering::SeqCst);
        self.policy = next.clone();
        Ok(next)
    }

    fn repair_network(&mut self) -> Result<(), ErrorCode> {
        self.repairs.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }

    fn export_diagnostics(
        &mut self,
        policy_revision: u64,
    ) -> Result<(PathBuf, Vec<u8>), ErrorCode> {
        if self.fail_diag {
            return Err(ErrorCode::Unspecified);
        }
        let dest = self.diag_dir.join(format!("diag-{}.txt", self.seq));
        let diag = SanitizedDiagnostics {
            schema_version: 1,
            online_peers: 3,
            total_peers: 4,
            active_transfers: 1,
            game_p99_ms: 21,
            tx_bytes_per_sec: 4096,
            effective_mode: Mode::try_from(self.policy.mode).unwrap_or(Mode::Auto),
            policy_revision,
            metrics: None,
        };
        Ok((dest, diag.to_sanitized_bytes()))
    }
}

fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "ara-s6-2-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(&dir).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    dir
}

#[test]
fn persisted_request_id_ranges_never_overlap_or_wrap() {
    let dir = temp_dir("ranges");
    {
        let mut alloc = RequestRangeAllocator::open(dir.clone()).unwrap();
        let cli = alloc.allocate("cli", 1000).unwrap();
        let gui = alloc.allocate("desktop", 2000).unwrap();
        assert_eq!((cli.start, cli.end_inclusive), (1, 1000));
        assert_eq!((gui.start, gui.end_inclusive), (1001, 3000));
        assert!(cli.contains(1) && cli.contains(1000) && !cli.contains(1001));
        assert!(alloc.allocate("bad", 0).is_err());
        assert!(alloc.allocate(" ", 10).is_err());
    }
    // Reopen continues monotonically from persisted high-water mark, and coexists with WriteDedupeTable lock.
    let mut reopened = RequestRangeAllocator::open(dir.clone()).unwrap();
    let _writes_same_dir = WriteDedupeTable::open(dir.clone(), 4).unwrap();
    assert_eq!(reopened.next_free_id(), 3001);
    let cli2 = reopened.allocate("cli-2", 50).unwrap();
    assert_eq!((cli2.start, cli2.end_inclusive), (3001, 3050));

    // Overflow / wraparound strictly rejected.
    assert_eq!(
        reopened.allocate("huge", u64::MAX),
        Err(ErrorCode::InvalidLength)
    );
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn allocate_request_range_skips_existing_writes_without_wasting_high_ids() {
    use ara_proto::ipc::v2::{BodyV2, CommandV2, RequestRange};

    let dir = temp_dir("range-skip");
    let principal = [0x44; 32];
    let session = SessionId([0x55; 16]);
    let backend = FakeBackend::new(dir.clone());
    let initial_policy = backend.policy.clone();
    let mut service = C7Service::with_stores(
        ServiceCapabilities::full(),
        PolicyRevisionStore::in_memory(),
        RequestRangeAllocator::in_memory(),
        WriteDedupeTable::in_memory(16),
        FileGrantStore::default(),
        initial_policy,
        backend,
    );
    let mut conn = ConnectionState::new(1);
    let now = Instant::now();

    assert!(matches!(
        service.dispatch(
            &mut conn,
            principal,
            session,
            11,
            Command::RepairNetwork(()),
            now,
        ),
        Body::Success(())
    ));
    assert!(matches!(
        service.dispatch(
            &mut conn,
            principal,
            session,
            1_000_000,
            Command::RepairNetwork(()),
            now,
        ),
        Body::Success(())
    ));
    assert_eq!(
        service.dispatch_v2(
            &mut conn,
            principal,
            session,
            1,
            CommandV2::AllocateRequestRange(64),
            now,
        ),
        BodyV2::RequestRange(RequestRange {
            start: 12,
            end_inclusive: 75,
        })
    );
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn separate_read_ack_write_tables_and_idempotent_writes_and_policy_cas() {
    let dir = temp_dir("tables");
    let principal = [0x11; 32];
    let session = SessionId([0x22; 16]);
    let source_path = dir.join("src.bin");
    std::fs::write(&source_path, b"hello").unwrap();
    let dest_path = dir.join("dst.bin");

    let backend = FakeBackend::new(dir.clone());
    let room_creates = backend.room_creates.clone();
    let file_sends = backend.file_sends.clone();
    let file_accepts = backend.file_accepts.clone();
    let initial_policy = backend.policy.clone();

    let mut grants = FileGrantStore::default();
    let now = Instant::now();
    let send_grant = grants
        .issue(
            principal,
            session,
            FileGrantPurpose::SendSource,
            source_path,
            Duration::from_secs(60),
            now,
        )
        .unwrap();
    let recv_grant = grants
        .issue(
            principal,
            session,
            FileGrantPurpose::ReceiveDestination,
            dest_path,
            Duration::from_secs(60),
            now,
        )
        .unwrap();

    let mut svc = C7Service::with_policy_store(
        ServiceCapabilities::full(),
        PolicyRevisionStore::open(dir.clone()).unwrap(),
        WriteDedupeTable::open(dir.clone(), MAX_WRITE_ENTRIES).unwrap(),
        grants,
        initial_policy.clone(),
        backend,
    );
    let mut conn = ConnectionState::new(1);

    // 4096 reads must never touch write dedupe table, and evicted reads fail with Replay across ALL tables.
    for id in 1..=4096u64 {
        assert!(matches!(
            svc.dispatch(
                &mut conn,
                principal,
                session,
                id,
                Command::GetSnapshot(()),
                now
            ),
            Body::Snapshot(_)
        ));
    }
    assert_eq!(svc.write_table_len(), 0);
    assert_eq!(
        svc.dispatch(
            &mut conn,
            principal,
            session,
            1,
            Command::GetSnapshot(()),
            now
        ),
        Body::Error(ErrorCode::Replay as i32)
    );
    assert_eq!(
        svc.dispatch(
            &mut conn,
            principal,
            session,
            1,
            Command::CreateRoom("after-evict".to_owned()),
            now
        ),
        Body::Error(ErrorCode::Replay as i32)
    );
    assert_eq!(
        svc.dispatch(
            &mut conn,
            principal,
            session,
            1,
            Command::SubscribeTelemetry(1),
            now
        ),
        Body::Error(ErrorCode::Replay as i32)
    );
    assert_eq!(
        svc.dispatch(
            &mut conn,
            principal,
            session,
            1,
            Command::AckTelemetry(1),
            now
        ),
        Body::Error(ErrorCode::Replay as i32)
    );

    // CreateRoom executed exactly once on retry; different args return Replay.
    let create = Command::CreateRoom("alpha".to_owned());
    assert_eq!(
        svc.dispatch(&mut conn, principal, session, 5000, create.clone(), now),
        Body::RoomCode("004219".to_owned())
    );
    assert_eq!(
        svc.dispatch(&mut conn, principal, session, 5000, create, now),
        Body::RoomCode("004219".to_owned())
    );
    assert_eq!(room_creates.load(Ordering::SeqCst), 1);
    assert_eq!(
        svc.dispatch(
            &mut conn,
            principal,
            session,
            5000,
            Command::CreateRoom("beta".to_owned()),
            now
        ),
        Body::Error(ErrorCode::Replay as i32)
    );

    // SendFile retry does NOT re-consume grant or double-execute backend.
    let send_cmd = Command::SendFile(SendFile {
        peer_id: vec![0x33; 32].into(),
        source_grant: send_grant.token.to_vec().into(),
    });
    assert_eq!(
        svc.dispatch(&mut conn, principal, session, 5001, send_cmd.clone(), now),
        Body::TransferId(9_007_199_254_740_997)
    );
    assert_eq!(
        svc.dispatch(&mut conn, principal, session, 5001, send_cmd, now),
        Body::TransferId(9_007_199_254_740_997)
    );
    assert_eq!(file_sends.load(Ordering::SeqCst), 1);

    // AcceptFile consumes its grant once; using the same grant under a new ID fails.
    let accept_cmd = Command::AcceptFile(AcceptFile {
        transfer_id: 9_007_199_254_740_997,
        destination_grant: recv_grant.token.to_vec().into(),
    });
    assert_eq!(
        svc.dispatch(&mut conn, principal, session, 5002, accept_cmd.clone(), now),
        Body::Success(())
    );
    assert_eq!(
        svc.dispatch(&mut conn, principal, session, 5003, accept_cmd, now),
        Body::Error(ErrorCode::Forbidden as i32)
    );
    assert_eq!(file_accepts.load(Ordering::SeqCst), 1);

    // ExportDiagnostics emits sanitized artifact and grant; failure yields no grant.
    let diag_body = svc.dispatch(
        &mut conn,
        principal,
        session,
        5004,
        Command::ExportDiagnostics(()),
        now,
    );
    let Body::DiagnosticsGrant(grant_bytes) = diag_body else {
        panic!("expected diagnostics grant, got {diag_body:?}");
    };
    assert_eq!(grant_bytes.len(), 16);
    let written = std::fs::read_dir(&dir)
        .unwrap()
        .flatten()
        .find(|e| e.file_name().to_string_lossy().starts_with("diag-"))
        .unwrap();
    let content = std::fs::read_to_string(written.path()).unwrap();
    assert!(!content.contains("004219"));
    assert!(!content.contains(&dir.to_string_lossy().to_string()));
    assert!(content.contains("policy_revision=1"));

    // Cross-generation query returns redacted stable_ref (NOT raw grant token) and does not re-issue grant bytes.
    let raw_token_hex: String = grant_bytes.iter().map(|b| format!("{b:02x}")).collect();
    match svc.query_operation(principal, 5004).unwrap() {
        OperationQueryResult::Completed {
            stable_id: Some(ref stable),
            error: None,
        } => {
            assert_eq!(stable.len(), 32);
            assert_ne!(stable, &raw_token_hex);
        }
        other => panic!("unexpected query_operation outcome: {other:?}"),
    }
    let mut conn2 = ConnectionState::new(2);
    assert_eq!(
        svc.dispatch(
            &mut conn2,
            principal,
            session,
            5004,
            Command::ExportDiagnostics(()),
            now
        ),
        Body::Error(ErrorCode::Expired as i32)
    );
    // Same-generation retry with a DIFFERENT session ID must NOT retrieve the first session's DiagnosticsGrant.
    let other_session = SessionId([0x99; 16]);
    assert_eq!(
        svc.dispatch(
            &mut conn,
            principal,
            other_session,
            5004,
            Command::ExportDiagnostics(()),
            now
        ),
        Body::Error(ErrorCode::Expired as i32)
    );
    // Same-generation, same-session retry while live succeeds; after consuming the grant it returns Expired.
    assert_eq!(
        svc.dispatch(
            &mut conn,
            principal,
            session,
            5004,
            Command::ExportDiagnostics(()),
            now
        ),
        Body::DiagnosticsGrant(grant_bytes.clone())
    );
    let diag_tok: [u8; 16] = grant_bytes.as_ref().try_into().unwrap();
    svc.grants_mut()
        .consume(
            &diag_tok,
            principal,
            session,
            FileGrantPurpose::DiagnosticsExport,
            now,
        )
        .unwrap(); // consumed once; retry must return Expired without re-issuing grant
    assert_eq!(
        svc.dispatch(
            &mut conn,
            principal,
            session,
            5004,
            Command::ExportDiagnostics(()),
            now
        ),
        Body::Error(ErrorCode::Expired as i32)
    );

    svc.backend_mut().fail_diag = true;
    assert_eq!(
        svc.dispatch(
            &mut conn,
            principal,
            session,
            5005,
            Command::ExportDiagnostics(()),
            now
        ),
        Body::Error(ErrorCode::Unspecified as i32)
    );

    // Plain v1 SetPolicy is rejected because it lacks a revision field, and its ID cannot be reused.
    assert_eq!(
        svc.dispatch(
            &mut conn,
            principal,
            session,
            5006,
            Command::SetPolicy(initial_policy.clone()),
            now
        ),
        Body::Error(ErrorCode::UnsupportedVersion as i32)
    );
    assert_eq!(
        svc.dispatch(
            &mut conn,
            principal,
            session,
            5006,
            Command::GetSnapshot(()),
            now
        ),
        Body::Error(ErrorCode::Replay as i32)
    );

    // Rejected AckTelemetry ID cannot be reused for another command.
    assert_eq!(
        svc.dispatch(
            &mut conn,
            principal,
            session,
            5010,
            Command::AckTelemetry(77),
            now
        ),
        Body::Error(ErrorCode::InvalidFrame as i32)
    );
    assert_eq!(
        svc.dispatch(
            &mut conn,
            principal,
            session,
            5010,
            Command::GetSnapshot(()),
            now
        ),
        Body::Error(ErrorCode::Replay as i32)
    );

    // Revisioned CAS checks connection replay caches/watermarks, rejects stale revision,
    // advances monotonically on match, and returns ORIGINAL (rev, effective) on retry even after rev 3.
    let updated = Policy {
        mode: Mode::LowLatency as i32,
        tcp_split: false,
        redundancy: false,
        file_bytes_per_sec: 1234,
        disable_offload: true,
    };
    let updated_v3 = Policy {
        mode: Mode::Throughput as i32,
        tcp_split: true,
        redundancy: false,
        file_bytes_per_sec: 5678,
        disable_offload: false,
    };
    assert_eq!(
        svc.set_policy_cas(&mut conn, principal, session, 1, 1, updated.clone()),
        Err(ErrorCode::Replay)
    );
    assert_eq!(
        svc.set_policy_cas(&mut conn, principal, session, 5006, 1, updated.clone()),
        Err(ErrorCode::Replay)
    );
    assert_eq!(
        svc.set_policy_cas(&mut conn, principal, session, 5007, 99, updated.clone()),
        Err(ErrorCode::Rollback)
    );
    let (rev, eff) = svc
        .set_policy_cas(&mut conn, principal, session, 5008, 1, updated.clone())
        .unwrap();
    assert_eq!(rev, 2);
    assert_eq!(eff, updated);
    let (rev3, eff3) = svc
        .set_policy_cas(&mut conn, principal, session, 5011, 2, updated_v3.clone())
        .unwrap();
    assert_eq!(rev3, 3);
    assert_eq!(eff3, updated_v3);
    // Retry of 5008 (rev 1 -> 2) returns original (2, updated), NOT (3, updated_v3).
    assert_eq!(
        svc.set_policy_cas(&mut conn, principal, session, 5008, 1, updated.clone())
            .unwrap(),
        (2, updated)
    );
    assert_eq!(
        svc.set_policy_cas(
            &mut conn,
            principal,
            session,
            5009,
            1,
            initial_policy.clone()
        ),
        Err(ErrorCode::Rollback)
    );

    // Durable journal must NOT contain plaintext room code "004219", and Unix mode must be 0600.
    let journal_bytes = std::fs::read(dir.join("c7-write-journal.bin")).unwrap();
    assert!(
        !journal_bytes.windows(6).any(|w| w == b"004219"),
        "room code must not be persisted in plaintext"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for name in ["c7-write-journal.bin", "c7-policy-rev.bin"] {
            let mode = std::fs::metadata(dir.join(name))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600, "{name} must have mode 0600");
        }
        let diag_mode = std::fs::metadata(written.path())
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(diag_mode, 0o600, "diagnostics file must have mode 0600");
    }

    // CreateRoom rejects non-6-digit backend return before caching.
    svc.backend_mut().room_code = "bad".to_owned();
    assert_eq!(
        svc.dispatch(
            &mut conn,
            principal,
            session,
            5012,
            Command::CreateRoom("invalid-code".to_owned()),
            now
        ),
        Body::Error(ErrorCode::InvalidFrame as i32)
    );

    // Second concurrent writer on the same state dir must fail closed with Busy.
    assert!(matches!(
        WriteDedupeTable::open(dir.clone(), 4),
        Err(ErrorCode::Busy)
    ));
    drop(svc);

    // PolicyRevisionStore persists revision 3 across restart, rejecting stale rev 1 with Rollback.
    let reopened_rev = PolicyRevisionStore::open(dir.clone()).unwrap();
    assert_eq!(reopened_rev.revision(), 3);
    let mut svc_restarted = C7Service::with_policy_store(
        ServiceCapabilities::full(),
        reopened_rev,
        WriteDedupeTable::open(dir.clone(), MAX_WRITE_ENTRIES).unwrap(),
        FileGrantStore::default(),
        initial_policy.clone(),
        FakeBackend::new(dir.clone()),
    );
    let mut conn_restarted = ConnectionState::new(9);
    assert_eq!(
        svc_restarted.set_policy_cas(
            &mut conn_restarted,
            principal,
            session,
            6000,
            1,
            initial_policy
        ),
        Err(ErrorCode::Rollback)
    );
    drop(svc_restarted);

    // Numeric-order eviction: out-of-order high ID (1000) followed by 1..=64 must NOT poison 65..=999.
    let mut ooo_svc = C7Service::new(
        ServiceCapabilities::full(),
        WriteDedupeTable::in_memory(8),
        FileGrantStore::default(),
        Policy::default(),
        FakeBackend::new(dir.clone()),
    );
    let mut ooo_conn = ConnectionState::new(1);
    assert!(matches!(
        ooo_svc.dispatch(
            &mut ooo_conn,
            principal,
            session,
            1000,
            Command::GetSnapshot(()),
            now
        ),
        Body::Snapshot(_)
    ));
    for id in 1..=64u64 {
        assert!(matches!(
            ooo_svc.dispatch(
                &mut ooo_conn,
                principal,
                session,
                id,
                Command::GetSnapshot(()),
                now
            ),
            Body::Snapshot(_)
        ));
    }
    assert!(matches!(
        ooo_svc.dispatch(
            &mut ooo_conn,
            principal,
            session,
            500,
            Command::GetSnapshot(()),
            now
        ),
        Body::Snapshot(_)
    ));
    assert_eq!(
        ooo_svc.dispatch(
            &mut ooo_conn,
            principal,
            session,
            1,
            Command::GetSnapshot(()),
            now
        ),
        Body::Error(ErrorCode::Replay as i32)
    );

    // Restarted pending journal record stays Unknown (never re-executes).
    let restart_dir = temp_dir("restart");
    let mut j = WriteDedupeTable::open(restart_dir.clone(), 4).unwrap();
    assert_eq!(
        j.begin_or_replay(principal, session, 7000, [0x44; 32], 1),
        Ok(None)
    );
    drop(j);
    // Reject count > capacity on reopen.
    assert_eq!(
        WriteDedupeTable::open(dir.clone(), 1).err(),
        Some(ErrorCode::InvalidLength)
    );
    let mut reopened = WriteDedupeTable::open(restart_dir.clone(), 4).unwrap();
    assert_eq!(
        reopened.query(principal, 7000),
        OperationQueryResult::Unknown
    );
    assert_eq!(
        reopened.begin_or_replay(principal, session, 7000, [0x44; 32], 2),
        Err(ErrorCode::Unspecified)
    );

    // Full write table returns Busy without evicting pending/unknown entries.
    assert_eq!(
        reopened.begin_or_replay(principal, session, 7001, [1; 32], 1),
        Ok(None)
    );
    assert_eq!(
        reopened.begin_or_replay(principal, session, 7002, [2; 32], 1),
        Ok(None)
    );
    assert_eq!(
        reopened.begin_or_replay(principal, session, 7003, [3; 32], 1),
        Ok(None)
    );
    assert_eq!(
        reopened.begin_or_replay(principal, session, 7004, [4; 32], 1),
        Err(ErrorCode::Busy)
    );
    assert_eq!(
        reopened.query(principal, 7000),
        OperationQueryResult::Unknown
    );

    // Completed entries are evicted oldest-first so >1,024 lifetime completed writes do not wedge.
    let evict_dir = temp_dir("evict-completed");
    let mut table = WriteDedupeTable::open(evict_dir.clone(), 4).unwrap();
    for rid in 1..=10u64 {
        let dig = [rid as u8; 32];
        assert_eq!(
            table.begin_or_replay(principal, session, rid, dig, 1),
            Ok(None)
        );
        table
            .finish(
                principal,
                rid,
                ara_client::ipc::service::CachedWriteOutcome::Success,
            )
            .unwrap();
    }
    assert_eq!(
        table.query(principal, 10),
        OperationQueryResult::Completed {
            stable_id: None,
            error: None
        }
    );
    assert_eq!(table.query(principal, 1), OperationQueryResult::NotFound);
    drop(table);
    std::fs::remove_dir_all(evict_dir).unwrap();

    // Duplicate (user, req_id) record inside journal must be rejected.
    let dup_dir = temp_dir("dup-journal");
    let mut dup_buf = Vec::new();
    dup_buf.extend_from_slice(b"C7W1");
    dup_buf.extend_from_slice(&2u32.to_be_bytes());
    for _ in 0..2 {
        dup_buf.extend_from_slice(&principal);
        dup_buf.extend_from_slice(&99u64.to_be_bytes());
        dup_buf.extend_from_slice(&[0x55; 32]);
        dup_buf.push(2); // Success
    }
    let h = blake3::hash(&dup_buf);
    dup_buf.extend_from_slice(h.as_bytes());
    std::fs::write(dup_dir.join("c7-write-journal.bin"), dup_buf).unwrap();
    assert_eq!(
        WriteDedupeTable::open(dup_dir.clone(), 8).err(),
        Some(ErrorCode::InvalidFrame)
    );

    let _ = std::fs::remove_dir_all(dup_dir);
    let _ = std::fs::remove_dir_all(restart_dir);
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn telemetry_coalesces_single_unacked_push_and_readonly_blocks_writes() {
    let dir = temp_dir("telemetry");
    let principal = [0xaa; 32];
    let session = SessionId([0xbb; 16]);
    let backend = FakeBackend::new(dir.clone());
    let init = backend.policy.clone();

    let mut svc = C7Service::new(
        ServiceCapabilities::full(),
        WriteDedupeTable::in_memory(16),
        FileGrantStore::default(),
        init.clone(),
        backend,
    );
    let mut conn = ConnectionState::new(1);
    let now = Instant::now();

    assert_eq!(
        svc.dispatch(
            &mut conn,
            principal,
            session,
            1,
            Command::SubscribeTelemetry(2),
            now
        ),
        Body::Success(())
    );
    // Same-ID retry is idempotent; same-ID different-Hz returns Replay.
    assert_eq!(
        svc.dispatch(
            &mut conn,
            principal,
            session,
            1,
            Command::SubscribeTelemetry(2),
            now
        ),
        Body::Success(())
    );
    assert_eq!(
        svc.dispatch(
            &mut conn,
            principal,
            session,
            1,
            Command::SubscribeTelemetry(1),
            now
        ),
        Body::Error(ErrorCode::Replay as i32)
    );
    assert_eq!(
        svc.dispatch(
            &mut conn,
            principal,
            session,
            2,
            Command::SubscribeTelemetry(1),
            now
        ),
        Body::Error(ErrorCode::Busy as i32)
    );
    let s1 = Snapshot {
        sequence: 10,
        ..Snapshot::default()
    };
    let s2 = Snapshot {
        sequence: 11,
        ..Snapshot::default()
    };
    let s3 = Snapshot {
        sequence: 12,
        ..Snapshot::default()
    };
    assert_eq!(
        conn.offer_telemetry(s1.clone()),
        Some((1, Body::Snapshot(s1)))
    );
    // While seq 10 is unacked, s2 and s3 coalesce down to latest (12).
    assert_eq!(conn.offer_telemetry(s2), None);
    assert_eq!(conn.offer_telemetry(s3.clone()), None);
    // Wrong ack rejected.
    assert_eq!(
        svc.dispatch(
            &mut conn,
            principal,
            session,
            3,
            Command::AckTelemetry(99),
            now
        ),
        Body::Error(ErrorCode::InvalidFrame as i32)
    );
    // Valid ack clears unacked; duplicate exact ack succeeds; different seq with same ID replays.
    assert_eq!(
        svc.dispatch(
            &mut conn,
            principal,
            session,
            4,
            Command::AckTelemetry(10),
            now
        ),
        Body::Success(())
    );
    assert_eq!(
        svc.dispatch(
            &mut conn,
            principal,
            session,
            4,
            Command::AckTelemetry(10),
            now
        ),
        Body::Success(())
    );
    assert_eq!(
        svc.dispatch(
            &mut conn,
            principal,
            session,
            4,
            Command::AckTelemetry(11),
            now
        ),
        Body::Error(ErrorCode::Replay as i32)
    );
    assert_eq!(
        conn.drain_pending_telemetry(),
        Some((1, Body::Snapshot(s3)))
    );
    assert_eq!(
        svc.dispatch(
            &mut conn,
            principal,
            session,
            5,
            Command::UnsubscribeTelemetry(()),
            now
        ),
        Body::Success(())
    );
    // Reusing UnsubscribeTelemetry ID with a different command returns Replay.
    assert_eq!(
        svc.dispatch(
            &mut conn,
            principal,
            session,
            5,
            Command::UnsubscribeTelemetry(()),
            now
        ),
        Body::Success(())
    );
    assert_eq!(
        svc.dispatch(
            &mut conn,
            principal,
            session,
            5,
            Command::SubscribeTelemetry(1),
            now
        ),
        Body::Error(ErrorCode::Replay as i32)
    );
    assert_eq!(
        conn.offer_telemetry(Snapshot {
            sequence: 13,
            ..Snapshot::default()
        }),
        None
    );

    // Readonly capability profile strictly forbids telemetry & writes.
    let mut ro = C7Service::new(
        ServiceCapabilities::readonly(),
        WriteDedupeTable::in_memory(8),
        FileGrantStore::default(),
        init,
        FakeBackend::new(dir.clone()),
    );
    let mut ro_conn = ConnectionState::new(1);
    assert!(matches!(
        ro.dispatch(
            &mut ro_conn,
            principal,
            session,
            1,
            Command::GetSnapshot(()),
            now
        ),
        Body::Snapshot(_)
    ));
    for (id, cmd) in [
        (2, Command::SubscribeTelemetry(1)),
        (3, Command::CreateRoom("x".to_owned())),
        (4, Command::RepairNetwork(())),
        (5, Command::ExportDiagnostics(())),
    ] {
        assert_eq!(
            ro.dispatch(&mut ro_conn, principal, session, id, cmd, now),
            Body::Error(ErrorCode::Forbidden as i32)
        );
    }

    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn stream_server_enforces_frame_limit_and_pushes_telemetry() {
    let dir = temp_dir("stream");
    let backend = FakeBackend::new(dir.clone());
    let init = backend.policy.clone();
    let svc = Arc::new(Mutex::new(C7Service::new(
        ServiceCapabilities::full(),
        WriteDedupeTable::in_memory(32),
        FileGrantStore::default(),
        init,
        backend,
    )));
    let (mut client, server) = tokio::io::duplex(64 * 1024);
    let handle = tokio::spawn(serve_c7_connection(
        server,
        svc.clone(),
        [0x55; 32],
        SessionId([0x66; 16]),
        1,
    ));

    let sub = encode_c7_request(1, Command::SubscribeTelemetry(2)).unwrap();
    write_c7_frame(&mut client, &sub, MAX_REQUEST_LEN)
        .await
        .unwrap();
    assert_eq!(
        read_c7_response(&mut client).await.unwrap(),
        (1, Body::Success(()))
    );

    let (push_id, push_body) =
        tokio::time::timeout(Duration::from_secs(3), read_c7_response(&mut client))
            .await
            .unwrap()
            .unwrap();
    assert_eq!(push_id, 1);
    let Body::Snapshot(snap) = push_body else {
        panic!("expected snapshot push");
    };
    let ack = encode_c7_request(2, Command::AckTelemetry(snap.sequence)).unwrap();
    write_c7_frame(&mut client, &ack, MAX_REQUEST_LEN)
        .await
        .unwrap();
    assert_eq!(
        read_c7_response(&mut client).await.unwrap(),
        (2, Body::Success(()))
    );

    // Split-byte partial request interleaved across a 2 Hz telemetry tick must remain cancel-safe.
    let split_req = encode_c7_request(3, Command::GetSnapshot(())).unwrap();
    let mut framed = Vec::with_capacity(4 + split_req.len());
    framed.extend_from_slice(&(split_req.len() as u32).to_be_bytes());
    framed.extend_from_slice(&split_req);
    client.write_all(&framed[..2]).await.unwrap();
    client.flush().await.unwrap();
    let (tick_id, tick_body) =
        tokio::time::timeout(Duration::from_secs(3), read_c7_response(&mut client))
            .await
            .unwrap()
            .unwrap();
    assert_eq!(tick_id, 1);
    assert!(matches!(tick_body, Body::Snapshot(_)));
    client.write_all(&framed[2..]).await.unwrap();
    client.flush().await.unwrap();
    let (reply_id, reply_body) =
        tokio::time::timeout(Duration::from_secs(3), read_c7_response(&mut client))
            .await
            .unwrap()
            .unwrap();
    assert_eq!(reply_id, 3);
    assert!(matches!(reply_body, Body::Snapshot(_)));

    // Oversize request header rejected before allocation.
    client
        .write_u32((MAX_REQUEST_LEN + 1) as u32)
        .await
        .unwrap();
    let err = handle.await.unwrap().unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn i01_apply_policy_persist_failure_leaves_runtime_and_revision_unchanged() {
    let dir = temp_dir("i01-policy-persist");
    let principal = [0x11; 32];
    let session = SessionId([0x22; 16]);
    let backend = FakeBackend::new(dir.clone());
    let applies = backend.policy_applies.clone();
    let initial = backend.policy.clone();
    let store = PolicyRevisionStore::open(dir.clone()).unwrap();
    let mut svc = C7Service::with_policy_store(
        ServiceCapabilities::full(),
        store,
        WriteDedupeTable::in_memory(16),
        FileGrantStore::default(),
        initial.clone(),
        backend,
    );
    let mut conn = ConnectionState::new(1);

    let rev_path = dir.join("c7-policy-rev.bin");
    std::fs::create_dir(&rev_path).unwrap();
    let next = Policy {
        mode: Mode::LowLatency as i32,
        ..initial.clone()
    };
    assert!(
        svc.set_policy_cas(&mut conn, principal, session, 1, 1, next.clone())
            .is_err()
    );
    assert_eq!(applies.load(Ordering::SeqCst), 0);
    assert_eq!(svc.policy_revision(), 1);
    assert_eq!(svc.preferred_policy(), initial);
    assert_eq!(svc.effective_policy(), initial);

    std::fs::remove_dir(&rev_path).unwrap();
    svc.backend_mut().fail_apply_policy = Some(ErrorCode::Busy);
    assert_eq!(
        svc.set_policy_cas(&mut conn, principal, session, 2, 1, next),
        Err(ErrorCode::Busy)
    );
    assert_eq!(svc.policy_revision(), 1);
    assert_eq!(svc.preferred_policy(), initial);
    assert_eq!(svc.effective_policy(), initial);
    assert_eq!(svc.unknown_write_count(), 1);
    assert_eq!(
        svc.query_operation(principal, 2).unwrap(),
        OperationQueryResult::Unknown
    );
    drop(svc);
    let reopened = PolicyRevisionStore::open(dir.clone()).unwrap();
    assert_eq!(reopened.revision(), 1);
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn i02_i03_write_dedupe_chronological_eviction_and_unknown_reconcile_retire() {
    let principal = [0x33; 32];
    let session = SessionId([0x44; 16]);

    // I03: evict chronologically oldest completed entry, even when a later entry has a lower ID.
    let dir_i03 = temp_dir("i03-order");
    {
        let mut table = WriteDedupeTable::open(dir_i03.clone(), 2).unwrap();
        assert_eq!(
            table
                .begin_or_replay(principal, session, 100, [0x01; 32], 1)
                .unwrap(),
            None
        );
        table
            .finish(principal, 100, CachedWriteOutcome::Success)
            .unwrap();
        assert_eq!(
            table
                .begin_or_replay(principal, session, 50, [0x02; 32], 1)
                .unwrap(),
            None
        );
        table
            .finish(principal, 50, CachedWriteOutcome::Success)
            .unwrap();
    }
    {
        let mut reopened = WriteDedupeTable::open(dir_i03.clone(), 2).unwrap();
        assert_eq!(
            reopened
                .begin_or_replay(principal, session, 200, [0x03; 32], 1)
                .unwrap(),
            None
        );
        assert!(!reopened.contains_key(principal, 100));
        assert!(reopened.contains_key(principal, 50));
        assert!(reopened.contains_key(principal, 200));
    }
    let _ = std::fs::remove_dir_all(dir_i03);

    // I02: Unknown tracking, reconciliation, and retirement persist across reopen.
    let dir_i02 = temp_dir("i02-unknown");
    {
        let mut table = WriteDedupeTable::open(dir_i02.clone(), 4).unwrap();
        assert_eq!(
            table
                .begin_or_replay(principal, session, 300, [0x10; 32], 1)
                .unwrap(),
            None
        );
    }
    {
        let mut table = WriteDedupeTable::open(dir_i02.clone(), 4).unwrap();
        assert_eq!(table.unknown_count(), 1);
        assert_eq!(table.unknown_keys(), vec![(principal, 300)]);
        assert_eq!(
            table.query(principal, 300),
            OperationQueryResult::Unknown
        );
        assert_eq!(
            table
                .reconcile_unknown(principal, 300, CachedWriteOutcome::Success)
                .unwrap(),
            true
        );
        assert_eq!(table.unknown_count(), 0);
        assert_eq!(
            table.query(principal, 300),
            OperationQueryResult::Completed {
                stable_id: None,
                error: None,
            }
        );
    }
    {
        let mut table = WriteDedupeTable::open(dir_i02.clone(), 4).unwrap();
        assert_eq!(table.unknown_count(), 0);
        assert_eq!(
            table.query(principal, 300),
            OperationQueryResult::Completed {
                stable_id: None,
                error: None,
            }
        );
        assert_eq!(
            table
                .begin_or_replay(principal, session, 301, [0x11; 32], 1)
                .unwrap(),
            None
        );
    }
    {
        let mut table = WriteDedupeTable::open(dir_i02.clone(), 4).unwrap();
        assert_eq!(table.unknown_count(), 1);
        assert_eq!(table.retire_unknown(principal, Some(301)).unwrap(), 1);
        assert_eq!(table.unknown_count(), 0);
        assert_eq!(table.query(principal, 301), OperationQueryResult::NotFound);
    }
    let reopened = WriteDedupeTable::open(dir_i02.clone(), 4).unwrap();
    assert_eq!(reopened.unknown_count(), 0);
    assert_eq!(
        reopened.query(principal, 301),
        OperationQueryResult::NotFound
    );
    let _ = std::fs::remove_dir_all(dir_i02);
}

#[tokio::test]
async fn i05_partial_c7_frame_times_out_while_idle_subscribed_client_stays_connected() {
    let (mut client, mut server) = tokio::io::duplex(1024);
    let mut buf = bytes::BytesMut::new();
    let mut deadline = None;
    let frame_timeout = Duration::from_millis(120);

    // Idle stream (no bytes buffered) must never hit the partial-frame timeout.
    assert!(
        tokio::time::timeout(
            Duration::from_millis(250),
            read_c7_frame_buffered_with_deadline(&mut server, &mut buf, &mut deadline, frame_timeout),
        )
        .await
        .is_err()
    );
    assert!(buf.is_empty());
    assert!(deadline.is_none());

    // Partial frame survives cancellation across ticks and times out on the original deadline.
    client.write_all(&[0x00, 0x00]).await.unwrap();
    client.flush().await.unwrap();
    assert!(
        tokio::time::timeout(
            Duration::from_millis(50),
            read_c7_frame_buffered_with_deadline(&mut server, &mut buf, &mut deadline, frame_timeout),
        )
        .await
        .is_err()
    );
    assert_eq!(buf.len(), 2);
    assert!(deadline.is_some());
    let err = tokio::time::timeout(
        Duration::from_millis(400),
        read_c7_frame_buffered_with_deadline(&mut server, &mut buf, &mut deadline, frame_timeout),
    )
    .await
    .expect("partial frame should time out")
    .unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::TimedOut);

    // Full valid frame clears the deadline so subsequent idle waits stay open.
    let (mut client2, mut server2) = tokio::io::duplex(1024);
    let mut buf2 = bytes::BytesMut::new();
    let mut deadline2 = None;
    let req = encode_c7_request(1, Command::GetSnapshot(())).unwrap();
    write_c7_frame(&mut client2, &req, MAX_REQUEST_LEN)
        .await
        .unwrap();
    assert!(
        read_c7_frame_buffered_with_deadline(
            &mut server2,
            &mut buf2,
            &mut deadline2,
            frame_timeout,
        )
        .await
        .unwrap()
        .is_some()
    );
    assert!(deadline2.is_none());
    assert!(
        tokio::time::timeout(
            Duration::from_millis(250),
            read_c7_frame_buffered_with_deadline(
                &mut server2,
                &mut buf2,
                &mut deadline2,
                frame_timeout,
            ),
        )
        .await
        .is_err()
    );
}

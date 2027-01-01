//! Integration tests for C7 v2 wire multiplexing, `DaemonBackend` real state/handles,
//! and multi-client OS-authenticated local IPC (`FullPipeServer` / `FullUnixServer`).

#![cfg(any(target_os = "linux", windows))]

use std::{
    fs,
    path::PathBuf,
    sync::atomic::{AtomicU64, Ordering},
    time::Duration,
};

use ara_client::{
    daemon::{DaemonBackend, default_policy, open_daemon_service},
    ipc::{
        C7Backend, ConnectionState, PolicyRevisionStore, encode_c7_request, encode_c7_v2_request,
        read_c7_response, read_c7_v2_response, write_c7_frame,
    },
};
use ara_proto::{
    ErrorCode, PeerId, SessionId, VERSION,
    ipc::{
        Body, Command, Envelope, MAX_REQUEST_LEN, MAX_RESPONSE_LEN, Mode, PathKind, PeerStatus,
        Policy, Snapshot, TransferState, TransferStatus,
        v2::{
            BodyV2, CommandV2, EnvelopeV2, GrantPurpose, IssueFileGrant, OpState, PolicyState,
            RequestRange, SetPolicyCas, VERSION_V2, peek_version,
        },
    },
};
use ara_transfer::multistream::{ControlSignal, MultistreamHandle};
use bytes::Bytes;
use prost::Message;
use tokio::io::{AsyncRead, AsyncReadExt};

async fn read_v2_keeping_telemetry<R: AsyncRead + Unpin>(
    reader: &mut R,
    sub_id: u64,
    deferred_snap: &mut Option<Snapshot>,
) -> (u64, BodyV2) {
    loop {
        let size = reader.read_u32().await.unwrap() as usize;
        assert!((1..=MAX_RESPONSE_LEN).contains(&size));
        let mut frame = vec![0u8; size];
        reader.read_exact(&mut frame).await.unwrap();
        let ver = peek_version(&frame).unwrap();
        if ver == u32::from(VERSION) {
            let (id, body) = Envelope::decode_response(&frame).unwrap();
            assert_eq!(id, sub_id, "unexpected v1 frame on multiplexed UI stream");
            let Body::Snapshot(snap) = body else {
                panic!("expected telemetry Snapshot push, got {body:?}");
            };
            assert!(
                deferred_snap.replace(snap).is_none(),
                "expected at most one unacked telemetry push"
            );
            continue;
        }
        assert_eq!(ver, VERSION_V2);
        return EnvelopeV2::decode_response(&frame).unwrap();
    }
}

static SEQ: AtomicU64 = AtomicU64::new(1);

fn temp_state_dir(tag: &str) -> PathBuf {
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let dir =
        std::env::temp_dir().join(format!("ara-c7v2-daemon-{tag}-{}-{n}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
    }
    dir
}

#[tokio::test]
async fn daemon_backend_controls_real_handles_journal_and_redacted_diagnostics() {
    let dir = temp_state_dir("backend");
    let (svc, principal) = open_daemon_service(&dir).unwrap();
    let mut guard = svc.lock().await;
    let backend: &mut DaemonBackend = guard.backend_mut();

    // Starts with zero peers and zero transfers (no mock data).
    let snap0 = backend.snapshot();
    assert!(snap0.peers.is_empty() && snap0.transfers.is_empty() && snap0.room_name.is_none());

    assert_eq!(backend.create_room("Alpha Squad"), Err(ErrorCode::NotFound));
    assert_eq!(backend.join_room("000000"), Err(ErrorCode::NotFound));

    let code = String::from("123456");
    backend
        .set_verified_room("Alpha Squad".to_owned(), Some(code.clone()), vec![])
        .unwrap();

    // Register real peer + real MultistreamHandle transfer and drive Pause/Resume/Cancel.
    let peer_bytes = [0x42; 32];
    backend
        .upsert_peer(
            PeerId(peer_bytes),
            PeerStatus {
                peer_id: Bytes::copy_from_slice(&peer_bytes),
                path_id: 7,
                path: PathKind::Direct as i32,
                rtt_ms: 14,
                jitter_ms: 2,
                loss_ppm: 0,
            },
        )
        .unwrap();

    let (handle, mut ctrl_rx) = MultistreamHandle::new(8);
    let tid = backend
        .register_transfer(
            TransferStatus {
                transfer_id: 0,
                peer_id: Bytes::copy_from_slice(&peer_bytes),
                display_name: "patch.bin".to_owned(),
                size: 1024,
                persisted: 0,
                bytes_per_sec: 0,
                incoming: false,
                state: TransferState::Active as i32,
            },
            Some(handle),
            None,
        )
        .unwrap();
    assert_eq!(backend.pause_transfer(tid), Ok(()));
    assert_eq!(ctrl_rx.try_recv(), Ok(ControlSignal::Pause));
    assert_eq!(backend.pause_transfer(tid), Err(ErrorCode::InvalidFrame));
    assert_eq!(backend.resume_transfer(tid), Ok(()));
    assert_eq!(ctrl_rx.try_recv(), Ok(ControlSignal::Resume));
    assert_eq!(backend.cancel_transfer(tid), Ok(()));
    assert_eq!(ctrl_rx.try_recv(), Ok(ControlSignal::Cancel));
    assert_eq!(backend.resume_transfer(tid), Err(ErrorCode::InvalidFrame));

    assert_eq!(backend.repair_network(), Err(ErrorCode::NotFound));
    backend.attach_repair_hook(Box::new(|| Ok(())));
    assert_eq!(backend.repair_network(), Ok(()));

    // Diagnostics export contains allowlisted counters only (never room code or state dir path).
    let (diag_path, diag_bytes) = backend.export_diagnostics(1).unwrap();
    assert!(diag_path.starts_with(dir.join("diagnostics")));
    let text = String::from_utf8(diag_bytes).unwrap();
    assert!(text.contains("schema=2"));
    assert!(text.contains("probe_rtt_p99_ms=unknown"));
    assert!(text.contains("policy_revision=1"));
    assert!(!text.contains(&code));
    assert!(!text.contains(&dir.to_string_lossy().to_string()));
    assert_eq!(
        backend.authorize_user([0xee; 32]),
        Err(ErrorCode::Forbidden)
    );
    assert_eq!(backend.authorize_user(principal), Ok(()));

    backend.leave_room().unwrap();
    assert!(backend.snapshot().peers.is_empty());
    drop(guard);
    let _ = fs::remove_dir_all(dir);
}

#[tokio::test]
async fn concurrent_os_authenticated_ipc_multiplexes_v1_v2_and_rejects_stale_cas() {
    let dir = temp_state_dir("ipc");
    let (service, principal) = open_daemon_service(&dir).unwrap();
    let pid = std::process::id();

    #[cfg(windows)]
    let (pipe_name, stop_tx, accept_task) = {
        let pipe = format!(
            r"\\.\pipe\ara-c7v2-test-{}-{}",
            pid,
            SEQ.fetch_add(1, Ordering::Relaxed)
        );
        let mut server =
            ara_client::ipc::FullPipeServer::bind(Some(pipe.clone()), Some(pid)).unwrap();
        let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
        let svc = service.clone();
        let task = tokio::spawn(async move {
            for _ in 0..2 {
                server
                    .accept_and_spawn(svc.clone(), principal)
                    .await
                    .unwrap();
            }
            let _ = stop_rx.await;
        });
        (pipe, stop_tx, task)
    };

    #[cfg(target_os = "linux")]
    let (sock_path, stop_tx, accept_task) = {
        let sock = dir.join("control.sock");
        let server =
            ara_client::ipc::FullUnixServer::bind(Some(sock.clone()), Some(pid as i32)).unwrap();
        let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
        let svc = service.clone();
        let task = tokio::spawn(async move {
            for _ in 0..2 {
                server
                    .accept_and_spawn(svc.clone(), principal)
                    .await
                    .unwrap();
            }
            // Keep `server` and its `UnixSocketLease` alive until clients finish `peer_cred`/`socket_identity`.
            let _ = stop_rx.await;
        });
        (sock, stop_tx, task)
    };

    #[cfg(windows)]
    let ((_p1, mut cli), (_p2, mut ui)) = (
        ara_client::ipc::connect_daemon_stream(Some(&pipe_name), pid)
            .await
            .unwrap(),
        ara_client::ipc::connect_daemon_stream(Some(&pipe_name), pid)
            .await
            .unwrap(),
    );
    #[cfg(target_os = "linux")]
    let ((_p1, mut cli), (_p2, mut ui)) = (
        ara_client::ipc::connect_daemon_stream(Some(&sock_path), pid as i32)
            .await
            .unwrap(),
        ara_client::ipc::connect_daemon_stream(Some(&sock_path), pid as i32)
            .await
            .unwrap(),
    );

    // 1. CLI requests non-overlapping ID range; replay with same ID returns identical range.
    let alloc = encode_c7_v2_request(1, CommandV2::AllocateRequestRange(16)).unwrap();
    write_c7_frame(&mut cli, &alloc, MAX_REQUEST_LEN)
        .await
        .unwrap();
    let (id, body) = read_c7_v2_response(&mut cli).await.unwrap();
    assert_eq!(
        (id, body),
        (
            1,
            BodyV2::RequestRange(RequestRange {
                start: 1,
                end_inclusive: 16,
            })
        )
    );
    write_c7_frame(&mut cli, &alloc, MAX_REQUEST_LEN)
        .await
        .unwrap();
    assert_eq!(
        read_c7_v2_response(&mut cli).await.unwrap(),
        (
            1,
            BodyV2::RequestRange(RequestRange {
                start: 1,
                end_inclusive: 16,
            })
        )
    );

    // 2. UI reads initial PolicyState (persisted store starts at rev 1) and subscribes to v1 telemetry on same stream.
    let get_pol = encode_c7_v2_request(100, CommandV2::GetPolicyState(())).unwrap();
    write_c7_frame(&mut ui, &get_pol, MAX_REQUEST_LEN)
        .await
        .unwrap();
    let (_, BodyV2::PolicyState(st0)) = read_c7_v2_response(&mut ui).await.unwrap() else {
        panic!("expected PolicyState");
    };
    assert_eq!(st0.revision, 1);

    let sub = encode_c7_request(101, Command::SubscribeTelemetry(2)).unwrap();
    write_c7_frame(&mut ui, &sub, MAX_REQUEST_LEN)
        .await
        .unwrap();
    assert_eq!(
        read_c7_response(&mut ui).await.unwrap(),
        (101, Body::Success(()))
    );

    // 3. CLI wins CAS 1 -> 2.
    let pol_low = Policy {
        mode: Mode::LowLatency as i32,
        ..default_policy()
    };
    let cli_cas = encode_c7_v2_request(
        2,
        CommandV2::SetPolicyCas(SetPolicyCas {
            expected_revision: 1,
            policy: Some(pol_low.clone()),
        }),
    )
    .unwrap();
    write_c7_frame(&mut cli, &cli_cas, MAX_REQUEST_LEN)
        .await
        .unwrap();
    let (cid, BodyV2::PolicyState(st1)) = read_c7_v2_response(&mut cli).await.unwrap() else {
        panic!("expected PolicyState rev 2");
    };
    assert_eq!((cid, st1.revision), (2, 2));
    assert_eq!(st1.effective, Some(pol_low.clone()));

    // 4. UI attempts stale CAS with expected_revision=1 -> Rollback (no silent overwrite!).
    // A loaded runner may deliver a coalesced v1 telemetry push ahead of the v2 reply.
    let mut deferred_snap: Option<Snapshot> = None;
    let pol_tp = Policy {
        mode: Mode::Throughput as i32,
        ..default_policy()
    };
    let ui_cas = encode_c7_v2_request(
        102,
        CommandV2::SetPolicyCas(SetPolicyCas {
            expected_revision: 1,
            policy: Some(pol_tp.clone()),
        }),
    )
    .unwrap();
    write_c7_frame(&mut ui, &ui_cas, MAX_REQUEST_LEN)
        .await
        .unwrap();
    assert_eq!(
        read_v2_keeping_telemetry(&mut ui, 101, &mut deferred_snap).await,
        (102, BodyV2::Error(ErrorCode::Rollback as i32))
    );

    // 4b. CLI advances 2 -> 3 with Throughput; retrying CLI's original rev 1->2 request
    // must replay the exact original (rev=2, preferred=LowLatency, effective=LowLatency).
    let cli_cas_v3 = encode_c7_v2_request(
        4,
        CommandV2::SetPolicyCas(SetPolicyCas {
            expected_revision: 2,
            policy: Some(pol_tp.clone()),
        }),
    )
    .unwrap();
    write_c7_frame(&mut cli, &cli_cas_v3, MAX_REQUEST_LEN)
        .await
        .unwrap();
    let (cid3, BodyV2::PolicyState(st3)) = read_c7_v2_response(&mut cli).await.unwrap() else {
        panic!("expected PolicyState rev 3");
    };
    assert_eq!((cid3, st3.revision), (4, 3));
    assert_eq!(st3.preferred, Some(pol_tp.clone()));
    write_c7_frame(&mut cli, &cli_cas, MAX_REQUEST_LEN)
        .await
        .unwrap();
    let (rcid, BodyV2::PolicyState(replay_st1)) = read_c7_v2_response(&mut cli).await.unwrap()
    else {
        panic!("expected replayed PolicyState rev 2");
    };
    assert_eq!((rcid, replay_st1.revision), (2, 2));
    assert_eq!(replay_st1.preferred, Some(pol_low.clone()));
    assert_eq!(replay_st1.effective, Some(pol_low));

    // 5. Cross-generation QueryOperation from UI sees CLI's completed rev-2 write.
    let query = encode_c7_v2_request(103, CommandV2::QueryOperation(2)).unwrap();
    write_c7_frame(&mut ui, &query, MAX_REQUEST_LEN)
        .await
        .unwrap();
    let (qid, qbody) = read_v2_keeping_telemetry(&mut ui, 101, &mut deferred_snap).await;
    assert_eq!(qid, 103);
    let BodyV2::OperationStatus(op) = qbody else {
        panic!("expected OperationStatus");
    };
    assert_eq!(op.state, OpState::Completed as i32);
    assert_eq!(op.stable_id.as_deref(), Some("2"));
    assert_eq!(op.error_code, None);

    // 6. Cross-table replay: reusing v2 ctrl ID 1 on v1 GetSnapshot or SubscribeTelemetry is rejected.
    let replay = encode_c7_request(1, Command::GetSnapshot(())).unwrap();
    write_c7_frame(&mut cli, &replay, MAX_REQUEST_LEN)
        .await
        .unwrap();
    assert_eq!(
        read_c7_response(&mut cli).await.unwrap(),
        (1, Body::Error(ErrorCode::Replay as i32))
    );
    let replay_sub = encode_c7_request(1, Command::SubscribeTelemetry(2)).unwrap();
    write_c7_frame(&mut cli, &replay_sub, MAX_REQUEST_LEN)
        .await
        .unwrap();
    assert_eq!(
        read_c7_response(&mut cli).await.unwrap(),
        (1, Body::Error(ErrorCode::Replay as i32))
    );

    // A standalone daemon cannot create a room locally.
    let create = encode_c7_request(3, Command::CreateRoom("Live Room".to_owned())).unwrap();
    write_c7_frame(&mut cli, &create, MAX_REQUEST_LEN)
        .await
        .unwrap();
    assert_eq!(
        read_c7_response(&mut cli).await.unwrap(),
        (3, Body::Error(ErrorCode::NotFound as i32))
    );

    // The next push still reflects the policy update.
    let mut ack_id = 150u64;
    let snap = loop {
        let snap = if let Some(saved) = deferred_snap.take() {
            saved
        } else {
            let (push_id, push_body) =
                tokio::time::timeout(Duration::from_secs(3), read_c7_response(&mut ui))
                    .await
                    .unwrap()
                    .unwrap();
            assert_eq!(push_id, 101);
            let Body::Snapshot(snap) = push_body else {
                panic!("expected telemetry snapshot push");
            };
            snap
        };
        if snap
            .effective
            .as_ref()
            .is_some_and(|p| p.mode == Mode::Throughput as i32)
        {
            break snap;
        }
        let sent_ack_id = ack_id;
        let ack = encode_c7_request(sent_ack_id, Command::AckTelemetry(snap.sequence)).unwrap();
        ack_id += 1;
        write_c7_frame(&mut ui, &ack, MAX_REQUEST_LEN)
            .await
            .unwrap();
        let (ack_resp_id, Body::Success(())) = read_c7_response(&mut ui).await.unwrap() else {
            panic!("expected AckTelemetry success");
        };
        assert_eq!(ack_resp_id, sent_ack_id);
    };
    assert!(snap.room_name.is_none());
    assert_eq!(snap.effective.unwrap().mode, Mode::Throughput as i32);

    drop(cli);
    drop(ui);
    let _ = stop_tx.send(());
    accept_task.await.unwrap();
    // Wait for spawned IPC handler tasks to finish dropping their cloned Arc before reopening lock files.
    let drop_deadline = std::time::Instant::now() + Duration::from_secs(4);
    while std::sync::Arc::strong_count(&service) > 1 {
        assert!(
            std::time::Instant::now() < drop_deadline,
            "IPC handler tasks still hold service Arc"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }

    // 9. Restarting the daemon over the same state_dir preserves revision=3 AND preferred/effective policy.
    drop(service);
    let (restarted_svc, _) = open_daemon_service(&dir).unwrap();
    {
        let mut guard = restarted_svc.lock().await;
        assert_eq!(guard.policy_revision(), 3);
        let snap_r = guard.backend_mut().snapshot();
        assert_eq!(snap_r.preferred, Some(pol_tp.clone()));
        assert_eq!(snap_r.effective, Some(pol_tp.clone()));
        assert_eq!(guard.preferred_policy(), pol_tp);
        assert_eq!(guard.effective_policy(), pol_tp);
    }
    drop(restarted_svc);

    // 10. Corrupted C7P2 BLAKE3 checksum fails closed with ErrorCode::Crypto.
    let rev_path = dir.join("c7-policy-rev.bin");
    let mut raw = fs::read(&rev_path).unwrap();
    assert_eq!(&raw[..4], b"C7P2");
    let last = raw.len() - 1;
    raw[last] ^= 0xff;
    fs::write(&rev_path, &raw).unwrap();
    assert!(matches!(open_daemon_service(&dir), Err(ErrorCode::Crypto)));

    // 11. Legacy 44-byte C7P1 record remains readable, initializes policies to default,
    // and upgrades cleanly to C7P2 on the next SetPolicyCas write.
    let mut legacy = Vec::with_capacity(44);
    legacy.extend_from_slice(b"C7P1");
    legacy.extend_from_slice(&5u64.to_be_bytes());
    legacy.extend_from_slice(blake3::hash(&legacy).as_bytes());
    fs::write(&rev_path, &legacy).unwrap();
    let (legacy_svc, _) = open_daemon_service(&dir).unwrap();
    let upgraded_pol = Policy {
        mode: Mode::LowLatency as i32,
        ..default_policy()
    };
    {
        let mut guard = legacy_svc.lock().await;
        assert_eq!(guard.policy_revision(), 5);
        let snap_l = guard.backend_mut().snapshot();
        assert_eq!(snap_l.preferred, Some(default_policy()));
        assert_eq!(snap_l.effective, Some(default_policy()));
        let mut conn = ConnectionState::new(77);
        let (rev6, eff6) = guard
            .set_policy_cas(
                &mut conn,
                principal,
                SessionId([0x77; 16]),
                900,
                5,
                upgraded_pol.clone(),
            )
            .unwrap();
        assert_eq!((rev6, eff6), (6, upgraded_pol.clone()));
    }
    drop(legacy_svc);
    let upgraded_raw = fs::read(&rev_path).unwrap();
    assert_eq!(&upgraded_raw[..4], b"C7P2");
    let (after_upgrade, _) = open_daemon_service(&dir).unwrap();
    {
        let guard = after_upgrade.lock().await;
        assert_eq!(guard.policy_revision(), 6);
        assert_eq!(guard.preferred_policy(), upgraded_pol);
        assert_eq!(guard.effective_policy(), upgraded_pol);
    }
    drop(after_upgrade);

    // 12. Distinct preferred != effective C7P2 state persists across restart and rejects C7P1 downgrade.
    let pref_distinct = Policy {
        mode: Mode::LowLatency as i32,
        tcp_split: true,
        redundancy: true,
        file_bytes_per_sec: 1024,
        disable_offload: false,
    };
    let eff_distinct = Policy {
        mode: Mode::Auto as i32,
        tcp_split: false,
        redundancy: true,
        file_bytes_per_sec: 512,
        disable_offload: true,
    };
    {
        let mut store = PolicyRevisionStore::open(dir.clone()).unwrap();
        store
            .save_with_policies(7, &pref_distinct, &eff_distinct)
            .unwrap();
        assert_eq!(store.save(8), Err(ErrorCode::InvalidFrame));
    }
    let (distinct_svc, _) = open_daemon_service(&dir).unwrap();
    {
        let mut guard = distinct_svc.lock().await;
        assert_eq!(guard.policy_revision(), 7);
        assert_eq!(guard.preferred_policy(), pref_distinct);
        assert_eq!(guard.effective_policy(), eff_distinct);
        let snap_d = guard.backend_mut().snapshot();
        assert_eq!(snap_d.preferred, Some(pref_distinct));
        assert_eq!(snap_d.effective, Some(eff_distinct));
        guard.backend_mut().sync_effective_policy(default_policy());
        assert_eq!(guard.effective_policy(), default_policy());
        assert_eq!(guard.policy_revision(), 7);
    }
    drop(distinct_svc);

    // 13. Malformed C7P2 payloads fail closed (revision mismatch, invalid Mode, non-canonical bytes, oversize, symlink).
    let encode_c7p2 = |header_rev: u64, payload: &[u8]| -> Vec<u8> {
        let mut buf = Vec::with_capacity(16 + payload.len() + 32);
        buf.extend_from_slice(b"C7P2");
        buf.extend_from_slice(&header_rev.to_be_bytes());
        buf.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        buf.extend_from_slice(payload);
        let hash = blake3::hash(&buf);
        buf.extend_from_slice(hash.as_bytes());
        buf
    };
    let rev_mismatch = PolicyState {
        revision: 9,
        preferred: Some(default_policy()),
        effective: Some(default_policy()),
    }
    .encode_to_vec();
    fs::write(&rev_path, encode_c7p2(8, &rev_mismatch)).unwrap();
    assert!(matches!(
        PolicyRevisionStore::open(dir.clone()),
        Err(ErrorCode::InvalidFrame)
    ));

    let bad_mode = PolicyState {
        revision: 8,
        preferred: Some(Policy {
            mode: 999,
            ..default_policy()
        }),
        effective: Some(default_policy()),
    }
    .encode_to_vec();
    fs::write(&rev_path, encode_c7p2(8, &bad_mode)).unwrap();
    assert!(matches!(
        PolicyRevisionStore::open(dir.clone()),
        Err(ErrorCode::InvalidFrame)
    ));

    let mut non_canonical = PolicyState {
        revision: 8,
        preferred: Some(default_policy()),
        effective: Some(default_policy()),
    }
    .encode_to_vec();
    // Append unknown protobuf varint field 15 = 1 so decode succeeds while canonical re-encode differs.
    non_canonical.extend_from_slice(&[0x78, 0x01]);
    fs::write(&rev_path, encode_c7p2(8, &non_canonical)).unwrap();
    assert!(matches!(
        PolicyRevisionStore::open(dir.clone()),
        Err(ErrorCode::InvalidFrame)
    ));

    fs::write(&rev_path, vec![0u8; 4145]).unwrap();
    assert!(matches!(
        PolicyRevisionStore::open(dir.clone()),
        Err(ErrorCode::InvalidFrame)
    ));

    #[cfg(unix)]
    {
        let decoy = dir.join("decoy.bin");
        fs::write(&decoy, &legacy).unwrap();
        fs::remove_file(&rev_path).unwrap();
        std::os::unix::fs::symlink(&decoy, &rev_path).unwrap();
        assert!(matches!(
            PolicyRevisionStore::open(dir.clone()),
            Err(ErrorCode::Forbidden)
        ));
    }

    let _ = fs::remove_dir_all(dir);
}

#[tokio::test]
async fn issue_file_grant_enforces_boundaries_and_accept_precheck_preserves_grant() {
    use ara_proto::ipc::{AcceptFile, SendFile};
    use std::time::Instant;

    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("ara-c7-grant-v2-{}-{n}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
    }

    let (service, principal) = open_daemon_service(&dir).unwrap();
    let session = SessionId([0x44; 16]);
    let mut conn = ConnectionState::new(1);

    let src = dir.join("src.bin");
    fs::write(&src, b"grant test payload").unwrap();
    let dst = dir.join("dst.bin");
    let existing = dir.join("existing.bin");
    fs::write(&existing, b"keep").unwrap();

    let mut svc = service.lock().await;
    let now = Instant::now();

    assert_eq!(
        svc.dispatch_v2(
            &mut conn,
            principal,
            session,
            1,
            CommandV2::IssueFileGrant(IssueFileGrant {
                purpose: GrantPurpose::SendSource as i32,
                path: "relative.bin".to_owned(),
            }),
            now,
        ),
        BodyV2::Error(ErrorCode::InvalidFrame as i32)
    );
    assert_eq!(
        svc.dispatch_v2(
            &mut conn,
            principal,
            session,
            2,
            CommandV2::IssueFileGrant(IssueFileGrant {
                purpose: GrantPurpose::SendSource as i32,
                path: dir
                    .join("..")
                    .join("src.bin")
                    .to_string_lossy()
                    .into_owned(),
            }),
            now,
        ),
        BodyV2::Error(ErrorCode::InvalidFrame as i32)
    );
    assert_eq!(
        svc.dispatch_v2(
            &mut conn,
            principal,
            session,
            3,
            CommandV2::IssueFileGrant(IssueFileGrant {
                purpose: GrantPurpose::ReceiveDestination as i32,
                path: existing.to_string_lossy().into_owned(),
            }),
            now,
        ),
        BodyV2::Error(ErrorCode::Forbidden as i32)
    );
    #[cfg(unix)]
    {
        let sym = dir.join("sym-src.bin");
        std::os::unix::fs::symlink(&src, &sym).unwrap();
        assert_eq!(
            svc.dispatch_v2(
                &mut conn,
                principal,
                session,
                4,
                CommandV2::IssueFileGrant(IssueFileGrant {
                    purpose: GrantPurpose::SendSource as i32,
                    path: sym.to_string_lossy().into_owned(),
                }),
                now,
            ),
            BodyV2::Error(ErrorCode::Forbidden as i32)
        );
    }

    let src_cmd = CommandV2::IssueFileGrant(IssueFileGrant {
        purpose: GrantPurpose::SendSource as i32,
        path: src.to_string_lossy().into_owned(),
    });
    let BodyV2::FileGrant(send_tok) =
        svc.dispatch_v2(&mut conn, principal, session, 5, src_cmd.clone(), now)
    else {
        panic!("expected FileGrant for SendSource");
    };
    assert_eq!(send_tok.len(), 16);
    assert_eq!(
        svc.dispatch_v2(&mut conn, principal, session, 5, src_cmd, now),
        BodyV2::Error(ErrorCode::Replay as i32)
    );
    assert_eq!(
        svc.dispatch(
            &mut conn,
            principal,
            session,
            6,
            Command::SendFile(SendFile {
                peer_id: Bytes::from_static(&[0x99; 32]),
                source_grant: send_tok.clone(),
            }),
            now,
        ),
        Body::Error(ErrorCode::NotFound as i32)
    );
    svc.backend_mut()
        .upsert_peer(
            PeerId([0x99; 32]),
            PeerStatus {
                peer_id: Bytes::from_static(&[0x99; 32]),
                path_id: 1,
                path: PathKind::Direct as i32,
                rtt_ms: 5,
                jitter_ms: 1,
                loss_ppm: 0,
            },
        )
        .unwrap();
    assert!(matches!(
        svc.dispatch(
            &mut conn,
            principal,
            session,
            7,
            Command::SendFile(SendFile {
                peer_id: Bytes::from_static(&[0x99; 32]),
                source_grant: send_tok,
            }),
            now,
        ),
        Body::TransferId(id) if id > 0
    ));

    let BodyV2::FileGrant(recv_tok) = svc.dispatch_v2(
        &mut conn,
        principal,
        session,
        8,
        CommandV2::IssueFileGrant(IssueFileGrant {
            purpose: GrantPurpose::ReceiveDestination as i32,
            path: dst.to_string_lossy().into_owned(),
        }),
        now,
    ) else {
        panic!("expected FileGrant for ReceiveDestination");
    };
    assert_eq!(
        svc.dispatch(
            &mut conn,
            principal,
            session,
            9,
            Command::AcceptFile(AcceptFile {
                transfer_id: 9999,
                destination_grant: recv_tok.clone(),
            }),
            now,
        ),
        Body::Error(ErrorCode::NotFound as i32)
    );
    let real_tid = svc
        .backend_mut()
        .register_transfer(
            TransferStatus {
                transfer_id: 0,
                peer_id: Bytes::from_static(&[0x99; 32]),
                display_name: "incoming.bin".to_owned(),
                size: 18,
                persisted: 0,
                bytes_per_sec: 0,
                incoming: true,
                state: TransferState::Offered as i32,
            },
            None,
            None,
        )
        .unwrap();
    assert_eq!(
        svc.dispatch(
            &mut conn,
            principal,
            session,
            10,
            Command::AcceptFile(AcceptFile {
                transfer_id: real_tid,
                destination_grant: recv_tok,
            }),
            now,
        ),
        Body::Success(())
    );

    drop(svc);
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn c7_v2_get_version_info_reports_component_ranges_and_update() {
    let dir = temp_state_dir("verinfo");
    let (svc_arc, principal) = open_daemon_service(&dir).unwrap();
    let mut svc = svc_arc.try_lock().unwrap();
    let mut conn = ConnectionState::new(1);
    let session = SessionId([0xaa; 16]);
    let now = std::time::Instant::now();

    svc.set_available_update(Some("0.2.0".to_owned()));
    let BodyV2::VersionInfo(info) = svc.dispatch_v2(
        &mut conn,
        principal,
        session,
        1,
        CommandV2::GetVersionInfo(()),
        now,
    ) else {
        panic!("expected BodyV2::VersionInfo");
    };
    assert_eq!(info.component, "client");
    assert_eq!(info.component_version, env!("CARGO_PKG_VERSION"));
    assert_eq!(info.ipc_min, 1);
    assert_eq!(info.ipc_max, 3);
    assert_eq!(info.control_api_min, 1);
    assert_eq!(info.control_api_max, 2);
    assert_eq!(info.update_available.as_deref(), Some("0.2.0"));

    drop(svc);
    drop(svc_arc);
    let _ = fs::remove_dir_all(dir);
}

#[tokio::test]
async fn p1_issue_receive_grant_confirms_only_matching_published_receipt() {
    use ara_client::daemon::IncomingOfferMeta;
    use ara_transfer::storage::{ReceiverTaskStore, TransferTaskKey, sha256_bytes};
    use std::time::Instant;

    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("ara-c7-rcpt-confirm-{}-{n}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let dst = dir.join("received.bin");
    let state_dir = dir.join("state");
    let payload = b"already published receipt payload";
    let sha: [u8; 32] = sha256_bytes(payload);

    let (service, principal) = open_daemon_service(&dir).unwrap();
    let session = SessionId([0x55; 16]);
    let mut conn = ConnectionState::new(1);
    let mut svc = service.lock().await;
    let now = Instant::now();

    // Arbitrary existing file with no matching offer/receipt must remain Forbidden.
    fs::write(&dst, payload).unwrap();
    assert_eq!(
        svc.dispatch_v2(
            &mut conn,
            principal,
            session,
            1,
            CommandV2::IssueFileGrant(IssueFileGrant {
                purpose: GrantPurpose::ReceiveDestination as i32,
                path: dst.to_string_lossy().into_owned(),
            }),
            now,
        ),
        BodyV2::Error(ErrorCode::Forbidden as i32)
    );

    // Seed a real published receipt for attempt 1 at `dst`.
    fs::remove_file(&dst).unwrap();
    let task_key = TransferTaskKey {
        network_id: [0x11; 16],
        sender: PeerId([0x22; 32]),
        receiver: PeerId([0x33; 32]),
        transfer_id: 500,
    };
    let parent_id = ara_client::ipc::grants::hash_dir_identity(&dir).unwrap();
    let name_hash = *blake3::hash(b"received.bin").as_bytes();
    let local_principal = ara_transfer::storage::LocalPrincipalBinding {
        local_user_id: principal,
        target_dir_id: parent_id,
        target_name_hash: name_hash,
    };
    let mut store = ReceiverTaskStore::open_or_create(
        state_dir.clone(),
        task_key,
        payload.len() as u64,
        sha,
        local_principal,
        1,
    )
    .unwrap();
    let mut bm = store.verify_page_against_manifest(0, &sha, |_| {}).unwrap().0;
    store
        .write_and_commit_chunk(&mut bm, 0, &sha, &[(0, payload)])
        .unwrap();
    store.publish_verified(&dst, 1, || Ok(()), |_| {}).unwrap();
    drop(store);

    // Register Offered retry (attempt 2) with matching metadata -> read-only confirm grant allowed!
    let tid = svc
        .backend_mut()
        .register_transfer(
            TransferStatus {
                transfer_id: 0,
                peer_id: Bytes::from_static(&[0x22; 32]),
                display_name: "received.bin".to_owned(),
                size: payload.len() as u64,
                persisted: 0,
                bytes_per_sec: 0,
                incoming: true,
                state: TransferState::Offered as i32,
            },
            None,
            None,
        )
        .unwrap();
    svc.backend_mut().attach_incoming_offer_meta(
        tid,
        IncomingOfferMeta {
            task_key,
            attempt: 2,
            size: payload.len() as u64,
            sha256: sha,
            state_dir: state_dir.clone(),
        },
    );

    let BodyV2::FileGrant(confirm_tok) = svc.dispatch_v2(
        &mut conn,
        principal,
        session,
        2,
        CommandV2::IssueFileGrant(IssueFileGrant {
            purpose: GrantPurpose::ReceiveDestination as i32,
            path: dst.to_string_lossy().into_owned(),
        }),
        now,
    ) else {
        panic!("expected read-only confirm grant for matching published receipt");
    };

    // Unrelated transfer id must NOT match if its offer metadata doesn't match.
    let other_tid = svc
        .backend_mut()
        .register_transfer(
            TransferStatus {
                transfer_id: 0,
                peer_id: Bytes::from_static(&[0x22; 32]),
                display_name: "other.bin".to_owned(),
                size: payload.len() as u64,
                persisted: 0,
                bytes_per_sec: 0,
                incoming: true,
                state: TransferState::Offered as i32,
            },
            None,
            None,
        )
        .unwrap();
    svc.backend_mut().attach_incoming_offer_meta(
        other_tid,
        IncomingOfferMeta {
            task_key: TransferTaskKey {
                transfer_id: 999,
                ..task_key
            },
            attempt: 2,
            size: payload.len() as u64,
            sha256: sha,
            state_dir,
        },
    );
    assert_eq!(
        svc.dispatch(
            &mut conn,
            principal,
            session,
            3,
            Command::AcceptFile(ara_proto::ipc::AcceptFile {
                transfer_id: other_tid,
                destination_grant: confirm_tok,
            }),
            now,
        ),
        Body::Error(ErrorCode::Forbidden as i32)
    );
    // Grants are single-use; re-issue a fresh read-only confirm grant and accept the matching transfer.
    let BodyV2::FileGrant(confirm_tok_2) = svc.dispatch_v2(
        &mut conn,
        principal,
        session,
        4,
        CommandV2::IssueFileGrant(IssueFileGrant {
            purpose: GrantPurpose::ReceiveDestination as i32,
            path: dst.to_string_lossy().into_owned(),
        }),
        now,
    ) else {
        panic!("expected fresh read-only confirm grant for matching published receipt");
    };
    assert_eq!(
        svc.dispatch(
            &mut conn,
            principal,
            session,
            5,
            Command::AcceptFile(ara_proto::ipc::AcceptFile {
                transfer_id: tid,
                destination_grant: confirm_tok_2,
            }),
            now,
        ),
        Body::Success(())
    );

    drop(svc);
    let _ = fs::remove_dir_all(dir);
}

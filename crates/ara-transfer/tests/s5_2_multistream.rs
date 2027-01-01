//! Comprehensive S5-2 tests: C6 v2 multi-stream negotiation, boundary sizes, paging,
//! credit conservation, fair round-robin scheduling, dual-side pause/resume, all 7 crash-recovery
//! scenarios, identity-conflict detection, receipt shortcut rules, revocation, and budget limits.

use ara_identity::{BindContext, DeviceKey, SnapshotVerifier};
use ara_proto::{
    ErrorCode, PathId, PeerId, SessionId,
    control::{Member, NetworkSnapshot},
    file::{BLOCK_SIZE, CHUNK_SIZE, ChunkRange, File, FileMessage, Offer},
    file_v2::{CoordFrame, CoordStreamHeader, CoordV2Action},
    mux::ALPN_PEER_V2,
};
use ara_transfer::{
    AttemptPauseState, LanePreference, MissingChunkMap, MultistreamConfig, MultistreamHandle,
    MultistreamReceiver, MultistreamSender, MultistreamSource, MultistreamTarget,
    ProgressFeedbackValidator, ProgressWatchdog, ReceiveOutcome, ResumeStats,
    budget::{
        BudgetConfig, DEFAULT_FILE_MEMORY_BUDGET_BYTES, DeviceTransferBudget, FairCreditScheduler,
        LaneCreditLedger, LaneDemand, MAX_ACTIVE_MULTISTREAM_TASKS, TaskDemand,
    },
    multistream::MultistreamTransport,
    storage::{
        LocalPrincipalBinding, METADATA_OVERHEAD_BYTES, PageBitmap, ReceiverTaskStore,
        StoreRecoveryState, TransferTaskKey, file_identity, page_chunk_count, total_chunks,
        total_pages,
    },
};
use ara_transport::{
    BoundQuinnSession, PeerQuinnEndpoint, ReliableStream, mock_stream_pair, quinn_client_config,
    quinn_server_config,
};
use bytes::Bytes;
use sha2::{Digest, Sha256};
use std::{
    fs,
    net::{Ipv4Addr, SocketAddr},
    path::{Path, PathBuf},
    sync::{
        Arc, RwLock,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tokio::{io::AsyncReadExt, io::AsyncWriteExt, sync::watch, time::timeout};

static TEST_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        let id = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("ara-s5-2-{label}-{}-{id}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn synthetic_bytes(len: usize, seed: u8) -> Vec<u8> {
    (0..len)
        .map(|i| {
            seed.wrapping_add((i as u8).wrapping_mul(31))
                .wrapping_add((i >> 8) as u8)
        })
        .collect()
}

fn sha256_of(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

fn make_principal(tag: u8) -> LocalPrincipalBinding {
    LocalPrincipalBinding {
        local_user_id: [tag; 32],
        target_dir_id: [tag.wrapping_add(1); 32],
        target_name_hash: [tag.wrapping_add(2); 32],
    }
}

fn make_snapshot_bytes(
    authority: &DeviceKey,
    network_id: [u8; 16],
    version: u64,
    sender: PeerId,
    receiver: PeerId,
    sender_allow: bool,
    receiver_allow: bool,
) -> ara_proto::control::SignedSnapshot {
    let snap = NetworkSnapshot {
        network_id: network_id.to_vec().into(),
        version,
        expires_at_unix_secs: now_secs() + 300,
        members: vec![
            Member {
                peer_id: sender.0.to_vec().into(),
                virtual_ip: vec![10, 10, 0, 1].into(),
                allow_files: sender_allow,
            },
            Member {
                peer_id: receiver.0.to_vec().into(),
                virtual_ip: vec![10, 10, 0, 2].into(),
                allow_files: receiver_allow,
            },
        ],
        subnet_cidr: None,
        denied_pairs: Vec::new(),
    };
    authority.sign_snapshot(&snap).unwrap()
}

struct BoundPair {
    client: Arc<BoundQuinnSession>,
    server: Arc<BoundQuinnSession>,
    client_trust: Arc<RwLock<SnapshotVerifier>>,
    server_trust: Arc<RwLock<SnapshotVerifier>>,
    authority: DeviceKey,
    client_key: DeviceKey,
    server_key: DeviceKey,
    network_id: [u8; 16],
    sender_id: PeerId,
    receiver_id: PeerId,
}

async fn make_bound_pair_with_keys(
    client_key: DeviceKey,
    server_key: DeviceKey,
    authority: DeviceKey,
    network_id: [u8; 16],
    alpn: &[u8],
) -> BoundPair {
    let (client_cert, _) = client_key.tls_identity().unwrap();
    let (server_cert, _) = server_key.tls_identity().unwrap();

    let client_cfg = quinn_client_config(&client_key, &server_cert, alpn).unwrap();
    let server_cfg = quinn_server_config(&server_key, &client_cert, alpn).unwrap();
    let bind_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
    let server_ep = PeerQuinnEndpoint::server(bind_addr, server_cfg).unwrap();
    let server_addr = server_ep.local_addr().unwrap();
    let client_ep = PeerQuinnEndpoint::client(bind_addr, client_cfg).unwrap();

    let signed = make_snapshot_bytes(
        &authority,
        network_id,
        1,
        client_key.peer_id(),
        server_key.peer_id(),
        true,
        true,
    );
    let mut c_trust = SnapshotVerifier::new(authority.peer_id(), network_id, 0).unwrap();
    let mut s_trust = SnapshotVerifier::new(authority.peer_id(), network_id, 0).unwrap();
    c_trust.apply(&signed, now_secs()).unwrap();
    s_trust.apply(&signed, now_secs()).unwrap();

    let ctx = BindContext {
        network_id,
        session_id: SessionId([7; 16]),
        path_id: PathId(1),
        generation: 1,
        client: client_key.peer_id(),
        client_epoch: 1,
        server: server_key.peer_id(),
        server_epoch: 1,
    };

    let (c_res, s_res) = tokio::join!(
        async {
            let sess = client_ep
                .connect(server_addr, Duration::from_secs(5))
                .await
                .unwrap();
            sess.authorize(&client_key, ctx, &c_trust, Duration::from_secs(5))
                .await
                .unwrap()
        },
        async {
            let sess = server_ep.accept(Duration::from_secs(5)).await.unwrap();
            sess.authorize(&server_key, ctx, &s_trust, Duration::from_secs(5))
                .await
                .unwrap()
        }
    );

    let sender_id = client_key.peer_id();
    let receiver_id = server_key.peer_id();
    BoundPair {
        client: Arc::new(c_res),
        server: Arc::new(s_res),
        client_trust: Arc::new(RwLock::new(c_trust)),
        server_trust: Arc::new(RwLock::new(s_trust)),
        authority,
        client_key,
        server_key,
        network_id,
        sender_id,
        receiver_id,
    }
}

async fn make_bound_pair(alpn: &[u8]) -> BoundPair {
    let authority = DeviceKey::generate().unwrap();
    let client_key = DeviceKey::generate().unwrap();
    let server_key = DeviceKey::generate().unwrap();
    let network_id = [0x42; 16];
    make_bound_pair_with_keys(client_key, server_key, authority, network_id, alpn).await
}

fn live_auth(
    trust: Arc<RwLock<SnapshotVerifier>>,
    peer: &Arc<BoundQuinnSession>,
) -> impl Fn() -> Result<(), ErrorCode> + Send + Sync + 'static {
    let peer = peer.clone();
    move || {
        let guard = trust.read().map_err(|_| ErrorCode::Forbidden)?;
        guard.authorize_file(peer.peer(), now_secs())
    }
}

#[tokio::test]
async fn multistream_quic_v2_boundary_sizes_and_lanes() {
    let sizes = [
        (0usize, 4u8),
        (1, 4),
        (65_535, 4),
        (65_536, 4),
        (65_537, 4),
        (CHUNK_SIZE as usize, 4),
        (CHUNK_SIZE as usize + 19, 4),
        (4 * CHUNK_SIZE as usize, 4),
        (16 * CHUNK_SIZE as usize, 8),
    ];

    for (idx, (size, lanes)) in sizes.into_iter().enumerate() {
        let tmp = TempDir::new(&format!("sz-{size}"));
        let data = synthetic_bytes(size, idx as u8 + 3);
        let digest = sha256_of(&data);
        let src_path = tmp.path().join("source.bin");
        let dst_path = tmp.path().join("dest.bin");
        let state_dir = tmp.path().join("state");
        fs::write(&src_path, &data).unwrap();

        let pair = make_bound_pair(ALPN_PEER_V2).await;
        let task_key = TransferTaskKey {
            network_id: pair.network_id,
            sender: pair.sender_id,
            receiver: pair.receiver_id,
            transfer_id: idx as u64 + 1,
        };
        let cfg = MultistreamConfig {
            lanes: LanePreference {
                requested: lanes,
                require_exact: true,
            },
            ..Default::default()
        };
        let sender_budget = DeviceTransferBudget::new(BudgetConfig::default());
        let recv_budget = DeviceTransferBudget::new(BudgetConfig::default());
        let sender = MultistreamSender::new(sender_budget.clone(), cfg.clone());
        let receiver = MultistreamReceiver::new(recv_budget.clone(), cfg);

        let c_auth = live_auth(pair.client_trust.clone(), &pair.client);
        let s_auth = live_auth(pair.server_trust.clone(), &pair.server);
        let (send_res, recv_res) = timeout(Duration::from_secs(20), async {
            tokio::join!(
                sender.send_attempt(
                    &pair.client,
                    MultistreamSource {
                        task_key,
                        attempt: 1,
                        offer: Offer {
                            display_name: "boundary.bin".into(),
                            size: size as u64,
                            sha256: Bytes::copy_from_slice(&digest),
                        },
                        source_path: src_path,
                        allow_receipt_shortcut: false,
                        lane_pref: LanePreference {
                            requested: lanes,
                            require_exact: true,
                        },
                    },
                    c_auth,
                    None,
                ),
                receiver.receive_attempt(
                    &pair.server,
                    MultistreamTarget {
                        task_key,
                        size: size as u64,
                        sha256: digest,
                        principal: make_principal(10),
                        state_dir,
                        dest_path: dst_path.clone(),
                        lane_pref: LanePreference {
                            requested: lanes,
                            require_exact: true,
                        },
                    },
                    s_auth,
                    None,
                    None,
                )
            )
        })
        .await
        .unwrap();

        assert_eq!(
            send_res,
            Ok(ResumeStats {
                reused: 0,
                transferred: size as u64
            })
        );
        assert_eq!(
            recv_res,
            Ok(ReceiveOutcome::Completed(ResumeStats {
                reused: 0,
                transferred: size as u64
            }))
        );
        assert_eq!(fs::read(&dst_path).unwrap(), data);
        assert_eq!(sender_budget.active_task_count(), 0);
        assert_eq!(sender_budget.stream_permits_used(), 0);
        assert_eq!(recv_budget.active_task_count(), 0);
        assert_eq!(recv_budget.stream_permits_used(), 0);
        assert_eq!(recv_budget.memory_used(), 0);
        assert_eq!(recv_budget.disk_reserved(), 0);
    }
}

#[test]
fn page_bitmap_2048_2049_and_missing_chunk_map() {
    let cs = u64::from(CHUNK_SIZE);
    assert_eq!(total_chunks(2048 * cs), 2048);
    assert_eq!(total_pages(2048 * cs), 1);
    assert_eq!(page_chunk_count(2048 * cs, 0), Some(2048));
    assert_eq!(page_chunk_count(2048 * cs, 1), None);

    assert_eq!(total_chunks(2049 * cs), 2049);
    assert_eq!(total_pages(2049 * cs), 2);
    assert_eq!(page_chunk_count(2049 * cs, 0), Some(2048));
    assert_eq!(page_chunk_count(2049 * cs, 1), Some(1));

    let key = TransferTaskKey {
        network_id: [1; 16],
        sender: PeerId([2; 32]),
        receiver: PeerId([3; 32]),
        transfer_id: 99,
    };
    let mut bmp = PageBitmap::empty(key, 0, 2048, [0x55; 32]).unwrap();
    bmp.set(0, true).unwrap();
    bmp.set(2047, true).unwrap();
    let encoded = bmp.encode();
    let decoded = PageBitmap::decode(&encoded).unwrap();
    assert_eq!(decoded, bmp);
    assert_eq!(
        decoded.persisted_ranges(),
        vec![
            ChunkRange {
                start: 0,
                end_exclusive: 1
            },
            ChunkRange {
                start: 2047,
                end_exclusive: 2048
            }
        ]
    );
    // Reject corrupted checksum and non-zero unused tail bit.
    let mut bad = encoded.clone();
    bad[0] ^= 1;
    assert!(PageBitmap::decode(&bad).is_err());

    let mut small = PageBitmap::empty(key, 1, 1, [0xaa; 32]).unwrap();
    small.bits[0] = 0b10;
    assert!(PageBitmap::decode(&small.encode()).is_err());

    // Missing chunks [1, 4, 6] map to compact ChunkDispatch indices [0, 1, 2].
    let ranges = vec![
        ChunkRange {
            start: 0,
            end_exclusive: 1,
        },
        ChunkRange {
            start: 2,
            end_exclusive: 4,
        },
        ChunkRange {
            start: 5,
            end_exclusive: 6,
        },
    ];
    let mut map = MissingChunkMap::from_have_ranges(0, 7, &ranges, 4).unwrap();
    assert_eq!(map.missing_chunks(), &[1, 4, 6]);
    assert_eq!(map.assign(0), Ok(Some(1)));
    assert_eq!(map.assign(1), Ok(Some(4)));
    assert_eq!(map.assign(2), Ok(Some(6)));
    assert_eq!(map.assign(3), Ok(None));
    // Out-of-order acks must not shift indices or allow wrong-lane ack.
    assert_eq!(map.acknowledge(0, 4), Err(ErrorCode::InvalidFrame));
    assert_eq!(map.acknowledge(2, 6), Ok(()));
    assert_eq!(map.acknowledge(0, 1), Ok(()));
    assert_eq!(map.acknowledge(1, 4), Ok(()));
    assert_eq!(map.assign(0), Ok(None));

    // Reject overlapping or out-of-page ranges.
    assert!(
        MissingChunkMap::from_have_ranges(
            0,
            7,
            &[
                ChunkRange {
                    start: 0,
                    end_exclusive: 3
                },
                ChunkRange {
                    start: 2,
                    end_exclusive: 4
                },
            ],
            4,
        )
        .is_err()
    );
    assert!(
        MissingChunkMap::from_have_ranges(
            0,
            7,
            &[ChunkRange {
                start: 0,
                end_exclusive: 8
            }],
            4,
        )
        .is_err()
    );
}

#[tokio::test]
async fn stalled_lane_zero_does_not_block_other_lanes() {
    let tmp = TempDir::new("stalled-lane");
    let size = 6 * CHUNK_SIZE as usize;
    let data = synthetic_bytes(size, 17);
    let digest = sha256_of(&data);
    let src_path = tmp.path().join("src.bin");
    let dst_path = tmp.path().join("dst.bin");
    let state_dir = tmp.path().join("state");
    fs::write(&src_path, &data).unwrap();

    let pair = make_bound_pair(ALPN_PEER_V2).await;
    let task_key = TransferTaskKey {
        network_id: pair.network_id,
        sender: pair.sender_id,
        receiver: pair.receiver_id,
        transfer_id: 77,
    };
    let (hold_tx, hold_rx) = watch::channel(true);
    let cfg = MultistreamConfig::default();
    let sender = MultistreamSender::new(
        DeviceTransferBudget::new(BudgetConfig::default()),
        cfg.clone(),
    );
    let receiver =
        MultistreamReceiver::new(DeviceTransferBudget::new(BudgetConfig::default()), cfg);
    let c_auth = live_auth(pair.client_trust.clone(), &pair.client);
    let s_auth = live_auth(pair.server_trust.clone(), &pair.server);

    // Wait until lanes 1..3 have already persisted chunks 1..5 to disk while lane 0 is held with FileCredit(0).
    let state_dir_watch = state_dir.clone();
    let release_task = tokio::spawn(async move {
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if let Ok(raw) = fs::read(state_dir_watch.join("page-0.bmp"))
                && let Ok(bmp) = PageBitmap::decode(&raw)
            {
                let done: usize = (0..6).filter(|&i| bmp.is_set(i)).count();
                if done >= 5 && !bmp.is_set(0) {
                    break;
                }
            }
            assert!(
                Instant::now() < deadline,
                "other lanes stalled waiting on lane 0"
            );
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        let _ = hold_tx.send(false);
    });

    let (send_res, recv_res) = timeout(Duration::from_secs(15), async {
        tokio::join!(
            sender.send_attempt(
                &pair.client,
                MultistreamSource {
                    task_key,
                    attempt: 1,
                    offer: Offer {
                        display_name: "stalled.bin".into(),
                        size: size as u64,
                        sha256: Bytes::copy_from_slice(&digest),
                    },
                    source_path: src_path,
                    allow_receipt_shortcut: false,
                    lane_pref: LanePreference::default(),
                },
                c_auth,
                None,
            ),
            receiver.receive_attempt(
                &pair.server,
                MultistreamTarget {
                    task_key,
                    size: size as u64,
                    sha256: digest,
                    principal: make_principal(11),
                    state_dir,
                    dest_path: dst_path.clone(),
                    lane_pref: LanePreference::default(),
                },
                s_auth,
                None,
                Some(Arc::new(hold_rx)),
            )
        )
    })
    .await
    .unwrap();
    release_task.await.unwrap();
    assert!(send_res.is_ok());
    assert!(recv_res.is_ok());
    assert_eq!(fs::read(&dst_path).unwrap(), data);
}

#[test]
fn crash_recovery_matrix_all_seven_scenarios() {
    let tmp = TempDir::new("crash-matrix");
    let cs = CHUNK_SIZE as usize;
    let size = (2 * cs + 19) as u64;
    let data = synthetic_bytes(size as usize, 9);
    let digest = sha256_of(&data);
    let c0_hash: [u8; 32] = sha256_of(&data[..cs]);
    let c1_hash: [u8; 32] = sha256_of(&data[cs..2 * cs]);
    let c2_hash: [u8; 32] = sha256_of(&data[2 * cs..]);
    let mut page_hashes = Vec::with_capacity(96);
    page_hashes.extend_from_slice(&c0_hash);
    page_hashes.extend_from_slice(&c1_hash);
    page_hashes.extend_from_slice(&c2_hash);

    let key = TransferTaskKey {
        network_id: [9; 16],
        sender: PeerId([1; 32]),
        receiver: PeerId([2; 32]),
        transfer_id: 500,
    };
    let principal = make_principal(20);
    let state_dir = tmp.path().join("state");
    let dest_path = tmp.path().join("target.bin");

    // 1. Partial write / unsynced data: never claimed.
    {
        let mut store =
            ReceiverTaskStore::open_or_create(state_dir.clone(), key, size, digest, principal, 1)
                .unwrap();
        store.write_staging_raw(0, &data[..cs - 10], false).unwrap();
        let (bmp, ranges) = store
            .verify_page_against_manifest(0, &page_hashes, |_| {})
            .unwrap();
        assert!(ranges.is_empty());
        assert_eq!(bmp.missing_chunks(), vec![0, 1, 2]);
    }

    // 2. Staging data synced, bitmap missing, plus stale temp files left by a crash:
    //    verified from disk & bitmap committed without failing on temp name collisions.
    {
        fs::write(state_dir.join("binding.bin.tmp-2"), b"stale").unwrap();
        fs::write(state_dir.join("page-0.bmp.tmp-2"), b"stale").unwrap();
        let mut store =
            ReceiverTaskStore::open_or_create(state_dir.clone(), key, size, digest, principal, 2)
                .unwrap();
        store.write_staging_raw(0, &data[..cs], true).unwrap();
        let _ = fs::remove_file(state_dir.join("page-0.bmp"));
        let (bmp, ranges) = store
            .verify_page_against_manifest(0, &page_hashes, |_| {})
            .unwrap();
        assert_eq!(
            ranges,
            vec![ChunkRange {
                start: 0,
                end_exclusive: 1
            }]
        );
        assert_eq!(bmp.missing_chunks(), vec![1, 2]);
    }

    // 3. Bitmap committed, HaveRanges lost: reopened with attempt 3 returns HaveRanges([0, 1)).
    {
        let mut store =
            ReceiverTaskStore::open_or_create(state_dir.clone(), key, size, digest, principal, 3)
                .unwrap();
        let (_bmp, ranges) = store
            .verify_page_against_manifest(0, &page_hashes, |_| {})
            .unwrap();
        assert_eq!(
            ranges,
            vec![ChunkRange {
                start: 0,
                end_exclusive: 1
            }]
        );
        // Reject old/same attempt and mismatched binding.
        drop(store);
        assert_eq!(
            ReceiverTaskStore::open_or_create(state_dir.clone(), key, size, digest, principal, 3)
                .err(),
            Some(ErrorCode::Replay)
        );
        assert_eq!(
            ReceiverTaskStore::open_or_create(
                state_dir.clone(),
                key,
                size + 1,
                digest,
                principal,
                4
            )
            .err(),
            Some(ErrorCode::Forbidden)
        );
        assert_eq!(
            ReceiverTaskStore::open_or_create(
                state_dir.clone(),
                key,
                size,
                digest,
                make_principal(99),
                4
            )
            .err(),
            Some(ErrorCode::Forbidden)
        );
    }

    // 4. All chunks synced, unpublished -> commit remaining chunks, then test revocation before publish.
    {
        let mut store =
            ReceiverTaskStore::open_or_create(state_dir.clone(), key, size, digest, principal, 4)
                .unwrap();
        let (mut bmp, _) = store
            .verify_page_against_manifest(0, &page_hashes, |_| {})
            .unwrap();
        let c1_blocks: Vec<(u32, &[u8])> = (0..cs)
            .step_by(BLOCK_SIZE as usize)
            .map(|off| (off as u32, &data[cs + off..cs + off + BLOCK_SIZE as usize]))
            .collect();
        store
            .write_and_commit_chunk(&mut bmp, 1, &c1_hash, &c1_blocks)
            .unwrap();
        store
            .write_and_commit_chunk(&mut bmp, 2, &c2_hash, &[(0, &data[2 * cs..])])
            .unwrap();

        // 7a. Revocation beats publish: no destination file created.
        assert_eq!(
            store.publish_verified(&dest_path, 4, || Err(ErrorCode::Forbidden), |_| {}),
            Err(ErrorCode::Forbidden)
        );
        assert!(!dest_path.exists());
    }

    // 5a. Published, receipt missing, SAME name + SAME SHA-256 but DIFFERENT FileIdentity -> PublishConflict!
    {
        let mut store =
            ReceiverTaskStore::open_or_create(state_dir.clone(), key, size, digest, principal, 5)
                .unwrap();
        store.record_publish_intent_for_test(5).unwrap();
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(state_dir.join("staging.part"), &dest_path).unwrap();
            assert_eq!(
                store.reconcile_on_open(&dest_path),
                Ok(StoreRecoveryState::PublishConflict)
            );
            fs::remove_file(&dest_path).unwrap();
        }
        fs::write(&dest_path, &data).unwrap(); // independent inode with identical bytes & hash!
        let dest_id = file_identity(&fs::File::open(&dest_path).unwrap()).unwrap();
        assert_ne!(dest_id, store.binding().staging_file_id);
        assert_eq!(
            store.reconcile_on_open(&dest_path),
            Ok(StoreRecoveryState::PublishConflict)
        );
        // Existing destination MUST be untouched.
        assert_eq!(fs::read(&dest_path).unwrap(), data);
        fs::remove_file(&dest_path).unwrap();
    }

    // 5b. Published, receipt missing, SAME FileIdentity hardlink -> recovers and writes receipt!
    {
        let mut store =
            ReceiverTaskStore::open_or_create(state_dir.clone(), key, size, digest, principal, 6)
                .unwrap();
        let receipt = store
            .publish_verified(&dest_path, 6, || Ok(()), |_| {})
            .unwrap();
        assert_eq!(receipt.published_file_id, store.binding().staging_file_id);
        fs::remove_file(state_dir.join("publish.receipt")).unwrap();
        assert_eq!(
            store.reconcile_on_open(&dest_path),
            Ok(StoreRecoveryState::Published(receipt))
        );
        // 7b. Already-published file is never deleted on later errors or overwrite attempts.
        assert_eq!(
            store.publish_verified(&dest_path, 6, || Ok(()), |_| {}),
            Err(ErrorCode::Forbidden)
        );
        assert_eq!(fs::read(&dest_path).unwrap(), data);
    }

    // 6. Receipt persisted, Complete lost -> reopen reports Published(receipt) immediately.
    assert!(!state_dir.join("staging.part").exists());
    {
        let mut store =
            ReceiverTaskStore::open_or_create(state_dir.clone(), key, size, digest, principal, 7)
                .unwrap();
        assert!(matches!(
            store.reconcile_on_open(&dest_path),
            Ok(StoreRecoveryState::Published(_))
        ));
    }
}

#[tokio::test]
async fn receipt_shortcut_rejected_on_initial_offer_allowed_on_reconnect() {
    let tmp = TempDir::new("receipt-shortcut");
    let data = synthetic_bytes(64, 5);
    let digest = sha256_of(&data);
    let src_path = tmp.path().join("src.bin");
    let dst_path = tmp.path().join("dst.bin");
    let state_dir = tmp.path().join("state");
    fs::write(&src_path, &data).unwrap();

    // First complete a transfer so publish.receipt exists on disk.
    let pair = make_bound_pair(ALPN_PEER_V2).await;
    let task_key = TransferTaskKey {
        network_id: pair.network_id,
        sender: pair.sender_id,
        receiver: pair.receiver_id,
        transfer_id: 808,
    };
    let cfg = MultistreamConfig::default();
    let sender = MultistreamSender::new(
        DeviceTransferBudget::new(BudgetConfig::default()),
        cfg.clone(),
    );
    let receiver = MultistreamReceiver::new(
        DeviceTransferBudget::new(BudgetConfig::default()),
        cfg.clone(),
    );
    let (s1, r1) = tokio::join!(
        sender.send_attempt(
            &pair.client,
            MultistreamSource {
                task_key,
                attempt: 1,
                offer: Offer {
                    display_name: "r.bin".into(),
                    size: data.len() as u64,
                    sha256: Bytes::copy_from_slice(&digest),
                },
                source_path: src_path.clone(),
                allow_receipt_shortcut: false,
                lane_pref: LanePreference::default(),
            },
            live_auth(pair.client_trust.clone(), &pair.client),
            None,
        ),
        receiver.receive_attempt(
            &pair.server,
            MultistreamTarget {
                task_key,
                size: data.len() as u64,
                sha256: digest,
                principal: make_principal(3),
                state_dir: state_dir.clone(),
                dest_path: dst_path.clone(),
                lane_pref: LanePreference::default(),
            },
            live_auth(pair.server_trust.clone(), &pair.server),
            None,
            None,
        )
    );
    assert!(s1.is_ok() && r1.is_ok());

    // Initial Offer (allow_receipt_shortcut = false) MUST reject reply 0 + Complete.
    let (s2, r2) = tokio::join!(
        sender.send_attempt(
            &pair.client,
            MultistreamSource {
                task_key,
                attempt: 2,
                offer: Offer {
                    display_name: "r.bin".into(),
                    size: data.len() as u64,
                    sha256: Bytes::copy_from_slice(&digest),
                },
                source_path: src_path.clone(),
                allow_receipt_shortcut: false,
                lane_pref: LanePreference::default(),
            },
            live_auth(pair.client_trust.clone(), &pair.client),
            None,
        ),
        receiver.receive_attempt(
            &pair.server,
            MultistreamTarget {
                task_key,
                size: data.len() as u64,
                sha256: digest,
                principal: make_principal(3),
                state_dir: state_dir.clone(),
                dest_path: dst_path.clone(),
                lane_pref: LanePreference::default(),
            },
            live_auth(pair.server_trust.clone(), &pair.server),
            None,
            None,
        )
    );
    assert_eq!(s2, Err(ErrorCode::InvalidFrame));
    assert_eq!(r2, Ok(ReceiveOutcome::AlreadyPublished));

    // Reconnect check (allow_receipt_shortcut = true) with higher attempt accepts 0 + Complete.
    let (s3, r3) = tokio::join!(
        sender.send_attempt(
            &pair.client,
            MultistreamSource {
                task_key,
                attempt: 3,
                offer: Offer {
                    display_name: "r.bin".into(),
                    size: data.len() as u64,
                    sha256: Bytes::copy_from_slice(&digest),
                },
                source_path: src_path,
                allow_receipt_shortcut: true,
                lane_pref: LanePreference::default(),
            },
            live_auth(pair.client_trust.clone(), &pair.client),
            None,
        ),
        receiver.receive_attempt(
            &pair.server,
            MultistreamTarget {
                task_key,
                size: data.len() as u64,
                sha256: digest,
                principal: make_principal(3),
                state_dir,
                dest_path: dst_path,
                lane_pref: LanePreference::default(),
            },
            live_auth(pair.server_trust.clone(), &pair.server),
            None,
            None,
        )
    );
    assert_eq!(s3, Ok(ResumeStats::default()));
    assert_eq!(r3, Ok(ReceiveOutcome::AlreadyPublished));
}

#[tokio::test]
async fn rejects_v1_alpn_and_enforces_budgets_fairness_and_controls() {
    // v1 ALPN must be rejected by v2 multistream endpoints.
    let v1 = make_bound_pair(b"ara-peer/1").await;
    let budget = DeviceTransferBudget::new(BudgetConfig::default());
    let sender = MultistreamSender::new(budget.clone(), MultistreamConfig::default());
    let err = sender
        .send_attempt(
            &v1.client,
            MultistreamSource {
                task_key: TransferTaskKey {
                    network_id: v1.network_id,
                    sender: v1.sender_id,
                    receiver: v1.receiver_id,
                    transfer_id: 1,
                },
                attempt: 1,
                offer: Offer {
                    display_name: "a.bin".into(),
                    size: 0,
                    sha256: Bytes::copy_from_slice(&sha256_of(&[])),
                },
                source_path: PathBuf::from("unused"),
                allow_receipt_shortcut: false,
                lane_pref: LanePreference::default(),
            },
            || Ok(()),
            None,
        )
        .await;
    assert_eq!(err, Err(ErrorCode::UnsupportedVersion));

    // Device 4-task cap and disk quota cap.
    let capped = DeviceTransferBudget::new(BudgetConfig {
        max_tasks: MAX_ACTIVE_MULTISTREAM_TASKS,
        memory_budget_bytes: DEFAULT_FILE_MEMORY_BUDGET_BYTES,
        manifest_hash_budget_bytes: 32 * 1024 * 1024,
        disk_quota_bytes: 100 + METADATA_OVERHEAD_BYTES,
        max_stream_permits: 32,
    });
    let mut slots = Vec::new();
    for i in 1..=MAX_ACTIVE_MULTISTREAM_TASKS {
        slots.push(
            capped
                .try_admit_task(TransferTaskKey {
                    network_id: [1; 16],
                    sender: PeerId([2; 32]),
                    receiver: PeerId([3; 32]),
                    transfer_id: i as u64,
                })
                .unwrap(),
        );
    }
    assert_eq!(
        capped
            .try_admit_task(TransferTaskKey {
                network_id: [1; 16],
                sender: PeerId([2; 32]),
                receiver: PeerId([3; 32]),
                transfer_id: 99,
            })
            .err(),
        Some(ErrorCode::Busy)
    );
    assert_eq!(
        capped
            .try_reserve_disk_quota(101 + METADATA_OVERHEAD_BYTES)
            .err(),
        Some(ErrorCode::Busy)
    );
    let _dq = capped
        .try_reserve_disk_quota(100 + METADATA_OVERHEAD_BYTES)
        .unwrap();
    drop(slots);

    // Credit ledger conservation and FileCredit(0) pause / < H rejection.
    let small = DeviceTransferBudget::new(BudgetConfig {
        memory_budget_bytes: 2 * u64::from(BLOCK_SIZE),
        ..Default::default()
    });
    let mut ledger = LaneCreditLedger::new(&small).unwrap();
    assert_eq!(
        ledger.grant_segment(u64::from(BLOCK_SIZE)),
        Ok(u64::from(BLOCK_SIZE))
    );
    assert_eq!(small.memory_used(), u64::from(BLOCK_SIZE));
    ledger.pause_lane();
    assert_eq!(
        ledger.resume_lane(u64::from(BLOCK_SIZE) - 1),
        Err(ErrorCode::InvalidFrame)
    );
    assert_eq!(
        ledger.resume_lane(u64::from(BLOCK_SIZE)),
        Ok(u64::from(BLOCK_SIZE))
    );
    assert_eq!(small.memory_used(), u64::from(BLOCK_SIZE));
    ledger.on_block_received(u64::from(BLOCK_SIZE)).unwrap();
    ledger
        .on_bytes_persisted_and_freed(u64::from(BLOCK_SIZE))
        .unwrap();
    assert_eq!(small.memory_used(), 0);
    assert_eq!(ledger.apply_peer_credit(0), Ok(false));
    assert_eq!(
        ledger.apply_peer_credit(u64::from(BLOCK_SIZE) - 1),
        Err(ErrorCode::InvalidFrame)
    );
    assert_eq!(ledger.apply_peer_credit(u64::from(BLOCK_SIZE)), Ok(true));

    // Fair round-robin credit scheduler across 4 tasks under tight budget.
    let mut sched = FairCreditScheduler::new();
    let mut demands = (1..=4)
        .map(|id| TaskDemand {
            task_id: id,
            lanes: vec![
                LaneDemand {
                    lane: 0,
                    remaining_bytes: 2 * u64::from(BLOCK_SIZE),
                    paused: false,
                },
                LaneDemand {
                    lane: 1,
                    remaining_bytes: 2 * u64::from(BLOCK_SIZE),
                    paused: false,
                },
            ],
        })
        .collect::<Vec<_>>();
    let grants = sched.schedule_pass(&mut demands, 4 * u64::from(BLOCK_SIZE));
    assert_eq!(grants.len(), 4);
    for g in grants {
        assert_eq!(g.bytes, u64::from(BLOCK_SIZE));
    }

    // Dual-side pause state, watchdog, and progress feedback validator.
    let mut ps = AttemptPauseState::default();
    ps.apply_local_pause(true).unwrap();
    ps.apply_remote_pause();
    ps.apply_local_resume();
    assert!(ps.is_paused());
    ps.apply_remote_resume();
    assert!(!ps.is_paused());
    ps.mark_sender_committed();
    assert_eq!(ps.apply_local_pause(true), Err(ErrorCode::Busy));

    let t0 = Instant::now();
    let mut wd = ProgressWatchdog::new(Duration::from_secs(30), None, t0);
    // Pause after 10 s unpaused, resume at 60 s: only 20 s of idle budget remain (expires at t0 + 80 s).
    wd.set_task_paused(true, t0 + Duration::from_secs(10));
    assert!(!wd.is_expired(t0 + Duration::from_secs(60)));
    wd.set_task_paused(false, t0 + Duration::from_secs(60));
    assert!(!wd.is_expired(t0 + Duration::from_secs(79)));
    assert!(wd.is_expired(t0 + Duration::from_secs(80)));

    let mut pv = ProgressFeedbackValidator::new(100);
    assert_eq!(
        pv.validate(CoordV2Action::VerifyExistingProgress, 40, false),
        Ok(())
    );
    assert_eq!(
        pv.validate(CoordV2Action::VerifyExistingProgress, 40, false),
        Err(ErrorCode::InvalidFrame)
    );
    assert_eq!(
        pv.validate(CoordV2Action::VerifyExistingProgress, 50, true),
        Err(ErrorCode::InvalidFrame)
    );
    assert_eq!(
        pv.validate(CoordV2Action::FinalVerifyProgress, 50, false),
        Err(ErrorCode::InvalidFrame)
    );
    assert_eq!(
        pv.validate(CoordV2Action::FinalVerifyProgress, 101, true),
        Err(ErrorCode::InvalidFrame)
    );
    assert_eq!(
        pv.validate(CoordV2Action::FinalVerifyProgress, 80, true),
        Ok(())
    );
    assert_eq!(
        pv.validate(CoordV2Action::FinalVerifyProgress, 70, true),
        Err(ErrorCode::InvalidFrame)
    );
}

#[tokio::test]
async fn duplicate_lane_header_and_source_edit_and_cancel_are_rejected() {
    // 1. Existing destination conflict preserves original contents.
    let tmp = TempDir::new("negatives");
    let size = 4 * CHUNK_SIZE as usize;
    let data = synthetic_bytes(size, 42);
    let digest = sha256_of(&data);
    let src_path = tmp.path().join("src.bin");
    let dst_path = tmp.path().join("dst.bin");
    let state_dir = tmp.path().join("state");
    fs::write(&src_path, &data).unwrap();

    // Verify existing destination conflict preserves original contents.
    let existing = b"DO NOT OVERWRITE";
    fs::write(&dst_path, existing).unwrap();
    let pair = make_bound_pair(ALPN_PEER_V2).await;
    let key = TransferTaskKey {
        network_id: pair.network_id,
        sender: pair.sender_id,
        receiver: pair.receiver_id,
        transfer_id: 901,
    };
    let sender = MultistreamSender::new(
        DeviceTransferBudget::new(BudgetConfig::default()),
        MultistreamConfig::default(),
    );
    let receiver = MultistreamReceiver::new(
        DeviceTransferBudget::new(BudgetConfig::default()),
        MultistreamConfig::default(),
    );
    let (s_res, r_res) = timeout(Duration::from_secs(15), async {
        tokio::join!(
            sender.send_attempt(
                &pair.client,
                MultistreamSource {
                    task_key: key,
                    attempt: 1,
                    offer: Offer {
                        display_name: "conflict.bin".into(),
                        size: size as u64,
                        sha256: Bytes::copy_from_slice(&digest),
                    },
                    source_path: src_path.clone(),
                    allow_receipt_shortcut: false,
                    lane_pref: LanePreference::default(),
                },
                live_auth(pair.client_trust.clone(), &pair.client),
                None,
            ),
            receiver.receive_attempt(
                &pair.server,
                MultistreamTarget {
                    task_key: key,
                    size: size as u64,
                    sha256: digest,
                    principal: make_principal(7),
                    state_dir: state_dir.clone(),
                    dest_path: dst_path.clone(),
                    lane_pref: LanePreference::default(),
                },
                live_auth(pair.server_trust.clone(), &pair.server),
                None,
                None,
            )
        )
    })
    .await
    .unwrap();
    assert_eq!(s_res, Err(ErrorCode::Forbidden));
    assert_eq!(r_res, Err(ErrorCode::Forbidden));
    assert_eq!(fs::read(&dst_path).unwrap(), existing);

    // 2. Duplicate lane header rejected by receiver.
    fs::remove_file(&dst_path).unwrap();
    let dup_key = TransferTaskKey {
        transfer_id: 902,
        ..key
    };
    let dup_state = tmp.path().join("dup-state");
    let recv_task = {
        let srv = pair.server.clone();
        let trust = pair.server_trust.clone();
        let dst = dst_path.clone();
        tokio::spawn(async move {
            receiver
                .receive_attempt(
                    &srv,
                    MultistreamTarget {
                        task_key: dup_key,
                        size: size as u64,
                        sha256: digest,
                        principal: make_principal(7),
                        state_dir: dup_state,
                        dest_path: dst,
                        lane_pref: LanePreference::default(),
                    },
                    live_auth(trust, &srv),
                    None,
                    None,
                )
                .await
        })
    };
    let (mut crx, mut ctx) = pair.client.open_stream().await.unwrap().into_inner();
    ctx.write_all(
        &CoordStreamHeader {
            transfer_id: 902,
            attempt: 1,
            requested_lanes: 4,
        }
        .encode()
        .unwrap(),
    )
    .await
    .unwrap();
    ctx.write_all(
        &CoordFrame::V1(FileMessage {
            transfer_id: 902,
            body: Some(File::Offer(Offer {
                display_name: "dup.bin".into(),
                size: size as u64,
                sha256: Bytes::copy_from_slice(&digest),
            })),
        })
        .encode_prefixed()
        .unwrap(),
    )
    .await
    .unwrap();
    let mut b = [0u8; 1];
    crx.read_exact(&mut b).await.unwrap();
    assert_eq!(b[0], 4);
    let len = crx.read_u32().await.unwrap() as usize;
    let mut accept_buf = vec![0u8; len];
    crx.read_exact(&mut accept_buf).await.unwrap();
    // Send ManifestPage for page 0 (4 chunks).
    let mut hashes = Vec::with_capacity(4 * 32);
    for c in 0..4 {
        hashes.extend_from_slice(&sha256_of(
            &data[c * CHUNK_SIZE as usize..(c + 1) * CHUNK_SIZE as usize],
        ));
    }
    ctx.write_all(
        &CoordFrame::V1(FileMessage {
            transfer_id: 902,
            body: Some(File::ManifestPage(ara_proto::file::ManifestPage {
                first_chunk: 0,
                hashes: Bytes::from(hashes),
            })),
        })
        .encode_prefixed()
        .unwrap(),
    )
    .await
    .unwrap();
    let hlen = crx.read_u32().await.unwrap() as usize;
    let mut hbuf = vec![0u8; hlen];
    crx.read_exact(&mut hbuf).await.unwrap();
    // Open two streams both claiming lane 0.
    let data_hdr = ara_proto::file_v2::DataStreamHeader {
        transfer_id: 902,
        attempt: 1,
        lane: 0,
    }
    .encode()
    .unwrap();
    let (_r1, mut t1) = pair.client.open_stream().await.unwrap().into_inner();
    t1.write_all(&data_hdr).await.unwrap();
    t1.flush().await.unwrap();
    let (_r2, mut t2) = pair.client.open_stream().await.unwrap().into_inner();
    t2.write_all(&data_hdr).await.unwrap();
    t2.flush().await.unwrap();
    assert_eq!(recv_task.await.unwrap(), Err(ErrorCode::InvalidFrame));
    assert!(!dst_path.exists());

    // 3. Cancel stops cleanly and leaves no destination file.
    let (handle, rx_ctrl) = MultistreamHandle::new(4);
    let cancel_key = TransferTaskKey {
        transfer_id: 903,
        ..key
    };
    let cancel_state = tmp.path().join("cancel-state");
    let (hold_tx, hold_rx) = watch::channel(true);
    let receiver2 = MultistreamReceiver::new(
        DeviceTransferBudget::new(BudgetConfig::default()),
        MultistreamConfig::default(),
    );
    let cancel_trigger = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(40)).await;
        let _ = handle.cancel().await;
        let _ = hold_tx.send(false);
    });
    let (cs_res, cr_res) = timeout(Duration::from_secs(10), async {
        tokio::join!(
            sender.send_attempt(
                &pair.client,
                MultistreamSource {
                    task_key: cancel_key,
                    attempt: 1,
                    offer: Offer {
                        display_name: "cancel.bin".into(),
                        size: size as u64,
                        sha256: Bytes::copy_from_slice(&digest),
                    },
                    source_path: src_path,
                    allow_receipt_shortcut: false,
                    lane_pref: LanePreference::default(),
                },
                live_auth(pair.client_trust.clone(), &pair.client),
                Some(rx_ctrl),
            ),
            receiver2.receive_attempt(
                &pair.server,
                MultistreamTarget {
                    task_key: cancel_key,
                    size: size as u64,
                    sha256: digest,
                    principal: make_principal(7),
                    state_dir: cancel_state,
                    dest_path: dst_path.clone(),
                    lane_pref: LanePreference::default(),
                },
                live_auth(pair.server_trust.clone(), &pair.server),
                None,
                Some(Arc::new(hold_rx)),
            )
        )
    })
    .await
    .unwrap();
    cancel_trigger.await.unwrap();
    assert!(cs_res.is_err());
    assert!(cr_res.is_err());
    assert!(!dst_path.exists());
}

#[tokio::test]
async fn mid_flight_source_edit_aborts_without_publishing() {
    let tmp = TempDir::new("src-edit");
    let cs = CHUNK_SIZE as usize;
    let chunks = 16usize;
    let size = chunks * cs;
    let data = synthetic_bytes(size, 51);
    let digest = sha256_of(&data);
    let src_path = tmp.path().join("src.bin");
    let dst_path = tmp.path().join("dst.bin");
    let state_dir = tmp.path().join("state");
    fs::write(&src_path, &data).unwrap();

    let pair = make_bound_pair(ALPN_PEER_V2).await;
    let key = TransferTaskKey {
        network_id: pair.network_id,
        sender: pair.sender_id,
        receiver: pair.receiver_id,
        transfer_id: 910,
    };
    let (hold_tx, hold_rx) = watch::channel(true);
    let sender = MultistreamSender::new(
        DeviceTransferBudget::new(BudgetConfig::default()),
        MultistreamConfig::default(),
    );
    let receiver = MultistreamReceiver::new(
        DeviceTransferBudget::new(BudgetConfig::default()),
        MultistreamConfig::default(),
    );

    let edit_src = src_path.clone();
    let watch_dir = state_dir.clone();
    let mutator = tokio::spawn(async move {
        let deadline = Instant::now() + Duration::from_secs(5);
        // page-0.bmp is written before any data stream opens, so chunk 15 has not been read for sending yet.
        while !watch_dir.join("page-0.bmp").exists() {
            assert!(Instant::now() < deadline, "page-0.bmp was not created");
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        // Mutate chunk 15 in-place keeping the exact same file length and inode.
        use std::io::{Seek, SeekFrom, Write};
        let mut f = fs::OpenOptions::new().write(true).open(&edit_src).unwrap();
        f.seek(SeekFrom::Start(((chunks - 1) * cs) as u64)).unwrap();
        f.write_all(&[0xff; 64]).unwrap();
        f.sync_all().unwrap();
        drop(f);
        let _ = hold_tx.send(false);
    });

    let (s_res, r_res) = timeout(Duration::from_secs(15), async {
        tokio::join!(
            sender.send_attempt(
                &pair.client,
                MultistreamSource {
                    task_key: key,
                    attempt: 1,
                    offer: Offer {
                        display_name: "mut.bin".into(),
                        size: size as u64,
                        sha256: Bytes::copy_from_slice(&digest),
                    },
                    source_path: src_path,
                    allow_receipt_shortcut: false,
                    lane_pref: LanePreference::default(),
                },
                live_auth(pair.client_trust.clone(), &pair.client),
                None,
            ),
            receiver.receive_attempt(
                &pair.server,
                MultistreamTarget {
                    task_key: key,
                    size: size as u64,
                    sha256: digest,
                    principal: make_principal(13),
                    state_dir,
                    dest_path: dst_path.clone(),
                    lane_pref: LanePreference::default(),
                },
                live_auth(pair.server_trust.clone(), &pair.server),
                None,
                Some(Arc::new(hold_rx)),
            )
        )
    })
    .await
    .unwrap();
    mutator.await.unwrap();
    assert!(s_res.is_err());
    assert!(r_res.is_err());
    assert!(!dst_path.exists());
}

#[tokio::test]
async fn mid_transfer_cancel_and_multistream_resume_across_fresh_quic_session() {
    let tmp = TempDir::new("ms-resume");
    let cs = CHUNK_SIZE as usize;
    let size = 6 * cs;
    let data = synthetic_bytes(size, 63);
    let digest = sha256_of(&data);
    let src_path = tmp.path().join("src.bin");
    let dst_path = tmp.path().join("dst.bin");
    let state_dir = tmp.path().join("state");
    fs::write(&src_path, &data).unwrap();

    // Attempt 1: hold lane 0 until chunks 1..5 are durably persisted, then cancel.
    let pair1 = make_bound_pair(ALPN_PEER_V2).await;
    let key = TransferTaskKey {
        network_id: pair1.network_id,
        sender: pair1.sender_id,
        receiver: pair1.receiver_id,
        transfer_id: 920,
    };
    let (hold_tx, hold_rx) = watch::channel(true);
    let (s_handle, s_ctrl) = MultistreamHandle::new(4);
    let sender = MultistreamSender::new(
        DeviceTransferBudget::new(BudgetConfig::default()),
        MultistreamConfig::default(),
    );
    let receiver = MultistreamReceiver::new(
        DeviceTransferBudget::new(BudgetConfig::default()),
        MultistreamConfig::default(),
    );
    let watch_dir = state_dir.clone();
    let stopper = tokio::spawn(async move {
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if let Ok(raw) = fs::read(watch_dir.join("page-0.bmp"))
                && let Ok(bmp) = PageBitmap::decode(&raw)
                && (1..6).all(|i| bmp.is_set(i))
                && !bmp.is_set(0)
            {
                break;
            }
            assert!(Instant::now() < deadline, "chunks 1..5 did not persist");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let _ = s_handle.cancel().await;
        let _ = hold_tx.send(false);
    });
    let (s1, r1) = timeout(Duration::from_secs(15), async {
        tokio::join!(
            sender.send_attempt(
                &pair1.client,
                MultistreamSource {
                    task_key: key,
                    attempt: 1,
                    offer: Offer {
                        display_name: "resume.bin".into(),
                        size: size as u64,
                        sha256: Bytes::copy_from_slice(&digest),
                    },
                    source_path: src_path.clone(),
                    allow_receipt_shortcut: false,
                    lane_pref: LanePreference::default(),
                },
                live_auth(pair1.client_trust.clone(), &pair1.client),
                Some(s_ctrl),
            ),
            receiver.receive_attempt(
                &pair1.server,
                MultistreamTarget {
                    task_key: key,
                    size: size as u64,
                    sha256: digest,
                    principal: make_principal(14),
                    state_dir: state_dir.clone(),
                    dest_path: dst_path.clone(),
                    lane_pref: LanePreference::default(),
                },
                live_auth(pair1.server_trust.clone(), &pair1.server),
                None,
                Some(Arc::new(hold_rx)),
            )
        )
    })
    .await
    .unwrap();
    stopper.await.unwrap();
    assert!(s1.is_err());
    assert!(r1.is_err());
    assert!(!dst_path.exists());

    // Attempt 2 on a brand-new QUIC session (same peer identities and pinned authority)
    // reuses 5 persisted chunks and sends only chunk 0.
    let c_key = pair1.client_key;
    let s_key = pair1.server_key;
    let auth_key = pair1.authority;
    let net_id = pair1.network_id;
    drop((pair1.client, pair1.server));
    let pair2 = make_bound_pair_with_keys(c_key, s_key, auth_key, net_id, ALPN_PEER_V2).await;
    let (s2, r2) = timeout(Duration::from_secs(15), async {
        tokio::join!(
            sender.send_attempt(
                &pair2.client,
                MultistreamSource {
                    task_key: key,
                    attempt: 2,
                    offer: Offer {
                        display_name: "resume.bin".into(),
                        size: size as u64,
                        sha256: Bytes::copy_from_slice(&digest),
                    },
                    source_path: src_path,
                    allow_receipt_shortcut: false,
                    lane_pref: LanePreference::default(),
                },
                live_auth(pair2.client_trust.clone(), &pair2.client),
                None,
            ),
            receiver.receive_attempt(
                &pair2.server,
                MultistreamTarget {
                    task_key: key,
                    size: size as u64,
                    sha256: digest,
                    principal: make_principal(14),
                    state_dir: state_dir.clone(),
                    dest_path: dst_path.clone(),
                    lane_pref: LanePreference::default(),
                },
                live_auth(pair2.server_trust.clone(), &pair2.server),
                None,
                None,
            )
        )
    })
    .await
    .unwrap();
    assert_eq!(
        s2,
        Ok(ResumeStats {
            reused: 5 * cs as u64,
            transferred: cs as u64,
        })
    );
    assert_eq!(
        r2,
        Ok(ReceiveOutcome::Completed(ResumeStats {
            reused: 5 * cs as u64,
            transferred: cs as u64,
        }))
    );
    assert_eq!(fs::read(&dst_path).unwrap(), data);
    assert!(state_dir.join("publish.receipt").exists());
}

#[tokio::test]
async fn live_dual_side_pause_and_resume_over_quic() {
    let tmp = TempDir::new("dual-pause");
    let cs = CHUNK_SIZE as usize;
    let size = 4 * cs;
    let data = synthetic_bytes(size, 77);
    let digest = sha256_of(&data);
    let src_path = tmp.path().join("src.bin");
    let dst_path = tmp.path().join("dst.bin");
    let state_dir = tmp.path().join("state");
    fs::write(&src_path, &data).unwrap();

    let pair = make_bound_pair(ALPN_PEER_V2).await;
    let key = TransferTaskKey {
        network_id: pair.network_id,
        sender: pair.sender_id,
        receiver: pair.receiver_id,
        transfer_id: 930,
    };
    let (s_handle, s_ctrl) = MultistreamHandle::new(8);
    let (r_handle, r_ctrl) = MultistreamHandle::new(8);
    let sender = MultistreamSender::new(
        DeviceTransferBudget::new(BudgetConfig::default()),
        MultistreamConfig::default(),
    );
    let receiver = MultistreamReceiver::new(
        DeviceTransferBudget::new(BudgetConfig::default()),
        MultistreamConfig::default(),
    );

    // Pause both sides immediately before starting data flow, verify transfer does not complete
    // when only one side resumes, then resume the second side and confirm clean completion.
    s_handle.pause().await.unwrap();
    r_handle.pause().await.unwrap();
    let dst_check = dst_path.clone();
    let controller = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(80)).await;
        assert!(
            !dst_check.exists(),
            "transfer completed while both sides paused"
        );
        s_handle.resume().await.unwrap();
        tokio::time::sleep(Duration::from_millis(80)).await;
        assert!(
            !dst_check.exists(),
            "transfer completed while receiver still paused"
        );
        r_handle.resume().await.unwrap();
    });

    let (s_res, r_res) = timeout(Duration::from_secs(15), async {
        tokio::join!(
            sender.send_attempt(
                &pair.client,
                MultistreamSource {
                    task_key: key,
                    attempt: 1,
                    offer: Offer {
                        display_name: "pause.bin".into(),
                        size: size as u64,
                        sha256: Bytes::copy_from_slice(&digest),
                    },
                    source_path: src_path,
                    allow_receipt_shortcut: false,
                    lane_pref: LanePreference::default(),
                },
                live_auth(pair.client_trust.clone(), &pair.client),
                Some(s_ctrl),
            ),
            receiver.receive_attempt(
                &pair.server,
                MultistreamTarget {
                    task_key: key,
                    size: size as u64,
                    sha256: digest,
                    principal: make_principal(15),
                    state_dir,
                    dest_path: dst_path.clone(),
                    lane_pref: LanePreference::default(),
                },
                live_auth(pair.server_trust.clone(), &pair.server),
                Some(r_ctrl),
                None,
            )
        )
    })
    .await
    .unwrap();
    controller.await.unwrap();
    assert_eq!(
        s_res,
        Ok(ResumeStats {
            reused: 0,
            transferred: size as u64,
        })
    );
    assert_eq!(
        r_res,
        Ok(ReceiveOutcome::Completed(ResumeStats {
            reused: 0,
            transferred: size as u64,
        }))
    );
    assert_eq!(fs::read(&dst_path).unwrap(), data);
}

#[test]
fn device_budget_fair_credit_prevents_starvation_and_returns_dropped_credit() {
    let seg = u64::from(BLOCK_SIZE);
    // 1. Distinct TransferTaskKeys sharing transfer_id=1 get distinct scheduler_task_ids.
    let key_budget = DeviceTransferBudget::new(BudgetConfig {
        memory_budget_bytes: 2 * seg,
        ..BudgetConfig::default()
    });
    let key_a = TransferTaskKey {
        network_id: [1; 16],
        sender: PeerId([2; 32]),
        receiver: PeerId([3; 32]),
        transfer_id: 1,
    };
    let key_b = TransferTaskKey {
        network_id: [1; 16],
        sender: PeerId([4; 32]),
        receiver: PeerId([3; 32]),
        transfer_id: 1,
    };
    let slot_a = key_budget.try_admit_task(key_a).unwrap();
    let slot_b = key_budget.try_admit_task(key_b).unwrap();
    assert_ne!(slot_a.scheduler_task_id(), slot_b.scheduler_task_id());

    // 2. Round-robin fairness across 2 tasks under 2-segment release.
    let budget = DeviceTransferBudget::new(BudgetConfig {
        memory_budget_bytes: 2 * seg,
        ..BudgetConfig::default()
    });
    let mut holder = budget.try_reserve_memory(2 * seg).unwrap();
    let mut t1_l0 = budget.register_fair_waiter(1, 0, 4 * seg).unwrap();
    let mut t2_l0 = budget.register_fair_waiter(2, 0, 4 * seg).unwrap();
    let mut l1 = LaneCreditLedger::new(&budget).unwrap();
    let mut l2 = LaneCreditLedger::new(&budget).unwrap();
    assert_eq!(t1_l0.claim_into(&mut l1), Ok(0));
    assert_eq!(t2_l0.claim_into(&mut l2), Ok(0));

    holder.shrink(2 * seg);
    assert_eq!(t1_l0.claim_into(&mut l1), Ok(seg));
    assert_eq!(t2_l0.claim_into(&mut l2), Ok(seg));
    assert_eq!(budget.memory_used(), 2 * seg);
    l1.on_block_received(seg).unwrap();
    l2.on_block_received(seg).unwrap();
    l1.on_bytes_persisted_and_freed(seg).unwrap();
    l2.on_bytes_persisted_and_freed(seg).unwrap();
    drop(t1_l0);
    drop(t2_l0);
    assert_eq!(budget.memory_used(), 0);

    // 3. Direct proof that dropping an unclaimed granted ticket returns and re-dispatches credit.
    let drop_budget = DeviceTransferBudget::new(BudgetConfig {
        memory_budget_bytes: seg,
        ..BudgetConfig::default()
    });
    let w1 = drop_budget.register_fair_waiter(10, 0, seg).unwrap();
    let mut w2 = drop_budget.register_fair_waiter(20, 0, seg).unwrap();
    let mut ld2 = LaneCreditLedger::new(&drop_budget).unwrap();
    // w1 holds the entire 1-seg budget unclaimed; w2 must be queued at 0.
    assert_eq!(drop_budget.memory_used(), seg);
    assert_eq!(w2.claim_into(&mut ld2), Ok(0));
    // Dropping w1 MUST return seg and re-dispatch directly to w2.
    drop(w1);
    assert_eq!(drop_budget.memory_used(), seg);
    assert_eq!(w2.claim_into(&mut ld2), Ok(seg));
    drop(w2);
    // Dropping w3 with no queued peers returns memory_used strictly to 0.
    ld2.on_block_received(seg).unwrap();
    ld2.on_bytes_persisted_and_freed(seg).unwrap();
    let w3 = drop_budget.register_fair_waiter(30, 0, seg).unwrap();
    assert_eq!(drop_budget.memory_used(), seg);
    drop(w3);
    assert_eq!(drop_budget.memory_used(), 0);

    // 4. Mismatched-budget claim_into fails closed without mutating either budget.
    let other_budget = DeviceTransferBudget::new(BudgetConfig {
        memory_budget_bytes: seg,
        ..BudgetConfig::default()
    });
    let mut w_other = other_budget.register_fair_waiter(40, 0, seg).unwrap();
    assert_eq!(w_other.claim_into(&mut ld2), Err(ErrorCode::InvalidFrame));
    assert_eq!(drop_budget.memory_used(), 0);
    assert_eq!(other_budget.memory_used(), seg);
    drop(w_other);
    assert_eq!(other_budget.memory_used(), 0);
}

#[tokio::test]
async fn publish_failure_resets_progress_and_sender_distinguishes_failure_from_cancel() {
    let tmp = TempDir::new("publish-fail-classify");
    let cs = CHUNK_SIZE as usize;
    let size = 4 * cs;
    let data = synthetic_bytes(size, 83);
    let digest = sha256_of(&data);
    let src_path = tmp.path().join("src.bin");
    fs::write(&src_path, &data).unwrap();

    let pair = make_bound_pair(ALPN_PEER_V2).await;

    // A. Destination conflict (AlreadyExists -> Forbidden): receiver resets progress to 0,
    //    sender receives Err(Forbidden) with remote_cancel = false (Failed, not Cancelled).
    {
        let dst_path = tmp.path().join("conflict.bin");
        let existing = b"DO NOT OVERWRITE";
        fs::write(&dst_path, existing).unwrap();
        let state_dir = tmp.path().join("state-conflict");
        let key = TransferTaskKey {
            network_id: pair.network_id,
            sender: pair.sender_id,
            receiver: pair.receiver_id,
            transfer_id: 940,
        };
        let sender_remote_cancel = Arc::new(AtomicBool::new(false));
        let recv_remote_cancel = Arc::new(AtomicBool::new(false));
        let recv_progress = Arc::new(AtomicU64::new(0));
        let sender = MultistreamSender::new(
            DeviceTransferBudget::new(BudgetConfig::default()),
            MultistreamConfig::default(),
        )
        .with_remote_cancel_flag(sender_remote_cancel.clone());
        let receiver = MultistreamReceiver::new(
            DeviceTransferBudget::new(BudgetConfig::default()),
            MultistreamConfig::default(),
        )
        .with_progress_counter(recv_progress.clone())
        .with_remote_cancel_flag(recv_remote_cancel.clone());

        let (s_res, r_res) = timeout(Duration::from_secs(15), async {
            tokio::join!(
                sender.send_attempt(
                    &pair.client,
                    MultistreamSource {
                        task_key: key,
                        attempt: 1,
                        offer: Offer {
                            display_name: "conflict.bin".into(),
                            size: size as u64,
                            sha256: Bytes::copy_from_slice(&digest),
                        },
                        source_path: src_path.clone(),
                        allow_receipt_shortcut: false,
                        lane_pref: LanePreference::default(),
                    },
                    live_auth(pair.client_trust.clone(), &pair.client),
                    None,
                ),
                receiver.receive_attempt(
                    &pair.server,
                    MultistreamTarget {
                        task_key: key,
                        size: size as u64,
                        sha256: digest,
                        principal: make_principal(31),
                        state_dir,
                        dest_path: dst_path.clone(),
                        lane_pref: LanePreference::default(),
                    },
                    live_auth(pair.server_trust.clone(), &pair.server),
                    None,
                    None,
                )
            )
        })
        .await
        .unwrap();
        assert_eq!(s_res, Err(ErrorCode::Forbidden));
        assert_eq!(r_res, Err(ErrorCode::Forbidden));
        assert_eq!(
            recv_progress.load(Ordering::Acquire),
            0,
            "failed publish must not report 100% persisted"
        );
        assert!(
            !sender_remote_cancel.load(Ordering::Acquire),
            "destination conflict must report Failed, not Cancelled"
        );
        assert!(!recv_remote_cancel.load(Ordering::Acquire));
        assert_eq!(fs::read(&dst_path).unwrap(), existing);
    }

    // B. Publish IO failure (invalid parent path): receiver resets progress to 0 and never sends
    //    ErrorCode::Unspecified, so sender sees peer failure (remote_cancel = false).
    {
        let blocker_file = tmp.path().join("not-a-dir");
        fs::write(&blocker_file, b"file").unwrap();
        let bad_dst = blocker_file.join("out.bin");
        let state_dir = tmp.path().join("state-bad-dst");
        let key = TransferTaskKey {
            network_id: pair.network_id,
            sender: pair.sender_id,
            receiver: pair.receiver_id,
            transfer_id: 941,
        };
        let sender_remote_cancel = Arc::new(AtomicBool::new(false));
        let recv_progress = Arc::new(AtomicU64::new(0));
        let sender = MultistreamSender::new(
            DeviceTransferBudget::new(BudgetConfig::default()),
            MultistreamConfig::default(),
        )
        .with_remote_cancel_flag(sender_remote_cancel.clone());
        let receiver = MultistreamReceiver::new(
            DeviceTransferBudget::new(BudgetConfig::default()),
            MultistreamConfig::default(),
        )
        .with_progress_counter(recv_progress.clone());

        let (s_res, r_res) = timeout(Duration::from_secs(15), async {
            tokio::join!(
                sender.send_attempt(
                    &pair.client,
                    MultistreamSource {
                        task_key: key,
                        attempt: 1,
                        offer: Offer {
                            display_name: "out.bin".into(),
                            size: size as u64,
                            sha256: Bytes::copy_from_slice(&digest),
                        },
                        source_path: src_path.clone(),
                        allow_receipt_shortcut: false,
                        lane_pref: LanePreference::default(),
                    },
                    live_auth(pair.client_trust.clone(), &pair.client),
                    None,
                ),
                receiver.receive_attempt(
                    &pair.server,
                    MultistreamTarget {
                        task_key: key,
                        size: size as u64,
                        sha256: digest,
                        principal: make_principal(32),
                        state_dir,
                        dest_path: bad_dst,
                        lane_pref: LanePreference::default(),
                    },
                    live_auth(pair.server_trust.clone(), &pair.server),
                    None,
                    None,
                )
            )
        })
        .await
        .unwrap();
        assert!(r_res.is_err());
        assert!(s_res.is_err());
        assert_ne!(
            s_res,
            Err(ErrorCode::Unspecified),
            "publish IO failure must not map to user-cancel ErrorCode::Unspecified"
        );
        assert_eq!(recv_progress.load(Ordering::Acquire), 0);
        assert!(!sender_remote_cancel.load(Ordering::Acquire));
    }

    // C. Explicit receiver user cancel (MultistreamHandle::cancel) sets sender remote_cancel = true.
    {
        let dst_path = tmp.path().join("cancelled.bin");
        let state_dir = tmp.path().join("state-user-cancel");
        let key = TransferTaskKey {
            network_id: pair.network_id,
            sender: pair.sender_id,
            receiver: pair.receiver_id,
            transfer_id: 942,
        };
        let (hold_tx, hold_rx) = watch::channel(true);
        let (r_handle, r_ctrl) = MultistreamHandle::new(4);
        let sender_remote_cancel = Arc::new(AtomicBool::new(false));
        let sender = MultistreamSender::new(
            DeviceTransferBudget::new(BudgetConfig::default()),
            MultistreamConfig::default(),
        )
        .with_remote_cancel_flag(sender_remote_cancel.clone());
        let receiver = MultistreamReceiver::new(
            DeviceTransferBudget::new(BudgetConfig::default()),
            MultistreamConfig::default(),
        );
        let watch_dir = state_dir.clone();
        let canceller = tokio::spawn(async move {
            let deadline = Instant::now() + Duration::from_secs(5);
            while !watch_dir.join("page-0.bmp").exists() {
                assert!(Instant::now() < deadline);
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            let _ = r_handle.cancel().await;
            let _ = hold_tx.send(false);
        });
        let (s_res, r_res) = timeout(Duration::from_secs(15), async {
            tokio::join!(
                sender.send_attempt(
                    &pair.client,
                    MultistreamSource {
                        task_key: key,
                        attempt: 1,
                        offer: Offer {
                            display_name: "cancelled.bin".into(),
                            size: size as u64,
                            sha256: Bytes::copy_from_slice(&digest),
                        },
                        source_path: src_path.clone(),
                        allow_receipt_shortcut: false,
                        lane_pref: LanePreference::default(),
                    },
                    live_auth(pair.client_trust.clone(), &pair.client),
                    None,
                ),
                receiver.receive_attempt(
                    &pair.server,
                    MultistreamTarget {
                        task_key: key,
                        size: size as u64,
                        sha256: digest,
                        principal: make_principal(33),
                        state_dir,
                        dest_path: dst_path.clone(),
                        lane_pref: LanePreference::default(),
                    },
                    live_auth(pair.server_trust.clone(), &pair.server),
                    Some(r_ctrl),
                    Some(Arc::new(hold_rx)),
                )
            )
        })
        .await
        .unwrap();
        canceller.await.unwrap();
        assert_eq!(s_res, Err(ErrorCode::Unspecified));
        assert_eq!(r_res, Err(ErrorCode::Unspecified));
        assert!(
            sender_remote_cancel.load(Ordering::Acquire),
            "explicit peer cancel must set remote_cancel_flag"
        );
        assert!(!dst_path.exists());
    }

    // D. Pre-accept File::Cancel classification: only Unspecified sets remote_cancel_flag.
    let pre_pair = make_bound_pair(ALPN_PEER_V2).await;
    for (idx, (code, expect_cancel)) in [
        (ErrorCode::Unspecified, true),
        (ErrorCode::Busy, false),
        (ErrorCode::Forbidden, false),
        (ErrorCode::Expired, false),
    ]
    .into_iter()
    .enumerate()
    {
        let tid = 950 + idx as u64;
        let key = TransferTaskKey {
            network_id: pre_pair.network_id,
            sender: pre_pair.sender_id,
            receiver: pre_pair.receiver_id,
            transfer_id: tid,
        };
        let remote_cancel = Arc::new(AtomicBool::new(false));
        let sender = MultistreamSender::new(
            DeviceTransferBudget::new(BudgetConfig::default()),
            MultistreamConfig::default(),
        )
        .with_remote_cancel_flag(remote_cancel.clone());
        let srv = pre_pair.server.clone();
        let mock_recv = tokio::spawn(async move {
            let (mut rx, mut tx) = srv.accept_stream().await.unwrap().into_inner();
            let mut hdr = [0u8; 18];
            rx.read_exact(&mut hdr).await.unwrap();
            let len = rx.read_u32().await.unwrap() as usize;
            let mut body = vec![0u8; len];
            rx.read_exact(&mut body).await.unwrap();
            tx.write_all(&[0u8]).await.unwrap();
            let cancel = CoordFrame::V1(FileMessage {
                transfer_id: tid,
                body: Some(File::Cancel(code as i32)),
            })
            .encode_prefixed()
            .unwrap();
            tx.write_all(&cancel).await.unwrap();
            tx.flush().await.unwrap();
            tx.shutdown().await.unwrap();
        });
        let s_res = timeout(
            Duration::from_secs(10),
            sender.send_attempt(
                &pre_pair.client,
                MultistreamSource {
                    task_key: key,
                    attempt: 1,
                    offer: Offer {
                        display_name: "pre-cancel.bin".into(),
                        size: size as u64,
                        sha256: Bytes::copy_from_slice(&digest),
                    },
                    source_path: src_path.clone(),
                    allow_receipt_shortcut: false,
                    lane_pref: LanePreference::default(),
                },
                live_auth(pre_pair.client_trust.clone(), &pre_pair.client),
                None,
            ),
        )
        .await
        .unwrap();
        mock_recv.await.unwrap();
        assert_eq!(s_res, Err(code));
        assert_eq!(
            remote_cancel.load(Ordering::Acquire),
            expect_cancel,
            "code {code:?} remote_cancel mismatch"
        );
    }
}

#[tokio::test]
async fn batched_checkpoint_progress_never_exceeds_persisted_on_checkpoint_failure() {
    let tmp = TempDir::new("checkpoint-fail-progress");
    let cs = CHUNK_SIZE as usize;
    let size = 6 * cs;
    let data = synthetic_bytes(size, 91);
    let digest = sha256_of(&data);
    let src_path = tmp.path().join("src.bin");
    let dst_path = tmp.path().join("dst.bin");
    let state_dir = tmp.path().join("state");
    fs::write(&src_path, &data).unwrap();

    let pair = make_bound_pair(ALPN_PEER_V2).await;
    let key = TransferTaskKey {
        network_id: pair.network_id,
        sender: pair.sender_id,
        receiver: pair.receiver_id,
        transfer_id: 960,
    };
    let (hold_tx, hold_rx) = watch::channel(true);
    let recv_progress = Arc::new(AtomicU64::new(0));
    let sender_remote_cancel = Arc::new(AtomicBool::new(false));
    let sender = MultistreamSender::new(
        DeviceTransferBudget::new(BudgetConfig::default()),
        MultistreamConfig::default(),
    )
    .with_remote_cancel_flag(sender_remote_cancel.clone());
    let receiver = MultistreamReceiver::new(
        DeviceTransferBudget::new(BudgetConfig::default()),
        MultistreamConfig::default(),
    )
    .with_progress_counter(recv_progress.clone());

    let watch_dir = state_dir.clone();
    let fault_injector = tokio::spawn(async move {
        let bmp_path = watch_dir.join("page-0.bmp");
        let deadline = Instant::now() + Duration::from_secs(5);
        while !bmp_path.exists() {
            assert!(Instant::now() < deadline, "page-0.bmp was not created");
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        // Snapshot actually persisted bytes on disk before replacing page-0.bmp with a directory
        // so the subsequent atomic bitmap checkpoint fails cleanly on both Windows and Linux.
        let persisted_before = fs::read(&bmp_path)
            .ok()
            .and_then(|raw| PageBitmap::decode(&raw).ok())
            .map_or(0, |bmp| bmp.persisted_bytes(size as u64));
        fs::remove_file(&bmp_path).unwrap();
        fs::create_dir(&bmp_path).unwrap();
        let _ = hold_tx.send(false);
        persisted_before
    });

    let (s_res, r_res) = timeout(Duration::from_secs(15), async {
        tokio::join!(
            sender.send_attempt(
                &pair.client,
                MultistreamSource {
                    task_key: key,
                    attempt: 1,
                    offer: Offer {
                        display_name: "checkpoint-fail.bin".into(),
                        size: size as u64,
                        sha256: Bytes::copy_from_slice(&digest),
                    },
                    source_path: src_path,
                    allow_receipt_shortcut: false,
                    lane_pref: LanePreference::default(),
                },
                live_auth(pair.client_trust.clone(), &pair.client),
                None,
            ),
            receiver.receive_attempt(
                &pair.server,
                MultistreamTarget {
                    task_key: key,
                    size: size as u64,
                    sha256: digest,
                    principal: make_principal(34),
                    state_dir,
                    dest_path: dst_path.clone(),
                    lane_pref: LanePreference::default(),
                },
                live_auth(pair.server_trust.clone(), &pair.server),
                None,
                Some(Arc::new(hold_rx)),
            )
        )
    })
    .await
    .unwrap();
    let persisted_before = fault_injector.await.unwrap();

    assert!(r_res.is_err(), "checkpoint failure must fail receive");
    assert!(s_res.is_err(), "checkpoint failure must fail send");
    assert!(
        !sender_remote_cancel.load(Ordering::Acquire),
        "checkpoint persistence failure must not report Cancelled on sender"
    );
    let reported = recv_progress.load(Ordering::Acquire);
    assert!(
        reported <= persisted_before && reported < size as u64,
        "receiver progress ({reported}) exceeded persisted bytes ({persisted_before}) on failed checkpoint (size={size})"
    );
    assert!(!dst_path.exists());
}

struct MockOfferTransport {
    peer_session: Arc<BoundQuinnSession>,
    open_tx: tokio::sync::mpsc::Sender<ReliableStream>,
    accept_rx: tokio::sync::Mutex<tokio::sync::mpsc::Receiver<ReliableStream>>,
}

impl MultistreamTransport for MockOfferTransport {
    fn peer(&self) -> &ara_identity::AuthenticatedPeer {
        self.peer_session.peer()
    }
    fn require_v2(&self) -> Result<(), ErrorCode> {
        Ok(())
    }
    async fn open_stream(&self) -> Result<ReliableStream, ErrorCode> {
        let (c, s) = mock_stream_pair(64 * 1024);
        self.open_tx
            .send(s)
            .await
            .map_err(|_| ErrorCode::NotFound)?;
        Ok(c)
    }
    async fn accept_stream(&self) -> Result<ReliableStream, ErrorCode> {
        self.accept_rx
            .lock()
            .await
            .recv()
            .await
            .ok_or(ErrorCode::NotFound)
    }
}

async fn read_offer_header_and_body(rx: &mut ReliableStream) -> (CoordStreamHeader, CoordFrame) {
    let mut hdr = [0u8; 18];
    rx.read_exact(&mut hdr).await.unwrap();
    let decoded_hdr = CoordStreamHeader::decode(&hdr).unwrap();
    let mut len_buf = [0u8; 4];
    rx.read_exact(&mut len_buf).await.unwrap();
    let len = u32::from_be_bytes(len_buf) as usize;
    let mut body = vec![0u8; len];
    rx.read_exact(&mut body).await.unwrap();
    let frame = CoordFrame::decode_body(Bytes::from(body), false).unwrap();
    (decoded_hdr, frame)
}

async fn read_coord_reply_frame(rx: &mut ReliableStream) -> CoordFrame {
    let mut len_buf = [0u8; 4];
    rx.read_exact(&mut len_buf).await.unwrap();
    let len = u32::from_be_bytes(len_buf) as usize;
    let mut body = vec![0u8; len];
    rx.read_exact(&mut body).await.unwrap();
    CoordFrame::decode_body(Bytes::from(body), false).unwrap()
}

#[tokio::test]
async fn imp06_offer_wait_120s_accepts_and_cancel_or_decline_frees_resources() {
    let tmp = TempDir::new("imp06-offer");
    let src_path = tmp.path().join("tiny.bin");
    let data = synthetic_bytes(1024, 0x33);
    let digest = sha256_of(&data);
    fs::write(&src_path, &data).unwrap();

    // Grab a valid AuthenticatedPeer from a short-lived loopback pair, then drop sockets before pausing time.
    let pair = make_bound_pair_with_keys(
        DeviceKey::from_seed(&[0x61; 32]),
        DeviceKey::from_seed(&[0x62; 32]),
        DeviceKey::from_seed(&[0x63; 32]),
        [0x64; 16],
        ara_proto::mux::ALPN_FILE,
    )
    .await;
    let peer_session = pair.client.clone();
    let net_id = pair.network_id;
    let sender_id = pair.sender_id;
    let receiver_id = pair.receiver_id;
    pair.client.close(ErrorCode::NotFound);
    pair.server.close(ErrorCode::NotFound);
    drop(pair);

    tokio::time::pause();

    let budget = DeviceTransferBudget::new(BudgetConfig {
        max_tasks: 1,
        max_stream_permits: 2,
        ..BudgetConfig::default()
    });
    let cfg = MultistreamConfig {
        lanes: LanePreference {
            requested: 4,
            require_exact: true,
        },
        idle_timeout: Duration::from_secs(30),
        offer_timeout: Some(Duration::from_secs(195)),
        ..Default::default()
    };

    // Case A: Pause/Resume ignored during offer wait; Accept after 120s succeeds cleanly.
    {
        let (tx, mut rx) = tokio::sync::mpsc::channel(4);
        let (_, dummy_accept) = tokio::sync::mpsc::channel(1);
        let transport = MockOfferTransport {
            peer_session: peer_session.clone(),
            open_tx: tx,
            accept_rx: tokio::sync::Mutex::new(dummy_accept),
        };
        let (handle, ctrl_rx) = MultistreamHandle::new(8);
        let sender = MultistreamSender::new(budget.clone(), cfg.clone());
        let src = MultistreamSource {
            task_key: TransferTaskKey {
                network_id: net_id,
                sender: sender_id,
                receiver: receiver_id,
                transfer_id: 101,
            },
            attempt: 1,
            offer: Offer {
                display_name: "tiny.bin".into(),
                size: data.len() as u64,
                sha256: Bytes::copy_from_slice(&digest),
            },
            source_path: src_path.clone(),
            allow_receipt_shortcut: false,
            lane_pref: cfg.lanes,
        };
        let send_task = tokio::spawn(async move {
            sender
                .send_attempt(&transport, src, || Ok(()), Some(ctrl_rx))
                .await
        });

        let mut coord = rx.recv().await.unwrap();
        let (_hdr, frame) = read_offer_header_and_body(&mut coord).await;
        assert!(matches!(
            frame,
            CoordFrame::V1(FileMessage {
                body: Some(File::Offer(_)),
                ..
            })
        ));

        // Pause/Resume must not cancel offer wait.
        handle.pause().await.unwrap();
        handle.resume().await.unwrap();
        tokio::time::advance(Duration::from_secs(120)).await;
        tokio::task::yield_now().await;
        assert!(
            !send_task.is_finished(),
            "120s offer wait must remain open under 195s timeout"
        );

        // Reply with Agreed(4) + Accept advances past offer wait into ManifestPage!
        coord.write_all(&[4u8]).await.unwrap();
        let accept = CoordFrame::V1(FileMessage {
            transfer_id: 101,
            body: Some(File::Accept(())),
        })
        .encode_prefixed()
        .unwrap();
        coord.write_all(&accept).await.unwrap();
        let manifest = read_coord_reply_frame(&mut coord).await;
        assert!(
            matches!(
                manifest,
                CoordFrame::V1(FileMessage {
                    body: Some(File::ManifestPage(_)),
                    ..
                })
            ),
            "expected ManifestPage after 120s Accept, got {manifest:?}"
        );
        handle.cancel().await.unwrap();
        let res = send_task.await.unwrap();
        assert_eq!(res, Err(ErrorCode::Unspecified));
    }

    // Case B: Sender Cancel during offer wait sends File::Cancel(Unspecified) and frees budget.
    {
        let (tx, mut rx) = tokio::sync::mpsc::channel(4);
        let (_, dummy_accept) = tokio::sync::mpsc::channel(1);
        let transport = MockOfferTransport {
            peer_session: peer_session.clone(),
            open_tx: tx,
            accept_rx: tokio::sync::Mutex::new(dummy_accept),
        };
        let (handle, ctrl_rx) = MultistreamHandle::new(8);
        let sender = MultistreamSender::new(budget.clone(), cfg.clone());
        let src = MultistreamSource {
            task_key: TransferTaskKey {
                network_id: net_id,
                sender: sender_id,
                receiver: receiver_id,
                transfer_id: 102,
            },
            attempt: 1,
            offer: Offer {
                display_name: "tiny.bin".into(),
                size: data.len() as u64,
                sha256: Bytes::copy_from_slice(&digest),
            },
            source_path: src_path.clone(),
            allow_receipt_shortcut: false,
            lane_pref: cfg.lanes,
        };
        let send_task = tokio::spawn(async move {
            sender
                .send_attempt(&transport, src, || Ok(()), Some(ctrl_rx))
                .await
        });
        let mut coord = rx.recv().await.unwrap();
        let _ = read_offer_header_and_body(&mut coord).await;
        handle.cancel().await.unwrap();
        let cancel_frame = read_coord_reply_frame(&mut coord).await;
        assert_eq!(
            cancel_frame,
            CoordFrame::V1(FileMessage {
                transfer_id: 102,
                body: Some(File::Cancel(ErrorCode::Unspecified as i32)),
            })
        );
        assert_eq!(send_task.await.unwrap(), Err(ErrorCode::Unspecified));
    }

    // Case C: Offer timeout sends File::Cancel(Expired) and frees budget for next admit.
    {
        let (tx, mut rx) = tokio::sync::mpsc::channel(4);
        let (_, dummy_accept) = tokio::sync::mpsc::channel(1);
        let transport = MockOfferTransport {
            peer_session: peer_session.clone(),
            open_tx: tx,
            accept_rx: tokio::sync::Mutex::new(dummy_accept),
        };
        let (_handle, ctrl_rx) = MultistreamHandle::new(8);
        let sender = MultistreamSender::new(budget.clone(), cfg.clone());
        let src = MultistreamSource {
            task_key: TransferTaskKey {
                network_id: net_id,
                sender: sender_id,
                receiver: receiver_id,
                transfer_id: 103,
            },
            attempt: 1,
            offer: Offer {
                display_name: "tiny.bin".into(),
                size: data.len() as u64,
                sha256: Bytes::copy_from_slice(&digest),
            },
            source_path: src_path,
            allow_receipt_shortcut: false,
            lane_pref: cfg.lanes,
        };
        let send_task = tokio::spawn(async move {
            sender
                .send_attempt(&transport, src, || Ok(()), Some(ctrl_rx))
                .await
        });
        let mut coord = rx.recv().await.unwrap();
        let _ = read_offer_header_and_body(&mut coord).await;
        tokio::time::advance(Duration::from_secs(196)).await;
        let cancel_frame = read_coord_reply_frame(&mut coord).await;
        assert_eq!(
            cancel_frame,
            CoordFrame::V1(FileMessage {
                transfer_id: 103,
                body: Some(File::Cancel(ErrorCode::Expired as i32)),
            })
        );
        assert_eq!(send_task.await.unwrap(), Err(ErrorCode::Expired));
    }

    // Budget slots (max_active_tasks=1, max_active_streams=2) must be completely free.
    let _task_slot = budget
        .try_admit_task(TransferTaskKey {
            network_id: net_id,
            sender: sender_id,
            receiver: receiver_id,
            transfer_id: 104,
        })
        .expect("task slot must be freed after cancel/expiry");
    let _stream_slot = budget
        .try_reserve_streams(2)
        .expect("stream slots must be freed after cancel/expiry");
}

#[tokio::test]
async fn p1_publish_gate_receipt_confirm_only_and_resume_disk_quota() {
    use ara_transfer::PublishCommitGate;

    // 1. P1-01: Pre-cancelled PublishCommitGate aborts publish without creating destination.
    let tmp = TempDir::new("p1-gate-confirm-quota");
    let data = synthetic_bytes(64 * 1024, 9);
    let digest = sha256_of(&data);
    let src_path = tmp.path().join("src.bin");
    let dst_cancel = tmp.path().join("dst-cancel.bin");
    let state_cancel = tmp.path().join("state-cancel");
    fs::write(&src_path, &data).unwrap();

    let pair = make_bound_pair(ALPN_PEER_V2).await;
    let cfg = MultistreamConfig::default();
    let cancel_key = TransferTaskKey {
        network_id: pair.network_id,
        sender: pair.sender_id,
        receiver: pair.receiver_id,
        transfer_id: 950,
    };
    let gate = Arc::new(PublishCommitGate::new());
    assert!(gate.try_cancel());
    assert!(gate.is_cancelled());
    assert!(!gate.is_committed());

    let sender = MultistreamSender::new(
        DeviceTransferBudget::new(BudgetConfig::default()),
        cfg.clone(),
    );
    let receiver = MultistreamReceiver::new(
        DeviceTransferBudget::new(BudgetConfig::default()),
        cfg.clone(),
    )
    .with_publish_gate(gate.clone());
    let (s_cancel, r_cancel) = tokio::join!(
        sender.send_attempt(
            &pair.client,
            MultistreamSource {
                task_key: cancel_key,
                attempt: 1,
                offer: Offer {
                    display_name: "cancel.bin".into(),
                    size: data.len() as u64,
                    sha256: Bytes::copy_from_slice(&digest),
                },
                source_path: src_path.clone(),
                allow_receipt_shortcut: false,
                lane_pref: LanePreference::default(),
            },
            live_auth(pair.client_trust.clone(), &pair.client),
            None,
        ),
        receiver.receive_attempt(
            &pair.server,
            MultistreamTarget {
                task_key: cancel_key,
                size: data.len() as u64,
                sha256: digest,
                principal: make_principal(9),
                state_dir: state_cancel,
                dest_path: dst_cancel.clone(),
                lane_pref: LanePreference::default(),
            },
            live_auth(pair.server_trust.clone(), &pair.server),
            None,
            None,
        )
    );
    assert!(s_cancel.is_err() && r_cancel.is_err());
    assert!(!dst_cancel.exists(), "cancelled publish must not create destination");

    // 2. P1-01 committed gate rejects cancel; P1-04 receipt_confirm_only confirms match & rejects tamper.
    let ok_key = TransferTaskKey {
        transfer_id: 951,
        ..cancel_key
    };
    let dst_ok = tmp.path().join("dst-ok.bin");
    let state_ok = tmp.path().join("state-ok");
    let ok_gate = Arc::new(PublishCommitGate::new());
    let receiver_ok = MultistreamReceiver::new(
        DeviceTransferBudget::new(BudgetConfig::default()),
        cfg.clone(),
    )
    .with_publish_gate(ok_gate.clone());
    let (s_ok, r_ok) = tokio::join!(
        sender.send_attempt(
            &pair.client,
            MultistreamSource {
                task_key: ok_key,
                attempt: 1,
                offer: Offer {
                    display_name: "ok.bin".into(),
                    size: data.len() as u64,
                    sha256: Bytes::copy_from_slice(&digest),
                },
                source_path: src_path.clone(),
                allow_receipt_shortcut: false,
                lane_pref: LanePreference::default(),
            },
            live_auth(pair.client_trust.clone(), &pair.client),
            None,
        ),
        receiver_ok.receive_attempt(
            &pair.server,
            MultistreamTarget {
                task_key: ok_key,
                size: data.len() as u64,
                sha256: digest,
                principal: make_principal(9),
                state_dir: state_ok.clone(),
                dest_path: dst_ok.clone(),
                lane_pref: LanePreference::default(),
            },
            live_auth(pair.server_trust.clone(), &pair.server),
            None,
            None,
        )
    );
    assert!(s_ok.is_ok() && r_ok.is_ok());
    assert!(ok_gate.is_committed());
    assert!(!ok_gate.try_cancel(), "committed gate must refuse cancellation");

    let confirm_receiver = MultistreamReceiver::new(
        DeviceTransferBudget::new(BudgetConfig::default()),
        cfg.clone(),
    )
    .with_receipt_confirm_only(true);
    let (s_confirm, r_confirm) = tokio::join!(
        sender.send_attempt(
            &pair.client,
            MultistreamSource {
                task_key: ok_key,
                attempt: 2,
                offer: Offer {
                    display_name: "ok.bin".into(),
                    size: data.len() as u64,
                    sha256: Bytes::copy_from_slice(&digest),
                },
                source_path: src_path.clone(),
                allow_receipt_shortcut: true,
                lane_pref: LanePreference::default(),
            },
            live_auth(pair.client_trust.clone(), &pair.client),
            None,
        ),
        confirm_receiver.receive_attempt(
            &pair.server,
            MultistreamTarget {
                task_key: ok_key,
                size: data.len() as u64,
                sha256: digest,
                principal: make_principal(9),
                state_dir: state_ok.clone(),
                dest_path: dst_ok.clone(),
                lane_pref: LanePreference::default(),
            },
            live_auth(pair.server_trust.clone(), &pair.server),
            None,
            None,
        )
    );
    assert_eq!(s_confirm, Ok(ResumeStats::default()));
    assert_eq!(r_confirm, Ok(ReceiveOutcome::AlreadyPublished));

    // Tampered destination under receipt_confirm_only must be rejected without rewriting it.
    let mut tampered = data.clone();
    tampered[0] ^= 0xff;
    fs::write(&dst_ok, &tampered).unwrap();
    let (s_tamper, r_tamper) = tokio::join!(
        sender.send_attempt(
            &pair.client,
            MultistreamSource {
                task_key: ok_key,
                attempt: 3,
                offer: Offer {
                    display_name: "ok.bin".into(),
                    size: data.len() as u64,
                    sha256: Bytes::copy_from_slice(&digest),
                },
                source_path: src_path.clone(),
                allow_receipt_shortcut: true,
                lane_pref: LanePreference::default(),
            },
            live_auth(pair.client_trust.clone(), &pair.client),
            None,
        ),
        confirm_receiver.receive_attempt(
            &pair.server,
            MultistreamTarget {
                task_key: ok_key,
                size: data.len() as u64,
                sha256: digest,
                principal: make_principal(9),
                state_dir: state_ok,
                dest_path: dst_ok.clone(),
                lane_pref: LanePreference::default(),
            },
            live_auth(pair.server_trust.clone(), &pair.server),
            None,
            None,
        )
    );
    assert!(s_tamper.is_err() && r_tamper.is_err());
    assert_eq!(fs::read(&dst_ok).unwrap(), tampered);

    // 3. P1-07: Resuming a partially staged transfer does not double-count persisted bytes.
    let resume_key = TransferTaskKey {
        transfer_id: 952,
        ..cancel_key
    };
    let state_resume = tmp.path().join("state-resume");
    let dst_resume = tmp.path().join("dst-resume.bin");
    let mut pre_store = ReceiverTaskStore::open_or_create(
        state_resume.clone(),
        resume_key,
        data.len() as u64,
        digest,
        make_principal(9),
        1,
    )
    .unwrap();
    let mut bm = pre_store
        .verify_page_against_manifest(0, &digest, |_| {})
        .unwrap()
        .0;
    pre_store
        .write_and_commit_chunk(&mut bm, 0, &digest, &[(0, &data)])
        .unwrap();
    let existing_bytes = pre_store.dir_disk_usage_bytes();
    drop(pre_store);

    // Give disk quota only just enough room for existing persisted + metadata overhead (NOT 2x!).
    let tight_budget = DeviceTransferBudget::new(BudgetConfig {
        disk_quota_bytes: existing_bytes + METADATA_OVERHEAD_BYTES + 4096,
        ..BudgetConfig::default()
    });
    tight_budget.set_persisted_disk_bytes(existing_bytes);
    let tight_receiver = MultistreamReceiver::new(tight_budget.clone(), cfg);
    let (s_res, r_res) = tokio::join!(
        sender.send_attempt(
            &pair.client,
            MultistreamSource {
                task_key: resume_key,
                attempt: 2,
                offer: Offer {
                    display_name: "resume.bin".into(),
                    size: data.len() as u64,
                    sha256: Bytes::copy_from_slice(&digest),
                },
                source_path: src_path,
                allow_receipt_shortcut: false,
                lane_pref: LanePreference::default(),
            },
            live_auth(pair.client_trust.clone(), &pair.client),
            None,
        ),
        tight_receiver.receive_attempt(
            &pair.server,
            MultistreamTarget {
                task_key: resume_key,
                size: data.len() as u64,
                sha256: digest,
                principal: make_principal(9),
                state_dir: state_resume,
                dest_path: dst_resume.clone(),
                lane_pref: LanePreference::default(),
            },
            live_auth(pair.server_trust.clone(), &pair.server),
            None,
            None,
        )
    );
    assert!(s_res.is_ok(), "resume sender failed: {s_res:?}");
    assert!(r_res.is_ok(), "resume receiver failed: {r_res:?}");
    assert_eq!(fs::read(&dst_resume).unwrap(), data);
    assert_eq!(tight_budget.disk_reserved(), 0);
}

#[tokio::test]
async fn f01_f02_sender_preserves_pause_during_offer_wait_and_reports_worker_pause_state() {
    let tmp = TempDir::new("f01-f02-pause");
    let data = synthetic_bytes(128 * 1024, 0x41);
    let digest = sha256_of(&data);
    let src_path = tmp.path().join("src.bin");
    let dst_path = tmp.path().join("dst.bin");
    let state_dir = tmp.path().join("state");
    fs::write(&src_path, &data).unwrap();

    let pair = make_bound_pair(ALPN_PEER_V2).await;
    let task_key = TransferTaskKey {
        network_id: pair.network_id,
        sender: pair.sender_id,
        receiver: pair.receiver_id,
        transfer_id: 2101,
    };
    let sender_budget = DeviceTransferBudget::new(BudgetConfig::default());
    let receiver_budget = DeviceTransferBudget::new(BudgetConfig::default());
    let cfg = MultistreamConfig {
        lanes: LanePreference {
            requested: 4,
            require_exact: false,
        },
        idle_timeout: Duration::from_secs(10),
        ..Default::default()
    };

    let sender_pauses = Arc::new(std::sync::Mutex::new(Vec::new()));
    let receiver_pauses = Arc::new(std::sync::Mutex::new(Vec::new()));
    let offer_pending = Arc::new(AtomicBool::new(false));
    let sp = sender_pauses.clone();
    let rp = receiver_pauses.clone();
    let sender = MultistreamSender::new(sender_budget, cfg.clone())
        .with_offer_pending(offer_pending.clone())
        .with_remote_pause_hook(Arc::new(move |paused| {
            sp.lock().unwrap().push(paused);
        }));
    let receiver = MultistreamReceiver::new(receiver_budget, cfg).with_remote_pause_hook(
        Arc::new(move |paused| {
            rp.lock().unwrap().push(paused);
        }),
    );

    let (send_handle, send_ctrl) = MultistreamHandle::new(8);
    let client = pair.client.clone();
    let client_trust = pair.client_trust.clone();
    let src_for_task = src_path.clone();
    let send_task = tokio::spawn(async move {
        sender
            .send_attempt(
                &client,
                MultistreamSource {
                    task_key,
                    attempt: 1,
                    offer: Offer {
                        display_name: "pause.bin".into(),
                        size: data.len() as u64,
                        sha256: Bytes::copy_from_slice(&digest),
                    },
                    source_path: src_for_task,
                    allow_receipt_shortcut: false,
                    lane_pref: LanePreference {
                        requested: 4,
                        require_exact: false,
                    },
                },
                live_auth(client_trust, &client),
                Some(send_ctrl),
            )
            .await
    });

    // Pause before receiver accepts the offer; pause intent must survive offer wait.
    send_handle.pause().await.unwrap();
    tokio::time::sleep(Duration::from_millis(80)).await;

    let server = pair.server.clone();
    let server_trust = pair.server_trust.clone();
    let dst_for_task = dst_path.clone();
    let recv_task = tokio::spawn(async move {
        receiver
            .receive_attempt(
                &server,
                MultistreamTarget {
                    task_key,
                    size: (128 * 1024) as u64,
                    sha256: digest,
                    principal: make_principal(11),
                    state_dir,
                    dest_path: dst_for_task,
                    lane_pref: LanePreference {
                        requested: 4,
                        require_exact: false,
                    },
                },
                live_auth(server_trust, &server),
                None,
                None,
            )
            .await
    });

    timeout(Duration::from_secs(5), async {
        loop {
            if sender_pauses.lock().unwrap().first() == Some(&true)
                && receiver_pauses.lock().unwrap().first() == Some(&true)
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("both sender and receiver pause hooks must report true after Accept");
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(!send_task.is_finished(), "transfer must remain paused");
    assert!(!recv_task.is_finished(), "receiver must remain paused");

    send_handle.resume().await.unwrap();
    let (s_res, r_res) = timeout(Duration::from_secs(10), async {
        (send_task.await.unwrap(), recv_task.await.unwrap())
    })
    .await
    .expect("resumed transfer should finish");
    assert!(s_res.is_ok(), "sender failed: {s_res:?}");
    assert!(r_res.is_ok(), "receiver failed: {r_res:?}");
    assert_eq!(fs::read(&dst_path).unwrap(), fs::read(&src_path).unwrap());
    assert_eq!(*sender_pauses.lock().unwrap(), vec![true, false]);
    assert_eq!(*receiver_pauses.lock().unwrap(), vec![true, false]);
}

#[tokio::test]
async fn f03_sender_cancels_cleanly_while_waiting_post_reply_frame() {
    let tmp = TempDir::new("f03-post-reply-cancel");
    let data = synthetic_bytes(1024, 0x52);
    let digest = sha256_of(&data);
    let src_path = tmp.path().join("src.bin");
    fs::write(&src_path, &data).unwrap();

    let pair = make_bound_pair(ALPN_PEER_V2).await;
    let peer_session = pair.client.clone();
    let net_id = pair.network_id;
    let sender_id = pair.sender_id;
    let receiver_id = pair.receiver_id;
    pair.client.close(ErrorCode::NotFound);
    pair.server.close(ErrorCode::NotFound);
    drop(pair);

    let budget = DeviceTransferBudget::new(BudgetConfig {
        max_tasks: 1,
        max_stream_permits: 2,
        ..BudgetConfig::default()
    });
    let cfg = MultistreamConfig {
        lanes: LanePreference {
            requested: 4,
            require_exact: false,
        },
        idle_timeout: Duration::from_secs(10),
        offer_timeout: Some(Duration::from_secs(30)),
        ..Default::default()
    };
    let (tx, mut rx) = tokio::sync::mpsc::channel(4);
    let (_, dummy_accept) = tokio::sync::mpsc::channel(1);
    let transport = MockOfferTransport {
        peer_session,
        open_tx: tx,
        accept_rx: tokio::sync::Mutex::new(dummy_accept),
    };
    let (handle, ctrl_rx) = MultistreamHandle::new(8);
    let sender = MultistreamSender::new(budget.clone(), cfg.clone());
    let src = MultistreamSource {
        task_key: TransferTaskKey {
            network_id: net_id,
            sender: sender_id,
            receiver: receiver_id,
            transfer_id: 2102,
        },
        attempt: 1,
        offer: Offer {
            display_name: "post-reply.bin".into(),
            size: data.len() as u64,
            sha256: Bytes::copy_from_slice(&digest),
        },
        source_path: src_path,
        allow_receipt_shortcut: false,
        lane_pref: cfg.lanes,
    };
    let send_task = tokio::spawn(async move {
        sender
            .send_attempt(&transport, src, || Ok(()), Some(ctrl_rx))
            .await
    });

    let mut coord = rx.recv().await.unwrap();
    let (_hdr, _offer) = read_offer_header_and_body(&mut coord).await;
    // Send lane reply byte and then stall without sending Accept/Complete.
    coord.write_all(&[4u8]).await.unwrap();
    coord.flush().await.unwrap();
    tokio::time::sleep(Duration::from_millis(40)).await;

    handle.cancel().await.unwrap();
    let res = timeout(Duration::from_secs(1), send_task)
        .await
        .expect("cancel during post-reply wait must complete promptly")
        .unwrap();
    assert_eq!(res, Err(ErrorCode::Unspecified));
    let cancel = timeout(Duration::from_secs(1), read_coord_reply_frame(&mut coord))
        .await
        .expect("expected Cancel frame on coord stream");
    assert!(matches!(
        cancel,
        CoordFrame::V1(FileMessage {
            body: Some(File::Cancel(_)),
            ..
        })
    ));
    assert_eq!(budget.active_task_count(), 0);
    assert_eq!(budget.stream_permits_used(), 0);
}

#[tokio::test]
async fn f05_low_rate_limit_sends_block_progress_without_false_idle_timeout() {
    let tmp = TempDir::new("f05-rate-limit");
    let data = synthetic_bytes(256 * 1024, 0x63);
    let digest = sha256_of(&data);
    let src_path = tmp.path().join("slow.bin");
    let dst_path = tmp.path().join("slow-dst.bin");
    let state_dir = tmp.path().join("state");
    fs::write(&src_path, &data).unwrap();

    let pair = make_bound_pair(ALPN_PEER_V2).await;
    let task_key = TransferTaskKey {
        network_id: pair.network_id,
        sender: pair.sender_id,
        receiver: pair.receiver_id,
        transfer_id: 2103,
    };
    let sender_budget = DeviceTransferBudget::new(BudgetConfig::default());
    let receiver_budget = DeviceTransferBudget::new(BudgetConfig::default());
    let sender_cfg = MultistreamConfig {
        lanes: LanePreference {
            requested: 4,
            require_exact: false,
        },
        idle_timeout: Duration::from_millis(250),
        ..Default::default()
    };
    let receiver_cfg = MultistreamConfig {
        idle_timeout: Duration::from_secs(10),
        ..sender_cfg.clone()
    };
    let sender = MultistreamSender::new(sender_budget, sender_cfg)
        .with_rate_limit(Arc::new(AtomicU64::new(64 * 1024)));
    let receiver = MultistreamReceiver::new(receiver_budget, receiver_cfg);

    let (s_res, r_res) = timeout(Duration::from_secs(15), async {
        tokio::join!(
            sender.send_attempt(
                &pair.client,
                MultistreamSource {
                    task_key,
                    attempt: 1,
                    offer: Offer {
                        display_name: "slow.bin".into(),
                        size: data.len() as u64,
                        sha256: Bytes::copy_from_slice(&digest),
                    },
                    source_path: src_path,
                    allow_receipt_shortcut: false,
                    lane_pref: LanePreference {
                        requested: 4,
                        require_exact: false,
                    },
                },
                live_auth(pair.client_trust.clone(), &pair.client),
                None,
            ),
            receiver.receive_attempt(
                &pair.server,
                MultistreamTarget {
                    task_key,
                    size: data.len() as u64,
                    sha256: digest,
                    principal: make_principal(12),
                    state_dir,
                    dest_path: dst_path.clone(),
                    lane_pref: LanePreference {
                        requested: 4,
                        require_exact: false,
                    },
                },
                live_auth(pair.server_trust.clone(), &pair.server),
                None,
                None,
            ),
        )
    })
    .await
    .expect("rate-limited transfer must complete without hanging");
    assert!(s_res.is_ok(), "sender failed: {s_res:?}");
    assert!(r_res.is_ok(), "receiver failed: {r_res:?}");
    assert_eq!(fs::read(&dst_path).unwrap(), data);
}

#[test]
fn f06_prehash_cancelable_reserves_manifest_budget_and_aborts_on_cancel() {
    let tmp = TempDir::new("f06-prehash-cancel");
    let size = CHUNK_SIZE as usize * 3;
    let data = synthetic_bytes(size, 0x74);
    let src_path = tmp.path().join("three-chunks.bin");
    fs::write(&src_path, &data).unwrap();
    let mut file = fs::File::open(&src_path).unwrap();

    // 1. Budget smaller than 3 * 32 bytes rejects before allocation without leaking.
    let tiny = DeviceTransferBudget::new(BudgetConfig {
        manifest_hash_budget_bytes: 64,
        ..BudgetConfig::default()
    });
    assert_eq!(
        ara_transfer::prehash_file_and_chunks_cancelable(&mut file, &tiny, || false).err(),
        Some(ErrorCode::Busy)
    );
    assert_eq!(tiny.manifest_hash_used(), 0);

    // 2. Cancelling after the first chunk check aborts early and drops reservation.
    let budget = DeviceTransferBudget::new(BudgetConfig {
        manifest_hash_budget_bytes: 1024,
        ..BudgetConfig::default()
    });
    let checks = AtomicU64::new(0);
    let res = ara_transfer::prehash_file_and_chunks_cancelable(&mut file, &budget, || {
        checks.fetch_add(1, Ordering::Relaxed) >= 1
    });
    assert_eq!(res.err(), Some(ErrorCode::Unspecified));
    assert_eq!(checks.load(Ordering::Relaxed), 2);
    assert_eq!(budget.manifest_hash_used(), 0);

    // 3. Normal completion holds the manifest guard until dropped.
    let ((got_size, got_sha, got_hashes), guard) =
        ara_transfer::prehash_file_and_chunks_cancelable(&mut file, &budget, || false).unwrap();
    assert_eq!(got_size, size as u64);
    assert_eq!(got_sha, sha256_of(&data));
    assert_eq!(got_hashes.len(), 3);
    assert_eq!(budget.manifest_hash_used(), 96);
    drop(guard);
    assert_eq!(budget.manifest_hash_used(), 0);
}

#[test]
fn f07_f08_fresh_preallocated_pages_skip_scan_and_resume_mismatched_page_emits_monotonic_scan_progress()
{
    let tmp = TempDir::new("f07-f08-verify");
    let chunk_len = CHUNK_SIZE as usize;
    let size = (chunk_len * 3) as u64;
    let data = synthetic_bytes(size as usize, 0x85);
    let digest = sha256_of(&data);
    let mut hashes = Vec::with_capacity(3 * 32);
    for c in 0..3 {
        hashes.extend_from_slice(&sha256_of(&data[c * chunk_len..(c + 1) * chunk_len]));
    }
    let state_dir = tmp.path().join("state");
    let key = TransferTaskKey {
        network_id: [0x12; 16],
        sender: PeerId([0x21; 32]),
        receiver: PeerId([0x22; 32]),
        transfer_id: 2104,
    };

    // F07: Fresh staging skips full-page hashing and emits no scan callbacks.
    let staging_path = {
        let mut store =
            ReceiverTaskStore::open_or_create(state_dir.clone(), key, size, digest, make_principal(13), 1)
                .unwrap();
        store.preallocate_staging().unwrap();
        let mut cb = Vec::new();
        let (_bm, have) = store
            .verify_page_against_manifest(0, &hashes, |b| cb.push(b))
            .unwrap();
        assert!(cb.is_empty(), "fresh preallocated staging must skip scan");
        assert!(have.is_empty());
        store.staging_path().to_path_buf()
    };

    // F08: Reopened staging with mismatched bytes emits strictly monotonic progress per chunk.
    fs::write(&staging_path, vec![0xaa; size as usize]).unwrap();
    let mut reopened =
        ReceiverTaskStore::open_or_create(state_dir, key, size, digest, make_principal(13), 2)
            .unwrap();
    let mut progress = Vec::new();
    let (_bm, have) = reopened
        .verify_page_against_manifest(0, &hashes, |b| progress.push(b))
        .unwrap();
    assert!(have.is_empty(), "mismatched chunks must not verify");
    assert_eq!(
        progress,
        vec![chunk_len as u64, (chunk_len * 2) as u64, size]
    );
}

#[tokio::test]
async fn f13_wire_bytes_counter_excludes_reused_bytes() {
    let tmp = TempDir::new("f13-wire-bytes");
    let chunk_len = CHUNK_SIZE as usize;
    let tail_len = 65_536usize;
    let data = synthetic_bytes(chunk_len + tail_len, 0x96);
    let digest = sha256_of(&data);
    let h0 = sha256_of(&data[..chunk_len]);
    let h1 = sha256_of(&data[chunk_len..]);
    let mut all_hashes = Vec::with_capacity(64);
    all_hashes.extend_from_slice(&h0);
    all_hashes.extend_from_slice(&h1);

    let src_path = tmp.path().join("src.bin");
    let dst_path = tmp.path().join("dst.bin");
    let state_dir = tmp.path().join("state");
    fs::write(&src_path, &data).unwrap();

    let pair = make_bound_pair(ALPN_PEER_V2).await;
    let task_key = TransferTaskKey {
        network_id: pair.network_id,
        sender: pair.sender_id,
        receiver: pair.receiver_id,
        transfer_id: 2105,
    };
    let principal = make_principal(14);
    {
        let mut pre_store = ReceiverTaskStore::open_or_create(
            state_dir.clone(),
            task_key,
            data.len() as u64,
            digest,
            principal,
            1,
        )
        .unwrap();
        let mut bm = pre_store
            .verify_page_against_manifest(0, &all_hashes, |_| {})
            .unwrap()
            .0;
        let blocks: Vec<(u32, &[u8])> = (0..chunk_len)
            .step_by(BLOCK_SIZE as usize)
            .map(|off| (off as u32, &data[off..(off + BLOCK_SIZE as usize).min(chunk_len)]))
            .collect();
        pre_store
            .write_and_commit_chunk(&mut bm, 0, &h0, &blocks)
            .unwrap();
    }

    let sender_wire = Arc::new(AtomicU64::new(0));
    let receiver_wire = Arc::new(AtomicU64::new(0));
    let sender_budget = DeviceTransferBudget::new(BudgetConfig::default());
    let receiver_budget = DeviceTransferBudget::new(BudgetConfig::default());
    let cfg = MultistreamConfig {
        lanes: LanePreference {
            requested: 4,
            require_exact: false,
        },
        idle_timeout: Duration::from_secs(10),
        ..Default::default()
    };
    let sender =
        MultistreamSender::new(sender_budget, cfg.clone()).with_wire_bytes_counter(sender_wire.clone());
    let receiver =
        MultistreamReceiver::new(receiver_budget, cfg).with_wire_bytes_counter(receiver_wire.clone());

    let (s_res, r_res) = timeout(Duration::from_secs(15), async {
        tokio::join!(
            sender.send_attempt(
                &pair.client,
                MultistreamSource {
                    task_key,
                    attempt: 2,
                    offer: Offer {
                        display_name: "f13.bin".into(),
                        size: data.len() as u64,
                        sha256: Bytes::copy_from_slice(&digest),
                    },
                    source_path: src_path,
                    allow_receipt_shortcut: false,
                    lane_pref: LanePreference {
                        requested: 4,
                        require_exact: false,
                    },
                },
                live_auth(pair.client_trust.clone(), &pair.client),
                None,
            ),
            receiver.receive_attempt(
                &pair.server,
                MultistreamTarget {
                    task_key,
                    size: data.len() as u64,
                    sha256: digest,
                    principal,
                    state_dir,
                    dest_path: dst_path.clone(),
                    lane_pref: LanePreference {
                        requested: 4,
                        require_exact: false,
                    },
                },
                live_auth(pair.server_trust.clone(), &pair.server),
                None,
                None,
            ),
        )
    })
    .await
    .expect("resumed transfer should finish");
    let stats = s_res.expect("sender failed");
    assert!(r_res.is_ok(), "receiver failed: {r_res:?}");
    assert_eq!(stats.reused, chunk_len as u64);
    assert_eq!(stats.transferred, tail_len as u64);
    assert_eq!(sender_wire.load(Ordering::Acquire), tail_len as u64);
    assert_eq!(receiver_wire.load(Ordering::Acquire), tail_len as u64);
    assert_eq!(fs::read(&dst_path).unwrap(), data);
}

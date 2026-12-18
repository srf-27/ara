use super::*;
use ara_proto::file::{CHUNK_SIZE, ChunkRange, HaveRanges, ManifestPage};
use ara_transfer::{ResumeStats, receive_resumable, send_resumable};
use bytes::Bytes;

const INTERRUPTED: u64 = 7;
const RECONNECTED: u64 = 8;
const TAIL: usize = 19;

fn payload() -> Vec<u8> {
    (0..CHUNK_SIZE as usize + TAIL)
        .map(|i| (i * 13 + (i >> 7)) as u8)
        .collect()
}
fn offer_data(data: &[u8]) -> Offer {
    Offer {
        display_name: "display-only.bin".into(),
        size: data.len() as u64,
        sha256: Bytes::copy_from_slice(&Sha256::digest(data)),
    }
}
async fn open(path: PathBuf, fresh: bool) -> tokio::fs::File {
    tokio::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(fresh)
        .open(path)
        .await
        .unwrap()
}

pub(super) async fn interrupt(
    handle: &PeerSessionHandle,
    connection: &quinn::Connection,
    source: &Path,
) {
    let data = payload();
    publish(source.join("resume-source.bin"), &data);
    let first = &data[..CHUNK_SIZE as usize];
    let (mut rx, mut tx) = handle
        .open_stream(StreamPurpose::File)
        .await
        .unwrap()
        .into_inner();
    send(&mut tx, INTERRUPTED, File::Offer(offer_data(&data))).await;
    assert_eq!(read(&mut rx, INTERRUPTED).await, File::Accept(()));
    send(
        &mut tx,
        INTERRUPTED,
        File::ManifestPage(ManifestPage {
            first_chunk: 0,
            hashes: Bytes::copy_from_slice(&Sha256::digest(first)),
        }),
    )
    .await;
    assert_eq!(
        read(&mut rx, INTERRUPTED).await,
        File::FileCredit(u64::from(CHUNK_SIZE))
    );
    for (i, b) in first.chunks(BLOCK_SIZE as usize).enumerate() {
        send(
            &mut tx,
            INTERRUPTED,
            File::Block(Block {
                chunk: 0,
                offset: i as u32 * BLOCK_SIZE,
                data: Bytes::copy_from_slice(b),
            }),
        )
        .await;
    }
    assert_eq!(
        read(&mut rx, INTERRUPTED).await,
        File::HaveRanges(HaveRanges {
            persisted: vec![ChunkRange {
                start: 0,
                end_exclusive: 1
            }]
        })
    );
    connection.close(0u32.into(), b"drop after durable prefix");
}

pub(super) async fn receive(
    bound: &BoundQuinnSession,
    inbox: &Path,
    trust: &SnapshotVerifier,
    fresh: bool,
) {
    let (mut rx, mut tx) = bound.accept_stream().await.unwrap().into_inner();
    let id = if fresh { INTERRUPTED } else { RECONNECTED };
    let File::Offer(offer) = read(&mut rx, id).await else {
        panic!("no resume offer")
    };
    let peer_id = bound.peer().peer_id();
    assert!(allowed(trust, peer_id));
    let part = inbox.join("resume.part");
    let binding = inbox.join("resume.key");
    let dest = inbox.join("resumed.bin");
    let mut stage = open(part.clone(), fresh).await;
    let mut meta = open(binding.clone(), fresh).await;
    let result = if fresh {
        receive_resumable(&mut rx, &mut tx, id, peer_id, &offer, &mut stage, &mut meta).await
    } else {
        // Exercise the sender's C1 pause semantics on the independent bound connection.
        // The real receiver still supplies the prefix acknowledgement and final credit.
        let (mut local_tx, mut replies) = tokio::io::duplex(256);
        let (result, ()) = tokio::join!(
            async {
                let result = receive_resumable(
                    &mut rx,
                    &mut local_tx,
                    id,
                    peer_id,
                    &offer,
                    &mut stage,
                    &mut meta,
                )
                .await;
                drop(local_tx);
                result
            },
            async {
                let mut pause_count = 0;
                while let Some(frame) = read_file_frame(&mut replies).await.unwrap() {
                    assert_eq!(frame.transfer_id, id);
                    let body = frame.body.unwrap();
                    if let File::FileCredit(limit) = body {
                        send(&mut tx, id, File::FileCredit(0)).await;
                        send(&mut tx, id, File::FileCredit(limit - 1)).await;
                        sleep(Duration::from_millis(25)).await;
                        assert_eq!(fs::metadata(&part).unwrap().len(), u64::from(CHUNK_SIZE));
                        pause_count += 1;
                    }
                    send(&mut tx, id, body).await;
                }
                assert_eq!(pause_count, 1);
                println!("authenticated resume paused at durable_bytes={CHUNK_SIZE} then resumed");
            }
        );
        result
    };
    drop(stage);
    drop(meta);
    assert!(!dest.try_exists().unwrap());
    if fresh {
        assert!(result.is_err(), "no Complete on an interrupted connection");
        assert_eq!(fs::metadata(part).unwrap().len(), u64::from(CHUNK_SIZE));
        return;
    }
    assert_eq!(
        result,
        Ok(ResumeStats {
            reused: u64::from(CHUNK_SIZE),
            transferred: TAIL as u64
        })
    );
    fs::hard_link(&part, &dest).unwrap();
    assert_eq!(
        Sha256::digest(fs::read(&dest).unwrap())[..],
        offer.sha256[..]
    );
    fs::remove_file(part).unwrap();
    fs::remove_file(binding).unwrap();
    send(&mut tx, id, File::Complete(())).await;
    tx.shutdown().await.unwrap();
}

pub(super) async fn finish_source(handle: &PeerSessionHandle, source: &Path) {
    let (mut rx, mut tx) = handle
        .open_stream(StreamPurpose::File)
        .await
        .unwrap()
        .into_inner();
    let mut source = tokio::fs::File::open(source.join("resume-source.bin"))
        .await
        .unwrap();
    let stats = send_resumable(
        &mut rx,
        &mut tx,
        RECONNECTED,
        &offer_data(&payload()),
        &mut source,
    )
    .await
    .unwrap();
    assert_eq!(
        stats,
        ResumeStats {
            reused: u64::from(CHUNK_SIZE),
            transferred: TAIL as u64
        }
    );
    println!(
        "fresh QUIC connection: verified durable prefix={} transmitted missing={} published={}",
        stats.reused,
        stats.transferred,
        stats.reused + stats.transferred
    );
}

// The same real C1-bound connection is used before and after the signed policy update.
const AUTH_CASES: &[&str] = &[
    "wrong-peer",
    "wrong-network",
    "wrong-session",
    "wrong-size",
    "wrong-digest",
    "wrong-authority",
    "stale-policy",
    "approved",
    "revoked",
    "copied-policy",
    "restored",
];

pub(super) async fn receive_authorized(
    bound: &BoundQuinnSession,
    dir: &Path,
    inbox: &Path,
    trust: SnapshotVerifier,
) -> SnapshotVerifier {
    use ara_transfer::{ResumeTarget, receive_bound_resumable};
    let trust = std::sync::RwLock::new(trust);
    let offer = offer_data(&payload());
    let network = bound.peer().context().network_id;
    let other = DeviceKey::generate().unwrap();
    let mut foreign = SnapshotVerifier::new(other.peer_id(), network, 0).unwrap();
    let same_members = trust.read().unwrap().current(now()).unwrap().clone();
    foreign
        .apply(&other.sign_snapshot(&same_members).unwrap(), now())
        .unwrap();
    let foreign = std::sync::RwLock::new(foreign);
    let mut old = SnapshotVerifier::new(peer(dir, "authority.id"), network, 0).unwrap();
    apply(dir, &mut old, "older");
    let old = std::sync::RwLock::new(old);
    let mut copied = SnapshotVerifier::new(peer(dir, "authority.id"), network, 0).unwrap();
    apply(dir, &mut copied, "allowed");
    assert_eq!(
        copied.current(now()).unwrap(),
        trust.read().unwrap().current(now()).unwrap()
    );
    let copied = std::sync::RwLock::new(copied);
    for &case in AUTH_CASES {
        if case == "revoked" {
            assert_eq!(
                trust.read().unwrap().authorize_file(bound.peer(), now()),
                Ok(())
            );
            apply(dir, &mut trust.write().unwrap(), "revoked");
            assert_eq!(
                trust.read().unwrap().authorize_file(bound.peer(), now()),
                Err(ErrorCode::Forbidden)
            );
        } else if case == "copied-policy" {
            let current = trust.read().unwrap();
            let stale = copied.read().unwrap();
            assert!(
                current.current(now()).unwrap().version > stale.current(now()).unwrap().version
            );
            assert!(allowed(&stale, bound.peer().peer_id()));
        } else if case == "restored" {
            let mut current = trust.write().unwrap();
            assert_eq!(
                current.authorize_file(bound.peer(), now()),
                Err(ErrorCode::Forbidden)
            );
            apply(dir, &mut current, "restored");
            assert_eq!(current.authorize_file(bound.peer(), now()), Ok(()));
        }
        let context = bound.peer().context();
        let part = inbox.join(format!("auth-{case}.part"));
        let binding = inbox.join(format!("auth-{case}.key"));
        let dest = inbox.join(format!("auth-{case}.bin"));
        let target = ResumeTarget {
            sender: if case == "wrong-peer" {
                context.server
            } else {
                bound.peer().peer_id()
            },
            network: if case == "wrong-network" {
                [2; 16]
            } else {
                context.network_id
            },
            session: if case == "wrong-session" {
                SessionId([0; 16])
            } else {
                context.session_id
            },
            size: if case == "wrong-size" {
                offer.size - 1
            } else {
                offer.size
            },
            sha256: if case == "wrong-digest" {
                [0; 32]
            } else {
                offer.sha256[..].try_into().unwrap()
            },
            stage: open(part.clone(), true).await,
            binding: open(binding.clone(), true).await,
        };
        let policy = match case {
            "wrong-authority" => &foreign,
            "stale-policy" => &old,
            "copied-policy" => &copied,
            _ => &trust,
        };
        let result = receive_bound_resumable(bound, target, policy, |verified| async {
            assert!(
                matches!(case, "approved" | "restored"),
                "unapproved transfer reached the publication callback: {case}"
            );
            drop(verified);
            tokio::fs::hard_link(&part, &dest)
                .await
                .map_err(|_| ErrorCode::Unspecified)?;
            Ok(())
        })
        .await;
        if matches!(case, "approved" | "restored") {
            assert_eq!(
                result,
                Ok(ResumeStats {
                    reused: 0,
                    transferred: offer.size
                })
            );
            assert_eq!(
                Sha256::digest(fs::read(&dest).unwrap())[..],
                offer.sha256[..]
            );
        } else {
            let expected = if case == "stale-policy" {
                ErrorCode::Rollback
            } else {
                ErrorCode::Forbidden
            };
            assert_eq!(result, Err(expected));
            assert!(!dest.try_exists().unwrap());
            assert_eq!(fs::metadata(&part).unwrap().len(), 0);
            assert_eq!(fs::metadata(&binding).unwrap().len(), 0);
        }
        println!("authenticated file authorization case={case} result={result:?}");
    }
    trust.into_inner().unwrap()
}

pub(super) async fn send_authorized(handle: &PeerSessionHandle, source: &Path) {
    let offer = offer_data(&payload());
    for (index, &case) in AUTH_CASES.iter().enumerate() {
        let (mut rx, mut tx) = handle
            .open_stream(StreamPurpose::File)
            .await
            .unwrap()
            .into_inner();
        let mut file = tokio::fs::File::open(source.join("resume-source.bin"))
            .await
            .unwrap();
        let result = send_resumable(&mut rx, &mut tx, 20 + index as u64, &offer, &mut file).await;
        if matches!(case, "approved" | "restored") {
            assert_eq!(
                result,
                Ok(ResumeStats {
                    reused: 0,
                    transferred: offer.size
                })
            );
        } else {
            let expected = if case == "stale-policy" {
                ErrorCode::Rollback
            } else {
                ErrorCode::Forbidden
            };
            assert_eq!(result, Err(expected));
        }
    }
}

// Already opened source; the test peer cannot ask to open another file.
async fn approved_source(
    bound: &BoundQuinnSession,
    source: &Path,
    recipient: PeerId,
) -> ara_transfer::ResumeSource {
    let context = bound.peer().context();
    ara_transfer::ResumeSource {
        recipient,
        network: context.network_id,
        session: context.session_id,
        offer: offer_data(&payload()),
        file: tokio::fs::File::open(source.join("resume-source.bin"))
            .await
            .unwrap(),
    }
}
const OUTBOUND_REVOKED: u64 = 42;
const OUTBOUND_ALLOWED: u64 = 43;
const OUTBOUND_AFTER_FIN: u64 = 44;
const OUTBOUND_MUTATION: u64 = 45;
const MUTATION_NAME: &str = "outbound-mutating.bin";
const CHANGED_TAIL: [u8; TAIL] = [0xee; TAIL];

async fn wait_marker(path: &Path) {
    timeout(Duration::from_secs(4), async {
        while !path.try_exists().unwrap() {
            sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
}

pub(super) async fn send_with_live_policy(
    bound: Arc<BoundQuinnSession>,
    dir: &Path,
    source: &Path,
    policy: Arc<std::sync::RwLock<SnapshotVerifier>>,
) {
    use ara_transfer::BoundFileSender;
    let recipient = bound.peer().peer_id();
    let queue = std::num::NonZeroUsize::new(2).unwrap();
    let sender = BoundFileSender::new(bound.clone(), policy.clone(), queue);
    let wrong = approved_source(&bound, source, bound.peer().context().client).await;
    assert_eq!(
        sender.send_resumable(40, wrong).await,
        Err(ErrorCode::Forbidden)
    );

    let mut copied = SnapshotVerifier::new(
        peer(dir, "authority.id"),
        bound.peer().context().network_id,
        0,
    )
    .unwrap();
    apply(dir, &mut copied, "allowed");
    assert_eq!(
        copied.current(now()).unwrap(),
        policy.read().unwrap().current(now()).unwrap()
    );
    let copied = BoundFileSender::new(
        bound.clone(),
        Arc::new(std::sync::RwLock::new(copied)),
        queue,
    );
    let file = approved_source(&bound, source, recipient).await;
    assert_eq!(
        copied.send_resumable(41, file).await,
        Err(ErrorCode::Forbidden)
    );
    println!("outbound wrong-recipient and copied-verifier rejected before Offer");

    let file = approved_source(&bound, source, recipient).await;
    let (result, ()) = tokio::join!(sender.send_resumable(OUTBOUND_REVOKED, file), async {
        wait_marker(&dir.join("outbound-credit-held")).await;
        {
            let mut policy = policy.write().unwrap();
            assert_eq!(policy.authorize_file(bound.peer(), now()), Ok(()));
            apply(dir, &mut policy, "recipient-revoked");
            assert_eq!(
                policy.authorize_file(bound.peer(), now()),
                Err(ErrorCode::Forbidden)
            );
        }
        publish(dir.join("outbound-revoke-applied"), []);
    },);
    assert_eq!(result, Err(ErrorCode::Forbidden));

    {
        let mut policy = policy.write().unwrap();
        apply(dir, &mut policy, "recipient-restored");
        assert_eq!(policy.authorize_file(bound.peer(), now()), Ok(()));
    }
    let file = approved_source(&bound, source, recipient).await;
    let size = file.offer.size;
    assert_eq!(
        sender.send_resumable(OUTBOUND_ALLOWED, file).await,
        Ok(ResumeStats {
            reused: 0,
            transferred: size
        })
    );

    let mutable = source.join(MUTATION_NAME);
    publish(mutable.clone(), payload());
    let mut edited = approved_source(&bound, source, recipient).await;
    edited.file = tokio::fs::File::open(&mutable).await.unwrap();
    assert_eq!(
        sender.send_resumable(OUTBOUND_MUTATION, edited).await,
        Err(ErrorCode::InvalidFrame)
    );
    // The same in-place edit also invalidates any new attempt with the old approval.
    let mut edited = approved_source(&bound, source, recipient).await;
    edited.file = tokio::fs::File::open(&mutable).await.unwrap();
    assert_eq!(
        sender.send_resumable(46, edited).await,
        Err(ErrorCode::InvalidFrame)
    );

    let path = source.join("outbound-empty.bin");
    publish(path.clone(), []);
    let mut file = approved_source(&bound, source, recipient).await;
    file.offer = offer_data(&[]);
    file.file = tokio::fs::File::open(path).await.unwrap();
    let (result, ()) = tokio::join!(sender.send_resumable(OUTBOUND_AFTER_FIN, file), async {
        wait_marker(&dir.join("outbound-fin-observed")).await;
        apply(
            dir,
            &mut policy.write().unwrap(),
            "recipient-revoked-after-fin",
        );
        publish(dir.join("outbound-fin-revoke-applied"), []);
    },);
    assert_eq!(result, Err(ErrorCode::Forbidden));
    println!("outbound revoke after FIN: remote Complete not reported as success");
}

pub(super) async fn receive_with_live_sender(
    bound: &BoundQuinnSession,
    dir: &Path,
    inbox: &Path,
    trust: SnapshotVerifier,
) {
    use ara_transfer::{ResumeTarget, receive_bound_resumable};
    let (mut rx, mut tx) = bound.accept_stream().await.unwrap().into_inner();
    let expected = offer_data(&payload());
    assert_eq!(
        read(&mut rx, OUTBOUND_REVOKED).await,
        File::Offer(expected.clone())
    );
    send(&mut tx, OUTBOUND_REVOKED, File::Accept(())).await;
    assert!(matches!(
        read(&mut rx, OUTBOUND_REVOKED).await,
        File::ManifestPage(ManifestPage { first_chunk: 0, .. })
    ));
    send(&mut tx, OUTBOUND_REVOKED, File::FileCredit(0)).await;
    publish(dir.join("outbound-credit-held"), []);
    wait_marker(&dir.join("outbound-revoke-applied")).await;
    send(
        &mut tx,
        OUTBOUND_REVOKED,
        File::FileCredit(u64::from(CHUNK_SIZE)),
    )
    .await;
    assert_eq!(
        read(&mut rx, OUTBOUND_REVOKED).await,
        File::Cancel(ErrorCode::Forbidden as i32)
    );
    assert_eq!(read_file_frame(&mut rx).await.unwrap(), None);
    tx.shutdown().await.unwrap();
    println!(
        "outbound live recipient revoked while awaiting credit; next frame Cancel, blocks_after_revoke=0"
    );

    let context = bound.peer().context();
    let part = inbox.join("outbound-allowed.part");
    let dest = inbox.join("outbound-allowed.bin");
    let target = ResumeTarget {
        sender: bound.peer().peer_id(),
        network: context.network_id,
        session: context.session_id,
        size: expected.size,
        sha256: expected.sha256[..].try_into().unwrap(),
        stage: open(part.clone(), true).await,
        binding: open(inbox.join("outbound-allowed.key"), true).await,
    };
    assert_eq!(
        receive_bound_resumable(
            bound,
            target,
            &std::sync::RwLock::new(trust),
            |verified| async {
                drop(verified);
                tokio::fs::hard_link(&part, &dest)
                    .await
                    .map_err(|_| ErrorCode::Unspecified)
            },
        )
        .await,
        Ok(ResumeStats {
            reused: 0,
            transferred: expected.size
        })
    );
    assert_eq!(
        Sha256::digest(fs::read(&dest).unwrap())[..],
        expected.sha256[..]
    );
    println!(
        "outbound restored canonical ACL: verified and published {} bytes",
        expected.size
    );

    reject_in_place_edit(bound, dir, &expected).await;

    let (mut rx, mut tx) = bound.accept_stream().await.unwrap().into_inner();
    assert_eq!(
        read(&mut rx, OUTBOUND_AFTER_FIN).await,
        File::Offer(offer_data(&[]))
    );
    send(&mut tx, OUTBOUND_AFTER_FIN, File::Accept(())).await;
    assert_eq!(read_file_frame(&mut rx).await.unwrap(), None);
    publish(dir.join("outbound-fin-observed"), []);
    wait_marker(&dir.join("outbound-fin-revoke-applied")).await;
    send(&mut tx, OUTBOUND_AFTER_FIN, File::Complete(())).await;
    tx.shutdown().await.unwrap();
}

async fn reject_in_place_edit(bound: &BoundQuinnSession, dir: &Path, approval: &Offer) {
    use tokio::io::AsyncSeekExt;
    let id = OUTBOUND_MUTATION;
    let (mut rx, mut tx) = bound.accept_stream().await.unwrap().into_inner();
    assert_eq!(read(&mut rx, id).await, File::Offer(approval.clone()));
    send(&mut tx, id, File::Accept(())).await;
    let original = payload();
    let approved_prefix = &original[..CHUNK_SIZE as usize];
    let File::ManifestPage(page) = read(&mut rx, id).await else {
        panic!("expected original first manifest")
    };
    assert_eq!(page.first_chunk, 0);
    assert_eq!(page.hashes.as_ref(), &Sha256::digest(approved_prefix)[..]);
    send(&mut tx, id, File::FileCredit(u64::from(CHUNK_SIZE))).await;
    for (offset, expected) in approved_prefix.chunks(BLOCK_SIZE as usize).enumerate() {
        let File::Block(block) = read(&mut rx, id).await else {
            panic!("missing original block")
        };
        assert_eq!(block.chunk, 0);
        assert_eq!(block.offset, offset as u32 * BLOCK_SIZE);
        assert_eq!(block.data.as_ref(), expected);
    }

    // The first chunk ack has not been sent. Update the previously approved *second*
    // chunk through a second handle, without changing length or replacing the inode.
    let path = dir.join("outbox").join(MUTATION_NAME);
    let mut edited = tokio::fs::OpenOptions::new()
        .write(true)
        .open(&path)
        .await
        .unwrap();
    edited
        .seek(std::io::SeekFrom::Start(u64::from(CHUNK_SIZE)))
        .await
        .unwrap();
    edited.write_all(&CHANGED_TAIL).await.unwrap();
    edited.sync_all().await.unwrap();
    assert_eq!(edited.metadata().await.unwrap().len(), approval.size);
    drop(edited);
    assert_eq!(
        &fs::read(path).unwrap()[CHUNK_SIZE as usize..],
        &CHANGED_TAIL
    );
    send(&mut tx, id, ack_first_chunk()).await;
    match read(&mut rx, id).await {
        File::Cancel(code) => assert_eq!(code, ErrorCode::InvalidFrame as i32),
        File::ManifestPage(_) => {
            send(&mut tx, id, File::FileCredit(approval.size)).await;
            let File::Block(block) = read(&mut rx, id).await else {
                panic!("unexpected second frame")
            };
            assert_eq!(block.data.as_ref(), &CHANGED_TAIL);
            panic!(
                "changed source tail crossed wire before final digest refusal: {} bytes",
                block.data.len()
            );
        }
        other => panic!("expected Cancel before mutated manifest or block: {other:?}"),
    }
    assert_eq!(read_file_frame(&mut rx).await.unwrap(), None);
    tx.shutdown().await.unwrap();
    println!(
        "outbound same-size in-place edit: approved prefix={} mutated manifest/blocks=0",
        CHUNK_SIZE
    );
}

fn ack_first_chunk() -> File {
    File::HaveRanges(HaveRanges {
        persisted: vec![ChunkRange {
            start: 0,
            end_exclusive: 1,
        }],
    })
}

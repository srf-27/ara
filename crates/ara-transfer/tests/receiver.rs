use ara_proto::{
    ErrorCode,
    file::{BLOCK_SIZE, Block, CHUNK_SIZE, File, FileMessage, Offer},
};
use ara_transfer::{read_file_frame, receive_to_staging, write_file_frame};
use bytes::Bytes;
use sha2::{Digest, Sha256};
use std::{
    path::PathBuf,
    sync::atomic::{AtomicU64, Ordering},
};
use tokio::{fs, io::AsyncWriteExt};

struct Temp(PathBuf);
impl Drop for Temp {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

async fn stage() -> (Temp, fs::File) {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let path = std::env::temp_dir().join(format!(
        "ara-staging-test-{}-{}.part",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    let file = fs::OpenOptions::new()
        .create_new(true)
        .read(true)
        .write(true)
        .open(&path)
        .await
        .unwrap();
    (Temp(path), file)
}

fn offer(data: &[u8]) -> Offer {
    Offer {
        display_name: "../display-only".into(),
        size: data.len() as u64,
        sha256: Bytes::copy_from_slice(&Sha256::digest(data)),
    }
}
fn block(at: u64, data: &[u8]) -> File {
    File::Block(Block {
        chunk: at / u64::from(CHUNK_SIZE),
        offset: (at % u64::from(CHUNK_SIZE)) as u32,
        data: Bytes::copy_from_slice(data),
    })
}
async fn wire(msgs: impl IntoIterator<Item = File>) -> Vec<u8> {
    let mut buf = Vec::new();
    for body in msgs {
        write_file_frame(
            &mut buf,
            &FileMessage {
                transfer_id: 1,
                body: Some(body),
            },
        )
        .await
        .unwrap();
    }
    buf
}

#[tokio::test]
async fn stages_empty_and_multi_chunk_files_before_publication() {
    for size in [0, CHUNK_SIZE as usize + 3] {
        let data: Vec<_> = (0..size).map(|i| (13 * i + (i >> 8)) as u8).collect();
        let bytes = wire(
            data.chunks(BLOCK_SIZE as usize)
                .enumerate()
                .map(|(i, b)| block((i as u64) * u64::from(BLOCK_SIZE), b)),
        )
        .await;
        let (temp, mut file) = stage().await;
        let mut replies = Vec::new();
        receive_to_staging(
            &mut bytes.as_slice(),
            &mut replies,
            1,
            &offer(&data),
            &mut file,
        )
        .await
        .unwrap();
        drop(file);
        assert_eq!(fs::read(&temp.0).await.unwrap(), data);
        let mut r = replies.as_slice();
        let mut events = vec![
            File::Accept(()),
            File::FileCredit((size as u64).min(u64::from(CHUNK_SIZE))),
        ];
        if size > CHUNK_SIZE as usize {
            events.push(File::FileCredit(size as u64));
        }
        for body in events {
            assert_eq!(
                read_file_frame(&mut r).await.unwrap(),
                Some(FileMessage {
                    transfer_id: 1,
                    body: Some(body)
                })
            );
        }
        assert_eq!(
            read_file_frame(&mut r).await.unwrap(),
            None,
            "no Complete until the caller publishes"
        );
    }
}

#[tokio::test]
async fn refuses_wrong_order_length_hash_cancel_and_nonempty_staging() {
    let expected = offer(b"abc");
    for (body, reason) in [
        (vec![], ErrorCode::InvalidLength),
        (
            vec![block(u64::from(BLOCK_SIZE), b"abc")],
            ErrorCode::InvalidFrame,
        ),
        (vec![block(0, b"ab")], ErrorCode::InvalidFrame),
        (
            vec![block(0, b"abc"), block(0, b"abc")],
            ErrorCode::InvalidFrame,
        ),
        (vec![block(0, b"xyz")], ErrorCode::InvalidFrame),
        (
            vec![File::Cancel(ErrorCode::Forbidden as i32)],
            ErrorCode::Forbidden,
        ),
    ] {
        let (_temp, mut file) = stage().await;
        let input = wire(body).await;
        assert_eq!(
            receive_to_staging(
                &mut input.as_slice(),
                &mut Vec::new(),
                1,
                &expected,
                &mut file
            )
            .await,
            Err(reason)
        );
    }
    let (temp, mut file) = stage().await;
    file.write_all(b"keep").await.unwrap();
    file.flush().await.unwrap();
    let mut replies = Vec::new();
    assert_eq!(
        receive_to_staging(&mut &[][..], &mut replies, 1, &expected, &mut file).await,
        Err(ErrorCode::InvalidFrame)
    );
    assert!(replies.is_empty());
    drop(file);
    assert_eq!(fs::read(&temp.0).await.unwrap(), b"keep");
}

#[tokio::test]
async fn single_stream_receivers_do_not_negotiate_a_striped_lane() {
    use ara_proto::{PeerId, file::ManifestPage};
    use ara_transfer::receive_resumable;

    let mut data = vec![0; CHUNK_SIZE as usize + 1];
    data[CHUNK_SIZE as usize] = 7;
    let offer = offer(&data);
    let manifest = File::ManifestPage(ManifestPage {
        first_chunk: 1,
        hashes: Bytes::copy_from_slice(&Sha256::digest([7])),
    });
    let input = wire([manifest.clone()]).await;
    // This is valid C1 framing. Rejection is in the active C6 modes, not the parser.
    assert_eq!(
        read_file_frame(&mut input.as_slice())
            .await
            .unwrap()
            .unwrap()
            .body,
        Some(manifest)
    );
    let (_part, mut file) = stage().await;
    let (_binding, mut binding) = stage().await;
    assert_eq!(
        receive_to_staging(&mut input.as_slice(), &mut Vec::new(), 1, &offer, &mut file).await,
        Err(ErrorCode::InvalidFrame)
    );
    assert_eq!(
        receive_resumable(
            &mut input.as_slice(),
            &mut Vec::new(),
            1,
            PeerId([7; 32]),
            &offer,
            &mut file,
            &mut binding
        )
        .await,
        Err(ErrorCode::InvalidFrame)
    );
    assert_eq!(file.metadata().await.unwrap().len(), 0);
    println!(
        "valid C1 lane manifest first_chunk=1 rejected in both C6 receiver modes; staged_bytes=0"
    );
}

#[tokio::test]
async fn interruption_after_a_full_block_never_reports_complete() {
    let size = BLOCK_SIZE as usize + 1;
    let data = vec![0x45; size];
    let expected = offer(&data);
    let first = block(0, &data[..size - 1]);
    let mut partial = wire([
        first.clone(),
        block(u64::from(BLOCK_SIZE), &data[size - 1..]),
    ])
    .await;
    partial.pop();
    for (input, error) in [
        (wire([first.clone()]).await, ErrorCode::InvalidLength),
        (partial, ErrorCode::InvalidFrame),
        (
            wire([first, File::Cancel(ErrorCode::Unspecified as i32)]).await,
            ErrorCode::Unspecified,
        ),
    ] {
        let (temp, mut file) = stage().await;
        let mut replies = Vec::new();
        assert_eq!(
            receive_to_staging(&mut input.as_slice(), &mut replies, 1, &expected, &mut file).await,
            Err(error)
        );
        file.flush().await.unwrap();
        drop(file);
        assert_eq!(
            fs::metadata(&temp.0).await.unwrap().len(),
            u64::from(BLOCK_SIZE)
        );
        let mut r = replies.as_slice();
        let mut frames = 0;
        while let Some(frame) = read_file_frame(&mut r).await.unwrap() {
            assert!(matches!(
                frame.body,
                Some(File::Accept(()) | File::FileCredit(_))
            ));
            frames += 1;
        }
        assert_eq!(frames, 2);
    }
}

// Each call owns a different transport stream; only the two private files survive.
async fn resume_exchange(
    peer: ara_proto::PeerId,
    pinned: &Offer,
    source: &mut fs::File,
    stage: &mut fs::File,
    binding: &mut fs::File,
) -> (
    Result<ara_transfer::ResumeStats, ErrorCode>,
    Result<ara_transfer::ResumeStats, ErrorCode>,
) {
    let (client, server) = tokio::io::duplex(BLOCK_SIZE as usize);
    let (mut cr, mut cw) = tokio::io::split(client);
    let (mut sr, mut sw) = tokio::io::split(server);
    tokio::join!(
        ara_transfer::send_resumable(&mut cr, &mut cw, 10, pinned, source),
        async {
            let received = read_file_frame(&mut sr).await.unwrap().unwrap();
            let Some(File::Offer(ref actual)) = received.body else {
                panic!("missing offer")
            };
            let outcome = ara_transfer::receive_resumable(
                &mut sr,
                &mut sw,
                received.transfer_id,
                peer,
                actual,
                stage,
                binding,
            )
            .await;
            let body = match &outcome {
                Ok(_) => File::Complete(()),
                Err(e) => File::Cancel(*e as i32),
            };
            // Completion here is a test peer. Actual no-replace publication is tested over QUIC.
            let _ = write_file_frame(
                &mut sw,
                &FileMessage {
                    transfer_id: received.transfer_id,
                    body: Some(body),
                },
            )
            .await;
            outcome
        }
    )
}

#[tokio::test]
async fn resume_validates_source_and_peer_and_repairs_only_corrupt_suffix() {
    use ara_proto::PeerId;
    use ara_transfer::ResumeStats;
    use std::io::SeekFrom;
    use tokio::io::AsyncSeekExt;
    let peer = PeerId([7; 32]);
    let data: Vec<_> = (0..CHUNK_SIZE as usize + 7)
        .map(|i| (i >> 4) as u8)
        .collect();
    let pinned = offer(&data);
    let (_src_path, mut source) = stage().await;
    source.write_all(&data).await.unwrap();
    source.flush().await.unwrap();
    let (part_path, mut part) = stage().await;
    let (binding_path, mut binding) = stage().await;
    let first = ResumeStats {
        reused: 0,
        transferred: data.len() as u64,
    };
    assert_eq!(
        resume_exchange(peer, &pinned, &mut source, &mut part, &mut binding).await,
        (Ok(first), Ok(first))
    );
    drop(part);
    drop(binding);
    let mut part = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&part_path.0)
        .await
        .unwrap();
    let mut binding = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&binding_path.0)
        .await
        .unwrap();
    let saved = fs::read(&binding_path.0).await.unwrap();
    let all = ResumeStats {
        reused: data.len() as u64,
        transferred: 0,
    };
    assert_eq!(
        resume_exchange(peer, &pinned, &mut source, &mut part, &mut binding).await,
        (Ok(all), Ok(all))
    );
    let changed = Offer {
        sha256: Bytes::from(vec![3; 32]),
        ..pinned.clone()
    };
    for (claimed, requested) in [(PeerId([8; 32]), &pinned), (peer, &changed)] {
        assert_eq!(
            resume_exchange(claimed, requested, &mut source, &mut part, &mut binding).await,
            (Err(ErrorCode::Forbidden), Err(ErrorCode::Forbidden))
        );
        assert_eq!(fs::read(&part_path.0).await.unwrap(), data);
        assert_eq!(fs::read(&binding_path.0).await.unwrap(), saved);
    }
    part.seek(SeekFrom::Start(u64::from(CHUNK_SIZE)))
        .await
        .unwrap();
    part.write_all(b"wrong!").await.unwrap();
    part.flush().await.unwrap();
    let tail = ResumeStats {
        reused: u64::from(CHUNK_SIZE),
        transferred: 7,
    };
    assert_eq!(
        resume_exchange(peer, &pinned, &mut source, &mut part, &mut binding).await,
        (Ok(tail), Ok(tail))
    );
    assert_eq!(fs::read(&part_path.0).await.unwrap(), data);
    source
        .seek(SeekFrom::Start(u64::from(CHUNK_SIZE)))
        .await
        .unwrap();
    source.write_all(b"wrong!").await.unwrap();
    source.flush().await.unwrap();
    assert_eq!(
        resume_exchange(peer, &pinned, &mut source, &mut part, &mut binding).await,
        (Err(ErrorCode::InvalidFrame), Err(ErrorCode::InvalidFrame))
    );
    binding.set_len(7).await.unwrap();
    assert_eq!(
        resume_exchange(peer, &pinned, &mut source, &mut part, &mut binding).await,
        (Err(ErrorCode::InvalidFrame), Err(ErrorCode::InvalidFrame))
    );
}

#[tokio::test]
async fn resumable_sender_waits_for_credit_after_pause_and_honors_cancel() {
    use ara_proto::file::{ChunkRange, HaveRanges};
    use tokio::{
        io::duplex,
        time::{Duration, timeout},
    };

    for cancel in [false, true] {
        let data = b"credit pause before payload";
        let pinned = offer(data);
        let (_source, mut source) = stage().await;
        source.write_all(data).await.unwrap();
        source.flush().await.unwrap();
        let (local, remote) = duplex(256);
        let sender = async {
            let (mut rx, mut tx) = tokio::io::split(local);
            ara_transfer::send_resumable(&mut rx, &mut tx, 1, &pinned, &mut source).await
        };
        let fake_peer = async {
            let (mut rx, mut tx) = tokio::io::split(remote);
            assert_eq!(
                read_file_frame(&mut rx).await.unwrap().unwrap().body,
                Some(File::Offer(pinned.clone()))
            );
            tx.write_all(&wire([File::Accept(())]).await).await.unwrap();
            assert!(matches!(
                read_file_frame(&mut rx).await.unwrap().unwrap().body,
                Some(File::ManifestPage(page)) if page.first_chunk == 0
            ));
            // A zero grant and then a smaller absolute grant do not authorize a whole final block.
            tx.write_all(&wire([File::FileCredit(0), File::FileCredit(pinned.size - 1)]).await)
                .await
                .unwrap();
            let mut byte = [0];
            use tokio::io::AsyncReadExt;
            assert!(
                timeout(Duration::from_millis(20), rx.read(&mut byte))
                    .await
                    .is_err(),
                "paused sender sent bytes or closed before a sufficient grant"
            );
            if cancel {
                tx.write_all(&wire([File::Cancel(ErrorCode::Forbidden as i32)]).await)
                    .await
                    .unwrap();
                return;
            }
            tx.write_all(&wire([File::FileCredit(pinned.size)]).await)
                .await
                .unwrap();
            assert_eq!(
                read_file_frame(&mut rx).await.unwrap().unwrap().body,
                Some(block(0, data))
            );
            tx.write_all(
                &wire([File::HaveRanges(HaveRanges {
                    persisted: vec![ChunkRange {
                        start: 0,
                        end_exclusive: 1,
                    }],
                })])
                .await,
            )
            .await
            .unwrap();
            assert_eq!(read_file_frame(&mut rx).await.unwrap(), None);
            tx.write_all(&wire([File::Complete(())]).await)
                .await
                .unwrap();
        };
        let (result, ()) = timeout(Duration::from_secs(3), async {
            tokio::join!(sender, fake_peer)
        })
        .await
        .unwrap();
        if cancel {
            assert_eq!(result, Err(ErrorCode::Forbidden));
        } else {
            assert_eq!(result.unwrap().transferred, pinned.size);
        }
    }
}

#[tokio::test]
async fn empty_resume_has_zero_payload_and_requires_matching_full_hash() {
    use ara_proto::PeerId;
    let (_a, mut source) = stage().await;
    let (_b, mut part) = stage().await;
    let (_c, mut key) = stage().await;
    let p = offer(b"");
    let zero = ara_transfer::ResumeStats::default();
    assert_eq!(
        resume_exchange(PeerId([1; 32]), &p, &mut source, &mut part, &mut key).await,
        (Ok(zero), Ok(zero))
    );
}

/// The killed receiver owns both open handles. The parent reopens only its local
/// fixture and supplies the same synthetic peer ID. This tests C6, not TLS.
#[tokio::test]
async fn resumes_after_receiver_process_kill() {
    use ara_proto::{
        PeerId,
        file::{ChunkRange, HaveRanges, ManifestPage},
    };
    use ara_transfer::{ResumeStats, receive_resumable};
    use std::{
        env,
        path::Path,
        process::{Child, Command},
        time::Duration,
    };
    use tokio::{
        net::{TcpListener, TcpStream},
        time::timeout,
    };

    const CHILD: &str = "ARA_TEST_RESUME_KILL";
    const TAIL: usize = 19;
    const ID: u64 = 1;
    let peer = PeerId([0x62; 32]);
    let n = CHUNK_SIZE as usize;
    let data: Vec<_> = (0..n + TAIL).map(|i| (i ^ (i >> 11)) as u8).collect();
    let pinned = offer(&data);
    let root = |pid: u32, port: u16| env::temp_dir().join(format!("ara-kill-resume-{pid}-{port}"));
    async fn open(path: &Path, fresh: bool) -> fs::File {
        fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(fresh)
            .open(path)
            .await
            .unwrap()
    }
    // A fresh OS process, with neither handles nor state inherited from the original receiver.
    if let Ok(args) = env::var(CHILD) {
        let (pid, port) = args.split_once(':').unwrap();
        let port = port.parse::<u16>().unwrap();
        let dir = root(pid.parse().unwrap(), port);
        let mut part = open(&dir.join("stage"), true).await;
        let mut binding = open(&dir.join("binding"), true).await;
        let stream = TcpStream::connect((std::net::Ipv4Addr::LOCALHOST, port))
            .await
            .unwrap();
        let (mut rx, mut tx) = stream.into_split();
        // No clean disconnect is requested. The parent must kill us after HaveRanges.
        let r =
            receive_resumable(&mut rx, &mut tx, ID, peer, &pinned, &mut part, &mut binding).await;
        panic!("child receiver unexpectedly returned: {r:?}");
    }

    struct Fixture(PathBuf);
    impl Drop for Fixture {
        fn drop(&mut self) {
            for name in ["stage", "binding"] {
                let _ = std::fs::remove_file(self.0.join(name));
            }
            let _ = std::fs::remove_dir(&self.0);
        }
    }
    struct Reap(Child);
    impl Drop for Reap {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let port = listener.local_addr().unwrap().port();
    let pid = std::process::id();
    let dir = root(pid, port);
    std::fs::create_dir(&dir).unwrap();
    let fixture = Fixture(dir);
    let mut child = Reap(
        Command::new(env::current_exe().unwrap())
            .args(["--exact", "resumes_after_receiver_process_kill"])
            .env(CHILD, format!("{pid}:{port}"))
            .spawn()
            .unwrap(),
    );
    timeout(Duration::from_secs(15), async {
        let (mut stream, _) = listener.accept().await.unwrap();
        let next = |body| FileMessage {
            transfer_id: ID,
            body: Some(body),
        };
        assert_eq!(
            read_file_frame(&mut stream).await.unwrap(),
            Some(next(File::Accept(())))
        );
        let manifest = File::ManifestPage(ManifestPage {
            first_chunk: 0,
            hashes: Bytes::copy_from_slice(&Sha256::digest(&data[..n])),
        });
        write_file_frame(&mut stream, &next(manifest))
            .await
            .unwrap();
        assert_eq!(
            read_file_frame(&mut stream).await.unwrap(),
            Some(next(File::FileCredit(n as u64)))
        );
        for (i, b) in data[..n].chunks(BLOCK_SIZE as usize).enumerate() {
            write_file_frame(
                &mut stream,
                &next(block(i as u64 * u64::from(BLOCK_SIZE), b)),
            )
            .await
            .unwrap();
        }
        let ack = File::HaveRanges(HaveRanges {
            persisted: vec![ChunkRange {
                start: 0,
                end_exclusive: 1,
            }],
        });
        assert_eq!(read_file_frame(&mut stream).await.unwrap(), Some(next(ack)));
        assert!(child.0.try_wait().unwrap().is_none());
        child.0.kill().unwrap();
        assert!(!child.0.wait().unwrap().success());
    })
    .await
    .expect("receiver must acknowledge its first durable chunk before it is killed");

    let mut part = open(&fixture.0.join("stage"), false).await;
    let mut binding = open(&fixture.0.join("binding"), false).await;
    assert_eq!(part.metadata().await.unwrap().len(), n as u64);
    let (_src, mut source) = stage().await;
    source.write_all(&data).await.unwrap();
    source.flush().await.unwrap();
    let stats = ResumeStats {
        reused: n as u64,
        transferred: TAIL as u64,
    };
    assert_eq!(
        timeout(
            Duration::from_secs(15),
            resume_exchange(peer, &pinned, &mut source, &mut part, &mut binding)
        )
        .await
        .unwrap(),
        (Ok(stats), Ok(stats))
    );
    assert_eq!(fs::read(fixture.0.join("stage")).await.unwrap(), data);
    println!(
        "killed receiver pid={} recovery pid={pid} reused={} transferred={TAIL}",
        child.0.id(),
        stats.reused
    );
}

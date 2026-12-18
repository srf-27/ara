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

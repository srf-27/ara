//! Controlled single-file data-plane probe; both fixture peers opt in locally.
//! This does not negotiate a new wire mode or add striped recovery to send_resumable.
use super::*;
use ara_proto::file::{CHUNK_SIZE, ChunkRange, HaveRanges, ManifestPage};
use ara_transfer::{ChunkDispatch, MAX_CHUNK_LANES};
use bytes::Bytes;
use std::{
    io::{Read, SeekFrom},
    sync::Mutex,
};
use tokio::{
    io::{AsyncReadExt, AsyncSeekExt},
    sync::{Barrier, watch},
    task::JoinSet,
};

const ID: u64 = 9;
const LANES: usize = MAX_CHUNK_LANES;
const CHUNKS: usize = 2 * LANES;
const SIZE: u64 = CHUNKS as u64 * CHUNK_SIZE as u64;

fn ack(chunk: u64) -> File {
    File::HaveRanges(HaveRanges {
        persisted: vec![ChunkRange {
            start: chunk,
            end_exclusive: chunk + 1,
        }],
    })
}
fn make_source(path: &Path) -> Offer {
    let mut f = fs::File::create_new(path).unwrap();
    let mut hash = Sha256::new();
    for i in 0..CHUNKS {
        let data = vec![i as u8; CHUNK_SIZE as usize];
        f.write_all(&data).unwrap();
        hash.update(data);
    }
    Offer {
        display_name: "striped.bin".into(),
        size: SIZE,
        sha256: Bytes::copy_from_slice(&hash.finalize()),
    }
}
fn disk_digest(path: &Path) -> [u8; 32] {
    let mut f = fs::File::open(path).unwrap();
    let mut hash = Sha256::new();
    let mut buf = vec![0; BLOCK_SIZE as usize];
    loop {
        let n = Read::read(&mut f, &mut buf).unwrap();
        if n == 0 {
            return hash.finalize().into();
        }
        hash.update(&buf[..n]);
    }
}
pub(super) async fn transmit(handle: &PeerSessionHandle, root: &Path) {
    let source = root.join("striped-source.bin");
    let offer = make_source(&source);
    let work = Arc::new(Mutex::new(
        ChunkDispatch::new(CHUNKS as u64, LANES).unwrap(),
    ));
    // Seed every stream once before dynamic assignments; no lane can own two chunks.
    let mut workers = JoinSet::new();
    for lane in 0..LANES {
        let mut pending = work.lock().unwrap().assign(lane).unwrap();
        let (mut rx, mut tx) = handle
            .open_stream(StreamPurpose::File)
            .await
            .unwrap()
            .into_inner();
        let work = work.clone();
        let mut f = tokio::fs::File::open(&source).await.unwrap();
        let offer = offer.clone();
        workers.spawn(async move {
            send(&mut tx, ID, File::Offer(offer)).await;
            assert_eq!(read(&mut rx, ID).await, File::Accept(()));
            let mut done = 0;
            while let Some(chunk) = pending {
                let offset = chunk * u64::from(CHUNK_SIZE);
                f.seek(SeekFrom::Start(offset)).await.unwrap();
                let mut data = vec![0; CHUNK_SIZE as usize];
                f.read_exact(&mut data).await.unwrap();
                let data = Bytes::from(data);
                let hashes = Bytes::copy_from_slice(&Sha256::digest(&data));
                send(
                    &mut tx,
                    ID,
                    File::ManifestPage(ManifestPage {
                        first_chunk: chunk,
                        hashes,
                    }),
                )
                .await;
                assert_eq!(
                    read(&mut rx, ID).await,
                    File::FileCredit(offset + u64::from(CHUNK_SIZE))
                );
                for begin in (0..CHUNK_SIZE).step_by(BLOCK_SIZE as usize) {
                    send(
                        &mut tx,
                        ID,
                        File::Block(Block {
                            chunk,
                            offset: begin,
                            data: data.slice(begin as usize..(begin + BLOCK_SIZE) as usize),
                        }),
                    )
                    .await;
                }
                assert_eq!(read(&mut rx, ID).await, ack(chunk));
                let mut schedule = work.lock().unwrap();
                schedule.acknowledge(lane, chunk).unwrap();
                pending = schedule.assign(lane).unwrap();
                done += 1;
            }
            tx.shutdown().await.unwrap();
            assert_eq!(read(&mut rx, ID).await, File::Complete(()));
            (lane, done)
        });
    }
    let mut counts = [0; LANES];
    while let Some(result) = workers.join_next().await {
        let (lane, n) = result.unwrap();
        counts[lane] = n;
    }
    assert_eq!(counts[0], 1);
    assert!(counts.iter().all(|n| *n >= 1));
    assert_eq!(counts.iter().sum::<usize>(), CHUNKS);
    println!(
        "striped pid={} streams={LANES} chunks_per_lane={counts:?} total_bytes={SIZE} source_sha256={}",
        std::process::id(),
        hex(&offer.sha256)
    );
}

pub(super) async fn receive(bound: &BoundQuinnSession, inbox: &Path, trust: &SnapshotVerifier) {
    let path = inbox.join("striped.part");
    tokio::fs::File::create_new(&path)
        .await
        .unwrap()
        .set_len(SIZE)
        .await
        .unwrap();
    let barrier = Arc::new(Barrier::new(LANES));
    let (progress, _) = watch::channel(0_usize);
    let seen = Arc::new(Mutex::new([false; CHUNKS]));
    let mut workers = JoinSet::new();
    for _ in 0..LANES {
        let (mut rx, mut tx) = bound.accept_stream().await.unwrap().into_inner();
        assert!(allowed(trust, bound.peer().peer_id()));
        let mut stage = tokio::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&path)
            .await
            .unwrap();
        let (barrier, progress, seen) = (barrier.clone(), progress.clone(), seen.clone());
        workers.spawn(async move {
            let File::Offer(offer) = read(&mut rx, ID).await else {
                panic!("missing file offer")
            };
            assert_eq!(offer.size, SIZE);
            send(&mut tx, ID, File::Accept(())).await;
            let mut first = true;
            while let Some(frame) = read_file_frame(&mut rx).await.unwrap() {
                assert_eq!(frame.transfer_id, ID);
                let Some(File::ManifestPage(page)) = frame.body else {
                    panic!("expected chunk manifest")
                };
                let chunk = usize::try_from(page.first_chunk).unwrap();
                assert!(chunk < CHUNKS);
                if first {
                    first = false;
                    assert!(chunk < LANES);
                    barrier.wait().await;
                }
                if chunk == 0 {
                    // No clock assumptions: wait for every other chunk to sync, rejecting even
                    // one unsolicited payload byte before this lane's first credit.
                    let mut n = progress.subscribe();
                    let mut byte = [0u8; 1];
                    tokio::select! {
                        biased;
                        b = rx.read(&mut byte) => panic!("payload/EOF without file credit: {b:?}"),
                        ready = n.wait_for(|n| *n == CHUNKS-1) => { ready.unwrap(); }
                    }
                }
                let start = page.first_chunk * u64::from(CHUNK_SIZE);
                send(&mut tx, ID, File::FileCredit(start + u64::from(CHUNK_SIZE))).await;
                stage.seek(SeekFrom::Start(start)).await.unwrap();
                for offset in (0..CHUNK_SIZE).step_by(BLOCK_SIZE as usize) {
                    let File::Block(b) = read(&mut rx, ID).await else {
                        panic!("missing data")
                    };
                    assert_eq!(
                        (b.chunk, b.offset, b.data.len()),
                        (page.first_chunk, offset, BLOCK_SIZE as usize)
                    );
                    stage.write_all(&b.data).await.unwrap();
                }
                stage.sync_all().await.unwrap();
                stage.seek(SeekFrom::Start(start)).await.unwrap();
                let mut buf = vec![0; CHUNK_SIZE as usize];
                stage.read_exact(&mut buf).await.unwrap();
                assert_eq!(Sha256::digest(buf)[..], page.hashes[..]);
                assert!(!std::mem::replace(&mut seen.lock().unwrap()[chunk], true));
                progress.send_modify(|n| *n += 1);
                send(&mut tx, ID, ack(page.first_chunk)).await;
            }
            (tx, offer.sha256)
        });
    }
    let mut finish = Vec::with_capacity(LANES);
    while let Some(joined) = workers.join_next().await {
        finish.push(joined.unwrap());
    }
    assert!(seen.lock().unwrap().iter().all(|x| *x));
    let hash = disk_digest(&path);
    assert!(finish.iter().all(|(_, expected)| hash[..] == expected[..]));
    // No-replace publish of the one verified file before any stream gets Complete.
    fs::hard_link(&path, inbox.join("striped-received.bin")).unwrap();
    for (mut tx, _) in finish {
        send(&mut tx, ID, File::Complete(())).await;
        tx.shutdown().await.unwrap();
    }
    println!(
        "striped pid={} unique_durable_chunks={CHUNKS} durable_before_stalled_lane_credit={} unsolicited_bytes=0 readback_sha256={}",
        std::process::id(),
        CHUNKS - 1,
        hex(&hash)
    );
}

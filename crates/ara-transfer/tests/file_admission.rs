use ara_proto::{
    ErrorCode, PeerId,
    file::{File, FileMessage, Offer},
};
use ara_transfer::{
    read_file_frame, receive_resumable, receive_to_staging, send_resumable, write_file_frame,
};
use bytes::Bytes;
use sha2::{Digest, Sha256};
use std::{path::PathBuf, time::Duration};
use tokio::{
    fs,
    io::{duplex, empty},
    task::JoinSet,
    time::timeout,
};

const SLOTS: usize = 32;
const PEER: PeerId = PeerId([7; 32]);
const DATA: &[u8] = b"bounded file transfer";

struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        // Each path below is a fixed fixture name under this freshly created directory.
        for name in ["source", "stage", "binding", "published"] {
            let _ = std::fs::remove_file(self.0.join(name));
        }
        for i in 0..SLOTS {
            let _ = std::fs::remove_file(self.0.join(format!("slow-{i}")));
        }
        let _ = std::fs::remove_dir(&self.0);
    }
}

async fn new_file(path: PathBuf) -> fs::File {
    fs::OpenOptions::new()
        .create_new(true)
        .read(true)
        .write(true)
        .open(path)
        .await
        .unwrap()
}

async fn reply(tx: &mut (impl tokio::io::AsyncWrite + Unpin), body: File) {
    write_file_frame(
        tx,
        &FileMessage {
            transfer_id: 1,
            body: Some(body),
        },
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn file_slot_backpressure_releases_on_cancellation_and_keeps_both_directions_live() {
    timeout(Duration::from_secs(10), exercise())
        .await
        .expect("file admission stalled");
}

async fn exercise() {
    let root = std::env::temp_dir().join(format!("ara-file-admission-{}", std::process::id()));
    fs::create_dir(&root).await.unwrap();
    let scratch = Scratch(root);
    let source = scratch.0.join("source");
    fs::write(&source, DATA).await.unwrap();
    let offer = Offer {
        display_name: "synthetic.bin".into(),
        size: DATA.len() as u64,
        sha256: Bytes::copy_from_slice(&Sha256::digest(DATA)),
    };

    let mut senders = JoinSet::new();
    let mut waiting = Vec::new();
    for _ in 0..SLOTS {
        let (local, mut peer) = duplex(256);
        let mut file = fs::File::open(&source).await.unwrap();
        let pinned = offer.clone();
        let worker = senders.spawn(async move {
            let (mut rx, mut tx) = tokio::io::split(local);
            send_resumable(&mut rx, &mut tx, 1, &pinned, &mut file).await
        });
        assert!(matches!(
            read_file_frame(&mut peer).await.unwrap().unwrap().body,
            Some(File::Offer(_))
        ));
        reply(&mut peer, File::Accept(())).await;
        assert!(matches!(
            read_file_frame(&mut peer).await.unwrap().unwrap().body,
            Some(File::ManifestPage(_))
        ));
        waiting.push((worker, peer));
    }
    // All admitted senders have actually loaded and hashed an independent source buffer.
    let mut file = fs::File::open(&source).await.unwrap();
    let mut unexpected = Vec::new();
    assert_eq!(
        send_resumable(&mut empty(), &mut unexpected, 1, &offer, &mut file).await,
        Err(ErrorCode::Busy)
    );
    assert!(unexpected.is_empty(), "overload must not send an Offer");

    let mut receivers = JoinSet::new();
    let mut blocked = Vec::new();
    for i in 0..SLOTS {
        let mut file = new_file(scratch.0.join(format!("slow-{i}"))).await;
        let (local, mut peer) = duplex(256);
        let pinned = offer.clone();
        let worker = receivers.spawn(async move {
            let (mut rx, mut tx) = tokio::io::split(local);
            receive_to_staging(&mut rx, &mut tx, 1, &pinned, &mut file).await
        });
        assert_eq!(
            read_file_frame(&mut peer).await.unwrap().unwrap().body,
            Some(File::Accept(()))
        );
        // Keep the peers alive with withheld payload; these are not disconnected receivers.
        blocked.push((worker, peer));
    }
    // Resumable and sequential receivers share the same local receive admission.
    let stage_path = scratch.0.join("stage");
    let mut stage = new_file(stage_path.clone()).await;
    let mut binding = new_file(scratch.0.join("binding")).await;
    assert_eq!(
        receive_resumable(
            &mut empty(),
            &mut unexpected,
            1,
            PEER,
            &offer,
            &mut stage,
            &mut binding
        )
        .await,
        Err(ErrorCode::Busy)
    );
    assert!(unexpected.is_empty(), "overload must not send an Accept");
    assert_eq!(binding.metadata().await.unwrap().len(), 0);

    waiting.last().unwrap().0.abort();
    blocked.last().unwrap().0.abort();
    assert!(
        senders
            .join_next()
            .await
            .unwrap()
            .unwrap_err()
            .is_cancelled()
    );
    assert!(
        receivers
            .join_next()
            .await
            .unwrap()
            .unwrap_err()
            .is_cancelled()
    );

    // With one slot returned in each direction, a real local pair can finish.
    let (a, b) = duplex(256);
    let (mut sender_rx, mut sender_tx) = tokio::io::split(a);
    let (mut recv_rx, mut recv_tx) = tokio::io::split(b);
    let destination = scratch.0.join("published");
    let transfer = async {
        assert_eq!(
            read_file_frame(&mut recv_rx).await.unwrap().unwrap().body,
            Some(File::Offer(offer.clone()))
        );
        let stats = receive_resumable(
            &mut recv_rx,
            &mut recv_tx,
            1,
            PEER,
            &offer,
            &mut stage,
            &mut binding,
        )
        .await
        .unwrap();
        drop(stage);
        fs::hard_link(stage_path, &destination).await.unwrap();
        reply(&mut recv_tx, File::Complete(())).await;
        stats
    };
    let (sent, received) = tokio::join!(
        send_resumable(&mut sender_rx, &mut sender_tx, 1, &offer, &mut file),
        transfer
    );
    assert_eq!(sent.unwrap(), received);
    assert_eq!(received.transferred, DATA.len() as u64);
    assert_eq!(fs::read(destination).await.unwrap(), DATA);
    senders.shutdown().await;
    receivers.shutdown().await;
    println!(
        "resume tx slots={SLOTS} shared rx slots={SLOTS}; overload before wire; cancel reopened slots; pair verified bytes={}",
        DATA.len()
    );
}

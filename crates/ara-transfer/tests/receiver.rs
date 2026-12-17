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

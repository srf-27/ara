use ara_core::{MockSession, StreamPurpose};
use ara_proto::{
    ErrorCode, PeerId, SessionId,
    file::{BLOCK_SIZE, Block, File, FileMessage},
};
use ara_transfer::{
    TransferEngine, TransferEvent, TransferRequest, read_file_frame, write_file_frame,
};
use ara_transport::mock_stream_pair;
use bytes::Bytes;
use std::{
    future::{Future, poll_fn},
    pin::pin,
    task::Poll,
};

#[tokio::test]
async fn sender_respects_receiver_credit_and_finishes_after_final_partial_block() {
    let (handle, mut driver) = MockSession::pair(PeerId([0x11; 32]), SessionId([0x22; 16]), 2);
    let mut engine = TransferEngine::new(2);
    let first = Bytes::from(vec![7; BLOCK_SIZE as usize]);
    let last = Bytes::from_static(b"end");
    let size = (first.len() + last.len()) as u64;
    let request = TransferRequest {
        display_name: "archive.bin".into(),
        size,
        sha256: [0; 32],
    };
    let (id, mut remote) = tokio::join!(engine.offer(&handle, request), async {
        let req = driver.streams.recv().await.unwrap();
        assert_eq!(req.purpose, StreamPurpose::File);
        let (local, remote) = mock_stream_pair(64);
        assert!(req.reply.send(Ok(local)).is_ok());
        remote
    });
    let id = id.unwrap();
    assert!(matches!(
        read_file_frame(&mut remote).await.unwrap().unwrap().body,
        Some(File::Offer(_))
    ));
    write_file_frame(
        &mut remote,
        &FileMessage {
            transfer_id: id,
            body: Some(File::Accept(())),
        },
    )
    .await
    .unwrap();
    assert_eq!(
        engine.recv_peer_event(id).await,
        Ok(TransferEvent::Accepted { transfer_id: id })
    );
    assert_eq!(
        engine.send_block(id, first.clone()).await,
        Err(ErrorCode::Busy)
    );
    assert_eq!(
        engine.finish_sending(id).await,
        Err(ErrorCode::InvalidFrame)
    );
    for (credit, offset, data) in [(u64::from(BLOCK_SIZE), 0, first), (size, BLOCK_SIZE, last)] {
        write_file_frame(
            &mut remote,
            &FileMessage {
                transfer_id: id,
                body: Some(File::FileCredit(credit)),
            },
        )
        .await
        .unwrap();
        assert_eq!(
            engine.recv_peer_event(id).await,
            Ok(TransferEvent::CreditUpdated {
                transfer_id: id,
                limit: credit
            })
        );
        if offset == 0 {
            {
                let mut interrupted = pin!(engine.send_block(id, data.clone()));
                assert!(
                    poll_fn(|cx| Poll::Ready(interrupted.as_mut().poll(cx)))
                        .await
                        .is_pending()
                );
            }
            assert_eq!(
                engine
                    .send_block(id, Bytes::from(vec![8; BLOCK_SIZE as usize]))
                    .await,
                Err(ErrorCode::InvalidFrame)
            );
        }
        let (sent, received) = tokio::join!(
            engine.send_block(id, data.clone()),
            read_file_frame(&mut remote)
        );
        sent.unwrap();
        assert_eq!(
            received.unwrap(),
            Some(FileMessage {
                transfer_id: id,
                body: Some(File::Block(Block {
                    chunk: 0,
                    offset,
                    data
                })),
            })
        );
        if offset == 0 {
            assert_eq!(
                engine.send_block(id, Bytes::from_static(b"end")).await,
                Err(ErrorCode::Busy)
            );
        }
    }
    engine.finish_sending(id).await.unwrap();
    assert_eq!(read_file_frame(&mut remote).await.unwrap(), None);
    write_file_frame(
        &mut remote,
        &FileMessage {
            transfer_id: id,
            body: Some(File::Complete(())),
        },
    )
    .await
    .unwrap();
    assert_eq!(
        engine.recv_peer_event(id).await,
        Ok(TransferEvent::Completed { transfer_id: id })
    );
    assert_eq!(engine.active_count(), 0);
}

use ara_core::{MockSession, StreamPurpose};
use ara_proto::{
    ErrorCode, PeerId, SessionId,
    file::{CHUNK_SIZE, File, FileMessage, Offer},
    ipc::TransferState,
};
use ara_transfer::{
    TransferEngine, TransferEvent, TransferRequest, read_file_frame, write_file_frame,
};
use ara_transport::mock_stream_pair;
use bytes::Bytes;
use tokio::io::AsyncWriteExt;

const PEER: PeerId = PeerId([0x11; 32]);
const SESSION: SessionId = SessionId([0x22; 16]);

fn sample_request() -> TransferRequest {
    TransferRequest {
        display_name: "replay-clip.mp4".to_owned(),
        size: 4 * 1024 * 1024,
        sha256: [0xab; 32],
    }
}

#[tokio::test]
async fn offer_pause_resume_cancel_wires_file_stream_without_tun_ip() {
    let (handle, mut driver) = MockSession::pair(PEER, SESSION, 4);
    let mut engine = TransferEngine::new(8);
    let mut events = engine.subscribe();

    let req = sample_request();
    let (offered_id, mut remote_stream) = tokio::join!(engine.offer(&handle, req.clone()), async {
        let stream_req = driver.streams.recv().await.unwrap();
        assert_eq!(stream_req.purpose, StreamPurpose::File);
        let (local, remote) = mock_stream_pair(4096);
        assert!(stream_req.reply.send(Ok(local)).is_ok());
        remote
    });

    let id = offered_id.unwrap();
    assert_eq!(id, 1);
    assert!(
        driver.sent_ip.try_recv().is_err(),
        "file transfer must bypass IP/TUN path"
    );
    assert_eq!(engine.summary(id).unwrap().state, TransferState::Offered);

    let first_frame = read_file_frame(&mut remote_stream).await.unwrap().unwrap();
    assert_eq!(
        first_frame,
        FileMessage {
            transfer_id: id,
            body: Some(File::Offer(Offer {
                display_name: req.display_name.clone(),
                size: req.size,
                sha256: Bytes::copy_from_slice(&req.sha256),
            })),
        }
    );

    // Peer accepts; pause sends FileCredit(0); resume restores Active and non-zero FileCredit.
    write_file_frame(
        &mut remote_stream,
        &FileMessage {
            transfer_id: id,
            body: Some(File::Accept(())),
        },
    )
    .await
    .unwrap();
    assert_eq!(
        engine.recv_peer_event(id).await.unwrap(),
        TransferEvent::Accepted { transfer_id: id }
    );
    assert_eq!(engine.summary(id).unwrap().state, TransferState::Active);

    engine.pause(id).await.unwrap();
    assert_eq!(engine.pause(id).await, Err(ErrorCode::InvalidFrame));
    assert_eq!(engine.summary(id).unwrap().state, TransferState::Paused);
    assert_eq!(
        read_file_frame(&mut remote_stream).await.unwrap().unwrap(),
        FileMessage {
            transfer_id: id,
            body: Some(File::FileCredit(0)),
        }
    );

    engine.resume(id).await.unwrap();
    assert_eq!(engine.resume(id).await, Err(ErrorCode::InvalidFrame));
    assert_eq!(engine.summary(id).unwrap().state, TransferState::Active);
    assert_eq!(
        read_file_frame(&mut remote_stream).await.unwrap().unwrap(),
        FileMessage {
            transfer_id: id,
            body: Some(File::FileCredit(u64::from(CHUNK_SIZE))),
        }
    );

    engine.cancel(id).await.unwrap();
    assert_eq!(engine.active_count(), 0);
    assert_eq!(engine.cancel(id).await, Err(ErrorCode::NotFound));
    assert_eq!(
        read_file_frame(&mut remote_stream).await.unwrap().unwrap(),
        FileMessage {
            transfer_id: id,
            body: Some(File::Cancel(ErrorCode::Unspecified as i32)),
        }
    );
    assert_eq!(read_file_frame(&mut remote_stream).await.unwrap(), None);

    assert_eq!(
        events.try_recv(),
        Ok(TransferEvent::Offered {
            transfer_id: id,
            peer_id: PEER,
            display_name: req.display_name,
            size: req.size,
        })
    );
    assert_eq!(
        events.try_recv(),
        Ok(TransferEvent::Accepted { transfer_id: id })
    );
    assert_eq!(
        events.try_recv(),
        Ok(TransferEvent::Paused { transfer_id: id })
    );
    assert_eq!(
        events.try_recv(),
        Ok(TransferEvent::Resumed { transfer_id: id })
    );
    assert_eq!(
        events.try_recv(),
        Ok(TransferEvent::Cancelled {
            transfer_id: id,
            reason: ErrorCode::Unspecified,
        })
    );
}

#[tokio::test]
async fn rejects_invalid_names_propagates_session_rejection_and_guards_frame_bounds() {
    let (handle, mut driver) = MockSession::pair(PEER, SESSION, 2);
    let mut engine = TransferEngine::new(1);

    let mut bad_req = sample_request();
    bad_req.display_name.clear();
    assert_eq!(
        engine.offer(&handle, bad_req).await,
        Err(ErrorCode::InvalidFrame)
    );

    let mut nul_req = sample_request();
    nul_req.display_name = "bad\0name".to_owned();
    assert_eq!(
        engine.offer(&handle, nul_req).await,
        Err(ErrorCode::InvalidFrame)
    );
    assert_eq!(engine.pause(0).await, Err(ErrorCode::InvalidFrame));
    assert_eq!(engine.resume(99).await, Err(ErrorCode::NotFound));

    // Propagates explicit ACL rejection without consuming transfer capacity.
    let (denied, ()) = tokio::join!(engine.offer(&handle, sample_request()), async {
        let req = driver.streams.recv().await.unwrap();
        assert_eq!(req.purpose, StreamPurpose::File);
        assert!(req.reply.send(Err(ErrorCode::Forbidden)).is_ok());
    });
    assert_eq!(denied, Err(ErrorCode::Forbidden));
    assert_eq!(engine.active_count(), 0);

    // Enforces active transfer capacity = 1 -> second concurrent offer gets Busy.
    let (first, _remote) = tokio::join!(engine.offer(&handle, sample_request()), async {
        let req = driver.streams.recv().await.unwrap();
        let (local, remote) = mock_stream_pair(2048);
        assert!(req.reply.send(Ok(local)).is_ok());
        remote
    });
    assert_eq!(first, Ok(1));
    assert_eq!(
        engine.offer(&handle, sample_request()).await,
        Err(ErrorCode::Busy)
    );

    // Oversized length prefix is rejected before reading/allocating payload.
    let (mut writer, mut reader) = mock_stream_pair(64);
    let too_big = (FileMessage::MAX_LEN as u32 + 1).to_be_bytes();
    writer.write_all(&too_big).await.unwrap();
    assert_eq!(
        read_file_frame(&mut reader).await,
        Err(ErrorCode::InvalidLength)
    );
}

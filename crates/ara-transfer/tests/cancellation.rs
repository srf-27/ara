use ara_core::MockSession;
use ara_proto::{
    ErrorCode, Message, PeerId, SessionId,
    file::{CHUNK_SIZE, File, FileMessage, Offer},
};
use ara_transfer::{
    TransferEngine, TransferEvent, TransferRequest, read_file_frame, write_file_frame,
};
use ara_transport::{ReliableStream, mock_stream_pair};
use bytes::Bytes;
use std::{
    future::Future,
    io,
    pin::{Pin, pin},
    task::{Context, Poll, Waker},
};
use tokio::io::{AsyncReadExt, AsyncWrite, AsyncWriteExt};

fn request() -> TransferRequest {
    TransferRequest {
        display_name: "a".into(),
        size: 1,
        sha256: [0; 32],
    }
}

fn session() -> (ara_core::PeerSessionHandle, MockSession) {
    MockSession::pair(PeerId([1; 32]), SessionId([2; 16]), 2)
}

// One deterministic poll followed by drop, without relying on wall-clock timeouts.
fn once<F: Future>(future: F) -> Poll<F::Output> {
    pin!(future).poll(&mut Context::from_waker(Waker::noop()))
}

async fn start(
    engine: &mut TransferEngine,
    capacity: usize,
    req: TransferRequest,
) -> (u64, ReliableStream) {
    let (session, mut driver) = session();
    let (local, mut remote) = mock_stream_pair(capacity);
    let (id, offer) = tokio::join!(engine.offer(&session, req.clone()), async {
        let open = driver.streams.recv().await.unwrap();
        assert!(open.reply.send(Ok(local)).is_ok());
        read_file_frame(&mut remote).await.unwrap().unwrap()
    });
    assert_eq!(id, Ok(offer.transfer_id));
    assert_eq!(
        offer.body,
        Some(File::Offer(Offer {
            display_name: req.display_name,
            size: req.size,
            sha256: Bytes::copy_from_slice(&req.sha256),
        }))
    );
    (offer.transfer_id, remote)
}

#[tokio::test]
async fn dropped_reads_and_credits_keep_frame_boundaries() {
    let mut engine = TransferEngine::new(8);
    let (id, mut peer) = start(&mut engine, 3, request()).await;
    let mut events = engine.subscribe();
    let mut wire = Vec::new();
    write_file_frame(
        &mut wire,
        &FileMessage {
            transfer_id: id,
            body: Some(File::Accept(())),
        },
    )
    .await
    .unwrap();
    for part in [&wire[..2], &wire[2..5]] {
        peer.write_all(part).await.unwrap();
        assert!(once(engine.recv_peer_event(id)).is_pending());
    }
    peer.write_all(&wire[5..]).await.unwrap();
    assert_eq!(
        once(engine.recv_peer_event(id)),
        Poll::Ready(Ok(TransferEvent::Accepted { transfer_id: id }))
    );
    assert!(once(engine.pause(id)).is_pending());
    let (result, frame) = tokio::join!(engine.pause(id), read_file_frame(&mut peer));
    result.unwrap();
    assert_eq!(
        frame.unwrap().unwrap(),
        FileMessage {
            transfer_id: id,
            body: Some(File::FileCredit(0)),
        }
    );
    assert!(once(engine.resume(id)).is_pending());
    let (result, frame) = tokio::join!(engine.resume(id), read_file_frame(&mut peer));
    result.unwrap();
    assert_eq!(
        frame.unwrap().unwrap(),
        FileMessage {
            transfer_id: id,
            body: Some(File::FileCredit(CHUNK_SIZE.into())),
        }
    );
    for event in [
        TransferEvent::Accepted { transfer_id: id },
        TransferEvent::Paused { transfer_id: id },
        TransferEvent::Resumed { transfer_id: id },
    ] {
        assert_eq!(events.try_recv(), Ok(event));
    }
    assert!(events.try_recv().is_err());
}

#[tokio::test]
async fn cancel_never_waits_or_appends_to_a_partial_frame() {
    let mut engine = TransferEngine::new(4);
    let (a, _stalled) = start(&mut engine, 1, request()).await;
    let (b, mut peer) = start(&mut engine, 3, request()).await;
    let (c, mut healthy) = start(&mut engine, 128, request()).await;
    let mut events = engine.subscribe();

    assert!(once(engine.pause(b)).is_pending());
    peer.read_exact(&mut [0; 3]).await.unwrap();
    for id in [a, b] {
        let result = once(engine.cancel(id));
        assert_eq!(engine.active_count(), if id == a { 2 } else { 1 });
        assert_eq!(engine.cancel(id).await, Err(ErrorCode::NotFound));
        assert_eq!(
            events.try_recv(),
            Ok(TransferEvent::Cancelled {
                transfer_id: id,
                reason: ErrorCode::Unspecified
            })
        );
        assert_eq!(result, Poll::Ready(Ok(())));
    }
    assert!(events.try_recv().is_err());
    assert_eq!(peer.read_to_end(&mut Vec::new()).await.unwrap(), 0);
    engine.pause(c).await.unwrap();
    assert_eq!(
        read_file_frame(&mut healthy).await.unwrap().unwrap(),
        FileMessage {
            transfer_id: c,
            body: Some(File::FileCredit(0)),
        }
    );
    assert_eq!(
        events.try_recv(),
        Ok(TransferEvent::Paused { transfer_id: c })
    );
    assert!(events.try_recv().is_err());
}

#[tokio::test]
async fn oversize_never_opens_a_stream_even_when_id_or_size_grows() {
    let mut engine = TransferEngine::new(1);
    let (session, mut driver) = session();
    let offer_with_name = |display_name| FileMessage {
        transfer_id: 127,
        body: Some(File::Offer(Offer {
            display_name,
            size: 1,
            sha256: Bytes::from_static(&[0; 32]),
        })),
    };
    let limit = 65_500 + FileMessage::MAX_LEN - offer_with_name("a".repeat(65_500)).encoded_len();
    let max = TransferRequest {
        display_name: "a".repeat(limit),
        ..request()
    };
    assert_eq!(
        offer_with_name(max.display_name.clone()).encoded_len(),
        FileMessage::MAX_LEN
    );
    for invalid in [
        TransferRequest {
            display_name: "a".repeat(limit + 1),
            ..request()
        },
        TransferRequest {
            display_name: "中".repeat(limit / 3 + 1),
            ..request()
        },
        TransferRequest {
            size: u64::MAX,
            ..max.clone()
        },
    ] {
        assert_eq!(
            once(engine.offer(&session, invalid)),
            Poll::Ready(Err(ErrorCode::InvalidLength))
        );
        assert!(driver.streams.try_recv().is_err());
    }
    for expected in 1..127 {
        let (id, _) = start(&mut engine, 128, request()).await;
        assert_eq!(id, expected);
        engine.cancel(id).await.unwrap();
    }
    let (id, _) = start(&mut engine, FileMessage::MAX_LEN + 4, max.clone()).await;
    assert_eq!(id, 127);
    engine.cancel(id).await.unwrap();
    assert_eq!(
        once(engine.offer(&session, max)),
        Poll::Ready(Err(ErrorCode::InvalidLength))
    );
    assert!(driver.streams.try_recv().is_err());
}

// Exercise a pending/error flush independently from byte acceptance. FIN always stalls.
struct FlushGate {
    flushes: std::vec::IntoIter<Poll<io::Result<()>>>,
    out: std::sync::Arc<std::sync::Mutex<Vec<u8>>>,
}

impl AsyncWrite for FlushGate {
    fn poll_write(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.out.lock().unwrap().extend_from_slice(bytes);
        Poll::Ready(Ok(bytes.len()))
    }
    fn poll_flush(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.flushes.next().unwrap_or(Poll::Ready(Ok(())))
    }
    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Pending
    }
}

#[tokio::test]
async fn offer_ids_not_reused_and_flush_retry_does_not_duplicate_credit() {
    let mut engine = TransferEngine::new(2);
    let (session, mut driver) = session();
    let (local, mut remote) = mock_stream_pair(2);
    {
        let mut offer = pin!(engine.offer(&session, request()));
        assert!(once(offer.as_mut()).is_pending());
        assert!(
            driver
                .streams
                .try_recv()
                .unwrap()
                .reply
                .send(Ok(local))
                .is_ok()
        );
        assert!(once(offer.as_mut()).is_pending());
    }
    assert_eq!(remote.read_to_end(&mut Vec::new()).await.unwrap(), 2);
    let output = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    for (flushes, expected) in [
        (
            vec![Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()))],
            Err(ErrorCode::NotFound),
        ),
        (vec![Poll::Ready(Ok(())), Poll::Pending], Ok(3)),
    ] {
        assert_eq!(engine.active_count(), 0);
        let writer = FlushGate {
            flushes: flushes.into_iter(),
            out: output.clone(),
        };
        let local: ReliableStream = tokio::io::join(Box::new(tokio::io::empty()), Box::new(writer));
        let (result, ()) = tokio::join!(engine.offer(&session, request()), async {
            let open = driver.streams.recv().await.unwrap();
            assert!(open.reply.send(Ok(local)).is_ok());
        });
        assert_eq!(result, expected);
    }
    assert!(once(engine.pause(3)).is_pending());
    engine.pause(3).await.unwrap();
    assert_eq!(once(engine.cancel(3)), Poll::Ready(Ok(())));
    let bytes = std::mem::take(&mut *output.lock().unwrap());
    let mut input = &bytes[..];
    for expected in [2, 3] {
        let frame = read_file_frame(&mut input).await.unwrap().unwrap();
        assert_eq!(frame.transfer_id, expected);
        assert!(matches!(frame.body, Some(File::Offer(_))));
    }
    assert_eq!(
        read_file_frame(&mut input).await.unwrap().unwrap().body,
        Some(File::FileCredit(0))
    );
    assert_eq!(
        read_file_frame(&mut input).await.unwrap().unwrap().body,
        Some(File::Cancel(0))
    );
    assert!(input.is_empty());
}

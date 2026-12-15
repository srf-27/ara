use ara_core::{MockSession, PathStatsSnapshot, SessionEvent, StreamPurpose};
use ara_proto::{
    ErrorCode, FlowId, IpPacket, PacketBuffer, PathId, PeerId, SessionId, TrafficClass,
};
use ara_transport::{TransportKind, mock_stream_pair};
use std::time::{Duration, Instant};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    sync::broadcast::error::TryRecvError,
};

const PEER: PeerId = PeerId([1; 32]);
const SESSION: SessionId = SessionId([2; 16]);

fn stats(at: Instant) -> PathStatsSnapshot {
    PathStatsSnapshot {
        path_id: PathId(3),
        transport: TransportKind::Quic,
        rtt: Duration::from_millis(40),
        jitter: Duration::from_millis(2),
        loss_ppm: 1000,
        samples: 5,
        last_sample_at: Some(at),
    }
}

#[test]
fn freshness_requires_samples_and_a_bounded_nonnegative_age() {
    let at = Instant::now();
    let limit = Duration::from_secs(1);
    let mut path = stats(at);
    assert!(path.is_fresh(at + limit, limit));
    assert!(!path.is_fresh(at + limit + Duration::from_nanos(1), limit));
    path.last_sample_at = Some(at + limit);
    assert!(!path.is_fresh(at, limit));
    path.last_sample_at = None;
    assert!(!path.is_fresh(at, limit));
    path.last_sample_at = Some(at);
    path.samples = 0;
    assert!(!path.is_fresh(at, limit));
}

#[test]
fn subscribers_resync_after_lag_and_observe_close() {
    let (handle, mut driver) = MockSession::pair(PEER, SESSION, 1);
    let old = handle.snapshot();
    assert_eq!((old.peer_id, old.session_id), (PEER, SESSION));
    let mut slow = handle.subscribe();
    driver.set_paths(vec![]);
    let mut current = handle.clone().subscribe();
    assert_eq!(current.try_recv(), Err(TryRecvError::Empty));
    let path = stats(Instant::now());
    driver.set_paths(vec![path.clone()]);
    assert_eq!(current.try_recv(), Ok(SessionEvent::PathsChanged));
    assert_eq!(slow.try_recv(), Err(TryRecvError::Lagged(1)));
    assert_eq!(handle.snapshot().paths.as_ref(), &[path]);
    assert!(old.paths.is_empty());
    driver.close(ErrorCode::Expired);
    assert_eq!(
        current.try_recv(),
        Ok(SessionEvent::Closed(ErrorCode::Expired))
    );
    assert_eq!(current.try_recv(), Err(TryRecvError::Closed));
    assert_eq!(handle.subscribe().try_recv(), Err(TryRecvError::Closed));
}

#[tokio::test]
async fn ip_backpressure_does_not_block_file_streams() {
    let (handle, mut driver) = MockSession::pair(PEER, SESSION, 1);
    let packet = IpPacket {
        flow_id: FlowId(7),
        class: TrafficClass::Realtime,
        payload: PacketBuffer::from_static(b"payload"),
    };
    handle.try_send_ip(&packet).unwrap();
    assert_eq!(handle.try_send_ip(&packet), Err(ErrorCode::Busy));
    let (opened, mut remote) = tokio::join!(handle.open_stream(StreamPurpose::File), async {
        let request = driver.streams.recv().await.unwrap();
        assert_eq!(request.purpose, StreamPurpose::File);
        let (local, remote) = mock_stream_pair(8);
        assert!(request.reply.send(Ok(local)).is_ok());
        remote
    });
    let mut stream = opened.unwrap();
    stream.write_all(b"file").await.unwrap();
    stream.shutdown().await.unwrap();
    let mut buf = Vec::new();
    remote.read_to_end(&mut buf).await.unwrap();
    assert_eq!(buf, b"file");
    assert_eq!(driver.sent_ip.try_recv().unwrap(), packet);
    handle.try_send_ip(&packet).unwrap();
    drop(driver);
    assert_eq!(handle.try_send_ip(&packet), Err(ErrorCode::NotFound));
    assert!(matches!(
        handle.open_stream(StreamPurpose::Control).await,
        Err(ErrorCode::NotFound)
    ));
}

#[tokio::test]
async fn full_stream_queue_rejection_and_dropped_reply_are_distinct() {
    let (handle, mut driver) = MockSession::pair(PEER, SESSION, 1);
    let (first, second, ()) = tokio::join!(
        biased;
        handle.open_stream(StreamPurpose::TcpSplit),
        handle.open_stream(StreamPurpose::File),
        async {
            let request = driver.streams.try_recv().unwrap();
            assert_eq!(request.purpose, StreamPurpose::TcpSplit);
            assert!(request.reply.send(Err(ErrorCode::Forbidden)).is_ok());
        }
    );
    assert!(matches!(first, Err(ErrorCode::Forbidden)));
    assert!(matches!(second, Err(ErrorCode::Busy)));
    let (cancelled, ()) = tokio::join!(handle.open_stream(StreamPurpose::File), async {
        drop(driver.streams.recv().await.unwrap());
    });
    assert!(matches!(cancelled, Err(ErrorCode::NotFound)));
}

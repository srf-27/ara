use ara_proto::{ErrorCode, PacketBuffer};
use ara_transport::{MockTransport, TransportEvent, TransportKind, mock_stream_pair};
use std::io::ErrorKind;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[test]
fn datagram_backpressure_preserves_the_queued_packet() {
    for kind in [TransportKind::Quic, TransportKind::Tls] {
        let (path, mut driver) = MockTransport::pair(kind, 3, 1);
        assert_eq!(path.kind(), kind);
        let first = PacketBuffer::from_static(b"one");
        let next = PacketBuffer::from_static(b"two");
        path.try_send_datagram(&first).unwrap();
        let error = |packet: &PacketBuffer| path.try_send_datagram(packet).unwrap_err().kind();
        assert_eq!(error(&next), ErrorKind::WouldBlock);
        assert_eq!(
            error(&PacketBuffer::from_static(b"long")),
            ErrorKind::InvalidInput
        );
        assert_eq!(driver.sent.try_recv().unwrap(), first);
        path.try_send_datagram(&next).unwrap();
        assert_eq!(driver.sent.try_recv().unwrap(), next);
        drop(driver);
        assert_eq!(error(&next), ErrorKind::BrokenPipe);
    }
}

#[tokio::test]
async fn ordered_events_and_fin_leave_the_reply_direction_open() {
    let (mut path, driver) = MockTransport::pair(TransportKind::Quic, 1200, 3);
    let (mut peer, incoming) = mock_stream_pair(8);
    let payload = PacketBuffer::from_static(b"data");
    driver
        .events
        .try_send(TransportEvent::Datagram(payload.clone()))
        .unwrap();
    driver
        .events
        .try_send(TransportEvent::IncomingStream(incoming))
        .unwrap();
    driver
        .events
        .try_send(TransportEvent::Closed(ErrorCode::Forbidden))
        .unwrap();
    assert!(matches!(path.next_event().await, Some(TransportEvent::Datagram(p)) if p == payload));
    let Some(TransportEvent::IncomingStream(mut local)) = path.next_event().await else {
        panic!("expected stream");
    };
    peer.write_all(b"request").await.unwrap();
    peer.shutdown().await.unwrap();
    let mut buf = Vec::new();
    local.read_to_end(&mut buf).await.unwrap();
    assert_eq!(buf, b"request");
    local.write_all(b"reply").await.unwrap();
    local.shutdown().await.unwrap();
    buf.clear();
    peer.read_to_end(&mut buf).await.unwrap();
    assert_eq!(buf, b"reply");
    assert!(matches!(
        path.next_event().await,
        Some(TransportEvent::Closed(ErrorCode::Forbidden))
    ));
    assert_eq!(
        path.try_send_datagram(&payload).unwrap_err().kind(),
        ErrorKind::BrokenPipe
    );
    assert!(driver.events.is_closed());
    assert!(path.next_event().await.is_none());
}

#[tokio::test]
async fn dropping_reader_only_breaks_the_peer_writer() {
    let (local, mut peer) = mock_stream_pair(1);
    let (reader, mut writer) = local.into_inner();
    drop(reader);
    assert_eq!(
        peer.write_u8(1).await.unwrap_err().kind(),
        ErrorKind::BrokenPipe
    );
    writer.write_u8(2).await.unwrap();
    assert_eq!(peer.read_u8().await.unwrap(), 2);
}

#[tokio::test]
async fn closed_releases_unreachable_streams_while_the_path_is_retained() {
    for kind in [TransportKind::Quic, TransportKind::Tls] {
        let (mut path, mut driver) = MockTransport::pair(kind, 1, 3);
        let sent = PacketBuffer::from_static(b"x");
        path.try_send_datagram(&sent).unwrap();
        let (mut peer, first) = mock_stream_pair(1);
        let (mut late_peer, late) = mock_stream_pair(1);
        for event in [
            TransportEvent::IncomingStream(first),
            TransportEvent::Closed(ErrorCode::Forbidden),
            TransportEvent::IncomingStream(late),
        ] {
            driver.events.try_send(event).unwrap();
        }

        let Some(TransportEvent::IncomingStream(mut stream)) = path.next_event().await else {
            panic!("expected stream");
        };
        assert!(matches!(
            path.next_event().await,
            Some(TransportEvent::Closed(ErrorCode::Forbidden))
        ));
        assert_eq!(
            late_peer.write_u8(1).await.unwrap_err().kind(),
            ErrorKind::BrokenPipe
        );
        peer.write_u8(2).await.unwrap();
        assert_eq!(stream.read_u8().await.unwrap(), 2);
        assert_eq!(driver.sent.try_recv().unwrap(), sent);
        assert!(path.next_event().await.is_none());
    }
}

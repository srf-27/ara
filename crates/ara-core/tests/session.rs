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

#[tokio::test]
async fn cancelled_mock_open_stream_request_reclaims_late_stream() {
    use std::{
        future::Future,
        io,
        pin::pin,
        task::{Context, Poll, Waker},
    };

    let (handle, mut driver) = MockSession::pair(PEER, SESSION, 2);
    {
        let pending = pin!(handle.open_stream(StreamPurpose::File));
        assert!(matches!(
            pending.poll(&mut Context::from_waker(Waker::noop())),
            Poll::Pending
        ));
    }

    let request = driver.streams.recv().await.unwrap();
    assert_eq!(request.purpose, StreamPurpose::File);
    assert!(request.reply.is_closed());

    let (local, mut remote) = mock_stream_pair(8);
    let returned = request.reply.send(Ok(local));
    assert!(returned.is_err());
    drop(returned);
    assert_eq!(
        remote.write_u8(1).await.unwrap_err().kind(),
        io::ErrorKind::BrokenPipe
    );
}

#[tokio::test]
async fn cancelled_file_quinn_open_stream_skips_or_reclaims_stream_slot() {
    use ara_identity::{BindContext, DeviceKey, SnapshotVerifier};
    use ara_proto::control::{Member, NetworkSnapshot};
    use ara_transport::QuinnSession;
    use quinn::{
        Endpoint,
        crypto::rustls::{QuicClientConfig, QuicServerConfig},
    };
    use rustls::{
        ClientConfig, RootCertStore, ServerConfig, server::WebPkiClientVerifier, version::TLS13,
    };
    use std::{
        num::NonZeroUsize,
        sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
        },
        time::{SystemTime, UNIX_EPOCH},
    };

    let client_key = DeviceKey::generate().unwrap();
    let server_key = DeviceKey::generate().unwrap();
    let authority = DeviceKey::generate().unwrap();
    let (cc, ck) = client_key.tls_identity().unwrap();
    let (sc, sk) = server_key.tls_identity().unwrap();
    let mut client_roots = RootCertStore::empty();
    client_roots.add(sc.clone()).unwrap();
    let mut server_roots = RootCertStore::empty();
    server_roots.add(cc.clone()).unwrap();
    #[expect(deprecated, reason = "the workspace pins rustls to ring")]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let client_tls = ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&TLS13])
        .unwrap()
        .with_root_certificates(client_roots)
        .with_client_auth_cert(vec![cc], ck)
        .unwrap();
    let server_tls = ServerConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&TLS13])
        .unwrap()
        .with_client_cert_verifier(
            WebPkiClientVerifier::builder_with_provider(server_roots.into(), provider)
                .build()
                .unwrap(),
        )
        .with_single_cert(vec![sc], sk)
        .unwrap();
    let mut server_cfg =
        quinn::ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(server_tls).unwrap()));
    let mut transport = quinn::TransportConfig::default();
    transport.max_concurrent_bidi_streams(1u32.into());
    server_cfg.transport_config(Arc::new(transport));
    let client_cfg =
        quinn::ClientConfig::new(Arc::new(QuicClientConfig::try_from(client_tls).unwrap()));

    let addr = "127.0.0.1:0".parse().unwrap();
    let listener = Endpoint::server(server_cfg, addr).unwrap();
    let mut dialer = Endpoint::client(addr).unwrap();
    dialer.set_default_client_config(client_cfg);

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let ctx = BindContext {
        network_id: [1; 16],
        session_id: SESSION,
        path_id: PathId(3),
        generation: 1,
        client: client_key.peer_id(),
        client_epoch: 1,
        server: server_key.peer_id(),
        server_epoch: 1,
    };
    let mut trust = SnapshotVerifier::new(authority.peer_id(), ctx.network_id, 0).unwrap();
    let snapshot = NetworkSnapshot {
        network_id: ctx.network_id.to_vec().into(),
        version: 1,
        expires_at_unix_secs: now + 60,
        members: [ctx.client, ctx.server]
            .iter()
            .enumerate()
            .map(|(i, id)| Member {
                peer_id: id.0.to_vec().into(),
                virtual_ip: vec![10, 0, 0, i as u8 + 1].into(),
                allow_files: true,
            })
            .collect(),
        subnet_cidr: None,
        denied_pairs: Vec::new(),
    };
    trust
        .apply(&authority.sign_snapshot(&snapshot).unwrap(), now)
        .unwrap();

    let (client_bound, server_bound) = tokio::time::timeout(Duration::from_secs(5), async {
        let dial = dialer
            .connect(listener.local_addr().unwrap(), "peer.ara")
            .unwrap();
        let accept = listener.accept().await.unwrap().accept().unwrap();
        let (c, s) = tokio::try_join!(
            QuinnSession::establish(dial),
            QuinnSession::establish(accept)
        )
        .unwrap();
        tokio::try_join!(
            c.authorize(&client_key, ctx, &trust, Duration::from_secs(5)),
            s.authorize(&server_key, ctx, &trust, Duration::from_secs(5))
        )
        .unwrap()
    })
    .await
    .unwrap();

    let allow = Arc::new(AtomicBool::new(true));
    let policy = allow.clone();
    let handle = ara_core::PeerSessionHandle::from_file_quinn(
        Arc::new(client_bound),
        NonZeroUsize::new(2).unwrap(),
        move |_| {
            if policy.load(Ordering::Acquire) {
                Ok(())
            } else {
                Err(ErrorCode::Forbidden)
            }
        },
    );

    tokio::time::timeout(Duration::from_secs(5), async {
        // Occupy the single concurrent bidi stream slot.
        // QUIC only announces a locally opened stream after data or FIN is sent.
        let (mut stream1, mut server_stream1) = tokio::join!(
            async {
                let mut stream = handle.open_stream(StreamPurpose::File).await.unwrap();
                stream.write_all(b"hold").await.unwrap();
                stream.flush().await.unwrap();
                stream
            },
            async { server_bound.accept_stream().await.unwrap() }
        );
        let mut head = [0u8; 4];
        server_stream1.read_exact(&mut head).await.unwrap();
        assert_eq!(&head, b"hold");

        // Queue request #2 while slot 1 is full, then cancel it before freeing slot 1.
        let mut req2 = Box::pin(handle.open_stream(StreamPurpose::File));
        assert!(
            tokio::time::timeout(Duration::from_millis(50), &mut req2)
                .await
                .is_err()
        );
        drop(req2);

        // Also queue an ACL-denied check that must not consume the slot after #1 closes.
        allow.store(false, Ordering::Release);
        let denied_fut = handle.open_stream(StreamPurpose::File);

        // Release stream #1 cleanly on both ends so Quinn grants the next slot.
        stream1.shutdown().await.unwrap();
        server_stream1.shutdown().await.unwrap();
        let mut drain = Vec::new();
        server_stream1.read_to_end(&mut drain).await.unwrap();
        stream1.read_to_end(&mut drain).await.unwrap();
        drop(stream1);
        drop(server_stream1);

        assert_eq!(denied_fut.await.err(), Some(ErrorCode::Forbidden));
        allow.store(true, Ordering::Release);

        // Request #3 must obtain the freed slot and deliver bytes cleanly.
        let ((), received) = tokio::join!(
            async {
                let mut stream3 = handle.open_stream(StreamPurpose::File).await.unwrap();
                stream3.write_all(b"after-cancel").await.unwrap();
                stream3.shutdown().await.unwrap();
            },
            async {
                let mut server_stream3 = server_bound.accept_stream().await.unwrap();
                let mut received = Vec::new();
                server_stream3.read_to_end(&mut received).await.unwrap();
                received
            }
        );
        assert_eq!(received, b"after-cancel");
    })
    .await
    .unwrap();
    server_bound.close(ErrorCode::Unspecified);
    dialer.wait_idle().await;
    listener.wait_idle().await;
}

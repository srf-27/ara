use ara_identity::{BindContext, DeviceKey, SnapshotVerifier};
use ara_proto::{
    ErrorCode, PathId, PeerId, SessionId,
    control::{Member, NetworkSnapshot},
    mux::ALPN_PEER_V2,
};
use ara_transport::{PeerQuinnEndpoint, QuinnSession};
use bytes::Bytes;
use quinn::{
    Endpoint,
    crypto::rustls::{QuicClientConfig, QuicServerConfig},
};
use rustls::{
    ClientConfig, RootCertStore, ServerConfig, server::WebPkiClientVerifier, version::TLS13,
};
use std::{
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[tokio::test]
async fn loopback_quinn_binds_both_roles_to_the_same_exporter() {
    exercise_bound_path(false).await;
}

#[tokio::test]
async fn session_bind_makes_progress_with_small_stream_credit() {
    exercise_bound_path(true).await;
}

fn endpoints(client: &DeviceKey, server: &DeviceKey, small_credit: bool) -> (Endpoint, Endpoint) {
    let (cc, ck) = client.tls_identity().unwrap();
    let (sc, sk) = server.tls_identity().unwrap();
    let mut client_roots = RootCertStore::empty();
    client_roots.add(sc.clone()).unwrap();
    let mut server_roots = RootCertStore::empty();
    server_roots.add(cc.clone()).unwrap();
    #[expect(deprecated, reason = "the workspace pins rustls to ring")]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let client_config = ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&TLS13])
        .unwrap()
        .with_root_certificates(client_roots)
        .with_client_auth_cert(vec![cc], ck)
        .unwrap();
    let server_config = ServerConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&TLS13])
        .unwrap()
        .with_client_cert_verifier(
            WebPkiClientVerifier::builder_with_provider(server_roots.into(), provider)
                .build()
                .unwrap(),
        )
        .with_single_cert(vec![sc], sk)
        .unwrap();
    let addr = "127.0.0.1:0".parse().unwrap();
    let mut server_config = quinn::ServerConfig::with_crypto(Arc::new(
        QuicServerConfig::try_from(server_config).unwrap(),
    ));
    let mut client_config =
        quinn::ClientConfig::new(Arc::new(QuicClientConfig::try_from(client_config).unwrap()));
    if small_credit {
        let mut transport = quinn::TransportConfig::default();
        transport
            .stream_receive_window(32u32.into())
            .send_window(32);
        let transport = Arc::new(transport);
        server_config.transport_config(transport.clone());
        client_config.transport_config(transport);
    }
    let listener = Endpoint::server(server_config, addr).unwrap();
    let mut dialer = Endpoint::client(addr).unwrap();
    dialer.set_default_client_config(client_config);
    (dialer, listener)
}

fn membership(
    client: &DeviceKey,
    server: &DeviceKey,
) -> (BindContext, SnapshotVerifier, u64, PeerId) {
    let context = BindContext {
        network_id: [1; 16],
        session_id: SessionId([2; 16]),
        path_id: PathId(3),
        generation: 4,
        client: client.peer_id(),
        client_epoch: 5,
        server: server.peer_id(),
        server_epoch: 6,
    };
    let authority = DeviceKey::generate().unwrap();
    let mut trust = SnapshotVerifier::new(authority.peer_id(), context.network_id, 0).unwrap();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let snapshot = NetworkSnapshot {
        network_id: context.network_id.to_vec().into(),
        version: 1,
        expires_at_unix_secs: now + 60,
        members: [context.client, context.server]
            .iter()
            .enumerate()
            .map(|(i, id)| Member {
                peer_id: id.0.to_vec().into(),
                virtual_ip: vec![10, 0, 0, i as u8 + 1].into(),
                allow_files: false,
            })
            .collect(),
    };
    trust
        .apply(&authority.sign_snapshot(&snapshot).unwrap(), now)
        .unwrap();
    (context, trust, now, authority.peer_id())
}

#[tokio::test]
async fn malformed_bind_streams_close_the_connection() {
    let client = DeviceKey::generate().unwrap();
    let server = DeviceKey::generate().unwrap();
    let (dialer, listener) = endpoints(&client, &server, false);
    let (context, trust, _, _) = membership(&client, &server);
    let timeout = Duration::from_secs(5);
    for (declared, wire_len) in [
        (153u32, 3),
        (0, 4),
        (65537, 4),
        (153, 156),
        (153, 158),
        (154, 157),
    ] {
        tokio::time::timeout(timeout, async {
            let dial = dialer
                .connect(listener.local_addr().unwrap(), "peer.ara")
                .unwrap();
            let accept = listener.accept().await.unwrap().accept().unwrap();
            let (session, raw) = tokio::try_join!(QuinnSession::establish(dial), accept).unwrap();
            let peer = async {
                let (mut tx, mut rx) = raw.accept_bi().await.unwrap();
                let mut frame = rx.read_to_end(157).await.unwrap();
                assert_eq!(frame.len(), 157);
                assert_eq!(&frame[..10], &[0, 0, 0, 153, 10, 150, 1, 10, 129, 1]);
                frame[..4].copy_from_slice(&declared.to_be_bytes());
                frame.resize(wire_len, 0);
                tx.write_all(&frame).await.unwrap();
                tx.finish().unwrap();
                assert!(matches!(
                    raw.closed().await,
                    quinn::ConnectionError::ApplicationClosed(close) if close.reason == b"session bind rejected"[..]
                ));
            };
            let (result, ()) =
                tokio::join!(session.authorize(&client, context, &trust, timeout), peer);
            assert!(matches!(result, Err(ErrorCode::InvalidLength)));
        })
        .await
        .unwrap();
    }
}

async fn exercise_bound_path(small_credit: bool) {
    let client = DeviceKey::generate().unwrap();
    let server = DeviceKey::generate().unwrap();
    let (dialer, listener) = endpoints(&client, &server, small_credit);
    let dial = dialer
        .connect(listener.local_addr().unwrap(), "peer.ara")
        .unwrap();
    let (c, s) = tokio::time::timeout(Duration::from_secs(5), async {
        let accept = listener.accept().await.unwrap().accept().unwrap();
        tokio::try_join!(
            QuinnSession::establish(dial),
            QuinnSession::establish(accept)
        )
    })
    .await
    .unwrap()
    .unwrap();
    let (context, trust, now, authority) = membership(&client, &server);
    let wrong_peer = BindContext {
        server: authority,
        ..context
    };
    assert!(matches!(
        client.bind(&c, wrong_peer),
        Err(ErrorCode::Unauthenticated)
    ));
    let request = client.bind(&c, context).unwrap();
    let reply = server.bind(&s, context).unwrap();
    let message = request.message();
    assert_eq!(
        request
            .verify(&reply.message(), &trust, now)
            .unwrap()
            .peer_id(),
        context.server
    );
    assert_eq!(
        reply.verify(&message, &trust, now).unwrap().peer_id(),
        context.client
    );

    let (c, s) = tokio::try_join!(
        c.authorize(&client, context, &trust, Duration::from_secs(5)),
        s.authorize(&server, context, &trust, Duration::from_secs(5)),
    )
    .unwrap();
    assert_eq!(c.peer().peer_id(), context.server);
    assert_eq!(s.peer().peer_id(), context.client);

    tokio::time::timeout(Duration::from_secs(5), async {
        c.send_datagram(Bytes::from_static(b"overlay"))
            .await
            .unwrap();
        assert_eq!(s.read_datagram().await.unwrap(), b"overlay".as_slice());

        let initiated = async {
            let mut stream = c.open_stream().await.unwrap();
            stream.write_all(b"request").await.unwrap();
            stream.shutdown().await.unwrap();
            let mut reply = Vec::new();
            stream.read_to_end(&mut reply).await.unwrap();
            assert_eq!(reply, b"reply");
        };
        let accepted = async {
            let mut stream = s.accept_stream().await.unwrap();
            let mut request = Vec::new();
            stream.read_to_end(&mut request).await.unwrap();
            assert_eq!(request, b"request");
            stream.write_all(b"reply").await.unwrap();
            stream.shutdown().await.unwrap();
        };
        tokio::join!(initiated, accepted);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn peer_quinn_endpoint_negotiates_alpn_and_exposes_stats() {
    let client = DeviceKey::generate().unwrap();
    let server = DeviceKey::generate().unwrap();
    let (cc, ck) = client.tls_identity().unwrap();
    let (sc, sk) = server.tls_identity().unwrap();
    let mut client_roots = RootCertStore::empty();
    client_roots.add(sc.clone()).unwrap();
    let mut server_roots = RootCertStore::empty();
    server_roots.add(cc.clone()).unwrap();
    #[expect(deprecated, reason = "the workspace pins rustls to ring")]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut client_tls = ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&TLS13])
        .unwrap()
        .with_root_certificates(client_roots)
        .with_client_auth_cert(vec![cc], ck)
        .unwrap();
    client_tls.alpn_protocols = vec![ALPN_PEER_V2.to_vec()];
    let mut server_tls = ServerConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&TLS13])
        .unwrap()
        .with_client_cert_verifier(
            WebPkiClientVerifier::builder_with_provider(server_roots.into(), provider)
                .build()
                .unwrap(),
        )
        .with_single_cert(vec![sc], sk)
        .unwrap();
    server_tls.alpn_protocols = vec![ALPN_PEER_V2.to_vec()];

    let addr = "127.0.0.1:0".parse().unwrap();
    let server_ep = PeerQuinnEndpoint::server(
        addr,
        quinn::ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(server_tls).unwrap())),
    )
    .unwrap();
    let client_ep = PeerQuinnEndpoint::client(
        addr,
        quinn::ClientConfig::new(Arc::new(QuicClientConfig::try_from(client_tls).unwrap())),
    )
    .unwrap();
    let (context, trust, _, _) = membership(&client, &server);
    let timeout = Duration::from_secs(5);
    let (cs, ss) = tokio::try_join!(
        client_ep.connect(server_ep.local_addr().unwrap(), timeout),
        server_ep.accept(timeout),
    )
    .unwrap();
    let (c, s) = tokio::try_join!(
        cs.authorize(&client, context, &trust, timeout),
        ss.authorize(&server, context, &trust, timeout),
    )
    .unwrap();
    assert_eq!(c.require_alpn(ALPN_PEER_V2), Ok(()));
    assert_eq!(s.require_alpn(ALPN_PEER_V2), Ok(()));
    assert_eq!(
        c.require_alpn(b"ara-peer/1"),
        Err(ErrorCode::UnsupportedVersion)
    );
    assert_eq!(
        c.try_send_datagram(Bytes::from(vec![0u8; 64 * 1024])),
        Err(ErrorCode::InvalidLength)
    );
    let stats = c.stats_snapshot();
    assert!(stats.cwnd > 0);
    assert!(c.remote_address().is_ipv4());
    let _ = c.rtt();
    c.close(ErrorCode::NotFound);
    s.close(ErrorCode::NotFound);
    client_ep.close(ErrorCode::NotFound);
    server_ep.close(ErrorCode::NotFound);
}

#[tokio::test]
async fn try_send_datagram_returns_busy_without_evicting_queued_packet() {
    let client = DeviceKey::generate().unwrap();
    let server = DeviceKey::generate().unwrap();
    let (cc, ck) = client.tls_identity().unwrap();
    let (sc, sk) = server.tls_identity().unwrap();
    let mut client_roots = RootCertStore::empty();
    client_roots.add(sc.clone()).unwrap();
    let mut server_roots = RootCertStore::empty();
    server_roots.add(cc.clone()).unwrap();
    #[expect(deprecated, reason = "the workspace pins rustls to ring")]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut client_tls = ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&TLS13])
        .unwrap()
        .with_root_certificates(client_roots)
        .with_client_auth_cert(vec![cc], ck)
        .unwrap();
    client_tls.alpn_protocols = vec![ALPN_PEER_V2.to_vec()];
    let mut server_tls = ServerConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&TLS13])
        .unwrap()
        .with_client_cert_verifier(
            WebPkiClientVerifier::builder_with_provider(server_roots.into(), provider)
                .build()
                .unwrap(),
        )
        .with_single_cert(vec![sc], sk)
        .unwrap();
    server_tls.alpn_protocols = vec![ALPN_PEER_V2.to_vec()];

    let mut transport = quinn::TransportConfig::default();
    // Each queued Bytes header adds size_of::<Datagram>() (32 B on 64-bit): 40 B fits once, not twice.
    transport.datagram_send_buffer_size(96);
    let mut client_cfg =
        quinn::ClientConfig::new(Arc::new(QuicClientConfig::try_from(client_tls).unwrap()));
    client_cfg.transport_config(Arc::new(transport));

    let addr = "127.0.0.1:0".parse().unwrap();
    let server_ep = PeerQuinnEndpoint::server(
        addr,
        quinn::ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(server_tls).unwrap())),
    )
    .unwrap();
    let client_ep = PeerQuinnEndpoint::client(addr, client_cfg).unwrap();
    let (context, trust, _, _) = membership(&client, &server);
    let timeout = Duration::from_secs(5);
    let (cs, ss) = tokio::try_join!(
        client_ep.connect(server_ep.local_addr().unwrap(), timeout),
        server_ep.accept(timeout),
    )
    .unwrap();
    let (c, s) = tokio::try_join!(
        cs.authorize(&client, context, &trust, timeout),
        ss.authorize(&server, context, &trust, timeout),
    )
    .unwrap();

    let first = Bytes::from(vec![0x11u8; 40]);
    let second = Bytes::from(vec![0x22u8; 40]);
    assert_eq!(c.try_send_datagram(first.clone()), Ok(()));
    assert_eq!(c.try_send_datagram(second), Err(ErrorCode::Busy));

    let received = tokio::time::timeout(timeout, s.read_datagram())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(received, first);

    c.close(ErrorCode::NotFound);
    s.close(ErrorCode::NotFound);
    client_ep.close(ErrorCode::NotFound);
    server_ep.close(ErrorCode::NotFound);
}

use ara_identity::{BindContext, DeviceKey, SnapshotVerifier};
use ara_proto::{
    ErrorCode, PathId, SessionId,
    control::{Member, NetworkSnapshot},
};
use ara_transport::QuinnSession;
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

async fn exercise_bound_path(small_credit: bool) {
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
    let dialer = Endpoint::client(addr).unwrap();
    let dial = dialer
        .connect_with(client_config, listener.local_addr().unwrap(), "peer.ara")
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
    let wrong_peer = BindContext {
        server: authority.peer_id(),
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

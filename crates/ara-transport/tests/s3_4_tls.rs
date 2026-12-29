//! S3-4A integration tests for authenticated TR (`ara-tr/2`) and TB (`ara-tb/2`) TCP/TLS 443 fallback.

use std::{
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use ara_identity::{BindContext, DeviceKey, SnapshotVerifier};
use ara_proto::{
    ErrorCode, FlowId, Message as _, OverlayHeader, PathId, SessionId, TrafficClass,
    control::{Control, ControlMessage, Member, NetworkSnapshot},
    mux::{ALPN_TB_V2, ALPN_TR_V2, ControlRecord},
};
use ara_transport::{
    BoundTbSession, BoundTrSession, TB_APP_INBOUND_LIMIT, TB_PROTOCOL_MAX_STREAMS,
};
use bytes::Bytes;
use rustls::{
    ClientConfig, RootCertStore, ServerConfig, pki_types::ServerName, server::WebPkiClientVerifier,
    version::TLS13,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};
use tokio_rustls::{TlsAcceptor, TlsConnector, TlsStream};

fn build_tls_configs(
    client: &DeviceKey,
    server: &DeviceKey,
    client_alpn: &[u8],
    server_alpn: &[u8],
) -> (Arc<ClientConfig>, Arc<ServerConfig>) {
    let (cc, ck) = client.tls_identity().unwrap();
    let (sc, sk) = server.tls_identity().unwrap();
    let mut c_roots = RootCertStore::empty();
    c_roots.add(sc.clone()).unwrap();
    let mut s_roots = RootCertStore::empty();
    s_roots.add(cc.clone()).unwrap();
    #[expect(deprecated, reason = "workspace pins rustls to ring")]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut c_cfg = ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&TLS13])
        .unwrap()
        .with_root_certificates(c_roots)
        .with_client_auth_cert(vec![cc], ck)
        .unwrap();
    c_cfg.alpn_protocols = vec![client_alpn.to_vec()];
    let mut s_cfg = ServerConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&TLS13])
        .unwrap()
        .with_client_cert_verifier(
            WebPkiClientVerifier::builder_with_provider(s_roots.into(), provider)
                .build()
                .unwrap(),
        )
        .with_single_cert(vec![sc], sk)
        .unwrap();
    s_cfg.alpn_protocols = vec![server_alpn.to_vec()];
    (Arc::new(c_cfg), Arc::new(s_cfg))
}

fn membership(client: &DeviceKey, server: &DeviceKey) -> (BindContext, SnapshotVerifier) {
    let context = BindContext {
        network_id: [0x11; 16],
        session_id: SessionId([0x22; 16]),
        path_id: PathId(7),
        generation: 1,
        client: client.peer_id(),
        client_epoch: 1,
        server: server.peer_id(),
        server_epoch: 1,
    };
    let authority = DeviceKey::generate().unwrap();
    let mut trust = SnapshotVerifier::new(authority.peer_id(), context.network_id, 0).unwrap();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let snap = NetworkSnapshot {
        network_id: context.network_id.to_vec().into(),
        version: 1,
        expires_at_unix_secs: now + 60,
        members: [context.client, context.server]
            .iter()
            .enumerate()
            .map(|(i, id)| Member {
                peer_id: id.0.to_vec().into(),
                virtual_ip: vec![10, 50, 0, i as u8 + 1].into(),
                allow_files: true,
            })
            .collect(),
        subnet_cidr: None,
        denied_pairs: Vec::new(),
    };
    trust
        .apply(&authority.sign_snapshot(&snap).unwrap(), now)
        .unwrap();
    (context, trust)
}

async fn connect_tls_pair(
    c_cfg: Arc<ClientConfig>,
    s_cfg: Arc<ServerConfig>,
) -> (TlsStream<TcpStream>, TlsStream<TcpStream>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let connector = TlsConnector::from(c_cfg);
    let acceptor = TlsAcceptor::from(s_cfg);
    let server_name = ServerName::try_from("peer.ara").unwrap();
    let (c_res, s_res) = tokio::try_join!(
        async {
            let tcp = TcpStream::connect(addr).await?;
            connector.connect(server_name, tcp).await
        },
        async {
            let (tcp, _) = listener.accept().await?;
            acceptor.accept(tcp).await
        },
    )
    .unwrap();
    (TlsStream::Client(c_res), TlsStream::Server(s_res))
}

#[tokio::test]
async fn tr_v2_bind_preserves_trailing_bytes_and_carries_tr_overlay() {
    let client = DeviceKey::generate().unwrap();
    let server = DeviceKey::generate().unwrap();
    let (c_cfg, s_cfg) = build_tls_configs(&client, &server, ALPN_TR_V2, ALPN_TR_V2);
    let (mut c_tls, s_tls) = connect_tls_pair(c_cfg, s_cfg).await;
    let (ctx, trust) = membership(&client, &server);
    let timeout = Duration::from_secs(5);

    // Client pipelines SessionBind + Probe(150) + TrOverlay back-to-back without EOF!
    let binding = match &c_tls {
        TlsStream::Client(c) => client.bind(c.get_ref().1, ctx).unwrap(),
        _ => unreachable!(),
    };
    let bind_msg = ControlMessage {
        body: Some(Control::SessionBind(binding.message())),
    }
    .encode_to_vec();
    let mut overlay = OverlayHeader {
        class: TrafficClass::Realtime,
        fragmented: false,
        body_len: 4,
        flow_id: FlowId(9),
        sequence: 1,
    }
    .encode()
    .unwrap()
    .to_vec();
    overlay.extend_from_slice(&[0xca, 0xfe, 0xba, 0xbe]);
    let tr_overlay = ControlRecord::TrOverlay(Bytes::from(overlay));

    let client_side = async {
        c_tls
            .write_all(&(bind_msg.len() as u32).to_be_bytes())
            .await
            .unwrap();
        c_tls.write_all(&bind_msg).await.unwrap();
        c_tls
            .write_all(&ControlRecord::Probe(150).encode_record().unwrap())
            .await
            .unwrap();
        c_tls
            .write_all(&tr_overlay.encode_record().unwrap())
            .await
            .unwrap();
        c_tls.flush().await.unwrap();
        // Read server SessionBind response.
        let mut prefix = [0u8; 4];
        c_tls.read_exact(&mut prefix).await.unwrap();
        let len = u32::from_be_bytes(prefix) as usize;
        let mut frame = vec![0u8; len];
        c_tls.read_exact(&mut frame).await.unwrap();
        let Control::SessionBind(reply) = ControlMessage::decode_frame(frame.into()).unwrap()
        else {
            panic!("expected SessionBind");
        };
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        assert_eq!(
            binding.verify(&reply, &trust, now).unwrap().peer_id(),
            server.peer_id()
        );
        // Server echoes a ProbeAck sent via BoundTrSession::send_record.
        let mut prefix = [0u8; 4];
        c_tls.read_exact(&mut prefix).await.unwrap();
        let len = u32::from_be_bytes(prefix) as usize;
        let mut body = vec![0u8; len];
        c_tls.read_exact(&mut body).await.unwrap();
        assert_eq!(
            ControlRecord::decode_record_body(&body, true),
            Ok(ControlRecord::ProbeAck(150))
        );
        c_tls.shutdown().await.unwrap();
    };
    let server_side = async {
        let mut tr = BoundTrSession::authorize(s_tls, &server, ctx, &trust, timeout)
            .await
            .unwrap();
        assert_eq!(tr.peer().peer_id(), client.peer_id());
        assert_eq!(tr.recv_record().await, Ok(ControlRecord::Probe(150)));
        assert_eq!(tr.recv_record().await, Ok(tr_overlay.clone()));
        tr.send_record(&ControlRecord::ProbeAck(150)).await.unwrap();
        tr.shutdown().await;
    };
    tokio::join!(client_side, server_side);

    // Reject zero-length and >65536-byte control record headers before body allocation.
    for bad_prefix in [0u32.to_be_bytes(), 65_537u32.to_be_bytes()] {
        let (c_cfg_r, s_cfg_r) = build_tls_configs(&client, &server, ALPN_TR_V2, ALPN_TR_V2);
        let (c_r, s_r) = connect_tls_pair(c_cfg_r, s_cfg_r).await;
        let (mut c_tr, mut s_tr) = tokio::try_join!(
            BoundTrSession::authorize(c_r, &client, ctx, &trust, timeout),
            BoundTrSession::authorize(s_r, &server, ctx, &trust, timeout),
        )
        .unwrap();
        // Verify raw bad prefix over a direct TLS pair in the same test helper.
        c_tr.shutdown().await;
        assert_eq!(s_tr.recv_record().await, Err(ErrorCode::InvalidLength));
        s_tr.shutdown().await;

        let (c_cfg_p, s_cfg_p) = build_tls_configs(&client, &server, ALPN_TR_V2, ALPN_TR_V2);
        let (mut c_p, s_p) = connect_tls_pair(c_cfg_p, s_cfg_p).await;
        let binding = match &c_p {
            TlsStream::Client(c) => client.bind(c.get_ref().1, ctx).unwrap(),
            _ => unreachable!(),
        };
        let bind_msg = ControlMessage {
            body: Some(Control::SessionBind(binding.message())),
        }
        .encode_to_vec();
        let client_bad = async {
            c_p.write_all(&(bind_msg.len() as u32).to_be_bytes())
                .await
                .unwrap();
            c_p.write_all(&bind_msg).await.unwrap();
            c_p.write_all(&bad_prefix).await.unwrap();
            c_p.flush().await.unwrap();
            let mut pfx = [0u8; 4];
            c_p.read_exact(&mut pfx).await.unwrap();
            let n = u32::from_be_bytes(pfx) as usize;
            let mut frame = vec![0u8; n];
            c_p.read_exact(&mut frame).await.unwrap();
            c_p.shutdown().await.unwrap();
        };
        let server_bad = async {
            let mut tr = BoundTrSession::authorize(s_p, &server, ctx, &trust, timeout)
                .await
                .unwrap();
            assert_eq!(tr.recv_record().await, Err(ErrorCode::InvalidLength));
            tr.shutdown().await;
        };
        tokio::join!(client_bad, server_bad);
    }

    // ALPN mismatch must fail closed with UnsupportedVersion (never fall back).
    let (c_cfg_bad, s_cfg_bad) = build_tls_configs(&client, &server, ALPN_TB_V2, ALPN_TB_V2);
    let (c_bad, s_bad) = connect_tls_pair(c_cfg_bad, s_cfg_bad).await;
    let (res_c, res_s) = tokio::join!(
        BoundTrSession::authorize(c_bad, &client, ctx, &trust, timeout),
        BoundTrSession::authorize(s_bad, &server, ctx, &trust, timeout),
    );
    assert!(matches!(res_c, Err(ErrorCode::UnsupportedVersion)));
    assert!(matches!(res_s, Err(ErrorCode::UnsupportedVersion)));
}

#[tokio::test]
async fn tb_v2_enforces_protocol_32_and_app_24_caps_without_killing_connection() {
    let client = DeviceKey::generate().unwrap();
    let server = DeviceKey::generate().unwrap();
    let (c_cfg, s_cfg) = build_tls_configs(&client, &server, ALPN_TB_V2, ALPN_TB_V2);
    let (c_tls, s_tls) = connect_tls_pair(c_cfg, s_cfg).await;
    let (ctx, trust) = membership(&client, &server);
    let timeout = Duration::from_secs(5);

    let (client_tb, mut server_tb) = tokio::try_join!(
        BoundTbSession::authorize(c_tls, &client, ctx, &trust, timeout),
        BoundTbSession::authorize(s_tls, &server, ctx, &trust, timeout),
    )
    .unwrap();
    assert_eq!(
        client_tb.available_protocol_permits(),
        TB_PROTOCOL_MAX_STREAMS
    );
    assert_eq!(server_tb.available_inbound_permits(), TB_APP_INBOUND_LIMIT);

    // Open 24 live streams accepted by server app cap.
    let mut c_streams = Vec::with_capacity(TB_APP_INBOUND_LIMIT);
    let mut s_streams = Vec::with_capacity(TB_APP_INBOUND_LIMIT);
    for i in 0..TB_APP_INBOUND_LIMIT {
        let mut cs = client_tb.open_stream(timeout).await.unwrap();
        cs.write_all(&[i as u8, 0xaa]).await.unwrap();
        cs.flush().await.unwrap();
        let mut ss = tokio::time::timeout(timeout, server_tb.accept_stream())
            .await
            .unwrap()
            .unwrap();
        let mut buf = [0u8; 2];
        ss.read_exact(&mut buf).await.unwrap();
        assert_eq!(buf, [i as u8, 0xaa]);
        c_streams.push(cs);
        s_streams.push(ss);
    }
    assert_eq!(server_tb.available_inbound_permits(), 0);
    assert_eq!(client_tb.available_protocol_permits(), 8);

    // 25th inbound stream is RST-dropped by server app cap without killing the 24 live streams.
    let mut extra_25 = client_tb.open_stream(timeout).await.unwrap();
    extra_25.write_all(b"x").await.unwrap();
    extra_25.flush().await.unwrap();
    let mut probe = [0u8; 1];
    let res_25 = tokio::time::timeout(Duration::from_secs(2), extra_25.read(&mut probe)).await;
    assert!(
        matches!(res_25, Ok(Ok(0)) | Ok(Err(_))),
        "25th inbound stream should be reset/closed by app cap, got {res_25:?}"
    );
    drop(extra_25);

    // Existing stream 0 still transfers cleanly with independent half-close!
    c_streams[0].write_all(b"ping").await.unwrap();
    c_streams[0].shutdown().await.unwrap();
    let mut req = Vec::new();
    s_streams[0].read_to_end(&mut req).await.unwrap();
    assert_eq!(req, b"ping");
    s_streams[0].write_all(b"pong").await.unwrap();
    s_streams[0].shutdown().await.unwrap();
    let mut resp = Vec::new();
    c_streams[0].read_to_end(&mut resp).await.unwrap();
    assert_eq!(resp, b"pong");

    // Exhaust client protocol permits (fill remaining streams up to 32); 33rd open returns Expired cleanly.
    let mut held = Vec::new();
    while client_tb.available_protocol_permits() > 0 {
        held.push(client_tb.open_stream(timeout).await.unwrap());
    }
    assert_eq!(
        client_tb.open_stream(Duration::from_millis(80)).await.err(),
        Some(ErrorCode::Expired)
    );

    // Release one stream pair and verify permits recover for a fresh stream.
    drop(c_streams.pop());
    drop(s_streams.pop());
    drop(held.pop());
    let mut fresh = client_tb.open_stream(timeout).await.unwrap();
    fresh.write_all(b"ok").await.unwrap();
    fresh.shutdown().await.unwrap();
    let mut srv_fresh = tokio::time::timeout(timeout, server_tb.accept_stream())
        .await
        .unwrap()
        .unwrap();
    let mut ok = Vec::new();
    srv_fresh.read_to_end(&mut ok).await.unwrap();
    assert_eq!(ok, b"ok");

    client_tb.close();
    server_tb.close();
}

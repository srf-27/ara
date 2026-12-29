//! S3-1 end-to-end production-mux loopback test over real `PeerQuinnEndpoint` + `ALPN_PEER_V2`.

use std::{
    sync::Arc,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use ara_core::{
    fragment::{ReassemblyTable, encode_overlay},
    path_probe::AckOutcome,
    session_v2::{
        DialRound, EpochPair, FailoverAction, LogicalSessionState, PathIdAllocator, RoundState,
        authorize_v2_path, read_control_record, read_stream_header, write_control_record,
        write_control_stream_header,
    },
};
use ara_identity::{BindContext, DeviceKey, SnapshotVerifier};
use ara_proto::{
    ErrorCode, FlowId, IpPacket, PathId, SessionId, TrafficClass,
    control::{Member, NetworkSnapshot},
    mux::{ALPN_PEER_V2, CandidateKey, ControlRecord, PathPurpose, StreamHeader},
};
use ara_transport::{BoundQuinnSession, PeerQuinnEndpoint};
use bytes::Bytes;
use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use rustls::{
    ClientConfig, RootCertStore, ServerConfig, server::WebPkiClientVerifier, version::TLS13,
};

fn build_v2_endpoint(local: &DeviceKey, peer: &DeviceKey) -> PeerQuinnEndpoint {
    let (lc, lk) = local.tls_identity().unwrap();
    let (pc, _) = peer.tls_identity().unwrap();
    let mut roots = RootCertStore::empty();
    roots.add(pc).unwrap();
    #[expect(deprecated, reason = "workspace pins rustls to ring")]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut client_tls = ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&TLS13])
        .unwrap()
        .with_root_certificates(roots.clone())
        .with_client_auth_cert(vec![lc.clone()], lk.clone_key())
        .unwrap();
    client_tls.alpn_protocols = vec![ALPN_PEER_V2.to_vec()];
    let mut server_tls = ServerConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&TLS13])
        .unwrap()
        .with_client_cert_verifier(
            WebPkiClientVerifier::builder_with_provider(roots.into(), provider)
                .build()
                .unwrap(),
        )
        .with_single_cert(vec![lc], lk)
        .unwrap();
    server_tls.alpn_protocols = vec![ALPN_PEER_V2.to_vec()];
    let addr = "127.0.0.1:0".parse().unwrap();
    PeerQuinnEndpoint::dual(
        addr,
        quinn::ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(server_tls).unwrap())),
        quinn::ClientConfig::new(Arc::new(QuicClientConfig::try_from(client_tls).unwrap())),
    )
    .unwrap()
}

fn make_trust(a: &DeviceKey, b: &DeviceKey, net: [u8; 16]) -> SnapshotVerifier {
    let authority = DeviceKey::generate().unwrap();
    let mut trust = SnapshotVerifier::new(authority.peer_id(), net, 0).unwrap();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let snap = NetworkSnapshot {
        network_id: net.to_vec().into(),
        version: 1,
        expires_at_unix_secs: now + 60,
        members: [a.peer_id(), b.peer_id()]
            .iter()
            .enumerate()
            .map(|(i, id)| Member {
                peer_id: id.0.to_vec().into(),
                virtual_ip: vec![10, 42, 0, i as u8 + 1].into(),
                allow_files: true,
            })
            .collect(),
        subnet_cidr: None,
        denied_pairs: Vec::new(),
    };
    trust
        .apply(&authority.sign_snapshot(&snap).unwrap(), now)
        .unwrap();
    trust
}

async fn bind_pair(
    client_ep: &PeerQuinnEndpoint,
    server_ep: &PeerQuinnEndpoint,
    client_key: &DeviceKey,
    server_key: &DeviceKey,
    trust: &SnapshotVerifier,
    context: BindContext,
) -> (BoundQuinnSession, BoundQuinnSession) {
    let timeout = Duration::from_secs(5);
    let (cs, ss) = tokio::try_join!(
        client_ep.connect(server_ep.local_addr().unwrap(), timeout),
        server_ep.accept(timeout),
    )
    .unwrap();
    let (c, s) = tokio::try_join!(
        authorize_v2_path(cs, client_key, context, trust, ALPN_PEER_V2, timeout),
        authorize_v2_path(ss, server_key, context, trust, ALPN_PEER_V2, timeout),
    )
    .unwrap();
    (c, s)
}

#[tokio::test]
async fn s3_1_v2_mux_probe_arbitration_hot_failover_and_reassembly() {
    let key_a = DeviceKey::from_seed(&[0x11; 32]);
    let key_b = DeviceKey::from_seed(&[0x22; 32]);
    let (small, large) = if key_a.peer_id().0 < key_b.peer_id().0 {
        (&key_a, &key_b)
    } else {
        (&key_b, &key_a)
    };
    let net = [0xaa; 16];
    let sid = SessionId([0xbb; 16]);
    let epochs = EpochPair {
        local: 1,
        remote: 1,
    };
    let trust = make_trust(small, large, net);

    let ep_small = build_v2_endpoint(small, large);
    let ep_large = build_v2_endpoint(large, small);

    let mut alloc_small = PathIdAllocator::new(small.peer_id(), large.peer_id()).unwrap();
    let p_primary = alloc_small.next_id().unwrap();
    let p_standby = alloc_small.next_id().unwrap();
    assert_eq!((p_primary, p_standby), (PathId(1), PathId(3)));

    let ctx_primary = BindContext {
        network_id: net,
        session_id: sid,
        path_id: p_primary,
        generation: 1,
        client: small.peer_id(),
        client_epoch: 1,
        server: large.peer_id(),
        server_epoch: 1,
    };
    let ctx_standby = BindContext {
        path_id: p_standby,
        ..ctx_primary
    };

    let (c1, s1) = bind_pair(&ep_small, &ep_large, small, large, &trust, ctx_primary).await;
    let (c2, s2) = bind_pair(&ep_small, &ep_large, small, large, &trust, ctx_standby).await;

    let mut sess = LogicalSessionState::new(1, epochs);
    let inst1 = sess
        .register_path(p_primary, PathPurpose::Primary, epochs, 1140, 1140)
        .unwrap();
    let inst2 = sess
        .register_path(p_standby, PathPurpose::Standby, epochs, 1140, 1140)
        .unwrap();
    let t0 = Instant::now();
    sess.mark_ready(inst1, t0).unwrap();
    sess.mark_ready(inst2, t0).unwrap();

    // Open v2 control stream on standby; Quinn sends STREAM only once the first byte is written.
    let (mut c_ctrl, mut s_ctrl) = tokio::time::timeout(Duration::from_secs(5), async {
        let open = async {
            let mut tx = c2.open_stream().await?;
            write_control_stream_header(&mut tx)
                .await
                .map_err(|_| quinn::ConnectionError::LocallyClosed)?;
            Ok::<_, quinn::ConnectionError>(tx)
        };
        tokio::try_join!(open, s2.accept_stream())
    })
    .await
    .unwrap()
    .unwrap();
    assert_eq!(
        read_stream_header(&mut s_ctrl).await,
        Ok(StreamHeader::Control)
    );

    for _ in 0..2 {
        let now = Instant::now();
        let (pid, _) = sess
            .path_mut(inst2)
            .unwrap()
            .probe
            .on_send_probe(now)
            .unwrap();
        write_control_record(&mut c_ctrl, &ControlRecord::Probe(pid))
            .await
            .unwrap();
        assert_eq!(
            read_control_record(&mut s_ctrl, false).await,
            Ok(ControlRecord::Probe(pid))
        );
        write_control_record(&mut s_ctrl, &ControlRecord::ProbeAck(pid))
            .await
            .unwrap();
        assert_eq!(
            read_control_record(&mut c_ctrl, false).await,
            Ok(ControlRecord::ProbeAck(pid))
        );
        assert_eq!(
            sess.path_mut(inst2)
                .unwrap()
                .probe
                .on_ack(pid, Instant::now()),
            AckOutcome::Timely
        );
    }

    // Crossed-dial arbitration over the v2 control stream.
    let k1 = CandidateKey {
        initiator: small.peer_id(),
        path_id: p_primary,
    };
    let k3 = CandidateKey {
        initiator: small.peer_id(),
        path_id: p_standby,
    };
    let mut round_small = DialRound::new(1, PathPurpose::Standby, vec![k3, k1]).unwrap();
    let mut round_large = DialRound::new(1, PathPurpose::Standby, vec![k3]).unwrap();
    write_control_record(&mut c_ctrl, &round_small.local_record())
        .await
        .unwrap();
    write_control_record(&mut s_ctrl, &round_large.local_record())
        .await
        .unwrap();
    let ControlRecord::Candidates {
        round,
        purpose,
        items,
    } = read_control_record(&mut s_ctrl, false).await.unwrap()
    else {
        panic!("expected Candidates");
    };
    round_large
        .apply_remote_candidates(round, purpose, items)
        .unwrap();
    let ControlRecord::Candidates {
        round,
        purpose,
        items,
    } = read_control_record(&mut c_ctrl, false).await.unwrap()
    else {
        panic!("expected Candidates");
    };
    round_small
        .apply_remote_candidates(round, purpose, items)
        .unwrap();
    let confirm_small = round_small.mark_local_confirmed().unwrap();
    let confirm_large = round_large.mark_local_confirmed().unwrap();
    write_control_record(&mut c_ctrl, &confirm_small)
        .await
        .unwrap();
    write_control_record(&mut s_ctrl, &confirm_large)
        .await
        .unwrap();
    let ControlRecord::Confirm {
        round,
        purpose,
        winner,
    } = read_control_record(&mut s_ctrl, false).await.unwrap()
    else {
        panic!("expected Confirm");
    };
    assert_eq!(
        round_large.apply_remote_confirm(round, purpose, winner),
        Ok(&RoundState::Committed { winner: k3 })
    );
    let ControlRecord::Confirm {
        round,
        purpose,
        winner,
    } = read_control_record(&mut c_ctrl, false).await.unwrap()
    else {
        panic!("expected Confirm");
    };
    assert_eq!(
        round_small.apply_remote_confirm(round, purpose, winner),
        Ok(&RoundState::Committed { winner: k3 })
    );

    // Send 1280 B IPv6-sized fragmented Overlay over primary, reassemble & accept seq 1.
    let mut table = ReassemblyTable::default();
    let pkt1 = IpPacket {
        flow_id: FlowId(7),
        class: TrafficClass::Realtime,
        payload: Bytes::from(vec![0x77; 1280]),
    };
    let frags1 = encode_overlay(&pkt1, 1, 1140).unwrap();
    assert_eq!(frags1.len(), 2);
    for f in &frags1 {
        c1.send_datagram(f.clone()).await.unwrap();
    }
    let mut delivered1 = None;
    for _ in 0..frags1.len() {
        let wire = s1.read_datagram().await.unwrap();
        if let Some(d) = table
            .receive(net, small.peer_id(), 1, wire, Instant::now())
            .unwrap()
        {
            delivered1 = Some(d);
        }
    }
    let (hdr1, body1) = delivered1.unwrap();
    assert_eq!(body1, pkt1.payload);
    assert_eq!(
        sess.accept_logical_packet(hdr1.flow_id, hdr1.sequence),
        Ok(true)
    );

    // Close primary -> hot switch to verified fresh standby; duplicate seq 1 rejected, seq 2 delivered.
    c1.close(ErrorCode::NotFound);
    s1.close(ErrorCode::NotFound);
    assert_eq!(
        sess.force_path_down(inst1, ErrorCode::NotFound, Instant::now(), true, true),
        FailoverAction::HotSwitched {
            old_instance: inst1,
            new_instance: inst2,
        }
    );
    assert_eq!(sess.active_primary(), Some(inst2));
    assert_eq!(sess.accept_logical_packet(FlowId(7), 1), Ok(false));

    let pkt2 = IpPacket {
        flow_id: FlowId(7),
        class: TrafficClass::Realtime,
        payload: Bytes::from(vec![0x88; 1280]),
    };
    for f in encode_overlay(&pkt2, 2, 1140).unwrap() {
        c2.send_datagram(f).await.unwrap();
    }
    let mut delivered2 = None;
    for _ in 0..2 {
        let wire = s2.read_datagram().await.unwrap();
        if let Some(d) = table
            .receive(net, small.peer_id(), 1, wire, Instant::now())
            .unwrap()
        {
            delivered2 = Some(d);
        }
    }
    let (hdr2, body2) = delivered2.unwrap();
    assert_eq!(body2, pkt2.payload);
    assert_eq!(
        sess.accept_logical_packet(hdr2.flow_id, hdr2.sequence),
        Ok(true)
    );
    assert!(table.is_empty());

    // Revocation clears all state immediately.
    assert_eq!(
        sess.revoke(ErrorCode::Forbidden),
        FailoverAction::RevokedAll
    );
    assert_eq!(sess.active_primary(), None);

    c2.close(ErrorCode::Forbidden);
    s2.close(ErrorCode::Forbidden);
    ep_small.close(ErrorCode::NotFound);
    ep_large.close(ErrorCode::NotFound);
}

#[tokio::test]
async fn authorize_v2_path_closes_connection_on_alpn_mismatch() {
    let key_a = DeviceKey::from_seed(&[0x33; 32]);
    let key_b = DeviceKey::from_seed(&[0x44; 32]);
    let net = [0xcc; 16];
    let trust = make_trust(&key_a, &key_b, net);
    let ep_a = build_v2_endpoint(&key_a, &key_b);
    let ep_b = build_v2_endpoint(&key_b, &key_a);
    let ctx = BindContext {
        network_id: net,
        session_id: SessionId([0xdd; 16]),
        path_id: PathId(1),
        generation: 1,
        client: key_a.peer_id(),
        client_epoch: 1,
        server: key_b.peer_id(),
        server_epoch: 1,
    };
    let timeout = Duration::from_secs(5);
    let (cs, ss) = tokio::try_join!(
        ep_a.connect(ep_b.local_addr().unwrap(), timeout),
        ep_b.accept(timeout),
    )
    .unwrap();
    let (res_a, res_b) = tokio::join!(
        authorize_v2_path(cs, &key_a, ctx, &trust, b"ara-peer/99", timeout),
        authorize_v2_path(ss, &key_b, ctx, &trust, ALPN_PEER_V2, timeout),
    );
    assert!(matches!(res_a, Err(ErrorCode::UnsupportedVersion)));
    let b_bound = res_b.unwrap();
    let close_reason = tokio::time::timeout(timeout, b_bound.closed())
        .await
        .unwrap();
    assert!(matches!(
        close_reason,
        quinn::ConnectionError::ApplicationClosed(close)
            if close.error_code == (ErrorCode::UnsupportedVersion as u32).into()
    ));
    ep_a.close(ErrorCode::NotFound);
    ep_b.close(ErrorCode::NotFound);
}

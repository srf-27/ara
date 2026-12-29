use ara_identity::{BindContext, DeviceKey, SnapshotVerifier, TlsSession};
use ara_proto::{
    ErrorCode, Message, PathId, SessionId,
    control::{Member, NetworkSnapshot, SignedSnapshot},
};
use bytes::Bytes;
use rustls::{
    ClientConfig, ClientConnection, Connection, ProtocolVersion, RootCertStore, ServerConfig,
    ServerConnection, Side, SupportedProtocolVersion,
    pki_types::CertificateDer,
    server::WebPkiClientVerifier,
    version::{TLS12, TLS13},
};

fn snapshot(version: u64, keys: &[&DeviceKey]) -> NetworkSnapshot {
    NetworkSnapshot {
        network_id: Bytes::from_static(&[1; 16]),
        version,
        expires_at_unix_secs: 100,
        members: keys
            .iter()
            .enumerate()
            .map(|(i, key)| Member {
                peer_id: Bytes::copy_from_slice(&key.peer_id().0),
                virtual_ip: Bytes::from(vec![10, 0, 0, i as u8 + 1]),
                allow_files: false,
            })
            .collect(),
        subnet_cidr: None,
        denied_pairs: Vec::new(),
    }
}

#[test]
fn signed_snapshot_matches_independent_ed25519_vector_at_u64_max() {
    let authority = DeviceKey::from_seed(&[7; 32]);
    let device = DeviceKey::from_seed(&[8; 32]);
    let mut config = snapshot(u64::MAX, &[&device]);
    config.expires_at_unix_secs = u64::MAX;
    config.members[0].allow_files = true;

    // Manual protobuf layout and Python cryptography Ed25519, independent of Prost and Dalek.
    let hex = concat!(
        "0a54",
        "0a10",
        "01010101010101010101010101010101",
        "10ffffffffffffffffff01",
        "18ffffffffffffffffff01",
        "222a0a20",
        "1398f62c6d1a457c51ba6a4b5f3dbd2f69fca93216218dc8997e416bd17d93ca",
        "12040a0000011801",
        "1240",
        "202e5f4798c078d55bf263a1de4124e861431ac311cb0b5714107eba0238d652",
        "d30435ad26d9f79f0e7cbd9f14917026a14b1a7f71a6c0d9dca20ec3ccb5550f",
    );
    let frame: Vec<_> = (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect();
    assert_eq!(
        authority.sign_snapshot(&config).unwrap().encode_to_vec(),
        frame
    );
    for end in 0..frame.len() {
        assert!(SignedSnapshot::decode_frame(Bytes::copy_from_slice(&frame[..end])).is_err());
    }
    let signed = SignedSnapshot::decode_frame(frame.into()).unwrap();
    let mut verifier = SnapshotVerifier::new(authority.peer_id(), [1; 16], u64::MAX - 1).unwrap();
    assert_eq!(verifier.apply(&signed, u64::MAX - 1), Ok(&config));
    assert_eq!(
        verifier.apply(&signed, u64::MAX - 1),
        Err(ErrorCode::Rollback)
    );
    assert_eq!(verifier.current(u64::MAX), Err(ErrorCode::Expired));
}

#[test]
fn snapshots_are_pinned_monotonic_and_atomic() {
    let authority = DeviceKey::from_seed(&[7; 32]);
    let other = DeviceKey::from_seed(&[8; 32]);
    let mut verifier = SnapshotVerifier::new(authority.peer_id(), [1; 16], 3).unwrap();
    let signed = |version| {
        authority
            .sign_snapshot(&snapshot(version, &[&other]))
            .unwrap()
    };
    assert_eq!(verifier.apply(&signed(3), 1), Err(ErrorCode::Rollback));
    assert_eq!(verifier.apply(&signed(4), 1).unwrap().version, 4);
    for version in [2, 4] {
        assert_eq!(
            verifier.apply(&signed(version), 1),
            Err(ErrorCode::Rollback)
        );
    }
    let mut forged = signed(4);
    forged.payload = signed(9).payload;
    assert_eq!(verifier.apply(&forged, 1), Err(ErrorCode::Unauthenticated));
    forged.signature = Bytes::new();
    assert_eq!(verifier.apply(&forged, 1), Err(ErrorCode::InvalidLength));
    let wrong = other.sign_snapshot(&snapshot(5, &[])).unwrap();
    assert_eq!(verifier.apply(&wrong, 1), Err(ErrorCode::Unauthenticated));
    let mut foreign = snapshot(5, &[]);
    foreign.network_id = Bytes::from_static(&[2; 16]);
    assert_eq!(
        verifier.apply(&authority.sign_snapshot(&foreign).unwrap(), 1),
        Err(ErrorCode::Forbidden)
    );
    let duplicate = snapshot(6, &[&other, &other]);
    assert_eq!(
        verifier.apply(&authority.sign_snapshot(&duplicate).unwrap(), 1),
        Err(ErrorCode::InvalidFrame)
    );
    let authority_as_member = snapshot(6, &[&authority]);
    assert_eq!(
        verifier.apply(&authority.sign_snapshot(&authority_as_member).unwrap(), 1),
        Err(ErrorCode::Forbidden)
    );
    assert_eq!(verifier.apply(&signed(9), 100), Err(ErrorCode::Expired));
    assert_eq!(verifier.current(99).unwrap().version, 4);
    assert_eq!(verifier.current(100), Err(ErrorCode::Expired));
    assert_eq!(verifier.apply(&signed(5), 1).unwrap().version, 5);
}

fn connections(
    client: &DeviceKey,
    server: &DeviceKey,
    version: &'static SupportedProtocolVersion,
) -> (Connection, Connection) {
    let (client_cert, client_key) = client.tls_identity().unwrap();
    let (server_cert, server_key) = server.tls_identity().unwrap();
    let mut client_roots = RootCertStore::empty();
    client_roots.add(server_cert.clone()).unwrap();
    let mut server_roots = RootCertStore::empty();
    server_roots.add(client_cert.clone()).unwrap();
    #[expect(deprecated, reason = "the workspace pins rustls to ring")]
    let provider = std::sync::Arc::new(rustls::crypto::ring::default_provider());
    let client_config = ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[version])
        .unwrap()
        .with_root_certificates(client_roots)
        .with_client_auth_cert(vec![client_cert], client_key)
        .unwrap();
    let server_config = ServerConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[version])
        .unwrap()
        .with_client_cert_verifier(
            WebPkiClientVerifier::builder_with_provider(server_roots.into(), provider)
                .build()
                .unwrap(),
        )
        .with_single_cert(vec![server_cert], server_key)
        .unwrap();
    let c = Connection::Client(
        ClientConnection::new(client_config.into(), "peer.ara".try_into().unwrap()).unwrap(),
    );
    let s = Connection::Server(ServerConnection::new(server_config.into()).unwrap());
    (c, s)
}

fn handshake((mut c, mut s): (Connection, Connection)) -> (Connection, Connection) {
    fn transfer(from: &mut Connection, to: &mut Connection) {
        let mut bytes = Vec::new();
        from.write_tls(&mut bytes).unwrap();
        let mut input = &bytes[..];
        while !input.is_empty() {
            assert_ne!(to.read_tls(&mut input).unwrap(), 0);
            to.process_new_packets().unwrap();
        }
    }
    for _ in 0..8 {
        transfer(&mut c, &mut s);
        transfer(&mut s, &mut c);
        if !c.is_handshaking() && !s.is_handshaking() {
            return (c, s);
        }
    }
    panic!("TLS handshake did not finish");
}

fn context(client: &DeviceKey, server: &DeviceKey) -> BindContext {
    BindContext {
        network_id: [1; 16],
        session_id: SessionId([2; 16]),
        path_id: PathId(4),
        generation: 5,
        client: client.peer_id(),
        client_epoch: 6,
        server: server.peer_id(),
        server_epoch: 7,
    }
}

#[test]
fn rejects_incomplete_handshakes_and_negotiated_tls12() {
    let client = DeviceKey::generate().unwrap();
    let server = DeviceKey::generate().unwrap();
    let ctx = context(&client, &server);
    let (c, s) = connections(&client, &server, &TLS13);
    assert!(c.is_handshaking() && s.is_handshaking());
    assert!(matches!(
        client.bind(&c, ctx),
        Err(ErrorCode::Unauthenticated)
    ));
    assert!(matches!(
        server.bind(&s, ctx),
        Err(ErrorCode::Unauthenticated)
    ));

    let (c, s) = handshake(connections(&client, &server, &TLS12));
    assert_eq!(c.protocol_version(), Some(ProtocolVersion::TLSv1_2));
    assert!(matches!(
        client.bind(&c, ctx),
        Err(ErrorCode::Unauthenticated)
    ));
    assert!(matches!(
        server.bind(&s, ctx),
        Err(ErrorCode::Unauthenticated)
    ));
}

#[test]
fn quinn_shaped_adapter_binds_with_owned_peer_identity() {
    struct Quic<'a>(&'a Connection);

    impl Quic<'_> {
        fn side(&self) -> Side {
            match self.0 {
                Connection::Client(_) => Side::Client,
                Connection::Server(_) => Side::Server,
            }
        }

        fn peer_identity(&self) -> Option<Box<dyn std::any::Any>> {
            Some(Box::new(self.0.peer_certificates()?.to_vec()))
        }

        fn export_keying_material(
            &self,
            out: &mut [u8],
            label: &[u8],
            context: &[u8],
        ) -> Result<(), rustls::Error> {
            self.0
                .export_keying_material(out, label, Some(context))
                .map(|_| ())
        }
    }

    impl TlsSession for Quic<'_> {
        fn handshake(&self) -> Option<(Side, ProtocolVersion, CertificateDer<'_>)> {
            let certs = self
                .peer_identity()?
                .downcast::<Vec<CertificateDer<'static>>>()
                .ok()?;
            Some((
                self.side(),
                ProtocolVersion::TLSv1_3,
                certs.into_iter().next()?,
            ))
        }

        fn export_binding(&self, label: &[u8], context: &[u8]) -> Result<[u8; 32], ErrorCode> {
            let mut out = [0; 32];
            self.export_keying_material(&mut out, label, context)
                .map_err(|_| ErrorCode::Crypto)?;
            Ok(out)
        }
    }

    let client = DeviceKey::generate().unwrap();
    let server = DeviceKey::generate().unwrap();
    let authority = DeviceKey::generate().unwrap();
    let ctx = context(&client, &server);
    let (c, s) = handshake(connections(&client, &server, &TLS13));
    let mut trust = SnapshotVerifier::new(authority.peer_id(), [1; 16], 0).unwrap();
    trust
        .apply(
            &authority
                .sign_snapshot(&snapshot(1, &[&client, &server]))
                .unwrap(),
            1,
        )
        .unwrap();
    let request = client.bind(&Quic(&c), ctx).unwrap();
    let reply = server.bind(&Quic(&s), ctx).unwrap();
    let server_message = reply.message();
    assert_eq!(server_message, server.bind(&s, ctx).unwrap().message());
    reply.verify(&request.message(), &trust, 1).unwrap();
    request.verify(&server_message, &trust, 1).unwrap();
}

#[test]
fn rolling_snapshots_allow_members_during_and_after_handshake() {
    let client = DeviceKey::generate().unwrap();
    let server = DeviceKey::generate().unwrap();
    let authority = DeviceKey::generate().unwrap();
    let (Connection::Client(c), Connection::Server(s)) =
        handshake(connections(&client, &server, &TLS13))
    else {
        unreachable!()
    };
    let ctx = context(&client, &server);
    let mut client_trust = SnapshotVerifier::new(authority.peer_id(), [1; 16], 0).unwrap();
    let mut server_trust = SnapshotVerifier::new(authority.peer_id(), [1; 16], 0).unwrap();
    let signed = |v| {
        authority
            .sign_snapshot(&snapshot(v, &[&client, &server]))
            .unwrap()
    };
    client_trust.apply(&signed(3), 1).unwrap();
    server_trust.apply(&signed(4), 1).unwrap();
    let request = client.bind(&c, ctx).unwrap();
    let reply = server.bind(&s, ctx).unwrap();
    let server_message = reply.message();
    reply.verify(&request.message(), &server_trust, 1).unwrap();
    request.verify(&server_message, &client_trust, 1).unwrap();

    let pending = client.bind(&c, ctx).unwrap();
    client_trust.apply(&signed(4), 1).unwrap();
    pending.verify(&server_message, &client_trust, 1).unwrap();
}

#[test]
fn tls13_binds_both_roles_and_checks_current_membership() {
    let client = DeviceKey::generate().unwrap();
    let server = DeviceKey::generate().unwrap();
    let authority = DeviceKey::generate().unwrap();
    let (c, s) = handshake(connections(&client, &server, &TLS13));
    let mut trust = SnapshotVerifier::new(authority.peer_id(), [1; 16], 0).unwrap();
    let signed = authority
        .sign_snapshot(&snapshot(3, &[&client, &server]))
        .unwrap();
    trust.apply(&signed, 1).unwrap();
    let ctx = context(&client, &server);
    let client_bind = || client.bind(&c, ctx).unwrap();
    let server_bind = || server.bind(&s, ctx).unwrap();
    let request = client_bind().message();
    let reply = server_bind().message();
    let peer = client_bind().verify(&reply, &trust, 1).unwrap();
    assert_eq!(peer.peer_id(), server.peer_id());
    assert_eq!(peer.context(), &ctx);
    assert_eq!(
        server_bind().verify(&request, &trust, 1).unwrap().peer_id(),
        client.peer_id()
    );
    assert_ne!(request.confirmation, reply.confirmation);
    let mut canonical = vec![1];
    canonical.extend([1; 16]);
    canonical.extend([2; 16]);
    canonical.extend(4u64.to_be_bytes());
    canonical.extend(5u64.to_be_bytes());
    canonical.extend(client.peer_id().0);
    canonical.extend(6u64.to_be_bytes());
    canonical.extend(server.peer_id().0);
    canonical.extend(7u64.to_be_bytes());
    assert_eq!(request.context, canonical);
    assert_eq!(BindContext::decode(&canonical), Ok(ctx));
    assert_eq!(
        BindContext::decode(&canonical[1..]),
        Err(ErrorCode::InvalidLength)
    );
    assert_eq!(
        BindContext::decode(&[0; 129]),
        Err(ErrorCode::UnsupportedVersion)
    );
    let exported = c
        .export_keying_material([0; 32], b"EXPORTER-Ara-Session-Bind-v1", Some(&canonical))
        .unwrap();
    assert_eq!(
        request.confirmation.as_ref(),
        ara_identity::hmac_sha256_128(&exported, &[b"client"])
    );
    assert_eq!(
        reply.confirmation.as_ref(),
        ara_identity::hmac_sha256_128(&exported, &[b"server"])
    );

    assert!(
        client
            .bind(
                &c,
                BindContext {
                    server: authority.peer_id(),
                    ..ctx
                }
            )
            .is_err()
    );
    assert!(server.bind(&c, ctx).is_err());
    assert!(client_bind().verify(&request, &trust, 1).is_err());
    let mut changed = reply.clone();
    changed.confirmation.truncate(15);
    assert_eq!(
        client_bind().verify(&changed, &trust, 1).unwrap_err(),
        ErrorCode::InvalidLength
    );
    let moved = BindContext {
        server_epoch: 8,
        ..ctx
    };
    let mut changed = server.bind(&s, moved).unwrap().message();
    assert!(client_bind().verify(&changed, &trust, 1).is_err());
    changed.context = reply.context.clone();
    assert!(client_bind().verify(&changed, &trust, 1).is_err());
    let (second, _) = handshake(connections(&client, &server, &TLS13));
    assert!(
        client
            .bind(&second, ctx)
            .unwrap()
            .verify(&reply, &trust, 1)
            .is_err()
    );
    assert_eq!(
        client_bind().verify(&reply, &trust, 100).unwrap_err(),
        ErrorCode::Expired
    );
    let pending = client_bind();
    let revoked = authority.sign_snapshot(&snapshot(4, &[&client])).unwrap();
    trust.apply(&revoked, 1).unwrap();
    assert_eq!(
        pending.verify(&reply, &trust, 1).unwrap_err(),
        ErrorCode::Forbidden
    );
    assert_eq!(
        server_bind().verify(&request, &trust, 1).unwrap_err(),
        ErrorCode::Forbidden
    );
}

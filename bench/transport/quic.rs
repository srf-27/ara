//! Test-only physical path: both peers can accept or initiate mutual TLS.
use ara_identity::{BindContext, DeviceKey, SnapshotVerifier};
use ara_proto::{
    ErrorCode, Message, PathId, PeerId, SessionId,
    control::{Control, ControlMessage, Member, NetworkSnapshot, SessionBind},
};
use ara_transport::QuinnSession;
use bytes::Bytes;
use quinn::{
    ConnectionError, Endpoint, MtuDiscoveryConfig, RecvStream, SendStream, TransportConfig,
    crypto::rustls::{QuicClientConfig, QuicServerConfig},
};
use rustls::{
    ClientConfig, RootCertStore, ServerConfig, pki_types::CertificateDer,
    server::WebPkiClientVerifier, version::TLS13,
};
use std::{net::SocketAddr, sync::Arc};

pub const SESSION: SessionId = SessionId([2; 16]);
const NETWORK: [u8; 16] = [1; 16];

pub struct Pair {
    sides: [bootstrap::Local; 2],
    trust: SnapshotVerifier,
    outsider: PeerId,
}

impl Pair {
    pub fn new() -> Self {
        let sides = [bootstrap::Local::new(), bootstrap::Local::new()];
        let authority = DeviceKey::generate().unwrap();
        let mut trust = SnapshotVerifier::new(authority.peer_id(), NETWORK, 0).unwrap();
        let snapshot = NetworkSnapshot {
            network_id: NETWORK.to_vec().into(),
            version: 1,
            expires_at_unix_secs: 100,
            members: sides
                .iter()
                .enumerate()
                .map(|(i, side)| Member {
                    peer_id: side.public().id.0.to_vec().into(),
                    virtual_ip: vec![10, 0, 0, i as u8 + 1].into(),
                    allow_files: false,
                })
                .collect(),
            subnet_cidr: None,
            denied_pairs: Vec::new(),
        };
        trust
            .apply(&authority.sign_snapshot(&snapshot).unwrap(), 1)
            .unwrap();
        Self {
            sides,
            trust,
            outsider: authority.peer_id(),
        }
    }

    pub fn id(&self, side: usize) -> PeerId {
        self.sides[side].public().id
    }

    pub fn endpoint(&self, side: usize, mtu: u16) -> Endpoint {
        self.configured_endpoint(side, mtu, |_| {})
    }

    pub fn configured_endpoint(
        &self,
        side: usize,
        mtu: u16,
        configure: impl FnOnce(&mut TransportConfig),
    ) -> Endpoint {
        self.endpoint_with(side, mtu, configure, Endpoint::server)
    }

    pub fn endpoint_with(
        &self,
        side: usize,
        mtu: u16,
        configure: impl FnOnce(&mut TransportConfig),
        listen: impl FnOnce(quinn::ServerConfig, SocketAddr) -> std::io::Result<Endpoint>,
    ) -> Endpoint {
        self.sides[side].endpoint(self.sides[1 - side].public(), mtu, configure, listen)
    }

    fn context(&self, client: usize, generation: u64, epochs: [u64; 2]) -> BindContext {
        let server = 1 - client;
        BindContext {
            network_id: NETWORK,
            session_id: SESSION,
            path_id: PathId(generation * 2 + client as u64),
            generation,
            client: self.id(client),
            client_epoch: epochs[client],
            server: self.id(server),
            server_epoch: epochs[server],
        }
    }

    // The initiator is a physical role, not a persistent property of the logical peer.
    pub async fn bind(
        &self,
        eps: &[Endpoint; 2],
        to: SocketAddr,
        client: usize,
        generation: u64,
        epochs: [u64; 2],
    ) -> Bound {
        let [c, s] = connect(&eps[client], &eps[1 - client], to).await.unwrap();
        for conn in [&c, &s] {
            assert!(conn.connection().remote_address().ip().is_loopback());
        }
        self.bind_connected(c, s, client, generation, epochs).await
    }

    #[cfg(target_os = "linux")]
    #[allow(dead_code, reason = "used only by the C5 kernel fixture")]
    pub async fn bind_private_veth(&self, eps: &[Endpoint; 2]) -> Bound {
        let addrs = eps.each_ref().map(|ep| ep.local_addr().unwrap());
        assert_eq!(
            addrs.map(|a| a.ip()),
            [
                std::net::IpAddr::V4(std::net::Ipv4Addr::new(198, 18, 42, 1)),
                std::net::IpAddr::V4(std::net::Ipv4Addr::new(198, 18, 42, 2))
            ]
        );
        assert!(addrs.iter().all(|a| a.port() != 0));
        // The C5 launcher proved both endpoints belong to its isolated veth before creating
        // these Endpoint objects. Never use the loopback helper to permit arbitrary destinations.
        let [c, s] = connect_at(&eps[0], &eps[1], addrs[1]).await.unwrap();
        assert_eq!(c.connection().remote_address(), addrs[1]);
        assert_eq!(s.connection().remote_address(), addrs[0]);
        self.bind_connected(c, s, 0, 1, [1, 1]).await
    }

    async fn bind_connected(
        &self,
        c: QuinnSession,
        s: QuinnSession,
        client: usize,
        generation: u64,
        epochs: [u64; 2],
    ) -> Bound {
        let server = 1 - client;
        let context = self.context(client, generation, epochs);
        assert!(matches!(
            self.sides[client].bind(
                &c,
                BindContext {
                    server: self.outsider,
                    ..context
                }
            ),
            Err(ErrorCode::Unauthenticated)
        ));
        assert!(matches!(
            self.sides[server].bind(
                &s,
                BindContext {
                    client: self.outsider,
                    ..context
                }
            ),
            Err(ErrorCode::Unauthenticated)
        ));

        let at_client = exchange_binding(c, &self.sides[client], context, &self.trust, || 1);
        let at_server = exchange_binding(s, &self.sides[server], context, &self.trust, || 1);
        let (c, s) = tokio::join!(at_client, at_server);
        Bound {
            context,
            sessions: if client == 0 { [c, s] } else { [s, c] },
            client,
        }
    }
}

#[allow(
    dead_code,
    reason = "used by the standalone C5 and transport fixture roles"
)]
pub(crate) fn bind_side(
    session: QuinnSession,
    local: &bootstrap::Local,
    context: BindContext,
    trust: &SnapshotVerifier,
    now: fn() -> u64,
) -> impl Future<Output = QuinnSession> {
    assert!(session.connection().remote_address().ip().is_loopback());
    exchange_binding(session, local, context, trust, now)
}

fn exchange_binding(
    session: QuinnSession,
    local: &bootstrap::Local,
    context: BindContext,
    trust: &SnapshotVerifier,
    now: fn() -> u64,
) -> impl Future<Output = QuinnSession> {
    // Prepare both exporters before Pair polls either half.
    let binding = local.bind(&session, context).unwrap();
    async move {
        let conn = session.connection();
        let (rx, expected, reply) = match conn.side() {
            quinn::Side::Client => {
                let (tx, rx) = conn.open_bi().await.unwrap();
                send(tx, binding.message()).await;
                (rx, context.server, None)
            }
            quinn::Side::Server => {
                let (tx, rx) = conn.accept_bi().await.unwrap();
                (rx, context.client, Some((tx, binding.message())))
            }
        };
        let received = read(rx).await;
        let peer = binding.verify(&received, trust, now()).unwrap();
        assert_eq!(peer.peer_id(), expected);
        assert_eq!(peer.context(), &context);
        if let Some((tx, response)) = reply {
            send(tx, response).await;
        }
        session
    }
}

pub struct Bound {
    pub context: BindContext,
    pub sessions: [QuinnSession; 2],
    pub client: usize,
}

impl Bound {
    pub fn close(&self) {
        for channel in &self.sessions {
            channel.connection().close(0u32.into(), b"retired");
        }
    }
}

pub(crate) mod bootstrap {
    use super::*;

    pub(crate) struct PublicPeer {
        pub(crate) id: PeerId,
        pub(crate) cert: CertificateDer<'static>,
    }

    pub(crate) struct Local {
        pub(crate) key: DeviceKey,
        tls_key: rustls::pki_types::PrivateKeyDer<'static>,
        public: PublicPeer,
    }

    impl Local {
        pub(crate) fn new() -> Self {
            let key = DeviceKey::generate().unwrap();
            let (cert, tls_key) = key.tls_identity().unwrap();
            let public = PublicPeer {
                id: key.peer_id(),
                cert,
            };
            Self {
                key,
                tls_key,
                public,
            }
        }

        pub(crate) fn public(&self) -> &PublicPeer {
            &self.public
        }

        pub(super) fn bind(
            &self,
            session: &QuinnSession,
            context: BindContext,
        ) -> Result<ara_identity::SessionBinding, ErrorCode> {
            self.key.bind(session, context)
        }

        fn tls(&self, peer: &PublicPeer) -> (ClientConfig, ServerConfig) {
            #[expect(deprecated, reason = "the workspace pins rustls to ring")]
            let provider = Arc::new(rustls::crypto::ring::default_provider());
            let mut roots = RootCertStore::empty();
            roots.add(peer.cert.clone()).unwrap();
            let client = ClientConfig::builder_with_provider(provider.clone())
                .with_protocol_versions(&[&TLS13])
                .unwrap()
                .with_root_certificates(roots.clone())
                .with_client_auth_cert(vec![self.public.cert.clone()], self.tls_key.clone_key())
                .unwrap();
            let server = ServerConfig::builder_with_provider(provider.clone())
                .with_protocol_versions(&[&TLS13])
                .unwrap()
                .with_client_cert_verifier(
                    WebPkiClientVerifier::builder_with_provider(roots.into(), provider)
                        .build()
                        .unwrap(),
                )
                .with_single_cert(vec![self.public.cert.clone()], self.tls_key.clone_key())
                .unwrap();
            (client, server)
        }

        pub(crate) fn endpoint(
            &self,
            peer: &PublicPeer,
            mtu: u16,
            configure: impl FnOnce(&mut TransportConfig),
            listen: impl FnOnce(quinn::ServerConfig, SocketAddr) -> std::io::Result<Endpoint>,
        ) -> Endpoint {
            let (client, server) = self.tls(peer);
            let mut transport = TransportConfig::default();
            // Keep the minimum conservative. Allow real PLPMTUD probes to hit the black hole.
            let discovery = (mtu == 1200).then(|| {
                let mut cfg = MtuDiscoveryConfig::default();
                cfg.upper_bound(1400);
                cfg
            });
            transport.initial_mtu(mtu).mtu_discovery_config(discovery);
            configure(&mut transport);
            let mut sc = quinn::ServerConfig::with_crypto(Arc::new(
                QuicServerConfig::try_from(server).unwrap(),
            ));
            let mut cc =
                quinn::ClientConfig::new(Arc::new(QuicClientConfig::try_from(client).unwrap()));
            let transport = Arc::new(transport);
            sc.transport_config(transport.clone());
            cc.transport_config(transport);
            let mut ep = listen(sc, "127.0.0.1:0".parse().unwrap()).unwrap();
            ep.set_default_client_config(cc);
            ep
        }
    }

    #[test]
    fn pinned_bootstrap_in_either_physical_role() {
        use rustls::{ClientConnection, Connection, ServerConnection};

        fn transfer(from: &mut Connection, to: &mut Connection) {
            let mut bytes = Vec::new();
            from.write_tls(&mut bytes).unwrap();
            let mut input = bytes.as_slice();
            while !input.is_empty() {
                assert_ne!(to.read_tls(&mut input).unwrap(), 0);
                to.process_new_packets().unwrap();
            }
        }

        let pair = Pair::new();
        let epochs = [3, 9];
        for client in 0..2 {
            let server = 1 - client;
            let a = &pair.sides[client];
            let b = &pair.sides[server];
            let (cc, _) = a.tls(b.public());
            let (_, sc) = b.tls(a.public());
            let mut c = Connection::Client(
                ClientConnection::new(cc.into(), "peer.ara".try_into().unwrap()).unwrap(),
            );
            let mut s = Connection::Server(ServerConnection::new(sc.into()).unwrap());
            for _ in 0..8 {
                transfer(&mut c, &mut s);
                transfer(&mut s, &mut c);
                if !c.is_handshaking() && !s.is_handshaking() {
                    break;
                }
            }

            let context = pair.context(client, 7, epochs);
            assert_eq!(context.path_id, PathId(14 + client as u64));
            assert_eq!(
                (context.client_epoch, context.server_epoch),
                (epochs[client], epochs[server])
            );
            assert!(matches!(
                a.key.bind(
                    &c,
                    BindContext {
                        server: pair.outsider,
                        ..context
                    }
                ),
                Err(ErrorCode::Unauthenticated)
            ));
            let left = a.key.bind(&c, context).unwrap();
            let right = b.key.bind(&s, context).unwrap();
            let reply = right.message();
            let admitted = right.verify(&left.message(), &pair.trust, 1).unwrap();
            assert_eq!(admitted.peer_id(), a.public().id);
            let admitted = left.verify(&reply, &pair.trust, 1).unwrap();
            assert_eq!(admitted.peer_id(), b.public().id);
        }
    }
}

async fn connect(
    dial: &Endpoint,
    listen: &Endpoint,
    to: SocketAddr,
) -> Result<[QuinnSession; 2], ConnectionError> {
    assert!(to.ip().is_loopback());
    connect_at(dial, listen, to).await
}

async fn connect_at(
    dial: &Endpoint,
    listen: &Endpoint,
    to: SocketAddr,
) -> Result<[QuinnSession; 2], ConnectionError> {
    let connecting = dial.connect(to, "peer.ara").unwrap();
    let incoming = listen.accept().await.unwrap().accept()?;
    let (c, s) = tokio::try_join!(
        QuinnSession::establish(connecting),
        QuinnSession::establish(incoming)
    )?;
    Ok([c, s])
}

async fn send(mut tx: SendStream, bind: SessionBind) {
    let control = ControlMessage {
        body: Some(Control::SessionBind(bind)),
    };
    let len = control.encoded_len();
    assert!(len <= ControlMessage::MAX_LEN);
    tx.write_all(&(len as u32).to_be_bytes()).await.unwrap();
    tx.write_all(&control.encode_to_vec()).await.unwrap();
    tx.finish().unwrap();
}

async fn read(mut rx: RecvStream) -> SessionBind {
    let mut prefix = [0; 4];
    rx.read_exact(&mut prefix).await.unwrap();
    let len = u32::from_be_bytes(prefix) as usize;
    assert!((1..=ControlMessage::MAX_LEN).contains(&len));
    let bytes = rx.read_to_end(len).await.unwrap();
    assert_eq!(bytes.len(), len);
    let Control::SessionBind(bind) = ControlMessage::decode_frame(Bytes::from(bytes)).unwrap()
    else {
        panic!("expected session bind");
    };
    bind
}

#[tokio::test]
async fn wrong_certificates_and_cross_connection_exporters_fail_closed() {
    tokio::time::timeout(std::time::Duration::from_secs(10), async {
        let pair=Pair::new();
        let a=pair.endpoint(0,1200);
        let b=pair.endpoint(1,1200);
        let fake=bootstrap::Local::new();
        let fake_server=fake.endpoint(pair.sides[0].public(),1200,|_|{},Endpoint::server);
        let fake_client=fake.endpoint(pair.sides[1].public(),1200,|_|{},Endpoint::server);
        for (dial,listen) in [(&a,&fake_server), (&fake_client,&b)] {
            let result=connect(dial,listen,listen.local_addr().unwrap()).await;
            // A timeout or a generic transport error is not certificate-rejection evidence.
            assert!(matches!(result, Err(ConnectionError::TransportError(ref e))
                if matches!(u64::from(e.code),0x12a | 0x130 | 0x133) && e.reason.contains("invalid peer certificate")), "expected certificate rejection: {:?}",result.err());
        }
        let eps=[a,b];
        let dst=eps[1].local_addr().unwrap();
        let first=pair.bind(&eps,dst,0,1,[1,1]).await;
        let second=pair.bind(&eps,dst,0,1,[1,1]).await;
        let from_first=pair.sides[0].bind(&first.sessions[0],first.context).unwrap().message();
        let on_second=pair.sides[1].bind(&second.sessions[1],second.context).unwrap();
        assert!(matches!(on_second.verify(&from_first,&pair.trust,1),Err(ErrorCode::Unauthenticated)));
        first.close();
        second.close();
        println!("S2-1 foreign_cert_rejected=2/2 wrong_peer_rejected=4/4 cross_exporter_rejected=1/1");
    }).await.unwrap();
}

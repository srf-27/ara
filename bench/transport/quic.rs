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
    keys: [DeviceKey; 2],
    tls: [(
        CertificateDer<'static>,
        rustls::pki_types::PrivateKeyDer<'static>,
    ); 2],
    trust: SnapshotVerifier,
    outsider: PeerId,
}

impl Pair {
    pub fn new() -> Self {
        let keys = [
            DeviceKey::generate().unwrap(),
            DeviceKey::generate().unwrap(),
        ];
        let authority = DeviceKey::generate().unwrap();
        let mut trust = SnapshotVerifier::new(authority.peer_id(), NETWORK, 0).unwrap();
        let snapshot = NetworkSnapshot {
            network_id: NETWORK.to_vec().into(),
            version: 1,
            expires_at_unix_secs: 100,
            members: keys
                .iter()
                .enumerate()
                .map(|(i, key)| Member {
                    peer_id: key.peer_id().0.to_vec().into(),
                    virtual_ip: vec![10, 0, 0, i as u8 + 1].into(),
                    allow_files: false,
                })
                .collect(),
        };
        trust
            .apply(&authority.sign_snapshot(&snapshot).unwrap(), 1)
            .unwrap();
        let tls = keys.each_ref().map(|key| key.tls_identity().unwrap());
        Self {
            keys,
            tls,
            trust,
            outsider: authority.peer_id(),
        }
    }

    pub fn id(&self, side: usize) -> PeerId {
        self.keys[side].peer_id()
    }

    pub fn endpoint(&self, side: usize, mtu: u16) -> Endpoint {
        let (cert, key) = &self.tls[side];
        endpoint(
            cert.clone(),
            key.clone_key(),
            self.tls[1 - side].0.clone(),
            mtu,
        )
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
        let server = 1 - client;
        let [c, s] = connect(&eps[client], &eps[server], to).await.unwrap();
        let context = BindContext {
            network_id: NETWORK,
            session_id: SESSION,
            path_id: PathId(generation * 2 + client as u64),
            generation,
            client: self.id(client),
            client_epoch: epochs[client],
            server: self.id(server),
            server_epoch: epochs[server],
        };
        assert!(matches!(
            self.keys[client].bind(
                &c,
                BindContext {
                    server: self.outsider,
                    ..context
                }
            ),
            Err(ErrorCode::Unauthenticated)
        ));
        assert!(matches!(
            self.keys[server].bind(
                &s,
                BindContext {
                    client: self.outsider,
                    ..context
                }
            ),
            Err(ErrorCode::Unauthenticated)
        ));

        let a = self.keys[client].bind(&c, context).unwrap();
        let b = self.keys[server].bind(&s, context).unwrap();
        let (tx, rx) = c.connection().open_bi().await.unwrap();
        send(tx, a.message()).await;
        let (reply, request) = s.connection().accept_bi().await.unwrap();
        let response = b.message();
        let at_server = b.verify(&read(request).await, &self.trust, 1).unwrap();
        assert_eq!(at_server.peer_id(), context.client);
        assert_eq!(at_server.context(), &context);
        send(reply, response).await;
        let at_client = a.verify(&read(rx).await, &self.trust, 1).unwrap();
        assert_eq!(at_client.peer_id(), context.server);
        assert_eq!(at_client.context(), &context);
        Bound {
            context,
            sessions: if client == 0 { [c, s] } else { [s, c] },
            client,
        }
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

fn endpoint(
    local: CertificateDer<'static>,
    key: rustls::pki_types::PrivateKeyDer<'static>,
    peer: CertificateDer<'static>,
    mtu: u16,
) -> Endpoint {
    #[expect(deprecated, reason = "the workspace pins rustls to ring")]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut roots = RootCertStore::empty();
    roots.add(peer).unwrap();
    let client = ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&TLS13])
        .unwrap()
        .with_root_certificates(roots.clone())
        .with_client_auth_cert(vec![local.clone()], key.clone_key())
        .unwrap();
    let server = ServerConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&TLS13])
        .unwrap()
        .with_client_cert_verifier(
            WebPkiClientVerifier::builder_with_provider(roots.into(), provider)
                .build()
                .unwrap(),
        )
        .with_single_cert(vec![local], key)
        .unwrap();
    let mut transport = TransportConfig::default();
    // Keep the minimum conservative. Allow real PLPMTUD probes to hit the black hole.
    let discovery = (mtu == 1200).then(|| {
        let mut cfg = MtuDiscoveryConfig::default();
        cfg.upper_bound(1400);
        cfg
    });
    transport.initial_mtu(mtu).mtu_discovery_config(discovery);
    let mut sc =
        quinn::ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(server).unwrap()));
    let mut cc = quinn::ClientConfig::new(Arc::new(QuicClientConfig::try_from(client).unwrap()));
    let transport = Arc::new(transport);
    sc.transport_config(transport.clone());
    cc.transport_config(transport);
    let mut ep = Endpoint::server(sc, "127.0.0.1:0".parse().unwrap()).unwrap();
    ep.set_default_client_config(cc);
    ep
}

async fn connect(
    dial: &Endpoint,
    listen: &Endpoint,
    to: SocketAddr,
) -> Result<[QuinnSession; 2], ConnectionError> {
    assert!(to.ip().is_loopback());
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
        let (ac,ak)=pair.keys[0].tls_identity().unwrap();
        let (bc,bk)=pair.keys[1].tls_identity().unwrap();
        let (cc,ck)=DeviceKey::generate().unwrap().tls_identity().unwrap();
        let a=endpoint(ac.clone(),ak,bc.clone(),1200);
        let b=endpoint(bc.clone(),bk,ac.clone(),1200);
        let fake_server=endpoint(cc.clone(),ck.clone_key(),ac,1200);
        let fake_client=endpoint(cc,ck,bc,1200);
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
        let from_first=pair.keys[0].bind(&first.sessions[0],first.context).unwrap().message();
        let on_second=pair.keys[1].bind(&second.sessions[1],second.context).unwrap();
        assert!(matches!(on_second.verify(&from_first,&pair.trust,1),Err(ErrorCode::Unauthenticated)));
        first.close();
        second.close();
        println!("S2-1 foreign_cert_rejected=2/2 wrong_peer_rejected=4/4 cross_exporter_rejected=1/1");
    }).await.unwrap();
}

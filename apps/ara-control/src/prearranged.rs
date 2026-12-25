//! Local launcher profile: bounded peers pinned out of band; no first-use enrollment.
use ara_control::{
    ControlState, Store,
    model::validate_peer_public_key,
    system_clock,
    transport::{
        Agreement, ControlScope, ControlTrust, MAX_PREARRANGED_CERT_LEN, MAX_PREARRANGED_PEERS,
        PrearrangedPeers, serve_prearranged_peers,
    },
};
use ara_identity::{BindContext, DeviceKey, SnapshotVerifier};
use ara_proto::{
    PeerId,
    control::{SessionBind, SignedSnapshot},
};
use bytes::Bytes;
use rustls::pki_types::CertificateDer;
use serde::Deserialize;
use std::{
    error::Error,
    io::Read,
    net::{Ipv4Addr, SocketAddr},
    sync::Arc,
};
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;

type Result<T> = std::result::Result<T, Box<dyn Error>>;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PublicPeer {
    bind_context_hex: String,
    client_cert_der_hex: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SinglePins {
    bind_context_hex: String,
    client_cert_der_hex: String,
    signed_snapshot_hex: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RosterPins {
    peers: Vec<PublicPeer>,
    signed_snapshot_hex: String,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum PublicPins {
    Single(SinglePins),
    Roster(RosterPins),
}

pub(super) struct Profile {
    key: DeviceKey,
    peers: PrearrangedPeers,
    network_id: [u8; 16],
    snapshot: SignedSnapshot,
}

impl Profile {
    pub(super) fn read(input: impl Read, seed: &str, authority: PeerId) -> Result<Self> {
        const MAX_JSON: usize = 2
            * (SignedSnapshot::MAX_LEN
                + MAX_PREARRANGED_PEERS * (MAX_PREARRANGED_CERT_LEN + SessionBind::CONTEXT_LEN))
            + 4096;
        let mut raw = Vec::new();
        input.take(MAX_JSON as u64 + 1).read_to_end(&mut raw)?;
        if raw.len() > MAX_JSON {
            return Err("prearranged profile exceeds size limit".into());
        }
        let pins: PublicPins =
            serde_json::from_slice(&raw).map_err(|_| "invalid prearranged profile JSON")?;
        let (pins, signed) = match pins {
            PublicPins::Single(p) => (
                vec![PublicPeer {
                    bind_context_hex: p.bind_context_hex,
                    client_cert_der_hex: p.client_cert_der_hex,
                }],
                p.signed_snapshot_hex,
            ),
            PublicPins::Roster(p) => (p.peers, p.signed_snapshot_hex),
        };
        if !(1..=MAX_PREARRANGED_PEERS).contains(&pins.len())
            || signed.len() > 2 * SignedSnapshot::MAX_LEN
        {
            return Err("prearranged roster or snapshot exceeds size limit".into());
        }
        let key = DeviceKey::from_seed(&ara_control::model::parse_hex_fixed::<32>(
            seed,
            ara_control::ControlError::bad_request(
                ara_proto::ErrorCode::InvalidLength,
                "invalid server device seed",
            ),
        )?);
        validate_peer_public_key(key.peer_id(), authority)?;
        let mut agreements = Vec::with_capacity(pins.len());
        for p in pins {
            if p.bind_context_hex.len() != 2 * SessionBind::CONTEXT_LEN
                || !(2..=2 * MAX_PREARRANGED_CERT_LEN).contains(&p.client_cert_der_hex.len())
            {
                return Err("prearranged pin field has invalid size".into());
            }
            let context = BindContext::decode(
                &hex::decode(p.bind_context_hex).map_err(|_| "invalid context encoding")?,
            )?;
            validate_peer_public_key(context.client, authority)?;
            let remote_cert = CertificateDer::from(
                hex::decode(p.client_cert_der_hex).map_err(|_| "invalid certificate encoding")?,
            );
            agreements.push(Agreement {
                context,
                remote_cert,
            });
        }
        let network_id = agreements[0].context.network_id;
        let snapshot = SignedSnapshot::decode_frame(Bytes::from(
            hex::decode(signed).map_err(|_| "invalid snapshot encoding")?,
        ))?;
        // Reject out-of-scope/missing roster entries before advancing a durable
        // floor. load_durable still checks the persistent version independently.
        let mut verify = SnapshotVerifier::new(authority, network_id, 0)?;
        let authorized = verify.apply(&snapshot, system_clock()())?;
        let member = |id: PeerId| {
            authorized
                .members
                .iter()
                .any(|m| m.peer_id.as_ref() == id.0)
        };
        if !member(key.peer_id()) || agreements.iter().any(|entry| !member(entry.context.client)) {
            return Err("a prearranged peer is missing from the signed control scope".into());
        }
        let peers = PrearrangedPeers::new(&key, agreements)?;
        Ok(Self {
            key,
            peers,
            network_id,
            snapshot,
        })
    }

    pub(super) async fn serve(self, bind: SocketAddr, state: ControlState) -> Result<()> {
        if bind.ip() != Ipv4Addr::LOCALHOST {
            return Err("prearranged profile requires IPv4 localhost".into());
        }
        let Store::Postgres(pg) = state.store() else {
            return Err("prearranged profile requires a durable PostgreSQL floor".into());
        };
        let scope = ControlScope {
            authority: state.authority_peer_id(),
            network_id: self.network_id,
            server: self.key.peer_id(),
        };
        let listener = TcpListener::bind(bind).await?;
        let trust = ControlTrust::load_durable(scope, pg.clone(), &self.snapshot).await?;
        let stop = CancellationToken::new();
        // A bound address is not a production readiness or enrollment signal.
        println!("prearranged_listen={}", listener.local_addr()?);
        let server = serve_prearranged_peers(
            listener,
            state,
            Arc::new(self.key),
            Arc::new(trust),
            self.peers,
            None,
            stop.clone(),
        );
        tokio::pin!(server);
        #[cfg(unix)]
        {
            use tokio::signal::unix::{SignalKind, signal};
            let mut terminate = signal(SignalKind::terminate())?;
            tokio::select! {
                result = &mut server => result?,
                sig = tokio::signal::ctrl_c() => {
                    sig?;
                    stop.cancel();
                    server.await?;
                }
                _ = terminate.recv() => {
                    stop.cancel();
                    server.await?;
                }
            }
        }
        #[cfg(not(unix))]
        tokio::select! {
            result = &mut server => result?,
            signal = tokio::signal::ctrl_c() => {
                signal?;
                stop.cancel();
                server.await?;
            }
        }
        Ok(())
    }
}

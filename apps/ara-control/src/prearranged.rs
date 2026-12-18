//! Local launcher profile: one peer, pinned out of band; no first-use enrollment.
use ara_control::{
    ControlState, Store,
    model::validate_peer_public_key,
    transport::{Agreement, ControlScope, ControlTrust, serve_prearranged},
};
use ara_identity::{BindContext, DeviceKey};
use ara_proto::{
    PeerId,
    control::{SessionBind, SignedSnapshot},
};
use bytes::Bytes;
use rustls::{RootCertStore, pki_types::CertificateDer};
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
struct PublicPins {
    bind_context_hex: String,
    client_cert_der_hex: String,
    signed_snapshot_hex: String,
}

pub(super) struct Profile {
    key: DeviceKey,
    agreement: Agreement,
    snapshot: SignedSnapshot,
}

impl Profile {
    pub(super) fn read(input: impl Read, seed: &str, authority: PeerId) -> Result<Self> {
        const MAX_CERT: usize = 16 * 1024;
        const MAX_JSON: usize =
            2 * (SignedSnapshot::MAX_LEN + MAX_CERT + SessionBind::CONTEXT_LEN) + 1024;
        let mut raw = Vec::new();
        input.take(MAX_JSON as u64 + 1).read_to_end(&mut raw)?;
        if raw.len() > MAX_JSON {
            return Err("prearranged profile exceeds size limit".into());
        }
        let pins: PublicPins =
            serde_json::from_slice(&raw).map_err(|_| "invalid prearranged profile JSON")?;
        let key = DeviceKey::from_seed(&ara_control::model::parse_hex_fixed::<32>(
            seed,
            ara_control::ControlError::bad_request(
                ara_proto::ErrorCode::InvalidLength,
                "invalid server device seed",
            ),
        )?);
        let context = BindContext::decode(
            &hex::decode(pins.bind_context_hex).map_err(|_| "invalid context encoding")?,
        )?;
        if context.server != key.peer_id() || context.client == context.server {
            return Err(
                "prearranged profile does not identify two distinct peers and this server".into(),
            );
        }
        validate_peer_public_key(context.client, authority)?;
        validate_peer_public_key(context.server, authority)?;
        if pins.client_cert_der_hex.len() > 2 * MAX_CERT
            || pins.signed_snapshot_hex.len() > 2 * SignedSnapshot::MAX_LEN
        {
            return Err("prearranged profile field exceeds size limit".into());
        }
        let remote_cert = CertificateDer::from(
            hex::decode(pins.client_cert_der_hex).map_err(|_| "invalid certificate encoding")?,
        );
        RootCertStore::empty().add(remote_cert.clone())?;
        let snapshot = SignedSnapshot::decode_frame(Bytes::from(
            hex::decode(pins.signed_snapshot_hex).map_err(|_| "invalid snapshot encoding")?,
        ))?;
        Ok(Self {
            key,
            agreement: Agreement {
                context,
                remote_cert,
            },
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
            network_id: self.agreement.context.network_id,
            server: self.key.peer_id(),
        };
        let listener = TcpListener::bind(bind).await?;
        let trust = ControlTrust::load_durable(scope, pg.clone(), &self.snapshot).await?;
        let stop = CancellationToken::new();
        // A bound address is not a production readiness or enrollment signal.
        println!("prearranged_listen={}", listener.local_addr()?);
        let server = serve_prearranged(
            listener,
            state,
            Arc::new(self.key),
            Arc::new(trust),
            self.agreement,
            None,
            stop.clone(),
        );
        tokio::pin!(server);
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

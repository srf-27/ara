use std::{collections::HashSet, sync::Arc};

use ara_proto::{
    ErrorCode, Message, PeerId,
    control::{NetworkSnapshot, SignedSnapshot},
};
use bytes::Bytes;
use ed25519_dalek::{Signature, Signer, VerifyingKey};

use crate::{DeviceKey, verifying_key};

const DOMAIN: &[u8] = b"Ara-Network-Snapshot-v1\0";

fn signable(payload: &[u8]) -> Result<Vec<u8>, ErrorCode> {
    if payload.is_empty() || payload.len() > SignedSnapshot::MAX_PAYLOAD {
        return Err(ErrorCode::InvalidLength);
    }
    Ok([DOMAIN, payload].concat())
}

impl DeviceKey {
    /// The control authority must use a separate key from any device.
    pub fn sign_snapshot(&self, snapshot: &NetworkSnapshot) -> Result<SignedSnapshot, ErrorCode> {
        let payload = Bytes::from(snapshot.encode_to_vec());
        let signature = self.0.sign(&signable(&payload)?);
        Ok(SignedSnapshot {
            payload,
            signature: Bytes::copy_from_slice(&signature.to_bytes()),
        })
    }
}

pub struct SnapshotVerifier {
    authority: VerifyingKey,
    network_id: [u8; 16],
    highest_version: u64,
    current: Option<NetworkSnapshot>,
    source: Arc<()>,
}

impl SnapshotVerifier {
    /// Restore the durable high-water mark for this network and pinned authority.
    pub fn new(
        authority: PeerId,
        network_id: [u8; 16],
        highest_version: u64,
    ) -> Result<Self, ErrorCode> {
        Ok(Self {
            authority: verifying_key(authority)?,
            network_id,
            highest_version,
            current: None,
            source: Arc::new(()),
        })
    }

    pub fn apply(
        &mut self,
        signed: &SignedSnapshot,
        now: u64,
    ) -> Result<&NetworkSnapshot, ErrorCode> {
        let signature =
            Signature::from_slice(&signed.signature).map_err(|_| ErrorCode::InvalidLength)?;
        self.authority
            .verify_strict(&signable(&signed.payload)?, &signature)
            .map_err(|_| ErrorCode::Unauthenticated)?;
        let snapshot =
            NetworkSnapshot::decode(signed.payload.clone()).map_err(|_| ErrorCode::InvalidFrame)?;
        if snapshot.network_id.as_ref() != self.network_id {
            return Err(ErrorCode::Forbidden);
        }
        if snapshot.version <= self.highest_version {
            return Err(ErrorCode::Rollback);
        }
        if snapshot.expires_at_unix_secs <= now {
            return Err(ErrorCode::Expired);
        }
        let mut peers = HashSet::new();
        let mut addresses = HashSet::new();
        for member in &snapshot.members {
            let id = PeerId(
                member
                    .peer_id
                    .as_ref()
                    .try_into()
                    .map_err(|_| ErrorCode::InvalidLength)?,
            );
            verifying_key(id)?;
            if id.0 == self.authority.to_bytes() {
                return Err(ErrorCode::Forbidden);
            }
            if !matches!(member.virtual_ip.len(), 4 | 16)
                || !peers.insert(id)
                || !addresses.insert(&member.virtual_ip)
            {
                return Err(ErrorCode::InvalidFrame);
            }
        }
        self.highest_version = snapshot.version;
        Ok(self.current.insert(snapshot))
    }

    pub(crate) fn source(&self) -> &Arc<()> {
        &self.source
    }

    pub(crate) fn authority_id(&self) -> PeerId {
        PeerId(self.authority.to_bytes())
    }

    pub fn current(&self, now: u64) -> Result<&NetworkSnapshot, ErrorCode> {
        let snapshot = self.current.as_ref().ok_or(ErrorCode::Forbidden)?;
        if snapshot.expires_at_unix_secs <= now {
            return Err(ErrorCode::Expired);
        }
        Ok(snapshot)
    }
}

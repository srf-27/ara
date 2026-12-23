use std::{collections::HashSet, sync::Arc};

use ara_proto::{
    ErrorCode, Message, PeerId,
    control::{NetworkSnapshot, SignedSnapshot},
};
use bytes::Bytes;
use ed25519_dalek::{Signature, Signer, VerifyingKey};

use crate::{DeviceKey, verifying_key};

const DOMAIN: &[u8] = b"Ara-Network-Snapshot-v1\0";

fn check_length(len: usize) -> Result<(), ErrorCode> {
    if len == 0 || len > SignedSnapshot::MAX_PAYLOAD {
        return Err(ErrorCode::InvalidLength);
    }
    Ok(())
}

impl DeviceKey {
    /// The control authority must use a separate key from any device.
    pub fn sign_snapshot(&self, snapshot: &NetworkSnapshot) -> Result<SignedSnapshot, ErrorCode> {
        let len = snapshot.encoded_len();
        check_length(len)?;
        let mut input = Vec::with_capacity(DOMAIN.len() + len);
        input.extend_from_slice(DOMAIN);
        snapshot
            .encode(&mut input)
            .map_err(|_| ErrorCode::InvalidLength)?;
        let signature = self.0.sign(&input);
        Ok(SignedSnapshot {
            payload: Bytes::from(input).slice(DOMAIN.len()..),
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
        check_length(signed.payload.len())?;
        self.authority
            .verify_strict(&[DOMAIN, signed.payload.as_ref()].concat(), &signature)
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

    pub fn highest_version(&self) -> u64 {
        self.highest_version
    }

    pub fn current(&self, now: u64) -> Result<&NetworkSnapshot, ErrorCode> {
        let snapshot = self.current.as_ref().ok_or(ErrorCode::Forbidden)?;
        if snapshot.expires_at_unix_secs <= now {
            return Err(ErrorCode::Expired);
        }
        Ok(snapshot)
    }
}

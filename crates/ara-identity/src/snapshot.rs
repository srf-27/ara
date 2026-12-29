use std::{
    collections::HashSet,
    net::{Ipv4Addr, Ipv6Addr},
    sync::Arc,
};

use ara_proto::{
    ErrorCode, Message, PeerId,
    control::{NetworkSnapshot, SignedSnapshot},
};
use bytes::Bytes;
use ed25519_dalek::{Signature, Signer, VerifyingKey};

use crate::{DeviceKey, verifying_key};

const DOMAIN: &[u8] = b"Ara-Network-Snapshot-v1\0";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ParsedOverlaySubnet {
    V4 { network: u32, prefix: u8 },
    V6 { network: u128, prefix: u8 },
}

fn is_allowed_v4_addr(addr: u32) -> bool {
    let [a, b, _, _] = addr.to_be_bytes();
    (a == 100 && (64..=127).contains(&b))
        || a == 10
        || (a == 172 && (16..=31).contains(&b))
        || (a == 192 && b == 168)
}

fn parse_overlay_subnet(raw: &str) -> Result<ParsedOverlaySubnet, ErrorCode> {
    let (ip_str, pfx_str) = raw.split_once('/').ok_or(ErrorCode::InvalidFrame)?;
    if pfx_str.is_empty()
        || !pfx_str.bytes().all(|b| b.is_ascii_digit())
        || (pfx_str.len() > 1 && pfx_str.starts_with('0'))
    {
        return Err(ErrorCode::InvalidFrame);
    }
    let prefix: u8 = pfx_str.parse().map_err(|_| ErrorCode::InvalidFrame)?;
    if let Ok(v4) = ip_str.parse::<Ipv4Addr>() {
        if !(8..=30).contains(&prefix) {
            return Err(ErrorCode::InvalidFrame);
        }
        let mask = u32::MAX << (32 - prefix);
        let net = u32::from(v4);
        let bcast = net | !mask;
        if (net & mask) != net
            || raw != format!("{v4}/{prefix}")
            || !is_allowed_v4_addr(net)
            || !is_allowed_v4_addr(bcast)
        {
            return Err(ErrorCode::InvalidFrame);
        }
        return Ok(ParsedOverlaySubnet::V4 {
            network: net,
            prefix,
        });
    }
    if let Ok(v6) = ip_str.parse::<Ipv6Addr>() {
        if !(48..=126).contains(&prefix) {
            return Err(ErrorCode::InvalidFrame);
        }
        let mask = u128::MAX << (128 - prefix);
        let net = u128::from(v6);
        let first_byte = (net >> 120) as u8;
        let bcast = net | !mask;
        let last_byte = (bcast >> 120) as u8;
        if (net & mask) != net
            || raw != format!("{v6}/{prefix}")
            || (first_byte & 0xfe) != 0xfc
            || (last_byte & 0xfe) != 0xfc
        {
            return Err(ErrorCode::InvalidFrame);
        }
        return Ok(ParsedOverlaySubnet::V6 {
            network: net,
            prefix,
        });
    }
    Err(ErrorCode::InvalidFrame)
}

fn member_ip_in_subnet(vip: &[u8], subnet: ParsedOverlaySubnet) -> bool {
    match (subnet, vip.len()) {
        (ParsedOverlaySubnet::V4 { network, prefix }, 4) => {
            let mask = u32::MAX << (32 - prefix);
            let bcast = network | !mask;
            let addr = u32::from_be_bytes(vip.try_into().expect("4 bytes"));
            (addr & mask) == network && addr != network && addr != bcast
        }
        (ParsedOverlaySubnet::V6 { network, prefix }, 16) => {
            let mask = u128::MAX << (128 - prefix);
            let addr = u128::from_be_bytes(vip.try_into().expect("16 bytes"));
            (addr & mask) == network && addr != network
        }
        _ => false,
    }
}

fn pair_is_denied(snapshot: &NetworkSnapshot, a: PeerId, b: PeerId) -> bool {
    let (lo, hi) = if a.0 <= b.0 { (a.0, b.0) } else { (b.0, a.0) };
    snapshot
        .denied_pairs
        .binary_search_by(|p| {
            p.peer_a
                .as_ref()
                .cmp(lo.as_slice())
                .then_with(|| p.peer_b.as_ref().cmp(hi.as_slice()))
        })
        .is_ok()
}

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
        let parsed_subnet = match snapshot.subnet_cidr.as_deref() {
            Some(raw) => Some(parse_overlay_subnet(raw)?),
            None => None,
        };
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
            if let Some(sub) = parsed_subnet
                && !member_ip_in_subnet(member.virtual_ip.as_ref(), sub)
            {
                return Err(ErrorCode::InvalidFrame);
            }
        }
        let mut prev_pair: Option<([u8; 32], [u8; 32])> = None;
        for pair in &snapshot.denied_pairs {
            let a: [u8; 32] = pair
                .peer_a
                .as_ref()
                .try_into()
                .map_err(|_| ErrorCode::InvalidLength)?;
            let b: [u8; 32] = pair
                .peer_b
                .as_ref()
                .try_into()
                .map_err(|_| ErrorCode::InvalidLength)?;
            if a >= b
                || prev_pair.is_some_and(|prev| prev >= (a, b))
                || !peers.contains(&PeerId(a))
                || !peers.contains(&PeerId(b))
            {
                return Err(ErrorCode::InvalidFrame);
            }
            prev_pair = Some((a, b));
        }
        self.highest_version = snapshot.version;
        Ok(self.current.insert(snapshot))
    }

    pub fn is_pair_denied(&self, a: PeerId, b: PeerId, now: u64) -> Result<bool, ErrorCode> {
        let snapshot = self.current(now)?;
        Ok(pair_is_denied(snapshot, a, b))
    }

    pub fn subnet_cidr(&self, now: u64) -> Result<Option<String>, ErrorCode> {
        let snapshot = self.current(now)?;
        Ok(snapshot.subnet_cidr.clone())
    }

    pub(crate) fn pair_allowed(snapshot: &NetworkSnapshot, a: PeerId, b: PeerId) -> bool {
        !pair_is_denied(snapshot, a, b)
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

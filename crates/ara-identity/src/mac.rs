use ara_proto::{ErrorCode, RelayHeader};
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use subtle::ConstantTimeEq;
use zeroize::Zeroize;

fn keyed(key: &[u8]) -> Hmac<Sha256> {
    Hmac::<Sha256>::new_from_slice(key).expect("HMAC accepts any key length")
}

fn mac(mut mac: Hmac<Sha256>, parts: &[&[u8]]) -> Hmac<Sha256> {
    for part in parts {
        mac.update(part);
    }
    mac
}

pub fn hmac_sha256_128(key: &[u8], parts: &[&[u8]]) -> [u8; 16] {
    tag128(keyed(key), parts)
}

fn tag128(state: Hmac<Sha256>, parts: &[&[u8]]) -> [u8; 16] {
    let mut tag = [0; 16];
    tag.copy_from_slice(&mac(state, parts).finalize().into_bytes()[..16]);
    tag
}

pub fn verify_hmac_sha256_128(key: &[u8], parts: &[&[u8]], tag: &[u8]) -> Result<(), ErrorCode> {
    let tag = tag.try_into().map_err(|_| ErrorCode::InvalidLength)?;
    verify_tag(keyed(key), parts, tag)
}

fn verify_tag(state: Hmac<Sha256>, parts: &[&[u8]], tag: &[u8; 16]) -> Result<(), ErrorCode> {
    mac(state, parts)
        .verify_truncated_left(tag)
        .map_err(|_| ErrorCode::Unauthenticated)
}

pub fn blake3_keyed_128(key: &[u8; 32], parts: &[&[u8]]) -> [u8; 16] {
    let mut hasher = blake3::Hasher::new_keyed(key);
    for part in parts {
        hasher.update(part);
    }
    let hash = hasher.finalize();
    let mut tag = [0; 16];
    tag.copy_from_slice(&hash.as_bytes()[..16]);
    tag
}

pub fn verify_blake3_keyed_128(
    key: &[u8; 32],
    parts: &[&[u8]],
    tag: &[u8],
) -> Result<(), ErrorCode> {
    let tag: &[u8; 16] = tag.try_into().map_err(|_| ErrorCode::InvalidLength)?;
    let expected = blake3_keyed_128(key, parts);
    if bool::from(expected.ct_eq(tag)) {
        Ok(())
    } else {
        Err(ErrorCode::Unauthenticated)
    }
}

pub fn sign_relay(key: &[u8; 32], route_handle: u64, counter: u32, payload: &[u8]) -> RelayHeader {
    RelaySigner::new(route_handle, *key).sign(counter, payload)
}

/// One keyed MAC per outbound route. Counters remain owned by the route.
pub struct RelaySigner {
    handle: u64,
    key: [u8; 32],
}

impl Drop for RelaySigner {
    fn drop(&mut self) {
        self.key.zeroize();
    }
}

impl RelaySigner {
    pub fn new(handle: u64, key: [u8; 32]) -> Self {
        Self { handle, key }
    }

    pub fn handle(&self) -> u64 {
        self.handle
    }

    pub fn sign(&self, counter: u32, payload: &[u8]) -> RelayHeader {
        let mut header = RelayHeader {
            route_handle: self.handle,
            counter,
            auth_tag: [0; 16],
        };
        header.auth_tag = blake3_keyed_128(&self.key, &[&header.prefix(), payload]);
        header
    }
}

/// One window per inbound route and directional key. Rekey before counter rollover.
pub struct ReplayWindow {
    route_handle: u64,
    key: [u8; 32],
    highest: u32,
    seen: u128,
}

impl Drop for ReplayWindow {
    fn drop(&mut self) {
        self.key.zeroize();
    }
}

impl ReplayWindow {
    pub fn new(route_handle: u64, key: [u8; 32]) -> Self {
        Self {
            route_handle,
            key,
            highest: 0,
            seen: 0,
        }
    }

    pub fn verify(&mut self, header: &RelayHeader, payload: &[u8]) -> Result<(), ErrorCode> {
        if header.route_handle != self.route_handle {
            return Err(ErrorCode::Forbidden);
        }
        verify_blake3_keyed_128(&self.key, &[&header.prefix(), payload], &header.auth_tag)?;
        let counter = header.counter;
        if counter > self.highest {
            self.seen = self.seen.checked_shl(counter - self.highest).unwrap_or(0);
            self.highest = counter;
        }
        let bit = 1u128
            .checked_shl(self.highest - counter)
            .ok_or(ErrorCode::Replay)?;
        if self.seen & bit != 0 {
            return Err(ErrorCode::Replay);
        }
        self.seen |= bit;
        Ok(())
    }
}

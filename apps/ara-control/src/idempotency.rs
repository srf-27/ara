//! Shared transactional write-idempotency types and canonical digest helpers.

use ara_proto::{ErrorCode, PeerId};
use axum::http::{HeaderMap, StatusCode};
use serde::{Serialize, de::DeserializeOwned};

use crate::model::ControlError;

pub const HEADER_IDEMPOTENCY_KEY: &str = "idempotency-key";
pub const HEADER_IDEMPOTENCY_REPLAYED: &str = "idempotency-replayed";
pub const MAX_IDEMPOTENCY_KEY_LEN: usize = 128;
pub const MAX_IDEMPOTENCY_ENTRIES: usize = 16_384;
pub const MAX_IDEMPOTENCY_RESPONSE_BYTES: usize = 1_048_576;
pub const IDEMPOTENCY_TTL_SECS: u64 = 86_400;

const DIGEST_DOMAIN: &[u8] = b"Ara-Control-Idempotency-v1\0";
const LOCK_DOMAIN: &[u8] = b"Ara-Control-Idem-Lock-v1\0";

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct IdempotencyKey(String);

impl IdempotencyKey {
    pub fn parse(raw: &str) -> Result<Self, ControlError> {
        if raw.is_empty()
            || raw.len() > MAX_IDEMPOTENCY_KEY_LEN
            || !raw.bytes().all(|b| (0x21..=0x7e).contains(&b))
        {
            return Err(ControlError::bad_request(
                ErrorCode::InvalidFrame,
                "invalid idempotency-key header",
            ));
        }
        Ok(Self(raw.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

pub fn extract_idempotency_key(
    headers: &HeaderMap,
) -> Result<Option<IdempotencyKey>, ControlError> {
    let mut iter = headers.get_all(HEADER_IDEMPOTENCY_KEY).iter();
    let Some(first) = iter.next() else {
        return Ok(None);
    };
    if iter.next().is_some() {
        return Err(ControlError::bad_request(
            ErrorCode::InvalidFrame,
            "duplicate idempotency-key header",
        ));
    }
    let s = first.to_str().map_err(|_| {
        ControlError::bad_request(ErrorCode::InvalidFrame, "invalid idempotency-key header")
    })?;
    IdempotencyKey::parse(s).map(Some)
}

pub struct IdempotentContext<'a> {
    pub key: &'a IdempotencyKey,
    pub operation: &'a str,
    pub scope_key: &'a str,
    pub digest: [u8; 32],
}

impl<'a> IdempotentContext<'a> {
    pub fn new(
        key: &'a IdempotencyKey,
        operation: &'a str,
        scope_key: &'a str,
        parts: &[&[u8]],
    ) -> Self {
        Self {
            key,
            operation,
            scope_key,
            digest: digest_fields(operation, scope_key, parts),
        }
    }
}

pub struct IdempotentOutcome<T> {
    pub value: T,
    pub replayed: bool,
    pub status_code: Option<u16>,
}

impl<T> IdempotentOutcome<T> {
    pub fn fresh(value: T) -> Self {
        Self {
            value,
            replayed: false,
            status_code: None,
        }
    }

    pub fn replayed(value: T) -> Self {
        Self {
            value,
            replayed: true,
            status_code: None,
        }
    }

    pub fn replayed_status(value: T, status: u16) -> Self {
        Self {
            value,
            replayed: true,
            status_code: Some(status),
        }
    }
}

#[derive(Clone)]
pub struct StoredIdempotency {
    pub operation: String,
    pub scope_key: String,
    pub request_digest: [u8; 32],
    pub response_status: u16,
    pub response_body: Vec<u8>,
    pub created_at_unix_secs: u64,
}

impl StoredIdempotency {
    pub fn verify_match(&self, ctx: &IdempotentContext<'_>) -> Result<(), ControlError> {
        if self.operation != ctx.operation
            || self.scope_key != ctx.scope_key
            || self.request_digest != ctx.digest
        {
            return Err(ControlError::new(
                ErrorCode::Replay,
                StatusCode::CONFLICT,
                "idempotency key reused with different request",
            ));
        }
        Ok(())
    }

    pub fn decode_json<T: DeserializeOwned>(&self) -> Result<T, ControlError> {
        serde_json::from_slice(&self.response_body)
            .map_err(|_| ControlError::internal("corrupt stored idempotency response"))
    }
}

pub fn encode_json_bounded<T: Serialize>(value: &T) -> Result<Vec<u8>, ControlError> {
    let body = serde_json::to_vec(value)
        .map_err(|_| ControlError::internal("failed to serialize idempotency response"))?;
    if body.len() > MAX_IDEMPOTENCY_RESPONSE_BYTES {
        return Err(ControlError::internal("idempotency response exceeds bound"));
    }
    Ok(body)
}

pub fn digest_fields(operation: &str, scope_key: &str, parts: &[&[u8]]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(DIGEST_DOMAIN);
    feed_lp(&mut hasher, operation.as_bytes());
    feed_lp(&mut hasher, scope_key.as_bytes());
    hasher.update(&(parts.len() as u64).to_le_bytes());
    for part in parts {
        feed_lp(&mut hasher, part);
    }
    *hasher.finalize().as_bytes()
}

pub fn advisory_lock_key(operator: PeerId, key: &IdempotencyKey) -> i64 {
    let mut hasher = blake3::Hasher::new();
    hasher.update(LOCK_DOMAIN);
    feed_lp(&mut hasher, &operator.0);
    feed_lp(&mut hasher, key.as_str().as_bytes());
    let digest = hasher.finalize();
    let mut buf = [0u8; 8];
    buf.copy_from_slice(&digest.as_bytes()[..8]);
    i64::from_le_bytes(buf)
}

fn feed_lp(hasher: &mut blake3::Hasher, bytes: &[u8]) {
    hasher.update(&(bytes.len() as u64).to_le_bytes());
    hasher.update(bytes);
}

pub fn opt_u64_bytes(v: Option<u64>) -> [u8; 9] {
    let mut out = [0u8; 9];
    if let Some(val) = v {
        out[0] = 1;
        out[1..].copy_from_slice(&val.to_le_bytes());
    }
    out
}

pub fn opt_str_bytes(v: Option<&str>) -> &[u8] {
    v.map(str::trim).unwrap_or("").as_bytes()
}

//! Shared store constants, types, and validation helpers backed by unified `SqliteStore`.

use ara_proto::ErrorCode;

use crate::model::ControlError;
pub use crate::sqlite::{Clock, SqliteStore, Store, system_clock};

pub const MAX_PASSKEY_TTL_SECS: u64 = 365 * 24 * 3600;
pub const MAX_PASSKEYS_PER_SCOPE: usize = 256;
pub const MAX_IDEMPOTENCY_PER_PRINCIPAL: usize = 64;

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct RevokePasskeyOutcome {
    pub revoked_peers: Vec<ara_proto::PeerId>,
    pub snapshots_bumped: u64,
    pub untracked_redemptions: u32,
}

pub(crate) fn validate_passkey_create_req(
    req: &crate::model::CreatePasskeyRequest,
    now: u64,
) -> Result<(String, Option<u64>, Option<u32>), ControlError> {
    let label = req.label.trim().to_owned();
    if label.chars().count() > ara_proto::passkey::MAX_PASSKEY_LABEL_LEN {
        return Err(ControlError::bad_request(
            ErrorCode::InvalidLength,
            "passkey label exceeds 128 characters",
        ));
    }
    let expires_at = match req.ttl_secs {
        Some(0) => {
            return Err(ControlError::bad_request(
                ErrorCode::InvalidFrame,
                "passkey ttl_secs must be positive",
            ));
        }
        Some(ttl) if ttl > MAX_PASSKEY_TTL_SECS => {
            return Err(ControlError::bad_request(
                ErrorCode::InvalidFrame,
                "passkey ttl_secs exceeds 365 days",
            ));
        }
        Some(ttl) => Some(now.checked_add(ttl).ok_or_else(|| {
            ControlError::bad_request(ErrorCode::InvalidFrame, "passkey expiry overflow")
        })?),
        None => None,
    };
    if matches!(req.max_uses, Some(0)) {
        return Err(ControlError::bad_request(
            ErrorCode::InvalidFrame,
            "passkey max_uses must be positive",
        ));
    }
    Ok((label, expires_at, req.max_uses))
}

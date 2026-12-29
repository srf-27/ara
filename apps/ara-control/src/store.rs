use std::{
    collections::{BTreeMap, HashMap, HashSet},
    str::FromStr,
    sync::{Arc, Mutex},
    time::{SystemTime, UNIX_EPOCH},
};

use ara_identity::DeviceKey;
use ara_proto::{
    ErrorCode, PeerId,
    passkey::{
        MAX_PASSKEY_LABEL_LEN, PASSKEY_KEY_ID_LEN, PASSKEY_SECRET_LEN, PasskeyKind, PasskeyToken,
    },
};
use ipnet::IpNet;

use crate::{
    idempotency::{
        IDEMPOTENCY_TTL_SECS, IdempotencyKey, IdempotentContext, IdempotentOutcome,
        MAX_IDEMPOTENCY_ENTRIES, StoredIdempotency, encode_json_bounded, opt_str_bytes,
        opt_u64_bytes,
    },
    model::{
        AclRuleDto, BootstrapDirectoryConfig, CandidateEndpoint, CandidateLeaseDto, ControlError,
        CreatePasskeyRequest, CreatePasskeyResponse, CreateRoomRequest, CreateRoomResponse,
        DEFAULT_OFFLINE_GRACE_SECS, DEFAULT_ROOM_CODE_TTL_SECS, DEFAULT_SNAPSHOT_TTL_SECS,
        DeleteAclRuleRequest, DeviceSummaryDto, DirectoryResponse, FileGrantEntryDto,
        FileGrantRequest, IngressEndpoint, JoinRoomResponse, MAX_CANDIDATE_LEASE_SECS,
        MAX_CANDIDATES_PER_PEER, MAX_ROOM_CODE_ATTEMPTS, MIN_CANDIDATE_LEASE_SECS,
        PasskeySummaryDto, PublishSnapshotRequest, PublishedSnapshot, RedactedRoomCode,
        RedeemPasskeyResponse, RegisterDeviceResponse, RelayDirectoryEntry, RelayHeartbeatRequest,
        RelayInterconnectPolicy, RoomSummaryDto, RotateRoomCodeResponse, SnapshotEnvelopeDto,
        SnapshotMemberInput, UpsertCandidatesRequest, allocate_virtual_ip, compute_device_token,
        compute_passkey_mac, compute_room_code_mac, default_room_subnet, format_virtual_ip,
        i64_from_u64, mint_and_verify_snapshot, parse_network_id, parse_peer_id, random_bytes,
        validate_peer_public_key, validate_snapshot_windows, validate_subnet, verify_device_token,
    },
    pg::PgStore,
};

pub const MAX_PASSKEY_TTL_SECS: u64 = 365 * 24 * 3600;
pub const MAX_PASSKEYS_PER_SCOPE: usize = 256;
pub const MAX_IDEMPOTENCY_PER_PRINCIPAL: usize = 64;
pub const MAX_MEM_DEVICES: usize = 20_000;
pub const MAX_MEM_ROOMS: usize = 4_096;

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct RevokePasskeyOutcome {
    pub revoked_peers: Vec<PeerId>,
    pub snapshots_bumped: u64,
    pub untracked_redemptions: u32,
}

pub type Clock = Arc<dyn Fn() -> u64 + Send + Sync>;

pub fn system_clock() -> Clock {
    Arc::new(|| {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs()
    })
}

#[derive(Clone)]
pub enum Store {
    Memory(MemStore),
    Postgres(PgStore),
}

impl Store {
    pub async fn health_check(&self) -> Result<(), ControlError> {
        match self {
            Self::Memory(_) => Ok(()),
            Self::Postgres(pg) => pg.health_check().await,
        }
    }

    pub async fn seed_directory(
        &self,
        cfg: &BootstrapDirectoryConfig,
        authority_id: PeerId,
        now: u64,
    ) -> Result<(), ControlError> {
        match self {
            Self::Memory(mem) => mem.seed_directory(cfg, authority_id, now),
            Self::Postgres(pg) => pg.seed_directory(cfg, authority_id, now).await,
        }
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "idempotent device registration passes explicit auth and replay fields"
    )]
    pub async fn register_device_idempotent(
        &self,
        peer_id: PeerId,
        display_name: &str,
        presented_token: Option<&[u8]>,
        authority_id: PeerId,
        hmac_secret: &[u8; 32],
        now: u64,
        idem_key: Option<&IdempotencyKey>,
    ) -> Result<IdempotentOutcome<RegisterDeviceResponse>, ControlError> {
        match self {
            Self::Memory(mem) => mem.register_device_idempotent(
                peer_id,
                display_name,
                presented_token,
                authority_id,
                hmac_secret,
                now,
                idem_key,
            ),
            Self::Postgres(pg) => {
                pg.register_device_idempotent(
                    peer_id,
                    display_name,
                    presented_token,
                    authority_id,
                    hmac_secret,
                    now,
                    idem_key,
                )
                .await
            }
        }
    }

    pub async fn register_device(
        &self,
        peer_id: PeerId,
        display_name: &str,
        presented_token: Option<&[u8]>,
        authority_id: PeerId,
        hmac_secret: &[u8; 32],
        now: u64,
    ) -> Result<RegisterDeviceResponse, ControlError> {
        Ok(self
            .register_device_idempotent(
                peer_id,
                display_name,
                presented_token,
                authority_id,
                hmac_secret,
                now,
                None,
            )
            .await?
            .value)
    }

    pub async fn authenticate_device(
        &self,
        peer_id: PeerId,
        presented_token: &[u8],
        hmac_secret: &[u8; 32],
    ) -> Result<(), ControlError> {
        match self {
            Self::Memory(mem) => mem.authenticate_device(peer_id, presented_token, hmac_secret),
            Self::Postgres(pg) => {
                pg.authenticate_device(peer_id, presented_token, hmac_secret)
                    .await
            }
        }
    }

    pub async fn create_room_idempotent(
        &self,
        owner: PeerId,
        req: CreateRoomRequest,
        authority_key: &DeviceKey,
        hmac_secret: &[u8; 32],
        now: u64,
        idem_key: Option<&IdempotencyKey>,
    ) -> Result<IdempotentOutcome<CreateRoomResponse>, ControlError> {
        match self {
            Self::Memory(mem) => {
                mem.create_room_idempotent(owner, req, authority_key, hmac_secret, now, idem_key)
            }
            Self::Postgres(pg) => {
                pg.create_room_idempotent(owner, req, authority_key, hmac_secret, now, idem_key)
                    .await
            }
        }
    }

    pub async fn create_room(
        &self,
        owner: PeerId,
        req: CreateRoomRequest,
        authority_key: &DeviceKey,
        hmac_secret: &[u8; 32],
        now: u64,
    ) -> Result<CreateRoomResponse, ControlError> {
        Ok(self
            .create_room_idempotent(owner, req, authority_key, hmac_secret, now, None)
            .await?
            .value)
    }

    pub async fn join_room_idempotent(
        &self,
        peer: PeerId,
        code: &RedactedRoomCode,
        authority_key: &DeviceKey,
        hmac_secret: &[u8; 32],
        now: u64,
        idem_key: Option<&IdempotencyKey>,
    ) -> Result<IdempotentOutcome<JoinRoomResponse>, ControlError> {
        match self {
            Self::Memory(mem) => {
                mem.join_room_idempotent(peer, code, authority_key, hmac_secret, now, idem_key)
            }
            Self::Postgres(pg) => {
                pg.join_room_idempotent(peer, code, authority_key, hmac_secret, now, idem_key)
                    .await
            }
        }
    }

    pub async fn join_room(
        &self,
        peer: PeerId,
        code: &RedactedRoomCode,
        authority_key: &DeviceKey,
        hmac_secret: &[u8; 32],
        now: u64,
    ) -> Result<JoinRoomResponse, ControlError> {
        Ok(self
            .join_room_idempotent(peer, code, authority_key, hmac_secret, now, None)
            .await?
            .value)
    }

    pub async fn publish_snapshot_envelope_idempotent(
        &self,
        caller: PeerId,
        network_id: [u8; 16],
        req: PublishSnapshotRequest,
        authority_key: &DeviceKey,
        now: u64,
        idem_key: Option<&IdempotencyKey>,
    ) -> Result<IdempotentOutcome<SnapshotEnvelopeDto>, ControlError> {
        match self {
            Self::Memory(mem) => mem.publish_snapshot_envelope_idempotent(
                caller,
                network_id,
                req,
                authority_key,
                now,
                idem_key,
            ),
            Self::Postgres(pg) => {
                pg.publish_snapshot_envelope_idempotent(
                    caller,
                    network_id,
                    req,
                    authority_key,
                    now,
                    idem_key,
                )
                .await
            }
        }
    }

    pub async fn publish_snapshot(
        &self,
        caller: PeerId,
        network_id: [u8; 16],
        req: PublishSnapshotRequest,
        authority_key: &DeviceKey,
        now: u64,
    ) -> Result<PublishedSnapshot, ControlError> {
        match self {
            Self::Memory(mem) => mem.publish_snapshot(caller, network_id, req, authority_key, now),
            Self::Postgres(pg) => {
                pg.publish_snapshot(caller, network_id, req, authority_key, now)
                    .await
            }
        }
    }

    pub async fn get_latest_snapshot(
        &self,
        caller: PeerId,
        network_id: [u8; 16],
        authority_key: &DeviceKey,
        now: u64,
    ) -> Result<PublishedSnapshot, ControlError> {
        match self {
            Self::Memory(mem) => mem.get_latest_snapshot(caller, network_id, authority_key, now),
            Self::Postgres(pg) => {
                pg.get_latest_snapshot(caller, network_id, authority_key, now)
                    .await
            }
        }
    }

    pub async fn set_acl_rule_idempotent(
        &self,
        caller: PeerId,
        network_id: [u8; 16],
        rule: AclRuleDto,
        authority_key: &DeviceKey,
        now: u64,
        idem_key: Option<&IdempotencyKey>,
    ) -> Result<IdempotentOutcome<()>, ControlError> {
        match self {
            Self::Memory(mem) => {
                mem.set_acl_rule_idempotent(caller, network_id, rule, authority_key, now, idem_key)
            }
            Self::Postgres(pg) => {
                pg.set_acl_rule_idempotent(caller, network_id, rule, authority_key, now, idem_key)
                    .await
            }
        }
    }

    pub async fn set_acl_rule(
        &self,
        caller: PeerId,
        network_id: [u8; 16],
        rule: AclRuleDto,
        authority_key: &DeviceKey,
        now: u64,
    ) -> Result<(), ControlError> {
        self.set_acl_rule_idempotent(caller, network_id, rule, authority_key, now, None)
            .await?;
        Ok(())
    }

    pub async fn room_has_network_denies(
        &self,
        network_id: [u8; 16],
    ) -> Result<bool, ControlError> {
        match self {
            Self::Memory(mem) => Ok(mem.room_has_network_denies(network_id)),
            Self::Postgres(pg) => pg.room_has_network_denies(network_id).await,
        }
    }

    pub async fn room_code_has_network_denies(
        &self,
        code: &RedactedRoomCode,
        hmac_secret: &[u8; 32],
    ) -> Result<bool, ControlError> {
        let code_mac = compute_room_code_mac(hmac_secret, code);
        match self {
            Self::Memory(mem) => Ok(mem.room_code_has_network_denies(&code_mac)),
            Self::Postgres(pg) => pg.room_code_has_network_denies(&code_mac).await,
        }
    }

    pub async fn list_acl_rules(
        &self,
        caller: PeerId,
        network_id: [u8; 16],
    ) -> Result<Vec<AclRuleDto>, ControlError> {
        match self {
            Self::Memory(mem) => mem.list_acl_rules(caller, network_id),
            Self::Postgres(pg) => pg.list_acl_rules(caller, network_id).await,
        }
    }

    pub async fn set_file_grant_envelope_idempotent(
        &self,
        caller: PeerId,
        network_id: [u8; 16],
        req: FileGrantRequest,
        authority_key: &DeviceKey,
        now: u64,
        idem_key: Option<&IdempotencyKey>,
    ) -> Result<IdempotentOutcome<SnapshotEnvelopeDto>, ControlError> {
        match self {
            Self::Memory(mem) => mem.set_file_grant_envelope_idempotent(
                caller,
                network_id,
                req,
                authority_key,
                now,
                idem_key,
            ),
            Self::Postgres(pg) => {
                pg.set_file_grant_envelope_idempotent(
                    caller,
                    network_id,
                    req,
                    authority_key,
                    now,
                    idem_key,
                )
                .await
            }
        }
    }

    pub async fn set_file_grant(
        &self,
        caller: PeerId,
        network_id: [u8; 16],
        req: FileGrantRequest,
        authority_key: &DeviceKey,
        now: u64,
    ) -> Result<PublishedSnapshot, ControlError> {
        match self {
            Self::Memory(mem) => mem.set_file_grant(caller, network_id, req, authority_key, now),
            Self::Postgres(pg) => {
                pg.set_file_grant(caller, network_id, req, authority_key, now)
                    .await
            }
        }
    }

    pub async fn revoke_member_envelope_idempotent(
        &self,
        caller: PeerId,
        network_id: [u8; 16],
        target: PeerId,
        authority_key: &DeviceKey,
        now: u64,
        idem_key: Option<&IdempotencyKey>,
    ) -> Result<IdempotentOutcome<SnapshotEnvelopeDto>, ControlError> {
        match self {
            Self::Memory(mem) => mem.revoke_member_envelope_idempotent(
                caller,
                network_id,
                target,
                authority_key,
                now,
                idem_key,
            ),
            Self::Postgres(pg) => {
                pg.revoke_member_envelope_idempotent(
                    caller,
                    network_id,
                    target,
                    authority_key,
                    now,
                    idem_key,
                )
                .await
            }
        }
    }

    pub async fn revoke_member(
        &self,
        caller: PeerId,
        network_id: [u8; 16],
        target: PeerId,
        authority_key: &DeviceKey,
        now: u64,
    ) -> Result<PublishedSnapshot, ControlError> {
        match self {
            Self::Memory(mem) => mem.revoke_member(caller, network_id, target, authority_key, now),
            Self::Postgres(pg) => {
                pg.revoke_member(caller, network_id, target, authority_key, now)
                    .await
            }
        }
    }

    pub async fn upsert_candidates_idempotent(
        &self,
        caller: PeerId,
        network_id: [u8; 16],
        req: UpsertCandidatesRequest,
        now: u64,
        idem_key: Option<&IdempotencyKey>,
    ) -> Result<IdempotentOutcome<CandidateLeaseDto>, ControlError> {
        match self {
            Self::Memory(mem) => {
                mem.upsert_candidates_idempotent(caller, network_id, req, now, idem_key)
            }
            Self::Postgres(pg) => {
                pg.upsert_candidates_idempotent(caller, network_id, req, now, idem_key)
                    .await
            }
        }
    }

    pub async fn upsert_candidates(
        &self,
        caller: PeerId,
        network_id: [u8; 16],
        req: UpsertCandidatesRequest,
        now: u64,
    ) -> Result<CandidateLeaseDto, ControlError> {
        Ok(self
            .upsert_candidates_idempotent(caller, network_id, req, now, None)
            .await?
            .value)
    }

    pub async fn list_candidates(
        &self,
        caller: PeerId,
        network_id: [u8; 16],
        now: u64,
    ) -> Result<Vec<CandidateLeaseDto>, ControlError> {
        match self {
            Self::Memory(mem) => mem.list_candidates(caller, network_id, now),
            Self::Postgres(pg) => pg.list_candidates(caller, network_id, now).await,
        }
    }

    pub async fn get_directory(
        &self,
        local_region: &str,
        authority_id: PeerId,
        now: u64,
    ) -> Result<DirectoryResponse, ControlError> {
        i64_from_u64(now)?;
        match self {
            Self::Memory(mem) => Ok(mem.get_directory(local_region, authority_id, now)),
            Self::Postgres(pg) => pg.get_directory(local_region, authority_id, now).await,
        }
    }

    pub async fn list_devices(&self) -> Result<Vec<DeviceSummaryDto>, ControlError> {
        match self {
            Self::Memory(mem) => Ok(mem.list_devices()),
            Self::Postgres(pg) => pg.list_devices().await,
        }
    }

    pub async fn revoke_device(
        &self,
        target: PeerId,
        authority_key: &DeviceKey,
        now: u64,
    ) -> Result<u64, ControlError> {
        match self {
            Self::Memory(mem) => mem.revoke_device(target, authority_key, now),
            Self::Postgres(pg) => pg.revoke_device(target, authority_key, now).await,
        }
    }

    pub async fn list_rooms(&self, caller: PeerId) -> Result<Vec<RoomSummaryDto>, ControlError> {
        match self {
            Self::Memory(mem) => mem.list_rooms(caller),
            Self::Postgres(pg) => pg.list_rooms(caller).await,
        }
    }

    pub async fn leave_room(
        &self,
        caller: PeerId,
        network_id: [u8; 16],
        authority_key: &DeviceKey,
        now: u64,
    ) -> Result<Option<SnapshotEnvelopeDto>, ControlError> {
        match self {
            Self::Memory(mem) => mem.leave_room(caller, network_id, authority_key, now),
            Self::Postgres(pg) => pg.leave_room(caller, network_id, authority_key, now).await,
        }
    }

    pub(crate) async fn remove_expired_rooms(
        &self,
        cutoff: u64,
    ) -> Result<Vec<[u8; 16]>, ControlError> {
        match self {
            Self::Postgres(pg) => pg.remove_expired_rooms(cutoff).await,
            Self::Memory(mem) => {
                let mut guard = mem.lock();
                let mut removed = Vec::new();
                guard.rooms.retain(|id, r| {
                    let lease_expires = r
                        .latest_snapshot
                        .issued_at_unix_secs
                        .saturating_add(r.snapshot_ttl_secs)
                        .saturating_add(r.offline_grace_secs);
                    if lease_expires > cutoff {
                        return true;
                    }
                    removed.push(*id);
                    false
                });
                let MemInner {
                    room_code_index,
                    rooms,
                    passkeys,
                    passkey_mac_index,
                    passkey_redemptions,
                    ..
                } = &mut *guard;
                room_code_index.retain(|_, id| rooms.contains_key(id));
                passkeys.retain(|_, k| k.network_id.is_none_or(|id| rooms.contains_key(&id)));
                passkey_mac_index.retain(|_, id| passkeys.contains_key(id));
                passkey_redemptions.retain(|id, _| passkeys.contains_key(id));
                Ok(removed)
            }
        }
    }

    pub async fn delete_room(
        &self,
        caller: PeerId,
        network_id: [u8; 16],
    ) -> Result<(), ControlError> {
        match self {
            Self::Memory(mem) => mem.delete_room(caller, network_id),
            Self::Postgres(pg) => pg.delete_room(caller, network_id).await,
        }
    }

    pub async fn rotate_room_code(
        &self,
        caller: PeerId,
        network_id: [u8; 16],
        hmac_secret: &[u8; 32],
        now: u64,
    ) -> Result<RotateRoomCodeResponse, ControlError> {
        match self {
            Self::Memory(mem) => mem.rotate_room_code(caller, network_id, hmac_secret, now),
            Self::Postgres(pg) => {
                pg.rotate_room_code(caller, network_id, hmac_secret, now)
                    .await
            }
        }
    }

    pub async fn delete_acl_rule(
        &self,
        caller: PeerId,
        network_id: [u8; 16],
        req: DeleteAclRuleRequest,
        authority_key: &DeviceKey,
        now: u64,
    ) -> Result<(), ControlError> {
        match self {
            Self::Memory(mem) => mem.delete_acl_rule(caller, network_id, req, authority_key, now),
            Self::Postgres(pg) => {
                pg.delete_acl_rule(caller, network_id, req, authority_key, now)
                    .await
            }
        }
    }

    pub async fn list_file_grants(
        &self,
        caller: PeerId,
        network_id: [u8; 16],
    ) -> Result<Vec<FileGrantEntryDto>, ControlError> {
        match self {
            Self::Memory(mem) => mem.list_file_grants(caller, network_id),
            Self::Postgres(pg) => pg.list_file_grants(caller, network_id).await,
        }
    }

    pub async fn heartbeat_relay(
        &self,
        relay_id: &str,
        req: RelayHeartbeatRequest,
        now: u64,
    ) -> Result<RelayDirectoryEntry, ControlError> {
        match self {
            Self::Memory(mem) => mem.heartbeat_relay(relay_id, req, now),
            Self::Postgres(pg) => pg.heartbeat_relay(relay_id, req, now).await,
        }
    }

    #[expect(clippy::too_many_arguments)]
    pub async fn register_device_with_passkey(
        &self,
        peer_id: PeerId,
        display_name: &str,
        presented_token: Option<&[u8]>,
        require_enrollment_passkey: bool,
        enrollment_secret: Option<&[u8]>,
        authority_id: PeerId,
        hmac_secret: &[u8; 32],
        now: u64,
        idem_key: Option<&IdempotencyKey>,
    ) -> Result<IdempotentOutcome<RegisterDeviceResponse>, ControlError> {
        match self {
            Self::Memory(mem) => mem.register_device_with_passkey(
                peer_id,
                display_name,
                presented_token,
                require_enrollment_passkey,
                enrollment_secret,
                authority_id,
                hmac_secret,
                now,
                idem_key,
            ),
            Self::Postgres(pg) => {
                pg.register_device_with_passkey(
                    peer_id,
                    display_name,
                    presented_token,
                    require_enrollment_passkey,
                    enrollment_secret,
                    authority_id,
                    hmac_secret,
                    now,
                    idem_key,
                )
                .await
            }
        }
    }

    #[expect(clippy::too_many_arguments)]
    pub async fn create_passkey(
        &self,
        caller: Option<PeerId>,
        network_id: Option<[u8; 16]>,
        req: CreatePasskeyRequest,
        control_url: &str,
        authority_peer_id: PeerId,
        hmac_secret: &[u8; 32],
        now: u64,
    ) -> Result<CreatePasskeyResponse, ControlError> {
        match self {
            Self::Memory(mem) => mem.create_passkey(
                caller,
                network_id,
                req,
                control_url,
                authority_peer_id,
                hmac_secret,
                now,
            ),
            Self::Postgres(pg) => {
                pg.create_passkey(
                    caller,
                    network_id,
                    req,
                    control_url,
                    authority_peer_id,
                    hmac_secret,
                    now,
                )
                .await
            }
        }
    }

    pub async fn list_passkeys(
        &self,
        caller: Option<PeerId>,
        network_id: Option<[u8; 16]>,
    ) -> Result<Vec<PasskeySummaryDto>, ControlError> {
        match self {
            Self::Memory(mem) => mem.list_passkeys(caller, network_id),
            Self::Postgres(pg) => pg.list_passkeys(caller, network_id).await,
        }
    }

    pub async fn revoke_passkey(
        &self,
        caller: Option<PeerId>,
        network_id: Option<[u8; 16]>,
        key_id: [u8; PASSKEY_KEY_ID_LEN],
        authority_key: &DeviceKey,
        now: u64,
    ) -> Result<RevokePasskeyOutcome, ControlError> {
        match self {
            Self::Memory(mem) => mem.revoke_passkey(caller, network_id, key_id, authority_key, now),
            Self::Postgres(pg) => {
                pg.revoke_passkey(caller, network_id, key_id, authority_key, now)
                    .await
            }
        }
    }

    #[expect(clippy::too_many_arguments)]
    pub async fn redeem_passkey(
        &self,
        peer_id: PeerId,
        display_name: &str,
        presented_token: Option<&[u8]>,
        secret: &[u8],
        authority_key: &DeviceKey,
        hmac_secret: &[u8; 32],
        now: u64,
    ) -> Result<RedeemPasskeyResponse, ControlError> {
        self.redeem_passkey_with_policy(
            peer_id,
            display_name,
            presented_token,
            secret,
            authority_key,
            hmac_secret,
            false,
            now,
        )
        .await
    }

    #[expect(clippy::too_many_arguments)]
    pub async fn redeem_passkey_with_policy(
        &self,
        peer_id: PeerId,
        display_name: &str,
        presented_token: Option<&[u8]>,
        secret: &[u8],
        authority_key: &DeviceKey,
        hmac_secret: &[u8; 32],
        restrict_new_device_to_enrollment: bool,
        now: u64,
    ) -> Result<RedeemPasskeyResponse, ControlError> {
        match self {
            Self::Memory(mem) => mem.redeem_passkey_with_policy(
                peer_id,
                display_name,
                presented_token,
                secret,
                authority_key,
                hmac_secret,
                restrict_new_device_to_enrollment,
                now,
            ),
            Self::Postgres(pg) => {
                pg.redeem_passkey_with_policy(
                    peer_id,
                    display_name,
                    presented_token,
                    secret,
                    authority_key,
                    hmac_secret,
                    restrict_new_device_to_enrollment,
                    now,
                )
                .await
            }
        }
    }
}

pub(crate) fn validate_passkey_create_req(
    req: &CreatePasskeyRequest,
    now: u64,
) -> Result<(String, Option<u64>, Option<u32>), ControlError> {
    let label = req.label.trim().to_owned();
    if label.chars().count() > MAX_PASSKEY_LABEL_LEN {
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
        Some(ttl) => {
            let exp = now.checked_add(ttl).ok_or_else(|| {
                ControlError::bad_request(ErrorCode::InvalidFrame, "timestamp overflow")
            })?;
            i64_from_u64(exp)?;
            Some(exp)
        }
        None => None,
    };
    let max_uses = match req.max_uses {
        Some(0) => {
            return Err(ControlError::bad_request(
                ErrorCode::InvalidFrame,
                "passkey max_uses must be positive",
            ));
        }
        Some(m) if i32::try_from(m).is_err() => {
            return Err(ControlError::bad_request(
                ErrorCode::InvalidFrame,
                "passkey max_uses exceeds i32::MAX",
            ));
        }
        other => other,
    };
    i64_from_u64(now)?;
    Ok((label, expires_at, max_uses))
}

#[expect(clippy::too_many_arguments)]
pub(crate) fn build_created_passkey_response(
    kind: PasskeyKind,
    network_id: Option<[u8; 16]>,
    key_id: [u8; PASSKEY_KEY_ID_LEN],
    secret: [u8; PASSKEY_SECRET_LEN],
    label: String,
    expires_at_unix_secs: Option<u64>,
    max_uses: Option<u32>,
    created_at_unix_secs: u64,
    control_url: &str,
    authority_peer_id: PeerId,
) -> Result<CreatePasskeyResponse, ControlError> {
    let tok = PasskeyToken {
        version: ara_proto::passkey::PASSKEY_VERSION,
        kind,
        control_url: control_url.trim_end_matches('/').to_owned(),
        authority_peer_id,
        secret: secret.to_vec(),
        key_id,
        label: label.clone(),
        expires_at_unix_secs,
        max_uses,
    };
    let passkey_token = tok
        .encode_token()
        .map_err(|_| ControlError::bad_request(ErrorCode::InvalidFrame, "invalid passkey url"))?;
    let kind_str = match kind {
        PasskeyKind::Enrollment => "enrollment",
        PasskeyKind::Unspecified => {
            return Err(ControlError::internal("invalid passkey kind"));
        }
    };
    Ok(CreatePasskeyResponse {
        key_id: hex::encode(key_id),
        kind: kind_str.to_owned(),
        network_id: network_id.map(hex::encode),
        label,
        passkey_token,
        expires_at_unix_secs,
        max_uses,
        created_at_unix_secs,
    })
}

pub(crate) fn validate_display_name(name: &str) -> Result<&str, ControlError> {
    let trimmed = name.trim();
    if trimmed.chars().count() > 128 {
        return Err(ControlError::bad_request(
            ErrorCode::InvalidLength,
            "display_name exceeds 128 characters",
        ));
    }
    Ok(trimmed)
}

pub(crate) fn validate_room_name(name: &str) -> Result<&str, ControlError> {
    let trimmed = name.trim();
    let len = trimmed.chars().count();
    if !(1..=128).contains(&len) {
        return Err(ControlError::bad_request(
            ErrorCode::InvalidLength,
            "room_name must be 1..=128 characters",
        ));
    }
    Ok(trimmed)
}

pub(crate) fn validate_candidates_req(req: &UpsertCandidatesRequest) -> Result<(), ControlError> {
    if i64::try_from(req.generation).is_err() {
        return Err(ControlError::bad_request(
            ErrorCode::InvalidFrame,
            "generation out of i64 range",
        ));
    }
    if !(MIN_CANDIDATE_LEASE_SECS..=MAX_CANDIDATE_LEASE_SECS).contains(&req.ttl_secs) {
        return Err(ControlError::bad_request(
            ErrorCode::InvalidFrame,
            "candidate lease ttl_secs must be in [5, 120]",
        ));
    }
    if req.candidates.is_empty() || req.candidates.len() > MAX_CANDIDATES_PER_PEER {
        return Err(ControlError::bad_request(
            ErrorCode::InvalidLength,
            "candidates count must be in [1, 16]",
        ));
    }
    Ok(())
}

#[derive(Clone, Default)]
pub struct MemStore {
    // Purely synchronous guard; NEVER held across an `.await` boundary.
    inner: Arc<Mutex<MemInner>>,
}

#[derive(Default)]
struct MemInner {
    devices: HashMap<PeerId, DeviceRow>,
    rooms: HashMap<[u8; 16], RoomRow>,
    room_code_index: HashMap<[u8; 16], [u8; 16]>,
    ingresses: BTreeMap<String, IngressEndpoint>,
    relays: BTreeMap<String, RelayRecord>,
    // Retired relay keys cannot be recycled as client identities.
    reserved_relay_ids: HashSet<PeerId>,
    interconnects: BTreeMap<(String, String), RelayInterconnectPolicy>,
    idempotency: HashMap<(PeerId, String), StoredIdempotency>,
    passkeys: HashMap<[u8; PASSKEY_KEY_ID_LEN], PasskeyRow>,
    passkey_mac_index: HashMap<[u8; 16], [u8; PASSKEY_KEY_ID_LEN]>,
    passkey_redemptions: HashMap<[u8; PASSKEY_KEY_ID_LEN], HashSet<PeerId>>,
}

#[derive(Clone)]
struct PasskeyRow {
    key_id: [u8; PASSKEY_KEY_ID_LEN],
    kind: PasskeyKind,
    network_id: Option<[u8; 16]>,
    label: String,
    expires_at_unix_secs: Option<u64>,
    max_uses: Option<u32>,
    use_count: u32,
    created_at_unix_secs: u64,
    revoked_at_unix_secs: Option<u64>,
}

impl PasskeyRow {
    fn summary(&self) -> PasskeySummaryDto {
        PasskeySummaryDto {
            key_id: hex::encode(self.key_id),
            kind: match self.kind {
                PasskeyKind::Enrollment => "enrollment",
                PasskeyKind::Unspecified => "unspecified",
            }
            .to_owned(),
            network_id: self.network_id.map(hex::encode),
            label: self.label.clone(),
            expires_at_unix_secs: self.expires_at_unix_secs,
            max_uses: self.max_uses,
            use_count: self.use_count,
            created_at_unix_secs: self.created_at_unix_secs,
            revoked_at_unix_secs: self.revoked_at_unix_secs,
        }
    }

    fn check_usable(&self, now: u64) -> Result<(), ControlError> {
        if self.revoked_at_unix_secs.is_some() {
            return Err(ControlError::forbidden("passkey has been revoked"));
        }
        if self.expires_at_unix_secs.is_some_and(|exp| exp <= now) {
            return Err(ControlError::expired("passkey has expired"));
        }
        if self.max_uses.is_some_and(|max| self.use_count >= max) {
            return Err(ControlError::forbidden("passkey usage limit reached"));
        }
        Ok(())
    }
}

fn check_mem_idem(
    map: &HashMap<(PeerId, String), StoredIdempotency>,
    operator: PeerId,
    ctx: &IdempotentContext<'_>,
) -> Result<Option<StoredIdempotency>, ControlError> {
    let key = (operator, ctx.key.as_str().to_owned());
    if let Some(existing) = map.get(&key) {
        existing.verify_match(ctx)?;
        return Ok(Some(existing.clone()));
    }
    Ok(None)
}

fn save_mem_idem(
    map: &mut HashMap<(PeerId, String), StoredIdempotency>,
    operator: PeerId,
    ctx: &IdempotentContext<'_>,
    status: u16,
    body: Vec<u8>,
    now: u64,
) -> Result<(), ControlError> {
    let key = (operator, ctx.key.as_str().to_owned());
    if !map.contains_key(&key) {
        let cutoff = now.saturating_sub(IDEMPOTENCY_TTL_SECS);
        let principal_count = map.keys().filter(|(p, _)| *p == operator).count();
        if principal_count >= MAX_IDEMPOTENCY_PER_PRINCIPAL {
            map.retain(|(p, _), v| *p != operator || v.created_at_unix_secs >= cutoff);
            if map.keys().filter(|(p, _)| *p == operator).count() >= MAX_IDEMPOTENCY_PER_PRINCIPAL
                && let Some(oldest_key) = map
                    .iter()
                    .filter(|((p, _), _)| *p == operator)
                    .min_by_key(|(_, v)| v.created_at_unix_secs)
                    .map(|(k, _)| k.clone())
            {
                map.remove(&oldest_key);
            }
        }
    }
    if map.len() >= MAX_IDEMPOTENCY_ENTRIES && !map.contains_key(&key) {
        let cutoff = now.saturating_sub(IDEMPOTENCY_TTL_SECS);
        map.retain(|_, v| v.created_at_unix_secs >= cutoff);
        if map.len() >= MAX_IDEMPOTENCY_ENTRIES
            && let Some(oldest_key) = map
                .iter()
                .min_by_key(|(_, v)| v.created_at_unix_secs)
                .map(|(k, _)| k.clone())
        {
            map.remove(&oldest_key);
        }
    }
    map.insert(
        key,
        StoredIdempotency {
            operation: ctx.operation.to_owned(),
            scope_key: ctx.scope_key.to_owned(),
            request_digest: ctx.digest,
            response_status: status,
            response_body: body,
            created_at_unix_secs: now,
        },
    );
    Ok(())
}

struct DeviceRow {
    credential_nonce: [u8; 16],
    display_name: String,
    registered_at_unix_secs: u64,
    revoked_at_unix_secs: Option<u64>,
}

struct RoomRow {
    room_name: String,
    owner_peer_id: PeerId,
    room_code_mac: [u8; 16],
    room_code_expires_at_unix_secs: u64,
    subnet: IpNet,
    next_host_offset: u64,
    snapshot_version: u64,
    snapshot_ttl_secs: u64,
    offline_grace_secs: u64,
    members: HashMap<PeerId, MemberRow>,
    acl_rules: BTreeMap<([u8; 32], [u8; 32]), bool>,
    latest_snapshot: PublishedSnapshot,
    candidates: HashMap<PeerId, CandidateLeaseRow>,
}

#[derive(Clone)]
struct MemberRow {
    role: &'static str,
    virtual_ip: Vec<u8>,
    allow_files: bool,
    file_grant_expires_at_unix_secs: Option<u64>,
    revoked_at_unix_secs: Option<u64>,
}

#[derive(Clone)]
struct CandidateLeaseRow {
    generation: u64,
    candidates: Vec<CandidateEndpoint>,
    lease_expires_at_unix_secs: u64,
}

#[derive(Clone)]
struct RelayRecord {
    peer_id: PeerId,
    entry: RelayDirectoryEntry,
}

impl RoomRow {
    fn ensure_active_member(
        &self,
        devices: &HashMap<PeerId, DeviceRow>,
        caller: PeerId,
    ) -> Result<&MemberRow, ControlError> {
        if devices
            .get(&caller)
            .is_none_or(|d| d.revoked_at_unix_secs.is_some())
        {
            return Err(ControlError::forbidden("device is not active"));
        }
        let member = self
            .members
            .get(&caller)
            .ok_or_else(|| ControlError::forbidden("caller is not a member of this room"))?;
        if member.revoked_at_unix_secs.is_some() {
            return Err(ControlError::forbidden("member access has been revoked"));
        }
        Ok(member)
    }

    fn ensure_owner(
        &self,
        devices: &HashMap<PeerId, DeviceRow>,
        caller: PeerId,
    ) -> Result<(), ControlError> {
        let member = self.ensure_active_member(devices, caller)?;
        if member.role != "owner" || self.owner_peer_id != caller {
            return Err(ControlError::forbidden("room owner privilege required"));
        }
        Ok(())
    }

    fn active_member_inputs(
        &self,
        devices: &HashMap<PeerId, DeviceRow>,
    ) -> Vec<SnapshotMemberInput> {
        self.members
            .iter()
            .filter(|(peer, member)| {
                member.revoked_at_unix_secs.is_none()
                    && devices
                        .get(peer)
                        .is_some_and(|d| d.revoked_at_unix_secs.is_none())
            })
            .map(|(peer_id, m)| SnapshotMemberInput {
                peer_id: *peer_id,
                virtual_ip: m.virtual_ip.clone(),
                allow_files: m.allow_files,
                file_grant_expires_at_unix_secs: m.file_grant_expires_at_unix_secs,
            })
            .collect()
    }

    fn denied_pairs(&self) -> Vec<(PeerId, PeerId)> {
        self.acl_rules
            .iter()
            .filter_map(|((src, dst), allow)| (!allow).then_some((PeerId(*src), PeerId(*dst))))
            .collect()
    }

    fn refresh_if_stale(
        &mut self,
        devices: &HashMap<PeerId, DeviceRow>,
        authority_key: &DeviceKey,
        now: u64,
    ) -> Result<(), ControlError> {
        let denied = self.denied_pairs();
        let subnet_str = self.subnet.to_string();
        if let Some(next) = self.latest_snapshot.refresh_if_stale(
            authority_key,
            now,
            (self.snapshot_ttl_secs, self.offline_grace_secs),
            &subnet_str,
            &denied,
            self.active_member_inputs(devices),
        )? {
            self.snapshot_version = next.version;
            self.latest_snapshot = next;
        }
        Ok(())
    }
}

impl MemStore {
    pub fn new() -> Self {
        Self::default()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, MemInner> {
        self.inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    pub fn seed_directory(
        &self,
        cfg: &BootstrapDirectoryConfig,
        authority_id: PeerId,
        now: u64,
    ) -> Result<(), ControlError> {
        i64_from_u64(now)?;
        cfg.validate()?;
        let mut validated_relays = Vec::with_capacity(cfg.relays.len());
        for relay in &cfg.relays {
            let pid = parse_peer_id(&relay.peer_id)?;
            validate_peer_public_key(pid, authority_id)?;
            validated_relays.push((
                relay.relay_id.clone(),
                RelayRecord {
                    peer_id: pid,
                    entry: relay.clone(),
                },
            ));
        }

        let mut guard = self.lock();
        let mut staged = guard.relays.clone();
        for (id, rec) in validated_relays {
            if guard.devices.contains_key(&rec.peer_id)
                || staged.values().any(|existing| {
                    existing.peer_id == rec.peer_id && existing.entry.relay_id != id
                })
            {
                return Err(ControlError::forbidden(
                    "duplicate or device-claimed relay peer_id",
                ));
            }
            staged.insert(id, rec);
        }
        for policy in &cfg.interconnect_policies {
            if !staged.contains_key(&policy.src_relay_id)
                || !staged.contains_key(&policy.dst_relay_id)
            {
                return Err(ControlError::not_found(
                    "interconnect policy references unknown relay_id",
                ));
            }
        }
        // Commit only after all references and cross-role constraints succeeded.
        for ingress in &cfg.ingresses {
            guard
                .ingresses
                .insert(ingress.ingress_id.clone(), ingress.clone());
        }
        guard
            .reserved_relay_ids
            .extend(staged.values().map(|r| r.peer_id));
        guard.relays = staged;
        for policy in &cfg.interconnect_policies {
            guard.interconnects.insert(
                (policy.src_relay_id.clone(), policy.dst_relay_id.clone()),
                policy.clone(),
            );
        }
        Ok(())
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "idempotent device registration passes explicit auth and replay fields"
    )]
    pub fn register_device_idempotent(
        &self,
        peer_id: PeerId,
        display_name: &str,
        presented_token: Option<&[u8]>,
        authority_id: PeerId,
        hmac_secret: &[u8; 32],
        now: u64,
        idem_key: Option<&IdempotencyKey>,
    ) -> Result<IdempotentOutcome<RegisterDeviceResponse>, ControlError> {
        self.register_device_with_passkey(
            peer_id,
            display_name,
            presented_token,
            false,
            None,
            authority_id,
            hmac_secret,
            now,
            idem_key,
        )
    }

    #[expect(clippy::too_many_arguments)]
    pub fn register_device_with_passkey(
        &self,
        peer_id: PeerId,
        display_name: &str,
        presented_token: Option<&[u8]>,
        require_enrollment_passkey: bool,
        enrollment_secret: Option<&[u8]>,
        authority_id: PeerId,
        hmac_secret: &[u8; 32],
        now: u64,
        idem_key: Option<&IdempotencyKey>,
    ) -> Result<IdempotentOutcome<RegisterDeviceResponse>, ControlError> {
        validate_peer_public_key(peer_id, authority_id)?;
        let display_name = validate_display_name(display_name)?.to_owned();
        i64_from_u64(now)?;
        let scope = hex::encode(peer_id.0);
        let ctx = idem_key.map(|k| {
            IdempotentContext::new(k, "register_device", &scope, &[display_name.as_bytes()])
        });

        let mut guard = self.lock();
        if guard.reserved_relay_ids.contains(&peer_id) {
            return Err(ControlError::forbidden(
                "relay node peer_id cannot be registered as a client device",
            ));
        }
        if let Some(existing) = guard.devices.get(&peer_id) {
            if existing.revoked_at_unix_secs.is_some() {
                return Err(ControlError::forbidden("device identity is revoked"));
            }
            let Some(tag) = presented_token else {
                return Err(ControlError::forbidden(
                    "peer_id already registered; valid bearer token required",
                ));
            };
            verify_device_token(hmac_secret, peer_id, &existing.credential_nonce, tag)?;
            let nonce = existing.credential_nonce;
            let reg_at = existing.registered_at_unix_secs;
            if let Some(ref c) = ctx
                && let Some(stored) = check_mem_idem(&guard.idempotency, peer_id, c)?
            {
                let mut resp: RegisterDeviceResponse = stored.decode_json()?;
                resp.auth_token = hex::encode(compute_device_token(hmac_secret, peer_id, &nonce));
                return Ok(IdempotentOutcome::replayed_status(
                    resp,
                    stored.response_status,
                ));
            }
            let token = compute_device_token(hmac_secret, peer_id, &nonce);
            let resp = RegisterDeviceResponse {
                peer_id: scope.clone(),
                auth_token: hex::encode(token),
                authority_peer_id: hex::encode(authority_id.0),
                registered_at_unix_secs: reg_at,
            };
            if let Some(ref c) = ctx {
                let mut stored_resp = resp.clone();
                stored_resp.auth_token.clear();
                let body = encode_json_bounded(&stored_resp)?;
                save_mem_idem(&mut guard.idempotency, peer_id, c, 201, body, now)?;
            }
            guard
                .devices
                .get_mut(&peer_id)
                .expect("checked above")
                .display_name = display_name;
            return Ok(IdempotentOutcome::fresh(resp));
        }

        if let Some(ref c) = ctx
            && check_mem_idem(&guard.idempotency, peer_id, c)?.is_some()
        {
            return Err(ControlError::new(
                ErrorCode::Replay,
                axum::http::StatusCode::CONFLICT,
                "idempotency key already bound to missing device",
            ));
        }
        let passkey_id = if require_enrollment_passkey {
            let secret = enrollment_secret.ok_or_else(|| {
                ControlError::unauthenticated("enrollment passkey required to register new device")
            })?;
            let mac = compute_passkey_mac(hmac_secret, secret);
            let key_id = *guard
                .passkey_mac_index
                .get(&mac)
                .ok_or_else(|| ControlError::unauthenticated("invalid enrollment passkey"))?;
            let row = guard
                .passkeys
                .get(&key_id)
                .ok_or_else(|| ControlError::unauthenticated("invalid enrollment passkey"))?;
            if row.kind != PasskeyKind::Enrollment {
                return Err(ControlError::forbidden("enrollment passkey required"));
            }
            row.check_usable(now)?;
            Some(key_id)
        } else {
            None
        };
        if !guard.devices.contains_key(&peer_id) && guard.devices.len() >= MAX_MEM_DEVICES {
            return Err(ControlError::busy(
                axum::http::StatusCode::SERVICE_UNAVAILABLE,
                "device registry full",
            ));
        }
        let nonce = random_bytes::<16>()?;
        let token = compute_device_token(hmac_secret, peer_id, &nonce);
        let resp = RegisterDeviceResponse {
            peer_id: scope.clone(),
            auth_token: hex::encode(token),
            authority_peer_id: hex::encode(authority_id.0),
            registered_at_unix_secs: now,
        };
        if let Some(ref c) = ctx {
            let mut stored_resp = resp.clone();
            stored_resp.auth_token.clear();
            let body = encode_json_bounded(&stored_resp)?;
            save_mem_idem(&mut guard.idempotency, peer_id, c, 201, body, now)?;
        }
        if let Some(kid) = passkey_id {
            if let Some(row) = guard.passkeys.get_mut(&kid) {
                row.use_count = row.use_count.saturating_add(1);
            }
            guard
                .passkey_redemptions
                .entry(kid)
                .or_default()
                .insert(peer_id);
        }
        guard.devices.insert(
            peer_id,
            DeviceRow {
                credential_nonce: nonce,
                display_name,
                registered_at_unix_secs: now,
                revoked_at_unix_secs: None,
            },
        );
        Ok(IdempotentOutcome::fresh(resp))
    }

    pub fn register_device(
        &self,
        peer_id: PeerId,
        display_name: &str,
        presented_token: Option<&[u8]>,
        authority_id: PeerId,
        hmac_secret: &[u8; 32],
        now: u64,
    ) -> Result<RegisterDeviceResponse, ControlError> {
        Ok(self
            .register_device_idempotent(
                peer_id,
                display_name,
                presented_token,
                authority_id,
                hmac_secret,
                now,
                None,
            )?
            .value)
    }

    pub fn authenticate_device(
        &self,
        peer_id: PeerId,
        presented_token: &[u8],
        hmac_secret: &[u8; 32],
    ) -> Result<(), ControlError> {
        let guard = self.lock();
        let row = guard
            .devices
            .get(&peer_id)
            .ok_or_else(|| ControlError::unauthenticated("unknown device peer_id"))?;
        if row.revoked_at_unix_secs.is_some() {
            return Err(ControlError::forbidden("device identity is revoked"));
        }
        verify_device_token(hmac_secret, peer_id, &row.credential_nonce, presented_token)
    }

    pub fn create_room_idempotent(
        &self,
        owner: PeerId,
        req: CreateRoomRequest,
        authority_key: &DeviceKey,
        hmac_secret: &[u8; 32],
        now: u64,
        idem_key: Option<&IdempotencyKey>,
    ) -> Result<IdempotentOutcome<CreateRoomResponse>, ControlError> {
        let room_name = validate_room_name(&req.room_name)?.to_owned();
        let ttl_secs = req.snapshot_ttl_secs.unwrap_or(DEFAULT_SNAPSHOT_TTL_SECS);
        let grace_secs = req.offline_grace_secs.unwrap_or(DEFAULT_OFFLINE_GRACE_SECS);
        validate_snapshot_windows(ttl_secs, grace_secs)?;
        let code_ttl = req
            .room_code_ttl_secs
            .unwrap_or(DEFAULT_ROOM_CODE_TTL_SECS)
            .clamp(30, 86_400);

        let subnet = match &req.subnet_cidr {
            Some(raw) => {
                let parsed = IpNet::from_str(raw.trim()).map_err(|_| {
                    ControlError::bad_request(ErrorCode::InvalidFrame, "invalid subnet_cidr")
                })?;
                validate_subnet(parsed)?
            }
            None => default_room_subnet(&[0u8; 16]),
        };
        let has_explicit_subnet = req.subnet_cidr.is_some();
        let ctx = idem_key.map(|k| {
            let sub_b = opt_str_bytes(req.subnet_cidr.as_deref());
            let ttl_b = opt_u64_bytes(req.snapshot_ttl_secs);
            let grace_b = opt_u64_bytes(req.offline_grace_secs);
            let cttl_b = opt_u64_bytes(req.room_code_ttl_secs);
            IdempotentContext::new(
                k,
                "create_room",
                "",
                &[room_name.as_bytes(), sub_b, &ttl_b, &grace_b, &cttl_b],
            )
        });

        let mut guard = self.lock();
        if guard
            .devices
            .get(&owner)
            .is_none_or(|d| d.revoked_at_unix_secs.is_some())
        {
            return Err(ControlError::forbidden("owner device is not active"));
        }
        if let Some(ref c) = ctx
            && let Some(stored) = check_mem_idem(&guard.idempotency, owner, c)?
        {
            return Ok(IdempotentOutcome::replayed_status(
                stored.decode_json()?,
                stored.response_status,
            ));
        }

        let network_id = random_bytes::<16>()?;
        let subnet = if has_explicit_subnet {
            subnet
        } else {
            default_room_subnet(&network_id)
        };

        let mut found_code = None;
        for _ in 0..MAX_ROOM_CODE_ATTEMPTS {
            let candidate = RedactedRoomCode::generate()?;
            let mac = compute_room_code_mac(hmac_secret, &candidate);
            let expired_holder = guard
                .room_code_index
                .get(&mac)
                .and_then(|nid| guard.rooms.get(nid))
                .is_some_and(|r| r.room_code_expires_at_unix_secs <= now);
            if expired_holder || !guard.room_code_index.contains_key(&mac) {
                found_code = Some((candidate, mac));
                break;
            }
        }
        let (code, code_mac) = found_code.ok_or_else(|| {
            ControlError::busy(
                axum::http::StatusCode::SERVICE_UNAVAILABLE,
                "room code allocation saturated",
            )
        })?;

        let occupied = HashSet::new();
        let (owner_ip, next_offset) = allocate_virtual_ip(subnet, 1, &occupied)?;
        let owner_ip_str = format_virtual_ip(&owner_ip)?.to_string();

        let subnet_str = subnet.to_string();
        let published = mint_and_verify_snapshot(
            authority_key,
            network_id,
            (0, 1),
            now,
            (ttl_secs, grace_secs),
            &subnet_str,
            &[],
            vec![SnapshotMemberInput {
                peer_id: owner,
                virtual_ip: owner_ip.clone(),
                allow_files: false,
                file_grant_expires_at_unix_secs: None,
            }],
        )?;

        let code_expires = now.checked_add(code_ttl).ok_or_else(|| {
            ControlError::bad_request(ErrorCode::InvalidFrame, "timestamp overflow")
        })?;
        i64_from_u64(code_expires)?;
        let resp = CreateRoomResponse {
            network_id: hex::encode(network_id),
            room_name: room_name.clone(),
            room_code: code.expose_once().to_owned(),
            room_code_expires_at_unix_secs: code_expires,
            subnet_cidr: subnet.to_string(),
            virtual_ip: owner_ip_str,
            snapshot: SnapshotEnvelopeDto::from_published(&published, authority_key.peer_id()),
        };
        if !guard.rooms.contains_key(&network_id) && guard.rooms.len() >= MAX_MEM_ROOMS {
            return Err(ControlError::busy(
                axum::http::StatusCode::SERVICE_UNAVAILABLE,
                "room registry full",
            ));
        }
        if let Some(ref c) = ctx {
            // Never persist plaintext room_code (0001_control_schema.sql invariant #1).
            let mut stored_resp = resp.clone();
            stored_resp.room_code.clear();
            let body = encode_json_bounded(&stored_resp)?;
            save_mem_idem(&mut guard.idempotency, owner, c, 201, body, now)?;
        }

        let mut members = HashMap::new();
        members.insert(
            owner,
            MemberRow {
                role: "owner",
                virtual_ip: owner_ip,
                allow_files: false,
                file_grant_expires_at_unix_secs: None,
                revoked_at_unix_secs: None,
            },
        );
        guard.room_code_index.insert(code_mac, network_id);
        guard.rooms.insert(
            network_id,
            RoomRow {
                room_name,
                owner_peer_id: owner,
                room_code_mac: code_mac,
                room_code_expires_at_unix_secs: code_expires,
                subnet,
                next_host_offset: next_offset,
                snapshot_version: 1,
                snapshot_ttl_secs: ttl_secs,
                offline_grace_secs: grace_secs,
                members,
                acl_rules: BTreeMap::new(),
                latest_snapshot: published,
                candidates: HashMap::new(),
            },
        );

        Ok(IdempotentOutcome::fresh(resp))
    }

    pub fn create_room(
        &self,
        owner: PeerId,
        req: CreateRoomRequest,
        authority_key: &DeviceKey,
        hmac_secret: &[u8; 32],
        now: u64,
    ) -> Result<CreateRoomResponse, ControlError> {
        Ok(self
            .create_room_idempotent(owner, req, authority_key, hmac_secret, now, None)?
            .value)
    }

    pub fn join_room_idempotent(
        &self,
        peer: PeerId,
        code: &RedactedRoomCode,
        authority_key: &DeviceKey,
        hmac_secret: &[u8; 32],
        now: u64,
        idem_key: Option<&IdempotencyKey>,
    ) -> Result<IdempotentOutcome<JoinRoomResponse>, ControlError> {
        let code_mac = compute_room_code_mac(hmac_secret, code);
        let ctx = idem_key.map(|k| IdempotentContext::new(k, "join_room", "", &[&code_mac[..]]));
        let mut guard = self.lock();
        if guard
            .devices
            .get(&peer)
            .is_none_or(|d| d.revoked_at_unix_secs.is_some())
        {
            return Err(ControlError::forbidden("joining device is not active"));
        }
        if let Some(ref c) = ctx
            && let Some(stored) = check_mem_idem(&guard.idempotency, peer, c)?
        {
            let replay: JoinRoomResponse = stored.decode_json()?;
            let nid = parse_network_id(&replay.network_id)
                .map_err(|_| ControlError::internal("corrupt stored idempotency response"))?;
            let room = guard
                .rooms
                .get(&nid)
                .ok_or_else(|| ControlError::not_found("room no longer exists"))?;
            room.ensure_active_member(&guard.devices, peer)?;
            return Ok(IdempotentOutcome::replayed_status(
                replay,
                stored.response_status,
            ));
        }

        let network_id = *guard
            .room_code_index
            .get(&code_mac)
            .ok_or_else(|| ControlError::not_found("invalid or expired room code"))?;
        let MemInner {
            devices,
            rooms,
            idempotency,
            ..
        } = &mut *guard;
        let room = rooms
            .get_mut(&network_id)
            .ok_or_else(|| ControlError::not_found("invalid or expired room code"))?;

        if room.room_code_expires_at_unix_secs <= now || room.room_code_mac != code_mac {
            return Err(ControlError::expired("room join code expired"));
        }

        if let Some(existing) = room.members.get(&peer) {
            if existing.revoked_at_unix_secs.is_some() {
                return Err(ControlError::forbidden("member has been revoked from room"));
            }
            let ip_str = format_virtual_ip(&existing.virtual_ip)?.to_string();
            room.refresh_if_stale(devices, authority_key, now)?;
            let resp = JoinRoomResponse {
                network_id: hex::encode(network_id),
                room_name: room.room_name.clone(),
                virtual_ip: ip_str,
                snapshot: SnapshotEnvelopeDto::from_published(
                    &room.latest_snapshot,
                    authority_key.peer_id(),
                ),
            };
            if let Some(ref c) = ctx {
                save_mem_idem(idempotency, peer, c, 200, encode_json_bounded(&resp)?, now)?;
            }
            return Ok(IdempotentOutcome::fresh(resp));
        }

        let occupied: HashSet<Vec<u8>> = room
            .members
            .values()
            .map(|m| m.virtual_ip.clone())
            .collect();
        let (assigned_ip, next_offset) =
            allocate_virtual_ip(room.subnet, room.next_host_offset, &occupied)?;
        let assigned_ip_str = format_virtual_ip(&assigned_ip)?.to_string();

        let mut inputs = room.active_member_inputs(devices);
        inputs.push(SnapshotMemberInput {
            peer_id: peer,
            virtual_ip: assigned_ip.clone(),
            allow_files: false,
            file_grant_expires_at_unix_secs: None,
        });

        let next_ver = room
            .snapshot_version
            .checked_add(1)
            .ok_or_else(|| ControlError::internal("snapshot version overflow"))?;
        let subnet_str = room.subnet.to_string();
        let denied = room.denied_pairs();
        let published = mint_and_verify_snapshot(
            authority_key,
            network_id,
            (room.snapshot_version, next_ver),
            now,
            (room.snapshot_ttl_secs, room.offline_grace_secs),
            &subnet_str,
            &denied,
            inputs,
        )?;

        let resp = JoinRoomResponse {
            network_id: hex::encode(network_id),
            room_name: room.room_name.clone(),
            virtual_ip: assigned_ip_str,
            snapshot: SnapshotEnvelopeDto::from_published(&published, authority_key.peer_id()),
        };
        if let Some(ref c) = ctx {
            save_mem_idem(idempotency, peer, c, 200, encode_json_bounded(&resp)?, now)?;
        }

        room.next_host_offset = next_offset;
        room.members.insert(
            peer,
            MemberRow {
                role: "member",
                virtual_ip: assigned_ip,
                allow_files: false,
                file_grant_expires_at_unix_secs: None,
                revoked_at_unix_secs: None,
            },
        );
        room.snapshot_version = next_ver;
        room.latest_snapshot = published;

        Ok(IdempotentOutcome::fresh(resp))
    }

    pub fn join_room(
        &self,
        peer: PeerId,
        code: &RedactedRoomCode,
        authority_key: &DeviceKey,
        hmac_secret: &[u8; 32],
        now: u64,
    ) -> Result<JoinRoomResponse, ControlError> {
        Ok(self
            .join_room_idempotent(peer, code, authority_key, hmac_secret, now, None)?
            .value)
    }

    fn publish_snapshot_inner(
        &self,
        caller: PeerId,
        network_id: [u8; 16],
        req: PublishSnapshotRequest,
        authority_key: &DeviceKey,
        now: u64,
        idem_key: Option<&IdempotencyKey>,
    ) -> Result<
        (
            Option<PublishedSnapshot>,
            IdempotentOutcome<SnapshotEnvelopeDto>,
        ),
        ControlError,
    > {
        let scope = hex::encode(network_id);
        let ctx = idem_key.map(|k| {
            let v_b = opt_u64_bytes(req.version);
            let t_b = opt_u64_bytes(req.snapshot_ttl_secs);
            let g_b = opt_u64_bytes(req.offline_grace_secs);
            IdempotentContext::new(k, "publish_snapshot", &scope, &[&v_b, &t_b, &g_b])
        });
        let mut guard = self.lock();
        let MemInner {
            devices,
            rooms,
            idempotency,
            ..
        } = &mut *guard;
        let room = rooms
            .get_mut(&network_id)
            .ok_or_else(|| ControlError::not_found("room not found"))?;
        room.ensure_active_member(devices, caller)?;
        if let Some(ref c) = ctx
            && let Some(stored) = check_mem_idem(idempotency, caller, c)?
        {
            return Ok((
                None,
                IdempotentOutcome::replayed_status(stored.decode_json()?, stored.response_status),
            ));
        }

        // Explicit version jumps or TTL/grace overrides require room owner; regular members may only refresh (+1).
        if (req.version.is_some()
            || req.snapshot_ttl_secs.is_some()
            || req.offline_grace_secs.is_some())
            && room.owner_peer_id != caller
        {
            return Err(ControlError::forbidden(
                "only room owner may specify explicit version or override ttl/grace",
            ));
        }

        let ttl = req.snapshot_ttl_secs.unwrap_or(room.snapshot_ttl_secs);
        let grace = req.offline_grace_secs.unwrap_or(room.offline_grace_secs);
        validate_snapshot_windows(ttl, grace)?;

        let prev_version = room.snapshot_version;
        let default_next = prev_version
            .checked_add(1)
            .ok_or_else(|| ControlError::internal("snapshot version overflow"))?;
        let target_version = req.version.unwrap_or(default_next);
        if target_version <= prev_version {
            return Err(ControlError::rollback(
                "snapshot version must strictly increase",
            ));
        }

        let subnet_str = room.subnet.to_string();
        let denied = room.denied_pairs();
        let published = mint_and_verify_snapshot(
            authority_key,
            network_id,
            (prev_version, target_version),
            now,
            (ttl, grace),
            &subnet_str,
            &denied,
            room.active_member_inputs(devices),
        )?;
        let dto = SnapshotEnvelopeDto::from_published(&published, authority_key.peer_id());
        if let Some(ref c) = ctx {
            save_mem_idem(idempotency, caller, c, 200, encode_json_bounded(&dto)?, now)?;
        }

        room.snapshot_ttl_secs = ttl;
        room.offline_grace_secs = grace;
        room.snapshot_version = target_version;
        room.latest_snapshot = published.clone();
        Ok((Some(published), IdempotentOutcome::fresh(dto)))
    }

    pub fn publish_snapshot_envelope_idempotent(
        &self,
        caller: PeerId,
        network_id: [u8; 16],
        req: PublishSnapshotRequest,
        authority_key: &DeviceKey,
        now: u64,
        idem_key: Option<&IdempotencyKey>,
    ) -> Result<IdempotentOutcome<SnapshotEnvelopeDto>, ControlError> {
        Ok(self
            .publish_snapshot_inner(caller, network_id, req, authority_key, now, idem_key)?
            .1)
    }

    pub fn publish_snapshot(
        &self,
        caller: PeerId,
        network_id: [u8; 16],
        req: PublishSnapshotRequest,
        authority_key: &DeviceKey,
        now: u64,
    ) -> Result<PublishedSnapshot, ControlError> {
        Ok(self
            .publish_snapshot_inner(caller, network_id, req, authority_key, now, None)?
            .0
            .expect("fresh publish returns snapshot"))
    }

    pub fn get_latest_snapshot(
        &self,
        caller: PeerId,
        network_id: [u8; 16],
        authority_key: &DeviceKey,
        now: u64,
    ) -> Result<PublishedSnapshot, ControlError> {
        let mut guard = self.lock();
        let MemInner { devices, rooms, .. } = &mut *guard;
        let room = rooms
            .get_mut(&network_id)
            .ok_or_else(|| ControlError::not_found("room not found"))?;
        room.ensure_active_member(devices, caller)?;

        let room_window_end = room
            .latest_snapshot
            .issued_at_unix_secs
            .saturating_add(room.snapshot_ttl_secs)
            .saturating_add(room.offline_grace_secs);
        if room_window_end <= now {
            return Err(ControlError::expired(
                "offline authorization window expired; refresh snapshot required",
            ));
        }
        room.refresh_if_stale(devices, authority_key, now)?;
        Ok(room.latest_snapshot.clone())
    }

    pub fn set_acl_rule_idempotent(
        &self,
        caller: PeerId,
        network_id: [u8; 16],
        rule: AclRuleDto,
        authority_key: &DeviceKey,
        now: u64,
        idem_key: Option<&IdempotencyKey>,
    ) -> Result<IdempotentOutcome<()>, ControlError> {
        let src = parse_peer_id(&rule.src_peer_id)?;
        let dst = parse_peer_id(&rule.dst_peer_id)?;
        if src == dst {
            return Err(ControlError::bad_request(
                ErrorCode::InvalidFrame,
                "acl src_peer_id and dst_peer_id must differ",
            ));
        }
        let scope = hex::encode(network_id);
        let allow_b = [u8::from(rule.allow_network)];
        let ctx = idem_key.map(|k| {
            IdempotentContext::new(k, "set_acl_rule", &scope, &[&src.0, &dst.0, &allow_b])
        });

        let mut guard = self.lock();
        let MemInner {
            devices,
            rooms,
            idempotency,
            ..
        } = &mut *guard;
        let room = rooms
            .get_mut(&network_id)
            .ok_or_else(|| ControlError::not_found("room not found"))?;
        room.ensure_owner(devices, caller)?;
        if let Some(ref c) = ctx
            && let Some(stored) = check_mem_idem(idempotency, caller, c)?
        {
            return Ok(IdempotentOutcome::replayed_status(
                (),
                stored.response_status,
            ));
        }
        room.ensure_active_member(devices, src)?;
        room.ensure_active_member(devices, dst)?;
        i64_from_u64(now)?;
        let prev_denied = room.denied_pairs();
        let prev_rule = room.acl_rules.insert((src.0, dst.0), rule.allow_network);
        let new_denied = room.denied_pairs();
        if new_denied != prev_denied {
            let next_ver = room
                .snapshot_version
                .checked_add(1)
                .ok_or_else(|| ControlError::internal("snapshot version overflow"))?;
            let subnet_str = room.subnet.to_string();
            let minted = mint_and_verify_snapshot(
                authority_key,
                network_id,
                (room.snapshot_version, next_ver),
                now,
                (room.snapshot_ttl_secs, room.offline_grace_secs),
                &subnet_str,
                &new_denied,
                room.active_member_inputs(devices),
            );
            let published = match minted {
                Ok(p) => p,
                Err(e) => {
                    match prev_rule {
                        Some(v) => {
                            room.acl_rules.insert((src.0, dst.0), v);
                        }
                        None => {
                            room.acl_rules.remove(&(src.0, dst.0));
                        }
                    }
                    return Err(e);
                }
            };
            room.snapshot_version = next_ver;
            room.latest_snapshot = published;
        }
        if let Some(ref c) = ctx {
            save_mem_idem(idempotency, caller, c, 204, Vec::new(), now)?;
        }
        Ok(IdempotentOutcome::fresh(()))
    }

    pub fn set_acl_rule(
        &self,
        caller: PeerId,
        network_id: [u8; 16],
        rule: AclRuleDto,
        authority_key: &DeviceKey,
        now: u64,
    ) -> Result<(), ControlError> {
        self.set_acl_rule_idempotent(caller, network_id, rule, authority_key, now, None)?;
        Ok(())
    }

    pub fn room_has_network_denies(&self, network_id: [u8; 16]) -> bool {
        self.lock()
            .rooms
            .get(&network_id)
            .is_some_and(|r| r.acl_rules.values().any(|allow| !*allow))
    }

    pub fn room_code_has_network_denies(&self, code_mac: &[u8; 16]) -> bool {
        let guard = self.lock();
        guard
            .room_code_index
            .get(code_mac)
            .and_then(|nid| guard.rooms.get(nid))
            .is_some_and(|r| r.acl_rules.values().any(|allow| !*allow))
    }

    pub fn list_acl_rules(
        &self,
        caller: PeerId,
        network_id: [u8; 16],
    ) -> Result<Vec<AclRuleDto>, ControlError> {
        let guard = self.lock();
        let room = guard
            .rooms
            .get(&network_id)
            .ok_or_else(|| ControlError::not_found("room not found"))?;
        room.ensure_active_member(&guard.devices, caller)?;
        Ok(room
            .acl_rules
            .iter()
            .map(|((src, dst), allow)| AclRuleDto {
                src_peer_id: hex::encode(src),
                dst_peer_id: hex::encode(dst),
                allow_network: *allow,
            })
            .collect())
    }

    fn set_file_grant_inner(
        &self,
        caller: PeerId,
        network_id: [u8; 16],
        req: FileGrantRequest,
        authority_key: &DeviceKey,
        now: u64,
        idem_key: Option<&IdempotencyKey>,
    ) -> Result<
        (
            Option<PublishedSnapshot>,
            IdempotentOutcome<SnapshotEnvelopeDto>,
        ),
        ControlError,
    > {
        let target = parse_peer_id(&req.target_peer_id)?;
        let expires_at = if req.allow_files {
            if let Some(exp) = req.expires_at_unix_secs {
                i64_from_u64(exp)?;
                if exp <= now {
                    return Err(ControlError::expired(
                        "file grant expires_at_unix_secs must be in the future",
                    ));
                }
            }
            req.expires_at_unix_secs
        } else {
            None
        };
        let scope = hex::encode(network_id);
        let allow_b = [u8::from(req.allow_files)];
        let exp_b = opt_u64_bytes(req.expires_at_unix_secs);
        let ctx = idem_key.map(|k| {
            IdempotentContext::new(k, "set_file_grant", &scope, &[&target.0, &allow_b, &exp_b])
        });

        let mut guard = self.lock();
        let MemInner {
            devices,
            rooms,
            idempotency,
            ..
        } = &mut *guard;
        let room = rooms
            .get_mut(&network_id)
            .ok_or_else(|| ControlError::not_found("room not found"))?;
        room.ensure_owner(devices, caller)?;
        if let Some(ref c) = ctx
            && let Some(stored) = check_mem_idem(idempotency, caller, c)?
        {
            return Ok((
                None,
                IdempotentOutcome::replayed_status(stored.decode_json()?, stored.response_status),
            ));
        }

        room.ensure_active_member(devices, target)?;
        let mut inputs = room.active_member_inputs(devices);
        let candidate = inputs
            .iter_mut()
            .find(|row| row.peer_id == target)
            .ok_or_else(|| ControlError::not_found("target member not found"))?;
        candidate.allow_files = req.allow_files;
        candidate.file_grant_expires_at_unix_secs = expires_at;

        let next_ver = room
            .snapshot_version
            .checked_add(1)
            .ok_or_else(|| ControlError::internal("snapshot version overflow"))?;
        let subnet_str = room.subnet.to_string();
        let denied = room.denied_pairs();
        let published = mint_and_verify_snapshot(
            authority_key,
            network_id,
            (room.snapshot_version, next_ver),
            now,
            (room.snapshot_ttl_secs, room.offline_grace_secs),
            &subnet_str,
            &denied,
            inputs,
        )?;
        let dto = SnapshotEnvelopeDto::from_published(&published, authority_key.peer_id());
        if let Some(ref c) = ctx {
            save_mem_idem(idempotency, caller, c, 200, encode_json_bounded(&dto)?, now)?;
        }
        let member = room
            .members
            .get_mut(&target)
            .expect("active member under the same lock");
        member.allow_files = req.allow_files;
        member.file_grant_expires_at_unix_secs = expires_at;
        room.snapshot_version = next_ver;
        room.latest_snapshot = published.clone();
        Ok((Some(published), IdempotentOutcome::fresh(dto)))
    }

    pub fn set_file_grant_envelope_idempotent(
        &self,
        caller: PeerId,
        network_id: [u8; 16],
        req: FileGrantRequest,
        authority_key: &DeviceKey,
        now: u64,
        idem_key: Option<&IdempotencyKey>,
    ) -> Result<IdempotentOutcome<SnapshotEnvelopeDto>, ControlError> {
        Ok(self
            .set_file_grant_inner(caller, network_id, req, authority_key, now, idem_key)?
            .1)
    }

    pub fn set_file_grant(
        &self,
        caller: PeerId,
        network_id: [u8; 16],
        req: FileGrantRequest,
        authority_key: &DeviceKey,
        now: u64,
    ) -> Result<PublishedSnapshot, ControlError> {
        Ok(self
            .set_file_grant_inner(caller, network_id, req, authority_key, now, None)?
            .0
            .expect("fresh file grant returns snapshot"))
    }

    fn revoke_member_inner(
        &self,
        caller: PeerId,
        network_id: [u8; 16],
        target: PeerId,
        authority_key: &DeviceKey,
        now: u64,
        idem_key: Option<&IdempotencyKey>,
    ) -> Result<
        (
            Option<PublishedSnapshot>,
            IdempotentOutcome<SnapshotEnvelopeDto>,
        ),
        ControlError,
    > {
        let scope = hex::encode(network_id);
        let ctx =
            idem_key.map(|k| IdempotentContext::new(k, "revoke_member", &scope, &[&target.0]));
        let mut guard = self.lock();
        let MemInner {
            devices,
            rooms,
            idempotency,
            ..
        } = &mut *guard;
        let room = rooms
            .get_mut(&network_id)
            .ok_or_else(|| ControlError::not_found("room not found"))?;
        room.ensure_owner(devices, caller)?;
        if let Some(ref c) = ctx
            && let Some(stored) = check_mem_idem(idempotency, caller, c)?
        {
            return Ok((
                None,
                IdempotentOutcome::replayed_status(stored.decode_json()?, stored.response_status),
            ));
        }
        if target == room.owner_peer_id {
            return Err(ControlError::forbidden("room owner cannot be revoked"));
        }

        let target_member = room
            .members
            .get(&target)
            .ok_or_else(|| ControlError::forbidden("target is not an active member"))?;
        if target_member.revoked_at_unix_secs.is_some() {
            return Err(ControlError::forbidden("target is not an active member"));
        }
        let mut inputs = room.active_member_inputs(devices);
        inputs.retain(|row| row.peer_id != target);

        let next_ver = room
            .snapshot_version
            .checked_add(1)
            .ok_or_else(|| ControlError::internal("snapshot version overflow"))?;
        let subnet_str = room.subnet.to_string();
        let denied = room.denied_pairs();
        let published = mint_and_verify_snapshot(
            authority_key,
            network_id,
            (room.snapshot_version, next_ver),
            now,
            (room.snapshot_ttl_secs, room.offline_grace_secs),
            &subnet_str,
            &denied,
            inputs,
        )?;
        let dto = SnapshotEnvelopeDto::from_published(&published, authority_key.peer_id());
        if let Some(ref c) = ctx {
            save_mem_idem(idempotency, caller, c, 200, encode_json_bounded(&dto)?, now)?;
        }
        let member = room
            .members
            .get_mut(&target)
            .expect("active member under the same lock");
        member.revoked_at_unix_secs = Some(now);
        member.allow_files = false;
        member.file_grant_expires_at_unix_secs = None;
        room.candidates.remove(&target);
        room.acl_rules
            .retain(|(src, dst), _| *src != target.0 && *dst != target.0);
        room.snapshot_version = next_ver;
        room.latest_snapshot = published.clone();
        Ok((Some(published), IdempotentOutcome::fresh(dto)))
    }

    pub fn revoke_member_envelope_idempotent(
        &self,
        caller: PeerId,
        network_id: [u8; 16],
        target: PeerId,
        authority_key: &DeviceKey,
        now: u64,
        idem_key: Option<&IdempotencyKey>,
    ) -> Result<IdempotentOutcome<SnapshotEnvelopeDto>, ControlError> {
        Ok(self
            .revoke_member_inner(caller, network_id, target, authority_key, now, idem_key)?
            .1)
    }

    pub fn revoke_member(
        &self,
        caller: PeerId,
        network_id: [u8; 16],
        target: PeerId,
        authority_key: &DeviceKey,
        now: u64,
    ) -> Result<PublishedSnapshot, ControlError> {
        Ok(self
            .revoke_member_inner(caller, network_id, target, authority_key, now, None)?
            .0
            .expect("fresh revoke returns snapshot"))
    }

    pub fn upsert_candidates_idempotent(
        &self,
        caller: PeerId,
        network_id: [u8; 16],
        req: UpsertCandidatesRequest,
        now: u64,
        idem_key: Option<&IdempotencyKey>,
    ) -> Result<IdempotentOutcome<CandidateLeaseDto>, ControlError> {
        validate_candidates_req(&req)?;
        let scope = hex::encode(network_id);
        let cand_json = serde_json::to_vec(&req.candidates)
            .map_err(|_| ControlError::internal("failed to serialize candidates"))?;
        let gen_b = req.generation.to_le_bytes();
        let ttl_b = req.ttl_secs.to_le_bytes();
        let ctx = idem_key.map(|k| {
            IdempotentContext::new(
                k,
                "upsert_candidates",
                &scope,
                &[&gen_b, &ttl_b, &cand_json],
            )
        });
        let mut guard = self.lock();
        let MemInner {
            devices,
            rooms,
            idempotency,
            ..
        } = &mut *guard;
        let room = rooms
            .get_mut(&network_id)
            .ok_or_else(|| ControlError::not_found("room not found"))?;
        room.ensure_active_member(devices, caller)?;
        if let Some(ref c) = ctx
            && let Some(stored) = check_mem_idem(idempotency, caller, c)?
        {
            return Ok(IdempotentOutcome::replayed_status(
                stored.decode_json()?,
                stored.response_status,
            ));
        }

        if let Some(existing) = room.candidates.get(&caller)
            && existing.lease_expires_at_unix_secs > now
            && req.generation < existing.generation
        {
            return Err(ControlError::rollback(
                "candidate lease generation cannot move backwards while active",
            ));
        }

        let expires = now.checked_add(req.ttl_secs).ok_or_else(|| {
            ControlError::bad_request(ErrorCode::InvalidFrame, "timestamp overflow")
        })?;
        i64_from_u64(expires)?;
        let dto = CandidateLeaseDto {
            peer_id: hex::encode(caller.0),
            generation: req.generation,
            lease_expires_at_unix_secs: expires,
            candidates: req.candidates.clone(),
        };
        if let Some(ref c) = ctx {
            save_mem_idem(idempotency, caller, c, 200, encode_json_bounded(&dto)?, now)?;
        }
        let row = CandidateLeaseRow {
            generation: req.generation,
            candidates: req.candidates,
            lease_expires_at_unix_secs: expires,
        };
        room.candidates.insert(caller, row);
        Ok(IdempotentOutcome::fresh(dto))
    }

    pub fn upsert_candidates(
        &self,
        caller: PeerId,
        network_id: [u8; 16],
        req: UpsertCandidatesRequest,
        now: u64,
    ) -> Result<CandidateLeaseDto, ControlError> {
        Ok(self
            .upsert_candidates_idempotent(caller, network_id, req, now, None)?
            .value)
    }

    pub fn list_candidates(
        &self,
        caller: PeerId,
        network_id: [u8; 16],
        now: u64,
    ) -> Result<Vec<CandidateLeaseDto>, ControlError> {
        let mut guard = self.lock();
        let MemInner { devices, rooms, .. } = &mut *guard;
        let room = rooms
            .get_mut(&network_id)
            .ok_or_else(|| ControlError::not_found("room not found"))?;
        room.ensure_active_member(devices, caller)?;
        i64_from_u64(now)?;
        room.candidates
            .retain(|_, lease| lease.lease_expires_at_unix_secs > now);

        let mut out: Vec<CandidateLeaseDto> = room
            .candidates
            .iter()
            .filter(|(peer, _)| {
                devices
                    .get(peer)
                    .is_some_and(|d| d.revoked_at_unix_secs.is_none())
                    && room
                        .members
                        .get(peer)
                        .is_some_and(|m| m.revoked_at_unix_secs.is_none())
                    && (**peer == caller
                        || room
                            .acl_rules
                            .get(&(caller.0, peer.0))
                            .copied()
                            .unwrap_or(true)
                            && room
                                .acl_rules
                                .get(&(peer.0, caller.0))
                                .copied()
                                .unwrap_or(true))
            })
            .map(|(peer, lease)| CandidateLeaseDto {
                peer_id: hex::encode(peer.0),
                generation: lease.generation,
                lease_expires_at_unix_secs: lease.lease_expires_at_unix_secs,
                candidates: lease.candidates.clone(),
            })
            .collect();
        out.sort_by(|a, b| a.peer_id.cmp(&b.peer_id));
        Ok(out)
    }

    pub fn get_directory(
        &self,
        local_region: &str,
        authority_id: PeerId,
        now: u64,
    ) -> DirectoryResponse {
        let guard = self.lock();
        let mut ingresses: Vec<IngressEndpoint> = guard
            .ingresses
            .values()
            .filter(|i| i.healthy)
            .cloned()
            .collect();
        ingresses.sort_by(|a, b| {
            let a_local = a.region == local_region;
            let b_local = b.region == local_region;
            b_local
                .cmp(&a_local)
                .then_with(|| a.priority.cmp(&b.priority))
                .then_with(|| a.ingress_id.cmp(&b.ingress_id))
        });

        let active_relay_ids: HashSet<&str> = guard
            .relays
            .values()
            .filter(|r| r.entry.healthy && r.entry.lease_expires_at_unix_secs > now)
            .map(|r| r.entry.relay_id.as_str())
            .collect();

        let mut relays: Vec<RelayDirectoryEntry> = guard
            .relays
            .values()
            .filter(|r| active_relay_ids.contains(r.entry.relay_id.as_str()))
            .map(|r| r.entry.clone())
            .collect();
        relays.sort_by(|a, b| {
            let a_local = a.region == local_region;
            let b_local = b.region == local_region;
            b_local
                .cmp(&a_local)
                .then_with(|| a.relay_id.cmp(&b.relay_id))
        });

        let interconnect_policies: Vec<RelayInterconnectPolicy> = guard
            .interconnects
            .values()
            .filter(|p| {
                p.enabled
                    && active_relay_ids.contains(p.src_relay_id.as_str())
                    && active_relay_ids.contains(p.dst_relay_id.as_str())
            })
            .cloned()
            .collect();

        DirectoryResponse {
            region: local_region.to_owned(),
            authority_peer_id: hex::encode(authority_id.0),
            ingresses,
            relays,
            interconnect_policies,
        }
    }

    pub fn list_devices(&self) -> Vec<DeviceSummaryDto> {
        let guard = self.lock();
        let mut out: Vec<DeviceSummaryDto> = guard
            .devices
            .iter()
            .map(|(peer_id, dev)| DeviceSummaryDto {
                peer_id: hex::encode(peer_id.0),
                display_name: dev.display_name.clone(),
                registered_at_unix_secs: dev.registered_at_unix_secs,
                revoked_at_unix_secs: dev.revoked_at_unix_secs,
                tracked_by_passkey: guard
                    .passkey_redemptions
                    .values()
                    .any(|peers| peers.contains(peer_id)),
            })
            .collect();
        out.sort_by(|a, b| {
            a.registered_at_unix_secs
                .cmp(&b.registered_at_unix_secs)
                .then_with(|| a.peer_id.cmp(&b.peer_id))
        });
        out
    }

    pub fn revoke_device(
        &self,
        target: PeerId,
        authority_key: &DeviceKey,
        now: u64,
    ) -> Result<u64, ControlError> {
        i64_from_u64(now)?;
        let mut guard = self.lock();
        if !guard.devices.contains_key(&target) {
            return Err(ControlError::not_found("device not found"));
        }
        let mut affected_nids: Vec<[u8; 16]> = guard
            .rooms
            .iter()
            .filter(|(_, room)| {
                room.members
                    .get(&target)
                    .is_some_and(|m| m.revoked_at_unix_secs.is_none())
            })
            .map(|(nid, _)| *nid)
            .collect();
        affected_nids.sort();

        // Mint and verify all affected snapshots before mutating in-memory state.
        let mut staged_snapshots = Vec::with_capacity(affected_nids.len());
        for nid in &affected_nids {
            let room = &guard.rooms[nid];
            let mut inputs = room.active_member_inputs(&guard.devices);
            inputs.retain(|m| m.peer_id != target);
            let next_ver = room
                .snapshot_version
                .checked_add(1)
                .ok_or_else(|| ControlError::internal("snapshot version overflow"))?;
            let subnet_str = room.subnet.to_string();
            let denied = room.denied_pairs();
            let published = mint_and_verify_snapshot(
                authority_key,
                *nid,
                (room.snapshot_version, next_ver),
                now,
                (room.snapshot_ttl_secs, room.offline_grace_secs),
                &subnet_str,
                &denied,
                inputs,
            )?;
            staged_snapshots.push((*nid, published));
        }

        if let Some(dev) = guard.devices.get_mut(&target)
            && dev.revoked_at_unix_secs.is_none()
        {
            dev.revoked_at_unix_secs = Some(now.max(dev.registered_at_unix_secs));
        }
        for room in guard.rooms.values_mut() {
            room.candidates.remove(&target);
        }
        let snapshots_bumped = staged_snapshots.len() as u64;
        for (nid, published) in staged_snapshots {
            let room = guard.rooms.get_mut(&nid).expect("staged room");
            if let Some(m) = room.members.get_mut(&target)
                && m.revoked_at_unix_secs.is_none()
            {
                m.revoked_at_unix_secs = Some(now);
                m.allow_files = false;
                m.file_grant_expires_at_unix_secs = None;
            }
            room.acl_rules
                .retain(|(src, dst), _| *src != target.0 && *dst != target.0);
            room.snapshot_version = published.version;
            room.latest_snapshot = published;
        }
        Ok(snapshots_bumped)
    }

    pub fn list_rooms(&self, caller: PeerId) -> Result<Vec<RoomSummaryDto>, ControlError> {
        let guard = self.lock();
        if guard
            .devices
            .get(&caller)
            .is_none_or(|d| d.revoked_at_unix_secs.is_some())
        {
            return Err(ControlError::forbidden("device is not active"));
        }
        let mut out = Vec::new();
        for (nid, room) in &guard.rooms {
            if let Some(m) = room.members.get(&caller)
                && m.revoked_at_unix_secs.is_none()
            {
                out.push(RoomSummaryDto {
                    network_id: hex::encode(nid),
                    room_name: room.room_name.clone(),
                    role: m.role.to_owned(),
                    virtual_ip: format_virtual_ip(&m.virtual_ip)?.to_string(),
                    snapshot_version: room.snapshot_version,
                });
            }
        }
        out.sort_by(|a, b| a.network_id.cmp(&b.network_id));
        Ok(out)
    }

    pub fn leave_room(
        &self,
        caller: PeerId,
        network_id: [u8; 16],
        authority_key: &DeviceKey,
        now: u64,
    ) -> Result<Option<SnapshotEnvelopeDto>, ControlError> {
        let mut guard = self.lock();
        let MemInner { devices, rooms, .. } = &mut *guard;
        let room = rooms
            .get_mut(&network_id)
            .ok_or_else(|| ControlError::not_found("room not found"))?;
        room.ensure_active_member(devices, caller)?;
        if caller == room.owner_peer_id {
            let others = room
                .members
                .iter()
                .filter(|(p, m)| **p != caller && m.revoked_at_unix_secs.is_none())
                .count();
            if others > 0 {
                return Err(ControlError::new(
                    ErrorCode::Busy,
                    axum::http::StatusCode::CONFLICT,
                    "room owner cannot leave while other active members remain",
                ));
            }
            let code_mac = room.room_code_mac;
            guard.room_code_index.remove(&code_mac);
            guard.rooms.remove(&network_id);
            return Ok(None);
        }
        let mut inputs = room.active_member_inputs(devices);
        inputs.retain(|row| row.peer_id != caller);
        let next_ver = room
            .snapshot_version
            .checked_add(1)
            .ok_or_else(|| ControlError::internal("snapshot version overflow"))?;
        let subnet_str = room.subnet.to_string();
        let denied = room.denied_pairs();
        let published = mint_and_verify_snapshot(
            authority_key,
            network_id,
            (room.snapshot_version, next_ver),
            now,
            (room.snapshot_ttl_secs, room.offline_grace_secs),
            &subnet_str,
            &denied,
            inputs,
        )?;
        room.members.remove(&caller);
        room.candidates.remove(&caller);
        room.acl_rules
            .retain(|(src, dst), allow| !*allow || (*src != caller.0 && *dst != caller.0));
        room.snapshot_version = next_ver;
        room.latest_snapshot = published.clone();
        Ok(Some(SnapshotEnvelopeDto::from_published(
            &published,
            authority_key.peer_id(),
        )))
    }

    pub fn delete_room(&self, caller: PeerId, network_id: [u8; 16]) -> Result<(), ControlError> {
        let mut guard = self.lock();
        let code_mac = {
            let room = guard
                .rooms
                .get(&network_id)
                .ok_or_else(|| ControlError::not_found("room not found"))?;
            room.ensure_owner(&guard.devices, caller)?;
            room.room_code_mac
        };
        guard.room_code_index.remove(&code_mac);
        guard.rooms.remove(&network_id);
        Ok(())
    }

    pub fn rotate_room_code(
        &self,
        caller: PeerId,
        network_id: [u8; 16],
        hmac_secret: &[u8; 32],
        now: u64,
    ) -> Result<RotateRoomCodeResponse, ControlError> {
        let mut guard = self.lock();
        let old_mac = {
            let room = guard
                .rooms
                .get(&network_id)
                .ok_or_else(|| ControlError::not_found("room not found"))?;
            room.ensure_owner(&guard.devices, caller)?;
            room.room_code_mac
        };
        let mut found = None;
        for _ in 0..MAX_ROOM_CODE_ATTEMPTS {
            let candidate = RedactedRoomCode::generate()?;
            let mac = compute_room_code_mac(hmac_secret, &candidate);
            let expired_holder = guard
                .room_code_index
                .get(&mac)
                .and_then(|nid| guard.rooms.get(nid))
                .is_some_and(|r| r.room_code_expires_at_unix_secs <= now);
            if mac != old_mac && (expired_holder || !guard.room_code_index.contains_key(&mac)) {
                found = Some((candidate, mac));
                break;
            }
        }
        let (code, mac) = found.ok_or_else(|| {
            ControlError::busy(
                axum::http::StatusCode::SERVICE_UNAVAILABLE,
                "room code allocation saturated",
            )
        })?;
        let expires = now.checked_add(DEFAULT_ROOM_CODE_TTL_SECS).ok_or_else(|| {
            ControlError::bad_request(ErrorCode::InvalidFrame, "timestamp overflow")
        })?;
        guard.room_code_index.remove(&old_mac);
        guard.room_code_index.insert(mac, network_id);
        let room = guard.rooms.get_mut(&network_id).expect("checked above");
        room.room_code_mac = mac;
        room.room_code_expires_at_unix_secs = expires;
        Ok(RotateRoomCodeResponse {
            room_code: code.expose_once().to_owned(),
            room_code_expires_at_unix_secs: expires,
        })
    }

    pub fn delete_acl_rule(
        &self,
        caller: PeerId,
        network_id: [u8; 16],
        req: DeleteAclRuleRequest,
        authority_key: &DeviceKey,
        now: u64,
    ) -> Result<(), ControlError> {
        let src = parse_peer_id(&req.src_peer_id)?;
        let dst = parse_peer_id(&req.dst_peer_id)?;
        let mut guard = self.lock();
        let MemInner { devices, rooms, .. } = &mut *guard;
        let room = rooms
            .get_mut(&network_id)
            .ok_or_else(|| ControlError::not_found("room not found"))?;
        room.ensure_owner(devices, caller)?;
        let prev_denied = room.denied_pairs();
        let prev_rule = room.acl_rules.remove(&(src.0, dst.0));
        let new_denied = room.denied_pairs();
        if new_denied != prev_denied {
            let next_ver = room
                .snapshot_version
                .checked_add(1)
                .ok_or_else(|| ControlError::internal("snapshot version overflow"))?;
            let subnet_str = room.subnet.to_string();
            let minted = mint_and_verify_snapshot(
                authority_key,
                network_id,
                (room.snapshot_version, next_ver),
                now,
                (room.snapshot_ttl_secs, room.offline_grace_secs),
                &subnet_str,
                &new_denied,
                room.active_member_inputs(devices),
            );
            let published = match minted {
                Ok(p) => p,
                Err(e) => {
                    if let Some(v) = prev_rule {
                        room.acl_rules.insert((src.0, dst.0), v);
                    }
                    return Err(e);
                }
            };
            room.snapshot_version = next_ver;
            room.latest_snapshot = published;
        }
        Ok(())
    }

    pub fn list_file_grants(
        &self,
        caller: PeerId,
        network_id: [u8; 16],
    ) -> Result<Vec<FileGrantEntryDto>, ControlError> {
        let guard = self.lock();
        let room = guard
            .rooms
            .get(&network_id)
            .ok_or_else(|| ControlError::not_found("room not found"))?;
        room.ensure_active_member(&guard.devices, caller)?;
        let mut out: Vec<FileGrantEntryDto> = room
            .members
            .iter()
            .filter(|(_, m)| m.revoked_at_unix_secs.is_none())
            .map(|(p, m)| FileGrantEntryDto {
                target_peer_id: hex::encode(p.0),
                allow_files: m.allow_files,
                expires_at_unix_secs: m.file_grant_expires_at_unix_secs,
            })
            .collect();
        out.sort_by(|a, b| a.target_peer_id.cmp(&b.target_peer_id));
        Ok(out)
    }

    pub fn heartbeat_relay(
        &self,
        relay_id: &str,
        req: RelayHeartbeatRequest,
        now: u64,
    ) -> Result<RelayDirectoryEntry, ControlError> {
        if req.lease_ttl_secs == 0 || req.lease_ttl_secs > 86_400 {
            return Err(ControlError::bad_request(
                ErrorCode::InvalidFrame,
                "lease_ttl_secs must be in 1..=86400",
            ));
        }
        let expires = now.checked_add(req.lease_ttl_secs).ok_or_else(|| {
            ControlError::bad_request(ErrorCode::InvalidFrame, "timestamp overflow")
        })?;
        i64_from_u64(expires)?;
        let mut guard = self.lock();
        let relay = guard
            .relays
            .get_mut(relay_id)
            .ok_or_else(|| ControlError::not_found("relay not found"))?;
        relay.entry.healthy = req.healthy;
        relay.entry.lease_expires_at_unix_secs = expires;
        Ok(relay.entry.clone())
    }

    #[expect(clippy::too_many_arguments)]
    pub fn create_passkey(
        &self,
        caller: Option<PeerId>,
        network_id: Option<[u8; 16]>,
        req: CreatePasskeyRequest,
        control_url: &str,
        authority_peer_id: PeerId,
        hmac_secret: &[u8; 32],
        now: u64,
    ) -> Result<CreatePasskeyResponse, ControlError> {
        if network_id.is_some() || caller.is_some() {
            return Err(ControlError::forbidden(
                "passkeys are issued exclusively by ara-control for server enrollment",
            ));
        }
        let (label, expires_at, max_uses) = validate_passkey_create_req(&req, now)?;
        let kind = PasskeyKind::Enrollment;
        let key_id = random_bytes::<PASSKEY_KEY_ID_LEN>()?;
        let secret = random_bytes::<PASSKEY_SECRET_LEN>()?;
        let secret_mac = compute_passkey_mac(hmac_secret, &secret);
        let resp = build_created_passkey_response(
            kind,
            None,
            key_id,
            secret,
            label.clone(),
            expires_at,
            max_uses,
            now,
            control_url,
            authority_peer_id,
        )?;
        let mut guard = self.lock();
        let scope_count = guard
            .passkeys
            .values()
            .filter(|p| p.network_id.is_none())
            .count();
        if scope_count >= MAX_PASSKEYS_PER_SCOPE {
            return Err(ControlError::busy(
                axum::http::StatusCode::TOO_MANY_REQUESTS,
                "passkey limit reached",
            ));
        }
        guard.passkey_mac_index.insert(secret_mac, key_id);
        guard.passkeys.insert(
            key_id,
            PasskeyRow {
                key_id,
                kind,
                network_id: None,
                label,
                expires_at_unix_secs: expires_at,
                max_uses,
                use_count: 0,
                created_at_unix_secs: now,
                revoked_at_unix_secs: None,
            },
        );
        Ok(resp)
    }

    pub fn list_passkeys(
        &self,
        caller: Option<PeerId>,
        network_id: Option<[u8; 16]>,
    ) -> Result<Vec<PasskeySummaryDto>, ControlError> {
        let guard = self.lock();
        if let Some(nid) = network_id {
            let caller =
                caller.ok_or_else(|| ControlError::forbidden("room owner privilege required"))?;
            let room = guard
                .rooms
                .get(&nid)
                .ok_or_else(|| ControlError::not_found("room not found"))?;
            room.ensure_owner(&guard.devices, caller)?;
        }
        let mut list: Vec<PasskeySummaryDto> = guard
            .passkeys
            .values()
            .filter(|p| p.network_id == network_id)
            .map(PasskeyRow::summary)
            .collect();
        list.sort_by(|a, b| {
            b.created_at_unix_secs
                .cmp(&a.created_at_unix_secs)
                .then_with(|| a.key_id.cmp(&b.key_id))
        });
        Ok(list)
    }

    pub fn revoke_passkey(
        &self,
        caller: Option<PeerId>,
        network_id: Option<[u8; 16]>,
        key_id: [u8; PASSKEY_KEY_ID_LEN],
        authority_key: &DeviceKey,
        now: u64,
    ) -> Result<RevokePasskeyOutcome, ControlError> {
        i64_from_u64(now)?;
        let mut guard = self.lock();
        if let Some(nid) = network_id {
            let caller =
                caller.ok_or_else(|| ControlError::forbidden("room owner privilege required"))?;
            let room = guard
                .rooms
                .get(&nid)
                .ok_or_else(|| ControlError::not_found("room not found"))?;
            room.ensure_owner(&guard.devices, caller)?;
        }
        let use_count = {
            let row = guard
                .passkeys
                .get(&key_id)
                .ok_or_else(|| ControlError::not_found("passkey not found"))?;
            if row.network_id != network_id {
                return Err(ControlError::not_found("passkey not found"));
            }
            row.use_count
        };

        let mut derived_peers: Vec<PeerId> = guard
            .passkey_redemptions
            .get(&key_id)
            .map(|peers| peers.iter().copied().collect())
            .unwrap_or_default();
        derived_peers.sort_by_key(|p| p.0);
        let untracked_redemptions = use_count.saturating_sub(derived_peers.len() as u32);

        if let Some(nid) = network_id {
            let room = guard
                .rooms
                .get(&nid)
                .ok_or_else(|| ControlError::not_found("room not found"))?;
            derived_peers.retain(|p| *p != room.owner_peer_id);
            let derived_set: HashSet<PeerId> = derived_peers.iter().copied().collect();
            let has_active_derived = derived_peers.iter().any(|peer| {
                room.members
                    .get(peer)
                    .is_some_and(|m| m.revoked_at_unix_secs.is_none())
            });
            let staged = if has_active_derived {
                let mut inputs = room.active_member_inputs(&guard.devices);
                inputs.retain(|m| !derived_set.contains(&m.peer_id));
                let next_ver = room
                    .snapshot_version
                    .checked_add(1)
                    .ok_or_else(|| ControlError::internal("snapshot version overflow"))?;
                let subnet_str = room.subnet.to_string();
                let denied = room.denied_pairs();
                Some(mint_and_verify_snapshot(
                    authority_key,
                    nid,
                    (room.snapshot_version, next_ver),
                    now,
                    (room.snapshot_ttl_secs, room.offline_grace_secs),
                    &subnet_str,
                    &denied,
                    inputs,
                )?)
            } else {
                None
            };

            let row = guard.passkeys.get_mut(&key_id).expect("checked above");
            if row.revoked_at_unix_secs.is_none() {
                row.revoked_at_unix_secs = Some(now);
            }
            let room = guard.rooms.get_mut(&nid).expect("checked above");
            for peer in &derived_peers {
                room.candidates.remove(peer);
            }
            let snapshots_bumped = if let Some(published) = staged {
                for peer in &derived_peers {
                    if let Some(m) = room.members.get_mut(peer)
                        && m.revoked_at_unix_secs.is_none()
                    {
                        m.revoked_at_unix_secs = Some(now);
                        m.allow_files = false;
                        m.file_grant_expires_at_unix_secs = None;
                    }
                    room.acl_rules
                        .retain(|(src, dst), _| *src != peer.0 && *dst != peer.0);
                }
                room.snapshot_version = published.version;
                room.latest_snapshot = published;
                1
            } else {
                0
            };
            return Ok(RevokePasskeyOutcome {
                revoked_peers: derived_peers,
                snapshots_bumped,
                untracked_redemptions,
            });
        }

        let derived_set: HashSet<PeerId> = derived_peers.iter().copied().collect();
        let mut affected_nids: Vec<[u8; 16]> = if derived_set.is_empty() {
            Vec::new()
        } else {
            guard
                .rooms
                .iter()
                .filter(|(_, room)| {
                    derived_peers.iter().any(|peer| {
                        room.members
                            .get(peer)
                            .is_some_and(|m| m.revoked_at_unix_secs.is_none())
                    })
                })
                .map(|(nid, _)| *nid)
                .collect()
        };
        affected_nids.sort();

        // Mint and verify all affected snapshots before mutating in-memory state.
        let mut staged_snapshots = Vec::with_capacity(affected_nids.len());
        for nid in &affected_nids {
            let room = &guard.rooms[nid];
            let mut inputs = room.active_member_inputs(&guard.devices);
            inputs.retain(|m| !derived_set.contains(&m.peer_id));
            let next_ver = room
                .snapshot_version
                .checked_add(1)
                .ok_or_else(|| ControlError::internal("snapshot version overflow"))?;
            let subnet_str = room.subnet.to_string();
            let denied = room.denied_pairs();
            let published = mint_and_verify_snapshot(
                authority_key,
                *nid,
                (room.snapshot_version, next_ver),
                now,
                (room.snapshot_ttl_secs, room.offline_grace_secs),
                &subnet_str,
                &denied,
                inputs,
            )?;
            staged_snapshots.push((*nid, published));
        }

        let row = guard.passkeys.get_mut(&key_id).expect("checked above");
        if row.revoked_at_unix_secs.is_none() {
            row.revoked_at_unix_secs = Some(now);
        }
        for peer in &derived_peers {
            if let Some(dev) = guard.devices.get_mut(peer)
                && dev.revoked_at_unix_secs.is_none()
            {
                dev.revoked_at_unix_secs = Some(now.max(dev.registered_at_unix_secs));
            }
        }
        for room in guard.rooms.values_mut() {
            for peer in &derived_peers {
                room.candidates.remove(peer);
            }
        }
        let snapshots_bumped = staged_snapshots.len() as u64;
        for (nid, published) in staged_snapshots {
            let room = guard.rooms.get_mut(&nid).expect("staged room");
            for peer in &derived_peers {
                if let Some(m) = room.members.get_mut(peer)
                    && m.revoked_at_unix_secs.is_none()
                {
                    m.revoked_at_unix_secs = Some(now);
                    m.allow_files = false;
                    m.file_grant_expires_at_unix_secs = None;
                }
                room.acl_rules
                    .retain(|(src, dst), _| *src != peer.0 && *dst != peer.0);
            }
            room.snapshot_version = published.version;
            room.latest_snapshot = published;
        }

        Ok(RevokePasskeyOutcome {
            revoked_peers: derived_peers,
            snapshots_bumped,
            untracked_redemptions,
        })
    }

    #[expect(clippy::too_many_arguments)]
    pub fn redeem_passkey_with_policy(
        &self,
        peer_id: PeerId,
        display_name: &str,
        presented_token: Option<&[u8]>,
        secret: &[u8],
        authority_key: &DeviceKey,
        hmac_secret: &[u8; 32],
        restrict_new_device_to_enrollment: bool,
        now: u64,
    ) -> Result<RedeemPasskeyResponse, ControlError> {
        validate_peer_public_key(peer_id, authority_key.peer_id())?;
        let display_name = validate_display_name(display_name)?.to_owned();
        i64_from_u64(now)?;
        let mac = compute_passkey_mac(hmac_secret, secret);

        let mut guard = self.lock();
        if guard.reserved_relay_ids.contains(&peer_id) {
            return Err(ControlError::forbidden(
                "relay node peer_id cannot be registered as a client device",
            ));
        }
        let key_id = *guard
            .passkey_mac_index
            .get(&mac)
            .ok_or_else(|| ControlError::unauthenticated("invalid passkey"))?;
        let pk_snapshot = guard
            .passkeys
            .get(&key_id)
            .cloned()
            .ok_or_else(|| ControlError::unauthenticated("invalid passkey"))?;
        pk_snapshot.check_usable(now)?;

        // If device already exists, require its valid Bearer token so a leaked passkey cannot hijack it.
        let (is_new_device, nonce, reg_at) = if let Some(existing) = guard.devices.get(&peer_id) {
            if existing.revoked_at_unix_secs.is_some() {
                return Err(ControlError::forbidden("device identity is revoked"));
            }
            let Some(tag) = presented_token else {
                return Err(ControlError::forbidden(
                    "peer_id already registered; valid bearer token required",
                ));
            };
            verify_device_token(hmac_secret, peer_id, &existing.credential_nonce, tag)?;
            (
                false,
                existing.credential_nonce,
                existing.registered_at_unix_secs,
            )
        } else {
            if restrict_new_device_to_enrollment && pk_snapshot.kind != PasskeyKind::Enrollment {
                return Err(ControlError::forbidden(
                    "enrollment passkey required to register new device",
                ));
            }
            if guard.devices.len() >= MAX_MEM_DEVICES {
                return Err(ControlError::busy(
                    axum::http::StatusCode::SERVICE_UNAVAILABLE,
                    "device registry full",
                ));
            }
            (true, random_bytes::<16>()?, now)
        };

        let token = compute_device_token(hmac_secret, peer_id, &nonce);
        let auth_token = Some(hex::encode(token));

        let room_resp = match pk_snapshot.kind {
            PasskeyKind::Enrollment => None,
            PasskeyKind::Unspecified => {
                return Err(ControlError::internal("corrupt passkey kind"));
            }
        };

        if is_new_device {
            guard.devices.insert(
                peer_id,
                DeviceRow {
                    credential_nonce: nonce,
                    display_name,
                    registered_at_unix_secs: now,
                    revoked_at_unix_secs: None,
                },
            );
        } else if let Some(existing) = guard.devices.get_mut(&peer_id) {
            existing.display_name = display_name;
        }
        if let Some(row) = guard.passkeys.get_mut(&key_id) {
            row.use_count = row.use_count.saturating_add(1);
        }
        guard
            .passkey_redemptions
            .entry(key_id)
            .or_default()
            .insert(peer_id);

        let kind_str = match pk_snapshot.kind {
            PasskeyKind::Enrollment => "enrollment",
            PasskeyKind::Unspecified => unreachable!(),
        };
        Ok(RedeemPasskeyResponse {
            kind: kind_str.to_owned(),
            peer_id: hex::encode(peer_id.0),
            auth_token,
            authority_peer_id: hex::encode(authority_key.peer_id().0),
            registered_at_unix_secs: reg_at,
            room: room_resp,
        })
    }
}

#[test]
fn revoked_device_never_reappears_on_latest_or_repeat_join() {
    use ara_identity::SnapshotVerifier;
    use std::{sync::Barrier, thread};

    let auth = DeviceKey::from_seed(&[99; 32]);
    let secret = &[42; 32];
    let now = 100;
    let store = MemStore::new();
    let register = |seed| {
        let id = DeviceKey::from_seed(&[seed; 32]).peer_id();
        store
            .register_device(id, "device", None, auth.peer_id(), secret, now)
            .unwrap();
        id
    };
    let owner = register(1);
    let reader = register(2);
    let room = store
        .create_room(
            owner,
            CreateRoomRequest {
                room_name: "revocation".into(),
                subnet_cidr: Some("100.64.100.0/28".into()),
                snapshot_ttl_secs: None,
                offline_grace_secs: None,
                room_code_ttl_secs: None,
            },
            &auth,
            secret,
            now,
        )
        .unwrap();
    let net = crate::model::parse_network_id(&room.network_id).unwrap();
    let code = RedactedRoomCode::parse(room.room_code).unwrap();
    let join = || store.join_room(reader, &code, &auth, secret, now);
    let latest = || store.get_latest_snapshot(reader, net, &auth, now);
    let reader_ip = join().unwrap().virtual_ip;
    for seed in 3..=5 {
        let revoked = register(seed);
        let old = store
            .join_room(revoked, &code, &auth, secret, now)
            .unwrap()
            .snapshot;
        store
            .lock()
            .devices
            .get_mut(&revoked)
            .unwrap()
            .revoked_at_unix_secs = Some(now);
        if seed == 5 {
            // A failed C1 verification or failed re-sign must never commit or serve stale state.
            let wrong = DeviceKey::from_seed(&[55; 32]);
            assert!(store.join_room(reader, &code, &wrong, secret, now).is_err());
            assert!(store.get_latest_snapshot(reader, net, &wrong, now).is_err());
            assert_eq!(store.lock().rooms[&net].snapshot_version, old.version);
            store.lock().rooms.get_mut(&net).unwrap().snapshot_ttl_secs = 0;
            assert!(latest().is_err());
            assert!(join().is_err());
            let mut guard = store.lock();
            let row = guard.rooms.get_mut(&net).unwrap();
            assert_eq!(row.snapshot_version, old.version);
            assert_eq!(
                hex::encode(&row.latest_snapshot.encoded_frame),
                old.signed_snapshot_hex
            );
            row.snapshot_ttl_secs = DEFAULT_SNAPSHOT_TTL_SECS;
        }
        let (snap, repeat) = match seed {
            3 => (latest().unwrap(), join().unwrap()),
            4 => {
                let repeat = join().unwrap();
                (latest().unwrap(), repeat)
            }
            _ => {
                let start = Barrier::new(2);
                thread::scope(|scope| {
                    let pending = scope.spawn(|| {
                        start.wait();
                        join().unwrap()
                    });
                    start.wait();
                    (latest().unwrap(), pending.join().unwrap())
                })
            }
        };
        assert_eq!(snap.version, old.version + 1);
        assert_eq!(
            store
                .get_latest_snapshot(revoked, net, &auth, now)
                .unwrap_err()
                .code,
            ErrorCode::Forbidden
        );
        assert_eq!(repeat.virtual_ip, reader_ip);
        assert_eq!(repeat.snapshot.version, snap.version);
        assert_eq!(
            repeat.snapshot.signed_snapshot_hex,
            hex::encode(&snap.encoded_frame)
        );
        let mut verifier = SnapshotVerifier::new(auth.peer_id(), net, old.version).unwrap();
        let members = &verifier.apply(&snap.signed, now).unwrap().members;
        assert_eq!(members.len(), 2);
        assert!(
            members
                .iter()
                .all(|m| m.peer_id[..] == owner.0 || m.peer_id[..] == reader.0)
        );
    }
}

#[test]
fn memstore_enforces_global_revocation_and_bounds_parity() {
    let auth = DeviceKey::from_seed(&[88; 32]);
    let secret = &[41; 32];
    let now = 1_000;
    let store = MemStore::new();
    let owner = DeviceKey::from_seed(&[11; 32]).peer_id();
    let peer = DeviceKey::from_seed(&[12; 32]).peer_id();
    for id in [owner, peer] {
        store
            .register_device(id, "dev", None, auth.peer_id(), secret, now)
            .unwrap();
    }
    let room = store
        .create_room(
            owner,
            CreateRoomRequest {
                room_name: "parity".into(),
                subnet_cidr: Some("100.64.55.0/28".into()),
                snapshot_ttl_secs: None,
                offline_grace_secs: None,
                room_code_ttl_secs: None,
            },
            &auth,
            secret,
            now,
        )
        .unwrap();
    let net = crate::model::parse_network_id(&room.network_id).unwrap();
    let code = RedactedRoomCode::parse(room.room_code).unwrap();
    store.join_room(peer, &code, &auth, secret, now).unwrap();

    // Disabling file grant with expires_at=Some(0) normalizes to None instead of failing.
    store
        .set_file_grant(
            owner,
            net,
            FileGrantRequest {
                target_peer_id: hex::encode(peer.0),
                allow_files: false,
                expires_at_unix_secs: Some(0),
            },
            &auth,
            now,
        )
        .unwrap();

    // Overflowing candidate TTL and out-of-i64 generation are rejected cleanly.
    let cand = CandidateEndpoint {
        addr: "198.51.100.5:51820".parse().unwrap(),
        transport: crate::model::NatTransport::Quic,
        priority: 10,
    };
    assert_eq!(
        store
            .upsert_candidates(
                peer,
                net,
                UpsertCandidatesRequest {
                    generation: u64::MAX,
                    ttl_secs: 30,
                    candidates: vec![cand.clone()],
                },
                now,
            )
            .unwrap_err()
            .code,
        ErrorCode::InvalidFrame
    );
    for at in [u64::MAX - 5, i64::MAX as u64 - 5] {
        assert_eq!(
            store
                .upsert_candidates(
                    peer,
                    net,
                    UpsertCandidatesRequest {
                        generation: 1,
                        ttl_secs: 30,
                        candidates: vec![cand.clone()],
                    },
                    at,
                )
                .unwrap_err()
                .code,
            ErrorCode::InvalidFrame
        );
    }

    store
        .upsert_candidates(
            peer,
            net,
            UpsertCandidatesRequest {
                generation: 1,
                ttl_secs: 30,
                candidates: vec![cand],
            },
            now,
        )
        .unwrap();
    assert_eq!(store.list_candidates(owner, net, now).unwrap().len(), 1);

    // Globally revoke `peer` -> candidates hidden and ACL/grant target rejected as Forbidden.
    store
        .lock()
        .devices
        .get_mut(&peer)
        .unwrap()
        .revoked_at_unix_secs = Some(now);
    assert!(store.list_candidates(owner, net, now).unwrap().is_empty());
    assert_eq!(
        store
            .set_acl_rule(
                owner,
                net,
                AclRuleDto {
                    src_peer_id: hex::encode(owner.0),
                    dst_peer_id: hex::encode(peer.0),
                    allow_network: false,
                },
                &auth,
                now,
            )
            .unwrap_err()
            .code,
        ErrorCode::Forbidden
    );
    assert_eq!(
        store
            .set_file_grant(
                owner,
                net,
                FileGrantRequest {
                    target_peer_id: hex::encode(peer.0),
                    allow_files: true,
                    expires_at_unix_secs: None,
                },
                &auth,
                now,
            )
            .unwrap_err()
            .code,
        ErrorCode::Forbidden
    );
    assert_eq!(
        store
            .publish_snapshot(peer, net, PublishSnapshotRequest::default(), &auth, now)
            .unwrap_err()
            .code,
        ErrorCode::Forbidden
    );
}

#[test]
fn mem_store_capacity_guards_reject_before_mutation() {
    let store = MemStore::default();
    let auth = DeviceKey::from_seed(&[0x01; 32]);
    let owner = DeviceKey::from_seed(&[0x02; 32]).peer_id();
    let hmac = [0x33u8; 32];
    let now = 1_700_000_000u64;
    store
        .register_device(owner, "owner", None, auth.peer_id(), &hmac, now)
        .unwrap();
    let room = store
        .create_room(
            owner,
            CreateRoomRequest {
                room_name: "cap-room".into(),
                subnet_cidr: Some("100.64.100.0/28".into()),
                snapshot_ttl_secs: None,
                offline_grace_secs: None,
                room_code_ttl_secs: None,
            },
            &auth,
            &hmac,
            now,
        )
        .unwrap();
    let net: [u8; 16] = hex::decode(&room.network_id).unwrap().try_into().unwrap();
    let created_pk = store
        .create_passkey(
            None,
            None,
            CreatePasskeyRequest {
                label: "cap-key".into(),
                ttl_secs: Some(3600),
                max_uses: Some(1),
            },
            "https://127.0.0.1:443",
            auth.peer_id(),
            &hmac,
            now,
        )
        .unwrap();
    let tok = ara_proto::passkey::parse_passkey_input(&created_pk.passkey_token).unwrap();
    let secret = &tok.secret;
    {
        let mut guard = store.lock();
        while guard.devices.len() < MAX_MEM_DEVICES {
            let mut id = [0u8; 32];
            let n = guard.devices.len() as u64;
            id[..8].copy_from_slice(&n.to_be_bytes());
            id[31] = 0xAA;
            guard.devices.insert(
                PeerId(id),
                DeviceRow {
                    credential_nonce: [0u8; 16],
                    display_name: "fill".to_owned(),
                    registered_at_unix_secs: now,
                    revoked_at_unix_secs: None,
                },
            );
        }
    }
    let newbie = DeviceKey::from_seed(&[0x99; 32]).peer_id();
    let err = store
        .redeem_passkey_with_policy(newbie, "newbie", None, secret, &auth, &hmac, false, now)
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::Busy);
    let guard = store.lock();
    assert_eq!(guard.passkeys.values().map(|p| p.use_count).sum::<u32>(), 0);
    let r = guard.rooms.get(&net).unwrap();
    assert!(!r.members.contains_key(&newbie));
    assert_eq!(r.snapshot_version, 1);
}

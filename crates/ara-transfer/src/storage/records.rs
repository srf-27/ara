use ara_proto::{ErrorCode, PeerId, file::ChunkRange, file_v2::CHUNKS_PER_PAGE};
use bytes::Buf;
use sha2::{Digest, Sha256};

use super::io::{FileIdentity, chunk_len};

pub const BITMAP_BYTES_PER_PAGE: usize = (CHUNKS_PER_PAGE as usize) / 8; // 256 B
pub const METADATA_OVERHEAD_BYTES: u64 = 64 * 1024;

const BINDING_MAGIC: &[u8; 4] = b"ARM2";
const PAGE_MAGIC: &[u8; 4] = b"ARB2";
const INTENT_MAGIC: &[u8; 4] = b"ARI2";
const RECEIPT_MAGIC: &[u8; 4] = b"ARR2";
const PENDING_OP_MAGIC: &[u8; 4] = b"ARP2";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct TransferTaskKey {
    pub network_id: [u8; 16],
    pub sender: PeerId,
    pub receiver: PeerId,
    pub transfer_id: u64,
}

impl TransferTaskKey {
    fn write_to(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.network_id);
        out.extend_from_slice(&self.sender.0);
        out.extend_from_slice(&self.receiver.0);
        out.extend_from_slice(&self.transfer_id.to_be_bytes());
    }

    fn read_from(buf: &mut &[u8]) -> Option<Self> {
        let network_id = take_array::<16>(buf)?;
        let sender = PeerId(take_array::<32>(buf)?);
        let receiver = PeerId(take_array::<32>(buf)?);
        let transfer_id = take_u64(buf)?;
        Some(Self {
            network_id,
            sender,
            receiver,
            transfer_id,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LocalPrincipalBinding {
    pub local_user_id: [u8; 32],
    pub target_dir_id: [u8; 32],
    pub target_name_hash: [u8; 32],
}

impl LocalPrincipalBinding {
    fn write_to(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.local_user_id);
        out.extend_from_slice(&self.target_dir_id);
        out.extend_from_slice(&self.target_name_hash);
    }

    fn read_from(buf: &mut &[u8]) -> Option<Self> {
        Some(Self {
            local_user_id: take_array::<32>(buf)?,
            target_dir_id: take_array::<32>(buf)?,
            target_name_hash: take_array::<32>(buf)?,
        })
    }
}

fn take_array<const N: usize>(buf: &mut &[u8]) -> Option<[u8; N]> {
    let mut out = [0u8; N];
    buf.try_copy_to_slice(&mut out).ok()?;
    Some(out)
}

fn take_u16(buf: &mut &[u8]) -> Option<u16> {
    buf.try_get_u16().ok()
}

fn take_u64(buf: &mut &[u8]) -> Option<u64> {
    buf.try_get_u64().ok()
}

fn take_u128(buf: &mut &[u8]) -> Option<u128> {
    buf.try_get_u128().ok()
}

struct FileRecordFields {
    task_key: TransferTaskKey,
    size: u64,
    sha256: [u8; 32],
    principal: LocalPrincipalBinding,
    file_id: FileIdentity,
    attempt: u64,
    commit_seq: u64,
}

fn encode_file_record(magic: &[u8; 4], f: &FileRecordFields, include_commit_seq: bool) -> Vec<u8> {
    let mut out = Vec::with_capacity(280);
    out.extend_from_slice(magic);
    f.task_key.write_to(&mut out);
    out.extend_from_slice(&f.size.to_be_bytes());
    out.extend_from_slice(&f.sha256);
    f.principal.write_to(&mut out);
    out.extend_from_slice(&f.file_id.volume_id.to_be_bytes());
    out.extend_from_slice(&f.file_id.file_id.to_be_bytes());
    out.extend_from_slice(&f.attempt.to_be_bytes());
    if include_commit_seq {
        out.extend_from_slice(&f.commit_seq.to_be_bytes());
    }
    append_checksum(out)
}

fn decode_file_record(
    raw: &[u8],
    magic: &[u8; 4],
    include_commit_seq: bool,
) -> Result<FileRecordFields, ErrorCode> {
    let mut body = verify_checksum(raw, magic).ok_or(ErrorCode::InvalidFrame)?;
    let task_key = TransferTaskKey::read_from(&mut body).ok_or(ErrorCode::InvalidFrame)?;
    let size = take_u64(&mut body).ok_or(ErrorCode::InvalidFrame)?;
    let sha256 = take_array::<32>(&mut body).ok_or(ErrorCode::InvalidFrame)?;
    let principal = LocalPrincipalBinding::read_from(&mut body).ok_or(ErrorCode::InvalidFrame)?;
    let volume_id = take_u64(&mut body).ok_or(ErrorCode::InvalidFrame)?;
    let file_id = take_u128(&mut body).ok_or(ErrorCode::InvalidFrame)?;
    let attempt = take_u64(&mut body).ok_or(ErrorCode::InvalidFrame)?;
    let commit_seq = if include_commit_seq {
        take_u64(&mut body).ok_or(ErrorCode::InvalidFrame)?
    } else {
        0
    };
    if !body.is_empty() || task_key.transfer_id == 0 || attempt == 0 {
        return Err(ErrorCode::InvalidFrame);
    }
    Ok(FileRecordFields {
        task_key,
        size,
        sha256,
        principal,
        file_id: FileIdentity { volume_id, file_id },
        attempt,
        commit_seq,
    })
}

fn append_checksum(mut body: Vec<u8>) -> Vec<u8> {
    let digest = Sha256::digest(&body);
    body.extend_from_slice(&digest);
    body
}

fn verify_checksum<'a>(raw: &'a [u8], magic: &[u8; 4]) -> Option<&'a [u8]> {
    if raw.len() < magic.len() + 32 || &raw[..4] != magic {
        return None;
    }
    let (body, checksum) = raw.split_at(raw.len() - 32);
    if Sha256::digest(body)[..] != checksum[..] {
        return None;
    }
    Some(&body[4..])
}

/// Durable bitmap for one manifest page (at most 2,048 chunks = 256 B bitmap).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PageBitmap {
    pub task_key: TransferTaskKey,
    pub page_index: u64,
    pub chunk_count: u16,
    pub commit_seq: u64,
    pub page_hashes_sha256: [u8; 32],
    pub bits: [u8; BITMAP_BYTES_PER_PAGE],
}

impl PageBitmap {
    pub fn empty(
        task_key: TransferTaskKey,
        page_index: u64,
        chunk_count: u16,
        page_hashes_sha256: [u8; 32],
    ) -> Result<Self, ErrorCode> {
        if chunk_count == 0 || u64::from(chunk_count) > CHUNKS_PER_PAGE {
            return Err(ErrorCode::InvalidLength);
        }
        Ok(Self {
            task_key,
            page_index,
            chunk_count,
            commit_seq: 0,
            page_hashes_sha256,
            bits: [0u8; BITMAP_BYTES_PER_PAGE],
        })
    }

    pub fn is_set(&self, local_idx: usize) -> bool {
        if local_idx >= usize::from(self.chunk_count) {
            return false;
        }
        (self.bits[local_idx / 8] & (1u8 << (local_idx % 8))) != 0
    }

    pub fn set(&mut self, local_idx: usize, value: bool) -> Result<(), ErrorCode> {
        if local_idx >= usize::from(self.chunk_count) {
            return Err(ErrorCode::InvalidFrame);
        }
        let mask = 1u8 << (local_idx % 8);
        if value {
            self.bits[local_idx / 8] |= mask;
        } else {
            self.bits[local_idx / 8] &= !mask;
        }
        Ok(())
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(4 + 88 + 8 + 2 + 8 + 32 + BITMAP_BYTES_PER_PAGE + 32);
        out.extend_from_slice(PAGE_MAGIC);
        self.task_key.write_to(&mut out);
        out.extend_from_slice(&self.page_index.to_be_bytes());
        out.extend_from_slice(&self.chunk_count.to_be_bytes());
        out.extend_from_slice(&self.commit_seq.to_be_bytes());
        out.extend_from_slice(&self.page_hashes_sha256);
        out.extend_from_slice(&self.bits);
        append_checksum(out)
    }

    pub fn decode(raw: &[u8]) -> Result<Self, ErrorCode> {
        let mut body = verify_checksum(raw, PAGE_MAGIC).ok_or(ErrorCode::InvalidFrame)?;
        let task_key = TransferTaskKey::read_from(&mut body).ok_or(ErrorCode::InvalidFrame)?;
        let page_index = take_u64(&mut body).ok_or(ErrorCode::InvalidFrame)?;
        let chunk_count = take_u16(&mut body).ok_or(ErrorCode::InvalidFrame)?;
        let commit_seq = take_u64(&mut body).ok_or(ErrorCode::InvalidFrame)?;
        let page_hashes_sha256 = take_array::<32>(&mut body).ok_or(ErrorCode::InvalidFrame)?;
        let bits = take_array::<BITMAP_BYTES_PER_PAGE>(&mut body).ok_or(ErrorCode::InvalidFrame)?;
        if !body.is_empty() || chunk_count == 0 || u64::from(chunk_count) > CHUNKS_PER_PAGE {
            return Err(ErrorCode::InvalidFrame);
        }
        // Reject non-zero unused tail bits.
        for idx in usize::from(chunk_count)..(BITMAP_BYTES_PER_PAGE * 8) {
            if (bits[idx / 8] & (1u8 << (idx % 8))) != 0 {
                return Err(ErrorCode::InvalidFrame);
            }
        }
        Ok(Self {
            task_key,
            page_index,
            chunk_count,
            commit_seq,
            page_hashes_sha256,
            bits,
        })
    }

    pub fn persisted_ranges(&self) -> Vec<ChunkRange> {
        let base = self.page_index * CHUNKS_PER_PAGE;
        let mut out = Vec::new();
        let mut start: Option<u64> = None;
        for i in 0..usize::from(self.chunk_count) {
            let chunk = base + i as u64;
            match (start, self.is_set(i)) {
                (None, true) => start = Some(chunk),
                (Some(s), false) => {
                    out.push(ChunkRange {
                        start: s,
                        end_exclusive: chunk,
                    });
                    start = None;
                }
                _ => {}
            }
        }
        if let Some(s) = start {
            out.push(ChunkRange {
                start: s,
                end_exclusive: base + u64::from(self.chunk_count),
            });
        }
        out
    }

    pub fn missing_chunks(&self) -> Vec<u64> {
        let base = self.page_index * CHUNKS_PER_PAGE;
        (0..usize::from(self.chunk_count))
            .filter(|&i| !self.is_set(i))
            .map(|i| base + i as u64)
            .collect()
    }

    pub fn persisted_bytes(&self, size: u64) -> u64 {
        let base = self.page_index * CHUNKS_PER_PAGE;
        let mut total = 0u64;
        for i in 0..usize::from(self.chunk_count) {
            if self.is_set(i)
                && let Some(len) = chunk_len(size, base + i as u64)
            {
                total = total.saturating_add(len as u64);
            }
        }
        total
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TaskBindingRecord {
    pub task_key: TransferTaskKey,
    pub size: u64,
    pub sha256: [u8; 32],
    pub principal: LocalPrincipalBinding,
    pub staging_file_id: FileIdentity,
    pub highest_attempt: u64,
    pub commit_seq: u64,
}

impl TaskBindingRecord {
    pub(super) fn encode(&self) -> Vec<u8> {
        encode_file_record(
            BINDING_MAGIC,
            &FileRecordFields {
                task_key: self.task_key,
                size: self.size,
                sha256: self.sha256,
                principal: self.principal,
                file_id: self.staging_file_id,
                attempt: self.highest_attempt,
                commit_seq: self.commit_seq,
            },
            true,
        )
    }

    pub(super) fn decode(raw: &[u8]) -> Result<Self, ErrorCode> {
        let f = decode_file_record(raw, BINDING_MAGIC, true)?;
        Ok(Self {
            task_key: f.task_key,
            size: f.size,
            sha256: f.sha256,
            principal: f.principal,
            staging_file_id: f.file_id,
            highest_attempt: f.attempt,
            commit_seq: f.commit_seq,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PublishIntent {
    pub task_key: TransferTaskKey,
    pub size: u64,
    pub sha256: [u8; 32],
    pub principal: LocalPrincipalBinding,
    pub staging_file_id: FileIdentity,
    pub attempt: u64,
}

impl PublishIntent {
    pub(super) fn encode(&self) -> Vec<u8> {
        encode_file_record(
            INTENT_MAGIC,
            &FileRecordFields {
                task_key: self.task_key,
                size: self.size,
                sha256: self.sha256,
                principal: self.principal,
                file_id: self.staging_file_id,
                attempt: self.attempt,
                commit_seq: 0,
            },
            false,
        )
    }

    pub(super) fn decode(raw: &[u8]) -> Result<Self, ErrorCode> {
        let f = decode_file_record(raw, INTENT_MAGIC, false)?;
        Ok(Self {
            task_key: f.task_key,
            size: f.size,
            sha256: f.sha256,
            principal: f.principal,
            staging_file_id: f.file_id,
            attempt: f.attempt,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PublishReceipt {
    pub task_key: TransferTaskKey,
    pub size: u64,
    pub sha256: [u8; 32],
    pub principal: LocalPrincipalBinding,
    pub published_file_id: FileIdentity,
    pub attempt: u64,
}

impl PublishReceipt {
    pub(super) fn encode(&self) -> Vec<u8> {
        encode_file_record(
            RECEIPT_MAGIC,
            &FileRecordFields {
                task_key: self.task_key,
                size: self.size,
                sha256: self.sha256,
                principal: self.principal,
                file_id: self.published_file_id,
                attempt: self.attempt,
                commit_seq: 0,
            },
            false,
        )
    }

    pub(super) fn decode(raw: &[u8]) -> Result<Self, ErrorCode> {
        let f = decode_file_record(raw, RECEIPT_MAGIC, false)?;
        Ok(Self {
            task_key: f.task_key,
            size: f.size,
            sha256: f.sha256,
            principal: f.principal,
            published_file_id: f.file_id,
            attempt: f.attempt,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(clippy::large_enum_variant)]
pub enum StoreRecoveryState {
    Unpublished,
    Published(PublishReceipt),
    PublishConflict,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub(super) enum PendingOpKind {
    Init = 1,
    Rebuild = 2,
}

/// Checksummed crash-recovery marker written before destructive staging init or rebuild steps.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct StorePendingOp {
    pub kind: PendingOpKind,
    pub task_key: TransferTaskKey,
    pub size: u64,
    pub sha256: [u8; 32],
    pub principal: LocalPrincipalBinding,
}

impl StorePendingOp {
    pub(super) fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(4 + 1 + 88 + 8 + 32 + 96 + 32);
        out.extend_from_slice(PENDING_OP_MAGIC);
        out.push(self.kind as u8);
        self.task_key.write_to(&mut out);
        out.extend_from_slice(&self.size.to_be_bytes());
        out.extend_from_slice(&self.sha256);
        self.principal.write_to(&mut out);
        append_checksum(out)
    }

    pub(super) fn decode(raw: &[u8]) -> Result<Self, ErrorCode> {
        let mut body = verify_checksum(raw, PENDING_OP_MAGIC).ok_or(ErrorCode::InvalidFrame)?;
        let kind_byte = body.try_get_u8().map_err(|_| ErrorCode::InvalidFrame)?;
        let kind = match kind_byte {
            1 => PendingOpKind::Init,
            2 => PendingOpKind::Rebuild,
            _ => return Err(ErrorCode::InvalidFrame),
        };
        let task_key = TransferTaskKey::read_from(&mut body).ok_or(ErrorCode::InvalidFrame)?;
        let size = take_u64(&mut body).ok_or(ErrorCode::InvalidFrame)?;
        let sha256 = take_array::<32>(&mut body).ok_or(ErrorCode::InvalidFrame)?;
        let principal = LocalPrincipalBinding::read_from(&mut body).ok_or(ErrorCode::InvalidFrame)?;
        if !body.is_empty() || task_key.transfer_id == 0 {
            return Err(ErrorCode::InvalidFrame);
        }
        Ok(Self {
            kind,
            task_key,
            size,
            sha256,
            principal,
        })
    }

    pub(super) fn matches(
        &self,
        expected_kind: PendingOpKind,
        task_key: TransferTaskKey,
        size: u64,
        sha256: [u8; 32],
        principal: LocalPrincipalBinding,
    ) -> bool {
        self.kind == expected_kind
            && self.task_key == task_key
            && self.size == size
            && self.sha256 == sha256
            && self.principal == principal
    }
}

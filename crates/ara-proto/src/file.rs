use bytes::Bytes;
use prost::{Message, Oneof};

use crate::ErrorCode;

pub const CHUNK_SIZE: u32 = 1024 * 1024;
pub const BLOCK_SIZE: u32 = 64 * 1024;

#[derive(Clone, PartialEq, Message)]
pub struct FileMessage {
    #[prost(uint64, tag = "1")]
    pub transfer_id: u64,
    #[prost(oneof = "File", tags = "2, 3, 4, 5, 6, 7, 8, 9")]
    pub body: Option<File>,
}

#[derive(Clone, PartialEq, Oneof)]
pub enum File {
    #[prost(message, tag = "2")]
    Offer(Offer),
    #[prost(message, tag = "3")]
    Accept(()),
    #[prost(message, tag = "4")]
    ManifestPage(ManifestPage),
    #[prost(message, tag = "5")]
    HaveRanges(HaveRanges),
    #[prost(uint64, tag = "6")]
    FileCredit(u64),
    #[prost(message, tag = "7")]
    Block(Block),
    #[prost(message, tag = "8")]
    Complete(()),
    #[prost(enumeration = "ErrorCode", tag = "9")]
    Cancel(i32),
}

#[derive(Clone, PartialEq, Message)]
pub struct Offer {
    #[prost(string, tag = "1")]
    pub display_name: String,
    #[prost(uint64, tag = "2")]
    pub size: u64,
    #[prost(bytes = "bytes", tag = "3")]
    pub sha256: Bytes,
}

#[derive(Clone, PartialEq, Message)]
pub struct ManifestPage {
    #[prost(uint64, tag = "1")]
    pub first_chunk: u64,
    /// Consecutive 32-byte SHA-256 digests.
    #[prost(bytes = "bytes", tag = "2")]
    pub hashes: Bytes,
}

#[derive(Clone, PartialEq, Message)]
pub struct HaveRanges {
    #[prost(message, repeated, tag = "1")]
    pub persisted: Vec<ChunkRange>,
}

#[derive(Clone, PartialEq, Message)]
pub struct ChunkRange {
    #[prost(uint64, tag = "1")]
    pub start: u64,
    #[prost(uint64, tag = "2")]
    pub end_exclusive: u64,
}

#[derive(Clone, PartialEq, Message)]
pub struct Block {
    #[prost(uint64, tag = "1")]
    pub chunk: u64,
    #[prost(uint32, tag = "2")]
    pub offset: u32,
    #[prost(bytes = "bytes", tag = "3")]
    pub data: Bytes,
}

impl FileMessage {
    pub const MAX_LEN: usize = BLOCK_SIZE as usize + 64;

    pub fn decode_frame(frame: Bytes) -> Result<Self, ErrorCode> {
        if frame.len() > Self::MAX_LEN {
            return Err(ErrorCode::InvalidLength);
        }
        let message = Self::decode(frame).map_err(|_| ErrorCode::InvalidFrame)?;
        message.validate_fields()?;
        Ok(message)
    }

    pub fn validate_fields(&self) -> Result<(), ErrorCode> {
        let valid = match self.body.as_ref().ok_or(ErrorCode::InvalidFrame)? {
            File::Offer(offer) => !offer.display_name.is_empty() && offer.sha256.len() == 32,
            File::ManifestPage(page) => {
                !page.hashes.is_empty()
                    && page.hashes.len() <= BLOCK_SIZE as usize
                    && page.hashes.len().is_multiple_of(32)
                    && page
                        .first_chunk
                        .checked_add((page.hashes.len() / 32) as u64)
                        .is_some()
            }
            File::HaveRanges(ranges) => {
                ranges.persisted.iter().all(|r| r.start < r.end_exclusive)
                    && ranges
                        .persisted
                        .windows(2)
                        .all(|r| r[0].end_exclusive <= r[1].start)
            }
            File::Block(block) => {
                block.offset < CHUNK_SIZE
                    && block.offset.is_multiple_of(BLOCK_SIZE)
                    && !block.data.is_empty()
                    && block.data.len() <= BLOCK_SIZE as usize
            }
            File::Cancel(code) => ErrorCode::try_from(*code).is_ok(),
            _ => true,
        };
        if self.transfer_id == 0 || !valid {
            return Err(ErrorCode::InvalidFrame);
        }
        Ok(())
    }
}

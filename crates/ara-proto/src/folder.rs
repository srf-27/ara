//! Wire framing for safe folder transfers (`IMP-06B`) over `StreamHeader::FolderCoord`.
//!
//! Uses canonical Prost encoding and enforces strict entry count, digest length,
//! non-zero ID, and frame byte caps. Relative paths live solely inside `FolderOffer`,
//! never inside single-file `Offer.display_name`.

use bytes::Bytes;
use prost::{Message, Oneof};

use crate::ErrorCode;

pub const MAX_FOLDER_FRAME_LEN: usize = 1024 * 1024;
pub const MAX_FOLDER_ENTRIES: usize = 1000;

#[derive(Clone, PartialEq, Eq, Message)]
pub struct FolderOfferEntry {
    #[prost(string, tag = "1")]
    pub rel_path: String,
    #[prost(uint64, tag = "2")]
    pub size: u64,
    #[prost(bytes = "bytes", tag = "3")]
    pub sha256: Bytes,
    #[prost(uint64, tag = "4")]
    pub file_transfer_id: u64,
}

#[derive(Clone, PartialEq, Eq, Message)]
pub struct FolderOffer {
    #[prost(uint64, tag = "1")]
    pub folder_id: u64,
    #[prost(string, tag = "2")]
    pub root_name: String,
    #[prost(message, repeated, tag = "3")]
    pub entries: Vec<FolderOfferEntry>,
}

#[derive(Clone, PartialEq, Eq, Message)]
pub struct FolderAccept {
    #[prost(uint64, repeated, tag = "1")]
    pub next_attempts: Vec<u64>,
}

#[derive(Clone, PartialEq, Eq, Message)]
pub struct FolderFrame {
    #[prost(oneof = "FolderBody", tags = "1, 2, 3, 4, 5, 6, 7")]
    pub body: Option<FolderBody>,
}

#[derive(Clone, PartialEq, Eq, Oneof)]
pub enum FolderBody {
    #[prost(message, tag = "1")]
    Offer(FolderOffer),
    #[prost(message, tag = "2")]
    Pending(()),
    #[prost(message, tag = "3")]
    Accepted(FolderAccept),
    #[prost(enumeration = "ErrorCode", tag = "4")]
    Rejected(i32),
    #[prost(enumeration = "ErrorCode", tag = "5")]
    Cancel(i32),
    #[prost(message, tag = "6")]
    Complete(()),
    #[prost(message, tag = "7")]
    Done(()),
}

impl FolderFrame {
    pub fn validate(&self) -> Result<(), ErrorCode> {
        let body = self.body.as_ref().ok_or(ErrorCode::InvalidFrame)?;
        let valid = match body {
            FolderBody::Offer(offer) => {
                if offer.folder_id == 0
                    || offer.root_name.is_empty()
                    || offer.entries.is_empty()
                    || offer.entries.len() > MAX_FOLDER_ENTRIES
                {
                    return Err(ErrorCode::InvalidLength);
                }
                let mut seen = std::collections::HashSet::with_capacity(offer.entries.len());
                offer.entries.iter().all(|e| {
                    !e.rel_path.is_empty()
                        && e.sha256.len() == 32
                        && e.file_transfer_id != 0
                        && seen.insert(e.file_transfer_id)
                })
            }
            FolderBody::Accepted(acc) => {
                !acc.next_attempts.is_empty()
                    && acc.next_attempts.len() <= MAX_FOLDER_ENTRIES
                    && acc.next_attempts.iter().all(|&a| a >= 1)
            }
            FolderBody::Rejected(code) | FolderBody::Cancel(code) => {
                ErrorCode::try_from(*code).is_ok()
            }
            FolderBody::Pending(()) | FolderBody::Complete(()) | FolderBody::Done(()) => true,
        };
        if !valid {
            return Err(ErrorCode::InvalidFrame);
        }
        Ok(())
    }

    pub fn encode_body(&self) -> Result<Bytes, ErrorCode> {
        self.validate()?;
        let len = self.encoded_len();
        if len == 0 || len > MAX_FOLDER_FRAME_LEN {
            return Err(ErrorCode::InvalidLength);
        }
        let mut out = Vec::with_capacity(len);
        self.encode(&mut out).map_err(|_| ErrorCode::InvalidFrame)?;
        Ok(Bytes::from(out))
    }

    pub fn encode_prefixed(&self) -> Result<Bytes, ErrorCode> {
        let body = self.encode_body()?;
        let mut out = Vec::with_capacity(4 + body.len());
        out.extend_from_slice(&(body.len() as u32).to_be_bytes());
        out.extend_from_slice(&body);
        Ok(Bytes::from(out))
    }

    /// Decode one unprefixed `FolderFrame`, rejecting unknown tags and non-canonical encodings.
    pub fn decode_body(frame: Bytes) -> Result<Self, ErrorCode> {
        if frame.is_empty() {
            return Err(ErrorCode::InvalidFrame);
        }
        if frame.len() > MAX_FOLDER_FRAME_LEN {
            return Err(ErrorCode::InvalidLength);
        }
        let decoded = Self::decode(frame.as_ref()).map_err(|_| ErrorCode::InvalidFrame)?;
        if decoded.encode_to_vec() != frame.as_ref() {
            return Err(ErrorCode::InvalidFrame);
        }
        decoded.validate()?;
        Ok(decoded)
    }
}

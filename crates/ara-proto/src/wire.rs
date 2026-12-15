use bytes::{Buf, BufMut};

use crate::{ErrorCode, FlowId, TrafficClass, VERSION};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OverlayHeader {
    pub class: TrafficClass,
    pub fragmented: bool,
    /// Includes the fragment extension, if present.
    pub body_len: u16,
    pub flow_id: FlowId,
    pub sequence: u64,
}

impl OverlayHeader {
    pub const LEN: usize = 16;

    fn validate(&self) -> Result<(), ErrorCode> {
        if self.body_len == 0 || (self.fragmented && self.body_len as usize <= FragmentHeader::LEN)
        {
            return Err(ErrorCode::InvalidLength);
        }
        Ok(())
    }

    pub fn encode(&self) -> Result<[u8; Self::LEN], ErrorCode> {
        self.validate()?;
        let mut out = [0; Self::LEN];
        let mut buf = &mut out[..];
        buf.put_u8(VERSION);
        buf.put_u8((u8::from(self.fragmented) << 7) | self.class as u8);
        buf.put_u16(self.body_len);
        buf.put_u32(self.flow_id.0);
        buf.put_u64(self.sequence);
        Ok(out)
    }

    pub fn decode(mut buf: &[u8]) -> Result<Self, ErrorCode> {
        if buf.len() != Self::LEN {
            return Err(ErrorCode::InvalidLength);
        }
        if buf.get_u8() != VERSION {
            return Err(ErrorCode::UnsupportedVersion);
        }
        let flags = buf.get_u8();
        let header = Self {
            class: TrafficClass::try_from(i32::from(flags & 0x7f))
                .map_err(|_| ErrorCode::InvalidFrame)?,
            fragmented: flags & 0x80 != 0,
            body_len: buf.get_u16(),
            flow_id: FlowId(buf.get_u32()),
            sequence: buf.get_u64(),
        };
        header.validate()?;
        Ok(header)
    }

    pub fn decode_packet(
        packet: &[u8],
    ) -> Result<(Self, Option<FragmentHeader>, &[u8]), ErrorCode> {
        let (head, body) = packet
            .split_at_checked(Self::LEN)
            .ok_or(ErrorCode::InvalidLength)?;
        let header = Self::decode(head)?;
        if body.len() != usize::from(header.body_len) {
            return Err(ErrorCode::InvalidLength);
        }
        if !header.fragmented {
            return Ok((header, None, body));
        }
        let (extension, payload) = body.split_at(FragmentHeader::LEN);
        let fragment = FragmentHeader::decode(extension)?;
        if payload.len() != usize::from(fragment.len) {
            return Err(ErrorCode::InvalidLength);
        }
        Ok((header, Some(fragment), payload))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FragmentHeader {
    pub total_len: u16,
    pub offset: u16,
    pub len: u16,
    pub index: u8,
    pub count: u8,
}

impl FragmentHeader {
    pub const LEN: usize = 8;

    fn validate(&self) -> Result<(), ErrorCode> {
        if !(2..=4).contains(&self.count) || self.index >= self.count || self.len == 0 {
            return Err(ErrorCode::InvalidFrame);
        }
        let end = self
            .offset
            .checked_add(self.len)
            .ok_or(ErrorCode::InvalidLength)?;
        let remaining = self
            .total_len
            .checked_sub(end)
            .ok_or(ErrorCode::InvalidLength)?;
        let following = self.count - self.index - 1;
        if (self.index == 0 && self.offset != 0)
            || self.offset < u16::from(self.index)
            || (following == 0 && remaining != 0)
            || remaining < u16::from(following)
        {
            return Err(ErrorCode::InvalidFrame);
        }
        Ok(())
    }

    pub fn encode(&self) -> Result<[u8; Self::LEN], ErrorCode> {
        self.validate()?;
        let mut out = [0; Self::LEN];
        let mut buf = &mut out[..];
        buf.put_u16(self.total_len);
        buf.put_u16(self.offset);
        buf.put_u16(self.len);
        buf.put_u8(self.index);
        buf.put_u8(self.count);
        Ok(out)
    }

    pub fn decode(mut buf: &[u8]) -> Result<Self, ErrorCode> {
        if buf.len() != Self::LEN {
            return Err(ErrorCode::InvalidLength);
        }
        let header = Self {
            total_len: buf.get_u16(),
            offset: buf.get_u16(),
            len: buf.get_u16(),
            index: buf.get_u8(),
            count: buf.get_u8(),
        };
        header.validate()?;
        Ok(header)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RelayHeader {
    pub route_handle: u64,
    pub counter: u32,
    pub auth_tag: [u8; 16],
}

impl RelayHeader {
    pub const LEN: usize = 28;

    pub fn prefix(&self) -> [u8; 12] {
        let mut out = [0; 12];
        let mut buf = &mut out[..];
        buf.put_u64(self.route_handle);
        buf.put_u32(self.counter);
        out
    }

    pub fn encode(&self) -> [u8; Self::LEN] {
        let mut out = [0; Self::LEN];
        out[..12].copy_from_slice(&self.prefix());
        out[12..].copy_from_slice(&self.auth_tag);
        out
    }

    pub fn decode(mut buf: &[u8]) -> Result<Self, ErrorCode> {
        if buf.len() != Self::LEN {
            return Err(ErrorCode::InvalidLength);
        }
        let route_handle = buf.get_u64();
        let counter = buf.get_u32();
        let mut auth_tag = [0; 16];
        buf.copy_to_slice(&mut auth_tag);
        Ok(Self {
            route_handle,
            counter,
            auth_tag,
        })
    }
}

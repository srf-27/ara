//! Production overlay fragmentation, scoped reassembly, and 256-bit sliding replay window.
//! Bounds: 64 entries / 256 KiB per peer, 16 MiB global, 500 ms TTL.

use crate::scheduler::{MemoryPool, MemoryReservation, SharedMemoryBudget};
use ara_proto::{ErrorCode, FlowId, FragmentHeader, IpPacket, OverlayHeader, PeerId, TrafficClass};
use bytes::Bytes;
use std::{
    collections::HashMap,
    time::{Duration, Instant},
};

pub const REASSEMBLY_PEER_MAX_ENTRIES: usize = 64;
pub const REASSEMBLY_PEER_MAX_BYTES: usize = 256 * 1024;
pub const REASSEMBLY_GLOBAL_MAX_BYTES: usize = 16 * 1024 * 1024;
pub const REASSEMBLY_TTL: Duration = Duration::from_millis(500);
pub const MAX_FRAGMENTS: usize = 4;
pub const REASSEMBLY_ENTRY_OVERHEAD_BYTES: usize =
    std::mem::size_of::<ReassemblyScope>() + std::mem::size_of::<Partial>() + 32;

/// Encode an IP packet into 1 unfragmented or 2..=4 fragmented Overlay frames for `datagram_cap`.
pub fn encode_overlay(
    ip: &IpPacket,
    sequence: u64,
    datagram_cap: usize,
) -> Result<Vec<Bytes>, ErrorCode> {
    let data = &ip.payload;
    if data.is_empty() || data.len() > u16::MAX as usize {
        return Err(ErrorCode::InvalidLength);
    }
    let fragmented = OverlayHeader::LEN.saturating_add(data.len()) > datagram_cap;
    let extra = if fragmented { FragmentHeader::LEN } else { 0 };
    let step = datagram_cap
        .checked_sub(OverlayHeader::LEN + extra)
        .filter(|&s| s > 0)
        .ok_or(ErrorCode::InvalidLength)?;
    let count = data.len().div_ceil(step);
    if count > MAX_FRAGMENTS {
        return Err(ErrorCode::InvalidLength);
    }
    let mut frames = Vec::with_capacity(count);
    for (i, body) in data.chunks(step).enumerate() {
        let body_len = u16::try_from(extra + body.len()).map_err(|_| ErrorCode::InvalidLength)?;
        let header = OverlayHeader {
            class: ip.class,
            fragmented,
            body_len,
            flow_id: ip.flow_id,
            sequence,
        };
        let mut out = Vec::with_capacity(OverlayHeader::LEN + extra + body.len());
        out.extend_from_slice(&header.encode()?);
        if fragmented {
            let fragment = FragmentHeader {
                total_len: data.len() as u16,
                offset: (i * step) as u16,
                len: body.len() as u16,
                index: i as u8,
                count: count as u8,
            };
            out.extend_from_slice(&fragment.encode()?);
        }
        out.extend_from_slice(body);
        frames.push(out.into());
    }
    Ok(frames)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ReassemblyScope {
    pub network_id: [u8; 16],
    pub peer_id: PeerId,
    pub generation: u64,
    pub flow_id: FlowId,
    pub sequence: u64,
}

struct Partial {
    start: Instant,
    class: TrafficClass,
    count: u8,
    ranges: [Option<(usize, usize)>; MAX_FRAGMENTS],
    data: Vec<u8>,
}

impl Partial {
    // Floor charges 256 B so tiny fragments cannot bypass byte budgets across peers.
    fn charge(len: usize) -> usize {
        len.max(256)
    }

    fn filled_slots(&self) -> u64 {
        self.ranges.iter().flatten().count() as u64
    }

    fn insert(
        &mut self,
        h: OverlayHeader,
        f: FragmentHeader,
        bytes: &[u8],
    ) -> Result<bool, ErrorCode> {
        if self.count != f.count
            || self.data.len() != usize::from(f.total_len)
            || self.class != h.class
        {
            return Err(ErrorCode::InvalidFrame);
        }
        let i = usize::from(f.index);
        let lo = usize::from(f.offset);
        let hi = lo + bytes.len();
        for (j, range) in self.ranges.iter().enumerate() {
            let Some((a, b)) = *range else { continue };
            if i == j {
                return if (lo, hi) == (a, b) && &self.data[lo..hi] == bytes {
                    Ok(false)
                } else {
                    Err(ErrorCode::InvalidFrame)
                };
            }
            if (j < i && b > lo)
                || (j > i && hi > a)
                || (j + 1 == i && b != lo)
                || (i + 1 == j && hi != a)
            {
                return Err(ErrorCode::InvalidFrame);
            }
        }
        self.data[lo..hi].copy_from_slice(bytes);
        self.ranges[i] = Some((lo, hi));
        Ok(self.ranges[..usize::from(self.count)]
            .iter()
            .all(Option::is_some))
    }
}

/// Scoped fragment reassembly table with strict pre-allocation caps and first-arrival TTL.
#[derive(Default)]
pub struct ReassemblyTable {
    partial: HashMap<ReassemblyScope, Partial>,
    by_peer: HashMap<PeerId, (usize, usize)>,
    reserved: usize,
    expired_frames: u64,
    oldest_hint: Option<Instant>,
    budget: Option<SharedMemoryBudget>,
    reservations: HashMap<ReassemblyScope, MemoryReservation>,
}

impl Drop for ReassemblyTable {
    fn drop(&mut self) {
        if let Some(budget) = &self.budget {
            for (_, res) in self.reservations.drain() {
                let _ = budget.release(res);
            }
        }
    }
}

impl ReassemblyTable {
    pub fn with_shared_budget(budget: SharedMemoryBudget) -> Self {
        let mut table = Self::default();
        table.budget = Some(budget);
        table
    }
    pub fn reserved_bytes(&self) -> usize {
        self.reserved
    }

    pub fn overhead_bytes(&self) -> usize {
        self.partial
            .len()
            .saturating_mul(REASSEMBLY_ENTRY_OVERHEAD_BYTES)
    }

    pub fn total_memory_bytes(&self) -> usize {
        self.reserved.saturating_add(self.overhead_bytes())
    }

    pub fn pending_entries(&self) -> usize {
        self.partial.len()
    }

    pub fn expired_frames(&self) -> u64 {
        self.expired_frames
    }

    pub fn next_expiry(&self) -> Option<Instant> {
        self.oldest_hint.map(|t| t + REASSEMBLY_TTL)
    }

    pub fn is_empty(&self) -> bool {
        self.reserved == 0
            && self.partial.is_empty()
            && self.by_peer.is_empty()
            && self.oldest_hint.is_none()
    }

    fn dec_peer(by_peer: &mut HashMap<PeerId, (usize, usize)>, peer_id: PeerId, charge: usize) {
        if let Some(entry) = by_peer.get_mut(&peer_id) {
            entry.0 -= 1;
            entry.1 -= charge;
            if *entry == (0, 0) {
                by_peer.remove(&peer_id);
            }
        }
    }

    fn recompute_oldest_hint(&mut self) {
        self.oldest_hint = self.partial.values().map(|p| p.start).min();
    }

    fn remove_partial(&mut self, scope: &ReassemblyScope) -> Partial {
        let removed = self.partial.remove(scope).unwrap();
        let charge = Partial::charge(removed.data.len());
        self.reserved -= charge;
        Self::dec_peer(&mut self.by_peer, scope.peer_id, charge);
        if let Some(budget) = &self.budget
            && let Some(res) = self.reservations.remove(scope)
        {
            let _ = budget.release(res);
        }
        if self.partial.is_empty() {
            self.oldest_hint = None;
        } else if self.oldest_hint == Some(removed.start) {
            self.recompute_oldest_hint();
        }
        removed
    }

    pub fn expire(&mut self, now: Instant) {
        if self
            .oldest_hint
            .is_none_or(|t| now.saturating_duration_since(t) < REASSEMBLY_TTL)
        {
            return;
        }
        self.oldest_hint = None;
        let budget = self.budget.as_ref();
        let reservations = &mut self.reservations;
        self.partial.retain(|scope, p| {
            if now.saturating_duration_since(p.start) < REASSEMBLY_TTL {
                self.oldest_hint = Some(self.oldest_hint.unwrap_or(p.start).min(p.start));
                return true;
            }
            let charge = Partial::charge(p.data.len());
            self.expired_frames = self.expired_frames.saturating_add(p.filled_slots());
            self.reserved -= charge;
            Self::dec_peer(&mut self.by_peer, scope.peer_id, charge);
            if let Some(b) = budget
                && let Some(res) = reservations.remove(scope)
            {
                let _ = b.release(res);
            }
            false
        });
    }

    pub fn evict_peer(&mut self, network_id: [u8; 16], peer_id: PeerId) -> usize {
        let mut removed = 0usize;
        let budget = self.budget.as_ref();
        let reservations = &mut self.reservations;
        self.partial.retain(|scope, p| {
            if scope.network_id == network_id && scope.peer_id == peer_id {
                let charge = Partial::charge(p.data.len());
                self.reserved -= charge;
                Self::dec_peer(&mut self.by_peer, scope.peer_id, charge);
                if let Some(b) = budget
                    && let Some(res) = reservations.remove(scope)
                {
                    let _ = b.release(res);
                }
                removed += 1;
                false
            } else {
                true
            }
        });
        if removed > 0 {
            self.recompute_oldest_hint();
        }
        removed
    }

    pub fn evict_generation(
        &mut self,
        network_id: [u8; 16],
        peer_id: PeerId,
        generation: u64,
    ) -> usize {
        let mut removed = 0usize;
        let budget = self.budget.as_ref();
        let reservations = &mut self.reservations;
        self.partial.retain(|scope, p| {
            if scope.network_id == network_id
                && scope.peer_id == peer_id
                && scope.generation == generation
            {
                let charge = Partial::charge(p.data.len());
                self.reserved -= charge;
                Self::dec_peer(&mut self.by_peer, scope.peer_id, charge);
                if let Some(b) = budget
                    && let Some(res) = reservations.remove(scope)
                {
                    let _ = b.release(res);
                }
                removed += 1;
                false
            } else {
                true
            }
        });
        if removed > 0 {
            self.recompute_oldest_hint();
        }
        removed
    }

    pub fn receive(
        &mut self,
        network_id: [u8; 16],
        peer_id: PeerId,
        generation: u64,
        wire: Bytes,
        now: Instant,
    ) -> Result<Option<(OverlayHeader, Bytes)>, ErrorCode> {
        self.expire(now);
        let (h, frag, bytes) = OverlayHeader::decode_packet(&wire)?;
        let Some(f) = frag else {
            return Ok(Some((h, wire.slice(OverlayHeader::LEN..))));
        };
        let scope = ReassemblyScope {
            network_id,
            peer_id,
            generation,
            flow_id: h.flow_id,
            sequence: h.sequence,
        };
        if !self.partial.contains_key(&scope) {
            let len = usize::from(f.total_len);
            let charge = Partial::charge(len);
            // Count per peer_id in O(1) across all generations/networks so rotation cannot bypass caps.
            let (peer_entries, peer_bytes) = self.by_peer.get(&peer_id).copied().unwrap_or((0, 0));
            if peer_entries >= REASSEMBLY_PEER_MAX_ENTRIES
                || peer_bytes + charge > REASSEMBLY_PEER_MAX_BYTES
                || self.reserved + charge > REASSEMBLY_GLOBAL_MAX_BYTES
            {
                return Err(ErrorCode::Busy);
            }
            if let Some(budget) = &self.budget {
                let res = budget.reserve(MemoryPool::Reassembly, charge)?;
                self.reservations.insert(scope, res);
            }
            self.partial.insert(
                scope,
                Partial {
                    start: now,
                    class: h.class,
                    count: f.count,
                    ranges: [None; MAX_FRAGMENTS],
                    data: vec![0; len],
                },
            );
            let entry = self.by_peer.entry(peer_id).or_default();
            entry.0 += 1;
            entry.1 += charge;
            self.reserved += charge;
            self.oldest_hint = Some(self.oldest_hint.unwrap_or(now).min(now));
        }
        let complete = match self.partial.get_mut(&scope).unwrap().insert(h, f, bytes) {
            Ok(complete) => complete,
            Err(err) => {
                self.remove_partial(&scope);
                return Err(err);
            }
        };
        if !complete {
            return Ok(None);
        }
        let data = self.remove_partial(&scope).data;
        Ok(Some((h, data.into())))
    }
}

/// 256-bit sliding replay/deduplication window shared across session paths.
#[derive(Debug, Default, Clone)]
pub struct SequenceWindow {
    high: Option<u64>,
    // Bit n records the sequence n behind `high`, youngest word first.
    bits: [u64; 4],
}

impl SequenceWindow {
    pub fn highest(&self) -> Option<u64> {
        self.high
    }

    pub fn accept(&mut self, n: u64) -> bool {
        match self.high {
            Some(hi) if n <= hi => {
                let offset = hi - n;
                if offset >= 256 {
                    return false;
                }
                let word = &mut self.bits[(offset / 64) as usize];
                let mask = 1 << (offset % 64);
                if *word & mask != 0 {
                    return false;
                }
                *word |= mask;
            }
            Some(hi) => {
                let delta = n - hi;
                if delta >= 256 {
                    self.bits = [0; 4];
                } else {
                    let words = (delta / 64) as usize;
                    let shift = delta % 64;
                    for i in (0..self.bits.len()).rev() {
                        self.bits[i] = match i.checked_sub(words) {
                            Some(j) => {
                                let upper = self.bits[j] << shift;
                                let carry = if shift != 0 && j > 0 {
                                    self.bits[j - 1] >> (64 - shift)
                                } else {
                                    0
                                };
                                upper | carry
                            }
                            None => 0,
                        };
                    }
                }
                self.bits[0] |= 1;
                self.high = Some(n);
            }
            None => {
                self.bits[0] = 1;
                self.high = Some(n);
            }
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_pkt(len: usize) -> IpPacket {
        IpPacket {
            flow_id: FlowId(7),
            class: TrafficClass::Realtime,
            payload: Bytes::from(vec![0x5a; len]),
        }
    }

    #[test]
    fn encode_overlay_boundaries_and_rejections() {
        assert_eq!(
            encode_overlay(&mk_pkt(0), 1, 1200),
            Err(ErrorCode::InvalidLength)
        );
        assert_eq!(
            encode_overlay(&mk_pkt(u16::MAX as usize + 1), 1, 1200),
            Err(ErrorCode::InvalidLength)
        );
        assert_eq!(
            encode_overlay(&mk_pkt(10), 1, OverlayHeader::LEN + FragmentHeader::LEN),
            Err(ErrorCode::InvalidLength)
        );
        // Unfragmented fits exactly at OverlayHeader::LEN + len.
        let one = encode_overlay(&mk_pkt(100), 1, 116).unwrap();
        assert_eq!(one.len(), 1);
        // 4 fragments succeed; 5 fragments fail.
        let cap = OverlayHeader::LEN + FragmentHeader::LEN + 10;
        let four = encode_overlay(&mk_pkt(40), 2, cap).unwrap();
        assert_eq!(four.len(), 4);
        assert_eq!(
            encode_overlay(&mk_pkt(41), 3, cap),
            Err(ErrorCode::InvalidLength)
        );
    }

    #[test]
    fn scoped_reassembly_isolates_network_peer_generation_and_reclaims() {
        let now = Instant::now();
        let mut table = ReassemblyTable::default();
        let net_a = [1u8; 16];
        let net_b = [2u8; 16];
        let peer_a = PeerId([3u8; 32]);
        let peer_b = PeerId([4u8; 32]);
        let pkt = mk_pkt(1280);
        let frags = encode_overlay(&pkt, 9, 1140).unwrap();
        assert_eq!(frags.len(), 2);

        // First fragment in gen 1 must not combine with second fragment in gen 2 or net_b or peer_b.
        assert_eq!(
            table.receive(net_a, peer_a, 1, frags[0].clone(), now),
            Ok(None)
        );
        assert_eq!(
            table.receive(net_a, peer_a, 2, frags[1].clone(), now),
            Ok(None)
        );
        assert_eq!(
            table.receive(net_b, peer_a, 1, frags[1].clone(), now),
            Ok(None)
        );
        assert_eq!(
            table.receive(net_a, peer_b, 1, frags[1].clone(), now),
            Ok(None)
        );
        assert_eq!(table.pending_entries(), 4);

        // Duplicate first fragment does not renew TTL or error.
        assert_eq!(
            table.receive(
                net_a,
                peer_a,
                1,
                frags[0].clone(),
                now + Duration::from_millis(499)
            ),
            Ok(None)
        );
        // Completing gen 1 delivers exact payload once.
        let done = table
            .receive(
                net_a,
                peer_a,
                1,
                frags[1].clone(),
                now + Duration::from_millis(10),
            )
            .unwrap()
            .unwrap();
        assert_eq!(done.0.sequence, 9);
        assert_eq!(done.1, pkt.payload);
        assert_eq!(table.pending_entries(), 3);

        // Explicit eviction reclaims exact reserved bytes and keeps unrelated scopes.
        assert_eq!(table.evict_generation(net_a, peer_a, 2), 1);
        assert_eq!(table.pending_entries(), 2);
        assert_eq!(table.evict_peer(net_b, peer_a), 1);
        assert_eq!(table.pending_entries(), 1);
        table.expire(now + REASSEMBLY_TTL);
        assert!(table.is_empty());
        assert_eq!(table.expired_frames(), 1);
    }

    #[test]
    fn enforces_peer_and_global_caps_before_allocation_and_rejects_conflicts() {
        let now = Instant::now();
        let mut table = ReassemblyTable::default();
        let net = [9u8; 16];
        let peer = PeerId([8u8; 32]);
        let mut bad = Vec::new();
        bad.extend(
            OverlayHeader {
                class: TrafficClass::Realtime,
                fragmented: true,
                body_len: 9,
                flow_id: FlowId(1),
                sequence: 1,
            }
            .encode()
            .unwrap(),
        );
        bad.extend(
            FragmentHeader {
                total_len: 10,
                offset: 0,
                len: 1,
                index: 0,
                count: 2,
            }
            .encode()
            .unwrap(),
        );
        bad.push(0xaa);
        assert_eq!(
            table.receive(net, peer, 1, Bytes::from(bad.clone()), now),
            Ok(None)
        );
        // Conflicting byte in duplicate index 0 rejected and reclaimed immediately.
        let mut conflict = bad.clone();
        *conflict.last_mut().unwrap() = 0xbb;
        assert_eq!(
            table.receive(net, peer, 1, Bytes::from(conflict), now),
            Err(ErrorCode::InvalidFrame)
        );
        assert!(table.is_empty());

        // Rotating generation cannot bypass the 64-entry per-peer cap.
        for g in 0..REASSEMBLY_PEER_MAX_ENTRIES as u64 {
            assert_eq!(
                table.receive(net, peer, g, Bytes::from(bad.clone()), now),
                Ok(None)
            );
        }
        assert_eq!(
            table.receive(net, peer, 999, Bytes::from(bad), now),
            Err(ErrorCode::Busy)
        );
    }

    #[test]
    fn reassembles_three_fragments_tail_first_and_enforces_peer_byte_cap_and_expiry_hint() {
        let now = Instant::now();
        let mut table = ReassemblyTable::default();
        let net = [1u8; 16];
        let peer = PeerId([2u8; 32]);
        let mut payload = vec![0u8; 30];
        for (i, b) in payload.iter_mut().enumerate() {
            *b = i as u8;
        }
        let pkt = IpPacket {
            flow_id: FlowId(3),
            class: TrafficClass::Interactive,
            payload: Bytes::from(payload.clone()),
        };
        let cap = OverlayHeader::LEN + FragmentHeader::LEN + 10;
        let frags = encode_overlay(&pkt, 42, cap).unwrap();
        assert_eq!(frags.len(), 3);

        assert_eq!(table.receive(net, peer, 1, frags[2].clone(), now), Ok(None));
        assert_eq!(
            table.receive(
                net,
                peer,
                1,
                frags[0].clone(),
                now + Duration::from_millis(5)
            ),
            Ok(None)
        );
        let done = table
            .receive(
                net,
                peer,
                1,
                frags[1].clone(),
                now + Duration::from_millis(10),
            )
            .unwrap()
            .unwrap();
        assert_eq!(done.1.as_ref(), payload.as_slice());
        assert!(table.is_empty());

        // Mismatched total_len reclaims the pending entry immediately.
        assert_eq!(table.receive(net, peer, 1, frags[0].clone(), now), Ok(None));
        let mut bad_total = frags[1].to_vec();
        bad_total[OverlayHeader::LEN..OverlayHeader::LEN + 2].copy_from_slice(&31u16.to_be_bytes());
        assert_eq!(
            table.receive(net, peer, 1, Bytes::from(bad_total), now),
            Err(ErrorCode::InvalidFrame)
        );
        assert!(table.is_empty());

        // Mismatched class reclaims immediately.
        assert_eq!(table.receive(net, peer, 1, frags[0].clone(), now), Ok(None));
        let mut bad_class = frags[1].to_vec();
        bad_class[1] = 0x80 | (TrafficClass::Bulk as u8);
        assert_eq!(
            table.receive(net, peer, 1, Bytes::from(bad_class), now),
            Err(ErrorCode::InvalidFrame)
        );
        assert!(table.is_empty());

        // Evicting the oldest entry advances next_expiry immediately.
        let t1 = now + Duration::from_millis(50);
        assert_eq!(table.receive(net, peer, 1, frags[0].clone(), now), Ok(None));
        assert_eq!(table.receive(net, peer, 2, frags[0].clone(), t1), Ok(None));
        assert_eq!(table.next_expiry(), Some(now + REASSEMBLY_TTL));
        assert_eq!(table.evict_generation(net, peer, 1), 1);
        assert_eq!(table.next_expiry(), Some(t1 + REASSEMBLY_TTL));
        assert_eq!(table.evict_peer(net, peer), 1);
        assert!(table.is_empty());

        // Per-peer 256 KiB byte cap rejects before allocation (4 * 65535 = 262140 <= 262144).
        let big_pkt = mk_pkt(u16::MAX as usize);
        let big_frags = encode_overlay(&big_pkt, 1, 20_000).unwrap();
        assert_eq!(big_frags.len(), 4);
        for g in 0..4u64 {
            assert_eq!(
                table.receive(net, peer, g, big_frags[0].clone(), now),
                Ok(None)
            );
        }
        assert_eq!(table.reserved_bytes(), 4 * (u16::MAX as usize));
        assert_eq!(
            table.receive(net, peer, 4, frags[0].clone(), now),
            Err(ErrorCode::Busy)
        );
        assert_eq!(table.pending_entries(), 4);
        assert!(table.total_memory_bytes() > table.reserved_bytes());
    }

    #[test]
    fn enforces_global_16mib_cap_and_reclaims_gap_and_overlap() {
        let now = Instant::now();
        let mut table = ReassemblyTable::default();
        let net = [1u8; 16];
        // Test gap/overlap rejection reclaims immediately.
        let pkt = mk_pkt(30);
        let frags = encode_overlay(&pkt, 1, OverlayHeader::LEN + FragmentHeader::LEN + 10).unwrap();
        assert_eq!(
            table.receive(net, PeerId([1; 32]), 1, frags[0].clone(), now),
            Ok(None)
        );
        // Gap: index 1 starts at offset 11 (leaves byte 10 missing after index 0 [0..10)).
        let mut gap = frags[1][..OverlayHeader::LEN + FragmentHeader::LEN + 9].to_vec();
        gap[2..4].copy_from_slice(&((FragmentHeader::LEN + 9) as u16).to_be_bytes());
        gap[OverlayHeader::LEN + 2..OverlayHeader::LEN + 4].copy_from_slice(&11u16.to_be_bytes());
        gap[OverlayHeader::LEN + 4..OverlayHeader::LEN + 6].copy_from_slice(&9u16.to_be_bytes());
        assert_eq!(
            table.receive(net, PeerId([1; 32]), 1, Bytes::from(gap), now),
            Err(ErrorCode::InvalidFrame)
        );
        assert!(table.is_empty());

        // Overlap: index 1 overlaps index 0 (offset 9, len 10 vs [0..10)).
        assert_eq!(
            table.receive(net, PeerId([1; 32]), 1, frags[0].clone(), now),
            Ok(None)
        );
        let mut overlap = frags[1].to_vec();
        overlap[OverlayHeader::LEN + 2..OverlayHeader::LEN + 4]
            .copy_from_slice(&9u16.to_be_bytes());
        assert_eq!(
            table.receive(net, PeerId([1; 32]), 1, Bytes::from(overlap), now),
            Err(ErrorCode::InvalidFrame)
        );
        assert!(table.is_empty());

        // Global 16 MiB cap: 64 peers * 4 * 65535 = 16_776_960 B (fits), next 4096 B fails Busy.
        let big = mk_pkt(u16::MAX as usize);
        let big_f = encode_overlay(&big, 1, 20_000).unwrap();
        for p in 0..64u8 {
            for g in 0..4u64 {
                assert_eq!(
                    table.receive(net, PeerId([p; 32]), g, big_f[0].clone(), now),
                    Ok(None)
                );
            }
        }
        assert_eq!(table.reserved_bytes(), 64 * 4 * (u16::MAX as usize));
        let small = mk_pkt(4096);
        let small_f = encode_overlay(&small, 1, 2000).unwrap();
        assert_eq!(
            table.receive(net, PeerId([99; 32]), 1, small_f[0].clone(), now),
            Err(ErrorCode::Busy)
        );
        table.expire(now + REASSEMBLY_TTL);
        assert!(table.is_empty());
    }
}

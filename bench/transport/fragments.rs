//! Fixed-scope E5-MTU experiment. Deadlines use first arrival, never last activity.
use ara_proto::{ErrorCode, FlowId, FragmentHeader, IpPacket, OverlayHeader, PeerId, TrafficClass};
use bytes::Bytes;
use std::{
    collections::HashMap,
    time::{Duration, Instant},
};

const PEER_COUNT: usize = 64;
const PEER_BYTES: usize = 256 * 1024;
const TOTAL: usize = 16 * 1024 * 1024;
const TTL: Duration = Duration::from_millis(500);

pub fn encode(ip: &IpPacket, sequence: u64, cap: usize) -> Vec<Bytes> {
    let data = &ip.payload;
    let fragmented = OverlayHeader::LEN + data.len() > cap;
    let extra = if fragmented { FragmentHeader::LEN } else { 0 };
    let step = cap.checked_sub(OverlayHeader::LEN + extra).unwrap();
    let count = data.len().div_ceil(step);
    assert!((1..=4).contains(&count));
    data.chunks(step)
        .enumerate()
        .map(|(i, body)| {
            let header = OverlayHeader {
                class: ip.class,
                fragmented,
                body_len: (extra + body.len()).try_into().unwrap(),
                flow_id: ip.flow_id,
                sequence,
            };
            let mut out = Vec::with_capacity(OverlayHeader::LEN + extra + body.len());
            out.extend(header.encode().unwrap());
            if fragmented {
                let fragment = FragmentHeader {
                    total_len: data.len().try_into().unwrap(),
                    offset: (i * step).try_into().unwrap(),
                    len: body.len().try_into().unwrap(),
                    index: i as u8,
                    count: count as u8,
                };
                out.extend(fragment.encode().unwrap());
            }
            out.extend_from_slice(body);
            out.into()
        })
        .collect()
}

struct Partial {
    start: Instant,
    class: TrafficClass,
    count: u8,
    ranges: [Option<(usize, usize)>; 4],
    data: Vec<u8>,
}

impl Partial {
    // A floor also bounds the number of tiny outstanding entries across peers.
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

#[derive(Default)]
pub struct Table {
    partial: HashMap<(PeerId, FlowId, u64), Partial>,
    reserved: usize,
    pub(crate) expired_frames: u64,
    // Completing the oldest entry can leave an early hint, never a late one.
    oldest_hint: Option<Instant>,
}

impl Table {
    pub fn expire(&mut self, now: Instant) {
        if self.oldest_hint.is_none_or(|t| now.duration_since(t) < TTL) {
            return;
        }
        self.oldest_hint = None;
        self.partial.retain(|_, p| {
            if now.duration_since(p.start) < TTL {
                self.oldest_hint = Some(self.oldest_hint.unwrap_or(p.start).min(p.start));
                return true;
            }
            self.expired_frames += p.filled_slots();
            self.reserved -= Partial::charge(p.data.len());
            false
        });
    }

    pub(crate) fn pending_frames(&self) -> u64 {
        self.partial.values().map(Partial::filled_slots).sum()
    }

    pub(crate) async fn expire_when_idle(&mut self) {
        while let Some(start) = self.oldest_hint {
            tokio::time::sleep_until((start + TTL).into()).await;
            self.expire(Instant::now());
        }
    }

    pub fn receive(
        &mut self,
        peer: PeerId,
        wire: Bytes,
        now: Instant,
    ) -> Result<Option<(u64, Bytes)>, ErrorCode> {
        self.expire(now);
        let (h, frag, bytes) = OverlayHeader::decode_packet(&wire)?;
        let Some(f) = frag else {
            return Ok(Some((h.sequence, wire.slice(OverlayHeader::LEN..))));
        };
        let key = (peer, h.flow_id, h.sequence);
        if !self.partial.contains_key(&key) {
            let len = usize::from(f.total_len);
            let charge = Partial::charge(len);
            let mut count = 0;
            let mut used = 0;
            for ((id, _, _), p) in &self.partial {
                if *id == peer {
                    count += 1;
                    used += Partial::charge(p.data.len());
                }
            }
            if count >= PEER_COUNT || used + charge > PEER_BYTES || self.reserved + charge > TOTAL {
                return Err(ErrorCode::Busy);
            }
            self.partial.insert(
                key,
                Partial {
                    start: now,
                    class: h.class,
                    count: f.count,
                    ranges: [None; 4],
                    data: vec![0; len],
                },
            );
            self.reserved += charge;
            self.oldest_hint = Some(self.oldest_hint.unwrap_or(now).min(now));
        }
        if !self.partial.get_mut(&key).unwrap().insert(h, f, bytes)? {
            return Ok(None);
        }
        let data = self.partial.remove(&key).unwrap().data;
        self.reserved -= Partial::charge(data.len());
        if self.partial.is_empty() {
            self.oldest_hint = None;
        }
        Ok(Some((h.sequence, data.into())))
    }
    pub fn empty(&self) -> bool {
        self.reserved == 0 && self.partial.is_empty() && self.oldest_hint.is_none()
    }
}

fn fragment(sequence: u64, total_len: u16, index: u8, offset: u16, len: u16) -> Bytes {
    let mut out = Vec::new();
    out.extend(
        OverlayHeader {
            class: TrafficClass::Realtime,
            fragmented: true,
            body_len: len + 8,
            flow_id: FlowId(3),
            sequence,
        }
        .encode()
        .unwrap(),
    );
    out.extend(
        FragmentHeader {
            total_len,
            offset,
            len,
            index,
            count: 2,
        }
        .encode()
        .unwrap(),
    );
    out.resize(out.len() + usize::from(len), index);
    out.into()
}

#[test]
fn out_of_order_duplicates_overlap_holes_and_timeout() {
    let t = Instant::now();
    let mut table = Table::default();
    let id = PeerId([1; 32]);
    let first = fragment(1, 10, 0, 0, 6);
    let last = fragment(1, 10, 1, 6, 4);
    assert_eq!(table.receive(id, last.clone(), t), Ok(None));
    assert_eq!(table.receive(id, last, t), Ok(None));
    for bad in [
        fragment(1, 10, 0, 0, 7),
        fragment(1, 10, 0, 0, 5),
        fragment(1, 11, 0, 0, 6),
    ] {
        assert_eq!(table.receive(id, bad, t), Err(ErrorCode::InvalidFrame));
    }
    assert_eq!(
        table.receive(id, first.clone(), t).unwrap().unwrap().1[..],
        [0, 0, 0, 0, 0, 0, 1, 1, 1, 1]
    );
    assert!(table.empty());
    table.receive(id, first.clone(), t).unwrap();
    table
        .receive(id, first, t + Duration::from_millis(499))
        .unwrap();
    assert!(!table.empty());
    table.expire(t + TTL);
    assert!(table.empty());
}

#[test]
fn ordinary_frames_do_not_postpone_scoped_fragment_expiry() {
    let t = Instant::now();
    let mut table = Table::default();
    let [a, b] = [1, 2].map(|n| PeerId([n; 32]));
    let first = fragment(1, 10, 0, 0, 6);
    let ack = IpPacket {
        class: TrafficClass::Bulk,
        flow_id: FlowId(3),
        payload: Bytes::from_static(b"ack"),
    };
    assert_eq!(table.receive(a, first.clone(), t), Ok(None));
    for ms in 1..=600 {
        let now = t + Duration::from_millis(ms);
        if ms == 100 {
            assert_eq!(table.receive(b, first.clone(), now), Ok(None));
        }
        if ms == 499 {
            assert_eq!(table.receive(a, first.clone(), now), Ok(None));
        }
        let wire = encode(&ack, ms + 1, 1200).pop().unwrap();
        assert_eq!(
            table.receive(a, wire, now),
            Ok(Some((ms + 1, ack.payload.clone())))
        );
        let expected = usize::from(ms < 500) + usize::from((100..600).contains(&ms));
        assert_eq!(table.partial.len(), expected, "t={ms}ms");
        if ms == 500 {
            assert!(table.partial.contains_key(&(b, FlowId(3), 1)));
        }
        assert_eq!(table.reserved, expected * Partial::charge(10));
        assert_eq!(table.pending_frames(), expected as u64);
        assert_eq!(
            table.expired_frames,
            u64::from(ms >= 500) + u64::from(ms >= 600)
        );
    }
    assert!(table.empty());
}

#[test]
fn tail_at_deadline_cannot_complete_an_expired_prefix() {
    let t = Instant::now();
    let mut table = Table::default();
    let id = PeerId([1; 32]);
    assert_eq!(table.receive(id, fragment(1, 10, 0, 0, 6), t), Ok(None));
    // A late tail starts a separate partial; the table has no replay policy.
    assert_eq!(
        table.receive(id, fragment(1, 10, 1, 6, 4), t + TTL),
        Ok(None)
    );
    assert_eq!((table.expired_frames, table.pending_frames()), (1, 1));
    table.expire(t + TTL + TTL);
    assert!(table.empty());
    assert_eq!(table.expired_frames, 2);
}

#[test]
fn whole_packets_expire_only_due_fragments_across_flows() {
    let t = Instant::now();
    let mut table = Table::default();
    let a = PeerId([1; 32]);
    let b = PeerId([2; 32]);
    let ip = IpPacket {
        class: TrafficClass::Realtime,
        flow_id: FlowId(17),
        payload: Bytes::from_static(b"whole"),
    };
    let whole = encode(&ip, 9, 1200).pop().unwrap();
    let later = t + Duration::from_millis(100);
    let early = t - Duration::from_millis(200);
    table.receive(a, fragment(2, 10, 0, 0, 6), early).unwrap();
    table.receive(a, fragment(1, 1280, 0, 0, 1), t).unwrap();
    table.receive(b, fragment(1, 10, 0, 0, 6), later).unwrap();
    // Completing the oldest entry leaves an early hint, avoiding a rescan until due.
    assert!(
        table
            .receive(a, fragment(2, 10, 1, 6, 4), later)
            .unwrap()
            .is_some()
    );
    table
        .receive(a, whole.clone(), t + Duration::from_millis(299))
        .unwrap();
    assert_eq!(table.oldest_hint, Some(early));

    for (age_ms, reserved) in [(499, 1280 + 256), (500, 256), (600, 0)] {
        assert_eq!(
            table.receive(a, whole.clone(), t + Duration::from_millis(age_ms)),
            Ok(Some((9, ip.payload.clone())))
        );
        assert_eq!(table.reserved, reserved);
    }
    assert!(table.empty());
}

#[test]
fn reservation_limits_precede_allocation() {
    let t = Instant::now();
    let id = PeerId([0; 32]);
    let mut table = Table::default();
    for (n, len) in [(64, 1280), (8, 32768)] {
        for seq in 0..n {
            assert_eq!(table.receive(id, fragment(seq, len, 0, 0, 1), t), Ok(None));
        }
        assert_eq!(
            table.receive(id, fragment(n, len, 0, 0, 1), t),
            Err(ErrorCode::Busy)
        );
        table.expire(t + TTL);
        assert!(table.empty());
    }
    for peer in 0..64 {
        for seq in 0..8 {
            assert_eq!(
                table.receive(PeerId([peer; 32]), fragment(seq, 32768, 0, 0, 1), t),
                Ok(None)
            );
        }
    }
    assert_eq!(table.reserved, TOTAL);
    assert_eq!(
        table.receive(PeerId([65; 32]), fragment(1, 1280, 0, 0, 1), t),
        Err(ErrorCode::Busy)
    );
    table.expire(t + TTL);
    assert!(table.empty());
    println!(
        "S2-1 reassembly caps: peer_count=64 peer_bytes=262144 global=16777216 expired_at_ms=500 reserved_after={}",
        table.reserved
    );
}

#[tokio::test]
async fn idle_fragment_reclaimed_without_follow_up_traffic() {
    let mut table = Table::default();
    let t = Instant::now();
    table
        .receive(PeerId([2; 32]), fragment(1, 1280, 0, 0, 1), t - TTL / 2)
        .unwrap();
    table
        .receive(PeerId([1; 32]), fragment(1, 1280, 0, 0, 1), t)
        .unwrap();
    tokio::time::timeout(Duration::from_secs(3), table.expire_when_idle())
        .await
        .unwrap();
    assert!(table.empty() && t.elapsed() >= TTL);
    println!(
        "S2-1 idle timeout due_ms=500 observed_us={} reserved_after={}",
        t.elapsed().as_micros(),
        table.reserved
    );
}

#[test]
fn c1_byte_offset_golden_vector_and_out_of_range_nibble() {
    let mut table = Table::default();
    let now = Instant::now();
    let id = PeerId([7; 32]);
    let last = fragment(1, 1280, 1, 1024, 256);
    let start = OverlayHeader::LEN;
    assert_eq!(
        &last[start..start + FragmentHeader::LEN],
        &[5, 0, 4, 0, 1, 0, 1, 2]
    );
    // C1 uses a big-endian byte offset: 0x0400 is valid, 0xf400 exceeds this packet.
    let mut bad = last.to_vec();
    bad[start + 2] |= 0xf0;
    assert_eq!(
        table.receive(id, bad.into(), now),
        Err(ErrorCode::InvalidLength)
    );
    assert!(table.empty());
    assert_eq!(table.receive(id, last, now), Ok(None));
    let (_, packet) = table
        .receive(id, fragment(1, 1280, 0, 0, 1024), now)
        .unwrap()
        .unwrap();
    assert_eq!(packet.len(), 1280);
    assert!(table.empty());
}

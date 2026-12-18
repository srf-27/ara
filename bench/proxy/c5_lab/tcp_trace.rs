//! Constant-space inner TCP counters for the current-thread, single-arm diagnosis only.
use smoltcp::wire::{Ipv4Packet, TcpPacket, TcpSeqNumber};
use std::{cell::Cell, time::Duration};

thread_local! { static ACTIVE: Cell<bool> = const { Cell::new(false) }; }

pub(in super::super) fn diagnose<T>(run: impl FnOnce() -> T) -> T {
    struct Reset;
    impl Drop for Reset {
        fn drop(&mut self) {
            ACTIVE.set(false);
        }
    }
    assert!(!ACTIVE.replace(true));
    let _reset = Reset;
    run()
}

#[derive(Debug, Default)]
struct Acks {
    high: Option<TcpSeqNumber>,
    last_advance_ms: u64,
    equal: u64,
    behind: u64,
    sack_reports: u64,
    max_sack_ahead: u32,
}

impl Acks {
    fn observe(&mut self, pkt: &TcpPacket<&[u8]>, at: Duration) {
        if !pkt.ack() {
            return;
        }
        let ack = pkt.ack_number();
        match self.high {
            Some(prev) if ack == prev => self.equal += 1,
            Some(prev) if ack < prev => self.behind += 1,
            _ => {
                self.high = Some(ack);
                self.last_advance_ms = at.as_millis() as u64;
            }
        }
        // Only actual SACK reports, not the SYN permission or a stale range before ACK.
        let summary = pkt.options_summary().expect("local C5 TCP options");
        let mut ranges = summary.sack_ranges.into_iter().flatten().peekable();
        self.sack_reports += u64::from(ranges.peek().is_some());
        for (_, right) in ranges {
            let right = TcpSeqNumber(right as i32);
            if right > ack {
                self.max_sack_ahead = self.max_sack_ahead.max((right - ack) as u32);
            }
        }
    }
}

#[derive(Debug, Default)]
pub(super) struct Trace {
    outgoing_ack: Acks,
    incoming_ack: Acks,
    // Local egress is ordered before the lossy hop, unlike incoming packets.
    tx_high: Option<TcpSeqNumber>,
    repeated_payload_bytes: u64,
    local_port: u16,
    reported: usize,
}

impl Trace {
    pub(super) fn new(local: usize) -> Option<Self> {
        ACTIVE.get().then(|| Self {
            local_port: super::ENDS[local].1,
            ..Self::default()
        })
    }

    // Snapshots precede the first event after each mark, not exact timed ledger samples.
    fn checkpoint(&mut self, at: Duration) {
        if let Some(&mark) = [10, 25].get(self.reported)
            && at >= Duration::from_secs(mark)
        {
            self.reported += 1;
            eprintln!(
                "inner_tcp mark_s={mark} first_event_ms={} {self:?}",
                at.as_millis()
            );
        }
    }

    pub(super) fn incoming(&mut self, ip: &[u8], at: Duration) {
        self.checkpoint(at);
        let ip = Ipv4Packet::new_unchecked(ip);
        let pkt = TcpPacket::new_unchecked(ip.payload());
        self.incoming_ack.observe(&pkt, at);
    }

    pub(super) fn outgoing(&mut self, ip: &[u8], at: Duration) {
        self.checkpoint(at);
        let ip = Ipv4Packet::new_unchecked(ip);
        let pkt = TcpPacket::new_unchecked(ip.payload());
        debug_assert_eq!(pkt.src_port(), self.local_port);
        self.outgoing_ack.observe(&pkt, at);
        if pkt.segment_len() > 0 {
            let start = pkt.seq_number() + usize::from(pkt.syn());
            let end = pkt.seq_number() + pkt.segment_len();
            if let Some(high) = self.tx_high.filter(|&high| high > start) {
                self.repeated_payload_bytes += (high - start).min(pkt.payload().len()) as u64;
            }
            self.tx_high = Some(self.tx_high.map_or(end, |high| high.max(end)));
        }
    }
}

#[test]
fn sequence_wrap_sack_and_partial_repeat_do_not_inflate_progress() {
    use etherparse::{PacketBuilder, TcpOptionElement};

    assert!(Trace::new(0).is_none());
    diagnose(|| {
        let mut t = Trace::new(0).unwrap();
        let mut packet = |out, seq, ack, range: Option<(u32, u32)>, payload: usize, ms| {
            let (from, to) = if out { (40001, 443) } else { (443, 40001) };
            let header = PacketBuilder::ipv4([10, 0, 0, 1], [10, 0, 0, 2], 64)
                .tcp(from, to, seq, 4096)
                .ack(ack);
            let mut wire = Vec::new();
            let header = if let Some(range) = range {
                header
                    .options(&[TcpOptionElement::SelectiveAcknowledgement(range, [None; 3])])
                    .unwrap()
            } else {
                header
            };
            header.write(&mut wire, &vec![0; payload]).unwrap();
            if out {
                t.outgoing(&wire, Duration::from_millis(ms));
            } else {
                t.incoming(&wire, Duration::from_millis(ms));
            }
        };
        packet(true, u32::MAX - 1, 60, None, 4, 0); // end sequence 2
        packet(true, 0, 60, None, 4, 1); // repeat 2 bytes; end sequence 4
        packet(true, 4, 60, None, 0, 2); // pure ACK
        packet(false, 60, u32::MAX, None, 0, 3);
        packet(false, 60, u32::MAX, Some((0, 2)), 0, 4);
        packet(false, 60, u32::MAX - 1, None, 0, 5);
        packet(false, 60, 3, Some((0, 2)), 0, 6); // old SACK is not outstanding
        assert_eq!(
            (t.tx_high, t.repeated_payload_bytes),
            (Some(TcpSeqNumber(4)), 2)
        );
        assert_eq!(t.incoming_ack.high, Some(TcpSeqNumber(3)));
        assert_eq!((t.incoming_ack.equal, t.incoming_ack.behind), (1, 1));
        assert_eq!(
            (t.incoming_ack.sack_reports, t.incoming_ack.max_sack_ahead),
            (2, 3)
        );
        assert_eq!(t.incoming_ack.last_advance_ms, 6);
        assert_eq!(t.outgoing_ack.equal, 2);
    });
    assert!(Trace::new(0).is_none());
}

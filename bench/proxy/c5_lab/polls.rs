//! Same single-thread driver for full send completion, poll entry/return and cuts.
//! Never hold the Sync adapter's try-lock across poll_recv or an await.
use super::{Count, Snapshot};
use std::{io, mem, task::Poll, time::Instant};

const CUTS: usize = super::super::COLD + super::super::WARM + 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Outcome {
    Pending,
    Ready,
    Error,
}

#[derive(Debug, Clone, Copy)]
struct Point {
    at: Instant,
    out: Count,
    received: Count,
    outcome: Outcome,
}

#[derive(Debug, Clone, Copy)]
struct Peak {
    gap_ns: u64,
    burst: Count,
    outcomes: [Outcome; 2],
    before: Count,
    after: Count,
}

#[derive(Debug, Default)]
struct Window {
    pending: u64,
    ready: u64,
    errors: u64,
    first_out: Option<Count>,
    closed: Count,
    min_after: Option<Count>,
    peak_packets: Option<Peak>,
    peak_bytes: Option<Peak>,
    peak_ns: Option<Peak>,
}

#[derive(Debug)]
struct Cut {
    window: Window,
    open: Option<Count>,
    age_ns: Option<u64>,
    consistent: bool,
}

#[derive(Debug)]
pub(super) struct Series {
    pub(super) out: Count,
    previous: Option<Point>,
    window: Window,
    covered: Count,
    batches: u64,
    invalid: bool,
    rows: Vec<Cut>,
}

impl Series {
    pub(super) fn new() -> Self {
        Self {
            out: Count::default(),
            previous: None,
            window: Window::default(),
            covered: Count::default(),
            batches: 0,
            invalid: false,
            rows: Vec::with_capacity(CUTS),
        }
    }

    pub(super) fn record(
        &mut self,
        at: Instant,
        result: &Poll<io::Result<usize>>,
        received: Count,
    ) {
        let w = &mut self.window;
        let outcome = match result {
            Poll::Pending => {
                w.pending += 1;
                Outcome::Pending
            }
            Poll::Ready(Ok(_)) => {
                w.ready += 1;
                Outcome::Ready
            }
            Poll::Ready(Err(_)) => {
                w.errors += 1;
                self.invalid = true;
                Outcome::Error
            }
        };
        let out = self.out;
        let prior = self.previous.replace(Point {
            at,
            out,
            received,
            outcome,
        });
        let Some(after) = out.minus(received) else {
            self.invalid = true;
            return;
        };
        // Independent minima may refer to different polls.
        let min = w.min_after.get_or_insert(after);
        min.packets = min.packets.min(after.packets);
        min.bytes = min.bytes.min(after.bytes);
        let Some(prev) = prior else {
            w.first_out = Some(out);
            return;
        };
        let (Some(gap), Some(burst), Some(before)) = (
            at.checked_duration_since(prev.at),
            out.minus(prev.out),
            out.minus(prev.received),
        ) else {
            self.invalid = true;
            return;
        };
        w.closed.packets += burst.packets;
        w.closed.bytes += burst.bytes;
        let peak = Peak {
            gap_ns: gap.as_nanos() as u64,
            burst,
            outcomes: [prev.outcome, outcome],
            before,
            after,
        };
        if w.peak_packets
            .is_none_or(|p| burst.packets > p.burst.packets)
        {
            w.peak_packets = Some(peak);
        }
        if w.peak_bytes.is_none_or(|p| burst.bytes > p.burst.bytes) {
            w.peak_bytes = Some(peak);
        }
        if w.peak_ns.is_none_or(|p| peak.gap_ns > p.gap_ns) {
            w.peak_ns = Some(peak);
        }
    }

    fn open(&self) -> Option<Count> {
        self.out
            .minus(self.previous.map_or(Count::default(), |p| p.out))
    }

    pub(super) fn sample(&mut self, at: Instant, udp: &Snapshot) {
        assert!(self.rows.len() < CUTS);
        let window = mem::take(&mut self.window);
        let first = window.first_out.unwrap_or_default();
        self.covered.packets += first.packets + window.closed.packets;
        self.covered.bytes += first.bytes + window.closed.bytes;
        self.batches += window.ready;
        let open = self.open();
        let age_ns = self
            .previous
            .and_then(|p| at.checked_duration_since(p.at))
            .map(|d| d.as_nanos() as u64);
        self.invalid |= self.out != udp.hop_out
            || udp.invalid != 0
            || udp.injected != Count::default()
            || udp.batches != self.batches
            || udp.endpoint_rx != self.previous.map_or(Count::default(), |p| p.received)
            || self.previous.is_some() != age_ns.is_some()
            || open.is_none()
            || udp.hop_out.minus(self.covered) != open;
        self.rows.push(Cut {
            window,
            open,
            age_ns,
            consistent: !self.invalid,
        });
    }

    pub(super) fn usable(&self) -> bool {
        self.rows.len() == CUTS
            && self.rows[CUTS - 1].consistent
            && self.batches > 0
            && self.covered.packets > 0
    }

    pub(super) fn report(&self, i: usize) {
        for (t, cut) in self.rows.iter().enumerate() {
            println!(
                "poll_row={t} drain={} from={i} consistent={} open={:?} age_ns={:?} window={:?}",
                t == CUTS - 1,
                cut.consistent,
                cut.open,
                cut.age_ns,
                cut.window
            );
        }
        println!(
            "poll_stop from={i} uncut={:?} open={:?} poll_rows={} poll_usable={}",
            self.window,
            self.open(),
            self.rows.len(),
            self.usable()
        );
    }
}

fn count(packets: u64, bytes: u64) -> Count {
    Count { packets, bytes }
}

fn snapshot(out: Count, endpoint_rx: Count, batches: u64) -> Snapshot {
    Snapshot {
        hop_in: out,
        hop_out: out,
        endpoint_rx,
        batches,
        records: batches,
        invalid: 0,
        injected: Count::default(),
        quinn_tx: Count::default(),
        quinn_rx: Count::default(),
        datagram_rx: 0,
    }
}

#[test]
fn prefixes_crossing_intervals_empty_ticks_and_tail_are_disjoint() {
    use std::time::Duration;
    let pending = Poll::Pending;
    let ready = Poll::Ready(Ok(1));
    let mut s = Series::new();
    let base = Instant::now();
    let at = |n| base + Duration::from_millis(n);
    let none = Count::default();
    s.out = count(1, 900);
    s.sample(base, &snapshot(s.out, none, 0));
    assert_eq!(s.rows[0].age_ns, None);
    assert_eq!(s.rows[0].open, Some(s.out));
    s.record(at(50), &pending, none);
    s.out = count(2, 910);
    s.sample(at(100), &snapshot(s.out, none, 0));
    assert_eq!(s.rows[1].window.first_out, Some(count(1, 900)));
    assert!(s.rows[1].window.peak_packets.is_none());
    assert_eq!(s.rows[1].open, Some(count(1, 10)));
    s.sample(at(200), &snapshot(s.out, none, 0));
    assert_eq!(s.rows[2].age_ns, Some(150_000_000));
    assert!(s.rows[2].window.peak_ns.is_none());
    s.record(at(210), &ready, count(1, 900));
    s.out = count(5, 970);
    s.record(at(211), &pending, count(1, 900));
    s.out = count(6, 2170);
    s.record(at(215), &ready, s.out);
    s.record(at(215), &pending, s.out);
    let rx = s.out;
    s.out = count(7, 2200);
    s.sample(at(300), &snapshot(s.out, rx, 2));
    let r = &s.rows[3];
    assert!(r.consistent);
    assert_eq!(r.open, Some(count(1, 30)));
    let w = &r.window;
    assert_eq!((w.pending, w.ready, w.errors), (2, 2, 0));
    assert_eq!(w.closed, count(5, 1270));
    assert_eq!(w.min_after, Some(none));
    assert_eq!(w.peak_packets.unwrap().burst, count(3, 60));
    assert_eq!(w.peak_bytes.unwrap().burst, count(1, 1200));
    let p = w.peak_ns.unwrap();
    assert_eq!((p.gap_ns, p.burst), (160_000_000, count(1, 10)));
    assert_eq!(p.outcomes, [Outcome::Pending, Outcome::Ready]);
    assert_eq!((p.before, p.after), (count(2, 910), count(1, 10)));
    for _ in 4..CUTS {
        assert!(!s.usable());
        s.sample(at(300), &snapshot(s.out, rx, 2));
    }
    assert!(s.usable()); // Open residue is still checked by the strict UDP ledger.
    s.record(
        at(301),
        &Poll::Ready(Err(io::ErrorKind::Interrupted.into())),
        rx,
    );
    assert!(s.usable()); // Stop events cannot rewrite the drain cut.
    assert_eq!(s.window.errors, 1);
}

#[test]
fn fake_socket_and_hop_count_only_full_sends_in_the_target_direction() {
    use super::{AsyncUdpSocket, Context, Fake, IoSliceMut, Ledger, Observed, RecvMeta, Stage};
    use std::sync::Arc;
    assert!(
        Ledger::new()
            .directions
            .iter()
            .all(|d| d.rx.polls.is_none())
    );
    let ledger = Ledger::with_polls();
    let socket = Arc::new(Fake::default());
    ledger.set_hop(socket.local_addr().unwrap());
    let target = Observed {
        socket,
        rx: ledger.directions[1].rx.clone(),
        #[cfg(target_os = "linux")]
        native: None,
    };
    let mut cx = Context::from_waker(std::task::Waker::noop());
    let mut storage = [[0u8; 9]; 3];
    let mut bufs = storage.each_mut().map(|b| IoSliceMut::new(b));
    let mut meta = [RecvMeta::default(); 3];
    assert!(target.poll_recv(&mut cx, &mut bufs, &mut meta).is_pending());
    assert!(matches!(target.poll_recv(&mut cx, &mut bufs, &mut meta),
        Poll::Ready(Err(e)) if e.kind() == io::ErrorKind::Interrupted));
    ledger.observe(0, Stage::Out, 80);
    ledger.observe(1, Stage::In, 90);
    for len in [4, 4, 1, 4] {
        ledger.observe(1, Stage::Out, len);
    }
    assert!(matches!(
        target.poll_recv(&mut cx, &mut bufs, &mut meta),
        Poll::Ready(Ok(2))
    ));
    ledger.sample(&Default::default(), Instant::now());
    let [a, b] = ledger
        .directions
        .each_ref()
        .map(|d| d.rx.polls.as_ref().unwrap().try_lock().unwrap());
    assert_eq!(a.rows[0].open, Some(count(1, 80)));
    assert!(a.rows[0].window.peak_packets.is_none());
    let w = &b.rows[0].window;
    assert_eq!((w.pending, w.ready, w.errors), (1, 1, 1));
    let peak = w.peak_bytes.unwrap();
    assert_eq!(peak.outcomes, [Outcome::Error, Outcome::Ready]);
    assert_eq!((peak.burst, peak.after), (count(4, 13), Count::default()));
    assert!(!b.rows[0].consistent); // Error retained, not treated as Pending.
}

#[test]
fn inconsistent_clocks_counts_or_metadata_cannot_recover_by_drain() {
    use std::time::Duration;
    let at = Instant::now();
    for bad in 0..6 {
        let mut s = Series::new();
        s.out = count(1, 64);
        s.record(at, &Poll::Ready(Ok(1)), s.out);
        let mut udp = snapshot(s.out, s.out, 1);
        match bad {
            0 => udp.hop_out.bytes += 1,
            1 => udp.batches = 0,
            2 => udp.invalid = 1,
            3 => udp.injected = count(1, 64),
            4 => s.record(at + Duration::from_millis(10), &Poll::Pending, s.out),
            _ => s.record(at, &Poll::Ready(Ok(1)), count(2, 128)),
        }
        s.sample(at, &udp);
        for _ in 1..CUTS {
            s.sample(at + Duration::from_millis(20), &snapshot(s.out, s.out, 1));
        }
        assert!(!s.usable());
    }
}

#[test]
fn full_poll_coverage_cannot_relax_the_strict_preflight_ledger() {
    use super::super::Trial;
    use super::{ConnectionStats, Ledger, RecvMeta, Stage};
    assert_eq!(Trial::Polls.network(), (36053030, 0));
    assert!(mem::size_of::<Cut>() * CUTS * 2 <= 256 * 1024);
    let ledger = Ledger::with_polls();
    let addr = ([127, 0, 0, 1], 1111).into();
    ledger.set_hop(addr);
    let at = Instant::now();
    let mut stats = [ConnectionStats::default(); 2];
    ledger.sample(&stats, at);
    for (i, dir) in ledger.directions.iter().enumerate() {
        let p = dir.rx.polls.as_ref().unwrap();
        p.try_lock()
            .unwrap()
            .record(at, &Poll::Pending, Count::default());
        ledger.observe(i, Stage::In, 64);
        ledger.observe(i, Stage::Out, 64);
        stats[i].udp_tx.datagrams = 1;
        stats[i].udp_tx.bytes = 64;

        dir.rx.record(&[RecvMeta {
            addr,
            len: 64,
            stride: 64,
            ..Default::default()
        }]);
        p.try_lock()
            .unwrap()
            .record(at, &Poll::Ready(Ok(1)), dir.rx.count());
        stats[1 - i].udp_rx.datagrams = 1;
        stats[1 - i].udp_rx.bytes = 64;
    }
    for _ in 1..CUTS - 1 {
        ledger.sample(&stats, at);
    }
    assert!(!ledger.polls_usable());
    ledger.observe(0, Stage::In, 35);
    ledger.observe(0, Stage::Out, 35);
    stats[0].udp_tx.datagrams += 1;
    stats[0].udp_tx.bytes += 35;
    ledger.sample(&stats, at);
    assert!(ledger.polls_usable());
    assert!(!ledger.screen_ready(false, &Default::default()));
}

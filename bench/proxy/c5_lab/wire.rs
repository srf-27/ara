use super::{CHUNK, Mail, gone, mailbox, offset, tcp};
use crate::fragments;
use ara_proto::{FlowId, IpPacket, OverlayHeader, PeerId, TrafficClass};
use ara_transport::ReliableStream;
use bytes::Bytes;
use quinn::Connection;
use std::{
    cell::Cell,
    io,
    time::{Duration, Instant},
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(super) struct RawCounts {
    pub frames_accepted: u64,
    pub frames_read: u64,
    frames_delivered: u64,
    expired_at_close: u64,
    pending_at_close: u64,
    unaccounted: bool,
    pub ip_submitted: u64,
    pub ip_delivered: u64,
    prefix: u64,
    pending: u128,
    duplicates: u64,
    outside: u64,
    loss: Option<LossWindow>,
}

// Only complete IP sequences are observations. Bit d marks (high - d), 0 <= d < 256.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct LossWindow {
    high: u64,
    recent: u128,
    older: u128,
    invalid: bool,
}

impl LossWindow {
    fn observe(&mut self, sequence: u64) {
        if sequence == 0 {
            self.invalid = true;
            return;
        }
        if sequence > self.high {
            let shift = sequence - self.high;
            (self.recent, self.older) = match shift {
                1..=127 => (
                    self.recent << shift,
                    (self.older << shift) | (self.recent >> (128 - shift)),
                ),
                128..=255 => (0, self.recent << (shift - 128)),
                _ => (0, 0),
            };
            self.high = sequence;
        }
        let age = self.high - sequence;
        let word = match age {
            0..=127 => &mut self.recent,
            128..=255 => &mut self.older,
            _ => {
                // We no longer know whether this is a duplicate. Never accept it.
                self.invalid = true;
                return;
            }
        };
        let bit = 1u128 << (age % 128);
        self.invalid |= *word & bit != 0;
        *word |= bit;
    }
}

impl RawCounts {
    pub(super) fn for_loss() -> Self {
        Self {
            loss: Some(LossWindow::default()),
            ..Self::default()
        }
    }

    pub(super) fn unique_subset(&self, submitted: u64) -> bool {
        self.loss.is_some_and(|w| {
            !self.unaccounted
                && !w.invalid
                && self.ip_delivered > 0
                && self.ip_delivered <= w.high
                && w.high <= submitted
        })
    }

    // Reordering inside a bounded window is fine. Never forget an unresolved gap.
    pub(super) fn delivered(&mut self, sequence: u64) {
        self.ip_delivered += 1;
        if let Some(w) = &mut self.loss {
            w.observe(sequence);
            return;
        }
        if sequence <= self.prefix {
            self.duplicates += 1;
            return;
        }
        let offset = sequence - self.prefix - 1;
        if offset >= u64::from(u128::BITS) {
            self.outside += 1;
            return;
        }
        let bit = 1u128 << offset;
        if self.pending & bit != 0 {
            self.duplicates += 1;
        }
        self.pending |= bit;
        while self.pending & 1 != 0 {
            self.pending >>= 1;
            self.prefix += 1;
        }
    }

    pub(super) fn complete(&self) -> bool {
        self.loss.is_none()
            && !self.unaccounted
            && self.ip_delivered == self.prefix
            && self.pending == 0
            && self.duplicates == 0
            && self.outside == 0
    }
}

async fn raw_frame(
    table: &mut fragments::Table,
    peer: PeerId,
    data: Bytes,
    now: Instant,
    tx: &tokio::sync::mpsc::Sender<IpPacket>,
    meter: &Cell<RawCounts>,
) -> io::Result<()> {
    let (h, frag, _) = OverlayHeader::decode_packet(&data).map_err(io::Error::other)?;
    if h.class != TrafficClass::Bulk || h.flow_id != FlowId(1) {
        return Err(io::Error::other("unexpected Raw flow"));
    }
    let mut counts = meter.get();
    counts.frames_read += 1;
    counts.unaccounted = true;
    meter.set(counts);
    if let Some((sequence, payload)) = table.receive(peer, data, now).map_err(io::Error::other)? {
        // Keep the same payload and queue position across all expiry wakes.
        let send = tx.send(tcp::packet(payload));
        tokio::pin!(send);
        loop {
            tokio::select! {
                biased;
                result = &mut send => { result.map_err(gone)?; break; }
                _ = table.expire_when_idle(), if !table.empty() => {}
            }
        }
        let mut counts = meter.get();
        // Reassembly validated every slot before returning a complete packet.
        counts.frames_delivered += frag.map_or(1, |f| u64::from(f.count));
        counts.delivered(sequence);
        meter.set(counts);
    }
    Ok(())
}

fn close_raw(
    table: &mut fragments::Table,
    now: Instant,
    mut counts: RawCounts,
    meter: Option<&Cell<RawCounts>>,
) -> io::Result<()> {
    table.expire(now);
    counts.expired_at_close = table.expired_frames;
    counts.pending_at_close = table.pending_frames();
    counts.unaccounted = !table.empty()
        || ((meter.is_none() || counts.loss.is_none()) && counts.expired_at_close != 0)
        || counts.frames_delivered.checked_add(counts.expired_at_close) != Some(counts.frames_read);
    if let Some(m) = meter {
        m.set(counts);
    } else if counts.unaccounted {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("Raw drain: {counts:?}"),
        ));
    }
    Ok(())
}

// Quinn can reduce the path MTU while a datagram is waiting for credit.
fn raw_cap(mtu: u16, reported: Option<usize>) -> io::Result<usize> {
    let cap = reported.ok_or_else(|| gone("no DATAGRAM"))?;
    cap.checked_sub(usize::from(mtu.saturating_sub(1200)))
        .filter(|&n| n > OverlayHeader::LEN + ara_proto::FragmentHeader::LEN)
        .ok_or_else(|| gone("insufficient DATAGRAM budget"))
}

async fn submit<E>(
    ip: &IpPacket,
    sequence: u64,
    cap: usize,
    meter: Option<&Cell<RawCounts>>,
    mut send: impl AsyncFnMut(Bytes) -> Result<(), E>,
) -> Result<(), E> {
    for wire in fragments::encode(ip, sequence, cap) {
        send(wire).await?;
        if let Some(m) = meter {
            let mut counts = m.get();
            counts.frames_accepted += 1;
            m.set(counts);
        }
    }
    if let Some(m) = meter {
        let mut counts = m.get();
        counts.ip_submitted += 1;
        m.set(counts);
    }
    Ok(())
}

async fn submit_raw(
    ip: &IpPacket,
    sequence: u64,
    mtu: u16,
    reported: Option<usize>,
    meter: Option<&Cell<RawCounts>>,
    mut send: impl AsyncFnMut(Bytes) -> Result<(), quinn::SendDatagramError>,
) -> io::Result<()> {
    let live = reported.ok_or_else(|| gone("no DATAGRAM"))?;
    let whole = OverlayHeader::LEN + ip.payload.len();
    let fits_fragments = |cap: usize| {
        cap.saturating_sub(OverlayHeader::LEN + ara_proto::FragmentHeader::LEN)
            .saturating_mul(4)
            >= ip.payload.len()
    };
    // Quinn reports min(peer limit, path budget); subtracting path growth can understate a peer limit.
    let floor = raw_cap(mtu, reported)
        .ok()
        .filter(|&cap| fits_fragments(cap));
    let cap = if whole <= live {
        match (submit(ip, sequence, live, meter, &mut send).await, floor) {
            (Err(quinn::SendDatagramError::TooLarge), Some(f)) if f < whole => f,
            (result, _) => return result.map_err(io::Error::other),
        }
    } else if let Some(f) = floor {
        f
    } else if fits_fragments(live) {
        // Minimize the largest frame for this fragment count instead of filling the peer ceiling.
        let header = OverlayHeader::LEN + ara_proto::FragmentHeader::LEN;
        let count = ip.payload.len().div_ceil(live - header);
        header + ip.payload.len().div_ceil(count)
    } else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Raw packet exceeds four fragments",
        ));
    };
    submit(ip, sequence, cap, meter, send)
        .await
        .map_err(io::Error::other)
}

#[derive(Clone, Copy, Debug)]
struct RawDelayBackpressure {
    min_rtt_us: u64,
    prev_rtt_us: u64,
    rate_bps: f64,
    probed_queue: bool,
    credit_bytes: f64,
    window_bytes: u64,
    last_pace: Option<Instant>,
    last_adjust: Option<Instant>,
}

impl Default for RawDelayBackpressure {
    fn default() -> Self {
        Self {
            min_rtt_us: 0,
            prev_rtt_us: 0,
            // Conservative ramp start; grows geometrically with RTT feedback (no hardcoded BDP/link rate).
            rate_bps: 16_000_000.0,
            probed_queue: false,
            credit_bytes: 0.0,
            window_bytes: 0,
            last_pace: None,
            last_adjust: None,
        }
    }
}

impl RawDelayBackpressure {
    // Cap accumulated credit to ~20 MTU frames (2.0 ms at 100 Mbps, 2% of netem limit=1000):
    // recovers 1-2 ms KVM/Tokio timer wheel overshoot without risking qdisc tail drops.
    const MAX_BURST_BYTES: f64 = 24_576.0;
    const MIN_SLEEP: Duration = Duration::from_micros(50);

    fn update_rate(&mut self, rtt_us: u64, now: Instant) {
        if rtt_us == 0 {
            return;
        }
        let elapsed_s = match self.last_adjust {
            Some(prev) => {
                let dt = now.duration_since(prev);
                if dt < Duration::from_millis(100) {
                    return;
                }
                Some(dt.as_secs_f64())
            }
            None => None,
        };
        // Anchor rate growth and pullback to actual paced throughput so an app/cwnd-limited
        // inner TCP slow start cannot run rate_bps up to 2 Gbps before any queue forms.
        let observed_bps = elapsed_s.and_then(|dt| {
            (self.window_bytes > 0 && dt > 0.0).then_some((self.window_bytes as f64 * 8.0) / dt)
        });
        self.window_bytes = 0;
        self.last_adjust = Some(now);
        self.min_rtt_us = if self.min_rtt_us == 0 {
            rtt_us
        } else {
            self.min_rtt_us.min(rtt_us)
        };
        let target_q = (self.min_rtt_us / 6).clamp(8_000, 16_000);
        let target_rtt = self.min_rtt_us.saturating_add(target_q);
        let half_target = self.min_rtt_us.saturating_add(target_q / 2);
        let severe_rtt = target_rtt.saturating_add(target_q.saturating_mul(2));
        let next = if rtt_us <= half_target {
            // Fast startup ramp before first queue signal; gentle +2.5% probing in steady state
            // so phase lag over an 80 ms pipe does not trigger growing limit-cycle overshoots.
            // Keep the anti-runaway ceiling at 1.25x observed_bps without slashing an already-
            // probed rate during a transient outer pause (such as BBR ProbeRTT).
            let gain = if self.probed_queue { 1.025 } else { 1.25 };
            let grown = self.rate_bps * gain;
            match observed_bps {
                Some(obs) if self.probed_queue => grown.min((obs * 1.25).max(self.rate_bps)),
                Some(obs) => grown.min((obs * 1.25).max(16_000_000.0)),
                None => grown,
            }
        } else if rtt_us <= target_rtt {
            let grown = self.rate_bps * 1.01;
            match observed_bps {
                Some(obs) if self.probed_queue => grown.min((obs * 1.25).max(self.rate_bps)),
                Some(obs) => grown.min((obs * 1.25).max(16_000_000.0)),
                None => grown,
            }
        } else if rtt_us <= severe_rtt && rtt_us < self.prev_rtt_us {
            // Moderate queue is already draining; hold current rate to avoid double-slashing
            // below link capacity and emptying the pipe.
            self.probed_queue = true;
            self.rate_bps
        } else {
            let use_observed = !self.probed_queue || rtt_us > severe_rtt;
            self.probed_queue = true;
            let base = if use_observed {
                match observed_bps {
                    Some(obs) => self.rate_bps.min(obs.max(4_000_000.0)),
                    None => self.rate_bps,
                }
            } else {
                self.rate_bps
            };
            let ratio = target_rtt as f64 / rtt_us as f64;
            let factor = if rtt_us <= severe_rtt {
                ratio.max(0.96)
            } else {
                ratio.max(0.90)
            };
            base * factor
        };
        self.prev_rtt_us = rtt_us;
        self.rate_bps = next.clamp(4_000_000.0, 2_000_000_000.0);
    }

    fn pace(&mut self, bytes: usize, rtt_us: u64, now: Instant) -> Option<Duration> {
        self.window_bytes = self.window_bytes.saturating_add(bytes as u64);
        self.update_rate(rtt_us, now);
        let rate_bytes_per_sec = self.rate_bps / 8.0;
        if let Some(prev) = self.last_pace {
            let elapsed = now.saturating_duration_since(prev).as_secs_f64();
            self.credit_bytes =
                (self.credit_bytes + elapsed * rate_bytes_per_sec).min(Self::MAX_BURST_BYTES);
        } else {
            self.credit_bytes = bytes as f64;
        }
        self.last_pace = Some(now);
        self.credit_bytes -= bytes as f64;
        if self.credit_bytes < 0.0 {
            let wait = Duration::from_secs_f64((-self.credit_bytes) / rate_bytes_per_sec);
            (wait >= Self::MIN_SLEEP).then_some(wait)
        } else {
            None
        }
    }
}

pub(super) async fn raw(
    host: usize,
    c: &Connection,
    peer: PeerId,
    mut packets: Mail<IpPacket>,
    meter: Option<&Cell<RawCounts>>,
    adaptive: bool,
) -> io::Result<()> {
    let send = async {
        let mut sequence = 0u64;
        let mut backpressure = RawDelayBackpressure::default();
        while let Some(packet) = packets.rx.recv().await {
            let p = tcp::bypass(host, packet)?;
            sequence += 1;
            if adaptive {
                let rtt_us = c.stats().path.rtt.as_micros() as u64;
                if let Some(wait) =
                    backpressure.pace(OverlayHeader::LEN + p.payload.len(), rtt_us, Instant::now())
                {
                    tokio::time::sleep(wait).await;
                }
            }
            let mtu = c.stats().path.current_mtu;
            let reported = c.max_datagram_size();
            submit_raw(&p, sequence, mtu, reported, meter, async |wire| {
                c.send_datagram_wait(wire).await
            })
            .await
            .map_err(|e| {
                let path = c.stats().path;
                io::Error::other(format!(
                    "invalid Raw host={host} ip_length={} cap={reported:?} now={:?} mtu={} black_holes={} {e}",
                    p.payload.len(),
                    c.max_datagram_size(),
                    path.current_mtu,
                    path.black_holes_detected
                ))
            })?;
        }
        assert!(sequence > 0);
        Ok(())
    };
    let receive = async {
        let mut table = fragments::Table::default();
        let local = Cell::new(RawCounts::default());
        let rx = meter.unwrap_or(&local);
        loop {
            tokio::select! {
                _ = packets.tx.closed() => {
                    return close_raw(&mut table, Instant::now(), rx.get(), meter);
                }
                _ = table.expire_when_idle(), if !table.empty() => {}
                frame = c.read_datagram() => {
                    raw_frame(&mut table, peer, frame.map_err(gone)?, Instant::now(), &packets.tx, rx).await?;
                }
            }
        }
    };
    tokio::try_join!(send, receive)?;
    Ok(())
}

async fn bridge(
    mut mail: Mail<Bytes>,
    stream: ReliableStream,
    trace: Option<&offset::Probe>,
) -> io::Result<()> {
    let (rx, tx) = stream.into_inner();
    let mut rx = offset::Io { inner: rx, trace };
    let mut tx = offset::Io { inner: tx, trace };
    let send = async {
        while let Some(data) = mail.rx.recv().await {
            if data.is_empty() {
                return tx.shutdown().await;
            }
            tx.write_all(&data).await?;
        }
        Err(gone("local proxy ended without FIN"))
    };
    let receive = async {
        let mut buf = vec![0; CHUNK];
        loop {
            let n = rx.read(&mut buf).await?;
            mail.tx
                .send(Bytes::copy_from_slice(&buf[..n]))
                .await
                .map_err(gone)?;
            if let Some(p) = trace {
                p.dispatched(n);
            }
            if n == 0 {
                return Ok(());
            }
        }
    };
    tokio::try_join!(send, receive)?;
    Ok(())
}

pub(super) async fn split(
    host: usize,
    c: &Connection,
    packets: Mail<IpPacket>,
    meter: Option<&super::bdp::Meter>,
) -> io::Result<()> {
    // shortcut: a single, prearranged request-first flow; multiplexing needs a real stream classifier.
    let (tx, rx) = if host == 0 {
        c.open_bi().await
    } else {
        c.accept_bi().await
    }
    .map_err(gone)?;
    if let Some(id) = meter.and_then(|m| m.expected_stream) {
        assert_eq!((tx.id(), rx.id()), (id, id));
    }
    let stream: ReliableStream = tokio::io::join(Box::new(rx), Box::new(tx));
    let (local, wire) = mailbox(2);
    tokio::try_join!(
        tcp::drive(1 - host, true, packets, local, meter),
        bridge(wire, stream, meter.and_then(|m| m.offset.as_ref()))
    )?;
    Ok(())
}

#[tokio::test]
async fn raw_drain_distinguishes_pending_expired_and_unaccounted_frames() {
    let peer = PeerId([7; 32]);
    let packet = tcp::packet(Bytes::from(vec![1; 40]));
    let tail_missing = fragments::encode(&packet, 3, 40);
    assert_eq!(tail_missing.len(), 3);
    for (loss, ms, duplicate, valid) in [
        (true, 499, false, false),
        (true, 500, false, true),
        (true, 500, true, false),
        (false, 499, false, false),
        (false, 500, false, false),
    ] {
        let t = Instant::now();
        let mut table = fragments::Table::default();
        let meter = Cell::new(if loss {
            RawCounts::for_loss()
        } else {
            RawCounts::default()
        });
        let (tx, mut rx) = tokio::sync::mpsc::channel(2);
        let ack = tcp::packet(Bytes::from_static(b"ack"));
        let mut frames = fragments::encode(&packet, 1, 40);
        frames.extend_from_slice(&tail_missing[..2]);
        if duplicate {
            frames.push(tail_missing[0].clone());
        }
        frames.extend(fragments::encode(&ack, 2, 40));
        for frame in frames {
            raw_frame(&mut table, peer, frame, t, &tx, &meter)
                .await
                .unwrap();
        }
        assert_eq!(rx.try_recv().unwrap(), packet);
        assert_eq!(rx.try_recv().unwrap(), ack);
        assert!(meter.get().unaccounted);
        let end = t + Duration::from_millis(ms);
        close_raw(&mut table, end, meter.get(), Some(&meter)).unwrap();
        let counts = meter.get();
        let err = close_raw(&mut table, end, counts, None).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert_eq!(counts.frames_read, 6 + u64::from(duplicate));
        assert_eq!((counts.frames_delivered, counts.ip_delivered), (4, 2));
        assert_eq!(
            (counts.pending_at_close, counts.expired_at_close),
            if ms == 499 { (2, 0) } else { (0, 2) }
        );
        assert_eq!(!counts.unaccounted, valid);
        assert_eq!(counts.unique_subset(3), valid);
        assert!(!counts.complete());
    }
}

#[tokio::test]
async fn expiry_during_backpressure_preserves_one_handoff() {
    use tokio::time::{sleep, timeout};

    let mut table = fragments::Table::default();
    let peer = PeerId([4; 32]);
    let meter = Cell::new(RawCounts::for_loss());
    let (tx, mut rx) = tokio::sync::mpsc::channel(1);
    let marker = tcp::packet(Bytes::from_static(b"busy"));
    tx.try_send(marker.clone()).unwrap();
    let t = Instant::now() - Duration::from_millis(490);
    for seq in 1..=2 {
        let head = fragments::encode(&tcp::packet(Bytes::from(vec![1; 40])), seq, 40).remove(0);
        let at = t + Duration::from_millis(20 * (seq - 1));
        raw_frame(&mut table, peer, head, at, &tx, &meter)
            .await
            .unwrap();
    }
    let packet = tcp::packet(Bytes::from_static(b"deliver"));
    let frame = fragments::encode(&packet, 3, 40).pop().unwrap();
    {
        let at = t + Duration::from_millis(30);
        let send = raw_frame(&mut table, peer, frame.clone(), at, &tx, &meter);
        // A cancelled and requeued send would fall behind this waiter.
        let waiter = tx.reserve();
        tokio::pin!(send, waiter);
        tokio::select! {
            biased;
            _ = &mut send => panic!("full mailbox"),
            _ = &mut waiter => panic!("unexpected credit"),
            _ = sleep(Duration::from_millis(100)) => {}
        }
        assert_eq!(meter.get().ip_delivered, 0);
        assert_eq!(rx.try_recv().unwrap(), marker);
        timeout(Duration::from_secs(1), send)
            .await
            .unwrap()
            .unwrap();
    }
    assert!(table.empty());
    assert_eq!(table.expired_frames, 2);
    assert_eq!(rx.try_recv().unwrap(), packet);
    assert!(rx.try_recv().is_err());
    drop(rx);
    assert!(
        raw_frame(&mut table, peer, frame, Instant::now(), &tx, &meter)
            .await
            .is_err()
    );
    assert_eq!(
        (meter.get().ip_delivered, meter.get().frames_delivered),
        (1, 1)
    );
}

#[test]
fn positive_loss_allows_gaps_and_only_provably_unique_completions() {
    let check = |seqs: &[u64], submitted| {
        let mut raw = RawCounts::for_loss();
        for &n in seqs {
            raw.delivered(n);
        }
        assert!(!raw.complete());
        raw.unique_subset(submitted)
    };
    assert!(check(&[1, 300, 45, 172, 173, 500, 499, 900], 901));
    assert!(!check(&[1, 300, 44], 300)); // age 256, not a known duplicate
    assert!(!check(&[1, 300, 0, 1000], 1000));
    assert!(!check(&[1, 300, 172, 172, 900], 900));
    assert!(!check(&[1, 300, 301], 300));
    for delta in [0, 1, 127, 128, 129, 255, 256, 257] {
        assert!(!check(&[300, 300 + delta, 300], 600));
    }
    assert!(!check(&[300, 420, 500, 300], 500)); // move a set bit across words
    assert!(check(&[1, u64::MAX, u64::MAX - 255], u64::MAX));
}

#[tokio::test]
async fn floor_fit_preserves_sequence_and_accounts_only_accepted_frames() {
    let cap = raw_cap(1280, Some(1242)).unwrap();
    let meter = Cell::new(RawCounts::default());
    let mut receiver = RawCounts::default();
    let mut table = fragments::Table::default();
    let peer = PeerId([9; 32]);
    let now = Instant::now();
    let mut total = 0;
    for (seq, size, lengths) in [
        (1, 1146, vec![1162]),
        (2, 1147, vec![1162, 33]),
        (3, 1200, vec![1162, 86]),
    ] {
        let ip = tcp::packet((0..size).map(|n| n as u8).collect::<Vec<_>>().into());
        let mut sent = Vec::new();
        submit(&ip, seq, cap, Some(&meter), async |frame| {
            // Simulate a fall to 1200 between pre-encoding and first acceptance.
            assert!(frame.len() <= raw_cap(1200, Some(1162))?);
            sent.push(frame);
            Ok::<(), io::Error>(())
        })
        .await
        .unwrap();
        assert_eq!(sent.iter().map(Bytes::len).collect::<Vec<_>>(), lengths);
        total += sent.len() as u64;
        assert_eq!(
            (meter.get().frames_accepted, meter.get().ip_submitted),
            (total, seq)
        );
        for frame in sent.into_iter().rev() {
            let (header, _, _) = OverlayHeader::decode_packet(&frame).unwrap();
            assert_eq!(header.sequence, seq);
            receiver.frames_read += 1;
            if let Some((n, payload)) = table.receive(peer, frame, now).unwrap() {
                assert_eq!((n, &payload), (seq, &ip.payload));
                receiver.delivered(n);
            }
        }
        assert!(table.empty() && receiver.complete());
        assert_eq!((receiver.frames_read, receiver.ip_delivered), (total, seq));
    }

    let ip = tcp::packet(vec![7; 1200].into());
    let old = fragments::encode(&ip, 1, 1242);
    assert_eq!(old.len(), 1);
    assert_eq!(old[0].len(), 1216);
    for fail_at in [1, 2] {
        let meter = Cell::new(RawCounts::default());
        let mut calls = 0;
        let result = submit(&ip, 1, cap, Some(&meter), async |_| {
            calls += 1;
            if calls == fail_at {
                return Err(io::Error::other("rejected"));
            }
            Ok(())
        })
        .await;
        assert!(result.is_err());
        assert_eq!(calls, fail_at);
        assert_eq!(
            (meter.get().frames_accepted, meter.get().ip_submitted),
            (fail_at - 1, 0)
        );
    }
}

#[tokio::test]
async fn raw_uses_live_packet_budget_and_only_retries_before_acceptance() {
    let ip = tcp::packet(vec![7; 1200].into());
    for (first_error, expected, result_ok) in [
        (None, vec![1216], true),
        (
            Some(quinn::SendDatagramError::TooLarge),
            vec![1216, 1162, 86],
            true,
        ),
        (Some(quinn::SendDatagramError::Disabled), vec![1216], false),
    ] {
        let mut first_error = first_error;
        let sent = Cell::new(RawCounts::default());
        let peer = PeerId([1; 32]);
        let mut table = fragments::Table::default();
        let mut attempted = Vec::new();
        let mut delivered = None;
        let mut accepted = 0;
        let result = submit_raw(&ip, 7, 1280, Some(1242), Some(&sent), async |wire| {
            attempted.push(wire.len());
            if let Some(e) = first_error.take() {
                return Err(e);
            }
            if let Some(packet) = table.receive(peer, wire, Instant::now()).unwrap() {
                assert!(delivered.replace(packet).is_none());
            }
            accepted += 1;
            Ok(())
        })
        .await;
        assert_eq!(result.is_ok(), result_ok);
        assert_eq!(attempted, expected);
        assert_eq!(sent.get().frames_accepted, accepted);
        assert_eq!(sent.get().ip_submitted, u64::from(result_ok));
        assert_eq!(delivered, result_ok.then(|| (7, ip.payload.clone())));
        assert!(table.empty());
    }
}

#[test]
fn raw_delay_backpressure_ramps_and_pulls_back_without_hardcoded_rate() {
    let mut bp = RawDelayBackpressure::default();
    let t0 = Instant::now();
    // Zero RTT sample keeps the conservative starting rate unchanged.
    bp.update_rate(0, t0);
    assert_eq!(bp.rate_bps, 16_000_000.0);
    // Low queue RTT ramps up by +25% per 100 ms interval.
    bp.update_rate(80_000, t0);
    assert!((bp.rate_bps - 20_000_000.0).abs() < 1.0);
    // Updates faster than 100 ms are ignored so RTT noise cannot spike the rate.
    bp.update_rate(80_000, t0 + Duration::from_millis(50));
    assert!((bp.rate_bps - 20_000_000.0).abs() < 1.0);
    // Buffer zone (86.666 ms < rtt <= 93.333 ms) probes gently (+1%).
    bp.update_rate(90_000, t0 + Duration::from_millis(100));
    assert!((bp.rate_bps - 20_200_000.0).abs() < 1.0);
    // Above severe_rtt (119.999 ms) pulls back proportionally, floored at 0.90.
    bp.update_rate(130_000, t0 + Duration::from_millis(200));
    assert!((bp.rate_bps - 20_200_000.0 * 0.90).abs() < 1.0);
    // Draining queue inside severe_rtt (102 ms < 130 ms) holds rate instead of double-slashing.
    let held = bp.rate_bps;
    bp.update_rate(102_000, t0 + Duration::from_millis(300));
    assert!((bp.rate_bps - held).abs() < 1.0);
    // Rising moderate queue inside severe_rtt (105 ms >= 102 ms) trims gently (floored at 0.96).
    bp.update_rate(105_000, t0 + Duration::from_millis(400));
    assert!((bp.rate_bps - held * 0.96).abs() < 1.0);
    // After observing queuing once, steady-state probing uses gentle +2.5% instead of +25%.
    let rate_before = bp.rate_bps;
    bp.update_rate(80_000, t0 + Duration::from_millis(500));
    assert!((bp.rate_bps - rate_before * 1.025).abs() < 1.0);
    // Per-packet pacing emits a bounded wait on consecutive frames.
    let t_pace = t0 + Duration::from_millis(510);
    assert!(bp.pace(1_200, 80_000, t_pace).is_none());
    assert!(bp.pace(1_200, 80_000, t_pace).is_some());
}

#[test]
fn raw_delay_backpressure_recovers_timer_overshoot_with_bounded_burst() {
    let mut bp = RawDelayBackpressure {
        min_rtt_us: 80_000,
        rate_bps: 100_000_000.0,
        probed_queue: true,
        ..RawDelayBackpressure::default()
    };
    let t0 = Instant::now();
    let mut now = t0;
    let mut sent_bytes = 0usize;
    let packet = 1_200usize;
    // Simulate a 1.2 ms timer wheel overshoot on every sleep over 200 ms.
    while now.duration_since(t0) < Duration::from_millis(200) {
        if let Some(wait) = bp.pace(packet, 80_000, now) {
            assert!(wait >= RawDelayBackpressure::MIN_SLEEP);
            now += wait.max(Duration::from_micros(1_200));
        }
        sent_bytes += packet;
    }
    let elapsed_s = now.duration_since(t0).as_secs_f64();
    let achieved_mbps = (sent_bytes as f64 * 8.0) / elapsed_s / 1e6;
    assert!(
        achieved_mbps >= 95.0,
        "1.2 ms timer overshoot should not starve 100 Mbps pacing, got {achieved_mbps:.2} Mbps"
    );

    // Long idle credit must stay capped at MAX_BURST_BYTES so resuming cannot flood netem.
    let after_idle = now + Duration::from_secs(2);
    let mut burst_bytes = 0usize;
    while bp.pace(packet, 80_000, after_idle).is_none() {
        burst_bytes += packet;
    }
    assert!(
        burst_bytes <= RawDelayBackpressure::MAX_BURST_BYTES as usize + packet,
        "idle burst exceeded cap: {burst_bytes}"
    );
}

#[test]
fn raw_delay_backpressure_does_not_run_away_when_app_limited() {
    let mut bp = RawDelayBackpressure::default();
    let t0 = Instant::now();
    // Simulate 4 seconds of app/cwnd-limited sending at ~20 Mbps (250 KB per 100 ms).
    for step in 0..40u64 {
        let now = t0 + Duration::from_millis(step * 100);
        bp.pace(250_000, 80_000, now);
    }
    assert!(
        bp.rate_bps <= 30_000_000.0,
        "app-limited startup must not run rate_bps away, got {:.2} Mbps",
        bp.rate_bps / 1e6
    );

    // When queuing appears at ~100 Mbps (1.25 MB per 100 ms) with RTT=100 ms (> 90 ms target),
    // pullback must anchor to observed throughput and drop below 95 Mbps in one tick.
    bp.rate_bps = 150_000_000.0;
    bp.pace(1_250_000, 100_000, t0 + Duration::from_millis(4_100));
    assert!(
        bp.rate_bps <= 95_000_000.0,
        "pullback should anchor to observed rate, got {:.2} Mbps",
        bp.rate_bps / 1e6
    );
}

#[test]
fn raw_delay_backpressure_ignores_transient_pause_after_probing() {
    let t0 = Instant::now();
    let mut bp = RawDelayBackpressure {
        min_rtt_us: 80_000,
        prev_rtt_us: 80_000,
        rate_bps: 96_000_000.0,
        probed_queue: true,
        last_adjust: Some(t0),
        window_bytes: 500_000, // 40 Mbps over 100 ms
        ..RawDelayBackpressure::default()
    };
    // Transient pause with empty queue holds the probed rate instead of slashing to 1.25x obs.
    bp.update_rate(80_000, t0 + Duration::from_millis(100));
    assert!((bp.rate_bps - 96_000_000.0).abs() < 1.0);

    // Transient pause with rising moderate queue (98 ms <= severe_rtt 119.999 ms) trims gently by 0.96.
    bp.window_bytes = 500_000;
    bp.update_rate(98_000, t0 + Duration::from_millis(200));
    assert!((bp.rate_bps - 96_000_000.0 * 0.96).abs() < 1.0);

    // Genuine severe queue (130 ms > 119.999 ms) anchors down to observed throughput (40 Mbps) with 0.90 floor.
    bp.window_bytes = 500_000;
    bp.update_rate(130_000, t0 + Duration::from_millis(300));
    assert!((bp.rate_bps - 40_000_000.0 * 0.90).abs() < 1.0);
}

#[path = "raw_floor.rs"]
mod raw_floor;

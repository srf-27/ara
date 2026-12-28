//! C5 lab: zero-injection calibration and separately gated weak-link screen only.
#[cfg(target_os = "linux")]
#[path = "direct_quinn.rs"]
pub(super) mod direct_quinn;
#[path = "stream.rs"]
mod stream;
#[path = "udp.rs"]
pub(super) mod udp;
#[path = "weak.rs"]
mod weak;

use super::{CHUNK, Mail, REPLY, gone, mailbox, offset, send, side, verify, wire::RawCounts};
use crate::{link, quic};
use ara_proto::PeerId;
use bytes::Bytes;
use quinn::{
    Connection,
    congestion::{Bbr, BbrConfig, Cubic},
};
use std::{
    cell::Cell,
    io,
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::{
    net::UdpSocket,
    sync::watch,
    time::{sleep_until, timeout},
};

const MODEL_BPS: u64 = 100_000_000;
pub(super) const BDP: usize = (MODEL_BPS * 80 / 8_000) as usize;
pub(super) const HOST: usize = (2 * BDP).next_power_of_two();
const PROXY: usize = 16 * 1024;
pub(super) const STEP_MS: u64 = 100;
pub(super) const COLD: usize = 100;
pub(super) const WARM: usize = 150;
pub(super) const FLOOR_BPS: u64 = 85_000_000;
const ARM_LIMIT: Duration = Duration::from_secs(45);

fn capped_send_window(cwnd: u64, cap: u64) -> u64 {
    // Bound unsent stream data by the actual path, including during slow start.
    (2 * cwnd).clamp(CHUNK as u64, cap.max(CHUNK as u64))
}

#[cfg(target_os = "linux")]
fn apply_screen_send_window(c: &Connection, cwnd: u64) {
    c.set_send_window(capped_send_window(cwnd, (4 * BDP) as u64));
}

fn apply_capped_send_window(c: &Connection, cwnd: u64, cap: u64) {
    c.set_send_window(capped_send_window(cwnd, cap));
}

#[derive(Clone, Copy, Debug)]
pub(super) struct DelayWindow {
    min_rtt_us: u64,
    window: u64,
    cap: u64,
    prev_lost_packets: u64,
    loss_cooldown_ticks: u8,
    probed_queue: bool,
}

impl DelayWindow {
    const LOSS_COOLDOWN_TICKS: u8 = 10;

    pub(super) fn new(cap: u64) -> Self {
        let floor = CHUNK as u64;
        let cap = cap.max(floor);
        Self {
            min_rtt_us: 0,
            window: (2 * CHUNK as u64).min(cap),
            cap,
            prev_lost_packets: 0,
            loss_cooldown_ticks: 0,
            probed_queue: false,
        }
    }

    pub(super) fn update(&mut self, cwnd: u64, rtt_us: u64, lost_packets: u64) -> u64 {
        let floor = CHUNK as u64;
        // Track only newly reported losses (resetting baseline if cumulative counter regresses).
        let delta_lost = if lost_packets < self.prev_lost_packets {
            self.prev_lost_packets = lost_packets;
            0
        } else {
            let d = lost_packets - self.prev_lost_packets;
            self.prev_lost_packets = lost_packets;
            d
        };
        if delta_lost > 0 {
            self.loss_cooldown_ticks = Self::LOSS_COOLDOWN_TICKS;
        } else if self.loss_cooldown_ticks > 0 {
            self.loss_cooldown_ticks -= 1;
        }
        // When the path observes recent packet loss, unacked stream bytes stay pinned in send_window
        // across retransmission RTTs while cwnd tracks only wire in-flight packets.
        let loss_active = delta_lost > 0 || self.loss_cooldown_ticks > 0;
        let cwnd_ceiling = if loss_active {
            if cwnd <= 65_536 {
                cwnd.saturating_mul(2).saturating_add(floor)
            } else {
                cwnd.saturating_mul(3).saturating_add(4 * floor)
            }
        } else {
            cwnd.saturating_add(4 * floor)
        }
        .clamp(floor, self.cap);
        if rtt_us == 0 {
            self.window = self.window.clamp(floor, cwnd_ceiling);
            return self.window;
        }
        self.min_rtt_us = if self.min_rtt_us == 0 {
            rtt_us
        } else {
            self.min_rtt_us.min(rtt_us)
        };
        let target_q = if loss_active {
            (self.min_rtt_us / 3).clamp(18_000, 32_000)
        } else {
            (self.min_rtt_us / 16).clamp(3_000, 6_000)
        };
        let target_rtt = self.min_rtt_us.saturating_add(target_q);
        let half_target = self.min_rtt_us.saturating_add(target_q / 2);
        let next = if rtt_us <= half_target {
            let step = if self.probed_queue && !loss_active {
                (self.window / 16).max(2 * floor)
            } else {
                (self.window / 4).max(floor)
            };
            self.window.saturating_add(step).min(cwnd_ceiling)
        } else if rtt_us <= target_rtt {
            let add = if loss_active { 4 * floor } else { 2 * floor };
            self.window.saturating_add(add).min(cwnd_ceiling)
        } else {
            self.probed_queue = true;
            (((u128::from(self.window) * u128::from(target_rtt)) / u128::from(rtt_us)) as u64)
                .min(cwnd_ceiling)
        };
        self.window = next.clamp(floor, self.cap);
        self.window
    }
}

const SMALL_REPLY_STREAM_FRAMES: u64 = 128;
const SMALL_REPLY_SEND_WINDOW: u64 = 128 * 1024;

fn adaptive_send_window(
    delay: &mut DelayWindow,
    cwnd: u64,
    rtt_us: u64,
    lost_packets: u64,
    tx_stream_frames: u64,
    rx_stream_frames: u64,
    send_cap: u64,
) -> u64 {
    // SESSION_BIND exchanges 1 control stream frame each way before tick=0 (tx == rx == 1).
    // Require strict rx > tx so fresh forward senders stay in DelayWindow while responders
    // receiving inbound streams keep >= 128 KiB for small replies.
    if rx_stream_frames > tx_stream_frames && tx_stream_frames < SMALL_REPLY_STREAM_FRAMES {
        cwnd.max(SMALL_REPLY_SEND_WINDOW).min(send_cap)
    } else {
        delay.update(cwnd, rtt_us, lost_packets)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Trial {
    Plain,
    Observed,
    Polls,
    Offsets,
    Stream,
    StreamCredit,
    CubicDrain,
    Screen {
        seed: u64,
        pct: u64,
        group: u64,
        mode: weak::Mode,
    },
}

impl Trial {
    fn group(self) -> u64 {
        match self {
            Self::Screen { group, .. } => group,
            _ => 1,
        }
    }

    fn network(self) -> (u64, u64) {
        match self {
            Self::Screen { seed, pct, .. } => (seed, pct),
            Self::Offsets | Self::Stream | Self::StreamCredit | Self::CubicDrain => (36053030, 15),
            Self::Plain | Self::Observed | Self::Polls => (link::SEED, 0),
        }
    }

    fn buffered(self) -> bool {
        matches!(
            self,
            Self::Offsets
                | Self::Stream
                | Self::StreamCredit
                | Self::CubicDrain
                | Self::Screen {
                    mode: weak::Mode::Buffered,
                    ..
                }
        )
    }

    fn traces_stream(self) -> bool {
        matches!(self, Self::Stream | Self::StreamCredit)
    }

    fn configure_credit(self, endpoint: usize, cfg: &mut quinn::TransportConfig) {
        if matches!(self, Self::Screen { .. }) {
            // Allow reordering over several RTTs while reducing Quinn's default 10 MB send budget.
            let window = (4 * BDP) as u32;
            cfg.stream_receive_window(window.into())
                .receive_window(window.into())
                .send_window(window.into());
        } else if self == Self::StreamCredit && endpoint == 1 {
            cfg.stream_receive_window(2_500_000u32.into());
        }
    }

    fn tag(self) -> &'static str {
        match self {
            Self::Screen { mode, .. } => mode.tag(),
            Self::Polls => "C5_POLL_DIAG_04",
            Self::Offsets => "C5_OFFSET_DIAG_09",
            Self::Stream => "C5_STREAM_DIAG_10",
            Self::StreamCredit => "C5_STREAM_CREDIT_DIAG_11",
            Self::CubicDrain => "C5_CUBIC_DRAIN",
            Self::Observed => "C5_UDP_DIAG_02",
            Self::Plain => "C5_BDP_DIAG_01",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Arm {
    split: bool,
    bbr: bool,
}

const ARMS: [Arm; 4] = [
    Arm {
        split: false,
        bbr: false,
    },
    Arm {
        split: true,
        bbr: false,
    },
    Arm {
        split: false,
        bbr: true,
    },
    Arm {
        split: true,
        bbr: true,
    },
];

#[derive(Default, Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Counts {
    pub ip_tx: u64,
    pub ip_rx: u64,
    pub rx_high: usize,
    pub tx_high: usize,
    // Completed driver turns with no socket TX credit / full local reader / full IP mailbox.
    pub wait_ns: [u64; 3],
}

pub(super) struct Meter {
    pub ring: usize,
    pub write_limit: Cell<usize>,
    pub counts: Cell<Counts>,
    pub offset: Option<offset::Probe>,
    pub expected_stream: Option<quinn::StreamId>,
}
pub(super) struct Side {
    pub host: Meter,
    pub proxy: Meter,
    pub raw: Cell<RawCounts>,
    pub adaptive: bool,
}

impl Side {
    pub(super) fn new() -> Self {
        let meter = |ring| Meter {
            ring,
            write_limit: Cell::new(ring),
            counts: Cell::default(),
            offset: None,
            expected_stream: None,
        };
        Self {
            host: meter(HOST),
            proxy: meter(PROXY),
            raw: Cell::default(),
            adaptive: false,
        }
    }
}

#[derive(Default)]
struct Work {
    submitted: Cell<u64>,
    verified: Cell<u64>,
    stop: Cell<bool>,
}

// Keep both source halves in the same three-way poll rotation as the sink.
pub(super) fn bulk_source(
    app: &mut Mail<Bytes>,
    submitted: &Cell<u64>,
    stop: &Cell<bool>,
) -> (
    impl Future<Output = io::Result<()>>,
    impl Future<Output = io::Result<()>>,
) {
    let tx = &app.tx;
    let write = async move {
        while !stop.get() {
            let permit = tx.reserve().await.map_err(gone)?;
            if stop.get() {
                break;
            }
            let offset = submitted.get();
            let mut block = vec![0; CHUNK];
            for (i, word) in block.chunks_exact_mut(8).enumerate() {
                word.copy_from_slice(&(offset / 8 + i as u64).to_be_bytes());
            }
            permit.send(block.into());
            submitted.set(offset + CHUNK as u64);
        }
        tx.send(Bytes::new()).await.map_err(gone)
    };
    (write, verify(&mut app.rx, REPLY, 1 << 63, None))
}

pub(super) async fn bulk_sink(
    app: &mut Mail<Bytes>,
    verified: &Cell<u64>,
    final_count: impl FnOnce() -> Option<u64>,
) -> io::Result<()> {
    loop {
        let data = app
            .rx
            .recv()
            .await
            .ok_or_else(|| gone("sink lost before FIN"))?;
        let mut n = verified.get();
        if data.is_empty() {
            let submitted = final_count().expect("early FIN");
            assert!(n > 0, "empty bulk");
            assert_eq!(n, submitted, "inconsistent FIN");
            return send(&app.tx, REPLY, 1 << 63).await;
        }
        for byte in data {
            assert_eq!(byte, (n / 8).to_be_bytes()[n as usize % 8], "offset {n}");
            n += 1;
        }
        verified.set(n);
    }
}

async fn bulk(mut a: Mail<Bytes>, mut b: Mail<Bytes>, work: &Work) -> io::Result<()> {
    let (write, reply) = bulk_source(&mut a, &work.submitted, &work.stop);
    let sink = bulk_sink(&mut b, &work.verified, || {
        work.stop.get().then(|| work.submitted.get())
    });
    tokio::try_join!(write, sink, reply)?;
    Ok(())
}

#[derive(Debug, Clone)]
struct Sample {
    at: Instant,
    offered: u64,
    delivered: u64,
    legs: [[Counts; 2]; 2],
    raw: [RawCounts; 2],
    // UDP TX/RX bytes, lost packets, effective cwnd, SRTT us, MTU, black holes,
    // STREAM_DATA_BLOCKED tx, MAX_STREAM_DATA rx, DATA_BLOCKED tx, DATAGRAM tx, STREAM tx.
    paths: [[u64; 12]; 2],
    offsets: [Option<offset::Cut>; 2],
}

impl Sample {
    fn report_offsets(&self, tick: usize) {
        for (side, cut) in self.offsets.iter().enumerate() {
            if let Some(cut) = cut {
                println!(
                    "offset_cut tick={tick} side={side} at_ns={} submitted={} verified={} bridge={:?}",
                    cut.ns, self.offered, self.delivered, cut.stats
                );
            }
        }
    }
}

fn sample(
    c: [&Connection; 2],
    sides: &[Side; 2],
    work: &Work,
    ledger: Option<&udp::Ledger>,
) -> Sample {
    let at = Instant::now();
    let stats = c.map(Connection::stats);
    if let Some(l) = ledger {
        l.sample(&stats, at);
    }
    let row = Sample {
        at,
        offered: work.submitted.get(),
        delivered: work.verified.get(),
        raw: sides.each_ref().map(|s| s.raw.get()),
        legs: sides
            .each_ref()
            .map(|s| [s.host.counts.get(), s.proxy.counts.get()]),
        offsets: sides
            .each_ref()
            .map(|s| s.proxy.offset.as_ref().map(|p| p.cut(at))),
        paths: stats.map(|s| {
            let p = s.path;
            [
                s.udp_tx.bytes,
                s.udp_rx.bytes,
                p.lost_packets,
                p.cwnd,
                p.rtt.as_micros() as u64,
                p.current_mtu.into(),
                p.black_holes_detected,
                s.frame_tx.stream_data_blocked,
                s.frame_rx.max_stream_data,
                s.frame_tx.data_blocked,
                s.frame_tx.datagram,
                s.frame_tx.stream,
            ]
        }),
    };
    if let Some(tape) = ledger.and_then(|l| l.tape.as_ref()) {
        tape.cut(&row, stats.map(|s| [s.frame_tx.stream, s.frame_rx.stream]));
    }
    row
}

fn route(split: bool, before: &Sample, after: &Sample) -> bool {
    route_with_loss(split, false, before, after)
}

fn route_with_loss(split: bool, loss: bool, before: &Sample, after: &Sample) -> bool {
    // The local meters are fresh at t=0. Only compare totals after both hosts and wires drain.
    let fresh = if loss && !split {
        RawCounts::for_loss()
    } else {
        RawCounts::default()
    };
    if before.legs != [[Counts::default(); 2]; 2] || before.raw != [fresh; 2] {
        return false;
    }
    (0..2).all(|i| {
        let [host, proxy] = after.legs[i];
        let a = before.paths[i];
        let b = after.paths[i];
        host.ip_rx > 0
            && host.ip_tx > 0
            && if split {
                after.raw[i] == RawCounts::default()
                    && proxy.ip_rx == host.ip_tx
                    && proxy.ip_tx == host.ip_rx
                    && b[10] == a[10]
                    && b[11] > a[11]
            } else {
                let remote = after.legs[1 - i][0];
                let tx = after.raw[i];
                let rx = after.raw[1 - i];
                proxy == Counts::default()
                    && host.ip_tx == tx.ip_submitted
                    && remote.ip_rx == rx.ip_delivered
                    && tx.frames_accepted >= tx.ip_submitted
                    && b[10].checked_sub(a[10]) == Some(tx.frames_accepted)
                    && if loss {
                        // Each TCP retry has a new IP sequence; holes are expected here.
                        rx.unique_subset(tx.ip_submitted)
                            && remote.ip_rx <= host.ip_tx
                            && rx.ip_delivered <= rx.frames_read
                            && rx.frames_read <= tx.frames_accepted
                    } else {
                        host.ip_tx == remote.ip_rx
                            && rx.complete()
                            && tx.frames_accepted == rx.frames_read
                    }
            }
    })
}

fn validity(rtt: Duration, routed: bool, on_time: bool, elapsed: Duration) -> &'static str {
    if !(Duration::from_millis(75)..=Duration::from_millis(90)).contains(&rtt) {
        "INVALID_RTT"
    } else if !routed {
        "INVALID_ROUTE"
    } else if !on_time || elapsed < Duration::from_secs(15) {
        "INVALID_WINDOW"
    } else {
        "VALID"
    }
}

fn verdict(
    rtt: Duration,
    routed: bool,
    on_time: bool,
    elapsed: Duration,
    bytes: u64,
) -> &'static str {
    let status = validity(rtt, routed, on_time, elapsed);
    if status == "VALID"
        && u128::from(bytes) * 8_000_000_000 < u128::from(FLOOR_BPS) * elapsed.as_nanos()
    {
        "BELOW_85"
    } else {
        status
    }
}

#[cfg(target_os = "linux")]
struct PacingTrace<'a> {
    wire: &'a udp::NativeWire,
    ticks: Vec<PacingTick>,
}

#[cfg(target_os = "linux")]
struct PacingTick {
    clock_ns: u64,
    packets: u64,
    payload: u64,
    rate: Option<u64>,
    cwnd: u64,
    rtt_us: u128,
}

#[cfg(target_os = "linux")]
impl<'a> PacingTrace<'a> {
    fn new(wire: &'a udp::NativeWire) -> Self {
        Self {
            wire,
            ticks: Vec::with_capacity(1 + COLD + WARM),
        }
    }

    fn sample(&mut self, c: &Connection, tick: usize) {
        assert_eq!(self.ticks.len(), tick);
        let mut t = std::mem::MaybeUninit::<nix::libc::timespec>::uninit();
        // SAFETY: clock_gettime initializes the supplied timespec on success.
        assert_eq!(
            unsafe { nix::libc::clock_gettime(nix::libc::CLOCK_MONOTONIC, t.as_mut_ptr()) },
            0
        );
        // SAFETY: the call returned success.
        let t = unsafe { t.assume_init() };
        let sec = u64::try_from(t.tv_sec).unwrap();
        let ns = u64::try_from(t.tv_nsec).unwrap();
        assert!(ns < 1_000_000_000);
        let clock_ns = sec
            .checked_mul(1_000_000_000)
            .and_then(|s| s.checked_add(ns))
            .unwrap();
        let (packets, payload) = self.wire.reported_offered();
        let rate = c.congestion_state().metrics().pacing_rate;
        let path = c.stats().path;
        self.ticks.push(PacingTick {
            clock_ns,
            packets,
            payload,
            rate,
            cwnd: path.cwnd,
            rtt_us: path.rtt.as_micros(),
        });
    }
}

#[cfg(target_os = "linux")]
impl Drop for PacingTrace<'_> {
    fn drop(&mut self) {
        // Keep formatting and log I/O outside the observed window, even on timeout.
        for (tick, t) in self.ticks.iter().enumerate() {
            let rate = t.rate.map_or_else(|| "none".to_owned(), |r| r.to_string());
            println!(
                "C5_NATIVE_TX mono_ns={} tick={tick} side=0 udp_packets={} udp_bytes={} pacing_bps={rate} cwnd_bytes={} srtt_us={}",
                t.clock_ns, t.packets, t.payload, t.cwnd, t.rtt_us
            );
        }
    }
}

enum LedgerSource<'a> {
    Software(Option<&'a udp::Ledger>),
    #[cfg(target_os = "linux")]
    VethPending {
        pacing: Option<&'a udp::NativeWire>,
        send_window_cap: Option<u64>,
        adaptive: bool,
    },
}

async fn measure(
    arm: Arm,
    peers: [PeerId; 2],
    c: [&Connection; 2],
    rtt: Duration,
    trace: &mut Vec<Sample>,
    evidence: LedgerSource<'_>,
    trial: Trial,
) -> io::Result<&'static str> {
    #[cfg(target_os = "linux")]
    let mut pacing = match &evidence {
        LedgerSource::VethPending {
            pacing: Some(wire), ..
        } => Some(PacingTrace::new(wire)),
        _ => None,
    };
    let (ledger, external_ledger, send_window_cap, adaptive) = match evidence {
        LedgerSource::Software(l) => (l, false, None, false),
        #[cfg(target_os = "linux")]
        LedgerSource::VethPending {
            send_window_cap,
            adaptive,
            ..
        } => (None, true, send_window_cap, adaptive),
    };
    let loss = trial.network().1 > 0;
    let mut sides = [Side::new(), Side::new()];
    if adaptive {
        for side in &mut sides {
            side.adaptive = true;
        }
    }
    let offsets = trial == Trial::Offsets || trial.traces_stream();
    if offsets {
        let zero = Instant::now();
        for side in &mut sides {
            side.proxy.offset = Some(offset::Probe::new(zero));
            if trial.traces_stream() {
                side.proxy.expected_stream = Some(stream::business());
            }
        }
    }
    if loss && !arm.split {
        for side in &sides {
            side.raw.set(RawCounts::for_loss());
        }
    }
    let (src, client) = mailbox(1);
    let (dst, server) = mailbox(1);
    let work = Work::default();
    let traffic = async {
        tokio::try_join!(
            side(0, arm.split, peers[0], c[0], client, Some(&sides[0])),
            side(1, arm.split, peers[1], c[1], server, Some(&sides[1])),
            bulk(src, dst, &work)
        )
    };
    tokio::pin!(traffic);
    let mut on_time = true;
    let step = Duration::from_millis(STEP_MS);
    let send_cap = send_window_cap.unwrap_or((4 * BDP) as u64);
    let mut delay = [DelayWindow::new(send_cap); 2];
    let mut snapshot = || {
        let row = sample(c, &sides, &work, ledger);
        if matches!(trial, Trial::Screen { .. }) {
            for (i, side) in sides.iter().enumerate() {
                let cwnd = row.paths[i][3];
                // Keep enough whole chunks available to fill cwnd and avoid app-limited startup.
                side.host
                    .write_limit
                    .set((cwnd + CHUNK as u64).min(HOST as u64) as usize);
                if adaptive {
                    let rx_stream = c[i].stats().frame_rx.stream;
                    c[i].set_send_window(adaptive_send_window(
                        &mut delay[i],
                        cwnd,
                        row.paths[i][4],
                        row.paths[i][2],
                        row.paths[i][11],
                        rx_stream,
                        send_cap,
                    ));
                } else {
                    apply_capped_send_window(c[i], cwnd, send_cap);
                }
            }
        }
        row
    };
    trace.push(snapshot());
    #[cfg(target_os = "linux")]
    if let Some(t) = &mut pacing {
        t.sample(c[0], 0);
    }

    for ticks in [COLD, WARM] {
        let start = trace.last().unwrap().at;
        for i in 1..=ticks {
            let due = start + step * i as u32;
            tokio::select! {
                biased;
                _ = sleep_until(due.into()) => {}
                done = &mut traffic => { done?; return Err(gone("premature completion")); }
            }
            let row = snapshot();
            on_time &= row.at >= due && row.at < due + step;
            trace.push(row);
            #[cfg(target_os = "linux")]
            if let Some(t) = &mut pacing {
                t.sample(c[0], trace.len() - 1);
            }
        }
    }
    work.stop.set(true);
    if trial == Trial::CubicDrain {
        let mut next = Instant::now();
        loop {
            tokio::select! {
                done = &mut traffic => { done?; break; }
                _ = sleep_until(next.into()) => {
                    // Extra drain diagnostics are not timed ledger samples.
                    let row = sample(c, &sides, &work, None);
                    println!("cubic_drain elapsed_ms={} submitted={} verified={} paths={:?} legs={:?}",
                        row.at.duration_since(trace.last().unwrap().at).as_millis(),
                        row.offered, row.delivered, row.paths, row.legs);
                    next = row.at + Duration::from_secs(1);
                }
            }
        }
    } else if matches!(trial, Trial::Screen { .. }) && adaptive {
        // Keep adjusting send_window during drain so a late loss spike or reverse REPLY stream
        // is never pinned to a stale tick-250 window.
        let mut next = Instant::now() + step;
        loop {
            tokio::select! {
                done = &mut traffic => { done?; break; }
                _ = sleep_until(next.into()) => {
                    let now = Instant::now();
                    for (i, conn) in c.iter().enumerate() {
                        let st = conn.stats();
                        conn.set_send_window(adaptive_send_window(
                            &mut delay[i],
                            st.path.cwnd,
                            st.path.rtt.as_micros() as u64,
                            st.path.lost_packets,
                            st.frame_tx.stream,
                            st.frame_rx.stream,
                            send_cap,
                        ));
                    }
                    next = now + step;
                }
            }
        }
    } else {
        traffic.await?;
    }
    let strict_ledger = offsets
        || matches!(
            trial,
            Trial::Screen { .. } | Trial::Polls | Trial::CubicDrain
        );
    let socket_cut = if let Some(l) = ledger.filter(|_| strict_ledger) {
        l.settle_socket_cut(rtt).await
    } else {
        true
    };
    let end = sample(c, &sides, &work, ledger);
    if offsets {
        end.report_offsets(COLD + WARM + 1);
    }
    let routed = if loss {
        route_with_loss(arm.split, true, &trace[0], &end)
    } else {
        route(arm.split, &trace[0], &end)
    };
    let ledger_ok =
        !strict_ledger || socket_cut && ledger.is_some_and(|l| l.screen_ready(loss, &end.raw));
    println!(
        "drain submitted={} verified={} paths={:?} legs={:?} raw={:?}",
        end.offered, end.delivered, end.paths, end.legs, end.raw
    );
    let warm = &trace[COLD];
    let last = trace.last().unwrap();
    let elapsed = last.at.duration_since(warm.at);
    let bytes = last.delivered - warm.delivered;
    let status = if !arm.split && !routed {
        "UNACCOUNTED"
    } else if !external_ledger && !ledger_ok {
        "INVALID_LEDGER"
    } else if trial == Trial::Polls && !ledger.is_some_and(udp::Ledger::polls_usable) {
        "INVALID_POLLS"
    } else if loss {
        validity(rtt, routed, on_time, elapsed)
    } else {
        verdict(rtt, routed, on_time, elapsed, bytes)
    };
    let tag = if external_ledger {
        "C5_NATIVE_BODY"
    } else {
        trial.tag()
    };
    let screen_field = if external_ledger {
        "body_screen"
    } else {
        "screen"
    };
    let ledger_status = if external_ledger {
        "PENDING_EXTERNAL"
    } else if ledger_ok {
        "true"
    } else {
        "false"
    };
    println!(
        "{tag} {arm:?} echo_ns={} route={routed} windows={on_time} warm_ns={} warm_bytes={bytes} warm_mbps={:.6} final_verified={} {screen_field}={status} native=BLOCKED ledger_ok={ledger_status}",
        rtt.as_nanos(),
        elapsed.as_nanos(),
        bytes as f64 * 8e-6 / elapsed.as_secs_f64(),
        end.delivered
    );
    Ok(status)
}

// Each probe and each bulk arm owns a fresh hop, endpoint pair, certificate pair and binding.
async fn link_run<T>(
    arm: Arm,
    ledger: Option<&udp::Ledger>,
    trial: Trial,
    run: impl AsyncFnOnce([PeerId; 2], [&Connection; 2]) -> io::Result<T>,
) -> io::Result<T> {
    let pair = quic::Pair::new();
    // Complete the platform capacity check before Quinn's shared test builder unwraps listen().
    #[cfg(target_os = "linux")]
    let prepared = if ledger.is_some() && trial.buffered() {
        super::kernel::take_prepared()
    } else {
        None
    };
    #[cfg(not(target_os = "linux"))]
    let prepared: Option<[std::net::UdpSocket; 3]> = None;
    let is_prepared = prepared.is_some();
    let (mut measured, prepared_hop) = if let Some([a, b, hop]) = prepared {
        // Each FD and exact effective capacity were kernel-verified as one authenticated bundle.
        ([Some(a), Some(b)], Some(hop))
    } else if ledger.is_some() {
        (
            [
                Some(udp::bind_endpoint(0, trial.buffered())?),
                Some(udp::bind_endpoint(1, trial.buffered())?),
            ],
            None,
        )
    } else {
        ([None, None], None)
    };
    let eps = [0, 1].map(|i| {
        let configure = |cfg: &mut quinn::TransportConfig| {
            trial.configure_credit(i, cfg);
            if arm.bbr {
                cfg.congestion_controller_factory(Arc::new(BbrConfig::default()));
            }
        };
        match ledger {
            Some(l) => pair.endpoint_with(i, link::MTU, configure, |sc, addr| {
                assert_eq!(addr, std::net::SocketAddr::from(([127, 0, 0, 1], 0)));
                l.listen(
                    i,
                    sc,
                    measured[i].take().expect("already bound and checked"),
                )
            }),
            None => pair.configured_endpoint(i, link::MTU, configure),
        }
    });
    let socket = if let Some(hop) = prepared_hop {
        UdpSocket::from_std(hop)?
    } else {
        UdpSocket::bind("127.0.0.1:0").await?
    };
    let handle = socket2::SockRef::from(&socket);
    if is_prepared {
        assert_eq!(handle.recv_buffer_size()?, udp::BUFFERED_RECV_CAPACITY);
    } else if trial.buffered() {
        udp::set_receive_capacity(&handle, udp::BUFFERED_RECV_CAPACITY)?;
    } else {
        handle.set_recv_buffer_size(4 << 20)?;
    }
    println!("hop_receive_capacity={}", handle.recv_buffer_size()?);
    let dst = socket.local_addr()?;
    let ends = eps.each_ref().map(|ep| ep.local_addr().unwrap());
    let (active, state) = watch::channel(false);
    if let Some(l) = ledger {
        l.set_hop(dst);
    }
    let (seed, pct) = trial.network();
    let hop = link::forward_observed(
        socket,
        ends,
        pct,
        trial.group(),
        seed,
        state,
        |i, stage, len| {
            if let Some(l) = ledger {
                l.observe(i, stage, len);
            }
        },
    );
    tokio::pin!(hop);
    let session = async {
        let bound = pair.bind(&eps, dst, 0, 1, [1, 1]).await;
        assert_eq!(bound.client, 0);
        let c = bound.sessions.each_ref().map(|s| s.connection());
        for conn in c {
            let actual = conn.congestion_state().into_any();
            assert!(if arm.bbr {
                actual.is::<Bbr>()
            } else {
                actual.is::<Cubic>()
            });
        }
        active.send(true).unwrap();
        let result = run([bound.context.server, bound.context.client], c).await;
        bound.close();
        result
    };
    let result = tokio::select! {
        _ = &mut hop => panic!("hop stopped early"),
        out = session => out,
    };
    drop(active);
    println!("link_counts={:?}", hop.await);
    result
}

pub(super) async fn echo(_: [PeerId; 2], [a, b]: [&Connection; 2]) -> io::Result<Duration> {
    let (mut tx, mut reply) = a.open_bi().await.map_err(gone)?;
    let t = Instant::now();
    tx.write_all(b"x").await?;
    tx.finish().map_err(gone)?;
    let (mut tx, mut rx) = b.accept_bi().await.map_err(gone)?;
    let request = rx.read_to_end(1).await.map_err(gone)?;
    assert_eq!(request, b"x");
    tx.write_all(&request).await?;
    tx.finish().map_err(gone)?;
    assert_eq!(reply.read_to_end(1).await.map_err(gone)?, b"x");
    Ok(t.elapsed())
}

async fn calibrate(
    arm: Arm,
    trace: &mut Vec<Sample>,
    ledger: Option<&udp::Ledger>,
    trial: Trial,
) -> io::Result<&'static str> {
    let rtt = link_run(arm, None, Trial::Plain, echo).await?;
    println!("probe_us={}", rtt.as_micros());
    // This runtime polls the entire arm on one thread; never observe the separate echo.
    let _scope = ledger
        .and_then(|l| l.tape.clone())
        .map(tracing::subscriber::set_default);
    link_run(arm, ledger, trial, async |peers, c| {
        measure(
            arm,
            peers,
            c,
            rtt,
            trace,
            LedgerSource::Software(ledger),
            trial,
        )
        .await
    })
    .await
}

#[test]
#[ignore = "release calibration, 0% C5_BDP_DIAG_01 only"]
fn zero_loss() {
    run(Trial::Plain);
}

#[test]
#[ignore = "release calibration, 0% C5_UDP_DIAG_02 only"]
fn zero_injection_udp_ledger() {
    run(Trial::Observed);
}

#[test]
#[ignore = "release calibration with UDP receive polling"]
fn zero_injection_receive_polls() {
    run(Trial::Polls);
}

#[test]
#[ignore = "release Split BBR diagnostic with offset accounting"]
fn bbr_offsets() {
    single(Trial::Offsets);
}

#[test]
#[ignore = "release Split BBR stream trace"]
fn bbr_stream() {
    single(Trial::Stream);
}

#[test]
#[ignore = "release Split BBR stream credit trace"]
fn bbr_stream_credit() {
    single(Trial::StreamCredit);
}

#[test]
#[ignore = "release-only Split CUBIC drain probe, not a throughput acceptance arm"]
fn cubic_drain() {
    if cfg!(debug_assertions) {
        panic!("release only");
    }
    attempt(ARMS[1], Trial::CubicDrain).expect("invalid Split CUBIC drain probe");
}

fn single(trial: Trial) {
    if cfg!(debug_assertions) {
        panic!("release only");
    }
    assert_eq!(trial.network(), (36053030, 15));
    assert!(trial.buffered());
    attempt(
        Arm {
            split: true,
            bbr: true,
        },
        trial,
    )
    .expect("invalid Split BBR diagnostic");
}

fn run(trial: Trial) {
    if cfg!(debug_assertions) {
        panic!("calibrate in release only");
    }
    let tag = trial.tag();
    let valid = ARMS
        .map(|arm| attempt(arm, trial))
        .iter()
        .filter(|r| r.is_ok())
        .count();
    println!("{tag} valid={valid}/4 native=BLOCKED");
    assert_eq!(
        valid,
        ARMS.len(),
        "calibration incomplete; do not progress to loss testing"
    );
}

#[cfg(target_os = "linux")]
pub(super) async fn kernel_smoke(split: bool) -> io::Result<()> {
    let arm = Arm { split, bbr: true };
    link_run(arm, None, Trial::Plain, async |peers, c| {
        kernel_exchange(split, peers, c).await
    })
    .await?;
    println!("kernel_software_smoke native_netem=NOT_RUN gate=NOT_EVALUATED");
    Ok(())
}

#[cfg(target_os = "linux")]
pub(super) async fn kernel_exchange(
    split: bool,
    peers: [PeerId; 2],
    c: [&Connection; 2],
) -> io::Result<()> {
    const TX: usize = 64 * 1024 + 17;
    const RX: usize = 8 * 1024 + 5;
    let sides = [Side::new(), Side::new()];
    let work = Work::default();
    let first = sample(c, &sides, &work, None);
    let (mut src, a) = mailbox(1);
    let (mut dst, b) = mailbox(1);
    let sender = async {
        send(&src.tx, TX, 0).await?;
        verify(&mut src.rx, RX, 1 << 63, None).await
    };
    let receiver = async {
        verify(&mut dst.rx, TX, 0, None).await?;
        send(&dst.tx, RX, 1 << 63).await
    };
    tokio::try_join!(
        sender,
        receiver,
        side(0, split, peers[0], c[0], a, Some(&sides[0])),
        side(1, split, peers[1], c[1], b, Some(&sides[1]))
    )?;
    let last = sample(c, &sides, &work, None);
    if !route(split, &first, &last) {
        return Err(gone("unaccounted native smoke route"));
    }
    println!(
        "kernel_smoke split={split} forward_verified={TX} reverse_verified={RX} route=true legs={:?} raw={:?} gate=NOT_EVALUATED",
        last.legs, last.raw
    );
    Ok(())
}

// Reuse the original measurement window, byte verifier, Raw/Split routing, and threshold.
#[cfg(target_os = "linux")]
pub(super) fn veth_credit(cfg: &mut quinn::TransportConfig) {
    Trial::Screen {
        seed: 36053030,
        pct: 0,
        group: 1,
        mode: weak::Mode::Buffered,
    }
    .configure_credit(0, cfg);
}

#[cfg(target_os = "linux")]
#[allow(clippy::too_many_arguments)]
pub(super) async fn veth_arm(
    split: bool,
    bbr: bool,
    pct: u64,
    peers: [PeerId; 2],
    c: [&Connection; 2],
    rtt: Duration,
    pacing: Option<&udp::NativeWire>,
    send_window_cap: Option<u64>,
    adaptive: bool,
) -> io::Result<()> {
    struct Trace(Vec<Sample>);
    impl Drop for Trace {
        fn drop(&mut self) {
            let Some(first) = self.0.first() else {
                return;
            };
            for (i, row) in self.0.iter().enumerate() {
                println!(
                    "C5_VETH_WINDOW tick={i} t_ns={} submitted={} verified={}",
                    row.at.duration_since(first.at).as_nanos(),
                    row.offered,
                    row.delivered
                );
            }
        }
    }
    let mut trace = Trace(Vec::with_capacity(1 + COLD + WARM));
    let trial = Trial::Screen {
        seed: 36053030,
        pct,
        group: 1,
        mode: weak::Mode::Buffered,
    };
    let decision = measure(
        Arm { split, bbr },
        peers,
        c,
        rtt,
        &mut trace.0,
        LedgerSource::VethPending {
            pacing,
            send_window_cap,
            adaptive,
        },
        trial,
    )
    .await;
    let verdict = decision?;
    if verdict != "VALID" || trace.0.len() != 1 + COLD + WARM {
        return Err(io::Error::other(format!(
            "native {pct}% measurement invalid: {verdict}"
        )));
    }
    let threshold_bps = if pct == 0 {
        FLOOR_BPS
    } else {
        weak::floor(pct)
    };
    println!(
        "C5_NATIVE_CANDIDATE samples={} threshold_bps={threshold_bps} ledger=PENDING_QDISC",
        trace.0.len()
    );
    Ok(())
}

#[cfg(target_os = "linux")]
pub(super) fn kernel_buffer_size() -> usize {
    udp::BUFFERED_RECV_CAPACITY
}
#[cfg(target_os = "linux")]
pub(super) fn kernel_arm(split: bool, prepared: bool) {
    if cfg!(debug_assertions) {
        panic!("release only");
    }
    let trial = Trial::Screen {
        seed: 36053030,
        pct: 15,
        group: 1,
        mode: weak::Mode::Buffered,
    };
    let result = attempt(ARMS[if split { 3 } else { 2 }], trial);
    println!(
        "C5_KERNEL_DIAG split={split} prepared_buffers={prepared} result={result:?} native_netem=NOT_RUN gate=NOT_EVALUATED"
    );
    result.expect("invalid kernel endpoint diagnostic");
}

fn within_arm_budget(elapsed: Duration, row: weak::Row) -> weak::Row {
    if elapsed > ARM_LIMIT {
        Err("TIMEOUT")
    } else {
        row
    }
}

fn attempt(arm: Arm, trial: Trial) -> weak::Row {
    let tag = trial.tag();
    let (seed, pct) = trial.network();
    let floor = if pct == 0 {
        FLOOR_BPS
    } else {
        weak::floor(pct)
    };
    println!(
        "{tag} start {arm:?} loss_pct={pct} model_bps={MODEL_BPS} bdp={BDP} host_ring={HOST} proxy_ring={PROXY} floor_bps={floor} seed={seed} group={}",
        trial.group()
    );
    // Only completed snapshots survive an aborted arm. Never reuse its runtime or sockets.
    let mut trace = Vec::with_capacity(1 + COLD + WARM);
    let ledger = match trial {
        Trial::Plain => None,
        Trial::Polls => Some(udp::Ledger::with_polls()),
        Trial::Stream | Trial::StreamCredit => {
            let mut l = udp::Ledger::new();
            l.tape = Some(stream::Tape::new());
            Some(l)
        }
        Trial::Screen { .. } | Trial::Observed | Trial::Offsets | Trial::CubicDrain => {
            Some(udp::Ledger::new())
        }
    };
    // A cooperative timer can lose a race with a long, successful last poll.
    let started = Instant::now();
    let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(async {
                timeout(
                    ARM_LIMIT,
                    calibrate(arm, &mut trace, ledger.as_ref(), trial),
                )
                .await
            })
    }));
    let elapsed = started.elapsed();
    for (i, row) in trace.iter().enumerate() {
        row.report_offsets(i);
        println!(
            "tick={i} t_ns={} submitted={} verified={} paths={:?} legs={:?} raw={:?}",
            row.at.duration_since(trace[0].at).as_nanos(),
            row.offered,
            row.delivered,
            row.paths,
            row.legs,
            row.raw
        );
    }
    if let Some(ledger) = &ledger {
        ledger.report();
    }
    let result = match outcome {
        Ok(Ok(Ok("VALID"))) if trace.len() == 1 + COLD + WARM => {
            let warm = &trace[COLD];
            let last = &trace[COLD + WARM];
            Ok(weak::Warm {
                bytes: last.delivered - warm.delivered,
                ns: last.at.duration_since(warm.at).as_nanos(),
            })
        }
        Ok(Ok(Ok("VALID"))) => Err("INVALID_SAMPLES"),
        Ok(Ok(Ok(reason))) => Err(reason),
        Ok(Err(_)) => Err("TIMEOUT"),
        Ok(Ok(Err(err))) => {
            println!("execution_error={err:?}");
            if trace.is_empty() && err.kind() == io::ErrorKind::Unsupported {
                Err("INVALID_PREREQUISITE")
            } else {
                Err("INVALID_IO")
            }
        }
        Err(_) => Err("PANIC"),
    };
    let result = within_arm_budget(elapsed, result).and_then(|warm| {
        if trial.traces_stream() {
            ledger
                .as_ref()
                .and_then(|l| l.tape.as_ref())
                .ok_or("MISSING_TRACE")?
                .report(tag)?;
        }
        Ok(warm)
    });
    let status = match result {
        Ok(_) => "VALID",
        Err("TIMEOUT" | "INVALID_IO" | "PANIC" | "INVALID_SAMPLES") => "INVALID_EXECUTION",
        Err(_) => "INVALID_SCREEN",
    };
    println!(
        "{tag} {arm:?} status={status} samples={} native=BLOCKED result={result:?} arm_elapsed_ns={}",
        trace.len(),
        elapsed.as_nanos()
    );
    result
}

mod bulk_tests {
    use super::*;
    use std::{
        pin::pin,
        task::{Context, Poll, Waker},
    };

    #[test]
    fn stop_during_reservation_drains_one_block_and_validates_reply() {
        let (a, b) = mailbox(1);
        let work = Work::default();
        let mut run = pin!(bulk(a, b, &work));
        let mut cx = Context::from_waker(Waker::noop());
        assert!(run.as_mut().poll(&mut cx).is_pending());
        assert_eq!(work.submitted.get(), CHUNK as u64);
        work.stop.set(true);
        for _ in 0..2 * (REPLY.div_ceil(CHUNK) + 2) {
            if let Poll::Ready(result) = run.as_mut().poll(&mut cx) {
                result.unwrap();
                assert_eq!(work.submitted.get(), CHUNK as u64);
                assert_eq!(work.verified.get(), work.submitted.get());
                return;
            }
        }
        panic!("half-close stalled");
    }

    #[test]
    fn losing_either_writer_is_not_fin() {
        for reply in [false, true] {
            let (a, client) = mailbox(1);
            let (b, server) = mailbox(1);
            if reply {
                drop(client.tx);
            } else {
                drop(server.tx);
            }
            let work = Work::default();
            let mut run = pin!(bulk(a, b, &work));
            let Poll::Ready(Err(e)) = run.as_mut().poll(&mut Context::from_waker(Waker::noop()))
            else {
                panic!("lost writer not detected");
            };
            assert_eq!(e.kind(), io::ErrorKind::BrokenPipe);
        }
    }

    fn inject(stop: bool, submitted: u64, data: Bytes) {
        let (a, _client) = mailbox(1);
        let (b, server) = mailbox(2);
        let work = Work::default();
        work.stop.set(stop);
        work.submitted.set(submitted);
        if !data.is_empty() {
            server.tx.try_send(data).unwrap();
        }
        server.tx.try_send(Bytes::new()).unwrap();
        let mut run = pin!(bulk(a, b, &work));
        let _ = run.as_mut().poll(&mut Context::from_waker(Waker::noop()));
    }

    #[test]
    #[should_panic(expected = "offset 15")]
    fn repeated_word() {
        inject(true, 16, Bytes::from_static(&[0; 16]));
    }

    #[test]
    #[should_panic(expected = "early FIN")]
    fn before_stop() {
        inject(false, 0, Bytes::from_static(&[0; 8]));
    }

    #[test]
    #[should_panic(expected = "empty bulk")]
    fn empty() {
        inject(true, 0, Bytes::new());
    }

    #[test]
    #[should_panic(expected = "inconsistent FIN")]
    fn short() {
        inject(true, CHUNK as u64, Bytes::from_static(&[0; 8]));
    }
}

#[test]
fn screen_bounds_both_directions_and_credit_diagnostic_changes_only_the_receiver() {
    // Pinned Quinn exposes the private window fields via Debug, not getters.
    let config = |trial: Trial, i| {
        let mut cfg = quinn::TransportConfig::default();
        trial.configure_credit(i, &mut cfg);
        format!("{cfg:?}")
    };
    let mut expected = quinn::TransportConfig::default();
    let default = format!("{expected:?}");
    expected.stream_receive_window(1_250_000u32.into());
    assert_eq!(default, format!("{expected:?}"));
    expected.stream_receive_window(2_500_000u32.into());
    let doubled = format!("{expected:?}");
    expected
        .stream_receive_window(4_000_000u32.into())
        .receive_window(4_000_000u32.into())
        .send_window(4_000_000);
    let screen = format!("{expected:?}");
    assert_ne!(default, doubled);
    for i in [0, 1] {
        for trial in [
            Trial::Plain,
            Trial::Observed,
            Trial::Polls,
            Trial::Offsets,
            Trial::Stream,
        ] {
            assert_eq!(config(trial, i), default);
        }
        for mode in [weak::Mode::Original, weak::Mode::Buffered] {
            let trial = Trial::Screen {
                seed: 36053030,
                pct: 15,
                group: 1,
                mode,
            };
            assert_eq!(config(trial, i), screen);
        }
    }
    let trial = Trial::StreamCredit;
    assert_eq!(config(trial, 0), default);
    assert_eq!(config(trial, 1), doubled);
    assert!(trial.traces_stream() && trial.buffered());
    assert_eq!(trial.network(), Trial::Stream.network());
    assert_eq!(trial.tag(), "C5_STREAM_CREDIT_DIAG_11");
    assert_eq!(Trial::Stream.tag(), "C5_STREAM_DIAG_10");
}

#[test]
fn monotonic_budget_rejects_a_successful_late_poll() {
    let successful = Ok(weak::Warm {
        bytes: 180_000_000,
        ns: 15_000_000_000,
    });
    let limit = Duration::from_secs(45);
    let ns = Duration::from_nanos(1);
    assert!(within_arm_budget(limit - ns, successful).is_ok());
    assert!(within_arm_budget(limit, successful).is_ok());
    assert_eq!(
        within_arm_budget(limit + ns, successful).unwrap_err(),
        "TIMEOUT"
    );
    assert_eq!(
        within_arm_budget(limit, Err("TIMEOUT")).unwrap_err(),
        "TIMEOUT"
    );
    assert_eq!(
        within_arm_budget(limit + ns, Err("INVALID_IO")).unwrap_err(),
        "TIMEOUT"
    );
}

#[test]
fn calibration_floor_is_applied_to_unrounded_sink_bytes() {
    let rtt = Duration::from_millis(80);
    let warm = Duration::from_secs(15);
    let check = |n, t| verdict(rtt, true, true, t, n);
    assert_eq!(check(159_375_000, warm), "VALID");
    assert_eq!(check(159_374_999, warm), "BELOW_85");
    assert_eq!(
        check(159_375_000, warm + Duration::from_nanos(1)),
        "BELOW_85"
    );
    assert_eq!(check(0, warm), "BELOW_85");
    assert_eq!(
        check(159_375_000, warm - Duration::from_nanos(1)),
        "INVALID_WINDOW"
    );
    assert_eq!(
        verdict(rtt, true, false, warm, 160_000_000),
        "INVALID_WINDOW"
    );
    assert_eq!(
        verdict(rtt, false, true, warm, 160_000_000),
        "INVALID_ROUTE"
    );
    for ms in [74, 91] {
        assert_eq!(
            verdict(Duration::from_millis(ms), true, true, warm, 160_000_000),
            "INVALID_RTT"
        );
    }
}

#[test]
fn roles_do_not_share_a_window_budget_or_route() {
    let side = Side::new();
    assert_eq!(
        (BDP, side.host.ring, side.proxy.ring),
        (1_000_000, 2 << 20, 16 << 10)
    );
    let sample = || Sample {
        offsets: [None; 2],
        at: Instant::now(),
        offered: 0,
        delivered: 0,
        legs: Default::default(),
        raw: Default::default(),
        paths: [[0; 12]; 2],
    };
    let before = sample();
    let mut after = sample();
    let host = Counts {
        ip_tx: 3,
        ip_rx: 2,
        ..Counts::default()
    };
    let peer = Counts {
        ip_tx: 2,
        ip_rx: 3,
        ..Counts::default()
    };
    after.legs = [[host, Counts::default()], [peer, Counts::default()]];
    // The two directions can have different IP and frame counts due to C1 fragmentation.
    for (i, frames) in [4, 3].into_iter().enumerate() {
        after.paths[i][10] = frames;
        after.raw[i].frames_accepted = frames;
        after.raw[i].ip_submitted = after.legs[i][0].ip_tx;
        after.raw[1 - i].frames_read = frames;
        for seq in 1..=after.legs[i][0].ip_tx {
            after.raw[1 - i].delivered(seq);
        }
    }
    assert!(route(false, &before, &after));
    assert!(!route(true, &before, &after));
    let with_completions = |i: usize, seqs: &[u64]| {
        let mut raw = RawCounts::default();
        raw.ip_submitted = after.raw[i].ip_submitted;
        raw.frames_accepted = after.raw[i].frames_accepted;
        raw.frames_read = after.raw[i].frames_read;
        for &seq in seqs {
            raw.delivered(seq);
        }
        raw
    };
    for i in 0..2 {
        let mut missing = after.clone();
        missing.legs[i][0].ip_rx -= 1;
        assert!(!route(false, &before, &missing));
        let mut missing = after.clone();
        missing.raw[i].frames_read -= 1;
        assert!(!route(false, &before, &missing));
        let mut zero = after.clone();
        zero.legs[i][0].ip_tx = 0;
        zero.legs[1 - i][0].ip_rx = 0;
        assert!(!route(false, &before, &zero));
    }
    // One omitted sequence, no fake completions. The UDP-level ledger is tested separately.
    let mut initial = before.clone();
    initial.raw = [RawCounts::for_loss(); 2];
    let observed = |i: usize, seqs: [u64; 2]| {
        let mut raw = RawCounts::for_loss();
        raw.ip_submitted = after.raw[i].ip_submitted;
        raw.frames_accepted = after.raw[i].frames_accepted;
        raw.frames_read = 2;
        for seq in seqs {
            raw.delivered(seq);
        }
        raw
    };
    let mut gap = after.clone();
    gap.legs[1][0].ip_rx = 2;
    gap.raw = [observed(0, [2, 1]), observed(1, [1, 3])];
    assert!(!route(false, &before, &gap));
    assert!(route_with_loss(false, true, &initial, &gap));
    assert!(!route_with_loss(true, true, &initial, &gap));
    for i in 0..2 {
        let bound = gap.raw[1 - i].ip_submitted;
        for seqs in [[1, 1], [0, 1], [1, bound + 1]] {
            let mut bad = gap.clone();
            bad.raw[i] = observed(i, seqs);
            assert!(!route_with_loss(false, true, &initial, &bad));
        }
        let mut bad = gap.clone();
        bad.paths[i][10] -= 1;
        assert!(!route_with_loss(false, true, &initial, &bad));
        let mut bad = gap.clone();
        bad.raw[i].frames_read = 0;
        assert!(!route_with_loss(false, true, &initial, &bad));
        let mut bad = gap.clone();
        bad.raw[i].ip_submitted += 1;
        assert!(!route_with_loss(false, true, &initial, &bad));
        let mut bad = gap.clone();
        bad.legs[i][0].ip_rx -= 1;
        assert!(!route_with_loss(false, true, &initial, &bad));
    }
    let mut balanced = after.clone();
    balanced.legs[0][0].ip_rx += 1;
    balanced.legs[1][0].ip_rx -= 1;
    // Local counters still match and totals balance; only cross-direction IP checks catch it.
    balanced.raw = [
        with_completions(0, &[1, 2, 3]),
        with_completions(1, &[1, 2]),
    ];
    assert!(!route(false, &before, &balanced));
    let mut duplicate = after.clone();
    duplicate.raw[1] = with_completions(1, &[1, 3, 3]);
    assert!(!route(false, &before, &duplicate));
    let mut reused = before.clone();
    reused.legs[0][0].ip_tx = 1;
    assert!(!route(false, &reused, &after));
    after.raw = Default::default();
    for i in 0..2 {
        after.paths[i][10] = 0;
        after.paths[i][11] = 1;
        after.legs[i][1] = after.legs[1 - i][0];
    }
    assert!(!route(false, &before, &after));
    assert!(route(true, &before, &after));
    assert!(route_with_loss(true, true, &before, &after));
    after.legs[0][1].ip_tx -= 1;
    assert!(!route_with_loss(true, true, &before, &after));
    assert!(!route(true, &before, &after));
}

#[test]
fn completed_ip_sequences_allow_bounded_reordering_not_gaps_or_replays() {
    let mut raw = RawCounts::default();
    raw.delivered(2);
    assert!(!raw.complete());
    raw.delivered(1);
    assert!(raw.complete());
    raw.delivered(1);
    assert!(!raw.complete());
    let mut gap = RawCounts::default();
    gap.delivered(129);
    assert!(!gap.complete());
}

#[test]
fn capped_send_window_bounds_diagnostic_and_default_ceilings() {
    assert_eq!(capped_send_window(0, 4_000_000), CHUNK as u64);
    assert_eq!(capped_send_window(1_000_000, 4_000_000), 2_000_000);
    assert_eq!(capped_send_window(2_500_000, 4_000_000), 4_000_000);
    assert_eq!(capped_send_window(1_000_000, 1_400_000), 1_400_000);
    assert_eq!(capped_send_window(500_000, 1_400_000), 1_000_000);
    assert_eq!(capped_send_window(100_000, 0), CHUNK as u64);
}

#[test]
fn delay_window_ramps_without_hardcoded_bdp_and_pulls_back_on_queue_growth() {
    let mut w = DelayWindow::new(4_000_000);
    // Zero RTT sample on a clean path stays at initial 2*CHUNK (<= cwnd + 4*CHUNK) without poisoning min_rtt.
    assert_eq!(w.update(16_384, 0, 0), 2 * CHUNK as u64);
    assert_eq!(w.min_rtt_us, 0);
    // Flat 80 ms RTT grows multiplicatively (+25%/tick) up to cwnd ceiling.
    let mut cur = w.update(2_000_000, 80_000, 0);
    for _ in 0..19 {
        let next = w.update(2_000_000, 80_000, 0);
        assert!(next > cur);
        cur = next;
    }
    assert!((1_000_000..=4_000_000).contains(&cur));
    // Clean buffer zone (82.5 ms < rtt <= 85 ms) grows additively by 2*CHUNK.
    let add = w.update(2_000_000, 84_000, 0);
    assert_eq!(
        add,
        (cur + 2 * CHUNK as u64).min(2_000_000 + 4 * CHUNK as u64)
    );
    // Clean queueing delay above target (85 ms) pulls back proportionally by target/rtt.
    let reduced = w.update(2_000_000, 120_000, 0);
    assert_eq!(
        reduced,
        (((u128::from(add) * 85_000) / 120_000) as u64).min(2_000_000 + 4 * CHUNK as u64)
    );
    // Active newly-reported loss widens jitter headroom (target_q = min_rtt/3 = 26.666 ms -> 106.666 ms) and 3*cwnd ceiling.
    let loss_grow = w.update(1_000_000, 100_000, 5);
    assert_eq!(
        loss_grow,
        (reduced + 4 * CHUNK as u64).min(3_000_000 + 4 * CHUNK as u64)
    );
    // After the clean cooldown expires with no new losses, return to the clean target_q
    // and keep steady-state growth capped at +1/16 (min 2*CHUNK) instead of +1/4.
    for _ in 0..DelayWindow::LOSS_COOLDOWN_TICKS {
        w.update(1_000_000, 80_000, 5);
    }
    let clean_again = w.update(1_000_000, 80_000, 5);
    assert!(clean_again <= 1_000_000 + 4 * CHUNK as u64);
    let clean_probe = w.update(2_000_000, 80_000, 5);
    assert_eq!(
        clean_probe,
        clean_again + (clean_again / 16).max(2 * CHUNK as u64)
    );
    // Counter reset rebuilds baseline without falsely triggering loss mode.
    w.update(2_000_000, 80_000, 2);
    assert_eq!(w.prev_lost_packets, 2);
    assert_eq!(w.loss_cooldown_ticks, 0);
    // Active loss restores fast +1/4 recovery even after probing the queue.
    let before_loss = w.window;
    let loss_probe = w.update(2_000_000, 80_000, 3);
    assert_eq!(
        loss_probe,
        before_loss + (before_loss / 4).max(CHUNK as u64)
    );
    // Never drops below CHUNK even under extreme RTT spikes.
    let floor = w.update(2_000_000, 10_000_000_000, 3);
    assert_eq!(floor, CHUNK as u64);
}

#[test]
fn delay_window_caps_small_cwnd_loss_backlog_without_shrinking_large_cwnd() {
    let initial = DelayWindow::new(4_000_000);
    assert_eq!(initial.window, 2 * CHUNK as u64);

    let mut small = DelayWindow::new(4_000_000);
    let _ = small.update(32_768, 80_000, 0);
    let mut small_val = 0;
    for seq in 1..=20 {
        small_val = small.update(32_768, 80_000, seq);
    }
    assert_eq!(small_val, 32_768 * 2 + CHUNK as u64);

    let mut large = DelayWindow::new(4_000_000);
    let _ = large.update(1_000_000, 80_000, 0);
    let mut large_val = 0;
    for seq in 1..=40 {
        large_val = large.update(1_000_000, 80_000, seq);
    }
    assert_eq!(large_val, 1_000_000 * 3 + 4 * CHUNK as u64);
}

#[test]
fn adaptive_send_window_bounds_fresh_sender_and_preserves_small_reply() {
    let cap = 4_000_000;
    let mut sender = DelayWindow::new(cap);
    // Fresh forward sender (tx=0, rx=0) must immediately use DelayWindow, not send_cap.
    assert_eq!(
        adaptive_send_window(&mut sender, 16_384, 0, 0, 0, 0, cap),
        2 * CHUNK as u64
    );
    // SESSION_BIND leaves both sides at (tx=1, rx=1); forward sender must stay in DelayWindow.
    assert_eq!(
        adaptive_send_window(&mut sender, 16_384, 0, 0, 1, 1, cap),
        2 * CHUNK as u64
    );
    // Active forward sender (tx=20, rx=1) stays in DelayWindow.
    assert_eq!(
        adaptive_send_window(&mut sender, 16_384, 0, 0, 20, 1, cap),
        2 * CHUNK as u64
    );

    let mut responder = DelayWindow::new(cap);
    // Responder (rx > tx, tx < SMALL_REPLY_STREAM_FRAMES) keeps >= 128 KiB even under loss/high RTT.
    assert_eq!(
        adaptive_send_window(&mut responder, 14_720, 400_000, 50, 1, 10, cap),
        SMALL_REPLY_SEND_WINDOW
    );
    assert_eq!(
        adaptive_send_window(
            &mut responder,
            256_000,
            400_000,
            51,
            SMALL_REPLY_STREAM_FRAMES - 1,
            200,
            cap
        ),
        256_000
    );
    // Respect send_cap when smaller than SMALL_REPLY_SEND_WINDOW.
    assert_eq!(
        adaptive_send_window(&mut responder, 14_720, 80_000, 0, 1, 10, 64 * 1024),
        64 * 1024
    );
    // Symmetric (tx == rx) and sustained bulk responders (tx >= SMALL_REPLY_STREAM_FRAMES) use DelayWindow.
    let mut symmetric = DelayWindow::new(cap);
    assert_eq!(
        adaptive_send_window(&mut symmetric, 14_720, 0, 0, 10, 10, cap),
        2 * CHUNK as u64
    );
    let mut bulk_responder = DelayWindow::new(cap);
    assert_eq!(
        adaptive_send_window(
            &mut bulk_responder,
            14_720,
            0,
            0,
            SMALL_REPLY_STREAM_FRAMES,
            500,
            cap
        ),
        2 * CHUNK as u64
    );
}

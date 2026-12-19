//! Bound Quinn mixed load. The separate Linux live test requires a trusted coordinator.
#[cfg(target_os = "linux")]
#[path = "live.rs"]
mod live;
#[path = "../transport/quic.rs"]
mod quic;
#[path = "schedule.rs"]
pub mod schedule;
#[path = "wan.rs"]
mod wan;

use ara_proto::{FlowId, OverlayHeader, TrafficClass};
use bytes::Bytes;
use quic::{Bound, Pair};
use quinn::{Connection, Endpoint};
use schedule::{Attempt, DeviceBudget, JointLoss};
use std::{
    hash::{DefaultHasher, Hash, Hasher},
    num::NonZeroU32,
    time::{Duration, Instant},
};
use tokio::{
    sync::oneshot,
    time::{sleep, sleep_until, timeout},
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Layout {
    Single,
    Dual,
}

#[derive(Clone, Copy, Debug)]
pub enum Loss {
    None,
    Independent { primary_bp: u16, standby_bp: u16 },
    Coincident { both_bp: u16 },
}

impl Loss {
    // Paired, deterministic application erasures, not QUIC or wire loss.
    fn drops(self, seed: u64, sequence: u64, other: bool) -> bool {
        let (lane, bp) = match self {
            Self::None => return false,
            Self::Independent {
                primary_bp,
                standby_bp,
            } => (other, if other { standby_bp } else { primary_bp }),
            Self::Coincident { both_bp } => (false, both_bp),
        };
        let mut hash = DefaultHasher::new();
        (seed, sequence, lane).hash(&mut hash);
        hash.finish() % 10_000 < u64::from(bp)
    }
}

#[derive(Clone, Copy, Debug)]
pub struct Config {
    pub layout: Layout,
    pub duplicate: bool,
    pub seed: u64,
    pub loss: Loss,
    pub games: u32,
    pub period: Duration,
    pub deadline: Duration,
    pub body_bytes: u16,
    pub bulk_bytes: u32,
    pub device_bytes_per_sec: u32,
    pub burst_bytes: u32,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            layout: Layout::Single,
            duplicate: false,
            seed: 23,
            loss: Loss::None,
            games: 512,
            period: Duration::from_millis(4),
            deadline: Duration::from_millis(20),
            body_bytes: 112,
            bulk_bytes: 4 * 1024 * 1024,
            device_bytes_per_sec: 2_000_000,
            burst_bytes: 32 * 1024,
        }
    }
}

#[derive(Debug)]
pub struct Report {
    pub sent: u32,
    pub delivered: u32,
    pub missed: u32,
    pub late: u32,
    pub redundant_bytes: u64,
    pub suppressed: u32,
    pub duplicate_arrivals: u32,
    pub p50: Option<Duration>,
    pub p95: Option<Duration>,
    pub p99: Option<Duration>,
    pub bulk_goodput_bps: f64,
    pub admitted_bytes: u64,
    pub budget_bound: u64,
    pub in_bulk: u32,
}

async fn bind(pair: &Pair, eps: &[Endpoint; 2], generation: u64) -> Bound {
    let remote = eps[1].local_addr().unwrap();
    assert!(remote.ip().is_loopback());
    let bound = pair.bind(eps, remote, 0, generation, [1; 2]).await;
    assert_eq!(bound.client, 0);
    assert_eq!(bound.context.session_id, quic::SESSION);
    bound
}

fn p1(sequence: u64, body_bytes: u16, timestamp: Duration) -> Bytes {
    let header = OverlayHeader {
        class: TrafficClass::Realtime,
        fragmented: false,
        body_len: body_bytes,
        flow_id: FlowId(1),
        sequence,
    };
    let mut frame = Vec::with_capacity(OverlayHeader::LEN + usize::from(body_bytes));
    frame.extend(header.encode().unwrap());
    frame.extend((timestamp.as_nanos() as u64).to_be_bytes());
    frame.resize(OverlayHeader::LEN + usize::from(body_bytes), 0);
    frame.into()
}

async fn games(
    cfg: Config,
    start: Instant,
    budget: &DeviceBudget,
    primary: &Connection,
    other: Option<&Connection>,
    done: oneshot::Sender<()>,
) -> (u32, u32, u32) {
    let (mut sent, mut copies, mut suppressed) = (0, 0, 0);
    let mut breaker = JointLoss::default();
    for i in 0..cfg.games {
        let due = start + cfg.period * i;
        sleep_until(due.into()).await;
        if due.elapsed() > cfg.deadline {
            continue;
        }
        let sequence = u64::from(i);
        let packet = p1(sequence, cfg.body_bytes, due.duration_since(start));
        let now = Instant::now();
        let attempt = budget.send_at(primary, other, &breaker, packet, now);
        sent += u32::from(attempt != Attempt::Denied);
        suppressed += u32::from(attempt == Attempt::Suppressed);
        if attempt == Attempt::Duplicated {
            copies += 1;
            breaker.observe(
                now,
                cfg.loss.drops(cfg.seed, sequence, false),
                cfg.loss.drops(cfg.seed, sequence, true),
            );
        }
    }
    done.send(()).unwrap();
    (sent, copies, suppressed)
}

async fn receive(
    cfg: Config,
    start: Instant,
    primary: &Connection,
    other: Option<&Connection>,
    done: oneshot::Receiver<()>,
) -> (Vec<Option<(Duration, Instant)>>, u32) {
    let mut received = vec![None; cfg.games as usize];
    let mut duplicates = 0;
    let stop = async {
        done.await.unwrap();
        sleep(cfg.deadline.max(Duration::from_millis(100))).await;
    };
    tokio::pin!(stop);
    loop {
        let (packet, copy) = tokio::select! {
            _ = &mut stop => break,
            packet = primary.read_datagram() => (packet.unwrap(), false),
            packet = async { other.unwrap().read_datagram().await }, if other.is_some() => (packet.unwrap(), true),
        };
        let at = Instant::now();
        let (header, fragment, body) = OverlayHeader::decode_packet(&packet).unwrap();
        assert_eq!(header.class, TrafficClass::Realtime);
        assert_eq!(header.flow_id, FlowId(1));
        assert!(fragment.is_none() && header.sequence < u64::from(cfg.games));
        assert_eq!(body.len(), usize::from(cfg.body_bytes));
        if cfg.loss.drops(cfg.seed, header.sequence, copy) {
            continue;
        }
        let offset = Duration::from_nanos(u64::from_be_bytes(body[..8].try_into().unwrap()));
        assert_eq!(offset, cfg.period * header.sequence as u32);
        let sample = &mut received[header.sequence as usize];
        if sample.is_some() {
            duplicates += 1;
        } else {
            *sample = Some((at.checked_duration_since(start + offset).unwrap(), at));
        }
    }
    (received, duplicates)
}

async fn bulk(
    total: u32,
    budget: &DeviceBudget,
    send: &Connection,
    recv: &Connection,
) -> (Instant, Instant) {
    let write = async {
        let mut stream = send.open_uni().await.unwrap();
        stream.set_priority(-1).unwrap();
        let chunk = [0x42; 8192];
        let mut remaining = total;
        while let Some(n) = NonZeroU32::new(remaining.min(chunk.len() as u32)) {
            budget.admit_bulk(n).await;
            stream.write_all(&chunk[..n.get() as usize]).await.unwrap();
            remaining -= n.get();
        }
        stream.finish().unwrap();
    };
    let read = async {
        let mut stream = recv.accept_uni().await.unwrap();
        let first = Instant::now();
        let mut received = 0;
        while let Some(chunk) = stream.read_chunk(16_384, true).await.unwrap() {
            assert!(chunk.bytes.iter().all(|&b| b == 0x42));
            received += chunk.bytes.len();
        }
        assert_eq!(received, total as usize);
        (first, Instant::now())
    };
    tokio::join!(write, read).1
}

pub async fn run(cfg: Config) -> Report {
    assert!((1..=4096).contains(&cfg.games) && (8..=1024).contains(&cfg.body_bytes));
    assert!((1..=64 * 1024 * 1024).contains(&cfg.bulk_bytes));
    assert!(
        cfg.burst_bytes >= 16_384 && (65_536..=1_000_000_000).contains(&cfg.device_bytes_per_sec)
    );
    match cfg.loss {
        Loss::None => {}
        Loss::Independent {
            primary_bp,
            standby_bp,
        } => {
            assert!(
                primary_bp <= 10_000 && standby_bp <= 10_000,
                "loss basis points"
            );
        }
        Loss::Coincident { both_bp } => assert!(both_bp <= 10_000, "loss basis points"),
    }
    assert!((Duration::from_millis(1)..=Duration::from_millis(100)).contains(&cfg.period));
    assert!((Duration::from_millis(1)..=Duration::from_secs(1)).contains(&cfg.deadline));
    timeout(Duration::from_secs(30), trial(cfg))
        .await
        .expect("local fixture deadline")
}

async fn trial(cfg: Config) -> Report {
    let pair = Pair::new();
    let eps = [pair.endpoint(0, 1200), pair.endpoint(1, 1200)];
    let primary = bind(&pair, &eps, 1).await;
    let dedicated = if cfg.layout == Layout::Dual {
        Some(bind(&pair, &eps, 2).await)
    } else {
        None
    };
    let standby = if cfg.duplicate {
        Some(bind(&pair, &eps, 3).await)
    } else {
        None
    };
    let qd = |side: usize| primary.sessions[side].connection();
    let qb = |side: usize| dedicated.as_ref().unwrap_or(&primary).sessions[side].connection();
    let other = |side: usize| standby.as_ref().map(|b| b.sessions[side].connection());
    assert_eq!(
        qd(0).stable_id() == qb(0).stable_id(),
        cfg.layout == Layout::Single
    );
    let budget = DeviceBudget::new(cfg.device_bytes_per_sec, cfg.burst_bytes);
    let (tx, rx) = oneshot::channel();
    let start = Instant::now();
    let ((sent, copies, suppressed), (samples, duplicate_arrivals), (bulk_start, bulk_end)) = tokio::join!(
        games(cfg, start, &budget, qd(0), other(0), tx),
        receive(cfg, start, qd(1), other(1), rx),
        bulk(cfg.bulk_bytes, &budget, qb(0), qb(1)),
    );
    let elapsed = start.elapsed();
    let mut latencies = Vec::new();
    let mut in_bulk = 0;
    for (latency, at) in samples.into_iter().flatten() {
        in_bulk += u32::from((bulk_start..=bulk_end).contains(&at));
        latencies.push(latency);
    }
    latencies.sort_unstable();
    let percentile = |n: usize| {
        (latencies.len() * n)
            .div_ceil(100)
            .checked_sub(1)
            .map(|i| latencies[i])
    };
    let delivered = latencies.partition_point(|v| *v <= cfg.deadline) as u32;
    let frame_len = u64::from(cfg.body_bytes) + OverlayHeader::LEN as u64;
    let admitted = u64::from(cfg.bulk_bytes) + u64::from(sent + copies) * frame_len;
    let bound = u64::from(cfg.burst_bytes)
        + (elapsed.as_secs_f64() * f64::from(cfg.device_bytes_per_sec)) as u64;
    assert!(admitted <= bound);
    for connection in [Some(primary), dedicated, standby].into_iter().flatten() {
        connection.close();
    }
    tokio::join!(eps[0].wait_idle(), eps[1].wait_idle());
    Report {
        sent,
        delivered,
        missed: cfg.games - delivered,
        late: latencies.len() as u32 - delivered,
        redundant_bytes: u64::from(copies) * frame_len,
        suppressed,
        duplicate_arrivals,
        p50: percentile(50),
        p95: percentile(95),
        p99: percentile(99),
        bulk_goodput_bps: f64::from(cfg.bulk_bytes) * 8.
            / bulk_end.duration_since(start).as_secs_f64(),
        admitted_bytes: admitted,
        budget_bound: bound,
        in_bulk,
    }
}

#[tokio::test]
#[should_panic(expected = "loss basis points")]
async fn invalid_standby_loss_rejected_even_without_duplicates() {
    run(Config {
        duplicate: false,
        loss: Loss::Independent {
            primary_bp: 0,
            standby_bp: 10_001,
        },
        ..Config::default()
    })
    .await;
}

#[tokio::test]
async fn best_effort_standby_never_displaces_primary() {
    timeout(Duration::from_secs(8), async {
        let pair = Pair::new();
        let eps = [pair.endpoint(0, 1200), pair.endpoint(1, 1200)];
        let main = bind(&pair, &eps, 1).await;
        let spare = bind(&pair, &eps, 2).await;
        let a = main.sessions[0].connection();
        let b = spare.sessions[0].connection();
        let mut breaker = JointLoss::default();
        let budget = DeviceBudget::new(2_000_000, 32_768);
        let packet = |i| p1(i, 112, Duration::ZERO);
        assert_eq!(
            budget.send_p1(a, Some(b), &breaker, packet(0)),
            (true, true)
        );
        let first = main.sessions[1].connection().read_datagram().await.unwrap();
        let second = spare.sessions[1]
            .connection()
            .read_datagram()
            .await
            .unwrap();
        assert_eq!(first, second);
        assert_eq!(
            budget.send_p1(a, Some(a), &breaker, packet(1)),
            (true, false)
        );
        assert_eq!(
            budget.send_p1(a, Some(b), &breaker, p1(2, 257, Duration::ZERO)),
            (true, false)
        );
        let limited = DeviceBudget::new(8, 128);
        assert_eq!(
            limited.send_p1(a, Some(b), &breaker, packet(3)),
            (true, false)
        );
        assert_eq!(
            limited.send_p1(a, Some(b), &breaker, packet(4)),
            (false, false)
        );
        let tripped = Instant::now();
        for _ in 0..32 {
            breaker.observe(tripped, true, true);
        }
        let before = tripped + Duration::from_millis(999);
        let deadline = tripped + Duration::from_secs(1);
        let no_room = DeviceBudget::new(8, 128);
        assert_eq!(
            no_room.send_at(a, Some(b), &breaker, packet(5), before),
            Attempt::Primary
        );
        assert_eq!(
            no_room.send_at(a, Some(b), &breaker, packet(6), before),
            Attempt::Denied
        );
        assert_eq!(
            budget.send_at(a, Some(a), &breaker, packet(7), before),
            Attempt::Primary
        );
        assert_eq!(
            budget.send_at(a, Some(b), &breaker, p1(8, 257, Duration::ZERO), before),
            Attempt::Primary
        );
        let boundary = DeviceBudget::new(8, 384);
        assert_eq!(
            boundary.send_at(a, Some(b), &breaker, packet(9), before),
            Attempt::Suppressed
        );
        assert_eq!(
            boundary.send_at(a, Some(b), &breaker, packet(10), deadline),
            Attempt::Duplicated
        );
        assert_eq!(
            spare.sessions[1]
                .connection()
                .read_datagram()
                .await
                .unwrap(),
            packet(10)
        );
        assert_eq!(
            budget.send_p1(a, Some(b), &breaker, Bytes::new()),
            (false, false)
        );
        main.close();
        spare.close();
        tokio::join!(eps[0].wait_idle(), eps[1].wait_idle());
    })
    .await
    .unwrap();
}

#[test]
fn injected_pairs_are_reproducible() {
    let common = Loss::Coincident { both_bp: 2500 };
    let independent = Loss::Independent {
        primary_bp: 2500,
        standby_bp: 2500,
    };
    let mut differing = 0;
    for seq in 0..512 {
        let a = common.drops(23, seq, false);
        assert_eq!(a, common.drops(23, seq, true));
        assert_eq!(a, independent.drops(23, seq, false));
        differing += u32::from(a != independent.drops(23, seq, true));
    }
    assert!(differing > 0);
}

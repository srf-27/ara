//! Test-only, fixed-size buffers and two independent UDP directions. No host network changes.
use governor::{
    Quota, RateLimiter,
    clock::{Clock, FakeRelativeClock},
};
use std::{
    collections::VecDeque,
    hash::{DefaultHasher, Hash, Hasher},
    net::SocketAddr,
    time::Duration,
};
use tokio::{net::UdpSocket, sync::watch, time::Instant};

pub const MTU: u16 = 1280;
pub const SEED: u64 = 0x0226_2026;
const MAX_PACKETS: usize = 4096;
const PROPAGATION: Duration = Duration::from_millis(40);

fn lost(seed: u64, direction: usize, index: u64, percent: u64, group: u64) -> bool {
    let mut h = DefaultHasher::new();
    (seed, direction as u64, index / group).hash(&mut h);
    h.finish() % 100 < percent
}

// Book each datagram on governor's clock, not a Windows timer per 100 us packet.
fn serializer() -> impl Fn(Duration, u32) -> Duration {
    let clock = FakeRelativeClock::default();
    let quota = Quota::per_second(12_500_000.try_into().unwrap())
        .allow_burst(u32::from(MTU).try_into().unwrap());
    let limiter = RateLimiter::direct_with_clock(quota, clock.clone());
    move |elapsed, bytes| {
        clock.advance(elapsed.saturating_sub(clock.now().into()));
        let n = bytes.try_into().unwrap();
        if let Err(wait) = limiter.check_n(n).unwrap() {
            clock.advance(wait.wait_time_from(clock.now()));
            limiter.check_n(n).unwrap().unwrap();
        }
        clock.now().into()
    }
}

#[derive(Default, Debug)]
pub struct Counts {
    received: u64,
    bytes: u64,
    injected_drops: u64,
    peak_queued: usize,
    forwarded: u64,
}

pub async fn forward(
    socket: UdpSocket,
    ends: [SocketAddr; 2],
    percent: u64,
    group: u64,
    seed: u64,
    active: watch::Receiver<bool>,
) -> [Counts; 2] {
    forward_observed(socket, ends, percent, group, seed, active, |_, _, _| {}).await
}

pub enum Stage {
    In,
    Injected,
    Out,
}

pub async fn forward_observed(
    socket: UdpSocket,
    ends: [SocketAddr; 2],
    percent: u64,
    group: u64,
    seed: u64,
    mut active: watch::Receiver<bool>,
    mut observe: impl FnMut(usize, Stage, usize),
) -> [Counts; 2] {
    assert!(ends.iter().all(|a| a.ip().is_loopback()));
    let start = Instant::now();
    let serializers = [serializer(), serializer()];
    let mut counts = [Counts::default(), Counts::default()];
    let mut queues: [VecDeque<(Instant, Vec<u8>, bool)>; 2] = Default::default();
    let mut data = [0; MTU as usize + 1];
    loop {
        let next = queues
            .iter()
            .enumerate()
            .filter_map(|(i, q)| q.front().map(|p| (p.0, i)))
            .min();
        let (due, i) = next.unwrap_or_else(|| (Instant::now() + Duration::from_secs(1), 0));
        if due <= Instant::now() && next.is_some() {
            let (_, packet, counted) = queues[i].pop_front().unwrap();
            assert_eq!(
                socket.send_to(&packet, ends[1 - i]).await.unwrap(),
                packet.len()
            );
            observe(i, Stage::Out, packet.len());
            counts[i].forwarded += u64::from(counted);
            continue;
        }
        tokio::select! {
            _ = tokio::time::sleep_until(due) => (),
            change = active.changed() => if change.is_err() { break; },
            packet = socket.recv_from(&mut data) => {
                let (len, from) = packet.unwrap();
                let Some(i) = ends.iter().position(|a| *a == from) else { continue };
                assert!((1..=MTU as usize).contains(&len));
                let due = start + serializers[i](start.elapsed(), len as u32) + PROPAGATION;
                observe(i, Stage::In, len);
                let on = *active.borrow();
                let c = &mut counts[i];
                if on {
                    let drop = lost(seed, i, c.received, percent, group);
                    c.received += 1;
                    c.bytes += len as u64;
                    if drop {
                        c.injected_drops += 1;
                        observe(i, Stage::Injected, len);
                        continue;
                    }
                }
                let q = &mut queues[i];
                assert!(q.len() < MAX_PACKETS, "lab link overflow, sample invalid");
                q.push_back((due, data[..len].to_vec(), on));
                c.peak_queued = c.peak_queued.max(q.len());
            }
        }
    }
    for (c, q) in counts.iter().zip(&queues) {
        let pending = q.iter().filter(|p| p.2).count() as u64;
        assert_eq!(c.received, c.injected_drops + c.forwarded + pending);
    }
    counts
}

#[test]
fn bounded_link_and_drop_schedule() {
    let reserve = serializer();
    for i in 0..1000 {
        assert_eq!(
            reserve(Duration::ZERO, MTU.into()),
            Duration::from_nanos(80 * u64::from(MTU) * i)
        );
    }
    assert!((0..128).any(|i| lost(SEED, 0, i, 25, 1) != lost(SEED + 1, 0, i, 25, 1)));
    assert!((0..128).any(|i| lost(SEED, 0, i, 25, 1) != lost(SEED, 1, i, 25, 1)));
    for pct in [0u64, 5, 15, 25] {
        for group in [1, 4] {
            let mut dropped = 0;
            for i in 0..100_000 {
                let bit = lost(SEED, 0, i, pct, group);
                assert_eq!(bit, lost(SEED, 0, i - i % group, pct, group));
                dropped += u64::from(bit);
            }
            assert!(dropped.abs_diff(1000 * pct) < 1000);
        }
    }
}

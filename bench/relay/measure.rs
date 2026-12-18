use super::*;
use std::hint::black_box;

#[cfg(windows)]
fn cycles() -> Option<u64> {
    use windows_sys::Win32::System::{
        Threading::GetCurrentThread, WindowsProgramming::QueryThreadCycleTime,
    };
    let mut value = 0;
    // SAFETY: a live current-thread pseudo-handle and a writable u64.
    let ok = unsafe { QueryThreadCycleTime(GetCurrentThread(), &mut value) };
    (ok != 0).then_some(value)
}

#[cfg(not(windows))]
fn cycles() -> Option<u64> {
    None
}

#[cfg(windows)]
fn rss() -> Option<u64> {
    use windows_sys::Win32::System::{
        ProcessStatus::{K32GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS},
        Threading::GetCurrentProcess,
    };
    let mut counters = PROCESS_MEMORY_COUNTERS::default();
    let len = size_of::<PROCESS_MEMORY_COUNTERS>() as u32;
    // SAFETY: the pseudo-handle is current and the output buffer matches the requested size.
    let ok = unsafe { K32GetProcessMemoryInfo(GetCurrentProcess(), &mut counters, len) };
    (ok != 0).then_some(counters.WorkingSetSize as u64)
}

#[cfg(target_os = "linux")]
fn rss() -> Option<u64> {
    let text = std::fs::read_to_string("/proc/self/status").ok()?;
    let kb = text.lines().find_map(|s| s.strip_prefix("VmRSS:"))?;
    Some(kb.split_whitespace().next()?.parse::<u64>().ok()? * 1024)
}

#[cfg(not(any(windows, target_os = "linux")))]
fn rss() -> Option<u64> {
    None
}

#[test]
#[ignore = "run alone in a fresh release test process"]
fn resident_table() {
    let before = rss().expect("RSS unavailable");
    let relay = Relay::<ReplayWindow>::new(100_000, 500_000);
    assert_eq!(relay.allocations.len(), 100_000);
    assert_eq!(relay.routes.len(), 500_000);
    black_box(&relay);
    let after = rss().expect("RSS unavailable");
    let window = size_of::<ReplayWindow>();
    println!(
        "TABLE allocations={} routes={} map_capacity={} allocation_value_B={} route_value_B={} window_value_B={} windows_only_MiB={:.3} s1_estimate_MiB=83.92 rss_before_B={before} rss_loaded_B={after} delta_MiB={:.3}",
        relay.allocations.len(),
        relay.routes.len(),
        relay.routes.capacity(),
        size_of::<Allocation>(),
        size_of::<Route<ReplayWindow>>(),
        window,
        relay.routes.len() as f64 * window as f64 / 1_048_576.,
        after.checked_sub(before).unwrap() as f64 / 1_048_576.
    );
    black_box(relay);
}

const N: usize = 32_768;
const ROUTES: usize = 1024;
const ALLOCS: usize = 128;

// Same inbound window as C1, but initialize the outbound key for every packet.
struct Uncached(ReplayWindow);

impl HopMac for Uncached {
    type Outgoing = (u64, [u8; 32]);

    fn outgoing(handle: u64) -> Self::Outgoing {
        (handle, key(handle))
    }

    fn new(handle: u64, key: [u8; 32]) -> Self {
        Self(ReplayWindow::new(handle, key))
    }

    fn verify(&mut self, header: &RelayHeader, body: &[u8]) -> Result<(), ErrorCode> {
        self.0.verify(header, body)
    }

    fn sign(state: &Self::Outgoing, counter: u32, body: &[u8]) -> RelayHeader {
        sign_relay(&state.1, state.0, counter, body)
    }
}

fn sample<M: HopMac>(len: usize, auth_only: bool) -> (f64, Option<f64>) {
    let mut relay = Relay::<M>::new(ALLOCS as u32, ROUTES as u64);
    let mut frames: Vec<_> = (0..N)
        .map(|i| frame::<M>((i % ROUTES) as u64, (i / ROUTES) as u32, len))
        .collect();
    let sources: Vec<_> = (0..ALLOCS).map(|i| endpoint(i as u32)).collect();
    // Resolve references and parse headers outside the companion auth-only sample.
    let mut ordered: Vec<_> = relay.routes.iter_mut().collect();
    ordered.sort_unstable_by_key(|(handle, _)| **handle);
    let headers: Vec<_> = frames
        .iter()
        .map(|f| RelayHeader::decode(&f[..RelayHeader::LEN]).unwrap())
        .collect();
    let start = Instant::now();
    let first = cycles();
    if auth_only {
        for (i, bytes) in frames.iter().enumerate() {
            let body = black_box(&bytes[RelayHeader::LEN..]);
            let route = &mut ordered[i % ROUTES].1;
            route.inbound.verify(black_box(&headers[i]), body).unwrap();
            black_box(M::sign(&route.outbound, route.counter, body));
            route.counter += 1;
        }
    } else {
        for (i, bytes) in frames.iter_mut().enumerate() {
            black_box(
                relay
                    .forward(sources[i % ALLOCS], black_box(bytes))
                    .unwrap(),
            );
        }
    }
    let end = cycles();
    let ns = start.elapsed().as_nanos() as f64 / N as f64;
    let per_packet = first
        .zip(end)
        .and_then(|(a, b)| b.checked_sub(a))
        .map(|v| v as f64 / N as f64);
    assert!(
        relay
            .routes
            .values()
            .all(|r| r.counter == (N / ROUTES) as u32)
    );
    black_box(&frames);
    (ns, per_packet)
}

fn run<M: HopMac>(algorithm: &str, len: usize) {
    fn median<M: HopMac>(len: usize, auth_only: bool) -> (f64, Option<f64>) {
        let mut samples = [(); 5].map(|_| sample::<M>(len, auth_only));
        println!("samples frame_B={len} auth_only={auth_only} ns_cycles={samples:?}");
        samples.sort_unstable_by(|a, b| a.0.total_cmp(&b.0));
        samples[2]
    }
    let (ns, cycles) = median::<M>(len, false);
    let (auth, _) = median::<M>(len, true);
    let count = cycles.map_or_else(|| "NOT_MEASURED".into(), |v| format!("{v:.2}"));
    println!(
        "MICRO algo={algorithm} frame_B={len} payload_B={} ns_pkt={ns:.2} cycles_pkt={count} single_worker_Mpps={:.4} auth_replay_sign_ns={auth:.2} paired_ratio_pct={:.2}",
        len - RelayHeader::LEN,
        1000.0 / ns,
        100.0 * auth / ns
    );
}

#[test]
#[ignore = "single-worker release microbenchmark; not a NIC gate"]
fn hot_path() {
    if cfg!(debug_assertions) {
        panic!("use --release");
    }
    println!(
        "HOT rounds=5 x {N} routes={ROUTES} allocations={ALLOCS} median_by_ns no_socket no_affinity"
    );
    for len in [64, 128, 256, 512, 1200, 1400] {
        run::<Uncached>("hmac-uncached", len);
        run::<ReplayWindow>("hmac-sha256-128", len);
        run::<BlakeWindow>("blake3-keyed-128", len);
    }
}

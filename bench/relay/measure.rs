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
        run::<Uncached>("blake3-uncached", len);
        run::<ReplayWindow>("blake3-keyed-128-prod", len);
        run::<BlakeWindow>("blake3-keyed-128-ref", len);
    }
}

// Total relay frame length, including its 28-byte RelayHeader (not UDP/IP).
const PUBLISHED_FRAME_BYTES: [usize; 6] = [64, 128, 256, 512, 1200, 1400];

fn published_sample(len: usize, per_direction: usize) -> (u128, Option<u64>) {
    use ara_relay::{MAX_FRAME, Relay as PublishedRelay, VerifiedRoute};

    let head_len = RelayHeader::LEN;
    assert!((head_len + 8..=MAX_FRAME).contains(&len) && per_direction > 0);
    let ends = [endpoint(0), endpoint(1)];
    let handles = [[1, 2], [3, 4]];
    let count = per_direction * 2;
    let batch_bytes = u32::try_from(count.checked_mul(len).unwrap()).unwrap();
    let budget = NonZeroU32::new(batch_bytes.max(MAX_FRAME as u32)).unwrap();
    let bindings = (0..2)
        .map(|i| {
            let [incoming_handle, outgoing_handle] = handles[i];
            VerifiedRoute {
                source: ends[i],
                destination: ends[1 - i],
                incoming_handle,
                incoming_key: key(incoming_handle),
                outgoing_handle,
                outgoing_key: key(outgoing_handle),
            }
        })
        .collect();

    let mut frames: Vec<_> = (0..count)
        .map(|i| {
            let lane = i % 2;
            let mut frame = vec![0x5a ^ lane as u8; len];
            let (head, payload) = frame.split_at_mut(head_len);
            payload[..8].copy_from_slice(&(i as u64).to_be_bytes());
            let incoming = handles[lane][0];
            head.copy_from_slice(
                &sign_relay(&key(incoming), incoming, (i / 2) as u32, payload).encode(),
            );
            frame
        })
        .collect();
    let mut destinations = vec![ends[0]; count];
    let mut relay = PublishedRelay::new(bindings, budget, Instant::now()).unwrap();

    let first = cycles();
    let start = Instant::now();
    for (i, (frame, to)) in frames.iter_mut().zip(&mut destinations).enumerate() {
        *to = relay
            .forward(ends[i % 2], black_box(frame), Instant::now())
            .unwrap_or_else(|err| {
                panic!("published relay unexpectedly dropped frame {i}: {err:?}")
            });
    }
    let elapsed = start.elapsed().as_nanos();
    let cycle_count = first.zip(cycles()).and_then(|(a, b)| b.checked_sub(a));

    // Verify the actual library's rewritten packet independently at each receiver.
    let mut receive = handles.map(|[_, h]| ReplayWindow::new(h, key(h)));
    let mut verified = [0; 2];
    for (i, (frame, to)) in frames.iter().zip(destinations).enumerate() {
        let lane = i % 2;
        assert_eq!(to, ends[1 - lane]);
        let (head, body) = frame.split_at(head_len);
        let actual = RelayHeader::decode(head).unwrap();
        assert_eq!(actual.route_handle, handles[lane][1]);
        assert_eq!(actual.counter, verified[lane]);
        receive[lane].verify(&actual, body).unwrap();
        assert_eq!(body[..8], (i as u64).to_be_bytes());
        assert!(body[8..].iter().all(|&byte| byte == (0x5a ^ lane as u8)));
        verified[lane] += 1;
    }
    assert_eq!(verified, [per_direction as u32; 2]);
    (elapsed, cycle_count)
}

#[test]
fn published_forward_checks() {
    for len in PUBLISHED_FRAME_BYTES {
        published_sample(len, 16);
    }
}

#[test]
#[ignore = "short release single-worker CPU diagnostic of the published relay; no NIC gate"]
fn published_forward() {
    if cfg!(debug_assertions) {
        panic!("use --release");
    }
    const PER_DIRECTION: usize = 2048;
    let packets = (2 * PER_DIRECTION) as f64;
    let header = RelayHeader::LEN;
    for len in PUBLISHED_FRAME_BYTES {
        let body = len - header;
        let mut samples = [(); 3].map(|_| published_sample(len, PER_DIRECTION));
        println!(
            "PUBLISHED_FORWARD samples frame_B={len} relay_header_B={header} body_B={body} verified_each_direction={PER_DIRECTION} elapsed_ns_thread_cycles={samples:?}"
        );
        samples.sort_unstable_by_key(|sample| sample.0);
        let (ns, cycles) = samples[1];
        let cycles = cycles.map_or_else(
            || "NOT_MEASURED".into(),
            |c| format!("{:.2}", c as f64 / packets),
        );
        println!(
            "PUBLISHED_FORWARD frame_B={len} relay_header_B={header} body_B={body} routes=2 verified_each_direction={PER_DIRECTION} rounds=3 ns_pkt={:.2} cycles_pkt={cycles} in_memory=true sockets=NOT_RUN nic_gate=NOT_EVALUATED",
            ns as f64 / packets
        );
    }
}

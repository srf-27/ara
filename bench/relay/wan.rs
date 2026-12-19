//! Cross-host WAN S2-3B harness over a single UDP port (default 51820).
//! Uses same-host monotonic clocks only: P1 game latency is measured by sender-side Echo RTT,
//! and P3 bulk goodput is measured by receiver-side verified bytes over its own monotonic window.
use super::*;
use ara_identity::{BindContext, DeviceKey, SnapshotVerifier};
use ara_proto::{
    PathId, PeerId, SessionId,
    control::{Member, NetworkSnapshot},
};
use ara_transport::QuinnSession;
use quic::bootstrap::{Local, PublicPeer};
use std::{
    env, fs,
    io::Write,
    net::{SocketAddr, UdpSocket},
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{SystemTime, UNIX_EPOCH},
};

const VALID_ARMS: [&str; 6] = [
    "game_only",
    "single",
    "dual",
    "file_reference",
    "file_only",
    "step",
];
const DRAIN: Duration = Duration::from_millis(500);
const WARMUP: Duration = Duration::from_secs(1);

fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn hex_decode(s: &str) -> Vec<u8> {
    let s = s.trim();
    assert!(s.len().is_multiple_of(2), "odd hex length");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("valid hex"))
        .collect()
}

fn parse_seed() -> [u8; 32] {
    let raw = env::var("ARA_WAN_SEED").expect("ARA_WAN_SEED required (64 hex chars)");
    let bytes = hex_decode(&raw);
    bytes
        .try_into()
        .expect("ARA_WAN_SEED must decode to 32 bytes")
}

fn parse_arm() -> String {
    let arm = env::var("ARA_WAN_ARM").unwrap_or_else(|_| "dual".to_owned());
    assert!(
        VALID_ARMS.contains(&arm.as_str()),
        "unsupported ARA_WAN_ARM={arm}"
    );
    arm
}

fn parse_seconds() -> u64 {
    env::var("ARA_WAN_SECONDS")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(6)
        .clamp(1, 30)
}

fn parse_mbps() -> u16 {
    env::var("ARA_WAN_MBPS")
        .ok()
        .and_then(|v| v.parse::<u16>().ok())
        .unwrap_or(100)
        .clamp(1, 1000)
}

fn write_pin_atomic(path: &str, public: &PublicPeer) {
    let mut payload = Vec::with_capacity(32 + public.cert.as_ref().len());
    payload.extend_from_slice(&public.id.0);
    payload.extend_from_slice(public.cert.as_ref());
    let tmp = format!("{path}.tmp");
    fs::write(&tmp, hex_encode(&payload)).expect("write temp pin");
    fs::rename(&tmp, path).expect("rename pin");
}

async fn wait_peer_pin(path: &str) -> PublicPeer {
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        if let Ok(text) = fs::read_to_string(path) {
            let trimmed = text.trim();
            if trimmed.len() >= 66 {
                let bytes = hex_decode(trimmed);
                let id: [u8; 32] = bytes[..32].try_into().expect("peer id length");
                let cert = bytes[32..].to_vec().into();
                return PublicPeer {
                    id: PeerId(id),
                    cert,
                };
            }
        }
        assert!(Instant::now() < deadline, "timed out waiting for {path}");
        sleep(Duration::from_millis(20)).await;
    }
}

fn build_trust(seed: &[u8; 32], ids: [PeerId; 2]) -> SnapshotVerifier {
    let authority = DeviceKey::from_seed(seed);
    let mut trust = SnapshotVerifier::new(authority.peer_id(), [1; 16], 0).unwrap();
    let now = unix_now_secs();
    let snapshot = NetworkSnapshot {
        network_id: vec![1; 16].into(),
        version: 1,
        expires_at_unix_secs: now + 300,
        members: ids
            .iter()
            .enumerate()
            .map(|(i, id)| Member {
                peer_id: id.0.to_vec().into(),
                virtual_ip: vec![10, 0, 0, 1 + i as u8].into(),
                allow_files: false,
            })
            .collect(),
    };
    trust
        .apply(&authority.sign_snapshot(&snapshot).unwrap(), now)
        .unwrap();
    trust
}

fn make_endpoint(me: &Local, peer: &PublicPeer, bind_addr: SocketAddr) -> Endpoint {
    let socket = UdpSocket::bind(bind_addr).expect("bind UDP socket");
    socket.set_nonblocking(true).expect("set nonblocking");
    me.endpoint(
        peer,
        1280,
        |cfg| {
            cfg.congestion_controller_factory(Arc::new(quinn::congestion::BbrConfig::default()))
                .send_window(1_000_000)
                .receive_window(4_000_000u32.into())
                .stream_receive_window(4_000_000u32.into());
        },
        |sc, _| {
            Endpoint::new(
                Default::default(),
                Some(sc),
                socket,
                Arc::new(quinn::TokioRuntime),
            )
        },
    )
}

fn conn_count_for_arm(arm: &str) -> usize {
    match arm {
        "dual" | "step" => 2,
        _ => 1,
    }
}

fn percentile_ns(sorted: &[u128], p: usize) -> Option<u128> {
    if sorted.is_empty() {
        return None;
    }
    let idx = (sorted.len() * p).div_ceil(100).saturating_sub(1);
    Some(sorted[idx.min(sorted.len() - 1)])
}

async fn establish_connections(
    side: usize,
    ep: &Endpoint,
    remote: Option<SocketAddr>,
    count: usize,
    me: &Local,
    ids: [PeerId; 2],
    trust: &SnapshotVerifier,
) -> Vec<Connection> {
    let mut conns = Vec::with_capacity(count);
    for i in 0..count {
        let pending = if side == 0 {
            let to = remote.expect("client requires remote addr");
            let deadline = Instant::now() + Duration::from_secs(15);
            loop {
                match ep.connect(to, "peer.ara") {
                    Ok(connecting) => break connecting,
                    Err(e) if Instant::now() < deadline => {
                        eprintln!("WAN connect retry: {e}");
                        sleep(Duration::from_millis(100)).await;
                    }
                    Err(e) => panic!("connect failed: {e}"),
                }
            }
        } else {
            let incoming = timeout(Duration::from_secs(30), ep.accept())
                .await
                .expect("server accept timeout")
                .expect("endpoint closed");
            incoming.accept().expect("accept incoming")
        };
        let session = timeout(Duration::from_secs(15), QuinnSession::establish(pending))
            .await
            .expect("QUIC handshake timeout")
            .expect("QUIC handshake failed");
        let conn = session.connection().clone();
        let ctx = BindContext {
            network_id: [1; 16],
            session_id: SessionId([2; 16]),
            path_id: PathId(i as u64 + 1),
            generation: i as u64 + 1,
            client: ids[0],
            server: ids[1],
            client_epoch: 1,
            server_epoch: 1,
        };
        let bound = session
            .authorize(&me.key, ctx, trust, Duration::from_secs(10))
            .await
            .expect("session authorize failed");
        assert_eq!(bound.peer().peer_id(), ids[1 - side]);
        conns.push(conn);
    }
    conns
}

struct EchoSummary {
    scheduled: usize,
    sent: usize,
    received: usize,
    sched_p50_ns: Option<u128>,
    sched_p95_ns: Option<u128>,
    sched_p99_ns: Option<u128>,
    wire_p50_ns: Option<u128>,
    wire_p95_ns: Option<u128>,
    wire_p99_ns: Option<u128>,
}

async fn client_echo_games(
    start: Instant,
    end: Duration,
    budget: &DeviceBudget,
    qd: &Connection,
) -> EchoSummary {
    let games = (end.as_secs() * 60) as usize;
    let tx_times = Arc::new(tokio::sync::Mutex::new(vec![None::<Instant>; games]));
    let rx_times = Arc::new(tokio::sync::Mutex::new(vec![None::<Instant>; games]));
    let rx_map = Arc::clone(&rx_times);
    let qd_rx = qd.clone();
    let reader = tokio::spawn(async move {
        let stop = sleep_until((start + end + DRAIN).into());
        tokio::pin!(stop);
        loop {
            let pkt = tokio::select! {
                _ = &mut stop => break,
                res = qd_rx.read_datagram() => match res {
                    Ok(p) => p,
                    Err(_) => break,
                }
            };
            let at = Instant::now();
            if let Ok((hdr, _, _)) = OverlayHeader::decode_packet(&pkt) {
                let seq = hdr.sequence as usize;
                if seq < games {
                    let mut guard = rx_map.lock().await;
                    if guard[seq].is_none() {
                        guard[seq] = Some(at);
                    }
                }
            }
        }
    });

    let mut sent = 0usize;
    for seq in 0..games {
        let offset = Duration::from_nanos(seq as u64 * 1_000_000_000 / 60);
        let due = start + offset;
        sleep_until(due.into()).await;
        let at = Instant::now();
        if at >= start + end {
            continue;
        }
        let attempt = budget.send_at(
            qd,
            None,
            &JointLoss::default(),
            p1(seq as u64, 150, offset),
            at,
        );
        if attempt == Attempt::Primary {
            sent += 1;
            tx_times.lock().await[seq] = Some(at);
        }
    }
    reader.await.unwrap();

    let tx = tx_times.lock().await;
    let rx = rx_times.lock().await;
    let mut sched_rtts = Vec::new();
    let mut wire_rtts = Vec::new();
    for seq in 0..games {
        if let (Some(t_tx), Some(t_rx)) = (tx[seq], rx[seq]) {
            let due = start + Duration::from_nanos(seq as u64 * 1_000_000_000 / 60);
            sched_rtts.push(t_rx.saturating_duration_since(due).as_nanos());
            wire_rtts.push(t_rx.saturating_duration_since(t_tx).as_nanos());
        }
    }
    sched_rtts.sort_unstable();
    wire_rtts.sort_unstable();
    EchoSummary {
        scheduled: games,
        sent,
        received: sched_rtts.len(),
        sched_p50_ns: percentile_ns(&sched_rtts, 50),
        sched_p95_ns: percentile_ns(&sched_rtts, 95),
        sched_p99_ns: percentile_ns(&sched_rtts, 99),
        wire_p50_ns: percentile_ns(&wire_rtts, 50),
        wire_p95_ns: percentile_ns(&wire_rtts, 95),
        wire_p99_ns: percentile_ns(&wire_rtts, 99),
    }
}

struct BulkClientSummary {
    total_sent_bytes: u64,
    step_detected: bool,
    bulk_response_ns: Option<u128>,
    suppressed_transitions: u64,
}

async fn client_bulk(
    start: Instant,
    end: Duration,
    arm: &str,
    budget: &DeviceBudget,
    conn: &Connection,
    rate: u32,
    step_marker: Option<String>,
) -> BulkClientSummary {
    let mut block = [0x42u8; 8192];
    let mut bytes = 0u64;
    let mut tx = conn.open_uni().await.expect("open bulk uni");
    tx.set_priority(-1).unwrap();
    let baseline = conn.rtt();
    let single = arm == "single";
    if !arm.starts_with("file_") {
        let bdp = baseline.as_secs_f64() * f64::from(rate);
        let window = if single {
            ((0.25 * bdp) as u64).clamp(32_768, 131_072)
        } else {
            ((1.5 * bdp) as u64).clamp(32_768, 1_000_000)
        };
        conn.set_send_window(window);
    }
    let reduced = DeviceBudget::new(rate / 10, 16_384);
    let drain = DeviceBudget::new(rate / 32, 16_384);
    let mut suppressed = false;
    let mut suppressed_transitions = 0u64;
    let mut step_at: Option<Instant> = None;
    let mut bulk_response_ns: Option<u128> = None;
    let mut prev_lost = conn.stats().path.lost_packets;
    let n = NonZeroU32::new(block.len() as u32).unwrap();

    while Instant::now() < start + end {
        if step_at.is_none()
            && let Some(ref marker) = step_marker
            && Path::new(marker).exists()
        {
            step_at = Some(Instant::now());
            println!(
                "WAN_STEP_DETECTED offset_ns={}",
                step_at.unwrap().saturating_duration_since(start).as_nanos()
            );
            let _ = std::io::stdout().flush();
        }
        if arm == "file_only" {
            budget.admit_file_only(n).await;
        } else if arm != "file_reference" {
            let stats = conn.stats().path;
            let queue = conn.rtt().saturating_sub(baseline);
            let lost_now = stats.lost_packets > prev_lost;
            prev_lost = stats.lost_packets;
            let slow = if single {
                lost_now || queue > Duration::from_millis(if suppressed { 2 } else { 5 })
            } else {
                queue > Duration::from_millis(if suppressed { 5 } else { 15 })
            };
            if slow != suppressed {
                suppressed = slow;
                if slow {
                    suppressed_transitions += 1;
                    if let Some(st) = step_at
                        && bulk_response_ns.is_none()
                    {
                        bulk_response_ns =
                            Some(Instant::now().saturating_duration_since(st).as_nanos());
                    }
                }
            }
            let drain_ms = if single { 15 } else { 40 };
            if queue > Duration::from_millis(drain_ms) || (single && lost_now) {
                drain.admit_bulk(n).await;
            } else if slow {
                reduced.admit_bulk(n).await;
            }
            budget.admit_bulk(n).await;
        }
        block[..8].copy_from_slice(&bytes.to_be_bytes());
        tx.write_all(&block).await.expect("bulk write");
        bytes += block.len() as u64;
    }
    tx.finish().unwrap();
    assert_eq!(tx.stopped().await.unwrap(), None);
    BulkClientSummary {
        total_sent_bytes: bytes,
        step_detected: step_at.is_some(),
        bulk_response_ns,
        suppressed_transitions,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "cross-host WAN S2-3B server; requires ARA_WAN_* env vars"]
async fn server() {
    let arm = parse_arm();
    let seconds = parse_seconds();
    let end = Duration::from_secs(seconds);
    let seed = parse_seed();
    let listen: SocketAddr = env::var("ARA_WAN_LISTEN")
        .unwrap_or_else(|_| "0.0.0.0:51820".to_owned())
        .parse()
        .expect("valid ARA_WAN_LISTEN");
    let self_pin = env::var("ARA_WAN_SELF_PIN").expect("ARA_WAN_SELF_PIN required");
    let peer_pin = env::var("ARA_WAN_PEER_PIN").expect("ARA_WAN_PEER_PIN required");

    let me = Local::new();
    write_pin_atomic(&self_pin, me.public());
    println!("WAN_SELF_PIN_READY role=server arm={arm}");
    let _ = std::io::stdout().flush();

    let peer = wait_peer_pin(&peer_pin).await;
    let ids = [peer.id, me.public().id];
    let trust = build_trust(&seed, ids);
    let ep = make_endpoint(&me, &peer, listen);
    println!("WAN_LISTENING addr={} arm={arm}", ep.local_addr().unwrap());
    let _ = std::io::stdout().flush();

    let count = conn_count_for_arm(&arm);
    let conns = establish_connections(1, &ep, None, count, &me, ids, &trust).await;
    let qd = conns[0].clone();
    let qb = if count == 2 {
        conns[1].clone()
    } else {
        conns[0].clone()
    };

    let done = Arc::new(AtomicBool::new(false));
    let echo_task = if !arm.starts_with("file_") {
        let qd_echo = qd.clone();
        let done_flag = Arc::clone(&done);
        Some(tokio::spawn(async move {
            let mut echoed = 0u64;
            while !done_flag.load(Ordering::Relaxed) {
                match timeout(Duration::from_millis(200), qd_echo.read_datagram()).await {
                    Ok(Ok(pkt)) => {
                        if OverlayHeader::decode_packet(&pkt).is_ok() {
                            let _ = qd_echo.send_datagram(pkt);
                            echoed += 1;
                        }
                    }
                    Ok(Err(_)) => break,
                    Err(_) => {}
                }
            }
            echoed
        }))
    } else {
        None
    };

    let mut total_verified = 0u64;
    let mut goodput_bps = 0.0f64;
    let mut window_ns = 0u128;
    let mut step_bins_bps: Vec<f64> = Vec::new();
    if arm != "game_only" {
        let mut rx = timeout(Duration::from_secs(20), qb.accept_uni())
            .await
            .expect("accept bulk uni timeout")
            .expect("accept bulk uni failed");
        let mut expected = [0x42u8; 8192];
        let mut data = [0u8; 8192];
        let mut first_rx: Option<Instant> = None;
        let mut warm_start_bytes = 0u64;
        let mut warm_start_at: Option<Instant> = None;
        let mut warm_end_bytes = 0u64;
        let mut warm_end_at: Option<Instant> = None;
        let mut sec_marks = vec![0u64; seconds as usize + 1];

        while let Some(n) = rx.read(&mut data[..1]).await.expect("bulk read") {
            assert_eq!(n, 1);
            rx.read_exact(&mut data[1..])
                .await
                .expect("bulk read exact");
            expected[..8].copy_from_slice(&total_verified.to_be_bytes());
            assert_eq!(data, expected, "bulk payload mismatch at {total_verified}");
            total_verified += data.len() as u64;
            let now = Instant::now();
            let t0 = *first_rx.get_or_insert(now);
            let elapsed = now.saturating_duration_since(t0);
            if elapsed <= WARMUP {
                warm_start_bytes = total_verified;
                warm_start_at = Some(now);
                sec_marks[0] = total_verified;
            }
            if elapsed >= WARMUP && elapsed <= WARMUP + end {
                warm_end_bytes = total_verified;
                warm_end_at = Some(now);
                let sec_idx = ((elapsed - WARMUP).as_secs() as usize + 1).min(seconds as usize);
                sec_marks[sec_idx] = total_verified;
            }
        }
        if let (Some(t_a), Some(t_b)) = (warm_start_at, warm_end_at)
            && t_b > t_a
        {
            window_ns = t_b.duration_since(t_a).as_nanos();
            goodput_bps =
                (warm_end_bytes.saturating_sub(warm_start_bytes)) as f64 * 8e9 / window_ns as f64;
        }
        for w in sec_marks.windows(2) {
            step_bins_bps.push(w[1].saturating_sub(w[0]) as f64 * 8.0);
        }
    } else {
        // Wait for client to close after game_only completes.
        let _ = timeout(Duration::from_secs(seconds + 15), qd.closed()).await;
    }

    // Give echo task a brief drain window before closing.
    sleep(Duration::from_millis(600)).await;
    done.store(true, Ordering::Relaxed);
    let echoed = match echo_task {
        Some(handle) => handle.await.unwrap_or(0),
        None => 0,
    };
    let rtts_us: Vec<u128> = conns.iter().map(|c| c.rtt().as_micros()).collect();
    println!(
        "WAN_S23B_SERVER_JSON {{\"arm\":\"{arm}\",\"echoed\":{echoed},\"total_verified_bytes\":{total_verified},\"window_ns\":{window_ns},\"goodput_bps\":{goodput_bps:.2},\"goodput_mbps\":{:.4},\"sec_mbps\":{:?},\"rtt_us\":{rtts_us:?}}}",
        goodput_bps / 1e6,
        step_bins_bps
            .iter()
            .map(|b| (b / 1e4).round() / 100.0)
            .collect::<Vec<_>>()
    );
    let _ = std::io::stdout().flush();
    for c in conns {
        c.close(0u32.into(), b"done");
    }
    ep.wait_idle().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "cross-host WAN S2-3B client; requires ARA_WAN_* env vars"]
async fn client() {
    let arm = parse_arm();
    let seconds = parse_seconds();
    let mbps = parse_mbps();
    let end = Duration::from_secs(seconds);
    let seed = parse_seed();
    let remote: SocketAddr = env::var("ARA_WAN_PEER")
        .expect("ARA_WAN_PEER required (e.g. 114.55.224.84:51820)")
        .parse()
        .expect("valid ARA_WAN_PEER");
    let self_pin = env::var("ARA_WAN_SELF_PIN").expect("ARA_WAN_SELF_PIN required");
    let peer_pin = env::var("ARA_WAN_PEER_PIN").expect("ARA_WAN_PEER_PIN required");
    let step_marker = env::var("ARA_WAN_STEP_MARKER").ok();

    let me = Local::new();
    write_pin_atomic(&self_pin, me.public());
    println!("WAN_SELF_PIN_READY role=client arm={arm}");
    let _ = std::io::stdout().flush();

    let peer = wait_peer_pin(&peer_pin).await;
    let ids = [me.public().id, peer.id];
    let trust = build_trust(&seed, ids);
    let ep = make_endpoint(&me, &peer, "0.0.0.0:0".parse().unwrap());

    // Brief pause so server can finish reading client.pin and bind UDP 51820.
    sleep(Duration::from_millis(300)).await;
    let count = conn_count_for_arm(&arm);
    let conns = establish_connections(0, &ep, Some(remote), count, &me, ids, &trust).await;
    let qd = &conns[0];
    let qb = if count == 2 { &conns[1] } else { &conns[0] };

    let rate = u32::from(mbps) * 125_000;
    let budget = DeviceBudget::new(rate, 65_536);
    let start = Instant::now() + WARMUP;
    println!(
        "WAN_CLIENT_CONNECTED arm={arm} mbps={mbps} init_rtt_us={:?}",
        conns
            .iter()
            .map(|c| c.rtt().as_micros())
            .collect::<Vec<_>>()
    );
    let _ = std::io::stdout().flush();

    let games_fut = async {
        if arm.starts_with("file_") {
            None
        } else {
            Some(client_echo_games(start, end, &budget, qd).await)
        }
    };
    let bulk_fut = async {
        if arm == "game_only" {
            None
        } else {
            Some(client_bulk(start, end, &arm, &budget, qb, rate, step_marker).await)
        }
    };
    let (echo, bulk) = tokio::join!(games_fut, bulk_fut);

    let (scheduled, sent, received, sp50, sp95, sp99, wp50, wp95, wp99) = match echo {
        Some(e) => (
            e.scheduled,
            e.sent,
            e.received,
            e.sched_p50_ns.map(|v| v as f64 / 1e6),
            e.sched_p95_ns.map(|v| v as f64 / 1e6),
            e.sched_p99_ns.map(|v| v as f64 / 1e6),
            e.wire_p50_ns.map(|v| v as f64 / 1e6),
            e.wire_p95_ns.map(|v| v as f64 / 1e6),
            e.wire_p99_ns.map(|v| v as f64 / 1e6),
        ),
        None => (0, 0, 0, None, None, None, None, None, None),
    };
    let (total_sent, step_detected, bulk_resp_ns, supp_cnt) = match bulk {
        Some(b) => (
            b.total_sent_bytes,
            b.step_detected,
            b.bulk_response_ns,
            b.suppressed_transitions,
        ),
        None => (0, false, None, 0),
    };
    let fmt_opt = |v: Option<f64>| match v {
        Some(x) => format!("{x:.3}"),
        None => "null".to_owned(),
    };
    let fmt_u128 = |v: Option<u128>| match v {
        Some(x) => x.to_string(),
        None => "null".to_owned(),
    };
    let rtts_us: Vec<u128> = conns.iter().map(|c| c.rtt().as_micros()).collect();
    println!(
        "WAN_S23B_CLIENT_JSON {{\"arm\":\"{arm}\",\"mbps\":{mbps},\"scheduled\":{scheduled},\"sent\":{sent},\"received\":{received},\"sched_rtt_p50_ms\":{},\"sched_rtt_p95_ms\":{},\"sched_rtt_p99_ms\":{},\"wire_rtt_p50_ms\":{},\"wire_rtt_p95_ms\":{},\"wire_rtt_p99_ms\":{},\"total_sent_bytes\":{total_sent},\"step_detected\":{step_detected},\"bulk_response_ns\":{},\"suppressed_transitions\":{supp_cnt},\"final_rtt_us\":{rtts_us:?},\"clock_domain\":\"client_monotonic_echo\"}}",
        fmt_opt(sp50),
        fmt_opt(sp95),
        fmt_opt(sp99),
        fmt_opt(wp50),
        fmt_opt(wp95),
        fmt_opt(wp99),
        fmt_u128(bulk_resp_ns)
    );
    let _ = std::io::stdout().flush();

    for c in conns {
        c.close(0u32.into(), b"done");
    }
    ep.wait_idle().await;
}

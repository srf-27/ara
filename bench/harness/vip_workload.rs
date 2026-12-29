//! Standalone cross-tool Virtual IP workload harness (`rustc +1.95.0 --edition 2024 -O vip_workload.rs -o vip_workload`).
//!
//! Runs over ANY overlay/mesh tool's Virtual IP (Ara, WireGuard, Tailscale, EasyTier, ZeroTier,
//! NetBird, or bare link) using identical TCP/UDP payloads and receiver-side verification + dedup.
//! Outputs a single JSON object to stdout. Zero external crates required.

use std::{
    collections::{HashMap, HashSet},
    env,
    io::{self, Read, Write},
    net::{SocketAddr, TcpListener, TcpStream, UdpSocket},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

const MAGIC_GAME: u32 = 0x4152_4731;
const MAGIC_UDP: u32 = 0x4152_5531;
const MAGIC_DONE: u32 = 0x4152_444e;
const GAME_PAYLOAD_DEFAULT: usize = 150;
const GAME_HZ_DEFAULT: u64 = 60;
const GAME_DEADLINE_MS: f64 = 20.0;
const TCP_PATTERN_LEN: usize = 64 * 1024;
const UDP_STREAM_IDLE_TTL: Duration = Duration::from_secs(60);
const MAX_UDP_STREAMS: usize = 1024;
static STREAM_NONCE: AtomicU64 = AtomicU64::new(1);

fn usage_and_exit() -> ! {
    eprintln!(
        "usage:\n  vip_workload server --bind <IP> --port <PORT>\n  vip_workload client --mode <tcp-up|tcp-down|tcp-bidir|udp-pps|udp-mtu|game-only|game-bulk> --target <IP:PORT> [--game-target <IP:PORT>] [--streams N] [--bytes N] [--secs S] [--pkt-size N] [--hz H] [--rate-mbps R]"
    );
    std::process::exit(2);
}

fn tcp_pattern() -> Vec<u8> {
    (0..TCP_PATTERN_LEN).map(|i| (i as u8) ^ 0x5a).collect()
}

fn verify_tcp_pattern(data: &[u8], offset: u64, pat: &[u8]) -> bool {
    let mut pos = (offset as usize) % pat.len();
    let mut rem = data;
    while !rem.is_empty() {
        let take = rem.len().min(pat.len() - pos);
        if rem[..take] != pat[pos..pos + take] {
            return false;
        }
        rem = &rem[take..];
        pos = (pos + take) % pat.len();
    }
    true
}

fn udp_payload_byte(seq: u64, idx: usize) -> u8 {
    ((seq as usize).wrapping_mul(31).wrapping_add(idx) as u8) ^ 0x33
}

fn fresh_stream_id() -> u64 {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);
    let pid = std::process::id() as u64;
    let nonce = STREAM_NONCE.fetch_add(1, Ordering::Relaxed);
    let id = nanos
        ^ pid.rotate_left(21)
        ^ nonce.wrapping_mul(0x9e37_79b9_7f4a_7c15);
    if id == 0 { 1 } else { id }
}

fn percentile(sorted: &[f64], pct: f64) -> Option<f64> {
    if sorted.is_empty() {
        return None;
    }
    let idx = ((sorted.len() as f64 * pct / 100.0).ceil() as usize)
        .saturating_sub(1)
        .min(sorted.len() - 1);
    Some(sorted[idx])
}

fn read_exact_or_eof(s: &mut TcpStream, buf: &mut [u8]) -> io::Result<bool> {
    let mut off = 0;
    while off < buf.len() {
        match s.read(&mut buf[off..]) {
            Ok(0) => return Ok(false),
            Ok(n) => off += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(true)
}

fn write_pattern(s: &mut TcpStream, total: u64, pat: &[u8], first_ms: Option<&AtomicU64>, rate_bps: u64) -> io::Result<u64> {
    let t0 = Instant::now();
    let mut sent = 0u64;
    while sent < total {
        let pos = (sent as usize) % pat.len();
        let chunk = ((total - sent) as usize).min(pat.len() - pos);
        s.write_all(&pat[pos..pos + chunk])?;
        sent += chunk as u64;
        if let Some(fm) = first_ms
            && fm.load(Ordering::Relaxed) == 0
        {
            let us = t0.elapsed().as_micros() as u64;
            let _ = fm.compare_exchange(0, us.max(1), Ordering::Relaxed, Ordering::Relaxed);
        }
        if rate_bps > 0 {
            let expected = Duration::from_secs_f64(sent as f64 / rate_bps as f64);
            let elapsed = t0.elapsed();
            if expected > elapsed {
                thread::sleep(expected - elapsed);
            }
        }
    }
    s.flush()?;
    Ok(sent)
}

fn read_and_verify_pattern(
    s: &mut TcpStream,
    target: u64,
    pat: &[u8],
    first_ms: Option<&AtomicU64>,
) -> io::Result<(u64, u64)> {
    let mut rbuf = vec![0u8; TCP_PATTERN_LEN];
    let t0 = Instant::now();
    let mut got = 0u64;
    while got < target {
        let want = ((target - got) as usize).min(rbuf.len());
        match s.read(&mut rbuf[..want]) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    format!("short_read got={got} expected={target}"),
                ));
            }
            Ok(n) => {
                if !verify_tcp_pattern(&rbuf[..n], got, pat) {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("payload_mismatch at offset={got}"),
                    ));
                }
                if got == 0
                    && let Some(fm) = first_ms
                    && fm.load(Ordering::Relaxed) == 0
                {
                    let us = t0.elapsed().as_micros() as u64;
                    let _ = fm.compare_exchange(0, us.max(1), Ordering::Relaxed, Ordering::Relaxed);
                }
                got += n as u64;
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok((got, t0.elapsed().as_micros() as u64))
}

fn handle_tcp_conn(mut stream: TcpStream) -> io::Result<()> {
    let _ = stream.set_nodelay(true);
    let mut hdr = [0u8; 17]; // 1B op ('U'|'D'|'B') + 8B bytes + 8B rate_bps
    if !read_exact_or_eof(&mut stream, &mut hdr)? {
        return Ok(());
    }
    let op = hdr[0];
    let target_bytes = u64::from_be_bytes(hdr[1..9].try_into().unwrap());
    let rate_bps = u64::from_be_bytes(hdr[9..17].try_into().unwrap());
    let pat = tcp_pattern();

    match op {
        b'U' => {
            let (got, elapsed_us) = read_and_verify_pattern(&mut stream, target_bytes, &pat, None)?;
            let mut resp = [0u8; 16];
            resp[..8].copy_from_slice(&got.to_be_bytes());
            resp[8..16].copy_from_slice(&elapsed_us.to_be_bytes());
            stream.write_all(&resp)?;
            stream.flush()?;
        }
        b'D' => {
            write_pattern(&mut stream, target_bytes, &pat, None, rate_bps)?;
            let mut ack = [0u8; 16];
            if !read_exact_or_eof(&mut stream, &mut ack)? {
                return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "missing tcp-down ack"));
            }
        }
        b'B' => {
            let mut rx_stream = stream.try_clone()?;
            let pat_rx = pat.clone();
            let rx_handle = thread::spawn(move || read_and_verify_pattern(&mut rx_stream, target_bytes, &pat_rx, None));
            let t0 = Instant::now();
            write_pattern(&mut stream, target_bytes, &pat, None, 0)?;
            let (got, _) = rx_handle
                .join()
                .map_err(|_| io::Error::other("tcp-bidir server rx panic"))??;
            let elapsed_us = t0.elapsed().as_micros() as u64;
            let mut resp = [0u8; 16];
            resp[..8].copy_from_slice(&got.to_be_bytes());
            resp[8..16].copy_from_slice(&elapsed_us.to_be_bytes());
            stream.write_all(&resp)?;
            stream.flush()?;
        }
        _ => {}
    }
    Ok(())
}

struct UdpStreamState {
    seen_seqs: HashSet<u64>,
    max_seq: u64,
    reorder: u64,
    rx_unique: u64,
    rx_bytes: u64,
    bad_payload: u64,
    first_rx: Option<Instant>,
    last_rx: Option<Instant>,
    last_activity: Instant,
    max_gap_ms: f64,
}

impl UdpStreamState {
    fn new(now: Instant) -> Self {
        Self {
            seen_seqs: HashSet::new(),
            max_seq: 0,
            reorder: 0,
            rx_unique: 0,
            rx_bytes: 0,
            bad_payload: 0,
            first_rx: None,
            last_rx: None,
            last_activity: now,
            max_gap_ms: 0.0,
        }
    }
}

fn evict_udp_streams(streams: &mut HashMap<(SocketAddr, u64), UdpStreamState>, now: Instant) {
    streams.retain(|_, st| now.duration_since(st.last_activity) <= UDP_STREAM_IDLE_TTL);
    while streams.len() >= MAX_UDP_STREAMS {
        let Some(oldest_key) = streams
            .iter()
            .min_by_key(|(_, st)| st.last_activity)
            .map(|(k, _)| *k)
        else {
            break;
        };
        streams.remove(&oldest_key);
    }
}

fn run_udp_echo(sock: UdpSocket) -> io::Result<()> {
    let mut buf = vec![0u8; 65_536];
    let mut streams: HashMap<(SocketAddr, u64), UdpStreamState> = HashMap::new();
    let mut last_evict = Instant::now();

    loop {
        let (n, src) = sock.recv_from(&mut buf)?;
        let now = Instant::now();
        if now.duration_since(last_evict) >= Duration::from_secs(5) {
            evict_udp_streams(&mut streams, now);
            last_evict = now;
        }
        if n < 12 {
            continue;
        }
        let magic = u32::from_be_bytes(buf[0..4].try_into().unwrap());
        if magic == MAGIC_GAME {
            let _ = sock.send_to(&buf[..n], src);
        } else if magic == MAGIC_UDP && n >= 20 {
            let stream_id = u64::from_be_bytes(buf[4..12].try_into().unwrap());
            let seq = u64::from_be_bytes(buf[12..20].try_into().unwrap());
            if stream_id == 0 || seq == 0 {
                continue;
            }
            let key = (src, stream_id);
            if !streams.contains_key(&key) {
                evict_udp_streams(&mut streams, now);
                streams.insert(key, UdpStreamState::new(now));
            }
            let st = streams.get_mut(&key).unwrap();
            st.last_activity = now;
            // Verify packet payload matches deterministic sender byte pattern.
            let payload_ok = buf[20..n]
                .iter()
                .enumerate()
                .all(|(i, &b)| b == udp_payload_byte(seq, i));
            if !payload_ok {
                st.bad_payload += 1;
                continue;
            }
            if st.first_rx.is_none() {
                st.first_rx = Some(now);
            }
            if let Some(prev) = st.last_rx {
                let gap = now.duration_since(prev).as_secs_f64() * 1000.0;
                if gap > st.max_gap_ms {
                    st.max_gap_ms = gap;
                }
            }
            st.last_rx = Some(now);
            if st.seen_seqs.insert(seq) {
                if seq < st.max_seq {
                    st.reorder += 1;
                } else {
                    st.max_seq = seq;
                }
                st.rx_unique += 1;
                st.rx_bytes += n as u64;
            }
        } else if magic == MAGIC_DONE && n >= 12 {
            let stream_id = u64::from_be_bytes(buf[4..12].try_into().unwrap());
            let mut reply = [0u8; 49];
            reply[0..4].copy_from_slice(&MAGIC_DONE.to_be_bytes());
            reply[4..12].copy_from_slice(&stream_id.to_be_bytes());
            if let Some(st) = streams.get_mut(&(src, stream_id)) {
                st.last_activity = now;
                let dur_us = match (st.first_rx, st.last_rx) {
                    (Some(a), Some(b)) => b.duration_since(a).as_micros() as u64,
                    _ => 0,
                };
                let gap_us = (st.max_gap_ms * 1000.0) as u32;
                reply[12..20].copy_from_slice(&st.rx_unique.to_be_bytes());
                reply[20..28].copy_from_slice(&st.rx_bytes.to_be_bytes());
                reply[28..36].copy_from_slice(&st.reorder.to_be_bytes());
                reply[36..40].copy_from_slice(&gap_us.to_be_bytes());
                reply[40..48].copy_from_slice(&dur_us.to_be_bytes());
                reply[48] = if st.rx_unique > 0 && st.bad_payload == 0 { 1 } else { 0 };
            }
            let _ = sock.send_to(&reply, src);
        }
    }
}

fn run_server(bind_ip: &str, port: u16) -> io::Result<()> {
    let addr = format!("{bind_ip}:{port}");
    let tcp = TcpListener::bind(&addr)?;
    let udp = UdpSocket::bind(&addr)?;
    eprintln!("VIP_WORKLOAD_READY {addr}");
    let _ = thread::spawn(move || {
        let _ = run_udp_echo(udp);
    });
    for conn in tcp.incoming() {
        match conn {
            Ok(s) => {
                thread::spawn(move || {
                    let _ = handle_tcp_conn(s);
                });
            }
            Err(e) => {
                eprintln!("accept error: {e}");
                thread::sleep(Duration::from_millis(20));
            }
        }
    }
    Ok(())
}

fn run_tcp_streams(
    target: &str,
    op: u8,
    streams: usize,
    total_bytes: u64,
    rate_mbps: f64,
) -> io::Result<(u64, f64, f64, f64)> {
    let per_stream = (total_bytes / streams.max(1) as u64).max(1);
    let per_rate_bps = if rate_mbps > 0.0 {
        ((rate_mbps * 1_000_000.0 / 8.0) / streams.max(1) as f64) as u64
    } else {
        0
    };
    let pat = Arc::new(tcp_pattern());
    let t_start = Instant::now();
    let first_ms = Arc::new(AtomicU64::new(0));
    let mut handles = Vec::with_capacity(streams);

    for _ in 0..streams {
        let target_s = target.to_owned();
        let first_ms_c = first_ms.clone();
        let pat_c = pat.clone();
        handles.push(thread::spawn(move || -> io::Result<(u64, u64)> {
            let mut stream = TcpStream::connect_timeout(
                &target_s
                    .parse()
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?,
                Duration::from_secs(10),
            )?;
            let _ = stream.set_nodelay(true);
            let _ = stream.set_read_timeout(Some(Duration::from_secs(60)));
            let _ = stream.set_write_timeout(Some(Duration::from_secs(60)));
            let mut hdr = [0u8; 17];
            hdr[0] = op;
            hdr[1..9].copy_from_slice(&per_stream.to_be_bytes());
            hdr[9..17].copy_from_slice(&per_rate_bps.to_be_bytes());
            stream.write_all(&hdr)?;
            stream.flush()?;

            let (rx_verified, tx_done) = match op {
                b'U' => {
                    let tx_done = write_pattern(&mut stream, per_stream, &pat_c, Some(&first_ms_c), per_rate_bps)?;
                    let mut resp = [0u8; 16];
                    if !read_exact_or_eof(&mut stream, &mut resp)? {
                        return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "missing_tcp_up_ack"));
                    }
                    let remote_got = u64::from_be_bytes(resp[0..8].try_into().unwrap());
                    if tx_done != per_stream || remote_got != per_stream {
                        return Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            format!("short_tcp_up tx={tx_done} remote_rx={remote_got} expected={per_stream}"),
                        ));
                    }
                    (remote_got, tx_done)
                }
                b'D' => {
                    let (local_got, elapsed_us) =
                        read_and_verify_pattern(&mut stream, per_stream, &pat_c, Some(&first_ms_c))?;
                    let mut ack = [0u8; 16];
                    ack[..8].copy_from_slice(&local_got.to_be_bytes());
                    ack[8..16].copy_from_slice(&elapsed_us.to_be_bytes());
                    stream.write_all(&ack)?;
                    stream.flush()?;
                    (local_got, 0)
                }
                b'B' => {
                    let mut rx_stream = stream.try_clone()?;
                    let fmc = first_ms_c.clone();
                    let pat_rx = pat_c.clone();
                    let rx_h = thread::spawn(move || {
                        read_and_verify_pattern(&mut rx_stream, per_stream, &pat_rx, Some(&fmc))
                    });
                    let tx_done = write_pattern(&mut stream, per_stream, &pat_c, None, 0)?;
                    let (local_got, _) = rx_h
                        .join()
                        .map_err(|_| io::Error::other("tcp-bidir client rx panic"))??;
                    let mut resp = [0u8; 16];
                    if !read_exact_or_eof(&mut stream, &mut resp)? {
                        return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "missing_tcp_bidir_ack"));
                    }
                    let remote_got = u64::from_be_bytes(resp[0..8].try_into().unwrap());
                    if tx_done != per_stream || local_got != per_stream || remote_got != per_stream {
                        return Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            format!(
                                "short_tcp_bidir tx={tx_done} local_rx={local_got} remote_rx={remote_got} expected={per_stream}"
                            ),
                        ));
                    }
                    (local_got.saturating_add(remote_got), tx_done)
                }
                _ => unreachable!(),
            };
            Ok((rx_verified, tx_done))
        }));
    }

    let expected_total = match op {
        b'B' => per_stream.saturating_mul(streams.max(1) as u64).saturating_mul(2),
        _ => per_stream.saturating_mul(streams.max(1) as u64),
    };
    let mut total_rx = 0u64;
    for h in handles {
        let (rx, _) = h.join().map_err(|_| io::Error::other("tcp worker panicked"))??;
        total_rx = total_rx.saturating_add(rx);
    }
    if total_rx != expected_total {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            format!("total_rx={total_rx} expected={expected_total}"),
        ));
    }
    let elapsed_s = t_start.elapsed().as_secs_f64();
    let mbps = if elapsed_s > 0.0 {
        (total_rx as f64 * 8.0) / (elapsed_s * 1_000_000.0)
    } else {
        0.0
    };
    let fms = first_ms.load(Ordering::Relaxed) as f64 / 1000.0;
    Ok((total_rx, elapsed_s, mbps, fms))
}

struct GameSample {
    sent_at: Instant,
    rtt_ms: Option<f64>,
}

struct GameStats {
    sent: u64,
    recv: u64,
    reorder: u64,
    max_gap_ms: f64,
    first_valid_ms: Option<f64>,
    rtts_ms: Vec<f64>,
    missed_deadline: u64,
    samples: Vec<GameSample>,
}

fn run_game_probe(
    target: &str,
    hz: u64,
    pkt_size: usize,
    dur: Duration,
    stop: Option<Arc<AtomicBool>>,
) -> io::Result<GameStats> {
    let sock = UdpSocket::bind("0.0.0.0:0")?;
    sock.connect(target)?;
    sock.set_read_timeout(Some(Duration::from_millis(5)))?;

    let sz = pkt_size.max(20);
    let interval = Duration::from_secs_f64(1.0 / hz.max(1) as f64);
    let t0 = Instant::now();
    let deadline = t0 + dur;
    let mut next_send = t0;
    let mut seq = 1u64;
    let mut inflight: HashMap<u64, Instant> = HashMap::new();
    let mut records: Vec<(u64, Instant, Option<f64>)> = Vec::new();
    let mut seq_to_idx: HashMap<u64, usize> = HashMap::new();
    let mut rtts_ms = Vec::new();
    let mut recv = 0u64;
    let mut max_seq = 0u64;
    let mut reorder = 0u64;
    let mut last_rx: Option<Instant> = None;
    let mut max_gap_ms = 0.0_f64;
    let mut first_valid_ms = None;
    let mut missed_deadline = 0u64;
    let mut send_buf = vec![0x42_u8; sz];
    let mut recv_buf = vec![0u8; sz + 64];

    while Instant::now() < deadline && stop.as_ref().is_none_or(|s| !s.load(Ordering::Acquire)) {
        let now = Instant::now();
        if now >= next_send {
            send_buf[0..4].copy_from_slice(&MAGIC_GAME.to_be_bytes());
            send_buf[4..12].copy_from_slice(&seq.to_be_bytes());
            send_buf[12..20].copy_from_slice(&(now.duration_since(t0).as_micros() as u64).to_be_bytes());
            if sock.send(&send_buf).is_ok() {
                let idx = records.len();
                records.push((seq, now, None));
                seq_to_idx.insert(seq, idx);
                inflight.insert(seq, now);
                seq += 1;
            }
            next_send += interval;
            if next_send < now {
                next_send = now + interval;
            }
        }
        loop {
            match sock.recv(&mut recv_buf) {
                Ok(n) if n >= 20 && u32::from_be_bytes(recv_buf[0..4].try_into().unwrap()) == MAGIC_GAME => {
                    let rseq = u64::from_be_bytes(recv_buf[4..12].try_into().unwrap());
                    if let Some(sent_at) = inflight.remove(&rseq) {
                        let rnow = Instant::now();
                        let rtt = rnow.duration_since(sent_at).as_secs_f64() * 1000.0;
                        if let Some(&idx) = seq_to_idx.get(&rseq) {
                            records[idx].2 = Some(rtt);
                        }
                        if first_valid_ms.is_none() {
                            first_valid_ms = Some(rnow.duration_since(t0).as_secs_f64() * 1000.0);
                        }
                        if let Some(prev) = last_rx {
                            let gap = rnow.duration_since(prev).as_secs_f64() * 1000.0;
                            if gap > max_gap_ms {
                                max_gap_ms = gap;
                            }
                        }
                        last_rx = Some(rnow);
                        if rseq < max_seq {
                            reorder += 1;
                        } else {
                            max_seq = rseq;
                        }
                        if rtt > GAME_DEADLINE_MS {
                            missed_deadline += 1;
                        }
                        rtts_ms.push(rtt);
                        recv += 1;
                    }
                }
                Ok(_) => continue,
                Err(_) => break,
            }
        }
    }
    let drain_end = Instant::now() + Duration::from_millis(200);
    while Instant::now() < drain_end && !inflight.is_empty() {
        match sock.recv(&mut recv_buf) {
            Ok(n) if n >= 20 && u32::from_be_bytes(recv_buf[0..4].try_into().unwrap()) == MAGIC_GAME => {
                let rseq = u64::from_be_bytes(recv_buf[4..12].try_into().unwrap());
                if let Some(sent_at) = inflight.remove(&rseq) {
                    let rtt = sent_at.elapsed().as_secs_f64() * 1000.0;
                    if let Some(&idx) = seq_to_idx.get(&rseq) {
                        records[idx].2 = Some(rtt);
                    }
                    if rtt > GAME_DEADLINE_MS {
                        missed_deadline += 1;
                    }
                    rtts_ms.push(rtt);
                    recv += 1;
                }
            }
            _ => break,
        }
    }
    let sent = seq - 1;
    let lost = sent.saturating_sub(recv);
    missed_deadline = missed_deadline.saturating_add(lost);
    let samples = records
        .into_iter()
        .map(|(_, sent_at, rtt_ms)| GameSample { sent_at, rtt_ms })
        .collect();
    Ok(GameStats {
        sent,
        recv,
        reorder,
        max_gap_ms,
        first_valid_ms,
        rtts_ms,
        missed_deadline,
        samples,
    })
}

fn fmt_opt_f64(v: Option<f64>) -> String {
    v.map_or_else(|| "null".to_owned(), |x| format!("{x:.3}"))
}

fn run_udp_stream(target: &str, pkt_size: usize, dur: Duration, rate_mbps: f64) -> io::Result<String> {
    let sock = UdpSocket::bind("0.0.0.0:0")?;
    sock.connect(target)?;
    sock.set_read_timeout(Some(Duration::from_millis(150)))?;
    let sz = pkt_size.max(24);
    let stream_id = fresh_stream_id();
    let mut pkt = vec![0u8; sz];
    pkt[0..4].copy_from_slice(&MAGIC_UDP.to_be_bytes());
    pkt[4..12].copy_from_slice(&stream_id.to_be_bytes());
    let rate_bps = if rate_mbps > 0.0 {
        rate_mbps * 1_000_000.0 / 8.0
    } else {
        0.0
    };
    let t0 = Instant::now();
    let deadline = t0 + dur;
    let mut tx_attempts = 0u64;
    let mut tx_ok = 0u64;
    let mut tx_errors = 0u64;
    while Instant::now() < deadline {
        tx_attempts += 1;
        let next_seq = tx_ok + 1;
        pkt[12..20].copy_from_slice(&next_seq.to_be_bytes());
        for (i, b) in pkt[20..sz].iter_mut().enumerate() {
            *b = udp_payload_byte(next_seq, i);
        }
        match sock.send(&pkt) {
            Ok(n) if n == sz => {
                tx_ok = next_seq;
            }
            _ => {
                tx_errors += 1;
            }
        }
        if rate_bps > 0.0 {
            let expected = Duration::from_secs_f64((tx_ok.max(1) as f64 * sz as f64) / rate_bps);
            let el = t0.elapsed();
            if expected > el {
                thread::sleep(expected - el);
            }
        }
    }
    let elapsed_s = t0.elapsed().as_secs_f64();
    // Allow in-flight UDP packets to drain before requesting the terminal receiver summary.
    thread::sleep(Duration::from_millis(150));
    let mut done = [0u8; 12];
    done[0..4].copy_from_slice(&MAGIC_DONE.to_be_bytes());
    done[4..12].copy_from_slice(&stream_id.to_be_bytes());
    let mut reply = [0u8; 64];
    let mut got_done = None;
    for _ in 0..8 {
        let _ = sock.send(&done);
        if let Ok(n) = sock.recv(&mut reply)
            && n >= 49
            && u32::from_be_bytes(reply[0..4].try_into().unwrap()) == MAGIC_DONE
            && u64::from_be_bytes(reply[4..12].try_into().unwrap()) == stream_id
        {
            let rx_unique = u64::from_be_bytes(reply[12..20].try_into().unwrap());
            let rx_bytes = u64::from_be_bytes(reply[20..28].try_into().unwrap());
            let reorder = u64::from_be_bytes(reply[28..36].try_into().unwrap());
            let gap_ms = u32::from_be_bytes(reply[36..40].try_into().unwrap()) as f64 / 1000.0;
            let dur_us = u64::from_be_bytes(reply[40..48].try_into().unwrap());
            let status = reply[48];
            got_done = Some((rx_unique, rx_bytes, reorder, gap_ms, dur_us, status));
            break;
        }
    }
    match got_done {
        Some((rx_unique, rx_bytes, reorder, gap_ms, dur_us, status)) => {
            if status == 0 || rx_unique == 0 {
                return Ok(format!(
                    "{{\"ok\":false,\"pkt_size\":{sz},\"sent_packets\":{tx_ok},\"tx_attempts\":{tx_attempts},\"tx_ok\":{tx_ok},\"tx_errors\":{tx_errors},\"rx_unique_packets\":{rx_unique},\"error\":\"no_valid_samples\"}}"
                ));
            }
            if rx_unique > tx_ok {
                return Ok(format!(
                    "{{\"ok\":false,\"pkt_size\":{sz},\"sent_packets\":{tx_ok},\"tx_attempts\":{tx_attempts},\"tx_ok\":{tx_ok},\"tx_errors\":{tx_errors},\"rx_unique_packets\":{rx_unique},\"error\":\"rx_exceeds_tx\"}}"
                ));
            }
            let eff_s = if dur_us > 0 { dur_us as f64 / 1_000_000.0 } else { elapsed_s };
            let pps = if eff_s > 0.0 { rx_unique as f64 / eff_s } else { 0.0 };
            let mbps = if eff_s > 0.0 { (rx_bytes as f64 * 8.0) / (eff_s * 1_000_000.0) } else { 0.0 };
            let loss_pct = if tx_ok > 0 { tx_ok.saturating_sub(rx_unique) as f64 * 100.0 / tx_ok as f64 } else { 0.0 };
            let reorder_pct = if rx_unique > 0 { reorder as f64 * 100.0 / rx_unique as f64 } else { 0.0 };
            Ok(format!(
                "{{\"ok\":true,\"pkt_size\":{sz},\"sent_packets\":{tx_ok},\"tx_attempts\":{tx_attempts},\"tx_ok\":{tx_ok},\"tx_errors\":{tx_errors},\"rx_unique_packets\":{rx_unique},\"rx_bytes\":{rx_bytes},\"elapsed_secs\":{eff_s:.4},\"pps\":{pps:.1},\"mbps\":{mbps:.3},\"loss_pct\":{loss_pct:.3},\"reorder_pct\":{reorder_pct:.3},\"max_gap_ms\":{gap_ms:.3}}}"
            ))
        }
        None => Ok(format!(
            "{{\"ok\":false,\"pkt_size\":{sz},\"sent_packets\":{tx_ok},\"tx_attempts\":{tx_attempts},\"tx_ok\":{tx_ok},\"tx_errors\":{tx_errors},\"error\":\"missing_done_reply\"}}"
        )),
    }
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() {
        usage_and_exit();
    }
    let role = args[0].as_str();
    let get = |flag: &str| -> Option<String> {
        args.iter()
            .position(|a| a == flag)
            .and_then(|i| args.get(i + 1).cloned())
    };
    if role == "server" {
        let bind = get("--bind").unwrap_or_else(|| "0.0.0.0".to_owned());
        let port: u16 = get("--port")
            .and_then(|s| s.parse().ok())
            .unwrap_or_else(|| usage_and_exit());
        if let Err(e) = run_server(&bind, port) {
            eprintln!("server error: {e}");
            std::process::exit(1);
        }
        return;
    }
    if role != "client" {
        usage_and_exit();
    }
    let mode = get("--mode").unwrap_or_else(|| usage_and_exit());
    let target = get("--target").unwrap_or_else(|| usage_and_exit());
    let game_target = get("--game-target").unwrap_or_else(|| target.clone());
    let streams: usize = get("--streams").and_then(|s| s.parse().ok()).unwrap_or(1);
    let bytes: u64 = get("--bytes").and_then(|s| s.parse().ok()).unwrap_or(16 * 1024 * 1024);
    let secs: f64 = get("--secs").and_then(|s| s.parse().ok()).unwrap_or(5.0);
    let pkt_size: usize = get("--pkt-size").and_then(|s| s.parse().ok()).unwrap_or(GAME_PAYLOAD_DEFAULT);
    let hz: u64 = get("--hz").and_then(|s| s.parse().ok()).unwrap_or(GAME_HZ_DEFAULT);
    let rate_mbps: f64 = get("--rate-mbps").and_then(|s| s.parse().ok()).unwrap_or(0.0);

    let out = match mode.as_str() {
        "tcp-up" | "tcp-down" | "tcp-bidir" => {
            let op = match mode.as_str() {
                "tcp-up" => b'U',
                "tcp-down" => b'D',
                _ => b'B',
            };
            match run_tcp_streams(&target, op, streams, bytes, rate_mbps) {
                Ok((rx_bytes, elapsed_s, mbps, fms)) => format!(
                    "{{\"ok\":true,\"mode\":\"{mode}\",\"streams\":{streams},\"rx_verified_bytes\":{rx_bytes},\"elapsed_secs\":{elapsed_s:.4},\"mbps\":{mbps:.3},\"first_valid_packet_ms\":{fms:.3}}}"
                ),
                Err(e) => format!("{{\"ok\":false,\"mode\":\"{mode}\",\"error\":\"{}\"}}", e.to_string().replace('"', "'")),
            }
        }
        "udp-pps" | "udp-mtu" => match run_udp_stream(&target, pkt_size, Duration::from_secs_f64(secs), rate_mbps) {
            Ok(s) => s,
            Err(e) => format!("{{\"ok\":false,\"mode\":\"{mode}\",\"error\":\"{}\"}}", e.to_string().replace('"', "'")),
        },
        "game-only" => match run_game_probe(&target, hz, pkt_size, Duration::from_secs_f64(secs), None) {
            Ok(mut gs) => {
                gs.rtts_ms.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
                let loss_pct = if gs.sent > 0 { gs.sent.saturating_sub(gs.recv) as f64 * 100.0 / gs.sent as f64 } else { 0.0 };
                let reorder_pct = if gs.recv > 0 { gs.reorder as f64 * 100.0 / gs.recv as f64 } else { 0.0 };
                let miss_pct = if gs.sent > 0 { gs.missed_deadline as f64 * 100.0 / gs.sent as f64 } else { 0.0 };
                format!(
                    "{{\"ok\":{},\"mode\":\"game-only\",\"sent\":{},\"recv\":{},\"loss_pct\":{loss_pct:.3},\"reorder_pct\":{reorder_pct:.3},\"missed_deadline_pct\":{miss_pct:.3},\"max_gap_ms\":{:.3},\"first_valid_packet_ms\":{},\"rtt_p50_ms\":{},\"rtt_p95_ms\":{},\"rtt_p99_ms\":{}}}",
                    gs.recv > 0,
                    gs.sent,
                    gs.recv,
                    gs.max_gap_ms,
                    fmt_opt_f64(gs.first_valid_ms),
                    fmt_opt_f64(percentile(&gs.rtts_ms, 50.0)),
                    fmt_opt_f64(percentile(&gs.rtts_ms, 95.0)),
                    fmt_opt_f64(percentile(&gs.rtts_ms, 99.0)),
                )
            }
            Err(e) => format!("{{\"ok\":false,\"mode\":\"game-only\",\"error\":\"{}\"}}", e.to_string().replace('"', "'")),
        },
        "game-bulk" => {
            let stop = Arc::new(AtomicBool::new(false));
            let stop_c = stop.clone();
            let t_game = game_target.clone();
            let game_h = thread::spawn(move || {
                run_game_probe(&t_game, hz, pkt_size, Duration::from_secs_f64(secs.max(15.0)), Some(stop_c))
            });
            thread::sleep(Duration::from_millis(500));
            let bulk_start = Instant::now();
            let bulk_res = run_tcp_streams(&target, b'U', streams, bytes, rate_mbps);
            let bulk_end = Instant::now();
            thread::sleep(Duration::from_millis(400));
            stop.store(true, Ordering::Release);
            let game_res = game_h.join().map_err(|_| io::Error::other("game thread panic"));
            match (bulk_res, game_res) {
                (Ok((rx_bytes, el_s, mbps, fms)), Ok(Ok(gs))) => {
                    // Measure primary game-under-load metrics strictly inside [bulk_start, bulk_end].
                    let mut ov_sent = 0u64;
                    let mut ov_recv = 0u64;
                    let mut ov_missed = 0u64;
                    let mut ov_rtts = Vec::new();
                    for sample in &gs.samples {
                        if sample.sent_at >= bulk_start && sample.sent_at <= bulk_end {
                            ov_sent += 1;
                            if let Some(rtt) = sample.rtt_ms {
                                ov_recv += 1;
                                if rtt > GAME_DEADLINE_MS {
                                    ov_missed += 1;
                                }
                                ov_rtts.push(rtt);
                            } else {
                                ov_missed += 1;
                            }
                        }
                    }
                    ov_rtts.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
                    let loss_pct = if ov_sent > 0 { ov_sent.saturating_sub(ov_recv) as f64 * 100.0 / ov_sent as f64 } else { 0.0 };
                    let reorder_pct = if gs.recv > 0 { gs.reorder as f64 * 100.0 / gs.recv as f64 } else { 0.0 };
                    let miss_pct = if ov_sent > 0 { ov_missed as f64 * 100.0 / ov_sent as f64 } else { 0.0 };
                    format!(
                        "{{\"ok\":{},\"mode\":\"game-bulk\",\"streams\":{streams},\"bulk_rx_verified_bytes\":{rx_bytes},\"bulk_elapsed_secs\":{el_s:.4},\"bulk_mbps\":{mbps:.3},\"first_valid_packet_ms\":{fms:.3},\"game_sent\":{ov_sent},\"game_recv\":{ov_recv},\"game_total_sent\":{},\"game_total_recv\":{},\"game_loss_pct\":{loss_pct:.3},\"game_reorder_pct\":{reorder_pct:.3},\"game_missed_deadline_pct\":{miss_pct:.3},\"game_max_gap_ms\":{:.3},\"game_rtt_p50_ms\":{},\"game_rtt_p95_ms\":{},\"game_rtt_p99_ms\":{}}}",
                        ov_recv > 0 && rx_bytes > 0,
                        gs.sent,
                        gs.recv,
                        gs.max_gap_ms,
                        fmt_opt_f64(percentile(&ov_rtts, 50.0)),
                        fmt_opt_f64(percentile(&ov_rtts, 95.0)),
                        fmt_opt_f64(percentile(&ov_rtts, 99.0)),
                    )
                }
                (Err(e), _) => format!("{{\"ok\":false,\"mode\":\"game-bulk\",\"error\":\"{}\"}}", e.to_string().replace('"', "'")),
                _ => "{\"ok\":false,\"mode\":\"game-bulk\",\"error\":\"workload_failed\"}".to_owned(),
            }
        }
        _ => usage_and_exit(),
    };
    println!("{out}");
}

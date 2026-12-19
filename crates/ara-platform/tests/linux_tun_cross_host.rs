#![cfg(all(target_os = "linux", not(target_env = "ohos")))]
//! Cross-host S2-4 Linux TUN-to-TUN precheck & turnkey physical 1 GbE acceptance harness.
//! - Uses production `ara_platform::OsTunDevice` (`tun-rs`) on both hosts over real UDP.
//! - Counts ONLY unique round-trip verified payload bytes (never double-counts tx + rx).
//! - Samples same-window process CPU via `/proc/self/stat` and includes a matched-rate UDP
//!   baseline (without TUN) to measure exact `tun-rs` CPU delta.
//! - Always emits `physical_gate="NOT_EVALUATED"` unless evaluated on verified physical 1 GbE NICs.

use ara_platform::{DesiredNetwork, DeviceGeneration, OsTunDevice, TunDevice};
use ara_proto::PacketBuffer;
use std::{
    env, fs,
    io::{ErrorKind, Write},
    net::{SocketAddr, UdpSocket},
    os::fd::AsRawFd,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

const PAYLOAD_LEN: usize = 1372; // 20B IPv4 + 8B UDP + 1372B payload = 1400B L3 frame
const MAGIC: u64 = 0x4152_4153_3234_5631; // "ARAS24V1"
const APP_PORT: u16 = 9000;

fn set_udp_buffers(sock: &UdpSocket, bytes: i32) {
    let fd = sock.as_raw_fd();
    // SAFETY: valid socket fd and pointer to i32 option value.
    unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_RCVBUF,
            (&bytes as *const i32).cast(),
            std::mem::size_of::<i32>() as libc::socklen_t,
        );
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_SNDBUF,
            (&bytes as *const i32).cast(),
            std::mem::size_of::<i32>() as libc::socklen_t,
        );
    }
}

#[derive(Clone, Copy, Debug)]
struct CpuSample {
    user_ticks: u64,
    sys_ticks: u64,
}

fn read_proc_cpu() -> CpuSample {
    let text = fs::read_to_string("/proc/self/stat").expect("read /proc/self/stat");
    let rparen = text.rfind(')').expect("valid /proc/self/stat");
    let fields: Vec<&str> = text[rparen + 2..].split_whitespace().collect();
    // After comm (field 2), index 0 is state (field 3), so utime (field 14) is 11, stime (field 15) is 12.
    let user_ticks: u64 = fields[11].parse().expect("utime");
    let sys_ticks: u64 = fields[12].parse().expect("stime");
    CpuSample {
        user_ticks,
        sys_ticks,
    }
}

fn clk_tck() -> f64 {
    // SAFETY: standard POSIX sysconf query.
    let v = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
    if v > 0 { v as f64 } else { 100.0 }
}

fn cpu_delta_stats(before: CpuSample, after: CpuSample, wall_s: f64) -> (f64, f64, f64) {
    let hz = clk_tck();
    let u = after.user_ticks.saturating_sub(before.user_ticks) as f64 / hz;
    let s = after.sys_ticks.saturating_sub(before.sys_ticks) as f64 / hz;
    let pct = if wall_s > 0.0 {
        100.0 * (u + s) / wall_s
    } else {
        0.0
    };
    (u, s, pct)
}

fn fill_payload(buf: &mut [u8; PAYLOAD_LEN], seq: u64, send_ns: u64) {
    buf[0..8].copy_from_slice(&MAGIC.to_be_bytes());
    buf[8..16].copy_from_slice(&seq.to_be_bytes());
    buf[16..24].copy_from_slice(&send_ns.to_be_bytes());
    let tag = (seq as u8).wrapping_mul(31).wrapping_add(0x5a);
    buf[24..].fill(tag);
}

fn verify_payload(buf: &[u8]) -> Option<(u64, u64)> {
    if buf.len() != PAYLOAD_LEN {
        return None;
    }
    let magic = u64::from_be_bytes(buf[0..8].try_into().ok()?);
    if magic != MAGIC {
        return None;
    }
    let seq = u64::from_be_bytes(buf[8..16].try_into().ok()?);
    let send_ns = u64::from_be_bytes(buf[16..24].try_into().ok()?);
    let tag = (seq as u8).wrapping_mul(31).wrapping_add(0x5a);
    if buf[24..].iter().all(|&b| b == tag) {
        Some((seq, send_ns))
    } else {
        None
    }
}

fn percentile(sorted: &[u64], p: usize) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let idx = (sorted.len() * p).div_ceil(100).saturating_sub(1);
    sorted[idx.min(sorted.len() - 1)] as f64 / 1e6
}

fn parse_env_u64(key: &str, default: u64) -> u64 {
    env::var(key)
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(default)
}

#[test]
#[ignore = "cross-host S2-4 Linux TUN server; requires root and ARA_S24_* env vars"]
fn s24_tun_server() {
    let listen: SocketAddr = env::var("ARA_S24_LISTEN")
        .unwrap_or_else(|_| "0.0.0.0:51820".to_owned())
        .parse()
        .expect("valid ARA_S24_LISTEN");
    let max_secs = parse_env_u64("ARA_S24_MAX_SECS", 45);
    let env_label = env::var("ARA_S24_ENV").unwrap_or_else(|_| "cloud_wan_precheck".to_owned());

    let device = Arc::new(
        OsTunDevice::open(
            Some("ara-s24-srv"),
            &DesiredNetwork {
                addresses: vec!["198.18.24.2/24".parse().unwrap()],
                routes: vec![],
                mtu: 1460,
                disable_offload: true,
            },
            DeviceGeneration::INITIAL,
        )
        .expect("open ara-s24-srv TUN"),
    );

    let transport = Arc::new(UdpSocket::bind(listen).expect("bind transport UDP"));
    set_udp_buffers(&transport, 4 << 20);
    transport
        .set_read_timeout(Some(Duration::from_millis(200)))
        .expect("set transport read timeout");

    let app = UdpSocket::bind(("198.18.24.2", APP_PORT)).expect("bind TUN app echo UDP");
    set_udp_buffers(&app, 4 << 20);
    app.set_read_timeout(Some(Duration::from_millis(200)))
        .expect("set app read timeout");

    println!("S24_TUN_SERVER_READY addr={listen}");
    let _ = std::io::stdout().flush();

    let stop = Arc::new(AtomicBool::new(false));
    let peer_addr = Arc::new(std::sync::Mutex::new(None::<SocketAddr>));
    let echoed = Arc::new(AtomicU64::new(0));
    let corrupted = Arc::new(AtomicU64::new(0));

    // App thread: reads from kernel UDP on 198.18.24.2:9000, verifies payload, echoes back.
    let stop_app = Arc::clone(&stop);
    let echoed_app = Arc::clone(&echoed);
    let corrupted_app = Arc::clone(&corrupted);
    let app_handle = thread::spawn(move || {
        let mut buf = [0u8; 2048];
        while !stop_app.load(Ordering::Relaxed) {
            match app.recv_from(&mut buf) {
                Ok((n, from)) => {
                    if verify_payload(&buf[..n]).is_some() {
                        let _ = app.send_to(&buf[..n], from);
                        echoed_app.fetch_add(1, Ordering::Relaxed);
                    } else {
                        corrupted_app.fetch_add(1, Ordering::Relaxed);
                    }
                }
                Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {}
                Err(_) => break,
            }
        }
    });

    // TUN -> UDP thread: reads echoed IPv4 packets from TUN and sends over UDP 51820 to peer.
    let dev_tx = Arc::clone(&device);
    let tr_tx = Arc::clone(&transport);
    let peer_tx = Arc::clone(&peer_addr);
    let stop_tx = Arc::clone(&stop);
    let tun_tx_handle = thread::spawn(move || {
        let mut batch: Vec<PacketBuffer> = (0..32)
            .map(|_| PacketBuffer::copy_from_slice(&[]))
            .collect();
        while !stop_tx.load(Ordering::Relaxed) {
            match dev_tx.recv_batch_timeout(&mut batch, Duration::from_millis(200)) {
                Ok(n) => {
                    let target = *peer_tx.lock().unwrap();
                    if let Some(to) = target {
                        for pkt in &batch[..n] {
                            let bytes: &[u8] = pkt.as_ref();
                            if bytes.len() >= 20 && (bytes[0] >> 4) == 4 {
                                let _ = tr_tx.send_to(bytes, to);
                            }
                        }
                    }
                }
                Err(e) if matches!(e.kind(), ErrorKind::TimedOut | ErrorKind::WouldBlock) => {}
                Err(e) if e.kind() == ErrorKind::Interrupted => break,
                Err(_) => break,
            }
        }
    });

    // Main thread (UDP -> TUN): receives raw IPv4 frames from peer over UDP 51820 and injects into TUN.
    let mut buf = [0u8; 2048];
    let overall_start = Instant::now();
    let mut active_start: Option<Instant> = None;
    let mut cpu_start: Option<CpuSample> = None;
    let mut last_rx = Instant::now();
    let mut rx_pkts = 0u64;

    while overall_start.elapsed() < Duration::from_secs(max_secs) {
        match transport.recv_from(&mut buf) {
            Ok((n, from)) => {
                if n == 4 && &buf[..4] == b"DONE" {
                    break;
                }
                if active_start.is_none() {
                    active_start = Some(Instant::now());
                    cpu_start = Some(read_proc_cpu());
                }
                last_rx = Instant::now();
                {
                    let mut guard = peer_addr.lock().unwrap();
                    if *guard != Some(from) {
                        *guard = Some(from);
                    }
                }
                if n >= 20 && (buf[0] >> 4) == 4 {
                    let _ = device.send_batch(&[PacketBuffer::copy_from_slice(&buf[..n])]);
                    rx_pkts += 1;
                }
            }
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                if active_start.is_some() && last_rx.elapsed() > Duration::from_secs(3) {
                    break;
                }
            }
            Err(_) => break,
        }
    }

    let wall_s = active_start.map_or(0.0, |t| t.elapsed().as_secs_f64());
    let cpu_end = read_proc_cpu();
    let (u_s, s_s, cpu_pct) = cpu_start
        .map(|b| cpu_delta_stats(b, cpu_end, wall_s))
        .unwrap_or((0.0, 0.0, 0.0));

    stop.store(true, Ordering::Relaxed);
    let interrupt_ok = device.interrupt().is_ok();
    let _ = tun_tx_handle.join();
    let _ = app_handle.join();

    let ec = echoed.load(Ordering::Relaxed);
    let bad = corrupted.load(Ordering::Relaxed);
    println!(
        "S24_TUN_SERVER_JSON {{\"env\":\"{env_label}\",\"rx_pkts\":{rx_pkts},\"echoed_pkts\":{ec},\"corrupted_pkts\":{bad},\"wall_s\":{wall_s:.3},\"cpu_user_s\":{u_s:.3},\"cpu_sys_s\":{s_s:.3},\"cpu_pct\":{cpu_pct:.2},\"interrupt_ok\":{interrupt_ok},\"physical_gate\":\"NOT_EVALUATED\"}}"
    );
    let _ = std::io::stdout().flush();
    assert!(interrupt_ok, "TUN interrupt failed");
    assert_eq!(bad, 0, "corrupted packets observed");
}

#[test]
#[ignore = "cross-host S2-4 Linux TUN client; requires root and ARA_S24_* env vars"]
fn s24_tun_client() {
    let peer: SocketAddr = env::var("ARA_S24_PEER")
        .expect("ARA_S24_PEER required (e.g. 114.55.224.84:51820)")
        .parse()
        .expect("valid ARA_S24_PEER");
    let target_mbps = parse_env_u64("ARA_S24_MBPS", 120);
    let duration_s = parse_env_u64("ARA_S24_SECONDS", 8);
    let env_label = env::var("ARA_S24_ENV").unwrap_or_else(|_| "cloud_wan_precheck".to_owned());

    let device = Arc::new(
        OsTunDevice::open(
            Some("ara-s24-cli"),
            &DesiredNetwork {
                addresses: vec!["198.18.24.1/24".parse().unwrap()],
                routes: vec![],
                mtu: 1460,
                disable_offload: true,
            },
            DeviceGeneration::INITIAL,
        )
        .expect("open ara-s24-cli TUN"),
    );

    let transport = Arc::new(UdpSocket::bind("0.0.0.0:0").expect("bind client transport UDP"));
    set_udp_buffers(&transport, 4 << 20);
    transport.connect(peer).expect("connect transport UDP");
    transport
        .set_read_timeout(Some(Duration::from_millis(100)))
        .expect("set transport read timeout");

    let app = Arc::new(UdpSocket::bind("198.18.24.1:0").expect("bind client TUN app UDP"));
    set_udp_buffers(&app, 4 << 20);
    app.set_read_timeout(Some(Duration::from_millis(200)))
        .expect("set app read timeout");

    let stop = Arc::new(AtomicBool::new(false));

    // TUN -> UDP bridge
    let dev_tx = Arc::clone(&device);
    let tr_tx = Arc::clone(&transport);
    let stop_tx = Arc::clone(&stop);
    let tun_to_udp = thread::spawn(move || {
        let mut batch: Vec<PacketBuffer> = (0..32)
            .map(|_| PacketBuffer::copy_from_slice(&[]))
            .collect();
        while !stop_tx.load(Ordering::Relaxed) {
            match dev_tx.recv_batch_timeout(&mut batch, Duration::from_millis(100)) {
                Ok(n) => {
                    for pkt in &batch[..n] {
                        let bytes: &[u8] = pkt.as_ref();
                        if bytes.len() >= 20 && (bytes[0] >> 4) == 4 {
                            let _ = tr_tx.send(bytes);
                        }
                    }
                }
                Err(e) if matches!(e.kind(), ErrorKind::TimedOut | ErrorKind::WouldBlock) => {}
                Err(e) if e.kind() == ErrorKind::Interrupted => break,
                Err(_) => break,
            }
        }
    });

    // UDP -> TUN bridge
    let dev_rx = Arc::clone(&device);
    let tr_rx = Arc::clone(&transport);
    let stop_rx = Arc::clone(&stop);
    let udp_to_tun = thread::spawn(move || {
        let mut buf = [0u8; 2048];
        while !stop_rx.load(Ordering::Relaxed) {
            match tr_rx.recv(&mut buf) {
                Ok(n) if n >= 20 && (buf[0] >> 4) == 4 => {
                    let _ = dev_rx.send_batch(&[PacketBuffer::copy_from_slice(&buf[..n])]);
                }
                Ok(_) => {}
                Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {}
                Err(_) => break,
            }
        }
    });

    // Receiver thread on TUN app socket: counts unique verified round-trip payloads + RTTs.
    let app_rx = Arc::clone(&app);
    let stop_app_rx = Arc::clone(&stop);
    let t0 = Instant::now();
    let rx_handle = thread::spawn(move || {
        let mut buf = [0u8; 2048];
        let mut seen = std::collections::HashSet::<u64>::with_capacity(131_072);
        let mut rtts_ns = Vec::<u64>::with_capacity(131_072);
        let mut corrupted = 0u64;
        while !stop_app_rx.load(Ordering::Relaxed) {
            match app_rx.recv(&mut buf) {
                Ok(n) => match verify_payload(&buf[..n]) {
                    Some((seq, send_ns)) => {
                        if seen.insert(seq) {
                            let now_ns = t0.elapsed().as_nanos() as u64;
                            rtts_ns.push(now_ns.saturating_sub(send_ns));
                        }
                    }
                    None => corrupted += 1,
                },
                Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {}
                Err(_) => break,
            }
        }
        (seen.len() as u64, corrupted, rtts_ns)
    });

    // Paced sender on TUN app socket
    let bytes_per_sec = (target_mbps as f64) * 1e6 / 8.0;
    let ns_per_pkt = ((PAYLOAD_LEN as f64) / bytes_per_sec * 1e9) as u64;
    let mut payload = [0u8; PAYLOAD_LEN];
    let cpu_before = read_proc_cpu();
    let send_start = Instant::now();
    let end_at = send_start + Duration::from_secs(duration_s);
    let mut seq = 0u64;
    let target_app: SocketAddr = ([198, 18, 24, 2], APP_PORT).into();

    while Instant::now() < end_at {
        let send_ns = t0.elapsed().as_nanos() as u64;
        fill_payload(&mut payload, seq, send_ns);
        let _ = app.send_to(&payload, target_app);
        seq += 1;
        let due = send_start + Duration::from_nanos(seq.saturating_mul(ns_per_pkt));
        let now = Instant::now();
        if due > now {
            let gap = due - now;
            if gap > Duration::from_micros(200) {
                thread::sleep(gap - Duration::from_micros(100));
            }
        }
    }
    let send_wall_s = send_start.elapsed().as_secs_f64();
    // Brief drain for in-flight packets on WAN RTT
    thread::sleep(Duration::from_millis(400));
    let cpu_after = read_proc_cpu();
    let total_wall_s = send_start.elapsed().as_secs_f64();

    for _ in 0..5 {
        let _ = transport.send(b"DONE");
    }
    stop.store(true, Ordering::Relaxed);
    let interrupt_ok = device.interrupt().is_ok();
    let _ = tun_to_udp.join();
    let _ = udp_to_tun.join();
    let (unique_verified, corrupted, mut rtts_ns) = rx_handle.join().expect("rx thread");
    rtts_ns.sort_unstable();

    let (u_s, s_s, cpu_pct) = cpu_delta_stats(cpu_before, cpu_after, total_wall_s);
    let verified_bytes = unique_verified * PAYLOAD_LEN as u64;
    let round_trip_mbps = (verified_bytes as f64) * 8.0 / send_wall_s / 1e6;
    let loss_pct = if seq > 0 {
        100.0 * (seq.saturating_sub(unique_verified)) as f64 / seq as f64
    } else {
        0.0
    };

    println!(
        "S24_TUN_CLIENT_JSON {{\"env\":\"{env_label}\",\"target_mbps\":{target_mbps},\"sent_pkts\":{seq},\"verified_unique_pkts\":{unique_verified},\"corrupted_pkts\":{corrupted},\"loss_pct\":{loss_pct:.3},\"verified_bytes\":{verified_bytes},\"send_wall_s\":{send_wall_s:.3},\"round_trip_mbps\":{round_trip_mbps:.3},\"rtt_p50_ms\":{:.3},\"rtt_p95_ms\":{:.3},\"rtt_p99_ms\":{:.3},\"cpu_user_s\":{u_s:.3},\"cpu_sys_s\":{s_s:.3},\"cpu_pct\":{cpu_pct:.2},\"interrupt_ok\":{interrupt_ok},\"physical_gate\":\"NOT_EVALUATED\"}}",
        percentile(&rtts_ns, 50),
        percentile(&rtts_ns, 95),
        percentile(&rtts_ns, 99),
    );
    let _ = std::io::stdout().flush();
    assert!(interrupt_ok, "TUN interrupt failed");
    assert_eq!(corrupted, 0, "corrupted packets observed");
    assert!(unique_verified > 0, "zero verified packets");
}

#[test]
#[ignore = "cross-host S2-4 matched-throughput UDP-only baseline server (no TUN)"]
fn s24_udp_baseline_server() {
    let listen: SocketAddr = env::var("ARA_S24_LISTEN")
        .unwrap_or_else(|_| "0.0.0.0:51820".to_owned())
        .parse()
        .expect("valid ARA_S24_LISTEN");
    let max_secs = parse_env_u64("ARA_S24_MAX_SECS", 45);
    let env_label = env::var("ARA_S24_ENV").unwrap_or_else(|_| "cloud_wan_precheck".to_owned());

    let sock = UdpSocket::bind(listen).expect("bind baseline UDP");
    set_udp_buffers(&sock, 4 << 20);
    sock.set_read_timeout(Some(Duration::from_millis(200)))
        .expect("set read timeout");

    println!("S24_BASELINE_SERVER_READY addr={listen}");
    let _ = std::io::stdout().flush();

    let mut buf = [0u8; 2048];
    let overall = Instant::now();
    let mut active_start: Option<Instant> = None;
    let mut cpu_start: Option<CpuSample> = None;
    let mut last_rx = Instant::now();
    let mut echoed = 0u64;
    let mut corrupted = 0u64;

    while overall.elapsed() < Duration::from_secs(max_secs) {
        match sock.recv_from(&mut buf) {
            Ok((n, from)) => {
                if n == 4 && &buf[..4] == b"DONE" {
                    break;
                }
                if active_start.is_none() {
                    active_start = Some(Instant::now());
                    cpu_start = Some(read_proc_cpu());
                }
                last_rx = Instant::now();
                if verify_payload(&buf[..n]).is_some() {
                    let _ = sock.send_to(&buf[..n], from);
                    echoed += 1;
                } else {
                    corrupted += 1;
                }
            }
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                if active_start.is_some() && last_rx.elapsed() > Duration::from_secs(3) {
                    break;
                }
            }
            Err(_) => break,
        }
    }

    let wall_s = active_start.map_or(0.0, |t| t.elapsed().as_secs_f64());
    let cpu_end = read_proc_cpu();
    let (u_s, s_s, cpu_pct) = cpu_start
        .map(|b| cpu_delta_stats(b, cpu_end, wall_s))
        .unwrap_or((0.0, 0.0, 0.0));
    println!(
        "S24_BASELINE_SERVER_JSON {{\"env\":\"{env_label}\",\"echoed_pkts\":{echoed},\"corrupted_pkts\":{corrupted},\"wall_s\":{wall_s:.3},\"cpu_user_s\":{u_s:.3},\"cpu_sys_s\":{s_s:.3},\"cpu_pct\":{cpu_pct:.2},\"physical_gate\":\"NOT_EVALUATED\"}}"
    );
    let _ = std::io::stdout().flush();
    assert_eq!(corrupted, 0, "corrupted packets observed");
}

#[test]
#[ignore = "cross-host S2-4 matched-throughput UDP-only baseline client (no TUN)"]
fn s24_udp_baseline_client() {
    let peer: SocketAddr = env::var("ARA_S24_PEER")
        .expect("ARA_S24_PEER required")
        .parse()
        .expect("valid ARA_S24_PEER");
    let target_mbps = parse_env_u64("ARA_S24_MBPS", 120);
    let duration_s = parse_env_u64("ARA_S24_SECONDS", 8);
    let env_label = env::var("ARA_S24_ENV").unwrap_or_else(|_| "cloud_wan_precheck".to_owned());

    let sock = Arc::new(UdpSocket::bind("0.0.0.0:0").expect("bind client baseline UDP"));
    set_udp_buffers(&sock, 4 << 20);
    sock.connect(peer).expect("connect baseline UDP");
    sock.set_read_timeout(Some(Duration::from_millis(200)))
        .expect("set read timeout");

    let stop = Arc::new(AtomicBool::new(false));
    let sock_rx = Arc::clone(&sock);
    let stop_rx = Arc::clone(&stop);
    let t0 = Instant::now();
    let rx_handle = thread::spawn(move || {
        let mut buf = [0u8; 2048];
        let mut seen = std::collections::HashSet::<u64>::with_capacity(131_072);
        let mut rtts_ns = Vec::<u64>::with_capacity(131_072);
        let mut corrupted = 0u64;
        while !stop_rx.load(Ordering::Relaxed) {
            match sock_rx.recv(&mut buf) {
                Ok(n) => match verify_payload(&buf[..n]) {
                    Some((seq, send_ns)) => {
                        if seen.insert(seq) {
                            let now_ns = t0.elapsed().as_nanos() as u64;
                            rtts_ns.push(now_ns.saturating_sub(send_ns));
                        }
                    }
                    None => corrupted += 1,
                },
                Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {}
                Err(_) => break,
            }
        }
        (seen.len() as u64, corrupted, rtts_ns)
    });

    let bytes_per_sec = (target_mbps as f64) * 1e6 / 8.0;
    let ns_per_pkt = ((PAYLOAD_LEN as f64) / bytes_per_sec * 1e9) as u64;
    let mut payload = [0u8; PAYLOAD_LEN];
    let cpu_before = read_proc_cpu();
    let send_start = Instant::now();
    let end_at = send_start + Duration::from_secs(duration_s);
    let mut seq = 0u64;

    while Instant::now() < end_at {
        let send_ns = t0.elapsed().as_nanos() as u64;
        fill_payload(&mut payload, seq, send_ns);
        let _ = sock.send(&payload);
        seq += 1;
        let due = send_start + Duration::from_nanos(seq.saturating_mul(ns_per_pkt));
        let now = Instant::now();
        if due > now {
            let gap = due - now;
            if gap > Duration::from_micros(200) {
                thread::sleep(gap - Duration::from_micros(100));
            }
        }
    }
    let send_wall_s = send_start.elapsed().as_secs_f64();
    thread::sleep(Duration::from_millis(400));
    let cpu_after = read_proc_cpu();
    let total_wall_s = send_start.elapsed().as_secs_f64();

    for _ in 0..5 {
        let _ = sock.send(b"DONE");
    }
    stop.store(true, Ordering::Relaxed);
    let (unique_verified, corrupted, mut rtts_ns) = rx_handle.join().expect("rx thread");
    rtts_ns.sort_unstable();

    let (u_s, s_s, cpu_pct) = cpu_delta_stats(cpu_before, cpu_after, total_wall_s);
    let verified_bytes = unique_verified * PAYLOAD_LEN as u64;
    let round_trip_mbps = (verified_bytes as f64) * 8.0 / send_wall_s / 1e6;
    let loss_pct = if seq > 0 {
        100.0 * (seq.saturating_sub(unique_verified)) as f64 / seq as f64
    } else {
        0.0
    };

    println!(
        "S24_BASELINE_CLIENT_JSON {{\"env\":\"{env_label}\",\"target_mbps\":{target_mbps},\"sent_pkts\":{seq},\"verified_unique_pkts\":{unique_verified},\"corrupted_pkts\":{corrupted},\"loss_pct\":{loss_pct:.3},\"verified_bytes\":{verified_bytes},\"send_wall_s\":{send_wall_s:.3},\"round_trip_mbps\":{round_trip_mbps:.3},\"rtt_p50_ms\":{:.3},\"rtt_p95_ms\":{:.3},\"rtt_p99_ms\":{:.3},\"cpu_user_s\":{u_s:.3},\"cpu_sys_s\":{s_s:.3},\"cpu_pct\":{cpu_pct:.2},\"physical_gate\":\"NOT_EVALUATED\"}}",
        percentile(&rtts_ns, 50),
        percentile(&rtts_ns, 95),
        percentile(&rtts_ns, 99),
    );
    let _ = std::io::stdout().flush();
    assert_eq!(corrupted, 0, "corrupted packets observed");
    assert!(unique_verified > 0, "zero verified packets");
}

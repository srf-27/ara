//! Cross-host WAN S2-2 two-process harness over a single UDP port (default 51820).
//! Reuses the exact C5 Raw/Split smoltcp + Quinn stack, adaptive ΔRTT backpressure,
//! and byte-for-byte verification with same-host monotonic clocks only.
use super::{CHUNK, bdp, gone, mailbox, side, wire::RawCounts};
use crate::{link, quic};
use ara_identity::{BindContext, DeviceKey, SnapshotVerifier};
use ara_proto::{
    PathId, PeerId, SessionId,
    control::{Member, NetworkSnapshot},
};
use ara_transport::QuinnSession;
use quic::bootstrap::{Local, PublicPeer};
use quinn::{
    Connection, Endpoint,
    congestion::{Bbr, BbrConfig, Cubic},
};
use std::{
    cell::Cell,
    env, fs,
    io::{self, Write},
    net::{SocketAddr, UdpSocket},
    sync::Arc,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tokio::time::{sleep, sleep_until, timeout};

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
    hex_decode(&raw)
        .try_into()
        .expect("ARA_WAN_SEED must decode to 32 bytes")
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum WanMode {
    Echo,
    Arm { split: bool, bbr: bool },
}

fn parse_mode() -> (String, WanMode) {
    let raw = env::var("ARA_WAN_MODE").unwrap_or_else(|_| "split_bbr".to_owned());
    let mode = match raw.as_str() {
        "echo" => WanMode::Echo,
        "raw_cubic" => WanMode::Arm {
            split: false,
            bbr: false,
        },
        "split_cubic" => WanMode::Arm {
            split: true,
            bbr: false,
        },
        "raw_bbr" => WanMode::Arm {
            split: false,
            bbr: true,
        },
        "split_bbr" => WanMode::Arm {
            split: true,
            bbr: true,
        },
        other => panic!("unsupported ARA_WAN_MODE={other}"),
    };
    (raw, mode)
}

fn parse_ticks(key: &str, default: usize) -> usize {
    env::var(key)
        .ok()
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(default)
        .clamp(5, 600)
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

fn env_flag_enabled(key: &str, default: bool) -> bool {
    match env::var(key).ok().as_deref() {
        Some("0" | "false" | "FALSE") => false,
        Some("1" | "true" | "TRUE") => true,
        _ => default,
    }
}

fn go_file_path() -> Option<String> {
    env::var("ARA_WAN_GO_FILE")
        .ok()
        .filter(|s| !s.is_empty())
        .or_else(|| {
            env::var("ARA_WAN_DIAG_GO_FILE")
                .ok()
                .filter(|s| !s.is_empty())
        })
}

async fn wait_go_file(path: &str) {
    let deadline = Instant::now() + Duration::from_secs(30);
    while !std::path::Path::new(path).exists() {
        assert!(Instant::now() < deadline, "timed out waiting for {path}");
        sleep(Duration::from_millis(20)).await;
    }
}

fn configure_udp_buffers(socket: &UdpSocket) -> (usize, usize) {
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd;
        // Linux doubles SO_*BUFFORCE values, so 2 MiB requests a 4 MiB kernel buffer even when
        // default rmem_max/wmem_max is 212992 (no host sysctl mutation required under CAP_NET_ADMIN).
        let force_bytes: nix::libc::c_int = 2 << 20;
        for opt in [nix::libc::SO_RCVBUFFORCE, nix::libc::SO_SNDBUFFORCE] {
            // SAFETY: socket fd is valid and force_bytes lives for the duration of setsockopt.
            let _ = unsafe {
                nix::libc::setsockopt(
                    socket.as_raw_fd(),
                    nix::libc::SOL_SOCKET,
                    opt,
                    (&force_bytes as *const nix::libc::c_int).cast(),
                    size_of::<nix::libc::c_int>() as nix::libc::socklen_t,
                )
            };
        }
    }
    let sock_ref = socket2::SockRef::from(socket);
    if sock_ref.recv_buffer_size().unwrap_or(0) < (4 << 20) {
        let _ = sock_ref.set_recv_buffer_size(4 << 20);
    }
    if sock_ref.send_buffer_size().unwrap_or(0) < (4 << 20) {
        let _ = sock_ref.set_send_buffer_size(4 << 20);
    }
    (
        sock_ref.recv_buffer_size().unwrap_or(0),
        sock_ref.send_buffer_size().unwrap_or(0),
    )
}

fn apply_window_control(
    conn: &Connection,
    side_meter: &bdp::Side,
    delay: &mut bdp::DelayWindow,
) -> (quinn::PathStats, u64) {
    let stats = conn.stats().path;
    side_meter
        .host
        .write_limit
        .set((stats.cwnd + CHUNK as u64).min(bdp::HOST as u64) as usize);
    let send_win = delay.update(stats.cwnd, stats.rtt.as_micros() as u64, stats.lost_packets);
    conn.set_send_window(send_win);
    (stats, send_win)
}

fn make_endpoint(
    me: &Local,
    peer: &PublicPeer,
    bind_addr: SocketAddr,
    bbr: bool,
) -> (Endpoint, usize, usize) {
    let socket = UdpSocket::bind(bind_addr).expect("bind UDP socket");
    let (actual_rcvbuf, actual_sndbuf) = configure_udp_buffers(&socket);
    socket.set_nonblocking(true).expect("set nonblocking");
    let ep = me.endpoint(
        peer,
        link::MTU,
        |cfg| {
            cfg.enable_segmentation_offload(false);
            if bbr {
                cfg.congestion_controller_factory(Arc::new(BbrConfig::default()));
            }
            bdp::veth_credit(cfg);
        },
        |sc, _| {
            Endpoint::new(
                Default::default(),
                Some(sc),
                socket,
                Arc::new(quinn::TokioRuntime),
            )
        },
    );
    (ep, actual_rcvbuf, actual_sndbuf)
}

async fn establish(
    side: usize,
    ep: &Endpoint,
    remote: Option<SocketAddr>,
    me: &Local,
    ids: [PeerId; 2],
    trust: &SnapshotVerifier,
    bbr: bool,
) -> Connection {
    let pending = if side == 0 {
        let to = remote.expect("client requires ARA_WAN_PEER");
        let deadline = Instant::now() + Duration::from_secs(15);
        loop {
            match ep.connect(to, "peer.ara") {
                Ok(c) => break c,
                Err(e) if Instant::now() < deadline => {
                    eprintln!("WAN S2-2 connect retry: {e}");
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
        .expect("handshake timeout")
        .expect("handshake failed");
    let conn = session.connection().clone();
    let ctx = BindContext {
        network_id: [1; 16],
        session_id: SessionId([2; 16]),
        path_id: PathId(1),
        generation: 1,
        client: ids[0],
        server: ids[1],
        client_epoch: 1,
        server_epoch: 1,
    };
    let bound = session
        .authorize(&me.key, ctx, trust, Duration::from_secs(10))
        .await
        .expect("authorize failed");
    assert_eq!(bound.peer().peer_id(), ids[1 - side]);
    let cc = conn.congestion_state().into_any();
    assert!(if bbr {
        cc.is::<Bbr>()
    } else {
        cc.is::<Cubic>()
    });
    conn
}

async fn echo_client(conn: &Connection) -> io::Result<Duration> {
    let (mut tx, mut rx) = conn.open_bi().await.map_err(gone)?;
    let t0 = Instant::now();
    tx.write_all(b"x").await?;
    tx.finish().map_err(gone)?;
    let reply = rx.read_to_end(1).await.map_err(gone)?;
    assert_eq!(reply, b"x");
    Ok(t0.elapsed())
}

async fn echo_server(conn: &Connection) -> io::Result<()> {
    let (mut tx, mut rx) = conn.accept_bi().await.map_err(gone)?;
    let req = rx.read_to_end(1).await.map_err(gone)?;
    assert_eq!(req, b"x");
    tx.write_all(&req).await?;
    tx.finish().map_err(gone)?;
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "cross-host WAN S2-2 server; requires ARA_WAN_* env vars"]
async fn server() {
    let (mode_name, mode) = parse_mode();
    let bbr = match mode {
        WanMode::Echo => true,
        WanMode::Arm { bbr, .. } => bbr,
    };
    let seed = parse_seed();
    let listen: SocketAddr = env::var("ARA_WAN_LISTEN")
        .unwrap_or_else(|_| "0.0.0.0:51820".to_owned())
        .parse()
        .expect("valid ARA_WAN_LISTEN");
    let self_pin = env::var("ARA_WAN_SELF_PIN").expect("ARA_WAN_SELF_PIN required");
    let peer_pin = env::var("ARA_WAN_PEER_PIN").expect("ARA_WAN_PEER_PIN required");
    let cold = parse_ticks("ARA_WAN_COLD_TICKS", bdp::COLD);
    let warm = parse_ticks("ARA_WAN_WARM_TICKS", bdp::WARM);
    let expect_loss = env::var("ARA_WAN_LOSS").ok().as_deref() == Some("1");
    let adaptive = env_flag_enabled("ARA_WAN_DIAG_ADAPTIVE", true);
    let diag_trace = env_flag_enabled("ARA_WAN_DIAG_TRACE", false);

    let me = Local::new();
    write_pin_atomic(&self_pin, me.public());
    println!("WAN_S22_SELF_PIN_READY role=server mode={mode_name}");
    let _ = std::io::stdout().flush();

    let peer = wait_peer_pin(&peer_pin).await;
    let ids = [peer.id, me.public().id];
    let trust = build_trust(&seed, ids);
    let (ep, actual_rcvbuf, actual_sndbuf) = make_endpoint(&me, &peer, listen, bbr);
    println!(
        "WAN_S22_LISTENING addr={} mode={mode_name}",
        ep.local_addr().unwrap()
    );
    let _ = std::io::stdout().flush();

    let conn = establish(1, &ep, None, &me, ids, &trust, bbr).await;
    echo_server(&conn).await.expect("echo server failed");
    if mode == WanMode::Echo {
        println!(
            "WAN_S22_SERVER_JSON {{\"mode\":\"echo\",\"rtt_us\":{},\"gate\":\"NOT_EVALUATED\"}}",
            conn.rtt().as_micros()
        );
        let _ = std::io::stdout().flush();
        sleep(Duration::from_millis(200)).await;
        conn.close(0u32.into(), b"done");
        ep.wait_idle().await;
        return;
    }

    let WanMode::Arm { split, .. } = mode else {
        unreachable!()
    };
    let mut side_meter = bdp::Side::new();
    side_meter.adaptive = adaptive;
    if expect_loss && !split {
        side_meter.raw.set(RawCounts::for_loss());
    }
    let (mut dst, server_mail) = mailbox(1);
    let verified = Cell::new(0u64);
    let traffic = async {
        tokio::try_join!(
            side(1, split, peer.id, &conn, server_mail, Some(&side_meter)),
            bdp::bulk_sink(&mut dst, &verified, || Some(verified.get()))
        )
    };
    tokio::pin!(traffic);

    let step = Duration::from_millis(bdp::STEP_MS);
    let send_cap = (4 * bdp::BDP) as u64;
    let mut delay = bdp::DelayWindow::new(send_cap);
    let _ = apply_window_control(&conn, &side_meter, &mut delay);
    let mut first_at: Option<Instant> = None;
    let mut warm_start: Option<(Instant, u64)> = None;
    let mut warm_end: Option<(Instant, u64)> = None;
    let cold_dur = step * cold as u32;
    let total_dur = step * (cold + warm) as u32;
    let mut next_tick = Instant::now() + step;

    loop {
        tokio::select! {
            biased;
            res = &mut traffic => {
                res.expect("server traffic failed");
                break;
            }
            _ = sleep_until(next_tick.into()) => {
                let now = Instant::now();
                let v = verified.get();
                let _ = apply_window_control(&conn, &side_meter, &mut delay);
                if v > 0 {
                    let t0 = *first_at.get_or_insert(now);
                    let elapsed = now.saturating_duration_since(t0);
                    if elapsed <= cold_dur {
                        warm_start = Some((now, v));
                    }
                    if elapsed >= cold_dur && elapsed <= total_dur {
                        warm_end = Some((now, v));
                    }
                }
                next_tick = now + step;
            }
        }
    }

    let final_verified = verified.get();
    let (warm_ns, warm_bytes, warm_mbps) = match (warm_start, warm_end) {
        (Some((ta, ba)), Some((tb, bb))) if tb > ta => {
            let ns = tb.duration_since(ta).as_nanos();
            let bytes = bb.saturating_sub(ba);
            let mbps = bytes as f64 * 8e3 / ns as f64;
            (ns, bytes, mbps)
        }
        _ => (0, 0, 0.0),
    };
    let stats = conn.stats();
    println!(
        "WAN_S22_SERVER_JSON {{\"mode\":\"{mode_name}\",\"split\":{split},\"bbr\":{bbr},\"warm_ns\":{warm_ns},\"warm_bytes\":{warm_bytes},\"warm_mbps\":{warm_mbps:.6},\"final_verified\":{final_verified},\"lost_packets\":{},\"srtt_us\":{},\"udp_tx_bytes\":{},\"udp_rx_bytes\":{},\"floor_mbps\":{:.1},\"clock_domain\":\"server_monotonic\",\"gate\":\"NOT_EVALUATED\"}}",
        stats.path.lost_packets,
        stats.path.rtt.as_micros(),
        stats.udp_tx.bytes,
        stats.udp_rx.bytes,
        bdp::FLOOR_BPS as f64 / 1e6
    );
    if diag_trace {
        let host = side_meter.host.counts.get();
        println!(
            "WAN_S22_DIAG_SUMMARY role=server diagnostic_only=true adaptive={adaptive} rcvbuf={actual_rcvbuf} sndbuf={actual_sndbuf} host_tx_high={} host_rx_high={} host_wait_ns={:?}",
            host.tx_high, host.rx_high, host.wait_ns
        );
    }
    let _ = std::io::stdout().flush();

    let _ = timeout(Duration::from_secs(15), conn.closed()).await;
    conn.close(0u32.into(), b"done");
    ep.wait_idle().await;
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "cross-host WAN S2-2 client; requires ARA_WAN_* env vars"]
async fn client() {
    let (mode_name, mode) = parse_mode();
    let bbr = match mode {
        WanMode::Echo => true,
        WanMode::Arm { bbr, .. } => bbr,
    };
    let seed = parse_seed();
    let remote: SocketAddr = env::var("ARA_WAN_PEER")
        .expect("ARA_WAN_PEER required (e.g. 114.55.224.84:51820)")
        .parse()
        .expect("valid ARA_WAN_PEER");
    let self_pin = env::var("ARA_WAN_SELF_PIN").expect("ARA_WAN_SELF_PIN required");
    let peer_pin = env::var("ARA_WAN_PEER_PIN").expect("ARA_WAN_PEER_PIN required");
    let cold = parse_ticks("ARA_WAN_COLD_TICKS", bdp::COLD);
    let warm = parse_ticks("ARA_WAN_WARM_TICKS", bdp::WARM);
    let expect_loss = env::var("ARA_WAN_LOSS").ok().as_deref() == Some("1");
    let adaptive = env_flag_enabled("ARA_WAN_DIAG_ADAPTIVE", true);
    let diag_trace = env_flag_enabled("ARA_WAN_DIAG_TRACE", false);
    let go_file = go_file_path();
    let used_go_file = go_file.is_some();

    let me = Local::new();
    write_pin_atomic(&self_pin, me.public());
    println!("WAN_S22_SELF_PIN_READY role=client mode={mode_name}");
    let _ = std::io::stdout().flush();

    let peer = wait_peer_pin(&peer_pin).await;
    let ids = [me.public().id, peer.id];
    let trust = build_trust(&seed, ids);
    let (ep, actual_rcvbuf, actual_sndbuf) =
        make_endpoint(&me, &peer, "0.0.0.0:0".parse().unwrap(), bbr);

    if let Some(path) = go_file {
        wait_go_file(&path).await;
    } else {
        sleep(Duration::from_millis(300)).await;
    }
    let start_all = Instant::now();
    let conn = establish(0, &ep, Some(remote), &me, ids, &trust, bbr).await;
    let echo_rtt = echo_client(&conn).await.expect("echo client failed");
    if mode == WanMode::Echo {
        println!(
            "WAN_S22_CLIENT_JSON {{\"mode\":\"echo\",\"echo_rtt_ms\":{:.3},\"srtt_us\":{},\"gate\":\"NOT_EVALUATED\"}}",
            echo_rtt.as_secs_f64() * 1e3,
            conn.rtt().as_micros()
        );
        let _ = std::io::stdout().flush();
        conn.close(0u32.into(), b"done");
        ep.wait_idle().await;
        return;
    }

    let WanMode::Arm { split, .. } = mode else {
        unreachable!()
    };
    let mut side_meter = bdp::Side::new();
    side_meter.adaptive = adaptive;
    if expect_loss && !split {
        side_meter.raw.set(RawCounts::for_loss());
    }
    let (mut src, client_mail) = mailbox(1);
    let submitted = Cell::new(0u64);
    let stop = Cell::new(false);
    let traffic = async {
        let (write, reply) = bdp::bulk_source(&mut src, &submitted, &stop);
        tokio::try_join!(
            side(0, split, peer.id, &conn, client_mail, Some(&side_meter)),
            write,
            reply
        )
    };
    tokio::pin!(traffic);

    let step = Duration::from_millis(bdp::STEP_MS);
    let send_cap = (4 * bdp::BDP) as u64;
    let mut delay = bdp::DelayWindow::new(send_cap);
    // Match bdp.rs tick=0 window tightening before bulk traffic starts so slow-start does not
    // burst against netem limit=1000 during the initial 100 ms interval.
    let _ = apply_window_control(&conn, &side_meter, &mut delay);
    let mut on_time = true;
    let mut diag_ticks = Vec::new();
    let mut total_tick = 0usize;

    for ticks in [cold, warm] {
        let seg_start = Instant::now();
        for i in 1..=ticks {
            let due = seg_start + step * i as u32;
            tokio::select! {
                biased;
                _ = sleep_until(due.into()) => {}
                res = &mut traffic => {
                    res.expect("premature client completion");
                    panic!("client traffic finished before window end");
                }
            }
            let now = Instant::now();
            on_time &= now >= due && now < due + step;
            total_tick += 1;
            let (stats, send_win) = apply_window_control(&conn, &side_meter, &mut delay);
            if diag_trace && total_tick.is_multiple_of(10) {
                let host = side_meter.host.counts.get();
                diag_ticks.push((
                    total_tick,
                    submitted.get(),
                    stats.cwnd,
                    stats.rtt.as_micros() as u64,
                    stats.lost_packets,
                    send_win,
                    host.tx_high,
                    host.rx_high,
                ));
            }
        }
    }
    stop.set(true);
    traffic.await.expect("client drain/reply verify failed");

    let stats = conn.stats();
    let elapsed_ms = start_all.elapsed().as_secs_f64() * 1e3;
    if diag_trace {
        for (tick, sub, cwnd, rtt_us, lost, send_win, tx_high, rx_high) in diag_ticks {
            println!(
                "WAN_S22_DIAG_TICK diagnostic_only=true tick={tick} submitted={sub} cwnd={cwnd} srtt_us={rtt_us} lost={lost} send_win={send_win} tx_high={tx_high} rx_high={rx_high}"
            );
        }
    }
    println!(
        "WAN_S22_CLIENT_JSON {{\"mode\":\"{mode_name}\",\"split\":{split},\"bbr\":{bbr},\"echo_rtt_ms\":{:.3},\"submitted_bytes\":{},\"reply_verified\":true,\"on_time\":{on_time},\"elapsed_ms\":{elapsed_ms:.1},\"lost_packets\":{},\"cwnd\":{},\"srtt_us\":{},\"udp_tx_bytes\":{},\"udp_rx_bytes\":{},\"clock_domain\":\"client_monotonic\",\"gate\":\"NOT_EVALUATED\"}}",
        echo_rtt.as_secs_f64() * 1e3,
        submitted.get(),
        stats.path.lost_packets,
        stats.path.cwnd,
        stats.path.rtt.as_micros(),
        stats.udp_tx.bytes,
        stats.udp_rx.bytes
    );
    if diag_trace {
        let host = side_meter.host.counts.get();
        println!(
            "WAN_S22_DIAG_SUMMARY role=client diagnostic_only=true adaptive={adaptive} go_file={used_go_file} rcvbuf={actual_rcvbuf} sndbuf={actual_sndbuf} host_tx_high={} host_rx_high={} host_wait_ns={:?}",
            host.tx_high, host.rx_high, host.wait_ns
        );
    }
    let _ = std::io::stdout().flush();

    conn.close(0u32.into(), b"done");
    ep.wait_idle().await;
}

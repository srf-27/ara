//! Two pinned lab peers. An optional C1 hop uses per-run keys sent over trusted stdio.
#[path = "lab_netns.rs"]
mod lab_netns;

use super::*;
use ara_identity::{BindContext, DeviceKey, RelaySigner, ReplayWindow, SnapshotVerifier};
use ara_proto::{
    PathId, PeerId, RelayHeader, SessionId,
    control::{Member, NetworkSnapshot},
};
use ara_transport::QuinnSession;
use quic::bootstrap::{Local, PublicPeer};
use std::{
    io::{Read, Write},
    net::{Ipv4Addr, SocketAddr, UdpSocket},
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};

const SECONDS: u64 = 6;
const GAMES: usize = SECONDS as usize * 60;
const END: Duration = Duration::from_secs(SECONDS);
const DRAIN: Duration = Duration::from_millis(500);

fn input<const N: usize>() -> [u8; N] {
    let mut buf = [0; N];
    std::io::stdin().read_exact(&mut buf).unwrap();
    buf
}

fn now() -> Duration {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap()
}

// The spare QUIC endpoint speaks plain UDP only to its private connected loopback adapter.
fn via_hop(
    side: usize,
    wire: &mut UdpSocket,
    dest: &mut SocketAddr,
) -> tokio::task::JoinHandle<()> {
    let local = || UdpSocket::bind(("127.0.0.1", 0)).unwrap();
    let socket = std::mem::replace(wire, local());
    let inner = local();
    socket.connect(*dest).unwrap();
    socket.send(b"ara-lab").unwrap();
    inner.connect(wire.local_addr().unwrap()).unwrap();
    *dest = inner.local_addr().unwrap();
    let [inner, outer] = [inner, socket].map(|s| {
        s.set_nonblocking(true).unwrap();
        tokio::net::UdpSocket::from_std(s).unwrap()
    });
    let signer = RelaySigner::new(2 * side as u64, input());
    let mut window = ReplayWindow::new(2 * (1 - side) as u64 + 1, input());
    tokio::spawn(async move {
        const HEAD: usize = RelayHeader::LEN;
        let mut tx = [0; HEAD + 1401];
        let mut rx = tx;
        let mut counter = 0u32;
        loop {
            tokio::select! {
                n = inner.recv(&mut tx[HEAD..]) => {
                    let len = HEAD + n.unwrap();
                    assert!(len < tx.len());
                    let h = signer.sign(counter, &tx[HEAD..len]);
                    counter = counter.checked_add(1).unwrap();
                    tx[..HEAD].copy_from_slice(&h.encode());
                    assert_eq!(outer.send(&tx[..len]).await.unwrap(), len);
                }
                n = outer.recv(&mut rx) => {
                    let len = n.unwrap();
                    if len <= HEAD || len == rx.len() { continue; }
                    let h = RelayHeader::decode(&rx[..HEAD]).unwrap();
                    let body = &rx[HEAD..len];
                    if window.verify(&h, body).is_ok() {
                        assert_eq!(inner.send(body).await.unwrap(), body.len());
                    }
                }
            }
        }
    })
}

struct Lab {
    me: Local,
    eps: [Endpoint; 2],
    dest: [SocketAddr; 2],
    ids: [PeerId; 2],
    trust: SnapshotVerifier,
    adapter: Option<tokio::task::JoinHandle<()>>,
}

fn setup(side: usize) -> Lab {
    let me = Local::new();
    let mut sockets = [0, 1].map(|path| UdpSocket::bind((lab_netns::ip(side, path), 0)).unwrap());
    let ports = sockets.each_ref().map(|s| s.local_addr().unwrap().port());
    let public = me.public();
    let hello = [public.id.0.as_slice(), public.cert.as_ref()].concat();
    println!("LIVE PIN {} {} {:02x?}", ports[0], ports[1], hello);
    std::io::stdout().flush().unwrap();
    let mut dest = [(); 2].map(|_| {
        let ip = Ipv4Addr::from(input::<4>());
        let port = u16::from_be_bytes(input());
        assert!(port >= 1024);
        SocketAddr::from((ip, port))
    });
    let len = u16::from_be_bytes(input()) as usize;
    assert!((33..=1056).contains(&len));
    let id = PeerId(input());
    let mut cert = vec![0; len - 32];
    std::io::stdin().read_exact(&mut cert).unwrap();
    let peer = PublicPeer {
        id,
        cert: cert.into(),
    };
    let mut ids = [id; 2];
    ids[side] = public.id;
    assert_ne!(ids[0], ids[1]);
    let authority = DeviceKey::generate().unwrap();
    let mut trust = SnapshotVerifier::new(authority.peer_id(), [1; 16], 0).unwrap();
    let snapshot = NetworkSnapshot {
        network_id: vec![1; 16].into(),
        version: 1,
        expires_at_unix_secs: now().as_secs() + 90,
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
        .apply(
            &authority.sign_snapshot(&snapshot).unwrap(),
            now().as_secs(),
        )
        .unwrap();
    let [hop] = input();
    assert!(hop <= 1, "unknown path");
    assert_eq!(dest[0].ip(), lab_netns::ip(1 - side, 0));
    let spare_side = if hop == 1 { 1 } else { 1 - side };
    assert_eq!(dest[1].ip(), lab_netns::ip(spare_side, 1));
    let adapter = (hop == 1).then(|| via_hop(side, &mut sockets[1], &mut dest[1]));
    let mut sockets = sockets.into_iter();
    let endpoints = dest.map(|remote| {
        let socket = sockets.next().unwrap();
        socket.connect(remote).unwrap();
        socket.send(b"ara-lab").unwrap();
        socket.set_nonblocking(true).unwrap();
        me.endpoint(
            &peer,
            1280,
            |cfg| {
                cfg.congestion_controller_factory(
                    Arc::new(quinn::congestion::BbrConfig::default()),
                )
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
    });
    Lab {
        me,
        eps: endpoints,
        dest,
        ids,
        trust,
        adapter,
    }
}

async fn send_games(
    start: Instant,
    arm: &str,
    budget: &DeviceBudget,
    main: &Connection,
    spare: &Connection,
) {
    let mut breaker = JointLoss::default();
    let mut sent = [Attempt::Denied; GAMES];
    let mut times = [0; GAMES];
    let mut next = 0;
    for seq in 0..GAMES {
        let offset = Duration::from_nanos(seq as u64 * 1_000_000_000 / 60);
        let due = start + offset;
        loop {
            tokio::select! {
                _ = sleep_until(due.into()) => break,
                packet = main.read_datagram(), if arm == "duplicate" => {
                    let feedback = packet.unwrap();
                    assert_eq!(feedback.len(), GAMES);
                    while next < seq && feedback[next] != 0 {
                        if sent[next] == Attempt::Duplicated {
                            breaker.observe(Instant::now(), feedback[next] & 1 == 0, feedback[next] & 2 == 0);
                        }
                        next += 1;
                    }
                }
            }
        }
        if arm == "switch" && seq == GAMES / 2 {
            main.close(0u32.into(), b"lab cut");
            println!("LIVE CUT {}", start.elapsed().as_nanos());
        }
        let primary = if arm == "switch" && main.close_reason().is_some() {
            spare
        } else {
            main
        };
        let at = Instant::now();
        if at >= start + END || at > due + Duration::from_millis(20) {
            continue;
        }
        times[seq] = at.duration_since(start).as_nanos();
        sent[seq] = budget.send_at(
            primary,
            (arm == "duplicate").then_some(spare),
            &breaker,
            p1(seq as u64, 150, offset),
            at,
        );
    }
    for (seq, attempt) in sent.iter().enumerate() {
        println!("LIVE TX {seq} {} {attempt:?}", times[seq]);
    }
    println!("LIVE feedback_through={next}");
}

async fn read_games(start: Instant, arm: &str, main: &Connection, spare: &Connection) {
    let mut arrivals = [[None; 2]; GAMES];
    let mut active = true;
    let mut feedback = [0u8; GAMES];
    let mut tick = tokio::time::interval(Duration::from_millis(100));
    let stop = sleep_until((start + END + DRAIN).into());
    tokio::pin!(stop);
    loop {
        let (path, packet) = tokio::select! {
            _ = &mut stop => break,
            _ = tick.tick(), if arm == "duplicate" => {
                // A delayed observation means missing at the feedback cutoff, not a proven wire drop.
                let until = start.elapsed().saturating_sub(Duration::from_millis(200));
                let n = (until.as_nanos() * 60 / 1_000_000_000).min(GAMES as u128) as usize;
                for (v, row) in feedback[..n].iter_mut().zip(&arrivals) {
                    *v = 4 | u8::from(row[0].is_some()) | (u8::from(row[1].is_some()) << 1);
                }
                main.send_datagram(Bytes::copy_from_slice(&feedback)).unwrap();
                continue;
            }
            packet = main.read_datagram(), if active => match packet {
                Err(quinn::ConnectionError::ApplicationClosed(_)) if arm == "switch" => {
                    active = false;
                    continue;
                }
                other => (0, other.unwrap()),
            },
            packet = spare.read_datagram() => (1, packet.unwrap()),
        };
        let at = start.elapsed();
        let seq = OverlayHeader::decode_packet(&packet).unwrap().0.sequence;
        assert!(seq < GAMES as u64 && at <= END + DRAIN);
        assert_eq!(
            packet,
            p1(seq, 150, Duration::from_nanos(seq * 1_000_000_000 / 60))
        );
        assert!(
            arrivals[seq as usize][path]
                .replace(at.as_nanos())
                .is_none()
        );
    }
    for (seq, row) in arrivals.iter().enumerate() {
        for (path, at) in row.iter().enumerate() {
            if let Some(ns) = at {
                println!("LIVE RX {seq} {path} {ns}");
            }
        }
    }
}

async fn file(
    side: usize,
    start: Instant,
    arm: &str,
    budget: &DeviceBudget,
    conn: &Connection,
    step: bool,
    rate: u32,
) {
    if arm == "game_only" {
        return;
    }
    let mut block = [0x42; 8192];
    let mut bytes = 0u64;
    if side == 0 {
        let mut tx = conn.open_uni().await.unwrap();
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
        let mut prev_lost = conn.stats().path.lost_packets;
        let n = NonZeroU32::new(block.len() as u32).unwrap();
        while Instant::now() < start + END {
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
                    println!(
                        "LIVE BULK {} {}",
                        start.elapsed().as_nanos(),
                        u8::from(slow)
                    );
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
            tx.write_all(&block).await.unwrap();
            bytes += block.len() as u64;
        }
        tx.finish().unwrap();
        assert_eq!(tx.stopped().await.unwrap(), None);
    } else {
        let mut rx = conn.accept_uni().await.unwrap();
        let mut cut = [0; 2];
        let mut verified = Vec::new();
        let mut data = [0; 8192];
        while let Some(n) = rx.read(&mut data[..1]).await.unwrap() {
            assert_eq!(n, 1);
            rx.read_exact(&mut data[1..]).await.unwrap();
            block[..8].copy_from_slice(&bytes.to_be_bytes());
            assert_eq!(data, block);
            bytes += data.len() as u64;
            let t = Instant::now();
            if step && t > start && t <= start + END {
                // Even the maximum 1 Gbps budget includes just one second of warmup.
                assert!(
                    verified.len()
                        < (125_000_000usize * (SECONDS as usize + 1) + 65_536).div_ceil(8192)
                );
                verified.push((t.duration_since(start).as_nanos(), bytes));
            }
            for (i, deadline) in [start, start + END].iter().enumerate() {
                if t <= *deadline {
                    cut[i] = bytes;
                }
            }
        }
        println!("LIVE FILE {} {}", cut[0], cut[1]);
        for (ns, total) in verified {
            println!("LIVE VERIFIED {ns} {total}");
        }
    }
    println!("LIVE TOTAL {bytes}");
}

// Keep Quinn's bind and FIN packets moving while the coordinator waits at a barrier.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires trusted stdio and two isolated Linux peers"]
async fn paired() {
    lab_netns::check_namespaces();
    let side = usize::from(input::<1>()[0]);
    let arm = [
        "game_only",
        "single",
        "dual",
        "file_reference",
        "file_only",
        "duplicate",
        "switch",
    ][usize::from(input::<1>()[0])];
    assert!(side < 2);
    lab_netns::check(side);
    let Lab {
        me,
        eps,
        dest,
        ids,
        trust,
        adapter,
    } = setup(side);
    let mut connections = Vec::new();
    for (i, path) in [0, 0, 1].into_iter().enumerate() {
        let ep = &eps[path];
        let to = dest[path];
        let pending = if side == 0 {
            ep.connect(to, "peer.ara").unwrap()
        } else {
            let incoming = ep.accept().await.unwrap();
            assert_eq!(incoming.remote_address(), to);
            incoming.accept().unwrap()
        };
        let session = QuinnSession::establish(pending).await.unwrap();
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
            .authorize(&me.key, ctx, &trust, Duration::from_secs(5))
            .await
            .unwrap();
        assert_eq!(bound.peer().peer_id(), ids[1 - side]);
        assert_eq!(conn.remote_address(), to);
        connections.push(conn);
    }
    if arm == "switch" {
        let (direct, spare) = (&connections[0], &connections[2]);
        assert_ne!(direct.stable_id(), spare.stable_id());
        assert_ne!(direct.remote_address(), spare.remote_address());
        println!("LIVE DISTINCT_QUIC");
    }
    println!(
        "LIVE READY {arm} rtt_us={:?}",
        connections
            .iter()
            .map(|c| c.rtt().as_micros())
            .collect::<Vec<_>>()
    );
    std::io::stdout().flush().unwrap();
    let epoch = Duration::from_nanos(u64::from_be_bytes(input()));
    let delay = epoch.checked_sub(now()).unwrap();
    assert!((Duration::from_secs(1)..=Duration::from_secs(10)).contains(&delay));
    let start = Instant::now() + delay;
    let [qd, qb, spare] = connections.as_slice() else {
        unreachable!()
    };
    let mbps = u16::from_be_bytes(input());
    assert!((1..=1000).contains(&mbps));
    let [step] = input();
    assert!(step == 0 || (step == 1 && arm == "dual"));
    let rate = u32::from(mbps) * 125_000;
    let budget = DeviceBudget::new(rate, 65_536);
    sleep_until((start - Duration::from_secs(1)).into()).await;
    let games = async {
        if arm.starts_with("file_") {
            return;
        }
        if side == 0 {
            send_games(start, arm, &budget, qd, spare).await;
        } else {
            read_games(start, arm, qd, spare).await;
        }
    };
    tokio::join!(
        games,
        file(
            side,
            start,
            arm,
            &budget,
            if arm == "single" { qd } else { qb },
            step == 1,
            rate
        )
    );
    println!(
        "LIVE DONE {arm} rtt_us={:?}",
        connections
            .iter()
            .map(|c| c.rtt().as_micros())
            .collect::<Vec<_>>()
    );
    std::io::stdout().flush().unwrap();
    assert_eq!(input::<1>(), [1]);
    if let Some(task) = adapter {
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
    }
    for c in connections {
        c.close(0u32.into(), b"done");
    }
}

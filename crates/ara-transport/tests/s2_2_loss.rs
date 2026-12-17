//! S2-2.6: an isolated transport comparison, not a production TUN/proxy gate.
#[path = "../../../bench/transport/loss_flows.rs"]
mod flows;
#[path = "../../../bench/transport/loss_link.rs"]
mod link;
#[path = "../../../bench/transport/quic.rs"]
mod quic;

use quinn::congestion::{Bbr, BbrConfig, Cubic};
use std::{
    sync::{Arc, atomic::Ordering},
    time::{Duration, Instant},
};
use tokio::{net::UdpSocket, sync::watch, time::timeout};

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "isolated loopback only; use bench/transport/loss_matrix.ps1"]
async fn loss_case() {
    let input = std::env::var("ARA_LOSS_CASE").unwrap_or_else(|_| "raw:0:1:1".into());
    let fields: Vec<_> = input.split(':').collect();
    let (mode, pct, width, cold, warm, seed) = match fields.as_slice() {
        [m, p, g, s] => (m, p, g, s, s, link::SEED),
        [m, p, g, c, w, seed] => (m, p, g, c, w, seed.parse().unwrap()),
        _ => panic!("mode:percent:group:cold[:warm:seed]"),
    };
    let (percent, group) = (pct.parse().unwrap(), width.parse().unwrap());
    assert!(matches!(*mode, "raw" | "cubic" | "bbr"));
    assert!(matches!(percent, 0 | 5 | 15 | 25) && matches!(group, 1 | 4));
    let windows = [cold, warm].map(|v| {
        let s = v.parse().unwrap();
        assert!((1..=60).contains(&s));
        Duration::from_secs(s)
    });
    let pair = quic::Pair::new();
    let eps = [0, 1].map(|side| {
        if *mode == "bbr" {
            pair.configured_endpoint(side, link::MTU, |config| {
                config.congestion_controller_factory(Arc::new(BbrConfig::default()));
            })
        } else {
            pair.endpoint(side, link::MTU)
        }
    });
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let hop_buffer = {
        let handle = socket2::SockRef::from(&socket);
        handle.set_recv_buffer_size(4 << 20).unwrap();
        handle.recv_buffer_size().unwrap()
    };
    let dst = socket.local_addr().unwrap();
    let (active, state) = watch::channel(false);
    let ends = eps.each_ref().map(|ep| ep.local_addr().unwrap());
    let hop = tokio::spawn(link::forward(socket, ends, percent, group, seed, state));
    let start = Instant::now();
    let bound = timeout(Duration::from_secs(5), pair.bind(&eps, dst, 0, 1, [1, 1]))
        .await
        .unwrap();
    assert_eq!(bound.client, 0);
    let conns = bound.sessions.each_ref().map(|s| s.connection());
    for c in conns {
        let actual = c.congestion_state().into_any();
        assert!(if *mode == "bbr" {
            actual.is::<Bbr>()
        } else {
            actual.is::<Cubic>()
        });
    }
    let [a, b] = conns;
    println!(
        "model=LAB_ONLY case={input} seed={} hop_rcvbuf={hop_buffer} link_per_direction_mbps=100 min_rtt_ms=80 mtu={} bind_no_loss_ms={:.3} bound_srtt_ms={:.3} bbr_recovery_window=UNOBSERVABLE",
        seed,
        link::MTU,
        start.elapsed().as_secs_f64() * 1e3,
        a.rtt().as_secs_f64() * 1e3
    );
    let pattern: Vec<_> = (0..=u16::MAX).flat_map(u16::to_be_bytes).collect();
    let progress = flows::Progress::default();
    let transfer = async {
        if *mode == "raw" {
            tokio::join!(
                flows::raw(a, true, &pattern, &progress),
                flows::raw(b, false, &pattern, &progress)
            );
        } else {
            flows::split(conns, &pattern, &progress).await;
        }
    };
    tokio::pin!(transfer);
    let stats = conns.map(|c| c.stats());
    let epoch = Instant::now();
    active.send(true).unwrap();
    for (phase, window) in ["cold", "warm"].into_iter().zip(windows) {
        let before = a.stats().path;
        let accepted = progress.admitted.load(Ordering::Relaxed);
        let prior = progress.delivered.load(Ordering::Relaxed);
        let start = Instant::now();
        tokio::select! {
            biased;
            _ = tokio::time::sleep(window) => (),
            _ = &mut transfer => panic!("early EOF"),
        }
        let duration = start.elapsed();
        let elapsed = duration.as_secs_f64();
        let bytes = progress.delivered.load(Ordering::Relaxed) - prior;
        let now = a.stats().path;
        println!(
            "phase={phase} goodput_mbps={:.6} elapsed_s={elapsed:.6} elapsed_ns={} verified_bytes={bytes} srtt_ms={:.3} min_rtt_ms={:.3} sent={} quinn_lost={} events={} effective_cwnd={} mtu={}",
            bytes as f64 * 8e-6 / elapsed,
            duration.as_nanos(),
            now.rtt.as_secs_f64() * 1e3,
            now.min_rtt.as_secs_f64() * 1e3,
            now.sent_packets - before.sent_packets,
            now.lost_packets - before.lost_packets,
            now.congestion_events - before.congestion_events,
            now.cwnd,
            now.current_mtu
        );
        let age = |t: &Instant| t.duration_since(epoch).as_millis();
        println!(
            "source_admitted_bytes={} tcp_ready_at_ms={:?} first_verified_at_ms={:?} raw_reverse_read={} source_dgram_free={} source_max_flush_us={}",
            progress.admitted.load(Ordering::Relaxed) - accepted,
            progress.tcp_ready.get().map(age),
            progress.first_byte.get().map(age),
            progress.reverse_read.load(Ordering::Relaxed),
            a.datagram_send_buffer_space(),
            progress.source_max_flush_us.load(Ordering::Relaxed)
        );
        assert!(a.close_reason().is_none() && b.close_reason().is_none());
    }
    let end = conns.map(|c| c.stats());
    drop(active);
    let [forward, reverse] = timeout(Duration::from_secs(2), hop).await.unwrap().unwrap();
    println!("udp_forward={forward:?} udp_reverse={reverse:?}");
    for (label, (before, after)) in ["source", "sink"]
        .into_iter()
        .zip(stats.into_iter().zip(end))
    {
        println!(
            "endpoint={label} udp_tx={} udp_rx={} dgram_tx={} dgram_rx={}",
            after.udp_tx.datagrams - before.udp_tx.datagrams,
            after.udp_rx.datagrams - before.udp_rx.datagrams,
            after.frame_tx.datagram - before.frame_tx.datagram,
            after.frame_rx.datagram - before.frame_rx.datagram
        );
    }
    if percent == 0 {
        assert!(progress.delivered.load(Ordering::Relaxed) > 0);
    }
    bound.close();
}

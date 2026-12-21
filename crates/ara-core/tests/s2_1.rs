//! S2-1 tests are experiments, not production routing or fallback policies.
#[path = "s2_1/auto.rs"]
mod auto;
#[path = "../../../bench/transport/fragments.rs"]
mod fragments;
#[path = "../../../bench/transport/hop.rs"]
mod hop;
#[path = "../../../bench/transport/quic.rs"]
mod quic;

use ara_core::{MockSession, PathStatsSnapshot, PeerSessionHandle};
use ara_identity::BindContext;
use ara_proto::{FlowId, IpPacket, TrafficClass};
use ara_transport::TransportKind;
use etherparse::PacketBuilder;
use fragments::Table;
use hop::Hop;
use quic::{Bound, Pair, SESSION};
use quinn::Endpoint;
use std::{
    net::SocketAddr,
    time::{Duration, Instant},
};
use tokio::time::timeout;

#[derive(Clone, Copy, Debug, PartialEq)]
enum Case {
    Both,
    Client,
    Server,
    Relay,
    Wide,
    Narrow,
}
use Case::*;

impl Case {
    fn profile(self) -> (u16, u64) {
        match self {
            Relay => (1200, 0),
            Wide => (1400, 25),
            Narrow => (1200, 150),
            _ => (1400, 0),
        }
    }
}

struct Path {
    endpoints: [Endpoint; 2],
    bound: Bound,
    epochs: [u64; 2],
    hop: Option<Hop>,
}

fn addresses(eps: &[Endpoint; 2]) -> [SocketAddr; 2] {
    eps.each_ref().map(|e| e.local_addr().unwrap())
}

impl Path {
    async fn initial(pair: &Pair) -> Self {
        let endpoints = std::array::from_fn(|i| pair.endpoint(i, 1400));
        let epochs = [1, 1];
        let bound = pair
            .bind(&endpoints, addresses(&endpoints)[1], 0, 0, epochs)
            .await;
        Self {
            endpoints,
            bound,
            epochs,
            hop: None,
        }
    }

    async fn next(&self, pair: &Pair, case: Case) -> Self {
        let (mtu, ms) = case.profile();
        let mut epochs = self.epochs;
        let previous = self.bound.client;
        let client = if case == Server {
            1 - previous
        } else {
            previous
        };
        let endpoints = std::array::from_fn(|i| {
            if matches!(case, Client | Server) && i != client {
                self.endpoints[i].clone()
            } else {
                pair.endpoint(i, mtu)
            }
        });
        let old = addresses(&self.endpoints);
        let new = addresses(&endpoints);
        for side in 0..2 {
            let moved = !matches!(case, Client | Server) || side == client;
            assert_eq!(new[side] != old[side], moved);
            epochs[side] += u64::from(moved);
        }
        let generation = self.bound.context.generation + 1;
        let hop = if matches!(case, Relay | Wide | Narrow) {
            Some(Hop::open(new, mtu, ms).await)
        } else {
            None
        };
        let bound = if case == Both {
            // Crossed dials, both authenticated before selecting one deterministic winner.
            let (a, b) = tokio::join!(
                pair.bind(&endpoints, new[1], 0, generation, epochs),
                pair.bind(&endpoints, new[0], 1, generation, epochs)
            );
            let (winner, loser) = if pair.id(0).0 < pair.id(1).0 {
                (a, b)
            } else {
                (b, a)
            };
            assert_ne!(winner.context.path_id, loser.context.path_id);
            loser.close();
            winner
        } else {
            let to = hop.as_ref().map_or(new[1 - client], |hop| hop.addr);
            pair.bind(&endpoints, to, client, generation, epochs).await
        };
        for side in 0..2 {
            let connection = bound.sessions[side].connection();
            assert_ne!(
                self.bound.sessions[side].connection().stable_id(),
                connection.stable_id()
            );
            assert_eq!(
                connection.remote_address(),
                hop.as_ref().map_or(new[1 - side], |h| h.addr)
            );
            assert_eq!(connection.stats().path.current_mtu, mtu);
        }
        if case == Server {
            assert_eq!(bound.context.client, self.bound.context.server);
        }
        Self {
            endpoints,
            bound,
            epochs,
            hop,
        }
    }
}

// One outstanding test flow; a high-water mark is enough for this in-order workload.
// MockSession is only the C3 queue/snapshot seam. Actual data crosses Quinn datagrams.
struct Logical {
    handle: PeerSessionHandle,
    driver: MockSession,
    table: Table,
    current: Option<BindContext>,
    delivered: u64,
    duplicates: u64,
    suppressed: u64,
}

impl Logical {
    fn new(pair: &Pair) -> Self {
        let (handle, driver) = MockSession::pair(pair.id(1), SESSION, 2);
        Self {
            handle,
            driver,
            table: Table::default(),
            current: None,
            delivered: 0,
            duplicates: 0,
            suppressed: 0,
        }
    }

    fn install(&mut self, path: &Path) -> bool {
        let ctx = path.bound.context;
        if ctx.session_id != self.handle.snapshot().session_id
            || self
                .current
                .is_some_and(|old| ctx.generation <= old.generation)
        {
            return false;
        }
        let channel = path.bound.sessions[0].connection();
        self.current = Some(ctx);
        self.driver.set_paths(vec![PathStatsSnapshot {
            path_id: ctx.path_id,
            transport: TransportKind::Quic,
            rtt: channel.rtt(),
            jitter: Duration::ZERO,
            loss_ppm: 0,
            samples: 1,
            last_sample_at: Some(Instant::now()),
        }]);
        true
    }

    fn receive(
        &mut self,
        ctx: BindContext,
        packet: bytes::Bytes,
        pair: &Pair,
    ) -> Option<bytes::Bytes> {
        if Some(ctx) != self.current {
            return None;
        }
        let (sequence, data) = self
            .table
            .receive(pair.id(0), packet, Instant::now())
            .unwrap()?;
        if sequence <= self.delivered {
            self.suppressed += 1;
            return None;
        }
        assert_eq!(sequence, self.delivered + 1);
        self.delivered = sequence;
        Some(data)
    }

    async fn deliver(&mut self, path: &Path, old: &Path, pair: &Pair, sequence: u64) -> Instant {
        // The application always sends A -> B, even when B initiated QUIC.
        let sender = path.bound.sessions[0].connection();
        let receiver = path.bound.sessions[1].connection();
        let (client, server) = if path.bound.client == 0 {
            (sender, receiver)
        } else {
            (receiver, sender)
        };
        assert_eq!(client.side(), quinn::Side::Client);
        assert_eq!(server.side(), quinn::Side::Server);
        let snap = self.handle.snapshot();
        assert_eq!((snap.session_id, snap.peer_id), (SESSION, pair.id(1)));
        assert_eq!(snap.paths.len(), 1);
        assert_eq!(snap.paths[0].path_id, path.bound.context.path_id);
        assert_eq!(snap.paths[0].rtt, sender.rtt());
        let mut ip = Vec::new();
        let mut payload = [0x73; 1232];
        payload[..8].copy_from_slice(&sequence.to_be_bytes());
        payload[8..40].copy_from_slice(&pair.id(0).0);
        payload[40..72].copy_from_slice(&snap.peer_id.0);
        PacketBuilder::ipv6([1; 16], [2; 16], 64)
            .udp(4321, 4322)
            .write(&mut ip, &payload)
            .unwrap();
        assert_eq!(ip.len(), 1280);
        self.handle
            .try_send_ip(&IpPacket {
                flow_id: FlowId(17),
                class: TrafficClass::Realtime,
                payload: ip.into(),
            })
            .unwrap();
        let packet = self.driver.sent_ip.try_recv().unwrap();
        let cap = sender.max_datagram_size().unwrap();
        let frames = fragments::encode(&packet, sequence, cap);
        if sender.stats().path.current_mtu == 1200 {
            assert_eq!(frames.len(), 2);
            assert!(cap < 1200);
        }
        // A late event from the retired path cannot occupy a slot or route fresh data.
        for frame in &frames {
            assert!(
                self.receive(old.bound.context, frame.clone(), pair)
                    .is_none()
            );
        }
        assert!(self.table.empty());
        for _ in 0..2 {
            for frame in frames.iter().rev() {
                sender.send_datagram(frame.clone()).unwrap();
            }
        }
        let mut first = None;
        for _ in 0..2 * frames.len() {
            let wire = receiver.read_datagram().await.unwrap();
            if let Some(ip) = self.receive(path.bound.context, wire, pair) {
                assert_eq!(ip, packet.payload);
                if first.is_some() {
                    self.duplicates += 1
                } else {
                    first = Some(Instant::now());
                }
            }
        }
        assert!(self.table.empty());
        first.unwrap()
    }
}

// Observe Quinn's endpoint registry only; this is not an OS handle or heap audit.
async fn drain(retired: &mut Vec<Endpoint>) -> usize {
    let mut leaks = 0;
    timeout(Duration::from_secs(10), async {
        for ep in retired.drain(..) {
            ep.wait_idle().await;
            leaks += ep.open_connections();
        }
    })
    .await
    .expect("old Quinn connection mapping was not reclaimed");
    leaks
}

fn percentile(samples: &[Duration], pct: usize) -> Duration {
    samples[(samples.len() * pct).div_ceil(100) - 1]
}

async fn experiment(n: u64, enforce: bool) {
    let pair = Pair::new();
    let mut path = Path::initial(&pair).await;
    let mut session = Logical::new(&pair);
    assert!(session.install(&path));
    let mut retired = Vec::new();
    let mut hot = Vec::new();
    let mut cold = Vec::new();
    let mut probes = 0;
    let mut minimum = 0;
    let mut delivered_minimum = 0;
    let mut wrong_binds = 0;
    let mut inherited = 0;
    let mut leaked = 0;
    let mut binds = 1;
    // The end of each six-step cycle is a real change from 25ms/1400 to 150ms/1200.
    for i in 0..n {
        let case = [Both, Client, Server, Relay, Wide, Narrow][i as usize % 6];
        let ready = (i / 6 + i) % 2 == 0;
        let seq = i + 1;
        let (mtu, delay) = case.profile();
        let start = Instant::now();
        if !ready {
            path.bound.close()
        }
        let next = timeout(Duration::from_secs(8), path.next(&pair, case))
            .await
            .unwrap_or_else(|_| panic!("handshake timeout on {seq} {case:?}"));
        binds += if case == Both { 2 } else { 1 };
        let observed = next.bound.sessions[0].connection().rtt();
        let ctx = next.bound.context;
        let c = next.bound.client;
        wrong_binds += usize::from(
            ctx.client != pair.id(c)
                || ctx.server != pair.id(1 - c)
                || ctx.generation != seq
                || ctx.client_epoch != next.epochs[c]
                || ctx.server_epoch != next.epochs[1 - c],
        );
        if mtu == 1200 {
            minimum += 1
        }
        if case == Narrow {
            assert_eq!(
                path.bound.sessions[0].connection().stats().path.current_mtu,
                1400
            );
        }
        let start = if ready {
            let now = Instant::now();
            path.bound.close();
            now
        } else {
            start
        };
        assert!(session.install(&next));
        leaked += usize::from(session.install(&path));
        let received = timeout(
            Duration::from_secs(5),
            session.deliver(&next, &path, &pair, seq),
        )
        .await
        .unwrap_or_else(|_| panic!("lost IPv6 packet on {seq} {case:?}"));
        let elapsed = received.duration_since(start);
        if ready {
            hot.push(elapsed)
        } else {
            cold.push(elapsed)
        }
        if mtu == 1200 && session.delivered == seq {
            delivered_minimum += 1
        }
        inherited += usize::from(next.bound.sessions.iter().any(|s| {
            let stats = s.connection().stats().path;
            stats.current_mtu != mtu || stats.rtt < Duration::from_millis(delay * 8 / 10)
        }));
        let addresses = addresses(&next.endpoints);
        for ep in path.endpoints {
            if !addresses.contains(&ep.local_addr().unwrap()) {
                retired.push(ep)
            }
        }
        if let Some(hop) = path.hop {
            let stats = hop.stop().await;
            assert!(stats.forwarded > 0);
            assert!(
                stats.peak
                    <= usize::from(path.bound.sessions[0].connection().stats().path.current_mtu)
            );
            probes += stats.dropped;
        }
        if retired.len() >= 64 {
            leaked += drain(&mut retired).await;
        }
        println!(
            "switch={seq} case={case:?} ready={ready} client={} path={} target_ms={delay} rtt_us={} mtu={mtu} recovery_us={} delivered={} business=A->B quic_client={} quic_server={}",
            next.bound.client,
            next.bound.context.path_id.0,
            observed.as_micros(),
            elapsed.as_micros(),
            session.delivered,
            ["A", "B"][c],
            ["B", "A"][c]
        );
        path = next;
    }
    path.bound.close();
    if let Some(hop) = path.hop {
        let stats = hop.stop().await;
        probes += stats.dropped;
        assert!(
            stats.forwarded > 0
                && stats.peak
                    <= usize::from(path.bound.sessions[0].connection().stats().path.current_mtu)
        );
    }
    retired.extend(path.endpoints);
    leaked += drain(&mut retired).await;
    session.driver.set_paths(vec![]);
    session.current = None;
    assert!(session.handle.snapshot().paths.is_empty());
    hot.sort_unstable();
    cold.sort_unstable();
    let hot95 = percentile(&hot, 95);
    let hot99 = percentile(&hot, 99);
    let cold95 = percentile(&cold, 95);
    assert_eq!(hot.len() + cold.len(), n as usize);
    assert_eq!(session.delivered, n);
    assert!(minimum > 0);
    println!(
        "S2-1 real_loopback synthetic_links switches={n} binds={binds} wrong_identity_rejected={} hot={} cold={} hot_p95={hot95:?} hot_p99={hot99:?} cold_p95={cold95:?} ipv6_min_passed={delivered_minimum}/{minimum} oversize_dropped={probes} wrong_binds={wrong_binds} inherited_state={inherited} duplicate_deliveries={} suppressed={} old_mappings={leaked}",
        2 * binds,
        hot.len(),
        cold.len(),
        session.duplicates,
        session.suppressed
    );
    assert_eq!(
        (wrong_binds, inherited, session.duplicates, leaked),
        (0, 0, 0, 0)
    );
    assert_eq!(session.suppressed, n);
    assert_eq!(delivered_minimum, minimum);
    if enforce {
        assert!(probes > 0, "the synthetic black hole was not exercised");
        assert!(hot95 <= Duration::from_millis(500));
        assert!(hot99 <= Duration::from_secs(1));
        assert!(cold95 <= Duration::from_secs(3));
    }
}

#[tokio::test]
async fn real_quinn_smoke() {
    timeout(Duration::from_secs(60), experiment(6, false))
        .await
        .unwrap()
}

#[tokio::test]
#[ignore = "explicit timed Gate 2 experiment with 1000 authenticated switches"]
async fn gate2_1000() {
    timeout(Duration::from_secs(1200), experiment(1000, true))
        .await
        .unwrap()
}

#[tokio::test]
async fn application_a_opens_the_same_stream_direction_after_reverse_and_crossed_dials() {
    use ara_core::StreamPurpose;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    timeout(Duration::from_secs(10), async {
        let pair = Pair::new();
        let mut logical = Logical::new(&pair);
        let mut path = Path::initial(&pair).await;
        assert!(logical.install(&path));
        for case in [Server, Both] {
            let next = path.next(&pair, case).await;
            path.bound.close();
            path = next;
            assert!(logical.install(&path));
            let [a, b] = path.bound.sessions.each_ref().map(|s| s.connection());
            if case == Server {
                assert_eq!(path.bound.client, 1);
                assert_eq!(a.side(), quinn::Side::Server);
            }
            let peer = logical.handle.snapshot().peer_id;
            assert_eq!(peer, pair.id(1));
            // C3's opaque reliable test stream is opened by A, regardless of TLS role.
            let (app, ()) =
                tokio::join!(logical.handle.open_stream(StreamPurpose::TcpSplit), async {
                    let request = logical.driver.streams.recv().await.unwrap();
                    assert_eq!(request.purpose, StreamPurpose::TcpSplit);
                    let (tx, rx) = a.open_bi().await.unwrap();
                    let stream: ara_transport::ReliableStream =
                        tokio::io::join(Box::new(rx), Box::new(tx));
                    assert!(request.reply.send(Ok(stream)).is_ok());
                });
            let mut app = app.unwrap();
            let outgoing = [pair.id(0).0, peer.0].concat();
            let returning = [peer.0, pair.id(0).0].concat();
            app.write_all(&outgoing).await.unwrap();
            app.shutdown().await.unwrap();
            let (mut reply, mut incoming) = b.accept_bi().await.unwrap();
            assert_eq!(incoming.id().initiator(), a.side());
            assert_eq!(incoming.read_to_end(64).await.unwrap(), outgoing);
            reply.write_all(&returning).await.unwrap();
            reply.finish().unwrap();
            let mut response = [0; 64];
            app.read_exact(&mut response).await.unwrap();
            assert_eq!(response[..], returning);
            println!(
                "S2-1 {case:?} business=A->B stream_initiator={:?} distinct_return=B->A",
                a.side()
            );
        }
        path.bound.close();
    })
    .await
    .unwrap();
}

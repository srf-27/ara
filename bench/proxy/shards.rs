//! Test-only local TCP leg. Both peers live in the same smoltcp IP loopback.
use smoltcp::{
    iface::{Config, Interface, SocketHandle, SocketSet},
    phy::{Loopback, Medium},
    socket::tcp::{Socket, SocketBuffer, State},
    time::Instant as Tick,
    wire::{HardwareAddress, IpCidr, IpEndpoint, IpProtocol},
};
use std::{
    collections::{HashMap, hash_map::DefaultHasher},
    future::poll_fn,
    hash::{Hash, Hasher},
    net::{Ipv4Addr, SocketAddr},
    task::Poll,
    time::{Duration, Instant},
};
use tokio::time::{MissedTickBehavior, interval, sleep, timeout};

const RING: usize = 16 * 1024;
const WIDTH: usize = 64;
const PAYLOAD: usize = 512;
const LEVELS: [usize; 5] = [1, 16, 128, 512, 1024];

type Key = (IpEndpoint, IpEndpoint, u8);

fn key(a: IpEndpoint, b: IpEndpoint) -> Key {
    (a.min(b), a.max(b), IpProtocol::Tcp.into())
}

fn socket() -> Socket<'static> {
    let ring = || SocketBuffer::new(vec![0; RING]);
    let mut socket = Socket::new(ring(), ring());
    socket.set_ack_delay(None);
    socket
}

struct Shard {
    device: Loopback,
    iface: Interface,
    sockets: SocketSet<'static>,
    pairs: Vec<[SocketHandle; 2]>,
}

impl Shard {
    fn new() -> Self {
        let mut device = Loopback::new(Medium::Ip);
        let mut iface = Interface::new(Config::new(HardwareAddress::Ip), &mut device, Tick::ZERO);
        iface.update_ip_addrs(|ips| {
            for host in [1, 2] {
                ips.push(IpCidr::new(Ipv4Addr::new(10, 0, 0, host).into(), 24))
                    .unwrap();
            }
        });
        Self {
            device,
            iface,
            sockets: SocketSet::new(Vec::new()),
            pairs: Vec::new(),
        }
    }

    fn add(&mut self, client: IpEndpoint, server: IpEndpoint, width: usize) {
        assert!(self.pairs.len() < width);
        let mut listener = socket();
        listener.listen((server.addr, server.port)).unwrap();
        let mut dialer = socket();
        dialer
            .connect(self.iface.context(), server, client)
            .unwrap();
        self.pairs
            .push([self.sockets.add(dialer), self.sockets.add(listener)]);
    }

    fn pump(&mut self, now: Tick) {
        // One segment per socket at most; bound the number of loopback turns.
        for _ in 0..8 {
            self.iface.poll(now, &mut self.device, &mut self.sockets);
            if self
                .iface
                .poll_at(now, &self.sockets)
                .is_none_or(|at| at > now)
                && self.pairs.iter().flatten().all(|&h| {
                    let s = self.sockets.get::<Socket>(h);
                    matches!(
                        s.state(),
                        State::Established | State::TimeWait | State::Closed
                    ) && s.send_queue() == 0
                })
            {
                return;
            }
        }
        panic!("loopback failed to drain");
    }
}

struct Lab {
    shards: Vec<Shard>,
    routes: HashMap<Key, usize>,
    started: Instant,
}

impl Lab {
    fn now(&self) -> Tick {
        Tick::from_micros(self.started.elapsed().as_micros() as i64)
    }

    fn open(count: usize) -> Self {
        Self::with_width(count, WIDTH)
    }

    fn with_width(count: usize, width: usize) -> Self {
        assert!(LEVELS.contains(&count));
        let mut lab = Self {
            shards: (0..count.div_ceil(width)).map(|_| Shard::new()).collect(),
            routes: HashMap::with_capacity(count),
            started: Instant::now(),
        };
        for i in 0..count as u16 {
            let client = SocketAddr::from(([10, 0, 0, 1], 10000 + i)).into();
            let server = SocketAddr::from(([10, 0, 0, 2], 20000 + i)).into();
            let tuple = key(client, server);
            let mut hasher = DefaultHasher::new();
            tuple.hash(&mut hasher);
            let n = lab.shards.len();
            let first = hasher.finish() as usize % n;
            // Store overflow placement once, so reverse traffic follows the same route.
            let index = (0..n)
                .map(|step| (first + step) % n)
                .find(|&j| lab.shards[j].pairs.len() < width)
                .unwrap();
            assert!(lab.routes.insert(tuple, index).is_none());
            lab.shards[index].add(client, server, width);
        }
        let now = lab.now();
        for (index, shard) in lab.shards.iter_mut().enumerate() {
            shard.pump(now);
            for &h in shard.pairs.iter().flatten() {
                let sock = shard.sockets.get::<Socket>(h);
                assert_eq!(sock.state(), State::Established);
                assert_eq!((sock.recv_capacity(), sock.send_capacity()), (RING, RING));
                let tuple = key(
                    sock.local_endpoint().unwrap(),
                    sock.remote_endpoint().unwrap(),
                );
                assert_eq!(lab.routes[&tuple], index);
            }
        }
        lab
    }

    async fn exchange(&mut self, seq: u64) {
        let mut sent = false;
        poll_fn(|cx| {
            let now = self.now();
            for shard in &mut self.shards {
                for &h in shard.pairs.iter().flatten() {
                    let socket = shard.sockets.get_mut::<Socket>(h);
                    if !sent {
                        socket.register_recv_waker(cx.waker());
                        let tag = ((seq << 16) | u64::from(socket.local_endpoint().unwrap().port))
                            .to_le_bytes();
                        socket
                            .send(|buf| {
                                for word in buf[..PAYLOAD].chunks_exact_mut(8) {
                                    word.copy_from_slice(&tag);
                                }
                                (PAYLOAD, ())
                            })
                            .unwrap();
                    } else {
                        let expected = ((seq << 16)
                            | u64::from(socket.remote_endpoint().unwrap().port))
                        .to_le_bytes();
                        socket
                            .recv(|buf| {
                                assert_eq!(buf.len(), PAYLOAD);
                                assert!(buf.chunks_exact(8).all(|word| word == expected));
                                (PAYLOAD, ())
                            })
                            .unwrap();
                    }
                }
                if !sent {
                    shard.pump(now);
                }
            }
            if sent {
                Poll::Ready(())
            } else {
                sent = true;
                // The registered smoltcp receive wakers must schedule the read.
                Poll::Pending
            }
        })
        .await;
    }

    fn close(mut self) {
        let now = self.now();
        for shard in &mut self.shards {
            for &h in shard.pairs.iter().flatten() {
                shard.sockets.get_mut::<Socket>(h).close();
            }
            shard.pump(now);
            for &h in shard.pairs.iter().flatten() {
                assert!(matches!(
                    shard.sockets.get::<Socket>(h).state(),
                    State::Closed | State::TimeWait
                ));
                shard.sockets.remove(h);
            }
            assert_eq!(shard.sockets.iter().count(), 0);
        }
    }
}

#[tokio::test]
async fn full_matrix() {
    for count in LEVELS {
        let mut lab = Lab::open(count);
        let start = Instant::now();
        for seq in 0..64 {
            timeout(Duration::from_secs(5), lab.exchange(seq))
                .await
                .unwrap();
        }
        println!(
            "smoke flows={count} shards={} rounds=64 verified_bytes={} elapsed={:?}",
            lab.shards.len(),
            count * 2 * PAYLOAD * 64,
            start.elapsed()
        );
        lab.close();
    }
}

#[tokio::test]
#[ignore = "run one release binary per level using bench/proxy/measure.ps1"]
async fn soak() {
    let count = std::env::var("ARA_FLOWS")
        .unwrap()
        .parse::<usize>()
        .unwrap();
    let duration = Duration::from_secs(std::env::var("ARA_SECONDS").unwrap().parse().unwrap());
    assert!(LEVELS.contains(&count) && (10..=1800).contains(&duration.as_secs()));
    println!(
        "baseline pid={} flows={count} seconds={}",
        std::process::id(),
        duration.as_secs()
    );
    sleep(Duration::from_secs(3)).await;
    let mut lab = Lab::open(count);
    let mut clock = interval(Duration::from_millis(100));
    clock.set_missed_tick_behavior(MissedTickBehavior::Skip);
    let start = Instant::now();
    let mut rounds = 0;
    let mut worst = Duration::ZERO;
    let mut sample = Duration::ZERO;
    while start.elapsed() < duration {
        clock.tick().await;
        let before = Instant::now();
        timeout(Duration::from_secs(5), lab.exchange(rounds))
            .await
            .unwrap();
        rounds += 1;
        worst = worst.max(before.elapsed());
        let elapsed = start.elapsed();
        if elapsed >= sample || elapsed >= duration {
            let verified = rounds * count as u64 * 2 * PAYLOAD as u64;
            println!(
                "flows={count} shards={} rings={} bytes_verified={verified} rounds={rounds} seconds={:.3} mbps={:.3} max_round_ms={:.3}",
                lab.shards.len(),
                count * RING * 4,
                elapsed.as_secs_f64(),
                verified as f64 * 8e-6 / elapsed.as_secs_f64(),
                worst.as_secs_f64() * 1000.0
            );
            sample += Duration::from_secs(30);
        }
    }
    lab.close();
    println!("released flows={count} sockets=0");
    sleep(Duration::from_secs(5)).await;
}

// One in-memory smoltcp SocketSet, not C5 ingress or a timed soak.
#[tokio::test]
#[ignore = "opt-in upper-width memory check"]
async fn single_set_128() {
    let mut lab = Lab::with_width(128, 128);
    assert_eq!((RING, PAYLOAD), (16384, 512));
    assert_eq!(lab.shards.len(), 1);
    assert_eq!(lab.shards[0].pairs.len(), 128);
    assert_eq!(lab.shards[0].sockets.iter().count(), 256);
    timeout(Duration::from_secs(5), lab.exchange(1))
        .await
        .unwrap();
    lab.close();
    println!(
        "memory sets=1 connections=128 endpoints=256 rx_tx_each=16384 rounds=1 verified_bytes=131072 remaining=0"
    );
}

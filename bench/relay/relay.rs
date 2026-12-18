//! Local reference measurements plus a separately invoked, authenticated Linux test hop.
use ara_identity::{RelaySigner, ReplayWindow, sign_relay};
use ara_proto::{ErrorCode, RelayHeader};
use governor::{DefaultDirectRateLimiter, Quota, RateLimiter};
use std::{
    collections::HashMap,
    net::SocketAddr,
    num::NonZeroU32,
    time::{Duration, Instant},
};
use subtle::ConstantTimeEq;

#[cfg(target_os = "linux")]
#[path = "hop.rs"]
mod hop;
#[path = "lab.rs"]
mod lab;
#[path = "measure.rs"]
mod measure;

trait HopMac: Sized {
    type Outgoing;
    fn outgoing(handle: u64) -> Self::Outgoing;
    fn new(handle: u64, key: [u8; 32]) -> Self;
    fn verify(&mut self, header: &RelayHeader, body: &[u8]) -> Result<(), ErrorCode>;
    fn sign(state: &Self::Outgoing, counter: u32, body: &[u8]) -> RelayHeader;
}

impl HopMac for ReplayWindow {
    type Outgoing = RelaySigner;
    fn outgoing(handle: u64) -> RelaySigner {
        RelaySigner::new(handle, key(handle))
    }
    fn new(handle: u64, key: [u8; 32]) -> Self {
        Self::new(handle, key)
    }

    fn verify(&mut self, header: &RelayHeader, body: &[u8]) -> Result<(), ErrorCode> {
        self.verify(header, body)
    }

    fn sign(state: &RelaySigner, counter: u32, body: &[u8]) -> RelayHeader {
        state.sign(counter, body)
    }
}

// C1's replay state is coupled to HMAC. The experimental arm must not authenticate twice.
struct BlakeWindow {
    handle: u64,
    key: [u8; 32],
    high: u32,
    seen: u128,
}

impl HopMac for BlakeWindow {
    type Outgoing = (u64, [u8; 32]);
    fn outgoing(handle: u64) -> Self::Outgoing {
        (handle, key(handle))
    }
    fn new(handle: u64, key: [u8; 32]) -> Self {
        Self {
            handle,
            key,
            high: 0,
            seen: 0,
        }
    }

    fn verify(&mut self, header: &RelayHeader, body: &[u8]) -> Result<(), ErrorCode> {
        let expected = Self::sign(&(self.handle, self.key), header.counter, body);
        if header.route_handle != self.handle
            || !bool::from(expected.auth_tag.ct_eq(&header.auth_tag))
        {
            return Err(ErrorCode::Unauthenticated);
        }
        let counter = header.counter;
        if counter > self.high {
            self.seen = self.seen.checked_shl(counter - self.high).unwrap_or(0);
            self.high = counter;
        }
        let bit = 1_u128
            .checked_shl(self.high - counter)
            .ok_or(ErrorCode::Replay)?;
        if self.seen & bit != 0 {
            return Err(ErrorCode::Replay);
        }
        self.seen |= bit;
        Ok(())
    }

    fn sign(&(handle, ref key): &Self::Outgoing, counter: u32, body: &[u8]) -> RelayHeader {
        let mut header = RelayHeader {
            route_handle: handle,
            counter,
            auth_tag: [0; 16],
        };
        let hash = blake3::Hasher::new_keyed(key)
            .update(&header.prefix())
            .update(body)
            .finalize();
        header.auth_tag.copy_from_slice(&hash.as_bytes()[..16]);
        header
    }
}

struct Allocation {
    endpoint: SocketAddr,
    expires: Instant,
    quota: DefaultDirectRateLimiter,
}

struct Route<M: HopMac> {
    source: u32,
    destination: u32,
    inbound: M,
    outbound: M::Outgoing,
    counter: u32,
}

struct Relay<M: HopMac> {
    allocations: Vec<Allocation>,
    routes: HashMap<u64, Route<M>>,
}

// Distinct, deterministic test inputs. Never provision these keys.
fn key(handle: u64) -> [u8; 32] {
    let mut bytes = [0; 32];
    bytes[..8].copy_from_slice(&handle.to_be_bytes());
    bytes
}

fn endpoint(id: u32) -> SocketAddr {
    SocketAddr::from((
        [127, 0, 0, 1 + (id / 50_000) as u8],
        10_000 + (id % 50_000) as u16,
    ))
}

impl<M: HopMac> Relay<M> {
    fn new(count: u32, n_routes: u64) -> Self {
        assert!((2..=100_000).contains(&count) && n_routes <= 500_000);
        let expires = Instant::now() + Duration::from_secs(300);
        let quota = Quota::per_second(NonZeroU32::new(100_000_000).unwrap());
        let allocations = (0..count)
            .map(|id| Allocation {
                endpoint: endpoint(id),
                expires,
                quota: RateLimiter::direct(quota),
            })
            .collect();
        let mut routes = HashMap::with_capacity(n_routes as usize);
        for handle in 0..n_routes {
            let source = handle as u32 % count;
            let next_handle = handle | (1 << 63);
            routes.insert(
                handle,
                Route {
                    source,
                    destination: (source + 1) % count,
                    inbound: M::new(handle, key(handle)),
                    outbound: M::outgoing(next_handle),
                    counter: 0,
                },
            );
        }
        Self {
            allocations,
            routes,
        }
    }

    fn forward(&mut self, from: SocketAddr, frame: &mut [u8]) -> Result<SocketAddr, ErrorCode> {
        let len = u32::try_from(frame.len()).map_err(|_| ErrorCode::InvalidLength)?;
        if !(1..=1400).contains(&len.saturating_sub(RelayHeader::LEN as u32)) {
            return Err(ErrorCode::InvalidLength);
        }
        let (head, body) = frame.split_at_mut(RelayHeader::LEN);
        let incoming = RelayHeader::decode(head)?;
        let route = self
            .routes
            .get_mut(&incoming.route_handle)
            .ok_or(ErrorCode::NotFound)?;
        let src = &self.allocations[route.source as usize];
        let dst = &self.allocations[route.destination as usize];
        if from != src.endpoint {
            return Err(ErrorCode::Forbidden);
        }
        let now = Instant::now();
        if now >= src.expires || now >= dst.expires {
            return Err(ErrorCode::Expired);
        }
        route.inbound.verify(&incoming, body)?;
        let next = route.counter.checked_add(1).ok_or(ErrorCode::Expired)?;
        if !matches!(src.quota.check_n(NonZeroU32::new(len).unwrap()), Ok(Ok(()))) {
            return Err(ErrorCode::Busy);
        }
        head.copy_from_slice(&M::sign(&route.outbound, route.counter, body).encode());
        route.counter = next;
        Ok(dst.endpoint)
    }
}

fn frame<M: HopMac>(handle: u64, counter: u32, len: usize) -> Vec<u8> {
    let mut buf = vec![0x5a; len];
    let (head, body) = buf.split_at_mut(RelayHeader::LEN);
    head.copy_from_slice(&M::sign(&M::outgoing(handle), counter, body).encode());
    buf
}

#[test]
fn checks_before_forward() {
    fn check<M: HopMac>() {
        let mut relay = Relay::<M>::new(2, 2);
        let good = frame::<M>(0, 12, 128);
        let mut damaged = good.clone();
        damaged[39] ^= 1;
        for len in [0, 27, 28, 1429] {
            assert_eq!(
                relay.forward(endpoint(0), &mut vec![0; len]),
                Err(ErrorCode::InvalidLength)
            );
        }
        assert_eq!(
            relay.forward(endpoint(0), &mut damaged),
            Err(ErrorCode::Unauthenticated)
        );
        assert_eq!(
            relay.forward(endpoint(1), &mut good.clone()),
            Err(ErrorCode::Forbidden)
        );
        assert_eq!(
            relay.forward(endpoint(0), &mut frame::<M>(2, 0, 128)),
            Err(ErrorCode::NotFound)
        );
        let mut sent = good.clone();
        assert_eq!(relay.forward(endpoint(0), &mut sent), Ok(endpoint(1)));
        assert_eq!(
            relay.forward(endpoint(0), &mut good.clone()),
            Err(ErrorCode::Replay)
        );
        assert_eq!(sent, frame::<M>(1 << 63, 0, 128));
        relay.allocations[0].quota = RateLimiter::direct(Quota::per_second(NonZeroU32::MIN));
        let mut limited = frame::<M>(0, 13, 128);
        assert_eq!(
            relay.forward(endpoint(0), &mut limited),
            Err(ErrorCode::Busy)
        );
        assert_eq!(limited, frame::<M>(0, 13, 128));
        assert_eq!(
            relay.forward(endpoint(0), &mut limited),
            Err(ErrorCode::Replay)
        );
        relay.routes.get_mut(&0).unwrap().counter = u32::MAX;
        assert_eq!(
            relay.forward(endpoint(0), &mut frame::<M>(0, 14, 128)),
            Err(ErrorCode::Expired)
        );
        relay.allocations[1].expires = Instant::now();
        assert_eq!(
            relay.forward(endpoint(0), &mut good.clone()),
            Err(ErrorCode::Expired)
        );
    }
    check::<ReplayWindow>();
    check::<BlakeWindow>();
}

#[test]
fn alternative_matches_c1_window() {
    let mut c1 = ReplayWindow::new(5, key(5));
    let mut alt = BlakeWindow::new(5, key(5));
    for i in [
        0,
        0,
        129,
        2,
        1,
        3,
        130,
        2,
        129,
        250,
        250,
        u32::MAX,
        0,
        u32::MAX,
    ] {
        let h = sign_relay(&key(5), 5, i, b"data");
        let b = BlakeWindow::sign(&BlakeWindow::outgoing(5), i, b"data");
        assert_eq!(c1.verify(&h, b"data"), alt.verify(&b, b"data"));
    }
}

#[test]
fn authenticated_loopback_datagram() {
    use std::net::UdpSocket;
    let socket = || {
        let s = UdpSocket::bind("127.0.0.1:0").unwrap();
        s.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        s
    };
    let (sender, hop, receiver) = (socket(), socket(), socket());
    let mut relay = Relay::<ReplayWindow>::new(2, 1);
    relay.allocations[0].endpoint = sender.local_addr().unwrap();
    relay.allocations[1].endpoint = receiver.local_addr().unwrap();
    let data = frame::<ReplayWindow>(0, 7, 1200);
    sender.send_to(&data, hop.local_addr().unwrap()).unwrap();
    let mut buf = [0; 1500];
    let (n, from) = hop.recv_from(&mut buf).unwrap();
    let to = relay.forward(from, &mut buf[..n]).unwrap();
    hop.send_to(&buf[..n], to).unwrap();
    let (n, from) = receiver.recv_from(&mut buf).unwrap();
    assert_eq!(from, hop.local_addr().unwrap());
    assert_eq!(&buf[..n], frame::<ReplayWindow>(1 << 63, 0, 1200));
}

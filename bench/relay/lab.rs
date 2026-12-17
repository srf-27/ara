//! Fixed stop-and-wait plumbing, not a throughput or CPU measurement.
use super::*;
use std::net::UdpSocket;

const SIZE: usize = 1200;
const COUNT: u32 = 16;
const OUT: u64 = 1 << 63;

struct Sink {
    window: ReplayWindow,
    accepted: u32,
}

impl Sink {
    fn new() -> Self {
        Self {
            window: ReplayWindow::new(OUT, key(OUT)),
            accepted: 0,
        }
    }

    fn receive(&mut self, packet: &[u8]) -> Result<(), ErrorCode> {
        if packet.len() != SIZE {
            return Err(ErrorCode::InvalidLength);
        }
        let (head, body) = packet.split_at(RelayHeader::LEN);
        let header = RelayHeader::decode(head)?;
        self.window.verify(&header, body)?;
        assert_eq!(header.counter, self.accepted);
        assert!(body.iter().all(|&b| b == 0x5a));
        self.accepted += 1;
        Ok(())
    }
}

#[test]
fn offline_accounting() {
    let mut sink = Sink::new();
    let mut relay = Relay::<ReplayWindow>::new(2, 1);
    for seq in 0..COUNT {
        let mut packet = frame::<ReplayWindow>(0, seq, SIZE);
        assert_eq!(relay.forward(endpoint(0), &mut packet), Ok(endpoint(1)));
        packet[SIZE - 1] ^= 1;
        assert_eq!(sink.receive(&packet), Err(ErrorCode::Unauthenticated));
        packet[SIZE - 1] ^= 1;
        sink.receive(&packet).unwrap();
        assert_eq!(sink.receive(&packet), Err(ErrorCode::Replay));
        assert_eq!(sink.accepted, seq + 1);
    }
}

#[test]
fn bounded_loopback() {
    let socket = || {
        let s = UdpSocket::bind("127.0.0.1:0").unwrap();
        let timeout = Some(Duration::from_millis(250));
        s.set_read_timeout(timeout).unwrap();
        s.set_write_timeout(timeout).unwrap();
        s
    };
    let (src, hop, dst) = (socket(), socket(), socket());
    let src_addr = src.local_addr().unwrap();
    let hop_addr = hop.local_addr().unwrap();
    let dst_addr = dst.local_addr().unwrap();
    let mut relay = Relay::<ReplayWindow>::new(2, 1);
    relay.allocations[0].endpoint = src_addr;
    relay.allocations[1].endpoint = dst_addr;
    let deadline = Instant::now() + Duration::from_secs(3);
    for allocation in &mut relay.allocations {
        allocation.expires = deadline;
    }
    let mut sink = Sink::new();
    let mut buf = [0; SIZE + 1];
    for seq in 0..COUNT {
        assert!(Instant::now() < deadline);
        let packet = frame::<ReplayWindow>(0, seq, SIZE);
        assert_eq!(src.send_to(&packet, hop_addr).unwrap(), SIZE);
        let (n, from) = hop.recv_from(&mut buf).unwrap();
        assert!(from == src_addr, "unexpected ingress sender");
        assert!(n == SIZE, "unexpected ingress frame length");
        assert!(
            &buf[..n] == packet.as_slice(),
            "unexpected ingress frame contents"
        );
        assert_eq!(relay.forward(from, &mut buf[..n]), Ok(dst_addr));
        assert!(Instant::now() < deadline);
        assert_eq!(hop.send_to(&buf[..n], dst_addr).unwrap(), SIZE);
        let (n, from) = dst.recv_from(&mut buf).unwrap();
        assert!(from == hop_addr, "unexpected egress sender");
        sink.receive(&buf[..n]).unwrap();
        assert!(Instant::now() < deadline);
    }
    assert_eq!(sink.accepted, COUNT);
    let frames = sink.accepted as usize;
    println!(
        "LOOPBACK verified_frames={frames} relay_frame_B={} payload_B={} mac_replay_verified={frames}",
        frames * SIZE,
        frames * (SIZE - RelayHeader::LEN)
    );
}

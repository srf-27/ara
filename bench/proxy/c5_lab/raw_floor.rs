//! One fixed-floor C1 transport check; no loss model, arm selection or throughput screen.
use super::{RawCounts, raw_cap, submit, tcp};
use crate::{fragments, quic};
use ara_proto::{IpPacket, OverlayHeader};
use etherparse::PacketBuilder;
use quinn::Connection;
use std::{
    cell::Cell,
    net::SocketAddr,
    time::{Duration, Instant},
};

const FLOOR: u16 = 1200;
const CAP: usize = 1162;
const LIMIT: Duration = Duration::from_secs(5);

fn packet() -> IpPacket {
    let payload: [u8; 1160] = std::array::from_fn(|i| (i % 251) as u8);
    let mut ip = Vec::new();
    PacketBuilder::ipv4([10, 0, 0, 1], [10, 0, 0, 2], 64)
        .tcp(40001, 443, 1, 4096)
        .write(&mut ip, &payload)
        .unwrap();
    assert_eq!(ip.len(), usize::from(FLOOR));
    tcp::bypass(0, tcp::packet(ip.into())).unwrap()
}

fn readback(c: &Connection) -> usize {
    let mtu = c.stats().path.current_mtu;
    let cap = c.max_datagram_size();
    assert_eq!((mtu, cap), (FLOOR, Some(CAP)));
    raw_cap(mtu, cap).unwrap()
}

async fn one_packet() {
    let ip = packet();
    let pair = quic::Pair::new();
    let eps = [0, 1].map(|i| {
        pair.configured_endpoint(i, FLOOR, |cfg| {
            cfg.min_mtu(FLOOR).mtu_discovery_config(None);
        })
    });
    let addrs = eps.each_ref().map(|ep| ep.local_addr().unwrap());
    assert!(
        addrs
            .iter()
            .all(|&addr| matches!(addr, SocketAddr::V4(v4) if v4.ip().octets() == [127, 0, 0, 1]))
    );
    assert_ne!(addrs[0], addrs[1]);
    let bound = pair.bind(&eps, addrs[1], 0, 1, [1, 1]).await;
    let [src, dst] = bound.sessions.each_ref().map(|s| s.connection());
    assert_eq!(
        (src.remote_address(), dst.remote_address()),
        (addrs[1], addrs[0])
    );
    let cap = readback(src);
    assert_eq!(readback(dst), cap);
    let [start_src, start_dst] = [src, dst].map(Connection::stats);

    let sent = Cell::new(RawCounts::default());
    submit(&ip, 1, cap, Some(&sent), async |frame| {
        src.send_datagram_wait(frame)
            .await
            .map_err(std::io::Error::other)
    })
    .await
    .unwrap();

    let mut table = fragments::Table::default();
    let mut received = RawCounts::default();
    let mut lengths = [0; 2];
    for i in 0..2 {
        let data = dst.read_datagram().await.unwrap();
        let (head, frag, _) = OverlayHeader::decode_packet(&data).unwrap();
        assert_eq!(
            (head.class, head.flow_id, head.sequence),
            (ip.class, ip.flow_id, 1)
        );
        let f = frag.unwrap();
        let idx = usize::from(f.index);
        assert_eq!((f.count, f.total_len), (2, FLOOR));
        let (offset, len, wire_len) = [(0, 1138, CAP), (1138, 62, 86)][idx];
        assert_eq!((f.offset, f.len, data.len()), (offset, len, wire_len));
        assert_eq!(lengths[idx], 0, "duplicate fragment index");
        lengths[idx] = data.len();
        received.frames_read += 1;
        let result = table.receive(pair.id(0), data, Instant::now()).unwrap();
        if i == 0 {
            assert!(result.is_none());
        } else {
            let (seq, body) = result.unwrap();
            assert_eq!(seq, 1);
            assert!(body == ip.payload, "reassembled packet mismatch");
            received.delivered(seq);
        }
    }
    assert!(table.empty() && received.complete());
    let sent = sent.into_inner();
    assert_eq!((sent.frames_accepted, sent.ip_submitted), (2, 1));
    assert_eq!((received.frames_read, received.ip_delivered), (2, 1));
    assert_eq!(
        src.stats().frame_tx.datagram - start_src.frame_tx.datagram,
        2
    );
    assert_eq!(
        dst.stats().frame_rx.datagram - start_dst.frame_rx.datagram,
        2
    );
    assert_eq!(readback(src), CAP);
    assert_eq!(readback(dst), CAP);
    bound.close();
}

#[tokio::test]
async fn authenticated_floor() {
    tokio::time::timeout(LIMIT, one_packet())
        .await
        .expect("floor check timed out");
}

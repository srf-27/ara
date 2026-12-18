//! Fixed-MTU C1 transport checks; no loss model, arm selection or throughput screen.
use super::{RawCounts, raw_cap, submit_raw, tcp};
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

fn packet(len: usize) -> IpPacket {
    let payload: Vec<_> = (0..len).map(|i| (i % 251) as u8).collect();
    let mut ip = Vec::new();
    PacketBuilder::ipv4([10, 0, 0, 1], [10, 0, 0, 2], 64)
        .tcp(40001, 443, 1, 4096)
        .write(&mut ip, &payload)
        .unwrap();
    assert_eq!(ip.len(), 40 + len);
    tcp::bypass(0, tcp::packet(ip.into())).unwrap()
}

fn readback(c: &Connection, expected_mtu: u16, reported: usize) {
    let mtu = c.stats().path.current_mtu;
    let cap = c.max_datagram_size();
    assert_eq!((mtu, cap), (expected_mtu, Some(reported)));
    assert_eq!(raw_cap(mtu, cap).unwrap(), CAP);
}

async fn one_packet(mtu: u16, reported: usize, expected_frames: u64) {
    let ip = packet(1160);
    let pair = quic::Pair::new();
    let eps = [0, 1].map(|i| {
        pair.configured_endpoint(i, mtu, |cfg| {
            cfg.min_mtu(mtu).mtu_discovery_config(None);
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
    readback(src, mtu, reported);
    readback(dst, mtu, reported);
    let [start_src, start_dst] = [src, dst].map(Connection::stats);

    let sent = Cell::new(RawCounts::default());
    submit_raw(&ip, 1, mtu, Some(reported), Some(&sent), async |frame| {
        src.send_datagram_wait(frame).await
    })
    .await
    .unwrap();

    let mut table = fragments::Table::default();
    let mut received = RawCounts::default();
    let mut lengths = [0; 2];
    for i in 0..expected_frames {
        let data = dst.read_datagram().await.unwrap();
        let (head, frag, _) = OverlayHeader::decode_packet(&data).unwrap();
        assert_eq!(
            (head.class, head.flow_id, head.sequence),
            (ip.class, ip.flow_id, 1)
        );
        if expected_frames == 1 {
            assert!(frag.is_none());
            assert_eq!(data.len(), usize::from(FLOOR) + OverlayHeader::LEN);
        } else {
            let f = frag.unwrap();
            let idx = usize::from(f.index);
            assert_eq!((f.count, f.total_len), (2, FLOOR));
            let (offset, len, wire_len) = [(0, 1138, CAP), (1138, 62, 86)][idx];
            assert_eq!((f.offset, f.len, data.len()), (offset, len, wire_len));
            assert_eq!(lengths[idx], 0, "duplicate fragment index");
            lengths[idx] = data.len();
        }
        received.frames_read += 1;
        let result = table.receive(pair.id(0), data, Instant::now()).unwrap();
        if i + 1 < expected_frames {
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
    assert_eq!(
        (sent.frames_accepted, sent.ip_submitted),
        (expected_frames, 1)
    );
    assert_eq!(
        (received.frames_read, received.ip_delivered),
        (expected_frames, 1)
    );
    assert_eq!(
        src.stats().frame_tx.datagram - start_src.frame_tx.datagram,
        expected_frames
    );
    assert_eq!(
        dst.stats().frame_rx.datagram - start_dst.frame_rx.datagram,
        expected_frames
    );
    readback(src, mtu, reported);
    readback(dst, mtu, reported);
    bound.close();
}

#[tokio::test]
async fn authenticated_floor() {
    tokio::time::timeout(LIMIT, one_packet(FLOOR, CAP, 2))
        .await
        .expect("floor check timed out");
}

#[tokio::test]
async fn authenticated_path_uses_one_datagram_when_it_fits() {
    tokio::time::timeout(LIMIT, one_packet(1280, 1242, 1))
        .await
        .expect("path MTU check timed out");
}

#[tokio::test]
async fn negotiated_peer_budget_is_independent_of_path_growth() {
    tokio::time::timeout(LIMIT, async {
        let pair = quic::Pair::new();
        let eps = [0, 1].map(|i| {
            pair.configured_endpoint(i, 1400, |cfg| {
                cfg.min_mtu(1400)
                    .mtu_discovery_config(None)
                    .datagram_receive_buffer_size(Some(128));
            })
        });
        let bound = pair
            .bind(&eps, eps[1].local_addr().unwrap(), 0, 1, [1, 1])
            .await;
        let [src, dst] = bound.sessions.each_ref().map(|s| s.connection());
        let mtu = src.stats().path.current_mtu;
        let cap = src.max_datagram_size().unwrap();
        assert_eq!(mtu, 1400);
        assert!((96..=128).contains(&cap));

        for (n, expected_frames) in [(20, 1), (160, 3), (1160, 0)] {
            let ip = packet(n);
            let sent = Cell::new(RawCounts::default());
            let mut table = fragments::Table::default();
            let mut delivered = None;
            let result = submit_raw(&ip, 1, mtu, Some(cap), Some(&sent), async |wire| {
                assert!(wire.len() <= cap);
                src.send_datagram_wait(wire).await?;
                let incoming = dst.read_datagram().await.unwrap();
                if let Some(packet) = table.receive(pair.id(0), incoming, Instant::now()).unwrap() {
                    assert!(delivered.replace(packet).is_none());
                }
                Ok(())
            })
            .await;
            if expected_frames == 0 {
                assert_eq!(result.unwrap_err().kind(), std::io::ErrorKind::InvalidInput);
            } else {
                result.unwrap();
            }
            assert_eq!(sent.get().frames_accepted, expected_frames);
            assert_eq!(delivered, (expected_frames != 0).then_some((1, ip.payload)));
            assert!(table.empty());
        }
        bound.close();
    })
    .await
    .expect("small peer budget check timed out");
}

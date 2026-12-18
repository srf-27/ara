//! Trusted controller provisions two exact endpoints and fresh directional keys via stdin.
#[path = "lab_netns.rs"]
mod lab_netns;

use ara_relay::{MAX_FRAME, Relay, VerifiedRoute};
use std::{
    io::{ErrorKind, Read, Write},
    net::{Ipv4Addr, SocketAddr, UdpSocket},
    num::NonZeroU32,
    time::{Duration, Instant},
};

#[test]
#[ignore = "only with the isolated S2-3B controller"]
fn paired() {
    lab_netns::check_namespaces();
    lab_netns::check(1);
    let socket = UdpSocket::bind((lab_netns::ip(1, 1), 0)).unwrap();
    socket
        .set_read_timeout(Some(Duration::from_millis(100)))
        .unwrap();
    println!("LIVE PORT {}", socket.local_addr().unwrap().port());
    std::io::stdout().flush().unwrap();
    let peers = [0, 1].map(|side| {
        let mut buf = [0; 6];
        std::io::stdin().read_exact(&mut buf).unwrap();
        let ip = Ipv4Addr::new(buf[0], buf[1], buf[2], buf[3]);
        let port = u16::from_be_bytes([buf[4], buf[5]]);
        assert_eq!(ip, lab_netns::ip(side, 1));
        assert!(port >= 1024);
        SocketAddr::from((ip, port))
    });
    let routes = (0..2)
        .map(|i| {
            let mut keys = [[0; 32]; 2];
            for key in &mut keys {
                std::io::stdin().read_exact(key).unwrap();
            }
            VerifiedRoute {
                source: peers[i],
                destination: peers[1 - i],
                incoming_handle: 2 * i as u64,
                outgoing_handle: 2 * i as u64 + 1,
                incoming_key: keys[0],
                outgoing_key: keys[1],
            }
        })
        .collect();
    let start = Instant::now();
    let mut relay = Relay::new(routes, NonZeroU32::new(1_000_000).unwrap(), start).unwrap();
    // Open each return path without forwarding unauthenticated input.
    for peer in peers {
        socket.send_to(b"ara-lab", peer).unwrap();
    }
    let stop = std::thread::spawn(|| {
        let mut end = [0];
        std::io::stdin().read_exact(&mut end).unwrap();
        assert_eq!(end, [1]);
    });
    let mut buf = [0; MAX_FRAME + 1];
    let mut passed = [0u64; 2];
    let mut rejected = 0;
    while !stop.is_finished() {
        assert!(start.elapsed() < Duration::from_secs(40));
        match socket.recv_from(&mut buf) {
            Ok((n, from)) => match relay.forward(from, &mut buf[..n], Instant::now()) {
                Ok(to) => {
                    let i = usize::from(from == peers[1]);
                    assert_eq!((from, to), (peers[i], peers[1 - i]));
                    assert_eq!(socket.send_to(&buf[..n], to).unwrap(), n);
                    passed[i] += 1;
                }
                Err(_) => rejected += 1,
            },
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {}
            Err(e) => panic!("{e}"),
        }
    }
    stop.join().unwrap();
    println!("LIVE HOP {} {} {rejected}", passed[0], passed[1]);
    assert!(passed.iter().all(|&n| n > 0));
}

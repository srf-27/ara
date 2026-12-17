use ara_identity::{ReplayWindow, sign_relay};
use ara_proto::RelayHeader;
use std::{
    io::{BufRead, BufReader, Write},
    net::{SocketAddr, UdpSocket},
    process::{Child, Command, Stdio},
    time::Duration,
};

struct Process(Child);
impl Drop for Process {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[test]
fn forwards_authenticated_payload_and_drops_replay() {
    let src = UdpSocket::bind("127.0.0.1:0").unwrap();
    let dst = UdpSocket::bind("127.0.0.1:0").unwrap();
    dst.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    let mut process = Process(
        Command::new(env!("CARGO_BIN_EXE_ara-relayd"))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    writeln!(
        process.0.stdin.take().unwrap(),
        "{} {} 1 {} 2 {}",
        src.local_addr().unwrap(),
        dst.local_addr().unwrap(),
        "01".repeat(32),
        "02".repeat(32)
    )
    .unwrap();
    let mut address = String::new();
    BufReader::new(process.0.stdout.take().unwrap())
        .read_line(&mut address)
        .unwrap();
    let relay: SocketAddr = address.trim().parse().unwrap();
    let payload = b"three sockets";
    let header = sign_relay(&[1; 32], 1, 7, payload);
    let frame = [header.encode().as_slice(), payload].concat();
    src.send_to(&frame, relay).unwrap();

    let mut out = [0; 1500];
    let (n, from) = dst.recv_from(&mut out).unwrap();
    assert_eq!(from, relay);
    let response = RelayHeader::decode(&out[..RelayHeader::LEN]).unwrap();
    assert_eq!(&out[RelayHeader::LEN..n], payload);
    ReplayWindow::new(2, [2; 32])
        .verify(&response, payload)
        .unwrap();

    // Use a fresh counter so rejecting this datagram actually exercises the MAC.
    let fresh = [
        sign_relay(&[1; 32], 1, 8, payload).encode().as_slice(),
        payload,
    ]
    .concat();
    let mut tampered = fresh.clone();
    *tampered.last_mut().unwrap() ^= 1;
    src.send_to(&tampered, relay).unwrap();
    src.send_to(&frame, relay).unwrap();
    let wrong_source = UdpSocket::bind("127.0.0.1:0").unwrap();
    wrong_source.send_to(&fresh, relay).unwrap();
    dst.set_read_timeout(Some(Duration::from_millis(250)))
        .unwrap();
    let err = dst.recv_from(&mut out).unwrap_err();
    assert!(matches!(
        err.kind(),
        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
    ));

    dst.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    src.send_to(&fresh, relay).unwrap();
    let (n, from) = dst.recv_from(&mut out).unwrap();
    assert_eq!(from, relay);
    let header = RelayHeader::decode(&out[..RelayHeader::LEN]).unwrap();
    assert_eq!(header.counter, 1);
    assert_eq!(&out[RelayHeader::LEN..n], payload);
    ReplayWindow::new(2, [2; 32])
        .verify(&header, payload)
        .unwrap();
}

#[test]
fn rejects_route_family_mismatch_before_readiness() {
    for (source, destination) in [
        ("[::1]:31021", "127.0.0.1:31022"),
        ("127.0.0.1:31021", "[::1]:31022"),
    ] {
        let mut process = Process(
            Command::new(env!("CARGO_BIN_EXE_ara-relayd"))
                .args(["--bind", "127.0.0.1:0"])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .spawn()
                .unwrap(),
        );
        writeln!(
            process.0.stdin.take().unwrap(),
            "{source} {destination} 1 {} 2 {}",
            "01".repeat(32),
            "02".repeat(32),
        )
        .unwrap();
        let mut ready = String::new();
        let n = BufReader::new(process.0.stdout.take().unwrap())
            .read_line(&mut ready)
            .unwrap();
        assert_eq!(n, 0, "invalid route advertised readiness: {ready}");
        assert!(!process.0.wait().unwrap().success());
    }
}

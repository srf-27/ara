use std::{
    io::{BufRead, BufReader, Read, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    process::{Child, Command, Stdio},
    thread,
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
fn standalone_tcp_bridge_process_relays_opaque_bytes() {
    let upstream = TcpListener::bind("127.0.0.1:0").unwrap();
    let upstream_addr = upstream.local_addr().unwrap();
    let echo_thread = thread::spawn(move || {
        let (mut stream, _) = upstream.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let mut buf = [0u8; 64];
        let n = stream.read(&mut buf).unwrap();
        stream.write_all(&buf[..n]).unwrap();
    });

    let mut process = Process(
        Command::new(env!("CARGO_BIN_EXE_ara-tcp-bridge"))
            .args([
                "--bind",
                "127.0.0.1:0",
                "--upstream",
                &upstream_addr.to_string(),
                "--buffer-bytes",
                "16384",
                "--write-timeout-secs",
                "2",
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );

    let mut addr_line = String::new();
    BufReader::new(process.0.stdout.take().unwrap())
        .read_line(&mut addr_line)
        .unwrap();
    let bridge_addr: SocketAddr = addr_line.trim().parse().unwrap();

    let mut client = TcpStream::connect(bridge_addr).unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    let msg = b"ara-tcp-443-bridge-smoke";
    client.write_all(msg).unwrap();
    let mut reply = vec![0u8; msg.len()];
    client.read_exact(&mut reply).unwrap();
    assert_eq!(reply.as_slice(), msg);
    drop(client);

    echo_thread.join().unwrap();
}

#[test]
fn standalone_tcp_bridge_rejects_out_of_range_buffer_size() {
    let mut process = Process(
        Command::new(env!("CARGO_BIN_EXE_ara-tcp-bridge"))
            .args([
                "--bind",
                "127.0.0.1:0",
                "--upstream",
                "127.0.0.1:4443",
                "--buffer-bytes",
                "4096",
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let mut line = String::new();
    let n = BufReader::new(process.0.stdout.take().unwrap())
        .read_line(&mut line)
        .unwrap();
    assert_eq!(n, 0, "invalid config must not advertise readiness");
    assert!(!process.0.wait().unwrap().success());
}

#[test]
fn standalone_paired_tcp_bridge_process_relays_and_isolates_restart() {
    use ara_relay::tcp_bridge::{BridgeTicket, PairRole, TicketKind};
    use std::time::{SystemTime, UNIX_EPOCH};

    let secret = [0x61; 32];
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let key_path = std::env::temp_dir().join(format!(
        "ara-tcp-bridge-paired-{}-{nanos}.key",
        std::process::id()
    ));
    let hex: String = secret.iter().map(|b| format!("{b:02x}")).collect();
    std::fs::write(&key_path, hex).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }

    let spawn = || {
        let mut child = Command::new(env!("CARGO_BIN_EXE_ara-tcp-bridge"))
            .args([
                "--paired",
                "--bind",
                "127.0.0.1:0",
                "--ticket-key-file",
                key_path.to_str().unwrap(),
                "--write-timeout-secs",
                "2",
                "--connect-timeout-secs",
                "2",
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let mut reader = BufReader::new(child.stdout.take().unwrap());
        let mut l1 = String::new();
        let mut l2 = String::new();
        reader.read_line(&mut l1).unwrap();
        reader.read_line(&mut l2).unwrap();
        let addr: SocketAddr = l1.trim().strip_prefix("addr=").unwrap().parse().unwrap();
        let boot_id: u64 = l2.trim().strip_prefix("boot_id=").unwrap().parse().unwrap();
        (Process(child), addr, boot_id)
    };

    let (p1, addr1, boot1) = spawn();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let ta = BridgeTicket::sign(
        &secret,
        boot1,
        TicketKind::BridgeTr,
        PairRole::SideA,
        [0xab; 16],
        now + 30,
    )
    .unwrap();
    let tb = BridgeTicket::sign(
        &secret,
        boot1,
        TicketKind::BridgeTr,
        PairRole::SideB,
        [0xab; 16],
        now + 30,
    )
    .unwrap();
    let mut a = TcpStream::connect(addr1).unwrap();
    let mut b = TcpStream::connect(addr1).unwrap();
    a.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    b.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    a.write_all(&ta.encode()).unwrap();
    b.write_all(&tb.encode()).unwrap();
    let mut ack = [0u8; 1];
    a.read_exact(&mut ack).unwrap();
    b.read_exact(&mut ack).unwrap();
    assert_eq!(ack[0], 0);
    a.write_all(b"paired-ok").unwrap();
    let mut got = [0u8; 9];
    b.read_exact(&mut got).unwrap();
    assert_eq!(&got, b"paired-ok");
    drop((a, b, p1));

    // Restart produces a new boot_id and rejects the old ticket.
    let (p2, addr2, boot2) = spawn();
    assert_ne!(boot1, boot2);
    let mut stale = TcpStream::connect(addr2).unwrap();
    stale
        .set_read_timeout(Some(Duration::from_millis(400)))
        .unwrap();
    stale.write_all(&ta.encode()).unwrap();
    let mut byte = [0u8; 1];
    assert!(matches!(stale.read(&mut byte), Ok(0) | Err(_)));

    drop(p2);
    let _ = std::fs::remove_file(key_path);
}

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

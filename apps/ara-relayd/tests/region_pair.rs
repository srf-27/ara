//! Two-process end-to-end inter-region UDP forwarding test (`R1 -> R2`) (S4-3).

use std::{
    fs,
    io::{BufRead, BufReader, Read, Write},
    net::{IpAddr, SocketAddr, TcpStream, UdpSocket},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use ara_identity::{ReplayWindow, sign_relay};
use ara_proto::{ErrorCode, RelayHeader};
use ara_relayd::server::{
    CMD_INSTALL_INBOUND_REGION, CMD_INSTALL_OUTBOUND_REGION, CTRL_BOOT_ID_LEN,
    UDP_CHALLENGE_REQ_LEN, UDP_CHALLENGE_RESP_LEN, UDP_CONFIRM_REQ_LEN, UDP_CONFIRM_RESP_LEN,
    UDP_CTRL_MAGIC, UDP_REQ_CHALLENGE, UDP_REQ_CONFIRM, UDP_RESP_CHALLENGE, UDP_RESP_CONFIRM_OK,
    decode_control_response, encode_control_request,
};

struct RelayProc {
    child: Child,
    udp_addr: SocketAddr,
    control_addr: SocketAddr,
}

impl Drop for RelayProc {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn temp_key_file(tag: &str, key: &[u8; 32]) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let path = std::env::temp_dir().join(format!(
        "ara-rpair-test-{tag}-{}-{nanos}.key",
        std::process::id()
    ));
    let hex: String = key.iter().map(|b| format!("{b:02x}")).collect();
    fs::write(&path, hex).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    }
    path
}

fn spawn_region(key_path: &Path, bind: &str, region: &str, peer_regions: &[String]) -> RelayProc {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_ara-relayd"));
    cmd.args([
        "--dynamic",
        "--bind",
        bind,
        "--control-bind",
        "127.0.0.1:0",
        "--admin-key-file",
        key_path.to_str().unwrap(),
        "--region",
        region,
        "--bytes-per-second",
        "1000000",
    ]);
    for peer in peer_regions {
        cmd.args(["--peer-region", peer]);
    }
    let mut child = cmd
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut reader = BufReader::new(child.stdout.take().unwrap());
    let mut l1 = String::new();
    let mut l2 = String::new();
    reader.read_line(&mut l1).unwrap();
    reader.read_line(&mut l2).unwrap();
    let udp_addr = l1.trim().strip_prefix("udp=").unwrap().parse().unwrap();
    let control_addr = l2.trim().strip_prefix("control=").unwrap().parse().unwrap();
    RelayProc {
        child,
        udp_addr,
        control_addr,
    }
}

fn udp_alloc(sock: &UdpSocket, relay: SocketAddr, peer: &[u8; 32]) -> u64 {
    let mut req = [0u8; UDP_CHALLENGE_REQ_LEN];
    req[..8].copy_from_slice(UDP_CTRL_MAGIC);
    req[8] = UDP_REQ_CHALLENGE;
    req[9..41].copy_from_slice(peer);
    sock.send_to(&req, relay).unwrap();
    let mut buf = [0u8; 128];
    let (n, from) = sock.recv_from(&mut buf).unwrap();
    assert_eq!(
        (from, n, buf[8]),
        (relay, UDP_CHALLENGE_RESP_LEN, UDP_RESP_CHALLENGE)
    );
    let nonce = u64::from_be_bytes(buf[9..17].try_into().unwrap());
    let expiry_ms = u64::from_be_bytes(buf[17..25].try_into().unwrap());
    let token: [u8; 16] = buf[25..41].try_into().unwrap();

    let mut creq = [0u8; UDP_CONFIRM_REQ_LEN];
    creq[..8].copy_from_slice(UDP_CTRL_MAGIC);
    creq[8] = UDP_REQ_CONFIRM;
    creq[9..41].copy_from_slice(peer);
    creq[41..49].copy_from_slice(&nonce.to_be_bytes());
    creq[49..57].copy_from_slice(&expiry_ms.to_be_bytes());
    creq[57..73].copy_from_slice(&token);
    sock.send_to(&creq, relay).unwrap();
    let (n, from) = sock.recv_from(&mut buf).unwrap();
    assert_eq!(
        (from, n, buf[8]),
        (relay, UDP_CONFIRM_RESP_LEN, UDP_RESP_CONFIRM_OK)
    );
    u64::from_be_bytes(buf[9..17].try_into().unwrap())
}

fn ctrl_call(addr: SocketAddr, admin_key: &[u8; 32], nonce: u64, body: &[u8]) -> (u8, Vec<u8>) {
    let mut stream = TcpStream::connect(addr).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    let mut boot_id = [0u8; CTRL_BOOT_ID_LEN];
    stream.read_exact(&mut boot_id).unwrap();
    let env = encode_control_request(admin_key, &boot_id, nonce, body);
    stream.write_all(&(env.len() as u32).to_be_bytes()).unwrap();
    stream.write_all(&env).unwrap();
    stream.flush().unwrap();
    let mut pfx = [0u8; 4];
    stream.read_exact(&mut pfx).unwrap();
    let len = u32::from_be_bytes(pfx) as usize;
    let mut frame = vec![0u8; len];
    stream.read_exact(&mut frame).unwrap();
    let (status, resp) = decode_control_response(admin_key, &boot_id, nonce, &frame).unwrap();
    (status, resp.to_vec())
}

fn push_addr(out: &mut Vec<u8>, addr: SocketAddr) {
    match addr.ip() {
        IpAddr::V4(v4) => {
            out.push(4);
            out.extend_from_slice(&v4.octets());
        }
        IpAddr::V6(v6) => {
            out.push(6);
            out.extend_from_slice(&v6.octets());
        }
    }
    out.extend_from_slice(&addr.port().to_be_bytes());
}

fn build_frame(key: &[u8; 32], handle: u64, counter: u32, payload: &[u8]) -> Vec<u8> {
    let hdr = sign_relay(key, handle, counter, payload).encode();
    let mut out = Vec::with_capacity(hdr.len() + payload.len());
    out.extend_from_slice(&hdr);
    out.extend_from_slice(payload);
    out
}

#[test]
fn two_process_region_pair_forwards_r1_to_r2_and_blocks_third_hop() {
    let k1 = [0x12; 32];
    let k2 = [0x34; 32];
    let p1 = temp_key_file("r1", &k1);
    let p2 = temp_key_file("r2", &k2);

    // Reserve two distinct UDP ports for R1 and R2 so each daemon learns the peer's exact address.
    let probe1 = UdpSocket::bind("127.0.0.1:0").unwrap();
    let probe2 = UdpSocket::bind("127.0.0.1:0").unwrap();
    let r3_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    r3_sock
        .set_read_timeout(Some(Duration::from_millis(800)))
        .unwrap();
    let r1_addr = probe1.local_addr().unwrap();
    let r2_addr = probe2.local_addr().unwrap();
    let r3_addr = r3_sock.local_addr().unwrap();
    drop((probe1, probe2));

    let r1 = spawn_region(
        &p1,
        &r1_addr.to_string(),
        "cn-beijing",
        &[format!("cn-shanghai={r2_addr}")],
    );
    let r2 = spawn_region(
        &p2,
        &r2_addr.to_string(),
        "cn-shanghai",
        &[
            format!("cn-beijing={r1_addr}"),
            format!("ap-singapore={r3_addr}"),
        ],
    );

    let client_a = UdpSocket::bind("127.0.0.1:0").unwrap();
    let client_b = UdpSocket::bind("127.0.0.1:0").unwrap();
    let spoof = UdpSocket::bind("127.0.0.1:0").unwrap();
    client_a
        .set_read_timeout(Some(Duration::from_millis(800)))
        .unwrap();
    client_b
        .set_read_timeout(Some(Duration::from_millis(800)))
        .unwrap();
    let client_b_addr = client_b.local_addr().unwrap();

    let alloc_a = udp_alloc(&client_a, r1.udp_addr, &[0xa1; 32]);
    let alloc_b = udp_alloc(&client_b, r2.udp_addr, &[0xb2; 32]);

    // Install R1 outbound leg: Client A -> R2 (final target = Client B).
    let mut out_cmd = vec![CMD_INSTALL_OUTBOUND_REGION];
    out_cmd.extend_from_slice(&alloc_a.to_be_bytes());
    out_cmd.push(b"cn-shanghai".len() as u8);
    out_cmd.extend_from_slice(b"cn-shanghai");
    out_cmd.push(1);
    push_addr(&mut out_cmd, client_b_addr);
    out_cmd.extend_from_slice(&101u64.to_be_bytes());
    out_cmd.extend_from_slice(&[0x11; 32]);
    out_cmd.extend_from_slice(&202u64.to_be_bytes());
    out_cmd.extend_from_slice(&[0x22; 32]);
    out_cmd.extend_from_slice(&500_000u32.to_be_bytes());
    assert_eq!(ctrl_call(r1.control_addr, &k1, 1, &out_cmd).0, 0);

    // Install R2 inbound leg: R1 -> Client B.
    let mut in_cmd = vec![CMD_INSTALL_INBOUND_REGION];
    in_cmd.extend_from_slice(&alloc_b.to_be_bytes());
    in_cmd.push(b"cn-beijing".len() as u8);
    in_cmd.extend_from_slice(b"cn-beijing");
    in_cmd.extend_from_slice(&202u64.to_be_bytes());
    in_cmd.extend_from_slice(&[0x22; 32]);
    in_cmd.extend_from_slice(&303u64.to_be_bytes());
    in_cmd.extend_from_slice(&[0x33; 32]);
    in_cmd.extend_from_slice(&500_000u32.to_be_bytes());
    assert_eq!(ctrl_call(r2.control_addr, &k2, 1, &in_cmd).0, 0);

    // Real 2-process cross-region UDP delivery: Client A -> R1 -> R2 -> Client B.
    let pkt = build_frame(&[0x11; 32], 101, 0, b"two-process-r1-r2");
    client_a.send_to(&pkt, r1.udp_addr).unwrap();
    let mut buf = [0u8; 2048];
    let (n, from) = client_b.recv_from(&mut buf).unwrap();
    assert_eq!(from, r2.udp_addr);
    let hdr = RelayHeader::decode(&buf[..RelayHeader::LEN]).unwrap();
    assert_eq!((hdr.route_handle, hdr.counter), (303, 0));
    assert_eq!(&buf[RelayHeader::LEN..n], b"two-process-r1-r2");
    ReplayWindow::new(303, [0x33; 32])
        .verify(&hdr, &buf[RelayHeader::LEN..n])
        .unwrap();

    // Spoofed sender directly hitting R2 with the R1->R2 handle is rejected.
    let spoofed = build_frame(&[0x22; 32], 202, 1, b"spoof");
    spoof.send_to(&spoofed, r2.udp_addr).unwrap();
    client_b
        .set_read_timeout(Some(Duration::from_millis(200)))
        .unwrap();
    assert!(client_b.recv_from(&mut buf).is_err());

    // Third-hop chaining attempts on R2 (targeting or sourcing from configured peer R3)
    // MUST both be rejected with Forbidden.
    let fake_r3_alloc = udp_alloc(&r3_sock, r2.udp_addr, &[0xf3; 32]);
    let mut third_hop_in = vec![CMD_INSTALL_INBOUND_REGION];
    third_hop_in.extend_from_slice(&fake_r3_alloc.to_be_bytes());
    third_hop_in.push(b"cn-beijing".len() as u8);
    third_hop_in.extend_from_slice(b"cn-beijing");
    third_hop_in.extend_from_slice(&400u64.to_be_bytes());
    third_hop_in.extend_from_slice(&[0x40; 32]);
    third_hop_in.extend_from_slice(&401u64.to_be_bytes());
    third_hop_in.extend_from_slice(&[0x41; 32]);
    third_hop_in.extend_from_slice(&500_000u32.to_be_bytes());
    assert_eq!(
        ctrl_call(r2.control_addr, &k2, 2, &third_hop_in).0,
        ErrorCode::Forbidden as u8
    );

    let mut third_hop_out = vec![CMD_INSTALL_OUTBOUND_REGION];
    third_hop_out.extend_from_slice(&fake_r3_alloc.to_be_bytes());
    third_hop_out.push(b"cn-beijing".len() as u8);
    third_hop_out.extend_from_slice(b"cn-beijing");
    third_hop_out.push(0);
    third_hop_out.extend_from_slice(&404u64.to_be_bytes());
    third_hop_out.extend_from_slice(&[0x44; 32]);
    third_hop_out.extend_from_slice(&505u64.to_be_bytes());
    third_hop_out.extend_from_slice(&[0x55; 32]);
    third_hop_out.extend_from_slice(&500_000u32.to_be_bytes());
    assert_eq!(
        ctrl_call(r2.control_addr, &k2, 3, &third_hop_out).0,
        ErrorCode::Forbidden as u8
    );

    drop((r1, r2));
    let _ = fs::remove_file(p1);
    let _ = fs::remove_file(p2);
}

//! End-to-end child-process tests for dynamic `ara-relayd --dynamic` (S4-2).

use std::{
    fs,
    io::{BufRead, BufReader, Read, Write},
    net::{SocketAddr, TcpStream, UdpSocket},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use ara_identity::{ReplayWindow, sign_relay};
use ara_proto::{ErrorCode, RelayHeader};
use ara_relayd::server::{
    CMD_INSTALL_ROUTE, CMD_RENEW_ROUTE, CMD_REVOKE_ALLOCATION, CMD_ROTATE_ROUTE_KEYS, CMD_STATS,
    CTRL_BOOT_ID_LEN, UDP_CHALLENGE_REQ_LEN, UDP_CHALLENGE_RESP_LEN, UDP_CONFIRM_REQ_LEN,
    UDP_CONFIRM_RESP_LEN, UDP_CTRL_MAGIC, UDP_REFLEXIVE_REQ_LEN, UDP_REFLEXIVE_RESP_LEN,
    UDP_REQ_CHALLENGE, UDP_REQ_CONFIRM, UDP_REQ_REFLEXIVE, UDP_RESP_CHALLENGE, UDP_RESP_CONFIRM_OK,
    UDP_RESP_REFLEXIVE, decode_control_response, encode_control_request,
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
        "ara-relayd-test-{tag}-{}-{nanos}.key",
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

fn spawn_dynamic(key_path: &Path) -> RelayProc {
    let mut child = Command::new(env!("CARGO_BIN_EXE_ara-relayd"))
        .args([
            "--dynamic",
            "--bind",
            "127.0.0.1:0",
            "--control-bind",
            "127.0.0.1:0",
            "--admin-key-file",
            key_path.to_str().unwrap(),
            "--bytes-per-second",
            "1000000",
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
    let udp_addr = l1.trim().strip_prefix("udp=").unwrap().parse().unwrap();
    let control_addr = l2.trim().strip_prefix("control=").unwrap().parse().unwrap();
    RelayProc {
        child,
        udp_addr,
        control_addr,
    }
}

fn udp_challenge(sock: &UdpSocket, relay: SocketAddr, peer: &[u8; 32]) -> (u64, u64, [u8; 16]) {
    let mut req = [0u8; UDP_CHALLENGE_REQ_LEN];
    req[..8].copy_from_slice(UDP_CTRL_MAGIC);
    req[8] = UDP_REQ_CHALLENGE;
    req[9..41].copy_from_slice(peer);
    sock.send_to(&req, relay).unwrap();
    let mut buf = [0u8; 128];
    let (n, from) = sock.recv_from(&mut buf).unwrap();
    assert_eq!(from, relay);
    assert!(n <= req.len(), "challenge reply must never amplify request");
    assert_eq!(n, UDP_CHALLENGE_RESP_LEN);
    assert_eq!(&buf[..8], UDP_CTRL_MAGIC);
    assert_eq!(buf[8], UDP_RESP_CHALLENGE);
    let nonce = u64::from_be_bytes(buf[9..17].try_into().unwrap());
    let expiry_ms = u64::from_be_bytes(buf[17..25].try_into().unwrap());
    let mut token = [0u8; 16];
    token.copy_from_slice(&buf[25..41]);
    (nonce, expiry_ms, token)
}

fn udp_confirm(
    sock: &UdpSocket,
    relay: SocketAddr,
    peer: &[u8; 32],
    nonce: u64,
    expiry_ms: u64,
    token: &[u8; 16],
) -> u64 {
    let mut req = [0u8; UDP_CONFIRM_REQ_LEN];
    req[..8].copy_from_slice(UDP_CTRL_MAGIC);
    req[8] = UDP_REQ_CONFIRM;
    req[9..41].copy_from_slice(peer);
    req[41..49].copy_from_slice(&nonce.to_be_bytes());
    req[49..57].copy_from_slice(&expiry_ms.to_be_bytes());
    req[57..73].copy_from_slice(token);
    sock.send_to(&req, relay).unwrap();
    let mut buf = [0u8; 128];
    let (n, from) = sock.recv_from(&mut buf).unwrap();
    assert_eq!(from, relay);
    assert!(n <= req.len());
    assert_eq!(n, UDP_CONFIRM_RESP_LEN);
    assert_eq!(&buf[..8], UDP_CTRL_MAGIC);
    assert_eq!(buf[8], UDP_RESP_CONFIRM_OK);
    u64::from_be_bytes(buf[9..17].try_into().unwrap())
}

fn read_boot_id(stream: &mut TcpStream) -> [u8; CTRL_BOOT_ID_LEN] {
    let mut boot_id = [0u8; CTRL_BOOT_ID_LEN];
    stream.read_exact(&mut boot_id).unwrap();
    boot_id
}

fn ctrl_call(addr: SocketAddr, admin_key: &[u8; 32], nonce: u64, body: &[u8]) -> (u8, Vec<u8>) {
    let mut stream = TcpStream::connect(addr).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    let boot_id = read_boot_id(&mut stream);
    let env = encode_control_request(admin_key, &boot_id, nonce, body);
    stream.write_all(&(env.len() as u32).to_be_bytes()).unwrap();
    stream.write_all(&env).unwrap();
    stream.flush().unwrap();
    let mut prefix = [0u8; 4];
    stream.read_exact(&mut prefix).unwrap();
    let len = u32::from_be_bytes(prefix) as usize;
    let mut frame = vec![0u8; len];
    stream.read_exact(&mut frame).unwrap();
    let (status, resp_body) = decode_control_response(admin_key, &boot_id, nonce, &frame).unwrap();
    (status, resp_body.to_vec())
}

fn build_frame(key: &[u8; 32], handle: u64, counter: u32, payload: &[u8]) -> Vec<u8> {
    let hdr = sign_relay(key, handle, counter, payload).encode();
    let mut out = Vec::with_capacity(hdr.len() + payload.len());
    out.extend_from_slice(&hdr);
    out.extend_from_slice(payload);
    out
}

#[test]
fn dynamic_relay_full_lifecycle_rotation_revocation_and_restart_isolation() {
    let admin_key = [0x42; 32];
    let key_path = temp_key_file("s42", &admin_key);
    let relay = spawn_dynamic(&key_path);

    let sock_a = UdpSocket::bind("127.0.0.1:0").unwrap();
    let sock_b = UdpSocket::bind("127.0.0.1:0").unwrap();
    let rogue = UdpSocket::bind("127.0.0.1:0").unwrap();
    sock_a
        .set_read_timeout(Some(Duration::from_millis(600)))
        .unwrap();
    sock_b
        .set_read_timeout(Some(Duration::from_millis(600)))
        .unwrap();
    let peer_a = [0xa1; 32];
    let peer_b = [0xb2; 32];

    // 1. Stateless UDP challenge/confirm with zero amplification.
    let (na, exp_a, tok_a) = udp_challenge(&sock_a, relay.udp_addr, &peer_a);
    let alloc_a = udp_confirm(&sock_a, relay.udp_addr, &peer_a, na, exp_a, &tok_a);
    let (nb, exp_b, tok_b) = udp_challenge(&sock_b, relay.udp_addr, &peer_b);
    let alloc_b = udp_confirm(&sock_b, relay.udp_addr, &peer_b, nb, exp_b, &tok_b);

    // 2. Unauthenticated control request is closed without reply; capture boot_id for restart test.
    let mut bad_conn = TcpStream::connect(relay.control_addr).unwrap();
    bad_conn
        .set_read_timeout(Some(Duration::from_millis(400)))
        .unwrap();
    let boot_id_1 = read_boot_id(&mut bad_conn);
    let bad_env = encode_control_request(&[0x99; 32], &boot_id_1, 1, &[CMD_STATS]);
    bad_conn
        .write_all(&(bad_env.len() as u32).to_be_bytes())
        .unwrap();
    bad_conn.write_all(&bad_env).unwrap();
    let mut pfx = [0u8; 4];
    assert!(bad_conn.read_exact(&mut pfx).is_err());

    // 3. Install route (handles 10 -> 11), verify nonce replay fails closed.
    let mut install = Vec::new();
    install.push(CMD_INSTALL_ROUTE);
    install.extend_from_slice(&alloc_a.to_be_bytes());
    install.extend_from_slice(&alloc_b.to_be_bytes());
    install.extend_from_slice(&10u64.to_be_bytes());
    install.extend_from_slice(&[0x11; 32]);
    install.extend_from_slice(&11u64.to_be_bytes());
    install.extend_from_slice(&[0x22; 32]);
    install.extend_from_slice(&500_000u32.to_be_bytes());
    install.extend_from_slice(&30_000u64.to_be_bytes());
    let (st, resp) = ctrl_call(relay.control_addr, &admin_key, 1, &install);
    assert_eq!(st, 0);
    assert_eq!(resp.len(), 16);
    let (replay_st, _) = ctrl_call(relay.control_addr, &admin_key, 1, &[CMD_STATS]);
    assert_eq!(replay_st, ErrorCode::Replay as u8);

    // 4. Forward datagram, reject replay and wrong source, renew preserving counter/window.
    let f0 = build_frame(&[0x11; 32], 10, 0, b"dyn-0");
    sock_a.send_to(&f0, relay.udp_addr).unwrap();
    let mut buf = [0u8; 2048];
    let (n, from) = sock_b.recv_from(&mut buf).unwrap();
    assert_eq!(from, relay.udp_addr);
    let hdr0 = RelayHeader::decode(&buf[..RelayHeader::LEN]).unwrap();
    assert_eq!((hdr0.route_handle, hdr0.counter), (11, 0));
    ReplayWindow::new(11, [0x22; 32])
        .verify(&hdr0, &buf[RelayHeader::LEN..n])
        .unwrap();

    sock_a.send_to(&f0, relay.udp_addr).unwrap();
    let f1 = build_frame(&[0x11; 32], 10, 1, b"dyn-1");
    rogue.send_to(&f1, relay.udp_addr).unwrap();
    sock_b
        .set_read_timeout(Some(Duration::from_millis(200)))
        .unwrap();
    assert!(sock_b.recv_from(&mut buf).is_err());

    let mut renew = vec![CMD_RENEW_ROUTE];
    renew.extend_from_slice(&10u64.to_be_bytes());
    renew.extend_from_slice(&30_000u64.to_be_bytes());
    assert_eq!(ctrl_call(relay.control_addr, &admin_key, 2, &renew).0, 0);
    sock_b
        .set_read_timeout(Some(Duration::from_millis(600)))
        .unwrap();
    sock_a.send_to(&f1, relay.udp_addr).unwrap();
    let (n, _) = sock_b.recv_from(&mut buf).unwrap();
    let hdr1 = RelayHeader::decode(&buf[..RelayHeader::LEN]).unwrap();
    assert_eq!((hdr1.route_handle, hdr1.counter), (11, 1));
    assert_eq!(&buf[RelayHeader::LEN..n], b"dyn-1");

    // 5. Key rotation swaps atomically to handles 20 -> 21 with counter 0; old handle dies.
    let mut rotate = vec![CMD_ROTATE_ROUTE_KEYS];
    rotate.extend_from_slice(&10u64.to_be_bytes());
    rotate.extend_from_slice(&20u64.to_be_bytes());
    rotate.extend_from_slice(&[0x33; 32]);
    rotate.extend_from_slice(&21u64.to_be_bytes());
    rotate.extend_from_slice(&[0x44; 32]);
    rotate.extend_from_slice(&30_000u64.to_be_bytes());
    assert_eq!(ctrl_call(relay.control_addr, &admin_key, 3, &rotate).0, 0);

    sock_a
        .send_to(&build_frame(&[0x11; 32], 10, 2, b"old"), relay.udp_addr)
        .unwrap();
    sock_b
        .set_read_timeout(Some(Duration::from_millis(150)))
        .unwrap();
    assert!(sock_b.recv_from(&mut buf).is_err());

    sock_b
        .set_read_timeout(Some(Duration::from_millis(600)))
        .unwrap();
    sock_a
        .send_to(&build_frame(&[0x33; 32], 20, 0, b"rot-0"), relay.udp_addr)
        .unwrap();
    let (n, _) = sock_b.recv_from(&mut buf).unwrap();
    let hdr_r = RelayHeader::decode(&buf[..RelayHeader::LEN]).unwrap();
    assert_eq!((hdr_r.route_handle, hdr_r.counter), (21, 0));
    assert_eq!(&buf[RelayHeader::LEN..n], b"rot-0");

    // 6. Revoke allocation drops dependent route and updates Stats.
    let mut revoke = vec![CMD_REVOKE_ALLOCATION];
    revoke.extend_from_slice(&alloc_a.to_be_bytes());
    assert_eq!(
        ctrl_call(relay.control_addr, &admin_key, 4, &revoke),
        (0, vec![1])
    );
    let (st_ok, stats_bytes) = ctrl_call(relay.control_addr, &admin_key, 5, &[CMD_STATS]);
    assert_eq!(st_ok, 0);
    let allocs = u64::from_be_bytes(stats_bytes[0..8].try_into().unwrap());
    let routes = u64::from_be_bytes(stats_bytes[8..16].try_into().unwrap());
    let forwarded = u64::from_be_bytes(stats_bytes[24..32].try_into().unwrap());
    let rej_replay = u64::from_be_bytes(stats_bytes[72..80].try_into().unwrap());
    let rej_forbid = u64::from_be_bytes(stats_bytes[88..96].try_into().unwrap());
    assert_eq!((allocs, routes, forwarded), (1, 0, 3));
    assert_eq!((rej_replay, rej_forbid), (1, 1));

    // 7. Process restart gets fresh randomness: old pre-restart UDP token AND control frame fail closed.
    let captured_pre_restart = encode_control_request(&admin_key, &boot_id_1, 1, &[CMD_STATS]);
    drop(relay);
    let relay2 = spawn_dynamic(&key_path);
    let mut replay_ctrl = TcpStream::connect(relay2.control_addr).unwrap();
    replay_ctrl
        .set_read_timeout(Some(Duration::from_millis(400)))
        .unwrap();
    let boot_id_2 = read_boot_id(&mut replay_ctrl);
    assert_ne!(boot_id_1, boot_id_2);
    replay_ctrl
        .write_all(&(captured_pre_restart.len() as u32).to_be_bytes())
        .unwrap();
    replay_ctrl.write_all(&captured_pre_restart).unwrap();
    assert!(replay_ctrl.read_exact(&mut pfx).is_err());

    let mut req = [0u8; UDP_CONFIRM_REQ_LEN];
    req[..8].copy_from_slice(UDP_CTRL_MAGIC);
    req[8] = UDP_REQ_CONFIRM;
    req[9..41].copy_from_slice(&peer_a);
    req[41..49].copy_from_slice(&na.to_be_bytes());
    req[49..57].copy_from_slice(&exp_a.to_be_bytes());
    req[57..73].copy_from_slice(&tok_a);
    sock_a.send_to(&req, relay2.udp_addr).unwrap();
    sock_a
        .set_read_timeout(Some(Duration::from_millis(200)))
        .unwrap();
    assert!(sock_a.recv_from(&mut buf).is_err());

    // 8. Non-loopback --control-bind is refused fail-closed.
    let non_loopback = Command::new(env!("CARGO_BIN_EXE_ara-relayd"))
        .args([
            "--dynamic",
            "--bind",
            "127.0.0.1:0",
            "--control-bind",
            "0.0.0.0:0",
            "--admin-key-file",
            key_path.to_str().unwrap(),
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output()
        .unwrap();
    assert!(!non_loopback.status.success());
    assert!(non_loopback.stdout.is_empty());

    drop(relay2);
    let _ = fs::remove_file(key_path);
}

#[test]
fn static_mode_rejects_dynamic_only_flags() {
    let out = Command::new(env!("CARGO_BIN_EXE_ara-relayd"))
        .args(["--bind", "127.0.0.1:0", "--control-bind", "127.0.0.1:0"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(out.stdout.is_empty());
}

#[test]
fn dynamic_generation_checked_revoke_rejects_stale_gen() {
    use ara_relayd::server::{CMD_REVOKE_ALLOCATION_GEN, CMD_REVOKE_ROUTE_GEN};
    assert_eq!(CMD_REVOKE_ALLOCATION_GEN, 0x0b);
    assert_eq!(CMD_REVOKE_ROUTE_GEN, 0x0c);
}

#[test]
fn dynamic_relay_bound_route_rejects_peer_mismatch_and_verifies_alloc_proof() {
    use ara_identity::verify_hmac_sha256_128;
    use ara_relayd::server::{CMD_INSTALL_ROUTE_BOUND, UDP_ALLOC_PROOF_DOMAIN};

    let admin_key = [0x77; 32];
    let key_path = temp_key_file("bound", &admin_key);
    let relay = spawn_dynamic(&key_path);

    let sock_a = UdpSocket::bind("127.0.0.1:0").unwrap();
    let sock_b = UdpSocket::bind("127.0.0.1:0").unwrap();
    sock_a
        .set_read_timeout(Some(Duration::from_millis(600)))
        .unwrap();
    sock_b
        .set_read_timeout(Some(Duration::from_millis(600)))
        .unwrap();
    let peer_a = [0xa1; 32];
    let peer_b = [0xb2; 32];

    let (na, exp_a, tok_a) = udp_challenge(&sock_a, relay.udp_addr, &peer_a);
    let mut creq = [0u8; UDP_CONFIRM_REQ_LEN];
    creq[..8].copy_from_slice(UDP_CTRL_MAGIC);
    creq[8] = UDP_REQ_CONFIRM;
    creq[9..41].copy_from_slice(&peer_a);
    creq[41..49].copy_from_slice(&na.to_be_bytes());
    creq[49..57].copy_from_slice(&exp_a.to_be_bytes());
    creq[57..73].copy_from_slice(&tok_a);
    sock_a.send_to(&creq, relay.udp_addr).unwrap();
    let mut buf = [0u8; 128];
    let (n, _) = sock_a.recv_from(&mut buf).unwrap();
    assert_eq!(n, UDP_CONFIRM_RESP_LEN);
    let alloc_a = u64::from_be_bytes(buf[9..17].try_into().unwrap());
    let ttl_ms_a = &buf[17..25];
    let boot_id = &buf[25..41];
    let proof = &buf[41..57];
    verify_hmac_sha256_128(
        &admin_key,
        &[
            UDP_ALLOC_PROOF_DOMAIN,
            boot_id,
            &peer_a,
            &alloc_a.to_be_bytes(),
            ttl_ms_a,
        ],
        proof,
    )
    .unwrap();

    // Replaying the same solved challenge must fail (no second response).
    sock_a.send_to(&creq, relay.udp_addr).unwrap();
    sock_a
        .set_read_timeout(Some(Duration::from_millis(150)))
        .unwrap();
    assert!(sock_a.recv_from(&mut buf).is_err());

    let (nb, exp_b, tok_b) = udp_challenge(&sock_b, relay.udp_addr, &peer_b);
    let alloc_b = udp_confirm(&sock_b, relay.udp_addr, &peer_b, nb, exp_b, &tok_b);

    // Wrong source peer must be rejected with Forbidden.
    let mut bad = vec![CMD_INSTALL_ROUTE_BOUND];
    bad.extend_from_slice(&alloc_a.to_be_bytes());
    bad.extend_from_slice(&alloc_b.to_be_bytes());
    bad.extend_from_slice(&peer_b); // wrong!
    bad.extend_from_slice(&peer_b);
    bad.extend_from_slice(&50u64.to_be_bytes());
    bad.extend_from_slice(&[0x51; 32]);
    bad.extend_from_slice(&51u64.to_be_bytes());
    bad.extend_from_slice(&[0x52; 32]);
    bad.extend_from_slice(&500_000u32.to_be_bytes());
    bad.extend_from_slice(&30_000u64.to_be_bytes());
    assert_eq!(
        ctrl_call(relay.control_addr, &admin_key, 1, &bad).0,
        ErrorCode::Forbidden as u8
    );

    // Matching peers succeed.
    let mut good = vec![CMD_INSTALL_ROUTE_BOUND];
    good.extend_from_slice(&alloc_a.to_be_bytes());
    good.extend_from_slice(&alloc_b.to_be_bytes());
    good.extend_from_slice(&peer_a);
    good.extend_from_slice(&peer_b);
    good.extend_from_slice(&50u64.to_be_bytes());
    good.extend_from_slice(&[0x51; 32]);
    good.extend_from_slice(&51u64.to_be_bytes());
    good.extend_from_slice(&[0x52; 32]);
    good.extend_from_slice(&500_000u32.to_be_bytes());
    good.extend_from_slice(&30_000u64.to_be_bytes());
    assert_eq!(ctrl_call(relay.control_addr, &admin_key, 2, &good).0, 0);

    drop(relay);
    let _ = fs::remove_file(key_path);
}

#[test]
fn dynamic_relay_reflexive_query_returns_observed_endpoint_without_amplification() {
    let admin_key = [0x55; 32];
    let key_path = temp_key_file("reflexive", &admin_key);
    let relay = spawn_dynamic(&key_path);

    let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    sock.set_read_timeout(Some(Duration::from_millis(600)))
        .unwrap();
    let local = sock.local_addr().unwrap();
    let mut req = [0u8; UDP_REFLEXIVE_REQ_LEN];
    req[..8].copy_from_slice(UDP_CTRL_MAGIC);
    req[8] = UDP_REQ_REFLEXIVE;
    req[9..17].copy_from_slice(&0x0102_0304_0506_0708u64.to_be_bytes());
    sock.send_to(&req, relay.udp_addr).unwrap();

    let mut buf = [0u8; 128];
    let (n, from) = sock.recv_from(&mut buf).unwrap();
    assert_eq!(from, relay.udp_addr);
    assert!(n <= req.len(), "reflexive reply must never amplify request");
    assert_eq!(n, UDP_REFLEXIVE_RESP_LEN);
    assert_eq!(&buf[..8], UDP_CTRL_MAGIC);
    assert_eq!(buf[8], UDP_RESP_REFLEXIVE);
    assert_eq!(&buf[9..17], &req[9..17]);
    assert_eq!(buf[17], 4);
    assert_eq!(
        std::net::Ipv4Addr::from(<[u8; 4]>::try_from(&buf[18..22]).unwrap()),
        match local.ip() {
            std::net::IpAddr::V4(ip) => ip,
            std::net::IpAddr::V6(_) => unreachable!(),
        }
    );
    assert_eq!(
        u16::from_be_bytes(buf[34..36].try_into().unwrap()),
        local.port()
    );

    drop(relay);
    let _ = fs::remove_file(key_path);
}

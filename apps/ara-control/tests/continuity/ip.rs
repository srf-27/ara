//! Windows observer with one native Linux TUN/VRF data-plane pair, not the container-HA gate.
use super::*;

const COUNT: u64 = 8;
#[cfg(target_os = "linux")]
const HOSTS: [[u8; 4]; 2] = [[100, 127, 254, 1], [100, 127, 254, 2]];
const PREFIX: &str = "ARA_NATIVE_IP ";

#[cfg(windows)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires disposable localhost PG and an x86_64 Linux build of this test under target/codex"]
async fn native_ip_survives_local_control_process_outage() {
    timeout(Duration::from_secs(65), observe()).await.unwrap();
}

#[cfg(windows)]
fn is_native_worker_path(path: &str) -> bool {
    path.strip_prefix("target/codex/native-linux/")
        .and_then(|rest| {
            rest.strip_prefix("debug/")
                .or_else(|| rest.strip_prefix("release/"))
        })
        .and_then(|rest| rest.strip_prefix("deps/prearranged_process-"))
        .is_some_and(|hash| {
            hash.len() == 16
                && hash
                    .bytes()
                    .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
        })
}

#[cfg(windows)]
#[test]
fn wsl_worker_path_accepts_only_cargo_test_artifact() {
    for mode in ["debug", "release"] {
        assert!(is_native_worker_path(&format!(
            "target/codex/native-linux/{mode}/deps/prearranged_process-0123456789abcdef"
        )));
    }
    for invalid in [
        "target/codex/native-linux/debug/deps/other-0123456789abcdef",
        "target/codex/native-linux/debug/deps/prearranged_process-0123456789abcdeX",
        "target/codex/native-linux/debug/deps/prearranged_process-0123456789abcdef.exe",
        "target/codex/native-linux/debug/../release/deps/prearranged_process-0123456789abcdef",
        "target/codex/native-linux/debug/deps/prearranged_process-0123456789abcdef/other",
        "/tmp/target/codex/native-linux/debug/deps/prearranged_process-0123456789abcdef",
    ] {
        assert!(!is_native_worker_path(invalid), "{invalid}");
    }
}
#[cfg(windows)]
async fn observe() {
    let app = std::env::var("ARA_PROFILE_WSL_WORKER").unwrap();
    assert!(
        is_native_worker_path(&app),
        "expected the Cargo-printed native Linux test artifact"
    );
    let cwd = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap();
    let mut out = String::new();
    let output = Command::new("wsl.exe")
        .current_dir(cwd)
        .args(["-d", "Ubuntu", "-u", "nobody", "--exec", "/usr/bin/pwd"])
        .output()
        .unwrap();
    assert!(output.status.success());
    out.push_str(std::str::from_utf8(&output.stdout).unwrap().trim());
    assert!(out.starts_with("/mnt/") && out.ends_with("/ara"));
    let control = LabControl::with_subnet(Some("100.127.254.0/30".into())).await;
    let (mut first, addr, trust) = control.boot(1, "127.0.0.1:0".parse().unwrap());
    let snap = control.latest(addr, &trust).await;
    let digest = hex::encode(Sha256::digest(snap.encode_to_vec()));
    let first_pid = first.0.id();
    let mut wsl = Server(
        Command::new("wsl.exe")
            .current_dir(cwd)
            .args([
                "-d",
                "Ubuntu",
                "-u",
                "root",
                "--cd",
                &out,
                "--exec",
                "/usr/bin/timeout",
                "-k",
                "2s",
                "55s",
                "/usr/bin/unshare",
                "--pid",
                "--fork",
                "--kill-child",
                "--mount-proc",
                "--",
                "/usr/bin/sh",
                "apps/ara-control/tests/continuity/ip_lab.sh",
                &app,
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let mut input = wsl.0.stdin.take().unwrap();
    let stdout = wsl.0.stdout.take().unwrap();
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        for line in BufReader::new(stdout).lines().map_while(Result::ok) {
            if let Some(v) = line.trim().strip_prefix(PREFIX) {
                if tx.send(v.to_owned()).is_err() {
                    return;
                }
            } else if !line.trim().is_empty() {
                eprintln!("native-worker: {line}");
            }
        }
    });
    let mut message = |value: serde_json::Value| {
        writeln!(input, "{value}").unwrap();
        input.flush().unwrap();
        serde_json::from_str::<serde_json::Value>(&rx.recv_timeout(Duration::from_secs(9)).unwrap())
            .unwrap()
    };
    let ready = message(
        serde_json::json!({"room":hex::encode(control.room),"authority":hex::encode(control.authority.peer_id().0),"signed":hex::encode(snap.encode_to_vec())}),
    );
    assert_eq!(ready["snapshot_sha256"], digest);
    let a = DeviceKey::from_seed(&[3; 32]);
    let b = DeviceKey::from_seed(&[7; 32]);
    let ctx = BindContext {
        network_id: control.room,
        server: b.peer_id(),
        client: a.peer_id(),
        session_id: SessionId(control.room),
        path_id: PathId(1),
        generation: 1,
        server_epoch: 1,
        client_epoch: 1,
    };
    assert_eq!(ready["verified_context"], hex::encode(ctx.encode()));
    let ids = ready["connections"].as_array().unwrap();
    assert_eq!(ids.len(), 2);
    assert!(ids.iter().all(|v| {
        v.as_str()
            .is_some_and(|s| s.len() == 32 && hex::decode(s).is_ok())
    }));
    let origin = Instant::now();
    let mut marks = vec![];
    let mut check_phase = |phase: u64| {
        let request = ns(origin);
        let reply = message(serde_json::json!(phase));
        let received = ns(origin);
        assert_eq!(reply["connections"], ready["connections"]);
        let records = reply["packets"].as_array().unwrap();
        assert_eq!(records.len(), (COUNT * 2) as usize);
        for (i, packet) in records.iter().enumerate() {
            let (seq, side) = (phase * COUNT + (i / 2) as u64, (i % 2) as u64);
            assert_eq!(packet["seq"], seq);
            assert_eq!(packet["flow"], side + 1);
            assert_eq!(packet["size"], 68);
            assert_eq!(packet["ip_tx_sha256"], packet["ip_rx_sha256"]);
            assert_eq!(
                packet["app_rx_sha256"],
                hex::encode(Sha256::digest(payload(seq, side)))
            );
        }
        marks.push(serde_json::json!({"phase":phase,"observer_request_acked_ns":[request,received],"packets":records}));
    };
    check_phase(0);
    let stop = ns(origin);
    first.0.kill().unwrap();
    assert!(!first.0.wait().unwrap().success());
    let exited = ns(origin);
    assert_eq!(
        TcpStream::connect(addr).await.unwrap_err().kind(),
        std::io::ErrorKind::ConnectionRefused
    );
    check_phase(1);
    let restart = ns(origin);
    let (second, addr2, new_trust) = control.boot(2, addr);
    assert_ne!(second.0.id(), first_pid);
    assert_eq!(addr2, addr);
    assert_eq!(control.latest(addr2, &new_trust).await, snap);
    let recovered = ns(origin);
    check_phase(2);
    assert!(wsl.0.wait().unwrap().success());
    println!(
        "S4_NATIVE_IP_CAPTURE {}",
        serde_json::json!({"scope":"native WSL TUN UDP, C1 QUIC, local Windows PID; not container HA", "room":hex::encode(control.room),"control_pids":[first_pid,second.0.id()],"control_observer_ns":[stop,exited,restart,recovered],"data":ready,"phases":marks})
    );
}

fn payload(seq: u64, side: u64) -> [u8; 40] {
    let mut p = [0x52; 40];
    p[..8].copy_from_slice(&seq.to_be_bytes());
    p[8..16].copy_from_slice(&side.to_be_bytes());
    p
}

#[cfg(target_os = "linux")]
mod linux {
    use super::*;
    use ara_platform::{DesiredNetwork, DeviceGeneration, OsTunDevice, TunDevice};
    use ara_proto::{FlowId, OverlayHeader, PacketBuffer, TrafficClass};
    use socket2::{Domain, Protocol, Socket, Type};
    use std::{io, net::UdpSocket};
    fn ip(args: &[&str]) -> String {
        let out = Command::new("ip").args(args).output().unwrap();
        assert!(
            out.status.success(),
            "{args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).unwrap()
    }
    fn names() -> Vec<String> {
        serde_json::from_str::<Vec<serde_json::Value>>(&ip(&["-j", "link", "show"]))
            .unwrap()
            .iter()
            .map(|l| l["ifname"].as_str().unwrap().to_owned())
            .collect()
    }
    struct Port {
        tun: OsTunDevice,
        app: UdpSocket,
        vrf: &'static str,
    }
    impl Port {
        fn open(side: usize) -> Self {
            let (vrf, table) = [("ara-lab-a", "21001"), ("ara-lab-b", "21002")][side];
            let old = names();
            assert!(
                old.iter()
                    .all(|n| ["lo", "tun0", "ara-lab-a"].contains(&n.as_str()))
            );
            ip(&["link", "add", "name", vrf, "type", "vrf", "table", table]);
            ip(&["link", "set", "dev", vrf, "up"]);
            let v4 = std::net::Ipv4Addr::from(HOSTS[side]);
            let tun = OsTunDevice::open_isolated_linux(
                &DesiredNetwork {
                    addresses: vec![format!("{v4}/30").parse().unwrap()],
                    routes: vec![],
                    mtu: 1280,
                    disable_offload: true,
                },
                DeviceGeneration::INITIAL,
            )
            .unwrap();
            let added = names()
                .into_iter()
                .filter(|name| name != vrf && !old.contains(name))
                .collect::<Vec<_>>();
            assert_eq!(added, vec![format!("tun{side}")]);
            ip(&["link", "set", "dev", &added[0], "master", vrf]);
            let sock = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP)).unwrap();
            sock.bind_device(Some(vrf.as_bytes())).unwrap();
            sock.bind(&SocketAddr::from((v4, 0)).into()).unwrap();
            let app: UdpSocket = sock.into();
            app.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
            Self { tun, app, vrf }
        }
    }
    impl Drop for Port {
        fn drop(&mut self) {
            ip(&["link", "del", "dev", self.vrf]);
        }
    }
    struct Probe {
        header: OverlayHeader,
        raw: PacketBuffer,
        src: SocketAddr,
        app: [u8; 40],
    }
    async fn send_ip(
        port: &[Port; 2],
        sessions: &[ara_transport::BoundQuinnSession; 2],
        i: usize,
        seq: u64,
    ) -> Probe {
        let j = 1 - i;
        let src = port[i].app.local_addr().unwrap();
        let dst = port[j].app.local_addr().unwrap();
        let app = payload(seq, i as u64);
        assert_eq!(port[i].app.send_to(&app, dst).unwrap(), app.len());
        let mut packets = [PacketBuffer::new()];
        assert_eq!(
            port[i]
                .tun
                .recv_batch_timeout(&mut packets, Duration::from_secs(1))
                .unwrap(),
            1
        );
        let raw = std::mem::take(&mut packets[0]);
        assert_eq!(raw.len(), 68);
        assert_eq!((raw[0], raw[9]), (0x45, 17));
        assert_eq!(&raw[12..16], &HOSTS[i]);
        assert_eq!(&raw[16..20], &HOSTS[j]);
        assert_eq!(&raw[20..22], &src.port().to_be_bytes());
        assert_eq!(&raw[22..24], &dst.port().to_be_bytes());
        let header = OverlayHeader {
            class: TrafficClass::Realtime,
            fragmented: false,
            body_len: raw.len().try_into().unwrap(),
            flow_id: FlowId((i + 1) as u32),
            sequence: seq,
        };
        let frame = [header.encode().unwrap().as_slice(), raw.as_ref()].concat();
        assert!(frame.len() <= sessions[i].max_datagram_size().unwrap());
        sessions[i].send_datagram(frame.into()).await.unwrap();
        Probe {
            header,
            raw,
            src,
            app,
        }
    }
    async fn receive_ip(
        port: &[Port; 2],
        sessions: &[ara_transport::BoundQuinnSession; 2],
        i: usize,
        probe: Probe,
    ) -> serde_json::Value {
        let j = 1 - i;
        let Probe {
            header,
            raw,
            src,
            app,
        } = probe;
        let wire = timeout(Duration::from_secs(1), sessions[j].read_datagram())
            .await
            .unwrap()
            .unwrap();
        let (h, no_frag, opened) = OverlayHeader::decode_packet(&wire).unwrap();
        assert_eq!((h, no_frag), (header, None));
        assert_eq!(opened, raw.as_ref());
        assert_eq!(
            port[j]
                .tun
                .send_batch(&[PacketBuffer::copy_from_slice(opened)])
                .unwrap(),
            1
        );
        let mut got = [0; 64];
        let (n, remote) = port[j].app.recv_from(&mut got).unwrap();
        assert_eq!(remote, src);
        assert_eq!(&got[..n], app.as_slice());
        serde_json::json!({"seq":h.sequence,"flow":h.flow_id.0,"size":opened.len(),
            "ip_tx_sha256":hex::encode(Sha256::digest(&raw)),"ip_rx_sha256":hex::encode(Sha256::digest(opened)),
            "app_rx_sha256":hex::encode(Sha256::digest(&got[..n]))})
    }
    fn say(v: serde_json::Value) {
        println!("\n{PREFIX}{v}");
        io::stdout().flush().unwrap();
    }
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[ignore = "invoked by Windows observer only inside a fresh private Linux TUN lab"]
    async fn wsl_native_ip_worker() {
        // Fail in the host before any link creation, even without the outer launcher.
        for ns in ["net", "mnt"] {
            assert_ne!(
                std::fs::read_link(format!("/proc/thread-self/ns/{ns}")).unwrap(),
                std::fs::read_link(format!("/proc/1/ns/{ns}")).unwrap()
            );
        }
        assert_eq!(names(), vec!["lo"]);
        assert!(ip(&["route", "show", "default"]).trim().is_empty());
        assert_eq!(std::env::var("ARA_TUN_LAB").as_deref(), Ok("isolated"));
        let mut lines = io::stdin().lock().lines();
        let request =
            serde_json::from_str::<serde_json::Value>(&lines.next().unwrap().unwrap()).unwrap();
        let fixed = |name: &str, n: usize| {
            let v = hex::decode(request[name].as_str().unwrap()).unwrap();
            assert_eq!(v.len(), n);
            v
        };
        let room: [u8; 16] = fixed("room", 16).try_into().unwrap();
        let authority = PeerId(fixed("authority", 32).try_into().unwrap());
        // Seed constants are public synthetic fixtures. Only the real API-issued public snapshot crosses stdio.
        assert_eq!(authority, DeviceKey::from_seed(&[1; 32]).peer_id());
        let data = hex::decode(request["signed"].as_str().unwrap()).unwrap();
        assert!(data.len() < 8192);
        let signed = SignedSnapshot::decode_frame(Bytes::from(data)).unwrap();
        let mut verifier = SnapshotVerifier::new(authority, room, 0).unwrap();
        let member = verifier.apply(&signed, now()).unwrap();
        let a = DeviceKey::from_seed(&[3; 32]);
        let b = DeviceKey::from_seed(&[7; 32]);
        assert_eq!(member.members.len(), 2);
        for (i, k) in [&a, &b].into_iter().enumerate() {
            assert!(
                member
                    .members
                    .iter()
                    .any(|m| m.peer_id.as_ref() == k.peer_id().0
                        && m.virtual_ip.as_ref() == HOSTS[i])
            );
        }
        let (ce, se) = endpoints(&a, &b);
        let (left, right) = tokio::join!(
            QuinnSession::establish(ce.connect(se.local_addr().unwrap(), "peer.ara").unwrap()),
            async { QuinnSession::establish(se.accept().await.unwrap().accept().unwrap()).await }
        );
        let (left, right) = (left.unwrap(), right.unwrap());
        let watch = [left.connection().clone(), right.connection().clone()];
        let ids = watch.each_ref().map(|c| c.stable_id());
        let ctx = BindContext {
            network_id: room,
            server: b.peer_id(),
            client: a.peer_id(),
            session_id: SessionId(room),
            path_id: PathId(1),
            generation: 1,
            server_epoch: 1,
            client_epoch: 1,
        };
        let (left, right) = tokio::join!(
            left.authorize(&a, ctx, &verifier, Duration::from_secs(5)),
            right.authorize(&b, ctx, &verifier, Duration::from_secs(5))
        );
        let sessions = [left.unwrap(), right.unwrap()];
        for (i, k) in [&b, &a].into_iter().enumerate() {
            assert_eq!(sessions[i].peer().peer_id(), k.peer_id());
            assert_eq!(sessions[i].peer().context(), &ctx);
        }
        let port = [Port::open(0), Port::open(1)];
        let ids_h = ids.map(|id| {
            let mut h = Sha256::new();
            h.update(room);
            h.update(id.to_be_bytes());
            hex::encode(&h.finalize()[..16])
        });
        say(
            serde_json::json!({"verified_context":hex::encode(sessions[0].peer().context().encode()),"connections":ids_h,"snapshot_sha256":hex::encode(Sha256::digest(signed.encode_to_vec()))}),
        );
        if request.get("capture_count").is_some() {
            let count = request["capture_count"].as_u64().unwrap();
            assert!((3..=24).contains(&count));
            for seq in 0..count {
                assert_eq!(lines.next().unwrap().unwrap(), format!("send {seq}"));
                let probe = send_ip(&port, &sessions, 0, seq).await;
                say(
                    serde_json::json!({"seq":seq,"size":probe.raw.len(),"connection":ids_h[0],"ip_sha256":hex::encode(Sha256::digest(&probe.raw))}),
                );
                assert_eq!(lines.next().unwrap().unwrap(), format!("receive {seq}"));
                let mut row = receive_ip(&port, &sessions, 0, probe).await;
                assert_eq!(watch.each_ref().map(|c| c.stable_id()), ids);
                assert!(watch.iter().all(|q| q.close_reason().is_none()));
                row["connection"] = serde_json::json!(ids_h[1]);
                say(row);
            }
        } else {
            for phase in 0..3u64 {
                assert_eq!(
                    lines.next().unwrap().unwrap().parse::<u64>().unwrap(),
                    phase
                );
                let mut seen = vec![];
                for seq in phase * COUNT..(phase + 1) * COUNT {
                    for i in 0..2 {
                        let probe = send_ip(&port, &sessions, i, seq).await;
                        seen.push(receive_ip(&port, &sessions, i, probe).await);
                    }
                }
                assert_eq!(watch.each_ref().map(|c| c.stable_id()), ids);
                assert!(watch.iter().all(|q| q.close_reason().is_none()));
                say(serde_json::json!({"connections":ids_h,"packets":seen}));
            }
        }
        drop(port);
        assert_eq!(names(), vec!["lo"]);
        assert!(ip(&["route", "show", "default"]).trim().is_empty());
    }
}

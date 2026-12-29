#![cfg(any(target_os = "linux", windows))]

use std::{
    fs,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::PathBuf,
    sync::atomic::{AtomicU64, Ordering},
};

use ara_client::{
    control_client::{ControlBridge, ControlEndpoint},
    daemon::PeerMesh,
    peer_tun::{TunConfig, detect_subnet_conflict},
};
use ara_identity::{DeviceKey, SnapshotVerifier};
use ara_proto::control::{Member, NetworkSnapshot};
use bytes::Bytes;
use ipnet::IpNet;

static SEQ: AtomicU64 = AtomicU64::new(1);

fn temp_dir(tag: &str) -> PathBuf {
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("ara-imp02-{tag}-{}-{n}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
    }
    dir
}

fn make_snap(
    net: [u8; 16],
    version: u64,
    subnet_cidr: Option<&str>,
    members: Vec<([u8; 32], Vec<u8>)>,
) -> NetworkSnapshot {
    NetworkSnapshot {
        network_id: Bytes::copy_from_slice(&net),
        version,
        expires_at_unix_secs: 2_000_000_000,
        members: members
            .into_iter()
            .map(|(id, ip)| Member {
                peer_id: Bytes::copy_from_slice(&id),
                virtual_ip: Bytes::from(ip),
                allow_files: false,
            })
            .collect(),
        subnet_cidr: subnet_cidr.map(str::to_owned),
        denied_pairs: Vec::new(),
    }
}

#[test]
fn snapshot_verifier_rejects_invalid_subnets_without_advancing_version() {
    let auth = DeviceKey::from_seed(&[0x31; 32]);
    let peer = DeviceKey::from_seed(&[0x32; 32]);
    let net = [0x12; 16];
    let mut verifier = SnapshotVerifier::new(auth.peer_id(), net, 0).unwrap();

    let v1 = auth
        .sign_snapshot(&make_snap(
            net,
            1,
            Some("10.200.0.0/24"),
            vec![(peer.peer_id().0, vec![10, 200, 0, 2])],
        ))
        .unwrap();
    assert_eq!(verifier.apply(&v1, 100).unwrap().version, 1);

    let invalid_cases = [
        (Some("not-a-cidr"), vec![10, 200, 0, 2]),
        (Some("10.200.0.1/24"), vec![10, 200, 0, 2]), // non-canonical host bits
        (Some("8.8.8.0/24"), vec![8, 8, 8, 2]),       // public IPv4
        (
            Some("2001:db8::/64"),
            vec![0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
        ),
        (Some("10.200.0.0/7"), vec![10, 200, 0, 2]), // prefix out of range
        (Some("10.200.0.0/31"), vec![10, 200, 0, 1]), // prefix out of range
        (Some("10.200.0.0/24"), vec![10, 201, 0, 2]), // VIP outside subnet
        (Some("10.200.0.0/24"), vec![10, 200, 0, 0]), // network address
        (Some("10.200.0.0/24"), vec![10, 200, 0, 255]), // broadcast address
        (
            Some("10.200.0.0/24"),
            vec![0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
        ), // family mismatch
        (
            Some("fd00:200::/47"),
            vec![0xfd, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
        ),
        (
            Some("fd00:200::/127"),
            vec![0xfd, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
        ),
    ];

    for (idx, (cidr, vip)) in invalid_cases.into_iter().enumerate() {
        let bad = auth
            .sign_snapshot(&make_snap(
                net,
                (idx + 2) as u64,
                cidr,
                vec![(peer.peer_id().0, vip)],
            ))
            .unwrap();
        assert!(
            verifier.apply(&bad, 100).is_err(),
            "case {idx} ({cidr:?}) must fail"
        );
        assert_eq!(verifier.highest_version(), 1);
    }

    // Valid custom /28, IPv6 ULA /60, /112, and legacy None all succeed.
    let valid_cases = [
        (20, Some("10.200.1.16/28"), vec![10, 200, 1, 18]),
        (
            21,
            Some("fd00:200::/60"),
            vec![0xfd, 0, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
        ),
        (
            22,
            Some("fd00:200::/112"),
            vec![0xfd, 0, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2],
        ),
        (23, None, vec![10, 200, 1, 18]),
    ];
    for (ver, cidr, vip) in valid_cases {
        let ok = auth
            .sign_snapshot(&make_snap(net, ver, cidr, vec![(peer.peer_id().0, vip)]))
            .unwrap();
        assert_eq!(verifier.apply(&ok, 100).unwrap().version, ver);
    }
}

#[test]
fn tun_key_changes_on_same_vip_room_switch_and_legacy_peer_change() {
    let base = TunConfig {
        network_id: [1; 16],
        local_ip: IpAddr::V4(Ipv4Addr::new(10, 200, 0, 2)),
        subnet_cidr: Some("10.200.0.0/24".parse().unwrap()),
        peer_ips: vec![IpAddr::V4(Ipv4Addr::new(10, 200, 0, 3))],
        exclude_addrs: Vec::new(),
        disable_offload: false,
    };
    let mut diff_net = base.clone();
    diff_net.network_id = [2; 16];
    assert_ne!(base.key(), diff_net.key());

    let mut diff_offload = base.clone();
    diff_offload.disable_offload = true;
    assert_ne!(base.key(), diff_offload.key());

    let mut diff_subnet = base.clone();
    diff_subnet.subnet_cidr = Some("10.200.0.0/28".parse().unwrap());
    assert_ne!(base.key(), diff_subnet.key());

    let mut legacy_a = base.clone();
    legacy_a.subnet_cidr = None;
    let mut legacy_b = legacy_a.clone();
    legacy_b
        .peer_ips
        .push(IpAddr::V4(Ipv4Addr::new(10, 200, 0, 4)));
    assert_ne!(legacy_a.key(), legacy_b.key());
}

#[test]
fn subnet_conflict_detection_covers_host_control_and_relay() {
    let target: IpNet = "10.200.0.0/24".parse().unwrap();
    assert!(detect_subnet_conflict(target, &["10.200.0.0/16".parse().unwrap()], &[],).is_some());
    assert!(detect_subnet_conflict(target, &[], &["10.200.0.55".parse().unwrap()],).is_some());
    assert!(
        detect_subnet_conflict(
            target,
            &["192.168.1.0/24".parse().unwrap()],
            &[
                "127.0.0.1".parse().unwrap(),
                "203.0.113.10".parse().unwrap(),
            ],
        )
        .is_none()
    );
}

#[tokio::test]
async fn publish_candidates_excludes_synthetic_and_benchmark_ranges() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let auth = DeviceKey::from_seed(&[0x41; 32]);
    let auth_id = auth.peer_id();
    let srv = tokio::spawn(async move {
        for i in 0..2 {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 4096];
            let n = sock.read(&mut buf).await.unwrap();
            let (status, body) = if i == 0 {
                (
                    "200 OK",
                    serde_json::json!({
                        "component": "control",
                        "version": "0.2.7",
                        "api_min": 1,
                        "api_max": 2,
                    })
                    .to_string(),
                )
            } else {
                let text = String::from_utf8_lossy(&buf[..n]);
                let json_start = text.find("\r\n\r\n").unwrap() + 4;
                let req: serde_json::Value = serde_json::from_str(&text[json_start..]).unwrap();
                (
                    "201 Created",
                    serde_json::json!({
                        "peer_id": req["peer_id"],
                        "auth_token": hex::encode([0x11u8; 16]),
                        "authority_peer_id": hex::encode(auth_id.0),
                    })
                    .to_string(),
                )
            };
            let resp = format!(
                "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            sock.write_all(resp.as_bytes()).await.unwrap();
        }
    });

    let dir = temp_dir("cands");
    let ep = ControlEndpoint::parse(&format!("http://{addr}")).unwrap();
    let ctrl = ControlBridge::connect(&dir, ep, "node", Some(auth.peer_id()))
        .await
        .unwrap();
    srv.await.unwrap();

    // Pass synthetic benchmark address (198.18.0.10) as public_addr; loopback control stays local,
    // so check directly via bind_for_control_with_opts with an external TLS/public check isn't needed:
    // verify `build_publish_candidates` never emits 198.18.0.0/15 or synthetic relay addresses.
    let mesh = PeerMesh::bind_for_control_with_opts(
        &ctrl,
        0,
        Some(SocketAddr::new(
            IpAddr::V4(Ipv4Addr::new(198, 19, 1, 1)),
            5000,
        )),
        Some(SocketAddr::new(
            IpAddr::V4(Ipv4Addr::new(198, 18, 2, 3)),
            6000,
        )),
        false,
    )
    .unwrap();
    let cands = mesh.build_publish_candidates();
    assert!(!cands.is_empty());
    for c in cands {
        if let IpAddr::V4(v4) = c.ip() {
            let [a, b, _, _] = v4.octets();
            assert!(!(a == 198 && (b == 18 || b == 19)), "leaked synth {c}");
        }
    }
    mesh.shutdown();
    let _ = fs::remove_dir_all(dir);
}

//! Real QUIC/C1 and client pumps; one ignored Linux case also opens a real TUN.
use ara_client::{ClientDataplane, StepStats};
use ara_core::{PeerSessionHandle, SessionEvent, StreamPurpose};
use ara_identity::{BindContext, DeviceKey, SnapshotVerifier};
use ara_platform::{DeviceGeneration, MockTunDevice};
use ara_proto::{
    ErrorCode, FlowId, IpPacket, OverlayHeader, PacketBuffer, PathId, SessionId, TrafficClass,
    control::{Member, NetworkSnapshot},
};
use ara_proxy::{MockProxyIngress, TcpDisposition};
use ara_transport::{BoundQuinnSession, LoopbackQuinnEndpoint, QuinnSession};
use quinn::{
    Endpoint,
    crypto::rustls::{QuicClientConfig, QuicServerConfig},
};
use rustls::{
    ClientConfig, RootCertStore, ServerConfig, server::WebPkiClientVerifier, version::TLS13,
};
use std::{
    net::Ipv4Addr,
    num::NonZeroUsize,
    sync::{Arc, RwLock},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tokio::time::timeout;

const DEADLINE: Duration = Duration::from_secs(6);
const LEFT: Ipv4Addr = Ipv4Addr::new(100, 64, 0, 10);
const RIGHT: Ipv4Addr = Ipv4Addr::new(100, 64, 0, 11);
const NETWORK: [u8; 16] = [3; 16];

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

struct Pair {
    bound: [BoundQuinnSession; 2],
    trust: [Arc<RwLock<SnapshotVerifier>>; 2],
    authority: DeviceKey,
    snapshot: NetworkSnapshot,
    _endpoints: Option<[Endpoint; 2]>,
}

impl Pair {
    async fn establish(scoped: bool) -> Self {
        let client = DeviceKey::generate().unwrap();
        let server = DeviceKey::generate().unwrap();
        let (cc, ck) = client.tls_identity().unwrap();
        let (sc, sk) = server.tls_identity().unwrap();
        let mut roots_c = RootCertStore::empty();
        roots_c.add(sc.clone()).unwrap();
        let mut roots_s = RootCertStore::empty();
        roots_s.add(cc.clone()).unwrap();
        #[expect(deprecated, reason = "the workspace pins rustls to ring")]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let client_config = ClientConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&[&TLS13])
            .unwrap()
            .with_root_certificates(roots_c)
            .with_client_auth_cert(vec![cc], ck)
            .unwrap();
        let server_config = ServerConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&[&TLS13])
            .unwrap()
            .with_client_cert_verifier(
                WebPkiClientVerifier::builder_with_provider(roots_s.into(), provider)
                    .build()
                    .unwrap(),
            )
            .with_single_cert(vec![sc], sk)
            .unwrap();
        let client_config =
            quinn::ClientConfig::new(Arc::new(QuicClientConfig::try_from(client_config).unwrap()));
        let server_config = quinn::ServerConfig::with_crypto(Arc::new(
            QuicServerConfig::try_from(server_config).unwrap(),
        ));
        let local = "127.0.0.1:0".parse().unwrap();
        let (c, s, _endpoints) = if scoped {
            assert!(matches!(
                LoopbackQuinnEndpoint::client("0.0.0.0:0".parse().unwrap(), client_config.clone()),
                Err(ErrorCode::Forbidden)
            ));
            assert!(matches!(
                LoopbackQuinnEndpoint::server("[::]:0".parse().unwrap(), server_config.clone()),
                Err(ErrorCode::Forbidden)
            ));
            let c = LoopbackQuinnEndpoint::client(local, client_config).unwrap();
            let s = LoopbackQuinnEndpoint::server(local, server_config).unwrap();
            let dest = s.local_addr();
            let (c, s) = tokio::try_join!(
                QuinnSession::connect_loopback(c, dest, DEADLINE),
                QuinnSession::accept_loopback(s, DEADLINE),
            )
            .unwrap();
            (c, s, None)
        } else {
            let mut client_endpoint = Endpoint::client(local).unwrap();
            client_endpoint.set_default_client_config(client_config);
            let server_endpoint = Endpoint::server(server_config, local).unwrap();
            let dest = server_endpoint.local_addr().unwrap();
            let connect = client_endpoint.connect(dest, "peer.ara").unwrap();
            let accept = server_endpoint.accept().await.unwrap().accept().unwrap();
            let (c, s) = tokio::try_join!(
                QuinnSession::establish(connect),
                QuinnSession::establish(accept)
            )
            .unwrap();
            (c, s, Some([client_endpoint, server_endpoint]))
        };
        let ctx = BindContext {
            network_id: NETWORK,
            session_id: SessionId([4; 16]),
            path_id: PathId(1),
            generation: 1,
            client: client.peer_id(),
            client_epoch: 1,
            server: server.peer_id(),
            server_epoch: 1,
        };
        let authority = DeviceKey::generate().unwrap();
        let snapshot = NetworkSnapshot {
            network_id: NETWORK.to_vec().into(),
            version: 1,
            expires_at_unix_secs: now() + 60,
            members: [(ctx.client, LEFT), (ctx.server, RIGHT)]
                .map(|(peer, ip)| Member {
                    peer_id: peer.0.to_vec().into(),
                    virtual_ip: ip.octets().to_vec().into(),
                    allow_files: false,
                })
                .into(),
            subnet_cidr: None,
            denied_pairs: Vec::new(),
        };
        let signed = authority.sign_snapshot(&snapshot).unwrap();
        let trust = [(); 2].map(|_| {
            let mut verifier = SnapshotVerifier::new(authority.peer_id(), NETWORK, 0).unwrap();
            verifier.apply(&signed, now()).unwrap();
            verifier
        });
        let (c, s) = tokio::try_join!(
            c.authorize(&client, ctx, &trust[0], DEADLINE),
            s.authorize(&server, ctx, &trust[1], DEADLINE),
        )
        .unwrap();
        Self {
            bound: [c, s],
            trust: trust.map(|verifier| Arc::new(RwLock::new(verifier))),
            authority,
            snapshot,
            _endpoints,
        }
    }
}

fn datagram(source: Ipv4Addr, dest: Ipv4Addr, data: &[u8]) -> PacketBuffer {
    udp_datagram(source, dest, 10001, 10002, data)
}

fn udp_datagram(
    source: Ipv4Addr,
    dest: Ipv4Addr,
    source_port: u16,
    dest_port: u16,
    data: &[u8],
) -> PacketBuffer {
    // IPv4 UDP with no options or fragments. A zero UDP checksum is valid on IPv4.
    let mut packet = vec![0u8; 28 + data.len()];
    let len = packet.len() as u16;
    packet[0] = 0x45;
    packet[2..4].copy_from_slice(&len.to_be_bytes());
    packet[8] = 64;
    packet[9] = 17;
    packet[12..16].copy_from_slice(&source.octets());
    packet[16..20].copy_from_slice(&dest.octets());
    let sum: u32 = packet[..20]
        .chunks_exact(2)
        .map(|b| u32::from(u16::from_be_bytes([b[0], b[1]])))
        .sum();
    let carry = (sum >> 16) + (sum & 0xffff);
    let header_checksum = !(((carry >> 16) + (carry & 0xffff)) as u16);
    packet[10..12].copy_from_slice(&header_checksum.to_be_bytes());
    packet[20..22].copy_from_slice(&source_port.to_be_bytes());
    packet[22..24].copy_from_slice(&dest_port.to_be_bytes());
    packet[24..26].copy_from_slice(&(len - 20).to_be_bytes());
    packet[28..].copy_from_slice(data);
    packet.into()
}

fn classify(payload: &PacketBuffer) -> Result<IpPacket, ErrorCode> {
    Ok(IpPacket {
        flow_id: FlowId(17),
        class: TrafficClass::Realtime,
        payload: payload.clone(),
    })
}

fn bypass() -> MockProxyIngress {
    MockProxyIngress {
        disposition: TcpDisposition::Bypass,
        output: None,
    }
}

#[tokio::test]
async fn duplicate_and_late_authenticated_datagrams_do_not_close_the_route() {
    timeout(DEADLINE, async {
        let Pair {
            bound: [client, s],
            trust: [_, st],
            _endpoints,
            ..
        } = Pair::establish(true).await;
        let (server, mut inbound) = PeerSessionHandle::from_local_udp_quinn(
            s,
            st,
            RIGHT,
            LEFT,
            NonZeroUsize::new(4).unwrap(),
        )
        .unwrap();
        let mut events = server.subscribe();
        let send = |sequence, marker| {
            let payload = datagram(LEFT, RIGHT, &[marker]);
            let header = OverlayHeader {
                body_len: payload.len() as u16,
                class: TrafficClass::Realtime,
                fragmented: false,
                flow_id: FlowId(17),
                sequence,
            }
            .encode()
            .unwrap();
            client.send_datagram([header.as_slice(), payload.as_ref()].concat().into())
        };
        send(300, 1).await.unwrap();
        assert_eq!(inbound.recv().await.unwrap().payload[28], 1);
        send(299, 2).await.unwrap(); // new despite reordering
        assert_eq!(inbound.recv().await.unwrap().payload[28], 2);
        send(299, 2).await.unwrap(); // already delivered
        send(44, 3).await.unwrap(); // exactly 256 behind the high watermark
        send(301, 4).await.unwrap();
        assert_eq!(inbound.recv().await.unwrap().payload[28], 4);
        assert!(
            timeout(Duration::from_millis(25), inbound.recv())
                .await
                .is_err()
        );
        assert!(matches!(
            events.try_recv(),
            Err(tokio::sync::broadcast::error::TryRecvError::Empty)
        ));
    })
    .await
    .unwrap();
}

#[cfg(target_os = "linux")]
#[tokio::test]
#[ignore = "requires the private network/mount C4 lab and the pinned TUN device"]
async fn native_linux_tun_to_bound_quinn_udp() {
    use ara_platform::{DesiredNetwork, OsTunDevice};
    use std::net::UdpSocket;

    // open_isolated_linux itself verifies independently that neither namespace
    // is PID 1's, and requires the read-only, private /dev/net/tun mount.
    let links = std::process::Command::new("ip")
        .args(["-o", "link", "show"])
        .output()
        .unwrap();
    let observed = std::str::from_utf8(&links.stdout).unwrap();
    assert!(links.status.success() && observed.lines().count() == 1 && observed.contains(": lo:"));
    timeout(DEADLINE, async {
        let Pair {
            bound: [c, s],
            trust: [ct, st],
            _endpoints,
            ..
        } = Pair::establish(true).await;
        let cap = NonZeroUsize::new(2).unwrap();
        let (client, mut inbound_c) =
            PeerSessionHandle::from_local_udp_quinn(c, ct, LEFT, RIGHT, cap).unwrap();
        let (server, mut inbound_s) =
            PeerSessionHandle::from_local_udp_quinn(s, st, RIGHT, LEFT, cap).unwrap();
        let a = Arc::new(
            OsTunDevice::open_isolated_linux(
                &DesiredNetwork {
                    addresses: vec![format!("{LEFT}/24").parse().unwrap()],
                    routes: vec![],
                    mtu: 1280,
                    disable_offload: true,
                },
                DeviceGeneration::INITIAL,
            )
            .unwrap(),
        );
        let b = Arc::new(MockTunDevice::new(DeviceGeneration::INITIAL, 1280, 2));
        let mut p = ClientDataplane::new(a, bypass(), client, 1, classify);
        let mut q = ClientDataplane::new(b.clone(), bypass(), server, 1, classify);
        let socket = UdpSocket::bind((LEFT, 0)).unwrap();
        socket.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
        let local_port = socket.local_addr().unwrap().port();
        let remote_port = 9000;
        let payload = b"kernel TUN to C1 Raw UDP\x00";
        assert_eq!(socket.send_to(payload, (RIGHT, remote_port)).unwrap(), payload.len());
        assert_eq!(p.step_ingress(Instant::now()).unwrap().bypassed, 1);
        let incoming = inbound_s.recv().await.unwrap();
        assert_eq!(q.deliver_session_egress(&[incoming]).unwrap(), 1);
        let wire = b.pop_outbound().unwrap();
        assert_eq!(&wire[12..16], &LEFT.octets());
        assert_eq!(&wire[16..20], &RIGHT.octets());
        assert_eq!(&wire[20..22], &local_port.to_be_bytes());
        assert_eq!(&wire[22..24], &remote_port.to_be_bytes());
        assert_eq!(&wire[28..], payload);

        let reply = b"C1 Raw UDP to kernel TUN\x00";
        b.push_inbound(udp_datagram(RIGHT, LEFT, remote_port, local_port, reply))
            .unwrap();
        assert_eq!(q.step_ingress(Instant::now()).unwrap().bypassed, 1);
        assert_eq!(p.deliver_session_egress(&[inbound_c.recv().await.unwrap()]).unwrap(), 1);
        let mut buf = [0u8; 64];
        let (length, sender) = socket.recv_from(&mut buf).unwrap();
        assert_eq!(sender, (RIGHT, remote_port).into());
        assert_eq!(&buf[..length], reply);
        println!("native_c4_kernel_tun=PASS c1_c3_udp_both_directions=PASS peer_c4=mock physical_gate=NOT_RUN");
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn bound_udp_crosses_real_client_pumps_and_revocation_blocks_delivery() {
    timeout(DEADLINE, async {
        let Pair {
            bound: [c, s],
            trust: [ct, st],
            authority,
            mut snapshot,
            _endpoints,
        } = Pair::establish(true).await;
        let cap = NonZeroUsize::new(1).unwrap();
        let (client, mut inbound_c) =
            PeerSessionHandle::from_local_udp_quinn(c, ct.clone(), LEFT, RIGHT, cap).unwrap();
        let (server, mut inbound_s) =
            PeerSessionHandle::from_local_udp_quinn(s, st, RIGHT, LEFT, cap).unwrap();
        let mut client_events = client.subscribe();
        let mut server_events = server.subscribe();
        let a = Arc::new(MockTunDevice::new(DeviceGeneration(1), 1280, 8));
        let b = Arc::new(MockTunDevice::new(DeviceGeneration(1), 1280, 8));
        let mut p = ClientDataplane::new(a.clone(), bypass(), client.clone(), 4, classify);
        let mut q = ClientDataplane::new(b.clone(), bypass(), server.clone(), 4, classify);
        let forward = datagram(LEFT, RIGHT, b"one complete local UDP datagram\x00");
        a.push_inbound(forward.clone()).unwrap();
        assert_eq!(
            p.step_ingress(Instant::now()).unwrap(),
            StepStats {
                bypassed: 1,
                ..StepStats::default()
            }
        );
        assert_eq!(
            client.try_send_ip(&classify(&forward).unwrap()),
            Err(ErrorCode::Busy)
        );
        let recv = inbound_s.recv().await.unwrap();
        assert_eq!(
            (recv.flow_id, recv.class),
            (FlowId(17), TrafficClass::Realtime)
        );
        assert_eq!(q.deliver_session_egress(&[recv]).unwrap(), 1);
        assert_eq!(b.pop_outbound(), Some(forward.clone()));
        let wrong = datagram(LEFT, Ipv4Addr::new(100, 64, 0, 12), b"not the pinned peer");
        assert_eq!(
            client.try_send_ip(&classify(&wrong).unwrap()),
            Err(ErrorCode::Forbidden)
        );
        assert_eq!(
            client.try_send_ip(&classify(&vec![0; 2000].into()).unwrap()),
            Err(ErrorCode::InvalidLength)
        );
        a.push_inbound(wrong).unwrap();
        assert_eq!(p.step_ingress(Instant::now()).unwrap().rejected, 1);
        for purpose in [
            StreamPurpose::File,
            StreamPurpose::TcpSplit,
            StreamPurpose::Control,
        ] {
            assert!(matches!(
                client.open_stream(purpose).await,
                Err(ErrorCode::Forbidden)
            ));
        }

        let reply = datagram(RIGHT, LEFT, b"independent return payload");
        b.push_inbound(reply.clone()).unwrap();
        assert_eq!(q.step_ingress(Instant::now()).unwrap().bypassed, 1);
        let received = inbound_c.recv().await.unwrap();
        assert_eq!(
            p.deliver_session_egress(std::slice::from_ref(&received))
                .unwrap(),
            1
        );
        assert_eq!(a.pop_outbound(), Some(reply));
        b.push_inbound(datagram(RIGHT, LEFT, b"accepted before the live change"))
            .unwrap();
        assert_eq!(q.step_ingress(Instant::now()).unwrap().bypassed, 1);
        let queued = inbound_c.recv().await.unwrap();
        let mut at = Instant::now();
        for _ in 0..8 {
            p.proxy_mut().output = Some((at, queued.clone()));
            assert_eq!(p.flush_proxy(at).unwrap(), 1);
        }
        p.proxy_mut().output = Some((at, queued.clone()));
        assert_eq!(
            p.flush_proxy(at).unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
        // A valid blocked head precedes an invalid source and another valid reply.
        at = p.next_deadline().unwrap();
        assert_eq!(a.pop_outbound().as_ref(), Some(&queued.payload));
        let spoofed = datagram(LEFT, RIGHT, b"wrong direction");
        p.proxy_mut().output = Some((at, classify(&spoofed).unwrap()));
        assert_eq!(p.flush_proxy(at).unwrap(), 1);
        at = p.next_deadline().unwrap();
        p.proxy_mut().output = Some((at, queued.clone()));
        assert_eq!(
            p.flush_proxy(at).unwrap_err().kind(),
            std::io::ErrorKind::PermissionDenied
        );
        at = p.next_deadline().unwrap();
        assert_eq!(
            p.flush_proxy(at).unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
        let retry = p.next_deadline().unwrap();
        for _ in 0..8 {
            assert_eq!(a.pop_outbound().as_ref(), Some(&queued.payload));
        }
        snapshot.version += 1;
        snapshot.members.truncate(1);
        ct.write()
            .unwrap()
            .apply(&authority.sign_snapshot(&snapshot).unwrap(), now())
            .unwrap();
        assert_eq!(
            p.deliver_session_egress(&[queued]).unwrap_err().kind(),
            std::io::ErrorKind::PermissionDenied
        );
        assert_eq!(
            p.flush_proxy(retry).unwrap_err().kind(),
            std::io::ErrorKind::PermissionDenied
        );
        assert_eq!(p.next_deadline(), None);
        assert!(a.pop_outbound().is_none() && b.pop_outbound().is_none());
        assert_eq!(
            client_events.recv().await.unwrap(),
            SessionEvent::Closed(ErrorCode::Forbidden)
        );
        assert_eq!(
            server_events.recv().await.unwrap(),
            SessionEvent::Closed(ErrorCode::NotFound)
        );
        assert_eq!(
            client.try_send_ip(&classify(&forward).unwrap()),
            Err(ErrorCode::NotFound)
        );
    })
    .await
    .expect("local raw data deadline");
}

#[tokio::test]
async fn rejects_a_separate_verifier_and_a_connection_without_endpoint_provenance() {
    timeout(DEADLINE, async {
        for scoped in [false, true] {
            let Pair {
                bound: [c, _server],
                trust: [actual, _],
                authority,
                snapshot,
                _endpoints,
            } = Pair::establish(scoped).await;
            let supplied = if scoped {
                let mut spare = SnapshotVerifier::new(authority.peer_id(), NETWORK, 0).unwrap();
                spare
                    .apply(&authority.sign_snapshot(&snapshot).unwrap(), now())
                    .unwrap();
                Arc::new(RwLock::new(spare))
            } else {
                actual
            };
            assert!(matches!(
                PeerSessionHandle::from_local_udp_quinn(
                    c,
                    supplied,
                    LEFT,
                    RIGHT,
                    NonZeroUsize::MIN,
                ),
                Err(ErrorCode::Forbidden)
            ));
        }
    })
    .await
    .expect("local raw scope negative deadline");
}

//! S3-3 production TCP Split ingress boundary replays and live QUIC v2 + RemoteSplitConnector E2E.

use std::{
    collections::VecDeque,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::Arc,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use ara_identity::{BindContext, DeviceKey, SnapshotVerifier};
use ara_transport::{BoundQuinnSession, PeerQuinnEndpoint, QuinnSession};

async fn authorize_v2_path(
    session: QuinnSession,
    key: &DeviceKey,
    context: BindContext,
    trust: &SnapshotVerifier,
    expected_alpn: &[u8],
    timeout: Duration,
) -> Result<BoundQuinnSession, ErrorCode> {
    let bound = session.authorize(key, context, trust, timeout).await?;
    if let Err(err) = bound.require_alpn(expected_alpn) {
        bound.close(err);
        return Err(err);
    }
    Ok(bound)
}
use ara_proto::{
    ErrorCode, FlowId, IpPacket, PathId, PeerId, SessionId, TrafficClass,
    control::{Member, NetworkSnapshot},
    mux::{ALPN_PEER_V2, SplitOpenReply},
};
use ara_proxy::{
    TcpDisposition, TcpSplitIngress,
    split::{
        FlowScope, MAX_TOMBSTONES_PER_SCOPE, ProductionTcpSplitIngress, RemoteSplitConnector,
        SplitAccessPolicy, SplitPolicyEngine, SplitPolicyWindow, TOMBSTONE_TTL,
        is_valid_remote_target,
    },
};
use bytes::Bytes;
use etherparse::PacketBuilder;
use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use rustls::{
    ClientConfig, RootCertStore, ServerConfig, server::WebPkiClientVerifier, version::TLS13,
};
use smoltcp::{
    iface::{Config, Interface, SocketSet},
    phy::{self, Device, DeviceCapabilities, Medium},
    socket::tcp::{RecvError, Socket, SocketBuffer},
    time::Instant as Tick,
    wire::{HardwareAddress, IpAddress, IpCidr, Ipv4Address},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
};

struct TestPolicy {
    deny_dst: Option<SocketAddr>,
    allow_split: bool,
}

impl SplitAccessPolicy for TestPolicy {
    fn allows_flow(
        &self,
        _scope: FlowScope,
        _src: SocketAddr,
        dst: SocketAddr,
    ) -> Result<(), ErrorCode> {
        if self.deny_dst == Some(dst) {
            return Err(ErrorCode::Forbidden);
        }
        Ok(())
    }

    fn user_allows_split(&self, _scope: FlowScope, _dst: SocketAddr) -> bool {
        self.allow_split
    }
}

fn tcp_pkt(
    src: [u8; 4],
    src_port: u16,
    dst: [u8; 4],
    dst_port: u16,
    syn: bool,
    ack: bool,
) -> IpPacket {
    let mut b = PacketBuilder::ipv4(src, dst, 64).tcp(src_port, dst_port, 1000, 64_240);
    if syn {
        b = b.syn();
    }
    if ack {
        b = b.ack(2000);
    }
    let mut out = Vec::new();
    b.write(&mut out, &[]).unwrap();
    IpPacket {
        flow_id: FlowId(1),
        class: TrafficClass::Interactive,
        payload: Bytes::from(out),
    }
}

fn frag_tcp_pkt(src: [u8; 4], dst: [u8; 4]) -> IpPacket {
    let mut raw = tcp_pkt(src, 40000, dst, 443, true, false).payload.to_vec();
    // Set IPv4 More-Fragments flag (0x2000) and recompute header checksum.
    raw[6] = 0x20;
    raw[7] = 0x00;
    raw[10] = 0;
    raw[11] = 0;
    let mut sum = 0u32;
    for chunk in raw[..20].chunks_exact(2) {
        sum += u32::from(u16::from_be_bytes([chunk[0], chunk[1]]));
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    let cksum = !(sum as u16);
    raw[10..12].copy_from_slice(&cksum.to_be_bytes());
    IpPacket {
        flow_id: FlowId(1),
        class: TrafficClass::Interactive,
        payload: Bytes::from(raw),
    }
}

#[test]
fn policy_engine_boundary_replays_match_contract_05() {
    // 5% loss: 2s stays Raw, 3rd consecutive second turns Split.
    let mut p = SplitPolicyEngine::default();
    for s in 1..=2 {
        assert!(!p.record_window(SplitPolicyWindow {
            window_sec: s,
            sent_packets: 100,
            lost_packets: 5,
            avg_rtt: Some(Duration::from_millis(20)),
            tcp_degraded: false,
        }));
    }
    assert!(p.record_window(SplitPolicyWindow {
        window_sec: 3,
        sent_packets: 100,
        lost_packets: 5,
        avg_rtt: Some(Duration::from_millis(20)),
        tcp_degraded: false,
    }));

    // 1% exact loss (1/100) for 30s must NOT recover to Raw.
    for s in 4..=33 {
        assert!(p.record_window(SplitPolicyWindow {
            window_sec: s,
            sent_packets: 100,
            lost_packets: 1,
            avg_rtt: Some(Duration::from_millis(20)),
            tcp_degraded: false,
        }));
    }
    // Strictly <1% (9/1000) for 29s stays Split; 30th recovers to Raw.
    for s in 34..=62 {
        assert!(p.record_window(SplitPolicyWindow {
            window_sec: s,
            sent_packets: 1000,
            lost_packets: 9,
            avg_rtt: Some(Duration::from_millis(20)),
            tcp_degraded: false,
        }));
    }
    assert!(!p.record_window(SplitPolicyWindow {
        window_sec: 63,
        sent_packets: 1000,
        lost_packets: 9,
        avg_rtt: Some(Duration::from_millis(20)),
        tcp_degraded: false,
    }));

    // 2% + 80ms RTT: 4s Raw, 5th Split; None RTT breaks streak; gap resets streak.
    let mut p2 = SplitPolicyEngine::default();
    for s in 1..=4 {
        assert!(!p2.record_window(SplitPolicyWindow {
            window_sec: s,
            sent_packets: 100,
            lost_packets: 2,
            avg_rtt: Some(Duration::from_millis(80)),
            tcp_degraded: false,
        }));
    }
    // Gap at sec 6 breaks streak.
    assert!(!p2.record_window(SplitPolicyWindow {
        window_sec: 6,
        sent_packets: 100,
        lost_packets: 2,
        avg_rtt: Some(Duration::from_millis(80)),
        tcp_degraded: false,
    }));
    // Empty window breaks streak.
    assert!(!p2.record_window(SplitPolicyWindow {
        window_sec: 7,
        sent_packets: 0,
        lost_packets: 0,
        avg_rtt: None,
        tcp_degraded: false,
    }));
    // 5 consecutive valid windows trigger Split.
    for s in 8..=11 {
        assert!(!p2.record_window(SplitPolicyWindow {
            window_sec: s,
            sent_packets: 100,
            lost_packets: 2,
            avg_rtt: Some(Duration::from_millis(80)),
            tcp_degraded: false,
        }));
    }
    assert!(p2.record_window(SplitPolicyWindow {
        window_sec: 12,
        sent_packets: 100,
        lost_packets: 2,
        avg_rtt: Some(Duration::from_millis(80)),
        tcp_degraded: false,
    }));
    // force_raw only blocks new SYNs without clearing split_active.
    p2.set_force_raw(true);
    assert!(!p2.should_split_new_syn(true));
    assert!(p2.is_split_active());
    p2.set_force_raw(false);
    assert!(p2.should_split_new_syn(true));
}

#[test]
fn syn_retransmit_tombstones_scope_pause_and_ip_fragments() {
    let t0 = Instant::now();
    let scope_a = FlowScope {
        network_id: [1; 16],
        peer_id: PeerId([2; 32]),
        generation: 1,
    };
    let scope_b = FlowScope {
        peer_id: PeerId([3; 32]),
        ..scope_a
    };
    let denied = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 9)), 443);
    let mut ingress = ProductionTcpSplitIngress::new(
        scope_a,
        TestPolicy {
            deny_dst: Some(denied),
            allow_split: true,
        },
        t0,
    );

    // Native IPv4 fragment without resolved ports rejected, never bypassed.
    assert_eq!(
        ingress.ingest(&frag_tcp_pkt([10, 0, 0, 1], [10, 0, 0, 2]), t0),
        TcpDisposition::Rejected(ErrorCode::InvalidFrame)
    );
    // Non-SYN without flow record rejected, never bypassed.
    assert_eq!(
        ingress.ingest(
            &tcp_pkt([10, 0, 0, 1], 5000, [10, 0, 0, 2], 443, false, true),
            t0
        ),
        TcpDisposition::Rejected(ErrorCode::InvalidFrame)
    );
    // First SYN under Raw policy creates Raw flow and bypasses; switching to Split keeps Raw.
    let raw_syn = tcp_pkt([10, 0, 0, 1], 5001, [10, 0, 0, 2], 443, true, false);
    assert_eq!(ingress.ingest(&raw_syn, t0), TcpDisposition::Bypass);
    ingress.policy_mut().record_window(SplitPolicyWindow {
        window_sec: 1,
        sent_packets: 100,
        lost_packets: 10,
        avg_rtt: Some(Duration::from_millis(20)),
        tcp_degraded: true,
    });
    assert_eq!(ingress.ingest(&raw_syn, t0), TcpDisposition::Bypass);
    assert!(ingress.pop_pending_open().is_none());

    // New SYN under Split policy opens exactly 1 stream even across SYN retransmit + policy flip.
    let split_syn = tcp_pkt([10, 0, 0, 1], 5002, [10, 0, 0, 2], 443, true, false);
    assert_eq!(ingress.ingest(&split_syn, t0), TcpDisposition::Consumed);
    let open = ingress.pop_pending_open().unwrap();
    assert!(ingress.budget_used_bytes() > 0);
    assert_eq!(ingress.ingest(&split_syn, t0), TcpDisposition::Consumed);
    assert!(ingress.pop_pending_open().is_none());

    // Remote rejection emits RST, releases budget, and keeps tombstone blocking fallback to Raw.
    ingress.notify_open_result(
        open.header.flow_id,
        SplitOpenReply::Err(ErrorCode::Forbidden),
        t0,
    );
    assert_eq!(ingress.budget_used_bytes(), 0);
    assert!(ingress.poll(t0).is_some()); // RST emitted toward local stack
    assert_eq!(
        ingress.ingest(&split_syn, t0 + Duration::from_secs(1)),
        TcpDisposition::Rejected(ErrorCode::Forbidden)
    );
    // After tombstone TTL expires, a new attempt can run.
    assert_eq!(
        ingress.ingest(&split_syn, t0 + TOMBSTONE_TTL + Duration::from_secs(1)),
        TcpDisposition::Consumed
    );
    ingress.revoke_scope(
        scope_a,
        ErrorCode::Forbidden,
        t0 + TOMBSTONE_TTL + Duration::from_secs(2),
    );
    assert_eq!(ingress.budget_used_bytes(), 0);

    // Exhaust tombstone table for scope_a -> pauses new flows in scope_a while scope_b still proceeds.
    let t1 = t0 + Duration::from_secs(300);
    while ingress.poll(t1).is_some() {}
    for port in 10_000..10_000 + MAX_TOMBSTONES_PER_SCOPE as u16 {
        let p = tcp_pkt([10, 0, 0, 1], port, [10, 0, 0, 9], 443, true, false);
        assert_eq!(
            ingress.ingest(&p, t1),
            TcpDisposition::Rejected(ErrorCode::Forbidden)
        );
    }
    // Trigger one more rejected SYN to cross MAX_TOMBSTONES_PER_SCOPE and pause scope_a.
    assert!(!ingress.is_scope_paused(scope_a));
    let overflow_a = tcp_pkt([10, 0, 0, 1], 40_001, [10, 0, 0, 9], 443, true, false);
    assert_eq!(
        ingress.ingest(&overflow_a, t1),
        TcpDisposition::Rejected(ErrorCode::Forbidden)
    );
    assert!(ingress.is_scope_paused(scope_a));
    assert_eq!(
        ingress.ingest(
            &tcp_pkt([10, 0, 0, 1], 40_002, [10, 0, 0, 2], 443, true, false),
            t1
        ),
        TcpDisposition::Rejected(ErrorCode::Busy)
    );
    ingress.set_active_scope(scope_b);
    let same_tuple_b = tcp_pkt([10, 0, 0, 1], 40_002, [10, 0, 0, 2], 443, true, false);
    assert_eq!(ingress.ingest(&same_tuple_b, t1), TcpDisposition::Consumed);
    let open_b = ingress.pop_pending_open().unwrap();
    let syn_ack_b = ingress.poll(t1).unwrap();
    assert_eq!(syn_ack_b.flow_id, open_b.header.flow_id);
    assert_ne!(syn_ack_b.flow_id, FlowId(0));
    // Revoking exhausted scope_a must NOT lift scope_a's paused admission flag!
    ingress.revoke_scope(scope_a, ErrorCode::Forbidden, t1);
    assert!(ingress.is_scope_paused(scope_a));
    // Same 5-tuple in a third scope_c must not collide with scope_b's shard/FlowId.
    let scope_c = FlowScope {
        peer_id: PeerId([4; 32]),
        ..scope_a
    };
    ingress.set_active_scope(scope_c);
    assert_eq!(ingress.ingest(&same_tuple_b, t1), TcpDisposition::Consumed);
    let open_c = ingress.pop_pending_open().unwrap();
    assert_ne!(open_c.header.flow_id, open_b.header.flow_id);
    let syn_ack_c = ingress.poll(t1).unwrap();
    assert_eq!(syn_ack_c.flow_id, open_c.header.flow_id);
    ingress.revoke_scope(scope_b, ErrorCode::Unspecified, t1);
    ingress.revoke_scope(scope_c, ErrorCode::Unspecified, t1);
    assert_eq!(ingress.budget_used_bytes(), 0);
    // Advancing past TOMBSTONE_TTL clears expired tombstones and lifts scope_a's pause.
    let t2 = t1 + TOMBSTONE_TTL + Duration::from_secs(1);
    ingress.set_active_scope(scope_a);
    assert_eq!(
        ingress.ingest(
            &tcp_pkt([10, 0, 0, 1], 40_003, [10, 0, 0, 2], 443, true, false),
            t2
        ),
        TcpDisposition::Consumed
    );
    assert!(!ingress.is_scope_paused(scope_a));
    let _ = ingress.pop_pending_open();
    while ingress.poll(t2).is_some() {}
    ingress.revoke_scope(scope_a, ErrorCode::Unspecified, t2);
    // Also verify IPv4-mapped IPv6 loopback is rejected by is_valid_remote_target.
    assert!(!is_valid_remote_target(
        "[::ffff:127.0.0.1]:443".parse().unwrap()
    ));
    assert!(!is_valid_remote_target(
        "255.255.255.255:443".parse().unwrap()
    ));
}

struct ClientDev {
    rx: VecDeque<Vec<u8>>,
    tx: VecDeque<Bytes>,
}
struct ClientRx(Vec<u8>);
struct ClientTx<'a>(&'a mut VecDeque<Bytes>);
impl phy::RxToken for ClientRx {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        f(&self.0)
    }
}
impl phy::TxToken for ClientTx<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        let mut buf = vec![0u8; len];
        let r = f(&mut buf);
        self.0.push_back(Bytes::from(buf));
        r
    }
}
impl Device for ClientDev {
    type RxToken<'a> = ClientRx;
    type TxToken<'a> = ClientTx<'a>;
    fn receive(&mut self, _t: Tick) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        Some((ClientRx(self.rx.pop_front()?), ClientTx(&mut self.tx)))
    }
    fn transmit(&mut self, _t: Tick) -> Option<Self::TxToken<'_>> {
        Some(ClientTx(&mut self.tx))
    }
    fn capabilities(&self) -> DeviceCapabilities {
        let mut c = DeviceCapabilities::default();
        c.medium = Medium::Ip;
        c.max_transmission_unit = 1200;
        c
    }
}

fn build_v2_endpoint(local: &DeviceKey, peer: &DeviceKey) -> PeerQuinnEndpoint {
    let (lc, lk) = local.tls_identity().unwrap();
    let (pc, _) = peer.tls_identity().unwrap();
    let mut roots = RootCertStore::empty();
    roots.add(pc).unwrap();
    #[expect(deprecated, reason = "workspace pins rustls to ring")]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut client_tls = ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&TLS13])
        .unwrap()
        .with_root_certificates(roots.clone())
        .with_client_auth_cert(vec![lc.clone()], lk.clone_key())
        .unwrap();
    client_tls.alpn_protocols = vec![ALPN_PEER_V2.to_vec()];
    let mut server_tls = ServerConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&TLS13])
        .unwrap()
        .with_client_cert_verifier(
            WebPkiClientVerifier::builder_with_provider(roots.into(), provider)
                .build()
                .unwrap(),
        )
        .with_single_cert(vec![lc], lk)
        .unwrap();
    server_tls.alpn_protocols = vec![ALPN_PEER_V2.to_vec()];
    PeerQuinnEndpoint::dual(
        "127.0.0.1:0".parse().unwrap(),
        quinn::ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(server_tls).unwrap())),
        quinn::ClientConfig::new(Arc::new(QuicClientConfig::try_from(client_tls).unwrap())),
    )
    .unwrap()
}

fn make_trust(a: &DeviceKey, b: &DeviceKey, net: [u8; 16]) -> SnapshotVerifier {
    let auth = DeviceKey::generate().unwrap();
    let mut trust = SnapshotVerifier::new(auth.peer_id(), net, 0).unwrap();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let snap = NetworkSnapshot {
        network_id: net.to_vec().into(),
        version: 1,
        expires_at_unix_secs: now + 60,
        members: [a.peer_id(), b.peer_id()]
            .iter()
            .enumerate()
            .map(|(i, id)| Member {
                peer_id: id.0.to_vec().into(),
                virtual_ip: vec![10, 42, 0, i as u8 + 1].into(),
                allow_files: true,
            })
            .collect(),
        subnet_cidr: None,
        denied_pairs: Vec::new(),
    };
    trust
        .apply(&auth.sign_snapshot(&snap).unwrap(), now)
        .unwrap();
    trust
}

#[tokio::test]
async fn end_to_end_smoltcp_quinn_v2_remote_connector_half_close_and_isolation() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_addr = listener.local_addr().unwrap();
    assert!(!is_valid_remote_target(target_addr));

    // Spawn echo-with-half-close backend server.
    let server_task = tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.unwrap();
        let mut req = Vec::new();
        sock.read_to_end(&mut req).await.unwrap();
        assert_eq!(req, b"hello-over-split");
        sock.write_all(b"final-reply-after-fin").await.unwrap();
        sock.shutdown().await.unwrap();
    });

    let key_a = DeviceKey::from_seed(&[0x51; 32]);
    let key_b = DeviceKey::from_seed(&[0x52; 32]);
    let net = [0xee; 16];
    let trust = make_trust(&key_a, &key_b, net);
    let ep_a = build_v2_endpoint(&key_a, &key_b);
    let ep_b = build_v2_endpoint(&key_b, &key_a);
    let ctx = BindContext {
        network_id: net,
        session_id: SessionId([0xff; 16]),
        path_id: PathId(1),
        generation: 1,
        client: key_a.peer_id(),
        client_epoch: 1,
        server: key_b.peer_id(),
        server_epoch: 1,
    };
    let timeout = Duration::from_secs(5);
    let (cs, ss) = tokio::try_join!(
        ep_a.connect(ep_b.local_addr().unwrap(), timeout),
        ep_b.accept(timeout),
    )
    .unwrap();
    let (c, s) = tokio::try_join!(
        authorize_v2_path(cs, &key_a, ctx, &trust, ALPN_PEER_V2, timeout),
        authorize_v2_path(ss, &key_b, ctx, &trust, ALPN_PEER_V2, timeout),
    )
    .unwrap();

    let s = Arc::new(s);
    let s_srv = s.clone();
    // Start RemoteSplitConnector on peer B: first stream rejects unauthorized target, second serves target_addr.
    let remote_task = tokio::spawn(async move {
        let denied_stream = s_srv.accept_stream().await.unwrap();
        let denied_res = RemoteSplitConnector::serve_split_stream(
            denied_stream,
            key_a.peer_id(),
            move |_, dst| {
                if dst == target_addr {
                    Ok(())
                } else {
                    Err(ErrorCode::Forbidden)
                }
            },
            Duration::from_secs(2),
        )
        .await;
        assert_eq!(denied_res, Err(ErrorCode::Forbidden));

        let stream = s_srv.accept_stream().await.unwrap();
        RemoteSplitConnector::serve_split_stream(
            stream,
            key_a.peer_id(),
            move |_, dst| {
                if dst == target_addr {
                    Ok(())
                } else {
                    Err(ErrorCode::Forbidden)
                }
            },
            Duration::from_secs(2),
        )
        .await
        .unwrap()
    });

    // Unauthorized target must receive SplitOpenReply::Err(Forbidden) without connecting.
    let mut bad_stream = c.open_stream().await.unwrap();
    let bad_hdr = ara_proto::mux::SplitOpenHeader {
        flow_id: FlowId(99),
        endpoint: ara_proto::mux::SplitEndpoint::V4 {
            src: [10, 42, 0, 1],
            dst: [10, 42, 0, 99],
        },
        src_port: 44444,
        dst_port: 443,
    };
    bad_stream.write_all(&bad_hdr.encode()).await.unwrap();
    let mut bad_reply = [0u8; 1];
    bad_stream.read_exact(&mut bad_reply).await.unwrap();
    assert_eq!(
        SplitOpenReply::decode(bad_reply[0]),
        Ok(SplitOpenReply::Err(ErrorCode::Forbidden))
    );

    // Local simulated smoltcp client connects to target_addr through ProductionTcpSplitIngress.
    let t0 = Instant::now();
    let scope = FlowScope {
        network_id: net,
        peer_id: key_b.peer_id(),
        generation: 1,
    };
    let mut ingress = ProductionTcpSplitIngress::new(
        scope,
        TestPolicy {
            deny_dst: None,
            allow_split: true,
        },
        t0,
    );
    ingress.policy_mut().record_window(SplitPolicyWindow {
        window_sec: 1,
        sent_packets: 10,
        lost_packets: 1,
        avg_rtt: Some(Duration::from_millis(20)),
        tcp_degraded: true,
    });

    // Open a stalled flow 1 (never read/written) to verify flow 2 still progresses independently.
    let stalled_syn = tcp_pkt([10, 42, 0, 1], 45000, [10, 42, 0, 2], 443, true, false);
    assert_eq!(ingress.ingest(&stalled_syn, t0), TcpDisposition::Consumed);
    let stalled_open = ingress.pop_pending_open().unwrap();
    let stalled_syn_ack = ingress.poll(t0).unwrap();
    assert_eq!(stalled_syn_ack.flow_id, stalled_open.header.flow_id);

    let mut c_dev = ClientDev {
        rx: VecDeque::new(),
        tx: VecDeque::new(),
    };
    let mut c_iface = Interface::new(Config::new(HardwareAddress::Ip), &mut c_dev, Tick::ZERO);
    c_iface.update_ip_addrs(|ips| {
        ips.push(IpCidr::new(
            IpAddress::Ipv4(Ipv4Address::new(10, 42, 0, 1)),
            24,
        ))
        .unwrap();
    });
    c_iface
        .routes_mut()
        .add_default_ipv4_route(Ipv4Address::new(10, 42, 0, 1))
        .unwrap();
    let mut c_sockets = SocketSet::new(Vec::new());
    let mut c_sock = Socket::new(
        SocketBuffer::new(vec![0u8; 8192]),
        SocketBuffer::new(vec![0u8; 8192]),
    );
    c_sock.set_ack_delay(None);
    c_sock
        .connect(
            c_iface.context(),
            (
                IpAddress::Ipv4(Ipv4Address::new(127, 0, 0, 1)),
                target_addr.port(),
            ),
            (IpAddress::Ipv4(Ipv4Address::new(10, 42, 0, 1)), 45001),
        )
        .unwrap();
    let ch = c_sockets.add(c_sock);

    let pump = |now: Instant,
                c_iface: &mut Interface,
                c_dev: &mut ClientDev,
                c_sockets: &mut SocketSet<'static>,
                ingress: &mut ProductionTcpSplitIngress<TestPolicy>| {
        let tick = Tick::from_micros(now.saturating_duration_since(t0).as_micros() as i64);
        for _ in 0..8 {
            c_iface.poll(tick, c_dev, c_sockets);
            while let Some(pkt) = c_dev.tx.pop_front() {
                let d = ingress.ingest(
                    &IpPacket {
                        flow_id: FlowId(1),
                        class: TrafficClass::Interactive,
                        payload: pkt,
                    },
                    now,
                );
                assert_eq!(d, TcpDisposition::Consumed);
            }
            while let Some(reply) = ingress.poll(now) {
                assert_ne!(reply.flow_id, FlowId(0));
                c_dev.rx.push_back(reply.payload.to_vec());
            }
            c_iface.poll(tick, c_dev, c_sockets);
            if c_dev.tx.is_empty() && c_dev.rx.is_empty() {
                break;
            }
        }
    };

    pump(t0, &mut c_iface, &mut c_dev, &mut c_sockets, &mut ingress);
    let open = ingress.pop_pending_open().unwrap();
    let mut quic_stream = c.open_stream().await.unwrap();
    quic_stream.write_all(&open.header.encode()).await.unwrap();
    let mut reply_byte = [0u8; 1];
    quic_stream.read_exact(&mut reply_byte).await.unwrap();
    assert_eq!(
        SplitOpenReply::decode(reply_byte[0]),
        Ok(SplitOpenReply::Ok)
    );
    ingress.notify_open_result(open.header.flow_id, SplitOpenReply::Ok, Instant::now());

    // Client sends payload and half-closes (FIN) BEFORE reading server's reply.
    {
        let s = c_sockets.get_mut::<Socket>(ch);
        s.send_slice(b"hello-over-split").unwrap();
        s.close();
    }
    let mut buf = [0u8; 256];
    let mut client_recv = Vec::new();
    let mut local_eof_sent = false;
    let mut remote_eof_seen = false;
    let mut up_forwarded_bytes = 0usize;
    let (mut q_rx, mut q_tx) = quic_stream.into_inner();
    let mut q_buf = [0u8; 256];
    for _ in 0..200 {
        let now = Instant::now();
        pump(now, &mut c_iface, &mut c_dev, &mut c_sockets, &mut ingress);
        if !local_eof_sent {
            match ingress
                .read_from_local(open.header.flow_id, &mut buf, now)
                .unwrap()
            {
                Some(n) if n > 0 => {
                    q_tx.write_all(&buf[..n]).await.unwrap();
                    up_forwarded_bytes += n;
                }
                None => {
                    q_tx.shutdown().await.unwrap();
                    local_eof_sent = true;
                }
                _ => {}
            }
        }
        if !remote_eof_seen {
            match tokio::time::timeout(Duration::from_millis(20), q_rx.read(&mut q_buf)).await {
                Ok(Ok(0)) => {
                    let _ = ingress.close_local_write(open.header.flow_id, now);
                    remote_eof_seen = true;
                }
                Ok(Ok(n)) => {
                    let wrote = ingress
                        .write_to_local(open.header.flow_id, &q_buf[..n], now)
                        .unwrap();
                    assert_eq!(wrote, n);
                }
                Ok(Err(err)) => panic!("q_rx error: {err}"),
                Err(_) => {}
            }
        }
        let s = c_sockets.get_mut::<Socket>(ch);
        if s.can_recv() {
            let mut tmp = [0u8; 128];
            let n = s.recv_slice(&mut tmp).unwrap();
            client_recv.extend_from_slice(&tmp[..n]);
        } else if matches!(s.recv_slice(&mut []), Err(RecvError::Finished)) && remote_eof_seen {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }

    assert_eq!(
        client_recv,
        b"final-reply-after-fin",
        "up_forwarded_bytes={up_forwarded_bytes} local_eof_sent={local_eof_sent} remote_eof_seen={remote_eof_seen} state={:?} remote_done={} server_done={}",
        c_sockets.get::<Socket>(ch).state(),
        remote_task.is_finished(),
        server_task.is_finished()
    );
    let (up, down) = tokio::time::timeout(timeout, remote_task)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(up, b"hello-over-split".len() as u64);
    assert_eq!(down, b"final-reply-after-fin".len() as u64);
    server_task.await.unwrap();
    ingress.abort_flow(open.header.flow_id, ErrorCode::Unspecified, Instant::now());
    assert_eq!(ingress.live_split_flows(), 1);
    ingress.abort_flow(
        stalled_open.header.flow_id,
        ErrorCode::Unspecified,
        Instant::now(),
    );
    assert_eq!(ingress.live_split_flows(), 0);
    assert_eq!(ingress.budget_used_bytes(), 0);
    c.close(ErrorCode::NotFound);
    s.close(ErrorCode::NotFound);
    ep_a.close(ErrorCode::NotFound);
    ep_b.close(ErrorCode::NotFound);
}

#[test]
fn closed_socket_preserves_unread_tail_until_drained_then_reaps() {
    let t0 = Instant::now();
    let scope = FlowScope {
        network_id: [1; 16],
        peer_id: PeerId([2; 32]),
        generation: 1,
    };
    let mut ingress = ProductionTcpSplitIngress::new(
        scope,
        TestPolicy {
            deny_dst: None,
            allow_split: true,
        },
        t0,
    );
    ingress.policy_mut().record_window(SplitPolicyWindow {
        window_sec: 1,
        sent_packets: 10,
        lost_packets: 1,
        avg_rtt: Some(Duration::from_millis(20)),
        tcp_degraded: true,
    });

    let mut c_dev = ClientDev {
        rx: VecDeque::new(),
        tx: VecDeque::new(),
    };
    let mut c_iface = Interface::new(Config::new(HardwareAddress::Ip), &mut c_dev, Tick::ZERO);
    c_iface.update_ip_addrs(|ips| {
        ips.push(IpCidr::new(
            IpAddress::Ipv4(Ipv4Address::new(10, 42, 0, 1)),
            24,
        ))
        .unwrap();
    });
    c_iface
        .routes_mut()
        .add_default_ipv4_route(Ipv4Address::new(10, 42, 0, 1))
        .unwrap();
    let mut c_sockets = SocketSet::new(Vec::new());
    let mut c_sock = Socket::new(
        SocketBuffer::new(vec![0u8; 8192]),
        SocketBuffer::new(vec![0u8; 8192]),
    );
    c_sock.set_ack_delay(None);
    c_sock
        .connect(
            c_iface.context(),
            (IpAddress::Ipv4(Ipv4Address::new(10, 42, 0, 2)), 443),
            (IpAddress::Ipv4(Ipv4Address::new(10, 42, 0, 1)), 45010),
        )
        .unwrap();
    let ch = c_sockets.add(c_sock);

    let pump = |now: Instant,
                c_iface: &mut Interface,
                c_dev: &mut ClientDev,
                c_sockets: &mut SocketSet<'static>,
                ingress: &mut ProductionTcpSplitIngress<TestPolicy>| {
        let tick = Tick::from_micros(now.saturating_duration_since(t0).as_micros() as i64);
        for _ in 0..8 {
            c_iface.poll(tick, c_dev, c_sockets);
            while let Some(pkt) = c_dev.tx.pop_front() {
                let d = ingress.ingest(
                    &IpPacket {
                        flow_id: FlowId(1),
                        class: TrafficClass::Interactive,
                        payload: pkt,
                    },
                    now,
                );
                assert_eq!(d, TcpDisposition::Consumed);
            }
            while let Some(reply) = ingress.poll(now) {
                assert_ne!(reply.flow_id, FlowId(0));
                c_dev.rx.push_back(reply.payload.to_vec());
            }
            c_iface.poll(tick, c_dev, c_sockets);
            if c_dev.tx.is_empty() && c_dev.rx.is_empty() {
                break;
            }
        }
    };

    pump(t0, &mut c_iface, &mut c_dev, &mut c_sockets, &mut ingress);
    let open = ingress.pop_pending_open().unwrap();
    let flow_id = open.header.flow_id;
    ingress.notify_open_result(flow_id, SplitOpenReply::Ok, t0);

    // Client sends tail payload and half-closes BEFORE ingress reads from the socket.
    let payload = b"tail-bytes-before-close";
    {
        let s = c_sockets.get_mut::<Socket>(ch);
        assert_eq!(s.send_slice(payload).unwrap(), payload.len());
        s.close();
    }
    let t1 = t0 + Duration::from_millis(10);
    pump(t1, &mut c_iface, &mut c_dev, &mut c_sockets, &mut ingress);

    // Ingress closes its write half (CloseWait -> LastAck) and pumps until client ACKs FIN (TimeWait)
    // and ingress ingests that final ACK (LastAck -> Closed with unread bytes still buffered).
    let t2 = t1 + Duration::from_millis(10);
    ingress.close_local_write(flow_id, t2).unwrap();
    pump(t2, &mut c_iface, &mut c_dev, &mut c_sockets, &mut ingress);
    assert_eq!(
        c_sockets.get::<Socket>(ch).state(),
        smoltcp::socket::tcp::State::TimeWait
    );

    // Closed socket with unread tail bytes must NOT be reaped prematurely.
    assert!(ingress.poll(t2).is_none());
    assert_eq!(ingress.live_split_flows(), 1);

    // Draining returns the exact unread tail bytes, then EOF, and next poll reaps the flow.
    let mut buf = [0u8; 64];
    let n = ingress.read_from_local(flow_id, &mut buf, t2).unwrap();
    assert_eq!(n, Some(payload.len()));
    assert_eq!(&buf[..payload.len()], payload);
    assert_eq!(ingress.read_from_local(flow_id, &mut buf, t2), Ok(None));

    let _ = ingress.poll(t2 + Duration::from_millis(10));
    assert_eq!(ingress.live_split_flows(), 0);
    assert_eq!(ingress.budget_used_bytes(), 0);
}

#[test]
fn perf06_per_peer_split_policy_isolates_clean_peer_from_degraded_peer_and_preserves_existing_flows()
 {
    let t0 = Instant::now();
    let peer_a = PeerId([0xaa; 32]);
    let peer_b = PeerId([0xbb; 32]);
    let scope_a = FlowScope {
        network_id: [1; 16],
        peer_id: peer_a,
        generation: 1,
    };
    let scope_b = FlowScope {
        network_id: [1; 16],
        peer_id: peer_b,
        generation: 1,
    };
    let mut ingress = ProductionTcpSplitIngress::new(
        scope_a,
        TestPolicy {
            deny_dst: None,
            allow_split: true,
        },
        t0,
    );

    // Existing raw flow on peer_b before loss must stay raw even after peer_b switches to Split.
    ingress.set_active_scope(scope_b);
    assert_eq!(
        ingress.ingest(
            &tcp_pkt([100, 64, 0, 1], 40001, [100, 64, 0, 2], 80, true, false),
            t0
        ),
        TcpDisposition::Bypass
    );

    // 3 s of 10% loss on peer_b activates Split only for peer_b; peer_a (0% loss) stays Raw.
    for sec in 1..=3u64 {
        ingress.record_peer_window(
            peer_a,
            SplitPolicyWindow {
                window_sec: sec,
                sent_packets: 100,
                lost_packets: 0,
                avg_rtt: Some(Duration::from_millis(40)),
                tcp_degraded: false,
            },
        );
        ingress.record_peer_window(
            peer_b,
            SplitPolicyWindow {
                window_sec: sec,
                sent_packets: 100,
                lost_packets: 10,
                avg_rtt: Some(Duration::from_millis(40)),
                tcp_degraded: false,
            },
        );
    }
    assert!(ingress.peer_split_active(peer_b));
    assert!(!ingress.peer_split_active(peer_a));

    ingress.set_active_scope(scope_a);
    assert_eq!(
        ingress.ingest(
            &tcp_pkt([100, 64, 0, 1], 40002, [100, 64, 0, 3], 443, true, false),
            t0
        ),
        TcpDisposition::Bypass
    );
    ingress.set_active_scope(scope_b);
    // Existing raw flow (40001) must NOT be hijacked into Split.
    assert_eq!(
        ingress.ingest(
            &tcp_pkt([100, 64, 0, 1], 40001, [100, 64, 0, 2], 80, false, true),
            t0
        ),
        TcpDisposition::Bypass
    );
    // New flow (40003) on degraded peer_b enters Split.
    assert_eq!(
        ingress.ingest(
            &tcp_pkt([100, 64, 0, 1], 40003, [100, 64, 0, 2], 443, true, false),
            t0
        ),
        TcpDisposition::Consumed
    );
    assert_eq!(ingress.live_split_flows(), 1);

    // Path reset / force_raw suppress new splits without hijacking the live Split flow (40003).
    ingress.reset_peer_policy(peer_b);
    assert!(!ingress.peer_split_active(peer_b));
    assert_eq!(
        ingress.ingest(
            &tcp_pkt([100, 64, 0, 1], 40003, [100, 64, 0, 2], 443, false, true),
            t0
        ),
        TcpDisposition::Consumed
    );
    assert_eq!(
        ingress.ingest(
            &tcp_pkt([100, 64, 0, 1], 40004, [100, 64, 0, 2], 443, true, false),
            t0
        ),
        TcpDisposition::Bypass
    );
    ingress.set_force_raw(true);
    ingress.record_peer_window(
        peer_a,
        SplitPolicyWindow {
            window_sec: 4,
            sent_packets: 100,
            lost_packets: 0,
            avg_rtt: Some(Duration::from_millis(40)),
            tcp_degraded: true,
        },
    );
    ingress.set_active_scope(scope_a);
    assert_eq!(
        ingress.ingest(
            &tcp_pkt([100, 64, 0, 1], 40005, [100, 64, 0, 3], 443, true, false),
            t0
        ),
        TcpDisposition::Bypass
    );
    ingress.set_active_scope(scope_b);
    assert_eq!(
        ingress.ingest(
            &tcp_pkt([100, 64, 0, 1], 40003, [100, 64, 0, 2], 443, false, true),
            t0
        ),
        TcpDisposition::Consumed
    );
}

#[test]
fn n10_split_shares_parent_memory_budget_and_releases_on_drop() {
    let shared = ara_core::scheduler::SharedMemoryBudget::new();
    let t0 = Instant::now();
    let peer = PeerId([0xaa; 32]);
    let scope = FlowScope {
        network_id: [1; 16],
        peer_id: peer,
        generation: 1,
    };
    {
        let mut ingress = ProductionTcpSplitIngress::new(
            scope,
            TestPolicy {
                deny_dst: None,
                allow_split: true,
            },
            t0,
        )
        .with_shared_budget(shared.clone());
        for sec in 1..=3u64 {
            ingress.record_peer_window(
                peer,
                SplitPolicyWindow {
                    window_sec: sec,
                    sent_packets: 100,
                    lost_packets: 10,
                    avg_rtt: Some(Duration::from_millis(40)),
                    tcp_degraded: false,
                },
            );
        }
        assert_eq!(
            ingress.ingest(
                &tcp_pkt([100, 64, 0, 1], 45001, [100, 64, 0, 2], 443, true, false),
                t0
            ),
            TcpDisposition::Consumed
        );
        assert!(shared.pool_used(ara_core::scheduler::MemoryPool::Split) > 0);
        assert_eq!(shared.total_used(), shared.pool_used(ara_core::scheduler::MemoryPool::Split));
    }
    assert_eq!(shared.pool_used(ara_core::scheduler::MemoryPool::Split), 0);
    assert_eq!(shared.total_used(), 0);
}

#[test]
fn p01_p02_p03_rejected_never_bypasses_closing_waits_for_final_ack_and_multi_peer_shards() {
    use etherparse::PacketBuilder;
    let build_tcp = |src: [u8; 4], sport: u16, dst: [u8; 4], dport: u16, seq: u32, ack: u32, syn: bool, fin: bool, is_ack: bool| {
        let mut b = PacketBuilder::ipv4(src, dst, 64).tcp(sport, dport, seq, 65535);
        if syn { b = b.syn(); }
        if fin { b = b.fin(); }
        if is_ack { b = b.ack(ack); }
        let mut out = Vec::new();
        b.write(&mut out, &[]).unwrap();
        IpPacket {
            flow_id: FlowId(1),
            class: TrafficClass::Interactive,
            payload: Bytes::from(out),
        }
    };

    let t0 = Instant::now();
    let scope = FlowScope {
        network_id: [1; 16],
        peer_id: PeerId([0x11; 32]),
        generation: 1,
    };
    let mut ingress = ProductionTcpSplitIngress::new(
        scope,
        TestPolicy {
            deny_dst: Some("100.64.0.99:443".parse().unwrap()),
            allow_split: true,
        },
        t0,
    );

    // P01: Denied SYN registers a managed tombstone; follow-up non-SYN never bypasses.
    let src_sa: SocketAddr = "100.64.0.1:41000".parse().unwrap();
    let denied_dst: SocketAddr = "100.64.0.99:443".parse().unwrap();
    assert_eq!(
        ingress.ingest(&build_tcp([100, 64, 0, 1], 41000, [100, 64, 0, 99], 443, 1, 0, true, false, false), t0),
        TcpDisposition::Rejected(ErrorCode::Forbidden)
    );
    assert!(ingress.has_managed_tuple(scope, src_sa, denied_dst));
    assert_eq!(
        ingress.ingest(&build_tcp([100, 64, 0, 1], 41000, [100, 64, 0, 99], 443, 2, 1, false, false, true), t0),
        TcpDisposition::Rejected(ErrorCode::Forbidden)
    );

    // P03: 24 distinct peers each get a shard without hitting the old 16-shard cap.
    let mut multi = ProductionTcpSplitIngress::new(
        scope,
        TestPolicy {
            deny_dst: None,
            allow_split: true,
        },
        t0,
    );
    for p in 1..=24u8 {
        let p_id = PeerId([p; 32]);
        multi.set_active_scope(FlowScope {
            network_id: [1; 16],
            peer_id: p_id,
            generation: 1,
        });
        for sec in 1..=3u64 {
            multi.record_peer_window(
                p_id,
                SplitPolicyWindow {
                    window_sec: sec,
                    sent_packets: 100,
                    lost_packets: 10,
                    avg_rtt: Some(Duration::from_millis(40)),
                    tcp_degraded: false,
                },
            );
        }
        assert_eq!(
            multi.ingest(&tcp_pkt([100, 64, 0, 1], 42000 + u16::from(p), [100, 64, 0, 2], 443, true, false), t0),
            TcpDisposition::Consumed
        );
    }
    assert_eq!(multi.shard_count(), 24);
    assert_eq!(multi.live_split_flows(), 24);

    // P02: Closing flow stays !is_flow_closed until peer's final ACK finishes smoltcp teardown.
    let peer_scope = FlowScope {
        network_id: [1; 16],
        peer_id: PeerId([1; 32]),
        generation: 1,
    };
    multi.set_active_scope(peer_scope);
    let open = multi.pop_pending_open().unwrap();
    let fid = open.header.flow_id;
    multi.notify_open_result(fid, SplitOpenReply::Ok, t0);
    let syn_ack = multi.poll(t0).unwrap();
    let sa_tcp = etherparse::Ipv4Slice::from_slice(&syn_ack.payload).unwrap();
    let sa_hdr = etherparse::TcpSlice::from_slice(sa_tcp.payload().payload).unwrap();
    let srv_seq = sa_hdr.sequence_number();
    let cli_seq = sa_hdr.acknowledgment_number();
    assert_eq!(
        multi.ingest(&build_tcp([100, 64, 0, 1], 42001, [100, 64, 0, 2], 443, cli_seq, srv_seq.wrapping_add(1), false, false, true), t0),
        TcpDisposition::Consumed
    );
    assert_eq!(
        multi.ingest(&build_tcp([100, 64, 0, 1], 42001, [100, 64, 0, 2], 443, cli_seq, srv_seq.wrapping_add(1), false, true, true), t0),
        TcpDisposition::Consumed
    );
    multi.close_local_write(fid, t0).unwrap();
    assert!(!multi.is_flow_closed(fid));
    assert_eq!(
        multi.ingest(&build_tcp([100, 64, 0, 1], 42001, [100, 64, 0, 2], 443, cli_seq.wrapping_add(1), srv_seq.wrapping_add(2), false, false, true), t0),
        TcpDisposition::Consumed
    );
    let _ = multi.poll(t0);
    assert!(multi.is_flow_closed(fid));
}

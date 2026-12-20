use ara_client::{ClientDataplane, StepStats};
use ara_core::{MockSession, PathStatsSnapshot, SessionEvent, StreamPurpose};
use ara_platform::{
    DesiredNetwork, DeviceGeneration, MockNetworkReconciler, NetworkChanged, NetworkReconciler,
};
use ara_proto::{
    ErrorCode, FlowId, IpPacket, PacketBuffer, PathId, PeerId, SessionId, TrafficClass,
    file::{CHUNK_SIZE, File, FileMessage, Offer},
};
use ara_proxy::{MockProxyIngress, TcpDisposition};
use ara_transfer::{
    TransferEngine, TransferEvent, TransferRequest, read_file_frame, write_file_frame,
};
use ara_transport::{TransportKind, mock_stream_pair};
use bytes::Bytes;
use ipnet::IpNet;
use std::{
    io::ErrorKind,
    time::{Duration, Instant},
};

const PEER: PeerId = PeerId([0x42; 32]);
const SESSION: SessionId = SessionId([0x24; 16]);

fn mock_classify(raw: &PacketBuffer) -> Result<IpPacket, ErrorCode> {
    let Some(&tag) = raw.first() else {
        return Err(ErrorCode::InvalidLength);
    };
    let class = match tag {
        b'G' => TrafficClass::Realtime,
        b'T' => TrafficClass::Interactive,
        b'B' => TrafficClass::Bulk,
        _ => return Err(ErrorCode::InvalidFrame),
    };
    Ok(IpPacket {
        flow_id: FlowId(u32::from(tag)),
        class,
        payload: raw.clone(),
    })
}

#[tokio::test]
async fn gate1_in_process_mock_e2e_across_tun_proxy_session_and_transfer() {
    let t0 = Instant::now();

    // 1. Reconcile managed TUN interface (C4).
    let mut reconciler = MockNetworkReconciler::new(16);
    let mut net_events = reconciler.observe();
    let desired = DesiredNetwork {
        addresses: vec!["100.64.0.10/10".parse::<IpNet>().unwrap()],
        routes: vec!["100.64.0.0/10".parse::<IpNet>().unwrap()],
        mtu: 1400,
        disable_offload: false,
    };
    let gen1 = reconciler.reconcile(&desired).unwrap();
    assert_eq!(gen1, DeviceGeneration(1));
    let tun1 = reconciler.device().unwrap();

    // 2. Establish mock peer session & fresh path telemetry (C3).
    let (session, mut session_driver) = MockSession::pair(PEER, SESSION, 16);
    let mut session_events = session.subscribe();
    session_driver.set_paths(vec![PathStatsSnapshot {
        path_id: PathId(1),
        transport: TransportKind::Quic,
        rtt: Duration::from_millis(18),
        jitter: Duration::from_millis(2),
        loss_ppm: 0,
        samples: 8,
        last_sample_at: Some(t0),
    }]);
    assert_eq!(session_events.try_recv(), Ok(SessionEvent::PathsChanged));
    assert!(session.snapshot().paths[0].is_fresh(t0, Duration::from_secs(1)));

    // 3. Configure TCP split proxy ingress (C5) with one scheduled host-bound packet.
    let proxy_reply = IpPacket {
        flow_id: FlowId(u32::from(b'T')),
        class: TrafficClass::Interactive,
        payload: PacketBuffer::from_static(b"T-tcp-split-ack"),
    };
    let deadline = t0 + Duration::from_millis(25);
    let proxy = MockProxyIngress {
        disposition: TcpDisposition::Bypass,
        output: Some((deadline, proxy_reply.clone())),
    };

    let mut dataplane =
        ClientDataplane::new(tun1.clone(), proxy, session.clone(), 8, mock_classify);
    assert_eq!(dataplane.next_deadline(), Some(deadline));

    // Bypass path: realtime game UDP packet goes TUN -> Proxy(Bypass) -> PeerSession.sent_ip.
    let game_pkt = PacketBuffer::from_static(b"G-voice-frame-01");
    let invalid_pkt = PacketBuffer::from_static(b"?-malformed");
    tun1.push_inbound(game_pkt.clone()).unwrap();
    tun1.push_inbound(invalid_pkt).unwrap();

    let stats = dataplane.step_ingress(t0).unwrap();
    assert_eq!(
        stats,
        StepStats {
            bypassed: 1,
            consumed: 0,
            rejected: 1,
            host_egress: 0,
        }
    );
    assert_eq!(session_driver.sent_ip.try_recv().unwrap().payload, game_pkt);
    assert!(tun1.pop_outbound().is_none());

    // Consumed + scheduled proxy egress at deadline; Rejected must never fall back to Bypass.
    dataplane.proxy_mut().disposition = TcpDisposition::Consumed;
    tun1.push_inbound(PacketBuffer::from_static(b"T-syn"))
        .unwrap();
    let stats_consumed = dataplane.step_ingress(deadline).unwrap();
    assert_eq!(
        stats_consumed,
        StepStats {
            bypassed: 0,
            consumed: 1,
            rejected: 0,
            host_egress: 1,
        }
    );
    assert!(session_driver.sent_ip.try_recv().is_err());
    assert_eq!(tun1.pop_outbound(), Some(proxy_reply.payload));
    assert_eq!(dataplane.next_deadline(), None);

    dataplane.proxy_mut().disposition = TcpDisposition::Rejected(ErrorCode::Busy);
    tun1.push_inbound(PacketBuffer::from_static(b"B-drop"))
        .unwrap();
    let stats_rejected = dataplane.step_ingress(deadline).unwrap();
    assert_eq!(stats_rejected.rejected, 1);
    assert!(session_driver.sent_ip.try_recv().is_err());

    // Both the blocked reply and a not-yet-due reply belong to the old device.
    let reply = |data| mock_classify(&PacketBuffer::from_static(data)).unwrap();
    for _ in 0..16 {
        dataplane.proxy_mut().output = Some((deadline, reply(b"T-fill")));
        assert_eq!(dataplane.flush_proxy(deadline).unwrap(), 1);
    }
    dataplane.proxy_mut().output = Some((deadline, reply(b"T-blocked")));
    assert_eq!(
        dataplane.flush_proxy(deadline).unwrap_err().kind(),
        ErrorKind::WouldBlock
    );
    let retry = dataplane.next_deadline().unwrap();
    dataplane.proxy_mut().output = Some((retry, reply(b"T-late")));

    // 4. DeviceLost triggers reconcile to generation 2 and restores dataplane I/O.
    reconciler.notify(NetworkChanged::DeviceLost);
    assert_eq!(net_events.try_recv(), Ok(NetworkChanged::DeviceLost));
    assert_eq!(
        dataplane.step_ingress(deadline).unwrap_err().kind(),
        ErrorKind::Interrupted
    );

    let gen2 = reconciler.reconcile(&desired).unwrap();
    assert_eq!(gen2, DeviceGeneration(2));
    let tun2 = reconciler.device().unwrap();
    dataplane.replace_tun(
        tun2.clone(),
        MockProxyIngress {
            disposition: TcpDisposition::Bypass,
            output: None,
        },
    );
    assert_eq!(dataplane.next_deadline(), None);
    assert_eq!(dataplane.flush_proxy(retry).unwrap(), 0);
    assert!(tun2.pop_outbound().is_none());
    assert_eq!(dataplane.next_deadline(), None);
    dataplane.proxy_mut().output = Some((retry, reply(b"T-new")));
    assert_eq!(dataplane.flush_proxy(retry).unwrap(), 1);
    assert_eq!(tun2.pop_outbound().unwrap(), "T-new");

    let inbound_from_peer = IpPacket {
        flow_id: FlowId(99),
        class: TrafficClass::Realtime,
        payload: PacketBuffer::from_static(b"G-peer-return"),
    };
    assert_eq!(
        dataplane
            .deliver_session_egress(std::slice::from_ref(&inbound_from_peer))
            .unwrap(),
        1
    );
    assert_eq!(tun2.pop_outbound(), Some(inbound_from_peer.payload));

    // 5. Concurrent TUN-bypassing file transfer over the same PeerSessionHandle (C6).
    let mut transfer = TransferEngine::new(8);
    let mut transfer_events = transfer.subscribe();
    let file_req = TransferRequest {
        display_name: "gate1-fixture.pak".to_owned(),
        size: 2 * 1024 * 1024,
        sha256: [0x5a; 32],
    };

    let (offered, mut remote_stream) = tokio::join!(
        transfer.offer(dataplane.session(), file_req.clone()),
        async {
            let req = session_driver.streams.recv().await.unwrap();
            assert_eq!(req.purpose, StreamPurpose::File);
            let (local, remote) = mock_stream_pair(4096);
            assert!(req.reply.send(Ok(local)).is_ok());
            remote
        }
    );
    let transfer_id = offered.unwrap();

    // File transfer traffic never touches TUN outbound or session IP datagrams.
    assert!(tun2.pop_outbound().is_none());
    assert!(session_driver.sent_ip.try_recv().is_err());

    assert_eq!(
        read_file_frame(&mut remote_stream).await.unwrap().unwrap(),
        FileMessage {
            transfer_id,
            body: Some(File::Offer(Offer {
                display_name: file_req.display_name.clone(),
                size: file_req.size,
                sha256: Bytes::copy_from_slice(&file_req.sha256),
            })),
        }
    );

    write_file_frame(
        &mut remote_stream,
        &FileMessage {
            transfer_id,
            body: Some(File::Accept(())),
        },
    )
    .await
    .unwrap();
    assert_eq!(
        transfer.recv_peer_event(transfer_id).await.unwrap(),
        TransferEvent::Accepted { transfer_id }
    );

    transfer.pause(transfer_id).await.unwrap();
    assert_eq!(
        read_file_frame(&mut remote_stream).await.unwrap().unwrap(),
        FileMessage {
            transfer_id,
            body: Some(File::FileCredit(0)),
        }
    );

    transfer.resume(transfer_id).await.unwrap();
    assert_eq!(
        read_file_frame(&mut remote_stream).await.unwrap().unwrap(),
        FileMessage {
            transfer_id,
            body: Some(File::FileCredit(u64::from(CHUNK_SIZE))),
        }
    );

    transfer.cancel(transfer_id).await.unwrap();
    assert_eq!(
        read_file_frame(&mut remote_stream).await.unwrap().unwrap(),
        FileMessage {
            transfer_id,
            body: Some(File::Cancel(ErrorCode::Unspecified as i32)),
        }
    );
    assert_eq!(read_file_frame(&mut remote_stream).await.unwrap(), None);

    assert!(matches!(
        transfer_events.try_recv(),
        Ok(TransferEvent::Offered { .. })
    ));
    assert_eq!(
        transfer_events.try_recv(),
        Ok(TransferEvent::Accepted { transfer_id })
    );
    assert_eq!(
        transfer_events.try_recv(),
        Ok(TransferEvent::Paused { transfer_id })
    );
    assert_eq!(
        transfer_events.try_recv(),
        Ok(TransferEvent::Resumed { transfer_id })
    );
    assert_eq!(
        transfer_events.try_recv(),
        Ok(TransferEvent::Cancelled {
            transfer_id,
            reason: ErrorCode::Unspecified,
        })
    );
}

#[test]
fn proxy_tail_survives_partial_send_would_block_and_session_egress() {
    use ara_platform::MockTunDevice;
    use ara_proxy::TcpSplitIngress;
    use std::sync::Arc;

    struct Replies(std::vec::IntoIter<IpPacket>);
    impl TcpSplitIngress for Replies {
        fn ingest(&mut self, _: &IpPacket, _: Instant) -> TcpDisposition {
            unreachable!()
        }

        fn poll(&mut self, _: Instant) -> Option<IpPacket> {
            self.0.next()
        }

        fn next_deadline(&self) -> Option<Instant> {
            None
        }
    }

    let tun = Arc::new(MockTunDevice::new(DeviceGeneration::INITIAL, 1400, 1));
    let (session, _driver) = MockSession::pair(PEER, SESSION, 1);
    let packet = |data| mock_classify(&PacketBuffer::from_static(data)).unwrap();
    let replies = Replies(vec![packet(b"T-first"), packet(b"T-second")].into_iter());
    let now = Instant::now();
    let mut pump = ClientDataplane::new(tun.clone(), replies, session, 2, mock_classify);

    assert_eq!(pump.flush_proxy(now).unwrap(), 1);
    assert_eq!(
        pump.flush_proxy(now).unwrap_err().kind(),
        ErrorKind::WouldBlock
    );
    assert_eq!(tun.pop_outbound().unwrap(), "T-first");
    assert_eq!(
        pump.deliver_session_egress(&[packet(b"G-peer")]).unwrap(),
        1
    );
    assert_eq!(tun.pop_outbound().unwrap(), "G-peer");
    let retry = pump.next_deadline().expect("retry without another ingress");
    pump.replace_tun(tun.clone(), Replies(Vec::new().into_iter()));
    assert_eq!(pump.next_deadline(), Some(retry));
    assert!(retry > now);
    assert_eq!(pump.flush_proxy(retry).unwrap(), 1);
    assert_eq!(tun.pop_outbound().unwrap(), "T-second");
    assert_eq!(pump.next_deadline(), None);
    assert_eq!(pump.flush_proxy(retry).unwrap(), 0);
    assert!(tun.pop_outbound().is_none());

    // Reject only the malformed head; a permanent error must not pin the rest.
    let mut bad = packet(b"T-bad");
    bad.payload = PacketBuffer::new();
    pump.proxy_mut().0 = vec![bad, packet(b"T-good")].into_iter();
    assert_eq!(
        pump.flush_proxy(retry).unwrap_err().kind(),
        ErrorKind::InvalidInput
    );
    assert_eq!(pump.flush_proxy(pump.next_deadline().unwrap()).unwrap(), 1);
    assert_eq!(tun.pop_outbound().unwrap(), "T-good");
}

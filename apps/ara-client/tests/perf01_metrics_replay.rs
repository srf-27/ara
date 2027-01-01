//! Deterministic fixed-sample replay tests for PERF-01 calibrated metrics and C7 IPC v3.

use ara_client::{
    ipc::{
        C7Backend, C7Service, FileGrantStore, MAX_WRITE_ENTRIES, PolicyRevisionStore,
        RedeemedGrant, RequestRangeAllocator, SanitizedDiagnostics, ServiceCapabilities,
        WriteDedupeTable, encode_c7_v2_request, encode_c7_v3_request, encode_c7_v3_response,
        read_c7_v3_response, serve_c7_connection, write_c7_frame,
    },
    metrics_collector::{
        ConnCounterSample, ConnRole, LivePrimaryPeer, MetricsCollector, NicCountersSnapshot,
        SequencedGameRecord, WireCountersSnapshot,
    },
};
use ara_proto::{
    ErrorCode, PeerId, SessionId,
    ipc::{
        MAX_REQUEST_LEN, Mode, PathKind, Policy, Snapshot,
        v2::{BodyV2, CommandV2, EnvelopeV2},
        v3::{BodyV3, CommandV3, EnvelopeV3, MetricsSnapshot},
    },
};
use std::{path::PathBuf, sync::Arc};
use tokio::sync::Mutex;

fn peer(id: u8) -> PeerId {
    PeerId([id; 32])
}

#[test]
fn replay_single_node_spike_keeps_healthy_peer_probes_isolated() {
    let mut mc = MetricsCollector::new(60_000);
    mc.reset_for_room_epoch(1, Some(WireCountersSnapshot::default()), None);

    let healthy: Vec<PeerId> = (1..=4).map(peer).collect();
    let spiking = peer(5);

    for step in 0..10u64 {
        let t = 1_000 + step * 1_000;
        for (idx, p) in healthy.iter().enumerate() {
            mc.record_probe_rtt(*p, (idx + 1) as u64, PathKind::Direct, 20_000, t);
        }
        let spike_us = if step == 9 { 900_000 } else { 25_000 };
        mc.record_probe_rtt(spiking, 5, PathKind::UdpRelay, spike_us, t);
    }

    let mut live: Vec<LivePrimaryPeer> = healthy
        .iter()
        .enumerate()
        .map(|(i, p)| LivePrimaryPeer {
            peer_id: *p,
            path_id: (i + 1) as u64,
            path: PathKind::Direct,
            current_rtt_ms: Some(20),
        })
        .collect();
    live.push(LivePrimaryPeer {
        peer_id: spiking,
        path_id: 5,
        path: PathKind::UdpRelay,
        current_rtt_ms: Some(900),
    });

    let snap = mc.snapshot(11_000, &live, &[], WireCountersSnapshot::default(), None);
    assert_eq!(snap.node_rtt_count, 5);
    assert_eq!(snap.node_rtt_p50_ms, Some(20));
    assert_eq!(snap.node_rtt_p99_ms, Some(900));

    for p in &healthy {
        let pm = snap
            .peers
            .iter()
            .find(|x| x.peer_id.as_ref() == p.0)
            .unwrap();
        assert_eq!(pm.probe_rtt_p50_ms, Some(20));
        assert_eq!(pm.probe_rtt_p95_ms, Some(20));
        assert_eq!(pm.probe_rtt_p99_ms, Some(20));
        assert_eq!(pm.probe_sample_count, 10);
        assert_eq!(pm.probe_timeout_count, 0);
        assert_eq!(pm.probe_timeout_rate_ppm, Some(0));
    }
    let spm = snap
        .peers
        .iter()
        .find(|x| x.peer_id.as_ref() == spiking.0)
        .unwrap();
    assert_eq!(spm.probe_rtt_p50_ms, Some(25));
    assert_eq!(spm.probe_rtt_p99_ms, Some(900));
}

#[test]
fn replay_session_add_remove_counter_reset_and_room_switch() {
    let mut mc = MetricsCollector::new(60_000);
    mc.reset_for_room_epoch(
        7,
        Some(WireCountersSnapshot::default()),
        Some(NicCountersSnapshot {
            tx_bytes: 1000,
            rx_bytes: 2000,
        }),
    );

    // Empty window must report unknown (None), never 0 ms.
    let empty = mc.snapshot(
        1_000,
        &[],
        &[],
        WireCountersSnapshot::default(),
        Some(NicCountersSnapshot {
            tx_bytes: 1000,
            rx_bytes: 2000,
        }),
    );
    assert_eq!(empty.node_rtt_p99_ms, None);
    assert_eq!(empty.probe_rtt_p50_ms, None);
    assert_eq!(empty.probe_rtt_p99_ms, None);
    assert_eq!(empty.probe_timeout_rate_ppm, None);
    assert_eq!(empty.transport_loss_ppm, None);

    // Add primary + standby + file sessions.
    let s1 = (
        Some(peer(1)),
        Some(1),
        ConnRole::Primary,
        ConnCounterSample {
            conn_gen: 1,
            role: Some(ConnRole::Primary),
            udp_tx_bytes: 10_000,
            udp_rx_bytes: 8_000,
            sent_packets: 100,
            lost_packets: 2,
            lost_bytes: 500,
            rtt_ms: Some(15),
        },
    );
    let s2 = (
        Some(peer(1)),
        Some(2),
        ConnRole::Standby,
        ConnCounterSample {
            conn_gen: 2,
            role: Some(ConnRole::Standby),
            udp_tx_bytes: 3_000,
            udp_rx_bytes: 2_500,
            sent_packets: 30,
            lost_packets: 0,
            lost_bytes: 0,
            rtt_ms: Some(30),
        },
    );
    let s3 = (
        Some(peer(1)),
        Some(3),
        ConnRole::File,
        ConnCounterSample {
            conn_gen: 3,
            role: Some(ConnRole::File),
            udp_tx_bytes: 50_000,
            udp_rx_bytes: 1_000,
            sent_packets: 50,
            lost_packets: 1,
            lost_bytes: 1200,
            rtt_ms: None,
        },
    );

    let snap1 = mc.snapshot(
        2_000,
        &[LivePrimaryPeer {
            peer_id: peer(1),
            path_id: 1,
            path: PathKind::Direct,
            current_rtt_ms: Some(15),
        }],
        &[s1, s2, s3],
        WireCountersSnapshot {
            wire_tx_bytes: 65_000,
            wire_rx_bytes: 12_000,
            relay_encap_bytes: 280,
            relay_egress_bytes: 3_280,
            tcp_bridge_tx_bytes: 0,
            tcp_bridge_rx_bytes: 0,
        },
        Some(NicCountersSnapshot {
            tx_bytes: 67_000,
            rx_bytes: 15_000,
        }),
    );
    assert_eq!(snap1.tunnel_primary_tx_bytes, 10_000);
    assert_eq!(snap1.tunnel_standby_tx_bytes, 3_000);
    assert_eq!(snap1.tunnel_file_tx_bytes, 50_000);
    assert_eq!(snap1.tunnel_tx_bps, 63_000);
    assert_eq!(snap1.wire_tx_bps, 65_000);
    assert_eq!(snap1.nic_tx_bps, Some(66_000));
    assert_eq!(snap1.retransmit_bytes, 1_700);
    assert_eq!(snap1.relay_egress_bytes, 3_280);

    // Simulate counter reset on gen 1 + removal of gen 2 & gen 3 (totals stay monotonic).
    let s1_reset = (
        Some(peer(1)),
        Some(1),
        ConnRole::Primary,
        ConnCounterSample {
            conn_gen: 1,
            role: Some(ConnRole::Primary),
            udp_tx_bytes: 400,
            udp_rx_bytes: 200,
            sent_packets: 4,
            lost_packets: 0,
            lost_bytes: 0,
            rtt_ms: Some(18),
        },
    );
    let snap2 = mc.snapshot(
        3_000,
        &[LivePrimaryPeer {
            peer_id: peer(1),
            path_id: 1,
            path: PathKind::Direct,
            current_rtt_ms: Some(18),
        }],
        &[s1_reset],
        WireCountersSnapshot {
            wire_tx_bytes: 65_500,
            wire_rx_bytes: 12_300,
            relay_encap_bytes: 280,
            relay_egress_bytes: 3_280,
            tcp_bridge_tx_bytes: 0,
            tcp_bridge_rx_bytes: 0,
        },
        Some(NicCountersSnapshot {
            tx_bytes: 67_600,
            rx_bytes: 15_400,
        }),
    );
    assert_eq!(snap2.tunnel_primary_tx_bytes, 10_400);
    assert_eq!(snap2.tunnel_standby_tx_bytes, 3_000);
    assert_eq!(snap2.tunnel_file_tx_bytes, 50_000);
    assert_eq!(snap2.tunnel_tx_bps, 400);

    // Room switch clears old epoch stats completely and returns unknown latency.
    mc.reset_for_room_epoch(
        8,
        Some(WireCountersSnapshot {
            wire_tx_bytes: 65_500,
            wire_rx_bytes: 12_300,
            relay_encap_bytes: 280,
            relay_egress_bytes: 3_280,
            tcp_bridge_tx_bytes: 0,
            tcp_bridge_rx_bytes: 0,
        }),
        None,
    );
    let snap3 = mc.snapshot(
        4_000,
        &[],
        &[],
        WireCountersSnapshot {
            wire_tx_bytes: 65_500,
            wire_rx_bytes: 12_300,
            relay_encap_bytes: 280,
            relay_egress_bytes: 3_280,
            tcp_bridge_tx_bytes: 0,
            tcp_bridge_rx_bytes: 0,
        },
        None,
    );
    assert_eq!(snap3.room_epoch, 8);
    assert_eq!(snap3.tunnel_primary_tx_bytes, 0);
    assert_eq!(snap3.tunnel_file_tx_bytes, 0);
    assert_eq!(snap3.probe_rtt_p99_ms, None);
    assert_eq!(snap3.nic_tx_bytes, None);
}

#[test]
fn replay_dual_send_concurrent_tx_rx_timeouts_and_game_clock_guard() {
    let mut mc = MetricsCollector::new(60_000);
    mc.reset_for_room_epoch(2, Some(WireCountersSnapshot::default()), None);

    // 3 probe successes + 1 timeout => timeout stays in denominator (250_000 ppm = 25%).
    mc.record_probe_rtt(peer(9), 1, PathKind::Direct, 10_000, 1_000);
    mc.record_probe_rtt(peer(9), 1, PathKind::Direct, 20_000, 2_000);
    mc.record_probe_rtt(peer(9), 1, PathKind::Direct, 40_000, 3_000);
    mc.record_probe_timeout(peer(9), 1, PathKind::Direct, 4_000);

    // Dual-send packet: 150B app payload sent once, duplicated over standby (163B wire copy).
    mc.record_app_tx(150, 13);
    mc.record_redundancy_tx(163);
    mc.record_fragment_overhead(24);
    mc.record_app_undelivered(1);
    mc.record_expired_drops(2);
    // Receiver post-dedup records match original app payload, not duplicate copy.
    mc.record_app_rx(150);
    // Concurrent file transfer payload bytes.
    mc.record_file_payload_delta(40_000, 10_000);

    // Game packets without clock error bound => ONLY RTT reported, one-way MUST be None.
    mc.record_game_packet(SequencedGameRecord {
        seq: 1,
        tx_ms: 100,
        rx_ms: Some(112),
        ack_ms: Some(124),
        clock_error_bound_ms: None,
        expired: false,
    });
    mc.record_game_packet(SequencedGameRecord {
        seq: 2,
        tx_ms: 116,
        rx_ms: None,
        ack_ms: None,
        clock_error_bound_ms: None,
        expired: true,
    });
    let snap_no_clk = mc.snapshot(
        5_000,
        &[],
        &[],
        WireCountersSnapshot {
            wire_tx_bytes: 50_000,
            wire_rx_bytes: 12_000,
            relay_encap_bytes: 56,
            relay_egress_bytes: 16_000,
            tcp_bridge_tx_bytes: 0,
            tcp_bridge_rx_bytes: 0,
        },
        None,
    );
    assert_eq!(snap_no_clk.probe_sample_count, 3);
    assert_eq!(snap_no_clk.probe_timeout_count, 1);
    assert_eq!(snap_no_clk.probe_timeout_rate_ppm, Some(250_000));
    assert_eq!(snap_no_clk.app_tx_bytes, 40_150);
    assert_eq!(snap_no_clk.app_rx_bytes, 10_150);
    assert_eq!(snap_no_clk.redundancy_bytes, 163);
    assert_eq!(snap_no_clk.fragment_overhead_bytes, 24);
    assert_eq!(snap_no_clk.encapsulation_overhead_bytes, 69);
    assert_eq!(snap_no_clk.relay_egress_bytes, 16_000);
    assert_eq!(snap_no_clk.app_undelivered_packets, 1);
    assert_eq!(snap_no_clk.expired_drop_packets, 2);
    assert_eq!(snap_no_clk.game_sent_packets, 2);
    assert_eq!(snap_no_clk.game_delivered_packets, 1);
    assert_eq!(snap_no_clk.game_undelivered_packets, 1);
    assert_eq!(snap_no_clk.game_expired_drops, 1);
    assert_eq!(snap_no_clk.game_rtt_p50_ms, Some(24));
    assert_eq!(snap_no_clk.game_one_way_p50_ms, None);
    assert_eq!(snap_no_clk.game_clock_error_bound_ms, None);

    // Once clock error bound is known, one-way latency is populated with error bound.
    mc.record_game_packet(SequencedGameRecord {
        seq: 3,
        tx_ms: 200,
        rx_ms: Some(211),
        ack_ms: Some(222),
        clock_error_bound_ms: Some(2),
        expired: false,
    });
    let snap_clk = mc.snapshot(6_000, &[], &[], WireCountersSnapshot::default(), None);
    assert_eq!(snap_clk.game_one_way_p50_ms, Some(11));
    assert_eq!(snap_clk.game_clock_error_bound_ms, Some(2));
}

struct StubBackend {
    principal: [u8; 32],
    metrics: MetricsSnapshot,
}

impl C7Backend for StubBackend {
    fn authorize_user(&self, p: [u8; 32]) -> Result<(), ErrorCode> {
        if p == self.principal {
            Ok(())
        } else {
            Err(ErrorCode::Forbidden)
        }
    }
    fn snapshot(&mut self) -> Snapshot {
        Snapshot {
            sequence: 1,
            preferred: Some(Policy {
                mode: Mode::Auto as i32,
                tcp_split: true,
                redundancy: true,
                file_bytes_per_sec: 0,
                disable_offload: false,
            }),
            effective: Some(Policy {
                mode: Mode::Auto as i32,
                tcp_split: true,
                redundancy: true,
                file_bytes_per_sec: 0,
                disable_offload: false,
            }),
            ..Snapshot::default()
        }
    }
    fn create_room(&mut self, _: &str) -> Result<String, ErrorCode> {
        Err(ErrorCode::NotFound)
    }
    fn join_room(&mut self, _: &str) -> Result<(), ErrorCode> {
        Err(ErrorCode::NotFound)
    }
    fn leave_room(&mut self) -> Result<(), ErrorCode> {
        Ok(())
    }
    fn send_file(&mut self, _: [u8; 32], _: RedeemedGrant) -> Result<u64, ErrorCode> {
        Err(ErrorCode::NotFound)
    }
    fn accept_file(&mut self, _: u64, _: RedeemedGrant) -> Result<(), ErrorCode> {
        Err(ErrorCode::NotFound)
    }
    fn decline_file(&mut self, _: u64) -> Result<(), ErrorCode> {
        Err(ErrorCode::NotFound)
    }
    fn pause_transfer(&mut self, _: u64) -> Result<(), ErrorCode> {
        Err(ErrorCode::NotFound)
    }
    fn resume_transfer(&mut self, _: u64) -> Result<(), ErrorCode> {
        Err(ErrorCode::NotFound)
    }
    fn cancel_transfer(&mut self, _: u64) -> Result<(), ErrorCode> {
        Err(ErrorCode::NotFound)
    }
    fn apply_policy(&mut self, p: Policy) -> Result<Policy, ErrorCode> {
        Ok(p)
    }
    fn repair_network(&mut self) -> Result<(), ErrorCode> {
        Ok(())
    }
    fn export_diagnostics(&mut self, rev: u64) -> Result<(PathBuf, Vec<u8>), ErrorCode> {
        let diag = SanitizedDiagnostics {
            schema_version: 2,
            online_peers: 0,
            total_peers: 0,
            active_transfers: 0,
            game_p99_ms: 0,
            tx_bytes_per_sec: 0,
            effective_mode: Mode::Auto,
            policy_revision: rev,
            metrics: Some(self.metrics.clone()),
        };
        Ok((PathBuf::from("diag.txt"), diag.to_sanitized_bytes()))
    }
    fn metrics_snapshot(&self) -> MetricsSnapshot {
        self.metrics.clone()
    }
}

#[tokio::test]
async fn ipc_v3_metrics_roundtrip_and_canonical_rejection() {
    let principal = [0x11; 32];
    let expected = MetricsSnapshot {
        room_epoch: 3,
        window_secs: 60,
        probe_sample_count: 5,
        probe_timeout_count: 1,
        probe_timeout_rate_ppm: Some(166_666),
        probe_rtt_p50_ms: Some(14),
        probe_rtt_p95_ms: Some(28),
        probe_rtt_p99_ms: Some(33),
        probe_jitter_ms: Some(3),
        app_tx_bytes: 1024,
        app_rx_bytes: 512,
        ..MetricsSnapshot::default()
    };
    let svc = C7Service::with_stores(
        ServiceCapabilities::full(),
        PolicyRevisionStore::in_memory(),
        RequestRangeAllocator::in_memory(),
        WriteDedupeTable::in_memory(MAX_WRITE_ENTRIES),
        FileGrantStore::default(),
        Policy::default(),
        StubBackend {
            principal,
            metrics: expected.clone(),
        },
    );
    let shared = Arc::new(Mutex::new(svc));
    let (mut client, server) = tokio::io::duplex(64 * 1024);
    let srv_task = tokio::spawn(serve_c7_connection(
        server,
        shared,
        principal,
        SessionId([0x22; 16]),
        1,
    ));

    // Legacy v2 GetVersionInfo negotiates range 1..=3 without emitting v3 frames.
    let ver_req = encode_c7_v2_request(1, CommandV2::GetVersionInfo(())).unwrap();
    write_c7_frame(&mut client, &ver_req, MAX_REQUEST_LEN)
        .await
        .unwrap();
    let (_, ver_resp) = ara_client::ipc::read_c7_v2_response(&mut client)
        .await
        .unwrap();
    match ver_resp {
        BodyV2::VersionInfo(info) => {
            assert_eq!(info.ipc_min, 1);
            assert_eq!(info.ipc_max, 3);
        }
        other => panic!("unexpected v2 response: {other:?}"),
    }

    // Negotiated v3 request returns calibrated MetricsSnapshot.
    let v3_req = encode_c7_v3_request(2, CommandV3::GetMetricsSnapshot(())).unwrap();
    assert_eq!(v3_req[0], 0x08);
    assert_eq!(v3_req[1], 0x03);
    write_c7_frame(&mut client, &v3_req, MAX_REQUEST_LEN)
        .await
        .unwrap();
    let (id, body) = read_c7_v3_response(&mut client).await.unwrap();
    assert_eq!(id, 2);
    assert_eq!(body, BodyV3::MetricsSnapshot(Box::new(expected)));

    // Unknown trailing field rejected by EnvelopeV3 and EnvelopeV2 alike.
    let mut bad_v3 = v3_req.clone();
    bad_v3.extend_from_slice(&[0xf8, 0x07, 0x01]);
    assert_eq!(
        EnvelopeV3::decode_request(&bad_v3),
        Err(ErrorCode::InvalidFrame)
    );
    let mut bad_v2 = ver_req;
    bad_v2.extend_from_slice(&[0xf8, 0x07, 0x01]);
    assert_eq!(
        EnvelopeV2::decode_request(&bad_v2),
        Err(ErrorCode::InvalidFrame)
    );

    // Out-of-bounds ppm rejected.
    let bad_resp = encode_c7_v3_response(
        3,
        BodyV3::MetricsSnapshot(Box::new(MetricsSnapshot {
            probe_timeout_rate_ppm: Some(1_000_001),
            ..MetricsSnapshot::default()
        })),
    )
    .unwrap();
    assert_eq!(
        EnvelopeV3::decode_response(&bad_resp),
        Err(ErrorCode::InvalidFrame)
    );

    drop(client);
    srv_task.await.unwrap().unwrap();
}

#[tokio::test]
async fn perf01_original_packet_counting_drop_reconciliation_and_v3_fields() {
    let mut mc = MetricsCollector::new(60_000);
    mc.reset_for_room_epoch(5, Some(WireCountersSnapshot::default()), None);

    // Multi-packet TX round must count 10 original IP packets (not 1 scheduling round).
    mc.record_app_tx_packets(10, 10 * 150, 10);
    // One fragmented + redundantly copied packet counts as 1 app packet; overheads stay separate.
    mc.record_app_tx_packets(1, 1400, 13);
    mc.record_fragment_overhead(32);
    mc.record_redundancy_tx(1413);
    // Receiver side counts delivered packets independently from drops.
    mc.record_app_rx_packets(6, 6 * 150);
    mc.record_tx_local_drops(2);
    mc.record_rx_reassembly_drops(1);
    mc.record_rx_tun_write_drops(3);
    mc.record_expired_drops(4);

    let conn = (
        Some(peer(1)),
        Some(1),
        ConnRole::Primary,
        ConnCounterSample {
            conn_gen: 1,
            role: Some(ConnRole::Primary),
            udp_tx_bytes: 5000,
            udp_rx_bytes: 2000,
            sent_packets: 50,
            lost_packets: 7,
            lost_bytes: 700,
            rtt_ms: Some(15),
        },
    );
    let snap = mc.snapshot(1_000, &[], &[conn], WireCountersSnapshot::default(), None);
    assert_eq!(snap.app_sent_packets, 11);
    assert_eq!(snap.app_rx_packets, 6);
    assert_eq!(snap.tx_local_drop_packets, 2);
    assert_eq!(snap.rx_reassembly_drop_packets, 1);
    assert_eq!(snap.rx_tun_write_drop_packets, 3);
    assert_eq!(
        snap.app_undelivered_packets,
        snap.tx_local_drop_packets
            + snap.rx_reassembly_drop_packets
            + snap.rx_tun_write_drop_packets
    );
    assert_eq!(snap.expired_drop_packets, 4);
    assert_eq!(snap.transport_lost_packets, 7);
    assert_eq!(snap.fragment_overhead_bytes, 32);
    assert_eq!(snap.redundancy_bytes, 1413);

    // Confirm C7 v3 roundtrip preserves all 4 additive fields.
    let encoded =
        encode_c7_v3_response(42, BodyV3::MetricsSnapshot(Box::new(snap.clone()))).unwrap();
    let (_, decoded) = EnvelopeV3::decode_response(&encoded).unwrap();
    assert_eq!(decoded, BodyV3::MetricsSnapshot(Box::new(snap)));
}

#[test]
fn n11_n13_n14_n15_metrics_prunes_retired_paths_preserves_delayed_loss_and_resets_nic_baseline() {
    let mut mc = MetricsCollector::new(60_000);
    mc.reset_for_room_epoch(
        9,
        Some(WireCountersSnapshot::default()),
        Some(NicCountersSnapshot {
            tx_bytes: 5_000,
            rx_bytes: 6_000,
        }),
    );

    let p1 = peer(1);
    let sample = |conn_gen: u64, sent: u64, lost: u64, lost_bytes: u64| {
        (
            Some(p1),
            Some(10),
            ConnRole::Primary,
            ConnCounterSample {
                conn_gen,
                role: Some(ConnRole::Primary),
                udp_tx_bytes: sent * 100,
                udp_rx_bytes: 0,
                sent_packets: sent,
                lost_packets: lost,
                lost_bytes,
                rtt_ms: Some(20),
            },
        )
    };
    let live = [LivePrimaryPeer {
        peer_id: p1,
        path_id: 10,
        path: PathKind::Direct,
        current_rtt_ms: Some(20),
    }];
    let _ = mc.snapshot(
        1_000,
        &live,
        &[sample(1, 100, 0, 0)],
        WireCountersSnapshot::default(),
        None,
    );

    // N13 + N14: Delayed loss report on an idle tick (d_sent=0, d_lost=5) is preserved.
    let snap2 = mc.snapshot(
        2_000,
        &live,
        &[sample(1, 100, 5, 500)],
        WireCountersSnapshot::default(),
        None,
    );
    assert_eq!(snap2.transport_lost_packets, 5);
    assert_eq!(snap2.retransmit_bytes, 500);
    let pm2 = snap2
        .peers
        .iter()
        .find(|p| p.peer_id.as_ref() == p1.0)
        .unwrap();
    assert_eq!(pm2.transport_loss_ppm, Some(50_000));

    // N11: Retired (peer, path_id) transport history is evicted once path leaves live set.
    let snap3 = mc.snapshot(120_000, &[], &[], WireCountersSnapshot::default(), None);
    assert!(snap3.peers.is_empty());
    let snap4 = mc.snapshot(
        121_000,
        &live,
        &[sample(2, 20, 0, 0)],
        WireCountersSnapshot::default(),
        None,
    );
    let pm4 = snap4
        .peers
        .iter()
        .find(|p| p.peer_id.as_ref() == p1.0)
        .unwrap();
    assert_eq!(pm4.transport_loss_ppm, Some(0));

    // N15: Switching NIC re-baselines without spiking rate or losing cumulative bytes.
    mc.reset_nic_baseline(Some(NicCountersSnapshot {
        tx_bytes: 100,
        rx_bytes: 200,
    }));
    let snap5 = mc.snapshot(
        122_000,
        &live,
        &[sample(2, 20, 0, 0)],
        WireCountersSnapshot::default(),
        Some(NicCountersSnapshot {
            tx_bytes: 150,
            rx_bytes: 260,
        }),
    );
    assert_eq!(snap5.nic_tx_bytes, Some(50));
    assert_eq!(snap5.nic_rx_bytes, Some(60));
    assert_eq!(snap5.nic_tx_bps, Some(50));
    assert_eq!(snap5.nic_rx_bps, Some(60));
}

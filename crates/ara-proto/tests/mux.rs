//! Contract 1 v2 golden vectors and malformed-input rejection tests.

use ara_proto::{
    ErrorCode, FlowId, OverlayHeader, PathId, PeerId, TrafficClass,
    control::{Control, ControlMessage, SessionBind},
    mux::{
        ALPN_PEER_V2, ALPN_TB_V2, ALPN_TR_V2, CandidateKey, ControlRecord, DeliveryOutcome,
        FeedbackEntry, FeedbackPath, MAX_CONTROL_RECORD_LEN, PathPurpose, SplitEndpoint,
        SplitOpenHeader, SplitOpenReply, StreamHeader, VerifyEntry, decode_record_len,
    },
};
use bytes::Bytes;
use prost::Message as _;

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
fn golden_vectors_match_contract_01_v2() {
    assert_eq!(ALPN_PEER_V2, b"ara-peer/2");
    assert_eq!(ALPN_TR_V2, b"ara-tr/2");
    assert_eq!(ALPN_TB_V2, b"ara-tb/2");

    // Control stream header + Probe 150 record = 01 00000004 01 109601
    let mut probe_wire = vec![StreamHeader::Control.encode()];
    probe_wire.extend(ControlRecord::Probe(150).encode_record().unwrap());
    assert_eq!(hex(&probe_wire), "010000000401109601");
    let len = decode_record_len(probe_wire[1..5].try_into().unwrap()).unwrap();
    assert_eq!(len, 4);
    assert_eq!(
        ControlRecord::decode_record_body(&probe_wire[5..], false),
        Ok(ControlRecord::Probe(150))
    );

    // ProbeAck 150 record = 00000004 01 189601
    let ack_wire = ControlRecord::ProbeAck(150).encode_record().unwrap();
    assert_eq!(hex(&ack_wire), "0000000401189601");
    assert_eq!(
        ControlRecord::decode_record_body(&ack_wire[4..], false),
        Ok(ControlRecord::ProbeAck(150))
    );

    // v1 ControlMessage must reject v2 control records.
    assert!(ControlMessage::decode_frame(Bytes::copy_from_slice(&ack_wire[4..])).is_err());

    // Split IPv4: FlowId 1, 10.0.0.1:49152 -> 10.0.0.2:443
    let split_v4 = SplitOpenHeader {
        flow_id: FlowId(1),
        endpoint: SplitEndpoint::V4 {
            src: [10, 0, 0, 1],
            dst: [10, 0, 0, 2],
        },
        src_port: 49152,
        dst_port: 443,
    };
    let v4_wire = split_v4.encode();
    assert_eq!(v4_wire.len(), SplitOpenHeader::V4_LEN);
    assert_eq!(hex(&v4_wire), "0400000001040a0000010a000002c00001bb");
    assert_eq!(SplitOpenHeader::decode(&v4_wire), Ok(split_v4));

    // Split IPv6 (42 B round-trip)
    let split_v6 = SplitOpenHeader {
        flow_id: FlowId(0x01020304),
        endpoint: SplitEndpoint::V6 {
            src: [0xfd; 16],
            dst: [0xfe; 16],
        },
        src_port: 12345,
        dst_port: 443,
    };
    let v6_wire = split_v6.encode();
    assert_eq!(v6_wire.len(), SplitOpenHeader::V6_LEN);
    assert_eq!(SplitOpenHeader::decode(&v6_wire), Ok(split_v6));

    // Split reply codes
    assert_eq!(SplitOpenReply::decode(0), Ok(SplitOpenReply::Ok));
    assert_eq!(
        SplitOpenReply::decode(ErrorCode::Forbidden as u8),
        Ok(SplitOpenReply::Err(ErrorCode::Forbidden))
    );
    assert_eq!(
        SplitOpenReply::Err(ErrorCode::Unspecified).encode(),
        Err(ErrorCode::InvalidFrame)
    );
    assert_eq!(SplitOpenReply::decode(12), Err(ErrorCode::InvalidFrame));
}

#[test]
fn v2_control_records_roundtrip_and_tr_overlay_scope() {
    let a = CandidateKey {
        initiator: PeerId([1; 32]),
        path_id: PathId(1),
    };
    let b = CandidateKey {
        initiator: PeerId([1; 32]),
        path_id: PathId(3),
    };
    let c = CandidateKey {
        initiator: PeerId([2; 32]),
        path_id: PathId(2),
    };
    let cands = ControlRecord::Candidates {
        round: 7,
        purpose: PathPurpose::Primary,
        items: vec![a, b, c],
    };
    let body = cands.encode_body().unwrap();
    assert_eq!(ControlRecord::decode_record_body(&body, false), Ok(cands));

    let confirm = ControlRecord::Confirm {
        round: 7,
        purpose: PathPurpose::Standby,
        winner: b,
    };
    let body = confirm.encode_body().unwrap();
    assert_eq!(body.len(), 50);
    assert_eq!(ControlRecord::decode_record_body(&body, false), Ok(confirm));

    let fb = ControlRecord::DeliveryFeedback {
        flow_id: FlowId(9),
        first_seq: 100,
        clock_epoch: 42,
        items: vec![
            FeedbackEntry {
                primary: FeedbackPath {
                    path_id: PathId(1),
                    arrival_ns: 1_000,
                    outcome: DeliveryOutcome::Arrived,
                },
                backup: FeedbackPath {
                    path_id: PathId(2),
                    arrival_ns: 0,
                    outcome: DeliveryOutcome::Missed,
                },
            },
            FeedbackEntry {
                primary: FeedbackPath {
                    path_id: PathId(1),
                    arrival_ns: 0,
                    outcome: DeliveryOutcome::Unknown,
                },
                backup: FeedbackPath {
                    path_id: PathId(0),
                    arrival_ns: 0,
                    outcome: DeliveryOutcome::Unknown,
                },
            },
        ],
    };
    let body = fb.encode_body().unwrap();
    assert_eq!(body.len(), 23 + 34 * 2);
    assert_eq!(ControlRecord::decode_record_body(&body, false), Ok(fb));

    let verify = ControlRecord::VerifyRequest {
        flow_id: FlowId(9),
        first_seq: 100,
        clock_epoch: 42,
        items: vec![VerifyEntry {
            primary: PathId(1),
            backup: PathId(0),
            planned_ns: 500,
        }],
    };
    let body = verify.encode_body().unwrap();
    assert_eq!(body.len(), 23 + 24);
    assert_eq!(ControlRecord::decode_record_body(&body, false), Ok(verify));

    // TrOverlay allowed only on TR control stream.
    let mut overlay = OverlayHeader {
        class: TrafficClass::Realtime,
        fragmented: false,
        body_len: 4,
        flow_id: FlowId(5),
        sequence: 1,
    }
    .encode()
    .unwrap()
    .to_vec();
    overlay.extend_from_slice(&[0xde, 0xad, 0xbe, 0xef]);
    let tr = ControlRecord::TrOverlay(Bytes::from(overlay));
    let tr_body = tr.encode_body().unwrap();
    assert_eq!(
        ControlRecord::decode_record_body(&tr_body, false),
        Err(ErrorCode::InvalidFrame)
    );
    assert_eq!(ControlRecord::decode_record_body(&tr_body, true), Ok(tr));
}

#[test]
fn rejects_malformed_lengths_opcodes_ordering_and_overflows() {
    assert_eq!(
        decode_record_len([0, 0, 0, 0]),
        Err(ErrorCode::InvalidLength)
    );
    assert_eq!(
        decode_record_len([0, 1, 0, 1]),
        Err(ErrorCode::InvalidLength)
    );
    assert_eq!(decode_record_len([0, 1, 0, 0]), Ok(MAX_CONTROL_RECORD_LEN));
    assert_eq!(
        ControlRecord::decode_record_body(&[], false),
        Err(ErrorCode::InvalidLength)
    );
    assert_eq!(StreamHeader::decode(0), Err(ErrorCode::InvalidFrame));
    assert_eq!(StreamHeader::decode(5), Ok(StreamHeader::BulkStream));
    assert_eq!(StreamHeader::decode(6), Ok(StreamHeader::FolderCoord));
    assert_eq!(StreamHeader::decode(7), Err(ErrorCode::InvalidFrame));
    assert_eq!(
        ControlRecord::decode_record_body(&[0x07], false),
        Err(ErrorCode::InvalidFrame)
    );

    // Zero probe ID rejected.
    assert_eq!(
        ControlRecord::Probe(0).encode_body(),
        Err(ErrorCode::InvalidFrame)
    );
    let mut zero_probe = vec![0x01];
    zero_probe.extend(
        ControlMessage {
            body: Some(Control::Probe(0)),
        }
        .encode_to_vec(),
    );
    assert_eq!(
        ControlRecord::decode_record_body(&zero_probe, false),
        Err(ErrorCode::InvalidFrame)
    );

    // SessionBind and Close disallowed inside opcode 0x01.
    let mut bind_in_op1 = vec![0x01];
    bind_in_op1.extend(
        ControlMessage {
            body: Some(Control::SessionBind(SessionBind {
                context: Bytes::from(vec![0; SessionBind::CONTEXT_LEN]),
                confirmation: Bytes::from(vec![1; 16]),
            })),
        }
        .encode_to_vec(),
    );
    assert_eq!(
        ControlRecord::decode_record_body(&bind_in_op1, false),
        Err(ErrorCode::InvalidFrame)
    );
    let mut close_in_op1 = vec![0x01];
    close_in_op1.extend(
        ControlMessage {
            body: Some(Control::Close(ErrorCode::NotFound as i32)),
        }
        .encode_to_vec(),
    );
    assert_eq!(
        ControlRecord::decode_record_body(&close_in_op1, false),
        Err(ErrorCode::InvalidFrame)
    );

    // Trailing garbage and truncation rejected.
    let mut probe_garbage = ControlRecord::Probe(1).encode_body().unwrap();
    probe_garbage.push(0x00);
    assert!(ControlRecord::decode_record_body(&probe_garbage, false).is_err());

    let mut split_bad = SplitOpenHeader {
        flow_id: FlowId(1),
        endpoint: SplitEndpoint::V4 {
            src: [10, 0, 0, 1],
            dst: [10, 0, 0, 2],
        },
        src_port: 1,
        dst_port: 2,
    }
    .encode();
    split_bad.push(0);
    assert_eq!(
        SplitOpenHeader::decode(&split_bad),
        Err(ErrorCode::InvalidLength)
    );
    split_bad.pop();
    split_bad[5] = 5;
    assert_eq!(
        SplitOpenHeader::decode(&split_bad),
        Err(ErrorCode::InvalidFrame)
    );
    split_bad[0] = 0x01;
    assert_eq!(
        SplitOpenHeader::decode(&split_bad),
        Err(ErrorCode::InvalidFrame)
    );

    // Candidates: empty, 5 items, unsorted, duplicate, round == 0, path_id == 0.
    let k1 = CandidateKey {
        initiator: PeerId([1; 32]),
        path_id: PathId(1),
    };
    let k2 = CandidateKey {
        initiator: PeerId([1; 32]),
        path_id: PathId(2),
    };
    let k3 = CandidateKey {
        initiator: PeerId([1; 32]),
        path_id: PathId(3),
    };
    let k4 = CandidateKey {
        initiator: PeerId([1; 32]),
        path_id: PathId(4),
    };
    let k5 = CandidateKey {
        initiator: PeerId([1; 32]),
        path_id: PathId(5),
    };
    for bad in [
        ControlRecord::Candidates {
            round: 1,
            purpose: PathPurpose::Primary,
            items: vec![],
        },
        ControlRecord::Candidates {
            round: 1,
            purpose: PathPurpose::Primary,
            items: vec![k1, k2, k3, k4, k5],
        },
        ControlRecord::Candidates {
            round: 1,
            purpose: PathPurpose::Primary,
            items: vec![k2, k1],
        },
        ControlRecord::Candidates {
            round: 1,
            purpose: PathPurpose::Primary,
            items: vec![k1, k1],
        },
        ControlRecord::Candidates {
            round: 0,
            purpose: PathPurpose::Primary,
            items: vec![k1],
        },
        ControlRecord::Candidates {
            round: 1,
            purpose: PathPurpose::Primary,
            items: vec![CandidateKey {
                initiator: PeerId([1; 32]),
                path_id: PathId(0),
            }],
        },
    ] {
        assert_eq!(bad.encode_body(), Err(ErrorCode::InvalidFrame));
    }

    // DeliveryFeedback / VerifyRequest: seq overflow, backup == primary, arrival_ns when not Arrived.
    assert_eq!(
        ControlRecord::DeliveryFeedback {
            flow_id: FlowId(1),
            first_seq: u64::MAX,
            clock_epoch: 1,
            items: vec![
                FeedbackEntry {
                    primary: FeedbackPath {
                        path_id: PathId(1),
                        arrival_ns: 0,
                        outcome: DeliveryOutcome::Unknown
                    },
                    backup: FeedbackPath {
                        path_id: PathId(0),
                        arrival_ns: 0,
                        outcome: DeliveryOutcome::Unknown
                    },
                };
                2
            ],
        }
        .encode_body(),
        Err(ErrorCode::InvalidFrame)
    );
    assert_eq!(
        ControlRecord::VerifyRequest {
            flow_id: FlowId(1),
            first_seq: 1,
            clock_epoch: 1,
            items: vec![VerifyEntry {
                primary: PathId(5),
                backup: PathId(5),
                planned_ns: 10,
            }],
        }
        .encode_body(),
        Err(ErrorCode::InvalidFrame)
    );
    assert_eq!(
        ControlRecord::DeliveryFeedback {
            flow_id: FlowId(1),
            first_seq: 1,
            clock_epoch: 1,
            items: vec![FeedbackEntry {
                primary: FeedbackPath {
                    path_id: PathId(1),
                    arrival_ns: 99,
                    outcome: DeliveryOutcome::Missed
                },
                backup: FeedbackPath {
                    path_id: PathId(0),
                    arrival_ns: 0,
                    outcome: DeliveryOutcome::Unknown
                },
            }],
        }
        .encode_body(),
        Err(ErrorCode::InvalidFrame)
    );
}

#[test]
fn rejects_malformed_wire_decodes() {
    // SplitOpenHeader truncation (<6, <18, <42).
    assert_eq!(
        SplitOpenHeader::decode(&[0x04, 0, 0, 0, 1]),
        Err(ErrorCode::InvalidLength)
    );
    assert_eq!(
        SplitOpenHeader::decode(&[0x04; 17]),
        Err(ErrorCode::InvalidLength)
    );
    let mut v6_short = vec![0x04; 41];
    v6_short[5] = 6;
    assert_eq!(
        SplitOpenHeader::decode(&v6_short),
        Err(ErrorCode::InvalidLength)
    );

    // Candidates wire decode: empty, 5 items, unsorted, duplicate, round 0, path_id 0, bad len.
    let cand_hdr = |round: u64, purpose: u8, count: u8| {
        let mut b = Vec::new();
        b.push(0x02);
        b.extend_from_slice(&round.to_be_bytes());
        b.push(purpose);
        b.push(count);
        b
    };
    let push_key = |b: &mut Vec<u8>, peer: u8, path: u64| {
        b.extend_from_slice(&[peer; 32]);
        b.extend_from_slice(&path.to_be_bytes());
    };
    assert_eq!(
        ControlRecord::decode_record_body(&cand_hdr(1, 1, 0), false),
        Err(ErrorCode::InvalidFrame)
    );
    let mut five = cand_hdr(1, 1, 5);
    for p in 1..=5 {
        push_key(&mut five, 1, p);
    }
    assert_eq!(
        ControlRecord::decode_record_body(&five, false),
        Err(ErrorCode::InvalidFrame)
    );
    let mut unsorted = cand_hdr(1, 1, 2);
    push_key(&mut unsorted, 1, 2);
    push_key(&mut unsorted, 1, 1);
    assert_eq!(
        ControlRecord::decode_record_body(&unsorted, false),
        Err(ErrorCode::InvalidFrame)
    );
    let mut dup = cand_hdr(1, 1, 2);
    push_key(&mut dup, 1, 1);
    push_key(&mut dup, 1, 1);
    assert_eq!(
        ControlRecord::decode_record_body(&dup, false),
        Err(ErrorCode::InvalidFrame)
    );
    let mut zero_round = cand_hdr(0, 1, 1);
    push_key(&mut zero_round, 1, 1);
    assert_eq!(
        ControlRecord::decode_record_body(&zero_round, false),
        Err(ErrorCode::InvalidFrame)
    );
    let mut zero_path = cand_hdr(1, 1, 1);
    push_key(&mut zero_path, 1, 0);
    assert_eq!(
        ControlRecord::decode_record_body(&zero_path, false),
        Err(ErrorCode::InvalidFrame)
    );
    let mut short_cand = cand_hdr(1, 1, 1);
    short_cand.extend_from_slice(&[1; 39]);
    assert_eq!(
        ControlRecord::decode_record_body(&short_cand, false),
        Err(ErrorCode::InvalidLength)
    );

    // Confirm wire decode: round 0, path_id 0, bad len.
    let mut confirm = vec![0x03];
    confirm.extend_from_slice(&0u64.to_be_bytes());
    confirm.push(1);
    push_key(&mut confirm, 1, 1);
    assert_eq!(
        ControlRecord::decode_record_body(&confirm, false),
        Err(ErrorCode::InvalidFrame)
    );
    confirm[1..9].copy_from_slice(&1u64.to_be_bytes());
    confirm[42..50].copy_from_slice(&0u64.to_be_bytes());
    assert_eq!(
        ControlRecord::decode_record_body(&confirm, false),
        Err(ErrorCode::InvalidFrame)
    );
    confirm.pop();
    assert_eq!(
        ControlRecord::decode_record_body(&confirm, false),
        Err(ErrorCode::InvalidLength)
    );

    // DeliveryFeedback / VerifyRequest wire decode: count 0/257, bad len, seq overflow, backup==0 nonzero.
    let batch_hdr = |op: u8, flow: u32, first_seq: u64, count: u16, epoch: u64| {
        let mut b = Vec::new();
        b.push(op);
        b.extend_from_slice(&flow.to_be_bytes());
        b.extend_from_slice(&first_seq.to_be_bytes());
        b.extend_from_slice(&count.to_be_bytes());
        b.extend_from_slice(&epoch.to_be_bytes());
        b
    };
    assert_eq!(
        ControlRecord::decode_record_body(&batch_hdr(0x04, 1, 1, 0, 1), false),
        Err(ErrorCode::InvalidFrame)
    );
    assert_eq!(
        ControlRecord::decode_record_body(&batch_hdr(0x05, 1, 1, 257, 1), false),
        Err(ErrorCode::InvalidFrame)
    );
    let mut overflow = batch_hdr(0x04, 1, u64::MAX, 2, 1);
    overflow.extend_from_slice(&[0; 68]);
    assert_eq!(
        ControlRecord::decode_record_body(&overflow, false),
        Err(ErrorCode::InvalidFrame)
    );
    let mut bad_len = batch_hdr(0x05, 1, 1, 1, 1);
    bad_len.extend_from_slice(&[0; 23]);
    assert_eq!(
        ControlRecord::decode_record_body(&bad_len, false),
        Err(ErrorCode::InvalidLength)
    );
    let mut bad_backup = batch_hdr(0x04, 1, 1, 1, 1);
    // primary: path_id=1, arrival_ns=0, outcome=Unknown (0)
    bad_backup.extend_from_slice(&1u64.to_be_bytes());
    bad_backup.extend_from_slice(&0u64.to_be_bytes());
    bad_backup.push(0);
    // backup: path_id=0, arrival_ns=1 (invalid), outcome=Unknown (0)
    bad_backup.extend_from_slice(&0u64.to_be_bytes());
    bad_backup.extend_from_slice(&1u64.to_be_bytes());
    bad_backup.push(0);
    assert_eq!(
        ControlRecord::decode_record_body(&bad_backup, false),
        Err(ErrorCode::InvalidFrame)
    );
    let mut bad_backup_outcome = bad_backup.clone();
    bad_backup_outcome[23 + 17 + 8..23 + 17 + 16].copy_from_slice(&0u64.to_be_bytes());
    bad_backup_outcome[23 + 17 + 16] = 2; // Missed with path_id=0
    assert_eq!(
        ControlRecord::decode_record_body(&bad_backup_outcome, false),
        Err(ErrorCode::InvalidFrame)
    );

    // TrOverlay rejects malformed overlay header and >65_536 B record body.
    assert_eq!(
        ControlRecord::decode_record_body(&[0x06, 0x00, 0x00], true),
        Err(ErrorCode::InvalidLength)
    );
    let max_overlay = OverlayHeader {
        class: TrafficClass::Bulk,
        fragmented: false,
        body_len: u16::MAX,
        flow_id: FlowId(1),
        sequence: 1,
    }
    .encode()
    .unwrap();
    let mut oversized = Vec::with_capacity(1 + OverlayHeader::LEN + u16::MAX as usize);
    oversized.push(0x06);
    oversized.extend_from_slice(&max_overlay);
    oversized.resize(1 + OverlayHeader::LEN + u16::MAX as usize, 0xaa);
    assert_eq!(oversized.len(), 65_552);
    assert_eq!(
        ControlRecord::decode_record_body(&oversized, true),
        Err(ErrorCode::InvalidLength)
    );
}

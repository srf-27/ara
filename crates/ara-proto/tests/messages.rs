use ara_proto::{
    ErrorCode, Message,
    control::{Control, ControlMessage, SessionBind, SignedSnapshot},
    file::{
        BLOCK_SIZE, Block, CHUNK_SIZE, ChunkRange, File, FileMessage, HaveRanges, ManifestPage,
    },
    ipc::{
        AcceptFile, Body, Command, Envelope, MAX_REQUEST_LEN, MAX_RESPONSE_LEN, Policy, Request,
        SendFile, Snapshot,
    },
};
use bytes::Bytes;

fn request(command: Command, request_id: u64) -> Vec<u8> {
    Envelope {
        version: 1,
        request_id,
        body: Some(Body::Request(Request {
            command: Some(command),
        })),
    }
    .encode_to_vec()
}

#[test]
fn prost_golden_frames_and_truncated_inputs() {
    let probe = [0x10, 0x96, 0x01];
    let control = ControlMessage {
        body: Some(Control::Probe(150)),
    };
    assert_eq!(control.encode_to_vec(), probe);
    assert_eq!(
        ControlMessage::decode_frame(probe.to_vec().into()),
        Ok(Control::Probe(150))
    );
    let credit = [0x08, 0x01, 0x30, 0x80, 0x80, 0x04];
    let file = FileMessage {
        transfer_id: 1,
        body: Some(File::FileCredit(65536)),
    };
    assert_eq!(file.encode_to_vec(), credit);
    assert_eq!(FileMessage::decode_frame(credit.to_vec().into()), Ok(file));
    let ipc = [8, 1, 16, 1, 26, 2, 82, 0];
    assert_eq!(request(Command::GetSnapshot(()), 1), ipc);
    assert_eq!(
        Envelope::decode_request(&ipc),
        Ok((1, Command::GetSnapshot(())))
    );
    for len in 0..probe.len() {
        assert!(ControlMessage::decode_frame(Bytes::copy_from_slice(&probe[..len])).is_err());
    }
    for len in 0..credit.len() {
        assert!(FileMessage::decode_frame(Bytes::copy_from_slice(&credit[..len])).is_err());
    }
    for len in 0..ipc.len() {
        assert!(Envelope::decode_request(&ipc[..len]).is_err());
    }
}

#[test]
fn control_and_file_bounds() {
    let signed = SignedSnapshot {
        payload: vec![1; SignedSnapshot::MAX_PAYLOAD].into(),
        signature: vec![2; 64].into(),
    };
    let frame = signed.encode_to_vec();
    assert_eq!(frame.len(), SignedSnapshot::MAX_LEN);
    assert_eq!(SignedSnapshot::decode_frame(frame.into()), Ok(signed));
    assert_eq!(
        SignedSnapshot::decode_frame(vec![0; SignedSnapshot::MAX_LEN + 1].into()),
        Err(ErrorCode::InvalidLength)
    );
    let bind = |context_len, tag_len| {
        let body = Control::SessionBind(SessionBind {
            context: vec![1; context_len].into(),
            confirmation: vec![2; tag_len].into(),
        });
        let frame = ControlMessage { body: Some(body) }.encode_to_vec();
        ControlMessage::decode_frame(frame.into())
    };
    assert!(bind(129, 16).is_ok());
    assert_eq!(bind(129, 15), Err(ErrorCode::InvalidLength));
    assert_eq!(bind(137, 16), Err(ErrorCode::InvalidLength));
    assert_eq!(
        ControlMessage::decode_frame(vec![0; ControlMessage::MAX_LEN + 1].into()),
        Err(ErrorCode::InvalidLength)
    );
    assert_eq!(
        FileMessage::decode_frame(vec![0; FileMessage::MAX_LEN + 1].into()),
        Err(ErrorCode::InvalidLength)
    );
    let decode = |file| {
        FileMessage::decode_frame(
            FileMessage {
                transfer_id: 1,
                body: Some(file),
            }
            .encode_to_vec()
            .into(),
        )
    };
    let block = |offset, len| {
        File::Block(Block {
            chunk: 1,
            offset,
            data: vec![1; len].into(),
        })
    };
    assert!(decode(block(CHUNK_SIZE - BLOCK_SIZE, BLOCK_SIZE as usize)).is_ok());
    assert!(decode(block(CHUNK_SIZE, 1)).is_err());
    assert!(decode(block(0, BLOCK_SIZE as usize + 1)).is_err());
    assert!(
        decode(File::ManifestPage(ManifestPage {
            first_chunk: 0,
            hashes: vec![0; 31].into()
        }))
        .is_err()
    );
    assert!(
        decode(File::HaveRanges(HaveRanges {
            persisted: vec![
                ChunkRange {
                    start: 0,
                    end_exclusive: 4
                },
                ChunkRange {
                    start: 3,
                    end_exclusive: 5
                },
            ]
        }))
        .is_err()
    );
}

fn check_prefixed_frame(encoded: &[u8], golden: &str) {
    let expected: Vec<_> = golden
        .as_bytes()
        .chunks_exact(2)
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect();
    assert_eq!(golden.len(), expected.len() * 2);
    assert_eq!(&expected[..4], &(encoded.len() as u32).to_be_bytes());
    assert_eq!(&expected[4..], encoded);
}

#[test]
fn control_variants_keep_their_wire_tags_and_full_width() {
    for (body, golden) in [
        (Control::Probe(u64::MAX), "0000000b10ffffffffffffffffff01"),
        (Control::ProbeAck(150), "00000003189601"),
        (
            Control::ProbeAck(u64::MAX),
            "0000000b18ffffffffffffffffff01",
        ),
        (Control::Close(ErrorCode::NotFound as i32), "00000002200b"),
    ] {
        let frame = ControlMessage {
            body: Some(body.clone()),
        }
        .encode_to_vec();
        check_prefixed_frame(&frame, golden);
        for end in 0..frame.len() {
            assert!(ControlMessage::decode_frame(Bytes::copy_from_slice(&frame[..end])).is_err());
        }
        assert_eq!(ControlMessage::decode_frame(frame.into()), Ok(body));
    }
    assert_eq!(
        ControlMessage::decode_frame(Bytes::from_static(&[0x20, 12])),
        Err(ErrorCode::InvalidFrame)
    );
}

fn check_ipc_frame(encoded: &[u8], golden: &str) {
    check_prefixed_frame(encoded, golden);
    for end in 0..encoded.len() {
        assert!(Envelope::decode_request(&encoded[..end]).is_err());
        assert!(Envelope::decode_response(&encoded[..end]).is_err());
    }
}

#[test]
fn all_sixteen_commands_roundtrip_losslessly() {
    let commands = [
        Command::GetSnapshot(()),
        Command::SubscribeTelemetry(2),
        Command::AckTelemetry(u64::MAX),
        Command::UnsubscribeTelemetry(()),
        Command::CreateRoom("Ara".into()),
        Command::JoinRoom("012345".into()),
        Command::LeaveRoom(()),
        Command::SendFile(SendFile {
            peer_id: vec![1; 32].into(),
            source_grant: vec![2; 16].into(),
        }),
        Command::AcceptFile(AcceptFile {
            transfer_id: u64::MAX,
            destination_grant: vec![3; 16].into(),
        }),
        Command::DeclineFile(1),
        Command::PauseTransfer(1),
        Command::ResumeTransfer(1),
        Command::CancelTransfer(1),
        Command::SetPolicy(Policy {
            file_bytes_per_sec: u64::MAX,
            ..Default::default()
        }),
        Command::RepairNetwork(()),
        Command::ExportDiagnostics(()),
    ];
    let golden = [
        "00000011080110ffffffffffffffffff011a025200",
        "00000011080110ffffffffffffffffff011a025802",
        "0000001a080110ffffffffffffffffff011a0b60ffffffffffffffffff01",
        "00000011080110ffffffffffffffffff011a026a00",
        "00000014080110ffffffffffffffffff011a057203417261",
        "00000017080110ffffffffffffffffff011a087a06303132333435",
        "00000012080110ffffffffffffffffff011a03820100",
        "00000046080110ffffffffffffffffff011a378a01340a200101010101010101010101010101010101010101010101010101010101010101121002020202020202020202020202020202",
        "0000002f080110ffffffffffffffffff011a2092011d08ffffffffffffffffff01121003030303030303030303030303030303",
        "00000012080110ffffffffffffffffff011a03980101",
        "00000012080110ffffffffffffffffff011a03a00101",
        "00000012080110ffffffffffffffffff011a03a80101",
        "00000012080110ffffffffffffffffff011a03b00101",
        "0000001d080110ffffffffffffffffff011a0eba010b20ffffffffffffffffff01",
        "00000012080110ffffffffffffffffff011a03c20100",
        "00000012080110ffffffffffffffffff011a03ca0100",
    ];
    assert_eq!(commands.len(), 16);
    assert_eq!(golden.len(), commands.len());
    for (command, expected) in commands.into_iter().zip(golden) {
        let frame = request(command.clone(), u64::MAX);
        check_ipc_frame(&frame, expected);
        assert_eq!(Envelope::decode_request(&frame), Ok((u64::MAX, command)));
        assert!(Envelope::decode_response(&frame).is_err());
    }
    check_ipc_frame(
        &request(Command::GetSnapshot(()), 1),
        "00000008080110011a025200",
    );
}

#[test]
fn ipc_response_golden_frames() {
    let bodies = [
        Body::Success(()),
        Body::Error(ErrorCode::Forbidden as i32),
        Body::Snapshot(Snapshot {
            sequence: u64::MAX,
            ..Default::default()
        }),
        Body::RoomCode("012345".into()),
        Body::TransferId(u64::MAX),
        Body::DiagnosticsGrant(Bytes::from_static(&[4; 16])),
    ];
    let golden = [
        "00000006080110012200",
        "00000006080110012805",
        "0000001108011001320b08ffffffffffffffffff01",
        "0000000c080110013a06303132333435",
        "0000000f0801100140ffffffffffffffffff01",
        "00000016080110014a1004040404040404040404040404040404",
    ];
    assert_eq!(golden.len(), bodies.len());
    for (body, expected) in bodies.into_iter().zip(golden) {
        let frame = Envelope {
            version: 1,
            request_id: 1,
            body: Some(body.clone()),
        }
        .encode_to_vec();
        check_ipc_frame(&frame, expected);
        assert_eq!(Envelope::decode_response(&frame), Ok((1, body)));
        assert!(Envelope::decode_request(&frame).is_err());
    }
}

#[test]
fn ipc_snapshot_nested_fields_have_distinct_wire_values() {
    use ara_proto::ipc::{Mode, PathKind, PeerStatus, TransferState, TransferStatus};

    let snapshot = Snapshot {
        sequence: 1,
        room_name: Some("R".into()),
        peers: vec![PeerStatus {
            peer_id: vec![0xaa; 32].into(),
            path_id: 2,
            path: PathKind::RelayPair as i32,
            rtt_ms: 41,
            jitter_ms: 5,
            loss_ppm: 1_000_000,
        }],
        transfers: vec![TransferStatus {
            transfer_id: 4,
            peer_id: vec![0xbb; 32].into(),
            display_name: "F".into(),
            size: 100,
            persisted: 63,
            bytes_per_sec: 7,
            incoming: true,
            state: TransferState::Paused as i32,
        }],
        preferred: Some(Policy {
            mode: Mode::LowLatency as i32,
            tcp_split: true,
            redundancy: false,
            file_bytes_per_sec: 7,
            disable_offload: true,
        }),
        effective: Some(Policy {
            mode: Mode::Throughput as i32,
            tcp_split: false,
            redundancy: true,
            file_bytes_per_sec: 6,
            disable_offload: true,
        }),
        tx_bytes_per_sec: 9,
        game_p99_ms: 17,
    };
    let encode = |s| {
        Envelope {
            version: 1,
            request_id: 1,
            body: Some(Body::Snapshot(s)),
        }
        .encode_to_vec()
    };
    let frame = encode(snapshot.clone());
    let golden = format!(
        "00000087080110013280010801120152\
         1a2e0a20{}100218032029280530c0843d\
         223108041220{}1a01462064283f300738014002\
         2a0808011001200728013208080218012006280138094011",
        "aa".repeat(32),
        "bb".repeat(32)
    );
    check_ipc_frame(&frame, &golden);
    assert_eq!(
        Envelope::decode_response(&frame),
        Ok((1, Body::Snapshot(snapshot.clone())))
    );
    assert!(Envelope::decode_request(&frame).is_err());

    let reject = |change: fn(&mut Snapshot)| {
        let mut invalid = snapshot.clone();
        change(&mut invalid);
        assert_eq!(
            Envelope::decode_response(&encode(invalid)),
            Err(ErrorCode::InvalidFrame)
        );
    };
    reject(|s| s.sequence = 0);
    reject(|s| s.peers[0].peer_id.truncate(31));
    reject(|s| s.peers[0].path = 5);
    reject(|s| s.peers[0].loss_ppm = 1_000_001);
    reject(|s| s.transfers[0].transfer_id = 0);
    reject(|s| s.transfers[0].peer_id.truncate(31));
    reject(|s| s.transfers[0].persisted = 101);
    reject(|s| s.transfers[0].state = 6);
    reject(|s| s.preferred.as_mut().unwrap().mode = 3);
    reject(|s| s.effective.as_mut().unwrap().mode = 3);
}

#[test]
fn ipc_rejects_unrecognized_duplicate_or_invalid_commands() {
    for frame in [
        vec![8, 1, 16, 1, 26, 3, 0xd2, 1, 0],
        vec![8, 1, 16, 1, 26, 4, 82, 0, 82, 0],
        vec![8, 1, 16, 1, 26, 5, 82, 0, 0xd2, 1, 0],
        vec![8, 2, 16, 1, 26, 2, 82, 0],
        request(Command::GetSnapshot(()), 0),
        request(Command::SubscribeTelemetry(3), 1),
        request(Command::JoinRoom("12345a".into()), 1),
        request(Command::SendFile(SendFile::default()), 1),
        request(
            Command::SetPolicy(Policy {
                mode: 99,
                ..Default::default()
            }),
            1,
        ),
        request(Command::CancelTransfer(0), 1),
    ] {
        assert!(Envelope::decode_request(&frame).is_err());
    }
    assert_eq!(
        Envelope::decode_request(&vec![0; MAX_REQUEST_LEN + 1]),
        Err(ErrorCode::InvalidLength)
    );
    assert_eq!(
        Envelope::decode_response(&vec![0; MAX_RESPONSE_LEN + 1]),
        Err(ErrorCode::InvalidLength)
    );
}

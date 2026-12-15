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
    assert_eq!(commands.len(), 16);
    for command in commands {
        let frame = request(command.clone(), u64::MAX);
        assert_eq!(Envelope::decode_request(&frame), Ok((u64::MAX, command)));
        assert!(Envelope::decode_response(&frame).is_err());
    }
    let body = Body::Snapshot(Snapshot {
        sequence: u64::MAX,
        ..Default::default()
    });
    let frame = Envelope {
        version: 1,
        request_id: 1,
        body: Some(body.clone()),
    }
    .encode_to_vec();
    assert_eq!(Envelope::decode_response(&frame), Ok((1, body)));
    assert!(Envelope::decode_request(&frame).is_err());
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

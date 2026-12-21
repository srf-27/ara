use ara_proto::{
    ErrorCode, Message,
    file::{Block, ChunkRange, File, FileMessage, HaveRanges, ManifestPage, Offer},
};
use ara_transfer::{read_file_frame, write_file_frame};

#[tokio::test]
async fn invalid_fields_never_reach_the_stream() {
    for body in [
        File::Cancel(12),
        File::Offer(Offer {
            display_name: "a".into(),
            size: 1,
            sha256: vec![0; 31].into(),
        }),
        File::ManifestPage(ManifestPage {
            first_chunk: u64::MAX,
            hashes: vec![1; 32].into(),
        }),
        File::HaveRanges(HaveRanges {
            persisted: vec![ChunkRange {
                start: 3,
                end_exclusive: 3,
            }],
        }),
        File::Block(Block {
            chunk: 0,
            offset: 1,
            data: vec![1].into(),
        }),
    ] {
        let mut out = vec![42];
        let message = FileMessage {
            transfer_id: 1,
            body: Some(body),
        };
        assert_eq!(
            write_file_frame(&mut out, &message).await,
            Err(ErrorCode::InvalidFrame)
        );
        assert_eq!(out, [42]);
        assert_eq!(
            FileMessage::decode_frame(message.encode_to_vec().into()),
            Err(ErrorCode::InvalidFrame)
        );
    }
}

#[tokio::test]
async fn maximum_transfer_id_preserves_the_next_frame_boundary() {
    let message = FileMessage {
        transfer_id: u64::MAX,
        body: Some(File::Accept(())),
    };
    let expected = [
        0, 0, 0, 13, 8, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 1, 0x1a, 0,
    ];
    let mut out = Vec::new();
    write_file_frame(&mut out, &message).await.unwrap();
    assert_eq!(out, expected);
    out.extend_from_slice(&expected);
    let mut reader = out.as_slice();
    assert_eq!(read_file_frame(&mut reader).await, Ok(Some(message)));
    assert_eq!(reader, expected);
}

#[tokio::test]
async fn c1_file_frames_match_both_directions() {
    let hash = "ab".repeat(32);
    for (body, hex) in [
        (
            File::Offer(Offer {
                display_name: "a".into(),
                size: 1,
                sha256: vec![0xab; 32].into(),
            }),
            format!("0000002b080112270a016110011a20{hash}"),
        ),
        (File::Accept(()), "0000000408011a00".into()),
        (
            File::ManifestPage(ManifestPage {
                first_chunk: 1,
                hashes: vec![0xab; 32].into(),
            }),
            format!("000000280801222408011220{hash}"),
        ),
        (
            File::HaveRanges(HaveRanges {
                persisted: vec![ChunkRange {
                    start: 1,
                    end_exclusive: 3,
                }],
            }),
            "0000000a08012a060a0408011003".into(),
        ),
        (
            File::FileCredit(u64::MAX),
            "0000000d080130ffffffffffffffffff01".into(),
        ),
        (
            File::Block(Block {
                chunk: 1,
                offset: 65536,
                data: vec![0xcd].into(),
            }),
            "0000000d08013a090801108080041a01cd".into(),
        ),
        (File::Complete(()), "0000000408014200".into()),
        (File::Cancel(11), "000000040801480b".into()),
    ] {
        let expected: Vec<_> = (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect();
        let message = FileMessage {
            transfer_id: 1,
            body: Some(body),
        };
        let mut out = Vec::new();
        write_file_frame(&mut out, &message).await.unwrap();
        assert_eq!(out, expected);
        for end in 1..expected.len() {
            assert_eq!(
                read_file_frame(&mut &expected[..end]).await,
                Err(ErrorCode::InvalidFrame)
            );
        }
        let mut reader = &expected[..];
        assert_eq!(read_file_frame(&mut reader).await, Ok(Some(message)));
        assert_eq!(read_file_frame(&mut reader).await, Ok(None));
    }
}

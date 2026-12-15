use ara_proto::{ErrorCode, FlowId, FragmentHeader, OverlayHeader, RelayHeader, TrafficClass};

const OVERLAY: [u8; 16] = [1, 0x81, 1, 8, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12];
const FRAGMENT: [u8; 8] = [5, 0, 4, 0, 1, 0, 1, 2];
const RELAY: [u8; 28] = [
    1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 0xd8, 0xfa, 0xd0, 0xc3, 0xe2, 0xd9, 0x76, 0xc7, 0xa1,
    0x67, 0xb8, 0x83, 0x50, 0xbd, 0x1e, 0x7e,
];

#[test]
fn big_endian_golden_headers() {
    let overlay = OverlayHeader {
        class: TrafficClass::Realtime,
        fragmented: true,
        body_len: 264,
        flow_id: FlowId(0x01020304),
        sequence: 0x05060708090a0b0c,
    };
    let fragment = FragmentHeader {
        total_len: 1280,
        offset: 1024,
        len: 256,
        index: 1,
        count: 2,
    };
    let relay = RelayHeader {
        route_handle: 0x0102030405060708,
        counter: 0x090a0b0c,
        auth_tag: RELAY[12..].try_into().unwrap(),
    };
    assert_eq!(overlay.encode().unwrap(), OVERLAY);
    assert_eq!(fragment.encode().unwrap(), FRAGMENT);
    assert_eq!(relay.encode(), RELAY);
    assert_eq!(OverlayHeader::decode(&OVERLAY), Ok(overlay));
    assert_eq!(FragmentHeader::decode(&FRAGMENT), Ok(fragment));
    assert_eq!(RelayHeader::decode(&RELAY), Ok(relay));

    let packet = [&OVERLAY[..], &FRAGMENT, &[42; 256]].concat();
    assert_eq!(
        OverlayHeader::decode_packet(&packet),
        Ok((overlay, Some(fragment), &[42; 256][..]))
    );
    let plain = OverlayHeader {
        fragmented: false,
        body_len: 1,
        ..overlay
    };
    let packet = [&plain.encode().unwrap()[..], &[1]].concat();
    assert_eq!(
        OverlayHeader::decode_packet(&packet),
        Ok((plain, None, &[1][..]))
    );
}

#[test]
fn fixed_headers_require_exact_lengths() {
    for len in 0..=29 {
        let input = &[0; 29][..len];
        if len != 16 {
            assert_eq!(OverlayHeader::decode(input), Err(ErrorCode::InvalidLength));
        }
        if len != 8 {
            assert_eq!(FragmentHeader::decode(input), Err(ErrorCode::InvalidLength));
        }
        if len != 28 {
            assert_eq!(RelayHeader::decode(input), Err(ErrorCode::InvalidLength));
        }
    }
}

#[test]
fn invalid_flags_fragments_and_body_lengths_are_rejected() {
    for (i, byte) in [(0, 2), (1, 4), (1, 0xff), (2, 0)] {
        let mut header = OVERLAY;
        header[i] = byte;
        assert!(OverlayHeader::decode(&header).is_err());
    }
    for (i, byte) in [
        (0, 4),
        (0, 6),
        (2, 255),
        (4, 0),
        (6, 0),
        (6, 2),
        (7, 0),
        (7, 1),
        (7, 5),
    ] {
        let mut header = FRAGMENT;
        header[i] = byte;
        assert!(FragmentHeader::decode(&header).is_err());
    }
    let mut packet = [&OVERLAY[..], &FRAGMENT, &[42; 256]].concat();
    for len in 0..packet.len() {
        assert!(OverlayHeader::decode_packet(&packet[..len]).is_err());
    }
    packet.push(0);
    assert!(OverlayHeader::decode_packet(&packet).is_err());
    packet[3] += 1;
    assert_eq!(
        OverlayHeader::decode_packet(&packet),
        Err(ErrorCode::InvalidLength)
    );
}

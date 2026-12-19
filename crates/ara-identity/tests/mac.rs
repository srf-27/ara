use ara_identity::{
    RelaySigner, ReplayWindow, blake3_keyed_128, hmac_sha256_128, sign_relay,
    verify_blake3_keyed_128, verify_hmac_sha256_128,
};
use ara_proto::ErrorCode;

#[test]
fn rfc4231_case_5_and_wrong_tag_lengths() {
    let key = [0x0c; 20];
    let data: &[&[u8]] = &[b"Test With Truncation"];
    let tag = [
        0xa3, 0xb6, 0x16, 0x74, 0x73, 0x10, 0x0e, 0xe0, 0x6e, 0x0c, 0x79, 0x6c, 0x29, 0x55, 0x55,
        0x2b,
    ];
    assert_eq!(hmac_sha256_128(&key, data), tag);
    verify_hmac_sha256_128(&key, data, &tag).unwrap();
    for len in 0..16 {
        assert_eq!(
            verify_hmac_sha256_128(&key, data, &tag[..len]),
            Err(ErrorCode::InvalidLength)
        );
    }
    assert_eq!(
        verify_hmac_sha256_128(&key, data, &[0; 17]),
        Err(ErrorCode::InvalidLength)
    );
    assert_eq!(
        verify_hmac_sha256_128(&key, data, &[0; 32]),
        Err(ErrorCode::InvalidLength)
    );
    assert_eq!(
        verify_hmac_sha256_128(&key, &[b"modified"], &tag),
        Err(ErrorCode::Unauthenticated)
    );
}

#[test]
fn blake3_keyed_128_and_wrong_tag_lengths() {
    let key: [u8; 32] = std::array::from_fn(|i| i as u8);
    let data: &[&[u8]] = &[b"Test With Truncation"];
    let tag = blake3_keyed_128(&key, data);
    verify_blake3_keyed_128(&key, data, &tag).unwrap();
    for len in 0..16 {
        assert_eq!(
            verify_blake3_keyed_128(&key, data, &tag[..len]),
            Err(ErrorCode::InvalidLength)
        );
    }
    assert_eq!(
        verify_blake3_keyed_128(&key, data, &[0; 17]),
        Err(ErrorCode::InvalidLength)
    );
    assert_eq!(
        verify_blake3_keyed_128(&key, data, &[0; 32]),
        Err(ErrorCode::InvalidLength)
    );
    assert_eq!(
        verify_blake3_keyed_128(&key, &[b"modified"], &tag),
        Err(ErrorCode::Unauthenticated)
    );
}

#[test]
fn relay_mac_covers_prefix_and_payload_before_window_changes() {
    let key = std::array::from_fn(|i| i as u8);
    let payload = [0xde, 0xad, 0xbe, 0xef];
    let route = 0x0102030405060708;
    let header = sign_relay(&key, route, 0x090a0b0c, &payload);
    let signer = RelaySigner::new(route, key);
    for counter in [0, 1, u32::MAX] {
        let signed = signer.sign(counter, &payload);
        assert_eq!(
            signed.auth_tag,
            blake3_keyed_128(&key, &[&signed.prefix(), &payload])
        );
    }
    assert_eq!(
        header.auth_tag,
        [
            0x8b, 0xd5, 0xcd, 0xe5, 0x9d, 0x86, 0x26, 0xf6, 0xae, 0x19, 0x31, 0x30, 0x87, 0x74,
            0x92, 0x18
        ]
    );
    let mut window = ReplayWindow::new(route, key);
    let mut tampered = header;
    tampered.counter = u32::MAX;
    assert_eq!(
        window.verify(&tampered, &payload),
        Err(ErrorCode::Unauthenticated)
    );
    assert_eq!(
        window.verify(&header, b"other"),
        Err(ErrorCode::Unauthenticated)
    );
    assert_eq!(
        window.verify(&sign_relay(&key, route + 1, 0, &payload), &payload),
        Err(ErrorCode::Forbidden)
    );
    window.verify(&header, &payload).unwrap();
    assert_eq!(window.verify(&header, &payload), Err(ErrorCode::Replay));
}

#[test]
fn one_route_reuses_only_the_keyed_state() {
    let key = [7; 32];
    let mut window = ReplayWindow::new(42, key);
    for (counter, len) in [(1, 64), (2, 1200), (4, 1), (3, 137), (5, 128)] {
        let payload = vec![counter as u8; len];
        let header = sign_relay(&key, 42, counter, &payload);
        assert_eq!(
            window.verify(&header, b"wrong"),
            Err(ErrorCode::Unauthenticated)
        );
        window.verify(&header, &payload).unwrap();
        assert_eq!(window.verify(&header, &payload), Err(ErrorCode::Replay));
    }
}

#[test]
fn window_accepts_reordering_once_and_never_wraps() {
    let mut window = ReplayWindow::new(7, [8; 32]);
    let mut accept = |counter| window.verify(&sign_relay(&[8; 32], 7, counter, b"udp"), b"udp");
    assert!(accept(0).is_ok());
    assert_eq!(accept(0), Err(ErrorCode::Replay));
    assert!(accept(129).is_ok());
    assert!(accept(2).is_ok());
    assert_eq!(accept(2), Err(ErrorCode::Replay));
    assert_eq!(accept(1), Err(ErrorCode::Replay));
    assert!(accept(131).is_ok());
    assert!(accept(130).is_ok());
    assert_eq!(accept(129), Err(ErrorCode::Replay));
    assert!(accept(u32::MAX).is_ok());
    assert_eq!(accept(0), Err(ErrorCode::Replay));
}

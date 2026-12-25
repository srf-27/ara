use ara_proto::{
    ErrorCode, Message,
    ipc::{
        Mode, PathKind, Policy,
        v2::{
            BodyV2, CommandV2, CreatePasskeyReq, CreatedPasskeyInfo, EnvelopeV2,
            FILE_GRANT_TOKEN_LEN, GrantPurpose, IdentityInfo, IssueFileGrant,
            MAX_DIAGNOSTICS_TEXT_LEN, MAX_FILE_GRANT_TTL_SECS, MAX_GRANT_PATH_LEN,
            MAX_RANGE_ALLOC_COUNT, NetStatus, OpState, OperationStatus, PasskeyList,
            PasskeySummary, PeerMeta, PingResult, PolicyState, RequestRange, RequestV2,
            SetPeerFileGrant, SetPolicyCas, VERSION_V2, VersionInfo, peek_version,
        },
    },
    passkey::{PASSKEY_KEY_ID_LEN, PASSKEY_SECRET_LEN, PASSKEY_VERSION, PasskeyKind, PasskeyToken},
};
use bytes::Bytes;

fn policy(mode: Mode, split: bool, limit: u64) -> Policy {
    Policy {
        mode: mode as i32,
        tcp_split: split,
        redundancy: true,
        file_bytes_per_sec: limit,
        disable_offload: false,
    }
}

fn req_v2(request_id: u64, cmd: CommandV2) -> Vec<u8> {
    EnvelopeV2 {
        version: VERSION_V2,
        request_id,
        body: Some(BodyV2::Request(RequestV2 { command: Some(cmd) })),
    }
    .encode_to_vec()
}

fn resp_v2(request_id: u64, body: BodyV2) -> Vec<u8> {
    EnvelopeV2 {
        version: VERSION_V2,
        request_id,
        body: Some(body),
    }
    .encode_to_vec()
}

#[test]
fn c7_v2_golden_prefix_roundtrip_and_max_u64() {
    let get_pol = req_v2(1, CommandV2::GetPolicyState(()));
    assert_eq!(get_pol, [8, 2, 16, 1, 26, 2, 82, 0]);
    assert_eq!(peek_version(&get_pol), Ok(2));
    assert_eq!(
        EnvelopeV2::decode_request(&get_pol),
        Ok((1, CommandV2::GetPolicyState(())))
    );
    for len in 0..get_pol.len() {
        assert!(EnvelopeV2::decode_request(&get_pol[..len]).is_err());
    }

    let cas_req = req_v2(
        u64::MAX,
        CommandV2::SetPolicyCas(SetPolicyCas {
            expected_revision: u64::MAX - 1,
            policy: Some(policy(Mode::LowLatency, true, u64::MAX)),
        }),
    );
    assert_eq!(peek_version(&cas_req), Ok(2));
    assert_eq!(
        EnvelopeV2::decode_request(&cas_req),
        Ok((
            u64::MAX,
            CommandV2::SetPolicyCas(SetPolicyCas {
                expected_revision: u64::MAX - 1,
                policy: Some(policy(Mode::LowLatency, true, u64::MAX)),
            })
        ))
    );

    let q_req = req_v2(42, CommandV2::QueryOperation(u64::MAX));
    assert_eq!(
        EnvelopeV2::decode_request(&q_req),
        Ok((42, CommandV2::QueryOperation(u64::MAX)))
    );

    let alloc_req = req_v2(43, CommandV2::AllocateRequestRange(MAX_RANGE_ALLOC_COUNT));
    assert_eq!(
        EnvelopeV2::decode_request(&alloc_req),
        Ok((43, CommandV2::AllocateRequestRange(MAX_RANGE_ALLOC_COUNT)))
    );

    let pol_resp = resp_v2(
        u64::MAX,
        BodyV2::PolicyState(PolicyState {
            revision: u64::MAX,
            preferred: Some(policy(Mode::Auto, false, 0)),
            effective: Some(policy(Mode::Throughput, true, 123_456)),
        }),
    );
    assert_eq!(
        EnvelopeV2::decode_response(&pol_resp),
        Ok((
            u64::MAX,
            BodyV2::PolicyState(PolicyState {
                revision: u64::MAX,
                preferred: Some(policy(Mode::Auto, false, 0)),
                effective: Some(policy(Mode::Throughput, true, 123_456)),
            })
        ))
    );

    let op_resp = resp_v2(
        42,
        BodyV2::OperationStatus(OperationStatus {
            state: OpState::Completed as i32,
            stable_id: Some("transfer:9007199254740993".to_owned()),
            error_code: None,
        }),
    );
    assert!(EnvelopeV2::decode_response(&op_resp).is_ok());

    let range_resp = resp_v2(
        43,
        BodyV2::RequestRange(RequestRange {
            start: 100,
            end_inclusive: 100 + u64::from(MAX_RANGE_ALLOC_COUNT) - 1,
        }),
    );
    assert!(EnvelopeV2::decode_response(&range_resp).is_ok());
}

#[test]
fn c7_v2_rejects_bad_versions_non_canonical_and_inconsistent_bodies() {
    assert_eq!(peek_version(&[]), Err(ErrorCode::InvalidFrame));
    assert_eq!(peek_version(&[0x08, 0x01]), Ok(1));
    assert_eq!(
        peek_version(&[0x08, 0x03]),
        Err(ErrorCode::UnsupportedVersion)
    );
    assert_eq!(peek_version(&[0x10, 0x01]), Err(ErrorCode::InvalidFrame));

    // Zero request_id, zero query target, out-of-range alloc count, missing policy, invalid mode.
    assert!(EnvelopeV2::decode_request(&req_v2(0, CommandV2::GetPolicyState(()))).is_err());
    assert!(EnvelopeV2::decode_request(&req_v2(1, CommandV2::QueryOperation(0))).is_err());
    assert!(EnvelopeV2::decode_request(&req_v2(1, CommandV2::AllocateRequestRange(0))).is_err());
    assert!(
        EnvelopeV2::decode_request(&req_v2(
            1,
            CommandV2::AllocateRequestRange(MAX_RANGE_ALLOC_COUNT + 1)
        ))
        .is_err()
    );
    assert!(
        EnvelopeV2::decode_request(&req_v2(
            1,
            CommandV2::SetPolicyCas(SetPolicyCas {
                expected_revision: 0,
                policy: None,
            })
        ))
        .is_err()
    );
    assert!(
        EnvelopeV2::decode_request(&req_v2(
            1,
            CommandV2::SetPolicyCas(SetPolicyCas {
                expected_revision: 0,
                policy: Some(Policy {
                    mode: 99,
                    ..policy(Mode::Auto, false, 0)
                }),
            })
        ))
        .is_err()
    );

    // Wrong direction (request in response slot), reversed range, pending with stable_id, bad stable_id.
    assert!(EnvelopeV2::decode_response(&req_v2(1, CommandV2::GetPolicyState(()))).is_err());
    assert!(
        EnvelopeV2::decode_response(&resp_v2(
            1,
            BodyV2::RequestRange(RequestRange {
                start: 10,
                end_inclusive: 9,
            })
        ))
        .is_err()
    );
    assert!(
        EnvelopeV2::decode_response(&resp_v2(
            1,
            BodyV2::RequestRange(RequestRange {
                start: 0,
                end_inclusive: 5,
            })
        ))
        .is_err()
    );
    assert!(
        EnvelopeV2::decode_response(&resp_v2(
            1,
            BodyV2::OperationStatus(OperationStatus {
                state: OpState::Pending as i32,
                stable_id: Some("abc".to_owned()),
                error_code: None,
            })
        ))
        .is_err()
    );
    assert!(
        EnvelopeV2::decode_response(&resp_v2(
            1,
            BodyV2::OperationStatus(OperationStatus {
                state: OpState::Completed as i32,
                stable_id: Some("bad path/../x".to_owned()),
                error_code: None,
            })
        ))
        .is_err()
    );

    // Non-canonical trailing unknown byte rejected by re-encode equality check.
    let mut polluted = req_v2(1, CommandV2::GetPolicyState(()));
    polluted.extend_from_slice(&[0x78, 0x01]);
    assert!(EnvelopeV2::decode_request(&polluted).is_err());

    // v1 frame rejected by v2 decoder with UnsupportedVersion.
    let v1 = [8, 1, 16, 1, 26, 2, 82, 0];
    assert_eq!(
        EnvelopeV2::decode_request(&v1),
        Err(ErrorCode::UnsupportedVersion)
    );
}

#[test]
fn c7_v2_issue_file_grant_roundtrip_and_rejections() {
    let req = req_v2(
        77,
        CommandV2::IssueFileGrant(IssueFileGrant {
            purpose: GrantPurpose::SendSource as i32,
            path: "/tmp/demo.bin".to_owned(),
        }),
    );
    // Exact canonical wire check: tag 1 (0x08 0x01) MUST be explicitly encoded when Unspecified = 0.
    let mut expected = vec![
        0x08, 0x02, 0x10, 77, 0x1a, 0x13, 0x72, 0x11, 0x08, 0x01, 0x12, 0x0d,
    ];
    expected.extend_from_slice(b"/tmp/demo.bin");
    assert_eq!(req, expected);
    assert_eq!(peek_version(&req), Ok(2));
    assert_eq!(
        EnvelopeV2::decode_request(&req),
        Ok((
            77,
            CommandV2::IssueFileGrant(IssueFileGrant {
                purpose: GrantPurpose::SendSource as i32,
                path: "/tmp/demo.bin".to_owned(),
            })
        ))
    );
    for len in 0..req.len() {
        assert!(EnvelopeV2::decode_request(&req[..len]).is_err());
    }

    let grant_resp = resp_v2(
        77,
        BodyV2::FileGrant(Bytes::from_static(&[0xab; FILE_GRANT_TOKEN_LEN])),
    );
    assert_eq!(
        EnvelopeV2::decode_response(&grant_resp),
        Ok((
            77,
            BodyV2::FileGrant(Bytes::from_static(&[0xab; FILE_GRANT_TOKEN_LEN]))
        ))
    );
    assert!(
        EnvelopeV2::decode_response(&resp_v2(
            77,
            BodyV2::FileGrant(Bytes::from_static(&[0xab; 15]))
        ))
        .is_err()
    );
    assert!(
        EnvelopeV2::decode_response(&resp_v2(
            77,
            BodyV2::FileGrant(Bytes::from_static(&[0xab; 17]))
        ))
        .is_err()
    );

    for (purpose, path) in [
        (GrantPurpose::Unspecified as i32, "/tmp/demo.bin".to_owned()),
        (99, "/tmp/demo.bin".to_owned()),
        (GrantPurpose::SendSource as i32, String::new()),
        (GrantPurpose::SendSource as i32, "/tmp/a\0b".to_owned()),
        (
            GrantPurpose::ReceiveDestination as i32,
            "/tmp/a\nb".to_owned(),
        ),
        (
            GrantPurpose::ReceiveDestination as i32,
            "/tmp/a\rb".to_owned(),
        ),
        (
            GrantPurpose::SendSource as i32,
            format!("/{}", "a".repeat(MAX_GRANT_PATH_LEN)),
        ),
    ] {
        assert!(
            EnvelopeV2::decode_request(&req_v2(
                78,
                CommandV2::IssueFileGrant(IssueFileGrant { purpose, path }),
            ))
            .is_err()
        );
    }
}

#[test]
fn c7_v2_set_peer_file_grant_roundtrip_and_rejections() {
    let req = req_v2(
        88,
        CommandV2::SetPeerFileGrant(SetPeerFileGrant {
            peer_id: Bytes::from_static(&[0x33; 32]),
            allow_files: true,
            ttl_secs: 300,
        }),
    );
    assert_eq!(peek_version(&req), Ok(2));
    assert_eq!(
        EnvelopeV2::decode_request(&req),
        Ok((
            88,
            CommandV2::SetPeerFileGrant(SetPeerFileGrant {
                peer_id: Bytes::from_static(&[0x33; 32]),
                allow_files: true,
                ttl_secs: 300,
            })
        ))
    );
    for len in 0..req.len() {
        assert!(EnvelopeV2::decode_request(&req[..len]).is_err());
    }

    let ok_resp = resp_v2(88, BodyV2::Success(()));
    assert_eq!(
        EnvelopeV2::decode_response(&ok_resp),
        Ok((88, BodyV2::Success(())))
    );

    for (peer_id, allow_files, ttl_secs) in [
        (Bytes::from_static(&[0x11; 31]), true, 60),
        (Bytes::from_static(&[0x11; 33]), true, 60),
        (
            Bytes::from_static(&[0x11; 32]),
            true,
            MAX_FILE_GRANT_TTL_SECS + 1,
        ),
        (Bytes::from_static(&[0x11; 32]), false, 1),
    ] {
        assert!(
            EnvelopeV2::decode_request(&req_v2(
                89,
                CommandV2::SetPeerFileGrant(SetPeerFileGrant {
                    peer_id,
                    allow_files,
                    ttl_secs,
                }),
            ))
            .is_err()
        );
    }
}

#[test]
fn c7_v2_version_info_roundtrip_and_rejections() {
    let req = req_v2(90, CommandV2::GetVersionInfo(()));
    assert_eq!(peek_version(&req), Ok(2));
    assert_eq!(
        EnvelopeV2::decode_request(&req),
        Ok((90, CommandV2::GetVersionInfo(())))
    );

    let ok_resp = resp_v2(
        90,
        BodyV2::VersionInfo(VersionInfo {
            component: "client".to_owned(),
            component_version: "0.2.1".to_owned(),
            ipc_min: 1,
            ipc_max: 2,
            control_api_min: 1,
            control_api_max: 1,
            update_available: Some("0.3.0".to_owned()),
        }),
    );
    assert!(EnvelopeV2::decode_response(&ok_resp).is_ok());

    let desktop_no_ctrl = resp_v2(
        91,
        BodyV2::VersionInfo(VersionInfo {
            component: "desktop".to_owned(),
            component_version: "1.0.0-rc.1".to_owned(),
            ipc_min: 2,
            ipc_max: 2,
            control_api_min: 0,
            control_api_max: 0,
            update_available: None,
        }),
    );
    assert!(EnvelopeV2::decode_response(&desktop_no_ctrl).is_ok());

    for bad in [
        VersionInfo {
            component: "unknown".to_owned(),
            component_version: "0.1.0".to_owned(),
            ipc_min: 1,
            ipc_max: 2,
            control_api_min: 1,
            control_api_max: 1,
            update_available: None,
        },
        VersionInfo {
            component: "client".to_owned(),
            component_version: "v0.1.0".to_owned(),
            ipc_min: 1,
            ipc_max: 2,
            control_api_min: 1,
            control_api_max: 1,
            update_available: None,
        },
        VersionInfo {
            component: "client".to_owned(),
            component_version: "0.1.0".to_owned(),
            ipc_min: 2,
            ipc_max: 1,
            control_api_min: 1,
            control_api_max: 1,
            update_available: None,
        },
        VersionInfo {
            component: "client".to_owned(),
            component_version: "0.1.0".to_owned(),
            ipc_min: 1,
            ipc_max: 2,
            control_api_min: 0,
            control_api_max: 1,
            update_available: None,
        },
        VersionInfo {
            component: "client".to_owned(),
            component_version: "0.1.0".to_owned(),
            ipc_min: 1,
            ipc_max: 2,
            control_api_min: 1,
            control_api_max: 1,
            update_available: Some("bad".to_owned()),
        },
    ] {
        assert!(EnvelopeV2::decode_response(&resp_v2(92, BodyV2::VersionInfo(bad))).is_err());
    }
}

#[test]
fn c7_v2_diagnostics_and_identity_info_roundtrip_and_rejections() {
    let token = Bytes::from_static(&[0x5a; FILE_GRANT_TOKEN_LEN]);
    let redeem = req_v2(93, CommandV2::RedeemDiagnostics(token.clone()));
    assert_eq!(
        EnvelopeV2::decode_request(&redeem),
        Ok((93, CommandV2::RedeemDiagnostics(token)))
    );
    assert!(
        EnvelopeV2::decode_request(&req_v2(
            93,
            CommandV2::RedeemDiagnostics(Bytes::from_static(&[0x5a; 15]))
        ))
        .is_err()
    );

    let diag_resp = resp_v2(93, BodyV2::DiagnosticsText("seq=1 ok".to_owned()));
    assert_eq!(
        EnvelopeV2::decode_response(&diag_resp),
        Ok((93, BodyV2::DiagnosticsText("seq=1 ok".to_owned())))
    );
    assert!(
        EnvelopeV2::decode_response(&resp_v2(
            93,
            BodyV2::DiagnosticsText("x".repeat(MAX_DIAGNOSTICS_TEXT_LEN + 1))
        ))
        .is_err()
    );

    let id_req = req_v2(94, CommandV2::GetIdentityInfo(()));
    assert_eq!(
        EnvelopeV2::decode_request(&id_req),
        Ok((94, CommandV2::GetIdentityInfo(())))
    );

    let id_body = BodyV2::IdentityInfo(IdentityInfo {
        local_peer_id: Bytes::from_static(&[0x11; 32]),
        local_virtual_ip: Some("10.100.0.2".to_owned()),
        room_code: Some("012345".to_owned()),
        peer_meta: vec![PeerMeta {
            peer_id: Bytes::from_static(&[0x22; 32]),
            virtual_ip: Some("10.100.0.3".to_owned()),
            allow_files: true,
        }],
    });
    assert_eq!(
        EnvelopeV2::decode_response(&resp_v2(94, id_body.clone())),
        Ok((94, id_body))
    );

    assert!(
        EnvelopeV2::decode_response(&resp_v2(
            94,
            BodyV2::IdentityInfo(IdentityInfo {
                local_peer_id: Bytes::from_static(&[0x11; 31]),
                local_virtual_ip: None,
                room_code: None,
                peer_meta: vec![],
            })
        ))
        .is_err()
    );
    assert!(
        EnvelopeV2::decode_response(&resp_v2(
            94,
            BodyV2::IdentityInfo(IdentityInfo {
                local_peer_id: Bytes::from_static(&[0x11; 32]),
                local_virtual_ip: None,
                room_code: Some("12345".to_owned()),
                peer_meta: vec![],
            })
        ))
        .is_err()
    );
    assert!(
        EnvelopeV2::decode_response(&resp_v2(
            94,
            BodyV2::IdentityInfo(IdentityInfo {
                local_peer_id: Bytes::from_static(&[0x11; 32]),
                local_virtual_ip: None,
                room_code: None,
                peer_meta: vec![PeerMeta {
                    peer_id: Bytes::from_static(&[0x22; 16]),
                    virtual_ip: None,
                    allow_files: false,
                }],
            })
        ))
        .is_err()
    );
}

#[test]
fn c7_v2_passkeys_ping_and_net_status_roundtrip_and_rejections() {
    let tok = PasskeyToken {
        version: PASSKEY_VERSION,
        kind: PasskeyKind::Room,
        control_url: "https://ara.example.com".to_owned(),
        authority_peer_id: ara_proto::PeerId([0xaa; 32]),
        secret: [0xbb; PASSKEY_SECRET_LEN],
        key_id: [0x11; PASSKEY_KEY_ID_LEN],
        label: "friends".to_owned(),
        expires_at_unix_secs: None,
        max_uses: Some(1),
    };
    let encoded = tok.encode_token().unwrap();
    let doc = tok.encode_file_document().unwrap();

    for (id, cmd) in [
        (95, CommandV2::RedeemPasskey(encoded.clone())),
        (
            96,
            CommandV2::CreateRoomPasskey(CreatePasskeyReq {
                label: "LAN".to_owned(),
                ttl_secs: 3600,
                max_uses: 5,
            }),
        ),
        (97, CommandV2::ListRoomPasskeys(())),
        (
            98,
            CommandV2::RevokeRoomPasskey("1111111111111111".to_owned()),
        ),
        (99, CommandV2::PingPeer(Bytes::from_static(&[0x22; 32]))),
        (100, CommandV2::GetNetStatus(())),
    ] {
        let raw = req_v2(id, cmd.clone());
        assert_eq!(EnvelopeV2::decode_request(&raw), Ok((id, cmd)));
    }

    assert!(
        EnvelopeV2::decode_request(&req_v2(95, CommandV2::RedeemPasskey("bad".to_owned())))
            .is_err()
    );
    assert!(
        EnvelopeV2::decode_request(&req_v2(
            98,
            CommandV2::RevokeRoomPasskey("short".to_owned())
        ))
        .is_err()
    );
    assert!(
        EnvelopeV2::decode_request(&req_v2(
            99,
            CommandV2::PingPeer(Bytes::from_static(&[0x22; 31]))
        ))
        .is_err()
    );

    for (id, body) in [
        (
            96,
            BodyV2::CreatedPasskey(CreatedPasskeyInfo {
                key_id_hex: "1111111111111111".to_owned(),
                token: encoded,
                file_document: doc,
                label: "LAN".to_owned(),
                expires_at_unix_secs: None,
                max_uses: Some(1),
            }),
        ),
        (
            97,
            BodyV2::PasskeyList(PasskeyList {
                items: vec![PasskeySummary {
                    key_id_hex: "1111111111111111".to_owned(),
                    kind: "room".to_owned(),
                    label: "LAN".to_owned(),
                    use_count: 0,
                    max_uses: Some(1),
                    expires_at_unix_secs: None,
                    revoked: false,
                }],
            }),
        ),
        (
            99,
            BodyV2::PingResult(PingResult {
                peer_id: Bytes::from_static(&[0x22; 32]),
                rtt_ms: 17,
                path: PathKind::Direct as i32,
                remote_addr: "198.51.100.2:51820".to_owned(),
            }),
        ),
        (
            100,
            BodyV2::NetStatus(NetStatus {
                tun_active: false,
                tun_status: "user-space".to_owned(),
                relay_connected: true,
                relay_addr: Some("203.0.113.10:51820".to_owned()),
                public_addr: Some("198.51.100.9:41000".to_owned()),
                local_addrs: vec!["192.168.1.5:41000".to_owned()],
            }),
        ),
    ] {
        let raw = resp_v2(id, body.clone());
        assert_eq!(EnvelopeV2::decode_response(&raw), Ok((id, body)));
    }
}

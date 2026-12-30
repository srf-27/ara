use ara_proto::{
    ErrorCode, Message,
    ipc::{
        Mode, PathKind, Policy,
        v2::{
            BodyV2, CommandV2, EnvelopeV2, FILE_GRANT_TOKEN_LEN, GrantPurpose, IdentityInfo,
            IssueFileGrant, MAX_DIAGNOSTICS_TEXT_LEN, MAX_FILE_GRANT_TTL_SECS, MAX_GRANT_PATH_LEN,
            MAX_RANGE_ALLOC_COUNT, NetStatus, OpState, OperationStatus, PeerMeta, PingResult,
            PolicyState, RequestRange, RequestV2, SetPeerFileGrant, SetPolicyCas, VERSION_V2,
            VersionInfo, peek_version,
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
    assert_eq!(peek_version(&[0x08, 0x03]), Ok(3));
    assert_eq!(
        peek_version(&[0x08, 0x04]),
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
        is_room_owner: true,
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
                is_room_owner: false,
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
                is_room_owner: false,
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
                is_room_owner: false,
            })
        ))
        .is_err()
    );
}

#[test]
fn c7_v2_passkeys_ping_and_net_status_roundtrip_and_rejections() {
    let tok = PasskeyToken {
        version: PASSKEY_VERSION,
        kind: PasskeyKind::Enrollment,
        control_url: "https://ara.example.com".to_owned(),
        authority_peer_id: ara_proto::PeerId([0xaa; 32]),
        secret: vec![0xbb; PASSKEY_SECRET_LEN],
        key_id: [0x11; PASSKEY_KEY_ID_LEN],
        label: "friends".to_owned(),
        expires_at_unix_secs: None,
        max_uses: Some(1),
    };
    let encoded = tok.encode_token().unwrap();

    for (id, cmd) in [
        (95, CommandV2::RedeemPasskey(encoded.clone())),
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
            99,
            CommandV2::PingPeer(Bytes::from_static(&[0x22; 31]))
        ))
        .is_err()
    );

    for (id, body) in [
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
                relay_configured: true,
                relay_probe_ok: true,
                relay_lease_active: true,
                active_path_summary: Some("direct".to_owned()),
            }),
        ),
        (101, BodyV2::RoomCode("654321".to_owned())),
        (
            102,
            BodyV2::AppRouteStatus(ara_proto::ipc::v2::AppRouteStatus {
                active: true,
                app_paths: vec!["/usr/bin/game".to_owned()],
                detail: "active".to_owned(),
            }),
        ),
    ] {
        let raw = resp_v2(id, body.clone());
        assert_eq!(EnvelopeV2::decode_response(&raw), Ok((id, body)));
    }
}

#[test]
fn app_route_changes_require_explicit_enable_and_disable() {
    use ara_proto::ipc::v2::SetAppRoutes;
    for enabled in [false, true] {
        for paths in [vec![], vec!["/opt/ara-fixture".to_string()]] {
            let valid = enabled != paths.is_empty();
            let frame = req_v2(
                7,
                CommandV2::SetAppRoutes(SetAppRoutes {
                    enabled,
                    app_paths: paths,
                }),
            );
            assert_eq!(EnvelopeV2::decode_request(&frame).is_ok(), valid);
        }
    }
}

#[test]
fn imp11_golden_v1_v2_compatibility_unknown_fields_and_v3_roundtrip() {
    use ara_proto::{
        ipc::{
            Body, Command, Envelope, Request, Snapshot,
            v3::{
                BodyV3, CommandV3, CreateRoomV3, EnvelopeV3, FileGrantBatchResult,
                FileGrantFailure, FileGrantScope, FileGrantTtlMode, IdentityInfoV3, PeerMetaV3,
                RequestV3, SetPeerFileGrantV3, VERSION_V3,
            },
        },
        version::{
            CLIENT_IPC_RANGE, CONTROL_API_RANGE, DESKTOP_IPC_RANGE, ProtocolRange, ProtocolSet,
        },
    };

    // Frozen v0.2.7 v1 CreateRoom & Snapshot frames remain byte-compatible.
    let v1_req = Envelope {
        version: 1,
        request_id: 1,
        body: Some(Body::Request(Request {
            command: Some(Command::CreateRoom("alpha".to_owned())),
        })),
    }
    .encode_to_vec();
    assert_eq!(&v1_req[..2], &[0x08, 0x01]);
    assert_eq!(
        Envelope::decode_request(&v1_req),
        Ok((1, Command::CreateRoom("alpha".to_owned())))
    );
    let v1_snap = Envelope {
        version: 1,
        request_id: 2,
        body: Some(Body::Snapshot(Snapshot {
            sequence: 3,
            room_name: Some("alpha".to_owned()),
            peers: Vec::new(),
            transfers: Vec::new(),
            preferred: None,
            effective: None,
            tx_bytes_per_sec: 12,
            game_p99_ms: 9,
        })),
    }
    .encode_to_vec();
    assert!(Envelope::decode_response(&v1_snap).is_ok());

    // Frozen v2 SetPeerFileGrant & IdentityInfo frames reject unknown fields.
    let v2_grant = req_v2(
        3,
        CommandV2::SetPeerFileGrant(SetPeerFileGrant {
            peer_id: Bytes::from_static(&[0x11; 32]),
            allow_files: true,
            ttl_secs: 0,
        }),
    );
    assert_eq!(&v2_grant[..2], &[0x08, 0x02]);
    assert!(EnvelopeV2::decode_request(&v2_grant).is_ok());
    let mut v2_unknown = v2_grant.clone();
    v2_unknown.extend_from_slice(&[0xf8, 0x07, 0x01]); // field 127 varint 1
    assert_eq!(
        EnvelopeV2::decode_request(&v2_unknown),
        Err(ErrorCode::InvalidFrame)
    );
    let mut v1_unknown = v1_req.clone();
    v1_unknown.extend_from_slice(&[0xf8, 0x07, 0x01]);
    assert_eq!(
        Envelope::decode_request(&v1_unknown),
        Err(ErrorCode::InvalidFrame)
    );

    // v3 commands & responses round-trip canonically and reject unknown/invalid fields.
    for (id, cmd) in [
        (
            10,
            CommandV3::CreateRoomV3(CreateRoomV3 {
                room_name: "lab".to_owned(),
                subnet_cidr: Some("10.200.0.0/24".to_owned()),
            }),
        ),
        (11, CommandV3::GetIdentityInfoV3(())),
        (15, CommandV3::SetLanDiscovery(true)),
        (16, CommandV3::SetLanDiscovery(false)),
        (
            12,
            CommandV3::SetPeerFileGrantV3(SetPeerFileGrantV3 {
                scope: FileGrantScope::SelfDevice as i32,
                peer_id: Bytes::new(),
                allow_files: true,
                mode: FileGrantTtlMode::MembershipLifetime as i32,
                ttl_secs: 0,
            }),
        ),
        (
            13,
            CommandV3::SetPeerFileGrantV3(SetPeerFileGrantV3 {
                scope: FileGrantScope::Peer as i32,
                peer_id: Bytes::from_static(&[0x22; 32]),
                allow_files: false,
                mode: FileGrantTtlMode::Revoke as i32,
                ttl_secs: 0,
            }),
        ),
        (
            14,
            CommandV3::SetPeerFileGrantV3(SetPeerFileGrantV3 {
                scope: FileGrantScope::AllCurrentMembers as i32,
                peer_id: Bytes::new(),
                allow_files: true,
                mode: FileGrantTtlMode::Timed as i32,
                ttl_secs: 600,
            }),
        ),
    ] {
        let raw = EnvelopeV3 {
            version: VERSION_V3,
            request_id: id,
            body: Some(BodyV3::Request(RequestV3 {
                command: Some(cmd.clone()),
            })),
        }
        .encode_to_vec();
        assert_eq!(&raw[..2], &[0x08, 0x03]);
        assert_eq!(EnvelopeV3::decode_request(&raw), Ok((id, cmd)));
        let mut with_unknown = raw.clone();
        with_unknown.extend_from_slice(&[0xf8, 0x07, 0x01]);
        assert_eq!(
            EnvelopeV3::decode_request(&with_unknown),
            Err(ErrorCode::InvalidFrame)
        );
    }

    // Invalid v3 requests are rejected strictly.
    for bad in [
        CommandV3::CreateRoomV3(CreateRoomV3 {
            room_name: "   ".to_owned(),
            subnet_cidr: None,
        }),
        CommandV3::CreateRoomV3(CreateRoomV3 {
            room_name: "lab".to_owned(),
            subnet_cidr: Some(" 10.200.0.0/24".to_owned()),
        }),
        CommandV3::SetPeerFileGrantV3(SetPeerFileGrantV3 {
            scope: FileGrantScope::Peer as i32,
            peer_id: Bytes::from_static(&[0u8; 32]),
            allow_files: true,
            mode: FileGrantTtlMode::Timed as i32,
            ttl_secs: 60,
        }),
        CommandV3::SetPeerFileGrantV3(SetPeerFileGrantV3 {
            scope: FileGrantScope::SelfDevice as i32,
            peer_id: Bytes::new(),
            allow_files: false,
            mode: FileGrantTtlMode::MembershipLifetime as i32,
            ttl_secs: 0,
        }),
        CommandV3::SetPeerFileGrantV3(SetPeerFileGrantV3 {
            scope: FileGrantScope::SelfDevice as i32,
            peer_id: Bytes::new(),
            allow_files: true,
            mode: FileGrantTtlMode::Revoke as i32,
            ttl_secs: 0,
        }),
        CommandV3::SetPeerFileGrantV3(SetPeerFileGrantV3 {
            scope: FileGrantScope::AllCurrentMembers as i32,
            peer_id: Bytes::new(),
            allow_files: true,
            mode: FileGrantTtlMode::Timed as i32,
            ttl_secs: MAX_FILE_GRANT_TTL_SECS + 1,
        }),
    ] {
        let raw = EnvelopeV3 {
            version: VERSION_V3,
            request_id: 20,
            body: Some(BodyV3::Request(RequestV3 { command: Some(bad) })),
        }
        .encode_to_vec();
        assert!(EnvelopeV3::decode_request(&raw).is_err());
    }

    // v3 responses round-trip cleanly.
    for (id, body) in [
        (30, BodyV3::RoomCode("012345".to_owned())),
        (
            31,
            BodyV3::IdentityInfoV3(IdentityInfoV3 {
                local_peer_id: Bytes::from_static(&[0x01; 32]),
                local_virtual_ip: Some("10.200.0.1".to_owned()),
                local_allow_files: true,
                room_code: Some("012345".to_owned()),
                subnet_cidr: Some("10.200.0.0/24".to_owned()),
                is_room_owner: true,
                peer_meta: vec![PeerMetaV3 {
                    peer_id: Bytes::from_static(&[0x02; 32]),
                    virtual_ip: Some("10.200.0.2".to_owned()),
                    allow_files: false,
                    file_grant_expires_at_unix_secs: Some(999),
                    network_blocked: true,
                    exit_capable: false,
                }],
                lan_discovery_enabled: true,
                allow_exit: false,
                app_route_mode: 0,
                exit_peer_id: None,
                dns_via_exit: false,
                extra_lan_ports: Vec::new(),
                allow_mdns: false,
                app_route_paths: Vec::new(),
            }),
        ),
        (33, BodyV3::LanDiscovery(true)),
        (34, BodyV3::LanDiscovery(false)),
        (
            32,
            BodyV3::FileGrantBatchResult(FileGrantBatchResult {
                succeeded: vec![Bytes::from_static(&[0x01; 32])],
                failed: vec![FileGrantFailure {
                    peer_id: Bytes::from_static(&[0x02; 32]),
                    error_code: ErrorCode::Forbidden as i32,
                }],
            }),
        ),
    ] {
        let raw = EnvelopeV3 {
            version: VERSION_V3,
            request_id: id,
            body: Some(body.clone()),
        }
        .encode_to_vec();
        assert_eq!(EnvelopeV3::decode_response(&raw), Ok((id, body)));
    }

    // Protocol ranges & upgrade/rollback/incompatibility negotiation.
    assert_eq!(CONTROL_API_RANGE, ProtocolRange::new(1, 2));
    assert_eq!(CLIENT_IPC_RANGE, ProtocolRange::new(1, 3));
    assert_eq!(DESKTOP_IPC_RANGE, ProtocolRange::new(2, 3));
    let new_ctrl = ProtocolSet {
        control_api: Some(CONTROL_API_RANGE),
        ipc: None,
        peer: None,
    };
    let old_client = ProtocolSet {
        control_api: Some(ProtocolRange::new(1, 1)),
        ipc: Some(ProtocolRange::new(1, 2)),
        peer: None,
    };
    assert!(new_ctrl.check_compatible(&old_client).is_ok());
    let new_desktop = ProtocolSet {
        control_api: None,
        ipc: Some(DESKTOP_IPC_RANGE),
        peer: None,
    };
    let too_new = ProtocolSet {
        control_api: None,
        ipc: Some(ProtocolRange::new(4, 5)),
        peer: None,
    };
    assert!(new_desktop.check_compatible(&old_client).is_ok());
    assert!(new_desktop.check_compatible(&too_new).is_err());
}

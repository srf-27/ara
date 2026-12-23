use ara_proto::{
    ErrorCode, Message,
    ipc::{
        Mode, Policy,
        v2::{
            BodyV2, CommandV2, EnvelopeV2, MAX_RANGE_ALLOC_COUNT, OpState, OperationStatus,
            PolicyState, RequestRange, RequestV2, SetPolicyCas, VERSION_V2, peek_version,
        },
    },
};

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

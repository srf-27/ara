use ara_identity::{DeviceKey, SnapshotVerifier};
use ara_proto::{
    ErrorCode, Message,
    control::{Member, NetworkSnapshot, SignedSnapshot},
};
use bytes::Bytes;
use std::{
    alloc::{GlobalAlloc, Layout, System},
    sync::{
        Mutex,
        atomic::{AtomicUsize, Ordering},
    },
};

struct Count;
static LARGE: AtomicUsize = AtomicUsize::new(0);
// Serialize tests in this binary so parallel execution cannot interleave LARGE counts.
static TEST_LOCK: Mutex<()> = Mutex::new(());

// SAFETY: this single-test binary forwards every allocation and layout unchanged.
unsafe impl GlobalAlloc for Count {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if layout.size() >= 1_048_576 {
            LARGE.fetch_add(1, Ordering::Relaxed);
        }
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: Count = Count;

#[test]
fn signing_checks_encoded_length_before_allocating() {
    let _guard = TEST_LOCK.lock().unwrap();
    let key = DeviceKey::from_seed(&[7; 32]);
    assert_eq!(
        key.sign_snapshot(&NetworkSnapshot::default()),
        Err(ErrorCode::InvalidLength)
    );
    for extra in [0, 1] {
        // Only the encoded size is under test. The field tag and length use four bytes.
        let snapshot = NetworkSnapshot {
            network_id: vec![1; 1_048_576 - 4 + extra].into(),
            ..Default::default()
        };
        assert_eq!(snapshot.encoded_len(), 1_048_576 + extra);
        LARGE.store(0, Ordering::Relaxed);
        let result = key.sign_snapshot(&snapshot);
        let count = LARGE.load(Ordering::Relaxed);
        eprintln!(
            "encoded={} large allocations={count}",
            snapshot.encoded_len()
        );
        if extra == 1 {
            assert_eq!(result, Err(ErrorCode::InvalidLength));
            assert_eq!(count, 0);
        } else {
            assert_eq!(result.unwrap().payload.len(), SignedSnapshot::MAX_PAYLOAD);
            assert_eq!(count, 1);
        }
    }
}

#[test]
fn apply_checks_payload_length_before_allocating_and_preserves_state() {
    let _guard = TEST_LOCK.lock().unwrap();
    let authority = DeviceKey::from_seed(&[7; 32]);
    let peer = DeviceKey::from_seed(&[8; 32]);
    let make_snapshot = |version| {
        authority
            .sign_snapshot(&NetworkSnapshot {
                network_id: Bytes::from_static(&[1; 16]),
                version,
                expires_at_unix_secs: 100,
                members: vec![Member {
                    peer_id: Bytes::copy_from_slice(&peer.peer_id().0),
                    virtual_ip: Bytes::from_static(&[10, 0, 0, 1]),
                    allow_files: true,
                }],
                subnet_cidr: None,
                denied_pairs: Vec::new(),
            })
            .unwrap()
    };

    let mut verifier = SnapshotVerifier::new(authority.peer_id(), [1; 16], 3).unwrap();
    let v4 = make_snapshot(4);
    assert_eq!(verifier.apply(&v4, 1).unwrap().version, 4);

    let oversized = SignedSnapshot {
        payload: vec![1; SignedSnapshot::MAX_PAYLOAD + 1].into(),
        signature: v4.signature.clone(),
    };
    let empty_payload = SignedSnapshot {
        payload: Bytes::new(),
        signature: v4.signature.clone(),
    };
    let short_sig_oversized = SignedSnapshot {
        payload: vec![1; SignedSnapshot::MAX_PAYLOAD + 1].into(),
        signature: v4.signature.slice(..63),
    };
    for (label, invalid) in [
        ("oversized", &oversized),
        ("empty", &empty_payload),
        ("short_sig_oversized", &short_sig_oversized),
    ] {
        LARGE.store(0, Ordering::Relaxed);
        let result = verifier.apply(invalid, 1);
        let count = LARGE.load(Ordering::Relaxed);
        eprintln!("apply {label} large allocations={count}");
        assert_eq!(result, Err(ErrorCode::InvalidLength));
        assert_eq!(count, 0);
    }

    let max_bad_sig = SignedSnapshot {
        payload: vec![1; SignedSnapshot::MAX_PAYLOAD].into(),
        signature: Bytes::from_static(&[0; 64]),
    };
    LARGE.store(0, Ordering::Relaxed);
    let result = verifier.apply(&max_bad_sig, 1);
    let count = LARGE.load(Ordering::Relaxed);
    eprintln!("apply max_bad_sig large allocations={count}");
    assert_eq!(result, Err(ErrorCode::Unauthenticated));
    assert!(count >= 1);

    assert_eq!(verifier.current(1).unwrap().version, 4);
    assert_eq!(verifier.apply(&make_snapshot(5), 1).unwrap().version, 5);
}

//! Headless two-process CLI test for `ara-client file send` and `ara-client file receive`
//! using single-use C7 grants, signed snapshots, and `ALPN_PEER_V2` QUIC.

use ara_client::ipc::grants::{FileGrantPurpose, FileGrantStore, current_user_id_hash};
use ara_identity::DeviceKey;
use ara_proto::{
    ErrorCode, Message, PeerId, SessionId,
    control::{Member, NetworkSnapshot},
};
use ara_transfer::storage::sha256_bytes;
use std::{
    fs,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::atomic::{AtomicU64, Ordering},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

static SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("ara-cli-file-{label}-{}-{id}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }
    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn signed_snapshot(
    authority: &DeviceKey,
    network_id: [u8; 16],
    version: u64,
    sender: PeerId,
    receiver: PeerId,
    allow_files: bool,
) -> Vec<u8> {
    let snap = NetworkSnapshot {
        network_id: network_id.to_vec().into(),
        version,
        expires_at_unix_secs: now_secs() + 300,
        members: vec![
            Member {
                peer_id: sender.0.to_vec().into(),
                virtual_ip: vec![10, 20, 0, 1].into(),
                allow_files,
            },
            Member {
                peer_id: receiver.0.to_vec().into(),
                virtual_ip: vec![10, 20, 0, 2].into(),
                allow_files,
            },
        ],
        subnet_cidr: None,
        denied_pairs: Vec::new(),
    };
    authority.sign_snapshot(&snap).unwrap().encode_to_vec()
}

#[test]
fn grant_store_enforces_single_use_user_session_purpose_expiry_and_identity() {
    let tmp = TempDir::new("grants");
    let src = tmp.path().join("src.bin");
    let dst = tmp.path().join("dst.bin");
    fs::write(&src, b"hello").unwrap();

    let user = current_user_id_hash().unwrap();
    let other_user = [0xee; 32];
    let sess = SessionId([1; 16]);
    let other_sess = SessionId([2; 16]);
    let t0 = Instant::now();
    let mut store = FileGrantStore::new(2);

    let g1 = store
        .issue(
            user,
            sess,
            FileGrantPurpose::SendSource,
            src.clone(),
            Duration::from_secs(10),
            t0,
        )
        .unwrap();
    // Single-use + wrong user/session/purpose.
    assert_eq!(
        store.consume(
            &g1.token,
            other_user,
            sess,
            FileGrantPurpose::SendSource,
            t0
        ),
        Err(ErrorCode::Forbidden)
    );
    // Token removed on failed consumption; reissue to test remaining invariants.
    let g2 = store
        .issue(
            user,
            sess,
            FileGrantPurpose::SendSource,
            src.clone(),
            Duration::from_secs(10),
            t0,
        )
        .unwrap();
    assert_eq!(
        store.consume(
            &g2.token,
            user,
            other_sess,
            FileGrantPurpose::SendSource,
            t0
        ),
        Err(ErrorCode::Forbidden)
    );
    let g3 = store
        .issue(
            user,
            sess,
            FileGrantPurpose::SendSource,
            src.clone(),
            Duration::from_secs(10),
            t0,
        )
        .unwrap();
    assert_eq!(
        store.consume(
            &g3.token,
            user,
            sess,
            FileGrantPurpose::ReceiveDestination,
            t0
        ),
        Err(ErrorCode::Forbidden)
    );
    let g4 = store
        .issue(
            user,
            sess,
            FileGrantPurpose::SendSource,
            src.clone(),
            Duration::from_secs(10),
            t0,
        )
        .unwrap();
    assert_eq!(
        store.consume(
            &g4.token,
            user,
            sess,
            FileGrantPurpose::SendSource,
            t0 + Duration::from_secs(10)
        ),
        Err(ErrorCode::Expired)
    );
    let g5 = store
        .issue(
            user,
            sess,
            FileGrantPurpose::ReceiveDestination,
            dst.clone(),
            Duration::from_secs(10),
            t0,
        )
        .unwrap();
    let redeemed = store
        .consume(
            &g5.token,
            user,
            sess,
            FileGrantPurpose::ReceiveDestination,
            t0,
        )
        .unwrap();
    assert_eq!(redeemed.path, dst);
    // Replay fails.
    assert_eq!(
        store.consume(
            &g5.token,
            user,
            sess,
            FileGrantPurpose::ReceiveDestination,
            t0
        ),
        Err(ErrorCode::Forbidden)
    );
}

#[test]
fn cli_headless_transfer_and_revoked_and_conflict_rejection() {
    let bin = env!("CARGO_BIN_EXE_ara-client");
    let tmp = TempDir::new("e2e");
    let authority = DeviceKey::generate().unwrap();
    let s_seed = [0x11u8; 32];
    let r_seed = [0x22u8; 32];
    let sender = DeviceKey::from_seed(&s_seed);
    let receiver = DeviceKey::from_seed(&r_seed);
    let (s_cert, _) = sender.tls_identity().unwrap();
    let (r_cert, _) = receiver.tls_identity().unwrap();
    let network_id = [0x55u8; 16];
    let session_id = [0x66u8; 16];

    fs::write(tmp.path().join("s.key"), s_seed).unwrap();
    fs::write(tmp.path().join("r.key"), r_seed).unwrap();
    fs::write(tmp.path().join("s.id"), sender.peer_id().0).unwrap();
    fs::write(tmp.path().join("r.id"), receiver.peer_id().0).unwrap();
    fs::write(tmp.path().join("s.der"), &s_cert).unwrap();
    fs::write(tmp.path().join("r.der"), &r_cert).unwrap();
    fs::write(tmp.path().join("auth.id"), authority.peer_id().0).unwrap();

    let allowed_snap = tmp.path().join("allowed.snap");
    let revoked_snap = tmp.path().join("revoked.snap");
    fs::write(
        &allowed_snap,
        signed_snapshot(
            &authority,
            network_id,
            1,
            sender.peer_id(),
            receiver.peer_id(),
            true,
        ),
    )
    .unwrap();
    fs::write(
        &revoked_snap,
        signed_snapshot(
            &authority,
            network_id,
            2,
            sender.peer_id(),
            receiver.peer_id(),
            false,
        ),
    )
    .unwrap();

    let payload: Vec<u8> = (0..(2 * 1024 * 1024 + 19))
        .map(|i| (i * 17 + (i >> 5)) as u8)
        .collect();
    let digest = sha256_bytes(&payload);
    let digest_hex = hex(&digest);
    let src_path = tmp.path().join("input.bin");
    fs::write(&src_path, &payload).unwrap();

    // 1. Successful headless 4-lane transfer.
    let dst_ok = tmp.path().join("out-ok.bin");
    let ready_ok = tmp.path().join("ready-ok.txt");
    let state_ok = tmp.path().join("state-ok");
    let recv_proc = Command::new(bin)
        .args([
            "file",
            "receive",
            "--key-file",
            tmp.path().join("r.key").to_str().unwrap(),
            "--peer-cert-file",
            tmp.path().join("s.der").to_str().unwrap(),
            "--peer-id-file",
            tmp.path().join("s.id").to_str().unwrap(),
            "--authority-id-file",
            tmp.path().join("auth.id").to_str().unwrap(),
            "--snapshot-file",
            allowed_snap.to_str().unwrap(),
            "--network-id-hex",
            &hex(&network_id),
            "--session-id-hex",
            &hex(&session_id),
            "--transfer-id",
            "1",
            "--lanes",
            "4",
            "--timeout-secs",
            "20",
            "--bind",
            "127.0.0.1:0",
            "--dest",
            dst_ok.to_str().unwrap(),
            "--state-dir",
            state_ok.to_str().unwrap(),
            "--expected-size",
            &payload.len().to_string(),
            "--expected-sha256-hex",
            &digest_hex,
            "--ready-file",
            ready_ok.to_str().unwrap(),
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let wait_deadline = Instant::now() + Duration::from_secs(5);
    let addr = loop {
        if let Ok(s) = fs::read_to_string(&ready_ok)
            && !s.trim().is_empty()
        {
            break s.trim().to_string();
        }
        assert!(
            Instant::now() < wait_deadline,
            "receiver did not become ready"
        );
        std::thread::sleep(Duration::from_millis(15));
    };

    let send_out = Command::new(bin)
        .args([
            "file",
            "send",
            "--key-file",
            tmp.path().join("s.key").to_str().unwrap(),
            "--peer-cert-file",
            tmp.path().join("r.der").to_str().unwrap(),
            "--peer-id-file",
            tmp.path().join("r.id").to_str().unwrap(),
            "--authority-id-file",
            tmp.path().join("auth.id").to_str().unwrap(),
            "--snapshot-file",
            allowed_snap.to_str().unwrap(),
            "--network-id-hex",
            &hex(&network_id),
            "--session-id-hex",
            &hex(&session_id),
            "--transfer-id",
            "1",
            "--lanes",
            "4",
            "--timeout-secs",
            "20",
            "--remote",
            &addr,
            "--source",
            src_path.to_str().unwrap(),
            "--display-name",
            "cli-test.bin",
            "--attempt",
            "1",
        ])
        .output()
        .unwrap();
    let recv_out = recv_proc.wait_with_output().unwrap();
    assert!(
        send_out.status.success(),
        "send failed: {}",
        String::from_utf8_lossy(&send_out.stderr)
    );
    assert!(
        recv_out.status.success(),
        "recv failed: {}",
        String::from_utf8_lossy(&recv_out.stderr)
    );
    assert_eq!(fs::read(&dst_ok).unwrap(), payload);
    assert!(String::from_utf8_lossy(&send_out.stdout).contains("status=ok role=send"));
    assert!(
        String::from_utf8_lossy(&recv_out.stdout)
            .contains("status=ok role=receive state=completed")
    );

    // 2. Revoked snapshot fails closed on BOTH sides over real QUIC before creating destination.
    let dst_rev = tmp.path().join("out-rev.bin");
    let ready_rev = tmp.path().join("ready-rev.txt");
    let rev_recv = Command::new(bin)
        .args([
            "file",
            "receive",
            "--key-file",
            tmp.path().join("r.key").to_str().unwrap(),
            "--peer-cert-file",
            tmp.path().join("s.der").to_str().unwrap(),
            "--peer-id-file",
            tmp.path().join("s.id").to_str().unwrap(),
            "--authority-id-file",
            tmp.path().join("auth.id").to_str().unwrap(),
            "--snapshot-file",
            revoked_snap.to_str().unwrap(),
            "--network-id-hex",
            &hex(&network_id),
            "--session-id-hex",
            &hex(&session_id),
            "--transfer-id",
            "2",
            "--lanes",
            "4",
            "--timeout-secs",
            "10",
            "--bind",
            "127.0.0.1:0",
            "--dest",
            dst_rev.to_str().unwrap(),
            "--state-dir",
            tmp.path().join("state-rev").to_str().unwrap(),
            "--expected-size",
            &payload.len().to_string(),
            "--expected-sha256-hex",
            &digest_hex,
            "--ready-file",
            ready_rev.to_str().unwrap(),
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let rev_deadline = Instant::now() + Duration::from_secs(5);
    let rev_addr = loop {
        if let Ok(s) = fs::read_to_string(&ready_rev)
            && !s.trim().is_empty()
        {
            break s.trim().to_string();
        }
        assert!(
            Instant::now() < rev_deadline,
            "revoked receiver did not become ready"
        );
        std::thread::sleep(Duration::from_millis(15));
    };
    let rev_send = Command::new(bin)
        .args([
            "file",
            "send",
            "--key-file",
            tmp.path().join("s.key").to_str().unwrap(),
            "--peer-cert-file",
            tmp.path().join("r.der").to_str().unwrap(),
            "--peer-id-file",
            tmp.path().join("r.id").to_str().unwrap(),
            "--authority-id-file",
            tmp.path().join("auth.id").to_str().unwrap(),
            "--snapshot-file",
            revoked_snap.to_str().unwrap(),
            "--network-id-hex",
            &hex(&network_id),
            "--session-id-hex",
            &hex(&session_id),
            "--transfer-id",
            "2",
            "--lanes",
            "4",
            "--timeout-secs",
            "10",
            "--remote",
            &rev_addr,
            "--source",
            src_path.to_str().unwrap(),
            "--display-name",
            "cli-revoked.bin",
            "--attempt",
            "1",
        ])
        .output()
        .unwrap();
    let rev_out = rev_recv.wait_with_output().unwrap();
    assert!(!rev_send.status.success());
    assert!(!rev_out.status.success());
    let rev_err = String::from_utf8_lossy(&rev_out.stderr);
    let rev_send_err = String::from_utf8_lossy(&rev_send.stderr);
    assert!(
        rev_err.contains("PermissionDenied") || rev_err.contains("Forbidden"),
        "expected PermissionDenied/Forbidden on receiver, got: {rev_err}"
    );
    assert!(
        rev_send_err.contains("PermissionDenied") || rev_send_err.contains("Forbidden"),
        "expected PermissionDenied/Forbidden on sender, got: {rev_send_err}"
    );
    assert!(!dst_rev.exists());

    // 3. Pre-existing destination fails closed without overwriting.
    let dst_exist = tmp.path().join("out-exist.bin");
    fs::write(&dst_exist, b"KEEP").unwrap();
    let exist_out = Command::new(bin)
        .args([
            "file",
            "receive",
            "--key-file",
            tmp.path().join("r.key").to_str().unwrap(),
            "--peer-cert-file",
            tmp.path().join("s.der").to_str().unwrap(),
            "--peer-id-file",
            tmp.path().join("s.id").to_str().unwrap(),
            "--authority-id-file",
            tmp.path().join("auth.id").to_str().unwrap(),
            "--snapshot-file",
            allowed_snap.to_str().unwrap(),
            "--network-id-hex",
            &hex(&network_id),
            "--session-id-hex",
            &hex(&session_id),
            "--transfer-id",
            "3",
            "--lanes",
            "4",
            "--timeout-secs",
            "5",
            "--bind",
            "127.0.0.1:0",
            "--dest",
            dst_exist.to_str().unwrap(),
            "--state-dir",
            tmp.path().join("state-exist").to_str().unwrap(),
            "--expected-size",
            &payload.len().to_string(),
            "--expected-sha256-hex",
            &digest_hex,
        ])
        .output()
        .unwrap();
    assert!(!exist_out.status.success());
    assert_eq!(fs::read(&dst_exist).unwrap(), b"KEEP");
}

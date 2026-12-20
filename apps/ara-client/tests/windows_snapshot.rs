#![cfg(windows)]

#[path = "support/snapshot.rs"]
mod snapshot;

use ara_client::ipc::{ReadonlyPipeServer, SnapshotClient, pipe_name_for_current_user};
use ara_proto::{
    ErrorCode,
    ipc::{Body, Command, MAX_REQUEST_LEN},
};
use snapshot::raw_rpc;
use std::{
    ffi::c_void,
    io,
    os::windows::io::RawHandle,
    process::{Child, Command as ProcessCommand, Stdio},
    ptr,
    sync::atomic::{AtomicU64, Ordering},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::windows::named_pipe::ClientOptions,
};

static NEXT_PIPE_SEQ: AtomicU64 = AtomicU64::new(1);

fn unique_test_pipe(label: &str) -> String {
    let seq = NEXT_PIPE_SEQ.fetch_add(1, Ordering::Relaxed);
    format!(r"\\.\pipe\ara-test-{}-{}-{seq}", label, std::process::id())
}

struct ChildGuard(Child);

impl ChildGuard {
    fn spawn_same_user_sleeper() -> Self {
        let child = ProcessCommand::new("ping")
            .args(["-n", "10", "127.0.0.1"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn same-user ping helper");
        Self(child)
    }

    fn id(&self) -> u32 {
        self.0.id()
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[tokio::test]
async fn readonly_pipe_rejects_decline_file_with_canonical_error_frame() {
    let name = unique_test_pipe("golden");
    let mut server = ReadonlyPipeServer::bind(name.clone(), Some(std::process::id())).unwrap();
    let mut pipe = ClientOptions::new().open(&name).unwrap();
    let exchange = async {
        // v1, request 1, DeclineFile(1). Keep both directions independent of Prost.
        pipe.write_all(&[0, 0, 0, 9, 8, 1, 16, 1, 26, 3, 0x98, 1, 1])
            .await
            .unwrap();
        let mut reply = [0; 10];
        pipe.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply, [0, 0, 0, 6, 8, 1, 16, 1, 40, 5]);
    };
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        let (served, ()) = tokio::join!(server.accept_one(), exchange);
        served.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn named_pipe_full_window_preserves_reads_and_denials() {
    let name = unique_test_pipe("capacity");
    let mut server = ReadonlyPipeServer::bind(name.clone(), Some(std::process::id())).unwrap();
    let exchange = async |id, command| {
        let (served, response) = tokio::join!(server.accept_one(), raw_rpc(&name, id, command));
        served.unwrap();
        let (reply_id, body) = response.unwrap();
        assert_eq!(reply_id, id);
        body
    };
    tokio::time::timeout(
        std::time::Duration::from_secs(60),
        snapshot::check_capacity(exchange),
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn real_named_pipe_round_trip_dedup_and_malformed_frame_isolation() {
    let pipe_name = unique_test_pipe("roundtrip");
    let mut server = ReadonlyPipeServer::bind(pipe_name.clone(), Some(std::process::id())).unwrap();

    // Exclusive first-instance binding must reject hijacking / duplicate binds.
    let dup = ReadonlyPipeServer::bind(pipe_name.clone(), None);
    assert!(dup.is_err(), "duplicate first_pipe_instance bind must fail");

    let serve_task = tokio::spawn(async move {
        for _ in 0..12 {
            server.accept_one().await.unwrap();
        }
    });

    let client = SnapshotClient::pin_on_pipe(std::process::id(), pipe_name.clone()).unwrap();
    let s1 = client.snapshot().await.unwrap();
    let s2 = client.snapshot().await.unwrap();
    assert_eq!(s1.sequence, 1);
    assert_eq!(s2.sequence, 2);
    assert!(s1.peers.is_empty() && s1.transfers.is_empty());

    // Exact retry with the same request_id returns the original sequence.
    let (id3, body3) = raw_rpc(&pipe_name, 777, Command::GetSnapshot(()))
        .await
        .unwrap();
    assert_eq!(id3, 777);
    assert!(matches!(body3, Body::Snapshot(s) if s.sequence == 3));
    let (_, body3_retry) = raw_rpc(&pipe_name, 777, Command::GetSnapshot(()))
        .await
        .unwrap();
    assert!(matches!(body3_retry, Body::Snapshot(s) if s.sequence == 3));

    // Reusing the same request_id with a different command returns Replay.
    let (_, replay) = raw_rpc(&pipe_name, 777, Command::LeaveRoom(()))
        .await
        .unwrap();
    assert_eq!(replay, Body::Error(ErrorCode::Replay as i32));

    // Fresh request_id with a non-GetSnapshot command returns Forbidden.
    let (_, forbidden) = raw_rpc(&pipe_name, 888, Command::LeaveRoom(()))
        .await
        .unwrap();
    assert_eq!(forbidden, Body::Error(ErrorCode::Forbidden as i32));
    for (id, command, expected) in [
        (888, Command::CreateRoom("one".into()), ErrorCode::Replay),
        (889, Command::CreateRoom("one".into()), ErrorCode::Forbidden),
        (889, Command::CreateRoom("two".into()), ErrorCode::Replay),
        (889, Command::CreateRoom("one".into()), ErrorCode::Forbidden),
    ] {
        assert_eq!(
            raw_rpc(&pipe_name, id, command).await.unwrap(),
            (id, Body::Error(expected as i32))
        );
    }

    // Oversized frame must be rejected cleanly without breaking subsequent valid calls.
    {
        let mut raw = ClientOptions::new().open(&pipe_name).unwrap();
        raw.write_u32((MAX_REQUEST_LEN + 1) as u32).await.unwrap();
        let _ = raw.flush().await;
        let mut buf = [0u8; 4];
        assert!(raw.read_exact(&mut buf).await.is_err());
    }

    // Valid call after malformed frame still succeeds with the next sequence.
    let s4 = client.snapshot().await.unwrap();
    assert_eq!(s4.sequence, 4);

    serve_task.await.unwrap();
}

#[tokio::test]
async fn rejects_mismatched_server_pid_and_unauthorized_client_pid() {
    let other_proc = ChildGuard::spawn_same_user_sleeper();

    // 1) Client expects `other_proc` PID, but actual pipe server is current process.
    let pipe_a = unique_test_pipe("wrong-server-pid");
    let mut server_a = ReadonlyPipeServer::bind(pipe_a.clone(), None).unwrap();
    let task_a = tokio::spawn(async move {
        let _ = server_a.accept_one().await;
    });
    let wrong_client = SnapshotClient::pin_on_pipe(other_proc.id(), pipe_a).unwrap();
    let err = wrong_client.snapshot().await.unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
    tokio::time::timeout(std::time::Duration::from_secs(3), task_a)
        .await
        .expect("server_a timed out")
        .unwrap();

    // 2) Server only authorizes `other_proc` PID, so current process must be disconnected.
    let pipe_b = unique_test_pipe("wrong-client-pid");
    let mut server_b = ReadonlyPipeServer::bind(pipe_b.clone(), Some(other_proc.id())).unwrap();
    let task_b = tokio::spawn(async move {
        server_b.accept_one().await.unwrap();
    });
    let client_b = SnapshotClient::pin_on_pipe(std::process::id(), pipe_b).unwrap();
    assert!(client_b.snapshot().await.is_err());
    tokio::time::timeout(std::time::Duration::from_secs(3), task_b)
        .await
        .expect("server_b timed out")
        .unwrap();
}

#[tokio::test]
async fn rejects_queries_after_pinned_process_exits() {
    let mut child = ChildGuard::spawn_same_user_sleeper();
    let pipe_name = unique_test_pipe("exited-proc");
    let client = SnapshotClient::pin_on_pipe(child.id(), pipe_name).unwrap();
    let _ = child.0.kill();
    let _ = child.0.wait();

    let err = client.snapshot().await.unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
}

#[test]
fn pipe_security_descriptor_is_protected_current_user_only_dacl() {
    const SE_KERNEL_OBJECT: u32 = 6;
    const DACL_SECURITY_INFORMATION: u32 = 0x0000_0004;
    const SDDL_REVISION_1: u32 = 1;

    #[link(name = "advapi32")]
    unsafe extern "system" {
        fn GetSecurityInfo(
            handle: RawHandle,
            object_type: u32,
            security_info: u32,
            ppsid_owner: *mut *mut c_void,
            ppsid_group: *mut *mut c_void,
            pp_dacl: *mut *mut c_void,
            pp_sacl: *mut *mut c_void,
            pp_sd: *mut *mut c_void,
        ) -> u32;
        fn ConvertSecurityDescriptorToStringSecurityDescriptorW(
            sd: *const c_void,
            requested_sddl_revision: u32,
            security_information: u32,
            string_sd: *mut *mut u16,
            string_sd_len: *mut u32,
        ) -> i32;
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn LocalFree(mem: *mut c_void) -> *mut c_void;
    }

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let _guard = rt.enter();

    let default_pipe = pipe_name_for_current_user().unwrap();
    let user_sid = default_pipe
        .strip_prefix(r"\\.\pipe\ara-control-")
        .expect("pipe name must embed user SID");
    assert!(user_sid.starts_with("S-1-"), "unexpected SID: {user_sid}");

    let pipe_name = unique_test_pipe("dacl");
    let server = ReadonlyPipeServer::bind(pipe_name, None).unwrap();
    let handle = server.listener_raw_handle().expect("active pipe handle");

    let mut sd: *mut c_void = ptr::null_mut();
    let status = unsafe {
        GetSecurityInfo(
            handle,
            SE_KERNEL_OBJECT,
            DACL_SECURITY_INFORMATION,
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
            &mut sd,
        )
    };
    assert_eq!(status, 0, "GetSecurityInfo failed with {status}");
    assert!(!sd.is_null());

    let mut sddl_ptr: *mut u16 = ptr::null_mut();
    let mut sddl_len: u32 = 0;
    let ok = unsafe {
        ConvertSecurityDescriptorToStringSecurityDescriptorW(
            sd,
            SDDL_REVISION_1,
            DACL_SECURITY_INFORMATION,
            &mut sddl_ptr,
            &mut sddl_len,
        )
    };
    unsafe { LocalFree(sd) };
    assert_ne!(
        ok, 0,
        "ConvertSecurityDescriptorToStringSecurityDescriptorW failed"
    );
    let sddl = unsafe {
        let slice = std::slice::from_raw_parts(sddl_ptr, sddl_len as usize);
        let text = String::from_utf16_lossy(slice);
        LocalFree(sddl_ptr.cast());
        text
    };
    let sddl = sddl.trim_end_matches('\0');
    assert!(
        sddl.starts_with("D:P("),
        "expected protected DACL, got: {sddl}"
    );
    assert!(
        sddl_matches_current_user_trustee(sddl, user_sid),
        "DACL must grant access to current user SID {user_sid}, got: {sddl}"
    );
    for forbidden in [
        ";;;WD)",
        ";;;AU)",
        ";;;AN)",
        ";;;NU)",
        ";;;BG)",
        ";;;BU)",
        ";;;AC)",
        ";;;S-1-15-2-1)",
    ] {
        assert!(
            !sddl.contains(forbidden),
            "DACL must not contain broad trustee {forbidden}: {sddl}"
        );
    }
}

fn sddl_well_known_alias(user_sid: &str) -> Option<&'static str> {
    // ConvertSecurityDescriptorToStringSecurityDescriptorW abbreviates well-known user SIDs
    // (such as the GitHub Actions windows-latest built-in Administrator RID -500 -> "LA").
    if user_sid.starts_with("S-1-5-21-") && user_sid.ends_with("-500") {
        Some("LA")
    } else if user_sid == "S-1-5-18" {
        Some("SY")
    } else if user_sid == "S-1-5-19" {
        Some("LS")
    } else if user_sid == "S-1-5-20" {
        Some("NS")
    } else {
        None
    }
}

fn sddl_matches_current_user_trustee(sddl: &str, user_sid: &str) -> bool {
    let exact = format!(";;;{user_sid})");
    if sddl.contains(&exact) {
        return true;
    }
    if let Some(alias) = sddl_well_known_alias(user_sid) {
        let aliased = format!(";;;{alias})");
        return sddl.contains(&aliased);
    }
    false
}

#[test]
fn sddl_trustee_matcher_handles_builtin_admin_alias_without_weakening_other_sids() {
    let admin_sid = "S-1-5-21-1326781838-1725453237-3268527573-500";
    let regular_sid = "S-1-5-21-1326781838-1725453237-3268527573-1001";
    assert!(sddl_matches_current_user_trustee(
        "D:P(A;;FA;;;LA)",
        admin_sid
    ));
    assert!(sddl_matches_current_user_trustee(
        &format!("D:P(A;;FA;;;{admin_sid})"),
        admin_sid
    ));
    assert!(!sddl_matches_current_user_trustee(
        "D:P(A;;FA;;;LA)",
        regular_sid
    ));
    assert!(sddl_matches_current_user_trustee(
        &format!("D:P(A;;FA;;;{regular_sid})"),
        regular_sid
    ));
    assert!(!sddl_matches_current_user_trustee(
        "D:P(A;;FA;;;WD)",
        admin_sid
    ));
}

#[test]
fn windows_snapshot_cli_rejects_zero_pid_and_missing_daemon() {
    let zero = ProcessCommand::new(env!("CARGO_BIN_EXE_ara-client"))
        .args(["snapshot", "--daemon-pid", "0"])
        .output()
        .unwrap();
    assert_eq!(zero.status.code(), Some(2));
    assert!(zero.stdout.is_empty());

    let missing = ProcessCommand::new(env!("CARGO_BIN_EXE_ara-client"))
        .args(["snapshot", "--daemon-pid", &std::process::id().to_string()])
        .output()
        .unwrap();
    assert!(!missing.status.success());
    assert!(missing.stdout.is_empty());
}

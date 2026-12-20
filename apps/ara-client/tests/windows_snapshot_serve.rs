#![cfg(windows)]

#[path = "support/snapshot.rs"]
mod snapshot;

use ara_client::ipc::SnapshotClient;
use std::{
    io::Read,
    process::{Command, Stdio},
    time::{Duration, Instant},
};

#[tokio::test(flavor = "current_thread")]
async fn windows_snapshot_serve_serves_pinned_parent_and_exits_on_stdin_eof() {
    // Use an older, live process with the same SID. Age and identity alone cannot
    // distinguish this sibling from the real launcher.
    let mut sibling = Command::new("ping")
        .args(["-n", "15", "127.0.0.1"])
        .stdout(Stdio::null())
        .spawn()
        .unwrap();
    let mut rejected = Command::new(env!("CARGO_BIN_EXE_ara-client"))
        .args(["snapshot-serve", "--parent-pid"])
        .arg(sibling.id().to_string())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // Keep stdin open: even a service that rejects EOF must reject the wrong PID first.
    let deadline = Instant::now() + Duration::from_secs(3);
    while rejected.try_wait().unwrap().is_none() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(10));
    }
    let finished = rejected.try_wait().unwrap().is_some();
    if !finished {
        let _ = rejected.kill();
    }
    let rejected = rejected.wait_with_output().unwrap();
    let alive = sibling.try_wait().unwrap().is_none();
    let _ = sibling.kill();
    sibling.wait().unwrap();
    assert!(alive);
    assert!(
        finished,
        "service did not reject a non-parent before stdin EOF"
    );
    assert!(
        rejected.stdout.is_empty(),
        "unexpected readiness: {:?}",
        rejected.stdout
    );
    assert!(!rejected.status.success());
    let reason = String::from_utf8_lossy(&rejected.stderr);
    assert!(
        reason.contains("PermissionDenied") && reason.contains("parent process"),
        "{reason}"
    );

    let child = launch_service();
    let client = SnapshotClient::pin(child.id()).expect("pin child snapshot service");
    let first = client.snapshot().await.expect("first snapshot");
    assert_eq!(first.sequence, 1);
    assert!(first.peers.is_empty());
    assert!(first.transfers.is_empty());

    let second = client.snapshot().await.expect("second snapshot");
    assert_eq!(second.sequence, 2);

    stop_service(child);

    let child = launch_service();
    let name = ara_client::ipc::pipe_name_for_current_user().unwrap();
    let exchange = async |id, command| {
        let (reply_id, body) = snapshot::raw_rpc(&name, id, command).await.unwrap();
        assert_eq!(reply_id, id);
        body
    };
    tokio::time::timeout(Duration::from_secs(60), snapshot::check_capacity(exchange))
        .await
        .unwrap();
    stop_service(child);
}

fn launch_service() -> std::process::Child {
    let mut child = Command::new(env!("CARGO_BIN_EXE_ara-client"))
        .args(["snapshot-serve", "--parent-pid"])
        .arg(std::process::id().to_string())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn ara-client snapshot-serve");

    let mut ready = [0u8; 1];
    child
        .stdout
        .as_mut()
        .expect("piped stdout")
        .read_exact(&mut ready)
        .expect("read readiness byte");
    assert_eq!(ready, [0x01]);

    child
}

fn stop_service(mut child: std::process::Child) {
    // Closing stdin triggers graceful shutdown.
    drop(child.stdin.take());
    let deadline = Instant::now() + Duration::from_secs(3);
    let status = loop {
        if let Some(status) = child.try_wait().expect("poll child status") {
            break status;
        }
        assert!(
            Instant::now() < deadline,
            "ara-client snapshot-serve did not exit after stdin EOF"
        );
        std::thread::sleep(Duration::from_millis(10));
    };
    assert!(status.success(), "unexpected child exit status: {status}");
}

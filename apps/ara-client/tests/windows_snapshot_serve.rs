#![cfg(windows)]

use ara_client::ipc::SnapshotClient;
use std::{
    io::Read,
    process::{Command, Stdio},
    time::{Duration, Instant},
};

#[tokio::test(flavor = "current_thread")]
async fn windows_snapshot_serve_serves_pinned_parent_and_exits_on_stdin_eof() {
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

    let client = SnapshotClient::pin(child.id()).expect("pin child snapshot service");
    let first = client.snapshot().await.expect("first snapshot");
    assert_eq!(first.sequence, 1);
    assert!(first.peers.is_empty());
    assert!(first.transfers.is_empty());

    let second = client.snapshot().await.expect("second snapshot");
    assert_eq!(second.sequence, 2);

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

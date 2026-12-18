#![cfg(target_os = "linux")]
// Run only under the documented private /run mount, never the host runtime directory.
use ara_proto::{
    VERSION,
    ipc::{Body, Command, Envelope, MAX_RESPONSE_LEN, Snapshot},
};
use prost::Message;
use std::{
    fs,
    io::{BufRead, BufReader, Read, Write},
    os::unix::{
        fs::{PermissionsExt, symlink},
        net::UnixListener,
    },
    path::{Path, PathBuf},
    process::{Child, Command as Process, Stdio},
    time::Duration,
};

const CASE: &str = "ARA_SNAPSHOT_TEST_CASE";
const READY: &str = "snapshot-fixture-ready";
const TEST: &str = "per_user_snapshot_cli";

fn private_socket_path() -> PathBuf {
    let mountinfo = fs::read_to_string("/proc/self/mountinfo").unwrap();
    assert!(
        mountinfo.lines().any(|line| {
            let Some((before, after)) = line.split_once(" - ") else {
                return false;
            };
            before.split_whitespace().nth(4) == Some("/run")
                && after
                    .split_whitespace()
                    .take(2)
                    .eq(["tmpfs", "ara-snapshot-test"])
        }),
        "test requires a private tmpfs named ara-snapshot-test mounted on /run"
    );
    let uid = unsafe { libc::getuid() };
    assert_ne!(uid, 0);
    PathBuf::from(format!("/run/ara/{uid}/control.sock"))
}

struct Service(Child);
impl Drop for Service {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn serve(path: &Path, case: &str) {
    let listener = UnixListener::bind(path).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
    println!("{READY}");
    std::io::stdout().flush().unwrap();
    let (mut stream, _) = listener.accept().unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    if case == "wrong-peer" {
        let mut raw = [0];
        assert_eq!(
            stream.read(&mut raw).unwrap(),
            0,
            "no request before peer PID verification"
        );
        return;
    }
    let mut length = [0; 4];
    stream.read_exact(&mut length).unwrap();
    let size = u32::from_be_bytes(length) as usize;
    assert!(
        (8..=17).contains(&size),
        "only the request ID can vary in length"
    );
    let mut frame = [0; 17];
    stream.read_exact(&mut frame[..size]).unwrap();
    let (id, command) = Envelope::decode_request(&frame[..size]).unwrap();
    assert_eq!(command, Command::GetSnapshot(()));
    if case == "oversize" {
        stream
            .write_all(&((MAX_RESPONSE_LEN + 1) as u32).to_be_bytes())
            .unwrap();
    } else if case != "silent" {
        let response = Envelope {
            version: u32::from(VERSION),
            request_id: if case == "wrong-id" {
                id.wrapping_add(1).max(1)
            } else {
                id
            },
            body: Some(Body::Snapshot(Snapshot {
                sequence: 17,
                room_name: Some("not printed by CLI".into()),
                tx_bytes_per_sec: 31,
                game_p99_ms: 12,
                ..Snapshot::default()
            })),
        }
        .encode_to_vec();
        stream
            .write_all(&(response.len() as u32).to_be_bytes())
            .unwrap();
        stream.write_all(&response).unwrap();
    }
    let mut raw = [0];
    assert_eq!(
        stream.read(&mut raw).unwrap(),
        0,
        "only one request is permitted"
    );
}

fn cli(daemon_pid: u32) -> std::process::Output {
    Process::new(env!("CARGO_BIN_EXE_ara-client"))
        .args(["snapshot", "--daemon-pid", &daemon_pid.to_string()])
        .output()
        .unwrap()
}

#[test]
#[ignore = "requires isolated Linux /run mount and a non-root caller"]
fn per_user_snapshot_cli() {
    let path = private_socket_path();
    if let Ok(case) = std::env::var(CASE) {
        serve(&path, &case);
        return;
    }
    for case in ["ok", "wrong-peer", "wrong-id", "oversize", "silent"] {
        let mut child = Service(
            Process::new(std::env::current_exe().unwrap())
                .args(["--ignored", "--exact", TEST, "--nocapture"])
                .env(CASE, case)
                .stdout(Stdio::piped())
                .spawn()
                .unwrap(),
        );
        let mut stdout = BufReader::new(child.0.stdout.take().unwrap());
        let mut line = String::new();
        loop {
            line.clear();
            assert_ne!(
                stdout.read_line(&mut line).unwrap(),
                0,
                "fixture exited before ready"
            );
            if line.trim_end().ends_with(READY) {
                break;
            }
        }
        let pid = if case == "wrong-peer" {
            std::process::id()
        } else {
            child.0.id()
        };
        let report = cli(pid);
        let result = std::str::from_utf8(&report.stdout).unwrap();
        if case == "ok" {
            assert!(report.status.success(), "{:?}", report.stderr);
            assert_eq!(
                result,
                "sequence=17 peers=0 transfers=0 tx_bytes_per_sec=31 game_p99_ms=12\n"
            );
        } else {
            assert!(!report.status.success());
            assert!(result.is_empty());
            let err = std::str::from_utf8(&report.stderr).unwrap();
            let expected = match case {
                "wrong-peer" => "does not belong to the trusted daemon",
                "wrong-id" => "response ID mismatch",
                "silent" => "snapshot deadline elapsed",
                _ => "invalid Ara snapshot response length",
            };
            assert!(err.contains(expected), "{case}: {err}");
        }
        let mut remaining = String::new();
        stdout.read_to_string(&mut remaining).unwrap();
        assert!(child.0.wait().unwrap().success(), "{case}: {remaining}");
        fs::remove_file(&path).unwrap();
        println!("snapshot fixture case={case} passed");
    }

    // Both rejected path cases must fail before even attempting to connect.
    let alternative = path.with_file_name("alternate.sock");
    let listener = UnixListener::bind(&alternative).unwrap();
    listener.set_nonblocking(true).unwrap();
    fs::set_permissions(&alternative, fs::Permissions::from_mode(0o600)).unwrap();
    symlink(&alternative, &path).unwrap();
    let rejected = cli(std::process::id());
    assert!(!rejected.status.success());
    assert!(String::from_utf8_lossy(&rejected.stderr).contains("untrusted Ara control socket"));
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
    fs::remove_file(&path).unwrap();
    fs::remove_file(alternative).unwrap();

    let listener = UnixListener::bind(&path).unwrap();
    listener.set_nonblocking(true).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o660)).unwrap();
    let rejected = cli(std::process::id());
    assert!(!rejected.status.success());
    assert!(String::from_utf8_lossy(&rejected.stderr).contains("untrusted Ara control socket"));
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
    fs::remove_file(path).unwrap();
    println!("snapshot fixture symlink=denied mode0660=denied before connect");
}

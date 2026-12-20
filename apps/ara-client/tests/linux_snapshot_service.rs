#![cfg(target_os = "linux")]

#[path = "support/snapshot.rs"]
mod snapshot;

use ara_proto::{
    ErrorCode, VERSION,
    ipc::{Body, Command, Envelope, MAX_REQUEST_LEN, MAX_RESPONSE_LEN, Request, Snapshot},
};
use prost::Message;
use std::{
    fs,
    io::{Read, Write},
    os::{
        fd::AsRawFd,
        unix::{
            fs::{FileTypeExt, MetadataExt, PermissionsExt},
            net::{UnixListener, UnixStream},
            process::CommandExt,
        },
    },
    path::{Path, PathBuf},
    process::{Child, Command as Process, ExitStatus, Stdio},
    thread,
    time::{Duration, Instant},
};

const WAIT: Duration = Duration::from_secs(3);

fn owned_private_path() -> PathBuf {
    let mountinfo = fs::read_to_string("/proc/self/mountinfo").unwrap();
    let container_tmpfs = Path::new("/.dockerenv").is_file()
        && std::env::var("ARA_SNAPSHOT_TEST_CONTAINER_TMPFS").as_deref() == Ok("1");
    assert!(
        mountinfo.lines().any(|line| {
            let Some((before, after)) = line.split_once(" - ") else {
                return false;
            };
            if before.split_whitespace().nth(4) != Some("/run")
                || before
                    .split_whitespace()
                    .any(|f| f.starts_with("shared:") || f.starts_with("master:"))
            {
                return false;
            }
            let mut kind = after.split_whitespace();
            kind.next() == Some("tmpfs")
                && match kind.next() {
                    Some("ara-snapshot-test") => true,
                    Some("tmpfs") => container_tmpfs,
                    _ => false,
                }
        }),
        "test requires a task-owned private /run tmpfs, not the host runtime directory"
    );
    let uid = unsafe { libc::getuid() };
    assert_ne!(uid, 0);
    PathBuf::from(format!("/run/ara/{uid}/control.sock"))
}

fn socket_id(path: &Path) -> (u64, u64) {
    let m = fs::symlink_metadata(path).unwrap();
    assert!(m.file_type().is_socket());
    assert_eq!(m.uid(), unsafe { libc::getuid() });
    assert_eq!(m.mode() & 0o7777, 0o600);
    (m.dev(), m.ino())
}

struct Service {
    child: Child,
    lifetime: Option<UnixStream>,
}

impl Service {
    fn spawn() -> Self {
        let (parent, inherited) = UnixStream::pair().unwrap();
        let child = launch_with(Some(&inherited));
        drop(inherited);
        parent.set_read_timeout(Some(WAIT)).unwrap();
        Self {
            child,
            lifetime: Some(parent),
        }
    }

    fn ready(&mut self) {
        let mut byte = [0];
        self.lifetime
            .as_mut()
            .unwrap()
            .read_exact(&mut byte)
            .unwrap();
        assert_eq!(byte, [1]);
    }

    fn wait(&mut self) -> ExitStatus {
        let deadline = Instant::now() + WAIT;
        loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                return status;
            }
            assert!(
                Instant::now() < deadline,
                "service did not stop before the deadline"
            );
            thread::sleep(Duration::from_millis(10));
        }
    }

    fn stop(&mut self) {
        drop(self.lifetime.take());
        assert!(self.wait().success());
    }
}

impl Drop for Service {
    fn drop(&mut self) {
        drop(self.lifetime.take());
        // Ensure the one test-owned child cannot leak on a test failure.
        if self.child.try_wait().ok().flatten().is_none() {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

fn launch_with(inherited: Option<&UnixStream>) -> Child {
    let raw = inherited.map_or(987_654, AsRawFd::as_raw_fd);
    let mut process = Process::new(env!("CARGO_BIN_EXE_ara-client"));
    process
        .args(["snapshot-serve", "--supervisor-fd", &raw.to_string()])
        .stdin(Stdio::null());
    if inherited.is_some() {
        // Only async-signal-safe fd operations before exec; both initial ends are CLOEXEC.
        unsafe {
            process.pre_exec(move || {
                let flags = libc::fcntl(raw, libc::F_GETFD);
                if flags < 0 || libc::fcntl(raw, libc::F_SETFD, flags & !libc::FD_CLOEXEC) < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
    }
    process.spawn().unwrap()
}

const FOREIGN_PEER_TEST: &str = "foreign_test_socket_owner";
const FOREIGN_PEER_ENV: &str = "ARA_C7_TEST_FOREIGN_PEER";

#[test]
#[ignore = "one-shot peer used only by the real service test in its private /run"]
fn foreign_test_socket_owner() {
    if std::env::var(FOREIGN_PEER_ENV).as_deref() != Ok("1") {
        return;
    }
    let path = owned_private_path().with_file_name("test-foreign-peer.sock");
    let listener = UnixListener::bind(&path).unwrap();
    let (mut stream, _) = listener.accept().unwrap();
    stream.set_read_timeout(Some(WAIT)).unwrap();
    assert_eq!(stream.read(&mut [0]).unwrap(), 0);
    fs::remove_file(path).unwrap();
}

fn assert_authentic_supervisor_required(path: &Path) {
    let mut missing = Service {
        child: launch_with(None),
        lifetime: None,
    };
    assert!(!missing.wait().success());
    assert!(!path.exists());

    let foreign_path = path.with_file_name("test-foreign-peer.sock");
    let mut foreign = Service {
        child: Process::new(std::env::current_exe().unwrap())
            .args(["--ignored", "--exact", FOREIGN_PEER_TEST])
            .env(FOREIGN_PEER_ENV, "1")
            .spawn()
            .unwrap(),
        lifetime: None,
    };
    let deadline = Instant::now() + WAIT;
    let inherited = loop {
        match UnixStream::connect(&foreign_path) {
            Ok(stream) => break stream,
            Err(err) if Instant::now() < deadline && err.kind() == std::io::ErrorKind::NotFound => {
                thread::sleep(Duration::from_millis(10))
            }
            Err(err) => panic!("foreign peer not available: {err}"),
        }
    };
    let mut wrong_peer = Service {
        child: launch_with(Some(&inherited)),
        lifetime: None,
    };
    drop(inherited);
    assert!(!wrong_peer.wait().success());
    assert!(foreign.wait().success());
    assert!(!path.exists());
    println!(
        "product C7: missing FD and connected same-UID FD from another PID refused before binding"
    );
}
fn exchange(path: &Path, request_id: u64, command: Command) -> Body {
    let mut stream = UnixStream::connect(path).unwrap();
    stream.set_read_timeout(Some(WAIT)).unwrap();
    stream.set_write_timeout(Some(WAIT)).unwrap();
    let request = Envelope {
        version: u32::from(VERSION),
        request_id,
        body: Some(Body::Request(Request {
            command: Some(command),
        })),
    }
    .encode_to_vec();
    assert!(request.len() <= MAX_REQUEST_LEN);
    stream
        .write_all(&(request.len() as u32).to_be_bytes())
        .unwrap();
    stream.write_all(&request).unwrap();

    let mut length = [0u8; 4];
    stream.read_exact(&mut length).unwrap();
    let length = u32::from_be_bytes(length) as usize;
    assert!((1..=MAX_RESPONSE_LEN).contains(&length));
    let mut response = vec![0; length];
    stream.read_exact(&mut response).unwrap();
    let (id, body) = Envelope::decode_response(&response).unwrap();
    assert_eq!(id, request_id);
    assert_eq!(stream.read(&mut [0]).unwrap(), 0);
    body
}

fn assert_idle(snapshot: Snapshot, sequence: u64) {
    assert_eq!(
        snapshot,
        Snapshot {
            sequence,
            ..Snapshot::default()
        }
    );
}

#[test]
#[ignore = "requires isolated Linux /run tmpfs and a non-root test-owned supervisor"]
fn real_snapshot_service_lifecycle() {
    let path = owned_private_path();
    assert!(!path.exists());

    assert_authentic_supervisor_required(&path);

    let mut service = Service::spawn();
    service.ready();
    let owned = socket_id(&path);

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let snapshot_client = ara_client::ipc::SnapshotClient::pin(service.child.id() as i32).unwrap();
    assert_idle(runtime.block_on(snapshot_client.snapshot()).unwrap(), 1);
    assert_idle(runtime.block_on(snapshot_client.snapshot()).unwrap(), 2);
    let sample = Body::Snapshot(Snapshot {
        sequence: 3,
        ..Snapshot::default()
    });
    assert_eq!(exchange(&path, 11, Command::GetSnapshot(())), sample);
    assert_eq!(exchange(&path, 11, Command::GetSnapshot(())), sample);
    assert_eq!(
        exchange(&path, 11, Command::LeaveRoom(())),
        Body::Error(ErrorCode::Replay as i32)
    );
    assert_eq!(
        exchange(&path, 12, Command::CreateRoom("not enabled".into())),
        Body::Error(ErrorCode::Forbidden as i32)
    );
    assert_eq!(
        exchange(&path, 12, Command::GetSnapshot(())),
        Body::Error(ErrorCode::Replay as i32)
    );
    for (command, expected) in [
        (Command::CreateRoom("changed".into()), ErrorCode::Replay),
        (Command::LeaveRoom(()), ErrorCode::Replay),
        (
            Command::CreateRoom("not enabled".into()),
            ErrorCode::Forbidden,
        ),
    ] {
        assert_eq!(exchange(&path, 12, command), Body::Error(expected as i32));
    }
    let Body::Snapshot(next) = exchange(&path, 13, Command::GetSnapshot(())) else {
        panic!("expected the next idle snapshot");
    };
    assert_idle(next, 4);

    // This is the genuine existing CLI with the correct daemon PID and UID.
    // As a separate process, it is not the authorized launcher and must fail.
    let outsider = Process::new(env!("CARGO_BIN_EXE_ara-client"))
        .args(["snapshot", "--daemon-pid", &service.child.id().to_string()])
        .output()
        .unwrap();
    assert!(!outsider.status.success());
    assert!(outsider.stdout.is_empty());
    assert_eq!(socket_id(&path), owned);
    println!(
        "product C7: actual idle sequences=1,2,3,4; replay stable; mutation and same-UID outsider denied"
    );

    let mut duplicate = Service::spawn();
    assert!(!duplicate.wait().success());
    assert_eq!(socket_id(&path), owned);
    assert_idle(runtime.block_on(snapshot_client.snapshot()).unwrap(), 5);
    service.stop();
    assert!(!path.exists());
    assert!(runtime.block_on(snapshot_client.snapshot()).is_err());
    println!(
        "product C7: existing listener preserved; supervisor EOF stopped service and reclaimed its inode"
    );

    let mut replacement_check = Service::spawn();
    replacement_check.ready();
    let moved_original = path.with_file_name("test-owned-original.sock");
    fs::rename(&path, &moved_original).unwrap();
    let replacement = UnixListener::bind(&path).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    let replacement_inode = socket_id(&path);
    assert_ne!(socket_id(&moved_original), replacement_inode);
    replacement_check.stop();
    assert_eq!(socket_id(&path), replacement_inode);
    let _client = UnixStream::connect(&path).unwrap();
    let _accepted = replacement.accept().unwrap();
    fs::remove_file(&path).unwrap();
    fs::remove_file(moved_original).unwrap();
    println!("product C7: cleanup left the already replaced inode and its listener usable");

    let mut full = Service::spawn();
    full.ready();
    runtime.block_on(snapshot::check_capacity(async |id, command| {
        exchange(&path, id, command)
    }));
    full.stop();
    assert!(!path.exists());
    println!("product C7: 4096 distinct IDs, Busy on 4097, original read and denial preserved");
}

//! Read-only Linux client for the per-user Contract 7 endpoint.
use ara_proto::{
    ErrorCode, VERSION,
    ipc::{Body, Command, Envelope, MAX_RESPONSE_LEN, Request, Snapshot},
};
use prost::Message;
use std::{
    io,
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd},
        unix::fs::{FileTypeExt, MetadataExt},
    },
    path::Path,
    time::Duration,
};
use tokio::{
    fs,
    io::{AsyncReadExt, AsyncWriteExt},
    net::UnixStream,
    time::timeout,
};

const TIMEOUT: Duration = Duration::from_secs(3);

fn deny(reason: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, reason)
}

fn invalid(reason: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, reason)
}

fn caller_uid() -> io::Result<u32> {
    // These libc queries have no pointer arguments or side effects.
    let (uid, effective) = unsafe { (libc::getuid(), libc::geteuid()) };
    if uid == 0 || uid != effective {
        return Err(deny("snapshot requires a non-privileged per-user caller"));
    }
    Ok(uid)
}

fn open_pidfd(pid: i32) -> io::Result<OwnedFd> {
    if pid <= 0 {
        return Err(deny("a positive trusted daemon PID is required"));
    }
    // pidfd_open has no pointer arguments and returns a fresh owned descriptor on success.
    let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0u32) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { OwnedFd::from_raw_fd(fd as i32) })
}

fn require_live(pid: &OwnedFd) -> io::Result<()> {
    let mut entry = libc::pollfd {
        fd: pid.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    // A pidfd becomes readable on exit; fail closed on any reported event.
    match unsafe { libc::poll(&mut entry, 1, 0) } {
        0 => Ok(()),
        -1 => Err(io::Error::last_os_error()),
        _ => Err(deny("trusted daemon process is no longer live")),
    }
}

async fn directory(path: &Path, uid: u32, private: bool) -> io::Result<()> {
    let m = fs::symlink_metadata(path).await?;
    let mode = m.mode() & 0o7777;
    if !m.is_dir()
        || m.uid() != uid
        || (private && mode != 0o700)
        || (!private && mode & 0o022 != 0)
    {
        return Err(deny("untrusted Ara runtime directory"));
    }
    Ok(())
}

async fn socket_identity(path: &Path, uid: u32) -> io::Result<(u64, u64)> {
    let m = fs::symlink_metadata(path).await?;
    if !m.file_type().is_socket() || m.uid() != uid || m.mode() & 0o7777 != 0o600 {
        return Err(deny("untrusted Ara control socket"));
    }
    Ok((m.dev(), m.ino()))
}

/// A lifetime-pinned same-UID daemon. The expected PID must come directly from a
/// trusted launcher, not from the socket or a writable PID file.
pub struct SnapshotClient {
    expected_pid: i32,
    uid: u32,
    daemon: OwnedFd,
}

impl SnapshotClient {
    /// Establish identity once at startup. A replacement process requires a new
    /// trusted launch; queries on this client never reopen the pidfd.
    pub fn pin(expected_pid: i32) -> io::Result<Self> {
        let uid = caller_uid()?;
        let daemon = open_pidfd(expected_pid)?;
        require_live(&daemon)?;
        Ok(Self {
            expected_pid,
            uid,
            daemon,
        })
    }

    pub async fn snapshot(&self) -> io::Result<Snapshot> {
        timeout(TIMEOUT, query(self))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "Ara snapshot deadline elapsed"))?
    }
}

/// One-shot CLI helper. Long-lived callers keep a SnapshotClient from startup.
pub async fn get_snapshot(expected_pid: i32) -> io::Result<Snapshot> {
    SnapshotClient::pin(expected_pid)?.snapshot().await
}

fn request_id() -> io::Result<u64> {
    let mut bytes = [0u8; 8];
    // This is only a unique request correlation ID, not a credential.
    // The writable buffer is valid for exactly the length passed to getrandom.
    let n = unsafe { libc::getrandom(bytes.as_mut_ptr().cast(), bytes.len(), libc::GRND_NONBLOCK) };
    if n < 0 {
        return Err(io::Error::last_os_error());
    }
    if n as usize != bytes.len() {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "short kernel random read",
        ));
    }
    Ok(u64::from_ne_bytes(bytes).max(1))
}

async fn query(client: &SnapshotClient) -> io::Result<Snapshot> {
    require_live(&client.daemon)?;
    let uid = caller_uid()?;
    if uid != client.uid {
        return Err(deny("caller UID changed after pinning the daemon"));
    }
    let run = Path::new("/run");
    let ara = run.join("ara");
    let user = ara.join(uid.to_string());
    directory(run, 0, false).await?;
    directory(&ara, 0, false).await?;
    directory(&user, uid, true).await?;
    let path = user.join("control.sock");
    let inode = socket_identity(&path, uid).await?;
    let mut stream = UnixStream::connect(&path).await?;
    let peer = stream.peer_cred()?;
    if peer.uid() != uid
        || peer.pid() != Some(client.expected_pid)
        || socket_identity(&path, uid).await? != inode
    {
        return Err(deny(
            "Ara control socket does not belong to the trusted daemon",
        ));
    }
    require_live(&client.daemon)?;
    let request_id = request_id()?;
    let request = Envelope {
        version: u32::from(VERSION),
        request_id,
        body: Some(Body::Request(Request {
            command: Some(Command::GetSnapshot(())),
        })),
    }
    .encode_to_vec();
    stream.write_u32(request.len() as u32).await?;
    stream.write_all(&request).await?;

    let size = stream.read_u32().await? as usize;
    if !(1..=MAX_RESPONSE_LEN).contains(&size) {
        return Err(invalid("invalid Ara snapshot response length"));
    }
    let mut frame = vec![0; size];
    stream.read_exact(&mut frame).await?;
    let (id, response) =
        Envelope::decode_response(&frame).map_err(|_| invalid("invalid Ara snapshot response"))?;
    if id != request_id {
        return Err(invalid("Ara snapshot response ID mismatch"));
    }
    require_live(&client.daemon)?;
    match response {
        Body::Snapshot(snapshot) => Ok(snapshot),
        Body::Error(code) => {
            let code = ErrorCode::try_from(code).map_err(|_| invalid("unknown Ara error"))?;
            Err(io::Error::other(format!(
                "Ara daemon rejected GetSnapshot: {code:?}"
            )))
        }
        _ => Err(invalid("unexpected response to GetSnapshot")),
    }
}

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
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};
use tokio::{
    fs,
    io::{AsyncReadExt, AsyncWriteExt},
    net::{UnixListener, UnixStream},
    sync::{Mutex, Semaphore},
    time::timeout,
};

use super::service::{C7Backend, C7Service, serve_c7_connection};
use ara_identity::fill_secure_random;
use ara_proto::SessionId;

pub const MAX_CONCURRENT_C7_CLIENTS: usize = 16;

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
    socket_path: Option<std::path::PathBuf>,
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
            socket_path: None,
        })
    }

    pub fn pin_on_socket(expected_pid: i32, socket_path: std::path::PathBuf) -> io::Result<Self> {
        let uid = caller_uid()?;
        let daemon = open_pidfd(expected_pid)?;
        require_live(&daemon)?;
        Ok(Self {
            expected_pid,
            uid,
            daemon,
            socket_path: Some(socket_path),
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
    let path = if let Some(custom) = &client.socket_path {
        validate_socket_parents(custom, uid).await?;
        custom.clone()
    } else {
        let run = Path::new("/run");
        let ara = run.join("ara");
        let user = ara.join(uid.to_string());
        directory(run, 0, false).await?;
        directory(&ara, 0, false).await?;
        directory(&user, uid, true).await?;
        user.join("control.sock")
    };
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

fn directory_sync(path: &Path, uid: u32, private: bool) -> io::Result<()> {
    let m = std::fs::symlink_metadata(path)?;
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

fn socket_identity_sync(path: &Path, uid: u32) -> io::Result<(u64, u64)> {
    let m = std::fs::symlink_metadata(path)?;
    if !m.file_type().is_socket() || m.uid() != uid || m.mode() & 0o7777 != 0o600 {
        return Err(deny("untrusted Ara control socket"));
    }
    Ok((m.dev(), m.ino()))
}

fn default_socket_path(uid: u32) -> PathBuf {
    Path::new("/run")
        .join("ara")
        .join(uid.to_string())
        .join("control.sock")
}

/// Prefer `/run/ara/<uid>/control.sock` when that 0700 runtime dir exists (preserves
/// isolated namespace tests), else fall back to the per-user private state directory.
pub fn default_shared_socket_path() -> io::Result<PathBuf> {
    let uid = caller_uid()?;
    let run_user = Path::new("/run").join("ara").join(uid.to_string());
    if run_user.symlink_metadata().is_ok() {
        directory_sync(Path::new("/run"), 0, false)?;
        directory_sync(Path::new("/run/ara"), 0, false)?;
        directory_sync(&run_user, uid, true)?;
        return Ok(run_user.join("control.sock"));
    }
    let state_dir = if let Some(xdg) = std::env::var_os("XDG_STATE_HOME").filter(|v| !v.is_empty())
    {
        PathBuf::from(xdg).join("ara")
    } else if let Some(home) = std::env::var_os("HOME").filter(|v| !v.is_empty()) {
        PathBuf::from(home).join(".local").join("state").join("ara")
    } else {
        return Err(deny("cannot determine per-user Ara socket directory"));
    };
    super::service::ensure_private_dir(&state_dir)
        .map_err(|_| deny("failed to prepare per-user Ara socket directory"))?;
    directory_sync(&state_dir, uid, true)?;
    Ok(state_dir.join("control.sock"))
}

async fn validate_socket_parents(path: &Path, uid: u32) -> io::Result<()> {
    if path == default_socket_path(uid) {
        directory(Path::new("/run"), 0, false).await?;
        directory(Path::new("/run/ara"), 0, false).await?;
        directory(&Path::new("/run/ara").join(uid.to_string()), uid, true).await?;
        return Ok(());
    }
    let parent = path
        .parent()
        .ok_or_else(|| deny("control socket path missing parent directory"))?;
    directory(parent, uid, true).await
}

/// Connect a persistent authenticated C7 stream to a lifetime-pinned same-UID Linux daemon.
pub async fn connect_daemon_stream(
    socket_path: Option<&Path>,
    expected_pid: i32,
) -> io::Result<(OwnedFd, UnixStream)> {
    let uid = caller_uid()?;
    let daemon = open_pidfd(expected_pid)?;
    require_live(&daemon)?;
    let path = match socket_path {
        Some(p) => p.to_path_buf(),
        None => default_shared_socket_path()?,
    };
    validate_socket_parents(&path, uid).await?;
    let inode = socket_identity(&path, uid).await?;
    let stream = UnixStream::connect(&path).await?;
    let peer = stream.peer_cred()?;
    if peer.uid() != uid
        || peer.pid() != Some(expected_pid)
        || socket_identity(&path, uid).await? != inode
    {
        return Err(deny(
            "Ara control socket does not belong to the trusted daemon",
        ));
    }
    require_live(&daemon)?;
    Ok((daemon, stream))
}

/// Discover and connect to the shared per-user Linux daemon without requiring a pre-known PID.
pub async fn connect_default_daemon_stream(
    socket_path: Option<&Path>,
) -> io::Result<(u32, OwnedFd, UnixStream)> {
    let uid = caller_uid()?;
    let path = match socket_path {
        Some(p) => p.to_path_buf(),
        None => default_shared_socket_path()?,
    };
    validate_socket_parents(&path, uid).await?;
    let inode = socket_identity(&path, uid).await?;
    let stream = UnixStream::connect(&path).await?;
    let peer = stream.peer_cred()?;
    let Some(server_pid) = peer.pid().filter(|&p| p > 0) else {
        return Err(deny("Ara control socket missing peer PID"));
    };
    if peer.uid() != uid || socket_identity(&path, uid).await? != inode {
        return Err(deny("Ara control socket peer UID or inode mismatch"));
    }
    let daemon = open_pidfd(server_pid)?;
    require_live(&daemon)?;
    Ok((server_pid as u32, daemon, stream))
}

fn is_provably_stale_socket_connect_err(err: &io::Error) -> bool {
    err.kind() == io::ErrorKind::ConnectionRefused
}

struct UnixSocketLease {
    path: PathBuf,
    uid: u32,
    identity: (u64, u64),
}

impl Drop for UnixSocketLease {
    fn drop(&mut self) {
        if let Ok(actual) = socket_identity_sync(&self.path, self.uid)
            && actual == self.identity
        {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

/// Multi-client authenticated Linux Unix socket server hosting `C7Service` (v1 + v2).
pub struct FullUnixServer {
    uid: u32,
    listener: UnixListener,
    _lease: UnixSocketLease,
    allowed_client: Option<(i32, OwnedFd)>,
    permits: Arc<Semaphore>,
    next_generation: AtomicU64,
}

impl FullUnixServer {
    pub fn bind(socket_path: Option<PathBuf>, allowed_client_pid: Option<i32>) -> io::Result<Self> {
        let uid = caller_uid()?;
        let allowed_client = match allowed_client_pid {
            Some(pid) => {
                let fd = open_pidfd(pid)?;
                require_live(&fd)?;
                Some((pid, fd))
            }
            None => None,
        };
        let path = match socket_path {
            Some(p) => p,
            None => default_shared_socket_path()?,
        };
        if path == default_socket_path(uid) {
            directory_sync(Path::new("/run"), 0, false)?;
            directory_sync(Path::new("/run/ara"), 0, false)?;
            directory_sync(&Path::new("/run/ara").join(uid.to_string()), uid, true)?;
        } else {
            let parent = path
                .parent()
                .ok_or_else(|| deny("control socket path missing parent directory"))?;
            directory_sync(parent, uid, true)?;
        }
        // Remove stale socket file only if it is provably unconnected, owned by `uid`,
        // and still the exact same inode we probed.
        if let Ok(meta) = std::fs::symlink_metadata(&path)
            && meta.file_type().is_socket()
            && meta.uid() == uid
        {
            let id_before = (meta.dev(), meta.ino());
            if let Err(err) = std::os::unix::net::UnixStream::connect(&path)
                && is_provably_stale_socket_connect_err(&err)
                && let Ok(after) = std::fs::symlink_metadata(&path)
                && after.file_type().is_socket()
                && after.uid() == uid
                && (after.dev(), after.ino()) == id_before
            {
                let _ = std::fs::remove_file(&path);
            }
        }
        // Parent directory is already verified 0700 and owned by `uid`; set socket mode
        // directly without mutating the process-wide umask (which breaks concurrent mkdirs).
        let listener = UnixListener::bind(&path)?;
        let meta = std::fs::symlink_metadata(&path)?;
        if !meta.file_type().is_socket() || meta.uid() != uid {
            return Err(deny("untrusted Ara control socket created on bind"));
        }
        if let Err(err) =
            std::fs::set_permissions(&path, std::os::unix::fs::PermissionsExt::from_mode(0o600))
        {
            let _ = std::fs::remove_file(&path);
            return Err(err);
        }
        let identity = match socket_identity_sync(&path, uid) {
            Ok(id) => id,
            Err(err) => {
                let _ = std::fs::remove_file(&path);
                return Err(err);
            }
        };
        Ok(Self {
            uid,
            listener,
            _lease: UnixSocketLease {
                path,
                uid,
                identity,
            },
            allowed_client,
            permits: Arc::new(Semaphore::new(MAX_CONCURRENT_C7_CLIENTS)),
            next_generation: AtomicU64::new(1),
        })
    }

    pub fn socket_path(&self) -> &Path {
        &self._lease.path
    }

    pub async fn accept_connection(
        &self,
    ) -> io::Result<
        Option<(
            tokio::sync::OwnedSemaphorePermit,
            UnixStream,
            SessionId,
            u64,
        )>,
    > {
        let (stream, _) = self.listener.accept().await?;
        let Ok(peer) = stream.peer_cred() else {
            return Ok(None);
        };
        if peer.uid() != self.uid {
            return Ok(None);
        }
        if let Some((allowed_pid, fd)) = &self.allowed_client
            && (peer.pid() != Some(*allowed_pid) || require_live(fd).is_err())
        {
            return Ok(None);
        }
        let Ok(permit) = self.permits.clone().try_acquire_owned() else {
            return Ok(None);
        };
        let generation = self.next_generation.fetch_add(1, Ordering::Relaxed);
        let mut sid = [0u8; 16];
        if fill_secure_random(&mut sid).is_err() {
            return Ok(None);
        }
        Ok(Some((permit, stream, SessionId(sid), generation)))
    }

    pub async fn accept_and_spawn<B: C7Backend + 'static>(
        &self,
        service: Arc<Mutex<C7Service<B>>>,
        principal: [u8; 32],
    ) -> io::Result<()> {
        let Some((permit, stream, session, generation)) = self.accept_connection().await? else {
            return Ok(());
        };
        tokio::spawn(async move {
            let _permit = permit;
            let _ = serve_c7_connection(stream, service, principal, session, generation).await;
        });
        Ok(())
    }
}

/// Send `SIGTERM` to a verified same-UID live daemon via `pidfd_open` + `pidfd_send_signal`.
pub fn signal_daemon_stop(pid: u32) -> io::Result<()> {
    let uid = caller_uid()?;
    let pid_i32 =
        i32::try_from(pid).map_err(|_| deny("a positive trusted daemon PID is required"))?;
    let fd = open_pidfd(pid_i32)?;
    let status = std::fs::read_to_string(format!("/proc/{pid_i32}/status"))
        .map_err(|_| deny("daemon PID is not accessible"))?;
    let same_uid = status
        .lines()
        .find_map(|l| l.strip_prefix("Uid:"))
        .is_some_and(|rest| {
            rest.split_whitespace()
                .next()
                .and_then(|u| u.parse::<u32>().ok())
                == Some(uid)
        });
    if !same_uid {
        return Err(deny("daemon PID UID mismatch"));
    }
    require_live(&fd)?;
    // SAFETY: `fd` is a live owned pidfd; null siginfo and flags 0 are valid for pidfd_send_signal.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_pidfd_send_signal,
            fd.as_raw_fd(),
            libc::SIGTERM,
            std::ptr::null::<libc::siginfo_t>(),
            0u32,
        )
    };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::process::ExitStatusExt;

    #[test]
    fn signal_daemon_stop_rejects_zero_and_terminates_same_uid_child() {
        assert!(signal_daemon_stop(0).is_err());
        let mut child = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .expect("spawn sleep child");
        let pid = child.id();
        signal_daemon_stop(pid).expect("signal_daemon_stop child");
        let deadline = std::time::Instant::now() + Duration::from_secs(3);
        let status = loop {
            if let Some(st) = child.try_wait().expect("try_wait") {
                break st;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "child did not exit after SIGTERM"
            );
            std::thread::sleep(Duration::from_millis(20));
        };
        assert_eq!(status.signal(), Some(libc::SIGTERM));
    }
}

//! Foreground, disconnected C7 snapshot service for one trusted native parent.
//! No network, room, file grants, subscription, or platform mutation is enabled.
use ara_proto::{
    ErrorCode, VERSION,
    ipc::{Body, Command, Envelope, MAX_REQUEST_LEN, Snapshot},
};
use prost::Message;
use std::{
    collections::{HashMap, hash_map::Entry},
    fs, io,
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd, RawFd},
        unix::{
            fs::{FileTypeExt, MetadataExt},
            net::UnixStream as StdUnixStream,
        },
    },
    path::{Path, PathBuf},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, Interest, unix::AsyncFd},
    net::{UnixListener, UnixStream},
    signal::unix::{SignalKind, signal},
    time::timeout,
};

const REQUEST_DEADLINE: Duration = Duration::from_secs(3);
const REQUEST_IDS_PER_LAUNCH: usize = 4096;

fn denied(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, message)
}

fn non_root_uid() -> io::Result<u32> {
    // These libc identity queries have no pointers or side effects.
    let (uid, effective) = unsafe { (libc::getuid(), libc::geteuid()) };
    if uid == 0 || uid != effective {
        return Err(denied(
            "snapshot service requires a non-privileged per-user caller",
        ));
    }
    Ok(uid)
}

fn ensure_directory(path: &Path, uid: u32, private: bool) -> io::Result<()> {
    let m = fs::symlink_metadata(path)?;
    let mode = m.mode() & 0o7777;
    if !m.is_dir()
        || m.uid() != uid
        || (private && mode != 0o700)
        || (!private && mode & 0o022 != 0)
    {
        return Err(denied("untrusted Ara runtime directory"));
    }
    Ok(())
}

fn socket_identity(path: &Path, uid: u32) -> io::Result<(u64, u64)> {
    let m = fs::symlink_metadata(path)?;
    if !m.file_type().is_socket() || m.uid() != uid || m.mode() & 0o7777 != 0o600 {
        return Err(denied("untrusted Ara control socket"));
    }
    Ok((m.dev(), m.ino()))
}

struct SocketLease {
    path: PathBuf,
    uid: u32,
    identity: (u64, u64),
}

impl Drop for SocketLease {
    fn drop(&mut self) {
        // The containing directory is private. Never remove an already replaced path.
        // This is not synchronization with hostile processes that can write as this UID.
        if socket_identity(&self.path, self.uid).ok() == Some(self.identity) {
            let _ = fs::remove_file(&self.path);
        }
    }
}

fn own_fd(fd: libc::c_long) -> io::Result<OwnedFd> {
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // Only called with a newly owned descriptor returned by fcntl or pidfd_open.
    Ok(unsafe { OwnedFd::from_raw_fd(fd as RawFd) })
}

fn require_parent(pid: i32, pidfd: &OwnedFd) -> io::Result<()> {
    if unsafe { libc::getppid() } != pid {
        return Err(denied("snapshot launcher is not the live parent"));
    }
    let mut wait = libc::pollfd {
        fd: pidfd.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    // This poll tests a single owned Linux pidfd without blocking.
    match unsafe { libc::poll(&mut wait, 1, 0) } {
        0 => Ok(()),
        -1 => Err(io::Error::last_os_error()),
        _ => Err(denied("snapshot launcher already exited")),
    }
}

fn inherited_parent(raw: RawFd, uid: u32) -> io::Result<(StdUnixStream, i32, OwnedFd)> {
    if raw < 3 {
        return Err(denied("a private inherited supervisor socket is required"));
    }
    // Duplicate a validated descriptor number before taking Rust ownership of a new one.
    let owned = own_fd(unsafe { libc::fcntl(raw, libc::F_DUPFD_CLOEXEC, 3) }.into())?;
    // The inherited duplicate lives only until the dedicated CLI consumes it.
    // We own the CLOEXEC copy now and do not retain an extra inherited endpoint.
    if unsafe { libc::close(raw) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let launcher = StdUnixStream::from(owned);
    for (option, expected) in [
        (libc::SO_DOMAIN, libc::AF_UNIX),
        (libc::SO_TYPE, libc::SOCK_STREAM),
    ] {
        let mut value: libc::c_int = 0;
        let mut size = std::mem::size_of_val(&value) as libc::socklen_t;
        let rc = unsafe {
            libc::getsockopt(
                launcher.as_raw_fd(),
                libc::SOL_SOCKET,
                option,
                (&mut value as *mut libc::c_int).cast(),
                &mut size,
            )
        };
        if rc != 0 || size as usize != std::mem::size_of_val(&value) || value != expected {
            return Err(denied("supervisor fd must be a connected Unix stream"));
        }
    }
    let mut cred = libc::ucred {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    let mut len = std::mem::size_of_val(&cred) as libc::socklen_t;
    // SO_PEERCRED is kernel-supplied; the inherited socket's peer is the process
    // that created the connected Unix pair, not an ID supplied in a message.
    let rc = unsafe {
        libc::getsockopt(
            launcher.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&mut cred as *mut libc::ucred).cast(),
            &mut len,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    if len as usize != std::mem::size_of_val(&cred)
        || cred.uid != uid
        || cred.pid <= 1
        || unsafe { libc::getppid() } != cred.pid
    {
        return Err(denied(
            "supervisor socket did not come from the actual same-user parent",
        ));
    }
    // pidfd_open returns an owned descriptor to the original live process, not
    // a reusable numeric identity. Recheck the actual parent after opening it.
    let pidfd = own_fd(unsafe { libc::syscall(libc::SYS_pidfd_open, cred.pid, 0u32) })?;
    require_parent(cred.pid, &pidfd)?;
    launcher.set_nonblocking(true)?;
    Ok((launcher, cred.pid, pidfd))
}

#[derive(Clone, Copy)]
enum RequestRecord {
    Snapshot(u64),
    Denied,
}

#[derive(Default)]
struct IdleService {
    issued: u64,
    requests: HashMap<u64, RequestRecord>,
}

impl IdleService {
    fn handle(&mut self, id: u64, command: Command) -> Body {
        let get_snapshot = matches!(command, Command::GetSnapshot(()));
        let full = self.requests.len() >= REQUEST_IDS_PER_LAUNCH;
        let record = match self.requests.entry(id) {
            Entry::Occupied(prior) => *prior.get(),
            // Fail closed rather than evict an old ID and accept it as fresh
            // in this authenticated parent's lifetime.
            Entry::Vacant(_) if full => return Body::Error(ErrorCode::Busy as i32),
            Entry::Vacant(next) => {
                let record = if get_snapshot {
                    self.issued += 1;
                    RequestRecord::Snapshot(self.issued)
                } else {
                    RequestRecord::Denied
                };
                next.insert(record);
                record
            }
        };
        match (record, get_snapshot) {
            (RequestRecord::Snapshot(sequence), true) => Body::Snapshot(Snapshot {
                sequence,
                ..Snapshot::default()
            }),
            (RequestRecord::Denied, false) => Body::Error(ErrorCode::Forbidden as i32),
            _ => Body::Error(ErrorCode::Replay as i32),
        }
    }
}

async fn one_request(
    mut stream: UnixStream,
    pidfd: &OwnedFd,
    pid: i32,
    state: &mut IdleService,
) -> io::Result<()> {
    let size = stream.read_u32().await? as usize;
    if !(1..=MAX_REQUEST_LEN).contains(&size) {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut frame = vec![0; size];
    stream.read_exact(&mut frame).await?;
    let (request_id, command) = Envelope::decode_request(&frame)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
    require_parent(pid, pidfd)?;
    let response = Envelope {
        version: u32::from(VERSION),
        request_id,
        body: Some(state.handle(request_id, command)),
    }
    .encode_to_vec();
    stream.write_u32(response.len() as u32).await?;
    stream.write_all(&response).await?;
    stream.shutdown().await
}

async fn serve(listener: &UnixListener, pidfd: &OwnedFd, uid: u32, pid: i32) -> io::Result<()> {
    let mut state = IdleService::default();
    loop {
        let (stream, _) = listener.accept().await?;
        let Ok(peer) = stream.peer_cred() else {
            continue;
        };
        if peer.uid() != uid || peer.pid() != Some(pid) {
            continue;
        }
        require_parent(pid, pidfd)?;
        // One bounded request at a time. Invalid input and stalled sessions
        // close this connection without changing the service's scope.
        let _ = timeout(
            REQUEST_DEADLINE,
            one_request(stream, pidfd, pid, &mut state),
        )
        .await;
    }
}

async fn foreground(
    path: PathBuf,
    launcher: StdUnixStream,
    uid: u32,
    pid: i32,
    pidfd: OwnedFd,
) -> io::Result<()> {
    let mut terminate = signal(SignalKind::terminate())?;
    let mut interrupt = signal(SignalKind::interrupt())?;
    // SAFETY: This OwnedFd was returned by pidfd_open and transferred here
    // once. It is never replaced or closed while the AsyncFd owns it.
    let pidfd = unsafe { AsyncFd::register_with_interest(pidfd, Interest::READABLE) }?;
    let mut launcher = UnixStream::from_std(launcher)?;
    require_parent(pid, pidfd.get_ref())?;

    // bind creates a new entry atomically. An existing socket, regular file,
    // or symlink causes failure, without an unlink/chmod or stale-file takeover.
    let listener = UnixListener::bind(&path)?;
    let lease = SocketLease {
        identity: socket_identity(&path, uid)?,
        uid,
        path,
    };
    // The parent waits for this single readiness byte before publishing a
    // daemon PID to its local read-only client. A broken pipe leaves no lease.
    timeout(REQUEST_DEADLINE, launcher.write_all(&[1]))
        .await
        .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))??;

    // The inherited pair is a lifetime capability, not a data/control channel.
    let mut unexpected = [0u8; 1];
    let result = tokio::select! {
        biased;
        exited = pidfd.readable() => exited.map(|_| ()),
        ended = launcher.read(&mut unexpected) => match ended {
            Ok(0) => Ok(()),
            Ok(_) => Err(io::Error::new(io::ErrorKind::InvalidData, "supervisor socket carries no data")),
            Err(error) => Err(error),
        },
        _ = terminate.recv() => Ok(()),
        _ = interrupt.recv() => Ok(()),
        result = serve(&listener, pidfd.get_ref(), uid, pid) => result,
    };
    drop(listener);
    drop(lease);
    result
}

/// The dedicated CLI process starts before any worker threads. It never
/// changes permissions of an existing path and keeps this restrictive umask.
pub fn run(supervisor_fd: RawFd) -> io::Result<()> {
    let uid = non_root_uid()?;
    let (launcher, pid, pidfd) = inherited_parent(supervisor_fd, uid)?;
    let run = Path::new("/run");
    let ara = run.join("ara");
    let user = ara.join(uid.to_string());
    ensure_directory(run, 0, false)?;
    ensure_directory(&ara, 0, false)?;
    ensure_directory(&user, uid, true)?;
    // Linux creates a Unix pathname socket with 0777 & !umask.
    unsafe { libc::umask(0o177) };
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(foreground(
            user.join("control.sock"),
            launcher,
            uid,
            pid,
            pidfd,
        ))
}

#[test]
fn full_request_window_keeps_retries_and_rejects_new_ids() {
    let mut service = IdleService::default();
    let mut query = |id| service.handle(id, Command::GetSnapshot(()));
    let first = query(1);
    for id in 2..=REQUEST_IDS_PER_LAUNCH as u64 {
        assert!(matches!(query(id), Body::Snapshot(s) if s.sequence == id));
    }
    assert_eq!(query(u64::MAX), Body::Error(ErrorCode::Busy as i32));
    assert_eq!(query(1), first);
    assert_eq!(
        service.handle(1, Command::LeaveRoom(())),
        Body::Error(ErrorCode::Replay as i32)
    );
}

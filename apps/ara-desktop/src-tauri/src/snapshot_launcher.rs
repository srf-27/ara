use ara_client::ipc::SnapshotClient;
use std::{
    ffi::CString,
    fs::{self, File, OpenOptions},
    io::{self, Read},
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd, RawFd},
        unix::{
            fs::{MetadataExt, OpenOptionsExt},
            net::UnixStream,
            process::CommandExt,
        },
    },
    path::Path,
    process::{Child, Command, Stdio},
    thread,
    time::{Duration, Instant},
};

const BIN: &str = "ara-client";
const READY_TIMEOUT: Duration = Duration::from_secs(3);
const STOP_TIMEOUT: Duration = Duration::from_secs(2);
const REAP_TIMEOUT: Duration = Duration::from_millis(250);

fn denied(reason: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, reason)
}

fn own_uid() -> io::Result<u32> {
    // No pointer arguments or side effects.
    let (uid, euid) = unsafe { (libc::getuid(), libc::geteuid()) };
    if uid == 0 || uid != euid {
        return Err(denied(
            "the desktop snapshot service requires a non-privileged caller",
        ));
    }
    Ok(uid)
}

fn installed_client(desktop: &Path, uid: u32) -> io::Result<File> {
    let directory = desktop
        .parent()
        .filter(|p| p.is_absolute())
        .ok_or_else(|| denied("no trusted Ara installation directory"))?;
    // Do not search PATH or permit a group/other-writable installation. The
    // calling user's own protected installation is trusted, as is a system one.
    for ancestor in directory.ancestors() {
        let meta = fs::symlink_metadata(ancestor)?;
        if !meta.is_dir() || (meta.uid() != 0 && meta.uid() != uid) || meta.mode() & 0o022 != 0 {
            return Err(denied("untrusted Ara installation directory"));
        }
    }
    let binary = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(directory.join(BIN))?;
    let meta = binary.metadata()?;
    if !meta.is_file()
        || (meta.uid() != 0 && meta.uid() != uid)
        || meta.mode() & 0o6022 != 0
        || meta.mode() & 0o111 == 0
    {
        return Err(denied("untrusted Ara client executable"));
    }
    // Read only the ELF signature through this pinned regular inode, not via
    // the sibling pathname. Reject scripts so Linux will never select a shell.
    let mut magic = [0; 4];
    File::open(executable_ref(&binary))?.read_exact(&mut magic)?;
    if magic != *b"\x7fELF" {
        return Err(denied(
            "the installed Ara client is not a native ELF binary",
        ));
    }
    Ok(binary)
}

fn executable_ref(binary: &File) -> String {
    format!("/proc/self/fd/{}", binary.as_raw_fd())
}

fn pidfd(pid: i32) -> io::Result<OwnedFd> {
    // pidfd_open returns an owned descriptor and does not take pointers.
    let raw = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0u32) };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    // The successful syscall created this fd, which has not been given out.
    Ok(unsafe { OwnedFd::from_raw_fd(raw as RawFd) })
}

fn ready(channel: &mut UnixStream) -> io::Result<()> {
    channel.set_nonblocking(true)?;
    let deadline = Instant::now() + READY_TIMEOUT;
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "Ara service readiness deadline",
            ));
        }
        let mut slot = libc::pollfd {
            fd: channel.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // Only this valid, locally owned socket fd is polled.
        let result = unsafe { libc::poll(&mut slot, 1, remaining.as_millis().max(1) as i32) };
        if result < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        if result == 0 {
            continue;
        }
        let mut byte = [0; 2];
        match channel.read(&mut byte) {
            Ok(1) if byte[0] == 0x01 => return Ok(()),
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "Ara service closed before readiness",
                ));
            }
            Ok(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid Ara service readiness",
                ));
            }
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock
                ) =>
            {
                continue;
            }
            Err(e) => return Err(e),
        }
    }
}

pub(super) struct OwnedService {
    channel: Option<UnixStream>,
    process: Child,
    pidfd: Option<OwnedFd>,
}

impl OwnedService {
    pub(super) fn start() -> io::Result<(Self, SnapshotClient)> {
        let binary = installed_client(&std::env::current_exe()?, own_uid()?)?;
        let (parent, child) = UnixStream::pair()?;
        let private_fd = child.as_raw_fd();
        if private_fd < 3 {
            return Err(denied("invalid inherited Ara supervisor descriptor"));
        }
        // Execute the verified open inode, not a subsequent lookup of a filename.
        // The reference stays open through exec, but is closed by exec itself.
        let executable = CString::new(executable_ref(&binary)).expect("decimal FD has no NUL");
        let argument = CString::new(private_fd.to_string()).expect("decimal FD has no NUL");
        let mut command = Command::new(executable.to_str().expect("ASCII proc fd path"));
        command
            .env_clear()
            .current_dir("/")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        // Only async-signal-safe kernel calls in the post-fork hook. Mark other
        // fds CLOEXEC instead of closing them here: Command's internal spawn
        // error channel must still exist until exec completes. No global flags
        // are changed in the desktop process, and the child never sees the parent's end.
        unsafe {
            command.pre_exec(move || {
                // Even a root-installed file capability cannot elevate this child.
                if libc::syscall(
                    libc::SYS_prctl,
                    libc::PR_SET_NO_NEW_PRIVS,
                    1usize,
                    0usize,
                    0usize,
                    0usize,
                ) < 0
                    || libc::syscall(
                        libc::SYS_close_range,
                        3u32,
                        u32::MAX,
                        libc::CLOSE_RANGE_CLOEXEC,
                    ) < 0
                    || libc::fcntl(private_fd, libc::F_SETFD, 0) < 0
                {
                    return Err(io::Error::last_os_error());
                }
                // Execute directly; even an ENOEXEC native failure must never
                // trigger execvp's implicit shell fallback. argv/envp are fixed
                // local arrays of valid C-string pointers terminated by NULL.
                let argv = [
                    c"ara-client".as_ptr(),
                    c"snapshot-serve".as_ptr(),
                    c"--supervisor-fd".as_ptr(),
                    argument.as_ptr(),
                    std::ptr::null(),
                ];
                let envp = [std::ptr::null()];
                libc::execve(executable.as_ptr(), argv.as_ptr(), envp.as_ptr());
                Err(io::Error::last_os_error())
            });
        }
        let process = command.spawn()?;
        drop(child);
        let mut owned = Self {
            channel: Some(parent),
            process,
            pidfd: None,
        };
        let pid = i32::try_from(owned.process.id()).map_err(|_| denied("invalid Ara child PID"))?;
        owned.pidfd = Some(pidfd(pid)?);
        ready(owned.channel.as_mut().expect("still owns startup channel"))?;
        let snapshot = SnapshotClient::pin(pid)?;
        // As the parent, we have not reaped this child. Also ensure the original
        // pidfd is still live before handing out the independently pinned C7 client.
        let mut slot = libc::pollfd {
            fd: owned.pidfd.as_ref().expect("child is pinned").as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        match unsafe { libc::poll(&mut slot, 1, 0) } {
            0 => Ok((owned, snapshot)),
            -1 => Err(io::Error::last_os_error()),
            _ => Err(denied("launched Ara service already exited")),
        }
    }

    // Return false only while the exact child remains uncollected at the deadline.
    fn wait_bounded(&mut self, time: Duration) -> bool {
        let deadline = Instant::now() + time;
        loop {
            match self.process.try_wait() {
                Ok(Some(_)) => return true,
                Ok(None) => {}
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(_) => return true, // never signal after losing normal wait ownership
            }
            if Instant::now() >= deadline {
                return false;
            }
            thread::sleep(Duration::from_millis(10));
        }
    }
}

impl Drop for OwnedService {
    fn drop(&mut self) {
        // Normal shutdown asks the daemon to drop its own socket lease via EOF,
        // then collects only the child this desktop started. Never unlink here.
        drop(self.channel.take());
        if !self.wait_bounded(STOP_TIMEOUT) {
            if let Some(pidfd) = &self.pidfd {
                // Signal the owned process instance, never a potentially reused PID.
                // A killed child may leave a stale socket, which future launches refuse.
                unsafe {
                    libc::syscall(
                        libc::SYS_pidfd_send_signal,
                        pidfd.as_raw_fd(),
                        libc::SIGKILL,
                        std::ptr::null::<libc::siginfo_t>(),
                        0u32,
                    );
                }
            }
            self.wait_bounded(REAP_TIMEOUT);
        }
    }
}

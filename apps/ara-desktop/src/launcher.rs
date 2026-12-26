//! Owned local `ara-client daemon` launcher for standalone `ara-desktop --start-daemon`.
//!
//! Launches a matching sibling `ara-client` (`ara-client.exe` on Windows) pinned to this
//! desktop process (`--parent-pid` and `--allowed-client-pid`), waits for the `0x01` readiness
//! byte with a 10 s deadline, and tears down only the child process it started on drop.
//! Pre-existing external daemons attached via `--daemon-pid` are never stopped.

#![cfg(any(target_os = "linux", windows))]

use std::{
    fs, io,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{
        atomic::{AtomicU64, Ordering},
        mpsc,
    },
    thread,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use crate::live_driver::LiveEndpoint;

const READY_TIMEOUT: Duration = Duration::from_secs(10);
static LAUNCH_SEQ: AtomicU64 = AtomicU64::new(1);

#[cfg(unix)]
fn current_strict_uid() -> io::Result<u32> {
    unsafe extern "C" {
        fn getuid() -> u32;
        fn geteuid() -> u32;
    }
    // SAFETY: `getuid` and `geteuid` take no arguments and always succeed.
    let (uid, euid) = unsafe { (getuid(), geteuid()) };
    if uid != euid {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "mixed real and effective UID denied",
        ));
    }
    Ok(euid)
}

pub struct OwnedDaemon {
    child: Child,
    pid: u64,
    endpoint: LiveEndpoint,
    stopped: bool,
    #[cfg(target_os = "linux")]
    socket_path: PathBuf,
    #[cfg(target_os = "linux")]
    socket_id: Option<(u64, u64)>,
}

impl OwnedDaemon {
    pub fn pid(&self) -> u64 {
        self.pid
    }

    pub fn endpoint(&self) -> LiveEndpoint {
        self.endpoint.clone()
    }

    pub fn shutdown(mut self) {
        self.stop_child();
    }

    fn stop_child(&mut self) {
        if self.stopped {
            return;
        }
        self.stopped = true;
        if let Ok(None) = self.child.try_wait() {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
        #[cfg(target_os = "linux")]
        {
            use std::os::unix::fs::{FileTypeExt, MetadataExt};
            if let Ok(meta) = fs::symlink_metadata(&self.socket_path) {
                let matches = match self.socket_id {
                    Some((dev, ino)) => {
                        meta.file_type().is_socket() && meta.dev() == dev && meta.ino() == ino
                    }
                    None => false,
                };
                if matches {
                    let _ = fs::remove_file(&self.socket_path);
                }
            }
        }
    }
}

impl Drop for OwnedDaemon {
    fn drop(&mut self) {
        self.stop_child();
    }
}

pub fn default_state_dir() -> io::Result<PathBuf> {
    #[cfg(windows)]
    {
        let base = std::env::var_os("LOCALAPPDATA")
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "LOCALAPPDATA is unset"))?;
        Ok(PathBuf::from(base).join("Ara").join("state"))
    }
    #[cfg(target_os = "linux")]
    {
        if let Some(xdg) = std::env::var_os("XDG_STATE_HOME").filter(|v| !v.is_empty()) {
            return Ok(PathBuf::from(xdg).join("ara"));
        }
        let home = std::env::var_os("HOME")
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "HOME is unset"))?;
        Ok(PathBuf::from(home).join(".local").join("state").join("ara"))
    }
}

pub fn ensure_private_state_dir(dir: &Path) -> io::Result<()> {
    match fs::symlink_metadata(dir) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            let mut builder = fs::DirBuilder::new();
            builder.recursive(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                builder.mode(0o700);
            }
            builder.create(dir)?;
        }
        Err(e) => return Err(e),
        Ok(_) => {}
    }
    let meta = fs::symlink_metadata(dir)?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "state directory must be a real non-symlink directory",
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let uid = current_strict_uid()?;
        if uid == 0 || meta.uid() != uid || (meta.mode() & 0o7777) != 0o700 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "state directory must be non-root, owner-only (0700)",
            ));
        }
    }
    Ok(())
}

fn validate_client_binary(candidate: &Path) -> io::Result<()> {
    let meta = fs::symlink_metadata(candidate)?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "sibling ara-client must be a regular non-symlink file",
        ));
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "sibling ara-client must not be a reparse point",
            ));
        }
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let uid = current_strict_uid()?;
        if (meta.uid() != uid && meta.uid() != 0) || (meta.mode() & 0o6022) != 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "sibling ara-client must not be setuid/setgid or group/world writable",
            ));
        }
        if let Some(parent) = candidate.parent() {
            let pmeta = fs::symlink_metadata(parent)?;
            if pmeta.file_type().is_symlink() || !pmeta.is_dir() || (pmeta.mode() & 0o0022) != 0 {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "parent directory of ara-client must not be group/world writable",
                ));
            }
        }
    }
    Ok(())
}

pub fn resolve_sibling_client(current_exe: &Path) -> io::Result<PathBuf> {
    let dir = current_exe
        .parent()
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "executable missing parent dir"))?;
    let name = if cfg!(windows) {
        "ara-client.exe"
    } else {
        "ara-client"
    };
    let candidate = dir.join(name);
    validate_client_binary(&candidate)?;
    Ok(candidate)
}

fn wait_ready_byte(child: &mut Child, timeout: Duration) -> io::Result<()> {
    let Some(mut stdout) = child.stdout.take() else {
        return Err(io::Error::other("daemon stdout missing"));
    };
    let (tx, rx) = mpsc::channel();
    thread::Builder::new()
        .name("ara-daemon-ready".to_owned())
        .spawn(move || {
            use io::Read;
            let mut byte = [0u8; 1];
            let res = stdout.read_exact(&mut byte).map(|()| byte[0]);
            let _ = tx.send(res);
        })?;
    match rx.recv_timeout(timeout) {
        Ok(Ok(0x01)) => Ok(()),
        Ok(Ok(other)) => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unexpected daemon readiness byte: 0x{other:02x}"),
        )),
        Ok(Err(e)) => Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            format!("daemon exited before readiness byte: {e}"),
        )),
        Err(_) => Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "timed out waiting for daemon readiness byte",
        )),
    }
}

pub fn write_pending_passkey_file(state_dir: &Path, raw_passkey: &str) -> io::Result<PathBuf> {
    use std::hash::BuildHasher;
    ensure_private_state_dir(state_dir)?;
    let seq = LAUNCH_SEQ.fetch_add(1, Ordering::Relaxed);
    let rand_u32 =
        std::collections::hash_map::RandomState::new().hash_one((seq, std::process::id())) as u32;
    let fname = format!("pending-passkey-{}-{rand_u32:08x}.tmp", std::process::id());
    ara_client::ipc::service::atomic_write_verified(state_dir, &fname, raw_passkey.as_bytes())
        .map_err(|e| io::Error::other(format!("failed to stage passkey file: {e}")))?;
    Ok(state_dir.join(fname))
}

pub fn start_owned_daemon(
    state_dir: &Path,
    control_url: Option<&str>,
    authority_peer_id: Option<&str>,
    display_name: Option<&str>,
) -> io::Result<OwnedDaemon> {
    start_owned_daemon_with_opts(
        state_dir,
        control_url,
        authority_peer_id,
        display_name,
        None,
        false,
    )
}

pub fn start_owned_daemon_with_opts(
    state_dir: &Path,
    control_url: Option<&str>,
    authority_peer_id: Option<&str>,
    display_name: Option<&str>,
    auth_key_file: Option<&Path>,
    enable_tun: bool,
) -> io::Result<OwnedDaemon> {
    let exe = std::env::current_exe()?;
    let client_bin = resolve_sibling_client(&exe)?;
    start_owned_daemon_with_bin_opts(
        &client_bin,
        state_dir,
        control_url,
        authority_peer_id,
        display_name,
        auth_key_file,
        enable_tun,
    )
}

/// Probe whether a shared per-user `ara-client daemon` is already running and return its
/// kernel-verified PID along with `LiveEndpoint::DefaultUser`.
pub fn probe_running_shared_daemon() -> Option<(u64, LiveEndpoint)> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()
        .ok()?;
    let res = rt.block_on(async {
        tokio::time::timeout(
            Duration::from_millis(300),
            ara_client::ipc::connect_default_daemon_stream(None),
        )
        .await
    });
    match res {
        Ok(Ok((pid, _handle, _stream))) => Some((u64::from(pid), LiveEndpoint::DefaultUser)),
        _ => None,
    }
}

/// Launch the shared per-user `ara-client daemon` on the default IPC endpoint so both
/// `ara-desktop` and `ara-client` CLI commands transparently share the same kernel instance.
pub fn start_shared_daemon_with_opts(
    state_dir: &Path,
    control_url: Option<&str>,
    authority_peer_id: Option<&str>,
    display_name: Option<&str>,
    auth_key_file: Option<&Path>,
    enable_tun: bool,
) -> io::Result<OwnedDaemon> {
    let exe = std::env::current_exe()?;
    let client_bin = resolve_sibling_client(&exe)?;
    start_daemon_inner(
        &client_bin,
        state_dir,
        control_url,
        authority_peer_id,
        display_name,
        auth_key_file,
        enable_tun,
        true,
    )
}

pub fn start_owned_daemon_with_bin_opts(
    client_bin: &Path,
    state_dir: &Path,
    control_url: Option<&str>,
    authority_peer_id: Option<&str>,
    display_name: Option<&str>,
    auth_key_file: Option<&Path>,
    enable_tun: bool,
) -> io::Result<OwnedDaemon> {
    start_daemon_inner(
        client_bin,
        state_dir,
        control_url,
        authority_peer_id,
        display_name,
        auth_key_file,
        enable_tun,
        false,
    )
}

#[allow(clippy::too_many_arguments)]
fn start_daemon_inner(
    client_bin: &Path,
    state_dir: &Path,
    control_url: Option<&str>,
    authority_peer_id: Option<&str>,
    display_name: Option<&str>,
    auth_key_file: Option<&Path>,
    enable_tun: bool,
    shared: bool,
) -> io::Result<OwnedDaemon> {
    validate_client_binary(client_bin)?;
    ensure_private_state_dir(state_dir)?;
    let self_pid = std::process::id();
    let seq = LAUNCH_SEQ.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();

    let mut cmd = Command::new(client_bin);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    cmd.env_remove("LD_PRELOAD")
        .env_remove("LD_LIBRARY_PATH")
        .env_remove("DYLD_INSERT_LIBRARIES")
        .env_remove("DYLD_LIBRARY_PATH")
        .env_remove("ARA_UPDATE_PUBLIC_KEY_HEX");
    cmd.arg("daemon")
        .arg("--state-dir")
        .arg(state_dir)
        .arg("--signal-ready")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    if !shared {
        cmd.arg("--parent-pid")
            .arg(self_pid.to_string())
            .arg("--allowed-client-pid")
            .arg(self_pid.to_string());
    }

    if let Some(url) = control_url {
        cmd.arg("--control-url").arg(url);
    }
    if let Some(auth) = authority_peer_id {
        cmd.arg("--authority-peer-id").arg(auth);
    }
    if let Some(name) = display_name.map(str::trim).filter(|s| !s.is_empty()) {
        cmd.arg("--display-name").arg(name);
    }
    if let Some(key_file) = auth_key_file {
        cmd.arg("--auth-key-file")
            .arg(key_file)
            .arg("--delete-auth-key-file");
    }
    if enable_tun {
        cmd.arg("--enable-tun");
    }

    #[cfg(target_os = "linux")]
    let (endpoint, socket_path) = if shared {
        let sock = ara_client::ipc::default_shared_socket_path()?;
        let _ = (seq, nanos);
        (LiveEndpoint::DefaultUser, sock)
    } else {
        let sock = state_dir.join(format!("desktop-{self_pid}-{seq}.sock"));
        if sock.symlink_metadata().is_ok() {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "control socket path already exists",
            ));
        }
        cmd.arg("--socket-path").arg(&sock);
        let _ = nanos;
        (LiveEndpoint::UnixSocket(sock.clone()), sock)
    };

    #[cfg(windows)]
    let endpoint = if shared {
        let _ = (seq, nanos);
        LiveEndpoint::DefaultUser
    } else {
        let pipe = format!(r"\\.\pipe\ara-desktop-{self_pid}-{seq}-{nanos:x}");
        cmd.arg("--pipe-name").arg(&pipe);
        LiveEndpoint::NamedPipe(pipe)
    };

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(err) => {
            if let Some(key_file) = auth_key_file
                && let Err(rm_err) = fs::remove_file(key_file)
                && rm_err.kind() != io::ErrorKind::NotFound
            {
                eprintln!("warning: failed to remove {}: {rm_err}", key_file.display());
            }
            return Err(err);
        }
    };
    if let Err(err) = wait_ready_byte(&mut child, READY_TIMEOUT) {
        let _ = child.kill();
        let _ = child.wait();
        if let Some(key_file) = auth_key_file
            && let Err(rm_err) = fs::remove_file(key_file)
            && rm_err.kind() != io::ErrorKind::NotFound
        {
            eprintln!("warning: failed to remove {}: {rm_err}", key_file.display());
        }
        #[cfg(target_os = "linux")]
        {
            use std::os::unix::fs::FileTypeExt;
            if fs::symlink_metadata(&socket_path).is_ok_and(|m| m.file_type().is_socket()) {
                let _ = fs::remove_file(&socket_path);
            }
        }
        return Err(err);
    }
    #[cfg(target_os = "linux")]
    let socket_id = {
        use std::os::unix::fs::{FileTypeExt, MetadataExt};
        fs::symlink_metadata(&socket_path)
            .ok()
            .filter(|m| m.file_type().is_socket())
            .map(|m| (m.dev(), m.ino()))
    };
    let pid = u64::from(child.id());
    Ok(OwnedDaemon {
        child,
        pid,
        endpoint,
        stopped: false,
        #[cfg(target_os = "linux")]
        socket_path,
        #[cfg(target_os = "linux")]
        socket_id,
    })
}

//! Linux cgroup v2 + `fwmark` (`0x0a4a`) + dedicated policy routing table (`42742`) backend.
//!
//! Never modifies `/etc/resolv.conf`, `systemd-resolved`, or routing table `main`.
//! All installed `ip rule`, table `42742` routes, `nft` table `inet ara_app_route`, and the
//! temporary cgroup directory are cleaned up on `Drop` and on partial-install rollback.

use super::{AppRoutingSpec, LinuxRoutingPlan, build_linux_routing_plan, same_executable};
use std::{
    collections::HashMap,
    ffi::CString,
    fs,
    io::{self, ErrorKind, Write},
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd},
        unix::{ffi::OsStrExt, fs::MetadataExt, net::UnixStream},
    },
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    thread::JoinHandle,
};

const CGROUP_V2_ROOT: &str = "/sys/fs/cgroup";
static CGROUP_SEQ: AtomicU64 = AtomicU64::new(1);

fn resolve_tool(candidates: &[&'static str]) -> io::Result<&'static str> {
    for &path in candidates {
        if Path::new(path).is_file() {
            return Ok(path);
        }
    }
    Err(io::Error::new(
        ErrorKind::NotFound,
        format!("required network tool not found in {:?}", candidates),
    ))
}

fn ip_bin() -> io::Result<&'static str> {
    resolve_tool(&["/usr/sbin/ip", "/sbin/ip", "/usr/bin/ip", "/bin/ip"])
}

fn nft_bin() -> io::Result<&'static str> {
    resolve_tool(&["/usr/sbin/nft", "/sbin/nft", "/usr/bin/nft", "/bin/nft"])
}

fn run_command_checked(bin: &str, args: &[String], stdin_data: Option<&str>) -> io::Result<()> {
    let mut cmd = Command::new(bin);
    cmd.env_clear()
        .env("LC_ALL", "C")
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if stdin_data.is_some() {
        cmd.stdin(Stdio::piped());
    } else {
        cmd.stdin(Stdio::null());
    }
    let mut child = cmd.spawn()?;
    if let Some(payload) = stdin_data
        && let Some(mut stdin) = child.stdin.take()
    {
        stdin.write_all(payload.as_bytes())?;
    }
    let out = child.wait_with_output()?;
    if out.status.success() {
        return Ok(());
    }
    let stderr = String::from_utf8_lossy(&out.stderr).trim().to_owned();
    let lower = stderr.to_ascii_lowercase();
    let kind = if lower.contains("operation not permitted") || lower.contains("permission denied") {
        ErrorKind::PermissionDenied
    } else {
        ErrorKind::Other
    };
    Err(io::Error::new(
        kind,
        format!("{bin} {:?} failed: {stderr}", args),
    ))
}

fn find_matching_pids(app_paths: &[PathBuf], self_exe: Option<&Path>) -> Vec<u32> {
    let self_pid = std::process::id();
    let Ok(entries) = fs::read_dir("/proc") else {
        return Vec::new();
    };
    let mut pids = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(pid_str) = name.to_str() else {
            continue;
        };
        let Ok(pid) = pid_str.parse::<u32>() else {
            continue;
        };
        if pid == 0 || pid == self_pid {
            continue;
        }
        if !own_process(pid) {
            continue;
        }
        let exe_link = entry.path().join("exe");
        let Ok(exe_path) = fs::read_link(exe_link) else {
            continue;
        };
        if self_exe.is_some_and(|s| same_executable(&exe_path, s)) {
            continue;
        }
        if app_paths
            .iter()
            .any(|target| same_executable(&exe_path, target))
        {
            pids.push(pid);
        }
    }
    pids
}

fn current_cgroup(pid: u32) -> io::Result<PathBuf> {
    let data = fs::read_to_string(format!("/proc/{pid}/cgroup"))?;
    let rel = data
        .lines()
        .find_map(|line| line.strip_prefix("0::/"))
        .ok_or_else(|| io::Error::other("missing unified cgroup"))?;
    if Path::new(rel)
        .components()
        .any(|c| !matches!(c, std::path::Component::Normal(_)))
    {
        return Err(io::Error::other("process outside cgroup namespace"));
    }
    Ok(Path::new(CGROUP_V2_ROOT).join(rel))
}

fn own_process(pid: u32) -> bool {
    if pid == 0 || pid == std::process::id() {
        return false;
    }
    let euid = unsafe { libc::geteuid() };
    // Root / CAP_NET_ADMIN daemon may attach desktop user processes; unprivileged stays self-only.
    fs::metadata(format!("/proc/{pid}")).is_ok_and(|m| euid == 0 || m.uid() == euid)
}

struct ProcessGroup {
    dir: PathBuf,
    origins: Mutex<HashMap<u32, PathBuf>>,
}

impl ProcessGroup {
    fn attach(&self, pid: u32) -> io::Result<()> {
        if !own_process(pid) {
            return Err(ErrorKind::PermissionDenied.into());
        }
        let mut origins = self.origins.lock().unwrap_or_else(|e| e.into_inner());
        let original = current_cgroup(pid)?;
        if original != self.dir {
            fs::write(self.dir.join("cgroup.procs"), format!("{pid}\n"))?;
            origins.insert(pid, original);
        }
        Ok(())
    }

    fn refresh(&self, spec: &AppRoutingSpec) -> io::Result<()> {
        self.origins
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .retain(|pid, _| current_cgroup(*pid).as_ref().ok() == Some(&self.dir));
        for pid in find_matching_pids(&spec.app_paths, spec.self_exe.as_deref()) {
            if let Err(err) = self.attach(pid)
                && err.kind() != ErrorKind::NotFound
                && own_process(pid)
            {
                return Err(err);
            }
        }
        Ok(())
    }
}

// An exec permission event arrives before the new image can create its first socket.
fn watch_executables(spec: &AppRoutingSpec) -> io::Result<OwnedFd> {
    // SAFETY: the descriptor is transferred exactly once and closed on every failure.
    let fd = unsafe {
        libc::fanotify_init(
            libc::FAN_CLASS_CONTENT | libc::FAN_CLOEXEC | libc::FAN_NONBLOCK,
            libc::O_CLOEXEC as u32,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };
    for exe in &spec.app_paths {
        let path = CString::new(exe.as_os_str().as_bytes())?;
        if unsafe {
            libc::fanotify_mark(
                fd.as_raw_fd(),
                libc::FAN_MARK_ADD,
                libc::FAN_OPEN_EXEC_PERM,
                libc::AT_FDCWD,
                path.as_ptr(),
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(fd)
}

fn route_exec(fd: &OwnedFd, group: &ProcessGroup) -> io::Result<()> {
    use libc::{fanotify_event_metadata as Event, fanotify_response as Response};
    let mut event = std::mem::MaybeUninit::<Event>::uninit();
    // SAFETY: the default event format has one fixed-size metadata record and an owned fd.
    let len = unsafe {
        libc::read(
            fd.as_raw_fd(),
            event.as_mut_ptr().cast(),
            size_of::<Event>(),
        )
    };
    if len != size_of::<Event>() as isize {
        return Err(io::Error::last_os_error());
    }
    let event = unsafe { event.assume_init() };
    if event.fd < 0 {
        return Err(io::Error::other("exec watch overflow"));
    }
    let exe = unsafe { OwnedFd::from_raw_fd(event.fd) };
    let pid = event.pid as u32;
    let allow = !own_process(pid) || group.attach(pid).is_ok();
    let reply = Response {
        fd: exe.as_raw_fd(),
        response: if allow {
            libc::FAN_ALLOW
        } else {
            libc::FAN_DENY
        },
    };
    if unsafe {
        libc::write(
            fd.as_raw_fd(),
            std::ptr::from_ref(&reply).cast(),
            size_of::<Response>(),
        )
    } != size_of::<Response>() as isize
    {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn monitor(
    group: Arc<ProcessGroup>,
    spec: AppRoutingSpec,
    mut watch: Option<OwnedFd>,
    stop: UnixStream,
) {
    loop {
        let mut fds = [
            libc::pollfd {
                fd: stop.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: watch.as_ref().map_or(-1, AsRawFd::as_raw_fd),
                events: libc::POLLIN,
                revents: 0,
            },
        ];
        // SAFETY: both descriptors stay live, and poll ignores -1.
        let rc = unsafe {
            libc::poll(
                fds.as_mut_ptr(),
                2,
                if watch.is_some() { 5000 } else { 500 },
            )
        };
        if rc < 0 {
            if io::Error::last_os_error().kind() == ErrorKind::Interrupted {
                continue;
            }
            break;
        }
        if fds[0].revents != 0 {
            break;
        }
        if fds[1].revents != 0
            && let Some(fd) = &watch
        {
            if let Err(err) = route_exec(fd, &group) {
                tracing::warn!(%err,"exec watch failed; tracking running processes only");
                watch = None;
            }
        } else if let Err(err) = group.refresh(&spec) {
            tracing::warn!(%err, "could not attach selected application");
        }
    }
}

pub struct LinuxAppRouter {
    group: Arc<ProcessGroup>,
    monitor: Option<(UnixStream, JoinHandle<()>)>,
    pub(super) before_exec: bool,
    plan: LinuxRoutingPlan,
    ip_path: &'static str,
    nft_path: &'static str,
    nft_installed: bool,
    ip_installed: usize,
}

impl LinuxAppRouter {
    pub fn install(spec: &AppRoutingSpec) -> io::Result<Self> {
        let cgroup_root = Path::new(CGROUP_V2_ROOT);
        if !cgroup_root.join("cgroup.controllers").is_file() {
            return Err(io::Error::new(
                ErrorKind::Unsupported,
                "cgroup v2 unified hierarchy is not mounted at /sys/fs/cgroup",
            ));
        }

        let ip_path = ip_bin()?;
        let nft_path = nft_bin()?;

        let seq = CGROUP_SEQ.fetch_add(1, Ordering::Relaxed);
        let cgroup_rel = format!("ara-app-route-{}-{seq}", std::process::id());
        let plan =
            build_linux_routing_plan(&spec.target.if_name, spec.target.local_ip, &cgroup_rel)?;
        let cgroup_dir = cgroup_root.join(&cgroup_rel);

        fs::create_dir(&cgroup_dir).map_err(|err| {
            io::Error::new(
                err.kind(),
                format!(
                    "failed to create cgroup v2 directory {} (CAP_NET_ADMIN / cgroup write required): {err}",
                    cgroup_dir.display()
                ),
            )
        })?;

        let mut router = Self {
            group: Arc::new(ProcessGroup {
                dir: cgroup_dir,
                origins: Mutex::default(),
            }),
            monitor: None,
            before_exec: false,
            plan,
            ip_path,
            nft_path,
            nft_installed: false,
            ip_installed: 0,
        };

        // Best-effort cleanup of stale table/rules left behind by a prior crash so restarts are idempotent.
        for cmd in &router.plan.teardown_ip_commands {
            let _ = run_command_checked(router.ip_path, &cmd.args, None);
        }
        let _ = run_command_checked(
            router.nft_path,
            &router.plan.teardown_nft_command.args,
            None,
        );

        // Apply atomic nftables policy + policy-routing table & rule.
        // If any step fails, dropping `router` rolls back all partial changes automatically.
        run_command_checked(
            router.nft_path,
            &["-f".to_owned(), "-".to_owned()],
            Some(&router.plan.nft_script),
        )?;
        router.nft_installed = true;
        for cmd in &router.plan.setup_ip_commands {
            run_command_checked(router.ip_path, &cmd.args, None)?;
            router.ip_installed += 1;
        }

        // shortcut: polling misses sockets opened before attachment, use fanotify where available.
        let watch = watch_executables(spec).ok();
        router.before_exec = watch.is_some();
        let (tx, rx) = UnixStream::pair()?;
        let group = router.group.clone();
        let config = spec.clone();
        let worker = std::thread::Builder::new()
            .name("ara-app-routes".into())
            .spawn(move || monitor(group, config, watch, rx))?;
        router.monitor = Some((tx, worker));
        router.group.refresh(spec)?;
        Ok(router)
    }

    pub fn cgroup_path(&self) -> &Path {
        &self.group.dir
    }

    pub fn attached_pid_count(&self) -> usize {
        self.group
            .origins
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .len()
    }

    pub fn attach_pid(&self, pid: u32) -> io::Result<()> {
        self.group.attach(pid)
    }
}

impl Drop for LinuxAppRouter {
    fn drop(&mut self) {
        if let Some((tx, worker)) = self.monitor.take() {
            drop(tx);
            let _ = worker.join();
        }
        for cmd in self
            .plan
            .teardown_ip_commands
            .iter()
            .rev()
            .take(self.ip_installed)
            .rev()
        {
            let _ = run_command_checked(self.ip_path, &cmd.args, None);
        }
        if self.nft_installed {
            let _ = run_command_checked(self.nft_path, &self.plan.teardown_nft_command.args, None);
        }
        for (pid, original) in self
            .group
            .origins
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .drain()
        {
            if current_cgroup(pid).as_ref().ok() == Some(&self.group.dir)
                && own_process(pid)
                && let Err(err) = fs::write(original.join("cgroup.procs"), format!("{pid}\n"))
            {
                tracing::warn!(%err,pid,"failed to restore app cgroup");
            }
        }
        if let Err(err) = fs::remove_dir(&self.group.dir) {
            tracing::warn!(%err,"could not remove app routing cgroup");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn monitor_stops_and_never_attaches_itself() {
        let group = Arc::new(ProcessGroup {
            dir: "/unavailable".into(),
            origins: Mutex::default(),
        });
        assert!(group.attach(std::process::id()).is_err());
        let exe = std::env::current_exe().unwrap();
        assert!(
            !find_matching_pids(std::slice::from_ref(&exe), None).contains(&std::process::id())
        );
        let spec = AppRoutingSpec {
            target: super::super::AppRoutingTarget {
                if_name: "ara0".into(),
                local_ip: "100.64.0.1".parse().unwrap(),
                interface_luid: None,
            },
            app_paths: vec![exe],
            self_exe: None,
        };
        let (tx, rx) = UnixStream::pair().unwrap();
        drop(tx);
        monitor(group, spec, None, rx);
    }
}

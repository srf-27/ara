//! Linux cgroup v2 + `fwmark` (`0x0a4a`) + dedicated policy routing table (`42742`) backend.
//!
//! Never modifies `/etc/resolv.conf`, `systemd-resolved`, or routing table `main`.
//! All installed `ip rule`, table `42742` routes, `nft` table `inet ara_app_route`, and the
//! temporary cgroup directory are cleaned up on `Drop` and on partial-install rollback.

use super::{
    AppRoutingSpec, LINUX_FWMARK, LINUX_NFT_TABLE, LINUX_ROUTE_TABLE, LINUX_RULE_PREF,
    LinuxRoutingPlan, build_linux_routing_plan, ip_rule_output_matches_ara,
    nft_output_matches_ara, same_executable,
};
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

fn resolve_target_uid(explicit: Option<u32>) -> u32 {
    if let Some(uid) = explicit {
        return uid;
    }
    let euid = unsafe { libc::geteuid() };
    if euid == 0 {
        std::env::var("SUDO_UID")
            .ok()
            .and_then(|s| s.parse::<u32>().ok())
            .filter(|&u| u > 0)
            .unwrap_or(0)
    } else {
        euid
    }
}

fn find_matching_pids(app_paths: &[PathBuf], self_exe: Option<&Path>, target_uid: u32) -> Vec<u32> {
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
        if !matches_target_uid(pid, target_uid) {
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

fn matches_target_uid(pid: u32, target_uid: u32) -> bool {
    if pid == 0 || pid == std::process::id() {
        return false;
    }
    fs::metadata(format!("/proc/{pid}")).is_ok_and(|m| m.uid() == target_uid)
}

fn read_cgroup_pids(dir: &Path) -> Vec<u32> {
    let Ok(text) = fs::read_to_string(dir.join("cgroup.procs")) else {
        return Vec::new();
    };
    text.lines()
        .filter_map(|line| line.trim().parse::<u32>().ok())
        .filter(|&pid| pid != 0 && pid != std::process::id())
        .collect()
}

fn read_proc_ppids() -> HashMap<u32, u32> {
    let mut out = HashMap::new();
    let Ok(entries) = fs::read_dir("/proc") else {
        return out;
    };
    for entry in entries.flatten() {
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|s| s.parse::<u32>().ok())
        else {
            continue;
        };
        let Ok(stat) = fs::read_to_string(entry.path().join("stat")) else {
            continue;
        };
        if let Some(after) = stat.rsplit_once(')').map(|(_, rest)| rest)
            && let Some(ppid) = after
                .split_whitespace()
                .nth(1)
                .and_then(|s| s.parse::<u32>().ok())
        {
            out.insert(pid, ppid);
        }
    }
    out
}

struct ProcessGroup {
    dir: PathBuf,
    target_uid: u32,
    fallback_cgroup: PathBuf,
    origins: Mutex<HashMap<u32, PathBuf>>,
}

impl ProcessGroup {
    fn attach(&self, pid: u32) -> io::Result<()> {
        if !matches_target_uid(pid, self.target_uid) {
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
        for pid in find_matching_pids(&spec.app_paths, spec.self_exe.as_deref(), self.target_uid) {
            if let Err(err) = self.attach(pid)
                && err.kind() != ErrorKind::NotFound
                && matches_target_uid(pid, self.target_uid)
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
    if matches_target_uid(pid, group.target_uid)
        && let Err(err) = group.attach(pid)
    {
        tracing::warn!(%err, pid, "fanotify attach failed; allowing exec to avoid breaking app launch");
    }
    let reply = Response {
        fd: exe.as_raw_fd(),
        response: libc::FAN_ALLOW,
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

const LINUX_ROUTING_LOCK_NAME: &str = "ara-app-route-owner-v1";

fn acquire_routing_lock(name: &str) -> io::Result<std::os::unix::net::UnixListener> {
    use std::os::linux::net::SocketAddrExt;
    let addr = std::os::unix::net::SocketAddr::from_abstract_name(name.as_bytes())?;
    std::os::unix::net::UnixListener::bind_addr(&addr).map_err(|err| {
        if err.kind() == ErrorKind::AddrInUse {
            io::Error::new(
                ErrorKind::AddrInUse,
                "another Ara instance already owns Linux per-app routing in this network namespace",
            )
        } else {
            err
        }
    })
}

fn run_command_stdout(program: &str, args: &[String]) -> Option<String> {
    let out = std::process::Command::new(program).args(args).output().ok()?;
    out.status
        .success()
        .then(|| String::from_utf8_lossy(&out.stdout).into_owned())
}

fn cleanup_stale_ara_rules(ip_path: &str, nft_path: &str) {
    let mut found_stale_nft = false;
    let list_nft = vec!["list".to_owned(), "table".to_owned(), "inet".to_owned(), LINUX_NFT_TABLE.to_owned()];
    if let Some(stdout) = run_command_stdout(nft_path, &list_nft)
        && nft_output_matches_ara(&stdout)
    {
        found_stale_nft = true;
        let del_nft = vec!["delete".to_owned(), "table".to_owned(), "inet".to_owned(), LINUX_NFT_TABLE.to_owned()];
        let _ = run_command_checked(nft_path, &del_nft, None);
    }
    let fwmark_arg = format!("{LINUX_FWMARK:#06x}/0xffff");
    let table_arg = LINUX_ROUTE_TABLE.to_string();
    let pref_arg = LINUX_RULE_PREF.to_string();
    for family in ["-4", "-6"] {
        let list_rule = vec![
            family.to_owned(),
            "rule".to_owned(),
            "list".to_owned(),
            "pref".to_owned(),
            pref_arg.clone(),
        ];
        let found_stale_rule = run_command_stdout(ip_path, &list_rule)
            .is_some_and(|stdout| ip_rule_output_matches_ara(&stdout));
        if found_stale_rule {
            let del_rule = vec![
                family.to_owned(),
                "rule".to_owned(),
                "del".to_owned(),
                "fwmark".to_owned(),
                fwmark_arg.clone(),
                "lookup".to_owned(),
                table_arg.clone(),
                "pref".to_owned(),
                pref_arg.clone(),
            ];
            let _ = run_command_checked(ip_path, &del_rule, None);
        }
        if found_stale_nft || found_stale_rule {
            let flush_route = vec![
                family.to_owned(),
                "route".to_owned(),
                "flush".to_owned(),
                "table".to_owned(),
                table_arg.clone(),
            ];
            let _ = run_command_checked(ip_path, &flush_route, None);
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
    // Keep last so exclusive ownership drops only after all rules/cgroups are cleaned up.
    _owner_lock: Option<std::os::unix::net::UnixListener>,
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

        let owner_lock = acquire_routing_lock(LINUX_ROUTING_LOCK_NAME)?;
        let ip_path = ip_bin()?;
        let nft_path = nft_bin()?;

        let seq = CGROUP_SEQ.fetch_add(1, Ordering::Relaxed);
        let cgroup_rel = format!("ara-app-route-{}-{seq}", std::process::id());
        let plan = build_linux_routing_plan(
            &spec.target.if_name,
            spec.target.local_ip,
            &cgroup_rel,
            spec.mode,
            spec.dns_via_exit,
            &spec.lan_routes,
        )?;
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

        let target_uid = resolve_target_uid(spec.target_uid);
        let fallback_cgroup = current_cgroup(std::process::id())
            .unwrap_or_else(|_| PathBuf::from(CGROUP_V2_ROOT));
        let mut router = Self {
            group: Arc::new(ProcessGroup {
                dir: cgroup_dir,
                target_uid,
                fallback_cgroup,
                origins: Mutex::default(),
            }),
            monitor: None,
            before_exec: false,
            plan,
            ip_path,
            nft_path,
            nft_installed: false,
            ip_installed: 0,
            _owner_lock: Some(owner_lock),
        };

        // Clean up verified stale rules only after acquiring the net_ns-scoped ownership lock.
        cleanup_stale_ara_rules(router.ip_path, router.nft_path);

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
        for _ in 0..3 {
            let pids = read_cgroup_pids(&self.group.dir);
            if pids.is_empty() {
                break;
            }
            let origins = self
                .group
                .origins
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone();
            let ppids = read_proc_ppids();
            for pid in pids {
                if !matches_target_uid(pid, self.group.target_uid) {
                    continue;
                }
                let mut dest = super::resolve_restore_cgroup(
                    pid,
                    &origins,
                    &ppids,
                    &self.group.fallback_cgroup,
                );
                if dest == self.group.dir {
                    dest = PathBuf::from(CGROUP_V2_ROOT);
                }
                if let Err(err) = fs::write(dest.join("cgroup.procs"), format!("{pid}\n")) {
                    tracing::warn!(%err, pid, "failed to restore app cgroup");
                }
            }
        }
        self.group
            .origins
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
        if let Err(err) = fs::remove_dir(&self.group.dir) {
            tracing::warn!(%err,"could not remove app routing cgroup");
        }
        drop(self._owner_lock.take());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn abstract_routing_lock_prevents_concurrent_owners_and_releases_on_drop() {
        let name = format!("ara-app-route-test-{}-{}", std::process::id(), CGROUP_SEQ.fetch_add(1, Ordering::Relaxed));
        let first = acquire_routing_lock(&name).expect("first lock succeeds");
        let err = acquire_routing_lock(&name).expect_err("second lock must fail");
        assert_eq!(err.kind(), ErrorKind::AddrInUse);
        drop(first);
        let third = acquire_routing_lock(&name).expect("lock succeeds after drop");
        drop(third);
    }

    #[test]
    fn monitor_stops_and_never_attaches_itself() {
        let target_uid = resolve_target_uid(None);
        let group = Arc::new(ProcessGroup {
            dir: "/unavailable".into(),
            target_uid,
            fallback_cgroup: PathBuf::from(CGROUP_V2_ROOT),
            origins: Mutex::default(),
        });
        assert!(group.attach(std::process::id()).is_err());
        let exe = std::env::current_exe().unwrap();
        assert!(
            !find_matching_pids(std::slice::from_ref(&exe), None, target_uid)
                .contains(&std::process::id())
        );
        let spec = AppRoutingSpec {
            target: super::super::AppRoutingTarget {
                if_name: "ara0".into(),
                local_ip: "100.64.0.1".parse().unwrap(),
                interface_luid: None,
            },
            app_paths: vec![exe],
            mode: super::super::AppRouteMode::StrictExit,
            dns_via_exit: false,
            lan_routes: Vec::new(),
            self_exe: None,
            target_uid: None,
        };
        let (tx, rx) = UnixStream::pair().unwrap();
        drop(tx);
        monitor(group, spec, None, rx);
    }
}

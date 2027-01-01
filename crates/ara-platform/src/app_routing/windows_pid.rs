//! Cross-platform app-selection matcher and Windows PID-tree socket resolver.

use std::path::{Path, PathBuf};

fn normalize_for_match(path: &Path) -> PathBuf {
    #[cfg(windows)]
    {
        let stripped = crate::app_routing::strip_verbatim_drive_prefix(path.to_path_buf());
        PathBuf::from(stripped.to_string_lossy().to_ascii_lowercase())
    }
    #[cfg(not(windows))]
    {
        path.to_path_buf()
    }
}

/// Returns `true` if `exe_path` (when available) or any ancestor process matches a selected
/// executable (exact path match) or falls under a selected directory (component-wise prefix match).
/// Does not short-circuit when `exe_path` is `None` (e.g. anti-cheat / protected child processes).
pub fn matches_app_selection_opt(
    exe_path: Option<&Path>,
    ancestor_paths: &[PathBuf],
    selected_entries: &[PathBuf],
) -> bool {
    if selected_entries.is_empty() {
        return false;
    }
    let normalized_selected: Vec<PathBuf> = selected_entries
        .iter()
        .map(|p| normalize_for_match(p))
        .collect();
    for candidate in exe_path
        .into_iter()
        .chain(ancestor_paths.iter().map(PathBuf::as_path))
    {
        let norm_cand = normalize_for_match(candidate);
        for sel in &normalized_selected {
            if norm_cand == *sel || norm_cand.starts_with(sel) {
                return true;
            }
        }
    }
    false
}

/// Returns `true` if `exe_path` or any ancestor process matches a selected executable or folder.
pub fn matches_app_selection(
    exe_path: &Path,
    ancestor_paths: &[PathBuf],
    selected_entries: &[PathBuf],
) -> bool {
    matches_app_selection_opt(Some(exe_path), ancestor_paths, selected_entries)
}

/// Translate a kernel NT device path (`\Device\HarddiskVolumeX\...`) to a Win32 drive path
/// using the longest matching `(device_prefix, drive_letter_colon)` entry.
pub fn translate_nt_device_path(nt_path: &str, drive_map: &[(String, String)]) -> PathBuf {
    let lower_nt = nt_path.to_ascii_lowercase();
    let mut best: Option<(&str, &str)> = None;
    for (dev, drive) in drive_map {
        let dev_lower = dev.to_ascii_lowercase();
        let rest_ok = lower_nt
            .strip_prefix(&dev_lower)
            .is_some_and(|rest| rest.is_empty() || rest.starts_with('\\'));
        if rest_ok && best.is_none_or(|(prev, _)| dev.len() > prev.len()) {
            best = Some((dev.as_str(), drive.as_str()));
        }
    }
    if let Some((dev, drive)) = best {
        PathBuf::from(format!("{drive}{}", &nt_path[dev.len()..]))
    } else {
        PathBuf::from(nt_path)
    }
}

#[cfg(windows)]
pub use os::WindowsPidResolver;

#[cfg(windows)]
mod os {
    use super::{matches_app_selection_opt, translate_nt_device_path};
    use std::{
        collections::HashMap,
        ffi::c_void,
        net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
        path::PathBuf,
        sync::{Mutex, OnceLock},
        time::{Duration, Instant},
    };
    use windows::{
        Win32::{
            Foundation::{CloseHandle, ERROR_INSUFFICIENT_BUFFER, FILETIME, NO_ERROR},
            NetworkManagement::IpHelper::{
                GetExtendedTcpTable, GetExtendedUdpTable, MIB_TCP6TABLE_OWNER_PID,
                MIB_TCPTABLE_OWNER_PID, MIB_UDP6TABLE_OWNER_PID, MIB_UDPTABLE_OWNER_PID,
                TCP_TABLE_OWNER_PID_ALL, UDP_TABLE_OWNER_PID,
            },
            Networking::WinSock::{AF_INET, AF_INET6},
            System::{
                Diagnostics::ToolHelp::{
                    CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW,
                    TH32CS_SNAPPROCESS,
                },
                Threading::{
                    GetProcessTimes, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
                    QueryFullProcessImageNameW,
                },
            },
        },
        core::PWSTR,
    };

    const PORT_CACHE_TTL: Duration = Duration::from_millis(250);
    const PID_CACHE_TTL: Duration = Duration::from_secs(2);
    const PPID_CACHE_TTL: Duration = Duration::from_millis(500);
    const MAX_CACHE_ENTRIES: usize = 4096;
    const MAX_PARENT_DEPTH: usize = 8;

    #[derive(Default)]
    struct ResolverCache {
        ports: HashMap<(u8, IpAddr, u16, Option<SocketAddr>), (Instant, u32, Option<u64>, bool)>,
        pids: HashMap<u32, (Instant, Option<u64>, Option<PathBuf>)>,
        ppid_snapshot: Option<(Instant, HashMap<u32, u32>)>,
    }

    pub struct WindowsPidResolver {
        selected: Vec<PathBuf>,
        self_pid: u32,
        cache: Mutex<ResolverCache>,
    }

    impl WindowsPidResolver {
        pub fn new(selected: Vec<PathBuf>) -> Self {
            Self {
                selected,
                self_pid: std::process::id(),
                cache: Mutex::new(ResolverCache::default()),
            }
        }

        pub fn selected_entries(&self) -> &[PathBuf] {
            &self.selected
        }

        pub fn is_local_port_matched(&self, proto: u8, local_ip: IpAddr, local_port: u16) -> bool {
            self.is_connection_matched(proto, local_ip, local_port, None)
        }

        pub fn is_connection_matched(
            &self,
            proto: u8,
            local_ip: IpAddr,
            local_port: u16,
            remote: Option<SocketAddr>,
        ) -> bool {
            if self.selected.is_empty() || local_port == 0 {
                return false;
            }
            let now = Instant::now();
            let cache_key = (proto, local_ip, local_port, remote);
            let cached = {
                let cache = self.cache.lock().unwrap_or_else(|e| e.into_inner());
                cache
                    .ports
                    .get(&cache_key)
                    .copied()
                    .filter(|(ts, _, _, _)| now.saturating_duration_since(*ts) < PORT_CACHE_TTL)
            };
            if let Some((_, pid, cached_ct, matched)) = cached {
                if let Some(ct) = cached_ct {
                    if query_process_creation_time(pid) == Some(ct) {
                        return matched;
                    }
                } else {
                    return matched;
                }
            }
            let Some(pid) = lookup_owner_pid(proto, local_ip, local_port, remote) else {
                return false;
            };
            if pid == 0 || pid == self.self_pid {
                self.record_port_cache(cache_key, now, pid, None, false);
                return false;
            }
            let (exe_opt, ct, ancestors) = self.resolve_pid_and_ancestors(pid, now);
            let matched = matches_app_selection_opt(exe_opt.as_deref(), &ancestors, &self.selected);
            self.record_port_cache(cache_key, now, pid, ct, matched);
            matched
        }

        fn record_port_cache(
            &self,
            key: (u8, IpAddr, u16, Option<SocketAddr>),
            now: Instant,
            pid: u32,
            creation_time: Option<u64>,
            matched: bool,
        ) {
            let mut cache = self.cache.lock().unwrap_or_else(|e| e.into_inner());
            if cache.ports.len() >= MAX_CACHE_ENTRIES {
                cache.ports.retain(|_, (ts, _, _, _)| {
                    now.saturating_duration_since(*ts) < PORT_CACHE_TTL
                });
                if cache.ports.len() >= MAX_CACHE_ENTRIES {
                    cache.ports.clear();
                }
            }
            cache.ports.insert(key, (now, pid, creation_time, matched));
        }

        fn resolve_pid_and_ancestors(
            &self,
            start_pid: u32,
            now: Instant,
        ) -> (Option<PathBuf>, Option<u64>, Vec<PathBuf>) {
            let ppids = self.parent_map(now);
            let mut cur = start_pid;
            let mut first = None;
            let mut first_ct = None;
            let mut ancestors = Vec::new();
            for depth in 0..=MAX_PARENT_DEPTH {
                if cur == 0 || cur == 4 {
                    break;
                }
                let (exe, ct) = self.cached_exe_path(cur, now);
                if depth == 0 {
                    first = exe;
                    first_ct = ct;
                } else if let Some(p) = exe {
                    ancestors.push(p);
                }
                let Some(&parent) = ppids.get(&cur) else {
                    break;
                };
                if parent == cur || parent == 0 {
                    break;
                }
                cur = parent;
            }
            (first, first_ct, ancestors)
        }

        fn cached_exe_path(&self, pid: u32, now: Instant) -> (Option<PathBuf>, Option<u64>) {
            let cached = {
                let cache = self.cache.lock().unwrap_or_else(|e| e.into_inner());
                cache.pids.get(&pid).cloned()
            };
            if let Some((ts, cached_ct, path)) = cached {
                let ttl = if cached_ct.is_some() {
                    PID_CACHE_TTL
                } else {
                    PORT_CACHE_TTL
                };
                if now.saturating_duration_since(ts) < ttl {
                    if let Some(ct) = cached_ct {
                        if query_process_creation_time(pid) == Some(ct) {
                            return (path, Some(ct));
                        }
                    } else {
                        return (path, None);
                    }
                }
            }
            let (resolved, creation_time) = query_process_identity(pid);
            let mut cache = self.cache.lock().unwrap_or_else(|e| e.into_inner());
            if cache.pids.len() >= MAX_CACHE_ENTRIES {
                cache
                    .pids
                    .retain(|_, (ts, _, _)| now.saturating_duration_since(*ts) < PID_CACHE_TTL);
                if cache.pids.len() >= MAX_CACHE_ENTRIES {
                    cache.pids.clear();
                }
            }
            cache
                .pids
                .insert(pid, (now, creation_time, resolved.clone()));
            (resolved, creation_time)
        }

        fn parent_map(&self, now: Instant) -> HashMap<u32, u32> {
            {
                let cache = self.cache.lock().unwrap_or_else(|e| e.into_inner());
                if let Some((ts, map)) = &cache.ppid_snapshot
                    && now.saturating_duration_since(*ts) < PPID_CACHE_TTL
                {
                    return map.clone();
                }
            }
            let map = snapshot_ppid_map();
            let mut cache = self.cache.lock().unwrap_or_else(|e| e.into_inner());
            cache.ppid_snapshot = Some((now, map.clone()));
            map
        }
    }

    #[repr(C)]
    struct UnicodeString {
        length: u16,
        maximum_length: u16,
        buffer: *mut u16,
    }

    #[repr(C)]
    struct SystemProcessIdInformation {
        process_id: usize,
        image_name: UnicodeString,
    }

    #[link(name = "ntdll")]
    unsafe extern "system" {
        fn NtQuerySystemInformation(
            info_class: u32,
            info: *mut c_void,
            info_len: u32,
            ret_len: *mut u32,
        ) -> i32;
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn QueryDosDeviceW(device_name: *const u16, target_path: *mut u16, max: u32) -> u32;
    }

    fn nt_drive_map() -> &'static [(String, String)] {
        static MAP: OnceLock<Vec<(String, String)>> = OnceLock::new();
        MAP.get_or_init(|| {
            let mut out = Vec::new();
            let mut buf = vec![0u16; 512];
            for letter in b'A'..=b'Z' {
                let drive = format!("{}:", letter as char);
                let wide: Vec<u16> = drive.encode_utf16().chain(std::iter::once(0)).collect();
                let n =
                    unsafe { QueryDosDeviceW(wide.as_ptr(), buf.as_mut_ptr(), buf.len() as u32) };
                if n > 0 {
                    let slice = &buf[..n as usize];
                    let end = slice.iter().position(|&c| c == 0).unwrap_or(slice.len());
                    if end > 0 {
                        out.push((String::from_utf16_lossy(&slice[..end]), drive));
                    }
                }
            }
            out
        })
    }

    pub(super) fn query_process_image_nt(pid: u32) -> Option<PathBuf> {
        const SYSTEM_PROCESS_ID_INFORMATION: u32 = 88;
        const STATUS_INFO_LENGTH_MISMATCH: i32 = 0xC000_0004u32 as i32;
        let mut buf = vec![0u16; 512];
        for _ in 0..2 {
            let mut info = SystemProcessIdInformation {
                process_id: pid as usize,
                image_name: UnicodeString {
                    length: 0,
                    maximum_length: (buf.len().saturating_mul(2)).min(u16::MAX as usize) as u16,
                    buffer: buf.as_mut_ptr(),
                },
            };
            let mut ret_len = 0u32;
            let status = unsafe {
                NtQuerySystemInformation(
                    SYSTEM_PROCESS_ID_INFORMATION,
                    (&mut info as *mut SystemProcessIdInformation).cast(),
                    std::mem::size_of::<SystemProcessIdInformation>() as u32,
                    &mut ret_len,
                )
            };
            if status == STATUS_INFO_LENGTH_MISMATCH {
                let need_units = usize::from(info.image_name.maximum_length)
                    .div_ceil(2)
                    .max(1024);
                buf.resize(need_units.min(16_384), 0);
                continue;
            }
            if status < 0 || info.image_name.length == 0 {
                return None;
            }
            let units = (usize::from(info.image_name.length) / 2).min(buf.len());
            let nt_path = String::from_utf16_lossy(&buf[..units]);
            return Some(translate_nt_device_path(&nt_path, nt_drive_map()));
        }
        None
    }

    fn filetime_to_u64(ft: FILETIME) -> u64 {
        (u64::from(ft.dwHighDateTime) << 32) | u64::from(ft.dwLowDateTime)
    }

    pub(super) fn query_process_creation_time(pid: u32) -> Option<u64> {
        let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }.ok()?;
        let mut created = FILETIME::default();
        let mut exited = FILETIME::default();
        let mut kernel = FILETIME::default();
        let mut user = FILETIME::default();
        let ok = unsafe {
            GetProcessTimes(
                handle,
                &mut created,
                &mut exited,
                &mut kernel,
                &mut user,
            )
        };
        let _ = unsafe { CloseHandle(handle) };
        ok.is_ok().then(|| filetime_to_u64(created))
    }

    pub(super) fn query_process_identity(pid: u32) -> (Option<PathBuf>, Option<u64>) {
        if let Ok(handle) = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) } {
            let mut buf = vec![0u16; 1024];
            let mut len = buf.len() as u32;
            let ok = unsafe {
                QueryFullProcessImageNameW(
                    handle,
                    Default::default(),
                    PWSTR(buf.as_mut_ptr()),
                    &mut len,
                )
            };
            let mut created = FILETIME::default();
            let mut exited = FILETIME::default();
            let mut kernel = FILETIME::default();
            let mut user = FILETIME::default();
            let times_ok = unsafe {
                GetProcessTimes(
                    handle,
                    &mut created,
                    &mut exited,
                    &mut kernel,
                    &mut user,
                )
            };
            let _ = unsafe { CloseHandle(handle) };
            let ct = times_ok.is_ok().then(|| filetime_to_u64(created));
            if ok.is_ok() && len > 0 {
                return (
                    Some(PathBuf::from(String::from_utf16_lossy(
                        &buf[..len as usize],
                    ))),
                    ct,
                );
            }
            return (query_process_image_nt(pid), ct);
        }
        // Fallback for anti-cheat / protected processes that refuse OpenProcess handles.
        (query_process_image_nt(pid), None)
    }

    fn snapshot_ppid_map() -> HashMap<u32, u32> {
        let mut map = HashMap::new();
        let Ok(snap) = (unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) }) else {
            return map;
        };
        let mut entry = PROCESSENTRY32W {
            dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
            ..Default::default()
        };
        if unsafe { Process32FirstW(snap, &mut entry) }.is_ok() {
            loop {
                map.insert(entry.th32ProcessID, entry.th32ParentProcessID);
                if unsafe { Process32NextW(snap, &mut entry) }.is_err() {
                    break;
                }
            }
        }
        let _ = unsafe { CloseHandle(snap) };
        map
    }

    pub(super) fn lookup_owner_pid(
        proto: u8,
        local_ip: IpAddr,
        local_port: u16,
        remote: Option<SocketAddr>,
    ) -> Option<u32> {
        let port_net = local_port.to_be() as u32;
        match (proto, local_ip) {
            // Java/Go/.NET/Electron often send IPv4 over dual-stack `[::]` sockets stored in AF_INET6.
            (6, IpAddr::V4(v4)) => lookup_tcp4(v4, port_net, remote)
                .or_else(|| lookup_tcp6(v4.to_ipv6_mapped(), port_net, remote)),
            (6, IpAddr::V6(v6)) => lookup_tcp6(v6, port_net, remote),
            (17, IpAddr::V4(v4)) => {
                lookup_udp4(v4, port_net).or_else(|| lookup_udp6(v4.to_ipv6_mapped(), port_net))
            }
            (17, IpAddr::V6(v6)) => lookup_udp6(v6, port_net),
            _ => None,
        }
    }

    fn fetch_table(is_tcp: bool, af: u32) -> Option<Vec<u32>> {
        let mut size = 0u32;
        let query = |ptr: *mut u8, sz: *mut u32| unsafe {
            if is_tcp {
                GetExtendedTcpTable(Some(ptr.cast()), sz, false, af, TCP_TABLE_OWNER_PID_ALL, 0)
            } else {
                GetExtendedUdpTable(Some(ptr.cast()), sz, false, af, UDP_TABLE_OWNER_PID, 0)
            }
        };
        let rc = query(std::ptr::null_mut(), &mut size);
        if rc != ERROR_INSUFFICIENT_BUFFER.0 && rc != NO_ERROR.0 {
            return None;
        }
        let words = (size.saturating_add(4096) as usize).div_ceil(4);
        let mut buf = vec![0u32; words];
        let mut actual = (buf.len() * 4) as u32;
        if query(buf.as_mut_ptr().cast(), &mut actual) != NO_ERROR.0 {
            return None;
        }
        Some(buf)
    }

    fn lookup_tcp4(
        local_ip: Ipv4Addr,
        port_net: u32,
        remote: Option<SocketAddr>,
    ) -> Option<u32> {
        let buf = fetch_table(true, u32::from(AF_INET.0))?;
        let table = unsafe { &*(buf.as_ptr() as *const MIB_TCPTABLE_OWNER_PID) };
        let rows = unsafe {
            std::slice::from_raw_parts(table.table.as_ptr(), table.dwNumEntries as usize)
        };
        let target = u32::from_ne_bytes(local_ip.octets());
        let remote_v4 = remote.and_then(|r| match r.ip() {
            IpAddr::V4(v4) => Some((u32::from_ne_bytes(v4.octets()), r.port().to_be() as u32)),
            IpAddr::V6(v6) => v6
                .to_ipv4_mapped()
                .map(|v4| (u32::from_ne_bytes(v4.octets()), r.port().to_be() as u32)),
        });
        let mut local_exact = None;
        let mut fallback = None;
        for row in rows {
            if (row.dwLocalPort & 0xffff) == port_net {
                if let Some((rip, rport)) = remote_v4
                    && row.dwLocalAddr == target
                    && row.dwRemoteAddr == rip
                    && (row.dwRemotePort & 0xffff) == rport
                {
                    return Some(row.dwOwningPid);
                }
                if row.dwLocalAddr == target && local_exact.is_none() {
                    local_exact = Some(row.dwOwningPid);
                } else if row.dwLocalAddr == 0 && fallback.is_none() {
                    fallback = Some(row.dwOwningPid);
                }
            }
        }
        local_exact.or(fallback)
    }

    fn lookup_tcp6(
        local_ip: Ipv6Addr,
        port_net: u32,
        remote: Option<SocketAddr>,
    ) -> Option<u32> {
        let buf = fetch_table(true, u32::from(AF_INET6.0))?;
        let table = unsafe { &*(buf.as_ptr() as *const MIB_TCP6TABLE_OWNER_PID) };
        let rows = unsafe {
            std::slice::from_raw_parts(table.table.as_ptr(), table.dwNumEntries as usize)
        };
        let target = local_ip.octets();
        let remote_v6 = remote.map(|r| {
            let octets = match r.ip() {
                IpAddr::V6(v6) => v6.octets(),
                IpAddr::V4(v4) => v4.to_ipv6_mapped().octets(),
            };
            (octets, r.port().to_be() as u32)
        });
        let unspec = [0u8; 16];
        let mut local_exact = None;
        let mut fallback = None;
        for row in rows {
            if (row.dwLocalPort & 0xffff) == port_net {
                if let Some((rip, rport)) = remote_v6
                    && row.ucLocalAddr == target
                    && row.ucRemoteAddr == rip
                    && (row.dwRemotePort & 0xffff) == rport
                {
                    return Some(row.dwOwningPid);
                }
                if row.ucLocalAddr == target && local_exact.is_none() {
                    local_exact = Some(row.dwOwningPid);
                } else if row.ucLocalAddr == unspec && fallback.is_none() {
                    fallback = Some(row.dwOwningPid);
                }
            }
        }
        local_exact.or(fallback)
    }

    fn lookup_udp4(local_ip: Ipv4Addr, port_net: u32) -> Option<u32> {
        let buf = fetch_table(false, u32::from(AF_INET.0))?;
        let table = unsafe { &*(buf.as_ptr() as *const MIB_UDPTABLE_OWNER_PID) };
        let rows = unsafe {
            std::slice::from_raw_parts(table.table.as_ptr(), table.dwNumEntries as usize)
        };
        let target = u32::from_ne_bytes(local_ip.octets());
        let mut fallback = None;
        for row in rows {
            if (row.dwLocalPort & 0xffff) == port_net {
                if row.dwLocalAddr == target {
                    return Some(row.dwOwningPid);
                }
                if row.dwLocalAddr == 0 {
                    fallback = Some(row.dwOwningPid);
                }
            }
        }
        fallback
    }

    fn lookup_udp6(local_ip: Ipv6Addr, port_net: u32) -> Option<u32> {
        let buf = fetch_table(false, u32::from(AF_INET6.0))?;
        let table = unsafe { &*(buf.as_ptr() as *const MIB_UDP6TABLE_OWNER_PID) };
        let rows = unsafe {
            std::slice::from_raw_parts(table.table.as_ptr(), table.dwNumEntries as usize)
        };
        let target = local_ip.octets();
        let unspec = [0u8; 16];
        let mut fallback = None;
        for row in rows {
            if (row.dwLocalPort & 0xffff) == port_net {
                if row.ucLocalAddr == target {
                    return Some(row.dwOwningPid);
                }
                if row.ucLocalAddr == unspec {
                    fallback = Some(row.dwOwningPid);
                }
            }
        }
        fallback
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_exact_exe_folder_prefix_sibling_isolation_and_ancestors() {
        #[cfg(windows)]
        {
            let selected = vec![
                PathBuf::from(r"C:\Games\MC"),
                PathBuf::from(r"D:\Tools\Steam.exe"),
            ];
            assert!(matches_app_selection(
                Path::new(r"c:\games\mc\bin\javaw.exe"),
                &[],
                &selected
            ));
            assert!(!matches_app_selection(
                Path::new(r"C:\Games\MC2\game.exe"),
                &[],
                &selected
            ));
            assert!(matches_app_selection(
                Path::new(r"C:\Games\Other\SubGame.exe"),
                &[
                    PathBuf::from(r"C:\Windows\System32\cmd.exe"),
                    PathBuf::from(r"d:\tools\steam.exe"),
                ],
                &selected
            ));
            assert!(!matches_app_selection(
                Path::new(r"C:\Program Files\Browser\chrome.exe"),
                &[PathBuf::from(r"C:\Windows\explorer.exe")],
                &selected
            ));
        }
        #[cfg(not(windows))]
        {
            let selected = vec![PathBuf::from("/opt/games/mc")];
            assert!(matches_app_selection(
                Path::new("/opt/games/mc/java"),
                &[],
                &selected
            ));
            assert!(!matches_app_selection(
                Path::new("/opt/games/mc2/java"),
                &[],
                &selected
            ));
        }
    }

    #[test]
    fn protected_child_still_matches_ancestor_and_nt_device_path_translates() {
        let launcher = PathBuf::from(if cfg!(windows) {
            r"D:\Tools\Steam.exe"
        } else {
            "/opt/steam/steam"
        });
        assert!(matches_app_selection_opt(
            None,
            std::slice::from_ref(&launcher),
            std::slice::from_ref(&launcher),
        ));
        assert!(!matches_app_selection_opt(
            None,
            &[PathBuf::from("/unrelated")],
            std::slice::from_ref(&launcher),
        ));

        let drives = vec![
            (r"\Device\HarddiskVolume3".to_owned(), "C:".to_owned()),
            (r"\Device\HarddiskVolume30".to_owned(), "D:".to_owned()),
        ];
        assert_eq!(
            translate_nt_device_path(r"\Device\HarddiskVolume3\Games\MC\game.exe", &drives),
            PathBuf::from(r"C:\Games\MC\game.exe")
        );
        assert_eq!(
            translate_nt_device_path(r"\Device\HarddiskVolume30\Steam.exe", &drives),
            PathBuf::from(r"D:\Steam.exe")
        );
        assert_eq!(
            translate_nt_device_path(r"\Device\Unknown\foo.exe", &drives),
            PathBuf::from(r"\Device\Unknown\foo.exe")
        );
    }

    #[cfg(windows)]
    #[test]
    fn windows_live_kernel_pid_lookup_and_nt_image_query_work() {
        use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, TcpListener, UdpSocket};

        let self_pid = std::process::id();
        let tcp = TcpListener::bind("127.0.0.1:0").expect("bind loopback tcp");
        let tcp_port = tcp.local_addr().unwrap().port();
        assert_eq!(
            os::lookup_owner_pid(6, IpAddr::V4(Ipv4Addr::LOCALHOST), tcp_port, None),
            Some(self_pid),
            "TCP owner PID lookup must resolve current process"
        );

        let udp = UdpSocket::bind("127.0.0.1:0").expect("bind loopback udp");
        let udp_port = udp.local_addr().unwrap().port();
        assert_eq!(
            os::lookup_owner_pid(17, IpAddr::V4(Ipv4Addr::LOCALHOST), udp_port, None),
            Some(self_pid),
            "UDP owner PID lookup must resolve current process"
        );

        if let Ok(udp6) = UdpSocket::bind("[::]:0") {
            let v6_port = udp6.local_addr().unwrap().port();
            let got = os::lookup_owner_pid(17, IpAddr::V4(Ipv4Addr::LOCALHOST), v6_port, None)
                .or_else(|| {
                    os::lookup_owner_pid(17, IpAddr::V6(Ipv6Addr::LOCALHOST), v6_port, None)
                });
            assert_eq!(
                got,
                Some(self_pid),
                "dual-stack [::] UDP owner PID lookup must resolve current process"
            );
        }

        let current_exe = std::env::current_exe().expect("current_exe");
        let canonical_raw = std::fs::canonicalize(&current_exe).expect("canonicalize current_exe");
        let (via_win32_opt, creation_time) = os::query_process_identity(self_pid);
        let via_win32 = via_win32_opt.expect("query_process_identity image");
        assert!(
            creation_time.is_some_and(|ct| ct > 0),
            "process creation time must be populated"
        );
        let via_nt = os::query_process_image_nt(self_pid).expect("query_process_image_nt");
        assert!(
            matches_app_selection(&via_win32, &[], std::slice::from_ref(&current_exe)),
            "Win32 image path {via_win32:?} must match {current_exe:?}"
        );
        assert!(
            matches_app_selection(&via_nt, &[], std::slice::from_ref(&current_exe)),
            "NT image path {via_nt:?} must match {current_exe:?}"
        );
        assert!(
            matches_app_selection(&via_nt, &[], std::slice::from_ref(&canonical_raw)),
            "NT image path {via_nt:?} must match verbatim canonical path {canonical_raw:?}"
        );
    }

    #[cfg(windows)]
    #[test]
    fn p12_windows_pid_resolver_tracks_creation_time_and_tcp_remote_tuple() {
        use std::net::{IpAddr, Ipv4Addr, TcpListener, TcpStream};

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind tcp listener");
        let dst = listener.local_addr().unwrap();
        let client = TcpStream::connect(dst).expect("connect loopback tcp");
        let _accepted = listener.accept().expect("accept loopback tcp");
        let local = client.local_addr().unwrap();
        let current_exe = std::env::current_exe().expect("current_exe");
        let (_, ct) = os::query_process_identity(std::process::id());
        assert!(ct.is_some_and(|v| v > 0));
        assert_eq!(
            os::lookup_owner_pid(6, IpAddr::V4(Ipv4Addr::LOCALHOST), local.port(), Some(dst)),
            Some(std::process::id())
        );
        // Self PID is excluded by WindowsPidResolver, so matching returns false without panicking.
        let resolver = WindowsPidResolver::new(vec![current_exe]);
        assert!(!resolver.is_connection_matched(
            6,
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            local.port(),
            Some(dst),
        ));
    }
}

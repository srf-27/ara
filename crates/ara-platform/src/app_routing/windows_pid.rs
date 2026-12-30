//! Cross-platform app-selection matcher and Windows PID-tree socket resolver.

use std::path::{Path, PathBuf};

fn normalize_for_match(path: &Path) -> PathBuf {
    if cfg!(windows) {
        PathBuf::from(path.to_string_lossy().to_ascii_lowercase())
    } else {
        path.to_path_buf()
    }
}

/// Returns `true` if `exe_path` or any ancestor process matches a selected executable
/// (exact path match) or falls under a selected directory (component-wise prefix match).
pub fn matches_app_selection(
    exe_path: &Path,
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
    for candidate in std::iter::once(exe_path).chain(ancestor_paths.iter().map(PathBuf::as_path)) {
        let norm_cand = normalize_for_match(candidate);
        for sel in &normalized_selected {
            if norm_cand == *sel || norm_cand.starts_with(sel) {
                return true;
            }
        }
    }
    false
}

#[cfg(windows)]
pub use os::WindowsPidResolver;

#[cfg(windows)]
mod os {
    use super::matches_app_selection;
    use std::{
        collections::HashMap,
        net::{IpAddr, Ipv4Addr, Ipv6Addr},
        path::PathBuf,
        sync::Mutex,
        time::{Duration, Instant},
    };
    use windows::{
        Win32::{
            Foundation::{CloseHandle, ERROR_INSUFFICIENT_BUFFER, NO_ERROR},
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
                    OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW,
                },
            },
        },
        core::PWSTR,
    };

    const PORT_CACHE_TTL: Duration = Duration::from_secs(1);
    const PID_CACHE_TTL: Duration = Duration::from_secs(5);
    const MAX_CACHE_ENTRIES: usize = 4096;
    const MAX_PARENT_DEPTH: usize = 8;

    #[derive(Default)]
    struct ResolverCache {
        ports: HashMap<(u8, u16), (Instant, u32, bool)>,
        pids: HashMap<u32, (Instant, Option<PathBuf>, u32)>,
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
            if self.selected.is_empty() || local_port == 0 {
                return false;
            }
            let now = Instant::now();
            {
                let cache = self.cache.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(&(ts, _pid, matched)) = cache.ports.get(&(proto, local_port))
                    && now.saturating_duration_since(ts) < PORT_CACHE_TTL
                {
                    return matched;
                }
            }
            let Some(pid) = lookup_owner_pid(proto, local_ip, local_port) else {
                return false;
            };
            if pid == 0 || pid == self.self_pid {
                self.record_port_cache(proto, local_port, now, pid, false);
                return false;
            }
            let (exe_opt, ancestors) = self.resolve_pid_and_ancestors(pid, now);
            let matched = exe_opt
                .as_deref()
                .is_some_and(|exe| matches_app_selection(exe, &ancestors, &self.selected));
            self.record_port_cache(proto, local_port, now, pid, matched);
            matched
        }

        fn record_port_cache(
            &self,
            proto: u8,
            local_port: u16,
            now: Instant,
            pid: u32,
            matched: bool,
        ) {
            let mut cache = self.cache.lock().unwrap_or_else(|e| e.into_inner());
            if cache.ports.len() >= MAX_CACHE_ENTRIES {
                cache
                    .ports
                    .retain(|_, (ts, _, _)| now.saturating_duration_since(*ts) < PORT_CACHE_TTL);
                if cache.ports.len() >= MAX_CACHE_ENTRIES {
                    cache.ports.clear();
                }
            }
            cache.ports.insert((proto, local_port), (now, pid, matched));
        }

        fn resolve_pid_and_ancestors(
            &self,
            start_pid: u32,
            now: Instant,
        ) -> (Option<PathBuf>, Vec<PathBuf>) {
            let ppids = self.parent_map(now);
            let mut cur = start_pid;
            let mut first = None;
            let mut ancestors = Vec::new();
            for depth in 0..=MAX_PARENT_DEPTH {
                if cur == 0 || cur == 4 {
                    break;
                }
                let exe = self.cached_exe_path(cur, now);
                if depth == 0 {
                    first = exe;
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
            (first, ancestors)
        }

        fn cached_exe_path(&self, pid: u32, now: Instant) -> Option<PathBuf> {
            {
                let cache = self.cache.lock().unwrap_or_else(|e| e.into_inner());
                if let Some((ts, path, _)) = cache.pids.get(&pid)
                    && now.saturating_duration_since(*ts) < PID_CACHE_TTL
                {
                    return path.clone();
                }
            }
            let resolved = query_process_image(pid);
            let mut cache = self.cache.lock().unwrap_or_else(|e| e.into_inner());
            if cache.pids.len() >= MAX_CACHE_ENTRIES {
                cache
                    .pids
                    .retain(|_, (ts, _, _)| now.saturating_duration_since(*ts) < PID_CACHE_TTL);
                if cache.pids.len() >= MAX_CACHE_ENTRIES {
                    cache.pids.clear();
                }
            }
            cache.pids.insert(pid, (now, resolved.clone(), 0));
            resolved
        }

        fn parent_map(&self, now: Instant) -> HashMap<u32, u32> {
            {
                let cache = self.cache.lock().unwrap_or_else(|e| e.into_inner());
                if let Some((ts, map)) = &cache.ppid_snapshot
                    && now.saturating_duration_since(*ts) < PORT_CACHE_TTL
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

    fn query_process_image(pid: u32) -> Option<PathBuf> {
        let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }.ok()?;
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
        let _ = unsafe { CloseHandle(handle) };
        ok.ok()?;
        if len == 0 {
            return None;
        }
        let s = String::from_utf16_lossy(&buf[..len as usize]);
        Some(PathBuf::from(s))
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

    fn lookup_owner_pid(proto: u8, local_ip: IpAddr, local_port: u16) -> Option<u32> {
        let port_net = local_port.to_be() as u32;
        match (proto, local_ip) {
            (6, IpAddr::V4(v4)) => lookup_tcp4(v4, port_net),
            (6, IpAddr::V6(v6)) => lookup_tcp6(v6, port_net),
            (17, IpAddr::V4(v4)) => lookup_udp4(v4, port_net),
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

    fn lookup_tcp4(local_ip: Ipv4Addr, port_net: u32) -> Option<u32> {
        let buf = fetch_table(true, u32::from(AF_INET.0))?;
        let table = unsafe { &*(buf.as_ptr() as *const MIB_TCPTABLE_OWNER_PID) };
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

    fn lookup_tcp6(local_ip: Ipv6Addr, port_net: u32) -> Option<u32> {
        let buf = fetch_table(true, u32::from(AF_INET6.0))?;
        let table = unsafe { &*(buf.as_ptr() as *const MIB_TCP6TABLE_OWNER_PID) };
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
}

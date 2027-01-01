//! OS-level per-process routing (`AppRouteMode`, path validation, Linux cgroup v2 / `fwmark`,
//! and zero-cert Windows PID-tree + split-default route helpers).
//!
//! Safety invariants enforced across every platform backend:
//! 1. **Crash-safe RAII rollback**: Windows binds routes directly to `ara0` (auto-purged when Wintun
//!    closes) and restores `ara0` metric/DNS on `Drop`; Linux uses a dedicated routing table
//!    (`42742`), dedicated `nft` table (`inet ara_app_route`), and per-session cgroup directory.
//! 2. **Strict trust-boundary validation**: canonicalizes existing files/folders, rejects
//!    NUL/relative/traversal inputs, deduplicates, enforces `MAX_ROUTED_APPS`, and avoids shells.

use crate::OsTunDevice;
use std::{
    collections::{HashMap, HashSet},
    io::{self, ErrorKind},
    net::IpAddr,
    path::{Component, Path, PathBuf},
};

#[cfg(target_os = "linux")]
pub mod linux;
pub mod windows_pid;
#[cfg(windows)]
pub mod windows_routes;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(u32)]
pub enum AppRouteMode {
    #[default]
    Off = 0,
    LanOnly = 1,
    PreferExit = 2,
    StrictExit = 3,
}

impl AppRouteMode {
    pub fn from_u32(v: u32) -> Option<Self> {
        match v {
            0 => Some(Self::Off),
            1 => Some(Self::LanOnly),
            2 => Some(Self::PreferExit),
            3 => Some(Self::StrictExit),
            _ => None,
        }
    }
}

pub const MAX_ROUTED_APPS: usize = 64;
pub const DNS_PORT: u16 = 53;
pub const IPPROTO_TCP: u8 = 6;
pub const IPPROTO_UDP: u8 = 17;

/// Linux policy-routing constants (never modifies table `main`).
pub const LINUX_FWMARK: u32 = 0x0a4a;
pub const LINUX_FWMARK_MASK: u32 = 0xffff;
pub const LINUX_BYPASS_MARK: u32 = 0x0a4b;
pub const LINUX_ROUTE_TABLE: u32 = 42742;
pub const LINUX_RULE_PREF: u32 = 5182;
pub const LINUX_NFT_TABLE: &str = "ara_app_route";

const MAX_RAW_INPUT_PATHS: usize = MAX_ROUTED_APPS * 4;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppRoutingTarget {
    pub if_name: String,
    pub local_ip: IpAddr,
    pub interface_luid: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppRoutingSpec {
    pub target: AppRoutingTarget,
    pub app_paths: Vec<PathBuf>,
    pub self_exe: Option<PathBuf>,
    pub mode: AppRouteMode,
    pub dns_via_exit: bool,
    pub lan_routes: Vec<ipnet::IpNet>,
    pub target_uid: Option<u32>,
}

impl AppRoutingSpec {
    pub fn with_target_uid(mut self, target_uid: Option<u32>) -> Self {
        self.target_uid = target_uid;
        self
    }
    pub fn from_raw(
        target: AppRoutingTarget,
        raw_app_paths: &[String],
        self_exe: Option<PathBuf>,
    ) -> io::Result<Self> {
        Self::from_raw_with_policy(
            target,
            raw_app_paths,
            self_exe,
            AppRouteMode::StrictExit,
            false,
            Vec::new(),
        )
    }

    pub fn from_raw_with_policy(
        target: AppRoutingTarget,
        raw_app_paths: &[String],
        self_exe: Option<PathBuf>,
        mode: AppRouteMode,
        dns_via_exit: bool,
        lan_routes: Vec<ipnet::IpNet>,
    ) -> io::Result<Self> {
        validate_target_if_name(&target.if_name)?;
        let app_paths = normalize_app_paths(raw_app_paths)?;
        if app_paths.is_empty() {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                "at least one application path is required",
            ));
        }
        let self_exe = self_exe.and_then(|p| canonicalize_existing_file(&p).ok());
        Ok(Self {
            target,
            app_paths,
            self_exe,
            mode,
            dns_via_exit,
            lan_routes,
            target_uid: None,
        })
    }

    pub fn from_tun_device(
        tun: &OsTunDevice,
        local_ip: IpAddr,
        raw_app_paths: &[String],
    ) -> io::Result<Self> {
        Self::from_tun_device_with_policy(
            tun,
            local_ip,
            raw_app_paths,
            AppRouteMode::StrictExit,
            false,
            Vec::new(),
        )
    }

    pub fn from_tun_device_with_policy(
        tun: &OsTunDevice,
        local_ip: IpAddr,
        raw_app_paths: &[String],
        mode: AppRouteMode,
        dns_via_exit: bool,
        lan_routes: Vec<ipnet::IpNet>,
    ) -> io::Result<Self> {
        let if_name = tun.inner.name()?;
        #[cfg(windows)]
        let interface_luid = {
            use ::windows::Win32::NetworkManagement::{
                IpHelper::ConvertInterfaceIndexToLuid, Ndis::NET_LUID_LH,
            };
            let mut luid = NET_LUID_LH::default();
            // The OS writes the LUID for the active adapter before we read its value.
            unsafe {
                ConvertInterfaceIndexToLuid(tun.inner.if_index()?, &mut luid).ok()?;
                Some(luid.Value)
            }
        };
        #[cfg(not(windows))]
        let interface_luid = None;
        let self_exe = std::env::current_exe().ok();
        Self::from_raw_with_policy(
            AppRoutingTarget {
                if_name,
                local_ip,
                interface_luid,
            },
            raw_app_paths,
            self_exe,
            mode,
            dns_via_exit,
            lan_routes,
        )
    }
}

/// Validate and normalize executable paths at the trust boundary.
///
/// Rejects empty strings, NUL bytes, relative paths, `..` traversal components,
/// non-existent targets, directories, and inputs exceeding `MAX_ROUTED_APPS`.
/// Validate and normalize executable OR directory entries at the trust boundary.
/// Accepts regular files and directories (for selecting entire game install folders),
/// while rejecting empty strings, NUL bytes, relative paths, `..`, missing paths, and >`MAX_ROUTED_APPS`.
pub fn normalize_app_entries(raw: &[String]) -> io::Result<Vec<PathBuf>> {
    normalize_app_inner(raw, true)
}

pub fn normalize_app_paths(raw: &[String]) -> io::Result<Vec<PathBuf>> {
    normalize_app_inner(raw, false)
}

fn normalize_app_inner(raw: &[String], allow_dirs: bool) -> io::Result<Vec<PathBuf>> {
    if raw.len() > MAX_RAW_INPUT_PATHS {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            format!("too many application paths (limit {MAX_ROUTED_APPS})"),
        ));
    }
    let mut normalized = Vec::with_capacity(raw.len().min(MAX_ROUTED_APPS));
    let mut seen = HashSet::new();

    for entry in raw {
        let trimmed = entry.trim();
        if trimmed.is_empty() {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                "application path must not be empty",
            ));
        }
        if trimmed.bytes().any(|b| b == 0) {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                "application path must not contain NUL bytes",
            ));
        }
        let path = Path::new(trimmed);
        if !path.is_absolute() {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                format!("application path must be absolute: {trimmed}"),
            ));
        }
        if path
            .components()
            .any(|component| matches!(component, Component::ParentDir))
        {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                format!("application path must not contain '..': {trimmed}"),
            ));
        }

        let canonical = canonicalize_existing_entry(path, allow_dirs)?;
        let dedup_key = path_dedup_key(&canonical);
        if seen.insert(dedup_key) {
            if normalized.len() >= MAX_ROUTED_APPS {
                return Err(io::Error::new(
                    ErrorKind::InvalidInput,
                    format!("at most {MAX_ROUTED_APPS} distinct applications can be routed"),
                ));
            }
            normalized.push(canonical);
        }
    }

    Ok(normalized)
}

fn canonicalize_existing_file(path: &Path) -> io::Result<PathBuf> {
    canonicalize_existing_entry(path, false)
}

fn canonicalize_existing_entry(path: &Path, allow_dirs: bool) -> io::Result<PathBuf> {
    let canonical = std::fs::canonicalize(path).map_err(|err| {
        io::Error::new(
            if err.kind() == ErrorKind::NotFound {
                ErrorKind::InvalidInput
            } else {
                err.kind()
            },
            format!(
                "application path is not accessible ({}): {err}",
                path.display()
            ),
        )
    })?;
    let meta = std::fs::metadata(&canonical)?;
    let ok = meta.is_file() || (allow_dirs && meta.is_dir());
    if !ok {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            format!(
                "application path must refer to a {}: {}",
                if allow_dirs {
                    "regular file or directory"
                } else {
                    "regular file"
                },
                path.display()
            ),
        ));
    }
    Ok(strip_verbatim_drive_prefix(canonical))
}

/// Convert `\\?\C:\...` verbatim paths returned by Windows `canonicalize()` back to `C:\...`
/// so Windows path matchers and UI displays receive clean Win32 paths.
pub(crate) fn strip_verbatim_drive_prefix(path: PathBuf) -> PathBuf {
    #[cfg(windows)]
    {
        if let Some(raw) = path.to_str() {
            if let Some(rest) = raw.strip_prefix(r"\\?\UNC\") {
                return PathBuf::from(format!(r"\\{rest}"));
            }
            if let Some(rest) = raw.strip_prefix(r"\\?\") {
                let bytes = rest.as_bytes();
                if bytes.len() >= 3
                    && bytes[0].is_ascii_alphabetic()
                    && bytes[1] == b':'
                    && bytes[2] == b'\\'
                {
                    return PathBuf::from(rest);
                }
            }
        }
    }
    path
}

pub(crate) fn path_dedup_key(path: &Path) -> String {
    let text = path.to_string_lossy();
    if cfg!(windows) {
        text.to_ascii_lowercase()
    } else {
        text.into_owned()
    }
}

#[cfg(target_os = "linux")]
pub(crate) fn same_executable(a: &Path, b: &Path) -> bool {
    path_dedup_key(a) == path_dedup_key(b)
}

pub fn validate_target_if_name(if_name: &str) -> io::Result<()> {
    if if_name.is_empty()
        || if_name.len() > 64
        || if_name.bytes().any(|b| b == 0 || b.is_ascii_control())
    {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "invalid TUN interface name",
        ));
    }
    Ok(())
}

pub fn validate_linux_if_name(if_name: &str) -> io::Result<()> {
    if if_name.is_empty()
        || if_name.len() > 15
        || !if_name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
    {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            format!("invalid Linux interface name: {if_name}"),
        ));
    }
    Ok(())
}

pub fn validate_cgroup_rel_path(rel_path: &str) -> io::Result<usize> {
    if rel_path.is_empty() || rel_path.starts_with('/') || rel_path.ends_with('/') {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            format!("invalid cgroup relative path: {rel_path}"),
        ));
    }
    let mut depth = 0usize;
    for segment in rel_path.split('/') {
        if segment.is_empty()
            || segment == "."
            || segment == ".."
            || !segment
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
        {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                format!("invalid cgroup path segment: {segment}"),
            ));
        }
        depth += 1;
    }
    Ok(depth)
}

// ---------------------------------------------------------------------------
// Pure cross-platform Linux cgroup v2 + nftables + ip rule plan
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinuxCommandSpec {
    pub program: &'static str,
    pub args: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinuxRoutingPlan {
    pub if_name: String,
    pub cgroup_rel_path: String,
    pub ipv6: bool,
    pub nft_script: String,
    pub setup_ip_commands: Vec<LinuxCommandSpec>,
    pub teardown_ip_commands: Vec<LinuxCommandSpec>,
    pub teardown_nft_command: LinuxCommandSpec,
}

/// Verify that `nft list table inet ara_app_route` output belongs to Ara before deleting.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn nft_output_matches_ara(stdout: &str) -> bool {
    stdout.contains(LINUX_NFT_TABLE)
        && (stdout.contains(&format!("{LINUX_FWMARK:#06x}"))
            || stdout.contains(&format!("{LINUX_FWMARK:#x}"))
            || stdout.contains("cgroupv2"))
}

/// Verify that `ip rule list pref 5182` output belongs to Ara before deleting.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn ip_rule_output_matches_ara(stdout: &str) -> bool {
    let table = LINUX_ROUTE_TABLE.to_string();
    stdout.lines().any(|line| {
        line.contains(&table)
            && (line.contains(&format!("{LINUX_FWMARK:#06x}"))
                || line.contains(&format!("{LINUX_FWMARK:#x}")))
    })
}

/// Generate an atomic, idempotent `nft -f -` script that marks ONLY sockets belonging to
/// `cgroup_rel_path` while excluding loopback, local/link-local addresses, Ara's underlay bypass
/// mark (`0x0a4b`), and (unless `StrictExit` with `dns_via_exit`) host DNS (UDP/TCP 53).
/// In `LanOnly` mode, only room `lan_routes` matching `local_ip`'s address family are marked.
fn build_linux_nft_script(
    if_name: &str,
    cgroup_rel_path: &str,
    local_ip: IpAddr,
    mode: AppRouteMode,
    dns_via_exit: bool,
    family_routes: &[ipnet::IpNet],
) -> io::Result<String> {
    let level = validate_cgroup_rel_path(cgroup_rel_path)?;
    let dns_rules = if mode == AppRouteMode::StrictExit && dns_via_exit {
        String::new()
    } else {
        format!(
            "        udp dport {DNS_PORT} return\n\
             \x20       tcp dport {DNS_PORT} return\n"
        )
    };
    let mark_rules = match mode {
        AppRouteMode::LanOnly => {
            let family = if local_ip.is_ipv4() { "ip" } else { "ip6" };
            let daddr = if family_routes.len() == 1 {
                family_routes[0].to_string()
            } else {
                let items: Vec<String> = family_routes.iter().map(ToString::to_string).collect();
                format!("{{ {} }}", items.join(", "))
            };
            format!(
                "        socket cgroupv2 level {level} \"{cgroup_rel_path}\" {family} daddr {daddr} meta mark set {LINUX_FWMARK:#06x}\n"
            )
        }
        AppRouteMode::StrictExit => {
            // The other address family must not fall through to the host default in StrictExit.
            let unsupported = if local_ip.is_ipv4() { "ipv6" } else { "ipv4" };
            format!(
                "        socket cgroupv2 level {level} \"{cgroup_rel_path}\" meta nfproto {unsupported} drop\n\
                 \x20       socket cgroupv2 level {level} \"{cgroup_rel_path}\" meta mark set {LINUX_FWMARK:#06x}\n"
            )
        }
        AppRouteMode::Off | AppRouteMode::PreferExit => {
            return Err(io::Error::new(
                ErrorKind::Unsupported,
                "unsupported Linux app routing mode",
            ));
        }
    };
    let snat_rule = match local_ip {
        IpAddr::V4(v4) => format!(
            "oifname \"{if_name}\" meta mark {mark:#06x} ip saddr != {v4} snat ip to {v4}",
            mark = LINUX_FWMARK,
        ),
        IpAddr::V6(v6) => format!(
            "oifname \"{if_name}\" meta mark {mark:#06x} ip6 saddr != {v6} snat ip6 to {v6}",
            mark = LINUX_FWMARK,
        ),
    };
    // Separate create from the block: nftables <=1.0.8 silently drops inline chains on `create table`.
    Ok(format!(
        "create table inet {table}\n\
         table inet {table} {{\n\
             chain output {{\n\
                 type route hook output priority mangle; policy accept;\n\
                 oifname \"lo\" return\n\
                 ip daddr {{ 127.0.0.0/8, 169.254.0.0/16 }} return\n\
                 ip6 daddr {{ ::1, fe80::/10 }} return\n\
                 fib daddr type {{ local, broadcast, multicast }} return\n\
                 meta mark {bypass:#06x} return\n\
         {dns_rules}{mark_rules}    }}\n\
             chain postrouting {{\n\
                 type nat hook postrouting priority srcnat; policy accept;\n\
                 {snat_rule}\n\
             }}\n\
         }}\n",
        table = LINUX_NFT_TABLE,
        bypass = LINUX_BYPASS_MARK,
    ))
}

pub fn build_linux_routing_plan(
    if_name: &str,
    local_ip: IpAddr,
    cgroup_rel_path: &str,
    mode: AppRouteMode,
    dns_via_exit: bool,
    lan_routes: &[ipnet::IpNet],
) -> io::Result<LinuxRoutingPlan> {
    validate_linux_if_name(if_name)?;
    let family_routes: Vec<ipnet::IpNet> = match mode {
        AppRouteMode::Off => {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                "cannot build Linux routing plan for Off mode",
            ));
        }
        AppRouteMode::PreferExit => {
            return Err(io::Error::new(
                ErrorKind::Unsupported,
                "PreferExit is not supported on Linux; use StrictExit or LanOnly",
            ));
        }
        AppRouteMode::LanOnly => {
            let matching: Vec<ipnet::IpNet> = lan_routes
                .iter()
                .copied()
                .filter(|net| match (local_ip, net) {
                    (IpAddr::V4(_), ipnet::IpNet::V4(_)) => true,
                    (IpAddr::V6(_), ipnet::IpNet::V6(_)) => true,
                    _ => false,
                })
                .collect();
            if matching.is_empty() {
                return Err(io::Error::new(
                    ErrorKind::InvalidInput,
                    "LanOnly mode on Linux requires at least one matching room route prefix",
                ));
            }
            matching
        }
        AppRouteMode::StrictExit => Vec::new(),
    };
    let nft_script = build_linux_nft_script(
        if_name,
        cgroup_rel_path,
        local_ip,
        mode,
        dns_via_exit,
        &family_routes,
    )?;
    let family_flag = match local_ip {
        IpAddr::V4(_) => "-4",
        IpAddr::V6(_) => "-6",
    };
    let fwmark_arg = format!("{LINUX_FWMARK:#06x}/{LINUX_FWMARK_MASK:#06x}");
    let table_arg = LINUX_ROUTE_TABLE.to_string();
    let pref_arg = LINUX_RULE_PREF.to_string();

    let route_targets: Vec<String> = if mode == AppRouteMode::LanOnly {
        family_routes.iter().map(ToString::to_string).collect()
    } else {
        vec!["default".to_owned()]
    };

    let mut setup_ip_commands = Vec::with_capacity(route_targets.len() + 1);
    for dst in &route_targets {
        setup_ip_commands.push(LinuxCommandSpec {
            program: "ip",
            args: vec![
                family_flag.to_owned(),
                "route".to_owned(),
                "add".to_owned(),
                dst.clone(),
                "dev".to_owned(),
                if_name.to_owned(),
                "table".to_owned(),
                table_arg.clone(),
            ],
        });
    }
    setup_ip_commands.push(LinuxCommandSpec {
        program: "ip",
        args: vec![
            family_flag.to_owned(),
            "rule".to_owned(),
            "add".to_owned(),
            "fwmark".to_owned(),
            fwmark_arg.clone(),
            "lookup".to_owned(),
            table_arg.clone(),
            "pref".to_owned(),
            pref_arg.clone(),
        ],
    });

    let mut teardown_ip_commands = Vec::with_capacity(route_targets.len() + 1);
    teardown_ip_commands.push(LinuxCommandSpec {
        program: "ip",
        args: vec![
            family_flag.to_owned(),
            "rule".to_owned(),
            "del".to_owned(),
            "fwmark".to_owned(),
            fwmark_arg,
            "lookup".to_owned(),
            table_arg.clone(),
            "pref".to_owned(),
            pref_arg,
        ],
    });
    for dst in route_targets.iter().rev() {
        teardown_ip_commands.push(LinuxCommandSpec {
            program: "ip",
            args: vec![
                family_flag.to_owned(),
                "route".to_owned(),
                "del".to_owned(),
                dst.clone(),
                "dev".to_owned(),
                if_name.to_owned(),
                "table".to_owned(),
                table_arg.clone(),
            ],
        });
    }

    let teardown_nft_command = LinuxCommandSpec {
        program: "nft",
        args: vec![
            "delete".to_owned(),
            "table".to_owned(),
            "inet".to_owned(),
            LINUX_NFT_TABLE.to_owned(),
        ],
    };

    Ok(LinuxRoutingPlan {
        if_name: if_name.to_owned(),
        cgroup_rel_path: cgroup_rel_path.to_owned(),
        ipv6: local_ip.is_ipv6(),
        nft_script,
        setup_ip_commands,
        teardown_ip_commands,
        teardown_nft_command,
    })
}

// ---------------------------------------------------------------------------
// Active RAII OS session
// ---------------------------------------------------------------------------

enum BackendSession {
    #[cfg(target_os = "linux")]
    Linux(linux::LinuxAppRouter),
    #[cfg(not(target_os = "linux"))]
    #[expect(dead_code)]
    Unsupported(std::convert::Infallible),
}

pub const fn is_os_supported(os: &str) -> bool {
    matches!(os.as_bytes(), b"windows" | b"linux")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExitAddressFamilySupport {
    pub ipv4: bool,
    pub ipv6: bool,
    pub blocks_unrouted_family_in_strict: bool,
}

/// Platform address-family coverage for exit split-default routing.
pub const fn platform_exit_address_family_support(os: &str) -> ExitAddressFamilySupport {
    match os.as_bytes() {
        b"windows" => ExitAddressFamilySupport {
            ipv4: true,
            ipv6: false,
            blocks_unrouted_family_in_strict: false,
        },
        b"linux" => ExitAddressFamilySupport {
            ipv4: true,
            ipv6: true,
            blocks_unrouted_family_in_strict: true,
        },
        _ => ExitAddressFamilySupport {
            ipv4: false,
            ipv6: false,
            blocks_unrouted_family_in_strict: false,
        },
    }
}

/// Resolve the original cgroup to restore a PID into on teardown, walking ancestors so child
/// processes that inherited the managed cgroup return to their parent's original group.
pub fn resolve_restore_cgroup(
    pid: u32,
    origins: &HashMap<u32, PathBuf>,
    ppids: &HashMap<u32, u32>,
    fallback: &Path,
) -> PathBuf {
    let mut cur = pid;
    for _ in 0..16 {
        if let Some(orig) = origins.get(&cur) {
            return orig.clone();
        }
        let Some(&parent) = ppids.get(&cur) else {
            break;
        };
        if parent == 0 || parent == cur {
            break;
        }
        cur = parent;
    }
    fallback.to_path_buf()
}

/// Active OS-level per-process forced routing session.
///
/// Automatically tears down all installed OS filters/rules when dropped.
pub struct AppRoutingSession {
    app_paths: Vec<PathBuf>,
    mode: AppRouteMode,
    dns_via_exit: bool,
    lan_routes: Vec<ipnet::IpNet>,
    #[cfg(target_os = "linux")]
    if_name: String,
    backend: BackendSession,
}

impl AppRoutingSession {
    pub fn install(spec: AppRoutingSpec) -> io::Result<Self> {
        let app_paths = spec.app_paths.clone();
        let mode = spec.mode;
        let dns_via_exit = spec.dns_via_exit;
        let lan_routes = spec.lan_routes.clone();
        #[cfg(target_os = "linux")]
        let if_name = spec.target.if_name.clone();

        #[cfg(target_os = "linux")]
        {
            let router = linux::LinuxAppRouter::install(&spec)?;
            Ok(Self {
                app_paths,
                mode,
                dns_via_exit,
                lan_routes,
                if_name,
                backend: BackendSession::Linux(router),
            })
        }

        #[cfg(not(target_os = "linux"))]
        {
            let _ = (app_paths, mode, dns_via_exit, lan_routes, spec);
            Err(io::Error::new(
                ErrorKind::Unsupported,
                "AppRoutingSession is only used on Linux; Windows uses windows_routes + windows_pid",
            ))
        }
    }

    pub fn for_tun_device(
        tun: &OsTunDevice,
        local_ip: IpAddr,
        raw_app_paths: &[String],
    ) -> io::Result<Self> {
        let spec = AppRoutingSpec::from_tun_device(tun, local_ip, raw_app_paths)?;
        Self::install(spec)
    }

    pub fn for_tun_device_with_policy(
        tun: &OsTunDevice,
        local_ip: IpAddr,
        raw_app_paths: &[String],
        mode: AppRouteMode,
        dns_via_exit: bool,
        lan_routes: Vec<ipnet::IpNet>,
    ) -> io::Result<Self> {
        let spec = AppRoutingSpec::from_tun_device_with_policy(
            tun,
            local_ip,
            raw_app_paths,
            mode,
            dns_via_exit,
            lan_routes,
        )?;
        Self::install(spec)
    }

    pub fn app_paths(&self) -> &[PathBuf] {
        &self.app_paths
    }

    pub fn mode(&self) -> AppRouteMode {
        self.mode
    }

    pub fn dns_via_exit(&self) -> bool {
        self.dns_via_exit
    }

    pub fn lan_routes(&self) -> &[ipnet::IpNet] {
        &self.lan_routes
    }

    pub fn app_path_strings(&self) -> Vec<String> {
        self.app_paths
            .iter()
            .map(|p| p.to_string_lossy().into_owned())
            .collect()
    }

    pub fn backend_name(&self) -> &'static str {
        match &self.backend {
            #[cfg(target_os = "linux")]
            BackendSession::Linux(_) => "Linux cgroup v2 + fwmark",
            #[cfg(not(target_os = "linux"))]
            BackendSession::Unsupported(never) => match *never {},
        }
    }

    pub fn summary_detail(&self) -> String {
        match &self.backend {
            #[cfg(target_os = "linux")]
            BackendSession::Linux(l) => {
                let mode_desc = match (self.mode, self.dns_via_exit) {
                    (AppRouteMode::LanOnly, _) => "仅房间网段走 ara0，公网直连，主机 DNS/回环已放行",
                    (AppRouteMode::StrictExit, true) => "严格出口，直连/公网 DNS(53) 经出口，回环已放行",
                    _ => "严格出口，主机 DNS/回环已放行",
                };
                format!(
                    "已启用按程序路由（{}，接口 {}，{} 个程序，cgroup {}，已附着 {} 个进程，{}，{}）",
                    self.backend_name(),
                    self.if_name,
                    self.app_paths.len(),
                    l.cgroup_path().display(),
                    l.attached_pid_count(),
                    if l.before_exec {
                        "启动前附着"
                    } else {
                        "仅定期跟踪，启动初期需重连"
                    },
                    mode_desc,
                )
            }
            #[cfg(not(target_os = "linux"))]
            BackendSession::Unsupported(never) => match *never {},
        }
    }

    #[cfg(target_os = "linux")]
    pub fn attach_pid(&self, pid: u32) -> io::Result<()> {
        match &self.backend {
            BackendSession::Linux(router) => router.attach_pid(pid),
        }
    }

    #[cfg(target_os = "linux")]
    pub fn cgroup_path(&self) -> &Path {
        match &self.backend {
            BackendSession::Linux(router) => router.cgroup_path(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs::File, net::Ipv4Addr};

    fn temp_test_dir(tag: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("ara-app-routing-test-{}-{tag}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create temp test dir");
        dir
    }

    #[test]
    fn normalize_app_paths_canonicalizes_dedups_and_rejects_invalid_inputs() {
        let dir = temp_test_dir("norm");
        let app_a = dir.join("game.exe");
        let app_b = dir.join("voice.exe");
        File::create(&app_a).unwrap();
        File::create(&app_b).unwrap();

        let a_str = app_a.to_string_lossy().into_owned();
        let b_str = app_b.to_string_lossy().into_owned();

        // Dedup preserves order and canonicalizes.
        let normalized =
            normalize_app_paths(&[a_str.clone(), b_str.clone(), a_str.clone()]).unwrap();
        assert_eq!(normalized.len(), 2);
        assert!(normalized[0].ends_with("game.exe"));
        assert!(normalized[1].ends_with("voice.exe"));

        // Reject empty / whitespace.
        assert_eq!(
            normalize_app_paths(&["".to_owned()]).unwrap_err().kind(),
            ErrorKind::InvalidInput
        );
        assert_eq!(
            normalize_app_paths(&["   ".to_owned()]).unwrap_err().kind(),
            ErrorKind::InvalidInput
        );

        // Reject NUL byte.
        assert_eq!(
            normalize_app_paths(&[format!("{a_str}\0evil")])
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidInput
        );

        // Reject relative path.
        assert_eq!(
            normalize_app_paths(&["relative/game.exe".to_owned()])
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidInput
        );

        // Reject '..' traversal even on an existing target.
        let traversal = dir.join("sub").join("..").join("game.exe");
        assert_eq!(
            normalize_app_paths(&[traversal.to_string_lossy().into_owned()])
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidInput
        );

        // Reject directory path.
        assert_eq!(
            normalize_app_paths(&[dir.to_string_lossy().into_owned()])
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidInput
        );

        // Reject non-existent file.
        let missing = dir.join("does-not-exist.exe");
        assert_eq!(
            normalize_app_paths(&[missing.to_string_lossy().into_owned()])
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidInput
        );

        // Reject over MAX_ROUTED_APPS distinct files.
        let mut many = Vec::with_capacity(MAX_ROUTED_APPS + 1);
        for i in 0..=MAX_ROUTED_APPS {
            let file = dir.join(format!("app-{i}.exe"));
            File::create(&file).unwrap();
            many.push(file.to_string_lossy().into_owned());
        }
        assert_eq!(
            normalize_app_paths(&many).unwrap_err().kind(),
            ErrorKind::InvalidInput
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn linux_plan_excludes_dns_loopback_underlay_and_builds_clean_teardown() {
        let plan = build_linux_routing_plan(
            "ara0",
            IpAddr::V4(Ipv4Addr::new(100, 64, 0, 2)),
            "ara-app-route.slice/session-42",
            AppRouteMode::StrictExit,
            false,
            &[],
        )
        .unwrap();

        assert!(!plan.ipv6);
        assert!(plan.nft_script.contains("meta nfproto ipv6 drop"));
        assert!(plan.nft_script.contains("table inet ara_app_route"));
        assert!(
            plan.nft_script
                .starts_with("create table inet ara_app_route\ntable inet ara_app_route {\n")
        );
        assert!(
            !plan
                .nft_script
                .contains("create table inet ara_app_route {")
        );
        assert!(
            plan.nft_script
                .contains("type route hook output priority mangle; policy accept;")
        );
        assert!(plan.nft_script.contains("oifname \"lo\" return"));
        assert!(plan.nft_script.contains("127.0.0.0/8"));
        assert!(plan.nft_script.contains("::1"));
        assert!(plan.nft_script.contains("udp dport 53 return"));
        assert!(plan.nft_script.contains("tcp dport 53 return"));
        assert!(plan.nft_script.contains("meta mark 0x0a4b return"));
        assert!(plan.nft_script.contains(
            "socket cgroupv2 level 2 \"ara-app-route.slice/session-42\" meta mark set 0x0a4a"
        ));
        assert!(plan.nft_script.contains(
            "oifname \"ara0\" meta mark 0x0a4a ip saddr != 100.64.0.2 snat ip to 100.64.0.2"
        ));
        assert!(
            plan.nft_script
                .contains("type nat hook postrouting priority srcnat; policy accept;")
        );
        let v6_plan = build_linux_routing_plan(
            "ara0",
            "fd00::2".parse().unwrap(),
            "ara-app-route.slice/session-43",
            AppRouteMode::StrictExit,
            false,
            &[],
        )
        .unwrap();
        assert!(v6_plan.ipv6);
        assert!(v6_plan.nft_script.contains(
            "oifname \"ara0\" meta mark 0x0a4a ip6 saddr != fd00::2 snat ip6 to fd00::2"
        ));

        // StrictExit with dns_via_exit omits port 53 returns so public DNS routes via exit.
        let dns_plan = build_linux_routing_plan(
            "ara0",
            IpAddr::V4(Ipv4Addr::new(100, 64, 0, 2)),
            "ara-app-route.slice/session-44",
            AppRouteMode::StrictExit,
            true,
            &[],
        )
        .unwrap();
        assert!(!dns_plan.nft_script.contains("udp dport 53 return"));
        assert!(!dns_plan.nft_script.contains("tcp dport 53 return"));

        // PreferExit is explicitly unsupported on Linux.
        let prefer_err = build_linux_routing_plan(
            "ara0",
            IpAddr::V4(Ipv4Addr::new(100, 64, 0, 2)),
            "ara-app-route.slice/session-45",
            AppRouteMode::PreferExit,
            false,
            &[],
        )
        .unwrap_err();
        assert_eq!(prefer_err.kind(), ErrorKind::Unsupported);

        // LanOnly marks only matching room prefixes and installs no default route or nfproto drop.
        let lan_cidr: ipnet::IpNet = "10.100.0.0/16".parse().unwrap();
        let lan_plan = build_linux_routing_plan(
            "ara0",
            IpAddr::V4(Ipv4Addr::new(10, 100, 0, 2)),
            "ara-app-route.slice/session-46",
            AppRouteMode::LanOnly,
            true,
            &[lan_cidr],
        )
        .unwrap();
        assert!(!lan_plan.nft_script.contains("meta nfproto ipv6 drop"));
        assert!(lan_plan.nft_script.contains("ip daddr 10.100.0.0/16 meta mark set 0x0a4a"));
        assert!(lan_plan.nft_script.contains("udp dport 53 return"));
        assert_eq!(
            lan_plan.setup_ip_commands[0].args,
            vec!["-4", "route", "add", "10.100.0.0/16", "dev", "ara0", "table", "42742"]
        );
        assert!(
            lan_plan.setup_ip_commands.iter().all(|c| !c.args.iter().any(|a| a == "default"))
        );
        assert!(
            build_linux_routing_plan(
                "ara0",
                IpAddr::V4(Ipv4Addr::new(10, 100, 0, 2)),
                "ara-app-route.slice/session-47",
                AppRouteMode::LanOnly,
                false,
                &[],
            )
            .is_err()
        );
        assert!(nft_output_matches_ara("table inet ara_app_route { meta mark set 0x0a4a }"));
        assert!(!nft_output_matches_ara("table inet unrelated { }"));
        assert!(ip_rule_output_matches_ara("5182:\tfrom all fwmark 0xa4a/0xffff lookup 42742"));
        assert!(ip_rule_output_matches_ara("5182:\tfrom all fwmark 0x0a4a/0xffff lookup 42742"));
        assert!(!ip_rule_output_matches_ara("5182:\tfrom all fwmark 0x1234/0xffff lookup 100"));

        // Ensure DNS returns appear BEFORE cgroup mark rule.
        let udp_pos = plan.nft_script.find("udp dport 53 return").unwrap();
        let tcp_pos = plan.nft_script.find("tcp dport 53 return").unwrap();
        let mark_pos = plan.nft_script.find("meta mark set 0x0a4a").unwrap();
        assert!(udp_pos < mark_pos && tcp_pos < mark_pos);

        // Setup commands use dedicated table 42742, never `main`.
        assert_eq!(plan.setup_ip_commands.len(), 2);
        assert_eq!(
            plan.setup_ip_commands[0].args,
            vec![
                "-4", "route", "add", "default", "dev", "ara0", "table", "42742"
            ]
        );
        assert_eq!(
            plan.setup_ip_commands[1].args,
            vec![
                "-4",
                "rule",
                "add",
                "fwmark",
                "0x0a4a/0xffff",
                "lookup",
                "42742",
                "pref",
                "5182"
            ]
        );
        assert!(
            plan.setup_ip_commands
                .iter()
                .all(|cmd| !cmd.args.iter().any(|a| a == "main"))
        );

        // Teardown removes the exact rule, removes only our default route, and deletes the nft table.
        assert_eq!(
            plan.teardown_ip_commands[0].args,
            vec![
                "-4",
                "rule",
                "del",
                "fwmark",
                "0x0a4a/0xffff",
                "lookup",
                "42742",
                "pref",
                "5182"
            ]
        );
        assert_eq!(
            plan.teardown_ip_commands[1].args,
            vec![
                "-4", "route", "del", "default", "dev", "ara0", "table", "42742"
            ]
        );
        assert_eq!(
            plan.teardown_nft_command.args,
            vec!["delete", "table", "inet", "ara_app_route"]
        );

        // Reject shell/nft injection in interface name or cgroup path.
        assert!(
            build_linux_routing_plan(
                "ara0; rm -rf /",
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                "ok",
                AppRouteMode::StrictExit,
                false,
                &[],
            )
            .is_err()
        );
        assert!(
            build_linux_routing_plan(
                "ara0",
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                "../escape",
                AppRouteMode::StrictExit,
                false,
                &[],
            )
            .is_err()
        );
        assert!(
            build_linux_routing_plan(
                "ara0",
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                "bad\"quote",
                AppRouteMode::StrictExit,
                false,
                &[],
            )
            .is_err()
        );
    }

    #[test]
    fn imp09_app_routing_os_support_matrix() {
        assert!(is_os_supported("windows"));
        assert!(is_os_supported("linux"));
        assert!(!is_os_supported("macos"));
        assert!(!is_os_supported("freebsd"));
    }

    #[test]
    fn p10_p13_restore_cgroup_walks_ancestors_and_platform_af_support() {
        let mut origins = HashMap::new();
        origins.insert(100u32, PathBuf::from("/sys/fs/cgroup/user.slice/app"));
        let mut ppids = HashMap::new();
        ppids.insert(101u32, 100u32);
        ppids.insert(102u32, 101u32);
        let fallback = PathBuf::from("/sys/fs/cgroup/fallback");

        assert_eq!(
            resolve_restore_cgroup(100, &origins, &ppids, &fallback),
            PathBuf::from("/sys/fs/cgroup/user.slice/app")
        );
        assert_eq!(
            resolve_restore_cgroup(102, &origins, &ppids, &fallback),
            PathBuf::from("/sys/fs/cgroup/user.slice/app")
        );
        assert_eq!(
            resolve_restore_cgroup(999, &origins, &ppids, &fallback),
            fallback
        );

        let win = platform_exit_address_family_support("windows");
        assert!(win.ipv4 && !win.ipv6 && !win.blocks_unrouted_family_in_strict);
        let lin = platform_exit_address_family_support("linux");
        assert!(lin.ipv4 && lin.ipv6 && lin.blocks_unrouted_family_in_strict);
    }
}

//! Windows & cross-platform desktop integration helpers:
//! - Single-instance named mutex + wake existing window on second launch
//! - Windows administrator / TUN elevation check (`TokenElevation`)
//! - One-click restart as Administrator (`ShellExecuteW("runas", ...)`)
//! - Native URL & Explorer folder opener (`ShellExecuteW("open", ...)`)
//! - Native modal alert beep (`MessageBeep`)

use std::path::{Path, PathBuf};
#[cfg(windows)]
use std::sync::atomic::{AtomicIsize, Ordering};

#[cfg(windows)]
static SINGLE_INSTANCE_HANDLE: AtomicIsize = AtomicIsize::new(0);

#[cfg(windows)]
fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Releases the single-instance mutex early (e.g. right before elevated relaunch exits).
pub fn release_single_instance_lock() {
    #[cfg(windows)]
    {
        let h = SINGLE_INSTANCE_HANDLE.swap(0, Ordering::AcqRel);
        if h != 0 {
            unsafe extern "system" {
                fn CloseHandle(h_object: isize) -> i32;
            }
            unsafe {
                let _ = CloseHandle(h);
            }
        }
    }
}

/// Holds the OS single-instance lock for the lifetime of the GUI process.
pub struct SingleInstanceGuard;

impl SingleInstanceGuard {
    /// Returns `Some(guard)` if this is the primary instance, or `None` if another instance
    /// is already running (after attempting to restore and focus the existing window).
    /// When `wait_for_previous` is true (elevated relaunch), retries up to 5s for the old
    /// instance to release the lock and exit.
    pub fn acquire(wait_for_previous: bool) -> Option<Self> {
        #[cfg(windows)]
        {
            const ERROR_ALREADY_EXISTS: u32 = 183;
            const SW_SHOW: i32 = 5;
            const SW_RESTORE: i32 = 9;
            unsafe extern "system" {
                fn CreateMutexW(
                    lp_mutex_attributes: *const std::ffi::c_void,
                    b_initial_owner: i32,
                    lp_name: *const u16,
                ) -> isize;
                fn GetLastError() -> u32;
                fn CloseHandle(h_object: isize) -> i32;
                fn FindWindowW(lp_class_name: *const u16, lp_window_name: *const u16) -> isize;
                fn ShowWindow(hwnd: isize, n_cmd_show: i32) -> i32;
                fn SetForegroundWindow(hwnd: isize) -> i32;
            }
            let sid =
                ara_client::ipc::current_user_sid_string().unwrap_or_else(|_| "unknown".to_owned());
            let name = to_wide(&format!("Local\\AraDesktopSingleInstance-{sid}"));
            let max_attempts = if wait_for_previous { 100 } else { 1 };
            for attempt in 0..max_attempts {
                unsafe {
                    let handle = CreateMutexW(std::ptr::null(), 0, name.as_ptr());
                    if handle == 0 {
                        return Some(Self);
                    }
                    if GetLastError() != ERROR_ALREADY_EXISTS {
                        SINGLE_INSTANCE_HANDLE.store(handle, Ordering::Release);
                        return Some(Self);
                    }
                    let _ = CloseHandle(handle);
                }
                if attempt + 1 < max_attempts {
                    std::thread::sleep(std::time::Duration::from_millis(50));
                }
            }
            if !wait_for_previous {
                unsafe {
                    let title = to_wide("Ara");
                    let hwnd = FindWindowW(std::ptr::null(), title.as_ptr());
                    if hwnd != 0 {
                        let _ = ShowWindow(hwnd, SW_SHOW);
                        let _ = ShowWindow(hwnd, SW_RESTORE);
                        let _ = SetForegroundWindow(hwnd);
                    }
                }
            }
            None
        }
        #[cfg(not(windows))]
        {
            let _ = wait_for_previous;
            Some(Self)
        }
    }
}

impl Drop for SingleInstanceGuard {
    fn drop(&mut self) {
        release_single_instance_lock();
    }
}

/// Checks whether the current process has elevated administrator privileges (required for Windows TUN).
pub fn is_process_elevated() -> bool {
    #[cfg(windows)]
    {
        const TOKEN_QUERY: u32 = 0x0008;
        const TOKEN_ELEVATION_CLASS: u32 = 20;
        unsafe extern "system" {
            fn GetCurrentProcess() -> isize;
            fn OpenProcessToken(
                process_handle: isize,
                desired_access: u32,
                token_handle: *mut isize,
            ) -> i32;
            fn GetTokenInformation(
                token_handle: isize,
                token_information_class: u32,
                token_information: *mut std::ffi::c_void,
                token_information_length: u32,
                return_length: *mut u32,
            ) -> i32;
            fn CloseHandle(h_object: isize) -> i32;
        }
        unsafe {
            let mut token: isize = 0;
            if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 || token == 0 {
                return false;
            }
            let mut elevated: u32 = 0;
            let mut ret_len: u32 = 0;
            let ok = GetTokenInformation(
                token,
                TOKEN_ELEVATION_CLASS,
                (&mut elevated as *mut u32).cast(),
                std::mem::size_of::<u32>() as u32,
                &mut ret_len,
            );
            let _ = CloseHandle(token);
            ok != 0 && elevated != 0
        }
    }
    #[cfg(target_os = "linux")]
    {
        let Ok(status) = std::fs::read_to_string("/proc/self/status") else {
            return false;
        };
        let is_root = status
            .lines()
            .find_map(|l| l.strip_prefix("Uid:"))
            .and_then(|rest| rest.split_whitespace().nth(1))
            .and_then(|euid| euid.parse::<u32>().ok())
            == Some(0);
        if is_root {
            return true;
        }
        status
            .lines()
            .find_map(|l| l.strip_prefix("CapEff:"))
            .and_then(|hex| u64::from_str_radix(hex.trim(), 16).ok())
            .is_some_and(|caps| (caps & (1u64 << 12)) != 0)
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        false
    }
}

/// Re-launches the current executable with UAC elevation (`runas`) on Windows.
/// Releases the single-instance lock immediately upon UAC approval and passes `--wait-relaunch`
/// so the elevated instance cleanly takes over without colliding with the exiting process.
#[cfg(windows)]
fn quote_win_arg(arg: &str) -> String {
    if !arg.is_empty() && !arg.bytes().any(|b| matches!(b, b' ' | b'\t' | b'"')) {
        return arg.to_owned();
    }
    let mut out = String::with_capacity(arg.len() + 2);
    out.push('"');
    let mut backslashes = 0usize;
    for ch in arg.chars() {
        if ch == '\\' {
            backslashes += 1;
        } else if ch == '"' {
            for _ in 0..backslashes * 2 + 1 {
                out.push('\\');
            }
            out.push('"');
            backslashes = 0;
        } else {
            for _ in 0..backslashes {
                out.push('\\');
            }
            backslashes = 0;
            out.push(ch);
        }
    }
    for _ in 0..backslashes * 2 {
        out.push('\\');
    }
    out.push('"');
    out
}

#[cfg(windows)]
fn relaunch_params(args: impl Iterator<Item = String>) -> String {
    args.filter(|a| a != "--wait-relaunch")
        .map(|a| quote_win_arg(&a))
        .chain(std::iter::once("--wait-relaunch".into()))
        .collect::<Vec<_>>()
        .join(" ")
}

#[cfg(all(windows, test))]
#[test]
fn relaunch_preserves_live_mode() {
    use clap::Parser;
    let args = [
        "--connect-live",
        "--daemon-pid",
        "23",
        "--pipe-name",
        r"\\.\pipe\ara",
    ];
    let cli = crate::Cli::try_parse_from(
        std::iter::once("ara-desktop")
            .chain(args)
            .chain(["--wait-relaunch"]),
    )
    .unwrap();
    assert!(cli.connect_live && cli.wait_relaunch);
    assert!(relaunch_params(args.into_iter().map(String::from)).contains("--connect-live"));
}

#[cfg(windows)]
pub fn restart_as_admin() -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|e| format!("无法获取当前程序路径：{e}"))?;
    let params = relaunch_params(std::env::args().skip(1));
    let verb = to_wide("runas");
    let file = to_wide(&exe.to_string_lossy());
    let params_w = to_wide(&params);
    let dir_w = exe.parent().map(|p| to_wide(&p.to_string_lossy()));

    unsafe extern "system" {
        fn ShellExecuteW(
            hwnd: isize,
            lp_operation: *const u16,
            lp_file: *const u16,
            lp_parameters: *const u16,
            lp_directory: *const u16,
            n_show_cmd: i32,
        ) -> isize;
    }
    let ret = unsafe {
        ShellExecuteW(
            0,
            verb.as_ptr(),
            file.as_ptr(),
            params_w.as_ptr(),
            dir_w.as_ref().map_or(std::ptr::null(), |d| d.as_ptr()),
            1,
        )
    };
    if ret > 32 {
        release_single_instance_lock();
        Ok(())
    } else {
        Err("未能启动管理员提权（可能已取消 UAC 提示）".to_owned())
    }
}

/// Opens an external HTTPS URL using the OS default browser.
pub fn open_external_url(url: &str) {
    let trimmed = url.trim();
    if !trimmed.starts_with("https://")
        || trimmed.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return;
    }
    #[cfg(windows)]
    {
        let verb = to_wide("open");
        let target = to_wide(trimmed);
        unsafe extern "system" {
            fn ShellExecuteW(
                hwnd: isize,
                lp_operation: *const u16,
                lp_file: *const u16,
                lp_parameters: *const u16,
                lp_directory: *const u16,
                n_show_cmd: i32,
            ) -> isize;
        }
        unsafe {
            let _ = ShellExecuteW(
                0,
                verb.as_ptr(),
                target.as_ptr(),
                std::ptr::null(),
                std::ptr::null(),
                1,
            );
        }
    }
    #[cfg(not(windows))]
    {
        let _ = std::process::Command::new("xdg-open").arg(trimmed).spawn();
    }
}

/// Opens a local directory (or the parent folder of a file) in Windows Explorer / OS file manager.
pub fn open_folder_in_explorer(path: &Path) {
    let target = if path.is_file() {
        path.parent().unwrap_or(path)
    } else {
        path
    };
    #[cfg(windows)]
    {
        let verb = to_wide("open");
        let dir = to_wide(&target.to_string_lossy());
        unsafe extern "system" {
            fn ShellExecuteW(
                hwnd: isize,
                lp_operation: *const u16,
                lp_file: *const u16,
                lp_parameters: *const u16,
                lp_directory: *const u16,
                n_show_cmd: i32,
            ) -> isize;
        }
        unsafe {
            let _ = ShellExecuteW(
                0,
                verb.as_ptr(),
                dir.as_ptr(),
                std::ptr::null(),
                std::ptr::null(),
                1,
            );
        }
    }
    #[cfg(not(windows))]
    {
        let _ = std::process::Command::new("xdg-open").arg(target).spawn();
    }
}

/// Plays the native Windows exclamation chime when clicking outside a blocking modal.
pub fn play_windows_alert_beep() {
    #[cfg(windows)]
    {
        const MB_ICONEXCLAMATION: u32 = 0x0000_0030;
        unsafe extern "system" {
            fn MessageBeep(u_type: u32) -> i32;
        }
        unsafe {
            let _ = MessageBeep(MB_ICONEXCLAMATION);
        }
    }
}

/// Returns the user's default Downloads folder path.
pub fn default_downloads_dir() -> PathBuf {
    #[cfg(windows)]
    if let Ok(profile) = std::env::var("USERPROFILE") {
        let p = PathBuf::from(profile).join("Downloads");
        if p.exists() {
            return p;
        }
    }
    #[cfg(not(windows))]
    if let Ok(home) = std::env::var("HOME") {
        let p = PathBuf::from(home).join("Downloads");
        if p.exists() {
            return p;
        }
    }
    std::env::temp_dir()
}

#[cfg(any(target_os = "linux", windows))]
pub fn play_offer_alert(volume: u8, count: usize) {
    if volume == 0 {
        return;
    }
    std::thread::spawn(move || {
        for _ in 0..count {
            play_one_offer(volume);
        }
    });
}

#[cfg(any(target_os = "linux", windows))]
fn play_one_offer(volume: u8) {
    let samples: Vec<u8> = (0..1600)
        .map(|i| {
            let envelope = (1.0 - i as f32 / 1600.0) * volume.min(100) as f32;
            (128.0 + envelope * (i as f32 * 0.58).sin()) as u8
        })
        .collect();
    #[cfg(windows)]
    {
        #[link(name = "winmm")]
        unsafe extern "system" {
            fn PlaySoundW(sound: *const u16, module: usize, flags: u32) -> i32;
        }
        let mut wav=b"RIFF\x64\x06\x00\x00WAVEfmt \x10\x00\x00\x00\x01\x00\x01\x00\x40\x1f\x00\x00\x40\x1f\x00\x00\x01\x00\x08\x00data\x40\x06\x00\x00".to_vec();
        wav.extend(samples);
        // Synchronous SND_MEMORY keeps the private buffer alive until playback finishes.
        unsafe {
            PlaySoundW(wav.as_ptr().cast(), 0, 0x0004 | 0x0002);
        }
    }
    #[cfg(target_os = "linux")]
    {
        use std::{
            io::Write,
            process::{Command, Stdio},
        };
        if let Ok(mut child) = Command::new("paplay")
            .args(["--raw", "--format=u8", "--rate=8000", "--channels=1"])
            .stdin(Stdio::piped())
            .spawn()
        {
            if let Some(mut stdin) = child.stdin.take() {
                let _ = stdin.write_all(&samples);
            }
            let _ = child.wait();
        }
    }
}

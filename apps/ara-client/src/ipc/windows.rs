//! Read-only Windows Named Pipe client and server for Contract 7 GetSnapshot.
//! Enforces PIPE_REJECT_REMOTE_CLIENTS, a protected current-user-only DACL,
//! SECURITY_IDENTIFICATION QoS, and kernel PID + Token SID verification.
use super::IdleSnapshotState;
use ara_proto::{
    ErrorCode, VERSION,
    ipc::{Body, Command, Envelope, MAX_REQUEST_LEN, MAX_RESPONSE_LEN, Request, Snapshot},
};
use prost::Message;
use std::{
    ffi::c_void,
    io,
    os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle, RawHandle},
    ptr,
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::windows::named_pipe::{ClientOptions, NamedPipeClient, NamedPipeServer, ServerOptions},
    time::{sleep, timeout},
};
use windows_sys::Win32::{
    Foundation::{FILETIME, INVALID_HANDLE_VALUE},
    System::{
        Diagnostics::ToolHelp::{
            CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW,
            TH32CS_SNAPPROCESS,
        },
        Threading::GetProcessTimes,
    },
};

const TIMEOUT: Duration = Duration::from_secs(3);
const PIPE_PREFIX: &str = r"\\.\pipe\ara-";

const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
const SYNCHRONIZE: u32 = 0x0010_0000;
const TOKEN_QUERY: u32 = 0x0008;
const TOKEN_USER_CLASS: u32 = 1;
const TOKEN_INTEGRITY_LEVEL_CLASS: u32 = 25;
const TOKEN_APPCONTAINER_SID_CLASS: u32 = 31;
const ERROR_INSUFFICIENT_BUFFER: i32 = 122;
const ERROR_PIPE_BUSY: i32 = 231;
const WAIT_TIMEOUT: u32 = 0x0000_0102;
const INFINITE: u32 = 0xFFFF_FFFF;
const SDDL_REVISION_1: u32 = 1;
const SECURITY_SQOS_PRESENT: u32 = 0x0010_0000;
const SECURITY_IDENTIFICATION: u32 = 0x0001_0000;
const BCRYPT_USE_SYSTEM_PREFERRED_RNG: u32 = 0x0000_0002;

#[repr(C)]
struct SidAndAttributes {
    sid: *mut c_void,
    attributes: u32,
}

#[repr(C)]
struct TokenUser {
    user: SidAndAttributes,
}

#[repr(C)]
struct SecurityAttributes {
    length: u32,
    security_descriptor: *mut c_void,
    inherit_handle: i32,
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetCurrentProcess() -> RawHandle;
    fn OpenProcess(desired_access: u32, inherit_handle: i32, process_id: u32) -> RawHandle;
    fn WaitForSingleObject(handle: RawHandle, milliseconds: u32) -> u32;
    fn GetNamedPipeClientProcessId(pipe: RawHandle, client_process_id: *mut u32) -> i32;
    fn GetNamedPipeServerProcessId(pipe: RawHandle, server_process_id: *mut u32) -> i32;
    fn LocalFree(mem: *mut c_void) -> *mut c_void;
}

#[link(name = "advapi32")]
unsafe extern "system" {
    fn OpenProcessToken(
        process_handle: RawHandle,
        desired_access: u32,
        token_handle: *mut RawHandle,
    ) -> i32;
    fn GetTokenInformation(
        token_handle: RawHandle,
        token_information_class: u32,
        token_information: *mut c_void,
        token_information_length: u32,
        return_length: *mut u32,
    ) -> i32;
    fn EqualSid(sid1: *const c_void, sid2: *const c_void) -> i32;
    fn ConvertSidToStringSidW(sid: *const c_void, string_sid: *mut *mut u16) -> i32;
    fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
        string_security_descriptor: *const u16,
        string_sd_revision: u32,
        security_descriptor: *mut *mut c_void,
        security_descriptor_size: *mut u32,
    ) -> i32;
    fn GetSecurityDescriptorDacl(
        security_descriptor: *const c_void,
        dacl_present: *mut i32,
        dacl: *mut *mut c_void,
        dacl_defaulted: *mut i32,
    ) -> i32;
    fn SetNamedSecurityInfoW(
        object_name: *const u16,
        object_type: u32,
        security_info: u32,
        sid_owner: *const c_void,
        sid_group: *const c_void,
        dacl: *const c_void,
        sacl: *const c_void,
    ) -> u32;
}

/// Apply a protected current-user-only DACL to a state directory or private file on Windows.
pub(crate) fn apply_owner_only_dacl(path: &std::path::Path, is_dir: bool) -> Result<(), ErrorCode> {
    use std::os::windows::ffi::OsStrExt;
    const SE_FILE_OBJECT: u32 = 1;
    const DACL_SECURITY_INFORMATION: u32 = 0x0000_0004;
    const PROTECTED_DACL_SECURITY_INFORMATION: u32 = 0x8000_0000;

    let sid = current_user_sid_string().map_err(|_| ErrorCode::Forbidden)?;
    let sddl = if is_dir {
        format!("D:P(A;OICI;GA;;;{sid})")
    } else {
        format!("D:P(A;;GA;;;{sid})")
    };
    let mut sddl_wide: Vec<u16> = sddl.encode_utf16().collect();
    sddl_wide.push(0);
    let mut sd: *mut c_void = ptr::null_mut();
    // SAFETY: sddl_wide is NUL-terminated UTF-16; sd is freed by LocalAllocGuard.
    if unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl_wide.as_ptr(),
            SDDL_REVISION_1,
            &mut sd,
            ptr::null_mut(),
        )
    } == 0
        || sd.is_null()
    {
        return Err(ErrorCode::Forbidden);
    }
    let _sd_guard = LocalAllocGuard(sd);
    let mut dacl_present = 0i32;
    let mut dacl: *mut c_void = ptr::null_mut();
    let mut dacl_defaulted = 0i32;
    // SAFETY: sd is a valid self-relative security descriptor owned by _sd_guard.
    if unsafe { GetSecurityDescriptorDacl(sd, &mut dacl_present, &mut dacl, &mut dacl_defaulted) }
        == 0
        || dacl_present == 0
    {
        return Err(ErrorCode::Forbidden);
    }
    let mut path_wide: Vec<u16> = path.as_os_str().encode_wide().collect();
    path_wide.push(0);
    // SAFETY: path_wide is NUL-terminated UTF-16; dacl remains valid for the call duration.
    let rc = unsafe {
        SetNamedSecurityInfoW(
            path_wide.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            ptr::null(),
            ptr::null(),
            dacl.cast_const(),
            ptr::null(),
        )
    };
    if rc != 0 {
        return Err(ErrorCode::Forbidden);
    }
    Ok(())
}

#[link(name = "bcrypt")]
unsafe extern "system" {
    fn BCryptGenRandom(algorithm: *mut c_void, buffer: *mut u8, buffer_len: u32, flags: u32)
    -> i32;
}

struct LocalAllocGuard(*mut c_void);

impl Drop for LocalAllocGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: pointer was allocated by Win32 LocalAlloc (Convert* APIs).
            unsafe {
                LocalFree(self.0);
            }
        }
    }
}

struct UserSidBuffer {
    // Word-aligned storage so casting to TokenUser is always properly aligned.
    storage: Vec<usize>,
}

impl UserSidBuffer {
    fn sid_ptr(&self) -> *const c_void {
        // SAFETY: storage was populated by GetTokenInformation(TokenUser).
        let token_user = unsafe { &*(self.storage.as_ptr().cast::<TokenUser>()) };
        token_user.user.sid.cast_const()
    }

    fn equals(&self, other: &Self) -> bool {
        // SAFETY: both pointers reference valid SIDs owned by live UserSidBuffers.
        unsafe { EqualSid(self.sid_ptr(), other.sid_ptr()) != 0 }
    }

    fn to_sddl_string(&self) -> io::Result<String> {
        let mut wide_ptr: *mut u16 = ptr::null_mut();
        // SAFETY: sid_ptr is valid; wide_ptr receives a LocalAlloc UTF-16 NUL-terminated string.
        if unsafe { ConvertSidToStringSidW(self.sid_ptr(), &mut wide_ptr) } == 0
            || wide_ptr.is_null()
        {
            return Err(io::Error::last_os_error());
        }
        let _guard = LocalAllocGuard(wide_ptr.cast());
        let mut len = 0usize;
        // SAFETY: ConvertSidToStringSidW guarantees NUL termination.
        while unsafe { *wide_ptr.add(len) } != 0 {
            len += 1;
        }
        let slice = unsafe { std::slice::from_raw_parts(wide_ptr, len) };
        String::from_utf16(slice).map_err(|_| invalid("non-UTF16 Windows user SID"))
    }
}

fn deny(reason: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, reason)
}

fn invalid(reason: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, reason)
}

fn validate_pipe_name(pipe_name: &str) -> io::Result<()> {
    if !pipe_name.starts_with(PIPE_PREFIX)
        || pipe_name.len() <= PIPE_PREFIX.len()
        || pipe_name[PIPE_PREFIX.len()..]
            .bytes()
            .any(|b| !matches!(b, b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'-' | b'_'))
    {
        return Err(deny("untrusted Ara Windows named pipe path"));
    }
    Ok(())
}

fn process_user_sid(process: RawHandle) -> io::Result<UserSidBuffer> {
    let mut raw_token: RawHandle = ptr::null_mut();
    // SAFETY: process is a valid handle with PROCESS_QUERY_LIMITED_INFORMATION.
    if unsafe { OpenProcessToken(process, TOKEN_QUERY, &mut raw_token) } == 0 || raw_token.is_null()
    {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: OpenProcessToken returned a fresh owned handle.
    let token = unsafe { OwnedHandle::from_raw_handle(raw_token) };

    let mut needed = 0u32;
    // SAFETY: probing required buffer size with null buffer and zero length.
    let ok = unsafe {
        GetTokenInformation(
            token.as_raw_handle(),
            TOKEN_USER_CLASS,
            ptr::null_mut(),
            0,
            &mut needed,
        )
    };
    if ok != 0 || needed < std::mem::size_of::<TokenUser>() as u32 {
        return Err(invalid("unexpected TokenUser buffer size"));
    }
    let err = io::Error::last_os_error();
    if err.raw_os_error() != Some(ERROR_INSUFFICIENT_BUFFER) {
        return Err(err);
    }

    let words = (needed as usize).div_ceil(std::mem::size_of::<usize>());
    let mut storage = vec![0usize; words];
    let byte_len = (words * std::mem::size_of::<usize>()) as u32;
    let mut actual = 0u32;
    // SAFETY: storage is aligned for TokenUser and has at least `needed` bytes.
    if unsafe {
        GetTokenInformation(
            token.as_raw_handle(),
            TOKEN_USER_CLASS,
            storage.as_mut_ptr().cast(),
            byte_len,
            &mut actual,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    let buf = UserSidBuffer { storage };
    if buf.sid_ptr().is_null() {
        return Err(invalid("missing Windows user SID in process token"));
    }
    Ok(buf)
}

pub fn current_user_sid_string() -> io::Result<String> {
    current_user_sid()?.to_sddl_string()
}

fn current_user_sid() -> io::Result<UserSidBuffer> {
    // SAFETY: GetCurrentProcess returns the current process pseudo-handle.
    process_user_sid(unsafe { GetCurrentProcess() })
}

fn current_integrity_sid_string() -> io::Result<String> {
    let mut raw_token: RawHandle = ptr::null_mut();
    // SAFETY: GetCurrentProcess returns the current process pseudo-handle.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut raw_token) } == 0
        || raw_token.is_null()
    {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: OpenProcessToken returned a fresh owned handle.
    let token = unsafe { OwnedHandle::from_raw_handle(raw_token) };

    let mut needed = 0u32;
    let ok = unsafe {
        GetTokenInformation(
            token.as_raw_handle(),
            TOKEN_INTEGRITY_LEVEL_CLASS,
            ptr::null_mut(),
            0,
            &mut needed,
        )
    };
    if ok != 0 || needed < std::mem::size_of::<TokenUser>() as u32 {
        return Err(invalid("unexpected TokenIntegrityLevel buffer size"));
    }
    let err = io::Error::last_os_error();
    if err.raw_os_error() != Some(ERROR_INSUFFICIENT_BUFFER) {
        return Err(err);
    }

    let words = (needed as usize).div_ceil(std::mem::size_of::<usize>());
    let mut storage = vec![0usize; words];
    let byte_len = (words * std::mem::size_of::<usize>()) as u32;
    let mut actual = 0u32;
    // TOKEN_MANDATORY_LABEL has the exact same layout as TokenUser (one SID_AND_ATTRIBUTES).
    if unsafe {
        GetTokenInformation(
            token.as_raw_handle(),
            TOKEN_INTEGRITY_LEVEL_CLASS,
            storage.as_mut_ptr().cast(),
            byte_len,
            &mut actual,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    let buf = UserSidBuffer { storage };
    if buf.sid_ptr().is_null() {
        return Err(invalid("missing Windows integrity level SID"));
    }
    buf.to_sddl_string()
}

fn current_appcontainer_sid_string() -> io::Result<Option<String>> {
    let mut raw_token: RawHandle = ptr::null_mut();
    // SAFETY: GetCurrentProcess returns the current process pseudo-handle.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut raw_token) } == 0
        || raw_token.is_null()
    {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: OpenProcessToken returned a fresh owned handle.
    let token = unsafe { OwnedHandle::from_raw_handle(raw_token) };

    let mut needed = 0u32;
    let ok = unsafe {
        GetTokenInformation(
            token.as_raw_handle(),
            TOKEN_APPCONTAINER_SID_CLASS,
            ptr::null_mut(),
            0,
            &mut needed,
        )
    };
    if ok != 0 || needed < std::mem::size_of::<*mut c_void>() as u32 {
        return Ok(None);
    }
    let err = io::Error::last_os_error();
    if err.raw_os_error() != Some(ERROR_INSUFFICIENT_BUFFER) {
        return Err(err);
    }

    let words = (needed as usize).div_ceil(std::mem::size_of::<usize>());
    let mut storage = vec![0usize; words];
    let byte_len = (words * std::mem::size_of::<usize>()) as u32;
    let mut actual = 0u32;
    // TOKEN_APPCONTAINER_INFORMATION is a single PSID field at offset 0.
    if unsafe {
        GetTokenInformation(
            token.as_raw_handle(),
            TOKEN_APPCONTAINER_SID_CLASS,
            storage.as_mut_ptr().cast(),
            byte_len,
            &mut actual,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    let sid_ptr = unsafe { *(storage.as_ptr().cast::<*const c_void>()) };
    if sid_ptr.is_null() {
        return Ok(None);
    }
    let mut wide_ptr: *mut u16 = ptr::null_mut();
    if unsafe { ConvertSidToStringSidW(sid_ptr, &mut wide_ptr) } == 0 || wide_ptr.is_null() {
        return Err(io::Error::last_os_error());
    }
    let _guard = LocalAllocGuard(wide_ptr.cast());
    let mut len = 0usize;
    while unsafe { *wide_ptr.add(len) } != 0 {
        len += 1;
    }
    let slice = unsafe { std::slice::from_raw_parts(wide_ptr, len) };
    let sid = String::from_utf16(slice).map_err(|_| invalid("non-UTF16 AppContainer SID"))?;
    Ok(Some(sid))
}

fn open_pinned_process(pid: u32) -> io::Result<OwnedHandle> {
    if pid == 0 {
        return Err(deny("a positive trusted Windows PID is required"));
    }
    // SAFETY: OpenProcess returns a fresh owned handle or null on failure.
    let raw = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, 0, pid) };
    if raw.is_null() {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { OwnedHandle::from_raw_handle(raw) })
}

fn require_live(process: &OwnedHandle) -> io::Result<()> {
    // SAFETY: process is an owned handle opened with SYNCHRONIZE.
    match unsafe { WaitForSingleObject(process.as_raw_handle(), 0) } {
        WAIT_TIMEOUT => Ok(()),
        0 => Err(deny("trusted process is no longer live")),
        _ => Err(io::Error::last_os_error()),
    }
}

fn require_same_user_process(
    process: &OwnedHandle,
    expected_sid: &UserSidBuffer,
) -> io::Result<()> {
    require_live(process)?;
    let peer_sid = process_user_sid(process.as_raw_handle())?;
    if !peer_sid.equals(expected_sid) {
        return Err(deny("peer process token SID does not match current user"));
    }
    Ok(())
}

/// Returns the per-user local Windows Named Pipe path bound to the caller's token SID.
pub fn pipe_name_for_current_user() -> io::Result<String> {
    let sid = current_user_sid()?.to_sddl_string()?;
    let path = format!(r"\\.\pipe\ara-control-{sid}");
    validate_pipe_name(&path)?;
    Ok(path)
}

fn request_id() -> io::Result<u64> {
    let mut bytes = [0u8; 8];
    // SAFETY: buffer is writable for bytes.len(); system-preferred RNG needs no handle.
    let status = unsafe {
        BCryptGenRandom(
            ptr::null_mut(),
            bytes.as_mut_ptr(),
            bytes.len() as u32,
            BCRYPT_USE_SYSTEM_PREFERRED_RNG,
        )
    };
    if status != 0 {
        return Err(io::Error::other(format!(
            "BCryptGenRandom failed with NTSTATUS 0x{:08x}",
            status as u32
        )));
    }
    Ok(u64::from_ne_bytes(bytes).max(1))
}

/// When the daemon runs elevated (High/System integrity) so it can manage Wintun, lower the
/// pipe's mandatory label to Medium so normal-integrity CLI/GUI processes of the **same user SID**
/// can connect while keeping the strict protected user-only DACL intact.
fn pipe_integrity_sid_for_current_process(current_sid: &str) -> &str {
    match current_sid {
        "S-1-16-12288" | "S-1-16-16384" => "S-1-16-8192",
        other => other,
    }
}

fn create_user_only_pipe_instance(
    pipe_name: &str,
    user_sid: &str,
    appcontainer_sid: Option<&str>,
    integrity_sid: &str,
    first: bool,
) -> io::Result<NamedPipeServer> {
    validate_pipe_name(pipe_name)?;
    let effective_ml = pipe_integrity_sid_for_current_process(integrity_sid);
    // Protected DACL: inherit nothing, grant GENERIC_ALL exclusively to the current user SID
    // (plus the server's own AppContainer package SID when running inside an AppContainer).
    // Mandatory Label stays Medium for elevated same-user daemons so normal CLI/GUI can connect.
    let sddl = match appcontainer_sid {
        Some(pkg_sid) => {
            format!("D:P(A;;GA;;;{user_sid})(A;;GA;;;{pkg_sid})S:(ML;;NW;;;{effective_ml})")
        }
        None => format!("D:P(A;;GA;;;{user_sid})S:(ML;;NW;;;{effective_ml})"),
    };
    let mut sddl_wide: Vec<u16> = sddl.encode_utf16().collect();
    sddl_wide.push(0);

    let mut sd: *mut c_void = ptr::null_mut();
    // SAFETY: sddl_wide is NUL-terminated UTF-16; sd receives a LocalAlloc descriptor.
    if unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl_wide.as_ptr(),
            SDDL_REVISION_1,
            &mut sd,
            ptr::null_mut(),
        )
    } == 0
        || sd.is_null()
    {
        return Err(io::Error::last_os_error());
    }
    let _sd_guard = LocalAllocGuard(sd);

    let mut sa = SecurityAttributes {
        length: std::mem::size_of::<SecurityAttributes>() as u32,
        security_descriptor: sd,
        inherit_handle: 0,
    };

    let mut opts = ServerOptions::new();
    opts.first_pipe_instance(first)
        .reject_remote_clients(true)
        .in_buffer_size((MAX_REQUEST_LEN + 4) as u32)
        .out_buffer_size((MAX_RESPONSE_LEN + 4) as u32);

    // SAFETY: sa points to a valid SecurityAttributes and live SECURITY_DESCRIPTOR for the call.
    unsafe {
        opts.create_with_security_attributes_raw(
            pipe_name,
            (&mut sa as *mut SecurityAttributes).cast(),
        )
    }
}

fn verify_server_pid(pipe: &NamedPipeClient, expected_pid: u32) -> io::Result<()> {
    let mut server_pid = 0u32;
    // SAFETY: pipe is a valid connected NamedPipeClient handle.
    if unsafe { GetNamedPipeServerProcessId(pipe.as_raw_handle(), &mut server_pid) } == 0 {
        return Err(io::Error::last_os_error());
    }
    if server_pid != expected_pid {
        return Err(deny(
            "Ara named pipe server PID does not match the trusted daemon",
        ));
    }
    Ok(())
}

fn verify_client_peer(
    pipe: &NamedPipeServer,
    expected_sid: &UserSidBuffer,
    allowed_client: Option<(u32, &OwnedHandle)>,
) -> io::Result<u32> {
    let mut client_pid = 0u32;
    // SAFETY: pipe is a valid connected NamedPipeServer handle.
    if unsafe { GetNamedPipeClientProcessId(pipe.as_raw_handle(), &mut client_pid) } == 0 {
        return Err(io::Error::last_os_error());
    }
    if client_pid == 0 {
        return Err(deny("named pipe client PID is missing"));
    }
    if let Some((expected_pid, pinned_client)) = allowed_client {
        if client_pid != expected_pid {
            return Err(deny("named pipe client PID is not authorized"));
        }
        require_same_user_process(pinned_client, expected_sid)?;
        return Ok(client_pid);
    }
    let client_proc = open_pinned_process(client_pid)?;
    require_same_user_process(&client_proc, expected_sid)?;
    Ok(client_pid)
}

/// A lifetime-pinned same-user Windows daemon. The expected PID must come from a
/// trusted launcher, not from the pipe or a user-writable file.
pub struct SnapshotClient {
    expected_pid: u32,
    pipe_name: String,
    user_sid: UserSidBuffer,
    daemon: OwnedHandle,
}

impl SnapshotClient {
    /// Pin the target daemon process on the standard per-user Windows named pipe.
    pub fn pin(expected_pid: u32) -> io::Result<Self> {
        let pipe_name = pipe_name_for_current_user()?;
        Self::pin_on_pipe(expected_pid, pipe_name)
    }

    /// Pin the target daemon process on an explicit validated `\\.\pipe\ara-*` path.
    pub fn pin_on_pipe(expected_pid: u32, pipe_name: String) -> io::Result<Self> {
        validate_pipe_name(&pipe_name)?;
        let user_sid = current_user_sid()?;
        let daemon = open_pinned_process(expected_pid)?;
        require_same_user_process(&daemon, &user_sid)?;
        Ok(Self {
            expected_pid,
            pipe_name,
            user_sid,
            daemon,
        })
    }

    pub async fn snapshot(&self) -> io::Result<Snapshot> {
        timeout(TIMEOUT, query(self))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "Ara snapshot deadline elapsed"))?
    }
}

/// One-shot CLI helper. Long-lived callers keep a SnapshotClient from startup.
pub async fn get_snapshot(expected_pid: u32) -> io::Result<Snapshot> {
    SnapshotClient::pin(expected_pid)?.snapshot().await
}

fn parent_pid() -> io::Result<u32> {
    // SAFETY: process snapshots ignore the PID argument and return an owned handle.
    let raw = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if raw == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    let snapshot = unsafe { OwnedHandle::from_raw_handle(raw) };
    let mut entry = PROCESSENTRY32W {
        dwSize: size_of::<PROCESSENTRY32W>() as u32,
        ..Default::default()
    };
    // SAFETY: the snapshot stays open and entry has the required size and layout.
    let mut found = unsafe { Process32FirstW(snapshot.as_raw_handle(), &mut entry) };
    while found != 0 {
        if entry.th32ProcessID == std::process::id() {
            return Ok(entry.th32ParentProcessID);
        }
        found = unsafe { Process32NextW(snapshot.as_raw_handle(), &mut entry) };
    }
    Err(io::Error::last_os_error())
}

fn creation_time(process: RawHandle) -> io::Result<u64> {
    let [mut created, mut exited, mut kernel, mut user] = [FILETIME::default(); 4];
    // SAFETY: callers hold a queryable process handle and all four outputs are distinct.
    if unsafe { GetProcessTimes(process, &mut created, &mut exited, &mut kernel, &mut user) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok((u64::from(created.dwHighDateTime) << 32) | u64::from(created.dwLowDateTime))
}

/// Pin a live same-user Windows process and resolve once it exits.
pub fn watch_process_exit(pid: u32) -> io::Result<tokio::sync::oneshot::Receiver<()>> {
    let handle = open_pinned_process(pid)?;
    require_same_user_process(&handle, &current_user_sid()?)?;
    watch_handle(handle)
}

/// Same-session, per-instance installer IPC. Never attach to a pre-created event.
pub fn on_installer_exit(exit: impl FnOnce() + Send + 'static) -> io::Result<()> {
    use windows_sys::Win32::{
        Foundation::{ERROR_ALREADY_EXISTS, GetLastError},
        System::Threading::CreateEventW,
    };
    let name: Vec<_> = format!("Local\\Ara.Stop.{}\0", std::process::id())
        .encode_utf16()
        .collect();
    // SAFETY: the terminated name is live across the call. The default DACL comes from our token.
    let raw = unsafe { CreateEventW(ptr::null(), 1, 0, name.as_ptr()) };
    if raw.is_null() {
        return Err(io::Error::last_os_error());
    }
    let exists = unsafe { GetLastError() } == ERROR_ALREADY_EXISTS;
    // SAFETY: successful CreateEventW returned a new owned handle even if the object existed.
    let handle = unsafe { OwnedHandle::from_raw_handle(raw) };
    if exists {
        return Err(io::ErrorKind::AlreadyExists.into());
    }
    std::thread::Builder::new()
        .name("ara-installer-exit".into())
        .spawn(move || {
            // SAFETY: this thread retains the event handle until the wait completes.
            if unsafe { WaitForSingleObject(handle.as_raw_handle(), INFINITE) } == 0 {
                exit();
            }
        })?;
    Ok(())
}

/// Signal a same-user daemon (via its per-instance `Local\Ara.Stop.<pid>` event) to exit cleanly.
pub fn signal_daemon_stop(pid: u32) -> io::Result<()> {
    use windows_sys::Win32::System::Threading::{EVENT_MODIFY_STATE, OpenEventW, SetEvent};
    if pid == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid daemon PID",
        ));
    }
    let name: Vec<_> = format!("Local\\Ara.Stop.{pid}\0").encode_utf16().collect();
    // SAFETY: `name` is NUL-terminated and live across the call; returned handle is owned.
    let raw = unsafe { OpenEventW(EVENT_MODIFY_STATE, 0, name.as_ptr()) };
    if raw.is_null() {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: successful OpenEventW returned an owned handle valid for SetEvent.
    let handle = unsafe { OwnedHandle::from_raw_handle(raw) };
    // SAFETY: `handle` stays open across the synchronous SetEvent call.
    if unsafe { SetEvent(handle.as_raw_handle()) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[test]
fn installer_event_targets_only_this_instance() {
    assert!(signal_daemon_stop(0).is_err());
    let (tx, rx) = std::sync::mpsc::channel();
    on_installer_exit(move || tx.send(()).unwrap()).unwrap();
    assert!(on_installer_exit(|| {}).is_err());
    signal_daemon_stop(std::process::id()).unwrap();
    rx.recv_timeout(Duration::from_secs(3)).unwrap();
}

fn watch_handle(handle: OwnedHandle) -> io::Result<tokio::sync::oneshot::Receiver<()>> {
    let (tx, rx) = tokio::sync::oneshot::channel();
    std::thread::Builder::new()
        .name("ara-parent-watch".into())
        .spawn(move || {
            // SAFETY: handle is an OwnedHandle opened with SYNCHRONIZE access.
            let _ = unsafe { WaitForSingleObject(handle.as_raw_handle(), INFINITE) };
            let _ = tx.send(());
        })?;
    Ok(rx)
}

async fn connect_verified(client: &SnapshotClient) -> io::Result<NamedPipeClient> {
    require_same_user_process(&client.daemon, &client.user_sid)?;
    let pipe = loop {
        match ClientOptions::new()
            .security_qos_flags(SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION)
            .open(&client.pipe_name)
        {
            Ok(pipe) => break pipe,
            Err(err) if err.raw_os_error() == Some(ERROR_PIPE_BUSY) => {
                require_live(&client.daemon)?;
                sleep(Duration::from_millis(10)).await;
            }
            Err(err) => return Err(err),
        }
    };
    verify_server_pid(&pipe, client.expected_pid)?;
    require_live(&client.daemon)?;
    Ok(pipe)
}

async fn send_command(
    client: &SnapshotClient,
    request_id: u64,
    command: Command,
) -> io::Result<(u64, Body)> {
    let mut pipe = connect_verified(client).await?;
    let request = Envelope {
        version: u32::from(VERSION),
        request_id,
        body: Some(Body::Request(Request {
            command: Some(command),
        })),
    }
    .encode_to_vec();
    pipe.write_u32(request.len() as u32).await?;
    pipe.write_all(&request).await?;
    pipe.flush().await?;

    let size = pipe.read_u32().await? as usize;
    if !(1..=MAX_RESPONSE_LEN).contains(&size) {
        return Err(invalid("invalid Ara snapshot response length"));
    }
    let mut frame = vec![0; size];
    pipe.read_exact(&mut frame).await?;
    let (id, response) =
        Envelope::decode_response(&frame).map_err(|_| invalid("invalid Ara snapshot response"))?;
    if id != request_id {
        return Err(invalid("Ara snapshot response ID mismatch"));
    }
    require_live(&client.daemon)?;
    Ok((id, response))
}

async fn query(client: &SnapshotClient) -> io::Result<Snapshot> {
    let id = request_id()?;
    let (_, response) = send_command(client, id, Command::GetSnapshot(())).await?;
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

pub const MAX_CONCURRENT_C7_CLIENTS: usize = 16;

/// Connect a persistent authenticated C7 stream to a lifetime-pinned same-user Windows daemon.
pub async fn connect_daemon_stream(
    pipe_name: Option<&str>,
    expected_pid: u32,
) -> io::Result<(OwnedHandle, NamedPipeClient)> {
    let target = match pipe_name {
        Some(name) => name.to_owned(),
        None => pipe_name_for_current_user()?,
    };
    let client = SnapshotClient::pin_on_pipe(expected_pid, target)?;
    let pipe = timeout(TIMEOUT, connect_verified(&client))
        .await
        .map_err(|_| {
            io::Error::new(io::ErrorKind::TimedOut, "Ara pipe connect deadline elapsed")
        })??;
    Ok((client.daemon, pipe))
}

/// Discover and connect to the shared per-user Windows daemon without requiring a pre-known PID.
/// Verifies the server process token SID matches the current user and pins the server process handle.
pub async fn connect_default_daemon_stream(
    pipe_name: Option<&str>,
) -> io::Result<(u32, OwnedHandle, NamedPipeClient)> {
    let target = match pipe_name {
        Some(name) => name.to_owned(),
        None => pipe_name_for_current_user()?,
    };
    validate_pipe_name(&target)?;
    let user_sid = current_user_sid()?;
    let pipe = timeout(TIMEOUT, async {
        loop {
            match ClientOptions::new()
                .security_qos_flags(SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION)
                .open(&target)
            {
                Ok(pipe) => break Ok(pipe),
                Err(err) if err.raw_os_error() == Some(ERROR_PIPE_BUSY) => {
                    sleep(Duration::from_millis(10)).await;
                }
                Err(err) => break Err(err),
            }
        }
    })
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "Ara pipe connect deadline elapsed"))??;
    let mut server_pid = 0u32;
    // SAFETY: pipe is a valid connected NamedPipeClient handle.
    if unsafe { GetNamedPipeServerProcessId(pipe.as_raw_handle(), &mut server_pid) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let daemon = open_pinned_process(server_pid)?;
    require_same_user_process(&daemon, &user_sid)?;
    verify_server_pid(&pipe, server_pid)?;
    require_live(&daemon)?;
    Ok((server_pid, daemon, pipe))
}

/// Multi-client authenticated Windows Named Pipe server hosting `C7Service` (v1 + v2).
pub struct FullPipeServer {
    pipe_name: String,
    user_sid: UserSidBuffer,
    user_sid_string: String,
    appcontainer_sid_string: Option<String>,
    integrity_sid_string: String,
    allowed_client: Option<(u32, OwnedHandle)>,
    next_instance: Option<NamedPipeServer>,
    permits: std::sync::Arc<tokio::sync::Semaphore>,
    next_generation: std::sync::atomic::AtomicU64,
}

impl FullPipeServer {
    pub fn bind(pipe_name: Option<String>, allowed_client_pid: Option<u32>) -> io::Result<Self> {
        let pipe_name = match pipe_name {
            Some(name) => name,
            None => pipe_name_for_current_user()?,
        };
        validate_pipe_name(&pipe_name)?;
        let allowed_client = match allowed_client_pid {
            Some(pid) => Some((pid, open_pinned_process(pid)?)),
            None => None,
        };
        let user_sid = current_user_sid()?;
        let user_sid_string = user_sid.to_sddl_string()?;
        let appcontainer_sid_string = current_appcontainer_sid_string()?;
        let integrity_sid_string = current_integrity_sid_string()?;
        if let Some((_, handle)) = &allowed_client {
            require_same_user_process(handle, &user_sid)?;
        }
        let first = create_user_only_pipe_instance(
            &pipe_name,
            &user_sid_string,
            appcontainer_sid_string.as_deref(),
            &integrity_sid_string,
            true,
        )?;
        Ok(Self {
            pipe_name,
            user_sid,
            user_sid_string,
            appcontainer_sid_string,
            integrity_sid_string,
            allowed_client,
            next_instance: Some(first),
            permits: std::sync::Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_C7_CLIENTS)),
            next_generation: std::sync::atomic::AtomicU64::new(1),
        })
    }

    pub fn pipe_name(&self) -> &str {
        &self.pipe_name
    }

    pub fn listener_raw_handle(&self) -> Option<RawHandle> {
        self.next_instance.as_ref().map(AsRawHandle::as_raw_handle)
    }

    pub async fn accept_connection(
        &mut self,
    ) -> io::Result<
        Option<(
            tokio::sync::OwnedSemaphorePermit,
            NamedPipeServer,
            ara_proto::SessionId,
            u64,
        )>,
    > {
        // Await connect BEFORE taking ownership so cancellation/errors keep the listening instance.
        self.next_instance
            .as_mut()
            .ok_or_else(|| io::Error::other("pipe server has no active instance"))?
            .connect()
            .await?;
        let connected = self
            .next_instance
            .take()
            .ok_or_else(|| io::Error::other("pipe server has no active instance"))?;
        self.next_instance = Some(create_user_only_pipe_instance(
            &self.pipe_name,
            &self.user_sid_string,
            self.appcontainer_sid_string.as_deref(),
            &self.integrity_sid_string,
            false,
        )?);
        let allowed = self
            .allowed_client
            .as_ref()
            .map(|(pid, handle)| (*pid, handle));
        if verify_client_peer(&connected, &self.user_sid, allowed).is_err() {
            let _ = connected.disconnect();
            return Ok(None);
        }
        let Ok(permit) = self.permits.clone().try_acquire_owned() else {
            let _ = connected.disconnect();
            return Ok(None);
        };
        let generation = self
            .next_generation
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let mut sid = [0u8; 16];
        if ara_identity::fill_secure_random(&mut sid).is_err() {
            let _ = connected.disconnect();
            return Ok(None);
        }
        Ok(Some((
            permit,
            connected,
            ara_proto::SessionId(sid),
            generation,
        )))
    }

    pub async fn accept_and_spawn<B: super::service::C7Backend + 'static>(
        &mut self,
        service: std::sync::Arc<tokio::sync::Mutex<super::service::C7Service<B>>>,
        principal: [u8; 32],
    ) -> io::Result<()> {
        let Some((permit, connected, session, generation)) = self.accept_connection().await? else {
            return Ok(());
        };
        tokio::spawn(async move {
            let _permit = permit;
            let _ = super::service::serve_c7_connection(
                connected, service, principal, session, generation,
            )
            .await;
        });
        Ok(())
    }
}

/// Local-only Windows Named Pipe server serving C7 GetSnapshot with exact DACL and peer checks.
pub struct ReadonlyPipeServer {
    pipe_name: String,
    user_sid: UserSidBuffer,
    user_sid_string: String,
    appcontainer_sid_string: Option<String>,
    integrity_sid_string: String,
    allowed_client: Option<(u32, OwnedHandle)>,
    next_instance: Option<NamedPipeServer>,
    state: IdleSnapshotState,
}

impl ReadonlyPipeServer {
    /// Verify the foreground launcher before binding. Watch the same process object
    /// used for connection authorization, without a second PID lookup.
    pub fn bind_for_parent(pid: u32) -> io::Result<(Self, tokio::sync::oneshot::Receiver<()>)> {
        let handle = open_pinned_process(pid)?;
        // A dead parent's PID may already identify a newer same-user process.
        if pid != parent_pid()?
            || creation_time(handle.as_raw_handle())?
                > creation_time(unsafe { GetCurrentProcess() })?
        {
            return Err(deny("expected the live Windows parent process"));
        }
        let watcher = handle.try_clone()?;
        let server = Self::bind_pinned(pipe_name_for_current_user()?, Some((pid, handle)))?;
        Ok((server, watch_handle(watcher)?))
    }

    /// Bind exclusively (`first_pipe_instance = true`) on a validated `\\.\pipe\ara-*` path.
    pub fn bind(pipe_name: String, allowed_client_pid: Option<u32>) -> io::Result<Self> {
        validate_pipe_name(&pipe_name)?;
        let allowed = match allowed_client_pid {
            Some(pid) => Some((pid, open_pinned_process(pid)?)),
            None => None,
        };
        Self::bind_pinned(pipe_name, allowed)
    }

    fn bind_pinned(
        pipe_name: String,
        allowed_client: Option<(u32, OwnedHandle)>,
    ) -> io::Result<Self> {
        let user_sid = current_user_sid()?;
        let user_sid_string = user_sid.to_sddl_string()?;
        let appcontainer_sid_string = current_appcontainer_sid_string()?;
        let integrity_sid_string = current_integrity_sid_string()?;
        if let Some((_, handle)) = &allowed_client {
            require_same_user_process(handle, &user_sid)?;
        }
        let first = create_user_only_pipe_instance(
            &pipe_name,
            &user_sid_string,
            appcontainer_sid_string.as_deref(),
            &integrity_sid_string,
            true,
        )?;
        Ok(Self {
            pipe_name,
            user_sid,
            user_sid_string,
            appcontainer_sid_string,
            integrity_sid_string,
            allowed_client,
            next_instance: Some(first),
            state: IdleSnapshotState::default(),
        })
    }

    pub fn pipe_name(&self) -> &str {
        &self.pipe_name
    }

    /// Expose the raw handle of the active listening instance for security inspection in tests.
    pub fn listener_raw_handle(&self) -> Option<RawHandle> {
        self.next_instance.as_ref().map(AsRawHandle::as_raw_handle)
    }

    /// Accept and handle one connection, immediately creating the next listening instance.
    pub async fn accept_one(&mut self) -> io::Result<()> {
        // Await connect BEFORE taking ownership so cancellation/errors keep the listening instance.
        self.next_instance
            .as_mut()
            .ok_or_else(|| io::Error::other("pipe server has no active instance"))?
            .connect()
            .await?;
        let mut connected = self
            .next_instance
            .take()
            .ok_or_else(|| io::Error::other("pipe server has no active instance"))?;
        // Keep the pipe name continuously available while serving this client.
        self.next_instance = Some(create_user_only_pipe_instance(
            &self.pipe_name,
            &self.user_sid_string,
            self.appcontainer_sid_string.as_deref(),
            &self.integrity_sid_string,
            false,
        )?);

        let allowed = self
            .allowed_client
            .as_ref()
            .map(|(pid, handle)| (*pid, handle));
        if verify_client_peer(&connected, &self.user_sid, allowed).is_ok() {
            let _ = timeout(TIMEOUT, one_request(&mut connected, &mut self.state)).await;
            // Drop `connected` without `DisconnectNamedPipe`: `DisconnectNamedPipe` discards
            // unread response bytes in the kernel pipe buffer, whereas closing the per-connection
            // handle preserves buffered bytes until the client reads them.
        } else {
            let _ = connected.disconnect();
        }
        Ok(())
    }
}

async fn one_request(pipe: &mut NamedPipeServer, state: &mut IdleSnapshotState) -> io::Result<()> {
    let size = pipe.read_u32().await? as usize;
    if !(1..=MAX_REQUEST_LEN).contains(&size) {
        return Err(invalid("invalid Ara request length"));
    }
    let mut frame = vec![0; size];
    pipe.read_exact(&mut frame).await?;
    let (request_id, command) = Envelope::decode_request(&frame)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
    let response = Envelope {
        version: u32::from(VERSION),
        request_id,
        body: Some(state.handle(request_id, command)),
    }
    .encode_to_vec();
    pipe.write_u32(response.len() as u32).await?;
    pipe.write_all(&response).await?;
    pipe.flush().await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn pinned_client_rejects_bad_replies_and_releases_each_pipe() {
        let pid = std::process::id();
        let name = format!(r"\\.\pipe\ara-replies-{pid}");
        let client = SnapshotClient::pin_on_pipe(pid, name.clone()).unwrap();
        let mut server = ReadonlyPipeServer::bind(name, Some(pid)).unwrap();
        let mut pipe = server.next_instance.take().unwrap();
        for (case, expected) in [
            ("wrong-id", "Ara snapshot response ID mismatch"),
            ("wrong-body", "unexpected response to GetSnapshot"),
            ("zero", "invalid Ara snapshot response length"),
            ("oversize", "invalid Ara snapshot response length"),
            ("silent", "Ara snapshot deadline elapsed"),
            ("valid", ""),
        ] {
            let respond = async {
                pipe.connect().await.unwrap();
                let allowed = server
                    .allowed_client
                    .as_ref()
                    .map(|(pid, handle)| (*pid, handle));
                verify_client_peer(&pipe, &server.user_sid, allowed).unwrap();
                let size = pipe.read_u32().await.unwrap() as usize;
                assert!((1..=MAX_REQUEST_LEN).contains(&size));
                let mut frame = vec![0; size];
                pipe.read_exact(&mut frame).await.unwrap();
                let (id, command) = Envelope::decode_request(&frame).unwrap();
                assert_eq!(command, Command::GetSnapshot(()));
                match case {
                    "zero" => pipe.write_u32(0).await.unwrap(),
                    "oversize" => pipe.write_u32(262_145).await.unwrap(),
                    "silent" => {}
                    _ => {
                        let body = if case == "wrong-body" {
                            Body::Success(())
                        } else {
                            Body::Snapshot(Snapshot {
                                sequence: u64::MAX,
                                ..Default::default()
                            })
                        };
                        let response = Envelope {
                            version: 1,
                            request_id: if case == "wrong-id" {
                                if id == 1 { 2 } else { 1 }
                            } else {
                                id
                            },
                            body: Some(body),
                        }
                        .encode_to_vec();
                        pipe.write_u32(response.len() as u32).await.unwrap();
                        pipe.write_all(&response).await.unwrap();
                    }
                }
                // Keep the server open until the client releases its one-shot connection.
                match pipe.read(&mut [0]).await {
                    Ok(0) => {}
                    Err(err) if err.kind() == io::ErrorKind::BrokenPipe => {}
                    other => panic!("{case}: expected client disconnect, got {other:?}"),
                }
                pipe.disconnect().unwrap();
            };
            let ((), result) = timeout(Duration::from_secs(5), async {
                tokio::join!(respond, client.snapshot())
            })
            .await
            .unwrap();
            if case == "valid" {
                assert_eq!(result.unwrap().sequence, u64::MAX);
            } else {
                let err = result.unwrap_err();
                let kind = if case == "silent" {
                    io::ErrorKind::TimedOut
                } else {
                    io::ErrorKind::InvalidData
                };
                assert_eq!(err.kind(), kind, "{case}");
                assert_eq!(err.to_string(), expected);
            }
        }
    }

    #[test]
    fn rejects_remote_or_non_ara_pipe_paths() {
        assert!(validate_pipe_name(r"\\.\pipe\ara-control-S-1-5-21-1").is_ok());
        for bad in [
            r"\\192.168.1.10\pipe\ara-control",
            r"\\.\pipe\other-service",
            r"\\.\pipe\ara-",
            r"\\.\pipe\ara-..\escape",
            r"\\.\pipe\ara-has space",
        ] {
            assert!(validate_pipe_name(bad).is_err(), "must reject {bad}");
        }
    }

    #[test]
    fn full_request_window_keeps_retries_and_rejects_new_ids() {
        let mut state = IdleSnapshotState::default();
        let first = state.handle(1, Command::GetSnapshot(()));
        for id in 2..=IdleSnapshotState::CAPACITY as u64 {
            assert!(matches!(
                state.handle(id, Command::GetSnapshot(())),
                Body::Snapshot(s) if s.sequence == id
            ));
        }
        assert_eq!(
            state.handle(u64::MAX, Command::GetSnapshot(())),
            Body::Error(ErrorCode::Busy as i32)
        );
        assert_eq!(state.handle(1, Command::GetSnapshot(())), first);
        assert_eq!(
            state.handle(1, Command::LeaveRoom(())),
            Body::Error(ErrorCode::Replay as i32)
        );
    }

    #[tokio::test]
    async fn connect_default_daemon_stream_discovers_same_user_pid() {
        let pid = std::process::id();
        let pipe_name = format!(r"\\.\pipe\ara-autodiscover-{pid}");
        let mut server = FullPipeServer::bind(Some(pipe_name.clone()), None).unwrap();
        let accept = tokio::spawn(async move {
            let opt = server.accept_connection().await.unwrap();
            assert!(opt.is_some());
        });
        let (discovered_pid, _daemon_handle, _stream) = timeout(
            Duration::from_secs(5),
            connect_default_daemon_stream(Some(&pipe_name)),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(discovered_pid, pid);
        accept.await.unwrap();
    }

    #[test]
    fn elevated_pipe_uses_medium_ml_while_preserving_lower_levels() {
        assert_eq!(
            pipe_integrity_sid_for_current_process("S-1-16-12288"),
            "S-1-16-8192"
        );
        assert_eq!(
            pipe_integrity_sid_for_current_process("S-1-16-16384"),
            "S-1-16-8192"
        );
        assert_eq!(
            pipe_integrity_sid_for_current_process("S-1-16-8192"),
            "S-1-16-8192"
        );
        assert_eq!(
            pipe_integrity_sid_for_current_process("S-1-16-4096"),
            "S-1-16-4096"
        );
    }
}

//! Single-use opaque 16-byte C7 grants bound to the authenticated OS user identity,
//! logical session, purpose, local verified path/file identity, and expiry.
//!
//! Tokens, local paths, and raw user SIDs are never logged or derived from environment variables.

use ara_identity::fill_secure_random;
use ara_proto::{ErrorCode, SessionId};
use std::{
    collections::HashMap,
    fs, io,
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

use ara_transfer::storage::{FileIdentity, file_identity};

pub const MAX_ACTIVE_GRANTS: usize = 64;
pub const GRANT_TOKEN_LEN: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileGrantPurpose {
    SendSource,
    ReceiveDestination,
    DiagnosticsExport,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IssuedGrant {
    pub token: [u8; GRANT_TOKEN_LEN],
    pub user_id_hash: [u8; 32],
    pub expires_at: Instant,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RedeemedGrant {
    pub user_id_hash: [u8; 32],
    pub session_id: SessionId,
    pub purpose: FileGrantPurpose,
    pub path: PathBuf,
    pub file_identity: Option<FileIdentity>,
    pub dir_identity_hash: [u8; 32],
    pub receipt_confirm_only: bool,
}

struct GrantEntry {
    user_id_hash: [u8; 32],
    session_id: SessionId,
    purpose: FileGrantPurpose,
    path: PathBuf,
    file_identity: Option<FileIdentity>,
    dir_identity_hash: [u8; 32],
    expires_at: Instant,
    receipt_confirm_only: bool,
}

/// Derive a stable 32-byte hash of the actual kernel OS user identity (Linux real/effective UID
/// or Windows TokenUser SID). Never reads environment variables or wire fields.
pub fn current_user_id_hash() -> io::Result<[u8; 32]> {
    #[cfg(target_os = "linux")]
    {
        // SAFETY: getuid/geteuid take no pointers and have no side effects.
        let (uid, euid) = unsafe { (libc::getuid(), libc::geteuid()) };
        if uid != euid {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "mixed real and effective UID denied",
            ));
        }
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"ara-os-user-linux-uid:");
        hasher.update(&uid.to_be_bytes());
        Ok(*hasher.finalize().as_bytes())
    }
    #[cfg(target_os = "macos")]
    {
        unsafe extern "C" {
            fn getuid() -> u32;
            fn geteuid() -> u32;
        }
        // SAFETY: getuid/geteuid take no pointers and have no side effects.
        let (uid, euid) = unsafe { (getuid(), geteuid()) };
        if uid != euid {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "mixed real and effective UID denied",
            ));
        }
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"ara-os-user-macos-uid:");
        hasher.update(&uid.to_be_bytes());
        Ok(*hasher.finalize().as_bytes())
    }
    #[cfg(windows)]
    {
        let sid = super::windows::current_user_sid_string()?;
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"ara-os-user-win-sid:");
        hasher.update(sid.as_bytes());
        Ok(*hasher.finalize().as_bytes())
    }
}

pub fn hash_dir_identity(dir: &Path) -> io::Result<[u8; 32]> {
    let canonical = fs::canonicalize(dir)?;
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"ara-target-dir-v2:");
    hasher.update(canonical.to_string_lossy().as_bytes());
    let mut opts = fs::OpenOptions::new();
    opts.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
        opts.custom_flags(FILE_FLAG_BACKUP_SEMANTICS);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        #[cfg(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "arm")))]
        const O_NOFOLLOW: i32 = 0o100000;
        #[cfg(all(
            target_os = "linux",
            not(any(target_arch = "aarch64", target_arch = "arm"))
        ))]
        const O_NOFOLLOW: i32 = 0o400000;
        #[cfg(not(target_os = "linux"))]
        const O_NOFOLLOW: i32 = 0x0100;
        opts.custom_flags(O_NOFOLLOW);
    }
    let handle = opts.open(&canonical)?;
    let id = file_identity(&handle)?;
    hasher.update(&format!(":{id:?}").into_bytes());
    Ok(*hasher.finalize().as_bytes())
}

pub struct FileGrantStore {
    max_entries: usize,
    entries: HashMap<[u8; GRANT_TOKEN_LEN], GrantEntry>,
}

impl Default for FileGrantStore {
    fn default() -> Self {
        Self::new(MAX_ACTIVE_GRANTS)
    }
}

impl FileGrantStore {
    pub fn new(max_entries: usize) -> Self {
        Self {
            max_entries: max_entries.max(1),
            entries: HashMap::new(),
        }
    }

    pub fn active_count(&self) -> usize {
        self.entries.len()
    }

    /// Read-only check verifying a grant token is still present, unexpired, and bound to
    /// `user_id_hash`, `session_id`, and `expected_purpose`.
    pub fn is_live(
        &self,
        token: &[u8; GRANT_TOKEN_LEN],
        user_id_hash: [u8; 32],
        session_id: SessionId,
        expected_purpose: FileGrantPurpose,
        now: Instant,
    ) -> bool {
        self.entries.get(token).is_some_and(|entry| {
            now < entry.expires_at
                && entry.user_id_hash == user_id_hash
                && entry.session_id == session_id
                && entry.purpose == expected_purpose
        })
    }

    /// Issue a `DiagnosticsExport` grant for an already-written regular non-symlink artifact,
    /// pinning its parent directory and live `FileIdentity`.
    pub fn issue_existing_diagnostics(
        &mut self,
        user_id_hash: [u8; 32],
        session_id: SessionId,
        path: PathBuf,
        ttl: Duration,
        now: Instant,
    ) -> Result<IssuedGrant, ErrorCode> {
        self.prune_expired(now);
        if self.entries.len() >= self.max_entries {
            return Err(ErrorCode::Busy);
        }
        let parent = path.parent().ok_or(ErrorCode::InvalidFrame)?;
        let dir_identity_hash = hash_dir_identity(parent).map_err(|_| ErrorCode::NotFound)?;
        let sym_meta = fs::symlink_metadata(&path).map_err(|_| ErrorCode::NotFound)?;
        if sym_meta.file_type().is_symlink() || !sym_meta.is_file() {
            return Err(ErrorCode::Forbidden);
        }
        let file = fs::File::open(&path).map_err(|_| ErrorCode::NotFound)?;
        let meta = file.metadata().map_err(|_| ErrorCode::Unspecified)?;
        if !meta.is_file() {
            return Err(ErrorCode::Forbidden);
        }
        let captured_id = file_identity(&file).map_err(|_| ErrorCode::Unspecified)?;

        let mut token = [0u8; GRANT_TOKEN_LEN];
        fill_secure_random(&mut token)?;
        if self.entries.contains_key(&token) {
            return Err(ErrorCode::Busy);
        }
        let expires_at = now.checked_add(ttl).ok_or(ErrorCode::InvalidFrame)?;
        self.entries.insert(
            token,
            GrantEntry {
                user_id_hash,
                session_id,
                purpose: FileGrantPurpose::DiagnosticsExport,
                path,
                file_identity: Some(captured_id),
                dir_identity_hash,
                expires_at,
                receipt_confirm_only: false,
            },
        );
        Ok(IssuedGrant {
            token,
            user_id_hash,
            expires_at,
        })
    }

    /// Issue a read-only `ReceiveDestination` grant strictly for confirming an already-published
    /// receipt on retry without ever allowing destination overwrite.
    pub fn issue_receive_receipt_confirm(
        &mut self,
        user_id_hash: [u8; 32],
        session_id: SessionId,
        path: PathBuf,
        ttl: Duration,
        now: Instant,
    ) -> Result<IssuedGrant, ErrorCode> {
        self.prune_expired(now);
        if self.entries.len() >= self.max_entries {
            return Err(ErrorCode::Busy);
        }
        if path
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
        {
            return Err(ErrorCode::InvalidFrame);
        }
        let parent = path.parent().ok_or(ErrorCode::InvalidFrame)?;
        let sym_parent = fs::symlink_metadata(parent).map_err(|_| ErrorCode::NotFound)?;
        if sym_parent.file_type().is_symlink() || !sym_parent.file_type().is_dir() {
            return Err(ErrorCode::Forbidden);
        }
        let dir_identity_hash = hash_dir_identity(parent).map_err(|_| ErrorCode::NotFound)?;
        let sym = fs::symlink_metadata(&path).map_err(|_| ErrorCode::NotFound)?;
        if ara_transfer::is_symlink_or_reparse(&sym) || !sym.file_type().is_file() {
            return Err(ErrorCode::Forbidden);
        }
        let file = fs::File::open(&path).map_err(|_| ErrorCode::NotFound)?;
        let meta = file.metadata().map_err(|_| ErrorCode::Unspecified)?;
        if !meta.is_file() {
            return Err(ErrorCode::Forbidden);
        }
        let captured_id = file_identity(&file).map_err(|_| ErrorCode::Unspecified)?;

        let mut token = [0u8; GRANT_TOKEN_LEN];
        fill_secure_random(&mut token)?;
        if self.entries.contains_key(&token) {
            return Err(ErrorCode::Busy);
        }
        let expires_at = now.checked_add(ttl).ok_or(ErrorCode::InvalidFrame)?;
        self.entries.insert(
            token,
            GrantEntry {
                user_id_hash,
                session_id,
                purpose: FileGrantPurpose::ReceiveDestination,
                path,
                file_identity: Some(captured_id),
                dir_identity_hash,
                expires_at,
                receipt_confirm_only: true,
            },
        );
        Ok(IssuedGrant {
            token,
            user_id_hash,
            expires_at,
        })
    }

    pub fn prune_expired(&mut self, now: Instant) {
        self.entries.retain(|_, entry| entry.expires_at > now);
    }

    pub fn issue(
        &mut self,
        user_id_hash: [u8; 32],
        session_id: SessionId,
        purpose: FileGrantPurpose,
        path: PathBuf,
        ttl: Duration,
        now: Instant,
    ) -> Result<IssuedGrant, ErrorCode> {
        self.prune_expired(now);
        if self.entries.len() >= self.max_entries {
            return Err(ErrorCode::Busy);
        }
        if path
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
        {
            return Err(ErrorCode::InvalidFrame);
        }
        let parent = path.parent().ok_or(ErrorCode::InvalidFrame)?;
        let sym_parent = fs::symlink_metadata(parent).map_err(|_| ErrorCode::NotFound)?;
        if sym_parent.file_type().is_symlink() || !sym_parent.file_type().is_dir() {
            return Err(ErrorCode::Forbidden);
        }
        let dir_identity_hash = hash_dir_identity(parent).map_err(|_| ErrorCode::NotFound)?;
        let captured_id = match purpose {
            FileGrantPurpose::SendSource => {
                let sym = fs::symlink_metadata(&path).map_err(|_| ErrorCode::NotFound)?;
                if ara_transfer::is_symlink_or_reparse(&sym) || !sym.file_type().is_file() {
                    return Err(ErrorCode::Forbidden);
                }
                let file = fs::File::open(&path).map_err(|_| ErrorCode::NotFound)?;
                let meta = file.metadata().map_err(|_| ErrorCode::Unspecified)?;
                if !meta.is_file() {
                    return Err(ErrorCode::Forbidden);
                }
                Some(file_identity(&file).map_err(|_| ErrorCode::Unspecified)?)
            }
            FileGrantPurpose::ReceiveDestination | FileGrantPurpose::DiagnosticsExport => {
                match fs::symlink_metadata(&path) {
                    Ok(_) => return Err(ErrorCode::Forbidden),
                    Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                    Err(_) => return Err(ErrorCode::Unspecified),
                }
                None
            }
        };

        let mut token = [0u8; GRANT_TOKEN_LEN];
        fill_secure_random(&mut token)?;
        if self.entries.contains_key(&token) {
            return Err(ErrorCode::Busy);
        }
        let expires_at = now.checked_add(ttl).ok_or(ErrorCode::InvalidFrame)?;
        self.entries.insert(
            token,
            GrantEntry {
                user_id_hash,
                session_id,
                purpose,
                path,
                file_identity: captured_id,
                dir_identity_hash,
                expires_at,
                receipt_confirm_only: false,
            },
        );
        Ok(IssuedGrant {
            token,
            user_id_hash,
            expires_at,
        })
    }

    /// Atomically validate and consume a single-use grant, re-checking user, session, purpose,
    /// expiry, directory binding, and (for sources) exact live `FileIdentity`.
    pub fn consume(
        &mut self,
        token: &[u8; GRANT_TOKEN_LEN],
        user_id_hash: [u8; 32],
        session_id: SessionId,
        expected_purpose: FileGrantPurpose,
        now: Instant,
    ) -> Result<RedeemedGrant, ErrorCode> {
        let Some(entry) = self.entries.remove(token) else {
            return Err(ErrorCode::Forbidden);
        };
        if now >= entry.expires_at {
            return Err(ErrorCode::Expired);
        }
        if entry.user_id_hash != user_id_hash
            || entry.session_id != session_id
            || entry.purpose != expected_purpose
        {
            return Err(ErrorCode::Forbidden);
        }
        let parent = entry.path.parent().ok_or(ErrorCode::Forbidden)?;
        let sym_parent = fs::symlink_metadata(parent).map_err(|_| ErrorCode::Forbidden)?;
        if sym_parent.file_type().is_symlink() || !sym_parent.file_type().is_dir() {
            return Err(ErrorCode::Forbidden);
        }
        let current_dir_hash = hash_dir_identity(parent).map_err(|_| ErrorCode::Forbidden)?;
        if current_dir_hash != entry.dir_identity_hash {
            return Err(ErrorCode::Forbidden);
        }
        if let Some(expected_id) = entry.file_identity {
            let sym_meta = fs::symlink_metadata(&entry.path).map_err(|_| ErrorCode::NotFound)?;
            if ara_transfer::is_symlink_or_reparse(&sym_meta) || !sym_meta.is_file() {
                return Err(ErrorCode::Forbidden);
            }
            let file = fs::File::open(&entry.path).map_err(|_| ErrorCode::NotFound)?;
            let current_id = file_identity(&file).map_err(|_| ErrorCode::Unspecified)?;
            if current_id != expected_id {
                return Err(ErrorCode::Forbidden);
            }
        }
        Ok(RedeemedGrant {
            user_id_hash: entry.user_id_hash,
            session_id: entry.session_id,
            purpose: entry.purpose,
            path: entry.path,
            file_identity: entry.file_identity,
            dir_identity_hash: entry.dir_identity_hash,
            receipt_confirm_only: entry.receipt_confirm_only,
        })
    }
}

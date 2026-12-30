//! Safe folder enumeration and receiver-side destination path validation (`IMP-06B`).
//!
//! Reuses per-file transfer, authorization, and resumable chunk storage. Archives (`.zip`,
//! `.tar.gz`, etc.) are treated strictly as opaque regular files and never auto-extracted.

use crate::sanitize_display_name;
use ara_proto::{ErrorCode, PeerId};
use sha2::{Digest, Sha256};
use std::{
    collections::HashSet,
    fs, io,
    path::{Path, PathBuf},
};

pub const DEFAULT_MAX_FOLDER_FILES: usize = 1000;
pub const DEFAULT_MAX_FOLDER_REL_PATH_LEN: usize = 512;
pub const DEFAULT_MAX_FOLDER_DEPTH: usize = 32;
pub const DEFAULT_MAX_FOLDER_TOTAL_BYTES: u64 = 64 * 1024 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FolderLimits {
    pub max_files: usize,
    pub max_rel_path_len: usize,
    pub max_depth: usize,
    pub max_total_bytes: u64,
}

impl Default for FolderLimits {
    fn default() -> Self {
        Self {
            max_files: DEFAULT_MAX_FOLDER_FILES,
            max_rel_path_len: DEFAULT_MAX_FOLDER_REL_PATH_LEN,
            max_depth: DEFAULT_MAX_FOLDER_DEPTH,
            max_total_bytes: DEFAULT_MAX_FOLDER_TOTAL_BYTES,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FolderEntry {
    pub rel_path: String,
    pub source_path: PathBuf,
    pub size: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FolderPlan {
    pub root_name: String,
    pub entries: Vec<FolderEntry>,
    pub total_bytes: u64,
}

#[cfg(windows)]
fn is_reparse_point(meta: &fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
    (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
}

#[cfg(not(windows))]
fn is_reparse_point(_meta: &fs::Metadata) -> bool {
    false
}

/// Returns `true` if `meta` refers to a symlink or Windows reparse point.
pub fn is_symlink_or_reparse(meta: &fs::Metadata) -> bool {
    meta.file_type().is_symlink() || is_reparse_point(meta)
}

/// Normalize a relative path for case-insensitive collision detection across OS filesystems.
pub fn normalized_collision_key(rel_path: &str) -> String {
    rel_path.to_lowercase()
}

/// Derive a non-zero 63-bit wire transfer ID for a folder entry scoped by a per-send `run_nonce`
/// so fresh sends never collide with stale `PublishReceipt`s from earlier transfers to another dir,
/// while genuine resumes reuse the same `run_nonce`.
#[expect(clippy::too_many_arguments)]
pub fn derive_folder_entry_wire_id_with_nonce(
    network_id: [u8; 16],
    sender: PeerId,
    receiver: PeerId,
    root_name: &str,
    rel_path: &str,
    size: u64,
    sha256: [u8; 32],
    run_nonce: [u8; 8],
) -> u64 {
    let mut h = Sha256::new();
    h.update(b"ara-folder-entry-wire-id-v1:");
    h.update(network_id);
    h.update(sender.0);
    h.update(receiver.0);
    h.update((root_name.len() as u64).to_be_bytes());
    h.update(root_name.as_bytes());
    h.update((rel_path.len() as u64).to_be_bytes());
    h.update(rel_path.as_bytes());
    h.update(size.to_be_bytes());
    h.update(sha256);
    if run_nonce != [0u8; 8] {
        h.update(b":nonce:");
        h.update(run_nonce);
    }
    let digest = h.finalize();
    let raw = u64::from_be_bytes(digest[..8].try_into().expect("8-byte prefix"));
    (raw & 0x7fff_ffff_ffff_ffff).max(1)
}

/// Derive a deterministic non-zero 63-bit wire transfer ID for a folder entry (legacy zero nonce).
pub fn derive_folder_entry_wire_id(
    network_id: [u8; 16],
    sender: PeerId,
    receiver: PeerId,
    root_name: &str,
    rel_path: &str,
    size: u64,
    sha256: [u8; 32],
) -> u64 {
    derive_folder_entry_wire_id_with_nonce(
        network_id, sender, receiver, root_name, rel_path, size, sha256, [0u8; 8],
    )
}

/// Validate a `/`-separated relative folder entry path against length, depth, traversal,
/// drive/separator, BiDi, and reserved-name rules.
pub fn validate_relative_path(raw: &str, limits: &FolderLimits) -> Result<String, ErrorCode> {
    if raw.is_empty()
        || raw.len() > limits.max_rel_path_len
        || raw.starts_with('/')
        || raw.ends_with('/')
        || raw.contains(['\\', ':', '\0'])
    {
        return Err(ErrorCode::InvalidFrame);
    }
    let mut depth = 0usize;
    for seg in raw.split('/') {
        depth += 1;
        if depth > limits.max_depth {
            return Err(ErrorCode::InvalidLength);
        }
        sanitize_display_name(seg)?;
    }
    Ok(raw.to_owned())
}

fn check_collision(
    rel_path: &str,
    file_keys: &mut HashSet<String>,
    dir_keys: &mut HashSet<String>,
) -> Result<(), ErrorCode> {
    let key = normalized_collision_key(rel_path);
    if file_keys.contains(&key) || dir_keys.contains(&key) {
        return Err(ErrorCode::InvalidFrame);
    }
    let mut prefix = String::new();
    let mut parts = rel_path.split('/').peekable();
    while let Some(part) = parts.next() {
        if parts.peek().is_none() {
            break;
        }
        if !prefix.is_empty() {
            prefix.push('/');
        }
        prefix.push_str(&part.to_lowercase());
        if file_keys.contains(&prefix) {
            return Err(ErrorCode::InvalidFrame);
        }
        dir_keys.insert(prefix.clone());
    }
    file_keys.insert(key);
    Ok(())
}

/// Validate an incoming folder manifest (`(rel_path, size)` pairs) against limits and
/// case-folded file/directory collisions.
pub fn validate_folder_manifest(
    entries: &[(&str, u64)],
    limits: &FolderLimits,
) -> Result<u64, ErrorCode> {
    if entries.len() > limits.max_files {
        return Err(ErrorCode::InvalidLength);
    }
    let mut file_keys = HashSet::with_capacity(entries.len());
    let mut dir_keys = HashSet::new();
    let mut total = 0u64;
    for &(raw_rel, size) in entries {
        let rel = validate_relative_path(raw_rel, limits)?;
        check_collision(&rel, &mut file_keys, &mut dir_keys)?;
        total = total.checked_add(size).ok_or(ErrorCode::InvalidLength)?;
        if total > limits.max_total_bytes {
            return Err(ErrorCode::InvalidLength);
        }
    }
    Ok(total)
}

fn invalid_input(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, msg.into())
}

fn permission_denied(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, msg.into())
}

/// Enumerate all regular files under `root` iteratively without following symlinks or
/// reparse points. Rejects special files, traversal/reserved names, limit breaches, and
/// case-insensitive path collisions.
pub fn collect_folder_entries(root: &Path, limits: &FolderLimits) -> io::Result<FolderPlan> {
    let root_meta = fs::symlink_metadata(root)?;
    if is_symlink_or_reparse(&root_meta) || !root_meta.is_dir() {
        return Err(permission_denied(
            "folder root must be a real non-symlink directory",
        ));
    }
    let root_name = root
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| invalid_input("folder root must have a valid UTF-8 name"))?;
    sanitize_display_name(root_name)
        .map_err(|e| invalid_input(format!("invalid folder root name: {e:?}")))?;

    let mut entries = Vec::new();
    let mut file_keys = HashSet::new();
    let mut dir_keys = HashSet::new();
    let mut total_bytes = 0u64;
    let mut stack: Vec<(PathBuf, String, usize)> = vec![(root.to_path_buf(), String::new(), 0)];

    while let Some((dir_path, rel_prefix, depth)) = stack.pop() {
        let mut children = Vec::new();
        for item in fs::read_dir(&dir_path)? {
            let entry = item?;
            let name = entry
                .file_name()
                .into_string()
                .map_err(|_| invalid_input("folder entry name is not valid UTF-8"))?;
            children.push((name, entry.path()));
        }
        // Sort ascending and push dirs in reverse so DFS visits paths in deterministic order.
        children.sort_by(|a, b| a.0.cmp(&b.0));

        let mut subdirs = Vec::new();
        for (name, path) in children {
            let next_depth = depth + 1;
            if next_depth > limits.max_depth {
                return Err(invalid_input("folder nesting depth exceeds limit"));
            }
            let rel = if rel_prefix.is_empty() {
                name
            } else {
                format!("{rel_prefix}/{name}")
            };
            validate_relative_path(&rel, limits)
                .map_err(|e| invalid_input(format!("invalid folder relative path: {e:?}")))?;

            let meta = fs::symlink_metadata(&path)?;
            if is_symlink_or_reparse(&meta) {
                return Err(permission_denied(
                    "folder contains symlink or reparse point",
                ));
            }
            let ft = meta.file_type();
            if ft.is_dir() {
                let key = normalized_collision_key(&rel);
                if file_keys.contains(&key) || !dir_keys.insert(key) {
                    return Err(invalid_input(
                        "folder contains normalized case-insensitive path collision",
                    ));
                }
                subdirs.push((path, rel, next_depth));
            } else if ft.is_file() {
                if entries.len() >= limits.max_files {
                    return Err(invalid_input("folder file count exceeds limit"));
                }
                check_collision(&rel, &mut file_keys, &mut dir_keys).map_err(|_| {
                    invalid_input("folder contains normalized case-insensitive path collision")
                })?;
                let size = meta.len();
                total_bytes = total_bytes
                    .checked_add(size)
                    .ok_or_else(|| invalid_input("folder total size overflow"))?;
                if total_bytes > limits.max_total_bytes {
                    return Err(invalid_input("folder total size exceeds limit"));
                }
                entries.push(FolderEntry {
                    rel_path: rel,
                    source_path: path,
                    size,
                });
            } else {
                return Err(permission_denied(
                    "folder contains unsupported special file",
                ));
            }
        }
        for sub in subdirs.into_iter().rev() {
            stack.push(sub);
        }
    }

    entries.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
    Ok(FolderPlan {
        root_name: root_name.to_owned(),
        entries,
        total_bytes,
    })
}

/// Resolve and create parent subdirectories strictly inside the receiver-confirmed `dest_root`.
/// Rejects symlinks/reparse points at every ancestor, escapes outside `dest_root`, and
/// existing symlink/reparse/directory targets. Never auto-extracts archives by extension.
pub fn prepare_folder_destination(
    dest_root: &Path,
    rel_path: &str,
    limits: &FolderLimits,
) -> io::Result<PathBuf> {
    let root_meta = fs::symlink_metadata(dest_root)?;
    if is_symlink_or_reparse(&root_meta) || !root_meta.is_dir() {
        return Err(permission_denied(
            "destination root must be an existing non-symlink directory",
        ));
    }
    let canon_root = fs::canonicalize(dest_root)?;
    let validated = validate_relative_path(rel_path, limits)
        .map_err(|e| invalid_input(format!("invalid destination relative path: {e:?}")))?;

    let parts: Vec<&str> = validated.split('/').collect();
    let (file_name, dirs) = parts
        .split_last()
        .ok_or_else(|| invalid_input("empty relative path"))?;

    let mut cur = canon_root.clone();
    for dir_name in dirs {
        cur.push(dir_name);
        match fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if is_symlink_or_reparse(&meta) || !meta.is_dir() {
                    return Err(permission_denied(
                        "destination parent contains symlink, reparse point, or non-directory",
                    ));
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => match fs::create_dir(&cur) {
                Ok(()) => {}
                Err(create_err) if create_err.kind() == io::ErrorKind::AlreadyExists => {
                    let meta = fs::symlink_metadata(&cur)?;
                    if is_symlink_or_reparse(&meta) || !meta.is_dir() {
                        return Err(permission_denied(
                            "destination parent contains symlink, reparse point, or non-directory",
                        ));
                    }
                }
                Err(create_err) => return Err(create_err),
            },
            Err(e) => return Err(e),
        }
        let canon_cur = fs::canonicalize(&cur)?;
        if !canon_cur.starts_with(&canon_root) {
            return Err(permission_denied(
                "destination directory escapes confirmed root",
            ));
        }
        cur = canon_cur;
    }

    let final_path = cur.join(file_name);
    if let Ok(meta) = fs::symlink_metadata(&final_path)
        && (is_symlink_or_reparse(&meta) || meta.is_dir())
    {
        return Err(permission_denied(
            "destination target must not be a symlink, reparse point, or directory",
        ));
    }
    if !cur.starts_with(&canon_root) {
        return Err(permission_denied("destination path escapes confirmed root"));
    }
    Ok(final_path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static FOLDER_TEST_SEQ: AtomicU64 = AtomicU64::new(1);

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(tag: &str) -> Self {
            let id = FOLDER_TEST_SEQ.fetch_add(1, Ordering::Relaxed);
            let dir =
                std::env::temp_dir().join(format!("ara-folder-{tag}-{}-{id}", std::process::id()));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }
        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn imp06b_folder_rejects_traversal_reserved_limits_and_collisions() {
        let limits = FolderLimits::default();
        for bad in [
            "",
            "../x",
            "a/../../b",
            "/etc/passwd",
            "a/",
            "a//b",
            "C:\\evil",
            "a\\b",
            "a:stream",
            "CON/a.txt",
            "a/NUL.txt",
            "a/./b",
            "dir/trailing.",
        ] {
            assert!(
                validate_relative_path(bad, &limits).is_err(),
                "expected rejection for {bad:?}"
            );
        }
        assert_eq!(
            validate_relative_path("nested/ok_file-1.zip", &limits).unwrap(),
            "nested/ok_file-1.zip"
        );

        let tight = FolderLimits {
            max_files: 2,
            max_rel_path_len: 16,
            max_depth: 2,
            max_total_bytes: 10,
        };
        assert_eq!(
            validate_relative_path("a/b/c", &tight),
            Err(ErrorCode::InvalidLength)
        );
        assert_eq!(
            validate_relative_path("very_long_filename.txt", &tight),
            Err(ErrorCode::InvalidFrame)
        );
        assert_eq!(
            validate_folder_manifest(&[("a", 4), ("b", 4), ("c", 1)], &tight),
            Err(ErrorCode::InvalidLength)
        );
        assert_eq!(
            validate_folder_manifest(&[("a", 6), ("b", 5)], &tight),
            Err(ErrorCode::InvalidLength)
        );
        // Normalized case-insensitive duplicate & file-vs-dir collision.
        assert_eq!(
            validate_folder_manifest(&[("Readme.txt", 1), ("readme.txt", 1)], &limits),
            Err(ErrorCode::InvalidFrame)
        );
        assert_eq!(
            validate_folder_manifest(&[("Dir/a.txt", 1), ("dir/A.txt", 1)], &limits),
            Err(ErrorCode::InvalidFrame)
        );
        assert_eq!(
            validate_folder_manifest(&[("foo", 1), ("foo/bar", 1)], &limits),
            Err(ErrorCode::InvalidFrame)
        );
        assert_eq!(
            validate_folder_manifest(&[("foo/bar", 1), ("FOO", 1)], &limits),
            Err(ErrorCode::InvalidFrame)
        );
    }

    #[test]
    fn imp06b_folder_collect_and_destination_block_symlinks_special_files_and_keep_archives_opaque()
    {
        let tmp = TempDir::new("collect-dest");
        let src = tmp.path().join("src");
        let dst = tmp.path().join("dst");
        fs::create_dir_all(src.join("nested")).unwrap();
        fs::create_dir_all(&dst).unwrap();
        fs::write(src.join("bundle.zip"), b"PK\x03\x04opaque").unwrap();
        fs::write(src.join("nested/archive.tar.gz"), b"\x1f\x8b\x08opaque").unwrap();

        let limits = FolderLimits::default();
        let plan = collect_folder_entries(&src, &limits).unwrap();
        assert_eq!(plan.root_name, "src");
        let rels: Vec<_> = plan.entries.iter().map(|e| e.rel_path.as_str()).collect();
        assert_eq!(rels, vec!["bundle.zip", "nested/archive.tar.gz"]);
        assert_eq!(plan.total_bytes, 19);

        let p_zip = prepare_folder_destination(&dst, "bundle.zip", &limits).unwrap();
        let p_tgz = prepare_folder_destination(&dst, "nested/archive.tar.gz", &limits).unwrap();
        assert_eq!(p_zip, fs::canonicalize(&dst).unwrap().join("bundle.zip"));
        assert_eq!(
            p_tgz,
            fs::canonicalize(&dst)
                .unwrap()
                .join("nested")
                .join("archive.tar.gz")
        );
        assert!(prepare_folder_destination(&dst, "../escape.txt", &limits).is_err());

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let outside = tmp.path().join("outside");
            fs::create_dir_all(&outside).unwrap();
            fs::write(outside.join("secret.txt"), b"secret").unwrap();

            // Sender rejects symlink file.
            let bad_src = tmp.path().join("src-sym");
            fs::create_dir_all(&bad_src).unwrap();
            symlink(outside.join("secret.txt"), bad_src.join("link.txt")).unwrap();
            let err = collect_folder_entries(&bad_src, &limits).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);

            // Sender rejects FIFO special file.
            let bad_fifo = tmp.path().join("src-fifo");
            fs::create_dir_all(&bad_fifo).unwrap();
            let status = std::process::Command::new("mkfifo")
                .arg(bad_fifo.join("pipe"))
                .status()
                .expect("run mkfifo");
            assert!(status.success());
            let err = collect_folder_entries(&bad_fifo, &limits).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);

            // Receiver rejects symlinked ancestor escaping dest_root.
            symlink(&outside, dst.join("escape-dir")).unwrap();
            let err = prepare_folder_destination(&dst, "escape-dir/pwn.txt", &limits).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
            assert!(!outside.join("pwn.txt").exists());
        }
    }

    #[test]
    fn imp06b_prepare_destination_handles_concurrent_same_subdir() {
        let tmp = TempDir::new("concurrent-subdir");
        let dst = tmp.path().join("dst");
        fs::create_dir_all(&dst).unwrap();
        let canon_dst = fs::canonicalize(&dst).unwrap();
        let limits = FolderLimits::default();
        let barrier = std::sync::Barrier::new(8);
        std::thread::scope(|s| {
            let handles: Vec<_> = (0..8)
                .map(|i| {
                    let b = &barrier;
                    let d = &dst;
                    s.spawn(move || {
                        b.wait();
                        prepare_folder_destination(
                            d,
                            &format!("shared/nested/file-{i}.txt"),
                            &limits,
                        )
                    })
                })
                .collect();
            for (i, h) in handles.into_iter().enumerate() {
                let p = h.join().unwrap().unwrap();
                assert_eq!(
                    p,
                    canon_dst
                        .join("shared")
                        .join("nested")
                        .join(format!("file-{i}.txt"))
                );
            }
        });
    }
}

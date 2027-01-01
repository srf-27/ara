use ara_proto::{
    ErrorCode,
    file::{BLOCK_SIZE, CHUNK_SIZE},
    file_v2::CHUNKS_PER_PAGE,
};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File},
    io::{self, Read, Seek, SeekFrom, Write},
    path::Path,
    sync::Arc,
};

/// Persistence policy for multi-stream chunk commits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CommitPolicy {
    /// Per-chunk `sync_all`, read-back SHA-256 verification, and atomic bitmap commit.
    PerChunkStrict,
    /// Pre-allocate staging, verify chunk SHA-256 in memory, positional write, and batch
    /// `sync_data` + bitmap checkpointing before a final `sync_all` + full-file SHA-256 publish.
    #[default]
    BatchedCheckpoint,
}

/// Shareable positional writer for `staging.part` avoiding per-chunk seeks and global locks on Unix.
#[derive(Clone)]
pub struct StagingWriter {
    #[cfg(unix)]
    file: Arc<File>,
    #[cfg(not(unix))]
    file: Arc<std::sync::Mutex<File>>,
}

impl StagingWriter {
    pub(super) fn from_file(file: File) -> Self {
        Self {
            #[cfg(unix)]
            file: Arc::new(file),
            #[cfg(not(unix))]
            file: Arc::new(std::sync::Mutex::new(file)),
        }
    }

    pub fn write_all_at(&self, offset: u64, data: &[u8]) -> io::Result<()> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::FileExt;
            self.file.write_all_at(data, offset)
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::FileExt;
            let file = self
                .file
                .lock()
                .map_err(|_| io::Error::other("staging writer lock poisoned"))?;
            let mut pos = 0usize;
            while pos < data.len() {
                let n = file.seek_write(&data[pos..], offset + pos as u64)?;
                if n == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "failed to write whole chunk",
                    ));
                }
                pos += n;
            }
            Ok(())
        }
        #[cfg(not(any(unix, windows)))]
        {
            let mut file = self
                .file
                .lock()
                .map_err(|_| io::Error::other("staging writer lock poisoned"))?;
            file.seek(SeekFrom::Start(offset))?;
            file.write_all(data)
        }
    }
}

/// Verify one complete chunk in memory against `expected_hash` and write it positionally.
/// Performs no `fsync` and no disk read-back; callers checkpoint before final publish.
pub fn write_chunk_positional(
    writer: &StagingWriter,
    expected_size: u64,
    chunk: u64,
    expected_hash: &[u8; 32],
    chunk_data: &[u8],
) -> Result<usize, ErrorCode> {
    let clen = chunk_len(expected_size, chunk).ok_or(ErrorCode::InvalidFrame)?;
    if chunk_data.len() != clen {
        return Err(ErrorCode::InvalidLength);
    }
    if Sha256::digest(chunk_data)[..] != expected_hash[..] {
        return Err(ErrorCode::InvalidFrame);
    }
    let chunk_start = chunk
        .checked_mul(u64::from(CHUNK_SIZE))
        .ok_or(ErrorCode::InvalidLength)?;
    writer
        .write_all_at(chunk_start, chunk_data)
        .map_err(io_err)?;
    Ok(clen)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FileIdentity {
    pub volume_id: u64,
    pub file_id: u128,
}

#[cfg(unix)]
pub fn file_identity(file: &File) -> io::Result<FileIdentity> {
    use std::os::unix::fs::MetadataExt;
    let meta = file.metadata()?;
    Ok(FileIdentity {
        volume_id: meta.dev(),
        file_id: u128::from(meta.ino()),
    })
}

#[cfg(windows)]
pub fn file_identity(file: &File) -> io::Result<FileIdentity> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, GetFileInformationByHandle,
    };

    let mut info = std::mem::MaybeUninit::<BY_HANDLE_FILE_INFORMATION>::zeroed();
    // SAFETY: valid owned file handle and properly aligned output struct.
    let ok = unsafe { GetFileInformationByHandle(file.as_raw_handle(), info.as_mut_ptr()) };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    let info = unsafe { info.assume_init() };
    let file_index = (u128::from(info.nFileIndexHigh) << 32) | u128::from(info.nFileIndexLow);
    Ok(FileIdentity {
        volume_id: u64::from(info.dwVolumeSerialNumber),
        file_id: file_index,
    })
}

#[cfg(not(any(unix, windows)))]
pub fn file_identity(_file: &File) -> io::Result<FileIdentity> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "file identity requires Unix or Windows",
    ))
}

pub fn sha256_opened_file_and_len(file: &mut File) -> io::Result<(u64, [u8; 32])> {
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "source is not a regular file",
        ));
    }
    let expected_len = meta.len();
    let mut hasher = Sha256::new();
    let mut buf = [0u8; BLOCK_SIZE as usize];
    let mut total = 0u64;
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        total = total
            .checked_add(n as u64)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "source length overflow"))?;
        hasher.update(&buf[..n]);
    }
    if total != expected_len {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "source file length changed during hashing",
        ));
    }
    Ok((total, hasher.finalize().into()))
}

pub fn sha256_file_and_len(path: &Path) -> io::Result<(u64, [u8; 32])> {
    let mut file = File::open(path)?;
    sha256_opened_file_and_len(&mut file)
}

pub fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

pub fn total_chunks(size: u64) -> u64 {
    size.div_ceil(u64::from(CHUNK_SIZE))
}

pub fn total_pages(size: u64) -> u64 {
    total_chunks(size).div_ceil(CHUNKS_PER_PAGE)
}

pub fn page_chunk_count(size: u64, page_index: u64) -> Option<u16> {
    let total = total_chunks(size);
    let first = page_index.checked_mul(CHUNKS_PER_PAGE)?;
    if first >= total {
        return None;
    }
    let count = (total - first).min(CHUNKS_PER_PAGE);
    u16::try_from(count).ok()
}

pub fn chunk_len(size: u64, chunk: u64) -> Option<usize> {
    let start = chunk.checked_mul(u64::from(CHUNK_SIZE))?;
    if start >= size {
        return None;
    }
    Some((size - start).min(u64::from(CHUNK_SIZE)) as usize)
}

pub fn block_len(size: u64, chunk: u64, offset: u32) -> Option<usize> {
    let clen = chunk_len(size, chunk)?;
    let off = usize::try_from(offset).ok()?;
    if off >= clen || !offset.is_multiple_of(BLOCK_SIZE) {
        return None;
    }
    Some((clen - off).min(BLOCK_SIZE as usize))
}

pub(super) fn sync_dir_if_supported(dir: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        File::open(dir)?.sync_all()?;
    }
    #[cfg(not(unix))]
    {
        let _ = dir;
    }
    Ok(())
}

pub(super) fn atomic_write_record(
    dir: &Path,
    name: &str,
    commit_seq: u64,
    bytes: &[u8],
) -> io::Result<()> {
    let mut tmp = tempfile::Builder::new()
        .prefix(&format!("{name}.tmp-{commit_seq}-"))
        .tempfile_in(dir)?;
    tmp.write_all(bytes)?;
    tmp.as_file().sync_all()?;
    // Close handle before rename so Windows NTFS replaces cleanly.
    tmp.into_temp_path()
        .persist(dir.join(name))
        .map_err(|err| err.error)?;
    sync_dir_if_supported(dir)
}

pub(super) fn cleanup_stale_tmp_files(dir: &Path) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if name.contains(".tmp-") && entry.file_type().is_ok_and(|ft| ft.is_file()) {
            let _ = fs::remove_file(entry.path());
        }
    }
}

pub(super) fn io_err(_: io::Error) -> ErrorCode {
    ErrorCode::Unspecified
}

#[cfg(unix)]
pub(super) fn file_link_count(file: &File) -> io::Result<u64> {
    use std::os::unix::fs::MetadataExt;
    Ok(file.metadata()?.nlink())
}

#[cfg(windows)]
pub(super) fn file_link_count(file: &File) -> io::Result<u64> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, GetFileInformationByHandle,
    };

    let mut info = std::mem::MaybeUninit::<BY_HANDLE_FILE_INFORMATION>::zeroed();
    // SAFETY: valid owned file handle and properly aligned output struct.
    let ok = unsafe { GetFileInformationByHandle(file.as_raw_handle(), info.as_mut_ptr()) };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    let info = unsafe { info.assume_init() };
    Ok(u64::from(info.nNumberOfLinks))
}

#[cfg(not(any(unix, windows)))]
pub(super) fn file_link_count(_file: &File) -> io::Result<u64> {
    Ok(1)
}

pub(super) fn hash_file_with_progress(
    file: &mut File,
    expected_len: u64,
    on_progress: impl FnMut(u64),
) -> Result<[u8; 32], ErrorCode> {
    hash_file_with_progress_cancelable(file, expected_len, on_progress, || false)
}

pub(super) fn hash_file_with_progress_cancelable(
    file: &mut File,
    expected_len: u64,
    mut on_progress: impl FnMut(u64),
    is_cancelled: impl Fn() -> bool,
) -> Result<[u8; 32], ErrorCode> {
    if is_cancelled() {
        return Err(ErrorCode::Unspecified);
    }
    let meta = file.metadata().map_err(io_err)?;
    if !meta.is_file() || meta.len() != expected_len {
        return Err(ErrorCode::InvalidLength);
    }
    file.seek(SeekFrom::Start(0)).map_err(io_err)?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; BLOCK_SIZE as usize];
    let mut read_total = 0u64;
    loop {
        if is_cancelled() {
            return Err(ErrorCode::Unspecified);
        }
        let n = file.read(&mut buf).map_err(io_err)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        read_total = read_total.saturating_add(n as u64);
        on_progress(read_total);
    }
    if read_total != expected_len {
        return Err(ErrorCode::InvalidLength);
    }
    Ok(hasher.finalize().into())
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

pub(super) fn is_cross_device_error(err: &io::Error) -> bool {
    err.kind() == io::ErrorKind::CrossesDevices
}

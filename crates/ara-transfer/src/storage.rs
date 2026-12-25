//! Durable per-page bitmap persistence, single-writer lock, and atomic no-overwrite publication
//! for Contract 6 v2 multi-stream transfers.

use ara_proto::{
    ErrorCode, PeerId,
    file::{BLOCK_SIZE, CHUNK_SIZE, ChunkRange},
    file_v2::CHUNKS_PER_PAGE,
};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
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
    fn from_file(file: File) -> Self {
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

pub const BITMAP_BYTES_PER_PAGE: usize = (CHUNKS_PER_PAGE as usize) / 8; // 256 B
pub const METADATA_OVERHEAD_BYTES: u64 = 64 * 1024;

const BINDING_MAGIC: &[u8; 4] = b"ARM2";
const PAGE_MAGIC: &[u8; 4] = b"ARB2";
const INTENT_MAGIC: &[u8; 4] = b"ARI2";
const RECEIPT_MAGIC: &[u8; 4] = b"ARR2";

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

    #[repr(C)]
    struct FileTime {
        low: u32,
        high: u32,
    }

    #[repr(C)]
    struct ByHandleFileInformation {
        file_attributes: u32,
        creation_time: FileTime,
        last_access_time: FileTime,
        last_write_time: FileTime,
        volume_serial_number: u32,
        file_size_high: u32,
        file_size_low: u32,
        number_of_links: u32,
        file_index_high: u32,
        file_index_low: u32,
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetFileInformationByHandle(
            file: *mut std::ffi::c_void,
            info: *mut ByHandleFileInformation,
        ) -> i32;
    }

    let mut info = std::mem::MaybeUninit::<ByHandleFileInformation>::zeroed();
    // SAFETY: valid owned file handle and properly aligned output struct.
    let ok = unsafe { GetFileInformationByHandle(file.as_raw_handle(), info.as_mut_ptr()) };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    let info = unsafe { info.assume_init() };
    let file_index = (u128::from(info.file_index_high) << 32) | u128::from(info.file_index_low);
    Ok(FileIdentity {
        volume_id: u64::from(info.volume_serial_number),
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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct TransferTaskKey {
    pub network_id: [u8; 16],
    pub sender: PeerId,
    pub receiver: PeerId,
    pub transfer_id: u64,
}

impl TransferTaskKey {
    fn write_to(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.network_id);
        out.extend_from_slice(&self.sender.0);
        out.extend_from_slice(&self.receiver.0);
        out.extend_from_slice(&self.transfer_id.to_be_bytes());
    }

    fn read_from(buf: &mut &[u8]) -> Option<Self> {
        let network_id = take_array::<16>(buf)?;
        let sender = PeerId(take_array::<32>(buf)?);
        let receiver = PeerId(take_array::<32>(buf)?);
        let transfer_id = take_u64(buf)?;
        Some(Self {
            network_id,
            sender,
            receiver,
            transfer_id,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LocalPrincipalBinding {
    pub local_user_id: [u8; 32],
    pub target_dir_id: [u8; 32],
    pub target_name_hash: [u8; 32],
}

impl LocalPrincipalBinding {
    fn write_to(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.local_user_id);
        out.extend_from_slice(&self.target_dir_id);
        out.extend_from_slice(&self.target_name_hash);
    }

    fn read_from(buf: &mut &[u8]) -> Option<Self> {
        Some(Self {
            local_user_id: take_array::<32>(buf)?,
            target_dir_id: take_array::<32>(buf)?,
            target_name_hash: take_array::<32>(buf)?,
        })
    }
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
    let cs = u64::from(CHUNK_SIZE);
    (size / cs) + u64::from(!size.is_multiple_of(cs))
}

pub fn total_pages(size: u64) -> u64 {
    let chunks = total_chunks(size);
    (chunks / CHUNKS_PER_PAGE) + u64::from(!chunks.is_multiple_of(CHUNKS_PER_PAGE))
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

fn take_bytes<'a>(buf: &mut &'a [u8], len: usize) -> Option<&'a [u8]> {
    if buf.len() < len {
        return None;
    }
    let (head, tail) = buf.split_at(len);
    *buf = tail;
    Some(head)
}

fn take_array<const N: usize>(buf: &mut &[u8]) -> Option<[u8; N]> {
    take_bytes(buf, N)?.try_into().ok()
}

fn take_u16(buf: &mut &[u8]) -> Option<u16> {
    Some(u16::from_be_bytes(take_array::<2>(buf)?))
}

fn take_u64(buf: &mut &[u8]) -> Option<u64> {
    Some(u64::from_be_bytes(take_array::<8>(buf)?))
}

fn take_u128(buf: &mut &[u8]) -> Option<u128> {
    Some(u128::from_be_bytes(take_array::<16>(buf)?))
}

fn append_checksum(mut body: Vec<u8>) -> Vec<u8> {
    let digest = Sha256::digest(&body);
    body.extend_from_slice(&digest);
    body
}

fn verify_checksum<'a>(raw: &'a [u8], magic: &[u8; 4]) -> Option<&'a [u8]> {
    if raw.len() < magic.len() + 32 || &raw[..4] != magic {
        return None;
    }
    let (body, checksum) = raw.split_at(raw.len() - 32);
    if Sha256::digest(body)[..] != checksum[..] {
        return None;
    }
    Some(&body[4..])
}

fn sync_dir_if_supported(dir: &Path) -> io::Result<()> {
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

fn atomic_write_record(dir: &Path, name: &str, commit_seq: u64, bytes: &[u8]) -> io::Result<()> {
    let mut nonce = [0u8; 8];
    ara_identity::fill_secure_random(&mut nonce)
        .map_err(|_| io::Error::other("csprng unavailable for temp record"))?;
    let mut nonce_hex = String::with_capacity(nonce.len() * 2);
    for b in nonce {
        use std::fmt::Write;
        let _ = write!(nonce_hex, "{b:02x}");
    }
    let tmp_path = dir.join(format!("{name}.tmp-{commit_seq}-{nonce_hex}"));
    let final_path = dir.join(name);
    {
        let mut tmp = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)?;
        tmp.write_all(bytes)?;
        tmp.sync_all()?;
    }
    // Close handle before rename so Windows NTFS replaces cleanly.
    if let Err(err) = fs::rename(&tmp_path, &final_path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }
    sync_dir_if_supported(dir)
}

fn cleanup_stale_tmp_files(dir: &Path) {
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

fn io_err(_: io::Error) -> ErrorCode {
    ErrorCode::Unspecified
}

/// Durable bitmap for one manifest page (at most 2,048 chunks = 256 B bitmap).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PageBitmap {
    pub task_key: TransferTaskKey,
    pub page_index: u64,
    pub chunk_count: u16,
    pub commit_seq: u64,
    pub page_hashes_sha256: [u8; 32],
    pub bits: [u8; BITMAP_BYTES_PER_PAGE],
}

impl PageBitmap {
    pub fn empty(
        task_key: TransferTaskKey,
        page_index: u64,
        chunk_count: u16,
        page_hashes_sha256: [u8; 32],
    ) -> Result<Self, ErrorCode> {
        if chunk_count == 0 || u64::from(chunk_count) > CHUNKS_PER_PAGE {
            return Err(ErrorCode::InvalidLength);
        }
        Ok(Self {
            task_key,
            page_index,
            chunk_count,
            commit_seq: 0,
            page_hashes_sha256,
            bits: [0u8; BITMAP_BYTES_PER_PAGE],
        })
    }

    pub fn is_set(&self, local_idx: usize) -> bool {
        if local_idx >= usize::from(self.chunk_count) {
            return false;
        }
        (self.bits[local_idx / 8] & (1u8 << (local_idx % 8))) != 0
    }

    pub fn set(&mut self, local_idx: usize, value: bool) -> Result<(), ErrorCode> {
        if local_idx >= usize::from(self.chunk_count) {
            return Err(ErrorCode::InvalidFrame);
        }
        let mask = 1u8 << (local_idx % 8);
        if value {
            self.bits[local_idx / 8] |= mask;
        } else {
            self.bits[local_idx / 8] &= !mask;
        }
        Ok(())
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(4 + 88 + 8 + 2 + 8 + 32 + BITMAP_BYTES_PER_PAGE + 32);
        out.extend_from_slice(PAGE_MAGIC);
        self.task_key.write_to(&mut out);
        out.extend_from_slice(&self.page_index.to_be_bytes());
        out.extend_from_slice(&self.chunk_count.to_be_bytes());
        out.extend_from_slice(&self.commit_seq.to_be_bytes());
        out.extend_from_slice(&self.page_hashes_sha256);
        out.extend_from_slice(&self.bits);
        append_checksum(out)
    }

    pub fn decode(raw: &[u8]) -> Result<Self, ErrorCode> {
        let mut body = verify_checksum(raw, PAGE_MAGIC).ok_or(ErrorCode::InvalidFrame)?;
        let task_key = TransferTaskKey::read_from(&mut body).ok_or(ErrorCode::InvalidFrame)?;
        let page_index = take_u64(&mut body).ok_or(ErrorCode::InvalidFrame)?;
        let chunk_count = take_u16(&mut body).ok_or(ErrorCode::InvalidFrame)?;
        let commit_seq = take_u64(&mut body).ok_or(ErrorCode::InvalidFrame)?;
        let page_hashes_sha256 = take_array::<32>(&mut body).ok_or(ErrorCode::InvalidFrame)?;
        let bits = take_array::<BITMAP_BYTES_PER_PAGE>(&mut body).ok_or(ErrorCode::InvalidFrame)?;
        if !body.is_empty() || chunk_count == 0 || u64::from(chunk_count) > CHUNKS_PER_PAGE {
            return Err(ErrorCode::InvalidFrame);
        }
        // Reject non-zero unused tail bits.
        for idx in usize::from(chunk_count)..(BITMAP_BYTES_PER_PAGE * 8) {
            if (bits[idx / 8] & (1u8 << (idx % 8))) != 0 {
                return Err(ErrorCode::InvalidFrame);
            }
        }
        Ok(Self {
            task_key,
            page_index,
            chunk_count,
            commit_seq,
            page_hashes_sha256,
            bits,
        })
    }

    pub fn persisted_ranges(&self) -> Vec<ChunkRange> {
        let base = self.page_index * CHUNKS_PER_PAGE;
        let mut out = Vec::new();
        let mut start: Option<u64> = None;
        for i in 0..usize::from(self.chunk_count) {
            let chunk = base + i as u64;
            match (start, self.is_set(i)) {
                (None, true) => start = Some(chunk),
                (Some(s), false) => {
                    out.push(ChunkRange {
                        start: s,
                        end_exclusive: chunk,
                    });
                    start = None;
                }
                _ => {}
            }
        }
        if let Some(s) = start {
            out.push(ChunkRange {
                start: s,
                end_exclusive: base + u64::from(self.chunk_count),
            });
        }
        out
    }

    pub fn missing_chunks(&self) -> Vec<u64> {
        let base = self.page_index * CHUNKS_PER_PAGE;
        (0..usize::from(self.chunk_count))
            .filter(|&i| !self.is_set(i))
            .map(|i| base + i as u64)
            .collect()
    }

    pub fn persisted_bytes(&self, size: u64) -> u64 {
        let base = self.page_index * CHUNKS_PER_PAGE;
        let mut total = 0u64;
        for i in 0..usize::from(self.chunk_count) {
            if self.is_set(i)
                && let Some(len) = chunk_len(size, base + i as u64)
            {
                total = total.saturating_add(len as u64);
            }
        }
        total
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TaskBindingRecord {
    pub task_key: TransferTaskKey,
    pub size: u64,
    pub sha256: [u8; 32],
    pub principal: LocalPrincipalBinding,
    pub staging_file_id: FileIdentity,
    pub highest_attempt: u64,
    pub commit_seq: u64,
}

impl TaskBindingRecord {
    fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(280);
        out.extend_from_slice(BINDING_MAGIC);
        self.task_key.write_to(&mut out);
        out.extend_from_slice(&self.size.to_be_bytes());
        out.extend_from_slice(&self.sha256);
        self.principal.write_to(&mut out);
        out.extend_from_slice(&self.staging_file_id.volume_id.to_be_bytes());
        out.extend_from_slice(&self.staging_file_id.file_id.to_be_bytes());
        out.extend_from_slice(&self.highest_attempt.to_be_bytes());
        out.extend_from_slice(&self.commit_seq.to_be_bytes());
        append_checksum(out)
    }

    fn decode(raw: &[u8]) -> Result<Self, ErrorCode> {
        let mut body = verify_checksum(raw, BINDING_MAGIC).ok_or(ErrorCode::InvalidFrame)?;
        let task_key = TransferTaskKey::read_from(&mut body).ok_or(ErrorCode::InvalidFrame)?;
        let size = take_u64(&mut body).ok_or(ErrorCode::InvalidFrame)?;
        let sha256 = take_array::<32>(&mut body).ok_or(ErrorCode::InvalidFrame)?;
        let principal =
            LocalPrincipalBinding::read_from(&mut body).ok_or(ErrorCode::InvalidFrame)?;
        let volume_id = take_u64(&mut body).ok_or(ErrorCode::InvalidFrame)?;
        let file_id = take_u128(&mut body).ok_or(ErrorCode::InvalidFrame)?;
        let highest_attempt = take_u64(&mut body).ok_or(ErrorCode::InvalidFrame)?;
        let commit_seq = take_u64(&mut body).ok_or(ErrorCode::InvalidFrame)?;
        if !body.is_empty() || task_key.transfer_id == 0 || highest_attempt == 0 {
            return Err(ErrorCode::InvalidFrame);
        }
        Ok(Self {
            task_key,
            size,
            sha256,
            principal,
            staging_file_id: FileIdentity { volume_id, file_id },
            highest_attempt,
            commit_seq,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PublishIntent {
    pub task_key: TransferTaskKey,
    pub size: u64,
    pub sha256: [u8; 32],
    pub principal: LocalPrincipalBinding,
    pub staging_file_id: FileIdentity,
    pub attempt: u64,
}

impl PublishIntent {
    fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(280);
        out.extend_from_slice(INTENT_MAGIC);
        self.task_key.write_to(&mut out);
        out.extend_from_slice(&self.size.to_be_bytes());
        out.extend_from_slice(&self.sha256);
        self.principal.write_to(&mut out);
        out.extend_from_slice(&self.staging_file_id.volume_id.to_be_bytes());
        out.extend_from_slice(&self.staging_file_id.file_id.to_be_bytes());
        out.extend_from_slice(&self.attempt.to_be_bytes());
        append_checksum(out)
    }

    fn decode(raw: &[u8]) -> Result<Self, ErrorCode> {
        let mut body = verify_checksum(raw, INTENT_MAGIC).ok_or(ErrorCode::InvalidFrame)?;
        let task_key = TransferTaskKey::read_from(&mut body).ok_or(ErrorCode::InvalidFrame)?;
        let size = take_u64(&mut body).ok_or(ErrorCode::InvalidFrame)?;
        let sha256 = take_array::<32>(&mut body).ok_or(ErrorCode::InvalidFrame)?;
        let principal =
            LocalPrincipalBinding::read_from(&mut body).ok_or(ErrorCode::InvalidFrame)?;
        let volume_id = take_u64(&mut body).ok_or(ErrorCode::InvalidFrame)?;
        let file_id = take_u128(&mut body).ok_or(ErrorCode::InvalidFrame)?;
        let attempt = take_u64(&mut body).ok_or(ErrorCode::InvalidFrame)?;
        if !body.is_empty() || task_key.transfer_id == 0 || attempt == 0 {
            return Err(ErrorCode::InvalidFrame);
        }
        Ok(Self {
            task_key,
            size,
            sha256,
            principal,
            staging_file_id: FileIdentity { volume_id, file_id },
            attempt,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PublishReceipt {
    pub task_key: TransferTaskKey,
    pub size: u64,
    pub sha256: [u8; 32],
    pub principal: LocalPrincipalBinding,
    pub published_file_id: FileIdentity,
    pub attempt: u64,
}

impl PublishReceipt {
    fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(280);
        out.extend_from_slice(RECEIPT_MAGIC);
        self.task_key.write_to(&mut out);
        out.extend_from_slice(&self.size.to_be_bytes());
        out.extend_from_slice(&self.sha256);
        self.principal.write_to(&mut out);
        out.extend_from_slice(&self.published_file_id.volume_id.to_be_bytes());
        out.extend_from_slice(&self.published_file_id.file_id.to_be_bytes());
        out.extend_from_slice(&self.attempt.to_be_bytes());
        append_checksum(out)
    }

    fn decode(raw: &[u8]) -> Result<Self, ErrorCode> {
        let mut body = verify_checksum(raw, RECEIPT_MAGIC).ok_or(ErrorCode::InvalidFrame)?;
        let task_key = TransferTaskKey::read_from(&mut body).ok_or(ErrorCode::InvalidFrame)?;
        let size = take_u64(&mut body).ok_or(ErrorCode::InvalidFrame)?;
        let sha256 = take_array::<32>(&mut body).ok_or(ErrorCode::InvalidFrame)?;
        let principal =
            LocalPrincipalBinding::read_from(&mut body).ok_or(ErrorCode::InvalidFrame)?;
        let volume_id = take_u64(&mut body).ok_or(ErrorCode::InvalidFrame)?;
        let file_id = take_u128(&mut body).ok_or(ErrorCode::InvalidFrame)?;
        let attempt = take_u64(&mut body).ok_or(ErrorCode::InvalidFrame)?;
        if !body.is_empty() || task_key.transfer_id == 0 || attempt == 0 {
            return Err(ErrorCode::InvalidFrame);
        }
        Ok(Self {
            task_key,
            size,
            sha256,
            principal,
            published_file_id: FileIdentity { volume_id, file_id },
            attempt,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(clippy::large_enum_variant)]
pub enum StoreRecoveryState {
    Unpublished,
    Published(PublishReceipt),
    PublishConflict,
}

fn hash_file_with_progress(
    file: &mut File,
    expected_len: u64,
    mut on_progress: impl FnMut(u64),
) -> Result<[u8; 32], ErrorCode> {
    let meta = file.metadata().map_err(io_err)?;
    if !meta.is_file() || meta.len() != expected_len {
        return Err(ErrorCode::InvalidLength);
    }
    file.seek(SeekFrom::Start(0)).map_err(io_err)?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; BLOCK_SIZE as usize];
    let mut read_total = 0u64;
    loop {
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

/// Exclusive single-writer durable store for one receiving multi-stream transfer task.
/// Holds an OS-managed `File::try_lock()` for its entire lifetime so crashed processes
/// release the lock automatically without unlink TOCTOU races.
pub struct ReceiverTaskStore {
    dir: PathBuf,
    _lock: File,
    binding: TaskBindingRecord,
    staging_path: PathBuf,
    staging: Option<File>,
}

fn is_cross_device_error(err: &io::Error) -> bool {
    if err.kind() == io::ErrorKind::CrossesDevices {
        return true;
    }
    #[cfg(unix)]
    if err.raw_os_error() == Some(18) {
        return true;
    }
    #[cfg(windows)]
    if err.raw_os_error() == Some(17) {
        return true;
    }
    false
}

impl ReceiverTaskStore {
    pub fn open_or_create(
        dir: PathBuf,
        task_key: TransferTaskKey,
        size: u64,
        sha256: [u8; 32],
        principal: LocalPrincipalBinding,
        attempt: u64,
    ) -> Result<Self, ErrorCode> {
        if task_key.transfer_id == 0 || attempt == 0 {
            return Err(ErrorCode::InvalidFrame);
        }
        fs::create_dir_all(&dir).map_err(io_err)?;
        let lock_file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(dir.join("lock.bin"))
            .map_err(io_err)?;
        lock_file.try_lock().map_err(|_| ErrorCode::Busy)?;
        cleanup_stale_tmp_files(&dir);

        let staging_path = dir.join("staging.part");
        let binding_path = dir.join("binding.bin");

        if binding_path.try_exists().map_err(io_err)? {
            let raw = fs::read(&binding_path).map_err(io_err)?;
            let mut binding = TaskBindingRecord::decode(&raw)?;
            if binding.task_key != task_key
                || binding.size != size
                || binding.sha256 != sha256
                || binding.principal != principal
            {
                return Err(ErrorCode::Forbidden);
            }
            if attempt <= binding.highest_attempt {
                return Err(ErrorCode::Replay);
            }
            let staging = if staging_path.try_exists().map_err(io_err)? {
                let staging = OpenOptions::new()
                    .read(true)
                    .write(true)
                    .open(&staging_path)
                    .map_err(io_err)?;
                let id = file_identity(&staging).map_err(io_err)?;
                if id != binding.staging_file_id {
                    return Err(ErrorCode::Forbidden);
                }
                let meta = staging.metadata().map_err(io_err)?;
                if !meta.is_file() || meta.len() > size {
                    return Err(ErrorCode::InvalidLength);
                }
                Some(staging)
            } else if dir.join("publish.receipt").try_exists().map_err(io_err)?
                || dir.join("publish.intent").try_exists().map_err(io_err)?
            {
                // staging.part is unlinked once published; keep handle absent so receipt-shortcut reopens succeed.
                None
            } else {
                return Err(ErrorCode::NotFound);
            };
            binding.highest_attempt = attempt;
            binding.commit_seq = binding.commit_seq.checked_add(1).ok_or(ErrorCode::Busy)?;
            atomic_write_record(&dir, "binding.bin", binding.commit_seq, &binding.encode())
                .map_err(io_err)?;
            Ok(Self {
                dir,
                _lock: lock_file,
                binding,
                staging_path,
                staging,
            })
        } else {
            // Never silently overwrite an existing orphan staging file without a binding.
            if staging_path.try_exists().map_err(io_err)? {
                return Err(ErrorCode::Forbidden);
            }
            let staging = OpenOptions::new()
                .read(true)
                .write(true)
                .create_new(true)
                .open(&staging_path)
                .map_err(io_err)?;
            staging.sync_all().map_err(io_err)?;
            let staging_file_id = file_identity(&staging).map_err(io_err)?;
            let binding = TaskBindingRecord {
                task_key,
                size,
                sha256,
                principal,
                staging_file_id,
                highest_attempt: attempt,
                commit_seq: 1,
            };
            atomic_write_record(&dir, "binding.bin", binding.commit_seq, &binding.encode())
                .map_err(io_err)?;
            Ok(Self {
                dir,
                _lock: lock_file,
                binding,
                staging_path,
                staging: Some(staging),
            })
        }
    }

    pub fn binding(&self) -> &TaskBindingRecord {
        &self.binding
    }

    pub fn staging_path(&self) -> &Path {
        &self.staging_path
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Pre-allocate `staging.part` to the exact target size to avoid fragmented writes and metadata churn.
    pub fn preallocate_staging(&mut self) -> Result<(), ErrorCode> {
        let staging = self.staging.as_mut().ok_or(ErrorCode::Forbidden)?;
        let meta = staging.metadata().map_err(io_err)?;
        if !meta.is_file() || meta.len() > self.binding.size {
            return Err(ErrorCode::InvalidLength);
        }
        if meta.len() < self.binding.size {
            staging.set_len(self.binding.size).map_err(io_err)?;
        }
        Ok(())
    }

    /// Duplicate the staging handle for concurrent positional chunk writes.
    /// Callers MUST drop all returned `StagingWriter` clones before calling `publish_verified`.
    pub fn staging_writer(&self) -> Result<StagingWriter, ErrorCode> {
        let staging = self.staging.as_ref().ok_or(ErrorCode::Forbidden)?;
        Ok(StagingWriter::from_file(
            staging.try_clone().map_err(io_err)?,
        ))
    }

    /// Flush buffered chunk writes (`sync_data`) and atomically persist the page bitmap.
    pub fn checkpoint_page(&mut self, bitmap: &mut PageBitmap) -> Result<(), ErrorCode> {
        let staging = self.staging.as_mut().ok_or(ErrorCode::Forbidden)?;
        staging.sync_data().map_err(io_err)?;
        self.save_page_bitmap(bitmap)
    }

    fn page_file_name(page_index: u64) -> String {
        format!("page-{page_index}.bmp")
    }

    fn load_intent(&self) -> Result<Option<PublishIntent>, ErrorCode> {
        let path = self.dir.join("publish.intent");
        if !path.try_exists().map_err(io_err)? {
            return Ok(None);
        }
        let intent = PublishIntent::decode(&fs::read(path).map_err(io_err)?)?;
        if intent.task_key != self.binding.task_key
            || intent.size != self.binding.size
            || intent.sha256 != self.binding.sha256
            || intent.principal != self.binding.principal
            || intent.staging_file_id != self.binding.staging_file_id
        {
            return Err(ErrorCode::Forbidden);
        }
        Ok(Some(intent))
    }

    fn load_receipt(&self) -> Result<Option<PublishReceipt>, ErrorCode> {
        let path = self.dir.join("publish.receipt");
        if !path.try_exists().map_err(io_err)? {
            return Ok(None);
        }
        let receipt = PublishReceipt::decode(&fs::read(path).map_err(io_err)?)?;
        if receipt.task_key != self.binding.task_key
            || receipt.size != self.binding.size
            || receipt.sha256 != self.binding.sha256
            || receipt.principal != self.binding.principal
            || receipt.published_file_id != self.binding.staging_file_id
        {
            return Err(ErrorCode::Forbidden);
        }
        Ok(Some(receipt))
    }

    fn write_receipt(&mut self, receipt: &PublishReceipt) -> Result<(), ErrorCode> {
        self.binding.commit_seq = self
            .binding
            .commit_seq
            .checked_add(1)
            .ok_or(ErrorCode::Busy)?;
        atomic_write_record(
            &self.dir,
            "publish.receipt",
            self.binding.commit_seq,
            &receipt.encode(),
        )
        .map_err(io_err)
    }

    /// Reconcile publish intent / receipt against the actual destination file identity and hash.
    /// Same name + same SHA-256 with a DIFFERENT `FileIdentity` is reported as `PublishConflict`.
    pub fn reconcile_on_open(&mut self, dest_path: &Path) -> Result<StoreRecoveryState, ErrorCode> {
        if let Some(receipt) = self.load_receipt()? {
            return Ok(StoreRecoveryState::Published(receipt));
        }
        let Some(intent) = self.load_intent()? else {
            return Ok(StoreRecoveryState::Unpublished);
        };
        let meta = match fs::symlink_metadata(dest_path) {
            Ok(m) => m,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                return Ok(StoreRecoveryState::Unpublished);
            }
            Err(e) => return Err(io_err(e)),
        };
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Ok(StoreRecoveryState::PublishConflict);
        }
        let mut dest = OpenOptions::new()
            .read(true)
            .open(dest_path)
            .map_err(io_err)?;
        let actual_id = file_identity(&dest).map_err(io_err)?;
        if actual_id != intent.staging_file_id {
            return Ok(StoreRecoveryState::PublishConflict);
        }
        let actual_hash = hash_file_with_progress(&mut dest, intent.size, |_| {})?;
        if actual_hash != intent.sha256 {
            return Ok(StoreRecoveryState::PublishConflict);
        }
        if let Some(parent) = dest_path.parent() {
            sync_dir_if_supported(parent).map_err(io_err)?;
        }
        let receipt = PublishReceipt {
            task_key: intent.task_key,
            size: intent.size,
            sha256: intent.sha256,
            principal: intent.principal,
            published_file_id: actual_id,
            attempt: intent.attempt,
        };
        self.write_receipt(&receipt)?;
        Ok(StoreRecoveryState::Published(receipt))
    }

    pub fn load_page_bitmap(&self, page_index: u64) -> Result<Option<PageBitmap>, ErrorCode> {
        let count =
            page_chunk_count(self.binding.size, page_index).ok_or(ErrorCode::InvalidFrame)?;
        let path = self.dir.join(Self::page_file_name(page_index));
        if !path.try_exists().map_err(io_err)? {
            return Ok(None);
        }
        let raw = fs::read(path).map_err(io_err)?;
        let Ok(bitmap) = PageBitmap::decode(&raw) else {
            // Corrupt bitmap is ignored so chunks are re-verified from staging.
            return Ok(None);
        };
        if bitmap.task_key != self.binding.task_key
            || bitmap.page_index != page_index
            || bitmap.chunk_count != count
        {
            return Err(ErrorCode::Forbidden);
        }
        Ok(Some(bitmap))
    }

    pub fn save_page_bitmap(&mut self, bitmap: &mut PageBitmap) -> Result<(), ErrorCode> {
        self.binding.commit_seq = self
            .binding
            .commit_seq
            .checked_add(1)
            .ok_or(ErrorCode::Busy)?;
        bitmap.commit_seq = self.binding.commit_seq;
        atomic_write_record(
            &self.dir,
            &Self::page_file_name(bitmap.page_index),
            bitmap.commit_seq,
            &bitmap.encode(),
        )
        .map_err(io_err)
    }

    /// Re-verify persisted and complete-length candidate chunks in `staging.part` against
    /// `hashes`, commit the verified bitmap atomically, and return ascending `HaveRanges`.
    pub fn verify_page_against_manifest(
        &mut self,
        page_index: u64,
        hashes: &[u8],
        mut on_progress: impl FnMut(u64),
    ) -> Result<(PageBitmap, Vec<ChunkRange>), ErrorCode> {
        let expected_count =
            page_chunk_count(self.binding.size, page_index).ok_or(ErrorCode::InvalidFrame)?;
        if hashes.len() != usize::from(expected_count) * 32 {
            return Err(ErrorCode::InvalidLength);
        }
        let page_hashes_sha256: [u8; 32] = Sha256::digest(hashes).into();
        let staging = self.staging.as_mut().ok_or(ErrorCode::Forbidden)?;
        let existing_len = staging.metadata().map_err(io_err)?.len();
        if existing_len > 0 {
            staging.sync_data().map_err(io_err)?;
        }

        let prior = self.load_page_bitmap(page_index)?;
        let prior_commit = prior.as_ref().map_or(0, |b| b.commit_seq);
        let mut bitmap = PageBitmap::empty(
            self.binding.task_key,
            page_index,
            expected_count,
            page_hashes_sha256,
        )?;
        bitmap.commit_seq = prior_commit;

        let base_chunk = page_index * CHUNKS_PER_PAGE;
        let mut buf = vec![0u8; CHUNK_SIZE as usize];
        let mut verified_bytes = 0u64;
        let mut dirty = prior.is_none()
            || prior
                .as_ref()
                .is_some_and(|p| p.page_hashes_sha256 != page_hashes_sha256);

        let staging = self.staging.as_mut().ok_or(ErrorCode::Forbidden)?;
        for i in 0..usize::from(expected_count) {
            let chunk = base_chunk + i as u64;
            let clen = chunk_len(self.binding.size, chunk).ok_or(ErrorCode::InvalidFrame)?;
            let start = chunk * u64::from(CHUNK_SIZE);
            let end = start + clen as u64;
            let was_set = prior.as_ref().is_some_and(|p| p.is_set(i));

            if end <= existing_len {
                staging.seek(SeekFrom::Start(start)).map_err(io_err)?;
                staging.read_exact(&mut buf[..clen]).map_err(io_err)?;
                let digest = Sha256::digest(&buf[..clen]);
                let expected_hash = &hashes[i * 32..(i + 1) * 32];
                if digest[..] == expected_hash[..] {
                    bitmap.set(i, true)?;
                    verified_bytes = verified_bytes.saturating_add(clen as u64);
                    on_progress(verified_bytes);
                    if !was_set {
                        dirty = true;
                    }
                    continue;
                }
            }
            if was_set {
                dirty = true;
            }
        }

        if dirty {
            self.save_page_bitmap(&mut bitmap)?;
        }
        let ranges = bitmap.persisted_ranges();
        Ok((bitmap, ranges))
    }

    /// Write one chunk's blocks at exact checked offsets, sync, read back from disk to verify
    /// SHA-256, and atomically commit the page bitmap.
    pub fn write_and_commit_chunk(
        &mut self,
        bitmap: &mut PageBitmap,
        chunk: u64,
        expected_hash: &[u8; 32],
        blocks: &[(u32, &[u8])],
    ) -> Result<usize, ErrorCode> {
        let base_chunk = bitmap.page_index * CHUNKS_PER_PAGE;
        let local_idx = chunk
            .checked_sub(base_chunk)
            .and_then(|v| usize::try_from(v).ok())
            .ok_or(ErrorCode::InvalidFrame)?;
        if local_idx >= usize::from(bitmap.chunk_count) {
            return Err(ErrorCode::InvalidFrame);
        }
        let clen = chunk_len(self.binding.size, chunk).ok_or(ErrorCode::InvalidFrame)?;
        let chunk_start = chunk * u64::from(CHUNK_SIZE);

        let mut expected_offset = 0u32;
        let staging = self.staging.as_mut().ok_or(ErrorCode::Forbidden)?;
        for &(offset, data) in blocks {
            let blen =
                block_len(self.binding.size, chunk, offset).ok_or(ErrorCode::InvalidFrame)?;
            if offset != expected_offset || data.len() != blen {
                return Err(ErrorCode::InvalidFrame);
            }
            staging
                .seek(SeekFrom::Start(chunk_start + u64::from(offset)))
                .map_err(io_err)?;
            staging.write_all(data).map_err(io_err)?;
            expected_offset = expected_offset
                .checked_add(blen as u32)
                .ok_or(ErrorCode::InvalidLength)?;
        }
        if expected_offset as usize != clen {
            return Err(ErrorCode::InvalidLength);
        }
        staging.sync_all().map_err(io_err)?;

        let mut verify_buf = vec![0u8; clen];
        staging.seek(SeekFrom::Start(chunk_start)).map_err(io_err)?;
        staging.read_exact(&mut verify_buf).map_err(io_err)?;
        if Sha256::digest(&verify_buf)[..] != expected_hash[..] {
            return Err(ErrorCode::InvalidFrame);
        }
        bitmap.set(local_idx, true)?;
        self.save_page_bitmap(bitmap)?;
        Ok(clen)
    }

    /// Write raw bytes at an arbitrary offset without syncing or updating any bitmap (used by tests
    /// to model torn/unsynced writes).
    pub fn write_staging_raw(
        &mut self,
        offset: u64,
        data: &[u8],
        sync: bool,
    ) -> Result<(), ErrorCode> {
        let staging = self.staging.as_mut().ok_or(ErrorCode::Forbidden)?;
        staging.seek(SeekFrom::Start(offset)).map_err(io_err)?;
        staging.write_all(data).map_err(io_err)?;
        if sync {
            staging.sync_all().map_err(io_err)?;
        }
        Ok(())
    }

    /// Verify full staged contents, check live auth, persist `publish.intent`, perform atomic
    /// no-overwrite `hard_link` publication, sync directory, and persist `publish.receipt`.
    pub fn publish_verified(
        &mut self,
        dest_path: &Path,
        attempt: u64,
        final_auth_check: impl FnOnce() -> Result<(), ErrorCode>,
        on_progress: impl FnMut(u64),
    ) -> Result<PublishReceipt, ErrorCode> {
        if self.load_receipt()?.is_some() {
            return Err(ErrorCode::Forbidden);
        }
        // Ensure every page bitmap reports zero missing chunks (0-byte file has 0 pages).
        let pages = total_pages(self.binding.size);
        for page_index in 0..pages {
            let Some(bitmap) = self.load_page_bitmap(page_index)? else {
                return Err(ErrorCode::InvalidFrame);
            };
            if !bitmap.missing_chunks().is_empty() {
                return Err(ErrorCode::InvalidFrame);
            }
        }
        let staging = self.staging.as_mut().ok_or(ErrorCode::Forbidden)?;
        let actual_id = file_identity(staging).map_err(io_err)?;
        if actual_id != self.binding.staging_file_id {
            return Err(ErrorCode::Forbidden);
        }
        staging.sync_all().map_err(io_err)?;
        let digest = hash_file_with_progress(staging, self.binding.size, on_progress)?;
        if digest != self.binding.sha256 {
            return Err(ErrorCode::InvalidFrame);
        }
        final_auth_check()?;

        let intent = PublishIntent {
            task_key: self.binding.task_key,
            size: self.binding.size,
            sha256: self.binding.sha256,
            principal: self.binding.principal,
            staging_file_id: actual_id,
            attempt,
        };
        self.binding.commit_seq = self
            .binding
            .commit_seq
            .checked_add(1)
            .ok_or(ErrorCode::Busy)?;
        atomic_write_record(
            &self.dir,
            "publish.intent",
            self.binding.commit_seq,
            &intent.encode(),
        )
        .map_err(io_err)?;

        let mut published_id = actual_id;
        match fs::hard_link(&self.staging_path, dest_path) {
            Ok(()) => {}
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {
                // Never overwrite an existing destination file.
                return Err(ErrorCode::Forbidden);
            }
            Err(err) if is_cross_device_error(&err) => {
                let parent = dest_path.parent().ok_or(ErrorCode::InvalidFrame)?;
                let mut rand_suffix = [0u8; 8];
                ara_identity::fill_secure_random(&mut rand_suffix)?;
                let tmp_path = parent.join(format!(
                    ".ara-pub-{}-{attempt}-{:016x}.tmp",
                    self.binding.task_key.transfer_id,
                    u64::from_be_bytes(rand_suffix)
                ));
                let mut tmp = OpenOptions::new()
                    .read(true)
                    .write(true)
                    .create_new(true)
                    .open(&tmp_path)
                    .map_err(io_err)?;
                let staging = self.staging.as_mut().ok_or(ErrorCode::Forbidden)?;
                let copy_res = (|| -> io::Result<FileIdentity> {
                    staging.seek(SeekFrom::Start(0))?;
                    io::copy(staging, &mut tmp)?;
                    tmp.sync_all()?;
                    file_identity(&tmp)
                })();
                let copy_id = match copy_res {
                    Ok(id) => id,
                    Err(e) => {
                        drop(tmp);
                        let _ = fs::remove_file(&tmp_path);
                        return Err(io_err(e));
                    }
                };
                drop(tmp);
                let next_seq = self
                    .binding
                    .commit_seq
                    .checked_add(1)
                    .ok_or(ErrorCode::Busy)?;
                let mut updated_intent = intent;
                updated_intent.staging_file_id = copy_id;
                atomic_write_record(
                    &self.dir,
                    "publish.intent",
                    next_seq,
                    &updated_intent.encode(),
                )
                .map_err(|e| {
                    let _ = fs::remove_file(&tmp_path);
                    io_err(e)
                })?;
                let link_res = fs::hard_link(&tmp_path, dest_path);
                let _ = fs::remove_file(&tmp_path);
                match link_res {
                    Ok(()) => {
                        published_id = copy_id;
                        self.binding.staging_file_id = copy_id;
                        self.binding.commit_seq = next_seq;
                        atomic_write_record(
                            &self.dir,
                            "binding.bin",
                            self.binding.commit_seq,
                            &self.binding.encode(),
                        )
                        .map_err(io_err)?;
                    }
                    Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                        return Err(ErrorCode::Forbidden);
                    }
                    Err(e) => return Err(io_err(e)),
                }
            }
            Err(_) => return Err(ErrorCode::Unspecified),
        }
        if let Some(parent) = dest_path.parent() {
            sync_dir_if_supported(parent).map_err(io_err)?;
        }
        let receipt = PublishReceipt {
            task_key: self.binding.task_key,
            size: self.binding.size,
            sha256: self.binding.sha256,
            principal: self.binding.principal,
            published_file_id: published_id,
            attempt,
        };
        self.write_receipt(&receipt)?;
        // Drop handle before unlink (required on Windows) so staging.part does not leak a hardlink.
        self.staging = None;
        let _ = fs::remove_file(&self.staging_path);
        Ok(receipt)
    }

    /// Record a publish intent directly without linking (used to test crash-recovery windows).
    pub fn record_publish_intent_for_test(&mut self, attempt: u64) -> Result<(), ErrorCode> {
        let intent = PublishIntent {
            task_key: self.binding.task_key,
            size: self.binding.size,
            sha256: self.binding.sha256,
            principal: self.binding.principal,
            staging_file_id: self.binding.staging_file_id,
            attempt,
        };
        self.binding.commit_seq = self
            .binding
            .commit_seq
            .checked_add(1)
            .ok_or(ErrorCode::Busy)?;
        atomic_write_record(
            &self.dir,
            "publish.intent",
            self.binding.commit_seq,
            &intent.encode(),
        )
        .map_err(io_err)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_temp_dir(label: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "ara-storage-{label}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn batched_checkpoint_writes_verifies_and_never_overwrites() {
        let dir = test_temp_dir("batched");
        let state_dir = dir.join("state");
        let dest = dir.join("out.bin");
        let cs = CHUNK_SIZE as usize;
        let data: Vec<u8> = (0..(cs + 1234)).map(|i| (i * 31 % 251) as u8).collect();
        let full_hash: [u8; 32] = Sha256::digest(&data).into();
        let c0_hash: [u8; 32] = Sha256::digest(&data[..cs]).into();
        let c1_hash: [u8; 32] = Sha256::digest(&data[cs..]).into();
        let mut hashes = Vec::with_capacity(64);
        hashes.extend_from_slice(&c0_hash);
        hashes.extend_from_slice(&c1_hash);

        let key = TransferTaskKey {
            network_id: [1; 16],
            sender: PeerId([2; 32]),
            receiver: PeerId([3; 32]),
            transfer_id: 42,
        };
        let principal = LocalPrincipalBinding {
            local_user_id: [4; 32],
            target_dir_id: [5; 32],
            target_name_hash: [6; 32],
        };
        let mut store = ReceiverTaskStore::open_or_create(
            state_dir,
            key,
            data.len() as u64,
            full_hash,
            principal,
            1,
        )
        .unwrap();
        store.preallocate_staging().unwrap();
        let (mut bmp, _) = store
            .verify_page_against_manifest(0, &hashes, |_| {})
            .unwrap();
        let writer = store.staging_writer().unwrap();

        // Corrupt chunk payload must fail in-memory hash verification before writing.
        let mut bad = data[cs..].to_vec();
        bad[0] ^= 0x55;
        assert_eq!(
            write_chunk_positional(&writer, data.len() as u64, 1, &c1_hash, &bad),
            Err(ErrorCode::InvalidFrame)
        );
        // Write out of order positionally.
        assert_eq!(
            write_chunk_positional(&writer, data.len() as u64, 1, &c1_hash, &data[cs..]),
            Ok(1234)
        );
        assert_eq!(
            write_chunk_positional(&writer, data.len() as u64, 0, &c0_hash, &data[..cs]),
            Ok(cs)
        );
        drop(writer);
        bmp.set(0, true).unwrap();
        bmp.set(1, true).unwrap();
        store.checkpoint_page(&mut bmp).unwrap();
        let _receipt = store.publish_verified(&dest, 1, || Ok(()), |_| {}).unwrap();
        assert_eq!(fs::read(&dest).unwrap(), data);
        // Already-published file cannot be overwritten.
        assert_eq!(
            store.publish_verified(&dest, 1, || Ok(()), |_| {}),
            Err(ErrorCode::Forbidden)
        );
        let _ = fs::remove_dir_all(dir);
    }
}

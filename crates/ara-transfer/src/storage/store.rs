use ara_proto::{
    ErrorCode,
    file::{CHUNK_SIZE, ChunkRange},
    file_v2::CHUNKS_PER_PAGE,
};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
};

use super::{
    io::{
        FileIdentity, StagingWriter, atomic_write_record, block_len, chunk_len,
        cleanup_stale_tmp_files, file_identity, hash_file_with_progress, io_err,
        is_cross_device_error, page_chunk_count, sync_dir_if_supported, total_pages,
    },
    records::{
        LocalPrincipalBinding, PageBitmap, PublishIntent, PublishReceipt, StoreRecoveryState,
        TaskBindingRecord, TransferTaskKey,
    },
};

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

/// Read the persisted `highest_attempt` for an existing task store without modifying or locking it.
pub fn peek_highest_attempt(dir: &Path) -> Option<u64> {
    let raw = fs::read(dir.join("binding.bin")).ok()?;
    let binding = TaskBindingRecord::decode(&raw).ok()?;
    Some(binding.highest_attempt)
}

impl ReceiverTaskStore {
    pub(crate) fn map_io_err(err: io::Error) -> ErrorCode {
        if err.kind() == io::ErrorKind::StorageFull {
            return ErrorCode::Busy;
        }
        #[cfg(unix)]
        if matches!(err.raw_os_error(), Some(28 | 69 | 122)) {
            return ErrorCode::Busy;
        }
        #[cfg(windows)]
        if matches!(err.raw_os_error(), Some(39 | 112)) {
            return ErrorCode::Busy;
        }
        match err.kind() {
            io::ErrorKind::PermissionDenied => ErrorCode::Forbidden,
            io::ErrorKind::NotFound => ErrorCode::NotFound,
            _ => io_err(err),
        }
    }

    /// Verify one chunk in memory and write it positionally, preserving storage-full/permission error codes.
    pub(crate) fn write_chunk_positional_mapped(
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
            .map_err(Self::map_io_err)?;
        Ok(clen)
    }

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
        fs::create_dir_all(&dir).map_err(Self::map_io_err)?;
        let lock_file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(dir.join("lock.bin"))
            .map_err(Self::map_io_err)?;
        lock_file.try_lock().map_err(|_| ErrorCode::Busy)?;
        cleanup_stale_tmp_files(&dir);

        let staging_path = dir.join("staging.part");
        let binding_path = dir.join("binding.bin");

        if binding_path.try_exists().map_err(Self::map_io_err)? {
            let raw = fs::read(&binding_path).map_err(Self::map_io_err)?;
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
            let staging = if staging_path.try_exists().map_err(Self::map_io_err)? {
                let staging = OpenOptions::new()
                    .read(true)
                    .write(true)
                    .open(&staging_path)
                    .map_err(Self::map_io_err)?;
                let id = file_identity(&staging).map_err(Self::map_io_err)?;
                if id != binding.staging_file_id {
                    return Err(ErrorCode::Forbidden);
                }
                let meta = staging.metadata().map_err(Self::map_io_err)?;
                if !meta.is_file() || meta.len() > size {
                    return Err(ErrorCode::InvalidLength);
                }
                Some(staging)
            } else if dir
                .join("publish.receipt")
                .try_exists()
                .map_err(Self::map_io_err)?
                || dir
                    .join("publish.intent")
                    .try_exists()
                    .map_err(Self::map_io_err)?
            {
                // staging.part is unlinked once published; keep handle absent so receipt-shortcut reopens succeed.
                None
            } else {
                return Err(ErrorCode::NotFound);
            };
            binding.highest_attempt = attempt;
            binding.commit_seq = binding.commit_seq.checked_add(1).ok_or(ErrorCode::Busy)?;
            atomic_write_record(&dir, "binding.bin", binding.commit_seq, &binding.encode())
                .map_err(Self::map_io_err)?;
            Ok(Self {
                dir,
                _lock: lock_file,
                binding,
                staging_path,
                staging,
            })
        } else {
            // Never silently overwrite an existing orphan staging file without a binding.
            if staging_path.try_exists().map_err(Self::map_io_err)? {
                return Err(ErrorCode::Forbidden);
            }
            let staging = OpenOptions::new()
                .read(true)
                .write(true)
                .create_new(true)
                .open(&staging_path)
                .map_err(Self::map_io_err)?;
            staging.sync_all().map_err(Self::map_io_err)?;
            let staging_file_id = file_identity(&staging).map_err(Self::map_io_err)?;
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
                .map_err(Self::map_io_err)?;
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
        let meta = staging.metadata().map_err(Self::map_io_err)?;
        if !meta.is_file() || meta.len() > self.binding.size {
            return Err(ErrorCode::InvalidLength);
        }
        if meta.len() < self.binding.size {
            staging
                .set_len(self.binding.size)
                .map_err(Self::map_io_err)?;
        }
        Ok(())
    }

    /// Duplicate the staging handle for concurrent positional chunk writes.
    /// Callers MUST drop all returned `StagingWriter` clones before calling `publish_verified`.
    pub fn staging_writer(&self) -> Result<StagingWriter, ErrorCode> {
        let staging = self.staging.as_ref().ok_or(ErrorCode::Forbidden)?;
        Ok(StagingWriter::from_file(
            staging.try_clone().map_err(Self::map_io_err)?,
        ))
    }

    /// Flush buffered chunk writes (`sync_data`) and atomically persist the page bitmap.
    pub fn checkpoint_page(&mut self, bitmap: &mut PageBitmap) -> Result<(), ErrorCode> {
        let staging = self.staging.as_mut().ok_or(ErrorCode::Forbidden)?;
        staging.sync_data().map_err(Self::map_io_err)?;
        self.save_page_bitmap(bitmap)
    }

    fn page_file_name(page_index: u64) -> String {
        format!("page-{page_index}.bmp")
    }

    fn load_intent(&self) -> Result<Option<PublishIntent>, ErrorCode> {
        let path = self.dir.join("publish.intent");
        if !path.try_exists().map_err(Self::map_io_err)? {
            return Ok(None);
        }
        let intent = PublishIntent::decode(&fs::read(path).map_err(Self::map_io_err)?)?;
        if intent.task_key != self.binding.task_key
            || intent.size != self.binding.size
            || intent.sha256 != self.binding.sha256
            || intent.principal != self.binding.principal
        {
            return Err(ErrorCode::Forbidden);
        }
        Ok(Some(intent))
    }

    fn load_receipt(&self) -> Result<Option<PublishReceipt>, ErrorCode> {
        let path = self.dir.join("publish.receipt");
        if !path.try_exists().map_err(Self::map_io_err)? {
            return Ok(None);
        }
        let receipt = PublishReceipt::decode(&fs::read(path).map_err(Self::map_io_err)?)?;
        if receipt.task_key != self.binding.task_key
            || receipt.size != self.binding.size
            || receipt.sha256 != self.binding.sha256
            || receipt.principal != self.binding.principal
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
        .map_err(Self::map_io_err)
    }

    /// Reconcile publish intent / receipt against the actual destination file identity and hash.
    /// Same name + same SHA-256 with a DIFFERENT `FileIdentity` is reported as `PublishConflict`.
    pub fn reconcile_on_open(&mut self, dest_path: &Path) -> Result<StoreRecoveryState, ErrorCode> {
        if let Some(receipt) = self.load_receipt()? {
            // Re-receiving into a new destination directory or after the old output was deleted
            // must write the file instead of short-circuiting on a stale receipt.
            let matches_dest = match fs::symlink_metadata(dest_path) {
                Ok(meta)
                    if !meta.file_type().is_symlink()
                        && meta.is_file()
                        && meta.len() == receipt.size =>
                {
                    OpenOptions::new()
                        .read(true)
                        .open(dest_path)
                        .ok()
                        .is_some_and(|mut f| {
                            file_identity(&f)
                                .ok()
                                .is_some_and(|id| id == receipt.published_file_id)
                                && hash_file_with_progress(&mut f, receipt.size, |_| {}).ok()
                                    == Some(receipt.sha256)
                        })
                }
                _ => false,
            };
            if matches_dest {
                return Ok(StoreRecoveryState::Published(receipt));
            }
            let _ = fs::remove_file(self.dir.join("publish.receipt"));
            let _ = fs::remove_file(self.dir.join("publish.intent"));
            if let Ok(entries) = fs::read_dir(&self.dir) {
                for entry in entries.flatten() {
                    if let Some(name) = entry.file_name().to_str()
                        && name.starts_with("page-")
                        && name.ends_with(".bmp")
                    {
                        let _ = fs::remove_file(entry.path());
                    }
                }
            }
            if self.staging.is_none() {
                let staging = OpenOptions::new()
                    .read(true)
                    .write(true)
                    .create(true)
                    .truncate(true)
                    .open(&self.staging_path)
                    .map_err(Self::map_io_err)?;
                staging.sync_all().map_err(Self::map_io_err)?;
                self.binding.staging_file_id = file_identity(&staging).map_err(Self::map_io_err)?;
                self.binding.commit_seq = self
                    .binding
                    .commit_seq
                    .checked_add(1)
                    .ok_or(ErrorCode::Busy)?;
                atomic_write_record(
                    &self.dir,
                    "binding.bin",
                    self.binding.commit_seq,
                    &self.binding.encode(),
                )
                .map_err(Self::map_io_err)?;
                self.staging = Some(staging);
            }
            return Ok(StoreRecoveryState::Unpublished);
        }
        let Some(intent) = self.load_intent()? else {
            return Ok(StoreRecoveryState::Unpublished);
        };
        let meta = match fs::symlink_metadata(dest_path) {
            Ok(m) => m,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                return Ok(StoreRecoveryState::Unpublished);
            }
            Err(e) => return Err(Self::map_io_err(e)),
        };
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Ok(StoreRecoveryState::PublishConflict);
        }
        let mut dest = OpenOptions::new()
            .read(true)
            .open(dest_path)
            .map_err(Self::map_io_err)?;
        let actual_id = file_identity(&dest).map_err(Self::map_io_err)?;
        if actual_id != intent.staging_file_id {
            return Ok(StoreRecoveryState::PublishConflict);
        }
        let actual_hash = hash_file_with_progress(&mut dest, intent.size, |_| {})?;
        if actual_hash != intent.sha256 {
            return Ok(StoreRecoveryState::PublishConflict);
        }
        if let Some(parent) = dest_path.parent() {
            sync_dir_if_supported(parent).map_err(Self::map_io_err)?;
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
        if !path.try_exists().map_err(Self::map_io_err)? {
            return Ok(None);
        }
        let raw = fs::read(path).map_err(Self::map_io_err)?;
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
        .map_err(Self::map_io_err)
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
        let existing_len = staging.metadata().map_err(Self::map_io_err)?.len();
        if existing_len > 0 {
            staging.sync_data().map_err(Self::map_io_err)?;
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
        let mut buf: Option<Vec<u8>> = None;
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
                let buf = buf.get_or_insert_with(|| vec![0u8; CHUNK_SIZE as usize]);
                staging
                    .seek(SeekFrom::Start(start))
                    .map_err(Self::map_io_err)?;
                staging
                    .read_exact(&mut buf[..clen])
                    .map_err(Self::map_io_err)?;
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
                .map_err(Self::map_io_err)?;
            staging.write_all(data).map_err(Self::map_io_err)?;
            expected_offset = expected_offset
                .checked_add(blen as u32)
                .ok_or(ErrorCode::InvalidLength)?;
        }
        if expected_offset as usize != clen {
            return Err(ErrorCode::InvalidLength);
        }
        staging.sync_all().map_err(Self::map_io_err)?;

        let mut verify_buf = vec![0u8; clen];
        staging
            .seek(SeekFrom::Start(chunk_start))
            .map_err(Self::map_io_err)?;
        staging
            .read_exact(&mut verify_buf)
            .map_err(Self::map_io_err)?;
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
        staging
            .seek(SeekFrom::Start(offset))
            .map_err(Self::map_io_err)?;
        staging.write_all(data).map_err(Self::map_io_err)?;
        if sync {
            staging.sync_all().map_err(Self::map_io_err)?;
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
        let actual_id = file_identity(staging).map_err(Self::map_io_err)?;
        if actual_id != self.binding.staging_file_id {
            return Err(ErrorCode::Forbidden);
        }
        staging.sync_all().map_err(Self::map_io_err)?;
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
        .map_err(Self::map_io_err)?;

        let mut published_id = actual_id;
        match fs::hard_link(&self.staging_path, dest_path) {
            Ok(()) => {}
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {
                // Never overwrite an existing destination file.
                return Err(ErrorCode::Forbidden);
            }
            Err(err) if is_cross_device_error(&err) => {
                if fs::symlink_metadata(dest_path).is_ok() {
                    return Err(ErrorCode::Forbidden);
                }
                let parent = dest_path.parent().ok_or(ErrorCode::InvalidFrame)?;
                let mut tmp = tempfile::Builder::new()
                    .prefix(&format!(
                        ".ara-pub-{}-{attempt}-",
                        self.binding.task_key.transfer_id
                    ))
                    .suffix(".tmp")
                    .tempfile_in(parent)
                    .map_err(Self::map_io_err)?;
                let staging = self.staging.as_mut().ok_or(ErrorCode::Forbidden)?;
                let copy_id = (|| -> io::Result<FileIdentity> {
                    staging.seek(SeekFrom::Start(0))?;
                    io::copy(staging, tmp.as_file_mut())?;
                    tmp.as_file().sync_all()?;
                    file_identity(tmp.as_file())
                })()
                .map_err(Self::map_io_err)?;
                // Close handle before persisting so Windows MoveFileExW succeeds and auto-cleans on error.
                let tmp_path = tmp.into_temp_path();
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
                .map_err(Self::map_io_err)?;
                match tmp_path.persist_noclobber(dest_path) {
                    Ok(()) => {
                        // Keep binding.staging_file_id pinned to staging.part so crashing before
                        // unlink never prevents reopening or reconciling the cross-device copy.
                        published_id = copy_id;
                        self.binding.commit_seq = next_seq;
                    }
                    Err(e) if e.error.kind() == io::ErrorKind::AlreadyExists => {
                        return Err(ErrorCode::Forbidden);
                    }
                    Err(e) => return Err(Self::map_io_err(e.error)),
                }
            }
            Err(err) => return Err(Self::map_io_err(err)),
        }
        if let Some(parent) = dest_path.parent() {
            sync_dir_if_supported(parent).map_err(Self::map_io_err)?;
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
        .map_err(Self::map_io_err)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn map_io_err_distinguishes_storage_full_and_permission_denied() {
        assert_eq!(
            ReceiverTaskStore::map_io_err(io::Error::from(io::ErrorKind::StorageFull)),
            ErrorCode::Busy
        );
        assert_eq!(
            ReceiverTaskStore::map_io_err(io::Error::from(io::ErrorKind::PermissionDenied)),
            ErrorCode::Forbidden
        );
        assert_eq!(
            ReceiverTaskStore::map_io_err(io::Error::from(io::ErrorKind::NotFound)),
            ErrorCode::NotFound
        );
        assert_eq!(
            ReceiverTaskStore::map_io_err(io::Error::other("other io")),
            ErrorCode::Unspecified
        );
    }

    #[test]
    fn reconcile_on_open_reopens_staging_when_published_dest_changes() {
        let dir = std::env::temp_dir().join(format!("ara-stale-rcpt-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let state = dir.join("state");
        let dst1 = dir.join("out1").join("hello.bin");
        let dst2 = dir.join("out2").join("hello.bin");
        fs::create_dir_all(dst1.parent().unwrap()).unwrap();
        fs::create_dir_all(dst2.parent().unwrap()).unwrap();
        let payload = b"hello ara resend";
        let sha: [u8; 32] = Sha256::digest(payload).into();
        let key = TransferTaskKey {
            network_id: [1; 16],
            sender: ara_proto::PeerId([2; 32]),
            receiver: ara_proto::PeerId([3; 32]),
            transfer_id: 42,
        };
        let principal = LocalPrincipalBinding {
            local_user_id: [4; 32],
            target_dir_id: [5; 32],
            target_name_hash: [6; 32],
        };
        let mut store = ReceiverTaskStore::open_or_create(
            state.clone(),
            key,
            payload.len() as u64,
            sha,
            principal,
            1,
        )
        .unwrap();
        let mut bm = store
            .verify_page_against_manifest(0, &sha, |_| {})
            .unwrap()
            .0;
        store
            .write_and_commit_chunk(&mut bm, 0, &sha, &[(0, payload)])
            .unwrap();
        store.publish_verified(&dst1, 1, || Ok(()), |_| {}).unwrap();
        drop(store);

        // Same destination still hits Published fast-path.
        let mut store_same =
            ReceiverTaskStore::open_or_create(state, key, payload.len() as u64, sha, principal, 2)
                .unwrap();
        assert!(matches!(
            store_same.reconcile_on_open(&dst1).unwrap(),
            StoreRecoveryState::Published(_)
        ));
        // New destination clears stale receipt and recreates staging so the file is written.
        assert!(matches!(
            store_same.reconcile_on_open(&dst2).unwrap(),
            StoreRecoveryState::Unpublished
        ));
        let mut bm2 = store_same
            .verify_page_against_manifest(0, &sha, |_| {})
            .unwrap()
            .0;
        store_same
            .write_and_commit_chunk(&mut bm2, 0, &sha, &[(0, payload)])
            .unwrap();
        store_same
            .publish_verified(&dst2, 2, || Ok(()), |_| {})
            .unwrap();
        assert_eq!(fs::read(&dst2).unwrap(), payload);

        // In-place overwrite keeping FileID and size but changing bytes must invalidate receipt.
        let tampered = b"HELLO ara resend";
        assert_eq!(tampered.len(), payload.len());
        let before_id = file_identity(&fs::File::open(&dst2).unwrap()).unwrap();
        {
            let mut f = OpenOptions::new().write(true).open(&dst2).unwrap();
            f.write_all(tampered).unwrap();
            f.sync_all().unwrap();
        }
        let after_id = file_identity(&fs::File::open(&dst2).unwrap()).unwrap();
        assert_eq!(before_id, after_id);
        assert!(matches!(
            store_same.reconcile_on_open(&dst2).unwrap(),
            StoreRecoveryState::Unpublished
        ));
        let _ = fs::remove_dir_all(&dir);
    }
}

use ara_proto::{
    ErrorCode,
    file::{CHUNK_SIZE, ChunkRange},
    file_v2::CHUNKS_PER_PAGE,
};
use sha2::{Digest, Sha256};
use std::{
    collections::HashSet,
    fs::{self, File, OpenOptions},
    io::{self, Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
    time::{Duration, SystemTime},
};

use super::{
    PublishCommitGate,
    io::{
        FileIdentity, StagingWriter, atomic_write_record, block_len, chunk_len,
        cleanup_stale_tmp_files, file_identity, file_link_count, hash_file_with_progress,
        hash_file_with_progress_cancelable, io_err, is_cross_device_error, is_symlink_or_reparse,
        page_chunk_count, sync_dir_if_supported, total_pages,
    },
    records::{
        LocalPrincipalBinding, PageBitmap, PendingOpKind, PublishIntent, PublishReceipt,
        StorePendingOp, StoreRecoveryState, TaskBindingRecord, TransferTaskKey,
    },
};

pub const DEFAULT_PARTIAL_STAGING_RETENTION: Duration = Duration::from_secs(24 * 60 * 60);
pub const DEFAULT_RECEIPT_RETENTION: Duration = Duration::from_secs(24 * 60 * 60);

const INIT_MARKER_NAME: &str = "init.marker";
const REBUILD_MARKER_NAME: &str = "rebuild.marker";
const MANAGED_MARKERS: &[&str] = &[
    "lock.bin",
    "binding.bin",
    "staging.part",
    INIT_MARKER_NAME,
    REBUILD_MARKER_NAME,
    "publish.receipt",
    "publish.intent",
];

/// Exclusive single-writer durable store for one receiving multi-stream transfer task.
/// Holds an OS-managed `File::try_lock()` for its entire lifetime so crashed processes
/// release the lock automatically without unlink TOCTOU races.
pub struct ReceiverTaskStore {
    dir: PathBuf,
    _lock: File,
    binding: TaskBindingRecord,
    staging_path: PathBuf,
    staging: Option<File>,
    fresh_staging: bool,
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
        let init_marker_path = dir.join(INIT_MARKER_NAME);
        let rebuild_marker_path = dir.join(REBUILD_MARKER_NAME);
        let receipt_path = dir.join("publish.receipt");
        let intent_path = dir.join("publish.intent");

        if binding_path.try_exists().map_err(Self::map_io_err)? {
            let _ = fs::remove_file(&init_marker_path);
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
            if rebuild_marker_path
                .try_exists()
                .map_err(Self::map_io_err)?
            {
                let mraw = fs::read(&rebuild_marker_path).map_err(Self::map_io_err)?;
                let op = StorePendingOp::decode(&mraw)?;
                if !op.matches(PendingOpKind::Rebuild, task_key, size, sha256, principal) {
                    return Err(ErrorCode::Forbidden);
                }
                let staging =
                    Self::finish_rebuild_staging(&dir, &staging_path, &mut binding, Some(attempt))?;
                return Ok(Self {
                    dir,
                    _lock: lock_file,
                    binding,
                    staging_path,
                    staging: Some(staging),
                    fresh_staging: true,
                });
            }
            let has_receipt = receipt_path.try_exists().map_err(Self::map_io_err)?;
            let has_intent = intent_path.try_exists().map_err(Self::map_io_err)?;
            // Never open staging.part writable when publish.receipt exists, even if a leftover hardlink lingered.
            let staging = if has_receipt {
                None
            } else if staging_path.try_exists().map_err(Self::map_io_err)? {
                let sym = fs::symlink_metadata(&staging_path).map_err(Self::map_io_err)?;
                if is_symlink_or_reparse(&sym) || !sym.is_file() {
                    return Err(ErrorCode::Forbidden);
                }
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
            } else if has_intent {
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
                fresh_staging: false,
            })
        } else {
            let has_init_marker = init_marker_path.try_exists().map_err(Self::map_io_err)?;
            if has_init_marker {
                let mraw = fs::read(&init_marker_path).map_err(Self::map_io_err)?;
                let op = StorePendingOp::decode(&mraw)?;
                if !op.matches(PendingOpKind::Init, task_key, size, sha256, principal) {
                    return Err(ErrorCode::Forbidden);
                }
                if staging_path.try_exists().map_err(Self::map_io_err)? {
                    let sym = fs::symlink_metadata(&staging_path).map_err(Self::map_io_err)?;
                    if is_symlink_or_reparse(&sym) || !sym.is_file() {
                        return Err(ErrorCode::Forbidden);
                    }
                    fs::remove_file(&staging_path).map_err(Self::map_io_err)?;
                }
            } else if staging_path.try_exists().map_err(Self::map_io_err)? {
                // Never silently overwrite an existing orphan staging file without a binding or init marker.
                return Err(ErrorCode::Forbidden);
            }
            let init_op = StorePendingOp {
                kind: PendingOpKind::Init,
                task_key,
                size,
                sha256,
                principal,
            };
            atomic_write_record(&dir, INIT_MARKER_NAME, 1, &init_op.encode())
                .map_err(Self::map_io_err)?;
            let create_res = (|| -> Result<(File, TaskBindingRecord), ErrorCode> {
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
                Ok((staging, binding))
            })();
            let (staging, binding) = match create_res {
                Ok(pair) => pair,
                Err(err) => {
                    let _ = fs::remove_file(&staging_path);
                    let _ = fs::remove_file(&init_marker_path);
                    return Err(err);
                }
            };
            let _ = fs::remove_file(&init_marker_path);
            Ok(Self {
                dir,
                _lock: lock_file,
                binding,
                staging_path,
                staging: Some(staging),
                fresh_staging: true,
            })
        }
    }

    fn ensure_unlinked_staging(staging: &File) -> Result<(), ErrorCode> {
        let links = file_link_count(staging).map_err(Self::map_io_err)?;
        if links > 1 {
            return Err(ErrorCode::Forbidden);
        }
        Ok(())
    }

    fn remove_page_bitmaps(dir: &Path) {
        if let Ok(entries) = fs::read_dir(dir) {
            for entry in entries.flatten() {
                if let Some(name) = entry.file_name().to_str()
                    && name.starts_with("page-")
                    && name.ends_with(".bmp")
                {
                    let _ = fs::remove_file(entry.path());
                }
            }
        }
    }

    fn finish_rebuild_staging(
        dir: &Path,
        staging_path: &Path,
        binding: &mut TaskBindingRecord,
        new_attempt: Option<u64>,
    ) -> Result<File, ErrorCode> {
        let _ = fs::remove_file(dir.join("publish.receipt"));
        let _ = fs::remove_file(dir.join("publish.intent"));
        Self::remove_page_bitmaps(dir);
        match fs::symlink_metadata(staging_path) {
            Ok(meta) => {
                if is_symlink_or_reparse(&meta) || !meta.is_file() {
                    return Err(ErrorCode::Forbidden);
                }
                fs::remove_file(staging_path).map_err(Self::map_io_err)?;
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => return Err(Self::map_io_err(err)),
        }
        let staging = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(staging_path)
            .map_err(Self::map_io_err)?;
        staging.sync_all().map_err(Self::map_io_err)?;
        binding.staging_file_id = file_identity(&staging).map_err(Self::map_io_err)?;
        if let Some(attempt) = new_attempt {
            binding.highest_attempt = attempt;
        }
        binding.commit_seq = binding.commit_seq.checked_add(1).ok_or(ErrorCode::Busy)?;
        atomic_write_record(dir, "binding.bin", binding.commit_seq, &binding.encode())
            .map_err(Self::map_io_err)?;
        let _ = fs::remove_file(dir.join(REBUILD_MARKER_NAME));
        Ok(staging)
    }

    fn replace_staging_with_fresh_file(&mut self) -> Result<(), ErrorCode> {
        let op = StorePendingOp {
            kind: PendingOpKind::Rebuild,
            task_key: self.binding.task_key,
            size: self.binding.size,
            sha256: self.binding.sha256,
            principal: self.binding.principal,
        };
        self.binding.commit_seq = self
            .binding
            .commit_seq
            .checked_add(1)
            .ok_or(ErrorCode::Busy)?;
        atomic_write_record(
            &self.dir,
            REBUILD_MARKER_NAME,
            self.binding.commit_seq,
            &op.encode(),
        )
        .map_err(Self::map_io_err)?;
        // Drop handle before unlink (required on Windows) so a fresh inode is guaranteed.
        self.staging = None;
        let staging = Self::finish_rebuild_staging(
            &self.dir,
            &self.staging_path,
            &mut self.binding,
            None,
        )?;
        self.staging = Some(staging);
        self.fresh_staging = true;
        Ok(())
    }

    fn try_unlink_leftover_staging(&mut self) {
        self.staging = None;
        if let Ok(meta) = fs::symlink_metadata(&self.staging_path)
            && !is_symlink_or_reparse(&meta)
            && meta.is_file()
            && let Err(err) = fs::remove_file(&self.staging_path)
            && err.kind() != io::ErrorKind::NotFound
        {
            tracing::warn!(
                path = %self.staging_path.display(),
                error = %err,
                "failed to unlink leftover staging.part after publish"
            );
        }
    }

    /// Read-only check verifying whether `dest_path` matches a prior `publish.receipt` or
    /// `publish.intent` for this exact incoming transfer retry without mutating disk state.
    pub fn matches_published_candidate(
        dir: &Path,
        task_key: TransferTaskKey,
        size: u64,
        sha256: [u8; 32],
        principal: LocalPrincipalBinding,
        attempt: u64,
        dest_path: &Path,
    ) -> bool {
        if attempt <= 1 {
            return false;
        }
        let Ok(binding_raw) = fs::read(dir.join("binding.bin")) else {
            return false;
        };
        let Ok(binding) = TaskBindingRecord::decode(&binding_raw) else {
            return false;
        };
        if binding.task_key != task_key
            || binding.size != size
            || binding.sha256 != sha256
            || binding.principal != principal
            || attempt <= binding.highest_attempt
        {
            return false;
        }
        let Ok(meta) = fs::symlink_metadata(dest_path) else {
            return false;
        };
        if is_symlink_or_reparse(&meta) || !meta.is_file() || meta.len() != size {
            return false;
        }
        let Ok(file) = OpenOptions::new().read(true).open(dest_path) else {
            return false;
        };
        let Ok(dest_id) = file_identity(&file) else {
            return false;
        };
        if let Ok(raw) = fs::read(dir.join("publish.receipt"))
            && let Ok(receipt) = PublishReceipt::decode(&raw)
            && receipt.task_key == task_key
            && receipt.size == size
            && receipt.sha256 == sha256
            && receipt.principal == principal
            && receipt.published_file_id == dest_id
        {
            return true;
        }
        if let Ok(raw) = fs::read(dir.join("publish.intent"))
            && let Ok(intent) = PublishIntent::decode(&raw)
            && intent.task_key == task_key
            && intent.size == size
            && intent.sha256 == sha256
            && intent.principal == principal
            && intent.staging_file_id == dest_id
        {
            return true;
        }
        false
    }

    pub fn dir_disk_usage_bytes(&self) -> u64 {
        dir_disk_usage_bytes(&self.dir)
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
        Self::ensure_unlinked_staging(staging)?;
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
        Self::ensure_unlinked_staging(staging)?;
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
        self.reconcile_on_open_inner(dest_path, false)
    }

    /// Confirm an already-published receipt or intent without creating, modifying, or deleting
    /// staging files or existing receipts.
    pub fn reconcile_on_open_readonly(
        &mut self,
        dest_path: &Path,
    ) -> Result<StoreRecoveryState, ErrorCode> {
        self.reconcile_on_open_inner(dest_path, true)
    }

    fn reconcile_on_open_inner(
        &mut self,
        dest_path: &Path,
        readonly: bool,
    ) -> Result<StoreRecoveryState, ErrorCode> {
        if let Some(receipt) = self.load_receipt()? {
            // Re-receiving into a new destination directory or after the old output was deleted
            // must write the file instead of short-circuiting on a stale receipt.
            let matches_dest = match fs::symlink_metadata(dest_path) {
                Ok(meta)
                    if !is_symlink_or_reparse(&meta)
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
                if !readonly {
                    self.try_unlink_leftover_staging();
                }
                return Ok(StoreRecoveryState::Published(receipt));
            }
            if readonly {
                return Err(ErrorCode::Forbidden);
            }
            // Always replace staging with a brand-new inode so a lingering hardlink can never be mutated.
            self.replace_staging_with_fresh_file()?;
            return Ok(StoreRecoveryState::Unpublished);
        }
        let Some(intent) = self.load_intent()? else {
            return if readonly {
                Err(ErrorCode::Forbidden)
            } else {
                Ok(StoreRecoveryState::Unpublished)
            };
        };
        let meta = match fs::symlink_metadata(dest_path) {
            Ok(m) => m,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                if readonly {
                    return Err(ErrorCode::Forbidden);
                }
                if intent.staging_file_id == self.binding.staging_file_id {
                    self.replace_staging_with_fresh_file()?;
                }
                return Ok(StoreRecoveryState::Unpublished);
            }
            Err(e) => return Err(Self::map_io_err(e)),
        };
        if is_symlink_or_reparse(&meta) || !meta.is_file() {
            return if readonly {
                Err(ErrorCode::Forbidden)
            } else {
                Ok(StoreRecoveryState::PublishConflict)
            };
        }
        let mut dest = OpenOptions::new()
            .read(true)
            .open(dest_path)
            .map_err(Self::map_io_err)?;
        let actual_id = file_identity(&dest).map_err(Self::map_io_err)?;
        if actual_id != intent.staging_file_id {
            return if readonly {
                Err(ErrorCode::Forbidden)
            } else {
                Ok(StoreRecoveryState::PublishConflict)
            };
        }
        let actual_hash = hash_file_with_progress(&mut dest, intent.size, |_| {})?;
        if actual_hash != intent.sha256 {
            return if readonly {
                Err(ErrorCode::Forbidden)
            } else {
                Ok(StoreRecoveryState::PublishConflict)
            };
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
        if !readonly {
            self.try_unlink_leftover_staging();
        }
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

        // First-time transfers preallocate zero-filled staging pages; skip hashing empty pages.
        if self.fresh_staging && prior.is_none() {
            self.save_page_bitmap(&mut bitmap)?;
            return Ok((bitmap, Vec::new()));
        }

        let base_chunk = page_index * CHUNKS_PER_PAGE;
        let mut buf: Option<Vec<u8>> = None;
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
                // Emit strictly monotonic scanned byte offset even on mismatch so slow disks stay alive.
                on_progress(end);
                if digest[..] == expected_hash[..] {
                    bitmap.set(i, true)?;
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
        Self::ensure_unlinked_staging(staging)?;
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
        Self::ensure_unlinked_staging(staging)?;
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
        final_auth_check: impl Fn() -> Result<(), ErrorCode>,
        on_progress: impl FnMut(u64),
    ) -> Result<PublishReceipt, ErrorCode> {
        self.publish_verified_with_gate(dest_path, attempt, None, final_auth_check, on_progress)
    }

    /// Same as `publish_verified`, coordinating final atomic publication with `gate` so
    /// cancellation before commit aborts cleanly and cancellation after commit is rejected.
    pub fn publish_verified_with_gate(
        &mut self,
        dest_path: &Path,
        attempt: u64,
        gate: Option<&PublishCommitGate>,
        final_auth_check: impl Fn() -> Result<(), ErrorCode>,
        on_progress: impl FnMut(u64),
    ) -> Result<PublishReceipt, ErrorCode> {
        if gate.is_some_and(PublishCommitGate::is_cancelled) {
            return Err(ErrorCode::Unspecified);
        }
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
        let digest = hash_file_with_progress_cancelable(
            staging,
            self.binding.size,
            on_progress,
            || gate.is_some_and(PublishCommitGate::is_cancelled),
        )?;
        if digest != self.binding.sha256 {
            return Err(ErrorCode::InvalidFrame);
        }
        if gate.is_some_and(PublishCommitGate::is_cancelled) {
            return Err(ErrorCode::Unspecified);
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
        let mut commit_same_device = || -> Result<Option<FileIdentity>, ErrorCode> {
            final_auth_check()?;
            let next_seq = self
                .binding
                .commit_seq
                .checked_add(1)
                .ok_or(ErrorCode::Busy)?;
            atomic_write_record(&self.dir, "publish.intent", next_seq, &intent.encode())
                .map_err(Self::map_io_err)?;
            self.binding.commit_seq = next_seq;
            match fs::hard_link(&self.staging_path, dest_path) {
                Ok(()) => Ok(Some(actual_id)),
                Err(err) if err.kind() == io::ErrorKind::AlreadyExists => Err(ErrorCode::Forbidden),
                Err(err) if is_cross_device_error(&err) => Ok(None),
                Err(err) => Err(Self::map_io_err(err)),
            }
        };
        let linked = match gate {
            Some(g) => g.try_commit_or_retry(commit_same_device)?,
            None => commit_same_device()?,
        };
        let published_id = match linked {
            Some(id) => id,
            None => {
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
                let copy_id = (|| -> Result<FileIdentity, ErrorCode> {
                    staging.seek(SeekFrom::Start(0)).map_err(Self::map_io_err)?;
                    let mut buf = vec![0u8; 64 * 1024];
                    loop {
                        if gate.is_some_and(PublishCommitGate::is_cancelled) {
                            return Err(ErrorCode::Unspecified);
                        }
                        let n = staging.read(&mut buf).map_err(Self::map_io_err)?;
                        if n == 0 {
                            break;
                        }
                        tmp.as_file_mut()
                            .write_all(&buf[..n])
                            .map_err(Self::map_io_err)?;
                    }
                    tmp.as_file().sync_all().map_err(Self::map_io_err)?;
                    file_identity(tmp.as_file()).map_err(Self::map_io_err)
                })()?;
                // Close handle before persisting so Windows MoveFileExW succeeds and auto-cleans on error.
                let tmp_path = tmp.into_temp_path();
                let mut tmp_path_opt = Some(tmp_path);
                let mut commit_xdev = || -> Result<Option<FileIdentity>, ErrorCode> {
                    final_auth_check()?;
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
                    self.binding.commit_seq = next_seq;
                    let tp = tmp_path_opt.take().ok_or(ErrorCode::Unspecified)?;
                    match tp.persist_noclobber(dest_path) {
                        Ok(()) => Ok(Some(copy_id)),
                        Err(e) if e.error.kind() == io::ErrorKind::AlreadyExists => {
                            Err(ErrorCode::Forbidden)
                        }
                        Err(e) => Err(Self::map_io_err(e.error)),
                    }
                };
                match gate {
                    Some(g) => g.try_commit_or_retry(commit_xdev)?,
                    None => commit_xdev()?,
                }
                .ok_or(ErrorCode::Unspecified)?
            }
        };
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
        if let Err(err) = fs::remove_file(&self.staging_path)
            && err.kind() != io::ErrorKind::NotFound
        {
            tracing::warn!(
                path = %self.staging_path.display(),
                error = %err,
                "failed to unlink staging.part after publish"
            );
        }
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

/// Sum the byte sizes of regular non-symlink files directly inside `dir`.
pub fn dir_disk_usage_bytes(dir: &Path) -> u64 {
    let Ok(entries) = fs::read_dir(dir) else {
        return 0;
    };
    let mut total = 0u64;
    for entry in entries.flatten() {
        let Ok(meta) = fs::symlink_metadata(entry.path()) else {
            continue;
        };
        if !is_symlink_or_reparse(&meta) && meta.is_file() {
            total = total.saturating_add(meta.len());
        }
    }
    total
}

fn dir_latest_mtime(dir: &Path) -> Option<SystemTime> {
    let mut latest = fs::symlink_metadata(dir).ok()?.modified().ok();
    if let Ok(entries) = fs::read_dir(dir) {
        for entry in entries.flatten() {
            if let Ok(meta) = fs::symlink_metadata(entry.path())
                && let Ok(mtime) = meta.modified()
            {
                latest = Some(latest.map_or(mtime, |cur| cur.max(mtime)));
            }
        }
    }
    latest
}

fn is_managed_task_dir(dir: &Path) -> bool {
    MANAGED_MARKERS
        .iter()
        .any(|name| dir.join(name).symlink_metadata().is_ok())
}

fn remove_locked_task_dir(dir: &Path, lock_file: File) -> bool {
    if let Ok(entries) = fs::read_dir(dir) {
        for entry in entries.flatten() {
            if entry.file_name() == "lock.bin" {
                continue;
            }
            let path = entry.path();
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if is_symlink_or_reparse(&meta) || meta.is_file() {
                let _ = fs::remove_file(&path);
            }
        }
    }
    drop(lock_file);
    let _ = fs::remove_file(dir.join("lock.bin"));
    fs::remove_dir(dir).is_ok()
}

/// Remove an unlocked, unpublished task directory (e.g., explicitly cancelled receive).
/// Never removes directories with `publish.receipt` or `publish.intent`.
pub fn remove_unlocked_unpublished_task_dir(dir: &Path) -> bool {
    if !is_managed_task_dir(dir) {
        return false;
    }
    let Ok(lock_file) = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .open(dir.join("lock.bin"))
    else {
        return false;
    };
    if lock_file.try_lock().is_err() {
        return false;
    }
    if dir.join("publish.receipt").symlink_metadata().is_ok()
        || dir.join("publish.intent").symlink_metadata().is_ok()
    {
        return false;
    }
    remove_locked_task_dir(dir, lock_file)
}

/// Prune expired unlocked managed task directories under `root` and return remaining persisted bytes.
/// Active/locked dirs, `protected_dirs`, and unconfirmed `publish.intent` dirs are always preserved.
pub fn scan_and_prune_managed_task_dirs(
    root: &Path,
    partial_retention: Duration,
    receipt_retention: Duration,
    protected_dirs: &HashSet<PathBuf>,
    now: SystemTime,
) -> u64 {
    let Ok(entries) = fs::read_dir(root) else {
        return 0;
    };
    let mut total_bytes = 0u64;
    for entry in entries.flatten() {
        let dir = entry.path();
        let Ok(meta) = fs::symlink_metadata(&dir) else {
            continue;
        };
        if is_symlink_or_reparse(&meta) || !meta.is_dir() || !is_managed_task_dir(&dir) {
            continue;
        }
        if protected_dirs.contains(&dir) {
            total_bytes = total_bytes.saturating_add(dir_disk_usage_bytes(&dir));
            continue;
        }
        let Ok(lock_file) = OpenOptions::new()
            .read(true)
            .write(true)
            .open(dir.join("lock.bin"))
        else {
            total_bytes = total_bytes.saturating_add(dir_disk_usage_bytes(&dir));
            continue;
        };
        if lock_file.try_lock().is_err() {
            total_bytes = total_bytes.saturating_add(dir_disk_usage_bytes(&dir));
            continue;
        }
        let has_receipt = dir.join("publish.receipt").symlink_metadata().is_ok();
        let has_intent = dir.join("publish.intent").symlink_metadata().is_ok();
        if has_intent && !has_receipt {
            total_bytes = total_bytes.saturating_add(dir_disk_usage_bytes(&dir));
            continue;
        }
        if has_receipt {
            let staging_path = dir.join("staging.part");
            if let Ok(sm) = fs::symlink_metadata(&staging_path)
                && !is_symlink_or_reparse(&sm)
                && sm.is_file()
            {
                let _ = fs::remove_file(&staging_path);
            }
        }
        let retention = if has_receipt {
            receipt_retention
        } else {
            partial_retention
        };
        let expired = dir_latest_mtime(&dir)
            .and_then(|t| now.duration_since(t).ok())
            .is_some_and(|age| age >= retention);
        if expired {
            if !remove_locked_task_dir(&dir, lock_file) {
                total_bytes = total_bytes.saturating_add(dir_disk_usage_bytes(&dir));
            }
        } else {
            drop(lock_file);
            total_bytes = total_bytes.saturating_add(dir_disk_usage_bytes(&dir));
        }
    }
    total_bytes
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

    #[test]
    fn interrupted_init_and_rebuild_markers_recover_while_orphan_staging_is_forbidden() {
        let dir = std::env::temp_dir().join(format!("ara-marker-rec-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let key = TransferTaskKey {
            network_id: [11; 16],
            sender: ara_proto::PeerId([12; 32]),
            receiver: ara_proto::PeerId([13; 32]),
            transfer_id: 77,
        };
        let principal = LocalPrincipalBinding {
            local_user_id: [14; 32],
            target_dir_id: [15; 32],
            target_name_hash: [16; 32],
        };
        let payload = b"marker recovery payload";
        let sha: [u8; 32] = Sha256::digest(payload).into();

        // 1. Untrusted orphan staging.part without init.marker -> Forbidden.
        let orphan_state = dir.join("orphan");
        fs::create_dir_all(&orphan_state).unwrap();
        fs::write(orphan_state.join("staging.part"), b"untrusted").unwrap();
        let err = ReceiverTaskStore::open_or_create(
            orphan_state,
            key,
            payload.len() as u64,
            sha,
            principal,
            1,
        )
        .err();
        assert_eq!(err, Some(ErrorCode::Forbidden));

        // 2. Interrupted init with matching init.marker -> recovers cleanly.
        let init_state = dir.join("init");
        fs::create_dir_all(&init_state).unwrap();
        let init_op = StorePendingOp {
            kind: PendingOpKind::Init,
            task_key: key,
            size: payload.len() as u64,
            sha256: sha,
            principal,
        };
        atomic_write_record(&init_state, INIT_MARKER_NAME, 1, &init_op.encode()).unwrap();
        fs::write(init_state.join("staging.part"), b"partial-before-crash").unwrap();
        let store = ReceiverTaskStore::open_or_create(
            init_state.clone(),
            key,
            payload.len() as u64,
            sha,
            principal,
            1,
        )
        .expect("init.marker recovery should succeed");
        assert!(!init_state.join(INIT_MARKER_NAME).exists());
        assert_eq!(fs::metadata(store.staging_path()).unwrap().len(), 0);
        drop(store);

        // 3. Interrupted rebuild with matching rebuild.marker -> recovers cleanly.
        let rebuild_op = StorePendingOp {
            kind: PendingOpKind::Rebuild,
            task_key: key,
            size: payload.len() as u64,
            sha256: sha,
            principal,
        };
        atomic_write_record(&init_state, REBUILD_MARKER_NAME, 2, &rebuild_op.encode()).unwrap();
        let store2 = ReceiverTaskStore::open_or_create(
            init_state.clone(),
            key,
            payload.len() as u64,
            sha,
            principal,
            2,
        )
        .expect("rebuild.marker recovery should succeed");
        assert!(!init_state.join(REBUILD_MARKER_NAME).exists());
        assert_eq!(store2.binding().highest_attempt, 2);
        drop(store2);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn stale_receipt_and_hardlinked_staging_never_mutate_published_dest() {
        let dir = std::env::temp_dir().join(format!("ara-hardlink-guard-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("out1")).unwrap();
        fs::create_dir_all(dir.join("out2")).unwrap();
        let state = dir.join("state");
        let dst1 = dir.join("out1").join("f.bin");
        let dst2 = dir.join("out2").join("f.bin");
        let payload = b"immutable published content";
        let sha: [u8; 32] = Sha256::digest(payload).into();
        let key = TransferTaskKey {
            network_id: [21; 16],
            sender: ara_proto::PeerId([22; 32]),
            receiver: ara_proto::PeerId([23; 32]),
            transfer_id: 88,
        };
        let principal = LocalPrincipalBinding {
            local_user_id: [24; 32],
            target_dir_id: [25; 32],
            target_name_hash: [26; 32],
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
        let mut bm = store.verify_page_against_manifest(0, &sha, |_| {}).unwrap().0;
        store
            .write_and_commit_chunk(&mut bm, 0, &sha, &[(0, payload)])
            .unwrap();
        store.publish_verified(&dst1, 1, || Ok(()), |_| {}).unwrap();
        drop(store);

        // Simulate a leftover hardlink staging.part pointing at dst1's inode while receipt exists.
        fs::hard_link(&dst1, state.join("staging.part")).unwrap();
        let mut store2 = ReceiverTaskStore::open_or_create(
            state.clone(),
            key,
            payload.len() as u64,
            sha,
            principal,
            2,
        )
        .unwrap();
        assert!(matches!(
            store2.reconcile_on_open(&dst2).unwrap(),
            StoreRecoveryState::Unpublished
        ));
        let mut bm2 = store2.verify_page_against_manifest(0, &sha, |_| {}).unwrap().0;
        store2
            .write_and_commit_chunk(&mut bm2, 0, &sha, &[(0, b"DIFFERENT!!!!!!!!!!!!!!!!!!")])
            .err()
            .expect("wrong bytes should fail hash check");
        // Write valid bytes and ensure dst1 was never modified or truncated.
        assert_eq!(fs::read(&dst1).unwrap(), payload);
        store2
            .write_and_commit_chunk(&mut bm2, 0, &sha, &[(0, payload)])
            .unwrap();
        store2.publish_verified(&dst2, 2, || Ok(()), |_| {}).unwrap();
        assert_eq!(fs::read(&dst1).unwrap(), payload);
        assert_eq!(fs::read(&dst2).unwrap(), payload);
        drop(store2);

        // Direct hardlink check without receipt: writing to staging.part with link_count > 1 must be Forbidden.
        let hl_state = dir.join("hl-state");
        let victim = dir.join("victim.bin");
        let mut hl_store = ReceiverTaskStore::open_or_create(
            hl_state.clone(),
            TransferTaskKey { transfer_id: 89, ..key },
            payload.len() as u64,
            sha,
            principal,
            1,
        )
        .unwrap();
        let mut hl_bm = hl_store.verify_page_against_manifest(0, &sha, |_| {}).unwrap().0;
        fs::hard_link(hl_store.staging_path(), &victim).unwrap();
        assert_eq!(
            hl_store.write_and_commit_chunk(&mut hl_bm, 0, &sha, &[(0, payload)]),
            Err(ErrorCode::Forbidden)
        );
        assert_eq!(
            hl_store.write_staging_raw(0, payload, false),
            Err(ErrorCode::Forbidden)
        );
        assert!(hl_store.staging_writer().err() == Some(ErrorCode::Forbidden));
        assert!(hl_store.preallocate_staging().err() == Some(ErrorCode::Forbidden));
        assert_eq!(fs::metadata(&victim).unwrap().len(), 0);
        drop(hl_store);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn scan_and_prune_managed_task_dirs_respects_retention_and_protections() {
        let dir = std::env::temp_dir().join(format!("ara-prune-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let principal = LocalPrincipalBinding {
            local_user_id: [34; 32],
            target_dir_id: [35; 32],
            target_name_hash: [36; 32],
        };
        let payload = b"prune payload 123456";
        let sha: [u8; 32] = Sha256::digest(payload).into();
        let make_task = |name: &str, tid: u64| {
            let task_dir = dir.join(name);
            let key = TransferTaskKey {
                network_id: [31; 16],
                sender: ara_proto::PeerId([32; 32]),
                receiver: ara_proto::PeerId([33; 32]),
                transfer_id: tid,
            };
            let s = ReceiverTaskStore::open_or_create(
                task_dir.clone(),
                key,
                payload.len() as u64,
                sha,
                principal,
                1,
            )
            .unwrap();
            (task_dir, s)
        };

        let (partial_dir, partial_store) = make_task("partial", 1);
        drop(partial_store);

        let (protected_dir, protected_store) = make_task("protected", 2);
        drop(protected_store);

        let (intent_dir, mut intent_store) = make_task("intent", 3);
        intent_store.record_publish_intent_for_test(1).unwrap();
        drop(intent_store);

        let (locked_dir, _locked_guard) = make_task("locked", 4);

        let (receipt_dir, mut receipt_store) = make_task("receipt", 5);
        let dst = dir.join("published.bin");
        let mut bm = receipt_store
            .verify_page_against_manifest(0, &sha, |_| {})
            .unwrap()
            .0;
        receipt_store
            .write_and_commit_chunk(&mut bm, 0, &sha, &[(0, payload)])
            .unwrap();
        receipt_store
            .publish_verified(&dst, 1, || Ok(()), |_| {})
            .unwrap();
        drop(receipt_store);

        let mut protected = HashSet::new();
        protected.insert(protected_dir.clone());
        let future_now = SystemTime::now() + Duration::from_secs(100);

        let remaining = scan_and_prune_managed_task_dirs(
            &dir,
            Duration::from_secs(10),
            Duration::from_secs(10_000),
            &protected,
            future_now,
        );
        assert!(!partial_dir.exists(), "expired partial dir must be pruned");
        assert!(protected_dir.exists(), "protected dir must stay");
        assert!(intent_dir.exists(), "unconfirmed intent dir must stay");
        assert!(locked_dir.exists(), "locked dir must stay");
        assert!(receipt_dir.exists(), "unexpired receipt dir must stay");
        let expected_remaining = dir_disk_usage_bytes(&protected_dir)
            + dir_disk_usage_bytes(&intent_dir)
            + dir_disk_usage_bytes(&locked_dir)
            + dir_disk_usage_bytes(&receipt_dir);
        assert_eq!(remaining, expected_remaining);

        // Receipt expires when age >= receipt_retention.
        let remaining_after = scan_and_prune_managed_task_dirs(
            &dir,
            Duration::from_secs(10),
            Duration::from_secs(50),
            &protected,
            future_now,
        );
        assert!(!receipt_dir.exists(), "expired receipt dir must be pruned");
        assert_eq!(
            remaining_after,
            dir_disk_usage_bytes(&protected_dir)
                + dir_disk_usage_bytes(&intent_dir)
                + dir_disk_usage_bytes(&locked_dir)
        );

        drop(_locked_guard);
        let _ = fs::remove_dir_all(&dir);
    }
}

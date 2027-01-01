//! Durable per-page bitmap persistence, single-writer lock, and atomic no-overwrite publication
//! for Contract 6 v2 multi-stream transfers.

mod io;
mod records;
mod store;

use std::sync::{
    Mutex,
    atomic::{AtomicBool, Ordering},
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PublishGateState {
    Open,
    Cancelled,
    Committed,
}

/// Synchronizes transfer cancellation with the final atomic destination publish step.
/// Once `try_commit` / `try_commit_or_retry` succeeds, cancellation is permanently rejected.
pub struct PublishCommitGate {
    state: Mutex<PublishGateState>,
    cancelled: AtomicBool,
}

impl Default for PublishCommitGate {
    fn default() -> Self {
        Self::new()
    }
}

impl PublishCommitGate {
    pub fn new() -> Self {
        Self {
            state: Mutex::new(PublishGateState::Open),
            cancelled: AtomicBool::new(false),
        }
    }

    /// Attempt to cancel before publication commits. Returns `false` if already committed.
    pub fn try_cancel(&self) -> bool {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if *guard == PublishGateState::Committed {
            return false;
        }
        *guard = PublishGateState::Cancelled;
        self.cancelled.store(true, Ordering::Release);
        true
    }

    pub fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::Acquire)
    }

    pub fn is_committed(&self) -> bool {
        *self.state.lock().unwrap_or_else(|e| e.into_inner()) == PublishGateState::Committed
    }

    /// Execute an atomic publish commit if not yet cancelled.
    /// Returning `Ok(Some(v))` transitions to `Committed`; `Ok(None)` leaves the gate `Open`
    /// so a cross-device fallback can prepare outside the lock and retry.
    pub fn try_commit_or_retry<T>(
        &self,
        f: impl FnOnce() -> Result<Option<T>, ErrorCode>,
    ) -> Result<Option<T>, ErrorCode> {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        match *guard {
            PublishGateState::Cancelled => return Err(ErrorCode::Unspecified),
            PublishGateState::Committed => return Err(ErrorCode::InvalidFrame),
            PublishGateState::Open => {}
        }
        let res = f()?;
        if res.is_some() {
            *guard = PublishGateState::Committed;
        }
        Ok(res)
    }
}

pub use io::{
    CommitPolicy, FileIdentity, StagingWriter, block_len, chunk_len, file_identity,
    is_symlink_or_reparse, page_chunk_count, sha256_bytes, sha256_file_and_len,
    sha256_opened_file_and_len, total_chunks, total_pages, write_chunk_positional,
};
pub use records::{
    BITMAP_BYTES_PER_PAGE, LocalPrincipalBinding, METADATA_OVERHEAD_BYTES, PageBitmap,
    PublishIntent, PublishReceipt, StoreRecoveryState, TaskBindingRecord, TransferTaskKey,
};
pub use store::{
    DEFAULT_PARTIAL_STAGING_RETENTION, DEFAULT_RECEIPT_RETENTION, ReceiverTaskStore,
    dir_disk_usage_bytes, peek_highest_attempt, remove_unlocked_unpublished_task_dir,
    scan_and_prune_managed_task_dirs,
};

use ara_proto::ErrorCode;

#[cfg(test)]
mod tests {
    use super::*;
    use ara_proto::{ErrorCode, PeerId, file::CHUNK_SIZE};
    use sha2::{Digest, Sha256};
    use std::{fs, path::PathBuf};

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

    #[test]
    fn cross_device_intent_and_receipt_recover_without_mutating_binding_id() {
        let dir = test_temp_dir("xdev-recovery");
        let state_dir = dir.join("state");
        let dest = dir.join("copied.bin");
        let data = b"cross-device publish recovery payload";
        let hash: [u8; 32] = Sha256::digest(data).into();
        let key = TransferTaskKey {
            network_id: [1; 16],
            sender: PeerId([2; 32]),
            receiver: PeerId([3; 32]),
            transfer_id: 77,
        };
        let principal = LocalPrincipalBinding {
            local_user_id: [4; 32],
            target_dir_id: [5; 32],
            target_name_hash: [6; 32],
        };

        let binding_id = {
            let store = ReceiverTaskStore::open_or_create(
                state_dir.clone(),
                key,
                data.len() as u64,
                hash,
                principal,
                1,
            )
            .unwrap();
            let id = store.binding().staging_file_id;
            fs::write(&dest, data).unwrap();
            let copy_id = file_identity(&fs::File::open(&dest).unwrap()).unwrap();
            assert_ne!(copy_id, id);
            let intent = PublishIntent {
                task_key: key,
                size: data.len() as u64,
                sha256: hash,
                principal,
                staging_file_id: copy_id,
                attempt: 1,
            };
            io::atomic_write_record(&state_dir, "publish.intent", 2, &intent.encode()).unwrap();
            id
        };

        // Reopen with staging.part still present and different binding.staging_file_id.
        let mut store = ReceiverTaskStore::open_or_create(
            state_dir.clone(),
            key,
            data.len() as u64,
            hash,
            principal,
            2,
        )
        .unwrap();
        assert_eq!(store.binding().staging_file_id, binding_id);
        let recovered = store.reconcile_on_open(&dest).unwrap();
        let copy_id = file_identity(&fs::File::open(&dest).unwrap()).unwrap();
        let expected_receipt = PublishReceipt {
            task_key: key,
            size: data.len() as u64,
            sha256: hash,
            principal,
            published_file_id: copy_id,
            attempt: 1,
        };
        assert_eq!(recovered, StoreRecoveryState::Published(expected_receipt));

        // Forged destination with same hash but different identity still yields PublishConflict.
        let _ = fs::remove_file(state_dir.join("publish.receipt"));
        let forged = dir.join("forged.bin");
        fs::write(&forged, data).unwrap();
        assert_eq!(
            store.reconcile_on_open(&forged),
            Ok(StoreRecoveryState::PublishConflict)
        );
        // Subsequent reopen with receipt persisted returns Published immediately.
        io::atomic_write_record(&state_dir, "publish.receipt", 3, &expected_receipt.encode())
            .unwrap();
        assert_eq!(
            store.reconcile_on_open(&dest),
            Ok(StoreRecoveryState::Published(expected_receipt))
        );
        let _ = fs::remove_dir_all(dir);
    }
}

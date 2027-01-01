//! Contract 6 v2 multi-stream persistent file transfer engine over authenticated v2 sessions.
//!
//! Keeps v1 `TransferEngine`, `receive_to_staging`, and `send_resumable`/`receive_resumable`
//! untouched. Enforces:
//! - 18 B `CoordStreamHeader` (`0x02`) + 1 B `CoordLaneReply` + 18 B `DataStreamHeader` (`0x03`)
//! - `ALPN_PEER_V2` requirement on `BoundQuinnSession`
//! - Paged 2,048-chunk manifests, missing-chunk index mapping (`ChunkDispatch`), per-lane credit
//!   conservation (`0 <= W <= B <= H`), single-lane `FileCredit(0)` pause, dual-side `CoordV2Action`
//! - Progress-only watchdog (`30 s` default, paused only on task-level pause)
//! - Receipt shortcut allowed ONLY on reconnect check, never on initial Offer
//! - Single-writer durable persistence, source `FileIdentity` + hash checks, atomic no-overwrite
//!   publication, and clean cancel/revocation drain before releasing budgets/locks.

mod receiver;
mod receiver_lane;
mod sender;
mod sender_lane;
mod state;
mod wire;

pub use receiver::MultistreamReceiver;
pub use sender::MultistreamSender;
pub use sender_lane::{PrehashedFile, prehash_file_and_chunks, prehash_file_and_chunks_cancelable};
pub use state::{
    AttemptPauseState, ControlSignal, DEFAULT_IDLE_TIMEOUT, LanePreference, MAX_REMOTE_PAUSE,
    MissingChunkMap, MultistreamConfig, MultistreamHandle, MultistreamSource, MultistreamTarget,
    PROGRESS_REPORT_INTERVAL, ProgressFeedbackValidator, ProgressWatchdog, ReceiveOutcome,
};
pub use wire::MultistreamTransport;

#[cfg(test)]
mod tests {
    use super::sender_lane::prehash_source;
    use super::*;
    use crate::{
        budget::{BudgetConfig, DeviceTransferBudget},
        storage::file_identity,
    };
    use ara_proto::ErrorCode;
    use sha2::{Digest, Sha256};
    use std::time::{Duration, Instant};

    #[tokio::test]
    async fn prehash_source_rejects_mismatched_expected_identity() {
        let dir = std::env::temp_dir().join(format!(
            "ara-prehash-id-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path_a = dir.join("a.bin");
        let path_b = dir.join("b.bin");
        let data = b"hello world identity check";
        std::fs::write(&path_a, data).unwrap();
        std::fs::write(&path_b, data).unwrap();
        let digest: [u8; 32] = Sha256::digest(data).into();
        let id_a = file_identity(&std::fs::File::open(&path_a).unwrap()).unwrap();
        let id_b = file_identity(&std::fs::File::open(&path_b).unwrap()).unwrap();
        assert_ne!(id_a, id_b);
        let budget = DeviceTransferBudget::new(BudgetConfig::default());

        let err = match prehash_source(
            &path_a,
            data.len() as u64,
            &digest,
            Some(id_b),
            None,
            None,
            &budget,
            &|| Ok(()),
        )
        .await
        {
            Err(e) => e,
            Ok(_) => panic!("expected Forbidden for mismatched identity"),
        };
        assert_eq!(err, ErrorCode::Forbidden);

        let matched_id = match prehash_source(
            &path_a,
            data.len() as u64,
            &digest,
            Some(id_a),
            None,
            None,
            &budget,
            &|| Ok(()),
        )
        .await
        {
            Ok((id, _, _, verified_file)) => {
                assert!(verified_file.is_some());
                id
            }
            Err(e) => panic!("expected matching identity to succeed, got {e:?}"),
        };
        assert_eq!(matched_id, id_a);

        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn watchdog_paused_returns_none_and_caps_remote_pause() {
        let t0 = Instant::now();
        let mut wd = ProgressWatchdog::new(Duration::from_secs(30), None, t0);
        assert_eq!(wd.next_deadline(), Some(t0 + Duration::from_secs(30)));
        wd.set_task_paused(true, t0 + Duration::from_secs(5));
        assert_eq!(wd.next_deadline(), None);
        assert!(!wd.is_expired(t0 + Duration::from_secs(100)));
        wd.set_task_paused(false, t0 + Duration::from_secs(20));
        // Preserves 5s elapsed before pause => 25s remaining.
        assert_eq!(wd.next_deadline(), Some(t0 + Duration::from_secs(45)));

        wd.set_remote_paused(true, true, t0 + Duration::from_secs(20));
        assert_eq!(
            wd.next_deadline(),
            Some(t0 + Duration::from_secs(20) + MAX_REMOTE_PAUSE)
        );
        assert!(wd.is_expired(t0 + Duration::from_secs(20) + MAX_REMOTE_PAUSE));
        wd.set_remote_paused(false, false, t0 + Duration::from_secs(25));
        assert!(!wd.is_expired(t0 + Duration::from_secs(25)));
    }

    #[test]
    fn remote_pause_helper_enforces_watchdog_cap_and_clears_on_resume() {
        let mut pause_state = AttemptPauseState::default();
        let (paused_tx, _paused_rx) = tokio::sync::watch::channel(false);
        let mut wd = ProgressWatchdog::new(Duration::from_secs(30), None, Instant::now());
        wire::handle_remote_pause_action(
            ara_proto::file_v2::CoordV2Action::Pause,
            &mut pause_state,
            Some(&paused_tx),
            None,
            &mut wd,
        )
        .unwrap();
        let dl = wd.next_deadline().expect("remote pause must stay capped");
        assert!(wd.is_expired(dl));
        wire::handle_remote_pause_action(
            ara_proto::file_v2::CoordV2Action::Resume,
            &mut pause_state,
            Some(&paused_tx),
            None,
            &mut wd,
        )
        .unwrap();
        assert!(!pause_state.is_paused());
    }

    #[test]
    fn sanitize_display_name_blocks_traversal_ads_bidi_and_reserved() {
        assert_eq!(
            crate::sanitize_display_name("report-2026.pdf"),
            Ok("report-2026.pdf".into())
        );
        for bad in [
            "",
            ".",
            "..",
            "../evil",
            "a/b",
            "a\\b",
            "foo:bar",
            "NUL",
            "con.txt",
            "LPT1.exe",
            "trail.",
            "trail ",
            "a\u{202E}txt.exe",
            "a\0b",
        ] {
            assert_eq!(
                crate::sanitize_display_name(bad),
                Err(ErrorCode::InvalidFrame),
                "expected reject for {bad:?}"
            );
        }
    }
}

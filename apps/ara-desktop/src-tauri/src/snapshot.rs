//! The Linux/Windows webview can request only a read-only summary from a startup-pinned daemon.
use ara_client::ipc::SnapshotClient;
use ara_desktop::dto;
use ara_proto::ipc::Snapshot;
use serde_json::{Value, json};
use std::{ffi::OsString, sync::Mutex};
use tokio::sync::Semaphore;

#[cfg(target_os = "linux")]
#[path = "snapshot_launcher.rs"]
mod launcher;
#[cfg(windows)]
#[path = "snapshot_launcher_windows.rs"]
mod launcher;
use launcher::OwnedService;

#[cfg(target_os = "linux")]
type DaemonPid = i32;
#[cfg(windows)]
type DaemonPid = u32;

const OFFLINE: &str = "snapshot_unavailable";

pub(crate) struct SnapshotState {
    client: Option<SnapshotClient>,
    own_service: Mutex<Option<OwnedService>>,
    query: Semaphore,
}

#[derive(Debug, PartialEq, Eq)]
enum Launch {
    Offline,
    Existing(DaemonPid),
    StartReadOnly,
}

fn launch_requested(mut args: impl Iterator<Item = OsString>) -> Launch {
    let first = args.next();
    match first.as_deref().and_then(|arg| arg.to_str()) {
        Some("--start-readonly-daemon") if args.next().is_none() => Launch::StartReadOnly,
        Some("--daemon-pid") => match args
            .next()
            .and_then(|arg| arg.to_str()?.parse::<DaemonPid>().ok())
        {
            Some(pid) if pid > 0 && args.next().is_none() => Launch::Existing(pid),
            _ => Launch::Offline,
        },
        _ => Launch::Offline,
    }
}

impl SnapshotState {
    pub(crate) fn from_launcher() -> Self {
        let (client, service) = match launch_requested(std::env::args_os().skip(1)) {
            Launch::Offline => (None, None),
            Launch::Existing(pid) => (SnapshotClient::pin(pid).ok(), None),
            Launch::StartReadOnly => match OwnedService::start() {
                Ok((service, client)) => (Some(client), Some(service)),
                Err(error) => {
                    eprintln!("Ara read-only service did not start: {error}");
                    (None, None)
                }
            },
        };
        Self {
            client,
            own_service: Mutex::new(service),
            query: Semaphore::new(1),
        }
    }

    pub(crate) fn stop_owned_service(&self) {
        let service = self
            .own_service
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        drop(service);
    }
}

fn summarize(snapshot: Snapshot) -> Result<Value, &'static str> {
    let s = dto::Snapshot::try_from(snapshot).map_err(|_| OFFLINE)?;
    let peer = s.peers.first();
    Ok(json!({
        "sequence": s.sequence.to_string(),
        "room_name": s.room_name,
        "peer_count": s.peers.len(),
        "transfer_count": s.transfers.len(),
        "tx_bytes_per_sec": s.tx_bytes_per_sec.to_string(),
        "game_p99_ms": s.game_p99_ms,
        "first_peer_id": peer.map(|p| p.peer_id.as_str()),
        "first_path_id": peer.map(|p| p.path_id.to_string()),
        "first_transfer_id": s.transfers.first().map(|t| t.transfer_id.to_string())
    }))
}

#[tauri::command]
pub(crate) async fn get_snapshot(
    state: tauri::State<'_, SnapshotState>,
) -> Result<Value, &'static str> {
    let client = state.client.as_ref().ok_or(OFFLINE)?;
    let _slot = state.query.try_acquire().map_err(|_| OFFLINE)?;
    let snapshot = client.snapshot().await.map_err(|_| OFFLINE)?;
    summarize(snapshot)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ara_proto::ipc::{PathKind, PeerStatus, TransferState, TransferStatus};

    #[test]
    fn only_one_explicit_native_startup_mode_is_accepted() {
        let args = |values: &[&str]| launch_requested(values.iter().copied().map(OsString::from));
        assert_eq!(args(&["--daemon-pid", "431"]), Launch::Existing(431));
        assert_eq!(args(&["--start-readonly-daemon"]), Launch::StartReadOnly);
        for bad in [
            &[][..],
            &["--daemon-pid"][..],
            &["--daemon-pid", "0"][..],
            &["--daemon-pid", "-1"][..],
            &["https://local/?pid=431"][..],
            &["--daemon-pid", "431", "extra"][..],
            &["--start-readonly-daemon", "extra"][..],
            &["--start-readonly-daemon", "--daemon-pid", "431"][..],
            &["--daemon-pid", "431", "--start-readonly-daemon"][..],
        ] {
            assert_eq!(args(bad), Launch::Offline);
        }
    }

    #[test]
    fn summary_retains_long_ids_and_u64_as_strings() {
        let peer = vec![0xaa; 32];
        let s = summarize(Snapshot {
            sequence: 9_007_199_254_740_993,
            tx_bytes_per_sec: u64::MAX,
            peers: vec![PeerStatus {
                peer_id: peer.clone().into(),
                path_id: u64::MAX,
                path: PathKind::Direct as i32,
                ..PeerStatus::default()
            }],
            transfers: vec![TransferStatus {
                transfer_id: 9_007_199_254_740_997,
                peer_id: peer.into(),
                state: TransferState::Active as i32,
                ..TransferStatus::default()
            }],
            ..Snapshot::default()
        })
        .unwrap();
        assert_eq!(s["sequence"], "9007199254740993");
        assert_eq!(s["tx_bytes_per_sec"], "18446744073709551615");
        assert_eq!(s["first_peer_id"], "aa".repeat(32));
        assert_eq!(s["first_path_id"], "18446744073709551615");
        assert_eq!(s["first_transfer_id"], "9007199254740997");
    }
}

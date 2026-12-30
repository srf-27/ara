//! Persistent full-duplex C7 v1+v2 background driver for Ara Desktop.
//!
//! Runs strictly on one background thread (`ara-desktop-live-c7`) with:
//! - Startup-pinned daemon PID authentication via `ara_client::ipc::connect_daemon_stream`.
//! - Non-overlapping request ID allocation via C7 v2 `AllocateRequestRange`.
//! - Bounded command and reply queues (capacity 16) plus a single-slot coalesced snapshot inbox.
//! - Automatic `GetPolicyState` refresh on CAS `Rollback` (never silently overwrites).
//! - Clean `UnsubscribeTelemetry` and exit on drop without stopping the daemon or transfers.

#![cfg(any(target_os = "linux", windows))]

mod response;
mod session;

use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, Ordering},
};
#[cfg(feature = "test-harness")]
use std::thread::JoinHandle;

use ara_proto::{
    ipc::{
        v2::{NetStatus, PingResult},
        v3::MetricsSnapshot,
    },
    version::ProtocolRange,
};
use tokio::sync::mpsc;

use crate::{
    ipc_driver::{
        COMMAND_REPLY_QUEUE_CAP, CommandReply, CommandReplyQueue, LatestSnapshotSlot, SnapshotView,
    },
    model::Policy,
};
use session::run_live_session;

#[derive(Debug, Clone)]
pub enum LiveEndpoint {
    DefaultUser,
    #[cfg(target_os = "linux")]
    UnixSocket(std::path::PathBuf),
    #[cfg(windows)]
    NamedPipe(String),
}

#[derive(Debug, Clone)]
pub enum LiveCommand {
    CreateRoom {
        name: String,
        subnet_cidr: Option<String>,
    },
    JoinRoom(String),
    LeaveRoom,
    RotateRoomCode,
    KickMember([u8; 32]),
    DeleteRoom,
    SetPolicyCas {
        expected_revision: u64,
        policy: Policy,
    },
    PauseTransfer(u64),
    ResumeTransfer(u64),
    CancelTransfer(u64),
    DeclineFile(u64),
    SendFile {
        peer_id: [u8; 32],
        source_path: String,
    },
    AcceptFile {
        transfer_id: u64,
        dest_path: String,
    },
    SetPeerFileGrantV3 {
        scope: ara_proto::ipc::v3::FileGrantScope,
        peer_id: Option<[u8; 32]>,
        allow_files: bool,
        mode: ara_proto::ipc::v3::FileGrantTtlMode,
        ttl_secs: u64,
    },
    SetLanDiscovery(bool),
    SetLanDiscoveryV3 {
        enabled: bool,
        extra_udp_ports: Vec<u16>,
        allow_mdns: bool,
    },
    SendFolder {
        peer_id: [u8; 32],
        source_dir: String,
    },
    AcceptFolder {
        folder_id: u64,
        dest_dir: String,
    },
    DeclineFolder(u64),
    CancelFolder(u64),
    SetPeerNetworkAcl {
        peer_id: [u8; 32],
        allow_network: bool,
    },
    SetAppRoutePolicyV3 {
        mode: u32,
        app_paths: Vec<String>,
        exit_peer_id: Option<[u8; 32]>,
        dns_via_exit: bool,
    },
    SetExitServiceV3 {
        allow_exit: bool,
    },
    PingPeer([u8; 32]),
    RepairNetwork,
    ExportDiagnostics,
    #[cfg_attr(not(windows), allow(dead_code))]
    SetHidden(bool),
    Shutdown,
}

#[derive(Debug, Clone, Default)]
pub struct LiveDriverSnapshot {
    pub connected: bool,
    pub policy_revision: Option<u64>,
    pub preferred: Option<Policy>,
    pub effective: Option<Policy>,
    pub created_room_code: Option<String>,
    pub diagnostics_status: Option<String>,
    pub disconnected_reason: Option<String>,
    pub daemon_version: Option<String>,
    pub daemon_ipc_range: Option<ProtocolRange>,
    pub daemon_update_available: Option<String>,
    pub local_peer_hex: Option<String>,
    pub local_virtual_ip: Option<String>,
    pub local_allow_files: bool,
    pub lan_discovery_enabled: bool,
    pub allow_exit: bool,
    pub app_route_mode: u32,
    pub exit_peer_id: Option<[u8; 32]>,
    pub dns_via_exit: bool,
    pub extra_lan_ports: Vec<u16>,
    pub allow_mdns: bool,
    pub app_route_paths: Vec<String>,
    pub app_route_policy_detail: Option<String>,
    pub app_route_policy_active: bool,
    pub folders: Vec<ara_proto::ipc::v3::FolderStatus>,
    pub room_code: Option<String>,
    pub subnet_cidr: Option<String>,
    pub is_room_owner: bool,
    pub peer_virtual_ips: std::collections::HashMap<[u8; 32], String>,
    pub peer_allow_files: std::collections::HashMap<[u8; 32], bool>,
    pub peer_network_blocked: std::collections::HashMap<[u8; 32], bool>,
    pub last_ping: Option<PingResult>,
    pub app_routes: Option<ara_proto::ipc::v2::AppRouteStatus>,
    pub net_status: Option<NetStatus>,
    pub metrics: Option<MetricsSnapshot>,
}

pub struct LiveC7Driver {
    cmd_tx: mpsc::Sender<LiveCommand>,
    slot: Arc<LatestSnapshotSlot>,
    has_waker: AtomicBool,
    replies: CommandReplyQueue,
    meta: Arc<Mutex<LiveDriverSnapshot>>,
    shutdown: Arc<AtomicBool>,
    #[cfg(feature = "test-harness")]
    worker: Option<JoinHandle<()>>,
}

impl LiveC7Driver {
    pub fn connect(
        daemon_pid: u64,
        endpoint: LiveEndpoint,
        generation: u64,
        waker: Option<Arc<dyn Fn() + Send + Sync>>,
    ) -> Result<Self, String> {
        #[cfg(target_os = "linux")]
        let pid = i32::try_from(daemon_pid).map_err(|_| "Daemon PID out of range".to_owned())?;
        #[cfg(windows)]
        let pid = u32::try_from(daemon_pid).map_err(|_| "Daemon PID out of range".to_owned())?;

        let (cmd_tx, cmd_rx) = mpsc::channel(COMMAND_REPLY_QUEUE_CAP);
        let slot = Arc::new(LatestSnapshotSlot::new());
        let has_waker = AtomicBool::new(waker.is_some());
        if let Some(w) = waker {
            slot.set_waker(w);
        }
        let replies = CommandReplyQueue::new(COMMAND_REPLY_QUEUE_CAP);
        let reply_tx = replies.sender();
        let meta = Arc::new(Mutex::new(LiveDriverSnapshot::default()));
        let shutdown = Arc::new(AtomicBool::new(false));

        let slot_bg = slot.clone();
        let meta_bg = meta.clone();
        let shutdown_bg = shutdown.clone();
        let state = session::SessionState::new(
            generation.max(1),
            slot_bg.clone(),
            reply_tx,
            meta_bg.clone(),
        );
        let worker = std::thread::Builder::new()
            .name("ara-desktop-live-c7".to_owned())
            .spawn(move || {
                let Ok(rt) = tokio::runtime::Builder::new_current_thread()
                    .enable_io()
                    .enable_time()
                    .build()
                else {
                    record_disconnect(&meta_bg, &slot_bg, "IPC runtime init failed".to_owned());
                    return;
                };
                let res = rt.block_on(run_live_session(
                    pid,
                    endpoint,
                    cmd_rx,
                    state,
                    shutdown_bg.clone(),
                ));
                if !shutdown_bg.load(Ordering::Acquire) {
                    let msg = res
                        .err()
                        .unwrap_or_else(|| "C7 connection closed by daemon".to_owned());
                    record_disconnect(&meta_bg, &slot_bg, msg);
                }
            })
            .map_err(|e| format!("failed to spawn C7 live driver thread: {e}"))?;
        #[cfg(not(feature = "test-harness"))]
        drop(worker);

        Ok(Self {
            cmd_tx,
            slot,
            has_waker,
            replies,
            meta,
            shutdown,
            #[cfg(feature = "test-harness")]
            worker: Some(worker),
        })
    }

    /// Attach the GUI event-loop waker once after the UI starts (idempotent, lock-free fast path).
    pub fn ensure_waker(&self, waker: impl FnOnce() -> Arc<dyn Fn() + Send + Sync>) {
        if !self.has_waker.swap(true, Ordering::AcqRel) {
            self.slot.set_waker(waker());
        }
    }

    pub fn send(&self, cmd: LiveCommand) -> Result<(), &'static str> {
        self.cmd_tx
            .try_send(cmd)
            .map_err(|_| "C7 command queue full or closed")
    }

    pub fn take_latest_snapshot(&self) -> Option<(u64, SnapshotView)> {
        self.slot.take_latest()
    }

    pub fn try_recv_reply(&mut self) -> Option<CommandReply> {
        self.replies.try_recv()
    }

    #[cfg(test)]
    pub(crate) fn closed_for_test() -> Self {
        let (cmd_tx, cmd_rx) = mpsc::channel(1);
        drop(cmd_rx);
        Self {
            cmd_tx,
            slot: Arc::new(LatestSnapshotSlot::new()),
            has_waker: AtomicBool::new(false),
            replies: CommandReplyQueue::new(1),
            meta: Arc::new(Mutex::new(LiveDriverSnapshot::default())),
            shutdown: Arc::new(AtomicBool::new(true)),
            #[cfg(feature = "test-harness")]
            worker: None,
        }
    }

    pub fn meta(&self) -> LiveDriverSnapshot {
        self.meta.lock().map(|m| m.clone()).unwrap_or_default()
    }

    pub fn clear_created_room_code(&self) {
        if let Ok(mut m) = self.meta.lock() {
            m.created_room_code = None;
        }
    }

    pub fn take_last_ping(&self) -> Option<PingResult> {
        self.meta.lock().ok().and_then(|mut m| m.last_ping.take())
    }

    pub fn request_shutdown(&self) {
        self.shutdown.store(true, Ordering::Release);
        let _ = self.cmd_tx.try_send(LiveCommand::Shutdown);
    }

    #[cfg(feature = "test-harness")]
    pub fn shutdown_and_join(mut self) {
        self.request_shutdown();
        if let Some(handle) = self.worker.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for LiveC7Driver {
    fn drop(&mut self) {
        self.request_shutdown();
        // Do not block the UI thread if the OS socket is mid-timeout; worker exits on Shutdown/EOF.
    }
}

pub(super) fn record_disconnect(
    meta: &Mutex<LiveDriverSnapshot>,
    slot: &LatestSnapshotSlot,
    reason: String,
) {
    if let Ok(mut m) = meta.lock() {
        m.connected = false;
        m.created_room_code = None;
        m.disconnected_reason = Some(reason);
    }
    slot.wake_saved();
}

#[cfg(test)]
mod tests {
    use super::session::{IdRange, should_flush_resubscribe};

    #[test]
    fn visibility_resubscribe_defers_without_leaking_ids_until_range_refills() {
        let mut ids = IdRange::new();
        ids.install(1, 2, 3); // only 2 IDs remaining
        assert!(!should_flush_resubscribe(
            false,
            true,
            false,
            false,
            ids.remaining(),
            0
        ));
        assert_eq!(ids.remaining(), 2); // nothing leaked
        assert!(!should_flush_resubscribe(true, true, false, false, 10, 0));
        assert!(!should_flush_resubscribe(false, true, true, false, 10, 0));
        assert!(!should_flush_resubscribe(false, true, false, true, 10, 0));
        assert!(!should_flush_resubscribe(false, true, false, false, 10, 14));
        ids.install(3, 10, 12); // 3 IDs available
        assert!(should_flush_resubscribe(
            false,
            true,
            false,
            false,
            ids.remaining(),
            13
        ));
    }
}

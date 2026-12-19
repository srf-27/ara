//! Read-only Contract 7 local IPC endpoints.

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
pub use linux::{SnapshotClient, get_snapshot};

#[cfg(windows)]
mod windows;
#[cfg(windows)]
pub use windows::{
    IdleSnapshotState, ReadonlyPipeServer, SnapshotClient, get_snapshot,
    pipe_name_for_current_user, watch_process_exit,
};

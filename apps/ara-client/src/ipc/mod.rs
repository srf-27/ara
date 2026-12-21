//! Contract 7 local IPC endpoints and single-use file/diagnostics grant store.

pub mod grants;
pub use grants::{FileGrantPurpose, FileGrantStore, IssuedGrant, RedeemedGrant};

mod idle;
pub use idle::IdleSnapshotState;

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
pub use linux::{SnapshotClient, get_snapshot};

#[cfg(windows)]
mod windows;
#[cfg(windows)]
pub use windows::{
    ReadonlyPipeServer, SnapshotClient, get_snapshot, pipe_name_for_current_user,
    watch_process_exit,
};

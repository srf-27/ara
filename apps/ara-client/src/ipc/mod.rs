//! Contract 7 local IPC endpoints and single-use file/diagnostics grant store.

pub mod grants;
pub use grants::{FileGrantPurpose, FileGrantStore, IssuedGrant, RedeemedGrant};

pub mod service;
pub use service::{
    C7Backend, C7IncomingFrame, C7Service, CachedWriteOutcome, ConnectionState, MAX_ACK_CACHE,
    MAX_READ_CACHE, MAX_WRITE_ENTRIES, OperationQueryResult, PolicyRevisionStore, RequestIdRange,
    RequestRangeAllocator, SanitizedDiagnostics, ServiceCapabilities, WriteDedupeTable,
    atomic_write_verified, encode_c7_request, encode_c7_response, encode_c7_v2_request,
    encode_c7_v2_response, encode_c7_v3_request, encode_c7_v3_response, ensure_private_dir,
    read_c7_frame_buffered, read_c7_frame_buffered_with_deadline, read_c7_request, read_c7_request_buffered, read_c7_response,
    read_c7_v2_response, read_c7_v3_response, serve_c7_connection, write_c7_frame,
};

mod idle;
pub use idle::IdleSnapshotState;

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
pub use linux::{
    FullUnixServer, MAX_CONCURRENT_C7_CLIENTS, SnapshotClient, connect_daemon_stream,
    connect_default_daemon_stream, default_shared_socket_path, get_snapshot, signal_daemon_stop,
};

#[cfg(windows)]
mod windows;
#[cfg(windows)]
pub use windows::{
    FullPipeServer, MAX_CONCURRENT_C7_CLIENTS, ReadonlyPipeServer, SnapshotClient,
    connect_daemon_stream, connect_default_daemon_stream, current_user_sid_string, get_snapshot,
    on_installer_exit, pipe_name_for_current_user, signal_daemon_stop, watch_process_exit,
};

//! Ara control plane: device registration, room/ACL/file-grant management,
//! monotonic signed network snapshots (with sliding renewal), candidate leases,
//! embedded SQLite persistence, and relay/TCP-bridge brokering.
//!
//! For disposable, network-isolated fixtures only, set `ARA_CONTROL_MODE=isolated-development`.

pub mod api;
pub mod idempotency;
pub mod model;
pub mod relay_broker;
pub mod sqlite;
pub mod store;

pub use api::{ControlConfig, ControlState, RateLimitConfig, build_router};
pub use model::{
    AclRuleDto, CandidateEndpoint, CandidateLeaseDto, ControlError, DirectoryResponse,
    FileGrantRequest, IngressEndpoint, NatTransport, PublishedSnapshot, RedactedRoomCode,
    RelayDirectoryEntry, RelayInterconnectPolicy,
};
pub use sqlite::SqliteStore;
pub use store::{Clock, Store, system_clock};

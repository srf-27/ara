//! Ara S4-1 control plane: device registration, room/ACL/file-grant management,
//! monotonic signed network snapshots, rebuildable NAT candidate leases,
//! multi-ingress & R1<->R2 relay directory distribution, and governor rate limiting.

//!
//! The plain HTTP binary is **not** a production TLS terminator. Its loopback default serves
//! diagnostics. The [transport] library requires an externally provisioned control scope,
//! durable version journal, prearranged mutual TLS + C1 session, and a separate registration
//! policy. Its fixture profile does not specify first enrollment or production negotiation.
//! The opt-in `--prearranged-profile` serves a bounded, explicitly preconfigured roster on IPv4 localhost.
//! It is not a production ingress: `/healthz` reports liveness, but `/readyz`
//! returns 503 outside isolated development, even when the store is healthy.
//! `GET /v1/session/ready` is a separate, non-cacheable diagnostic for a bound,
//! registered peer whose current C1 floor and API share the same PostgreSQL store.
//! It checks primary/read-only status without writing; it does not attest to HA.
//! For disposable, network-isolated fixtures only, set `ARA_CONTROL_MODE=isolated-development`.
//! Bind published ports to host loopback. Never supply real credentials to that mode.
//! Database, signing seed and MAC secrets come from the environment, not CLI flags.
//! See `deploy/control/fresh-control-floor.md` for allocating a new control domain.
//!
//! Directional ACLs currently filter candidate discovery in both directions. C1 signed
//! snapshots carry membership and file permissions, not directional packet policy.
//! Existing data-plane sessions need an independent, versioned enforcement mechanism.

pub mod api;
pub(crate) mod floor;
pub mod idempotency;
pub mod model;
pub mod pg;
pub mod relay_broker;
#[cfg(target_os = "linux")]
pub mod session_probe;
pub mod store;
pub mod transport;

use std::path::Path;

pub use api::{
    ControlConfig, ControlState, PASSKEY_DOWNLOAD_TTL_SECS, RateLimitConfig, build_router,
};
pub use model::{
    AclRuleDto, CandidateEndpoint, CandidateLeaseDto, ControlError, DirectoryResponse,
    FileGrantRequest, IngressEndpoint, NatTransport, PublishedSnapshot, RedactedRoomCode,
    RelayDirectoryEntry, RelayInterconnectPolicy,
};
pub use pg::PgStore;
pub use store::{Clock, MemStore, Store, system_clock};

/// Load SQLx migrations from the workspace `migrations/` directory.
pub async fn load_migrator(
    migrations_dir: &Path,
) -> Result<sqlx::migrate::Migrator, sqlx::migrate::MigrateError> {
    sqlx::migrate::Migrator::new(migrations_dir).await
}

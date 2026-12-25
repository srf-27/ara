//! Signed GitHub Releases self-updater and manifest tooling for Ara components.

mod apply;
mod http;
mod manifest;

pub use apply::{
    ApplyOutcome, DEFAULT_CHECK_TIMEOUT, DEFAULT_DOWNLOAD_TIMEOUT, UpdateCheckResult, UpdateConfig,
    check_and_apply, check_update, cleanup_stale_backup, download_and_stage, install_binary_atomic,
    smoke_verify_binary, spawn_relaunch,
};
pub use http::{download_to_file_verified, fetch_bytes};
pub use manifest::{
    GITHUB_DOWNLOAD_PREFIX, GITHUB_REPO, MANIFEST_SCHEMA_VERSION, ManifestProtocols, ReleaseAsset,
    ReleaseManifest, SIGNING_DOMAIN, SignedReleaseManifest, UpdateError, asset_download_url,
    current_target_triple, manifest_url, parse_hex_fixed, resolve_pinned_public_key, sign_manifest,
    verify_signed_manifest,
};

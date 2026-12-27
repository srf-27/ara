//! Signed GitHub Releases self-updater and manifest tooling for Ara components.

mod apply;
mod http;
mod manifest;

pub use apply::{
    ApplyOutcome, DEFAULT_CHECK_TIMEOUT, DEFAULT_DOWNLOAD_TIMEOUT, UpdateCheckResult, UpdateConfig,
    check_and_apply, check_update, cleanup_stale_backup, create_private_staging_dir,
    download_and_stage, install_binary_atomic, install_binary_atomic_verified, smoke_verify_binary,
    spawn_relaunch,
};
pub use http::{download_to_file_verified, fetch_bytes};
pub use manifest::{
    ComponentEntry, GITHUB_DOWNLOAD_PREFIX, GITHUB_REPO, MANIFEST_SCHEMA_VERSION,
    ManifestProtocols, ReleaseAsset, ReleaseManifest, SIGNING_DOMAIN, SignedReleaseManifest,
    UpdateError, asset_download_url, current_target_triple, is_safe_archive_member, manifest_url,
    parse_hex_fixed, resolve_pinned_public_key, sign_manifest, verify_signed_manifest,
};

/// Restart only after listeners have closed. Enrollment inputs are single-use.
pub fn restart_updated(exe: &std::path::Path, extra_args: Vec<String>) -> std::io::Result<()> {
    let mut cmd = std::process::Command::new(exe);
    cmd.env_remove("ARA_AUTH_KEY");
    let mut args = std::env::args_os().skip(1);
    while let Some(arg) = args.next() {
        let text = arg.to_string_lossy();
        let flag = text.split('=').next().unwrap_or_default();
        match flag {
            "--auth-key"
            | "--bootstrap-passkey-file"
            | "--bootstrap-passkey-ttl-secs"
            | "--bootstrap-passkey-max-uses" => {
                if !text.contains('=') {
                    args.next();
                }
            }
            "--auth-key-stdin"
            | "--signal-ready"
            | "--bootstrap-passkey-unlimited"
            | "--bootstrap-passkey-permanent" => {}
            _ => {
                cmd.arg(arg);
            }
        }
    }
    cmd.args(extra_args);
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        Err(cmd.exec())
    }
    #[cfg(not(unix))]
    cmd.spawn().map(|_| ())
}

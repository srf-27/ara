//! Signed GitHub Releases self-updater and manifest tooling for Ara components.

mod apply;
mod http;
mod manifest;

pub use apply::{
    ApplyOutcome, DEFAULT_CHECK_TIMEOUT, DEFAULT_DOWNLOAD_TIMEOUT, UpdateCheckResult, UpdateConfig,
    check_and_apply, check_update, cleanup_stale_backup, create_private_staging_dir,
    create_private_temp_staging_dir, download_and_stage, download_and_stage_with_progress,
    install_binary_atomic, install_binary_atomic_verified, smoke_verify_binary,
    spawn_inno_installer, spawn_relaunch,
};
pub use http::{download_to_file_verified, download_to_file_verified_with_progress, fetch_bytes};
pub use manifest::{
    ComponentEntry, GITHUB_DOWNLOAD_PREFIX, GITHUB_REPO, MANIFEST_SCHEMA_VERSION,
    ManifestProtocols, ReleaseAsset, ReleaseManifest, SIGNING_DOMAIN, SignedReleaseManifest,
    UpdateError, asset_download_url, current_target_triple, is_safe_archive_member, manifest_url,
    parse_hex_fixed, resolve_pinned_public_key, select_asset_for_target, sign_manifest,
    target_triple_for, verify_signed_manifest,
};

/// Strip single-use enrollment and ready-signaling flags before re-execing an updated binary.
pub fn sanitize_restart_args(
    args: impl IntoIterator<Item = std::ffi::OsString>,
) -> Vec<std::ffi::OsString> {
    let mut out = Vec::new();
    let mut iter = args.into_iter();
    while let Some(arg) = iter.next() {
        let text = arg.to_string_lossy();
        let flag = text.split('=').next().unwrap_or_default();
        match flag {
            "--auth-key"
            | "--bootstrap-passkey-file"
            | "--bootstrap-passkey-ttl-secs"
            | "--bootstrap-passkey-max-uses" => {
                if !text.contains('=') {
                    iter.next();
                }
            }
            "--auth-key-stdin"
            | "--signal-ready"
            | "--bootstrap-passkey-unlimited"
            | "--bootstrap-passkey-permanent" => {}
            _ => {
                out.push(arg);
            }
        }
    }
    out
}

/// Restart only after listeners have closed. Enrollment inputs are single-use.
pub fn restart_updated(exe: &std::path::Path, extra_args: Vec<String>) -> std::io::Result<()> {
    let mut cmd = std::process::Command::new(exe);
    cmd.env_remove("ARA_AUTH_KEY");
    cmd.args(sanitize_restart_args(std::env::args_os().skip(1)));
    cmd.args(extra_args);
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        Err(cmd.exec())
    }
    #[cfg(not(unix))]
    cmd.spawn().map(|_| ())
}

//! Signed GitHub Releases self-updater and manifest tooling for Ara components.

mod apply;
mod http;
mod manifest;

pub use apply::{
    ApplyOutcome, CoordinatedApplyOutcome, DEFAULT_CHECK_TIMEOUT, DEFAULT_DOWNLOAD_TIMEOUT,
    UpdateCheckResult, UpdateConfig, apply_coordinated_desktop_update, check_and_apply,
    check_update, check_update_from_manifest, cleanup_stale_backup, create_private_staging_dir,
    create_private_temp_staging_dir, download_and_stage, download_and_stage_with_progress,
    install_binary_atomic, install_binary_atomic_verified, read_binary_version,
    smoke_verify_binary, spawn_inno_installer, spawn_relaunch,
};
pub use http::{download_to_file_verified, download_to_file_verified_with_progress, fetch_bytes};
pub use manifest::{
    ComponentEntry, GITHUB_DOWNLOAD_PREFIX, GITHUB_REPO, MANIFEST_SCHEMA_VERSION,
    ManifestProtocols, ReleaseAsset, ReleaseManifest, SIGNING_DOMAIN, SignedReleaseManifest,
    UpdateError, asset_download_url, current_target_triple, is_safe_archive_member, manifest_url,
    parse_hex_fixed, resolve_pinned_public_key, resolve_verified_component_manifest,
    select_asset_for_target, sign_manifest, target_triple_for, verify_signed_manifest,
};

/// Strip single-use enrollment and ready-signaling flags before re-execing an updated binary.
pub fn sanitize_restart_args(
    args: impl IntoIterator<Item = std::ffi::OsString>,
) -> Vec<std::ffi::OsString> {
    let mut out = Vec::new();
    let mut iter = args.into_iter();
    let mut after_sep = false;
    while let Some(arg) = iter.next() {
        if after_sep {
            out.push(arg);
            continue;
        }
        let text = arg.to_string_lossy();
        if text == "--" {
            after_sep = true;
            out.push(arg);
            continue;
        }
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

/// Sanitize `raw_args`, merge `extra_args`, and deduplicate flags that conflict under clap
/// (`--allow-exit`, single-value `--control-url` / `--authority-peer-id`) or duplicate
/// (`--exit-allow-local-port`).
pub fn build_restart_args(
    raw_args: impl IntoIterator<Item = std::ffi::OsString>,
    extra_args: impl IntoIterator<Item = std::ffi::OsString>,
) -> Vec<std::ffi::OsString> {
    use std::collections::HashSet;
    let sanitized = sanitize_restart_args(raw_args);
    let mut out = Vec::new();
    let mut seen_allow_exit = false;
    let mut seen_control_url = false;
    let mut seen_authority = false;
    let mut seen_ports: HashSet<String> = HashSet::new();
    let mut after_sep = false;

    let mut push_from = |items: Vec<std::ffi::OsString>, is_extra: bool| {
        let mut iter = items.into_iter();
        while let Some(arg) = iter.next() {
            if after_sep {
                out.push(arg);
                continue;
            }
            let text = arg.to_string_lossy().into_owned();
            if text == "--" {
                after_sep = true;
                out.push(arg);
                continue;
            }
            if text == "--allow-exit" {
                if !seen_allow_exit {
                    seen_allow_exit = true;
                    out.push(arg);
                }
                continue;
            }
            if let Some(val) = text.strip_prefix("--exit-allow-local-port=") {
                if seen_ports.insert(val.to_owned()) {
                    out.push(arg);
                }
                continue;
            }
            if text == "--exit-allow-local-port" {
                if let Some(val) = iter.next() {
                    if seen_ports.insert(val.to_string_lossy().into_owned()) {
                        out.push(arg);
                        out.push(val);
                    }
                } else {
                    out.push(arg);
                }
                continue;
            }
            if text == "--control-url" || text.starts_with("--control-url=") {
                let has_eq = text.contains('=');
                if seen_control_url && is_extra {
                    if !has_eq {
                        iter.next();
                    }
                    continue;
                }
                seen_control_url = true;
                out.push(arg);
                if !has_eq && let Some(val) = iter.next() {
                    out.push(val);
                }
                continue;
            }
            if text == "--authority-peer-id" || text.starts_with("--authority-peer-id=") {
                let has_eq = text.contains('=');
                if seen_authority && is_extra {
                    if !has_eq {
                        iter.next();
                    }
                    continue;
                }
                seen_authority = true;
                out.push(arg);
                if !has_eq && let Some(val) = iter.next() {
                    out.push(val);
                }
                continue;
            }
            out.push(arg);
        }
    };

    let mut tail = Vec::new();
    let head = if let Some(sep_pos) = sanitized
        .iter()
        .position(|a| a.to_string_lossy() == "--")
    {
        let mut head = sanitized;
        tail = head.split_off(sep_pos);
        head
    } else {
        sanitized
    };

    push_from(head, false);
    let extra_vec: Vec<std::ffi::OsString> = extra_args.into_iter().collect();
    if !extra_vec.is_empty() {
        push_from(extra_vec, true);
    }
    out.extend(tail);
    out
}

/// Restart only after listeners have closed. Enrollment inputs are single-use.
pub fn restart_updated(exe: &std::path::Path, extra_args: Vec<String>) -> std::io::Result<()> {
    let mut cmd = std::process::Command::new(exe);
    cmd.env_remove("ARA_AUTH_KEY");
    cmd.args(build_restart_args(
        std::env::args_os().skip(1),
        extra_args.into_iter().map(std::ffi::OsString::from),
    ));
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        Err(cmd.exec())
    }
    #[cfg(not(unix))]
    cmd.spawn().map(|_| ())
}

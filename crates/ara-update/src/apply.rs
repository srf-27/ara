//! Update discovery, compatibility gating, staging, smoke check, atomic swap, and relaunch.

use std::{
    fs, io,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use ara_proto::version::{Component, ProtocolSet, SemVer};

use crate::{
    http::{download_to_file_verified, fetch_bytes},
    manifest::{
        MAX_MANIFEST_BYTES, ReleaseAsset, ReleaseManifest, UpdateError, current_target_triple,
        manifest_url, verify_signed_manifest,
    },
};

pub const DEFAULT_CHECK_TIMEOUT: Duration = Duration::from_secs(15);
pub const DEFAULT_DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(180);

#[derive(Debug, Clone)]
pub struct UpdateConfig {
    pub component: Component,
    pub current_version: SemVer,
    pub public_key: [u8; 32],
    /// Optional protocol set of the currently connected peer/server to guard cross-version updates.
    pub peer_protocols: Option<ProtocolSet>,
    /// Override manifest URL (used in automated tests; defaults to GitHub Releases channel pointer).
    pub manifest_url_override: Option<String>,
    /// Strictly `false` in production; permits loopback `http://127.0.0.1` / `[::1]` in tests only.
    pub allow_loopback_http: bool,
}

impl UpdateConfig {
    pub fn for_production(
        component: Component,
        current_version: SemVer,
        public_key: [u8; 32],
        peer_protocols: Option<ProtocolSet>,
    ) -> Self {
        Self {
            component,
            current_version,
            public_key,
            peer_protocols,
            manifest_url_override: None,
            allow_loopback_http: false,
        }
    }
}

#[derive(Debug, Clone)]
pub enum UpdateCheckResult {
    UpToDate {
        current: SemVer,
        latest: SemVer,
    },
    UpdateAvailable {
        current: SemVer,
        latest: SemVer,
        manifest: Box<ReleaseManifest>,
        asset: ReleaseAsset,
    },
    Incompatible {
        current: SemVer,
        latest: SemVer,
        reason: String,
    },
}

#[derive(Debug, Clone)]
pub enum ApplyOutcome {
    UpToDate {
        current: SemVer,
        latest: SemVer,
    },
    Incompatible {
        current: SemVer,
        latest: SemVer,
        reason: String,
    },
    Updated {
        from: SemVer,
        to: SemVer,
        backup_path: PathBuf,
    },
}

pub async fn check_update(cfg: &UpdateConfig) -> Result<UpdateCheckResult, UpdateError> {
    let url = cfg
        .manifest_url_override
        .clone()
        .unwrap_or_else(|| manifest_url(cfg.component));
    let raw = fetch_bytes(
        &url,
        MAX_MANIFEST_BYTES,
        DEFAULT_CHECK_TIMEOUT,
        cfg.allow_loopback_http,
    )
    .await?;
    let manifest = verify_signed_manifest(
        &raw,
        cfg.component,
        &cfg.public_key,
        cfg.allow_loopback_http,
    )?;
    let latest = SemVer::parse(&manifest.version)
        .map_err(|e| UpdateError::InvalidManifest(e.to_string()))?;
    if latest <= cfg.current_version {
        return Ok(UpdateCheckResult::UpToDate {
            current: cfg.current_version.clone(),
            latest,
        });
    }
    if let Some(peer) = cfg.peer_protocols {
        let next_protocols = manifest.protocols.to_protocol_set()?;
        if let Err(err) = next_protocols.check_compatible(&peer) {
            return Ok(UpdateCheckResult::Incompatible {
                current: cfg.current_version.clone(),
                latest,
                reason: err.to_string(),
            });
        }
    }
    let target = current_target_triple();
    let Some(asset) = manifest.assets.iter().find(|a| a.target == target).cloned() else {
        return Err(UpdateError::MissingAsset(target.to_owned()));
    };
    Ok(UpdateCheckResult::UpdateAvailable {
        current: cfg.current_version.clone(),
        latest,
        manifest: Box::new(manifest),
        asset,
    })
}

pub async fn download_and_stage(
    cfg: &UpdateConfig,
    asset: &ReleaseAsset,
    staging_dir: &Path,
) -> Result<PathBuf, UpdateError> {
    fs::create_dir_all(staging_dir)?;
    let staged = staging_dir.join(&asset.filename);
    download_to_file_verified(
        &asset.url,
        &staged,
        asset.size,
        &asset.sha256,
        DEFAULT_DOWNLOAD_TIMEOUT,
        cfg.allow_loopback_http,
    )
    .await?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = fs::metadata(&staged)?.permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&staged, perms)?;
    }
    Ok(staged)
}

pub fn smoke_verify_binary(candidate: &Path, expected_version: &SemVer) -> Result<(), UpdateError> {
    let output = Command::new(candidate)
        .arg("--version")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .map_err(|e| UpdateError::SmokeCheckFailed(format!("failed to execute candidate: {e}")))?;
    if !output.status.success() {
        return Err(UpdateError::SmokeCheckFailed(format!(
            "candidate --version exited with {}",
            output.status
        )));
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    let expected = expected_version.to_string();
    if !stdout.contains(&expected) {
        return Err(UpdateError::SmokeCheckFailed(format!(
            "expected version {expected} in --version output, got: {}",
            stdout.trim()
        )));
    }
    Ok(())
}

fn backup_path_for(target_exe: &Path) -> PathBuf {
    let mut name = target_exe.file_name().unwrap_or_default().to_os_string();
    name.push(".old");
    target_exe.with_file_name(name)
}

/// Atomically replaces `target_exe` with `staged_bin`, keeping a `.old` backup and rolling back
/// if the swap fails partway through.
pub fn install_binary_atomic(target_exe: &Path, staged_bin: &Path) -> Result<PathBuf, UpdateError> {
    let meta = fs::symlink_metadata(target_exe).map_err(|e| {
        UpdateError::InvalidTarget(format!("cannot stat {}: {e}", target_exe.display()))
    })?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(UpdateError::InvalidTarget(
            "target executable must be a regular non-symlink file".to_owned(),
        ));
    }
    let parent = target_exe.parent().ok_or_else(|| {
        UpdateError::InvalidTarget("target executable has no parent dir".to_owned())
    })?;
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let temp_new = parent.join(format!(".ara-update-{}-{nanos}.new", std::process::id()));
    let backup = backup_path_for(target_exe);

    fs::copy(staged_bin, &temp_new)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = fs::metadata(&temp_new)?.permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&temp_new, perms)?;
    }

    if let Ok(bm) = fs::symlink_metadata(&backup)
        && !bm.file_type().is_symlink()
        && bm.is_file()
    {
        let _ = fs::remove_file(&backup);
    }

    #[cfg(windows)]
    {
        if let Err(err) = fs::rename(target_exe, &backup) {
            let _ = fs::remove_file(&temp_new);
            return Err(UpdateError::Io(format!(
                "failed to move current binary to backup: {err}"
            )));
        }
        if let Err(err) = fs::rename(&temp_new, target_exe) {
            let _ = fs::rename(&backup, target_exe);
            let _ = fs::remove_file(&temp_new);
            return Err(UpdateError::Io(format!(
                "failed to install new binary (rolled back): {err}"
            )));
        }
    }

    #[cfg(not(windows))]
    {
        if let Err(err) = fs::copy(target_exe, &backup) {
            let _ = fs::remove_file(&temp_new);
            return Err(UpdateError::Io(format!(
                "failed to back up current binary: {err}"
            )));
        }
        if let Err(err) = fs::rename(&temp_new, target_exe) {
            let _ = fs::remove_file(&temp_new);
            return Err(UpdateError::Io(format!("failed to replace binary: {err}")));
        }
    }

    Ok(backup)
}

pub async fn check_and_apply(
    cfg: &UpdateConfig,
    target_exe: &Path,
) -> Result<ApplyOutcome, UpdateError> {
    match check_update(cfg).await? {
        UpdateCheckResult::UpToDate { current, latest } => {
            Ok(ApplyOutcome::UpToDate { current, latest })
        }
        UpdateCheckResult::Incompatible {
            current,
            latest,
            reason,
        } => Ok(ApplyOutcome::Incompatible {
            current,
            latest,
            reason,
        }),
        UpdateCheckResult::UpdateAvailable {
            current,
            latest,
            asset,
            ..
        } => {
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos();
            let staging = std::env::temp_dir().join(format!(
                "ara-update-{}-{}-{nanos}",
                cfg.component,
                std::process::id()
            ));
            let res = async {
                let staged = download_and_stage(cfg, &asset, &staging).await?;
                smoke_verify_binary(&staged, &latest)?;
                let backup_path = install_binary_atomic(target_exe, &staged)?;
                Ok::<PathBuf, UpdateError>(backup_path)
            }
            .await;
            let _ = fs::remove_dir_all(&staging);
            let backup_path = res?;
            Ok(ApplyOutcome::Updated {
                from: current,
                to: latest,
                backup_path,
            })
        }
    }
}

/// Remove a leftover `<exe>.old` backup created by a prior self-update.
pub fn cleanup_stale_backup(current_exe: &Path) {
    let backup = backup_path_for(current_exe);
    if let Ok(meta) = fs::symlink_metadata(&backup)
        && !meta.file_type().is_symlink()
        && meta.is_file()
    {
        let _ = fs::remove_file(&backup);
    }
}

pub fn spawn_relaunch(exe: &Path, extra_args: &[&str]) -> io::Result<()> {
    Command::new(exe)
        .args(extra_args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    Ok(())
}

//! Update discovery, compatibility gating, staging, smoke check, atomic swap, and relaunch.

use std::{
    fs, io,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::Duration,
};

use ara_proto::version::{Component, ProtocolSet, SemVer};

use crate::{
    http::{download_to_file_verified_with_progress, fetch_bytes, verify_file_sha256},
    manifest::{
        MAX_MANIFEST_BYTES, ReleaseAsset, ReleaseManifest, UpdateError, current_target_triple,
        manifest_url, select_asset_for_target, verify_signed_manifest,
    },
};

pub const DEFAULT_CHECK_TIMEOUT: Duration = Duration::from_secs(15);
pub const DEFAULT_DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(180);
const SMOKE_CHECK_TIMEOUT: Duration = Duration::from_secs(10);

fn random_hex_16() -> Result<String, UpdateError> {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).map_err(|e| UpdateError::Io(format!("CSPRNG failed: {e}")))?;
    Ok(hex::encode(bytes))
}

#[cfg(unix)]
fn private_directory(dir: &Path, fresh: bool) -> io::Result<()> {
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
    fs::DirBuilder::new()
        .recursive(!fresh)
        .mode(0o700)
        .create(dir)?;
    let meta = fs::symlink_metadata(dir)?;
    if !meta.is_dir() || meta.permissions().mode() & 0o077 != 0 {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok(())
}

#[cfg(windows)]
#[path = "staging_windows.rs"]
mod staging_windows;
#[cfg(windows)]
use staging_windows::private_directory;

/// Create a private CSPRNG-named `0700` staging directory under the system temp directory.
pub fn create_private_temp_staging_dir(label: &str) -> Result<PathBuf, UpdateError> {
    if label.is_empty()
        || !label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    {
        return Err(UpdateError::InvalidTarget("invalid staging label".into()));
    }
    let rand = random_hex_16()?;
    let dir = std::env::temp_dir().join(format!(".ara-stage-{label}-{rand}"));
    private_directory(&dir, true)?;
    Ok(dir)
}

/// Create a private CSPRNG-named `0700` staging directory beside `target_exe` (or temp fallback).
pub fn create_private_staging_dir(target_exe: &Path, label: &str) -> Result<PathBuf, UpdateError> {
    if label.is_empty()
        || !label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    {
        return Err(UpdateError::InvalidTarget("invalid staging label".into()));
    }
    let rand = random_hex_16()?;
    let dir_name = format!(".ara-stage-{label}-{rand}");
    let try_create = |base: &Path| -> io::Result<PathBuf> {
        let dir = base.join(&dir_name);
        private_directory(&dir, true)?;
        Ok(dir)
    };
    if let Some(parent) = target_exe.parent()
        && let Ok(dir) = try_create(parent)
    {
        return Ok(dir);
    }
    try_create(&std::env::temp_dir()).map_err(Into::into)
}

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
    InstallerLaunched {
        from: SemVer,
        to: SemVer,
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
    let asset = select_asset_for_target(&manifest, current_target_triple())?.clone();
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
    download_and_stage_with_progress(cfg, asset, staging_dir, |_, _| {}).await
}

pub async fn download_and_stage_with_progress<F>(
    cfg: &UpdateConfig,
    asset: &ReleaseAsset,
    staging_dir: &Path,
    on_progress: F,
) -> Result<PathBuf, UpdateError>
where
    F: FnMut(u64, u64),
{
    private_directory(staging_dir, false)?;
    let staged = staging_dir.join(&asset.filename);
    download_to_file_verified_with_progress(
        &asset.url,
        &staged,
        asset.size,
        &asset.sha256,
        DEFAULT_DOWNLOAD_TIMEOUT,
        cfg.allow_loopback_http,
        on_progress,
    )
    .await?;
    let binary_path = if let Some(member) = asset.archive_member.as_deref() {
        if !crate::manifest::is_safe_archive_member(member) {
            return Err(UpdateError::InvalidManifest(format!(
                "unsafe archive member path: {member}"
            )));
        }
        let expected_bin_sha = asset.binary_sha256.as_deref().ok_or_else(|| {
            UpdateError::InvalidManifest("archive asset missing binary_sha256".to_owned())
        })?;
        let out = Command::new("tar")
            .arg("-xf")
            .arg(&staged)
            .arg("-C")
            .arg(staging_dir)
            .arg(member)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .output()
            .map_err(|e| UpdateError::Io(format!("failed to invoke tar for extraction: {e}")))?;
        if !out.status.success() {
            return Err(UpdateError::Io(format!(
                "failed to extract {member} from {}: {}",
                asset.filename,
                String::from_utf8_lossy(&out.stderr).trim()
            )));
        }
        let extracted = staging_dir.join(member);
        let emeta = fs::symlink_metadata(&extracted)?;
        if emeta.file_type().is_symlink() || !emeta.is_file() {
            return Err(UpdateError::InvalidTarget(
                "extracted archive member must be a regular non-symlink file".to_owned(),
            ));
        }
        verify_file_sha256(&extracted, expected_bin_sha)?;
        extracted
    } else {
        staged
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = fs::metadata(&binary_path)?.permissions();
        perms.set_mode(0o700);
        fs::set_permissions(&binary_path, perms)?;
    }
    Ok(binary_path)
}

pub fn smoke_verify_binary(candidate: &Path, expected_version: &SemVer) -> Result<(), UpdateError> {
    let mut cmd = Command::new(candidate);
    cmd.arg("--version")
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    // Windows DLL loader needs SYSTEMROOT/WINDIR/PATH even under minimal env.
    #[cfg(windows)]
    for key in ["SYSTEMROOT", "WINDIR", "PATH"] {
        if let Some(val) = std::env::var_os(key) {
            cmd.env(key, val);
        }
    }
    let mut child = cmd
        .spawn()
        .map_err(|e| UpdateError::SmokeCheckFailed(format!("failed to execute candidate: {e}")))?;
    let start = std::time::Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) if start.elapsed() < SMOKE_CHECK_TIMEOUT => {
                std::thread::sleep(Duration::from_millis(25));
            }
            Ok(None) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(UpdateError::SmokeCheckFailed(
                    "candidate --version timed out after 10 s".to_owned(),
                ));
            }
            Err(e) => {
                let _ = child.kill();
                return Err(UpdateError::SmokeCheckFailed(format!(
                    "failed waiting on candidate: {e}"
                )));
            }
        }
    }
    let output = child.wait_with_output().map_err(|e| {
        UpdateError::SmokeCheckFailed(format!("failed reading candidate output: {e}"))
    })?;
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
    install_binary_atomic_verified(target_exe, staged_bin, None)
}

/// Same as `install_binary_atomic`, re-verifying `expected_sha256_hex` right before rename.
pub fn install_binary_atomic_verified(
    target_exe: &Path,
    staged_bin: &Path,
    expected_sha256_hex: Option<&str>,
) -> Result<PathBuf, UpdateError> {
    let meta = fs::symlink_metadata(target_exe).map_err(|e| {
        UpdateError::InvalidTarget(format!("cannot stat {}: {e}", target_exe.display()))
    })?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(UpdateError::InvalidTarget(
            "target executable must be a regular non-symlink file".to_owned(),
        ));
    }
    if let Some(expected) = expected_sha256_hex {
        verify_file_sha256(staged_bin, expected)?;
    }
    let parent = target_exe.parent().ok_or_else(|| {
        UpdateError::InvalidTarget("target executable has no parent dir".to_owned())
    })?;
    let rand = random_hex_16()?;
    let temp_new = parent.join(format!(".ara-update-{rand}.new"));
    let backup = backup_path_for(target_exe);

    {
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            #[cfg(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "arm")))]
            const O_NOFOLLOW: i32 = 0o100000;
            #[cfg(all(
                target_os = "linux",
                not(any(target_arch = "aarch64", target_arch = "arm"))
            ))]
            const O_NOFOLLOW: i32 = 0o400000;
            #[cfg(not(target_os = "linux"))]
            const O_NOFOLLOW: i32 = 0x0100;
            opts.mode(0o755).custom_flags(O_NOFOLLOW);
        }
        let mut dst = opts.open(&temp_new)?;
        let mut src = fs::File::open(staged_bin)?;
        io::copy(&mut src, &mut dst)?;
        dst.sync_all()?;
    }
    if let Some(expected) = expected_sha256_hex
        && let Err(err) = verify_file_sha256(&temp_new, expected)
    {
        let _ = fs::remove_file(&temp_new);
        return Err(err);
    }

    if let Ok(bm) = fs::symlink_metadata(&backup) {
        if bm.file_type().is_symlink() || !bm.is_file() {
            let _ = fs::remove_file(&temp_new);
            return Err(UpdateError::InvalidTarget(
                "backup path is not a regular non-symlink file".to_owned(),
            ));
        }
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
        let backup_tmp = parent.join(format!(".ara-backup-{rand}.old"));
        {
            use std::os::unix::fs::OpenOptionsExt;
            #[cfg(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "arm")))]
            const O_NOFOLLOW: i32 = 0o100000;
            #[cfg(all(
                target_os = "linux",
                not(any(target_arch = "aarch64", target_arch = "arm"))
            ))]
            const O_NOFOLLOW: i32 = 0o400000;
            #[cfg(not(target_os = "linux"))]
            const O_NOFOLLOW: i32 = 0x0100;
            let mut bdst = match fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o700)
                .custom_flags(O_NOFOLLOW)
                .open(&backup_tmp)
            {
                Ok(f) => f,
                Err(err) => {
                    let _ = fs::remove_file(&temp_new);
                    return Err(UpdateError::Io(format!("failed to create backup: {err}")));
                }
            };
            let mut cur = match fs::File::open(target_exe) {
                Ok(f) => f,
                Err(err) => {
                    let _ = fs::remove_file(&backup_tmp);
                    let _ = fs::remove_file(&temp_new);
                    return Err(UpdateError::Io(format!(
                        "failed to read current binary: {err}"
                    )));
                }
            };
            if let Err(err) = io::copy(&mut cur, &mut bdst).and_then(|_| bdst.sync_all()) {
                let _ = fs::remove_file(&backup_tmp);
                let _ = fs::remove_file(&temp_new);
                return Err(UpdateError::Io(format!(
                    "failed to back up current binary: {err}"
                )));
            }
        }
        let _ = fs::rename(&backup_tmp, &backup);
        if let Err(err) = fs::rename(&temp_new, target_exe) {
            let _ = fs::remove_file(&temp_new);
            return Err(UpdateError::Io(format!("failed to replace binary: {err}")));
        }
    }

    Ok(backup)
}

/// Re-verify `installer_exe`'s SHA-256 and launch the Windows Inno Setup installer silently.
pub fn spawn_inno_installer(
    installer_exe: &Path,
    expected_sha256_hex: &str,
    install_dir: &Path,
    relaunch_desktop: bool,
) -> Result<(), UpdateError> {
    verify_file_sha256(installer_exe, expected_sha256_hex)?;
    let mut cmd = Command::new(installer_exe);
    cmd.args([
        "/VERYSILENT",
        "/SUPPRESSMSGBOXES",
        "/NORESTART",
        "/CLOSEAPPLICATIONS",
    ])
    .arg(format!("/DIR={}", install_dir.display()));
    if relaunch_desktop {
        cmd.arg("/RELAUNCH=1");
    }
    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    Ok(())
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
            if asset.is_inno_installer() {
                let staging = create_private_temp_staging_dir(cfg.component.as_str())?;
                let staged = match download_and_stage(cfg, &asset, &staging).await {
                    Ok(p) => p,
                    Err(err) => {
                        let _ = fs::remove_dir_all(&staging);
                        return Err(err);
                    }
                };
                let Some(install_dir) = target_exe.parent() else {
                    let _ = fs::remove_dir_all(&staging);
                    return Err(UpdateError::InvalidTarget(
                        "target executable has no parent dir".to_owned(),
                    ));
                };
                // Leave `staging` intact on success because `setup.exe` executes from it.
                if let Err(err) = spawn_inno_installer(
                    &staged,
                    &asset.sha256,
                    install_dir,
                    cfg.component == Component::Desktop,
                ) {
                    let _ = fs::remove_dir_all(&staging);
                    return Err(err);
                }
                return Ok(ApplyOutcome::InstallerLaunched {
                    from: current,
                    to: latest,
                });
            }
            let staging = create_private_staging_dir(target_exe, cfg.component.as_str())?;
            let res = async {
                let staged = download_and_stage(cfg, &asset, &staging).await?;
                smoke_verify_binary(&staged, &latest)?;
                let expected_sha = asset.binary_sha256.as_deref().unwrap_or(&asset.sha256);
                let backup_path =
                    install_binary_atomic_verified(target_exe, &staged, Some(expected_sha))?;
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

/// Remove a leftover `<exe>.old` backup and aged installer staging dirs from prior updates.
pub fn cleanup_stale_backup(current_exe: &Path) {
    let backup = backup_path_for(current_exe);
    if let Ok(meta) = fs::symlink_metadata(&backup)
        && !meta.file_type().is_symlink()
        && meta.is_file()
    {
        let _ = fs::remove_file(&backup);
    }
    let cutoff = std::time::SystemTime::now()
        .checked_sub(Duration::from_secs(600))
        .unwrap_or(std::time::UNIX_EPOCH);
    if let Ok(entries) = fs::read_dir(std::env::temp_dir()) {
        for entry in entries.flatten() {
            let name = entry.file_name();
            let name_s = name.to_string_lossy();
            if !(name_s.starts_with(".ara-stage-desktop-")
                || name_s.starts_with(".ara-stage-client-"))
            {
                continue;
            }
            if let Ok(meta) = fs::symlink_metadata(entry.path())
                && !meta.file_type().is_symlink()
                && meta.is_dir()
                && meta.modified().is_ok_and(|mtime| mtime < cutoff)
            {
                let _ = fs::remove_dir_all(entry.path());
            }
        }
    }
}

pub fn spawn_relaunch(
    exe: &Path,
    extra_args: impl IntoIterator<Item = impl AsRef<std::ffi::OsStr>>,
) -> io::Result<()> {
    Command::new(exe)
        .args(extra_args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    Ok(())
}

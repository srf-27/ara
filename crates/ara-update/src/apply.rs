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

#[cfg(all(unix, target_os = "linux", any(target_arch = "aarch64", target_arch = "arm")))]
const UNIX_O_NOFOLLOW: i32 = 0o100000;
#[cfg(all(
    unix,
    target_os = "linux",
    not(any(target_arch = "aarch64", target_arch = "arm"))
))]
const UNIX_O_NOFOLLOW: i32 = 0o400000;
#[cfg(all(unix, not(target_os = "linux")))]
const UNIX_O_NOFOLLOW: i32 = 0x0100;

struct TempFileGuard {
    path: Option<PathBuf>,
}

impl TempFileGuard {
    fn empty() -> Self {
        Self { path: None }
    }

    fn arm(&mut self, path: PathBuf) {
        self.path = Some(path);
    }

    fn disarm(&mut self) {
        self.path = None;
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if let Some(path) = self.path.take() {
            let _ = fs::remove_file(path);
        }
    }
}

#[derive(Debug, Clone)]
pub enum CoordinatedApplyOutcome {
    Updated {
        desktop_backup: PathBuf,
        client_backup: Option<PathBuf>,
    },
    Incompatible {
        version: SemVer,
        reason: String,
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
    check_update_from_manifest(cfg, &manifest)
}

/// Evaluate an update against an already signature-verified manifest (including unified `suite`
/// manifests) without performing any network requests.
pub fn check_update_from_manifest(
    cfg: &UpdateConfig,
    verified_manifest: &ReleaseManifest,
) -> Result<UpdateCheckResult, UpdateError> {
    let manifest = crate::manifest::resolve_verified_component_manifest(
        verified_manifest,
        cfg.component,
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

fn extract_verified_archive_member(
    archive_path: &Path,
    staging_dir: &Path,
    asset: &ReleaseAsset,
) -> Result<PathBuf, UpdateError> {
    let member = asset.archive_member.as_deref().ok_or_else(|| {
        UpdateError::InvalidManifest("archive asset missing archive_member".to_owned())
    })?;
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
        .arg(archive_path)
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
    Ok(extracted)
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
    let binary_path = if asset.archive_member.is_some() {
        extract_verified_archive_member(&staged, staging_dir, asset)?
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

fn run_binary_version_command(candidate: &Path) -> Result<String, UpdateError> {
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
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

/// Read and strictly parse `<binary_name> <semver>` from a non-symlink regular executable.
pub fn read_binary_version(
    binary: &Path,
    expected_component: Component,
) -> Result<SemVer, UpdateError> {
    let meta = fs::symlink_metadata(binary).map_err(|e| {
        UpdateError::InvalidTarget(format!("cannot stat {}: {e}", binary.display()))
    })?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(UpdateError::InvalidTarget(format!(
            "binary path {} must be a regular non-symlink file",
            binary.display()
        )));
    }
    let stdout = run_binary_version_command(binary)?;
    let line = stdout
        .lines()
        .map(str::trim)
        .find(|l| !l.is_empty())
        .ok_or_else(|| UpdateError::SmokeCheckFailed("empty --version output".to_owned()))?;
    let mut parts = line.split_whitespace();
    let (Some(name), Some(ver), None) = (parts.next(), parts.next(), parts.next()) else {
        return Err(UpdateError::SmokeCheckFailed(format!(
            "unexpected --version format: {line}"
        )));
    };
    if name != expected_component.binary_name() {
        return Err(UpdateError::SmokeCheckFailed(format!(
            "component name mismatch: expected {}, got {name}",
            expected_component.binary_name()
        )));
    }
    SemVer::parse(ver).map_err(|e| {
        UpdateError::SmokeCheckFailed(format!("invalid semver in --version output {line:?}: {e}"))
    })
}

pub fn smoke_verify_binary(candidate: &Path, expected_version: &SemVer) -> Result<(), UpdateError> {
    let stdout = run_binary_version_command(candidate)?;
    let expected = expected_version.to_string();
    if !stdout.contains(&expected) {
        return Err(UpdateError::SmokeCheckFailed(format!(
            "expected version {expected} in --version output, got: {}",
            stdout.trim()
        )));
    }
    Ok(())
}

/// Update `desktop_exe` and an optional sibling `ara-client` binary from one pinned verified
/// manifest: reads sibling's actual `--version`, downloads shared archives once, stages and
/// smoke-verifies both before installing either, never downgrades a newer sibling, aborts on
/// incompatibility, and rolls back `desktop_exe` if the sibling install fails.
#[expect(clippy::too_many_arguments)]
pub async fn apply_coordinated_desktop_update<FP, FS>(
    desktop_cfg: &UpdateConfig,
    verified_manifest: &ReleaseManifest,
    desktop_asset: &ReleaseAsset,
    desktop_exe: &Path,
    sibling_client: Option<&Path>,
    staging_root: &Path,
    mut on_download_progress: FP,
    mut on_stage: FS,
) -> Result<CoordinatedApplyOutcome, UpdateError>
where
    FP: FnMut(u64, u64),
    FS: FnMut(&'static str),
{
    let desktop_manifest = crate::manifest::resolve_verified_component_manifest(
        verified_manifest,
        Component::Desktop,
        desktop_cfg.allow_loopback_http,
    )?;
    let target_version = SemVer::parse(&desktop_manifest.version)
        .map_err(|e| UpdateError::InvalidManifest(e.to_string()))?;
    let desktop_next_protocols = desktop_manifest.protocols.to_protocol_set()?;
    if let Some(peer) = desktop_cfg.peer_protocols
        && let Err(err) = desktop_next_protocols.check_compatible(&peer)
    {
        return Ok(CoordinatedApplyOutcome::Incompatible {
            version: target_version,
            reason: err.to_string(),
        });
    }

    let client_plan: Option<(PathBuf, ReleaseAsset)> = if let Some(client_path) = sibling_client {
        match fs::symlink_metadata(client_path) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => None,
            Err(e) => {
                return Err(UpdateError::InvalidTarget(format!(
                    "cannot stat sibling client {}: {e}",
                    client_path.display()
                )));
            }
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.is_file() {
                    return Err(UpdateError::InvalidTarget(format!(
                        "sibling client {} must be a regular non-symlink file",
                        client_path.display()
                    )));
                }
                let actual_ver = read_binary_version(client_path, Component::Client)?;
                let client_cfg = UpdateConfig {
                    component: Component::Client,
                    current_version: actual_ver,
                    public_key: desktop_cfg.public_key,
                    peer_protocols: desktop_cfg.peer_protocols,
                    manifest_url_override: None,
                    allow_loopback_http: desktop_cfg.allow_loopback_http,
                };
                match check_update_from_manifest(&client_cfg, verified_manifest)? {
                    UpdateCheckResult::UpToDate { .. } => None,
                    UpdateCheckResult::Incompatible { latest, reason, .. } => {
                        return Ok(CoordinatedApplyOutcome::Incompatible {
                            version: latest,
                            reason,
                        });
                    }
                    UpdateCheckResult::UpdateAvailable {
                        latest,
                        manifest: client_manifest,
                        asset: client_asset,
                        ..
                    } => {
                        if client_asset.is_inno_installer() {
                            return Err(UpdateError::InvalidManifest(
                                "coordinated non-installer update cannot mix with Inno client asset"
                                    .to_owned(),
                            ));
                        }
                        let client_next_protocols = client_manifest.protocols.to_protocol_set()?;
                        if let Err(err) =
                            desktop_next_protocols.check_compatible(&client_next_protocols)
                        {
                            return Ok(CoordinatedApplyOutcome::Incompatible {
                                version: latest,
                                reason: err.to_string(),
                            });
                        }
                        Some((client_path.to_path_buf(), client_asset))
                    }
                }
            }
        }
    } else {
        None
    };

    let desktop_dir = staging_root.join("desktop");
    private_directory(&desktop_dir, false)?;
    let staged_desktop = download_and_stage_with_progress(
        desktop_cfg,
        desktop_asset,
        &desktop_dir,
        |done, total| on_download_progress(done, total),
    )
    .await?;

    let staged_client = if let Some((client_path, client_asset)) = client_plan {
        let same_archive = desktop_asset.archive_member.is_some()
            && client_asset.archive_member.is_some()
            && desktop_asset.url == client_asset.url
            && desktop_asset.filename == client_asset.filename
            && desktop_asset.sha256 == client_asset.sha256
            && desktop_asset.size == client_asset.size;
        let client_dir = staging_root.join("client");
        private_directory(&client_dir, false)?;
        let staged = if same_archive {
            let archive_path = desktop_dir.join(&desktop_asset.filename);
            let extracted =
                extract_verified_archive_member(&archive_path, &client_dir, &client_asset)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mut perms = fs::metadata(&extracted)?.permissions();
                perms.set_mode(0o700);
                fs::set_permissions(&extracted, perms)?;
            }
            extracted
        } else {
            let client_cfg = UpdateConfig {
                component: Component::Client,
                current_version: desktop_cfg.current_version.clone(),
                public_key: desktop_cfg.public_key,
                peer_protocols: desktop_cfg.peer_protocols,
                manifest_url_override: None,
                allow_loopback_http: desktop_cfg.allow_loopback_http,
            };
            download_and_stage_with_progress(
                &client_cfg,
                &client_asset,
                &client_dir,
                |done, total| on_download_progress(done, total),
            )
            .await?
        };
        Some((client_path, client_asset, staged))
    } else {
        None
    };

    on_stage("verifying");
    let got_desktop_ver = read_binary_version(&staged_desktop, Component::Desktop)?;
    if got_desktop_ver != target_version {
        return Err(UpdateError::SmokeCheckFailed(format!(
            "staged desktop version mismatch: expected {target_version}, got {got_desktop_ver}"
        )));
    }
    if let Some((_, _, ref staged_c)) = staged_client {
        let got_client_ver = read_binary_version(staged_c, Component::Client)?;
        if got_client_ver != target_version {
            return Err(UpdateError::SmokeCheckFailed(format!(
                "staged client version mismatch: expected {target_version}, got {got_client_ver}"
            )));
        }
    }

    on_stage("installing");
    let desktop_sha = desktop_asset
        .binary_sha256
        .as_deref()
        .unwrap_or(&desktop_asset.sha256);
    let desktop_backup = install_binary_atomic_verified(desktop_exe, &staged_desktop, Some(desktop_sha))?;
    let client_backup = if let Some((client_path, client_asset, staged_c)) = staged_client {
        let client_sha = client_asset
            .binary_sha256
            .as_deref()
            .unwrap_or(&client_asset.sha256);
        match install_binary_atomic_verified(&client_path, &staged_c, Some(client_sha)) {
            Ok(backup) => Some(backup),
            Err(err) => {
                if let Err(rb_err) = fs::rename(&desktop_backup, desktop_exe) {
                    return Err(UpdateError::Io(format!(
                        "sibling client install failed ({err}) and desktop rollback failed ({rb_err})"
                    )));
                }
                return Err(UpdateError::Io(format!(
                    "sibling client install failed (desktop rolled back): {err}"
                )));
            }
        }
    } else {
        None
    };
    Ok(CoordinatedApplyOutcome::Updated {
        desktop_backup,
        client_backup,
    })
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

    let mut temp_new_guard = TempFileGuard::empty();
    {
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o755).custom_flags(UNIX_O_NOFOLLOW);
        }
        let mut dst = opts.open(&temp_new)?;
        temp_new_guard.arm(temp_new.clone());
        let mut src = fs::File::open(staged_bin)?;
        io::copy(&mut src, &mut dst)?;
        dst.sync_all()?;
    }
    if let Some(expected) = expected_sha256_hex {
        verify_file_sha256(&temp_new, expected)?;
    }

    match fs::symlink_metadata(&backup) {
        Ok(bm) if bm.file_type().is_symlink() || !bm.is_file() => {
            return Err(UpdateError::InvalidTarget(
                "backup path is not a regular non-symlink file".to_owned(),
            ));
        }
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(UpdateError::Io(format!("failed to stat backup: {e}"))),
    }

    #[cfg(windows)]
    {
        fs::rename(target_exe, &backup)
            .map_err(|err| UpdateError::Io(format!("failed to move current binary to backup: {err}")))?;
        if let Err(err) = fs::rename(&temp_new, target_exe) {
            let _ = fs::rename(&backup, target_exe);
            return Err(UpdateError::Io(format!(
                "failed to install new binary (rolled back): {err}"
            )));
        }
        temp_new_guard.disarm();
    }

    #[cfg(not(windows))]
    {
        let backup_tmp = parent.join(format!(".ara-backup-{rand}.old"));
        let mut backup_tmp_guard = TempFileGuard::empty();
        {
            use std::os::unix::fs::OpenOptionsExt;
            let mut bdst = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o700)
                .custom_flags(UNIX_O_NOFOLLOW)
                .open(&backup_tmp)
                .map_err(|err| UpdateError::Io(format!("failed to create backup: {err}")))?;
            backup_tmp_guard.arm(backup_tmp.clone());
            let mut cur = fs::File::open(target_exe)
                .map_err(|err| UpdateError::Io(format!("failed to read current binary: {err}")))?;
            io::copy(&mut cur, &mut bdst)
                .and_then(|_| bdst.sync_all())
                .map_err(|err| UpdateError::Io(format!("failed to back up current binary: {err}")))?;
        }
        // Fail closed if backup commit fails so existing `.old` and `target_exe` stay intact.
        fs::rename(&backup_tmp, &backup)
            .map_err(|err| UpdateError::Io(format!("failed to commit backup: {err}")))?;
        backup_tmp_guard.disarm();
        let _ = fs::File::open(parent).and_then(|d| d.sync_all());
        fs::rename(&temp_new, target_exe)
            .map_err(|err| UpdateError::Io(format!("failed to replace binary: {err}")))?;
        temp_new_guard.disarm();
        let _ = fs::File::open(parent).and_then(|d| d.sync_all());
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

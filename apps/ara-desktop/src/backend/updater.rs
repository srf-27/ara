use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use ara_proto::version::{Component, ProtocolSet, SemVer};

use crate::model::LogLevel;

use super::AppBackend;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpdatePhase {
    Downloading,
    Verifying,
    Installing,
}

#[derive(Debug, Clone)]
pub enum UpdateUiState {
    Idle,
    Checking,
    UpToDate,
    Available {
        version: String,
        notes: String,
        asset: ara_update::ReleaseAsset,
    },
    Incompatible {
        version: String,
        reason: String,
    },
    Updating {
        version: String,
        phase: UpdatePhase,
        downloaded_bytes: u64,
        total_bytes: u64,
        bytes_per_sec: f64,
    },
    Error {
        message: String,
        retry_available: Option<(String, String, ara_update::ReleaseAsset)>,
    },
}

fn major_upgrade(current: &SemVer, next: &SemVer) -> bool {
    next.major > current.major
}

impl AppBackend {
    pub fn major_update_available(&self) -> bool {
        let UpdateUiState::Available { version, .. } = self.update_snapshot() else {
            return false;
        };
        matches!((SemVer::parse(env!("CARGO_PKG_VERSION")), SemVer::parse(&version)),
            (Ok(current), Ok(next)) if major_upgrade(&current, &next))
    }

    pub fn update_snapshot(&self) -> UpdateUiState {
        self.update_state
            .lock()
            .map(|g| g.clone())
            .unwrap_or(UpdateUiState::Idle)
    }

    pub fn take_update_prompt_pending(&self) -> bool {
        self.update_prompt_pending.swap(false, Ordering::AcqRel)
    }

    pub fn take_exit_requested(&self) -> bool {
        self.exit_requested.swap(false, Ordering::AcqRel)
    }

    pub fn check_for_updates(&mut self, ctx: &egui::Context, now: f64, silent: bool) {
        if silent && self.is_demo_mode() {
            return;
        }
        let pubkey = match ara_update::resolve_pinned_public_key(None) {
            Ok(key) => key,
            Err(_) if silent => return,
            Err(_) => {
                if let Ok(mut g) = self.update_state.lock() {
                    *g = UpdateUiState::Error {
                        message: "当前本地构建未内置发布验签公钥（需通过正式 Release 构建或设置 ARA_UPDATE_PUBLIC_KEY_HEX）".to_owned(),
                        retry_available: None,
                    };
                }
                self.update_prompt_pending.store(true, Ordering::Release);
                return;
            }
        };
        let Ok(current_version) = SemVer::parse(env!("CARGO_PKG_VERSION")) else {
            return;
        };
        if let Ok(mut g) = self.update_state.lock() {
            if matches!(*g, UpdateUiState::Checking | UpdateUiState::Updating { .. }) {
                return;
            }
            *g = UpdateUiState::Checking;
        }
        let peer_protocols = self.daemon_ipc_range.map(|ipc| ProtocolSet {
            control_api: None,
            ipc: Some(ipc),
            peer: None,
        });
        let cfg = ara_update::UpdateConfig::for_production(
            Component::Desktop,
            current_version.clone(),
            pubkey,
            peer_protocols,
        );
        let state_arc = self.update_state.clone();
        let prompt_flag = self.update_prompt_pending.clone();
        let wake = ctx.clone();
        if !silent {
            self.push_log(LogLevel::Info, "ui::updater", "正在检查新版本…", now);
        }
        std::thread::spawn(move || {
            let next = tokio::runtime::Builder::new_current_thread()
                .enable_io()
                .enable_time()
                .build()
                .map_err(|e| ara_update::UpdateError::Io(e.to_string()))
                .and_then(|rt| rt.block_on(ara_update::check_update(&cfg)));
            let (ui_state, should_prompt) = match next {
                Ok(ara_update::UpdateCheckResult::UpToDate { .. }) => {
                    (UpdateUiState::UpToDate, false)
                }
                Ok(ara_update::UpdateCheckResult::UpdateAvailable {
                    latest,
                    manifest,
                    asset,
                    ..
                }) => (
                    UpdateUiState::Available {
                        version: latest.to_string(),
                        notes: manifest.notes,
                        asset,
                    },
                    true,
                ),
                Ok(ara_update::UpdateCheckResult::Incompatible { latest, reason, .. }) => (
                    UpdateUiState::Incompatible {
                        version: latest.to_string(),
                        reason,
                    },
                    !silent,
                ),
                Err(_) if silent => (UpdateUiState::Idle, false),
                Err(e) => (
                    UpdateUiState::Error {
                        message: format!("检查更新失败：{e}"),
                        retry_available: None,
                    },
                    !silent,
                ),
            };
            if let Ok(mut g) = state_arc.lock() {
                *g = ui_state;
            }
            if should_prompt {
                prompt_flag.store(true, Ordering::Release);
            }
            wake.request_repaint();
        });
    }

    pub fn retry_update(&mut self, ctx: &egui::Context, now: f64) {
        let retry = match self.update_snapshot() {
            UpdateUiState::Error {
                retry_available, ..
            } => retry_available,
            _ => None,
        };
        if let Some((version, notes, asset)) = retry {
            if let Ok(mut g) = self.update_state.lock() {
                *g = UpdateUiState::Available {
                    version,
                    notes,
                    asset,
                };
            }
            self.apply_available_update(ctx, now);
        } else {
            self.check_for_updates(ctx, now, false);
        }
    }

    pub fn apply_available_update(&mut self, ctx: &egui::Context, now: f64) {
        let UpdateUiState::Available {
            version,
            notes,
            asset,
        } = self.update_snapshot()
        else {
            return;
        };
        let Ok(pubkey) = ara_update::resolve_pinned_public_key(None) else {
            self.notify("缺少发布验签公钥，无法执行更新", now);
            return;
        };
        let Ok(current_version) = SemVer::parse(env!("CARGO_PKG_VERSION")) else {
            return;
        };
        let Ok(target_version) = SemVer::parse(&version) else {
            return;
        };
        let Ok(exe_path) = std::env::current_exe() else {
            self.notify("无法定位当前程序路径", now);
            return;
        };
        let total_bytes = asset.size;
        if let Ok(mut g) = self.update_state.lock() {
            *g = UpdateUiState::Updating {
                version: version.clone(),
                phase: UpdatePhase::Downloading,
                downloaded_bytes: 0,
                total_bytes,
                bytes_per_sec: 0.0,
            };
        }
        self.push_log(
            LogLevel::Info,
            "ui::updater",
            format!("正在下载并校验 Ara Desktop v{version}…"),
            now,
        );
        let peer_protocols = self.daemon_ipc_range.map(|ipc| ProtocolSet {
            control_api: None,
            ipc: Some(ipc),
            peer: None,
        });
        let cfg = ara_update::UpdateConfig::for_production(
            Component::Desktop,
            current_version.clone(),
            pubkey,
            peer_protocols,
        );
        let state_arc = self.update_state.clone();
        let prompt_flag = self.update_prompt_pending.clone();
        let relaunch_flag = self.exit_requested.clone();
        let wake = ctx.clone();
        let retry_payload = (version.clone(), notes, asset.clone());
        std::thread::spawn(move || {
            let started = Instant::now();
            let mut last_emit = Instant::now() - Duration::from_millis(100);
            let set_phase = |phase: UpdatePhase, downloaded_bytes: u64, bytes_per_sec: f64| {
                if let Ok(mut g) = state_arc.lock() {
                    *g = UpdateUiState::Updating {
                        version: version.clone(),
                        phase,
                        downloaded_bytes,
                        total_bytes,
                        bytes_per_sec,
                    };
                }
                wake.request_repaint();
            };

            let outcome = tokio::runtime::Builder::new_current_thread()
                .enable_io()
                .enable_time()
                .build()
                .map_err(|e| ara_update::UpdateError::Io(e.to_string()))
                .and_then(|rt| {
                    if asset.is_inno_installer() {
                        let staging = ara_update::create_private_temp_staging_dir("desktop")?;
                        let staged = rt.block_on(ara_update::download_and_stage_with_progress(
                            &cfg,
                            &asset,
                            &staging,
                            |done, total| {
                                let elapsed = started.elapsed().as_secs_f64().max(0.001);
                                if done >= total || last_emit.elapsed() >= Duration::from_millis(60)
                                {
                                    last_emit = Instant::now();
                                    set_phase(
                                        UpdatePhase::Downloading,
                                        done,
                                        done as f64 / elapsed,
                                    );
                                }
                            },
                        ));
                        let staged = match staged {
                            Ok(p) => p,
                            Err(err) => {
                                let _ = std::fs::remove_dir_all(&staging);
                                return Err(err);
                            }
                        };
                        set_phase(UpdatePhase::Verifying, total_bytes, 0.0);
                        let Some(install_dir) = exe_path.parent() else {
                            let _ = std::fs::remove_dir_all(&staging);
                            return Err(ara_update::UpdateError::InvalidTarget(
                                "无法定位当前程序目录".to_owned(),
                            ));
                        };
                        set_phase(UpdatePhase::Installing, total_bytes, 0.0);
                        crate::win_platform::release_single_instance_lock();
                        // Keep `staging` alive while `setup.exe` executes from it; cleaned on next launch.
                        if let Err(err) = ara_update::spawn_inno_installer(
                            &staged,
                            &asset.sha256,
                            install_dir,
                            true,
                        ) {
                            let _ = std::fs::remove_dir_all(&staging);
                            return Err(err);
                        }
                        return Ok(());
                    }

                    let staging = ara_update::create_private_staging_dir(&exe_path, "desktop")?;
                    let res = rt.block_on(async {
                        let staged = ara_update::download_and_stage_with_progress(
                            &cfg,
                            &asset,
                            &staging,
                            |done, total| {
                                let elapsed = started.elapsed().as_secs_f64().max(0.001);
                                if done >= total || last_emit.elapsed() >= Duration::from_millis(60)
                                {
                                    last_emit = Instant::now();
                                    set_phase(
                                        UpdatePhase::Downloading,
                                        done,
                                        done as f64 / elapsed,
                                    );
                                }
                            },
                        )
                        .await?;
                        set_phase(UpdatePhase::Verifying, total_bytes, 0.0);
                        ara_update::smoke_verify_binary(&staged, &target_version)?;
                        set_phase(UpdatePhase::Installing, total_bytes, 0.0);
                        let expected_sha = asset.binary_sha256.as_deref().unwrap_or(&asset.sha256);
                        ara_update::install_binary_atomic_verified(
                            &exe_path,
                            &staged,
                            Some(expected_sha),
                        )?;
                        // Keep a sibling `ara-client` binary aligned with desktop releases when present.
                        let sibling_name = if cfg!(windows) {
                            "ara-client.exe"
                        } else {
                            "ara-client"
                        };
                        let sibling_client = exe_path.with_file_name(sibling_name);
                        if sibling_client.is_file() {
                            let client_cfg = ara_update::UpdateConfig::for_production(
                                Component::Client,
                                current_version,
                                pubkey,
                                peer_protocols,
                            );
                            if let Err(err) =
                                ara_update::check_and_apply(&client_cfg, &sibling_client).await
                            {
                                eprintln!("sibling ara-client update skipped: {err}");
                            }
                        }
                        Ok::<(), ara_update::UpdateError>(())
                    });
                    let _ = std::fs::remove_dir_all(&staging);
                    res?;
                    crate::win_platform::release_single_instance_lock();
                    let args = std::env::args_os()
                        .skip(1)
                        .filter(|arg| arg != "--wait-relaunch")
                        .chain(std::iter::once("--wait-relaunch".into()));
                    ara_update::spawn_relaunch(&exe_path, args)
                        .map_err(|e| ara_update::UpdateError::Io(e.to_string()))?;
                    Ok(())
                });
            match outcome {
                Ok(()) => {
                    relaunch_flag.store(true, Ordering::Release);
                }
                Err(err) => {
                    if let Ok(mut g) = state_arc.lock() {
                        *g = UpdateUiState::Error {
                            message: format!("更新失败：{err}"),
                            retry_available: Some(retry_payload),
                        };
                    }
                    prompt_flag.store(true, Ordering::Release);
                }
            }
            wake.request_repaint();
        });
    }
}

#[test]
fn major_warning_only_for_a_new_major() {
    let current = SemVer::parse("0.2.6").unwrap();
    assert!(major_upgrade(&current, &SemVer::parse("1.0.0").unwrap()));
    assert!(!major_upgrade(&current, &SemVer::parse("0.3.0").unwrap()));
}

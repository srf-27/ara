//! Ara Desktop native egui/eframe entry point.

#![cfg_attr(windows, windows_subsystem = "windows")]

mod ara_logo;
mod backend;
mod egui_official;
mod i18n;
mod ipc_driver;
#[cfg(any(target_os = "linux", windows))]
mod launcher;
#[cfg(any(target_os = "linux", windows))]
mod live_driver;
mod model;
mod prefs;
mod shared_views;
#[cfg(windows)]
mod tray;
mod win_platform;
mod workbench;

#[cfg(all(feature = "test-harness", any(target_os = "linux", windows)))]
use std::time::{Duration, Instant};

use clap::Parser;

use ara_logo::build_window_icon;
use backend::AppBackend;
use egui_official::configure_native_egui_fonts;
use win_platform::SingleInstanceGuard;
use workbench::AraWorkbenchApp;

#[derive(Debug, Parser)]
#[command(
    name = "ara-desktop",
    version,
    about = "Ara Desktop native egui client"
)]
pub(crate) struct Cli {
    /// Enable developer / demo shortcuts (available only with `--features test-harness`).
    #[cfg(feature = "test-harness")]
    #[arg(long)]
    dev: bool,
    /// Headless offscreen smoke test (available only with `--features test-harness`).
    #[cfg(feature = "test-harness")]
    #[arg(long)]
    offscreen_smoke: bool,
    /// Internal flag passed during elevated relaunch to wait for previous instance exit.
    #[arg(long, hide = true)]
    wait_relaunch: bool,
    /// Optional startup-pinned trusted daemon PID for C7 connection (requires `--connect-live`).
    #[arg(long, requires = "connect_live", value_parser = clap::value_parser!(u64).range(1..))]
    daemon_pid: Option<u64>,
    /// Connect persistently with full C7 v1+v2 interactive capabilities (requires `--daemon-pid`).
    #[arg(long, requires = "daemon_pid")]
    connect_live: bool,
    /// Optional Unix socket path for `--connect-live` on Linux.
    #[cfg(target_os = "linux")]
    #[arg(long, requires = "connect_live")]
    socket_path: Option<std::path::PathBuf>,
    /// Optional Named Pipe name for `--connect-live` on Windows.
    #[cfg(windows)]
    #[arg(long, requires = "connect_live")]
    pipe_name: Option<String>,
    /// Launch a matching sibling `ara-client daemon` owned by this window and connect live C7 v1+v2.
    #[cfg(any(target_os = "linux", windows))]
    #[arg(long, group = "daemon_launch", conflicts_with_all = ["daemon_pid", "connect_live"])]
    start_daemon: bool,
    /// Headless self-check for `--start-daemon` (available only with `--features test-harness`).
    #[cfg(all(feature = "test-harness", any(target_os = "linux", windows)))]
    #[arg(long, group = "daemon_launch", conflicts_with_all = ["daemon_pid", "connect_live"])]
    verify_daemon_launch: bool,
    /// Private state directory (0700 on Unix) for `--start-daemon`.
    #[cfg(any(target_os = "linux", windows))]
    #[arg(long, requires = "daemon_launch")]
    state_dir: Option<std::path::PathBuf>,
    /// Optional `ara-control` URL forwarded to the launched daemon.
    #[cfg(any(target_os = "linux", windows))]
    #[arg(long, requires = "daemon_launch")]
    control_url: Option<String>,
    /// Optional pinned 32-byte Ed25519 control authority public key in hex (requires `--control-url`).
    #[cfg(any(target_os = "linux", windows))]
    #[arg(long, requires = "control_url")]
    authority_peer_id: Option<String>,
}

#[cfg(windows)]
fn attach_parent_console_for_cli() {
    if std::env::args_os().len() <= 1 {
        return;
    }
    const STD_OUTPUT_HANDLE: u32 = (-11i32) as u32;
    const FILE_TYPE_UNKNOWN: u32 = 0;
    const ATTACH_PARENT_PROCESS: u32 = u32::MAX;
    unsafe extern "system" {
        fn GetStdHandle(n_std_handle: u32) -> isize;
        fn GetFileType(h_file: isize) -> u32;
        fn AttachConsole(dw_process_id: u32) -> i32;
    }
    unsafe {
        let out = GetStdHandle(STD_OUTPUT_HANDLE);
        if out == 0 || out == -1 || GetFileType(out) == FILE_TYPE_UNKNOWN {
            let _ = AttachConsole(ATTACH_PARENT_PROCESS);
        }
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    #[cfg(windows)]
    attach_parent_console_for_cli();

    let cli = Cli::parse();

    #[cfg(feature = "test-harness")]
    if cli.offscreen_smoke {
        let ctx = egui::Context::default();
        configure_native_egui_fonts(&ctx);
        let mut backend = AppBackend::new(true);
        backend.enter_demo_room(0.0);
        backend.sim_running = false;
        backend.auto_update_checked = true;
        let mut app = AraWorkbenchApp::new(backend, &ctx);
        let rect = egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(960.0, 640.0));
        let mut frames_rendered = 0u64;
        for step in 0..3u64 {
            let input = egui::RawInput {
                screen_rect: Some(rect),
                time: Some(step as f64 * 0.016),
                ..Default::default()
            };
            let mut out = ctx.run_ui(input, |ui| {
                app.draw_ui(ui);
            });
            out.textures_delta.clear();
            frames_rendered += 1;
        }
        let mut idle_zero_damage_checks = 0u64;
        let mut last_shapes = None;
        for step in 0..3u64 {
            let input = egui::RawInput {
                screen_rect: Some(rect),
                time: Some(1.0 + step as f64 * 0.016),
                ..Default::default()
            };
            let mut out = ctx.run_ui(input, |ui| {
                app.draw_ui(ui);
            });
            if last_shapes.as_ref() == Some(&out.shapes)
                && out.textures_delta.is_empty()
                && !ctx.has_requested_repaint()
            {
                idle_zero_damage_checks += 1;
            }
            last_shapes = Some(std::mem::take(&mut out.shapes));
        }
        let summary = serde_json::json!({
            "status": if idle_zero_damage_checks==2 {"OK"} else {"DAMAGE"},
            "mode": "offscreen_smoke",
            "frames_rendered": frames_rendered,
            "idle_zero_damage_checks": idle_zero_damage_checks,
        });
        println!("{summary}");
        if idle_zero_damage_checks != 2 {
            return Err("idle viewport did not settle".into());
        }
        return Ok(());
    }

    #[cfg(all(feature = "test-harness", any(target_os = "linux", windows)))]
    if cli.verify_daemon_launch {
        let dir = match cli.state_dir {
            Some(d) => d,
            None => launcher::default_state_dir()?,
        };
        let owned = launcher::start_owned_daemon(
            &dir,
            cli.control_url.as_deref(),
            cli.authority_peer_id.as_deref(),
            None,
        )?;
        let driver = live_driver::LiveC7Driver::connect(owned.pid(), owned.endpoint(), 1, None)
            .map_err(|e| format!("failed to connect live driver: {e}"))?;
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut got_snap = false;
        let mut got_rev = None;
        while Instant::now() < deadline {
            if driver.take_latest_snapshot().is_some() {
                got_snap = true;
            }
            let meta = driver.meta();
            if let Some(reason) = meta.disconnected_reason {
                driver.shutdown_and_join();
                owned.shutdown();
                return Err(format!("live driver disconnected: {reason}").into());
            }
            got_rev = meta.policy_revision;
            if got_snap && got_rev.is_some() {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        let pid = owned.pid();
        driver.shutdown_and_join();
        owned.shutdown();
        if !got_snap || got_rev.is_none() {
            return Err("timed out waiting for initial C7 snapshot and policy revision".into());
        }
        let summary = serde_json::json!({
            "status": "OK",
            "mode": "verify_daemon_launch",
            "daemon_pid": pid,
            "policy_revision": got_rev,
        });
        println!("{summary}");
        return Ok(());
    }

    // Clean up backup created by a previous self-update before launching GUI.
    if let Ok(exe) = std::env::current_exe() {
        ara_update::cleanup_stale_backup(&exe);
    }

    // Enforce single GUI instance on Windows (wakes existing Ara window and exits if already open)
    let _single_instance = match SingleInstanceGuard::acquire(cli.wait_relaunch) {
        Some(guard) => guard,
        None => return Ok(()),
    };

    #[cfg(feature = "test-harness")]
    let mut backend = AppBackend::new(cli.dev);
    #[cfg(not(feature = "test-harness"))]
    let mut backend = AppBackend::new(false);

    #[cfg(any(target_os = "linux", windows))]
    if cli.start_daemon {
        let dir = match cli.state_dir {
            Some(d) => d,
            None => launcher::default_state_dir()?,
        };
        let owned = launcher::start_owned_daemon(
            &dir,
            cli.control_url.as_deref(),
            cli.authority_peer_id.as_deref(),
            None,
        )?;
        backend.authority_peer_id = cli.authority_peer_id.clone();
        backend.attach_owned_daemon(owned, dir, cli.control_url.clone());
    } else if let Some(pid) = cli.daemon_pid
        && cli.connect_live
    {
        #[cfg(target_os = "linux")]
        let ep = cli.socket_path.map_or(
            live_driver::LiveEndpoint::DefaultUser,
            live_driver::LiveEndpoint::UnixSocket,
        );
        #[cfg(windows)]
        let ep = cli.pipe_name.map_or(
            live_driver::LiveEndpoint::DefaultUser,
            live_driver::LiveEndpoint::NamedPipe,
        );
        backend.attach_live_daemon(pid, ep);
    } else if !backend.is_demo_mode()
        && let Some((pid, ep)) = launcher::probe_running_shared_daemon()
    {
        backend.attach_live_daemon(pid, ep);
    }

    let native_options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("Ara")
            .with_decorations(false)
            .with_icon(build_window_icon())
            .with_inner_size([460.0, 300.0])
            .with_min_inner_size([420.0, 280.0]),
        ..Default::default()
    };

    eframe::run_native(
        "Ara",
        native_options,
        Box::new(move |cc| {
            configure_native_egui_fonts(&cc.egui_ctx);
            #[cfg(windows)]
            {
                let exit = backend.exit_requested.clone();
                let ctx = cc.egui_ctx.clone();
                ara_client::ipc::on_installer_exit(move || {
                    exit.store(true, std::sync::atomic::Ordering::Release);
                    ctx.request_repaint();
                })?;
            }
            Ok(Box::new(AraWorkbenchApp::new(backend, &cc.egui_ctx)))
        }),
    )
    .map_err(|e| format!("eframe native window failed: {e}").into())
}

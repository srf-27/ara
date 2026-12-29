//! Native Windows system tray icon & menu for Ara, modeled on Tailscale's Windows tray UX:
//! - Left-click AND right-click both open the live native tray menu (`with_menu_on_left_click(true)`).
//! - Double-clicking the tray icon restores and focuses the main window.
//! - Tray icon switches dynamically between full-color (connected) and muted grayscale (offline).

#![cfg(windows)]

use std::sync::mpsc::{self, Receiver};
use std::sync::{Arc, Mutex};

use egui::viewport::ViewportCommand;
use tray_icon::menu::{CheckMenuItem, Menu, MenuEvent, MenuItem, PredefinedMenuItem, Submenu};
use tray_icon::{Icon, MouseButton, TrayIcon, TrayIconBuilder, TrayIconEvent};

use crate::ara_logo::build_window_icon;
use crate::backend::{AppBackend, AppScene};
use crate::i18n::Language;
use crate::model::{PolicyMode, format_rate};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrayAction {
    ToggleConnection,
    CopyLocalId,
    CopyRoomCode,
    SetPolicyMode(PolicyMode),
    ToggleTcpAccel,
    ToggleDualPath,
    OpenMembersWindow,
    OpenTransfersWindow,
    OpenQualityWindow,
    OpenDiagnosticsWindow,
    LeaveRoom,
    ShowWindow,
    ShowMiniBar,
    OpenPreferences,
    Quit,
}

pub struct AraTray {
    tray_icon: TrayIcon,
    rx: Receiver<TrayAction>,
    item_status: MenuItem,
    item_toggle_conn: MenuItem,
    item_this_device: MenuItem,
    item_room_copy: MenuItem,
    item_mode_auto: CheckMenuItem,
    item_mode_low_lat: CheckMenuItem,
    item_mode_throughput: CheckMenuItem,
    item_tcp_accel: CheckMenuItem,
    item_dual_path: CheckMenuItem,
    item_open_members: MenuItem,
    item_open_transfers: MenuItem,
    item_open_quality: MenuItem,
    item_open_diag: MenuItem,
    item_leave_room: MenuItem,
    submenu_policy: Submenu,
    submenu_windows: Submenu,
    item_show: MenuItem,
    item_mini: MenuItem,
    item_prefs: MenuItem,
    item_quit: MenuItem,
    last_status: String,
    last_toggle_label: String,
    last_device_label: String,
    last_room_label: String,
    last_tooltip: String,
    last_in_room: bool,
    last_room_copy_enabled: bool,
    last_online: Option<bool>,
    last_mode: Option<PolicyMode>,
    last_tcp_accel: Option<bool>,
    last_dual_path: Option<bool>,
    last_p99_ms: u32,
    last_tx_bps: u64,
    last_room_name: Option<String>,
    last_scene: Option<AppScene>,
    last_lang: Option<Language>,
}

fn build_tray_icon(online: bool) -> Option<Icon> {
    let mut icon_data = build_window_icon();
    if !online {
        for px in icon_data.rgba.chunks_exact_mut(4) {
            let luma =
                (0.299 * px[0] as f32 + 0.587 * px[1] as f32 + 0.114 * px[2] as f32).round() as u8;
            let muted = ((luma as u16 * 3 + 110) / 4) as u8;
            px[0] = muted;
            px[1] = muted;
            px[2] = muted;
            px[3] = ((px[3] as u16 * 190) / 255) as u8;
        }
    }
    Icon::from_rgba(icon_data.rgba, icon_data.width, icon_data.height).ok()
}

const TRAY_GUID: u128 = 0x90c14233_2125_42b1_ba5d_cfa180dc2ab9;

impl AraTray {
    pub fn notify_offer(&self, text: &str) -> bool {
        use windows_sys::{
            Win32::UI::Shell::{
                NIF_GUID, NIF_INFO, NIIF_INFO, NIIF_NOSOUND, NIM_MODIFY, NOTIFYICONDATAW,
                Shell_NotifyIconW,
            },
            core::GUID,
        };
        let mut data = NOTIFYICONDATAW {
            cbSize: size_of::<NOTIFYICONDATAW>() as u32,
            hWnd: self.tray_icon.window_handle(),
            guidItem: GUID::from_u128(TRAY_GUID),
            uFlags: NIF_INFO | NIF_GUID,
            dwInfoFlags: NIIF_INFO | NIIF_NOSOUND,
            ..Default::default()
        };
        for (dst, src) in data.szInfoTitle.iter_mut().zip("Ara".encode_utf16()) {
            *dst = src;
        }
        for (dst, src) in data.szInfo.iter_mut().take(255).zip(text.encode_utf16()) {
            *dst = src;
        }
        // SAFETY: the tray and both terminated buffers outlive the synchronous shell call.
        unsafe { Shell_NotifyIconW(NIM_MODIFY, &data) != 0 }
    }

    pub fn new(ctx: egui::Context) -> Option<Self> {
        let icon = build_tray_icon(false)?;

        let item_status = MenuItem::new("未连接", false, None);
        let item_toggle_conn = MenuItem::new("启动服务", true, None);

        let item_this_device = MenuItem::new("本机：未分配  [点击复制]", true, None);
        let item_room_copy = MenuItem::new("房间：未加入", false, None);

        let item_mode_auto = CheckMenuItem::new("自动", true, true, None);
        let item_mode_low_lat = CheckMenuItem::new("低延迟", true, false, None);
        let item_mode_throughput = CheckMenuItem::new("吞吐优先", true, false, None);
        let item_tcp_accel = CheckMenuItem::new("TCP 加速", true, true, None);
        let item_dual_path = CheckMenuItem::new("双路冗余", true, false, None);
        let submenu_policy = Submenu::new("传输策略", true);
        let _ = submenu_policy.append(&item_mode_auto);
        let _ = submenu_policy.append(&item_mode_low_lat);
        let _ = submenu_policy.append(&item_mode_throughput);
        let _ = submenu_policy.append(&PredefinedMenuItem::separator());
        let _ = submenu_policy.append(&item_tcp_accel);
        let _ = submenu_policy.append(&item_dual_path);

        let item_open_members = MenuItem::new("房间成员…", false, None);
        let item_open_transfers = MenuItem::new("文件传输…", false, None);
        let item_open_quality = MenuItem::new("链路质量…", false, None);
        let item_open_diag = MenuItem::new("网络诊断…", true, None);
        let item_leave_room = MenuItem::new("返回大厅（切换房间）", false, None);
        let submenu_windows = Submenu::new("工作台窗口", true);
        let _ = submenu_windows.append(&item_open_members);
        let _ = submenu_windows.append(&item_open_transfers);
        let _ = submenu_windows.append(&item_open_quality);
        let _ = submenu_windows.append(&item_open_diag);
        let _ = submenu_windows.append(&PredefinedMenuItem::separator());
        let _ = submenu_windows.append(&item_leave_room);

        let item_show = MenuItem::new("打开主窗口", true, None);
        let item_mini = MenuItem::new("收起为迷你状态条", true, None);
        let item_prefs = MenuItem::new("偏好设置…", true, None);

        let item_version =
            MenuItem::new(format!("Ara v{}", env!("CARGO_PKG_VERSION")), false, None);
        let item_quit = MenuItem::new("退出", true, None);

        let menu = Menu::new();
        let _ = menu.append(&item_status);
        let _ = menu.append(&item_toggle_conn);
        let _ = menu.append(&PredefinedMenuItem::separator());
        let _ = menu.append(&item_this_device);
        let _ = menu.append(&item_room_copy);
        let _ = menu.append(&PredefinedMenuItem::separator());
        let _ = menu.append(&submenu_policy);
        let _ = menu.append(&submenu_windows);
        let _ = menu.append(&PredefinedMenuItem::separator());
        let _ = menu.append(&item_show);
        let _ = menu.append(&item_mini);
        let _ = menu.append(&item_prefs);
        let _ = menu.append(&PredefinedMenuItem::separator());
        let _ = menu.append(&item_version);
        let _ = menu.append(&item_quit);

        let (tx, rx) = mpsc::channel::<TrayAction>();

        let tx_click = Mutex::new(tx.clone());
        let ctx_click = ctx.clone();
        TrayIconEvent::set_event_handler(Some(move |event| {
            if let TrayIconEvent::DoubleClick {
                button: MouseButton::Left,
                ..
            } = event
            {
                if let Ok(guard) = tx_click.lock() {
                    let _ = guard.send(TrayAction::ShowWindow);
                }
                ctx_click.send_viewport_cmd(ViewportCommand::Visible(true));
                ctx_click.send_viewport_cmd(ViewportCommand::Minimized(false));
                ctx_click.send_viewport_cmd(ViewportCommand::Focus);
                ctx_click.request_repaint();
            }
        }));

        let id_toggle_conn = item_toggle_conn.id().clone();
        let id_this_device = item_this_device.id().clone();
        let id_room_copy = item_room_copy.id().clone();
        let id_mode_auto = item_mode_auto.id().clone();
        let id_mode_low_lat = item_mode_low_lat.id().clone();
        let id_mode_throughput = item_mode_throughput.id().clone();
        let id_tcp_accel = item_tcp_accel.id().clone();
        let id_dual_path = item_dual_path.id().clone();
        let id_open_members = item_open_members.id().clone();
        let id_open_transfers = item_open_transfers.id().clone();
        let id_open_quality = item_open_quality.id().clone();
        let id_open_diag = item_open_diag.id().clone();
        let id_leave_room = item_leave_room.id().clone();
        let id_show = item_show.id().clone();
        let id_mini = item_mini.id().clone();
        let id_prefs = item_prefs.id().clone();
        let id_quit = item_quit.id().clone();

        let tx_menu = Mutex::new(tx);
        let ctx_menu = ctx;
        MenuEvent::set_event_handler(Some(Arc::new(move |event: MenuEvent| {
            let action = if event.id == id_toggle_conn {
                Some(TrayAction::ToggleConnection)
            } else if event.id == id_this_device {
                Some(TrayAction::CopyLocalId)
            } else if event.id == id_room_copy {
                Some(TrayAction::CopyRoomCode)
            } else if event.id == id_mode_auto {
                Some(TrayAction::SetPolicyMode(PolicyMode::Auto))
            } else if event.id == id_mode_low_lat {
                Some(TrayAction::SetPolicyMode(PolicyMode::LowLatency))
            } else if event.id == id_mode_throughput {
                Some(TrayAction::SetPolicyMode(PolicyMode::Throughput))
            } else if event.id == id_tcp_accel {
                Some(TrayAction::ToggleTcpAccel)
            } else if event.id == id_dual_path {
                Some(TrayAction::ToggleDualPath)
            } else if event.id == id_open_members {
                Some(TrayAction::OpenMembersWindow)
            } else if event.id == id_open_transfers {
                Some(TrayAction::OpenTransfersWindow)
            } else if event.id == id_open_quality {
                Some(TrayAction::OpenQualityWindow)
            } else if event.id == id_open_diag {
                Some(TrayAction::OpenDiagnosticsWindow)
            } else if event.id == id_leave_room {
                Some(TrayAction::LeaveRoom)
            } else if event.id == id_show {
                Some(TrayAction::ShowWindow)
            } else if event.id == id_mini {
                Some(TrayAction::ShowMiniBar)
            } else if event.id == id_prefs {
                Some(TrayAction::OpenPreferences)
            } else if event.id == id_quit {
                Some(TrayAction::Quit)
            } else {
                None
            };

            if let Some(action) = action {
                if let Ok(guard) = tx_menu.lock() {
                    let _ = guard.send(action);
                }
                match action {
                    TrayAction::ShowWindow
                    | TrayAction::ShowMiniBar
                    | TrayAction::OpenPreferences
                    | TrayAction::OpenMembersWindow
                    | TrayAction::OpenTransfersWindow
                    | TrayAction::OpenQualityWindow
                    | TrayAction::OpenDiagnosticsWindow
                    | TrayAction::LeaveRoom => {
                        ctx_menu.send_viewport_cmd(ViewportCommand::Visible(true));
                        ctx_menu.send_viewport_cmd(ViewportCommand::Minimized(false));
                        ctx_menu.send_viewport_cmd(ViewportCommand::Focus);
                    }
                    TrayAction::Quit => {}
                    TrayAction::ToggleConnection
                    | TrayAction::CopyLocalId
                    | TrayAction::CopyRoomCode
                    | TrayAction::SetPolicyMode(_)
                    | TrayAction::ToggleTcpAccel
                    | TrayAction::ToggleDualPath => {}
                }
                ctx_menu.request_repaint();
            }
        })));

        let tray_icon = TrayIconBuilder::new()
            .with_guid(TRAY_GUID)
            .with_menu(Box::new(menu))
            .with_tooltip("Ara")
            .with_icon(icon)
            .with_menu_on_left_click(true)
            .build()
            .ok()?;

        Some(Self {
            tray_icon,
            rx,
            item_status,
            item_toggle_conn,
            item_this_device,
            item_room_copy,
            item_mode_auto,
            item_mode_low_lat,
            item_mode_throughput,
            item_tcp_accel,
            item_dual_path,
            item_open_members,
            item_open_transfers,
            item_open_quality,
            item_open_diag,
            item_leave_room,
            submenu_policy,
            submenu_windows,
            item_show,
            item_mini,
            item_prefs,
            item_quit,
            last_status: String::new(),
            last_toggle_label: String::new(),
            last_device_label: String::new(),
            last_room_label: String::new(),
            last_tooltip: String::new(),
            last_in_room: false,
            last_room_copy_enabled: false,
            last_online: None,
            last_mode: None,
            last_tcp_accel: None,
            last_dual_path: None,
            last_p99_ms: 0,
            last_tx_bps: 0,
            last_room_name: None,
            last_scene: None,
            last_lang: None,
        })
    }

    pub fn drain_actions(&self) -> Vec<TrayAction> {
        let mut actions = Vec::new();
        while let Ok(action) = self.rx.try_recv() {
            actions.push(action);
        }
        actions
    }

    pub fn sync_state(&mut self, backend: &AppBackend) {
        let lang = backend.language();
        let online = backend.scene != AppScene::Offline;
        let in_room = backend.room_name.is_some();

        // Fast-path skip string allocations when nothing affecting tray text changed.
        let p99_val = backend.probe_p99_ms().unwrap_or(u32::MAX);
        if self.last_lang == Some(lang)
            && self.last_online == Some(online)
            && self.last_in_room == in_room
            && self.last_scene == Some(backend.scene)
            && self.last_p99_ms == p99_val
            && self.last_tx_bps == backend.tx_bytes_per_sec
            && self.last_room_name.as_deref() == backend.room_name.as_deref()
            && self.last_mode == Some(backend.preferred.mode)
            && self.last_tcp_accel == Some(backend.preferred.tcp_split)
            && self.last_dual_path == Some(backend.preferred.redundancy)
            && self.last_room_copy_enabled == (in_room && !backend.room_code.is_empty())
        {
            return;
        }
        if self.last_lang != Some(lang) {
            self.last_lang = Some(lang);
            self.submenu_policy
                .set_text(lang.tr("传输策略", "Transport Policy"));
            self.submenu_windows
                .set_text(lang.tr("工作台窗口", "Workbench Windows"));
            self.item_mode_auto
                .set_text(PolicyMode::Auto.label_i18n(lang));
            self.item_mode_low_lat
                .set_text(PolicyMode::LowLatency.label_i18n(lang));
            self.item_mode_throughput
                .set_text(PolicyMode::Throughput.label_i18n(lang));
            self.item_tcp_accel
                .set_text(lang.tr("TCP 加速", "Split TCP"));
            self.item_dual_path
                .set_text(lang.tr("双路冗余", "Dual-path redundancy"));
            self.item_open_members
                .set_text(lang.tr("房间成员…", "Room peers…"));
            self.item_open_transfers
                .set_text(lang.tr("文件传输…", "File transfers…"));
            self.item_open_quality
                .set_text(lang.tr("链路质量…", "Link quality…"));
            self.item_open_diag
                .set_text(lang.tr("网络诊断…", "Diagnostics…"));
            self.item_leave_room
                .set_text(lang.tr("返回大厅（切换房间）", "Leave room"));
            self.item_show
                .set_text(lang.tr("打开主窗口", "Open window"));
            self.item_mini
                .set_text(lang.tr("收起为迷你状态条", "Mini status bar"));
            self.item_prefs
                .set_text(lang.tr("偏好设置…", "Preferences…"));
            self.item_quit.set_text(lang.tr("退出", "Quit"));
        }
        self.last_p99_ms = p99_val;
        self.last_tx_bps = backend.tx_bytes_per_sec;
        self.last_room_name = backend.room_name.clone();
        self.last_scene = Some(backend.scene);

        if self.last_online != Some(online) {
            if let Some(icon) = build_tray_icon(online) {
                let _ = self.tray_icon.set_icon(Some(icon));
            }
            self.last_online = Some(online);
        }

        let p99_label = backend.probe_p99_ms().map_or_else(
            || lang.tr("未知", "unknown").to_owned(),
            |ms| format!("{ms} ms"),
        );
        let status = if let Some(room) = &backend.room_name {
            format!(
                "{} · {room} ({p99_label} · {})",
                lang.tr("已连接", "Connected"),
                format_rate(backend.tx_bytes_per_sec)
            )
        } else if online {
            format!(
                "{} · {}",
                backend.scene.label_i18n(lang),
                backend.server_name
            )
        } else {
            lang.tr("未连接", "Offline").to_owned()
        };
        if status != self.last_status {
            self.item_status.set_text(&status);
            self.last_status = status;
        }

        let toggle_label = if online {
            lang.tr("断开服务", "Disconnect")
        } else {
            lang.tr("启动服务", "Start service")
        };
        if toggle_label != self.last_toggle_label {
            self.item_toggle_conn.set_text(toggle_label);
            self.last_toggle_label = toggle_label.to_owned();
        }

        let device_label = if let Some(ip) = backend.local_virtual_ip() {
            format!(
                "{}: {} ({ip})  [{}]",
                lang.tr("本机", "This device"),
                backend.local_username,
                lang.tr("点击复制", "Click to copy")
            )
        } else {
            format!(
                "{}: {} (#{})  [{}]",
                lang.tr("本机", "This device"),
                backend.local_username,
                backend.local_short_id(),
                lang.tr("点击复制", "Click to copy")
            )
        };
        if device_label != self.last_device_label {
            self.item_this_device.set_text(&device_label);
            self.last_device_label = device_label;
        }

        let room_label = if let Some(room) = &backend.room_name {
            if backend.room_code.is_empty() {
                format!("{}: {room}", lang.tr("房间", "Room"))
            } else {
                format!(
                    "{}: {room}  [{}]",
                    lang.tr("房间", "Room"),
                    lang.tr("复制房间码", "Copy code")
                )
            }
        } else {
            lang.tr("房间：未加入", "Room: None").to_owned()
        };
        if room_label != self.last_room_label {
            self.item_room_copy.set_text(&room_label);
            self.last_room_label = room_label;
        }

        let room_copy_enabled = in_room && !backend.room_code.is_empty();
        if room_copy_enabled != self.last_room_copy_enabled {
            self.item_room_copy.set_enabled(room_copy_enabled);
            self.last_room_copy_enabled = room_copy_enabled;
        }
        if in_room != self.last_in_room {
            self.item_open_members.set_enabled(in_room);
            self.item_open_transfers.set_enabled(in_room);
            self.item_open_quality.set_enabled(in_room);
            self.item_leave_room.set_enabled(in_room);
            self.last_in_room = in_room;
        }

        if self.last_mode != Some(backend.preferred.mode) {
            self.item_mode_auto
                .set_checked(backend.preferred.mode == PolicyMode::Auto);
            self.item_mode_low_lat
                .set_checked(backend.preferred.mode == PolicyMode::LowLatency);
            self.item_mode_throughput
                .set_checked(backend.preferred.mode == PolicyMode::Throughput);
            self.last_mode = Some(backend.preferred.mode);
        }
        if self.last_tcp_accel != Some(backend.preferred.tcp_split) {
            self.item_tcp_accel.set_checked(backend.preferred.tcp_split);
            self.last_tcp_accel = Some(backend.preferred.tcp_split);
        }
        if self.last_dual_path != Some(backend.preferred.redundancy) {
            self.item_dual_path
                .set_checked(backend.preferred.redundancy);
            self.last_dual_path = Some(backend.preferred.redundancy);
        }

        let tooltip = if let Some(room) = &backend.room_name {
            format!(
                "Ara · 已连接\n本机：{} ({})\n房间：{room} ({p99_label})",
                backend.local_username,
                backend.local_virtual_ip().unwrap_or("未分配"),
            )
        } else if online {
            format!(
                "Ara · {}\n本机：{} (#{})\n服务器：{}",
                backend.scene.label(),
                backend.local_username,
                backend.local_short_id(),
                backend.server_name
            )
        } else {
            format!(
                "Ara · 未连接\n本机：{} (#{})",
                backend.local_username,
                backend.local_short_id()
            )
        };
        if tooltip != self.last_tooltip {
            let _ = self.tray_icon.set_tooltip(Some(&tooltip));
            self.last_tooltip = tooltip;
        }
    }
}

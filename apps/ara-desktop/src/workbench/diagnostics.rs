use egui::Rect;

use crate::backend::ControlProbeState;
use crate::model::PathKind;

use super::AraWorkbenchApp;

impl AraWorkbenchApp {
    pub(super) fn diagnostics_window_ui(
        &mut self,
        ctx: &egui::Context,
        now: f64,
        organize_pos: Option<egui::Pos2>,
        default_pos: egui::Pos2,
        workspace_rect: Rect,
    ) {
        let lang = self.backend.language();
        let mut open = self.win_diagnostics;
        let mut win = egui::Window::new(lang.tr("🩺 网络诊断", "🩺 Diagnostics"))
            .id(egui::Id::unique("ara_win_diagnostics"))
            .open(&mut open)
            .constrain_to(workspace_rect)
            .collapsible(false)
            .resizable(true)
            .default_pos(default_pos)
            .default_size([500.0, 340.0])
            .min_size([400.0, 260.0]);
        if let Some(pos) = organize_pos {
            win = win.current_pos(pos);
        }

        win.show(ctx, |ui| {
            egui::ScrollArea::vertical()
                .id_salt("ara_diag_scroll")
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    let dark = ui.visuals().dark_mode;
                    let ok_color = PathKind::Direct.color(dark);
                    let warn_color = ui.visuals().warn_fg_color;
                    let err_color = ui.visuals().error_fg_color;

                    egui::Grid::new("ara_diag_table")
                        .num_columns(2)
                        .spacing([14.0, 10.0])
                        .striped(true)
                        .show(ui, |ui| {
                            ui.strong(lang.tr("本机守护进程", "Local daemon"));
                            if self.backend.is_demo_mode() {
                                ui.colored_label(
                                    warn_color,
                                    lang.tr(
                                        "本地演示模式（未连接真实守护进程）",
                                        "Local demo mode (no real daemon)",
                                    ),
                                );
                            } else if let Some(pid) = self.backend.daemon_pid {
                                let rev = self
                                    .backend
                                    .policy_revision
                                    .map_or_else(|| "—".to_owned(), |r| format!("rev {r}"));
                                ui.colored_label(
                                    ok_color,
                                    if lang.is_en() {
                                        format!("Connected (PID {pid} · policy {rev})")
                                    } else {
                                        format!("已连接（PID {pid} · 策略版本 {rev}）")
                                    },
                                );
                            } else {
                                ui.colored_label(err_color, lang.tr("未启动", "Not running"));
                            }
                            ui.end_row();

                            ui.strong(lang.tr("控制面连通性", "Control plane"));
                            match self.backend.diagnostics.probe_state() {
                                ControlProbeState::Idle => {
                                    ui.weak(lang.tr("尚未检测", "Not checked"));
                                }
                                ControlProbeState::Checking => {
                                    ui.horizontal(|ui| {
                                        crate::egui_official::spinner(ui);
                                        ui.weak(lang.tr(
                                            "正在探测 TCP 连通性…",
                                            "Probing TCP reachability…",
                                        ));
                                    });
                                }
                                ControlProbeState::Reachable { rtt_ms, addr } => {
                                    ui.colored_label(
                                        ok_color,
                                        format!(
                                            "{} · {addr} ({rtt_ms} ms)",
                                            lang.tr("可达", "Reachable")
                                        ),
                                    );
                                }
                                ControlProbeState::Unreachable(err) => {
                                    ui.colored_label(
                                        err_color,
                                        format!("{}: {err}", lang.tr("不可达", "Unreachable")),
                                    );
                                }
                            }
                            ui.end_row();

                            ui.strong(lang.tr("虚拟网卡 (TUN)", "Virtual NIC (TUN)"));
                            if self.backend.diagnostics.tun_elevated {
                                ui.colored_label(
                                    ok_color,
                                    lang.tr("就绪（已具备管理员权限）", "Ready (elevated)"),
                                );
                            } else {
                                ui.horizontal_wrapped(|ui| {
                                    ui.colored_label(
                                        warn_color,
                                        lang.tr("缺少管理员权限", "Needs admin"),
                                    );
                                    #[cfg(windows)]
                                    if ui
                                        .small_button(
                                            lang.tr("以管理员权限重启", "Restart as admin"),
                                        )
                                        .clicked()
                                    {
                                        self.request_restart_as_admin(ctx, now);
                                    }
                                });
                            }
                            ui.end_row();

                            ui.strong(lang.tr("NAT / 路径评估", "NAT / Path"));
                            let (nat_text, nat_good) = self.backend.nat_path_summary();
                            if nat_good {
                                ui.colored_label(ok_color, nat_text);
                            } else {
                                ui.colored_label(warn_color, nat_text);
                            }
                            ui.end_row();

                            ui.strong(lang.tr("最近检测时间", "Last checked"));
                            ui.monospace(&self.backend.diagnostics.last_checked_label);
                            ui.end_row();
                        });

                    if let Some(diag) = &self.backend.diagnostics.last_daemon_diag {
                        ui.add_space(8.0);
                        ui.weak(format!(
                            "{}: {diag}",
                            lang.tr("守护进程诊断", "Daemon diagnostics")
                        ));
                    }

                    ui.add_space(10.0);
                    ui.separator();
                    ui.horizontal_wrapped(|ui| {
                        if ui.button(lang.tr("🔄 重新检测", "🔄 Re-check")).clicked() {
                            self.backend.run_diagnostics_check(ctx, now);
                        }
                        if ui.button(lang.tr("📦 导出诊断包", "📦 Export")).clicked() {
                            self.backend.export_diagnostics(now);
                        }
                        if ui
                            .button(lang.tr("📋 复制诊断报告", "📋 Copy report"))
                            .clicked()
                        {
                            ctx.copy_text(self.backend.format_diagnostics_report());
                            self.backend
                                .notify(lang.tr("已复制诊断报告", "Copied report"), now);
                        }
                    });
                });
        });
        self.win_diagnostics = open;
    }
}

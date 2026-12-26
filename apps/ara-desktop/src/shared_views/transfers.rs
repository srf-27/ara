use std::path::PathBuf;

use egui::{RichText, Ui};

use crate::backend::{AppBackend, TransferAction};
use crate::model::{PathKind, TransferState, format_iec_bytes, format_rate};
use crate::win_platform::open_folder_in_explorer;

pub fn transfers_list_ui(ui: &mut Ui, backend: &mut AppBackend) {
    let lang = backend.language();
    let now = ui.input(|i| i.time);
    let frozen = backend.scene.is_frozen();

    if backend.transfers.is_empty() {
        ui.weak(lang.tr("暂无传输任务", "No file transfers"));
        return;
    }

    let mut action_req: Option<(u64, TransferAction)> = None;
    let mut save_as_req: Option<(u64, String)> = None;
    let mut confirm_cancel_req: Option<u64> = None;
    let mut open_dir_req: Option<PathBuf> = None;

    egui::ScrollArea::vertical()
        .auto_shrink([false, false])
        .show(ui, |ui| {
            for t in &backend.transfers {
                let dir = if t.incoming { "↓" } else { "↑" };
                let (done_chunks, total_chunks) = t.chunks_done_total();
                let frac = t.progress_fraction();
                let peer_short = &t.peer_hex[..8.min(t.peer_hex.len())];

                egui::Frame::group(ui.style()).show(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.add(
                            egui::Label::new(
                                RichText::new(format!("{dir} {}", t.display_name)).strong(),
                            )
                            .truncate(),
                        )
                        .on_hover_text(&t.display_name);
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if t.state == TransferState::Active {
                                ui.monospace(format_rate(t.bytes_per_sec));
                            }
                            ui.label(format!("[{}]", t.state.label_i18n(lang)));
                            ui.weak(format!("#{peer_short}"));
                        });
                    });

                    let bar_text = format!(
                        "{} / {} ({:.0}% · {}/{} {})",
                        format_iec_bytes(t.persisted),
                        format_iec_bytes(t.size),
                        frac * 100.0,
                        done_chunks,
                        total_chunks,
                        lang.tr("块", "chunks")
                    );
                    ui.add(egui::ProgressBar::new(frac).text(bar_text));

                    ui.horizontal_wrapped(|ui| {
                        ui.add_enabled_ui(!frozen, |ui| match t.state {
                            TransferState::Offered => {
                                if ui.small_button(lang.tr("接受", "Accept")).clicked() {
                                    action_req = Some((t.transfer_id, TransferAction::Accept));
                                }
                                if ui.small_button(lang.tr("另存为…", "Save as…")).clicked()
                                {
                                    save_as_req = Some((t.transfer_id, t.display_name.clone()));
                                }
                                if ui.small_button(lang.tr("拒绝", "Decline")).clicked() {
                                    action_req = Some((t.transfer_id, TransferAction::Decline));
                                }
                            }
                            TransferState::Active => {
                                if ui.small_button(lang.tr("暂停", "Pause")).clicked() {
                                    action_req = Some((t.transfer_id, TransferAction::Pause));
                                }
                                if ui.small_button(lang.tr("取消", "Cancel")).clicked() {
                                    if t.persisted > 0 {
                                        confirm_cancel_req = Some(t.transfer_id);
                                    } else {
                                        action_req = Some((t.transfer_id, TransferAction::Cancel));
                                    }
                                }
                            }
                            TransferState::Paused => {
                                if ui.small_button(lang.tr("继续", "Resume")).clicked() {
                                    action_req = Some((t.transfer_id, TransferAction::Resume));
                                }
                                if ui.small_button(lang.tr("取消", "Cancel")).clicked() {
                                    if t.persisted > 0 {
                                        confirm_cancel_req = Some(t.transfer_id);
                                    } else {
                                        action_req = Some((t.transfer_id, TransferAction::Cancel));
                                    }
                                }
                            }
                            TransferState::Complete => {
                                ui.colored_label(
                                    PathKind::Direct.color(ui.visuals().dark_mode),
                                    lang.tr("✓ 校验通过", "✓ Verified"),
                                );
                                if ui
                                    .small_button(lang.tr("📂 打开所在文件夹", "📂 Open folder"))
                                    .clicked()
                                {
                                    let p = backend
                                        .saved_transfer_paths
                                        .get(&t.transfer_id)
                                        .cloned()
                                        .unwrap_or_else(|| {
                                            PathBuf::from(&backend.prefs.default_save_dir)
                                        });
                                    open_dir_req = Some(p);
                                }
                            }
                            TransferState::Cancelled => {
                                ui.weak(lang.tr("已取消", "Cancelled"));
                            }
                            TransferState::Failed => {
                                ui.colored_label(
                                    ui.visuals().error_fg_color,
                                    lang.tr("失败", "Failed"),
                                );
                            }
                        });
                    });
                });
                ui.add_space(4.0);
            }
        });

    if let Some((id, act)) = action_req {
        backend.apply_transfer_action(id, act, now);
    }
    if let Some((id, default_name)) = save_as_req
        && let Some(dest) = rfd::FileDialog::new()
            .set_title(lang.tr("选择保存位置", "Choose destination"))
            .set_file_name(
                ara_transfer::sanitize_display_name(&default_name)
                    .unwrap_or_else(|_| "ara_received_file".to_owned()),
            )
            .save_file()
    {
        backend.accept_transfer(id, dest, now);
    }
    if let Some(id) = confirm_cancel_req {
        backend.pending_cancel_transfer = Some(id);
    }
    if let Some(path) = open_dir_req {
        open_folder_in_explorer(&path);
    }
}

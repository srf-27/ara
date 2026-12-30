use std::path::PathBuf;

use egui::{RichText, Ui};

use crate::backend::{AppBackend, TransferAction};
use crate::model::{PathKind, TransferState, format_iec_bytes, format_rate};
use crate::win_platform::open_folder_in_explorer;

pub fn transfers_list_ui(ui: &mut Ui, backend: &mut AppBackend) {
    let lang = backend.language();
    let now = ui.input(|i| i.time);
    let frozen = backend.scene.is_frozen();

    if backend.transfers.is_empty() && backend.folders.is_empty() {
        ui.weak(lang.tr("暂无传输任务", "No file transfers"));
        return;
    }

    let mut action_req: Option<(u64, TransferAction)> = None;
    let mut save_as_req: Option<(u64, String)> = None;
    let mut confirm_cancel_req: Option<u64> = None;
    let mut open_dir_req: Option<PathBuf> = None;
    let mut folder_accept_req: Option<(u64, bool)> = None;
    let mut folder_decline_req: Option<u64> = None;
    let mut folder_cancel_req: Option<u64> = None;
    let mut has_pending_offer = false;

    backend.offer_first_seen.retain(|id, _| {
        backend
            .transfers
            .iter()
            .any(|t| t.transfer_id == *id && t.incoming && t.state == TransferState::Offered)
    });

    egui::ScrollArea::vertical()
        .auto_shrink([false, false])
        .show(ui, |ui| {
            for f in backend.folders.iter().rev() {
                let dir = if f.incoming { "↓ 📁" } else { "↑ 📁" };
                let st = ara_proto::ipc::TransferState::try_from(f.state)
                    .unwrap_or(ara_proto::ipc::TransferState::Failed);
                let frac = if f.total_bytes == 0 {
                    if f.total_files == 0 {
                        0.0
                    } else {
                        f.completed_files as f32 / f.total_files as f32
                    }
                } else {
                    (f.persisted_bytes as f32 / f.total_bytes as f32).clamp(0.0, 1.0)
                };
                egui::Frame::group(ui.style()).show(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.strong(format!("{dir} {}", f.root_name));
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            ui.label(format!("[{st:?}]"));
                        });
                    });
                    let text = format!(
                        "{} / {} · {}/{} {}",
                        format_iec_bytes(f.persisted_bytes),
                        format_iec_bytes(f.total_bytes),
                        f.completed_files,
                        f.total_files,
                        lang.tr("文件", "files")
                    );
                    ui.add(egui::ProgressBar::new(frac).text(text));
                    ui.horizontal_wrapped(|ui| {
                        ui.add_enabled_ui(!frozen, |ui| match st {
                            ara_proto::ipc::TransferState::Offered if f.incoming => {
                                if ui.small_button(lang.tr("接受", "Accept")).clicked() {
                                    folder_accept_req = Some((f.folder_id, false));
                                }
                                if ui.small_button(lang.tr("选择目录…", "Save to…")).clicked()
                                {
                                    folder_accept_req = Some((f.folder_id, true));
                                }
                                if ui.small_button(lang.tr("拒绝", "Decline")).clicked() {
                                    folder_decline_req = Some(f.folder_id);
                                }
                            }
                            ara_proto::ipc::TransferState::Active
                            | ara_proto::ipc::TransferState::Paused
                            | ara_proto::ipc::TransferState::Queued
                            | ara_proto::ipc::TransferState::Offered
                                if ui.small_button(lang.tr("取消", "Cancel")).clicked() =>
                            {
                                folder_cancel_req = Some(f.folder_id);
                            }
                            _ => {}
                        });
                    });
                });
                ui.add_space(4.0);
            }
            let mut history = 0;
            for t in backend.transfers.iter().rev() {
                if matches!(
                    t.state,
                    TransferState::Complete
                        | TransferState::Cancelled
                        | TransferState::Failed
                        | TransferState::Declined
                        | TransferState::Expired
                ) {
                    history += 1;
                    if history > 5 {
                        continue;
                    }
                }
                let dir = if t.incoming { "↓" } else { "↑" };
                let (done_chunks, total_chunks) = t.chunks_done_total();
                let frac = t.progress_fraction();
                let peer_short = &t.peer_hex[..8.min(t.peer_hex.len())];

                egui::Frame::group(ui.style()).show(ui, |ui| {
                    ui.horizontal(|ui| {
                        if ui
                            .add(
                                egui::Label::new(
                                    RichText::new(format!("{dir} {}", t.display_name)).strong(),
                                )
                                .truncate()
                                .sense(egui::Sense::click()),
                            )
                            .on_hover_text(lang.tr("复制文件名", "Copy filename"))
                            .clicked()
                        {
                            ui.ctx().copy_text(t.display_name.clone());
                        }
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if t.state == TransferState::Active {
                                ui.monospace(format_rate(t.bytes_per_sec));
                            }
                            if t.incoming && t.state == TransferState::Offered {
                                has_pending_offer = true;
                                let seen =
                                    *backend.offer_first_seen.entry(t.transfer_id).or_insert(now);
                                let rem = (60.0 - (now - seen).max(0.0)).ceil().max(0.0) as u64;
                                ui.label(format!("[{} · {rem}s]", t.state.label_i18n(lang)));
                            } else {
                                ui.label(format!("[{}]", t.state.label_i18n(lang)));
                            }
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
                            TransferState::Declined => {
                                ui.weak(lang.tr("已拒绝", "Declined"));
                            }
                            TransferState::Expired => {
                                ui.weak(lang.tr("已过期", "Expired"));
                            }
                            TransferState::Queued => {
                                ui.weak(lang.tr("排队等待接收…", "Queued…"));
                                if ui.small_button(lang.tr("取消", "Cancel")).clicked() {
                                    action_req = Some((t.transfer_id, TransferAction::Cancel));
                                }
                            }
                            TransferState::Failed => {
                                ui.colored_label(
                                    ui.visuals().error_fg_color,
                                    lang.tr("失败", "Failed"),
                                );
                                if !t.incoming
                                    && ui.small_button(lang.tr("重试", "Retry")).clicked()
                                {
                                    action_req = Some((t.transfer_id, TransferAction::Resume));
                                }
                            }
                        });
                    });
                });
                ui.add_space(4.0);
            }
        });

    if has_pending_offer {
        ui.ctx()
            .request_repaint_after(std::time::Duration::from_secs(1));
    }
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
    if let Some((fid, pick)) = folder_accept_req {
        let dest = if pick {
            rfd::FileDialog::new()
                .set_title(lang.tr("选择文件夹保存目录", "Choose folder destination"))
                .pick_folder()
        } else {
            Some(PathBuf::from(&backend.prefs.default_save_dir))
        };
        if let Some(dir) = dest {
            backend.accept_folder(fid, dir, now);
        }
    }
    if let Some(fid) = folder_decline_req {
        backend.decline_folder(fid, now);
    }
    if let Some(fid) = folder_cancel_req {
        backend.cancel_folder(fid, now);
    }
    if let Some(path) = open_dir_req {
        open_folder_in_explorer(&path);
    }
}

#[test]
fn clicking_transfer_copies_only_the_original_filename() {
    use egui::{Event, OutputCommand, PointerButton, RawInput, pos2};
    let ctx = egui::Context::default();
    let mut backend = AppBackend::new(true);
    let filename = "发送记录.bin";
    backend.transfers = vec![crate::model::TransferStatus {
        transfer_id: 1,
        peer_hex: "abcd".into(),
        display_name: filename.into(),
        size: 32,
        persisted: 32,
        incoming: false,
        state: TransferState::Complete,
        bytes_per_sec: 0,
    }];
    let pos = pos2(28., 16.);
    let mut copied = Vec::new();
    for pressed in [None, Some(true), Some(false)] {
        let mut input = RawInput::default();
        if let Some(pressed) = pressed {
            input.events.push(Event::PointerMoved(pos));
            input.events.push(Event::PointerButton {
                pos,
                button: PointerButton::Primary,
                pressed,
                modifiers: Default::default(),
            });
        }
        let mut out = ctx.run_ui(input, |ui| transfers_list_ui(ui, &mut backend));
        out.textures_delta.clear();
        for cmd in out.platform_output.commands {
            if let OutputCommand::CopyText(text) = cmd {
                copied.push(text);
            }
        }
    }
    assert_eq!(copied, [filename]);
}

#[test]
fn incoming_offer_tracks_60s_countdown_and_clears_after_terminal_state() {
    use egui::RawInput;
    let ctx = egui::Context::default();
    let mut backend = AppBackend::new(true);
    backend.transfers = vec![crate::model::TransferStatus {
        transfer_id: 42,
        peer_hex: "abcd".into(),
        display_name: "countdown.bin".into(),
        size: 1024,
        persisted: 0,
        incoming: true,
        state: TransferState::Offered,
        bytes_per_sec: 0,
    }];
    let render_at = |backend: &mut AppBackend, t: f64| -> Vec<String> {
        let mut texts = Vec::new();
        let mut out = ctx.run_ui(
            RawInput {
                time: Some(t),
                ..Default::default()
            },
            |ui| transfers_list_ui(ui, backend),
        );
        out.textures_delta.clear();
        for shape in out.shapes {
            if let egui::Shape::Text(text) = shape.shape {
                texts.push(text.galley.text().to_owned());
            }
        }
        texts
    };
    let t0 = render_at(&mut backend, 10.0);
    assert!(t0.iter().any(|s| s.contains("60s")), "{t0:?}");
    let t1 = render_at(&mut backend, 25.0);
    assert!(t1.iter().any(|s| s.contains("45s")), "{t1:?}");
    assert_eq!(backend.offer_first_seen.get(&42), Some(&10.0));

    backend.transfers[0].state = TransferState::Expired;
    let t2 = render_at(&mut backend, 71.0);
    assert!(backend.offer_first_seen.is_empty());
    assert!(!t2.iter().any(|s| s.contains("45s") || s.contains("60s")));
}

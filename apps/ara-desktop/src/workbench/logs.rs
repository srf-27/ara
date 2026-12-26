use egui::{Align, Layout, RichText, Ui};

use crate::model::LogLevel;

use super::AraWorkbenchApp;

impl AraWorkbenchApp {
    pub(super) fn log_console_ui(&mut self, ui: &mut Ui) {
        let now = ui.input(|i| i.time);
        let dark = ui.visuals().dark_mode;

        let lang = self.backend.language();
        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().item_spacing.x = 6.0;
            ui.strong(lang.tr("运行日志", "Logs"));
            ui.separator();

            let level_label = self
                .backend
                .log_filter_level
                .map_or(lang.tr("全部", "All"), LogLevel::tag);
            egui::ComboBox::from_id_salt("ara_log_level_filter")
                .selected_text(level_label)
                .width(66.0)
                .show_ui(ui, |ui| {
                    ui.selectable_value(
                        &mut self.backend.log_filter_level,
                        None,
                        lang.tr("全部", "All"),
                    );
                    ui.selectable_value(
                        &mut self.backend.log_filter_level,
                        Some(LogLevel::Info),
                        "INFO",
                    );
                    ui.selectable_value(
                        &mut self.backend.log_filter_level,
                        Some(LogLevel::Warn),
                        "WARN",
                    );
                    ui.selectable_value(
                        &mut self.backend.log_filter_level,
                        Some(LogLevel::Error),
                        "ERROR",
                    );
                });

            let search_w = (ui.available_width() - 210.0).clamp(64.0, 148.0);
            ui.add(
                egui::TextEdit::singleline(&mut self.backend.log_search)
                    .desired_width(search_w)
                    .char_limit(64)
                    .hint_text(lang.tr("筛选日志", "Filter logs")),
            );
            if !self.backend.log_search.is_empty() && ui.small_button("✕").clicked() {
                self.backend.log_search.clear();
            }

            ui.checkbox(
                &mut self.backend.log_auto_scroll,
                lang.tr("自动滚动", "Auto-scroll"),
            );
            ui.checkbox(&mut self.backend.log_wrap, lang.tr("自动换行", "Wrap"));
            if ui.small_button(lang.tr("清空", "Clear")).clicked() {
                self.backend.logs.clear();
            }
        });

        ui.separator();

        let footer_h = 54.0;
        let scroll_h = (ui.available_height() - footer_h).max(80.0);
        let q = self.backend.log_search.trim().to_lowercase();
        let mut shown_count = 0usize;

        egui::Frame::NONE
            .fill(ui.visuals().extreme_bg_color)
            .stroke(ui.visuals().widgets.noninteractive.bg_stroke)
            .inner_margin(egui::Margin::same(6))
            .show(ui, |ui| {
                let scroll = if self.backend.log_wrap {
                    egui::ScrollArea::vertical()
                } else {
                    egui::ScrollArea::both()
                };
                scroll
                    .id_salt("ara_central_log_scroll")
                    .max_height(scroll_h)
                    .auto_shrink([false, false])
                    .stick_to_bottom(self.backend.log_auto_scroll)
                    .show(ui, |ui| {
                        for entry in &self.backend.logs {
                            if let Some(lvl) = self.backend.log_filter_level
                                && entry.level != lvl
                            {
                                continue;
                            }
                            if !q.is_empty()
                                && !entry.message.to_lowercase().contains(&q)
                                && !entry.target.to_lowercase().contains(&q)
                            {
                                continue;
                            }
                            shown_count += 1;
                            let render_row = |ui: &mut Ui| {
                                ui.spacing_mut().item_spacing.x = 6.0;
                                ui.label(
                                    RichText::new(format!("[{}]", entry.time_label))
                                        .monospace()
                                        .weak(),
                                );
                                ui.label(
                                    RichText::new(entry.level.tag())
                                        .monospace()
                                        .color(entry.level.color(dark)),
                                );
                                ui.label(
                                    RichText::new(format!("{:<12}", entry.target))
                                        .monospace()
                                        .weak(),
                                );
                                ui.label(RichText::new(&entry.message).monospace());
                            };
                            if self.backend.log_wrap {
                                ui.horizontal_wrapped(render_row);
                            } else {
                                ui.horizontal(render_row);
                            }
                        }
                    });
            });

        ui.add_space(6.0);
        ui.horizontal(|ui| {
            ui.weak(if lang.is_en() {
                format!(
                    "In-memory logs: {shown_count} / {}",
                    self.backend.logs.len()
                )
            } else {
                format!("内存日志：{shown_count} / {} 条", self.backend.logs.len())
            });
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if ui
                    .button(lang.tr("💾 导出日志…", "💾 Export logs…"))
                    .clicked()
                    && let Some(path) = rfd::FileDialog::new()
                        .set_title(lang.tr("导出 Ara 运行日志", "Export Ara runtime logs"))
                        .set_file_name("ara-runtime.log")
                        .add_filter(lang.tr("日志文件", "Log files"), &["log", "txt"])
                        .save_file()
                {
                    let text = self.backend.export_logs_text();
                    match std::fs::write(&path, text) {
                        Ok(()) => self
                            .backend
                            .notify(lang.tr("已导出日志", "Exported logs"), now),
                        Err(e) => self.backend.notify(
                            if lang.is_en() {
                                format!("Export failed: {e}")
                            } else {
                                format!("导出失败：{e}")
                            },
                            now,
                        ),
                    }
                }
                if ui.button(lang.tr("复制日志", "Copy logs")).clicked() {
                    ui.ctx().copy_text(self.backend.export_logs_text());
                    self.backend
                        .notify(lang.tr("已复制日志", "Copied logs"), now);
                }
            });
        });
        ui.add_space(6.0);
    }
}

use egui::{Align, Layout, RichText, Ui};

use crate::ara_logo::paint_ara_wordmark;
use crate::backend::{AppScene, UpdatePhase, UpdateUiState};
use crate::model::{
    normalize_room_code, validate_control_url, validate_server_name, validate_username,
};
use crate::shared_views::daemon_status_indicator;

use super::AraWorkbenchApp;

impl AraWorkbenchApp {
    /// Stage 1: Compact Launcher window.
    pub(super) fn compact_launcher_ui(&mut self, ui: &mut Ui) {
        let lang = self.backend.language();
        let now = ui.input(|i| i.time);
        ui.vertical_centered(|ui| {
            ui.add_space(6.0);
            paint_ara_wordmark(ui, 132.0);
            ui.add_space(8.0);

            egui::Frame::group(ui.style())
                .inner_margin(egui::Margin::same(14))
                .show(ui, |ui| {
                    ui.set_max_width(400.0);
                    ui.with_layout(Layout::top_down(Align::LEFT), |ui| {
                        if self.backend.scene == AppScene::StartingDaemon {
                            ui.add_space(16.0);
                            ui.vertical_centered(|ui| {
                                crate::egui_official::spinner(ui);
                                ui.add_space(8.0);
                                ui.strong(
                                    lang.tr("正在连接本机服务…", "Connecting to local service…"),
                                );
                            });
                            ui.add_space(16.0);
                        } else {
                            let user_err = validate_username(&self.backend.local_username).err();
                            let srv_err = validate_server_name(&self.backend.server_name).err();
                            let url_err = validate_control_url(&self.backend.control_url).err();
                            let all_valid =
                                user_err.is_none() && srv_err.is_none() && url_err.is_none();

                            egui::Grid::new("ara_compact_launcher_grid")
                                .num_columns(2)
                                .spacing([12.0, 8.0])
                                .show(ui, |ui| {
                                    ui.label(lang.tr("用户名", "Username"));
                                    ui.horizontal(|ui| {
                                        ui.add(
                                            egui::TextEdit::singleline(
                                                &mut self.backend.local_username,
                                            )
                                            .desired_width(88.0)
                                            .hint_text(lang.tr("限 16 字节", "Max 16 B")),
                                        );
                                        if let Some(err) = user_err {
                                            ui.colored_label(ui.visuals().error_fg_color, err);
                                        }
                                    });
                                    ui.end_row();

                                    ui.label(lang.tr("服务器名称", "Server name"));
                                    ui.horizontal(|ui| {
                                        ui.add(
                                            egui::TextEdit::singleline(
                                                &mut self.backend.server_name,
                                            )
                                            .desired_width(88.0)
                                            .hint_text(lang.tr("限 16 字节", "Max 16 B")),
                                        );
                                        if self.backend.prefs.recent_servers.len() > 1 {
                                            let mut picked: Option<(String, String)> = None;
                                            egui::ComboBox::from_id_salt("ara_recent_srv_combo")
                                                .selected_text(lang.tr("历史", "Recent"))
                                                .width(56.0)
                                                .show_ui(ui, |ui| {
                                                    for bm in &self.backend.prefs.recent_servers {
                                                        let label =
                                                            format!("{} ({})", bm.name, bm.url);
                                                        if ui
                                                            .selectable_label(
                                                                self.backend.control_url == bm.url,
                                                                label,
                                                            )
                                                            .clicked()
                                                        {
                                                            picked = Some((
                                                                bm.name.clone(),
                                                                bm.url.clone(),
                                                            ));
                                                        }
                                                    }
                                                });
                                            if let Some((name, url)) = picked {
                                                self.backend.server_name = name;
                                                self.backend.control_url = url;
                                            }
                                        }
                                        if let Some(err) = srv_err {
                                            ui.colored_label(ui.visuals().error_fg_color, err);
                                        }
                                    });
                                    ui.end_row();

                                    ui.label(lang.tr("控制面地址", "Control URL"));
                                    ui.vertical(|ui| {
                                        ui.add(
                                            egui::TextEdit::singleline(
                                                &mut self.backend.control_url,
                                            )
                                            .desired_width(220.0)
                                            .char_limit(256)
                                            .hint_text(lang.tr(
                                                "https://ctrl.example.com 或 http://127.0.0.1:8080",
                                                "https://ctrl.example.com or http://127.0.0.1:8080",
                                            ))
                                            .font(egui::TextStyle::Monospace),
                                        );
                                        if let Some(err) = url_err {
                                            ui.colored_label(ui.visuals().error_fg_color, err);
                                        }
                                    });
                                    ui.end_row();
                                });

                            ui.add_space(6.0);
                            self.passkey_quick_connect_ui(ui, now);

                            if let Some(err) = &self.backend.last_error {
                                ui.add_space(6.0);
                                ui.colored_label(ui.visuals().error_fg_color, err);
                            }

                            ui.add_space(12.0);
                            ui.horizontal(|ui| {
                                ui.add_enabled_ui(all_valid, |ui| {
                                    if ui
                                        .add_sized(
                                            [120.0, 26.0],
                                            egui::Button::new(lang.tr("▶ 启动服务", "▶ Start")),
                                        )
                                        .clicked()
                                    {
                                        self.backend.start_daemon(now);
                                    }
                                });
                                #[cfg(feature = "test-harness")]
                                if ui
                                    .small_button(lang.tr("演示", "Demo"))
                                    .on_hover_text(lang.tr(
                                        "无需本机守护进程，体验完整交互界面",
                                        "Explore the UI without a local daemon",
                                    ))
                                    .clicked()
                                {
                                    self.backend.enter_demo_mode(now);
                                }
                                match self.backend.update_snapshot() {
                                    UpdateUiState::Available { version, .. } => {
                                        if ui
                                            .small_button(format!(
                                                "{} v{version}",
                                                lang.tr("更新", "Update")
                                            ))
                                            .on_hover_text(lang.tr(
                                                "查看更新内容并开始更新",
                                                "View release notes and update",
                                            ))
                                            .clicked()
                                        {
                                            self.update_modal_open = true;
                                        }
                                    }
                                    UpdateUiState::Updating {
                                        phase,
                                        downloaded_bytes,
                                        total_bytes,
                                        ..
                                    } => {
                                        let label = match phase {
                                            UpdatePhase::Downloading => {
                                                let pct = if total_bytes > 0 {
                                                    (downloaded_bytes as f32 / total_bytes as f32
                                                        * 100.0)
                                                        .clamp(0.0, 100.0)
                                                } else {
                                                    0.0
                                                };
                                                format!("⬇ {pct:.0}%")
                                            }
                                            UpdatePhase::Verifying => {
                                                lang.tr("⬇ 校验中", "⬇ Verifying").to_owned()
                                            }
                                            UpdatePhase::Installing => {
                                                lang.tr("⬇ 安装中", "⬇ Installing").to_owned()
                                            }
                                        };
                                        if ui.small_button(label).clicked() {
                                            self.update_modal_open = true;
                                        }
                                    }
                                    UpdateUiState::Checking => {
                                        let _ = ui.add_enabled(
                                            false,
                                            egui::Button::new(lang.tr("检查中…", "Checking…"))
                                                .small(),
                                        );
                                    }
                                    _ => {
                                        if ui
                                            .small_button(lang.tr("检查更新", "Check updates"))
                                            .clicked()
                                        {
                                            self.backend.check_for_updates(ui.ctx(), now, false);
                                        }
                                    }
                                }
                                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                    egui::widgets::global_theme_preference_buttons(ui);
                                    if ui
                                        .small_button(lang.button_label())
                                        .on_hover_text(lang.switch_tooltip())
                                        .clicked()
                                    {
                                        self.backend.toggle_language();
                                    }
                                });
                            });
                        }
                    });
                });
        });
    }

    /// Stage 2: Compact Lobby window.
    pub(super) fn compact_lobby_ui(&mut self, ui: &mut Ui) {
        let now = ui.input(|i| i.time);
        egui::Frame::NONE
            .inner_margin(egui::Margin::symmetric(14, 8))
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    daemon_status_indicator(ui, &self.backend);
                    ui.weak("·");
                    ui.add(egui::Label::new(RichText::new(&self.backend.server_name).strong()).truncate())
                        .on_hover_text(&self.backend.server_name);
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        let lang = self.backend.language();
                        if ui.small_button(lang.tr("断开", "Disconnect")).clicked() {
                            self.backend.disconnect(now);
                        }
                        if ui
                            .small_button(lang.button_label())
                            .on_hover_text(lang.switch_tooltip())
                            .clicked()
                        {
                            self.backend.toggle_language();
                        }
                    });
                });
                ui.separator();

                let lang = self.backend.language();
                ui.strong(lang.tr("选择房间", "Select room"));
                ui.add_space(4.0);

                let mut remove_code: Option<String> = None;
                let mut recreate_fav: Option<(String, String)> = None;
                let mut select_code: Option<String> = None;
                let mut join_code: Option<String> = None;
                egui::Frame::group(ui.style())
                    .inner_margin(egui::Margin::same(6))
                    .show(ui, |ui| {
                        egui::ScrollArea::vertical()
                            .id_salt("ara_fav_rooms_scroll")
                            .max_height(112.0)
                            .auto_shrink([false, false])
                            .show(ui, |ui| {
                                if self.backend.prefs.favorite_rooms.is_empty() {
                                    ui.add_space(28.0);
                                    ui.vertical_centered(|ui| {
                                        ui.weak(lang.tr(
                                            "暂无收藏房间（加入房间后可点击顶部 ☆ 收藏）",
                                            "No favorite rooms yet (click ☆ after joining)",
                                        ));
                                    });
                                } else {
                                    for fav in &self.backend.prefs.favorite_rooms {
                                        let is_expired = self
                                            .backend
                                            .expired_favorite_codes
                                            .contains(&fav.code);
                                        ui.horizontal(|ui| {
                                            ui.with_layout(
                                                Layout::right_to_left(Align::Center),
                                                |ui| {
                                                    if ui.small_button("✕").clicked() {
                                                        remove_code = Some(fav.code.clone());
                                                    }
                                                    if is_expired
                                                        && ui
                                                            .small_button(
                                                                lang.tr("重建", "Recreate"),
                                                            )
                                                            .on_hover_text(lang.tr(
                                                                "以同名新建房间并自动更新收藏的房间码",
                                                                "Create a room with the same name and update this favorite",
                                                            ))
                                                            .clicked()
                                                    {
                                                        recreate_fav = Some((
                                                            fav.name.clone(),
                                                            fav.code.clone(),
                                                        ));
                                                    }
                                                    let label = if is_expired {
                                                        format!(
                                                            "★ {}  [{}] ({})",
                                                            fav.name,
                                                            fav.code,
                                                            lang.tr("已失效", "Expired")
                                                        )
                                                    } else {
                                                        format!("★ {}  [{}]", fav.name, fav.code)
                                                    };
                                                    ui.with_layout(
                                                        Layout::left_to_right(Align::Center),
                                                        |ui| {
                                                            let resp = ui
                                                                .add(
                                                                    egui::Button::selectable(
                                                                        self.backend.join_code_input == fav.code,
                                                                        label,
                                                                    )
                                                                    .truncate(),
                                                                )
                                                                .on_hover_text(&fav.name);
                                                            if resp.clicked() {
                                                                select_code = Some(fav.code.clone());
                                                            }
                                                            if resp.double_clicked() {
                                                                join_code = Some(fav.code.clone());
                                                            }
                                                        },
                                                    );
                                                },
                                            );
                                        });
                                    }
                                }
                            });
                    });
                if let Some(code) = remove_code {
                    self.backend.expired_favorite_codes.remove(&code);
                    self.backend.prefs.remove_favorite_room(&code);
                }
                if let Some((name, code)) = recreate_fav {
                    self.backend.create_room_name = name;
                    self.backend.replace_favorite_code = Some(code);
                    self.create_room_open = true;
                }
                if let Some(code) = select_code {
                    self.backend.join_code_input = code;
                }
                if let Some(code) = join_code {
                    self.backend.join_code_input = code.clone();
                    self.backend.join_room_code(&code, now);
                }

                ui.add_space(6.0);

                let mut clear_join_error = false;
                let mut err_remove_code: Option<String> = None;
                let mut err_recreate_fav: Option<(String, String)> = None;
                if let Some(err) = self.backend.join_error.as_deref() {
                    ui.add_space(2.0);
                    ui.colored_label(ui.visuals().error_fg_color, err);
                    let sel_code = self.backend.join_code_input.trim();
                    if self.backend.expired_favorite_codes.contains(sel_code) {
                        ui.horizontal(|ui| {
                            if ui
                                .small_button(lang.tr("以同名重建房间", "Recreate with same name"))
                                .clicked()
                                && let Some(fav) = self
                                    .backend
                                    .prefs
                                    .favorite_rooms
                                    .iter()
                                    .find(|r| r.code == sel_code)
                            {
                                err_recreate_fav =
                                    Some((fav.name.clone(), sel_code.to_owned()));
                            }
                            if ui
                                .small_button(lang.tr("移除该收藏", "Remove favorite"))
                                .clicked()
                            {
                                err_remove_code = Some(sel_code.to_owned());
                                clear_join_error = true;
                            }
                        });
                    }
                }
                if let Some((name, code)) = err_recreate_fav {
                    self.backend.create_room_name = name;
                    self.backend.replace_favorite_code = Some(code);
                    self.create_room_open = true;
                }
                if let Some(code) = err_remove_code {
                    self.backend.expired_favorite_codes.remove(&code);
                    self.backend.prefs.remove_favorite_room(&code);
                }
                if clear_join_error {
                    self.backend.join_error = None;
                }

                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    let can_join = self.backend.join_code_input.trim().len() == 6;
                    ui.add_enabled_ui(can_join, |ui| {
                        if ui
                            .add_sized(
                                [116.0, 26.0],
                                egui::Button::new(lang.tr("▶ 加入房间", "▶ Join room")),
                            )
                            .clicked()
                        {
                            let code = self.backend.join_code_input.clone();
                            self.backend.join_room_code(&code, now);
                        }
                    });
                    if ui.button(lang.tr("＋ 创建房间…", "＋ Create room…")).clicked() {
                        self.create_room_open = true;
                    }
                    #[cfg(feature = "test-harness")]
                    if self.backend.demo_mode
                        && self.backend.dev_mode
                        && ui.small_button(lang.tr("示例房间", "Sample room")).clicked()
                    {
                        self.backend.enter_demo_room(now);
                    }
                });

                ui.add_space(8.0);
                ui.separator();
                ui.horizontal(|ui| {
                    ui.label(lang.tr("房间码直连", "Room code"));
                    let resp = ui.add(
                        egui::TextEdit::singleline(&mut self.backend.join_code_input)
                            .desired_width(88.0)
                            .char_limit(6)
                            .hint_text(lang.tr("6 位数字", "6 digits"))
                            .font(egui::TextStyle::Monospace),
                    );
                    if resp.changed() {
                        self.backend.join_code_input =
                            normalize_room_code(&self.backend.join_code_input);
                    }
                    let enter = resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                    if ui.button(lang.tr("加入", "Join")).clicked() || enter {
                        let code = self.backend.join_code_input.clone();
                        self.backend.join_room_code(&code, now);
                    }
                });
            });
    }

    fn passkey_quick_connect_ui(&mut self, ui: &mut Ui, now: f64) {
        let lang = self.backend.language();
        ui.horizontal(|ui| {
            let resp = ui.add(
                egui::TextEdit::singleline(&mut self.backend.passkey_input)
                    .desired_width(250.0)
                    .password(true)
                    .hint_text(lang.tr("🔑 粘贴单行通行密钥", "🔑 Paste a passkey"))
                    .font(egui::TextStyle::Monospace),
            );
            if resp.changed() {
                self.backend.preview_passkey_input();
            }
            let can_connect = !self.backend.passkey_input.trim().is_empty();
            ui.add_enabled_ui(can_connect, |ui| {
                if ui.small_button(lang.tr("密钥连接", "Connect")).clicked() {
                    self.backend.connect_with_passkey(now);
                }
            });
        });
        if let Some(err) = &self.backend.passkey_error {
            ui.colored_label(ui.visuals().error_fg_color, err);
        } else if let Some(tok) = &self.backend.passkey_preview {
            if self
                .backend
                .passkey_input
                .trim()
                .starts_with(ara_proto::passkey::CREDENTIAL_PREFIX)
            {
                ui.weak(format!(
                    "{} · {}",
                    tok.control_url,
                    lang.tr("有效期和次数由服务器决定", "Limits are set by the server")
                ));
                return;
            }
            let uses_lbl = match tok.max_uses {
                Some(1) => lang.tr("单次", "1 use").to_owned(),
                Some(m) => {
                    if lang.is_en() {
                        format!("{m} uses")
                    } else {
                        format!("限 {m} 次")
                    }
                }
                None => lang.tr("不限次", "Unlimited").to_owned(),
            };
            let exp_lbl = if tok.expires_at_unix_secs.is_some() {
                lang.tr("限时", "Expiring")
            } else {
                lang.tr("永久", "Never expires")
            };
            ui.weak(format!(
                "{}: {} · {exp_lbl} · {uses_lbl}",
                lang.tr("已识别：设备接入", "Detected: enrollment"),
                tok.control_url
            ));
        }
    }
}

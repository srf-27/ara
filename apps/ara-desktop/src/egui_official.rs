//! Native egui widgets & font configuration modeled on `egui_demo_app`.

use std::collections::VecDeque;
use std::sync::OnceLock;

use egui::{
    Color32, FontData, FontDefinitions, FontFamily, Pos2, Rect, Response, Sense, Stroke, Ui, Vec2,
    pos2, vec2,
};

/// Register a CJK fallback font AFTER egui's built-in default fonts (`Ubuntu-Light` & `Hack`).
pub fn configure_native_egui_fonts(ctx: &egui::Context) {
    static CJK_BYTES: OnceLock<Option<Vec<u8>>> = OnceLock::new();
    let cjk = CJK_BYTES.get_or_init(|| {
        #[cfg(windows)]
        let candidates = [
            r"C:\Windows\Fonts\msyh.ttc",
            r"C:\Windows\Fonts\simhei.ttf",
            r"C:\Windows\Fonts\simsun.ttc",
        ];
        #[cfg(not(windows))]
        let candidates = [
            "/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc",
            "/usr/share/fonts/noto-cjk/NotoSansCJK-Regular.ttc",
            "/usr/share/fonts/truetype/noto/NotoSansCJK-Regular.ttc",
            "/usr/share/fonts/truetype/wqy/wqy-zenhei.ttc",
            "/usr/share/fonts/truetype/wqy/wqy-microhei.ttc",
        ];
        for path in candidates {
            if let Ok(bytes) = std::fs::read(path)
                && !bytes.is_empty()
            {
                return Some(bytes);
            }
        }
        None
    });

    if let Some(bytes) = cjk.as_deref() {
        let mut fonts = FontDefinitions::default();
        fonts.font_data.insert(
            "cjk_fallback".to_owned(),
            FontData::from_static(bytes).into(),
        );
        if let Some(prop) = fonts.families.get_mut(&FontFamily::Proportional) {
            prop.push("cjk_fallback".to_owned());
        }
        if let Some(mono) = fonts.families.get_mut(&FontFamily::Monospace) {
            mono.push("cjk_fallback".to_owned());
        }
        ctx.set_fonts(fonts);
    }
}

/// Native toggle switch modeled on `egui_demo_lib/src/demo/toggle_switch.rs`.
pub fn toggle_ui(ui: &mut Ui, on: &mut bool) -> Response {
    let desired_size = ui.spacing().interact_size.y * vec2(2.0, 1.0);
    let (rect, mut response) = ui.allocate_exact_size(desired_size, Sense::click());
    if response.clicked() {
        *on = !*on;
        response.mark_changed();
    }
    response
        .widget_info(|| egui::WidgetInfo::selected(egui::Role::CheckBox, ui.is_enabled(), *on, ""));

    if ui.is_rect_visible(rect) {
        let how_on = ui.ctx().animate_bool_responsive(response.id, *on);
        let visuals = ui.style().interact_selectable(&response, *on);
        let rect = rect.expand(visuals.expansion);
        let radius = 0.5 * rect.height();
        ui.painter().rect(
            rect,
            radius,
            visuals.bg_fill,
            visuals.bg_stroke,
            egui::StrokeKind::Inside,
        );
        let circle_x = egui::lerp((rect.left() + radius)..=(rect.right() - radius), how_on);
        let center = pos2(circle_x, rect.center().y);
        ui.painter()
            .circle(center, 0.75 * radius, visuals.bg_fill, visuals.fg_stroke);
    }

    response
}

pub fn toggle(on: &mut bool) -> impl egui::Widget + '_ {
    move |ui: &mut Ui| toggle_ui(ui, on)
}

pub fn status_dot(ui: &mut Ui, color: Color32, radius: f32) -> Response {
    let size = Vec2::splat(radius * 2.0 + 4.0);
    let (rect, response) = ui.allocate_exact_size(size, Sense::hover());
    if ui.is_rect_visible(rect) {
        ui.painter().circle_filled(rect.center(), radius, color);
    }
    response
}

/// Throttled ~15 Hz rotating arc spinner (avoids `egui::Spinner`'s zero-delay repaint loop).
pub fn spinner(ui: &mut Ui) -> Response {
    let size = ui.spacing().interact_size.y;
    let (rect, response) = ui.allocate_exact_size(Vec2::splat(size), Sense::hover());
    if ui.is_rect_visible(rect) {
        let time = ui.input(|i| i.time);
        let radius = (rect.height().min(rect.width()) * 0.5) - 2.0;
        let start = time * std::f64::consts::TAU;
        let sweep = 0.72 * std::f64::consts::TAU;
        const SEGMENTS: usize = 16;
        let points: Vec<Pos2> = (0..=SEGMENTS)
            .map(|i| {
                let angle = start + sweep * (i as f64 / SEGMENTS as f64);
                pos2(
                    rect.center().x + radius * angle.cos() as f32,
                    rect.center().y + radius * angle.sin() as f32,
                )
            })
            .collect();
        ui.painter().add(egui::Shape::line(
            points,
            Stroke::new(2.0, ui.visuals().strong_text_color()),
        ));
        ui.ctx()
            .request_repaint_after(std::time::Duration::from_millis(125));
    }
    response
}

/// Interactive click-to-copy monospace value with hover highlight, pointing hand cursor,
/// and brief inline confirmation checkmark (replaces redundant adjacent Copy buttons).
pub fn click_to_copy(
    ui: &mut Ui,
    id_salt: impl std::hash::Hash + std::fmt::Debug,
    display: &str,
    copy_value: &str,
    hover_tip: &str,
    copied_label: &str,
) -> bool {
    let now = ui.input(|i| i.time);
    let id = ui.scope_id().with(id_salt);
    let copied_until: f64 = ui.ctx().data(|d| d.get_temp::<f64>(id).unwrap_or(-10.0));
    let just_copied = now < copied_until;
    if just_copied {
        ui.ctx()
            .request_repaint_after(std::time::Duration::from_millis(120));
    }

    let text = if just_copied {
        format!("✓ {copied_label}")
    } else {
        display.to_owned()
    };
    let fg = if just_copied {
        if ui.visuals().dark_mode {
            Color32::from_rgb(80, 220, 120)
        } else {
            Color32::from_rgb(20, 135, 55)
        }
    } else {
        ui.visuals().text_color()
    };
    let font = egui::FontId::monospace(12.5);
    let galley = ui.painter().layout_no_wrap(text, font, fg);
    let pad = vec2(4.0, 1.5);
    let (rect, resp) = ui.allocate_exact_size(galley.size() + pad * 2.0, Sense::click());
    let resp = resp.on_hover_cursor(egui::CursorIcon::PointingHand);
    if ui.is_rect_visible(rect) {
        if resp.hovered() || just_copied {
            let fill = if just_copied {
                fg.linear_multiply(0.14)
            } else {
                ui.visuals().widgets.hovered.bg_fill
            };
            ui.painter().rect_filled(rect, 3.0, fill);
        }
        ui.painter().galley(rect.min + pad, galley, fg);
    }
    let clicked = resp.clicked();
    if clicked {
        ui.ctx().copy_text(copy_value.to_owned());
        ui.ctx().data_mut(|d| d.insert_temp(id, now + 1.2));
    }
    let _ = resp.on_hover_text(hover_tip);
    clicked
}

/// Renders `visible_text` and pops `popup_text` directly above it on hover (or tap on touch).
pub fn hover_easter_label(
    ui: &mut Ui,
    id_salt: impl std::hash::Hash + std::fmt::Debug,
    visible_text: &str,
    popup_text: &str,
    color: Color32,
) {
    let id = ui.scope_id().with(id_salt);
    let mut tapped = ui.ctx().data(|d| d.get_temp::<bool>(id).unwrap_or(false));
    let resp = ui
        .add(
            egui::Label::new(egui::RichText::new(visible_text).strong().color(color))
                .sense(Sense::click()),
        )
        .on_hover_cursor(egui::CursorIcon::Help);
    if resp.clicked() {
        tapped = !tapped;
        ui.ctx().data_mut(|d| d.insert_temp(id, tapped));
    } else if !resp.hovered() && ui.input(|i| i.pointer.any_pressed()) {
        tapped = false;
        ui.ctx().data_mut(|d| d.insert_temp(id, false));
    }

    if ui.is_rect_visible(resp.rect) {
        let p = ui.painter();
        let y = resp.rect.bottom() - 1.0;
        let line_color = ui.visuals().weak_text_color().linear_multiply(0.7);
        let mut x = resp.rect.left();
        while x < resp.rect.right() {
            let x2 = (x + 2.5).min(resp.rect.right());
            p.line_segment([pos2(x, y), pos2(x2, y)], Stroke::new(1.0, line_color));
            x += 5.0;
        }
    }

    if resp.hovered() || tapped {
        let bounds = ui.input(|i| i.viewport_rect());
        let x = resp.rect.center().x.clamp(
            bounds.left() + 34.0,
            (bounds.right() - 34.0).max(bounds.left() + 34.0),
        );
        let y = (resp.rect.top() - 5.0).max(bounds.top() + 26.0);
        egui::Area::new(id.with("pop"))
            .order(egui::Order::Tooltip)
            .pivot(egui::Align2::CENTER_BOTTOM)
            .fixed_pos(pos2(x, y))
            .interactable(false)
            .show(ui.ctx(), |ui| {
                egui::Frame::popup(ui.style())
                    .corner_radius(5.0)
                    .inner_margin(egui::Margin::symmetric(8, 3))
                    .show(ui, |ui| {
                        ui.label(
                            egui::RichText::new(popup_text)
                                .strong()
                                .color(Color32::from_rgb(56, 189, 248)),
                        );
                    });
            });
    }
}

pub fn p99_sparkline(ui: &mut Ui, samples: &VecDeque<Option<u32>>, height: f32) {
    let desired = vec2(ui.available_width().max(120.0), height);
    let (rect, response) = ui.allocate_exact_size(desired, Sense::hover());
    if !ui.is_rect_visible(rect) {
        return;
    }

    let visuals = ui.visuals();
    let painter = ui.painter();

    painter.rect(
        rect,
        visuals.widgets.noninteractive.corner_radius,
        visuals.extreme_bg_color,
        visuals.widgets.noninteractive.bg_stroke,
        egui::StrokeKind::Inside,
    );

    let pad = 8.0;
    let inner = rect.shrink(pad);
    if inner.width() <= 4.0 || inner.height() <= 4.0 {
        return;
    }

    let max_val = samples
        .iter()
        .flatten()
        .copied()
        .max()
        .unwrap_or(50)
        .max(40) as f32;

    let grid_stroke = Stroke::new(
        1.0,
        visuals
            .widgets
            .noninteractive
            .bg_stroke
            .color
            .linear_multiply(0.5),
    );
    for frac in [0.0_f32, 0.5, 1.0] {
        let y = egui::lerp(inner.bottom()..=inner.top(), frac);
        painter.line_segment([pos2(inner.left(), y), pos2(inner.right(), y)], grid_stroke);
    }

    if samples.is_empty() || samples.iter().all(Option::is_none) {
        painter.text(
            inner.center(),
            egui::Align2::CENTER_CENTER,
            "暂无延迟采样",
            egui::FontId::proportional(12.0),
            visuals.weak_text_color(),
        );
        return;
    }

    let line_color = visuals.selection.stroke.color;
    let n = samples.len().max(2);
    let mut segment: Vec<Pos2> = Vec::new();
    let mut last_valid: Option<(Pos2, u32)> = None;

    for (i, sample) in samples.iter().enumerate() {
        let x = egui::lerp(inner.left()..=inner.right(), i as f32 / (n - 1) as f32);
        if let Some(ms) = sample {
            let norm = (*ms as f32 / max_val).clamp(0.0, 1.0);
            let y = egui::lerp(inner.bottom()..=inner.top(), norm);
            let p = pos2(x, y);
            segment.push(p);
            last_valid = Some((p, *ms));
        } else if segment.len() >= 2 {
            painter.add(egui::Shape::line(
                std::mem::take(&mut segment),
                Stroke::new(2.0, line_color),
            ));
        } else {
            segment.clear();
        }
    }
    if segment.len() >= 2 {
        painter.add(egui::Shape::line(segment, Stroke::new(2.0, line_color)));
    }
    if let Some((pt, ms)) = last_valid {
        painter.circle_filled(pt, 3.5, line_color);
        painter.text(
            pos2(inner.right() - 2.0, inner.top() + 2.0),
            egui::Align2::RIGHT_TOP,
            format!("当前 {ms} ms / 峰值 {} ms", max_val as u32),
            egui::FontId::monospace(11.0),
            visuals.weak_text_color(),
        );
    }

    let _ = response.on_hover_text("最近 60 次 P99 延迟采样（断线区间留白）");
}

pub fn path_bar(ui: &mut Ui, label: &str, count: usize, total: usize, color: Color32) {
    let frac = if total == 0 {
        0.0
    } else {
        count as f32 / total as f32
    };
    ui.horizontal(|ui| {
        status_dot(ui, color, 4.0);
        ui.add_sized([92.0, 18.0], egui::Label::new(label));
        let bar_w = (ui.available_width() - 56.0).max(40.0);
        let (rect, _) = ui.allocate_exact_size(vec2(bar_w, 12.0), Sense::hover());
        if ui.is_rect_visible(rect) {
            let visuals = ui.visuals();
            ui.painter()
                .rect_filled(rect, 3.0, visuals.extreme_bg_color);
            if frac > 0.0 {
                let fill_rect =
                    Rect::from_min_size(rect.min, vec2(rect.width() * frac, rect.height()));
                ui.painter().rect_filled(fill_rect, 3.0, color);
            }
        }
        ui.monospace(format!("{count:>4}"));
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn throttled_spinner_schedules_delayed_repaint() {
        let ctx = egui::Context::default();
        let rect = Rect::from_min_size(Pos2::ZERO, vec2(120.0, 40.0));
        // Settle egui's initial layout frames before checking the spinner's repaint delay.
        for t in [0.0, 0.5] {
            let mut out = ctx.run_ui(
                egui::RawInput {
                    screen_rect: Some(rect),
                    time: Some(t),
                    ..Default::default()
                },
                |ui| {
                    spinner(ui);
                },
            );
            out.textures_delta.clear();
        }
        let mut out = ctx.run_ui(
            egui::RawInput {
                screen_rect: Some(rect),
                time: Some(1.0),
                ..Default::default()
            },
            |ui| {
                spinner(ui);
            },
        );
        out.textures_delta.clear();
        let delay = out
            .viewport_output
            .get(&egui::ViewportId::ROOT)
            .expect("root viewport output")
            .repaint_delay;
        assert!(delay > std::time::Duration::ZERO, "delay was {delay:?}");
        assert!(
            delay <= std::time::Duration::from_millis(150),
            "delay was {delay:?}"
        );
    }
}

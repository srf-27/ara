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

    if samples.is_empty() {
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

//! Ara vector emblem rendered with `egui::Painter`.

use egui::{Color32, Rect, Response, Sense, Stroke, Ui, Vec2, pos2};

pub fn paint_emblem(ui: &mut Ui, size: f32) -> Response {
    let (rect, resp) = ui.allocate_exact_size(Vec2::splat(size), Sense::hover());
    if ui.is_rect_visible(rect) {
        paint_emblem_in_rect(ui, rect);
    }
    resp
}

fn paint_emblem_in_rect(ui: &Ui, rect: Rect) {
    let p = ui.painter();
    let s = rect.width() / 64.0;
    let pt = |x: f32, y: f32| pos2(rect.left() + x * s, rect.top() + y * s);
    let bg = Color32::from_rgb(20, 36, 58);
    let border = Color32::from_rgba_unmultiplied(56, 189, 248, 120);
    let cyan = Color32::from_rgb(56, 189, 248);
    let emerald = Color32::from_rgb(52, 211, 153);
    p.rect(
        Rect::from_min_max(pt(4.0, 4.0), pt(60.0, 60.0)),
        14.0 * s,
        bg,
        Stroke::new((2.0 * s).max(1.0), border),
        egui::StrokeKind::Inside,
    );
    let (apex, left, right) = (pt(32.0, 16.0), pt(18.0, 46.0), pt(46.0, 46.0));
    p.line_segment([left, apex], Stroke::new((4.2 * s).max(1.4), cyan));
    p.line_segment([apex, right], Stroke::new((4.2 * s).max(1.4), emerald));
    p.line_segment(
        [pt(23.5, 36.5), pt(40.5, 36.5)],
        Stroke::new((3.0 * s).max(1.2), cyan),
    );
    p.circle_filled(apex, (4.8 * s).max(1.8), emerald);
    p.circle_filled(left, (4.5 * s).max(1.7), cyan);
    p.circle_filled(right, (4.5 * s).max(1.7), cyan);
    p.circle_filled(
        pt(32.0, 36.5),
        (3.1 * s).max(1.3),
        Color32::from_rgb(248, 250, 252),
    );
}

//! Ara vector emblem and wordmark rendered with `egui::Painter`.

use egui::{Color32, Pos2, Rect, Response, Sense, Shape, Stroke, Ui, Vec2, pos2, vec2};

pub fn paint_emblem(ui: &mut Ui, size: f32) -> Response {
    let (rect, resp) = ui.allocate_exact_size(Vec2::splat(size), Sense::hover());
    if ui.is_rect_visible(rect) {
        paint_emblem_in_rect(ui, rect);
    }
    resp
}

pub fn paint_wordmark(ui: &mut Ui, width: f32) -> Response {
    let height = width * (52.0 / 168.0);
    let (rect, resp) = ui.allocate_exact_size(vec2(width, height), Sense::hover());
    if !ui.is_rect_visible(rect) {
        return resp;
    }
    let s = width / 168.0;
    let pt = |x: f32, y: f32| pos2(rect.left() + x * s, rect.top() + y * s);
    paint_emblem_in_rect(ui, Rect::from_min_max(pt(8.0, 6.0), pt(48.0, 46.0)));

    let ink = if ui.visuals().dark_mode {
        Color32::from_rgb(242, 245, 250)
    } else {
        Color32::from_rgb(18, 24, 34)
    };
    let cyan = Color32::from_rgb(56, 189, 248);
    let emerald = Color32::from_rgb(52, 211, 153);
    let p = ui.painter();

    p.add(Shape::convex_polygon(
        vec![
            pt(62.0, 40.0),
            pt(75.0, 11.5),
            pt(80.8, 11.5),
            pt(68.0, 40.0),
        ],
        ink,
        Stroke::NONE,
    ));
    p.add(Shape::convex_polygon(
        vec![
            pt(75.2, 11.5),
            pt(81.0, 11.5),
            pt(94.0, 40.0),
            pt(88.0, 40.0),
        ],
        ink,
        Stroke::NONE,
    ));
    let bar_w = (3.6 * s).max(1.5);
    p.line_segment([pt(71.5, 31.2), pt(78.2, 31.2)], Stroke::new(bar_w, cyan));
    p.line_segment(
        [pt(78.2, 31.2), pt(84.5, 31.2)],
        Stroke::new(bar_w, emerald),
    );
    p.circle_filled(
        pt(78.0, 31.2),
        (2.2 * s).max(1.2),
        Color32::from_rgb(248, 250, 252),
    );

    p.rect_filled(
        Rect::from_min_max(pt(101.2, 20.6), pt(106.4, 40.0)),
        2.2 * s,
        ink,
    );
    p.add(Shape::line(
        cubic(
            pt(103.8, 28.5),
            pt(105.0, 22.0),
            pt(109.8, 20.6),
            pt(115.8, 22.0),
            10,
        ),
        Stroke::new((4.8 * s).max(1.8), ink),
    ));
    let mut a_top = cubic(
        pt(122.8, 24.6),
        pt(126.4, 20.0),
        pt(136.0, 20.0),
        pt(139.0, 25.4),
        10,
    );
    a_top.extend([pt(139.2, 28.6), pt(139.2, 38.4), pt(141.4, 39.6)]);
    p.add(Shape::line(a_top, Stroke::new((4.6 * s).max(1.7), ink)));
    let mut a_bowl = vec![pt(139.0, 29.4), pt(130.6, 29.4)];
    a_bowl.extend(cubic(
        pt(130.6, 29.4),
        pt(122.6, 29.6),
        pt(120.8, 34.8),
        pt(124.2, 38.4),
        8,
    ));
    a_bowl.extend(cubic(
        pt(124.2, 38.4),
        pt(127.4, 40.6),
        pt(135.4, 40.0),
        pt(139.0, 35.4),
        8,
    ));
    p.add(Shape::line(a_bowl, Stroke::new((4.3 * s).max(1.6), ink)));
    resp
}

fn cubic(p0: Pos2, p1: Pos2, p2: Pos2, p3: Pos2, steps: usize) -> Vec<Pos2> {
    (0..=steps)
        .map(|i| {
            let t = i as f32 / steps as f32;
            let u = 1.0 - t;
            let (uu, tt) = (u * u, t * t);
            let (uuu, ttt) = (uu * u, tt * t);
            pos2(
                uuu * p0.x + 3.0 * uu * t * p1.x + 3.0 * u * tt * p2.x + ttt * p3.x,
                uuu * p0.y + 3.0 * uu * t * p1.y + 3.0 * u * tt * p2.y + ttt * p3.y,
            )
        })
        .collect()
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

//! Exclusive vector Ara emblem, stylized geometric wordmark,
//! and rasterized square taskbar/window/tray icon (`IconData`).

use egui::{Color32, Pos2, Rect, Response, Sense, Shape, Stroke, Ui, Vec2, pos2, vec2};

/// Draw the standalone square Ara emblem at arbitrary logical size (used in About window).
pub fn paint_ara_logo(ui: &mut Ui, size: f32) -> Response {
    let (rect, response) = ui.allocate_exact_size(Vec2::splat(size), Sense::hover());
    if ui.is_rect_visible(rect) {
        paint_emblem_in_rect(ui, rect);
    }
    response
}

/// Draw the unified horizontal vector wordmark (emblem + stylized geometric "Ara" lettering).
pub fn paint_ara_wordmark(ui: &mut Ui, width: f32) -> Response {
    let height = width * (52.0 / 168.0);
    let (rect, response) = ui.allocate_exact_size(vec2(width, height), Sense::hover());
    if !ui.is_rect_visible(rect) {
        return response;
    }

    let s = width / 168.0;
    let pt = |x: f32, y: f32| -> Pos2 { pos2(rect.left() + x * s, rect.top() + y * s) };

    let emblem_rect = Rect::from_min_max(pt(8.0, 6.0), pt(48.0, 46.0));
    paint_emblem_in_rect(ui, emblem_rect);

    let ink = if ui.visuals().dark_mode {
        Color32::from_rgb(242, 245, 250)
    } else {
        Color32::from_rgb(18, 24, 34)
    };
    let cyan = Color32::from_rgb(56, 189, 248);
    let emerald = Color32::from_rgb(52, 211, 153);
    let p = ui.painter();

    let left_leg = vec![
        pt(62.0, 40.0),
        pt(75.0, 11.5),
        pt(80.8, 11.5),
        pt(68.0, 40.0),
    ];
    let right_leg = vec![
        pt(75.2, 11.5),
        pt(81.0, 11.5),
        pt(94.0, 40.0),
        pt(88.0, 40.0),
    ];
    p.add(Shape::convex_polygon(left_leg, ink, Stroke::NONE));
    p.add(Shape::convex_polygon(right_leg, ink, Stroke::NONE));

    let bar_w = (3.6 * s).max(1.6);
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

    let r_stem = Rect::from_min_max(pt(101.2, 20.6), pt(106.4, 40.0));
    p.rect_filled(r_stem, 2.2 * s, ink);
    let r_shoulder = sample_cubic(
        pt(103.8, 28.5),
        pt(105.0, 22.0),
        pt(109.8, 20.6),
        pt(115.8, 22.0),
        10,
    );
    p.add(Shape::line(
        r_shoulder,
        Stroke::new((4.8 * s).max(1.9), ink),
    ));

    let a_sw = (4.6 * s).max(1.8);
    let mut a_top = sample_cubic(
        pt(122.8, 24.6),
        pt(126.4, 20.0),
        pt(136.0, 20.0),
        pt(139.0, 25.4),
        12,
    );
    a_top.push(pt(139.2, 28.6));
    a_top.push(pt(139.2, 38.4));
    a_top.push(pt(141.4, 39.6));
    p.add(Shape::line(a_top, Stroke::new(a_sw, ink)));

    let mut a_bowl = vec![pt(139.0, 29.4), pt(130.6, 29.4)];
    a_bowl.extend(sample_cubic(
        pt(130.6, 29.4),
        pt(122.6, 29.6),
        pt(120.8, 34.8),
        pt(124.2, 38.4),
        10,
    ));
    a_bowl.extend(sample_cubic(
        pt(124.2, 38.4),
        pt(127.4, 40.6),
        pt(135.4, 40.0),
        pt(139.0, 35.4),
        10,
    ));
    p.add(Shape::line(a_bowl, Stroke::new((4.3 * s).max(1.7), ink)));

    response
}

fn sample_cubic(p0: Pos2, p1: Pos2, p2: Pos2, p3: Pos2, steps: usize) -> Vec<Pos2> {
    (0..=steps)
        .map(|i| {
            let t = i as f32 / steps as f32;
            let u = 1.0 - t;
            let tt = t * t;
            let uu = u * u;
            let uuu = uu * u;
            let ttt = tt * t;
            let x = uuu * p0.x + 3.0 * uu * t * p1.x + 3.0 * u * tt * p2.x + ttt * p3.x;
            let y = uuu * p0.y + 3.0 * uu * t * p1.y + 3.0 * u * tt * p2.y + ttt * p3.y;
            pos2(x, y)
        })
        .collect()
}

fn paint_emblem_in_rect(ui: &Ui, rect: Rect) {
    let p = ui.painter();
    let dark = ui.visuals().dark_mode;
    let s = rect.width() / 64.0;
    let pt = |x: f32, y: f32| -> Pos2 { pos2(rect.left() + x * s, rect.top() + y * s) };

    let bg = if dark {
        Color32::from_rgb(20, 36, 58)
    } else {
        Color32::from_rgb(24, 46, 76)
    };
    let border = Color32::from_rgba_unmultiplied(56, 189, 248, 120);
    let cyan = Color32::from_rgb(56, 189, 248);
    let emerald = Color32::from_rgb(52, 211, 153);
    let white = Color32::from_rgb(248, 250, 252);

    let box_rect = Rect::from_min_max(pt(4.0, 4.0), pt(60.0, 60.0));
    p.rect(
        box_rect,
        14.0 * s,
        bg,
        Stroke::new((2.0 * s).max(1.0), border),
        egui::StrokeKind::Inside,
    );

    let apex = pt(32.0, 16.0);
    let left = pt(18.0, 46.0);
    let right = pt(46.0, 46.0);
    let mid_l = pt(23.5, 36.5);
    let mid_r = pt(40.5, 36.5);
    let center = pt(32.0, 36.5);

    p.line_segment([left, apex], Stroke::new((4.2 * s).max(1.4), cyan));
    p.line_segment([apex, right], Stroke::new((4.2 * s).max(1.4), emerald));
    p.line_segment([mid_l, mid_r], Stroke::new((3.0 * s).max(1.2), cyan));

    p.circle_filled(apex, (4.8 * s).max(1.8), emerald);
    p.circle_filled(left, (4.5 * s).max(1.7), cyan);
    p.circle_filled(right, (4.5 * s).max(1.7), cyan);
    p.circle_filled(center, (3.1 * s).max(1.3), white);
}

/// Rasterize the exclusive square Ara vector emblem into a 64×64 RGBA `IconData`.
pub fn build_window_icon() -> egui::IconData {
    const N: usize = 64;
    let mut rgba = vec![0u8; N * N * 4];

    for y in 0..N {
        for x in 0..N {
            let fx = x as f32 + 0.5;
            let fy = y as f32 + 0.5;

            let dx = (fx - 32.0).abs() - (28.0 - 14.0);
            let dy = (fy - 32.0).abs() - (28.0 - 14.0);
            let dist_box =
                (dx.max(0.0).powi(2) + dy.max(0.0).powi(2)).sqrt() + dx.max(dy).min(0.0) - 14.0;
            if dist_box > 0.6 {
                continue;
            }

            let alpha_bg = ((0.6 - dist_box) / 1.2).clamp(0.0, 1.0);
            let mut r = 20.0_f32;
            let mut g = 36.0_f32;
            let mut b = 58.0_f32;

            if dist_box > -1.8 {
                let t = ((dist_box + 1.8) / 1.8).clamp(0.0, 1.0) * 0.48;
                r = r * (1.0 - t) + 56.0 * t;
                g = g * (1.0 - t) + 189.0 * t;
                b = b * (1.0 - t) + 248.0 * t;
            }

            let blend =
                |r: &mut f32, g: &mut f32, b: &mut f32, d: f32, cr: f32, cg: f32, cb: f32| {
                    let a = (0.7 - d).clamp(0.0, 1.0);
                    if a > 0.0 {
                        *r = *r * (1.0 - a) + cr * a;
                        *g = *g * (1.0 - a) + cg * a;
                        *b = *b * (1.0 - a) + cb * a;
                    }
                };

            let d_left = dist_seg(fx, fy, 18.0, 46.0, 32.0, 16.0) - 2.1;
            let d_right = dist_seg(fx, fy, 32.0, 16.0, 46.0, 46.0) - 2.1;
            let d_cross = dist_seg(fx, fy, 23.5, 36.5, 40.5, 36.5) - 1.5;

            blend(&mut r, &mut g, &mut b, d_cross, 56.0, 189.0, 248.0);
            blend(&mut r, &mut g, &mut b, d_left, 56.0, 189.0, 248.0);
            blend(&mut r, &mut g, &mut b, d_right, 52.0, 211.0, 153.0);

            let d_apex = ((fx - 32.0).powi(2) + (fy - 16.0).powi(2)).sqrt() - 4.8;
            let d_bl = ((fx - 18.0).powi(2) + (fy - 46.0).powi(2)).sqrt() - 4.5;
            let d_br = ((fx - 46.0).powi(2) + (fy - 46.0).powi(2)).sqrt() - 4.5;
            let d_mid = ((fx - 32.0).powi(2) + (fy - 36.5).powi(2)).sqrt() - 3.1;

            blend(&mut r, &mut g, &mut b, d_bl, 56.0, 189.0, 248.0);
            blend(&mut r, &mut g, &mut b, d_br, 56.0, 189.0, 248.0);
            blend(&mut r, &mut g, &mut b, d_apex, 52.0, 211.0, 153.0);
            blend(&mut r, &mut g, &mut b, d_mid, 248.0, 250.0, 252.0);

            let idx = (y * N + x) * 4;
            rgba[idx] = r.round() as u8;
            rgba[idx + 1] = g.round() as u8;
            rgba[idx + 2] = b.round() as u8;
            rgba[idx + 3] = (alpha_bg * 255.0).round() as u8;
        }
    }

    egui::IconData {
        rgba,
        width: N as u32,
        height: N as u32,
    }
}

fn dist_seg(px: f32, py: f32, ax: f32, ay: f32, bx: f32, by: f32) -> f32 {
    let abx = bx - ax;
    let aby = by - ay;
    let apx = px - ax;
    let apy = py - ay;
    let denom = abx * abx + aby * aby;
    let t = if denom > 0.0 {
        ((apx * abx + apy * aby) / denom).clamp(0.0, 1.0)
    } else {
        0.0
    };
    let cx = ax + t * abx;
    let cy = ay + t * aby;
    ((px - cx).powi(2) + (py - cy).powi(2)).sqrt()
}

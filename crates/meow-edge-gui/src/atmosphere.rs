//! Theme-driven ambient light, constellation artwork and trend sparkline for
//! the native panel.
//!
//! Everything here is vector or radial-gradient paint resolved from the active
//! theme: no bitmap assets, no extra render loop, and no hardcoded colours.
//! The glow follows the same hue-150 accent ramp as `brand::tile`, so the
//! visual language stays coherent across light and dark modes.

use fenestra::prelude::*;
use kurbo::{BezPath, Circle, Shape};

use crate::brand;
use crate::design::{blend, secondary_ink};

/// Soft two-point ambient glow behind the entire window, painted as a pair of
/// absolute layers underneath the frosted chrome and content.
///
/// Kept deliberately faint: the goal is depth behind the glass bars, not a
/// colourful backdrop competing with the primary action.
pub fn ambient_backdrop<Msg: 'static>() -> Element<Msg> {
    col()
        .w_full()
        .h_full()
        .absolute()
        .children([
            div().w_full().h_full().themed(|t, s| {
                let glow = if t.mode == Mode::Dark { 0.22 } else { 0.13 };
                let tint = t.accents.step(8).with_alpha(glow);
                s.bg(radial_gradient(
                    (0.18, 0.12),
                    0.72,
                    [tint, t.accents.step(8).with_alpha(0.0)],
                ))
            }),
            div().w_full().h_full().themed(|t, s| {
                let glow = if t.mode == Mode::Dark { 0.16 } else { 0.11 };
                let tint = t.accents.step(6).with_alpha(glow);
                s.bg(radial_gradient(
                    (0.88, 0.88),
                    0.68,
                    [tint, t.accents.step(6).with_alpha(0.0)],
                ))
            }),
        ])
}

/// Design-grid size of the constellation artwork (matches the HTML comp).
const ART_W: f64 = 620.0;
const ART_H: f64 = 132.0;

/// The connecting lines and two orbital rings, drawn as one stroked path.
fn constellation_lines() -> BezPath {
    let mut p = BezPath::new();
    p.move_to((340.0, 96.0));
    p.line_to((418.0, 46.0));
    p.line_to((496.0, 82.0));
    p.line_to((566.0, 34.0));
    p.move_to((418.0, 46.0));
    p.line_to((452.0, 108.0));
    p.line_to((496.0, 82.0));
    p.move_to((340.0, 96.0));
    p.line_to((452.0, 108.0));
    p.extend(Circle::new((418.0, 46.0), 26.0).to_path(0.1));
    p.extend(Circle::new((496.0, 82.0), 38.0).to_path(0.1));
    p
}

/// The five node dots, drawn as one filled path at a higher opacity than the
/// lines so the topology reads clearly without becoming a diagram.
fn constellation_nodes() -> BezPath {
    let mut p = BezPath::new();
    for (x, y, r) in [
        (340.0, 96.0, 3.0),
        (418.0, 46.0, 4.2),
        (452.0, 108.0, 2.6),
        (496.0, 82.0, 3.6),
        (566.0, 34.0, 2.8),
    ] {
        p.extend(Circle::new((x, y), r).to_path(0.1));
    }
    p
}

/// The join screen's hero card: brand tile and one-line headline on the left,
/// a quiet constellation on the right, and a soft local glow tying them together.
pub fn hero_art<Msg: 'static>(title: &str, subtitle: &str) -> Element<Msg> {
    col()
        .w_full()
        .h(132.0)
        .rounded(12.0)
        .overflow_hidden()
        .themed(|t, s| {
            s.bg(blend(t.accent, t.surface_raised, if t.mode == Mode::Dark { 0.06 } else { 0.035 }))
                .border(1.0, t.border_subtle)
        })
        .children([
            div().w_full().h_full().absolute().themed(|t, s| {
                let glow = if t.mode == Mode::Dark { 0.18 } else { 0.12 };
                s.bg(radial_gradient(
                    (0.78, 0.20),
                    0.62,
                    [t.accents.step(8).with_alpha(glow), t.accents.step(8).with_alpha(0.0)],
                ))
            }),
            div()
                .w(ART_W as f32)
                .h(ART_H as f32)
                .absolute()
                .top(0.0)
                .right(0.0)
                .children([
                    path(constellation_lines(), (ART_W, ART_H), Some(1.0))
                        .absolute()
                        .top(0.0)
                        .left(0.0)
                        .w_full()
                        .h_full()
                        .themed(|t, s| s.color(t.text.with_alpha(0.16))),
                    path(constellation_nodes(), (ART_W, ART_H), None)
                        .absolute()
                        .top(0.0)
                        .left(0.0)
                        .w_full()
                        .h_full()
                        .themed(|t, s| s.color(t.accent.with_alpha(0.55))),
                ]),
            row()
                .h_full()
                .items_center()
                .gap(SP4)
                .px(SP5)
                .children([
                    brand::tile::<Msg>(44.0),
                    col().gap(SP1).children([
                        text(title.to_owned()).size(TextSize::Lg).weight(Weight::Semibold),
                        text(subtitle.to_owned())
                            .size(TextSize::Sm)
                            .weight(Weight::Medium)
                            .themed(|t, s| s.color(secondary_ink(t))),
                    ]),
                ]),
        ])
}

/// Catmull-Rom to cubic Bezier smoothing for the seven daily points.
fn trend_curve(points: &[(f64, f64)]) -> BezPath {
    let mut p = BezPath::new();
    p.move_to(points[0]);
    for i in 0..points.len() - 1 {
        let p0 = points[i.saturating_sub(1)];
        let p1 = points[i];
        let p2 = points[i + 1];
        let p3 = points.get(i + 2).copied().unwrap_or(p2);
        let c1 = (p1.0 + (p2.0 - p0.0) / 6.0, p1.1 + (p2.1 - p0.1) / 6.0);
        let c2 = (p2.0 - (p3.0 - p1.0) / 6.0, p2.1 - (p3.1 - p1.1) / 6.0);
        p.curve_to(c1, c2, p2);
    }
    p
}

fn trend_points(series: &[i64; 7], size: (f64, f64)) -> Vec<(f64, f64)> {
    let (w, h) = size;
    let max = series.iter().copied().max().unwrap_or(0).max(1) as f64;
    let top = 3.0;
    let bottom = h - 6.0;
    series
        .iter()
        .enumerate()
        .map(|(i, &v)| {
            let x = 3.0 + (i as f64 / 6.0) * (w - 6.0);
            let y = bottom - (v.max(0) as f64 / max) * (bottom - top);
            (x, y)
        })
        .collect()
}

/// The main screen's 7-day contribution sparkline: a smooth accent curve, a
/// soft tinted area beneath it and a dot on today's point. All three layers
/// are theme-driven vectors; the input is real daily settlement data only.
pub fn trend_sparkline<Msg: 'static>(series: &[i64; 7], size: (f64, f64)) -> Element<Msg> {
    let (w, h) = size;
    let points = trend_points(series, size);
    let curve = trend_curve(&points);
    let mut area = curve.clone();
    area.line_to((points[6].0, h));
    area.line_to((points[0].0, h));
    area.close_path();
    let mut dot = BezPath::new();
    dot.extend(Circle::new(points[6], 3.0).to_path(0.1));

    col()
        .w(w as f32)
        .h(h as f32)
        .children([
            path(area, size, None)
                .absolute()
                .top(0.0)
                .left(0.0)
                .w_full()
                .h_full()
                .themed(|t, s| {
                    s.color(t.accent.with_alpha(if t.mode == Mode::Dark { 0.14 } else { 0.11 }))
                }),
            path(curve, size, Some(1.8))
                .absolute()
                .top(0.0)
                .left(0.0)
                .w_full()
                .h_full()
                .themed(|t, s| s.color(t.accent)),
            path(dot, size, None)
                .absolute()
                .top(0.0)
                .left(0.0)
                .w_full()
                .h_full()
                .themed(|t, s| s.color(t.accent)),
        ])
}

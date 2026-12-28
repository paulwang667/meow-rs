//! One product identity for the control panel: the connected-nodes mark, its
//! accent-gradient tile, the top-bar lockup and the native window icon.
//!
//! Colours come from the same accent ramp the rest of the UI uses (brand
//! hue 150), so the mark never drifts from the theme when the palette is
//! refined. Every caller goes through this module instead of assembling its
//! own mono-line glyph plus text.

use fenestra::prelude::*;

use crate::icons;

/// Product name shown in the top-bar lockup and the window title.
pub const NAME: &str = "MewEdge";
/// Short descriptor that completes the lockup.
pub const TAGLINE: &str = "闲置网络贡献";
/// Brand accent hue; matches the default accent of [`crate::design::refined_theme`].
pub const BRAND_HUE: f32 = 150.0;
/// Edge of the mark tile in the top-bar lockup.
pub const TILE_EDGE: f32 = 28.0;

/// The connected-nodes mark on a rounded accent-gradient tile. This is the
/// one gradient in the interface, deliberately small so it reads as a brand
/// accent rather than decoration.
pub fn tile<Msg>(edge: f32) -> Element<Msg> {
    let mark = (edge * 16.0 / TILE_EDGE).clamp(12.0, 24.0);
    let glyph = icons::share_2::<Msg>()
        .w(mark)
        .h(mark)
        .themed(|t, s| s.color(t.on_accent));
    row()
        .w(edge)
        .h(edge)
        .items_center()
        .justify_center()
        .shrink0()
        .themed(move |t, s| {
            s.bg(linear_gradient(
                135.0,
                [t.accents.step(8), t.accents.step(10)],
            ))
            .rounded(t.radius.sm)
            .highlight_top(t.on_accent.with_alpha(0.22))
            .shadow(ShadowToken::Xs)
        })
        .children([glyph])
}

/// The top-bar brand lockup: mark tile, semibold product name, a hairline
/// divider and the quiet descriptor.
pub fn lockup<Msg>() -> Element<Msg> {
    row().id("brand-lockup").items_center().gap(SP2).children([
        tile::<Msg>(TILE_EDGE).id("brand-mark"),
        row().items_center().gap(SP2).children([
            text(NAME).size(TextSize::Sm).weight(Weight::Semibold),
            div().w(1.0).h(12.0).shrink0().themed(|t, s| s.bg(t.border)),
            text(TAGLINE)
                .size(TextSize::Sm)
                .weight(Weight::Medium)
                .themed(|t, s| s.color(crate::design::secondary_ink(t))),
        ]),
    ])
}

fn rgb(color: Color) -> [f32; 3] {
    let c = color.to_rgba8();
    [
        f32::from(c.r) / 255.0,
        f32::from(c.g) / 255.0,
        f32::from(c.b) / 255.0,
    ]
}

/// The native window / taskbar icon as straight-alpha RGBA8 at `edge` px.
///
/// Drawn from the same tile recipe as [`tile`] in a 64px design grid and
/// supersampled 4x4, so the rounded silhouette and stroked nodes stay smooth
/// at any requested size without bundling a PNG.
pub fn app_icon(edge: u32) -> (u32, u32, Vec<u8>) {
    let n = edge.max(1);
    let theme = Theme::from_accent(BRAND_HUE, Mode::Light);
    let from = rgb(theme.accents.step(8));
    let to = rgb(theme.accents.step(10));
    let ink = rgb(theme.on_accent);

    // Design-grid geometry (64px): a 15px-radius tile and the share-2 node
    // motif scaled up so the mark stays legible down to 16px.
    let centre = 32.0_f32;
    let half_inner = 32.0 - 15.0;
    let nodes = [
        (43.0_f32, 19.0_f32),
        (21.0_f32, 32.0_f32),
        (43.0_f32, 45.0_f32),
    ];
    let node_r = 5.8_f32;
    let link_r = 2.3_f32;
    let subsamples = 4_u32;
    let total = (subsamples * subsamples) as f32;
    let mut rgba = vec![0_u8; (n as usize) * (n as usize) * 4];

    for py in 0..n {
        for px in 0..n {
            let mut covered = 0.0_f32;
            let mut sum = [0.0_f32; 3];
            for sy in 0..subsamples {
                for sx in 0..subsamples {
                    let x = (px as f32 + (sx as f32 + 0.5) / subsamples as f32) / n as f32 * 64.0;
                    let y = (py as f32 + (sy as f32 + 0.5) / subsamples as f32) / n as f32 * 64.0;
                    // Rounded-square tile: distance to the rounded corner region.
                    let dx = ((x - centre).abs() - half_inner).max(0.0);
                    let dy = ((y - centre).abs() - half_inner).max(0.0);
                    if dx * dx + dy * dy > 15.0 * 15.0 {
                        continue;
                    }
                    let in_glyph = nodes
                        .iter()
                        .any(|&(nx, ny)| (x - nx).powi(2) + (y - ny).powi(2) <= node_r * node_r)
                        || segment_distance(x, y, nodes[1], nodes[0]) <= link_r
                        || segment_distance(x, y, nodes[1], nodes[2]) <= link_r;
                    let colour = if in_glyph {
                        ink
                    } else {
                        // Diagonal ramp from the lighter to the deeper accent.
                        let t = ((x + y) / 128.0).clamp(0.0, 1.0);
                        [
                            from[0] + (to[0] - from[0]) * t,
                            from[1] + (to[1] - from[1]) * t,
                            from[2] + (to[2] - from[2]) * t,
                        ]
                    };
                    covered += 1.0;
                    for (slot, channel) in sum.iter_mut().zip(colour) {
                        *slot += channel;
                    }
                }
            }
            if covered > 0.0 {
                let idx = ((py as usize) * (n as usize) + (px as usize)) * 4;
                rgba[idx] = ((sum[0] / covered) * 255.0).round() as u8;
                rgba[idx + 1] = ((sum[1] / covered) * 255.0).round() as u8;
                rgba[idx + 2] = ((sum[2] / covered) * 255.0).round() as u8;
                rgba[idx + 3] = ((covered / total) * 255.0).round() as u8;
            }
        }
    }
    (n, n, rgba)
}

/// Monochrome connected-nodes glyph for the system tray at `edge` px.
///
/// macOS treats it as a template image: only the alpha channel is read, so
/// the mark is black on transparent and the system tints it for the menu bar
/// (dark bar → white glyph, light bar → black). The node motif is larger than
/// the window tile's so it stays legible at menu-bar sizes.
pub fn tray_glyph(edge: u32) -> (u32, u32, Vec<u8>) {
    let n = edge.max(1);
    let nodes = [
        (47.0_f32, 17.0_f32),
        (17.0_f32, 32.0_f32),
        (47.0_f32, 47.0_f32),
    ];
    let node_r = 7.4_f32;
    let link_r = 3.2_f32;
    let subsamples = 4_u32;
    let total = (subsamples * subsamples) as f32;
    let mut rgba = vec![0_u8; (n as usize) * (n as usize) * 4];
    for py in 0..n {
        for px in 0..n {
            let mut covered = 0.0_f32;
            for sy in 0..subsamples {
                for sx in 0..subsamples {
                    let x = (px as f32 + (sx as f32 + 0.5) / subsamples as f32) / n as f32 * 64.0;
                    let y = (py as f32 + (sy as f32 + 0.5) / subsamples as f32) / n as f32 * 64.0;
                    let in_glyph = nodes
                        .iter()
                        .any(|&(nx, ny)| (x - nx).powi(2) + (y - ny).powi(2) <= node_r * node_r)
                        || segment_distance(x, y, nodes[1], nodes[0]) <= link_r
                        || segment_distance(x, y, nodes[1], nodes[2]) <= link_r;
                    if in_glyph {
                        covered += 1.0;
                    }
                }
            }
            if covered > 0.0 {
                let idx = ((py as usize) * (n as usize) + (px as usize)) * 4;
                rgba[idx + 3] = ((covered / total) * 255.0).round() as u8;
            }
        }
    }
    (n, n, rgba)
}

/// Standard macOS `.iconset` entries consumed by `iconutil -c icns`.
const MACOS_ICONSET: &[(&str, u32)] = &[
    ("icon_16x16.png", 16),
    ("icon_16x16@2x.png", 32),
    ("icon_32x32.png", 32),
    ("icon_32x32@2x.png", 64),
    ("icon_128x128.png", 128),
    ("icon_128x128@2x.png", 256),
    ("icon_256x256.png", 256),
    ("icon_256x256@2x.png", 512),
    ("icon_512x512.png", 512),
    ("icon_512x512@2x.png", 1024),
];

/// Full-bleed macOS app icon as straight-alpha RGBA8 at `edge` px.
///
/// Unlike [`app_icon`] (a rounded tile for the window/taskbar), macOS applies
/// its own squircle mask to app icons, so the background fills the entire
/// square and the white connected-nodes mark is enlarged to stay legible at
/// 16px in Finder, Dock and Launchpad.
pub fn macos_app_icon(edge: u32) -> (u32, u32, Vec<u8>) {
    let n = edge.max(1);
    let theme = Theme::from_accent(BRAND_HUE, Mode::Light);
    let from = rgb(theme.accents.step(8));
    let to = rgb(theme.accents.step(10));
    let ink = rgb(theme.on_accent);
    let nodes = [
        (47.0_f32, 17.0_f32),
        (17.0_f32, 32.0_f32),
        (47.0_f32, 47.0_f32),
    ];
    let node_r = 7.2_f32;
    let link_r = 3.0_f32;
    let subsamples = 4_u32;
    let total = (subsamples * subsamples) as f32;
    let mut rgba = vec![0_u8; (n as usize) * (n as usize) * 4];

    for py in 0..n {
        for px in 0..n {
            let mut sum = [0.0_f32; 3];
            for sy in 0..subsamples {
                for sx in 0..subsamples {
                    let x = (px as f32 + (sx as f32 + 0.5) / subsamples as f32) / n as f32 * 64.0;
                    let y = (py as f32 + (sy as f32 + 0.5) / subsamples as f32) / n as f32 * 64.0;
                    let in_glyph = nodes
                        .iter()
                        .any(|&(nx, ny)| (x - nx).powi(2) + (y - ny).powi(2) <= node_r * node_r)
                        || segment_distance(x, y, nodes[1], nodes[0]) <= link_r
                        || segment_distance(x, y, nodes[1], nodes[2]) <= link_r;
                    let colour = if in_glyph {
                        ink
                    } else {
                        let t = ((x + y) / 128.0).clamp(0.0, 1.0);
                        [
                            from[0] + (to[0] - from[0]) * t,
                            from[1] + (to[1] - from[1]) * t,
                            from[2] + (to[2] - from[2]) * t,
                        ]
                    };
                    for (slot, channel) in sum.iter_mut().zip(colour) {
                        *slot += channel;
                    }
                }
            }
            let idx = ((py as usize) * (n as usize) + (px as usize)) * 4;
            for (slot, channel) in rgba[idx..idx + 3].iter_mut().zip(sum) {
                *slot = ((channel / total) * 255.0).round() as u8;
            }
            rgba[idx + 3] = 255;
        }
    }
    (n, n, rgba)
}

/// Write one icon raster as a PNG (used by the macOS packaging pipeline).
pub fn write_icon_png(path: &std::path::Path, edge: u32) -> std::io::Result<()> {
    let (w, h, rgba) = macos_app_icon(edge);
    let file = std::fs::File::create(path)?;
    let mut encoder = png::Encoder::new(file, w, h);
    encoder.set_color(png::ColorType::Rgba);
    encoder.set_depth(png::BitDepth::Eight);
    let mut writer = encoder.write_header().map_err(std::io::Error::other)?;
    writer.write_image_data(&rgba).map_err(std::io::Error::other)
}

/// Export a complete `.iconset` directory for `iconutil -c icns`.
pub fn export_iconset(dir: &std::path::Path) -> std::io::Result<()> {
    std::fs::create_dir_all(dir)?;
    for &(name, edge) in MACOS_ICONSET {
        write_icon_png(&dir.join(name), edge)?;
    }
    Ok(())
}

fn segment_distance(x: f32, y: f32, a: (f32, f32), b: (f32, f32)) -> f32 {
    let (ax, ay) = a;
    let (bx, by) = b;
    let vx = bx - ax;
    let vy = by - ay;
    let t = (((x - ax) * vx + (y - ay) * vy) / (vx * vx + vy * vy)).clamp(0.0, 1.0);
    let cx = ax + vx * t;
    let cy = ay + vy * t;
    ((x - cx).powi(2) + (y - cy).powi(2)).sqrt()
}

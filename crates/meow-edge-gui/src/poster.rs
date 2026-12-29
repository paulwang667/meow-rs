//! Local, offline invitation poster generation.
//!
//! Encodes the public `/join/<code>` URL into a QR code and paints a branded
//! poster entirely in memory. No invite code is ever sent to a third-party
//! QR or image service.

use std::path::{Path, PathBuf};

use qrcode::{Color, QrCode};

/// Straight-alpha RGBA8 poster pixels.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PosterImage {
    pub width: u32,
    pub height: u32,
    pub pixels: Vec<u8>,
}

const WIDTH: u32 = 520;
const HEIGHT: u32 = 600;
const HEADER: u32 = 140;
const FOOTER: u32 = 40;
const QUIET_MODULES: u32 = 4;
const BG_GREEN: [u8; 4] = [10, 106, 64, 255];
const LIGHT_GREEN: [u8; 4] = [31, 178, 107, 255];
const WHITE: [u8; 4] = [255, 255, 255, 255];
const QR_DARK: [u8; 4] = [11, 92, 57, 255];

fn fill_rect(pixels: &mut [u8], x0: u32, y0: u32, x1: u32, y1: u32, rgba: [u8; 4]) {
    for y in y0..y1 {
        for x in x0..x1 {
            let i = ((y * WIDTH + x) * 4) as usize;
            pixels[i..i + 4].copy_from_slice(&rgba);
        }
    }
}

fn draw_disc(pixels: &mut [u8], cx: f32, cy: f32, radius: f32, rgba: [u8; 4]) {
    let x0 = (cx - radius).max(0.0) as u32;
    let x1 = (cx + radius + 1.0).min(WIDTH as f32) as u32;
    let y0 = (cy - radius).max(0.0) as u32;
    let y1 = (cy + radius + 1.0).min(HEIGHT as f32) as u32;
    for y in y0..y1 {
        for x in x0..x1 {
            if ((x as f32 + 0.5 - cx).powi(2) + (y as f32 + 0.5 - cy).powi(2)) <= radius * radius {
                let i = ((y * WIDTH + x) * 4) as usize;
                pixels[i..i + 4].copy_from_slice(&rgba);
            }
        }
    }
}

fn draw_segment(pixels: &mut [u8], ax: f32, ay: f32, bx: f32, by: f32, thickness: f32) {
    let steps = ((bx - ax).hypot(by - ay) * 2.0).ceil() as usize;
    for s in 0..=steps {
        let t = s as f32 / steps.max(1) as f32;
        draw_disc(
            pixels,
            ax + (bx - ax) * t,
            ay + (by - ay) * t,
            thickness / 2.0,
            WHITE,
        );
    }
}

/// Render the brand constellation header and a quiet-zone QR code.
pub fn invite_poster(url: &str) -> Result<PosterImage, String> {
    let qr = QrCode::new(url.as_bytes()).map_err(|e| format!("qrcode: {e}"))?;
    let colors = qr.to_colors();
    let modules = qr.width() as u32;
    let mut pixels = vec![0u8; (WIDTH * HEIGHT * 4) as usize];

    // Brand header gradient.
    for y in 0..HEADER {
        let t = y as f32 / HEADER as f32;
        let rgba = [
            (BG_GREEN[0] as f32 + (LIGHT_GREEN[0] - BG_GREEN[0]) as f32 * t) as u8,
            (BG_GREEN[1] as f32 + (LIGHT_GREEN[1] - BG_GREEN[1]) as f32 * t) as u8,
            (BG_GREEN[2] as f32 + (LIGHT_GREEN[2] - BG_GREEN[2]) as f32 * t) as u8,
            255,
        ];
        fill_rect(&mut pixels, 0, y, WIDTH, y + 1, rgba);
    }
    fill_rect(&mut pixels, 0, HEIGHT - FOOTER, WIDTH, HEIGHT, BG_GREEN);
    fill_rect(&mut pixels, 0, HEADER, WIDTH, HEIGHT - FOOTER, WHITE);

    // Three-node constellation mark, centered in the header.
    let p1 = (WIDTH as f32 / 2.0 - 64.0, 74.0);
    let p2 = (WIDTH as f32 / 2.0 + 64.0, 42.0);
    let p3 = (WIDTH as f32 / 2.0 + 64.0, 106.0);
    draw_segment(&mut pixels, p1.0, p1.1, p2.0, p2.1, 9.0);
    draw_segment(&mut pixels, p1.0, p1.1, p3.0, p3.1, 9.0);
    for (x, y) in [p1, p2, p3] {
        draw_disc(&mut pixels, x, y, 13.0, WHITE);
    }

    // Centered, square QR with quiet zone.
    let total_modules = modules + QUIET_MODULES * 2;
    let area = (HEIGHT - FOOTER - HEADER).min(WIDTH);
    let scale = (area / total_modules).max(1);
    let qr_px = total_modules * scale;
    let left = (WIDTH - qr_px) / 2;
    let top = HEADER + (HEIGHT - FOOTER - HEADER - qr_px) / 2;
    for (idx, color) in colors.iter().enumerate() {
        if *color != Color::Dark {
            continue;
        }
        let row = (idx / modules as usize) as u32;
        let col = (idx % modules as usize) as u32;
        let x0 = left + (col + QUIET_MODULES) * scale;
        let y0 = top + (row + QUIET_MODULES) * scale;
        fill_rect(&mut pixels, x0, y0, x0 + scale, y0 + scale, QR_DARK);
    }

    Ok(PosterImage {
        width: WIDTH,
        height: HEIGHT,
        pixels,
    })
}

/// Default user-visible location for the saved PNG.
pub fn default_poster_path() -> Result<PathBuf, String> {
    let home = std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .ok_or_else(|| "无法定位用户目录，保存海报失败。".to_owned())?;
    let home = PathBuf::from(home);
    let mut dir = home.join("Pictures");
    if !dir.is_dir() {
        dir = home;
    }
    Ok(dir.join("MewEdge-invite.png"))
}

/// Write the poster as a PNG file using the existing `png` dependency.
pub fn write_poster_png(url: &str, path: &Path) -> Result<(), String> {
    let poster = invite_poster(url)?;
    let file = std::fs::File::create(path).map_err(|e| format!("写入海报失败：{e}"))?;
    let mut encoder = png::Encoder::new(file, poster.width, poster.height);
    encoder.set_color(png::ColorType::Rgba);
    encoder.set_depth(png::BitDepth::Eight);
    let mut writer = encoder
        .write_header()
        .map_err(|e| format!("写入海报失败：{e}"))?;
    writer
        .write_image_data(&poster.pixels)
        .map_err(|e| format!("写入海报失败：{e}"))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn poster_is_opaque_and_differs_by_url() {
        let a = invite_poster("https://www.ai4opc.com.cn/join/inv-0000000000000000000000000000000000000000")
            .unwrap();
        let b = invite_poster("https://www.ai4opc.com.cn/join/inv-1111111111111111111111111111111111111111")
            .unwrap();
        assert_eq!((a.width, a.height), (WIDTH, HEIGHT));
        assert_eq!(a.pixels.len(), (WIDTH * HEIGHT * 4) as usize);
        assert!(a.pixels.as_chunks::<4>().0.iter().all(|p| p[3] == 255));
        assert_ne!(a.pixels, b.pixels);
    }

    #[test]
    fn poster_writes_valid_png() {
        let dir = std::env::temp_dir().join(format!("meow-poster-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("poster.png");
        write_poster_png("https://www.ai4opc.com.cn/join/inv-0000000000000000000000000000000000000000", &path)
            .unwrap();
        let bytes = std::fs::read(&path).unwrap();
        assert_eq!(&bytes[..8], b"\x89PNG\r\n\x1a\n");
        let _ = std::fs::remove_dir_all(&dir);
    }
}

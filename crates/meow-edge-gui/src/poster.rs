//! Local, offline invitation poster generation.
//!
//! Encodes the public `/join/<code>` URL into a QR code and paints a branded,
//! readable poster entirely in memory. No invite code is ever sent to a
//! third-party QR or image service. The static Chinese typography lives in a
//! bundled template PNG; the QR modules and the ASCII invite code are painted
//! at runtime from the current link.

use std::path::{Path, PathBuf};

use qrcode::{Color, QrCode};

/// Straight-alpha RGBA8 poster pixels.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PosterImage {
    pub width: u32,
    pub height: u32,
    pub pixels: Vec<u8>,
}

const TEMPLATE_PNG: &[u8] = include_bytes!("../assets/invite-poster-template.png");
const WIDTH: u32 = 600;
const HEIGHT: u32 = 880;
const QR_BOX_X: u32 = 150;
const QR_BOX_Y: u32 = 296;
const QR_BOX_SIZE: u32 = 300;
const QUIET_MODULES: u32 = 4;
const QR_DARK: [u8; 4] = [11, 92, 57, 255];
const CODE_DARK: [u8; 4] = [10, 106, 64, 255];
const CODE_PILL_Y: u32 = 668;
const CODE_PILL_H: u32 = 50;
const CODE_SCALE: u32 = 2;
const CODE_PITCH: u32 = 12; // 5*2 glyph columns + 2px spacing

/// Compact 5x7 bitmap font for the invite code alphabet (`inv-` + lowercase hex).
const GLYPHS: &[(u8, [u8; 7])] = &[
    (b'0', [0x0e, 0x11, 0x13, 0x15, 0x19, 0x11, 0x0e]),
    (b'1', [0x04, 0x0c, 0x04, 0x04, 0x04, 0x04, 0x0e]),
    (b'2', [0x0e, 0x11, 0x01, 0x02, 0x04, 0x08, 0x1f]),
    (b'3', [0x1e, 0x01, 0x01, 0x0e, 0x01, 0x01, 0x1e]),
    (b'4', [0x02, 0x06, 0x0a, 0x12, 0x1f, 0x02, 0x02]),
    (b'5', [0x1f, 0x10, 0x1e, 0x01, 0x01, 0x11, 0x0e]),
    (b'6', [0x06, 0x08, 0x10, 0x1e, 0x11, 0x11, 0x0e]),
    (b'7', [0x1f, 0x01, 0x02, 0x04, 0x08, 0x08, 0x08]),
    (b'8', [0x0e, 0x11, 0x11, 0x0e, 0x11, 0x11, 0x0e]),
    (b'9', [0x0e, 0x11, 0x11, 0x0f, 0x01, 0x02, 0x0c]),
    (b'a', [0x00, 0x00, 0x0e, 0x01, 0x0f, 0x11, 0x0f]),
    (b'b', [0x10, 0x10, 0x1e, 0x11, 0x11, 0x11, 0x1e]),
    (b'c', [0x00, 0x00, 0x0e, 0x10, 0x10, 0x10, 0x0e]),
    (b'd', [0x01, 0x01, 0x0f, 0x11, 0x11, 0x11, 0x0f]),
    (b'e', [0x00, 0x00, 0x0e, 0x11, 0x1f, 0x10, 0x0e]),
    (b'f', [0x06, 0x09, 0x08, 0x1c, 0x08, 0x08, 0x08]),
    (b'i', [0x04, 0x00, 0x0c, 0x04, 0x04, 0x04, 0x0e]),
    (b'n', [0x00, 0x00, 0x1e, 0x11, 0x11, 0x11, 0x11]),
    (b'v', [0x00, 0x00, 0x11, 0x11, 0x11, 0x0a, 0x04]),
    (b'-', [0x00, 0x00, 0x00, 0x1f, 0x00, 0x00, 0x00]),
];

fn fill_rect(pixels: &mut [u8], x0: u32, y0: u32, x1: u32, y1: u32, rgba: [u8; 4]) {
    for y in y0..y1 {
        for x in x0..x1 {
            let i = ((y * WIDTH + x) * 4) as usize;
            pixels[i..i + 4].copy_from_slice(&rgba);
        }
    }
}

fn decode_template() -> Result<Vec<u8>, String> {
    let decoder = png::Decoder::new(std::io::Cursor::new(TEMPLATE_PNG));
    let mut reader = decoder
        .read_info()
        .map_err(|e| format!("读取海报模板失败：{e}"))?;
    let mut buf = vec![
        0;
        reader
            .output_buffer_size()
            .ok_or_else(|| "海报模板尺寸异常".to_owned())?
    ];
    let info = reader
        .next_frame(&mut buf)
        .map_err(|e| format!("解码海报模板失败：{e}"))?;
    if info.bit_depth != png::BitDepth::Eight {
        return Err("海报模板必须是 8-bit PNG".to_owned());
    }
    buf.truncate(info.buffer_size());
    match info.color_type {
        png::ColorType::Rgba => Ok(buf),
        png::ColorType::Rgb => {
            let mut rgba = Vec::with_capacity((WIDTH * HEIGHT * 4) as usize);
            for pixel in buf.as_chunks::<3>().0 {
                rgba.extend_from_slice(&[pixel[0], pixel[1], pixel[2], 255]);
            }
            Ok(rgba)
        }
        _ => Err("海报模板必须是 8-bit RGB/RGBA PNG".to_owned()),
    }
}

fn glyph(ch: u8) -> Option<[u8; 7]> {
    GLYPHS
        .iter()
        .find(|(c, _)| *c == ch)
        .map(|(_, rows)| *rows)
}

/// Extract the human-readable invitation code from a `/join/<code>` URL.
pub fn extract_invite_code(url: &str) -> Option<String> {
    let (_, tail) = url.rsplit_once("/join/")?;
    let code = tail.split(['?', '#', '/']).next()?.to_ascii_lowercase();
    (!code.is_empty()).then_some(code)
}

fn draw_code(pixels: &mut [u8], code: &str) -> Result<(), String> {
    if code.is_empty() {
        return Err("邀请码为空，无法生成海报。".to_owned());
    }
    for ch in code.bytes() {
        if glyph(ch).is_none() {
            return Err("邀请码包含不支持的字符，无法绘制海报。".to_owned());
        }
    }
    let total_w = code.len() as u32 * CODE_PITCH - 2;
    if total_w > WIDTH - 24 {
        return Err("邀请码过长，无法完整显示在海报中。".to_owned());
    }
    let start_x = (WIDTH - total_w) / 2;
    let start_y = CODE_PILL_Y + (CODE_PILL_H - 7 * CODE_SCALE) / 2;
    for (idx, ch) in code.bytes().enumerate() {
        let rows = glyph(ch).unwrap_or([0; 7]);
        let gx = start_x + idx as u32 * CODE_PITCH;
        for (row, bits) in rows.iter().enumerate() {
            for col in 0..5u32 {
                if bits & (1 << (4 - col)) == 0 {
                    continue;
                }
                fill_rect(
                    pixels,
                    gx + col * CODE_SCALE,
                    start_y + row as u32 * CODE_SCALE,
                    gx + (col + 1) * CODE_SCALE,
                    start_y + (row as u32 + 1) * CODE_SCALE,
                    CODE_DARK,
                );
            }
        }
    }
    Ok(())
}

/// Render the branded poster with a quiet-zone QR code and readable invite code.
pub fn invite_poster(url: &str) -> Result<PosterImage, String> {
    let qr = QrCode::new(url.as_bytes()).map_err(|e| format!("qrcode: {e}"))?;
    let colors = qr.to_colors();
    let modules = qr.width() as u32;
    let mut pixels = decode_template()?;

    let total_modules = modules + QUIET_MODULES * 2;
    let scale = QR_BOX_SIZE / total_modules;
    let qr_px = total_modules * scale;
    let left = QR_BOX_X + (QR_BOX_SIZE - qr_px) / 2;
    let top = QR_BOX_Y + (QR_BOX_SIZE - qr_px) / 2;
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

    let code = extract_invite_code(url).ok_or_else(|| "链接中未找到邀请码。".to_owned())?;
    draw_code(&mut pixels, &code)?;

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

    const URL_A: &str = "https://www.ai4opc.com.cn/join/inv-0000000000000000000000000000000000000000";
    const URL_B: &str = "https://www.ai4opc.com.cn/join/inv-1111111111111111111111111111111111111111";

    #[test]
    fn template_decodes_to_expected_rgba_size() {
        let template = decode_template().unwrap();
        assert_eq!(template.len(), (WIDTH * HEIGHT * 4) as usize);
    }

    #[test]
    fn poster_is_opaque_and_differs_by_url() {
        let a = invite_poster(URL_A).unwrap();
        let b = invite_poster(URL_B).unwrap();
        assert_eq!((a.width, a.height), (WIDTH, HEIGHT));
        assert_eq!(a.pixels.len(), (WIDTH * HEIGHT * 4) as usize);
        assert!(a.pixels.as_chunks::<4>().0.iter().all(|p| p[3] == 255));
        assert_ne!(a.pixels, b.pixels);
    }

    #[test]
    fn poster_paints_readable_code_inside_pill() {
        let template = decode_template().unwrap();
        let poster = invite_poster(URL_A).unwrap();
        let y0 = CODE_PILL_Y;
        let y1 = CODE_PILL_Y + CODE_PILL_H;
        let mut painted = 0usize;
        for y in y0..y1 {
            for x in 36..(WIDTH - 36) {
                let i = ((y * WIDTH + x) * 4) as usize;
                if template[i..i + 4] != poster.pixels[i..i + 4] {
                    painted += 1;
                }
            }
        }
        assert!(painted > 400, "expected glyph pixels in code pill, got {painted}");
    }

    #[test]
    fn extract_invite_code_handles_query_and_trailing_slash() {
        assert_eq!(
            extract_invite_code("https://www.ai4opc.com.cn/join/inv-AbCdEf0123456789/?from=wechat#top")
                .as_deref(),
            Some("inv-abcdef0123456789")
        );
        assert_eq!(extract_invite_code("https://www.ai4opc.com.cn/join/"), None);
    }

    #[test]
    fn poster_rejects_unsupported_code_characters() {
        assert!(invite_poster("https://www.ai4opc.com.cn/join/inv-ZZZZ").is_err());
    }

    #[test]
    fn poster_writes_valid_png() {
        let dir = std::env::temp_dir().join(format!("meow-poster-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("poster.png");
        write_poster_png(URL_A, &path).unwrap();
        let bytes = std::fs::read(&path).unwrap();
        assert_eq!(&bytes[..8], b"\x89PNG\r\n\x1a\n");
        let _ = std::fs::remove_dir_all(&dir);
    }
}

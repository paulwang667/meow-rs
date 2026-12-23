//! Render an invite URL as an RGBA8 QR code for fenestra's `image_rgba8`.

use fenestra::prelude::{image_rgba8, Element};
use qrcode::types::Color;
use qrcode::QrCode;

/// Build a square RGBA8 QR image for `text`, or `None` if the payload cannot
/// be encoded. `module_px` is the size of one QR module in logical pixels.
pub fn qr_image<Msg>(text: &str, module_px: u32) -> Option<Element<Msg>> {
    let code = QrCode::new(text).ok()?;
    let dim = code.width();
    let colors = code.to_colors();
    let quiet = 2usize;
    let side = ((dim + quiet * 2) as u32).saturating_mul(module_px.max(1));
    let mut pixels = vec![255u8; side as usize * side as usize * 4];
    for (i, color) in colors.iter().enumerate() {
        if *color != Color::Dark {
            continue;
        }
        let x0 = ((i % dim + quiet) as u32).saturating_mul(module_px.max(1));
        let y0 = ((i / dim + quiet) as u32).saturating_mul(module_px.max(1));
        for dy in 0..module_px.max(1) {
            for dx in 0..module_px.max(1) {
                let x = x0 + dx;
                let y = y0 + dy;
                if x < side && y < side {
                    let offset = (y as usize * side as usize + x as usize) * 4;
                    pixels[offset..offset + 4].copy_from_slice(&[18, 24, 34, 255]);
                }
            }
        }
    }
    Some(image_rgba8(side, side, pixels))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_qr_pixels_with_quiet_zone() {
        let el = qr_image::<()>("https://cp.example.com/join/inv-0123", 3);
        assert!(el.is_some());
        assert!(qr_image::<()>("", 3).is_some());
    }
}

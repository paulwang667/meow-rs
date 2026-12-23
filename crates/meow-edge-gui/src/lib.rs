//! Pure-Rust desktop control panel for residential edge contributors,
//! built on the fenestra native GUI framework.

pub mod brand;
pub mod bridge;
pub mod clipboard;
pub mod design;
pub mod icons;
pub mod prefs;
pub mod tray;
pub mod types;
pub mod ui;
pub mod views;

use fenestra::prelude::WindowOptions;
use ui::Model;

/// Open the desktop control panel.
pub fn run() {
    let (icon_w, icon_h, icon_rgba) = brand::app_icon(64);
    let options = WindowOptions::titled(format!("{} · {}", brand::NAME, brand::TAGLINE))
        .with_size(860.0, 700.0)
        .with_min_size(680.0, 480.0)
        .with_icon(icon_w, icon_h, icon_rgba);
    fenestra::run(Model::new(), options);
}

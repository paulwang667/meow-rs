//! Pure-Rust desktop control panel for residential edge contributors,
//! built on the fenestra native GUI framework.

pub mod bridge;
pub mod clipboard;
pub mod design;
pub mod icons;
pub mod prefs;
pub mod types;
pub mod ui;
pub mod views;

use fenestra::prelude::WindowOptions;
use ui::Model;

/// Open the desktop control panel.
pub fn run() {
    fenestra::run(
        Model::new(),
        WindowOptions::titled("喵节点 · 闲置网络贡献")
            .with_size(860.0, 700.0)
            .with_min_size(680.0, 480.0),
    );
}

//! Pure-Rust desktop control panel for residential edge contributors,
//! built on the fenestra native GUI framework.

pub mod atmosphere;
pub mod brand;
pub mod bridge;
pub mod clipboard;
pub mod collab;
pub mod design;
pub mod icons;
pub mod local_proxy;
pub mod poster;
pub mod prefs;
pub mod system_proxy;
pub mod tray;
pub mod types;
pub mod ui;
pub mod views;

use fenestra::prelude::WindowOptions;
use ui::Model;

/// Borderless window options: the panel draws its own draggable title bar
/// (`views::top_bar`) with working close / minimize / zoom controls, matching
/// the macOS window shell in the redesign comp and the wechat-ui native app.
pub fn window_options() -> WindowOptions {
    let (icon_w, icon_h, icon_rgba) = brand::app_icon(64);
    WindowOptions::titled(format!("{} · {}", brand::NAME, brand::TAGLINE))
        .borderless()
        .with_size(860.0, 700.0)
        .with_min_size(680.0, 480.0)
        .with_icon(icon_w, icon_h, icon_rgba)
}

/// Open the desktop control panel.
pub fn run() {
    install_shutdown_restore();
    fenestra::run(Model::new(), window_options());
}

/// Restore the OS proxy on SIGINT/SIGTERM/CTRL_CLOSE_EVENT. Window close and
/// tray quit are covered separately by `Drop for Model` and `Msg::TrayQuit`.
fn install_shutdown_restore() {
    let _ = ctrlc::set_handler(|| {
        let _ = system_proxy::restore_system_proxy_snapshot(&bridge::RealBridge);
        std::process::exit(0);
    });
}

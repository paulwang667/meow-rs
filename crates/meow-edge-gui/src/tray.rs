//! System tray icon and menu for the control panel.
//!
//! fenestra has no tray API yet (tray support is deferred upstream), so this
//! module attaches `tray-icon` directly on macOS and Windows. The runner sets
//! its own muda menu handler on macOS before the event loop starts, and muda
//! accepts only one handler, so [`install_handlers`] claims the tray's menu
//! and click events in `Model::init` (which runs first) and forwards chosen
//! items through the app's proxy. On other platforms the module is a no-op so
//! the Linux build keeps no GTK/libappindicator dependency.

use fenestra::prelude::Proxy;

use crate::ui::Msg;

/// Menu ids owned by the tray (also used as the event-handler keys).
const ID_STATUS: &str = "meow-tray-status";
const ID_SHOW: &str = "meow-tray-show";
const ID_HIDE: &str = "meow-tray-hide";
const ID_TOGGLE: &str = "meow-tray-toggle";
const ID_PROXY: &str = "meow-tray-proxy";
const ID_QUIT: &str = "meow-tray-quit";

/// Everything the tray menu mirrors from the app model.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrayState {
    /// Disabled first row: plain-language service/contribution state.
    pub status: String,
    /// Label of the pause/resume item.
    pub toggle_label: String,
    /// Enabled only while the service runs and no other action owns the UI.
    pub toggle_enabled: bool,
    /// Enabled only while the main window is visible.
    pub hide_enabled: bool,
    /// Whether the OS proxy is currently enabled (drives the tray indicator).
    pub system_proxy_enabled: bool,
}

/// Translate a tray menu id into the app message it dispatches.
pub fn menu_message(id: &str) -> Option<Msg> {
    match id {
        ID_SHOW => Some(Msg::TrayShow),
        ID_HIDE => Some(Msg::TrayHide),
        ID_TOGGLE => Some(Msg::TogglePause),
        ID_PROXY => Some(Msg::ConsumerSystemProxyDisable),
        ID_QUIT => Some(Msg::TrayQuit),
        _ => None,
    }
}

#[cfg(any(target_os = "macos", target_os = "windows"))]
mod platform {
    use std::cell::RefCell;

    use tray_icon::menu::{Menu, MenuEvent, MenuItem, PredefinedMenuItem};
    use tray_icon::{
        Icon, MouseButton, MouseButtonState, TrayIcon, TrayIconBuilder, TrayIconEvent,
    };

    use super::*;

    struct Runtime {
        // Dropping the icon removes it from the tray, so keep it alive for
        // the whole main-thread lifetime.
        icon: TrayIcon,
        status: MenuItem,
        toggle: MenuItem,
        proxy: MenuItem,
        hide: MenuItem,
    }

    thread_local! {
        static RUNTIME: RefCell<Option<Runtime>> = const { RefCell::new(None) };
    }

    /// Claim the global tray click and menu event hooks (called once from
    /// `Model::init`, before the runner claims the muda menu handler).
    pub fn install_handlers(proxy: Proxy<Msg>) {
        let menu_proxy = proxy.clone();
        MenuEvent::set_event_handler(Some(move |event: MenuEvent| {
            if let Some(msg) = menu_message(&event.id.0) {
                menu_proxy.send(msg);
            }
        }));
        TrayIconEvent::set_event_handler(Some(move |event: TrayIconEvent| {
            if let TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            } = event
            {
                proxy.send(Msg::TrayShow);
            }
        }));
    }

    /// Build the tray icon and its menu. Must run on the main thread with the
    /// event loop already running (the app does this on its first tick).
    pub fn install(state: &TrayState) -> Result<(), String> {
        #[cfg(target_os = "macos")]
        let (width, height, pixels) = crate::brand::tray_glyph(32);
        #[cfg(not(target_os = "macos"))]
        let (width, height, pixels) = crate::brand::app_icon(32);
        let icon = Icon::from_rgba(pixels, width, height).map_err(|e| format!("tray icon: {e}"))?;

        let status = MenuItem::with_id(ID_STATUS, &state.status, false, None);
        let show = MenuItem::with_id(ID_SHOW, "打开主界面", true, None);
        let hide = MenuItem::with_id(ID_HIDE, "隐藏到托盘", state.hide_enabled, None);
        let toggle = MenuItem::with_id(ID_TOGGLE, &state.toggle_label, state.toggle_enabled, None);
        let proxy = MenuItem::with_id(ID_PROXY, "断开系统代理", state.system_proxy_enabled, None);
        let quit = MenuItem::with_id(ID_QUIT, "退出控制台", true, None);

        let menu = Menu::new();
        menu.append_items(&[
            &status,
            &PredefinedMenuItem::separator(),
            &show,
            &hide,
            &toggle,
            &proxy,
            &PredefinedMenuItem::separator(),
            &quit,
        ])
        .map_err(|e| format!("tray menu: {e}"))?;

        let tray = TrayIconBuilder::new()
            .with_menu(Box::new(menu))
            .with_tooltip(format!("{} · {}", crate::brand::NAME, state.status))
            .with_icon(icon)
            .with_icon_as_template(cfg!(target_os = "macos"))
            // Left click restores the window; right click opens the menu.
            .with_menu_on_left_click(false)
            .build()
            .map_err(|e| format!("tray icon: {e}"))?;

        RUNTIME.with(|slot| {
            *slot.borrow_mut() = Some(Runtime {
                icon: tray,
                status,
                toggle,
                proxy,
                hide,
            });
        });
        Ok(())
    }

    /// Mirror the latest model state into the live tray menu/tooltip.
    pub fn sync(state: &TrayState) {
        RUNTIME.with(|slot| {
            let slot = slot.borrow();
            let Some(rt) = slot.as_ref() else {
                return;
            };
            rt.status.set_text(&state.status);
            rt.toggle.set_text(&state.toggle_label);
            rt.toggle.set_enabled(state.toggle_enabled);
            rt.proxy.set_enabled(state.system_proxy_enabled);
            rt.hide.set_enabled(state.hide_enabled);
            let _ = rt
                .icon
                .set_tooltip(Some(format!("{} · {}", crate::brand::NAME, state.status)));
        });
    }
}

#[cfg(not(any(target_os = "macos", target_os = "windows")))]
mod platform {
    use super::*;

    pub fn install_handlers(_proxy: Proxy<Msg>) {}

    pub fn install(_state: &TrayState) -> Result<(), String> {
        Err("系统托盘在当前平台不可用".into())
    }

    pub fn sync(_state: &TrayState) {}
}

pub use platform::{install, install_handlers, sync};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn menu_ids_map_to_actions_and_unknown_ids_are_ignored() {
        assert!(matches!(menu_message(ID_SHOW), Some(Msg::TrayShow)));
        assert!(matches!(menu_message(ID_HIDE), Some(Msg::TrayHide)));
        assert!(matches!(menu_message(ID_TOGGLE), Some(Msg::TogglePause)));
        assert!(matches!(
            menu_message(ID_PROXY),
            Some(Msg::ConsumerSystemProxyDisable)
        ));
        assert!(matches!(menu_message(ID_QUIT), Some(Msg::TrayQuit)));
        assert!(menu_message(ID_STATUS).is_none(), "status row is inert");
        assert!(menu_message("something-else").is_none());
    }
}

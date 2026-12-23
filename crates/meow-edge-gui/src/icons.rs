//! One stroke-icon vocabulary for the control panel.
//!
//! Every glyph comes from fenestra's vendored Lucide subset (24px grid,
//! round caps and joins) and is painted with whatever theme colour the call
//! site tints it with — never a hard-coded hex. Typed wrappers keep icon
//! names out of the views and make a missing glyph fail loudly in tests.

use fenestra::kit::icons::lucide;
use fenestra::prelude::*;

/// Inline glyph beside small text or inside a field.
pub const ICON_XS: f32 = 14.0;
/// Standard action glyph.
pub const ICON_SM: f32 = 16.0;

fn glyph<Msg>(name: &str, edge: f32) -> Element<Msg> {
    let icon = lucide::by_name::<Msg>(name)
        .unwrap_or_else(|| panic!("icon `{name}` is not in the vendored Lucide subset"));
    icon.w(edge).h(edge)
}

/// Paints a glyph with a theme-derived colour.
pub fn tint<Msg>(el: Element<Msg>, color: impl Fn(&Theme) -> Color + 'static) -> Element<Msg> {
    el.themed(move |t, s| s.color(color(t)))
}

/// Chain link: invite links and platform addresses.
pub fn link<Msg>() -> Element<Msg> {
    glyph("link", ICON_SM)
}

/// Two overlapping sheets: copy / paste from the clipboard.
pub fn copy<Msg>() -> Element<Msg> {
    glyph("copy", ICON_SM)
}

/// Close cross: clear an input or dismiss.
pub fn x<Msg>() -> Element<Msg> {
    glyph("x", ICON_SM)
}

/// Check mark: confirmations and consent promises.
pub fn check<Msg>() -> Element<Msg> {
    glyph("check", ICON_SM)
}

/// Short dash: quiet consequence bullets.
pub fn minus<Msg>() -> Element<Msg> {
    glyph("minus", ICON_SM)
}

/// Crescent moon: switch to dark mode.
pub fn moon<Msg>() -> Element<Msg> {
    glyph("moon", ICON_SM)
}

/// Sun: switch to light mode.
pub fn sun<Msg>() -> Element<Msg> {
    glyph("sun", ICON_SM)
}

/// Document: the version record and the details page.
pub fn file<Msg>() -> Element<Msg> {
    glyph("file", ICON_SM)
}

/// Door with arrow: stop contributing and revoke authorization.
pub fn log_out<Msg>() -> Element<Msg> {
    glyph("log-out", ICON_SM)
}

/// Circular arrows: retry / start the background service.
pub fn refresh_cw<Msg>() -> Element<Msg> {
    glyph("refresh-cw", ICON_SM)
}

/// Warning triangle: failures and stale deadlines.
pub fn triangle_alert<Msg>() -> Element<Msg> {
    glyph("triangle-alert", ICON_SM)
}

/// Information circle: neutral progress hints.
pub fn info<Msg>() -> Element<Msg> {
    glyph("info", ICON_SM)
}

/// Arrow leaving a box: open the platform terms page outside the app.
pub fn external_link<Msg>() -> Element<Msg> {
    glyph("external-link", ICON_XS)
}

/// Left arrow: back to the previous screen.
pub fn arrow_left<Msg>() -> Element<Msg> {
    glyph("arrow-left", ICON_SM)
}

/// Right arrow: proceed to the next step.
pub fn arrow_right<Msg>() -> Element<Msg> {
    glyph("arrow-right", ICON_SM)
}

/// Pencil: edit the folded platform address.
pub fn pencil<Msg>() -> Element<Msg> {
    glyph("pencil", ICON_SM)
}

/// Up chevron: fold the platform address away.
pub fn chevron_up<Msg>() -> Element<Msg> {
    glyph("chevron-up", ICON_SM)
}

/// Connected nodes: the app mark in the top bar.
pub fn share_2<Msg>() -> Element<Msg> {
    glyph("share-2", ICON_SM)
}

/// Padlock: the privacy promise in the footer.
pub fn lock<Msg>() -> Element<Msg> {
    glyph("lock", ICON_XS)
}

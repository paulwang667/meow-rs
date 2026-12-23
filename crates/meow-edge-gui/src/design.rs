//! Design tokens shared by every control-panel view.
//!
//! Spacing, radii, type sizes and the neutral palette live here so surfaces
//! stay consistent while they are refined; views should not hand-type
//! one-off pixel values.

use fenestra::prelude::*;

/// Centred reading width of the panel body.
pub const PAGE_MAX_W: f32 = 720.0;
/// Horizontal gutter between the window edge and the body.
pub const PAGE_GUTTER: f32 = SP6;
/// Vertical padding of the scrollable body.
pub const PAGE_PAD_Y: f32 = SP5;
/// Space between major blocks on a screen.
pub const STACK_GAP: f32 = SP5;
/// Space between cards in a row or a dense stack.
pub const CARD_GAP: f32 = SP4;
/// Inner padding of a standard card.
pub const CARD_PAD: f32 = SP5;
/// Inner padding of dense detail/list cards.
pub const LIST_CARD_PAD: f32 = SP4;

/// Large card corner radius (matches `RadiusScale::lg`).
pub const CARD_RADIUS: f32 = 14.0;
/// Control / banner corner radius.
pub const CONTROL_RADIUS: f32 = 10.0;
/// Modal dialog corner radius.
pub const DIALOG_RADIUS: f32 = 20.0;

/// Headline metric value size (39px): the strongest typographic anchor.
pub const NUMBER_PX: f32 = TextSize::Xl3.px();
/// Unit suffix next to a headline metric.
pub const UNIT_PX: f32 = TextSize::Sm.px();

/// A card surface with explicit padding and child gap.
pub fn panel<Msg>(pad: f32, gap: f32) -> Element<Msg> {
    col().surface(Surface::Card).p(pad).gap(gap)
}

/// A page heading shared by every screen.
pub fn page_title<Msg>(title: &str) -> Element<Msg> {
    text(title.to_owned())
        .size(TextSize::Xl)
        .weight(Weight::Semibold)
}

/// Refine the generated palette: calm green-tinted neutrals in light mode,
/// deeper layered surfaces in dark mode, and softer status tints so banners
/// read as quiet guidance instead of loud blocks.
pub fn refined_theme(mut theme: Theme) -> Theme {
    if theme.mode == Mode::Light {
        theme.bg = Color::new([0.957, 0.965, 0.959, 1.0]);
        theme.surface = Color::new([1.0, 1.0, 1.0, 1.0]);
        theme.surface_raised = Color::new([1.0, 1.0, 1.0, 1.0]);
        theme.border_subtle = Color::new([0.886, 0.902, 0.892, 1.0]);
        theme.border = Color::new([0.827, 0.847, 0.834, 1.0]);
        theme.text = Color::new([0.094, 0.110, 0.098, 1.0]);
        theme.text_muted = Color::new([0.322, 0.345, 0.329, 1.0]);
        theme.text_subtle = Color::new([0.424, 0.451, 0.431, 1.0]);
        theme.accent_bg = Color::new([0.898, 0.961, 0.918, 1.0]);
        theme.accent_border = Color::new([0.710, 0.867, 0.761, 1.0]);
        theme.danger.bg = Color::new([0.992, 0.929, 0.922, 1.0]);
        theme.danger.border = Color::new([0.925, 0.706, 0.682, 1.0]);
        theme.success.bg = Color::new([0.898, 0.961, 0.918, 1.0]);
        theme.success.border = Color::new([0.710, 0.867, 0.761, 1.0]);
        theme.warning.bg = Color::new([0.984, 0.953, 0.890, 1.0]);
        theme.warning.border = Color::new([0.855, 0.776, 0.612, 1.0]);
    } else {
        theme.bg = Color::new([0.055, 0.063, 0.058, 1.0]);
        theme.surface = Color::new([0.086, 0.094, 0.089, 1.0]);
        theme.surface_raised = Color::new([0.114, 0.125, 0.118, 1.0]);
        theme.element = Color::new([0.118, 0.129, 0.122, 1.0]);
        theme.element_hover = Color::new([0.145, 0.158, 0.148, 1.0]);
        theme.border_subtle = Color::new([0.169, 0.184, 0.174, 1.0]);
        theme.border = Color::new([0.216, 0.234, 0.222, 1.0]);
        theme.text = Color::new([0.937, 0.945, 0.939, 1.0]);
        theme.text_muted = Color::new([0.733, 0.751, 0.739, 1.0]);
        theme.text_subtle = Color::new([0.500, 0.525, 0.510, 1.0]);
        theme.accent_bg = Color::new([0.075, 0.180, 0.110, 1.0]);
        theme.accent_border = Color::new([0.122, 0.340, 0.190, 1.0]);
        theme.danger.bg = Color::new([0.210, 0.110, 0.102, 1.0]);
        theme.danger.border = Color::new([0.560, 0.245, 0.225, 1.0]);
        theme.success.bg = Color::new([0.075, 0.180, 0.110, 1.0]);
        theme.success.border = Color::new([0.122, 0.340, 0.190, 1.0]);
        theme.warning.bg = Color::new([0.210, 0.170, 0.090, 1.0]);
        theme.warning.border = Color::new([0.520, 0.410, 0.190, 1.0]);
    }
    theme
}

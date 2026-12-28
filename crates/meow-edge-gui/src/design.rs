//! Design tokens shared by every control-panel view.
//!
//! Spacing, radii, type sizes and the neutral palette live here so surfaces
//! stay consistent while they are refined; views should not hand-type
//! one-off pixel values.

use fenestra::prelude::*;

/// Centred reading width of the panel body.
pub const PAGE_MAX_W: f32 = 720.0;
/// Height of the fixed borderless title bar (matches the 46px glass bar in
/// the redesign comp). The content column reserves this so the bar can sit
/// after the content in tree order (and therefore in the Tab order) while
/// still painting at the top of the window.
pub const TOP_BAR_H: f32 = 46.0;
/// Height of the fixed footer bar. Content reserves both bars so it can flow
/// beneath the translucent chrome while staying reachable at rest.
pub const FOOTER_H: f32 = 46.0;
/// Backdrop blur radius (logical px) shared by the frosted window chrome.
pub const CHROME_BLUR: f32 = 18.0;

/// Translucent frosted fill for the top bar and footer: mostly opaque so
/// labels stay legible over scrolled content, with a real backdrop blur
/// behind it and the glass sheen/vibrancy optics.
pub fn chrome_fill(t: &Theme) -> Color {
    Material::popover().tint(t.surface)
}

/// Shared style hook for the frosted window chrome.
pub fn glass_chrome(t: &Theme, s: Style) -> Style {
    s.bg(chrome_fill(t))
        .backdrop_blur(CHROME_BLUR)
        .sheen(Sheen::glass())
        .adaptive_tint(AdaptiveTint::glass())
}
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
/// Line box height of a headline metric (measured from the 39px rich text
/// at the theme's line height): skeletons reserve exactly this height so the
/// cards do not shift when the numbers arrive.
pub const METRIC_LINE_H: f32 = 59.0;
/// Skeleton bar standing in for a metric number.
pub const METRIC_SKELETON_W: f32 = 68.0;
pub const METRIC_SKELETON_H: f32 = 30.0;

/// Line box height of one line of small (14px) copy.
pub const TEXT_LINE_H: f32 = 21.0;
/// Skeleton bar height inside a body/small line box.
pub const TEXT_SKELETON_H: f32 = 12.0;
/// Width of the placeholder line standing in for the wallet note.
pub const NOTE_SKELETON_W: f32 = 460.0;
/// Width of a value placeholder in a details row.
pub const DETAIL_SKELETON_W: f32 = 64.0;
/// Width of the placeholder for the fetched agreement/terms versions.
pub const TERMS_SKELETON_W: f32 = 260.0;

/// Short upward drift paired with the fade when a screen first appears.
pub const PAGE_ENTER_RISE: f32 = 4.0;

/// Square icon tile leading a state panel (service starting/stopped).
pub const STATE_ICON_TILE: f32 = 32.0;

/// Secondary ink: the muted ramp step falls below APCA floors in dark mode
/// and barely clears them in light mode, so dark mode uses the body ink and
/// every secondary label is set in a medium weight.
pub fn secondary_ink(t: &Theme) -> Color {
    if t.mode == Mode::Dark {
        t.text
    } else {
        t.text_muted
    }
}

/// Blends `fg` into `bg` by `share` (0..=1), straight-alpha aware.
pub fn blend(fg: Color, bg: Color, share: f32) -> Color {
    let share = share.clamp(0.0, 1.0);
    let f = fg.components;
    let b = bg.components;
    Color::new([
        b[0] + (f[0] - b[0]) * share,
        b[1] + (f[1] - b[1]) * share,
        b[2] + (f[2] - b[2]) * share,
        b[3] + (f[3] - b[3]) * share,
    ])
}

/// Resting ambient shadow under a card: a tight contact layer plus a wide
/// soft plume, both tinted by the theme's shadow hue rather than flat black.
/// Light mode keeps them barely-there; dark mode deepens them so the raised
/// surface still separates from the page without a heavier border.
pub fn card_shadows(t: &Theme) -> Vec<Shadow> {
    let tint = t.shadow_tint();
    match t.mode {
        Mode::Light => vec![
            Shadow {
                dx: 0.0,
                dy: 1.0,
                blur: 2.0,
                spread: 0.0,
                color: tint.with_alpha(0.05),
            },
            Shadow {
                dx: 0.0,
                dy: 5.0,
                blur: 14.0,
                spread: -3.0,
                color: tint.with_alpha(0.055),
            },
        ],
        Mode::Dark => vec![
            Shadow {
                dx: 0.0,
                dy: 1.0,
                blur: 2.0,
                spread: 0.0,
                color: tint.with_alpha(0.34),
            },
            Shadow {
                dx: 0.0,
                dy: 6.0,
                blur: 18.0,
                spread: -4.0,
                color: tint.with_alpha(0.24),
            },
        ],
    }
}

/// Elevation for the single accent-carrying card: the same resting layers as
/// every other card plus a whisper of accent spill beneath it, so the primary
/// metric reads as the focal surface without a louder frame.
pub fn accent_shadows(t: &Theme) -> Vec<Shadow> {
    let glow = if t.mode == Mode::Dark { 0.20 } else { 0.12 };
    let mut layers = vec![Shadow {
        dx: 0.0,
        dy: 5.0,
        blur: 16.0,
        spread: -3.0,
        color: t.accent.with_alpha(glow),
    }];
    layers.extend(card_shadows(t));
    layers
}

/// Applies the refined resting elevation to a card already resolved from
/// [`Surface::Card`]: replaces the stock token shadow with [`card_shadows`]
/// and adds a faint inner top sheen in dark mode, where the lighter surface
/// edge benefits from a crafted highlight.
pub fn card_style(t: &Theme, s: Style) -> Style {
    let mut s = s;
    s.shadow_token = None;
    s.shadows = card_shadows(t);
    if t.mode == Mode::Dark {
        s.highlight_top = Some(Color::new([1.0, 1.0, 1.0, 0.045]));
    }
    s
}

/// A card surface with explicit padding and child gap.
pub fn panel<Msg>(pad: f32, gap: f32) -> Element<Msg> {
    col()
        .surface(Surface::Card)
        .themed(card_style)
        .p(pad)
        .gap(gap)
}

/// The one accent-carrying card (the available-points headline): a whisper of
/// the accent over the raised surface, an accent-tinted hairline and an
/// accent-kissed resting shadow, so hierarchy comes from tone and light
/// instead of a louder border.
pub fn accent_panel<Msg>(pad: f32, gap: f32) -> Element<Msg> {
    col().p(pad).gap(gap).themed(|t, s| {
        let (fill_share, edge_share) = if t.mode == Mode::Dark {
            (0.09, 0.30)
        } else {
            (0.045, 0.22)
        };
        let mut s = s
            .bg(blend(t.accent, t.surface_raised, fill_share))
            .rounded(t.radius.lg)
            .border(1.0, blend(t.accent, t.surface_raised, edge_share));
        s.shadow_token = None;
        s.shadows = accent_shadows(t);
        if t.mode == Mode::Dark {
            s.highlight_top = Some(t.on_accent.with_alpha(0.06));
        }
        s
    })
}

/// A page heading shared by every screen.
pub fn page_title<Msg>(title: &str) -> Element<Msg> {
    text(title.to_owned())
        .size(TextSize::Xl)
        .weight(Weight::Semibold)
}

/// Refine the generated palette: cool near-white page with pure-white raised
/// surfaces in light mode, a deeper three-step surface ladder in dark mode,
/// alpha hairlines for card and bar borders instead of hard gray strokes,
/// and quieter status tints so banners read as guidance, not blocks.
pub fn refined_theme(mut theme: Theme) -> Theme {
    if theme.mode == Mode::Light {
        theme.bg = Color::new([0.957, 0.965, 0.959, 1.0]);
        theme.surface = Color::new([1.0, 1.0, 1.0, 1.0]);
        theme.surface_raised = Color::new([1.0, 1.0, 1.0, 1.0]);
        // Alpha hairlines composite over any surface (page, bar, primary card).
        theme.border_subtle = Color::new([0.055, 0.086, 0.067, 0.075]);
        theme.border = Color::new([0.055, 0.086, 0.067, 0.140]);
        theme.border_strong = Color::new([0.055, 0.086, 0.067, 0.240]);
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
        theme.border_subtle = Color::new([1.0, 1.0, 1.0, 0.080]);
        theme.border = Color::new([1.0, 1.0, 1.0, 0.140]);
        theme.border_strong = Color::new([1.0, 1.0, 1.0, 0.240]);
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

/// The complete app theme for a light/dark choice: the accent-solid shift
/// (primary fills keep white labels by using ramp step 10 and deeper)
/// followed by [`refined_theme`]. The runtime and the snapshot harness both
/// resolve through this one function so rendered fixtures match the real
/// window.
pub fn app_theme(dark: bool) -> Theme {
    let mode = if dark { Mode::Dark } else { Mode::Light };
    let mut theme = Theme::from_accent(150.0, mode);
    let solid = theme.accents.step(10);
    let [r, g, b, a] = solid.components;
    theme.accent = solid;
    if mode == Mode::Light {
        theme.accent_hover = theme.accents.step(11);
        theme.accent_active = theme.accents.step(12);
    } else {
        theme.accent_hover = Color::new([r * 0.9, g * 0.9, b * 0.9, a]);
        theme.accent_active = Color::new([r * 0.8, g * 0.8, b * 0.8, a]);
    }
    refined_theme(theme)
}

/// Label colour for an [`IconAction`], matching the kit's text button.
fn action_label_color(t: &Theme, variant: ButtonVariant, disabled: bool) -> Color {
    match variant {
        ButtonVariant::Primary | ButtonVariant::Danger => t.on_accent,
        ButtonVariant::Secondary | ButtonVariant::Ghost => {
            if disabled {
                t.text_disabled
            } else {
                t.text
            }
        }
    }
}

/// Icon colour for an [`IconAction`]: ghost glyphs rest a step quieter than
/// their label, solid variants ride on the label colour.
fn action_icon_color(t: &Theme, variant: ButtonVariant, disabled: bool) -> Color {
    match variant {
        ButtonVariant::Primary | ButtonVariant::Danger => t.on_accent,
        ButtonVariant::Secondary => {
            if disabled {
                t.text_disabled
            } else {
                t.text
            }
        }
        ButtonVariant::Ghost => {
            if disabled {
                t.text_disabled
            } else {
                secondary_ink(t)
            }
        }
    }
}

/// Applies the same resting fill and interaction model the kit's `Button`
/// uses, so icon actions and text-only buttons look like one family.
fn style_action_variant<Msg>(el: Element<Msg>, variant: ButtonVariant) -> Element<Msg> {
    match variant {
        ButtonVariant::Primary => el
            .themed(|t: &Theme, s| s.bg(t.accent).highlight_top(t.on_accent.with_alpha(0.14)))
            .hover_themed(|t, s| s.bg(t.accent_hover))
            .active_themed(|t, s| s.bg(t.accent_active))
            .shadow(ShadowToken::Xs),
        ButtonVariant::Danger => el
            .themed(|t: &Theme, s| {
                s.bg(t.danger.solid)
                    .highlight_top(t.on_accent.with_alpha(0.14))
            })
            .hover_themed(|t, s| s.bg(t.danger.solid_hover))
            .active_themed(|t, s| s.bg(t.danger.solid_active))
            .shadow(ShadowToken::Xs),
        ButtonVariant::Secondary => el
            .themed(|t: &Theme, s| s.bg(t.surface_raised).border(1.0, t.border))
            .shadow(ShadowToken::Xs)
            .state_layer(|t| t.text),
        ButtonVariant::Ghost => el
            .themed(|t: &Theme, s| s.bg(t.text.with_alpha(0.0)))
            .state_layer(|t| t.text),
    }
}

/// A labeled action with a leading stroke icon, sharing the kit's button
/// grid, variants, hover/press/focus states and loading spinner.
pub struct IconAction<Msg> {
    icon: Element<Msg>,
    label: String,
    variant: ButtonVariant,
    size: ControlSize,
    disabled: bool,
    loading: bool,
    on_click: Option<Msg>,
    key: Option<String>,
}

/// Builds a labeled action with a leading icon (Secondary by default variant
/// is Primary, same as `button`).
pub fn icon_action<Msg>(icon: Element<Msg>, label: impl Into<String>) -> IconAction<Msg> {
    IconAction {
        icon,
        label: label.into(),
        variant: ButtonVariant::default(),
        size: ControlSize::default(),
        disabled: false,
        loading: false,
        on_click: None,
        key: None,
    }
}

impl<Msg> IconAction<Msg> {
    /// Sets the visual variant.
    pub fn variant(mut self, variant: ButtonVariant) -> Self {
        self.variant = variant;
        self
    }

    /// Sets the control size.
    pub fn size(mut self, size: ControlSize) -> Self {
        self.size = size;
        self
    }

    /// Disables the button.
    pub fn disabled(mut self, disabled: bool) -> Self {
        self.disabled = disabled;
        self
    }

    /// Replaces the icon with a spinner and marks the button busy.
    pub fn loading(mut self, loading: bool) -> Self {
        self.loading = loading;
        self
    }

    /// Emits this message on click (or Enter/Space while focused).
    pub fn on_click(mut self, msg: Msg) -> Self {
        self.on_click = Some(msg);
        self
    }

    /// Stable identity key.
    pub fn id(mut self, key: &str) -> Self {
        self.key = Some(key.to_owned());
        self
    }
}

impl<Msg: 'static> From<IconAction<Msg>> for Element<Msg> {
    fn from(b: IconAction<Msg>) -> Self {
        let variant = b.variant;
        let disabled = b.disabled;
        let loading = b.loading;
        let label_text = b.label.clone();
        let m = b.size.metrics_at(Density::Comfortable);
        let edge = m.icon;

        let icon = b
            .icon
            .w(edge)
            .h(edge)
            .themed(move |t: &Theme, s| s.color(action_icon_color(t, variant, disabled)));
        let label = text(b.label.clone())
            .size(m.font)
            .weight(Weight::Medium)
            .themed(move |t: &Theme, s| s.color(action_label_color(t, variant, disabled)));

        let mut kids: Vec<Element<Msg>> = Vec::new();
        if loading {
            kids.push(spinner().w(edge).h(edge).themed(move |t: &Theme, s| {
                s.color(match variant {
                    ButtonVariant::Primary | ButtonVariant::Danger => t.on_accent,
                    ButtonVariant::Secondary | ButtonVariant::Ghost => t.accent,
                })
            }));
        } else {
            kids.push(icon);
        }
        kids.push(label);

        let mut el = row()
            .items_center()
            .justify_center()
            .h(m.height)
            .px(m.pad_x)
            .gap(m.gap)
            .themed(|t: &Theme, s| s.rounded(t.radius.md))
            .shrink0()
            .children(kids)
            .transition(Transition::colors())
            .press_scale()
            .focusable(true)
            .cursor(Cursor::Pointer)
            .disabled(disabled || loading)
            .busy(loading)
            .semantics(Semantics::Button)
            .label(label_text);
        el = style_action_variant(el, variant);
        if disabled && matches!(variant, ButtonVariant::Primary | ButtonVariant::Danger) {
            el = el.opacity(0.5);
        }
        if let Some(key) = &b.key {
            el = el.id(key);
        }
        if let Some(msg) = b.on_click.filter(|_| !loading) {
            el = el.on_click(msg);
        }
        el
    }
}

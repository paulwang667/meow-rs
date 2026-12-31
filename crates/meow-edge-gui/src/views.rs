//! Views for the fenestra desktop control panel.
//!
//! Every surface is plain language: no EndpointId, token, relay, ASN or
//! internal error code ever reaches the user. Consent version identifiers are
//! shown because they are what the user is agreeing to.

use fenestra::prelude::*;
use kurbo::{BezPath, Circle, Rect, Shape};

use crate::atmosphere;
use crate::brand;
use crate::design::*;
use crate::icons;
use crate::types::{utc_today_days, RoutingMode, Screen, MAX_DIRECT_SUFFIXES};
use crate::ui::{Busy, Model, Msg};

const PRIVACY_LINE: &str = "仅共享闲置带宽 · 不读取本机内容 · 随时可停";

pub fn view(m: &Model) -> Element<Msg> {
    let body = match m.screen {
        Screen::Join => join_view(m),
        Screen::Consent => consent_view(m),
        Screen::Main => main_view(m),
        Screen::Details => details_view(m),
        Screen::Connect => connect_view(m),
    };
    // Each screen has its own stable id so switching screens plays the short
    // fade-and-rise entrance; a rebuild within the same screen keeps its id and
    // does not replay it. Under reduced motion the entrance snaps instantly.
    // The body centres itself within the full-width content column, leaving
    // the scrollbar to live on the window frame rather than the reading column.
    let body = body
        .id(m.screen.element_id())
        .enter_from(0.0, 1.0, 0.0, PAGE_ENTER_RISE)
        .w_full()
        .max_w(PAGE_MAX_W)
        .self_center();
    // The sparse main screen is centred vertically when it fits, while the
    // min-height wrapper still lets it scroll from the top at small sizes.
    let content = if matches!(m.screen, Screen::Details | Screen::Connect) {
        // The dense details page always starts at the top and scrolls.
        col()
            .w_full()
            .px(PAGE_GUTTER)
            .pt(TOP_BAR_H + PAGE_PAD_Y)
            .pb(FOOTER_H + PAGE_PAD_Y)
            .children([body])
    } else {
        // Two zero-basis spacers split any spare height evenly and collapse
        // to zero when the body is taller than the viewport, so short screens
        // are centred without ever clipping their top when scrolled.
        col()
            .w_full()
            .min_h(Length::Pct(100.0))
            .px(PAGE_GUTTER)
            .pt(TOP_BAR_H + PAGE_PAD_Y)
            .pb(FOOTER_H + PAGE_PAD_Y)
            .children([spacer(), body, spacer()])
    };
    // The scroll container spans the full window width: fenestra paints its
    // rounded, theme-tinted scrollbar on the container's right edge, so it
    // hugs the window frame instead of the centred content column, and the
    // frosted bars drawn on top clip it cleanly to the space between them.
    let scroller = col()
        .id("content-scroll")
        .w_full()
        .h_full()
        .scroll_y()
        .scroll_to(m.nav_seq, 0.0)
        .children([content]);
    let mut root = col()
        .w_full()
        .h_full()
        .overflow_hidden()
        .themed(|t, s| s.bg(t.bg))
        .children([
            atmosphere::ambient_backdrop::<Msg>(),
            // The scroller fills the frame between the two frosted bars; the
            // bars paint last (and sit last in Tab order).
            scroller,
            footer(m).absolute().bottom(0.0).left(0.0),
            // The bar paints over the reserved strip but sits last in tree
            // order, so Tab reaches the screen's own controls before the theme
            // utility; a new screen always starts scrolled to the top.
            top_bar(m).absolute().top(0.0).left(0.0),
        ]);
    if let Some(dialog) = opt_out_modal(m) {
        root = root.child(dialog);
    }
    root
}

/// Borderless window title bar: the whole strip drags the window, while the
/// traffic lights and the theme button keep their own presses. The glass fill
/// lets the ambient backdrop show through so the chrome reads as one surface
/// with the body rather than a separate system frame.
fn top_bar(m: &Model) -> Element<Msg> {
    let (toggle_icon, toggle_label) = if m.dark_mode {
        (icons::sun::<Msg>(), "切换浅色模式")
    } else {
        (icons::moon::<Msg>(), "切换深色模式")
    };
    row()
        .id("top-bar")
        .drag_region()
        .w_full()
        .h(TOP_BAR_H)
        .px(SP4)
        .items_center()
        .justify_between()
        .shrink0()
        .themed(|t, s| glass_chrome(t, s).border_bottom(1.0, t.border_subtle))
        .children([
            row().gap(TRAFFIC_LIGHT_GAP).items_center().shrink0().children([
                traffic_light(TrafficLight::CLOSE),
                traffic_light(TrafficLight::MINIMIZE),
                traffic_light(TrafficLight::ZOOM),
                brand::lockup::<Msg>(),
            ]),
            // A quiet live status capsule in the centre of the bar: the app's
            // own personality, always reflecting the real service state.
            row()
                .grow()
                .items_center()
                .justify_center()
                .children([row()
                    .gap(SP2)
                    .items_center()
                    .label("窗口状态")
                    .children([
                        div()
                            .w(6.0)
                            .h(6.0)
                            .rounded_full()
                            .shrink0()
                            .themed(|t, s| s.bg(t.accent)),
                        secondary_text(window_status(m)),
                    ])]),
            row().gap(SP2).items_center().shrink0().children([
                Element::<Msg>::from(
                    icon_button(toggle_icon)
                        .size(ControlSize::Sm)
                        .label(toggle_label)
                        .on_click(Msg::ToggleTheme),
                ),
                sync_badge(m),
            ]),
        ])
}

/// Fixed width of the title bar's sync slot. A constant width prevents the
/// centred status capsule and the theme button from shifting when the badge
/// changes state.
const SYNC_BADGE_W: f32 = 88.0;
/// Consider the data stale only after repeated 3s polls have failed.
const SYNC_STALE_SECS: u32 = 30;

#[derive(Clone, Copy, PartialEq, Eq)]
enum SyncTone {
    Quiet,
    Warning,
    Hidden,
}

/// A semantic sync indicator instead of a per-second countdown. The 1s clock
/// still ages `update_age_secs` for polling/staleness, but the label only
/// changes on a genuine state transition (synced → stale → synced), so normal
/// ticks cause neither text churn nor layout motion.
fn sync_badge(m: &Model) -> Element<Msg> {
    let (label, tone): (&'static str, SyncTone) = match m.screen {
        Screen::Main | Screen::Details => match m.update_age_secs {
            None => ("同步中…", SyncTone::Quiet),
            Some(age) if age >= SYNC_STALE_SECS => ("同步延迟", SyncTone::Warning),
            Some(_) => ("已同步", SyncTone::Quiet),
        },
        Screen::Connect => ("连接模式", SyncTone::Quiet),
        _ => ("", SyncTone::Hidden),
    };
    let dot: Element<Msg> = div()
        .w(6.0)
        .h(6.0)
        .rounded_full()
        .shrink0()
        .themed(move |t, s| match tone {
            SyncTone::Warning => s.bg(t.warning.solid),
            _ => s.bg(t.accent),
        });
    let text_el: Element<Msg> = text(label.to_owned())
        .size(TextSize::Sm)
        .weight(Weight::Medium)
        .themed(move |t, s| match tone {
            SyncTone::Warning => s.color(t.warning.text),
            _ => s.color(secondary_ink(t)),
        });
    row()
        .w(SYNC_BADGE_W)
        .gap(SP2)
        .items_center()
        .justify_end()
        .shrink0()
        .label("同步状态")
        .children(if tone == SyncTone::Hidden {
            vec![]
        } else {
            vec![dot, text_el]
        })
}

/// Short, real-time state shown in the title bar. Deliberately distinct from
/// the main screen's headline so assistive queries for the page title stay
/// unambiguous.
fn window_status(m: &Model) -> &'static str {
    match m.screen {
        Screen::Join => "准备加入",
        Screen::Consent => "阅读约定",
        _ => match status_of(m).1 {
            Status::Success => "网关在线",
            Status::Warning => "已暂停",
            Status::Danger => "已停止",
            _ => "正在连接",
        },
    }
}

/// Native macOS traffic-light metrics: 12px opaque circles at 8px spacing.
const TRAFFIC_LIGHT_EDGE: f32 = 12.0;
const TRAFFIC_LIGHT_GAP: f32 = 8.0;

/// A macOS window control: fill, rim and glyph colours are the platform's
/// own, not theme tokens — the lights read the same in either theme.
struct TrafficLight {
    fill: u32,
    rim: u32,
    glyph: u32,
    control: WindowControl,
    label: &'static str,
}

impl TrafficLight {
    const CLOSE: Self = Self {
        fill: 0xFF5F57,
        rim: 0xE0443E,
        glyph: 0x4C0000,
        control: WindowControl::Close,
        label: "关闭窗口",
    };
    const MINIMIZE: Self = Self {
        fill: 0xFEBC2E,
        rim: 0xDEA123,
        glyph: 0x5A3B00,
        control: WindowControl::Minimize,
        label: "最小化窗口",
    };
    const ZOOM: Self = Self {
        fill: 0x28C840,
        rim: 0x1AAB29,
        glyph: 0x004D11,
        control: WindowControl::Maximize,
        label: "最大化窗口",
    };
}

fn light_rgb(c: u32) -> Color {
    Color::from_rgb8((c >> 16) as u8, (c >> 8) as u8, c as u8)
}

/// Pixel-aligned hover glyphs drawn at the circle's own 12px grid. Scaling a
/// 24px Lucide stroke icon down to 7px left a ~0.5px line that looked blurry;
/// native glyphs are ~1.25px solid strokes on a 5px span.
fn traffic_glyph_path(control: WindowControl) -> BezPath {
    let mut p = BezPath::new();
    match control {
        WindowControl::Close => {
            p.move_to((3.6, 3.6));
            p.line_to((8.4, 8.4));
            p.move_to((8.4, 3.6));
            p.line_to((3.6, 8.4));
        }
        WindowControl::Minimize => {
            p.move_to((3.2, 6.0));
            p.line_to((8.8, 6.0));
        }
        WindowControl::Maximize => {
            p.extend(Rect::new(3.4, 3.4, 8.6, 8.6).to_path(0.1));
        }
    }
    p
}

/// One light: the runner performs its OS action on press (`window_control`).
/// The glyph (×, −, □) appears while the pointer is over it. The circle and
/// its 1px rim are vector paths rather than a rounded-rect + CSS border so
/// the edge stays crisp at native 12px, like an AppKit window control.
fn traffic_light(light: TrafficLight) -> Element<Msg> {
    let box_size = (TRAFFIC_LIGHT_EDGE as f64, TRAFFIC_LIGHT_EDGE as f64);
    let center = TRAFFIC_LIGHT_EDGE as f64 / 2.0;
    let mut disc = BezPath::new();
    disc.extend(Circle::new((center, center), 5.45).to_path(0.1));
    let mut rim = BezPath::new();
    rim.extend(Circle::new((center, center), 5.5).to_path(0.1));
    let glyph = path(traffic_glyph_path(light.control), box_size, Some(1.25))
        .color(light_rgb(light.glyph));
    div()
        .w(TRAFFIC_LIGHT_EDGE)
        .h(TRAFFIC_LIGHT_EDGE)
        .cursor(Cursor::Pointer)
        .semantics(Semantics::Button)
        .label(light.label)
        .window_control(light.control)
        .children([
            path(disc, box_size, None)
                .absolute()
                .top(0.0)
                .left(0.0)
                .color(light_rgb(light.fill)),
            path(rim, box_size, Some(1.0))
                .absolute()
                .top(0.0)
                .left(0.0)
                .color(light_rgb(light.rim)),
            div()
                .absolute()
                .top(0.0)
                .left(0.0)
                .w_full()
                .h_full()
                .items_center()
                .justify_center()
                .opacity(0.0)
                .hover(|s| s.opacity(1.0))
                .child(glyph),
        ])
}

fn footer(m: &Model) -> Element<Msg> {
    let _ = m;
    row()
        .id("footer")
        .w_full()
        .h(FOOTER_H)
        .px(SP5)
        .gap(SP2)
        .items_center()
        .shrink0()
        .themed(|t, s| glass_chrome(t, s).border_top(1.0, t.border_subtle))
        .children([
            icons::tint(icons::lock::<Msg>(), secondary_ink),
            secondary_text(PRIVACY_LINE),
        ])
}

/// Errors that belong to the platform-address field rather than the invite
/// field: the address is only marked invalid when the message points at it.
fn is_controller_error(m: &Model) -> bool {
    m.join_error
        .as_deref()
        .is_some_and(|e| e.contains("服务平台地址"))
}

/// The invite field is only marked invalid when the error is about the
/// invite itself. Clipboard failures belong to the paste action and service
/// failures are not field errors, so neither paints the input red.
fn is_invite_field_error(m: &Model) -> bool {
    m.join_error
        .as_deref()
        .is_some_and(|e| e.contains("邀请") && !e.contains("服务平台地址") && !e.contains("剪贴板"))
}

/// Width of an inline adornment slot: a square the field's height, so the
/// glyph or icon button sits on the text's optical centre.
const ADORN_SLOT: f32 = 36.0;

/// The quiet chain-link glyph leading an invite/address field.
fn input_affix() -> Element<Msg> {
    icons::tint(icons::link::<Msg>(), secondary_ink)
}

/// A labeled input with optional leading/trailing adornments. The kit's
/// `prefix`/`suffix` builders move the label onto the wrapper, which leaves
/// the input itself nameless; layering the slots here keeps the accessible
/// name on the `TextInput` role.
fn input_with_adornments(
    input: Element<Msg>,
    label: &str,
    leading: Option<Element<Msg>>,
    trailing: Option<Element<Msg>>,
) -> Element<Msg> {
    let mut input = input.w_full().label(label);
    if leading.is_some() {
        input = input.pl(ADORN_SLOT);
    }
    if trailing.is_some() {
        input = input.pr(ADORN_SLOT);
    }
    let mut layers = vec![input];
    if let Some(icon) = leading {
        layers.push(
            row()
                .absolute()
                .left(0.0)
                .top(0.0)
                .bottom(0.0)
                .w(ADORN_SLOT)
                .items_center()
                .justify_center()
                .children([icon]),
        );
    }
    if let Some(control) = trailing {
        layers.push(
            row()
                .absolute()
                .right(0.0)
                .top(0.0)
                .bottom(0.0)
                .w(ADORN_SLOT)
                .items_center()
                .justify_center()
                .children([control]),
        );
    }
    stack().w_full().shrink0().children(layers)
}

fn join_view(m: &Model) -> Element<Msg> {
    let controller_bad = is_controller_error(m);
    let invite_bad = is_invite_field_error(m);

    // The clear affordance appears only once there is something to clear,
    // so an empty field stays quiet and keeps its full text width.
    let clear_invite = (!m.invite.is_empty()).then(|| {
        Element::<Msg>::from(
            icon_button(icons::x::<Msg>())
                .size(ControlSize::Sm)
                .label("清空邀请码")
                .disabled(m.busy.is_some())
                .on_click(Msg::ClearInvite),
        )
    });
    let invite_input = input_with_adornments(
        Element::from(
            text_input(m.invite.clone())
                .placeholder("粘贴邀请码或完整邀请链接")
                .invalid(invite_bad)
                .on_submit(Msg::GoConsent)
                .on_input(Msg::InviteInput),
        )
        .focus_on(m.join_focus),
        "邀请码或邀请链接",
        Some(input_affix()),
        clear_invite,
    );
    let controller_input = input_with_adornments(
        Element::from(
            text_input(m.controller_url.clone())
                .placeholder("https://...")
                .invalid(controller_bad)
                .on_input(Msg::ControllerInput),
        ),
        "服务平台地址",
        Some(input_affix()),
        None,
    );

    let mut fields: Vec<Element<Msg>> = Vec::new();
    if let Some(notice) = &m.notice {
        fields.push(success_banner(notice));
    }
    // The empty-field hint stays put while typing (no layout jump) and tells
    // a first-time user what both accepted forms do.
    fields.push(
        col().w_full().gap(SP1).children([
            text("邀请码或邀请链接")
                .size(TextSize::Sm)
                .weight(Weight::Medium),
            invite_input,
            secondary_text("已预置服务平台，粘贴邀请码即可；完整链接会自动识别"),
        ]),
    );
    fields.push(
        row()
            .gap(SP2)
            .items_center()
            .children([Element::<Msg>::from(
                icon_action(icons::copy::<Msg>(), "粘贴")
                    .variant(ButtonVariant::Secondary)
                    .disabled(m.busy.is_some())
                    .on_click(Msg::PasteInvite),
            )]),
    );
    if m.show_controller {
        fields.push(field("服务平台地址", controller_input));
        fields.push(
            row().children([Element::<Msg>::from(
                icon_action(icons::chevron_up::<Msg>(), "收起平台地址")
                    .variant(ButtonVariant::Ghost)
                    .on_click(Msg::ToggleController),
            )]),
        );
    } else if !m.controller_url.trim().is_empty() {
        fields.push(
            row().w_full().gap(SP3).items_center().children([
                secondary_text(&format!("服务平台：{}", m.controller_url.trim())).grow(),
                Element::<Msg>::from(
                    icon_action(icons::pencil::<Msg>(), "修改")
                        .variant(ButtonVariant::Ghost)
                        .on_click(Msg::ToggleController),
                ),
            ]),
        );
    }
    if let Some(err) = &m.join_error {
        fields.push(error_banner(err));
    }
    fields.push(
        row().gap(SP3).children([Element::<Msg>::from(
            icon_action(icons::arrow_right::<Msg>(), "继续")
                .size(ControlSize::Lg)
                .disabled(m.busy.is_some())
                .on_click(Msg::GoConsent),
        )]),
    );

    col().w_full().max_w(PAGE_MAX_W).gap(SP5).children([
        atmosphere::hero_art::<Msg>("粘贴邀请码，开始使用", "无需注册，一分钟完成"),
        col().gap(SP4).children(fields),
    ])
}

fn consent_view(m: &Model) -> Element<Msg> {
    let joining = m.busy == Some(Busy::Join);
    let blocked = m.busy.is_some();
    let mut children: Vec<Element<Msg>> = vec![
        col().gap(SP2).children([
            page_title("三条说明，一分钟读完").autofocus(),
            secondary_text("看清共享边界，再决定是否继续"),
        ]),
        col().w_full().gap(SP3).children([
            consent_promise(
                icons::share_2::<Msg>(),
                "共享什么",
                "住宅贡献使用家庭宽带。地区试点需另行同意。",
            ),
            consent_promise(
                icons::lock::<Msg>(),
                "不会做什么",
                "不扫描局域网、不读浏览记录、不需要管理员权限。",
            ),
            consent_promise(
                icons::log_out::<Msg>(),
                "怎么退出",
                "随时暂停，或一键退出并清除本机配置。",
            ),
        ]),
        secondary_text("自己的设备不产生积分；积分仅限平台内使用，不可转让或兑换现金。"),
        terms_readiness(m),
    ];
    if let Some(err) = &m.join_error {
        children.push(error_banner(err));
    }
    if joining {
        children.push(row().live().gap(SP2).items_center().children([
            spinner().w(icons::ICON_SM).h(icons::ICON_SM),
            secondary_text("正在入网，请稍候…"),
        ]));
    }
    children.push(
        row().gap(SP3).items_center().children([
            Element::<Msg>::from(
                icon_action(icons::check::<Msg>(), "同意并开启")
                    .size(ControlSize::Lg)
                    .loading(joining)
                    .disabled(blocked)
                    .on_click(Msg::AcceptAndJoin),
            ),
            Element::<Msg>::from(
                icon_action(icons::arrow_left::<Msg>(), "返回")
                    .variant(ButtonVariant::Secondary)
                    .disabled(blocked)
                    .on_click(Msg::GoJoin),
            ),
        ]),
    );
    col().w_full().max_w(PAGE_MAX_W).gap(SP4).children(children)
}

/// Shows the exact agreement/terms versions the server would record, fetched
/// before the user clicks agree. Falls back to a plain explanation if the
/// platform cannot be reached yet.
fn terms_readiness(m: &Model) -> Element<Msg> {
    if let Some(terms) = &m.terms {
        return row().w_full().live().gap(SP2).items_start().children([
            row()
                .h(20.0)
                .items_center()
                .shrink0()
                .children([icons::tint(icons::file::<Msg>(), |t| t.accent_text)]),
            col().gap(2.0).children([
                text("本次同意将记录的版本")
                    .size(TextSize::Sm)
                    .weight(Weight::Medium),
                secondary_text(&format!(
                    "贡献者协议 {} · 平台条款 {}",
                    terms.agreement_version, terms.terms_version
                )),
            ]),
        ]);
    }
    if m.terms_loading {
        return row()
            .w_full()
            .live()
            .label("正在获取当前条款版本…")
            .gap(SP2)
            .items_start()
            .children([
                row()
                    .h(20.0)
                    .items_center()
                    .shrink0()
                    .children([icons::tint(icons::file::<Msg>(), |t| t.accent_text)]),
                col().gap(2.0).children([
                    text("本次同意将记录的版本")
                        .size(TextSize::Sm)
                        .weight(Weight::Medium),
                    row()
                        .min_h(TEXT_LINE_H)
                        .items_center()
                        .children([skeleton(TERMS_SKELETON_W, TEXT_SKELETON_H)]),
                ]),
            ]);
    }
    if let Some(err) = &m.terms_error {
        // The failed lookup stays retryable in place; once it succeeds the
        // row swaps to the exact versions that will be recorded.
        return row().w_full().live().gap(SP2).items_start().children([
            row()
                .h(20.0)
                .items_center()
                .shrink0()
                .children([icons::tint(icons::triangle_alert::<Msg>(), secondary_ink)]),
            secondary_text(err).grow(),
            Element::from(
                icon_action(icons::refresh_cw::<Msg>(), "重新获取")
                    .variant(ButtonVariant::Ghost)
                    .size(ControlSize::Sm)
                    .disabled(m.busy.is_some())
                    .on_click(Msg::RetryTerms),
            ),
        ]);
    }
    div()
}

fn main_view(m: &Model) -> Element<Msg> {
    let (label, st) = status_of(m);
    let live = m.edge_status.as_ref();
    let running = live.is_some_and(|s| s.running);
    let paused = live.is_some_and(|s| s.paused);
    let switch_disabled = m.busy.is_some() || !running || live.is_some_and(|s| s.remote_paused);

    let mut switch_side: Vec<Element<Msg>> = vec![switch(running && !paused)
        .label("贡献开关")
        .disabled(switch_disabled)
        .on_toggle(Msg::TogglePause)
        .into()];
    if m.busy == Some(Busy::Toggle) {
        switch_side.push(secondary_text("正在切换…"));
    }

    let headline = if !running {
        "未运行"
    } else if paused {
        "已暂停"
    } else if live.is_some_and(|s| s.connected && s.active_streams > 0) {
        "转发中"
    } else {
        "服务运行中"
    };
    let mut title = page_title(headline);
    if !m.confirm_opt_out {
        title = title.autofocus();
    }
    let mut children: Vec<Element<Msg>> = vec![col()
        .gap(SP2)
        .children([title, secondary_text("后台安静运行，随时可停")])];
    // A paused or reconnecting edge explains itself next to the status line,
    // so the quiet state never looks like missing data or a failure.
    let status_hint = match live {
        Some(s) if s.running && s.remote_paused => Some("请在门户查看授权和网络状态"),
        Some(s) if s.running && s.paused => Some("打开右侧开关即可继续"),
        Some(s) if s.running && !s.connected => Some("稍候会自动刷新"),
        _ => None,
    };
    let mut status_line: Vec<Element<Msg>> = vec![
        badge_dot(st),
        text(label).size(TextSize::Base).weight(Weight::Medium),
    ];
    if let Some(hint) = status_hint {
        status_line.push(secondary_text(hint));
    }
    children.push(
        row()
            .w_full()
            .surface(Surface::Card)
            .themed(card_style)
            .p(CARD_PAD)
            .justify_between()
            .items_center()
            .gap(SP4)
            .children([
                col().live().gap(SP1).children([
                    secondary_text("运行状态"),
                    row().gap(SP2).items_center().children(status_line),
                ]),
                col().gap(SP1).items_end().children(switch_side),
            ]),
    );
    if let Some(banner) = service_banner(m) {
        children.push(banner);
    }

    let loaded = m.wallet_loaded;
    // Before the first wallet response the numbers are unknown, not zero:
    // reserve their exact line height with shimmering skeletons and announce
    // the wait once for the whole row rather than once per card.
    let wallet_loading = !loaded && m.wallet_error.is_none();
    let wallet_unreadable = !loaded && m.wallet_error.is_some();
    let value = |amount: i64| loaded.then_some(amount);
    // Zero values say what is missing instead of restating the card label,
    // and a wallet that failed before its first read says so rather than
    // hinting that the unavailable number is already usable.
    let hints = if wallet_unreadable {
        ("暂时读取不到", "暂时读取不到", "暂时读取不到")
    } else if loaded {
        (
            if m.wallet.available == 0 {
                "还没有可用积分"
            } else {
                "现在就能用"
            },
            if m.wallet.pending == 0 {
                "暂无冻结积分"
            } else {
                "冻结中"
            },
            if m.wallet.today_contributed == 0 {
                "今天还没有贡献"
            } else {
                "今日新获得"
            },
        )
    } else {
        ("现在就能用", "冻结中", "今日新获得")
    };
    let cards = row().w_full().gap(CARD_GAP).children([
        metric_card(
            "可用积分",
            value(m.wallet.available),
            wallet_loading,
            hints.0,
            true,
            Some(trend_widget(m)),
        ),
        metric_card(
            "明日可用",
            value(m.wallet.pending),
            wallet_loading,
            hints.1,
            false,
            None,
        ),
        metric_card(
            "今日贡献",
            value(m.wallet.today_contributed),
            wallet_loading,
            hints.2,
            false,
            None,
        ),
    ]);
    children.push(if wallet_loading {
        cards.live().label("正在读取积分…")
    } else {
        cards
    });
    if let Some(note) = wallet_note(m) {
        children.push(note);
    }
    if let Some(err) = &m.wallet_error {
        children.push(wallet_error_banner(err));
    }

    children.push(
        row()
            .w_full()
            .justify_between()
            .items_center()
            .gap(SP3)
            .children([
                row().gap(SP3).children([
                    Element::<Msg>::from(
                        icon_action(icons::file::<Msg>(), "查看明细")
                            .variant(ButtonVariant::Secondary)
                            .disabled(m.busy.is_some())
                            .on_click(Msg::GoDetails),
                    ),
                    Element::<Msg>::from(
                        icon_action(icons::link::<Msg>(), "连接模式")
                            .variant(ButtonVariant::Primary)
                            .disabled(m.busy.is_some())
                            .on_click(Msg::GoConnect),
                    ),
                ]),
                logout_action(m),
            ]),
    );
    if !m.confirm_opt_out {
        if let Some(err) = &m.action_error {
            children.push(error_banner(err));
        }
    }

    col()
        .w_full()
        .max_w(PAGE_MAX_W)
        .gap(STACK_GAP)
        .children(children)
}

/// One of the three headline numbers: muted label, large tabular value with
/// a smaller unit, and a short hint. The primary card carries the accent.
fn metric_card(
    label: &str,
    value: Option<i64>,
    loading: bool,
    hint: &str,
    primary: bool,
    trend: Option<Element<Msg>>,
) -> Element<Msg> {
    let value_el: Element<Msg> = match value {
        Some(amount) => {
            let headline = rich_text([
                span(amount.max(0).to_string())
                    .size_px(NUMBER_PX)
                    .weight(Weight::Semibold),
                span(" 分").size_px(UNIT_PX).weight(Weight::Medium),
            ])
            .tabular();
            if primary {
                headline.themed(|t, s| s.color(t.accent_text))
            } else {
                headline.themed(|t, s| s.color(t.text))
            }
        }
        // Skeleton and em dash both sit in a fixed-height line box exactly as
        // tall as the real number, so the card height never changes.
        None if loading => row()
            .min_h(METRIC_LINE_H)
            .items_center()
            .children([skeleton(METRIC_SKELETON_W, METRIC_SKELETON_H)]),
        None => row()
            .min_h(METRIC_LINE_H)
            .items_center()
            .children([text("—")
                .size(TextSize::Xl3)
                .weight(Weight::Medium)
                .themed(|t, s| s.color(secondary_ink(t)))]),
    };
    let label_el = if primary {
        row()
            .gap(SP2)
            .items_center()
            .children([
                icons::tint(icons::share_2::<Msg>(), |t| t.accent_text),
                secondary_text(label),
            ])
    } else {
        secondary_text(label)
    };
    let card = if primary {
        accent_panel::<Msg>(CARD_PAD, SP1).grow().w(0.0)
    } else {
        panel::<Msg>(CARD_PAD, SP1).w(140.0).shrink0()
    };
    let left = col().gap(SP1).children([label_el, value_el, secondary_text(hint)]);
    let body = match trend {
        Some(trend) => row()
            .w_full()
            .items_center()
            .justify_between()
            .gap(SP2)
            .children([left, trend]),
        None => left,
    };
    card.children([body])
}

/// Plain-language explanation of how the numbers fit together, or a loading
/// note before the first wallet response.
fn wallet_note(m: &Model) -> Option<Element<Msg>> {
    if !m.wallet_loaded {
        if m.wallet_error.is_some() {
            return None;
        }
        // The accessible loading status lives on the cards row above; this is
        // the visual placeholder line at the same height as the real note.
        return Some(
            row()
                .w_full()
                .min_h(TEXT_LINE_H)
                .items_center()
                .children([skeleton(NOTE_SKELETON_W, TEXT_SKELETON_H)]),
        );
    }
    let wallet = &m.wallet;
    let available = wallet.available.max(0);
    let pending = wallet.pending.max(0);
    let hold = wallet.hold.max(0);
    let balance = wallet.balance.max(0);
    let total_earned = wallet.total_earned.max(0);
    if available == 0 && pending == 0 && hold == 0 && balance == 0 && total_earned == 0 {
        return Some(secondary_text(
            "还没有积分入账。有人通过你的网络转发流量后，积分会出现在这里；新增积分约一天解冻后可用。",
        ));
    }
    let mut parts = vec![format!("可用 {available} 分")];
    if pending > 0 {
        parts.push(format!("冻结中 {pending} 分"));
    }
    if hold > 0 {
        parts.push(format!("暂扣中 {hold} 分"));
    }
    let mut note = format!(
        "{} = 当前积分总额 {balance} 分；累计获得 {total_earned} 分。",
        parts.join(" + ")
    );
    if pending > 0 {
        note.push_str("冻结中的积分约一天后自动转为可用。");
    }
    Some(secondary_text(&note))
}

/// Fixed size of the sparkline nested beside the primary metric, so it never
/// changes the card height or pushes the action row down.
const TREND_CHART_W: f32 = 148.0;
const TREND_CHART_H: f32 = 26.0;

/// Quiet 7-day contribution sparkline fed by the platform's daily statements.
/// No history is fabricated while data is loading or unavailable.
fn trend_widget(m: &Model) -> Element<Msg> {
    let today = utc_today_days();
    let chart: Element<Msg> = match m.statements.as_ref() {
        Some(view) if !view.periods.is_empty() => {
            let series = view.seven_day_series(today);
            atmosphere::trend_sparkline(&series, (TREND_CHART_W as f64, TREND_CHART_H as f64))
        }
        _ => row()
            .w(TREND_CHART_W)
            .h(TREND_CHART_H)
            .items_center()
            .justify_end()
            .shrink0()
            .children([skeleton(TREND_CHART_W * 0.75, 8.0)]),
    };
    col()
        .gap(SP1)
        .items_end()
        .children([secondary_text("近 7 日趋势 · 仅你可见"), chart])
}

/// A details value that may still be loading.
enum DetailValue {
    Text(String),
    Loading,
}

fn collab_section(m: &Model) -> Element<Msg> {
    let running = m.collab.is_some();
    let mut rows = vec![secondary_text(
        "在本机浏览器中选择可信设备、传送文件和处理图片。与网络贡献分开授权。",
    )];
    if running {
        rows.push(secondary_text(
            "协同服务运行中。关闭网页后仍可接收，请在此停止。",
        ));
    } else {
        rows.push(
            Element::<Msg>::from(
                text_input(m.collab_ip.clone())
                    .placeholder("本机 Wi-Fi IPv4 地址")
                    .on_input(Msg::CollabIp),
            )
            .id("collab-bind"),
        );
    }
    let label = if m.collab_starting {
        "正在打开…"
    } else if running {
        "重开面板"
    } else {
        "打开协同面板"
    };
    let mut actions = vec![Element::<Msg>::from(
        icon_action(icons::external_link::<Msg>(), label)
            .variant(ButtonVariant::Secondary)
            .disabled(m.collab_starting || (!running && m.collab_ip.trim().is_empty()))
            .on_click(Msg::OpenCollab),
    )
    .id("collab-open")];
    if running {
        actions.push(Element::<Msg>::from(
            icon_action(icons::x::<Msg>(), "停止协同")
                .variant(ButtonVariant::Secondary)
                .disabled(m.collab_starting)
                .on_click(Msg::StopCollab),
        ));
    }
    rows.push(row().items_center().gap(SP2).children(actions));
    section("局域网设备协同", rows)
}
fn details_view(m: &Model) -> Element<Msg> {
    let st = m.edge_status.as_ref();
    let wallet_loading = !m.wallet_loaded && m.wallet_error.is_none();
    let status_loading = !m.status_checked;
    let egress = match st {
        Some(s) => DetailValue::Text(s.egress_ip.clone().unwrap_or_else(|| "等待上报".into())),
        None if m.waiting_service || m.busy == Some(Busy::Service) => {
            DetailValue::Text("正在启动".into())
        }
        None if status_loading => DetailValue::Loading,
        None => DetailValue::Text("未运行".into()),
    };
    let traffic = match st {
        Some(s) => DetailValue::Text(format!("{:.1} MiB", s.bytes_relayed as f64 / 1_048_576.0)),
        None if m.waiting_service || m.busy == Some(Busy::Service) => {
            DetailValue::Text("正在启动".into())
        }
        None if status_loading => DetailValue::Loading,
        None => DetailValue::Text("未运行".into()),
    };
    let score = |value: i64| -> DetailValue {
        if m.wallet_loaded {
            DetailValue::Text(format!("{} 分", value.max(0)))
        } else if wallet_loading {
            DetailValue::Loading
        } else {
            DetailValue::Text("—".into())
        }
    };
    let cfg = m.config.as_ref();
    let owner = cfg.map(|c| c.owner_id.as_str()).unwrap_or("未知");
    let edge = cfg.map(|c| c.edge_id.as_str()).unwrap_or("未知");
    let short_edge = edge.get(..8).unwrap_or(edge).to_owned();
    let agreement = cfg
        .map(|c| c.agreement_version.trim())
        .filter(|v| !v.is_empty())
        .unwrap_or("—");
    let terms = cfg
        .map(|c| c.terms_version.trim())
        .filter(|v| !v.is_empty())
        .unwrap_or("—");

    let mut title = page_title("贡献明细");
    if !m.confirm_opt_out {
        title = title.autofocus();
    }
    let mut children: Vec<Element<Msg>> = vec![title];
    // The details page carries the same service state panel, so a stopped
    // service can be restarted here without going back to the overview.
    if let Some(panel) = service_banner(m) {
        children.push(panel);
    }
    if let Some(err) = &m.wallet_error {
        children.push(wallet_error_banner(err));
    }
    children.push(section(
        "积分与流量",
        vec![
            detail_row("可用积分", score(m.wallet.available)),
            detail_row("明日可用（冻结中）", score(m.wallet.pending)),
            detail_row("今日贡献", score(m.wallet.today_contributed)),
            detail_row("累计获得", score(m.wallet.total_earned)),
            detail_row("当前积分总额", score(m.wallet.balance)),
            detail_row("本次转发（服务启动以来）", traffic),
        ],
    ));
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    if let Some((live, g)) = st
        .filter(|s| s.running && s.edge_id == edge && s.owner_id == owner)
        .and_then(|s| s.geo.as_ref().filter(|g| g.current(now)).map(|g| (s, g)))
    {
        let kind = match g.kind.as_str() {
            "business" => "企业网络",
            "datacenter" => "数据中心",
            "residential" => "家庭宽带",
            _ => "类型未识别",
        };
        let residential = if g.kind == "residential" {
            "类型匹配，资格另审"
        } else {
            "不满足住宅筛选"
        };
        let verified = g
            .verified_at
            .and_then(|at| time::OffsetDateTime::from_unix_timestamp(at.try_into().ok()?).ok())
            .map(|at| {
                format!(
                    "{} {:02}:{:02}:{:02} UTC",
                    at.date(),
                    at.hour(),
                    at.minute(),
                    at.second()
                )
            })
            .unwrap_or_else(|| "—".into());
        // A hold closes admission immediately. Existing streams can still be
        // draining until the status writer confirms paused with zero streams.
        let pending = live.remote_paused && (!live.paused || live.active_streams != 0);
        let pause = if pending {
            "等待设备确认"
        } else if live.remote_paused {
            "远程已暂停"
        } else if live.paused {
            "本机已暂停"
        } else {
            "未暂停"
        };
        let admission = match g.admission.as_str() {
            _ if pending => "等待设备确认",
            _ if live.paused => "已暂停",
            "closed" => "地区试点未开放",
            "consent_required" => "需单独同意",
            "unverified" => "地区待核验",
            "ready" if !live.connected => "连接待确认",
            "ready" => "可参与受控测试",
            "paused" => "已暂停",
            _ => "暂不可用",
        };
        children.push(section(
            "通用地区出口试点",
            vec![
                detail_row(
                    "出口地区",
                    DetailValue::Text(g.country.as_deref().unwrap_or("地区待核验").into()),
                ),
                detail_row("网络类型", DetailValue::Text(kind.into())),
                detail_row("核验时间", DetailValue::Text(verified)),
                detail_row("住宅限定", DetailValue::Text(residential.into())),
                detail_row("暂停状态", DetailValue::Text(pause.into())),
                detail_row(
                    "设备同意",
                    DetailValue::Text(
                        if g.consented {
                            "已同意"
                        } else {
                            "未加入"
                        }
                        .into(),
                    ),
                ),
                detail_row("服务状态", DetailValue::Text(admission.into())),
                detail_row("试点积分", DetailValue::Text("不计积分".into())),
                secondary_text("仅限指定目标。云主机公网出流可能产生费用，可在手机门户撤回同意。"),
            ],
        ));
    }
    children.push(section(
        "设备与授权",
        vec![
            detail_row("当前出口", egress),
            detail_row("设备编号", DetailValue::Text(short_edge)),
            detail_row("账户", DetailValue::Text(owner.to_owned())),
            detail_row("同意的协议版本", DetailValue::Text(agreement.to_owned())),
            detail_row("同意的条款版本", DetailValue::Text(terms.to_owned())),
        ],
    ));
    if let Some(supplement) = cfg
        .and_then(|c| c.consent_text.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        children.push(section(
            "平台补充条款",
            vec![text(supplement.to_owned()).size(TextSize::Sm)],
        ));
    }
    if let Some(url) = cfg
        .and_then(|c| c.tos_url.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        children.push(row().gap(SP2).items_center().children([
            secondary_text("条款链接"),
            Element::<Msg>::from(
                hyperlink("打开平台条款网页").on_click(Msg::OpenTos(url.to_owned())),
            ),
            icons::tint(icons::external_link::<Msg>(), |t| t.accent_text),
        ]));
    }

    let blocked = m.busy.is_some();
    children.push(section("跨设备查看", pairing_rows(m)));
    children.push(
        row().gap(SP3).children([Element::<Msg>::from(
            icon_action(
                icons::share_2::<Msg>(),
                if m.busy == Some(Busy::Pairing) {
                    "正在生成配对码…"
                } else {
                    "生成配对码"
                },
            )
            .variant(ButtonVariant::Primary)
            .disabled(blocked)
            .on_click(Msg::IssuePairingCode),
        )]),
    );
    children.push(collab_section(m));
    children.push(section("邀请好友", self_invite_rows(m)));
    children.push(
        row().gap(SP3).children([Element::<Msg>::from(
            icon_action(
                icons::link::<Msg>(),
                if m.busy == Some(Busy::SelfInvite) {
                    "正在生成邀请码…"
                } else {
                    "生成邀请码"
                },
            )
            .variant(ButtonVariant::Primary)
            .disabled(blocked || !m.self_invite_limits.as_ref().is_some_and(|l| l.eligible))
            .on_click(Msg::IssueSelfInvite),
        )]),
    );
    children.push(
        row().gap(SP3).children([
            Element::<Msg>::from(
                icon_action(icons::arrow_left::<Msg>(), "返回")
                    .variant(ButtonVariant::Secondary)
                    .disabled(blocked)
                    .on_click(Msg::GoMain),
            ),
            logout_action(m),
        ]),
    );
    if !m.confirm_opt_out {
        if let Some(err) = &m.action_error {
            children.push(error_banner(err));
        }
    }
    col().w_full().max_w(PAGE_MAX_W).gap(SP3).children(children)
}

/// Desktop consumer mode: quota transfer, one-time credential management,
/// optional OS proxy switch (with loopback auth forwarding) and daily usage.
/// Never installs a TUN adapter or requests router/admin changes.
fn connect_view(m: &Model) -> Element<Msg> {
    let blocked = m.busy.is_some();
    let conn = m.connection.as_ref();
    let usage = m.usage.as_ref();
    let local = m.consumer_state.as_ref();
    let configured = conn.is_some_and(|c| c.configured && c.consumption_enabled);
    let endpoint = conn
        .map(|c| c.endpoint.as_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("<YOUR_ENDPOINT>");
    let port = conn.map_or(443, |c| c.port);

    let mut children: Vec<Element<Msg>> = vec![
        page_title("使用网络").autofocus(),
        secondary_text("用贡献积分连接，或让浏览器直接使用"),
    ];

    if let Some(version) = &m.consumer_terms_required {
        children.push(state_panel(
            PanelTone::Accent,
            icons::info::<Msg>(),
            "平台条款已更新",
            "请阅读并确认最新条款后，再继续使用连接模式。",
            Some(Element::<Msg>::from(
                icon_action(icons::check::<Msg>(), "我已阅读并同意")
                    .variant(ButtonVariant::Primary)
                    .loading(m.busy == Some(Busy::Consumer))
                    .disabled(blocked)
                    .on_click(Msg::ConsumerAcceptTerms),
            )),
        ));
        let version_line = format!("待确认版本：{version}");
        children.push(secondary_text(&version_line));
    }
    if let Some(err) = &m.consumer_error {
        children.push(error_banner(err));
    }
    if let Some(notice) = &m.consumer_notice {
        children.push(success_banner(notice));
    }

    let status = if !configured {
        "暂未开放消费"
    } else if local.is_some_and(|s| s.has_secret()) {
        "已就绪"
    } else {
        "等待签发凭证"
    };
    let credential_label = local
        .filter(|s| s.has_secret())
        .map(|s| shorten_id(&s.proxy_user));
    children.push(section(
        "连接状态",
        vec![
            detail_row("状态", DetailValue::Text(status.to_owned())),
            detail_row(
                "入口",
                DetailValue::Text(if configured {
                    format!("{endpoint}:{port}")
                } else {
                    "—".into()
                }),
            ),
            detail_row(
                "本机代理用户名",
                DetailValue::Text(credential_label.unwrap_or_else(|| "尚未保存".into())),
            ),
            detail_row(
                "系统代理",
                DetailValue::Text(if m.system_proxy_enabled {
                    m.local_proxy_addr
                        .map(|addr| format!("已开启 · {addr}（本机转发）"))
                        .unwrap_or_else(|| "已开启".into())
                } else {
                    "未开启".into()
                }),
            ),
        ],
    ));

    let mut proxy_rows: Vec<Element<Msg>> = vec![];
    if !crate::system_proxy::supported() {
        proxy_rows.push(secondary_text(&crate::system_proxy::manual_instructions(
            endpoint, port,
        )));
    } else if m.confirm_system_proxy {
        proxy_rows.push(state_panel(
            PanelTone::Accent,
            icons::info::<Msg>(),
            "开启系统代理前请确认",
            "开启后自动接管本机代理，可一键还原；本机与内网地址直通，不读取浏览记录，不安装虚拟网卡。",
            None,
        ));
        proxy_rows.push(
            row().gap(SP2).children([
                Element::<Msg>::from(
                    icon_action(icons::check::<Msg>(), "确认开启")
                        .variant(ButtonVariant::Primary)
                        .loading(m.busy == Some(Busy::SystemProxy))
                        .disabled(blocked)
                        .on_click(Msg::ConsumerSystemProxyEnable),
                ),
                Element::<Msg>::from(
                    icon_action(icons::x::<Msg>(), "取消")
                        .variant(ButtonVariant::Secondary)
                        .disabled(blocked)
                        .on_click(Msg::ConsumerSystemProxyCancel),
                ),
            ]),
        );
    } else if m.system_proxy_enabled {
        proxy_rows.push(secondary_text(
            "已开启，本机与内网地址直通，随时可一键还原。",
        ));
        proxy_rows.push(Element::<Msg>::from(
            icon_action(icons::x::<Msg>(), "断开系统代理")
                .variant(ButtonVariant::Secondary)
                .disabled(blocked)
                .on_click(Msg::ConsumerSystemProxyDisable),
        ));
    } else {
        proxy_rows.push(secondary_text(
            "默认关闭。开启后将通过本机回环端口自动完成代理认证，方便浏览器直接使用；不修改路由器、不安装虚拟网卡。",
        ));
        proxy_rows.push(Element::<Msg>::from(
            icon_action(icons::link::<Msg>(), "开启系统代理")
                .variant(ButtonVariant::Secondary)
                .disabled(blocked || !configured || !local.is_some_and(|s| s.has_secret()))
                .on_click(Msg::ConsumerSystemProxyPrompt),
        ));
    }
    children.push(section("系统代理", proxy_rows));

    let mut routing_rows: Vec<Element<Msg>> = vec![secondary_text(
        "仅作用于本机，不上传平台；直连地址不经过平台，也不消耗积分。",
    )];
    if let Some(local_state) = local {
        let routing = &local_state.routing;
        routing_rows.push(
            row().gap(SP2).children([
                Element::<Msg>::from(
                    icon_action(icons::check::<Msg>(), "内网直通（默认）")
                        .variant(if routing.mode == RoutingMode::BypassOnly {
                            ButtonVariant::Primary
                        } else {
                            ButtonVariant::Secondary
                        })
                        .disabled(blocked || routing.mode == RoutingMode::BypassOnly)
                        .on_click(Msg::ConsumerRoutingMode(RoutingMode::BypassOnly)),
                ),
                Element::<Msg>::from(
                    icon_action(icons::link::<Msg>(), "自定义直连域名")
                        .variant(if routing.mode == RoutingMode::CustomDirect {
                            ButtonVariant::Primary
                        } else {
                            ButtonVariant::Secondary
                        })
                        .disabled(blocked || routing.mode == RoutingMode::CustomDirect)
                        .on_click(Msg::ConsumerRoutingMode(RoutingMode::CustomDirect)),
                ),
            ]),
        );
        if routing.mode == RoutingMode::CustomDirect {
            routing_rows.push(secondary_text(&format!(
                "命中以下域名后缀及其子域名时直连，最多 {MAX_DIRECT_SUFFIXES} 条；仅支持域名后缀，不含 IP："
            )));
            for suffix in &routing.direct_suffixes {
                routing_rows.push(
                    row().w_full().gap(SP2).items_center().children([
                        secondary_text(&format!("*.{suffix}")).grow(),
                        Element::<Msg>::from(
                            icon_action(icons::x::<Msg>(), "移除")
                                .variant(ButtonVariant::Ghost)
                                .disabled(blocked)
                                .on_click(Msg::ConsumerDirectSuffixRemove(suffix.clone())),
                        ),
                    ]),
                );
            }
            if routing.direct_suffixes.is_empty() {
                routing_rows.push(secondary_text("尚未添加直连域名；当前仍全部经平台代理。"));
            }
            routing_rows.push(
                row().w_full().gap(SP2).items_center().children([
                    Element::<Msg>::from(
                        text_input(m.direct_suffix_input.clone())
                            .placeholder("例如 example.com")
                            .on_submit(Msg::ConsumerDirectSuffixAdd(m.direct_suffix_input.clone()))
                            .on_input(Msg::ConsumerDirectSuffixInput),
                    )
                    .grow(),
                    Element::<Msg>::from(
                        icon_action(icons::check::<Msg>(), "添加直连域名")
                            .variant(ButtonVariant::Secondary)
                            .disabled(blocked)
                            .on_click(Msg::ConsumerDirectSuffixAdd(m.direct_suffix_input.clone())),
                    ),
                ]),
            );
        }
    }
    children.push(section("本机路由范围", routing_rows));

    let available = m.wallet_loaded.then_some(m.wallet.available);
    let consumer_available = conn
        .and_then(|c| c.credentials.first())
        .map(|c| format!("{} 分", c.available_points));
    children.push(section(
        "积分划转",
        vec![
            detail_row(
                "贡献账户可用",
                DetailValue::Text(available.map_or_else(|| "—".into(), |v| format!("{v} 分"))),
            ),
            detail_row(
                "消费凭证可用",
                DetailValue::Text(consumer_available.unwrap_or_else(|| "—".into())),
            ),
            row().w_full().gap(SP2).items_center().children([
                Element::<Msg>::from(
                    text_input(m.transfer_amount.clone())
                        .placeholder("划转积分（正整数）")
                        .on_submit(Msg::ConsumerTransfer)
                        .on_input(Msg::ConsumerTransferAmount),
                )
                .grow(),
                Element::<Msg>::from(
                    icon_action(icons::arrow_right::<Msg>(), "划转额度")
                        .variant(ButtonVariant::Secondary)
                        .disabled(blocked || !configured)
                        .on_click(Msg::ConsumerTransfer),
                ),
            ]),
        ],
    ));

    let active_hash = local
        .filter(|s| !s.credential_hash.is_empty())
        .map(|s| s.credential_hash.clone())
        .or_else(|| {
            conn.and_then(|c| {
                c.credentials
                    .first()
                    .map(|cred| cred.credential_hash.clone())
            })
        });
    let mut cred_rows: Vec<Element<Msg>> = vec![secondary_text(
        "代理密码只在签发或轮换时一次性写入本机 0600 配置；如需在 Clash/Mihomo 中使用，请点「复制连接配置」。",
    )];
    if let Some(c) = conn {
        for cred in &c.credentials {
            cred_rows.push(detail_row(
                &cred.label,
                DetailValue::Text(format!(
                    "{} 分 · {}",
                    cred.available_points,
                    if cred.can_dial { "可用" } else { "已停用" }
                )),
            ));
        }
    }
    cred_rows.push(
        row().gap(SP2).children([
            Element::<Msg>::from(
                icon_action(icons::check::<Msg>(), "签发凭证")
                    .variant(ButtonVariant::Primary)
                    .disabled(blocked || !configured)
                    .on_click(Msg::ConsumerIssueCredential),
            ),
            active_hash.as_ref().map_or_else(
                || div(),
                |hash| {
                    Element::<Msg>::from(
                        icon_action(icons::refresh_cw::<Msg>(), "轮换密码")
                            .variant(ButtonVariant::Secondary)
                            .disabled(blocked || !configured)
                            .on_click(Msg::ConsumerRotateCredential(hash.clone())),
                    )
                },
            ),
            active_hash.as_ref().map_or_else(
                || div(),
                |hash| {
                    Element::<Msg>::from(
                        icon_action(icons::x::<Msg>(), "吊销凭证")
                            .variant(ButtonVariant::Ghost)
                            .disabled(blocked)
                            .on_click(Msg::ConsumerRevokeCredential(hash.clone())),
                    )
                },
            ),
        ]),
    );
    children.push(section("消费凭证", cred_rows));

    let can_copy = local.is_some_and(|s| s.has_secret());
    children.push(
        row().w_full().gap(SP2).items_center().children([
            Element::<Msg>::from(
                icon_action(icons::copy::<Msg>(), "复制连接配置")
                    .variant(ButtonVariant::Primary)
                    .disabled(blocked || !can_copy)
                    .on_click(Msg::ConsumerCopyClash),
            ),
            Element::<Msg>::from(hyperlink("打开网页门户").on_click(Msg::OpenPortal)),
            icons::tint(icons::external_link::<Msg>(), |t| t.accent_text),
        ]),
    );
    if m.clash_copied {
        children.push(secondary_text(
            "已复制 Clash/Mihomo 配置片段，请只粘贴到信任的客户端。",
        ));
    }

    let mut usage_rows: Vec<Element<Msg>> = vec![];
    if let Some(u) = usage {
        usage_rows.push(detail_row(
            "近 7 天消费",
            DetailValue::Text(format!(
                "{} 分 · {:.1} MiB",
                u.total_points,
                u.total_billable_bytes as f64 / 1_048_576.0
            )),
        ));
        for day in u.daily.iter().rev().take(5) {
            usage_rows.push(detail_row(
                &day.date,
                DetailValue::Text(format!(
                    "{} 分 · {:.1} MiB · {} 次",
                    day.points,
                    day.billable_bytes as f64 / 1_048_576.0,
                    day.sessions
                )),
            ));
        }
    } else {
        usage_rows.push(secondary_text("正在读取用量…"));
    }
    children.push(section("用量明细", usage_rows));

    children.push(
        row().gap(SP3).children([
            Element::<Msg>::from(
                icon_action(icons::arrow_left::<Msg>(), "返回贡献")
                    .variant(ButtonVariant::Secondary)
                    .disabled(blocked)
                    .on_click(Msg::GoMain),
            ),
            logout_action(m),
        ]),
    );
    if !m.confirm_opt_out {
        if let Some(err) = &m.action_error {
            children.push(error_banner(err));
        }
    }
    col().w_full().max_w(PAGE_MAX_W).gap(SP3).children(children)
}

fn shorten_id(id: &str) -> String {
    if id.len() > 16 {
        format!("{}…{}", &id[..12], &id[id.len() - 4..])
    } else {
        id.to_owned()
    }
}

/// Cross-device pairing panel: one short, single-use code replaces any
/// password/OTP flow. The plaintext only lives in memory until dismissed.
fn pairing_rows(m: &Model) -> Vec<Element<Msg>> {
    let mut rows: Vec<Element<Msg>> = vec![secondary_text(
        "在浏览器打开平台「贡献者门户」，粘贴配对码即可跨设备查看积分流水、合规原因与申诉；无需验证码或密码。",
    )];
    if let Some(code) = &m.pairing_code {
        rows.push(
            row().w_full().gap(SP2).items_center().children([
                text(code.clone())
                    .size(TextSize::Base)
                    .weight(Weight::Semibold)
                    .themed(|t, s| s.color(t.accent_text))
                    .grow(),
                Element::<Msg>::from(
                    icon_action(icons::copy::<Msg>(), "复制配对码")
                        .variant(ButtonVariant::Secondary)
                        .disabled(m.busy.is_some())
                        .on_click(Msg::CopyPairingCode),
                ),
                Element::<Msg>::from(
                    icon_action(icons::x::<Msg>(), "清除")
                        .variant(ButtonVariant::Ghost)
                        .disabled(m.busy.is_some())
                        .on_click(Msg::ClearPairingCode),
                ),
            ]),
        );
        if let Ok(qr) = qrcode::QrCode::new(code.as_bytes()) {
            let size = (qr.width() + 8) as f64 * 4.0;
            let mut modules = BezPath::new();
            for y in 0..qr.width() {
                for x in 0..qr.width() {
                    if qr[(x, y)] == qrcode::Color::Dark {
                        let (x, y) = ((x + 4) as f64 * 4.0, (y + 4) as f64 * 4.0);
                        modules.extend(Rect::new(x, y, x + 4.0, y + 4.0).to_path(0.1));
                    }
                }
            }
            rows.push(
                div()
                    .w(size as f32)
                    .h(size as f32)
                    .bg(light_rgb(0xffffff))
                    .child(path(modules, (size, size), None).color(light_rgb(0x09150d))),
            );
            rows.push(secondary_text(
                "用手机打开贡献者门户，选择「扫码配对」。仅限本人使用，请勿分享。",
            ));
        }
        rows.push(secondary_text(if m.pairing_copied {
            "已复制，10 分钟内粘贴到门户即可使用一次。"
        } else {
            "10 分钟内有效，仅可使用一次；离开本页或点「清除」后不再显示。"
        }));
    }
    rows
}

/// Server-capped social invite panel: one-time `inv-` code plus chat text,
/// share link and an offline-rendered QR poster. Plaintext lives only in
/// memory until dismissed.
fn self_invite_rows(m: &Model) -> Vec<Element<Msg>> {
    let mut rows: Vec<Element<Msg>> = vec![secondary_text(
        "通过邀请口令、二维码海报或分享链接发给朋友，对方粘贴到客户端即可入网；限时有效、有使用次数上限，不得批量发放或公开挂网自取。",
    )];
    if let Some(limits) = &m.self_invite_limits {
        let daily_left = limits.daily_limit.saturating_sub(limits.used_today);
        let total_left = limits.total_limit.saturating_sub(limits.used_total);
        let quota = if !limits.gateway_configured {
            "平台暂未开放邀请好友功能。".to_owned()
        } else if limits.used_today >= limits.daily_limit {
            "今日邀请额度已用完，明天可继续生成。".to_owned()
        } else if limits.used_total >= limits.total_limit {
            "邀请总额度已用完。".to_owned()
        } else if !limits.eligible {
            "入网满 24 小时后可邀请好友。".to_owned()
        } else {
            format!("今日还可生成 {daily_left} 个 · 总计还可生成 {total_left} 个")
        };
        rows.push(secondary_text(&quota));
    }
    if let Some(code) = &m.self_invite_code {
        rows.push(
            row().w_full().gap(SP2).items_center().children([
                text(code.clone())
                    .size(TextSize::Base)
                    .weight(Weight::Semibold)
                    .themed(|t, s| s.color(t.accent_text))
                    .grow(),
                Element::<Msg>::from(
                    icon_action(icons::x::<Msg>(), "清除")
                        .variant(ButtonVariant::Ghost)
                        .disabled(m.busy.is_some())
                        .on_click(Msg::ClearSelfInvite),
                ),
            ]),
        );
        rows.push(row().w_full().gap(SP2).children([
            Element::<Msg>::from(
                icon_action(icons::copy::<Msg>(), "复制口令")
                    .variant(ButtonVariant::Primary)
                    .on_click(Msg::CopySelfInviteText),
            ),
            Element::<Msg>::from(
                icon_action(icons::share_2::<Msg>(), "复制邀请链接")
                    .variant(ButtonVariant::Secondary)
                    .on_click(Msg::CopySelfInviteLink),
            ),
            Element::<Msg>::from(
                icon_action(icons::file::<Msg>(), "保存海报")
                    .variant(ButtonVariant::Secondary)
                    .on_click(Msg::SaveSelfInvitePoster),
            ),
        ]));
        if let Some(poster) = &m.self_invite_poster {
            rows.push(
                row()
                    .w_full()
                    .items_center()
                    .justify_center()
                    .children([image_from_data(poster.clone()).w(180.0).h(264.0)]),
            );
        }
        let status: String = if m.self_invite_text_copied {
            "已复制邀请口令，可直接粘贴到微信或群聊。".into()
        } else if m.self_invite_copied {
            "已复制邀请链接，发到社交平台会显示分享卡片。".into()
        } else if let Some(path) = &m.self_invite_saved_path {
            format!("海报已保存到 {path}，可直接发给朋友扫码。")
        } else {
            "二维码在本地离线生成，不经过第三方服务；明文仅本次显示，点「清除」或离开本页后不再保留。".into()
        };
        rows.push(secondary_text(&status));
    }
    rows
}

fn section(title: &str, rows: Vec<Element<Msg>>) -> Element<Msg> {
    col().w_full().gap(SP2).children([
        text(title.to_owned())
            .size(TextSize::Sm)
            .weight(Weight::Semibold),
        panel::<Msg>(LIST_CARD_PAD, SP2).w_full().children(rows),
    ])
}

/// How a state panel is tinted: accent for in-progress guidance, danger for
/// a stopped service that needs the user's attention.
#[derive(Clone, Copy)]
enum PanelTone {
    Accent,
    Danger,
}

/// A compact state panel: tinted surface, a leading icon tile, a semibold
/// state line, plain-language guidance and an optional recovery action.
/// Used when the ordinary content cannot be shown or acted on yet.
fn state_panel(
    tone: PanelTone,
    icon: Element<Msg>,
    title: &str,
    body: &str,
    action: Option<Element<Msg>>,
) -> Element<Msg> {
    let tile = row()
        .w(STATE_ICON_TILE)
        .h(STATE_ICON_TILE)
        .items_center()
        .justify_center()
        .shrink0()
        .themed(move |t, s| {
            let fill = match tone {
                PanelTone::Accent => blend(t.accent, t.accent_bg, 0.14),
                PanelTone::Danger => blend(t.danger.text, t.danger.bg, 0.14),
            };
            s.rounded(t.radius.md).bg(fill)
        })
        .children([icon]);
    let mut children = vec![
        tile,
        col().grow().gap(2.0).children([
            text(title.to_owned())
                .size(TextSize::Sm)
                .weight(Weight::Semibold)
                .themed(|t, s| s.color(t.text)),
            secondary_text(body),
        ]),
    ];
    if let Some(action) = action {
        children.push(action);
    }
    row()
        .w_full()
        .live()
        .gap(SP3)
        .items_center()
        .rounded(CONTROL_RADIUS)
        .px(SP4)
        .py(SP3)
        .themed(move |t, s| match tone {
            PanelTone::Accent => s.bg(t.accent_bg).border(1.0, t.accent_border),
            PanelTone::Danger => s.bg(t.danger.bg).border(1.0, t.danger.border),
        })
        .children(children)
}

/// Status panel when the per-user service is absent, starting, or stopped.
/// `None` when the edge is live (or before the first poll).
fn service_banner(m: &Model) -> Option<Element<Msg>> {
    let status = m.edge_status.as_ref();
    if status.is_none() && (m.waiting_service || m.busy == Some(Busy::Service)) {
        let icon = if m.busy == Some(Busy::Service) {
            spinner().w(icons::ICON_SM).h(icons::ICON_SM)
        } else {
            icons::tint(icons::info::<Msg>(), |t| t.accent_text)
        };
        return Some(state_panel(
            PanelTone::Accent,
            icon,
            "后台服务正在启动",
            "稍候会自动刷新。",
            None,
        ));
    }
    if status.is_none() && !m.status_checked {
        return None;
    }
    let needs_service = match status {
        None => true,
        Some(s) => !s.running,
    };
    if !needs_service {
        return None;
    }
    let (title, body) = if let Some(err) = &m.service_error {
        ("后台服务没有启动成功", err.as_str())
    } else if status.is_some() {
        (
            "后台服务已停止",
            "这台设备暂时不会获得积分；启动后可继续贡献。",
        )
    } else {
        (
            "后台服务没有运行",
            "这台设备暂时不会获得积分；启动后会自动刷新状态。",
        )
    };
    let starting = m.busy == Some(Busy::Service);
    Some(state_panel(
        PanelTone::Danger,
        icons::tint(icons::triangle_alert::<Msg>(), |t| t.danger.text),
        title,
        body,
        Some(Element::from(
            icon_action(icons::refresh_cw::<Msg>(), "启动服务")
                .variant(ButtonVariant::Secondary)
                .loading(starting)
                .disabled(m.busy.is_some() && !starting)
                .on_click(Msg::EnsureService),
        )),
    ))
}

fn opt_out_modal(m: &Model) -> Option<Element<Msg>> {
    if !m.confirm_opt_out {
        return None;
    }
    let revoking = m.busy == Some(Busy::Revoke);
    let title = "确定退出并撤销授权？";
    let mut children: Vec<Element<Msg>> = vec![
        // Focus lands on the heading when the dialog appears, so a held
        // Enter/Space from the trigger cannot reach a button at all; Tab then
        // moves to the safe choice first.
        text(title)
            .size(TextSize::Lg)
            .weight(Weight::Semibold)
            .pr(SP6)
            .autofocus(),
        text("退出后会立即：")
            .size(TextSize::Sm)
            .weight(Weight::Medium),
        dash_bullet("停止这台设备帮其他用户转发流量；"),
        dash_bullet("撤销这台设备在本平台的贡献授权；"),
        dash_bullet("清除本机保存的授权配置和只读钱包令牌。"),
        dash_bullet("清除本机保存的消费凭证密码并还原消费模式状态。"),
        secondary_text("已获得和冻结中的积分不会被扣除，仍保留在你的账户里。"),
    ];
    if let Some(err) = &m.action_error {
        children.push(error_banner(err));
    }
    children.push(
        row()
            .w_full()
            .justify_end()
            .items_center()
            .gap(SP3)
            .children([
                Element::<Msg>::from(
                    button("再想想")
                        .variant(ButtonVariant::Secondary)
                        .disabled(revoking)
                        .on_click(Msg::CancelOptOut),
                ),
                Element::<Msg>::from(
                    icon_action(icons::log_out::<Msg>(), "确认退出并撤销授权")
                        .variant(ButtonVariant::Danger)
                        .size(ControlSize::Lg)
                        .loading(revoking)
                        .disabled(revoking)
                        .on_click(Msg::ConfirmOptOut),
                ),
            ]),
    );
    // Sits top-right but last in tree order, so the dialog's Tab sequence
    // runs cancel → confirm → close instead of starting on the destructive
    // action, and its accessible name is localised (the kit modal hard-codes
    // "Close").
    children.push(
        Element::<Msg>::from(
            icon_button(icons::x::<Msg>())
                .variant(ButtonVariant::Ghost)
                .size(ControlSize::Sm)
                .label("关闭")
                .on_click(Msg::CancelOptOut),
        )
        .absolute()
        .top(SP6)
        .right(SP6),
    );
    let el = col()
        .overlay(Overlay::modal())
        .id("confirm-opt-out")
        .w(440.0)
        .p(SP6)
        .gap(SP6)
        .rounded(DIALOG_RADIUS)
        .overflow_hidden()
        .shadow(ShadowToken::Lg)
        .themed(|t: &Theme, s| {
            let fill = Material::new(0.50, 20.0, 1.6).tint(t.surface);
            s.bg(fill)
                .backdrop_blur(20.0)
                .sheen(Sheen::glass())
                .adaptive_tint(AdaptiveTint::glass())
        })
        .semantics(Semantics::Dialog)
        .label(title)
        .on_close(Msg::CancelOptOut)
        .children(children);
    Some(el)
}

/// The opt-out trigger on the overview and details screens. When a dialog
/// just closed, its token hands focus back to this control.
fn logout_action(m: &Model) -> Element<Msg> {
    let el = Element::<Msg>::from(
        icon_action(icons::log_out::<Msg>(), "退出并撤销授权")
            .variant(ButtonVariant::Ghost)
            .disabled(m.busy.is_some())
            .on_click(Msg::OptOut),
    );
    if m.logout_focus != 0 {
        el.focus_on(m.logout_focus)
    } else {
        el
    }
}

fn error_banner(message: &str) -> Element<Msg> {
    error_banner_with(message, None)
}

/// A wallet read failure with its own quiet retry shortcut. The background
/// poll keeps retrying every few seconds, so this is a convenience rather
/// than the only way back.
fn wallet_error_banner(message: &str) -> Element<Msg> {
    error_banner_with(
        message,
        Some(Element::from(
            icon_action(icons::refresh_cw::<Msg>(), "重试读取积分")
                .variant(ButtonVariant::Ghost)
                .size(ControlSize::Sm)
                .on_click(Msg::Refresh),
        )),
    )
}

fn error_banner_with(message: &str, action: Option<Element<Msg>>) -> Element<Msg> {
    let mut children = vec![
        icons::tint(icons::triangle_alert::<Msg>(), |t| t.danger.text),
        text(message.to_owned())
            .size(TextSize::Sm)
            .weight(Weight::Medium)
            .themed(|t, s| s.color(t.text))
            .grow(),
    ];
    if let Some(action) = action {
        children.push(action);
    }
    row()
        .w_full()
        .live()
        .gap(SP2)
        .items_center()
        .rounded(CONTROL_RADIUS)
        .px(SP3)
        .py(SP2)
        .themed(|t, s| s.bg(t.danger.bg).border(1.0, t.danger.border))
        .children(children)
}

fn success_banner(message: &str) -> Element<Msg> {
    row()
        .w_full()
        .live()
        .gap(SP2)
        .items_center()
        .rounded(CONTROL_RADIUS)
        .px(SP3)
        .py(SP2)
        .themed(|t, s| s.bg(t.success.bg).border(1.0, t.success.border))
        .children([
            icons::tint(icons::check::<Msg>(), |t| t.success.text),
            text(message.to_owned())
                .size(TextSize::Sm)
                .weight(Weight::Medium)
                .themed(|t, s| s.color(t.text))
                .grow(),
        ])
}

fn status_of(m: &Model) -> (&'static str, Status) {
    match m.edge_status.as_ref() {
        None if m.waiting_service || m.busy == Some(Busy::Service) => {
            ("正在启动后台服务…", Status::Accent)
        }
        None if !m.status_checked => ("正在检查后台服务…", Status::Accent),
        None => ("后台服务未启动", Status::Danger),
        Some(s) if !s.running => ("已停止", Status::Danger),
        Some(s) if s.paused => ("已暂停", Status::Warning),
        Some(s) if s.connected && s.active_streams > 0 => ("运行中 · 正在转发", Status::Success),
        Some(s) if s.connected => ("运行中 · 已连接", Status::Success),
        Some(_) => ("运行中 · 正在连接", Status::Accent),
    }
}

fn secondary_text(body: &str) -> Element<Msg> {
    text(body.to_owned())
        .size(TextSize::Sm)
        .weight(Weight::Medium)
        .themed(|t, s| s.color(secondary_ink(t)))
}

fn field(label: &str, control: Element<Msg>) -> Element<Msg> {
    col().w_full().gap(SP1).children([
        text(label.to_owned())
            .size(TextSize::Sm)
            .weight(Weight::Medium),
        control,
    ])
}

/// A leading glyph aligned to the first line of a short text row.
fn icon_bullet(
    icon: Element<Msg>,
    body: &str,
    color: impl Fn(&Theme) -> Color + 'static,
) -> Element<Msg> {
    row().w_full().gap(SP2).items_start().children([
        row()
            .h(20.0)
            .items_center()
            .shrink0()
            .children([icons::tint(icon, color)]),
        text(body.to_owned()).size(TextSize::Sm).grow(),
    ])
}

/// One icon-led consent promise: a small accent tile, a short title and a
/// single plain-language sentence.
fn consent_promise<Msg: 'static>(
    icon: Element<Msg>,
    title: &str,
    body: &str,
) -> Element<Msg> {
    row()
        .w_full()
        .surface(Surface::Card)
        .themed(card_style)
        .p(LIST_CARD_PAD)
        .items_start()
        .gap(SP3)
        .children([
            row()
                .w(30.0)
                .h(30.0)
                .shrink0()
                .items_center()
                .justify_center()
                .themed(|t, s| {
                    s.bg(t.accent_bg)
                        .rounded(t.radius.sm)
                        .border(1.0, t.accent_border)
                })
                .children([icons::tint(icon, |t| t.accent_text)]),
            col().gap(SP1).children([
                text(title.to_owned())
                    .size(TextSize::Sm)
                    .weight(Weight::Semibold),
                text(body.to_owned())
                    .size(TextSize::Sm)
                    .weight(Weight::Medium)
                    .themed(|t, s| s.color(secondary_ink(t))),
            ]),
        ])
}

/// Something the opt-out will immediately do: quiet dash, not a promise.
fn dash_bullet(body: &str) -> Element<Msg> {
    icon_bullet(icons::minus::<Msg>(), body, secondary_ink)
}

fn detail_row(label: &str, value: DetailValue) -> Element<Msg> {
    let loading = matches!(value, DetailValue::Loading);
    let value_el = match value {
        DetailValue::Text(value) => text(value)
            .size(TextSize::Sm)
            .weight(Weight::Semibold)
            .tabular(),
        DetailValue::Loading => row()
            .min_h(TEXT_LINE_H)
            .items_center()
            .children([skeleton(DETAIL_SKELETON_W, TEXT_SKELETON_H)]),
    };
    let row = row()
        .w_full()
        .items_center()
        .justify_between()
        .gap(SP4)
        .children([secondary_text(label), value_el]);
    if loading {
        row.label(format!("{label}：正在读取"))
    } else {
        row
    }
}

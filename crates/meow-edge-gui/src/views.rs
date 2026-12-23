//! Views for the fenestra desktop control panel.
//!
//! Every surface is plain language: no EndpointId, token, relay, ASN or
//! internal error code ever reaches the user. Consent version identifiers are
//! shown because they are what the user is agreeing to.

use fenestra::prelude::*;

use crate::design::*;
use crate::types::Screen;
use crate::ui::{Busy, Model, Msg};

const PRIVACY_LINE: &str =
    "不访问你的局域网，不记录浏览内容；积分仅站内闭环，不提现不交易，随时可停。";

pub fn view(m: &Model) -> Element<Msg> {
    let body = match m.screen {
        Screen::Join => join_view(m),
        Screen::Consent => consent_view(m),
        Screen::Main => main_view(m),
        Screen::Details => details_view(m),
    };
    // The sparse main screen is centred vertically when it fits, while the
    // min-height wrapper still lets it scroll from the top at small sizes.
    let content = if m.screen == Screen::Details {
        // The dense details page always starts at the top and scrolls.
        col().w_full().py(PAGE_PAD_Y).children([body])
    } else {
        // Two zero-basis spacers split any spare height evenly and collapse
        // to zero when the body is taller than the viewport, so short screens
        // are centred without ever clipping their top when scrolled.
        col()
            .w_full()
            .min_h(Length::Pct(100.0))
            .py(PAGE_PAD_Y)
            .children([spacer(), body, spacer()])
    };
    let mut root = col()
        .w_full()
        .h_full()
        .overflow_hidden()
        .themed(|t, s| s.bg(t.bg))
        .children([
            top_bar(m),
            row()
                .w_full()
                .grow()
                .justify_center()
                .overflow_hidden()
                .px(PAGE_GUTTER)
                .children([col()
                    .id("content-scroll")
                    .w_full()
                    .max_w(PAGE_MAX_W)
                    .h_full()
                    .scroll_y()
                    .children([content])]),
            footer(m),
        ]);
    if let Some(dialog) = opt_out_modal(m) {
        root = root.child(dialog);
    }
    root
}

fn top_bar(m: &Model) -> Element<Msg> {
    let indicator = match m.screen {
        Screen::Main | Screen::Details => status_of(m).1,
        Screen::Join | Screen::Consent => Status::Accent,
    };
    row()
        .id("top-bar")
        .w_full()
        .h(48.0)
        .px(SP5)
        .items_center()
        .justify_between()
        .shrink0()
        .themed(|t, s| s.bg(t.surface).border_bottom(1.0, t.border_subtle))
        .children([
            row().gap(SP2).items_center().children([
                badge_dot(indicator),
                text("喵节点 · 闲置网络贡献")
                    .size(TextSize::Sm)
                    .weight(Weight::Semibold),
            ]),
            row().gap(SP2).items_center().children([
                button(if m.dark_mode { "浅色" } else { "深色" })
                    .variant(ButtonVariant::Ghost)
                    .on_click(Msg::ToggleTheme)
                    .into(),
                if matches!(m.screen, Screen::Main | Screen::Details) {
                    secondary_text(&update_age_label(m))
                } else {
                    div()
                },
            ]),
        ])
}

fn footer(m: &Model) -> Element<Msg> {
    let _ = m;
    col()
        .id("footer")
        .w_full()
        .px(SP5)
        .py(SP3)
        .shrink0()
        .themed(|t, s| s.bg(t.surface).border_top(1.0, t.border_subtle))
        .children([secondary_text(PRIVACY_LINE)])
}

fn join_view(m: &Model) -> Element<Msg> {
    let invite_input: Element<Msg> = Element::from(
        text_input(m.invite.clone())
            .placeholder("粘贴邀请码或完整邀请链接")
            .on_input(Msg::InviteInput),
    )
    .w_full()
    .label("邀请码或邀请链接");
    let controller_input: Element<Msg> = Element::from(
        text_input(m.controller_url.clone())
            .placeholder("https://...")
            .on_input(Msg::ControllerInput),
    )
    .w_full()
    .label("服务平台地址");

    let mut fields: Vec<Element<Msg>> = Vec::new();
    if let Some(notice) = &m.notice {
        fields.push(success_banner(notice));
    }
    fields.push(field("邀请码或邀请链接", invite_input));
    fields.push(
        row().gap(SP2).items_center().children([
            Element::<Msg>::from(
                button("粘贴")
                    .variant(ButtonVariant::Secondary)
                    .disabled(m.busy.is_some())
                    .on_click(Msg::PasteInvite),
            ),
            Element::<Msg>::from(
                button("清空")
                    .variant(ButtonVariant::Ghost)
                    .disabled(m.busy.is_some() || m.invite.is_empty())
                    .on_click(Msg::ClearInvite),
            ),
        ]),
    );
    if m.show_controller {
        fields.push(field("服务平台地址", controller_input));
        fields.push(
            row().children([Element::<Msg>::from(
                button("收起平台地址")
                    .variant(ButtonVariant::Ghost)
                    .on_click(Msg::ToggleController),
            )]),
        );
    } else if !m.controller_url.trim().is_empty() {
        fields.push(
            row().w_full().gap(SP3).items_center().children([
                secondary_text(&format!("服务平台：{}", m.controller_url.trim())).grow(),
                Element::<Msg>::from(
                    button("修改")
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
            button("下一步：阅读并同意")
                .size(ControlSize::Lg)
                .disabled(m.busy.is_some())
                .on_click(Msg::GoConsent),
        )]),
    );

    col().w_full().max_w(PAGE_MAX_W).gap(SP5).children([
        page_title("把闲置网络变成站内积分"),
        secondary_text(
            "三步完成：填入邀请码 → 看一页说明 → 点一次同意。之后全自动运行，不用管它。",
        ),
        col().gap(SP4).children(fields),
    ])
}

fn consent_view(m: &Model) -> Element<Msg> {
    let joining = m.busy == Some(Busy::Join);
    let blocked = m.busy.is_some();
    let mut children: Vec<Element<Msg>> = vec![
        page_title("开始之前，用一分钟了解"),
        panel::<Msg>(CARD_PAD, SP3).w_full().children([
            bullet("共享内容：仅在你同意后，用家庭宽带帮其他用户中转流量，按贡献获得站内积分。"),
            bullet("边界：不访问你的局域网、不读取浏览记录、不占用管理员权限；只转发公网目标。"),
            bullet(
                "双重身份：你既可以贡献积分，也可以用积分访问别人的节点；自己的节点不产生积分。",
            ),
            bullet("积分口径：新赚积分需约一天解冻后可用；积分仅站内闭环，不提现、不交易。"),
            bullet("控制权：随时暂停，或点「退出并撤销授权」立即停止并清除本机配置。"),
        ]),
        terms_readiness(m),
    ];
    if let Some(err) = &m.join_error {
        children.push(error_banner(err));
    }
    if joining {
        children.push(row().live().gap(SP2).items_center().children([
            badge_dot(Status::Accent),
            secondary_text("正在入网，请稍候…"),
        ]));
    }
    children.push(
        row().gap(SP3).items_center().children([
            Element::<Msg>::from(
                button("同意并开启")
                    .size(ControlSize::Lg)
                    .loading(joining)
                    .disabled(blocked)
                    .on_click(Msg::AcceptAndJoin),
            ),
            Element::<Msg>::from(
                button("返回")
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
            badge_dot(Status::Accent),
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
        return row().w_full().live().gap(SP2).items_center().children([
            badge_dot(Status::Accent),
            secondary_text("正在获取当前条款版本…"),
        ]);
    }
    if let Some(err) = &m.terms_error {
        return row()
            .w_full()
            .live()
            .gap(SP2)
            .items_start()
            .children([badge_dot(Status::Warning), secondary_text(err).grow()]);
    }
    div()
}

fn main_view(m: &Model) -> Element<Msg> {
    let (label, st) = status_of(m);
    let live = m.edge_status.as_ref();
    let running = live.is_some_and(|s| s.running);
    let paused = live.is_some_and(|s| s.paused);
    let switch_disabled = m.busy.is_some() || !running;

    let mut switch_side: Vec<Element<Msg>> = vec![switch(running && !paused)
        .label("贡献开关")
        .disabled(switch_disabled)
        .on_toggle(Msg::TogglePause)
        .into()];
    if m.busy == Some(Busy::Toggle) {
        switch_side.push(secondary_text("正在切换…"));
    }

    let mut children: Vec<Element<Msg>> = vec![page_title("运行概览")];
    children.push(
        row()
            .w_full()
            .surface(Surface::Card)
            .p(CARD_PAD)
            .justify_between()
            .items_center()
            .gap(SP4)
            .children([
                col().live().gap(SP1).children([
                    secondary_text("运行状态"),
                    row().gap(SP2).items_center().children([
                        badge_dot(st),
                        text(label).size(TextSize::Base).weight(Weight::Medium),
                    ]),
                ]),
                col().gap(SP1).items_end().children(switch_side),
            ]),
    );
    if let Some(banner) = service_banner(m) {
        children.push(banner);
    }

    let loaded = m.wallet_loaded;
    let value = |amount: i64| loaded.then_some(amount);
    children.push(row().w_full().gap(CARD_GAP).children([
        metric_card("可用积分", value(m.wallet.available), "现在就能用", true),
        metric_card("明日可用", value(m.wallet.pending), "冻结中", false),
        metric_card(
            "今日贡献",
            value(m.wallet.today_contributed),
            "今日新获得",
            false,
        ),
    ]));
    if let Some(note) = wallet_note(m) {
        children.push(note);
    }
    if let Some(err) = &m.wallet_error {
        children.push(error_banner(err));
    }

    children.push(
        row()
            .w_full()
            .justify_between()
            .items_center()
            .gap(SP3)
            .children([
                Element::<Msg>::from(
                    button("查看明细")
                        .variant(ButtonVariant::Secondary)
                        .disabled(m.busy.is_some())
                        .on_click(Msg::GoDetails),
                ),
                Element::<Msg>::from(
                    button("退出并撤销授权")
                        .variant(ButtonVariant::Ghost)
                        .disabled(m.busy.is_some())
                        .on_click(Msg::OptOut),
                ),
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
/// a smaller unit, and a short hint.
fn metric_card(label: &str, value: Option<i64>, hint: &str, primary: bool) -> Element<Msg> {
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
        None => text("—")
            .size(TextSize::Xl3)
            .weight(Weight::Medium)
            .themed(|t, s| s.color(secondary(t))),
    };
    panel::<Msg>(CARD_PAD, SP1).grow().w(0.0).children([
        secondary_text(label),
        value_el,
        secondary_text(hint),
    ])
}

/// Plain-language explanation of how the numbers fit together, or a loading
/// note before the first wallet response.
fn wallet_note(m: &Model) -> Option<Element<Msg>> {
    if !m.wallet_loaded {
        if m.wallet_error.is_some() {
            return None;
        }
        return Some(secondary_text("正在读取积分…"));
    }
    let wallet = &m.wallet;
    let mut parts = vec![
        format!("可用 {} 分", wallet.available.max(0)),
        format!("冻结中 {} 分", wallet.pending.max(0)),
    ];
    if wallet.hold > 0 {
        parts.push(format!("暂扣中 {} 分", wallet.hold));
    }
    Some(secondary_text(&format!(
        "{} = 账户余额 {} 分；累计获得 {} 分。冻结中的积分约一天后自动转为可用。",
        parts.join(" + "),
        wallet.balance.max(0),
        wallet.total_earned.max(0)
    )))
}

fn details_view(m: &Model) -> Element<Msg> {
    let st = m.edge_status.as_ref();
    let egress = match st {
        Some(s) => s.egress_ip.clone().unwrap_or_else(|| "等待上报".into()),
        None if m.waiting_service => "正在启动".into(),
        None => "—".into(),
    };
    let traffic = match st {
        Some(s) => format!("{:.1} MiB", s.bytes_relayed as f64 / 1_048_576.0),
        None => "—".into(),
    };
    let score = |value: i64| -> String {
        if m.wallet_loaded {
            format!("{} 分", value.max(0))
        } else {
            "—".into()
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

    let mut children: Vec<Element<Msg>> = vec![page_title("贡献明细")];
    if let Some(err) = &m.wallet_error {
        children.push(error_banner(err));
    }
    children.push(section(
        "积分与流量",
        vec![
            detail_row("可用积分", score(m.wallet.available)),
            detail_row("明日可用（冻结中）", score(m.wallet.pending)),
            detail_row("今日贡献", score(m.wallet.today_contributed)),
            detail_row("累计获得", score(m.wallet.total_earned)),
            detail_row("账户余额", score(m.wallet.balance)),
            detail_row("本次转发（服务启动以来）", traffic),
        ],
    ));
    children.push(section(
        "设备与授权",
        vec![
            detail_row("当前出口", egress),
            detail_row("设备编号", short_edge),
            detail_row("账户", owner.to_owned()),
            detail_row("同意的协议版本", agreement.to_owned()),
            detail_row("同意的条款版本", terms.to_owned()),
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
        ]));
    }

    let blocked = m.busy.is_some();
    children.push(
        row().gap(SP3).children([
            Element::<Msg>::from(
                button("返回")
                    .variant(ButtonVariant::Secondary)
                    .disabled(blocked)
                    .on_click(Msg::GoMain),
            ),
            Element::<Msg>::from(
                button("退出并撤销授权")
                    .variant(ButtonVariant::Ghost)
                    .disabled(blocked)
                    .on_click(Msg::OptOut),
            ),
        ]),
    );
    if !m.confirm_opt_out {
        if let Some(err) = &m.action_error {
            children.push(error_banner(err));
        }
    }
    col().w_full().max_w(PAGE_MAX_W).gap(SP3).children(children)
}

fn section(title: &str, rows: Vec<Element<Msg>>) -> Element<Msg> {
    col().w_full().gap(SP2).children([
        text(title.to_owned())
            .size(TextSize::Sm)
            .weight(Weight::Semibold),
        panel::<Msg>(LIST_CARD_PAD, SP2).w_full().children(rows),
    ])
}

/// Status line plus guidance when the per-user service is absent, starting,
/// or stopped. `None` when the edge is live (or before the first poll).
fn service_banner(m: &Model) -> Option<Element<Msg>> {
    let status = m.edge_status.as_ref();
    if status.is_none() && (m.waiting_service || m.busy == Some(Busy::Service)) {
        return Some(info_banner("后台服务正在启动，稍候会自动刷新。"));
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
    let message = if let Some(err) = &m.service_error {
        err.clone()
    } else if status.is_some() {
        "后台服务已停止，这台设备暂时不会获得积分。".into()
    } else {
        "后台服务没有运行，这台设备暂时不会获得积分。".into()
    };
    Some(
        row()
            .w_full()
            .live()
            .gap(SP2)
            .items_center()
            .rounded(CONTROL_RADIUS)
            .px(SP3)
            .py(SP2)
            .themed(|t, s| s.bg(t.danger.bg).border(1.0, t.danger.border))
            .children([
                badge_dot(Status::Danger),
                text(message)
                    .size(TextSize::Sm)
                    .weight(Weight::Medium)
                    .themed(|t, s| s.color(t.text))
                    .grow(),
                button("启动服务")
                    .variant(ButtonVariant::Secondary)
                    .loading(m.busy == Some(Busy::Service))
                    .disabled(m.busy.is_some() && m.busy != Some(Busy::Service))
                    .on_click(Msg::EnsureService)
                    .into(),
            ]),
    )
}

fn opt_out_modal(m: &Model) -> Option<Element<Msg>> {
    if !m.confirm_opt_out {
        return None;
    }
    let revoking = m.busy == Some(Busy::Revoke);
    let mut children: Vec<Element<Msg>> = vec![
        text("退出后会立即：")
            .size(TextSize::Sm)
            .weight(Weight::Medium),
        bullet("停止这台设备帮其他用户转发流量；"),
        bullet("撤销这台设备在本平台的贡献授权；"),
        bullet("清除本机保存的授权配置和只读钱包令牌。"),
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
                    button("确认退出并撤销授权")
                        .variant(ButtonVariant::Danger)
                        .size(ControlSize::Lg)
                        .loading(revoking)
                        .disabled(revoking)
                        .on_click(Msg::ConfirmOptOut),
                ),
            ]),
    );
    let mut dialog = modal("确定退出并撤销授权？")
        .id("confirm-opt-out")
        .max_width(440.0)
        .on_close(Msg::CancelOptOut);
    for child in children {
        dialog = dialog.child(child);
    }
    Some(dialog.into())
}

fn error_banner(message: &str) -> Element<Msg> {
    row()
        .w_full()
        .live()
        .gap(SP2)
        .items_center()
        .rounded(CONTROL_RADIUS)
        .px(SP3)
        .py(SP2)
        .themed(|t, s| s.bg(t.danger.bg).border(1.0, t.danger.border))
        .children([
            badge_dot(Status::Danger),
            text(message.to_owned())
                .size(TextSize::Sm)
                .weight(Weight::Medium)
                .themed(|t, s| s.color(t.text))
                .grow(),
        ])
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
            badge_dot(Status::Success),
            text(message.to_owned())
                .size(TextSize::Sm)
                .weight(Weight::Medium)
                .themed(|t, s| s.color(t.text))
                .grow(),
        ])
}

fn info_banner(message: &str) -> Element<Msg> {
    row()
        .w_full()
        .live()
        .gap(SP2)
        .items_center()
        .rounded(CONTROL_RADIUS)
        .px(SP3)
        .py(SP2)
        .themed(|t, s| s.bg(t.accent_bg).border(1.0, t.accent_border))
        .children([
            badge_dot(Status::Accent),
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
        Some(s) if s.connected => ("运行中 · 正在贡献", Status::Success),
        Some(_) => ("运行中 · 正在连接", Status::Accent),
    }
}

/// Secondary text colour: the muted ramp step falls below APCA floors in
/// dark mode and barely clears them in light mode, so dark mode uses the
/// body ink and every secondary label uses a medium weight.
fn secondary(t: &Theme) -> Color {
    if t.mode == Mode::Dark {
        t.text
    } else {
        t.text_muted
    }
}

fn secondary_text(body: &str) -> Element<Msg> {
    text(body.to_owned())
        .size(TextSize::Sm)
        .weight(Weight::Medium)
        .themed(|t, s| s.color(secondary(t)))
}

/// Relative freshness of the numbers on screen, driven by the 1s clock tick
/// and reset whenever a status/wallet fetch resolves.
fn update_age_label(m: &Model) -> String {
    match m.update_age_secs {
        Some(age) => format!("更新于 {age} 秒前"),
        None => "正在更新…".into(),
    }
}

fn field(label: &str, control: Element<Msg>) -> Element<Msg> {
    col().w_full().gap(SP1).children([
        text(label.to_owned())
            .size(TextSize::Sm)
            .weight(Weight::Medium),
        control,
    ])
}

fn bullet(body: &str) -> Element<Msg> {
    row().w_full().gap(SP2).items_start().children([
        text("•").size(TextSize::Sm),
        text(body.to_owned()).size(TextSize::Sm).grow(),
    ])
}

fn detail_row(label: &str, value: String) -> Element<Msg> {
    row()
        .w_full()
        .items_center()
        .justify_between()
        .gap(SP4)
        .children([
            secondary_text(label),
            text(value)
                .size(TextSize::Sm)
                .weight(Weight::Semibold)
                .tabular(),
        ])
}

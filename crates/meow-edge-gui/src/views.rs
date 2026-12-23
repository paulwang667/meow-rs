//! Views for the fenestra desktop control panel.
//!
//! Every surface is plain language: no EndpointId, token, relay, ASN or
//! terms-version strings ever reach the user.

use fenestra::prelude::*;

use crate::qr::qr_image;
use crate::types::Screen;
use crate::ui::{Busy, Model, Msg};

const PRIVACY_LINE: &str =
    "不访问你的局域网，不记录浏览内容；积分仅站内闭环，不提现不交易，随时可停。";
/// Centred reading width of the panel body.
const CONTENT_MAX_W: f32 = 720.0;

pub fn view(m: &Model) -> Element<Msg> {
    let body = match m.screen {
        Screen::Join => join_view(m),
        Screen::Consent => consent_view(m),
        Screen::Main => main_view(m),
        Screen::Details => details_view(m),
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
                .items_start()
                .px(SP6)
                .py(SP5)
                .overflow_hidden()
                .children([body]),
            footer(m),
        ]);
    if let Some(dialog) = opt_out_modal(m) {
        root = root.child(dialog);
    }
    root
}

fn top_bar(m: &Model) -> Element<Msg> {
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
                badge_dot(Status::Success),
                text("喵节点 · 闲置网络贡献")
                    .size(TextSize::Sm)
                    .weight(Weight::Semibold),
            ]),
            row().gap(SP2).items_center().children([
                button(if m.dark_mode { "浅色" } else { "深色" })
                    .variant(ButtonVariant::Ghost)
                    .on_click(Msg::ToggleTheme)
                    .into(),
                if m.screen == Screen::Main || m.screen == Screen::Details {
                    button("刷新")
                        .variant(ButtonVariant::Ghost)
                        .on_click(Msg::Refresh)
                        .into()
                } else {
                    div()
                },
            ]),
        ])
}

fn footer(m: &Model) -> Element<Msg> {
    let mut children: Vec<Element<Msg>> = Vec::new();
    if let Some(notice) = &m.notice {
        children.push(row().live().gap(SP2).items_center().children([
            badge_dot(Status::Success),
            text(notice.clone()).size(TextSize::Xs),
        ]));
    }
    children.push(
        text(PRIVACY_LINE)
            .size(TextSize::Xs)
            .themed(|t, s| s.color(t.text_muted)),
    );
    col()
        .id("footer")
        .w_full()
        .px(SP5)
        .py(SP3)
        .gap(SP1)
        .shrink0()
        .themed(|t, s| s.bg(t.surface).border_top(1.0, t.border_subtle))
        .children(children)
}

fn join_view(m: &Model) -> Element<Msg> {
    let qr = m.join_link().and_then(|link| qr_image::<Msg>(&link, 4));
    let (qr, qr_placeholder) = match qr {
        Some(image) => (image, false),
        None => (
            card()
                .w_full()
                .children([text("粘贴平台给你的邀请码后，这里会显示可分享的二维码")
                    .size(TextSize::Sm)
                    .themed(|t, s| s.color(t.text_muted))]),
            true,
        ),
    };
    let mut qr_col = col().gap(SP2).items_center();
    if qr_placeholder {
        qr_col = qr_col.w(176.0).shrink0();
    }
    let controller_input: Element<Msg> = Element::from(
        text_input(m.controller_url.clone())
            .placeholder("https://...")
            .on_input(Msg::ControllerInput),
    )
    .w_full()
    .label("服务平台地址");
    let invite_input: Element<Msg> = Element::from(
        text_input(m.invite.clone())
            .placeholder("粘贴 inv-... 或完整链接")
            .on_input(Msg::InviteInput),
    )
    .w_full()
    .label("邀请码或邀请链接");

    let mut fields: Vec<Element<Msg>> = vec![
        field("服务平台地址", controller_input),
        field("邀请码或邀请链接", invite_input),
    ];
    if let Some(err) = &m.join_error {
        fields.push(error_banner(err));
    }
    fields.push(
        row().gap(SP3).children([Element::<Msg>::from(
            button("下一步：阅读并同意")
                .disabled(m.busy.is_some())
                .on_click(Msg::GoConsent),
        )]),
    );

    col().w_full().max_w(CONTENT_MAX_W).gap(SP5).children([
        text("把闲置网络变成站内积分")
            .size(TextSize::Xl2)
            .weight(Weight::Semibold),
        text("三步完成：填入邀请码 → 看一页说明 → 点一次同意。之后全自动运行，不用管它。")
            .size(TextSize::Sm)
            .themed(|t, s| s.color(t.text_muted)),
        row().w_full().gap(SP6).items_start().children([
            col().grow().gap(SP4).children(fields),
            qr_col.children([
                qr,
                text("扫码或转发给另一台设备")
                    .size(TextSize::Xs)
                    .themed(|t, s| s.color(t.text_muted)),
            ]),
        ]),
    ])
}

fn consent_view(m: &Model) -> Element<Msg> {
    let custom = m
        .config
        .as_ref()
        .and_then(|c| c.consent_text.clone())
        .unwrap_or_default();
    let joining = m.busy == Some(Busy::Join);
    let blocked = m.busy.is_some();
    let mut children: Vec<Element<Msg>> = vec![
        text("开始之前，用一分钟了解")
            .size(TextSize::Xl)
            .weight(Weight::Semibold),
        card().p(SP5).gap(SP3).children([
            bullet("共享内容：仅在你同意后，用家庭宽带帮其他用户中转流量，按贡献获得站内积分。"),
            bullet("边界：不访问你的局域网、不读取浏览记录、不占用管理员权限；只转发公网目标。"),
            bullet(
                "双重身份：你既可以贡献积分，也可以用积分访问别人的节点；自己的节点不产生积分。",
            ),
            bullet("积分口径：新赚积分需约一天解冻后可用；积分仅站内闭环，不提现、不交易。"),
            bullet("控制权：随时暂停，或点「退出并撤销授权」立即停止并清除本机配置。"),
            if custom.is_empty() {
                div()
            } else {
                text(format!("平台补充：{custom}")).size(TextSize::Sm)
            },
        ]),
    ];
    if let Some(err) = &m.join_error {
        children.push(error_banner(err));
    }
    if joining {
        children.push(
            row().live().gap(SP2).items_center().children([
                badge_dot(Status::Accent),
                text("正在入网，请稍候…")
                    .size(TextSize::Sm)
                    .themed(|t, s| s.color(t.text_muted)),
            ]),
        );
    }
    children.push(
        row().gap(SP3).children([
            Element::<Msg>::from(
                button("同意并开启")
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
    col()
        .w_full()
        .max_w(CONTENT_MAX_W)
        .gap(SP4)
        .children(children)
}

fn main_view(m: &Model) -> Element<Msg> {
    let (label, st) = status_of(m);
    let live = m.edge_status.as_ref();
    let running = live.is_some_and(|s| s.running);
    let paused = live.is_some_and(|s| s.paused);
    let switch_disabled = m.busy.is_some() || !running;
    let mut children: Vec<Element<Msg>> = Vec::new();

    let mut switch_cell: Vec<Element<Msg>> = Vec::new();
    if m.busy == Some(Busy::Toggle) {
        switch_cell.push(
            text("正在切换…")
                .size(TextSize::Xs)
                .themed(|t, s| s.color(t.text_muted)),
        );
    }
    switch_cell.push(
        switch(running && !paused)
            .label("贡献开关")
            .disabled(switch_disabled)
            .on_toggle(Msg::TogglePause)
            .into(),
    );

    children.push(
        row().w_full().items_center().justify_between().children([
            col().gap(SP1).children([
                text("运行状态")
                    .size(TextSize::Sm)
                    .themed(|t, s| s.color(t.text_muted)),
                status(label, st).into(),
            ]),
            row().gap(SP3).items_center().children(switch_cell),
        ]),
    );

    if let Some(banner) = service_banner(m) {
        children.push(banner);
    }

    children.push(
        row().w_full().gap(SP4).children([
            Element::<Msg>::from(stat_card(
                "今日贡献",
                format!("{} 分", m.wallet.today_contributed.max(0)),
            ))
            .grow()
            .w(0.0),
            Element::<Msg>::from(stat_card(
                "累计积分",
                format!("{} 分", m.wallet.total_earned.max(0)),
            ))
            .grow()
            .w(0.0),
            Element::<Msg>::from(stat_card(
                "明日可用",
                format!("{} 分", m.wallet.pending.max(0)),
            ))
            .grow()
            .w(0.0),
        ]),
    );

    if let Some(err) = &m.wallet_error {
        children.push(error_banner(err));
    }

    children.push(
        row().gap(SP3).children([
            Element::<Msg>::from(
                button("查看明细")
                    .variant(ButtonVariant::Secondary)
                    .disabled(m.busy.is_some())
                    .on_click(Msg::GoDetails),
            ),
            Element::<Msg>::from(
                button("退出并撤销授权")
                    .variant(ButtonVariant::Danger)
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
        .max_w(CONTENT_MAX_W)
        .gap(SP5)
        .children(children)
}

fn details_view(m: &Model) -> Element<Msg> {
    let st = m.edge_status.as_ref();
    let egress = match st {
        Some(s) => s.egress_ip.clone().unwrap_or_else(|| "正在检测".into()),
        None if m.waiting_service => "正在启动".into(),
        None => "—".into(),
    };
    let traffic = st.map_or(0, |s| s.bytes_relayed);
    let owner = m
        .config
        .as_ref()
        .map(|c| c.owner_id.as_str())
        .unwrap_or("未知");
    let edge = m
        .config
        .as_ref()
        .map(|c| c.edge_id.as_str())
        .unwrap_or("未知");
    let short_edge = &edge[..edge.len().min(8)];
    let blocked = m.busy.is_some();
    let mut children: Vec<Element<Msg>> = vec![
        text("贡献明细").size(TextSize::Xl).weight(Weight::Semibold),
        card().w_full().p(SP5).gap(SP3).children([
            detail_row(
                "今日贡献",
                format!("{} 分", m.wallet.today_contributed.max(0)),
            ),
            detail_row("累计积分", format!("{} 分", m.wallet.total_earned.max(0))),
            detail_row("可立即使用", format!("{} 分", m.wallet.available.max(0))),
            detail_row(
                "明日可用（冻结中）",
                format!("{} 分", m.wallet.pending.max(0)),
            ),
            detail_row("当前出口", egress),
            detail_row(
                "累计转发",
                format!("{:.1} MiB", traffic as f64 / 1_048_576.0),
            ),
            detail_row("设备编号", short_edge.to_owned()),
            detail_row("账户", owner.to_owned()),
        ]),
    ];
    if let Some(err) = &m.wallet_error {
        children.push(error_banner(err));
    }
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
                    .variant(ButtonVariant::Danger)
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
    col()
        .w_full()
        .max_w(CONTENT_MAX_W)
        .gap(SP4)
        .children(children)
}

/// Status line plus guidance when the per-user service is absent, starting,
/// or stopped. `None` when the edge is live.
fn service_banner(m: &Model) -> Option<Element<Msg>> {
    let status = m.edge_status.as_ref();
    if status.is_none() && (m.waiting_service || m.busy == Some(Busy::Service)) {
        return Some(info_banner("后台服务正在启动，稍候会自动刷新。"));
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
            .rounded(10.0)
            .px(SP3)
            .py(SP2)
            .themed(|t, s| s.bg(t.danger.bg).border(1.0, t.danger.border))
            .children([
                badge_dot(Status::Danger),
                text(message)
                    .size(TextSize::Sm)
                    .themed(|t, s| s.color(t.danger.text))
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
        text("已获得和冻结中的积分不会被扣除，仍保留在你的账户里。")
            .size(TextSize::Sm)
            .themed(|t, s| s.color(t.text_muted)),
    ];
    if let Some(err) = &m.action_error {
        children.push(error_banner(err));
    }
    children.push(
        row().w_full().justify_end().gap(SP3).children([
            Element::<Msg>::from(
                button("再想想")
                    .variant(ButtonVariant::Secondary)
                    .disabled(revoking)
                    .on_click(Msg::CancelOptOut),
            ),
            Element::<Msg>::from(
                button("确认退出并撤销授权")
                    .variant(ButtonVariant::Danger)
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
        .rounded(10.0)
        .px(SP3)
        .py(SP2)
        .themed(|t, s| s.bg(t.danger.bg).border(1.0, t.danger.border))
        .children([
            badge_dot(Status::Danger),
            text(message.to_owned())
                .size(TextSize::Sm)
                .themed(|t, s| s.color(t.danger.text)),
        ])
}

fn info_banner(message: &str) -> Element<Msg> {
    row()
        .w_full()
        .live()
        .gap(SP2)
        .items_center()
        .rounded(10.0)
        .px(SP3)
        .py(SP2)
        .themed(|t, s| s.bg(t.accent_bg).border(1.0, t.accent_border))
        .children([
            badge_dot(Status::Accent),
            text(message.to_owned())
                .size(TextSize::Sm)
                .themed(|t, s| s.color(t.accent_text)),
        ])
}

fn status_of(m: &Model) -> (&'static str, Status) {
    match m.edge_status.as_ref() {
        None if m.waiting_service || m.busy == Some(Busy::Service) => {
            ("正在启动后台服务…", Status::Accent)
        }
        None => ("后台服务未启动", Status::Danger),
        Some(s) if !s.running => ("已停止", Status::Danger),
        Some(s) if s.paused => ("已暂停", Status::Warning),
        Some(s) if s.connected => ("运行中 · 正在贡献", Status::Success),
        Some(_) => ("运行中 · 正在连接", Status::Accent),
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
    row()
        .gap(SP2)
        .items_start()
        .children([text("•"), text(body.to_owned()).size(TextSize::Sm)])
}

fn detail_row(label: &str, value: String) -> Element<Msg> {
    row().items_center().justify_between().children([
        text(label.to_owned())
            .size(TextSize::Sm)
            .themed(|t, s| s.color(t.text_muted)),
        text(value).size(TextSize::Sm).weight(Weight::Semibold),
    ])
}

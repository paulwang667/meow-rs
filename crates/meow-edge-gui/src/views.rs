//! Views for the fenestra desktop control panel.
//!
//! Every surface is plain language: no EndpointId, token, relay, ASN or
//! terms-version strings ever reach the user.

use fenestra::prelude::*;

use crate::qr::qr_image;
use crate::types::Screen;
use crate::ui::{Model, Msg};

const PRIVACY_LINE: &str =
    "不访问你的局域网，不记录浏览内容；积分仅站内闭环，不提现不交易，随时可停。";

pub fn view(m: &Model) -> Element<Msg> {
    let body = match m.screen {
        Screen::Join => join_view(m),
        Screen::Consent => consent_view(m),
        Screen::Main => main_view(m),
        Screen::Details => details_view(m),
    };
    col()
        .w_full()
        .h_full()
        .overflow_hidden()
        .themed(|t, s| s.bg(t.bg))
        .children([top_bar(m), body, footer(m)])
}

fn top_bar(m: &Model) -> Element<Msg> {
    row()
        .id("top-bar")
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
    col()
        .px(SP5)
        .py(SP3)
        .gap(SP1)
        .shrink0()
        .themed(|t, s| s.bg(t.surface).border_top(1.0, t.border_subtle))
        .children([
            if let Some(notice) = &m.notice {
                row().gap(SP2).items_center().children([
                    badge_dot(Status::Warning),
                    text(notice.clone()).size(TextSize::Xs),
                ])
            } else {
                div()
            },
            text(PRIVACY_LINE)
                .size(TextSize::Xs)
                .themed(|t, s| s.color(t.text_muted)),
        ])
}

fn join_view(m: &Model) -> Element<Msg> {
    let qr = m
        .join_link()
        .and_then(|link| qr_image::<Msg>(&link, 4))
        .unwrap_or_else(|| {
            card()
                .p(SP5)
                .children([text("粘贴平台给你的邀请码后，这里会显示可分享的二维码")
                    .size(TextSize::Sm)
                    .themed(|t, s| s.color(t.text_muted))])
        });
    col().p(SP6).gap(SP5).children([
        text("把闲置网络变成站内积分")
            .size(TextSize::Xl2)
            .weight(Weight::Semibold),
        text("三步完成：填入邀请码 → 看一页说明 → 点一次同意。之后全自动运行，不用管它。")
            .size(TextSize::Sm)
            .themed(|t, s| s.color(t.text_muted)),
        row().gap(SP6).items_start().children([
            col().gap(SP4).children([
                field(
                    "服务平台地址",
                    text_input(m.controller_url.clone())
                        .placeholder("https://...")
                        .on_input(Msg::ControllerInput)
                        .into(),
                ),
                field(
                    "邀请码或邀请链接",
                    text_input(m.invite.clone())
                        .placeholder("粘贴 inv-... 或完整链接")
                        .on_input(Msg::InviteInput)
                        .into(),
                ),
                row()
                    .gap(SP3)
                    .children([button("下一步：阅读并同意").on_click(Msg::GoConsent)]),
            ]),
            col().gap(SP2).items_center().children([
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
    col().p(SP6).gap(SP4).children([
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
        row().gap(SP3).children([
            button("同意并开启").on_click(Msg::AcceptAndJoin),
            button("返回")
                .variant(ButtonVariant::Secondary)
                .on_click(Msg::GoJoin),
        ]),
    ])
}

fn main_view(m: &Model) -> Element<Msg> {
    let (label, st) = status_of(m);
    let paused = m.edge_status.as_ref().is_some_and(|s| s.paused);
    col().p(SP6).gap(SP5).children([
        row().items_center().justify_between().children([
            col().gap(SP1).children([
                text("运行状态")
                    .size(TextSize::Sm)
                    .themed(|t, s| s.color(t.text_muted)),
                status(label, st).into(),
            ]),
            switch(!paused)
                .label("贡献开关")
                .on_toggle(Msg::TogglePause)
                .into(),
        ]),
        row().gap(SP4).children([
            Element::<Msg>::from(stat_card(
                "今日贡献",
                format!("{} 分", m.wallet.today_contributed.max(0)),
            )),
            Element::<Msg>::from(stat_card(
                "累计积分",
                format!("{} 分", m.wallet.total_earned.max(0)),
            )),
            Element::<Msg>::from(stat_card(
                "明日可用",
                format!("{} 分", m.wallet.pending.max(0)),
            )),
        ]),
        row().gap(SP3).children([
            button("查看明细")
                .variant(ButtonVariant::Secondary)
                .on_click(Msg::GoDetails),
            button("退出并撤销授权")
                .variant(ButtonVariant::Danger)
                .on_click(Msg::OptOut),
        ]),
    ])
}

fn details_view(m: &Model) -> Element<Msg> {
    let st = m.edge_status.as_ref();
    let egress = st
        .and_then(|s| s.egress_ip.clone())
        .unwrap_or_else(|| "正在检测".into());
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
    col().p(SP6).gap(SP4).children([
        text("贡献明细").size(TextSize::Xl).weight(Weight::Semibold),
        card().p(SP5).gap(SP3).children([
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
        row().gap(SP3).children([
            button("返回")
                .variant(ButtonVariant::Secondary)
                .on_click(Msg::GoMain),
            button("退出并撤销授权")
                .variant(ButtonVariant::Danger)
                .on_click(Msg::OptOut),
        ]),
    ])
}

fn status_of(m: &Model) -> (&'static str, Status) {
    match m.edge_status.as_ref() {
        None => ("准备启动", Status::Warning),
        Some(s) if !s.running => ("已停止", Status::Danger),
        Some(s) if s.paused => ("已暂停", Status::Warning),
        Some(s) if s.connected => ("运行中 · 正在贡献", Status::Success),
        Some(_) => ("运行中 · 正在连接", Status::Accent),
    }
}

fn field(label: &str, control: Element<Msg>) -> Element<Msg> {
    col().gap(SP1).children([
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

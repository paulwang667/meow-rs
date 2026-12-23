//! Elm-shaped `Model` / `Msg` / `App` for the fenestra control panel.

use std::sync::Arc;
use std::time::Duration;

use fenestra::prelude::*;

use crate::bridge::{Bridge, RealBridge};
use crate::types::{LocalConfig, Screen, WalletInfo};
use crate::views;

/// Default owner-consent declaration (matches the CLI default; the text is
/// never logged or transmitted beyond the explicit join request).
const DEFAULT_CONSENT: &str = "self-owned";
const DEFAULT_CONTROLLER: &str = "https://controller.meow.local";
/// Refresh cycles (~3s each) to wait for a freshly installed service to
/// publish its first status snapshot before reporting "not running".
const SERVICE_START_GRACE_TICKS: u8 = 3;

/// Which long-running action currently owns the bridge. While set, controls
/// that would start another action are disabled and duplicate messages are
/// ignored, so a double click cannot submit an invite twice.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Busy {
    Join,
    Service,
    Toggle,
    Revoke,
}

#[derive(Clone)]
pub enum Msg {
    ControllerInput(String),
    InviteInput(String),
    GoConsent,
    GoJoin,
    AcceptAndJoin,
    Joined(Result<LocalConfig, String>),
    Refresh,
    WalletFetched(WalletInfo),
    WalletFailed(String),
    StatusFetched(Option<meow_iroh::EdgeStatus>),
    TogglePause,
    CommandDone(Result<(), String>),
    EnsureService,
    ServiceEnsured(Result<(), String>),
    ToggleTheme,
    GoDetails,
    GoMain,
    /// Opens the opt-out confirmation dialog (no side effect yet).
    OptOut,
    CancelOptOut,
    ConfirmOptOut,
    OptOutDone(Result<(), String>),
}

pub struct Model {
    pub bridge: Arc<dyn Bridge>,
    pub screen: Screen,
    pub dark_mode: bool,
    pub controller_url: String,
    pub invite: String,
    /// Positive, transient confirmation (e.g. cleared local config after
    /// opting out).
    pub notice: Option<String>,
    /// Consent-screen failure; kept until the input changes or the user
    /// retries.
    pub join_error: Option<String>,
    /// Wallet polling failure; cleared only by a successful wallet fetch.
    pub wallet_error: Option<String>,
    /// Background-service failure; cleared once the service reports a live
    /// status or a retry succeeds.
    pub service_error: Option<String>,
    /// Pause/resume/revoke failure; cleared on the next attempt or a
    /// successful action.
    pub action_error: Option<String>,
    pub busy: Option<Busy>,
    /// True between a successful service launch and the first status
    /// snapshot, so the UI says "starting…" instead of "not running".
    pub waiting_service: bool,
    pub service_wait_ticks: u8,
    pub confirm_opt_out: bool,
    pub config: Option<LocalConfig>,
    pub wallet: WalletInfo,
    pub edge_status: Option<meow_iroh::EdgeStatus>,
}

impl Default for Model {
    fn default() -> Self {
        Self::new()
    }
}

impl Model {
    /// Production model: reads `~/.meow/edge.json` on startup.
    pub fn new() -> Self {
        Self::with_bridge(Arc::new(RealBridge))
    }

    /// Offline-injectable model for headless verification.
    pub fn with_bridge(bridge: Arc<dyn Bridge>) -> Self {
        Self {
            bridge,
            screen: Screen::Join,
            dark_mode: false,
            controller_url: DEFAULT_CONTROLLER.into(),
            invite: String::new(),
            notice: None,
            join_error: None,
            wallet_error: None,
            service_error: None,
            action_error: None,
            busy: None,
            waiting_service: false,
            service_wait_ticks: 0,
            confirm_opt_out: false,
            config: None,
            wallet: WalletInfo::default(),
            edge_status: None,
        }
    }

    pub fn bootstrap(&mut self) {
        if let Some(cfg) = self.bridge.load_config() {
            self.controller_url = cfg.controller_url.clone();
            self.config = Some(cfg);
            self.screen = Screen::Main;
        }
    }

    /// QR / shareable invite link shown on the join screen.
    pub fn join_link(&self) -> Option<String> {
        let text = self.invite.trim();
        if let Some((base, code)) = split_invite_url(text) {
            return Some(format!("{base}/join/{code}"));
        }
        if let Some(code) = normalize_bare_code(text) {
            return Some(format!(
                "{}/join/{code}",
                self.controller_url.trim_end_matches('/')
            ));
        }
        None
    }

    fn spawn<T: Send + 'static>(
        &self,
        work: impl FnOnce(Arc<dyn Bridge>) -> T + Send + 'static,
        into_msg: impl FnOnce(T) -> Msg + Send + 'static,
    ) -> Cmd<Msg> {
        let bridge = Arc::clone(&self.bridge);
        Cmd::task(move || into_msg(work(bridge)))
    }

    fn human_error(err: &str) -> String {
        if err.contains("invite_expired")
            || err.contains("invite_revoked")
            || err.contains("invite_exhausted")
        {
            "邀请码已失效，请向平台重新获取。".into()
        } else if err.contains("controller URL does not match") {
            "邀请链接里的平台地址与「服务平台地址」不一致，请直接粘贴完整邀请链接。".into()
        } else if err.contains("identity_conflict") || err.contains("invite") {
            "这个邀请码与当前设备不匹配，请联系平台。".into()
        } else if err.contains("无法连接")
            || err.contains("积分服务")
            || err.contains("积分查询")
            || err.contains("积分响应")
        {
            "暂时连不上积分服务，稍后会自动重试。".into()
        } else if err.contains("后台服务") || err.contains("没有响应") {
            "后台服务没有响应，请确认后台服务正在运行，稍后重试。".into()
        } else if err.contains("撤销") {
            "撤销授权没有成功，请检查网络后重试。".into()
        } else {
            "出了点小问题，请稍后重试或联系平台。".into()
        }
    }

    fn human_service_error(err: &str) -> String {
        if err.contains("后台服务程序") || err.contains("MEOW_EDGE_BIN") {
            "找不到后台服务程序（meow），请重新安装完整程序包。".into()
        } else {
            "后台服务没有启动成功，请点「启动服务」重试；仍不行请重新安装程序包。".into()
        }
    }

    fn ensure_service_cmd(&self) -> Cmd<Msg> {
        let Some(cfg) = self.config.clone() else {
            return Cmd::none();
        };
        self.spawn(
            move |bridge| bridge.ensure_service(&cfg),
            Msg::ServiceEnsured,
        )
    }

    fn refresh_cmd(&self) -> Cmd<Msg> {
        let status_cmd = self.spawn(|bridge| bridge.read_status(), Msg::StatusFetched);
        let wallet_cmd = match &self.config {
            Some(cfg) => {
                let cfg = cfg.clone();
                self.spawn(
                    move |bridge| bridge.fetch_wallet(&cfg),
                    |result| match result {
                        Ok(wallet) => Msg::WalletFetched(wallet),
                        Err(err) => Msg::WalletFailed(err),
                    },
                )
            }
            None => Cmd::none(),
        };
        Cmd::batch([status_cmd, wallet_cmd])
    }
}

/// Split a complete invite URL into `(base, normalised code)`. Partial URLs
/// return `None` so typing does not rewrite the controller field mid-edit.
fn split_invite_url(input: &str) -> Option<(String, String)> {
    let text = input.trim();
    if !text.is_ascii() || !(text.starts_with("https://") || text.starts_with("http://")) {
        return None;
    }
    let (base, tail) = text.rsplit_once("/join/")?;
    let code = tail.trim_end_matches('/');
    if code.len() != 40 || !code[..4].eq_ignore_ascii_case("inv-") {
        return None;
    }
    if !code[4..].chars().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    Some((
        base.trim_end_matches('/').to_owned(),
        format!("inv-{}", code[4..].to_ascii_lowercase()),
    ))
}

/// Normalise a bare invite code: trim, case-insensitive `inv-` prefix and
/// hex body, lowercase output. Returns `None` for anything else.
fn normalize_bare_code(input: &str) -> Option<String> {
    let text = input.trim();
    if !text.is_ascii() || text.len() != 40 || !text[..4].eq_ignore_ascii_case("inv-") {
        return None;
    }
    if !text[4..].chars().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    Some(format!("inv-{}", text[4..].to_ascii_lowercase()))
}

impl App for Model {
    type Msg = Msg;

    fn init(&mut self, _proxy: Proxy<Msg>) {
        self.bootstrap();
    }

    fn update(&mut self, _: Msg) {}

    fn update_with(&mut self, msg: Msg) -> Cmd<Msg> {
        match msg {
            Msg::ToggleTheme => {
                self.dark_mode = !self.dark_mode;
                Cmd::none()
            }
            Msg::ControllerInput(url) => {
                self.controller_url = url;
                self.join_error = None;
                Cmd::none()
            }
            Msg::InviteInput(invite) => {
                self.invite = invite;
                self.join_error = None;
                self.notice = None;
                if let Some((base, _)) = split_invite_url(&self.invite) {
                    self.controller_url = base;
                }
                Cmd::none()
            }
            Msg::GoConsent => {
                if self.busy.is_some() {
                    return Cmd::none();
                }
                self.join_error = None;
                self.notice = None;
                let invite = self.invite.trim().to_owned();
                if invite.is_empty() {
                    self.join_error = Some("请先粘贴平台给你的邀请码或邀请链接。".into());
                    return Cmd::none();
                }
                if let Some((base, code)) = split_invite_url(&invite) {
                    self.controller_url = base.clone();
                    self.invite = format!("{base}/join/{code}");
                    self.screen = Screen::Consent;
                    return Cmd::none();
                }
                if let Some(code) = normalize_bare_code(&invite) {
                    self.invite = code;
                    let controller = self.controller_url.trim();
                    if !(controller.starts_with("https://") || controller.starts_with("http://")) {
                        self.join_error = Some(
                            "请先填写平台给你的服务平台地址（以 https:// 开头），或直接粘贴完整邀请链接。"
                                .into(),
                        );
                        return Cmd::none();
                    }
                    self.screen = Screen::Consent;
                    return Cmd::none();
                }
                self.join_error = Some(
                    "邀请码格式不对：应是以 inv- 开头共 40 位的邀请码，或完整的邀请链接。".into(),
                );
                Cmd::none()
            }
            Msg::GoJoin => {
                if self.busy.is_some() {
                    return Cmd::none();
                }
                self.join_error = None;
                self.notice = None;
                self.screen = Screen::Join;
                Cmd::none()
            }
            Msg::AcceptAndJoin => {
                if self.busy.is_some() {
                    return Cmd::none();
                }
                let invite = self.invite.trim().to_owned();
                let controller = self.controller_url.trim().to_owned();
                self.join_error = None;
                self.busy = Some(Busy::Join);
                self.spawn(
                    move |bridge| bridge.join(&invite, &controller, DEFAULT_CONSENT),
                    Msg::Joined,
                )
            }
            Msg::Joined(Ok(cfg)) => {
                self.controller_url = cfg.controller_url.clone();
                self.config = Some(cfg);
                self.screen = Screen::Main;
                self.join_error = None;
                self.notice = None;
                self.wallet_error = None;
                self.service_error = None;
                self.action_error = None;
                self.wallet = WalletInfo::default();
                self.edge_status = None;
                // The invite is already consumed: install/start the service
                // as a separate step so a service failure never invites a
                // second join attempt.
                self.busy = Some(Busy::Service);
                self.waiting_service = true;
                self.service_wait_ticks = 0;
                let service_cmd = self.ensure_service_cmd();
                let refresh = self.refresh_cmd();
                Cmd::batch([service_cmd, refresh])
            }
            Msg::Joined(Err(err)) => {
                self.busy = None;
                self.join_error = Some(Self::human_error(&err));
                Cmd::none()
            }
            Msg::Refresh => self.refresh_cmd(),
            Msg::WalletFetched(wallet) => {
                self.wallet = wallet;
                self.wallet_error = None;
                Cmd::none()
            }
            Msg::WalletFailed(err) => {
                self.wallet_error = Some(Self::human_error(&err));
                Cmd::none()
            }
            Msg::StatusFetched(status) => {
                if let Some(_live) = &status {
                    self.waiting_service = false;
                    self.service_wait_ticks = 0;
                    self.service_error = None;
                } else if self.waiting_service {
                    self.service_wait_ticks = self.service_wait_ticks.saturating_add(1);
                    if self.service_wait_ticks >= SERVICE_START_GRACE_TICKS {
                        self.waiting_service = false;
                    }
                }
                self.edge_status = status;
                Cmd::none()
            }
            Msg::TogglePause => {
                if self.busy.is_some() {
                    return Cmd::none();
                }
                let Some(status) = self.edge_status.as_ref().filter(|s| s.running) else {
                    return Cmd::none();
                };
                let cmd = if status.paused {
                    meow_iroh::ControlCommand::Resume
                } else {
                    meow_iroh::ControlCommand::Pause
                };
                self.action_error = None;
                self.busy = Some(Busy::Toggle);
                self.spawn(move |bridge| bridge.send_command(cmd), Msg::CommandDone)
            }
            Msg::CommandDone(Ok(())) => {
                self.busy = None;
                self.action_error = None;
                self.refresh_cmd()
            }
            Msg::CommandDone(Err(err)) => {
                self.busy = None;
                self.action_error = Some(Self::human_error(&err));
                Cmd::none()
            }
            Msg::EnsureService => {
                if self.busy.is_some() || self.config.is_none() {
                    return Cmd::none();
                }
                self.action_error = None;
                self.service_error = None;
                self.waiting_service = true;
                self.service_wait_ticks = 0;
                self.busy = Some(Busy::Service);
                self.ensure_service_cmd()
            }
            Msg::ServiceEnsured(Ok(())) => {
                self.busy = None;
                self.service_error = None;
                self.waiting_service = true;
                self.service_wait_ticks = 0;
                self.refresh_cmd()
            }
            Msg::ServiceEnsured(Err(err)) => {
                self.busy = None;
                self.waiting_service = false;
                self.service_error = Some(Self::human_service_error(&err));
                Cmd::none()
            }
            Msg::GoDetails => {
                if self.screen == Screen::Main {
                    self.screen = Screen::Details;
                    self.refresh_cmd()
                } else {
                    Cmd::none()
                }
            }
            Msg::GoMain => {
                if self.screen == Screen::Details {
                    self.screen = Screen::Main;
                    self.refresh_cmd()
                } else {
                    Cmd::none()
                }
            }
            Msg::OptOut => {
                if self.busy.is_some() || self.config.is_none() {
                    return Cmd::none();
                }
                self.action_error = None;
                self.confirm_opt_out = true;
                Cmd::none()
            }
            Msg::CancelOptOut => {
                if self.busy == Some(Busy::Revoke) {
                    return Cmd::none();
                }
                self.confirm_opt_out = false;
                self.action_error = None;
                Cmd::none()
            }
            Msg::ConfirmOptOut => {
                if self.busy.is_some() {
                    return Cmd::none();
                }
                let Some(cfg) = self.config.clone() else {
                    return Cmd::none();
                };
                self.action_error = None;
                self.busy = Some(Busy::Revoke);
                self.spawn(move |bridge| bridge.revoke(&cfg), Msg::OptOutDone)
            }
            Msg::OptOutDone(Ok(())) => {
                self.busy = None;
                self.confirm_opt_out = false;
                self.config = None;
                self.wallet = WalletInfo::default();
                self.edge_status = None;
                self.invite.clear();
                self.notice = Some("已退出并撤销授权，本机配置已清除。".into());
                self.join_error = None;
                self.wallet_error = None;
                self.service_error = None;
                self.action_error = None;
                self.waiting_service = false;
                self.service_wait_ticks = 0;
                self.screen = Screen::Join;
                Cmd::none()
            }
            Msg::OptOutDone(Err(err)) => {
                self.busy = None;
                self.action_error = Some(Self::human_error(&err));
                Cmd::none()
            }
        }
    }

    fn subscriptions(&self) -> Vec<Sub<Msg>> {
        if matches!(self.screen, Screen::Main | Screen::Details) {
            vec![Sub::every("refresh", Duration::from_secs(3), || {
                Msg::Refresh
            })]
        } else {
            Vec::new()
        }
    }

    fn theme(&self) -> Theme {
        Theme::from_accent(
            150.0,
            if self.dark_mode {
                Mode::Dark
            } else {
                Mode::Light
            },
        )
    }

    fn view(&self) -> Element<Msg> {
        views::view(self)
    }
}

//! Elm-shaped `Model` / `Msg` / `App` for the fenestra control panel.

use std::sync::Arc;
use std::time::Duration;

use fenestra::prelude::*;

use crate::bridge::{Bridge, RealBridge};
use crate::types::{JoinTerms, LocalConfig, Screen, WalletInfo};
use crate::views;

/// Default owner-consent declaration (matches the CLI default; the text is
/// never logged or transmitted beyond the explicit join request).
const DEFAULT_CONSENT: &str = "self-owned";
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
    PasteInvite,
    InvitePasted(Result<String, String>),
    ClearInvite,
    ToggleController,
    GoConsent,
    TermsFetched(Result<JoinTerms, String>),
    /// Retry the consent-screen terms lookup after it failed.
    RetryTerms,
    GoJoin,
    AcceptAndJoin,
    Joined(Result<LocalConfig, String>),
    Refresh,
    /// One-second clock tick so the top bar can show how fresh the
    /// data on screen is ("更新于 x 秒前").
    Tick,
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
    OpenTos(String),
    OpenTosDone(Result<(), String>),
}

pub struct Model {
    pub bridge: Arc<dyn Bridge>,
    pub screen: Screen,
    pub dark_mode: bool,
    pub controller_url: String,
    /// Whether the controller-address field is expanded on the join screen.
    /// Most users paste a complete link, so the field stays tucked away
    /// until a bare code needs a platform address or the user asks to edit.
    pub show_controller: bool,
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
    /// Pause/resume/revoke/open-link failure; cleared on the next attempt or
    /// a successful action.
    pub action_error: Option<String>,
    pub busy: Option<Busy>,
    /// True between a successful service launch and the first status
    /// snapshot, so the UI says "starting…" instead of "not running".
    pub waiting_service: bool,
    pub service_wait_ticks: u8,
    pub confirm_opt_out: bool,
    pub config: Option<LocalConfig>,
    pub wallet: WalletInfo,
    /// False until the first successful wallet fetch; numbers show `—`
    /// rather than a misleading zero before then.
    pub wallet_loaded: bool,
    pub edge_status: Option<meow_iroh::EdgeStatus>,
    /// False until the first status poll resolves, so startup says
    /// "checking…" instead of flashing a red "not running".
    pub status_checked: bool,
    /// Consent versions fetched from the platform before agreeing.
    pub terms: Option<JoinTerms>,
    pub terms_loading: bool,
    pub terms_error: Option<String>,
    /// Seconds since the last completed status/wallet refresh; `None` before
    /// the first refresh resolves (the top bar then says "正在更新…").
    pub update_age_secs: Option<u32>,
    /// Focus token for the invite field: a fresh value on first render,
    /// after clearing, and whenever the join screen is entered, so keyboard
    /// focus lands on the one field the user has to fill.
    pub join_focus: u64,
    /// Focus token for the opt-out trigger after the confirmation dialog
    /// closes (0 while not restoring), so closing the dialog returns focus
    /// to the control that opened it.
    pub logout_focus: u64,
    /// Changes on every screen change so the content scroller resets to the
    /// top instead of carrying the previous screen's offset over.
    pub nav_seq: u64,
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
        let dark_mode = bridge.load_dark_mode().unwrap_or(false);
        Self {
            bridge,
            screen: Screen::Join,
            dark_mode,
            controller_url: String::new(),
            show_controller: false,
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
            wallet_loaded: false,
            edge_status: None,
            status_checked: false,
            terms: None,
            terms_loading: false,
            terms_error: None,
            update_age_secs: None,
            join_focus: 1,
            logout_focus: 0,
            nav_seq: 1,
        }
    }

    pub fn bootstrap(&mut self) {
        if let Some(cfg) = self.bridge.load_config() {
            self.controller_url = cfg.controller_url.clone();
            self.config = Some(cfg);
            self.show(Screen::Main);
        }
    }

    /// Switches screens and bumps the scroll token when the screen actually
    /// changes, so the new screen starts at the top.
    fn show(&mut self, screen: Screen) {
        if self.screen != screen {
            self.screen = screen;
            self.nav_seq = next_token(self.nav_seq);
            self.logout_focus = 0;
        }
    }

    fn spawn<T: Send + 'static>(
        &self,
        work: impl FnOnce(Arc<dyn Bridge>) -> T + Send + 'static,
        into_msg: impl FnOnce(T) -> Msg + Send + 'static,
    ) -> Cmd<Msg> {
        let bridge = Arc::clone(&self.bridge);
        Cmd::task(move || into_msg(work(bridge)))
    }

    fn apply_invite_input(&mut self, invite: String) {
        self.invite = invite;
        self.join_error = None;
        self.notice = None;
        if let Some((base, code)) = split_invite_url(&self.invite) {
            self.invite = format!("{base}/join/{code}");
            self.controller_url = base;
        }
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
            "请点「启动服务」重试；仍不行请重新安装程序包。".into()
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

/// Next non-zero token for a monotonic focus/scroll request: the framework
/// only replays a request when its token changes.
fn next_token(token: u64) -> u64 {
    let next = token.wrapping_add(1);
    if next == 0 {
        1
    } else {
        next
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

    fn init_cmd(&mut self) -> Cmd<Msg> {
        if self.config.is_some() && matches!(self.screen, Screen::Main | Screen::Details) {
            self.refresh_cmd()
        } else {
            Cmd::none()
        }
    }

    fn update_with(&mut self, msg: Msg) -> Cmd<Msg> {
        match msg {
            Msg::ToggleTheme => {
                self.dark_mode = !self.dark_mode;
                self.bridge.save_dark_mode(self.dark_mode);
                Cmd::none()
            }
            Msg::ToggleController => {
                self.show_controller = !self.show_controller;
                Cmd::none()
            }
            Msg::ControllerInput(url) => {
                self.controller_url = url;
                self.join_error = None;
                Cmd::none()
            }
            Msg::InviteInput(invite) => {
                self.apply_invite_input(invite);
                Cmd::none()
            }
            Msg::PasteInvite => {
                if self.busy.is_some() {
                    return Cmd::none();
                }
                self.join_error = None;
                self.spawn(|bridge| bridge.read_clipboard(), Msg::InvitePasted)
            }
            Msg::InvitePasted(Ok(text)) => {
                let text = text.trim().to_owned();
                if text.is_empty() {
                    self.join_error = Some("剪贴板里没有文字，请先复制邀请码或邀请链接。".into());
                } else {
                    self.apply_invite_input(text);
                }
                Cmd::none()
            }
            Msg::InvitePasted(Err(_)) => {
                self.join_error = Some("无法读取剪贴板，请手动粘贴邀请码或邀请链接。".into());
                Cmd::none()
            }
            Msg::ClearInvite => {
                self.invite.clear();
                self.join_error = None;
                self.notice = None;
                // The clear affordance disappears with the text; put focus
                // back in the field instead of dropping it.
                self.join_focus = next_token(self.join_focus);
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
                } else if let Some(code) = normalize_bare_code(&invite) {
                    self.invite = code;
                    let controller = self.controller_url.trim().to_owned();
                    if !(controller.starts_with("https://") || controller.starts_with("http://")) {
                        self.show_controller = true;
                        self.join_error = Some(
                            "请先填写平台给你的服务平台地址（以 https:// 开头），或直接粘贴完整邀请链接。"
                                .into(),
                        );
                        return Cmd::none();
                    }
                    self.controller_url = controller;
                } else {
                    self.join_error = Some(
                        "邀请码格式不对：应是以 inv- 开头共 40 位的邀请码，或完整的邀请链接。"
                            .into(),
                    );
                    return Cmd::none();
                }
                self.show(Screen::Consent);
                self.terms = None;
                self.terms_error = None;
                self.terms_loading = true;
                let controller = self.controller_url.clone();
                self.spawn(
                    move |bridge| bridge.fetch_join_terms(&controller),
                    Msg::TermsFetched,
                )
            }
            Msg::TermsFetched(Ok(terms)) => {
                self.terms = Some(terms);
                self.terms_loading = false;
                self.terms_error = None;
                Cmd::none()
            }
            Msg::TermsFetched(Err(_)) => {
                self.terms = None;
                self.terms_loading = false;
                self.terms_error = Some(
                    "暂时取不到当前条款版本，入网成功后会在「贡献明细」里显示本次同意的版本。"
                        .into(),
                );
                Cmd::none()
            }
            Msg::RetryTerms => {
                if self.terms_loading || self.busy.is_some() {
                    return Cmd::none();
                }
                self.terms_error = None;
                self.terms_loading = true;
                let controller = self.controller_url.clone();
                self.spawn(
                    move |bridge| bridge.fetch_join_terms(&controller),
                    Msg::TermsFetched,
                )
            }
            Msg::GoJoin => {
                if self.busy.is_some() {
                    return Cmd::none();
                }
                self.join_error = None;
                self.notice = None;
                self.terms = None;
                self.terms_error = None;
                self.terms_loading = false;
                self.show(Screen::Join);
                self.join_focus = next_token(self.join_focus);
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
                self.show(Screen::Main);
                self.join_error = None;
                self.notice = None;
                self.wallet_error = None;
                self.service_error = None;
                self.action_error = None;
                self.terms = None;
                self.terms_error = None;
                self.terms_loading = false;
                self.wallet = WalletInfo::default();
                self.wallet_loaded = false;
                self.edge_status = None;
                self.status_checked = false;
                self.update_age_secs = None;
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
            Msg::Tick => {
                if let Some(age) = self.update_age_secs.as_mut() {
                    *age = age.saturating_add(1);
                }
                Cmd::none()
            }
            Msg::WalletFetched(wallet) => {
                self.wallet = wallet;
                self.wallet_loaded = true;
                self.wallet_error = None;
                self.update_age_secs = Some(0);
                Cmd::none()
            }
            Msg::WalletFailed(err) => {
                self.wallet_error = Some(Self::human_error(&err));
                self.update_age_secs = Some(0);
                Cmd::none()
            }
            Msg::StatusFetched(status) => {
                self.status_checked = true;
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
                self.update_age_secs = Some(0);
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
                    self.show(Screen::Details);
                    self.refresh_cmd()
                } else {
                    Cmd::none()
                }
            }
            Msg::GoMain => {
                if self.screen == Screen::Details {
                    self.show(Screen::Main);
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
                let was_open = self.confirm_opt_out;
                self.confirm_opt_out = false;
                self.action_error = None;
                // Closing the dialog hands focus back to the button that
                // opened it, the way a keyboard user expects.
                if was_open {
                    self.logout_focus = next_token(self.logout_focus.max(1));
                }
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
                self.wallet_loaded = false;
                self.edge_status = None;
                self.status_checked = false;
                self.invite.clear();
                self.show_controller = false;
                self.terms = None;
                self.terms_loading = false;
                self.terms_error = None;
                self.notice = Some("已退出并撤销授权，本机配置已清除。".into());
                self.join_error = None;
                self.wallet_error = None;
                self.service_error = None;
                self.action_error = None;
                self.waiting_service = false;
                self.service_wait_ticks = 0;
                self.update_age_secs = None;
                self.show(Screen::Join);
                self.join_focus = next_token(self.join_focus);
                Cmd::none()
            }
            Msg::OptOutDone(Err(err)) => {
                self.busy = None;
                self.action_error = Some(Self::human_error(&err));
                Cmd::none()
            }
            Msg::OpenTos(url) => {
                self.action_error = None;
                self.spawn(
                    move |_| crate::bridge::open_external(&url),
                    Msg::OpenTosDone,
                )
            }
            Msg::OpenTosDone(Ok(())) => Cmd::none(),
            Msg::OpenTosDone(Err(_)) => {
                self.action_error =
                    Some("没能打开浏览器，请手动把条款链接复制到浏览器打开。".into());
                Cmd::none()
            }
        }
    }

    fn subscriptions(&self) -> Vec<Sub<Msg>> {
        if matches!(self.screen, Screen::Main | Screen::Details) {
            vec![
                Sub::every("refresh", Duration::from_secs(3), || Msg::Refresh),
                Sub::every("clock", Duration::from_secs(1), || Msg::Tick),
            ]
        } else {
            Vec::new()
        }
    }

    fn theme(&self) -> Theme {
        crate::design::app_theme(self.dark_mode)
    }

    fn view(&self) -> Element<Msg> {
        views::view(self)
    }
}

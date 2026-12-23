//! Elm-shaped `Model` / `Msg` / `App` for the fenestra control panel.

use std::sync::Arc;
use std::time::Duration;

use fenestra::prelude::*;

use crate::bridge::RealBridge;

use crate::bridge::Bridge;
use crate::types::{LocalConfig, Screen, WalletInfo};
use crate::views;

/// Default owner-consent declaration (matches the CLI default; the text is
/// never logged or transmitted beyond the explicit join request).
const DEFAULT_CONSENT: &str = "self-owned";
const DEFAULT_CONTROLLER: &str = "https://controller.meow.local";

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
    ToggleTheme,
    GoDetails,
    GoMain,
    OptOut,
    OptOutDone(Result<(), String>),
}

pub struct Model {
    pub bridge: Arc<dyn Bridge>,
    pub screen: Screen,
    pub dark_mode: bool,
    pub controller_url: String,
    pub invite: String,
    pub notice: Option<String>,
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
        if text.starts_with("http://") || text.starts_with("https://") {
            return Some(text.to_owned());
        }
        if text.starts_with("inv-") && text.len() == 40 {
            return Some(format!(
                "{}/join/{text}",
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
        } else if err.contains("identity_conflict") || err.contains("invite") {
            "这个邀请码与当前设备不匹配，请联系平台。".into()
        } else if err.contains("无法连接") || err.contains("积分服务") || err.contains("积分查询")
        {
            "暂时连不上积分服务，稍后会自动重试。".into()
        } else if err.contains("撤销") {
            "撤销授权没有成功，请检查网络后重试。".into()
        } else {
            "出了点小问题，请稍后重试或联系平台。".into()
        }
    }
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
                Cmd::none()
            }
            Msg::InviteInput(invite) => {
                self.invite = invite;
                Cmd::none()
            }
            Msg::GoConsent => {
                self.notice = None;
                if self.invite.trim().is_empty() {
                    self.notice = Some("请先粘贴平台给你的邀请码或邀请链接。".into());
                    return Cmd::none();
                }
                if self.join_link().is_none() {
                    self.notice = Some("邀请码格式不对，请复制完整的 inv- 开头邀请码。".into());
                    return Cmd::none();
                }
                self.screen = Screen::Consent;
                Cmd::none()
            }
            Msg::GoJoin => {
                self.notice = None;
                self.screen = Screen::Join;
                Cmd::none()
            }
            Msg::AcceptAndJoin => {
                let invite = self.invite.trim().to_owned();
                let controller = self.controller_url.trim().to_owned();
                self.notice = Some("正在入网，请稍候…".into());
                self.spawn(
                    move |bridge| bridge.join(&invite, &controller, DEFAULT_CONSENT),
                    Msg::Joined,
                )
            }
            Msg::Joined(Ok(cfg)) => {
                self.controller_url = cfg.controller_url.clone();
                self.config = Some(cfg);
                self.screen = Screen::Main;
                self.notice = None;
                self.refresh_cmd()
            }
            Msg::Joined(Err(err)) => {
                self.notice = Some(Self::human_error(&err));
                Cmd::none()
            }
            Msg::Refresh => self.refresh_cmd(),
            Msg::WalletFetched(wallet) => {
                self.wallet = wallet;
                self.notice = None;
                Cmd::none()
            }
            Msg::WalletFailed(err) => {
                self.notice = Some(Self::human_error(&err));
                Cmd::none()
            }
            Msg::StatusFetched(status) => {
                self.edge_status = status;
                Cmd::none()
            }
            Msg::TogglePause => {
                let cmd = if self.edge_status.as_ref().is_some_and(|s| s.paused) {
                    meow_iroh::ControlCommand::Resume
                } else {
                    meow_iroh::ControlCommand::Pause
                };
                self.spawn(move |bridge| bridge.send_command(cmd), Msg::CommandDone)
            }
            Msg::CommandDone(Ok(())) => self.refresh_cmd(),
            Msg::CommandDone(Err(err)) => {
                self.notice = Some(Self::human_error(&err));
                Cmd::none()
            }
            Msg::GoDetails => {
                self.screen = Screen::Details;
                self.refresh_cmd()
            }
            Msg::GoMain => {
                self.screen = Screen::Main;
                self.refresh_cmd()
            }
            Msg::OptOut => {
                let Some(cfg) = self.config.clone() else {
                    return Cmd::none();
                };
                self.notice = Some("正在退出并撤销授权…".into());
                self.spawn(move |bridge| bridge.revoke(&cfg), Msg::OptOutDone)
            }
            Msg::OptOutDone(Ok(())) => {
                self.config = None;
                self.wallet = WalletInfo::default();
                self.edge_status = None;
                self.invite.clear();
                self.notice = Some("已退出并撤销授权，本机配置已清除。".into());
                self.screen = Screen::Join;
                Cmd::none()
            }
            Msg::OptOutDone(Err(err)) => {
                self.notice = Some(Self::human_error(&err));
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

impl Model {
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

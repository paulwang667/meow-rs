//! Elm-shaped `Model` / `Msg` / `App` for the fenestra control panel.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use fenestra::prelude::*;

use crate::bridge::{Bridge, RealBridge};
use crate::local_proxy::{LocalProxyForwarder, ProxyCredentials};
use crate::poster;
use crate::system_proxy::{self, RestoreOutcome};
use crate::types::{
    ConnectionView, ConsumerState, DeviceSessionView, IssuedCredential, IssuedInvite, JoinTerms,
    LocalConfig, RoutingConfig, RoutingMode, Screen, SelfInviteLimits, StatementView, UsageView,
    WalletInfo,
};
use crate::views;

/// Default owner-consent declaration (matches the CLI default; the text is
/// never logged or transmitted beyond the explicit join request).
const DEFAULT_CONSENT: &str = "self-owned";
/// Preconfigured control plane so a bare invite code needs no address entry;
/// a complete invite link still overrides it with the URL's own host.
pub const DEFAULT_CONTROLLER_URL: &str = "https://cp.ai4opc.com.cn";
/// Public website serving `/join/<code>` invite landing pages.
pub const INVITE_SITE_URL: &str = "https://www.ai4opc.com.cn";

pub fn invite_link(code: &str) -> String {
    format!("{}/join/{}", INVITE_SITE_URL, code)
}

/// Plain-language invitation text for chat apps; the URL stays on its own button.
pub fn invite_text(code: &str) -> String {
    format!(
        "朋友邀请你加入 MewEdge：复制邀请码 {code}，打开桌面客户端粘贴即可开始（限时有效）。"
    )
}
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
    Pairing,
    SelfInvite,
    Consumer,
    SystemProxy,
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
    /// 7-day contribution periods plus the `acc-` token used to fetch them.
    StatementsFetched(Result<(StatementView, String), String>),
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
    /// Mint a one-time pairing code for cross-device / browser access.
    IssuePairingCode,
    PairingCodeIssued(Result<String, String>),
    ClearPairingCode,
    CopyPairingCode,
    PairingCodeCopied(Result<(), String>),
    // --- Self-service invite (share with a friend, server-capped) ---
    SelfInviteLimitsFetched(Result<SelfInviteLimits, String>),
    IssueSelfInvite,
    SelfInviteIssued(Result<IssuedInvite, String>),
    CopySelfInviteLink,
    SelfInviteLinkCopied(Result<(), String>),
    CopySelfInviteText,
    SelfInviteTextCopied(Result<(), String>),
    SaveSelfInvitePoster,
    SelfInvitePosterSaved(Result<String, String>),
    ClearSelfInvite,
    /// Build the tray icon once the event loop is running.
    InitTray,
    /// Restore the main window from the tray.
    TrayShow,
    /// Hide the main window to the tray; the background service keeps running.
    TrayHide,
    /// Quit the control panel; the background service keeps running.
    TrayQuit,
    // --- Desktop consumer mode (phase 1) ---
    GoConnect,
    ConsumerSession(Result<DeviceSessionView, String>),
    ConsumerTermsVersion(Result<JoinTerms, String>),
    ConsumerAcceptTerms,
    ConsumerTermsAccepted(Result<(), String>),
    ConsumerRefresh,
    ConsumerData(Result<(ConnectionView, UsageView), String>),
    ConsumerTransferAmount(String),
    ConsumerTransfer,
    ConsumerTransferDone(Result<(), String>),
    ConsumerIssueCredential,
    ConsumerRotateCredential(String),
    ConsumerRevokeCredential(String),
    ConsumerCredentialIssued(Result<(IssuedCredential, ConsumerState), String>),
    ConsumerCredentialChanged(Result<(), String>),
    ConsumerStateCleared(Result<(), String>),
    ConsumerCopyClash,
    ConsumerClashCopied(Result<(), String>),
    // --- Desktop consumer mode (phase 2: system proxy switch) ---
    ConsumerSystemProxyPrompt,
    ConsumerSystemProxyCancel,
    ConsumerSystemProxyEnable,
    ConsumerSystemProxyEnabled(Result<system_proxy::EnabledProxy, String>),
    ConsumerSystemProxyDisable,
    ConsumerSystemProxyDisabled(Result<RestoreOutcome, String>),
    // --- Desktop consumer mode (phase 3.2: local direct-suffix routing) ---
    ConsumerRoutingMode(RoutingMode),
    ConsumerDirectSuffixInput(String),
    ConsumerDirectSuffixAdd(String),
    ConsumerDirectSuffixRemove(String),
    CollabIp(String),
    OpenCollab,
    CollabOpened(Result<Arc<crate::collab::Desktop>, String>),
    StopCollab,
    OpenPortal,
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
    /// Daily contribution periods for the 7-day trend line; `None` until the
    /// first successful fetch, and never shown as fabricated history.
    pub statements: Option<StatementView>,
    /// Cached short-lived `acc-` session (with expiry) for statements polling.
    pub statements_token: Option<(String, Instant)>,
    pub statements_inflight: bool,
    pub last_statements_fetch: Option<Instant>,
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
    /// Whether the live window should install a system tray icon. Production
    /// launches enable it on macOS/Windows; headless harnesses keep it off.
    pub tray_enabled: bool,
    /// Set once the tray install (or its one failed attempt) has run.
    pub tray_ready: bool,
    /// Mirrors `App::main_visible`; the tray can hide and restore the window.
    pub window_visible: bool,
    /// One-time `pair-` code minted for cross-device access; cleared on
    /// navigation, opt-out or explicit dismissal.
    pub pairing_code: Option<String>,
    /// Transient confirmation after copying the pairing code.
    pub pairing_copied: bool,
    /// Server-capped self-invite quota shown on the details screen.
    pub self_invite_limits: Option<SelfInviteLimits>,
    /// Fresh one-time `inv-` code; plaintext lives only in memory until cleared.
    pub self_invite_code: Option<String>,
    pub self_invite_copied: bool,
    pub self_invite_text_copied: bool,
    /// Branded QR poster rendered locally from the public invite link.
    pub self_invite_poster: Option<ImageData>,
    pub self_invite_saved_path: Option<String>,
    /// Local 0600 consumer credential state (contains plaintext proxy pass).
    pub consumer_state: Option<ConsumerState>,
    /// In-memory, scope-restricted `acc-` session derived from `dev-`.
    pub device_session: Option<DeviceSessionView>,
    pub device_session_expires_at: Option<Instant>,
    pub connection: Option<ConnectionView>,
    pub usage: Option<UsageView>,
    /// Target platform terms version when the device session is gated.
    pub consumer_terms_required: Option<String>,
    pub transfer_amount: String,
    pub consumer_error: Option<String>,
    pub consumer_notice: Option<String>,
    pub clash_copied: bool,
    /// Whether the OS HTTP/HTTPS proxy currently points at our loopback forwarder.
    pub system_proxy_enabled: bool,
    /// Inline confirmation before taking over OS proxy settings.
    pub confirm_system_proxy: bool,
    /// Loopback address of the active local HTTP proxy forwarder.
    pub local_proxy_addr: Option<SocketAddr>,
    /// Owns the loopback forwarder while the OS proxy is enabled.
    pub local_proxy: Option<Arc<LocalProxyForwarder>>,
    /// Draft input for adding a custom direct-connect domain suffix.
    pub collab_ip: String,
    pub collab: Option<Arc<crate::collab::Desktop>>,
    pub collab_starting: bool,
    pub direct_suffix_input: String,
}

impl Default for Model {
    fn default() -> Self {
        Self::new()
    }
}

impl Model {
    /// Production model: reads `~/.meow/edge.json` on startup and attaches
    /// the system tray on platforms that support it.
    pub fn new() -> Self {
        let mut model = Self::with_bridge(Arc::new(RealBridge));
        model.tray_enabled = cfg!(any(target_os = "macos", target_os = "windows"));
        model
    }

    /// Offline-injectable model for headless verification.
    pub fn with_bridge(bridge: Arc<dyn Bridge>) -> Self {
        let dark_mode = bridge.load_dark_mode().unwrap_or(false);
        Self {
            bridge,
            screen: Screen::Join,
            dark_mode,
            controller_url: DEFAULT_CONTROLLER_URL.to_owned(),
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
            statements: None,
            statements_token: None,
            statements_inflight: false,
            last_statements_fetch: None,
            edge_status: None,
            status_checked: false,
            terms: None,
            terms_loading: false,
            terms_error: None,
            update_age_secs: None,
            join_focus: 1,
            logout_focus: 0,
            nav_seq: 1,
            tray_enabled: false,
            tray_ready: false,
            window_visible: true,
            pairing_code: None,
            pairing_copied: false,
            self_invite_limits: None,
            self_invite_code: None,
            self_invite_copied: false,
            self_invite_text_copied: false,
            self_invite_poster: None,
            self_invite_saved_path: None,
            consumer_state: None,
            device_session: None,
            device_session_expires_at: None,
            connection: None,
            usage: None,
            consumer_terms_required: None,
            transfer_amount: String::new(),
            consumer_error: None,
            consumer_notice: None,
            clash_copied: false,
            system_proxy_enabled: false,
            confirm_system_proxy: false,
            local_proxy_addr: None,
            local_proxy: None,
            collab_ip: String::new(),
            collab: None,
            collab_starting: false,
            direct_suffix_input: String::new(),
        }
    }

    pub fn bootstrap(&mut self) {
        // A leftover 0600 restore snapshot means the previous run may have
        // exited abnormally while the OS proxy was enabled. Restore it before
        // showing any UI, without overwriting a proxy owned by another app.
        if self.bridge.load_proxy_restore().is_some() {
            match system_proxy::restore_system_proxy_snapshot(self.bridge.as_ref()) {
                Ok(RestoreOutcome::Restored) => {
                    self.consumer_notice =
                        Some("检测到上次可能异常退出，已自动还原系统代理设置。".into());
                }
                Ok(RestoreOutcome::OwnedByOther) => {
                    self.consumer_notice =
                        Some("系统代理已被其他软件接管，已清理本机还原快照。".into());
                }
                _ => {}
            }
        }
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

    fn human_pairing_error(err: &str) -> String {
        if err.contains("HTTP 401") || err.contains("HTTP 403") {
            "设备凭证已失效，请重新入网后再生成配对码。".into()
        } else if err.contains("HTTP 409") {
            "当前活跃配对码已达上限，请等旧配对码过期后再试。".into()
        } else {
            Self::human_error(err)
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

    fn refresh_cmd(&mut self) -> Cmd<Msg> {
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
        let statements_cmd = self.statements_cmd();
        Cmd::batch([status_cmd, wallet_cmd, statements_cmd])
    }

    /// Statements are a slow-changing daily series, so poll them at most once
    /// every 30 seconds (and never overlap requests) rather than on every 3s
    /// status tick.
    fn statements_cmd(&mut self) -> Cmd<Msg> {
        const STATEMENTS_POLL: Duration = Duration::from_secs(30);
        if self.statements_inflight
            || self
                .last_statements_fetch
                .is_some_and(|at| at.elapsed() < STATEMENTS_POLL)
        {
            return Cmd::none();
        }
        let Some(cfg) = self.config.clone() else {
            return Cmd::none();
        };
        let token = self.active_consumer_token().or_else(|| {
            self.statements_token
                .as_ref()
                .filter(|(_, deadline)| Instant::now() < *deadline)
                .map(|(token, _)| token.clone())
        });
        self.statements_inflight = true;
        self.last_statements_fetch = Some(Instant::now());
        self.spawn(
            move |bridge| bridge.fetch_statements(&cfg, token.as_deref()),
            Msg::StatementsFetched,
        )
    }

    fn active_consumer_token(&self) -> Option<String> {
        let session = self.device_session.as_ref()?;
        let fresh = self
            .device_session_expires_at
            .is_some_and(|deadline| Instant::now() < deadline);
        if fresh && session.access_token.starts_with("acc-") {
            Some(session.access_token.clone())
        } else {
            None
        }
    }

    fn clear_consumer_session(&mut self) {
        self.device_session = None;
        self.device_session_expires_at = None;
        self.connection = None;
        self.usage = None;
    }

    fn consumer_session_cmd(&self) -> Cmd<Msg> {
        let Some(cfg) = self.config.clone() else {
            return Cmd::none();
        };
        self.spawn(
            move |bridge| bridge.exchange_device_session(&cfg),
            Msg::ConsumerSession,
        )
    }

    fn consumer_data_cmd(&self) -> Cmd<Msg> {
        let Some(cfg) = self.config.clone() else {
            return Cmd::none();
        };
        let Some(token) = self.active_consumer_token() else {
            return self.consumer_session_cmd();
        };
        self.spawn(
            move |bridge| {
                let connection = bridge.get_connection(&cfg, &token)?;
                let usage = bridge.get_usage(&cfg, &token, 7)?;
                Ok((connection, usage))
            },
            Msg::ConsumerData,
        )
    }

    fn consumer_task<T, F>(
        &self,
        work: F,
        into_msg: impl FnOnce(Result<T, String>) -> Msg + Send + 'static,
    ) -> Cmd<Msg>
    where
        T: Send + 'static,
        F: FnOnce(Arc<dyn Bridge>, LocalConfig, String) -> Result<T, String> + Send + 'static,
    {
        let Some(cfg) = self.config.clone() else {
            return Cmd::none();
        };
        let Some(token) = self.active_consumer_token() else {
            return self.consumer_session_cmd();
        };
        let bridge = Arc::clone(&self.bridge);
        Cmd::task(move || into_msg(work(bridge, cfg, token)))
    }

    fn self_invite_limits_cmd(&self) -> Cmd<Msg> {
        self.consumer_task(
            |bridge, cfg, token| bridge.self_invite_limits(&cfg, &token),
            Msg::SelfInviteLimitsFetched,
        )
    }

    /// Issue or rotate a consumer credential and persist the one-time
    /// plaintext password into the 0600 local state file inside the worker
    /// thread; the plaintext never enters an error banner or log.
    /// Persist a local routing change atomically (0600) and hot-swap it into
    /// the running loopback forwarder without tearing down the OS proxy.
    fn apply_routing_update(&mut self, routing: RoutingConfig) {
        let Some(mut state) = self.consumer_state.clone() else {
            self.consumer_error = Some("请先签发消费凭证，再调整本机路由范围。".into());
            return;
        };
        state.routing = routing;
        if let Err(err) = self.bridge.save_consumer_state(&state) {
            self.consumer_error = Some(err);
            return;
        }
        if let Some(forwarder) = &self.local_proxy {
            if let Err(err) = forwarder.update_routing(state.routing.clone()) {
                self.consumer_error = Some(err);
                return;
            }
        }
        self.consumer_state = Some(state);
        self.consumer_error = None;
        self.consumer_notice = Some("本机路由范围已更新，系统代理保持连接。".into());
    }

    fn consumer_credential_cmd(&self, rotate: Option<String>) -> Cmd<Msg> {
        let Some(cfg) = self.config.clone() else {
            return Cmd::none();
        };
        let Some(token) = self.active_consumer_token() else {
            return self.consumer_session_cmd();
        };
        let template = ConsumerState {
            account_id: self
                .device_session
                .as_ref()
                .map(|s| s.account_id.clone())
                .unwrap_or_default(),
            endpoint: self
                .connection
                .as_ref()
                .map(|c| c.endpoint.clone())
                .unwrap_or_default(),
            port: self.connection.as_ref().map(|c| c.port).unwrap_or(443),
            issued_ts_ms: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_millis() as u64,
            routing: self
                .consumer_state
                .as_ref()
                .map(|s| s.routing.clone())
                .unwrap_or_default(),
            ..Default::default()
        };
        self.spawn(
            move |bridge| {
                let issued = match rotate {
                    Some(hash) => bridge.rotate_credential(&cfg, &token, &hash)?,
                    None => bridge.issue_credential(&cfg, &token, "MewEdge Desktop")?,
                };
                let mut state = template;
                state.credential_hash = issued.credential_hash.clone();
                state.proxy_user = issued.proxy_user.clone().unwrap_or_default();
                state.proxy_pass = issued.proxy_pass.clone().unwrap_or_default();
                let saved = if state.has_secret() {
                    bridge.save_consumer_state(&state)?;
                    state
                } else {
                    ConsumerState::default()
                };
                Ok((issued, saved))
            },
            Msg::ConsumerCredentialIssued,
        )
    }

    fn handle_consumer_err(&mut self, err: String) -> Cmd<Msg> {
        // Re-exchange at most once from a live session; `ConsumerSession(Err)`
        // deliberately does not call this to avoid an infinite retry loop.
        if self.device_session.is_some()
            && (err.contains("设备授权已失效") || err.contains("HTTP 401"))
        {
            self.clear_consumer_session();
            self.consumer_error = None;
            let disable = self.system_proxy_disable_cmd();
            return Cmd::batch([disable, self.consumer_session_cmd()]);
        }
        self.consumer_error = Some(err);
        Cmd::none()
    }

    fn system_proxy_disable_cmd(&self) -> Cmd<Msg> {
        let bridge = Arc::clone(&self.bridge);
        Cmd::task(move || {
            Msg::ConsumerSystemProxyDisabled(system_proxy::disable_system_proxy(bridge.as_ref()))
        })
    }

    fn consumer_guard(&mut self) -> bool {
        if self.busy.is_some() || self.config.is_none() {
            return false;
        }
        self.consumer_error = None;
        self.consumer_notice = None;
        self.clash_copied = false;
        true
    }
}

impl Drop for Model {
    fn drop(&mut self) {
        // Window close (`CloseRequested`) drops the runner and hence the
        // model; restore the OS proxy before releasing the loopback forwarder.
        if self.system_proxy_enabled || self.bridge.load_proxy_restore().is_some() {
            let _ = system_proxy::restore_system_proxy_snapshot(self.bridge.as_ref());
        }
        self.local_proxy.take();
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

    fn init(&mut self, proxy: Proxy<Msg>) {
        // Register the tray click/menu handlers before the runner claims the
        // process-wide muda menu hook (only when a tray will be created).
        if self.tray_enabled {
            crate::tray::install_handlers(proxy);
        }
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
        let cmd = self.handle(msg);
        self.sync_tray();
        cmd
    }

    fn subscriptions(&self) -> Vec<Sub<Msg>> {
        let mut subs = Vec::new();
        if matches!(self.screen, Screen::Main | Screen::Details) {
            subs.push(Sub::every("refresh", Duration::from_secs(3), || {
                Msg::Refresh
            }));
            subs.push(Sub::every("clock", Duration::from_secs(1), || Msg::Tick));
        }
        if self.screen == Screen::Connect {
            subs.push(Sub::every(
                "consumer-refresh",
                Duration::from_secs(10),
                || Msg::ConsumerRefresh,
            ));
        }
        if self.tray_enabled && !self.tray_ready {
            // tray-icon on macOS must be built once the event loop is
            // running, so defer creation to the first tick.
            subs.push(Sub::every("tray-init", Duration::from_millis(150), || {
                Msg::InitTray
            }));
        }
        subs
    }

    fn main_visible(&self) -> bool {
        self.window_visible
    }

    fn theme(&self) -> Theme {
        crate::design::app_theme(self.dark_mode)
    }

    fn view(&self) -> Element<Msg> {
        views::view(self)
    }
}

impl Model {
    fn handle(&mut self, msg: Msg) -> Cmd<Msg> {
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
                self.statements = None;
                self.statements_token = None;
                self.statements_inflight = false;
                self.last_statements_fetch = None;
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
            Msg::StatementsFetched(Ok((statements, token))) => {
                self.statements_inflight = false;
                self.statements = Some(statements);
                // Slightly shorter than the server's 15-minute `acc-` TTL.
                self.statements_token = Some((token, Instant::now() + Duration::from_secs(14 * 60)));
                Cmd::none()
            }
            Msg::StatementsFetched(Err(_)) => {
                // The trend is supplementary: stay silent on the main screen
                // and retry on the next poll window with a fresh session.
                self.statements_inflight = false;
                self.statements_token = None;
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
                    self.pairing_code = None;
                    self.pairing_copied = false;
                    self.self_invite_code = None;
                    self.self_invite_copied = false;
                    self.show(Screen::Details);
                    Cmd::batch([self.refresh_cmd(), self.self_invite_limits_cmd()])
                } else {
                    Cmd::none()
                }
            }
            Msg::GoMain => {
                if matches!(self.screen, Screen::Details | Screen::Connect) {
                    self.pairing_code = None;
                    self.pairing_copied = false;
                    self.self_invite_code = None;
                    self.self_invite_copied = false;
                    self.confirm_system_proxy = false;
                    self.show(Screen::Main);
                    let disable = self
                        .system_proxy_enabled
                        .then(|| self.system_proxy_disable_cmd());
                    match disable {
                        Some(cmd) => Cmd::batch([cmd, self.refresh_cmd()]),
                        None => self.refresh_cmd(),
                    }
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
                self.spawn(
                    move |bridge| {
                        let _ = system_proxy::disable_system_proxy(bridge.as_ref());
                        bridge.revoke(&cfg)
                    },
                    Msg::OptOutDone,
                )
            }
            Msg::OptOutDone(Ok(())) => {
                self.busy = None;
                self.confirm_opt_out = false;
                self.collab = None;
                self.collab_starting = false;
                self.collab_ip.clear();
                self.config = None;
                self.wallet = WalletInfo::default();
                self.wallet_loaded = false;
                self.statements = None;
                self.statements_token = None;
                self.statements_inflight = false;
                self.last_statements_fetch = None;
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
                self.pairing_code = None;
                self.pairing_copied = false;
                self.self_invite_code = None;
                self.self_invite_copied = false;
                self.self_invite_text_copied = false;
                self.self_invite_poster = None;
                self.self_invite_saved_path = None;
                self.self_invite_limits = None;
                self.consumer_state = None;
                self.system_proxy_enabled = false;
                self.confirm_system_proxy = false;
                self.local_proxy_addr = None;
                self.local_proxy = None;
                let clear_cmd = self.spawn(
                    |bridge| bridge.clear_consumer_state(),
                    |_| Msg::ConsumerStateCleared(Ok(())),
                );
                self.clear_consumer_session();
                self.consumer_terms_required = None;
                self.consumer_error = None;
                self.consumer_notice = None;
                self.transfer_amount.clear();
                self.clash_copied = false;
                self.show(Screen::Join);
                self.join_focus = next_token(self.join_focus);
                clear_cmd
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
            Msg::IssuePairingCode => {
                if self.busy.is_some() || self.config.is_none() || self.screen != Screen::Details {
                    return Cmd::none();
                }
                let Some(cfg) = self.config.clone() else {
                    return Cmd::none();
                };
                self.action_error = None;
                self.pairing_code = None;
                self.pairing_copied = false;
                self.busy = Some(Busy::Pairing);
                self.spawn(
                    move |bridge| bridge.issue_pairing_code(&cfg),
                    Msg::PairingCodeIssued,
                )
            }
            Msg::PairingCodeIssued(Ok(code)) => {
                self.busy = None;
                self.pairing_code = Some(code);
                Cmd::none()
            }
            Msg::PairingCodeIssued(Err(err)) => {
                self.busy = None;
                self.action_error = Some(Self::human_pairing_error(&err));
                Cmd::none()
            }
            Msg::ClearPairingCode => {
                self.pairing_code = None;
                self.pairing_copied = false;
                self.action_error = None;
                Cmd::none()
            }
            Msg::CopyPairingCode => {
                let Some(code) = self.pairing_code.clone() else {
                    return Cmd::none();
                };
                self.spawn(
                    move |bridge| bridge.write_clipboard(&code),
                    Msg::PairingCodeCopied,
                )
            }
            Msg::PairingCodeCopied(Ok(())) => {
                self.pairing_copied = true;
                self.action_error = None;
                Cmd::none()
            }
            Msg::PairingCodeCopied(Err(_)) => {
                self.action_error = Some("复制失败，请手动选中配对码复制。".into());
                Cmd::none()
            }
            Msg::SelfInviteLimitsFetched(Ok(limits)) => {
                self.self_invite_limits = Some(limits);
                Cmd::none()
            }
            Msg::SelfInviteLimitsFetched(Err(err)) => {
                self.self_invite_limits = None;
                self.action_error = Some(err);
                Cmd::none()
            }
            Msg::IssueSelfInvite => {
                if self.busy.is_some() || self.config.is_none() || self.screen != Screen::Details {
                    return Cmd::none();
                }
                if self.device_session.is_none() {
                    return self.consumer_session_cmd();
                }
                self.action_error = None;
                self.self_invite_code = None;
                self.self_invite_copied = false;
                self.self_invite_text_copied = false;
                self.self_invite_poster = None;
                self.self_invite_saved_path = None;
                self.busy = Some(Busy::SelfInvite);
                self.consumer_task(
                    |bridge, cfg, token| bridge.issue_self_invite(&cfg, &token),
                    Msg::SelfInviteIssued,
                )
            }
            Msg::SelfInviteIssued(Ok(invite)) => {
                self.busy = None;
                if let Some(limits) = &mut self.self_invite_limits {
                    limits.used_today = limits.used_today.saturating_add(1);
                    limits.used_total = limits.used_total.saturating_add(1);
                    limits.eligible = limits.gateway_configured
                        && limits.used_today < limits.daily_limit
                        && limits.used_total < limits.total_limit;
                }
                let link = invite_link(&invite.invite_code);
                self.self_invite_poster = poster::invite_poster(&link)
                    .ok()
                    .map(|p| image_payload(p.width, p.height, p.pixels));
                self.self_invite_code = Some(invite.invite_code);
                Cmd::none()
            }
            Msg::SelfInviteIssued(Err(err)) => {
                self.busy = None;
                self.action_error = Some(err);
                self.self_invite_limits_cmd()
            }
            Msg::CopySelfInviteLink => {
                let Some(code) = self.self_invite_code.clone() else {
                    return Cmd::none();
                };
                let link = invite_link(&code);
                self.spawn(
                    move |bridge| bridge.write_clipboard(&link),
                    Msg::SelfInviteLinkCopied,
                )
            }
            Msg::SelfInviteLinkCopied(Ok(())) => {
                self.self_invite_copied = true;
                self.self_invite_text_copied = false;
                self.self_invite_saved_path = None;
                self.action_error = None;
                Cmd::none()
            }
            Msg::SelfInviteLinkCopied(Err(_)) => {
                self.action_error = Some("复制失败，请手动选中邀请链接复制。".into());
                Cmd::none()
            }
            Msg::CopySelfInviteText => {
                let Some(code) = self.self_invite_code.clone() else {
                    return Cmd::none();
                };
                let text = invite_text(&code);
                self.spawn(
                    move |bridge| bridge.write_clipboard(&text),
                    Msg::SelfInviteTextCopied,
                )
            }
            Msg::SelfInviteTextCopied(Ok(())) => {
                self.self_invite_text_copied = true;
                self.self_invite_copied = false;
                self.self_invite_saved_path = None;
                self.action_error = None;
                Cmd::none()
            }
            Msg::SelfInviteTextCopied(Err(_)) => {
                self.action_error = Some("复制失败，请手动选中邀请码复制。".into());
                Cmd::none()
            }
            Msg::SaveSelfInvitePoster => {
                let Some(code) = self.self_invite_code.clone() else {
                    return Cmd::none();
                };
                let link = invite_link(&code);
                Cmd::task(move || {
                    poster::default_poster_path().and_then(|path| {
                        poster::write_poster_png(&link, &path)?;
                        Ok(path.to_string_lossy().into_owned())
                    })
                })
                .map(Msg::SelfInvitePosterSaved)
            }
            Msg::SelfInvitePosterSaved(Ok(path)) => {
                self.self_invite_saved_path = Some(path);
                self.self_invite_copied = false;
                self.self_invite_text_copied = false;
                self.action_error = None;
                Cmd::none()
            }
            Msg::SelfInvitePosterSaved(Err(err)) => {
                self.action_error = Some(err);
                Cmd::none()
            }
            Msg::ClearSelfInvite => {
                self.self_invite_code = None;
                self.self_invite_copied = false;
                self.self_invite_text_copied = false;
                self.self_invite_poster = None;
                self.self_invite_saved_path = None;
                self.action_error = None;
                Cmd::none()
            }
            Msg::GoConnect => {
                if self.config.is_none() || self.busy.is_some() {
                    return Cmd::none();
                }
                self.pairing_code = None;
                self.pairing_copied = false;
                self.self_invite_code = None;
                self.self_invite_copied = false;
                self.self_invite_text_copied = false;
                self.self_invite_poster = None;
                self.self_invite_saved_path = None;
                self.consumer_error = None;
                self.consumer_notice = None;
                self.consumer_terms_required = None;
                self.clash_copied = false;
                self.confirm_system_proxy = false;
                self.consumer_state = self.bridge.load_consumer_state();
                self.show(Screen::Connect);
                let session_cmd = self.consumer_session_cmd();
                let refresh = self.refresh_cmd();
                Cmd::batch([session_cmd, refresh])
            }
            Msg::ConsumerSession(Ok(session)) => {
                self.device_session_expires_at =
                    Some(Instant::now() + Duration::from_millis(session.expires_in_ms.max(1)));
                let must_accept_terms = session.must_accept_terms;
                let terms_version = session.terms_version.clone();
                self.device_session = Some(session);
                self.consumer_error = None;
                if must_accept_terms {
                    self.consumer_terms_required = Some(terms_version);
                    Cmd::none()
                } else {
                    self.consumer_terms_required = None;
                    let mut cmds = vec![self.consumer_data_cmd()];
                    if self.screen == Screen::Details {
                        cmds.push(self.self_invite_limits_cmd());
                    }
                    Cmd::batch(cmds)
                }
            }
            Msg::ConsumerSession(Err(err)) => {
                self.clear_consumer_session();
                if err.contains("条款") {
                    let Some(cfg) = self.config.clone() else {
                        return Cmd::none();
                    };
                    self.spawn(
                        move |bridge| bridge.fetch_platform_terms(&cfg),
                        Msg::ConsumerTermsVersion,
                    )
                } else {
                    self.consumer_error = Some(err);
                    Cmd::none()
                }
            }
            Msg::ConsumerTermsVersion(Ok(terms)) => {
                self.consumer_terms_required = Some(terms.terms_version);
                self.consumer_error = None;
                Cmd::none()
            }
            Msg::ConsumerTermsVersion(Err(_)) => {
                self.consumer_error = Some("无法获取条款版本，请稍后重试或打开网页门户。".into());
                Cmd::none()
            }
            Msg::ConsumerAcceptTerms => {
                if !self.consumer_guard() || self.device_session.is_none() {
                    return self.consumer_session_cmd();
                }
                let Some(version) = self.consumer_terms_required.clone() else {
                    return Cmd::none();
                };
                self.busy = Some(Busy::Consumer);
                self.consumer_task(
                    move |bridge, cfg, token| bridge.accept_terms(&cfg, &token, &version),
                    Msg::ConsumerTermsAccepted,
                )
            }
            Msg::ConsumerTermsAccepted(Ok(())) => {
                self.busy = None;
                self.consumer_terms_required = None;
                self.consumer_session_cmd()
            }
            Msg::ConsumerTermsAccepted(Err(err)) => {
                self.busy = None;
                self.handle_consumer_err(err)
            }
            Msg::ConsumerRefresh => {
                if self.screen != Screen::Connect || self.busy.is_some() {
                    return Cmd::none();
                }
                self.consumer_data_cmd()
            }
            Msg::ConsumerData(Ok((connection, usage))) => {
                self.connection = Some(connection);
                self.usage = Some(usage);
                self.consumer_error = None;
                Cmd::none()
            }
            Msg::ConsumerData(Err(err)) => self.handle_consumer_err(err),
            Msg::ConsumerTransferAmount(amount) => {
                self.transfer_amount = amount;
                self.consumer_error = None;
                Cmd::none()
            }
            Msg::ConsumerTransfer => {
                if !self.consumer_guard() {
                    return Cmd::none();
                }
                let Ok(amount) = self.transfer_amount.trim().parse::<i64>() else {
                    self.consumer_error = Some("请输入大于 0 的整数积分。".into());
                    return Cmd::none();
                };
                if amount <= 0 {
                    self.consumer_error = Some("请输入大于 0 的整数积分。".into());
                    return Cmd::none();
                }
                let credential_hash = self
                    .consumer_state
                    .as_ref()
                    .filter(|s| !s.credential_hash.is_empty())
                    .map(|s| s.credential_hash.clone())
                    .or_else(|| {
                        self.connection
                            .as_ref()
                            .and_then(|c| c.credentials.first())
                            .map(|c| c.credential_hash.clone())
                    });
                let Some(credential_hash) = credential_hash else {
                    self.consumer_error = Some("请先签发消费凭证。".into());
                    return Cmd::none();
                };
                let key = format!(
                    "gui:{}:{}",
                    self.device_session
                        .as_ref()
                        .map(|s| s.device_id.as_str())
                        .unwrap_or("device"),
                    SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .unwrap_or_default()
                        .as_nanos()
                );
                self.busy = Some(Busy::Consumer);
                self.consumer_task(
                    move |bridge, cfg, token| {
                        bridge.transfer(&cfg, &token, &credential_hash, amount, &key)
                    },
                    Msg::ConsumerTransferDone,
                )
            }
            Msg::ConsumerTransferDone(Ok(())) => {
                self.busy = None;
                self.transfer_amount.clear();
                self.consumer_notice = Some("划转成功，消费额度已到账。".into());
                self.consumer_data_cmd()
            }
            Msg::ConsumerTransferDone(Err(err)) => {
                self.busy = None;
                self.handle_consumer_err(err)
            }
            Msg::ConsumerIssueCredential => {
                if !self.consumer_guard() {
                    return Cmd::none();
                }
                self.busy = Some(Busy::Consumer);
                self.consumer_credential_cmd(None)
            }
            Msg::ConsumerRotateCredential(credential_hash) => {
                if !self.consumer_guard() {
                    return Cmd::none();
                }
                self.busy = Some(Busy::Consumer);
                self.consumer_credential_cmd(Some(credential_hash))
            }
            Msg::ConsumerCredentialIssued(Ok((_, state))) => {
                self.busy = None;
                if state.has_secret() {
                    let mut rotated = None;
                    if let (Some(forwarder), Some(conn)) = (&self.local_proxy, &self.connection) {
                        let endpoint = if state.endpoint.is_empty() {
                            conn.endpoint.as_str()
                        } else {
                            state.endpoint.as_str()
                        };
                        let port = if state.port == 0 {
                            conn.port
                        } else {
                            state.port
                        };
                        rotated = Some(forwarder.update_credentials(ProxyCredentials {
                            endpoint: endpoint.to_owned(),
                            port,
                            proxy_user: state.proxy_user.clone(),
                            proxy_pass: state.proxy_pass.clone(),
                        }));
                    }
                    self.consumer_state = Some(state);
                    self.consumer_notice = Some(
                        "新密码已安全保存到本机；点击「复制连接配置」即可更新你的代理客户端。"
                            .into(),
                    );
                    if rotated.is_some_and(|result| result.is_err()) {
                        return Cmd::batch([
                            self.system_proxy_disable_cmd(),
                            self.consumer_data_cmd(),
                        ]);
                    }
                } else {
                    self.consumer_error = Some("签发响应缺少一次性密码，请轮换凭证重试。".into());
                }
                self.consumer_data_cmd()
            }
            Msg::ConsumerCredentialIssued(Err(err)) => {
                self.busy = None;
                self.handle_consumer_err(err)
            }
            Msg::ConsumerRevokeCredential(credential_hash) => {
                if !self.consumer_guard() {
                    return Cmd::none();
                }
                let Some(cfg) = self.config.clone() else {
                    return Cmd::none();
                };
                let Some(token) = self.active_consumer_token() else {
                    return self.consumer_session_cmd();
                };
                self.busy = Some(Busy::Consumer);
                self.spawn(
                    move |bridge| {
                        bridge.revoke_credential(&cfg, &token, &credential_hash)?;
                        bridge.clear_consumer_state()?;
                        Ok(())
                    },
                    Msg::ConsumerCredentialChanged,
                )
            }
            Msg::ConsumerCredentialChanged(Ok(())) => {
                self.busy = None;
                self.consumer_state = None;
                self.consumer_notice = Some("消费凭证已吊销，本机保存的密码已清除。".into());
                let disable = self
                    .system_proxy_enabled
                    .then(|| self.system_proxy_disable_cmd());
                match disable {
                    Some(cmd) => Cmd::batch([cmd, self.consumer_data_cmd()]),
                    None => self.consumer_data_cmd(),
                }
            }
            Msg::ConsumerCredentialChanged(Err(err)) => {
                self.busy = None;
                self.handle_consumer_err(err)
            }
            Msg::ConsumerStateCleared(_) => Cmd::none(),
            Msg::ConsumerCopyClash => {
                let Some(state) = self.consumer_state.as_ref().filter(|s| s.has_secret()) else {
                    self.consumer_error = Some("还没有可用的消费密码，请先签发凭证。".into());
                    return Cmd::none();
                };
                let snippet = format!(
                    "proxies:\n  - name: \"MewEdge-消费\"\n    type: http\n    server: \"{}\"\n    port: {}\n    username: \"{}\"\n    password: \"{}\"\n",
                    state.endpoint, state.port, state.proxy_user, state.proxy_pass
                );
                self.consumer_error = None;
                self.spawn(
                    move |bridge| bridge.write_clipboard(&snippet),
                    Msg::ConsumerClashCopied,
                )
            }
            Msg::ConsumerClashCopied(Ok(())) => {
                self.clash_copied = true;
                self.consumer_error = None;
                Cmd::none()
            }
            Msg::ConsumerClashCopied(Err(_)) => {
                self.consumer_error = Some("复制失败，请检查系统剪贴板权限。".into());
                Cmd::none()
            }
            Msg::ConsumerSystemProxyPrompt => {
                if !self.consumer_guard() {
                    return Cmd::none();
                }
                if !system_proxy::supported() {
                    let endpoint = self
                        .connection
                        .as_ref()
                        .map(|c| c.endpoint.as_str())
                        .unwrap_or("<YOUR_ENDPOINT>");
                    let port = self.connection.as_ref().map_or(443, |c| c.port);
                    self.consumer_error = Some(system_proxy::manual_instructions(endpoint, port));
                    return Cmd::none();
                }
                let Some(state) = self.consumer_state.as_ref().filter(|s| s.has_secret()) else {
                    self.consumer_error = Some("请先签发消费凭证，再开启系统代理。".into());
                    return Cmd::none();
                };
                let Some(conn) = self.connection.as_ref() else {
                    self.consumer_error = Some("正在读取连接配置，请稍后再试。".into());
                    return Cmd::none();
                };
                let available = conn
                    .credentials
                    .iter()
                    .find(|cred| cred.credential_hash == state.credential_hash)
                    .map(|cred| cred.available_points)
                    .unwrap_or(0);
                if available <= 0 {
                    self.consumer_error =
                        Some("消费凭证可用积分不足，请先划转额度再开启系统代理。".into());
                    return Cmd::none();
                }
                self.confirm_system_proxy = true;
                Cmd::none()
            }
            Msg::ConsumerSystemProxyCancel => {
                self.confirm_system_proxy = false;
                Cmd::none()
            }
            Msg::ConsumerSystemProxyEnable => {
                self.confirm_system_proxy = false;
                if !self.consumer_guard() {
                    return Cmd::none();
                }
                let Some(state) = self.consumer_state.clone().filter(|s| s.has_secret()) else {
                    self.consumer_error = Some("请先签发消费凭证，再开启系统代理。".into());
                    return Cmd::none();
                };
                let Some(conn) = self.connection.clone() else {
                    self.consumer_error = Some("正在读取连接配置，请稍后再试。".into());
                    return Cmd::none();
                };
                self.busy = Some(Busy::SystemProxy);
                self.spawn(
                    move |bridge| system_proxy::enable(bridge.as_ref(), &state, &conn),
                    Msg::ConsumerSystemProxyEnabled,
                )
            }
            Msg::ConsumerSystemProxyEnabled(Ok(enabled)) => {
                self.busy = None;
                self.system_proxy_enabled = true;
                self.confirm_system_proxy = false;
                self.local_proxy_addr = Some(enabled.forwarder.addr());
                self.local_proxy = Some(enabled.forwarder);
                if let Some(state) = self.consumer_state.as_mut() {
                    state.system_proxy_enabled = true;
                }
                self.consumer_notice = Some(
                    "系统代理已开启（本机与内网地址保持直通），浏览器将走本机转发；切换回贡献模式或退出时会自动还原。".into(),
                );
                self.consumer_data_cmd()
            }
            Msg::ConsumerSystemProxyEnabled(Err(err)) => {
                self.busy = None;
                self.consumer_error = Some(err);
                Cmd::none()
            }
            Msg::ConsumerSystemProxyDisable => {
                if self.busy.is_some() {
                    return Cmd::none();
                }
                self.busy = Some(Busy::SystemProxy);
                self.system_proxy_disable_cmd()
            }
            Msg::ConsumerSystemProxyDisabled(Ok(outcome)) => {
                self.busy = None;
                self.system_proxy_enabled = false;
                self.confirm_system_proxy = false;
                self.local_proxy_addr = None;
                self.local_proxy = None;
                self.consumer_notice = Some(match outcome {
                    RestoreOutcome::NoSnapshot => "系统代理已断开。".into(),
                    RestoreOutcome::Restored | RestoreOutcome::AlreadyRestored => {
                        "系统代理已断开，原设置已还原。".into()
                    }
                    RestoreOutcome::RestoredPreservingBypass => {
                        "系统代理已断开，已还原代理开关并保留您手动调整的代理例外列表。".into()
                    }
                    RestoreOutcome::OwnedByOther => {
                        "系统代理已被其他软件接管，本机转发已停止，未覆盖对方设置。".into()
                    }
                });
                Cmd::none()
            }
            Msg::ConsumerSystemProxyDisabled(Err(err)) => {
                self.busy = None;
                self.consumer_error = Some(err);
                Cmd::none()
            }
            Msg::ConsumerRoutingMode(mode) => {
                if !self.consumer_guard() {
                    return Cmd::none();
                }
                let Some(state) = self.consumer_state.as_ref() else {
                    self.consumer_error = Some("请先签发消费凭证，再调整本机路由范围。".into());
                    return Cmd::none();
                };
                let mut routing = state.routing.clone();
                routing.mode = mode;
                self.apply_routing_update(routing);
                Cmd::none()
            }
            Msg::ConsumerDirectSuffixInput(value) => {
                self.direct_suffix_input = value;
                Cmd::none()
            }
            Msg::ConsumerDirectSuffixAdd(input) => {
                if !self.consumer_guard() {
                    return Cmd::none();
                }
                let Some(state) = self.consumer_state.as_ref() else {
                    self.consumer_error = Some("请先签发消费凭证，再调整本机路由范围。".into());
                    return Cmd::none();
                };
                let mut routing = state.routing.clone();
                if let Err(err) = routing.insert_suffix(&input) {
                    self.consumer_error = Some(err);
                    return Cmd::none();
                }
                routing.mode = RoutingMode::CustomDirect;
                self.direct_suffix_input.clear();
                self.apply_routing_update(routing);
                Cmd::none()
            }
            Msg::ConsumerDirectSuffixRemove(input) => {
                if !self.consumer_guard() {
                    return Cmd::none();
                }
                let Some(state) = self.consumer_state.as_ref() else {
                    return Cmd::none();
                };
                let mut routing = state.routing.clone();
                routing.remove_suffix(&input);
                self.apply_routing_update(routing);
                Cmd::none()
            }
            Msg::CollabIp(ip) => {
                if self.collab.is_none() && !self.collab_starting {
                    self.collab_ip = ip;
                }
                Cmd::none()
            }
            Msg::OpenCollab => {
                if self.collab_starting || self.screen != Screen::Details || self.config.is_none() {
                    return Cmd::none();
                }
                self.collab_starting = true;
                self.action_error = None;
                let ip = self.collab_ip.clone();
                let current = self.collab.as_ref().map(Arc::clone);
                self.spawn(
                    move |_| crate::collab::Desktop::open(&ip, current),
                    Msg::CollabOpened,
                )
            }
            Msg::CollabOpened(reply) => {
                if self.collab_starting && self.config.is_some() {
                    match reply {
                        Ok(panel) => self.collab = Some(panel),
                        Err(err) => self.action_error = Some(err),
                    }
                }
                self.collab_starting = false;
                Cmd::none()
            }
            Msg::StopCollab => {
                self.collab = None;
                self.collab_starting = false;
                Cmd::none()
            }
            Msg::OpenPortal => {
                let Some(cfg) = self.config.as_ref() else {
                    return Cmd::none();
                };
                let url = format!("{}/portal", cfg.controller_url.trim_end_matches('/'));
                self.spawn(
                    move |_| crate::bridge::open_external(&url),
                    Msg::OpenTosDone,
                )
            }
            Msg::InitTray => {
                if !self.tray_ready {
                    self.tray_ready = true;
                    if self.tray_enabled {
                        if let Err(err) = crate::tray::install(&self.tray_state()) {
                            eprintln!("meow-edge-gui: system tray unavailable: {err}");
                        }
                    }
                }
                Cmd::none()
            }
            Msg::TrayShow => {
                self.window_visible = true;
                Cmd::none()
            }
            Msg::TrayHide => {
                self.window_visible = false;
                Cmd::none()
            }
            Msg::TrayQuit => {
                let _ = system_proxy::disable_system_proxy(self.bridge.as_ref());
                std::process::exit(0)
            }
        }
    }

    /// Push the current status/selection into the live tray menu (no-op when
    /// the tray is not installed, e.g. in headless tests or on Linux).
    fn sync_tray(&self) {
        if self.tray_ready {
            crate::tray::sync(&self.tray_state());
        }
    }

    /// The tray menu content for the current model state.
    pub fn tray_state(&self) -> crate::tray::TrayState {
        let toggle_enabled = self.config.is_some()
            && self.busy.is_none()
            && self
                .edge_status
                .as_ref()
                .is_some_and(|status| status.running);
        let paused = self
            .edge_status
            .as_ref()
            .is_some_and(|status| status.paused);
        crate::tray::TrayState {
            status: self.tray_status_line(),
            toggle_label: if paused {
                "继续贡献"
            } else {
                "暂停贡献"
            }
            .into(),
            toggle_enabled,
            hide_enabled: self.window_visible,
            system_proxy_enabled: self.system_proxy_enabled,
        }
    }

    /// Plain-language state row for the tray (never exposes identifiers).
    fn tray_status_line(&self) -> String {
        let base = if self.config.is_none() {
            "尚未入网".into()
        } else if let Some(status) = &self.edge_status {
            if !status.running {
                "后台服务已停止".into()
            } else if status.paused {
                "已暂停".into()
            } else if status.connected && status.active_streams > 0 {
                "运行中 · 正在转发".into()
            } else if status.connected {
                "运行中 · 已连接".into()
            } else {
                "运行中 · 正在连接".into()
            }
        } else if self.waiting_service {
            "正在启动服务…".into()
        } else if !self.status_checked {
            "正在检查状态…".into()
        } else {
            "后台服务未运行".into()
        };
        if self.system_proxy_enabled {
            match self.consumer_state.as_ref().map(|s| &s.routing) {
                Some(routing)
                    if routing.mode == RoutingMode::CustomDirect
                        && !routing.direct_suffixes.is_empty() =>
                {
                    format!(
                        "{base} · 系统代理已开启 · 直连 {} 条",
                        routing.direct_suffixes.len()
                    )
                }
                _ => format!("{base} · 系统代理已开启 · 内网直通"),
            }
        } else {
            base
        }
    }
}

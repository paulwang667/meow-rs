//! Headless verification of the fenestra control panel (no display server).

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use fenestra::prelude::*;
use fenestra::shell::Harness;
use kurbo::Point;
use meow_edge_gui::bridge::Bridge;
use meow_edge_gui::system_proxy::{ProxyRestoreSnapshot, SystemProxyConfig};
use meow_edge_gui::types::{
    ConnectionView, ConsumerState, CredentialView, DeviceSessionView, IssuedCredential, IssuedInvite,
    JoinTerms, LocalConfig, RoutingMode, Screen, SelfInviteLimits, StatementDay, StatementView,
    UsageDay, UsageView, WalletInfo,
};
use meow_edge_gui::ui::{invite_link, Busy, Model, Msg};
use meow_edge_gui::{brand, design};

const INVITE: &str = "inv-0123456789abcdef0123456789abcdef0123";
const INVITE_URL: &str = "https://cp.example.com/join/inv-0123456789abcdef0123456789abcdef0123";

struct FakeBridge {
    config: Mutex<Option<LocalConfig>>,
    wallet: Mutex<WalletInfo>,
    statements: Mutex<Option<StatementView>>,
    statements_calls: AtomicUsize,
    statements_error: Mutex<Option<String>>,
    status: Mutex<Option<meow_iroh::EdgeStatus>>,
    commands: Mutex<Vec<meow_iroh::ControlCommand>>,
    revoked: AtomicBool,
    join_error: Mutex<Option<String>>,
    service_calls: AtomicUsize,
    ensure_service_error: Mutex<Option<String>>,
    clipboard: Mutex<Result<String, String>>,
    terms_error: Mutex<Option<String>>,
    terms_calls: AtomicUsize,
    dark_pref: Mutex<Option<bool>>,
    pairing_calls: AtomicUsize,
    pairing_error: Mutex<Option<String>>,
    self_invite_limits: Mutex<Option<SelfInviteLimits>>,
    self_invite_error: Mutex<Option<String>>,
    self_invite_calls: AtomicUsize,
    clipboard_writes: Mutex<Vec<String>>,
    consumer_state: Mutex<Option<ConsumerState>>,
    consumer_session_error: Mutex<Option<String>>,
    consumer_credentials: Mutex<Vec<CredentialView>>,
    consumer_issued: Mutex<Option<IssuedCredential>>,
    consumer_rotated: Mutex<Option<IssuedCredential>>,
    consumer_transfers: Mutex<Vec<(String, i64, String)>>,
    consumer_revokes: Mutex<Vec<String>>,
    accept_terms_calls: AtomicUsize,
    platform_terms_version: Mutex<String>,
    system_proxy: Mutex<SystemProxyConfig>,
    proxy_restore: Mutex<Option<ProxyRestoreSnapshot>>,
}

impl Default for FakeBridge {
    fn default() -> Self {
        Self {
            config: Mutex::new(None),
            wallet: Mutex::new(WalletInfo::default()),
            statements: Mutex::new(None),
            statements_calls: AtomicUsize::new(0),
            statements_error: Mutex::new(None),
            status: Mutex::new(None),
            commands: Mutex::new(Vec::new()),
            revoked: AtomicBool::new(false),
            join_error: Mutex::new(None),
            service_calls: AtomicUsize::new(0),
            ensure_service_error: Mutex::new(None),
            clipboard: Mutex::new(Ok(String::new())),
            terms_error: Mutex::new(None),
            terms_calls: AtomicUsize::new(0),
            dark_pref: Mutex::new(None),
            pairing_calls: AtomicUsize::new(0),
            pairing_error: Mutex::new(None),
            self_invite_limits: Mutex::new(None),
            self_invite_error: Mutex::new(None),
            self_invite_calls: AtomicUsize::new(0),
            clipboard_writes: Mutex::new(Vec::new()),
            consumer_state: Mutex::new(None),
            consumer_session_error: Mutex::new(None),
            consumer_credentials: Mutex::new(Vec::new()),
            consumer_issued: Mutex::new(None),
            consumer_rotated: Mutex::new(None),
            consumer_transfers: Mutex::new(Vec::new()),
            consumer_revokes: Mutex::new(Vec::new()),
            accept_terms_calls: AtomicUsize::new(0),
            platform_terms_version: Mutex::new("platform-v1".into()),
            system_proxy: Mutex::new(SystemProxyConfig::default()),
            proxy_restore: Mutex::new(None),
        }
    }
}

impl FakeBridge {
    fn with_joined() -> Self {
        Self {
            config: Mutex::new(Some(sample_config())),
            wallet: Mutex::new(sample_wallet()),
            status: Mutex::new(Some(sample_status())),
            ..Default::default()
        }
    }
}

fn sample_config() -> LocalConfig {
    LocalConfig {
        controller_url: "https://cp.example.com".into(),
        edge_id: "a".repeat(64),
        owner_id: "owner-a".into(),
        subject_id: "subject-a".into(),
        wallet_token: "wlt-0123456789abcdef0123456789abcdef0123".into(),
        device_token: "dev-0123456789abcdef0123456789abcdef0123".into(),
        gateway_id: "b".repeat(64),
        agreement_version: "residential-edge-v1".into(),
        terms_version: "residential-use-v1".into(),
        consent_text: None,
        tos_url: None,
    }
}

fn sample_terms() -> JoinTerms {
    JoinTerms {
        agreement_version: "residential-edge-v1".into(),
        terms_version: "residential-use-v1".into(),
    }
}

fn sample_wallet() -> WalletInfo {
    WalletInfo {
        owner_id: "owner-a".into(),
        today_contributed: 18,
        total_earned: 126,
        balance: 126,
        hold: 0,
        pending: 40,
        available: 86,
    }
}

fn sample_status() -> meow_iroh::EdgeStatus {
    meow_iroh::EdgeStatus {
        edge_id: "a".repeat(64),
        owner_id: "owner-a".into(),
        running: true,
        paused: false,
        remote_paused: false,
        connected: true,
        geo: None,
        egress_ip: Some("203.0.113.7".into()),
        bytes_relayed: 2 * 1024 * 1024,
        active_streams: 3,
        max_streams: 256,
        busy_rejects: 0,
        updated_ts_ms: 1,
    }
}

impl Bridge for FakeBridge {
    fn load_config(&self) -> Option<LocalConfig> {
        self.config.lock().unwrap().clone()
    }

    fn fetch_wallet(&self, _: &LocalConfig) -> Result<WalletInfo, String> {
        Ok(self.wallet.lock().unwrap().clone())
    }

    fn fetch_statements(
        &self,
        _: &LocalConfig,
        _: Option<&str>,
    ) -> Result<(StatementView, String), String> {
        self.statements_calls.fetch_add(1, Ordering::SeqCst);
        if let Some(err) = self.statements_error.lock().unwrap().clone() {
            return Err(err);
        }
        Ok((
            self.statements.lock().unwrap().clone().unwrap_or_default(),
            "acc-fake-statements".into(),
        ))
    }

    fn read_status(&self) -> Option<meow_iroh::EdgeStatus> {
        self.status.lock().unwrap().clone()
    }

    fn send_command(&self, cmd: meow_iroh::ControlCommand) -> Result<(), String> {
        self.commands.lock().unwrap().push(cmd);
        if let Some(status) = self.status.lock().unwrap().as_mut() {
            match cmd {
                meow_iroh::ControlCommand::Pause => status.paused = true,
                meow_iroh::ControlCommand::Resume => status.paused = false,
                meow_iroh::ControlCommand::Stop => status.running = false,
            }
        }
        Ok(())
    }

    fn join(&self, _: &str, _: &str, _: &str) -> Result<LocalConfig, String> {
        if let Some(err) = self.join_error.lock().unwrap().clone() {
            return Err(err);
        }
        let cfg = sample_config();
        *self.config.lock().unwrap() = Some(cfg.clone());
        Ok(cfg)
    }

    fn ensure_service(&self, _: &LocalConfig) -> Result<(), String> {
        self.service_calls.fetch_add(1, Ordering::SeqCst);
        if let Some(err) = self.ensure_service_error.lock().unwrap().clone() {
            return Err(err);
        }
        if self.status.lock().unwrap().is_none() {
            *self.status.lock().unwrap() = Some(sample_status());
        }
        Ok(())
    }

    fn revoke(&self, _: &LocalConfig) -> Result<(), String> {
        self.revoked.store(true, Ordering::SeqCst);
        *self.config.lock().unwrap() = None;
        Ok(())
    }

    fn read_clipboard(&self) -> Result<String, String> {
        self.clipboard.lock().unwrap().clone()
    }

    fn fetch_join_terms(&self, _: &str) -> Result<JoinTerms, String> {
        self.terms_calls.fetch_add(1, Ordering::SeqCst);
        if let Some(err) = self.terms_error.lock().unwrap().clone() {
            return Err(err);
        }
        Ok(sample_terms())
    }

    fn load_dark_mode(&self) -> Option<bool> {
        *self.dark_pref.lock().unwrap()
    }

    fn save_dark_mode(&self, dark: bool) {
        *self.dark_pref.lock().unwrap() = Some(dark);
    }

    fn issue_pairing_code(&self, _: &LocalConfig) -> Result<String, String> {
        self.pairing_calls.fetch_add(1, Ordering::SeqCst);
        if let Some(err) = self.pairing_error.lock().unwrap().clone() {
            return Err(err);
        }
        Ok("pair-0123456789abcdef0123456789abcdef0123".into())
    }

    fn self_invite_limits(
        &self,
        _: &LocalConfig,
        _: &str,
    ) -> Result<SelfInviteLimits, String> {
        if let Some(err) = self.self_invite_error.lock().unwrap().clone() {
            return Err(err);
        }
        Ok(self.self_invite_limits.lock().unwrap().clone().unwrap_or(SelfInviteLimits {
            daily_limit: 3,
            total_limit: 20,
            gateway_configured: true,
            eligible: true,
            ..SelfInviteLimits::default()
        }))
    }

    fn issue_self_invite(
        &self,
        _: &LocalConfig,
        _: &str,
    ) -> Result<IssuedInvite, String> {
        self.self_invite_calls.fetch_add(1, Ordering::SeqCst);
        if let Some(err) = self.self_invite_error.lock().unwrap().clone() {
            return Err(err);
        }
        Ok(IssuedInvite {
            invite_code: INVITE.into(),
            code_hash: "hash".into(),
            expires_ts_ms: 0,
            max_uses: 1,
        })
    }

    fn write_clipboard(&self, text: &str) -> Result<(), String> {
        self.clipboard_writes.lock().unwrap().push(text.to_owned());
        Ok(())
    }

    fn fetch_platform_terms(&self, _: &LocalConfig) -> Result<JoinTerms, String> {
        Ok(JoinTerms {
            agreement_version: "residential-edge-v1".into(),
            terms_version: self.platform_terms_version.lock().unwrap().clone(),
        })
    }

    fn exchange_device_session(&self, _: &LocalConfig) -> Result<DeviceSessionView, String> {
        if let Some(err) = self.consumer_session_error.lock().unwrap().clone() {
            if err.contains("条款") {
                return Ok(DeviceSessionView {
                    access_token: "acc-terms-only".into(),
                    expires_in_ms: 900_000,
                    session_id: "acct_test".into(),
                    account_id: "acct_test".into(),
                    device_id: "acct_device".into(),
                    must_accept_terms: true,
                    terms_version: self.platform_terms_version.lock().unwrap().clone(),
                    scope: vec!["terms:accept".into()],
                });
            }
            return Err(err);
        }
        Ok(DeviceSessionView {
            access_token: "acc-test-session".into(),
            expires_in_ms: 900_000,
            session_id: "acct_test".into(),
            account_id: "acct_test".into(),
            device_id: "acct_device".into(),
            must_accept_terms: false,
            terms_version: self.platform_terms_version.lock().unwrap().clone(),
            scope: vec!["connection:read".into(), "transfers:write".into()],
        })
    }

    fn get_connection(&self, _: &LocalConfig, _: &str) -> Result<ConnectionView, String> {
        if let Some(err) = self.consumer_session_error.lock().unwrap().clone() {
            if !err.contains("条款") {
                return Err(err);
            }
        }
        Ok(ConnectionView {
            endpoint: "proxy.miaonode.example".into(),
            port: 443,
            configured: true,
            consumption_enabled: true,
            clash_template:
                "proxies:\n  - name: MewEdge-消费\n    type: http\n    password: <proxy_pass>\n"
                    .into(),
            credentials: self.consumer_credentials.lock().unwrap().clone(),
            notice: "明文代理密码仅在签发或轮换时显示一次。".into(),
        })
    }

    fn get_usage(&self, _: &LocalConfig, _: &str, days: u32) -> Result<UsageView, String> {
        Ok(UsageView {
            days,
            from_date: "2026-12-18".into(),
            to_date: "2026-12-25".into(),
            total_points: 120,
            total_billable_bytes: 2 * 1024 * 1024,
            daily: vec![UsageDay {
                date: "2026-12-25".into(),
                points: 120,
                billable_bytes: 2 * 1024 * 1024,
                sessions: 3,
            }],
        })
    }

    fn transfer(
        &self,
        _: &LocalConfig,
        _: &str,
        credential_hash: &str,
        amount: i64,
        key: &str,
    ) -> Result<(), String> {
        self.consumer_transfers.lock().unwrap().push((
            credential_hash.to_owned(),
            amount,
            key.to_owned(),
        ));
        if let Some(first) = self.consumer_credentials.lock().unwrap().first_mut() {
            first.available_points += amount;
        }
        Ok(())
    }

    fn issue_credential(
        &self,
        _: &LocalConfig,
        _: &str,
        label: &str,
    ) -> Result<IssuedCredential, String> {
        let hash = "cred_0123456789abcdef0123456789abcdef0123".to_owned();
        let issued = IssuedCredential {
            credential_hash: hash.clone(),
            label: label.to_owned(),
            source: "self_issued".into(),
            subject_id: "subj:owner-a".into(),
            proxy_user: Some(hash.clone()),
            proxy_pass: Some("ps_0123456789abcdef0123456789abcdef01".into()),
        };
        self.consumer_credentials
            .lock()
            .unwrap()
            .push(CredentialView {
                credential_hash: hash.clone(),
                proxy_user: hash.clone(),
                label: label.to_owned(),
                can_dial: true,
                available_points: 0,
            });
        *self.consumer_issued.lock().unwrap() = Some(issued.clone());
        Ok(issued)
    }

    fn rotate_credential(
        &self,
        _: &LocalConfig,
        _: &str,
        credential_hash: &str,
    ) -> Result<IssuedCredential, String> {
        let rotated = IssuedCredential {
            credential_hash: credential_hash.to_owned(),
            label: "桌面客户端".into(),
            source: "self_issued".into(),
            subject_id: "subj:owner-a".into(),
            proxy_user: Some(credential_hash.to_owned()),
            proxy_pass: Some("ps_ffffffffffffffffffffffffffffffff".into()),
        };
        *self.consumer_rotated.lock().unwrap() = Some(rotated.clone());
        Ok(rotated)
    }

    fn revoke_credential(
        &self,
        _: &LocalConfig,
        _: &str,
        credential_hash: &str,
    ) -> Result<(), String> {
        self.consumer_revokes
            .lock()
            .unwrap()
            .push(credential_hash.to_owned());
        for cred in self.consumer_credentials.lock().unwrap().iter_mut() {
            if cred.credential_hash == credential_hash {
                cred.can_dial = false;
            }
        }
        Ok(())
    }

    fn accept_terms(&self, _: &LocalConfig, _: &str, _: &str) -> Result<(), String> {
        self.accept_terms_calls.fetch_add(1, Ordering::SeqCst);
        *self.consumer_session_error.lock().unwrap() = None;
        Ok(())
    }

    fn load_consumer_state(&self) -> Option<ConsumerState> {
        self.consumer_state.lock().unwrap().clone()
    }

    fn save_consumer_state(&self, state: &ConsumerState) -> Result<(), String> {
        *self.consumer_state.lock().unwrap() = Some(state.clone());
        Ok(())
    }

    fn clear_consumer_state(&self) -> Result<(), String> {
        *self.consumer_state.lock().unwrap() = None;
        Ok(())
    }

    fn read_system_proxy(&self) -> Result<SystemProxyConfig, String> {
        Ok(self.system_proxy.lock().unwrap().clone())
    }

    fn write_system_proxy(&self, config: &SystemProxyConfig) -> Result<(), String> {
        *self.system_proxy.lock().unwrap() = config.clone();
        Ok(())
    }

    fn load_proxy_restore(&self) -> Option<ProxyRestoreSnapshot> {
        self.proxy_restore.lock().unwrap().clone()
    }

    fn save_proxy_restore(&self, snapshot: &ProxyRestoreSnapshot) -> Result<(), String> {
        *self.proxy_restore.lock().unwrap() = Some(snapshot.clone());
        Ok(())
    }

    fn clear_proxy_restore(&self) -> Result<(), String> {
        *self.proxy_restore.lock().unwrap() = None;
        Ok(())
    }
}

fn has(h: &Harness<Model>, needle: &str) -> bool {
    !h.get_all(&by::label_contains(needle)).is_empty()
}

fn joined_model(dark: bool) -> Model {
    joined_model_with(dark, |_| {})
}

/// A joined model whose stored edge config can be tweaked before bootstrap
/// (e.g. to exercise the optional platform supplement / terms link).
fn joined_model_with(dark: bool, edit: impl FnOnce(&mut LocalConfig)) -> Model {
    let bridge = FakeBridge::with_joined();
    edit(
        bridge
            .config
            .lock()
            .unwrap()
            .as_mut()
            .expect("sample config"),
    );
    let mut model = Model::with_bridge(Arc::new(bridge));
    model.dark_mode = dark;
    model.bootstrap();
    model.wallet = sample_wallet();
    model.wallet_loaded = true;
    model.edge_status = Some(sample_status());
    model.status_checked = true;
    model.update_age_secs = Some(0);
    model
}

fn fill_controller(h: &mut Harness<Model>) {
    h.update(Msg::ToggleController);
    h.update(Msg::ControllerInput("https://cp.example.com".into()));
}

fn harness(bridge: Arc<dyn Bridge>) -> Harness<Model> {
    Harness::new(
        Model::with_bridge(bridge),
        design::app_theme(false),
        (860, 700),
    )
}

fn render_fixture_at(name: &str, app: Model, steps: &[Msg], theme: Theme, size: (u32, u32)) {
    let mut h = Harness::new(app, theme, size);
    h.set_system_fonts(true);
    for msg in steps {
        h.update(msg.clone());
    }
    let image = h.render();
    image
        .save(std::env::temp_dir().join(name))
        .expect("save snapshot");
}

fn render_fixture(name: &str, app: Model, steps: &[Msg], theme: Theme) {
    render_fixture_at(name, app, steps, theme, (860, 700));
}

fn live_nodes(h: &Harness<Model>) -> usize {
    fn walk(node: &fenestra::prelude::AccessNode, count: &mut usize) {
        if node.live {
            *count += 1;
        }
        for child in &node.children {
            walk(child, count);
        }
    }
    let mut count = 0;
    walk(&h.frame().access_tree(), &mut count);
    count
}

#[test]
fn renders_all_screens_headlessly() {
    let light = design::app_theme(false);
    let dark = design::app_theme(true);
    let terms = sample_terms();

    render_fixture(
        "meow_edge_gui_join.png",
        Model::with_bridge(Arc::new(FakeBridge::default())),
        &[],
        light.clone(),
    );
    render_fixture(
        "meow_edge_gui_join_filled.png",
        Model::with_bridge(Arc::new(FakeBridge::default())),
        &[Msg::InviteInput(INVITE_URL.into())],
        light.clone(),
    );
    render_fixture(
        "meow_edge_gui_join_invalid.png",
        Model::with_bridge(Arc::new(FakeBridge::default())),
        &[Msg::InviteInput("not-an-invite".into()), Msg::GoConsent],
        light.clone(),
    );
    render_fixture(
        "meow_edge_gui_join_error.png",
        Model::with_bridge(Arc::new(FakeBridge::default())),
        &[
            Msg::InviteInput(INVITE_URL.into()),
            Msg::GoConsent,
            Msg::TermsFetched(Ok(terms.clone())),
            Msg::AcceptAndJoin,
            Msg::Joined(Err("join rejected: invite_expired".into())),
        ],
        light.clone(),
    );
    render_fixture(
        "meow_edge_gui_consent_loading.png",
        Model::with_bridge(Arc::new(FakeBridge::default())),
        &[Msg::InviteInput(INVITE_URL.into()), Msg::GoConsent],
        light.clone(),
    );
    render_fixture(
        "meow_edge_gui_consent.png",
        Model::with_bridge(Arc::new(FakeBridge::default())),
        &[
            Msg::InviteInput(INVITE_URL.into()),
            Msg::GoConsent,
            Msg::TermsFetched(Ok(terms.clone())),
        ],
        light.clone(),
    );
    render_fixture(
        "meow_edge_gui_consent_error.png",
        Model::with_bridge(Arc::new(FakeBridge::default())),
        &[
            Msg::InviteInput(INVITE_URL.into()),
            Msg::GoConsent,
            Msg::TermsFetched(Ok(terms)),
            Msg::AcceptAndJoin,
            Msg::Joined(Err("join rejected: invite_expired".into())),
        ],
        light.clone(),
    );
    render_fixture(
        "meow_edge_gui_consent_terms_error.png",
        Model::with_bridge(Arc::new(FakeBridge::default())),
        &[
            Msg::InviteInput(INVITE_URL.into()),
            Msg::GoConsent,
            Msg::TermsFetched(Err("timeout".into())),
        ],
        light.clone(),
    );
    render_fixture(
        "meow_edge_gui_main.png",
        joined_model(false),
        &[],
        light.clone(),
    );
    render_fixture(
        "meow_edge_gui_main_dark.png",
        joined_model(true),
        &[],
        dark.clone(),
    );
    render_fixture(
        "meow_edge_gui_main_empty.png",
        {
            let mut model = joined_model(false);
            model.wallet = WalletInfo::default();
            model
        },
        &[],
        light.clone(),
    );
    render_fixture(
        "meow_edge_gui_main_wallet_error.png",
        {
            let mut model = joined_model(false);
            model.wallet = WalletInfo::default();
            model.wallet_loaded = false;
            model.wallet_error = Some("暂时连不上积分服务，稍后会自动重试。".into());
            model
        },
        &[],
        light.clone(),
    );
    render_fixture(
        "meow_edge_gui_main_service_stopped.png",
        {
            let mut model = joined_model(false);
            model.edge_status = None;
            model.status_checked = true;
            model
        },
        &[],
        light.clone(),
    );
    render_fixture(
        "meow_edge_gui_main_service_stopped_dark.png",
        {
            let mut model = joined_model(true);
            model.edge_status = None;
            model.status_checked = true;
            model
        },
        &[],
        dark.clone(),
    );
    render_fixture(
        "meow_edge_gui_main_loading.png",
        {
            let mut model = Model::with_bridge(Arc::new(FakeBridge::with_joined()));
            model.bootstrap();
            model
        },
        &[],
        light.clone(),
    );
    render_fixture(
        "meow_edge_gui_main_loading_dark.png",
        {
            let mut model = Model::with_bridge(Arc::new(FakeBridge::with_joined()));
            model.dark_mode = true;
            model.bootstrap();
            model
        },
        &[],
        dark.clone(),
    );
    render_fixture(
        "meow_edge_gui_details_loading.png",
        {
            let mut model = Model::with_bridge(Arc::new(FakeBridge::with_joined()));
            model.bootstrap();
            model
        },
        &[Msg::GoDetails],
        light.clone(),
    );
    render_fixture_at(
        "meow_edge_gui_main_min.png",
        joined_model(false),
        &[],
        light.clone(),
        (680, 480),
    );
    render_fixture(
        "meow_edge_gui_details.png",
        joined_model(false),
        &[Msg::GoDetails],
        light.clone(),
    );
    render_fixture(
        "meow_edge_gui_details_stopped.png",
        {
            let mut model = joined_model(false);
            model.edge_status = None;
            model.status_checked = true;
            model
        },
        &[Msg::GoDetails],
        light.clone(),
    );
    let with_terms = joined_model_with(false, |cfg| {
        cfg.consent_text = Some("平台补充说明：本平台仅在站内结算贡献积分。".into());
        cfg.tos_url = Some("https://cp.example.com/terms".into());
    });
    render_fixture(
        "meow_edge_gui_details_terms.png",
        with_terms,
        &[Msg::GoDetails],
        light.clone(),
    );
    render_fixture(
        "meow_edge_gui_details_dark.png",
        joined_model(true),
        &[Msg::GoDetails],
        dark,
    );
    render_fixture(
        "meow_edge_gui_modal.png",
        joined_model(false),
        &[Msg::OptOut],
        light,
    );
}

#[test]
fn join_consent_main_and_opt_out_flow() {
    let bridge = Arc::new(FakeBridge::with_joined());
    *bridge.config.lock().unwrap() = None;
    let mut h = harness(Arc::clone(&bridge) as Arc<dyn Bridge>);

    assert!(h
        .query(&by::label_contains("粘贴邀请码，开始使用"))
        .is_some());
    // The empty-field helper explains both accepted forms up front.
    assert!(has(&h, "已预置服务平台，粘贴邀请码即可；完整链接会自动识别"));
    assert_eq!(h.app().controller_url, meow_edge_gui::ui::DEFAULT_CONTROLLER_URL);
    assert!(has(&h, "服务平台：https://cp.ai4opc.com.cn"));
    h.update(Msg::InviteInput(INVITE_URL.into()));
    assert!(has(&h, "继续"));

    h.update(Msg::GoConsent);
    assert!(h
        .query(&by::label_contains("三条说明，一分钟读完"))
        .is_some());
    assert!(has(&h, "同意并开启"));
    assert!(h
        .query(&by::label_contains("自己的设备不产生积分"))
        .is_some());
    // The live consent versions are fetched before agreeing.
    h.run_effects();
    assert!(has(&h, "本次同意将记录的版本"));
    assert!(has(&h, "residential-edge-v1"));
    assert!(has(&h, "residential-use-v1"));

    h.update(Msg::AcceptAndJoin);
    assert!(h.run_effects() > 0);
    assert_eq!(bridge.service_calls.load(Ordering::SeqCst), 1);
    assert!(has(&h, "可用积分"));
    assert!(has(&h, "明日可用"));
    assert!(has(&h, "今日贡献"));
    assert!(has(&h, "86 分"));
    assert!(has(&h, "40 分"));
    assert!(has(&h, "18 分"));
    assert!(has(&h, "运行中 · 正在转发"));
    assert!(has(&h, "退出并撤销授权"));

    h.update(Msg::TogglePause);
    assert!(h.run_effects() > 0);
    assert_eq!(
        bridge.commands.lock().unwrap().as_slice(),
        &[meow_iroh::ControlCommand::Pause]
    );
    assert!(has(&h, "已暂停"));

    h.update(Msg::GoDetails);
    assert!(has(&h, "203.0.113.7"));
    assert!(has(&h, "本次转发（服务启动以来）"));
    assert!(has(&h, "同意的协议版本"));
    assert!(has(&h, "residential-edge-v1"));
    assert!(!has(&h, "累计转发"));
    h.run_effects();

    // Opt-out is a two-step flow: opening the dialog has no side effect.
    h.update(Msg::OptOut);
    assert_eq!(h.pending_effects(), 0);
    assert!(!bridge.revoked.load(Ordering::SeqCst));
    assert!(has(&h, "确定退出并撤销授权？"));
    assert!(has(&h, "已获得和冻结中的积分不会被扣除"));

    h.update(Msg::CancelOptOut);
    assert!(!has(&h, "确定退出并撤销授权？"));
    assert!(!bridge.revoked.load(Ordering::SeqCst));

    h.update(Msg::OptOut);
    h.update(Msg::ConfirmOptOut);
    assert!(h.run_effects() > 0);
    assert!(bridge.revoked.load(Ordering::SeqCst));
    assert!(has(&h, "已退出并撤销授权"));
    assert!(h
        .query(&by::label_contains("粘贴邀请码，开始使用"))
        .is_some());
    assert!(live_nodes(&h) > 0);
}

#[test]
fn bootstrap_reads_existing_edge_config_and_shows_wallet() {
    let bridge = Arc::new(FakeBridge::with_joined());
    let mut h = harness(Arc::clone(&bridge) as Arc<dyn Bridge>);
    assert!(has(&h, "运行状态"));
    // Before the first poll resolves, values say loading instead of zero.
    assert!(has(&h, "正在检查后台服务…"));
    assert!(has(&h, "正在读取积分…"));
    assert!(!has(&h, "0 分"));
    h.update(Msg::Refresh);
    assert!(h.run_effects() > 0);
    assert!(has(&h, "86 分"));
    assert!(has(&h, "40 分"));
    assert!(!has(&h, "正在读取积分…"));
}

#[test]
fn top_bar_sync_badge_is_semantic_and_never_shifts_layout() {
    let mut h = Harness::new(joined_model(false), design::app_theme(false), (860, 700));
    assert!(has(&h, "已同步"));
    assert!(!has(&h, "刷新"));
    assert!(!has(&h, "更新于"));
    let slot = h.get(&by::label("同步状态")).rect;
    let capsule = h.get(&by::label("窗口状态")).rect;
    let toggle = h.get(&by::role(Semantics::Button).name("切换深色模式")).rect;

    // Normal 1s ticks must not change the label or nudge any title bar group.
    for _ in 0..12 {
        h.update(Msg::Tick);
    }
    assert!(has(&h, "已同步"));
    assert_eq!(h.get(&by::label("同步状态")).rect, slot);
    assert_eq!(h.get(&by::label("窗口状态")).rect, capsule);
    assert_eq!(
        h.get(&by::role(Semantics::Button).name("切换深色模式")).rect,
        toggle
    );

    // Only a genuine staleness transition changes the copy, inside the same
    // fixed-width slot; a completed poll clears it again.
    for _ in 0..20 {
        h.update(Msg::Tick);
    }
    assert!(has(&h, "同步延迟"));
    assert_eq!(h.get(&by::label("同步状态")).rect, slot);
    assert_eq!(h.get(&by::label("窗口状态")).rect, capsule);
    h.update(Msg::WalletFailed("timeout".into()));
    assert!(has(&h, "已同步"));
    h.update(Msg::Tick);
    h.update(Msg::StatusFetched(Some(sample_status())));
    assert!(has(&h, "已同步"));
    assert_eq!(h.get(&by::label("同步状态")).rect, slot);

    // The clock and the 3s poll both run on Main/Details only; the slot keeps
    // its width on other screens too so the centre capsule never drifts.
    let subs = h.app().subscriptions();
    let periods: Vec<Duration> = subs.iter().map(|s| s.period()).collect();
    assert_eq!(
        periods,
        vec![Duration::from_secs(3), Duration::from_secs(1)]
    );
    h.update(Msg::GoJoin);
    assert!(h.app().subscriptions().is_empty());
    assert_eq!(h.get(&by::label("同步状态")).rect.width(), slot.width());
    assert_eq!(h.get(&by::label("窗口状态")).rect, capsule);

    // Before the first refresh resolves the top bar says it is syncing.
    let mut loading = Model::with_bridge(Arc::new(FakeBridge::with_joined()));
    loading.bootstrap();
    let h = Harness::new(loading, design::app_theme(false), (860, 700));
    assert!(has(&h, "同步中…"));
    assert!(!has(&h, "更新于"));
}

#[test]
fn main_layout_balances_whitespace_and_never_clips_when_scrolled() {
    let theme = design::app_theme(false);
    let h = Harness::new(joined_model(false), theme.clone(), (860, 700));
    let top = h.get(&by::id("top-bar")).rect;
    let footer = h.get(&by::id("footer")).rect;
    let title = h.get(&by::label("转发中")).rect;
    let details = h.get(&by::role(Semantics::Button).name("查看明细")).rect;
    let top_gap = title.y0 - top.y1;
    let bottom_gap = footer.y0 - details.y1;
    assert!(top_gap > 60.0, "top gap too tight: {top_gap}");
    assert!(
        (top_gap - bottom_gap).abs() < 20.0,
        "unbalanced: top={top_gap} bottom={bottom_gap}"
    );

    // At the minimum window size the title stays below the top bar instead
    // of being pushed behind it by the centring wrapper.
    let h = Harness::new(joined_model(false), theme, (680, 480));
    let top = h.get(&by::id("top-bar")).rect;
    let title = h.get(&by::label("转发中")).rect;
    assert!(
        title.y0 >= top.y1 + 12.0,
        "title clipped at min size: y0={} top y1={}",
        title.y0,
        top.y1
    );
}

#[test]
fn wallet_cards_prioritise_available_and_explain_the_numbers() {
    let h = Harness::new(joined_model(false), design::app_theme(false), (860, 700));
    assert!(has(&h, "可用积分"));
    assert!(has(&h, "明日可用"));
    assert!(has(&h, "今日贡献"));
    // 累计 is secondary on the main page and lives on the details page.
    assert!(!has(&h, "累计积分"));
    assert!(has(
        &h,
        "可用 86 分 + 冻结中 40 分 = 当前积分总额 126 分；累计获得 126 分。"
    ));
    assert!(has(&h, "冻结中的积分约一天后自动转为可用"));
    assert_eq!(h.get_all(&by::label("—")).len(), 0);
}

#[test]
fn empty_and_unreadable_wallet_states_explain_what_is_missing() {
    let theme = design::app_theme(false);

    // A brand-new wallet names the zero state instead of repeating the card
    // labels, and explains how points will arrive rather than printing a
    // 0 = 0 arithmetic line.
    let mut fresh = joined_model(false);
    fresh.wallet = WalletInfo::default();
    let h = Harness::new(fresh, theme.clone(), (860, 700));
    assert!(has(&h, "还没有可用积分"));
    assert!(has(&h, "暂无冻结积分"));
    assert!(has(&h, "今天还没有贡献"));
    assert!(has(&h, "还没有积分入账"));
    assert!(!has(&h, "冻结中的积分约一天后自动转为可用"));
    assert!(!has(&h, "当前积分总额 0 分"));

    // An empty pending bucket drops out of the equation instead of showing
    // "+ 冻结中 0 分", and nothing is said about freezing when none is.
    let mut partial = joined_model(false);
    partial.wallet.pending = 0;
    partial.wallet.balance = 86;
    let h = Harness::new(partial, theme.clone(), (860, 700));
    assert!(has(
        &h,
        "可用 86 分 = 当前积分总额 86 分；累计获得 126 分。"
    ));
    assert!(!has(&h, "+ 冻结中 0 分"));
    assert!(!has(&h, "冻结中的积分约一天后自动转为可用"));

    // Before the first wallet read succeeds, cards say the value is
    // unreadable instead of hinting it is ready to use, and the error
    // banner offers an immediate retry.
    let mut unreadable = joined_model(false);
    unreadable.wallet = WalletInfo::default();
    unreadable.wallet_loaded = false;
    unreadable.wallet_error = Some("暂时连不上积分服务，稍后会自动重试。".into());
    let mut h = Harness::new(unreadable, theme.clone(), (860, 700));
    assert_eq!(h.get_all(&by::label("暂时读取不到")).len(), 3);
    assert!(!has(&h, "现在就能用"));
    assert_eq!(h.get_all(&by::label("—")).len(), 3);
    let retry = h
        .query(&by::role(Semantics::Button).name("重试读取积分"))
        .expect("retry button on the wallet error");
    assert!(!retry.disabled);
    h.update(Msg::Refresh);
    assert!(h.pending_effects() > 0);
    h.run_effects();
    assert!(!has(&h, "暂时读取不到"));
    assert!(!has(&h, "重试读取积分"));
    assert!(has(&h, "86 分"));

    // A details page whose service is not running names that state instead
    // of leaving bare dashes for egress and traffic; a starting service says
    // it is starting.
    let mut stopped = joined_model(false);
    stopped.edge_status = None;
    stopped.status_checked = true;
    let mut h = Harness::new(stopped, theme.clone(), (860, 700));
    h.update(Msg::GoDetails);
    assert_eq!(h.get_all(&by::label("未运行")).len(), 2);

    let mut starting = joined_model(false);
    starting.edge_status = None;
    starting.status_checked = true;
    starting.waiting_service = true;
    let mut h = Harness::new(starting, theme, (860, 700));
    h.update(Msg::GoDetails);
    assert_eq!(h.get_all(&by::label("正在启动")).len(), 2);
}

#[test]
fn join_errors_are_shown_in_plain_language() {
    let bridge = Arc::new(FakeBridge::default());
    *bridge.join_error.lock().unwrap() = Some("join rejected: invite_expired".into());
    let mut h = harness(Arc::clone(&bridge) as Arc<dyn Bridge>);
    fill_controller(&mut h);
    h.update(Msg::InviteInput(INVITE.into()));
    h.update(Msg::GoConsent);
    assert_eq!(h.app().screen, Screen::Consent);
    h.update(Msg::AcceptAndJoin);
    assert!(h.run_effects() > 0);
    assert!(h
        .query(&by::label_contains("三条说明，一分钟读完"))
        .is_some());
    assert!(has(&h, "邀请码已失效"));
    assert!(h.app().join_error.is_some());
    assert_eq!(h.app().busy, None);
    assert!(live_nodes(&h) > 0);

    // Going back and editing the invite clears the stale error.
    h.update(Msg::GoJoin);
    h.update(Msg::InviteInput(INVITE.into()));
    assert!(h.app().join_error.is_none());
    assert!(!has(&h, "邀请码已失效"));
}

#[test]
fn invite_link_autofills_controller_and_normalises_codes() {
    let bridge = Arc::new(FakeBridge::default());
    let mut h = harness(Arc::clone(&bridge) as Arc<dyn Bridge>);
    h.update(Msg::InviteInput(format!(
        "  https://cp.example.com/join/{}  ",
        INVITE.to_ascii_uppercase()
    )));
    assert_eq!(h.app().controller_url, "https://cp.example.com");
    // Inputs are named by their visual labels, not their placeholders.
    assert!(h
        .query(&by::role(Semantics::TextInput { multiline: false }).name("邀请码或邀请链接"))
        .is_some());
    // The platform address stays tucked away until the user asks for it.
    assert!(h
        .query(&by::role(Semantics::TextInput { multiline: false }).name("服务平台地址"))
        .is_none());
    h.update(Msg::ToggleController);
    assert!(h
        .query(&by::role(Semantics::TextInput { multiline: false }).name("服务平台地址"))
        .is_some());
    h.update(Msg::GoConsent);
    assert_eq!(h.app().screen, Screen::Consent);
    assert_eq!(h.app().invite, INVITE_URL);
    assert_eq!(h.app().controller_url, "https://cp.example.com");

    // Bare uppercase code: normalised and paired with the controller field.
    let bridge = Arc::new(FakeBridge::default());
    let mut h = harness(Arc::clone(&bridge) as Arc<dyn Bridge>);
    h.update(Msg::ToggleController);
    h.update(Msg::ControllerInput("https://cp.example.com".into()));
    h.update(Msg::InviteInput(format!(
        "  {}  ",
        INVITE.to_ascii_uppercase()
    )));
    h.update(Msg::GoConsent);
    assert_eq!(h.app().screen, Screen::Consent);
    assert_eq!(h.app().invite, INVITE);
    assert_eq!(h.app().controller_url, "https://cp.example.com");

    // A bare code uses the preconfigured platform address with no extra step.
    let bridge = Arc::new(FakeBridge::default());
    let mut h = harness(Arc::clone(&bridge) as Arc<dyn Bridge>);
    h.update(Msg::InviteInput(INVITE.into()));
    h.update(Msg::GoConsent);
    assert_eq!(h.app().screen, Screen::Consent);
    assert_eq!(h.app().controller_url, meow_edge_gui::ui::DEFAULT_CONTROLLER_URL);
    assert_eq!(h.app().terms_error, None);

    // Advanced users can still override the address and the field validates.
    let bridge = Arc::new(FakeBridge::default());
    let mut h = harness(Arc::clone(&bridge) as Arc<dyn Bridge>);
    h.update(Msg::ToggleController);
    h.update(Msg::ControllerInput("not-a-url".into()));
    h.update(Msg::InviteInput(INVITE.into()));
    h.update(Msg::GoConsent);
    assert_eq!(h.app().screen, Screen::Join);
    assert!(h.app().show_controller);
    assert!(has(&h, "请先填写平台给你的服务平台地址"));
    assert_eq!(bridge.terms_calls.load(Ordering::SeqCst), 0);
    h.update(Msg::ControllerInput("https://cp.example.com".into()));
    h.update(Msg::GoConsent);
    assert_eq!(h.app().screen, Screen::Consent);

    // Malformed input stays on Join with the error next to the fields.
    let bridge = Arc::new(FakeBridge::default());
    let mut h = harness(Arc::clone(&bridge) as Arc<dyn Bridge>);
    h.update(Msg::InviteInput("not-an-invite".into()));
    h.update(Msg::GoConsent);
    assert_eq!(h.app().screen, Screen::Join);
    assert!(has(&h, "邀请码格式不对"));
    assert!(h.app().join_error.is_some());
    assert_eq!(bridge.terms_calls.load(Ordering::SeqCst), 0);
}

#[test]
fn paste_clear_and_controller_toggle_work() {
    let bridge = Arc::new(FakeBridge::default());
    *bridge.clipboard.lock().unwrap() = Ok(format!(
        "  https://cp.example.com/join/{}  \n",
        INVITE.to_ascii_uppercase()
    ));
    let mut h = harness(Arc::clone(&bridge) as Arc<dyn Bridge>);

    assert!(h.query(&by::role(Semantics::Button).name("粘贴")).is_some());
    h.update(Msg::PasteInvite);
    assert!(h.run_effects() > 0);
    assert_eq!(h.app().invite, INVITE_URL);
    assert_eq!(h.app().controller_url, "https://cp.example.com");
    assert!(h.app().join_error.is_none());

    h.update(Msg::ToggleController);
    assert!(h
        .query(&by::role(Semantics::TextInput { multiline: false }).name("服务平台地址"))
        .is_some());
    h.update(Msg::InviteInput("broken".into()));
    h.update(Msg::GoConsent);
    assert!(has(&h, "邀请码格式不对"));
    h.update(Msg::ClearInvite);
    assert!(h.app().invite.is_empty());
    assert!(h.app().join_error.is_none());
    assert!(!has(&h, "邀请码格式不对"));

    // Empty or unreadable clipboard gives a plain-language explanation and
    // never paints the invite field red: the paste action failed, not the
    // text in the field.
    let invite_query = by::role(Semantics::TextInput { multiline: false }).name("邀请码或邀请链接");
    *bridge.clipboard.lock().unwrap() = Ok("   \n".into());
    h.update(Msg::PasteInvite);
    h.run_effects();
    assert!(has(&h, "剪贴板里没有文字"));
    assert!(!h.query(&invite_query).expect("invite input").invalid);
    *bridge.clipboard.lock().unwrap() = Err("no clipboard tool".into());
    h.update(Msg::PasteInvite);
    h.run_effects();
    assert!(has(&h, "无法读取剪贴板"));
    assert!(!h.query(&invite_query).expect("invite input").invalid);
    assert!(h.app().invite.is_empty());
}

#[test]
fn icons_keep_accessible_names_and_inputs_mark_their_own_errors() {
    let bridge = Arc::new(FakeBridge::default());
    let mut h = harness(Arc::clone(&bridge) as Arc<dyn Bridge>);

    // The top-bar theme control is an icon-only button with a spoken name,
    // and the name flips with the current mode.
    assert!(h
        .query(&by::role(Semantics::Button).name("切换深色模式"))
        .is_some());
    h.update(Msg::ToggleTheme);
    assert!(h
        .query(&by::role(Semantics::Button).name("切换浅色模式"))
        .is_some());
    h.update(Msg::ToggleTheme);

    // The clear affordance lives inside the invite field, only when there is
    // text to clear, and stays reachable by its own accessible name.
    assert!(h
        .query(&by::role(Semantics::Button).name("清空邀请码"))
        .is_none());
    h.update(Msg::InviteInput("not-an-invite".into()));
    let clear = h
        .query(&by::role(Semantics::Button).name("清空邀请码"))
        .expect("clear button inside the field");
    assert!(!clear.disabled);
    let invite_query = by::role(Semantics::TextInput { multiline: false }).name("邀请码或邀请链接");
    let invite = h.query(&invite_query).expect("invite input keeps its name");
    assert!(!invite.invalid);

    // A malformed invite marks the invite field invalid, not the folded address.
    h.update(Msg::GoConsent);
    assert_eq!(h.app().screen, Screen::Join);
    let invite = h.query(&invite_query).expect("invite input");
    assert!(invite.invalid, "invite field should be marked invalid");
    assert!(!h
        .query(&by::role(Semantics::TextInput { multiline: false }).name("服务平台地址"))
        .is_some());

    // Editing clears the error and the invalid state with it.
    h.update(Msg::InviteInput(INVITE.into()));
    let invite = h.query(&invite_query).expect("invite input");
    assert!(!invite.invalid);

    // Labeled icon actions remain buttons with their visible names.
    let h = Harness::new(joined_model(false), design::app_theme(false), (860, 700));
    for name in ["查看明细", "退出并撤销授权"] {
        assert!(
            h.query(&by::role(Semantics::Button).name(name)).is_some(),
            "missing button: {name}"
        );
    }
    assert!(h
        .query(&by::role(Semantics::Button).name("切换深色模式"))
        .is_some());

    // The platform terms link stays a named link; its glyph is decorative.
    let with_terms = joined_model_with(false, |cfg| {
        cfg.tos_url = Some("https://cp.example.com/terms".into());
    });
    let mut h = Harness::new(with_terms, design::app_theme(false), (860, 700));
    h.update(Msg::GoDetails);
    assert!(h
        .query(&by::role(Semantics::Link).name("打开平台条款网页"))
        .is_some());
}

#[test]
fn consent_shows_live_terms_and_handles_lookup_failure() {
    let bridge = Arc::new(FakeBridge::default());
    let mut h = harness(Arc::clone(&bridge) as Arc<dyn Bridge>);
    fill_controller(&mut h);
    h.update(Msg::InviteInput(INVITE.into()));
    h.update(Msg::GoConsent);
    assert_eq!(h.app().screen, Screen::Consent);
    assert_eq!(h.pending_effects(), 1);
    assert!(has(&h, "正在获取当前条款版本…"));
    assert!(h.run_effects() > 0);
    assert_eq!(bridge.terms_calls.load(Ordering::SeqCst), 1);
    assert!(has(&h, "本次同意将记录的版本"));
    assert!(has(&h, "residential-edge-v1"));
    assert!(has(&h, "residential-use-v1"));

    let bridge = Arc::new(FakeBridge::default());
    *bridge.terms_error.lock().unwrap() = Some("timeout".into());
    let mut h = harness(Arc::clone(&bridge) as Arc<dyn Bridge>);
    fill_controller(&mut h);
    h.update(Msg::InviteInput(INVITE.into()));
    h.update(Msg::GoConsent);
    assert_eq!(h.app().screen, Screen::Consent);
    assert!(h.run_effects() > 0);
    assert!(has(&h, "暂时取不到当前条款版本"));
    assert!(has(&h, "同意并开启"));
    assert!(h.app().terms.is_none());
}

#[test]
fn failed_terms_lookup_can_be_retried_in_place() {
    let bridge = Arc::new(FakeBridge::default());
    *bridge.terms_error.lock().unwrap() = Some("timeout".into());
    let mut h = harness(Arc::clone(&bridge) as Arc<dyn Bridge>);
    fill_controller(&mut h);
    h.update(Msg::InviteInput(INVITE.into()));
    h.update(Msg::GoConsent);
    h.run_effects();
    assert!(has(&h, "暂时取不到当前条款版本"));
    let retry = h
        .query(&by::role(Semantics::Button).name("重新获取"))
        .expect("retry action beside the terms failure");
    assert!(!retry.disabled);
    assert_eq!(bridge.terms_calls.load(Ordering::SeqCst), 1);

    // Retrying swaps the failure for the loading skeleton, ignores a second
    // click while the lookup is in flight, and lands on the versions.
    *bridge.terms_error.lock().unwrap() = None;
    h.update(Msg::RetryTerms);
    h.update(Msg::RetryTerms);
    assert_eq!(h.pending_effects(), 1);
    assert!(has(&h, "正在获取当前条款版本…"));
    assert!(!has(&h, "暂时取不到当前条款版本"));
    assert!(h.run_effects() > 0);
    assert_eq!(bridge.terms_calls.load(Ordering::SeqCst), 2);
    assert!(has(&h, "本次同意将记录的版本"));
    assert!(has(&h, "residential-edge-v1"));
    assert!(!has(&h, "重新获取"));
}

#[test]
fn theme_choice_is_persisted_through_bridge() {
    let bridge = Arc::new(FakeBridge::default());
    let mut h = harness(Arc::clone(&bridge) as Arc<dyn Bridge>);
    assert!(!h.app().dark_mode);
    h.update(Msg::ToggleTheme);
    assert!(h.app().dark_mode);
    assert_eq!(*bridge.dark_pref.lock().unwrap(), Some(true));
    let reopened = Model::with_bridge(Arc::clone(&bridge) as Arc<dyn Bridge>);
    assert!(reopened.dark_mode);
    assert_eq!(
        reopened.theme().mode,
        Mode::Dark,
        "saved choice restores the dark theme on the next launch"
    );
    h.update(Msg::ToggleTheme);
    assert_eq!(*bridge.dark_pref.lock().unwrap(), Some(false));
}

#[test]
fn duplicate_actions_are_ignored_while_busy() {
    // Join cannot be submitted twice while the first request is in flight.
    let bridge = Arc::new(FakeBridge::default());
    let mut h = harness(Arc::clone(&bridge) as Arc<dyn Bridge>);
    fill_controller(&mut h);
    h.update(Msg::InviteInput(INVITE.into()));
    h.update(Msg::GoConsent);
    assert_eq!(h.app().screen, Screen::Consent);
    h.run_effects();
    h.update(Msg::AcceptAndJoin);
    assert_eq!(h.pending_effects(), 1);
    assert_eq!(h.app().busy, Some(Busy::Join));
    h.update(Msg::AcceptAndJoin);
    assert_eq!(h.pending_effects(), 1);

    // Pause toggle is ignored while a toggle is in flight.
    let bridge = Arc::new(FakeBridge::with_joined());
    let mut h = harness(Arc::clone(&bridge) as Arc<dyn Bridge>);
    h.update(Msg::Refresh);
    h.run_effects();
    h.update(Msg::TogglePause);
    h.update(Msg::TogglePause);
    assert_eq!(h.pending_effects(), 1);
    assert_eq!(h.app().busy, Some(Busy::Toggle));

    // Confirming opt-out twice only sends one revoke.
    let bridge = Arc::new(FakeBridge::with_joined());
    let mut h = harness(Arc::clone(&bridge) as Arc<dyn Bridge>);
    h.update(Msg::Refresh);
    h.run_effects();
    h.update(Msg::OptOut);
    h.update(Msg::ConfirmOptOut);
    h.update(Msg::ConfirmOptOut);
    assert_eq!(h.pending_effects(), 1);
    assert_eq!(h.app().busy, Some(Busy::Revoke));
}

#[test]
fn errors_survive_polling_until_their_own_action_succeeds() {
    let bridge = Arc::new(FakeBridge::with_joined());
    let mut h = harness(Arc::clone(&bridge) as Arc<dyn Bridge>);

    h.update(Msg::WalletFailed("无法连接积分服务：timeout".into()));
    assert!(has(&h, "暂时连不上积分服务"));
    // A status tick from the automatic refresh must not clear the wallet error.
    h.update(Msg::StatusFetched(Some(sample_status())));
    assert!(h.app().wallet_error.is_some());
    assert!(has(&h, "暂时连不上积分服务"));
    // Only a successful wallet fetch clears it.
    h.update(Msg::WalletFetched(sample_wallet()));
    assert!(h.app().wallet_error.is_none());
    assert!(!has(&h, "暂时连不上积分服务"));

    // Action errors survive wallet/status refreshes too.
    h.update(Msg::CommandDone(Err("撤销授权失败：timeout".into())));
    assert!(h.app().action_error.is_some());
    h.update(Msg::StatusFetched(Some(sample_status())));
    h.update(Msg::WalletFetched(sample_wallet()));
    assert!(h.app().action_error.is_some());
    assert!(has(&h, "撤销授权没有成功"));
}

#[test]
fn service_failure_after_join_can_be_retried() {
    let bridge = Arc::new(FakeBridge::with_joined());
    *bridge.config.lock().unwrap() = None;
    *bridge.status.lock().unwrap() = None;
    *bridge.ensure_service_error.lock().unwrap() = Some("launchctl failed".into());
    let mut h = harness(Arc::clone(&bridge) as Arc<dyn Bridge>);
    fill_controller(&mut h);
    h.update(Msg::InviteInput(INVITE.into()));
    h.update(Msg::GoConsent);
    assert_eq!(h.app().screen, Screen::Consent);
    h.update(Msg::AcceptAndJoin);
    assert!(h.run_effects() > 0);

    // The join itself succeeded: we are on Main with the config saved.
    assert_eq!(bridge.service_calls.load(Ordering::SeqCst), 1);
    assert!(h.app().config.is_some());
    assert!(has(&h, "运行状态"));
    assert!(has(&h, "后台服务没有启动成功"));
    assert!(has(&h, "请点「启动服务」重试；仍不行请重新安装程序包。"));
    assert!(h.app().service_error.is_some());
    assert!(has(&h, "启动服务"));

    // Retry succeeds and the banner disappears once status arrives.
    *bridge.ensure_service_error.lock().unwrap() = None;
    h.update(Msg::EnsureService);
    assert!(h.run_effects() > 0);
    assert_eq!(bridge.service_calls.load(Ordering::SeqCst), 2);
    assert!(h.app().service_error.is_none());
    assert!(!has(&h, "后台服务没有启动成功"));
    assert!(has(&h, "运行中 · 正在转发"));
    assert!(has(&h, "18 分"));
}

#[test]
fn status_hints_explain_paused_and_connecting_states() {
    let theme = design::app_theme(false);

    // Paused by the user: the switch is off and the status line says how to
    // resume, so the quiet state never reads as missing data or a failure.
    let mut paused = joined_model(false);
    paused.edge_status.as_mut().unwrap().paused = true;
    let h = Harness::new(paused, theme.clone(), (860, 700));
    assert!(has(&h, "已暂停"));
    assert!(has(&h, "打开右侧开关即可继续"));
    let switches = h.get_all(&by::role(Semantics::Switch { on: false }));
    assert_eq!(switches.len(), 1);
    assert!(!switches[0].disabled);

    // Running but not yet connected: the status line says it will refresh
    // on its own rather than leaving the user to guess.
    let mut connecting = joined_model(false);
    connecting.edge_status.as_mut().unwrap().connected = false;
    let h = Harness::new(connecting, theme.clone(), (860, 700));
    assert!(has(&h, "运行中 · 正在连接"));
    assert!(has(&h, "稍候会自动刷新"));

    // A healthy connected edge shows no extra guidance.
    let h = Harness::new(joined_model(false), theme, (860, 700));
    assert!(!has(&h, "打开右侧开关即可继续"));
    assert!(!has(&h, "稍候会自动刷新"));
}

#[test]
fn main_without_service_disables_switch_and_offers_start() {
    let bridge = Arc::new(FakeBridge::with_joined());
    *bridge.status.lock().unwrap() = None;
    let mut h = harness(Arc::clone(&bridge) as Arc<dyn Bridge>);
    h.run_effects();
    assert!(has(&h, "后台服务未启动"));
    assert!(has(&h, "后台服务没有运行"));
    assert!(has(&h, "这台设备暂时不会获得积分"));
    assert!(has(&h, "启动服务"));
    let switches = h.get_all(&by::role(Semantics::Switch { on: false }));
    assert_eq!(switches.len(), 1);
    assert!(switches[0].disabled);

    // Toggling while the service is down is ignored (no command queued).
    h.update(Msg::TogglePause);
    assert_eq!(h.pending_effects(), 0);
    assert!(bridge.commands.lock().unwrap().is_empty());

    // The details page carries the same state panel and recovery action.
    h.update(Msg::GoDetails);
    assert_eq!(h.get_all(&by::label("未运行")).len(), 2);
    assert!(has(&h, "后台服务没有运行"));
    assert!(has(&h, "启动服务"));
    h.update(Msg::GoMain);

    h.update(Msg::EnsureService);
    assert!(h.run_effects() > 0);
    assert_eq!(bridge.service_calls.load(Ordering::SeqCst), 1);
    assert!(has(&h, "运行中 · 正在转发"));
    assert!(!has(&h, "后台服务未启动"));
}

#[test]
fn layout_is_centred_pinned_to_bottom_and_emphasises_primary() {
    let h = Harness::new(joined_model(false), design::app_theme(false), (860, 700));

    // Content column is capped at 720px and centred in the 860px window.
    let details = h.get(&by::role(Semantics::Button).name("查看明细")).rect;
    assert!((details.x0 - 70.0).abs() < 0.6, "x0={}", details.x0);

    // Footer is pinned to the bottom edge and spans the full window width.
    let footer = h.get(&by::id("footer")).rect;
    assert!(
        (footer.width() - 860.0).abs() < 0.6,
        "footer width={}",
        footer.width()
    );
    assert!((footer.y1 - 700.0).abs() < 0.6, "footer y1={}", footer.y1);
    let privacy = h.get(&by::label_contains("不读取本机内容")).rect;
    assert!(privacy.y0 > 620.0, "privacy y0={}", privacy.y0);

    // The primary available-points card takes the surplus width while the two
    // secondary cards stay compact, so one number reads as the focal anchor.
    let first = h.get(&by::label("可用积分")).rect.x0;
    let second = h.get(&by::label("明日可用")).rect.x0;
    let third = h.get(&by::label("今日贡献")).rect.x0;
    let gap_a = second - first;
    let gap_b = third - second;
    assert!(gap_a > gap_b + 120.0, "primary card not emphasised: {gap_a} vs {gap_b}");
    assert!(third < 700.0, "third card overflows content width: {third}");

    // At the minimum window size the content keeps a 24px gutter.
    let h = Harness::new(joined_model(false), design::app_theme(false), (680, 480));
    let details = h.get(&by::role(Semantics::Button).name("查看明细")).rect;
    assert!((details.x0 - 24.0).abs() < 0.6, "min x0={}", details.x0);
    let footer = h.get(&by::id("footer")).rect;
    assert!(
        (footer.y1 - 480.0).abs() < 0.6,
        "min footer y1={}",
        footer.y1
    );
    let third = h.get(&by::label("今日贡献")).rect.x0;
    // Primary card takes the surplus, secondary cards stay 140px wide, so the
    // third label starts around 536px inside the 680px window.
    assert!((third - 536.0).abs() < 2.0, "min third label x0={third}");
}

#[test]
fn loading_uses_skeletons_announces_progress_and_reserves_layout() {
    let mut model = Model::with_bridge(Arc::new(FakeBridge::with_joined()));
    model.bootstrap();
    let mut h = Harness::new(model, design::app_theme(false), (860, 700));
    // Unknown numbers are skeletons, never misleading dashes or zeros, and the
    // wait is announced once for the whole row.
    assert_eq!(h.get_all(&by::label("—")).len(), 0);
    assert!(!has(&h, "0 分"));
    let live = h.get(&by::label("正在读取积分…"));
    assert!(live.live, "loading status should be a live region");
    assert_eq!(h.get_all(&by::label("正在读取积分…")).len(), 1);

    // The skeletons reserve the exact height of the real numbers: when the
    // first wallet and status responses land, the action row does not move.
    let before = h.get(&by::role(Semantics::Button).name("查看明细")).rect;
    h.update(Msg::WalletFetched(sample_wallet()));
    h.update(Msg::StatusFetched(Some(sample_status())));
    assert!(has(&h, "86 分"));
    assert!(has(&h, "运行中 · 正在转发"));
    assert!(!has(&h, "正在读取积分…"));
    let after = h.get(&by::role(Semantics::Button).name("查看明细")).rect;
    assert!(
        (after.y0 - before.y0).abs() < 1.0,
        "content jumped when data arrived: {before:?} -> {after:?}"
    );

    // Details rows use skeletons too while their values are still unknown.
    let mut model = Model::with_bridge(Arc::new(FakeBridge::with_joined()));
    model.bootstrap();
    let mut h = Harness::new(model, design::app_theme(false), (860, 700));
    h.update(Msg::GoDetails);
    for label in [
        "可用积分：正在读取",
        "累计获得：正在读取",
        "当前出口：正在读取",
        "本次转发（服务启动以来）：正在读取",
    ] {
        assert!(has(&h, label), "missing loading row: {label}");
    }
    h.update(Msg::WalletFetched(sample_wallet()));
    h.update(Msg::StatusFetched(Some(sample_status())));
    assert!(!has(&h, "可用积分：正在读取"));
    assert!(has(&h, "86 分"));
    assert!(has(&h, "当前出口"));
    assert!(has(&h, "203.0.113.7"));

    // The consent screen shows a skeleton for the versions it is fetching.
    let bridge = Arc::new(FakeBridge::default());
    let mut h = harness(Arc::clone(&bridge) as Arc<dyn Bridge>);
    fill_controller(&mut h);
    h.update(Msg::InviteInput(INVITE.into()));
    h.update(Msg::GoConsent);
    assert!(has(&h, "本次同意将记录的版本"));
    assert!(h.get(&by::label("正在获取当前条款版本…")).live);
    assert!(!has(&h, "贡献者协议"));
    assert!(h.run_effects() > 0);
    assert!(!has(&h, "正在获取当前条款版本…"));
    assert!(has(&h, "residential-edge-v1"));
}

/// Whether two captured frames differ beyond the renderer's ±1-LSB wobble.
fn frames_differ(a: &[u8], b: &[u8]) -> bool {
    assert_eq!(a.len(), b.len(), "frame sizes");
    a.iter().zip(b).filter(|(x, y)| x.abs_diff(**y) > 4).count() > 100
}

/// Whether two captured frames agree within the renderer's ±1-LSB wobble.
fn frames_match(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).all(|(x, y)| x.abs_diff(*y) <= 2)
}

#[test]
fn screen_changes_fade_and_rise_under_real_motion() {
    let theme = design::app_theme(false);
    let mut h = Harness::new(joined_model(false), theme.clone(), (860, 700));
    h.set_reduced_motion(false);
    // Let the initial screen's own entrance settle before changing screens.
    h.pump(400.0);

    h.update(Msg::GoDetails);
    let frames = h.film(4, 80);
    assert!(
        frames_differ(frames[0].as_raw(), frames[3].as_raw()),
        "the new screen should fade in rather than appear fully opaque"
    );
    assert!(
        frames_differ(frames[0].as_raw(), frames[1].as_raw()),
        "the second frame is already partway through the entrance"
    );
    // The 200ms entrance has settled by 240ms; waiting longer changes nothing.
    h.pump(200.0);
    let after = h.render();
    assert!(
        frames_match(frames[3].as_raw(), after.as_raw()),
        "the entrance should have finished by 240ms"
    );

    // A data update inside the same screen keeps its id: no replayed fade.
    h.update(Msg::WalletFetched(sample_wallet()));
    let frames = h.film(2, 40);
    assert!(frames_match(frames[0].as_raw(), frames[1].as_raw()));

    // Returning to a previously visited screen replays the entrance too.
    h.update(Msg::GoMain);
    let frames = h.film(2, 60);
    assert!(
        frames_differ(frames[0].as_raw(), frames[1].as_raw()),
        "re-entering Main should animate again"
    );

    // Under reduced motion (the headless default) the switch snaps instantly.
    let mut h = Harness::new(joined_model(false), theme, (860, 700));
    h.update(Msg::GoDetails);
    let frames = h.film(3, 80);
    assert!(frames_match(frames[0].as_raw(), frames[1].as_raw()));
    assert!(frames_match(frames[1].as_raw(), frames[2].as_raw()));
}

/// Straight-alpha pixel lookup and channel luminance for icon assertions.
fn pixel(rgba: &[u8], width: u32, x: u32, y: u32) -> [u8; 4] {
    let idx = ((y * width + x) * 4) as usize;
    [rgba[idx], rgba[idx + 1], rgba[idx + 2], rgba[idx + 3]]
}

fn luma(px: [u8; 3]) -> f32 {
    0.2126 * f32::from(px[0]) + 0.7152 * f32::from(px[1]) + 0.0722 * f32::from(px[2])
}

#[test]
fn macos_app_icon_exports_a_complete_iconset() {
    // macOS masks app icons with its own squircle, so the raster is full-bleed
    // and the white connected-nodes mark is enlarged for 16px legibility.
    let (w, h, rgba) = brand::macos_app_icon(64);
    assert_eq!((w, h), (64, 64));
    assert!(rgba
        .as_chunks::<4>()
        .0
        .iter()
        .all(|p| p[3] == 255), "full-bleed icon has no transparent corners");
    let ink = rgba
        .as_chunks::<4>()
        .0
        .iter()
        .filter(|p| p[0] > 235 && p[1] > 235 && p[2] > 235)
        .count();
    assert!(ink > 300, "the white mark is painted ({ink} px)");

    let dir = std::env::temp_dir().join(format!("meow-edge-{}.iconset", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    brand::export_iconset(&dir).unwrap();
    let names = [
        ("icon_16x16.png", 16),
        ("icon_16x16@2x.png", 32),
        ("icon_32x32.png", 32),
        ("icon_32x32@2x.png", 64),
        ("icon_128x128.png", 128),
        ("icon_128x128@2x.png", 256),
        ("icon_256x256.png", 256),
        ("icon_256x256@2x.png", 512),
        ("icon_512x512.png", 512),
        ("icon_512x512@2x.png", 1024),
    ];
    for (name, edge) in names {
        let bytes = std::fs::read(dir.join(name)).unwrap();
        assert_eq!(&bytes[..8], b"\x89PNG\r\n\x1a\n", "{name} is a PNG");
        assert_eq!(u32::from_be_bytes(bytes[16..20].try_into().unwrap()), edge);
        assert_eq!(u32::from_be_bytes(bytes[20..24].try_into().unwrap()), edge);
    }

    // On macOS, iconutil turns the iconset into a real .icns resource.
    if cfg!(target_os = "macos") {
        let icns = dir.with_extension("icns");
        let status = std::process::Command::new("iconutil")
            .args(["-c", "icns", "-o"])
            .arg(&icns)
            .arg(&dir)
            .status()
            .unwrap();
        assert!(status.success(), "iconutil produced an .icns");
        assert_eq!(&std::fs::read(&icns).unwrap()[..4], b"icns");
        let _ = std::fs::remove_file(&icns);
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn brand_icon_and_lockup_carry_the_product_mark() {
    // The generated window icon is a rounded, opaque accent-gradient tile
    // with the white connected-nodes mark, smooth at any requested size.
    let (w, h, rgba) = brand::app_icon(64);
    assert_eq!((w, h), (64, 64));
    assert_eq!(rgba.len(), 64 * 64 * 4);
    assert_eq!(
        pixel(&rgba, w, 0, 0)[3],
        0,
        "rounded corners stay transparent"
    );
    assert_eq!(pixel(&rgba, w, 32, 4)[3], 255, "the tile body is opaque");
    let opaque = rgba.as_chunks::<4>().0.iter().filter(|p| p[3] > 0).count();
    assert!(opaque > 3500, "tile covers its rounded square ({opaque})");
    let ink = rgba
        .as_chunks::<4>()
        .0
        .iter()
        .filter(|p| p[3] > 200 && p[0] > 235 && p[1] > 235 && p[2] > 235)
        .count();
    assert!(ink > 200, "the white mark is painted ({ink} px)");
    let top_left = pixel(&rgba, w, 14, 14);
    let bottom_right = pixel(&rgba, w, 50, 50);
    assert_eq!(top_left[3], 255);
    assert_eq!(bottom_right[3], 255);
    assert!(
        luma([top_left[0], top_left[1], top_left[2]])
            > luma([bottom_right[0], bottom_right[1], bottom_right[2]]) + 5.0,
        "the tile grades from a lighter top-left to a deeper bottom-right"
    );
    let (w32, h32, rgba32) = brand::app_icon(32);
    assert_eq!((w32, h32), (32, 32));
    assert_eq!(rgba32.len(), 32 * 32 * 4);
    assert_eq!(pixel(&rgba32, w32, 0, 0)[3], 0);

    // The tray glyph is a transparent-background monochrome mark for the
    // menu bar (macOS reads only its alpha channel as a template image).
    let (tw, th, tray) = brand::tray_glyph(32);
    assert_eq!((tw, th), (32, 32));
    assert_eq!(tray.len(), 32 * 32 * 4);
    assert_eq!(pixel(&tray, tw, 0, 0)[3], 0, "tray background is clear");
    let tray_ink = tray
        .as_chunks::<4>()
        .0
        .iter()
        .filter(|p| p[3] > 128)
        .count();
    assert!(
        tray_ink > 40 && tray_ink < 500,
        "compact tray glyph ({tray_ink} px)"
    );
    assert!(
        tray.as_chunks::<4>()
            .0
            .iter()
            .all(|p| p[0] == 0 && p[1] == 0 && p[2] == 0),
        "template glyph carries alpha only"
    );

    // The lockup sits in the top bar at the narrowest window without
    // colliding with the theme toggle and freshness text.
    let h = Harness::new(joined_model(false), design::app_theme(false), (680, 480));
    let lockup = h.get(&by::id("brand-lockup")).rect;
    let mark = h.get(&by::id("brand-mark")).rect;
    assert!((mark.width() - 28.0).abs() < 0.5);
    assert!((mark.height() - 28.0).abs() < 0.5);
    assert!(lockup.x0 >= 0.0 && lockup.x1 < 680.0);
    let toggle = h.get(&by::label("切换深色模式")).rect;
    assert!(
        lockup.x1 + 8.0 <= toggle.x0,
        "lockup ends at {} before the toggle at {}",
        lockup.x1,
        toggle.x0
    );
    let name = h.get(&by::label(brand::NAME)).rect;
    assert!(name.x0 >= mark.x1, "the wordmark follows the mark");
    assert!(h.query(&by::label(brand::TAGLINE)).is_some());
}

#[test]
fn cards_and_primary_actions_carry_refined_micro_shadows() {
    let light = design::refined_theme(design::app_theme(false));
    let dark = design::refined_theme(design::app_theme(true));
    let light_layers = design::card_shadows(&light);
    let dark_layers = design::card_shadows(&dark);
    assert_eq!(light_layers.len(), 2, "contact + ambient layers");
    assert_eq!(dark_layers.len(), 2);

    // The wide ambient layer offsets further, blurs wider and tucks its edge
    // in (negative spread) than the tight contact layer.
    let contact = light_layers
        .iter()
        .min_by(|a, b| a.blur.total_cmp(&b.blur))
        .expect("contact layer");
    let ambient = light_layers
        .iter()
        .max_by(|a, b| a.blur.total_cmp(&b.blur))
        .expect("ambient layer");
    assert!(ambient.blur > contact.blur * 3.0);
    assert!(ambient.dy > contact.dy);
    assert!(ambient.spread < 0.0);
    assert!(contact.dx == 0.0 && contact.dy > 0.0);

    // Layers carry the theme's cool shadow hue rather than pure black, and
    // dark mode deepens them so cards still lift off the dark page.
    let tint = light.shadow_tint();
    assert_eq!(light_layers[0].color.components[0], tint.components[0]);
    assert!(
        dark_layers[0].color.components[3] > light_layers[0].color.components[3] * 2.0,
        "dark mode strengthens the contact shadow"
    );

    // The primary card keeps the neutral rest plus one accent-tinted spill.
    let accent_layers = design::accent_shadows(&light);
    assert_eq!(accent_layers.len(), light_layers.len() + 1);
    let spill = accent_layers[0];
    assert!(spill.color.components[3] > 0.0);
    assert!(
        spill.color.components[1] > spill.color.components[0],
        "accent spill is green-dominant like the accent"
    );
    assert!(
        design::accent_shadows(&dark)[0].color.components[3] > accent_layers[0].color.components[3]
    );

    // Surfaces resolved through card_style drop the stock token shadow in
    // favour of these layers; dark cards also gain the inner top sheen.
    let styled = design::card_style(&light, Style::default());
    assert!(styled.shadow_token.is_none());
    assert_eq!(styled.shadows, light_layers);
    assert!(styled.highlight_top.is_none());
    let styled_dark = design::card_style(&dark, Style::default());
    assert!(styled_dark.shadow_token.is_none());
    assert_eq!(styled_dark.shadows, dark_layers);
    assert!(styled_dark.highlight_top.is_some());
}

fn focused_joined_harness() -> (Harness<Model>, Arc<FakeBridge>) {
    let bridge = Arc::new(FakeBridge::with_joined());
    let mut model = Model::with_bridge(bridge.clone());
    model.bootstrap();
    model.wallet = sample_wallet();
    model.wallet_loaded = true;
    model.edge_status = Some(sample_status());
    model.status_checked = true;
    model.update_age_secs = Some(0);
    (
        Harness::new(model, design::app_theme(false), (860, 700)),
        bridge,
    )
}

#[test]
fn keyboard_focus_starts_in_the_invite_field_and_enters_by_keyboard() {
    let bridge = Arc::new(FakeBridge::default());
    let mut h = Harness::new(
        Model::with_bridge(bridge.clone()),
        design::app_theme(false),
        (860, 700),
    );

    // The invite field owns focus on launch, so typing works without tabbing.
    h.type_text(INVITE_URL);
    assert_eq!(h.app().controller_url, "https://cp.example.com");
    h.key(KeyInput::plain(Key::Enter));
    assert_eq!(h.app().screen, Screen::Consent);
    h.run_effects();
    assert!(h.app().terms.is_some());

    // The consent heading holds focus first, so Space must not accept terms.
    h.key(KeyInput::plain(Key::Space));
    assert_eq!(h.app().busy, None);
    h.tab();
    h.key(KeyInput::plain(Key::Space));
    assert_eq!(h.app().busy, Some(Busy::Join));
    for _ in 0..6 {
        h.run_effects();
    }
    assert_eq!(h.app().screen, Screen::Main);

    // The first Tab lands on the page switch, not the top-bar theme button.
    h.tab();
    h.key(KeyInput::plain(Key::Space));
    assert_eq!(h.app().busy, Some(Busy::Toggle));
    assert!(!h.app().dark_mode, "theme button was not activated");
    for _ in 0..6 {
        h.run_effects();
    }
    assert!(h.app().edge_status.as_ref().expect("status").paused);
    let pauses = bridge
        .commands
        .lock()
        .unwrap()
        .iter()
        .filter(|cmd| matches!(cmd, meow_iroh::ControlCommand::Pause))
        .count();
    assert_eq!(pauses, 1, "Space on the switch issued exactly one pause");
}

#[test]
fn keyboard_can_open_details_and_return_to_main() {
    let (mut h, _) = focused_joined_harness();

    // Heading -> switch -> "查看明细".
    h.tab();
    h.tab();
    h.key(KeyInput::plain(Key::Enter));
    assert_eq!(h.app().screen, Screen::Details);
    for _ in 0..4 {
        h.run_effects();
    }

    // Pairing, collaboration address, enabled panel action, invite, then back.
    h.tab();
    h.tab();
    h.type_text("127.0.0.1");
    assert_eq!(h.app().collab_ip, "127.0.0.1");
    h.tab();
    h.tab();
    h.tab();
    h.key(KeyInput::plain(Key::Enter));
    assert_eq!(h.app().screen, Screen::Main);
}

#[test]
fn opt_out_dialog_traps_focus_and_restores_it() {
    let (mut h, bridge) = focused_joined_harness();

    // Heading -> switch -> "查看明细" -> "连接模式" -> logout trigger.
    h.tab();
    h.tab();
    h.tab();
    h.tab();
    h.key(KeyInput::plain(Key::Enter));
    assert!(h.app().confirm_opt_out);

    // The dialog is localized and its heading holds focus: Space is inert.
    let close = h.get(&by::role(Semantics::Button).name("关闭")).rect;
    assert!(close.width() > 0.0 && close.height() > 0.0);
    assert!(h.get_all(&by::label("Close")).is_empty());
    h.key(KeyInput::plain(Key::Space));
    assert!(h.app().confirm_opt_out);
    assert_eq!(h.app().busy, None);

    // The first Tab reaches "再想想"; Space dismisses without revoking.
    h.tab();
    h.key(KeyInput::plain(Key::Space));
    assert!(!h.app().confirm_opt_out);
    assert!(!bridge.revoked.load(Ordering::SeqCst));

    // Dismissal restores focus to the trigger, so Space reopens the dialog.
    h.key(KeyInput::plain(Key::Space));
    assert!(h.app().confirm_opt_out);
    h.key(KeyInput::plain(Key::Escape));
    assert!(!h.app().confirm_opt_out);
    assert!(!bridge.revoked.load(Ordering::SeqCst));
    h.key(KeyInput::plain(Key::Space));
    assert!(h.app().confirm_opt_out);

    // Tab -> "再想想", Tab -> confirm; Space starts the revoke.
    h.tab();
    h.tab();
    h.key(KeyInput::plain(Key::Space));
    assert_eq!(h.app().busy, Some(Busy::Revoke));
    h.run_effects();
    assert_eq!(h.app().screen, Screen::Join);
    assert!(bridge.revoked.load(Ordering::SeqCst));
    assert_eq!(
        h.app().notice.as_deref(),
        Some("已退出并撤销授权，本机配置已清除。")
    );

    // Back on Join the invite field is focused again, ready for typing.
    h.type_text(INVITE);
    assert_eq!(h.app().invite, INVITE);

    // Clearing removes the clear button too, yet focus returns to the field.
    h.update(Msg::ClearInvite);
    h.type_text(INVITE_URL);
    assert_eq!(h.app().invite, INVITE_URL);
}

#[test]
fn screen_changes_reset_scroll_to_the_top() {
    let mut h = Harness::new(joined_model(false), design::app_theme(false), (680, 480));
    let id = h.get(&by::id("content-scroll")).id;
    assert_eq!(h.frame().scroll_offset(id), 0.0);

    h.update(Msg::GoDetails);
    for _ in 0..4 {
        h.run_effects();
    }
    assert_eq!(h.frame().scroll_offset(id), 0.0);
    h.wheel(&by::id("content-scroll"), -300.0);
    assert!(h.frame().scroll_offset(id) > 0.0);

    h.update(Msg::GoMain);
    for _ in 0..4 {
        h.run_effects();
    }
    assert_eq!(h.frame().scroll_offset(id), 0.0);
}

#[test]
fn tray_state_mirrors_service_status_and_window_visibility() {
    // Running and connected: pause is offered and the window can be hidden.
    let h = Harness::new(joined_model(false), design::app_theme(false), (860, 700));
    let state = h.app().tray_state();
    assert_eq!(state.status, "运行中 · 正在转发");
    assert_eq!(state.toggle_label, "暂停贡献");
    assert!(state.toggle_enabled);
    assert!(state.hide_enabled);

    // Paused: the menu offers resume instead.
    let mut model = joined_model(false);
    let mut status = sample_status();
    status.paused = true;
    model.edge_status = Some(status);
    let state = model.tray_state();
    assert_eq!(state.status, "已暂停");
    assert_eq!(state.toggle_label, "继续贡献");
    assert!(state.toggle_enabled);

    // Showing up without a connection keeps the label honest.
    let mut model = joined_model(false);
    let mut status = sample_status();
    status.connected = false;
    model.edge_status = Some(status);
    assert_eq!(model.tray_state().status, "运行中 · 正在连接");

    // Stopped, missing, still-checking and pre-join states all disable the
    // toggle (nothing to pause when the service is not running).
    let mut model = joined_model(false);
    let mut status = sample_status();
    status.running = false;
    model.edge_status = Some(status);
    let state = model.tray_state();
    assert_eq!(state.status, "后台服务已停止");
    assert!(!state.toggle_enabled);

    let mut model = joined_model(false);
    model.edge_status = None;
    model.status_checked = true;
    let state = model.tray_state();
    assert_eq!(state.status, "后台服务未运行");
    assert!(!state.toggle_enabled);

    let mut model = joined_model(false);
    model.edge_status = None;
    model.status_checked = false;
    assert_eq!(model.tray_state().status, "正在检查状态…");

    let mut model = joined_model(false);
    model.waiting_service = true;
    model.edge_status = None;
    assert_eq!(model.tray_state().status, "正在启动服务…");

    let model = Model::with_bridge(Arc::new(FakeBridge::default()));
    assert_eq!(model.tray_state().status, "尚未入网");
    assert!(!model.tray_state().toggle_enabled);

    // Hiding to the tray and restoring from it drive App::main_visible and
    // the menu's own hide item; the service is untouched.
    let mut h = Harness::new(joined_model(false), design::app_theme(false), (860, 700));
    assert!(h.app().main_visible());
    h.update(Msg::TrayHide);
    assert!(!h.app().main_visible());
    assert!(!h.app().tray_state().hide_enabled);
    h.update(Msg::TrayShow);
    assert!(h.app().main_visible());
    assert!(h.app().tray_state().hide_enabled);

    // The tray's pause action goes through the same busy-guarded path as
    // the in-app switch, so a second click while busy is ignored and the
    // menu disables its toggle until the command settles.
    h.update(Msg::TogglePause);
    assert_eq!(h.app().busy, Some(Busy::Toggle));
    assert!(!h.app().tray_state().toggle_enabled);
    h.update(Msg::TogglePause);
    assert_eq!(h.app().busy, Some(Busy::Toggle));

    // The frosted window chrome declares a translucent tint and a real
    // backdrop blur rather than an opaque surface.
    let fill = design::chrome_fill(&design::app_theme(false));
    assert!(
        fill.components[3] > 0.6 && fill.components[3] < 1.0,
        "chrome tint stays translucent: {:?}",
        fill.components
    );
    const { assert!(design::CHROME_BLUR > 0.0) };
}

#[test]
fn details_screen_mints_copies_and_clears_one_time_pairing_code() {
    let (mut h, bridge) = focused_joined_harness();
    h.update(Msg::GoDetails);
    h.run_effects();
    assert!(has(&h, "生成配对码"));
    assert!(has(&h, "无需验证码或密码"));

    h.update(Msg::IssuePairingCode);
    assert_eq!(h.app().busy, Some(Busy::Pairing));
    h.run_effects();
    assert_eq!(h.app().busy, None);
    let code = h.app().pairing_code.clone().expect("pairing code shown");
    assert!(code.starts_with("pair-"));
    assert!(has(&h, "复制配对码"));
    assert!(has(&h, "10 分钟内有效"));

    h.update(Msg::CopyPairingCode);
    h.run_effects();
    assert!(h.app().pairing_copied);
    assert_eq!(*bridge.clipboard_writes.lock().unwrap(), vec![code]);

    h.update(Msg::ClearPairingCode);
    assert_eq!(h.app().pairing_code, None);

    h.update(Msg::IssuePairingCode);
    h.run_effects();
    assert!(h.app().pairing_code.is_some());
    h.update(Msg::GoMain);
    h.run_effects();
    assert_eq!(h.app().pairing_code, None);
    assert_eq!(bridge.pairing_calls.load(Ordering::SeqCst), 2);
}

#[test]
fn details_screen_mints_copies_and_clears_self_invite() {
    let (mut h, bridge) = focused_joined_harness();
    h.update(Msg::GoDetails);
    h.run_effects();
    assert!(has(&h, "邀请好友"));
    assert!(has(&h, "生成邀请码"));
    assert!(has(&h, "今日还可生成 3 个"));

    h.update(Msg::IssueSelfInvite);
    assert_eq!(h.app().busy, Some(Busy::SelfInvite));
    h.run_effects();
    assert_eq!(h.app().busy, None);
    assert_eq!(h.app().self_invite_code.as_deref(), Some(INVITE));
    assert!(has(&h, "复制邀请链接"));
    assert!(has(&h, "今日还可生成 2 个"));

    h.update(Msg::CopySelfInviteLink);
    h.run_effects();
    assert!(h.app().self_invite_copied);
    assert_eq!(
        *bridge.clipboard_writes.lock().unwrap(),
        vec![invite_link(INVITE)]
    );

    h.update(Msg::ClearSelfInvite);
    assert_eq!(h.app().self_invite_code, None);
    h.update(Msg::GoMain);
    h.run_effects();
    assert_eq!(h.app().self_invite_code, None);
    assert_eq!(bridge.self_invite_calls.load(Ordering::SeqCst), 1);
}

#[test]
fn self_invite_quota_and_errors_are_explained() {
    let (mut h, bridge) = focused_joined_harness();
    *bridge.self_invite_limits.lock().unwrap() = Some(SelfInviteLimits {
        daily_limit: 3,
        total_limit: 20,
        used_today: 3,
        used_total: 3,
        gateway_configured: true,
        eligible: false,
        ..SelfInviteLimits::default()
    });
    h.update(Msg::GoDetails);
    h.run_effects();
    assert!(has(&h, "今日邀请额度已用完"));

    *bridge.self_invite_error.lock().unwrap() = Some("入网未满 24 小时，暂时不能邀请好友。".into());
    h.update(Msg::IssueSelfInvite);
    h.run_effects();
    assert!(has(&h, "入网未满 24 小时"));
    assert_eq!(h.app().self_invite_code, None);
    assert_eq!(h.app().busy, None);
}

#[test]
fn social_invite_offers_text_link_and_local_qr_poster() {
    let (mut h, bridge) = focused_joined_harness();
    h.update(Msg::GoDetails);
    h.run_effects();
    h.update(Msg::IssueSelfInvite);
    h.run_effects();
    assert!(h.app().self_invite_poster.is_some());
    for label in [
        "复制口令",
        "复制邀请链接",
        "保存海报",
        "二维码在本地离线生成",
    ] {
        assert!(has(&h, label), "missing: {label}");
    }

    h.update(Msg::CopySelfInviteText);
    h.run_effects();
    assert!(h.app().self_invite_text_copied);
    let writes = bridge.clipboard_writes.lock().unwrap().clone();
    assert!(writes
        .iter()
        .any(|t| t.contains(INVITE) && t.contains("MewEdge")));

    h.update(Msg::CopySelfInviteLink);
    h.run_effects();
    let writes = bridge.clipboard_writes.lock().unwrap().clone();
    assert!(writes
        .iter()
        .any(|t| t.as_str() == meow_edge_gui::ui::invite_link(INVITE)));

    h.update(Msg::SelfInvitePosterSaved(Ok("/tmp/MewEdge-invite.png".into())));
    h.run_effects();
    assert_eq!(
        h.app().self_invite_saved_path.as_deref(),
        Some("/tmp/MewEdge-invite.png")
    );
    assert!(has(&h, "海报已保存到"));

    h.update(Msg::ClearSelfInvite);
    assert_eq!(h.app().self_invite_poster, None);
    assert_eq!(h.app().self_invite_saved_path, None);
    assert!(!h.app().self_invite_text_copied);
}

#[test]
fn pairing_failure_is_explained_and_can_be_retried() {
    let (mut h, bridge) = focused_joined_harness();
    *bridge.pairing_error.lock().unwrap() = Some("配对码签发被拒绝（HTTP 409）".into());
    h.update(Msg::GoDetails);
    h.run_effects();
    h.update(Msg::IssuePairingCode);
    h.run_effects();
    assert!(has(&h, "当前活跃配对码已达上限"));
    assert_eq!(h.app().pairing_code, None);

    *bridge.pairing_error.lock().unwrap() = None;
    h.update(Msg::IssuePairingCode);
    h.run_effects();
    assert!(h.app().pairing_code.is_some());
    assert_eq!(h.app().action_error, None);
}

fn flush(h: &mut Harness<Model>) {
    for _ in 0..8 {
        h.run_effects();
    }
}

#[test]
fn consumer_mode_issue_transfer_copy_rotate_revoke_and_opt_out() {
    let (mut h, bridge) = focused_joined_harness();
    h.update(Msg::GoConnect);
    flush(&mut h);
    assert_eq!(h.app().screen, Screen::Connect);
    assert!(h.app().device_session.is_some());
    assert!(h.app().connection.is_some());
    assert!(h.app().usage.is_some());
    for label in [
        "连接模式",
        "积分划转",
        "消费凭证",
        "用量明细",
        "复制连接配置",
    ] {
        assert!(has(&h, label), "missing UI section: {label}");
    }

    // Issue credential: plaintext is saved locally and never printed in Debug.
    h.update(Msg::ConsumerIssueCredential);
    flush(&mut h);
    let first = h
        .app()
        .consumer_state
        .clone()
        .expect("local consumer state");
    assert!(first.has_secret());
    assert!(format!("{first:?}").contains("<redacted>"));
    assert!(!format!("{first:?}").contains("ps_"));
    assert!(has(&h, "新密码已安全保存到本机"));
    assert_eq!(
        bridge
            .consumer_state
            .lock()
            .unwrap()
            .as_ref()
            .unwrap()
            .proxy_pass,
        first.proxy_pass
    );

    // Clipboard gets the real password; the connection view never does.
    h.update(Msg::ConsumerCopyClash);
    flush(&mut h);
    assert!(h.app().clash_copied);
    assert!(bridge
        .clipboard_writes
        .lock()
        .unwrap()
        .last()
        .unwrap()
        .contains(&first.proxy_pass));
    assert!(!format!("{:?}", h.app().connection).contains(&first.proxy_pass));

    // Transfer with an idempotency key.
    h.update(Msg::ConsumerTransferAmount("500".into()));
    h.update(Msg::ConsumerTransfer);
    flush(&mut h);
    let transfers = bridge.consumer_transfers.lock().unwrap();
    assert_eq!(transfers.len(), 1);
    assert_eq!(transfers[0].1, 500);
    assert!(transfers[0].2.starts_with("gui:"));
    drop(transfers);
    assert!(has(&h, "划转成功"));

    // Rotate replaces the local password.
    h.update(Msg::ConsumerRotateCredential(first.credential_hash.clone()));
    flush(&mut h);
    let rotated = h.app().consumer_state.clone().expect("rotated state");
    assert_ne!(rotated.proxy_pass, first.proxy_pass);
    assert!(bridge.consumer_rotated.lock().unwrap().is_some());

    // Opt-out clears local consumer state and the in-memory session.
    h.update(Msg::OptOut);
    h.update(Msg::ConfirmOptOut);
    flush(&mut h);
    assert!(bridge.revoked.load(Ordering::SeqCst));
    assert!(bridge.consumer_state.lock().unwrap().is_none());
    assert!(h.app().consumer_state.is_none());
    assert!(h.app().device_session.is_none());
    assert_eq!(h.app().screen, Screen::Join);
}

#[test]
fn consumer_mode_terms_gate_revocation_and_revoke_credential() {
    let (mut h, bridge) = focused_joined_harness();
    *bridge.platform_terms_version.lock().unwrap() = "platform-v2".into();
    *bridge.consumer_session_error.lock().unwrap() =
        Some("平台条款已更新，请在应用内确认后再继续。".into());

    h.update(Msg::GoConnect);
    flush(&mut h);
    assert_eq!(
        h.app().consumer_terms_required.as_deref(),
        Some("platform-v2")
    );
    assert!(has(&h, "平台条款已更新"));
    assert_eq!(
        h.app().device_session.as_ref().map(|s| s.must_accept_terms),
        Some(true)
    );

    h.update(Msg::ConsumerAcceptTerms);
    flush(&mut h);
    assert_eq!(bridge.accept_terms_calls.load(Ordering::SeqCst), 1);
    assert_eq!(h.app().consumer_terms_required, None);
    assert!(h.app().device_session.is_some());

    // A revoked device clears the session and re-exchanges automatically.
    *bridge.consumer_session_error.lock().unwrap() =
        Some("设备授权已失效，请退出连接模式后重新进入。".into());
    h.update(Msg::ConsumerRefresh);
    flush(&mut h);
    assert!(h.app().device_session.is_none());
    assert!(has(&h, "设备授权已失效"));

    *bridge.consumer_session_error.lock().unwrap() = None;
    h.update(Msg::ConsumerSession(Ok(DeviceSessionView {
        access_token: "acc-test-session".into(),
        expires_in_ms: 900_000,
        session_id: "acct_test".into(),
        account_id: "acct_test".into(),
        device_id: "acct_device".into(),
        must_accept_terms: false,
        terms_version: "platform-v2".into(),
        scope: vec![],
    })));
    flush(&mut h);
    h.update(Msg::ConsumerIssueCredential);
    flush(&mut h);
    let hash = h
        .app()
        .consumer_state
        .as_ref()
        .unwrap()
        .credential_hash
        .clone();
    h.update(Msg::ConsumerRevokeCredential(hash.clone()));
    flush(&mut h);
    assert_eq!(bridge.consumer_revokes.lock().unwrap().as_slice(), &[hash]);
    assert!(h.app().consumer_state.is_none());
    assert!(bridge.consumer_state.lock().unwrap().is_none());
    assert!(has(&h, "消费凭证已吊销"));
}

#[cfg(any(target_os = "macos", target_os = "windows"))]
fn connect_with_funded_credential() -> (Harness<Model>, Arc<FakeBridge>, String) {
    let (mut h, bridge) = focused_joined_harness();
    h.update(Msg::GoConnect);
    flush(&mut h);
    h.update(Msg::ConsumerIssueCredential);
    flush(&mut h);
    let hash = h
        .app()
        .consumer_state
        .as_ref()
        .unwrap()
        .credential_hash
        .clone();
    for cred in bridge.consumer_credentials.lock().unwrap().iter_mut() {
        if cred.credential_hash == hash {
            cred.available_points = 100;
        }
    }
    h.update(Msg::ConsumerRefresh);
    flush(&mut h);
    (h, bridge, hash)
}

#[cfg(any(target_os = "macos", target_os = "windows"))]
fn enable_system_proxy(h: &mut Harness<Model>) {
    h.update(Msg::ConsumerSystemProxyPrompt);
    flush(h);
    assert!(h.app().confirm_system_proxy);
    assert!(has(h, "开启系统代理前请确认"));
    h.update(Msg::ConsumerSystemProxyEnable);
    flush(h);
    assert!(h.app().system_proxy_enabled);
}

#[cfg(any(target_os = "macos", target_os = "windows"))]
#[test]
fn system_proxy_confirmation_toggle_crash_restore_and_conflict() {
    let (mut h, bridge, _) = connect_with_funded_credential();
    assert!(!h.app().system_proxy_enabled);
    assert!(has(&h, "开启系统代理"));

    // Confirmation can be dismissed without touching OS settings.
    h.update(Msg::ConsumerSystemProxyPrompt);
    flush(&mut h);
    assert!(h.app().confirm_system_proxy);
    h.update(Msg::ConsumerSystemProxyCancel);
    flush(&mut h);
    assert!(!h.app().confirm_system_proxy);
    assert!(!bridge.system_proxy.lock().unwrap().enabled);

    enable_system_proxy(&mut h);
    let local_addr = h.app().local_proxy_addr.unwrap();
    assert_eq!(local_addr.ip().to_string(), "127.0.0.1");
    let os_proxy = bridge.system_proxy.lock().unwrap().clone();
    assert!(os_proxy.enabled);
    assert_eq!(os_proxy.host, "127.0.0.1");
    assert_eq!(os_proxy.port, local_addr.port());
    let snapshot = bridge.proxy_restore.lock().unwrap().clone().unwrap();
    assert!(!snapshot.original.enabled);
    assert_eq!(snapshot.local_port, local_addr.port());
    assert!(
        bridge
            .consumer_state
            .lock()
            .unwrap()
            .as_ref()
            .unwrap()
            .system_proxy_enabled
    );
    assert!(h.app().tray_state().system_proxy_enabled);
    assert!(h.app().tray_state().status.contains("系统代理已开启"));
    assert!(has(&h, "断开系统代理"));

    // Conflict: an existing third-party OS proxy is never overwritten.
    // Deliberately tested before abnormal-exit recovery, which simulates a
    // brand-new process with a fresh Model.
    h.update(Msg::ConsumerSystemProxyDisable);
    flush(&mut h);
    assert!(!h.app().system_proxy_enabled);
    let occupied = SystemProxyConfig {
        enabled: true,
        host: "proxy.corp.local".into(),
        port: 8080,
        bypass: String::new(),
    };
    *bridge.system_proxy.lock().unwrap() = occupied.clone();
    h.update(Msg::ConsumerSystemProxyPrompt);
    flush(&mut h);
    h.update(Msg::ConsumerSystemProxyEnable);
    flush(&mut h);
    assert!(!h.app().system_proxy_enabled);
    assert!(h
        .app()
        .consumer_error
        .as_deref()
        .unwrap_or_default()
        .contains("已占用系统代理"));
    assert_eq!(*bridge.system_proxy.lock().unwrap(), occupied);
    assert!(bridge.proxy_restore.lock().unwrap().is_none());

    // Opt-out restores the OS proxy before revoking the device credential.
    *bridge.system_proxy.lock().unwrap() = SystemProxyConfig::default();
    enable_system_proxy(&mut h);
    h.update(Msg::OptOut);
    flush(&mut h);
    h.update(Msg::ConfirmOptOut);
    flush(&mut h);
    assert!(bridge.revoked.load(Ordering::SeqCst));
    assert!(!h.app().system_proxy_enabled);
    assert!(!bridge.system_proxy.lock().unwrap().enabled);
    assert!(bridge.proxy_restore.lock().unwrap().is_none());
}

#[cfg(any(target_os = "macos", target_os = "windows"))]
#[test]
fn system_proxy_crash_restores_from_snapshot_on_startup() {
    let (mut h, bridge, _) = connect_with_funded_credential();
    enable_system_proxy(&mut h);
    let local_addr = h.app().local_proxy_addr.unwrap();
    assert!(bridge.system_proxy.lock().unwrap().enabled);
    // Simulate an abnormal exit that never ran `Drop for Model`.
    std::mem::forget(h);

    // Abnormal exit: a fresh model restores from the 0600 snapshot on startup.
    let mut recovered = Model::with_bridge(bridge.clone());
    recovered.bootstrap();
    assert!(!bridge.system_proxy.lock().unwrap().enabled);
    assert!(bridge.proxy_restore.lock().unwrap().is_none());
    assert!(
        !bridge
            .consumer_state
            .lock()
            .unwrap()
            .as_ref()
            .unwrap()
            .system_proxy_enabled
    );
    assert!(recovered
        .consumer_notice
        .as_deref()
        .unwrap_or_default()
        .contains("已自动还原"));
    // The snapshot must have pointed at our loopback port before restoration.
    assert_ne!(local_addr.port(), 0);
}

#[cfg(any(target_os = "macos", target_os = "windows"))]
#[test]
fn system_proxy_rotates_in_place_and_restores_on_revoke_or_mode_switch() {
    let (mut h, bridge, hash) = connect_with_funded_credential();
    enable_system_proxy(&mut h);
    let addr = h.app().local_proxy_addr.unwrap();

    // Rotation keeps the OS proxy enabled and updates the in-memory forwarder.
    h.update(Msg::ConsumerRotateCredential(hash.clone()));
    flush(&mut h);
    assert!(h.app().system_proxy_enabled);
    assert_eq!(h.app().local_proxy_addr, Some(addr));
    assert!(bridge.system_proxy.lock().unwrap().enabled);

    // Revoking the credential restores the OS proxy automatically.
    h.update(Msg::ConsumerRevokeCredential(hash));
    flush(&mut h);
    assert!(!h.app().system_proxy_enabled);
    assert!(!bridge.system_proxy.lock().unwrap().enabled);
    assert!(bridge.proxy_restore.lock().unwrap().is_none());

    // Switching back to contribution mode also restores automatically.
    h.update(Msg::ConsumerIssueCredential);
    flush(&mut h);
    for cred in bridge.consumer_credentials.lock().unwrap().iter_mut() {
        cred.available_points = 100;
    }
    h.update(Msg::ConsumerRefresh);
    flush(&mut h);
    enable_system_proxy(&mut h);
    h.update(Msg::GoMain);
    flush(&mut h);
    assert_eq!(h.app().screen, Screen::Main);
    assert!(!h.app().system_proxy_enabled);
    assert!(!bridge.system_proxy.lock().unwrap().enabled);
    assert!(bridge.proxy_restore.lock().unwrap().is_none());
}

#[cfg(any(target_os = "macos", target_os = "windows"))]
#[test]
fn system_proxy_managed_bypass_and_manual_edit_preservation() {
    let (mut h, bridge, _) = connect_with_funded_credential();
    {
        let mut cfg = bridge.system_proxy.lock().unwrap();
        cfg.bypass = "localhost;*.corp.internal".into();
    }

    enable_system_proxy(&mut h);
    let os = bridge.system_proxy.lock().unwrap().clone();
    assert_eq!(os.bypass, "localhost;*.corp.internal;127.0.0.1;::1;*.local");
    let snapshot = bridge.proxy_restore.lock().unwrap().clone().unwrap();
    assert_eq!(snapshot.version, 2);
    assert_eq!(snapshot.original.bypass, "localhost;*.corp.internal");
    assert_eq!(snapshot.effective_bypass, os.bypass);
    assert_eq!(snapshot.managed_bypass, "127.0.0.1;::1;*.local");

    // User edits the bypass list while our loopback is enabled (S14): disable
    // must restore the proxy switch without overwriting the user's edit.
    {
        let mut cfg = bridge.system_proxy.lock().unwrap();
        cfg.bypass = format!("{};*.user-added", os.bypass);
    }
    h.update(Msg::ConsumerSystemProxyDisable);
    flush(&mut h);
    let restored = bridge.system_proxy.lock().unwrap().clone();
    assert!(!restored.enabled);
    assert_eq!(
        restored.bypass,
        "localhost;*.corp.internal;127.0.0.1;::1;*.local;*.user-added"
    );
    assert!(h
        .app()
        .consumer_notice
        .as_deref()
        .unwrap_or_default()
        .contains("保留您手动调整的代理例外"));
    assert!(bridge.proxy_restore.lock().unwrap().is_none());

    // With no manual edits, disable restores the exact effective bypass.
    enable_system_proxy(&mut h);
    let before = bridge.system_proxy.lock().unwrap().clone();
    h.update(Msg::ConsumerSystemProxyDisable);
    flush(&mut h);
    assert_eq!(bridge.system_proxy.lock().unwrap().bypass, before.bypass);
    assert!(!bridge.system_proxy.lock().unwrap().enabled);
}

#[cfg(any(target_os = "macos", target_os = "windows"))]
#[test]
fn system_proxy_crash_restore_preserves_user_bypass_edits() {
    let (mut h, bridge, _) = connect_with_funded_credential();
    enable_system_proxy(&mut h);
    let os = bridge.system_proxy.lock().unwrap().clone();
    {
        let mut cfg = bridge.system_proxy.lock().unwrap();
        cfg.bypass = format!("{};*.user-added", os.bypass);
    }
    std::mem::forget(h);

    let mut recovered = Model::with_bridge(bridge.clone());
    recovered.bootstrap();
    let restored = bridge.system_proxy.lock().unwrap().clone();
    assert!(!restored.enabled);
    assert_eq!(restored.bypass, format!("{};*.user-added", os.bypass));
    assert!(bridge.proxy_restore.lock().unwrap().is_none());
}

#[cfg(any(target_os = "macos", target_os = "windows"))]
#[test]
fn system_proxy_direct_suffix_hot_swaps_without_disconnect() {
    let (mut h, bridge, hash) = connect_with_funded_credential();
    enable_system_proxy(&mut h);
    let addr = h.app().local_proxy_addr.unwrap();
    assert!(has(&h, "本机路由范围"));

    // Switching routing scope must not rebuild the forwarder or drop the OS proxy.
    h.update(Msg::ConsumerRoutingMode(RoutingMode::CustomDirect));
    flush(&mut h);
    assert!(h.app().system_proxy_enabled);
    assert_eq!(h.app().local_proxy_addr, Some(addr));
    assert!(bridge.system_proxy.lock().unwrap().enabled);

    h.update(Msg::ConsumerDirectSuffixInput("EXAMPLE.COM".into()));
    h.update(Msg::ConsumerDirectSuffixAdd("EXAMPLE.COM".into()));
    flush(&mut h);
    let state = bridge.consumer_state.lock().unwrap().clone().unwrap();
    assert_eq!(state.routing.mode, RoutingMode::CustomDirect);
    assert_eq!(state.routing.direct_suffixes, vec!["example.com"]);
    assert!(h.app().direct_suffix_input.is_empty());
    assert!(h.app().tray_state().status.contains("直连 1 条"));
    assert!(bridge.system_proxy.lock().unwrap().enabled);
    assert_eq!(h.app().local_proxy_addr, Some(addr));
    assert!(has(&h, "*.example.com"));

    h.update(Msg::ConsumerDirectSuffixAdd("*.bad".into()));
    flush(&mut h);
    assert!(h
        .app()
        .consumer_error
        .as_deref()
        .unwrap_or_default()
        .contains("不支持通配符"));
    assert_eq!(
        bridge
            .consumer_state
            .lock()
            .unwrap()
            .as_ref()
            .unwrap()
            .routing
            .direct_suffixes
            .len(),
        1
    );

    // Rotating credentials preserves the local routing configuration (S18 + S12).
    h.update(Msg::ConsumerRotateCredential(hash));
    flush(&mut h);
    assert_eq!(
        bridge
            .consumer_state
            .lock()
            .unwrap()
            .as_ref()
            .unwrap()
            .routing
            .direct_suffixes,
        vec!["example.com"]
    );
    assert!(h.app().system_proxy_enabled);
    assert_eq!(h.app().local_proxy_addr, Some(addr));

    h.update(Msg::ConsumerDirectSuffixRemove("example.com".into()));
    flush(&mut h);
    assert!(bridge
        .consumer_state
        .lock()
        .unwrap()
        .as_ref()
        .unwrap()
        .routing
        .direct_suffixes
        .is_empty());

    h.update(Msg::ConsumerRoutingMode(RoutingMode::BypassOnly));
    flush(&mut h);
    assert_eq!(
        bridge
            .consumer_state
            .lock()
            .unwrap()
            .as_ref()
            .unwrap()
            .routing
            .mode,
        RoutingMode::BypassOnly
    );
    assert!(h.app().tray_state().status.contains("内网直通"));

    h.update(Msg::ConsumerSystemProxyDisable);
    flush(&mut h);
    assert!(!bridge.system_proxy.lock().unwrap().enabled);
}

#[test]
fn ambient_glow_and_constellation_nodes_are_rendered() {
    // The join screen paints a two-point ambient glow behind the window and a
    // vector constellation in the hero card. Both are theme-driven, so verify
    // the rendered pixels rather than only the element tree.
    let mut h = Harness::new(
        Model::with_bridge(Arc::new(FakeBridge::default())),
        design::app_theme(false),
        (860, 700),
    );
    h.set_system_fonts(true);
    let img = h.render();
    let rgba = img.as_raw();
    let w = img.width();
    let green_bias = |x, y| {
        let p = pixel(rgba, w, x, y);
        i32::from(p[1]) - i32::from(p[0])
    };
    assert!(
        green_bias(100, 100) > green_bias(430, 350) + 2,
        "top-left ambient glow should tint the page ({}) vs centre ({})",
        green_bias(100, 100),
        green_bias(430, 350)
    );
    assert!(
        green_bias(760, 620) > green_bias(430, 350) + 1,
        "bottom-right ambient glow should tint the page ({}) vs centre ({})",
        green_bias(760, 620),
        green_bias(430, 350)
    );
    // Accent-green constellation dots sit in the hero's right half; the brand
    // tile and primary button are outside this band.
    let nodes = (500..760)
        .flat_map(|x| (190..300).map(move |y| (x, y)))
        .filter(|&(x, y)| {
            let p = pixel(rgba, w, x, y);
            i32::from(p[1]) > i32::from(p[0]) + 30
                && i32::from(p[1]) > i32::from(p[2]) + 15
        })
        .count();
    assert!(nodes > 60, "constellation nodes should paint ({nodes} px)");
}

/// `YYYY-MM-DD` for a UTC day offset from today (negative = past days).
fn utc_date_offset(offset_days: i64) -> String {
    let days = meow_edge_gui::types::utc_today_days() + offset_days;
    let z = days + 719468;
    let era = z.div_euclid(146097);
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = mp + if mp < 10 { 3 } else { -9 };
    let y = y + i64::from(m <= 2);
    format!("{y:04}-{:02}-{:02}", m, d)
}

fn sample_statements() -> StatementView {
    StatementView {
        days: 7,
        periods: [2, 5, 3, 9, 6, 12, 18]
            .into_iter()
            .enumerate()
            .map(|(i, contributed)| StatementDay {
                date: utc_date_offset(i as i64 - 6),
                contributed,
            })
            .collect(),
    }
}

#[test]
fn seven_day_trend_uses_daily_statements_and_paints_sparkline() {
    let bridge = Arc::new(FakeBridge::with_joined());
    *bridge.statements.lock().unwrap() = Some(sample_statements());
    let mut h = Harness::new(
        Model::with_bridge(bridge.clone()),
        design::app_theme(false),
        (860, 700),
    );
    h.set_system_fonts(true);
    assert!(has(&h, "近 7 日趋势 · 仅你可见"));
    assert!(h.app().statements.is_none());
    let before = h.get(&by::role(Semantics::Button).name("查看明细")).rect;

    h.update(Msg::Refresh);
    flush(&mut h);
    assert_eq!(bridge.statements_calls.load(Ordering::SeqCst), 1);
    assert_eq!(
        h.app()
            .statements
            .as_ref()
            .unwrap()
            .seven_day_total(meow_edge_gui::types::utc_today_days()),
        55
    );
    let after = h.get(&by::role(Semantics::Button).name("查看明细")).rect;
    assert!(
        (after.y0 - before.y0).abs() < 1.0,
        "trend arrival shifted layout: {before:?} -> {after:?}"
    );

    // Verify the actual vector curve pixels next to the primary metric.
    let cap = h.get(&by::label("近 7 日趋势 · 仅你可见")).rect;
    let img = h.render();
    let rgba = img.as_raw();
    let w = img.width();
    let x_start = (cap.x1 as u32).saturating_sub(148);
    let x_end = (cap.x1 as u32 + 2).min(w);
    let y_start = (cap.y1 as u32 + 1).min(img.height() - 1);
    let y_end = (y_start + 28).min(img.height());
    let accent = (x_start..x_end)
        .flat_map(|x| (y_start..y_end).map(move |y| (x, y)))
        .filter(|&(x, y)| {
            let p = pixel(rgba, w, x, y);
            i32::from(p[1]) > i32::from(p[0]) + 30 && i32::from(p[1]) > i32::from(p[2]) + 15
        })
        .count();
    assert!(accent > 40, "7-day trend curve should paint ({accent} px)");
}

#[test]
fn seven_day_trend_fails_quietly_and_throttles_polling() {
    let bridge = Arc::new(FakeBridge::with_joined());
    *bridge.statements_error.lock().unwrap() = Some("HTTP 403 insufficient_scope".into());
    let mut h = Harness::new(
        Model::with_bridge(bridge.clone()),
        design::app_theme(false),
        (860, 700),
    );
    h.update(Msg::Refresh);
    flush(&mut h);
    assert_eq!(bridge.statements_calls.load(Ordering::SeqCst), 1);
    assert!(h.app().statements.is_none());
    assert!(h.app().statements_token.is_none());
    assert!(!has(&h, "设备授权已失效"));
    assert!(!has(&h, "平台请求未成功"));
    assert!(has(&h, "近 7 日趋势 · 仅你可见"));

    // 30-second poll window suppresses duplicate requests on 3s status ticks.
    h.update(Msg::Refresh);
    flush(&mut h);
    assert_eq!(bridge.statements_calls.load(Ordering::SeqCst), 1);
}

#[test]
fn borderless_title_bar_drags_the_window_around_its_controls() {
    assert!(
        meow_edge_gui::window_options().borderless,
        "the app opens without OS decorations"
    );
    for size in [(860, 700), (680, 480)] {
        let h = Harness::new(joined_model(false), design::app_theme(false), size);
        let frame = h.frame();
        let bar = h.get(&by::id("top-bar")).rect;
        assert!(
            bar.x0 == 0.0 && bar.y0 == 0.0 && (bar.x1 - f64::from(size.0)).abs() < 0.5,
            "{size:?}: the title bar spans the top of the window"
        );
        assert!((bar.height() - f64::from(design::TOP_BAR_H)).abs() < 0.5);

        // The whole strip is a drag handle except for its interactive children.
        let lockup = h.get(&by::id("brand-lockup")).rect;
        let status = h.get(&by::label("窗口状态")).rect;
        let toggle = h.get(&by::role(Semantics::Button).name("切换深色模式")).rect;
        let gap = Point::new((lockup.x1 + status.x0) / 2.0, bar.center().y);
        assert!(frame.drag_region_at(gap), "{size:?}: empty bar drags");
        assert!(frame.drag_region_at(lockup.center()), "{size:?}: brand drags");
        assert!(frame.drag_region_at(status.center()), "{size:?}: status drags");
        assert!(
            !frame.drag_region_at(toggle.center()),
            "{size:?}: theme button keeps its press"
        );
        let body = Point::new(f64::from(size.0) / 2.0, f64::from(size.1) / 2.0);
        assert!(
            !frame.drag_region_at(body),
            "{size:?}: the window body is not a handle"
        );
        assert!(
            lockup.x1 < status.x0 && status.x1 < toggle.x0,
            "{size:?}: title bar groups collide: lockup={lockup:?} status={status:?} toggle={toggle:?}"
        );
    }
}

#[test]
fn traffic_lights_drive_close_minimize_and_zoom() {
    for size in [(860, 700), (680, 480)] {
        let h = Harness::new(joined_model(false), design::app_theme(false), size);
        let frame = h.frame();
        let bar = h.get(&by::id("top-bar")).rect;
        for (name, control) in [
            ("关闭窗口", WindowControl::Close),
            ("最小化窗口", WindowControl::Minimize),
            ("最大化窗口", WindowControl::Maximize),
        ] {
            let light = h.get(&by::role(Semantics::Button).name(name)).rect;
            assert!(
                light.y0 >= bar.y0 && light.y1 <= bar.y1,
                "{size:?}: {name} sits in the title bar"
            );
            assert_eq!(
                frame.window_control_at(light.center()),
                Some(control),
                "{size:?}: {name}"
            );
            assert!(
                !frame.drag_region_at(light.center()),
                "{size:?}: {name} does not drag"
            );
        }
    }

    // Native 12px opaque circles at 8px spacing: no 0.9 wash-out over the
    // frosted bar, and crisp vector hover glyphs instead of a downscaled 24px
    // stroke icon.
    let mut h = Harness::new(joined_model(false), design::app_theme(false), (860, 700));
    let specs = [
        ("关闭窗口", [255u8, 95, 87]),
        ("最小化窗口", [254, 188, 46]),
        ("最大化窗口", [40, 200, 64]),
    ];
    let lights: Vec<_> = specs
        .iter()
        .map(|(name, _)| h.get(&by::role(Semantics::Button).name(*name)).rect)
        .collect();
    for light in &lights {
        assert!(
            (light.width() - 12.0).abs() < 0.5 && (light.height() - 12.0).abs() < 0.5,
            "native 12px traffic light: {light:?}"
        );
    }
    assert!((lights[1].x0 - lights[0].x1 - 8.0).abs() < 0.5);
    assert!((lights[2].x0 - lights[1].x1 - 8.0).abs() < 0.5);

    let img = h.render();
    let rgba = img.as_raw();
    let w = img.width();
    for (light, (_, rgb)) in lights.iter().zip(specs) {
        let p = pixel(rgba, w, light.center().x as u32, light.center().y as u32);
        assert_eq!(p[3], 255, "opaque native fill");
        assert_eq!([p[0], p[1], p[2]], rgb, "unwashed platform colour");
    }

    h.hover(&by::label("关闭窗口"));
    let img = h.render();
    let rgba = img.as_raw();
    let cx = lights[0].center().x as i32;
    let cy = lights[0].center().y as i32;
    let dark = (-3..=3)
        .flat_map(|dy| (-3..=3).map(move |dx| (dx, dy)))
        .filter(|&(dx, dy)| {
            let p = pixel(rgba, w, (cx + dx) as u32, (cy + dy) as u32);
            p[0] < 160 && p[1] < 80 && p[2] < 80
        })
        .count();
    assert!(dark >= 8, "crisp hover cross ({dark} dark px)");
}

#[test]
fn scrollbar_lives_on_the_window_frame_while_content_stays_centred() {
    for size in [(860, 700), (680, 480)] {
        let h = Harness::new(joined_model(false), design::app_theme(false), size);
        let scroll = h.get(&by::id("content-scroll")).rect;
        assert!(
            scroll.x0.abs() < 0.5 && (scroll.x1 - f64::from(size.0)).abs() < 0.5,
            "{size:?}: scroll container spans the window frame: {scroll:?}"
        );
        assert!(
            scroll.y0.abs() < 0.5 && (scroll.y1 - f64::from(size.1)).abs() < 0.5,
            "{size:?}: scroll container spans the window height: {scroll:?}"
        );
        let body = h.get(&by::id("screen-main")).rect;
        assert!(
            body.width() <= f64::from(design::PAGE_MAX_W) + 0.5,
            "{size:?}: body stays within the reading width: {body:?}"
        );
        assert!(
            (body.center().x - f64::from(size.0) / 2.0).abs() < 1.0,
            "{size:?}: body stays horizontally centred: {body:?}"
        );
        assert!(
            scroll.x1 - body.x1 >= 16.0,
            "{size:?}: frame scrollbar clears the reading column"
        );
    }
}

#[test]
fn regional_preview_keeps_location_separate_from_service_and_credit() {
    let bridge = Arc::new(FakeBridge::with_joined());
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    bridge.status.lock().unwrap().as_mut().unwrap().geo=Some(serde_json::from_value(serde_json::json!({
        "version":"geo-pilot-v1","country":"SG","kind":"datacenter","verified_at":now,"valid_until":now+25,
        "credit_enabled":false,"consented":false,"admission":"closed"
    })).unwrap());
    let mut h = harness(Arc::clone(&bridge) as Arc<dyn Bridge>);
    h.update(Msg::Refresh);
    assert!(h.run_effects() > 0);
    h.update(Msg::GoDetails);
    for label in [
        "通用地区出口试点",
        "SG",
        "数据中心",
        "地区试点未开放",
        "不满足住宅筛选",
        "不计积分",
    ] {
        assert!(has(&h, label), "missing {label}");
    }
}

/// Refresh the real detail screen from the isolated heartbeat's status file.
/// Platform operations (service installation, keychain, proxy) stay stubbed.
#[test]
#[ignore = "scripts/check-geo-clients.cjs"]
fn regional_clients_desktop() {
    let root = std::path::PathBuf::from(std::env::var_os("MEOW_TEST_CLIENTS").unwrap());
    assert_eq!(meow_iroh::default_control_dir(), root);
    let status = meow_iroh::read_status().unwrap();
    assert_eq!(status.edge_id, "ab".repeat(32));
    assert_eq!(status.owner_id, "owner-e2e");
    assert_eq!((status.active_streams, status.bytes_relayed), (0, 0));
    let bridge = Arc::new(FakeBridge::with_joined());
    *bridge.config.lock().unwrap() = Some(LocalConfig {
        edge_id: status.edge_id.clone(),
        owner_id: status.owner_id.clone(),
        ..sample_config()
    });
    *bridge.status.lock().unwrap() = Some(status);
    let mut h = Harness::new(
        Model::with_bridge(bridge),
        design::app_theme(false),
        (860, 1200),
    );
    h.set_system_fonts(true);
    h.update(Msg::Refresh);
    assert!(h.run_effects() > 0);
    h.update(Msg::GoDetails);
    let labels: Vec<String> =
        serde_json::from_str(&std::env::var("MEOW_TEST_LABELS").unwrap()).unwrap();
    for label in labels {
        assert!(has(&h, &label), "missing {label}");
    }
    assert!(!has(&h, "可参与受控测试"));
    h.render().save(root.join("desktop.png")).unwrap();
}

#[test]
fn regional_details_do_not_claim_a_remote_hold_finished_while_draining() {
    let bridge = Arc::new(FakeBridge::with_joined());
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    {
        let mut status = bridge.status.lock().unwrap();
        let live = status.as_mut().unwrap();
        live.remote_paused = true;
        live.active_streams = 1;
        live.geo = Some(
            serde_json::from_value(serde_json::json!({
                "version":"geo-pilot-v1","country":"SG","kind":"datacenter",
                "verified_at":now,"valid_until":now+25,
                "credit_enabled":false,"consented":true,"admission":"closed"
            }))
            .unwrap(),
        );
    }
    let mut h = harness(Arc::clone(&bridge) as Arc<dyn Bridge>);
    h.update(Msg::Refresh);
    assert!(h.run_effects() > 0);
    h.update(Msg::GoDetails);
    assert!(!has(&h, "已暂停"));
    assert!(has(&h, "等待设备确认"));
    assert!(has(&h, "核验时间"));
    assert!(has(&h, "UTC"));
    assert!(has(&h, "暂停状态"));
}

#[test]
fn collab_requires_local_address_in_details() {
    for size in [(680, 480), (860, 700)] {
        let mut h = Harness::new(joined_model(false), design::app_theme(false), size);
        h.update(Msg::GoDetails);
        let address = h.get(&by::id("collab-bind")).rect;
        let open = h.get(&by::id("collab-open")).rect;
        assert!(address.y1 <= open.y0);
        for bounds in [address, open] {
            assert!(bounds.x0 >= 0.0 && bounds.x1 <= f64::from(size.0));
            assert!(bounds.width() > 0.0 && bounds.height() > 0.0);
        }
        h.update(Msg::CollabIp("0.0.0.0".into()));
        h.update(Msg::OpenCollab);
        assert!(h.run_effects() > 0);
        assert!(has(&h, "请填写本机 Wi-Fi 的私网 IPv4 地址。"));
    }
}

//! Headless verification of the fenestra control panel (no display server).

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use fenestra::prelude::*;
use fenestra::shell::{render_app, Harness};
use meow_edge_gui::bridge::Bridge;
use meow_edge_gui::types::{LocalConfig, WalletInfo};
use meow_edge_gui::ui::{Model, Msg};

const INVITE: &str = "inv-0123456789abcdef0123456789abcdef0123";

#[derive(Default)]
struct FakeBridge {
    config: Mutex<Option<LocalConfig>>,
    wallet: Mutex<WalletInfo>,
    status: Mutex<Option<meow_iroh::EdgeStatus>>,
    commands: Mutex<Vec<meow_iroh::ControlCommand>>,
    revoked: AtomicBool,
    join_error: Mutex<Option<String>>,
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
        gateway_id: "b".repeat(64),
        consent_text: None,
        tos_url: None,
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
        connected: true,
        egress_ip: Some("203.0.113.7".into()),
        bytes_relayed: 2 * 1024 * 1024,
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

    fn read_status(&self) -> Option<meow_iroh::EdgeStatus> {
        self.status.lock().unwrap().clone()
    }

    fn send_command(&self, cmd: meow_iroh::ControlCommand) -> Result<(), String> {
        self.commands.lock().unwrap().push(cmd);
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

    fn revoke(&self, _: &LocalConfig) -> Result<(), String> {
        self.revoked.store(true, Ordering::SeqCst);
        *self.config.lock().unwrap() = None;
        Ok(())
    }
}

fn has(h: &Harness<Model>, needle: &str) -> bool {
    !h.get_all(&by::label_contains(needle)).is_empty()
}

fn harness(bridge: Arc<dyn Bridge>) -> Harness<Model> {
    Harness::new(
        Model::with_bridge(bridge),
        Theme::from_accent(150.0, Mode::Light),
        (860, 620),
    )
}

#[test]
fn renders_all_screens_headlessly() {
    let theme = Theme::from_accent(150.0, Mode::Light);

    let mut join_app = Model::with_bridge(Arc::new(FakeBridge::default()));
    let image = render_app(&mut join_app, &[], (860, 620), &theme);
    image
        .save(std::env::temp_dir().join("meow_edge_gui_join.png"))
        .unwrap();

    let mut consent_app = Model::with_bridge(Arc::new(FakeBridge::default()));
    consent_app.update(Msg::InviteInput(INVITE.into()));
    consent_app.update(Msg::GoConsent);
    let image = render_app(&mut consent_app, &[], (860, 620), &theme);
    image
        .save(std::env::temp_dir().join("meow_edge_gui_consent.png"))
        .unwrap();

    let mut main_app = Model::with_bridge(Arc::new(FakeBridge::with_joined()));
    main_app.bootstrap();
    main_app.wallet = sample_wallet();
    main_app.edge_status = Some(sample_status());
    let image = render_app(&mut main_app, &[], (860, 620), &theme);
    image
        .save(std::env::temp_dir().join("meow_edge_gui_main.png"))
        .unwrap();

    main_app.update(Msg::GoDetails);
    let image = render_app(&mut main_app, &[], (860, 620), &theme);
    image
        .save(std::env::temp_dir().join("meow_edge_gui_details.png"))
        .unwrap();
}

#[test]
fn join_consent_main_and_opt_out_flow() {
    let bridge = Arc::new(FakeBridge::with_joined());
    *bridge.config.lock().unwrap() = None;
    let mut h = harness(Arc::clone(&bridge) as Arc<dyn Bridge>);

    assert!(h
        .query(&by::label_contains("把闲置网络变成站内积分"))
        .is_some());
    h.update(Msg::ControllerInput("https://cp.example.com".into()));
    h.update(Msg::InviteInput(INVITE.into()));
    assert!(has(&h, "下一步：阅读并同意"));

    h.update(Msg::GoConsent);
    assert!(h
        .query(&by::label_contains("开始之前，用一分钟了解"))
        .is_some());
    assert!(has(&h, "同意并开启"));
    assert!(h
        .query(&by::label_contains("自己的节点不产生积分"))
        .is_some());

    h.update(Msg::AcceptAndJoin);
    assert!(h.run_effects() > 0);
    assert!(has(&h, "今日贡献"));
    assert!(has(&h, "累计积分"));
    assert!(has(&h, "明日可用"));
    assert!(has(&h, "18 分"));
    assert!(has(&h, "退出并撤销授权"));

    h.update(Msg::TogglePause);
    assert!(h.run_effects() > 0);
    assert_eq!(
        bridge.commands.lock().unwrap().as_slice(),
        &[meow_iroh::ControlCommand::Pause]
    );

    h.update(Msg::GoDetails);
    assert!(has(&h, "203.0.113.7"));

    h.update(Msg::OptOut);
    assert!(h.run_effects() > 0);
    assert!(bridge.revoked.load(Ordering::SeqCst));
    assert!(has(&h, "已退出并撤销授权"));
    assert!(h
        .query(&by::label_contains("把闲置网络变成站内积分"))
        .is_some());
}

#[test]
fn bootstrap_reads_existing_edge_config_and_shows_wallet() {
    let bridge = Arc::new(FakeBridge::with_joined());
    let mut h = harness(Arc::clone(&bridge) as Arc<dyn Bridge>);
    assert!(has(&h, "运行状态"));
    h.update(Msg::Refresh);
    assert!(h.run_effects() > 0);
    assert!(has(&h, "18 分"));
    assert!(has(&h, "40 分"));
}

#[test]
fn join_errors_are_shown_in_plain_language() {
    let bridge = Arc::new(FakeBridge::default());
    *bridge.join_error.lock().unwrap() = Some("join rejected: invite_expired".into());
    let mut h = harness(Arc::clone(&bridge) as Arc<dyn Bridge>);
    h.update(Msg::InviteInput(INVITE.into()));
    h.update(Msg::GoConsent);
    h.update(Msg::AcceptAndJoin);
    assert!(h.run_effects() > 0);
    assert!(h
        .query(&by::label_contains("开始之前，用一分钟了解"))
        .is_some());
    assert!(has(&h, "邀请码已失效"));
}

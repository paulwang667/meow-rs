//! Headless verification of the fenestra control panel (no display server).

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use fenestra::prelude::*;
use fenestra::shell::Harness;
use meow_edge_gui::bridge::Bridge;
use meow_edge_gui::types::{LocalConfig, WalletInfo};
use meow_edge_gui::ui::{Busy, Model, Msg};

const INVITE: &str = "inv-0123456789abcdef0123456789abcdef0123";
const INVITE_URL: &str = "https://cp.example.com/join/inv-0123456789abcdef0123456789abcdef0123";

#[derive(Default)]
struct FakeBridge {
    config: Mutex<Option<LocalConfig>>,
    wallet: Mutex<WalletInfo>,
    status: Mutex<Option<meow_iroh::EdgeStatus>>,
    commands: Mutex<Vec<meow_iroh::ControlCommand>>,
    revoked: AtomicBool,
    join_error: Mutex<Option<String>>,
    service_calls: AtomicUsize,
    ensure_service_error: Mutex<Option<String>>,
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
}

fn has(h: &Harness<Model>, needle: &str) -> bool {
    !h.get_all(&by::label_contains(needle)).is_empty()
}

fn joined_model(dark: bool) -> Model {
    let mut model = Model::with_bridge(Arc::new(FakeBridge::with_joined()));
    model.dark_mode = dark;
    model.bootstrap();
    model.wallet = sample_wallet();
    model.edge_status = Some(sample_status());
    model
}

fn harness(bridge: Arc<dyn Bridge>) -> Harness<Model> {
    Harness::new(
        Model::with_bridge(bridge),
        Theme::from_accent(150.0, Mode::Light),
        (860, 620),
    )
}

fn render_fixture(name: &str, app: Model, steps: &[Msg], theme: Theme) {
    let mut h = Harness::new(app, theme, (860, 620));
    h.set_system_fonts(true);
    for msg in steps {
        h.update(msg.clone());
    }
    let image = h.render();
    image
        .save(std::env::temp_dir().join(name))
        .expect("save snapshot");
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
    let light = Theme::from_accent(150.0, Mode::Light);
    let dark = Theme::from_accent(150.0, Mode::Dark);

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
        "meow_edge_gui_consent.png",
        Model::with_bridge(Arc::new(FakeBridge::default())),
        &[Msg::InviteInput(INVITE.into()), Msg::GoConsent],
        light.clone(),
    );
    render_fixture(
        "meow_edge_gui_consent_error.png",
        Model::with_bridge(Arc::new(FakeBridge::default())),
        &[
            Msg::InviteInput(INVITE.into()),
            Msg::GoConsent,
            Msg::AcceptAndJoin,
            Msg::Joined(Err("join rejected: invite_expired".into())),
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
        "meow_edge_gui_details.png",
        joined_model(false),
        &[Msg::GoDetails],
        light.clone(),
    );
    render_fixture("meow_edge_gui_main_dark.png", joined_model(true), &[], dark);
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
    assert_eq!(bridge.service_calls.load(Ordering::SeqCst), 1);
    assert!(has(&h, "今日贡献"));
    assert!(has(&h, "累计积分"));
    assert!(has(&h, "明日可用"));
    assert!(has(&h, "18 分"));
    assert!(has(&h, "运行中 · 正在贡献"));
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
        .query(&by::label_contains("把闲置网络变成站内积分"))
        .is_some());
    assert!(live_nodes(&h) > 0);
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
    assert!(h
        .query(&by::role(Semantics::TextInput { multiline: false }).name("服务平台地址"))
        .is_some());
    h.update(Msg::GoConsent);
    assert_eq!(h.app().screen, meow_edge_gui::types::Screen::Consent);
    assert_eq!(h.app().invite, INVITE_URL);
    assert_eq!(h.app().join_link().as_deref(), Some(INVITE_URL));

    // Bare uppercase code: normalised and paired with the controller field.
    let bridge = Arc::new(FakeBridge::default());
    let mut h = harness(Arc::clone(&bridge) as Arc<dyn Bridge>);
    h.update(Msg::ControllerInput("https://cp.example.com".into()));
    h.update(Msg::InviteInput(format!(
        "  {}  ",
        INVITE.to_ascii_uppercase()
    )));
    h.update(Msg::GoConsent);
    assert_eq!(h.app().screen, meow_edge_gui::types::Screen::Consent);
    assert_eq!(h.app().invite, INVITE);
    assert_eq!(h.app().join_link().as_deref(), Some(INVITE_URL));

    // Malformed input stays on Join with the error next to the fields.
    let bridge = Arc::new(FakeBridge::default());
    let mut h = harness(Arc::clone(&bridge) as Arc<dyn Bridge>);
    h.update(Msg::InviteInput("not-an-invite".into()));
    h.update(Msg::GoConsent);
    assert_eq!(h.app().screen, meow_edge_gui::types::Screen::Join);
    assert!(has(&h, "邀请码格式不对"));
    assert!(h.app().join_error.is_some());
}

#[test]
fn duplicate_actions_are_ignored_while_busy() {
    // Join cannot be submitted twice while the first request is in flight.
    let bridge = Arc::new(FakeBridge::default());
    let mut h = harness(Arc::clone(&bridge) as Arc<dyn Bridge>);
    h.update(Msg::InviteInput(INVITE.into()));
    h.update(Msg::GoConsent);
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
    h.update(Msg::InviteInput(INVITE.into()));
    h.update(Msg::GoConsent);
    h.update(Msg::AcceptAndJoin);
    assert!(h.run_effects() > 0);

    // The join itself succeeded: we are on Main with the config saved.
    assert_eq!(bridge.service_calls.load(Ordering::SeqCst), 1);
    assert!(h.app().config.is_some());
    assert!(has(&h, "运行状态"));
    assert!(has(&h, "后台服务没有启动成功"));
    assert!(h.app().service_error.is_some());
    assert!(has(&h, "启动服务"));

    // Retry succeeds and the banner disappears once status arrives.
    *bridge.ensure_service_error.lock().unwrap() = None;
    h.update(Msg::EnsureService);
    assert!(h.run_effects() > 0);
    assert_eq!(bridge.service_calls.load(Ordering::SeqCst), 2);
    assert!(h.app().service_error.is_none());
    assert!(!has(&h, "后台服务没有启动成功"));
    assert!(has(&h, "运行中 · 正在贡献"));
    assert!(has(&h, "18 分"));
}

#[test]
fn main_without_service_disables_switch_and_offers_start() {
    let bridge = Arc::new(FakeBridge::with_joined());
    *bridge.status.lock().unwrap() = None;
    let mut h = harness(Arc::clone(&bridge) as Arc<dyn Bridge>);
    assert!(has(&h, "后台服务未启动"));
    assert!(has(&h, "启动服务"));
    let switches = h.get_all(&by::role(Semantics::Switch { on: false }));
    assert_eq!(switches.len(), 1);
    assert!(switches[0].disabled);

    // Toggling while the service is down is ignored (no command queued).
    h.update(Msg::TogglePause);
    assert_eq!(h.pending_effects(), 0);
    assert!(bridge.commands.lock().unwrap().is_empty());

    h.update(Msg::EnsureService);
    assert!(h.run_effects() > 0);
    assert_eq!(bridge.service_calls.load(Ordering::SeqCst), 1);
    assert!(has(&h, "运行中 · 正在贡献"));
    assert!(!has(&h, "后台服务未启动"));
}

#[test]
fn layout_is_centred_pinned_to_bottom_and_equal_width() {
    let h = Harness::new(
        joined_model(false),
        Theme::from_accent(150.0, Mode::Light),
        (860, 620),
    );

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
    assert!((footer.y1 - 620.0).abs() < 0.6, "footer y1={}", footer.y1);
    let privacy = h.get(&by::label_contains("不访问你的局域网")).rect;
    assert!(privacy.y0 > 540.0, "privacy y0={}", privacy.y0);

    // The three stat cards share the content width equally.
    let first = h.get(&by::label("今日贡献")).rect.x0;
    let second = h.get(&by::label("累计积分")).rect.x0;
    let third = h.get(&by::label("明日可用")).rect.x0;
    let gap_a = second - first;
    let gap_b = third - second;
    assert!(gap_a > 200.0, "card step too small: {gap_a}");
    // Sub-pixel card widths round to whole pixels, so allow a 1px step drift.
    assert!(
        (gap_a - gap_b).abs() < 1.5,
        "steps differ: {gap_a} vs {gap_b}"
    );
    assert!(third < 640.0, "third card overflows content width: {third}");

    // At the minimum window size the content keeps a 24px gutter.
    let h = Harness::new(
        joined_model(false),
        Theme::from_accent(150.0, Mode::Light),
        (680, 480),
    );
    let details = h.get(&by::role(Semantics::Button).name("查看明细")).rect;
    assert!((details.x0 - 24.0).abs() < 0.6, "min x0={}", details.x0);
    let footer = h.get(&by::id("footer")).rect;
    assert!(
        (footer.y1 - 480.0).abs() < 0.6,
        "min footer y1={}",
        footer.y1
    );
    let third = h.get(&by::label("明日可用")).rect.x0;
    // (632 - 2*16) / 3 = 200px cards: third card starts at 456, label at 480.
    assert!((third - 480.0).abs() < 2.0, "min third label x0={third}");
}

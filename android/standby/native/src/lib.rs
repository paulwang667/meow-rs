//! Dedicated foreground host for the isolated Android emulator.
use iroh::{
    endpoint::{presets::Minimal, QuicTransportConfig, VarInt},
    Endpoint, EndpointAddr, RelayMode, SecretKey,
};
use jni::{
    objects::{JClass, JString},
    sys::{jboolean, jstring},
    JNIEnv,
};
use meow_iroh::{
    edge::{resident, AclPolicy},
    wire, EdgeConfigFile, EdgeControl,
};
use std::{
    fs,
    net::IpAddr,
    path::Path,
    sync::{Arc, Mutex},
    time::Duration,
};

const LAB: &str = "https://10.0.2.2:18445";
struct Fixture;
impl AclPolicy for Fixture {
    fn allow_target(&self, t: &wire::Target, p: u16) -> bool {
        matches!(t, wire::Target::Ipv4([10, 0, 2, 2])) && p == 18444
    }
    fn allow_ip(&self, ip: IpAddr, p: u16) -> bool {
        ip == IpAddr::from([10, 0, 2, 2]) && p == 18444
    }
}

fn identity(root: &Path) -> Option<String> {
    meow_iroh::ensure_edge_identity(&root.join("edge.key")).ok()
}

// The private test CA is provisioned with the test APK. There is no public service fallback.
fn bind(root: &Path, invite: &str, ca: &str) -> Option<()> {
    if root.join("edge.json").exists()
        || invite.len() != 40
        || !invite.starts_with("inv-")
        || !invite[4..].bytes().all(|b| b.is_ascii_hexdigit())
    {
        return None;
    }
    let id = identity(root)?;
    let body = serde_json::json!({
        "invite_code":invite,
        "endpoint_id":id,
        "owner_consent":"owned",
        "accepts_tos":true
    });
    let response = reqwest::blocking::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(7))
        .tls_certs_only([reqwest::Certificate::from_pem(ca.as_bytes()).ok()?])
        .build()
        .ok()?
        .post(format!("{LAB}/api/v1/billing/join"))
        .json(&body)
        .send()
        .ok()?
        .error_for_status()
        .ok()?;
    let data: serde_json::Value = response.json().ok()?;
    if data["edge_id"] != id || data["dispatch"] != false || data["credit"] != false {
        return None;
    }
    let field = |s: &str| {
        data[s]
            .as_str()
            .filter(|x| !x.is_empty())
            .map(str::to_owned)
    };
    let file = EdgeConfigFile {
        version: 1,
        gateway_id: field("gateway_id")?,
        key_path: root.join("edge.key"),
        relay_urls: vec![],
        controller_url: LAB.into(),
        edge_id: id,
        report_token: String::new(),
        wallet_token: String::new(),
        device_token: field("device_token")?,
        owner_id: field("owner_id")?,
        subject_id: field("subject_id")?,
        agreement_version: field("agreement_version")?,
        terms_version: field("terms_version")?,
        egress_probe_url: None,
        ca_cert_pem: Some(ca.to_owned()),
        tos_url: None,
        consent_text: None,
        max_streams: Some(8),
    };
    meow_iroh::parse_endpoint_id(&file.gateway_id).ok()?;
    if !file.device_token.starts_with("dev-") {
        return None;
    }
    fs::write(root.join("admission"), field("admission")?).ok()?;
    meow_iroh::save_edge_config_file(&root.join("edge.json"), &file).ok()
}

// Java reserves a generation synchronously before scheduling the worker. A stop
// arriving before the worker starts must prevent it from ever dialing.
static ACTIVE: Mutex<Option<Arc<EdgeControl>>> = Mutex::new(None);
fn prepare(root: &Path, ca: &str) -> Option<()> {
    let cfg = meow_iroh::load_edge_config_file(&root.join("edge.json")).ok()?;
    if cfg.controller_url != LAB
        || cfg.ca_cert_pem.as_deref() != Some(ca)
        || cfg.edge_id != identity(root)?
    {
        return None;
    }
    let mut slot = ACTIVE.lock().ok()?;
    if slot.is_some() {
        return None;
    }
    let state = EdgeControl::new(cfg.edge_id, cfg.owner_id, Some(root.to_owned())).ok()?;
    *slot = Some(state);
    Some(())
}
async fn serve(root: &Path, state: Arc<EdgeControl>) -> Option<()> {
    if APPLICATION.get().is_none() || state.is_stopped() {
        return None;
    }
    let cfg = meow_iroh::load_edge_config_file(&root.join("edge.json")).ok()?;
    let secret: [u8; 32] = fs::read(root.join("edge.key")).ok()?.try_into().ok()?;
    let key = SecretKey::from_bytes(&secret);
    let token = fs::read_to_string(root.join("admission")).ok()?;
    if cfg.controller_url != LAB || cfg.edge_id != key.public().to_string() || token.is_empty() {
        return None;
    }
    let peer = meow_iroh::parse_endpoint_id(&cfg.gateway_id).ok()?;
    // A vanished radio cannot deliver CONNECTION_CLOSE. Negotiate a short
    // idle limit with the gateway so it releases the old stream promptly.
    let transport = QuicTransportConfig::builder()
        .max_idle_timeout(Some(VarInt::from_u32(8000).into()))
        .keep_alive_interval(Duration::from_secs(2))
        .max_concurrent_bidi_streams(VarInt::from_u32(24))
        .receive_window(VarInt::from_u32(2 * 1024 * 1024))
        .build();
    let ep = Endpoint::builder(Minimal)
        .secret_key(key)
        .relay_mode(RelayMode::Disabled)
        .transport_config(transport)
        .clear_ip_transports()
        .bind_addr("0.0.0.0:0")
        .ok()?
        .alpns(vec![wire::ALPN.to_vec()])
        .bind()
        .await
        .ok()?;
    let addr = EndpointAddr::new(peer).with_ip_addr("10.0.2.2:18443".parse().ok()?);
    if !state.is_stopped() {
        let _ = resident::serve(&cfg, &ep, addr, &token, state, Arc::new(Fixture)).await;
    }
    let _ = tokio::time::timeout(Duration::from_millis(900), ep.close()).await;
    Some(())
}

// iroh and netdev access the Android context from native worker threads.
// A local JNI reference (or an Activity) would expire before those calls.
static APPLICATION: std::sync::OnceLock<jni::objects::GlobalRef> = std::sync::OnceLock::new();

#[no_mangle]
#[cfg(target_os = "android")]
pub extern "system" fn Java_org_mewedge_standby_Host_initialize(
    env: JNIEnv,
    _: JClass,
    app: jni::objects::JObject,
) -> jboolean {
    if app.is_null() {
        return 0;
    }
    let (Ok(vm), Ok(context)) = (env.get_java_vm(), env.new_global_ref(app)) else {
        return 0;
    };
    APPLICATION.get_or_init(|| {
        // SAFETY: the application global ref and VM live for the entire process.
        // OnceLock publishes them exactly once before creating any endpoints.
        unsafe {
            iroh::dns::install_android_jni_context(
                vm.get_java_vm_pointer().cast(),
                context.as_obj().as_raw().cast(),
            );
        }
        context
    });
    1
}

fn arg(env: &mut JNIEnv, value: &JString) -> Option<String> {
    Some(env.get_string(value).ok()?.into())
}
#[no_mangle]
pub extern "system" fn Java_org_mewedge_standby_Host_identity(
    mut env: JNIEnv,
    _: JClass,
    path: JString,
) -> jstring {
    arg(&mut env, &path)
        .and_then(|p| identity(Path::new(&p)))
        .and_then(|s| env.new_string(s).ok())
        .map_or(std::ptr::null_mut(), JString::into_raw)
}
#[no_mangle]
pub extern "system" fn Java_org_mewedge_standby_Host_authorize(
    mut env: JNIEnv,
    _: JClass,
    path: JString,
    invite: JString,
    cert: JString,
) -> jboolean {
    let mut run = || -> Option<()> {
        let p = arg(&mut env, &path)?;
        let ca = arg(&mut env, &cert)?;
        let code = arg(&mut env, &invite)?;
        if code.is_empty() {
            prepare(Path::new(&p), &ca)
        } else {
            bind(Path::new(&p), &code, &ca)
        }
    };
    run().is_some().into()
}
#[no_mangle]
pub extern "system" fn Java_org_mewedge_standby_Host_stop(_: JNIEnv, _: JClass) {
    if let Ok(slot) = ACTIVE.lock() {
        if let Some(s) = slot.as_ref() {
            s.stop();
        }
    }
}
#[no_mangle]
pub extern "system" fn Java_org_mewedge_standby_Host_run(
    mut env: JNIEnv,
    _: JClass,
    path: JString,
) {
    let state = ACTIVE.lock().ok().and_then(|s| s.clone());
    if let Some(state) = state {
        if let (Some(p), Ok(rt)) = (
            arg(&mut env, &path),
            tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .build(),
        ) {
            rt.block_on(serve(Path::new(&p), Arc::clone(&state)));
        }
        state.stop();
        if let Ok(mut slot) = ACTIVE.lock() {
            *slot = None;
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn only_the_emulator_fixture_is_reachable() {
        use meow_iroh::{edge::AclPolicy, wire::Target};
        let acl = super::Fixture;
        assert!(acl.allow_target(&Target::Ipv4([10, 0, 2, 2]), 18444));
        assert!(!acl.allow_target(&Target::Domain("localhost".into()), 18444));
        assert!(!acl.allow_ip("10.0.2.3".parse().unwrap(), 18444));
        assert!(!acl.allow_ip("10.0.2.2".parse().unwrap(), 443));
    }
}

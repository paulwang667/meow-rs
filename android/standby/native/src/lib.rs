//! Signed device binding and the separate, fixed-destination test transports.
use iroh::{
    endpoint::{presets::Minimal, QuicTransportConfig, VarInt},
    Endpoint, EndpointAddr, RelayMode, SecretKey,
};
use jni::{
    objects::{JByteArray, JClass, JString},
    sys::{jboolean, jstring},
    JNIEnv,
};
use meow_iroh::{
    edge::{resident, AclPolicy},
    wire, EdgeConfigFile, EdgeControl,
};
use std::{
    net::{IpAddr, Ipv4Addr},
    path::Path,
    sync::{Arc, Mutex},
    time::Duration,
};

const LAB: &str = "https://10.0.2.2:18445";
const PHYSICAL: &str = "https://127.0.0.1:19467";
enum Fixture {
    Emulator,
    Physical(Ipv4Addr),
}
impl Fixture {
    // The signed APK supplies the Wi-Fi gateway address, never a user or a server.
    fn new(origin: &str, wifi: &str) -> Option<Self> {
        match origin {
            LAB if wifi.is_empty() => Some(Self::Emulator),
            PHYSICAL => {
                let ip: Ipv4Addr = wifi.parse().ok()?;
                ip.is_private().then_some(Self::Physical(ip))
            }
            _ => None,
        }
    }
    fn gateway(&self) -> Ipv4Addr {
        match self {
            Self::Emulator => Ipv4Addr::new(10, 0, 2, 2),
            Self::Physical(ip) => *ip,
        }
    }
}
impl AclPolicy for Fixture {
    fn allow_target(&self, t: &wire::Target, p: u16) -> bool {
        matches!(t, wire::Target::Ipv4(ip) if self.allow_ip(IpAddr::from(*ip), p))
    }
    fn allow_ip(&self, ip: IpAddr, p: u16) -> bool {
        match self {
            Self::Emulator => ip == IpAddr::from([10, 0, 2, 2]) && p == 18444,
            Self::Physical(_) => ip == IpAddr::V4(Ipv4Addr::LOCALHOST) && p == 19466,
        }
    }
}

fn seed(env: &JNIEnv<'_>, bytes: &JByteArray<'_>) -> Option<zeroize::Zeroizing<[u8; 32]>> {
    let raw = zeroize::Zeroizing::new(env.convert_byte_array(bytes).ok()?);
    Some(zeroize::Zeroizing::new(raw.as_slice().try_into().ok()?))
}

fn client(origin: &str, ca: &str) -> Option<reqwest::blocking::Client> {
    let url = reqwest::Url::parse(origin).ok()?;
    if url.scheme() != "https"
        || url.host().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.path() != "/"
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return None;
    }
    reqwest::blocking::Client::builder()
        .no_proxy()
        .https_only(true)
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(7))
        .tls_certs_only(meow_iroh::control::mobile_roots(ca).ok()?)
        .build()
        .ok()
}

fn exchange(secret: &[u8; 32], origin: &str, ca: &str, params: &str, lab: bool) -> Option<String> {
    use meow_common::android_binding::{Binding, Command};
    use serde_json::{json, Value};
    let input: Value = serde_json::from_str(params).ok()?;
    let action = input["action"].as_str()?;
    let credential = input["device_token"].as_str()?;
    let id = SecretKey::from_bytes(secret).public().to_string();
    if lab && !matches!(origin, LAB | PHYSICAL) {
        return None;
    }
    let http = client(origin, ca)?;
    let request = match action {
        "bind" => {
            let proof = Binding::signed(
                secret,
                input["invite"].as_str()?,
                input["agreement_version"].as_str()?,
                input["terms_version"].as_str()?,
            )
            .with_credential(secret, credential);
            http.post(format!("{origin}/api/v1/account/android-bind"))
                .json(&proof)
        }
        "recover" | "unregister" => http
            .post(format!("{origin}/api/v1/account/android-device"))
            .bearer_auth(credential)
            .json(&Command::signed(secret, credential, action)),
        _ => return None,
    };
    let response = request.send().ok()?;
    if response.status().is_client_error() {
        return Some(json!({"error":response.status().as_u16()}).to_string());
    }
    if !response.status().is_success() {
        return None;
    }
    let admission = if lab && action != "unregister" {
        Some(
            response
                .headers()
                .get("x-meow-lab-admission")?
                .to_str()
                .ok()?
                .to_owned(),
        )
    } else {
        None
    };
    let data: Value = response.json().ok()?;
    if data["edge_id"] != id
        || data["dispatch"] != false
        || data["credit"] != false
        || [
            "wallet_token",
            "report_token",
            "account_id",
            "admission",
            "bootstrap",
        ]
        .iter()
        .any(|k| data.get(k).is_some())
    {
        return None;
    }
    if action == "unregister" {
        return (data["unregistered"] == true).then(|| json!({"unregistered":true}).to_string());
    }
    if data["agreement_version"] != input["agreement_version"]
        || (action == "bind"
            && (data["terms_version"] != input["terms_version"]
                || data["device_token"] != credential))
        || (action == "recover" && data.get("device_token").is_some())
    {
        return None;
    }
    let gateway = data["gateway_id"].as_str()?;
    meow_iroh::parse_endpoint_id(gateway).ok()?;
    if admission
        .as_ref()
        .is_some_and(|s| s.len() != 64 || !s.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        return None;
    }
    Some(json!({"edge_id":id,"gateway_id":gateway,"owner_id":data["owner_id"].as_str()?,"subject_id":data["subject_id"].as_str()?,"admission":admission}).to_string())
}

// The only on-disk state Rust needs is counters and health. The Android
// Keystore envelope is opened by the caller for this session only.
struct Run {
    fixture: Fixture,
    cfg: EdgeConfigFile,
    key: SecretKey,
    token: String,
}
struct Active {
    state: Arc<EdgeControl>,
    run: Option<Run>,
}
static ACTIVE: Mutex<Option<Active>> = Mutex::new(None);

fn prepare(root: &Path, ca: &str, secret: &[u8; 32], profile: &str) -> Option<()> {
    let data: serde_json::Value = serde_json::from_str(profile).ok()?;
    let key = SecretKey::from_bytes(secret);
    let origin = data["origin"].as_str()?;
    let fixture = Fixture::new(origin, data["wifi_gateway"].as_str().unwrap_or(""))?;
    if data["state"] != "bound" || data["edge_id"] != key.public().to_string() {
        return None;
    }
    let token = data["admission"].as_str()?.to_owned();
    if token.len() != 64 || !token.bytes().all(|b| b.is_ascii_hexdigit()) {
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
        key_path: Default::default(),
        relay_urls: vec![],
        controller_url: origin.into(),
        edge_id: key.public().to_string(),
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
    if !file
        .device_token
        .starts_with(meow_common::android_binding::HEARTBEAT_PREFIX)
    {
        return None;
    }

    let mut slot = ACTIVE.lock().ok()?;
    if slot.is_some() {
        return None;
    }
    let state = EdgeControl::new(
        file.edge_id.clone(),
        file.owner_id.clone(),
        Some(root.to_owned()),
    )
    .ok()?;
    *slot = Some(Active {
        state,
        run: Some(Run {
            fixture,
            cfg: file,
            key,
            token,
        }),
    });
    Some(())
}
async fn serve(run: Run, state: Arc<EdgeControl>) -> Option<()> {
    if APPLICATION.get().is_none() || state.is_stopped() {
        return None;
    }
    let Run {
        cfg,
        key,
        token,
        fixture,
    } = run;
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
    let addr = EndpointAddr::new(peer).with_ip_addr((fixture.gateway(), 18443).into());
    if !state.is_stopped() {
        let _ = resident::serve(&cfg, &ep, addr, &token, state, Arc::new(fixture)).await;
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
    env: JNIEnv,
    _: JClass,
    bytes: JByteArray,
) -> jstring {
    seed(&env, &bytes)
        .map(|key| SecretKey::from_bytes(&key).public().to_string())
        .and_then(|s| env.new_string(s).ok())
        .map_or(std::ptr::null_mut(), JString::into_raw)
}
#[no_mangle]
pub extern "system" fn Java_org_mewedge_standby_Host_terms(
    mut env: JNIEnv,
    _: JClass,
    origin: JString,
    cert: JString,
) -> jstring {
    let mut get = || -> Option<String> {
        let base = arg(&mut env, &origin)?;
        let data: serde_json::Value = client(&base, &arg(&mut env, &cert)?)?
            .get(format!("{base}/api/v1/billing/join/terms"))
            .send()
            .ok()?
            .error_for_status()
            .ok()?
            .json()
            .ok()?;
        for field in ["terms_version", "agreement_version"] {
            let version = data[field].as_str()?;
            if version.is_empty() || version.len() > 128 || version.chars().any(char::is_control) {
                return None;
            }
        }
        Some(data.to_string())
    };
    get()
        .and_then(|s| env.new_string(s).ok())
        .map_or(std::ptr::null_mut(), JString::into_raw)
}

#[no_mangle]
pub extern "system" fn Java_org_mewedge_standby_Host_exchange(
    mut env: JNIEnv,
    _: JClass,
    bytes: JByteArray,
    origin: JString,
    ca: JString,
    params: JString,
    lab: jboolean,
) -> jstring {
    let mut work = || {
        exchange(
            &*seed(&env, &bytes)?,
            &arg(&mut env, &origin)?,
            &arg(&mut env, &ca)?,
            &arg(&mut env, &params)?,
            lab == 1,
        )
    };
    work()
        .and_then(|s| env.new_string(s).ok())
        .map_or(std::ptr::null_mut(), JString::into_raw)
}
#[no_mangle]
pub extern "system" fn Java_org_mewedge_standby_Host_prepare(
    mut env: JNIEnv,
    _: JClass,
    path: JString,
    cert: JString,
    bytes: JByteArray,
    profile: JString,
) -> jboolean {
    let mut work = || {
        prepare(
            Path::new(&arg(&mut env, &path)?),
            &arg(&mut env, &cert)?,
            &*seed(&env, &bytes)?,
            &arg(&mut env, &profile)?,
        )
    };
    work().is_some().into()
}
#[no_mangle]
pub extern "system" fn Java_org_mewedge_standby_Host_status(
    _: JNIEnv,
    _: JClass,
) -> jni::sys::jint {
    ACTIVE
        .lock()
        .ok()
        .and_then(|slot| {
            let state = &slot.as_ref()?.state;
            if state.is_stopped() || !state.is_connected() {
                None
            } else {
                Some(if state.is_paused() { 1 } else { 2 })
            }
        })
        .unwrap_or(0)
}
#[no_mangle]
pub extern "system" fn Java_org_mewedge_standby_Host_stop(_: JNIEnv, _: JClass) {
    if let Ok(slot) = ACTIVE.lock() {
        if let Some(s) = slot.as_ref() {
            s.state.stop();
        }
    }
}
#[no_mangle]
pub extern "system" fn Java_org_mewedge_standby_Host_run(_: JNIEnv, _: JClass) {
    let reserved = ACTIVE.lock().ok().and_then(|mut slot| {
        let a = slot.as_mut()?;
        Some((Arc::clone(&a.state), a.run.take()?))
    });
    if let Some((state, run)) = reserved {
        if let Ok(rt) = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
        {
            rt.block_on(serve(run, Arc::clone(&state)));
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
        let acl = super::Fixture::Emulator;
        assert!(acl.allow_target(&Target::Ipv4([10, 0, 2, 2]), 18444));
        assert!(!acl.allow_target(&Target::Domain("localhost".into()), 18444));
        assert!(!acl.allow_ip("10.0.2.3".parse().unwrap(), 18444));
        assert!(!acl.allow_ip("10.0.2.2".parse().unwrap(), 443));
    }

    #[test]
    fn physical_is_confined_to_the_dedicated_loopback_origin() {
        use super::{Fixture, PHYSICAL};
        use meow_iroh::{edge::AclPolicy, wire::Target};
        for bad in [
            "",
            "0.0.0.0",
            "127.0.0.1",
            "8.8.8.8",
            "test",
            "10.0.0.1:8080",
        ] {
            assert!(Fixture::new(PHYSICAL, bad).is_none());
        }
        assert!(Fixture::new(super::LAB, "192.168.1.2").is_none());
        assert!(Fixture::new("https://example.org", "192.168.1.2").is_none());
        let acl = Fixture::new(PHYSICAL, "192.168.1.2").unwrap();
        assert!(acl.allow_target(&Target::Ipv4([127, 0, 0, 1]), 19466));
        assert!(acl.allow_ip("127.0.0.1".parse().unwrap(), 19466));
        assert!(!acl.allow_ip("127.0.0.1".parse().unwrap(), 19467));
        assert!(!acl.allow_ip("192.168.1.2".parse().unwrap(), 19466));
        assert!(!acl.allow_target(&Target::Domain("localhost".into()), 19466));
        assert!(!acl.allow_target(&Target::Ipv4([10, 0, 2, 2]), 18444));
    }
}

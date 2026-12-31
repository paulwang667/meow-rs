//! Own the lifetime of one foreground-only panel in the Android process.
use jni::{
    objects::{GlobalRef, JClass, JObject, JString},
    sys::jstring,
    JNIEnv,
};
use meow_collab::panel::Panel;
use std::sync::Mutex;
use tokio::runtime::Runtime;

static LIVE: Mutex<Option<(Panel, Runtime)>> = Mutex::new(None);

#[no_mangle]
pub extern "system" fn Java_org_mewedge_collab_trial_Main_start(
    mut env: JNIEnv,
    _: JClass,
    application: JObject,
    ip: JString,
    cache: JString,
) -> jstring {
    let run = || -> Option<jstring> {
        let ip: String = env.get_string(&ip).ok()?.into();
        let cache: String = env.get_string(&cache).ok()?.into();
        let mut state = LIVE.lock().ok()?;
        if state.is_some() {
            return None;
        }
        static APPLICATION: std::sync::OnceLock<GlobalRef> = std::sync::OnceLock::new();
        let vm = env.get_java_vm().ok()?;
        let context = env.new_global_ref(application).ok()?;
        APPLICATION.get_or_init(|| {
            // SAFETY: The VM and application GlobalRef remain alive for the
            // process. Initialize once before any iroh network monitor starts.
            unsafe {
                ndk_context::initialize_android_context(
                    vm.get_java_vm_pointer().cast(),
                    context.as_obj().as_raw().cast(),
                );
            }
            context
        });
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .ok()?;
        let (url, panel) = runtime
            .block_on(meow_collab::panel::persistent(
                format!("{ip}:0").parse().ok()?,
                std::path::Path::new(&cache),
            ))
            .ok()?;
        let output = env.new_string(url).ok()?.into_raw();
        *state = Some((panel, runtime));
        Some(output)
    };
    run().unwrap_or(std::ptr::null_mut())
}

#[no_mangle]
pub extern "system" fn Java_org_mewedge_collab_trial_Main_stop(_: JNIEnv, _: JClass) {
    if let Ok(mut state) = LIVE.lock() {
        state.take();
    }
}

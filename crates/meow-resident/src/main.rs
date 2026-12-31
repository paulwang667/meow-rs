//! Standby monitor. Pinned forwarding is an explicit build and enrollment option.
#[cfg(feature = "forward")]
mod forward;
use reqwest::{blocking::Client, Url};
use serde::Deserialize;
use std::{fs, path::Path, time::Duration};

#[derive(Clone, Deserialize)]
struct Enrollment {
    version: u32,
    controller_url: String,
    device_token: String,
    edge_id: String,
    agreement_version: String,
    terms_version: String,
    ca_cert_pem: Option<String>,
}

fn private_file(path: &Path) -> Option<Vec<u8>> {
    let meta = fs::symlink_metadata(path).ok()?;
    if !meta.is_file() || meta.len() > 65536 {
        return None;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if meta.permissions().mode() & 0o077 != 0 {
            return None;
        }
    }
    fs::read(path).ok()
}

fn enrollment(path: &Path) -> Option<Enrollment> {
    let cfg: Enrollment = serde_json::from_slice(&private_file(path)?).ok()?;
    let url = Url::parse(&cfg.controller_url).ok()?;
    (cfg.version == 1
        && cfg.edge_id.len() == 64
        && cfg.edge_id.bytes().all(|b| b.is_ascii_hexdigit())
        && cfg.device_token.starts_with("dev-")
        && cfg.device_token.len() > 4
        && !cfg.terms_version.trim().is_empty()
        && !cfg.agreement_version.trim().is_empty()
        && url.scheme() == "https"
        && url.host().is_some()
        && url.username().is_empty()
        && url.password().is_none()
        && url.query().is_none()
        && url.fragment().is_none())
    .then_some(cfg)
}

fn health(mem: &str, load: &str, cpus: usize, temp: Option<i64>) -> &'static str {
    let available = mem.lines().find_map(|line| {
        line.strip_prefix("MemAvailable:")?
            .split_whitespace()
            .next()?
            .parse::<u64>()
            .ok()
    });
    let pressure = load
        .split_whitespace()
        .next()
        .and_then(|s| s.parse::<f64>().ok());
    match (available, pressure) {
        (Some(m), _) if m < 65536 => "low_memory",
        _ if temp.is_some_and(|v| v >= 80000) => "hot",
        (_, Some(l)) if l >= cpus as f64 => "busy",
        (Some(_), Some(l)) if l.is_finite() && l >= 0.0 => "ok",
        _ => "unknown",
    }
}

fn sample() -> &'static str {
    let read = |path| fs::read_to_string(path).unwrap_or_default();
    // /proc/meminfo can show host capacity even with a tiny service budget.
    let value = |path| read(path).trim().parse::<u64>().ok();
    for (limit, usage) in [
        ("/sys/fs/cgroup/memory.max", "/sys/fs/cgroup/memory.current"),
        (
            "/sys/fs/cgroup/memory/memory.limit_in_bytes",
            "/sys/fs/cgroup/memory/memory.usage_in_bytes",
        ),
    ] {
        if let Some(max) = value(limit) {
            let Some(used) = value(usage) else {
                return "unknown";
            };
            if max.saturating_sub(used) < 64 * 1024 * 1024 {
                return "low_memory";
            }
        }
    }
    health(
        &read("/proc/meminfo"),
        &read("/proc/loadavg"),
        std::thread::available_parallelism().map_or(1, usize::from),
        read("/sys/class/thermal/thermal_zone0/temp")
            .trim()
            .parse()
            .ok(),
    )
}

#[derive(Clone, Deserialize)]
struct Ack {
    edge_id: String,
    dispatch: bool,
    credit: bool,
}

fn report(cfg: &Enrollment) -> Option<()> {
    let mut client = Client::builder()
        .https_only(true)
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(5));
    if let Some(pem) = &cfg.ca_cert_pem {
        client = client.add_root_certificate(reqwest::Certificate::from_pem(pem.as_bytes()).ok()?);
    }
    let url = format!(
        "{}/api/v1/account/resident-heartbeat",
        cfg.controller_url.trim_end_matches('/')
    );
    let ack: Ack = client
        .build()
        .ok()?
        .post(url)
        .bearer_auth(&cfg.device_token)
        .json(&serde_json::json!({"arch":std::env::consts::ARCH,"version":1,"health":sample()}))
        .send()
        .ok()?
        .error_for_status()
        .ok()?
        .json()
        .ok()?;
    (ack.edge_id == cfg.edge_id && !ack.dispatch && !ack.credit).then_some(())
}

fn execute() -> Result<(), &'static str> {
    let args = std::env::args().skip(1).collect::<Vec<_>>();
    let [action, path] = args.as_slice() else {
        return Err("usage: meow-resident check|once|run EDGE_CONFIG");
    };
    loop {
        let cfg = enrollment(Path::new(path)).ok_or("missing, insecure or invalid enrollment")?;
        match action.as_str() {
            "check" => {
                println!(
                    "standby arch={} health={} dispatch=false credit=false",
                    std::env::consts::ARCH,
                    sample()
                );
                return Ok(());
            }
            "once" => return report(&cfg).ok_or("standby heartbeat denied or unavailable"),
            #[cfg(feature = "forward")]
            "check-forward" => {
                return forward::preflight(Path::new(path))
                    .map(|_| println!("authorized target only, streams=8 window_mib=2"))
            }
            #[cfg(feature = "forward")]
            "run" if Path::new(path).with_file_name("forward.enabled").is_file() => {
                return forward::run(Path::new(path), &cfg)
            }
            "run" => {
                let ok = report(&cfg).is_some();
                std::thread::sleep(Duration::from_secs(if ok { 10 } else { 30 }));
            }
            _ => return Err("unsupported mode"),
        }
    }
}

fn main() -> std::process::ExitCode {
    match execute() {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("{msg}");
            std::process::ExitCode::FAILURE
        }
    }
}

#[test]
fn resource_states_are_not_forwarding_permissions() {
    let good = "MemAvailable: 65536 kB";
    assert_eq!(health(good, "0.3", 1, None), "ok");
    assert_eq!(health(good, "2.0", 2, None), "busy");
    assert_eq!(health(good, "0", 1, Some(80000)), "hot");
    assert_eq!(health("MemAvailable: 65535 kB", "0", 1, None), "low_memory");
    assert_eq!(health("", "0", 1, None), "unknown");
}

use super::{private_file, report, sample, Enrollment};
use meow_iroh::{
    edge::resident::{self, Approval},
    EdgeConfigFile, EdgeControl,
};
use std::{fs, path::Path, sync::Arc, time::Duration};

pub(super) fn preflight(path: &Path) -> Result<(EdgeConfigFile, Approval), &'static str> {
    if !path.with_file_name("forward.enabled").is_file()
        || !path.with_file_name("enabled").is_file()
    {
        return Err("forwarding disabled");
    }
    let file: EdgeConfigFile =
        serde_json::from_slice(&private_file(path).ok_or("missing enrollment")?)
            .map_err(|_| "invalid enrollment")?;
    let grant: Approval = serde_json::from_slice(
        &private_file(&path.with_file_name("forward.json")).ok_or("missing private grant")?,
    )
    .map_err(|_| "invalid grant")?;
    if file.version != 1
        || !grant.valid(&file)
        || file.key_path != path.with_file_name("edge.key")
        || private_file(&file.key_path).is_none_or(|bytes| bytes.len() != 32)
        || meow_iroh::endpoint_id_from_key(&file.key_path)
            .ok()
            .is_none_or(|id| id.to_string() != file.edge_id)
    {
        return Err("enrollment, grant or identity mismatch");
    }
    Ok((file, grant))
}

#[derive(Default)]
struct Protection {
    busy: u8,
    clear: u8,
    held: bool,
}
impl Protection {
    fn update(&mut self, health: &str) -> (bool, bool) {
        self.busy = if health == "busy" {
            self.busy.saturating_add(1)
        } else {
            0
        };
        self.clear = if health == "ok" {
            self.clear.saturating_add(1)
        } else {
            0
        };
        if !matches!(health, "ok" | "busy") || self.busy >= 3 {
            self.held = true;
        }
        if self.clear >= 10 {
            self.held = false;
        }
        (self.busy > 0, self.held)
    }
}

pub(super) fn run(path: &Path, cfg: &Enrollment) -> Result<(), &'static str> {
    let (file, grant) = preflight(path)?;
    let (runtime, storage) = if Path::new("/etc/openwrt_release").exists() {
        let durable = Path::new("/mnt/meow-resident");
        if !durable.join("quota-storage").is_file() {
            return Err("persistent quota volume required");
        }
        (Path::new("/var/run/meow-resident"), durable)
    } else {
        (
            Path::new("/run/meow-resident"),
            Path::new("/var/lib/meow-resident"),
        )
    };
    let lock =
        fs::File::create(runtime.join("forward.lock")).map_err(|_| "missing runtime directory")?;
    lock.try_lock().map_err(|_| "resident already running")?;
    let state = EdgeControl::with_usage_dir(&file.edge_id, &file.owner_id, runtime, storage)
        .map_err(|_| "control storage unavailable")?;
    state.resource_pressure(false, true);
    let _guard = meow_iroh::control::EdgeControlGuard::new(Arc::clone(&state));
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .map_err(|_| "worker unavailable")?;
    let secret_files = [
        path.to_path_buf(),
        file.key_path.clone(),
        path.with_file_name("forward.json"),
    ];
    let initial = secret_files.each_ref().map(|p| private_file(p));
    if initial.iter().any(Option::is_none) {
        return Err("enrollment changed");
    }
    let response=rt.block_on(async {
        let protect = async {
            let mut gate=Protection::default();
            let mut tick=tokio::time::interval(Duration::from_secs(1));
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                tick.tick().await;
                if !path.with_file_name("enabled").is_file() || !path.with_file_name("forward.enabled").is_file()
                    || secret_files.each_ref().map(|p|private_file(p)) != initial {
                    state.stop();
                    return Ok(());
                }
                let health=if runtime.join("network-unsafe").exists(){"unknown"}else{sample()};
                let (slow,stop)=gate.update(health);
                state.resource_pressure(slow,stop);
                if let Some(cmd)=state.take_command(){state.apply(cmd);}
                state.write_status(true);
            }
        };
        let monitor=async {
            loop {
                let cfg=cfg.clone();
                let _=tokio::task::spawn_blocking(move||report(&cfg)).await;
                tokio::time::sleep(Duration::from_secs(10)).await;
            }
        };
        tokio::select!{
            biased;
            r=protect=>r,
            r=resident::run(&file,&grant,Arc::clone(&state))=>r.map_err(|_|"forward session rejected"),
            _=monitor=>Err("health monitor stopped"),
            _=tokio::signal::ctrl_c()=>Ok(()),
        }
    });
    state.stop();
    response
}

#[test]
fn pressure_throttles_then_holds_and_recovers_conservatively() {
    let mut g = Protection::default();
    assert_eq!(g.update("busy"), (true, false));
    assert_eq!(g.update("busy"), (true, false));
    assert_eq!(g.update("busy"), (true, true));
    for _ in 0..9 {
        assert!(g.update("ok").1);
    }
    assert!(!g.update("ok").1);
    for condition in ["hot", "low_memory", "unknown"] {
        assert!(Protection::default().update(condition).1);
    }
}

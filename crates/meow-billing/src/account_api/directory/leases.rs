//! Only live, already claimed leases may survive a short service restart.
//! A runtime directory on tmpfs is removed at stop/boot. No bearer secrets.
use super::*;
use crate::AccountState;
use std::{
    fs,
    io::{self, Write},
    os::unix::fs::OpenOptionsExt,
    path::Path,
};

#[derive(serde::Serialize, serde::Deserialize)]
struct Lease {
    account: String,
    access_hash: String,
    expires_ms: u64,
    device: Device,
}

pub(super) fn save(path: &Path, registry: &Registry) -> io::Result<()> {
    let rows = registry.lock();
    let now = Instant::now();
    let ts = now_ms();
    let live: HashMap<_, _> = rows
        .iter()
        .filter_map(|(key, row)| {
            let device = row.device.clone()?;
            let remaining = row.expires.checked_duration_since(now)?;
            Some((
                key,
                Lease {
                    account: row.account.clone(),
                    access_hash: row.access_hash.clone(),
                    expires_ms: ts + remaining.as_millis() as u64,
                    device,
                },
            ))
        })
        .collect();
    if live.is_empty() {
        if path.try_exists()? {
            fs::remove_file(path)?;
        }
        return Ok(());
    }
    let temp = path.with_extension("tmp");
    let mut f = fs::OpenOptions::new()
        .create(true)
        .mode(0o600)
        .write(true)
        .truncate(true)
        .open(&temp)?;
    f.write_all(&serde_json::to_vec(&live)?)?;
    fs::rename(temp, path)
}
pub(super) fn restore(path: &Path, auth: &AccountState) -> io::Result<Registry> {
    let registry = Registry::default();
    if !path.try_exists()? {
        return Ok(registry);
    }
    let now = Instant::now();
    let ts = now_ms();
    let leases: HashMap<String, Lease> = serde_json::from_slice(&fs::read(path)?)?;
    for (key, lease) in leases {
        let remaining = lease.expires_ms.saturating_sub(ts);
        if !(1..=20_000).contains(&remaining)
            || !valid_code(&lease.device.code)
            || !account_accepts_effective_terms(auth, &lease.account, ts)
            || !auth
                .resolve_access(&lease.access_hash, ts)
                .is_some_and(|s| {
                    s.account_id == lease.account && s.session_kind == SessionKind::Pairing
                })
        {
            continue;
        }
        registry.lock().insert(
            key,
            Entry {
                account: lease.account,
                access_hash: lease.access_hash,
                device: Some(lease.device),
                expires: now + Duration::from_millis(remaining),
            },
        );
    }
    Ok(registry)
}

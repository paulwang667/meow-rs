//! Per-installation identity and atomic records in an application-private directory.
use anyhow::{ensure, Result};
use iroh::SecretKey;
use serde_json::Value;
use std::{collections::VecDeque, fs, io::Write, path::Path};

pub fn profile(path: &Path) -> Result<(SecretKey, fs::File)> {
    fs::create_dir_all(path)?;
    ensure!(fs::symlink_metadata(path)?.is_dir(), "invalid profile");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        ensure!(
            fs::metadata(path)?.permissions().mode() & 0o077 == 0
                || fs::read_dir(path)?.next().is_none(),
            "profile must be private"
        );
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    }
    let lock = fs::File::options()
        .create(true)
        .truncate(false)
        .write(true)
        .open(path.join(".lock"))?;
    lock.try_lock()?;
    let key = path.join("identity");
    if !key.try_exists()? {
        crate::receiver::save(&key, &SecretKey::generate().to_bytes())?;
    }
    ensure!(fs::symlink_metadata(&key)?.is_file(), "invalid identity");
    Ok((
        SecretKey::from_bytes(&meow_iroh::edge::load_or_create_secret(&key)?),
        lock,
    ))
}
pub fn persist(path: &Path, value: &impl serde::Serialize) -> Result<()> {
    let dir = path.parent().unwrap();
    let mut f = tempfile::NamedTempFile::new_in(dir)?;
    f.write_all(&serde_json::to_vec(value)?)?;
    f.as_file().sync_all()?;
    f.persist(path)?;
    #[cfg(unix)]
    fs::File::open(dir)?.sync_all()?;
    Ok(())
}
pub fn history(path: &Path) -> Result<VecDeque<Value>> {
    if !path.try_exists()? {
        return Ok(VecDeque::new());
    }
    ensure!(fs::metadata(path)?.len() < 65536, "unexpected history size");
    let mut rows: VecDeque<Value> = serde_json::from_slice(&fs::read(path)?)?;
    ensure!(rows.len() <= 64, "too many tasks");
    for item in &mut rows {
        item["archived"] = Value::Bool(true);
        if matches!(
            item["state"].as_str(),
            Some("queued" | "running" | "cancelling")
        ) {
            item["state"] = Value::String("unknown".to_owned());
        }
    }
    Ok(rows)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn profile_is_exclusive_and_recovers_history() {
        let root = tempfile::tempdir().unwrap();
        let (key, lock) = profile(root.path()).unwrap();
        assert!(profile(root.path()).is_err());
        drop(lock);
        assert_eq!(key.public(), profile(root.path()).unwrap().0.public());
        let path = root.path().join("history");
        persist(
            &path,
            &serde_json::json!([{"state":"running"},{"state":"completed"}]),
        )
        .unwrap();
        let rows = history(&path).unwrap();
        assert_eq!(rows[0]["state"], "unknown");
        assert_eq!(rows[1]["state"], "completed");
    }
}

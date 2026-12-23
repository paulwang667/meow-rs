//! Local UI preferences (`~/.meow/gui-prefs.json`, 0600).

use std::fs::{self, OpenOptions};
use std::io::Write as _;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct UiPrefs {
    pub dark_mode: bool,
}

/// Preference file next to `edge.json` in the local control directory.
pub fn prefs_path() -> PathBuf {
    meow_iroh::default_control_dir().join("gui-prefs.json")
}

/// Read saved preferences; `None` when the file is absent or unreadable
/// (preferences are optional and never block startup).
pub fn load() -> Option<UiPrefs> {
    load_from(&prefs_path())
}

/// Persist preferences, creating the control directory if needed.
pub fn save(prefs: &UiPrefs) {
    let _ = save_to(&prefs_path(), prefs);
}

fn load_from(path: &Path) -> Option<UiPrefs> {
    let bytes = fs::read(path).ok()?;
    serde_json::from_slice(&bytes).ok()
}

fn save_to(path: &Path, prefs: &UiPrefs) -> std::io::Result<()> {
    if let Some(dir) = path.parent() {
        fs::create_dir_all(dir)?;
    }
    let tmp = path.with_extension("json.tmp");
    let bytes = serde_json::to_vec(prefs).map_err(std::io::Error::other)?;
    let mut options = OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    let mut file = options.open(&tmp)?;
    file.write_all(&bytes)?;
    file.sync_all()?;
    fs::rename(&tmp, path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_and_ignores_corrupt_files() {
        let dir = std::env::temp_dir().join(format!("meow-gui-prefs-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let path = dir.join("gui-prefs.json");
        assert_eq!(load_from(&path), None);
        save_to(&path, &UiPrefs { dark_mode: true }).unwrap();
        assert_eq!(load_from(&path), Some(UiPrefs { dark_mode: true }));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        fs::write(&path, b"not json").unwrap();
        assert_eq!(load_from(&path), None);
        let _ = fs::remove_dir_all(&dir);
    }
}

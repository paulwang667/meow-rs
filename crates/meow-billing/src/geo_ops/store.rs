use super::*;
use hmac::{Hmac, Mac};
use std::{
    fs::{self, File},
    io::Write,
    path::Path,
};

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Event {
    pub seq: u64,
    pub at: u64,
    pub account: String,
    pub actor: String,
    pub command: Decision,
    pub status: String,
    pub consent: Option<u64>,
    pub approval: Option<u64>,
    pub frozen: Option<u64>,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Decision {
    pub op: Op,
    pub revision: u64,
    pub digest: String,
    pub binding: String,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Journal {
    events: Vec<Event>,
    mac: String,
}

pub(super) struct Store {
    _guard: File,
    root: std::path::PathBuf,
    key: [u8; 32],
    failed: std::sync::atomic::AtomicBool,
    pub events: parking_lot::Mutex<Vec<Event>>,
}
fn sign(key: &[u8; 32], domain: &str, bytes: &[u8]) -> Hmac<Sha256> {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("fixed key");
    mac.update(b"meow-geo-review-v1\0");
    mac.update(domain.as_bytes());
    mac.update(b"\0");
    mac.update(bytes);
    mac
}
impl Store {
    pub fn tag(&self, domain: &str, value: &str) -> String {
        hex::encode(
            sign(&self.key, domain, value.as_bytes())
                .finalize()
                .into_bytes(),
        )
    }
    pub fn alias(&self, domain: &str, value: &str) -> String {
        format!("{domain}-{}", &self.tag(domain, value)[..24])
    }
    // Call under the journal mutex. A failed rename or directory sync may have
    // committed a revocation. Block further reads until recovery on restart.
    pub fn ready(&self, events: &[Event]) -> Result<(), ApiError> {
        if self.failed.load(std::sync::atomic::Ordering::Relaxed) || events.len() >= 10_000 {
            return Err(ApiError(
                StatusCode::SERVICE_UNAVAILABLE,
                "review_unavailable",
            ));
        }
        Ok(())
    }
    fn write(&self, events: Vec<Event>) -> std::io::Result<Vec<Event>> {
        let bytes = serde_json::to_vec(&events)?;
        let mac = hex::encode(sign(&self.key, "history", &bytes).finalize().into_bytes());
        let tmp = self.root.join("review.tmp");
        let mut options = File::options();
        options.create_new(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&tmp)?;
        let journal = Journal { events, mac };
        serde_json::to_writer(&mut file, &journal)?;
        file.flush()?;
        file.sync_all()?;
        fs::rename(tmp, self.root.join("review.json"))?;
        #[cfg(unix)]
        File::open(&self.root)?.sync_all()?;
        Ok(journal.events)
    }
    pub fn append(&self, events: &mut Vec<Event>, event: Event) -> Result<(), ApiError> {
        let mut next = events.clone();
        next.push(event);
        *events = self.write(next).map_err(|_| {
            self.failed
                .store(true, std::sync::atomic::Ordering::Relaxed);
            ApiError(StatusCode::SERVICE_UNAVAILABLE, "history_write_failed")
        })?;
        Ok(())
    }
}
impl Review {
    pub fn open(root: &Path, secret: &[u8; 32]) -> Result<Self, &'static str> {
        let meta = root
            .symlink_metadata()
            .map_err(|_| "review directory missing")?;
        if !root.is_absolute() || !meta.is_dir() || *secret == [0; 32] {
            return Err("review requires private directory and account key");
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if meta.permissions().mode() & 0o777 != 0o700 {
                return Err("review directory must be 0700");
            }
        }
        let lock = root.join("review.lock");
        let path = root.join("review.json");
        let invalid = "invalid review history";
        let fresh = fs::read_dir(root).map_err(|_| invalid)?.next().is_none();
        if !fresh
            && ![&lock, &path]
                .iter()
                .all(|p| p.symlink_metadata().is_ok_and(|m| m.is_file()))
        {
            return Err(invalid);
        }
        let guard = File::options()
            .read(true)
            .write(true)
            .create_new(fresh)
            .open(lock)
            .map_err(|_| invalid)?;
        guard.try_lock().map_err(|_| "review already in use")?;
        let store = Store {
            _guard: guard,
            root: root.to_owned(),
            key: *secret,
            failed: Default::default(),
            events: Default::default(),
        };
        if fresh {
            store.write(vec![]).map_err(|_| invalid)?;
        } else {
            if path.metadata().map_err(|_| invalid)?.len() > 16 * 1024 * 1024
                || root.join("review.tmp").exists()
            {
                return Err(invalid);
            }
            let history: Journal = serde_json::from_reader(File::open(path).map_err(|_| invalid)?)
                .map_err(|_| invalid)?;
            let bytes = serde_json::to_vec(&history.events).map_err(|_| invalid)?;
            sign(secret, "history", &bytes)
                .verify_slice(&hex::decode(history.mac).map_err(|_| invalid)?)
                .map_err(|_| invalid)?;
            *store.events.lock() = history.events;
        }
        Ok(Self(Arc::new(store)))
    }
}

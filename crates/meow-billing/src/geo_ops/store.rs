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

#[cfg(unix)]
pub(super) fn legacy_digests(bytes: &[u8]) -> std::io::Result<Vec<[u8; 32]>> {
    let journal: Journal = serde_json::from_slice(bytes)?;
    if journal.events.is_empty() || journal.events.len() > 10_000 || journal.mac.len() != 64 {
        return Err(std::io::Error::other("invalid legacy snapshot"));
    }
    History::default()
        .replay(&journal.events)
        .map_err(std::io::Error::other)?;
    Ok(journal.events.iter().map(fingerprint).collect())
}

const SEGMENT: usize = 256;
const FAILED: ApiError = ApiError(StatusCode::SERVICE_UNAVAILABLE, "review_unavailable");

pub(super) fn advance(previous: &[u8; 32], event: &[u8; 32]) -> [u8; 32] {
    Sha256::new()
        .chain_update(b"geo-review-chain-v1")
        .chain_update(previous)
        .chain_update(event)
        .finalize()
        .into()
}
pub(super) fn fingerprint(event: &Event) -> [u8; 32] {
    Sha256::digest(serde_json::to_vec(event).expect("serializable event")).into()
}
#[derive(Default)]
pub(super) struct History {
    pub seq: u64,
    pub head: [u8; 32],
    pub latest: BTreeMap<String, Event>,
    pub active: Vec<Event>,
    pub archives: BTreeMap<u64, String>,
}
impl History {
    fn replay(&mut self, events: &[Event]) -> Result<(), &'static str> {
        for e in events {
            if e.seq != self.seq + 1
                || e.command.revision != self.latest.get(&e.account).map_or(0, |p| p.seq)
            {
                return Err("invalid review sequence");
            }
            self.seq = e.seq;
            self.head = advance(&self.head, &fingerprint(e));
            self.latest.insert(e.account.clone(), e.clone());
        }
        Ok(())
    }
}

pub(super) struct Store {
    _guard: File,
    root: std::path::PathBuf,
    key: [u8; 32],
    failed: std::sync::atomic::AtomicBool,
    pub events: parking_lot::RwLock<History>,
    pub index: parking_lot::RwLock<wallet::HoldIndex>,
    socket: Option<std::path::PathBuf>,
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
    fn anchor(&self, log: &History, event: Option<&[u8; 32]>) -> std::io::Result<()> {
        #[cfg(unix)]
        if let Some(socket) = &self.socket {
            return super::witness::exchange(socket, log.seq, &log.head, event);
        }
        #[cfg(not(unix))]
        let _ = (log, event);
        Ok(())
    }
    pub fn witnessed(&self) -> bool {
        self.socket.is_some()
    }
    pub fn ready(&self, log: &History) -> Result<(), ApiError> {
        if self.failed.load(std::sync::atomic::Ordering::Relaxed) {
            return Err(FAILED);
        }
        self.anchor(log, None).map_err(|_| FAILED)
    }
    fn archive_path(&self, end: u64) -> std::path::PathBuf {
        self.root.join(format!("archive-{end:020}.json"))
    }
    fn read(&self, path: &Path) -> Result<Journal, &'static str> {
        let invalid = "invalid review history";
        let meta = path.symlink_metadata().map_err(|_| invalid)?;
        if !meta.is_file() || meta.len() > 16 * 1024 * 1024 {
            return Err(invalid);
        }
        let journal: Journal =
            serde_json::from_slice(&fs::read(path).map_err(|_| invalid)?).map_err(|_| invalid)?;
        let bytes = serde_json::to_vec(&journal.events).map_err(|_| invalid)?;
        sign(&self.key, "history", &bytes)
            .verify_slice(&hex::decode(&journal.mac).map_err(|_| invalid)?)
            .map_err(|_| invalid)?;
        Ok(journal)
    }
    // Seek directly to the segment containing the first requested sequence.
    pub fn page(&self, log: &History, offset: usize, limit: usize) -> Result<Vec<Value>, ApiError> {
        let mut seq = log.seq.saturating_sub(offset as u64);
        let mut page = Vec::with_capacity(limit);
        while seq > 0 && page.len() < limit {
            let archived;
            let chunk = if let Some((&end, mac)) = log.archives.range(seq..).next() {
                archived = self.read(&self.archive_path(end)).map_err(|_| FAILED)?;
                if archived.mac != *mac {
                    return Err(FAILED);
                }
                &archived.events
            } else {
                &log.active
            };
            let upto = chunk.partition_point(|e| e.seq <= seq);
            if upto == 0 {
                return Err(FAILED);
            }
            for e in chunk[..upto].iter().rev().take(limit - page.len()) {
                if e.seq != seq {
                    return Err(FAILED);
                }
                page.push(json!({"event":e}));
                seq -= 1;
            }
        }
        Ok(page)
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
        file.write_all(&serde_json::to_vec(&journal)?)?;
        file.flush()?;
        file.sync_all()?;
        fs::rename(tmp, self.root.join("review.json"))?;
        #[cfg(unix)]
        File::open(&self.root)?.sync_all()?;
        Ok(journal.events)
    }
    pub fn append(&self, log: &mut History, event: Event) -> Result<(), ApiError> {
        let result = self.commit(log, event);
        if result.is_err() {
            self.failed
                .store(true, std::sync::atomic::Ordering::Relaxed);
        }
        result
    }
    fn commit(&self, log: &mut History, event: Event) -> Result<(), ApiError> {
        let d = fingerprint(&event);
        let path = self.root.join("review.json");
        let rotate = log.active.len() >= SEGMENT;
        let mut next = if rotate {
            let journal = self.read(&path).map_err(|_| FAILED)?;
            if serde_json::to_vec(&journal.events).ok() != serde_json::to_vec(&log.active).ok() {
                return Err(FAILED);
            }
            fs::hard_link(&path, self.archive_path(log.seq)).map_err(|_| FAILED)?;
            log.archives.insert(log.seq, journal.mac);
            vec![]
        } else {
            log.active.clone()
        };
        next.push(event.clone());
        // Never acknowledge a decision before both durable copies agree.
        // An interrupted commit fails closed on the next open.
        let saved = self.write(next).map_err(|_| FAILED)?;
        self.anchor(log, Some(&d)).map_err(|_| FAILED)?;
        log.replay(&[event]).map_err(|_| FAILED)?;
        log.active = saved;
        Ok(())
    }
}
impl Review {
    /// Verified point-in-time journal identity. No actor or account data leaves the store.
    pub fn checkpoint(&self) -> (u64, String) {
        let log = self.0.events.read();
        (log.seq, hex::encode(log.head))
    }
    pub fn last_digest(&self) -> Option<String> {
        self.0
            .events
            .read()
            .active
            .last()
            .map(|event| hex::encode(fingerprint(event)))
    }
    pub fn open(root: &Path, secret: &[u8; 32]) -> Result<Self, &'static str> {
        Self::load(root, secret, None)
    }
    pub fn open_witnessed(
        root: &Path,
        secret: &[u8; 32],
        socket: &Path,
    ) -> Result<Self, &'static str> {
        if !cfg!(unix) || !socket.is_absolute() || socket.starts_with(root) {
            return Err("independent Unix witness required");
        }
        Self::load(root, secret, Some(socket.to_owned()))
    }
    fn load(
        root: &Path,
        secret: &[u8; 32],
        socket: Option<std::path::PathBuf>,
    ) -> Result<Self, &'static str> {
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
            socket,
            index: Default::default(),
            failed: Default::default(),
            events: Default::default(),
        };
        if fresh {
            store.write(vec![]).map_err(|_| invalid)?;
        } else {
            let mut ends = vec![];
            for item in fs::read_dir(root).map_err(|_| invalid)? {
                let item = item.map_err(|_| invalid)?;
                let name = item.file_name().into_string().map_err(|_| invalid)?;
                if matches!(name.as_str(), "review.json" | "review.lock") {
                    continue;
                }
                let end = name
                    .strip_prefix("archive-")
                    .and_then(|n| n.strip_suffix(".json"))
                    .and_then(|n| n.parse::<u64>().ok())
                    .ok_or(invalid)?;
                if item.path() != store.archive_path(end) {
                    return Err(invalid);
                }
                ends.push(end);
            }
            ends.sort_unstable();
            let mut log = store.events.write();
            for end in ends {
                let chunk = store.read(&store.archive_path(end))?;
                log.replay(&chunk.events)?;
                if chunk.events.len() < SEGMENT || end != log.seq {
                    return Err(invalid);
                }
                log.archives.insert(end, chunk.mac);
            }
            let history = store.read(&path)?;
            if history.events.is_empty() && !log.archives.is_empty() {
                return Err(invalid);
            }
            log.replay(&history.events)?;
            log.active = history.events;
        }
        store
            .anchor(&store.events.read(), None)
            .map_err(|_| "independent witness unavailable or mismatched")?;
        Ok(Self(Arc::new(store)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    pub(super) fn ev(seq: u64) -> Event {
        Event {
            seq,
            at: seq,
            actor: "masked".into(),
            account: format!("a-{}", seq % 3),
            command: Decision {
                op: Op::Revoke,
                revision: seq.saturating_sub(3),
                digest: "d".into(),
                binding: "b".into(),
            },
            consent: None,
            approval: None,
            frozen: None,
            status: "revoked".into(),
        }
    }
    #[test]
    fn legacy_ten_thousand_rotates_replays_and_detects_archive_loss() {
        let dir = tempfile::tempdir().unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
        }
        let r = Review::open(dir.path(), &[42; 32]).unwrap();
        r.0.write((1..=10_000).map(ev).collect()).unwrap();
        drop(r);
        let r = Review::open(dir.path(), &[42; 32]).unwrap();
        {
            let mut log = r.0.events.write();
            assert!(r.0.ready(&log).is_ok());
            for n in 10001..=10258 {
                assert!(r.0.append(&mut log, ev(n)).is_ok());
            }
        }
        drop(r);
        let r = Review::open(dir.path(), &[42; 32]).unwrap();
        {
            let log = r.0.events.read();
            assert_eq!(log.seq, 10258);
            assert_eq!(log.active.len(), 2);
            assert_eq!(log.latest["a-1"].seq, 10258);
            assert_eq!(log.archives.len(), 2);
            let page = r.0.page(&log, 254, 8).ok().unwrap();
            assert_eq!(page[0]["event"]["seq"], 10004);
            assert_eq!(page[7]["event"]["seq"], 9997);
            let path = r.0.archive_path(10000);
            fs::write(path, b"broken").unwrap();
            assert!(r.0.page(&log, 258, 5).is_err());
        }
        drop(r);
        assert!(Review::open(dir.path(), &[42; 32]).is_err());
    }
}
#[cfg(all(test, unix))]
mod independent {
    use super::*;
    use crate::geo_ops::witness::Witness;
    #[test]
    fn pinned_legacy_snapshot_can_be_witnessed_only_once() {
        use std::os::unix::fs::PermissionsExt;
        let base = tempfile::Builder::new()
            .prefix("legacy")
            .tempdir_in("/tmp")
            .unwrap();
        let audit = base.path().join("audit");
        let review = base.path().join("review");
        let socket = base.path().join("audit.sock");
        for p in [&audit, &review] {
            fs::create_dir(p).unwrap();
            fs::set_permissions(p, fs::Permissions::from_mode(0o700)).unwrap();
        }
        let local = Review::open(&review, &[4; 32]).unwrap();
        local
            .0
            .write((1..=8).map(super::tests::ev).collect())
            .unwrap();
        drop(local);
        let path = review.join("review.json");
        let pin = hex::encode(Sha256::digest(fs::read(&path).unwrap()));
        assert!(Witness::init_from(&audit, &path, "not-approved").is_err());
        Witness::init_from(&audit, &path, &pin).unwrap();
        assert!(Witness::init_from(&audit, &path, &pin).is_err());
        let mut w = Witness::open(&audit).unwrap();
        assert_eq!(w.sequence(), 8);
        let listener = w.bind(&socket).unwrap();
        let service = std::thread::spawn(move || w.accept(&listener).unwrap());
        let reviewed = Review::open_witnessed(&review, &[4; 32], &socket).unwrap();
        assert_eq!(reviewed.0.events.read().seq, 8);
        service.join().unwrap();
    }
    #[test]
    fn rollback_and_witness_loss_block_access() {
        use std::os::unix::fs::PermissionsExt;
        let base = tempfile::Builder::new()
            .prefix("p3")
            .tempdir_in("/tmp")
            .unwrap();
        let audit = base.path().join("audit");
        let review = base.path().join("review");
        let socket = base.path().join("audit.sock");
        for p in [&audit, &review] {
            fs::create_dir(p).unwrap();
            fs::set_permissions(p, fs::Permissions::from_mode(0o700)).unwrap();
        }
        Witness::init(&audit).unwrap();
        let mut w = Witness::open(&audit).unwrap();
        let listener = w.bind(&socket).unwrap();
        let thread = std::thread::spawn(move || {
            for _ in 0..4 {
                w.accept(&listener).unwrap();
            }
        });
        let file = review.join("review.json");
        let open = || Review::open_witnessed(&review, &[5; 32], &socket);
        let r = open().unwrap();
        let old = fs::read(&file).unwrap();
        assert!(r
            .0
            .append(&mut r.0.events.write(), super::tests::ev(1))
            .is_ok());
        drop(r);
        let current = fs::read(&file).unwrap();
        fs::write(&file, old).unwrap();
        assert!(open().is_err());
        fs::write(&file, current).unwrap();
        let r = open().unwrap();
        thread.join().unwrap();
        assert!(r.0.ready(&r.0.events.read()).is_err());
        assert_eq!(Witness::open(&audit).unwrap().sequence(), 1);
        let path = audit.join("receipts");
        let data = fs::read(&path).unwrap();
        assert!(!data.windows(6).any(|w| w == b"masked"));
        fs::write(path, []).unwrap();
        assert!(Witness::open(&audit).is_err());
    }
}

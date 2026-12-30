//! Single-writer, append-only witness. Only the witness owns the signing key.
//! The Unix socket directory is the trust boundary. Never accept a socket
//! pathname from an HTTP request.
mod transfer;

use super::store::advance;
use hmac::{Hmac, Mac};
use rand::RngCore;
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File},
    io::{self, Read, Write},
    os::unix::{
        fs::{OpenOptionsExt, PermissionsExt},
        net::{UnixListener, UnixStream},
    },
    path::{Path, PathBuf},
    time::Duration,
};

const TIMEOUT: Duration = Duration::from_secs(2);
fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "audit chain mismatch")
}
fn file(path: &Path) -> io::Result<File> {
    File::options()
        .write(true)
        .mode(0o600)
        .create_new(true)
        .open(path)
}
fn check_dir(root: &Path) -> io::Result<()> {
    let m = root.symlink_metadata()?;
    if !root.is_absolute() || !m.is_dir() || m.permissions().mode() & 0o777 != 0o700 {
        return Err(invalid());
    }
    Ok(())
}
fn seal(key: &[u8; 32], seq: u64, digest: &[u8; 32], head: &[u8; 32]) -> [u8; 104] {
    let mut frame = [0; 104];
    frame[..8].copy_from_slice(&seq.to_be_bytes());
    frame[8..40].copy_from_slice(digest);
    frame[40..72].copy_from_slice(head);
    let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("fixed key");
    mac.update(b"geo-witness-v1");
    mac.update(&frame[..72]);
    frame[72..].copy_from_slice(&mac.finalize().into_bytes());
    frame
}
pub struct Witness {
    root: PathBuf,
    key: [u8; 32],
    log: File,
    seq: u64,
    head: [u8; 32],
}
impl Witness {
    pub fn init(root: &Path) -> io::Result<()> {
        Self::initialize(root, &[])
    }
    /// An explicit, independently approved pin is required for pre-witness
    /// history. The controller still authenticates the journal with its own key.
    pub fn init_from(root: &Path, snapshot: &Path, approved_sha256: &str) -> io::Result<()> {
        let meta = snapshot.symlink_metadata()?;
        if !meta.is_file() || meta.len() > 16 * 1024 * 1024 {
            return Err(invalid());
        }
        let bytes = fs::read(snapshot)?;
        if hex::encode(Sha256::digest(&bytes)) != approved_sha256 {
            return Err(invalid());
        }
        let events = super::store::legacy_digests(&bytes)?;
        Self::initialize(root, &events)
    }
    fn initialize(root: &Path, events: &[[u8; 32]]) -> io::Result<()> {
        check_dir(root)?;
        if fs::read_dir(root)?.next().is_some() {
            return Err(invalid());
        }
        let mut key = [0; 32];
        rand::rng().fill_bytes(&mut key);
        let mut secret = file(&root.join("key"))?;
        secret.write_all(&key)?;
        secret.sync_all()?;
        let mut receipts = io::BufWriter::new(file(&root.join("receipts"))?);
        let mut head = [0; 32];
        let mut last = seal(&key, 0, &[0; 32], &head);
        for (i, digest) in events.iter().enumerate() {
            head = advance(&head, digest);
            last = seal(&key, i as u64 + 1, digest, &head);
            receipts.write_all(&last)?;
        }
        receipts.flush()?;
        receipts.get_ref().sync_all()?;
        let mut anchor = file(&root.join("head"))?;
        anchor.write_all(&last)?;
        anchor.sync_all()?;
        File::open(root)?.sync_all()
    }
    pub fn open(root: &Path) -> io::Result<Self> {
        Self::load(root, &root.join("key"))
    }
    /// Verify a keyless backup without ever placing a secret in the backup.
    pub fn verify_backup(root: &Path, key: &Path) -> io::Result<(u64, String)> {
        let witness = Self::load(root, key)?;
        Ok((witness.sequence(), witness.checkpoint()))
    }
    fn load(root: &Path, key_path: &Path) -> io::Result<Self> {
        check_dir(root)?;
        for path in [
            root.join("head"),
            key_path.to_owned(),
            root.join("receipts"),
        ] {
            let m = path.symlink_metadata()?;
            if !m.is_file() || m.permissions().mode() & 0o077 != 0 {
                return Err(invalid());
            }
        }
        let log = File::options()
            .append(true)
            .read(true)
            .open(root.join("receipts"))?;
        log.try_lock().map_err(io::Error::other)?;
        if root.join("head.new").exists() || log.metadata()?.len() % 104 != 0 {
            return Err(invalid());
        }
        let key = fs::read(key_path)?.try_into().map_err(|_| invalid())?;
        let mut head = [0; 32];
        let mut last = seal(&key, 0, &[0; 32], &head);
        let seq = log.metadata()?.len() / 104;
        let mut reader = io::BufReader::new(&log);
        for i in 1..=seq {
            let mut frame = [0; 104];
            reader.read_exact(&mut frame)?;
            let digest = frame[8..40].try_into().map_err(|_| invalid())?;
            head = advance(&head, &digest);
            last = seal(&key, i, &digest, &head);
            if frame != last {
                return Err(invalid());
            }
        }
        if fs::read(root.join("head"))? != last {
            return Err(invalid());
        }
        Ok(Self {
            root: root.into(),
            key,
            log,
            seq,
            head,
        })
    }
    pub fn sequence(&self) -> u64 {
        self.seq
    }
    pub fn checkpoint(&self) -> String {
        hex::encode(self.head)
    }
    pub fn bind(&self, path: &Path) -> io::Result<UnixListener> {
        let parent = path.parent().ok_or_else(invalid)?.symlink_metadata()?;
        if !path.is_absolute() || !parent.is_dir() || parent.permissions().mode() & 0o022 != 0 {
            return Err(invalid());
        }
        let socket = UnixListener::bind(path)?;
        fs::set_permissions(path, fs::Permissions::from_mode(0o660))?;
        Ok(socket)
    }
    // A rejected or disconnected client cannot stop the service. Any local
    // persistence error must terminate the writer before another request.
    pub fn accept(&mut self, listener: &UnixListener) -> io::Result<()> {
        let (mut peer, _) = listener.accept()?;
        if peer.set_read_timeout(Some(TIMEOUT)).is_err()
            || peer.set_write_timeout(Some(TIMEOUT)).is_err()
        {
            return Ok(());
        }
        let mut req = [0; 73];
        if peer.read_exact(&mut req).is_err()
            || req[1..9] != self.seq.to_be_bytes()
            || req[9..41] != self.head
        {
            return Ok(());
        }
        match req[0] {
            0 => {}
            1 => {
                let digest = req[41..].try_into().map_err(|_| invalid())?;
                let head = advance(&self.head, &digest);
                let frame = seal(&self.key, self.seq + 1, &digest, &head);
                self.log.write_all(&frame)?;
                self.log.sync_all()?;
                let tmp = self.root.join("head.new");
                let mut anchor = file(&tmp)?;
                anchor.write_all(&frame)?;
                anchor.sync_all()?;
                fs::rename(tmp, self.root.join("head"))?;
                File::open(&self.root)?.sync_all()?;
                self.head = head;
                self.seq += 1;
            }
            _ => return Ok(()),
        }
        let _ = peer.write_all(&self.head);
        Ok(())
    }
}
pub(super) fn exchange(
    path: &Path,
    seq: u64,
    head: &[u8; 32],
    event: Option<&[u8; 32]>,
) -> io::Result<()> {
    let mut peer = UnixStream::connect(path)?;
    peer.set_read_timeout(Some(TIMEOUT))?;
    peer.set_write_timeout(Some(TIMEOUT))?;
    let mut req = [0; 73];
    req[1..9].copy_from_slice(&seq.to_be_bytes());
    req[9..41].copy_from_slice(head);
    let mut expected = *head;
    if let Some(d) = event {
        req[0] = 1;
        req[41..].copy_from_slice(d);
        expected = advance(head, d);
    }
    peer.write_all(&req)?;
    let mut ack = [0; 32];
    peer.read_exact(&mut ack)?;
    if ack != expected {
        return Err(invalid());
    }
    Ok(())
}

//! Append-only WAL storage for the P1 ledger (spec §6.4).
//!
//! Frame layout: `[u32 BE length][u32 BE crc32][JSON array of LedgerEntry]`.
//! A frame is the atomic unit: either all entries in it are replayed or none.
//! A torn/corrupt tail frame is truncated on open so the ledger stays usable.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use crate::model::{BillingError, LedgerEntry};

/// Upper bound on a single WAL frame (1 MiB).
pub const MAX_FRAME_BYTES: usize = 1 << 20;
const HEADER_BYTES: usize = 8;

/// Storage abstraction so P2/P3 can swap in SQLite or a distributed ledger
/// without changing `Ledger`'s settlement logic.
pub trait LedgerStore: Send {
    fn append(&mut self, entries: &[LedgerEntry]) -> Result<(), BillingError>;
    fn replay(&mut self) -> Result<Vec<LedgerEntry>, BillingError>;
    fn flush(&mut self) -> Result<(), BillingError> {
        Ok(())
    }
}

pub struct WalLedger {
    path: PathBuf,
    file: File,
}

impl WalLedger {
    pub fn open(path: &Path) -> Result<Self, BillingError> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|e| {
                BillingError::Storage(format!("cannot create {}: {e}", parent.display()))
            })?;
            restrict_permissions(parent, 0o700);
        }
        let file = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(path)
            .map_err(|e| BillingError::Storage(format!("cannot open {}: {e}", path.display())))?;
        restrict_permissions(path, 0o600);
        Ok(Self {
            path: path.to_path_buf(),
            file,
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

fn restrict_permissions(path: &Path, mode: u32) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(mode));
    }
    #[cfg(not(unix))]
    let _ = (path, mode);
}

impl LedgerStore for WalLedger {
    fn append(&mut self, entries: &[LedgerEntry]) -> Result<(), BillingError> {
        if entries.is_empty() {
            return Ok(());
        }
        let body = serde_json::to_vec(entries)
            .map_err(|e| BillingError::Storage(format!("WAL serialization failed: {e}")))?;
        if body.len() > MAX_FRAME_BYTES {
            return Err(BillingError::Storage("WAL frame exceeds size limit".into()));
        }
        let mut frame = Vec::with_capacity(HEADER_BYTES + body.len());
        frame.extend_from_slice(&(body.len() as u32).to_be_bytes());
        frame.extend_from_slice(&crc32fast::hash(&body).to_be_bytes());
        frame.extend_from_slice(&body);

        self.file
            .seek(SeekFrom::End(0))
            .map_err(|e| BillingError::Storage(format!("WAL seek failed: {e}")))?;
        self.file
            .write_all(&frame)
            .map_err(|e| BillingError::Storage(format!("WAL write failed: {e}")))?;
        self.file
            .sync_all()
            .map_err(|e| BillingError::Storage(format!("WAL sync failed: {e}")))?;
        Ok(())
    }

    fn replay(&mut self) -> Result<Vec<LedgerEntry>, BillingError> {
        self.file
            .seek(SeekFrom::Start(0))
            .map_err(|e| BillingError::Storage(format!("WAL seek failed: {e}")))?;
        let mut entries = Vec::new();
        let mut valid_offset = 0u64;
        loop {
            let mut header = [0u8; HEADER_BYTES];
            match self.file.read_exact(&mut header) {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => break,
                Err(e) => return Err(BillingError::Storage(format!("WAL read failed: {e}"))),
            }
            let len = u32::from_be_bytes([header[0], header[1], header[2], header[3]]) as usize;
            let crc = u32::from_be_bytes([header[4], header[5], header[6], header[7]]);
            if len == 0 || len > MAX_FRAME_BYTES {
                break;
            }
            let mut body = vec![0u8; len];
            match self.file.read_exact(&mut body) {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => break,
                Err(e) => return Err(BillingError::Storage(format!("WAL read failed: {e}"))),
            }
            if crc32fast::hash(&body) != crc {
                break;
            }
            let Ok(batch) = serde_json::from_slice::<Vec<LedgerEntry>>(&body) else {
                break;
            };
            entries.extend(batch);
            valid_offset += (HEADER_BYTES + len) as u64;
        }
        let file_len = self
            .file
            .metadata()
            .map_err(|e| BillingError::Storage(format!("WAL metadata failed: {e}")))?
            .len();
        if valid_offset < file_len {
            tracing::warn!(valid_offset, file_len, "truncating corrupt WAL tail");
            self.file
                .set_len(valid_offset)
                .and_then(|()| self.file.sync_all())
                .map_err(|e| BillingError::Storage(format!("WAL truncate failed: {e}")))?;
        }
        self.file
            .seek(SeekFrom::End(0))
            .map_err(|e| BillingError::Storage(format!("WAL seek failed: {e}")))?;
        Ok(entries)
    }

    fn flush(&mut self) -> Result<(), BillingError> {
        self.file
            .sync_all()
            .map_err(|e| BillingError::Storage(format!("WAL sync failed: {e}")))
    }
}

/// In-memory store used by tests and ephemeral deployments.
#[derive(Default)]
pub struct MemoryLedger {
    entries: Vec<LedgerEntry>,
}

impl LedgerStore for MemoryLedger {
    fn append(&mut self, entries: &[LedgerEntry]) -> Result<(), BillingError> {
        self.entries.extend_from_slice(entries);
        Ok(())
    }

    fn replay(&mut self) -> Result<Vec<LedgerEntry>, BillingError> {
        Ok(self.entries.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::EntryKind;

    fn entry(seq: u64) -> LedgerEntry {
        LedgerEntry {
            seq,
            event_id: format!("ev-{seq}"),
            account_id: "consumer:cred_12345678".into(),
            kind: EntryKind::Reversal,
            amount: 10,
            ts_ms: 100 + seq,
            trace_id: format!("ev-{seq}"),
            credential_hash: "cred_12345678".into(),
            edge_id: "ab".repeat(32),
            rate_id: "p1-flat".into(),
            billable_bytes: 0,
            reason: Some("grant".into()),
            state: crate::model::EntryState::Mature,
            mature_ts_ms: None,
            source_seq: None,
            rate_version: 1,
            consumer_coeff_bps: crate::rates::BPS_SCALE,
            provider_coeff_bps: crate::rates::BPS_SCALE,
            rated_bytes: None,
        }
    }

    #[test]
    fn replay_returns_all_appended_entries() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ledger.wal");
        let mut wal = WalLedger::open(&path).unwrap();
        wal.append(&[entry(1), entry(2)]).unwrap();
        wal.append(&[entry(3)]).unwrap();
        let entries = wal.replay().unwrap();
        assert_eq!(entries, vec![entry(1), entry(2), entry(3)]);
        assert_eq!(wal.replay().unwrap().len(), 3);
    }

    #[test]
    fn corrupt_tail_is_truncated_and_prior_frames_survive() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ledger.wal");
        let mut wal = WalLedger::open(&path).unwrap();
        wal.append(&[entry(1)]).unwrap();
        let good_len = fs::metadata(&path).unwrap().len();
        let mut file = OpenOptions::new().append(true).open(&path).unwrap();
        file.write_all(&[0xff, 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x42])
            .unwrap();
        drop(file);
        let mut wal = WalLedger::open(&path).unwrap();
        assert_eq!(wal.replay().unwrap(), vec![entry(1)]);
        assert_eq!(fs::metadata(&path).unwrap().len(), good_len);
        wal.append(&[entry(2)]).unwrap();
        assert_eq!(WalLedger::open(&path).unwrap().replay().unwrap().len(), 2);
    }
}

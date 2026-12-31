//! Resume by content inside one authorized storage partition. Only committed
//! chunks advance the offset. No partial file is ever exposed to the UI.
use crate::{
    jobs::new_id,
    wire::{Blob, Reply, CHUNK, FILE},
};
use anyhow::{ensure, Context, Result};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    io::{Seek, SeekFrom, Write},
    path::Path,
    sync::atomic::{AtomicUsize, Ordering},
};

#[derive(Default)]
pub struct Transfers(HashMap<String, Upload>);
struct Upload {
    id: String,
    file: Blob,
    bytes: usize,
    hash: Sha256,
    complete: bool,
}
#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Record {
    file: Blob,
    offset: usize,
    digest: String,
}

impl Upload {
    fn checkpoint(&self, dir: &Path) -> Result<()> {
        crate::durable::persist(
            &dir.join(format!("{}.checkpoint", self.id)),
            &Record {
                file: self.file.clone(),
                offset: self.bytes,
                digest: hex::encode(self.hash.clone().finalize()),
            },
        )
    }
}
impl Transfers {
    pub fn restore(dir: &Path, budget: &AtomicUsize) -> Result<(Self, Vec<Value>)> {
        use std::io::Read;
        let mut transfers = Self::default();
        let mut files = Vec::new();
        for entry in std::fs::read_dir(dir)? {
            let path = entry?.path();
            if path.extension().and_then(|s| s.to_str()) != Some("checkpoint") {
                continue;
            }
            let id = path
                .file_stem()
                .unwrap()
                .to_str()
                .context("invalid transfer name")?
                .to_owned();
            ensure!(
                id.len() == 32
                    && id.bytes().all(|b| b.is_ascii_hexdigit())
                    && std::fs::metadata(&path)?.len() < 1024,
                "invalid checkpoint"
            );
            let meta: Record = serde_json::from_slice(&std::fs::read(&path)?)?;
            ensure!(
                meta.offset <= meta.file.bytes && meta.file.bytes <= FILE,
                "invalid checkpoint length"
            );
            let complete = dir.join(format!("{id}.bin")).try_exists()?;
            let data = dir.join(format!("{id}.{}", if complete { "bin" } else { "part" }));
            ensure!(
                std::fs::symlink_metadata(&data)?.is_file(),
                "invalid transfer file"
            );
            let mut f = std::fs::OpenOptions::new()
                .read(true)
                .write(!complete)
                .open(data)?;
            ensure!(
                f.metadata()?.len() >= meta.offset as u64,
                "short transfer file"
            );
            if !complete {
                f.set_len(meta.offset as u64)?;
            }
            let mut hash = Sha256::new();
            let mut buf = [0; 65536];
            loop {
                let n = f.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                hash.update(&buf[..n]);
            }
            ensure!(
                hex::encode(hash.clone().finalize()) == meta.digest,
                "partial checksum mismatch"
            );
            if complete {
                ensure!(
                    meta.offset == meta.file.bytes && meta.digest == meta.file.sha256,
                    "incorrect completed file"
                );
                files.push(json!({"id":id,"bytes":meta.file.bytes,"sha256":meta.file.sha256}));
            }
            budget
                .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| {
                    n.checked_sub(meta.file.bytes.max(1 << 20))
                })
                .map_err(|_| anyhow::anyhow!("restored quota exceeded"))?;
            transfers.0.insert(
                meta.file.sha256.clone(),
                Upload {
                    id,
                    file: meta.file,
                    bytes: meta.offset,
                    hash,
                    complete,
                },
            );
        }
        Ok((transfers, files))
    }

    pub fn snapshot(&self) -> Vec<Value> {
        self.0
            .values()
            .filter(|u| !u.complete)
            .map(|u| json!({"id":u.id,"offset":u.bytes,"bytes":u.file.bytes}))
            .collect()
    }
    pub fn receive(
        &mut self,
        dir: &Path,
        budget: &AtomicUsize,
        file: Blob,
        chunk: Option<(usize, Vec<u8>)>,
    ) -> Result<Reply> {
        ensure!(
            file.bytes <= FILE
                && file.sha256.len() == 64
                && file
                    .sha256
                    .bytes()
                    .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()),
            "invalid metadata"
        );
        let key = file.sha256.clone();
        if !self.0.contains_key(&key) {
            ensure!(chunk.is_none(), "start with a resume query");

            budget
                .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| {
                    n.checked_sub(file.bytes.max(1 << 20))
                })
                .map_err(|_| anyhow::anyhow!("inbox session quota reached"))?;
            let upload = Upload {
                id: new_id(),
                file: file.clone(),
                bytes: 0,
                hash: Sha256::new(),
                complete: false,
            };
            crate::receiver::save(&dir.join(format!("{}.part", upload.id)), &[])?;
            upload.checkpoint(dir)?;
            self.0.insert(key.clone(), upload);
        }
        let upload = self.0.get_mut(&key).context("missing transfer")?;
        ensure!(upload.file == file, "inconsistent metadata");
        let id = upload.id.clone();
        if upload.complete {
            return Ok(Reply::Saved { id, file });
        };
        let path = dir.join(format!("{id}.part"));
        if let Some((offset, body)) = chunk {
            ensure!(
                offset == upload.bytes
                    && !body.is_empty()
                    && body.len() <= CHUNK
                    && body.len() <= file.bytes - offset,
                "wrong chunk offset or length"
            );
            let mut temp = std::fs::OpenOptions::new().write(true).open(&path)?;
            temp.set_len(offset as u64)?;
            temp.seek(SeekFrom::Start(offset as u64))?;
            temp.write_all(&body)?;
            temp.sync_data()?;
            let previous = upload.hash.clone();
            upload.hash.update(&body);
            upload.bytes += body.len();
            if let Err(e) = upload.checkpoint(dir) {
                upload.bytes = offset;
                upload.hash = previous;
                return Err(e);
            }
        }
        if upload.bytes < file.bytes {
            return Ok(Reply::Progress {
                id,
                offset: upload.bytes,
                file,
            });
        }
        if hex::encode(upload.hash.clone().finalize()) != key {
            self.0.remove(&key);
            std::fs::remove_file(dir.join(format!("{id}.checkpoint")))?;
            std::fs::remove_file(path)?;
            anyhow::bail!("file checksum mismatch");
        }
        let dest = dir.join(format!("{id}.bin"));
        ensure!(!dest.try_exists()?, "destination exists");
        std::fs::rename(path, dest)?;
        #[cfg(unix)]
        std::fs::File::open(dir)?.sync_all()?;
        upload.complete = true;
        Ok(Reply::Saved { id, file })
    }
}

#[test]
fn resume_is_contiguous_verified_and_idempotent() {
    let dir = tempfile::tempdir().unwrap();
    let budget = AtomicUsize::new(3 << 20);
    let mut t = Transfers::default();
    let f = Blob::new(b"abcdef");
    let mut step = |part| t.receive(dir.path(), &budget, f.clone(), part);
    assert!(matches!(
        step(None).unwrap(),
        Reply::Progress { offset: 0, .. }
    ));
    step(Some((0, b"abc".to_vec()))).unwrap();
    assert!(step(Some((0, b"abc".to_vec()))).is_err());
    assert!(step(Some((4, b"ef".to_vec()))).is_err());
    assert!(matches!(
        step(None).unwrap(),
        Reply::Progress { offset: 3, .. }
    ));
    let Reply::Saved { id, .. } = step(Some((3, b"def".to_vec()))).unwrap() else {
        panic!()
    };
    assert!(matches!(step(None).unwrap(),Reply::Saved{id:again,..} if again==id));
    assert_eq!(
        std::fs::read(dir.path().join(format!("{id}.bin"))).unwrap(),
        b"abcdef"
    );
    let bad = Blob::new(b"z");
    t.receive(dir.path(), &budget, bad.clone(), None).unwrap();
    assert!(t
        .receive(dir.path(), &budget, bad, Some((0, vec![0])))
        .is_err());
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 2);
}

#[test]
fn durable_resume_rehashes_and_rejects_corruption() {
    let dir = tempfile::tempdir().unwrap();
    let f = Blob::new(b"abcdef");
    let mut t = Transfers::default();
    let budget = AtomicUsize::new(FILE);
    let Reply::Progress { id, .. } = t.receive(dir.path(), &budget, f.clone(), None).unwrap()
    else {
        panic!()
    };
    t.receive(dir.path(), &budget, f.clone(), Some((0, b"abc".to_vec())))
        .unwrap();
    drop(t);
    let path = dir.path().join(format!("{id}.part"));
    std::fs::write(&path, b"abcgarbage").unwrap();
    let (mut t, files) = Transfers::restore(dir.path(), &budget).unwrap();
    assert!(files.is_empty());
    assert_eq!(std::fs::read(&path).unwrap(), b"abc");
    assert!(matches!(
        t.receive(dir.path(), &budget, f, None).unwrap(),
        Reply::Progress { offset: 3, .. }
    ));
    std::fs::write(path, b"abd").unwrap();
    assert!(Transfers::restore(dir.path(), &budget).is_err());
}

//! Resume by content within the current authorized receiver. Only committed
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
    temp: Option<tempfile::NamedTempFile>,
}
impl Transfers {
    pub fn snapshot(&self) -> Vec<Value> {
        self.0
            .values()
            .filter(|u| u.temp.is_some())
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
            let temp = tempfile::NamedTempFile::new_in(dir)?;
            budget
                .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| {
                    n.checked_sub(file.bytes.max(1 << 20))
                })
                .map_err(|_| anyhow::anyhow!("inbox session quota reached"))?;
            self.0.insert(
                key.clone(),
                Upload {
                    id: new_id(),
                    file: file.clone(),
                    bytes: 0,
                    hash: Sha256::new(),
                    temp: Some(temp),
                },
            );
        }
        let upload = self.0.get_mut(&key).context("missing transfer")?;
        ensure!(upload.file == file, "inconsistent metadata");
        let id = upload.id.clone();
        let Some(temp) = upload.temp.as_mut() else {
            return Ok(Reply::Saved { id, file });
        };
        if let Some((offset, body)) = chunk {
            ensure!(
                offset == upload.bytes
                    && !body.is_empty()
                    && body.len() <= CHUNK
                    && body.len() <= file.bytes - offset,
                "wrong chunk offset or length"
            );
            temp.seek(SeekFrom::Start(offset as u64))?;
            temp.write_all(&body)?;
            upload.hash.update(&body);
            upload.bytes += body.len();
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
            anyhow::bail!("file checksum mismatch");
        }
        temp.as_file().sync_all()?;
        if let Err(e) = upload
            .temp
            .take()
            .unwrap()
            .persist_noclobber(dir.join(format!("{id}.bin")))
        {
            upload.temp = Some(e.file);
            anyhow::bail!("commit failed");
        }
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
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
}

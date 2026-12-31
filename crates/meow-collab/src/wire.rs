use anyhow::{ensure, Context, Result};
use iroh::endpoint::{RecvStream, SendStream};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const ALPN: &[u8] = b"meow/collab/1";
pub const CHUNK: usize = 256 << 10;
pub const FILE: usize = 32 << 20;
pub const INPUT: usize = 4 << 20;
pub const OUTPUT: usize = 512 << 10;
const HEADER: usize = 2048;

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Blob {
    pub bytes: usize,
    pub sha256: String,
}
impl Blob {
    pub fn new(data: &[u8]) -> Self {
        Self {
            bytes: data.len(),
            sha256: hex::encode(Sha256::digest(data)),
        }
    }
    pub fn check(&self, data: &[u8], limit: usize) -> Result<()> {
        ensure!(
            self.bytes <= limit && *self == Self::new(data),
            "invalid payload length or digest"
        );
        Ok(())
    }
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum Request {
    Probe,
    Resume {
        file: Blob,
    },
    Append {
        file: Blob,
        offset: usize,
        chunk: Blob,
    },
    Send {
        file: Blob,
    },
    Thumbnail {
        image: Blob,
    },
    Status {
        id: String,
    },
    Cancel {
        id: String,
    },
    Fetch {
        id: String,
    },
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum State {
    Queued,
    Running,
    Cancelling,
    Cancelled,
    Completed,
    Failed,
}

#[derive(Serialize, Deserialize, Debug)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Reply {
    Ready,
    Progress {
        id: String,
        file: Blob,
        offset: usize,
    },
    Saved {
        id: String,
        file: Blob,
    },
    Task {
        id: String,
        state: State,
    },
    Result {
        id: String,
        jpeg: Blob,
    },
    Error {
        reason: String,
    },
}

pub async fn write(tx: &mut SendStream, header: &impl Serialize, body: &[u8]) -> Result<()> {
    let raw = serde_json::to_vec(header)?;
    ensure!(raw.len() <= HEADER, "oversized header");
    tx.write_all(&(raw.len() as u32).to_be_bytes()).await?;
    tx.write_all(&raw).await?;
    tx.write_all(body).await?;
    tx.finish()?;
    Ok(())
}
pub async fn header<T: DeserializeOwned>(rx: &mut RecvStream) -> Result<T> {
    let mut size = [0; 4];
    rx.read_exact(&mut size).await.context(crate::Interrupted)?;
    let n = u32::from_be_bytes(size) as usize;
    ensure!(n <= HEADER, "oversized header");
    let mut raw = vec![0; n];
    rx.read_exact(&mut raw).await.context(crate::Interrupted)?;
    Ok(serde_json::from_slice(&raw)?)
}
pub async fn payload(rx: &mut RecvStream, blob: Option<&Blob>, limit: usize) -> Result<Vec<u8>> {
    let len = blob.map_or(0, |b| b.bytes);
    ensure!(len <= limit, "payload too large");
    let bytes = rx.read_to_end(len).await.context(crate::Interrupted)?;
    if let Some(meta) = blob {
        meta.check(&bytes, limit)?;
    }
    Ok(bytes)
}

#[test]
fn reject_bad_uploads() {
    let file = Blob::new(b"abc");
    assert!(file.check(b"abc", 2).is_err());
    assert!(file.check(b"abd", 3).is_err());
    assert!(file.check(b"ab", 3).is_err());
    assert!(serde_json::from_str::<Request>(
        r#"{"op":"send","file":{"bytes":0,"sha256":""},"path":"x"}"#
    )
    .is_err());
    assert!(serde_json::from_str::<Request>(r#"{"op":"exec","cmd":"x"}"#).is_err());
}

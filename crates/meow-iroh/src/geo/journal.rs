//! One file per authorized diagnostic. A missing final line is an unresolved
//! attempt, including on cancellation or process loss. Never replay a dial.
use super::{observability_now_ms, GeoError, GeoLease, Result};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File},
    io::{self, Write},
    path::Path,
};

fn append(file: &mut File, row: &serde_json::Value) -> io::Result<()> {
    writeln!(file, "{row}")?;
    file.sync_all()
}

pub(super) struct Attempt {
    file: File,
    trace: String,
}

impl Attempt {
    pub(super) async fn start(dir: &Path, trace: &str, lease: &GeoLease) -> Result<Self> {
        let dir = dir.to_owned();
        let trace = trace.to_owned();
        let row = json!({
            "version":1, "service":"geo_probe", "trace":trace, "country":lease.country,
            "family":lease.family, "at_ms":observability_now_ms(), "expires_ms":lease.expires_ms,
            "epoch":hex::encode(Sha256::digest(&lease.egress_epoch)),
            "evidence":hex::encode(Sha256::digest(&lease.evidence_id)),
            "credit_enabled": false
        });
        tokio::task::spawn_blocking(move || -> io::Result<Self> {
            let meta = fs::symlink_metadata(&dir)?;
            if !dir.is_absolute() || !meta.is_dir() {
                return Err(io::ErrorKind::InvalidInput.into());
            }
            let mut opts = File::options();
            opts.create_new(true).write(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
                if meta.mode() & 0o077 != 0 {
                    return Err(io::ErrorKind::PermissionDenied.into());
                }
                opts.mode(0o600);
            }
            let mut file = opts.open(dir.join(format!("{trace}.jsonl")))?;
            append(&mut file, &row)?;
            #[cfg(unix)]
            File::open(dir)?.sync_all()?;
            Ok(Self { file, trace })
        })
        .await
        .map_err(|_| GeoError::Unavailable)?
        .map_err(|_| GeoError::Unavailable)
    }

    pub(super) async fn finish(mut self, error: Option<&GeoError>) -> Result<()> {
        let row = json!({
            "version":1, "trace":self.trace, "at_ms":observability_now_ms(),
            "outcome":error.map_or_else(|| "verified".to_owned(), ToString::to_string),
            "echo_bytes":if error.is_none() {32} else {0}, "credit_enabled":false
        });
        tokio::task::spawn_blocking(move || append(&mut self.file, &row))
            .await
            .map_err(|_| GeoError::Unavailable)?
            .map_err(|_| GeoError::Unavailable)
    }
}

//! Offline geo accounting rehearsal. Checkpoint can consult a local Unix witness.
use meow_billing::geo_ops::engine::{
    review, valid_country, valid_id, weekly, Batch, Result, MAX_ROWS,
};
use serde::Serialize;
use std::{io::Read, path::Path};

mod ops;
mod probes;

use probes::probes;

#[cfg(test)]
mod tests;

#[cfg(test)]
const DAY: u64 = 86_400_000;
fn load(path: &std::ffi::OsStr) -> Result<Batch> {
    let mut data = Vec::new();
    const MAX: u64 = 32 * 1024 * 1024;
    std::fs::File::open(path)
        .map_err(|_| "input")?
        .take(MAX + 1)
        .read_to_end(&mut data)
        .map_err(|_| "input")?;
    if data.len() as u64 > MAX {
        return Err("input_too_large");
    }
    serde_json::from_slice(&data).map_err(|_| "invalid_schema")
}
fn output(r: &impl Serialize, ok: bool) -> Result<bool> {
    println!("{}", serde_json::to_string_pretty(r).map_err(|_| "output")?);
    Ok(ok)
}
fn verified_review(
    root: &Path,
    path: &Path,
    socket: Option<&Path>,
) -> Result<meow_billing::geo_ops::Review> {
    use meow_billing::geo_ops::Review;
    use sha2::{Digest, Sha256};
    if !root.join("review.json").is_file() {
        return Err("missing journal");
    }
    let meta = path.symlink_metadata().map_err(|_| "key metadata")?;
    if !meta.is_file() {
        return Err("invalid account key file");
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if meta.permissions().mode() & 0o077 != 0 {
            return Err("private key file required");
        }
    }
    let value = std::fs::read_to_string(path).map_err(|_| "account key")?;
    let text = value.trim_end_matches(['\r', '\n']);
    if text.is_empty() {
        return Err("empty account key");
    }
    let secret = Sha256::digest(text.as_bytes()).into();
    match socket {
        Some(socket) => Review::open_witnessed(root, &secret, socket),
        None => Review::open(root, &secret),
    }
}
fn run_cli() -> Result<bool> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    match args.as_slice() {
        [op, root, key, rest @ ..] if (op == "checkpoint" || op == "last-digest") && rest.len() <= 1 => {
            let review=verified_review(Path::new(root),Path::new(key),rest.first().map(Path::new))?;
            let (seq,head)=review.checkpoint();
            if op=="last-digest" {
                let digest=review.last_digest().ok_or("no decisions")?;
                println!("seq={seq} head={head} digest={digest}");
            }else{
                println!("seq={seq} head={head}");
            }
            Ok(true)
        }
        [mode, path] if mode == "serve" || mode == "demo" => {
            ops::http::serve(Path::new(path), mode == "demo")
        }
        [mode, path] if mode == "probes" => {
            let r = probes(Path::new(path))?;
            output(&r, r.verified > 0 && r.incomplete == 0 && r.failed == 0)
        }
        [mode, path] if mode == "day" => {
            let r = review(load(path)?)?;
            output(&r, r.status == "matched")
        }
        [mode, days @ ..] if mode == "week" && days.len() == 7 => {
            let r = weekly(days.iter().map(|p| load(p)))?;
            output(&r, r.status == "matched")
        }
        _ => Err(
            "usage: geo_review checkpoint|last-digest DIR KEYFILE [SOCKET] | day FILE | week DAY1 ... DAY7 | probes DIR | serve DIR | demo DIR",
        ),
    }
}
fn main() -> std::process::ExitCode {
    match run_cli() {
        Ok(true) => std::process::ExitCode::SUCCESS,
        Ok(false) => std::process::ExitCode::from(2),
        Err(reason) => {
            eprintln!("{reason}");
            std::process::ExitCode::FAILURE
        }
    }
}

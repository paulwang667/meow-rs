//! Offline geo accounting rehearsal. Only serve/demo bind a loopback socket.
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
fn run_cli() -> Result<bool> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    match args.as_slice() {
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
            "usage: geo_review day FILE | week DAY1 ... DAY7 | probes DIR | serve DIR | demo DIR",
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

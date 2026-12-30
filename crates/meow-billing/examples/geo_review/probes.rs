//! Read-only restart review of non-billable P2 echo attempts.
use super::{valid_country, Result, MAX_ROWS};
use serde::{Deserialize, Serialize};
use std::{fs, path::Path};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Begin {
    version: u8,
    trace: String,
    service: String,
    country: String,
    family: u8,
    at_ms: u64,
    expires_ms: u64,
    epoch: String,
    evidence: String,
    credit_enabled: bool,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct End {
    version: u8,
    trace: String,
    at_ms: u64,
    outcome: String,
    echo_bytes: u8,
    credit_enabled: bool,
}
#[derive(Default, Serialize)]
pub(super) struct Totals {
    pub verified: usize,
    pub incomplete: usize,
    pub failed: usize,
    credit_enabled: bool,
}
fn is_hex(id: &str, n: usize) -> bool {
    id.len() == n
        && id
            .bytes()
            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
}
pub(super) fn probes(dir: &Path) -> Result<Totals> {
    let mut totals = Totals::default();
    for (i, item) in fs::read_dir(dir)
        .map_err(|_| "audit_directory")?
        .enumerate()
    {
        let entry = item.map_err(|_| "audit_entry")?;
        if i >= MAX_ROWS
            || !entry.file_type().is_ok_and(|t| t.is_file())
            || !entry.metadata().is_ok_and(|m| m.len() <= 4096)
        {
            return Err("invalid_file");
        }
        let text = fs::read_to_string(entry.path()).map_err(|_| "audit_read")?;
        if !text.ends_with('\n') {
            return Err("truncated_record");
        }
        let mut rows = text.lines();
        let a: Begin = serde_json::from_str(rows.next().ok_or("missing_start")?)
            .map_err(|_| "invalid_start")?;
        if a.version != 1
            || a.service != "geo_probe"
            || a.credit_enabled
            || !valid_country(&a.country)
            || !matches!(a.family, 4 | 6)
            || a.expires_ms <= a.at_ms
            || a.expires_ms - a.at_ms > meow_common::geo::TTL_MS
            || !is_hex(&a.trace, 32)
            || !is_hex(&a.epoch, 64)
            || !is_hex(&a.evidence, 64)
            || entry.file_name().to_str() != Some(&format!("{}.jsonl", a.trace))
        {
            return Err("invalid_attempt");
        }
        let Some(row) = rows.next() else {
            totals.incomplete += 1;
            continue;
        };
        let b: End = serde_json::from_str(row).map_err(|_| "invalid_end")?;
        if rows.next().is_some()
            || b.trace != a.trace
            || b.version != 1
            || b.credit_enabled
            || b.at_ms < a.at_ms
        {
            return Err("invalid_result");
        }
        match (b.outcome.as_str(), b.echo_bytes) {
            ("verified", 32) if b.at_ms <= a.expires_ms => totals.verified += 1,
            ("geo_transport_failure" | "geo_revoked" | "geo_snapshot_unavailable", 0) => {
                totals.failed += 1;
            }
            _ => return Err("invalid_outcome"),
        }
    }
    Ok(totals)
}

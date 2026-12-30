//! Offline geo accounting rehearsal. Only serve/demo bind a loopback socket.
use meow_billing::{points, MIN_BILLABLE_BYTES};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    io::Read,
    path::Path,
};

mod ops;
mod probes;
mod week;
use probes::probes;
use week::weekly;
#[cfg(test)]
mod tests;

type Result<T> = std::result::Result<T, &'static str>;
const DAY: u64 = 86_400_000;
const MAX_ROWS: usize = 100_000;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Batch {
    required_terms: String,
    version: u8,
    day_start_ms: u64,
    regions: Vec<Rate>,
    supply: Vec<Supply>,
    events: Vec<Event>,
    statement: Vec<Line>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Rate {
    country: String,
    rate_version: u32,
    consumer_per_mib: u32,
    provider_per_mib: u32,
    limit: i64,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Supply {
    epoch: String,
    evidence: String,
    country: String,
    exit: String,
    from_ms: u64,
    to_ms: u64,
}

#[derive(Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum Service {
    Geo,
}
#[derive(Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum Outcome {
    Delivered,
    Failed,
    Cancelled,
}
#[derive(Deserialize)]
struct Event {
    at_ms: u64,
    #[serde(flatten)]
    op: Op,
}

#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
enum Op {
    Reserve {
        service: Service,
        trace: String,
        country: String,
        exit: String,
        epoch: String,
        evidence: String,
        expires_ms: u64,
        consent: bool,
        terms: String,
        hold: i64,
    },
    Close {
        trace: String,
        country: String,
        epoch: String,
        evidence: String,
        outcome: Outcome,
        bytes: u64,
    },
    Miss {
        country: String,
        trace: String,
    },
    Pause {
        exit: String,
    },
    Revoke {
        exit: String,
    },
    Stop {
        exit: String,
    },
    Dispute {
        trace: String,
    },
}

#[derive(Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Line {
    service: Service,
    trace: String,
    country: String,
    exit: String,
    epoch: String,
    evidence: String,
    rate_version: u32,
    hold: i64,
    debit: i64,
    credit: i64,
    fee: i64,
    release: i64,
    rated_bytes: u64,
}

#[derive(Default, Serialize)]
struct Region {
    requests: u64,
    fulfilled: u64,
    complaints: u64,
    exit_ms: u64,
    delivered_bytes: u64,
    provider_points: i64,
    consumer_points: i64,
    fulfillment_bps: Option<u64>,
    provider_points_per_gib: Option<u128>,
    p95_ms: Option<u64>,
    #[serde(skip)]
    latencies: Vec<u64>,
}
#[derive(Serialize)]
struct Report {
    status: &'static str,
    credit_enabled: bool,
    day_start_ms: u64,
    issues: BTreeMap<&'static str, usize>,
    expected: Vec<Line>,
    differences: Vec<serde_json::Value>,
    open_holds: BTreeMap<String, i64>,
    regions: BTreeMap<String, Region>,
}
impl Report {
    fn flag(&mut self, reason: &'static str) {
        self.status = "hold";
        *self.issues.entry(reason).or_default() += 1;
    }
}

fn valid_id(id: &str) -> bool {
    (1..=64).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}
fn valid_country(cc: &str) -> bool {
    cc.len() == 2
        && include_str!("../../../../deploy/controller/geo-shadow/countries.txt")
            .split_whitespace()
            .any(|c| c == cc)
}

#[derive(Default)]
struct SupplyIndex {
    // Multiple observations of a shared exit are merged, never summed twice.
    windows: BTreeMap<String, Vec<Supply>>,
}
impl SupplyIndex {
    fn build(
        mut rows: Vec<Supply>,
        start: u64,
        end: u64,
        regions: &BTreeMap<String, Region>,
    ) -> Result<Self> {
        rows.sort_unstable_by_key(|row| row.from_ms);
        let mut index = Self::default();
        for row in rows {
            if !valid_id(&row.epoch)
                || !valid_id(&row.evidence)
                || !valid_id(&row.exit)
                || !regions.contains_key(&row.country)
                || row.from_ms < start
                || row.to_ms > end
                || row.to_ms <= row.from_ms
            {
                return Err("invalid_supply");
            }
            let windows = index.windows.entry(row.exit.clone()).or_default();
            if let Some(prev) = windows.last_mut() {
                if prev.country != row.country {
                    return Err("ambiguous_exit");
                }
                if prev.to_ms >= row.from_ms
                    && prev.epoch == row.epoch
                    && prev.evidence == row.evidence
                {
                    prev.to_ms = prev.to_ms.max(row.to_ms);
                    continue;
                }
                if prev.to_ms > row.from_ms {
                    return Err("overlapping_evidence");
                }
            }
            windows.push(row);
        }
        Ok(index)
    }
    fn until(
        &self,
        exit: &str,
        country: &str,
        epoch: &str,
        evidence: &str,
        at: u64,
    ) -> Option<u64> {
        let windows = self.windows.get(exit)?;
        let i = windows.partition_point(|w| w.from_ms <= at);
        let row = windows.get(i.checked_sub(1)?)?;
        (row.country == country && row.epoch == epoch && row.evidence == evidence && row.to_ms > at)
            .then_some(row.to_ms)
    }
}

struct Pending {
    line: Line,
    start: u64,
    until: u64,
    expires_ms: u64,
    terms: String,
    consumer: u32,
    provider: u32,
}

fn review(batch: Batch) -> Result<Report> {
    review_day(batch, &mut BTreeMap::new(), false)
}

// Only the immediately following day can finish a lease (maximum 30 seconds).
fn review_day(
    batch: Batch,
    carry: &mut BTreeMap<String, Pending>,
    allow_carry: bool,
) -> Result<Report> {
    let start = batch.day_start_ms;
    let end = start.checked_add(DAY).ok_or("invalid_window")?;
    if !valid_id(&batch.required_terms)
        || batch.version != 1
        || !start.is_multiple_of(DAY)
        || batch.regions.is_empty()
        || batch.events.len() > MAX_ROWS
        || batch.supply.len() > MAX_ROWS
        || batch.statement.len() > MAX_ROWS
    {
        return Err("invalid_batch");
    }
    let mut report = Report {
        status: "matched",
        credit_enabled: false,
        day_start_ms: start,
        issues: BTreeMap::new(),
        expected: vec![],
        differences: vec![],
        open_holds: BTreeMap::new(),
        regions: BTreeMap::new(),
    };
    let mut rates = BTreeMap::new();
    let mut available = BTreeMap::new();
    for rate in batch.regions {
        if !valid_country(&rate.country)
            || rates.contains_key(&rate.country)
            || rate.rate_version == 0
            || rate.provider_per_mib == 0
            || rate.provider_per_mib > rate.consumer_per_mib
            || rate.consumer_per_mib > 1_000_000
            || rate.limit <= 0
        {
            return Err("invalid_rate");
        }
        report
            .regions
            .insert(rate.country.clone(), Region::default());
        available.insert(rate.country.clone(), rate.limit);
        rates.insert(rate.country.clone(), rate);
    }
    let supply = SupplyIndex::build(batch.supply, start, end, &report.regions)?;
    let mut seen = BTreeSet::new();
    let mut open = BTreeMap::new();
    for (trace, mut pending) in std::mem::take(carry) {
        let l = &pending.line;
        let until = supply.until(&l.exit, &l.country, &l.epoch, &l.evidence, start);
        if pending.terms != batch.required_terms || pending.until != start || until.is_none() {
            report.flag("carry_invalid");
            report.open_holds.insert(trace, l.hold);
            continue;
        }
        pending.until = pending.expires_ms.min(until.unwrap());
        seen.insert(trace.clone());
        report.regions.get_mut(&l.country).unwrap().requests += 1;
        open.insert(trace, pending);
    }
    let mut stopped = BTreeMap::new();
    let mut disputes = BTreeSet::new();
    let mut completed = BTreeMap::new();
    let mut previous = start;
    if batch.events.is_empty() {
        report.flag("no_events");
    }
    for Event { at_ms: at, op } in batch.events {
        if at < previous || at >= end {
            return Err("invalid_event_order");
        }
        previous = at;
        match op {
            Op::Miss { country, trace } => {
                if !valid_id(&trace) || !seen.insert(trace) {
                    report.flag("invalid_or_duplicate_trace");
                    continue;
                }
                report
                    .regions
                    .get_mut(&country)
                    .ok_or("outside_region")?
                    .requests += 1;
            }
            Op::Reserve {
                service,
                trace,
                country,
                exit,
                epoch,
                evidence,
                expires_ms,
                consent,
                terms,
                hold,
            } => {
                if !valid_id(&trace) || !seen.insert(trace.clone()) {
                    report.flag("invalid_or_duplicate_trace");
                    continue;
                }
                let rate = rates.get(&country).ok_or("outside_region")?;
                report.regions.get_mut(&country).unwrap().requests += 1;
                let Some(until) = supply.until(&exit, &country, &epoch, &evidence, at) else {
                    report.flag("unverified_path");
                    continue;
                };
                if !consent
                    || terms != batch.required_terms
                    || stopped.contains_key(&exit)
                    || !valid_id(&epoch)
                    || !valid_id(&evidence)
                    || expires_ms <= at
                    || expires_ms - at > meow_common::geo::TTL_MS
                {
                    report.flag("ineligible");
                    continue;
                }
                let balance = available.get_mut(&country).unwrap();
                if hold <= 0 || hold > *balance {
                    report.flag("limit");
                    continue;
                }
                *balance -= hold;
                let line = Line {
                    service,
                    trace: trace.clone(),
                    country,
                    exit,
                    epoch,
                    evidence,
                    rate_version: rate.rate_version,
                    hold,
                    release: hold,
                    debit: 0,
                    credit: 0,
                    fee: 0,
                    rated_bytes: 0,
                };
                open.insert(
                    trace,
                    Pending {
                        line,
                        start: at,
                        until: until.min(expires_ms),
                        expires_ms,
                        terms,
                        consumer: rate.consumer_per_mib,
                        provider: rate.provider_per_mib,
                    },
                );
            }
            Op::Close {
                trace,
                country,
                epoch,
                evidence,
                outcome,
                bytes,
            } => {
                let Some(Pending {
                    mut line,
                    start: begin,
                    until,
                    consumer,
                    provider,
                    ..
                }) = open.remove(&trace)
                else {
                    report.flag("unmatched_close");
                    continue;
                };

                if line.country != country
                    || line.epoch != epoch
                    || line.evidence != evidence
                    || at > until
                    || (stopped.contains_key(&line.exit) && outcome == Outcome::Delivered)
                {
                    report.flag("invalid_delivery");
                } else if outcome == Outcome::Delivered && bytes >= MIN_BILLABLE_BYTES {
                    let debit = points(bytes, consumer.into());
                    let credit = points(bytes, provider.into());
                    if debit > line.hold {
                        report.flag("over_hold");
                    } else {
                        line.rated_bytes = bytes;
                        line.debit = debit;
                        line.credit = credit;
                        line.fee = debit - credit;
                        line.release -= debit;
                        let region = report.regions.get_mut(&country).unwrap();
                        region.fulfilled += 1;
                        region.latencies.push(at - begin);
                        region.delivered_bytes = region
                            .delivered_bytes
                            .checked_add(bytes)
                            .ok_or("byte_overflow")?;
                        region.provider_points = region
                            .provider_points
                            .checked_add(credit)
                            .ok_or("amount_overflow")?;
                        region.consumer_points = region
                            .consumer_points
                            .checked_add(debit)
                            .ok_or("amount_overflow")?;
                    }
                } else if outcome != Outcome::Delivered && bytes != 0 {
                    report.flag("partial_delivery_needs_review");
                }
                if begin >= start {
                    *available.get_mut(&line.country).unwrap() += line.release;
                }
                completed.insert(trace, line.country.clone());
                report.expected.push(line);
            }
            Op::Pause { exit } | Op::Revoke { exit } | Op::Stop { exit } => {
                if !supply.windows.contains_key(&exit) {
                    return Err("unknown_exit");
                }
                stopped.entry(exit).or_insert(at);
            }
            Op::Dispute { trace } => {
                let Some(country) = completed.get(&trace) else {
                    report.flag("unmatched_dispute");
                    continue;
                };
                if disputes.insert(trace) {
                    report.regions.get_mut(country).unwrap().complaints += 1;
                    report.flag("disputed");
                } else {
                    report.flag("duplicate_dispute");
                }
            }
        }
    }
    for (trace, pending) in open {
        if allow_carry
            && pending.start >= start
            && pending.until == end
            && pending.expires_ms > end
            && !stopped.contains_key(&pending.line.exit)
        {
            // A fulfilled request is counted on the completion day only.
            report
                .regions
                .get_mut(&pending.line.country)
                .unwrap()
                .requests -= 1;
            carry.insert(trace, pending);
            continue;
        }
        report.open_holds.insert(trace, pending.line.hold);
        report.flag("unclosed_hold");
    }
    let mut actual = BTreeMap::new();
    for line in batch.statement {
        if !valid_id(&line.trace)
            || !valid_id(&line.exit)
            || !valid_id(&line.evidence)
            || !valid_id(&line.epoch)
            || !valid_country(&line.country)
        {
            return Err("invalid_statement");
        }
        if let Some(duplicate) = actual.insert(line.trace.clone(), line) {
            report
                .differences
                .push(serde_json::json!({"trace":duplicate.trace,"reason":"duplicate_statement"}));
            report.flag("duplicate_statement");
        }
    }
    for i in 0..report.expected.len() {
        let row = &report.expected[i];
        let observed = actual.remove(&row.trace);
        if observed.as_ref() != Some(row) {
            let mut diff = serde_json::json!({"trace":row.trace,"reason":"missing_statement"});
            if let Some(observed) = observed {
                let expected = serde_json::json!(row);
                let actual = serde_json::json!(observed);
                diff["reason"] = "statement_mismatch".into();
                for (key, value) in expected.as_object().unwrap() {
                    if value != &actual[key] {
                        diff["fields"][key] = serde_json::json!([value, actual[key]]);
                    }
                }
            }
            report.differences.push(diff);
            report.flag("statement_mismatch");
        }
    }
    for trace in actual.keys() {
        report
            .differences
            .push(serde_json::json!({"trace":trace,"reason":"extra_statement"}));
        report.flag("extra_statement");
    }
    for (exit, windows) in supply.windows {
        let cutoff = stopped.get(&exit).copied().unwrap_or(end);
        for row in windows {
            report.regions.get_mut(&row.country).unwrap().exit_ms +=
                row.to_ms.min(cutoff).saturating_sub(row.from_ms);
        }
    }
    for region in report.regions.values_mut() {
        region.fulfillment_bps = (region.fulfilled * 10_000).checked_div(region.requests);
        region.provider_points_per_gib =
            ((region.provider_points as u128) << 30).checked_div(region.delivered_bytes.into());
        region.latencies.sort_unstable();
        if !region.latencies.is_empty() {
            region.p95_ms = Some(region.latencies[(region.latencies.len() * 95).div_ceil(100) - 1]);
        }
    }
    Ok(report)
}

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

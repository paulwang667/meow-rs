use super::*;

#[derive(Serialize)]
pub(super) struct Week {
    pub status: &'static str,
    credit_enabled: bool,
    days: Vec<DaySummary>,
}
#[derive(Serialize)]
struct DaySummary {
    day_start_ms: u64,
    issues: BTreeMap<&'static str, usize>,
    regions: BTreeMap<String, Region>,
    differences: Vec<serde_json::Value>,
    carry_in: usize,
    carry_out: usize,
}

/// Fold raw daily inputs, never trust a caller-supplied "matched" flag.
/// Retain only aggregate statistics and the cross-day idempotency keys.
pub(super) fn weekly(days: impl Iterator<Item = Result<Batch>>) -> Result<Week> {
    let mut carry = BTreeMap::new();
    let mut previous = None;
    let mut seen = BTreeSet::new();
    let mut rates = BTreeMap::new();
    let mut week = Week {
        status: "matched",
        credit_enabled: false,
        days: vec![],
    };
    for item in days {
        let batch = item?;
        let start = batch.day_start_ms;
        if week.days.len() >= 7 || previous.is_some_and(|next| next != start) {
            return Err("nonconsecutive_days");
        }
        previous = start.checked_add(DAY);
        let mut repeated = false;
        for event in &batch.events {
            if let Op::Reserve { trace, .. } | Op::Miss { trace, .. } = &event.op {
                if !valid_id(trace) {
                    return Err("invalid_trace");
                }
                repeated |= !seen.insert(trace.clone());
            }
        }
        let mut changed = false;
        for rate in &batch.regions {
            let key = (rate.country.clone(), rate.rate_version);
            let price = (rate.consumer_per_mib, rate.provider_per_mib);
            changed |= *rates.entry(key).or_insert(price) != price;
        }
        let carry_in = carry.len();
        let mut report = review_day(batch, &mut carry, week.days.len() < 6)?;
        if repeated {
            report.flag("trace_reused_in_window");
        }
        if changed {
            report.flag("rate_version_changed");
        }
        if !report.expected.iter().any(|line| line.debit > 0) {
            report.flag("no_rated_traffic");
        }
        if report.status != "matched" {
            week.status = "hold";
        }
        week.days.push(DaySummary {
            day_start_ms: start,
            carry_in,
            carry_out: carry.len(),
            issues: report.issues,
            differences: report.differences,
            regions: report.regions,
        });
    }
    if week.days.len() != 7 {
        return Err("expected_seven_days");
    }
    Ok(week)
}

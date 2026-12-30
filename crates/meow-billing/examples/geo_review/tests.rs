use super::*;
use serde_json::{json, Value};

pub(super) fn fixture() -> Value {
    serde_json::from_str(include_str!(
        "../../../../docs/runbooks/geo-review-sample.json"
    ))
    .unwrap()
}
fn run(input: Value) -> Value {
    let result = review(serde_json::from_value(input).unwrap()).unwrap();
    serde_json::to_value(result).unwrap()
}

#[test]
fn matched_release_and_region_metrics() {
    let report = run(fixture());
    assert_eq!(report["status"], "matched");
    assert_eq!(report["credit_enabled"], false);
    let r = &report["regions"]["SG"];
    assert_eq!(r["requests"], 2);
    assert_eq!(r["fulfilled"], 1);
    assert_eq!(r["fulfillment_bps"], 5000);
    assert_eq!(r["exit_ms"], 3600000); // same public alias, overlapping evidence
    assert_eq!(r["provider_points_per_gib"], 7168);
    assert_eq!(r["p95_ms"], 1000);
    assert_eq!(
        report["regions"]["JP"]["provider_points_per_gib"],
        Value::Null
    );
    let line = &report["expected"][0];
    assert_eq!(line["release"], 10);
    assert_eq!(line["debit"], 10);
    assert_eq!(line["credit"], 7);
    assert_eq!(line["fee"], 3);
    assert_eq!(line["rate_version"], 1);
}

#[test]
fn stale_cross_region_and_unapproved_never_settle() {
    for (field, value) in [
        ("consent", json!(false)),
        ("country", json!("JP")),
        ("expires_ms", json!(1001)),
        ("epoch", json!("changed")),
        ("evidence", json!("other")),
    ] {
        let mut batch = fixture();
        batch["events"][0][field] = value;
        let r = run(batch);
        assert_eq!(r["status"], "hold", "{field}");
        assert!(r["expected"]
            .as_array()
            .unwrap()
            .iter()
            .all(|e| e["credit"] == 0));
    }
    for name in ["geo_probe", "internal", "residential"] {
        let mut batch = fixture();
        batch["events"][0]["service"] = json!(name);
        assert!(serde_json::from_value::<Batch>(batch).is_err());
    }
}

#[test]
fn pauses_cap_and_disputes_hold_review() {
    for action in ["pause", "revoke", "stop"] {
        let mut batch = fixture();
        batch["events"]
            .as_array_mut()
            .unwrap()
            .insert(1, json!({"op":action,"at_ms":1500,"exit":"sg1"}));
        let r = run(batch);
        assert_eq!(r["status"], "hold");
        assert_eq!(r["expected"][0]["release"], 20);
        assert_eq!(r["expected"][0]["debit"], 0);
    }
    let mut batch = fixture();
    batch["regions"][0]["limit"] = json!(19);
    assert_eq!(run(batch)["status"], "hold");
    let mut batch = fixture();
    batch["events"]
        .as_array_mut()
        .unwrap()
        .push(json!({"op":"dispute","at_ms":6000,"trace":"t1"}));
    let report = run(batch);
    assert_eq!(report["status"], "hold");
    assert_eq!(report["regions"]["SG"]["complaints"], 1);
}

#[test]
fn restart_retry_and_mismatched_ledger_are_detected() {
    let mut batch = fixture();
    let duplicate = batch["events"][1].clone();
    batch["events"].as_array_mut().unwrap().insert(2, duplicate);
    let r = run(batch);
    assert_eq!(r["status"], "hold");
    assert_eq!(r["expected"].as_array().unwrap().len(), 1);
    for field in [
        "trace",
        "epoch",
        "evidence",
        "rate_version",
        "credit",
        "release",
    ] {
        let mut batch = fixture();
        batch["statement"][0][field] = if matches!(field, "trace" | "epoch" | "evidence") {
            json!("other")
        } else {
            json!(12)
        };
        assert_eq!(run(batch)["status"], "hold", "{field}");
    }
    let mut batch = fixture();
    batch["events"].as_array_mut().unwrap().remove(1);
    assert_eq!(run(batch)["status"], "hold");
}

#[test]
fn interrupted_or_malformed_probe_is_never_verified() {
    let tmp = tempfile::tempdir().unwrap();
    let t = "1".repeat(32);
    let path = tmp.path().join(format!("{t}.jsonl"));
    let start = json!({"version":1,"trace":t,"service":"geo_probe","country":"SG","family":4,
        "at_ms":1000,"expires_ms":9000,"epoch":"a".repeat(64),"evidence":"b".repeat(64),"credit_enabled":false});
    let mut end = json!({"version":1,"trace":t,"at_ms":2000,"echo_bytes":32,"outcome":"verified","credit_enabled":false});
    std::fs::write(&path, format!("{start}\n")).unwrap();
    assert_eq!(probes(tmp.path()).unwrap().incomplete, 1);
    std::fs::write(&path, format!("{start}\n{end}\n")).unwrap();
    assert_eq!(probes(tmp.path()).unwrap().verified, 1);
    end["credit_enabled"] = json!(true);
    std::fs::write(&path, format!("{start}\n{end}\n")).unwrap();
    assert!(probes(tmp.path()).is_err());
}

#[test]
fn seven_day_review_requires_distinct_days_traces_and_consistent_rates() {
    fn days() -> Vec<Value> {
        (0..7)
            .map(|n| {
                let mut d = fixture();
                d["day_start_ms"] = json!(n * DAY);
                for group in ["events", "supply", "statement"] {
                    for item in d[group].as_array_mut().unwrap() {
                        for field in ["at_ms", "expires_ms", "from_ms", "to_ms"] {
                            if let Some(v) = item[field].as_u64() {
                                item[field] = json!(v + n * DAY);
                            }
                        }
                        if let Some(t) = item["trace"].as_str() {
                            item["trace"] = json!(format!("{t}-{n}"));
                        }
                    }
                }
                d
            })
            .collect()
    }
    let check = |data: Vec<Value>| {
        weekly(
            data.into_iter()
                .map(|d| Ok(serde_json::from_value(d).unwrap())),
        )
    };
    assert_eq!(check(days()).unwrap().status, "matched");
    let mut d = days();
    d.remove(4);
    assert!(check(d).is_err());
    let mut d = days();
    d[6]["events"][2]["trace"] = json!("t2-1");
    assert_eq!(check(d).unwrap().status, "hold");
    let mut d = days();
    d[6]["regions"][1]["consumer_per_mib"] = json!(14);
    assert_eq!(check(d).unwrap().status, "hold");
    let mut d = days();
    d[4]["statement"][0]["fee"] = json!(6);
    assert_eq!(check(d).unwrap().status, "hold");
}

#[test]
fn concurrent_holds_cannot_exceed_limit_or_double_release() {
    let mut d = fixture();
    d["regions"][0]["limit"] = json!(30);
    let mut next = d["events"][0].clone();
    next["trace"] = json!("other");
    d["events"].as_array_mut().unwrap().insert(1, next);
    assert_eq!(run(d)["issues"]["limit"], 1);
    let mut d = fixture();
    d["events"][1]["bytes"] = json!(3 * 1048576);
    let r = run(d);
    assert_eq!(r["issues"]["over_hold"], 1);
    assert_eq!(r["expected"][0]["release"], 20);
    let mut d = fixture();
    let line = d["statement"][0].clone();
    d["statement"].as_array_mut().unwrap().push(line);
    assert_eq!(run(d)["issues"]["duplicate_statement"], 1);
}

#[test]
fn malformed_input_fails_closed_and_open_holds_are_identified() {
    for key in ["credit_enabled", "ip", "operator"] {
        let mut d = fixture();
        d["events"][0][key] = json!("unexpected");
        assert!(serde_json::from_value::<Batch>(d).is_err());
    }
    let mut d = fixture();
    d["events"].as_array_mut().unwrap().remove(1);
    let r = run(d);
    assert_eq!(r["open_holds"]["t1"], 20);
    assert_eq!(r["status"], "hold");
}

#[test]
fn matching_events_cannot_invent_a_new_evidence_or_consent_version() {
    for field in ["evidence", "epoch"] {
        let mut d = fixture();
        d["events"][0][field] = json!("other");
        d["events"][1][field] = json!("other");
        d["statement"][0][field] = json!("other");
        assert_eq!(run(d)["status"], "hold");
    }
    let mut d = fixture();
    d["events"][0]["terms"] = json!("old");
    assert_eq!(run(d)["status"], "hold");
}

#[test]
fn old_evidence_cannot_extend_over_a_new_epoch() {
    let mut d = fixture();
    d["supply"][0]["to_ms"] = json!(1500);
    d["supply"][1]["from_ms"] = json!(1500);
    d["supply"][1]["epoch"] = json!("e2");
    assert_eq!(run(d)["status"], "hold");
}

#[test]
fn midnight_preserves_rate_and_never_tops_up_next_day() {
    let mut a = fixture();
    a["supply"][1]["to_ms"] = json!(DAY);
    a["events"][0]["at_ms"] = json!(DAY - 1000);
    a["events"][0]["expires_ms"] = json!(DAY + 4000);
    a["events"].as_array_mut().unwrap().truncate(1);
    a["statement"] = json!([]);
    let mut b = fixture();
    b["day_start_ms"] = json!(DAY);
    b["events"] = json!([b["events"][1]]);
    b["events"][0]["at_ms"] = json!(DAY + 500);
    b["supply"] = json!([b["supply"][0]]);
    b["supply"][0]["from_ms"] = json!(DAY);
    b["supply"][0]["to_ms"] = json!(DAY + 10000);
    b["regions"][0]["rate_version"] = json!(4);
    b["regions"][0]["consumer_per_mib"] = json!(20);
    b["regions"][0]["limit"] = json!(1);
    let check = |b: Value| {
        let mut carry = BTreeMap::new();
        let first =
            review_day(serde_json::from_value(a.clone()).unwrap(), &mut carry, true).unwrap();
        assert_eq!(first.status, "matched");
        assert_eq!(carry.len(), 1);
        let second = review_day(serde_json::from_value(b).unwrap(), &mut carry, false).unwrap();
        assert!(carry.is_empty());
        second
    };
    assert_eq!(check(b.clone()).status, "matched");
    let mut changed = b.clone();
    changed["supply"][0]["epoch"] = json!("other");
    assert_eq!(check(changed).status, "hold");
    let mut late = b.clone();
    late["events"][0]["at_ms"] = json!(DAY + 5000);
    assert_eq!(check(late).status, "hold");
    let mut extra = a["events"][0].clone();
    extra["trace"] = json!("t4");
    extra["hold"] = json!(2);
    extra["at_ms"] = json!(DAY + 600);
    b["events"].as_array_mut().unwrap().push(extra);
    assert_eq!(check(b).issues["limit"], 1);
}

#[test]
fn report_shows_trace_and_fields_for_an_operator() {
    let mut batch = fixture();
    batch["statement"][0]["credit"] = json!(6);
    let report = run(batch);
    assert_eq!(report["differences"][0]["trace"], "t1");
    assert_eq!(report["differences"][0]["fields"]["credit"], json!([7, 6]));
}

use super::*;
use serde_json::{json, Value};

pub(super) fn fixture() -> Value {
    serde_json::from_str(include_str!(
        "../../../../docs/runbooks/geo-review-sample.json"
    ))
    .unwrap()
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

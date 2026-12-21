//! SEC-03: append-only audit log (spec §8).
//!
//! Every mutating action records `(actor, action, target, timestamp, diff,
//! result)`. The log is append-only: entries can be read but never edited or
//! removed through the API. It is bounded to avoid unbounded growth in a
//! long-running control plane (oldest entries are evicted first).
//!
//! Redaction: subscription URLs carry tokens, and config diffs may contain
//! `secret`/`token`/`password` fields. [`redact_json`] replaces values under
//! those keys with a fixed marker and strips credentials from URL values, so
//! no secret ever reaches the audit log.

use std::sync::Mutex;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

/// Maximum retained audit entries.
pub const AUDIT_CAPACITY: usize = 4096;

/// Marker written in place of a redacted value.
pub const REDACTED: &str = "***REDACTED***";

/// One append-only audit record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEntry {
    pub ts_ms: u64,
    /// Principal id that performed the action.
    pub actor: String,
    /// Action verb, e.g. `instance.register`, `instance.remove`.
    pub action: String,
    /// Target of the action (instance id, group, etc.).
    pub target: String,
    /// Redacted JSON diff/payload, if any.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub diff: Option<Value>,
    /// `ok` or an error class.
    pub result: String,
}

/// Append-only, bounded audit log.
#[derive(Debug, Default)]
pub struct AuditLog {
    entries: Mutex<Vec<AuditEntry>>,
}

impl AuditLog {
    pub fn new() -> Self {
        Self::default()
    }

    /// Append one already-redacted entry. Returns false if the entry could
    /// not be recorded (poisoned lock) — callers may choose to fail closed.
    pub fn append(&self, entry: AuditEntry) -> bool {
        match self.entries.lock() {
            Ok(mut log) => {
                if log.len() == AUDIT_CAPACITY {
                    log.remove(0);
                }
                log.push(entry);
                true
            }
            Err(_) => false,
        }
    }

    /// Snapshot oldest-first.
    pub fn snapshot(&self) -> Vec<AuditEntry> {
        self.entries
            .lock()
            .map(|log| log.clone())
            .unwrap_or_default()
    }

    pub fn len(&self) -> usize {
        self.entries.lock().map_or(0, |l| l.len())
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// Keys whose values are always redacted (case-insensitive).
const SECRET_KEYS: &[&str] = &[
    "secret",
    "token",
    "password",
    "authorization",
    "api-key",
    "apikey",
];

fn is_secret_key(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    SECRET_KEYS.iter().any(|s| lower.contains(s))
}

/// Strip userinfo and query/fragment from a URL-like string, leaving only
/// scheme://host[:port]/path. This removes embedded tokens such as
/// `https://user:token@host/sub?token=...`.
fn redact_url(value: &str) -> String {
    let Some(scheme_end) = value.find("://") else {
        // Not a URL — could be a bare token; redact entirely.
        return REDACTED.into();
    };
    let rest = &value[scheme_end + 3..];
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    // Drop userinfo (everything before the last '@' in the authority).
    let host = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
    let tail = &rest[authority_end..];
    let path_end = tail.find(['?', '#']).unwrap_or(tail.len());
    format!("{}://{}{}", &value[..scheme_end], host, &tail[..path_end])
}

/// Recursively redact secret-bearing keys and URL credentials from a JSON
/// value. Used before writing any diff into the audit log.
pub fn redact_json(value: &Value) -> Value {
    match value {
        Value::Object(map) => {
            let mut out = Map::new();
            for (key, val) in map {
                if is_secret_key(key) {
                    out.insert(key.clone(), Value::String(REDACTED.into()));
                } else if let Some(s) = val.as_str() {
                    if s.contains("://") {
                        out.insert(key.clone(), Value::String(redact_url(s)));
                    } else {
                        out.insert(key.clone(), redact_json(val));
                    }
                } else {
                    out.insert(key.clone(), redact_json(val));
                }
            }
            Value::Object(out)
        }
        Value::Array(arr) => Value::Array(arr.iter().map(redact_json).collect()),
        Value::String(s) if s.contains("://") => Value::String(redact_url(s)),
        other => other.clone(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn audited_entry_is_readable() {
        let log = AuditLog::new();
        log.append(AuditEntry {
            ts_ms: 1,
            actor: "alice".into(),
            action: "instance.register".into(),
            target: "i-1".into(),
            diff: None,
            result: "ok".into(),
        });
        assert_eq!(log.len(), 1);
        assert_eq!(log.snapshot()[0].actor, "alice");
    }

    #[test]
    fn redacts_secret_keys_recursively() {
        let v = json!({
            "name": "i-1",
            "secret": "hunter2",
            "nested": { "token": "abc", "keep": 1 }
        });
        let out = redact_json(&v);
        assert_eq!(out["name"], "i-1");
        assert_eq!(out["secret"], REDACTED);
        assert_eq!(out["nested"]["token"], REDACTED);
        assert_eq!(out["nested"]["keep"], 1);
    }

    #[test]
    fn redacts_url_credentials() {
        let v = json!({ "url": "https://user:tok@sub.example.com/path?token=abc#frag" });
        let out = redact_json(&v);
        assert_eq!(out["url"], "https://sub.example.com/path");
    }

    #[test]
    fn redacts_array_elements() {
        let v = json!([{"password": "x"}, "https://u:p@host/x"]);
        let out = redact_json(&v);
        assert_eq!(out[0]["password"], REDACTED);
        assert_eq!(out[1], "https://host/x");
    }
}

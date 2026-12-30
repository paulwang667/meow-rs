use super::*;
use serde_json::json;
const A: &str = "sg-01";

fn setup() -> (tempfile::TempDir, Book) {
    let d = tempfile::tempdir().unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(d.path(), fs::Permissions::from_mode(0o700)).unwrap();
    }
    let book = Book::open(d.path()).unwrap();
    (d, book)
}
fn authorize(b: &mut Book, at: u64) {
    b.apply(
        at,
        A,
        A,
        Command::Consent {
            digest: terms_digest(),
        },
    )
    .unwrap();
    b.apply(at, "approver", A, Command::Approve { consent: 1 })
        .unwrap();
}
fn hold(trace: &str, points: i64) -> Command {
    Command::Reserve {
        trace: trace.into(),
        points,
        approval: 2,
    }
}
#[test]
fn receipt_must_match_owner_terms_revision_and_role() {
    let (_dir, mut b) = setup();
    assert!(b
        .apply(
            0,
            "viewer",
            A,
            Command::Consent {
                digest: terms_digest()
            }
        )
        .is_err());
    assert!(b
        .apply(
            0,
            A,
            A,
            Command::Consent {
                digest: "old".into()
            }
        )
        .is_err());
    assert!(b.apply(0, "gateway", A, hold("t1", 100)).is_err());
    b.apply(
        1,
        A,
        A,
        Command::Consent {
            digest: terms_digest(),
        },
    )
    .unwrap();
    assert!(b.apply(1, A, A, Command::Approve { consent: 1 }).is_err());
    assert!(b
        .apply(1, "approver", A, Command::Approve { consent: 0 })
        .is_err());
    b.apply(2, "approver", A, Command::Approve { consent: 1 })
        .unwrap();
    b.apply(3, "gateway", A, hold("t1", 100)).unwrap();
    b.apply(4, A, A, Command::Revoke).unwrap();
    assert_eq!(b.balance(A).unwrap()["hold"], 0);
    assert!(b.apply(5, "gateway", A, hold("t2", 100)).is_err());
    assert!(b
        .apply(5, "approver", A, Command::Approve { consent: 1 })
        .is_err());
}
#[test]
fn replay_reserve_release_freeze_and_no_settlement() {
    let (d, mut b) = setup();
    authorize(&mut b, 1);
    b.apply(2, "gateway", A, hold("a", 700)).unwrap();
    b.apply(3, "gateway", A, hold("a", 700)).unwrap();
    assert_eq!(b.balance(A).unwrap()["available"], 300);
    assert!(b.apply(4, "gateway", A, hold("a", 701)).is_err());
    assert!(b.apply(4, "gateway", A, hold("b", 301)).is_err());
    assert!(Book::open(d.path()).is_err());
    drop(b);
    let mut b = Book::open(d.path()).unwrap();
    assert_eq!(b.balance(A).unwrap()["hold"], 700);
    b.apply(
        5,
        "risk",
        A,
        Command::Freeze {
            case_id: "r1".into(),
        },
    )
    .unwrap();
    drop(b);
    let mut b = Book::open(d.path()).unwrap();
    assert_eq!(b.balance(A).unwrap()["available"], 0);
    assert_eq!(b.balance(A).unwrap()["hold"], 0);
    assert!(b.apply(6, "gateway", A, hold("b", 1)).is_err());
    assert!(b
        .apply(
            7,
            "risk",
            A,
            Command::Thaw {
                case_id: "other".into()
            }
        )
        .is_err());
    b.apply(
        8,
        "risk",
        A,
        Command::Thaw {
            case_id: "r1".into(),
        },
    )
    .unwrap();
    assert_eq!(b.balance(A).unwrap()["available"], 1000);
    assert!(b.apply(8, "gateway", A, hold("c", 1)).is_err());
    assert_eq!(b.ledger.counters().settled_events, 0);
}
#[test]
fn lease_expires_across_midnight_and_corruption_blocks_replay() {
    let (d, mut b) = setup();
    authorize(&mut b, DAY - 1001);
    b.apply(DAY - 1000, "gateway", A, hold("t1", 50)).unwrap();
    b.advance(DAY + 1000).unwrap();
    assert_eq!(b.balance(A).unwrap()["hold"], 50);
    b.advance(DAY + 29000).unwrap();
    assert_eq!(b.balance(A).unwrap()["hold"], 0);
    assert!(b.apply(DAY + 29001, "gateway", A, hold("t1", 50)).is_err());
    drop(b);
    let p = d.path().join("events.jsonl");
    let raw = std::fs::read_to_string(&p).unwrap();
    assert!(raw.contains(&terms_digest()));
    std::fs::write(&p, raw.replace("sg-01", "sg-02")).unwrap();
    assert!(Book::open(d.path()).is_err());
}
#[test]
fn no_credit_or_admin_fields() {
    for bad in [
        json!({"op":"finalize"}),
        json!({"op":"reserve","points":1,"approval":2,"trace":"a","credit_enabled":true}),
        json!({"op":"thaw","case_id":"r","role":"risk"}),
    ] {
        assert!(serde_json::from_value::<Command>(bad).is_err());
    }
}

#[tokio::test]
async fn http_permissions_and_reconciliation() {
    use axum::{
        body::{to_bytes, Body},
        http::Request,
    };
    use tower::ServiceExt;
    let (d, b) = setup();
    let app = http::router(b, d.path()).unwrap();
    let keys: std::collections::BTreeMap<String, String> =
        serde_json::from_slice(&fs::read(d.path().join("access.json")).unwrap()).unwrap();
    let call = |actor: &str, path: &str, body: Option<serde_json::Value>| {
        let mut builder = Request::builder()
            .uri(path)
            .header("Content-Type", "application/json");
        if let Some(k) = keys.get(actor) {
            builder = builder.header("Authorization", format!("Bearer {k}"));
        }
        let req = if let Some(data) = body {
            builder.method("POST").body(Body::from(data.to_string()))
        } else {
            builder.body(Body::empty())
        }
        .unwrap();
        let router = app.clone();
        async move {
            let response = router.oneshot(req).await.unwrap();
            let code = response.status().as_u16();
            let body = to_bytes(response.into_body(), 1024 * 1024).await.unwrap();
            (
                code,
                serde_json::from_slice::<Value>(&body).unwrap_or(Value::Null),
            )
        }
    };
    let path = "/api/accounts/sg-01";
    assert_eq!(call("no-key", path, None).await.0, 401);
    assert_eq!(call("jp-01", path, None).await.0, 403);
    let consent = json!({"op":"consent","digest":terms_digest()});
    assert_eq!(call("viewer", path, Some(consent.clone())).await.0, 403);
    assert_eq!(call(A, path, Some(consent)).await.1["consent"], 1);
    assert_eq!(
        call("approver", path, Some(json!({"op":"approve","consent":1})))
            .await
            .1["approval"],
        2
    );
    let req = json!({"op":"reserve","points":600,"approval":2,"trace":"A"});
    let mut other = req.clone();
    other["trace"] = json!("B");
    let (a, b) = tokio::join!(
        call("gateway", path, Some(req)),
        call("gateway", path, Some(other))
    );
    assert!(matches!((a.0, b.0), (200, 409) | (409, 200)));
    assert_eq!(call(A, path, None).await.1["available"], 400);
    let (code, report) = call("viewer", "/api/overview", None).await;
    assert_eq!(code, 200);
    assert_eq!(report["holds"].as_array().unwrap().len(), 1);
    assert_eq!(report["credit_enabled"], false);
    assert_eq!(report["dispatch_enabled"], false);
    let release = json!({"op":"release","trace":report["holds"][0]["trace"]});
    for _ in 0..2 {
        assert_eq!(
            call("gateway", path, Some(release.clone())).await.1["available"],
            1000
        );
    }
    assert_eq!(
        call(
            "viewer",
            "/api/review",
            Some(super::super::tests::fixture())
        )
        .await
        .1["status"],
        "matched"
    );
    assert_eq!(call("gateway", "/api/review", Some(json!({}))).await.0, 403);
    assert_ne!(
        call("gateway", path, Some(json!({"op":"finalize"})))
            .await
            .0,
        200
    );
}

#[test]
fn journal_lost_complete_tail_must_not_revive_a_revoked_approval() {
    let (dir, mut book) = setup();
    authorize(&mut book, 1);
    book.apply(2, A, A, Command::Revoke).unwrap();
    drop(book);
    let path = dir.path().join("events.jsonl");
    let raw = fs::read_to_string(&path).unwrap();
    let earlier = raw.lines().take(2).collect::<Vec<_>>().join("\n") + "\n";
    fs::write(path, earlier).unwrap();
    assert!(Book::open(dir.path()).is_err());
}

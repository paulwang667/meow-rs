use super::*;
use std::time::{Duration, Instant};

/// Use the production approval routes with a dedicated, already frozen account.
/// Thaw clears consent, so this account must stay hidden throughout the run.
pub(super) async fn run(app: Router, page: Value, url: String, excluded: &str, tenant: u64) {
    let dir = std::path::PathBuf::from(std::env::var_os("MEOW_TEST_SOAK").unwrap());
    let seconds: u64 = std::env::var("MEOW_TEST_SECONDS").unwrap().parse().unwrap();
    assert!((5..=86400).contains(&seconds));
    let initial = page["audit"]["seq"].as_u64().unwrap();
    let expected: std::collections::BTreeMap<_, _> = page["accounts"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|row| row["account"] != excluded)
        .map(|row| {
            (
                row["account"].as_str().unwrap().to_owned(),
                row["hold"].as_u64().unwrap(),
            )
        })
        .collect();
    assert_eq!(expected.len(), 63);
    let expected = Arc::new(expected);
    let excluded = Arc::new(excluded.to_owned());
    let endpoint = format!("{REVIEW}/{excluded}");
    std::fs::write(dir.join(format!("ready-{tenant}")), []).unwrap();
    let waiting = Instant::now();
    while !dir.join("go").exists() {
        assert!(waiting.elapsed().as_secs() < 180 && !dir.join("failed").exists());
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    let started = Instant::now();
    let end = started + Duration::from_secs(seconds);
    let mut workers = tokio::task::JoinSet::new();
    for _ in 0..8 {
        let (app, url, expected, excluded) = (
            app.clone(),
            url.clone(),
            Arc::clone(&expected),
            Arc::clone(&excluded),
        );
        workers.spawn(async move {
            // Bounded millisecond histogram even during overnight runs.
            let mut bins = vec![0_u64; 60001];
            let mut last = initial;
            while Instant::now() < end {
                let at = Instant::now();
                let p = request_review(&app, "viewer-token", &url, None, 200).await;
                let latency = at.elapsed().as_millis();
                assert!(latency < 60_000, "read stalled for over one minute");
                bins[latency as usize] += 1;
                assert_eq!(p["dispatch_enabled"], false);
                assert_eq!(p["credit_enabled"], false);
                assert_eq!(p["audit"]["independent"], true);
                let seq = p["audit"]["seq"].as_u64().unwrap();
                assert!(seq >= last);
                last = seq;
                assert_eq!(p["totals"]["approved"], 63);
                assert_eq!(p["totals"]["accounts"], 64);
                assert_eq!(p["accounts"].as_array().unwrap().len(), 64);
                let mut holds = std::collections::BTreeMap::new();
                for h in p["holds"].as_array().unwrap() {
                    assert!(holds
                        .insert(
                            h["account"].as_str().unwrap(),
                            h["points"].as_u64().unwrap()
                        )
                        .is_none());
                }
                assert_eq!(holds.len(), 63);
                let mut hidden = 0;
                for row in p["accounts"].as_array().unwrap() {
                    let id = row["account"].as_str().unwrap();
                    if id == excluded.as_str() {
                        hidden += 1;
                        assert!(row["available"].is_null() && row["hold"].is_null());
                        assert!(row["status"] == "waiting" || row["status"] == "frozen");
                    } else {
                        assert_eq!(holds.remove(id), Some(expected[id]));
                        assert_eq!(row["hold"], expected[id]);
                        assert_eq!(row["available"], 100 + tenant * 100 - expected[id]);
                        assert_eq!(row["hold_check"], "matched");
                    }
                }
                assert!(holds.is_empty() && hidden == 1);
                tokio::task::yield_now().await;
            }
            assert!(bins.iter().sum::<u64>() > 0);
            bins
        });
    }
    let mut rev = initial;
    let mut heartbeat = Instant::now();
    let mut counts = vec![0_u64; 60001];
    while Instant::now() < end {
        if let Some(done) = workers.try_join_next() {
            for (sum, v) in counts.iter_mut().zip(done.unwrap()) {
                *sum += v;
            }
            assert!(Instant::now() >= end, "reader exited prematurely");
            break;
        }
        let (who, op) = if (rev - initial).is_multiple_of(2) {
            ("admin-token", "thaw")
        } else {
            ("reviewer-token", "freeze")
        };
        let result = request_review(
            &app,
            who,
            &endpoint,
            Some(json!({"op":op,"revision":rev})),
            200,
        )
        .await;
        rev += 1;
        assert_eq!(result["revision"], rev);
        if heartbeat.elapsed().as_secs() >= 30 {
            eprintln!(
                "tenant {tenant} elapsed={}s writes={}",
                started.elapsed().as_secs(),
                rev - initial
            );
            heartbeat = Instant::now();
        }
        tokio::time::sleep(
            Duration::from_secs(1).min(end.saturating_duration_since(Instant::now())),
        )
        .await;
    }
    while let Some(result) = workers.join_next().await {
        for (sum, v) in counts.iter_mut().zip(result.unwrap()) {
            *sum += v;
        }
    }
    let elapsed = started.elapsed().as_millis();
    let pages = counts.iter().sum::<u64>();
    let percentile = |q| {
        let mut total = 0;
        counts
            .iter()
            .position(|&v| {
                total += v;
                total * 100 >= pages * q
            })
            .unwrap()
            + 1
    };
    let p = request_review(&app, "viewer-token", &url, None, 200).await;
    assert_eq!(p["audit"]["seq"], rev);
    let report = json!({"tenant":tenant,"subjects":64,"readers":8,"elapsed_ms":elapsed,
        "pages":pages,"writes":rev-initial,"seq":rev,"head":p["audit"]["head"],
        "p95_ms":percentile(95),"p99_ms":percentile(99)});
    std::fs::write(dir.join(format!("result-{tenant}")), report.to_string()).unwrap();
}

/// Exercise identical device identifiers on two separate account stores.
#[tokio::test]
async fn tenants_reject_swapped_sessions_approvals_and_journals() {
    let mut instances = Vec::new();
    for id in [1u8, 2] {
        let f = fixture_with_secret([id; 32], |_| {});
        let joined = join_fresh(&f, EDGE1, "same-device-owner").await;
        let code = mint_pair_code(&f, joined["device_token"].as_str().unwrap()).await;
        let (session, _) = pair(&f, &code).await;
        let mut state = f.state.clone();
        state.auth = Arc::new(ReviewAuth);
        let dir = tempfile::tempdir().unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let app = review_app(&state, dir.path());
        let v = request_review(&app, &session, OWNER_REVIEW, None, 200).await;
        let consent =
            json!({"op":"consent","revision":0,"digest":v["digest"],"binding":v["binding"]});
        request_review(&app, &session, OWNER_REVIEW, Some(consent), 200).await;
        let p = request_review(&app, "viewer-token", REVIEW, None, 200).await;
        let alias = p["accounts"][0]["account"].as_str().unwrap().to_string();
        instances.push((dir, app, session, alias, state.account_secret));
    }
    for ((_, app, _, alias, _), (_, _, other_session, other_alias, _)) in [
        (&instances[0], &instances[1]),
        (&instances[1], &instances[0]),
    ] {
        request_review(app, other_session, OWNER_REVIEW, None, 401).await;
        request_review(app, other_session, "/api/v1/account/wallet", None, 401).await;
        let path = format!("{REVIEW}/{other_alias}");
        request_review(
            app,
            "reviewer-token",
            &path,
            Some(json!({"op":"endorse","revision":1})),
            409,
        )
        .await;
        let p = request_review(app, "viewer-token", REVIEW, None, 200).await;
        assert_eq!(p["audit"]["seq"], 1);
        assert_eq!(p["accounts"][0]["account"], *alias);
        assert_eq!(p["totals"]["approved"], 0);
    }
    let (dir, app, _, _, key) = instances.pop().unwrap();
    drop(app);
    assert!(meow_billing::geo_ops::Review::open(dir.path(), &instances[0].4).is_err());
    assert!(meow_billing::geo_ops::Review::open(dir.path(), &key).is_ok());
}

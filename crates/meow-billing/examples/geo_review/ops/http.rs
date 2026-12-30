use super::super::{review, weekly, Batch};
use super::*;
use axum::{
    extract::{DefaultBodyLimit, Path as Params, State},
    http::{HeaderMap, StatusCode},
    response::{Html, IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use std::{
    sync::{Arc, Mutex},
    time::{SystemTime, UNIX_EPOCH},
};

#[derive(Clone)]
struct Lab {
    book: Arc<Mutex<Book>>,
    keys: Arc<BTreeMap<String, String>>,
}
type Reply = std::result::Result<Json<Value>, (StatusCode, Json<Value>)>;
fn err(code: StatusCode, reason: &'static str) -> (StatusCode, Json<Value>) {
    (code, Json(json!({"error":reason})))
}
fn failure(reason: &'static str) -> (StatusCode, Json<Value>) {
    let code = match reason {
        "forbidden" => StatusCode::FORBIDDEN,
        "account" => StatusCode::NOT_FOUND,
        "ledger" | "write_state" | "journal_unavailable" | "clock_regression" => {
            StatusCode::SERVICE_UNAVAILABLE
        }
        _ => StatusCode::CONFLICT,
    };
    err(code, reason)
}
fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}
impl Lab {
    fn role(&self, h: &HeaderMap) -> std::result::Result<String, (StatusCode, Json<Value>)> {
        let key = h
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Bearer "));
        self.keys
            .iter()
            .find(|(_, token)| Some(token.as_str()) == key)
            .map(|(role, _)| role.clone())
            .ok_or_else(|| err(StatusCode::UNAUTHORIZED, "authentication_required"))
    }
    async fn query(
        self,
        f: impl FnOnce(&mut Book, u64) -> Result<Value> + Send + 'static,
    ) -> Reply {
        tokio::task::spawn_blocking(move || {
            let mut book = self.book.lock().map_err(|_| failure("ledger"))?;
            let at = now();
            book.advance(at).map_err(failure)?;
            f(&mut book, at).map(Json).map_err(failure)
        })
        .await
        .map_err(|_| failure("ledger"))?
    }
}
async fn account(State(s): State<Lab>, Params(id): Params<String>, h: HeaderMap) -> Reply {
    let actor = s.role(&h)?;
    if actor != id && !matches!(actor.as_str(), "risk" | "gateway" | "approver" | "viewer") {
        return Err(failure("forbidden"));
    }
    s.query(move |b, _| b.balance(&id)).await
}
async fn update(
    State(s): State<Lab>,
    Params(id): Params<String>,
    h: HeaderMap,
    Json(cmd): Json<Command>,
) -> Reply {
    let actor = s.role(&h)?;
    s.query(move |b, at| {
        b.apply(at, &actor, &id, cmd)?;
        b.balance(&id)
    })
    .await
}
async fn terms(State(s): State<Lab>, h: HeaderMap) -> Reply {
    s.role(&h)?;
    Ok(Json(json!({"terms":TERMS,"sha256":terms_digest()})))
}
async fn overview(State(s): State<Lab>, h: HeaderMap) -> Reply {
    if s.role(&h)? != "viewer" {
        return Err(failure("forbidden"));
    }
    s.query(|b,at|{
        let accounts=b.accounts.keys().map(|id|b.balance(id)).collect::<Result<Vec<_>>>()?;
        let mut holds:Vec<_>=b.holds.values().collect();
        holds.sort_by_key(|h|std::cmp::Reverse(h.start));
        Ok(json!({"accounts":accounts,"at":at,"events":b.events.iter().rev().collect::<Vec<_>>(),
            "holds":holds,"credit_enabled":false,"dispatch_enabled":false,"terms_sha256":terms_digest()}))
    }).await
}
async fn reconcile(State(s): State<Lab>, h: HeaderMap, Json(data): Json<Value>) -> Reply {
    if s.role(&h)? != "viewer" {
        return Err(failure("forbidden"));
    }
    tokio::task::spawn_blocking(move || {
        let decode = |d| serde_json::from_value::<Batch>(d).map_err(|_| "invalid_schema");
        let result = match data {
            Value::Array(days) => weekly(days.into_iter().map(decode)).map(|v| json!(v)),
            one => decode(one).and_then(review).map(|v| json!(v)),
        };
        result
            .map(Json)
            .map_err(|e| err(StatusCode::UNPROCESSABLE_ENTITY, e))
    })
    .await
    .map_err(|_| failure("ledger"))?
}

pub(super) fn router(book: Book, root: &Path) -> Result<Router> {
    let path = root.join("access.json");
    let roles = ACCOUNTS
        .into_iter()
        .chain(["viewer", "approver", "gateway", "risk"]);
    let keys: BTreeMap<String, String> = if path.try_exists().map_err(|_| "access")? {
        let file = private_file(&path, false)?;
        serde_json::from_reader(file).map_err(|_| "invalid_access")?
    } else {
        let keys: BTreeMap<_, _> = roles
            .clone()
            .map(|id| (id.to_string(), random_key()))
            .collect();
        let mut out = private_file(&path, true)?;
        serde_json::to_writer_pretty(&mut out, &keys).map_err(|_| "access")?;
        out.sync_all().map_err(|_| "access")?;
        keys
    };
    if keys.len() != roles.clone().count()
        || roles.clone().any(|r| !keys.contains_key(r))
        || keys
            .values()
            .any(|k| k.len() != 64 || !k.bytes().all(|c| c.is_ascii_hexdigit()))
        || keys
            .values()
            .collect::<std::collections::BTreeSet<_>>()
            .len()
            != keys.len()
    {
        return Err("invalid_access");
    }
    let app=Router::new()
        .route("/", get(||async{Html(include_str!("index.html"))}))
        .route("/ui.js",get(||async{([("Content-Type","text/javascript; charset=utf-8")],include_str!("ui.js"))}))
        .route("/ui.css",get(||async{([("Content-Type","text/css")],include_str!("ui.css"))}))
        .route("/sample.json",get(||async{([("Content-Type","application/json")],include_str!("../../../../../docs/runbooks/geo-review-sample.json"))}))
        .route("/api/terms",get(terms))
        .route("/api/overview",get(overview))
        .route("/api/accounts/{id}",get(account).post(update))
        .route("/api/review",post(reconcile).layer(DefaultBodyLimit::max(8*1024*1024)))
        .layer(axum::middleware::map_response(|mut r:Response|async move{
            r.headers_mut().insert("cache-control","no-store".parse().unwrap());
            r.headers_mut().insert("content-security-policy","default-src 'self'; frame-ancestors 'none'; base-uri 'none'; object-src 'none'; form-action 'none'".parse().unwrap());
            r.headers_mut().insert("x-content-type-options","nosniff".parse().unwrap());
            r.into_response()
        })).with_state(Lab{book:Arc::new(Mutex::new(book)),keys:Arc::new(keys)});
    Ok(app)
}
pub(crate) fn serve(root: &Path, demo: bool) -> Result<bool> {
    let mut book = Book::open(root)?;
    if demo {
        if !book.events.is_empty() {
            return Err("demo_requires_empty_directory");
        }
        let at = now().saturating_sub(300_000);
        for (n, id) in ACCOUNTS.iter().enumerate() {
            let time = at + n as u64 * 60_000;
            let consent = book.next();
            book.apply(
                time,
                id,
                id,
                Command::Consent {
                    digest: terms_digest(),
                },
            )?;
            let approval = book.next();
            book.apply(time + 100, "approver", id, Command::Approve { consent })?;
            book.apply(
                time + 200,
                "gateway",
                id,
                Command::Reserve {
                    trace: format!("lab-{:04}", n + 1),
                    points: [180, 240, 120, 60][n],
                    approval,
                },
            )?;
            if n == 2 {
                book.apply(
                    time + 3500,
                    "risk",
                    id,
                    Command::Freeze {
                        case_id: "CASE-003".into(),
                    },
                )?;
            } else if n != 1 {
                book.apply(
                    time + 5000,
                    "gateway",
                    id,
                    Command::Release {
                        trace: format!("lab-{:04}", n + 1),
                    },
                )?;
            }
            book.advance(time + 31_000)?;
        }
    }
    let app = router(book, root)?;
    tokio::runtime::Runtime::new()
        .map_err(|_| "runtime")?
        .block_on(async {
            let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
                .await
                .map_err(|_| "listen")?;
            println!("http://{}", listener.local_addr().map_err(|_| "listen")?);
            axum::serve(listener, app).await.map_err(|_| "server")?;
            Ok(true)
        })
}

//! Short-lived presence and directional trust. No file, job or billing data.
use super::{
    account_accepts_effective_terms, bearer_token, hash_invite_code, now_ms, require_account,
    ApiError, BillingApiState,
};
use axum::{
    extract::{DefaultBodyLimit, State},
    http::{header, HeaderMap, StatusCode},
    routing::post,
    Extension, Json, Router,
};
use parking_lot::Mutex;
use serde::Deserialize;
use serde_json::{json, Value};
use std::{
    collections::{HashMap, HashSet},
    net::SocketAddr,
    sync::Arc,
    time::{Duration, Instant},
};

type Registry = Arc<Mutex<HashMap<String, Entry>>>;
struct Entry {
    account: String,
    access_hash: String,
    expires: Instant,
    device: Option<Device>,
}
struct Device {
    id: String,
    code: String,
    name: String,
    trusts: HashSet<String>,
}
#[derive(Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
enum Op {
    Ticket,
    Claim { code: String, name: String },
    Sync,
    Trust { id: String, allow: bool },
    Leave,
}

pub(super) fn router() -> Router<BillingApiState> {
    Router::new()
        .route("/api/v1/account/collab-directory", post(directory))
        .layer(DefaultBodyLimit::max(1024))
        .layer(Extension(Registry::default()))
}
fn invalid() -> ApiError {
    ApiError(StatusCode::UNAUTHORIZED, "collab_session_invalid")
}
fn credential() -> String {
    format!("link-{}", hex::encode(rand::random::<[u8; 24]>()))
}
fn valid_code(code: &str) -> bool {
    code.split_once('@').is_some_and(|(id,socket)|id.len()==64 && id.bytes().all(|b|b.is_ascii_hexdigit()&&!b.is_ascii_uppercase()) &&
    matches!(socket.parse::<SocketAddr>(),Ok(SocketAddr::V4(a)) if a.port()!=0 && (a.ip().is_private()||a.ip().is_loopback())))
}
async fn directory(
    State(state): State<BillingApiState>,
    Extension(registry): Extension<Registry>,
    headers: HeaderMap,
    Json(op): Json<Op>,
) -> Result<impl axum::response::IntoResponse, ApiError> {
    let token = bearer_token(&headers).ok_or_else(invalid)?;
    let key = hash_invite_code(token);
    let now = Instant::now();
    let ts = now_ms();
    let auth = if matches!(op, Op::Ticket) {
        Some(require_account(&headers, &state, true)?)
    } else {
        None
    };
    let snapshot = state.accounts.snapshot();
    let mut rows = registry.lock();
    rows.retain(|_, entry| entry.expires > now);
    let ok = |v: Value| Ok(([(header::CACHE_CONTROL, "no-store")], Json(v)));
    if let Some(scope) = auth {
        if rows.len() >= 512
            || rows
                .values()
                .filter(|v| v.account == scope.account_id)
                .count()
                >= 24
        {
            return Err(ApiError(StatusCode::TOO_MANY_REQUESTS, "collab_limit"));
        }
        let ticket = credential();
        rows.insert(
            hash_invite_code(&ticket),
            Entry {
                account: scope.account_id,
                access_hash: key,
                expires: now + Duration::from_secs(120),
                device: None,
            },
        );
        return ok(json!({"ticket":ticket,"expires_in":120}));
    }
    let account = rows.get(&key).ok_or_else(invalid)?.account.clone();
    if !account_accepts_effective_terms(&snapshot, &account, ts) {
        return Err(invalid());
    }
    rows.retain(|_, entry| {
        entry.account != account
            || snapshot
                .resolve_access(&entry.access_hash, ts)
                .is_some_and(|s| s.account_id == account)
    });
    let row = rows.get(&key).ok_or_else(invalid)?;
    let ttl = now + Duration::from_secs(20);
    if let Op::Claim { code, name } = op {
        if row.device.is_some()
            || !valid_code(&code)
            || name.trim().is_empty()
            || name.chars().count() > 28
            || name.chars().any(char::is_control)
        {
            return Err(ApiError(StatusCode::BAD_REQUEST, "bad_device"));
        }
        let mut entry = rows.remove(&key).ok_or_else(invalid)?;
        let grant = credential();
        let id = hex::encode(rand::random::<[u8; 16]>());
        entry.expires = ttl;
        entry.device = Some(Device {
            id: id.clone(),
            code,
            name,
            trusts: HashSet::new(),
        });
        rows.insert(hash_invite_code(&grant), entry);
        return ok(json!({"grant":grant,"id":id}));
    }
    let me = row.device.as_ref().ok_or_else(invalid)?.id.clone();
    if matches!(op, Op::Leave) {
        rows.remove(&key);
        return ok(json!({}));
    }
    if let Op::Trust { id, allow } = op {
        if id == me
            || !rows
                .values()
                .any(|e| e.account == account && e.device.as_ref().is_some_and(|d| d.id == id))
        {
            return Err(ApiError(StatusCode::NOT_FOUND, "device_missing"));
        }
        let device = rows
            .get_mut(&key)
            .and_then(|e| e.device.as_mut())
            .ok_or_else(invalid)?;
        if allow {
            device.trusts.insert(id);
        } else {
            device.trusts.remove(&id);
        }
    }
    rows.get_mut(&key).ok_or_else(invalid)?.expires = ttl;
    let mine = rows[&key].device.as_ref().ok_or_else(invalid)?;
    let devices: Vec<_> = rows
        .values()
        .filter(|e| e.account == account)
        .filter_map(|e| e.device.as_ref())
        .filter(|d| d.id != me)
        .map(|d| {
            let trusted = mine.trusts.contains(&d.id);
            let mutual = trusted && d.trusts.contains(&me);
            json!({"id":d.id,"name":d.name,"trusted":trusted,"requested":d.trusts.contains(&me),
                "fingerprint":&d.code[..12],"code":mutual.then_some(&d.code)})
        })
        .collect();
    ok(json!({"devices":devices}))
}

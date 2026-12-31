//! Short-lived presence and directional trust. No file, job or billing data.
use super::{
    account_accepts_effective_terms, bearer_token, hash_invite_code, now_ms, ApiError,
    BillingApiState, SessionKind, ACCESS_TOKEN_PREFIX,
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
    collections::HashMap,
    net::SocketAddr,
    sync::Arc,
    time::{Duration, Instant},
};

#[cfg(unix)]
mod leases;
#[cfg(unix)]
pub(super) mod standalone;

type Registry = Arc<Mutex<HashMap<String, Entry>>>;
struct Entry {
    account: String,
    access_hash: String,
    expires: Instant,
    device: Option<Device>,
}
#[derive(Clone, serde::Serialize, serde::Deserialize)]
struct Device {
    id: String,
    code: String,
    name: String,
}
#[derive(Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
enum Op {
    Ticket,
    Claim {
        code: String,
        name: String,
        proof: String,
    },
    Sync,
    Trust {
        id: String,
        allow: bool,
    },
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
    handle(&*state.accounts, &registry, &headers, op)
}

fn handle(
    store: &dyn crate::AccountStore,
    registry: &Registry,
    headers: &HeaderMap,
    op: Op,
) -> Result<impl axum::response::IntoResponse, ApiError> {
    let token = bearer_token(headers).ok_or_else(invalid)?;
    let key = hash_invite_code(token);
    let now = Instant::now();
    let ts = now_ms();
    let mut rows = registry.lock();
    let snapshot = store.snapshot();
    let auth = if matches!(op, Op::Ticket) {
        let scope = snapshot.resolve_access(&key, ts).ok_or_else(invalid)?;
        if !token.starts_with(ACCESS_TOKEN_PREFIX) || scope.session_kind != SessionKind::Pairing {
            return Err(ApiError(StatusCode::FORBIDDEN, "insufficient_scope"));
        }
        if !account_accepts_effective_terms(&snapshot, &scope.account_id, ts) {
            return Err(ApiError(StatusCode::FORBIDDEN, "terms_required"));
        }
        Some(scope)
    } else {
        None
    };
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
    if let Op::Claim { code, name, proof } = op {
        if row.device.is_some()
            || !valid_code(&code)
            || name.trim().is_empty()
            || name.chars().count() > 28
            || name.chars().any(char::is_control)
        {
            return Err(ApiError(StatusCode::BAD_REQUEST, "bad_device"));
        }
        let public = code[..64]
            .parse::<iroh_base::PublicKey>()
            .map_err(|_| invalid())?;
        let proof: [u8; 64] = hex::decode(&proof)
            .map_err(|_| invalid())?
            .try_into()
            .map_err(|_| invalid())?;
        let payload = format!("meow/collab/claim/1\n{token}\n{code}\n{name}");
        public
            .verify(
                payload.as_bytes(),
                &iroh_base::Signature::from_bytes(&proof),
            )
            .map_err(|_| invalid())?;
        let id = hash_invite_code(&format!("collab-v1/{account}/{public}"));
        // A newly authenticated process supersedes the previous presence.
        rows.retain(|_, e| !e.device.as_ref().is_some_and(|d| d.id == id));
        let mut entry = rows.remove(&key).ok_or_else(invalid)?;
        let grant = credential();

        entry.expires = ttl;
        entry.device = Some(Device {
            id: id.clone(),
            code,
            name,
        });
        rows.insert(hash_invite_code(&grant), entry);
        return ok(json!({"grant":grant,"id":id}));
    }
    let row = rows.get(&key).ok_or_else(invalid)?;
    let me = row.device.as_ref().ok_or_else(invalid)?.id.clone();
    if matches!(op, Op::Leave) {
        rows.remove(&key);
        return ok(json!({}));
    }
    if let Op::Trust { id, allow } = op {
        let peer = rows
            .values()
            .filter(|e| e.account == account)
            .filter_map(|e| e.device.as_ref())
            .find(|d| d.id == id);
        let existing = snapshot
            .collab_trust
            .iter()
            .any(|g| g.account == account && g.source == me && g.target == id);
        if id == me || (peer.is_none() && (allow || !existing)) {
            return Err(ApiError(StatusCode::NOT_FOUND, "device_missing"));
        }
        store
            .update(&mut |s| {
                let grants = &mut s.collab_trust;
                if !allow {
                    grants.retain(|g| !(g.account == account && g.source == me && g.target == id));
                } else if !grants
                    .iter()
                    .any(|g| g.account == account && g.source == me && g.target == id)
                {
                    if grants.iter().filter(|g| g.account == account).count() >= 256 {
                        return Err("trust limit".into());
                    }
                    grants.push(crate::account::CollabGrant {
                        account: account.clone(),
                        source: me.clone(),
                        target: id.clone(),
                        name: peer.unwrap().name.clone(),
                        epoch: hex::encode(rand::random::<[u8; 16]>()),
                    });
                }
                Ok(())
            })
            .map_err(|_| ApiError(StatusCode::CONFLICT, "trust_store_error"))?;
    }
    rows.get_mut(&key).ok_or_else(invalid)?.expires = ttl;
    let snapshot = store.snapshot();
    let grants = &snapshot.collab_trust;
    let grant = |from: &str, to: &str| {
        grants
            .iter()
            .find(|g| g.account == account && g.source == from && g.target == to)
    };
    let mut devices = Vec::new();
    for d in rows
        .values()
        .filter(|e| e.account == account)
        .filter_map(|e| e.device.as_ref())
        .filter(|d| d.id != me)
    {
        let mine = grant(&me, &d.id);
        let other = grant(&d.id, &me);
        let partition = mine.zip(other).map(|(a, b)| {
            hash_invite_code(&format!("collab-v1/{me}/{}/{}/{}", d.id, a.epoch, b.epoch))
        });
        devices.push(json!({"id":d.id,"name":d.name,"trusted":mine.is_some(),"requested":other.is_some(),"online":true,
            "fingerprint":&d.code[..12],"code":partition.as_ref().map(|_|&d.code),"partition":partition}));
    }
    for grant in grants
        .iter()
        .filter(|g| g.account == account && g.source == me)
    {
        if !devices.iter().any(|d| d["id"] == grant.target) {
            devices.push(json!({"id":grant.target,"name":grant.name,"trusted":true,"requested":false,"online":false,"fingerprint":"离线","code":null,"partition":null}));
        }
    }
    ok(json!({"devices":devices}))
}

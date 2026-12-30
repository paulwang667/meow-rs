//! Opt-in review only. No dispatch, ledger writes, or pilot grants.
pub mod engine;
mod store;
mod wallet;
#[cfg(unix)]
pub mod witness;
use crate::{
    account_api::require_account,
    api::{
        audit, auth_middleware, now_ms, require, ApiError, BillingApiState, BillingPrincipal,
        BillingRole, CurrentPrincipal,
    },
};
use axum::{
    extract::{DefaultBodyLimit, Path, State},
    http::{header, HeaderMap, StatusCode},
    middleware,
    response::Html,
    routing::{get, post},
    Extension, Json, Router,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{collections::BTreeMap, sync::Arc};
use store::{Decision, Event, Store};
use wallet::Scope;

const TERMS:&str="钱包对账授权 v1。经两名不同的运营人员复核后，允许有查看权限的运营人员读取本账户关联的贡献和消费钱包余额、预扣历史、金额与时间。账户及交易编号使用代号。可随时撤回，撤回后停止后续查询，已导出的副本不受影响，审批记录保留。本授权不允许调度、扣款或积分结算。";
fn digest() -> String {
    hex::encode(Sha256::digest(TERMS.as_bytes()))
}
const CONFLICT: ApiError = ApiError(StatusCode::CONFLICT, "review_changed");
const DENIED: ApiError = ApiError(StatusCode::FORBIDDEN, "forbidden");
#[derive(Clone)]
pub struct Review(Arc<Store>);

#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
enum Op {
    Consent,
    Revoke,
    Endorse,
    Approve,
    Freeze,
    Thaw,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Command {
    op: Op,
    revision: u64,
    digest: Option<String>,
    binding: Option<String>,
}

fn status<'a>(last: Option<&'a Event>, scope: Option<&Scope>) -> &'a str {
    let Some(e) = last else { return "waiting" };
    if e.frozen.is_some() {
        return "frozen";
    }
    if e.consent.is_some()
        && !scope.is_some_and(|s| {
            s.eligible && s.binding == e.command.binding && digest() == e.command.digest
        })
    {
        return "stale";
    }
    &e.status
}
impl Review {
    pub(crate) fn view(&self, state: &BillingApiState, id: &str) -> Result<Json<Value>, ApiError> {
        let events = self.0.events.read();
        if self.0.ready(&events).is_err() {
            return Ok(Json(json!({"status":"unavailable"})));
        }
        let snap = state.accounts.snapshot();
        let scope = self.scope(state, &snap, snap.find_account(id).ok_or(DENIED)?);
        let last = events.latest.get(&scope.alias);
        Ok(Json(
            json!({"revision":last.map_or(0,|e|e.seq),"binding":scope.binding,
            "digest":digest(),"terms":TERMS,"status":status(last,Some(&scope)),
            "can_consent":scope.eligible && matches!(status(last,Some(&scope)),"waiting"|"revoked"|"stale"),
            "can_revoke":last.is_some_and(|e|e.consent.is_some())}),
        ))
    }
    fn change(
        &self,
        state: &BillingApiState,
        alias: &str,
        ops: Option<&BillingPrincipal>,
        cmd: &Command,
    ) -> Result<Json<Value>, ApiError> {
        use Op::*;
        let mut events = self.0.events.write();
        self.0.ready(&events)?;
        let seq = events.seq + 1;
        let prev = events.latest.get(alias);
        if prev.map_or(0, |e| e.seq) != cmd.revision {
            return Err(CONFLICT);
        }
        let snap = state.accounts.snapshot();
        let account = snap
            .accounts
            .iter()
            .find(|a| self.0.alias("acct", &a.account_id) == alias)
            .ok_or(CONFLICT)?;
        let scope = self.scope(state, &snap, account);
        let current = status(prev, Some(&scope));
        let mut consent = prev.and_then(|e| e.consent);
        let mut frozen = prev.and_then(|e| e.frozen);
        let actor = ops.map_or_else(|| alias.to_owned(), |p| self.0.alias("ops", &p.id));
        let (action, next) = match (cmd.op, &ops) {
            (Consent, None)
                if scope.eligible
                    && frozen.is_none()
                    && matches!(current, "stale" | "waiting" | "revoked")
                    && cmd.digest == Some(digest())
                    && cmd.binding.as_ref() == Some(&scope.binding) =>
            {
                consent = Some(seq);
                ("consent", "consented")
            }
            (Revoke, None) if consent.is_some() => {
                consent = None;
                ("revoke", "revoked")
            }
            (Endorse, Some(_)) if current == "consented" => ("endorse", "endorsed"),
            (Approve, Some(_)) if current == "endorsed" => {
                if prev.is_some_and(|e| e.actor == actor) {
                    return Err(DENIED);
                }
                ("approve", "approved")
            }
            (Freeze, Some(_)) if prev.is_some() && frozen.is_none() => {
                frozen = Some(seq);
                ("freeze", "frozen")
            }
            (Thaw, Some(_)) if frozen.is_some() => {
                consent = None;
                frozen = None;
                ("thaw", "waiting")
            }
            _ => return Err(CONFLICT),
        };
        let command = Decision {
            op: cmd.op,
            revision: cmd.revision,
            digest: digest(),
            binding: scope.binding,
        };
        let event = Event {
            seq,
            at: now_ms(),
            account: alias.to_owned(),
            actor,
            command,
            status: next.into(),
            consent,
            approval: (next == "approved").then_some(seq),
            frozen,
        };
        self.0.append(&mut events, event)?;
        drop(events);
        audit(
            state,
            ops.map_or(alias, |p| &p.id),
            &format!("geo.review.{action}"),
            alias,
            "ok",
            Some(json!({"revision":seq})),
        );
        Ok(Json(
            json!({"revision":seq,"status":if frozen.is_some(){"frozen"}else{next}}),
        ))
    }
    /// The first router belongs on the account listener, the second on the RBAC listener.
    pub fn routes(&self, state: BillingApiState) -> (Router, Router) {
        let owner = Router::new()
            .route("/api/v1/account/geo-review", get(mine).post(owner_change))
            .with_state(state.clone())
            .layer(Extension(self.clone()));
        let admin = Router::new()
            .route("/api/v1/billing/geo-review", get(overview))
            .route("/api/v1/billing/geo-review/{alias}", post(decide))
            .route(
                "/api/v1/billing/geo-review/reconcile",
                post(reconcile).layer(DefaultBodyLimit::max(8388608)),
            )
            .route_layer(middleware::from_fn_with_state(
                state.clone(),
                auth_middleware,
            ))
            .with_state(state)
            .layer(Extension(self.clone()))
            .route("/console/geo-review", get(page))
            .route(
                "/console/geo-review/ui.js",
                get(async || {
                    (
                        [(header::CONTENT_TYPE, "application/javascript")],
                        include_str!("../../examples/geo_review/ops/ui.js"),
                    )
                }),
            )
            .route(
                "/console/geo-review/ui.css",
                get(async || {
                    (
                        [(header::CONTENT_TYPE, "text/css")],
                        include_str!("../../examples/geo_review/ops/ui.css"),
                    )
                }),
            );
        (
            owner.layer(middleware::map_response(no_cache)),
            admin.layer(middleware::map_response(no_cache)),
        )
    }
}
async fn no_cache(mut res: axum::response::Response) -> axum::response::Response {
    res.headers_mut().insert(
        header::CACHE_CONTROL,
        header::HeaderValue::from_static("no-store"),
    );
    res.headers_mut().insert(header::CONTENT_SECURITY_POLICY,header::HeaderValue::from_static(
        "default-src 'self'; frame-ancestors 'none'; object-src 'none'; base-uri 'none'; form-action 'self'"
    ));
    res
}
async fn page() -> Html<String> {
    Html(
        include_str!("../../examples/geo_review/ops/index.html")
            .replace("\"/ui.", "\"/console/geo-review/ui.")
            .replace("本机隔离环境", "控制台 · 钱包只读")
            .replace("隔离演练", "钱包只读")
            .replace(
                "使用当前演练目录的只读凭证查看账务记录。",
                "使用控制台凭证登录。仅显示已授权且复核通过的钱包金额。",
            )
            .replace("查看凭证", "控制台凭证")
            .replace("access.json 中的 viewer 值", "输入个人访问令牌")
            .replace("maxlength=\"64\"", "maxlength=\"1024\"")
            .replace("调度关闭", "本页无调度权限")
            .replace("积分结算关闭", "无结算权限")
            .replace(
                "仅展示本地测试账户与导入的试算结果。",
                "仅汇总已批准的钱包。独立试算不会写入账本。",
            ),
    )
}
type Response = Result<Json<Value>, ApiError>;
async fn blocking(work: impl FnOnce() -> Response + Send + 'static) -> Response {
    tokio::task::spawn_blocking(work)
        .await
        .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR, "review_failed"))?
}
async fn mine(
    State(s): State<BillingApiState>,
    Extension(r): Extension<Review>,
    h: HeaderMap,
) -> Response {
    let a = require_account(&h, &s, false)?;
    blocking(move || r.view(&s, &a.account_id)).await
}
async fn owner_change(
    State(s): State<BillingApiState>,
    Extension(r): Extension<Review>,
    h: HeaderMap,
    Json(cmd): Json<Command>,
) -> Response {
    let a = require_account(&h, &s, matches!(cmd.op, Op::Consent))?;
    if !matches!(cmd.op, Op::Consent | Op::Revoke) {
        return Err(DENIED);
    }
    blocking(move || r.change(&s, &r.0.alias("acct", &a.account_id), None, &cmd)).await
}
async fn overview(
    State(s): State<BillingApiState>,
    Extension(r): Extension<Review>,
    CurrentPrincipal(p): CurrentPrincipal,
    axum::extract::Query(page): axum::extract::Query<wallet::Page>,
) -> Response {
    require(&p, BillingRole::Viewer)?;
    blocking(move || r.overview(&s, &p, &page)).await
}
async fn decide(
    State(s): State<BillingApiState>,
    Extension(r): Extension<Review>,
    CurrentPrincipal(p): CurrentPrincipal,
    Path(alias): Path<String>,
    Json(cmd): Json<Command>,
) -> Response {
    require(
        &p,
        match cmd.op {
            Op::Approve | Op::Thaw => BillingRole::Admin,
            Op::Freeze | Op::Endorse => BillingRole::Operator,
            _ => return Err(DENIED),
        },
    )?;
    if p.id.trim().is_empty() {
        return Err(DENIED);
    }
    blocking(move || r.change(&s, &alias, Some(&p), &cmd)).await
}
#[derive(Deserialize)]
#[serde(untagged)]
enum Input {
    Day(engine::Batch),
    Week(Vec<engine::Batch>),
}
async fn reconcile(CurrentPrincipal(p): CurrentPrincipal, Json(input): Json<Input>) -> Response {
    require(&p, BillingRole::Viewer)?;
    blocking(move || {
        let result = match input {
            Input::Day(batch) => engine::review(batch).map(|r| json!(r)),
            Input::Week(days) => engine::weekly(days.into_iter().map(Ok)).map(|r| json!(r)),
        };
        result
            .map(Json)
            .map_err(|e| ApiError(StatusCode::BAD_REQUEST, e))
    })
    .await
}

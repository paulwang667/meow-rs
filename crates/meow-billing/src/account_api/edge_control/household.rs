use super::*;
use crate::account::Household;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Member {
    edge_id: String,
    accepted_ts_ms: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, tag = "action", rename_all = "snake_case")]
pub(super) enum Change {
    Create { primary: Member, standby: Member },
    Pause { revision: String },
    Resume { revision: String },
    Remove { revision: String },
    Failback { revision: String, epoch: u64 },
}

fn id() -> String {
    hex::encode(rand::random::<[u8; 16]>())
}

pub(super) async fn change(
    State(state): State<BillingApiState>,
    Extension(preview): Extension<Preview>,
    pilot: Option<Extension<crate::geo::GeoPilot>>,
    headers: HeaderMap,
    Json(cmd): Json<Change>,
) -> Result<Json<Value>, ApiError> {
    let scope = require_account(&headers, &state, !matches!(cmd, Change::Pause { .. }))?;
    let owner = &scope.owner_id;
    if let Change::Failback { revision, epoch } = &cmd {
        let accounts = state.accounts.snapshot();
        let h = accounts
            .households
            .iter()
            .find(|h| h.members[0].owner_id == *owner && !h.paused && h.revision == *revision)
            .ok_or(ApiError(StatusCode::CONFLICT, "household_changed"))?;
        if !preview.lock().request_return(&h.id, *epoch, now_ms()) {
            return Err(ApiError(StatusCode::CONFLICT, "household_changed"));
        }
        return Ok(Json(json!({"saved":true,"dispatch":false,"credit":false})));
    }
    let mut changed = None;
    let mut action = "";
    state
        .accounts
        .update(&mut |s| {
            let index = s
                .households
                .iter()
                .position(|h| h.members[0].owner_id == *owner);
            let current = |m: &Member| -> Result<EdgeHold, String> {
                let e = state
                    .ownership
                    .get(&m.edge_id)
                    .filter(|e| {
                        e.active && e.owner_id == *owner && e.accepted_ts_ms == m.accepted_ts_ms
                    })
                    .ok_or("invalid_member")?;
                Ok(EdgeHold {
                    edge_id: e.edge_id,
                    accepted_ts_ms: e.accepted_ts_ms,
                    owner_id: e.owner_id,
                })
            };
            match &cmd {
                Change::Failback { .. } => unreachable!(),
                Change::Create { primary, standby } => {
                    if index.is_some() || primary.edge_id == standby.edge_id {
                        return Err("household_changed".into());
                    }
                    let h = Household {
                        id: id(),
                        revision: id(),
                        members: [current(primary)?, current(standby)?],
                        paused: false,
                    };
                    action = "create";
                    changed = Some(h.clone());
                    s.households.push(h);
                }
                Change::Pause { revision }
                | Change::Resume { revision }
                | Change::Remove { revision } => {
                    let i = index.ok_or("household_changed")?;
                    let h = &mut s.households[i];
                    if h.revision != *revision {
                        return Err("household_changed".into());
                    }
                    if matches!(cmd, Change::Remove { .. }) {
                        if h.paused {
                            return Err("household_paused".into());
                        }
                        action = "remove";
                        changed = Some(s.households.remove(i));
                    } else {
                        h.paused = matches!(cmd, Change::Pause { .. });
                        h.revision = id();
                        action = if h.paused { "pause" } else { "resume" };
                        changed = Some(h.clone());
                    }
                }
            }
            Ok(())
        })
        .map_err(|e| match e.as_str() {
            "invalid_member" => ApiError(StatusCode::NOT_FOUND, "edge_not_found"),
            "household_changed" => ApiError(StatusCode::CONFLICT, "household_changed"),
            "household_paused" => ApiError(StatusCode::CONFLICT, "household_paused"),
            _ => ApiError(StatusCode::INTERNAL_SERVER_ERROR, "account_storage_error"),
        })?;
    if let Some(h) = changed {
        if let Some(p) = pilot {
            for m in &h.members {
                p.invalidate(&m.edge_id);
            }
        }
        audit(
            &state,
            &account_actor(&scope),
            "billing.account.household",
            &h.id,
            "ok",
            Some(json!({"action":action})),
        );
    }
    Ok(Json(json!({"saved":true,"dispatch":false,"credit":false})))
}

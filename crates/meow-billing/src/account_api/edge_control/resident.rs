use super::*;

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Health {
    pub(super) arch: String,
    pub(super) health: String,
    version: u8,
}
pub(super) type Residents = Arc<Mutex<HashMap<String, (EdgeHold, u64, Health)>>>;

pub(super) async fn beat(
    State(state): State<BillingApiState>,
    Extension(live): Extension<Residents>,
    headers: HeaderMap,
    Json(data): Json<Health>,
) -> Result<Json<Value>, ApiError> {
    if !matches!(data.arch.as_str(), "x86_64" | "aarch64")
        || data.version != 1
        || !matches!(
            data.health.as_str(),
            "ok" | "hot" | "low_memory" | "unknown" | "busy"
        )
    {
        return Err(ApiError(StatusCode::BAD_REQUEST, "invalid_health"));
    }
    let (device, ..) = bearer_token(&headers)
        .filter(|t| t.starts_with(DEVICE_TOKEN_PREFIX))
        .and_then(|t| state.accounts.device_control(&hash_invite_code(t)))
        .ok_or(ApiError(StatusCode::UNAUTHORIZED, "unauthorized"))?;
    let e = device
        .edge_id
        .as_deref()
        .and_then(|id| state.ownership.get(id))
        .filter(|e| e.active && e.owner_id == device.owner_id)
        .ok_or(ApiError(StatusCode::FORBIDDEN, "inactive_edge"))?;
    let binding = EdgeHold {
        edge_id: e.edge_id.clone(),
        owner_id: e.owner_id,
        accepted_ts_ms: e.accepted_ts_ms,
    };
    live.lock()
        .insert(e.edge_id.clone(), (binding, now_ms(), data));
    Ok(Json(
        json!({"edge_id":e.edge_id,"dispatch":false,"credit":false}),
    ))
}

impl Health {
    pub(super) fn eligible(&self) -> bool {
        self.health == "ok"
    }
}

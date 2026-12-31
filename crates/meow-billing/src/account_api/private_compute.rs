//! Ephemeral signalling for a pair of owner browsers. No files, jobs or billing.
use super::{now_ms, require_account, ApiError, BillingApiState};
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
    sync::Arc,
    time::{Duration, Instant},
};

type Rooms = Arc<Mutex<HashMap<String, Room>>>;
struct Room {
    account: String,
    pc: String,
    phone: Option<String>,
    offer: Option<String>,
    answer: Option<String>,
    expires: Instant,
}
#[derive(Deserialize)]
enum Consent {
    #[serde(rename = "thumbnail-v1")]
    Thumbnail,
}
#[derive(Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
enum Signal {
    Open { offer: String, consent: Consent },
    Join { code: String, consent: Consent },
    Answer { code: String, answer: String },
    Poll { code: String },
    Stop { code: String },
}

pub(super) fn router() -> Router<BillingApiState> {
    Router::new()
        .route("/api/v1/account/private-compute", post(exchange))
        .layer(DefaultBodyLimit::max(12288))
        .layer(Extension(Rooms::default()))
}

fn validate(sdp: &str) -> Result<(), ApiError> {
    let mut streams = sdp.lines().filter(|l| l.starts_with("m="));
    if sdp.len() > 8192
        || sdp.lines().next() != Some("v=0")
        || !streams.next().is_some_and(|l| {
            l.starts_with("m=application ") && l.ends_with(" UDP/DTLS/SCTP webrtc-datachannel")
        })
        || streams.next().is_some()
        || sdp
            .lines()
            .any(|l| l.starts_with("a=candidate:") && !l.contains(" typ host"))
    {
        return Err(ApiError(StatusCode::BAD_REQUEST, "invalid_data_channel"));
    }
    Ok(())
}

async fn exchange(
    State(state): State<BillingApiState>,
    Extension(rooms): Extension<Rooms>,
    headers: HeaderMap,
    Json(request): Json<Signal>,
) -> Result<impl axum::response::IntoResponse, ApiError> {
    let scope = require_account(&headers, &state, true)?;
    let snapshot = state.accounts.snapshot();
    let ts = now_ms();
    let now = Instant::now();
    let data = apply(
        &mut rooms.lock(),
        now,
        scope.account_id,
        scope.session_id,
        request,
        |session| {
            snapshot
                .sessions
                .iter()
                .any(|s| s.session_id == session && s.is_active(ts) && ts < s.access_expires_ts_ms)
        },
    )?;
    Ok(([(header::CACHE_CONTROL, "no-store")], Json(data)))
}

fn gone() -> ApiError {
    ApiError(StatusCode::NOT_FOUND, "pair_unavailable")
}

fn apply(
    rooms: &mut HashMap<String, Room>,
    now: Instant,
    account: String,
    session: String,
    request: Signal,
    active: impl Fn(&str) -> bool,
) -> Result<Value, ApiError> {
    rooms.retain(|_, room| room.expires > now);
    let code = match &request {
        Signal::Open {
            offer,
            consent: Consent::Thumbnail,
        } => {
            validate(offer)?;
            if rooms.len() >= 512 {
                return Err(ApiError(StatusCode::TOO_MANY_REQUESTS, "busy"));
            }
            let code = format!("{:010}", rand::random_range(0..10_000_000_000u64));
            // A collision must never replace another session.
            if rooms.contains_key(&code) {
                return Err(ApiError(StatusCode::CONFLICT, "retry"));
            }
            rooms.retain(|_, r| r.pc != session && r.phone.as_ref() != Some(&session));
            rooms.insert(
                code.clone(),
                Room {
                    account,
                    pc: session,
                    phone: None,
                    offer: Some(offer.clone()),
                    answer: None,
                    expires: now + Duration::from_secs(120),
                },
            );
            return Ok(json!({"code":code}));
        }
        Signal::Join { code, .. }
        | Signal::Answer { code, .. }
        | Signal::Poll { code }
        | Signal::Stop { code } => code,
    };
    let room = rooms
        .get_mut(code)
        .filter(|r| r.account == account)
        .ok_or_else(gone)?;
    let pc = session == room.pc;
    let phone = room.phone.as_ref() == Some(&session);
    if !active(&room.pc) || room.phone.as_deref().is_some_and(|id| !active(id)) {
        rooms.remove(code);
        return Err(gone());
    }
    match &request {
        Signal::Join {
            consent: Consent::Thumbnail,
            ..
        } if !pc && room.phone.is_none() => {
            let offer = room.offer.take().ok_or_else(gone)?;
            room.phone = Some(session);
            Ok(json!({"offer":offer}))
        }
        Signal::Answer { answer, .. } if phone && room.answer.is_none() => {
            validate(answer)?;
            room.answer = Some(answer.clone());
            room.expires = now + Duration::from_secs(600);
            Ok(json!({}))
        }
        Signal::Poll { .. } if pc => Ok(json!({"answer":room.answer})),
        Signal::Poll { .. } if phone => Ok(json!({})),
        Signal::Stop { .. } if pc || phone => {
            rooms.remove(code);
            Ok(json!({}))
        }
        _ => Err(gone()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DATA: &str = "v=0\r\nm=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\n";

    #[test]
    fn only_explicit_thumbnail_consent_and_data_channel_are_accepted() {
        for request in [
            json!({"action":"open","offer":DATA}),
            json!({"action":"open","offer":DATA,"consent":"network"}),
            json!({"action":"join","code":"0000000000","consent":"thumbnail-v1","file":"unused"}),
        ] {
            assert!(serde_json::from_value::<Signal>(request).is_err());
        }
        assert!(validate(&format!("{DATA}m=audio 9 RTP/AVP 0\r\n")).is_err());
        assert!(validate(&format!(
            "{DATA}a=candidate:1 1 UDP 1 192.0.2.1 1234 typ relay\r\n"
        ))
        .is_err());
        assert!(validate(&format!("{DATA}{}", "x".repeat(8192))).is_err());
    }

    #[test]
    fn account_isolation_expiration_and_revocation() {
        let mut rooms = HashMap::new();
        let now = Instant::now();
        let open = || Signal::Open {
            consent: Consent::Thumbnail,
            offer: DATA.into(),
        };
        let code = apply(&mut rooms, now, "a".into(), "pc".into(), open(), |_| true).unwrap()
            ["code"]
            .as_str()
            .unwrap()
            .to_owned();
        let join = || Signal::Join {
            code: code.clone(),
            consent: Consent::Thumbnail,
        };
        assert!(
            apply(&mut rooms, now, "b".into(), "other".into(), join(), |_| {
                true
            })
            .is_err()
        );
        assert!(apply(
            &mut rooms,
            now + Duration::from_secs(120),
            "a".into(),
            "phone".into(),
            join(),
            |_| true
        )
        .is_err());
        assert!(rooms.is_empty());
        let code = apply(&mut rooms, now, "a".into(), "pc".into(), open(), |_| true).unwrap()
            ["code"]
            .as_str()
            .unwrap()
            .to_owned();
        let join = Signal::Join {
            code: code.clone(),
            consent: Consent::Thumbnail,
        };
        assert!(apply(&mut rooms, now, "a".into(), "phone".into(), join, |_| true).is_ok());
        assert!(apply(
            &mut rooms,
            now,
            "a".into(),
            "pc".into(),
            Signal::Poll { code },
            |s| s != "phone"
        )
        .is_err());
        assert!(rooms.is_empty());
    }
}

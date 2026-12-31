//! Read-only v2 authorization and a separate, rollback-safe consent store.
//! The controller never modifies policy, the reviewed report, evidence or ledger.
use crate::account::{AccountState, EdgeHold};
use crate::account_experience::account_accepts_effective_terms;
use crate::api::{
    now_ms, ApiError, BillingEdgeAuthenticity, BillingIngestState, EdgeOwnershipView,
};
use crate::{
    consumer_account, provider_account, AccountStatus, EligibilityStatus, IneligibilityReason,
};
use axum::{
    extract::State,
    http::{HeaderMap, StatusCode},
    Extension, Json,
};
use meow_common::geo::{ip_digest, GeoLease, GeoQuery, GeoSnapshot, POLICY, TTL_MS};
use parking_lot::Mutex;
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::Write,
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
    sync::Arc,
};

const WEEK: u64 = 7 * 86400;

#[derive(Clone)]
pub struct GeoPilot {
    dir: PathBuf,
    evidence: PathBuf,
    consents: PathBuf,
    generations: Arc<Mutex<std::collections::HashMap<String, String>>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Policy {
    geo_dispatch: bool,
    geo_credit: bool,
    gateway_id: String,
    accounts: Vec<String>,
    devices: Vec<EdgeHold>,
    targets: Vec<SocketAddr>,
    approved_p1_end: u64,
}

#[derive(Deserialize)]
struct Report {
    start: u64,
    end: u64,
    last: u64,
    state: String,
    checks_to_review: Vec<String>,
    max_gap_s: u64,
    samples: u64,
    pilots: std::collections::HashMap<String, Observations>,
}

#[derive(Deserialize)]
struct Observations {
    proofs: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Approval {
    approved_at: u64,
    report_sha256: String,
    gateway_id: String,
    ingest_sha256: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Paths {
    gateway_id: String,
    at: u64,
    paths: Vec<Proof>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Proof {
    edge_id: String,
    owner_id: String,
    accepted_ts_ms: u64,
    country: String,
    kind: String,
    egress_ip: IpAddr,
    epoch: String,
    evidence_id: String,
    verified_at: u64,
    valid_until: u64,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Consent {
    version: String,
    binding: EdgeHold,
    at_ms: u64,
    revision: String,
    enabled: bool,
}

fn random_id() -> String {
    hex::encode(rand::random::<[u8; 16]>())
}

fn denied() -> ApiError {
    ApiError(StatusCode::FORBIDDEN, "geo_unavailable")
}

fn read<T: DeserializeOwned>(path: &Path) -> Option<T> {
    let file = fs::File::open(path).ok()?;
    if file.metadata().ok()?.len() > 1_048_576 {
        return None;
    }
    serde_json::from_reader(file).ok()
}

impl GeoPilot {
    /// An explicitly configured, controller-private directory. No default location.
    pub fn new(dir: &Path) -> Self {
        Self::with_files(dir, &dir.join("paths.json"), dir)
    }

    /// Keep operations approval read-only, ephemeral evidence in /run, and
    /// consent alongside the durable account data (never in the old schema).
    pub fn with_files(dir: &Path, evidence: &Path, consents: &Path) -> Self {
        Self {
            dir: dir.to_owned(),
            evidence: evidence.to_owned(),
            consents: consents.to_owned(),
            generations: Arc::default(),
        }
    }

    fn policy(&self) -> Option<Policy> {
        let p: Policy = read(&self.dir.join("policy.json"))?;
        (!p.geo_credit
            && !p.accounts.is_empty()
            && !p.targets.is_empty()
            && p.targets.iter().all(|t| {
                t.ip() == t.ip().to_canonical()
                    && t.port() != 0
                    && !t.ip().is_unspecified()
                    && !t.ip().is_multicast()
            })
            && p.gateway_id.len() == 64
            && p.gateway_id.bytes().all(|b| b.is_ascii_hexdigit()))
        .then_some(p)
    }

    fn approval(&self, p: &Policy, now: u64) -> Option<Approval> {
        let a: Approval = read(&self.dir.join("approval.json"))?;
        let file = self.dir.join("final.json");
        if !p.geo_dispatch
            || a.gateway_id != p.gateway_id
            || a.approved_at > now
            || a.approved_at < p.approved_p1_end
            || fs::metadata(&file).ok()?.len() > 1_048_576
        {
            return None;
        }
        let bytes = fs::read(file).ok()?;
        let r: Report = serde_json::from_slice(&bytes).ok()?;
        (a.report_sha256 == hex::encode(Sha256::digest(&bytes))
            && r.state == "REVIEW"
            && r.checks_to_review.is_empty()
            && r.end.checked_sub(r.start) == Some(WEEK)
            && r.end == p.approved_p1_end
            && r.end <= now
            && r.max_gap_s <= 45
            && r.end.checked_sub(r.last).is_some_and(|gap| gap <= 45)
            && r.samples >= WEEK / 45
            && r.pilots.values().filter(|o| o.proofs >= 2).count() >= 2)
            .then_some(a)
    }

    pub(crate) fn invalidate(&self, edge: &str) {
        self.generations.lock().remove(edge);
    }

    fn paths(&self, p: &Policy, now: u64) -> Option<Paths> {
        let paths: Paths = read(&self.evidence)?;
        (paths.gateway_id == p.gateway_id && now.checked_sub(paths.at)? < 45).then_some(paths)
    }

    fn consent_path(&self, e: &EdgeOwnershipView) -> PathBuf {
        let key =
            serde_json::to_vec(&(&e.edge_id, &e.owner_id, e.accepted_ts_ms)).expect("plain tuple");
        self.consents
            .join(format!("consent-{}.json", hex::encode(Sha256::digest(key))))
    }

    fn consent(&self, e: &EdgeOwnershipView) -> Option<Consent> {
        read::<Consent>(&self.consent_path(e))
            .filter(|c| c.version == POLICY && c.binding.matches(e))
    }

    pub(crate) fn set_consent(
        &self,
        e: &EdgeOwnershipView,
        enabled: bool,
        revision: Option<&str>,
    ) -> Result<(), ApiError> {
        let mut generations = self.generations.lock();
        if enabled {
            let old = self.consent(e);
            let expected = old.as_ref().map_or("initial", |c| c.revision.as_str());
            if revision != Some(expected)
                || old.is_none() && self.consent_path(e).try_exists().unwrap_or(true)
            {
                return Err(ApiError(StatusCode::CONFLICT, "geo_revision"));
            }
        }
        if enabled
            && !self
                .policy()
                .is_some_and(|p| p.devices.iter().any(|d| d.matches(e)))
        {
            return Err(denied());
        }
        let c = Consent {
            version: POLICY.into(),
            binding: EdgeHold {
                edge_id: e.edge_id.clone(),
                owner_id: e.owner_id.clone(),
                accepted_ts_ms: e.accepted_ts_ms,
            },
            at_ms: now_ms(),
            revision: random_id(),
            enabled,
        };
        let path = self.consent_path(e);
        let tmp = path.with_extension(format!("{}.tmp", rand::random::<u64>()));
        let persist = || -> std::io::Result<()> {
            let mut opts = fs::OpenOptions::new();
            opts.create_new(true).write(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            let mut f = opts.open(&tmp)?;
            f.write_all(&serde_json::to_vec(&c)?)?;
            f.sync_all()?;
            fs::rename(&tmp, &path)?;
            #[cfg(unix)]
            fs::File::open(&self.consents)?.sync_all()?;
            Ok(())
        };
        generations.remove(&e.edge_id);
        persist().map_err(|_| {
            let _ = fs::remove_file(tmp);
            ApiError(StatusCode::INTERNAL_SERVER_ERROR, "geo_storage_error")
        })
    }

    /// Only for household previews. Both authorizations must have distinct,
    /// fresh residential observations, with no third device on this exit.
    pub(crate) fn household_exit(
        &self,
        members: &[EdgeHold; 2],
        state: &crate::api::BillingApiState,
        now: u64,
    ) -> Option<String> {
        let p = self.policy()?;
        let paths = self.paths(&p, now)?;
        let mut previous: Option<&Proof> = None;
        for binding in members {
            let edge = state.ownership.get(&binding.edge_id)?;
            if !edge.active || !binding.matches(&edge) || !p.devices.contains(binding) {
                return None;
            }
            let mut candidates = paths.paths.iter().filter(|v| v.edge_id == edge.edge_id);
            let v = candidates.next()?;
            if candidates.next().is_some()
                || v.kind != "residential"
                || !v.valid_for(&edge, now)
                || previous.is_some_and(|first| {
                    first.egress_ip != v.egress_ip
                        || first.country != v.country
                        || first.evidence_id == v.evidence_id
                })
            {
                return None;
            }
            previous = Some(v);
        }
        let ip = previous?.egress_ip;
        (paths.paths.iter().filter(|v| v.egress_ip == ip).count() == 2).then(|| ip_digest(ip))
    }

    pub(crate) fn view(
        &self,
        e: &EdgeOwnershipView,
        paused: bool,
        state: &crate::api::BillingApiState,
        accounts: &AccountState,
    ) -> Option<Value> {
        let now = now_ms() / 1000;
        let saved = self.consent(e);
        let consented = saved.as_ref().is_some_and(|c| c.enabled);
        let revision = saved.as_ref().map_or("initial", |c| c.revision.as_str());
        let p = self
            .policy()
            .filter(|p| p.devices.iter().any(|d| d.matches(e)));
        if p.is_none() && !consented {
            return None;
        }
        let paths = p.as_ref().and_then(|p| self.paths(p, now));
        let proof = paths.as_ref().and_then(|s| s.proof(e, now));
        // This is a short-lived display projection, never an authorization.
        let admission = if !p.as_ref().is_some_and(|p| self.approval(p, now).is_some()) {
            "closed"
        } else if paused {
            "paused"
        } else if !consented {
            "consent_required"
        } else if proof.is_none() {
            "unverified"
        } else if proof.is_some_and(|v| compliant(state.authenticity.as_ref(), v))
            && provider_active(accounts, e, now * 1000)
            && state
                .ledger
                .account(&provider_account(&e.owner_id))
                .is_none_or(|(a, _)| a.status == AccountStatus::Active)
        {
            "ready"
        } else {
            "blocked"
        };
        let valid_until = paths.as_ref().zip(proof).map_or(now + 30, |(s, v)| {
            (now + 30)
                .min(s.at + 45)
                .min(v.valid_until)
                .min(v.verified_at + 900)
        });
        Some(
            json!({"revision":revision,"consented":consented,"version":POLICY,
            "country":proof.map(|v| &v.country),"kind":proof.map_or("unknown",|v| &v.kind),
            "verified_at":proof.map(|v|v.verified_at),"valid_until":valid_until,
            "admission":admission,"credit_enabled":false,"available":admission=="ready"}),
        )
    }
}

impl Paths {
    fn proof(&self, e: &EdgeOwnershipView, now: u64) -> Option<&Proof> {
        let v = self.paths.iter().find(|x| x.edge_id == e.edge_id)?;
        if !v.valid_for(e, now)
            || self
                .paths
                .iter()
                .filter(|x| x.edge_id == v.edge_id || x.egress_ip == v.egress_ip)
                .count()
                != 1
        {
            return None;
        }
        Some(v)
    }
}

impl Proof {
    fn valid_for(&self, e: &EdgeOwnershipView, now: u64) -> bool {
        let v = self;
        !(v.owner_id != e.owner_id
            || v.accepted_ts_ms != e.accepted_ts_ms
            || v.egress_ip != v.egress_ip.to_canonical()
            || v.egress_ip.is_unspecified()
            || v.egress_ip.is_multicast()
            || v.epoch.is_empty()
            || v.evidence_id.is_empty()
            || v.verified_at > now
            || now.saturating_sub(v.verified_at) >= 900
            || v.valid_until <= now
            || !include_str!("../../../deploy/controller/geo-shadow/countries.txt")
                .split_whitespace()
                .any(|cc| cc == v.country)
            || !matches!(
                v.kind.as_str(),
                "datacenter" | "residential" | "business" | "unknown"
            ))
    }
}

fn compliant(auth: &dyn BillingEdgeAuthenticity, v: &Proof) -> bool {
    let Some(record) = auth.record(&v.edge_id) else {
        return false;
    };
    record.network_kind != crate::NetworkKind::ProxyVpn
        && auth.unique_geo_ip(&v.edge_id, v.egress_ip)
        && !record
            .manual_override
            .is_some_and(|m| m.status == EligibilityStatus::Ineligible)
        && !record.reasons.iter().any(|r| {
            matches!(
                r,
                IneligibilityReason::DuplicateEgress
                    | IneligibilityReason::ManualHold
                    | IneligibilityReason::TermsNotAccepted
            )
        })
        && auth
            .terms(&v.edge_id)
            .is_some_and(|terms| terms.version == auth.policy().terms_version)
        && (record.network_kind.as_str() == v.kind
            || v.kind == "unknown"
            || (record.network_kind.as_str() == "unknown" && v.kind != "residential"))
}

fn provider_active(s: &AccountState, e: &EdgeOwnershipView, now: u64) -> bool {
    e.active
        && !s.household_paused(e)
        && !s.group_paused(e)
        && !s.edge_holds.iter().any(|h| h.matches(e))
        && s.devices.iter().any(|d| {
            d.is_active()
                && d.edge_id.as_ref() == Some(&e.edge_id)
                && d.owner_id == e.owner_id
                && s.find_account(&d.account_id)
                    .is_some_and(|a| a.owner_id == e.owner_id)
                && account_accepts_effective_terms(s, &d.account_id, now)
        })
}

pub(crate) async fn authorized(
    State(state): State<BillingIngestState>,
    pilot: Option<Extension<GeoPilot>>,
    headers: HeaderMap,
    uri: axum::http::Uri,
) -> Result<(HeaderMap, Json<GeoSnapshot>), ApiError> {
    let Extension(pilot) = pilot.ok_or(ApiError(StatusCode::NOT_FOUND, "geo_disabled"))?;
    let axum::extract::Query(q) =
        axum::extract::Query::<GeoQuery>::try_from_uri(&uri).map_err(|_| denied())?;
    let token = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .ok_or_else(denied)?;
    let fingerprint = hex::encode(Sha256::digest(token.trim()));
    tokio::task::spawn_blocking(move || issue(&state, &pilot, q, &fingerprint))
        .await
        .map_err(|_| denied())?
}

fn issue(
    state: &BillingIngestState,
    pilot: &GeoPilot,
    q: GeoQuery,
    fingerprint: &str,
) -> Result<(HeaderMap, Json<GeoSnapshot>), ApiError> {
    let p = pilot.policy().ok_or_else(denied)?;
    let ms = now_ms();
    let now = ms / 1000;
    if q.version != 2
        || q.gateway_id != p.gateway_id
        || q.nonce.len() != 32
        || !q.nonce.bytes().all(|c| c.is_ascii_hexdigit())
        || !pilot
            .approval(&p, now)
            .is_some_and(|a| a.ingest_sha256 == fingerprint)
    {
        return Err(denied());
    }
    let paths = pilot.paths(&p, now).ok_or_else(denied)?;
    // Serialize lease construction against consent changes and hold acknowledgements.
    let mut generations = pilot.generations.lock();
    let s = state.accounts.snapshot();
    let active = |id: &str| {
        state
            .ledger
            .account(id)
            .is_none_or(|(a, _)| a.status == AccountStatus::Active)
    };
    let credential = s
        .consumer_credentials
        .iter()
        .find(|c| {
            c.credential_hash == q.credential_hash
                && c.is_active()
                && p.accounts.contains(&c.account_id)
                && account_accepts_effective_terms(&s, &c.account_id, ms)
        })
        .ok_or_else(denied)?;
    if !active(&consumer_account(&q.credential_hash)) {
        return Err(denied());
    }
    let expires_ms = (ms + TTL_MS).min(paths.at.saturating_add(45).saturating_mul(1000));
    let mut edges = Vec::new();
    for e in state.ownership.authorized() {
        if !p.devices.iter().any(|d| d.matches(&e))
            || !provider_active(&s, &e, ms)
            || !active(&provider_account(&e.owner_id))
        {
            continue;
        }
        let epoch = generations
            .entry(e.edge_id.clone())
            .or_insert_with(random_id);
        let Some(c) = pilot.consent(&e).filter(|c| c.enabled) else {
            continue;
        };
        let Some(v) = paths.proof(&e, now) else {
            continue;
        };
        if !compliant(state.authenticity.as_ref(), v) {
            continue;
        }
        edges.push(GeoLease {
            edge_id: e.edge_id,
            binding_version: e.accepted_ts_ms,
            egress_epoch: format!("{}-{}-{}", v.epoch, c.revision, epoch),
            evidence_id: v.evidence_id.clone(),
            country: v.country.clone(),
            family: if v.egress_ip.is_ipv4() { 4 } else { 6 },
            kind: v.kind.clone(),
            ip_digest: ip_digest(v.egress_ip),
            expires_ms: expires_ms.min(v.valid_until.min(v.verified_at + 900).saturating_mul(1000)),
        });
    }
    let tag = meow_common::geo::credential_tag(
        &q.nonce,
        credential.inbound_digest.as_deref().ok_or_else(denied)?,
    );
    let mut headers = HeaderMap::new();
    headers.insert("cache-control", "private, no-store".parse().unwrap());
    Ok((
        headers,
        Json(GeoSnapshot {
            version: 2,
            policy_version: POLICY.into(),
            gateway_id: q.gateway_id,
            nonce: q.nonce,
            credential_hash: q.credential_hash,
            issued_ms: ms,
            expires_ms,
            credential_tag: tag,
            credit_enabled: false,
            targets: p.targets,
            edges,
        }),
    ))
}

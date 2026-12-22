//! P2-4 versioned rate cards and integer differentiated pricing.
//!
//! A [`RateTable`] keeps an append-only list of effective-dated [`RateCard`]
//! versions. Settlements select the card effective at the event's start time
//! and apply integer basis-point coefficients (10_000 bps = 1.0x) for the
//! consumer tier and for provider region scarcity, UTC time-of-day windows
//! and edge quality (success rate, latency, relay ratio, disconnect rate).
//!
//! All arithmetic stays in integers: points are floored per MiB and then
//! floored again per coefficient. The provider credit is clamped to the
//! consumer debit, so `debit == credit + fee` always holds with `fee >= 0`.
//! The applied `rate_version`, `rated_bytes` and both coefficients are stored
//! on every settlement entry so historical events can be recomputed with the
//! same card version after later rate versions are introduced.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::{PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard};

use serde::{Deserialize, Serialize};

use crate::model::BillingEvent;
use crate::pricing::{points, RATE_ID};

/// Schema version of the durable pricing snapshot.
pub const PRICING_SNAPSHOT_VERSION: u32 = 1;
/// Basis-point scale: `10_000` bps == 1.0x.
pub const BPS_SCALE: u32 = 10_000;
/// Lower bound for any rate/quality coefficient (0.01x).
pub const MIN_COEFF_BPS: u32 = 1;
/// Upper bound for a customer-configured coefficient (10x).
pub const MAX_COEFF_BPS: u32 = 100_000;
/// Inclusive upper bound for base points per MiB (sanity guard).
const MAX_POINTS_PER_MIB: u64 = 1_000_000;

/// Which gateway byte counter is priced for a rate card.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum BillableBasis {
    /// Price `bytes_out + bytes_in` (the gateway `billable_bytes` fact).
    #[default]
    Total,
    /// Price only `bytes_in` (downlink, edge -> gateway).
    Downlink,
}

impl BillableBasis {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Total => "total",
            Self::Downlink => "downlink",
        }
    }
}

/// One UTC hour-range modifier. Half-open `[start_hour, end_hour)`, or wraps
/// past midnight when `start_hour > end_hour`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TimeWindow {
    pub start_hour: u8,
    pub end_hour: u8,
    pub coeff_bps: u32,
}

impl TimeWindow {
    fn validate(&self) -> Result<(), String> {
        if self.start_hour >= 24 || self.end_hour > 24 || self.start_hour == self.end_hour {
            return Err("time window must use UTC hours 0..=24 with start_hour != end_hour".into());
        }
        validate_bps(self.coeff_bps, "time window coeff_bps")
    }

    fn covers(&self, hour: u8) -> bool {
        if self.start_hour < self.end_hour {
            hour >= self.start_hour && hour < self.end_hour
        } else {
            hour >= self.start_hour || hour < self.end_hour
        }
    }

    fn push_hours(&self, seen: &mut [bool; 24]) -> Result<(), String> {
        let mut mark = |hour: u8| -> Result<(), String> {
            if seen[hour as usize] {
                return Err("time windows must not overlap".into());
            }
            seen[hour as usize] = true;
            Ok(())
        };
        if self.start_hour < self.end_hour {
            for hour in self.start_hour..self.end_hour {
                mark(hour)?;
            }
        } else {
            for hour in self.start_hour..24 {
                mark(hour)?;
            }
            for hour in 0..self.end_hour {
                mark(hour)?;
            }
        }
        Ok(())
    }
}

/// Quality telemetry snapshot for one edge, expressed in integers so pricing
/// is deterministic. Unknown metrics are simply omitted (no modifier).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProviderQuality {
    /// Successful dial ratio in bps (`10_000` == 100%).
    pub success_bps: u32,
    /// Average dial latency in milliseconds.
    pub latency_ms: u32,
    /// Relay-link ratio in bps (`0` == all direct).
    pub relay_ratio_bps: u32,
    /// Premature disconnect ratio in bps (`0` == none).
    pub disconnect_bps: u32,
}

impl ProviderQuality {
    pub fn validate(&self) -> Result<(), String> {
        if self.success_bps > BPS_SCALE {
            return Err("quality.success_bps must be <= 10000".into());
        }
        if self.relay_ratio_bps > BPS_SCALE {
            return Err("quality.relay_ratio_bps must be <= 10000".into());
        }
        if self.disconnect_bps > BPS_SCALE {
            return Err("quality.disconnect_bps must be <= 10000".into());
        }
        Ok(())
    }
}

/// Integer quality penalty table. Each metric contributes a penalty in bps;
/// the resulting provider quality coefficient is `10_000 - penalties`,
/// clamped to `[min_quality_bps, 10_000]`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct QualityModifiers {
    /// Weight applied to the success-rate deficit in bps.
    pub success_weight_bps: u32,
    /// Latency at or below this value is not penalized.
    pub latency_baseline_ms: u32,
    /// Penalty bps per started 10 ms above the baseline.
    pub latency_penalty_bps_per_10ms: u32,
    /// Weight applied to the relay ratio in bps.
    pub relay_weight_bps: u32,
    /// Weight applied to the disconnect ratio in bps.
    pub disconnect_weight_bps: u32,
    /// Lower bound for the quality coefficient (0.5x by default).
    pub min_quality_bps: u32,
}

impl Default for QualityModifiers {
    fn default() -> Self {
        Self {
            success_weight_bps: BPS_SCALE,
            latency_baseline_ms: 200,
            latency_penalty_bps_per_10ms: 5,
            relay_weight_bps: 5_000,
            disconnect_weight_bps: BPS_SCALE,
            min_quality_bps: 5_000,
        }
    }
}

impl QualityModifiers {
    pub fn validate(&self) -> Result<(), String> {
        for (name, value) in [
            ("success_weight_bps", self.success_weight_bps),
            ("relay_weight_bps", self.relay_weight_bps),
            ("disconnect_weight_bps", self.disconnect_weight_bps),
            (
                "latency_penalty_bps_per_10ms",
                self.latency_penalty_bps_per_10ms,
            ),
        ] {
            if value > MAX_COEFF_BPS {
                return Err(format!("quality.{name} must be <= {MAX_COEFF_BPS}"));
            }
        }
        if self.min_quality_bps == 0 || self.min_quality_bps > BPS_SCALE {
            return Err("quality.min_quality_bps must be 1..=10000".into());
        }
        Ok(())
    }

    /// Provider quality coefficient in bps for one quality snapshot.
    pub fn coefficient_bps(&self, quality: &ProviderQuality) -> u32 {
        let success_deficit = u64::from(BPS_SCALE.saturating_sub(quality.success_bps));
        let success_penalty =
            (success_deficit * u64::from(self.success_weight_bps) / u64::from(BPS_SCALE)) as u32;
        let latency_excess = quality.latency_ms.saturating_sub(self.latency_baseline_ms);
        let latency_penalty = u64::from(latency_excess / 10)
            .saturating_mul(u64::from(self.latency_penalty_bps_per_10ms))
            .min(u64::from(u32::MAX)) as u32;
        let relay_penalty = (u64::from(quality.relay_ratio_bps) * u64::from(self.relay_weight_bps)
            / u64::from(BPS_SCALE)) as u32;
        let disconnect_penalty = (u64::from(quality.disconnect_bps)
            * u64::from(self.disconnect_weight_bps)
            / u64::from(BPS_SCALE)) as u32;
        let total_penalty = success_penalty
            .saturating_add(latency_penalty)
            .saturating_add(relay_penalty)
            .saturating_add(disconnect_penalty);
        BPS_SCALE
            .saturating_sub(total_penalty)
            .clamp(self.min_quality_bps, BPS_SCALE)
    }
}

/// Admin request payload for creating or updating a rate card version.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NewRateCard {
    pub rate_id: String,
    pub effective_from_ts_ms: u64,
    pub consumer_points_per_mib: u64,
    pub provider_points_per_mib: u64,
    #[serde(default)]
    pub billable_basis: BillableBasis,
    /// Consumer tier name -> basis-point multiplier.
    #[serde(default)]
    pub consumer_tiers: BTreeMap<String, u32>,
    /// Provider region tag -> basis-point multiplier.
    #[serde(default)]
    pub region_modifiers: BTreeMap<String, u32>,
    #[serde(default)]
    pub time_windows: Vec<TimeWindow>,
    #[serde(default)]
    pub quality: QualityModifiers,
}

impl NewRateCard {
    fn as_card(&self, version: u32, created_ts_ms: u64, created_by: &str) -> RateCard {
        RateCard {
            version,
            rate_id: self.rate_id.clone(),
            effective_from_ts_ms: self.effective_from_ts_ms,
            consumer_points_per_mib: self.consumer_points_per_mib,
            provider_points_per_mib: self.provider_points_per_mib,
            billable_basis: self.billable_basis,
            consumer_tiers: self.consumer_tiers.clone(),
            region_modifiers: self.region_modifiers.clone(),
            time_windows: self.time_windows.clone(),
            quality: self.quality.clone(),
            created_ts_ms,
            created_by: created_by.to_owned(),
        }
    }

    pub fn validate(&self) -> Result<(), String> {
        self.as_card(1, 0, "validation").validate_fields()
    }
}

/// One immutable, effective-dated version of the rate table.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RateCard {
    pub version: u32,
    pub rate_id: String,
    pub effective_from_ts_ms: u64,
    pub consumer_points_per_mib: u64,
    pub provider_points_per_mib: u64,
    #[serde(default)]
    pub billable_basis: BillableBasis,
    #[serde(default)]
    pub consumer_tiers: BTreeMap<String, u32>,
    #[serde(default)]
    pub region_modifiers: BTreeMap<String, u32>,
    #[serde(default)]
    pub time_windows: Vec<TimeWindow>,
    #[serde(default)]
    pub quality: QualityModifiers,
    #[serde(default)]
    pub created_ts_ms: u64,
    #[serde(default)]
    pub created_by: String,
}

impl RateCard {
    /// P1-compatible default card: 10 points/MiB consumer, 7 points/MiB
    /// provider, total billable bytes, no modifiers.
    pub fn default_p1() -> Self {
        Self {
            version: 1,
            rate_id: RATE_ID.to_owned(),
            effective_from_ts_ms: 0,
            consumer_points_per_mib: 10,
            provider_points_per_mib: 7,
            billable_basis: BillableBasis::Total,
            consumer_tiers: BTreeMap::new(),
            region_modifiers: BTreeMap::new(),
            time_windows: Vec::new(),
            quality: QualityModifiers::default(),
            created_ts_ms: 0,
            created_by: "system:p1-flat".into(),
        }
    }

    fn validate_fields(&self) -> Result<(), String> {
        validate_label(&self.rate_id, "rate_id", 64)?;
        if !self
            .rate_id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        {
            return Err("rate_id must be ASCII alphanumeric, '-' or '_'".into());
        }
        if self.consumer_points_per_mib == 0 || self.consumer_points_per_mib > MAX_POINTS_PER_MIB {
            return Err(format!(
                "consumer_points_per_mib must be 1..={MAX_POINTS_PER_MIB}"
            ));
        }
        if self.provider_points_per_mib == 0 || self.provider_points_per_mib > MAX_POINTS_PER_MIB {
            return Err(format!(
                "provider_points_per_mib must be 1..={MAX_POINTS_PER_MIB}"
            ));
        }
        for (tier, coeff) in &self.consumer_tiers {
            validate_label(tier, "consumer tier", 64)?;
            validate_bps(*coeff, "consumer tier coeff_bps")?;
        }
        for (region, coeff) in &self.region_modifiers {
            validate_label(region, "region", 64)?;
            validate_bps(*coeff, "region coeff_bps")?;
        }
        let mut seen = [false; 24];
        for window in &self.time_windows {
            window.validate()?;
            window.push_hours(&mut seen)?;
        }
        self.quality.validate()?;
        Ok(())
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.version == 0 {
            return Err("rate card version must be positive".into());
        }
        self.validate_fields()?;
        validate_label(&self.created_by, "created_by", 128)
    }

    fn time_coeff_bps(&self, ts_ms: u64) -> u32 {
        let hour = ((ts_ms / 3_600_000) % 24) as u8;
        self.time_windows
            .iter()
            .find(|window| window.covers(hour))
            .map_or(BPS_SCALE, |window| window.coeff_bps)
    }
}

/// Durable pricing configuration snapshot: every rate version plus the
/// current tier/region assignments and last reported quality snapshots.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PricingSnapshot {
    pub version: u32,
    #[serde(default)]
    pub next_version: u32,
    #[serde(default)]
    pub cards: Vec<RateCard>,
    #[serde(default)]
    pub consumer_tiers: BTreeMap<String, String>,
    #[serde(default)]
    pub edge_regions: BTreeMap<String, String>,
    #[serde(default)]
    pub quality: BTreeMap<String, ProviderQuality>,
}

impl Default for PricingSnapshot {
    fn default() -> Self {
        Self {
            version: PRICING_SNAPSHOT_VERSION,
            next_version: 2,
            cards: vec![RateCard::default_p1()],
            consumer_tiers: BTreeMap::new(),
            edge_regions: BTreeMap::new(),
            quality: BTreeMap::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PricingError {
    Invalid(String),
    NotFound,
    Locked,
    Conflict(String),
}

impl fmt::Display for PricingError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Invalid(msg) | Self::Conflict(msg) => f.write_str(msg),
            Self::NotFound => f.write_str("rate card not found"),
            Self::Locked => f.write_str("rate card is already effective and immutable"),
        }
    }
}

impl std::error::Error for PricingError {}

fn validate_label(value: &str, field: &str, max_len: usize) -> Result<(), String> {
    if value.is_empty() || value.len() > max_len {
        return Err(format!("{field} must be 1..={max_len} characters"));
    }
    if value.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(format!(
            "{field} must not contain whitespace or control characters"
        ));
    }
    Ok(())
}

fn validate_bps(value: u32, field: &str) -> Result<(), String> {
    if (MIN_COEFF_BPS..=MAX_COEFF_BPS).contains(&value) {
        Ok(())
    } else {
        Err(format!(
            "{field} must be {MIN_COEFF_BPS}..={MAX_COEFF_BPS} basis points"
        ))
    }
}

/// Integer settlement amounts computed for one rated event (before any risk
/// daily-cap clamp).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Amounts {
    pub debit: i64,
    pub credit: i64,
    pub fee: i64,
}

/// Result of pricing one event against the rate table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PriceQuote {
    pub rate_version: u32,
    pub rate_id: String,
    pub rated_bytes: u64,
    pub consumer_coeff_bps: u32,
    pub provider_coeff_bps: u32,
    pub region_coeff_bps: u32,
    pub time_coeff_bps: u32,
    pub quality_coeff_bps: u32,
    pub debit: i64,
    pub credit: i64,
    pub fee: i64,
}

/// Apply a basis-point coefficient to a non-negative integer, rounding down.
pub fn apply_bps(points: i64, coeff_bps: u32) -> i64 {
    if points <= 0 {
        return 0;
    }
    let raw = (points as u128).saturating_mul(u128::from(coeff_bps)) / u128::from(BPS_SCALE);
    i64::try_from(raw).unwrap_or(i64::MAX)
}

/// Multiply basis-point coefficients in sequence (each step floors) and clamp
/// the result to `[MIN_COEFF_BPS, MAX_COEFF_BPS]`.
pub fn combine_coeffs(parts: &[u32]) -> u32 {
    let mut acc = u128::from(BPS_SCALE);
    for part in parts {
        acc = acc.saturating_mul(u128::from(*part)) / u128::from(BPS_SCALE);
    }
    acc.clamp(u128::from(MIN_COEFF_BPS), u128::from(MAX_COEFF_BPS)) as u32
}

fn amounts_for(card: &RateCard, rated_bytes: u64, consumer_bps: u32, provider_bps: u32) -> Amounts {
    let debit = apply_bps(
        points(rated_bytes, u128::from(card.consumer_points_per_mib)),
        consumer_bps,
    );
    let raw_credit = apply_bps(
        points(rated_bytes, u128::from(card.provider_points_per_mib)),
        provider_bps,
    );
    let credit = raw_credit.min(debit);
    let fee = debit.saturating_sub(credit);
    Amounts { debit, credit, fee }
}

fn select_card(cards: &[RateCard], ts_ms: u64) -> &RateCard {
    cards
        .iter()
        .rev()
        .find(|card| card.effective_from_ts_ms <= ts_ms)
        .unwrap_or(&cards[0])
}

#[derive(Debug)]
struct RateInner {
    next_version: u32,
    cards: Vec<RateCard>,
    consumer_tiers: BTreeMap<String, String>,
    edge_regions: BTreeMap<String, String>,
    quality: BTreeMap<String, ProviderQuality>,
}

/// Thread-safe versioned rate table shared by the ledger and admin API.
#[derive(Debug)]
pub struct RateTable {
    inner: RwLock<RateInner>,
}

impl Default for RateTable {
    fn default() -> Self {
        Self::new()
    }
}

impl RateTable {
    pub fn new() -> Self {
        Self {
            inner: RwLock::new(RateInner {
                next_version: 2,
                cards: vec![RateCard::default_p1()],
                consumer_tiers: BTreeMap::new(),
                edge_regions: BTreeMap::new(),
                quality: BTreeMap::new(),
            }),
        }
    }

    fn read(&self) -> RwLockReadGuard<'_, RateInner> {
        self.inner.read().unwrap_or_else(PoisonError::into_inner)
    }

    fn write(&self) -> RwLockWriteGuard<'_, RateInner> {
        self.inner.write().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn cards(&self) -> Vec<RateCard> {
        self.read().cards.clone()
    }

    pub fn card(&self, version: u32) -> Option<RateCard> {
        self.read()
            .cards
            .iter()
            .find(|card| card.version == version)
            .cloned()
    }

    /// Card in effect for an event starting at `ts_ms`.
    pub fn current(&self, ts_ms: u64) -> RateCard {
        let inner = self.read();
        select_card(&inner.cards, ts_ms).clone()
    }

    pub fn consumer_tiers(&self) -> BTreeMap<String, String> {
        self.read().consumer_tiers.clone()
    }

    pub fn edge_regions(&self) -> BTreeMap<String, String> {
        self.read().edge_regions.clone()
    }

    pub fn quality(&self) -> BTreeMap<String, ProviderQuality> {
        self.read().quality.clone()
    }

    /// Create a new rate version. Its `effective_from_ts_ms` must be strictly
    /// after the latest existing version; a version already in the past is
    /// immediately active (and therefore locked).
    pub fn create(
        &self,
        request: &NewRateCard,
        actor: &str,
        ts_ms: u64,
    ) -> Result<RateCard, PricingError> {
        validate_label(actor, "actor", 128).map_err(PricingError::Invalid)?;
        request.validate().map_err(PricingError::Invalid)?;
        let mut inner = self.write();
        let last = inner
            .cards
            .last()
            .ok_or_else(|| PricingError::Invalid("rate table is empty".into()))?;
        if request.effective_from_ts_ms <= last.effective_from_ts_ms {
            return Err(PricingError::Conflict(
                "effective_from_ts_ms must be after the previous rate version".into(),
            ));
        }
        let version = inner.next_version;
        inner.next_version = version
            .checked_add(1)
            .ok_or_else(|| PricingError::Invalid("rate version overflow".into()))?;
        let card = request.as_card(version, ts_ms, actor);
        inner.cards.push(card.clone());
        Ok(card)
    }

    /// Replace a not-yet-effective rate card (scheduled change). Effective
    /// cards are immutable so historical events keep replaying unchanged.
    pub fn update(
        &self,
        version: u32,
        request: &NewRateCard,
        ts_ms: u64,
    ) -> Result<RateCard, PricingError> {
        request.validate().map_err(PricingError::Invalid)?;
        let mut inner = self.write();
        let index = inner
            .cards
            .iter()
            .position(|card| card.version == version)
            .ok_or(PricingError::NotFound)?;
        let existing = inner.cards[index].clone();
        if existing.effective_from_ts_ms <= ts_ms {
            return Err(PricingError::Locked);
        }
        if request.effective_from_ts_ms <= ts_ms {
            return Err(PricingError::Invalid(
                "scheduled rate cards must remain in the future".into(),
            ));
        }
        let previous = index
            .checked_sub(1)
            .map(|i| inner.cards[i].effective_from_ts_ms);
        let next = inner
            .cards
            .get(index + 1)
            .map(|card| card.effective_from_ts_ms);
        if previous.is_some_and(|p| request.effective_from_ts_ms <= p)
            || next.is_some_and(|n| request.effective_from_ts_ms >= n)
        {
            return Err(PricingError::Conflict(
                "effective_from_ts_ms must stay between adjacent rate versions".into(),
            ));
        }
        let card = request.as_card(version, existing.created_ts_ms, &existing.created_by);
        inner.cards[index] = card.clone();
        Ok(card)
    }

    /// Delete a not-yet-effective rate card. Version 1 (the P1 baseline) and
    /// already effective cards are immutable.
    pub fn delete(&self, version: u32, ts_ms: u64) -> Result<RateCard, PricingError> {
        let mut inner = self.write();
        let index = inner
            .cards
            .iter()
            .position(|card| card.version == version)
            .ok_or(PricingError::NotFound)?;
        let card = inner.cards[index].clone();
        if version == 1 || card.effective_from_ts_ms <= ts_ms {
            return Err(PricingError::Locked);
        }
        inner.cards.remove(index);
        Ok(card)
    }

    pub fn set_tier(&self, credential_hash: &str, tier: Option<&str>) -> Result<(), PricingError> {
        validate_label(credential_hash, "credential_hash", 128).map_err(PricingError::Invalid)?;
        if let Some(tier) = tier {
            validate_label(tier, "tier", 64).map_err(PricingError::Invalid)?;
        }
        let mut inner = self.write();
        match tier {
            Some(tier) => {
                inner
                    .consumer_tiers
                    .insert(credential_hash.to_owned(), tier.to_owned());
            }
            None => {
                inner.consumer_tiers.remove(credential_hash);
            }
        }
        Ok(())
    }

    pub fn set_region(&self, edge_id: &str, region: Option<&str>) -> Result<(), PricingError> {
        validate_label(edge_id, "edge_id", 128).map_err(PricingError::Invalid)?;
        if let Some(region) = region {
            validate_label(region, "region", 64).map_err(PricingError::Invalid)?;
        }
        let mut inner = self.write();
        match region {
            Some(region) => {
                inner
                    .edge_regions
                    .insert(edge_id.to_owned(), region.to_owned());
            }
            None => {
                inner.edge_regions.remove(edge_id);
            }
        }
        Ok(())
    }

    pub fn set_quality(
        &self,
        edge_id: &str,
        quality: Option<ProviderQuality>,
    ) -> Result<(), PricingError> {
        validate_label(edge_id, "edge_id", 128).map_err(PricingError::Invalid)?;
        if let Some(quality) = &quality {
            quality.validate().map_err(PricingError::Invalid)?;
        }
        let mut inner = self.write();
        match quality {
            Some(quality) => {
                inner.quality.insert(edge_id.to_owned(), quality);
            }
            None => {
                inner.quality.remove(edge_id);
            }
        }
        Ok(())
    }

    /// Price an event against the card effective at `event.start_ts_ms`.
    pub fn quote(&self, event: &BillingEvent) -> PriceQuote {
        let inner = self.read();
        let card = select_card(&inner.cards, event.start_ts_ms);
        let consumer_coeff_bps = inner
            .consumer_tiers
            .get(&event.credential_hash)
            .and_then(|tier| card.consumer_tiers.get(tier).copied())
            .unwrap_or(BPS_SCALE);
        let region_coeff_bps = inner
            .edge_regions
            .get(&event.edge_id)
            .and_then(|region| card.region_modifiers.get(region).copied())
            .unwrap_or(BPS_SCALE);
        let time_coeff_bps = card.time_coeff_bps(event.start_ts_ms);
        let quality_coeff_bps = inner
            .quality
            .get(&event.edge_id)
            .map_or(BPS_SCALE, |quality| card.quality.coefficient_bps(quality));
        let provider_coeff_bps =
            combine_coeffs(&[region_coeff_bps, time_coeff_bps, quality_coeff_bps]);
        let rated_bytes = match card.billable_basis {
            BillableBasis::Total => event.billable_bytes,
            BillableBasis::Downlink => event.bytes_in,
        };
        let amounts = amounts_for(card, rated_bytes, consumer_coeff_bps, provider_coeff_bps);
        PriceQuote {
            rate_version: card.version,
            rate_id: card.rate_id.clone(),
            rated_bytes,
            consumer_coeff_bps,
            provider_coeff_bps,
            region_coeff_bps,
            time_coeff_bps,
            quality_coeff_bps,
            debit: amounts.debit,
            credit: amounts.credit,
            fee: amounts.fee,
        }
    }

    /// Recompute amounts for a historical event entry using its stored rate
    /// version, rated bytes and basis-point coefficients.
    pub fn recompute(
        &self,
        rate_version: u32,
        rated_bytes: u64,
        consumer_coeff_bps: u32,
        provider_coeff_bps: u32,
    ) -> Option<Amounts> {
        let card = self.card(rate_version)?;
        Some(amounts_for(
            &card,
            rated_bytes,
            consumer_coeff_bps,
            provider_coeff_bps,
        ))
    }

    pub fn snapshot(&self) -> PricingSnapshot {
        let inner = self.read();
        PricingSnapshot {
            version: PRICING_SNAPSHOT_VERSION,
            next_version: inner.next_version,
            cards: inner.cards.clone(),
            consumer_tiers: inner.consumer_tiers.clone(),
            edge_regions: inner.edge_regions.clone(),
            quality: inner.quality.clone(),
        }
    }

    /// Replace the table from a persisted snapshot. Invalid or unsupported
    /// snapshots fail closed.
    pub fn restore(&self, snapshot: PricingSnapshot) -> Result<(), String> {
        if snapshot.version != PRICING_SNAPSHOT_VERSION {
            return Err(format!(
                "unsupported pricing snapshot version {}",
                snapshot.version
            ));
        }
        if snapshot.cards.is_empty() {
            return Err("pricing snapshot has no rate cards".into());
        }
        let mut previous_version = 0;
        let mut previous_effective = None;
        for card in &snapshot.cards {
            card.validate()
                .map_err(|e| format!("rate card {}: {e}", card.version))?;
            if card.version <= previous_version {
                return Err("rate card versions must be strictly increasing".into());
            }
            if let Some(previous) = previous_effective {
                if card.effective_from_ts_ms <= previous {
                    return Err("rate card effective_from_ts_ms must be strictly increasing".into());
                }
            }
            previous_version = card.version;
            previous_effective = Some(card.effective_from_ts_ms);
        }
        let first = &snapshot.cards[0];
        if first.version != 1 || first.effective_from_ts_ms != 0 {
            return Err("rate table must start at version 1 effective from 0".into());
        }
        let next_version = if snapshot.next_version == 0 {
            previous_version
                .checked_add(1)
                .ok_or("rate version overflow")?
        } else if snapshot.next_version <= previous_version {
            return Err("next_version must exceed every stored rate version".into());
        } else {
            snapshot.next_version
        };
        for (credential_hash, tier) in &snapshot.consumer_tiers {
            validate_label(credential_hash, "credential_hash", 128)?;
            validate_label(tier, "tier", 64)?;
        }
        for (edge_id, region) in &snapshot.edge_regions {
            validate_label(edge_id, "edge_id", 128)?;
            validate_label(region, "region", 64)?;
        }
        for (edge_id, quality) in &snapshot.quality {
            validate_label(edge_id, "edge_id", 128)?;
            quality.validate()?;
        }
        let mut inner = self.write();
        *inner = RateInner {
            next_version,
            cards: snapshot.cards,
            consumer_tiers: snapshot.consumer_tiers,
            edge_regions: snapshot.edge_regions,
            quality: snapshot.quality,
        };
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pricing::MIB;

    fn event(
        cred: &str,
        edge: &str,
        start_ts_ms: u64,
        bytes_out: u64,
        bytes_in: u64,
    ) -> BillingEvent {
        BillingEvent {
            trace_id: "t1".into(),
            start_ts_ms,
            end_ts_ms: start_ts_ms + 10,
            credential_hash: cred.into(),
            edge_id: edge.into(),
            outcome: "established".into(),
            bytes_out,
            bytes_in,
            billable_bytes: bytes_out + bytes_in,
        }
    }

    fn sample_request(effective_from_ts_ms: u64) -> NewRateCard {
        NewRateCard {
            rate_id: "p2-quality".into(),
            effective_from_ts_ms,
            consumer_points_per_mib: 12,
            provider_points_per_mib: 9,
            billable_basis: BillableBasis::Total,
            consumer_tiers: BTreeMap::from([("vip".into(), 15_000)]),
            region_modifiers: BTreeMap::from([("jp".into(), 12_500)]),
            time_windows: vec![TimeWindow {
                start_hour: 22,
                end_hour: 6,
                coeff_bps: 12_000,
            }],
            quality: QualityModifiers::default(),
        }
    }

    #[test]
    fn default_card_reproduces_p1_flat_amounts() {
        let table = RateTable::new();
        let card = table.current(0);
        assert_eq!(card.version, 1);
        assert_eq!(card.rate_id, "p1-flat");
        let quote = table.quote(&event(
            "cred_12345678",
            &"ab".repeat(32),
            0,
            5 * MIB as u64,
            5 * MIB as u64,
        ));
        assert_eq!(
            (quote.consumer_coeff_bps, quote.provider_coeff_bps),
            (BPS_SCALE, BPS_SCALE)
        );
        assert_eq!((quote.debit, quote.credit, quote.fee), (100, 70, 30));
        assert_eq!(quote.rate_version, 1);
    }

    #[test]
    fn coefficients_are_integer_bps_with_quality_penalties() {
        let quality = ProviderQuality {
            success_bps: 9_000,
            latency_ms: 500,
            relay_ratio_bps: 2_000,
            disconnect_bps: 100,
        };
        let modifiers = QualityModifiers::default();
        // 1000 success deficit + 150 latency (30 x 5) + 1000 relay + 100 disconnect.
        assert_eq!(modifiers.coefficient_bps(&quality), 7_750);
        assert_eq!(combine_coeffs(&[12_500, 12_000, 7_750]), 11_625);
        assert_eq!(
            combine_coeffs(&[MAX_COEFF_BPS, MAX_COEFF_BPS]),
            MAX_COEFF_BPS
        );
        assert_eq!(combine_coeffs(&[1, 1]), MIN_COEFF_BPS);
        // Flooring at every step keeps integer determinism.
        assert_eq!(apply_bps(99, 7_750), 76);
    }

    #[test]
    fn quote_applies_tier_region_time_and_quality() {
        let table = RateTable::new();
        table.create(&sample_request(10_000), "admin-1", 1).unwrap();
        table.set_tier("cred_12345678", Some("vip")).unwrap();
        let edge = "ab".repeat(32);
        table.set_region(&edge, Some("jp")).unwrap();
        table
            .set_quality(
                &edge,
                Some(ProviderQuality {
                    success_bps: 9_000,
                    latency_ms: 500,
                    relay_ratio_bps: 2_000,
                    disconnect_bps: 100,
                }),
            )
            .unwrap();
        // Hour 23 UTC on day 1.
        let start = 86_400_000 + 23 * 3_600_000;
        let quote = table.quote(&event(
            "cred_12345678",
            &edge,
            start,
            6 * MIB as u64,
            4 * MIB as u64,
        ));
        assert_eq!(quote.rate_version, 2);
        assert_eq!(quote.consumer_coeff_bps, 15_000);
        assert_eq!(quote.region_coeff_bps, 12_500);
        assert_eq!(quote.time_coeff_bps, 12_000);
        assert_eq!(quote.quality_coeff_bps, 7_750);
        assert_eq!(quote.provider_coeff_bps, 11_625);
        // 10 MiB rated: consumer 12 ppm x 1.5 = 180; provider 9 ppm x 1.1625 = 104.
        assert_eq!((quote.debit, quote.credit, quote.fee), (180, 104, 76));
        assert_eq!(quote.debit, quote.credit + quote.fee);
        let recomputed = table
            .recompute(
                quote.rate_version,
                quote.rated_bytes,
                quote.consumer_coeff_bps,
                quote.provider_coeff_bps,
            )
            .unwrap();
        assert_eq!(
            (recomputed.debit, recomputed.credit, recomputed.fee),
            (quote.debit, quote.credit, quote.fee)
        );
        // Outside the nightly window and without a region assignment the
        // modifiers stay at 1.0x.
        let daytime = 86_400_000 + 12 * 3_600_000;
        let plain = table.quote(&event(
            "cred_99999999",
            &"cd".repeat(32),
            daytime,
            0,
            MIB as u64,
        ));
        assert_eq!(plain.rate_version, 2);
        assert_eq!(plain.consumer_coeff_bps, BPS_SCALE);
        assert_eq!(plain.provider_coeff_bps, BPS_SCALE);
        assert_eq!((plain.debit, plain.credit, plain.fee), (12, 9, 3));
    }

    #[test]
    fn downlink_basis_prices_bytes_in_only() {
        let table = RateTable::new();
        let mut req = sample_request(1);
        req.billable_basis = BillableBasis::Downlink;
        req.consumer_tiers.clear();
        req.time_windows.clear();
        req.consumer_points_per_mib = 10;
        req.provider_points_per_mib = 7;
        table.create(&req, "admin-1", 0).unwrap();
        let quote = table.quote(&event(
            "cred_12345678",
            &"ab".repeat(32),
            1,
            6 * MIB as u64,
            4 * MIB as u64,
        ));
        assert_eq!(quote.rated_bytes, 4 * MIB as u64);
        assert_eq!((quote.debit, quote.credit, quote.fee), (40, 28, 12));
    }

    #[test]
    fn rate_card_validation_rejects_bad_cards() {
        assert!(sample_request(1).validate().is_ok());
        let mut zero = sample_request(1);
        zero.consumer_points_per_mib = 0;
        assert!(zero.validate().is_err());
        let mut bad_bps = sample_request(1);
        bad_bps.region_modifiers.insert("jp".into(), 0);
        assert!(bad_bps.validate().is_err());
        let mut overlap = sample_request(1);
        overlap.time_windows.push(TimeWindow {
            start_hour: 5,
            end_hour: 7,
            coeff_bps: 11_000,
        });
        assert!(overlap.validate().is_err());
        let mut bad_hour = sample_request(1);
        bad_hour.time_windows.push(TimeWindow {
            start_hour: 24,
            end_hour: 2,
            coeff_bps: 11_000,
        });
        assert!(bad_hour.validate().is_err());
        let mut bad_quality = sample_request(1);
        bad_quality.quality.min_quality_bps = 0;
        assert!(bad_quality.validate().is_err());
    }

    #[test]
    fn create_update_delete_respect_effective_windows() {
        let table = RateTable::new();
        // Effective ordering must increase.
        let mut bad = sample_request(0);
        assert_eq!(
            table.create(&bad, "admin-1", 100),
            Err(PricingError::Conflict(
                "effective_from_ts_ms must be after the previous rate version".into()
            ))
        );
        bad.effective_from_ts_ms = 1_000;
        let created = table.create(&bad, "admin-1", 100).unwrap();
        assert_eq!(created.version, 2);
        assert_eq!(created.created_by, "admin-1");
        let mut changed = sample_request(1_500);
        changed.consumer_points_per_mib = 20;
        let updated = table.update(2, &changed, 200).unwrap();
        assert_eq!(updated.consumer_points_per_mib, 20);
        assert_eq!(updated.created_by, "admin-1");
        // Cannot move an effective card into the past.
        let past = sample_request(100);
        assert!(matches!(
            table.update(2, &past, 200),
            Err(PricingError::Invalid(_))
        ));
        // Once effective, update/delete are locked.
        assert_eq!(
            table.update(2, &sample_request(2_000), 2_000),
            Err(PricingError::Locked)
        );
        assert_eq!(table.delete(2, 2_000), Err(PricingError::Locked));
        // Version 1 can never be deleted.
        assert_eq!(table.delete(1, 0), Err(PricingError::Locked));
        // Future cards can be deleted; version numbers are not reused.
        let next = table
            .create(&sample_request(5_000), "admin-1", 300)
            .unwrap();
        assert_eq!(next.version, 3);
        assert_eq!(table.delete(3, 400), Ok(next));
        let recreated = table
            .create(&sample_request(6_000), "admin-1", 500)
            .unwrap();
        assert_eq!(recreated.version, 4);
        assert_eq!(table.delete(99, 0), Err(PricingError::NotFound));
    }

    #[test]
    fn snapshot_roundtrip_and_validation() {
        let table = RateTable::new();
        table
            .create(&sample_request(1_000), "admin-1", 100)
            .unwrap();
        table.set_tier("cred_12345678", Some("vip")).unwrap();
        table.set_region(&"ab".repeat(32), Some("jp")).unwrap();
        table
            .set_quality(
                &"ab".repeat(32),
                Some(ProviderQuality {
                    success_bps: 8_000,
                    latency_ms: 300,
                    relay_ratio_bps: 500,
                    disconnect_bps: 50,
                }),
            )
            .unwrap();
        let snap = table.snapshot();
        let restored = RateTable::new();
        restored.restore(snap.clone()).unwrap();
        assert_eq!(restored.snapshot(), snap);
        assert_eq!(restored.current(2_000).version, 2);
        // Invalid snapshot versions and broken ordering fail closed.
        let mut wrong = snap.clone();
        wrong.version = 99;
        assert!(restored.restore(wrong).is_err());
        let mut unordered = snap.clone();
        unordered.cards.swap(0, 1);
        assert!(restored.restore(unordered).is_err());
        let mut empty = snap;
        empty.cards.clear();
        assert!(restored.restore(empty).is_err());
        let mut bad_quality = RateTable::new().snapshot();
        bad_quality.quality.insert(
            "edge".into(),
            ProviderQuality {
                success_bps: 10_001,
                latency_ms: 0,
                relay_ratio_bps: 0,
                disconnect_bps: 0,
            },
        );
        assert!(restored.restore(bad_quality).is_err());
    }
}

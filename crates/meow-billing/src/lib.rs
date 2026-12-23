//! P1 in-platform double-entry points ledger (spec `docs/specs/meow-billing-p1.md`).
//!
//! Gateway-side `TrafficFlow` is the sole billing source of truth; balances are
//! derived from immutable append-only entries. No cash settlement, no floating
//! point, no inline secrets.

pub mod api;
pub mod authenticity;
pub mod ledger;
pub mod model;
pub mod onboarding;
pub mod pricing;
pub mod rates;
pub mod report;
pub mod risk;
pub mod sink;
pub mod wal;

pub use authenticity::{
    host_matches_blocklist, mask_ip, AuthenticityError, AuthenticityPolicy, AuthenticitySnapshot,
    EdgeAuthenticityStore, EdgeEligibilityRecord, EdgeEligibilityView, EligibilityAction,
    EligibilityEvent, EligibilityStatus, IneligibilityReason, IpClassification, IpClassifier,
    ManualOverride, ManualOverrideView, NetworkDirectory, NetworkEntry, NetworkKind,
    TermsAcceptance, AUTHENTICITY_SNAPSHOT_VERSION, CURRENT_TERMS_VERSION, MAX_BLOCKED_DOMAINS,
    NETWORK_TABLE_VERSION,
};
pub use ledger::{
    consumer_account, provider_account, EdgeOwnerSpan, IngestMetrics, Ledger, LedgerCounters,
    MatureReport, PLATFORM_ACCOUNT,
};
pub use model::{
    Account, AccountSnapshot, AccountStatus, BillingError, BillingEvent, EntryKind, EntryState,
    LedgerEntry, OwnerType, ReconcileDiff, Reservation, Settlement,
};
pub use onboarding::{
    complete_join, generate_invite_code, generate_report_token, generate_wallet_token,
    hash_invite_code, invite_audit_diff, issue_invite, revoke_invite, Invite, InviteBootstrap,
    InviteError, InviteStore, JoinRequest, JoinResponse, MemoryInviteStore, NewInvite, ReportToken,
    WalletScope, CURRENT_EDGE_AGREEMENT_VERSION, DEFAULT_INVITE_TTL_SECS, JOIN_ACTOR,
    MAX_INVITE_TTL_SECS, MAX_INVITE_USES, MAX_RELAY_URLS, WALLET_TOKEN_PREFIX,
};
pub use pricing::{
    default_reserve_points, is_billable, points, settlement_amounts, BILLABLE_OUTCOME,
    DEFAULT_RESERVE_MIB, MIB, MIN_BILLABLE_BYTES, POINTS_PER_MIB, RATE_ID, RESERVATION_TTL_MS,
    R_CONSUMER, R_PROVIDER,
};
pub use rates::{
    apply_bps, combine_coeffs, Amounts, BillableBasis, NewRateCard, PriceQuote, PricingError,
    PricingSnapshot, ProviderQuality, QualityModifiers, RateCard, RateTable, TimeWindow, BPS_SCALE,
    MAX_COEFF_BPS, MIN_COEFF_BPS, PRICING_SNAPSHOT_VERSION,
};
pub use report::{parse_utc_date, utc_date, utc_day_bounds, DailyReport, ReportRank, REPORT_TOP_N};
pub use risk::{
    utc_day, IdentityError, IdentityGraph, IdentityLink, IdentitySnapshot, RiskPolicy,
    IDENTITY_KINDS, IDENTITY_SNAPSHOT_VERSION,
};
pub use wal::{LedgerStore, MemoryLedger, WalLedger};

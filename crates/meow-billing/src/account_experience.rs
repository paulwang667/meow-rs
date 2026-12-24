//! P1 user experience primitives: in-app notifications, publication history
//! (terms / points rules / announcements) and self-service invite issuances.
//!
//! Everything lives in `accounts.json` with `#[serde(default)]` fields so
//! existing deployments load without migration. No external mail/SMS channel
//! is introduced: contacts remain optional appeal hints, never a login or
//! delivery factor, and users can opt out per category.

use rand::RngCore;
use serde::{Deserialize, Serialize};

use crate::account::{AccountState, CURRENT_PLATFORM_TERMS_VERSION};

pub const MAX_NOTIFICATIONS: usize = 200;
pub const MAX_ANNOUNCEMENTS: usize = 50;
pub const MAX_SELF_INVITE_ISSUANCES: usize = 500;
pub const MAX_NOTIFICATION_TEXT: usize = 500;
pub const DEFAULT_DISPUTE_WINDOW_DAYS: u64 = 7;

pub const NOTIFICATION_APPEAL_RESOLVED: &str = "appeal_resolved";
pub const NOTIFICATION_TERMS_UPDATED: &str = "terms_updated";
pub const NOTIFICATION_CREDENTIAL_REVOKED: &str = "credential_revoked";
pub const NOTIFICATION_CREDENTIAL_ROTATED: &str = "credential_rotated";
pub const NOTIFICATION_ELIGIBILITY_CHANGED: &str = "eligibility_changed";
pub const NOTIFICATION_POINTS_UNFROZEN: &str = "points_unfrozen";
pub const NOTIFICATION_ANNOUNCEMENT: &str = "announcement";

pub const NOTIFICATION_KINDS: &[&str] = &[
    NOTIFICATION_APPEAL_RESOLVED,
    NOTIFICATION_TERMS_UPDATED,
    NOTIFICATION_CREDENTIAL_REVOKED,
    NOTIFICATION_CREDENTIAL_ROTATED,
    NOTIFICATION_ELIGIBILITY_CHANGED,
    NOTIFICATION_POINTS_UNFROZEN,
    NOTIFICATION_ANNOUNCEMENT,
];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Notification {
    pub id: String,
    pub account_id: String,
    pub kind: String,
    pub title: String,
    pub body: String,
    pub created_ts_ms: u64,
    pub read_ts_ms: Option<u64>,
    /// Monotonic insertion order for deterministic newest-first listing when
    /// multiple notifications are created within the same millisecond.
    #[serde(default)]
    pub seq: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action_hint: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NotificationPrefs {
    pub account_id: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub muted_kinds: Vec<String>,
}

fn default_true() -> bool {
    true
}

impl NotificationPrefs {
    pub fn accepts(&self, kind: &str) -> bool {
        self.enabled && !self.muted_kinds.iter().any(|k| k == kind)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Announcement {
    pub version: String,
    /// `terms` | `points_rules` | `announcement`.
    pub kind: String,
    pub title: String,
    pub summary: String,
    pub notice_ts_ms: u64,
    pub effective_ts_ms: u64,
    pub published_ts_ms: u64,
    pub published_by: String,
    pub requires_reaccept: bool,
    pub active: bool,
}

impl Announcement {
    pub fn is_visible(&self, ts_ms: u64) -> bool {
        self.active && ts_ms >= self.notice_ts_ms
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SelfInviteIssuance {
    pub id: String,
    pub account_id: String,
    pub code_hash: String,
    pub ts_ms: u64,
}

pub fn generate_notification_id() -> String {
    let mut bytes = [0u8; 12];
    rand::rng().fill_bytes(&mut bytes);
    format!("ntf_{}", hex::encode(bytes))
}

pub fn generate_issuance_id() -> String {
    let mut bytes = [0u8; 12];
    rand::rng().fill_bytes(&mut bytes);
    format!("sinv_{}", hex::encode(bytes))
}

/// Append one in-app notification when the recipient's preferences allow it.
/// Caps the inbox at [`MAX_NOTIFICATIONS`], dropping the oldest read entry
/// first (or the oldest entry if none are read).
pub fn push_notification(
    state: &mut AccountState,
    account_id: &str,
    kind: &str,
    title: &str,
    body: &str,
    action_hint: Option<&str>,
    ts_ms: u64,
) -> bool {
    if !NOTIFICATION_KINDS.contains(&kind) {
        return false;
    }
    let allowed = state
        .notification_prefs
        .iter()
        .find(|prefs| prefs.account_id == account_id)
        .is_none_or(|prefs| prefs.accepts(kind));
    if !allowed {
        return false;
    }
    if state.notifications.len() >= MAX_NOTIFICATIONS {
        let drop_idx = state
            .notifications
            .iter()
            .position(|n| n.read_ts_ms.is_some())
            .unwrap_or(0);
        state.notifications.remove(drop_idx);
    }
    let seq = state
        .notifications
        .iter()
        .map(|n| n.seq)
        .max()
        .unwrap_or(0)
        .saturating_add(1);
    state.notifications.push(Notification {
        id: generate_notification_id(),
        account_id: account_id.to_owned(),
        kind: kind.to_owned(),
        title: title.chars().take(MAX_NOTIFICATION_TEXT).collect(),
        body: body.chars().take(MAX_NOTIFICATION_TEXT).collect(),
        created_ts_ms: ts_ms,
        read_ts_ms: None,
        seq,
        action_hint: action_hint.map(|s| s.chars().take(128).collect()),
    });
    true
}

/// Effective terms version: the newest active `terms` publication once its
/// effective timestamp has arrived, otherwise the compiled-in baseline version.
pub fn effective_terms_version(state: &AccountState, ts_ms: u64) -> String {
    state
        .announcements
        .iter()
        .filter(|a| a.kind == "terms" && a.active && a.effective_ts_ms <= ts_ms)
        .max_by(|a, b| {
            a.effective_ts_ms
                .cmp(&b.effective_ts_ms)
                .then_with(|| a.version.cmp(&b.version))
        })
        .map_or_else(
            || CURRENT_PLATFORM_TERMS_VERSION.to_owned(),
            |a| a.version.clone(),
        )
}

pub fn account_accepts_effective_terms(state: &AccountState, account_id: &str, ts_ms: u64) -> bool {
    state.find_account(account_id).is_some_and(|acc| {
        acc.terms_version.as_deref() == Some(effective_terms_version(state, ts_ms).as_str())
    })
}

/// Notify every active account of a newly effective publication / policy.
pub fn notify_active_accounts(
    state: &mut AccountState,
    kind: &str,
    title: &str,
    body: &str,
    action_hint: Option<&str>,
    ts_ms: u64,
) -> usize {
    let recipients: Vec<String> = state
        .accounts
        .iter()
        .filter(|a| a.is_active())
        .map(|a| a.account_id.clone())
        .collect();
    let mut sent = 0;
    for account_id in recipients {
        if push_notification(state, &account_id, kind, title, body, action_hint, ts_ms) {
            sent += 1;
        }
    }
    sent
}

#[cfg(test)]
mod tests {
    use super::*;

    fn state() -> AccountState {
        AccountState::default()
    }

    #[test]
    fn notifications_respect_preferences_and_cap() {
        let mut s = state();
        assert!(push_notification(
            &mut s,
            "acct_1",
            NOTIFICATION_APPEAL_RESOLVED,
            "Appeal closed",
            "Your appeal was reviewed.",
            Some("/portal"),
            100,
        ));
        assert_eq!(s.notifications.len(), 1);
        assert_eq!(s.notifications[0].read_ts_ms, None);

        s.notification_prefs.push(NotificationPrefs {
            account_id: "acct_1".into(),
            enabled: false,
            muted_kinds: vec![],
        });
        assert!(!push_notification(
            &mut s,
            "acct_1",
            NOTIFICATION_TERMS_UPDATED,
            "Terms",
            "New terms",
            None,
            200,
        ));
        assert_eq!(s.notifications.len(), 1);

        s.notification_prefs[0].enabled = true;
        s.notification_prefs[0].muted_kinds = vec![NOTIFICATION_TERMS_UPDATED.into()];
        assert!(!push_notification(
            &mut s,
            "acct_1",
            NOTIFICATION_TERMS_UPDATED,
            "Terms",
            "New terms",
            None,
            200,
        ));
        assert!(push_notification(
            &mut s,
            "acct_1",
            NOTIFICATION_CREDENTIAL_REVOKED,
            "Revoked",
            "A credential was revoked.",
            None,
            200,
        ));
        assert_eq!(s.notifications.len(), 2);
        assert!(!push_notification(
            &mut s,
            "acct_1",
            "unknown_kind",
            "x",
            "y",
            None,
            300,
        ));
    }

    #[test]
    fn effective_terms_follow_active_publication() {
        let mut s = state();
        assert_eq!(
            effective_terms_version(&s, 1000),
            CURRENT_PLATFORM_TERMS_VERSION
        );
        s.announcements.push(Announcement {
            version: "platform-v2".into(),
            kind: "terms".into(),
            title: "Updated terms".into(),
            summary: "Summary".into(),
            notice_ts_ms: 500,
            effective_ts_ms: 2000,
            published_ts_ms: 100,
            published_by: "admin".into(),
            requires_reaccept: true,
            active: true,
        });
        assert_eq!(
            effective_terms_version(&s, 400),
            CURRENT_PLATFORM_TERMS_VERSION
        );
        assert_eq!(
            effective_terms_version(&s, 500),
            CURRENT_PLATFORM_TERMS_VERSION
        );
        assert_eq!(effective_terms_version(&s, 2000), "platform-v2");
        s.announcements[0].active = false;
        assert_eq!(
            effective_terms_version(&s, 3000),
            CURRENT_PLATFORM_TERMS_VERSION
        );
    }
}

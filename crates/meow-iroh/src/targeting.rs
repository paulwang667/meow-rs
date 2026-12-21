//! Targeting: parse routing intent from the proxy username (spec §6.1/§6.2)
//! and filter candidate edges by their declared geo tags.
//!
//! A Clash client encodes targeting in the SOCKS5/HTTP username so the scheme
//! is client-agnostic — any Clash/Mihomo, browser, or script works:
//!
//! ```text
//! acme-region-us-city-la-session-s123
//! ```
//!
//! Segments are `-`-separated `key-value` pairs. The leading segments that
//! are not a recognized key form the *credential* (a tenant/identity label);
//! recognized keys are `region`, `city`, `isp`, `session`. Values are a single
//! segment (lowercase, may contain `_`/`.`/digits), which keeps parsing
//! unambiguous and the username short. Unknown keys are ignored rather than
//! rejected, so forward-compatible clients can add hints.
//!
//! Fail-closed (spec §6.2): when a request names a region/city/isp, only edges
//! whose declared tags match are candidates. If none match, the caller must
//! fail the dial (503) — never fall back to the whole pool. A request with no
//! targeting keys is unrestricted: it may use any edge in the group.

use std::collections::HashSet;

use meow_common::MeowError;
use smol_str::SmolStr;

/// Routing intent decoded from one proxy username.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Targeting {
    /// Leading non-key segments, joined by `-` (tenant/identity label).
    pub credential: SmolStr,
    pub region: Option<SmolStr>,
    pub city: Option<SmolStr>,
    pub isp: Option<SmolStr>,
    /// Sticky-session id; `Some("")` is treated as absent.
    pub session: Option<SmolStr>,
}

impl Targeting {
    /// Whether any geographic constraint was supplied.
    pub fn has_geo(&self) -> bool {
        self.region.is_some() || self.city.is_some() || self.isp.is_some()
    }

    /// The sticky key `(credential, session)` — only meaningful when
    /// `session` is present.
    pub fn sticky_key(&self) -> Option<(SmolStr, SmolStr)> {
        match (
            &self.session,
            self.session.as_ref().is_some_and(|s| !s.is_empty()),
        ) {
            (Some(s), true) => Some((self.credential.clone(), s.clone())),
            _ => None,
        }
    }
}

/// Geo tags declared on one `type: iroh` edge proxy. Matching is
/// case-insensitive and compares normalized (lowercase, trimmed) values.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EdgeTags {
    pub region: Option<SmolStr>,
    pub city: Option<SmolStr>,
    pub isp: Option<SmolStr>,
}

fn normalize(value: &str) -> Option<SmolStr> {
    let v = value.trim().to_ascii_lowercase();
    (!v.is_empty()).then(|| SmolStr::from(v))
}

/// Parse a proxy username into [`Targeting`]. Never fails: an empty or
/// malformed username simply yields no constraints (and no session), which
/// the group treats as "unrestricted, no stickiness".
///
/// Grammar: `-`-separated tokens. A token equal to a recognized key
/// (`region`/`city`/`isp`/`session`) consumes the *next* token as its value;
/// all other tokens before the first key form the credential prefix. A
/// trailing key with no value is ignored. Compound values use `_`/`.`
/// (`region-us_west`), not `-`, so the grammar stays unambiguous.
pub fn parse_username(username: &str) -> Targeting {
    let mut out = Targeting::default();
    let mut credential: Vec<&str> = Vec::new();
    let mut seen: HashSet<&'static str> = HashSet::new();
    let mut pending: Option<&'static str> = None;
    let mut in_credential = true;

    for seg in username.split('-') {
        if seg.is_empty() {
            continue;
        }
        if let Some(key) = pending.take() {
            // This token is the value of the preceding key.
            assign(&mut out, key, seg, &mut seen);
            continue;
        }
        match seg {
            "region" | "city" | "isp" | "session" => {
                in_credential = false;
                pending = Some(match seg {
                    "region" => "region",
                    "city" => "city",
                    "isp" => "isp",
                    _ => "session",
                });
            }
            other if in_credential => credential.push(other),
            // A bare token after keys started but not consumed by any key:
            // ignore it (forward-compatible with extra client hints).
            _ => {}
        }
    }

    out.credential = SmolStr::from(credential.join("-"));
    out
}

fn assign(out: &mut Targeting, key: &str, value: &str, seen: &mut HashSet<&'static str>) {
    let Some(v) = normalize(value) else { return };
    // First occurrence wins: a duplicate key in the username must not let a
    // later segment override the operator's targeting.
    match key {
        "region" if seen.insert("region") => out.region = Some(v),
        "city" if seen.insert("city") => out.city = Some(v),
        "isp" if seen.insert("isp") => out.isp = Some(v),
        "session" if seen.insert("session") => out.session = Some(v),
        _ => {}
    }
}

/// Whether `tags` satisfy the constraints in `targeting`.
///
/// - A missing constraint matches any tag.
/// - A present constraint requires the edge to declare the same tag
///   (case-insensitive). An edge with no tag for that axis cannot satisfy a
///   constraint on it — this is the fail-closed behavior.
pub fn tags_match(tags: &EdgeTags, targeting: &Targeting) -> bool {
    fn axis(want: Option<&SmolStr>, have: Option<&SmolStr>) -> bool {
        match want {
            None => true,
            Some(w) => have.is_some_and(|h| h.eq_ignore_ascii_case(w.as_str())),
        }
    }
    axis(targeting.region.as_ref(), tags.region.as_ref())
        && axis(targeting.city.as_ref(), tags.city.as_ref())
        && axis(targeting.isp.as_ref(), tags.isp.as_ref())
}

/// Validate that a group declared with `targeting: true` has enough tag
/// coverage to make filtering meaningful. Called at config load time.
pub fn validate_edge_tags(
    tags: &EdgeTags,
    group_has_targeting: bool,
) -> std::result::Result<(), MeowError> {
    if group_has_targeting && tags.region.is_none() && tags.city.is_none() && tags.isp.is_none() {
        return Err(MeowError::Config(
            "residential-pool with targeting: true has an edge with no region/city/isp tags; \
             targeting would fail closed for that edge. Declare tags on every member."
                .into(),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_full_username() {
        let t = parse_username("acme-region-us-city-la-session-s123");
        assert_eq!(t.credential, "acme");
        assert_eq!(t.region.as_deref(), Some("us"));
        assert_eq!(t.city.as_deref(), Some("la"));
        assert_eq!(t.session.as_deref(), Some("s123"));
        assert!(t.has_geo());
    }

    #[test]
    fn region_value_can_be_multi_segment() {
        // `region-us-west` is read as region=us, then `west` is a bare
        // credential-ish token — but since a key was pending it is consumed
        // as the value. Documented grammar: values are single segments; use
        // `region-us_west` for compound values.
        let t = parse_username("acme-region-us_west-session-x");
        assert_eq!(t.region.as_deref(), Some("us_west"));
        assert_eq!(t.session.as_deref(), Some("x"));
    }

    #[test]
    fn no_targeting_is_unrestricted() {
        let t = parse_username("acme");
        assert!(!t.has_geo());
        assert_eq!(t.credential, "acme");
        assert_eq!(t.sticky_key(), None);
    }

    #[test]
    fn empty_session_is_no_stickiness() {
        let t = parse_username("acme-region-us-session-");
        assert_eq!(t.session.as_deref(), None);
        assert_eq!(t.sticky_key(), None);
    }

    #[test]
    fn sticky_key_is_credential_plus_session() {
        let t = parse_username("tenant1-region-us-session-abc");
        assert_eq!(
            t.sticky_key(),
            Some((SmolStr::from("tenant1"), SmolStr::from("abc")))
        );
    }

    #[test]
    fn first_key_occurrence_wins() {
        let t = parse_username("acme-region-us-region-jp");
        assert_eq!(t.region.as_deref(), Some("us"));
    }

    #[test]
    fn tags_match_axes() {
        let tags = EdgeTags {
            region: Some("us".into()),
            city: Some("la".into()),
            isp: None,
        };
        assert!(tags_match(&tags, &parse_username("x-region-us")));
        assert!(tags_match(&tags, &parse_username("x-region-us-city-la")));
        assert!(!tags_match(&tags, &parse_username("x-region-jp")));
        assert!(!tags_match(&tags, &parse_username("x-city-ny")));
        assert!(!tags_match(&tags, &parse_username("x-isp-comcast")));
        assert!(tags_match(&tags, &parse_username("x"))); // unrestricted
    }

    #[test]
    fn case_insensitive_match() {
        let tags = EdgeTags {
            region: Some("US".into()),
            city: Some("LA".into()),
            isp: None,
        };
        assert!(tags_match(&tags, &parse_username("x-region-us-city-la")));
    }

    #[test]
    fn validate_requires_tags_when_targeting() {
        let empty = EdgeTags::default();
        assert!(validate_edge_tags(&empty, true).is_err());
        assert!(validate_edge_tags(&empty, false).is_ok());
        let tagged = EdgeTags {
            region: Some("us".into()),
            ..Default::default()
        };
        assert!(validate_edge_tags(&tagged, true).is_ok());
    }
}

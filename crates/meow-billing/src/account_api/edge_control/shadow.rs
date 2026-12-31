//! In-memory preview only. One controller process serializes both keys under
//! the same lock. No token or gateway authorization is produced, even on restart.
use std::collections::HashMap;

const LEASE: u64 = 45000;
const GUARD: u64 = 5000;

#[derive(Default)]
struct Slot {
    exit: String,
    index: usize,
    epoch: u64,
    renewed: u64,
    closed: bool,
    observed: u64,
    recovery: Option<(u64, u64)>,
}

#[derive(Default)]
pub(super) struct Book {
    families: HashMap<String, Slot>,
    generation: u64,
}

impl Book {
    pub(super) fn can_return(&self, family: &str, epoch: u64, now: u64) -> bool {
        self.families.get(family).is_some_and(|s| {
            s.epoch == epoch
                && s.index == 1
                && !s.closed
                && now >= s.observed
                && now.saturating_sub(s.renewed) < LEASE
                && s.recovery.is_some_and(|(start, last)| {
                    last.saturating_sub(start) >= 300000
                        && now.saturating_sub(last) <= super::ONLINE_MS
                })
        })
    }
    pub(super) fn request_return(&mut self, family: &str, epoch: u64, now: u64) -> bool {
        if !self.can_return(family, epoch, now) {
            return false;
        }
        // Never move an existing flow. A fresh observation after expiry is required.
        self.families.get_mut(family).unwrap().closed = true;
        true
    }
    pub(super) fn observe(
        &mut self,
        family: &str,
        exit: Option<&str>,
        beats: [Option<u64>; 2],
        now: u64,
        paused: bool,
    ) -> (&'static str, Option<usize>, u64) {
        let beats = beats.map(|v| {
            v.filter(|ts| {
                now.checked_sub(*ts)
                    .is_some_and(|age| age <= super::ONLINE_MS)
            })
        });
        let reason = if paused {
            Some("paused")
        } else if exit.is_none() {
            Some("unverified")
        } else {
            None
        };
        if let Some(s) = self.families.get_mut(family) {
            if now < s.observed {
                return ("stale", None, s.epoch);
            }
            s.observed = now;
            if reason.is_some() || exit != Some(s.exit.as_str()) {
                s.closed = true;
            }
            let age = now.saturating_sub(s.renewed);
            if !s.closed && age < LEASE {
                if let Some(seen) = beats[s.index].filter(|t| *t >= s.renewed) {
                    s.renewed = seen;
                    if s.index == 1 {
                        s.recovery = beats[0].map(|ts| {
                            let start = s
                                .recovery
                                .filter(|(_, last)| {
                                    ts.checked_sub(*last)
                                        .is_some_and(|gap| gap <= super::ONLINE_MS)
                                })
                                .map_or(ts, |(start, _)| start);
                            (start, ts)
                        });
                    }
                    return ("preview", Some(s.index), s.epoch);
                }
                s.closed = true;
            }
            if age < LEASE + GUARD {
                return (reason.unwrap_or("guard"), None, s.epoch);
            }
        }
        self.families
            .retain(|_, s| now.saturating_sub(s.renewed) < LEASE + GUARD);
        if let Some(r) = reason {
            return (r, None, 0);
        }
        let exit = exit.expect("verified");
        if self.families.values().any(|s| s.exit == exit) {
            return ("conflict", None, 0);
        }
        let Some(index) = beats.iter().position(Option::is_some) else {
            return ("waiting", None, 0);
        };
        self.generation += 1;
        self.families.insert(
            family.into(),
            Slot {
                exit: exit.into(),
                index,
                epoch: self.generation,
                renewed: beats[index].unwrap(),
                closed: false,
                observed: now,
                recovery: None,
            },
        );
        ("preview", Some(index), self.generation)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn a_thousand_fenced_switches_do_not_overlap_or_replay() {
        let mut book = Book::default();
        let mut t = 1000;
        let mut i = 0;
        for epoch in 1..=1001 {
            let mut beats = [None, None];
            beats[i] = Some(t);
            let (_, holder, generation) = book.observe("home", Some("ip"), beats, t, false);
            assert_eq!((holder, generation), (Some(i), epoch));
            assert_eq!(book.observe("other", Some("ip"), beats, t, false).1, None);
            assert_eq!(
                book.observe("home", Some("ip"), beats, t - 1, false).1,
                None
            );
            let mut next = [None, None];
            next[1 - i] = Some(t + 49999);
            assert_eq!(
                book.observe("home", Some("ip"), next, t + 49999, false).1,
                None
            );
            t += 50000;
            i = 1 - i;
        }
    }
    #[test]
    fn pause_changed_exit_and_unverified_paths_never_select_a_device() {
        let mut b = Book::default();
        let both = [Some(1000); 2];
        assert_eq!(b.observe("h", Some("ip"), both, 1000, false).1, Some(0));
        assert_eq!(b.observe("h", Some("ip"), both, 1001, true).1, None);
        assert_eq!(b.observe("h", None, both, 1002, false).1, None);
        assert_eq!(b.observe("h", Some("new"), both, 1003, false).1, None);
        assert_eq!(b.observe("h", Some("ip"), both, 1004, false).1, None);
        assert_eq!(b.observe("h", Some("ip"), both, 60000, false).1, None);
    }
    #[test]
    fn failback_requires_five_minutes_then_explicit_request_and_guard() {
        let mut b = Book::default();
        let (_, _, epoch) = b.observe("h", Some("ip"), [None, Some(1)], 1, false);
        for t in (10001..=300001).step_by(10000) {
            b.observe("h", Some("ip"), [Some(t); 2], t, false);
            assert!(!b.request_return("h", epoch, t));
        }
        let t = 310001;
        b.observe("h", Some("ip"), [Some(t); 2], t, false);
        assert!(!b.request_return("h", epoch + 1, t));
        assert!(b.request_return("h", epoch, t));
        assert!(!b.request_return("h", epoch, t));
        assert_eq!(
            b.observe("h", Some("ip"), [Some(t + 49000); 2], t + 49000, false)
                .1,
            None
        );
        assert_eq!(
            b.observe("h", Some("ip"), [Some(t + 50000); 2], t + 50000, false)
                .1,
            Some(0)
        );
    }

    #[test]
    fn recovered_primary_does_not_preempt_standby() {
        let mut b = Book::default();
        assert_eq!(
            b.observe("h", Some("ip"), [None, Some(1)], 1, false).1,
            Some(1)
        );
        for t in (10001..=330001).step_by(10000) {
            assert_eq!(
                b.observe("h", Some("ip"), [Some(t); 2], t, false).1,
                Some(1)
            );
        }
    }
}

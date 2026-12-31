use super::{write_durable, PathBuf};
use meow_common::contribution::ContributionLimits as Limits;
use serde::{Deserialize, Serialize};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct Usage {
    day: i32,
    month: i32,
    daily: u64,
    monthly: u64,
}

#[derive(Debug)]
pub(super) struct Budget {
    path: PathBuf,
    pub(super) limits: Limits,
    used: Usage,
    reserved: u64,
    corrupt: bool,
    pub(super) throttle: bool,
    slots: [(Instant, u64); 2],
}

impl Budget {
    pub(super) fn new(path: PathBuf) -> Self {
        let (used, corrupt) = match std::fs::read(&path) {
            Ok(bytes) => serde_json::from_slice(&bytes)
                .map_or_else(|_| (Usage::default(), true), |u| (u, false)),
            Err(e) => (Usage::default(), e.kind() != std::io::ErrorKind::NotFound),
        };
        Self {
            path,
            used,
            corrupt,
            throttle: false,
            limits: Limits::default(),
            reserved: 0,
            slots: [(Instant::now(), 0); 2],
        }
    }
    pub(super) fn set(&mut self, limits: Limits) {
        self.limits = limits;
    }

    fn remaining(&self) -> u64 {
        let capacity = |mib: u32, used: u64| {
            if mib == 0 {
                u64::MAX
            } else {
                (u64::from(mib) << 20).saturating_sub(used)
            }
        };
        capacity(self.limits.daily_mib, self.used.daily)
            .min(capacity(self.limits.monthly_mib, self.used.monthly))
    }

    pub(super) fn blocked(&mut self, seconds: u64) -> bool {
        if self.corrupt {
            return true;
        }
        if self.limits == Limits::default() {
            return false;
        }
        let (day, month, minute) = Limits::periods(seconds);
        if !self.limits.valid() || day < self.used.day {
            return true;
        }
        if day != self.used.day {
            self.used.daily = 0;
            self.used.day = day;
            if month != self.used.month {
                self.used.month = month;
                self.used.monthly = 0;
            }
            // Do not carry unused reservations into another period.
            self.reserved = 0;
        }
        !self.limits.open(minute) || self.remaining() == 0
    }

    pub(super) fn report(&mut self, seconds: u64) -> String {
        let blocked = self.blocked(seconds);
        serde_json::json!({"applied":self.limits,"blocked":blocked,
            "daily_bytes":self.used.daily,"monthly_bytes":self.used.monthly})
        .to_string()
    }

    // Reserve before writing to either socket. An unclean exit can cost the
    // user at most one unused block of quota, never a second copy of it.
    pub(super) fn grant(&mut self, n: usize, upload: bool, seconds: u64) -> usize {
        if !self.corrupt && !self.throttle && self.limits == Limits::default() {
            return n;
        }
        if self.blocked(seconds) {
            return 0;
        }
        let mut bytes = self.remaining().min(n as u64);
        let rate = if upload {
            self.limits.upload_kib
        } else {
            self.limits.download_kib
        };
        let rate = if self.throttle && (rate == 0 || rate > 64) {
            64
        } else {
            rate
        };
        if rate > 0 {
            let slot = &mut self.slots[usize::from(upload)];
            if slot.0.elapsed() >= Duration::from_millis(100) {
                *slot = (Instant::now(), 0);
            }
            bytes = bytes.min((u64::from(rate) * 1024 / 10).saturating_sub(slot.1));
            slot.1 += bytes;
        }
        if self.limits.daily_mib > 0 || self.limits.monthly_mib > 0 {
            if bytes > self.reserved {
                let reserve = bytes.max(256 * 1024).min(self.remaining());
                let mut durable = self.used.clone();
                durable.daily += reserve;
                durable.monthly += reserve;
                if write_durable(&self.path, &serde_json::to_vec(&durable).expect("usage")).is_err()
                {
                    self.corrupt = true;
                    return 0;
                }
                self.reserved = reserve;
            }
            self.reserved -= bytes;
            self.used.daily += bytes;
            self.used.monthly += bytes;
        }
        bytes as usize
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn quota_is_shared_across_streams_directions_restarts_and_dates() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state");
        let mut b = Budget::new(path.clone());
        let limits = Limits {
            daily_mib: 1,
            monthly_mib: 2,
            ..Default::default()
        };
        b.set(limits);
        assert_eq!(b.grant(800000, true, 0), 800000);
        assert_eq!(b.grant(800000, false, 0), 248576);
        assert_eq!(b.grant(1, false, 0), 0);
        let mut b = Budget::new(path);
        b.set(limits);
        assert_eq!(b.grant(1, true, 1), 0);
        assert_eq!(b.grant(1 << 20, false, 16 * 3600), 1 << 20);
        assert_eq!(b.grant(1, true, 2 * 86400), 0);
        assert_eq!(b.grant(1, true, 32 * 86400), 1);
    }
    #[test]
    fn overnight_window_and_per_direction_rate() {
        let dir = tempfile::tempdir().unwrap();
        let mut b = Budget::new(dir.path().join("state"));
        b.set(Limits {
            start_minute: 1200,
            end_minute: 480,
            upload_kib: 1,
            ..Default::default()
        });
        assert_eq!(b.grant(1, true, 0), 0);
        assert!(b.grant(8192, true, 12 * 3600) <= 1024);
        assert_eq!(b.grant(8192, false, 12 * 3600), 8192);
        assert_eq!(b.grant(1, false, 24 * 3600), 0);
    }
}

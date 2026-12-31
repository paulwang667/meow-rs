//! Contributor-selected caps. Zero is unlimited. Time windows use UTC+08:00.
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContributionLimits {
    pub daily_mib: u32,
    pub monthly_mib: u32,
    pub upload_kib: u32,
    pub download_kib: u32,
    pub start_minute: u16,
    pub end_minute: u16,
}

impl ContributionLimits {
    pub fn valid(self) -> bool {
        self.start_minute < 1440
            && self.end_minute < 1440
            && self.upload_kib <= 1_048_576
            && self.download_kib <= 1_048_576
            && self.daily_mib <= 1_048_576
            && self.monthly_mib <= 32_505_856
    }

    pub fn open(self, minute: u16) -> bool {
        let (start, end) = (self.start_minute, self.end_minute);
        if start < end {
            (start..end).contains(&minute)
        } else {
            minute >= start || minute < end
        }
    }

    pub fn periods(unix_seconds: u64) -> (i32, i32, u16) {
        let local = time::OffsetDateTime::from_unix_timestamp(unix_seconds as i64)
            .expect("system time")
            + time::Duration::hours(8);
        (
            local.date().to_julian_day(),
            local.year() * 12 + local.month() as i32,
            u16::from(local.hour()) * 60 + u16::from(local.minute()),
        )
    }
}

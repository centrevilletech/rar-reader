//! File times as RAR stores them: MS-DOS local times (RAR 4), Unix seconds or Windows FILETIME
//! (RAR 5, UTC).

use std::fmt;

/// A calendar date and time from an archive. RAR 4 stores local times (the time zone of the
/// computer that made the archive, which the archive does not record); RAR 5 stores UTC.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub struct DateTime {
    /// Year, for example 2004.
    pub year: i32,
    /// Month, 1 to 12.
    pub month: u8,
    /// Day of the month, 1 to 31.
    pub day: u8,
    /// Hour, 0 to 23.
    pub hour: u8,
    /// Minute, 0 to 59.
    pub minute: u8,
    /// Second, 0 to 59.
    pub second: u8,
    /// Nanoseconds within the second.
    pub nanosecond: u32,
    /// `true` for UTC (RAR 5), `false` for the archiving computer's local time (RAR 4).
    pub utc: bool,
}

impl fmt::Display for DateTime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}",
            self.year, self.month, self.day, self.hour, self.minute, self.second
        )?;
        if self.nanosecond != 0 {
            let mut frac = format!("{:09}", self.nanosecond);
            while frac.ends_with('0') {
                frac.pop();
            }
            write!(f, ".{frac}")?;
        }
        if self.utc {
            write!(f, "Z")?;
        }
        Ok(())
    }
}

/// Days from 1970-01-01 to a civil date (proleptic Gregorian).
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// The civil date of a day count from 1970-01-01.
fn civil_from_days(z: i64) -> (i64, u8, u8) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u8;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u8;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

impl DateTime {
    /// From seconds since 1970-01-01 (in the time zone `utc` says).
    pub(crate) fn from_unix(seconds: i64, nanosecond: u32, utc: bool) -> Option<Self> {
        let days = seconds.div_euclid(86_400);
        let secs = seconds.rem_euclid(86_400);
        let (year, month, day) = civil_from_days(days);
        Some(Self {
            year: i32::try_from(year).ok()?,
            month,
            day,
            hour: (secs / 3600) as u8,
            minute: (secs / 60 % 60) as u8,
            second: (secs % 60) as u8,
            nanosecond: nanosecond.min(999_999_999),
            utc,
        })
    }

    /// Seconds since 1970-01-01 of these fields read as UTC. For RAR 4 local times this is the
    /// local clock reading, not an instant: the archive does not say which time zone it was.
    pub fn unix_seconds(&self) -> i64 {
        self.to_unix()
    }

    /// Seconds since 1970-01-01 for these fields, read in whatever zone they are in.
    pub(crate) fn to_unix(self) -> i64 {
        days_from_civil(
            i64::from(self.year),
            i64::from(self.month),
            i64::from(self.day),
        ) * 86_400
            + i64::from(self.hour) * 3600
            + i64::from(self.minute) * 60
            + i64::from(self.second)
    }

    /// From an MS-DOS date and time (2-second resolution, local time), as RAR 4 stores them.
    /// libarchive's `get_time` reads the same fields; out-of-range fields are normalised the way
    /// `mktime` would.
    pub(crate) fn from_dos(t: u32) -> Option<Self> {
        let sec = 2 * i64::from(t & 0x1f);
        let min = i64::from((t >> 5) & 0x3f);
        let hour = i64::from((t >> 11) & 0x1f);
        let day = i64::from((t >> 16) & 0x1f);
        let mon = i64::from((t >> 21) & 0x0f);
        let year = i64::from((t >> 25) & 0x7f) + 1980;
        // mktime normalises: month 0 is December of the year before, day 0 the last day of the
        // month before, and so on.
        let (y, m) = {
            let m0 = mon - 1;
            (year + m0.div_euclid(12), m0.rem_euclid(12) + 1)
        };
        let days = days_from_civil(y, m, 1) + day - 1;
        Self::from_unix(days * 86_400 + hour * 3600 + min * 60 + sec, 0, false)
    }

    /// From a Windows FILETIME (100-nanosecond intervals since 1601-01-01 UTC).
    pub(crate) fn from_filetime(ft: u64) -> Option<Self> {
        const EPOCH_DIFF: i64 = 11_644_473_600;
        let secs = i64::try_from(ft / 10_000_000).ok()? - EPOCH_DIFF;
        let nanos = (ft % 10_000_000) as u32 * 100;
        Self::from_unix(secs, nanos, true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dos_time_fields() {
        // 2004-09-21 13:45:58: year 24, month 9, day 21, hour 13, minute 45, second 29 * 2.
        let t = (24 << 25) | (9 << 21) | (21 << 16) | (13 << 11) | (45 << 5) | 29;
        let d = DateTime::from_dos(t).unwrap();
        assert_eq!(d.to_string(), "2004-09-21T13:45:58");
        assert!(!d.utc);
        // Month 0 and day 0 normalise like mktime: 1980-00-00 is 1979-11-30.
        assert_eq!(
            DateTime::from_dos(0).unwrap().to_string(),
            "1979-11-30T00:00:00"
        );
    }

    #[test]
    fn unix_and_filetime() {
        assert_eq!(
            DateTime::from_unix(0, 0, true).unwrap().to_string(),
            "1970-01-01T00:00:00Z"
        );
        assert_eq!(
            DateTime::from_unix(951_782_400, 5_000, true)
                .unwrap()
                .to_string(),
            "2000-02-29T00:00:00.000005Z"
        );
        assert_eq!(
            DateTime::from_unix(-1, 0, true).unwrap().to_string(),
            "1969-12-31T23:59:59Z"
        );
        // 2001-09-09T01:46:40Z as FILETIME.
        let ft = (1_000_000_000u64 + 11_644_473_600) * 10_000_000 + 1234;
        assert_eq!(
            DateTime::from_filetime(ft).unwrap().to_string(),
            "2001-09-09T01:46:40.0001234Z"
        );
        let d = DateTime::from_unix(1_700_000_000, 0, true).unwrap();
        assert_eq!(d.to_unix(), 1_700_000_000);
    }
}

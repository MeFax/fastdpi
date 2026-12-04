//! Wall-clock formatting without a date/time dependency.
//!
//! Local time uses `SystemTimeToTzSpecificLocalTime` on Windows (correct
//! daylight-saving rules for the given instant); elsewhere UTC is shown.

use std::time::{SystemTime, UNIX_EPOCH};

/// Broken-down calendar time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Civil {
    pub year: i64,
    pub month: u32,
    pub day: u32,
    pub hour: u32,
    pub minute: u32,
    pub second: u32,
    pub millis: u32,
}

/// Milliseconds since the Unix epoch, now.
pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

/// Seconds since the Unix epoch, now.
pub fn now_secs() -> u64 {
    now_ms() / 1000
}

/// Days since 1970-01-01 → (year, month, day) (Howard Hinnant's algorithm).
pub fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097); // [0, 146096]
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365; // [0, 399]
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32; // [1, 31]
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32; // [1, 12]
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// UTC calendar time of a Unix timestamp in milliseconds.
pub fn utc(ms: u64) -> Civil {
    let secs = i64::try_from(ms / 1000).unwrap_or(i64::MAX / 2);
    let (year, month, day) = civil_from_days(secs.div_euclid(86_400));
    let rem = secs.rem_euclid(86_400) as u32;
    Civil {
        year,
        month,
        day,
        hour: rem / 3600,
        minute: rem / 60 % 60,
        second: rem % 60,
        millis: (ms % 1000) as u32,
    }
}

/// Local calendar time of a Unix timestamp in milliseconds (UTC when the
/// conversion is not available).
pub fn local(ms: u64) -> Civil {
    imp::local(ms).unwrap_or_else(|| utc(ms))
}

/// `14:03:21.123` in local time.
pub fn clock_ms(ms: u64) -> String {
    let t = local(ms);
    format!(
        "{:02}:{:02}:{:02}.{:03}",
        t.hour, t.minute, t.second, t.millis
    )
}

/// `2026-11-28` (local date).
pub fn date(ms: u64) -> String {
    let t = local(ms);
    format!("{:04}-{:02}-{:02}", t.year, t.month, t.day)
}

#[cfg(windows)]
mod imp {
    use super::Civil;
    use windows_sys::Win32::Foundation::{FILETIME, SYSTEMTIME};
    use windows_sys::Win32::System::Time::{FileTimeToSystemTime, SystemTimeToTzSpecificLocalTime};

    /// 100 ns intervals between 1601-01-01 and 1970-01-01.
    const EPOCH_DIFF_100NS: u64 = 116_444_736_000_000_000;

    pub fn local(ms: u64) -> Option<Civil> {
        let ticks = ms.checked_mul(10_000)?.checked_add(EPOCH_DIFF_100NS)?;
        let ft = FILETIME {
            dwLowDateTime: ticks as u32,
            dwHighDateTime: (ticks >> 32) as u32,
        };
        // SAFETY: plain-old-data out parameters, zero-initialized; both
        // pointers are valid for the duration of the calls.
        unsafe {
            let mut utc: SYSTEMTIME = std::mem::zeroed();
            if FileTimeToSystemTime(&ft, &mut utc) == 0 {
                return None;
            }
            let mut local: SYSTEMTIME = std::mem::zeroed();
            if SystemTimeToTzSpecificLocalTime(std::ptr::null(), &utc, &mut local) == 0 {
                return None;
            }
            Some(Civil {
                year: i64::from(local.wYear),
                month: u32::from(local.wMonth),
                day: u32::from(local.wDay),
                hour: u32::from(local.wHour),
                minute: u32::from(local.wMinute),
                second: u32::from(local.wSecond),
                millis: u32::from(local.wMilliseconds),
            })
        }
    }
}

#[cfg(not(windows))]
mod imp {
    use super::Civil;

    pub fn local(_ms: u64) -> Option<Civil> {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn civil_dates() {
        assert_eq!(civil_from_days(0), (1970, 1, 1));
        assert_eq!(civil_from_days(-1), (1969, 12, 31));
        assert_eq!(civil_from_days(11_016), (2000, 2, 29));
        assert_eq!(civil_from_days(20_420), (2025, 11, 28));
        assert_eq!(civil_from_days(20_785), (2026, 11, 28));
    }

    #[test]
    fn utc_breakdown() {
        // 2026-11-28T10:20:30.456Z
        let ms = 1_795_861_230_456;
        let t = utc(ms);
        assert_eq!((t.year, t.month, t.day), (2026, 11, 28));
        assert_eq!((t.hour, t.minute, t.second, t.millis), (10, 20, 30, 456));
    }

    #[test]
    fn local_time_is_close_to_utc() {
        let ms = 1_795_861_230_456;
        let l = local(ms);
        let u = utc(ms);
        // Time zones are within ±14h and never change the minutes by more
        // than the 30/45-minute offsets; the milliseconds are kept.
        assert_eq!(l.millis, u.millis);
        assert_eq!(l.second, u.second);
        let clock = clock_ms(ms);
        assert_eq!(clock.len(), 12);
        assert!(clock.ends_with(".456"));
        assert_eq!(date(ms).len(), 10);
    }

    #[test]
    fn extreme_timestamps_do_not_panic() {
        let _ = local(u64::MAX);
        let _ = utc(u64::MAX);
        let _ = clock_ms(0);
    }
}

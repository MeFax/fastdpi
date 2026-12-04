//! The local time zone, for showing timestamps in local time.

/// How far local time is ahead of UTC right now, in seconds (negative west
/// of Greenwich), daylight saving time included; `None` when the system
/// does not say, and off Windows.
///
/// Read with `GetTimeZoneInformation`: no program is started for it and
/// nothing comes from the environment, which matters in elevated processes
/// (a user's own environment reaches the programs they elevate).
pub fn utc_offset_secs() -> Option<i64> {
    imp::utc_offset_secs()
}

/// `TIME_ZONE_ID_UNKNOWN`, `TIME_ZONE_ID_STANDARD`, `TIME_ZONE_ID_DAYLIGHT`.
#[cfg_attr(not(windows), allow(dead_code))]
const UNKNOWN: u32 = 0;
#[cfg_attr(not(windows), allow(dead_code))]
const STANDARD: u32 = 1;
#[cfg_attr(not(windows), allow(dead_code))]
const DAYLIGHT: u32 = 2;

/// The offset in seconds for what `GetTimeZoneInformation` returned: the
/// zone id and the biases in minutes (UTC = local time + bias).
#[cfg_attr(not(windows), allow(dead_code))]
fn offset(zone: u32, bias: i32, standard_bias: i32, daylight_bias: i32) -> Option<i64> {
    let current = match zone {
        // No daylight saving time in this zone.
        UNKNOWN => 0,
        STANDARD => standard_bias,
        DAYLIGHT => daylight_bias,
        _ => return None,
    };
    Some(-(i64::from(bias) + i64::from(current)) * 60)
}

#[cfg(windows)]
mod imp {
    use windows_sys::Win32::System::Time::{GetTimeZoneInformation, TIME_ZONE_INFORMATION};

    pub(super) fn utc_offset_secs() -> Option<i64> {
        let mut info = TIME_ZONE_INFORMATION::default();
        // SAFETY: a writable TIME_ZONE_INFORMATION; the call only fills it.
        let zone = unsafe { GetTimeZoneInformation(&mut info) };
        super::offset(zone, info.Bias, info.StandardBias, info.DaylightBias)
    }
}

#[cfg(not(windows))]
mod imp {
    pub(super) fn utc_offset_secs() -> Option<i64> {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn biases_become_offsets() {
        // Istanbul: UTC+3 all year.
        assert_eq!(offset(UNKNOWN, -180, 0, 0), Some(3 * 3600));
        // New York in summer and in winter.
        assert_eq!(offset(DAYLIGHT, 300, 0, -60), Some(-4 * 3600));
        assert_eq!(offset(STANDARD, 300, 0, -60), Some(-5 * 3600));
        // Kathmandu: UTC+5:45.
        assert_eq!(offset(UNKNOWN, -345, 0, 0), Some(5 * 3600 + 45 * 60));
        assert_eq!(offset(u32::MAX, 0, 0, 0), None, "TIME_ZONE_ID_INVALID");
    }

    #[cfg(windows)]
    #[test]
    fn the_system_reports_a_plausible_offset() {
        let offset = utc_offset_secs().expect("Windows knows its time zone");
        assert!(offset.abs() <= 14 * 3600 && offset % (15 * 60) == 0, "{offset}");
    }
}

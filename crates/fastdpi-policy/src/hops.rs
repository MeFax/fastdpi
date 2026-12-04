//! SYN-ACK TTL cache for `ttl=auto` fakes.

use std::collections::HashMap;
use std::net::IpAddr;
use std::time::{Duration, Instant};

/// Maximum number of remembered servers.
const CAPACITY: usize = 16 * 1024;
/// On overflow, entries not refreshed for this long are dropped first.
const STALE_AFTER: Duration = Duration::from_secs(10 * 60);

/// `remote → (observed TTL, recorded at)`, bounded.
#[derive(Debug, Default)]
pub(crate) struct HopCache {
    map: HashMap<IpAddr, (u8, Instant)>,
}

impl HopCache {
    pub fn record(&mut self, remote: IpAddr, ttl: u8, now: Instant) {
        if self.map.len() >= CAPACITY && !self.map.contains_key(&remote) {
            self.map
                .retain(|_, (_, at)| now.saturating_duration_since(*at) < STALE_AFTER);
            if self.map.len() >= CAPACITY {
                // Every entry is fresh: start over rather than scan on each
                // insert. Hop counts are cheap to re-learn from the next
                // SYN-ACK.
                self.map.clear();
            }
        }
        self.map.insert(remote, (ttl, now));
    }

    pub fn hops(&self, remote: &IpAddr) -> Option<u8> {
        self.map.get(remote).map(|&(ttl, _)| hops_from_ttl(ttl))
    }
}

/// `initial - observed` where initial is the smallest of 64/128/255 that is
/// `>= observed`; never less than 1.
pub(crate) fn hops_from_ttl(observed: u8) -> u8 {
    let initial: u8 = match observed {
        0..=64 => 64,
        65..=128 => 128,
        _ => 255,
    };
    initial.saturating_sub(observed).max(1)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    fn hop_estimation() {
        assert_eq!(hops_from_ttl(57), 7);
        assert_eq!(hops_from_ttl(64), 1);
        assert_eq!(hops_from_ttl(63), 1);
        assert_eq!(hops_from_ttl(1), 63);
        assert_eq!(hops_from_ttl(0), 64);
        assert_eq!(hops_from_ttl(65), 63);
        assert_eq!(hops_from_ttl(120), 8);
        assert_eq!(hops_from_ttl(128), 1);
        assert_eq!(hops_from_ttl(129), 126);
        assert_eq!(hops_from_ttl(244), 11);
        assert_eq!(hops_from_ttl(255), 1);
    }

    #[test]
    fn cache_records_latest() {
        let now = Instant::now();
        let mut c = HopCache::default();
        let v4 = IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4));
        let v6 = IpAddr::V6(Ipv6Addr::LOCALHOST);
        assert_eq!(c.hops(&v4), None);
        c.record(v4, 50, now);
        c.record(v6, 120, now);
        assert_eq!(c.hops(&v4), Some(14));
        assert_eq!(c.hops(&v6), Some(8));
        c.record(v4, 60, now);
        assert_eq!(c.hops(&v4), Some(4));
    }

    #[test]
    fn cache_is_bounded() {
        let now = Instant::now();
        let mut c = HopCache::default();
        for i in 0..(CAPACITY as u32 + 10) {
            c.record(IpAddr::V4(Ipv4Addr::from(i)), 60, now);
        }
        assert!(c.map.len() <= CAPACITY);
        // the newest one is always present
        assert_eq!(
            c.hops(&IpAddr::V4(Ipv4Addr::from(CAPACITY as u32 + 9))),
            Some(4)
        );
    }
}

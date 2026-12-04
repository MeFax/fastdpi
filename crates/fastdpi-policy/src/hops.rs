//! Hop-count estimates from SYN-ACK TTLs, for `ttl=auto` fakes.

use std::collections::HashMap;
use std::net::IpAddr;

/// Bounded map remote address → last observed SYN-ACK TTL.
#[derive(Debug, Default)]
pub(crate) struct HopCache {
    ttl: HashMap<IpAddr, u8>,
}

/// Plenty for the servers one machine talks to; on overflow the map is
/// simply cleared, which only costs a few `fallback-ttl` fakes.
const CAPACITY: usize = 16_384;

impl HopCache {
    pub(crate) fn record(&mut self, remote: IpAddr, ttl: u8) {
        if ttl == 0 {
            return;
        }
        if self.ttl.len() >= CAPACITY && !self.ttl.contains_key(&remote) {
            self.ttl.clear();
        }
        self.ttl.insert(remote, ttl);
    }

    pub(crate) fn hops(&self, remote: IpAddr) -> Option<u8> {
        self.ttl.get(&remote).map(|&observed| hops_from_ttl(observed))
    }
}

/// Distance from an observed TTL: operating systems start at 64, 128 or 255,
/// and the smallest of those that is not below the observed value is taken
/// to be the initial one.
pub(crate) fn hops_from_ttl(observed: u8) -> u8 {
    let initial = [64u8, 128, 255].into_iter().find(|&i| i >= observed).unwrap_or(255);
    initial - observed
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn initial_ttl_guess() {
        assert_eq!(hops_from_ttl(52), 12);
        assert_eq!(hops_from_ttl(64), 0);
        assert_eq!(hops_from_ttl(65), 63);
        assert_eq!(hops_from_ttl(117), 11);
        assert_eq!(hops_from_ttl(240), 15);
        assert_eq!(hops_from_ttl(255), 0);
    }

    #[test]
    fn cache_is_bounded() {
        let mut cache = HopCache::default();
        for i in 0..(CAPACITY as u32 + 10) {
            cache.record(IpAddr::from(i.to_be_bytes()), 50);
        }
        assert!(cache.ttl.len() <= CAPACITY);
        let ip: IpAddr = "1.2.3.4".parse().unwrap();
        cache.record(ip, 0);
        assert_eq!(cache.hops(ip), None, "TTL 0 is ignored");
        cache.record(ip, 120);
        assert_eq!(cache.hops(ip), Some(8));
    }
}

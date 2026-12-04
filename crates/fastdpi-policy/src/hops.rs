//! Hop-count estimates from SYN-ACK TTLs, for `ttl=auto` fakes.

use std::collections::HashMap;
use std::net::IpAddr;

/// Most hops an observed TTL may imply and still be trusted, as GoodbyeDPI
/// does: it reads 35..=63 as "64 minus the distance" and 99..=127 as "128
/// minus the distance" and nothing else.
const MAX_TRUSTED_HOPS: u8 = 29;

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
        self.ttl.get(&remote).and_then(|&observed| hops_from_ttl(observed))
    }
}

/// Distance from an observed TTL. Operating systems start at 64 or 128 (and
/// some network gear at 255); the smallest of those that is not below the
/// observed value is taken to be the initial one. Only distances up to 29
/// hops from 64 or 128 are trusted, as in GoodbyeDPI: anything else is more
/// likely an odd initial TTL than a real distance.
pub(crate) fn hops_from_ttl(observed: u8) -> Option<u8> {
    let initial = [64u8, 128].into_iter().find(|&i| i >= observed)?;
    let hops = initial - observed;
    (hops <= MAX_TRUSTED_HOPS).then_some(hops)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_plausible_ttls_are_trusted() {
        assert_eq!(hops_from_ttl(52), Some(12));
        assert_eq!(hops_from_ttl(64), Some(0));
        assert_eq!(hops_from_ttl(35), Some(29));
        assert_eq!(hops_from_ttl(34), None, "30 hops from 64: implausible");
        assert_eq!(hops_from_ttl(1), None);
        assert_eq!(hops_from_ttl(65), None, "63 hops from 128: implausible");
        assert_eq!(hops_from_ttl(98), None);
        assert_eq!(hops_from_ttl(99), Some(29));
        assert_eq!(hops_from_ttl(117), Some(11));
        assert_eq!(hops_from_ttl(128), Some(0));
        assert_eq!(hops_from_ttl(240), None, "255-based TTLs are not trusted");
        assert_eq!(hops_from_ttl(255), None);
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
        cache.record(ip, 200);
        assert_eq!(cache.hops(ip), None, "implausible TTL: unknown distance");
    }
}

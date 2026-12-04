//! Hop-count estimates from SYN-ACK TTLs, for `ttl=auto` fakes.
//!
//! The estimate measures the way back from the server. With asymmetric
//! routing the way there can be shorter, and a fake sized to the estimate
//! then reaches the server. When that happens (the server answers a fake,
//! see [`crate::Signal::ServerHello`]), the fake's TTL is an upper bound on
//! the distance, and later estimates for that address stay below it.

use std::collections::HashMap;
use std::net::IpAddr;

/// Most hops an observed TTL may imply and still be trusted, as GoodbyeDPI
/// does: it reads 35..=63 as "64 minus the distance" and 99..=127 as "128
/// minus the distance" and nothing else.
const MAX_TRUSTED_HOPS: u8 = 29;

#[derive(Debug, Clone, Copy)]
struct Entry {
    /// Last SYN-ACK TTL seen from the address.
    ttl: u8,
    /// A fake sent with a TTL of `bound + 1` reached the server, so it is at
    /// most `bound` routers away.
    bound: Option<u8>,
}

/// Bounded map remote address → last observed SYN-ACK TTL and learned
/// bound.
#[derive(Debug, Default)]
pub(crate) struct HopCache {
    entries: HashMap<IpAddr, Entry>,
}

/// Plenty for the servers one machine talks to; on overflow the map is
/// simply cleared, which only costs a few `fallback-ttl` fakes (and the
/// bounds learned so far, which are learned again the same way).
const CAPACITY: usize = 16_384;

impl HopCache {
    pub(crate) fn record(&mut self, remote: IpAddr, ttl: u8) {
        if ttl == 0 {
            return;
        }
        self.make_room(remote);
        self.entries.entry(remote).and_modify(|e| e.ttl = ttl).or_insert(Entry { ttl, bound: None });
    }

    /// Estimated distance: the observed TTL's distance (if plausible), never
    /// more than the learned bound.
    pub(crate) fn hops(&self, remote: IpAddr) -> Option<u8> {
        let entry = self.entries.get(&remote)?;
        let hops = hops_from_ttl(entry.ttl)?;
        Some(entry.bound.map_or(hops, |bound| hops.min(bound)))
    }

    /// A fake sent to `remote` with TTL `ttl` reached it: from now on the
    /// estimate stays below `ttl`. Returns the new estimate.
    pub(crate) fn fake_reached(&mut self, remote: IpAddr, ttl: u8) -> Option<u8> {
        let bound = ttl.saturating_sub(1);
        if let Some(entry) = self.entries.get_mut(&remote) {
            entry.bound = Some(entry.bound.map_or(bound, |b| b.min(bound)));
        }
        self.hops(remote)
    }

    fn make_room(&mut self, remote: IpAddr) {
        if self.entries.len() >= CAPACITY && !self.entries.contains_key(&remote) {
            self.entries.clear();
        }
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
        assert!(cache.entries.len() <= CAPACITY);
        let ip: IpAddr = "1.2.3.4".parse().unwrap();
        cache.record(ip, 0);
        assert_eq!(cache.hops(ip), None, "TTL 0 is ignored");
        cache.record(ip, 120);
        assert_eq!(cache.hops(ip), Some(8));
        cache.record(ip, 200);
        assert_eq!(cache.hops(ip), None, "implausible TTL: unknown distance");
    }

    #[test]
    fn a_fake_that_reached_the_server_bounds_the_estimate() {
        let mut cache = HopCache::default();
        let ip: IpAddr = "128.116.13.3".parse().unwrap();
        assert_eq!(cache.fake_reached(ip, 9), None, "nothing known about the address");
        // The return path says 17 hops; a fake with TTL 10 got through, so
        // the way there is at most 9.
        cache.record(ip, 111);
        assert_eq!(cache.hops(ip), Some(17));
        assert_eq!(cache.fake_reached(ip, 10), Some(9));
        assert_eq!(cache.hops(ip), Some(9));
        // A later SYN-ACK does not forget it; a higher TTL does not raise it.
        cache.record(ip, 111);
        assert_eq!(cache.fake_reached(ip, 12), Some(9));
        assert_eq!(cache.fake_reached(ip, 6), Some(5));
        // An estimate already below the bound stays as it is.
        cache.record(ip, 125);
        assert_eq!(cache.hops(ip), Some(3));
        assert_eq!(cache.fake_reached(ip, 0), Some(0));
    }
}

//! Hop-count estimates from SYN-ACK TTLs, for `ttl=auto` fakes.
//!
//! The estimate measures the way back from the server. With asymmetric
//! routing the way there can be shorter, and a fake sized to the estimate
//! then reaches the server. When that happens (the server answers a fake,
//! see [`crate::Signal::ServerHello`]), the fake's TTL is an upper bound on
//! the distance, and later estimates for that address stay below it.
//!
//! **Only proof lowers the estimate.** The bound is learned only from a
//! ServerHello that echoes a fake's session id, which nobody but a server
//! that took the fake can send. A plaintext alert is no proof: servers
//! reject hellos for reasons of their own (`unrecognized_name`,
//! `handshake_failure`), and since every host on an address shares its
//! estimate, alerts for one of them would drive it below 3 hops, where no
//! TTL is trusted and fakes to every host there lose their TTL limit.
//! Routes change, so a bound lasts [`BOUND_TTL`] from the latest proof;
//! the first SYN-ACK confirmed after that is taken as it is again.
//!
//! **Only confirmed SYN-ACKs count.** Anyone can send a SYN-ACK that
//! claims to come from a server, with any TTL, and the estimate steers the
//! TTL of every fake to that address: too high and TTL-only fakes reach
//! the server and break its connections, too low and they stop short of
//! the DPI. So a SYN-ACK is only remembered, per connection, until the
//! client's first data segment on that connection confirms it: the client
//! answers a SYN-ACK with `seq` = the SYN-ACK's `ack` and `ack` = its
//! `seq + 1` only when the SYN-ACK acknowledged the client's own SYN. A
//! forged one would have to guess both 32-bit numbers, and its connection
//! never sees data (the client resets it). The data segment is diverted
//! anyway and arrives before its hello is planned, so the check costs
//! no extra packet and has no race. Rejected alternatives: also
//! intercepting outbound SYNs (a kernel filter for every connection, and a
//! sniffed SYN can lose the race with a nearby server's SYN-ACK), and
//! keeping the minimum of several samples (one forged sample would still
//! pin the estimate, only in the other direction).

use crate::ServerOs;
use fastdpi_packet::FlowKey;
use std::collections::HashMap;
use std::net::IpAddr;
use std::time::{Duration, Instant};

/// Most hops an observed TTL may imply and still be trusted, as GoodbyeDPI
/// does: it reads 35..=63 as "64 minus the distance" and 99..=127 as "128
/// minus the distance" and nothing else.
const MAX_TRUSTED_HOPS: u8 = 29;

#[derive(Debug, Clone, Copy)]
struct Entry {
    /// Last SYN-ACK TTL seen from the address.
    ttl: u8,
    /// A fake sent with a TTL of `bound + 1` reached the server, so it is at
    /// most `bound` routers away; and when that was proven.
    bound: Option<(u8, Instant)>,
}

/// A SYN-ACK waiting for the client's first data segment to confirm it.
#[derive(Debug, Clone, Copy)]
struct Pending {
    seq: u32,
    ack: u32,
    ttl: u8,
    at: Instant,
}

impl Pending {
    fn live(&self, now: Instant) -> bool {
        now.saturating_duration_since(self.at) < PENDING_TTL
    }
}

/// The SYN-ACKs of one connection waiting for its confirmation: the first
/// one seen and up to [`PER_FLOW`] - 1 others with other numbers, since
/// any of them may be the forged one.
#[derive(Debug, Clone)]
struct Waiting {
    /// When the connection's latest SYN-ACK was taken, in arrivals: the
    /// order in which a full table drops connections.
    order: u64,
    synacks: Vec<Pending>,
}

/// Bounded map remote address → last confirmed SYN-ACK TTL and learned
/// bound, the same per neighbourhood (see [`neighbourhood`]), and the
/// SYN-ACKs still waiting for confirmation.
#[derive(Debug, Default)]
pub(crate) struct HopCache {
    entries: HashMap<IpAddr, Entry>,
    /// Neighbourhood → hop count of its latest confirmed address.
    nearby: HashMap<IpAddr, u8>,
    pending: HashMap<FlowKey, Waiting>,
    /// SYN-ACKs taken so far, for [`Waiting::order`].
    arrivals: u64,
}

/// Plenty for the servers one machine talks to; on overflow the map is
/// simply cleared, which only costs a few `fallback-ttl` fakes (and the
/// bounds learned so far, which are learned again the same way).
const CAPACITY: usize = 16_384;
/// Connections being opened at once. On overflow the expired entries go,
/// then the oldest eighth of the rest, so a flood of forged SYN-ACKs costs
/// the connections that have waited longest, not every one in flight, and
/// the table is scanned once per eighth of it. Even then it can only make
/// some genuine SYN-ACKs go unconfirmed, which costs `fallback-ttl` fakes,
/// never a wrong estimate.
const PENDING_CAPACITY: usize = 4096;
/// Most SYN-ACKs with different numbers waiting for one connection. A
/// forged one does not replace the genuine one (whichever came first), and
/// more than this many are not taken until the waiting ones expire.
const PER_FLOW: usize = 4;
/// How long a SYN-ACK waits for the client's data. Clients send their
/// hello right after the handshake; one that does not is not worth a
/// sample.
const PENDING_TTL: Duration = Duration::from_secs(10);
/// How long a bound learned from an echoed fake holds: routes change, and a
/// stale bound would keep fakes short of a DPI that moved further away.
/// Long enough that the connection a renewed proof costs (one fake that
/// gets through again) is rare.
pub(crate) const BOUND_TTL: Duration = Duration::from_secs(3600);

impl HopCache {
    /// A SYN-ACK for `flow` (`local` is the client) with sequence number
    /// `seq`, acknowledging `ack`, seen with `ttl`. Remembered until
    /// [`HopCache::confirm`].
    ///
    /// Anyone can send one for a connection that is waiting already, so it
    /// is kept next to the waiting ones, never in place of them (at most
    /// [`PER_FLOW`]); one with the numbers of a waiting one is its
    /// retransmission and only refreshes it.
    pub(crate) fn synack(&mut self, flow: FlowKey, seq: u32, ack: u32, ttl: u8, now: Instant) {
        if ttl == 0 {
            return;
        }
        self.arrivals += 1;
        let synack = Pending { seq, ack, ttl, at: now };
        if let Some(waiting) = self.pending.get_mut(&flow) {
            waiting.synacks.retain(|p| p.live(now));
            if let Some(same) = waiting.synacks.iter_mut().find(|p| (p.seq, p.ack) == (seq, ack)) {
                same.at = now;
            } else if waiting.synacks.len() < PER_FLOW {
                waiting.synacks.push(synack);
            } else {
                return;
            }
            waiting.order = self.arrivals;
            return;
        }
        if self.pending.len() >= PENDING_CAPACITY {
            self.make_room_pending(now);
        }
        self.pending.insert(flow, Waiting { order: self.arrivals, synacks: vec![synack] });
    }

    /// The client's first data segment of `flow`, with its `seq` and `ack`:
    /// if it answers a remembered SYN-ACK, that SYN-ACK's TTL becomes the
    /// estimate for the server. True when it did. Either way the
    /// connection's SYN-ACKs are forgotten.
    pub(crate) fn confirm(&mut self, flow: &FlowKey, seq: u32, ack: u32, now: Instant) -> bool {
        let Some(waiting) = self.pending.remove(flow) else { return false };
        let answered =
            waiting.synacks.iter().find(|p| p.live(now) && seq == p.ack && ack == p.seq.wrapping_add(1)).copied();
        let Some(pending) = answered else { return false };
        self.record_at(flow.remote.ip(), pending.ttl, now);
        true
    }

    /// Drops the expired SYN-ACKs, then, if the table is still full, the
    /// connections that have waited longest (an eighth of the table).
    fn make_room_pending(&mut self, now: Instant) {
        self.pending.retain(|_, waiting| {
            waiting.synacks.retain(|p| p.live(now));
            !waiting.synacks.is_empty()
        });
        if self.pending.len() < PENDING_CAPACITY {
            return;
        }
        let mut orders: Vec<u64> = self.pending.values().map(|w| w.order).collect();
        let cut = (orders.len() / 8).max(1);
        let (_, &mut threshold, _) = orders.select_nth_unstable(cut - 1);
        self.pending.retain(|_, w| w.order > threshold);
    }

    /// Takes `ttl` as a genuine SYN-ACK TTL from `remote`, now.
    pub(crate) fn record(&mut self, remote: IpAddr, ttl: u8) {
        self.record_at(remote, ttl, Instant::now());
    }

    /// Takes `ttl` as a genuine SYN-ACK TTL from `remote`, seen at `now`. A
    /// bound older than [`BOUND_TTL`] is forgotten.
    pub(crate) fn record_at(&mut self, remote: IpAddr, ttl: u8, now: Instant) {
        if ttl == 0 {
            return;
        }
        self.make_room(remote);
        self.entries
            .entry(remote)
            .and_modify(|e| *e = Entry { ttl, bound: live(e.bound, now) })
            .or_insert(Entry { ttl, bound: None });
        if let Some(hops) = self.hops(remote) {
            if self.nearby.len() >= CAPACITY {
                self.nearby.clear();
            }
            self.nearby.insert(neighbourhood(remote), hops);
        }
    }

    /// The estimate for a neighbour of `remote`: the latest confirmed
    /// address in its /24 (IPv4) or /48 (IPv6). Servers that close together
    /// sit in one network, about as far away. Only a guess: for addresses
    /// no TCP connection reached, such as voice servers.
    pub(crate) fn nearby(&self, remote: IpAddr) -> Option<u8> {
        self.nearby.get(&neighbourhood(remote)).copied()
    }

    /// What the last confirmed SYN-ACK from `remote` says about its
    /// operating system (see [`crate::server_os`]).
    pub(crate) fn os(&self, remote: IpAddr) -> Option<ServerOs> {
        self.entries.get(&remote).and_then(|e| ServerOs::from_synack_ttl(e.ttl))
    }

    /// Estimated distance: the observed TTL's distance (if plausible), never
    /// more than the learned bound.
    pub(crate) fn hops(&self, remote: IpAddr) -> Option<u8> {
        let entry = self.entries.get(&remote)?;
        let hops = hops_from_ttl(entry.ttl)?;
        Some(entry.bound.map_or(hops, |(bound, _)| hops.min(bound)))
    }

    /// The server at `remote` echoed a fake sent with TTL `ttl`, at `now`:
    /// for the next [`BOUND_TTL`] the estimate stays below `ttl`. Only for
    /// that proof, never for weaker signs (see the module docs). Returns the
    /// new estimate.
    pub(crate) fn fake_reached(&mut self, remote: IpAddr, ttl: u8, now: Instant) -> Option<u8> {
        let bound = ttl.saturating_sub(1);
        if let Some(entry) = self.entries.get_mut(&remote) {
            entry.bound = Some((live(entry.bound, now).map_or(bound, |(b, _)| b.min(bound)), now));
        }
        self.hops(remote)
    }

    fn make_room(&mut self, remote: IpAddr) {
        if self.entries.len() >= CAPACITY && !self.entries.contains_key(&remote) {
            self.entries.clear();
        }
    }
}

/// `bound` unless it is older than [`BOUND_TTL`] at `now`.
fn live(bound: Option<(u8, Instant)>, now: Instant) -> Option<(u8, Instant)> {
    bound.filter(|&(_, at)| now.saturating_duration_since(at) < BOUND_TTL)
}

/// The network `ip` is in, for [`HopCache::nearby`]: its /24 (IPv4) or
/// /48 (IPv6), the smallest blocks routed on their own.
fn neighbourhood(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => IpAddr::V4((u32::from(v4) & 0xFFFF_FF00).into()),
        IpAddr::V6(v6) => IpAddr::V6((u128::from(v6) & !((1u128 << 80) - 1)).into()),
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
    use std::net::SocketAddr;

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

    fn flow(remote: &str) -> FlowKey {
        FlowKey { protocol: 6, local: "10.0.0.2:50000".parse().unwrap(), remote: remote.parse().unwrap() }
    }

    #[test]
    fn only_synacks_the_client_answers_count() {
        let mut cache = HopCache::default();
        let now = Instant::now();
        let real = flow("203.0.113.9:443");
        let ip = real.remote.ip();
        // Client ISN 1000, server ISN 7000: the client's hello has seq 1001
        // and ack 7001.
        cache.synack(real, 7000, 1001, 111, now);
        assert_eq!(cache.hops(ip), None, "not before the client answers");
        assert!(cache.confirm(&real, 1001, 7001, now));
        assert_eq!(cache.hops(ip), Some(17));
        assert!(!cache.confirm(&real, 1001, 7001, now), "one confirmation per SYN-ACK");

        // A forged SYN-ACK cannot know the client's ISN or what the client
        // will acknowledge: its TTL never becomes the estimate.
        cache.synack(real, 123, 456, 63, now);
        assert!(!cache.confirm(&real, 5001, 9001, now));
        assert_eq!(cache.hops(ip), Some(17));
        // Nor one that only got the client's ISN right.
        cache.synack(real, 123, 5001, 63, now);
        assert!(!cache.confirm(&real, 5001, 9001, now));
        assert_eq!(cache.hops(ip), Some(17));
        // Nor one the client answered too late, or on another connection.
        let other = flow("203.0.113.9:8443");
        cache.synack(real, 9000, 2001, 63, now);
        assert!(!cache.confirm(&other, 2001, 9001, now));
        assert!(!cache.confirm(&real, 2001, 9001, now + PENDING_TTL));
        assert_eq!(cache.hops(ip), Some(17));
        assert!(!cache.confirm(&real, 1, 1, now), "nothing pending");
        cache.synack(real, 9000, 2001, 0, now);
        assert!(!cache.confirm(&real, 2001, 9001, now), "TTL 0 is ignored");
    }

    #[test]
    fn pending_synacks_are_bounded() {
        let mut cache = HopCache::default();
        let now = Instant::now();
        for i in 0..(PENDING_CAPACITY as u32 * 3) {
            let forged = FlowKey { remote: SocketAddr::from((i.to_be_bytes(), 443)), ..flow("1.2.3.4:443") };
            cache.synack(forged, i, i, 64, now + Duration::from_millis(u64::from(i)));
            assert!(cache.pending.len() <= PENDING_CAPACITY);
        }
        assert!(cache.entries.is_empty(), "nothing confirmed, nothing learned");
    }

    fn forged(i: u32) -> FlowKey {
        FlowKey { remote: SocketAddr::from((i.to_be_bytes(), 443)), ..flow("1.2.3.4:443") }
    }

    /// A flood of forged SYN-ACKs for other connections costs the oldest
    /// pending ones, a batch at a time, not every one in flight: a genuine
    /// SYN-ACK the client answers soon after is still confirmed.
    #[test]
    fn a_flood_does_not_wipe_genuine_synacks() {
        let mut cache = HopCache::default();
        let now = Instant::now();
        for i in 0..PENDING_CAPACITY as u32 - 1 {
            cache.synack(forged(i), i, i, 64, now);
        }
        let real = flow("203.0.113.9:443");
        let later = now + Duration::from_millis(1);
        cache.synack(real, 7000, 1001, 111, later);
        assert_eq!(cache.pending.len(), PENDING_CAPACITY);
        // The flood goes on while the client answers.
        let flood = PENDING_CAPACITY as u32 / 2;
        for i in 0..flood {
            cache.synack(forged(1_000_000 + i), i, i, 64, later);
            assert!(cache.pending.len() <= PENDING_CAPACITY);
        }
        assert!(cache.confirm(&real, 1001, 7001, later));
        assert_eq!(cache.hops(real.remote.ip()), Some(17));
    }

    /// Making room drops a batch (the oldest eighth), so a flood does not
    /// scan the whole table on every SYN-ACK.
    #[test]
    fn making_room_is_amortized() {
        let mut cache = HopCache::default();
        let now = Instant::now();
        let mut scans = 0;
        for i in 0..PENDING_CAPACITY as u32 * 4 {
            let before = cache.pending.len();
            cache.synack(forged(i), i, i, 64, now + Duration::from_micros(u64::from(i)));
            if cache.pending.len() <= before {
                scans += 1;
                assert!(cache.pending.len() <= PENDING_CAPACITY - PENDING_CAPACITY / 8 + 1, "a batch went");
                // The newest ones stay.
                assert!(cache.pending.contains_key(&forged(i)) && cache.pending.contains_key(&forged(i - 1)));
            }
            assert!(cache.pending.len() <= PENDING_CAPACITY);
        }
        // 3 * 4096 more SYN-ACKs than fit, a batch of 512 at a time.
        assert!(scans <= 3 * 8 + 1, "{scans} scans");
    }

    /// Another SYN-ACK for a connection waiting for its confirmation does
    /// not replace the one waiting: a forged one cannot push the genuine
    /// one out, and the client's answer confirms whichever it answers. A
    /// retransmission of the waiting one only refreshes it.
    #[test]
    fn a_second_synack_does_not_replace_the_waiting_one() {
        let mut cache = HopCache::default();
        let now = Instant::now();
        let real = flow("203.0.113.9:443");
        let ip = real.remote.ip();
        cache.synack(real, 7000, 1001, 111, now);
        cache.synack(real, 123, 456, 63, now);
        assert!(cache.confirm(&real, 1001, 7001, now));
        assert_eq!(cache.hops(ip), Some(17));
        // Forged first, genuine second.
        let real = flow("203.0.113.10:443");
        cache.synack(real, 123, 456, 63, now);
        cache.synack(real, 7000, 1001, 111, now);
        assert!(cache.confirm(&real, 1001, 7001, now));
        assert_eq!(cache.hops(real.remote.ip()), Some(17));
        // Many forged ones for the same connection: the genuine one stays.
        let real = flow("203.0.113.11:443");
        cache.synack(real, 7000, 1001, 111, now);
        for i in 0..100 {
            cache.synack(real, i, i, 63, now);
        }
        assert!(cache.confirm(&real, 1001, 7001, now));
        assert_eq!(cache.hops(real.remote.ip()), Some(17));
        // A retransmitted SYN-ACK keeps the connection waiting past the
        // first one's lifetime.
        let real = flow("203.0.113.12:443");
        cache.synack(real, 7000, 1001, 111, now);
        let resent = now + PENDING_TTL - Duration::from_secs(1);
        cache.synack(real, 7000, 1001, 111, resent);
        assert!(cache.confirm(&real, 1001, 7001, now + PENDING_TTL));
        assert_eq!(cache.hops(real.remote.ip()), Some(17));
        // A stale one does not hold a reused 4-tuple back.
        let real = flow("203.0.113.13:443");
        cache.synack(real, 1, 2, 63, now);
        for i in 0..10 {
            cache.synack(real, 100 + i, i, 63, now);
        }
        let reused = now + PENDING_TTL;
        cache.synack(real, 7000, 1001, 111, reused);
        assert!(cache.confirm(&real, 1001, 7001, reused));
        assert_eq!(cache.hops(real.remote.ip()), Some(17));
    }

    #[test]
    fn neighbours_share_a_guess() {
        let mut cache = HopCache::default();
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        cache.record(ip("66.22.196.10"), 116);
        assert_eq!(cache.nearby(ip("66.22.196.200")), Some(12));
        assert_eq!(cache.nearby(ip("66.22.197.10")), None, "another /24");
        assert_eq!(cache.hops(ip("66.22.196.200")), None, "a guess, not an estimate");
        cache.record(ip("66.22.196.11"), 118);
        assert_eq!(cache.nearby(ip("66.22.196.200")), Some(10), "the latest one");
        cache.record(ip("66.22.196.12"), 250);
        assert_eq!(cache.nearby(ip("66.22.196.200")), Some(10), "an implausible TTL says nothing");

        cache.record(ip("2606:4700:1:2::1"), 50);
        assert_eq!(cache.nearby(ip("2606:4700:1:ffff::9")), Some(14));
        assert_eq!(cache.nearby(ip("2606:4700:2::1")), None, "another /48");
    }

    #[test]
    fn a_fake_that_reached_the_server_bounds_the_estimate() {
        let mut cache = HopCache::default();
        let ip: IpAddr = "128.116.13.3".parse().unwrap();
        assert_eq!(cache.fake_reached(ip, 9, Instant::now()), None, "nothing known about the address");
        // The return path says 17 hops; a fake with TTL 10 got through, so
        // the way there is at most 9.
        cache.record(ip, 111);
        assert_eq!(cache.hops(ip), Some(17));
        assert_eq!(cache.fake_reached(ip, 10, Instant::now()), Some(9));
        assert_eq!(cache.hops(ip), Some(9));
        // A later SYN-ACK does not forget it; a higher TTL does not raise it.
        cache.record(ip, 111);
        assert_eq!(cache.fake_reached(ip, 12, Instant::now()), Some(9));
        assert_eq!(cache.fake_reached(ip, 6, Instant::now()), Some(5));
        // An estimate already below the bound stays as it is.
        cache.record(ip, 125);
        assert_eq!(cache.hops(ip), Some(3));
        assert_eq!(cache.fake_reached(ip, 0, Instant::now()), Some(0));
    }

    #[test]
    fn a_learned_bound_ages_out() {
        let mut cache = HopCache::default();
        let ip: IpAddr = "128.116.13.3".parse().unwrap();
        let now = Instant::now();
        cache.record_at(ip, 111, now);
        assert_eq!(cache.fake_reached(ip, 10, now), Some(9));
        cache.record_at(ip, 111, now + BOUND_TTL - Duration::from_secs(1));
        assert_eq!(cache.hops(ip), Some(9), "still in force");
        // Routes change: the next SYN-ACK after the bound's lifetime is
        // taken as it is, and a fake that gets too far again bounds it again.
        cache.record_at(ip, 111, now + BOUND_TTL);
        assert_eq!(cache.hops(ip), Some(17));
        let later = now + 2 * BOUND_TTL;
        assert_eq!(cache.fake_reached(ip, 12, later), Some(11));
        cache.record_at(ip, 111, later + BOUND_TTL - Duration::from_secs(1));
        assert_eq!(cache.hops(ip), Some(11), "counted from the latest proof");
    }
}

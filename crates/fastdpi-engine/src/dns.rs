//! Transparent DNS redirection (pure logic; the engine feeds packets).
//!
//! Outbound UDP/53 queries the policy wants redirected get their destination
//! rewritten to the configured upstream (e.g. `77.88.8.8:1253`). The original
//! destination is remembered under `(client address, txid)`; when the reply
//! comes back from the upstream, its source is rewritten to the original
//! server so the OS resolver accepts it. Entries expire after 10 s.
//!
//! IPv6 queries go to the IPv6 upstream only while it is reachable: the
//! engine checks that this machine has a route to it ([`route_exists`]) when
//! the redirector is made and every half minute after, and the redirector
//! stops using it for a while after several redirected queries in a row got
//! no answer. Otherwise IPv6 queries pass untouched, to the server the
//! system asked. (On a machine without global IPv6 every redirected query
//! was lost, and every lookup waited for the resolver's IPv4 fallback.)

use fastdpi_packet::Packet;
use parking_lot::Mutex;
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::time::{Duration, Instant};

/// Outstanding queries are few (one per lookup in flight); the cap only
/// guards against a flood of queries that never get answered.
const MAX_PENDING: usize = 8192;
/// Redirected IPv6 queries in a row that may go unanswered before the IPv6
/// upstream is given up on for [`V6_PAUSE`].
const V6_STRIKES: u32 = 3;
const V6_PAUSE: Duration = Duration::from_secs(600);

/// A query on its way to the upstream: `(client address, txid)` → (the
/// server the client asked, when the query left).
type Pending = HashMap<(SocketAddr, u16), (SocketAddr, Instant)>;

/// Redirect table.
pub struct DnsRedirector {
    upstream: SocketAddr,
    upstream_v6: Option<SocketAddr>,
    ttl: Duration,
    /// This machine has a route to `upstream_v6` (see [`route_exists`]).
    /// False until someone says otherwise.
    v6_route: AtomicBool,
    /// Redirected IPv6 queries that expired unanswered since the last answer.
    v6_unanswered: AtomicU32,
    /// No IPv6 redirection before this, after [`V6_STRIKES`] lost queries.
    v6_paused_until: Mutex<Option<Instant>>,
    pending: Mutex<Pending>,
}

fn txid(payload: &[u8]) -> Option<u16> {
    payload.get(..2).map(|b| u16::from_be_bytes([b[0], b[1]]))
}

/// Whether this machine can send to `upstream`: a UDP socket can be
/// connected to it (which looks the route up without sending anything) from
/// an address that can reach the Internet. A machine without global IPv6
/// has no route to a global IPv6 address, or only a link-local or
/// unique-local source for it.
pub fn route_exists(upstream: SocketAddr) -> bool {
    let any: SocketAddr = if upstream.is_ipv6() { "[::]:0" } else { "0.0.0.0:0" }.parse().expect("literal");
    let Ok(socket) = UdpSocket::bind(any).and_then(|s| s.connect(upstream).map(|()| s)) else { return false };
    socket.local_addr().is_ok_and(|local| usable_source(local.ip()))
}

/// A source address that can talk to the Internet.
fn usable_source(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => !v4.is_unspecified() && !v4.is_loopback(),
        IpAddr::V6(v6) => {
            let first = v6.segments()[0];
            let link_local = first & 0xFFC0 == 0xFE80;
            let unique_local = first & 0xFE00 == 0xFC00;
            !(v6.is_unspecified() || v6.is_loopback() || link_local || unique_local)
        }
    }
}

impl DnsRedirector {
    pub fn new(upstream: SocketAddr, upstream_v6: Option<SocketAddr>, ttl: Duration) -> Self {
        Self {
            upstream,
            upstream_v6,
            ttl,
            v6_route: AtomicBool::new(false),
            v6_unanswered: AtomicU32::new(0),
            v6_paused_until: Mutex::new(None),
            pending: Mutex::new(HashMap::new()),
        }
    }

    /// The IPv6 upstream, if one is configured.
    pub fn upstream_v6(&self) -> Option<SocketAddr> {
        self.upstream_v6
    }

    /// Records whether this machine has a route to the IPv6 upstream.
    /// Returns whether that changed.
    pub fn set_v6_route(&self, route: bool) -> bool {
        self.v6_route.swap(route, Ordering::Relaxed) != route
    }

    /// Whether IPv6 queries are redirected at `now`.
    pub fn v6_active(&self, now: Instant) -> bool {
        self.upstream_v6.is_some()
            && self.v6_route.load(Ordering::Relaxed)
            && self.v6_paused_until.lock().is_none_or(|until| now >= until)
    }

    fn upstream_for(&self, packet: &Packet, now: Instant) -> Option<SocketAddr> {
        match packet.dst() {
            SocketAddr::V4(_) => Some(self.upstream).filter(SocketAddr::is_ipv4),
            SocketAddr::V6(_) => self.upstream_v6.filter(|u| u.is_ipv6() && self.v6_active(now)),
        }
    }

    /// Outbound query → rewritten packet (checksums fixed), or None when the
    /// address family has no (usable) upstream / payload is not a query.
    pub fn redirect_query(&self, packet: &Packet, now: Instant) -> Option<Packet> {
        if !packet.info().is_udp() || packet.dst().port() != 53 {
            return None;
        }
        let upstream = self.upstream_for(packet, now)?;
        let (id, is_response, _) = fastdpi_proto::dns::parse_header(packet.payload())?;
        if is_response {
            return None;
        }
        let mut redirected = packet.clone();
        redirected.set_dst(upstream).ok()?;
        let mut pending = self.pending.lock();
        let key = (packet.src(), id);
        if pending.len() >= MAX_PENDING && !pending.contains_key(&key) {
            self.make_room(&mut pending, now);
        }
        pending.insert(key, (packet.dst(), now));
        Some(redirected)
    }

    /// Inbound reply from the upstream → rewritten packet, or None if no
    /// matching query is known (the packet is then passed unchanged).
    pub fn restore_reply(&self, packet: &Packet, now: Instant) -> Option<Packet> {
        if !self.is_upstream_reply(packet) {
            return None;
        }
        let id = txid(packet.payload())?;
        let (original, at) = self.pending.lock().remove(&(packet.dst(), id))?;
        if now.saturating_duration_since(at) > self.ttl {
            return None;
        }
        if original.is_ipv6() {
            self.v6_unanswered.store(0, Ordering::Relaxed);
        }
        let mut restored = packet.clone();
        restored.set_src(original).ok()?;
        Some(restored)
    }

    /// True when `packet` is a reply from one of the upstreams.
    pub fn is_upstream_reply(&self, packet: &Packet) -> bool {
        packet.info().is_udp() && (packet.src() == self.upstream || Some(packet.src()) == self.upstream_v6)
    }

    /// Forgets queries older than the TTL. When IPv6 queries keep going
    /// unanswered, IPv6 redirection pauses for a while.
    pub fn expire(&self, now: Instant) {
        let mut lost_v6 = 0;
        self.pending.lock().retain(|_, (original, at)| {
            let keep = now.saturating_duration_since(*at) <= self.ttl;
            lost_v6 += u32::from(!keep && original.is_ipv6());
            keep
        });
        if lost_v6 == 0 {
            return;
        }
        let lost = self.v6_unanswered.fetch_add(lost_v6, Ordering::Relaxed) + lost_v6;
        if lost >= V6_STRIKES {
            self.v6_unanswered.store(0, Ordering::Relaxed);
            *self.v6_paused_until.lock() = Some(now + V6_PAUSE);
            tracing::warn!(
                upstream = ?self.upstream_v6,
                "{lost} IPv6 DNS queries in a row got no answer: IPv6 queries go to the system's server for {} minutes",
                V6_PAUSE.as_secs() / 60
            );
        }
    }

    /// Drops the oldest eighth of a full table (after the expired entries),
    /// so a flood costs the oldest queries, not every query in flight.
    fn make_room(&self, pending: &mut Pending, now: Instant) {
        pending.retain(|_, (_, at)| now.saturating_duration_since(*at) <= self.ttl);
        if pending.len() < MAX_PENDING {
            return;
        }
        let mut sent: Vec<Instant> = pending.values().map(|&(_, at)| at).collect();
        let cut = (sent.len() / 8).max(1);
        let (_, &mut threshold, _) = sent.select_nth_unstable(cut - 1);
        pending.retain(|_, (_, at)| *at > threshold);
    }

    /// Queries waiting for a reply (diagnostics).
    pub fn pending(&self) -> usize {
        self.pending.lock().len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fastdpi_packet::UdpPacketBuilder;

    fn query(client: &str, server: &str, id: u16) -> Packet {
        UdpPacketBuilder::new(client.parse().unwrap(), server.parse().unwrap())
            .payload(fastdpi_proto::dns::build_query(id, "a.example", 1))
            .build()
    }

    fn reply(from: &str, client: &str, id: u16) -> Packet {
        let mut answer = fastdpi_proto::dns::build_query(id, "a.example", 1);
        answer[2] |= 0x80;
        UdpPacketBuilder::new(from.parse().unwrap(), client.parse().unwrap()).payload(answer).build()
    }

    fn redirector() -> DnsRedirector {
        DnsRedirector::new(
            "77.88.8.8:1253".parse().unwrap(),
            Some("[2a02:6b8::feed:ff]:1253".parse().unwrap()),
            Duration::from_secs(10),
        )
    }

    #[test]
    fn ipv6_queries_pass_until_the_upstream_is_reachable() {
        let dns = redirector();
        let now = Instant::now();
        let v6 = query("[2001:db8::2]:5000", "[fe80::1]:53", 1);
        assert!(!dns.v6_active(now));
        assert!(dns.redirect_query(&v6, now).is_none(), "no route known yet: untouched");
        assert!(dns.set_v6_route(true));
        assert!(!dns.set_v6_route(true), "no change");
        let redirected = dns.redirect_query(&v6, now).unwrap();
        assert_eq!(redirected.dst(), "[2a02:6b8::feed:ff]:1253".parse().unwrap());
        assert!(redirected.verify_checksums());
        dns.set_v6_route(false);
        assert!(dns.redirect_query(&query("[2001:db8::2]:5001", "[fe80::1]:53", 2), now).is_none());
        // IPv4 is not affected.
        assert!(dns.redirect_query(&query("10.0.0.2:5000", "192.168.1.1:53", 3), now).is_some());
        let no_v6 = DnsRedirector::new("77.88.8.8:1253".parse().unwrap(), None, Duration::from_secs(10));
        no_v6.set_v6_route(true);
        assert!(no_v6.redirect_query(&v6, now).is_none());
    }

    #[test]
    fn lost_ipv6_queries_pause_ipv6_redirection() {
        let dns = redirector();
        dns.set_v6_route(true);
        let now = Instant::now();
        let ttl = Duration::from_secs(11);
        // An answered query resets the count.
        dns.redirect_query(&query("[2001:db8::2]:5000", "[fe80::1]:53", 1), now).unwrap();
        dns.redirect_query(&query("[2001:db8::2]:5001", "[fe80::1]:53", 2), now).unwrap();
        dns.expire(now + ttl);
        dns.redirect_query(&query("[2001:db8::2]:5002", "[fe80::1]:53", 3), now + ttl).unwrap();
        assert!(dns.restore_reply(&reply("[2a02:6b8::feed:ff]:1253", "[2001:db8::2]:5002", 3), now + ttl).is_some());
        assert!(dns.v6_active(now + ttl));
        // Three lost in a row: IPv6 queries go to the system's server.
        let t = now + 2 * ttl;
        for port in 0..3 {
            dns.redirect_query(&query(&format!("[2001:db8::2]:{}", 6000 + port), "[fe80::1]:53", 9), t).unwrap();
        }
        dns.expire(t + ttl);
        assert!(!dns.v6_active(t + ttl));
        assert!(dns.redirect_query(&query("[2001:db8::2]:7000", "[fe80::1]:53", 1), t + ttl).is_none());
        assert!(dns.v6_active(t + ttl + V6_PAUSE), "tried again later");
        // Lost IPv4 queries do not count.
        let dns = redirector();
        dns.set_v6_route(true);
        for port in 0..5 {
            dns.redirect_query(&query(&format!("10.0.0.2:{}", 6000 + port), "192.168.1.1:53", 9), now).unwrap();
        }
        dns.expire(now + ttl);
        assert!(dns.v6_active(now + ttl));
    }

    #[test]
    fn replies_are_matched_by_client_address_and_id() {
        let dns = redirector();
        let now = Instant::now();
        // Two clients (a VM, a container) using the same port and id.
        dns.redirect_query(&query("10.0.0.2:5000", "192.168.1.1:53", 7), now).unwrap();
        dns.redirect_query(&query("10.0.0.3:5000", "8.8.8.8:53", 7), now).unwrap();
        assert_eq!(dns.pending(), 2);
        let back = dns.restore_reply(&reply("77.88.8.8:1253", "10.0.0.3:5000", 7), now).unwrap();
        assert_eq!(back.src(), "8.8.8.8:53".parse().unwrap());
        let back = dns.restore_reply(&reply("77.88.8.8:1253", "10.0.0.2:5000", 7), now).unwrap();
        assert_eq!(back.src(), "192.168.1.1:53".parse().unwrap());
        assert!(dns.restore_reply(&reply("77.88.8.8:1253", "10.0.0.2:5000", 7), now).is_none());
        // Only replies from an upstream are touched.
        dns.redirect_query(&query("10.0.0.2:5000", "192.168.1.1:53", 8), now).unwrap();
        assert!(dns.restore_reply(&reply("9.9.9.9:1253", "10.0.0.2:5000", 8), now).is_none());
        // A late reply is not restored.
        assert!(
            dns.restore_reply(&reply("77.88.8.8:1253", "10.0.0.2:5000", 8), now + Duration::from_secs(11)).is_none()
        );
    }

    #[test]
    fn a_full_table_loses_its_oldest_queries_only() {
        let dns = redirector();
        let start = Instant::now();
        let at = |i: usize| start + Duration::from_micros(i as u64);
        let client = |i: usize| format!("10.0.{}.{}:{}", i / 65536 % 256, i / 256 % 256, 1024 + i % 256);
        for i in 0..MAX_PENDING {
            dns.redirect_query(&query(&client(i), "192.168.1.1:53", i as u16), at(i)).unwrap();
        }
        assert_eq!(dns.pending(), MAX_PENDING);
        dns.redirect_query(&query("10.9.9.9:1", "192.168.1.1:53", 1), at(MAX_PENDING)).unwrap();
        let left = dns.pending();
        assert!(left > MAX_PENDING - MAX_PENDING / 8 - 2 && left < MAX_PENDING, "{left}");
        let restored =
            |i: usize| dns.restore_reply(&reply("77.88.8.8:1253", &client(i), i as u16), at(MAX_PENDING)).is_some();
        assert!(!restored(0), "the oldest went");
        assert!(restored(MAX_PENDING - 1), "the newest stayed");
        assert!(dns.restore_reply(&reply("77.88.8.8:1253", "10.9.9.9:1", 1), at(MAX_PENDING)).is_some());
    }

    #[test]
    fn route_check() {
        assert!(usable_source("2a02:6b8::1".parse().unwrap()));
        assert!(usable_source("192.168.1.20".parse().unwrap()));
        for ip in ["fe80::1", "fd00::5", "::", "::1", "0.0.0.0", "127.0.0.1"] {
            assert!(!usable_source(ip.parse().unwrap()), "{ip}");
        }
        // Connecting a UDP socket only looks the route up; nothing is sent.
        // A loopback "upstream" is never a usable source.
        assert!(!route_exists("127.0.0.1:53".parse().unwrap()));
    }
}

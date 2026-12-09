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
//!
//! Queries only a LAN, company or VPN resolver can answer are not
//! redirected at all: see [`scope`].
//!
//! **Answer size.** A redirected query that advertises a larger EDNS(0)
//! UDP payload size asks for at most [`EDNS_UDP_SIZE`] bytes (the DNS Flag
//! Day 2020 value), which fits one packet on any path, so answers are not
//! fragmented. A larger answer comes back truncated (TC) and the client
//! asks again over TCP, which is not diverted: it goes to the server the
//! system asked. Should a fragmented answer arrive anyway, only its first
//! fragment is diverted (the kernel filter matches the UDP source port,
//! which only the first fragment carries), so the source of the others
//! could not be rewritten and the client could never put the answer back
//! together. The first fragment is replaced with an empty truncated answer
//! from the original server instead, which sends the client to TCP at once;
//! the other fragments go on unchanged and are discarded by the client's
//! stack when reassembly times out.

pub mod scope;

pub use scope::{Scope, Skip};

use fastdpi_packet::{Packet, UdpPacketBuilder};
use fastdpi_proto::dns::DnsQuestion;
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
/// The largest UDP payload a redirected query asks for: answers of up to
/// 1232 bytes fit an IPv6 minimum-MTU packet (1280 bytes with the headers),
/// so they are never fragmented (DNS Flag Day 2020).
pub const EDNS_UDP_SIZE: u16 = 1232;

/// Queries on their way to the upstream, by `(client address, txid)`.
type Pending = HashMap<(SocketAddr, u16), Sent>;

/// A query on its way to the upstream.
#[derive(Debug, Clone)]
struct Sent {
    /// The server the client asked.
    server: SocketAddr,
    /// The upstream it went to: only that address and port can answer.
    upstream: SocketAddr,
    /// Its first question (name, type, class), which the answer echoes;
    /// None when it had none that parses.
    question: Option<(Box<str>, u16, u16)>,
    /// When the query left.
    at: Instant,
    /// The query had an OPT record (EDNS).
    edns: bool,
}

/// What became of an outbound query.
#[derive(Debug)]
pub enum Query {
    /// Rewritten to the upstream (checksums fixed).
    Redirected(Packet),
    /// Left to the server it was sent to by the redirect's scope.
    Skipped(Skip),
    /// Not for the redirect: no usable upstream for its address family, or
    /// not a query.
    Untouched,
}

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
    scope: Scope,
}

/// The first question of a DNS message: name (lowercased), type, class.
fn question_of(payload: &[u8]) -> Option<(Box<str>, u16, u16)> {
    let q = fastdpi_proto::dns::parse_question(payload).ok()?;
    Some((q.qname.into_boxed_str(), q.qtype, q.qclass))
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
            scope: Scope::default(),
        }
    }

    /// Replaces the scope (by default the built-in rules only).
    pub fn with_scope(mut self, scope: Scope) -> Self {
        self.scope = scope;
        self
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

    /// An outbound query for `question`, sent through interface `if_idx`:
    /// redirected unless the scope leaves it to the server it was sent to.
    pub fn query(&self, packet: &Packet, question: &DnsQuestion, if_idx: u32, now: Instant) -> Query {
        if !packet.info().is_udp() || packet.dst().port() != 53 || self.upstream_for(packet, now).is_none() {
            return Query::Untouched;
        }
        let skip = if packet.info().is_fragment {
            Some(Skip::Fragment)
        } else {
            self.scope.skip(question, packet.payload(), packet.dst().ip(), if_idx, now)
        };
        if let Some(skip) = skip {
            return Query::Skipped(skip);
        }
        self.redirect_query(packet, now).map_or(Query::Untouched, Query::Redirected)
    }

    /// Outbound query → rewritten packet (checksums fixed), or None when the
    /// address family has no (usable) upstream / payload is not a query.
    /// The scope is not consulted (see [`Self::query`]).
    pub fn redirect_query(&self, packet: &Packet, now: Instant) -> Option<Packet> {
        // A fragment would have only its first part redirected.
        if !packet.info().is_udp() || packet.info().is_fragment || packet.dst().port() != 53 {
            return None;
        }
        let upstream = self.upstream_for(packet, now)?;
        let (id, is_response, _) = fastdpi_proto::dns::parse_header(packet.payload())?;
        if is_response {
            return None;
        }
        let question = question_of(packet.payload());
        let mut redirected = packet.clone();
        // The checksums are fixed by set_dst below. A query whose records do
        // not parse goes as it is.
        let edns = fastdpi_proto::dns::clamp_udp_payload_size(redirected.payload_mut(), EDNS_UDP_SIZE)
            .is_ok_and(|size| size.is_some());
        redirected.set_dst(upstream).ok()?;
        let mut pending = self.pending.lock();
        let key = (packet.src(), id);
        if pending.len() >= MAX_PENDING && !pending.contains_key(&key) {
            self.make_room(&mut pending, now);
        }
        pending.insert(key, Sent { server: packet.dst(), upstream, question, at: now, edns });
        Some(redirected)
    }

    /// Inbound reply from the upstream → rewritten packet, or None if no
    /// matching query is known (the packet is then passed unchanged).
    ///
    /// A reply matches a query when it comes from the upstream the query
    /// went to, to the client's address and port, is a response with the
    /// query's id and echoes its question. Only then is the query taken off
    /// the table: a packet that fails any of these, spoofed or stray, is
    /// passed on and the query still waits for its answer.
    pub fn restore_reply(&self, packet: &Packet, now: Instant) -> Option<Packet> {
        if !self.is_upstream_reply(packet) {
            return None;
        }
        let (id, is_response, _) = fastdpi_proto::dns::parse_header(packet.payload())?;
        let sent = {
            let mut pending = self.pending.lock();
            let key = (packet.dst(), id);
            let sent = pending.get(&key)?;
            if now.saturating_duration_since(sent.at) > self.ttl {
                pending.remove(&key);
                return None;
            }
            let answers = is_response
                && packet.src() == sent.upstream
                && (sent.question.is_none() || question_of(packet.payload()) == sent.question);
            if !answers {
                return None;
            }
            pending.remove(&key)?
        };
        if sent.server.is_ipv6() {
            self.v6_unanswered.store(0, Ordering::Relaxed);
        }
        if packet.info().is_fragment {
            // The first fragment of an answer too large for one packet (see
            // the module docs): send the client to TCP instead.
            let edns = sent.edns.then_some(EDNS_UDP_SIZE);
            let answer = fastdpi_proto::dns::truncated_response(packet.payload(), edns).ok()?;
            tracing::debug!(server = %sent.server, "fragmented DNS answer: the client is told to ask over TCP");
            return Some(
                UdpPacketBuilder::new(sent.server, packet.dst()).ttl(packet.info().ttl).payload(answer).build(),
            );
        }
        let mut restored = packet.clone();
        restored.set_src(sent.server).ok()?;
        Some(restored)
    }

    /// True when `packet` is a reply from one of the upstreams.
    pub fn is_upstream_reply(&self, packet: &Packet) -> bool {
        packet.info().is_udp() && (packet.src() == self.upstream || Some(packet.src()) == self.upstream_v6)
    }

    /// Forgets queries older than the TTL. When IPv6 queries keep going
    /// unanswered, IPv6 redirection pauses for a while.
    pub fn expire(&self, now: Instant) {
        self.scope.expire(now);
        let mut lost_v6 = 0;
        self.pending.lock().retain(|_, sent| {
            let keep = now.saturating_duration_since(sent.at) <= self.ttl;
            lost_v6 += u32::from(!keep && sent.server.is_ipv6());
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
        pending.retain(|_, sent| now.saturating_duration_since(sent.at) <= self.ttl);
        if pending.len() < MAX_PENDING {
            return;
        }
        let mut sent: Vec<Instant> = pending.values().map(|s| s.at).collect();
        let cut = (sent.len() / 8).max(1);
        let (_, &mut threshold, _) = sent.select_nth_unstable(cut - 1);
        pending.retain(|_, s| s.at > threshold);
    }

    /// Queries waiting for a reply (diagnostics).
    pub fn pending(&self) -> usize {
        self.pending.lock().len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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

    /// A packet from the upstream that does not answer the query (another
    /// question, or no response at all) is passed on as it is and leaves
    /// the query waiting for its answer: a spoofed packet cannot use it up.
    #[test]
    fn only_the_answer_to_the_query_takes_it() {
        let dns = redirector();
        let now = Instant::now();
        dns.redirect_query(&query("10.0.0.2:5000", "192.168.1.1:53", 7), now).unwrap();
        let from_upstream = |payload: Vec<u8>| {
            UdpPacketBuilder::new("77.88.8.8:1253".parse().unwrap(), "10.0.0.2:5000".parse().unwrap())
                .payload(payload)
                .build()
        };
        let answer = |name: &str, qtype: u16| {
            let mut answer = fastdpi_proto::dns::build_query(7, name, qtype);
            answer[2] |= 0x80;
            answer
        };
        let spoofed = [
            answer("b.example", 1),
            answer("a.example", 28),
            fastdpi_proto::dns::build_query(7, "a.example", 1),
            answer("a.example", 1)[..12].to_vec(),
            vec![0, 7],
        ];
        for payload in spoofed {
            assert!(dns.restore_reply(&from_upstream(payload.clone()), now).is_none(), "{payload:02x?}");
            assert_eq!(dns.pending(), 1, "{payload:02x?}");
        }
        // The real answer, in the case the upstream chose, still comes back.
        let back = dns.restore_reply(&from_upstream(answer("A.Example", 1)), now).unwrap();
        assert_eq!(back.src(), "192.168.1.1:53".parse().unwrap());
        assert_eq!(dns.pending(), 0);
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

    /// A query for `name` advertising `udp_size` in an OPT record (none
    /// without it).
    fn edns_query(client: &str, server: &str, id: u16, name: &str, udp_size: Option<u16>) -> Packet {
        let mut payload = fastdpi_proto::dns::build_query(id, name, 1);
        if let Some(size) = udp_size {
            payload[11] = 1;
            payload.extend_from_slice(&[0, 0, 41]);
            payload.extend_from_slice(&size.to_be_bytes());
            payload.extend_from_slice(&[0, 0, 0x80, 0, 0, 0]);
        }
        UdpPacketBuilder::new(client.parse().unwrap(), server.parse().unwrap()).payload(payload).build()
    }

    fn advertised(packet: &Packet) -> Option<u16> {
        fastdpi_proto::dns::extensions(packet.payload()).unwrap().udp_size.map(|(size, _)| size)
    }

    #[test]
    fn redirected_queries_ask_for_answers_that_fit_one_packet() {
        let dns = redirector();
        dns.set_v6_route(true);
        let now = Instant::now();
        for (client, server) in [("10.0.0.2:5000", "192.168.1.1:53"), ("[2001:db8::2]:5000", "[fe80::1]:53")] {
            let query = edns_query(client, server, 1, "discord.com", Some(4096));
            let redirected = dns.redirect_query(&query, now).unwrap();
            assert_eq!(advertised(&redirected), Some(EDNS_UDP_SIZE), "{server}");
            assert!(redirected.verify_checksums(), "{server}");
            assert_eq!(redirected.payload().len(), query.payload().len());
            assert_eq!(redirected.payload()[..12], query.payload()[..12], "only the OPT class changes");
        }
        // Smaller sizes and queries without EDNS keep every byte.
        for (id, size) in [(2, Some(EDNS_UDP_SIZE)), (3, Some(512)), (4, None)] {
            let query = edns_query("10.0.0.2:5000", "192.168.1.1:53", id, "discord.com", size);
            let redirected = dns.redirect_query(&query, now).unwrap();
            assert_eq!(redirected.payload(), query.payload(), "{size:?}");
            assert_eq!(advertised(&redirected), size);
            assert!(redirected.verify_checksums());
        }
    }

    #[test]
    fn the_scope_leaves_local_and_fragmented_queries_alone() {
        let dns = redirector();
        let now = Instant::now();
        let ask = |packet: &Packet| {
            let question = fastdpi_proto::dns::parse_query(packet.payload()).unwrap();
            dns.query(packet, &question, 2, now)
        };
        let public = query("10.0.0.2:5000", "192.168.1.1:53", 1);
        assert!(matches!(ask(&public), Query::Skipped(Skip::LocalName)), "a.example is an example name");
        let public = edns_query("10.0.0.2:5000", "192.168.1.1:53", 1, "discord.com", None);
        assert!(matches!(ask(&public), Query::Redirected(p) if p.dst() == dns.upstream));
        let lan = edns_query("10.0.0.2:5001", "192.168.1.1:53", 2, "nas.lan", None);
        assert!(matches!(ask(&lan), Query::Skipped(Skip::LocalName)));
        assert_eq!(dns.pending(), 1, "only the redirected query waits for an answer");

        // A query cut in two at the IP layer: only its first part could be
        // redirected. The name is 190 bytes, so that the question ends on an
        // 8-byte boundary.
        let name = ["x".repeat(60), "x".repeat(60), "x".repeat(60), "abcdefg".into()].join(".");
        let big = edns_query("10.0.0.2:5002", "192.168.1.1:53", 3, &name, Some(4096));
        // The first fragment holds the question, the second the OPT record.
        let [first, rest] = big.ip_fragment(8 + 12 + name.len() + 2 + 4).unwrap();
        assert!(first.info().is_fragment && first.info().is_udp());
        assert!(matches!(ask(&first), Query::Skipped(Skip::Fragment)));
        assert!(dns.redirect_query(&first, now).is_none());
        assert!(dns.redirect_query(&rest, now).is_none());
        // IPv6 without a usable upstream is not the scope's business.
        let v6 = edns_query("[2001:db8::2]:5000", "[fe80::1]:53", 4, "nas.lan", None);
        assert!(matches!(ask(&v6), Query::Untouched));
    }

    #[test]
    fn a_fragmented_answer_sends_the_client_to_tcp() {
        let dns = redirector();
        dns.set_v6_route(true);
        let now = Instant::now();
        let cases = [
            ("10.0.0.2:5000", "192.168.1.1:53", "77.88.8.8:1253", Some(4096)),
            ("10.0.0.2:5001", "192.168.1.1:53", "77.88.8.8:1253", None),
            ("[2001:db8::2]:5000", "[fe80::1]:53", "[2a02:6b8::feed:ff]:1253", Some(1232)),
        ];
        for (i, (client, server, upstream, edns)) in cases.into_iter().enumerate() {
            let id = 0x100 + i as u16;
            dns.redirect_query(&edns_query(client, server, id, "big.example.com", edns), now).unwrap();
            // An answer of about 3000 bytes, cut in two at the IP layer.
            let mut answer = fastdpi_proto::dns::build_query(id, "big.example.com", 1);
            answer[2] |= 0x80;
            answer[7] = 40;
            answer.resize(3000, 0x5A);
            let whole =
                UdpPacketBuilder::new(upstream.parse().unwrap(), client.parse().unwrap()).ttl(57).payload(answer);
            let [first, _rest] = whole.build().ip_fragment(1400).unwrap();
            let tc = dns.restore_reply(&first, now).unwrap();
            assert!(!tc.info().is_fragment && tc.verify_checksums(), "{server}");
            assert_eq!((tc.src(), tc.dst()), (server.parse().unwrap(), client.parse().unwrap()));
            assert_eq!(tc.info().ttl, 57);
            assert_eq!(fastdpi_proto::dns::parse_header(tc.payload()), Some((id, true, 0)));
            assert_eq!(tc.payload()[2] & 0x02, 0x02, "TC");
            let answered = edns.map(|_| EDNS_UDP_SIZE);
            assert_eq!(advertised(&tc), answered, "an OPT record when the query had one");
            assert_eq!(dns.pending(), 0);
        }
        // A whole answer is still given back as it is.
        dns.redirect_query(&query("10.0.0.2:5003", "192.168.1.1:53", 9), now).unwrap();
        let back = dns.restore_reply(&reply("77.88.8.8:1253", "10.0.0.2:5003", 9), now).unwrap();
        assert_eq!(back.payload()[2] & 0x02, 0, "not truncated");
    }
}

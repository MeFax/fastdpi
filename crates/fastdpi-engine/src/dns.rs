//! Transparent DNS redirection (pure logic; the engine feeds packets).
//!
//! In doh mode the queries the redirect would take are answered over
//! DNS over HTTPS instead ([`doh`]), within the same [`scope`]; the
//! redirect described here is then the fallback for queries no DoH server
//! answers.
//!
//! Outbound UDP/53 queries the policy wants redirected get their destination
//! rewritten to the configured upstream (e.g. `77.88.8.8:1253`). The original
//! destination is remembered under `(client address, txid)`, next to those of
//! the client's other queries with that id (a resolver may ask several
//! servers at once with one id); when the reply comes back from the
//! upstream, its source is rewritten to the original server of the query it
//! answers so the OS resolver accepts it. Entries expire after 10 s.
//!
//! IPv6 queries go to the IPv6 upstream only while it is reachable: the
//! engine checks that this machine has a route to it ([`route_exists`]) when
//! the redirector is made and every half minute after. Otherwise IPv6
//! queries pass untouched, to the server the system asked. (On a machine
//! without global IPv6 every redirected query was lost, and every lookup
//! waited for the resolver's IPv4 fallback.)
//!
//! **Upstream health.** Either upstream may stop answering: a hotel or
//! captive-portal Wi-Fi, a company firewall or an ISP may let UDP out only
//! to port 53, or only to its own resolver. Redirected, every lookup would
//! then fail, the captive portal's own included. So each upstream's
//! redirect pauses, and its queries pass untouched to the server the system
//! asked, when
//!
//! - [`STRIKES`] redirected queries in a row expire unanswered with nothing
//!   at all heard from the upstream since they left (a query that expires
//!   after the upstream answered a later or earlier-sent one does not
//!   count: some queries of a burst may be lost, one answer may be slow);
//! - or a test query ([`probe`]) gets no answer: the engine sends one when
//!   an upstream comes into use (see [`DnsRedirector::probes_due`]).
//!
//! The pause lasts [`PAUSE`]; while it lasts the engine sends a test query
//! every [`PROBE_EVERY`], and one that goes unanswered makes it last
//! [`PAUSE`] from then, so a network that blocks the upstream never sees a
//! lookup wait on it again. Any answer from the upstream, whatever its
//! rcode (a "no such name" too), to a query or a test query, ends the
//! pause. Only an answer counts, here and for the queries lost in a row: a
//! reply that matches a redirected query by the rules of
//! [`DnsRedirector::restore_reply`] (a late one too), or the test query's
//! own. Anyone can send packets from the upstream's address; replies that
//! answer nothing must not keep a dead upstream in use.
//!
//! Queries only a LAN, company or VPN resolver can answer are not
//! redirected at all: see [`scope`]. Nor are queries whose source cannot
//! reach the upstream: Windows asks a link-local or unique-local IPv6
//! resolver (a router's `fe80::1`) from its own link-local or unique-local
//! address, which no router forwards to a global upstream (see
//! [`reaches`]). Such a query is not counted for the upstream's health.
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

pub mod doh;
pub mod scope;

pub use scope::{Scope, Skip};

use fastdpi_packet::{Packet, PacketInfo, UdpPacketBuilder};
use fastdpi_proto::dns::DnsQuestion;
use parking_lot::Mutex;
use std::collections::HashMap;
use std::hash::{BuildHasher, RandomState};
use std::io;
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

/// Outstanding queries are few (one per lookup in flight); the cap, on
/// `(client address, txid)` pairs, only guards against a flood of queries
/// that never get answered.
const MAX_PENDING: usize = 8192;
/// Servers a client's queries with one id are remembered for at once: a
/// resolver that asks several servers at once may use one id for all of
/// them. A query to another server beyond them takes the place of the one
/// sent longest ago.
pub const SERVERS_PER_ID: usize = 4;
/// Redirected queries in a row that may be lost, with no answer from the
/// upstream since they left, before its redirect pauses for [`PAUSE`].
pub const STRIKES: u32 = 3;
/// How long the redirect to an upstream that stopped answering pauses.
pub const PAUSE: Duration = Duration::from_secs(600);
/// How often a paused upstream is sent a test query.
pub const PROBE_EVERY: Duration = Duration::from_secs(60);
/// The name a test query asks for (its A record): a stable name every
/// resolver can answer.
pub const PROBE_NAME: &str = "example.com";
/// The largest UDP payload a redirected query asks for: answers of up to
/// 1232 bytes fit an IPv6 minimum-MTU packet (1280 bytes with the headers),
/// so they are never fragmented (DNS Flag Day 2020).
pub const EDNS_UDP_SIZE: u16 = 1232;

/// Queries on their way to the upstream, by `(client address, txid)`: one
/// per server the client asked (at most [`SERVERS_PER_ID`]), the one sent
/// longest ago first.
type Pending = HashMap<(SocketAddr, u16), Vec<Sent>>;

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
    /// Not for the redirect: no usable upstream for its address family
    /// (none, unreachable, or paused because it stopped answering), a
    /// source that cannot reach the upstream (a link-local or unique-local
    /// IPv6 address, see [`reaches`]), or not a query.
    Untouched,
}

/// Index of the address family of `addr` in [`DnsRedirector::health`].
fn family(addr: &SocketAddr) -> usize {
    usize::from(addr.is_ipv6())
}

/// Whether an upstream answers (see the module docs).
#[derive(Debug, Default)]
struct Health {
    /// Queries lost in a row: expired unanswered, with nothing heard from
    /// the upstream since they left.
    lost: u32,
    /// The upstream's last answer (any rcode).
    answered: Option<Instant>,
    /// No redirection before this.
    paused_until: Option<Instant>,
    /// When it was last sent a test query.
    probed: Option<Instant>,
    /// Pauses so far.
    pauses: u64,
}

impl Health {
    fn paused(&self, now: Instant) -> bool {
        self.paused_until.is_some_and(|until| now < until)
    }

    fn pause(&mut self, now: Instant) {
        self.lost = 0;
        self.paused_until = Some(now + PAUSE);
        self.pauses += 1;
    }
}

/// Redirect table.
pub struct DnsRedirector {
    upstream: SocketAddr,
    upstream_v6: Option<SocketAddr>,
    ttl: Duration,
    /// This machine has a route to `upstream_v6` (see [`route_exists`]).
    /// False until someone says otherwise.
    v6_route: AtomicBool,
    /// Of `upstream` and `upstream_v6`, by [`family`].
    health: [Mutex<Health>; 2],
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

/// Sends a DNS query for [`PROBE_NAME`] to `upstream` from an ordinary UDP
/// socket (no rights needed, and not to port 53, so the engine does not
/// divert it) and waits up to `timeout` for the answer, sending the query
/// again halfway. Returns the answer's rcode: any answer shows the upstream
/// can be reached and answers, "no such name" too.
pub fn probe(upstream: SocketAddr, timeout: Duration) -> io::Result<u8> {
    let any: SocketAddr = if upstream.is_ipv6() { "[::]:0" } else { "0.0.0.0:0" }.parse().expect("literal");
    let socket = UdpSocket::bind(any)?;
    socket.connect(upstream)?;
    let id = RandomState::new().hash_one(Instant::now()) as u16;
    let query = fastdpi_proto::dns::build_query(id, PROBE_NAME, fastdpi_proto::dns::TYPE_A);
    let start = Instant::now();
    let deadline = start + timeout;
    let mut resend = Some(start + timeout / 2);
    socket.send(&query)?;
    let mut buf = [0u8; 2048];
    loop {
        let now = Instant::now();
        if now >= deadline {
            return Err(io::Error::new(io::ErrorKind::TimedOut, "no answer"));
        }
        if resend.is_some_and(|at| now >= at) {
            socket.send(&query)?;
            resend = None;
        }
        let wait = resend.unwrap_or(deadline).saturating_duration_since(now);
        socket.set_read_timeout(Some(wait.max(Duration::from_millis(1))))?;
        match socket.recv(&mut buf) {
            Ok(n) => {
                if let Some((got, true, rcode)) = fastdpi_proto::dns::parse_header(&buf[..n])
                    && got == id
                {
                    return Ok(rcode);
                }
            }
            Err(e) if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut) => {}
            // An ICMP "port unreachable", for one.
            Err(e) => return Err(e),
        }
    }
}

/// How far a packet from `ip` can go: 0 this machine (loopback), 1 the
/// link (link-local), 2 the site (IPv6 unique-local), 3 the Internet.
/// IPv4 private and CGNAT addresses go everywhere: NAT gives their packets
/// a public source on the way out. IPv6 has no NAT on the way (as a rule):
/// a router does not forward a link-local source, and a unique-local one
/// stops at the site's edge.
fn reach(ip: IpAddr) -> u8 {
    match ip.to_canonical() {
        IpAddr::V4(v4) if v4.is_loopback() => 0,
        IpAddr::V4(v4) if v4.is_link_local() => 1,
        IpAddr::V4(_) => 3,
        IpAddr::V6(v6) if v6.is_loopback() => 0,
        IpAddr::V6(v6) if v6.is_unicast_link_local() => 1,
        IpAddr::V6(v6) if v6.is_unique_local() => 2,
        IpAddr::V6(_) => 3,
    }
}

/// Whether a packet from `source` can reach `upstream`: the source reaches
/// at least as far as the upstream is (see [`reach`]). Windows picks the
/// source for the server it asks (RFC 6724, rule 2: the matching scope), so
/// a query to a link-local router resolver (`fe80::1`, learnt by RDNSS)
/// leaves from a link-local address; redirected to a global upstream it
/// would be dropped on the way. The reply must come back to the address
/// that asked, so its source cannot be changed either.
fn reaches(source: IpAddr, upstream: IpAddr) -> bool {
    !source.is_unspecified() && !source.is_multicast() && reach(source) >= reach(upstream)
}

/// "IPv4" or "IPv6", for a [`family`].
fn ip_version(family: usize) -> &'static str {
    if family == 0 { "IPv4" } else { "IPv6" }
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
            health: Default::default(),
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

    /// Whether IPv4 queries are redirected at `now`.
    pub fn v4_active(&self, now: Instant) -> bool {
        self.active(0, now)
    }

    /// Whether IPv6 queries are redirected at `now`.
    pub fn v6_active(&self, now: Instant) -> bool {
        self.active(1, now)
    }

    /// The upstream of a [`family`], if there is a usable one (an
    /// unspecified address or port 0 is none: doh mode's redirect when it
    /// leaves queries to the system's resolver).
    fn upstream_of(&self, family: usize) -> Option<SocketAddr> {
        let usable = |upstream: &SocketAddr| !upstream.ip().is_unspecified() && upstream.port() != 0;
        match family {
            0 => Some(self.upstream).filter(SocketAddr::is_ipv4),
            _ => self.upstream_v6.filter(SocketAddr::is_ipv6),
        }
        .filter(usable)
    }

    /// The upstream of `family` exists, can be reached (IPv6: has a route)
    /// and is not paused.
    fn reachable(&self, family: usize) -> Option<SocketAddr> {
        self.upstream_of(family).filter(|_| family == 0 || self.v6_route.load(Ordering::Relaxed))
    }

    fn active(&self, family: usize, now: Instant) -> bool {
        self.reachable(family).is_some() && !self.health[family].lock().paused(now)
    }

    /// The upstream `packet`, a query, is redirected to: the one of its
    /// family, while it is in use, when the query's source can reach it
    /// ([`reaches`]).
    fn upstream_for(&self, packet: &Packet, now: Instant) -> Option<SocketAddr> {
        self.upstream_between(packet.src().ip(), &packet.dst(), now)
    }

    /// [`Self::upstream_for`] a query from `source` to `server`.
    fn upstream_between(&self, source: IpAddr, server: &SocketAddr, now: Instant) -> Option<SocketAddr> {
        let family = family(server);
        self.upstream_of(family).filter(|upstream| reaches(source, upstream.ip())).filter(|_| self.active(family, now))
    }

    /// Whether the redirect would take a packet with the headers `info`,
    /// sent (`outbound`) or received at `now`: a UDP query to port 53 an
    /// upstream would get, but for the scope and the message, or a reply
    /// from an upstream. Looks at the headers only; the engine uses it to
    /// process such a packet at once when its worker is behind, rather than
    /// let it pass to a resolver that may hijack the answer.
    pub fn handles(&self, info: &PacketInfo, outbound: bool, now: Instant) -> bool {
        if !info.is_udp() {
            return false;
        }
        if outbound {
            info.dst_port == 53 && self.upstream_between(info.src, &info.dst_socket(), now).is_some()
        } else {
            let source = info.src_socket();
            source == self.upstream || Some(source) == self.upstream_v6
        }
    }

    /// The upstream of `family` answered at `now`: it is there.
    fn alive(&self, family: usize, now: Instant) {
        let mut health = self.health[family].lock();
        health.lost = 0;
        health.answered = Some(health.answered.map_or(now, |at| at.max(now)));
        if health.paused_until.take().is_some_and(|until| now < until) {
            tracing::info!(
                upstream = ?self.upstream_of(family),
                "the DNS upstream answers again: {} queries are redirected to it again",
                ip_version(family)
            );
        }
    }

    /// `lost` redirected queries to the upstream of `family` expired
    /// unanswered at `now`, with nothing heard from it since they left.
    fn lose(&self, family: usize, lost: u32, now: Instant) {
        if lost == 0 {
            return;
        }
        let mut health = self.health[family].lock();
        if health.paused(now) {
            return;
        }
        health.lost = health.lost.saturating_add(lost);
        if health.lost >= STRIKES {
            let lost = health.lost;
            health.pause(now);
            tracing::warn!(
                upstream = ?self.upstream_of(family),
                "{lost} DNS queries in a row got no answer from the DNS upstream: {} queries go to the system's \
                 resolver until it answers a test query (UDP to it may be blocked on this network: a hotel, \
                 captive-portal or company network, or a filtering ISP)",
                ip_version(family)
            );
        }
    }

    /// Upstreams to send a test query to at `now` ([`probe`]), to report
    /// the outcome with [`Self::probed`]: each upstream once, when it
    /// comes into use (IPv6: once it has a route), then every
    /// [`PROBE_EVERY`] while it is paused. A returned upstream is not
    /// returned again before then.
    pub fn probes_due(&self, now: Instant) -> Vec<SocketAddr> {
        (0..2)
            .filter_map(|family| {
                let upstream = self.reachable(family)?;
                let mut health = self.health[family].lock();
                let due = health
                    .probed
                    .is_none_or(|at| health.paused(now) && now.saturating_duration_since(at) >= PROBE_EVERY);
                due.then(|| {
                    health.probed = Some(now);
                    upstream
                })
            })
            .collect()
    }

    /// The outcome of a test query to `upstream` ([`Self::probes_due`]):
    /// an answer ends a pause; no answer starts one, or makes it last
    /// [`PAUSE`] from `now`, unless the upstream answered something else
    /// since the test query left (then the test query was what got lost).
    pub fn probed(&self, upstream: SocketAddr, answered: bool, now: Instant) {
        let family = family(&upstream);
        if self.upstream_of(family) != Some(upstream) {
            return;
        }
        if answered {
            self.alive(family, now);
            return;
        }
        let mut health = self.health[family].lock();
        if health.answered.is_some_and(|at| health.probed.is_some_and(|probed| at >= probed)) {
            return;
        }
        if health.paused(now) {
            health.paused_until = Some(now + PAUSE);
            tracing::debug!(%upstream, "the paused DNS upstream still does not answer");
            return;
        }
        health.pause(now);
        tracing::warn!(
            %upstream,
            "the DNS upstream did not answer a test query: {} queries go to the system's resolver until it \
             does (UDP to it may be blocked on this network: a hotel, captive-portal or company network, or a \
             filtering ISP)",
            ip_version(family)
        );
    }

    /// Upstreams whose redirect is paused at `now` because they stopped
    /// answering.
    pub fn paused_upstreams(&self, now: Instant) -> Vec<SocketAddr> {
        (0..2)
            .filter_map(|family| self.upstream_of(family).filter(|_| self.health[family].lock().paused(now)))
            .collect()
    }

    /// How many times a redirect paused, both upstreams together.
    pub fn pauses(&self) -> u64 {
        self.health.iter().map(|health| health.lock().pauses).sum()
    }

    /// An outbound query for `question`, sent through interface `if_idx`:
    /// redirected unless the scope leaves it to the server it was sent to.
    pub fn query(&self, packet: &Packet, question: &DnsQuestion, if_idx: u32, now: Instant) -> Query {
        if !packet.info().is_udp() || packet.dst().port() != 53 || self.upstream_for(packet, now).is_none() {
            return Query::Untouched;
        }
        if let Some(skip) = self.skip(packet, question, if_idx, now) {
            return Query::Skipped(skip);
        }
        self.redirect_query(packet, now).map_or(Query::Untouched, Query::Redirected)
    }

    /// Why the scope leaves the outbound query `packet` for `question`,
    /// sent through interface `if_idx`, to the server it was sent to, if
    /// it does. DNS over HTTPS keeps to it as the redirect does.
    pub fn skip(&self, packet: &Packet, question: &DnsQuestion, if_idx: u32, now: Instant) -> Option<Skip> {
        if packet.info().is_fragment {
            return Some(Skip::Fragment);
        }
        self.scope.skip(question, packet.payload(), packet.dst().ip(), if_idx, now)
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
        // The checksums are fixed by set_dst below. Unlike a reply's, a
        // query's are not checked first: it has not been on the wire yet,
        // and with checksum offload they are a placeholder the NIC fills in.
        // A query whose records do not parse goes as it is.
        let edns = fastdpi_proto::dns::clamp_udp_payload_size(redirected.payload_mut(), EDNS_UDP_SIZE)
            .is_ok_and(|size| size.is_some());
        redirected.set_dst(upstream).ok()?;
        let mut pending = self.pending.lock();
        let key = (packet.src(), id);
        if pending.len() >= MAX_PENDING && !pending.contains_key(&key) {
            self.make_room(&mut pending, now);
        }
        let queries = pending.entry(key).or_default();
        // Asked again (a retransmission): the query waits as sent now.
        queries.retain(|sent| sent.server != packet.dst());
        if queries.len() >= SERVERS_PER_ID {
            queries.remove(0);
        }
        queries.push(Sent { server: packet.dst(), upstream, question, at: now, edns });
        Some(redirected)
    }

    /// Inbound reply from the upstream → rewritten packet, or None if no
    /// matching query is known (the packet is then passed unchanged).
    ///
    /// A reply matches a query when it comes from the upstream the query
    /// went to, to the client's address and port, is a response with the
    /// query's id and echoes its question, or is an error (FORMERR, NOTIMP,
    /// REFUSED, ...) with no question at all, which RFC 1035 allows. Only
    /// then is the query taken off the table: a packet that fails any of
    /// these, spoofed or stray, is passed on and the query still waits for
    /// its answer. Of the client's queries with the id (one per server it
    /// asked), the reply answers the one sent longest ago that it matches.
    ///
    /// Only such an answer, whatever its rcode and even when too late to be
    /// given back, shows the upstream is there (see the module docs).
    /// Anyone can send a packet from the upstream's address: one that
    /// answers no query must not keep a dead upstream in use.
    ///
    /// A reply whose checksums are bad (damaged on its way) answers
    /// nothing: rewriting its source would compute a valid checksum over
    /// the damaged bytes. Passed on as it came, it is dropped by the client.
    pub fn restore_reply(&self, packet: &Packet, now: Instant) -> Option<Packet> {
        if !self.is_upstream_reply(packet) || !packet.verify_checksums() {
            return None;
        }
        let (id, is_response, rcode) = fastdpi_proto::dns::parse_header(packet.payload())?;
        let (answers, sent) = {
            let mut pending = self.pending.lock();
            let key = (packet.dst(), id);
            let queries = pending.get_mut(&key)?;
            // The header parsed: it is all there.
            let no_question = packet.payload()[4..6] == [0, 0];
            let question = question_of(packet.payload());
            let answered = |sent: &Sent| {
                is_response
                    && packet.src() == sent.upstream
                    && (sent.question.is_none() || (rcode != 0 && no_question) || question == sent.question)
            };
            let late = |sent: &Sent| now.saturating_duration_since(sent.at) > self.ttl;
            let answers = queries.iter().any(answered);
            let sent = queries.iter().position(|sent| answered(sent) && !late(sent)).map(|i| queries.remove(i));
            // A late reply takes the late queries off the table whatever it
            // says.
            queries.retain(|sent| !late(sent));
            if queries.is_empty() {
                pending.remove(&key);
            }
            (answers, sent)
        };
        if answers {
            self.alive(family(&packet.src()), now);
        }
        let sent = sent?;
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

    /// Forgets queries older than the TTL. When queries to an upstream keep
    /// going unanswered, its redirect pauses (see the module docs).
    pub fn expire(&self, now: Instant) {
        self.scope.expire(now);
        let answered = [0, 1].map(|family| self.health[family].lock().answered);
        let mut lost = [0u32; 2];
        self.pending.lock().retain(|_, queries| {
            queries.retain(|sent| {
                let keep = now.saturating_duration_since(sent.at) <= self.ttl;
                if !keep {
                    // Lost only when the upstream has said nothing since it
                    // left.
                    let family = family(&sent.server);
                    lost[family] += u32::from(answered[family].is_none_or(|at| at < sent.at));
                }
                keep
            });
            !queries.is_empty()
        });
        for (family, lost) in lost.into_iter().enumerate() {
            self.lose(family, lost, now);
        }
    }

    /// Drops the oldest eighth of a full table (after the expired entries),
    /// so a flood costs the oldest queries, not every query in flight. A
    /// client's queries with one id go together, by the latest of them.
    fn make_room(&self, pending: &mut Pending, now: Instant) {
        pending.retain(|_, queries| {
            queries.retain(|sent| now.saturating_duration_since(sent.at) <= self.ttl);
            !queries.is_empty()
        });
        if pending.len() < MAX_PENDING {
            return;
        }
        crate::table::drop_oldest_eighth(pending, |queries| queries.iter().map(|sent| sent.at).max());
    }

    /// Queries waiting for a reply (diagnostics).
    pub fn pending(&self) -> usize {
        self.pending.lock().values().map(Vec::len).sum()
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
        assert!(dns.v4_active(t + ttl), "IPv4 goes on");
        assert!(dns.v6_active(t + ttl + PAUSE), "tried again later");
        // Lost IPv4 queries do not count for IPv6.
        let dns = redirector();
        dns.set_v6_route(true);
        for port in 0..5 {
            dns.redirect_query(&query(&format!("10.0.0.2:{}", 6000 + port), "192.168.1.1:53", 9), now).unwrap();
        }
        dns.expire(now + ttl);
        assert!(dns.v6_active(now + ttl));
    }

    /// Windows asks a link-local router resolver (`fe80::1`, learnt by
    /// RDNSS) from its link-local address, and a unique-local one from its
    /// unique-local address (RFC 6724, rule 2). Sent on to the global
    /// upstream from there, the query could never arrive: it is left to the
    /// server the system asked, and does not count against the upstream.
    #[test]
    fn queries_from_a_source_that_cannot_reach_the_upstream_are_left_alone() {
        let dns = redirector();
        dns.set_v6_route(true);
        let now = Instant::now();
        let ttl = Duration::from_secs(11);
        let ask = |packet: &Packet, at: Instant| {
            let question = fastdpi_proto::dns::parse_query(packet.payload()).unwrap();
            dns.query(packet, &question, 2, at)
        };
        let unreachable = [
            ("[fe80::2]:5000", "[fe80::1]:53"),
            ("[fe80::2]:5001", "[2001:4860:4860::8888]:53"),
            ("[fd00::2]:5000", "[fd00::1]:53"),
            ("[fd12:3456::2]:5000", "[fe80::1]:53"),
            // IPv4 link-local: no router forwards it (RFC 3927).
            ("169.254.7.2:5000", "192.168.1.1:53"),
        ];
        for round in 0..2 {
            let at = now + round * ttl;
            for (i, (client, server)) in unreachable.iter().enumerate() {
                let query = edns_query(client, server, i as u16, "discord.com", None);
                assert!(dns.redirect_query(&query, at).is_none(), "{client} -> {server}");
                assert!(matches!(ask(&query, at), Query::Untouched), "{client} -> {server}");
            }
            assert_eq!(dns.pending(), 0);
            dns.expire(at + ttl);
        }
        assert!(dns.v4_active(now + 3 * ttl) && dns.v6_active(now + 3 * ttl), "nothing was lost");
        assert_eq!(dns.pauses(), 0);
        // A global IPv6 source, and any IPv4 one NAT gives a public source.
        for (client, server, upstream) in [
            ("[2001:db8::2]:5000", "[fe80::1]:53", "[2a02:6b8::feed:ff]:1253"),
            ("[2a02:6b8:c00::2]:5000", "[fd00::1]:53", "[2a02:6b8::feed:ff]:1253"),
            ("192.168.1.20:5000", "192.168.1.1:53", "77.88.8.8:1253"),
            ("10.0.0.2:5000", "8.8.8.8:53", "77.88.8.8:1253"),
            ("100.64.1.2:5000", "8.8.8.8:53", "77.88.8.8:1253"),
        ] {
            let redirected = dns.redirect_query(&query(client, server, 1), now).unwrap();
            assert_eq!(redirected.dst(), upstream.parse().unwrap(), "{client}");
        }
        // An upstream of narrower reach than the client's is reachable:
        // a resolver on the LAN.
        let lan = DnsRedirector::new(
            "192.168.1.53:5353".parse().unwrap(),
            Some("[fd00::53]:5353".parse().unwrap()),
            Duration::from_secs(10),
        );
        lan.set_v6_route(true);
        for client in ["192.168.1.20:5000", "[fd00::2]:5000", "[2001:db8::2]:5000"] {
            let server = if client.starts_with('[') { "[fd00::1]:53" } else { "192.168.1.1:53" };
            assert!(lan.redirect_query(&query(client, server, 1), now).is_some(), "{client}");
        }
        for client in ["169.254.7.2:5000", "[fe80::2]:5000"] {
            let server = if client.starts_with('[') { "[fd00::1]:53" } else { "192.168.1.1:53" };
            assert!(lan.redirect_query(&query(client, server, 1), now).is_none(), "{client}");
        }
    }

    /// What the engine processes at once when a worker is behind: what the
    /// redirect would take, judged from the headers.
    #[test]
    fn what_the_redirect_takes() {
        let dns = redirector();
        let now = Instant::now();
        let handles = |packet: &Packet, outbound: bool| dns.handles(packet.info(), outbound, now);
        let v4 = query("10.0.0.2:5000", "192.168.1.1:53", 1);
        let v6 = query("[2001:db8::2]:5000", "[fe80::1]:53", 1);
        assert!(handles(&v4, true));
        assert!(!handles(&v6, true), "no IPv6 route");
        dns.set_v6_route(true);
        assert!(handles(&v6, true));
        assert!(!handles(&query("[fe80::2]:5000", "[fe80::1]:53", 1), true), "cannot reach the upstream");
        assert!(!handles(&query("10.0.0.2:5000", "192.168.1.1:5353", 1), true), "not port 53");
        assert!(!handles(&v4, false), "a query coming in");
        let tcp =
            fastdpi_packet::TcpPacketBuilder::new("10.0.0.2:5000".parse().unwrap(), "1.1.1.1:53".parse().unwrap())
                .payload(vec![0; 20])
                .build();
        assert!(!handles(&tcp, true));
        assert!(handles(&reply("77.88.8.8:1253", "10.0.0.2:5000", 1), false));
        assert!(handles(&reply("[2a02:6b8::feed:ff]:1253", "[2001:db8::2]:5000", 1), false));
        assert!(!handles(&reply("77.88.8.8:53", "10.0.0.2:5000", 1), false));
        assert!(!handles(&reply("192.168.1.1:53", "10.0.0.2:5000", 1), false));
        // A paused upstream takes no query, but its answers still count.
        dns.probes_due(now);
        dns.probed("77.88.8.8:1253".parse().unwrap(), false, now);
        assert!(!handles(&v4, true));
        assert!(handles(&reply("77.88.8.8:1253", "10.0.0.2:5000", 1), false));
    }

    #[test]
    fn reach_of_sources() {
        let reaches = |source: &str, upstream: &str| reaches(source.parse().unwrap(), upstream.parse().unwrap());
        assert!(reaches("2001:db8::2", "2a02:6b8::feed:ff"));
        assert!(!reaches("fe80::2", "2a02:6b8::feed:ff"));
        assert!(!reaches("fd00::2", "2a02:6b8::feed:ff"));
        assert!(reaches("fd00::2", "fd00::53"));
        assert!(!reaches("fe80::2", "fd00::53"));
        assert!(reaches("fe80::2", "fe80::53"));
        assert!(!reaches("::", "2a02:6b8::feed:ff"));
        assert!(!reaches("::1", "2a02:6b8::feed:ff"));
        assert!(reaches("192.168.1.20", "77.88.8.8"));
        assert!(reaches("172.16.0.2", "77.88.8.8"));
        assert!(!reaches("169.254.7.2", "77.88.8.8"));
        assert!(!reaches("127.0.0.1", "77.88.8.8"));
        assert!(!reaches("0.0.0.0", "77.88.8.8"));
        // A loopback upstream (a local proxy) takes queries from anywhere
        // on this machine.
        assert!(reaches("192.168.1.20", "127.0.0.1"));
        assert!(reaches("127.0.0.1", "127.0.0.1"));
    }

    /// A network that lets UDP/53 out only to its own resolver (a hotel or
    /// captive-portal Wi-Fi, a company firewall): every redirected query is
    /// lost. After three in a row, queries pass to the server the system
    /// asked, until the upstream answers again.
    #[test]
    fn lost_ipv4_queries_pause_ipv4_redirection() {
        let dns = redirector();
        dns.set_v6_route(true);
        let now = Instant::now();
        let ttl = Duration::from_secs(11);
        assert!(dns.v4_active(now));
        for port in 0..2 {
            dns.redirect_query(&query(&format!("10.0.0.2:{}", 6000 + port), "192.168.1.1:53", 9), now).unwrap();
        }
        dns.expire(now + ttl);
        assert!(dns.v4_active(now + ttl), "two lost: not yet");
        dns.redirect_query(&query("10.0.0.2:6002", "192.168.1.1:53", 9), now + ttl).unwrap();
        let t = now + 2 * ttl;
        dns.expire(t);
        assert!(!dns.v4_active(t));
        assert_eq!(dns.paused_upstreams(t), ["77.88.8.8:1253".parse::<SocketAddr>().unwrap()]);
        assert_eq!(dns.pauses(), 1);
        // Queries pass untouched, to the server the system asked.
        let ask = |packet: &Packet, at: Instant| {
            let question = fastdpi_proto::dns::parse_query(packet.payload()).unwrap();
            dns.query(packet, &question, 2, at)
        };
        let public = edns_query("10.0.0.2:5000", "192.168.1.1:53", 1, "discord.com", None);
        assert!(matches!(ask(&public, t), Query::Untouched));
        assert!(dns.redirect_query(&public, t).is_none());
        assert_eq!(dns.pending(), 0);
        // IPv6 goes on.
        assert!(dns.v6_active(t));
        assert!(dns.redirect_query(&query("[2001:db8::2]:5000", "[fe80::1]:53", 1), t).is_some());
        // Queries already lost while paused do not pause it again.
        dns.expire(t + ttl);
        assert_eq!(dns.pauses(), 1);
        // Without a probe, the upstream is tried again after the pause.
        assert!(dns.v4_active(t + PAUSE));
        assert!(matches!(ask(&public, t + PAUSE), Query::Redirected(p) if p.dst() == dns.upstream));
        assert!(dns.paused_upstreams(t + PAUSE).is_empty());
    }

    /// Answers of any kind show the upstream is there: a burst of queries
    /// for names that do not exist (NXDOMAIN), a few of them lost, or one
    /// slow answer never pause the redirect.
    #[test]
    fn answers_of_any_kind_keep_the_upstream_in_use() {
        let dns = redirector();
        let now = Instant::now();
        let ttl = Duration::from_secs(11);
        let client = |i: u16| format!("10.0.0.2:{}", 6000 + i);
        let nxdomain = |i: u16| {
            let mut answer = fastdpi_proto::dns::build_query(i, "a.example", 1);
            answer[2] |= 0x80;
            answer[3] |= 3;
            UdpPacketBuilder::new("77.88.8.8:1253".parse().unwrap(), client(i).parse().unwrap()).payload(answer).build()
        };
        for i in 0..20 {
            dns.redirect_query(&query(&client(i), "192.168.1.1:53", i), now).unwrap();
        }
        // All but three answered, as "no such name".
        for i in 3..20 {
            assert!(dns.restore_reply(&nxdomain(i), now + Duration::from_millis(40)).is_some());
        }
        dns.expire(now + ttl);
        assert_eq!(dns.pending(), 0);
        assert!(dns.v4_active(now + ttl), "answered after the lost ones left");

        // One slow answer: its query is lost, then the answer comes.
        let t = now + 2 * ttl;
        dns.redirect_query(&query(&client(1), "192.168.1.1:53", 1), t).unwrap();
        dns.redirect_query(&query(&client(2), "192.168.1.1:53", 2), t + ttl).unwrap();
        dns.expire(t + ttl);
        // Too late to be given back, but the upstream is there.
        let late = t + 2 * ttl + Duration::from_secs(1);
        assert!(dns.restore_reply(&nxdomain(2), late).is_none());
        // Two more lost: the slow answer started the count again.
        let t = late + Duration::from_secs(1);
        for i in 3..5 {
            dns.redirect_query(&query(&client(i), "192.168.1.1:53", i), t).unwrap();
        }
        dns.expire(t + ttl);
        assert!(dns.v4_active(t + ttl));
        assert_eq!(dns.pauses(), 0);
        // A third one in a row does.
        dns.redirect_query(&query(&client(5), "192.168.1.1:53", 5), t + ttl).unwrap();
        dns.expire(t + 2 * ttl);
        assert!(!dns.v4_active(t + 2 * ttl));
    }

    /// While paused, an answer from the upstream to a query still in flight
    /// or a test query it answers resumes the redirect;
    /// one it does not answer keeps it paused.
    #[test]
    fn an_answer_or_a_probe_resumes_a_paused_upstream() {
        let dns = redirector();
        let upstream: SocketAddr = "77.88.8.8:1253".parse().unwrap();
        let upstream_v6: SocketAddr = "[2a02:6b8::feed:ff]:1253".parse().unwrap();
        let now = Instant::now();
        let ttl = Duration::from_secs(11);
        // Three queries sent a second after `at`, lost: returns when the
        // redirect is paused.
        let lose_three = |at: Instant| {
            let at = at + Duration::from_secs(1);
            for i in 0..3 {
                dns.redirect_query(&query(&format!("10.0.0.2:{}", 6000 + i), "192.168.1.1:53", i), at).unwrap();
            }
            dns.expire(at + ttl);
            assert!(!dns.v4_active(at + ttl));
            at + ttl
        };
        // Each upstream in use is probed once (IPv6 only with a route)...
        assert_eq!(dns.probes_due(now), [upstream]);
        assert!(dns.probes_due(now).is_empty());
        dns.set_v6_route(true);
        assert_eq!(dns.probes_due(now), [upstream_v6]);
        dns.probed(upstream, true, now);
        dns.probed(upstream_v6, true, now);
        assert!(dns.v4_active(now) && dns.v6_active(now));
        // ... then again every minute while paused only.
        assert!(dns.probes_due(now + 2 * PROBE_EVERY).is_empty());
        let t = lose_three(now);
        assert!(dns.probes_due(t).is_empty(), "probed less than a minute ago");
        let t = t + PROBE_EVERY;
        assert_eq!(dns.probes_due(t), [upstream]);
        assert!(dns.probes_due(t).is_empty());
        // No answer: the pause lasts.
        dns.probed(upstream, false, t);
        assert!(!dns.v4_active(t + PAUSE - Duration::from_secs(1)), "paused for ten minutes from the probe");
        assert_eq!(dns.pauses(), 1);
        // An answer: queries are redirected again.
        let t = t + PROBE_EVERY;
        assert_eq!(dns.probes_due(t), [upstream]);
        dns.probed(upstream, true, t);
        assert!(dns.v4_active(t));
        assert!(dns.redirect_query(&query("10.0.0.2:7000", "192.168.1.1:53", 1), t).is_some());

        // An answer to a query in flight resumes it as well.
        dns.redirect_query(&query("10.0.0.2:9000", "192.168.1.1:53", 77), t + Duration::from_secs(5)).unwrap();
        let t = lose_three(t);
        assert_eq!(dns.pending(), 1, "still in flight");
        assert!(dns.restore_reply(&reply("77.88.8.8:1253", "10.0.0.2:9000", 77), t).is_some());
        assert!(dns.v4_active(t));
        assert_eq!(dns.pauses(), 2);
        // Not one no query waits for (see
        // `replies_no_query_waits_for_do_not_keep_the_upstream`), nor a packet
        // from another server, nor a query.
        let t = lose_three(t);
        assert!(dns.restore_reply(&reply("77.88.8.8:1253", "10.0.0.2:9000", 77), t).is_none());
        assert!(dns.restore_reply(&reply("9.9.9.9:53", "10.0.0.2:9000", 77), t).is_none());
        let not_an_answer = UdpPacketBuilder::new(upstream, "10.0.0.2:9000".parse().unwrap())
            .payload(fastdpi_proto::dns::build_query(77, "a.example", 1))
            .build();
        assert!(dns.restore_reply(&not_an_answer, t).is_none());
        assert!(!dns.v4_active(t));
        // Probes for an address that is not an upstream are ignored.
        dns.probed("1.1.1.1:53".parse().unwrap(), true, t);
        assert!(!dns.v4_active(t));
    }

    /// Only an answer to a query in flight (or the test query's own, see
    /// [`DnsRedirector::probed`]) shows the upstream is there. Anyone can
    /// send packets from its address: replies that answer no query, or
    /// not the question asked, must not keep a dead upstream in use, nor
    /// resume a paused one.
    #[test]
    fn replies_no_query_waits_for_do_not_keep_the_upstream() {
        let dns = redirector();
        dns.set_v6_route(true);
        let now = Instant::now();
        let ttl = Duration::from_secs(11);
        let upstream = "77.88.8.8:1253";
        let from_upstream = |client: &str, id: u16, name: &str, rcode: u8| {
            let mut answer = fastdpi_proto::dns::build_query(id, name, 1);
            answer[2] |= 0x80;
            answer[3] |= rcode;
            UdpPacketBuilder::new(upstream.parse().unwrap(), client.parse().unwrap()).payload(answer).build()
        };
        let strays = |client: &str, id: u16| {
            [
                // No query with that id, nor from that client.
                from_upstream(client, id.wrapping_add(1), "a.example", 0),
                from_upstream("10.0.0.9:5000", id, "a.example", 0),
                // Another question, "no error" or not.
                from_upstream(client, id, "b.example", 0),
                from_upstream(client, id, "b.example", 3),
            ]
        };
        // Three queries lost, with stray replies from the upstream's
        // address between: the redirect pauses all the same.
        for i in 0..3 {
            let client = format!("10.0.0.2:{}", 6000 + i);
            dns.redirect_query(&query(&client, "192.168.1.1:53", i), now).unwrap();
            for stray in strays(&client, i) {
                assert!(dns.restore_reply(&stray, now + Duration::from_secs(1)).is_none());
            }
        }
        assert_eq!(dns.pending(), 3, "a stray reply took a query");
        dns.expire(now + ttl);
        assert!(!dns.v4_active(now + ttl), "stray replies kept a dead upstream in use");
        assert_eq!(dns.pauses(), 1);
        // Nor do they resume it once paused.
        let t = now + ttl;
        for stray in strays("10.0.0.2:6000", 0) {
            assert!(dns.restore_reply(&stray, t).is_none());
        }
        assert!(!dns.v4_active(t), "a stray reply resumed a paused upstream");
        // Nor a stray reply to IPv6 the IPv6 one.
        let v6 = "[2001:db8::2]:5000";
        for i in 0..3 {
            dns.redirect_query(&query(&format!("[2001:db8::2]:{}", 7000 + i), "[fe80::1]:53", i), now).unwrap();
        }
        let mut stray = fastdpi_proto::dns::build_query(9, "a.example", 1);
        stray[2] |= 0x80;
        let stray =
            UdpPacketBuilder::new("[2a02:6b8::feed:ff]:1253".parse().unwrap(), v6.parse().unwrap()).payload(stray);
        assert!(dns.restore_reply(&stray.build(), now + Duration::from_secs(1)).is_none());
        dns.expire(now + ttl);
        assert!(!dns.v6_active(now + ttl));
    }

    /// The first test query goes unanswered: the redirect pauses at once,
    /// before any lookup waits on it. Unless the upstream answered
    /// something after the test query left: then the probe was lost.
    #[test]
    fn an_unanswered_first_probe_pauses_the_redirect() {
        let dns = redirector();
        let upstream: SocketAddr = "77.88.8.8:1253".parse().unwrap();
        let now = Instant::now();
        assert_eq!(dns.probes_due(now), [upstream]);
        dns.probed(upstream, false, now + Duration::from_secs(2));
        assert!(!dns.v4_active(now + Duration::from_secs(2)));
        assert_eq!(dns.paused_upstreams(now + Duration::from_secs(2)), [upstream]);
        assert_eq!(dns.pauses(), 1);

        let dns = redirector();
        assert_eq!(dns.probes_due(now), [upstream]);
        dns.redirect_query(&query("10.0.0.2:5000", "192.168.1.1:53", 1), now).unwrap();
        let answered = now + Duration::from_millis(30);
        assert!(dns.restore_reply(&reply("77.88.8.8:1253", "10.0.0.2:5000", 1), answered).is_some());
        dns.probed(upstream, false, now + Duration::from_secs(2));
        assert!(dns.v4_active(now + Duration::from_secs(2)));
        assert_eq!(dns.pauses(), 0);
    }

    /// A stand-in upstream on the loopback: answers every second query it
    /// gets (the first copy of each is "lost") with `rcode`, after a reply
    /// with another id; or never. Returns how many copies it got.
    fn fake_upstream(rcode: Option<u8>) -> (SocketAddr, std::thread::JoinHandle<usize>) {
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        socket.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let addr = socket.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let mut buf = [0u8; 512];
            let mut got = 0;
            while let Ok((n, from)) = socket.recv_from(&mut buf) {
                got += 1;
                if got % 2 == 1 {
                    continue;
                }
                let Some(rcode) = rcode else { break };
                let mut answer = buf[..n].to_vec();
                answer[2] |= 0x80;
                answer[3] = (answer[3] & 0xF0) | rcode;
                let mut stray = answer.clone();
                stray[1] ^= 0xFF;
                socket.send_to(&stray, from).unwrap();
                socket.send_to(&answer, from).unwrap();
                break;
            }
            got
        });
        (addr, server)
    }

    #[test]
    fn a_probe_is_a_real_query() {
        // "No such name" is an answer; the query is sent again halfway.
        let (addr, server) = fake_upstream(Some(3));
        assert_eq!(probe(addr, Duration::from_secs(1)).unwrap(), 3);
        assert_eq!(server.join().unwrap(), 2);
        // Silence: an error once the time is up.
        let (addr, server) = fake_upstream(None);
        let start = Instant::now();
        assert!(probe(addr, Duration::from_millis(300)).is_err());
        assert!(start.elapsed() >= Duration::from_millis(300));
        assert_eq!(server.join().unwrap(), 2, "sent twice");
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

    /// Rewriting the source recomputes the checksum: a reply damaged on its
    /// way would reach the client as a valid packet. It is passed on as it
    /// came (from the upstream, with its bad checksum), and its query still
    /// waits for the real answer.
    #[test]
    fn a_reply_with_a_bad_checksum_is_not_restored() {
        let dns = redirector();
        dns.set_v6_route(true);
        let now = Instant::now();
        for (client, server, upstream) in [
            ("10.0.0.2:5000", "192.168.1.1:53", "77.88.8.8:1253"),
            ("[2001:db8::2]:5000", "[2001:4860:4860::8888]:53", "[2a02:6b8::feed:ff]:1253"),
        ] {
            dns.redirect_query(&query(client, server, 7), now).unwrap();
            let good = reply(upstream, client, 7);
            let mut bytes = good.as_bytes().to_vec();
            let last = bytes.len() - 1;
            bytes[last] ^= 0x01; // a bit flipped in transit
            let damaged = Packet::from_slice(&bytes).unwrap();
            assert!(!damaged.verify_checksums());
            assert!(dns.restore_reply(&damaged, now).is_none(), "{client}");
            let mut bad_sum = good.clone();
            bad_sum.corrupt_transport_checksum();
            assert!(dns.restore_reply(&bad_sum, now).is_none(), "{client}");
            assert_eq!(dns.pending(), 1, "the query still waits");
            let back = dns.restore_reply(&good, now).unwrap();
            assert_eq!(back.src(), server.parse().unwrap());
            assert!(back.verify_checksums());
            assert_eq!(dns.pending(), 0);
        }
        // A damaged IPv4 header too.
        dns.redirect_query(&query("10.0.0.2:5001", "192.168.1.1:53", 8), now).unwrap();
        let mut bytes = reply("77.88.8.8:1253", "10.0.0.2:5001", 8).into_bytes();
        bytes[10] ^= 0x10;
        assert!(dns.restore_reply(&Packet::from_slice(&bytes).unwrap(), now).is_none());
        assert_eq!(dns.pending(), 1);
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
        assert_eq!(dns.pending(), MAX_PENDING - MAX_PENDING / 8 + 1);
        let restored =
            |i: usize| dns.restore_reply(&reply("77.88.8.8:1253", &client(i), i as u16), at(MAX_PENDING)).is_some();
        assert!(!restored(0), "the oldest went");
        assert!(restored(MAX_PENDING - 1), "the newest stayed");
        assert!(dns.restore_reply(&reply("77.88.8.8:1253", "10.9.9.9:1", 1), at(MAX_PENDING)).is_some());
    }

    /// One socket may ask two servers with the same id (a resolver asking
    /// several at once): each query keeps its own way back, and the
    /// answers are given back as from the servers asked, the first to the
    /// query sent longest ago. A retransmission to the same server is one
    /// query, sent anew.
    #[test]
    fn one_id_to_two_servers_keeps_both_ways_back() {
        let dns = redirector();
        let now = Instant::now();
        let client = "10.0.0.2:5000";
        dns.redirect_query(&query(client, "192.168.1.1:53", 7), now).unwrap();
        dns.redirect_query(&query(client, "8.8.8.8:53", 7), now).unwrap();
        dns.redirect_query(&query(client, "192.168.1.1:53", 7), now).unwrap();
        assert_eq!(dns.pending(), 2);
        let answer = || dns.restore_reply(&reply("77.88.8.8:1253", client, 7), now).map(|p| p.src());
        assert_eq!(answer(), Some("8.8.8.8:53".parse().unwrap()));
        assert_eq!(answer(), Some("192.168.1.1:53".parse().unwrap()));
        assert_eq!(answer(), None, "never twice");
        assert_eq!(dns.pending(), 0);
    }

    /// Queries sent within one tick tie on their time: a full table still
    /// loses exactly an eighth of them, not every one sent at the cut-off.
    #[test]
    fn a_full_table_of_queries_sent_at_once_loses_an_eighth() {
        let dns = redirector();
        let now = Instant::now();
        let client = |i: usize| format!("10.0.{}.{}:{}", i / 65536 % 256, i / 256 % 256, 1024 + i % 256);
        for i in 0..MAX_PENDING {
            dns.redirect_query(&query(&client(i), "192.168.1.1:53", i as u16), now).unwrap();
        }
        dns.redirect_query(&query("10.9.9.9:1", "192.168.1.1:53", 1), now).unwrap();
        assert_eq!(dns.pending(), MAX_PENDING - MAX_PENDING / 8 + 1);
        let restored = (0..MAX_PENDING)
            .filter(|&i| dns.restore_reply(&reply("77.88.8.8:1253", &client(i), i as u16), now).is_some())
            .count();
        assert_eq!(restored, MAX_PENDING - MAX_PENDING / 8, "the others keep their way back");
        assert!(dns.restore_reply(&reply("77.88.8.8:1253", "10.9.9.9:1", 1), now).is_some());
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

    /// An error answer may come without the question (RFC 1035 lets a
    /// FORMERR, NOTIMP or REFUSED answer leave it out): it is given back, or
    /// the client, which drops an answer from the upstream's address, waits
    /// for its timeout. Only an error: an answer that says "no error" must
    /// echo the question, and one with another question is not the answer.
    #[test]
    fn an_error_answer_without_the_question_is_given_back() {
        let dns = redirector();
        dns.set_v6_route(true);
        let now = Instant::now();
        // A header alone: QR, RD, RA and `rcode`, no records.
        let bare = |from: &str, client: &str, id: u16, rcode: u8| {
            let mut answer = vec![0u8; 12];
            answer[..2].copy_from_slice(&id.to_be_bytes());
            answer[2] = 0x81;
            answer[3] = 0x80 | rcode;
            UdpPacketBuilder::new(from.parse().unwrap(), client.parse().unwrap()).payload(answer).build()
        };
        let cases = [
            ("10.0.0.2:5000", "192.168.1.1:53", "77.88.8.8:1253", 1),
            ("10.0.0.2:5001", "8.8.8.8:53", "77.88.8.8:1253", 4),
            ("[2001:db8::2]:5000", "[fe80::1]:53", "[2a02:6b8::feed:ff]:1253", 5),
        ];
        for (i, (client, server, upstream, rcode)) in cases.into_iter().enumerate() {
            let id = 0x40 + i as u16;
            dns.redirect_query(&query(client, server, id), now).unwrap();
            // Not the answer: "no error" without the question, another id,
            // another client, another port of the upstream, another server.
            let other_port = upstream.replace(":1253", ":53");
            let other_client = if client.starts_with('[') { "[2001:db8::3]:5000" } else { "10.0.0.9:5000" };
            for stray in [
                bare(upstream, client, id, 0),
                bare(upstream, client, id + 1, rcode),
                bare(upstream, other_client, id, rcode),
                bare(&other_port, client, id, rcode),
                bare(if client.starts_with('[') { "[2001:4860::1]:1253" } else { "9.9.9.9:1253" }, client, id, rcode),
            ] {
                assert!(dns.restore_reply(&stray, now).is_none(), "{stray:?}");
                assert_eq!(dns.pending(), 1);
            }
            let error = bare(upstream, client, id, rcode);
            let back = dns.restore_reply(&error, now).unwrap();
            assert_eq!((back.src(), back.dst()), (server.parse().unwrap(), client.parse().unwrap()));
            assert_eq!(back.payload(), error.payload());
            assert!(back.verify_checksums());
            assert_eq!(dns.pending(), 0);
        }
        // An error answer with another question is not the answer either.
        dns.redirect_query(&query("10.0.0.2:5002", "192.168.1.1:53", 9), now).unwrap();
        let mut refused = fastdpi_proto::dns::build_query(9, "b.example", 1);
        refused[2] |= 0x80;
        refused[3] |= 5;
        let refused =
            UdpPacketBuilder::new("77.88.8.8:1253".parse().unwrap(), "10.0.0.2:5002".parse().unwrap()).payload(refused);
        assert!(dns.restore_reply(&refused.build(), now).is_none());
        assert_eq!(dns.pending(), 1);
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

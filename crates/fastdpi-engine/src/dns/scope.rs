//! Which queries the redirect leaves to the server the system asked.
//!
//! The public upstream can only answer names of the public DNS. Queries
//! that only a LAN, company or VPN resolver can answer stay with the
//! original server, whatever `only-targets` says:
//!
//! * anything but a standard query of class IN, and signed queries (an
//!   UPDATE registering this machine's name with Active Directory, a TSIG
//!   or SIG(0) signed message: both are meant for that one server);
//! * single-label names (`nas`, `wpad`) and names under the suffixes in
//!   [`LOCAL_SUFFIXES`], none of which is delegated in the public DNS;
//! * reverse lookups (`in-addr.arpa`, `ip6.arpa`) of the ranges in
//!   [`LOCAL_RANGES`], which every resolver is meant to answer itself;
//! * names under `dns.exclude-suffixes`, queries to `dns.exclude-servers`,
//!   and with `dns.exclude-tunnels` queries routed into a tunnel adapter;
//! * queries to a resolver at a private address ([`private_resolver`])
//!   that is not the gateway of the interface the query leaves through
//!   ([`Gateways::contains`]; `dns.private-resolvers = "gateway"`, the
//!   default).
//!
//! A home router at 192.168.1.1 or fe80::1 is the gateway: it forwards
//! queries to the ISP's resolver, which is the one that hijacks answers, so
//! queries to it are redirected. That holds for fe80::1 also when the router
//! gives no IPv6 default route (the ISP gives no IPv6) but announces itself
//! as a router on a network whose default route it is. Another private
//! resolver, such as a company's DNS server on the office LAN or a Pi-hole,
//! answers names of its own (`intranet.company.com`) or filters on purpose,
//! and keeps its queries.

use fastdpi_config::{DnsConfig, IpRange, PrivateResolvers};
use fastdpi_proto::dns::{CLASS_IN, DnsQuestion, OPCODE_QUERY};
pub use fastdpi_sys::netif::Gateways;
use parking_lot::Mutex;
use std::collections::HashMap;
use std::fmt;
use std::net::IpAddr;
use std::time::{Duration, Instant};

/// Suffixes whose names no public resolver can answer.
///
/// * `localhost`, `test`, `invalid`, `example`: RFC 6761 (the `example`
///   TLD only; `example.com`, `.net` and `.org` are real names).
/// * `local`: Multicast DNS (RFC 6762), and the domain of many Active
///   Directory networks (`corp.local`).
/// * `home.arpa` (RFC 8375), `service.arpa` (RFC 9665): home networks,
///   answered by the home router.
/// * `internal`: reserved for private use by ICANN (Board resolution
///   2024.07.29.06), never to be delegated.
/// * `lan`, `home`, `corp`, `intranet`, `private`: the private top-level
///   names RFC 6762 Appendix G lists as in use (with `internal`); ICANN will
///   not delegate `home` and `corp` (Board resolution 2018.02.04.12).
/// * `localdomain`: the default domain of many routers and Linux systems.
/// * `onion` (RFC 7686), `alt` (RFC 9476): names outside the DNS.
/// * `ipv4only.arpa` (RFC 8880), `resolver.arpa` (RFC 9462): NAT64 prefix
///   discovery and resolver discovery, which must ask the network's own
///   resolver about itself.
pub const LOCAL_SUFFIXES: &[&str] = &[
    "localhost",
    "local",
    "home.arpa",
    "service.arpa",
    "internal",
    "lan",
    "home",
    "corp",
    "intranet",
    "private",
    "localdomain",
    "test",
    "invalid",
    "example",
    "onion",
    "alt",
    "ipv4only.arpa",
    "resolver.arpa",
];

/// Address ranges whose reverse zones every resolver answers itself: the
/// IANA Locally-Served DNS Zones registry (RFC 6303, RFC 7793 for CGNAT),
/// the whole unique-local block rather than only its `fd00::/8` half, and
/// the NAT64 discovery addresses of RFC 8880.
pub const LOCAL_RANGES: &[&str] = &[
    "0.0.0.0/8",          // "this" network
    "10.0.0.0/8",         // RFC 1918
    "100.64.0.0/10",      // RFC 6598 shared address space (CGNAT)
    "127.0.0.0/8",        // loopback
    "169.254.0.0/16",     // link-local
    "172.16.0.0/12",      // RFC 1918
    "192.0.0.170/31",     // RFC 8880 ipv4only.arpa
    "192.0.2.0/24",       // TEST-NET-1
    "192.168.0.0/16",     // RFC 1918
    "198.51.100.0/24",    // TEST-NET-2
    "203.0.113.0/24",     // TEST-NET-3
    "255.255.255.255/32", // broadcast
    "::/128",             // unspecified
    "::1/128",            // loopback
    "fc00::/7",           // unique local
    "fe80::/10",          // link-local
    "2001:db8::/32",      // documentation
];

/// How long what was looked up about an interface (a tunnel or not, its
/// gateways) is kept.
const INTERFACE_TTL: Duration = Duration::from_secs(60);

/// Why a query was left to the server the system asked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Skip {
    /// An IP fragment: only the first one could be redirected.
    Fragment,
    /// Not a standard query of class IN, or a signed one.
    NotAQuery,
    /// A query to a server in `exclude-servers`.
    Server,
    /// A single-label name or one under [`LOCAL_SUFFIXES`].
    LocalName,
    /// A reverse lookup in [`LOCAL_RANGES`].
    LocalReverse,
    /// A name under `exclude-suffixes`.
    Suffix,
    /// Sent through a tunnel adapter (`exclude-tunnels`).
    Tunnel,
    /// To a private resolver that `private-resolvers` leaves alone.
    PrivateServer,
}

impl fmt::Display for Skip {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Skip::Fragment => "fragmented query",
            Skip::NotAQuery => "not a standard query",
            Skip::Server => "server in dns.exclude-servers",
            Skip::LocalName => "local name",
            Skip::LocalReverse => "reverse lookup of a local address",
            Skip::Suffix => "name in dns.exclude-suffixes",
            Skip::Tunnel => "sent through a tunnel adapter",
            Skip::PrivateServer => "private resolver, not redirected by dns.private-resolvers",
        })
    }
}

/// Looks an interface index up: Some(true) for a tunnel.
pub type TunnelProbe = fn(u32) -> Option<bool>;
/// Looks an interface index up: its default routes and link-local routers.
pub type GatewayProbe = fn(u32) -> Option<Gateways>;

/// A resolver at an address of the local network: RFC 1918, IPv4
/// link-local, unique-local (`fc00::/7`) or IPv6 link-local. Loopback is
/// not diverted at all; CGNAT addresses (`100.64.0.0/10`) are the ISP's.
pub fn private_resolver(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(v4) => v4.is_private() || v4.is_link_local(),
        IpAddr::V6(v6) => v6.is_unique_local() || v6.is_unicast_link_local(),
    }
}

/// The redirect's scope: the built-in rules and the `[dns]` exclusions.
pub struct Scope {
    local: Vec<IpRange>,
    suffixes: Vec<String>,
    servers: Vec<IpRange>,
    tunnels: Option<Interfaces<bool>>,
    private: PrivateResolvers,
    /// With `private` [`PrivateResolvers::Gateway`].
    gateways: Option<Interfaces<Gateways>>,
}

/// What a probe said about each interface, for [`INTERFACE_TTL`].
struct Interfaces<T> {
    probe: fn(u32) -> Option<T>,
    /// Interface index → (what the probe said, when).
    seen: Mutex<HashMap<u32, (Option<T>, Instant)>>,
}

impl Default for Scope {
    /// The built-in rules only: every private resolver is redirected.
    fn default() -> Self {
        let local = LOCAL_RANGES.iter().map(|r| r.parse().expect("built-in range")).collect();
        Scope {
            local,
            suffixes: Vec::new(),
            servers: Vec::new(),
            tunnels: None,
            private: PrivateResolvers::All,
            gateways: None,
        }
    }
}

impl Scope {
    /// The built-in rules and the profile's exclusions; tunnels are told
    /// apart with [`fastdpi_sys::netif::is_tunnel`], gateways looked up
    /// with [`fastdpi_sys::netif::gateways`].
    pub fn from_config(dns: &DnsConfig) -> Self {
        let scope = Scope { suffixes: dns.suffixes(), servers: dns.servers(), ..Scope::default() };
        let scope = if dns.exclude_tunnels { scope.with_tunnel_probe(fastdpi_sys::netif::is_tunnel) } else { scope };
        match dns.private_resolvers {
            PrivateResolvers::Gateway => scope.with_gateway_probe(fastdpi_sys::netif::gateways),
            other => scope.with_private_resolvers(other),
        }
    }

    /// Leaves queries alone that leave through an interface `probe` calls
    /// a tunnel.
    pub fn with_tunnel_probe(mut self, probe: TunnelProbe) -> Self {
        self.tunnels = Some(Interfaces::new(probe));
        self
    }

    /// Redirects queries to a private resolver only when it is a gateway
    /// of the interface the query leaves through, as `probe` finds them
    /// ([`PrivateResolvers::Gateway`], [`Gateways::contains`]).
    pub fn with_gateway_probe(mut self, probe: GatewayProbe) -> Self {
        self.private = PrivateResolvers::Gateway;
        self.gateways = Some(Interfaces::new(probe));
        self
    }

    /// Redirects queries to every private resolver, or to none; for
    /// [`PrivateResolvers::Gateway`] see [`Self::with_gateway_probe`], without
    /// which it redirects them all.
    pub fn with_private_resolvers(mut self, private: PrivateResolvers) -> Self {
        self.private = private;
        self.gateways = None;
        self
    }

    /// Why a query for `question` (whose whole message is `message`), sent
    /// to `server` through interface `if_idx`, stays with that server.
    pub fn skip(
        &self,
        question: &DnsQuestion,
        message: &[u8],
        server: IpAddr,
        if_idx: u32,
        now: Instant,
    ) -> Option<Skip> {
        let signed = || fastdpi_proto::dns::extensions(message).is_ok_and(|e| e.signed);
        if question.opcode() != OPCODE_QUERY || question.qclass != CLASS_IN || signed() {
            return Some(Skip::NotAQuery);
        }
        if self.servers.iter().any(|range| range.contains(server)) {
            return Some(Skip::Server);
        }
        let name = question.qname.as_str();
        if !name.contains('.') || LOCAL_SUFFIXES.iter().any(|suffix| under(name, suffix)) {
            return Some(Skip::LocalName);
        }
        if reverse_block(name).is_some_and(|block| self.local.iter().any(|range| inside(block, *range))) {
            return Some(Skip::LocalReverse);
        }
        if self.suffixes.iter().any(|suffix| under(name, suffix)) {
            return Some(Skip::Suffix);
        }
        // An interface that cannot be looked up is not a tunnel, so the
        // redirect keeps working.
        if self.tunnels.as_ref().is_some_and(|t| t.get(if_idx, now) == Some(true)) {
            return Some(Skip::Tunnel);
        }
        if self.private_left_alone(server.to_canonical(), if_idx, now) {
            return Some(Skip::PrivateServer);
        }
        None
    }

    /// Whether `private-resolvers` leaves a query to `server` through
    /// interface `if_idx` alone. The gateways of an interface that cannot be
    /// looked up are unknown: its queries are redirected, as they were
    /// before the lookup existed.
    fn private_left_alone(&self, server: IpAddr, if_idx: u32, now: Instant) -> bool {
        if !private_resolver(server) {
            return false;
        }
        match (self.private, &self.gateways) {
            (PrivateResolvers::Never, _) => true,
            (PrivateResolvers::Gateway, Some(gateways)) => {
                gateways.get(if_idx, now).is_some_and(|gateways| !gateways.contains(server))
            }
            _ => false,
        }
    }

    /// Forgets interface lookups older than their TTL.
    pub fn expire(&self, now: Instant) {
        if let Some(tunnels) = &self.tunnels {
            tunnels.expire(now);
        }
        if let Some(gateways) = &self.gateways {
            gateways.expire(now);
        }
    }
}

impl<T: Clone> Interfaces<T> {
    fn new(probe: fn(u32) -> Option<T>) -> Self {
        Interfaces { probe, seen: Mutex::new(HashMap::new()) }
    }

    /// What the probe says about `if_idx`, looked up again once it is
    /// [`INTERFACE_TTL`] old.
    fn get(&self, if_idx: u32, now: Instant) -> Option<T> {
        if let Some((known, at)) = self.seen.lock().get(&if_idx)
            && now.saturating_duration_since(*at) < INTERFACE_TTL
        {
            return known.clone();
        }
        // Looked up outside the lock.
        let found = (self.probe)(if_idx);
        self.seen.lock().insert(if_idx, (found.clone(), now));
        found
    }

    fn expire(&self, now: Instant) {
        self.seen.lock().retain(|_, (_, at)| now.saturating_duration_since(*at) < INTERFACE_TTL);
    }
}

/// `name` is `suffix` or a name under it.
fn under(name: &str, suffix: &str) -> bool {
    name.strip_suffix(suffix).is_some_and(|rest| rest.is_empty() || rest.ends_with('.'))
}

/// `name` without `.zone`, or "" when it is the zone, if it is under it.
fn below<'a>(name: &'a str, zone: &str) -> Option<&'a str> {
    if name == zone {
        return Some("");
    }
    name.strip_suffix(zone)?.strip_suffix('.')
}

/// The addresses a reverse name stands for: `20.1.168.192.in-addr.arpa` is
/// 192.168.1.20, `168.192.in-addr.arpa` 192.168.0.0/16, and the
/// `ip6.arpa` names likewise by nibble. Labels in front of the address
/// (`b._dns-sd._udp.0.1.168.192.in-addr.arpa`) are names inside the zone
/// of that block. None for other names.
fn reverse_block(name: &str) -> Option<IpRange> {
    if let Some(labels) = below(name, "in-addr.arpa") {
        let octets = address_labels(labels, 4, |label| {
            let canonical = label == "0" || !label.starts_with('0');
            if canonical && (1..=3).contains(&label.len()) { label.parse::<u8>().ok() } else { None }
        });
        let (first, host_bits) = block(&octets, 8);
        let span = u32::MAX.checked_shr(32 - host_bits).unwrap_or(0);
        return Some(IpRange::V4 { first: first as u32, last: first as u32 | span });
    }
    if let Some(labels) = below(name, "ip6.arpa") {
        let nibbles = address_labels(labels, 32, |label| {
            let mut chars = label.chars();
            let digit = chars.next()?.to_digit(16)?;
            chars.next().is_none().then_some(digit as u8)
        });
        let (first, host_bits) = block(&nibbles, 4);
        let span = u128::MAX.checked_shr(128 - host_bits).unwrap_or(0);
        return Some(IpRange::V6 { first, last: first | span });
    }
    None
}

/// The address parts of a reverse name, most significant first: the
/// labels from the right while `part` accepts them, at most `max`.
fn address_labels(labels: &str, max: usize, part: impl Fn(&str) -> Option<u8>) -> Vec<u8> {
    labels.rsplit('.').map_while(part).take(max).collect()
}

/// The first address of the block `parts` (of `bits` each) start, aligned
/// to the left of a 32- or 128-bit address, and the host bits after them.
fn block(parts: &[u8], bits: u32) -> (u128, u32) {
    let width = if bits == 8 { 32 } else { 128 };
    let used = parts.len() as u32 * bits;
    let value = parts.iter().fold(0u128, |acc, &p| acc << bits | u128::from(p));
    let first = if used == 0 { 0 } else { value << (width - used) };
    (first, width - used)
}

/// Every address of `inner` is in `outer`.
fn inside(inner: IpRange, outer: IpRange) -> bool {
    match (inner, outer) {
        (IpRange::V4 { first: a, last: b }, IpRange::V4 { first: c, last: d }) => c <= a && b <= d,
        (IpRange::V6 { first: a, last: b }, IpRange::V6 { first: c, last: d }) => c <= a && b <= d,
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fastdpi_proto::dns::{TYPE_A, build_query, parse_query};
    use std::net::Ipv6Addr;
    use std::sync::atomic::{AtomicUsize, Ordering};

    const ROUTER: &str = "192.168.1.1";

    fn ask_on(scope: &Scope, message: &[u8], server: &str, if_idx: u32, now: Instant) -> Option<Skip> {
        let question = parse_query(message).unwrap();
        scope.skip(&question, message, server.parse().unwrap(), if_idx, now)
    }

    fn ask(scope: &Scope, name: &str) -> Option<Skip> {
        ask_on(scope, &build_query(1, name, TYPE_A), ROUTER, 2, Instant::now())
    }

    fn reverse_v4(ip: &str) -> String {
        let octets = ip.parse::<std::net::Ipv4Addr>().unwrap().octets();
        format!("{}.{}.{}.{}.in-addr.arpa", octets[3], octets[2], octets[1], octets[0])
    }

    fn reverse_v6(ip: &str) -> String {
        let bits = u128::from(ip.parse::<Ipv6Addr>().unwrap());
        let nibbles: Vec<String> = (0..32).map(|i| format!("{:x}", (bits >> (i * 4)) & 0xF)).collect();
        format!("{}.ip6.arpa", nibbles.join("."))
    }

    fn config(edit: impl FnOnce(&mut DnsConfig)) -> DnsConfig {
        let mut dns = DnsConfig::default();
        edit(&mut dns);
        dns
    }

    #[test]
    fn every_local_suffix_and_the_names_under_it() {
        let scope = Scope::default();
        for suffix in LOCAL_SUFFIXES {
            for name in [suffix.to_string(), format!("host.{suffix}"), format!("a.b.{suffix}")] {
                assert_eq!(ask(&scope, &name), Some(Skip::LocalName), "{name}");
            }
            // A public name that only looks like it.
            for name in [format!("{suffix}.com"), format!("my{suffix}.net"), format!("{suffix}x.org")] {
                assert_eq!(ask(&scope, &name), None, "{name}");
            }
        }
        for name in ["printer.LAN", "dc01.corp.local", "router.home.arpa", "_ldap._tcp.dc._msdcs.ad.internal"] {
            assert_eq!(ask(&scope, name), Some(Skip::LocalName), "{name}");
        }
        // The example TLD only: example.com and friends are real names.
        for name in ["example.com", "www.example.org", "example.net", "discord.com", "internal.microsoft.com"] {
            assert_eq!(ask(&scope, name), None, "{name}");
        }
    }

    #[test]
    fn single_labels_and_the_root() {
        let scope = Scope::default();
        for name in ["nas", "wpad", "isatap", "com", "Desktop-7H2K", ""] {
            assert_eq!(ask(&scope, name), Some(Skip::LocalName), "{name:?}");
        }
    }

    #[test]
    fn reverse_lookups_of_local_ranges() {
        let scope = Scope::default();
        let local = [
            "0.1.2.3",
            "10.0.0.1",
            "10.255.255.255",
            "100.64.0.1",
            "100.127.255.254",
            "127.0.0.1",
            "169.254.10.20",
            "172.16.0.1",
            "172.31.255.255",
            "192.0.0.170",
            "192.0.0.171",
            "192.0.2.1",
            "192.168.1.20",
            "198.51.100.7",
            "203.0.113.9",
            "255.255.255.255",
        ];
        for ip in local {
            assert_eq!(ask(&scope, &reverse_v4(ip)), Some(Skip::LocalReverse), "{ip}");
        }
        let public =
            ["8.8.8.8", "100.63.255.255", "100.128.0.1", "172.15.0.1", "172.32.0.1", "192.0.0.169", "77.88.8.8"];
        for ip in public {
            assert_eq!(ask(&scope, &reverse_v4(ip)), None, "{ip}");
        }
        // Zones: the whole block must be local.
        for zone in ["10", "168.192", "16.172", "31.172", "64.100", "127.100", "254.169", "0.1.168.192"] {
            assert_eq!(ask(&scope, &format!("{zone}.in-addr.arpa")), Some(Skip::LocalReverse), "{zone}");
        }
        for zone in ["172", "100", "192", "in-addr.arpa", "ip6.arpa", "f.ip6.arpa", "e.f.ip6.arpa"] {
            let name = if zone.ends_with("arpa") { zone.to_string() } else { format!("{zone}.in-addr.arpa") };
            assert_eq!(ask(&scope, &name), None, "{name}");
        }
        // Names inside a local zone: DNS-SD browsing, AD's SRV-style names.
        assert_eq!(ask(&scope, "lb._dns-sd._udp.0.1.168.192.in-addr.arpa"), Some(Skip::LocalReverse));
        assert_eq!(ask(&scope, "_ldap._tcp.10.in-addr.arpa"), Some(Skip::LocalReverse));
        // Not an address: leading zeros, out of range, garbage.
        for name in ["010.in-addr.arpa", "1.1.1.256.in-addr.arpa", "x.in-addr.arpa", "10.in-addr.arpa.com"] {
            assert_eq!(ask(&scope, name), None, "{name}");
        }

        let local = ["::1", "::", "fc00::1", "fd7a:115c:a1e0::53", "fe80::1", "febf::1", "2001:db8::53"];
        for ip in local {
            assert_eq!(ask(&scope, &reverse_v6(ip)), Some(Skip::LocalReverse), "{ip}");
        }
        for ip in ["2001:4860:4860::8888", "2a02:6b8::feed:ff", "fec0::1", "fbff::1", "64:ff9b::808:808"] {
            assert_eq!(ask(&scope, &reverse_v6(ip)), None, "{ip}");
        }
        for zone in ["c.f", "d.f", "8.e.f", "b.e.f", "8.b.d.0.1.0.0.2"] {
            assert_eq!(ask(&scope, &format!("{zone}.ip6.arpa")), Some(Skip::LocalReverse), "{zone}");
        }
        assert_eq!(ask(&scope, "8.E.F.ip6.arpa"), Some(Skip::LocalReverse), "parse_query lowercases");
        assert_eq!(ask(&scope, "88.e.f.ip6.arpa"), None, "a nibble is one digit");
    }

    /// Interface 2 is a home network behind the router at [`ROUTER`],
    /// which announces itself at `fe80::1` too but gives no IPv6 default
    /// route; 5 one whose IPv6 default route goes through `fe80::1`; 3 an
    /// office network whose gateway is 10.0.0.1; 6 one without a default
    /// route where `fe80::1` still announces itself; 4 one without a default
    /// route or router; 0 cannot be looked up.
    fn gateways(if_idx: u32) -> Option<Gateways> {
        let ips = |list: &[&str]| list.iter().map(|ip| ip.parse().unwrap()).collect();
        let of = |default_routes: &[&str], routers: &[&str]| {
            Some(Gateways { default_routes: ips(default_routes), link_local_routers: ips(routers) })
        };
        match if_idx {
            0 => None,
            2 => of(&[ROUTER], &["fe80::1"]),
            3 => of(&["10.0.0.1"], &[]),
            5 => of(&[ROUTER, "fe80::1"], &["fe80::1"]),
            6 => of(&[], &["fe80::1"]),
            _ => of(&[], &[]),
        }
    }

    /// The scope of `dns`, interfaces told apart by [`gateways`].
    fn scope_of(dns: &DnsConfig) -> Scope {
        let scope = Scope::from_config(&DnsConfig { private_resolvers: PrivateResolvers::All, ..dns.clone() });
        match dns.private_resolvers {
            PrivateResolvers::Gateway => scope.with_gateway_probe(gateways),
            other => scope.with_private_resolvers(other),
        }
    }

    #[test]
    fn private_resolvers_but_the_gateway_are_left_alone() {
        let query = build_query(1, "discord.com", TYPE_A);
        let scope = scope_of(&config(|d| d.exclude_tunnels = false));
        let now = Instant::now();
        let on = |server: &str, if_idx: u32| ask_on(&scope, &query, server, if_idx, now);
        // The home router forwards to the ISP's (hijacking) resolver, at
        // its link-local address too, IPv6 default route or not.
        let home = [(ROUTER, 2), ("fe80::1", 2), ("::ffff:192.168.1.1", 2), ("10.0.0.1", 3), ("fe80::1", 5)];
        for (server, if_idx) in home {
            assert_eq!(on(server, if_idx), None, "{server} on {if_idx}");
        }
        // A company DNS server, a Pi-hole (at a link-local address of its
        // own, too), a router that is not this network's gateway, one on a
        // network without a default route: they answer names of their own.
        let lan = [
            ("10.0.0.5", 3),
            ("192.168.1.2", 2),
            ("172.16.0.53", 2),
            ("169.254.1.1", 2),
            ("fd00::53", 2),
            ("fe80::2", 2),
            ("fe80::2", 5),
            ("fe80::1", 3),
            ("fe80::1", 4),
            ("fe80::1", 6),
            (ROUTER, 3),
            ("10.0.0.1", 2),
            (ROUTER, 4),
        ];
        for (server, if_idx) in lan {
            assert_eq!(on(server, if_idx), Some(Skip::PrivateServer), "{server} on {if_idx}");
        }
        // Public resolvers, CGNAT and other non-private addresses: redirected.
        for server in ["8.8.8.8", "77.88.8.8", "100.64.0.1", "195.175.39.39", "2001:4860:4860::8888", "fec0::1"] {
            assert_eq!(on(server, 4), None, "{server}");
        }
        // An interface that cannot be looked up keeps the redirect working.
        assert_eq!(on("10.0.0.5", 0), None);
        // exclude-servers and the names come first.
        let excluded = scope_of(&config(|d| {
            d.exclude_servers = vec!["10.0.0.0/24".into()];
            d.exclude_tunnels = false;
        }));
        assert_eq!(ask_on(&excluded, &query, "10.0.0.5", 3, now), Some(Skip::Server));
        assert_eq!(ask_on(&scope, &build_query(1, "nas.lan", TYPE_A), "10.0.0.5", 3, now), Some(Skip::LocalName));

        // "all": every private resolver is redirected, as the built-in
        // rules alone do; "none": none is.
        let with = |private| {
            scope_of(&config(|d| {
                d.private_resolvers = private;
                d.exclude_tunnels = false;
            }))
        };
        let (all, none) = (with(PrivateResolvers::All), with(PrivateResolvers::Never));
        for scope in [&all, &Scope::default()] {
            for (server, if_idx) in lan.into_iter().chain(home) {
                assert_eq!(ask_on(scope, &query, server, if_idx, now), None, "{server} on {if_idx}");
            }
        }
        for (server, if_idx) in lan.into_iter().chain(home) {
            assert_eq!(ask_on(&none, &query, server, if_idx, now), Some(Skip::PrivateServer), "{server}");
        }
        assert_eq!(ask_on(&none, &query, "8.8.8.8", 2, now), None);
    }

    static GATEWAY_PROBES: AtomicUsize = AtomicUsize::new(0);

    fn counted_gateways(if_idx: u32) -> Option<Gateways> {
        GATEWAY_PROBES.fetch_add(1, Ordering::Relaxed);
        gateways(if_idx)
    }

    #[test]
    fn gateways_are_looked_up_once_a_minute_and_only_for_private_servers() {
        let query = build_query(1, "discord.com", TYPE_A);
        let scope = Scope::default().with_gateway_probe(counted_gateways);
        let now = Instant::now();
        assert_eq!(ask_on(&scope, &query, "8.8.8.8", 3, now), None);
        assert_eq!(ask_on(&scope, &build_query(1, "nas.lan", TYPE_A), "10.0.0.5", 3, now), Some(Skip::LocalName));
        assert_eq!(GATEWAY_PROBES.load(Ordering::Relaxed), 0);
        assert_eq!(ask_on(&scope, &query, "10.0.0.5", 3, now), Some(Skip::PrivateServer));
        assert_eq!(ask_on(&scope, &query, "10.0.0.1", 3, now + Duration::from_secs(59)), None);
        assert_eq!(GATEWAY_PROBES.load(Ordering::Relaxed), 1);
        assert_eq!(ask_on(&scope, &query, "10.0.0.1", 3, now + INTERFACE_TTL), None);
        assert_eq!(GATEWAY_PROBES.load(Ordering::Relaxed), 2);
        scope.expire(now + 2 * INTERFACE_TTL);
        assert!(scope.gateways.as_ref().unwrap().seen.lock().is_empty());
    }

    #[test]
    fn private_resolver_ranges() {
        for ip in ["10.0.0.1", "172.16.0.1", "172.31.255.255", "192.168.0.1", "169.254.0.1", "fc00::1", "fd12::1"] {
            assert!(private_resolver(ip.parse().unwrap()), "{ip}");
        }
        for ip in ["fe80::1", "febf::1", "::ffff:10.0.0.1"] {
            assert!(private_resolver(ip.parse().unwrap()), "{ip}");
        }
        for ip in ["8.8.8.8", "100.64.0.1", "127.0.0.1", "172.32.0.1", "fec0::1", "2001:db8::1", "::1", "0.0.0.0"] {
            assert!(!private_resolver(ip.parse().unwrap()), "{ip}");
        }
    }

    #[test]
    fn excluded_servers() {
        let query = build_query(1, "discord.com", TYPE_A);
        let scope = scope_of(&config(|d| {
            d.exclude_servers = vec!["10.8.0.0/16".into(), "fd7a:115c:a1e0::/48".into(), "100.100.100.100".into()];
            d.exclude_tunnels = false;
            d.private_resolvers = PrivateResolvers::All;
        }));
        let skipped = |server: &str| ask_on(&scope, &query, server, 2, Instant::now());
        for server in ["10.8.0.1", "10.8.255.255", "fd7a:115c:a1e0::53", "fd7a:115c:a1e0:ab12::1", "100.100.100.100"] {
            assert_eq!(skipped(server), Some(Skip::Server), "{server}");
        }
        assert_eq!(skipped("::ffff:10.8.0.1"), Some(Skip::Server), "IPv4-mapped");
        for server in ["10.9.0.1", "10.7.255.255", "fd7a:115c:a1e1::1", "100.100.100.101", ROUTER, "fe80::1"] {
            assert_eq!(skipped(server), None, "{server}");
        }
    }

    #[test]
    fn excluded_suffixes() {
        let dns = config(|d| {
            d.exclude_suffixes = vec![".Corp.Example.com.".into(), "vpn".into()];
            d.exclude_tunnels = false;
        });
        let scope = scope_of(&dns);
        for name in ["corp.example.com", "dc1.corp.example.com", "a.b.corp.example.com", "intranet.vpn"] {
            assert_eq!(ask(&scope, name), Some(Skip::Suffix), "{name}");
        }
        for name in ["example.com", "xcorp.example.com", "corp.example.com.tr", "vpn.example", "myvpn.com"] {
            assert_ne!(ask(&scope, name), Some(Skip::Suffix), "{name}");
        }
    }

    #[test]
    fn only_standard_unsigned_queries_of_class_in() {
        let scope = Scope::default();
        let query = build_query(1, "discord.com", TYPE_A);
        assert_eq!(ask_on(&scope, &query, ROUTER, 2, Instant::now()), None);
        let mut update = query.clone();
        update[2] = 0x28; // OPCODE 5: dynamic update of this machine's name
        assert_eq!(ask_on(&scope, &update, ROUTER, 2, Instant::now()), Some(Skip::NotAQuery));
        let mut chaos = query.clone();
        let class_at = chaos.len() - 1;
        chaos[class_at] = 3; // CH: version.bind and friends ask that server
        assert_eq!(ask_on(&scope, &chaos, ROUTER, 2, Instant::now()), Some(Skip::NotAQuery));
        let mut signed = query.clone();
        signed[11] = 1;
        signed.extend_from_slice(&[3, b'k', b'e', b'y', 0, 0, 250, 0, 255, 0, 0, 0, 0, 0, 0]);
        assert_eq!(ask_on(&scope, &signed, ROUTER, 2, Instant::now()), Some(Skip::NotAQuery));
    }

    static PROBES: AtomicUsize = AtomicUsize::new(0);

    fn probe(if_idx: u32) -> Option<bool> {
        PROBES.fetch_add(1, Ordering::Relaxed);
        match if_idx {
            0 => None,
            7 => Some(true),
            _ => Some(false),
        }
    }

    #[test]
    fn tunnel_adapters_are_looked_up_once_a_minute() {
        let query = build_query(1, "discord.com", TYPE_A);
        let off = scope_of(&config(|d| {
            d.exclude_tunnels = false;
            d.private_resolvers = PrivateResolvers::All;
        }));
        assert_eq!(ask_on(&off, &query, ROUTER, 7, Instant::now()), None, "exclude-tunnels = false");

        let scope = Scope::default().with_tunnel_probe(probe);
        let now = Instant::now();
        assert_eq!(ask_on(&scope, &query, ROUTER, 7, now), Some(Skip::Tunnel));
        assert_eq!(ask_on(&scope, &query, ROUTER, 2, now), None);
        assert_eq!(ask_on(&scope, &query, ROUTER, 0, now), None, "unknown interface: not a tunnel");
        assert_eq!(PROBES.load(Ordering::Relaxed), 3);
        // Cached for a minute, then looked up again.
        assert_eq!(ask_on(&scope, &query, ROUTER, 7, now + Duration::from_secs(59)), Some(Skip::Tunnel));
        assert_eq!(PROBES.load(Ordering::Relaxed), 3);
        assert_eq!(ask_on(&scope, &query, ROUTER, 7, now + INTERFACE_TTL), Some(Skip::Tunnel));
        assert_eq!(PROBES.load(Ordering::Relaxed), 4);
        scope.expire(now + 2 * INTERFACE_TTL);
        assert!(scope.tunnels.as_ref().unwrap().seen.lock().is_empty());
        // Names are checked before the interface: no lookup for them.
        ask_on(&scope, &build_query(1, "nas.lan", TYPE_A), ROUTER, 7, now);
        assert_eq!(PROBES.load(Ordering::Relaxed), 4);
    }
}

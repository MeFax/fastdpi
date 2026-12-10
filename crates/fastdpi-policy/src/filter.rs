//! WinDivert filter generation.
//!
//! The kernel diverts only the packets the engine may need to look at, using
//! port and payload byte tests, so UDP bulk traffic and every inbound data
//! packet stay on the kernel fast path.
//!
//! `divert` (NETWORK layer, normal mode) is the OR of the enabled parts:
//!
//! ```text
//! !impostor and !loopback and [<not doh servers> and] (
//!   (outbound and tcp and <tls ports on tcp.DstPort> and tcp.PayloadLength > 5
//!      and tcp.Payload[0] == 0x16 and tcp.Payload[1] == 0x03 and tcp.Payload[5] == 0x01)
//!   or (outbound and tcp and <http ports> and tcp.PayloadLength > 4
//!      and (tcp.Payload[0] == 0x47 or tcp.Payload[0] == 0x50 or tcp.Payload[0] == 0x48
//!           or tcp.Payload[0] == 0x44 or tcp.Payload[0] == 0x4F or tcp.Payload[0] == 0x43))
//!   or (outbound and tcp and (<tls ports> or <http ports>) and tcp.PayloadLength > 0)
//!                                                         -- continuation segments
//!   or (inbound and tcp and tcp.Syn and tcp.Ack and (<tls/http ports on tcp.SrcPort>))
//!                                                         -- SYN-ACKs, for auto-TTL
//!   or (outbound and udp and <quic ports> and udp.PayloadLength >= 1200
//!      and udp.Payload[0] >= 0xC0)                -- quic.action or a rule's != pass
//!   or (outbound and udp and udp.DstPort == 53)                -- dns redirect, doh
//!   or (inbound and udp and udp.SrcPort == <up port> and ip.SrcAddr == <up ip>)
//!                                         -- dns replies (first fragment only)
//!   or (inbound and udp and udp.SrcPort == <up6 port> and ipv6.SrcAddr == <up6 ip>)
//!   or (outbound and udp and <voice ports> and udp.PayloadLength == 74
//!      and udp.Payload[0] == 0x00 and udp.Payload[1] == 0x01
//!      and udp.Payload[2] == 0x00 and udp.Payload[3] == 0x46)        -- voice.discord
//!   or (outbound and udp and <voice ports> and udp.PayloadLength >= 20
//!      and udp.Payload[4] == 0x21 and udp.Payload[5] == 0x12
//!      and udp.Payload[6] == 0xA4 and udp.Payload[7] == 0x42)        -- voice.stun
//!   or (inbound and ip and tcp and tcp.Rst and ip.Id <= 0xF
//!      and <tls/http ports on tcp.SrcPort> and <public ip.SrcAddr>)  -- advanced.drop-passive-dpi
//!   or (inbound and tcp and tcp.Ack and <http ports on tcp.SrcPort> and tcp.PayloadLength > 16
//!      and (ipv6 or ip.Id <= 0xF) and <payload "HTTP/1.? 302 ">
//!      and (<public ip.SrcAddr> or <public ipv6.SrcAddr>))
//! )
//! ```
//!
//! **DNS-over-HTTPS.** With `[dns] mode = "doh"` the engine itself talks
//! TLS to the DoH servers, over the TLS port. Those connections must not
//! come back to it: it would desync its own hello (the server's address as
//! the URL's host leaves it without a server name, and the profile may
//! target such connections) and sit in the path of its own answers. So TCP
//! to and from each server's addresses and port is never diverted or
//! sniffed, other programs' connections to them included. The DoH servers
//! are never looked up: their addresses are in the profile. WinDivert
//! cannot negate a parenthesized expression, so `<not doh servers>` is
//! written out, the addresses grouped by family and port (here IPv4
//! addresses `a` and `b` on port `p`):
//!
//! ```text
//! (!tcp or ((!ip or ((tcp.DstPort != p or (ip.DstAddr != a and ip.DstAddr != b))
//!                    and (tcp.SrcPort != p or (ip.SrcAddr != a and ip.SrcAddr != b))))
//!           and ...))
//! ```
//!
//! The profile allows at most 16 such addresses (`MAX_DOH_ADDRS`): with
//! every other part of the filter on, that is well within what WinDivert
//! compiles. With `doh-fallback = "system"` the upstream's replies are
//! not diverted either: nothing is redirected to it.
//!
//! **Continuation segments.** A post-quantum ClientHello (Chrome, Edge,
//! Firefox: 1.8–2 KB) spans two TCP segments and its server_name may be in
//! the second; an HTTP request head can be cut the same way. The engine
//! holds the first segment until the rest arrives, so every outbound segment
//! with payload to a TLS/HTTP port is diverted (as GoodbyeDPI does), not
//! just the ones that start a hello. The engine passes the others straight
//! back after a hash lookup and stops looking at a flow once its first
//! flight is done. The two clauses before it are implied by it; they stay
//! to spell out what starts a first flight.
//!
//! **SYN-ACKs.** `ttl=auto` needs the distance to the server, which the
//! SYN-ACK's TTL gives. Read on the sniff handle, it raced the ClientHello:
//! the client answers the SYN-ACK at once, and the hello was often planned
//! before the sniffer thread had recorded the TTL. Diverted, the SYN-ACK
//! reaches the client only after the engine recorded it (and re-injected
//! it), so the hello cannot be sent before. GoodbyeDPI diverts them for the
//! same reason. It is one packet per connection.
//!
//! **QUIC.** Initials are diverted while `quic.enabled` is on and either
//! the profile-level `quic.action` or that of any `[[rules]]` entry is not
//! `"pass"`. A profile that passes QUIC but blocks it for one rule's hosts
//! thus diverts every QUIC Initial; the engine passes those of other hosts
//! straight back. It is one packet per connection attempt.
//!
//! **Passive DPI** (`advanced.drop-passive-dpi`, GoodbyeDPI `-p`). A
//! passive DPI box cannot drop packets, so it races the server with a forged
//! TCP reset (HTTPS and HTTP) or an HTTP 302 redirect to a block page. Those
//! carry an IPv4 identification of 0..=15, which is what GoodbyeDPI keys on
//! (its releases up to 0.2.2 match resets with exactly this filter; for
//! redirects it diverts IPv6 too and checks the flow label in user mode).
//! The engine drops what matches, re-checking the payload of redirects
//! (`Location: http://` and `Connection: close`). Private, link-local and
//! loopback sources are never matched.
//!
//! `sniff` (NETWORK layer, SNIFF|RECV_ONLY) collects feedback for auto mode;
//! None when TLS and HTTP are both disabled:
//!
//! ```text
//! !loopback and tcp and (
//!   (inbound and (<tls ports on tcp.SrcPort> or <http ports on tcp.SrcPort>) and (
//!     tcp.Rst
//!     or (tcp.PayloadLength > 5 and tcp.Payload[0] == 0x16 and tcp.Payload[5] == 0x02)
//!     or (tcp.PayloadLength > 6 and tcp.Payload[0] == 0x15
//!         and tcp.Payload[3] == 0x00 and tcp.Payload[4] == 0x02)     -- TLS alerts
//!     or (<http ports on tcp.SrcPort> and tcp.PayloadLength > 8 and tcp.Payload[0] == 0x48 and tcp.Payload[1] == 0x54)
//!     or (<tls ports on tcp.SrcPort> and (tcp.Fin or (tcp.PayloadLength > 0
//!         and (tcp.Psh or random8 < 16))))))                       -- auto.success-bytes
//!   or (outbound and <tls ports on tcp.DstPort> and (tcp.Fin or tcp.Rst
//!       or (tcp.PayloadLength > 0 and tcp.Psh))))                  -- auto.success-bytes
//! ```
//!
//! **Progress** (`auto.success-bytes` > 0). A desynced TLS connection counts
//! as a success only once enough of the server's data arrived, so the
//! engine has to see how far the server's stream gets, without copying
//! every inbound packet. Progress is read from sequence numbers, so any
//! segment tells how far the stream reached; the filter takes the segments
//! that end a server write (PSH: the end of every response, and of the
//! burst a freezing DPI lets through only if the write ended there), the
//! FIN that closes the stream, and a 1-in-16 sample of the rest
//! (`random8` hashes the headers and a timestamp, so it differs per packet).
//! A bulk transfer is copied at about one packet in sixteen, plus one per
//! server write. The client's FIN or RST tells that it let the connection
//! go, and the segments that end its writes that it asked for something:
//! a connection whose server finished its last write and owes the client
//! nothing is idle, not stalled (an upload is copied once per write).
//!
//! **TLS alerts.** A plaintext alert record (2 bytes of alert) ends a
//! handshake the server gave up on. After a desync that usually means a
//! fake reached it, and for a TLS 1.2 server, which does not echo the
//! fake's session id, it is the only sign (see `ALERT_FAILURE` in
//! `signals`). Encrypted alerts are longer and do not match. Servers send
//! them rarely, so they are copied with `success-bytes` off too.
//!
//! `socket` (SOCKET layer, SNIFF|RECV_ONLY), only when
//! [`crate::CompiledProfile::needs_process_info`]:
//!
//! ```text
//! !loopback and (event == CONNECT or event == BIND or event == CLOSE) and (tcp or udp)
//! ```
//!
//! Disabled parts are omitted; if nothing is enabled `divert` is `false`.
//! Generated filters must be accepted by `WinDivertHelperCompileFilter`.

use crate::CompiledProfile;
use fastdpi_config::{DnsMode, DohFallback, PortSet, Profile};
use std::net::SocketAddr;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KernelFilters {
    pub divert: String,
    pub sniff: Option<String>,
    pub socket: Option<String>,
}

/// First bytes of the HTTP methods fastdpi recognises: G(ET), P(OST/UT/ATCH),
/// H(EAD), D(ELETE), O(PTIONS), C(ONNECT).
const HTTP_METHOD_BYTES: [u8; 6] = [0x47, 0x50, 0x48, 0x44, 0x4F, 0x43];

/// Highest IPv4 identification passive DPI boxes stamp on what they inject
/// (GoodbyeDPI: `ip.Id >= 0x0 and ip.Id <= 0xF`).
pub const PASSIVE_DPI_MAX_IP_ID: u16 = 0xF;

/// "HTTP/1." and, after the minor version digit, " 302 ": the status line of
/// the redirects passive DPI injects. Offset → byte.
const HTTP_302_BYTES: [(usize, u8); 12] = [
    (0, b'H'),
    (1, b'T'),
    (2, b'T'),
    (3, b'P'),
    (4, b'/'),
    (5, b'1'),
    (6, b'.'),
    (8, b' '),
    (9, b'3'),
    (10, b'0'),
    (11, b'2'),
    (12, b' '),
];

/// IPv4 sources outside loopback, RFC 1918 and link-local space
/// (GoodbyeDPI's `DIVERT_NO_LOCALNETSv4_SRC`).
const PUBLIC_V4_SRC: &str = "((ip.SrcAddr < 127.0.0.1 or ip.SrcAddr > 127.255.255.255) \
     and (ip.SrcAddr < 10.0.0.0 or ip.SrcAddr > 10.255.255.255) \
     and (ip.SrcAddr < 192.168.0.0 or ip.SrcAddr > 192.168.255.255) \
     and (ip.SrcAddr < 172.16.0.0 or ip.SrcAddr > 172.31.255.255) \
     and (ip.SrcAddr < 169.254.0.0 or ip.SrcAddr > 169.254.255.255))";

/// IPv6 sources outside loopback, Teredo, unique-local, link-local and
/// multicast space (GoodbyeDPI's `DIVERT_NO_LOCALNETSv6_SRC`).
const PUBLIC_V6_SRC: &str = "((ipv6.SrcAddr > ::1) \
     and (ipv6.SrcAddr < 2001::0 or ipv6.SrcAddr > 2001:1::0) \
     and (ipv6.SrcAddr < fc00::0 or ipv6.SrcAddr > fe00::0) \
     and (ipv6.SrcAddr < fe80::0 or ipv6.SrcAddr > fec0::0) \
     and (ipv6.SrcAddr < ff00::0 or ipv6.SrcAddr > ffff::0))";

/// Builds the filters for a compiled profile.
pub fn build(profile: &CompiledProfile) -> KernelFilters {
    let p = &profile.profile;
    let tls = active(p.tls.enabled, &p.tls.ports);
    let http = active(p.http.enabled, &p.http.ports);

    let mut parts = Vec::new();
    if let Some(ports) = tls {
        parts.push(format!(
            "(outbound and tcp and {} and tcp.PayloadLength > 5 and tcp.Payload[0] == 0x16 \
             and tcp.Payload[1] == 0x03 and tcp.Payload[5] == 0x01)",
            ports.filter_expr("tcp.DstPort")
        ));
    }
    if let Some(ports) = http {
        let methods: Vec<String> = HTTP_METHOD_BYTES.iter().map(|b| format!("tcp.Payload[0] == 0x{b:02X}")).collect();
        parts.push(format!(
            "(outbound and tcp and {} and tcp.PayloadLength > 4 and ({}))",
            ports.filter_expr("tcp.DstPort"),
            methods.join(" or ")
        ));
    }
    if let Some(ports) = either(tls, http, "tcp.DstPort") {
        parts.push(format!("(outbound and tcp and {ports} and tcp.PayloadLength > 0)"));
    }
    if let Some(ports) = either(tls, http, "tcp.SrcPort") {
        parts.push(format!("(inbound and tcp and tcp.Syn and tcp.Ack and {ports})"));
    }
    if let Some(ports) = active(p.intercepts_quic(), &p.quic.ports) {
        // Long header (0x80) with the fixed bit (0x40): every QUIC v1/v2
        // Initial; clients pad those to at least 1200 bytes (RFC 9000 14.1).
        parts.push(format!(
            "(outbound and udp and {} and udp.PayloadLength >= 1200 and udp.Payload[0] >= 0xC0)",
            ports.filter_expr("udp.DstPort")
        ));
    }
    if p.dns.mode != DnsMode::Off {
        parts.push("(outbound and udp and udp.DstPort == 53)".into());
        // doh mode with doh-fallback = "system" redirects nothing.
        let redirects = p.dns.mode == DnsMode::Redirect || p.dns.doh_fallback == DohFallback::Upstream;
        if redirects {
            parts.push(dns_reply(p.dns.upstream));
            parts.extend(p.dns.upstream_v6.map(dns_reply));
        }
    }
    if let Some(ports) = active(p.voice.enabled, &p.voice.ports) {
        let dst = ports.filter_expr("udp.DstPort");
        if p.voice.discord {
            parts.push(format!(
                "(outbound and udp and {dst} and udp.PayloadLength == 74 and udp.Payload[0] == 0x00 \
                 and udp.Payload[1] == 0x01 and udp.Payload[2] == 0x00 and udp.Payload[3] == 0x46)"
            ));
        }
        if p.voice.stun {
            parts.push(format!(
                "(outbound and udp and {dst} and udp.PayloadLength >= 20 and udp.Payload[4] == 0x21 \
                 and udp.Payload[5] == 0x12 and udp.Payload[6] == 0xA4 and udp.Payload[7] == 0x42)"
            ));
        }
    }
    if p.advanced.drop_passive_dpi {
        parts.extend(passive_dpi(tls, http));
    }
    let own = not_doh_servers(p).map(|clause| format!("{clause} and ")).unwrap_or_default();
    let divert = if parts.is_empty() {
        "false".to_string()
    } else {
        format!("!impostor and !loopback and {own}({})", parts.join(" or "))
    };

    let sniff = sniff_filter(tls, http, p.auto.success_bytes > 0).map(|parts| format!("!loopback and {own}{parts}"));
    let socket = profile
        .needs_process_info()
        .then(|| "!loopback and (event == CONNECT or event == BIND or event == CLOSE) and (tcp or udp)".to_string());
    KernelFilters { divert, sniff, socket }
}

/// The ports of a rule that is enabled and has any.
fn active(enabled: bool, ports: &PortSet) -> Option<&PortSet> {
    (enabled && !ports.is_empty()).then_some(ports)
}

/// `field` tested against the ports of either rule, or None when both are off.
fn either(a: Option<&PortSet>, b: Option<&PortSet>, field: &str) -> Option<String> {
    match (a, b) {
        (None, None) => None,
        (Some(x), None) | (None, Some(x)) => Some(x.filter_expr(field)),
        (Some(x), Some(y)) if x == y => Some(x.filter_expr(field)),
        (Some(x), Some(y)) => Some(format!("({} or {})", x.filter_expr(field), y.filter_expr(field))),
    }
}

/// What holds for every packet but TCP to and from the DoH servers of a
/// profile in doh mode (see the module docs), or None.
fn not_doh_servers(p: &Profile) -> Option<String> {
    if p.dns.mode != DnsMode::Doh {
        return None;
    }
    // Addresses by family and port, in the order of the profile, so each
    // port is tested once per direction.
    let mut groups: Vec<(&str, u16, Vec<std::net::IpAddr>)> = Vec::new();
    for server in p.dns.doh_servers() {
        for ip in server.addrs {
            let family = if ip.is_ipv4() { "ip" } else { "ipv6" };
            match groups.iter_mut().find(|(f, port, _)| *f == family && *port == server.port) {
                Some((_, _, addrs)) if addrs.contains(&ip) => {}
                Some((_, _, addrs)) => addrs.push(ip),
                None => groups.push((family, server.port, vec![ip])),
            }
        }
    }
    let not_to = |family: &str, end: &str, port: u16, addrs: &[std::net::IpAddr]| {
        let addrs: Vec<String> = addrs.iter().map(|ip| format!("{family}.{end}Addr != {ip}")).collect();
        format!("(tcp.{end}Port != {port} or ({}))", addrs.join(" and "))
    };
    let groups: Vec<String> = groups
        .iter()
        .map(|(family, port, addrs)| {
            format!(
                "(!{family} or ({} and {}))",
                not_to(family, "Dst", *port, addrs),
                not_to(family, "Src", *port, addrs)
            )
        })
        .collect();
    (!groups.is_empty()).then(|| format!("(!tcp or ({}))", groups.join(" and ")))
}

/// Replies from the DNS upstream come back to the diverted query's socket
/// and must have their source rewritten to port 53.
///
/// Of a fragmented reply only the first fragment carries the UDP header,
/// so only it matches; the engine answers it with an empty truncated
/// reply (the client asks again over TCP) and the other fragments go on
/// unchanged, to be dropped when the client's reassembly times out.
/// Redirected queries ask for at most 1232 bytes, so the upstream does not
/// fragment its replies in the first place. TCP/53 is not diverted at all.
fn dns_reply(upstream: SocketAddr) -> String {
    let field = if upstream.is_ipv4() { "ip.SrcAddr" } else { "ipv6.SrcAddr" };
    format!("(inbound and udp and udp.SrcPort == {} and {field} == {})", upstream.port(), upstream.ip())
}

/// Inbound resets and HTTP redirects forged by passive DPI (see the module
/// docs). Resets: IPv4 only, from a TLS or HTTP port. Redirects: from an
/// HTTP port, IPv4 with a low ID or any IPv6 (the engine checks the flow
/// label), with a "HTTP/1.x 302 " status line.
fn passive_dpi(tls: Option<&PortSet>, http: Option<&PortSet>) -> Vec<String> {
    let mut parts = Vec::new();
    if let Some(ports) = either(tls, http, "tcp.SrcPort") {
        parts.push(format!(
            "(inbound and ip and tcp and tcp.Rst and ip.Id <= 0x{PASSIVE_DPI_MAX_IP_ID:X} and {ports} \
             and {PUBLIC_V4_SRC})"
        ));
    }
    if let Some(ports) = http {
        let status: Vec<String> =
            HTTP_302_BYTES.iter().map(|(at, b)| format!("tcp.Payload[{at}] == 0x{b:02X}")).collect();
        parts.push(format!(
            "(inbound and tcp and tcp.Ack and {} and tcp.PayloadLength > 16 \
             and (ipv6 or ip.Id <= 0x{PASSIVE_DPI_MAX_IP_ID:X}) and {} and ({PUBLIC_V4_SRC} or {PUBLIC_V6_SRC}))",
            ports.filter_expr("tcp.SrcPort"),
            status.join(" and ")
        ));
    }
    parts
}

fn sniff_filter(tls: Option<&PortSet>, http: Option<&PortSet>, progress: bool) -> Option<String> {
    let src = |ports: &PortSet| ports.filter_expr("tcp.SrcPort");
    let ports = either(tls, http, "tcp.SrcPort")?;
    let mut signals = vec!["tcp.Rst".to_string()];
    if tls.is_some() {
        signals.push("(tcp.PayloadLength > 5 and tcp.Payload[0] == 0x16 and tcp.Payload[5] == 0x02)".into());
        signals.push(
            "(tcp.PayloadLength > 6 and tcp.Payload[0] == 0x15 and tcp.Payload[3] == 0x00 and tcp.Payload[4] == 0x02)"
                .into(),
        );
    }
    if let Some(h) = http {
        signals.push(format!(
            "({} and tcp.PayloadLength > 8 and tcp.Payload[0] == 0x48 and tcp.Payload[1] == 0x54)",
            src(h)
        ));
    }
    let mut parts = Vec::new();
    match tls.filter(|_| progress) {
        Some(t) => {
            signals.push(format!(
                "({} and (tcp.Fin or (tcp.PayloadLength > 0 and (tcp.Psh or random8 < {PROGRESS_SAMPLE}))))",
                src(t)
            ));
            parts.push(format!("(inbound and {ports} and ({}))", signals.join(" or ")));
            parts.push(format!(
                "(outbound and {} and (tcp.Fin or tcp.Rst or (tcp.PayloadLength > 0 and tcp.Psh)))",
                t.filter_expr("tcp.DstPort")
            ));
        }
        None => parts.push(format!("(inbound and {ports} and ({}))", signals.join(" or "))),
    }
    Some(format!("tcp and ({})", parts.join(" or ")))
}

/// `random8` below this: the share of a server's segments (out of 256)
/// sampled for progress besides those with PSH or FIN.
const PROGRESS_SAMPLE: u8 = 16;

#[cfg(test)]
mod tests {
    use super::*;
    use fastdpi_config::{Paths, Profile, QuicAction};

    fn filters(edit: impl FnOnce(&mut Profile)) -> KernelFilters {
        let mut p = Profile::default();
        edit(&mut p);
        let paths = Paths::with_root(std::env::temp_dir().join("fastdpi-filter-tests-unused"));
        CompiledProfile::compile(&p, &paths).unwrap().filters()
    }

    fn balanced(filter: &str) -> bool {
        filter.matches('(').count() == filter.matches(')').count()
    }

    /// The engine's own TLS to its DoH servers is neither diverted nor
    /// sniffed; the queries it answers and the fallback's replies are.
    #[test]
    fn doh_servers_are_left_out_and_queries_taken() {
        let f = filters(|p| {
            p.dns.mode = DnsMode::Doh;
            p.dns.doh = vec![
                "https://1.1.1.1/dns-query".into(),
                "https://dns.example:8443/q#192.0.2.53,2001:db8::53".into(),
                "https://1.0.0.1/dns-query".into(),
            ];
        });
        let own = "(!tcp or ((!ip or ((tcp.DstPort != 443 or (ip.DstAddr != 1.1.1.1 and ip.DstAddr != 1.0.0.1)) \
                   and (tcp.SrcPort != 443 or (ip.SrcAddr != 1.1.1.1 and ip.SrcAddr != 1.0.0.1)))) \
                   and (!ip or ((tcp.DstPort != 8443 or (ip.DstAddr != 192.0.2.53)) \
                   and (tcp.SrcPort != 8443 or (ip.SrcAddr != 192.0.2.53)))) \
                   and (!ipv6 or ((tcp.DstPort != 8443 or (ipv6.DstAddr != 2001:db8::53)) \
                   and (tcp.SrcPort != 8443 or (ipv6.SrcAddr != 2001:db8::53))))))";
        assert!(f.divert.starts_with(&format!("!impostor and !loopback and {own} and (")), "{}", f.divert);
        assert!(f.divert.contains("(outbound and udp and udp.DstPort == 53)"));
        assert!(f.divert.contains("udp.SrcPort == 1253 and ip.SrcAddr == 77.88.8.8"), "the fallback's replies");
        assert!(balanced(&f.divert));
        let sniff = f.sniff.unwrap();
        assert!(sniff.starts_with(&format!("!loopback and {own} and tcp and (")), "{sniff}");
        assert!(balanced(&sniff));
        // WinDivert 2.2 cannot parse a negated parenthesized expression.
        assert!(!f.divert.contains("!(") && !sniff.contains("!("));
        // With the system's resolver as the fallback nothing is redirected:
        // the upstream's replies are not diverted.
        let f = filters(|p| {
            p.dns.mode = DnsMode::Doh;
            p.dns.doh_fallback = DohFallback::System;
        });
        assert!(f.divert.contains("(outbound and udp and udp.DstPort == 53)"));
        assert!(!f.divert.contains("udp.SrcPort == 1253"), "{}", f.divert);
        // Other modes leave the servers alone, and redirect mode diverts
        // queries as before.
        for mode in [DnsMode::Off, DnsMode::Redirect] {
            let f = filters(|p| p.dns.mode = mode);
            assert!(f.divert.starts_with("!impostor and !loopback and ((outbound"), "{}", f.divert);
            assert_eq!(f.divert.contains("udp.DstPort == 53"), mode == DnsMode::Redirect);
        }
    }

    #[test]
    fn continuation_segments_of_enabled_rules_are_diverted() {
        let f = filters(|_| {});
        assert!(f.divert.contains(
            "(outbound and tcp and ((tcp.DstPort == 443) or (tcp.DstPort == 80)) and tcp.PayloadLength > 0)"
        ));
        assert!(!f.divert.contains("  "), "no runs of spaces: {}", f.divert);
        assert!(balanced(&f.divert));

        let f = filters(|p| p.http.enabled = false);
        assert!(f.divert.contains("(outbound and tcp and (tcp.DstPort == 443) and tcp.PayloadLength > 0)"));
        assert!(!f.divert.contains("tcp.DstPort == 80"));

        let f = filters(|p| p.http.ports = p.tls.ports.clone());
        assert!(f.divert.contains("(outbound and tcp and (tcp.DstPort == 443) and tcp.PayloadLength > 0)"));

        let f = filters(|p| {
            p.tls.enabled = false;
            p.http.enabled = false;
        });
        assert!(!f.divert.contains("tcp"));
    }

    #[test]
    fn passive_dpi_parts_follow_the_option_and_the_rules() {
        let f = filters(|_| {});
        assert!(!f.divert.contains("inbound and ip and tcp"), "off by default");
        assert!(!f.divert.contains("ip.Id"));

        let f = filters(|p| p.advanced.drop_passive_dpi = true);
        assert!(balanced(&f.divert));
        assert!(f.divert.contains(
            "(inbound and ip and tcp and tcp.Rst and ip.Id <= 0xF and ((tcp.SrcPort == 443) or (tcp.SrcPort == 80))"
        ));
        assert!(f.divert.contains("(ip.SrcAddr < 10.0.0.0 or ip.SrcAddr > 10.255.255.255)"));
        let redirect = "(inbound and tcp and tcp.Ack and (tcp.SrcPort == 80) and tcp.PayloadLength > 16 \
                        and (ipv6 or ip.Id <= 0xF) and tcp.Payload[0] == 0x48";
        assert!(f.divert.contains(redirect), "{}", f.divert);
        assert!(f.divert.contains("tcp.Payload[9] == 0x33 and tcp.Payload[10] == 0x30 and tcp.Payload[11] == 0x32"));
        assert!(f.divert.contains("ipv6.SrcAddr < fe80::0 or ipv6.SrcAddr > fec0::0"));

        // Without HTTP there are no redirects to drop, only resets from TLS ports.
        let f = filters(|p| {
            p.advanced.drop_passive_dpi = true;
            p.http.enabled = false;
        });
        assert!(f.divert.contains("tcp.Rst and ip.Id <= 0xF and (tcp.SrcPort == 443)"));
        assert!(!f.divert.contains("tcp.Payload[9] == 0x33"));

        let f = filters(|p| {
            p.advanced.drop_passive_dpi = true;
            p.tls.enabled = false;
            p.http.enabled = false;
        });
        assert!(!f.divert.contains("tcp.Rst"));
    }

    #[test]
    fn synacks_are_diverted_not_sniffed() {
        let f = filters(|_| {});
        assert!(
            f.divert.contains(
                "(inbound and tcp and tcp.Syn and tcp.Ack and ((tcp.SrcPort == 443) or (tcp.SrcPort == 80)))"
            ),
            "{}",
            f.divert
        );
        let sniff = f.sniff.unwrap();
        assert!(!sniff.contains("tcp.Syn"), "{sniff}");
        assert!(balanced(&sniff) && balanced(&f.divert));

        let f = filters(|p| p.http.enabled = false);
        assert!(f.divert.contains("(inbound and tcp and tcp.Syn and tcp.Ack and (tcp.SrcPort == 443))"));
        let f = filters(|p| {
            p.tls.enabled = false;
            p.http.enabled = false;
        });
        assert!(!f.divert.contains("tcp.Syn"));
        assert_eq!(f.sniff, None);
    }

    #[test]
    fn progress_is_sampled_only_when_success_bytes_is_on() {
        let sniff = filters(|_| {}).sniff.unwrap();
        assert!(sniff.starts_with("!loopback and tcp and ((inbound and "), "{sniff}");
        assert!(
            sniff.contains(
                "((tcp.SrcPort == 443) and (tcp.Fin or (tcp.PayloadLength > 0 and (tcp.Psh or random8 < 16))))"
            ),
            "{sniff}"
        );
        assert!(
            sniff.contains(
                "(outbound and (tcp.DstPort == 443) and (tcp.Fin or tcp.Rst or (tcp.PayloadLength > 0 and tcp.Psh)))"
            ),
            "{sniff}"
        );
        assert!(balanced(&sniff));

        let alerts =
            "(tcp.PayloadLength > 6 and tcp.Payload[0] == 0x15 and tcp.Payload[3] == 0x00 and tcp.Payload[4] == 0x02)";
        assert!(sniff.contains(alerts), "{sniff}");

        let off = filters(|p| p.auto.success_bytes = 0).sniff.unwrap();
        assert!(off.contains(alerts), "plaintext TLS alerts are copied anyway: {off}");
        assert!(!off.contains("random8") && !off.contains("outbound") && !off.contains("tcp.Fin"), "{off}");
        assert!(off.contains("tcp.Rst") && off.contains("tcp.Payload[5] == 0x02"));
        assert!(balanced(&off));

        // HTTP only: no progress, only the response head.
        let http = filters(|p| p.tls.enabled = false).sniff.unwrap();
        assert!(!http.contains("random8") && http.contains("tcp.Payload[1] == 0x54"), "{http}");
        assert!(!http.contains("tcp.Payload[5] == 0x02"));
    }

    #[test]
    fn quic_is_diverted_when_the_profile_or_a_rule_acts_on_it() {
        const QUIC: &str = "(outbound and udp and (udp.DstPort == 443) and udp.PayloadLength >= 1200";
        assert!(filters(|_| {}).divert.contains(QUIC), "block by default");
        let pass = |p: &mut Profile| p.quic.action = QuicAction::Pass;
        assert!(!filters(pass).divert.contains("udp"));

        let rule = |action: Option<QuicAction>| {
            move |p: &mut Profile| {
                pass(p);
                p.rules.push(fastdpi_config::HostRule {
                    domains: vec!["example.com".into()],
                    quic: Some(fastdpi_config::RuleQuic { action, strategy: None }),
                    ..Default::default()
                });
            }
        };
        let f = filters(rule(Some(QuicAction::Block)));
        assert!(f.divert.contains(QUIC) && balanced(&f.divert), "{}", f.divert);
        assert!(filters(rule(Some(QuicAction::Desync))).divert.contains(QUIC));
        // A rule that passes too, or leaves the action to the profile.
        assert!(!filters(rule(Some(QuicAction::Pass))).divert.contains("udp"));
        assert!(!filters(rule(None)).divert.contains("udp"));
        // Disabled stays disabled.
        let off = |p: &mut Profile| {
            rule(Some(QuicAction::Block))(p);
            p.quic.enabled = false;
        };
        assert!(!filters(off).divert.contains("udp"));
    }

    #[test]
    fn status_line_bytes_spell_a_302() {
        let mut line = *b"HTTP/1.1 302 ";
        for (at, b) in HTTP_302_BYTES {
            assert_eq!(line[at], b, "offset {at}");
            line[at] = b'.';
        }
        assert_eq!(&line, b".......1.....", "only the minor version is free");
    }
}

//! WinDivert filter generation.
//!
//! The key to fastdpi's speed: the kernel diverts **only** the packets the
//! engine may need to modify, using payload byte tests, so bulk traffic never
//! leaves the kernel fast path.
//!
//! `divert` (NETWORK layer, normal mode) is the OR of the enabled parts:
//!
//! ```text
//! !impostor and !loopback and (
//!   (outbound and tcp and <tls ports on tcp.DstPort> and tcp.PayloadLength > 5
//!      and tcp.Payload[0] == 0x16 and tcp.Payload[1] == 0x03 and tcp.Payload[5] == 0x01)
//!   or (outbound and tcp and <http ports> and tcp.PayloadLength > 4
//!      and (tcp.Payload[0] == 0x47 or tcp.Payload[0] == 0x50 or tcp.Payload[0] == 0x48
//!           or tcp.Payload[0] == 0x44 or tcp.Payload[0] == 0x4F or tcp.Payload[0] == 0x43))
//!   or (outbound and udp and <quic ports> and udp.PayloadLength >= 1200
//!      and udp.Payload[0] >= 0xC0)                                  -- quic action != pass
//!   or (outbound and udp and udp.DstPort == 53)                     -- dns redirect
//!   or (inbound and udp and udp.SrcPort == <up port> and ip.SrcAddr == <up ip>)   -- dns replies
//!   or (inbound and udp and udp.SrcPort == <up6 port> and ipv6.SrcAddr == <up6 ip>)
//!   or (outbound and udp and <voice ports> and udp.PayloadLength == 74
//!      and udp.Payload[0] == 0x00 and udp.Payload[1] == 0x01
//!      and udp.Payload[2] == 0x00 and udp.Payload[3] == 0x46)        -- voice.discord
//!   or (outbound and udp and <voice ports> and udp.PayloadLength >= 20
//!      and udp.Payload[4] == 0x21 and udp.Payload[5] == 0x12
//!      and udp.Payload[6] == 0xA4 and udp.Payload[7] == 0x42)        -- voice.stun
//! )
//! ```
//!
//! `sniff` (NETWORK layer, SNIFF|RECV_ONLY) collects feedback for auto mode
//! and auto-TTL; None when TLS and HTTP are both disabled:
//!
//! ```text
//! inbound and !loopback and tcp and (<tls ports on tcp.SrcPort> or <http ports on tcp.SrcPort>) and (
//!   (tcp.Syn and tcp.Ack) or tcp.Rst
//!   or (tcp.PayloadLength > 5 and tcp.Payload[0] == 0x16 and tcp.Payload[5] == 0x02)
//!   or (<http ports on tcp.SrcPort> and tcp.PayloadLength > 8 and tcp.Payload[0] == 0x48 and tcp.Payload[1] == 0x54))
//! ```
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
//!
//! # Generated form
//!
//! Filters are emitted on a single line, deterministic for a given profile:
//!
//! * A rule counts as enabled only when its port set is non-empty (an empty
//!   set could never match).
//! * A port set with a single port or range is inlined into the surrounding
//!   `and` chain (`tcp.DstPort == 443`, `udp.DstPort >= 50000 and
//!   udp.DstPort <= 65535`); several ranges become one parenthesized `or`
//!   ([`fastdpi_config::PortSet::filter_expr`]).
//! * With a single divert part the outer parentheses are dropped.
//! * The sniff filter's port test uses the union of the TLS and HTTP ports.
//!   The ServerHello test is present only when TLS is enabled; the HTTP
//!   response test only when HTTP is enabled, and it keeps its own port test
//!   only when TLS is enabled too (otherwise the outer test already is the
//!   HTTP port set).
//! * DNS replies are matched on `ip.SrcAddr` for an IPv4 upstream and on
//!   `ipv6.SrcAddr` for an IPv6 one.

use crate::CompiledProfile;
use fastdpi_config::{DnsMode, PortSet, QuicAction};
use std::fmt::Write as _;
use std::net::SocketAddr;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KernelFilters {
    pub divert: String,
    pub sniff: Option<String>,
    pub socket: Option<String>,
}

/// The SOCKET-layer filter used for process attribution.
pub const SOCKET_FILTER: &str =
    "!loopback and (event == CONNECT or event == BIND or event == CLOSE) and (tcp or udp)";

/// Builds the filters for a compiled profile.
pub fn build(profile: &CompiledProfile) -> KernelFilters {
    KernelFilters {
        divert: divert_filter(profile),
        sniff: sniff_filter(profile),
        socket: profile
            .needs_process_info()
            .then(|| SOCKET_FILTER.to_owned()),
    }
}

/// The ports of an enabled rule, `None` when the rule cannot match.
fn active(enabled: bool, ports: &PortSet) -> Option<&PortSet> {
    (enabled && !ports.is_empty()).then_some(ports)
}

/// Port test for use inside an `and` chain: inlined for one port or range,
/// parenthesized `or` for several.
fn port_test(ports: &PortSet, field: &str) -> String {
    let expr = ports.filter_expr(field);
    if ports.ranges().len() != 1 {
        return expr;
    }
    // `(field == N)` or `((field >= a and field <= b))`
    let mut inner = strip_parens(&expr);
    if inner.starts_with('(') {
        inner = strip_parens(inner);
    }
    inner.to_owned()
}

/// Removes one pair of enclosing parentheses when present.
fn strip_parens(s: &str) -> &str {
    s.strip_prefix('(')
        .and_then(|s| s.strip_suffix(')'))
        .unwrap_or(s)
}

fn divert_filter(cp: &CompiledProfile) -> String {
    let p = &cp.profile;
    let mut parts: Vec<String> = Vec::with_capacity(8);

    if let Some(ports) = active(p.tls.enabled, &p.tls.ports) {
        parts.push(format!(
            "(outbound and tcp and {} and tcp.PayloadLength > 5 and tcp.Payload[0] == 0x16 \
             and tcp.Payload[1] == 0x03 and tcp.Payload[5] == 0x01)",
            port_test(ports, "tcp.DstPort")
        ));
    }
    if let Some(ports) = active(p.http.enabled, &p.http.ports) {
        parts.push(format!(
            "(outbound and tcp and {} and tcp.PayloadLength > 4 and (tcp.Payload[0] == 0x47 \
             or tcp.Payload[0] == 0x50 or tcp.Payload[0] == 0x48 or tcp.Payload[0] == 0x44 \
             or tcp.Payload[0] == 0x4F or tcp.Payload[0] == 0x43))",
            port_test(ports, "tcp.DstPort")
        ));
    }
    if p.quic.action != QuicAction::Pass {
        if let Some(ports) = active(p.quic.enabled, &p.quic.ports) {
            parts.push(format!(
                "(outbound and udp and {} and udp.PayloadLength >= 1200 and udp.Payload[0] >= 0xC0)",
                port_test(ports, "udp.DstPort")
            ));
        }
    }
    if p.dns.mode == DnsMode::Redirect {
        parts.push("(outbound and udp and udp.DstPort == 53)".to_owned());
        parts.push(dns_reply_part(p.dns.upstream));
        if let Some(v6) = p.dns.upstream_v6 {
            let part = dns_reply_part(v6);
            if !parts.contains(&part) {
                parts.push(part);
            }
        }
    }
    if p.voice.enabled {
        if let Some(ports) = active(true, &p.voice.ports) {
            let ports = port_test(ports, "udp.DstPort");
            if p.voice.discord {
                parts.push(format!(
                    "(outbound and udp and {ports} and udp.PayloadLength == 74 \
                     and udp.Payload[0] == 0x00 and udp.Payload[1] == 0x01 \
                     and udp.Payload[2] == 0x00 and udp.Payload[3] == 0x46)"
                ));
            }
            if p.voice.stun {
                parts.push(format!(
                    "(outbound and udp and {ports} and udp.PayloadLength >= 20 \
                     and udp.Payload[4] == 0x21 and udp.Payload[5] == 0x12 \
                     and udp.Payload[6] == 0xA4 and udp.Payload[7] == 0x42)"
                ));
            }
        }
    }

    match parts.as_slice() {
        [] => "false".to_owned(),
        [only] => format!("!impostor and !loopback and {only}"),
        _ => format!("!impostor and !loopback and ({})", parts.join(" or ")),
    }
}

/// `(inbound and udp and udp.SrcPort == P and ip.SrcAddr == A)` (or
/// `ipv6.SrcAddr` for an IPv6 upstream).
fn dns_reply_part(upstream: SocketAddr) -> String {
    let mut s = String::with_capacity(96);
    let _ = write!(
        s,
        "(inbound and udp and udp.SrcPort == {} and ",
        upstream.port()
    );
    let _ = match upstream {
        SocketAddr::V4(a) => write!(s, "ip.SrcAddr == {})", a.ip()),
        SocketAddr::V6(a) => write!(s, "ipv6.SrcAddr == {})", a.ip()),
    };
    s
}

fn sniff_filter(cp: &CompiledProfile) -> Option<String> {
    let p = &cp.profile;
    let tls = active(p.tls.enabled, &p.tls.ports);
    let http = active(p.http.enabled, &p.http.ports);
    let ports = match (tls, http) {
        (None, None) => return None,
        (Some(t), None) => t.clone(),
        (None, Some(h)) => h.clone(),
        (Some(t), Some(h)) => t.union(h),
    };
    let mut tests = vec!["(tcp.Syn and tcp.Ack)".to_owned(), "tcp.Rst".to_owned()];
    if tls.is_some() {
        tests.push(
            "(tcp.PayloadLength > 5 and tcp.Payload[0] == 0x16 and tcp.Payload[5] == 0x02)"
                .to_owned(),
        );
    }
    if let Some(h) = http {
        let port_part = if tls.is_some() {
            format!("{} and ", port_test(h, "tcp.SrcPort"))
        } else {
            String::new()
        };
        tests.push(format!(
            "({port_part}tcp.PayloadLength > 8 and tcp.Payload[0] == 0x48 and tcp.Payload[1] == 0x54)"
        ));
    }
    Some(format!(
        "inbound and !loopback and tcp and {} and ({})",
        port_test(&ports, "tcp.SrcPort"),
        tests.join(" or ")
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn port_test_forms() {
        assert_eq!(
            port_test(&PortSet::single(443), "tcp.DstPort"),
            "tcp.DstPort == 443"
        );
        assert_eq!(
            port_test(&PortSet::from_ranges([(50000, 65535)]), "udp.DstPort"),
            "udp.DstPort >= 50000 and udp.DstPort <= 65535"
        );
        assert_eq!(
            port_test(
                &PortSet::from_ranges([(443, 443), (8443, 8443)]),
                "tcp.DstPort"
            ),
            "(tcp.DstPort == 443 or tcp.DstPort == 8443)"
        );
        assert_eq!(
            port_test(
                &PortSet::from_ranges([(19294, 19344), (50000, 65535)]),
                "udp.DstPort"
            ),
            "((udp.DstPort >= 19294 and udp.DstPort <= 19344) or (udp.DstPort >= 50000 and udp.DstPort <= 65535))"
        );
    }

    #[test]
    fn dns_reply_parts() {
        assert_eq!(
            dns_reply_part("77.88.8.8:1253".parse().unwrap()),
            "(inbound and udp and udp.SrcPort == 1253 and ip.SrcAddr == 77.88.8.8)"
        );
        assert_eq!(
            dns_reply_part("[2a02:6b8::feed:0ff]:1253".parse().unwrap()),
            "(inbound and udp and udp.SrcPort == 1253 and ipv6.SrcAddr == 2a02:6b8::feed:ff)"
        );
    }
}

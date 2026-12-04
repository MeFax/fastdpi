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

use crate::CompiledProfile;
use fastdpi_config::{DnsMode, PortSet, QuicAction};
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

/// Builds the filters for a compiled profile.
pub fn build(profile: &CompiledProfile) -> KernelFilters {
    let p = &profile.profile;
    let tls = active(p.tls.enabled, &p.tls.ports);
    let http = active(p.http.enabled, &p.http.ports);

    let mut parts = Vec::new();
    if let Some(ports) = tls {
        parts.push(format!(
            "(outbound and tcp and {} and tcp.PayloadLength > 5 and tcp.Payload[0] == 0x16              and tcp.Payload[1] == 0x03 and tcp.Payload[5] == 0x01)",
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
    if let Some(ports) = active(p.quic.enabled && p.quic.action != QuicAction::Pass, &p.quic.ports) {
        // Long header (0x80) with the fixed bit (0x40): every QUIC v1/v2
        // Initial; clients pad those to at least 1200 bytes (RFC 9000 14.1).
        parts.push(format!(
            "(outbound and udp and {} and udp.PayloadLength >= 1200 and udp.Payload[0] >= 0xC0)",
            ports.filter_expr("udp.DstPort")
        ));
    }
    if p.dns.mode == DnsMode::Redirect {
        parts.push("(outbound and udp and udp.DstPort == 53)".into());
        parts.push(dns_reply(p.dns.upstream));
        if let Some(v6) = p.dns.upstream_v6 {
            parts.push(dns_reply(v6));
        }
    }
    if let Some(ports) = active(p.voice.enabled, &p.voice.ports) {
        let dst = ports.filter_expr("udp.DstPort");
        if p.voice.discord {
            parts.push(format!(
                "(outbound and udp and {dst} and udp.PayloadLength == 74 and udp.Payload[0] == 0x00                  and udp.Payload[1] == 0x01 and udp.Payload[2] == 0x00 and udp.Payload[3] == 0x46)"
            ));
        }
        if p.voice.stun {
            parts.push(format!(
                "(outbound and udp and {dst} and udp.PayloadLength >= 20 and udp.Payload[4] == 0x21                  and udp.Payload[5] == 0x12 and udp.Payload[6] == 0xA4 and udp.Payload[7] == 0x42)"
            ));
        }
    }
    let divert = if parts.is_empty() {
        "false".to_string()
    } else {
        format!("!impostor and !loopback and ({})", parts.join(" or "))
    };

    let sniff = sniff_filter(tls, http);
    let socket = profile
        .needs_process_info()
        .then(|| "!loopback and (event == CONNECT or event == BIND or event == CLOSE) and (tcp or udp)".to_string());
    KernelFilters { divert, sniff, socket }
}

/// The ports of a rule that is enabled and has any.
fn active(enabled: bool, ports: &PortSet) -> Option<&PortSet> {
    (enabled && !ports.is_empty()).then_some(ports)
}

/// Replies from the DNS upstream come back to the diverted query's socket
/// and must have their source rewritten to port 53.
fn dns_reply(upstream: SocketAddr) -> String {
    let field = if upstream.is_ipv4() { "ip.SrcAddr" } else { "ipv6.SrcAddr" };
    format!("(inbound and udp and udp.SrcPort == {} and {field} == {})", upstream.port(), upstream.ip())
}

fn sniff_filter(tls: Option<&PortSet>, http: Option<&PortSet>) -> Option<String> {
    let src = |ports: &PortSet| ports.filter_expr("tcp.SrcPort");
    let ports = match (tls, http) {
        (None, None) => return None,
        (Some(t), None) => src(t),
        (None, Some(h)) => src(h),
        (Some(t), Some(h)) => format!("({} or {})", src(t), src(h)),
    };
    let mut signals = vec!["(tcp.Syn and tcp.Ack)".to_string(), "tcp.Rst".to_string()];
    if tls.is_some() {
        signals.push("(tcp.PayloadLength > 5 and tcp.Payload[0] == 0x16 and tcp.Payload[5] == 0x02)".into());
    }
    if let Some(h) = http {
        signals.push(format!(
            "({} and tcp.PayloadLength > 8 and tcp.Payload[0] == 0x48 and tcp.Payload[1] == 0x54)",
            src(h)
        ));
    }
    Some(format!("inbound and !loopback and tcp and {ports} and ({})", signals.join(" or ")))
}

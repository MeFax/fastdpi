//! Protocol classification of first-flight payloads.

use crate::dns::{self, DnsQuestion};
use crate::http::{self, HttpRequestInfo};
use crate::quic::{self, QuicInitialInfo};
use crate::tls::{self, ClientHelloInfo};

/// Application protocol families fastdpi knows how to handle.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Protocol {
    Tls,
    Http,
    Quic,
    Dns,
    /// Discord voice "IP discovery" request (74-byte UDP, 00 01 00 46).
    DiscordVoice,
    /// STUN binding traffic (magic cookie 0x2112A442 at offset 4).
    Stun,
    Unknown,
}

impl Protocol {
    pub const ALL: [Protocol; 7] = [
        Protocol::Tls,
        Protocol::Http,
        Protocol::Quic,
        Protocol::Dns,
        Protocol::DiscordVoice,
        Protocol::Stun,
        Protocol::Unknown,
    ];

    /// Lowercase identifier: "tls", "http", "quic", "dns", "discord", "stun", "unknown".
    pub fn as_str(&self) -> &'static str {
        match self {
            Protocol::Tls => "tls",
            Protocol::Http => "http",
            Protocol::Quic => "quic",
            Protocol::Dns => "dns",
            Protocol::DiscordVoice => "discord",
            Protocol::Stun => "stun",
            Protocol::Unknown => "unknown",
        }
    }
}

impl std::fmt::Display for Protocol {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl std::str::FromStr for Protocol {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Protocol::ALL
            .into_iter()
            .find(|p| p.as_str().eq_ignore_ascii_case(s))
            .ok_or_else(|| format!("unknown protocol '{s}'"))
    }
}

/// Result of [`inspect`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum L7 {
    Tls(ClientHelloInfo),
    Http(HttpRequestInfo),
    Quic(QuicInitialInfo),
    Dns(DnsQuestion),
    DiscordVoice,
    Stun,
    Unknown,
}

impl L7 {
    pub fn protocol(&self) -> Protocol {
        match self {
            L7::Tls(_) => Protocol::Tls,
            L7::Http(_) => Protocol::Http,
            L7::Quic(_) => Protocol::Quic,
            L7::Dns(_) => Protocol::Dns,
            L7::DiscordVoice => Protocol::DiscordVoice,
            L7::Stun => Protocol::Stun,
            L7::Unknown => Protocol::Unknown,
        }
    }

    /// Target hostname: TLS/QUIC SNI, HTTP Host, DNS qname.
    pub fn host(&self) -> Option<&str> {
        match self {
            L7::Tls(t) => t.sni.as_ref().map(|s| s.host.as_str()),
            L7::Http(h) => h.host.as_deref(),
            L7::Quic(q) => q.sni.as_deref(),
            L7::Dns(d) => Some(d.qname.as_str()),
            _ => None,
        }
    }
}

/// Discord voice IP discovery request: exactly 74 bytes starting 00 01 00 46.
pub fn is_discord_ip_discovery(payload: &[u8]) -> bool {
    payload.len() == 74 && payload[..4] == [0x00, 0x01, 0x00, 0x46]
}

/// STUN message: >= 20 bytes, top two bits zero, magic cookie at offset 4.
pub fn is_stun(payload: &[u8]) -> bool {
    payload.len() >= 20 && payload[0] & 0xC0 == 0 && payload[4..8] == [0x21, 0x12, 0xA4, 0x42]
}

/// Classifies a payload. `protocol` is the IP protocol number (6/17),
/// `dst_port` the destination port of the packet. Never panics.
///
/// Order: TCP → TLS ClientHello, then HTTP request. UDP → DNS query when
/// `dst_port == 53`, QUIC Initial (decrypted for SNI; decrypt failure still
/// yields `L7::Quic` with `sni: None`), Discord IP discovery, STUN.
/// Anything else is `L7::Unknown`.
pub fn inspect(protocol: u8, dst_port: u16, payload: &[u8]) -> L7 {
    match protocol {
        IPPROTO_TCP => inspect_tcp(payload),
        IPPROTO_UDP => inspect_udp(dst_port, payload),
        _ => L7::Unknown,
    }
}

const IPPROTO_TCP: u8 = 6;
const IPPROTO_UDP: u8 = 17;

fn inspect_tcp(payload: &[u8]) -> L7 {
    if tls::is_client_hello(payload) {
        if let Ok(info) = tls::parse_client_hello(payload) {
            return L7::Tls(info);
        }
    } else if http::is_http_request(payload) {
        if let Ok(info) = http::parse_request(payload) {
            return L7::Http(info);
        }
    }
    L7::Unknown
}

fn inspect_udp(dst_port: u16, payload: &[u8]) -> L7 {
    if dst_port == 53 {
        if let Ok(q) = dns::parse_query(payload) {
            return L7::Dns(q);
        }
    }
    if quic::is_initial(payload) {
        return L7::Quic(
            quic::parse_initial(payload).unwrap_or_else(|_| quic_header_only(payload)),
        );
    }
    if is_discord_ip_discovery(payload) {
        return L7::DiscordVoice;
    }
    if is_stun(payload) {
        return L7::Stun;
    }
    L7::Unknown
}

/// Header fields of an Initial whose protection could not be removed. Falls
/// back to just the version when even the header is unusable.
fn quic_header_only(payload: &[u8]) -> QuicInitialInfo {
    quic::parse_initial_header(payload).unwrap_or_else(|_| QuicInitialInfo {
        version: payload
            .get(1..5)
            .map_or(0, |v| u32::from_be_bytes([v[0], v[1], v[2], v[3]])),
        dcid: Vec::new(),
        scid: Vec::new(),
        sni: None,
        client_hello: None,
    })
}

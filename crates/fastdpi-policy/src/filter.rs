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

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KernelFilters {
    pub divert: String,
    pub sniff: Option<String>,
    pub socket: Option<String>,
}

/// Builds the filters for a compiled profile.
pub fn build(profile: &CompiledProfile) -> KernelFilters {
    let _ = profile;
    todo!("fastdpi-policy: filter::build")
}

//! Minimal DNS message handling (queries for redirect decisions, responses
//! for the diagnostics tool).

use crate::ProtoError;
use std::net::IpAddr;

pub const TYPE_A: u16 = 1;
pub const TYPE_AAAA: u16 = 28;
pub const TYPE_HTTPS: u16 = 65;

/// First question of a DNS message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsQuestion {
    pub id: u16,
    pub flags: u16,
    /// Lowercased name without the trailing dot.
    pub qname: String,
    pub qtype: u16,
    pub qclass: u16,
}

/// Parses a DNS *query* (QR bit clear) and returns its first question.
pub fn parse_query(payload: &[u8]) -> Result<DnsQuestion, ProtoError> {
    let _ = payload;
    todo!("fastdpi-proto: dns::parse_query")
}

/// Header summary of a DNS message: (id, is_response, rcode).
pub fn parse_header(payload: &[u8]) -> Option<(u16, bool, u8)> {
    if payload.len() < 12 {
        return None;
    }
    let id = u16::from_be_bytes([payload[0], payload[1]]);
    let flags = u16::from_be_bytes([payload[2], payload[3]]);
    Some((id, flags & 0x8000 != 0, (flags & 0x000f) as u8))
}

/// Builds a recursive query (RD set) for `name` / `qtype` with id `id`.
pub fn build_query(id: u16, name: &str, qtype: u16) -> Vec<u8> {
    let _ = (id, name, qtype);
    todo!("fastdpi-proto: dns::build_query")
}

/// Extracts A/AAAA answer addresses from a response, following name
/// compression pointers safely (loop-protected). CNAME records are skipped.
pub fn parse_response_addrs(payload: &[u8]) -> Result<Vec<IpAddr>, ProtoError> {
    let _ = payload;
    todo!("fastdpi-proto: dns::parse_response_addrs")
}

//! Minimal DNS message handling (queries for redirect decisions, responses
//! for the diagnostics tool).

use crate::ProtoError;
use crate::wire::get_u16;
use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub const TYPE_A: u16 = 1;
pub const TYPE_AAAA: u16 = 28;
pub const TYPE_HTTPS: u16 = 65;

const CLASS_IN: u16 = 1;
const HEADER_LEN: usize = 12;
/// RFC 1035 §2.3.4: names are at most 255 octets on the wire.
const MAX_NAME_LEN: usize = 255;
const MAX_LABEL_LEN: usize = 63;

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
///
/// The root name comes back as an empty `qname`. Label bytes outside
/// printable ASCII, and literal dots or backslashes inside a label, are
/// written in zone-file escape form (`\DDD`, `\.`), so distinct wire names
/// never collapse into the same string.
pub fn parse_query(payload: &[u8]) -> Result<DnsQuestion, ProtoError> {
    let header = Header::parse(payload)?;
    if header.is_response() {
        return Err(ProtoError::NotMatching("DNS query"));
    }
    if header.qdcount == 0 {
        return Err(ProtoError::Malformed("DNS query without question"));
    }
    // Validate before building the name so rejects stay allocation-free.
    let name_end = walk_name(payload, HEADER_LEN, |_| {})?;
    let qtype = get_u16(payload, name_end).ok_or(ProtoError::Truncated)?;
    let qclass = get_u16(payload, name_end + 2).ok_or(ProtoError::Truncated)?;

    let mut qname = String::new();
    walk_name(payload, HEADER_LEN, |label| push_label(&mut qname, label))?;
    Ok(DnsQuestion { id: header.id, flags: header.flags, qname, qtype, qclass })
}

/// Header summary of a DNS message: (id, is_response, rcode).
pub fn parse_header(payload: &[u8]) -> Option<(u16, bool, u8)> {
    let header = Header::parse(payload).ok()?;
    Some((header.id, header.is_response(), (header.flags & 0x000f) as u8))
}

/// Builds a recursive query (RD set) for `name` / `qtype` with id `id`.
///
/// One trailing dot is accepted. Empty labels are skipped, labels longer than
/// 63 bytes are cut, and labels that would push the name past 255 bytes are
/// dropped, so the result is always a well-formed message.
pub fn build_query(id: u16, name: &str, qtype: u16) -> Vec<u8> {
    let mut out = Vec::with_capacity(HEADER_LEN + name.len() + 6);
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&0x0100u16.to_be_bytes()); // RD
    out.extend_from_slice(&[0, 1, 0, 0, 0, 0, 0, 0]); // QD=1, AN=NS=AR=0
    let mut name_len = 1; // root label
    for label in name.split('.').filter(|l| !l.is_empty()) {
        let label = label.as_bytes();
        let label = label.get(..MAX_LABEL_LEN).unwrap_or(label);
        if name_len + 1 + label.len() > MAX_NAME_LEN {
            break;
        }
        name_len += 1 + label.len();
        out.push(label.len() as u8);
        out.extend_from_slice(label);
    }
    out.push(0);
    out.extend_from_slice(&qtype.to_be_bytes());
    out.extend_from_slice(&CLASS_IN.to_be_bytes());
    out
}

/// Extracts A/AAAA answer addresses from a response, following name
/// compression pointers safely (loop-protected). CNAME records are skipped.
///
/// Only class IN records count. An A/AAAA record whose data has the wrong
/// size is [`ProtoError::Malformed`]; a record cut off by the end of the
/// message is [`ProtoError::Truncated`].
pub fn parse_response_addrs(payload: &[u8]) -> Result<Vec<IpAddr>, ProtoError> {
    let header = Header::parse(payload)?;
    if !header.is_response() {
        return Err(ProtoError::NotMatching("DNS response"));
    }
    let mut pos = HEADER_LEN;
    for _ in 0..header.qdcount {
        pos = walk_name(payload, pos, |_| {})? + 4; // QTYPE + QCLASS
        if pos > payload.len() {
            return Err(ProtoError::Truncated);
        }
    }
    let mut addrs = Vec::new();
    for _ in 0..header.ancount {
        pos = walk_name(payload, pos, |_| {})?;
        let rtype = get_u16(payload, pos).ok_or(ProtoError::Truncated)?;
        let rclass = get_u16(payload, pos + 2).ok_or(ProtoError::Truncated)?;
        let rdlen = usize::from(get_u16(payload, pos + 8).ok_or(ProtoError::Truncated)?);
        let rdata_start = pos + 10;
        let rdata = payload.get(rdata_start..rdata_start + rdlen).ok_or(ProtoError::Truncated)?;
        pos = rdata_start + rdlen;
        if rclass != CLASS_IN {
            continue;
        }
        match rtype {
            TYPE_A => {
                let octets: [u8; 4] = rdata.try_into().map_err(|_| ProtoError::Malformed("DNS A record"))?;
                addrs.push(IpAddr::V4(Ipv4Addr::from(octets)));
            }
            TYPE_AAAA => {
                let octets: [u8; 16] = rdata.try_into().map_err(|_| ProtoError::Malformed("DNS AAAA record"))?;
                addrs.push(IpAddr::V6(Ipv6Addr::from(octets)));
            }
            _ => {}
        }
    }
    Ok(addrs)
}

#[derive(Debug, Clone, Copy)]
struct Header {
    id: u16,
    flags: u16,
    qdcount: u16,
    ancount: u16,
}

impl Header {
    fn parse(payload: &[u8]) -> Result<Self, ProtoError> {
        let field = |at| get_u16(payload, at).ok_or(ProtoError::Truncated);
        if payload.len() < HEADER_LEN {
            return Err(ProtoError::Truncated);
        }
        Ok(Self { id: field(0)?, flags: field(2)?, qdcount: field(4)?, ancount: field(6)? })
    }

    fn is_response(&self) -> bool {
        self.flags & 0x8000 != 0
    }
}

/// Walks the (possibly compressed) name at `start`, calling `on_label` for
/// each label, and returns the offset just past the name as it is stored at
/// `start`.
///
/// Every compression pointer must jump strictly before the start of the run
/// of labels it ends. That bounds the walk without a hop counter: each jump
/// lowers the position, so a loop is impossible.
fn walk_name(msg: &[u8], start: usize, mut on_label: impl FnMut(&[u8])) -> Result<usize, ProtoError> {
    let mut pos = start;
    let mut run_start = start;
    let mut end = None;
    let mut wire_len = 0;
    loop {
        let len = *msg.get(pos).ok_or(ProtoError::Truncated)?;
        match len & 0xC0 {
            0x00 => {
                wire_len += 1 + usize::from(len);
                if wire_len > MAX_NAME_LEN {
                    return Err(ProtoError::Malformed("DNS name too long"));
                }
                if len == 0 {
                    return Ok(end.unwrap_or(pos + 1));
                }
                let label_start = pos + 1;
                let label_end = label_start + usize::from(len);
                on_label(msg.get(label_start..label_end).ok_or(ProtoError::Truncated)?);
                pos = label_end;
            }
            0xC0 => {
                let low = *msg.get(pos + 1).ok_or(ProtoError::Truncated)?;
                let target = usize::from(len & 0x3F) << 8 | usize::from(low);
                if target >= run_start {
                    return Err(ProtoError::Malformed("DNS compression pointer"));
                }
                end.get_or_insert(pos + 2);
                pos = target;
                run_start = target;
            }
            _ => return Err(ProtoError::Malformed("DNS label type")),
        }
    }
}

fn push_label(out: &mut String, label: &[u8]) {
    if !out.is_empty() {
        out.push('.');
    }
    for &b in label {
        match b {
            b'.' | b'\\' => {
                out.push('\\');
                out.push(char::from(b));
            }
            0x21..=0x7E => out.push(char::from(b.to_ascii_lowercase())),
            _ => {
                let _ = write!(out, "\\{b:03}");
            }
        }
    }
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;

    #[test]
    fn query_round_trip() {
        let q = build_query(0xBEEF, "WWW.Example.com.", TYPE_HTTPS);
        let parsed = parse_query(&q).unwrap();
        assert_eq!(parsed.id, 0xBEEF);
        assert_eq!(parsed.flags, 0x0100);
        assert_eq!(parsed.qname, "www.example.com");
        assert_eq!((parsed.qtype, parsed.qclass), (TYPE_HTTPS, CLASS_IN));
        assert_eq!(parse_header(&q), Some((0xBEEF, false, 0)));
    }

    #[test]
    fn root_and_odd_names() {
        let q = build_query(1, ".", TYPE_A);
        assert_eq!(parse_query(&q).unwrap().qname, "");
        let q = build_query(1, "a..b", TYPE_A);
        assert_eq!(parse_query(&q).unwrap().qname, "a.b");
        let long = "x".repeat(100);
        let q = build_query(1, &format!("{long}.{long}.{long}.{long}"), TYPE_A);
        let name = parse_query(&q).unwrap().qname;
        assert_eq!(name, format!("{0}.{0}.{0}", "x".repeat(63)));
    }

    #[test]
    fn escapes_unprintable_bytes() {
        let mut q = build_query(1, "ab.c", TYPE_A);
        q[13] = b'.';
        q[14] = 0;
        assert_eq!(parse_query(&q).unwrap().qname, "\\.\\000.c");
    }

    #[test]
    fn rejects_responses_and_garbage() {
        let mut q = build_query(1, "a.b", TYPE_A);
        q[2] |= 0x80;
        assert_eq!(parse_query(&q), Err(ProtoError::NotMatching("DNS query")));
        assert_eq!(parse_query(&[0; 11]), Err(ProtoError::Truncated));
        let q = build_query(1, "a.b", TYPE_A);
        assert_eq!(parse_query(&q[..q.len() - 1]), Err(ProtoError::Truncated));
        assert_eq!(parse_response_addrs(&q), Err(ProtoError::NotMatching("DNS response")));
    }

    #[test]
    fn pointer_loops_are_rejected() {
        let mut msg = vec![0, 1, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0];
        // Question name points at itself.
        msg.extend_from_slice(&[0xC0, 12, 0, 1, 0, 1]);
        assert_eq!(parse_response_addrs(&msg), Err(ProtoError::Malformed("DNS compression pointer")));

        // Two names pointing at each other: 12: "a" -> ptr 17, 17: "b" -> ptr 12.
        let mut msg = vec![0, 1, 0x81, 0x80, 0, 1, 0, 0, 0, 0, 0, 0];
        msg.extend_from_slice(&[1, b'a', 0xC0, 17, 0, 1, b'b', 0xC0, 12]);
        assert!(matches!(parse_response_addrs(&msg), Err(ProtoError::Malformed(_))));
    }
}

//! Minimal DNS message handling (queries for redirect decisions, responses
//! for the diagnostics tool).

use crate::ProtoError;
use crate::wire::{Reader, be16};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub const TYPE_A: u16 = 1;
pub const TYPE_AAAA: u16 = 28;
pub const TYPE_HTTPS: u16 = 65;

/// Class IN.
const CLASS_IN: u16 = 1;
const HEADER_LEN: usize = 12;
/// RFC 1035 §2.3.4: names are at most 255 octets on the wire.
const MAX_NAME_LEN: usize = 255;
const MAX_LABEL_LEN: usize = 63;
/// Upper bound on compression pointer hops while reading one name. A valid
/// name has at most 127 labels, so anything beyond is a loop.
const MAX_POINTER_HOPS: usize = 128;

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
/// Compression pointers are followed safely (they are unusual in queries).
/// Label bytes that are not printable ASCII, as well as `.` and `\` inside a
/// label, are written in `\DDD` decimal escape form, as `dig` does. The root
/// name yields an empty `qname`.
pub fn parse_query(payload: &[u8]) -> Result<DnsQuestion, ProtoError> {
    let (id, is_response, _) = parse_header(payload).ok_or(ProtoError::Truncated)?;
    if is_response {
        return Err(ProtoError::NotMatching("DNS query"));
    }
    let flags = be16(&payload[2..4]);
    if be16(&payload[4..6]) == 0 {
        return Err(ProtoError::Malformed("DNS question count"));
    }
    // Validate first so that rejected payloads never allocate.
    let pos = read_name(payload, HEADER_LEN, None)?;
    let mut r = Reader::at(payload, pos);
    let (Some(qtype), Some(qclass)) = (r.u16(), r.u16()) else {
        return Err(ProtoError::Truncated);
    };
    let mut qname = String::with_capacity(pos - HEADER_LEN);
    read_name(payload, HEADER_LEN, Some(&mut qname))?;
    Ok(DnsQuestion {
        id,
        flags,
        qname,
        qtype,
        qclass,
    })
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
///
/// Empty labels (e.g. a trailing dot) are skipped, labels are cut to 63
/// bytes and labels that would push the name past 255 bytes are dropped, so
/// the output is always a well-formed message.
pub fn build_query(id: u16, name: &str, qtype: u16) -> Vec<u8> {
    let mut out = Vec::with_capacity(HEADER_LEN + name.len() + 6);
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&0x0100u16.to_be_bytes()); // RD
    out.extend_from_slice(&[0, 1, 0, 0, 0, 0, 0, 0]); // QD=1, AN=NS=AR=0
    let mut name_len = 1; // terminating root label
    for label in name.split('.').filter(|l| !l.is_empty()) {
        let label = &label.as_bytes()[..label.len().min(MAX_LABEL_LEN)];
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
/// Only the answer section is read; the result is in answer order (empty
/// for NXDOMAIN / NODATA). Errors: [`ProtoError::NotMatching`] for a query,
/// [`ProtoError::Truncated`] when a record is cut off and
/// [`ProtoError::Malformed`] for invalid names or pointer loops.
pub fn parse_response_addrs(payload: &[u8]) -> Result<Vec<IpAddr>, ProtoError> {
    let (_, is_response, _) = parse_header(payload).ok_or(ProtoError::Truncated)?;
    if !is_response {
        return Err(ProtoError::NotMatching("DNS response"));
    }
    let qdcount = be16(&payload[4..6]);
    let ancount = be16(&payload[6..8]);
    let mut pos = HEADER_LEN;
    for _ in 0..qdcount {
        pos = read_name(payload, pos, None)?;
        pos = pos
            .checked_add(4)
            .filter(|&p| p <= payload.len())
            .ok_or(ProtoError::Truncated)?;
    }
    let mut addrs = Vec::new();
    for _ in 0..ancount {
        pos = read_name(payload, pos, None)?;
        let mut r = Reader::at(payload, pos);
        let (Some(rtype), Some(class), Some(_ttl), Some(rdlen)) =
            (r.u16(), r.u16(), r.u32(), r.u16())
        else {
            return Err(ProtoError::Truncated);
        };
        let rdata = r.take(usize::from(rdlen)).ok_or(ProtoError::Truncated)?;
        // Ignore the mDNS cache-flush bit when checking the class.
        if class & 0x7fff == CLASS_IN {
            match (rtype, rdata) {
                (TYPE_A, &[a, b, c, d]) => addrs.push(IpAddr::V4(Ipv4Addr::new(a, b, c, d))),
                (TYPE_AAAA, rdata) => {
                    if let Ok(octets) = <[u8; 16]>::try_from(rdata) {
                        addrs.push(IpAddr::V6(Ipv6Addr::from(octets)));
                    }
                }
                _ => {} // CNAME, HTTPS, malformed A, ...
            }
        }
        pos = r.pos();
    }
    Ok(addrs)
}

/// Reads (or, with `out == None`, validates and skips) the name at `pos`.
/// Returns the offset just after the name *at its original location*.
fn read_name(
    msg: &[u8],
    mut pos: usize,
    mut out: Option<&mut String>,
) -> Result<usize, ProtoError> {
    let mut resume: Option<usize> = None;
    let mut hops = 0;
    let mut wire_len = 1; // root label
    loop {
        let len = *msg.get(pos).ok_or(ProtoError::Truncated)?;
        match len & 0xc0 {
            0x00 if len == 0 => return Ok(resume.unwrap_or(pos + 1)),
            0x00 => {
                let n = usize::from(len);
                let label = msg.get(pos + 1..pos + 1 + n).ok_or(ProtoError::Truncated)?;
                wire_len += 1 + n;
                if wire_len > MAX_NAME_LEN {
                    return Err(ProtoError::Malformed("DNS name too long"));
                }
                if let Some(s) = out.as_deref_mut() {
                    if !s.is_empty() {
                        s.push('.');
                    }
                    push_label(s, label);
                }
                pos += 1 + n;
            }
            0xc0 => {
                let low = *msg.get(pos + 1).ok_or(ProtoError::Truncated)?;
                let target = (usize::from(len & 0x3f) << 8) | usize::from(low);
                hops += 1;
                // Pointers must go strictly backwards; together with the hop
                // limit this rules out every loop.
                if target >= pos || hops > MAX_POINTER_HOPS {
                    return Err(ProtoError::Malformed("DNS compression pointer"));
                }
                resume.get_or_insert(pos + 2);
                pos = target;
            }
            _ => return Err(ProtoError::Malformed("DNS label type")),
        }
    }
}

/// Appends a label in presentation format (lowercase, `\DDD` escapes).
fn push_label(out: &mut String, label: &[u8]) {
    for &b in label {
        if b.is_ascii_graphic() && b != b'.' && b != b'\\' {
            out.push(char::from(b.to_ascii_lowercase()));
        } else {
            out.push('\\');
            out.push(char::from(b'0' + b / 100));
            out.push(char::from(b'0' + b / 10 % 10));
            out.push(char::from(b'0' + b % 10));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn response(answers: &[u8], ancount: u16) -> Vec<u8> {
        let mut m = build_query(0xbeef, "Example.com", TYPE_A);
        m[2] |= 0x80; // QR
        m[7] = ancount as u8;
        m[6] = (ancount >> 8) as u8;
        m.extend_from_slice(answers);
        m
    }

    #[test]
    fn query_round_trip() {
        let q = build_query(0x1234, "WWW.Example.COM.", TYPE_AAAA);
        let parsed = parse_query(&q).unwrap();
        assert_eq!(
            parsed,
            DnsQuestion {
                id: 0x1234,
                flags: 0x0100,
                qname: "www.example.com".into(),
                qtype: TYPE_AAAA,
                qclass: 1
            }
        );
        assert_eq!(parse_header(&q), Some((0x1234, false, 0)));
        let root = build_query(1, "", TYPE_A);
        assert_eq!(parse_query(&root).unwrap().qname, "");
        let dots = build_query(1, "a..b.", TYPE_A);
        assert_eq!(parse_query(&dots).unwrap().qname, "a.b");
    }

    #[test]
    fn build_query_limits() {
        let long_label = "x".repeat(100);
        let q = parse_query(&build_query(1, &long_label, TYPE_A)).unwrap();
        assert_eq!(q.qname.len(), 63);
        let many = vec!["abcdefghij"; 40].join(".");
        let q = build_query(1, &many, TYPE_A);
        let name = parse_query(&q).unwrap().qname;
        assert!(name.len() <= 253, "{}", name.len());
        assert!(name.starts_with("abcdefghij.abcdefghij"));
    }

    #[test]
    fn query_errors() {
        assert_eq!(parse_query(&[0; 11]), Err(ProtoError::Truncated));
        let mut q = build_query(1, "a.com", TYPE_A);
        q[2] |= 0x80;
        assert_eq!(parse_query(&q), Err(ProtoError::NotMatching("DNS query")));
        let mut q = build_query(1, "a.com", TYPE_A);
        q[5] = 0;
        assert_eq!(
            parse_query(&q),
            Err(ProtoError::Malformed("DNS question count"))
        );
        let q = build_query(1, "a.com", TYPE_A);
        assert_eq!(parse_query(&q[..q.len() - 1]), Err(ProtoError::Truncated));
        assert_eq!(parse_query(&q[..14]), Err(ProtoError::Truncated));
        let mut q = build_query(1, "a.com", TYPE_A);
        q[12] = 0x40;
        assert_eq!(
            parse_query(&q),
            Err(ProtoError::Malformed("DNS label type"))
        );
    }

    #[test]
    fn query_escapes_and_pointers() {
        let mut q = build_query(7, "", TYPE_A);
        // Replace the root name with a label containing odd bytes.
        q.truncate(12);
        q.extend_from_slice(&[4, b'A', b'.', 0xff, b'\\', 0, 0, 1, 0, 1]);
        assert_eq!(parse_query(&q).unwrap().qname, "a\\046\\255\\092");

        // Pointer to itself / forward pointers are rejected.
        let mut q = build_query(7, "", TYPE_A);
        q.truncate(12);
        q.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1]);
        assert_eq!(
            parse_query(&q),
            Err(ProtoError::Malformed("DNS compression pointer"))
        );
        // Backward pointer into the header bytes is followed safely.
        let mut q = build_query(7, "", TYPE_A);
        q.truncate(12);
        q[11] = 0; // ARCOUNT low byte acts as root label
        q.extend_from_slice(&[0xc0, 11, 0, 1, 0, 1]);
        assert_eq!(parse_query(&q).unwrap().qname, "");
    }

    #[test]
    fn pointer_loop_is_detected() {
        // name at 12: label "a" then pointer back to 12 -> infinite loop
        // without protection; wire length limit or hop limit must fire.
        let mut m = build_query(1, "", TYPE_A);
        m.truncate(12);
        m.extend_from_slice(&[1, b'a', 0xc0, 12, 0, 1, 0, 1]);
        assert!(matches!(parse_query(&m), Err(ProtoError::Malformed(_))));
        let mut r = m.clone();
        r[2] |= 0x80;
        assert!(matches!(
            parse_response_addrs(&r),
            Err(ProtoError::Malformed(_))
        ));
    }

    #[test]
    fn response_addresses() {
        let mut answers = Vec::new();
        // CNAME example.com -> www (pointer to question name)
        answers.extend_from_slice(&[
            0xc0, 12, 0, 5, 0, 1, 0, 0, 0, 60, 0, 6, 3, b'w', b'w', b'w', 0xc0, 12,
        ]);
        // A record owner = pointer to the CNAME target (offset of "www" label)
        let cname_target = 12 + 13 + 4 + 12;
        answers.extend_from_slice(&[
            0xc0,
            cname_target as u8,
            0,
            1,
            0,
            1,
            0,
            0,
            0,
            60,
            0,
            4,
            93,
            184,
            216,
            34,
        ]);
        // AAAA record
        answers.extend_from_slice(&[0xc0, 12, 0, 28, 0, 1, 0, 0, 0, 60, 0, 16]);
        answers.extend_from_slice(&Ipv6Addr::LOCALHOST.octets());
        // HTTPS record: ignored
        answers.extend_from_slice(&[0xc0, 12, 0, 65, 0, 1, 0, 0, 0, 60, 0, 3, 0, 1, 0]);
        // A record with a bad rdlength: ignored
        answers.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 3, 1, 2, 3]);
        let m = response(&answers, 5);
        let addrs = parse_response_addrs(&m).unwrap();
        assert_eq!(
            addrs,
            vec![
                IpAddr::from([93, 184, 216, 34]),
                IpAddr::V6(Ipv6Addr::LOCALHOST)
            ]
        );
        assert_eq!(parse_header(&m), Some((0xbeef, true, 0)));

        // Truncated record.
        assert_eq!(
            parse_response_addrs(&m[..m.len() - 1]),
            Err(ProtoError::Truncated)
        );
        // NXDOMAIN without answers.
        let mut nx = response(&[], 0);
        nx[3] |= 3;
        assert_eq!(parse_response_addrs(&nx), Ok(vec![]));
        // A query is not a response.
        assert_eq!(
            parse_response_addrs(&build_query(1, "a.com", TYPE_A)),
            Err(ProtoError::NotMatching("DNS response"))
        );
        assert_eq!(parse_response_addrs(&[0x80; 5]), Err(ProtoError::Truncated));
    }

    #[test]
    fn absurd_counts_terminate() {
        let mut m = response(&[], 0);
        m[4] = 0xff;
        m[5] = 0xff;
        m[6] = 0xff;
        m[7] = 0xff;
        assert_eq!(parse_response_addrs(&m), Err(ProtoError::Truncated));
    }
}

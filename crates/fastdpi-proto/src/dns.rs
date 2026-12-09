//! Minimal DNS message handling (queries for redirect decisions, responses
//! for the diagnostics tool).

use crate::ProtoError;
use crate::wire::get_u16;
use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub const TYPE_A: u16 = 1;
pub const TYPE_AAAA: u16 = 28;
pub const TYPE_HTTPS: u16 = 65;
/// The EDNS(0) pseudo-record (RFC 6891).
pub const TYPE_OPT: u16 = 41;
/// SIG(0) (RFC 2931) and TSIG (RFC 8945): records that sign the whole
/// message, so that changing any byte of it breaks the signature.
const TYPE_SIG: u16 = 24;
const TYPE_TSIG: u16 = 250;

pub const CLASS_IN: u16 = 1;
/// OPCODE of a standard query (RFC 1035 §4.1.1); 5 is an UPDATE.
pub const OPCODE_QUERY: u8 = 0;
/// The TC (truncated) bit of the header flags.
const FLAG_TC: u16 = 0x0200;
const HEADER_LEN: usize = 12;
/// RFC 1035 §2.3.4: names are at most 255 octets on the wire.
const MAX_NAME_LEN: usize = 255;
const MAX_LABEL_LEN: usize = 63;
/// Compression pointers one name may follow: as many as a name of
/// [`MAX_NAME_LEN`] octets has labels, the root included.
const MAX_JUMPS: usize = 128;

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

impl DnsQuestion {
    /// The header's OPCODE: [`OPCODE_QUERY`] for a standard query.
    pub fn opcode(&self) -> u8 {
        ((self.flags >> 11) & 0x0F) as u8
    }
}

/// What the additional section of a message carries besides data.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Extensions {
    /// The UDP payload size the first OPT record advertises (RFC 6891
    /// §6.2.3), and the offset of that field (the record's CLASS) in the
    /// message.
    pub udp_size: Option<(u16, usize)>,
    /// A TSIG or SIG(0) record signs the message.
    pub signed: bool,
}

/// Walks every record of a message and reports its OPT record and
/// signatures. A message cut short anywhere is [`ProtoError::Truncated`].
pub fn extensions(msg: &[u8]) -> Result<Extensions, ProtoError> {
    let header = Header::parse(msg)?;
    let mut pos = HEADER_LEN;
    for _ in 0..header.qdcount {
        pos = walk_name(msg, pos, |_| {})? + 4; // QTYPE + QCLASS
        if pos > msg.len() {
            return Err(ProtoError::Truncated);
        }
    }
    let additional = u32::from(header.ancount) + u32::from(header.nscount);
    let mut found = Extensions::default();
    for index in 0..additional + u32::from(header.arcount) {
        pos = walk_name(msg, pos, |_| {})?;
        let rtype = get_u16(msg, pos).ok_or(ProtoError::Truncated)?;
        let class = get_u16(msg, pos + 2).ok_or(ProtoError::Truncated)?;
        let rdlen = usize::from(get_u16(msg, pos + 8).ok_or(ProtoError::Truncated)?);
        let end = pos + 10 + rdlen;
        if end > msg.len() {
            return Err(ProtoError::Truncated);
        }
        if index >= additional {
            match rtype {
                TYPE_OPT if found.udp_size.is_none() => found.udp_size = Some((class, pos + 2)),
                TYPE_SIG | TYPE_TSIG => found.signed = true,
                _ => {}
            }
        }
        pos = end;
    }
    Ok(found)
}

/// Lowers the UDP payload size the OPT record of `msg` advertises to `max`
/// when it is larger, so that answers come in packets of at most `max`
/// bytes of DNS (1232, the DNS Flag Day 2020 value, fits any path without
/// fragmentation). A signed message is left as it is.
///
/// Returns the size the message advertises afterwards, or None when it has
/// no OPT record (the answer is then limited to 512 bytes, RFC 1035).
pub fn clamp_udp_payload_size(msg: &mut [u8], max: u16) -> Result<Option<u16>, ProtoError> {
    let found = extensions(msg)?;
    let Some((size, at)) = found.udp_size else { return Ok(None) };
    if size <= max || found.signed {
        return Ok(Some(size));
    }
    msg.get_mut(at..at + 2).ok_or(ProtoError::Truncated)?.copy_from_slice(&max.to_be_bytes());
    Ok(Some(max))
}

/// An empty response with the TC bit set, built from the start of a
/// response (its header and question are enough): it tells the client the
/// answer did not fit and to ask again over TCP (RFC 7766 §5).
///
/// The header is kept as it is but for TC and the record counts. With
/// `udp_size`, an OPT record advertising it is added, as a response to a
/// query with one must carry one (RFC 6891 §7).
pub fn truncated_response(head: &[u8], udp_size: Option<u16>) -> Result<Vec<u8>, ProtoError> {
    let header = Header::parse(head)?;
    if !header.is_response() {
        return Err(ProtoError::NotMatching("DNS response"));
    }
    if header.qdcount != 1 {
        return Err(ProtoError::Malformed("DNS response without one question"));
    }
    let mut out = Vec::with_capacity(HEADER_LEN + MAX_NAME_LEN + 4 + 11);
    out.extend_from_slice(&header.id.to_be_bytes());
    out.extend_from_slice(&(header.flags | FLAG_TC).to_be_bytes());
    out.extend_from_slice(&[0, 1, 0, 0, 0, 0, 0, u8::from(udp_size.is_some())]);
    // The name is copied label by label, so compression pointers into the
    // original message do not come along.
    let name_end = walk_name(head, HEADER_LEN, |label| {
        out.push(label.len() as u8); // at most 63: the walk only yields labels
        out.extend_from_slice(label);
    })?;
    out.push(0);
    out.extend_from_slice(head.get(name_end..name_end + 4).ok_or(ProtoError::Truncated)?);
    if let Some(size) = udp_size {
        out.push(0); // root name
        out.extend_from_slice(&TYPE_OPT.to_be_bytes());
        out.extend_from_slice(&size.to_be_bytes());
        out.extend_from_slice(&[0, 0, 0, 0, 0, 0]); // extended RCODE, version, flags; no options
    }
    Ok(out)
}

/// Parses a DNS *query* (QR bit clear) and returns its first question.
///
/// The root name comes back as an empty `qname`. Label bytes outside
/// printable ASCII, and literal dots or backslashes inside a label, are
/// written in zone-file escape form (`\DDD`, `\.`), so distinct wire names
/// never collapse into the same string.
pub fn parse_query(payload: &[u8]) -> Result<DnsQuestion, ProtoError> {
    if Header::parse(payload)?.is_response() {
        return Err(ProtoError::NotMatching("DNS query"));
    }
    parse_question(payload)
}

/// The first question of a DNS query or response, read as
/// [`parse_query`] reads it: a response echoes the question of the query
/// it answers (RFC 1035 §4.1.2), so the two can be compared.
pub fn parse_question(payload: &[u8]) -> Result<DnsQuestion, ProtoError> {
    let header = Header::parse(payload)?;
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
    nscount: u16,
    arcount: u16,
}

impl Header {
    fn parse(payload: &[u8]) -> Result<Self, ProtoError> {
        let field = |at| get_u16(payload, at).ok_or(ProtoError::Truncated);
        if payload.len() < HEADER_LEN {
            return Err(ProtoError::Truncated);
        }
        Ok(Self {
            id: field(0)?,
            flags: field(2)?,
            qdcount: field(4)?,
            ancount: field(6)?,
            nscount: field(8)?,
            arcount: field(10)?,
        })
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
/// of labels it ends, so a loop is impossible; and a name follows at most
/// [`MAX_JUMPS`] pointers. Without that limit a chain of pointers each
/// jumping to the one before it could be thousands deep, and walking every
/// record of a message whose names all end in such a chain took time
/// quadratic in its size. With it, a name costs at most [`MAX_JUMPS`] jumps
/// and [`MAX_NAME_LEN`] octets of labels, and a message time linear in its
/// size.
fn walk_name(msg: &[u8], start: usize, mut on_label: impl FnMut(&[u8])) -> Result<usize, ProtoError> {
    let mut pos = start;
    let mut run_start = start;
    let mut end = None;
    let mut wire_len = 0;
    let mut jumps = 0;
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
                jumps += 1;
                if jumps > MAX_JUMPS {
                    return Err(ProtoError::Malformed("DNS name with too many compression pointers"));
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

    /// `msg` with `record` appended to its additional section.
    fn with_additional(mut msg: Vec<u8>, record: &[u8]) -> Vec<u8> {
        msg[11] += 1;
        msg.extend_from_slice(record);
        msg
    }

    /// An OPT record advertising `size`, with a cookie option (RFC 7873).
    fn opt(size: u16) -> Vec<u8> {
        let mut record = vec![0, 0, 41];
        record.extend_from_slice(&size.to_be_bytes());
        record.extend_from_slice(&[0, 0, 0x80, 0, 0, 12, 0, 10, 0, 8, 1, 2, 3, 4, 5, 6, 7, 8]);
        record
    }

    const A_RECORD: [u8; 15] = [0, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 1];
    const TSIG_RECORD: [u8; 15] = [3, b'k', b'e', b'y', 0, 0, 250, 0, 255, 0, 0, 0, 0, 0, 0];

    #[test]
    fn edns_payload_size_is_clamped() {
        let plain = build_query(1, "discord.com", TYPE_A);
        let opt_at = plain.len() + 3;
        assert_eq!(extensions(&plain), Ok(Extensions::default()));

        // Larger than the limit: lowered, nothing else changes.
        let big = with_additional(plain.clone(), &opt(4096));
        assert_eq!(extensions(&big), Ok(Extensions { udp_size: Some((4096, opt_at)), signed: false }));
        let mut clamped = big.clone();
        assert_eq!(clamp_udp_payload_size(&mut clamped, 1232), Ok(Some(1232)));
        assert_eq!(&clamped[opt_at..opt_at + 2], &1232u16.to_be_bytes());
        assert_eq!((&clamped[..opt_at], &clamped[opt_at + 2..]), (&big[..opt_at], &big[opt_at + 2..]));
        assert_eq!(parse_query(&clamped), parse_query(&big));

        // At or below the limit, or no OPT record at all: untouched.
        for size in [1232, 1200, 512, 0] {
            let mut small = with_additional(plain.clone(), &opt(size));
            let before = small.clone();
            assert_eq!(clamp_udp_payload_size(&mut small, 1232), Ok(Some(size)));
            assert_eq!(small, before, "{size}");
        }
        let mut none = plain.clone();
        assert_eq!(clamp_udp_payload_size(&mut none, 1232), Ok(None));
        assert_eq!(none, plain);

        // The OPT record after another additional record is found; one in
        // the answer section is not EDNS.
        let behind = with_additional(with_additional(plain.clone(), &A_RECORD), &opt(4096));
        assert_eq!(extensions(&behind).unwrap().udp_size, Some((4096, opt_at + A_RECORD.len())));
        let mut answer = plain.clone();
        answer[7] = 1;
        answer.extend_from_slice(&opt(4096));
        assert_eq!(extensions(&answer), Ok(Extensions::default()));

        // A signed query keeps every byte.
        let mut signed = with_additional(big.clone(), &TSIG_RECORD);
        assert_eq!(extensions(&signed), Ok(Extensions { udp_size: Some((4096, opt_at)), signed: true }));
        assert_eq!(clamp_udp_payload_size(&mut signed, 1232), Ok(Some(4096)));
        assert_eq!(signed, with_additional(big.clone(), &TSIG_RECORD));

        // A record cut short is an error and nothing is written.
        let mut cut = big[..big.len() - 1].to_vec();
        assert_eq!(clamp_udp_payload_size(&mut cut, 1232), Err(ProtoError::Truncated));
        assert_eq!(cut, big[..big.len() - 1]);
        let mut lying = plain.clone();
        lying[11] = 1; // an additional record that is not there
        assert_eq!(clamp_udp_payload_size(&mut lying, 1232), Err(ProtoError::Truncated));
    }

    #[test]
    fn truncated_responses_keep_the_question() {
        // The first 300 bytes of a large answer with a compressed question.
        let mut answer = build_query(0x7777, "big.example.com", TYPE_HTTPS);
        answer[2] |= 0x81; // QR, RD
        answer[3] = 0x80; // RA
        answer[7] = 9;
        answer.resize(300, 0xAB);
        for udp_size in [None, Some(1232)] {
            let tc = truncated_response(&answer, udp_size).unwrap();
            assert_eq!(parse_header(&tc), Some((0x7777, true, 0)));
            assert_eq!(u16::from_be_bytes([tc[2], tc[3]]), 0x8380, "QR, TC, RD and RA");
            assert_eq!(&tc[4..10], &[0, 1, 0, 0, 0, 0]);
            let question_end = HEADER_LEN + "big.example.com".len() + 2 + 4;
            assert_eq!(&tc[HEADER_LEN..question_end], &answer[HEADER_LEN..question_end]);
            let found = extensions(&tc).unwrap();
            assert_eq!(found.udp_size.map(|(size, _)| size), udp_size);
            assert_eq!(tc.len(), question_end + if udp_size.is_some() { 11 } else { 0 });
        }

        // A question name compressed into the header is copied as labels.
        // NSCOUNT 0x0161 reads as the label "a", ARCOUNT 0 ends the name.
        let mut pointer = vec![0x12, 0x34, 0x81, 0x80, 0, 1, 0, 0, 1, b'a', 0, 0];
        pointer.extend_from_slice(&[0xC0, 8, 0, 1, 0, 1]);
        let tc = truncated_response(&pointer, None).unwrap();
        assert_eq!(&tc[HEADER_LEN..], &[1, b'a', 0, 0, 1, 0, 1]);
        assert_eq!(&tc[4..12], &[0, 1, 0, 0, 0, 0, 0, 0]);

        let query = build_query(1, "a.b", TYPE_A);
        assert_eq!(truncated_response(&query, None), Err(ProtoError::NotMatching("DNS response")));
        let mut no_question = answer.clone();
        no_question[5] = 0;
        assert!(matches!(truncated_response(&no_question, None), Err(ProtoError::Malformed(_))));
        assert_eq!(truncated_response(&answer[..20], None), Err(ProtoError::Truncated));
        assert_eq!(truncated_response(&answer[..HEADER_LEN + 17 + 3], None), Err(ProtoError::Truncated));
    }

    #[test]
    fn opcode() {
        let mut q = build_query(1, "a.b", TYPE_A);
        assert_eq!(parse_query(&q).unwrap().opcode(), OPCODE_QUERY);
        q[2] = 0x28; // UPDATE
        assert_eq!(parse_query(&q).unwrap().opcode(), 5);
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

    /// A query of `questions` questions: the first is the root name, each
    /// other one a pointer to the one before it, so that walking question
    /// `n` takes `n` jumps, every one of them backwards; then questions
    /// that point at the last one, up to `len` bytes.
    fn pointer_chain(questions: usize, len: usize) -> Vec<u8> {
        let mut msg = vec![0, 1, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        msg.extend_from_slice(&[0, 0, 1, 0, 1]);
        let mut last = HEADER_LEN;
        let pointer = |to: usize| [0xC0 | (to >> 8) as u8, to as u8, 0, 1, 0, 1];
        for _ in 1..questions {
            let here = msg.len();
            msg.extend_from_slice(&pointer(last));
            last = here;
        }
        while msg.len() + 6 <= len {
            msg.extend_from_slice(&pointer(last));
        }
        let count = (msg.len() - HEADER_LEN - 5) / 6 + 1;
        msg[4..6].copy_from_slice(&(count as u16).to_be_bytes());
        msg
    }

    #[test]
    fn pointer_chains_are_cut_short() {
        // As many jumps as a name can have labels: fine.
        let ok = pointer_chain(MAX_JUMPS + 1, 0);
        assert_eq!(extensions(&ok), Ok(Extensions::default()));
        let mut response = ok.clone();
        response[2] |= 0x80;
        assert_eq!(parse_response_addrs(&response), Ok(vec![]));
        // One more is not a name any server writes.
        let too_many = ProtoError::Malformed("DNS name with too many compression pointers");
        assert_eq!(extensions(&pointer_chain(MAX_JUMPS + 2, 0)), Err(too_many.clone()));

        // The longest chain pointers can reach (16 KB), then questions that
        // point at its end, up to 64 KB: walking each one went down the
        // whole chain, about 64 ms of CPU per packet in a release build.
        let worst = pointer_chain((0x3FFF - 17) / 6 + 1, 65_535);
        let started = std::time::Instant::now();
        assert_eq!(extensions(&worst), Err(too_many.clone()));
        let mut clamped = worst.clone();
        assert_eq!(clamp_udp_payload_size(&mut clamped, 1232), Err(too_many));
        // The most work the limit allows: every question of a 64 KB message
        // takes the most jumps there may be.
        let heaviest = pointer_chain(MAX_JUMPS, 65_535);
        assert_eq!(extensions(&heaviest), Ok(Extensions::default()));
        let elapsed = started.elapsed();
        assert!(elapsed < std::time::Duration::from_millis(500), "{elapsed:?}");
    }
}

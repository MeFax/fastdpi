mod common;

use common::hex;
use fastdpi_proto::ProtoError;
use fastdpi_proto::dns::{
    TYPE_A, TYPE_AAAA, TYPE_HTTPS, build_query, parse_header, parse_query, parse_question, parse_response_addrs,
};
use std::net::IpAddr;

/// A response in the shape resolvers send: question for www.example.com,
/// a CNAME to example.com, then A and AAAA for the canonical name, all owner
/// names compressed, plus an EDNS OPT record in the additional section.
fn sample_response() -> Vec<u8> {
    hex("
        1a2b 8180 0001 0003 0000 0001
        03777777 076578616d706c65 03636f6d 00  0001 0001
        c00c 0005 0001 00000e10 0002 c010
        c010 0001 0001 00000e10 0004 5db8d70e
        c010 001c 0001 00000e10 0010 26062800021f cb07 6820 80da af6b 8b2c
        00 0029 04d0 00000000 0000
    ")
}

#[test]
fn response_addresses() {
    let msg = sample_response();
    assert_eq!(parse_header(&msg), Some((0x1a2b, true, 0)));
    let addrs = parse_response_addrs(&msg).unwrap();
    assert_eq!(
        addrs,
        [
            "93.184.215.14".parse::<IpAddr>().unwrap(),
            "2606:2800:21f:cb07:6820:80da:af6b:8b2c".parse::<IpAddr>().unwrap()
        ]
    );
}

#[test]
fn response_truncations() {
    let msg = sample_response();
    // Up to the end of the answer section every cut is a truncation; the
    // additional section is never read.
    let answers_end = msg.len() - 11;
    for cut in 0..answers_end {
        assert_eq!(parse_response_addrs(&msg[..cut]), Err(ProtoError::Truncated), "cut {cut}");
    }
    for cut in answers_end..=msg.len() {
        assert_eq!(parse_response_addrs(&msg[..cut]).unwrap().len(), 2);
    }
}

#[test]
fn malformed_records() {
    let mut msg = sample_response();
    // A record whose rdlength says 5 instead of 4. Layout: header (12),
    // question (21), CNAME record (14), then the A record's compressed name,
    // type, class and TTL (10) before its rdlength.
    let a_rdlen = 12 + 21 + 14 + 10;
    assert_eq!(&msg[a_rdlen..a_rdlen + 2], [0, 4]);
    msg[a_rdlen + 1] = 5;
    assert_eq!(parse_response_addrs(&msg), Err(ProtoError::Malformed("DNS A record")));

    let mut msg = sample_response();
    // Owner name of the CNAME points forward, into itself.
    msg[33 + 1] = 33;
    assert_eq!(parse_response_addrs(&msg), Err(ProtoError::Malformed("DNS compression pointer")));

    let mut msg = sample_response();
    msg[12] = 0x40; // extended label type
    assert_eq!(parse_response_addrs(&msg), Err(ProtoError::Malformed("DNS label type")));
}

#[test]
fn error_responses_have_no_addresses() {
    // NXDOMAIN: rcode 3, no answers.
    let mut msg = build_query(7, "blocked.example", TYPE_A);
    msg[2] = 0x81;
    msg[3] = 0x83;
    assert_eq!(parse_header(&msg), Some((7, true, 3)));
    assert!(parse_response_addrs(&msg).unwrap().is_empty());
}

#[test]
fn query_parsing() {
    let q = build_query(0x4242, "Rutracker.ORG", TYPE_AAAA);
    let parsed = parse_query(&q).unwrap();
    assert_eq!(
        (parsed.id, parsed.qname.as_str(), parsed.qtype, parsed.qclass),
        (0x4242, "rutracker.org", TYPE_AAAA, 1)
    );
    assert_eq!(parsed.flags & 0x0100, 0x0100, "RD");

    // dig-style query with an EDNS OPT record after the question.
    let dig = hex("
        b2f1 0120 0001 0000 0000 0001
        06676f6f676c65 03636f6d 00 0041 0001
        00 0029 04d0 00000000 000c 000a 0008 0123456789abcdef
    ");
    let parsed = parse_query(&dig).unwrap();
    assert_eq!((parsed.qname.as_str(), parsed.qtype), ("google.com", TYPE_HTTPS));

    assert_eq!(parse_query(&sample_response()), Err(ProtoError::NotMatching("DNS query")));
    let mut no_question = q.clone();
    no_question[5] = 0;
    assert!(matches!(parse_query(&no_question), Err(ProtoError::Malformed(_))));
    assert_eq!(parse_header(&q[..11]), None);
}

#[test]
fn query_truncations() {
    let q = build_query(1, "www.example.com", TYPE_A);
    for cut in 0..q.len() {
        assert_eq!(parse_query(&q[..cut]), Err(ProtoError::Truncated), "cut {cut}");
    }
}

#[test]
fn overlong_names_are_rejected() {
    // 5 labels of 63 bytes = 320 bytes on the wire.
    let mut q = vec![0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    for _ in 0..5 {
        q.push(63);
        q.extend_from_slice(&[b'a'; 63]);
    }
    q.extend_from_slice(&[0, 0, 1, 0, 1]);
    assert_eq!(parse_query(&q), Err(ProtoError::Malformed("DNS name too long")));
}

/// A response echoes the question of its query; parse_question reads it
/// from both, where parse_query takes queries only.
#[test]
fn questions_of_queries_and_responses() {
    let query = build_query(0x1a2b, "WWW.Example.com", TYPE_AAAA);
    let response = sample_response();
    let asked = parse_question(&query).unwrap();
    assert_eq!(parse_query(&query).unwrap(), asked);
    assert_eq!((asked.qname.as_str(), asked.qtype, asked.qclass), ("www.example.com", TYPE_AAAA, 1));
    let answered = parse_question(&response).unwrap();
    assert_eq!((answered.qname.as_str(), answered.qtype), ("www.example.com", TYPE_A));
    assert!(matches!(parse_query(&response), Err(ProtoError::NotMatching(_))));
    assert_eq!(parse_question(&response[..12]), Err(ProtoError::Truncated));
}

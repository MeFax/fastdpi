//! Parsing: builder round trips, header decoding, extension headers,
//! fragments and malformed input.

mod common;

use common::*;
use fastdpi_packet::{
    FlowKey, IpVersion, Packet, PacketError, TcpFlags, TcpPacketBuilder, Transport,
    UdpPacketBuilder, parse,
};
use std::net::IpAddr;

#[test]
fn tcp_v4_round_trip() {
    let p = TcpPacketBuilder::new(sa(V4_SRC), sa(V4_DST))
        .seq(0xDEAD_BEEF)
        .ack(0x0102_0304)
        .flags(TcpFlags(TcpFlags::SYN | TcpFlags::ACK))
        .window(1234)
        .ttl(77)
        .ip_id(0xBEEF)
        .options(vec![2, 4, 5, 0xb4])
        .payload(payload(100))
        .build();
    let i = p.info();
    assert_eq!(i.version, IpVersion::V4);
    assert_eq!(i.ip_header_len, 20);
    assert_eq!(i.protocol, 6);
    assert_eq!(i.ttl, 77);
    assert_eq!(i.ip_id, 0xBEEF);
    assert!(!i.is_fragment);
    assert_eq!(p.src(), sa(V4_SRC));
    assert_eq!(p.dst(), sa(V4_DST));
    let h = p.tcp().copied().expect("tcp");
    assert_eq!(h.seq, 0xDEAD_BEEF);
    assert_eq!(h.ack, 0x0102_0304);
    assert_eq!(h.flags, TcpFlags(TcpFlags::SYN | TcpFlags::ACK));
    assert!(h.flags.syn() && h.flags.ack() && !h.flags.fin());
    assert_eq!(h.window, 1234);
    assert_eq!(h.urgent, 0);
    assert_eq!(h.header_len, 24);
    assert_eq!(i.transport_offset, 20);
    assert_eq!(i.payload_offset, 44);
    assert_eq!(i.payload_len, 100);
    assert_eq!(i.total_len, 144);
    assert_eq!(p.len(), 144);
    assert_eq!(p.payload(), payload(100).as_slice());
    assert!(i.is_tcp() && !i.is_udp());
    assert!(p.verify_checksums());
    assert_consistent(&p);
}

#[test]
fn tcp_v6_round_trip() {
    let p = TcpPacketBuilder::new(sa(V6_SRC), sa(V6_DST))
        .ttl(9)
        .payload(payload(33))
        .build();
    let i = p.info();
    assert_eq!(i.version, IpVersion::V6);
    assert_eq!(i.ip_header_len, 40);
    assert_eq!(i.ttl, 9);
    assert_eq!(i.ip_id, 0);
    assert_eq!(i.total_len, 40 + 20 + 33);
    assert_eq!(p.src(), sa(V6_SRC));
    assert_eq!(p.dst(), sa(V6_DST));
    assert_eq!(p.payload(), payload(33).as_slice());
    assert_eq!(&p.as_bytes()[..4], &[0x60, 0, 0, 0]);
    assert!(p.verify_checksums());
    assert_consistent(&p);
}

#[test]
fn udp_round_trips() {
    for v6 in [false, true] {
        let p = udp(v6, 17);
        let i = p.info();
        assert_eq!(i.transport, Transport::Udp { length: 25 });
        assert_eq!(i.protocol, 17);
        assert_eq!(i.payload_len, 17);
        assert_eq!(p.payload(), payload(17).as_slice());
        assert!(i.is_udp() && p.tcp().is_none());
        assert!(p.verify_checksums());
        assert_consistent(&p);
    }
}

#[test]
fn empty_payloads() {
    for p in samples(0) {
        assert_eq!(p.info().payload_len, 0);
        assert!(p.payload().is_empty());
        assert!(p.verify_checksums());
        assert_consistent(&p);
    }
}

#[test]
fn trailing_bytes_are_ignored() {
    let p = tcp(false, 10);
    let mut bytes = p.as_bytes().to_vec();
    bytes.extend_from_slice(&[0xAA; 13]);
    let info = parse(&bytes).unwrap();
    assert_eq!(info.total_len, p.len());
    assert_eq!(info.payload_len, 10);
    let q = Packet::parse(bytes).unwrap();
    assert_eq!(q.len(), p.len());
    assert_eq!(q, p);
}

#[test]
fn version_and_truncation_errors() {
    assert_eq!(parse(&[]), Err(PacketError::Truncated));
    assert_eq!(parse(&[0x50; 40]), Err(PacketError::UnsupportedVersion(5)));
    assert_eq!(parse(&[0x00]), Err(PacketError::UnsupportedVersion(0)));
    assert_eq!(parse(&[0x45; 19]), Err(PacketError::Truncated));
    assert_eq!(parse(&[0x60; 39]), Err(PacketError::Truncated));

    let p = tcp(false, 10);
    let b = p.as_bytes();
    assert_eq!(parse(&b[..b.len() - 1]), Err(PacketError::Truncated));

    let p6 = tcp(true, 10);
    let b6 = p6.as_bytes();
    assert_eq!(parse(&b6[..b6.len() - 1]), Err(PacketError::Truncated));
}

#[test]
fn ipv4_header_errors() {
    let p = tcp(false, 10);
    let mut b = p.as_bytes().to_vec();
    b[0] = 0x44; // IHL 4
    assert!(matches!(parse(&b), Err(PacketError::Malformed(_))));

    let mut b = p.as_bytes().to_vec();
    b[2..4].copy_from_slice(&19u16.to_be_bytes());
    assert!(matches!(parse(&b), Err(PacketError::Malformed(_))));

    let mut b = p.as_bytes().to_vec();
    b[0] = 0x4F; // IHL 15 = 60 bytes, more than the 50-byte packet holds
    b[2..4].copy_from_slice(&50u16.to_be_bytes());
    assert!(matches!(parse(&b), Err(PacketError::Malformed(_))));

    let mut b = p.as_bytes().to_vec();
    b[2..4].copy_from_slice(&u16::MAX.to_be_bytes());
    assert_eq!(parse(&b), Err(PacketError::Truncated));
}

#[test]
fn ipv4_options_are_skipped() {
    // Insert 8 bytes of options (NOP x4 + EOL padding) into the header.
    let p = tcp(false, 5);
    let b = p.as_bytes();
    let mut out = b[..20].to_vec();
    out.extend_from_slice(&[1, 1, 1, 1, 0, 0, 0, 0]);
    out.extend_from_slice(&b[20..]);
    out[0] = 0x47;
    let total = out.len() as u16;
    out[2..4].copy_from_slice(&total.to_be_bytes());
    let mut q = Packet::parse(out).unwrap();
    assert_eq!(q.info().ip_header_len, 28);
    assert_eq!(q.info().transport_offset, 28);
    assert_eq!(q.payload(), payload(5).as_slice());
    q.recompute_checksums();
    assert!(q.verify_checksums());
}

#[test]
fn tcp_header_errors() {
    let p = tcp(false, 10);
    let mut b = p.as_bytes().to_vec();
    b[20 + 12] = 0x40; // data offset 4
    assert!(matches!(parse(&b), Err(PacketError::Malformed(_))));

    let mut b = p.as_bytes().to_vec();
    b[20 + 12] = 0xF0; // 60-byte header, packet only has 30 bytes of TCP
    assert_eq!(parse(&b), Err(PacketError::Truncated));

    // IP payload too short for the fixed TCP header.
    let mut b = p.as_bytes()[..30].to_vec();
    b[2..4].copy_from_slice(&30u16.to_be_bytes());
    assert_eq!(parse(&b), Err(PacketError::Truncated));
}

#[test]
fn udp_header_errors_and_length_rules() {
    let p = udp(false, 10);
    let mut b = p.as_bytes().to_vec();
    b[24..26].copy_from_slice(&7u16.to_be_bytes());
    assert!(matches!(parse(&b), Err(PacketError::Malformed(_))));

    let mut b = p.as_bytes().to_vec();
    b[24..26].copy_from_slice(&19u16.to_be_bytes());
    assert_eq!(parse(&b), Err(PacketError::Truncated));

    let mut b = p.as_bytes()[..26].to_vec();
    b[2..4].copy_from_slice(&26u16.to_be_bytes());
    assert_eq!(parse(&b), Err(PacketError::Truncated));

    // UDP length shorter than the IP payload: the UDP length wins.
    let mut b = p.as_bytes().to_vec();
    b[24..26].copy_from_slice(&12u16.to_be_bytes());
    let i = parse(&b).unwrap();
    assert_eq!(i.payload_len, 4);
    assert_eq!(i.transport, Transport::Udp { length: 12 });
    assert_eq!(i.total_len, b.len());
    let mut q = Packet::parse(b).unwrap();
    q.recompute_checksums();
    assert!(q.verify_checksums());
    assert_eq!(q.payload(), &payload(10)[..4]);
}

#[test]
fn ipv4_fragments_are_detected() {
    let p = tcp(false, 40);

    // First fragment (MF set, offset 0): transport header still decoded.
    let mut b = p.as_bytes().to_vec();
    b[6] = 0x20;
    let i = parse(&b).unwrap();
    assert!(i.is_fragment);
    assert!(i.is_tcp());
    assert_eq!(i.src_port, 51234);
    assert_eq!(i.payload_len, 40);

    // Non-first fragment: no transport header.
    let mut b = p.as_bytes().to_vec();
    b[6..8].copy_from_slice(&0x0003u16.to_be_bytes());
    let i = parse(&b).unwrap();
    assert!(i.is_fragment);
    assert_eq!(i.transport, Transport::Other(6));
    assert_eq!((i.src_port, i.dst_port), (0, 0));
    assert_eq!(i.payload_offset, 20);
    assert_eq!(i.payload_len, b.len() - 20);
    assert_invariants(&i, b.len());

    // First fragment too short to hold the full TCP header: reported as data.
    let mut b = p.as_bytes()[..36].to_vec();
    b[2..4].copy_from_slice(&36u16.to_be_bytes());
    b[6] = 0x20;
    let i = parse(&b).unwrap();
    assert!(i.is_fragment);
    assert_eq!(i.transport, Transport::Other(6));
    assert_eq!(i.payload_len, 16);

    // UDP first fragment: payload is what the fragment carries, the UDP
    // length still describes the whole datagram.
    let u = udp(false, 40);
    let mut b = u.as_bytes()[..20 + 24].to_vec();
    b[2..4].copy_from_slice(&44u16.to_be_bytes());
    b[6] = 0x20;
    let i = parse(&b).unwrap();
    assert_eq!(i.transport, Transport::Udp { length: 48 });
    assert_eq!(i.payload_len, 16);
}

#[test]
fn ipv6_extension_header_chain() {
    let p = tcp(true, 21);
    // HBH (8), Destination Options (16), Routing (8), AH (12).
    let q = with_v6_ext(&p, &[(0, 8), (60, 16), (43, 8), (51, 12)]);
    let i = q.info();
    assert_eq!(i.protocol, 6);
    assert_eq!(i.ip_header_len, 40 + 8 + 16 + 8 + 12);
    assert_eq!(i.transport_offset, i.ip_header_len);
    assert!(!i.is_fragment);
    assert_eq!(i.src_port, 51234);
    assert_eq!(q.payload(), payload(21).as_slice());
    assert!(q.verify_checksums());
    assert_consistent(&q);

    // The checksum does not depend on extension headers.
    assert_eq!(stored_transport_checksum(&q), stored_transport_checksum(&p));
}

#[test]
fn ipv6_extension_header_truncation() {
    let p = with_v6_ext(&tcp(true, 0), &[(0, 8)]);
    let mut b = p.as_bytes().to_vec();
    b[41] = 200; // HBH length now far beyond the packet
    assert_eq!(parse(&b), Err(PacketError::Truncated));

    // Payload length ends inside the extension header.
    let mut b = p.as_bytes().to_vec();
    b[4..6].copy_from_slice(&1u16.to_be_bytes());
    assert_eq!(parse(&b), Err(PacketError::Truncated));
}

#[test]
fn ipv6_fragment_headers_are_detected() {
    let p = with_v6_ext(&tcp(true, 30), &[(44, 8)]);
    let i = p.info();
    assert!(
        i.is_fragment,
        "fragment header marks the packet as fragment"
    );
    assert!(i.is_tcp(), "offset 0: first fragment, transport decoded");
    assert_eq!(i.ip_header_len, 48);

    let mut b = p.as_bytes().to_vec();
    b[42..44].copy_from_slice(&((3u16 << 3) | 1).to_be_bytes());
    let i = parse(&b).unwrap();
    assert!(i.is_fragment);
    assert_eq!(i.transport, Transport::Other(6));
    assert_eq!(i.payload_offset, 48);
    assert_eq!(i.payload_len, b.len() - 48);
    assert_invariants(&i, b.len());
}

#[test]
fn other_protocols() {
    // ICMPv4 echo request.
    let p = udp(false, 12);
    let mut b = p.as_bytes().to_vec();
    b[9] = 1;
    let i = parse(&b).unwrap();
    assert_eq!(i.transport, Transport::Other(1));
    assert_eq!(i.protocol, 1);
    assert_eq!((i.src_port, i.dst_port), (0, 0));
    assert_eq!(i.payload_offset, 20);
    assert_eq!(i.payload_len, 20);
    let mut q = Packet::parse(b).unwrap();
    q.recompute_checksums();
    assert!(q.verify_checksums());

    // IPv6 No Next Header.
    let p = udp(true, 4);
    let mut b = p.as_bytes().to_vec();
    b[6] = 59;
    let i = parse(&b).unwrap();
    assert_eq!(i.transport, Transport::Other(59));
    assert_eq!(i.payload_len, 12);
}

#[test]
fn flow_keys_are_direction_normalized() {
    let p = tcp(false, 0);
    let out = p.flow(true);
    assert_eq!(out.local, sa(V4_SRC));
    assert_eq!(out.remote, sa(V4_DST));
    let reply = TcpPacketBuilder::new(sa(V4_DST), sa(V4_SRC)).build();
    assert_eq!(reply.flow(false), out);
    assert_eq!(FlowKey::from_info(p.info(), true), out);
    assert_eq!(
        out.to_string(),
        "tcp 192.168.1.10:51234 -> 93.184.216.34:443"
    );
    let u = UdpPacketBuilder::new(sa(V6_SRC), sa(V6_DST)).build();
    assert!(
        u.flow(true)
            .to_string()
            .starts_with("udp [2001:db8::1]:51234")
    );
}

#[test]
fn tcp_flags_helpers() {
    let f = TcpFlags(TcpFlags::SYN | TcpFlags::ACK);
    assert_eq!(format!("{f:?}"), "TcpFlags(SA)");
    assert_eq!(format!("{:?}", TcpFlags(0)), "TcpFlags(-)");
    assert_eq!(format!("{:?}", TcpFlags(0xFF)), "TcpFlags(FSRPAUEC)");
    assert_eq!(f.with(TcpFlags::SYN, false), TcpFlags(TcpFlags::ACK));
    assert_eq!(f.with(TcpFlags::FIN, true).0, 0x13);
    assert!(f.contains(TcpFlags::SYN | TcpFlags::ACK));
    assert!(!f.contains(TcpFlags::SYN | TcpFlags::RST));
}

#[test]
fn addresses_are_decoded() {
    let p = udp(true, 0);
    assert_eq!(p.info().src, "2001:db8::1".parse::<IpAddr>().unwrap());
    assert_eq!(
        p.info().dst,
        "2001:4860:4860::8888".parse::<IpAddr>().unwrap()
    );
    let p = udp(false, 0);
    assert_eq!(p.info().src, "192.168.1.10".parse::<IpAddr>().unwrap());
}

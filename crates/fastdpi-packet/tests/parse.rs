mod common;

use common::*;
use fastdpi_packet::{IpVersion, Packet, PacketError, TcpFlags, Transport, parse};
use std::net::IpAddr;

/// Hand-assembled IPv4 TCP SYN with MSS/NOP/WS/NOP/NOP/SACK-permitted
/// options, the shape Windows sends.
fn windows_syn() -> Vec<u8> {
    let mut p = vec![
        0x45, 0x00, 0x00, 0x34, 0x12, 0x34, 0x40, 0x00, 0x80, 0x06, 0x00, 0x00, // ttl 128, tcp
        192, 168, 1, 10, // src
        142, 250, 74, 46, // dst
        0xc3, 0x50, 0x01, 0xbb, // 50000 -> 443
        0x11, 0x22, 0x33, 0x44, // seq
        0x00, 0x00, 0x00, 0x00, // ack
        0x80, 0x02, 0xfa, 0xf0, // doff 8, SYN, window 64240
        0x00, 0x00, 0x00, 0x00, // checksum, urgent
        0x02, 0x04, 0x05, 0xb4, 0x01, 0x03, 0x03, 0x08, 0x01, 0x01, 0x04, 0x02,
    ];
    let ip_sum = !(ones_sum(&p[..20]) as u16);
    p[10..12].copy_from_slice(&ip_sum.to_be_bytes());
    let mut pseudo = p[12..20].to_vec();
    pseudo.extend_from_slice(&[0, 6, 0, 32]);
    let tcp_sum = !(((ones_sum(&pseudo) + ones_sum(&p[20..])) % 0xffff) as u16);
    p[36..38].copy_from_slice(&tcp_sum.to_be_bytes());
    p
}

#[test]
fn parses_windows_syn() {
    let bytes = windows_syn();
    assert!(checksums_ok(&bytes), "test vector itself must be valid");
    let info = parse(&bytes).unwrap();
    assert_eq!(info.version, IpVersion::V4);
    assert_eq!(info.ip_header_len, 20);
    assert_eq!(info.protocol, 6);
    assert_eq!(info.ttl, 128);
    assert_eq!(info.ip_id, 0x1234);
    assert!(!info.is_fragment);
    assert_eq!(info.src, "192.168.1.10".parse::<IpAddr>().unwrap());
    assert_eq!(info.dst, "142.250.74.46".parse::<IpAddr>().unwrap());
    assert_eq!((info.src_port, info.dst_port), (50000, 443));
    let tcp = info.tcp().unwrap();
    assert_eq!(tcp.seq, 0x1122_3344);
    assert_eq!(tcp.flags, TcpFlags(TcpFlags::SYN));
    assert_eq!(tcp.window, 64240);
    assert_eq!(tcp.header_len, 32);
    assert_eq!((info.transport_offset, info.payload_offset, info.payload_len, info.total_len), (20, 52, 0, 52));

    let packet = Packet::from_slice(&bytes).unwrap();
    assert!(packet.verify_checksums());
}

#[test]
fn trailing_bytes_are_ignored_and_truncated_by_packet() {
    let mut bytes = windows_syn();
    bytes.extend_from_slice(&[0xee; 6]); // Ethernet minimum-frame padding
    let info = parse(&bytes).unwrap();
    assert_eq!(info.total_len, 52);
    let packet = Packet::parse(bytes).unwrap();
    assert_eq!(packet.len(), 52);
}

#[test]
fn rejects_impossible_headers() {
    let good = windows_syn();
    assert_eq!(parse(&[]), Err(PacketError::Truncated));
    assert_eq!(parse(&good[..19]), Err(PacketError::Truncated));
    assert_eq!(parse(&good[..51]), Err(PacketError::Truncated));

    let mut bad_version = good.clone();
    bad_version[0] = 0x55;
    assert_eq!(parse(&bad_version), Err(PacketError::UnsupportedVersion(5)));

    let mut short_ihl = good.clone();
    short_ihl[0] = 0x44;
    assert!(matches!(parse(&short_ihl), Err(PacketError::Malformed(_))));

    let mut short_total = good.clone();
    short_total[2..4].copy_from_slice(&10u16.to_be_bytes());
    assert!(matches!(parse(&short_total), Err(PacketError::Malformed(_))));

    let mut bad_offset = good.clone();
    bad_offset[32] = 0x40; // data offset 4
    assert!(matches!(parse(&bad_offset), Err(PacketError::Malformed(_))));

    let mut long_offset = good;
    long_offset[32] = 0xf0; // 60-byte header in a 32-byte segment
    assert_eq!(parse(&long_offset), Err(PacketError::Truncated));
}

#[test]
fn udp_length_rules() {
    let packet = udp4(b"hello");
    let info = *packet.info();
    assert_eq!(info.transport, Transport::Udp { length: 13 });
    assert_eq!(info.payload_len, 5);
    assert_eq!(packet.payload(), b"hello");

    let mut short = packet.as_bytes().to_vec();
    short[24..26].copy_from_slice(&7u16.to_be_bytes());
    assert!(matches!(parse(&short), Err(PacketError::Malformed(_))));

    let mut long = packet.as_bytes().to_vec();
    long[24..26].copy_from_slice(&100u16.to_be_bytes());
    assert_eq!(parse(&long), Err(PacketError::Truncated));

    // A UDP length shorter than the IP payload leaves trailing padding that
    // is not payload.
    let mut padded = packet.as_bytes().to_vec();
    padded[24..26].copy_from_slice(&10u16.to_be_bytes());
    assert_eq!(parse(&padded).unwrap().payload_len, 2);
}

#[test]
fn parses_ipv6_with_extension_headers() {
    let base = tcp6(b"GET / HTTP/1.1\r\n\r\n");
    let bytes = base.as_bytes();
    // Insert hop-by-hop (8 bytes, PadN) and destination options (8 bytes).
    let mut p = bytes[..40].to_vec();
    p[6] = 0; // hop-by-hop
    p.extend_from_slice(&[60, 0, 1, 4, 0, 0, 0, 0]);
    p.extend_from_slice(&[6, 0, 1, 4, 0, 0, 0, 0]);
    p.extend_from_slice(&bytes[40..]);
    let payload_len = (p.len() - 40) as u16;
    p[4..6].copy_from_slice(&payload_len.to_be_bytes());

    let info = parse(&p).unwrap();
    assert_eq!(info.version, IpVersion::V6);
    assert_eq!(info.ip_header_len, 56);
    assert_eq!(info.protocol, 6);
    assert_eq!(info.transport_offset, 56);
    assert_eq!(info.dst_port, 443);
    assert_eq!(&p[info.payload_offset..info.payload_offset + info.payload_len], b"GET / HTTP/1.1\r\n\r\n");
    assert_eq!(info.ttl, 64);
    assert_eq!(info.ip_id, 0);
}

#[test]
fn ipv6_extension_chain_is_bounded() {
    let mut p = vec![0x60, 0, 0, 0, 0, 0, 60, 64];
    p.extend_from_slice(&[0; 32]);
    for _ in 0..20 {
        p.extend_from_slice(&[60, 0, 1, 4, 0, 0, 0, 0]);
    }
    let payload_len = (p.len() - 40) as u16;
    p[4..6].copy_from_slice(&payload_len.to_be_bytes());
    assert!(matches!(parse(&p), Err(PacketError::Malformed(_))));
}

#[test]
fn ipv4_fragments() {
    let packet = tcp4(&pattern(100));
    let [first, second] = packet.ip_fragment(16).unwrap();

    // The first fragment holds only 16 bytes: not enough for the TCP header.
    let info = first.info();
    assert!(info.is_fragment);
    assert_eq!(info.transport, Transport::Other(6));
    assert_eq!(info.src_port, 0);

    let info = second.info();
    assert!(info.is_fragment);
    assert_eq!(info.transport, Transport::Other(6));
    assert_eq!((info.src_port, info.dst_port), (0, 0));
    assert_eq!(info.payload_offset, 20);

    // A first fragment that does contain the TCP header still reports ports.
    let [first, _] = packet.ip_fragment(40).unwrap();
    assert!(first.info().is_tcp());
    assert_eq!(first.info().dst_port, 443);
    assert_eq!(first.payload().len(), 20);
}

#[test]
fn other_protocols_have_no_ports() {
    // ICMP echo request.
    let mut p = vec![0x45, 0, 0, 28, 0, 1, 0, 0, 64, 1, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2];
    p.extend_from_slice(&[8, 0, 0, 0, 0, 1, 0, 1]);
    let info = parse(&p).unwrap();
    assert_eq!(info.transport, Transport::Other(1));
    assert_eq!((info.src_port, info.dst_port), (0, 0));
    assert_eq!((info.payload_offset, info.payload_len), (20, 8));
}

#[test]
fn flow_key_is_direction_normalized() {
    let packet = tcp4(b"x");
    let out = packet.flow(true);
    assert_eq!(out.local, v4("10.0.0.2:50000"));
    assert_eq!(out.remote, v4("93.184.216.34:443"));
    let reply = fastdpi_packet::TcpPacketBuilder::new(v4("93.184.216.34:443"), v4("10.0.0.2:50000")).build();
    assert_eq!(reply.flow(false), out);
    assert_eq!(out.to_string(), "tcp 10.0.0.2:50000 -> 93.184.216.34:443");
}

#[test]
fn builders_produce_valid_packets() {
    for packet in [tcp4(b""), tcp4(&pattern(1400)), tcp6(&pattern(333)), udp4(&pattern(77)), udp6(b"")] {
        assert!(checksums_ok(packet.as_bytes()), "{packet:?}");
        assert!(packet.verify_checksums());
        let reparsed = parse(packet.as_bytes()).unwrap();
        assert_eq!(&reparsed, packet.info());
    }
    let with_options =
        fastdpi_packet::TcpPacketBuilder::new(v4("1.2.3.4:1"), v4("5.6.7.8:2")).options(vec![2, 4, 5, 0xb4, 1]).build();
    assert_eq!(with_options.tcp().unwrap().header_len, 28);
    assert!(checksums_ok(with_options.as_bytes()));
}

#[test]
#[should_panic(expected = "families differ")]
fn builder_rejects_mixed_families() {
    fastdpi_packet::TcpPacketBuilder::new(v4("1.2.3.4:1"), "[::1]:2".parse().unwrap()).build();
}

#[test]
fn tcp_flags_debug() {
    assert_eq!(format!("{:?}", TcpFlags(TcpFlags::SYN | TcpFlags::ACK)), "TcpFlags(SA)");
    assert_eq!(format!("{:?}", TcpFlags(0)), "TcpFlags(-)");
}

/// `packet` (IPv6, no extension headers) with routing header `rh` (next
/// header byte included) after the fixed header and its destination set to
/// `dst`, the transport checksum written for the pseudo-header destination
/// `final_dst`, computed here independently of the crate.
fn with_routing_header(packet: &Packet, rh: &[u8], dst: &str, final_dst: &str) -> Vec<u8> {
    let bytes = packet.as_bytes();
    let mut p = bytes[..40].to_vec();
    let mut rh = rh.to_vec();
    rh[0] = p[6];
    p[6] = 43;
    p[24..40].copy_from_slice(&dst.parse::<std::net::Ipv6Addr>().unwrap().octets());
    p.extend_from_slice(&rh);
    let transport = p.len();
    p.extend_from_slice(&bytes[40..]);
    let payload_len = (p.len() - 40) as u16;
    p[4..6].copy_from_slice(&payload_len.to_be_bytes());
    let checksum_at = transport + if rh[0] == 6 { 16 } else { 6 };
    p[checksum_at..checksum_at + 2].fill(0);
    let mut pseudo = p[8..24].to_vec();
    pseudo.extend_from_slice(&final_dst.parse::<std::net::Ipv6Addr>().unwrap().octets());
    pseudo.extend_from_slice(&((p.len() - transport) as u32).to_be_bytes());
    pseudo.extend_from_slice(&[0, 0, 0, rh[0]]);
    let total = ones_sum(&pseudo) + ones_sum(&p[transport..]);
    let folded = (total & 0xffff) + (total >> 16);
    let folded = (folded & 0xffff) + (folded >> 16);
    p[checksum_at..checksum_at + 2].copy_from_slice(&(!(folded as u16)).to_be_bytes());
    p
}

/// An address as 16 bytes.
fn a6(s: &str) -> [u8; 16] {
    s.parse::<std::net::Ipv6Addr>().unwrap().octets()
}

/// A routing header of `kind` with `segments_left`, then `data` (from the
/// fifth byte on), padded to a multiple of 8 bytes.
fn routing(kind: u8, segments_left: u8, data: &[u8]) -> Vec<u8> {
    let mut rh = vec![0, 0, kind, segments_left];
    rh.extend_from_slice(data);
    rh.resize(rh.len().div_ceil(8) * 8, 0);
    rh[1] = (rh.len() / 8 - 1) as u8;
    rh
}

#[test]
fn ipv6_checksums_use_the_final_destination_of_a_routing_header() {
    // RFC 8200 §8.1: the pseudo-header carries the final destination, which
    // the sender finds in the routing header while segments are left; the
    // fixed header holds the next hop.
    let hop = "2001:db8:ff::1";
    let fin = "2001:db8::1";
    let addresses = |list: &[&str]| -> Vec<u8> {
        let mut data = vec![0; 4]; // reserved
        for a in list {
            data.extend_from_slice(&a6(a));
        }
        data
    };
    // Type 4 (segment routing, RFC 8754): Segment List[0] is the last segment.
    let mut srh = vec![1, 0, 0, 0]; // last entry 1, flags, tag
    srh.extend_from_slice(&a6(fin));
    srh.extend_from_slice(&a6(hop));
    // Type 3 (RPL, RFC 6554): CmprI = CmprE = 8, no padding; the elided
    // first 8 bytes of each address are those of the fixed header's.
    let mut rpl = vec![0x88, 0, 0, 0];
    rpl.extend_from_slice(&a6("2001:db8:ff::9")[8..]);
    rpl.extend_from_slice(&a6("2001:db8:ff::1:2")[8..]);
    let cases = [
        ("type 0", routing(0, 2, &addresses(&["2001:db8:ff::2", fin])), hop, fin),
        ("type 0, one segment done", routing(0, 1, &addresses(&[hop, fin])), "2001:db8:ff::2", fin),
        ("type 2 (mobile IPv6 home address)", routing(2, 1, &addresses(&[fin])), hop, fin),
        ("type 4", routing(4, 1, &srh), hop, fin),
        ("type 3", routing(3, 2, &rpl), hop, "2001:db8:ff::1:2"),
        // Arrived (no segments left): the fixed header's destination.
        ("type 0 at the final destination", routing(0, 0, &addresses(&[hop])), fin, fin),
        ("type 4 at the final destination", routing(4, 0, &srh), fin, fin),
        // A type no node processes is discarded on the way (RFC 8200 §4.4).
        ("unknown type", routing(200, 1, &addresses(&[fin])), hop, hop),
    ];
    for transport in [tcp6(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n"), udp6(&pattern(33))] {
        for (name, rh, dst, final_dst) in &cases {
            let bytes = with_routing_header(&transport, rh, dst, final_dst);
            let packet = Packet::parse(bytes.clone()).unwrap();
            assert_eq!(packet.info().ip_header_len, 40 + rh.len(), "{name}");
            assert!(packet.verify_checksums(), "{name}: a valid checksum fails");
            let mut recomputed = packet.clone();
            recomputed.corrupt_transport_checksum();
            recomputed.recompute_checksums();
            assert_eq!(recomputed.as_bytes(), &bytes[..], "{name}: recomputed differently");
            if packet.info().is_tcp() {
                // The pieces reassembly cuts a combined packet into.
                for (start, end) in [(0, 5), (5, packet.info().payload_len)] {
                    let piece = packet.tcp_segment(start, end).unwrap();
                    let (rh_end, sum_at) = (40 + rh.len(), 40 + rh.len() + 16);
                    let mut stripped = piece.as_bytes()[..40].to_vec();
                    stripped[6] = 6;
                    stripped.extend_from_slice(&piece.as_bytes()[rh_end..]);
                    let payload_len = (stripped.len() - 40) as u16;
                    stripped[4..6].copy_from_slice(&payload_len.to_be_bytes());
                    let expected = with_routing_header(&Packet::parse(stripped).unwrap(), rh, dst, final_dst);
                    assert_eq!(&piece.as_bytes()[sum_at..sum_at + 2], &expected[sum_at..sum_at + 2], "{name}");
                    assert!(piece.verify_checksums(), "{name}: piece {start}..{end}");
                }
            }
        }
    }
}

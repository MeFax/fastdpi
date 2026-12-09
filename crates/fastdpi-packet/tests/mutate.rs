mod common;

use common::*;
use fastdpi_packet::{Packet, PacketError, TcpFlags, TcpPacketBuilder, Transport, parse};

#[test]
fn with_payload_updates_lengths_and_checksums() {
    for original in [tcp4(&pattern(50)), tcp6(&pattern(50)), udp4(&pattern(50)), udp6(&pattern(50))] {
        for len in [0, 1, 7, 200, 1460] {
            let p = original.with_payload(&pattern(len));
            assert_eq!(p.payload(), &pattern(len)[..]);
            assert_eq!(p.len(), original.info().payload_offset + len);
            assert!(checksums_ok(p.as_bytes()), "len {len}: {p:?}");
            assert_eq!(&parse(p.as_bytes()).unwrap(), p.info());
            if let Transport::Udp { length } = p.info().transport {
                assert_eq!(usize::from(length), 8 + len);
            }
            if let (Some(a), Some(b)) = (p.tcp(), original.tcp()) {
                assert_eq!((a.seq, a.flags), (b.seq, b.flags));
            }
        }
    }
}

#[test]
fn tcp_segment_splits_sequence_space() {
    let original = TcpPacketBuilder::new(v4("10.0.0.2:50000"), v4("1.2.3.4:443"))
        .seq(u32::MAX - 5)
        .flags(TcpFlags(TcpFlags::ACK | TcpFlags::PSH | TcpFlags::FIN))
        .payload(pattern(100))
        .build();

    let head = original.tcp_segment(0, 10).unwrap();
    let tail = original.tcp_segment(10, 100).unwrap();
    assert_eq!(head.payload(), &pattern(100)[..10]);
    assert_eq!(tail.payload(), &pattern(100)[10..]);
    assert_eq!(head.tcp().unwrap().seq, u32::MAX - 5);
    assert_eq!(tail.tcp().unwrap().seq, (u32::MAX - 5).wrapping_add(10));
    assert_eq!(head.tcp().unwrap().flags, TcpFlags(TcpFlags::ACK));
    assert_eq!(tail.tcp().unwrap().flags, TcpFlags(TcpFlags::ACK | TcpFlags::PSH | TcpFlags::FIN));
    assert!(checksums_ok(head.as_bytes()));
    assert!(checksums_ok(tail.as_bytes()));

    assert!(matches!(original.tcp_segment(5, 5), Err(PacketError::Invalid(_))));
    assert!(matches!(original.tcp_segment(0, 101), Err(PacketError::Invalid(_))));
    assert!(matches!(udp4(b"abc").tcp_segment(0, 1), Err(PacketError::Invalid(_))));
}

/// `p` with URG and urgent pointer `urgent` (BSD: the offset of the byte
/// after the urgent one).
fn urgent(p: &Packet, urgent: u16) -> Packet {
    let mut bytes = p.as_bytes().to_vec();
    let t = p.info().transport_offset;
    bytes[t + 13] |= TcpFlags::URG;
    bytes[t + 18..t + 20].copy_from_slice(&urgent.to_be_bytes());
    let mut p = Packet::from_slice(&bytes).unwrap();
    p.set_tcp_window(p.tcp().unwrap().window); // checksums
    p
}

#[test]
fn tcp_segments_keep_urg_only_where_the_urgent_byte_is() {
    for original in [tcp4(&pattern(20)), tcp6(&pattern(20))] {
        let check = |pointer: u16, start: usize, end: usize, expected: Option<u16>| {
            let piece = urgent(&original, pointer).tcp_segment(start, end).unwrap();
            let tcp = piece.tcp().unwrap();
            let got = tcp.flags.contains(TcpFlags::URG).then_some(tcp.urgent);
            assert_eq!(got, expected, "pointer {pointer}, piece {start}..{end}");
            if expected.is_none() {
                assert_eq!(tcp.urgent, 0, "pointer {pointer}, piece {start}..{end}");
            }
            assert!(checksums_ok(piece.as_bytes()));
            assert_eq!(&parse(piece.as_bytes()).unwrap(), piece.info());
        };
        // The urgent byte is byte 3 of the payload.
        check(4, 0, 10, Some(4));
        check(4, 10, 20, None);
        check(4, 3, 10, Some(1));
        check(4, 4, 10, None);
        check(4, 0, 3, None);
        check(4, 2, 20, Some(2));
        // The urgent byte is still to come, after the payload: only the
        // last piece says so, still pointing at it.
        check(30, 0, 10, None);
        check(30, 10, 20, Some(20));
        // A zero pointer points at no byte.
        check(0, 0, 20, None);
    }
}

#[test]
fn header_setters_keep_checksums_valid() {
    let mut p = tcp4(&pattern(300));
    p.set_ttl(3);
    p.set_ip_id(0xbeef);
    p.set_tcp_seq(42);
    p.set_tcp_ack(43);
    p.set_tcp_flags(TcpFlags(TcpFlags::RST));
    p.set_tcp_window(7);
    assert!(checksums_ok(p.as_bytes()));
    assert_eq!(&parse(p.as_bytes()).unwrap(), p.info());
    let info = p.info();
    assert_eq!((info.ttl, info.ip_id), (3, 0xbeef));
    let tcp = info.tcp().unwrap();
    assert_eq!((tcp.seq, tcp.ack, tcp.flags, tcp.window), (42, 43, TcpFlags(TcpFlags::RST), 7));

    let mut p6 = tcp6(b"x");
    p6.set_ttl(1);
    p6.set_ip_id(5); // no-op on IPv6
    assert_eq!((p6.info().ttl, p6.info().ip_id), (1, 0));
    assert!(checksums_ok(p6.as_bytes()));

    let mut u = udp4(b"x");
    let before = u.clone();
    u.set_tcp_seq(1);
    u.set_tcp_flags(TcpFlags(TcpFlags::SYN));
    assert_eq!(u, before);
}

#[test]
fn address_rewrites() {
    let mut p = tcp4(b"hello");
    p.set_src(v4("192.0.2.1:1234")).unwrap();
    p.set_dst(v4("198.51.100.7:8443")).unwrap();
    assert_eq!(p.src(), v4("192.0.2.1:1234"));
    assert_eq!(p.dst(), v4("198.51.100.7:8443"));
    assert!(checksums_ok(p.as_bytes()));
    assert_eq!(&parse(p.as_bytes()).unwrap(), p.info());
    assert!(matches!(p.set_src("[::1]:1".parse().unwrap()), Err(PacketError::Invalid(_))));

    let mut u = udp6(b"dns?");
    u.set_dst("[2001:4860:4860::8888]:53".parse().unwrap()).unwrap();
    assert_eq!(u.info().dst_port, 53);
    assert!(checksums_ok(u.as_bytes()));
}

#[test]
fn payload_mut_then_recompute() {
    let mut p = udp4(b"aaaa");
    p.payload_mut().copy_from_slice(b"bbbb");
    assert!(!p.verify_checksums());
    p.recompute_checksums();
    assert!(p.verify_checksums());
    assert!(checksums_ok(p.as_bytes()));
}

#[test]
fn md5_option_grows_header() {
    let mut p = tcp4(&pattern(10));
    p.add_tcp_md5_option().unwrap();
    let tcp = *p.tcp().unwrap();
    assert_eq!(tcp.header_len, 40);
    assert_eq!(p.payload(), &pattern(10)[..]);
    let options = &p.as_bytes()[40..60];
    assert_eq!(&options[..4], &[1, 1, 19, 18]);
    assert!(checksums_ok(p.as_bytes()));
    assert_eq!(&parse(p.as_bytes()).unwrap(), p.info());

    // 40 bytes of options already: 60 + 20 is too much.
    let mut full = TcpPacketBuilder::new(v4("1.1.1.1:1"), v4("2.2.2.2:2")).options(vec![1; 40]).build();
    assert!(matches!(full.add_tcp_md5_option(), Err(PacketError::Invalid(_))));
    assert!(matches!(udp4(b"x").add_tcp_md5_option(), Err(PacketError::Invalid(_))));
}

#[test]
fn md5_option_is_not_hidden_behind_end_of_options() {
    // MSS then an explicit End-of-Option-List with padding.
    let mut p =
        TcpPacketBuilder::new(v4("1.1.1.1:1"), v4("2.2.2.2:2")).options(vec![2, 4, 5, 0xb4, 0, 0, 0, 0]).build();
    p.add_tcp_md5_option().unwrap();
    let options = &p.as_bytes()[40..p.info().payload_offset];
    assert_eq!(&options[..8], &[2, 4, 5, 0xb4, 1, 1, 1, 1]);
    assert_eq!(&options[8..12], &[1, 1, 19, 18]);
}

#[test]
fn corrupt_checksum_is_always_invalid() {
    for p in [tcp4(&pattern(9)), tcp6(&pattern(9)), udp4(&pattern(9)), udp6(&pattern(9))] {
        // Walk many payloads so the stored checksum takes many values.
        for i in 0..2000u32 {
            let mut q = p.with_payload(&i.to_be_bytes());
            q.corrupt_transport_checksum();
            assert!(!q.verify_checksums(), "{i}");
            assert!(!checksums_ok(q.as_bytes()), "{i}");
            if q.info().is_udp() {
                let t = q.info().transport_offset;
                assert_ne!(&q.as_bytes()[t + 6..t + 8], &[0, 0]);
            }
            // The IP header stays intact so the packet is still routed.
            if q.info().version == fastdpi_packet::IpVersion::V4 {
                assert_eq!(ones_sum(&q.as_bytes()[..20]), 0xffff);
            }
        }
    }
}

#[test]
fn udp_checksum_zero_is_sent_as_ones() {
    // Search for a payload whose computed checksum is zero.
    let base = udp4(b"\0\0");
    let found = (0..=u16::MAX).map(|v| base.with_payload(&v.to_be_bytes())).find(|p| {
        let t = p.info().transport_offset;
        p.as_bytes()[t + 6..t + 8] == [0xff, 0xff]
    });
    let p = found.expect("some 2-byte payload sums to zero");
    assert!(p.verify_checksums());
    assert!(checksums_ok(p.as_bytes()));
}

#[test]
fn try_with_payload_refuses_oversized_packets() {
    let p = tcp4(b"x");
    let huge = vec![0u8; 65535];
    assert!(matches!(p.try_with_payload(&huge), Err(PacketError::Invalid(_))));
    let fits = vec![0u8; 65535 - p.info().payload_offset];
    assert_eq!(p.try_with_payload(&fits).unwrap().len(), 65535);
}

#[test]
fn ipv6_packets_over_65535_bytes_are_handled_without_panics() {
    // The IPv6 payload length leaves out the 40-byte header: the largest
    // packet is 65575 bytes, and WinDivert hands such packets over.
    let p = tcp6(&vec![7u8; 65535 - 20]);
    assert_eq!(p.len(), 65575);
    let same = p.with_payload(p.payload());
    assert_eq!(same, p, "the same payload always fits");
    let head = p.tcp_segment(0, 1).unwrap();
    let tail = p.tcp_segment(1, p.payload().len()).unwrap();
    assert_eq!((head.payload().len(), tail.len()), (1, 65574));
    assert!(head.verify_checksums() && tail.verify_checksums());
    assert!(matches!(p.try_with_payload(&vec![0u8; 65535 - 20 + 1]), Err(PacketError::Invalid(_))));
    // A packet already at the limit has no room for the md5sig option.
    let mut full = p.clone();
    assert!(matches!(full.add_tcp_md5_option(), Err(PacketError::Invalid(_))));
    // Fragments of it are fine too.
    let [a, b] = p.ip_fragment(1000).unwrap();
    assert!(a.len() + b.len() > 65575);
}

#[test]
fn timestamp_option() {
    // NOP NOP TS(kind 8, len 10, TSval 0x01020304, TSecr 5).
    let options = vec![1, 1, 8, 10, 1, 2, 3, 4, 0, 0, 0, 5];
    let mut p =
        TcpPacketBuilder::new(v4("10.0.0.2:1"), v4("1.1.1.1:443")).options(options).payload(b"hi".to_vec()).build();
    assert_eq!(p.tcp_timestamp(), Some(0x0102_0304));
    p.set_tcp_timestamp(7).unwrap();
    assert_eq!(p.tcp_timestamp(), Some(7));
    assert!(checksums_ok(p.as_bytes()));
    let mut plain = tcp4(b"x");
    assert_eq!(plain.tcp_timestamp(), None);
    assert!(plain.set_tcp_timestamp(1).is_err());
    assert_eq!(udp4(b"x").tcp_timestamp(), None);
}

mod common;

use common::*;
use fastdpi_packet::{Packet, PacketError, UdpPacketBuilder, parse};

#[test]
fn ipv4_fragments_reassemble_to_the_original() {
    let original = tcp4(&pattern(200));
    for offset in [8, 16, 23, 24, 100, 208] {
        let [a, b] = original.ip_fragment(offset).unwrap();
        let cut = offset & !7;
        assert_eq!(a.len(), 20 + cut, "offset {offset}");
        for f in [&a, &b] {
            assert!(f.info().is_fragment);
            assert_eq!(f.info().ip_id, original.info().ip_id);
            assert_eq!(ones_sum(&f.as_bytes()[..20]), 0xffff, "header checksum");
            assert!(f.verify_checksums());
        }
        // MF on the first, offset on the second, DF cleared on both.
        assert_eq!(u16::from_be_bytes([a.as_bytes()[6], a.as_bytes()[7]]), 0x2000);
        assert_eq!(u16::from_be_bytes([b.as_bytes()[6], b.as_bytes()[7]]), (cut / 8) as u16);

        let whole = reassemble_v4(&[b.clone(), a.clone()]);
        assert!(checksums_ok(&whole), "offset {offset}");
        assert_eq!(&whole[20..], &original.as_bytes()[20..]);
    }
}

#[test]
fn ipv4_zero_id_is_replaced() {
    let original = UdpPacketBuilder::new(v4("10.0.0.1:1"), v4("10.0.0.2:2")).ip_id(0).payload(pattern(64)).build();
    let [a, b] = original.ip_fragment(32).unwrap();
    assert_ne!(a.info().ip_id, 0);
    assert_eq!(a.info().ip_id, b.info().ip_id);
    assert!(checksums_ok(&reassemble_v4(&[a, b])));
}

#[test]
fn ipv4_options_follow_the_copy_bit() {
    // Header with two options: Record Route (7, not copied) and a copied
    // Security-like option (0x82), each padded to 4 bytes.
    let base = udp4(&pattern(40));
    let bytes = base.as_bytes();
    let options = [7u8, 7, 4, 0, 0, 0, 0, 0x82, 4, 0xaa, 0xbb, 0];
    let mut p = bytes[..20].to_vec();
    p[0] = 0x45 + 3;
    p.extend_from_slice(&options);
    p.extend_from_slice(&bytes[20..]);
    let total = p.len() as u16;
    p[2..4].copy_from_slice(&total.to_be_bytes());
    let mut packet = Packet::parse(p).unwrap();
    packet.recompute_checksums();
    assert_eq!(packet.info().ip_header_len, 32);

    let [a, b] = packet.ip_fragment(16).unwrap();
    assert_eq!(a.info().ip_header_len, 32);
    assert_eq!(b.info().ip_header_len, 24);
    assert_eq!(&b.as_bytes()[20..24], &[0x82, 4, 0xaa, 0xbb]);
    assert_eq!(ones_sum(&b.as_bytes()[..24]), 0xffff);
}

#[test]
fn ipv6_fragments_reassemble_to_the_original() {
    for original in [tcp6(&pattern(300)), udp6(&pattern(300))] {
        let [a, b] = original.ip_fragment(64).unwrap();
        for f in [&a, &b] {
            assert!(f.info().is_fragment);
            assert_eq!(f.as_bytes()[6], 44);
        }
        assert_eq!(a.as_bytes()[43] & 1, 1, "M flag on the first fragment");
        assert_eq!(b.as_bytes()[43] & 1, 0);
        assert_eq!(parse(b.as_bytes()).unwrap().protocol, original.info().protocol);

        let whole = reassemble_v6(&[a, b]);
        assert_eq!(whole, original.as_bytes());
        assert!(checksums_ok(&whole));
    }
}

#[test]
fn ipv6_fragment_header_goes_after_hop_by_hop() {
    let base = udp6(&pattern(64));
    let bytes = base.as_bytes();
    let mut p = bytes[..40].to_vec();
    p[6] = 0;
    p.extend_from_slice(&[17, 0, 1, 4, 0, 0, 0, 0]);
    p.extend_from_slice(&bytes[40..]);
    let payload_len = (p.len() - 40) as u16;
    p[4..6].copy_from_slice(&payload_len.to_be_bytes());
    let packet = Packet::parse(p).unwrap();

    let [a, b] = packet.ip_fragment(24).unwrap();
    for f in [&a, &b] {
        let raw = f.as_bytes();
        assert_eq!(raw[6], 0, "hop-by-hop stays first");
        assert_eq!(raw[40], 44, "hop-by-hop now points at the fragment header");
        assert_eq!(raw[48], 17, "fragment header names UDP");
    }
    assert_eq!(a.len(), 40 + 8 + 8 + 24);
}

#[test]
fn rejects_bad_offsets_and_refragmenting() {
    let p = tcp4(&pattern(10)); // 30 bytes of IP payload
    assert!(matches!(p.ip_fragment(0), Err(PacketError::Invalid(_))));
    assert!(matches!(p.ip_fragment(7), Err(PacketError::Invalid(_))));
    assert!(matches!(p.ip_fragment(24), Err(PacketError::Invalid(_))));
    let [a, _] = p.ip_fragment(16).unwrap();
    assert!(matches!(a.ip_fragment(8), Err(PacketError::Invalid(_))));
}

#[test]
fn mutators_on_fragments_keep_the_ip_header_valid() {
    let [mut a, mut b] = tcp4(&pattern(100)).ip_fragment(48).unwrap();
    a.set_ttl(2);
    b.set_ttl(2);
    a.set_tcp_seq(99);
    assert!(a.verify_checksums() && b.verify_checksums());
    assert!(matches!(a.tcp_segment(0, 1), Err(PacketError::Invalid(_))));
    assert!(matches!(a.add_tcp_md5_option(), Err(PacketError::Invalid(_))));
}

/// `base` (IPv6) with extension headers between its fixed header and the
/// transport: `chain` lists their types and lengths, each naming the next.
fn behind_extension_headers(base: &Packet, chain: &[(u8, usize)]) -> Packet {
    let bytes = base.as_bytes();
    let mut p = bytes[..40].to_vec();
    p[6] = chain.first().map_or(bytes[6], |&(kind, _)| kind);
    for (i, &(kind, len)) in chain.iter().enumerate() {
        let mut header = vec![0u8; len];
        header[0] = chain.get(i + 1).map_or(bytes[6], |&(next, _)| next);
        // Authentication counts 4-byte units past the first 8, the rest
        // 8-byte units.
        header[1] = if kind == 51 { (len / 4 - 2) as u8 } else { (len / 8 - 1) as u8 };
        p.extend_from_slice(&header);
    }
    p.extend_from_slice(&bytes[40..]);
    let payload_len = (p.len() - 40) as u16;
    p[4..6].copy_from_slice(&payload_len.to_be_bytes());
    Packet::parse(p).unwrap()
}

/// The fragmentable part, which `ip_fragment` counts its offset from, starts
/// behind the headers every fragment repeats (RFC 8200 §4.5): Hop-by-Hop
/// Options, a Routing header and the Destination Options in front of it.
/// Destination Options for the final destination and an Authentication
/// header are fragmentable, ahead of the transport header.
#[test]
fn the_fragmentable_part_starts_behind_the_headers_every_fragment_repeats() {
    assert_eq!(tcp4(&pattern(100)).fragmentable_offset(), Some(20));
    let base = tcp6(&pattern(300));
    for (chain, repeated) in [
        (&[][..], 0),
        (&[(0, 8)], 8),
        (&[(60, 8)], 0),
        (&[(51, 24)], 0),
        (&[(0, 8), (60, 16)], 8),
        (&[(60, 8), (43, 8)], 16),
        (&[(0, 8), (60, 8), (43, 8), (60, 8)], 24),
    ] {
        let packet = behind_extension_headers(&base, chain);
        assert_eq!(packet.info().transport_offset, 40 + chain.iter().map(|&(_, len)| len).sum::<usize>());
        let from = packet.fragmentable_offset().unwrap();
        assert_eq!(from, 40 + repeated, "{chain:?}");
        // The first cut behind the transport header, counted from there.
        let header = packet.info().payload_offset - from;
        let at = (header + 7) & !7;
        let [a, b] = packet.ip_fragment(at).unwrap();
        assert_eq!(a.len(), from + 8 + at, "{chain:?}");
        assert!(a.tcp().is_some(), "{chain:?}: the first fragment has TCP's header");
        assert_eq!(a.payload(), &base.payload()[..at - header], "{chain:?}");
        if repeated == 0 {
            assert_eq!(reassemble_v6(&[a, b]), packet.as_bytes(), "{chain:?}");
        }
    }
}

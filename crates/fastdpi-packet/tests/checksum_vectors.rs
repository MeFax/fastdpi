//! Known-answer and differential tests for the checksum helpers.

mod common;

use common::{be16, naive_checksum, sa};
use fastdpi_packet::checksum::{fold, internet_checksum, pseudo_header_sum, sum, update};
use fastdpi_packet::{Packet, SplitMix64, TcpFlags, TcpPacketBuilder, UdpPacketBuilder};

#[test]
fn rfc1071_numerical_example() {
    let data = [0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7];
    assert_eq!(sum(0, &data), 0x2_ddf0);
    assert_eq!(internet_checksum(&data), !0xddf2);
    assert_eq!(internet_checksum(&data), 0x220d);
    // Byte-order independence property (RFC 1071 section 2(B)): the swapped
    // data gives the swapped sum.
    let swapped: Vec<u8> = data.chunks(2).flat_map(|w| [w[1], w[0]]).collect();
    assert_eq!(internet_checksum(&swapped), 0x220d_u16.swap_bytes());
}

#[test]
fn captured_ipv4_header() {
    // Real captured IPv4/UDP header (192.168.0.1 -> 192.168.0.199).
    let header = [
        0x45, 0x00, 0x00, 0x73, 0x00, 0x00, 0x40, 0x00, 0x40, 0x11, 0xb8, 0x61, 0xc0, 0xa8, 0x00,
        0x01, 0xc0, 0xa8, 0x00, 0xc7,
    ];
    assert_eq!(internet_checksum(&header), 0, "valid header sums to zero");
    let mut zeroed = header;
    zeroed[10] = 0;
    zeroed[11] = 0;
    assert_eq!(internet_checksum(&zeroed), 0xb861);
}

/// Vectors computed with an independent (Perl) implementation.
#[test]
fn tcp_syn_ipv4_known_answer() {
    let p = TcpPacketBuilder::new(sa("192.168.1.10:51234"), sa("93.184.216.34:443"))
        .seq(0x1234_5678)
        .flags(TcpFlags(TcpFlags::SYN))
        .window(64240)
        .ttl(128)
        .ip_id(0xabcd)
        .options(vec![
            0x02, 0x04, 0x05, 0xb4, 0x01, 0x03, 0x03, 0x08, 0x01, 0x01, 0x04, 0x02,
        ])
        .build();
    let b = p.as_bytes();
    assert_eq!(b.len(), 52);
    assert_eq!(be16(b, 10), 0x5769, "IPv4 header checksum");
    assert_eq!(be16(b, 20 + 16), 0x4a08, "TCP checksum");
    assert!(p.verify_checksums());
}

#[test]
fn udp_ipv6_known_answer() {
    let p = UdpPacketBuilder::new(sa("[2001:db8::1]:5353"), sa("[2001:4860:4860::8888]:53"))
        .payload(b"fastdpi".to_vec())
        .build();
    assert_eq!(be16(p.as_bytes(), 40 + 6), 0xdc67);
    assert!(p.verify_checksums());
}

#[test]
fn udp_ipv4_known_answer_odd_payload() {
    let p = UdpPacketBuilder::new(sa("10.0.0.1:40000"), sa("8.8.8.8:53"))
        .payload(b"hello".to_vec())
        .build();
    assert_eq!(be16(p.as_bytes(), 20 + 6), 0x057c);
    assert!(p.verify_checksums());
}

#[test]
fn differential_against_naive_implementation() {
    let mut rng = SplitMix64::new(0xC0FFEE);
    for len in 0..600 {
        let mut data = vec![0u8; len];
        rng.fill(&mut data);
        assert_eq!(internet_checksum(&data), naive_checksum(&data), "len {len}");
    }
    // All-ones and all-zeros extremes.
    for len in [0usize, 1, 2, 7, 8, 9, 1500, 65535] {
        assert_eq!(
            internet_checksum(&vec![0xFF; len]),
            naive_checksum(&vec![0xFF; len])
        );
        assert_eq!(
            internet_checksum(&vec![0x00; len]),
            naive_checksum(&vec![0x00; len])
        );
    }
}

#[test]
fn chained_sums_equal_single_sum() {
    let mut rng = SplitMix64::new(7);
    for _ in 0..200 {
        let mut a = vec![0u8; (rng.next_u64() % 64) as usize * 2];
        let mut b = vec![0u8; (rng.next_u64() % 129) as usize];
        rng.fill(&mut a);
        rng.fill(&mut b);
        let joined: Vec<u8> = a.iter().chain(&b).copied().collect();
        assert_eq!(fold(sum(sum(0, &a), &b)), internet_checksum(&joined));
    }
}

#[test]
fn pseudo_header_matches_manual_layout() {
    let src = "10.1.2.3".parse().unwrap();
    let dst = "10.4.5.6".parse().unwrap();
    let manual = [10, 1, 2, 3, 10, 4, 5, 6, 0, 17, 0x01, 0x00];
    assert_eq!(
        fold(pseudo_header_sum(src, dst, 17, 256)),
        internet_checksum(&manual)
    );

    let src6 = "2001:db8::1".parse().unwrap();
    let dst6 = "2001:db8::2".parse().unwrap();
    let mut manual6 = Vec::new();
    manual6.extend_from_slice(
        &"2001:db8::1"
            .parse::<std::net::Ipv6Addr>()
            .unwrap()
            .octets(),
    );
    manual6.extend_from_slice(
        &"2001:db8::2"
            .parse::<std::net::Ipv6Addr>()
            .unwrap()
            .octets(),
    );
    manual6.extend_from_slice(&0x0001_0002u32.to_be_bytes());
    manual6.extend_from_slice(&[0, 0, 0, 6]);
    assert_eq!(
        fold(pseudo_header_sum(src6, dst6, 6, 0x0001_0002)),
        internet_checksum(&manual6)
    );
}

#[test]
fn incremental_update_matches_full_recompute() {
    let mut rng = SplitMix64::new(99);
    for _ in 0..2000 {
        let words = 2 + (rng.next_u64() % 40) as usize;
        let mut data = vec![0u8; words * 2];
        rng.fill(&mut data);
        let before = internet_checksum(&data);
        let at = (rng.next_u64() as usize % words) * 2;
        let n = 2 * (1 + (rng.next_u64() as usize % ((words * 2 - at) / 2).min(8)));
        let old = data[at..at + n].to_vec();
        let mut new = vec![0u8; n];
        rng.fill(&mut new);
        data[at..at + n].copy_from_slice(&new);
        let after = internet_checksum(&data);
        let incremental = update(before, &old, &new);
        // Equal up to the ones-complement equivalence of 0x0000 / 0xFFFF.
        assert!(
            incremental == after
                || (incremental == 0 && after == 0xFFFF)
                || (incremental == 0xFFFF && after == 0),
            "incremental {incremental:#06x} vs full {after:#06x}"
        );
    }
}

#[test]
fn builder_checksums_match_reference() {
    let mut rng = SplitMix64::new(1);
    for len in [0usize, 1, 2, 3, 100, 1399, 1400] {
        let mut data = vec![0u8; len];
        rng.fill(&mut data);
        let p = UdpPacketBuilder::new(sa("1.2.3.4:5"), sa("6.7.8.9:10"))
            .payload(data)
            .build();
        let b = p.as_bytes();
        assert_eq!(naive_checksum(&b[..20]), 0);
        let mut pseudo = b[12..20].to_vec();
        pseudo.extend_from_slice(&[0, 17]);
        pseudo.extend_from_slice(&((b.len() - 20) as u16).to_be_bytes());
        pseudo.extend_from_slice(&b[20..]);
        assert_eq!(naive_checksum(&pseudo), 0);
        assert!(Packet::from_slice(b).unwrap().verify_checksums());
    }
}

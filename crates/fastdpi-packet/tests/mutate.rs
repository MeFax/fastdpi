//! Mutators and constructors keep `info()` in sync and checksums valid.

mod common;

use common::*;
use fastdpi_packet::{
    IpVersion, Packet, PacketError, TcpFlags, TcpPacketBuilder, Transport, UdpPacketBuilder,
};

fn check(p: &Packet) {
    assert!(p.verify_checksums(), "checksums invalid: {p:?}");
    assert_consistent(p);
}

#[test]
fn set_ttl_and_ip_id() {
    for mut p in samples(25) {
        p.set_ttl(3);
        assert_eq!(p.info().ttl, 3);
        check(&p);

        let before = p.as_bytes().to_vec();
        p.set_ip_id(0x7777);
        match p.info().version {
            IpVersion::V4 => {
                assert_eq!(p.info().ip_id, 0x7777);
                assert_eq!(be16(p.as_bytes(), 4), 0x7777);
            }
            IpVersion::V6 => {
                assert_eq!(p.as_bytes(), before.as_slice(), "no-op for IPv6");
                assert_eq!(p.info().ip_id, 0);
            }
        }
        check(&p);
    }
}

#[test]
fn tcp_field_setters() {
    for v6 in [false, true] {
        let mut p = tcp(v6, 50);
        p.set_tcp_seq(0xFFFF_FFF0);
        check(&p);
        p.set_tcp_ack(42);
        check(&p);
        p.set_tcp_flags(TcpFlags(TcpFlags::RST | TcpFlags::ACK));
        check(&p);
        p.set_tcp_window(0);
        check(&p);
        let h = p.tcp().copied().unwrap();
        assert_eq!(h.seq, 0xFFFF_FFF0);
        assert_eq!(h.ack, 42);
        assert_eq!(h.flags, TcpFlags(TcpFlags::RST | TcpFlags::ACK));
        assert_eq!(h.window, 0);
        assert_eq!(h.header_len, 20, "data offset untouched by flag changes");
        assert_eq!(p.payload(), payload(50).as_slice());
    }
}

#[test]
fn tcp_setters_are_noops_for_udp() {
    for v6 in [false, true] {
        let mut p = udp(v6, 10);
        let before = p.clone();
        p.set_tcp_seq(1);
        p.set_tcp_ack(1);
        p.set_tcp_flags(TcpFlags(0xFF));
        p.set_tcp_window(1);
        assert_eq!(p, before);
    }
}

#[test]
fn set_src_and_dst() {
    let mut p = tcp(false, 10);
    p.set_src(sa("1.2.3.4:1111")).unwrap();
    p.set_dst(sa("5.6.7.8:2222")).unwrap();
    assert_eq!(p.src(), sa("1.2.3.4:1111"));
    assert_eq!(p.dst(), sa("5.6.7.8:2222"));
    check(&p);

    let mut p = udp(true, 10);
    p.set_src(sa("[fe80::1]:53")).unwrap();
    p.set_dst(sa("[fe80::2]:54")).unwrap();
    assert_eq!(p.src(), sa("[fe80::1]:53"));
    assert_eq!(p.dst(), sa("[fe80::2]:54"));
    check(&p);

    // Family mismatch is rejected and leaves the packet untouched.
    let mut p = tcp(false, 10);
    let before = p.clone();
    assert!(matches!(
        p.set_src(sa("[::1]:1")),
        Err(PacketError::Invalid(_))
    ));
    assert!(matches!(
        p.set_dst(sa("[::1]:1")),
        Err(PacketError::Invalid(_))
    ));
    assert_eq!(p, before);
    let mut p6 = tcp(true, 10);
    assert!(matches!(
        p6.set_dst(sa("1.1.1.1:1")),
        Err(PacketError::Invalid(_))
    ));

    // Port is ignored for protocols without ports.
    let mut b = udp(false, 12).into_bytes();
    b[9] = 1; // ICMP
    let original = b.clone();
    let mut icmp = Packet::parse(b).unwrap();
    icmp.set_dst(sa("9.9.9.9:999")).unwrap();
    assert_eq!(icmp.dst(), sa("9.9.9.9:0"));
    assert_eq!(
        &icmp.as_bytes()[20..],
        &original[20..],
        "ICMP body untouched"
    );
    check(&icmp);
}

#[test]
fn with_payload_updates_lengths() {
    for p in samples(30) {
        for len in [0usize, 1, 29, 30, 31, 1000] {
            let new = payload(len + 3);
            let q = p.with_payload(&new);
            assert_eq!(q.payload(), new.as_slice());
            assert_eq!(q.info().payload_len, new.len());
            assert_eq!(q.info().total_len, p.info().payload_offset + new.len());
            if let Transport::Udp { length } = q.info().transport {
                assert_eq!(usize::from(length), 8 + new.len());
            }
            if let (Some(a), Some(b)) = (p.tcp(), q.tcp()) {
                assert_eq!(
                    (a.seq, a.flags, a.header_len),
                    (b.seq, b.flags, b.header_len)
                );
            }
            assert_eq!(q.info().ip_id, p.info().ip_id);
            check(&q);
        }
    }
}

#[test]
fn with_payload_keeps_tcp_options() {
    let p = TcpPacketBuilder::new(sa(V4_SRC), sa(V4_DST))
        .options(vec![2, 4, 5, 0xb4])
        .payload(payload(5))
        .build();
    let q = p.with_payload(b"abc");
    assert_eq!(&q.as_bytes()[40..44], &[2, 4, 5, 0xb4]);
    assert_eq!(q.tcp().unwrap().header_len, 24);
    check(&q);
}

#[test]
fn with_payload_truncates_to_ip_limit() {
    let big = vec![0x5A; 70_000];
    let q = tcp(false, 0).with_payload(&big);
    assert_eq!(q.len(), 65_535);
    assert_eq!(q.info().payload_len, 65_535 - 40);
    check(&q);

    let q = udp(true, 0).with_payload(&big);
    assert_eq!(q.len(), 40 + 65_535);
    assert_eq!(q.info().transport, Transport::Udp { length: 65_535 });
    check(&q);
}

#[test]
fn tcp_segment_errors() {
    let p = tcp(false, 10);
    assert!(matches!(p.tcp_segment(5, 5), Err(PacketError::Invalid(_))));
    assert!(matches!(p.tcp_segment(6, 5), Err(PacketError::Invalid(_))));
    assert!(matches!(p.tcp_segment(0, 11), Err(PacketError::Invalid(_))));
    assert!(matches!(
        tcp(false, 0).tcp_segment(0, 0),
        Err(PacketError::Invalid(_))
    ));
    assert!(matches!(
        udp(false, 10).tcp_segment(0, 5),
        Err(PacketError::Invalid(_))
    ));
}

#[test]
fn segmentation_reassembles_with_correct_seq() {
    for v6 in [false, true] {
        let data = payload(1000);
        let base_seq = 0xFFFF_FE00; // wraps inside the payload
        let flags = TcpFlags(TcpFlags::ACK | TcpFlags::PSH | TcpFlags::FIN);
        let (s, d) = if v6 {
            (V6_SRC, V6_DST)
        } else {
            (V4_SRC, V4_DST)
        };
        let p = TcpPacketBuilder::new(sa(s), sa(d))
            .seq(base_seq)
            .flags(flags)
            .ip_id(999)
            .options(vec![1, 1, 8, 10, 0, 0, 0, 1, 0, 0, 0, 2])
            .payload(data.clone())
            .build();
        for n in [1usize, 2, 3, 7, 10, 1000] {
            // Uneven cut points.
            let mut cuts: Vec<usize> = (0..=n).map(|i| i * data.len() / n).collect();
            if n > 2 && cuts[1] + 1 < cuts[2] {
                cuts[1] += 1;
            }
            let mut rebuilt = Vec::new();
            for (k, w) in cuts.windows(2).enumerate() {
                let seg = p.tcp_segment(w[0], w[1]).unwrap();
                let h = seg.tcp().copied().unwrap();
                assert_eq!(h.seq, base_seq.wrapping_add(w[0] as u32));
                assert_eq!(seg.info().ip_id, p.info().ip_id);
                assert_eq!(h.header_len, p.tcp().unwrap().header_len);
                let last = k == n - 1;
                assert_eq!(h.flags.fin(), last, "FIN only on the last segment");
                assert_eq!(h.flags.psh(), last, "PSH only on the last segment");
                assert!(h.flags.ack());
                // Expected position derived from the sequence number.
                let rel = h.seq.wrapping_sub(base_seq) as usize;
                assert_eq!(rel, rebuilt.len());
                rebuilt.extend_from_slice(seg.payload());
                check(&seg);
            }
            assert_eq!(rebuilt, data, "{n} segments");
        }
    }
}

#[test]
fn md5_option_grows_header() {
    for v6 in [false, true] {
        let mut p = tcp(v6, 12);
        let before = p.clone();
        p.add_tcp_md5_option().unwrap();
        check(&p);
        let t = p.info().transport_offset;
        let h = p.tcp().copied().unwrap();
        assert_eq!(h.header_len, 40);
        assert_eq!(p.as_bytes()[t + 12] >> 4, 10);
        assert_eq!(&p.as_bytes()[t + 20..t + 22], &[19, 18]);
        assert_eq!(&p.as_bytes()[t + 38..t + 40], &[1, 1]);
        assert_eq!(p.len(), before.len() + 20);
        assert_eq!(p.payload(), before.payload());
        assert_eq!(h.seq, before.tcp().unwrap().seq);

        p.add_tcp_md5_option().unwrap();
        assert_eq!(p.tcp().unwrap().header_len, 60);
        check(&p);

        let full = p.clone();
        assert!(matches!(
            p.add_tcp_md5_option(),
            Err(PacketError::Invalid(_))
        ));
        assert_eq!(p, full, "failed call leaves the packet unchanged");
    }
}

#[test]
fn md5_option_goes_before_end_of_option_list() {
    // MSS, then EOL + padding.
    let mut p = TcpPacketBuilder::new(sa(V4_SRC), sa(V4_DST))
        .options(vec![2, 4, 5, 0xb4, 0, 0, 0, 0])
        .payload(payload(3))
        .build();
    p.add_tcp_md5_option().unwrap();
    let opts = &p.as_bytes()[40..20 + p.tcp().unwrap().header_len];
    assert_eq!(&opts[..4], &[2, 4, 5, 0xb4]);
    assert_eq!(&opts[4..6], &[19, 18]);
    assert_eq!(&opts[22..24], &[1, 1]);
    assert_eq!(&opts[24..], &[0, 0, 0, 0]);
    check(&p);
}

#[test]
fn md5_option_rejected_for_large_headers_and_udp() {
    let mut p = TcpPacketBuilder::new(sa(V4_SRC), sa(V4_DST))
        .options(vec![1; 24])
        .build();
    assert!(matches!(
        p.add_tcp_md5_option(),
        Err(PacketError::Invalid(_))
    ));
    let mut u = udp(false, 4);
    assert!(matches!(
        u.add_tcp_md5_option(),
        Err(PacketError::Invalid(_))
    ));
}

#[test]
fn md5_digest_is_pseudo_random() {
    let mut a = tcp(false, 0);
    let mut b = tcp(false, 0);
    a.add_tcp_md5_option().unwrap();
    b.add_tcp_md5_option().unwrap();
    assert_ne!(&a.as_bytes()[42..58], &b.as_bytes()[42..58]);
}

#[test]
fn corrupt_checksum_is_invalid_and_recoverable() {
    for mut p in samples(40) {
        let good = p.clone();
        p.corrupt_transport_checksum();
        assert!(!p.verify_checksums());
        if p.info().version == IpVersion::V4 {
            assert_eq!(
                naive_checksum(&p.as_bytes()[..20]),
                0,
                "IP header checksum untouched"
            );
        }
        if p.info().is_udp() {
            assert_ne!(stored_transport_checksum(&p), 0);
        }
        let t = good.info().transport_offset;
        let field = if good.info().is_tcp() { t + 16 } else { t + 6 };
        assert_eq!(p.len(), good.len());
        let changed: Vec<usize> = (0..p.len())
            .filter(|&i| p.as_bytes()[i] != good.as_bytes()[i])
            .collect();
        assert!(!changed.is_empty());
        assert!(
            changed.iter().all(|&i| i == field || i == field + 1),
            "only the checksum changes"
        );
        // Deterministic.
        let mut again = good.clone();
        again.corrupt_transport_checksum();
        assert_eq!(again, p);
        p.recompute_checksums();
        assert_eq!(p, good);
    }
}

/// Forces the correct UDP checksum to `target` by adjusting the first two
/// payload bytes.
fn udp_with_checksum(v6: bool, target: u16) -> Packet {
    let mut p = udp(v6, 10);
    p.payload_mut()[..2].copy_from_slice(&[0, 0]);
    p.recompute_checksums();
    let c0 = stored_transport_checksum(&p);
    let c0 = if c0 == 0xFFFF { 0 } else { c0 };
    // checksum = ~(S + w); want ~(S + w) == target, S = ~c0 => w = ~target - ~c0.
    let mut w = u32::from(!target) + u32::from(c0);
    w = (w & 0xFFFF) + (w >> 16);
    p.payload_mut()[..2].copy_from_slice(&(w as u16).to_be_bytes());
    p.recompute_checksums();
    p
}

#[test]
fn corrupt_udp_never_yields_zero() {
    for v6 in [false, true] {
        for target in [0x5555u16, 0xAAAA, 0xFFFF, 0x0001, 0xFFFE] {
            let mut p = udp_with_checksum(v6, target);
            assert!(p.verify_checksums());
            if target != 0xFFFF {
                assert_eq!(stored_transport_checksum(&p), target);
            }
            p.corrupt_transport_checksum();
            assert_ne!(stored_transport_checksum(&p), 0, "target {target:#06x}");
            assert!(!p.verify_checksums(), "target {target:#06x}");
        }
    }
}

#[test]
fn udp_zero_checksum_rules() {
    let mut p = udp_with_checksum(false, 0xFFFF);
    // A computed checksum of 0 is transmitted as 0xFFFF.
    assert_eq!(stored_transport_checksum(&p), 0xFFFF);
    assert!(p.verify_checksums());
    p.payload_mut()[5] ^= 1;
    let t = p.info().transport_offset;
    let mut b = p.into_bytes();
    b[t + 6] = 0;
    b[t + 7] = 0;
    let v4 = Packet::parse(b).unwrap();
    assert!(
        v4.verify_checksums(),
        "IPv4 UDP checksum 0 means no checksum"
    );

    let p6 = udp(true, 3);
    let mut b = p6.into_bytes();
    b[46] = 0;
    b[47] = 0;
    let v6 = Packet::parse(b).unwrap();
    assert!(!v6.verify_checksums(), "IPv6 UDP checksum is mandatory");
}

#[test]
fn payload_mut_then_recompute() {
    for mut p in samples(64) {
        p.payload_mut().iter_mut().for_each(|b| *b = !*b);
        assert!(!p.verify_checksums());
        p.recompute_checksums();
        check(&p);
    }
}

#[test]
fn recompute_repairs_garbage_checksums() {
    for p in samples(9) {
        let mut b = p.as_bytes().to_vec();
        let t = p.info().transport_offset;
        let f = if p.info().is_tcp() { t + 16 } else { t + 6 };
        b[f] ^= 0x3C;
        if p.info().version == IpVersion::V4 {
            b[10] ^= 0x81;
        }
        let mut q = Packet::parse(b).unwrap();
        assert!(!q.verify_checksums());
        q.recompute_checksums();
        assert_eq!(q, p);
    }
}

#[test]
fn builders_default_values() {
    let p = TcpPacketBuilder::new(sa(V4_SRC), sa(V4_DST)).build();
    let h = p.tcp().copied().unwrap();
    assert_eq!(h.flags, TcpFlags(TcpFlags::ACK | TcpFlags::PSH));
    assert_eq!(h.window, 64240);
    assert_eq!((h.seq, h.ack), (0, 0));
    assert_eq!(p.info().ttl, 64);
    assert_eq!(p.info().ip_id, 1);
    let u = UdpPacketBuilder::new(sa(V4_SRC), sa(V4_DST))
        .ttl(5)
        .ip_id(6)
        .build();
    assert_eq!((u.info().ttl, u.info().ip_id), (5, 6));
    assert_eq!(u.info().transport, Transport::Udp { length: 8 });
}

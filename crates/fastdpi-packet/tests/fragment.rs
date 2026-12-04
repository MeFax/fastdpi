//! IP fragmentation: header fields, reassembly, checksums and mutators that
//! operate on fragments.

mod common;

use common::*;
use fastdpi_packet::{Packet, PacketError, TcpFlags, TcpPacketBuilder, Transport};

fn check_fragment(f: &Packet) {
    assert!(f.info().is_fragment);
    assert!(f.verify_checksums(), "IPv4 header checksum of fragment");
    assert_consistent(f);
}

fn frag_field(f: &Packet) -> u16 {
    be16(f.as_bytes(), 6)
}

#[test]
fn ipv4_fragments_reassemble() {
    for p in [tcp(false, 200), udp(false, 211)] {
        let ip_payload = p.len() - 20;
        for requested in [8usize, 15, 16, 20, 24, 100, ip_payload - 8] {
            let off = requested & !7;
            let [f1, f2] = p.ip_fragment(requested).unwrap();
            check_fragment(&f1);
            check_fragment(&f2);

            assert_eq!(f1.len(), 20 + off);
            assert_eq!(f2.len(), 20 + ip_payload - off);
            assert_eq!(frag_field(&f1), 0x2000, "MF set, DF cleared, offset 0");
            assert_eq!(
                frag_field(&f2),
                (off / 8) as u16,
                "MF clear, offset in 8-byte units"
            );
            assert_eq!(f1.info().ip_id, p.info().ip_id);
            assert_eq!(f2.info().ip_id, p.info().ip_id);
            assert_eq!(f1.info().ttl, p.info().ttl);
            assert_eq!(f2.info().transport, Transport::Other(p.info().protocol));

            let header_fits = off >= if p.info().is_tcp() { 20 } else { 8 };
            assert_eq!(
                !matches!(f1.info().transport, Transport::Other(_)),
                header_fits
            );

            for order in [[&f1, &f2], [&f2, &f1]] {
                let frags = [order[0].clone(), order[1].clone()];
                let whole = Packet::parse(reassemble_v4(&frags)).unwrap();
                assert!(!whole.info().is_fragment);
                assert!(whole.verify_checksums(), "reassembled transport checksum");
                assert_eq!(&whole.as_bytes()[20..], &p.as_bytes()[20..]);
                assert_eq!(whole.payload(), p.payload());
            }
        }
    }
}

#[test]
fn ipv4_fragmentation_fixes_stale_transport_checksum() {
    for mut p in [tcp(false, 64), udp(false, 64)] {
        // Simulate checksum offload: payload changed, checksum not updated.
        p.payload_mut()[0] ^= 0xFF;
        assert!(!p.verify_checksums());
        let frags = p.ip_fragment(16).unwrap();
        let whole = Packet::parse(reassemble_v4(&frags)).unwrap();
        assert!(whole.verify_checksums());
        assert_eq!(whole.payload(), p.payload());
    }
}

#[test]
fn ipv4_zero_id_gets_nonzero_id() {
    let p = TcpPacketBuilder::new(sa(V4_SRC), sa(V4_DST))
        .ip_id(0)
        .payload(payload(50))
        .build();
    let [f1, f2] = p.ip_fragment(24).unwrap();
    assert_ne!(f1.info().ip_id, 0);
    assert_eq!(f1.info().ip_id, f2.info().ip_id);
}

#[test]
fn ipv4_options_in_fragments() {
    let p = tcp(false, 64);
    let b = p.as_bytes();
    // Router Alert (copied flag set) + Record Route (not copied) + EOL padding.
    let options = [0x94, 4, 0, 0, 7, 7, 4, 0, 0, 0, 0, 0];
    let mut raw = b[..20].to_vec();
    raw.extend_from_slice(&options);
    raw.extend_from_slice(&b[20..]);
    raw[0] = 0x48;
    let total = raw.len() as u16;
    raw[2..4].copy_from_slice(&total.to_be_bytes());
    let mut with_opts = Packet::parse(raw).unwrap();
    with_opts.recompute_checksums();
    assert!(with_opts.verify_checksums());

    let [f1, f2] = with_opts.ip_fragment(40).unwrap();
    assert_eq!(
        f1.info().ip_header_len,
        32,
        "first fragment keeps every option"
    );
    assert_eq!(&f1.as_bytes()[20..32], &options);
    assert_eq!(
        f2.info().ip_header_len,
        24,
        "second fragment keeps copied options only"
    );
    assert_eq!(&f2.as_bytes()[20..24], &[0x94, 4, 0, 0]);
    check_fragment(&f1);
    check_fragment(&f2);
    let whole = Packet::parse(reassemble_v4(&[f1, f2])).unwrap();
    assert!(whole.verify_checksums());
    assert_eq!(whole.payload(), p.payload());
}

#[test]
fn fragmentation_errors() {
    let p = tcp(false, 20); // 40 bytes of IP payload
    for bad in [0usize, 1, 7, 40, 41, 1000, usize::MAX] {
        assert!(
            matches!(p.ip_fragment(bad), Err(PacketError::Invalid(_))),
            "offset {bad}"
        );
    }
    assert!(p.ip_fragment(32).is_ok());

    let [f1, f2] = p.ip_fragment(16).unwrap();
    assert!(matches!(f1.ip_fragment(8), Err(PacketError::Invalid(_))));
    assert!(matches!(f2.ip_fragment(8), Err(PacketError::Invalid(_))));

    // Too small to split at all.
    let tiny = udp(false, 7); // 15 bytes of IP payload
    assert!(tiny.ip_fragment(8).is_err());
    let small = udp(true, 8); // 16 bytes of fragmentable data
    assert!(small.ip_fragment(8).is_ok());

    let v6 = tcp(true, 20);
    assert!(matches!(v6.ip_fragment(40), Err(PacketError::Invalid(_))));
    assert!(v6.ip_fragment(39).is_ok(), "39 rounds down to 32");
    let [g1, _] = v6.ip_fragment(16).unwrap();
    assert!(matches!(g1.ip_fragment(8), Err(PacketError::Invalid(_))));
}

#[test]
fn ipv6_fragments_reassemble() {
    for p in [tcp(true, 300), udp(true, 77)] {
        let data_len = p.len() - 40;
        for requested in [8usize, 16, 23, 24, 64, data_len - 8] {
            let off = requested & !7;
            let [f1, f2] = p.ip_fragment(requested).unwrap();
            check_fragment(&f1);
            check_fragment(&f2);
            for (f, expected_off, more) in [(&f1, 0usize, true), (&f2, off, false)] {
                let b = f.as_bytes();
                assert_eq!(b[6], 44, "fixed header chains to the fragment header");
                assert_eq!(
                    b[40],
                    p.info().protocol,
                    "fragment header chains to the transport"
                );
                assert_eq!(b[41], 0, "reserved");
                let field = be16(b, 42);
                assert_eq!(usize::from(field >> 3) * 8, expected_off);
                assert_eq!(field & 1 == 1, more);
                assert_eq!(usize::from(be16(b, 4)), b.len() - 40, "payload length");
                assert!(f.info().ip_header_len >= 48);
            }
            assert_eq!(
                be32(f1.as_bytes(), 44),
                be32(f2.as_bytes(), 44),
                "same identification"
            );
            assert_eq!(f1.len(), 48 + off);
            assert_eq!(f2.len(), 48 + data_len - off);
            assert_eq!(f2.info().transport, Transport::Other(p.info().protocol));
            assert_eq!(f2.info().payload_offset, 48);

            let whole = reassemble_v6(&[f1, f2]);
            assert_eq!(
                whole,
                p.as_bytes(),
                "reassembly restores the original exactly"
            );
            assert!(Packet::parse(whole).unwrap().verify_checksums());
        }
    }
}

#[test]
fn ipv6_identification_is_fresh() {
    let p = tcp(true, 100);
    let ids: Vec<u32> = (0..16)
        .map(|_| {
            let [f1, _] = p.ip_fragment(32).unwrap();
            be32(f1.as_bytes(), 44)
        })
        .collect();
    let mut unique = ids.clone();
    unique.sort_unstable();
    unique.dedup();
    assert_eq!(unique.len(), ids.len(), "identifications repeat: {ids:?}");
}

/// (extension headers as (kind, length), offset of the fragment header in
/// each fragment, offset of the Next Header byte that must name it)
type PlacementCase = (&'static [(u8, usize)], usize, usize);

#[test]
fn ipv6_fragment_header_placement() {
    let base = tcp(true, 120);
    let cases: [PlacementCase; 5] = [
        (&[(0, 8)], 48, 40),                    // after Hop-by-Hop
        (&[(60, 8)], 40, 6),                    // Destination Options are fragmentable
        (&[(60, 8), (43, 8)], 56, 48),          // ... unless a Routing header follows
        (&[(0, 8), (43, 16), (60, 8)], 64, 48), // HBH + Routing unfragmentable
        (&[(0, 8), (51, 12)], 48, 40),          // AH is fragmentable
    ];
    for (exts, fh_at, named_at) in cases {
        let p = with_v6_ext(&base, exts);
        assert!(p.verify_checksums());
        let frags = p.ip_fragment(24).unwrap();
        for f in &frags {
            let (next_at, fh) = find_v6_fragment_header(f.as_bytes());
            assert_eq!((fh, next_at), (fh_at, named_at), "exts {exts:?}");
            check_fragment(f);
        }
        let whole = reassemble_v6(&frags);
        assert_eq!(whole, p.as_bytes(), "exts {exts:?}");
    }
}

#[test]
fn ipv6_fragmentation_fixes_stale_transport_checksum() {
    for mut p in [tcp(true, 64), udp(true, 64)] {
        p.payload_mut()[3] ^= 0x10;
        assert!(!p.verify_checksums());
        let frags = p.ip_fragment(8).unwrap();
        let whole = Packet::parse(reassemble_v6(&frags)).unwrap();
        assert!(whole.verify_checksums());
        assert_eq!(whole.payload(), p.payload());
    }
}

#[test]
fn transport_mutators_on_fragments_keep_datagram_checksum() {
    for v6 in [false, true] {
        let p = tcp(v6, 200);
        let [mut f1, mut f2] = p.ip_fragment(96).unwrap();
        assert!(f1.info().is_tcp());

        f1.set_tcp_seq(0xABCD_EF01);
        f1.set_tcp_ack(0x1357_9BDF);
        f1.set_tcp_flags(TcpFlags(TcpFlags::ACK | TcpFlags::URG));
        f1.set_tcp_window(321);
        let (src, dst) = if v6 {
            (sa("[2001:db8::99]:4000"), sa("[2001:db8::77]:80"))
        } else {
            (sa("10.9.8.7:4000"), sa("10.1.1.1:80"))
        };
        for f in [&mut f1, &mut f2] {
            f.set_src(src).unwrap();
            f.set_dst(dst).unwrap();
            f.set_ttl(5);
            check_fragment(f);
        }
        f2.set_tcp_seq(1); // no transport header in a non-first fragment: no-op
        assert_eq!(f2.info().transport, Transport::Other(6));
        assert_eq!((f2.info().src_port, f2.info().dst_port), (0, 0));

        let frags = [f1, f2];
        let bytes = if v6 {
            reassemble_v6(&frags)
        } else {
            reassemble_v4(&frags)
        };
        let whole = Packet::parse(bytes).unwrap();
        assert!(
            whole.verify_checksums(),
            "incremental updates keep the datagram checksum valid"
        );
        let h = whole.tcp().copied().unwrap();
        assert_eq!(h.seq, 0xABCD_EF01);
        assert_eq!(h.ack, 0x1357_9BDF);
        assert_eq!(h.flags, TcpFlags(TcpFlags::ACK | TcpFlags::URG));
        assert_eq!(h.window, 321);
        assert_eq!(whole.src(), src);
        assert_eq!(whole.dst(), dst);
        assert_eq!(whole.payload(), p.payload());
    }
}

#[test]
fn udp_fragment_mutators() {
    for v6 in [false, true] {
        let p = udp(v6, 100);
        let [mut f1, mut f2] = p.ip_fragment(48).unwrap();
        assert!(f1.info().is_udp());
        let src = if v6 {
            sa("[fe80::5]:5353")
        } else {
            sa("172.16.0.5:5353")
        };
        f1.set_src(src).unwrap();
        f2.set_src(src).unwrap();
        let frags = [f1, f2];
        let bytes = if v6 {
            reassemble_v6(&frags)
        } else {
            reassemble_v4(&frags)
        };
        let whole = Packet::parse(bytes).unwrap();
        assert!(whole.verify_checksums());
        assert_eq!(whole.src(), src);
        assert_ne!(stored_transport_checksum(&whole), 0);
    }

    // IPv4 UDP without checksum stays without checksum.
    let p = udp(false, 100);
    let [f1, _] = p.ip_fragment(48).unwrap();
    let mut b = f1.into_bytes();
    b[26] = 0;
    b[27] = 0;
    let mut f1 = Packet::parse(b).unwrap();
    f1.set_dst(sa("1.0.0.1:53")).unwrap();
    assert_eq!(stored_transport_checksum(&f1), 0);
}

#[test]
fn checksum_helpers_on_fragments() {
    let p = tcp(false, 100);
    let [mut f1, mut f2] = p.ip_fragment(40).unwrap();
    let before = stored_transport_checksum(&f1);
    // Recompute never touches the datagram checksum of a fragment.
    f1.recompute_checksums();
    assert_eq!(stored_transport_checksum(&f1), before);

    // Corrupting the first fragment breaks the reassembled datagram.
    f1.corrupt_transport_checksum();
    assert_ne!(stored_transport_checksum(&f1), before);
    assert!(
        f1.verify_checksums(),
        "per-fragment check only covers the IP header"
    );
    let whole = Packet::parse(reassemble_v4(&[f1.clone(), f2.clone()])).unwrap();
    assert!(!whole.verify_checksums());

    // Non-first fragments carry no checksum: corrupt is a no-op.
    let saved = f2.clone();
    f2.corrupt_transport_checksum();
    assert_eq!(f2, saved);

    // Fragment-level structure changes are rejected.
    assert!(matches!(f1.tcp_segment(0, 4), Err(PacketError::Invalid(_))));
    assert!(matches!(
        f1.add_tcp_md5_option(),
        Err(PacketError::Invalid(_))
    ));
}

#[test]
fn with_payload_on_fragment() {
    let p = tcp(false, 100);
    let [f1, f2] = p.ip_fragment(40).unwrap();
    let g = f2.with_payload(&[1, 2, 3, 4, 5, 6, 7, 8]);
    check_fragment(&g);
    assert_eq!(g.payload(), &[1, 2, 3, 4, 5, 6, 7, 8]);
    let g = f1.with_payload(&[9; 16]);
    check_fragment(&g);
}

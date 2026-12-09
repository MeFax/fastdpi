mod common;

use common::*;
use fastdpi_proto::ProtoError;
use fastdpi_proto::quic::{
    FakeInitialOptions, InitialCrypto, QUIC_V1, QUIC_V2, build_fake_initial, build_initial, is_hello_continuation,
    is_initial, parse_crypto, parse_initial, parse_initials,
};
use fastdpi_proto::tls::{ClientHelloInfo, SniInfo, parse_client_hello_handshake};

fn sni_info(info: &Option<ClientHelloInfo>) -> &SniInfo {
    info.as_ref().and_then(|ch| ch.sni.as_ref()).expect("sni")
}

/// RFC 9001 Appendix A.2 and RFC 9369 Appendix A.2: the same CRYPTO frame
/// under v1 and v2 protection.
#[test]
fn rfc_client_initials_decrypt() {
    for (packet, crypto_frame, version) in
        [(RFC9001_INITIAL, RFC9001_CRYPTO_FRAME, QUIC_V1), (RFC9369_INITIAL, RFC9369_CRYPTO_FRAME, QUIC_V2)]
    {
        assert!(is_initial(packet));
        let info = parse_initial(packet).unwrap();
        assert_eq!(info.version, version);
        assert_eq!(info.dcid, hex("8394c8f03e515708"));
        assert!(info.scid.is_empty());
        assert_eq!(info.sni.as_deref(), Some("example.com"));

        let hello = info.client_hello.as_ref().unwrap();
        assert!(hello.complete);
        assert_eq!(hello.handshake_len, 237);
        assert_eq!(hello.alpn, ["alpn"]);
        assert!(!hello.has_ech);
        let sni = sni_info(&info.client_hello);
        // Offsets are relative to the CRYPTO stream (the frame minus its
        // 4-byte header: type, offset, 2-byte length).
        assert_eq!((sni.offset, sni.len, sni.ext_offset), (58, 11, 49));
        assert_eq!(&crypto_frame[4 + sni.offset..4 + sni.offset + sni.len], b"example.com");
        assert_eq!(parse_client_hello_handshake(&crypto_frame[4..]).unwrap(), *hello);
    }
}

#[test]
fn single_packet_initials() {
    struct Case {
        packet: &'static [u8],
        dcid: &'static str,
        scid: &'static str,
        handshake_len: usize,
        sni: (&'static str, usize, usize),
        alpn: &'static [&'static str],
    }
    let cases = [
        Case {
            packet: QUIC_SYNTH_LONG_CIDS,
            dcid: "3bb838d12b906a24b1249dfc6a2946e0",
            scid: "8cee29777671fbb034999dc6257ba9bbea524fc5",
            handshake_len: 245,
            sni: ("facebook.com", 92, 83),
            alpn: &["h3"],
        },
        Case {
            packet: QUIC_SYNTH_COALESCED,
            dcid: "70ac9c05f49d2bff",
            scid: "41d260",
            handshake_len: 245,
            sni: ("facebook.com", 92, 83),
            alpn: &["h3"],
        },
    ];
    for c in cases {
        let info = parse_initial(c.packet).unwrap();
        assert_eq!(info.version, QUIC_V1);
        assert_eq!(info.dcid, hex(c.dcid));
        assert_eq!(info.scid, hex(c.scid));
        assert_eq!(info.sni.as_deref(), Some(c.sni.0));
        let hello = info.client_hello.as_ref().unwrap();
        assert!(hello.complete);
        assert_eq!(hello.handshake_len, c.handshake_len);
        assert_eq!(hello.alpn, c.alpn);
        let sni = sni_info(&info.client_hello);
        assert_eq!((sni.host.as_str(), sni.offset, sni.ext_offset), c.sni);
    }
}

/// Chrome's post-quantum ClientHello needs two Initial packets; the SNI is
/// only reachable once both are combined, in either order.
#[test]
fn kyber_hello_across_two_datagrams() {
    let first = parse_initial(QUIC_CHROME_GOOGLE_1).unwrap();
    assert_eq!(first.sni, None);
    let hello = first.client_hello.as_ref().unwrap();
    assert!(!hello.complete);
    assert_eq!(hello.handshake_len, 1913);

    // The second packet carries no CRYPTO data at offset 0.
    let second = parse_initial(QUIC_CHROME_GOOGLE_2).unwrap();
    assert_eq!((second.sni, second.client_hello), (None, None));
    assert_eq!(second.dcid, first.dcid);

    for pair in [[QUIC_CHROME_GOOGLE_1, QUIC_CHROME_GOOGLE_2], [QUIC_CHROME_GOOGLE_2, QUIC_CHROME_GOOGLE_1]] {
        let info = parse_initials(&pair).unwrap();
        assert_eq!(info.sni.as_deref(), Some("www.google.com"));
        let hello = info.client_hello.as_ref().unwrap();
        assert!(hello.complete);
        assert!(hello.has_ech);
        assert_eq!(hello.alpn, ["h3"]);
        let sni = sni_info(&info.client_hello);
        assert_eq!((sni.offset, sni.len, sni.ext_offset), (1421, 14, 1412));
    }
}

/// Initials with a later piece of a hello and no CRYPTO data at offset 0,
/// which a grouping holds for the start of the hello when they come first.
#[test]
fn hello_continuations() {
    assert!(is_hello_continuation(QUIC_CHROME_GOOGLE_2));
    assert!(is_hello_continuation(QUIC_EDGE_DISCORD_2));
    for start in [QUIC_CHROME_GOOGLE_1, QUIC_EDGE_DISCORD_1, RFC9001_INITIAL, RFC9369_INITIAL] {
        assert!(!is_hello_continuation(start), "carries the start of the hello");
    }
    assert!(!is_hello_continuation(&build_fake_initial(1250, 1)), "does not decrypt");
    assert!(!is_hello_continuation(QUIC_SHORT_HEADER));
    assert!(!is_hello_continuation(&[]));
    let mut tampered = QUIC_CHROME_GOOGLE_2.to_vec();
    *tampered.last_mut().unwrap() ^= 1;
    assert!(!is_hello_continuation(&tampered));
}

/// Chrome "chaos protection": CRYPTO frames shuffled and interleaved with
/// PING/PADDING, leaving gaps inside each packet.
#[test]
fn chaos_protected_initials() {
    let first = parse_initial(QUIC_EDGE_DISCORD_1).unwrap();
    assert_eq!(first.sni, None);
    let hello = first.client_hello.as_ref().unwrap();
    assert_eq!(hello.handshake_len, 1781);
    assert!(!hello.complete);
    assert_eq!(parse_initial(QUIC_EDGE_DISCORD_2).unwrap().client_hello, None);

    let info = parse_initials(&[QUIC_EDGE_DISCORD_1, QUIC_EDGE_DISCORD_2]).unwrap();
    assert_eq!(info.sni.as_deref(), Some("discord.com"));
    let sni = sni_info(&info.client_hello);
    assert_eq!((sni.offset, sni.len, sni.ext_offset), (1774, 11, 1765));
    assert!(info.client_hello.unwrap().complete);
}

#[test]
fn parse_initials_rejects_mixed_connections() {
    assert_eq!(parse_initials(&[]), Err(ProtoError::Truncated));
    assert_eq!(
        parse_initials(&[QUIC_SYNTH_LONG_CIDS, QUIC_CHROME_GOOGLE_2]),
        Err(ProtoError::Malformed("QUIC Initials of different connections"))
    );
    assert_eq!(parse_initials(&[QUIC_SYNTH_LONG_CIDS]).unwrap(), parse_initial(QUIC_SYNTH_LONG_CIDS).unwrap());
}

/// Initials decrypted once read as [`parse_initials`] reads the datagrams,
/// in any order and combination.
#[test]
fn decrypted_initials_read_like_the_datagrams() {
    let all = [
        QUIC_CHROME_GOOGLE_1,
        QUIC_CHROME_GOOGLE_2,
        QUIC_EDGE_DISCORD_1,
        QUIC_EDGE_DISCORD_2,
        RFC9001_INITIAL,
        RFC9369_INITIAL,
        QUIC_SYNTH_LONG_CIDS,
    ];
    let decrypted: Vec<InitialCrypto> = all.iter().map(|d| InitialCrypto::decrypt(d).unwrap()).collect();
    for (d, c) in all.iter().zip(&decrypted) {
        assert_eq!(c.is_hello_continuation(), is_hello_continuation(d));
        assert_eq!(parse_crypto(&[c]), parse_initials(&[d]));
        for (e, f) in all.iter().zip(&decrypted) {
            assert_eq!(parse_crypto(&[c, f]), parse_initials(&[d, e]));
            for (g, h) in all.iter().zip(&decrypted).take(4) {
                assert_eq!(parse_crypto(&[h, c, f]), parse_initials(&[g, d, e]));
            }
        }
    }
    assert_eq!(parse_crypto(&[]), parse_initials(&[]));
    let mut tampered = QUIC_CHROME_GOOGLE_2.to_vec();
    *tampered.last_mut().unwrap() ^= 1;
    for bad in [&tampered[..], &build_fake_initial(1250, 1), QUIC_SHORT_HEADER, &[]] {
        assert!(InitialCrypto::decrypt(bad).is_err());
    }
}

#[test]
fn header_checks() {
    for packet in QUIC_INITIALS {
        assert!(is_initial(packet));
    }
    assert!(!is_initial(QUIC_SHORT_HEADER));
    assert_eq!(parse_initial(QUIC_SHORT_HEADER), Err(ProtoError::NotMatching("QUIC Initial")));
    assert!(!is_initial(&RFC9001_INITIAL[..6]));
    assert!(is_initial(&RFC9001_INITIAL[..7]));

    // Packet type bits are version specific: v1 Initial is 00, v2 Initial 01.
    let mut v1_as_0rtt = RFC9001_INITIAL.to_vec();
    v1_as_0rtt[0] |= 0x10;
    assert!(!is_initial(&v1_as_0rtt));
    let mut v2_type_00 = RFC9369_INITIAL.to_vec();
    v2_type_00[0] &= !0x30;
    assert!(!is_initial(&v2_type_00));
    let mut no_fixed_bit = RFC9001_INITIAL.to_vec();
    no_fixed_bit[0] &= !0x40;
    assert!(!is_initial(&no_fixed_bit));
    let mut draft29 = RFC9001_INITIAL.to_vec();
    draft29[1..5].copy_from_slice(&0xff00_001du32.to_be_bytes());
    assert!(!is_initial(&draft29));
}

#[test]
fn tampering_and_truncation() {
    let mut flipped = RFC9001_INITIAL.to_vec();
    flipped[600] ^= 1;
    assert_eq!(parse_initial(&flipped), Err(ProtoError::Decrypt));

    let mut bad_cid = RFC9001_INITIAL.to_vec();
    bad_cid[5] = 21;
    assert_eq!(parse_initial(&bad_cid), Err(ProtoError::Malformed("QUIC connection id")));

    for cut in 7..RFC9001_INITIAL.len() {
        assert_eq!(parse_initial(&RFC9001_INITIAL[..cut]), Err(ProtoError::Truncated), "cut {cut}");
    }
    // Bytes after the first packet (coalesced packets, padding) are ignored.
    let mut extended = RFC9001_INITIAL.to_vec();
    extended.extend_from_slice(&[0xAB; 100]);
    assert_eq!(parse_initial(&extended).unwrap(), parse_initial(RFC9001_INITIAL).unwrap());
}

#[test]
fn random_fake_initial_shape() {
    for len in [0, 1, 6, 7, 25, 26, 45, 46, 100, 1200, 1252, 1500, 16_410, 16_411, 20_000] {
        let fake = build_fake_initial(len, 7);
        assert_eq!(fake.len(), len, "len {len}");
        if len >= 7 {
            assert!(is_initial(&fake), "len {len}");
        }
        if len >= 46 {
            // The header, including the length field, is consistent: only
            // the AEAD check fails.
            assert_eq!(parse_initial(&fake), Err(ProtoError::Decrypt), "len {len}");
        }
    }
    assert_eq!(build_fake_initial(1200, 1), build_fake_initial(1200, 1));
    assert_ne!(build_fake_initial(1200, 1), build_fake_initial(1200, 2));
}

#[test]
fn decryptable_fake_initial_round_trips() {
    for version in [QUIC_V1, QUIC_V2] {
        for (sni, len) in [("www.google.com", 1200), ("example.org", 1350), ("a.b", 0)] {
            let opts = FakeInitialOptions { sni: sni.into(), version, seed: 3, len };
            let packet = build_initial(&opts);
            if len > 0 {
                assert_eq!(packet.len(), len);
            }
            assert!(is_initial(&packet));
            let info = parse_initial(&packet).unwrap();
            assert_eq!(info.version, version);
            assert_eq!(info.dcid.len(), 8);
            assert!(info.scid.is_empty());
            assert_eq!(info.sni.as_deref(), Some(sni));
            let hello = info.client_hello.unwrap();
            assert!(hello.complete);
            assert_eq!(hello.alpn, ["h3"]);
        }
    }
    let opts = FakeInitialOptions::default();
    assert_eq!(build_initial(&opts), build_initial(&opts));
    assert_ne!(build_initial(&opts), build_initial(&FakeInitialOptions { seed: 1, ..opts.clone() }));
    let huge = build_initial(&FakeInitialOptions { len: usize::MAX, ..opts.clone() });
    assert_eq!(huge.len(), 65_527);
    assert_eq!(parse_initial(&huge).unwrap().sni.as_deref(), Some("www.google.com"));
    // Unknown versions fall back to v1.
    let other = build_initial(&FakeInitialOptions { version: 0x1234, ..opts });
    assert_eq!(parse_initial(&other).unwrap().version, QUIC_V1);
}

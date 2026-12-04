//! QUIC Initial decryption against the official RFC 9001 (v1) and RFC 9369
//! (v2) client Initial test vectors, plus Chrome-style CRYPTO frame layouts.

mod common;

use common::rfc_vectors::{V1_CLIENT_INITIAL, V1_CRYPTO_FRAME, V2_CLIENT_INITIAL, V2_CRYPTO_FRAME};
use common::{Rng, unhex};
use fastdpi_proto::quic::{
    QUIC_V1, QUIC_V2, build_decoy_initial, build_fake_initial, is_initial, parse_initial,
    parse_initial_header, put_crypto_frame, seal_client_initial,
};
use fastdpi_proto::tls::{FakeClientHelloOptions, build_client_hello};
use fastdpi_proto::{L7, ProtoError, inspect};

const DCID: [u8; 8] = [0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08];

fn check_vector(packet_hex: &str, crypto_hex: &str, version: u32) {
    let packet = unhex(packet_hex);
    assert_eq!(packet.len(), 1200);
    assert!(is_initial(&packet));
    let info = parse_initial(&packet).unwrap();
    assert_eq!(info.version, version);
    assert_eq!(info.dcid, DCID);
    assert!(info.scid.is_empty());
    assert_eq!(info.sni.as_deref(), Some("example.com"));

    // The ClientHello is the CRYPTO frame body (type, offset 0, 2-byte length).
    let frame = unhex(crypto_hex);
    assert_eq!(&frame[..4], &[0x06, 0x00, 0x40, 0xf1]);
    let hello = &frame[4..];
    let ch = info.client_hello.unwrap();
    assert!(ch.complete);
    assert_eq!(ch.handshake_len, 0xed);
    assert_eq!(ch.alpn, ["alpn"]);
    assert!(!ch.has_ech);
    let sni = ch.sni.unwrap();
    assert_eq!(&hello[sni.offset..sni.offset + sni.len], b"example.com");
    assert_eq!((sni.ext_offset, sni.offset), (49, 58));

    // Header-only parse agrees and never decrypts.
    let header = parse_initial_header(&packet).unwrap();
    assert_eq!(
        (header.version, header.dcid.as_slice(), header.sni),
        (version, &DCID[..], None)
    );

    // The classifier decrypts too.
    let l7 = inspect(17, 443, &packet);
    assert_eq!(l7.host(), Some("example.com"));
    assert!(matches!(l7, L7::Quic(_)));
}

#[test]
fn rfc9001_client_initial() {
    check_vector(V1_CLIENT_INITIAL, V1_CRYPTO_FRAME, QUIC_V1);
}

#[test]
fn rfc9369_client_initial() {
    check_vector(V2_CLIENT_INITIAL, V2_CRYPTO_FRAME, QUIC_V2);
}

#[test]
fn coalesced_datagram_uses_first_packet_only() {
    let mut datagram = unhex(V1_CLIENT_INITIAL);
    datagram.extend_from_slice(&build_fake_initial(300, 1)); // trailing coalesced packet
    assert_eq!(
        parse_initial(&datagram).unwrap().sni.as_deref(),
        Some("example.com")
    );
    datagram.extend_from_slice(&[0u8; 50]);
    assert_eq!(
        parse_initial(&datagram).unwrap().sni.as_deref(),
        Some("example.com")
    );
}

#[test]
fn tampered_vectors_fail_decryption() {
    let packet = unhex(V1_CLIENT_INITIAL);
    let mut rng = Rng::new(9001);
    // Any modification inside the protected part breaks the AEAD tag.
    for _ in 0..300 {
        let mut p = packet.clone();
        let at = 22 + rng.below(p.len() - 22);
        p[at] ^= 1 << rng.below(8);
        assert_eq!(parse_initial(&p), Err(ProtoError::Decrypt), "flip at {at}");
    }
    // A different DCID derives different keys.
    let mut p = packet.clone();
    p[6] ^= 0x01;
    assert_eq!(parse_initial(&p), Err(ProtoError::Decrypt));
    // ... but the classifier still reports QUIC with the header fields.
    match inspect(17, 443, &p) {
        L7::Quic(info) => {
            assert_eq!(info.sni, None);
            assert_eq!(info.version, QUIC_V1);
            assert_eq!(info.dcid[0], DCID[0] ^ 0x01);
            assert_eq!(info.dcid.len(), 8);
        }
        other => panic!("expected QUIC, got {other:?}"),
    }
    // v1 packet relabelled as v2: type bits 00 are "Retry" in v2.
    let mut p = packet.clone();
    p[1..5].copy_from_slice(&QUIC_V2.to_be_bytes());
    assert!(!is_initial(&p));
    assert_eq!(
        parse_initial(&p),
        Err(ProtoError::NotMatching("QUIC Initial"))
    );
}

#[test]
fn truncated_vectors_never_panic() {
    for hex in [V1_CLIENT_INITIAL, V2_CLIENT_INITIAL] {
        let packet = unhex(hex);
        for cut in 0..packet.len() {
            let res = parse_initial(&packet[..cut]);
            assert!(res.is_err(), "cut {cut}");
            if cut < 7 {
                assert_eq!(res, Err(ProtoError::NotMatching("QUIC Initial")));
            } else {
                assert_eq!(res, Err(ProtoError::Truncated), "cut {cut}");
            }
            // Classification never panics and stays QUIC once the header is in.
            let l7 = inspect(17, 443, &packet[..cut]);
            assert_eq!(matches!(l7, L7::Quic(_)), cut >= 7, "cut {cut}");
        }
    }
}

/// Chrome shuffles its ClientHello into many CRYPTO frames and interleaves
/// PING/PADDING ("chaos protection"); the hello may also continue in a
/// second Initial packet.
#[test]
fn chrome_style_fragmented_crypto_frames() {
    let record = build_client_hello(&FakeClientHelloOptions {
        sni: "www.youtube.com".into(),
        seed: 3,
        pad_to: None,
    });
    let hello = &record[5..];
    let mut rng = Rng::new(77);
    for round in 0..200u32 {
        // Random cut points.
        let mut cuts: Vec<usize> = (0..rng.below(8)).map(|_| rng.below(hello.len())).collect();
        cuts.extend([0, hello.len()]);
        cuts.sort_unstable();
        cuts.dedup();
        let mut pieces: Vec<(usize, &[u8])> = cuts
            .windows(2)
            .map(|w| (w[0], &hello[w[0]..w[1]]))
            .collect();
        // Shuffle.
        for i in (1..pieces.len()).rev() {
            pieces.swap(i, rng.below(i + 1));
        }
        let mut frames = Vec::new();
        for (off, data) in &pieces {
            match rng.below(4) {
                0 => frames.push(0x01),                          // PING
                1 => frames.extend_from_slice(&[0, 0, 0]),       // PADDING
                2 => frames.extend_from_slice(&[2, 0, 0, 0, 0]), // ACK
                _ => {}
            }
            put_crypto_frame(&mut frames, *off as u64, data);
        }
        // Duplicate a random piece (retransmission overlap).
        if let Some((off, data)) = pieces.get(rng.below(pieces.len())) {
            put_crypto_frame(&mut frames, *off as u64, data);
        }
        let version = if round % 2 == 0 { QUIC_V1 } else { QUIC_V2 };
        let dcid = rng.bytes(8);
        let scid_len = rng.below(21);
        let scid = rng.bytes(scid_len);
        let packet = seal_client_initial(version, &dcid, &scid, round, &frames, 1200).unwrap();
        let info = parse_initial(&packet).unwrap();
        assert_eq!(
            info.sni.as_deref(),
            Some("www.youtube.com"),
            "round {round}"
        );
        let ch = info.client_hello.unwrap();
        assert!(ch.complete);
        assert_eq!(ch.alpn, ["h2", "http/1.1"]);
    }
}

#[test]
fn hello_spanning_two_initials() {
    let record = build_client_hello(&FakeClientHelloOptions {
        sni: "big.example".into(),
        seed: 4,
        pad_to: Some(1800),
    });
    let hello = &record[5..];
    let (a, b) = hello.split_at(1100);
    let mut first = Vec::new();
    put_crypto_frame(&mut first, 0, a);
    let mut second = Vec::new();
    put_crypto_frame(&mut second, a.len() as u64, b);

    let p1 = seal_client_initial(QUIC_V1, &DCID, &[], 0, &first, 1200).unwrap();
    let info = parse_initial(&p1).unwrap();
    let ch = info.client_hello.unwrap();
    assert!(!ch.complete);
    assert_eq!(info.sni.as_deref(), Some("big.example"));

    // The second packet has no CRYPTO data at offset 0.
    let p2 = seal_client_initial(QUIC_V1, &DCID, &[], 1, &second, 1200).unwrap();
    let info = parse_initial(&p2).unwrap();
    assert!(info.client_hello.is_none());
    assert!(info.sni.is_none());
}

#[test]
fn sni_beyond_first_fragment_is_not_reported() {
    let record = build_client_hello(&FakeClientHelloOptions {
        sni: "late.example".into(),
        seed: 4,
        pad_to: None,
    });
    let hello = &record[5..];
    let mut frames = Vec::new();
    put_crypto_frame(&mut frames, 0, &hello[..40]); // before the extensions
    let p = seal_client_initial(QUIC_V1, &DCID, &[], 0, &frames, 1200).unwrap();
    let info = parse_initial(&p).unwrap();
    assert!(info.sni.is_none());
    assert!(!info.client_hello.unwrap().complete);
}

#[test]
fn non_hello_crypto_data() {
    let mut frames = Vec::new();
    put_crypto_frame(&mut frames, 0, &[0x02, 0, 0, 4, 1, 2, 3, 4]); // a ServerHello-typed message
    let p = seal_client_initial(QUIC_V2, &DCID, &[1], 0, &frames, 1200).unwrap();
    let info = parse_initial(&p).unwrap();
    assert!(info.client_hello.is_none());
    assert_eq!(info.scid, [1]);
}

#[test]
fn decoy_and_fake_initials_classify_as_quic() {
    let decoy = build_decoy_initial("www.google.com", 11, 1252);
    assert_eq!(decoy.len(), 1252);
    assert_eq!(inspect(17, 443, &decoy).host(), Some("www.google.com"));

    let fake = build_fake_initial(1200, 11);
    match inspect(17, 443, &fake) {
        L7::Quic(info) => {
            assert_eq!(info.sni, None);
            assert_eq!(info.dcid.len(), 8);
            assert_eq!(info.scid.len(), 8);
        }
        other => panic!("expected QUIC, got {other:?}"),
    }
}

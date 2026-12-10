mod common;

use common::*;
use fastdpi_proto::ProtoError;
use fastdpi_proto::tls::{
    ClientHelloInfo, FakeClientHelloOptions, SessionId, SniInfo, build_client_hello, client_hello_offset,
    client_hello_start, is_change_cipher_spec, is_client_hello, is_server_hello, parse_client_hello,
    parse_client_hello_handshake, parse_server_hello, replace_sni, second_client_hello_start, split_record,
};

struct Expected {
    payload: &'static [u8],
    record_len: usize,
    handshake_len: usize,
    host: &'static str,
    offset: usize,
    ext_offset: usize,
    alpn: &'static [&'static str],
    ech: bool,
}

/// Values computed with an independent parser (see tests/common).
const EXPECTED: [Expected; 5] = [
    Expected {
        payload: RFC8448_CLIENT_HELLO,
        record_len: 196,
        handshake_len: 192,
        host: "server",
        offset: 65,
        ext_offset: 56,
        alpn: &[],
        ech: false,
    },
    Expected {
        payload: TLS_SCHANNEL_GOOGLE,
        record_len: 456,
        handshake_len: 452,
        host: "www.google.com",
        offset: 131,
        ext_offset: 122,
        alpn: &["http/1.1"],
        ech: false,
    },
    Expected {
        payload: TLS_OPENSSL_IANA,
        record_len: 1561,
        handshake_len: 1557,
        host: "iana.org",
        offset: 156,
        ext_offset: 147,
        alpn: &["h2", "http/1.1"],
        ech: false,
    },
    Expected {
        payload: TLS_CHROME_DISCORD,
        record_len: 2010,
        handshake_len: 2006,
        host: "discord.com",
        offset: 133,
        ext_offset: 124,
        alpn: &["h2", "http/1.1"],
        ech: true,
    },
    Expected {
        payload: TLS_EDGE_YOUTUBE,
        record_len: 1824,
        handshake_len: 1820,
        host: "www.youtube.com",
        offset: 1467,
        ext_offset: 1458,
        alpn: &["h2", "http/1.1"],
        ech: true,
    },
];

fn sni(info: &ClientHelloInfo) -> &SniInfo {
    info.sni.as_ref().expect("sni")
}

#[test]
fn real_hellos_parse_with_exact_offsets() {
    for e in &EXPECTED {
        assert!(is_client_hello(e.payload));
        assert!(!is_server_hello(e.payload));
        let info = parse_client_hello(e.payload).unwrap();
        assert_eq!(info.record_version, 0x0301, "{}", e.host);
        assert_eq!(info.record_len, e.record_len, "{}", e.host);
        assert_eq!(info.handshake_len, e.handshake_len, "{}", e.host);
        assert!(info.complete, "{}", e.host);
        let s = sni(&info);
        assert_eq!((s.host.as_str(), s.offset, s.len, s.ext_offset), (e.host, e.offset, e.host.len(), e.ext_offset));
        assert_eq!(&e.payload[s.offset..s.offset + s.len], e.host.as_bytes());
        assert_eq!(&e.payload[s.ext_offset..s.ext_offset + 2], [0, 0]);
        assert_eq!(info.alpn, e.alpn, "{}", e.host);
        assert_eq!(info.has_ech, e.ech, "{}", e.host);
    }
}

#[test]
fn bare_handshake_offsets_are_relative_to_the_message() {
    for e in &EXPECTED {
        let info = parse_client_hello_handshake(&e.payload[5..]).unwrap();
        assert_eq!((info.record_version, info.record_len), (0, 0));
        assert_eq!(sni(&info).offset, e.offset - 5);
        assert_eq!(sni(&info).ext_offset, e.ext_offset - 5);
        assert!(info.complete);
    }
}

/// A ClientHello cut at any point (e.g. by the TCP segment boundary) reports
/// what is there; the SNI appears exactly once its last byte is captured.
#[test]
fn every_truncation_reports_a_consistent_prefix() {
    for e in &EXPECTED {
        let full = parse_client_hello(e.payload).unwrap();
        for cut in 6..e.payload.len() {
            let info =
                parse_client_hello(&e.payload[..cut]).unwrap_or_else(|err| panic!("{} cut {cut}: {err}", e.host));
            assert!(!info.complete);
            assert_eq!(info.record_len, e.record_len);
            if cut >= 9 {
                assert_eq!(info.handshake_len, e.handshake_len);
            }
            match &info.sni {
                Some(s) => assert_eq!(s, sni(&full), "{} cut {cut}", e.host),
                None => assert!(cut < e.offset + e.host.len(), "{} cut {cut}", e.host),
            }
            assert!(full.alpn.starts_with(&info.alpn));
            assert!(!info.has_ech || full.has_ech);
        }
    }
}

#[test]
fn kyber_hello_split_at_mss_keeps_sni() {
    // 2015 bytes do not fit one 1460-byte segment.
    let info = parse_client_hello(&TLS_CHROME_DISCORD[..1460]).unwrap();
    assert!(!info.complete);
    assert_eq!(sni(&info).host, "discord.com");
    assert_eq!(sni(&info).offset, 133);
    // With the extension order Edge picked here, the first segment ends
    // before the name: only the second segment reveals it.
    let info = parse_client_hello(&TLS_EDGE_YOUTUBE[..1460]).unwrap();
    assert!(!info.complete);
    assert_eq!(info.sni, None);
}

#[test]
fn split_record_output_still_parses_with_payload_offsets() {
    for e in &EXPECTED {
        let record_end = 5 + e.record_len;
        let candidates =
            [6, 7, 8, 9, 10, e.ext_offset, e.offset, e.offset + 1, e.offset + e.host.len() / 2, record_end - 1];
        for at in candidates {
            let split = split_record(e.payload, at).unwrap();
            assert_eq!(split.len(), e.payload.len() + 5);
            assert_eq!(&split[..3], &e.payload[..3]);
            assert_eq!(usize::from(u16::from_be_bytes([split[3], split[4]])), at - 5);
            assert_eq!(&split[at..at + 3], &[0x16, 0x03, 0x01]);

            let info = parse_client_hello(&split).unwrap_or_else(|err| panic!("{} at {at}: {err}", e.host));
            assert!(info.complete, "{} at {at}", e.host);
            assert_eq!(info.record_len, at - 5);
            assert_eq!(info.handshake_len, e.handshake_len);
            assert_eq!(info.alpn, e.alpn);
            let s = sni(&info);
            assert_eq!(s.host, e.host);
            // Offsets point into the split payload, skipping the new header.
            let shift = |off: usize| if off >= at { off + 5 } else { off };
            assert_eq!(s.offset, shift(e.offset), "{} at {at}", e.host);
            assert_eq!(s.ext_offset, shift(e.ext_offset), "{} at {at}", e.host);
            if !(e.offset < at && at < e.offset + e.host.len()) {
                assert_eq!(&split[s.offset..s.offset + s.len], e.host.as_bytes());
            }

            // rustls reassembles handshake messages across records too.
            assert_eq!(rustls_view(&split).unwrap().0.as_deref(), Some(e.host), "{} at {at}", e.host);
        }
    }
}

/// The host bytes of the server name, read through the record headers.
fn host_bytes(payload: &[u8], info: &ClientHelloInfo) -> Vec<u8> {
    (0..sni(info).len).map(|i| payload[info.sni_byte(i).unwrap()]).collect()
}

/// A record boundary inside the server name: every byte of the name and
/// every split position maps around the record header, never onto it.
#[test]
fn record_boundary_inside_the_server_name() {
    for e in &EXPECTED {
        let len = e.host.len();
        for at in e.offset + 1..e.offset + len {
            let split = split_record(e.payload, at).unwrap();
            let info = parse_client_hello(&split).unwrap();
            let s = sni(&info);
            assert_eq!((s.host.as_str(), s.offset, s.len), (e.host, e.offset, len), "{} at {at}", e.host);
            assert_eq!(info.record_headers, [at], "{} at {at}", e.host);
            assert_eq!(host_bytes(&split, &info), e.host.as_bytes(), "{} at {at}", e.host);
            // Split positions: before the header when it sits right there.
            let before = at - e.offset;
            for i in 0..=len {
                let expected = if i <= before { e.offset + i } else { e.offset + i + 5 };
                assert_eq!(info.sni_pos(i), Some(expected), "{} at {at}, position {i}", e.host);
            }
            assert_eq!(info.sni_pos(len + 1), None);
            assert_eq!(info.sni_byte(len), None);
            // The end of the name is past the header, inside the payload.
            assert!(info.sni_pos(len).unwrap() <= split.len());
        }
    }
}

/// One record per byte of the server name (and of everything else).
#[test]
fn server_name_in_one_byte_records() {
    let e = &EXPECTED[2];
    let mut payload = e.payload.to_vec();
    // Split from the back, so earlier positions stay valid.
    for at in (e.offset + 1..e.offset + e.host.len()).rev() {
        payload = split_record(&payload, at).unwrap();
    }
    let info = parse_client_hello(&payload).unwrap();
    assert!(info.complete);
    assert_eq!(sni(&info).host, e.host);
    assert_eq!(info.record_headers.len(), e.host.len() - 1);
    assert_eq!(host_bytes(&payload, &info), e.host.as_bytes());
    let end = info.sni_pos(e.host.len()).unwrap();
    assert_eq!(end, e.offset + e.host.len() + 5 * (e.host.len() - 1));
    assert_eq!(&payload[end - 1..end], &e.host.as_bytes()[e.host.len() - 1..]);
}

#[test]
fn split_record_twice() {
    let once = split_record(TLS_OPENSSL_IANA, 100).unwrap();
    let twice = split_record(&once, 50).unwrap();
    let info = parse_client_hello(&twice).unwrap();
    assert!(info.complete);
    assert_eq!(sni(&info).host, "iana.org");
    assert_eq!(sni(&info).offset, 156 + 10);
    // A hello truncated inside a later record is still reported; the
    // hostname (now at 166..174) counts once its last byte is in.
    let info = parse_client_hello(&twice[..174]).unwrap();
    assert!(!info.complete);
    assert_eq!(sni(&info).host, "iana.org");
    assert_eq!(parse_client_hello(&twice[..173]).unwrap().sni, None);
}

#[test]
fn split_record_rejects_bad_positions() {
    let end = 5 + 1561;
    for at in [0, 5, end, end + 1, usize::MAX] {
        assert!(matches!(split_record(TLS_OPENSSL_IANA, at), Err(ProtoError::Unsupported(_))), "at {at}");
    }
    assert_eq!(split_record(&TLS_OPENSSL_IANA[..300], 100), Err(ProtoError::Truncated));
    assert_eq!(split_record(b"GET / HTTP/1.1\r\n", 7), Err(ProtoError::NotMatching("TLS ClientHello")));
}

#[test]
fn replace_sni_rewrites_every_enclosing_length() {
    for e in &EXPECTED {
        for new_host in ["a.io", "www.example.com", "a-much-longer-hostname.subdomain.example.net"] {
            let out = replace_sni(e.payload, new_host).unwrap();
            let delta = new_host.len() as isize - e.host.len() as isize;
            assert_eq!(out.len() as isize, e.payload.len() as isize + delta);
            let info = parse_client_hello(&out).unwrap();
            assert!(info.complete);
            assert_eq!(info.record_len as isize, e.record_len as isize + delta);
            assert_eq!(info.handshake_len as isize, e.handshake_len as isize + delta);
            assert_eq!(info.alpn, e.alpn);
            assert_eq!(info.has_ech, e.ech);
            let s = sni(&info);
            assert_eq!((s.host.as_str(), s.offset, s.ext_offset), (new_host, e.offset, e.ext_offset));
            // Everything after the hostname is byte-identical.
            assert_eq!(&out[s.offset + s.len..], &e.payload[e.offset + e.host.len()..]);
            assert_eq!(rustls_view(&out).unwrap().0.as_deref(), Some(new_host), "{} -> {new_host}", e.host);
        }
    }
}

#[test]
fn replace_sni_errors() {
    assert_eq!(replace_sni(&TLS_OPENSSL_IANA[..400], "x.com"), Err(ProtoError::Truncated));
    assert!(matches!(replace_sni(TLS_OPENSSL_IANA, ""), Err(ProtoError::Unsupported(_))));
    let split = split_record(TLS_OPENSSL_IANA, 100).unwrap();
    assert!(matches!(replace_sni(&split, "x.com"), Err(ProtoError::Unsupported(_))));
    let no_sni = build_client_hello(&FakeClientHelloOptions { sni: String::new(), ..Default::default() });
    assert!(matches!(replace_sni(&no_sni, "x.com"), Err(ProtoError::Unsupported(_))));
    let huge = "a".repeat(20_000);
    assert!(matches!(replace_sni(TLS_OPENSSL_IANA, &huge), Err(ProtoError::Unsupported(_))));
}

#[test]
fn fake_hello_defaults_look_like_chrome() {
    let hello = build_client_hello(&FakeClientHelloOptions::default());
    assert_eq!(hello.len(), 517, "Chrome's classic padded size");
    let info = parse_client_hello(&hello).unwrap();
    assert!(info.complete);
    assert_eq!(info.record_version, 0x0301);
    assert_eq!(info.record_len, 512);
    assert_eq!(sni(&info).host, "www.google.com");
    assert_eq!(&hello[sni(&info).offset..sni(&info).offset + 14], b"www.google.com");
    assert_eq!(info.alpn, ["h2", "http/1.1"]);
    assert!(!info.has_ech);
    let (server_name, alpn) = rustls_view(&hello).unwrap();
    assert_eq!(server_name.as_deref(), Some("www.google.com"));
    assert_eq!(alpn, [b"h2".to_vec(), b"http/1.1".to_vec()]);
}

#[test]
fn fake_hello_options() {
    let build = |sni: &str, seed, pad_to| build_client_hello(&FakeClientHelloOptions { sni: sni.into(), seed, pad_to });
    assert_eq!(build("a.b", 1, Some(517)), build("a.b", 1, Some(517)), "deterministic");
    assert_ne!(build("a.b", 1, Some(517)), build("a.b", 2, Some(517)), "seeded");
    let unpadded = build("a.b", 1, None);
    assert!(unpadded.len() < 517);
    assert_eq!(build("a.b", 1, Some(10)), unpadded, "small targets add nothing");
    assert_eq!(build("a.b", 1, Some(unpadded.len() + 4)).len(), unpadded.len() + 4);
    // Padding needs 4 bytes of extension header, so tiny gaps overshoot.
    assert_eq!(build("a.b", 1, Some(unpadded.len() + 1)).len(), unpadded.len() + 4);
    assert_eq!(build("a.b", 1, Some(1_000_000)).len(), 5 + 16384);
    assert_eq!(build("a.b", 1, Some(2000)).len(), 2000);

    let mixed = build("Mixed.Example.COM", 0, Some(517));
    let info = parse_client_hello(&mixed).unwrap();
    assert_eq!(sni(&info).host, "mixed.example.com");
    assert_eq!(&mixed[sni(&info).offset..sni(&info).offset + 17], b"Mixed.Example.COM");

    let none = build("", 0, Some(517));
    assert_eq!(none.len(), 517);
    assert_eq!(parse_client_hello(&none).unwrap().sni, None);

    let long = build(&"x".repeat(300), 0, None);
    assert_eq!(sni(&parse_client_hello(&long).unwrap()).len, 253);

    for (sni_name, pad) in [("example.org", None), ("example.org", Some(1400)), ("", Some(600)), ("x.y", Some(16389))] {
        let hello = build(sni_name, 9, pad);
        let expected = (!sni_name.is_empty()).then(|| sni_name.to_owned());
        assert_eq!(rustls_view(&hello).unwrap().0, expected, "{sni_name} {pad:?}");
    }
}

#[test]
fn rejects_non_hellos() {
    let server_hello = [0x16, 0x03, 0x03, 0x00, 0x04, 0x02, 0x00, 0x00, 0x00];
    assert!(is_server_hello(&server_hello));
    assert!(!is_client_hello(&server_hello));
    assert_eq!(parse_client_hello(&server_hello), Err(ProtoError::NotMatching("TLS ClientHello")));
    assert_eq!(parse_client_hello(&[0x16, 0x03, 0x01, 0x02]), Err(ProtoError::Truncated));
    assert_eq!(
        parse_client_hello(&[0x17, 0x03, 0x03, 0x00, 0x10, 0x01]),
        Err(ProtoError::NotMatching("TLS ClientHello"))
    );
    assert_eq!(parse_client_hello_handshake(&[0x02, 0, 0, 0]), Err(ProtoError::NotMatching("TLS ClientHello")));
}

const CCS: [u8; 6] = [0x14, 0x03, 0x03, 0x00, 0x01, 0x01];

#[test]
fn a_hello_is_found_behind_change_cipher_spec_records() {
    let hello = TLS_EDGE_YOUTUBE;
    assert_eq!(client_hello_offset(hello), Some(0));
    assert!(is_change_cipher_spec(&CCS) && !is_change_cipher_spec(hello));
    for records in 1..=4 {
        let payload = [CCS.repeat(records).as_slice(), hello].concat();
        let at = client_hello_offset(&payload).unwrap();
        assert_eq!(at, 6 * records);
        // Offsets parsed behind the records are the hello's own.
        assert_eq!(parse_client_hello(&payload[at..]).unwrap(), parse_client_hello(hello).unwrap());
    }
    // The first segment of a hello cut behind its CCS is found as well.
    assert_eq!(client_hello_offset(&[CCS.as_slice(), &hello[..600]].concat()), Some(6));
    // Too many records, a record that is not a ChangeCipherSpec, or nothing
    // behind them: no hello.
    assert_eq!(client_hello_offset(&[CCS.repeat(5).as_slice(), hello].concat()), None);
    let alert = [0x15, 0x03, 0x03, 0x00, 0x02, 0x01, 0x00];
    assert_eq!(client_hello_offset(&[alert.as_slice(), hello].concat()), None);
    let long_ccs = [0x14, 0x03, 0x03, 0x00, 0x02, 0x01, 0x01];
    assert_eq!(client_hello_offset(&[long_ccs.as_slice(), hello].concat()), None);
    assert_eq!(client_hello_offset(&CCS), None);
    assert_eq!(client_hello_offset(&CCS[..4]), None);
    assert_eq!(client_hello_offset(&[CCS.as_slice(), &[0x17, 0x03, 0x03, 0x00, 0x10, 0x01]].concat()), None);
    assert_eq!(client_hello_offset(&[]), None);
}

/// A first segment too short for the cheap header test may still start a
/// hello: as little as its first byte, alone or behind whole
/// ChangeCipherSpec records.
#[test]
fn a_hello_may_start_in_a_tiny_segment() {
    let hello = TLS_EDGE_YOUTUBE;
    for records in 0..=4 {
        let payload = [CCS.repeat(records).as_slice(), hello].concat();
        let at = 6 * records;
        assert_eq!(client_hello_start(&payload), Some(at));
        for len in 1..6 {
            let prefix = &payload[..at + len];
            assert_eq!(client_hello_offset(prefix), None, "{prefix:02x?}");
            assert_eq!(client_hello_start(prefix), Some(at), "{prefix:02x?}");
        }
    }
    // Not a handshake record, or not a whole ChangeCipherSpec in front.
    for payload in [
        &[][..],
        &[0x17],
        &[0x16, 0x02],
        &[0x16, 0x03, 0x01, 0x02, 0x00, 0x02],
        &CCS,
        &CCS[..4],
        &[0x14, 0x03, 0x03, 0x00, 0x01, 0x02, 0x16],
        &[0x15, 0x03, 0x03, 0x00, 0x02, 0x01, 0x00, 0x16, 0x03],
    ] {
        assert_eq!(client_hello_start(payload), None, "{payload:02x?}");
    }
    assert_eq!(client_hello_start(&[CCS.repeat(5).as_slice(), &hello[..3]].concat()), None, "too many records");
}

/// Right after the first hello, only a TLS 1.3 client's second hello (the
/// answer to a HelloRetryRequest) is taken for one: a TLS 1.2 client's
/// encrypted Finished that starts like a hello is not, and neither is less
/// than the hello's first 6 bytes (a lone 0x16 would hold the connection
/// for nothing).
#[test]
fn a_second_hello_has_the_header_of_a_tls_1_3_hello() {
    for hello in [TLS_EDGE_YOUTUBE, TLS_CHROME_DISCORD] {
        for records in 0..=1 {
            let payload = [CCS.repeat(records).as_slice(), hello].concat();
            let at = 6 * records;
            for len in 1..=hello.len() {
                let expected = (len >= 6).then_some(at);
                assert_eq!(second_client_hello_start(&payload[..at + len]), expected, "{len} bytes");
                if len < 6 {
                    assert_eq!(client_hello_start(&payload[..at + len]), Some(at), "a first hello may start so");
                }
            }
        }
    }
    // A Finished record (32 bytes of ChaCha20-Poly1305 or CBC ciphertext)
    // whose first byte happens to be 1.
    let mut finished = vec![0x16, 0x03, 0x03, 0x00, 0x20, 0x01];
    finished.extend((1..32u8).map(|b| b.wrapping_mul(37)));
    for payload in [finished.clone(), [CCS.as_slice(), &finished].concat()] {
        assert!(client_hello_start(&payload).is_some());
        assert_eq!(second_client_hello_start(&payload), None, "{payload:02x?}");
    }
    // A TLS 1.0 or 1.1 hello, a hello of 64 KiB or more.
    for (at, value) in [(10, 1), (10, 2), (9, 2), (6, 1)] {
        let mut other = TLS_EDGE_YOUTUBE.to_vec();
        other[at] = value;
        assert_eq!(second_client_hello_start(&other), None, "byte {at} = {value}");
    }
    assert_eq!(second_client_hello_start(&[0x17, 0x03, 0x03]), None);
}

#[test]
fn grease_and_unusual_extensions_are_skipped() {
    // Hand-built hello: GREASE extension first, empty-name ALPN entry, a
    // server_name list whose first entry is not a host_name.
    let mut ext = Vec::new();
    ext.extend_from_slice(&[0x3a, 0x3a, 0x00, 0x01, 0x00]); // GREASE ext with 1 byte
    ext.extend_from_slice(&[0x00, 0x10, 0x00, 0x07, 0x00, 0x05, 0x00, 0x03, b'h', b'2', b'c']); // ALPN with empty name
    ext.extend_from_slice(&[0x00, 0x00, 0x00, 0x0c, 0x00, 0x0a]);
    ext.extend_from_slice(&[0x07, 0x00, 0x01, b'z']); // unknown name type
    ext.extend_from_slice(&[0x00, 0x00, 0x03, b'A', b'.', b'b']);
    ext.extend_from_slice(&[0xfe, 0x0d, 0x00, 0x00]); // ECH (empty)
    let mut body = vec![0x03, 0x03];
    body.extend_from_slice(&[0x11; 32]);
    body.extend_from_slice(&[0x00, 0x00, 0x02, 0x1a, 0x1a, 0x01, 0x00]);
    body.extend_from_slice(&u16::try_from(ext.len()).unwrap().to_be_bytes());
    body.extend_from_slice(&ext);
    let mut msg = vec![0x01, 0x00];
    msg.extend_from_slice(&u16::try_from(body.len()).unwrap().to_be_bytes());
    msg.extend_from_slice(&body);
    let record = as_record(&msg);

    let info = parse_client_hello(&record).unwrap();
    assert!(info.complete);
    assert_eq!(info.alpn, ["h2c"]);
    assert!(info.has_ech);
    let s = sni(&info);
    assert_eq!(s.host, "a.b");
    assert_eq!(&record[s.offset..s.offset + 3], b"A.b");
}

#[test]
fn hello_without_extensions() {
    // TLS 1.2-style: nothing after compression methods.
    let mut msg = vec![0x01, 0x00, 0x00, 0x29, 0x03, 0x03];
    msg.extend_from_slice(&[0x22; 32]);
    msg.extend_from_slice(&[0x00, 0x00, 0x02, 0x00, 0x2f, 0x01, 0x00]);
    let info = parse_client_hello(&as_record(&msg)).unwrap();
    assert!(info.complete);
    assert_eq!(info.sni, None);
    assert!(info.alpn.is_empty());
}

#[test]
fn non_ascii_sni_is_ignored() {
    let mut payload = TLS_OPENSSL_IANA.to_vec();
    payload[156] = 0xC3; // UTF-8 lead byte inside "iana.org"
    let info = parse_client_hello(&payload).unwrap();
    assert!(info.complete);
    assert_eq!(info.sni, None);
}

#[test]
fn real_server_hellos_echo_the_session_id_of_the_hello_they_answer() {
    let rfc = parse_server_hello(RFC8448_SERVER_HELLO).unwrap();
    assert_eq!(Some(rfc.session_id), parse_client_hello(RFC8448_CLIENT_HELLO).unwrap().session_id);
    assert_eq!(rfc.selected_version, Some(0x0304));

    let server = rustls_server();
    for hello in TLS_HELLOS {
        let sent = parse_client_hello(hello).unwrap().session_id.expect("session id");
        let answer = rustls_answer(&server, hello).unwrap();
        assert!(is_server_hello(&answer));
        let info = parse_server_hello(&answer).unwrap();
        assert_eq!(info.session_id, sent, "TLS 1.3 echoes legacy_session_id");
        assert_eq!((info.legacy_version, info.selected_version), (0x0303, Some(0x0304)));
        assert!(info.cipher_suite.is_some() && !info.hello_retry_request);
    }
}

#[test]
fn a_fake_that_reaches_the_server_is_answered_with_its_own_session_id() {
    // The fake planners build: the real hello with another name and a
    // fresh session id (see fastdpi-desync). A server that gets it answers
    // it, and the echo gives it away.
    let server = rustls_server();
    for hello in [TLS_CHROME_DISCORD, TLS_SCHANNEL_GOOGLE, TLS_OPENSSL_IANA] {
        let real = parse_client_hello(hello).unwrap().session_id.unwrap();
        let mut fake = replace_sni(hello, "www.google.com").unwrap();
        let fresh: Vec<u8> = real.as_bytes().iter().map(|b| b ^ 0x5a).collect();
        fake[44..76].copy_from_slice(&fresh);
        let echo = parse_server_hello(&rustls_answer(&server, &fake).unwrap()).unwrap().session_id;
        assert_eq!(echo, SessionId::new(&fresh).unwrap());
        assert_ne!(echo, real);
    }
}

#[test]
fn tls12_server_hello_parses() {
    let config = {
        let base = rustls_server();
        let mut config = (*base).clone();
        config.session_storage = std::sync::Arc::new(rustls::server::NoServerSessionStorage {});
        config
    };
    // A TLS 1.2-only client: no supported_versions, so rustls answers in
    // TLS 1.2 and does not echo the session id.
    let mut hello = build_client_hello(&FakeClientHelloOptions { sni: "a.example".into(), seed: 3, pad_to: None });
    let versions = hello.windows(4).position(|w| w == [0x00, 0x2b, 0x00, 0x05]).expect("supported_versions");
    // Rename the extension to an unknown type so the server ignores it.
    hello[versions] = 0xfa;
    let answer = rustls_answer(&std::sync::Arc::new(config), &hello).unwrap();
    let server = parse_server_hello(&answer).unwrap();
    assert_eq!(server.legacy_version, 0x0303);
    assert_eq!(server.selected_version, None);
    assert!(server.session_id.is_empty(), "no session storage, no id");
}

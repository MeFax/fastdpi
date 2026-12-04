//! ClientHello parsing against real hellos produced by rustls, and
//! validation of our synthesized / rewritten hellos by a real TLS server
//! implementation (rustls `Acceptor`).

mod common;

use common::{append_extension, rustls_client_hello, rustls_server_view};
use fastdpi_proto::ProtoError;
use fastdpi_proto::tls::{
    ClientHelloInfo, EXT_ENCRYPTED_CLIENT_HELLO, FakeClientHelloOptions, build_client_hello,
    is_client_hello, is_server_hello, parse_client_hello, parse_client_hello_handshake,
    replace_sni, split_record,
};

const ALPN: &[&[u8]] = &[b"h2", b"http/1.1"];

const NAMES: &[&str] = &[
    "example.com",
    "www.google.com",
    "WWW.Example.COM",
    "xn--80ak6aa92e.com",
    "a.b",
    "rr3---sn-4g5e6nz7.googlevideo.com",
    "a-very-long-label-that-is-still-valid-0123456789-abcdefghijklmn.example.org",
];

fn assert_sni(hello: &[u8], info: &ClientHelloInfo, name: &str) {
    let sni = info.sni.as_ref().expect("sni present");
    assert_eq!(sni.host, name.to_ascii_lowercase());
    assert_eq!(sni.len, name.len());
    assert!(hello[sni.offset..sni.offset + sni.len].eq_ignore_ascii_case(name.as_bytes()));
    assert_eq!(
        &hello[sni.ext_offset..sni.ext_offset + 2],
        &[0, 0],
        "ext_offset points at type 0x0000"
    );
}

#[test]
fn rustls_hellos_parse() {
    for name in NAMES {
        let hello = rustls_client_hello(name, ALPN);
        assert!(is_client_hello(&hello));
        assert!(!is_server_hello(&hello));
        let info = parse_client_hello(&hello).unwrap();
        assert!(info.complete, "{name}");
        assert_eq!(info.record_len, hello.len() - 5);
        assert_eq!(info.handshake_len, hello.len() - 9);
        assert_eq!(info.record_version >> 8, 3);
        assert_eq!(info.alpn, ["h2", "http/1.1"]);
        assert!(!info.has_ech);
        assert_sni(&hello, &info, name);

        // Same message without the record layer.
        let bare = parse_client_hello_handshake(&hello[5..]).unwrap();
        let sni = bare.sni.as_ref().unwrap();
        assert_eq!(sni.offset + 5, info.sni.as_ref().unwrap().offset);
        assert_eq!(bare.alpn, info.alpn);
        assert_eq!((bare.record_version, bare.record_len), (0, 0));
    }
}

#[test]
fn rustls_hello_without_alpn_or_sni() {
    let hello = rustls_client_hello("example.net", &[]);
    let info = parse_client_hello(&hello).unwrap();
    assert!(info.alpn.is_empty());
    assert_sni(&hello, &info, "example.net");

    // rustls sends no server_name for IP addresses.
    let hello = rustls_client_hello("192.0.2.1", ALPN);
    let info = parse_client_hello(&hello).unwrap();
    assert!(info.complete);
    assert!(info.sni.is_none());
    assert_eq!(info.alpn, ["h2", "http/1.1"]);
}

/// Every prefix of a hello must parse without panicking; the SNI appears
/// exactly when the hostname is fully captured.
fn check_all_truncations(hello: &[u8]) {
    let full = parse_client_hello(hello).unwrap();
    let sni = full.sni.clone().unwrap();
    for cut in 0..=hello.len() {
        let part = &hello[..cut];
        match parse_client_hello(part) {
            Err(e) => {
                assert!(cut < 6, "cut {cut}: {e}");
                assert_eq!(e, ProtoError::Truncated);
            }
            Ok(info) => {
                assert!(cut >= 6);
                assert_eq!(info.record_len, full.record_len);
                assert_eq!(info.complete, cut >= 9 + full.handshake_len, "cut {cut}");
                if cut >= 9 {
                    assert_eq!(info.handshake_len, full.handshake_len);
                }
                assert_eq!(info.sni.is_some(), cut >= sni.offset + sni.len, "cut {cut}");
                if let Some(s) = &info.sni {
                    assert_eq!(s, &sni);
                }
                assert!(full.alpn.starts_with(&info.alpn), "cut {cut}");
            }
        }
        // The bare handshake parser is equally tolerant.
        if cut > 5 {
            let bare = parse_client_hello_handshake(&hello[5..cut]).unwrap();
            assert_eq!(bare.sni.is_some(), cut >= sni.offset + sni.len);
        }
    }
}

#[test]
fn rustls_hello_truncated_at_every_length() {
    for name in ["example.com", "WWW.Example.COM"] {
        check_all_truncations(&rustls_client_hello(name, ALPN));
    }
}

#[test]
fn large_hello_truncated_at_every_length() {
    // Post-quantum hellos are ~1.7 KB: larger than one TCP segment.
    let hello = build_client_hello(&FakeClientHelloOptions {
        sni: "pq.example.com".into(),
        seed: 1,
        pad_to: Some(1750),
    });
    assert_eq!(hello.len(), 1750);
    check_all_truncations(&hello);

    // First segment of a 1460-MSS split: SNI and ALPN are early, so both are
    // already visible.
    let first = parse_client_hello(&hello[..1460]).unwrap();
    assert!(!first.complete);
    assert_eq!(first.record_len, 1745);
    assert_eq!(first.sni.unwrap().host, "pq.example.com");
    assert_eq!(first.alpn, ["h2", "http/1.1"]);
}

#[test]
fn replace_sni_on_real_hello() {
    for name in ["example.com", "www.google.com"] {
        let hello = rustls_client_hello(name, ALPN);
        for new in [
            "a.io",
            "www.example.org",
            "much-longer-replacement-hostname.example.net",
            name,
        ] {
            let out = replace_sni(&hello, new).unwrap();
            assert_eq!(out.len() + name.len(), hello.len() + new.len());
            let info = parse_client_hello(&out).unwrap();
            assert!(info.complete);
            assert_eq!(info.record_len, out.len() - 5);
            assert_sni(&out, &info, new);
            assert_eq!(info.alpn, ["h2", "http/1.1"]);
            // Everything except the hostname is untouched.
            let old_sni = parse_client_hello(&hello).unwrap().sni.unwrap();
            assert_eq!(
                out[old_sni.offset + new.len()..],
                hello[old_sni.offset + old_sni.len..]
            );
            // A real TLS server parses the rewritten hello.
            let (seen, alpn) = rustls_server_view(&out);
            assert_eq!(seen.as_deref(), Some(new));
            assert_eq!(alpn, [b"h2".to_vec(), b"http/1.1".to_vec()]);
        }
        // Truncated input is refused.
        assert_eq!(
            replace_sni(&hello[..hello.len() - 1], "x.com"),
            Err(ProtoError::Truncated)
        );
    }
    let ip_hello = rustls_client_hello("192.0.2.1", ALPN);
    assert!(matches!(
        replace_sni(&ip_hello, "x.com"),
        Err(ProtoError::Unsupported(_))
    ));
}

#[test]
fn built_hello_is_accepted_by_rustls() {
    for pad_to in [None, Some(517), Some(1750)] {
        for name in ["www.google.com", "example.com"] {
            let hello = build_client_hello(&FakeClientHelloOptions {
                sni: name.into(),
                seed: 99,
                pad_to,
            });
            if let Some(p) = pad_to {
                assert!(hello.len() >= p);
            }
            let (seen, alpn) = rustls_server_view(&hello);
            assert_eq!(seen.as_deref(), Some(name));
            assert_eq!(alpn, [b"h2".to_vec(), b"http/1.1".to_vec()]);
            let info = parse_client_hello(&hello).unwrap();
            assert_sni(&hello, &info, name);
        }
    }
}

#[test]
fn split_record_is_accepted_by_rustls() {
    let hello = rustls_client_hello("split.example.com", ALPN);
    let sni = parse_client_hello(&hello).unwrap().sni.unwrap();
    for at in [
        6,
        7,
        8,
        sni.ext_offset,
        sni.offset,
        sni.offset + sni.len / 2,
        sni.offset + sni.len,
        hello.len() - 1,
    ] {
        let out = split_record(&hello, at).unwrap();
        assert_eq!(out.len(), hello.len() + 5);
        let (seen, _) = rustls_server_view(&out);
        assert_eq!(seen.as_deref(), Some("split.example.com"), "split at {at}");
        let info = parse_client_hello(&out).unwrap();
        assert!(info.complete);
        assert_eq!(info.record_len, at - 5);
        assert_eq!(info.sni.unwrap().host, "split.example.com");
        assert_eq!(info.alpn, ["h2", "http/1.1"]);
    }
}

#[test]
fn ech_and_grease_extensions() {
    let hello = build_client_hello(&FakeClientHelloOptions {
        sni: "public.example".into(),
        seed: 5,
        pad_to: None,
    });
    let with_grease = append_extension(&hello, 0x0a0a, &[]);
    let with_ech = append_extension(&with_grease, EXT_ENCRYPTED_CLIENT_HELLO, &[0; 40]);
    let info = parse_client_hello(&with_ech).unwrap();
    assert!(info.complete);
    assert!(info.has_ech);
    assert_eq!(info.sni.unwrap().host, "public.example");
    // The flag is known as soon as the extension header is visible.
    let ech_at = with_ech.len() - 44;
    assert!(parse_client_hello(&with_ech[..ech_at + 2]).unwrap().has_ech);
    assert!(!parse_client_hello(&with_ech[..ech_at + 1]).unwrap().has_ech);
    assert!(!parse_client_hello(&with_grease).unwrap().has_ech);
}

#[test]
fn rejects_non_hellos() {
    let hello = rustls_client_hello("example.com", ALPN);
    let mut server_hello = hello.clone();
    server_hello[5] = 2;
    assert!(is_server_hello(&server_hello));
    assert_eq!(
        parse_client_hello(&server_hello),
        Err(ProtoError::NotMatching("TLS ClientHello"))
    );
    let mut app_data = hello.clone();
    app_data[0] = 0x17;
    assert_eq!(
        parse_client_hello(&app_data),
        Err(ProtoError::NotMatching("TLS ClientHello"))
    );
    let mut sslv2ish = hello;
    sslv2ish[1] = 2;
    assert_eq!(
        parse_client_hello(&sslv2ish),
        Err(ProtoError::NotMatching("TLS ClientHello"))
    );
}

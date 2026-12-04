//! Fuzz-style robustness tests: thousands of random, truncated and mutated
//! inputs through every parser. The only assertion that matters for most of
//! them is "does not panic"; where invariants exist they are checked too.

mod common;

use common::rfc_vectors::{V1_CLIENT_INITIAL, V2_CLIENT_INITIAL};
use common::{Rng, rustls_client_hello, unhex};
use fastdpi_proto::tls::{self, FakeClientHelloOptions};
use fastdpi_proto::{dns, http, inspect, quic};

const ITERATIONS: usize = 20_000;

/// Runs every parser of the crate on `input`.
fn run_all(input: &[u8], rng: &mut Rng) {
    if let Ok(info) = tls::parse_client_hello(input) {
        if let Some(sni) = &info.sni {
            assert!(sni.offset + sni.len <= input.len());
            assert!(sni.ext_offset < sni.offset);
            assert!(!sni.host.is_empty() && sni.host.is_ascii());
        }
        if info.complete {
            assert!(
                info.handshake_len + 9 <= input.len(),
                "a complete hello is inside the payload"
            );
        }
    }
    if let Some(msg) = input.get(rng.below(8).min(input.len())..) {
        let _ = tls::parse_client_hello_handshake(msg);
    }
    if let Ok(out) = tls::replace_sni(input, "replaced.example") {
        assert_eq!(
            tls::parse_client_hello(&out).unwrap().sni.unwrap().host,
            "replaced.example"
        );
    }
    let at = rng.below(input.len() + 8);
    if let Ok(out) = tls::split_record(input, at) {
        assert_eq!(out.len(), input.len() + 5);
    }
    let _ = tls::is_server_hello(input);

    if let Ok(info) = quic::parse_initial(input) {
        assert!(info.dcid.len() <= 20 && info.scid.len() <= 20);
    }
    let _ = quic::parse_initial_header(input);

    if let Ok(info) = http::parse_request(input) {
        let mut copy = input.to_vec();
        assert!(info.uri_offset <= input.len());
        let _ = http::host_case(&mut copy, &info);
        let _ = http::host_mix_case(&mut copy, &info);
        let _ = http::host_remove_space(&mut copy, &info);
        assert_eq!(
            copy.len(),
            input.len(),
            "HTTP tampering must preserve the length"
        );
    }
    let _ = http::parse_response(input);

    let _ = dns::parse_query(input);
    let _ = dns::parse_header(input);
    let _ = dns::parse_response_addrs(input);

    for (proto, port) in [(6, 443), (6, 80), (17, 53), (17, 443), (17, 50_000), (1, 0)] {
        let _ = inspect(proto, port, input);
    }
}

#[test]
fn random_bytes() {
    let mut rng = Rng::new(1);
    for _ in 0..ITERATIONS {
        let len = match rng.below(4) {
            0 => rng.below(16),
            1 => rng.below(128),
            2 => rng.below(1500),
            _ => 1200 + rng.below(100),
        };
        let input = rng.bytes(len);
        run_all(&input, &mut rng);
    }
}

#[test]
fn random_bytes_with_valid_prefixes() {
    let prefixes: &[&[u8]] = &[
        &[0x16, 0x03, 0x01],
        &[
            0x16, 0x03, 0x03, 0x02, 0x00, 0x01, 0x00, 0x01, 0xfc, 0x03, 0x03,
        ],
        &[0xc0, 0x00, 0x00, 0x00, 0x01],
        &[0xc3, 0x00, 0x00, 0x00, 0x01, 0x08],
        &[0xd0, 0x6b, 0x33, 0x43, 0xcf],
        b"GET ",
        b"GET / HTTP/1.1\r\nHost:",
        b"CONNECT example.com:443 HTTP/1.1\r\n",
        b"HTTP/1.1 ",
        b"HTTP/1.1 301 Moved\r\nLocation:",
        &[
            0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ],
        &[
            0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x05, 0x00, 0x00, 0x00, 0x00,
        ],
        &[0x00, 0x01, 0x00, 0x46],
        &[0x00, 0x01, 0x00, 0x00, 0x21, 0x12, 0xa4, 0x42],
    ];
    let mut rng = Rng::new(2);
    for i in 0..ITERATIONS {
        let mut input = prefixes[i % prefixes.len()].to_vec();
        let extra = rng.below(400);
        input.extend(rng.bytes(extra));
        run_all(&input, &mut rng);
        // DNS names built from compression pointers and labels only.
        if i % 4 == 0 {
            let mut m = prefixes[10 + (i / 4) % 2].to_vec();
            for _ in 0..rng.below(40) {
                if rng.below(2) == 0 {
                    m.extend_from_slice(&[0xc0, rng.below(256) as u8]);
                } else {
                    let n = rng.below(5);
                    m.push(n as u8);
                    m.extend(rng.bytes(n));
                }
            }
            run_all(&m, &mut rng);
        }
    }
}

#[test]
fn mutated_valid_messages() {
    let seeds: Vec<Vec<u8>> = vec![
        rustls_client_hello("example.com", &[b"h2", b"http/1.1"]),
        tls::build_client_hello(&FakeClientHelloOptions::default()),
        tls::build_client_hello(&FakeClientHelloOptions {
            pad_to: Some(1750),
            ..Default::default()
        }),
        tls::split_record(
            &tls::build_client_hello(&FakeClientHelloOptions::default()),
            100,
        )
        .unwrap(),
        unhex(V1_CLIENT_INITIAL),
        unhex(V2_CLIENT_INITIAL),
        quic::build_decoy_initial("www.google.com", 1, 1200),
        http::build_request("example.com", "/index.html"),
        b"GET / HTTP/1.1\r\nHost: \t example.com:8080 \r\nAccept: */*\r\n\r\n".to_vec(),
        b"HTTP/1.1 302 Found\r\nLocation: http://example.com/\r\n\r\n".to_vec(),
        dns::build_query(7, "www.example.com", dns::TYPE_A),
        {
            let mut r = dns::build_query(7, "example.com", dns::TYPE_A);
            r[2] |= 0x80;
            r[7] = 2;
            r.extend_from_slice(&[0xc0, 12, 0, 5, 0, 1, 0, 0, 0, 60, 0, 2, 0xc0, 12]);
            r.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 1, 2, 3, 4]);
            r
        },
    ];
    let mut rng = Rng::new(3);
    for i in 0..ITERATIONS * 2 {
        let seed = &seeds[i % seeds.len()];
        let input = rng.mutate(seed);
        run_all(&input, &mut rng);
    }
}

#[test]
fn every_truncation_of_valid_messages() {
    let mut rng = Rng::new(4);
    let seeds = [
        tls::build_client_hello(&FakeClientHelloOptions {
            pad_to: Some(1750),
            ..Default::default()
        }),
        http::build_request("example.com", "/"),
        dns::build_query(1, "a.b.c.example.com", dns::TYPE_AAAA),
        unhex(V2_CLIENT_INITIAL),
    ];
    for seed in &seeds {
        for cut in 0..=seed.len() {
            run_all(&seed[..cut], &mut rng);
        }
    }
}

/// Random frame payloads inside *validly encrypted* Initials, so the frame
/// walker and CRYPTO reassembly see adversarial plaintext.
#[test]
fn random_plaintext_in_sealed_initials() {
    let hello = tls::build_client_hello(&FakeClientHelloOptions::default());
    let mut rng = Rng::new(5);
    for i in 0..4_000u32 {
        let mut frames = Vec::new();
        for _ in 0..rng.below(12) {
            match rng.below(6) {
                0 => {
                    let n = rng.below(20);
                    frames.extend(rng.bytes(n));
                }
                1 => frames.extend_from_slice(&[
                    0x06,
                    0xc0 | rng.below(64) as u8,
                    1,
                    2,
                    3,
                    4,
                    5,
                    6,
                    7,
                    0x10,
                ]),
                2 => frames.extend_from_slice(&[0x02, 0x40, 0x10, 0x00, 0xbf, 0xff, 0xff, 0xff]),
                3 => {
                    let start = rng.below(hello.len() - 5);
                    let end = start + rng.below(hello.len() - 5 - start);
                    quic::put_crypto_frame(&mut frames, start as u64, &hello[5 + start..5 + end]);
                }
                4 => frames.push(0x1c),
                _ => frames.extend_from_slice(&[0x00, 0x01]),
            }
        }
        let version = if i % 2 == 0 {
            quic::QUIC_V1
        } else {
            quic::QUIC_V2
        };
        let dcid_len = rng.below(21);
        let dcid = rng.bytes(dcid_len);
        let packet = quic::seal_client_initial(version, &dcid, &[], i, &frames, 1200).unwrap();
        let info = quic::parse_initial(&packet).expect("sealed packets always decrypt");
        assert_eq!(info.dcid, dcid);
        if let Some(sni) = &info.sni {
            assert_eq!(sni, "www.google.com");
        }
    }
}

#[test]
fn random_http_infos_never_panic() {
    let base = b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n".to_vec();
    let mut rng = Rng::new(6);
    let mut info = http::parse_request(&base).unwrap();
    for _ in 0..ITERATIONS {
        let mut p = rng.mutate(&base);
        let len = p.len();
        let pick = |rng: &mut Rng| match rng.below(4) {
            0 => None,
            1 => Some(usize::MAX - rng.below(8)),
            _ => Some(rng.below(len + 8)),
        };
        info.host_line_offset = pick(&mut rng);
        info.host_value_offset = pick(&mut rng);
        info.host_value_len = if rng.below(8) == 0 {
            usize::MAX
        } else {
            rng.below(len + 8)
        };
        let _ = http::host_case(&mut p, &info);
        let _ = http::host_mix_case(&mut p, &info);
        let _ = http::host_remove_space(&mut p, &info);
        assert_eq!(p.len(), len);
    }
}

#[test]
fn builders_never_panic() {
    let mut rng = Rng::new(7);
    for i in 0..2_000 {
        let name_len = rng.below(300);
        const ALPHABET: &[u8] = b" .-abcXYZ019\x7f";
        let name: String = (0..name_len)
            .map(|_| char::from(ALPHABET[rng.below(ALPHABET.len())]))
            .collect();
        let hello = tls::build_client_hello(&FakeClientHelloOptions {
            sni: name.clone(),
            seed: i,
            pad_to: [None, Some(0), Some(rng.below(20_000))][rng.below(3)],
        });
        let info = tls::parse_client_hello(&hello).unwrap();
        assert!(info.complete);
        assert!(hello.len() <= 5 + 16_384);
        let q = dns::build_query(i as u16, &name, dns::TYPE_A);
        assert!(q.len() <= 12 + 255 + 4);
        let _ = dns::parse_query(&q).unwrap();
        let req = http::build_request(&name, &name);
        assert!(http::is_http_request(&req));
        let fake = quic::build_fake_initial(rng.below(2_000), i);
        let _ = quic::parse_initial(&fake);
        let decoy = quic::build_decoy_initial(&name, i, rng.below(1_500));
        if !name.is_empty() {
            let _ = quic::parse_initial(&decoy).unwrap();
        }
    }
}

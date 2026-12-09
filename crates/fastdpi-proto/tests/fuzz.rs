//! Fuzz-style robustness test: random, truncated and mutated inputs through
//! every parser, mutator and the classifier. Nothing may panic (tests run
//! with overflow checks on, so arithmetic overflow counts as a panic), and
//! reported offsets must stay inside the payload.

mod common;

use common::*;
use fastdpi_proto::http::HttpRequestInfo;
use fastdpi_proto::{dns, http, inspect, quic, tls};

fn dns_response() -> Vec<u8> {
    hex("1a2b 8180 0001 0003 0000 0001 03777777 076578616d706c65 03636f6d 00 0001 0001
         c00c 0005 0001 00000e10 0002 c010 c010 0001 0001 00000e10 0004 5db8d70e
         c010 001c 0001 00000e10 0010 26062800021fcb07682080daaf6b8b2c 00 0029 04d0 00000000 0000")
}

/// Iteration multiplier; `FASTDPI_FUZZ_SCALE=50 cargo test` for a long run.
fn scale() -> usize {
    std::env::var("FASTDPI_FUZZ_SCALE").ok().and_then(|s| s.parse().ok()).unwrap_or(1)
}

/// Runs everything on `input` and checks the invariants callers rely on.
fn exercise(input: &[u8], rng: &mut Rng) {
    tls::is_client_hello(input);
    tls::is_server_hello(input);
    if let Ok(info) = tls::parse_server_hello(input) {
        assert!(info.session_id.len() <= tls::SessionId::MAX_LEN);
    }
    if let Ok(info) = tls::parse_client_hello(input)
        && let Some(sni) = &info.sni
    {
        assert!(sni.ext_offset < sni.offset, "{input:02x?}");
        assert!(info.sni_pos(sni.len).is_some_and(|end| end <= input.len()), "{input:02x?}");
        assert!(!sni.host.is_empty() && sni.host.len() == sni.len);
        let name: Vec<u8> = (0..sni.len).map(|i| input[info.sni_byte(i).unwrap()].to_ascii_lowercase()).collect();
        assert_eq!(name, sni.host.as_bytes(), "{input:02x?}");
    }
    if let Ok(info) = tls::parse_client_hello_handshake(input)
        && let Some(sni) = &info.sni
    {
        assert_eq!(input[sni.offset..sni.offset + sni.len].to_ascii_lowercase(), sni.host.as_bytes());
    }
    if let Ok(out) = tls::replace_sni(input, "replaced.example") {
        let info = tls::parse_client_hello(&out).expect("replace_sni output parses");
        assert_eq!(info.sni.expect("sni").host, "replaced.example");
    }
    let at = rng.below(input.len() + 2);
    if let Ok(out) = tls::split_record(input, at) {
        assert_eq!(out.len(), input.len() + 5);
    }

    http::is_http_request(input);
    if let Ok(info) = http::parse_request(input) {
        assert!(info.uri_offset <= input.len());
        if let Some(offset) = info.host_value_offset {
            assert!(offset + info.host_value_len <= input.len());
        }
        assert!(info.headers_end.is_none_or(|end| end <= input.len()));
        mutate_http(input, &info);
    }
    // Mutators get arbitrary, unrelated offsets too.
    let n = input.len() + 8;
    let bogus = HttpRequestInfo {
        method: "GET".into(),
        uri_offset: rng.below(n),
        host: None,
        host_line_offset: (rng.below(4) != 0).then_some(rng.below(n)),
        host_value_offset: (rng.below(4) != 0).then_some(rng.below(n)),
        host_value_len: if rng.below(8) == 0 { usize::MAX - rng.below(4) } else { rng.below(n) },
        headers_end: None,
        target_host: None,
    };
    mutate_http(input, &bogus);
    let _ = http::parse_response(input);

    let _ = dns::parse_header(input);
    let _ = dns::parse_query(input);
    let _ = dns::parse_response_addrs(input);
    if let Ok(tc) = dns::truncated_response(input, Some(1232)) {
        assert_eq!(dns::extensions(&tc).map(|e| e.udp_size.map(|(size, _)| size)), Ok(Some(1232)));
    }
    let mut clamped = input.to_vec();
    match dns::clamp_udp_payload_size(&mut clamped, 1232) {
        Ok(Some(size)) => assert!(size <= 1232 || dns::extensions(input).is_ok_and(|e| e.signed)),
        _ => assert_eq!(clamped, input, "only a clamp changes the message"),
    }

    if quic::is_initial(input)
        && let Ok(info) = quic::parse_initial(input)
    {
        assert!(info.dcid.len() <= 20 && info.scid.len() <= 20);
    }
    let _ = quic::parse_initials(&[input, input]);

    for (proto, port) in [(6, 443), (6, 80), (17, 53), (17, 443), (1, 0)] {
        let l7 = inspect(proto, port, input);
        let _ = (l7.protocol(), l7.host());
    }
}

fn mutate_http(input: &[u8], info: &HttpRequestInfo) {
    let mut buf = input.to_vec();
    http::host_case(&mut buf, info);
    http::host_mix_case(&mut buf, info);
    http::host_remove_space(&mut buf, info);
    assert_eq!(buf.len(), input.len(), "mutators must keep the length");
}

/// A copy of `base` with a few bytes changed (biased towards the headers and
/// length fields near the start) and sometimes cut short.
fn mutate(rng: &mut Rng, base: &[u8]) -> Vec<u8> {
    let mut v = base.to_vec();
    if v.is_empty() {
        return v;
    }
    for _ in 0..1 + rng.below(4) {
        let i = if rng.below(2) == 0 { rng.below(v.len()) } else { rng.below(v.len().min(256)) };
        v[i] = match rng.below(5) {
            0 => 0x00,
            1 => 0xFF,
            2 => v[i] ^ (1 << rng.below(8)),
            3 => v[i].wrapping_add(1),
            _ => rng.next_u64() as u8,
        };
    }
    if rng.below(3) == 0 {
        v.truncate(rng.below(v.len() + 1));
    }
    v
}

fn corpus() -> Vec<Vec<u8>> {
    let mut corpus: Vec<Vec<u8>> = TLS_HELLOS.iter().chain(QUIC_INITIALS.iter()).map(|v| v.to_vec()).collect();
    corpus.extend([HTTP_IANA, STUN, DISCORD_IP_DISCOVERY, QUIC_SHORT_HEADER].map(<[u8]>::to_vec));
    corpus.push(dns_response());
    corpus.push(RFC8448_SERVER_HELLO.to_vec());
    corpus.push(dns::build_query(1, "www.example.com", dns::TYPE_A));
    corpus.push(tls::build_client_hello(&tls::FakeClientHelloOptions::default()));
    corpus.push(tls::split_record(TLS_OPENSSL_IANA, 150).unwrap());
    corpus.push(quic::build_initial(&quic::FakeInitialOptions::default()));
    corpus.push(quic::build_fake_initial(1200, 1));
    corpus.push(b"HTTP/1.1 302 Found\r\nLocation: http://x/\r\n\r\n".to_vec());
    corpus
}

#[test]
fn every_prefix_of_every_vector() {
    let mut rng = Rng(1);
    for base in corpus() {
        for cut in 0..=base.len() {
            exercise(&base[..cut], &mut rng);
        }
    }
}

#[test]
fn mutated_vectors() {
    let mut rng = Rng(2);
    for base in corpus() {
        for _ in 0..400 * scale() {
            let input = mutate(&mut rng, &base);
            exercise(&input, &mut rng);
        }
    }
}

#[test]
fn random_bytes_with_protocol_prefixes() {
    let prefixes: [&[u8]; 10] = [
        b"",
        &[0x16, 0x03, 0x01],
        &[0x16, 0x03, 0x03, 0x00, 0x7a, 0x02, 0x00, 0x00, 0x76, 0x03, 0x03],
        &[0x16, 0x03, 0x01, 0x02, 0x00, 0x01, 0x00, 0x01, 0xfc, 0x03, 0x03],
        &[0xC3, 0x00, 0x00, 0x00, 0x01, 0x08],
        &[0xD3, 0x6b, 0x33, 0x43, 0xcf, 0x08],
        b"GET / HTTP/1.1\r\nHost: ",
        b"HTTP/1.1 ",
        &[0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x05],
        &[0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0],
    ];
    let mut rng = Rng(3);
    for round in 0..6000 * scale() {
        let prefix = prefixes[round % prefixes.len()];
        let mut input = prefix.to_vec();
        let len = rng.below(if round % 10 == 0 { 2000 } else { 120 });
        input.extend(rng.bytes(len));
        exercise(&input, &mut rng);
    }
}

#[test]
fn builders_never_panic() {
    let mut rng = Rng(4);
    for _ in 0..300 * scale() {
        let sni: String = (0..rng.below(300)).map(|_| char::from(b'a' + rng.below(26) as u8)).collect();
        let pad_to = [None, Some(rng.below(20_000))][rng.below(2)];
        let hello =
            tls::build_client_hello(&tls::FakeClientHelloOptions { sni: sni.clone(), seed: rng.next_u64(), pad_to });
        let info = tls::parse_client_hello(&hello).unwrap();
        assert!(info.complete);
        assert!(hello.len() <= 5 + 16384);

        let len = rng.below(3000);
        assert_eq!(quic::build_fake_initial(len, rng.next_u64()).len(), len);
        let opts = quic::FakeInitialOptions { sni, version: rng.next_u64() as u32, seed: rng.next_u64(), len };
        let initial = quic::build_initial(&opts);
        assert!(initial.len() >= len);
        assert!(quic::parse_initial(&initial).is_ok());

        let host_len = rng.below(40);
        let host: String = rng.bytes(host_len).iter().map(|&b| char::from(b)).collect();
        let request = http::build_request(&host, &host);
        assert!(http::parse_request(&request).unwrap().headers_end == Some(request.len()));
        let query = dns::build_query(1, &host, dns::TYPE_A);
        assert!(dns::parse_query(&query).is_ok());
    }
}

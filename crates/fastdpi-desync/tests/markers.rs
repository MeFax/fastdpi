//! The second-level domain markers `sld`, `midsld` and `endsld`.

use fastdpi_desync::strategy::second_level_domain;
use fastdpi_desync::{DesyncContext, Marker, Pos, Strategy, Verdict, apply, resolve_pos};
use fastdpi_packet::{Packet, TcpPacketBuilder};
use fastdpi_proto::tls::{self, FakeClientHelloOptions};
use fastdpi_proto::{L7, http};
use std::net::SocketAddr;

fn addr(s: &str) -> SocketAddr {
    s.parse().unwrap()
}

fn tcp(payload: &[u8], port: u16) -> Packet {
    TcpPacketBuilder::new(addr("10.0.0.2:50000"), SocketAddr::new([203, 0, 113, 9].into(), port))
        .seq(0x1000_0000)
        .ack(0x2000_0000)
        .ttl(128)
        .payload(payload.to_vec())
        .build()
}

fn tls_case(host: &str) -> (Packet, L7) {
    let hello = tls::build_client_hello(&FakeClientHelloOptions { sni: host.into(), seed: 1, pad_to: Some(517) });
    let l7 = L7::Tls(tls::parse_client_hello(&hello).unwrap());
    (tcp(&hello, 443), l7)
}

fn http_case(request: &str) -> (Packet, L7) {
    let l7 = L7::Http(http::parse_request(request.as_bytes()).unwrap());
    (tcp(request.as_bytes(), 80), l7)
}

/// The text a resolved marker range covers.
fn text_between(packet: &Packet, l7: &L7, from: Marker, to: Marker) -> String {
    let len = packet.payload().len();
    let start = resolve_pos(&Pos::marker(from, 0), l7, len).unwrap();
    let end = resolve_pos(&Pos::marker(to, 0), l7, len).unwrap();
    String::from_utf8(packet.payload()[start..end].to_vec()).unwrap()
}

#[test]
fn markers_parse_and_print() {
    let cases = [
        ("sld", Pos::marker(Marker::Sld, 0)),
        ("midsld", Pos::marker(Marker::MidSld, 0)),
        ("endsld", Pos::marker(Marker::EndSld, 0)),
        ("sld+1", Pos::marker(Marker::Sld, 1)),
        ("midsld-2", Pos::marker(Marker::MidSld, -2)),
        ("EndSLD-1", Pos::marker(Marker::EndSld, -1)),
    ];
    for (text, pos) in cases {
        assert_eq!(text.parse::<Pos>().unwrap(), pos, "{text}");
        assert_eq!(pos.to_string().parse::<Pos>().unwrap(), pos, "{text}");
    }
    assert_eq!(Pos::marker(Marker::MidSld, 1).to_string(), "midsld+1");
    for (input, canonical) in [
        ("disorder(1, MIDSLD)", "disorder(1, midsld)"),
        ("fakedsplit(midsld, fooling=badseq)", "fakedsplit(midsld, fooling=badseq)"),
        (
            "fake(fooling=badseq, tlsrec=sld) split(sld+1, endsld)",
            "fake(fooling=badseq, tlsrec=sld) split(sld+1, endsld)",
        ),
        ("ipfrag(midsld)", "ipfrag(midsld)"),
    ] {
        let strategy: Strategy = input.parse().unwrap();
        assert_eq!(strategy.to_string(), canonical);
        assert_eq!(canonical.parse::<Strategy>().unwrap(), strategy);
    }
    let error = "split(midsl)".parse::<Strategy>().unwrap_err();
    assert!(error.msg.contains("sld, midsld, endsld"), "{}", error.msg);
}

#[test]
fn second_level_domain_heuristic() {
    fn sld(host: &str) -> Option<&str> {
        second_level_domain(host).map(|r| &host[r])
    }
    assert_eq!(sld("youtube.com"), Some("youtube"));
    assert_eq!(sld("www.youtube.com"), Some("youtube"));
    assert_eq!(sld("a.b.c.discord.gg"), Some("discord"));
    // Two-label public suffixes move the SLD one label to the left.
    assert_eq!(sld("example.com.tr"), Some("example"));
    assert_eq!(sld("www.ekşi.com.tr"), None, "not ASCII");
    assert_eq!(sld("api.example.co.uk"), Some("example"));
    assert_eq!(sld("www.globo.com.br"), Some("globo"));
    assert_eq!(sld("WWW.EXAMPLE.COM.TR"), Some("EXAMPLE"));
    // ... but not when nothing is left in front of them.
    assert_eq!(sld("com.tr"), Some("com"));
    // Other two-label endings are an SLD and a TLD.
    assert_eq!(sld("discord.co"), Some("discord"));
    assert_eq!(sld("cdn.roblox.tr"), Some("roblox"));
    assert_eq!(sld("example.com."), Some("example"), "trailing dot");
    assert_eq!(sld("x.com"), Some("x"));
    for none in ["localhost", "com", "", ".", ".com", "a..com", "192.0.2.1", "2001:db8::1", "::1"] {
        assert_eq!(sld(none), None, "{none:?}");
    }
}

#[test]
fn tls_markers_cover_the_sld_of_the_server_name() {
    for (host, expected) in
        [("www.youtube.com", "youtube"), ("discord.com", "discord"), ("api.example.com.tr", "example")]
    {
        let (packet, l7) = tls_case(host);
        assert_eq!(text_between(&packet, &l7, Marker::Sld, Marker::EndSld), expected, "{host}");
        let L7::Tls(hello) = &l7 else { panic!() };
        let sni = hello.sni.as_ref().unwrap();
        let len = packet.payload().len();
        let at = |marker, offset| resolve_pos(&Pos::marker(marker, offset), &l7, len);
        let start = sni.offset + host.find(expected).unwrap();
        assert_eq!(at(Marker::Sld, 0), Some(start));
        assert_eq!(at(Marker::Sld, 1), Some(start + 1));
        assert_eq!(at(Marker::MidSld, 0), Some(start + expected.len() / 2));
        assert_eq!(at(Marker::EndSld, -1), Some(start + expected.len() - 1));
    }
}

#[test]
fn http_markers_use_the_host_header_without_port() {
    let (packet, l7) = http_case("GET / HTTP/1.1\r\nHost: WWW.Example.CO.UK:8080\r\nAccept: */*\r\n\r\n");
    assert_eq!(text_between(&packet, &l7, Marker::Sld, Marker::EndSld), "Example");
    assert_eq!(text_between(&packet, &l7, Marker::Sld, Marker::MidSld), "Exa");

    let (packet, l7) = http_case("GET / HTTP/1.1\r\nhost:   rutracker.org\r\n\r\n");
    assert_eq!(text_between(&packet, &l7, Marker::Sld, Marker::EndSld), "rutracker");
}

#[test]
fn unresolvable_sld_markers_are_ignored() {
    let len = 100;
    let at = |l7: &L7| resolve_pos(&Pos::marker(Marker::MidSld, 0), l7, len);
    let (_, ip_host) = http_case("GET / HTTP/1.1\r\nHost: 192.0.2.1\r\n\r\n");
    assert_eq!(at(&ip_host), None);
    let (_, v6_host) = http_case("GET / HTTP/1.1\r\nHost: [2001:db8::1]:80\r\n\r\n");
    assert_eq!(at(&v6_host), None);
    let (_, single_label) = http_case("GET / HTTP/1.1\r\nHost: intranet\r\n\r\n");
    assert_eq!(at(&single_label), None);
    let (_, no_host) = http_case("GET / HTTP/1.0\r\n\r\n");
    assert_eq!(at(&no_host), None);
    assert_eq!(at(&L7::Unknown), None);
}

#[test]
fn splitting_at_sld_markers() {
    let (packet, l7) = tls_case("www.youtube.com");
    let ctx = DesyncContext { hops: Some(12), fallback_ttl: 5, seed: 3, ..DesyncContext::default() };
    let Verdict::Replace(parts) = apply(&"split(sld, endsld)".parse().unwrap(), &packet, &l7, &ctx) else {
        panic!("expected a split")
    };
    assert_eq!(parts.len(), 3);
    assert_eq!(parts[1].payload(), b"youtube");
    let joined: Vec<u8> = parts.iter().flat_map(|p| p.payload().to_vec()).collect();
    assert_eq!(joined, packet.payload());

    // No SLD: the split degrades to the positions that do resolve.
    let (packet, l7) = tls_case("localhost");
    let Verdict::Replace(parts) = apply(&"split(1, midsld)".parse().unwrap(), &packet, &l7, &ctx) else {
        panic!("expected a split")
    };
    assert_eq!(parts.len(), 2);
    assert_eq!(parts[0].payload().len(), 1);
}

/// The bytes of `payload[start..end]` without the TLS record headers in it.
fn hello_bytes(payload: &[u8], headers: &[usize], start: usize, end: usize) -> String {
    let bytes = (start..end).filter(|&i| !headers.iter().any(|&h| (h..h + 5).contains(&i))).map(|i| payload[i]);
    String::from_utf8(bytes.collect()).unwrap()
}

/// A hello split into two TLS records anywhere inside the server name: the
/// server name markers still cut the name where they would without the
/// split, and never land inside the record header.
#[test]
fn sni_markers_across_a_record_boundary() {
    for host in ["www.youtube.com", "discord.com", "api.example.com.tr"] {
        let hello = tls::build_client_hello(&FakeClientHelloOptions { sni: host.into(), seed: 1, pad_to: Some(517) });
        let offset = tls::parse_client_hello(&hello).unwrap().sni.unwrap().offset;
        let sld = second_level_domain(host).unwrap();
        for at in offset + 1..offset + host.len() {
            let split = tls::split_record(&hello, at).unwrap();
            let l7 = L7::Tls(tls::parse_client_hello(&split).unwrap());
            let len = split.len();
            let pos = |marker| resolve_pos(&Pos::marker(marker, 0), &l7, len).unwrap();
            let headers = [at];
            let between = |from, to| hello_bytes(&split, &headers, pos(from), pos(to));
            assert_eq!(between(Marker::Sni, Marker::EndSni), host, "{host} at {at}");
            assert_eq!(between(Marker::Sni, Marker::MidSni), &host[..host.len() / 2], "{host} at {at}");
            assert_eq!(between(Marker::Sld, Marker::EndSld), &host[sld.clone()], "{host} at {at}");
            let mid_sld = sld.start + sld.len() / 2;
            assert_eq!(between(Marker::Sld, Marker::MidSld), &host[sld.start..mid_sld], "{host} at {at}");
            for marker in [Marker::Sni, Marker::MidSni, Marker::EndSni, Marker::Sld, Marker::MidSld, Marker::EndSld] {
                let p = pos(marker);
                assert!(!(at + 1..at + 5).contains(&p), "{host} at {at}: {marker:?} at {p} is inside the header");
            }
        }
    }
}

/// A hello split into two TLS records at every offset of its first record:
/// a marker moved by `+N` or `-N` counts hello bytes, stepping over the
/// record header, so it cuts the hello where it would without the split and
/// never lands inside the header.
#[test]
fn marker_offsets_step_over_record_headers() {
    let markers = [
        Marker::Sni,
        Marker::MidSni,
        Marker::EndSni,
        Marker::Host,
        Marker::MidHost,
        Marker::EndHost,
        Marker::SniExt,
        Marker::Sld,
        Marker::MidSld,
        Marker::EndSld,
    ];
    let host = "www.youtube.com";
    let hello = tls::build_client_hello(&FakeClientHelloOptions { sni: host.into(), seed: 1, pad_to: Some(517) });
    let whole = L7::Tls(tls::parse_client_hello(&hello).unwrap());
    let record_end = 5 + usize::from(u16::from_be_bytes([hello[3], hello[4]]));
    // Hello bytes in front of a position: the payload bytes minus those of
    // the record headers after the first.
    let hello_prefix =
        |headers: &[usize], p: usize| (0..p).filter(|&i| !headers.iter().any(|&h| (h..h + 5).contains(&i))).count();
    for at in 6..record_end {
        let split = tls::split_record(&hello, at).unwrap();
        let l7 = L7::Tls(tls::parse_client_hello(&split).unwrap());
        for marker in markers {
            for offset in -12..=12 {
                let pos = Pos::marker(marker, offset);
                let expected = resolve_pos(&pos, &whole, hello.len());
                let got = resolve_pos(&pos, &l7, split.len());
                let what = format!("{marker:?}{offset:+} with a record header at {at}");
                assert_eq!(got.is_some(), expected.is_some(), "{what}");
                let (Some(got), Some(expected)) = (got, expected) else { continue };
                assert!(!(at + 1..at + 5).contains(&got), "{what}: {got} is inside the header");
                assert_eq!(hello_prefix(&[at], got), expected, "{what}: cuts the hello elsewhere");
            }
        }
    }
}

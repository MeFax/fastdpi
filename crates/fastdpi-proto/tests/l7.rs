//! `l7::inspect` classification order and edge cases.

mod common;

use common::rfc_vectors::V1_CLIENT_INITIAL;
use common::{rustls_client_hello, unhex};
use fastdpi_proto::l7::{is_discord_ip_discovery, is_stun};
use fastdpi_proto::tls::{FakeClientHelloOptions, build_client_hello};
use fastdpi_proto::{L7, Protocol, dns, http, inspect, quic};

const TCP: u8 = 6;
const UDP: u8 = 17;

fn discord_probe() -> Vec<u8> {
    let mut p = vec![0x00, 0x01, 0x00, 0x46];
    p.extend_from_slice(&[0x12, 0x34, 0x56, 0x78]); // SSRC
    p.resize(74, 0);
    p
}

fn stun_binding() -> Vec<u8> {
    let mut p = vec![0x00, 0x01, 0x00, 0x00, 0x21, 0x12, 0xa4, 0x42];
    p.extend_from_slice(&[7; 12]); // transaction id
    p
}

#[test]
fn tcp_tls() {
    let hello = rustls_client_hello("Example.COM", &[b"h2"]);
    let l7 = inspect(TCP, 443, &hello);
    assert_eq!(l7.protocol(), Protocol::Tls);
    assert_eq!(l7.host(), Some("example.com"));
    // Port does not matter for TCP.
    assert_eq!(inspect(TCP, 8443, &hello).protocol(), Protocol::Tls);
    // A truncated hello is still TLS (first segment of a split hello).
    let big = build_client_hello(&FakeClientHelloOptions {
        pad_to: Some(1750),
        ..Default::default()
    });
    match inspect(TCP, 443, &big[..1000]) {
        L7::Tls(info) => {
            assert!(!info.complete);
            assert_eq!(info.sni.unwrap().host, "www.google.com");
        }
        other => panic!("{other:?}"),
    }
    // Malformed hello falls through to Unknown.
    let mut bad = hello.clone();
    bad[5 + 4 + 34] = 200; // session id length > 32
    assert_eq!(inspect(TCP, 443, &bad), L7::Unknown);
}

#[test]
fn tcp_http() {
    let req = http::build_request("Example.org:8080", "/");
    let l7 = inspect(TCP, 80, &req);
    assert_eq!(l7.protocol(), Protocol::Http);
    assert_eq!(l7.host(), Some("example.org"));
    assert_eq!(
        inspect(TCP, 80, b"POST /x HTTP/1.1\r\n").protocol(),
        Protocol::Http
    );
    assert_eq!(inspect(TCP, 80, b"POST /x HTTP/1.1\r\n").host(), None);
    assert_eq!(inspect(TCP, 80, b"HTTP/1.1 200 OK\r\n\r\n"), L7::Unknown);
}

#[test]
fn tcp_never_yields_udp_protocols() {
    assert_eq!(
        inspect(TCP, 53, &dns::build_query(1, "a.com", dns::TYPE_A)),
        L7::Unknown
    );
    assert_eq!(inspect(TCP, 443, &unhex(V1_CLIENT_INITIAL)), L7::Unknown);
    assert_eq!(inspect(TCP, 443, &stun_binding()), L7::Unknown);
    assert_eq!(inspect(TCP, 443, &discord_probe()), L7::Unknown);
}

#[test]
fn udp_dns_only_on_port_53() {
    let q = dns::build_query(0x4242, "WWW.Example.com", dns::TYPE_HTTPS);
    match inspect(UDP, 53, &q) {
        L7::Dns(d) => {
            assert_eq!(d.id, 0x4242);
            assert_eq!(d.qname, "www.example.com");
            assert_eq!(d.qtype, dns::TYPE_HTTPS);
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(inspect(UDP, 53, &q).host(), Some("www.example.com"));
    assert_eq!(inspect(UDP, 5353, &q), L7::Unknown);
    // A DNS *response* to port 53 is not a query.
    let mut resp = q.clone();
    resp[2] |= 0x80;
    assert_eq!(inspect(UDP, 53, &resp), L7::Unknown);
}

#[test]
fn udp_quic() {
    let packet = unhex(V1_CLIENT_INITIAL);
    assert_eq!(inspect(UDP, 443, &packet).host(), Some("example.com"));
    // Port independent.
    assert_eq!(inspect(UDP, 8443, &packet).protocol(), Protocol::Quic);
    // QUIC is tried even on port 53 when the DNS parse fails.
    assert_eq!(inspect(UDP, 53, &packet).protocol(), Protocol::Quic);
    // Undecryptable fakes are still QUIC.
    let fake = quic::build_fake_initial(1200, 7);
    let l7 = inspect(UDP, 443, &fake);
    assert_eq!(l7.protocol(), Protocol::Quic);
    assert_eq!(l7.host(), None);
    // Short header (1-RTT) packets are not Initials.
    let mut short = packet.clone();
    short[0] = 0x40;
    assert_eq!(inspect(UDP, 443, &short), L7::Unknown);
    // Initial with an impossible connection id length: still QUIC, no CIDs.
    let mut bad = packet;
    bad[5] = 0xff;
    match inspect(UDP, 443, &bad) {
        L7::Quic(info) => {
            assert!(info.dcid.is_empty() && info.sni.is_none() && info.version == quic::QUIC_V1)
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn udp_discord_and_stun() {
    let probe = discord_probe();
    assert!(is_discord_ip_discovery(&probe));
    assert_eq!(inspect(UDP, 50_007, &probe), L7::DiscordVoice);
    assert_eq!(inspect(UDP, 50_007, &probe[..73]), L7::Unknown);

    let stun = stun_binding();
    assert!(is_stun(&stun));
    assert_eq!(inspect(UDP, 3478, &stun), L7::Stun);
    assert_eq!(inspect(UDP, 3478, &stun).host(), None);
    let mut not_stun = stun.clone();
    not_stun[0] = 0xc0;
    assert!(!is_stun(&not_stun));
    assert!(!is_stun(&stun[..19]));
}

#[test]
fn other_protocols_and_empty_payloads() {
    let hello = rustls_client_hello("example.com", &[]);
    assert_eq!(inspect(1, 0, &hello), L7::Unknown); // ICMP
    assert_eq!(inspect(58, 0, &hello), L7::Unknown); // ICMPv6
    for proto in [TCP, UDP, 0, 255] {
        for port in [0, 53, 80, 443, u16::MAX] {
            assert_eq!(inspect(proto, port, &[]), L7::Unknown);
            assert_eq!(inspect(proto, port, &[0]), L7::Unknown);
        }
    }
}

#[test]
fn protocol_names_round_trip() {
    for p in Protocol::ALL {
        assert_eq!(p.as_str().parse::<Protocol>().unwrap(), p);
        assert_eq!(p.to_string().to_uppercase().parse::<Protocol>().unwrap(), p);
    }
    assert!("ftp".parse::<Protocol>().is_err());
    assert_eq!(L7::DiscordVoice.protocol(), Protocol::DiscordVoice);
    assert_eq!(L7::Unknown.host(), None);
}

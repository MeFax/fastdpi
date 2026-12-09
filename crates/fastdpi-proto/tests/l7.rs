mod common;

use common::*;
use fastdpi_proto::l7::{is_discord_ip_discovery, is_stun};
use fastdpi_proto::{L7, Protocol, dns, http, inspect, quic, tls};

const TCP: u8 = 6;
const UDP: u8 = 17;

#[test]
fn tcp_classification() {
    let cases: [(&[u8], &str); 5] = [
        (TLS_SCHANNEL_GOOGLE, "www.google.com"),
        (TLS_OPENSSL_IANA, "iana.org"),
        (TLS_CHROME_DISCORD, "discord.com"),
        (RFC8448_CLIENT_HELLO, "server"),
        (HTTP_IANA, "www.iana.org"),
    ];
    for (payload, host) in cases {
        let l7 = inspect(TCP, 443, payload);
        assert_eq!(l7.host(), Some(host));
        let expected = if payload == HTTP_IANA { Protocol::Http } else { Protocol::Tls };
        assert_eq!(l7.protocol(), expected);
    }
    // First segment of a split hello is still TLS, with the SNI if it made it.
    let L7::Tls(hello) = inspect(TCP, 443, &TLS_CHROME_DISCORD[..1460]) else {
        panic!("expected TLS");
    };
    assert!(!hello.complete);
    assert_eq!(hello.sni.unwrap().host, "discord.com");
    let L7::Tls(hello) = inspect(TCP, 443, &TLS_EDGE_YOUTUBE[..1460]) else {
        panic!("expected TLS");
    };
    assert_eq!(hello.sni, None, "the name is in the second segment");
    let L7::Tls(hello) = inspect(TCP, 443, &TLS_OPENSSL_IANA[..100]) else {
        panic!("expected TLS");
    };
    assert_eq!(hello.sni, None);
}

#[test]
fn tcp_fallthrough() {
    assert_eq!(inspect(TCP, 443, b""), L7::Unknown);
    assert_eq!(inspect(TCP, 22, b"SSH-2.0-OpenSSH_9.6\r\n"), L7::Unknown);
    // A hello with broken lengths is not reported as TLS.
    let mut broken = TLS_OPENSSL_IANA.to_vec();
    broken[43] = 0xff; // session id length
    assert_eq!(inspect(TCP, 443, &broken), L7::Unknown);
    // Protocols are not mixed up between transports.
    assert_eq!(inspect(UDP, 443, TLS_OPENSSL_IANA), L7::Unknown);
    assert_eq!(inspect(UDP, 80, HTTP_IANA), L7::Unknown);
    assert_eq!(inspect(1, 0, TLS_OPENSSL_IANA), L7::Unknown);
}

#[test]
fn udp_classification() {
    for (payload, sni) in [
        (QUIC_SYNTH_LONG_CIDS, Some("facebook.com")),
        (RFC9369_INITIAL, Some("example.com")),
        (QUIC_CHROME_GOOGLE_1, None),
        (QUIC_EDGE_DISCORD_2, None),
    ] {
        let L7::Quic(info) = inspect(UDP, 443, payload) else {
            panic!("expected QUIC");
        };
        assert_eq!(info.sni.as_deref(), sni);
    }
    assert_eq!(inspect(UDP, 443, QUIC_SHORT_HEADER), L7::Unknown);
    assert_eq!(inspect(UDP, 3478, STUN), L7::Stun);
    assert_eq!(inspect(UDP, 50000, DISCORD_IP_DISCOVERY), L7::DiscordVoice);
    assert_eq!(inspect(UDP, 443, &[0u8; 1200]), L7::Unknown);
}

#[test]
fn undecryptable_initial_is_still_quic() {
    let fake = quic::build_fake_initial(1200, 5);
    let L7::Quic(info) = inspect(UDP, 443, &fake) else {
        panic!("expected QUIC");
    };
    assert_eq!(info.version, quic::QUIC_V1);
    assert_eq!(info.dcid, fake[6..14]);
    assert_eq!((info.sni, info.client_hello), (None, None));

    // Even when the datagram is cut short after the connection IDs.
    let L7::Quic(info) = inspect(UDP, 443, &QUIC_CHROME_GOOGLE_1[..40]) else {
        panic!("expected QUIC");
    };
    assert_eq!(info.dcid.len(), 8);
    // But not when the connection IDs themselves are unreadable.
    assert_eq!(inspect(UDP, 443, &QUIC_CHROME_GOOGLE_1[..10]), L7::Unknown);
}

#[test]
fn dns_only_on_port_53() {
    let query = dns::build_query(9, "Example.org", dns::TYPE_A);
    let l7 = inspect(UDP, 53, &query);
    assert_eq!(l7.protocol(), Protocol::Dns);
    assert_eq!(l7.host(), Some("example.org"));
    assert_eq!(inspect(UDP, 5353, &query), L7::Unknown);
    assert_eq!(inspect(TCP, 53, &query), L7::Unknown);
}

#[test]
fn fakes_classify_like_the_real_thing() {
    let hello = tls::build_client_hello(&tls::FakeClientHelloOptions::default());
    assert_eq!(inspect(TCP, 443, &hello).host(), Some("www.google.com"));
    let request = http::build_request("fake.example", "/");
    assert_eq!(inspect(TCP, 80, &request).host(), Some("fake.example"));
    let initial = quic::build_initial(&quic::FakeInitialOptions::default());
    assert_eq!(inspect(UDP, 443, &initial).host(), Some("www.google.com"));
}

#[test]
fn helper_predicates() {
    assert!(is_discord_ip_discovery(DISCORD_IP_DISCOVERY));
    assert!(!is_discord_ip_discovery(&DISCORD_IP_DISCOVERY[..73]));
    assert!(is_stun(STUN));
    assert!(!is_stun(&STUN[..19]));
    assert!(!is_stun(&[0xC0; 20]));
    assert!(!is_stun(&[]));
}

#[test]
fn protocol_names_round_trip() {
    for p in Protocol::ALL {
        assert_eq!(p.as_str().parse::<Protocol>(), Ok(p));
        assert_eq!(p.to_string().to_uppercase().parse::<Protocol>(), Ok(p));
    }
    assert!("smtp".parse::<Protocol>().is_err());
    assert_eq!(L7::Unknown.host(), None);
    assert_eq!(L7::Stun.protocol(), Protocol::Stun);
}

/// The Host header is what DPI boxes read, so it stays the name of an HTTP
/// request; the absolute-form target stands in when there is none.
#[test]
fn http_host_prefers_the_host_header() {
    let both = inspect(TCP, 80, b"GET http://a.example/ HTTP/1.1\r\nHost: b.example\r\n\r\n");
    assert_eq!(both.host(), Some("b.example"));
    let L7::Http(request) = &both else { panic!("{both:?}") };
    assert_eq!(request.target_host.as_deref(), Some("a.example"));
    let target_only = inspect(TCP, 80, b"GET http://a.example/ HTTP/1.0\r\n\r\n");
    assert_eq!(target_only.host(), Some("a.example"));
}

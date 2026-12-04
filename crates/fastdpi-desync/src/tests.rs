//! Unit tests: strategy language, position resolution and packet planning.

use super::*;
use fastdpi_packet::{Packet, TcpPacketBuilder, UdpPacketBuilder};
use fastdpi_proto::{L7, http, tls};
use std::net::SocketAddr;

fn sa(text: &str) -> SocketAddr {
    text.parse().unwrap()
}

/// Convenience accessors for assertions.
trait PacketExt {
    fn seq(&self) -> u32;
    fn ttl(&self) -> u8;
}

impl PacketExt for Packet {
    fn seq(&self) -> u32 {
        self.tcp().expect("TCP packet").seq
    }
    fn ttl(&self) -> u8 {
        self.info().ttl
    }
}

fn ctx() -> DesyncContext {
    DesyncContext {
        hops: None,
        fallback_ttl: 5,
        seed: 42,
    }
}

/// A real, valid TLS ClientHello packet carrying `sni`.
fn hello(sni: &str) -> (Packet, L7) {
    let payload = tls::build_client_hello(&tls::FakeClientHelloOptions {
        sni: sni.to_owned(),
        seed: 7,
        pad_to: Some(517),
    });
    let packet = TcpPacketBuilder::new(sa("192.168.1.10:50000"), sa("203.0.113.7:443"))
        .seq(1000)
        .payload(payload)
        .build();
    let l7 = fastdpi_proto::inspect(6, 443, packet.payload());
    assert!(matches!(l7, L7::Tls(_)));
    (packet, l7)
}

fn reassemble(packets: &[Packet], base_seq: u32, expected: &[u8], ttl: u8) -> Vec<u8> {
    let mut out = vec![None; expected.len()];
    for packet in packets {
        if packet.info().ttl != ttl || !packet.verify_checksums() {
            continue;
        }
        let Some(tcp) = packet.tcp() else {
            continue;
        };
        let rel = tcp.seq.wrapping_sub(base_seq) as usize;
        for (i, byte) in packet.payload().iter().enumerate() {
            if let Some(slot) = out.get_mut(rel + i) {
                *slot = Some(*byte);
            }
        }
    }
    out.into_iter().map(|b| b.unwrap_or(0xEE)).collect()
}

#[test]
fn strategy_text_round_trips() {
    let samples = [
        "",
        "pass",
        "drop",
        "split(1)",
        "disorder(1, midsni)",
        "split(1, midsni, -5, endhost+2)",
        "fakedsplit(midsni)",
        "fakeddisorder(1, midsni, fooling=badseq|md5sig, repeat=2)",
        "fake(ttl=auto)",
        "fake(ttl=3)",
        "fake(ttl=auto:0:4:12)",
        "fake(fooling=badsum)",
        "fake(fooling=datanoack|badseq)",
        "fake(ttl=5, fooling=badsum, repeat=3)",
        "fake(payload=random)",
        "fake(payload=zero)",
        "fake(payload=sni:example.com)",
        "fake(payload=hex:16030100)",
        "hostcase hostmixcase hostspace split(host+1)",
        "ipfrag(24)",
        "fake(ttl=auto, repeat=2) fake(fooling=badseq|badsum) disorder(1, midsni)",
    ];
    for text in samples {
        let parsed: Strategy = text.parse().unwrap_or_else(|e| panic!("{text:?}: {e}"));
        let printed = parsed.to_string();
        let reparsed: Strategy = printed
            .parse()
            .unwrap_or_else(|e| panic!("reparse {printed:?}: {e}"));
        assert_eq!(parsed, reparsed, "{text:?} printed as {printed:?}");
        assert_eq!(printed, reparsed.to_string(), "printer is idempotent");
    }
    for list in [
        presets::tls_candidates(),
        presets::http_candidates(),
        presets::quic_candidates(),
    ] {
        assert!(!list.is_empty());
        for strategy in list {
            let printed = strategy.to_string();
            assert_eq!(printed.parse::<Strategy>().unwrap(), strategy, "{printed}");
        }
    }
    assert!((25..=40).contains(&presets::tls_candidates().len()));
}

#[test]
fn parser_rejects_bad_strategies() {
    let cases: &[(&str, &str)] = &[
        ("splitt(1)", "splitt"),
        ("split()", "at least one position"),
        ("split(1", "missing ')'"),
        ("split(1)x", "whitespace"),
        ("fake(repeat=0)", "repeat"),
        ("fake(repeat=21)", "repeat"),
        ("fake(ttl=999)", "ttl"),
        ("fake(ttl=auto:3:9)", "ttl"),
        ("fake(ttl=auto:0:3:2)", "min <= max"),
        ("fake(fooling=bogus)", "bogus"),
        ("fake(fooling=)", "fooling"),
        ("fake(payload=hex:abc)", "odd"),
        ("fake(payload=hex:zz)", "hex"),
        ("fake(payload=sni:)", "sni"),
        ("fake(nope=1)", "nope"),
        ("fake(ttl=3, ttl=4)", "duplicate"),
        ("fake(1)", "key=value"),
        ("split(1) disorder(2)", "at most one"),
        ("drop split(1)", "only action"),
        ("hostcase(1)", "no arguments"),
        ("ipfrag()", "exactly one"),
    ];
    for (text, needle) in cases {
        let error = text.parse::<Strategy>().expect_err(text);
        assert!(
            error.msg.contains(needle),
            "{text:?}: unexpected error {error:?}"
        );
    }
}

#[test]
fn positions_resolve_against_tls_and_http() {
    let (_, l7) = hello("example.com");
    let L7::Tls(hello_info) = &l7 else {
        unreachable!()
    };
    let sni = hello_info.sni.as_ref().unwrap();
    let len = 517;
    let pos = |marker, offset| Pos::marker(marker, offset);
    assert_eq!(
        resolve_pos(&pos(Marker::Sni, 0), &l7, len),
        Some(sni.offset)
    );
    assert_eq!(
        resolve_pos(&pos(Marker::MidSni, 0), &l7, len),
        Some(sni.offset + sni.len / 2)
    );
    assert_eq!(
        resolve_pos(&pos(Marker::EndSni, 0), &l7, len),
        Some(sni.offset + sni.len)
    );
    assert_eq!(
        resolve_pos(&pos(Marker::Host, 1), &l7, len),
        Some(sni.offset + 1)
    );
    assert_eq!(
        resolve_pos(&pos(Marker::SniExt, 0), &l7, len),
        Some(sni.ext_offset)
    );
    assert_eq!(resolve_pos(&Pos::abs(-1), &l7, len), Some(len - 1));
    assert_eq!(resolve_pos(&Pos::abs(0), &l7, len), Some(0));
    assert_eq!(resolve_pos(&Pos::abs(517), &l7, len), Some(517));
    assert_eq!(resolve_pos(&Pos::abs(518), &l7, len), None);
    assert_eq!(resolve_pos(&pos(Marker::Method, 0), &l7, len), None);

    let payload = http::build_request("example.com", "/");
    let packet = TcpPacketBuilder::new(sa("192.168.1.10:50000"), sa("203.0.113.7:80"))
        .payload(payload)
        .build();
    let l7 = fastdpi_proto::inspect(6, 80, packet.payload());
    let L7::Http(info) = &l7 else {
        panic!("not HTTP: {l7:?}")
    };
    let host = info.host_value_offset.unwrap();
    assert_eq!(
        resolve_pos(&pos(Marker::Host, 0), &l7, packet.payload().len()),
        Some(host)
    );
    assert_eq!(
        resolve_pos(&pos(Marker::EndHost, 0), &l7, packet.payload().len()),
        Some(host + info.host_value_len)
    );
    assert_eq!(
        resolve_pos(&pos(Marker::Sni, 1), &l7, packet.payload().len()),
        Some(host + 1)
    );
    assert_eq!(
        resolve_pos(&pos(Marker::Method, 0), &l7, packet.payload().len()),
        Some(0)
    );
    assert_eq!(
        resolve_pos(&pos(Marker::SniExt, 0), &l7, packet.payload().len()),
        None
    );
    assert_eq!(resolve_pos(&pos(Marker::Sni, 0), &L7::Unknown, 100), None);
}

#[test]
fn split_reassembles_the_original_stream() {
    let (packet, l7) = hello("example.com");
    let strategy: Strategy = "split(2)".parse().unwrap();
    let Verdict::Replace(packets) = apply(&strategy, &packet, &l7, &ctx()) else {
        panic!("expected a replacement plan")
    };
    assert_eq!(packets.len(), 2);
    assert_eq!(packets[0].payload().len(), 2);
    assert_eq!(packets[0].seq(), packet.seq());
    for packet in &packets {
        assert!(packet.verify_checksums());
        assert_eq!(packet.ttl(), 64);
    }
    assert_eq!(
        reassemble(&packets, 1000, packet.payload(), 64),
        packet.payload()
    );
}

#[test]
fn disorder_sends_later_segments_first() {
    let (packet, l7) = hello("example.com");
    let strategy: Strategy = "disorder(2)".parse().unwrap();
    let Verdict::Replace(packets) = apply(&strategy, &packet, &l7, &ctx()) else {
        panic!("expected a replacement plan")
    };
    assert_eq!(packets.len(), 2);
    assert_eq!(packets[0].seq(), packet.seq().wrapping_add(2));
    assert_eq!(packets[1].seq(), packet.seq());
    assert_eq!(
        reassemble(&packets, 1000, packet.payload(), 64),
        packet.payload()
    );
}

#[test]
fn fakes_are_ttl_fooled_and_badsum_is_broken() {
    let (packet, l7) = hello("example.com");
    let strategy: Strategy = "fake(ttl=3, fooling=badsum) split(2)".parse().unwrap();
    let Verdict::Replace(packets) = apply(&strategy, &packet, &l7, &ctx()) else {
        panic!("expected a replacement plan")
    };
    assert_eq!(packets.len(), 3, "one fake plus two real segments");
    let fake = &packets[0];
    assert_eq!(fake.ttl(), 3);
    assert!(!fake.verify_checksums(), "badsum must be invalid");
    assert_ne!(fake.payload(), packets[1].payload());
    for real in &packets[1..] {
        assert_eq!(real.ttl(), 64);
        assert!(real.verify_checksums());
    }
    assert_eq!(
        reassemble(&packets, 1000, packet.payload(), 64),
        packet.payload()
    );
}

#[test]
fn faked_split_alternates_fake_and_real() {
    let (packet, l7) = hello("example.com");
    let strategy: Strategy = "fakedsplit(midsni, ttl=5)".parse().unwrap();
    let Verdict::Replace(packets) = apply(&strategy, &packet, &l7, &ctx()) else {
        panic!("expected a replacement plan")
    };
    assert_eq!(packets.len(), 4, "fake+real twice");
    for pair in packets.chunks(2) {
        assert_eq!(pair[0].payload().len(), pair[1].payload().len());
        assert_eq!(pair[0].ttl(), 5);
        assert_eq!(pair[1].ttl(), 64);
    }
    assert_eq!(
        reassemble(&packets, 1000, packet.payload(), 64),
        packet.payload()
    );
}

#[test]
fn ipfrag_splits_only_the_real_packet() {
    let (packet, l7) = hello("example.com");
    let strategy: Strategy = "ipfrag(24)".parse().unwrap();
    let Verdict::Replace(packets) = apply(&strategy, &packet, &l7, &ctx()) else {
        panic!("expected a replacement plan")
    };
    assert_eq!(packets.len(), 2);
    assert!(packets.iter().all(|p| p.info().is_fragment));
    let original = &packet.as_bytes()[packet.info().ip_header_len..];
    let mut joined = Vec::new();
    for fragment in &packets {
        joined.extend_from_slice(&fragment.as_bytes()[fragment.info().ip_header_len..]);
    }
    assert_eq!(joined, original);
}

#[test]
fn udp_fakes_repeat_and_keep_the_real_datagram() {
    let payload = fastdpi_proto::quic::build_decoy_initial("example.com", 9, 1250);
    let packet = UdpPacketBuilder::new(sa("192.168.1.10:61000"), sa("203.0.113.7:443"))
        .payload(payload.clone())
        .build();
    let l7 = fastdpi_proto::inspect(17, 443, &payload);
    assert!(matches!(l7, L7::Quic(_)));
    let strategy: Strategy = "fake(ttl=auto, repeat=2)".parse().unwrap();
    let Verdict::Replace(packets) = apply(&strategy, &packet, &l7, &ctx()) else {
        panic!("expected a replacement plan")
    };
    assert_eq!(packets.len(), 3);
    for fake in &packets[..2] {
        assert_eq!(fake.ttl(), 5);
        assert_eq!(fake.payload().len(), payload.len());
        assert_eq!(fake.src(), packet.src());
        assert_eq!(fake.dst(), packet.dst());
        assert!(fake.verify_checksums());
    }
    assert_eq!(packets[2], packet);
}

#[test]
fn http_host_tampering_is_length_preserving_and_split() {
    let payload = http::build_request("example.com", "/");
    let packet = TcpPacketBuilder::new(sa("192.168.1.10:50000"), sa("203.0.113.7:80"))
        .payload(payload.clone())
        .build();
    let l7 = fastdpi_proto::inspect(6, 80, &payload);
    let L7::Http(info) = &l7 else {
        panic!("not HTTP")
    };
    let cut = info.host_value_offset.unwrap() + 1;
    let strategy: Strategy = "hostcase split(host+1)".parse().unwrap();
    let Verdict::Replace(packets) = apply(&strategy, &packet, &l7, &ctx()) else {
        panic!("expected a replacement plan")
    };
    assert_eq!(packets.len(), 2);
    assert_eq!(packets[0].payload().len(), cut);
    let stream = reassemble(&packets, packet.seq(), packet.payload(), 64);
    assert_eq!(stream.len(), payload.len());
    assert!(
        stream.starts_with(b"GET / HTTP/1.1\r\nhost: "),
        "{stream:?}"
    );
    // The request line is untouched.
    assert_eq!(&stream[..cut], packets[0].payload());
}

#[test]
fn fake_payload_kinds() {
    let (_, l7) = hello("example.com");
    let zero = FakeOpts {
        payload: FakePayload::Zero,
        ..FakeOpts::default()
    };
    assert_eq!(fake_payload(&zero, &l7, &[1; 32], 1), vec![0; 32]);

    let random = FakeOpts {
        payload: FakePayload::Random,
        ..FakeOpts::default()
    };
    let a = fake_payload(&random, &l7, &[0; 64], 1);
    let b = fake_payload(&random, &l7, &[0; 64], 2);
    assert_eq!(a.len(), 64);
    assert_ne!(a, b);
    assert_ne!(a, vec![0; 64]);

    let sni = FakeOpts {
        payload: FakePayload::Sni("decoy.example".into()),
        ..FakeOpts::default()
    };
    let generated = fake_payload(&sni, &l7, &[0; 200], 3);
    let parsed = tls::parse_client_hello(&generated).unwrap();
    assert_eq!(parsed.sni.unwrap().host, "decoy.example");

    let hex = FakeOpts {
        payload: FakePayload::Hex(vec![0x16, 0x03, 0x01]),
        ..FakeOpts::default()
    };
    assert_eq!(fake_payload(&hex, &l7, &[0; 8], 0), vec![0x16, 0x03, 0x01]);
}

#[test]
fn noop_drop_and_unresolvable_plans() {
    let (packet, l7) = hello("example.com");
    assert_eq!(
        apply(&Strategy::default(), &packet, &l7, &ctx()),
        Verdict::Pass
    );
    assert_eq!(
        apply(&"pass".parse().unwrap(), &packet, &l7, &ctx()),
        Verdict::Pass
    );
    assert_eq!(
        apply(&"drop".parse().unwrap(), &packet, &l7, &ctx()),
        Verdict::Drop
    );
    // No SNI in an unknown payload: a marker split degrades to no split.
    assert_eq!(
        apply(
            &"split(midsni)".parse().unwrap(),
            &packet,
            &L7::Unknown,
            &ctx()
        ),
        Verdict::Pass
    );
}

#[test]
fn effective_ttl_clamps_and_falls_back() {
    assert_eq!(effective_ttl(TtlSpec::Fixed(3), Some(10), 5), 3);
    assert_eq!(effective_ttl(TtlSpec::AUTO, Some(10), 5), 9);
    assert_eq!(effective_ttl(TtlSpec::AUTO, Some(1), 5), 3);
    assert_eq!(effective_ttl(TtlSpec::AUTO, None, 5), 5);
    assert_eq!(effective_ttl(TtlSpec::AUTO, None, 0), 1);
    assert_eq!(
        effective_ttl(
            TtlSpec::Auto {
                delta: 4,
                min: 3,
                max: 6
            },
            Some(10),
            5
        ),
        6
    );
}

use fastdpi_desync::{
    DesyncContext, FakeOpts, FakePayload, Marker, Pos, Strategy, TtlSpec, Verdict, apply, effective_ttl, fake_payload,
    presets, resolve_pos,
};
use fastdpi_packet::{Packet, TcpPacketBuilder, UdpPacketBuilder};
use fastdpi_proto::tls::{self, FakeClientHelloOptions};
use fastdpi_proto::{L7, http, quic};
use std::net::SocketAddr;

const SEQ: u32 = 0x1000_0000;
const ACK: u32 = 0x2000_0000;
const TTL: u8 = 128;
const HOST: &str = "blocked.example.org";

fn addr(s: &str) -> SocketAddr {
    s.parse().unwrap()
}

fn client_hello() -> Vec<u8> {
    tls::build_client_hello(&FakeClientHelloOptions { sni: HOST.into(), seed: 1, pad_to: Some(517) })
}

fn tcp(payload: &[u8]) -> Packet {
    TcpPacketBuilder::new(addr("10.0.0.2:50000"), addr("203.0.113.9:443"))
        .seq(SEQ)
        .ack(ACK)
        .ttl(TTL)
        .payload(payload.to_vec())
        .build()
}

fn tls_case() -> (Packet, L7) {
    let hello = client_hello();
    let l7 = L7::Tls(tls::parse_client_hello(&hello).unwrap());
    (tcp(&hello), l7)
}

fn plan(strategy: &str, packet: &Packet, l7: &L7) -> Vec<Packet> {
    let ctx = DesyncContext { hops: Some(12), fallback_ttl: 5, seed: 99 };
    match apply(&strategy.parse().unwrap(), packet, l7, &ctx) {
        Verdict::Replace(packets) => packets,
        other => panic!("{strategy}: expected Replace, got {other:?}"),
    }
}

fn sni(l7: &L7) -> (usize, usize) {
    let L7::Tls(hello) = l7 else { panic!() };
    let sni = hello.sni.as_ref().unwrap();
    (sni.offset, sni.len)
}

/// Real packets are the ones the server will accept: original TTL, valid
/// checksums, ACK set, original header size, sequence inside the payload.
fn is_real(p: &Packet, original: &Packet) -> bool {
    let (t, o) = (p.tcp().unwrap(), original.tcp().unwrap());
    let offset = t.seq.wrapping_sub(o.seq) as usize;
    p.info().ttl == original.info().ttl
        && p.verify_checksums()
        && t.flags.ack()
        && t.header_len == o.header_len
        && offset < original.payload().len()
        && p.payload() == &original.payload()[offset..offset + p.payload().len()]
}

#[test]
fn verdicts_for_trivial_strategies() {
    let (packet, l7) = tls_case();
    let ctx = DesyncContext::default();
    assert_eq!(apply(&"drop".parse().unwrap(), &packet, &l7, &ctx), Verdict::Drop);
    assert_eq!(apply(&"pass".parse().unwrap(), &packet, &l7, &ctx), Verdict::Pass);
    assert_eq!(apply(&Strategy::default(), &packet, &l7, &ctx), Verdict::Pass);
    // Positions that do not resolve degrade to "no split", which is the
    // original packet.
    assert_eq!(apply(&"split(method)".parse().unwrap(), &packet, &l7, &ctx), Verdict::Pass);
    assert_eq!(apply(&"split(0, -0)".parse().unwrap(), &packet, &l7, &ctx), Verdict::Pass);
    // Host transforms do nothing to TLS.
    assert_eq!(apply(&"hostcase".parse().unwrap(), &packet, &l7, &ctx), Verdict::Pass);
    // No payload: nothing to desync.
    let syn = tcp(b"");
    assert_eq!(apply(&"fake split(1)".parse().unwrap(), &syn, &L7::Unknown, &ctx), Verdict::Pass);
    // Drop applies to anything.
    assert_eq!(apply(&"drop".parse().unwrap(), &syn, &L7::Unknown, &ctx), Verdict::Drop);
}

#[test]
fn split_and_disorder() {
    let (packet, l7) = tls_case();
    let (sni_at, sni_len) = sni(&l7);
    let len = packet.payload().len();

    let parts = plan("split(1)", &packet, &l7);
    assert_eq!(parts.len(), 2);
    assert_eq!(parts[0].payload(), &packet.payload()[..1]);
    assert_eq!(parts[1].payload(), &packet.payload()[1..]);
    assert_eq!(parts[1].tcp().unwrap().seq, SEQ + 1);
    assert!(parts.iter().all(|p| is_real(p, &packet)));

    let parts = plan("disorder(midsni, 1, 1, 9999)", &packet, &l7);
    let seqs: Vec<u32> = parts.iter().map(|p| p.tcp().unwrap().seq - SEQ).collect();
    assert_eq!(seqs, [(sni_at + sni_len / 2) as u32, 1, 0], "deduplicated, sorted, out-of-range dropped, reversed");

    let parts = plan("split(sni+1, -5)", &packet, &l7);
    let ends: Vec<usize> = parts.iter().map(|p| (p.tcp().unwrap().seq - SEQ) as usize + p.payload().len()).collect();
    assert_eq!(ends, [sni_at + 1, len - 5, len]);
}

#[test]
fn psh_only_on_the_last_stream_segment() {
    let (packet, l7) = tls_case();
    let parts = plan("disorder(2)", &packet, &l7);
    // Sent order: tail first, then head. The tail ends the stream.
    assert!(parts[0].tcp().unwrap().flags.psh());
    assert!(!parts[1].tcp().unwrap().flags.psh());
}

#[test]
fn ttl_fakes_precede_real_data() {
    let (packet, l7) = tls_case();
    let parts = plan("fake disorder(1)", &packet, &l7);
    assert_eq!(parts.len(), 3);
    let fake = &parts[0];
    assert_eq!(fake.info().ttl, 11, "auto ttl = hops(12) - 1");
    assert_eq!(fake.tcp().unwrap().seq, SEQ);
    assert!(fake.verify_checksums());
    let fake_hello = tls::parse_client_hello(fake.payload()).unwrap();
    assert_eq!(fake_hello.sni.unwrap().host, "www.google.com");
    assert!(parts[1..].iter().all(|p| is_real(p, &packet)));
}

#[test]
fn fooling_methods() {
    let (packet, l7) = tls_case();

    let fake = &plan("fake(fooling=badseq) split(1)", &packet, &l7)[0];
    let t = fake.tcp().unwrap();
    assert_eq!((t.seq, t.ack), (SEQ - 10_000, ACK - 66_000));
    assert_eq!(fake.info().ttl, TTL, "no ttl fooling, real ttl");
    assert!(fake.verify_checksums());

    let fake = &plan("fake(fooling=badsum) split(1)", &packet, &l7)[0];
    assert!(!fake.verify_checksums());
    assert_eq!(fake.tcp().unwrap().seq, SEQ);

    let fake = &plan("fake(fooling=md5sig) split(1)", &packet, &l7)[0];
    assert_eq!(fake.tcp().unwrap().header_len, packet.tcp().unwrap().header_len + 20);
    assert!(fake.verify_checksums());

    let fake = &plan("fake(fooling=datanoack) split(1)", &packet, &l7)[0];
    assert!(!fake.tcp().unwrap().flags.ack());

    let parts = plan("fake(ttl=3, fooling=badseq|badsum, repeat=3) split(1)", &packet, &l7);
    assert_eq!(parts.len(), 5);
    assert!(parts[..3].iter().all(|p| p == &parts[0]));
    assert_eq!(parts[0].info().ttl, 3);
    assert!(!parts[0].verify_checksums());
}

#[test]
fn unfoolable_tcp_fakes_are_not_sent() {
    // 40 bytes of options leave no room for the md5 option; such a fake
    // would be accepted by the server and corrupt the stream.
    let hello = client_hello();
    let l7 = L7::Tls(tls::parse_client_hello(&hello).unwrap());
    let packet = TcpPacketBuilder::new(addr("10.0.0.2:50000"), addr("203.0.113.9:443"))
        .options(vec![1; 40])
        .payload(hello)
        .build();
    let parts = plan("fake(fooling=md5sig) split(1)", &packet, &l7);
    assert_eq!(parts.len(), 2);
    assert!(parts.iter().all(|p| is_real(p, &packet)));
    let parts = plan("fake(fooling=md5sig|badseq) split(1)", &packet, &l7);
    assert_eq!(parts.len(), 3, "badseq still fools it");
}

#[test]
fn faked_segmentation_interleaves_same_size_fakes() {
    let (packet, l7) = tls_case();
    let parts = plan("fakedsplit(10, fooling=badseq)", &packet, &l7);
    assert_eq!(parts.len(), 4);
    let (f0, r0, f1, r1) = (&parts[0], &parts[1], &parts[2], &parts[3]);
    assert!(is_real(r0, &packet) && is_real(r1, &packet));
    assert!(!is_real(f0, &packet) && !is_real(f1, &packet));
    assert_eq!((f0.payload().len(), f1.payload().len()), (r0.payload().len(), r1.payload().len()));
    assert_eq!(f0.tcp().unwrap().seq, r0.tcp().unwrap().seq - 10_000);
    assert_eq!(f1.tcp().unwrap().seq, r1.tcp().unwrap().seq - 10_000);
    assert_ne!(f0.payload(), r0.payload());

    let parts = plan("fakeddisorder(10, repeat=2)", &packet, &l7);
    // fake fake real(10..) fake fake real(..10)
    assert_eq!(parts.len(), 6);
    assert_eq!(parts[2].tcp().unwrap().seq, SEQ + 10);
    assert_eq!(parts[5].tcp().unwrap().seq, SEQ);
    assert_eq!(parts[0].info().ttl, 11);
}

#[test]
fn ipfrag_fragments_the_first_real_packet() {
    let (packet, l7) = tls_case();
    let parts = plan("ipfrag(8)", &packet, &l7);
    assert_eq!(parts.len(), 2);
    assert!(parts.iter().all(|p| p.info().is_fragment));
    // TCP header (20) + 8 → cut at 24 bytes of IP payload.
    assert_eq!(parts[0].len(), 20 + 24);

    let parts = plan("disorder(100) ipfrag(16)", &packet, &l7);
    // tail segment, then the head segment as two fragments
    assert_eq!(parts.len(), 3);
    assert!(!parts[0].info().is_fragment);
    assert!(parts[1].info().is_fragment && parts[2].info().is_fragment);

    // A position that does not fit leaves the packet whole.
    let ctx = DesyncContext::default();
    assert_eq!(apply(&"ipfrag(-1)".parse().unwrap(), &packet, &l7, &ctx), Verdict::Pass);
}

#[test]
fn every_tls_preset_preserves_the_stream() {
    let (packet, l7) = tls_case();
    for hops in [None, Some(1), Some(30)] {
        for strategy in presets::tls_candidates() {
            let ctx = DesyncContext { hops, fallback_ttl: 5, seed: 7 };
            let parts = match apply(&strategy, &packet, &l7, &ctx) {
                Verdict::Replace(parts) => parts,
                other => panic!("{strategy}: {other:?}"),
            };
            if strategy.actions.iter().any(|a| matches!(a, fastdpi_desync::Action::IpFrag(_))) {
                continue; // fragments are covered by fastdpi-packet's reassembly tests
            }
            let mut real: Vec<&Packet> = parts.iter().filter(|p| is_real(p, &packet)).collect();
            real.sort_by_key(|p| p.tcp().unwrap().seq);
            let stream: Vec<u8> = real.iter().flat_map(|p| p.payload().to_vec()).collect();
            assert_eq!(stream, packet.payload(), "{strategy}");
            for fake in parts.iter().filter(|p| !is_real(p, &packet)) {
                assert!(fake.info().ttl >= 1);
            }
        }
    }
}

#[test]
fn resolve_positions() {
    let (packet, l7) = tls_case();
    let len = packet.payload().len();
    let (sni_at, sni_len) = sni(&l7);
    let L7::Tls(hello) = &l7 else { panic!() };
    let ext = hello.sni.as_ref().unwrap().ext_offset;
    let at = |marker, offset| resolve_pos(&Pos::marker(marker, offset), &l7, len);

    assert_eq!(resolve_pos(&Pos::abs(3), &l7, len), Some(3));
    assert_eq!(resolve_pos(&Pos::abs(-3), &l7, len), Some(len - 3));
    assert_eq!(resolve_pos(&Pos::abs(len as i32), &l7, len), Some(len));
    assert_eq!(resolve_pos(&Pos::abs(len as i32 + 1), &l7, len), None);
    assert_eq!(resolve_pos(&Pos::abs(-(len as i32) - 1), &l7, len), None);
    assert_eq!(at(Marker::Sni, 0), Some(sni_at));
    assert_eq!(at(Marker::Sni, 1), Some(sni_at + 1));
    assert_eq!(at(Marker::MidSni, 0), Some(sni_at + sni_len / 2));
    assert_eq!(at(Marker::EndSni, -1), Some(sni_at + sni_len - 1));
    assert_eq!(at(Marker::SniExt, 0), Some(ext));
    assert_eq!(at(Marker::Host, 0), Some(sni_at), "host aliases sni for TLS");
    assert_eq!(at(Marker::EndHost, 0), Some(sni_at + sni_len));
    assert_eq!(at(Marker::Method, 0), None);
    assert_eq!(at(Marker::Sni, -(sni_at as i32) - 1), None);
    assert_eq!(resolve_pos(&Pos::marker(Marker::Sni, 0), &L7::Unknown, len), None);
    assert_eq!(resolve_pos(&Pos::abs(1), &L7::Unknown, len), Some(1));
}

#[test]
fn ttl_selection() {
    let auto = TtlSpec::AUTO;
    assert_eq!(effective_ttl(TtlSpec::Fixed(7), Some(20), 5), 7);
    assert_eq!(effective_ttl(TtlSpec::Fixed(0), None, 5), 1, "never 0");
    assert_eq!(effective_ttl(auto, Some(12), 5), 11);
    assert_eq!(effective_ttl(auto, Some(1), 5), 3, "clamped to min");
    assert_eq!(effective_ttl(auto, Some(200), 5), 20, "clamped to max");
    assert_eq!(effective_ttl(auto, None, 6), 6, "fallback");
    assert_eq!(effective_ttl(auto, None, 0), 1, "never 0");
    assert_eq!(effective_ttl(TtlSpec::Auto { delta: 5, min: 1, max: 255 }, Some(253), 5), 255);
    assert_eq!(effective_ttl(TtlSpec::Auto { delta: -127, min: 0, max: 255 }, Some(3), 5), 1);
    // Hand-built nonsense must not panic.
    let _ = effective_ttl(TtlSpec::Auto { delta: 0, min: 9, max: 3 }, Some(5), 5);
}

#[test]
fn fake_payload_kinds() {
    let (packet, l7) = tls_case();
    let real = packet.payload();
    let opts = |payload| FakeOpts { payload, ..FakeOpts::default() };

    let random = fake_payload(&opts(FakePayload::Random), &l7, real, 1);
    assert_eq!(random.len(), real.len());
    assert_ne!(random, fake_payload(&opts(FakePayload::Random), &l7, real, 2), "seed matters");
    assert_eq!(random, fake_payload(&opts(FakePayload::Random), &l7, real, 1), "deterministic");
    assert_eq!(fake_payload(&opts(FakePayload::Zero), &l7, real, 1), vec![0; real.len()]);
    assert_eq!(fake_payload(&opts(FakePayload::Hex(vec![1, 2, 3])), &l7, real, 1), [1, 2, 3]);

    let named = fake_payload(&opts(FakePayload::Sni("decoy.test".into())), &l7, real, 1);
    assert_eq!(tls::parse_client_hello(&named).unwrap().sni.unwrap().host, "decoy.test");

    // Incomplete hello (first segment only): a synthetic hello of the same
    // length class is used instead of editing the real one.
    let partial = &real[..300];
    let partial_l7 = L7::Tls(tls::parse_client_hello(partial).unwrap());
    let fake = fake_payload(&opts(FakePayload::Auto), &partial_l7, partial, 1);
    assert_eq!(tls::parse_client_hello(&fake).unwrap().sni.unwrap().host, "www.google.com");

    assert_eq!(fake_payload(&opts(FakePayload::Auto), &L7::Unknown, b"abc", 1), [0, 0, 0]);
}

#[test]
fn http_transforms_and_markers() {
    let request = b"GET /watch HTTP/1.1\r\nHost:   blocked.example.org\r\nUser-Agent: x\r\n\r\n".to_vec();
    let packet = tcp(&request);
    let l7 = L7::Http(http::parse_request(&request).unwrap());

    let parts = plan("hostcase hostspace", &packet, &l7);
    assert_eq!(parts.len(), 1);
    let sent = String::from_utf8(parts[0].payload().to_vec()).unwrap();
    assert_eq!(sent.len(), request.len());
    assert!(sent.contains("\r\nhost:blocked.example.org   \r\n"), "{sent:?}");

    // `host` must follow the value after hostspace moved it.
    let parts = plan("hostspace split(host+1)", &packet, &l7);
    let head = std::str::from_utf8(parts[0].payload()).unwrap();
    assert!(head.ends_with("Host:b"), "{head:?}");

    let parts = plan("split(method+2)", &packet, &l7);
    assert_eq!(parts[0].payload(), b"GE");

    let fake = &plan("fake(fooling=badseq) split(1)", &packet, &l7)[0];
    let fake_request = http::parse_request(fake.payload()).unwrap();
    assert_eq!(fake_request.host.as_deref(), Some("www.google.com"));
}

#[test]
fn quic_fakes_and_udp_rules() {
    let initial = quic::build_fake_initial(1250, 3);
    let packet = UdpPacketBuilder::new(addr("10.0.0.2:50000"), addr("203.0.113.9:443"))
        .ttl(TTL)
        .payload(initial.clone())
        .build();
    let l7 = fastdpi_proto::inspect(17, 443, &initial);
    assert_eq!(l7.protocol(), fastdpi_proto::Protocol::Quic);

    let parts = plan("fake(repeat=2, fooling=ttl|md5sig|badseq)", &packet, &l7);
    assert_eq!(parts.len(), 3);
    for fake in &parts[..2] {
        assert!(fake.info().is_udp());
        assert_eq!(fake.payload().len(), initial.len());
        assert_eq!((fake.src(), fake.dst()), (packet.src(), packet.dst()));
        assert_eq!(fake.info().ttl, 11);
    }
    assert_eq!(parts[2], packet);

    // Segmentation means nothing for UDP.
    let ctx = DesyncContext::default();
    assert_eq!(apply(&"split(1)".parse().unwrap(), &packet, &l7, &ctx), Verdict::Pass);
    let parts = plan("fake(fooling=badsum) ipfrag(8)", &packet, &l7);
    assert_eq!(parts.len(), 3);
    assert!(!parts[0].verify_checksums());
    assert!(parts[1].info().is_fragment);
}

#[test]
fn every_preset_plans_without_panicking() {
    let (tls_packet, tls_l7) = tls_case();
    let request = http::build_request(HOST, "/");
    let http_packet = tcp(&request);
    let http_l7 = L7::Http(http::parse_request(&request).unwrap());
    let all = [presets::tls_candidates(), presets::http_candidates(), presets::quic_candidates()].concat();
    for strategy in &all {
        for (packet, l7) in [(&tls_packet, &tls_l7), (&http_packet, &http_l7), (&tls_packet, &L7::Unknown)] {
            for seed in 0..4 {
                let _ =
                    apply(strategy, packet, l7, &DesyncContext { hops: Some(seed as u8 * 9), fallback_ttl: 5, seed });
            }
        }
    }
}

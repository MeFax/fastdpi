use fastdpi_desync::{
    DesyncContext, FakeHello, FakeOpts, FakePayload, FakeTtl, FlowPosition, MAX_PLAN_PACKETS, Marker, Pos, Strategy,
    TtlSpec, Verdict, apply, auto_ttl, effective_ttl, fake_payload, fake_ttl, guessed_ttl, plan_packet, presets,
    resolve_pos,
};
use fastdpi_packet::{Packet, TcpFlags, TcpPacketBuilder, UdpPacketBuilder};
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
    let ctx = DesyncContext { hops: Some(12), fallback_ttl: 5, seed: 99, ..DesyncContext::default() };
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

/// What the server makes of `p`: the stream bytes it accepts and their
/// offset in the original payload, or None when it drops the packet. A
/// packet reaches the server when its TTL exceeds the hop count (with an
/// unknown hop count: when it kept the original TTL); bytes before the
/// stream start are trimmed as TCP does.
fn server_view(p: &Packet, original: &Packet, hops: Option<u8>) -> Option<(usize, Vec<u8>)> {
    let (t, o) = (p.tcp()?, original.tcp()?);
    let reaches = match hops {
        Some(h) => p.info().ttl > h,
        None => p.info().ttl == original.info().ttl,
    };
    if !reaches || !p.verify_checksums() || !t.flags.ack() || t.header_len != o.header_len {
        return None;
    }
    let rel = i64::from(t.seq.wrapping_sub(o.seq) as i32);
    let payload = p.payload();
    if rel + payload.len() as i64 <= 0 {
        return None; // entirely before the window (badseq)
    }
    let skip = usize::try_from(-rel).unwrap_or(0);
    Some((usize::try_from(rel).unwrap_or(0), payload[skip..].to_vec()))
}

/// Asserts the server would rebuild exactly the original payload from
/// `parts`, and accept nothing else.
fn assert_stream_preserved(parts: &[Packet], original: &Packet, hops: Option<u8>, what: &str) {
    let real = original.payload();
    let mut stream = vec![None; real.len()];
    for p in parts {
        if let Some((offset, bytes)) = server_view(p, original, hops) {
            assert_eq!(real.get(offset..offset + bytes.len()), Some(&bytes[..]), "{what}: server accepts wrong data");
            for (i, b) in bytes.into_iter().enumerate() {
                stream[offset + i] = Some(b);
            }
        }
    }
    assert!(stream.iter().all(Option::is_some), "{what}: stream incomplete");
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
fn a_syn_carrying_a_hello_passes_unchanged() {
    // TCP Fast Open: the hello rides on the SYN. Split, every piece would
    // be a SYN (seq=S len=1, then seq=S+1 len=516); a fake would be another
    // connection attempt.
    let (packet, l7) = tls_case();
    let hello = packet.payload().to_vec();
    let syn = TcpPacketBuilder::new(addr("10.0.0.2:50000"), addr("203.0.113.9:443"))
        .seq(SEQ)
        .flags(TcpFlags(TcpFlags::SYN))
        .ttl(TTL)
        .payload(hello)
        .build();
    let ctx = DesyncContext { hops: Some(12), ..DesyncContext::default() };
    for strategy in
        ["split(1)", "disorder(1, midsni)", "fake split(1)", "fakedsplit(midsni)", "seqovl(5) split(2)", "ipfrag(8)"]
    {
        let plan = plan_packet(&strategy.parse().unwrap(), &syn, &l7, &ctx);
        assert_eq!(plan.verdict, Verdict::Pass, "{strategy}");
        assert!(plan.fakes.is_empty(), "{strategy}");
    }
    // The same hello after the handshake is planned as usual.
    assert!(matches!(apply(&"split(1)".parse().unwrap(), &packet, &l7, &ctx), Verdict::Replace(p) if p.len() == 2));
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
    assert_eq!(fake.info().ttl, 8, "auto ttl: 12 hops less a margin of 4");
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
    assert_eq!(parts[0].info().ttl, 8);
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

    // A position near the start would cut the TCP header (fragments split
    // at multiples of 8): the first fragment still ends after the header.
    for strategy in ["ipfrag(1)", "ipfrag(3)", "split(5) ipfrag(6)"] {
        let parts = plan(strategy, &packet, &l7);
        let first = parts.iter().find(|p| p.info().is_fragment).unwrap();
        assert!(first.tcp().is_some(), "{strategy}: the first fragment has the TCP header");
        assert_eq!(first.len(), 20 + 24, "{strategy}");
    }

    // A position that does not fit leaves the packet whole.
    let ctx = DesyncContext::default();
    assert_eq!(apply(&"ipfrag(-1)".parse().unwrap(), &packet, &l7, &ctx), Verdict::Pass);
}

#[test]
fn the_largest_allowed_plans_stay_within_the_packet_cap() {
    let (packet, l7) = tls_case();
    let positions = |n: usize| (1..=n).map(|i| i.to_string()).collect::<Vec<_>>().join(", ");
    for strategy in [
        "fake(repeat=20) fake(repeat=12)".to_owned(),
        "fakedsplit(1, repeat=16)".to_owned(),
        "fake(repeat=10) fakeddisorder(1, repeat=11)".to_owned(),
        format!("split({})", positions(63)),
        format!("fake(repeat=20) disorder({}) ipfrag(8)", positions(42)),
    ] {
        let packets = plan(&strategy, &packet, &l7);
        assert!(packets.len() <= MAX_PLAN_PACKETS, "{strategy}: {} packets", packets.len());
    }
}

#[test]
fn every_tls_preset_preserves_the_stream() {
    let (packet, l7) = tls_case();
    for hops in [None, Some(1), Some(2), Some(5), Some(12), Some(30)] {
        for strategy in presets::tls_candidates() {
            let ctx = DesyncContext { hops, fallback_ttl: 5, seed: 7, ..DesyncContext::default() };
            let parts = match apply(&strategy, &packet, &l7, &ctx) {
                Verdict::Replace(parts) => parts,
                other => panic!("{strategy}: {other:?}"),
            };
            if strategy.actions.iter().any(|a| matches!(a, fastdpi_desync::Action::IpFrag(_))) {
                continue; // fragments are covered by fastdpi-packet's reassembly tests
            }
            assert_stream_preserved(&parts, &packet, hops, &format!("{strategy} (hops {hops:?})"));
            assert!(parts.iter().all(|p| p.info().ttl >= 1));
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
    assert_eq!(effective_ttl(auto, Some(12), 5), 8, "12 hops: a margin of 4");
    assert_eq!(effective_ttl(auto, Some(5), 5), 3);
    assert_eq!(effective_ttl(auto, Some(2), 5), 1, "too close for any TTL");
    assert_eq!(effective_ttl(auto, Some(200), 5), 10, "capped at 10");
    assert_eq!(effective_ttl(auto, None, 6), 6, "fallback");
    assert_eq!(effective_ttl(auto, None, 0), 1, "never 0");
    let delta = |delta, min, max| TtlSpec::AutoDelta { delta, min, max };
    assert_eq!(effective_ttl(delta(-1, 3, 20), Some(12), 5), 11);
    assert_eq!(effective_ttl(delta(-1, 3, 20), Some(1), 5), 3, "clamped to min");
    assert_eq!(effective_ttl(delta(-1, 3, 20), Some(200), 5), 20, "clamped to max");
    assert_eq!(effective_ttl(delta(-1, 3, 20), None, 6), 6, "fallback");
    assert_eq!(effective_ttl(delta(5, 1, 255), Some(253), 5), 255);
    assert_eq!(effective_ttl(delta(-127, 0, 255), Some(3), 5), 1);
    // Hand-built nonsense must not panic.
    let _ = effective_ttl(delta(0, 9, 3), Some(5), 5);
}

/// GoodbyeDPI's `tcp_get_auto_ttl(ttl, 1, 4, 3, 10)` for every distance
/// (computed from its formula, `nhops` being the distance).
#[test]
fn auto_ttl_follows_goodbyedpi() {
    let expected: [(u8, Option<u8>); 16] = [
        (0, None),
        (1, None),
        (2, None),
        (3, Some(2)),
        (4, Some(2)),
        (5, Some(3)),
        (6, Some(4)),
        (7, Some(4)),
        (8, Some(4)),
        (9, Some(5)),
        (10, Some(6)),
        (12, Some(8)),
        (14, Some(10)),
        (16, Some(10)),
        (29, Some(10)),
        (255, Some(10)),
    ];
    for (hops, ttl) in expected {
        assert_eq!(auto_ttl(hops), ttl, "{hops} hops");
    }
    for hops in 0..=255u8 {
        if let Some(ttl) = auto_ttl(hops) {
            let margin = hops - ttl;
            assert!((1..=10).contains(&ttl), "{hops}: {ttl}");
            assert!(margin >= 1, "{hops}: the fake never gets as far as the server");
            assert!(hops > 10 || (1..=4).contains(&margin), "{hops}: margin {margin}");
        }
    }
    // The margin never shrinks as the server gets further away.
    let margins: Vec<u8> = (3..=10).map(|h| h - auto_ttl(h).unwrap()).collect();
    assert!(margins.windows(2).all(|w| w[0] <= w[1]), "{margins:?}");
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
        assert_eq!(fake.info().ttl, 8);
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
                let _ = apply(
                    strategy,
                    packet,
                    l7,
                    &DesyncContext { hops: Some(seed as u8 * 9), fallback_ttl: 5, seed, ..DesyncContext::default() },
                );
            }
        }
    }
}

fn plan_with(strategy: &str, packet: &Packet, l7: &L7, hops: Option<u8>) -> Vec<Packet> {
    let ctx = DesyncContext { hops, fallback_ttl: 5, seed: 99, ..DesyncContext::default() };
    match apply(&strategy.parse().unwrap(), packet, l7, &ctx) {
        Verdict::Replace(packets) => packets,
        other => panic!("{strategy}: expected Replace, got {other:?}"),
    }
}

#[test]
fn ttl_decisions() {
    let auto = TtlSpec::AUTO;
    assert_eq!(fake_ttl(auto, Some(12), 5), FakeTtl::Safe(8));
    assert_eq!(fake_ttl(auto, Some(16), 5), FakeTtl::Safe(10));
    assert_eq!(fake_ttl(auto, Some(3), 5), FakeTtl::Safe(2), "ttl 2 dies at the second router");
    assert_eq!(fake_ttl(auto, Some(2), 5), FakeTtl::Unsafe, "closer than GoodbyeDPI's --min-ttl 3");
    assert_eq!(fake_ttl(auto, Some(1), 5), FakeTtl::Unsafe);
    assert_eq!(fake_ttl(auto, Some(0), 5), FakeTtl::Unsafe);
    assert_eq!(fake_ttl(auto, None, 5), FakeTtl::Unverified(5));
    let old_default = TtlSpec::AutoDelta { delta: -1, min: 3, max: 20 };
    assert_eq!(fake_ttl(old_default, Some(12), 5), FakeTtl::Safe(11));
    assert_eq!(fake_ttl(old_default, Some(3), 5), FakeTtl::Safe(3));
    assert_eq!(fake_ttl(old_default, Some(2), 5), FakeTtl::Unsafe, "the minimum of 3 would reach the server");
    assert_eq!(fake_ttl(TtlSpec::Fixed(8), Some(6), 5), FakeTtl::Unsafe);
    assert_eq!(fake_ttl(TtlSpec::Fixed(4), Some(6), 5), FakeTtl::Safe(4));
    assert_eq!(fake_ttl(TtlSpec::Fixed(4), None, 5), FakeTtl::Unverified(4));
}

#[test]
fn ttl_fakes_that_could_reach_the_server_get_badseq() {
    let (packet, l7) = tls_case();
    // Known, far server: the TTL alone fools it.
    let fake = &plan_with("fake disorder(1)", &packet, &l7, Some(12))[0];
    assert_eq!((fake.info().ttl, fake.tcp().unwrap().seq), (8, SEQ));
    // Server two hops away: no TTL can be trusted, the fake keeps the real
    // TTL and is moved out of the window instead.
    let fake = &plan_with("fake disorder(1)", &packet, &l7, Some(2))[0];
    assert_eq!((fake.info().ttl, fake.tcp().unwrap().seq), (TTL, SEQ - 10_000));
    // Unknown distance: the guessed TTL gets badseq as a backup.
    let fake = &plan_with("fake disorder(1)", &packet, &l7, None)[0];
    assert_eq!((fake.info().ttl, fake.tcp().unwrap().seq), (5, SEQ - 10_000));
    // An explicit server-rejected method makes the backup unnecessary.
    let fake = &plan_with("fake(fooling=ttl|badsum) disorder(1)", &packet, &l7, Some(2))[0];
    assert_eq!(fake.tcp().unwrap().seq, SEQ);
    assert!(!fake.verify_checksums());
}

#[test]
fn md5sig_is_no_backup_for_an_unproven_ttl() {
    // A Windows server accepts segments with an MD5 option, so a TTL that
    // is not proven to stop short still needs badseq behind it.
    let (packet, l7) = tls_case();
    let strategy = "fake(ttl=auto, fooling=md5sig) split(1)";
    let signed = packet.tcp().unwrap().header_len + 20;
    // Known, far server: the TTL is trusted, the MD5 option rides along.
    let fake = &plan_with(strategy, &packet, &l7, Some(12))[0];
    assert_eq!((fake.info().ttl, fake.tcp().unwrap().seq), (8, SEQ));
    assert_eq!(fake.tcp().unwrap().header_len, signed);
    // Server two hops away: no TTL is trusted, so the fake keeps the real
    // TTL and is moved out of the window as well.
    let fake = &plan_with(strategy, &packet, &l7, Some(2))[0];
    assert_eq!((fake.info().ttl, fake.tcp().unwrap().seq), (TTL, SEQ - 10_000));
    assert_eq!(fake.tcp().unwrap().header_len, signed);
    // Unknown distance: the guessed TTL gets badseq too.
    let fake = &plan_with(strategy, &packet, &l7, None)[0];
    assert_eq!((fake.info().ttl, fake.tcp().unwrap().seq), (5, SEQ - 10_000));
    // The same for faked segments: every fake lies before the window.
    let parts = plan_with("fakedsplit(1, ttl=auto, fooling=md5sig)", &packet, &l7, Some(2));
    let fakes: Vec<_> = parts.iter().filter(|p| !is_real(p, &packet)).collect();
    assert_eq!(fakes.len(), 2);
    assert!(fakes.iter().all(|f| (f.tcp().unwrap().seq.wrapping_sub(SEQ) as i32) < 0));
    // A fake too long for badseq is not sent at all.
    let huge = tcp(&vec![b'x'; 12_000]);
    let parts = plan_with("fake(ttl=auto, fooling=md5sig, payload=zero) split(1)", &huge, &L7::Unknown, None);
    assert_eq!(parts.len(), 2, "only the real segments");
    // An MD5-only fake asked for no TTL and stays as it is (the policy
    // keeps it away from Windows servers).
    let fake = &plan_with("fake(fooling=md5sig) split(1)", &packet, &l7, Some(2))[0];
    assert_eq!((fake.info().ttl, fake.tcp().unwrap().seq), (TTL, SEQ));
}

#[test]
fn a_neighbours_hop_count_is_a_better_guess_than_the_fallback() {
    let auto = TtlSpec::AUTO;
    assert_eq!(guessed_ttl(auto, Some(12), 5), 8);
    assert_eq!(guessed_ttl(auto, Some(2), 5), 5, "too close to trust: the fallback");
    assert_eq!(guessed_ttl(auto, None, 5), 5);
    assert_eq!(guessed_ttl(TtlSpec::AutoDelta { delta: -1, min: 3, max: 20 }, Some(12), 5), 11);
    assert_eq!(guessed_ttl(TtlSpec::Fixed(4), Some(12), 5), 4);

    // A voice packet to a server never seen over TCP, whose neighbour in
    // the same /24 is 12 hops away: the fakes pass a DPI 8 hops out.
    let voice = UdpPacketBuilder::new(addr("10.0.0.2:50000"), addr("66.22.196.10:50005"))
        .ttl(TTL)
        .payload(vec![0u8; 74])
        .build();
    let strategy: Strategy = "fake(repeat=6, ttl=auto)".parse().unwrap();
    let ctx = |nearby_hops| DesyncContext { nearby_hops, ..DesyncContext::default() };
    let Verdict::Replace(parts) = apply(&strategy, &voice, &L7::Unknown, &ctx(Some(12))) else { panic!() };
    assert_eq!(parts.len(), 7);
    assert!(parts[..6].iter().all(|p| p.info().ttl == 8));
    let Verdict::Replace(parts) = apply(&strategy, &voice, &L7::Unknown, &ctx(None)) else { panic!() };
    assert!(parts[..6].iter().all(|p| p.info().ttl == 5), "the fallback without a neighbour");

    // For TCP the guess is still only a guess: badseq backs it up, and the
    // address's own hop count wins over it.
    let (packet, l7) = tls_case();
    let Verdict::Replace(parts) = apply(&"fake disorder(1)".parse().unwrap(), &packet, &l7, &ctx(Some(12))) else {
        panic!()
    };
    assert_eq!((parts[0].info().ttl, parts[0].tcp().unwrap().seq), (8, SEQ - 10_000));
    let known = DesyncContext { hops: Some(16), nearby_hops: Some(4), ..DesyncContext::default() };
    let Verdict::Replace(parts) = apply(&"fake disorder(1)".parse().unwrap(), &packet, &l7, &known) else { panic!() };
    assert_eq!((parts[0].info().ttl, parts[0].tcp().unwrap().seq), (10, SEQ));
}

#[test]
fn badseq_is_not_trusted_for_huge_fakes() {
    let payload = vec![b'x'; 12_000];
    let packet = tcp(&payload);
    let parts = plan_with(
        &format!("fake(fooling=badseq, payload=hex:{}) split(1)", "00".repeat(20)),
        &packet,
        &L7::Unknown,
        None,
    );
    assert_eq!(parts.len(), 3, "a small fake still works");
    let parts = plan_with("fake(fooling=badseq, payload=zero) split(1)", &packet, &L7::Unknown, None);
    assert_eq!(parts.len(), 2, "a 12000-byte badseq fake would overlap the window, so it is not sent");
}

#[test]
fn badseq_fakes_end_before_the_flight_starts() {
    // An 11004-byte request in one (TSO) packet, its Host 2000 bytes in. A
    // fake for the segment behind `midsld` sits 10000 bytes behind that
    // segment, not behind the packet: its tail would land on the first
    // bytes of the request, which the server has not received yet.
    let mut request = format!("GET / HTTP/1.1\r\nX-Pad: {}\r\nHost: {HOST}\r\n\r\n", "a".repeat(2000)).into_bytes();
    request.resize(11_004, b'b');
    let packet = tcp(&request);
    let l7 = L7::Http(http::parse_request(&request).unwrap());
    for strategy in [
        "fakeddisorder(midsld)",
        "fakedsplit(midsld)",
        "fakeddisorder(midsld, fooling=badseq)",
        "fake(payload=zero) split(midsld)",
        "fake(fooling=badseq, payload=zero) disorder(midsld)",
        "fake(fooling=badseq) split(midsld)",
    ] {
        // Unknown distance (badseq backs the guessed TTL), a server too
        // close for any TTL (badseq instead).
        for hops in [None, Some(2)] {
            let parts = plan_with(strategy, &packet, &l7, hops);
            for fake in parts.iter().filter(|p| !is_real(p, &packet)) {
                let rel = i64::from(fake.tcp().unwrap().seq.wrapping_sub(SEQ) as i32);
                let len = fake.payload().len();
                assert!(
                    rel + len as i64 <= 0,
                    "{strategy} ({hops:?}): fake seq_off={rel} len={len} reaches the flight"
                );
            }
            // Every fake that keeps a TTL above 2 reaches the server.
            assert_stream_preserved(&parts, &packet, Some(2), strategy);
        }
    }
    // The fakes that fit are still sent: the one for the first segment of
    // a faked split, and a short fake ahead of the whole flight.
    let parts = plan_with("fakeddisorder(midsld)", &packet, &l7, None);
    assert_eq!(parts.iter().filter(|p| !is_real(p, &packet)).count(), 1);
    let parts = plan_with("fake(fooling=badseq) split(midsld)", &packet, &l7, None);
    assert_eq!(parts.iter().filter(|p| !is_real(p, &packet)).count(), 1);
    // A fake exactly as long as the shift ends where the flight starts.
    let packet = tcp(&[b'x'; 10_000]);
    let parts = plan_with("fake(fooling=badseq, payload=zero) split(1)", &packet, &L7::Unknown, None);
    assert_eq!(parts.len(), 3);
    assert_eq!(parts[0].tcp().unwrap().seq, SEQ - 10_000);
}

#[test]
fn ts_fooling_moves_the_timestamp_back() {
    let hello = client_hello();
    let l7 = L7::Tls(tls::parse_client_hello(&hello).unwrap());
    let with_ts = TcpPacketBuilder::new(addr("10.0.0.2:50000"), addr("203.0.113.9:443"))
        .seq(SEQ)
        .ttl(TTL)
        .options(vec![1, 1, 8, 10, 0, 0x10, 0, 0, 0, 0, 0, 1])
        .payload(hello)
        .build();
    let parts = plan_with("fake(fooling=ts) split(1)", &with_ts, &l7, Some(12));
    assert_eq!(parts.len(), 3);
    assert_eq!(parts[0].tcp_timestamp(), Some(0x0010_0000u32.wrapping_sub(600_000)));
    assert!(parts[0].verify_checksums());
    // Without timestamps on the connection the fake cannot be fooled.
    let (packet, l7) = tls_case();
    assert_eq!(plan_with("fake(fooling=ts) split(1)", &packet, &l7, Some(12)).len(), 2);
}

#[test]
fn seqovl_prepends_decoy_bytes_before_the_window() {
    let (packet, l7) = tls_case();
    let parts = plan_with("split(1) seqovl(10)", &packet, &l7, Some(12));
    assert_eq!(parts.len(), 2);
    let first = &parts[0];
    assert_eq!(first.tcp().unwrap().seq, SEQ - 10);
    assert_eq!(first.payload().len(), 11);
    assert_eq!(&first.payload()[..2], &[0x16, 0x03], "the overlap starts like a decoy TLS record");
    assert_eq!(first.payload()[10], packet.payload()[0]);
    assert_stream_preserved(&parts, &packet, Some(12), "seqovl");
    // Combined with fakes, still intact.
    let parts = plan_with("fake(fooling=badseq) split(sni+1) seqovl(336)", &packet, &l7, None);
    assert_stream_preserved(&parts, &packet, None, "seqovl + fake");
}

/// The decoy lies before the server's receive window only in front of the
/// client's first byte. In front of a later flight (a second hello behind
/// its ChangeCipherSpec, a request on a kept-alive connection) it would
/// cover bytes the server may not have yet: should their segment be lost,
/// the server would keep the decoy as stream data. There the first segment
/// starts where its real data does.
#[test]
fn seqovl_applies_only_at_the_start_of_the_connection() {
    let (packet, l7) = tls_case();
    let strategy: Strategy = "split(1) seqovl(681)".parse().unwrap();
    let ctx = |position| DesyncContext { hops: Some(12), position, ..DesyncContext::default() };
    let first_seq = |position: Option<FlowPosition>| match apply(&strategy, &packet, &l7, &ctx(position)) {
        Verdict::Replace(parts) => {
            assert_eq!(parts.len(), 2, "{position:?}: still split");
            assert_stream_preserved(&parts, &packet, Some(12), "seqovl position");
            parts[0].tcp().unwrap().seq
        }
        other => panic!("{position:?}: expected Replace, got {other:?}"),
    };
    let at = |data_packet, rel_seq| Some(FlowPosition { data_packet, rel_seq });
    // The first hello of a connection, or a position not known: the decoy
    // goes in front.
    assert_eq!(first_seq(at(1, 1)), SEQ - 681);
    assert_eq!(first_seq(None), SEQ - 681);
    // A second hello right after the first or behind its ChangeCipherSpec
    // (6 bytes), and a later request: no decoy.
    for position in [at(2, 518), at(3, 524), at(2, 7), at(9, 100_000)] {
        assert_eq!(first_seq(position), SEQ, "{position:?}");
    }
}

#[test]
fn ipfrag_counts_the_seqovl_decoy_in_front_of_the_first_segment() {
    let (packet, l7) = tls_case();
    let (sni_at, _) = sni(&l7);
    let parts = plan_with("split(sni) seqovl(40) ipfrag(16)", &packet, &l7, Some(12));
    // The overlapped first segment as two fragments, then the tail.
    assert_eq!(parts.len(), 3);
    assert!(parts[0].info().is_fragment && parts[1].info().is_fragment && !parts[2].info().is_fragment);
    // IP payload of the first fragment: the TCP header (20), the 40 decoy
    // bytes, then the real bytes up to position 16, rounded down to 8.
    let ip_payload = &parts[0].as_bytes()[20..];
    assert_eq!(ip_payload.len(), (20 + 40 + 16) & !7);
    let real_bytes = ip_payload.len() - 20 - 40;
    assert!(real_bytes > 0, "the first fragment carries real data, not only the decoy");
    assert_eq!(&ip_payload[20 + 40..], &packet.payload()[..real_bytes]);
    // The second fragment goes on with the rest of the first segment.
    let rest = &parts[1].as_bytes()[20..];
    assert_eq!(rest, &packet.payload()[real_bytes..sni_at]);
    assert_eq!(parts[2].payload(), &packet.payload()[sni_at..]);

    // A position at the very start still keeps the TCP header whole in the
    // first fragment, now followed by (part of) the decoy.
    let parts = plan_with("split(sni) seqovl(40) ipfrag(1)", &packet, &l7, Some(12));
    assert!(parts[0].tcp().is_some());
    assert_eq!(parts[0].len(), 20 + ((20 + 40 + 1) & !7));
}

#[test]
fn seqovl_on_a_maximum_size_packet_is_skipped_not_a_panic() {
    let packet = tcp(&vec![b'x'; 65_535 - 40]);
    // The first segment keeps all but the last byte: no room for 1000 more.
    let parts = plan_with("split(-1) seqovl(1000)", &packet, &L7::Unknown, None);
    assert_eq!(parts[0].tcp().unwrap().seq, SEQ, "no room for the overlap");
    assert_stream_preserved(&parts, &packet, None, "max size");
}

#[test]
fn quic_fakes_are_decryptable_decoys() {
    let initial = quic::build_fake_initial(1250, 3);
    let packet = UdpPacketBuilder::new(addr("10.0.0.2:50000"), addr("203.0.113.9:443"))
        .ttl(TTL)
        .payload(initial.clone())
        .build();
    let l7 = fastdpi_proto::inspect(17, 443, &initial);
    let parts = plan_with("fake(repeat=2)", &packet, &l7, Some(12));
    let decoy = quic::parse_initial(parts[0].payload()).unwrap();
    assert_eq!(decoy.sni.as_deref(), Some("www.google.com"));
    assert_eq!(parts[0].payload().len(), initial.len());
    assert_ne!(decoy.dcid, quic::parse_initial(&initial).map(|i| i.dcid).unwrap_or_default(), "own connection ID");
    let parts = plan_with("fake(payload=sni:decoy.example)", &packet, &l7, Some(12));
    assert_eq!(quic::parse_initial(parts[0].payload()).unwrap().sni.as_deref(), Some("decoy.example"));
}

#[test]
fn fake_tls_modifications_reach_the_wire() {
    let (packet, l7) = tls_case();
    let parts = plan_with("fake(fooling=badseq, tlsmod=rndsni, tlsrec=sni) split(1)", &packet, &l7, None);
    let fake = parts[0].payload();
    let first_record = 5 + usize::from(u16::from_be_bytes([fake[3], fake[4]]));
    assert_eq!(fake[first_record], 0x16, "split into two records");
    let reassembled = tls::parse_client_hello(fake).unwrap();
    let name = reassembled.sni.unwrap().host;
    assert_eq!(name.len(), "www.google.com".len());
    assert_ne!(name, "www.google.com");
    assert_stream_preserved(&parts, &packet, None, "tls mods");
}

#[test]
fn ipfrag_after_split_fragments_the_segment_holding_the_position() {
    let (packet, l7) = tls_case();
    let (sni_at, _) = sni(&l7);
    let parts = plan("split(1) ipfrag(sni)", &packet, &l7);
    // head segment, then the tail segment as two fragments
    assert_eq!(parts.len(), 3);
    assert!(!parts[0].info().is_fragment);
    assert!(parts[1].info().is_fragment && parts[2].info().is_fragment);
    // The tail starts at payload offset 1, so the server name sits at
    // sni_at - 1 inside it; behind the 20-byte TCP header, rounded down to 8.
    assert_eq!(parts[1].len(), 20 + ((20 + sni_at - 1) & !7));
}

const EXT_ROUTING: u8 = 43;
const EXT_AUTH: u8 = 51;
const EXT_DEST_OPTS: u8 = 60;

/// An IPv6 hello with extension headers between the fixed header and TCP:
/// `chain` lists their types and lengths, each header naming the next.
fn hello_v6_behind(chain: &[(u8, usize)]) -> (Packet, L7) {
    let hello = client_hello();
    let l7 = L7::Tls(tls::parse_client_hello(&hello).unwrap());
    let plain = TcpPacketBuilder::new(addr("[2001:db8::2]:50000"), addr("[2001:db8::9]:443"))
        .seq(SEQ)
        .ack(ACK)
        .ttl(TTL)
        .payload(hello)
        .build();
    let bytes = plain.as_bytes();
    let mut raw = bytes[..40].to_vec();
    raw[6] = chain.first().map_or(6, |&(kind, _)| kind);
    for (i, &(kind, len)) in chain.iter().enumerate() {
        let mut header = vec![0u8; len];
        header[0] = chain.get(i + 1).map_or(6, |&(next, _)| next);
        // The length past the first 8 bytes, in 8-byte units; an
        // Authentication header counts 4-byte units past the first 8.
        header[1] = if kind == EXT_AUTH { (len / 4 - 2) as u8 } else { (len / 8 - 1) as u8 };
        raw.extend_from_slice(&header);
    }
    raw.extend_from_slice(&bytes[40..]);
    let payload_len = (raw.len() - 40) as u16;
    raw[4..6].copy_from_slice(&payload_len.to_be_bytes());
    let mut packet = Packet::parse(raw).unwrap();
    packet.recompute_checksums();
    assert_eq!(packet.info().payload_offset, 40 + chain.iter().map(|&(_, len)| len).sum::<usize>() + 20);
    assert_eq!(packet.payload(), plain.payload());
    (packet, l7)
}

/// RFC 8200 §4.5 repeats in every fragment only the headers that nodes on
/// the way process: up to a Routing header, with the Destination Options in
/// front of it. Destination Options for the final destination and an
/// Authentication header come after, in the fragmentable part, ahead of
/// TCP: counted as if they were not there, the cut of `ipfrag(sni)` came 8
/// bytes before the server name, and the one of `ipfrag(1)` inside the TCP
/// header.
#[test]
fn ipfrag_counts_the_ipv6_extension_headers_in_front_of_tcp() {
    for (chain, repeated) in [
        (&[(EXT_DEST_OPTS, 8)][..], 0),
        (&[(EXT_DEST_OPTS, 16)], 0),
        (&[(EXT_AUTH, 24)], 0),
        (&[(EXT_DEST_OPTS, 8), (EXT_ROUTING, 8), (EXT_DEST_OPTS, 8)], 16),
        (&[(EXT_DEST_OPTS, 8), (EXT_ROUTING, 8)], 16),
        (&[], 0),
    ] {
        let (packet, l7) = hello_v6_behind(chain);
        let (sni_at, _) = sni(&l7);
        // A fragment: the fixed header, the repeated headers, a Fragment
        // header, then its share of the fragmentable part.
        let headers = packet.info().payload_offset - 40 - repeated;
        let parts = plan("ipfrag(sni)", &packet, &l7);
        assert_eq!(parts.len(), 2, "{chain:?}");
        let carried = parts[0].len() - 40 - repeated - 8 - headers;
        assert!(carried <= sni_at && sni_at - carried < 8, "{chain:?}: cut at {carried}, the name at {sni_at}");
        assert_eq!(parts[0].payload(), &packet.payload()[..carried], "{chain:?}");

        // At the very start, the first fragment still has the whole header.
        let parts = plan("ipfrag(1)", &packet, &l7);
        assert!(parts[0].tcp().is_some(), "{chain:?}: the TCP header is cut");
        assert_eq!(parts[0].len() - 40 - repeated - 8, (headers + 7) & !7, "{chain:?}");
    }
}

fn session_id_of(payload: &[u8]) -> tls::SessionId {
    tls::parse_client_hello(payload).unwrap().session_id.unwrap()
}

fn planned(strategy: &str, packet: &Packet, l7: &L7, hops: Option<u8>) -> (Vec<Packet>, Vec<FakeHello>) {
    let ctx = DesyncContext { hops, fallback_ttl: 5, seed: 99, ..DesyncContext::default() };
    let strategy: Strategy = strategy.parse().unwrap();
    let plan = plan_packet(&strategy, packet, l7, &ctx);
    assert_eq!(plan.verdict, apply(&strategy, packet, l7, &ctx), "apply is the verdict of plan_packet");
    match plan.verdict {
        Verdict::Replace(packets) => (packets, plan.fakes),
        other => panic!("expected Replace, got {other:?}"),
    }
}

#[test]
fn tls_fakes_get_a_fresh_session_id_and_are_reported() {
    let (packet, l7) = tls_case();
    let real = session_id_of(packet.payload());

    // A TTL-only fake: if the server answers it, the TTL was too high.
    let (parts, fakes) = planned("fake disorder(1)", &packet, &l7, Some(12));
    let fake = session_id_of(parts[0].payload());
    assert_ne!(fake, real);
    assert_eq!(fake.len(), real.len(), "same shape as the real hello");
    assert_eq!(fakes, [FakeHello { session_id: fake, ttl: Some(8) }]);
    assert_eq!(tls::parse_client_hello(parts[0].payload()).unwrap().sni.unwrap().host, "www.google.com");

    // A safe TTL with other fooling on top is still TTL-limited: if the
    // server answers it (a Windows server takes md5sig segments), the TTL
    // got too far.
    // (plan_packet directly: the MD5 option is random, so two plans differ.)
    let fakes_of = |strategy: &str, hops| {
        let ctx = DesyncContext { hops, fallback_ttl: 5, seed: 99, ..DesyncContext::default() };
        plan_packet(&strategy.parse().unwrap(), &packet, &l7, &ctx).fakes
    };
    for strategy in ["fake(fooling=ttl|badsum) disorder(1)", "fake(ttl=auto, fooling=md5sig) split(1)"] {
        let fakes = fakes_of(strategy, Some(12));
        assert_eq!(fakes.len(), 1, "{strategy}");
        assert_eq!(fakes[0].ttl, Some(8), "{strategy}");
    }
    // No TTL, a TTL that is only a guess (it gets badseq as a backup), or a
    // server too close to trust one: reported, but not as TTL-limited.
    for (strategy, hops) in [
        ("fake(fooling=md5sig) split(1)", Some(12)),
        ("fake(fooling=badseq) disorder(1)", Some(12)),
        ("fake disorder(1)", None),
        ("fake(ttl=auto, fooling=md5sig) split(1)", None),
        ("fake(ttl=auto, fooling=md5sig) split(1)", Some(2)),
    ] {
        let fakes = fakes_of(strategy, hops);
        assert_eq!(fakes.len(), 1, "{strategy} {hops:?}");
        assert_eq!(fakes[0].ttl, None, "{strategy} {hops:?}");
    }

    // Two fake actions: two fresh ids; repeats of one fake share its id.
    let (_, fakes) =
        planned("fake(repeat=3) fake(fooling=badseq, payload=sni:decoy.test) split(1)", &packet, &l7, Some(12));
    assert_eq!(fakes.len(), 2);
    assert_ne!(fakes[0].session_id, fakes[1].session_id);
    assert!(fakes.iter().all(|f| f.session_id != real));

    // Faked segmentation: the fake stream is reported once.
    let (parts, fakes) = planned("fakeddisorder(sni+1)", &packet, &l7, Some(12));
    let stream: Vec<u8> = parts
        .iter()
        .filter(|p| !is_real(p, &packet))
        .map(|p| (p.tcp().unwrap().seq.wrapping_sub(SEQ) as usize, p.payload().to_vec()))
        .fold(vec![0; packet.payload().len()], |mut stream, (at, bytes)| {
            stream[at..at + bytes.len()].copy_from_slice(&bytes);
            stream
        });
    assert_eq!(fakes, [FakeHello { session_id: tls::SessionId::new(&stream[44..76]).unwrap(), ttl: Some(8) }]);

    // A different seed, a different id: fakes differ across connections.
    let ctx = DesyncContext { hops: Some(12), fallback_ttl: 5, seed: 100, ..DesyncContext::default() };
    let other = plan_packet(&"fake disorder(1)".parse().unwrap(), &packet, &l7, &ctx).fakes;
    assert_ne!(other[0].session_id, fake);
}

#[test]
fn fakes_the_echo_cannot_tell_apart_are_not_reported() {
    let (packet, l7) = tls_case();
    // dupsid copies the real session id on purpose.
    let (parts, fakes) = planned("fake(tlsmod=dupsid) disorder(1)", &packet, &l7, Some(12));
    assert_eq!(session_id_of(parts[0].payload()), session_id_of(packet.payload()));
    assert!(fakes.is_empty());
    // Not a hello at all.
    for strategy in ["fake(payload=random) disorder(1)", "fake(payload=hex:1603) disorder(1)", "split(1)"] {
        assert!(planned(strategy, &packet, &l7, Some(12)).1.is_empty(), "{strategy}");
    }
    // A real hello without a session id gives the fake none either.
    let mut bare = client_hello();
    bare.drain(44..76);
    bare[43] = 0;
    for (at, width) in [(3usize, 2usize), (6, 3)] {
        let value = bare[at..at + width].iter().fold(0usize, |a, &b| a << 8 | usize::from(b)) - 32;
        for i in 0..width {
            bare[at + i] = (value >> (8 * (width - 1 - i))) as u8;
        }
    }
    let info = tls::parse_client_hello(&bare).unwrap();
    assert!(info.complete && info.session_id.unwrap().is_empty());
    let (parts, fakes) = planned("fake disorder(1)", &tcp(&bare), &L7::Tls(info), Some(12));
    assert!(session_id_of(parts[0].payload()).is_empty());
    assert!(fakes.is_empty());
    // Other protocols.
    let request = http::build_request(HOST, "/");
    let http_l7 = L7::Http(http::parse_request(&request).unwrap());
    assert!(planned("fake disorder(1)", &tcp(&request), &http_l7, Some(12)).1.is_empty());
}

#[test]
fn cutoff_passes_flights_past_the_limit() {
    let (packet, l7) = tls_case();
    let strategy: Strategy = "fake(fooling=badseq) split(1) cutoff(d2)".parse().unwrap();
    let at = |data_packet, rel_seq| Some(FlowPosition { data_packet, rel_seq });
    let ctx = |position| DesyncContext { hops: Some(12), position, ..DesyncContext::default() };
    assert!(matches!(apply(&strategy, &packet, &l7, &ctx(at(1, 1))), Verdict::Replace(_)));
    assert_eq!(apply(&strategy, &packet, &l7, &ctx(at(2, 1))), Verdict::Pass);
    assert!(plan_packet(&strategy, &packet, &l7, &ctx(at(2, 1))).fakes.is_empty());
    // Without a position (UDP) the cutoff does not limit anything.
    assert!(matches!(apply(&strategy, &packet, &l7, &ctx(None)), Verdict::Replace(_)));

    let strategy: Strategy = "split(1) cutoff(s600)".parse().unwrap();
    assert!(matches!(apply(&strategy, &packet, &l7, &ctx(at(5, 599))), Verdict::Replace(_)));
    assert_eq!(apply(&strategy, &packet, &l7, &ctx(at(1, 600))), Verdict::Pass);
    // A cutoff alone changes nothing.
    let alone: Strategy = "cutoff(d9)".parse().unwrap();
    assert_eq!(apply(&alone, &packet, &l7, &ctx(at(1, 1))), Verdict::Pass);
}

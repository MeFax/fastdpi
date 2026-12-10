use crate::dns::doh::{Doh, Submit};
use crate::dns::{DnsRedirector, Scope};
use crate::events::EventBus;
use crate::flows::OwnerTable;
use crate::guard::{Guard, GuardAction};
use crate::pipeline::{Action, Counters, Held, Out, Pipeline, is_real};
use crate::plugins::{Plugins, RESULT_QUEUE};
use crate::reasm::HOLD_TIMEOUT;
use crate::runtime::{Dispatch, Dispatcher, Router};
use crate::{EngineEvent, EventKind};
use fastdpi_config::{DnsMode, Paths, Profile, QuicAction};
use fastdpi_packet::{Packet, TcpFlags, TcpPacketBuilder, UdpPacketBuilder};
use fastdpi_plugin::{PluginHost, PluginLimits};
use fastdpi_policy::{CompiledProfile, LearnedStore, OverrideMode, Policy, PolicyOptions};
use fastdpi_proto::tls::FakeClientHelloOptions;
use fastdpi_windivert::Address;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

mod captures {
    //! First flights recorded on Windows 11 (see the proto crate's
    //! `tests/common`).
    macro_rules! capture {
        ($name:literal) => {
            include_bytes!(concat!("../../fastdpi-proto/tests/data/captures/", $name))
        };
    }
    /// Edge's post-quantum hello: 1829 bytes, server_name at byte 1467.
    pub const TLS_EDGE_YOUTUBE: &[u8] = capture!("tls_edge_www_youtube_com.bin");
    /// Chrome's: 2015 bytes, server_name at byte 133.
    pub const TLS_CHROME_DISCORD: &[u8] = capture!("tls_chrome_discord_com.bin");
    pub const QUIC_CHROME_GOOGLE_1: &[u8] = capture!("quic_chrome_www_google_com_1.bin");
    pub const QUIC_CHROME_GOOGLE_2: &[u8] = capture!("quic_chrome_www_google_com_2.bin");
    pub const QUIC_EDGE_DISCORD_1: &[u8] = capture!("quic_edge_discord_com_1.bin");
    pub const QUIC_EDGE_DISCORD_2: &[u8] = capture!("quic_edge_discord_com_2.bin");
    /// RFC 8448's ServerHello record.
    pub const RFC8448_SERVER_HELLO: &[u8] =
        include_bytes!("../../fastdpi-proto/tests/data/rfc/rfc8448_server_hello_record.bin");
}
use captures::*;

const CLIENT: &str = "10.0.0.2:50000";
const SERVER: &str = "142.250.1.1:443";
const MSS: usize = 1460;

fn addr(s: &str) -> SocketAddr {
    s.parse().unwrap()
}

fn outbound() -> Address {
    let mut a = Address::default();
    a.set_outbound(true);
    a
}

fn inbound() -> Address {
    Address::default()
}

fn profile() -> Profile {
    let mut p = Profile::default();
    p.targets.lists = vec!["discord".into()];
    p.tls.strategy = "fake(fooling=badseq) split(1)".into();
    p.dns.mode = DnsMode::Redirect;
    p
}

fn pipeline_with(profile: Profile, plugin: Option<&str>) -> Pipeline {
    let paths = Paths::with_root(std::env::temp_dir().join("fastdpi-engine-tests-unused"));
    let compiled = CompiledProfile::compile(&profile, &paths).unwrap();
    let policy = Arc::new(Policy::new(compiled, LearnedStore::in_memory("default"), PolicyOptions::default()));
    let plugins = plugin.map(|source| {
        let mut host = PluginHost::new(PluginLimits::default());
        host.load_source("test.lua", source, None).unwrap();
        Arc::new(Plugins::new(host))
    });
    let (upstream, upstream_v6) = crate::runtime::redirect_upstreams(&profile.dns);
    let dns = (profile.dns.mode != DnsMode::Off)
        .then(|| Arc::new(DnsRedirector::new(upstream, upstream_v6, Duration::from_secs(10))));
    let doh = (profile.dns.mode == DnsMode::Doh).then(|| Arc::new(Doh::new(profile.dns.doh_servers())));
    Pipeline::new(
        policy,
        plugins,
        dns,
        doh,
        OwnerTable::new(1024, Duration::from_secs(60)),
        fastdpi_sys::process::NameCache::new(Duration::from_secs(1), 16),
        false,
    )
}

fn hello(host: &str) -> Packet {
    let payload = fastdpi_proto::tls::build_client_hello(&FakeClientHelloOptions {
        sni: host.into(),
        seed: 1,
        pad_to: Some(517),
    });
    TcpPacketBuilder::new(addr("10.0.0.2:50000"), addr("162.159.135.232:443"))
        .seq(1000)
        .ttl(128)
        .payload(payload)
        .build()
}

/// `payload` sent as TCP segments cut at `cuts`, starting at `seq`; only
/// the last one has PSH, as Windows sends them.
fn segments(payload: &[u8], cuts: &[usize], seq: u32, dst: &str) -> Vec<Packet> {
    let mut edges = vec![0];
    edges.extend_from_slice(cuts);
    edges.push(payload.len());
    edges
        .windows(2)
        .map(|w| {
            let last = w[1] == payload.len();
            let flags = if last { TcpFlags::ACK | TcpFlags::PSH } else { TcpFlags::ACK };
            TcpPacketBuilder::new(addr(CLIENT), addr(dst))
                .seq(seq.wrapping_add(w[0] as u32))
                .ack(77)
                .ttl(128)
                .ip_id(0x4000 + w[0] as u16)
                .flags(TcpFlags(flags))
                .payload(&payload[w[0]..w[1]])
                .build()
        })
        .collect()
}

/// The whole flight in one packet with the first segment's header, as the
/// engine plans on it.
fn combined(payload: &[u8], seq: u32, dst: &str) -> Packet {
    TcpPacketBuilder::new(addr(CLIENT), addr(dst)).seq(seq).ack(77).ttl(128).payload(payload).build()
}

fn quic(payload: &[u8]) -> Packet {
    UdpPacketBuilder::new(addr(CLIENT), addr(SERVER)).payload(payload).build()
}

fn dns_query(name: &str, id: u16) -> Packet {
    UdpPacketBuilder::new(addr("10.0.0.2:53000"), addr("192.168.1.1:53"))
        .payload(fastdpi_proto::dns::build_query(id, name, 1))
        .build()
}

fn run(pipeline: &Pipeline, packet: &Packet, now: Instant) -> Action {
    pipeline.process(packet.as_bytes(), outbound(), now)
}

/// Everything an action sends, in order; `current` is the packet that was
/// processed.
fn sends(action: Action, current: &Packet) -> Vec<Packet> {
    match action {
        Action::Reinject => vec![current.clone()],
        Action::Drop | Action::Hold => Vec::new(),
        Action::Emit { out, .. } => out
            .into_iter()
            .map(|o| match o {
                Out::Current => current.clone(),
                Out::Original(held) => Packet::from_slice(&held.bytes).unwrap(),
                Out::Built(p, _) => p,
            })
            .collect(),
    }
}

/// The packets of an action that only sends built packets.
fn sent(action: Action) -> Vec<Packet> {
    match action {
        Action::Emit { out, .. } => out
            .into_iter()
            .map(|o| match o {
                Out::Built(p, _) => p,
                other => panic!("expected built packets, got {other:?}"),
            })
            .collect(),
        other => panic!("expected Emit, got {other:?}"),
    }
}

fn held_packets(held: Vec<Held>) -> Vec<Packet> {
    held.into_iter().map(|h| Packet::from_slice(&h.bytes).unwrap()).collect()
}

/// Real stream data carried by `packets` (fakes left out), as `(stream
/// offset, bytes)`; an IP fragment pair counts as the segment it splits.
fn real_pieces(packets: &[Packet], reference: &Packet) -> Vec<(usize, Vec<u8>)> {
    let start = reference.tcp().unwrap().seq;
    let mut pieces = Vec::new();
    let mut i = 0;
    while i < packets.len() {
        let p = &packets[i];
        if p.info().is_fragment {
            let second = &packets[i + 1];
            assert!(second.info().is_fragment && second.tcp().is_none(), "fragments come in pairs");
            let data = [p.payload(), second.payload()].concat();
            // The fragments of a seqovl segment start with its decoy.
            let offset = p.tcp().unwrap().seq.wrapping_sub(start) as i32;
            let decoy = if offset < 0 { offset.unsigned_abs() as usize } else { 0 };
            pieces.push((offset.max(0) as usize, data[decoy..].to_vec()));
            i += 2;
            continue;
        }
        if is_real(p, reference) {
            // A seqovl segment starts before the stream with a decoy.
            let offset = p.tcp().unwrap().seq.wrapping_sub(start) as i32;
            let decoy = if offset < 0 { offset.unsigned_abs() as usize } else { 0 };
            pieces.push((offset.max(0) as usize, p.payload()[decoy..].to_vec()));
        }
        i += 1;
    }
    pieces
}

/// Puts the real pieces back together; each byte must come exactly once.
fn stream_of(packets: &[Packet], reference: &Packet) -> Vec<u8> {
    let pieces = real_pieces(packets, reference);
    let len = pieces.iter().map(|(o, d)| o + d.len()).max().unwrap_or(0);
    let mut stream = vec![0u8; len];
    let mut seen = vec![false; len];
    for (offset, data) in pieces {
        for (i, b) in data.into_iter().enumerate() {
            assert!(!seen[offset + i], "byte {} sent twice", offset + i);
            seen[offset + i] = true;
            stream[offset + i] = b;
        }
    }
    assert!(seen.iter().all(|&s| s), "every byte is sent");
    stream
}

fn events_of(rx: &crossbeam_channel::Receiver<EngineEvent>, kind: EventKind) -> Vec<EngineEvent> {
    rx.try_iter().filter(|e| e.kind == kind).collect()
}

// ----------------------------------------------------------------------
// Single-packet first flights (unchanged behaviour).
// ----------------------------------------------------------------------

#[test]
fn targeted_tls_is_desynced_and_the_stream_survives() {
    let pipeline = pipeline_with(profile(), None);
    let events = pipeline.events.subscribe(16);
    let original = hello("discord.com");
    let packets = sent(run(&pipeline, &original, Instant::now()));
    assert_eq!(packets.len(), 3, "fake + two segments");
    assert!(!is_real(&packets[0], &original));
    let mut stream = Vec::new();
    for p in packets.iter().filter(|p| is_real(p, &original)) {
        stream.extend_from_slice(p.payload());
    }
    assert_eq!(stream, original.payload());

    let stats = pipeline.counters.snapshot();
    assert_eq!((stats.diverted, stats.desynced, stats.fakes, stats.tls, stats.reassembled), (1, 1, 1, 1, 0));
    let event: EngineEvent = events.try_recv().unwrap();
    assert_eq!(event.kind, EventKind::Desync);
    assert_eq!(event.host.as_deref(), Some("discord.com"));
    assert_eq!(event.protocol.as_deref(), Some("tls"));
    assert_eq!(event.strategy.as_deref(), Some("fake(fooling=badseq) split(1)"));
}

#[test]
fn a_targeted_hello_on_a_syn_goes_out_unchanged() {
    // TCP Fast Open with a hello the profile targets: planned, the split
    // would turn it into two SYNs (seq=1000 len=1, seq=1001 len=516).
    let mut p = profile();
    p.tls.strategy = "split(1)".into();
    let pipeline = pipeline_with(p, None);
    let now = Instant::now();
    let original = hello("discord.com");
    let syn = TcpPacketBuilder::new(addr("10.0.0.2:50000"), addr("162.159.135.232:443"))
        .seq(999)
        .flags(TcpFlags(TcpFlags::SYN))
        .ttl(128)
        .payload(original.payload().to_vec())
        .build();
    assert!(matches!(run(&pipeline, &syn, now), Action::Reinject));
    let stats = pipeline.counters.snapshot();
    assert_eq!((stats.passed, stats.desynced, stats.fakes), (1, 0, 0));
    // When the server did not take the data, the client sends it again
    // after the handshake, and that is desynced as usual.
    let packets = sent(run(&pipeline, &original, now));
    assert_eq!(packets.len(), 2);
    assert!(packets.iter().all(|p| !p.tcp().unwrap().flags.syn()));
    assert_eq!(pipeline.counters.snapshot().desynced, 1);
}

/// A hello to discord.com padded to `len` bytes, in one segment.
fn hello_of(len: usize) -> Packet {
    let payload = fastdpi_proto::tls::build_client_hello(&FakeClientHelloOptions {
        sni: "discord.com".into(),
        seed: 1,
        pad_to: Some(len),
    });
    assert_eq!(payload.len(), len);
    TcpPacketBuilder::new(addr(CLIENT), addr("162.159.135.232:443")).seq(1000).ack(77).ttl(128).payload(payload).build()
}

/// A hello that fills a 1460-byte MSS in one segment: plans that would
/// grow past it (a TCP option, a longer fake name, a seqovl prefix) are
/// cut to its size, and the stream still arrives whole.
#[test]
fn near_mss_hello_alone_is_cut_to_its_own_size() {
    for (strategy, fake_pieces) in [
        // The fake gains a 20-byte TCP option: two pieces, both signed.
        ("fake(fooling=md5sig) split(1)", 2),
        // The fake's name is 25 bytes longer than the real one.
        ("fake(fooling=badseq, payload=sni:a-much-longer-decoy-name.example) split(1)", 2),
        // 1000 real bytes behind a 681-byte decoy would make 1681.
        ("split(1000) seqovl(681)", 0),
        // The default fake name, www.google.com, is 3 bytes longer too.
        ("fake(fooling=badseq) split(1000) seqovl(681)", 2),
    ] {
        let mut p = profile();
        p.tls.strategy = strategy.into();
        let pipeline = pipeline_with(p, None);
        let events = pipeline.events.subscribe(16);
        let original = hello_of(MSS);
        assert_eq!(original.len(), 1500);
        see_unix_synack(&pipeline, &original);
        let packets = sent(run(&pipeline, &original, Instant::now()));
        for p in &packets {
            assert!(p.len() <= original.len(), "{strategy}: a {}-byte packet", p.len());
        }
        assert_eq!(stream_of(&packets, &original), original.payload(), "{strategy}");
        let fakes = packets.iter().filter(|p| !is_real(p, &original)).count();
        assert_eq!(fakes, fake_pieces, "{strategy}");
        if strategy.contains("md5sig") {
            let signed = packets.iter().filter(|p| p.tcp().unwrap().header_len == 40).count();
            assert_eq!(signed, 2, "every piece of the fake keeps its signature");
        }
        let detail = &events_of(&events, EventKind::Desync)[0].detail;
        assert_eq!(*detail, format!("{} packets, {fake_pieces} fake", packets.len()), "{strategy}");
    }
}

/// A small hello's plan may outgrow it: no path is too narrow for that, so
/// it goes out as planned rather than in more pieces.
#[test]
fn small_hello_alone_keeps_its_plan() {
    let mut p = profile();
    p.tls.strategy = "fake(fooling=md5sig) split(1)".into();
    let pipeline = pipeline_with(p, None);
    let original = hello_of(517);
    see_unix_synack(&pipeline, &original);
    let packets = sent(run(&pipeline, &original, Instant::now()));
    assert_eq!(packets.len(), 3, "fake + two segments");
    // A 20-byte TCP option, and www.google.com for discord.com.
    assert_eq!(packets[0].len(), original.len() + 20 + 3, "the signed fake, whole");
    assert_eq!(stream_of(&packets, &original), original.payload());
}

/// The Desync event counts fakes, not segments that differ from the
/// original: a seqovl segment and HTTP-transformed segments are real.
#[test]
fn desync_events_count_only_fakes() {
    let mut p = profile();
    p.tls.strategy = "fake(fooling=badseq) split(1) seqovl(681)".into();
    let pipeline = pipeline_with(p, None);
    let events = pipeline.events.subscribe(16);
    let original = hello("discord.com");
    let packets = sent(run(&pipeline, &original, Instant::now()));
    assert_eq!(packets.len(), 3);
    assert_eq!(packets[1].tcp().unwrap().seq, 1000 - 681, "the overlapped segment");
    assert!(is_real(&packets[1], &original));
    assert_eq!(events_of(&events, EventKind::Desync)[0].detail, "3 packets, 1 fake");
    assert_eq!(pipeline.counters.snapshot().fakes, 1);

    let mut p = Profile::default();
    p.targets.lists = vec!["discord".into()];
    p.http.strategy = "hostcase split(host+1)".into();
    let pipeline = pipeline_with(p, None);
    let events = pipeline.events.subscribe(16);
    let request = segments(b"GET / HTTP/1.1\r\nHost: discord.com\r\n\r\n", &[], 5000, "162.159.135.232:80");
    let packets = sent(run(&pipeline, &request[0], Instant::now()));
    assert_eq!(packets.len(), 2);
    assert_eq!(events_of(&events, EventKind::Desync)[0].detail, "2 packets, 0 fake");
    assert_eq!(pipeline.counters.snapshot().fakes, 0);
}

#[test]
fn untargeted_and_garbage_packets_are_reinjected() {
    let pipeline = pipeline_with(profile(), None);
    assert!(matches!(run(&pipeline, &hello("example.org"), Instant::now()), Action::Reinject));
    assert!(matches!(pipeline.process(&[0x45, 0, 0], outbound(), Instant::now()), Action::Reinject));
    assert!(matches!(pipeline.process(&[], outbound(), Instant::now()), Action::Reinject));
    let stats = pipeline.counters.snapshot();
    assert_eq!((stats.diverted, stats.passed, stats.desynced), (3, 1, 0));
}

#[test]
fn dns_queries_are_redirected_and_replies_restored() {
    let pipeline = pipeline_with(profile(), None);
    let now = Instant::now();
    let query = dns_query("discord.com", 0x1234);
    let redirected = sent(run(&pipeline, &query, now));
    assert_eq!(redirected[0].dst(), addr("77.88.8.8:1253"));
    assert_eq!(redirected[0].src(), query.src());
    assert!(redirected[0].verify_checksums());

    // Not targeted and only-targets is on: untouched.
    assert!(matches!(run(&pipeline, &dns_query("example.org", 7), now), Action::Reinject));

    // The upstream's reply gets the original server as its source again.
    let mut answer = fastdpi_proto::dns::build_query(0x1234, "discord.com", 1);
    answer[2] |= 0x80;
    let reply = UdpPacketBuilder::new(addr("77.88.8.8:1253"), addr("10.0.0.2:53000")).payload(answer).build();
    let restored = sent(pipeline.process(reply.as_bytes(), inbound(), now));
    assert_eq!(restored[0].src(), addr("192.168.1.1:53"));
    assert!(restored[0].verify_checksums());
    // A second copy of the reply no longer matches anything.
    assert!(matches!(pipeline.process(reply.as_bytes(), inbound(), now), Action::Reinject));
    assert_eq!(pipeline.counters.snapshot().dns_redirected, 1);
}

/// The `universal` case on a network that lets UDP out only to port 53 (a
/// hotel or captive-portal Wi-Fi): every redirected query is lost. After
/// three, queries go to the server the system asked, and the status says so,
/// until the upstream answers again.
#[test]
fn an_upstream_that_does_not_answer_is_given_up_on() {
    let mut p = profile();
    p.dns.only_targets = false;
    let pipeline = pipeline_with(p, None);
    let dns = pipeline.dns.load_full().unwrap();
    let now = Instant::now();
    let status = |at: Instant| {
        let mut stats = pipeline.counters.snapshot();
        crate::runtime::dns_stats(&mut stats, Some(&dns), None, at);
        stats
    };
    for id in 1..=3 {
        let redirected = sent(run(&pipeline, &dns_query("portal.example.net", id), now));
        assert_eq!(redirected[0].dst(), addr("77.88.8.8:1253"));
    }
    assert!(status(now).dns_paused.is_empty());
    let later = now + Duration::from_secs(11);
    dns.expire(later);
    // Lookups work again, through the system's resolver.
    let query = dns_query("portal.example.net", 4);
    assert!(matches!(run(&pipeline, &query, later), Action::Reinject));
    let stats = status(later);
    assert_eq!(stats.dns_redirected, 3);
    assert_eq!(stats.dns_paused, [addr("77.88.8.8:1253")]);
    assert_eq!(stats.dns_pauses, 1);
    // The upstream answers a test query: queries are redirected again.
    dns.probed(addr("77.88.8.8:1253"), true, later);
    assert_eq!(sent(run(&pipeline, &query, later))[0].dst(), addr("77.88.8.8:1253"));
    let stats = status(later);
    assert!(stats.dns_paused.is_empty());
    assert_eq!(stats.dns_pauses, 1);
    let json = serde_json::to_value(&stats).unwrap();
    assert_eq!((json["dns_paused"].as_array().map(Vec::len), json["dns_pauses"].as_u64()), (Some(0), Some(1)));
}

/// In doh mode the queries the redirect would take are handed to the DoH
/// threads and dropped, a retransmission too; the answer is injected
/// inbound from the server the client asked, the query going out should
/// that fail. The scope and only-targets keep their meaning.
#[test]
fn doh_mode_answers_queries_over_https() {
    let mut p = profile();
    p.dns.mode = DnsMode::Doh;
    let pipeline = pipeline_with(p, None);
    let doh = pipeline.doh.load_full().unwrap();
    let now = Instant::now();
    let query = dns_query("discord.com", 0x1234);
    assert!(pipeline.urgent(query.as_bytes(), true, now), "taken at once when the workers are behind");
    assert!(matches!(run(&pipeline, &query, now), Action::Drop));
    assert!(matches!(run(&pipeline, &query, now), Action::Drop), "asked again meanwhile");
    let job = doh.next(Duration::ZERO).unwrap();
    assert!(doh.next(Duration::ZERO).is_none(), "taken once");
    assert_eq!(job.packet.as_bytes(), query.as_bytes());
    // Not targeted, and a local name: as in redirect mode.
    assert!(matches!(run(&pipeline, &dns_query("example.org", 7), now), Action::Reinject));
    assert!(matches!(run(&pipeline, &dns_query("nas.lan", 8), now), Action::Reinject));
    assert!(doh.next(Duration::ZERO).is_none());
    let stats = pipeline.counters.snapshot();
    assert_eq!((stats.dns_redirected, stats.dns_skipped, stats.dropped), (0, 0, 0));

    let mut payload = fastdpi_proto::dns::build_query(0x1234, "discord.com", 1);
    payload[2] |= 0x80;
    let answer = UdpPacketBuilder::new(query.dst(), query.src()).payload(payload).build();
    let Action::Emit { out, fallback } =
        pipeline.doh_answered(&job, Some((answer.clone(), "https://1.1.1.1/dns-query")))
    else {
        panic!("not injected")
    };
    let [Out::Built(injected, addr)] = &out[..] else { panic!("{out:?}") };
    assert_eq!(injected.as_bytes(), answer.as_bytes());
    assert!(!addr.outbound(), "injected inbound");
    assert!(matches!(&fallback[..], [Out::Current]), "the query goes out if the answer cannot be injected");
    doh.done(&job);
    assert!(matches!(run(&pipeline, &query, now), Action::Drop), "a new query once answered");
}

/// No DoH server answered, or none is in use: the query is redirected to
/// the upstream, or sent on unchanged while that is paused too.
#[test]
fn doh_mode_falls_back_to_the_redirect_then_the_system() {
    let mut p = profile();
    p.dns.mode = DnsMode::Doh;
    let pipeline = pipeline_with(p, None);
    let doh = pipeline.doh.load_full().unwrap();
    let now = Instant::now();
    let query = dns_query("discord.com", 1);
    run(&pipeline, &query, now);
    let job = doh.next(Duration::ZERO).unwrap();
    let redirected = sent(pipeline.doh_answered(&job, None));
    assert_eq!(redirected[0].dst(), addr("77.88.8.8:1253"));
    assert_eq!(pipeline.counters.snapshot().dns_redirected, 1);

    // No server in use: the redirect at once.
    pipeline.doh.store(Some(Arc::new(Doh::new(Vec::new()))));
    let query = dns_query("discord.com", 2);
    assert_eq!(sent(run(&pipeline, &query, now))[0].dst(), addr("77.88.8.8:1253"));
    let doh = pipeline.doh.load_full().unwrap();
    assert_eq!(doh.submit(&query, outbound(), now), Submit::Fallback);
    // The upstream paused as well: to the server the system asked.
    let dns = pipeline.dns.load_full().unwrap();
    dns.probes_due(now);
    dns.probed(addr("77.88.8.8:1253"), false, now);
    assert!(matches!(run(&pipeline, &dns_query("discord.com", 3), now), Action::Reinject));
    assert!(matches!(pipeline.doh_answered(&job, None), Action::Reinject));
    let mut stats = pipeline.counters.snapshot();
    crate::runtime::dns_stats(&mut stats, Some(&dns), Some(&doh), now);
    let doh = stats.doh.unwrap();
    assert_eq!((doh.server, doh.fallback), (None, 3));
    assert_eq!(stats.dns_redirected, 2);
}

/// With `doh-fallback = "system"` nothing is ever redirected: a query no
/// DoH server takes or answers goes to the server the system asked.
#[test]
fn doh_mode_can_leave_the_fallback_to_the_system() {
    let mut p = profile();
    p.dns.mode = DnsMode::Doh;
    p.dns.doh_fallback = fastdpi_config::DohFallback::System;
    let pipeline = pipeline_with(p, None);
    let doh = pipeline.doh.load_full().unwrap();
    let now = Instant::now();
    run(&pipeline, &dns_query("discord.com", 1), now);
    let job = doh.next(Duration::ZERO).unwrap();
    assert!(matches!(pipeline.doh_answered(&job, None), Action::Reinject));
    pipeline.doh.store(Some(Arc::new(Doh::new(Vec::new()))));
    assert!(matches!(run(&pipeline, &dns_query("discord.com", 2), now), Action::Reinject));
    let dns = pipeline.dns.load_full().unwrap();
    assert!(dns.probes_due(now).is_empty(), "no test query to the upstream");
    assert_eq!(pipeline.counters.snapshot().dns_redirected, 0);
}

#[test]
fn dns_redirector_rules() {
    let dns = DnsRedirector::new(addr("77.88.8.8:1253"), None, Duration::from_secs(10));
    let now = Instant::now();
    let v6_query = UdpPacketBuilder::new(addr("[2001:db8::2]:5000"), addr("[2001:db8::53]:53"))
        .payload(fastdpi_proto::dns::build_query(1, "a.example", 28))
        .build();
    assert!(dns.redirect_query(&v6_query, now).is_none(), "no IPv6 upstream");
    let query = dns_query("a.example", 9);
    assert!(dns.redirect_query(&query, now).is_some());
    assert_eq!(dns.pending(), 1);
    dns.expire(now + Duration::from_secs(11));
    assert_eq!(dns.pending(), 0);
    let tcp = TcpPacketBuilder::new(addr("10.0.0.2:1"), addr("1.1.1.1:53")).payload(vec![0; 20]).build();
    assert!(dns.redirect_query(&tcp, now).is_none());
}

#[test]
fn dns_queries_the_redirect_leaves_alone_are_counted() {
    let mut p = profile();
    p.dns.only_targets = false;
    p.dns.exclude_servers = vec!["10.8.0.0/16".into()];
    p.dns.exclude_suffixes = vec!["corp.example.com".into()];
    let pipeline = pipeline_with(p.clone(), None);
    // Interface 7 is a tunnel adapter; interface 2's gateway is the router
    // at 192.168.1.1.
    let scope = Scope::from_config(&p.dns).with_tunnel_probe(|if_idx| Some(if_idx == 7)).with_gateway_probe(|if_idx| {
        let default_routes = if if_idx == 2 { vec!["192.168.1.1".parse().unwrap()] } else { vec![] };
        Some(crate::dns::scope::Gateways { default_routes, link_local_routers: vec![] })
    });
    let dns = DnsRedirector::new(p.dns.upstream, None, Duration::from_secs(10)).with_scope(scope);
    pipeline.dns.store(Some(Arc::new(dns)));
    let now = Instant::now();
    let on = |if_idx: u32| {
        let mut a = outbound();
        a.set_network(if_idx, 0);
        a
    };
    let to = |server: &str, name: &str| {
        UdpPacketBuilder::new(addr("10.0.0.2:53001"), addr(server))
            .payload(fastdpi_proto::dns::build_query(1, name, 1))
            .build()
    };
    let skipped = [
        (to("192.168.1.1:53", "nas.lan"), on(2)),
        (to("192.168.1.1:53", "20.1.168.192.in-addr.arpa"), on(2)),
        (to("192.168.1.1:53", "dc1.corp.example.com"), on(2)),
        (to("10.8.0.1:53", "discord.com"), on(2)),
        (to("192.168.1.1:53", "discord.com"), on(7)),
        // A company DNS server or a Pi-hole on the LAN.
        (to("192.168.1.53:53", "intranet.company.com"), on(2)),
    ];
    for (query, address) in &skipped {
        assert!(matches!(pipeline.process(query.as_bytes(), *address, now), Action::Reinject));
    }
    // Everything else goes to the upstream, the home router's queries too.
    for server in ["192.168.1.1:53", "195.175.39.39:53"] {
        let redirected = sent(pipeline.process(to(server, "example.org").as_bytes(), on(2), now));
        assert_eq!(redirected[0].dst(), addr("77.88.8.8:1253"));
    }
    let stats = pipeline.counters.snapshot();
    assert_eq!((stats.dns_redirected, stats.dns_skipped), (2, 6));

    // With only-targets a name that is not targeted is not counted.
    let pipeline = pipeline_with(profile(), None);
    assert!(matches!(run(&pipeline, &dns_query("nas.lan", 2), now), Action::Reinject));
    assert!(matches!(run(&pipeline, &dns_query("example.org", 3), now), Action::Reinject));
    let stats = pipeline.counters.snapshot();
    assert_eq!((stats.dns_redirected, stats.dns_skipped), (0, 0));
}

#[test]
fn quic_initials_to_targets_are_dropped() {
    let mut p = profile();
    p.quic.action = QuicAction::Block;
    p.targets.all = true;
    let pipeline = pipeline_with(p, None);
    let initial = fastdpi_proto::quic::build_fake_initial(1250, 1);
    assert!(matches!(run(&pipeline, &quic(&initial), Instant::now()), Action::Drop));
    assert_eq!(pipeline.counters.snapshot().quic, 1);
}

#[test]
fn plugins_can_override_decisions() {
    let plugin = r#"
        return {
          name = "test",
          on_connection = function(ev)
            if ev.host == "example.org" then return { strategy = "disorder(1)" } end
            if ev.host == "discord.com" then return "pass" end
            if ev.host == "bad.example" then return { strategy = "nonsense(" } end
          end,
        }
    "#;
    let pipeline = pipeline_with(profile(), Some(plugin));
    let events = pipeline.events.subscribe(16);
    let now = Instant::now();
    let packets = sent(run(&pipeline, &hello("example.org"), now));
    assert_eq!(packets.len(), 2);
    assert!(packets[0].tcp().unwrap().seq > packets[1].tcp().unwrap().seq, "disorder");
    assert!(matches!(run(&pipeline, &hello("discord.com"), now), Action::Reinject));
    assert!(matches!(run(&pipeline, &hello("bad.example"), now), Action::Reinject));
    let kinds: Vec<EventKind> = events.try_iter().map(|e| e.kind).collect();
    assert!(kinds.contains(&EventKind::PluginError), "{kinds:?}");
}

/// A connection a plugin decided on (dropped, sent unchanged or desynced
/// its own way) tested none of the policy's levels: its timeouts and
/// retransmissions neither count nor escalate nor list its host. A plugin
/// that passes what the policy only observes changes nothing, and the
/// policy still learns from it.
#[test]
fn a_plugin_override_teaches_auto_mode_nothing() {
    let plugin = r#"
        return {
          name = "override",
          on_connection = function(ev)
            if ev.host == "dropped.test" or ev.host == "seen.example" then return "drop" end
            if ev.host == "passed.test" then return "pass" end
            if ev.host == "own.test" then return { strategy = "disorder(1)" } end
            if ev.host == "observed.example" then return "pass" end
          end,
        }
    "#;
    let mut p = profile();
    p.targets.domains = vec!["dropped.test".into(), "passed.test".into(), "own.test".into()];
    p.tls.fallback = vec!["split(2)".into()];
    let pipeline = pipeline_with(p, Some(plugin));
    let events = pipeline.events.subscribe(64);
    let now = Instant::now();
    let hosts = ["dropped.test", "passed.test", "own.test", "seen.example"];
    for (i, host) in hosts.iter().enumerate() {
        for attempt in 0..2u16 {
            let port = 50100 + 10 * i as u16 + attempt;
            // Sent three times: the client retransmits what got no answer.
            for _ in 0..3 {
                let _ = run(&pipeline, &hello_from(host, port), now);
            }
        }
    }
    assert_eq!(pipeline.policy.stats().tracked_flows, 0);
    let out = pipeline.policy.tick(now + Duration::from_secs(10));
    assert!(out.is_empty(), "{out:?}");
    let stats = pipeline.policy.stats();
    assert_eq!((stats.failures, stats.escalations, stats.auto_listed), (0, 0, 0));
    assert!(pipeline.policy.learned().is_empty());
    assert!(events_of(&events, EventKind::Escalated).is_empty());

    // The policy passes an untargeted host too: nothing changed, it counts.
    let _ = run(&pipeline, &hello_from("observed.example", 50200), now);
    let out = pipeline.policy.tick(now + Duration::from_secs(10));
    assert_eq!(out.len(), 1, "{out:?}");
    assert_eq!(pipeline.policy.stats().failures, 1);
}

/// A plugin cannot turn one hello into a flood: a strategy over the
/// packet caps is an invalid answer, reported, and the policy decides.
#[test]
fn a_plugin_strategy_over_the_packet_caps_is_rejected() {
    let plugin = r#"
        return {
          name = "flood",
          on_connection = function() return { strategy = string.rep("fake(repeat=20) ", 256) } end,
        }
    "#;
    let pipeline = pipeline_with(profile(), Some(plugin));
    let events = pipeline.events.subscribe(16);
    let packets = sent(run(&pipeline, &hello("discord.com"), Instant::now()));
    // The profile's `fake(fooling=badseq) split(1)`.
    assert_eq!(packets.len(), 3);
    let errors = events_of(&events, EventKind::PluginError);
    assert!(errors.iter().any(|e| e.detail.contains("fake packets")), "{errors:?}");
}

/// [`hello`] from another source port: a connection of its own.
fn hello_from(host: &str, port: u16) -> Packet {
    let hello = hello(host);
    TcpPacketBuilder::new(addr(&format!("10.0.0.2:{port}")), addr("162.159.135.232:443"))
        .seq(1000)
        .ttl(128)
        .payload(hello.payload())
        .build()
}

fn outcome(host: &str, success: bool) -> fastdpi_policy::Outcome {
    let kind = if success {
        fastdpi_policy::OutcomeKind::Success
    } else {
        fastdpi_policy::OutcomeKind::Failure { reason: "connection reset by peer".into() }
    };
    fastdpi_policy::Outcome { host: host.into(), app: None, strategy: Some("split(1)".into()), level: Some(0), kind }
}

fn plugins_of(pipeline: &Pipeline) -> Arc<Plugins> {
    pipeline.plugins.load_full().expect("plugins loaded")
}

/// on_result runs on the plugin thread, in the Lua state on_connection
/// runs in: what one learns, the other sees. Reporting never waits.
#[test]
fn plugin_results_reach_the_plugins_off_the_packet_path() {
    let plugin = r#"
        local failed = {}
        return {
          name = "memory",
          on_result = function(ev) if not ev.success then failed[ev.host] = ev.reason end end,
          on_connection = function(ev) if failed[ev.host] then return "pass" end end,
        }
    "#;
    let pipeline = pipeline_with(profile(), Some(plugin));
    let plugins = plugins_of(&pipeline);
    assert!(matches!(run(&pipeline, &hello_from("discord.com", 50001), Instant::now()), Action::Emit { .. }));
    {
        // As if a long call held the plugins.
        let _busy = plugins.hold();
        let started = Instant::now();
        pipeline.report(vec![outcome("discord.com", false)]);
        assert!(started.elapsed() < Duration::from_millis(100), "reporting waited for the plugins");
    }
    plugins.flush();
    assert!(
        matches!(run(&pipeline, &hello_from("discord.com", 50002), Instant::now()), Action::Reinject),
        "on_connection saw what on_result was told"
    );
    let stats = pipeline.counters.snapshot();
    assert_eq!((stats.plugin_busy, stats.plugin_results_dropped), (0, 0));
}

/// A worker waits only briefly for plugins busy with another call, then
/// goes on with the policy's decision.
#[test]
fn busy_plugins_do_not_hold_up_packets() {
    let plugin = r#"return { name = "passer", on_connection = function() return "pass" end }"#;
    let pipeline = pipeline_with(profile(), Some(plugin));
    let plugins = plugins_of(&pipeline);
    let busy = plugins.hold();
    let started = Instant::now();
    let action = run(&pipeline, &hello_from("discord.com", 50001), Instant::now());
    let waited = started.elapsed();
    drop(busy);
    assert!(matches!(action, Action::Emit { .. }), "the policy's decision, without the plugin");
    // The lock stays held until `busy` is dropped: finishing at all shows
    // the worker gave up after BUSY_WAIT (2 ms). The bound only has to stay
    // clear of scheduling delays on a loaded machine, which reached 330 ms.
    assert!(waited < Duration::from_secs(2), "waited {waited:?}");
    assert_eq!(pipeline.counters.snapshot().plugin_busy, 1);
    // Free again: the plugin decides.
    assert!(matches!(run(&pipeline, &hello_from("discord.com", 50002), Instant::now()), Action::Reinject));
    assert_eq!(pipeline.counters.snapshot().plugin_busy, 1);
}

/// The result queue is bounded: when the plugins fall behind, outcomes are
/// dropped and counted rather than piling up.
#[test]
fn outcomes_are_dropped_when_plugins_fall_behind() {
    let plugin = r#"return { name = "listener", on_result = function() end }"#;
    let pipeline = pipeline_with(profile(), Some(plugin));
    let plugins = plugins_of(&pipeline);
    let busy = plugins.hold();
    pipeline.report((0..RESULT_QUEUE + 2).map(|_| outcome("discord.com", true)).collect());
    // The plugin thread holds at most one outcome, waiting for the lock.
    let dropped = pipeline.counters.snapshot().plugin_results_dropped;
    assert!((1..=2).contains(&dropped), "{dropped} dropped");
    drop(busy);
    plugins.flush();
}

/// Packets that no plugin hook applies to never wait for the plugins.
#[test]
fn packets_skip_plugins_without_a_hook_for_them() {
    let plugin = r#"return { name = "listener", on_result = function() end }"#;
    let pipeline = pipeline_with(profile(), Some(plugin));
    let plugins = plugins_of(&pipeline);
    let busy = plugins.hold();
    assert!(matches!(run(&pipeline, &hello_from("discord.com", 50001), Instant::now()), Action::Emit { .. }));
    drop(busy);
    assert_eq!(pipeline.counters.snapshot().plugin_busy, 0, "the lock was never asked for");

    // A plugin disabled after failing is no longer asked either.
    let plugin = r#"return { name = "broken", on_connection = function() error("boom") end }"#;
    let pipeline = pipeline_with(profile(), Some(plugin));
    let plugins = plugins_of(&pipeline);
    for port in 50001..50006 {
        assert!(plugins.wants_connections());
        run(&pipeline, &hello_from("discord.com", port), Instant::now());
    }
    assert!(!plugins.wants_connections(), "disabled after five failures");
    assert!(!plugins.wants_results());
}

// ----------------------------------------------------------------------
// TCP first flights split across segments.
// ----------------------------------------------------------------------

/// Profile targeting YouTube with `strategy` for TLS.
fn youtube(strategy: &str) -> Profile {
    let mut p = Profile::default();
    p.targets.lists = vec!["youtube".into()];
    p.tls.strategy = strategy.into();
    p
}

/// The real Edge hello cut where a 1460-byte MSS cuts it: the server_name
/// (byte 1467) is only in the second segment. Every strategy must find it,
/// desync the host and deliver the exact byte stream in pieces no larger
/// than the client's own segments.
#[test]
fn edge_hello_split_across_two_segments_is_reassembled_and_desynced() {
    let strategies = [
        "fake(fooling=badseq) split(1)",
        "fake(ttl=3) disorder(2, midsni)",
        "fakedsplit(midsni, fooling=badseq)",
        "fakeddisorder(sni+1, fooling=badsum)",
        "fake(fooling=md5sig, repeat=2) split(sni)",
        "fake(fooling=badsum|badseq) disorder(1)",
        "ipfrag(midsni)",
        "ipfrag(8)",
    ];
    for strategy in strategies {
        let pipeline = pipeline_with(youtube(strategy), None);
        let events = pipeline.events.subscribe(16);
        let now = Instant::now();
        let segs = segments(TLS_EDGE_YOUTUBE, &[MSS], 1000, SERVER);
        assert!(fastdpi_proto::tls::parse_client_hello(segs[0].payload()).unwrap().sni.is_none());
        if strategy.contains("md5sig") {
            see_unix_synack(&pipeline, &segs[0]);
        }

        assert!(matches!(run(&pipeline, &segs[0], now), Action::Hold), "{strategy}: first segment held");
        assert_eq!(pipeline.flights.held(), 1);
        let action = run(&pipeline, &segs[1], now);
        assert_eq!(pipeline.flights.held(), 0);
        let packets = sends(action, &segs[1]);

        let reference = combined(TLS_EDGE_YOUTUBE, 1000, SERVER);
        assert_eq!(stream_of(&packets, &reference), TLS_EDGE_YOUTUBE, "{strategy}: byte stream");
        let max_len = segs[0].len();
        for p in &packets {
            assert!(p.len() <= max_len, "{strategy}: {} bytes > {max_len}", p.len());
        }
        for (offset, data) in real_pieces(&packets, &reference) {
            let end = offset + data.len();
            assert!(!(offset < MSS && end > MSS), "{strategy}: real data {offset}..{end} crosses the segment edge");
        }
        assert!(packets.iter().any(|p| !is_real(p, &reference)) || strategy.starts_with("ipfrag"), "{strategy}");

        let desync = events_of(&events, EventKind::Desync);
        assert_eq!(desync.len(), 1, "{strategy}");
        assert_eq!(desync[0].host.as_deref(), Some("www.youtube.com"), "{strategy}");
        let stats = pipeline.counters.snapshot();
        assert_eq!((stats.reassembled, stats.desynced, stats.tls), (1, 1, 1), "{strategy}");
    }
}

#[test]
fn split_hello_of_an_untargeted_host_goes_out_unchanged_in_order() {
    let pipeline = pipeline_with(youtube("fake split(1)"), None);
    let now = Instant::now();
    let segs = segments(TLS_CHROME_DISCORD, &[600, 1200, 1800], 5000, SERVER);
    for seg in &segs[..3] {
        assert!(matches!(run(&pipeline, seg, now), Action::Hold));
    }
    let out = sends(run(&pipeline, &segs[3], now), &segs[3]);
    assert_eq!(out, segs, "the originals, unchanged and in order");
    assert_eq!(pipeline.counters.snapshot().passed, 1);
}

#[test]
fn repeats_of_held_bytes_are_not_sent_twice() {
    let pipeline = pipeline_with(youtube("fake(fooling=badseq) split(1)"), None);
    let now = Instant::now();
    let segs = segments(TLS_EDGE_YOUTUBE, &[700, MSS], 1000, SERVER);
    assert!(matches!(run(&pipeline, &segs[0], now), Action::Hold));
    assert!(matches!(run(&pipeline, &segs[0], now), Action::Hold), "retransmission while held");
    assert!(matches!(run(&pipeline, &segs[1], now), Action::Hold));
    assert!(matches!(run(&pipeline, &segs[0], now), Action::Hold));
    assert!(matches!(run(&pipeline, &segs[1], now), Action::Hold));
    let packets = sends(run(&pipeline, &segs[2], now), &segs[2]);
    let reference = combined(TLS_EDGE_YOUTUBE, 1000, SERVER);
    // `stream_of` fails on any byte sent twice.
    assert_eq!(stream_of(&packets, &reference), TLS_EDGE_YOUTUBE);
    for (offset, data) in real_pieces(&packets, &reference) {
        let end = offset + data.len();
        assert!(![700, MSS].iter().any(|&b| offset < b && end > b), "{offset}..{end}");
    }
}

#[test]
fn a_gap_releases_the_held_segments_unchanged() {
    let pipeline = pipeline_with(youtube("fake split(1)"), None);
    let now = Instant::now();
    let segs = segments(TLS_EDGE_YOUTUBE, &[700, MSS], 1000, SERVER);
    assert!(matches!(run(&pipeline, &segs[0], now), Action::Hold));
    // The middle segment never came through the engine.
    let out = sends(run(&pipeline, &segs[2], now), &segs[2]);
    assert_eq!(out, vec![segs[0].clone(), segs[2].clone()]);
    assert_eq!(pipeline.flights.held(), 0);
    // It is not held again when it shows up late.
    assert!(matches!(run(&pipeline, &segs[1], now), Action::Reinject));
}

#[test]
fn a_segment_straddling_the_flight_start_does_not_overtake_it() {
    // A retransmission that joins bytes from before the flight (the tail
    // of an earlier record or request) to the start of the held one: sent
    // at once, it would give the server held bytes ahead of the flight
    // (found by the engine_flights fuzz target). Everything goes out as it
    // came instead.
    let pipeline = pipeline_with(youtube("fake split(1)"), None);
    let now = Instant::now();
    let segs = segments(TLS_EDGE_YOUTUBE, &[700, MSS], 1000, SERVER);
    assert!(matches!(run(&pipeline, &segs[0], now), Action::Hold));
    let straddling = TcpPacketBuilder::new(addr(CLIENT), addr(SERVER))
        .seq(1000 - 5)
        .ack(77)
        .ttl(128)
        .flags(TcpFlags(TcpFlags::ACK))
        .payload([&[0x17; 5][..], &TLS_EDGE_YOUTUBE[..100]].concat())
        .build();
    let out = sends(run(&pipeline, &straddling, now), &straddling);
    assert_eq!(out, vec![segs[0].clone(), straddling], "the held segment first, then the straddling one");
    assert_eq!(pipeline.flights.held(), 0);
    // Bytes wholly before the flight still pass at once (on a connection
    // of its own: the first segment, sent again, is not held again).
    let pipeline = pipeline_with(youtube("fake split(1)"), None);
    assert!(matches!(run(&pipeline, &segs[0], now), Action::Hold));
    let before = TcpPacketBuilder::new(addr(CLIENT), addr(SERVER))
        .seq(1000 - 5)
        .ack(77)
        .ttl(128)
        .flags(TcpFlags(TcpFlags::ACK))
        .payload(vec![0x17; 5])
        .build();
    assert!(matches!(run(&pipeline, &before, now), Action::Reinject));
    assert_eq!(pipeline.flights.held(), 1);
}

#[test]
fn held_segments_are_reinjected_in_order_on_timeout() {
    let pipeline = pipeline_with(youtube("fake split(1)"), None);
    let now = Instant::now();
    let segs = segments(TLS_EDGE_YOUTUBE, &[600, 1200], 1000, SERVER);
    assert_eq!(pipeline.next_deadline(), None);
    assert!(matches!(run(&pipeline, &segs[0], now), Action::Hold));
    assert!(matches!(run(&pipeline, &segs[1], now + Duration::from_millis(10)), Action::Hold));
    assert_eq!(pipeline.next_deadline(), Some(now + HOLD_TIMEOUT), "the first segment sets the deadline");

    let mut released = Vec::new();
    assert_eq!(pipeline.expire(now + HOLD_TIMEOUT / 2, &mut |held| released.push(held)), 0);
    assert_eq!(pipeline.expire(now + HOLD_TIMEOUT, &mut |held| released.push(held)), 1);
    assert_eq!(released.len(), 1);
    assert_eq!(held_packets(released.remove(0)), segs[..2], "unchanged, in order");
    assert_eq!(pipeline.next_deadline(), None);
    assert_eq!(pipeline.counters.snapshot().hold_timeouts, 1);
    assert_eq!(pipeline.counters.snapshot().desynced, 0, "no decision on a partial hello");

    // The rest of the flight, late: past the cutoff it just passes.
    assert!(matches!(run(&pipeline, &segs[2], now + HOLD_TIMEOUT), Action::Reinject));
}

#[test]
fn flush_releases_everything_held() {
    let mut p = youtube("fake split(1)");
    p.targets.domains = vec!["google.com".into()];
    let pipeline = pipeline_with(p, None);
    let now = Instant::now();
    let segs = segments(TLS_EDGE_YOUTUBE, &[MSS], 1000, SERVER);
    let initial = quic(QUIC_CHROME_GOOGLE_1);
    assert!(matches!(run(&pipeline, &segs[0], now), Action::Hold));
    assert!(matches!(run(&pipeline, &initial, now), Action::Hold));
    let mut released = Vec::new();
    assert_eq!(pipeline.flush(&mut |held| released.extend(held_packets(held))), 2);
    released.sort_by_key(Packet::len);
    let mut expected = vec![segs[0].clone(), initial];
    expected.sort_by_key(Packet::len);
    assert_eq!(released, expected);
    assert_eq!(pipeline.next_deadline(), None);
}

/// The usual RTO retransmission repeats only the first segment. The flight
/// is completed from memory: the policy sees the retransmission (from the
/// second one on, a failure in auto mode) and the whole hello is desynced
/// again.
#[test]
fn retransmitted_first_segment_is_completed_from_memory() {
    let pipeline = pipeline_with(youtube("fake(fooling=badseq) disorder(1, midsni)"), None);
    let events = pipeline.events.subscribe(16);
    let now = Instant::now();
    let segs = segments(TLS_EDGE_YOUTUBE, &[MSS], 1000, SERVER);
    assert!(matches!(run(&pipeline, &segs[0], now), Action::Hold));
    let _ = run(&pipeline, &segs[1], now);
    assert_eq!(pipeline.policy.stats().failures, 0);

    let later = now + Duration::from_secs(1);
    let packets = sends(run(&pipeline, &segs[0], later), &segs[0]);
    let reference = combined(TLS_EDGE_YOUTUBE, 1000, SERVER);
    assert_eq!(stream_of(&packets, &reference), TLS_EDGE_YOUTUBE);
    assert!(packets.iter().all(|p| p.len() <= segs[0].len()));
    let desync = events_of(&events, EventKind::Desync);
    assert_eq!(desync.len(), 2);
    assert_eq!(desync[1].host.as_deref(), Some("www.youtube.com"));
    assert_eq!(pipeline.policy.stats().failures, 0, "one retransmission may be packet loss");
    assert_eq!(pipeline.counters.snapshot().reassembled, 1);
    let _ = run(&pipeline, &segs[0], later + Duration::from_secs(1));
    assert_eq!(pipeline.policy.stats().failures, 1, "the second counts as a retransmission");

    // A retransmission of the second segment passes as it is.
    assert!(matches!(run(&pipeline, &segs[1], later), Action::Reinject));
}

/// Pushes the remembered bytes of every flight finished before `now` out of
/// memory (the oldest go first): large flights finish on a thousand other
/// connections, far more than the memory budget of any shard holds.
fn crowd_out_remembered_flights(pipeline: &Pipeline, now: Instant) {
    let hello = hello_of(16_000);
    for port in 0..1000u16 {
        let client = addr(&format!("10.0.0.3:{}", 20_000 + port));
        for range in [0..8000, 8000..hello.payload().len()] {
            let packet = TcpPacketBuilder::new(client, addr(SERVER))
                .seq(1 + range.start as u32)
                .ack(77)
                .ttl(128)
                .payload(&hello.payload()[range])
                .build();
            let info = packet.info();
            let segment = crate::reasm::Segment {
                seq: info.tcp().unwrap().seq,
                payload: packet.payload(),
                bytes: packet.as_bytes(),
                addr: outbound(),
            };
            let kind = crate::reasm::kind_of(packet.payload());
            let step = pipeline.flights.step(fastdpi_packet::FlowKey::from_info(info, true), segment, kind, now);
            assert!(matches!(step, crate::reasm::Step::Held | crate::reasm::Step::Complete(_)), "{step:?}");
        }
    }
}

/// A retransmitted first segment that nothing completes any more (the bytes
/// of its flight were pushed out of memory, or the flight went out unchanged
/// on its timeout) is desynced on its own at once. Held, it would wait for
/// a rest that went out long before and leave unchanged on the timeout,
/// its server name in clear, just when auto mode counts on retransmissions
/// to escalate.
#[test]
fn a_retransmitted_first_segment_nothing_completes_is_desynced_alone() {
    for released in [false, true] {
        let pipeline = pipeline_with(profile(), None);
        let events = pipeline.events.subscribe(16);
        let now = Instant::now();
        // Chrome's hello has its server name in the first segment.
        let segs = segments(TLS_CHROME_DISCORD, &[MSS], 1000, SERVER);
        assert!(matches!(run(&pipeline, &segs[0], now), Action::Hold));
        if released {
            let mut out = Vec::new();
            assert_eq!(pipeline.expire(now + HOLD_TIMEOUT, &mut |held| out.extend(held_packets(held))), 1);
            assert_eq!(out, segs[..1], "released unchanged");
            assert!(matches!(run(&pipeline, &segs[1], now + HOLD_TIMEOUT), Action::Reinject));
        } else {
            assert!(matches!(run(&pipeline, &segs[1], now), Action::Emit { .. }));
            crowd_out_remembered_flights(&pipeline, now + Duration::from_millis(10));
        }

        let later = now + Duration::from_secs(1);
        let action = run(&pipeline, &segs[0], later);
        assert!(!matches!(action, Action::Hold), "released {released}: held");
        assert_eq!(pipeline.flights.held(), 0);
        let packets = sends(action, &segs[0]);
        assert_eq!(stream_of(&packets, &segs[0]), segs[0].payload(), "released {released}");
        assert!(packets.iter().any(|p| !is_real(p, &segs[0])), "released {released}: a fake goes first");
        assert!(packets.iter().all(|p| p.len() <= segs[0].len()), "released {released}");
        let desync = events_of(&events, EventKind::Desync);
        assert_eq!(desync.last().and_then(|e| e.host.as_deref()), Some("discord.com"), "released {released}");
        assert_eq!(pipeline.counters.snapshot().desynced, if released { 1 } else { 2 });
        // The rest of the flight, sent again, passes as it is.
        assert!(matches!(run(&pipeline, &segs[1], later), Action::Reinject), "released {released}");
    }
}

/// The same for a request whose first segment went out edited: sent again
/// with nothing to complete it, it goes out at once, as it went out before,
/// whatever the strategy is now.
#[test]
fn a_retransmitted_first_segment_nothing_completes_goes_out_as_before() {
    let edited = b"GET / HTTP/1.1\r\nhost: blocked.test\r\nAccept: */*\r\n\r\n";
    let pipeline = pipeline_with(blocked_http("hostcase split(host+1)"), None);
    let now = Instant::now();
    // The first segment ends in the Host line: an edited byte, not the name.
    let segs = segments(EDITED, &[22], 3000, HTTP_SERVER);
    assert!(matches!(run(&pipeline, &segs[0], now), Action::Hold));
    carries(&sends(run(&pipeline, &segs[1], now), &segs[1]), edited, 3000, "first");
    crowd_out_remembered_flights(&pipeline, now + Duration::from_millis(10));
    pipeline.policy.set_override(Some("hostmixcase split(2)".parse().unwrap()), OverrideMode::Forced);

    let action = run(&pipeline, &segs[0], now + Duration::from_secs(1));
    assert!(!matches!(action, Action::Hold), "held");
    let out = sends(action, &segs[0]);
    carries(&out, edited, 3000, "again");
    assert_eq!(out.iter().map(|p| p.payload().len()).sum::<usize>(), 22);
}

#[test]
fn cutoff_limits_which_flights_of_a_connection_are_desynced() {
    // The first flight is data packets 1 and 2; its retransmission is 3.
    for (cutoff, again) in [("cutoff(d3)", false), ("cutoff(d4)", true), ("cutoff(s2000)", true)] {
        let pipeline = pipeline_with(youtube(&format!("fake(fooling=badseq) disorder(1, midsni) {cutoff}")), None);
        let now = Instant::now();
        let segs = segments(TLS_EDGE_YOUTUBE, &[MSS], 1000, SERVER);
        assert!(matches!(run(&pipeline, &segs[0], now), Action::Hold));
        assert!(matches!(run(&pipeline, &segs[1], now), Action::Emit { .. }), "{cutoff}: the first flight");
        let later = now + Duration::from_secs(1);
        let packets = sends(run(&pipeline, &segs[0], later), &segs[0]);
        if again {
            assert!(packets.len() > 1, "{cutoff}: the retransmission is desynced again");
        } else {
            assert_eq!(packets, [segs[0].clone()], "{cutoff}: past the cutoff, unchanged");
        }
        assert_eq!(pipeline.counters.snapshot().desynced, 1 + u64::from(again), "{cutoff}");
    }
}

#[test]
fn cutoff_counts_requests_on_a_kept_alive_connection() {
    let mut p = profile();
    p.targets.domains = vec!["blocked.test".into()];
    let request = b"GET /a HTTP/1.1
Host: blocked.test

"
    .to_vec();
    let len = request.len() as u32;
    for (strategy, desynced) in [
        ("split(host+1) cutoff(d2)", [true, false, false]),
        ("split(host+1) cutoff(s60)", [true, true, false]),
        ("split(host+1)", [true, true, true]),
    ] {
        let mut profile = p.clone();
        profile.http.strategy = strategy.into();
        let pipeline = pipeline_with(profile, None);
        let now = Instant::now();
        for (i, expected) in desynced.into_iter().enumerate() {
            // Three 39-byte requests in a row: at bytes 1, 40 and 79.
            let seq = 7000 + i as u32 * len;
            let packet = &segments(&request, &[], seq, "203.0.113.9:80")[0];
            let action = run(&pipeline, packet, now);
            assert_eq!(matches!(action, Action::Emit { .. }), expected, "{strategy}: request {}", i + 1);
        }
    }
}

#[test]
fn finished_flows_are_cut_off() {
    let pipeline = pipeline_with(youtube("fake split(1)"), None);
    let now = Instant::now();
    let segs = segments(TLS_EDGE_YOUTUBE, &[MSS], 1000, SERVER);
    let _ = run(&pipeline, &segs[0], now);
    let _ = run(&pipeline, &segs[1], now);
    let tls = pipeline.counters.snapshot().tls;

    // Later data that happens to look like a ClientHello (a TLS 1.2
    // Finished record does, one time in 256) is not parsed or held.
    let lookalike = segments(&TLS_CHROME_DISCORD[..900], &[], 1000 + 1829 + 50, SERVER);
    assert!(matches!(run(&pipeline, &lookalike[0], now), Action::Reinject));
    assert_eq!(pipeline.counters.snapshot().tls, tls);
    assert_eq!(pipeline.flights.held(), 0);

    // Far away in sequence space it is a new connection on the same ports.
    let reused = segments(TLS_EDGE_YOUTUBE, &[MSS], 0x8000_0000, SERVER);
    assert!(matches!(run(&pipeline, &reused[0], now), Action::Hold));
}

#[test]
fn a_reused_port_starts_counting_afresh() {
    // cutoff(d3): only flights starting at data packet 1 or 2.
    let pipeline = pipeline_with(youtube("fake(fooling=badseq) split(1) cutoff(d3)"), None);
    let now = Instant::now();
    let segs = segments(TLS_EDGE_YOUTUBE, &[MSS], 1000, SERVER);
    let _ = run(&pipeline, &segs[0], now);
    assert!(matches!(run(&pipeline, &segs[1], now), Action::Emit { .. }));
    for i in 0..5u32 {
        let later = segments(&[0x17, 3, 3, 0, 1, 0], &[], 1000 + 1829 + 6 * i, SERVER);
        assert!(matches!(run(&pipeline, &later[0], now), Action::Reinject));
    }
    // A new connection on the same ports: its hello is data packet 1 again.
    let reused = segments(TLS_EDGE_YOUTUBE, &[MSS], 0x8000_0000, SERVER);
    assert!(matches!(run(&pipeline, &reused[0], now), Action::Hold));
    let _ = run(&pipeline, &reused[1], now);
    assert_eq!(pipeline.counters.snapshot().desynced, 2, "both connections' hellos");
}

#[test]
fn a_second_hello_right_after_the_first_is_a_new_flight() {
    let pipeline = pipeline_with(youtube("fake split(1)"), None);
    let now = Instant::now();
    let segs = segments(TLS_EDGE_YOUTUBE, &[MSS], 1000, SERVER);
    let _ = run(&pipeline, &segs[0], now);
    let _ = run(&pipeline, &segs[1], now);
    // Answering a HelloRetryRequest: ChangeCipherSpec, then the new hello.
    let ccs = segments(&[0x14, 0x03, 0x03, 0x00, 0x01, 0x01], &[], 1000 + 1829, SERVER);
    assert!(matches!(run(&pipeline, &ccs[0], now), Action::Reinject));
    let retry = segments(TLS_EDGE_YOUTUBE, &[MSS], 1000 + 1829 + 6, SERVER);
    assert!(matches!(run(&pipeline, &retry[0], now), Action::Hold));
    assert!(matches!(run(&pipeline, &retry[1], now), Action::Emit { .. }));
    assert_eq!(pipeline.counters.snapshot().reassembled, 2);
}

/// A connection gets one second hello, and only one with a hello's header:
/// a single byte 0x16 after the first hello, sent again after each timeout,
/// used to be held every time, so that a connection kept a slot of the
/// table for as long as it liked.
#[test]
fn a_connection_gets_one_second_hello() {
    let pipeline = pipeline_with(youtube("fake split(1)"), None);
    let mut now = Instant::now();
    let segs = segments(TLS_EDGE_YOUTUBE, &[MSS], 1000, SERVER);
    let _ = run(&pipeline, &segs[0], now);
    let _ = run(&pipeline, &segs[1], now);
    for seq in 1000 + 1829..1000 + 1829 + 4 {
        let byte = segments(&[0x16], &[], seq, SERVER);
        assert!(matches!(run(&pipeline, &byte[0], now), Action::Reinject), "seq {seq}: no hello's header");
        assert_eq!(pipeline.flights.held(), 0);
        now += HOLD_TIMEOUT;
        pipeline.expire(now, &mut |_| {});
    }
    // A hello's header right after the first hello is held as a second
    // hello, once: the same again after the timeout is not.
    let pipeline = pipeline_with(youtube("fake split(1)"), None);
    let _ = run(&pipeline, &segs[0], now);
    let _ = run(&pipeline, &segs[1], now);
    let header = &TLS_EDGE_YOUTUBE[..6];
    assert!(matches!(run(&pipeline, &segments(header, &[], 1000 + 1829, SERVER)[0], now), Action::Hold));
    now += HOLD_TIMEOUT;
    assert_eq!(pipeline.expire(now, &mut |_| {}), 1);
    for seq in (1000 + 1829 + 6..).step_by(6).take(4) {
        assert!(matches!(run(&pipeline, &segments(header, &[], seq, SERVER)[0], now), Action::Reinject));
        assert_eq!(pipeline.flights.held(), 0);
    }

    // A whole second hello is desynced; a third one right after it is not.
    let pipeline = pipeline_with(youtube("fake split(1)"), None);
    for (i, desynced) in [(0u32, 1), (1, 2), (2, 2)] {
        let segs = segments(TLS_EDGE_YOUTUBE, &[MSS], 1000 + 1829 * i, SERVER);
        let first = run(&pipeline, &segs[0], now);
        let _ = run(&pipeline, &segs[1], now);
        assert_eq!(matches!(first, Action::Hold), i < 2, "hello {i}");
        assert_eq!(pipeline.counters.snapshot().desynced, desynced, "hello {i}");
    }
}

/// The ChangeCipherSpec record a TLS 1.3 client in middlebox compatibility
/// mode sends before its second hello.
const CCS: [u8; 6] = [0x14, 0x03, 0x03, 0x00, 0x01, 0x01];

/// Offset of the server name in a hello.
fn sni_offset(hello: &[u8]) -> usize {
    fastdpi_proto::tls::parse_client_hello(hello).unwrap().sni.unwrap().offset
}

/// The records in front of a hello go out first, unchanged: `CCS` at the
/// flight's first sequence number, in a segment of its own with valid
/// checksums, the original TTL and without PSH.
fn assert_records_first(packets: &[Packet], seq: u32) {
    let records = &packets[0];
    assert_eq!(records.payload(), CCS, "the ChangeCipherSpec goes out first, unchanged");
    assert_eq!(records.tcp().unwrap().seq, seq);
    assert!(records.verify_checksums());
    assert_eq!(records.info().ttl, 128);
    assert!(!records.tcp().unwrap().flags.psh());
    assert!(packets[1..].iter().all(|p| p.payload() != CCS), "sent once");
}

/// A ClientHello behind a ChangeCipherSpec record in the same segment (an
/// answer to a HelloRetryRequest sent in one piece) is desynced like one at
/// the start of a segment: every position counts from the hello's first
/// byte, fakes stand in for the hello at its sequence number, and the
/// record goes out first, unchanged.
#[test]
fn a_hello_behind_a_change_cipher_spec_in_one_segment_is_desynced() {
    let hello = hello("discord.com");
    let hello = hello.payload();
    let sni = sni_offset(hello);
    let payload = [CCS.as_slice(), hello].concat();
    // Real pieces, as offsets into the hello ("discord.com": the second-
    // level domain is the first 7 bytes of the name).
    for (strategy, cuts) in [
        ("fake(fooling=badseq) split(sni)", vec![0, sni]),
        ("disorder(1, midsld)", vec![0, 1, sni + 3]),
        ("fakedsplit(endsni, fooling=badsum)", vec![0, sni + 11]),
        ("fake(fooling=badseq, tlsrec=sni) split(-1)", vec![0, hello.len() - 1]),
        ("ipfrag(midsni)", vec![0]),
    ] {
        let mut p = profile();
        p.tls.strategy = strategy.into();
        let pipeline = pipeline_with(p, None);
        let events = pipeline.events.subscribe(16);
        let original = &segments(&payload, &[], 1000, "162.159.135.232:443")[0];
        let packets = sent(run(&pipeline, original, Instant::now()));
        assert_records_first(&packets, 1000);

        let reference = combined(hello, 1006, "162.159.135.232:443");
        assert_eq!(stream_of(&packets[1..], &reference), hello, "{strategy}: byte stream");
        let mut offsets: Vec<usize> = real_pieces(&packets[1..], &reference).into_iter().map(|(o, _)| o).collect();
        offsets.sort_unstable();
        assert_eq!(offsets, cuts, "{strategy}: cut where the hello's positions are");
        if let Some(fragment) = packets.iter().find(|p| p.info().is_fragment && p.tcp().is_some()) {
            // midsni, rounded down to 8 bytes of the IP payload.
            let at = fragment.info().payload_offset - fragment.info().transport_offset + fragment.payload().len();
            assert_eq!(at, (20 + sni + 11 / 2) & !7, "{strategy}: fragmented at the hello's midsni");
        }
        let fakes: Vec<&Packet> = packets[1..].iter().filter(|p| !is_real(p, &reference)).collect();
        if strategy.starts_with("fake(") {
            let fake = fakes[0];
            assert_eq!(fake.tcp().unwrap().seq, 1006u32.wrapping_sub(10_000), "{strategy}: badseq from the hello");
            let parsed = fastdpi_proto::tls::parse_client_hello(fake.payload()).unwrap();
            assert_eq!(parsed.sni.unwrap().host, "www.google.com", "{strategy}: a fake hello, not a fake record");
            if strategy.contains("tlsrec") {
                // Split into two records at the fake's own server name.
                let fake_sni = sni_offset(&fastdpi_proto::tls::build_client_hello(&FakeClientHelloOptions {
                    sni: "www.google.com".into(),
                    seed: 1,
                    pad_to: None,
                }));
                assert_eq!(u16::from_be_bytes([fake.payload()[3], fake.payload()[4]]) as usize, fake_sni - 5);
            }
        }

        let desync = events_of(&events, EventKind::Desync);
        assert_eq!(desync.len(), 1, "{strategy}");
        assert_eq!(desync[0].host.as_deref(), Some("discord.com"), "{strategy}");
        let stats = pipeline.counters.snapshot();
        assert_eq!((stats.desynced, stats.tls, stats.fakes), (1, 1, fakes.len() as u64), "{strategy}");
    }
}

/// The same, with the hello cut over two segments behind its
/// ChangeCipherSpec: the flight is held and reassembled, and the plan is
/// cut back at the client's segment edge, which lies 6 bytes earlier in the
/// hello than in the payload.
#[test]
fn a_hello_behind_a_change_cipher_spec_split_over_two_segments_is_reassembled() {
    let sni = sni_offset(TLS_EDGE_YOUTUBE);
    let payload = [CCS.as_slice(), TLS_EDGE_YOUTUBE].concat();
    let edge = MSS - CCS.len();
    for (strategy, cuts) in [
        ("fake(fooling=badseq) split(sni)", vec![0, edge, sni]),
        ("fakeddisorder(midsld, fooling=badsum)", vec![0, edge, sni + 4 + 3]),
        ("ipfrag(midsni)", vec![0, edge]),
    ] {
        let pipeline = pipeline_with(youtube(strategy), None);
        let events = pipeline.events.subscribe(16);
        let now = Instant::now();
        let segs = segments(&payload, &[MSS], 1000, SERVER);
        assert!(sni > edge, "the server name is in the second segment");

        assert!(matches!(run(&pipeline, &segs[0], now), Action::Hold), "{strategy}: first segment held");
        let action = run(&pipeline, &segs[1], now);
        assert_eq!(pipeline.flights.held(), 0);
        let packets = sends(action, &segs[1]);
        assert_records_first(&packets, 1000);

        let reference = combined(TLS_EDGE_YOUTUBE, 1006, SERVER);
        assert_eq!(stream_of(&packets[1..], &reference), TLS_EDGE_YOUTUBE, "{strategy}: byte stream");
        let pieces = real_pieces(&packets[1..], &reference);
        for (offset, data) in &pieces {
            let end = offset + data.len();
            assert!(!(*offset < edge && end > edge), "{strategy}: real data {offset}..{end} crosses the segment edge");
        }
        let mut offsets: Vec<usize> = pieces.into_iter().map(|(o, _)| o).collect();
        offsets.sort_unstable();
        assert_eq!(offsets, cuts, "{strategy}: cut where the hello's positions are");
        assert!(packets.iter().all(|p| p.len() <= segs[0].len()), "{strategy}: nothing outgrows the client's own");

        let desync = events_of(&events, EventKind::Desync);
        assert_eq!(desync.len(), 1, "{strategy}");
        assert_eq!(desync[0].host.as_deref(), Some("www.youtube.com"), "{strategy}");
        let stats = pipeline.counters.snapshot();
        assert_eq!((stats.reassembled, stats.desynced, stats.tls), (1, 1, 1), "{strategy}");
    }
}

/// The answer to a HelloRetryRequest in one piece: the ChangeCipherSpec
/// and the second hello in the same segments, right after the first hello.
#[test]
fn a_second_hello_behind_its_change_cipher_spec_is_a_new_flight() {
    let pipeline = pipeline_with(youtube("fake(fooling=badseq) split(sni)"), None);
    let now = Instant::now();
    let segs = segments(TLS_EDGE_YOUTUBE, &[MSS], 1000, SERVER);
    let _ = run(&pipeline, &segs[0], now);
    let _ = run(&pipeline, &segs[1], now);
    let payload = [CCS.as_slice(), TLS_EDGE_YOUTUBE].concat();
    let retry = segments(&payload, &[MSS], 1000 + 1829, SERVER);
    assert!(matches!(run(&pipeline, &retry[0], now), Action::Hold));
    let packets = sends(run(&pipeline, &retry[1], now), &retry[1]);
    assert_records_first(&packets, 1000 + 1829);
    let reference = combined(TLS_EDGE_YOUTUBE, 1000 + 1829 + 6, SERVER);
    assert_eq!(stream_of(&packets[1..], &reference), TLS_EDGE_YOUTUBE);
    let stats = pipeline.counters.snapshot();
    assert_eq!((stats.reassembled, stats.desynced), (2, 2));
}

/// `seqovl` puts its decoy in front of the first hello only: there it lies
/// before the server's receive window. In front of a second hello it would
/// cover the ChangeCipherSpec (or the end of the first hello), which the
/// server may not have yet: were that segment lost, the server would keep
/// the decoy as stream data, drop the real record as a duplicate and abort
/// the handshake.
#[test]
fn seqovl_puts_no_decoy_in_front_of_a_second_hello() {
    let hello_len = TLS_EDGE_YOUTUBE.len() as u32;
    // Where each packet starts relative to `seq`, the flight's first byte.
    let starts = |packets: &[Packet], seq: u32| -> Vec<i32> {
        packets.iter().filter_map(|p| p.tcp()).map(|t| t.seq.wrapping_sub(seq) as i32).collect()
    };
    for together in [true, false] {
        let pipeline = pipeline_with(youtube("split(1) seqovl(681)"), None);
        let now = Instant::now();
        let segs = segments(TLS_EDGE_YOUTUBE, &[MSS], 1000, SERVER);
        assert!(matches!(run(&pipeline, &segs[0], now), Action::Hold));
        let first = sends(run(&pipeline, &segs[1], now), &segs[1]);
        assert_eq!(starts(&first, 1000)[0], -681, "the first hello gets its decoy");

        let ccs_at = 1000 + hello_len;
        let hello_at = ccs_at + CCS.len() as u32;
        let packets = if together {
            // The ChangeCipherSpec and the second hello in the same segments.
            let payload = [CCS.as_slice(), TLS_EDGE_YOUTUBE].concat();
            let retry = segments(&payload, &[MSS], ccs_at, SERVER);
            assert!(matches!(run(&pipeline, &retry[0], now), Action::Hold));
            let packets = sends(run(&pipeline, &retry[1], now), &retry[1]);
            assert_records_first(&packets, ccs_at);
            packets[1..].to_vec()
        } else {
            // The ChangeCipherSpec in a segment of its own, then the hello.
            let ccs = segments(&CCS, &[], ccs_at, SERVER);
            assert!(matches!(run(&pipeline, &ccs[0], now), Action::Reinject));
            let retry = segments(TLS_EDGE_YOUTUBE, &[MSS], hello_at, SERVER);
            assert!(matches!(run(&pipeline, &retry[0], now), Action::Hold));
            sends(run(&pipeline, &retry[1], now), &retry[1])
        };
        let starts = starts(&packets, hello_at);
        assert!(
            starts.iter().all(|&s| s >= 0),
            "together {together}: a decoy in front of the second hello: {starts:?}"
        );
        let reference = combined(TLS_EDGE_YOUTUBE, hello_at, SERVER);
        assert_eq!(stream_of(&packets, &reference), TLS_EDGE_YOUTUBE, "together {together}");
        assert!(packets.len() > 2, "together {together}: still split");
        assert_eq!(pipeline.counters.snapshot().desynced, 2, "together {together}");
    }
}

/// A TLS 1.2 client resuming a session answers the server's Finished with
/// its own ChangeCipherSpec and Finished, right after its hello. The
/// Finished is a handshake record whose encrypted first byte is 1 about one
/// time in 256 (ChaCha20, CBC): it looks like a second hello, but is no
/// hello's header, and goes out at once instead of being held.
#[test]
fn an_encrypted_finished_after_a_change_cipher_spec_is_no_second_hello() {
    let mut finished = vec![0x16, 0x03, 0x03, 0x00, 0x20, 0x01];
    finished.extend((1..32u8).map(|b| b.wrapping_mul(37)));
    for together in [true, false] {
        let pipeline = pipeline_with(youtube("fake(fooling=badseq) split(sni)"), None);
        let now = Instant::now();
        let segs = segments(TLS_EDGE_YOUTUBE, &[MSS], 1000, SERVER);
        let _ = run(&pipeline, &segs[0], now);
        let _ = run(&pipeline, &segs[1], now);
        let answer = [CCS.as_slice(), &finished].concat();
        let cuts: &[usize] = if together { &[] } else { &[CCS.len()] };
        for packet in segments(&answer, cuts, 1000 + 1829, SERVER) {
            assert!(matches!(run(&pipeline, &packet, now), Action::Reinject), "together: {together}");
        }
        assert_eq!(pipeline.flights.held(), 0, "together: {together}");
        assert_eq!(pipeline.counters.snapshot().tls, 1, "together: {together}");
    }
}

/// A hello whose first segment is too short to show it is a hello (at most
/// the 5-byte record header, or a ChangeCipherSpec and less than 6 bytes of
/// the hello) is held and desynced like any other: tiny first segments do
/// not get a hello past the desync.
#[test]
fn a_hello_starting_with_a_tiny_segment_is_held_and_desynced() {
    for records in [&[][..], &CCS[..]] {
        let payload = [records, TLS_EDGE_YOUTUBE].concat();
        for first in 1..=5 {
            let what = format!("{} bytes of the hello behind {} bytes of records", first, records.len());
            let pipeline = pipeline_with(youtube("fake(fooling=badseq) split(sni)"), None);
            let events = pipeline.events.subscribe(16);
            let now = Instant::now();
            let cut = records.len() + first;
            let segs = segments(&payload, &[cut, MSS], 1000, SERVER);
            assert!(matches!(run(&pipeline, &segs[0], now), Action::Hold), "{what}: the first segment is held");
            assert!(matches!(run(&pipeline, &segs[1], now), Action::Hold), "{what}");
            let packets = sends(run(&pipeline, &segs[2], now), &segs[2]);
            assert_eq!(pipeline.flights.held(), 0, "{what}");
            let hello = if records.is_empty() {
                &packets[..]
            } else {
                assert_records_first(&packets, 1000);
                &packets[1..]
            };
            let reference = combined(TLS_EDGE_YOUTUBE, 1000 + records.len() as u32, SERVER);
            assert_eq!(stream_of(hello, &reference), TLS_EDGE_YOUTUBE, "{what}: byte stream");
            for (offset, data) in real_pieces(hello, &reference) {
                let end = offset + data.len();
                for edge in [first, MSS - records.len()] {
                    assert!(!(offset < edge && end > edge), "{what}: real data {offset}..{end} crosses {edge}");
                }
            }
            let desync = events_of(&events, EventKind::Desync);
            assert_eq!(desync.len(), 1, "{what}");
            assert_eq!(desync[0].host.as_deref(), Some("www.youtube.com"), "{what}");
        }
    }
}

/// A tiny segment that only looks like the start of a hello is released
/// unchanged as soon as the next one shows it is not.
#[test]
fn a_tiny_segment_that_is_no_hello_is_released_unchanged() {
    let pipeline = pipeline_with(youtube("fake split(1)"), None);
    let now = Instant::now();
    let payload = [0x16, 0x03, 0x01, 0x00, 0x10, 0x02, 0x00, 0x00, 0x0c];
    let segs = segments(&payload, &[2], 1000, SERVER);
    assert!(matches!(run(&pipeline, &segs[0], now), Action::Hold));
    assert_eq!(sends(run(&pipeline, &segs[1], now), &segs[1]), segs, "unchanged and in order");
    assert_eq!(pipeline.flights.held(), 0);
    // Not a handshake record at all: nothing is held.
    for payload in [&[0x17, 0x03][..], &[0x16, 0x02], &[0x14, 0x03, 0x03]] {
        let packet = &segments(payload, &[], 5000, SERVER)[0];
        assert!(matches!(run(&pipeline, packet, now), Action::Reinject), "{payload:02x?}");
    }
    assert_eq!(pipeline.flights.held(), 0);
}

/// A segment with a ChangeCipherSpec and no hello behind it starts nothing.
#[test]
fn change_cipher_spec_records_alone_start_nothing() {
    let pipeline = pipeline_with(youtube("fake split(1)"), None);
    let now = Instant::now();
    for payload in [CCS.to_vec(), CCS.repeat(2), [CCS.as_slice(), &[0x17, 0x03, 0x03, 0x00, 0x10, 0x01]].concat()] {
        let packet = &segments(&payload, &[], 1000, SERVER)[0];
        assert!(matches!(run(&pipeline, packet, now), Action::Reinject));
    }
    assert_eq!(pipeline.flights.held(), 0);
    assert_eq!(pipeline.counters.snapshot().tls, 0);
}

/// Once the reassembly hands a complete flight over, its held segments are
/// held nowhere else: a panic while deciding on it sends them all,
/// unchanged and in order, rather than only the last one.
#[test]
fn a_panic_after_reassembly_sends_the_held_segments_unchanged() {
    let pipeline = pipeline_with(youtube("fake(fooling=badseq) split(1)"), None);
    let now = Instant::now();
    let segs = segments(TLS_EDGE_YOUTUBE, &[700, MSS], 1000, SERVER);
    assert!(matches!(run(&pipeline, &segs[0], now), Action::Hold));
    assert!(matches!(run(&pipeline, &segs[1], now), Action::Hold));
    pipeline.fail_judge.store(true, Ordering::Relaxed);
    let action = run(&pipeline, &segs[2], now);
    let Action::Emit { out, .. } = &action else { panic!("expected the originals, got {action:?}") };
    assert!(out.iter().all(|o| matches!(o, Out::Original(_))), "{out:?}");
    assert_eq!(sends(action, &segs[2]), segs, "every held segment, unchanged and in order");
    assert_eq!(pipeline.counters.snapshot().panics, 1);
    assert_eq!(pipeline.flights.held(), 0);
    assert_eq!(pipeline.flush(&mut |_| panic!("nothing is left held")), 0);
}

#[test]
fn nothing_is_held_that_cannot_complete() {
    let mut p = youtube("fake split(1)");
    p.targets.lists.push("discord".into());
    let pipeline = pipeline_with(p, None);
    let now = Instant::now();

    // TCP Fast Open: the rest of the hello cannot follow the SYN.
    let syn = TcpPacketBuilder::new(addr(CLIENT), addr(SERVER))
        .flags(TcpFlags(TcpFlags::SYN))
        .payload(&TLS_EDGE_YOUTUBE[..MSS])
        .build();
    assert!(matches!(run(&pipeline, &syn, now), Action::Reinject), "passed");
    assert_eq!(pipeline.flights.held(), 0);

    // A chunk of an upload that happens to start like a request.
    let body = b"GET ready, set, go!\r\nthe rest of the file...".repeat(3);
    let chunk = segments(&body, &[], 777, "162.159.135.232:80");
    assert!(matches!(run(&pipeline, &chunk[0], now), Action::Reinject));
    assert_eq!(pipeline.flights.held(), 0);
    // While a real request with a long head is held until its Host line.
    let head = b"POST /upload HTTP/1.1\r\nContent-Type: text/plain\r\n";
    let request = segments(head, &[], 777, "162.159.135.232:80");
    assert!(matches!(run(&pipeline, &request[0], now + Duration::from_secs(300)), Action::Hold));
}

/// An HTTP request head of `len` bytes that has neither a Host line nor
/// its end yet: incomplete, so it would be held.
fn endless_head(len: usize) -> Vec<u8> {
    let mut head = b"GET / HTTP/1.1\r\nX-Filler: ".to_vec();
    head.resize(len, b'a');
    head
}

fn http_segment(client_port: u16, seq: u32, payload: &[u8]) -> Packet {
    TcpPacketBuilder::new(addr(&format!("10.0.0.2:{client_port}")), addr("162.159.135.232:80"))
        .seq(seq)
        .ack(77)
        .flags(TcpFlags(TcpFlags::ACK))
        .payload(payload)
        .build()
}

#[test]
fn a_first_segment_too_large_to_hold_goes_out_unchanged() {
    // A 64 KB send before segmentation offload, starting a request head
    // longer than any flight held: holding it could only end in a release.
    let pipeline = pipeline_with(Profile::default(), None);
    let now = Instant::now();
    let big = http_segment(40000, 5000, &endless_head(crate::reasm::MAX_HELD_PER_FLIGHT + 1));
    assert!(matches!(run(&pipeline, &big, now), Action::Reinject));
    assert_eq!((pipeline.flights.held(), pipeline.flights.held_bytes()), (0, 0));
    // The flow is past its first flight: what follows is passed at once.
    let next = http_segment(40000, 5000 + big.payload().len() as u32, b"more");
    assert!(matches!(run(&pipeline, &next, now), Action::Reinject));
}

#[test]
fn a_flight_is_released_once_its_held_packets_reach_the_cap() {
    // Retransmissions that repeat what is held and add one byte each keep
    // the stream short, but every copy is held in full.
    let pipeline = pipeline_with(Profile::default(), None);
    let now = Instant::now();
    let head = endless_head(4000);
    let mut sent_count = 0;
    let released = loop {
        let segment = http_segment(40001, 9000, &head[..1000 + sent_count]);
        sent_count += 1;
        match run(&pipeline, &segment, now) {
            Action::Hold => assert!(pipeline.flights.held_bytes() <= crate::reasm::MAX_HELD_PER_FLIGHT),
            action => break sends(action, &segment),
        }
    };
    assert!(sent_count < 32, "the byte cap, not the segment cap, ended it ({sent_count} segments)");
    assert_eq!(released.len(), sent_count, "every original, unchanged and in order");
    assert!(released.windows(2).all(|w| w[0].payload().len() < w[1].payload().len()));
    assert_eq!((pipeline.flights.held(), pipeline.flights.held_bytes()), (0, 0));
}

#[test]
fn held_bytes_are_capped_in_total() {
    let pipeline = pipeline_with(Profile::default(), None);
    let now = Instant::now();
    let head = endless_head(crate::reasm::MAX_FLIGHT);
    let (mut held, mut alone) = (0, 0);
    for port in 0..2000u16 {
        match run(&pipeline, &http_segment(20000 + port, 1, &head), now) {
            Action::Hold => held += 1,
            _ => alone += 1,
        }
        assert!(pipeline.flights.held_bytes() <= 16 * crate::reasm::SHARD_HELD_BUDGET);
    }
    assert!(held > 500 && alone > 0, "held {held}, decided alone {alone}");
    let mut released = 0;
    pipeline.flush(&mut |originals| released += originals.len());
    assert_eq!(released, held);
    assert_eq!(pipeline.flights.held_bytes(), 0);
}

#[test]
fn http_request_head_split_before_the_host_is_reassembled() {
    let mut p = Profile::default();
    p.targets.lists = vec!["discord".into()];
    p.http.strategy = "hostcase split(host+1)".into();
    let pipeline = pipeline_with(p, None);
    let events = pipeline.events.subscribe(16);
    let now = Instant::now();
    let request = b"GET /some/long/path HTTP/1.1\r\nUser-Agent: test\r\nHost: discord.com\r\nAccept: */*\r\n\r\n";
    let segs = segments(request, &[40], 9000, "162.159.135.232:80");
    assert!(matches!(run(&pipeline, &segs[0], now), Action::Hold));
    let mut packets = sends(run(&pipeline, &segs[1], now), &segs[1]);
    assert_eq!(packets.len(), 3, "split at host+1 and at the segment edge");
    packets.sort_by_key(|p| p.tcp().unwrap().seq);
    let stream: Vec<u8> = packets.iter().flat_map(|p| p.payload().to_vec()).collect();
    let expected = String::from_utf8_lossy(request).replace("Host:", "host:");
    assert_eq!(String::from_utf8(stream).unwrap(), expected, "hostcase applied, nothing else changed");
    let edges: Vec<(u32, usize)> = packets.iter().map(|p| (p.tcp().unwrap().seq - 9000, p.payload().len())).collect();
    assert_eq!(edges, vec![(0, 40), (40, 15), (55, request.len() - 55)]);
    assert_eq!(events_of(&events, EventKind::Desync)[0].host.as_deref(), Some("discord.com"));

    // The next request on the keep-alive connection is a new first flight.
    let next_seq = 9000 + request.len() as u32;
    let next = segments(b"GET / HTTP/1.1\r\nHost: discord.com\r\n\r\n", &[], next_seq, "162.159.135.232:80");
    assert!(matches!(run(&pipeline, &next[0], now), Action::Emit { .. }));
    assert_eq!(pipeline.counters.snapshot().http, 2);
}

/// A profile that desyncs HTTP requests for `blocked.test` with
/// `strategy`.
fn blocked_http(strategy: &str) -> Profile {
    let mut p = Profile::default();
    p.targets.domains = vec!["blocked.test".into()];
    p.http.strategy = strategy.into();
    p
}

const HTTP_SERVER: &str = "203.0.113.9:80";

/// A request a body may contain: it must reach the server byte for byte.
const LOOKALIKE: &[u8] = b"GET /inner HTTP/1.1\r\nHost: blocked.test\r\n\r\n";

/// The bytes `action` sends for `packet`, put together in sequence order
/// (fakes left out by their TTL: these strategies have none).
fn http_bytes(action: Action, packet: &Packet) -> Vec<u8> {
    let mut packets = sends(action, packet);
    packets.sort_by_key(|p| p.tcp().unwrap().seq);
    packets.iter().flat_map(|p| p.payload().to_vec()).collect()
}

/// The body of an upload that starts like a request is not taken for one:
/// a request starts only where the one before ends (its head and
/// Content-Length), and there the next one on the connection still is.
#[test]
fn a_request_body_that_looks_like_a_request_is_not_changed() {
    let pipeline = pipeline_with(blocked_http("hostcase split(host+1)"), None);
    let now = Instant::now();
    let body = [LOOKALIKE, b"and more data".as_slice()].concat();
    let head = format!("POST /upload HTTP/1.1\r\nHost: blocked.test\r\nContent-Length: {}\r\n\r\n", body.len());
    let mut seq = 7000;
    let first = &segments(head.as_bytes(), &[], seq, HTTP_SERVER)[0];
    let sent = http_bytes(run(&pipeline, first, now), first);
    assert!(sent.starts_with(b"POST /upload HTTP/1.1\r\nhost: blocked.test"), "the request itself is desynced");
    seq += head.len() as u32;
    // The body, alone in its segments and cut anywhere.
    for (from, to) in [(0, LOOKALIKE.len()), (LOOKALIKE.len(), body.len())] {
        let packet = &segments(&body[from..to], &[], seq + from as u32, HTTP_SERVER)[0];
        assert!(matches!(run(&pipeline, packet, now), Action::Reinject), "body bytes {from}..{to}");
        // Sent again, it is still only data.
        assert!(matches!(run(&pipeline, packet, now), Action::Reinject), "body bytes {from}..{to} again");
    }
    assert_eq!(pipeline.counters.snapshot().http, 1);
    // Right after the body: the next request on the kept-alive connection.
    seq += body.len() as u32;
    let next = &segments(LOOKALIKE, &[], seq, HTTP_SERVER)[0];
    let sent = http_bytes(run(&pipeline, next, now), next);
    assert_eq!(sent, String::from_utf8_lossy(LOOKALIKE).replace("Host:", "host:").as_bytes());
    assert_eq!(pipeline.counters.snapshot().http, 2);
}

/// Sequence numbers wrap after 4 GiB, and a kept-alive connection can
/// carry more. Past that, a new request is still a new flight (desynced
/// with its edits, not taken for a retransmission of bytes that went out
/// before), and data that comes back to the sequence numbers of an edited
/// request 4 GiB later is not rewritten with that edit.
#[test]
fn a_kept_alive_connection_is_followed_past_4_gib() {
    let pipeline = pipeline_with(blocked_http("hostcase split(host+1)"), None);
    let now = Instant::now();
    let body_len: u64 = (1 << 32) + 1000;
    let head = format!("POST /upload HTTP/1.1\r\nHost: blocked.test\r\nContent-Length: {body_len}\r\n\r\n");
    let start = 7000u32;
    let first = &segments(head.as_bytes(), &[], start, HTTP_SERVER)[0];
    let sent = http_bytes(run(&pipeline, first, now), first);
    assert!(sent.starts_with(b"POST /upload HTTP/1.1\r\nhost: blocked.test"), "the request itself is desynced");

    // The body, handed to the table as the pipeline hands it data that
    // starts no flight; but the segment that comes back to the edited
    // bytes' sequence numbers goes through the whole pipeline.
    let key = fastdpi_packet::FlowKey::from_info(first.info(), true);
    let chunk = vec![b'x'; 60_000];
    let back_at = (1u64 << 32) - head.len() as u64;
    let mut at = 0u64;
    while at < body_len {
        let len = chunk.len().min((body_len - at) as usize);
        let seq = start.wrapping_add(head.len() as u32).wrapping_add(at as u32);
        if (at..at + len as u64).contains(&back_at) {
            assert_eq!(seq.wrapping_add((back_at - at) as u32), start, "it carries the request's sequence numbers");
            let packet = &segments(&chunk[..len], &[], seq, HTTP_SERVER)[0];
            assert!(matches!(run(&pipeline, packet, now), Action::Reinject), "4 GiB later: data, sent as it is");
        } else {
            let segment = crate::reasm::Segment { seq, payload: &chunk[..len], bytes: &chunk[..len], addr: outbound() };
            let step = pipeline.flights.step(key, segment, None, now);
            assert!(matches!(step, crate::reasm::Step::Pass), "body byte {at}: {step:?}");
        }
        at += len as u64;
    }

    // Right after the body: the next request, a new flight.
    let seq = start.wrapping_add(head.len() as u32).wrapping_add(body_len as u32);
    let next = &segments(LOOKALIKE, &[], seq, HTTP_SERVER)[0];
    let edited = String::from_utf8_lossy(LOOKALIKE).replace("Host:", "host:");
    assert_eq!(http_bytes(run(&pipeline, next, now), next), edited.as_bytes(), "the next request is desynced");
    // Sent again, it goes out as it did.
    assert_eq!(http_bytes(run(&pipeline, next, now), next), edited.as_bytes(), "a retransmission");
    let stats = pipeline.counters.snapshot();
    assert_eq!((stats.http, stats.desynced), (3, 3));
}

/// Requests on a kept-alive connection, each where the one before ends:
/// with a body or without, sent in one segment or several, and pipelined
/// (the next sent before the server answered).
#[test]
fn requests_on_a_kept_alive_connection_are_desynced_where_each_starts() {
    let pipeline = pipeline_with(blocked_http("hostcase split(host+1)"), None);
    let now = Instant::now();
    let post = b"POST /a HTTP/1.1\r\nHost: blocked.test\r\nContent-Length: 5\r\n\r\nhello";
    let get = b"GET /b HTTP/1.1\r\nHost: blocked.test\r\nAccept: */*\r\n\r\n";
    // A blank line a client may send after a body (RFC 9112 §2.2).
    let blank = b"\r\n";
    let mut seq = 9000;
    let requests = [(&post[..], &[20, 60][..]), (get, &[]), (post, &[]), (blank, &[]), (get, &[])];
    for (i, (request, cuts)) in requests.into_iter().enumerate() {
        let mut desynced = false;
        for packet in &segments(request, cuts, seq, HTTP_SERVER) {
            desynced |= matches!(run(&pipeline, packet, now), Action::Emit { .. });
        }
        assert_eq!(desynced, request != blank, "request {i}");
        seq += request.len() as u32;
    }
    assert_eq!(pipeline.counters.snapshot().http, 4);
}

/// A chunked body, or any framing that cannot be followed, ends the
/// requests looked at on the connection: whatever comes after is only data.
#[test]
fn after_a_chunked_body_nothing_on_the_connection_is_changed() {
    for head in [
        "POST /a HTTP/1.1\r\nHost: blocked.test\r\nTransfer-Encoding: chunked\r\n\r\n",
        "POST /a HTTP/1.1\r\nHost: blocked.test\r\nContent-Length: 5\r\nContent-Length: 6\r\n\r\n",
        "POST /a HTTP/1.1\r\nHost: blocked.test\r\nContent-Length: five\r\n\r\n",
        "GET /a HTTP/1.1\r\nHost: blocked.test\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n",
    ] {
        let pipeline = pipeline_with(blocked_http("hostcase split(host+1)"), None);
        let now = Instant::now();
        let first = &segments(head.as_bytes(), &[], 5000, HTTP_SERVER)[0];
        assert!(matches!(run(&pipeline, first, now), Action::Emit { .. }), "{head}");
        let mut seq = 5000 + head.len() as u32;
        let chunk = [b"2b\r\n".as_slice(), LOOKALIKE, b"\r\n0\r\n\r\n"].concat();
        for data in [LOOKALIKE, &chunk, LOOKALIKE] {
            let packet = &segments(data, &[], seq, HTTP_SERVER)[0];
            assert!(matches!(run(&pipeline, packet, now), Action::Reinject), "{head}");
            seq += data.len() as u32;
        }
        assert_eq!(pipeline.counters.snapshot().http, 1, "{head}");
    }
}

/// The payloads of `out`, as `(offset from seq, bytes)`.
fn payloads_of(out: &[Packet], seq: u32) -> Vec<(usize, Vec<u8>)> {
    out.iter().map(|p| (p.tcp().unwrap().seq.wrapping_sub(seq) as usize, p.payload().to_vec())).collect()
}

/// Asserts that every packet of `out` carries the bytes of `stream` (which
/// starts at `seq`) at its place.
fn carries(out: &[Packet], stream: &[u8], seq: u32, what: &str) {
    assert!(!out.is_empty(), "{what}: nothing sent");
    for (offset, data) in payloads_of(out, seq) {
        let text = String::from_utf8_lossy(&data);
        assert_eq!(&stream[offset..offset + data.len()], data, "{what}: {text:?} at {offset}");
    }
}

/// The packets of `fallback`, the unchanged originals or `current`.
fn fallback_of(action: &Action, current: &Packet) -> Vec<Packet> {
    let Action::Emit { fallback, .. } = action else { panic!("expected Emit, got {action:?}") };
    fallback
        .iter()
        .map(|o| match o {
            Out::Current => current.clone(),
            Out::Original(held) => Packet::from_slice(&held.bytes).unwrap(),
            Out::Built(p, _) => p.clone(),
        })
        .collect()
}

const EDITED: &[u8] = b"GET / HTTP/1.1\r\nHost: blocked.test\r\nAccept: */*\r\n\r\n";

/// Host edits change bytes of a flight; once they went out, every copy of
/// those bytes the server may get carries them the same way: a
/// retransmission of any segment of the flight (even after the strategy
/// changed, say on an escalation), and the fallback sent when a planned
/// packet cannot be injected.
#[test]
fn edited_bytes_go_out_the_same_way_every_time() {
    let edited = b"GET / HTTP/1.1\r\nHost:blocked.test \r\nAccept: */*\r\n\r\n";
    // The Host value straddles the two segments.
    let cut = 26;
    let pipeline = pipeline_with(blocked_http("hostspace split(host+1)"), None);
    let now = Instant::now();
    let segs = segments(EDITED, &[cut], 3000, HTTP_SERVER);
    assert!(matches!(run(&pipeline, &segs[0], now), Action::Hold));
    let action = run(&pipeline, &segs[1], now);
    carries(&fallback_of(&action, &segs[1]), edited, 3000, "fallback");
    carries(&sends(action, &segs[1]), edited, 3000, "first");

    // The client sends either segment again (its edited copy was lost),
    // after the strategy changed to one that edits differently.
    pipeline.policy.set_override(Some("hostmixcase split(2)".parse().unwrap()), OverrideMode::Forced);
    let later = now + Duration::from_secs(1);
    for (i, segment) in segs.iter().enumerate() {
        let action = run(&pipeline, segment, later);
        // A rewritten segment has no fallback: if it cannot be sent, the
        // client sends it again.
        if let Action::Emit { fallback, .. } = &action
            && !fallback.is_empty()
        {
            carries(&fallback_of(&action, segment), edited, 3000, &format!("segment {i} again, fallback"));
        }
        carries(&sends(action, segment), edited, 3000, &format!("segment {i} again"));
    }
    // And both, in one segment.
    let whole = &segments(EDITED, &[], 3000, HTTP_SERVER)[0];
    carries(&sends(run(&pipeline, whole, later), whole), edited, 3000, "both again");
}

/// The same for a flight that came whole: its retransmission, its
/// fallback, and a retransmission cut differently.
#[test]
fn edited_bytes_of_a_whole_flight_go_out_the_same_way_every_time() {
    let edited = b"GET / HTTP/1.1\r\nhost: blocked.test\r\nAccept: */*\r\n\r\n";
    let pipeline = pipeline_with(blocked_http("hostcase split(host+1)"), None);
    let now = Instant::now();
    let whole = &segments(EDITED, &[], 3000, HTTP_SERVER)[0];
    let action = run(&pipeline, whole, now);
    carries(&fallback_of(&action, whole), edited, 3000, "fallback");
    carries(&sends(action, whole), edited, 3000, "first");
    pipeline.policy.set_override(Some("split(2)".parse().unwrap()), OverrideMode::Forced);
    for cuts in [&[][..], &[20], &[18]] {
        let mut out = Vec::new();
        for packet in segments(EDITED, cuts, 3000, HTTP_SERVER) {
            out.extend(sends(run(&pipeline, &packet, now), &packet));
        }
        carries(&out, edited, 3000, &format!("again, cut at {cuts:?}"));
        let mut seen = vec![false; EDITED.len()];
        for (offset, data) in payloads_of(&out, 3000) {
            seen[offset..offset + data.len()].iter_mut().for_each(|s| *s = true);
        }
        assert!(seen.iter().all(|&s| s), "again, cut at {cuts:?}: every byte");
    }
}

/// Bytes that went out unchanged stay unchanged: a retransmission is not
/// edited by a strategy the first copy did not get.
#[test]
fn bytes_that_went_out_unchanged_are_not_edited_on_a_retransmission() {
    let pipeline = pipeline_with(blocked_http("split(host+1)"), None);
    let now = Instant::now();
    let segs = segments(EDITED, &[26], 3000, HTTP_SERVER);
    assert!(matches!(run(&pipeline, &segs[0], now), Action::Hold));
    carries(&sends(run(&pipeline, &segs[1], now), &segs[1]), EDITED, 3000, "first");
    pipeline.policy.set_override(Some("hostcase hostspace split(2)".parse().unwrap()), OverrideMode::Forced);
    for segment in &segs {
        carries(&sends(run(&pipeline, segment, now), segment), EDITED, 3000, "again");
    }
}

/// The edits of each request on a kept-alive connection are remembered:
/// the first request's segments sent again after the second one carry the
/// first request's edits.
#[test]
fn edits_of_earlier_requests_on_a_connection_are_remembered() {
    let edited = b"GET / HTTP/1.1\r\nhost: blocked.test\r\nAccept: */*\r\n\r\n";
    let stream = [EDITED, EDITED].concat();
    let expected = [edited.as_slice(), edited].concat();
    let pipeline = pipeline_with(blocked_http("hostcase split(host+1)"), None);
    let now = Instant::now();
    let segs = segments(&stream, &[20, EDITED.len()], 3000, HTTP_SERVER);
    assert!(matches!(run(&pipeline, &segs[0], now), Action::Hold));
    for (i, segment) in segs.iter().chain(&segs).enumerate().skip(1) {
        carries(&sends(run(&pipeline, segment, now), segment), &expected, 3000, &format!("segment {i}"));
    }
}

/// Two requests sent in one segment: only the first is a flight, the
/// second goes out with it unchanged. Sent again in pieces, the first
/// request is a flight once more (its first piece, which nothing completes,
/// decided on at once), and the second is no new flight to edit where that
/// one ends: its bytes went out already.
#[test]
fn a_request_that_went_out_with_the_one_before_is_not_edited_later() {
    let edited = b"GET / HTTP/1.1\r\nhost: blocked.test\r\nAccept: */*\r\n\r\n";
    let stream = [EDITED, EDITED].concat();
    let expected = [edited.as_slice(), EDITED].concat();
    let pipeline = pipeline_with(blocked_http("hostcase split(host+1)"), None);
    let now = Instant::now();
    let both = &segments(&stream, &[], 3000, HTTP_SERVER)[0];
    carries(&sends(run(&pipeline, both, now), both), &expected, 3000, "both");
    let again = segments(&stream, &[20, EDITED.len()], 3000, HTTP_SERVER);
    for segment in &again {
        carries(&sends(run(&pipeline, segment, now), segment), &expected, 3000, "again");
    }
}

/// What went out edited is remembered as long as the connection is: a
/// retransmission long after, of a connection gone quiet, is no longer
/// rewritten.
#[test]
fn edits_are_forgotten_with_their_connection() {
    let edited = b"GET / HTTP/1.1\r\nhost: blocked.test\r\nAccept: */*\r\n\r\n";
    let pipeline = pipeline_with(blocked_http("hostcase split(host+1)"), None);
    let now = Instant::now();
    let segs = segments(EDITED, &[20], 3000, HTTP_SERVER);
    assert!(matches!(run(&pipeline, &segs[0], now), Action::Hold));
    let _ = run(&pipeline, &segs[1], now);
    let later = now + crate::reasm::DONE_IDLE - Duration::from_secs(1);
    pipeline.expire_done(later);
    carries(&sends(run(&pipeline, &segs[1], later), &segs[1]), edited, 3000, "still remembered");
    let gone = later + crate::reasm::DONE_IDLE;
    pipeline.expire_done(gone);
    assert!(matches!(run(&pipeline, &segs[1], gone), Action::Reinject));
}

fn http_synack(seq: u32, ack: u32) -> Packet {
    TcpPacketBuilder::new(addr(HTTP_SERVER), addr(CLIENT))
        .seq(seq)
        .ack(ack)
        .flags(TcpFlags(TcpFlags::SYN | TcpFlags::ACK))
        .ttl(52)
        .build()
}

/// A new connection on the same ports whose sequence numbers start close
/// to the old one's (a clock-driven ISN does when a port is reused soon):
/// what went out edited on the old one, and where its flight was, are
/// nothing to it. Its SYN-ACK tells, and its first data segment, which
/// starts where that SYN-ACK says, confirms it. The connection's own
/// SYN-ACK again, or a forged one, changes nothing.
#[test]
fn edits_are_forgotten_when_the_ports_are_reused() {
    let edited = b"GET / HTTP/1.1\r\nhost: blocked.test\r\nAccept: */*\r\n\r\n";
    let pipeline = pipeline_with(blocked_http("hostcase split(host+1)"), None);
    let now = Instant::now();
    let whole = &segments(EDITED, &[], 3000, HTTP_SERVER)[0];
    carries(&sends(run(&pipeline, whole, now), whole), edited, 3000, "first");
    for ack in [3000, 2990, 0xdead_beef] {
        let synack = http_synack(9000, ack);
        assert!(matches!(pipeline.process(synack.as_bytes(), inbound(), now), Action::Reinject));
        carries(&sends(run(&pipeline, whole, now), whole), edited, 3000, &format!("again after a SYN-ACK for {ack}"));
    }
    // The new connection's first bytes lie inside the old one's.
    let other = b"GET /x HTTP/1.1\r\nHost: other.test\r\n\r\n";
    let synack = http_synack(5000, 3010);
    assert!(matches!(pipeline.process(synack.as_bytes(), inbound(), now), Action::Reinject));
    let first = &segments(other, &[], 3010, HTTP_SERVER)[0];
    carries(&sends(run(&pipeline, first, now), first), other, 3010, "new connection");
    carries(&sends(run(&pipeline, first, now), first), other, 3010, "new connection, again");
}

/// The same for a new connection opened with TCP Fast Open: its SYN, which
/// carries its first bytes, is the client's own, and starts it afresh.
#[test]
fn edits_are_forgotten_on_a_fast_open_syn() {
    let edited = b"GET / HTTP/1.1\r\nhost: blocked.test\r\nAccept: */*\r\n\r\n";
    let pipeline = pipeline_with(blocked_http("hostcase split(host+1)"), None);
    let now = Instant::now();
    let whole = &segments(EDITED, &[], 3000, HTTP_SERVER)[0];
    carries(&sends(run(&pipeline, whole, now), whole), edited, 3000, "first");
    let syn = TcpPacketBuilder::new(addr(CLIENT), addr(HTTP_SERVER))
        .seq(3004)
        .flags(TcpFlags(TcpFlags::SYN))
        .ttl(128)
        .payload(b"GET /".to_vec())
        .build();
    assert!(matches!(run(&pipeline, &syn, now), Action::Reinject));
    // The server took the data: the rest follows the SYN's bytes.
    let rest = b"x HTTP/1.1\r\nHost: other.test\r\n\r\n";
    let next = &segments(rest, &[], 3010, HTTP_SERVER)[0];
    carries(&sends(run(&pipeline, next, now), next), rest, 3010, "after a Fast Open SYN");
}

/// The runtime sends an action's fallback after its packets only when a
/// built one of them could not be sent.
#[test]
fn the_fallback_follows_a_built_packet_that_could_not_be_sent() {
    let packet = |id: u16| TcpPacketBuilder::new(addr(CLIENT), addr(SERVER)).ip_id(id).payload(b"x").build();
    let action = || {
        let out = vec![Out::Current, Out::Built(packet(1), outbound()), Out::Built(packet(2), outbound())];
        let held = Held { bytes: packet(3).as_bytes().to_vec(), addr: outbound() };
        (out, vec![Out::Original(held)])
    };
    let ids = |out: &Out| match out {
        Out::Current => 0,
        Out::Original(held) => Packet::from_slice(&held.bytes).unwrap().info().ip_id,
        Out::Built(p, _) => p.info().ip_id,
    };
    for (fail, expected) in [(None, vec![0, 1, 2]), (Some(1), vec![0, 1, 2, 3]), (Some(2), vec![0, 1, 2, 3])] {
        let (out, fallback) = action();
        let mut tried = Vec::new();
        crate::pipeline::send_emit(out, fallback, |item| {
            let id = ids(&item);
            tried.push(id);
            Some(id) != fail
        });
        assert_eq!(tried, expected, "packet {fail:?} fails");
    }
}

// ----------------------------------------------------------------------
// QUIC Initials split across datagrams.
// ----------------------------------------------------------------------

#[test]
fn chrome_quic_pair_is_blocked_as_a_group() {
    let mut p = Profile::default();
    p.targets.domains = vec!["google.com".into()];
    p.quic.action = QuicAction::Block;
    let pipeline = pipeline_with(p, None);
    let events = pipeline.events.subscribe(16);
    let now = Instant::now();
    let (first, second) = (quic(QUIC_CHROME_GOOGLE_1), quic(QUIC_CHROME_GOOGLE_2));
    assert_eq!(fastdpi_proto::quic::parse_initial(first.payload()).unwrap().sni, None);

    assert!(matches!(run(&pipeline, &first, now), Action::Hold), "no name in the first datagram");
    assert!(matches!(run(&pipeline, &second, now), Action::Drop), "the group is dropped");
    assert_eq!(pipeline.initials.held(), 0);
    let drops = events_of(&events, EventKind::Drop);
    assert_eq!(drops.len(), 1);
    assert_eq!(drops[0].host.as_deref(), Some("www.google.com"));
    let stats = pipeline.counters.snapshot();
    assert_eq!((stats.quic, stats.dropped, stats.reassembled), (2, 1, 1));

    // The browser tries again: both copies follow the group's fate.
    let later = now + Duration::from_millis(300);
    assert!(matches!(run(&pipeline, &first, later), Action::Drop));
    assert!(matches!(run(&pipeline, &second, later), Action::Drop));
}

/// Initials can arrive out of order: one with a later piece of the hello
/// and no CRYPTO data at offset 0 is held for the start of the hello, not
/// decided alone without the name (which would then stick for its
/// connection ID).
#[test]
fn reordered_quic_pair_is_decided_with_the_name() {
    for (one, two, host) in [
        (QUIC_CHROME_GOOGLE_1, QUIC_CHROME_GOOGLE_2, "www.google.com"),
        (QUIC_EDGE_DISCORD_1, QUIC_EDGE_DISCORD_2, "discord.com"),
    ] {
        let mut p = Profile::default();
        p.targets.domains = vec!["google.com".into(), "discord.com".into()];
        p.quic.action = QuicAction::Block;
        let pipeline = pipeline_with(p, None);
        let events = pipeline.events.subscribe(16);
        let now = Instant::now();
        let (first, second) = (quic(one), quic(two));
        assert_eq!(fastdpi_proto::quic::parse_initial(second.payload()).unwrap().client_hello, None);

        assert!(matches!(run(&pipeline, &second, now), Action::Hold), "{host}: held for the start of the hello");
        assert!(matches!(run(&pipeline, &first, now), Action::Drop), "{host}: the group is dropped");
        assert_eq!(pipeline.initials.held(), 0);
        let drops = events_of(&events, EventKind::Drop);
        assert_eq!(drops.len(), 1, "{host}");
        assert_eq!(drops[0].host.as_deref(), Some(host));
        // Later copies follow the group's fate.
        let later = now + Duration::from_millis(300);
        assert!(matches!(run(&pipeline, &second, later), Action::Drop), "{host}");
        assert!(matches!(run(&pipeline, &first, later), Action::Drop), "{host}");
    }
}

/// The start of the hello never comes: the held Initial goes out unchanged
/// on the timeout, and no decision is remembered for it.
#[test]
fn a_held_later_piece_of_a_quic_hello_goes_out_on_timeout() {
    let mut p = Profile::default();
    p.targets.domains = vec!["google.com".into()];
    p.quic.action = QuicAction::Block;
    let pipeline = pipeline_with(p, None);
    let now = Instant::now();
    let second = quic(QUIC_CHROME_GOOGLE_2);
    assert!(matches!(run(&pipeline, &second, now), Action::Hold));
    let mut released = Vec::new();
    assert_eq!(pipeline.expire(now + HOLD_TIMEOUT, &mut |held| released.extend(held_packets(held))), 1);
    assert_eq!(released, vec![second]);
    // The pair, sent again in order, is still decided with the name.
    let later = now + Duration::from_millis(300);
    assert!(matches!(run(&pipeline, &quic(QUIC_CHROME_GOOGLE_1), later), Action::Hold));
    assert!(matches!(run(&pipeline, &quic(QUIC_CHROME_GOOGLE_2), later), Action::Drop));
}

/// One process replays a later piece of a hello from hundreds of ports,
/// which used to keep every slot of the group table: a browser's split
/// Initials were then decided one by one, without the name, and the QUIC
/// block let them through. Full, the table pushes out its oldest groups
/// (unchanged, as on a timeout), and one sender cannot take more than its
/// share.
#[test]
fn replayed_initials_cannot_crowd_out_a_browsers_group() {
    let mut p = Profile::default();
    p.targets.domains = vec!["google.com".into()];
    p.quic.action = QuicAction::Block;
    let continuation = quic(QUIC_CHROME_GOOGLE_2);
    // To one server, or each port to another one.
    for spread in [false, true] {
        let pipeline = pipeline_with(p.clone(), None);
        let mut now = Instant::now();
        let mut pushed_out = 0;
        for port in 0..1024u16 {
            let server =
                if spread { format!("198.51.{}.{}:443", port / 256, port % 256) } else { "198.51.100.7:443".into() };
            let replay = UdpPacketBuilder::new(addr(&format!("10.0.0.2:{}", 20_000 + port)), addr(&server))
                .payload(continuation.payload())
                .build();
            match run(&pipeline, &replay, now) {
                Action::Hold => {}
                Action::Emit { out, fallback } => {
                    assert!(fallback.is_empty() && out.iter().all(|o| matches!(o, Out::Original(_))));
                    pushed_out += out.len();
                }
                other => panic!("spread {spread}, port {port}: {other:?}"),
            }
            now += Duration::from_micros(10);
        }
        assert!(pipeline.initials.held() <= 256, "spread {spread}");
        assert_eq!(pushed_out + pipeline.initials.held(), 1024, "every replay is held or pushed out, once");
        let (first, second) = (quic(QUIC_CHROME_GOOGLE_1), quic(QUIC_CHROME_GOOGLE_2));
        assert!(matches!(run(&pipeline, &first, now), Action::Hold | Action::Emit { .. }), "spread {spread}: held");
        assert!(matches!(run(&pipeline, &second, now), Action::Drop), "spread {spread}: the group is dropped");
    }
}

#[test]
fn quic_pair_of_an_untargeted_host_goes_out_unchanged_in_order() {
    let pipeline = pipeline_with(Profile::default(), None);
    let now = Instant::now();
    let (first, second) = (quic(QUIC_CHROME_GOOGLE_1), quic(QUIC_CHROME_GOOGLE_2));
    assert!(matches!(run(&pipeline, &first, now), Action::Hold));
    assert!(matches!(run(&pipeline, &first, now), Action::Hold), "a copy of a held datagram");
    assert_eq!(sends(run(&pipeline, &second, now), &second), vec![first, second], "each sent once");
}

#[test]
fn edge_quic_pair_gets_fakes_before_the_first_datagram() {
    let mut p = Profile::default();
    p.targets.lists = vec!["discord".into()];
    p.quic.action = QuicAction::Desync;
    p.quic.strategy = "fake(repeat=3)".into();
    let pipeline = pipeline_with(p, None);
    let events = pipeline.events.subscribe(16);
    let now = Instant::now();
    let (first, second) = (quic(QUIC_EDGE_DISCORD_1), quic(QUIC_EDGE_DISCORD_2));
    assert!(matches!(run(&pipeline, &first, now), Action::Hold));
    let out = sends(run(&pipeline, &second, now), &second);
    assert_eq!(out.len(), 5, "three fakes, then the group");
    assert!(out[..3].iter().all(|p| p.payload() != first.payload() && p.info().ttl != first.info().ttl));
    assert_eq!(out[3..], [first, second]);
    assert_eq!(events_of(&events, EventKind::Desync)[0].host.as_deref(), Some("discord.com"));
}

/// As for TCP (`a_panic_after_reassembly_sends_the_held_segments_unchanged`):
/// a group of Initials handed over for a decision is not lost to a panic.
#[test]
fn a_panic_deciding_on_a_quic_group_sends_it_unchanged() {
    let mut p = Profile::default();
    p.targets.domains = vec!["google.com".into()];
    p.quic.action = QuicAction::Block;
    let pipeline = pipeline_with(p, None);
    let now = Instant::now();
    let (first, second) = (quic(QUIC_CHROME_GOOGLE_1), quic(QUIC_CHROME_GOOGLE_2));
    assert!(matches!(run(&pipeline, &first, now), Action::Hold));
    pipeline.fail_judge.store(true, Ordering::Relaxed);
    assert_eq!(sends(run(&pipeline, &second, now), &second), vec![first, second]);
    assert_eq!(pipeline.counters.snapshot().panics, 1);
    assert_eq!(pipeline.initials.held(), 0);
}

#[test]
fn held_initial_is_reinjected_on_timeout() {
    let mut p = Profile::default();
    p.targets.domains = vec!["google.com".into()];
    let pipeline = pipeline_with(p, None);
    let now = Instant::now();
    let first = quic(QUIC_CHROME_GOOGLE_1);
    assert!(matches!(run(&pipeline, &first, now), Action::Hold));
    assert_eq!(pipeline.next_deadline(), Some(now + HOLD_TIMEOUT));
    let mut released = Vec::new();
    assert_eq!(pipeline.expire(now + HOLD_TIMEOUT, &mut |held| released.extend(held_packets(held))), 1);
    assert_eq!(released, vec![first]);
    assert_eq!(pipeline.initials.held(), 0);
}

// ----------------------------------------------------------------------
// Passive DPI.
// ----------------------------------------------------------------------

fn passive_profile(on: bool) -> Profile {
    let mut p = profile();
    p.advanced.drop_passive_dpi = on;
    p
}

/// This host, in the address family of `remote`.
fn client_for(remote: &str) -> SocketAddr {
    if addr(remote).is_ipv6() { addr("[2a02:6b8::2]:50000") } else { addr(CLIENT) }
}

fn reset_from(src: &str, ip_id: u16) -> Packet {
    let flags = TcpFlags(TcpFlags::RST | TcpFlags::ACK);
    TcpPacketBuilder::new(addr(src), client_for(src)).flags(flags).ip_id(ip_id).build()
}

fn redirect_from(src: &str, ip_id: u16) -> Packet {
    let body = "HTTP/1.1 302 Found\r\nLocation: http://blocked.example/\r\nConnection: close\r\n\r\n";
    TcpPacketBuilder::new(addr(src), client_for(src)).ip_id(ip_id).payload(body).build()
}

#[test]
fn passive_dpi_resets_and_redirects_are_dropped_when_enabled() {
    let on = pipeline_with(passive_profile(true), None);
    let off = pipeline_with(passive_profile(false), None);
    let now = Instant::now();
    let drop = |p: &Pipeline, packet: &Packet| matches!(p.process(packet.as_bytes(), inbound(), now), Action::Drop);

    assert!(drop(&on, &reset_from("1.2.3.4:443", 0)));
    assert!(drop(&on, &reset_from("1.2.3.4:80", 0xF)));
    assert!(!drop(&on, &reset_from("1.2.3.4:443", 0x10)), "a real stack's ID");
    assert!(!drop(&on, &reset_from("1.2.3.4:8443", 1)), "not a TLS/HTTP port");
    assert!(!drop(&on, &reset_from("192.168.1.10:443", 1)), "the LAN");
    assert!(!drop(&on, &reset_from("[2a00:1450::1]:443", 1)), "resets only over IPv4");
    assert!(!drop(&off, &reset_from("1.2.3.4:443", 0)), "off by default");

    assert!(drop(&on, &redirect_from("1.2.3.4:80", 1)));
    assert!(!drop(&on, &redirect_from("1.2.3.4:80", 0x1234)));
    assert!(!drop(&on, &redirect_from("1.2.3.4:443", 1)), "redirects only from HTTP ports");
    assert!(!drop(&off, &redirect_from("1.2.3.4:80", 1)));
    let v6 = redirect_from("[2a00:1450::1]:80", 0);
    assert!(drop(&on, &v6), "IPv6 with flow label 0");
    let mut labelled = v6.into_bytes();
    labelled[1] |= 0x01;
    assert!(!matches!(on.process(&labelled, inbound(), now), Action::Drop), "IPv6 with a flow label");
    let ok = TcpPacketBuilder::new(addr("1.2.3.4:80"), addr(CLIENT))
        .ip_id(1)
        .payload("HTTP/1.1 302 Found\r\nLocation: /next\r\n\r\n")
        .build();
    assert!(!drop(&on, &ok), "a relative redirect is the site's own");
    assert_eq!(on.counters.snapshot().passive_dropped, 4);
}

#[test]
fn forged_resets_are_no_feedback() {
    let pipeline = pipeline_with(passive_profile(true), None);
    let now = Instant::now();
    let packet = hello("discord.com");
    let _ = run(&pipeline, &packet, now);
    let from_server = |ip_id: u16| {
        TcpPacketBuilder::new(packet.dst(), packet.src()).flags(TcpFlags(TcpFlags::RST)).ip_id(ip_id).build()
    };
    pipeline.on_sniffed(from_server(3).as_bytes(), false, now);
    assert_eq!(pipeline.policy.stats().failures, 0, "dropped, so not the server's answer");
    pipeline.on_sniffed(from_server(0x5151).as_bytes(), false, now);
    assert_eq!(pipeline.policy.stats().failures, 1);
}

#[test]
fn only_resets_in_the_servers_window_are_feedback() {
    // The client's hello acknowledges the server's SYN, so the server's
    // next byte is 7_000_001. A reset the client's stack ignores (a
    // middlebox's, or one an off-path spoofer sent knowing only the
    // addresses) must not escalate the host, however many there are.
    let mut p = profile();
    p.tls.fallback = vec!["split(2)".into()];
    let pipeline = pipeline_with(p, None);
    let events = pipeline.events.subscribe(64);
    let now = Instant::now();
    let next = 7_000_001u32;
    let connection = |port: u16| {
        let mut packet = hello("discord.com");
        packet.set_src(SocketAddr::new(addr(CLIENT).ip(), port)).unwrap();
        packet.set_tcp_ack(next);
        let _ = run(&pipeline, &packet, now);
        packet
    };
    let reset = |original: &Packet, seq: u32| from_server(original, seq, TcpFlags::RST | TcpFlags::ACK, &[]);
    let alert = [0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28];

    for (port, seq) in [(50020u16, next - 1), (50021, next.wrapping_add(0x4000_0000)), (50022, next - 70_000)] {
        let conn = connection(port);
        pipeline.on_sniffed(reset(&conn, seq).as_bytes(), false, now);
        // Nor is a plaintext alert outside the window the server's.
        let forged = from_server(&conn, seq.wrapping_sub(alert.len() as u32), TcpFlags::ACK | TcpFlags::PSH, &alert);
        pipeline.on_sniffed(forged.as_bytes(), false, now);
    }
    assert_eq!(pipeline.policy.stats().failures, 0, "out of the window: ignored");
    assert!(events_of(&events, EventKind::Escalated).is_empty());

    // A reset at the next expected byte, or further into the window, is
    // the server's or the DPI's: the client's stack takes it.
    let first = connection(50023);
    pipeline.on_sniffed(reset(&first, next).as_bytes(), false, now);
    assert_eq!(pipeline.policy.stats().failures, 1);
    let second = connection(50024);
    pipeline.on_sniffed(reset(&second, next + 3000).as_bytes(), false, now);
    assert_eq!(pipeline.policy.stats().failures, 2);
    assert_eq!(events_of(&events, EventKind::Escalated).len(), 1, "two genuine resets escalate");
}

#[test]
fn the_servers_window_follows_its_data() {
    // The server's hello moves the window on; a reset far beyond the hello
    // the client acknowledged is still in it, one before it is not.
    let mut p = profile();
    p.auto.success_bytes = 16 * 1024 * 1024;
    let pipeline = pipeline_with(p, None);
    let now = Instant::now();
    let next = 7_000_001u32;
    let mut conn = hello("discord.com");
    conn.set_tcp_ack(next);
    let _ = run(&pipeline, &conn, now);
    let answer = from_server(&conn, next, TcpFlags::ACK | TcpFlags::PSH, &server_hello_echoing(&[0x77; 32]));
    pipeline.on_sniffed(answer.as_bytes(), false, now);
    let far = next + 16_000_000;
    pipeline.on_sniffed(from_server(&conn, far, TcpFlags::ACK | TcpFlags::PSH, &[0; 1000]).as_bytes(), false, now);
    let reset = |seq: u32| from_server(&conn, seq, TcpFlags::RST | TcpFlags::ACK, &[]);
    pipeline.on_sniffed(reset(next - 1).as_bytes(), false, now);
    assert_eq!(pipeline.policy.stats().failures, 0);
    pipeline.on_sniffed(reset(far + 16_000_000).as_bytes(), false, now);
    assert_eq!(pipeline.policy.stats().failures, 1, "{:?}", pipeline.policy.stats());
}

/// Without progress sampling (`success-bytes = 0`) none of the server's
/// data is sniffed, but the client's later segments acknowledge it: the
/// window follows their ACKs, so a genuine reset after more than a window
/// of data is still the server's.
#[test]
fn the_servers_window_follows_the_clients_acks() {
    let mut p = profile();
    p.auto.success_bytes = 0;
    let pipeline = pipeline_with(p, None);
    let now = Instant::now();
    let next = 7_000_001u32;
    let mut conn = hello("discord.com");
    conn.set_tcp_ack(next);
    let _ = run(&pipeline, &conn, now);
    let reset = |seq: u32| from_server(&conn, seq, TcpFlags::RST | TcpFlags::ACK, &[]);
    // The client's data after its hello (an HTTP/2 frame, say), once the
    // server sent it 20 MB.
    let later_seq = conn.tcp().unwrap().seq + conn.payload().len() as u32;
    let data = |seq: u32, ack: u32| {
        TcpPacketBuilder::new(conn.src(), conn.dst())
            .seq(seq)
            .ack(ack)
            .ttl(128)
            .flags(TcpFlags(TcpFlags::ACK | TcpFlags::PSH))
            .payload(&[0x17, 0x03, 0x03, 0x00, 0x01, 0x00][..])
            .build()
    };
    let acked = next + 20_000_000;
    assert!(matches!(run(&pipeline, &data(later_seq, acked), now), Action::Reinject));
    // A segment that was sent before it, reordered, changes nothing.
    assert!(matches!(run(&pipeline, &data(later_seq, acked - 1000), now), Action::Reinject));
    // Before what the client acknowledged: not the server's.
    pipeline.on_sniffed(reset(acked - 1).as_bytes(), false, now);
    assert_eq!(pipeline.policy.stats().failures, 0);
    pipeline.on_sniffed(reset(acked + 100).as_bytes(), false, now);
    assert_eq!(pipeline.policy.stats().failures, 1, "{:?}", pipeline.policy.stats());
}

// ----------------------------------------------------------------------
// Cutting plans back to the original sizes.
// ----------------------------------------------------------------------

#[test]
fn fit_cuts_real_data_at_segment_edges_and_fakes_to_size() {
    let payload: Vec<u8> = (0..1829u32).map(|i| i as u8).collect();
    let whole = combined(&payload, 1000, SERVER);
    let max_len = 40 + MSS;
    let bounds = [MSS, payload.len()];

    let mut fake = whole.with_payload(&vec![0xAA; payload.len()]);
    fake.set_ttl(3);
    fake.add_tcp_md5_option().unwrap();
    let mut badsum = whole.with_payload(&vec![0xBB; payload.len()]);
    badsum.set_tcp_seq(1000u32.wrapping_sub(10_000));
    badsum.corrupt_transport_checksum();
    let real = whole.tcp_segment(1, payload.len()).unwrap();
    let head = whole.tcp_segment(0, 1).unwrap();

    let out = crate::reasm::fit(vec![fake, badsum, real, head], &whole, &bounds, max_len);
    assert!(out.iter().all(|p| p.len() <= max_len));
    let fakes: Vec<&Packet> = out.iter().filter(|p| !is_real(p, &whole)).collect();
    assert!(fakes.iter().filter(|p| p.info().ttl == 3).all(|p| p.tcp().unwrap().header_len == 40));
    assert!(fakes.iter().filter(|p| p.payload()[0] == 0xBB).all(|p| !p.verify_checksums()), "still badsum");
    assert_eq!(fakes.iter().map(|p| p.payload().len()).sum::<usize>(), 2 * payload.len());
    assert_eq!(stream_of(&out, &whole), payload);
    // Real pieces stay in order: [1, 1460), [1460, 1829), then [0, 1).
    let real: Vec<(usize, usize)> = real_pieces(&out, &whole).into_iter().map(|(o, d)| (o, o + d.len())).collect();
    assert_eq!(real, vec![(1, MSS), (MSS, 1829), (0, 1)]);
}

#[test]
fn fit_rebuilds_ip_fragments_that_cross_an_edge() {
    let payload: Vec<u8> = (0..1829u32).map(|i| (i * 7) as u8).collect();
    let whole = combined(&payload, 1000, SERVER);
    let max_len = 40 + MSS;
    let bounds = [MSS, payload.len()];
    // ipfrag at payload byte 1480: the first fragment is 1520 bytes long.
    let [a, b] = whole.ip_fragment(20 + 1480).unwrap();
    assert!(a.len() > max_len);
    let out = crate::reasm::fit(vec![a, b], &whole, &bounds, max_len);
    assert!(out.iter().all(|p| p.len() <= max_len), "{:?}", out.iter().map(Packet::len).collect::<Vec<_>>());
    assert_eq!(out.len(), 3, "first segment whole, second fragmented at the same byte");
    assert!(!out[0].info().is_fragment);
    assert!(out[1].info().is_fragment && out[2].info().is_fragment);
    assert_eq!(stream_of(&out, &whole), payload);

    // Fragments that already fit are left alone.
    let [a, b] = whole.tcp_segment(0, 1000).unwrap().ip_fragment(20 + 400).unwrap();
    let out = crate::reasm::fit(vec![a.clone(), b.clone()], &whole, &bounds, max_len);
    assert_eq!(out, vec![a, b]);
}

/// The same on IPv6 with Destination Options in front of TCP. They are not
/// repeated in every fragment (RFC 8200 §4.5) but fragmented with TCP, so
/// the cut, counted from them, lies 8 bytes further than from TCP's header:
/// counted from that, it came 8 bytes early.
#[test]
fn fit_rebuilds_ip_fragments_behind_ipv6_destination_options() {
    let payload: Vec<u8> = (0..1829u32).map(|i| (i * 7) as u8).collect();
    let plain = TcpPacketBuilder::new(addr("[2001:db8::2]:50000"), addr("[2001:db8::9]:443"))
        .seq(1000)
        .ack(77)
        .ttl(128)
        .payload(&payload[..])
        .build();
    let bytes = plain.as_bytes();
    let mut raw = bytes[..40].to_vec();
    raw[6] = 60;
    raw.extend_from_slice(&[6, 0, 1, 4, 0, 0, 0, 0]);
    raw.extend_from_slice(&bytes[40..]);
    let payload_len = (raw.len() - 40) as u16;
    raw[4..6].copy_from_slice(&payload_len.to_be_bytes());
    let whole = Packet::parse(raw).unwrap();
    assert_eq!((whole.fragmentable_offset(), whole.info().payload_offset), (Some(40), 40 + 8 + 20));

    let bounds = [1400, payload.len()];
    let max_len = 40 + 8 + 20 + 1400;
    // ipfrag at payload byte 1500, past the first segment's edge.
    let [a, b] = whole.ip_fragment(8 + 20 + 1500).unwrap();
    let out = crate::reasm::fit(vec![a, b], &whole, &bounds, max_len);
    assert!(out.iter().all(|p| p.len() <= max_len), "{:?}", out.iter().map(Packet::len).collect::<Vec<_>>());
    assert_eq!(out.len(), 3, "first segment whole, second fragmented at the same byte");
    assert!(!out[0].info().is_fragment && out[1].info().is_fragment && out[2].info().is_fragment);
    assert_eq!(out[1].payload(), &payload[1400..1500], "cut where the plan cut");
    assert_eq!(stream_of(&out, &whole), payload);
}

#[test]
fn fit_cuts_a_seqovl_segment_at_segment_edges() {
    // A request whose first segment ended before the Host header, planned
    // with the tuner's `split(host+1) seqovl(20)`: the first real segment
    // starts 20 decoy bytes early, and must still end where the client's
    // first segment did (found by the engine_flights fuzz target).
    let payload = b"GET / HTTP/1.1\r\nHost: blocked.example.org\r\nAccept: */*\r\n\r\n";
    let host = payload.windows(6).position(|w| w == b"Host: ").unwrap() + 6;
    let whole = combined(payload, 1000, "93.184.216.34:80");
    let bounds = [10, payload.len()];
    let strategy: fastdpi_desync::Strategy = "split(host+1) seqovl(20)".parse().unwrap();
    let l7 = fastdpi_proto::inspect(6, 80, payload);
    let ctx = fastdpi_desync::DesyncContext { hops: None, fallback_ttl: 5, seed: 1, position: None, nearby_hops: None };
    let fastdpi_desync::Verdict::Replace(plan) = fastdpi_desync::apply(&strategy, &whole, &l7, &ctx) else {
        panic!("the strategy applies")
    };
    let out = crate::reasm::fit(plan, &whole, &bounds, 40 + MSS);
    let real: Vec<(usize, usize)> = real_pieces(&out, &whole).into_iter().map(|(o, d)| (o, o + d.len())).collect();
    assert_eq!(real, vec![(0, 10), (10, host + 1), (host + 1, payload.len())]);
    assert_eq!(out[0].tcp().unwrap().seq, 1000 - 20, "the decoy stays in front of the first piece");
    assert_eq!(out[0].payload().len(), 20 + 10);
    assert_eq!(stream_of(&out, &whole), payload);
}

#[test]
fn fit_cuts_the_ip_fragments_of_a_seqovl_segment_at_segment_edges() {
    // As above, with the first real segment also IP-fragmented: the pair
    // starts 20 decoy bytes before the flight, and must still be cut where
    // the client's first segment ended, then fragmented again at its byte.
    let payload = b"GET / HTTP/1.1\r\nHost: blocked.example.org\r\nAccept: */*\r\n\r\n";
    let host = payload.windows(6).position(|w| w == b"Host: ").unwrap() + 6;
    let whole = combined(payload, 1000, "93.184.216.34:80");
    let bounds = [20, payload.len()];
    let strategy: fastdpi_desync::Strategy = "split(host+1) seqovl(20) ipfrag(8)".parse().unwrap();
    let l7 = fastdpi_proto::inspect(6, 80, payload);
    let ctx = fastdpi_desync::DesyncContext { hops: None, fallback_ttl: 5, seed: 1, position: None, nearby_hops: None };
    let fastdpi_desync::Verdict::Replace(plan) = fastdpi_desync::apply(&strategy, &whole, &l7, &ctx) else {
        panic!("the strategy applies")
    };
    assert!(plan[0].info().is_fragment && plan[0].tcp().unwrap().seq == 1000 - 20, "a fragmented seqovl segment");
    let out = crate::reasm::fit(plan, &whole, &bounds, 40 + MSS);
    let real: Vec<(usize, usize)> = real_pieces(&out, &whole).into_iter().map(|(o, d)| (o, o + d.len())).collect();
    assert_eq!(real, vec![(0, 20), (20, host + 1), (host + 1, payload.len())]);
    // The decoy stays in front, and the cut is still 8 bytes into the real
    // data: TCP header, decoy, 8 bytes in the first fragment.
    assert!(out[0].info().is_fragment && out[1].info().is_fragment && !out[2].info().is_fragment);
    assert_eq!(out[0].tcp().unwrap().seq, 1000 - 20);
    assert_eq!(out[0].payload().len(), 20 + 8);
    assert_eq!(out[1].payload(), &payload[8..20]);
    assert_eq!(stream_of(&out, &whole), payload);
}

/// `strategy` planned on `whole` (a server 12 hops away).
fn plan_on(strategy: &str, whole: &Packet) -> Vec<Packet> {
    let strategy: fastdpi_desync::Strategy = strategy.parse().unwrap();
    let l7 = fastdpi_proto::inspect(6, whole.dst().port(), whole.payload());
    let ctx =
        fastdpi_desync::DesyncContext { hops: Some(12), fallback_ttl: 5, seed: 1, position: None, nearby_hops: None };
    match fastdpi_desync::apply(&strategy, whole, &l7, &ctx) {
        fastdpi_desync::Verdict::Replace(plan) => plan,
        other => panic!("{strategy}: {other:?}"),
    }
}

/// Segment edges every `len` bytes of a `total`-byte flight.
fn edges_every(len: usize, total: usize) -> Vec<usize> {
    (1..=total.div_ceil(len)).map(|i| (i * len).min(total)).collect()
}

/// A large flight in small segments (an 8000-byte hello in 200-byte ones)
/// planned with many fakes: cut at every segment edge and to the segment
/// size, `fake(fooling=md5sig, repeat=20)` made 940 packets and
/// `fake(ttl=3, repeat=20) split(sni)` 861, where a plan has at most
/// `MAX_PLAN_PACKETS`. Only real data follows the client's segments:
/// fakes are cut to `MIN_PATH_MTU`, and those past the cap left out.
#[test]
fn fit_keeps_a_flight_in_small_segments_within_the_packet_cap() {
    use crate::reasm::MIN_PATH_MTU;
    use fastdpi_desync::MAX_PLAN_PACKETS;
    let whole = hello_of(8000);
    let bounds = edges_every(200, 8000);
    let max_len = 40 + 200;
    for (strategy, real_count, before) in
        [("fake(fooling=md5sig, repeat=20)", 40, 940), ("fake(ttl=3, repeat=20) split(sni)", 41, 861)]
    {
        let out = crate::reasm::fit(plan_on(strategy, &whole), &whole, &bounds, max_len);
        assert_eq!(out.len(), MAX_PLAN_PACKETS, "{strategy}: {} packets (were {before})", out.len());
        assert_eq!(stream_of(&out, &whole), whole.payload(), "{strategy}");
        let real = real_pieces(&out, &whole);
        assert_eq!(real.len(), real_count, "{strategy}");
        for (offset, data) in real {
            let end = offset + data.len();
            assert!(!bounds.iter().any(|&b| offset < b && b < end), "{strategy}: real {offset}..{end}");
        }
        assert!(out.iter().filter(|p| is_real(p, &whole)).all(|p| p.len() <= max_len), "{strategy}");
        let fakes: Vec<&Packet> = out.iter().filter(|p| !is_real(p, &whole)).collect();
        assert_eq!(fakes.len(), MAX_PLAN_PACKETS - real_count, "{strategy}");
        assert!(fakes.iter().all(|p| p.len() <= MIN_PATH_MTU), "{strategy}");
        assert_eq!(fakes[0].len(), MIN_PATH_MTU, "{strategy}: fakes are not cut at the client's edges");
        if strategy.contains("md5sig") {
            assert!(fakes.iter().all(|p| p.tcp().unwrap().header_len == 40), "every piece keeps its signature");
        }
    }
}

/// Segments too small for a signed fake's header (at most 20 bytes of
/// payload) left no room to cut it: it went out whole, larger than a path
/// may carry. It is cut like any fake now; and when real data alone fills
/// the packet cap, fakes are left out, never real data.
#[test]
fn fit_leaves_out_fakes_rather_than_real_data() {
    use crate::reasm::MIN_PATH_MTU;
    use fastdpi_desync::MAX_PLAN_PACKETS;
    for (len, real_count) in [(1250, 63), (1300, 65)] {
        let whole = hello_of(len);
        let bounds = edges_every(20, len);
        let plan = plan_on("fake(fooling=md5sig)", &whole);
        assert!(plan[0].len() > MIN_PATH_MTU);
        let out = crate::reasm::fit(plan, &whole, &bounds, 40 + 20);
        assert!(
            out.iter().all(|p| p.len() <= MIN_PATH_MTU),
            "{len}: a {}-byte packet",
            out.iter().map(Packet::len).max().unwrap()
        );
        assert_eq!(stream_of(&out, &whole), whole.payload(), "{len}");
        assert_eq!(real_pieces(&out, &whole).len(), real_count, "{len}");
        assert_eq!(out.len(), MAX_PLAN_PACKETS.max(real_count), "{len}");
    }
}

// ----------------------------------------------------------------------
// Runtime helpers and the rest.
// ----------------------------------------------------------------------

fn flow_packet(port: u16) -> Packet {
    TcpPacketBuilder::new(SocketAddr::new(addr(CLIENT).ip(), port), addr("1.1.1.1:443")).build()
}

#[test]
fn both_directions_of_a_flow_go_to_the_same_worker() {
    let out = hello("discord.com");
    let back = TcpPacketBuilder::new(out.dst(), out.src()).build();
    for workers in [1, 2, 3, 8] {
        let router = Router::new(workers);
        let w = router.worker(out.as_bytes(), true);
        assert!(w < workers);
        assert_eq!(router.worker(back.as_bytes(), false), w);
        // The same worker for the router's lifetime.
        for _ in 0..16 {
            assert_eq!(router.worker(out.as_bytes(), true), w);
        }
    }
    assert_eq!(Router::new(4).worker(&[1, 2, 3], true), 0);
    let router = Router::new(4);
    let spread: std::collections::HashSet<usize> =
        (0..64u16).map(|port| router.worker(flow_packet(40000 + port).as_bytes(), true)).collect();
    assert_eq!(spread.len(), 4, "flows spread over the workers");
}

/// The flow hash is keyed for each engine: which flows share a worker
/// cannot be worked out ahead to aim a flood at one worker.
#[test]
fn workers_are_picked_with_a_key_of_the_engine() {
    let (one, two) = (Router::new(4), Router::new(4));
    let flows: Vec<Packet> = (0..64u16).map(|port| flow_packet(40000 + port)).collect();
    let pick = |router: &Router| flows.iter().map(|p| router.worker(p.as_bytes(), true)).collect::<Vec<_>>();
    // Two engines agreeing on 64 flows by chance: 4^-64.
    assert_ne!(pick(&one), pick(&two), "the same workers under two keys");
    assert_eq!(pick(&one), pick(&one));
}

/// A full worker queue never holds the receiver up: the packet comes back
/// to be sent on unchanged and is counted, and flows of other workers are
/// still queued.
#[test]
fn a_full_worker_queue_passes_its_packets_without_waiting() {
    let router = Arc::new(Router::new(2));
    let (queues, jobs): (Vec<_>, Vec<_>) = (0..2).map(|_| crossbeam_channel::bounded::<u32>(1)).unzip();
    let mut dispatcher = Dispatcher::new(router.clone(), queues);
    let counters = Counters::default();
    let now = Instant::now();
    let flood = flow_packet(40000);
    let busy = router.worker(flood.as_bytes(), true);
    let other = (40001..40100)
        .map(flow_packet)
        .find(|p| router.worker(p.as_bytes(), true) != busy)
        .expect("a flow of the other worker");

    assert_eq!(dispatcher.dispatch(flood.as_bytes(), true, 1, &counters, now), Dispatch::Queued);
    for job in 2..10 {
        assert_eq!(dispatcher.dispatch(flood.as_bytes(), true, job, &counters, now), Dispatch::Full(job));
    }
    assert_eq!(counters.snapshot().queue_full, 8);
    assert_eq!(dispatcher.dispatch(other.as_bytes(), true, 10, &counters, now), Dispatch::Queued);
    assert_eq!(jobs[busy].try_iter().collect::<Vec<_>>(), [1], "only what fitted is queued");
    assert_eq!(jobs[1 - busy].try_iter().collect::<Vec<_>>(), [10]);
    // Room again: queued again, in order with what follows.
    assert_eq!(dispatcher.dispatch(flood.as_bytes(), true, 11, &counters, now), Dispatch::Queued);
    // A worker that is gone hands its packets back to be processed.
    drop(jobs);
    assert_eq!(dispatcher.dispatch(other.as_bytes(), true, 12, &counters, now), Dispatch::Gone(12));
    assert_eq!(counters.snapshot().queue_full, 8);
}

/// Under overload a DNS query the redirect would take is not passed on
/// unprocessed: it would reach the resolver that hijacks answers, and the
/// client would keep the hijacked answer until its cache expires. Such a
/// query, and an answer from the upstream, come back to be processed on the
/// spot; everything else of a full queue still passes unchanged.
#[test]
fn a_full_worker_queue_still_redirects_dns() {
    let pipeline = Arc::new(pipeline_with(profile(), None));
    let router = Arc::new(Router::new(1));
    let (queues, _jobs): (Vec<_>, Vec<_>) = (0..1).map(|_| crossbeam_channel::bounded::<u32>(1)).unzip();
    let urgent = pipeline.clone();
    let mut dispatcher = Dispatcher::new(router, queues)
        .with_urgent(move |bytes: &[u8], outbound: bool, now: Instant| urgent.urgent(bytes, outbound, now));
    let counters = Counters::default();
    let now = Instant::now();
    let flood = flow_packet(40000);
    assert_eq!(dispatcher.dispatch(flood.as_bytes(), true, 1, &counters, now), Dispatch::Queued);
    assert_eq!(dispatcher.dispatch(flood.as_bytes(), true, 2, &counters, now), Dispatch::Full(2));

    // A query to port 53 and the upstream's answer: processed here.
    let query = dns_query("discord.com", 0x1234);
    assert_eq!(dispatcher.dispatch(query.as_bytes(), true, 3, &counters, now), Dispatch::Urgent(3));
    let redirected = sent(pipeline.process(query.as_bytes(), outbound(), now));
    assert_eq!(redirected[0].dst(), addr("77.88.8.8:1253"));
    let mut answer = fastdpi_proto::dns::build_query(0x1234, "discord.com", 1);
    answer[2] |= 0x80;
    let reply = UdpPacketBuilder::new(addr("77.88.8.8:1253"), addr("10.0.0.2:53000")).payload(answer).build();
    assert_eq!(dispatcher.dispatch(reply.as_bytes(), false, 4, &counters, now), Dispatch::Urgent(4));
    assert_eq!(sent(pipeline.process(reply.as_bytes(), inbound(), now))[0].src(), addr("192.168.1.1:53"));

    // What the redirect leaves alone passes as before: an answer from
    // another server, a query from a source that cannot reach the
    // upstream, UDP to another port, a query while the redirect is off.
    let other = UdpPacketBuilder::new(addr("8.8.8.8:53"), addr("10.0.0.2:53000")).payload(vec![0; 12]).build();
    let link_local = UdpPacketBuilder::new(addr("169.254.7.2:53000"), addr("192.168.1.1:53"))
        .payload(fastdpi_proto::dns::build_query(1, "discord.com", 1))
        .build();
    let not_dns = UdpPacketBuilder::new(addr("10.0.0.2:53000"), addr("192.168.1.1:5353")).payload(vec![0; 12]).build();
    for (job, (packet, outbound)) in
        [(&other, false), (&link_local, true), (&not_dns, true), (&query, false)].into_iter().enumerate()
    {
        let job = 5 + job as u32;
        assert_eq!(dispatcher.dispatch(packet.as_bytes(), outbound, job, &counters, now), Dispatch::Full(job));
    }
    pipeline.dns.store(None);
    assert_eq!(dispatcher.dispatch(query.as_bytes(), true, 9, &counters, now), Dispatch::Full(9));
    assert_eq!(counters.snapshot().queue_full, 6, "only what passed unprocessed");
}

/// Under overload a segment of a flow whose first flight is held, or whose
/// bytes went out edited, is not passed on unprocessed either: it would
/// overtake the held segments, or carry edited bytes in their original
/// version (the server's stream would mix both). It comes back to be
/// processed on the spot, like a DNS query the redirect takes; the
/// segments of other flows still pass unchanged.
#[test]
fn a_full_worker_queue_keeps_held_and_edited_flows_in_order() {
    let mut p = youtube("fake(fooling=badseq) split(1)");
    p.targets.domains = vec!["blocked.test".into()];
    p.http.strategy = "hostspace split(host+1)".into();
    let pipeline = Arc::new(pipeline_with(p, None));
    let router = Arc::new(Router::new(1));
    let (queues, _jobs): (Vec<_>, Vec<_>) = (0..1).map(|_| crossbeam_channel::bounded::<u32>(1)).unzip();
    let urgent = pipeline.clone();
    let mut dispatcher = Dispatcher::new(router, queues)
        .with_urgent(move |bytes: &[u8], outbound: bool, now: Instant| urgent.urgent(bytes, outbound, now));
    let counters = Counters::default();
    let now = Instant::now();
    let flood = flow_packet(40000);
    assert_eq!(dispatcher.dispatch(flood.as_bytes(), true, 1, &counters, now), Dispatch::Queued);

    // A hello whose first segment is held: the second one is processed
    // here and completes the flight, in order.
    let hello = segments(TLS_EDGE_YOUTUBE, &[MSS], 1000, SERVER);
    assert!(matches!(run(&pipeline, &hello[0], now), Action::Hold));
    assert_eq!(dispatcher.dispatch(hello[1].as_bytes(), true, 2, &counters, now), Dispatch::Urgent(2));
    let packets = sends(run(&pipeline, &hello[1], now), &hello[1]);
    assert_eq!(stream_of(&packets, &combined(TLS_EDGE_YOUTUBE, 1000, SERVER)), TLS_EDGE_YOUTUBE);
    // Done: the connection's later data passes again.
    let data = segments(b"application data", &[], 1000 + TLS_EDGE_YOUTUBE.len() as u32, SERVER);
    assert_eq!(dispatcher.dispatch(data[0].as_bytes(), true, 3, &counters, now), Dispatch::Full(3));

    // A request whose Host went out edited: its bytes sent again are
    // processed here, and rewritten as they went out.
    let request = segments(EDITED, &[], 3000, HTTP_SERVER);
    assert!(matches!(run(&pipeline, &request[0], now), Action::Emit { .. }));
    assert_eq!(dispatcher.dispatch(request[0].as_bytes(), true, 4, &counters, now), Dispatch::Urgent(4));
    let edited = b"GET / HTTP/1.1\r\nHost:blocked.test \r\nAccept: */*\r\n\r\n";
    carries(&sends(run(&pipeline, &request[0], now), &request[0]), edited, 3000, "sent again");

    // Neither the server's packets of those flows, nor other flows.
    let reply = from_server(&hello[0], 77, TcpFlags::ACK, b"data");
    for (job, (packet, outbound)) in [(&reply, false), (&flood, true)].into_iter().enumerate() {
        let job = 5 + job as u32;
        assert_eq!(dispatcher.dispatch(packet.as_bytes(), outbound, job, &counters, now), Dispatch::Full(job));
    }
    assert_eq!(counters.snapshot().queue_full, 3, "only what passed unprocessed");
}

/// A ServerHello record echoing `session` (RFC 8448's, with that
/// legacy_session_id_echo put in).
fn server_hello_echoing(session: &[u8]) -> Vec<u8> {
    let mut record = RFC8448_SERVER_HELLO.to_vec();
    let len = session.len() as u8;
    record.splice(43..44, std::iter::once(len).chain(session.iter().copied()));
    record[4] += len;
    record[8] += len;
    record
}

/// A segment from the server of the hello's flow.
fn from_server(original: &Packet, seq: u32, flags: u8, payload: &[u8]) -> Packet {
    TcpPacketBuilder::new(original.dst(), original.src())
        .seq(seq)
        .ack(original.tcp().unwrap().seq + original.payload().len() as u32)
        .ttl(52)
        .flags(TcpFlags(flags))
        .payload(payload.to_vec())
        .build()
}

/// The SYN-ACK that `original`, the client's first data segment, answers.
fn synack(original: &Packet, ttl: u8) -> Packet {
    let tcp = original.tcp().unwrap();
    TcpPacketBuilder::new(original.dst(), original.src())
        .seq(tcp.ack.wrapping_sub(1))
        .ack(tcp.seq)
        .ttl(ttl)
        .flags(TcpFlags(TcpFlags::SYN | TcpFlags::ACK))
        .build()
}

/// The SYN-ACK that `first`, the client's first data segment, answers,
/// from a Unix server (initial TTL 64, 12 hops), diverted: MD5-only fakes
/// may go to it once `first` confirms it.
fn see_unix_synack(pipeline: &Pipeline, first: &Packet) {
    let reply = synack(first, 64 - 12);
    assert!(matches!(pipeline.process(reply.as_bytes(), inbound(), Instant::now()), Action::Reinject));
}

fn session_of(payload: &[u8]) -> Vec<u8> {
    fastdpi_proto::tls::parse_client_hello(payload).unwrap().session_id.unwrap().as_bytes().to_vec()
}

#[test]
fn sniffed_packets_feed_the_policy() {
    let mut p = profile();
    p.auto.success_bytes = 0;
    let pipeline = pipeline_with(p, None);
    let events = pipeline.events.subscribe(16);
    let now = Instant::now();
    let original = hello("discord.com");
    let _ = run(&pipeline, &original, now);

    let answer =
        from_server(&original, 5_000_001, TcpFlags::ACK, &server_hello_echoing(&session_of(original.payload())));
    pipeline.on_sniffed(answer.as_bytes(), false, now);
    let success = events_of(&events, EventKind::Success);
    assert_eq!(success.len(), 1);
    assert_eq!(success[0].host.as_deref(), Some("discord.com"));
    assert_eq!(pipeline.policy.stats().successes, 1);
    pipeline.on_sniffed(&[1, 2, 3], false, now);
    pipeline.on_sniffed(&[1, 2, 3], true, now);
}

#[test]
fn synacks_take_the_ordered_path_and_set_the_fake_ttl() {
    let mut p = profile();
    p.tls.strategy = "fake disorder(2)".into();
    let pipeline = pipeline_with(p, None);
    let now = Instant::now();
    let original = hello("discord.com");
    let server = original.dst().ip();
    // The SYN-ACK is diverted: recorded, then re-injected unchanged, so the
    // client cannot send its hello before the distance is known.
    let reply = synack(&original, 111);
    assert!(matches!(pipeline.process(reply.as_bytes(), inbound(), now), Action::Reinject));
    assert_eq!(pipeline.policy.hops(server), None, "counted once the client answers it");
    let router = Router::new(4);
    assert_eq!(
        router.worker(reply.as_bytes(), false),
        router.worker(original.as_bytes(), true),
        "the SYN-ACK goes to the worker of its flow"
    );
    // The hello answers it, and is planned with the distance it gives.
    let packets = sent(run(&pipeline, &original, now));
    assert_eq!(pipeline.policy.hops(server), Some(17));
    let fake = packets.iter().find(|q| !is_real(q, &original)).unwrap();
    assert_eq!(fake.info().ttl, 10, "17 hops: GoodbyeDPI's auto-TTL caps at 10");
    // A SYN-ACK from an unknown distance leaves the estimate alone.
    let odd = synack(&hello("x.example"), 250);
    assert!(matches!(pipeline.process(odd.as_bytes(), inbound(), now), Action::Reinject));
}

#[test]
fn md5_only_fakes_go_only_to_servers_whose_synack_says_unix() {
    // The first connection to a server: its SYN-ACK is diverted and
    // recorded, the hello confirms it and is decided only then, so a Unix
    // server gets the MD5-only fake from the start. A Windows server, and
    // one whose SYN-ACK was not seen, gets the next level.
    let md5 = "fake(fooling=md5sig) split(1)";
    let mut p = profile();
    p.tls.strategy = md5.into();
    p.tls.fallback = vec!["fake(fooling=badseq) split(1)".into()];
    let pipeline = pipeline_with(p, None);
    let events = pipeline.events.subscribe(16);
    let now = Instant::now();
    let hello_to = |server: &str| {
        let mut p = hello("discord.com");
        p.set_dst(addr(server)).unwrap();
        p
    };
    for (server, synack_ttl, md5_only) in [
        ("162.159.135.232:443", Some(64 - 12), true),
        ("162.159.135.233:443", Some(128 - 17), false),
        ("162.159.135.234:443", None, false),
    ] {
        let original = hello_to(server);
        if let Some(ttl) = synack_ttl {
            let reply = synack(&original, ttl);
            assert!(matches!(pipeline.process(reply.as_bytes(), inbound(), now), Action::Reinject));
        }
        let packets = sent(run(&pipeline, &original, now));
        let fake = packets.iter().find(|q| !is_real(q, &original)).unwrap();
        let signed = fake.tcp().unwrap().header_len == 40;
        let desync = events_of(&events, EventKind::Desync);
        assert_eq!(desync.len(), 1, "{server}");
        let strategy = desync[0].strategy.clone().unwrap();
        assert_eq!((signed, strategy == md5), (md5_only, md5_only), "{server}: {strategy}");
    }
}

/// A plugin's strategy passes the same check as the policy's levels: an
/// MD5-only fake goes only to a server whose SYN-ACK says Unix. For any
/// other the policy's decision stands, and that is reported once.
#[test]
fn a_plugin_strategy_with_md5_only_fakes_goes_only_to_unix_servers() {
    let plugin = r#"
        return {
          name = "md5",
          on_connection = function() return { strategy = "fake(fooling=md5sig) split(1)" } end,
        }
    "#;
    let pipeline = pipeline_with(profile(), Some(plugin));
    let events = pipeline.events.subscribe(16);
    let now = Instant::now();
    for (i, (server, synack_ttl, md5_only)) in [
        ("162.159.135.232:443", Some(64 - 12), true),
        ("162.159.135.233:443", Some(128 - 17), false),
        ("162.159.135.234:443", None, false),
        ("162.159.135.235:443", Some(128 - 9), false),
    ]
    .into_iter()
    .enumerate()
    {
        let mut original = hello("discord.com");
        original.set_dst(addr(server)).unwrap();
        if let Some(ttl) = synack_ttl {
            let reply = synack(&original, ttl);
            assert!(matches!(pipeline.process(reply.as_bytes(), inbound(), now), Action::Reinject));
        }
        let packets = sent(run(&pipeline, &original, now));
        let fake = packets.iter().find(|q| !is_real(q, &original)).unwrap();
        let signed = fake.tcp().unwrap().header_len == 40;
        assert_eq!(signed, md5_only, "{server}");
        let warnings = events_of(&events, EventKind::PluginError);
        let expected = usize::from(i == 1);
        assert_eq!(warnings.len(), expected, "{server}: {warnings:?}");
        assert!(warnings.iter().all(|w| w.detail.contains("MD5")), "{warnings:?}");
    }
}

/// The tuner's candidate meets servers as a level of a chain would: an
/// MD5-only fake goes to a server whose SYN-ACK says Unix from its first
/// connection, while a Windows one (a control site such as
/// `www.office.com`) and one whose system is unknown get the hello
/// untouched. `run --strategy` forces it on every server.
#[test]
fn a_tuner_candidate_with_md5_only_fakes_goes_only_to_unix_servers() {
    let md5 = "fake(fooling=md5sig) split(1)";
    for (mode, forced) in [(OverrideMode::Gated, false), (OverrideMode::Forced, true)] {
        let pipeline = pipeline_with(profile(), None);
        pipeline.policy.set_override(Some(md5.parse().unwrap()), mode);
        let now = Instant::now();
        for (server, synack_ttl, unix) in [
            ("162.159.135.232:443", Some(64 - 12), true),
            ("162.159.135.233:443", Some(128 - 17), false),
            ("162.159.135.234:443", None, false),
            ("162.159.135.235:443", Some(255 - 9), false),
        ] {
            let mut original = hello("www.office.com");
            original.set_dst(addr(server)).unwrap();
            if let Some(ttl) = synack_ttl {
                let reply = synack(&original, ttl);
                assert!(matches!(pipeline.process(reply.as_bytes(), inbound(), now), Action::Reinject));
            }
            let action = run(&pipeline, &original, now);
            if unix || forced {
                let packets = sent(action);
                let fake = packets.iter().find(|q| !is_real(q, &original)).unwrap();
                assert_eq!(fake.tcp().unwrap().header_len, 40, "{server}: MD5-signed fake");
            } else {
                assert!(matches!(action, Action::Reinject), "{server} ({mode:?}): {action:?}");
            }
        }
    }
}

#[test]
fn forged_synacks_do_not_steer_the_fake_ttl() {
    let mut p = profile();
    p.tls.strategy = "fake disorder(2)".into();
    let pipeline = pipeline_with(p, None);
    let now = Instant::now();
    let original = hello("discord.com");
    let server = original.dst().ip();
    // Anyone can send a SYN-ACK in the server's name; this one claims the
    // server is one hop away, which would turn TTL fakes off.
    let mut forged = synack(&original, 63);
    forged.set_tcp_seq(0x1234_5678);
    forged.set_tcp_ack(0x0BAD_F00D);
    assert!(matches!(pipeline.process(forged.as_bytes(), inbound(), now), Action::Reinject));
    let packets = sent(run(&pipeline, &original, now));
    assert_eq!(pipeline.policy.hops(server), None, "the hello did not answer it");
    let fake = packets.iter().find(|q| !is_real(q, &original)).unwrap();
    assert_eq!(fake.info().ttl, 5, "the fallback TTL, as if no SYN-ACK had come");
    assert_ne!(fake.tcp().unwrap().seq, original.tcp().unwrap().seq, "a guessed TTL gets badseq");

    // A sniffed SYN-ACK goes the same way: a forged one is ignored, the
    // genuine one of the next connection counts once its hello answers it.
    let connection = |port: u16| {
        let mut p = hello("discord.com");
        p.set_src(SocketAddr::new(original.src().ip(), port)).unwrap();
        p
    };
    let (second, third) = (connection(50001), connection(50002));
    let mut forged = synack(&second, 63);
    forged.set_tcp_ack(1);
    pipeline.on_sniffed(forged.as_bytes(), false, now);
    let _ = run(&pipeline, &second, now);
    assert_eq!(pipeline.policy.hops(server), None);
    pipeline.on_sniffed(synack(&third, 111).as_bytes(), false, now);
    let _ = run(&pipeline, &third, now);
    assert_eq!(pipeline.policy.hops(server), Some(17));
}

#[test]
fn voice_fakes_use_the_hop_count_of_the_server_or_its_neighbours() {
    let mut p = profile();
    p.voice.enabled = true;
    let pipeline = pipeline_with(p, None);
    let now = Instant::now();
    let discovery = |dst: &str| {
        let mut payload = vec![0u8; 74];
        payload[..4].copy_from_slice(&[0x00, 0x01, 0x00, 0x46]);
        UdpPacketBuilder::new(addr("10.0.0.2:61000"), addr(dst)).ttl(128).payload(payload).build()
    };
    let fake_ttls = |packet: &Packet| -> Vec<u8> {
        let packets = sent(run(&pipeline, packet, now));
        packets.iter().filter(|q| q.payload() != packet.payload()).map(|q| q.info().ttl).collect()
    };
    // Nothing known about the voice server: the fallback TTL, 5, which
    // stops short of a DPI about 8 hops out.
    assert_eq!(fake_ttls(&discovery("66.22.196.10:50005")), [5; 6]);

    // A TLS connection to a neighbour (the voice gateway, say) 12 hops away.
    let mut gateway = hello("discord.com");
    gateway.set_dst(addr("66.22.196.20:443")).unwrap();
    pipeline.process(synack(&gateway, 116).as_bytes(), inbound(), now);
    let _ = run(&pipeline, &gateway, now);
    assert_eq!(pipeline.policy.hop_estimate("66.22.196.10".parse().unwrap()), (None, Some(12)));
    assert_eq!(fake_ttls(&discovery("66.22.196.10:50005")), [8; 6], "12 hops less a margin of 4");
    // The server's own address, when a TCP connection reached it, wins.
    assert_eq!(fake_ttls(&discovery("66.22.196.20:50005")), [8; 6]);
    // Another network learns nothing from it.
    assert_eq!(fake_ttls(&discovery("66.22.197.10:50005")), [5; 6]);
}

#[test]
fn a_fake_that_reached_the_server_lowers_the_next_fake_ttl() {
    let mut p = profile();
    p.tls.strategy = "fake disorder(2)".into();
    let pipeline = pipeline_with(p, None);
    let events = pipeline.events.subscribe(64);
    let now = Instant::now();
    let original = hello("discord.com");
    pipeline.process(synack(&original, 111).as_bytes(), inbound(), now);
    let packets = sent(run(&pipeline, &original, now));
    let fake = packets.iter().find(|q| !is_real(q, &original)).unwrap();
    assert_ne!(session_of(fake.payload()), session_of(original.payload()), "fakes get a fresh session id");

    // The server answers the fake: its ServerHello echoes the fake's id.
    let answer = from_server(&original, 5_000_001, TcpFlags::ACK, &server_hello_echoing(&session_of(fake.payload())));
    pipeline.on_sniffed(answer.as_bytes(), false, now);
    let failures = events_of(&events, EventKind::Failure);
    assert_eq!(failures.len(), 1);
    assert_eq!(failures[0].detail, "fake reached the server (ttl 10)");
    assert_eq!(pipeline.policy.hops(original.dst().ip()), Some(9));
    assert_eq!(pipeline.policy.stats().fakes_reached, 1);

    // The next connection's fake stays below the TTL that got through.
    let mut next = original.clone();
    next.set_src(addr("10.0.0.2:50001")).unwrap();
    let packets = sent(run(&pipeline, &next, now));
    let fake = packets.iter().find(|q| !is_real(q, &next)).unwrap();
    assert_eq!(fake.info().ttl, 5, "9 hops less a margin of 4");
}

#[test]
fn success_waits_for_the_servers_data() {
    let pipeline = pipeline_with(profile(), None);
    let events = pipeline.events.subscribe(64);
    let now = Instant::now();
    let original = hello("discord.com");
    let _ = run(&pipeline, &original, now);
    let real = session_of(original.payload());
    let answer = from_server(&original, 5_000_001, TcpFlags::ACK, &server_hello_echoing(&real));
    pipeline.on_sniffed(answer.as_bytes(), false, now);
    assert!(events_of(&events, EventKind::Success).is_empty(), "the ServerHello alone is not enough");
    // Sampled segments of the server's stream: only the far one counts.
    let threshold = Profile::default().auto.success_bytes;
    pipeline.on_sniffed(from_server(&original, 5_010_001, TcpFlags::ACK, &[0; 1400]).as_bytes(), false, now);
    assert!(events_of(&events, EventKind::Success).is_empty());
    let far = from_server(&original, 5_000_001 + threshold, TcpFlags::ACK | TcpFlags::PSH, &[0; 100]);
    pipeline.on_sniffed(far.as_bytes(), false, now);
    assert_eq!(events_of(&events, EventKind::Success).len(), 1);

    // Another connection freezes after ~16 KB.
    let mut frozen = original.clone();
    frozen.set_src(addr("10.0.0.2:50001")).unwrap();
    let _ = run(&pipeline, &frozen, now);
    let answer = from_server(&frozen, 9_000_001, TcpFlags::ACK, &server_hello_echoing(&real));
    pipeline.on_sniffed(answer.as_bytes(), false, now);
    pipeline.on_sniffed(from_server(&frozen, 9_014_001, TcpFlags::ACK, &[0; 1400]).as_bytes(), false, now);
    let later = now + pipeline.policy.options().stall_timeout;
    pipeline.report(pipeline.policy.tick(later));
    let failures = events_of(&events, EventKind::Failure);
    assert_eq!(failures.len(), 1);
    assert_eq!(failures[0].detail, "stalled after 15400 bytes");

    // A connection the client closes (an unused preconnect) is let go, and
    // so is one the server closes after a short answer: a short exchange
    // looks the same as a handshake a fake broke.
    for (port, outbound, ok) in [(50002u16, true, 0usize), (50003, false, 0)] {
        let mut conn = original.clone();
        conn.set_src(SocketAddr::new(addr(CLIENT).ip(), port)).unwrap();
        let _ = run(&pipeline, &conn, now);
        pipeline.on_sniffed(from_server(&conn, 1, TcpFlags::ACK, &server_hello_echoing(&real)).as_bytes(), false, now);
        let close = if outbound {
            TcpPacketBuilder::new(conn.src(), conn.dst()).flags(TcpFlags(TcpFlags::FIN | TcpFlags::ACK)).build()
        } else {
            from_server(&conn, 4000, TcpFlags::FIN | TcpFlags::ACK, &[])
        };
        pipeline.on_sniffed(close.as_bytes(), outbound, now);
        assert_eq!(events_of(&events, EventKind::Success).len(), ok, "port {port}");
    }
    pipeline.report(pipeline.policy.tick(later + Duration::from_secs(60)));
    assert!(events_of(&events, EventKind::Failure).is_empty());
}

#[test]
fn client_writes_tell_an_idle_connection_from_a_stalled_one() {
    let pipeline = pipeline_with(profile(), None);
    let events = pipeline.events.subscribe(64);
    let now = Instant::now();
    let original = hello("discord.com");
    let real = session_of(original.payload());
    let later = now + pipeline.policy.options().stall_timeout + Duration::from_secs(1);
    for (port, asks) in [(50010u16, false), (50011, true)] {
        let mut conn = original.clone();
        conn.set_src(SocketAddr::new(addr(CLIENT).ip(), port)).unwrap();
        let _ = run(&pipeline, &conn, now);
        // The server's flight ends a write: nothing is held up.
        let answer = from_server(&conn, 1, TcpFlags::ACK | TcpFlags::PSH, &server_hello_echoing(&real));
        pipeline.on_sniffed(answer.as_bytes(), false, now);
        if asks {
            // The client finishes its handshake and asks; no answer comes.
            let ask = TcpPacketBuilder::new(conn.src(), conn.dst())
                .seq(conn.tcp().unwrap().seq + conn.payload().len() as u32)
                .flags(TcpFlags(TcpFlags::ACK | TcpFlags::PSH))
                .payload(vec![0x17; 80])
                .build();
            pipeline.on_sniffed(ask.as_bytes(), true, now);
        }
    }
    pipeline.report(pipeline.policy.tick(later));
    let failures = events_of(&events, EventKind::Failure);
    assert_eq!(failures.len(), 1, "only the connection that asked and got nothing: {failures:?}");
    assert!(failures[0].detail.starts_with("stalled after"), "{failures:?}");
}

#[test]
fn a_plaintext_alert_from_the_server_is_a_failure() {
    let pipeline = pipeline_with(profile(), None);
    let events = pipeline.events.subscribe(64);
    let now = Instant::now();
    let original = hello("discord.com");
    let _ = run(&pipeline, &original, now);
    // A TLS 1.2 server answers with a session id of its own, then gives up
    // on the handshake: fatal decrypt_error, then FIN.
    let answer = from_server(&original, 1, TcpFlags::ACK | TcpFlags::PSH, &server_hello_echoing(&[0x77; 32]));
    pipeline.on_sniffed(answer.as_bytes(), false, now);
    let alert = [0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x33];
    let segment = from_server(&original, 4000, TcpFlags::ACK | TcpFlags::PSH | TcpFlags::FIN, &alert);
    pipeline.on_sniffed(segment.as_bytes(), false, now);
    let failures = events_of(&events, EventKind::Failure);
    assert_eq!(failures.len(), 1, "{failures:?}");
    assert!(failures[0].detail.starts_with("handshake alert from the server"), "{failures:?}");
}

#[test]
fn plaintext_tls_alerts_are_told_from_other_records() {
    use crate::pipeline::is_plain_tls_alert;
    assert!(is_plain_tls_alert(&[0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28]));
    assert!(is_plain_tls_alert(&[0x15, 0x03, 0x01, 0x00, 0x02, 0x02, 0x46, 0x17]), "more records may follow");
    // An encrypted alert (a TLS 1.2 close_notify) is longer.
    assert!(!is_plain_tls_alert(&[0x15, 0x03, 0x03, 0x00, 0x1a, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]));
    assert!(!is_plain_tls_alert(&[0x15, 0x03, 0x03, 0x00, 0x02, 0x02]), "cut short");
    assert!(!is_plain_tls_alert(&[0x17, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28]));
    assert!(!is_plain_tls_alert(&[0x15, 0x03, 0x05, 0x00, 0x02, 0x02, 0x28]));
    assert!(!is_plain_tls_alert(&[]));
}

#[test]
fn socket_events_fill_the_owner_table() {
    let pipeline = pipeline_with(profile(), None);
    let now = Instant::now();
    let data = fastdpi_windivert::SocketData {
        endpoint_id: 1,
        parent_endpoint_id: 0,
        process_id: 4242,
        local_addr: "10.0.0.2".parse().unwrap(),
        remote_addr: "1.1.1.1".parse().unwrap(),
        local_port: 50000,
        remote_port: 443,
        protocol: 6,
    };
    let local = data.local_addr;
    pipeline.on_socket(fastdpi_windivert::Event::SocketConnect, &data, now);
    assert_eq!(pipeline.owners.get(6, local, 50000, now), Some(4242));
    pipeline.on_socket(fastdpi_windivert::Event::SocketClose, &data, now);
    assert_eq!(pipeline.owners.get(6, local, 50000, now), None);
}

#[test]
fn socket_owners_are_told_apart_by_local_address_and_family() {
    // Two apps on the same port: one over IPv4, one over IPv6; two more on
    // another port, each bound to its own address. A packet goes to the
    // app of its own socket, so the right `scope.apps` rule applies.
    let pipeline = pipeline_with(profile(), None);
    let now = Instant::now();
    let ip = |s: &str| -> std::net::IpAddr { s.parse().unwrap() };
    let socket = |event, pid: u32, local: &str, port: u16, protocol: u8| {
        let data = fastdpi_windivert::SocketData {
            endpoint_id: u64::from(pid),
            parent_endpoint_id: 0,
            process_id: pid,
            local_addr: ip(local),
            remote_addr: ip("0.0.0.0"),
            local_port: port,
            remote_port: 0,
            protocol,
        };
        pipeline.on_socket(event, &data, now);
    };
    use fastdpi_windivert::Event::{SocketBind, SocketClose, SocketConnect};
    socket(SocketConnect, 1, "10.0.0.2", 50000, 6);
    socket(SocketConnect, 2, "2a02:6b8::2", 50000, 6);
    socket(SocketConnect, 3, "10.0.0.2", 50001, 6);
    socket(SocketConnect, 4, "192.168.1.5", 50001, 6);
    let owner = |local: &str, port: u16, protocol: u8| pipeline.owners.get(protocol, ip(local), port, now);
    assert_eq!(owner("10.0.0.2", 50000, 6), Some(1));
    assert_eq!(owner("2a02:6b8::2", 50000, 6), Some(2));
    assert_eq!(owner("10.0.0.2", 50001, 6), Some(3));
    assert_eq!(owner("192.168.1.5", 50001, 6), Some(4));
    assert_eq!(owner("10.0.0.3", 50001, 6), None, "no socket on that address: ask the system");
    assert_eq!(owner("::ffff:10.0.0.2", 50000, 6), Some(1), "an IPv4-mapped address is the IPv4 one");
    // A wildcard bind covers every address of its family, and only that.
    socket(SocketBind, 5, "0.0.0.0", 5353, 17);
    socket(SocketBind, 6, "::", 5353, 17);
    assert_eq!(owner("10.0.0.2", 5353, 17), Some(5));
    assert_eq!(owner("2a02:6b8::2", 5353, 17), Some(6));
    assert_eq!(owner("10.0.0.2", 5353, 6), None, "nor another protocol");
    // A socket of its own on an address wins over the wildcard.
    socket(SocketConnect, 7, "10.0.0.2", 5353, 17);
    assert_eq!(owner("10.0.0.2", 5353, 17), Some(7));
    assert_eq!(owner("192.168.1.5", 5353, 17), Some(5));
    // Closing one leaves the other family's alone.
    socket(SocketClose, 1, "10.0.0.2", 50000, 6);
    assert_eq!(owner("10.0.0.2", 50000, 6), None);
    assert_eq!(owner("2a02:6b8::2", 50000, 6), Some(2));
    // A connected socket closes under the address it was given; the
    // wildcard bind of the same process goes with it.
    socket(SocketBind, 8, "::", 50002, 6);
    socket(SocketConnect, 8, "2a02:6b8::2", 50002, 6);
    socket(SocketClose, 8, "2a02:6b8::2", 50002, 6);
    assert_eq!(owner("2a02:6b8::2", 50002, 6), None);
    assert_eq!(owner("2a02:6b8::3", 50002, 6), None);
}

#[test]
fn owner_table_expires_and_is_bounded() {
    let table = OwnerTable::new(4, Duration::from_secs(10));
    let now = Instant::now();
    let local: std::net::IpAddr = "10.0.0.2".parse().unwrap();
    for port in 0..10 {
        table.insert(17, local, port, u32::from(port), now + Duration::from_millis(u64::from(port)));
    }
    assert!(table.len() <= 4);
    assert_eq!(table.get(17, local, 9, now), Some(9));
    assert_eq!(table.get(17, local, 9, now + Duration::from_secs(20)), None);
    table.expire(now + Duration::from_secs(20));
    assert!(table.is_empty());
}

#[test]
fn guard_pauses_and_resumes_after_the_delay() {
    let mut guard = Guard::new(&["mygame.exe".into(), "vgc*".into()], Duration::from_secs(10));
    let t0 = Instant::now();
    let source = crate::guard::SystemProcesses;
    assert_eq!(guard.find([(1, "chrome.exe"), (2, "explorer.exe")], &source), None);
    assert_eq!(guard.find([(3, "MYGAME.exe")], &source).as_deref(), Some("MYGAME.exe"));
    assert_eq!(guard.find([(4, "vgc.exe")], &source).as_deref(), Some("vgc.exe"));
    assert_eq!(guard.update(None, t0), None);
    assert_eq!(guard.update(Some("vgc.exe".into()), t0), Some(GuardAction::Pause { process: "vgc.exe".into() }));
    assert_eq!(guard.update(Some("vgc.exe".into()), t0 + Duration::from_secs(5)), None);
    assert_eq!(guard.update(None, t0 + Duration::from_secs(10)), None, "delay counts from the last sighting");
    assert_eq!(guard.update(None, t0 + Duration::from_secs(15)), Some(GuardAction::Resume));
    assert!(!guard.is_paused());
}

#[test]
fn event_bus_is_lossy_and_drops_departed_subscribers() {
    let bus = EventBus::default();
    assert!(!bus.has_subscribers());
    let rx = bus.subscribe(2);
    for _ in 0..5 {
        bus.notice(EventKind::Enabled, "x");
    }
    assert_eq!(rx.try_iter().count(), 2, "bounded, extra events dropped");
    drop(rx);
    bus.notice(EventKind::Disabled, "y");
    assert!(!bus.has_subscribers());
}

#[test]
fn passive_dpi_option_needs_a_tcp_rule() {
    let mut p = Profile::default();
    p.advanced.drop_passive_dpi = true;
    assert!(p.validate().unwrap().iter().all(|w| !w.contains("drop-passive-dpi")));
    p.tls.enabled = false;
    p.http.enabled = false;
    assert!(p.validate().unwrap().iter().any(|w| w.contains("drop-passive-dpi")));
}

#[test]
fn pipeline_never_panics_on_random_input() {
    let mut p = profile();
    p.targets.lists.push("youtube".into());
    p.advanced.drop_passive_dpi = true;
    let pipeline = pipeline_with(p, None);
    let mut rng = fastdpi_packet::SplitMix64::new(3);
    let mut buf = [0u8; 2100];
    let bases = [
        hello("discord.com").into_bytes(),
        segments(TLS_EDGE_YOUTUBE, &[MSS], 7, SERVER)[0].as_bytes().to_vec(),
        segments(TLS_EDGE_YOUTUBE, &[MSS], 7, SERVER)[1].as_bytes().to_vec(),
        quic(QUIC_CHROME_GOOGLE_1).into_bytes(),
        quic(QUIC_CHROME_GOOGLE_2).into_bytes(),
    ];
    let now = Instant::now();
    for i in 0..5000u32 {
        let len = (rng.next_u64() % buf.len() as u64) as usize;
        if i % 2 == 0 {
            rng.fill(&mut buf[..len]);
            buf[0] = 0x45;
        } else {
            let base = &bases[(i as usize / 2) % bases.len()];
            let n = len.min(base.len());
            buf[..n].copy_from_slice(&base[..n]);
            let at = (rng.next_u64() as usize) % n.max(1);
            buf[at] ^= rng.next_u64() as u8;
        }
        let direction = if i % 3 == 0 { inbound() } else { outbound() };
        let t = now + Duration::from_millis(u64::from(i));
        let _ = pipeline.process(&buf[..len], direction, t);
        pipeline.on_sniffed(&buf[..len], false, t);
        if i % 100 == 0 {
            pipeline.expire(t, &mut |_| {});
            pipeline.expire_done(t);
        }
    }
    pipeline.flush(&mut |_| {});
    assert_eq!(pipeline.counters.panics.load(Ordering::Relaxed), 0);
}

#[test]
fn the_largest_ipv6_packets_are_planned_without_panics() {
    // An IPv6 packet can be 65575 bytes (the payload length leaves out the
    // header). Cutting one used to hit an `expect` in the packet crate.
    let pipeline = pipeline_with(profile(), None);
    let hello = hello("discord.com");
    let mut payload = hello.payload().to_vec();
    payload.resize(65535 - 20, 0);
    let big = TcpPacketBuilder::new(addr("[2001:db8::2]:50000"), addr("[2606:4700::1]:443"))
        .seq(1000)
        .ttl(128)
        .payload(payload.clone())
        .build();
    assert_eq!(big.len(), 65575);
    let packets = sent(run(&pipeline, &big, Instant::now()));
    assert_eq!(packets.len(), 2, "split; the fake is too long for badseq, so it is not sent");
    assert!(packets.iter().all(|p| p.len() <= big.len()));
    let real: Vec<u8> = packets.iter().filter(|p| is_real(p, &big)).flat_map(|p| p.payload().to_vec()).collect();
    assert_eq!(real, payload);
    assert_eq!(pipeline.counters.panics.load(Ordering::Relaxed), 0);
}

/// Every filter the engine can generate compiles with the real
/// `WinDivertHelperCompileFilter` (no driver or elevation needed).
#[cfg(windows)]
#[test]
#[ignore = "needs WinDivert.dll (set FASTDPI_WINDIVERT_DIR)"]
fn generated_filters_compile() {
    use fastdpi_windivert::{Layer, WinDivert};
    let wd = WinDivert::load(Some(&Paths::detect().driver_dir())).expect("WinDivert.dll");
    let paths = Paths::with_root(std::env::temp_dir().join("fastdpi-engine-tests-unused"));
    let mut everything = profile();
    everything.advanced.drop_passive_dpi = true;
    everything.voice.enabled = true;
    everything.dns.upstream_v6 = Some("[2a02:6b8::feed:ff]:1253".parse().unwrap());
    let mut tls_only = everything.clone();
    tls_only.http.enabled = false;
    let mut first_answer = Profile::default();
    first_answer.auto.success_bytes = 0;
    let mut http_only = Profile::default();
    http_only.tls.enabled = false;
    // As many DoH server addresses as a profile may have, in as many
    // groups (family and port) as they can make.
    let mut most_doh = everything.clone();
    most_doh.dns.mode = DnsMode::Doh;
    most_doh.dns.doh = (0..fastdpi_config::MAX_DOH_SERVERS)
        .map(|i| format!("https://doh{i}.example:{}/dns-query#192.0.2.{i},2001:db8::{i}", 8000 + i))
        .collect();
    let addrs: usize = most_doh.dns.doh_servers().iter().map(|s| s.addrs.len()).sum();
    assert_eq!(addrs, fastdpi_config::MAX_DOH_ADDRS);
    most_doh.validate().unwrap();
    for p in [Profile::default(), everything, tls_only, first_answer, http_only, most_doh] {
        let filters = CompiledProfile::compile(&p, &paths).unwrap().filters();
        wd.check_filter(&filters.divert, Layer::Network).unwrap_or_else(|e| panic!("{e}: {}", filters.divert));
        if let Some(sniff) = &filters.sniff {
            wd.check_filter(sniff, Layer::Network).unwrap();
        }
    }
}

#[test]
#[ignore = "needs Administrator and the WinDivert driver files"]
fn engine_starts_toggles_and_stops() {
    let paths = Paths::detect();
    let engine = crate::Engine::start(crate::EngineOptions::new(Profile::default(), paths)).unwrap();
    assert_eq!(engine.status().state, crate::EngineState::Running);
    engine.set_enabled(false).unwrap();
    assert_eq!(engine.status().state, crate::EngineState::Disabled);
    engine.set_enabled(true).unwrap();
    engine.reload(profile()).unwrap();
    engine.shutdown().unwrap();
    assert_eq!(engine.status().state, crate::EngineState::Stopped);
}

#[test]
fn decay_events_are_published() {
    use fastdpi_policy::DecayEvent;
    let pipeline = pipeline_with(profile(), None);
    let events = pipeline.events.subscribe(8);
    pipeline.report_decay(vec![
        DecayEvent::Deescalated { host: "discord.com".into(), from: 2, to: 1 },
        DecayEvent::Unlisted { host: "old.example".into() },
        DecayEvent::Forgotten { host: "gone.example".into(), stale: true },
        // Learned under a rule: the plain host, the rule in the detail.
        DecayEvent::Deescalated { host: "discord.com#discord".into(), from: 1, to: 0 },
        DecayEvent::Unlisted { host: "cdn.example#rules[2]".into() },
    ]);
    let got: Vec<(EventKind, Option<String>, String)> = events.try_iter().map(|e| (e.kind, e.host, e.detail)).collect();
    assert_eq!(
        got,
        [
            (EventKind::Deescalated, Some("discord.com".into()), "level 2 -> 1 after a quiet period".into()),
            (EventKind::Unlisted, Some("old.example".into()), "left the automatic host list".into()),
            (
                EventKind::Deescalated,
                Some("discord.com".into()),
                "level 1 -> 0 after a quiet period (rule discord)".into()
            ),
            (EventKind::Unlisted, Some("cdn.example".into()), "left the automatic host list (rule rules[2])".into()),
        ]
    );
}

#[test]
fn offload_placeholder_checksums_are_fixed_before_sending() {
    // With checksum offload Windows hands over outbound packets whose TCP
    // checksum the NIC has not filled in yet. Everything the engine sends is
    // marked "checksums valid", so the real packet must be repaired first.
    let mut p = profile();
    p.tls.strategy = "fake(fooling=badseq)".into();
    let pipeline = pipeline_with(p, None);
    let original = hello("discord.com");
    let mut bytes = original.as_bytes().to_vec();
    bytes[20 + 16] = 0;
    bytes[20 + 17] = 0;
    let offloaded = Packet::from_slice(&bytes).unwrap();
    assert!(!offloaded.verify_checksums());
    let packets = sent(run(&pipeline, &offloaded, Instant::now()));
    assert_eq!(packets.len(), 2, "fake + the real packet");
    assert_eq!(packets[1].payload(), original.payload());
    assert!(packets[1].verify_checksums(), "the real packet leaves with a valid checksum");
}

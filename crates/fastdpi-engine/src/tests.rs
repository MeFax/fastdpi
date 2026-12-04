use crate::dns::DnsRedirector;
use crate::events::EventBus;
use crate::flows::OwnerTable;
use crate::guard::{Guard, GuardAction};
use crate::pipeline::{Action, Pipeline, is_real};
use crate::{EngineEvent, EventKind};
use arc_swap::ArcSwapOption;
use fastdpi_config::{DnsMode, Paths, Profile, QuicAction};
use fastdpi_packet::{Packet, TcpFlags, TcpPacketBuilder, UdpPacketBuilder};
use fastdpi_plugin::{PluginHost, PluginLimits};
use fastdpi_policy::{CompiledProfile, LearnedStore, Policy, PolicyOptions};
use fastdpi_proto::tls::FakeClientHelloOptions;
use parking_lot::Mutex;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

fn addr(s: &str) -> SocketAddr {
    s.parse().unwrap()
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
        Arc::new(Mutex::new(host))
    });
    let dns = (profile.dns.mode == DnsMode::Redirect)
        .then(|| Arc::new(DnsRedirector::new(profile.dns.upstream, profile.dns.upstream_v6, Duration::from_secs(10))));
    Pipeline {
        policy,
        plugins: ArcSwapOption::new(plugins),
        dns: ArcSwapOption::new(dns),
        owners: OwnerTable::new(1024, Duration::from_secs(60)),
        names: fastdpi_sys::process::NameCache::new(Duration::from_secs(1), 16),
        track_pid: AtomicBool::new(false),
        counters: Default::default(),
        events: EventBus::default(),
    }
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

fn dns_query(name: &str, id: u16) -> Packet {
    UdpPacketBuilder::new(addr("10.0.0.2:53000"), addr("192.168.1.1:53"))
        .payload(fastdpi_proto::dns::build_query(id, name, 1))
        .build()
}

fn sent(action: Action) -> Vec<Packet> {
    match action {
        Action::Send(packets) => packets,
        other => panic!("expected Send, got {other:?}"),
    }
}

#[test]
fn targeted_tls_is_desynced_and_the_stream_survives() {
    let pipeline = pipeline_with(profile(), None);
    let events = pipeline.events.subscribe(16);
    let original = hello("discord.com");
    let packets = sent(pipeline.process(original.as_bytes(), true, Instant::now()));
    assert_eq!(packets.len(), 3, "fake + two segments");
    assert!(!is_real(&packets[0], &original));
    let mut stream = Vec::new();
    for p in packets.iter().filter(|p| is_real(p, &original)) {
        stream.extend_from_slice(p.payload());
    }
    assert_eq!(stream, original.payload());

    let stats = pipeline.counters.snapshot();
    assert_eq!((stats.diverted, stats.desynced, stats.fakes, stats.tls), (1, 1, 1, 1));
    let event: EngineEvent = events.try_recv().unwrap();
    assert_eq!(event.kind, EventKind::Desync);
    assert_eq!(event.host.as_deref(), Some("discord.com"));
    assert_eq!(event.protocol.as_deref(), Some("tls"));
    assert_eq!(event.strategy.as_deref(), Some("fake(fooling=badseq) split(1)"));
}

#[test]
fn untargeted_and_garbage_packets_are_reinjected() {
    let pipeline = pipeline_with(profile(), None);
    assert!(matches!(pipeline.process(hello("example.org").as_bytes(), true, Instant::now()), Action::Reinject));
    assert!(matches!(pipeline.process(&[0x45, 0, 0], true, Instant::now()), Action::Reinject));
    assert!(matches!(pipeline.process(&[], true, Instant::now()), Action::Reinject));
    let stats = pipeline.counters.snapshot();
    assert_eq!((stats.diverted, stats.passed, stats.desynced), (3, 1, 0));
}

#[test]
fn dns_queries_are_redirected_and_replies_restored() {
    let pipeline = pipeline_with(profile(), None);
    let now = Instant::now();
    let query = dns_query("discord.com", 0x1234);
    let redirected = sent(pipeline.process(query.as_bytes(), true, now));
    assert_eq!(redirected[0].dst(), addr("77.88.8.8:1253"));
    assert_eq!(redirected[0].src(), query.src());
    assert!(redirected[0].verify_checksums());

    // Not targeted and only-targets is on: untouched.
    assert!(matches!(pipeline.process(dns_query("example.org", 7).as_bytes(), true, now), Action::Reinject));

    // The upstream's reply gets the original server as its source again.
    let mut answer = fastdpi_proto::dns::build_query(0x1234, "discord.com", 1);
    answer[2] |= 0x80;
    let reply = UdpPacketBuilder::new(addr("77.88.8.8:1253"), addr("10.0.0.2:53000")).payload(answer).build();
    let restored = sent(pipeline.process(reply.as_bytes(), false, now));
    assert_eq!(restored[0].src(), addr("192.168.1.1:53"));
    assert!(restored[0].verify_checksums());
    // A second copy of the reply no longer matches anything.
    assert!(matches!(pipeline.process(reply.as_bytes(), false, now), Action::Reinject));
    assert_eq!(pipeline.counters.snapshot().dns_redirected, 1);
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
fn quic_initials_to_targets_are_dropped() {
    let mut p = profile();
    p.quic.action = QuicAction::Block;
    p.targets.all = true;
    let pipeline = pipeline_with(p, None);
    let initial = fastdpi_proto::quic::build_fake_initial(1250, 1);
    let packet = UdpPacketBuilder::new(addr("10.0.0.2:50000"), addr("142.250.1.1:443")).payload(initial).build();
    assert!(matches!(pipeline.process(packet.as_bytes(), true, Instant::now()), Action::Drop));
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
    let packets = sent(pipeline.process(hello("example.org").as_bytes(), true, now));
    assert_eq!(packets.len(), 2);
    assert!(packets[0].tcp().unwrap().seq > packets[1].tcp().unwrap().seq, "disorder");
    assert!(matches!(pipeline.process(hello("discord.com").as_bytes(), true, now), Action::Reinject));
    assert!(matches!(pipeline.process(hello("bad.example").as_bytes(), true, now), Action::Reinject));
    let kinds: Vec<EventKind> = events.try_iter().map(|e| e.kind).collect();
    assert!(kinds.contains(&EventKind::PluginError), "{kinds:?}");
}

#[test]
fn sniffed_packets_feed_the_policy() {
    let pipeline = pipeline_with(profile(), None);
    let events = pipeline.events.subscribe(16);
    let now = Instant::now();
    pipeline.process(hello("discord.com").as_bytes(), true, now);

    let synack = TcpPacketBuilder::new(addr("162.159.135.232:443"), addr("10.0.0.2:50001"))
        .flags(TcpFlags(TcpFlags::SYN | TcpFlags::ACK))
        .ttl(52)
        .build();
    pipeline.on_sniffed(synack.as_bytes(), now);
    assert_eq!(pipeline.policy.hops("162.159.135.232".parse().unwrap()), Some(12));

    let server_hello = TcpPacketBuilder::new(addr("162.159.135.232:443"), addr("10.0.0.2:50000"))
        .payload(vec![0x16, 0x03, 0x03, 0x00, 0x40, 0x02, 0x00, 0x00, 0x3c, 0x03, 0x03])
        .build();
    pipeline.on_sniffed(server_hello.as_bytes(), now);
    let success: Vec<EngineEvent> = events.try_iter().filter(|e| e.kind == EventKind::Success).collect();
    assert_eq!(success.len(), 1);
    assert_eq!(success[0].host.as_deref(), Some("discord.com"));
    assert_eq!(pipeline.policy.stats().successes, 1);
    pipeline.on_sniffed(&[1, 2, 3], now);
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
    pipeline.on_socket(fastdpi_windivert::Event::SocketConnect, &data, now);
    assert_eq!(pipeline.owners.get(6, 50000, now), Some(4242));
    pipeline.on_socket(fastdpi_windivert::Event::SocketClose, &data, now);
    assert_eq!(pipeline.owners.get(6, 50000, now), None);
}

#[test]
fn owner_table_expires_and_is_bounded() {
    let table = OwnerTable::new(4, Duration::from_secs(10));
    let now = Instant::now();
    for port in 0..10 {
        table.insert(17, port, u32::from(port), now + Duration::from_millis(u64::from(port)));
    }
    assert!(table.len() <= 4);
    assert_eq!(table.get(17, 9, now), Some(9));
    assert_eq!(table.get(17, 9, now + Duration::from_secs(20)), None);
    table.expire(now + Duration::from_secs(20));
    assert!(table.is_empty());
}

#[test]
fn guard_pauses_and_resumes_after_the_delay() {
    let mut guard = Guard::new(&["EasyAntiCheat.exe".into(), "vgc*".into()], Duration::from_secs(10));
    let t0 = Instant::now();
    assert_eq!(guard.find(["chrome.exe", "explorer.exe"]), None);
    assert_eq!(guard.find(["easyanticheat.EXE"]).as_deref(), Some("easyanticheat.EXE"));
    assert_eq!(guard.find(["vgc.exe"]).as_deref(), Some("vgc.exe"));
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

fn passive_profile(on: bool) -> Profile {
    let mut p = profile();
    p.advanced.drop_passive_dpi = on;
    p
}

const CLIENT: &str = "10.0.0.2:50000";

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
    let drop = |p: &Pipeline, packet: &Packet| matches!(p.process(packet.as_bytes(), false, now), Action::Drop);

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
    assert!(!matches!(on.process(&labelled, false, now), Action::Drop), "IPv6 with a flow label");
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
    pipeline.process(packet.as_bytes(), true, now);
    let from_server = |ip_id: u16| {
        TcpPacketBuilder::new(packet.dst(), packet.src()).flags(TcpFlags(TcpFlags::RST)).ip_id(ip_id).build()
    };
    pipeline.on_sniffed(from_server(3).as_bytes(), now);
    assert_eq!(pipeline.policy.stats().failures, 0, "dropped, so not the server's answer");
    pipeline.on_sniffed(from_server(0x5151).as_bytes(), now);
    assert_eq!(pipeline.policy.stats().failures, 1);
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
    let pipeline = pipeline_with(profile(), None);
    let mut rng = fastdpi_packet::SplitMix64::new(3);
    let mut buf = [0u8; 600];
    let base = hello("discord.com").into_bytes();
    for i in 0..5000 {
        let len = (rng.next_u64() % 600) as usize;
        if i % 2 == 0 {
            rng.fill(&mut buf[..len]);
            buf[0] = 0x45;
        } else {
            let n = len.min(base.len());
            buf[..n].copy_from_slice(&base[..n]);
            let at = (rng.next_u64() as usize) % n.max(1);
            buf[at] ^= rng.next_u64() as u8;
        }
        let _ = pipeline.process(&buf[..len], i % 3 != 0, Instant::now());
        pipeline.on_sniffed(&buf[..len], Instant::now());
    }
    assert_eq!(pipeline.counters.panics.load(Ordering::Relaxed), 0);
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

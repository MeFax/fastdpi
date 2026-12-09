//! Decisions on first-flight payloads recorded from real clients.
//!
//! The vectors are the ones `fastdpi-proto` is tested with (see
//! `crates/fastdpi-proto/tests/common/mod.rs` for how they were recorded).
//! Each payload goes through `fastdpi_proto::inspect`, exactly as the
//! engine does, and the result through `Policy::decide`, so these tests
//! catch disagreements between what the parsers report and what the policy
//! expects that hand-built `L7` values cannot.

use fastdpi_config::{Paths, Profile, QuicAction, StrategySpec};
use fastdpi_desync::{DesyncContext, Verdict};
use fastdpi_packet::{FlowKey, TcpPacketBuilder};
use fastdpi_policy::{
    CompiledProfile, Decision, LearnedStore, OutcomeKind, PacketMeta, PassReason, Policy, PolicyOptions, Signal,
};
use fastdpi_proto::{L7, Protocol, inspect, tls};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

macro_rules! capture {
    ($name:literal) => {
        include_bytes!(concat!("../../fastdpi-proto/tests/data/captures/", $name)).as_slice()
    };
}

/// Chrome: SNI at byte 133 of a 2015-byte hello.
const TLS_CHROME_DISCORD: &[u8] = capture!("tls_chrome_discord_com.bin");
/// Edge: SNI at byte 1467, past the first 1460-byte segment.
const TLS_EDGE_YOUTUBE: &[u8] = capture!("tls_edge_www_youtube_com.bin");
const TLS_SCHANNEL_GOOGLE: &[u8] = capture!("tls_schannel_www_google_com.bin");
const TLS_OPENSSL_IANA: &[u8] = capture!("tls_openssl_iana_org.bin");
const HTTP_CURL_IANA: &[u8] = capture!("http_curl_www_iana_org.bin");
/// Chrome and Edge HTTP/3: the SNI only appears once two Initials are
/// combined, so a single datagram carries none.
const QUIC_CHROME_GOOGLE_1: &[u8] = capture!("quic_chrome_www_google_com_1.bin");
const QUIC_EDGE_DISCORD_1: &[u8] = capture!("quic_edge_discord_com_1.bin");
const QUIC_EDGE_DISCORD_2: &[u8] = capture!("quic_edge_discord_com_2.bin");
/// Synthetic Initial with the SNI facebook.com in one packet.
const QUIC_SYNTH_FACEBOOK: &[u8] = capture!("quic_synthetic_long_cids.bin");
const DISCORD_IP_DISCOVERY: &[u8] = capture!("discord_ip_discovery.bin");
const STUN: &[u8] = capture!("stun_binding_request.bin");

/// First TCP segment of a hello that spans two (Ethernet MSS).
const MSS: usize = 1460;

const TCP: u8 = 6;
const UDP: u8 = 17;

fn policy(profile: Profile) -> Policy {
    let paths = Paths::with_root(std::env::temp_dir().join("fastdpi-policy-captures-unused"));
    let compiled = CompiledProfile::compile(&profile, &paths).unwrap();
    Policy::new(compiled, LearnedStore::in_memory(&profile.name), PolicyOptions::default())
}

struct Packet {
    flow: FlowKey,
    l7: L7,
}

/// Inspects `payload` as the engine does for an outbound packet from local
/// port `port` to `remote`.
fn packet(protocol: u8, port: u16, remote: &str, payload: &[u8]) -> Packet {
    let remote: SocketAddr = remote.parse().unwrap();
    let local = SocketAddr::from(([192, 168, 1, 20], port));
    let flow = FlowKey { protocol, local, remote };
    Packet { flow, l7: inspect(protocol, remote.port(), payload) }
}

fn decide(policy: &Policy, p: &Packet, now: Instant) -> Decision {
    let tcp_seq = (p.flow.protocol == TCP).then_some(1000);
    let meta = PacketMeta { flow: p.flow, tcp_seq, pid: Some(4242), app: Some("chrome.exe"), now };
    policy.decide(&meta, &p.l7)
}

fn strategy(d: &Decision) -> String {
    match d {
        Decision::Desync { strategy, .. } => strategy.to_string(),
        other => panic!("expected desync, got {other:?}"),
    }
}

/// A strategy from the profile as `Decision` displays it (defaults such as
/// `ttl=auto` are left out).
fn displayed(spec: &StrategySpec) -> String {
    spec.parse().unwrap().to_string()
}

fn pass_reason(d: &Decision) -> PassReason {
    match d {
        Decision::Pass(reason) => *reason,
        other => panic!("expected pass, got {other:?}"),
    }
}

fn host(d: &Decision) -> Option<&str> {
    match d {
        Decision::Desync { host, .. } | Decision::Drop { host } => host.as_deref(),
        Decision::Pass(_) => None,
    }
}

#[test]
fn tls_hellos_are_targeted_by_their_sni() {
    let policy = policy(Profile::default());
    let tls_strategy = displayed(&Profile::default().tls.strategy);
    let now = Instant::now();

    let chrome = packet(TCP, 50001, "162.159.137.232:443", TLS_CHROME_DISCORD);
    assert_eq!(chrome.l7.protocol(), Protocol::Tls);
    let d = decide(&policy, &chrome, now);
    assert_eq!((strategy(&d), host(&d)), (tls_strategy.clone(), Some("discord.com")));

    let edge = packet(TCP, 50002, "142.250.184.206:443", TLS_EDGE_YOUTUBE);
    let d = decide(&policy, &edge, now);
    assert_eq!((strategy(&d), host(&d)), (tls_strategy, Some("www.youtube.com")));

    // Not in the default lists: only observed for auto-hostlist.
    for (port, payload) in [(50003, TLS_SCHANNEL_GOOGLE), (50004, TLS_OPENSSL_IANA)] {
        let p = packet(TCP, port, "192.0.2.80:443", payload);
        assert_eq!(pass_reason(&decide(&policy, &p, now)), PassReason::Observing);
    }
}

#[test]
fn first_segment_without_sni_needs_an_ip_set() {
    let now = Instant::now();
    // Chrome put the SNI early: the first segment is enough.
    let chrome = packet(TCP, 50001, "162.159.137.232:443", &TLS_CHROME_DISCORD[..MSS]);
    let edge = packet(TCP, 50002, "142.250.184.206:443", &TLS_EDGE_YOUTUBE[..MSS]);
    assert!(matches!(&edge.l7, L7::Tls(hello) if hello.sni.is_none() && !hello.complete));

    let by_name = policy(Profile::default());
    assert_eq!(host(&decide(&by_name, &chrome, now)), Some("discord.com"));
    assert_eq!(pass_reason(&decide(&by_name, &edge, now)), PassReason::NoHost);

    let mut profile = Profile::default();
    profile.targets.ips = vec!["142.250.0.0/15".into()];
    let by_address = policy(profile);
    let d = decide(&by_address, &edge, now);
    assert!(matches!(&d, Decision::Desync { level: 0, host: None, .. }), "{d:?}");
    let elsewhere = packet(TCP, 50003, "192.0.2.80:443", &TLS_EDGE_YOUTUBE[..MSS]);
    assert_eq!(pass_reason(&decide(&by_address, &elsewhere, now)), PassReason::NoHost);
}

#[test]
fn browser_quic_initials_need_an_ip_set() {
    let now = Instant::now();
    let chrome = packet(UDP, 50010, "142.250.184.206:443", QUIC_CHROME_GOOGLE_1);
    let edge_1 = packet(UDP, 50011, "162.159.137.232:443", QUIC_EDGE_DISCORD_1);
    let edge_2 = packet(UDP, 50011, "162.159.137.232:443", QUIC_EDGE_DISCORD_2);
    for p in [&chrome, &edge_1, &edge_2] {
        assert!(matches!(&p.l7, L7::Quic(q) if q.sni.is_none()), "{:?}", p.l7);
    }

    // Default: QUIC to targeted hosts is blocked, but a nameless Initial
    // cannot be matched to discord.com by name.
    let by_name = policy(Profile::default());
    for p in [&chrome, &edge_1, &edge_2] {
        assert_eq!(pass_reason(&decide(&by_name, p, now)), PassReason::NoHost);
    }

    // With Discord's address in an IP set, both of its Initials are dropped
    // and the browser falls back to TCP, where the SNI is readable.
    let mut profile = Profile::default();
    profile.targets.ips = vec!["162.159.128.0/19".into()];
    let by_address = policy(profile);
    for p in [&edge_1, &edge_2] {
        assert!(matches!(decide(&by_address, p, now), Decision::Drop { host: None }));
    }
    assert_eq!(pass_reason(&decide(&by_address, &chrome, now)), PassReason::NoHost);

    // An Initial that does carry the SNI is matched by name.
    let mut profile = Profile::default();
    profile.targets.domains = vec!["facebook.com".into()];
    profile.quic.action = QuicAction::Desync;
    let facebook = packet(UDP, 50012, "157.240.0.35:443", QUIC_SYNTH_FACEBOOK);
    let d = decide(&policy(profile), &facebook, now);
    assert_eq!((strategy(&d), host(&d)), ("fake(repeat=6)".to_string(), Some("facebook.com")));
}

#[test]
fn http_request_and_block_page_feedback() {
    let mut profile = Profile::default();
    profile.targets.domains = vec!["iana.org".into()];
    let policy = policy(profile);
    let now = Instant::now();
    let p = packet(TCP, 50020, "192.0.43.8:80", HTTP_CURL_IANA);
    let d = decide(&policy, &p, now);
    assert_eq!((strategy(&d), host(&d)), (displayed(&Profile::default().http.strategy), Some("www.iana.org")));

    // An ordinary redirect to the https site is a success.
    let moved = Signal::HttpResponse { status: 301, location: Some("https://www.iana.org/".into()) };
    let out = policy.on_signal(&p.flow, moved, now);
    assert_eq!(out[0].kind, OutcomeKind::Success);

    // A redirect to an ISP stub page is a failure.
    let again = packet(TCP, 50021, "192.0.43.8:80", HTTP_CURL_IANA);
    decide(&policy, &again, now);
    let stub = Signal::HttpResponse { status: 302, location: Some("http://warning.rt.ru/?id=17".into()) };
    let out = policy.on_signal(&again.flow, stub, now);
    assert!(matches!(&out[0].kind, OutcomeKind::Failure { reason } if reason.contains("warning.rt.ru")), "{out:?}");
}

#[test]
fn retransmitted_real_hello_escalates() {
    let mut profile = Profile::default();
    profile.auto.fail_threshold = 1;
    let policy = policy(profile);
    let fallback = displayed(&Profile::default().tls.fallback[0]);
    let now = Instant::now();
    let p = packet(TCP, 50030, "162.159.137.232:443", TLS_CHROME_DISCORD);
    assert!(matches!(decide(&policy, &p, now), Decision::Desync { level: 0, .. }));
    // The same hello again on the same connection, twice: the first got
    // nowhere (once could be packet loss).
    let d = decide(&policy, &p, now + Duration::from_secs(1));
    assert!(matches!(&d, Decision::Desync { level: 0, .. }), "{d:?}");
    let d = decide(&policy, &p, now + Duration::from_secs(2));
    assert!(matches!(&d, Decision::Desync { level: 1, .. }), "{d:?}");
    assert_eq!(strategy(&d), fallback);
    let out = policy.tick(now + Duration::from_secs(2));
    assert!(out.iter().any(|o| o.kind == OutcomeKind::Escalated { from: 0, to: 1 } && o.host == "discord.com"));
    assert_eq!(policy.learned()[0].host, "discord.com");
}

#[test]
fn voice_payloads() {
    let mut profile = Profile::default();
    profile.voice.enabled = true;
    let voice = policy(profile);
    let voice_strategy = displayed(&Profile::default().voice.strategy);
    let now = Instant::now();
    let discovery = packet(UDP, 50040, "66.22.196.10:50003", DISCORD_IP_DISCOVERY);
    assert_eq!(discovery.l7, L7::DiscordVoice);
    assert_eq!(strategy(&decide(&voice, &discovery, now)), voice_strategy);
    let stun = packet(UDP, 50041, "66.22.196.10:50004", STUN);
    assert_eq!(stun.l7, L7::Stun);
    assert_eq!(strategy(&decide(&voice, &stun, now)), voice_strategy);
    // Voice is off by default.
    let default = policy(Profile::default());
    assert_eq!(pass_reason(&decide(&default, &discovery, now)), PassReason::RuleDisabled);
}

/// A TLS server (rustls) that accepts any name. Its certificate is a
/// placeholder: only its first flight is used.
fn tls_server() -> Arc<rustls::ServerConfig> {
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
    use rustls::sign::CertifiedKey;

    #[derive(Debug)]
    struct AnyName(Arc<CertifiedKey>);
    impl rustls::server::ResolvesServerCert for AnyName {
        fn resolve(&self, _: rustls::server::ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
            Some(self.0.clone())
        }
    }
    let rng = ring::rand::SystemRandom::new();
    let pkcs8 =
        ring::signature::EcdsaKeyPair::generate_pkcs8(&ring::signature::ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pkcs8.as_ref().to_vec()));
    let signer = rustls::crypto::ring::sign::any_supported_type(&key).unwrap();
    let certified = CertifiedKey::new(vec![CertificateDer::from(vec![0x30, 0x00])], signer);
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(AnyName(Arc::new(certified))));
    Arc::new(config)
}

/// The ServerHello signal the sniffer derives from what `server` answers to
/// the stream `wire`, and the answer's first segment length.
fn answer(server: &Arc<rustls::ServerConfig>, wire: &[u8]) -> (Signal, usize) {
    let mut conn = rustls::ServerConnection::new(server.clone()).unwrap();
    let mut reader = wire;
    while !reader.is_empty() && conn.read_tls(&mut reader).unwrap() > 0 {}
    conn.process_new_packets().unwrap();
    let mut out = Vec::new();
    while conn.wants_write() {
        conn.write_tls(&mut out).unwrap();
    }
    let hello = tls::parse_server_hello(&out).unwrap();
    (
        Signal::ServerHello {
            session_id: Some(hello.session_id),
            tls12: hello.selected_version.is_none_or(|v| v < 0x0304),
        },
        out.len().min(MSS),
    )
}

#[test]
fn a_fake_the_server_answers_is_recognised_by_its_session_id() {
    let policy = policy(Profile::default());
    let server = tls_server();
    let now = Instant::now();

    for (i, hello) in [TLS_CHROME_DISCORD, TLS_EDGE_YOUTUBE].into_iter().enumerate() {
        let remote = SocketAddr::from(([128, 116, 13, 3 + i as u8], 443));
        // The SYN-ACK came back over 17 hops, so ttl=auto sends the fake
        // with TTL 10. The way there is shorter, as for www.roblox.com in
        // the field.
        policy.record_synack_ttl(remote.ip(), 128 - 17);
        let p = packet(TCP, 50100 + i as u16, &remote.to_string(), hello);
        let Decision::Desync { strategy, .. } = decide(&policy, &p, now) else { panic!("targeted") };
        // Plan as the engine does, on the whole hello.
        let real = TcpPacketBuilder::new(p.flow.local, p.flow.remote).seq(1000).ack(1).ttl(128).payload(hello).build();
        let ctx = DesyncContext {
            hops: policy.hops(remote.ip()),
            fallback_ttl: 5,
            seed: 7 + i as u64,
            ..DesyncContext::default()
        };
        let plan = fastdpi_desync::plan_packet(&strategy, &real, &p.l7, &ctx);
        let Verdict::Replace(packets) = &plan.verdict else { panic!("desynced") };
        assert_eq!(plan.fakes.len(), 1, "{strategy}");
        assert_eq!(plan.fakes[0].ttl, Some(10), "{strategy}");
        policy.note_fakes(&p.flow, &plan.fakes);

        // The fake got through: the server answers it, not the real hello
        // that follows at the same sequence numbers.
        let fake = packets.iter().find(|q| q.info().ttl == 10).expect("the fake");
        let (echo, _) = answer(&server, fake.payload());
        let out = policy.on_signal(&p.flow, echo, now);
        assert!(
            matches!(&out[0].kind, OutcomeKind::Failure { reason } if reason == "fake reached the server (ttl 10)"),
            "{out:?}"
        );
        assert_eq!(policy.hops(remote.ip()), Some(9), "the next fake stays below TTL 10");
    }
    // With the lower estimate the next fake gets TTL 5 (9 hops, margin 4).
    let remote = SocketAddr::from(([128, 116, 13, 3], 443));
    let ctx = DesyncContext { hops: policy.hops(remote.ip()), fallback_ttl: 5, seed: 1, ..DesyncContext::default() };
    let p = packet(TCP, 50110, &remote.to_string(), TLS_CHROME_DISCORD);
    let real = TcpPacketBuilder::new(p.flow.local, p.flow.remote).seq(1).payload(TLS_CHROME_DISCORD).build();
    let strategy: fastdpi_desync::Strategy = Profile::default().tls.strategy.parse().unwrap();
    assert_eq!(fastdpi_desync::plan_packet(&strategy, &real, &p.l7, &ctx).fakes[0].ttl, Some(5));
}

#[test]
fn the_real_hello_answered_counts_once_enough_data_arrived() {
    let policy = policy(Profile::default());
    let server = tls_server();
    let now = Instant::now();
    let p = packet(TCP, 50120, "162.159.137.232:443", TLS_CHROME_DISCORD);
    assert!(matches!(decide(&policy, &p, now), Decision::Desync { .. }));
    let (echo, first) = answer(&server, TLS_CHROME_DISCORD);
    assert!(policy.on_signal(&p.flow, echo, now).is_empty(), "the ServerHello alone is not enough");
    let base = 7_000_000u32;
    assert!(
        policy
            .on_signal(&p.flow, Signal::Data { seq: base, len: first as u32, fin: false, push: true }, now)
            .is_empty()
    );
    let enough = Profile::default().auto.success_bytes;
    let out = policy.on_signal(&p.flow, Signal::Data { seq: base + enough, len: 1, fin: false, push: false }, now);
    assert_eq!(out[0].kind, OutcomeKind::Success);
}

#[test]
fn a_ttl_limited_md5_fake_that_reaches_the_server_only_lowers_its_ttl() {
    // `universal` starts every site no rule lists (Google here) on a fake with a low TTL and an MD5
    // signature. A Windows server takes MD5-signed segments, so when the TTL
    // gets too far (the way there is shorter than the way back) it answers
    // the fake. The estimate was too high, not the strategy wrong: the host
    // must stay on that level rather than escalate onto the MD5-only fake,
    // which breaks every such server (field test, December 2026).
    let paths = Paths::with_root(std::env::temp_dir().join("fastdpi-policy-captures-unused"));
    let universal = fastdpi_config::ProfileStore::new(paths).load("universal").unwrap();
    let first = displayed(&universal.tls.strategy);
    let policy = policy(universal);
    let server = tls_server();
    let now = Instant::now();
    let remote = SocketAddr::from(([128, 116, 13, 9], 443));
    policy.record_synack_ttl(remote.ip(), 128 - 17);

    // More answered fakes than `fail-threshold`, each with a lower TTL.
    for (i, (ttl, hops)) in [(10u8, 9u8), (5, 4), (2, 1)].into_iter().enumerate() {
        let p = packet(TCP, 50200 + i as u16, &remote.to_string(), TLS_SCHANNEL_GOOGLE);
        let d = decide(&policy, &p, now + Duration::from_secs(10 * i as u64));
        assert_eq!(strategy(&d), first, "still level 0");
        let Decision::Desync { strategy, .. } = d else { unreachable!() };
        let real = TcpPacketBuilder::new(p.flow.local, p.flow.remote)
            .seq(1000)
            .ack(1)
            .ttl(128)
            .payload(TLS_SCHANNEL_GOOGLE)
            .build();
        let ctx = DesyncContext {
            hops: policy.hops(remote.ip()),
            fallback_ttl: 5,
            seed: i as u64,
            ..DesyncContext::default()
        };
        let plan = fastdpi_desync::plan_packet(&strategy, &real, &p.l7, &ctx);
        let Verdict::Replace(packets) = &plan.verdict else { panic!("desynced") };
        assert_eq!(plan.fakes.len(), 1);
        assert_eq!(plan.fakes[0].ttl, Some(ttl), "TTL-limited, md5sig or not");
        policy.note_fakes(&p.flow, &plan.fakes);

        let fake = packets.iter().find(|q| q.info().ttl == ttl).expect("the fake");
        let (echo, _) = answer(&server, fake.payload());
        let out = policy.on_signal(&p.flow, echo, now + Duration::from_secs(10 * i as u64));
        assert_eq!(out.len(), 1, "a failure, no escalation: {out:?}");
        assert!(
            matches!(&out[0].kind, OutcomeKind::Failure { reason } if *reason == format!("fake reached the server (ttl {ttl})")),
            "{out:?}"
        );
        assert_eq!(policy.hops(remote.ip()), Some(hops));
    }
    assert!(policy.learned().iter().all(|e| e.level == 0), "{:?}", policy.learned());
}

#[test]
fn a_windows_server_gets_no_md5_only_fake_from_universal() {
    // Discord is on `universal`'s `known` rule, which starts on the MD5-only
    // fake: right for Discord's Linux front ends, but a server whose SYN-ACK
    // says Windows would take that fake as the hello, and so might one
    // whose system is not known (no confirmed SYN-ACK, or a front end
    // starting at TTL 255 with Windows behind it). They get the next level,
    // and nothing planned for them carries data Windows would accept other
    // than the real hello's.
    let paths = Paths::with_root(std::env::temp_dir().join("fastdpi-policy-captures-unused"));
    let universal = fastdpi_config::ProfileStore::new(paths).load("universal").unwrap();
    let policy = policy(universal);
    let now = Instant::now();
    let linux = SocketAddr::from(([203, 0, 113, 10], 443));
    let windows = SocketAddr::from(([203, 0, 113, 11], 443));
    let unseen = SocketAddr::from(([203, 0, 113, 12], 443));
    let gear = SocketAddr::from(([203, 0, 113, 13], 443));
    policy.record_synack_ttl(linux.ip(), 64 - 12);
    policy.record_synack_ttl(windows.ip(), 128 - 17);
    policy.record_synack_ttl(gear.ip(), 255 - 9);
    let servers = [(50300u16, linux, true), (50301, windows, false), (50302, unseen, false), (50303, gear, false)];
    for (port, remote, md5_only) in servers {
        let p = packet(TCP, port, &remote.to_string(), TLS_CHROME_DISCORD);
        let Decision::Desync { strategy, level, .. } = decide(&policy, &p, now) else { panic!("targeted") };
        assert_eq!((strategy.md5_only_fakes(), level), (md5_only, usize::from(!md5_only)), "{remote}: {strategy}");
        if md5_only {
            continue;
        }
        let real = TcpPacketBuilder::new(p.flow.local, p.flow.remote)
            .seq(1000)
            .ack(1)
            .ttl(128)
            .payload(TLS_CHROME_DISCORD)
            .build();
        let hops = policy.hops(remote.ip());
        let ctx = DesyncContext { hops, fallback_ttl: 5, seed: 3, ..DesyncContext::default() };
        let Verdict::Replace(packets) = fastdpi_desync::plan_packet(&strategy, &real, &p.l7, &ctx).verdict else {
            panic!("desynced")
        };
        // What a Windows stack accepts: it ignores the MD5 option.
        for q in &packets {
            let tcp = q.tcp().unwrap();
            let offset = tcp.seq.wrapping_sub(1000) as usize;
            if q.info().ttl > hops.unwrap_or(0)
                && q.verify_checksums()
                && tcp.flags.ack()
                && offset < TLS_CHROME_DISCORD.len()
            {
                assert_eq!(q.payload(), &TLS_CHROME_DISCORD[offset..offset + q.payload().len()], "{strategy}");
            }
        }
    }
}

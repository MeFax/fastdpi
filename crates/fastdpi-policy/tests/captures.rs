//! Decisions on first-flight payloads recorded from real clients.
//!
//! The vectors are the ones `fastdpi-proto` is tested with (see
//! `crates/fastdpi-proto/tests/common/mod.rs` for how they were recorded).
//! Each payload goes through `fastdpi_proto::inspect`, exactly as the
//! engine does, and the result through `Policy::decide`, so these tests
//! catch disagreements between what the parsers report and what the policy
//! expects that hand-built `L7` values cannot.

use fastdpi_config::{Paths, Profile, QuicAction, StrategySpec};
use fastdpi_packet::FlowKey;
use fastdpi_policy::{
    CompiledProfile, Decision, LearnedStore, OutcomeKind, PacketMeta, PassReason, Policy, PolicyOptions, Signal,
};
use fastdpi_proto::{L7, Protocol, inspect};
use std::net::SocketAddr;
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
    // The same hello again on the same connection: the first got nowhere.
    let d = decide(&policy, &p, now + Duration::from_secs(1));
    assert!(matches!(&d, Decision::Desync { level: 1, .. }), "{d:?}");
    assert_eq!(strategy(&d), fallback);
    let out = policy.tick(now + Duration::from_secs(1));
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

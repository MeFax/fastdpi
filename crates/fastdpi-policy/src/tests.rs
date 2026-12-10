use super::*;
use fastdpi_config::{AutoConfig, DnsMode, QuicAction, ScopeMode};
use fastdpi_proto::http::HttpRequestInfo;
use fastdpi_proto::quic::QuicInitialInfo;
use fastdpi_proto::tls::{ClientHelloInfo, SessionId, SniInfo};
use std::net::SocketAddr;

const SECOND: Duration = Duration::from_secs(1);

/// A ServerHello whose session id was not read.
const HELLO: Signal = Signal::ServerHello { session_id: None, tls12: false };

fn paths() -> Paths {
    Paths::with_root(std::env::temp_dir().join("fastdpi-policy-tests-unused"))
}

/// Default profile with a deterministic auto section and a short chain.
fn base_profile() -> Profile {
    let mut p = Profile::default();
    p.targets.lists = vec!["discord".into()];
    p.targets.domains = vec!["blocked.test".into()];
    p.targets.exclude = vec!["safe.blocked.test".into()];
    // The ServerHello alone is a success here; success-bytes has its own
    // tests.
    p.auto = AutoConfig {
        enabled: true,
        learn: true,
        fail_threshold: 2,
        window: 60,
        success_bytes: 0,
        ..AutoConfig::default()
    };
    p.tls.strategy = "split(1)".into();
    p.tls.fallback = vec!["disorder(1)".into(), "fake disorder(2)".into()];
    p
}

fn policy_with(profile: Profile) -> Policy {
    let compiled = CompiledProfile::compile(&profile, &paths()).unwrap();
    Policy::new(compiled, LearnedStore::in_memory(&profile.name), PolicyOptions::default())
}

fn tls(host: &str) -> L7 {
    L7::Tls(ClientHelloInfo {
        sni: Some(SniInfo { host: host.into(), offset: 127, len: host.len(), ext_offset: 118 }),
        complete: true,
        ..ClientHelloInfo::default()
    })
}

fn tls_without_sni() -> L7 {
    L7::Tls(ClientHelloInfo { complete: true, ..ClientHelloInfo::default() })
}

fn http(host: &str) -> L7 {
    L7::Http(HttpRequestInfo {
        method: "GET".into(),
        uri_offset: 4,
        host: Some(host.into()),
        host_line_offset: Some(16),
        host_value_offset: Some(22),
        host_value_len: host.len(),
        headers_end: None,
        target_host: None,
    })
}

/// HTTP/1.0 style request without a Host header.
fn http_without_host() -> L7 {
    L7::Http(HttpRequestInfo {
        method: "GET".into(),
        uri_offset: 4,
        host: None,
        host_line_offset: None,
        host_value_offset: None,
        host_value_len: 0,
        headers_end: None,
        target_host: None,
    })
}

fn quic(host: Option<&str>) -> L7 {
    L7::Quic(QuicInitialInfo {
        version: fastdpi_proto::quic::QUIC_V1,
        dcid: vec![1; 8],
        scid: vec![],
        sni: host.map(str::to_string),
        client_hello: None,
    })
}

fn flow(local_port: u16, remote: &str) -> FlowKey {
    FlowKey { protocol: 6, local: SocketAddr::from(([10, 0, 0, 2], local_port)), remote: remote.parse().unwrap() }
}

fn meta<'a>(flow: FlowKey, seq: u32, now: Instant) -> PacketMeta<'a> {
    PacketMeta { flow, tcp_seq: Some(seq), pid: Some(100), app: Some("chrome.exe"), now }
}

fn level_of(d: &Decision) -> Option<usize> {
    match d {
        Decision::Desync { level, .. } => Some(*level),
        _ => None,
    }
}

fn strategy_of(d: &Decision) -> String {
    match d {
        Decision::Desync { strategy, .. } => strategy.to_string(),
        other => panic!("expected desync, got {other:?}"),
    }
}

fn tls_strategy(text: &str) -> LearnedStrategy {
    LearnedStrategy { chain: RuleKind::Tls, text: text.into() }
}

fn pass_reason(d: &Decision) -> PassReason {
    match d {
        Decision::Pass(r) => *r,
        other => panic!("expected pass, got {other:?}"),
    }
}

/// Opens a connection to `host`, then lets it time out.
fn failing_connection(policy: &Policy, port: u16, host: &str, now: Instant) -> Vec<Outcome> {
    let d = policy.decide(&meta(flow(port, "203.0.113.5:443"), 1, now), &tls(host));
    assert!(!matches!(d, Decision::Drop { .. }));
    policy.tick(now + policy.options.handshake_timeout)
}

#[test]
fn policy_is_send_and_sync() {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<Policy>();
}

#[test]
fn targeting() {
    let policy = policy_with(base_profile());
    let now = Instant::now();
    let m = meta(flow(1000, "203.0.113.5:443"), 1, now);

    let d = policy.decide(&m, &tls("discord.com"));
    assert_eq!(strategy_of(&d), "split(1)");
    assert_eq!(level_of(&d), Some(0));
    assert!(matches!(&d, Decision::Desync { host: Some(h), .. } if &**h == "discord.com"));

    assert_eq!(strategy_of(&policy.decide(&m, &tls("cdn.discordapp.com"))), "split(1)");
    assert_eq!(strategy_of(&policy.decide(&m, &tls("www.blocked.test"))), "split(1)");
    assert_eq!(pass_reason(&policy.decide(&m, &tls("safe.blocked.test"))), PassReason::Excluded);
    assert_eq!(pass_reason(&policy.decide(&m, &tls("example.org"))), PassReason::Observing);
    assert_eq!(pass_reason(&policy.decide(&m, &tls_without_sni())), PassReason::NoHost);
    assert_eq!(pass_reason(&policy.decide(&m, &L7::Unknown)), PassReason::NoHost);
    let dns = L7::Dns(fastdpi_proto::dns::DnsQuestion {
        id: 1,
        flags: 0x100,
        qname: "discord.com".into(),
        qtype: 1,
        qclass: 1,
    });
    assert_eq!(pass_reason(&policy.decide(&m, &dns)), PassReason::RuleDisabled);

    let mut p = base_profile();
    p.targets.auto_hostlist = false;
    let policy = policy_with(p);
    assert_eq!(pass_reason(&policy.decide(&m, &tls("example.org"))), PassReason::NotTargeted);
}

#[test]
fn targets_all_reaches_hosts_without_a_name() {
    let mut p = base_profile();
    p.targets.all = true;
    let policy = policy_with(p);
    let m = meta(flow(1000, "203.0.113.5:443"), 1, Instant::now());
    assert_eq!(strategy_of(&policy.decide(&m, &tls("anything.example"))), "split(1)");
    assert_eq!(strategy_of(&policy.decide(&m, &tls_without_sni())), "split(1)");
    assert_eq!(pass_reason(&policy.decide(&m, &tls("safe.blocked.test"))), PassReason::Excluded);
}

#[test]
fn local_destinations_are_left_alone_unless_an_ip_set_names_them() {
    // `universal` targets everything: a LAN or VPN server must not get a
    // fake at full TTL (an MD5-signed one breaks a Windows server).
    let mut p = base_profile();
    p.targets.all = true;
    p.targets.ips = vec!["192.168.7.0/24".into()];
    let policy = policy_with(p);
    let now = Instant::now();
    let to = |port: u16, remote: &str| meta(flow(port, remote), 1, now);
    for (port, remote) in [
        (1, "192.168.1.10:443"),
        (2, "10.0.0.5:443"),
        (3, "172.20.1.1:443"),
        (4, "100.101.102.103:443"),
        (5, "169.254.3.4:443"),
        (6, "[fd12::1]:443"),
        (7, "[fe80::1]:443"),
    ] {
        let d = policy.decide(&to(port, remote), &tls("discord.com"));
        assert_eq!(pass_reason(&d), PassReason::LocalDestination, "{remote}");
    }
    assert_eq!(strategy_of(&policy.decide(&to(8, "192.168.7.9:443"), &tls("discord.com"))), "split(1)");
    assert_eq!(strategy_of(&policy.decide(&to(9, "100.128.0.1:443"), &tls("discord.com"))), "split(1)");
}

#[test]
fn ip_sets_target_connections_without_a_usable_name() {
    let mut p = base_profile();
    p.targets.ips = vec!["198.51.100.0/24".into(), "2001:db8::/32".into()];
    let policy = policy_with(p);
    let now = Instant::now();
    let to = |port: u16, remote: &str| meta(flow(port, remote), 1, now);

    // No SNI: only the address can tell.
    assert_eq!(strategy_of(&policy.decide(&to(1, "198.51.100.9:443"), &tls_without_sni())), "split(1)");
    assert_eq!(strategy_of(&policy.decide(&to(2, "[2001:db8::7]:443"), &tls_without_sni())), "split(1)");
    assert_eq!(pass_reason(&policy.decide(&to(3, "203.0.113.5:443"), &tls_without_sni())), PassReason::NoHost);

    // A name that matches no list (an ECH outer SNI) on a listed address.
    let d = policy.decide(&to(4, "198.51.100.9:443"), &tls("cloudflare-ech.com"));
    assert!(matches!(&d, Decision::Desync { level: 0, host: Some(h), .. } if &**h == "cloudflare-ech.com"));
    assert_eq!(
        pass_reason(&policy.decide(&to(5, "203.0.113.5:443"), &tls("cloudflare-ech.com"))),
        PassReason::Observing
    );
    // Exclusions keep priority.
    assert_eq!(
        pass_reason(&policy.decide(&to(6, "198.51.100.9:443"), &tls("safe.blocked.test"))),
        PassReason::Excluded
    );

    // HTTP, with and without a Host header.
    let http_strategy = Profile::default().http.strategy;
    assert_eq!(strategy_of(&policy.decide(&to(7, "198.51.100.9:80"), &http("plain.example"))), http_strategy.as_str());
    let no_host = http_without_host();
    assert_eq!(strategy_of(&policy.decide(&to(8, "198.51.100.9:80"), &no_host)), http_strategy.as_str());
    assert_eq!(pass_reason(&policy.decide(&to(9, "203.0.113.5:80"), &no_host)), PassReason::NoHost);

    // QUIC: the SNI is often in a later Initial.
    let udp = |remote: &str| PacketMeta {
        flow: FlowKey { protocol: 17, ..flow(10, remote) },
        tcp_seq: None,
        ..to(10, remote)
    };
    assert!(matches!(policy.decide(&udp("198.51.100.9:443"), &quic(None)), Decision::Drop { host: None }));
    assert!(matches!(policy.decide(&udp("[2001:db8::1]:443"), &quic(Some("unlisted.example"))), Decision::Drop { .. }));
    assert_eq!(pass_reason(&policy.decide(&udp("203.0.113.5:443"), &quic(None))), PassReason::NoHost);
    assert_eq!(
        pass_reason(&policy.decide(&udp("198.51.100.9:443"), &quic(Some("safe.blocked.test")))),
        PassReason::Excluded
    );
}

#[test]
fn hosts_reached_through_an_ip_set_still_learn() {
    let mut p = base_profile();
    p.targets.ips = vec!["198.51.100.0/24".into()];
    let policy = policy_with(p);
    let now = Instant::now();
    for port in 1..=2 {
        policy.decide(&meta(flow(port, "198.51.100.9:443"), 1, now), &tls("cloudflare-ech.com"));
    }
    let timeout = policy.options.handshake_timeout;
    let out = policy.tick(now + timeout);
    assert!(out.iter().any(|o| o.kind == OutcomeKind::Escalated { from: 0, to: 1 }), "{out:?}");
    let d = policy.decide(&meta(flow(3, "198.51.100.9:443"), 1, now + timeout + SECOND), &tls("cloudflare-ech.com"));
    assert_eq!(level_of(&d), Some(1));
}

#[test]
fn ip_list_files() {
    let dir = std::env::temp_dir().join(format!("fastdpi-policy-iplists-{}", std::process::id()));
    std::fs::create_dir_all(dir.join("lists")).unwrap();
    std::fs::write(dir.join("lists").join("voice.txt"), "# Discord media\n66.22.192.0/18\nbogus line\n").unwrap();
    let paths = Paths::with_root(&dir);
    let mut p = base_profile();
    p.targets.ip_lists = vec!["voice".into()];
    let compiled = CompiledProfile::compile(&p, &paths).unwrap();
    assert!(compiled.ips.contains("66.22.200.1".parse().unwrap()));
    assert!(!compiled.ips.contains("66.22.0.1".parse().unwrap()));

    p.targets.ip_lists = vec!["missing".into()];
    match CompiledProfile::compile(&p, &paths) {
        Err(PolicyError::IpList { name, .. }) => assert_eq!(name, "missing"),
        other => panic!("{other:?}"),
    }
    p.targets.ip_lists = vec![];
    p.targets.ips = vec!["198.51.100.0/33".into()];
    assert!(
        matches!(CompiledProfile::compile(&p, &paths), Err(PolicyError::Invalid(m)) if m.contains("targets.ips[0]"))
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn rules_and_ports() {
    let mut p = base_profile();
    p.http.enabled = false;
    let policy = policy_with(p);
    let now = Instant::now();
    assert_eq!(
        pass_reason(&policy.decide(&meta(flow(1, "203.0.113.5:8443"), 1, now), &tls("discord.com"))),
        PassReason::RuleDisabled
    );
    assert_eq!(
        pass_reason(&policy.decide(&meta(flow(1, "203.0.113.5:80"), 1, now), &http("discord.com"))),
        PassReason::RuleDisabled
    );
}

#[test]
fn http_rule_uses_its_own_chain() {
    let policy = policy_with(base_profile());
    let d = policy.decide(&meta(flow(1, "203.0.113.5:80"), 1, Instant::now()), &http("discord.com"));
    assert_eq!(strategy_of(&d), Profile::default().http.strategy.as_str());
}

#[test]
fn app_scope_and_pid_scope() {
    let mut p = base_profile();
    p.scope.mode = ScopeMode::Apps;
    p.scope.apps = vec!["Discord*".into()];
    let policy = policy_with(p);
    assert!(policy.profile().needs_process_info());
    let now = Instant::now();
    let base = meta(flow(1, "203.0.113.5:443"), 1, now);
    let discord = PacketMeta { app: Some("Discord.exe"), ..base };
    let unknown = PacketMeta { app: None, ..base };
    assert_eq!(pass_reason(&policy.decide(&base, &tls("discord.com"))), PassReason::OutOfScope);
    assert_eq!(pass_reason(&policy.decide(&unknown, &tls("discord.com"))), PassReason::OutOfScope);
    assert!(level_of(&policy.decide(&discord, &tls("discord.com"))).is_some());

    // The tuner's PID scope replaces the profile scope entirely.
    policy.set_pid_scope(Some(100));
    assert!(level_of(&policy.decide(&base, &tls("discord.com"))).is_some());
    let other_pid = PacketMeta { pid: Some(7), ..discord };
    assert_eq!(pass_reason(&policy.decide(&other_pid, &tls("discord.com"))), PassReason::OutOfScope);
    policy.set_pid_scope(None);
    assert_eq!(pass_reason(&policy.decide(&base, &tls("discord.com"))), PassReason::OutOfScope);
}

#[test]
fn escalation_after_threshold_failures() {
    let policy = policy_with(base_profile());
    let now = Instant::now();

    let first = failing_connection(&policy, 1, "discord.com", now);
    assert_eq!(first.len(), 1);
    assert!(matches!(&first[0].kind, OutcomeKind::Failure { reason } if reason.contains("timeout")));
    assert_eq!(first[0].strategy.as_deref(), Some("split(1)"));
    assert!(policy.learned().is_empty(), "a single failure stays in memory");

    let second = failing_connection(&policy, 2, "discord.com", now + SECOND);
    assert_eq!(second.last().unwrap().kind, OutcomeKind::Escalated { from: 0, to: 1 });
    let d = policy.decide(&meta(flow(3, "203.0.113.5:443"), 1, now + 2 * SECOND), &tls("discord.com"));
    assert_eq!((level_of(&d), strategy_of(&d).as_str()), (Some(1), "disorder(1)"));
    let learned = policy.learned();
    assert_eq!(learned.len(), 1);
    assert_eq!((learned[0].host.as_str(), learned[0].level, learned[0].auto_listed), ("discord.com", 1, false));

    // Two more failures reach the top of the chain (the probe connection
    // on port 3 never got an answer either and times out with port 4).
    let out = failing_connection(&policy, 4, "discord.com", now + 20 * SECOND);
    assert!(out.iter().any(|o| o.kind == OutcomeKind::Escalated { from: 1, to: 2 }), "{out:?}");
    failing_connection(&policy, 5, "discord.com", now + 21 * SECOND);
    assert_eq!(policy.learned()[0].level, 2);
    // The last level fails as well: every level has, so the host starts
    // over at level 0 rather than staying on a level that keeps failing
    // (it used to stay there until `learned --forget`).
    let out = failing_connection(&policy, 6, "discord.com", now + 40 * SECOND);
    assert!(out.iter().any(|o| o.kind == OutcomeKind::Escalated { from: 2, to: 0 }), "{out:?}");
    let out = failing_connection(&policy, 7, "discord.com", now + 41 * SECOND);
    assert!(out.iter().all(|o| !matches!(o.kind, OutcomeKind::Escalated { .. })));
    assert_eq!(policy.learned()[0].level, 0);
    let stats = policy.stats();
    assert_eq!((stats.failures, stats.escalations, stats.restarts, stats.learned_hosts), (7, 3, 1, 1));
}

/// Opens a connection to `host` that completes its handshake.
fn succeeding_connection(policy: &Policy, port: u16, host: &str, now: Instant) -> Decision {
    let f = flow(port, "203.0.113.5:443");
    let d = policy.decide(&meta(f, 1, now), &tls(host));
    policy.on_signal(&f, HELLO, now);
    d
}

const DAY: Duration = Duration::from_secs(86_400);
/// Longer than the maintenance interval, so the next tick applies decay.
const MINUTES: Duration = Duration::from_secs(120);

#[test]
fn levels_decay_and_one_failure_goes_straight_back() {
    let policy = policy_with(base_profile());
    let t = Instant::now();
    // Ten seconds apart: longer than `auto.dwell`.
    for port in 1..=4 {
        failing_connection(&policy, port, "discord.com", t + 10 * SECOND * u32::from(port));
    }
    assert_eq!(policy.learned()[0].level, 2);

    // A day of successes and no failures lowers the level by one.
    for port in 10..13 {
        assert_eq!(level_of(&succeeding_connection(&policy, port, "discord.com", t + 10 * SECOND)), Some(2));
    }
    policy.advance_clock(DAY + MINUTES);
    assert!(policy.tick(t + MINUTES).is_empty());
    assert_eq!(policy.take_decay_events(), [DecayEvent::Deescalated { host: "discord.com".into(), from: 2, to: 1 }]);
    assert!(policy.take_decay_events().is_empty(), "handed out once");
    assert_eq!(policy.stats().deescalations, 1);
    assert_eq!(policy.learned()[0].strategy, Some(tls_strategy("disorder(1)")), "the lower level's strategy");
    let d = succeeding_connection(&policy, 20, "discord.com", t + MINUTES);
    assert_eq!((level_of(&d), strategy_of(&d).as_str()), (Some(1), "disorder(1)"));

    // One failure at the lower level (the threshold is two) goes back.
    let out = failing_connection(&policy, 21, "discord.com", t + 2 * MINUTES);
    assert_eq!(out.last().unwrap().kind, OutcomeKind::Escalated { from: 1, to: 2 }, "{out:?}");
    assert_eq!(level_of(&succeeding_connection(&policy, 22, "discord.com", t + 2 * MINUTES)), Some(2));
    let (_, state) = policy.learned_detailed().pop().unwrap();
    assert_eq!((state.backoff, state.proven), (1, None));

    // The failed probe doubles the wait: one day is not enough any more.
    for port in 23..26 {
        succeeding_connection(&policy, port, "discord.com", t + 2 * MINUTES);
    }
    policy.advance_clock(DAY + MINUTES);
    policy.tick(t + 4 * MINUTES);
    assert!(policy.take_decay_events().is_empty());
    assert_eq!(policy.learned()[0].level, 2);
    policy.advance_clock(DAY);
    policy.tick(t + 6 * MINUTES);
    assert_eq!(policy.take_decay_events().len(), 1);
    assert_eq!(policy.learned()[0].level, 1);
}

#[test]
fn auto_listed_hosts_expire_and_return_on_one_failure() {
    let policy = policy_with(base_profile());
    let t = Instant::now();
    let host = "newly-blocked.example";
    failing_connection(&policy, 1, host, t);
    let out = failing_connection(&policy, 2, host, t + SECOND);
    assert_eq!(out.last().unwrap().kind, OutcomeKind::AutoListed);
    assert_eq!(level_of(&succeeding_connection(&policy, 3, host, t + 2 * SECOND)), Some(0));

    // 30 days without failures: off the automatic list.
    policy.advance_clock(30 * DAY + MINUTES);
    policy.tick(t + MINUTES);
    assert_eq!(policy.take_decay_events(), [DecayEvent::Unlisted { host: host.into() }]);
    assert_eq!(policy.stats().auto_listed, 0);
    assert_eq!(pass_reason(&succeeding_connection(&policy, 4, host, t + MINUTES)), PassReason::Observing);

    // Still blocked: a single failure lists it again, while other hosts
    // still need two.
    let out = failing_connection(&policy, 5, "other.example", t + 2 * MINUTES);
    assert!(out.iter().all(|o| o.kind != OutcomeKind::AutoListed), "{out:?}");
    let stale = flow(8, "203.0.113.5:443");
    policy.decide(&meta(stale, 1, t + 2 * MINUTES + SECOND), &tls(host));
    let out = failing_connection(&policy, 6, host, t + 2 * MINUTES);
    assert_eq!(out.last().unwrap().kind, OutcomeKind::AutoListed, "{out:?}");
    // A connection started before it was listed again fails after: its
    // hello, sent again (desynced now), then its timeout do not escalate
    // it. (One retransmission is no failure of its own.)
    let resent = t + 2 * MINUTES + policy.options.handshake_timeout + SECOND;
    assert_eq!(level_of(&policy.decide(&meta(stale, 1, resent), &tls(host))), Some(0));
    let out = policy.tick(resent + policy.options.handshake_timeout);
    assert_eq!(out.len(), 1, "{out:?}");
    assert!(escalations(&out).is_empty(), "{out:?}");
    assert_eq!(level_of(&succeeding_connection(&policy, 7, host, t + 3 * MINUTES)), Some(0));
    let (_, state) = policy.learned_detailed().into_iter().find(|(e, _)| e.host == host).unwrap();
    assert_eq!((state.was_listed, state.backoff), (false, 1));
}

#[test]
fn unseen_hosts_are_forgotten() {
    let policy = policy_with(base_profile());
    let t = Instant::now();
    failing_connection(&policy, 1, "discord.com", t);
    failing_connection(&policy, 2, "discord.com", t + SECOND);
    assert_eq!(policy.learned().len(), 1);
    policy.advance_clock(89 * DAY);
    policy.tick(t + MINUTES);
    assert_eq!(policy.learned().len(), 1);
    policy.advance_clock(DAY);
    policy.tick(t + 2 * MINUTES);
    assert!(policy.learned().is_empty());
    assert_eq!(policy.take_decay_events(), [DecayEvent::Forgotten { host: "discord.com".into(), stale: true }]);
    assert_eq!(policy.stats().forgotten, 1);
}

#[test]
fn decay_can_be_turned_off() {
    let mut p = base_profile();
    p.auto.decay_after = 0;
    p.auto.hostlist_expire = 0;
    p.auto.forget_after = 0;
    let policy = policy_with(p);
    let t = Instant::now();
    failing_connection(&policy, 1, "discord.com", t);
    failing_connection(&policy, 2, "discord.com", t + SECOND);
    for port in 3..10 {
        succeeding_connection(&policy, port, "discord.com", t + 2 * SECOND);
    }
    policy.advance_clock(1000 * DAY);
    policy.tick(t + MINUTES);
    assert!(policy.take_decay_events().is_empty());
    assert_eq!(policy.learned()[0].level, 1);
}

#[test]
fn concurrent_failures_at_an_old_level_do_not_escalate_twice() {
    let policy = policy_with(base_profile());
    let now = Instant::now();
    // A browser opens four connections at level 0; all of them stall.
    for port in 1..=4 {
        policy.decide(&meta(flow(port, "203.0.113.5:443"), 1, now), &tls("discord.com"));
    }
    let outcomes = policy.tick(now + policy.options.handshake_timeout);
    let escalations: Vec<_> = outcomes.iter().filter(|o| matches!(o.kind, OutcomeKind::Escalated { .. })).collect();
    assert_eq!(escalations.len(), 1, "{outcomes:?}");
    assert_eq!(policy.learned()[0].level, 1);
}

#[test]
fn failures_outside_the_window_do_not_add_up() {
    let policy = policy_with(base_profile());
    let now = Instant::now();
    failing_connection(&policy, 1, "discord.com", now);
    let out = failing_connection(&policy, 2, "discord.com", now + 120 * SECOND);
    assert!(out.iter().all(|o| !matches!(o.kind, OutcomeKind::Escalated { .. })));
}

#[test]
fn success_resets_the_failure_count() {
    let policy = policy_with(base_profile());
    let now = Instant::now();
    failing_connection(&policy, 1, "discord.com", now);
    let f = flow(2, "203.0.113.5:443");
    policy.decide(&meta(f, 1, now), &tls("discord.com"));
    let out = policy.on_signal(&f, HELLO, now + SECOND);
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].kind, OutcomeKind::Success);
    assert!(policy.on_signal(&f, HELLO, now + SECOND).is_empty(), "counted once");
    let out = failing_connection(&policy, 3, "discord.com", now + 2 * SECOND);
    assert!(out.iter().all(|o| !matches!(o.kind, OutcomeKind::Escalated { .. })));
    assert_eq!(policy.stats().successes, 1);
}

#[test]
fn a_second_retransmission_counts_once_and_escalates_immediately() {
    let mut p = base_profile();
    p.auto.fail_threshold = 1;
    let policy = policy_with(p);
    let now = Instant::now();
    let f = flow(1, "203.0.113.5:443");
    assert_eq!(level_of(&policy.decide(&meta(f, 1000, now), &tls("discord.com"))), Some(0));
    // Same seq again: the first ClientHello went unanswered. Once may be
    // packet loss.
    let d = policy.decide(&meta(f, 1000, now + SECOND), &tls("discord.com"));
    assert_eq!(level_of(&d), Some(0), "one retransmission is no evidence");
    // Twice is not: the new level is used right away.
    let d = policy.decide(&meta(f, 1000, now + 2 * SECOND), &tls("discord.com"));
    assert_eq!(level_of(&d), Some(1), "new level used right away");
    // The connection started at level 0, where the DPI may have flagged it:
    // its hello failing again at level 1 says nothing about level 1. (It
    // used to count, and a burst of such retransmissions climbed a whole
    // chain within a second.)
    for t in [7, 9] {
        let d = policy.decide(&meta(f, 1000, now + t * SECOND), &tls("discord.com"));
        assert_eq!(level_of(&d), Some(1), "a retransmission of an older connection does not escalate");
    }
    let pending = policy.tick(now + 9 * SECOND);
    assert_eq!(pending.iter().filter(|o| matches!(o.kind, OutcomeKind::Failure { .. })).count(), 2);
    assert_eq!(pending.iter().filter(|o| matches!(o.kind, OutcomeKind::Escalated { .. })).count(), 1);
    // A connection started at level 1 is evidence about level 1.
    let g = flow(2, "203.0.113.5:443");
    assert_eq!(level_of(&policy.decide(&meta(g, 1, now + 10 * SECOND), &tls("discord.com"))), Some(1));
    policy.decide(&meta(g, 1, now + 11 * SECOND), &tls("discord.com"));
    let d = policy.decide(&meta(g, 1, now + 12 * SECOND), &tls("discord.com"));
    assert_eq!(level_of(&d), Some(2), "{d:?}");

    // A different seq on the same flow is a continuation, not a failure.
    let h = flow(3, "203.0.113.5:443");
    policy.forget(None);
    policy.decide(&meta(h, 1, now), &tls("discord.com"));
    policy.decide(&meta(h, 500, now), &tls("discord.com"));
    policy.decide(&meta(h, 501, now), &tls("discord.com"));
    assert_eq!(policy.stats().failures, 3);
}

#[test]
fn a_single_retransmission_neither_lists_nor_escalates_a_host() {
    // Lossy Wi-Fi: now and then a hello is lost and sent again, then
    // answered. Two such connections within `auto.window` used to auto-list
    // a site nobody blocks (and escalate a targeted one).
    let policy = policy_with(base_profile());
    let now = Instant::now();
    for (i, host) in ["fine.example", "fine.example", "discord.com", "discord.com"].into_iter().enumerate() {
        let t = now + SECOND * (3 * i as u32);
        let f = flow(10 + i as u16, "203.0.113.5:443");
        policy.decide(&meta(f, 1, t), &tls(host));
        policy.decide(&meta(f, 1, t + SECOND), &tls(host));
        assert!(policy.tick(t + SECOND).is_empty());
        let out = policy.on_signal(&f, HELLO, t + 2 * SECOND);
        assert!(out.iter().all(|o| matches!(o.kind, OutcomeKind::Success)), "{out:?}");
    }
    assert_eq!(policy.stats().failures, 0);
    assert_eq!(policy.stats().auto_listed, 0);
    assert!(policy.learned().iter().all(|e| e.level == 0 && !e.auto_listed), "{:?}", policy.learned());

    // A hello a DPI drops is sent again and again: twice is a failure, and
    // two such connections list the host, as two timeouts do.
    let mut out = Vec::new();
    for (i, port) in [20u16, 21].into_iter().enumerate() {
        let t = now + 20 * SECOND + SECOND * (3 * i as u32);
        let f = flow(port, "203.0.113.6:443");
        for k in 0..3 {
            policy.decide(&meta(f, 1, t + SECOND * k), &tls("newly-blocked.example"));
        }
        out.extend(policy.tick(t + 2 * SECOND));
    }
    assert_eq!(out.iter().filter(|o| matches!(o.kind, OutcomeKind::Failure { .. })).count(), 2, "{out:?}");
    assert_eq!(out.last().unwrap().kind, OutcomeKind::AutoListed);
}

#[test]
fn retransmission_is_ignored_when_configured() {
    let mut p = base_profile();
    p.auto.fail_threshold = 1;
    p.auto.retransmit_is_failure = false;
    let policy = policy_with(p);
    let f = flow(1, "203.0.113.5:443");
    let now = Instant::now();
    policy.decide(&meta(f, 1, now), &tls("discord.com"));
    assert_eq!(level_of(&policy.decide(&meta(f, 1, now), &tls("discord.com"))), Some(0));
}

#[test]
fn auto_hostlist_learns_blocked_sites() {
    let policy = policy_with(base_profile());
    let now = Instant::now();
    let out = failing_connection(&policy, 1, "newly-blocked.example", now);
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].strategy, None, "only observed");
    let out = failing_connection(&policy, 2, "newly-blocked.example", now + SECOND);
    assert_eq!(out.last().unwrap().kind, OutcomeKind::AutoListed);
    let d = policy.decide(&meta(flow(3, "203.0.113.5:443"), 1, now + 2 * SECOND), &tls("newly-blocked.example"));
    assert_eq!(level_of(&d), Some(0));
    assert_eq!(policy.stats().auto_listed, 1);
    // A working, observed site is never listed.
    let f = flow(4, "203.0.113.6:443");
    policy.decide(&meta(f, 1, now), &tls("fine.example"));
    assert!(policy.on_signal(&f, HELLO, now).is_empty());
    assert_eq!(policy.stats().learned_hosts, 1);
}

/// A captive portal or a dead uplink fails every site at once. With
/// `targets.all` (`universal`) that would escalate every site contacted:
/// learning holds instead, until sites work again.
#[test]
fn a_broad_outage_holds_learning_until_sites_work_again() {
    let mut p = base_profile();
    p.targets.all = true;
    let policy = policy_with(p);
    let t = Instant::now();
    let site = |i: u16| format!("www.site{i}.example");
    for i in 0..8u16 {
        assert!(escalations(&failing_connection(&policy, i, &site(i), t + SECOND * u32::from(i))).is_empty());
    }
    let stats = policy.stats();
    assert!(stats.learning_held && stats.outages == 1, "{stats:?}");
    // Every site failing again: reported, but nothing escalates or is kept.
    for i in 0..8u16 {
        let out = failing_connection(&policy, 100 + i, &site(i), t + SECOND * u32::from(10 + i));
        assert!(matches!(out[0].kind, OutcomeKind::Failure { .. }) && escalations(&out).is_empty(), "{out:?}");
    }
    assert!(policy.learned().is_empty());
    assert_eq!(policy.stats().outages, 1, "one outage, logged once");

    // Three sites work again: learning resumes.
    for i in 0..3u16 {
        succeeding_connection(&policy, 200 + i, &format!("ok{i}.example"), t + 30 * SECOND);
    }
    assert!(!policy.stats().learning_held);
    assert_eq!(escalations(&two_failures(&policy, 300, &site(0), t + 45 * SECOND)), [(0, 1)]);
}

/// The hold also ends on its own once failures stop for a while (the
/// uplink came back, and nothing was tried yet).
#[test]
fn an_outage_hold_ends_after_a_quiet_cooldown() {
    let mut p = base_profile();
    p.targets.all = true;
    let policy = policy_with(p);
    let t = Instant::now();
    for i in 0..8u16 {
        failing_connection(&policy, i, &format!("site{i}.example"), t);
    }
    assert!(policy.stats().learning_held);
    policy.tick(t + 30 * SECOND);
    assert!(policy.stats().learning_held);
    policy.tick(t + policy.options.handshake_timeout + outage::COOLDOWN);
    assert!(!policy.stats().learning_held);
    assert_eq!(escalations(&two_failures(&policy, 100, "site0.example", t + 90 * SECOND)), [(0, 1)]);
}

/// Censorship: a few blocked sites fail while the rest of the page works.
/// That must never pass for an outage.
#[test]
fn blocked_sites_failing_among_working_ones_are_no_outage() {
    let mut p = base_profile();
    p.targets.all = true;
    let policy = policy_with(p);
    let t = Instant::now();
    for i in 0..3u16 {
        succeeding_connection(&policy, i, &format!("cdn{i}.example"), t);
    }
    for i in 0..8u16 {
        let out = two_failures(&policy, 100 + 2 * i, &format!("blocked{i}.example"), t + SECOND * u32::from(i));
        assert_eq!(escalations(&out), [(0, 1)], "blocked{i}");
    }
    let stats = policy.stats();
    assert!(!stats.learning_held && stats.outages == 0, "{stats:?}");
}

/// `www.site{i}.example`: a site of its own for each `i`.
fn site(i: u16) -> String {
    format!("www.site{i}.example")
}

/// An outage shows only once 8 sites failed: under `universal`
/// (`targets.all`, `fail-threshold = 2`) a captive portal that resets TLS
/// escalated the first 7 before it did. Those changes were the outage's:
/// the hold undoes them, restoring every entry exactly as it was (its
/// strategy pin and decay state included). What was learned before the
/// outage's window stays.
#[test]
fn an_outage_undoes_the_escalations_it_caused_before_it_showed() {
    let universal = builtin_profile("universal");
    let chain = tls_chain(&universal, None);
    let mut store = LearnedStore::in_memory("universal");
    // On probation at level 1, lowered from 3: its first failure goes
    // straight back to 3 (and doubles the next quiet period).
    let probation =
        DecayState { since: Some(unix_now()), streak: 2, proven: Some(3), backoff: 1, ..DecayState::default() };
    let seen = LearnedEntry { last_success: Some(unix_now()), updated: unix_now(), ..learned(&site(0), 1) };
    store.upsert_with(LearnedEntry { strategy: Some(tls_strategy(&chain[1])), ..seen }, probation);
    let policy = policy_with_store(universal, store);
    let t = Instant::now();
    // A real block, learned well before the outage.
    assert_eq!(escalations(&two_failures(&policy, 900, "blocked.example", t)), [(0, 1)]);
    let before = policy.learned_detailed();
    assert_eq!(before.len(), 2);

    let start = t + 30 * SECOND;
    let mut out = Vec::new();
    for i in 0..8u16 {
        out.extend(two_failures(&policy, 2 * i, &site(i), start + SECOND * u32::from(i)));
    }
    let mut expected = vec![(1, 3)];
    expected.extend([(0, 1); 6]);
    assert_eq!(escalations(&out), expected, "reported as they happened");
    assert!(policy.stats().learning_held);
    assert_eq!(policy.learned_detailed(), before, "every escalation of the outage undone");
    let later = start + 20 * SECOND;
    assert_eq!(decided(&policy, 100, UNSEEN, &site(0), later), (1, chain[1].clone()));
    assert_eq!(decided(&policy, 101, UNSEEN, &site(1), later), (0, chain[0].clone()));
    assert_eq!(decided(&policy, 102, UNSEEN, "blocked.example", later), (1, chain[1].clone()));
}

/// The same under `turkey`, which lists failing hosts on its own
/// (`targets.auto-hostlist`): the first 7 sites were listed, or listed
/// again from probation, before the outage showed.
#[test]
fn an_outage_undoes_the_hosts_it_listed_before_it_showed() {
    let mut store = LearnedStore::in_memory("turkey");
    // Expired from the automatic list: on probation, one failure lists it.
    let expired = DecayState { since: Some(unix_now()), was_listed: true, backoff: 2, ..DecayState::default() };
    let seen = LearnedEntry { last_success: Some(unix_now()), updated: unix_now(), ..learned(&site(0), 0) };
    store.upsert_with(seen, expired);
    let policy = policy_with_store(builtin_profile("turkey"), store);
    let t = Instant::now();
    policy.tick(t);
    let before = policy.learned_detailed();
    assert_eq!(before.len(), 1);

    let mut out = Vec::new();
    for i in 0..8u16 {
        out.extend(two_failures(&policy, 2 * i, &site(i), t + SECOND * u32::from(i)));
    }
    let listed = out.iter().filter(|o| o.kind == OutcomeKind::AutoListed).count();
    assert_eq!(listed, 7, "{out:?}");
    assert!(policy.stats().learning_held);
    assert_eq!(policy.learned_detailed(), before, "every listing of the outage undone");
    assert_eq!(policy.stats().auto_listed, 0);
    let d = policy.decide(&meta(flow(100, "203.0.113.5:443"), 1, t + 20 * SECOND), &tls(&site(1)));
    assert_eq!(pass_reason(&d), PassReason::Observing, "no longer listed");
}

/// The changes an outage may undo are bounded, and only those of its
/// window are undone.
#[test]
fn the_changes_an_outage_may_undo_are_bounded() {
    let mut learning = learning::Learning::new(LearnedStore::in_memory("default"));
    let t = Instant::now();
    learning.remember("old.example", t);
    let later = t + outage::WINDOW + SECOND;
    for i in 0..1000 {
        learning.remember(&format!("h{i}.example"), later);
    }
    assert_eq!(learning.undo_recent(later), 256);
    assert_eq!(learning.undo_recent(later), 0, "undone once");
}

#[test]
fn resets_and_http_block_pages() {
    let policy = policy_with(base_profile());
    let now = Instant::now();
    let f = flow(1, "203.0.113.5:443");
    policy.decide(&meta(f, 1, now), &tls("discord.com"));
    let out = policy.on_signal(&f, Signal::Reset, now);
    assert!(matches!(&out[0].kind, OutcomeKind::Failure { reason } if reason.contains("reset")));

    let mut p = base_profile();
    p.auto.reset_is_failure = false;
    let quiet = policy_with(p);
    quiet.decide(&meta(f, 1, now), &tls("discord.com"));
    assert!(quiet.on_signal(&f, Signal::Reset, now).is_empty());
    assert!(quiet.tick(now + 10 * SECOND).is_empty(), "resolved by the reset, no timeout");

    let cases = [
        (200, None, true),
        (301, Some("https://discord.com/"), true),
        (302, Some("/login"), true),
        (302, Some("https://www.discord.com/app"), true),
        (302, Some("http://195.175.254.2/"), false),
        (302, Some("https://blockpage.isp.example/"), false),
        (302, Some("http://warning.rt.ru/?id=1"), false),
        (451, None, false),
        // Leaving the site is not a failure by itself.
        (301, Some("https://www.example.org/news/discord-blocked"), true),
        (302, Some("https://discordapp.com/invite/x"), true),
    ];
    for (i, (status, location, ok)) in cases.into_iter().enumerate() {
        let h = flow(100 + i as u16, "203.0.113.5:80");
        policy.decide(&meta(h, 1, now), &http("discord.com"));
        let out = policy.on_signal(&h, Signal::HttpResponse { status, location: location.map(Into::into) }, now);
        let success = matches!(out[0].kind, OutcomeKind::Success);
        assert_eq!(success, ok, "{status} {location:?}: {out:?}");
    }
    // Signals for unknown flows and mismatched protocols are ignored.
    assert!(policy.on_signal(&flow(999, "203.0.113.5:443"), HELLO, now).is_empty());
    let t = flow(500, "203.0.113.5:443");
    policy.decide(&meta(t, 1, now), &tls("discord.com"));
    let response = Signal::HttpResponse { status: 200, location: None };
    assert!(policy.on_signal(&t, response, now).is_empty());
    assert!(policy.on_signal(&t, Signal::Closed, now).is_empty());
    assert_eq!(policy.flow_protocol(&t), None);
}

/// Sends an HTTP request to `host` and answers it with a redirect.
fn redirected(policy: &Policy, port: u16, host: &str, location: &str, now: Instant) -> Vec<Outcome> {
    let f = flow(port, "203.0.113.5:80");
    policy.decide(&meta(f, 1, now), &http(host));
    policy.on_signal(&f, Signal::HttpResponse { status: 302, location: Some(location.into()) }, now)
}

#[test]
fn ordinary_redirects_never_auto_list() {
    // Two bit.ly links opened in a row: the bug that auto-listed bit.ly.
    let policy = policy_with(base_profile());
    let now = Instant::now();
    assert!(redirected(&policy, 1, "bit.ly", "https://www.example.com/a", now).is_empty());
    assert!(redirected(&policy, 2, "bit.ly", "https://www.example.org/b", now + SECOND).is_empty());
    assert!(policy.learned().is_empty());
}

#[test]
fn block_page_redirects_alone_never_auto_list() {
    let policy = policy_with(base_profile());
    let now = Instant::now();
    for i in 0..4u16 {
        let out = redirected(&policy, i, "news.example", "http://195.175.254.2/", now + SECOND * u32::from(i));
        assert!(matches!(&out[0].kind, OutcomeKind::Failure { reason } if reason.contains("block page")), "{out:?}");
        assert!(out.iter().all(|o| o.kind != OutcomeKind::AutoListed), "{out:?}");
    }
    assert!(policy.learned().is_empty());

    // A redirect plus a block: there is more than a redirect to go on.
    let f = flow(10, "203.0.113.5:80");
    policy.decide(&meta(f, 1, now + 5 * SECOND), &http("news.example"));
    let out = policy.on_signal(&f, Signal::HttpResponse { status: 451, location: None }, now + 5 * SECOND);
    assert_eq!(out.last().unwrap().kind, OutcomeKind::AutoListed, "{out:?}");
    // Listed by its HTTP connections, the host is targeted on TLS too.
    let d = policy.decide(&meta(flow(11, "203.0.113.5:443"), 1, now + 6 * SECOND), &tls("news.example"));
    assert_eq!(level_of(&d), Some(0));
}

#[test]
fn block_page_redirects_escalate_targeted_hosts() {
    let policy = policy_with(base_profile());
    let now = Instant::now();
    redirected(&policy, 1, "discord.com", "http://warning.rt.ru/", now);
    let out = redirected(&policy, 2, "discord.com", "http://warning.rt.ru/", now + SECOND);
    assert_eq!(out.last().unwrap().kind, OutcomeKind::Escalated { from: 0, to: 1 });
}

#[test]
fn quic_rules() {
    let now = Instant::now();
    let m = PacketMeta {
        flow: FlowKey { protocol: 17, ..flow(1, "203.0.113.5:443") },
        tcp_seq: None,
        ..meta(flow(1, "203.0.113.5:443"), 1, now)
    };
    let policy = policy_with(base_profile());
    assert!(matches!(policy.decide(&m, &quic(Some("discord.com"))), Decision::Drop { .. }));
    assert_eq!(pass_reason(&policy.decide(&m, &quic(Some("example.org")))), PassReason::NotTargeted);
    assert_eq!(pass_reason(&policy.decide(&m, &quic(None))), PassReason::NoHost);
    assert_eq!(pass_reason(&policy.decide(&m, &quic(Some("safe.blocked.test")))), PassReason::Excluded);

    let mut p = base_profile();
    p.targets.all = true;
    let all = policy_with(p);
    assert!(matches!(all.decide(&m, &quic(None)), Decision::Drop { host: None }));

    let mut p = base_profile();
    p.quic.action = QuicAction::Desync;
    p.quic.strategy = "fake(repeat=2)".into();
    let desync = policy_with(p);
    assert_eq!(strategy_of(&desync.decide(&m, &quic(Some("discord.com")))), "fake(repeat=2)");

    let mut p = base_profile();
    p.quic.action = QuicAction::Pass;
    assert_eq!(pass_reason(&policy_with(p).decide(&m, &quic(Some("discord.com")))), PassReason::RuleDisabled);
}

#[test]
fn voice_rules() {
    let now = Instant::now();
    let m = meta(flow(1, "203.0.113.5:50010"), 1, now);
    let policy = policy_with(base_profile());
    assert_eq!(pass_reason(&policy.decide(&m, &L7::DiscordVoice)), PassReason::RuleDisabled);
    let mut p = base_profile();
    p.voice.enabled = true;
    p.voice.stun = false;
    let voice = policy_with(p);
    assert_eq!(strategy_of(&voice.decide(&m, &L7::DiscordVoice)), "fake(repeat=6)");
    assert_eq!(pass_reason(&voice.decide(&m, &L7::Stun)), PassReason::RuleDisabled);
    let wrong_port = meta(flow(1, "203.0.113.5:443"), 1, now);
    assert_eq!(pass_reason(&voice.decide(&wrong_port, &L7::DiscordVoice)), PassReason::RuleDisabled);
}

#[test]
fn override_for_the_tuner() {
    let policy = policy_with(base_profile());
    let now = Instant::now();
    let m = meta(flow(1, "203.0.113.5:443"), 1, now);
    for mode in [OverrideMode::Forced, OverrideMode::Gated] {
        policy.set_override(Some("disorder(2)".parse().unwrap()), mode);
        assert_eq!(strategy_of(&policy.decide(&m, &tls("not-in-any-list.example"))), "disorder(2)");
        assert_eq!(strategy_of(&policy.decide(&m, &tls("safe.blocked.test"))), "disorder(2)");
        assert!(matches!(policy.decide(&m, &quic(Some("x.example"))), Decision::Drop { .. }));
    }
    policy.set_override(None, OverrideMode::Gated);
    assert_eq!(pass_reason(&policy.decide(&m, &tls("safe.blocked.test"))), PassReason::Excluded);
}

/// The tuner's override sends MD5-only fakes only where auto mode would:
/// to a server known to be Unix. Any other is left alone, as a site that
/// works without bypass (a Windows control site) would be at runtime. A
/// forced override (`run --strategy`) goes everywhere.
#[test]
fn a_gated_override_keeps_md5_only_fakes_from_servers_not_known_to_be_unix() {
    let policy = policy_with(base_profile());
    see_servers(&policy);
    let now = Instant::now();
    let decide = |port, remote: &str, l7: &L7| policy.decide(&meta(flow(port, &format!("{remote}:443")), 1, now), l7);
    let printed = |s: &str| s.parse::<fastdpi_desync::Strategy>().unwrap().to_string();
    let md5 = "fake(fooling=md5sig) split(1)";
    policy.set_override(Some(md5.parse().unwrap()), OverrideMode::Gated);
    assert_eq!(strategy_of(&decide(1, LINUX, &tls("www.wattpad.com"))), printed(md5));
    assert_eq!(strategy_of(&decide(2, LINUX, &tls_without_sni())), printed(md5));
    for remote in [WINDOWS, UNSEEN, GEAR] {
        assert_eq!(pass_reason(&decide(3, remote, &tls("www.office.com"))), PassReason::NotUnixServer, "{remote}");
        assert_eq!(pass_reason(&decide(4, remote, &tls_without_sni())), PassReason::NotUnixServer, "{remote}");
        assert_eq!(pass_reason(&decide(5, remote, &http("www.office.com"))), PassReason::NotUnixServer, "{remote}");
    }
    // Fakes a TTL (or a bad sequence number) protects as well go everywhere.
    for safe in ["fake(ttl=auto, fooling=md5sig) split(1)", "fake(fooling=badseq|md5sig) split(1)"] {
        policy.set_override(Some(safe.parse().unwrap()), OverrideMode::Gated);
        assert_eq!(strategy_of(&decide(6, WINDOWS, &tls("www.office.com"))), printed(safe));
    }
    policy.set_override(Some(md5.parse().unwrap()), OverrideMode::Forced);
    for remote in [LINUX, WINDOWS, UNSEEN, GEAR] {
        assert_eq!(strategy_of(&decide(7, remote, &tls("www.office.com"))), printed(md5), "{remote}");
    }
    assert_eq!((policy.stats().failures, policy.stats().escalations), (0, 0));
}

#[test]
fn noop_and_drop_strategies() {
    let mut p = base_profile();
    p.tls.strategy = "pass".into();
    p.http.strategy = "drop".into();
    let policy = policy_with(p);
    let now = Instant::now();
    assert_eq!(
        pass_reason(&policy.decide(&meta(flow(1, "203.0.113.5:443"), 1, now), &tls("discord.com"))),
        PassReason::Noop
    );
    assert!(matches!(
        policy.decide(&meta(flow(2, "203.0.113.5:80"), 1, now), &http("discord.com")),
        Decision::Drop { .. }
    ));
    // Auto mode can still climb away from a no-op primary.
    failing_connection(&policy, 3, "discord.com", now);
    failing_connection(&policy, 4, "discord.com", now + SECOND);
    let d = policy.decide(&meta(flow(5, "203.0.113.5:443"), 1, now + 2 * SECOND), &tls("discord.com"));
    assert_eq!(strategy_of(&d), "disorder(1)");
}

#[test]
fn auto_disabled_never_learns() {
    let mut p = base_profile();
    p.auto.enabled = false;
    p.targets.auto_hostlist = false;
    let policy = policy_with(p);
    let now = Instant::now();
    for i in 0..5 {
        failing_connection(&policy, i, "discord.com", now + SECOND * u32::from(i));
    }
    assert!(policy.learned().is_empty());
    let d = policy.decide(&meta(flow(9, "203.0.113.5:443"), 1, now), &tls("discord.com"));
    assert_eq!(level_of(&d), Some(0));
}

#[test]
fn hop_estimates() {
    let policy = policy_with(base_profile());
    let ip: IpAddr = "203.0.113.5".parse().unwrap();
    assert_eq!(policy.hops(ip), None);
    policy.record_synack_ttl(ip, 52);
    assert_eq!(policy.hops(ip), Some(12));
    policy.record_synack_ttl(ip, 116);
    assert_eq!(policy.hops(ip), Some(12));
}

#[test]
fn implausible_ttls_give_no_estimate() {
    let policy = policy_with(base_profile());
    let ip: IpAddr = "203.0.113.5".parse().unwrap();
    for ttl in [250, 70, 20] {
        policy.record_synack_ttl(ip, ttl);
        assert_eq!(policy.hops(ip), None, "ttl {ttl}");
    }
}

fn tls_with_session(host: &str, session: u8) -> L7 {
    let L7::Tls(mut hello) = tls(host) else { unreachable!() };
    hello.session_id = SessionId::new(&[session; 32]);
    L7::Tls(hello)
}

fn echo(session: u8) -> Signal {
    Signal::ServerHello { session_id: SessionId::new(&[session; 32]), tls12: false }
}

fn fake(session: u8, ttl: Option<u8>) -> FakeHello {
    FakeHello { session_id: SessionId::new(&[session; 32]).unwrap(), ttl }
}

fn failure_reason(out: &[Outcome]) -> &str {
    match &out[0].kind {
        OutcomeKind::Failure { reason } => reason,
        other => panic!("expected a failure, got {other:?}"),
    }
}

#[test]
fn a_fake_answered_by_the_server_is_a_failure_and_lowers_the_ttl() {
    let policy = policy_with(base_profile());
    let now = Instant::now();
    let ip: IpAddr = "203.0.113.5".parse().unwrap();
    // The SYN-ACK came back over 17 hops.
    policy.record_synack_ttl(ip, 111);
    assert_eq!(policy.hops(ip), Some(17));

    let f = flow(1, "203.0.113.5:443");
    policy.decide(&meta(f, 1, now), &tls_with_session("discord.com", 0xAA));
    policy.note_fakes(&f, &[fake(0xF1, Some(10))]);
    let out = policy.on_signal(&f, echo(0xF1), now);
    assert_eq!(failure_reason(&out), "fake reached the server (ttl 10)");
    assert_eq!(out.len(), 1, "{out:?}");
    assert_eq!(policy.hops(ip), Some(9), "later fakes stay below the TTL that got through");
    assert_eq!(policy.stats().fakes_reached, 1);

    // A TTL that was too high is a calibration problem, not a failing
    // strategy: however often it happens, the host keeps its level (found
    // in a field test, where escalating moved Roblox onto badseq fakes the
    // DPI ignores).
    for (i, ttl) in [9u8, 8, 7].into_iter().enumerate() {
        let g = flow(2 + i as u16, "203.0.113.5:443");
        policy.decide(&meta(g, 1, now), &tls_with_session("discord.com", 0xAB));
        policy.note_fakes(&g, &[fake(0xF2, Some(ttl))]);
        let out = policy.on_signal(&g, echo(0xF2), now + SECOND);
        assert_eq!(failure_reason(&out), format!("fake reached the server (ttl {ttl})"));
        assert_eq!(out.len(), 1, "no escalation: {out:?}");
        assert_eq!(policy.hops(ip), Some(ttl - 1));
    }
    assert!(policy.learned().iter().all(|e| e.host != "discord.com" || e.level == 0), "{:?}", policy.learned());

    // A fake that was not TTL-limited (an MD5-only fake, say) says nothing
    // about the distance: it counts like any other failure and escalates.
    for i in 0..2u16 {
        let g = flow(10 + i, "203.0.113.5:443");
        policy.decide(&meta(g, 1, now), &tls_with_session("discord.com", 0xAB));
        policy.note_fakes(&g, &[fake(0xF3, None), fake(0xF4, Some(5))]);
        let out = policy.on_signal(&g, echo(0xF3), now + SECOND * 2);
        assert_eq!(failure_reason(&out), "fake reached the server");
        let escalated = out.iter().any(|o| o.kind == OutcomeKind::Escalated { from: 0, to: 1 });
        assert_eq!(escalated, i == 1, "{out:?}");
    }
    assert_eq!(policy.hops(ip), Some(6));
    assert_eq!(policy.stats().fakes_reached, 6);
}

#[test]
fn the_real_hello_answered_is_a_success() {
    let policy = policy_with(base_profile());
    let now = Instant::now();
    let answers = [
        echo(0xAA),                                             // TLS 1.3: the real hello's id
        echo(0x77),                                             // TLS 1.2: an id of the server's own
        Signal::ServerHello { session_id: None, tls12: false }, // not read
        Signal::ServerHello { session_id: SessionId::new(&[]), tls12: false },
    ];
    for (i, answer) in answers.into_iter().enumerate() {
        let f = flow(10 + i as u16, "203.0.113.5:443");
        policy.decide(&meta(f, 1, now), &tls_with_session("discord.com", 0xAA));
        policy.note_fakes(&f, &[fake(0xF1, Some(10))]);
        let out = policy.on_signal(&f, answer.clone(), now);
        assert_eq!(out[0].kind, OutcomeKind::Success, "{answer:?}");
    }
    // tlsmod=dupsid: a fake with the real id is no evidence either way.
    let f = flow(20, "203.0.113.5:443");
    policy.decide(&meta(f, 1, now), &tls_with_session("discord.com", 0xAA));
    policy.note_fakes(&f, &[fake(0xAA, Some(10))]);
    assert_eq!(policy.on_signal(&f, echo(0xAA), now)[0].kind, OutcomeKind::Success);
    assert_eq!(policy.stats().fakes_reached, 0);
    // Fakes for flows nobody tracks are ignored.
    policy.note_fakes(&flow(99, "203.0.113.5:443"), &[fake(1, None)]);
}

#[test]
fn fakes_of_a_retransmitted_hello_add_up() {
    let mut p = base_profile();
    p.auto.retransmit_is_failure = false;
    let policy = policy_with(p);
    let now = Instant::now();
    let f = flow(1, "203.0.113.5:443");
    policy.decide(&meta(f, 1, now), &tls_with_session("discord.com", 0xAA));
    policy.note_fakes(&f, &[fake(0xF1, Some(10))]);
    // The hello is sent again and planned with new fakes.
    policy.decide(&meta(f, 1, now + SECOND), &tls_with_session("discord.com", 0xAA));
    policy.note_fakes(&f, &[fake(0xF2, Some(10))]);
    for i in 0..10u8 {
        policy.note_fakes(&f, &[fake(0xF2, Some(10))]);
        assert!(i < 2 || policy.flows.lock().get(&f).unwrap().fakes.len() <= flows::MAX_FAKES);
    }
    let out = policy.on_signal(&f, echo(0xF1), now + 2 * SECOND);
    assert!(failure_reason(&out).starts_with("fake reached"));
}

/// A profile where a TLS connection needs `bytes` before it counts.
fn confirming_policy(bytes: u32) -> Policy {
    let mut p = base_profile();
    p.auto.success_bytes = bytes;
    policy_with(p)
}

/// A segment from the middle of a server write (no PSH).
fn data(seq: u32, len: u32) -> Signal {
    Signal::Data { seq, len, fin: false, push: false }
}

/// A segment that ends a server write (PSH).
fn write_end(seq: u32, len: u32) -> Signal {
    Signal::Data { seq, len, fin: false, push: true }
}

#[test]
fn success_waits_for_enough_data() {
    let policy = confirming_policy(32_768);
    let now = Instant::now();
    let f = flow(1, "203.0.113.5:443");
    policy.decide(&meta(f, 1, now), &tls("discord.com"));
    assert!(policy.on_signal(&f, HELLO, now).is_empty(), "the ServerHello alone is not enough");
    // The answer starts at 5000; samples arrive out of order and repeat.
    assert!(policy.on_signal(&f, data(5000, 1400), now).is_empty());
    assert!(policy.on_signal(&f, data(5000 + 20_000, 1400), now).is_empty());
    assert!(policy.on_signal(&f, data(5000 + 10_000, 1400), now).is_empty());
    assert!(policy.on_signal(&f, data(4000, 1400), now).is_empty(), "before the answer");
    let out = policy.on_signal(&f, data(5000 + 31_400, 1400), now + SECOND);
    assert_eq!(out[0].kind, OutcomeKind::Success);
    assert!(policy.on_signal(&f, data(5000 + 40_000, 1400), now).is_empty(), "counted once");
    assert!(policy.tick(now + 60 * SECOND).is_empty());
    assert_eq!((policy.stats().successes, policy.stats().stalls), (1, 0));

    // Sequence numbers wrap around.
    let g = flow(2, "203.0.113.5:443");
    policy.decide(&meta(g, 1, now), &tls("discord.com"));
    policy.on_signal(&g, HELLO, now);
    policy.on_signal(&g, data(u32::MAX - 1000, 1400), now);
    let out = policy.on_signal(&g, data(40_000, 1400), now);
    assert_eq!(out[0].kind, OutcomeKind::Success);
}

#[test]
fn a_connection_that_freezes_after_the_handshake_is_a_failure() {
    // TSPU-style: the handshake and ~16 KB get through, then nothing.
    let policy = confirming_policy(32_768);
    let now = Instant::now();
    let stall = policy.options.stall_timeout;
    for (i, port) in [1u16, 2].into_iter().enumerate() {
        let t = now + SECOND * (i as u32);
        let f = flow(port, "203.0.113.5:443");
        policy.decide(&meta(f, 1, t), &tls("discord.com"));
        policy.on_signal(&f, HELLO, t);
        policy.on_signal(&f, data(100, 1400), t);
        // The handshake is done: the client sent its Finished and request.
        policy.on_signal(&f, Signal::ClientData, t);
        policy.on_signal(&f, data(100 + 14_000, 1400), t + SECOND);
        assert!(policy.tick(t + stall).is_empty(), "quiet for less than the stall timeout");
        let out = policy.tick(t + SECOND + stall);
        assert_eq!(failure_reason(&out), "stalled after 15400 bytes");
        if i == 1 {
            assert!(out.iter().any(|o| o.kind == OutcomeKind::Escalated { from: 0, to: 1 }), "{out:?}");
        }
    }
    assert_eq!(policy.stats().stalls, 2);

    // A stall never auto-lists a host on its own: observed (untargeted)
    // connections are not held to success-bytes at all.
    let f = flow(3, "203.0.113.6:443");
    assert_eq!(pass_reason(&policy.decide(&meta(f, 1, now), &tls("fine.example"))), PassReason::Observing);
    assert!(policy.on_signal(&f, HELLO, now).is_empty());
    assert!(policy.tick(now + 60 * SECOND).iter().all(|o| o.host != "fine.example"));
}

#[test]
fn an_idle_connection_is_not_a_stall() {
    // An HTTP/2 or WebSocket connection with a small answer (an avatar,
    // telemetry) that the browser keeps open: the server finished its last
    // write and owes the client nothing. It used to fail as "stalled" after
    // 15 seconds, and two of them escalated a host that works.
    let policy = confirming_policy(32_768);
    let now = Instant::now();
    let stall = policy.options.stall_timeout;
    for port in [1u16, 2, 3] {
        let f = flow(port, "203.0.113.5:443");
        policy.decide(&meta(f, 1, now), &tls("discord.com"));
        policy.on_signal(&f, HELLO, now);
        // The server's flight, ending its write.
        policy.on_signal(&f, data(0, 1400), now);
        assert!(policy.on_signal(&f, write_end(1400, 2000), now).is_empty());
        if port >= 2 {
            // The client finishes its handshake and asks; the answer ends a
            // write too.
            policy.on_signal(&f, Signal::ClientData, now + SECOND);
            policy.on_signal(&f, data(3400, 1400), now + SECOND);
            policy.on_signal(&f, write_end(4800, 600), now + SECOND);
        }
        if port == 3 {
            // Later client data that needs no answer (a cancelled request).
            policy.on_signal(&f, Signal::ClientData, now + 2 * SECOND);
        }
    }
    for t in [now + stall + 2 * SECOND, now + policy.options.confirm_timeout] {
        let out = policy.tick(t);
        assert!(out.is_empty(), "{out:?}");
    }
    assert_eq!((policy.stats().stalls, policy.stats().failures), (0, 0));
    // Let go after the confirm timeout: no verdict either way.
    assert!(policy.on_signal(&flow(2, "203.0.113.5:443"), data(40_000, 1400), now + 50 * SECOND).is_empty());
    assert_eq!(policy.stats().successes, 0);
}

#[test]
fn a_connection_stuck_mid_write_or_unanswered_stalls() {
    let policy = confirming_policy(32_768);
    let now = Instant::now();
    let stall = policy.options.stall_timeout;
    let answered = |port: u16| {
        let f = flow(port, "203.0.113.5:443");
        policy.decide(&meta(f, 1, now), &tls("discord.com"));
        policy.on_signal(&f, HELLO, now);
        policy.on_signal(&f, write_end(0, 3400), now);
        f
    };
    // The server's stream stopped in the middle of a write: the rest is held
    // up, as by a DPI that freezes the connection after ~16 KB.
    let f = answered(1);
    policy.on_signal(&f, Signal::ClientData, now);
    policy.on_signal(&f, data(3400, 1400), now);
    // A segment that ends a write, seen late, does not hide where it stopped.
    policy.on_signal(&f, write_end(0, 3400), now + SECOND);
    let out = policy.tick(now + stall);
    assert_eq!(failure_reason(&out), "stalled after 4800 bytes");

    // The client's first data after the answer (the end of its handshake,
    // its request) got nothing back.
    let g = answered(2);
    policy.on_signal(&g, Signal::ClientData, now + 2 * SECOND);
    assert!(policy.tick(now + stall + SECOND).is_empty(), "the stall counts from the client's data");
    let out = policy.tick(now + 2 * SECOND + stall);
    assert_eq!(failure_reason(&out), "stalled after 3400 bytes");
    assert!(out.iter().any(|o| o.kind == OutcomeKind::Escalated { from: 0, to: 1 }), "{out:?}");
    assert_eq!(policy.stats().stalls, 2);
}

/// A slow server is not a silent one: in the field a site the ISP slows
/// down took 7 to 9 seconds to answer at every level, so escalating it
/// gained nothing. Two such connections must not escalate it. A server that never answers
/// still fails, after `handshake_timeout`, while a handshake flight cut off
/// mid-write is still judged after the shorter `flight_timeout`.
#[test]
fn a_server_slow_to_answer_is_not_blamed() {
    let policy = policy_with(base_profile());
    let now = Instant::now();
    assert!(policy.options.handshake_timeout >= 10 * SECOND);
    assert!(policy.options.flight_timeout < policy.options.handshake_timeout);
    for port in 1..=2 {
        let f = flow(port, "203.0.113.5:443");
        policy.decide(&meta(f, 1, now), &tls("discord.com"));
        assert!(policy.tick(now + 9 * SECOND).is_empty(), "blamed after 9 s");
        policy.on_signal(&f, HELLO, now + 9 * SECOND);
    }
    assert_eq!(policy.stats().failures, 0);
    let f = flow(3, "203.0.113.5:443");
    policy.decide(&meta(f, 1, now), &tls("discord.com"));
    assert!(policy.tick(now + policy.options.handshake_timeout - SECOND).is_empty());
    assert_eq!(failure_reason(&policy.tick(now + policy.options.handshake_timeout)), "no answer (timeout)");
}

#[test]
fn a_handshake_flight_cut_off_mid_write_fails_as_soon_as_a_missing_answer() {
    // Field: a Turkish government site's firewall let 3544 bytes of the
    // server's first flight through after a fake reached it, then nothing.
    // The client cannot send before the flight is complete, so waiting the
    // whole stall timeout only delays the escalation.
    let policy = confirming_policy(32_768);
    let now = Instant::now();
    let f = flow(1, "203.0.113.5:443");
    policy.decide(&meta(f, 1, now), &tls("discord.com"));
    policy.on_signal(&f, HELLO, now);
    policy.on_signal(&f, data(0, 3544), now);
    assert!(policy.tick(now + policy.options.flight_timeout - SECOND).is_empty());
    let out = policy.tick(now + policy.options.flight_timeout);
    assert_eq!(failure_reason(&out), "stalled after 3544 bytes");

    // Past the handshake flight, or once the client has sent data, the
    // ordinary stall timeout applies.
    let g = flow(2, "203.0.113.5:443");
    policy.decide(&meta(g, 1, now), &tls("discord.com"));
    policy.on_signal(&g, HELLO, now);
    policy.on_signal(&g, data(0, 20_000), now);
    assert!(policy.tick(now + policy.options.flight_timeout).is_empty());
    let h = flow(3, "203.0.113.5:443");
    policy.decide(&meta(h, 1, now), &tls("discord.com"));
    policy.on_signal(&h, HELLO, now);
    policy.on_signal(&h, data(0, 3000), now);
    policy.on_signal(&h, Signal::ClientData, now);
    assert!(policy.tick(now + policy.options.flight_timeout).is_empty());
    let out = policy.tick(now + policy.options.stall_timeout);
    let reasons = format!("{out:?}");
    assert!(reasons.contains("stalled after 3000 bytes") && reasons.contains("stalled after 20000 bytes"), "{out:?}");

    // A TLS 1.2 server owes the client's Finished its own at once: an
    // unanswered one is judged like a cut flight (www.osym.gov.tr: the
    // whole flight came, then nothing after the client's Finished). A
    // TLS 1.3 server owes it nothing, as above.
    let k = flow(4, "203.0.113.5:443");
    policy.decide(&meta(k, 1, now), &tls("discord.com"));
    policy.on_signal(&k, Signal::ServerHello { session_id: None, tls12: true }, now);
    policy.on_signal(&k, write_end(0, 3544), now);
    policy.on_signal(&k, Signal::ClientData, now);
    assert!(policy.tick(now + policy.options.flight_timeout - SECOND).is_empty());
    assert_eq!(failure_reason(&policy.tick(now + policy.options.flight_timeout)), "stalled after 3544 bytes");

    // A resumed TLS 1.2 session (the server echoes the client's own
    // session id) has the server's Finished first: nothing is owed after
    // the client's, so only the stall timeout applies.
    let r = flow(5, "203.0.113.5:443");
    policy.decide(&meta(r, 1, now), &tls_with_session("discord.com", 9));
    policy.on_signal(&r, Signal::ServerHello { session_id: SessionId::new(&[9; 32]), tls12: true }, now);
    policy.on_signal(&r, write_end(0, 200), now);
    policy.on_signal(&r, Signal::ClientData, now);
    assert!(policy.tick(now + policy.options.flight_timeout).is_empty(), "resumed: no 5 s rule");
}

#[test]
fn closed_reset_and_slow_connections() {
    let policy = confirming_policy(32_768);
    let now = Instant::now();
    let answered = |port: u16| {
        let f = flow(port, "203.0.113.5:443");
        policy.decide(&meta(f, 1, now), &tls("discord.com"));
        policy.on_signal(&f, HELLO, now);
        policy.on_signal(&f, data(0, 3000), now);
        f
    };
    // The server closed after a short answer: a short exchange, or a
    // handshake a fake broke. No verdict either way (see
    // `a_server_closing_below_success_bytes_is_no_success`).
    let f = answered(1);
    assert!(policy.on_signal(&f, Signal::Data { seq: 3000, len: 0, fin: true, push: false }, now).is_empty());
    // The client let go (an unused preconnect): no verdict.
    let f = answered(2);
    assert!(policy.on_signal(&f, Signal::ClientClosed, now).is_empty());
    // A reset in the middle of a server write (the answer had no PSH): a
    // (stall) failure, like a reset before the answer. A reset after a
    // complete exchange is not (see
    // `a_reset_after_a_complete_exchange_is_no_failure`).
    let f = answered(3);
    let out = policy.on_signal(&f, Signal::Reset, now);
    assert_eq!(failure_reason(&out), "connection reset after 3000 bytes");
    // Still receiving, just slowly: let go without a verdict.
    let f = answered(4);
    let step = policy.options.stall_timeout - SECOND;
    let mut t = now;
    let mut seq = 3000;
    while t <= now + policy.options.confirm_timeout {
        t += step;
        seq += 500;
        policy.on_signal(&f, data(seq, 500), t);
        assert!(policy.tick(t).iter().all(|o| !matches!(o.kind, OutcomeKind::Failure { .. })), "at {t:?}");
    }
    assert!(policy.on_signal(&f, data(seq + 50_000, 500), t).is_empty(), "already let go");
    assert_eq!(policy.stats().stalls, 0);
    assert_eq!(policy.stats().successes, 0);
}

/// A client that closes before the answer (a tab closed, a request
/// aborted, a slow server given up on) says nothing about censorship:
/// no failure when the handshake timeout comes, for a targeted host or an
/// observed one. A hello retransmitted before that did show a symptom,
/// and still fails at the timeout.
#[test]
fn a_client_closing_before_the_answer_is_no_failure() {
    let policy = policy_with(base_profile());
    let now = Instant::now();
    for (port, host) in
        [(1u16, "discord.com"), (2, "discord.com"), (3, "newly-blocked.example"), (4, "newly-blocked.example")]
    {
        let f = flow(port, "203.0.113.5:443");
        policy.decide(&meta(f, 1, now), &tls(host));
        assert!(policy.on_signal(&f, Signal::ClientClosed, now + SECOND).is_empty());
    }
    let out = policy.tick(now + policy.options.handshake_timeout + SECOND);
    assert!(out.is_empty(), "{out:?}");
    assert_eq!((policy.stats().failures, policy.stats().escalations, policy.stats().auto_listed), (0, 0, 0));

    // Retransmitted once, then closed: the timeout still says it failed.
    let f = flow(5, "203.0.113.5:443");
    policy.decide(&meta(f, 1, now), &tls("discord.com"));
    policy.decide(&meta(f, 1, now + SECOND), &tls("discord.com"));
    assert!(policy.on_signal(&f, Signal::ClientClosed, now + 2 * SECOND).is_empty());
    let out = policy.tick(now + SECOND + policy.options.handshake_timeout);
    assert_eq!(failure_reason(&out), "no answer (timeout)");
}

#[test]
fn a_reset_after_a_complete_exchange_is_no_failure() {
    // Many servers close with an abortive reset once they answered (an API
    // call): judged like a FIN at the same point, it says nothing either
    // way. Under `universal` every site is watched, so counting it would
    // escalate working hosts.
    let policy = confirming_policy(32_768);
    let now = Instant::now();
    let answered = |port: u16| {
        let f = flow(port, "203.0.113.5:443");
        policy.decide(&meta(f, 1, now), &tls("discord.com"));
        policy.on_signal(&f, HELLO, now);
        policy.on_signal(&f, write_end(0, 3000), now);
        f
    };
    // The client asked, the server answered with a complete write, then
    // reset: no verdict, and no timeout later.
    let f = answered(1);
    policy.on_signal(&f, Signal::ClientData, now);
    policy.on_signal(&f, write_end(3000, 500), now);
    assert!(policy.on_signal(&f, Signal::Reset, now).is_empty());
    assert!(policy.tick(now + 60 * SECOND).is_empty(), "resolved by the reset");
    assert_eq!((policy.stats().successes, policy.stats().failures), (0, 0));

    // A reset in the middle of a write still counts: a DPI that cuts a
    // transfer does just that.
    let f = answered(2);
    policy.on_signal(&f, Signal::ClientData, now);
    policy.on_signal(&f, write_end(3000, 500), now);
    policy.on_signal(&f, data(3500, 1000), now);
    assert_eq!(failure_reason(&policy.on_signal(&f, Signal::Reset, now)), "connection reset after 4500 bytes");
    // So does one while the client waits for an answer to its first data.
    let f = answered(3);
    policy.on_signal(&f, Signal::ClientData, now);
    assert_eq!(failure_reason(&policy.on_signal(&f, Signal::Reset, now)), "connection reset after 3000 bytes");
    // And one before the client finished its side of the handshake: it
    // still owes the server its Finished.
    let f = answered(4);
    assert_eq!(failure_reason(&policy.on_signal(&f, Signal::Reset, now)), "connection reset after 3000 bytes");
}

fn fin(seq: u32) -> Signal {
    Signal::Data { seq, len: 0, fin: true, push: false }
}

#[test]
fn a_server_closing_below_success_bytes_is_no_success() {
    // A fake that reached a TLS 1.2 server on Windows breaks the handshake,
    // and the server may simply close: that used to count as a success and
    // pinned the level that broke it.
    let policy = confirming_policy(32_768);
    let now = Instant::now();
    let answered = |port: u16| {
        let f = flow(port, "203.0.113.5:443");
        policy.decide(&meta(f, 1, now), &tls("discord.com"));
        policy.on_signal(&f, HELLO, now);
        policy.on_signal(&f, write_end(0, 3000), now);
        f
    };
    // A short exchange the server ends (`Connection: close`, an API call):
    // the client asked, got its answer, the server closed. No verdict.
    let f = answered(1);
    policy.on_signal(&f, Signal::ClientData, now);
    policy.on_signal(&f, write_end(3000, 500), now);
    assert!(policy.on_signal(&f, fin(3500), now).is_empty());
    // Closed before the client said anything more: no verdict either.
    let f = answered(2);
    assert!(policy.on_signal(&f, fin(3000), now).is_empty());
    assert!(policy.tick(now + 60 * SECOND).is_empty(), "both resolved");
    assert_eq!((policy.stats().successes, policy.stats().failures), (0, 0));

    // The server hung up on the client's handshake or request without a
    // word: no healthy server does that.
    let f = answered(3);
    policy.on_signal(&f, Signal::ClientData, now);
    let out = policy.on_signal(&f, fin(3000), now);
    assert_eq!(failure_reason(&out), "closed after 3000 bytes without an answer");

    // Enough data before the FIN is a success, as before.
    let f = answered(4);
    let out = policy.on_signal(&f, Signal::Data { seq: 3000, len: 32_000, fin: true, push: true }, now);
    assert_eq!(out[0].kind, OutcomeKind::Success);
}

#[test]
fn a_handshake_alert_after_a_desync_shows_a_fake_got_through() {
    let policy = confirming_policy(32_768);
    let now = Instant::now();
    let ip: IpAddr = "203.0.113.5".parse().unwrap();
    policy.record_synack_ttl(ip, 111);
    // A TLS 1.2 server answers with a session id of its own, so the fake it
    // took for the hello is not seen there; it gives up on the handshake
    // with a plaintext alert once the real hello's bytes or the client's
    // Finished do not fit.
    let alerted = |port: u16, fakes: &[FakeHello], answer: bool| {
        let f = flow(port, "203.0.113.5:443");
        policy.decide(&meta(f, 1, now), &tls_with_session("discord.com", 0xAA));
        policy.note_fakes(&f, fakes);
        if answer {
            assert!(policy.on_signal(&f, echo(0x77), now).is_empty());
            policy.on_signal(&f, write_end(0, 3000), now);
            policy.on_signal(&f, Signal::ClientData, now);
        }
        policy.on_signal(&f, Signal::Alert, now + SECOND)
    };
    // An alert proves nothing about the fakes: a server rejects hellos for
    // reasons of its own too (`unrecognized_name`, `handshake_failure`). So
    // even after TTL-limited fakes it is a failure like any other, and the
    // hop estimate, which every host on the address shares, stays: only an
    // echoed fake lowers it. The second failure escalates.
    let out = alerted(1, &[fake(0xF1, Some(13))], true);
    assert_eq!(failure_reason(&out), "handshake alert from the server");
    assert!(escalations(&out).is_empty(), "{out:?}");
    let out = alerted(2, &[fake(0xF2, None), fake(0xF3, Some(13))], true);
    assert_eq!(failure_reason(&out), "handshake alert from the server");
    assert_eq!(escalations(&out), [(0, 1)], "{out:?}");
    // Before the answer too, and with no fake at all.
    let out = alerted(3, &[], false);
    assert_eq!(failure_reason(&out), "handshake alert from the server");
    assert_eq!(policy.hops(ip), Some(17), "never calibrated by an alert");
    assert_eq!(policy.stats().fakes_reached, 0, "only an echo proves a fake was answered");

    // An observed connection the server rejects is no censorship: no
    // verdict, and no timeout later.
    let f = flow(6, "203.0.113.6:443");
    assert_eq!(pass_reason(&policy.decide(&meta(f, 1, now), &tls("fine.example"))), PassReason::Observing);
    assert!(policy.on_signal(&f, Signal::Alert, now).is_empty());
    assert!(policy.tick(now + 60 * SECOND).iter().all(|o| o.host != "fine.example"));
}

#[test]
fn alerts_on_a_shared_address_never_strip_its_fakes_of_their_ttl_limit() {
    // A CDN address four hops away serves many sites; some reject hellos
    // with `unrecognized_name` or `handshake_failure` whatever fastdpi does.
    // Each alert used to lower the address's estimate below the fakes' TTL,
    // down below 3 hops, where no TTL is trusted: then every site there got
    // fakes at full TTL.
    let policy = confirming_policy(32_768);
    let now = Instant::now();
    let ip: IpAddr = "203.0.113.5".parse().unwrap();
    policy.record_synack_ttl(ip, 64 - 4);
    let ttl = fastdpi_desync::auto_ttl(4).unwrap();
    for (i, host) in ["blocked.test", "a.blocked.test", "b.blocked.test", "c.blocked.test"].into_iter().enumerate() {
        let f = flow(1 + i as u16, "203.0.113.5:443");
        assert!(matches!(policy.decide(&meta(f, 1, now), &tls_with_session(host, 0xAA)), Decision::Desync { .. }));
        policy.note_fakes(&f, &[fake(0xF1, Some(ttl))]);
        policy.on_signal(&f, echo(0x77), now);
        assert_eq!(failure_reason(&policy.on_signal(&f, Signal::Alert, now)), "handshake alert from the server");
        assert_eq!(policy.hops(ip), Some(4), "{host}");
    }
    // Only an echoed fake is proof that the TTL got too far.
    let f = flow(9, "203.0.113.5:443");
    policy.decide(&meta(f, 1, now), &tls_with_session("discord.com", 0xAA));
    policy.note_fakes(&f, &[fake(0xF1, Some(ttl))]);
    assert_eq!(failure_reason(&policy.on_signal(&f, echo(0xF1), now)), format!("fake reached the server (ttl {ttl})"));
    assert_eq!(policy.hops(ip), Some(ttl - 1));
}

#[test]
fn the_md5_only_level_of_universal_is_not_pinned_by_a_server_it_breaks() {
    // universal, a host already on the MD5-only fake, a TLS 1.2 server on
    // Windows that takes the fake for the hello. Before, the server's close
    // below success-bytes counted as a success and kept the host there.
    let universal = fastdpi_config::ProfileStore::new(paths()).load("universal").unwrap();
    let chain: Vec<String> =
        std::iter::once(&universal.tls.strategy).chain(&universal.tls.fallback).map(displayed).collect();
    let md5_only = chain.iter().position(|s| s == "fake(fooling=md5sig) split(1)").unwrap();
    let host = "www.turkiye.gov.tr";
    let now = Instant::now();
    // The server ends the broken handshake with an alert, or hangs up on
    // the client's Finished without one.
    for alert in [true, false] {
        let mut store = LearnedStore::in_memory("universal");
        store.upsert(pinned(host, md5_only, tls_strategy(&chain[md5_only])));
        let policy = policy_with_store(universal.clone(), store);
        // Its SYN-ACK said Unix (a Linux load balancer that passes
        // segments on to it), so the fake went out.
        see_unix_server(&policy);
        let successes = |policy: &Policy| policy.learned().into_iter().find(|e| e.host == host).unwrap().successes;
        let before = successes(&policy);
        let mut out = Vec::new();
        for port in [1u16, 2] {
            let f = flow(port, "203.0.113.5:443");
            let d = policy.decide(&meta(f, 1, now + SECOND * u32::from(port)), &tls_with_session(host, 0xAA));
            assert_eq!(level_of(&d), Some(md5_only));
            policy.note_fakes(&f, &[fake(0xF1, None)]);
            policy.on_signal(&f, echo(0x77), now);
            policy.on_signal(&f, write_end(0, 4000), now);
            policy.on_signal(&f, Signal::ClientData, now);
            out.extend(policy.on_signal(&f, if alert { Signal::Alert } else { fin(4000) }, now + 10 * SECOND));
        }
        assert_eq!(escalations(&out), [(md5_only, md5_only + 1)], "alert {alert}: {out:?}");
        assert_eq!(successes(&policy), before, "alert {alert}");
    }
}

#[test]
fn http_and_zero_success_bytes_keep_the_first_answer() {
    let policy = confirming_policy(32_768);
    let now = Instant::now();
    let h = flow(1, "203.0.113.5:80");
    policy.decide(&meta(h, 1, now), &http("discord.com"));
    let out = policy.on_signal(&h, Signal::HttpResponse { status: 200, location: None }, now);
    assert_eq!(out[0].kind, OutcomeKind::Success);

    let policy = confirming_policy(0);
    let f = flow(2, "203.0.113.5:443");
    policy.decide(&meta(f, 1, now), &tls("discord.com"));
    assert_eq!(policy.on_signal(&f, HELLO, now)[0].kind, OutcomeKind::Success);
    // Data and close signals for a resolved flow are ignored.
    assert!(policy.on_signal(&f, data(0, 100), now).is_empty());
    assert!(policy.on_signal(&f, Signal::ClientClosed, now).is_empty());
}

#[test]
fn a_fake_answered_while_waiting_for_data_is_still_caught() {
    let policy = confirming_policy(32_768);
    let now = Instant::now();
    let f = flow(1, "203.0.113.5:443");
    policy.decide(&meta(f, 1, now), &tls_with_session("discord.com", 0xAA));
    policy.note_fakes(&f, &[fake(0xF1, None)]);
    let out = policy.on_signal(&f, echo(0xF1), now);
    assert_eq!(failure_reason(&out), "fake reached the server");
    assert!(policy.tick(now + 60 * SECOND).is_empty(), "resolved");
}

#[test]
fn dns_redirection() {
    let policy = policy_with(base_profile());
    assert!(!policy.dns_should_redirect("discord.com"));

    let mut p = base_profile();
    p.dns.mode = DnsMode::Redirect;
    let targets_only = policy_with(p.clone());
    assert!(targets_only.dns_should_redirect("discord.com"));
    assert!(targets_only.dns_should_redirect("Discord.com."));
    assert!(!targets_only.dns_should_redirect("example.org"));
    assert!(!targets_only.dns_should_redirect("safe.blocked.test"));

    p.dns.only_targets = false;
    assert!(policy_with(p).dns_should_redirect("example.org"));
}

#[test]
fn forget_save_and_profile_swap() {
    let dir = std::env::temp_dir().join(format!("fastdpi-policy-swap-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let state = dir.join("learned.json");
    let profile = base_profile();
    let compiled = CompiledProfile::compile(&profile, &paths()).unwrap();
    let policy = Policy::new(compiled, LearnedStore::load(&state, "default").unwrap(), PolicyOptions::default());
    let now = Instant::now();
    assert!(!policy.save_learned().unwrap(), "nothing to save yet");
    failing_connection(&policy, 1, "discord.com", now);
    failing_connection(&policy, 2, "discord.com", now + SECOND);
    assert!(policy.save_learned().unwrap());
    assert!(!policy.save_learned().unwrap(), "clean after save");
    assert!(state.exists());

    let mut other = base_profile();
    other.name = "other".into();
    policy.swap_profile(CompiledProfile::compile(&other, &paths()).unwrap());
    assert_eq!(policy.profile().name(), "other");
    assert!(policy.learned().is_empty(), "separate namespace");
    policy.swap_profile(CompiledProfile::compile(&profile, &paths()).unwrap());
    assert_eq!(policy.learned().len(), 1);

    assert_eq!(policy.forget(Some("DISCORD.com")), 1);
    assert_eq!(policy.forget(None), 0);

    let mut no_learn = base_profile();
    no_learn.auto.learn = false;
    let policy = Policy::new(
        CompiledProfile::compile(&no_learn, &paths()).unwrap(),
        LearnedStore::load(&state, "default").unwrap(),
        PolicyOptions::default(),
    );
    failing_connection(&policy, 1, "discord.com", now);
    failing_connection(&policy, 2, "discord.com", now + SECOND);
    assert!(!policy.save_learned().unwrap(), "learn = false never writes");
    let _ = std::fs::remove_dir_all(&dir);
}

/// A learned state the engine cannot use (saved as UTF-16 by Notepad, or
/// damaged) never stops it from starting: UTF-16 and a byte order mark are
/// read, anything else is moved aside and learning starts fresh.
#[test]
fn startup_survives_any_learned_state() {
    let dir = std::env::temp_dir().join(format!("fastdpi-policy-state-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let paths = Paths::with_root(&dir);
    let state = paths.learned_file();
    std::fs::create_dir_all(state.parent().unwrap()).unwrap();
    let json = r#"{ "version": 1, "profiles": { "default": { "discord.com": { "level": 2 } } } }"#;
    let utf16: Vec<u8> = [0xFF, 0xFE].into_iter().chain(json.encode_utf16().flat_map(u16::to_le_bytes)).collect();
    std::fs::write(&state, utf16).unwrap();
    let policy = load_policy(&base_profile(), &paths, PolicyOptions::default()).unwrap();
    assert_eq!(policy.learned().iter().map(|e| (e.host.as_str(), e.level)).collect::<Vec<_>>(), [("discord.com", 2)]);

    std::fs::write(&state, [0xC3, 0x28, 0x00, 0xFF, b'{']).unwrap();
    let policy = load_policy(&base_profile(), &paths, PolicyOptions::default()).unwrap();
    assert!(policy.learned().is_empty());
    assert!(!state.exists(), "moved aside");
    let now = Instant::now();
    failing_connection(&policy, 1, "discord.com", now);
    failing_connection(&policy, 2, "discord.com", now + SECOND);
    assert!(policy.save_learned().unwrap());
    let names: Vec<String> = std::fs::read_dir(state.parent().unwrap())
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(names.len(), 2, "{names:?}");
    assert!(names.iter().any(|n| n.starts_with("learned.json.bad-")), "{names:?}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn flow_table_is_bounded_and_expires() {
    let compiled = CompiledProfile::compile(&base_profile(), &paths()).unwrap();
    let options = PolicyOptions { max_flows: 64, ..PolicyOptions::default() };
    let policy = Policy::new(compiled, LearnedStore::in_memory("default"), options);
    let now = Instant::now();
    for port in 0..1000 {
        policy.decide(
            &meta(flow(port, "203.0.113.5:443"), 1, now + Duration::from_millis(u64::from(port))),
            &tls("discord.com"),
        );
    }
    assert!(policy.stats().tracked_flows <= 64);
    policy.tick(now + Duration::from_secs(600));
    assert_eq!(policy.stats().tracked_flows, 0);
}

/// Flows seen within one tick tie on their time: a full table still drops
/// exactly an eighth of them, not every flow seen at the cut-off.
#[test]
fn a_full_flow_table_of_flows_seen_at_once_drops_an_eighth() {
    let compiled = CompiledProfile::compile(&base_profile(), &paths()).unwrap();
    let options = PolicyOptions { max_flows: 64, ..PolicyOptions::default() };
    let policy = Policy::new(compiled, LearnedStore::in_memory("default"), options);
    let now = Instant::now();
    for port in 0..=64 {
        policy.decide(&meta(flow(port, "203.0.113.5:443"), 1, now), &tls("discord.com"));
    }
    assert_eq!(policy.stats().tracked_flows, 64 - 64 / 8 + 1);
}

#[test]
fn compile_errors_name_the_problem() {
    let mut p = base_profile();
    p.tls.fallback = vec!["split(1)".into(), "nonsense".into()];
    match CompiledProfile::compile(&p, &paths()) {
        Err(PolicyError::Strategy { field, text, .. }) => {
            assert_eq!((field.as_str(), text.as_str()), ("tls.fallback[1]", "nonsense"))
        }
        other => panic!("{other:?}"),
    }
    let mut p = base_profile();
    p.targets.lists = vec!["definitely-not-a-list".into()];
    match CompiledProfile::compile(&p, &paths()) {
        Err(PolicyError::HostList { name, .. }) => assert_eq!(name, "definitely-not-a-list"),
        other => panic!("{other:?}"),
    }
}

#[test]
fn inline_patterns_the_engine_cannot_use_are_errors() {
    // An exclude that failed to load would leave the host it protects
    // targeted, so compiling fails rather than dropping it.
    let message = |edit: &dyn Fn(&mut Profile)| {
        let mut p = base_profile();
        edit(&mut p);
        match CompiledProfile::compile(&p, &paths()) {
            Err(PolicyError::Invalid(message)) => message,
            other => panic!("{other:?}"),
        }
    };
    let m = message(&|p| p.targets.exclude = vec!["=ok.example".into(), "https://bank.example".into()]);
    assert!(m.starts_with("targets.exclude[1]: 'https://bank.example' is not a host pattern"), "{m}");
    let m = message(&|p| p.targets.domains = vec!["bank.example:443".into()]);
    assert!(m.starts_with("targets.domains[0]: "), "{m}");
    let m = message(&|p| p.targets.exclude = vec!["*bank.example".into()]);
    assert!(m.contains("'*.bank.example'"), "{m}");

    let mut p = base_profile();
    p.targets.exclude = vec!["*.bank.example".into(), "=Bank.example.".into()];
    let compiled = CompiledProfile::compile(&p, &paths()).unwrap();
    assert!(compiled.hosts.exclude.matches("www.bank.example") && compiled.hosts.exclude.matches("bank.example"));
}

#[test]
fn invalid_list_lines_are_skipped_but_the_rest_loads() {
    let dir = std::env::temp_dir().join(format!("fastdpi-policy-badlines-{}", std::process::id()));
    std::fs::create_dir_all(dir.join("lists")).unwrap();
    std::fs::write(dir.join("lists").join("mixed.txt"), "good.example\nhttps://bad.example/\nother.example\n").unwrap();
    let mut p = base_profile();
    p.targets.lists = vec!["mixed".into()];
    let compiled = CompiledProfile::compile(&p, &Paths::with_root(&dir)).unwrap();
    assert!(compiled.hosts.matches("good.example") && compiled.hosts.matches("other.example"));
    assert!(!compiled.hosts.matches("bad.example"));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn user_list_files_are_loaded() {
    let dir = std::env::temp_dir().join(format!("fastdpi-policy-lists-{}", std::process::id()));
    std::fs::create_dir_all(dir.join("lists")).unwrap();
    std::fs::write(dir.join("lists").join("mine.txt"), "# mine\nmy-blocked.example\n").unwrap();
    let mut p = base_profile();
    p.targets.lists = vec!["mine".into()];
    let compiled = CompiledProfile::compile(&p, &Paths::with_root(&dir)).unwrap();
    assert!(compiled.hosts.matches("www.my-blocked.example"));
    assert!(!compiled.hosts.matches("discord.com"));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn concurrent_use_does_not_deadlock() {
    let policy = Arc::new(policy_with(base_profile()));
    let start = Instant::now();
    let workers: Vec<_> = (0..4u16)
        .map(|t| {
            let policy = policy.clone();
            std::thread::spawn(move || {
                for i in 0..2000u16 {
                    let f = flow(t * 10_000 + i % 500, "203.0.113.5:443");
                    let now = start + Duration::from_millis(u64::from(i));
                    policy.decide(
                        &meta(f, u32::from(i % 3), now),
                        &tls(if i % 2 == 0 { "discord.com" } else { "x.example" }),
                    );
                    match i % 4 {
                        0 => drop(policy.on_signal(&f, HELLO, now)),
                        1 => drop(policy.on_signal(&f, Signal::Reset, now)),
                        2 => drop(policy.tick(now + Duration::from_secs(6))),
                        _ => drop(policy.stats()),
                    }
                }
            })
        })
        .collect();
    for w in workers {
        w.join().unwrap();
    }
}

#[test]
fn kernel_filters() {
    let compiled = CompiledProfile::compile(&Profile::default(), &paths()).unwrap();
    let f = compiled.filters();
    assert!(f.divert.starts_with("!impostor and !loopback and ("));
    assert!(f.divert.contains("(tcp.DstPort == 443) and tcp.PayloadLength > 5 and tcp.Payload[0] == 0x16"));
    assert!(f.divert.contains("(tcp.DstPort == 80) and tcp.PayloadLength > 4"));
    assert!(f.divert.contains("udp.PayloadLength >= 1200 and udp.Payload[0] >= 0xC0"));
    assert!(!f.divert.contains("udp.DstPort == 53"), "dns off");
    assert!(!f.divert.contains("0x46"), "voice off");
    let sniff = f.sniff.unwrap();
    assert!(sniff.starts_with("!loopback and tcp and ((inbound and ((tcp.SrcPort == 443) or (tcp.SrcPort == 80))"));
    assert!(sniff.contains("tcp.Payload[5] == 0x02"));
    assert!(f.socket.is_none());
    assert_eq!(f.divert.matches('(').count(), f.divert.matches(')').count());

    let mut p = Profile::default();
    p.scope.mode = ScopeMode::Apps;
    p.scope.apps = vec!["chrome.exe".into()];
    p.dns.mode = DnsMode::Redirect;
    p.dns.upstream_v6 = Some("[2a02:6b8::feed:ff]:1253".parse().unwrap());
    p.voice.enabled = true;
    p.quic.action = QuicAction::Pass;
    p.http.enabled = false;
    let f = CompiledProfile::compile(&p, &paths()).unwrap().filters();
    assert!(f.divert.contains("(outbound and udp and udp.DstPort == 53)"));
    assert!(f.divert.contains("udp.SrcPort == 1253 and ip.SrcAddr == 77.88.8.8"));
    assert!(f.divert.contains("ipv6.SrcAddr == 2a02:6b8::feed:ff"));
    assert!(f.divert.contains("udp.PayloadLength == 74"));
    assert!(f.divert.contains("udp.Payload[4] == 0x21"));
    assert!(f.divert.contains("(udp.DstPort >= 19294 and udp.DstPort <= 19344)"));
    assert!(!f.divert.contains("udp.PayloadLength >= 1200"), "quic pass");
    assert!(!f.divert.contains("tcp.DstPort == 80"), "http off");
    let sniff = f.sniff.unwrap();
    assert!(!sniff.contains("0x48"), "no http response clause");
    assert!(f.socket.unwrap().contains("event == CONNECT"));

    let mut p = Profile::default();
    p.tls.enabled = false;
    p.http.enabled = false;
    p.quic.enabled = false;
    let f = CompiledProfile::compile(&p, &paths()).unwrap().filters();
    assert_eq!(f.divert, "false");
    assert_eq!(f.sniff, None);
}

const MILLIS: Duration = Duration::from_millis(1);

/// The field case (static.wattpad.com, level 0 to 7 within a second): a
/// browser opens six connections at once, the DPI drops every hello, and
/// each connection retransmits it every 200 ms. Each retransmission used to
/// count at whatever level the host had just reached.
#[test]
fn a_burst_of_parallel_connections_climbs_one_level() {
    let mut p = base_profile();
    // Nine levels, like the turkey chain.
    p.tls.fallback = (2..=9).map(|n| format!("split({n})").as_str().into()).collect();
    let policy = policy_with(p);
    let host = "static.blocked.test";
    let level = || policy.learned().into_iter().find(|e| e.host == host).map_or(0, |e| e.level);
    let now = Instant::now();
    let burst: Vec<FlowKey> = (1..=6).map(|port| flow(port, "203.0.113.5:443")).collect();
    for f in &burst {
        policy.decide(&meta(*f, 1, now), &tls(host));
    }
    for round in 1..=4u32 {
        for f in &burst {
            policy.decide(&meta(*f, 1, now + 200 * round * MILLIS), &tls(host));
        }
    }
    let out = policy.tick(now + SECOND);
    assert_eq!(escalations(&out), [(0, 1)], "{out:?}");
    assert_eq!(level(), 1);

    // New connections fail fast at level 1 too (their hellos are sent
    // again twice): within `auto.dwell` they are counted, but do not move
    // the host on.
    for port in 10..14 {
        let f = flow(port, "203.0.113.5:443");
        policy.decide(&meta(f, 1, now + 2 * SECOND), &tls(host));
        policy.decide(&meta(f, 1, now + 2250 * MILLIS), &tls(host));
        policy.decide(&meta(f, 1, now + 2500 * MILLIS), &tls(host));
    }
    assert_eq!(level(), 1);
    // One after it does.
    let f = flow(20, "203.0.113.5:443");
    policy.decide(&meta(f, 1, now + 7 * SECOND), &tls(host));
    policy.decide(&meta(f, 1, now + 7250 * MILLIS), &tls(host));
    let d = policy.decide(&meta(f, 1, now + 7500 * MILLIS), &tls(host));
    assert_eq!(level_of(&d), Some(2));
    assert_eq!(escalations(&policy.tick(now + 7500 * MILLIS)), [(1, 2)]);

    // The last connection times out later at level 2: it started before
    // the host got there, so it does not count there.
    let out = policy.tick(now + 20 * SECOND);
    assert!(matches!(&out[..], [o] if o.level == Some(2) && matches!(o.kind, OutcomeKind::Failure { .. })), "{out:?}");
    assert_eq!(level(), 2);
    assert_eq!(policy.stats().escalations, 2);
}

#[test]
fn dwell_can_be_turned_off() {
    for (dwell, expected) in [(5, 1), (0, 2)] {
        let mut p = base_profile();
        p.auto.fail_threshold = 1;
        p.auto.dwell = dwell;
        let policy = policy_with(p);
        let now = Instant::now();
        // Each connection's hello is retransmitted twice, 50 ms apart.
        for port in 1..=2u16 {
            let f = flow(port, "203.0.113.5:443");
            let at = now + 200 * MILLIS * u32::from(port);
            policy.decide(&meta(f, 1, at), &tls("discord.com"));
            policy.decide(&meta(f, 1, at + 50 * MILLIS), &tls("discord.com"));
            policy.decide(&meta(f, 1, at + 100 * MILLIS), &tls("discord.com"));
        }
        assert_eq!(policy.learned()[0].level, expected, "dwell {dwell}");
    }
}

/// Two connections to `host` started at `at` that time out together.
fn two_failures(policy: &Policy, port: u16, host: &str, at: Instant) -> Vec<Outcome> {
    for port in port..port + 2 {
        policy.decide(&meta(flow(port, "203.0.113.5:443"), 1, at), &tls(host));
    }
    policy.tick(at + policy.options.handshake_timeout)
}

fn escalations(out: &[Outcome]) -> Vec<(usize, usize)> {
    out.iter()
        .filter_map(|o| match o.kind {
            OutcomeKind::Escalated { from, to } => Some((from, to)),
            _ => None,
        })
        .collect()
}

/// The field case of Roblox, stuck on a last level that kept failing.
#[test]
fn a_host_whose_whole_chain_fails_starts_over_ever_more_slowly() {
    let policy = policy_with(base_profile());
    let host = "discord.com";
    let restarts = || policy.learned_detailed()[0].1.restarts;
    let t = Instant::now();
    assert_eq!(escalations(&two_failures(&policy, 1, host, t)), [(0, 1)]);
    assert_eq!(escalations(&two_failures(&policy, 3, host, t + 10 * SECOND)), [(1, 2)]);

    // At the top, a success between failures keeps the level that works.
    failing_connection(&policy, 5, host, t + 20 * SECOND);
    succeeding_connection(&policy, 6, host, t + 26 * SECOND);
    let out = failing_connection(&policy, 7, host, t + 27 * SECOND);
    assert!(escalations(&out).is_empty(), "{out:?}");
    assert_eq!(policy.learned()[0].level, 2);

    // The last level failing like the others did starts the chain over.
    let out = two_failures(&policy, 8, host, t + 40 * SECOND);
    assert_eq!(escalations(&out), [(2, 0)]);
    assert_eq!((policy.learned()[0].level, restarts()), (0, 1));
    assert_eq!(policy.learned()[0].strategy, Some(tls_strategy("split(1)")));
    let d = policy.decide(&meta(flow(10, "203.0.113.5:443"), 1, t + 46 * SECOND), &tls(host));
    assert_eq!(strategy_of(&d), "split(1)");
    // Decay keeps the entry at level 0: it remembers the restart.
    policy.tick(t + 46 * SECOND + MINUTES);
    assert_eq!(policy.learned().len(), 1);

    // The next climb waits twice as long on each level: 10 s, not 5.
    let restart_at = t + 45 * SECOND;
    let out = two_failures(&policy, 11, host, restart_at + 2 * SECOND);
    assert!(escalations(&out).is_empty(), "7 s after the restart: {out:?}");
    let out = failing_connection(&policy, 13, host, restart_at + 6 * SECOND);
    assert_eq!(escalations(&out), [(0, 1)], "11 s after the restart");

    // A success ends the back-off.
    succeeding_connection(&policy, 14, host, restart_at + 12 * SECOND);
    assert_eq!((policy.learned()[0].level, restarts()), (1, 0));
}

#[test]
fn forgetting_a_host_discards_its_connections_in_flight() {
    let policy = policy_with(base_profile());
    let t = Instant::now();
    two_failures(&policy, 1, "discord.com", t);
    for port in 3..=4 {
        policy.decide(&meta(flow(port, "203.0.113.5:443"), 1, t + 10 * SECOND), &tls("discord.com"));
    }
    assert_eq!(policy.forget(Some("discord.com")), 1);
    // They tested level 1, which the host is no longer on.
    let out = policy.tick(t + 20 * SECOND);
    assert_eq!(out.len(), 2, "{out:?}");
    assert!(escalations(&out).is_empty());
    assert!(policy.learned().is_empty());
}

#[test]
fn connections_in_flight_during_a_reload_do_not_count() {
    let policy = policy_with(base_profile());
    let now = Instant::now();
    for port in 1..=2 {
        policy.decide(&meta(flow(port, "203.0.113.5:443"), 1, now), &tls("discord.com"));
    }
    policy.swap_profile(CompiledProfile::compile(&base_profile(), &paths()).unwrap());
    let out = policy.tick(now + policy.options.handshake_timeout);
    assert_eq!(out.len(), 2, "both fail: {out:?}");
    assert!(policy.learned().is_empty(), "but say nothing about the reloaded chain");
}

/// Connections that started while a host was only observed tested no
/// strategy: when they fail after it was auto-listed (a retransmitted hello
/// now desynced at level 0, then a timeout), the failure says nothing
/// about level 0 and must not escalate it. Fresh failures after the listing
/// escalate it like any listed host.
#[test]
fn an_auto_listed_host_escalates_on_fresh_failures_only() {
    let policy = policy_with(base_profile());
    let host = "newly-blocked.example";
    let level = || policy.learned().into_iter().find(|e| e.host == host).map(|e| e.level);
    let timeout = policy.options.handshake_timeout;
    let t = Instant::now();
    // Four connections while the host is only observed: the first two time
    // out and list it, the other two are still waiting.
    for port in 1..=2 {
        assert_eq!(
            pass_reason(&policy.decide(&meta(flow(port, "203.0.113.5:443"), 1, t), &tls(host))),
            PassReason::Observing
        );
    }
    for port in 3..=4 {
        policy.decide(&meta(flow(port, "203.0.113.5:443"), 1, t + 2 * SECOND), &tls(host));
    }
    let out = policy.tick(t + timeout);
    assert_eq!(out.last().unwrap().kind, OutcomeKind::AutoListed, "{out:?}");
    assert_eq!(level(), Some(0));

    // Those two retransmit their hello after the listing (desynced at level
    // 0 now), then time out: nothing escalates. (One retransmission is no
    // failure of its own.)
    for port in 3..=4 {
        let d = policy.decide(&meta(flow(port, "203.0.113.5:443"), 1, t + timeout + SECOND), &tls(host));
        assert_eq!(level_of(&d), Some(0));
    }
    let mut out = policy.tick(t + timeout + SECOND);
    out.extend(policy.tick(t + 2 * timeout + 2 * SECOND));
    assert_eq!(out.iter().filter(|o| matches!(o.kind, OutcomeKind::Failure { .. })).count(), 2, "{out:?}");
    assert!(escalations(&out).is_empty(), "{out:?}");
    assert_eq!(level(), Some(0));
    assert_eq!(policy.stats().escalations, 0);

    // One fresh failure is below the threshold, however many stale ones
    // came before it; two escalate at once (no dwell after a listing).
    let later = t + 3 * timeout;
    let out = failing_connection(&policy, 10, host, later);
    assert!(escalations(&out).is_empty(), "{out:?}");
    let out = failing_connection(&policy, 11, host, later + SECOND);
    assert_eq!(escalations(&out), [(0, 1)], "{out:?}");
    assert_eq!(level(), Some(1));
}

fn policy_with_store(profile: Profile, store: LearnedStore) -> Policy {
    Policy::new(CompiledProfile::compile(&profile, &paths()).unwrap(), store, PolicyOptions::default())
}

/// A learned entry as files written before levels kept their strategy
/// have it.
fn learned(host: &str, level: usize) -> LearnedEntry {
    LearnedEntry {
        host: host.into(),
        level,
        auto_listed: false,
        successes: 3,
        failures: 0,
        last_success: Some(1),
        last_failure: None,
        updated: 1,
        strategy: None,
    }
}

#[test]
fn a_shorter_http_chain_never_restarts_the_tls_level_above_it() {
    let mut p = base_profile();
    p.http.fallback = vec!["hostcase split(2)".into()];
    let mut store = LearnedStore::in_memory("default");
    // From before levels were kept per protocol: the level is the TLS one.
    store.upsert(learned("discord.com", 2));
    let policy = policy_with_store(p, store);
    let t = Instant::now();
    // HTTP climbs its own two levels and starts over; the TLS level stays.
    let mut levels = Vec::new();
    for i in 0..4u16 {
        let f = flow(10 + i, "203.0.113.5:80");
        let at = t + 10 * SECOND * u32::from(i);
        levels.push(level_of(&policy.decide(&meta(f, 1, at), &http("discord.com"))));
        policy.on_signal(&f, Signal::HttpResponse { status: 451, location: None }, at);
    }
    assert_eq!(levels, [Some(0), Some(0), Some(1), Some(1)]);
    let d = policy.decide(&meta(flow(20, "203.0.113.5:443"), 1, t + 40 * SECOND), &tls("discord.com"));
    assert_eq!(level_of(&d), Some(2));

    // A level beyond every chain (one that got shorter) is the end of it.
    let mut store = LearnedStore::in_memory("default");
    store.upsert(learned("discord.com", 7));
    let policy = policy_with_store(base_profile(), store);
    assert_eq!(escalations(&two_failures(&policy, 1, "discord.com", t)), [(2, 0)]);
}

/// Two plain-HTTP requests to `host` from `port` on, answered with 451.
fn two_http_blocks(policy: &Policy, port: u16, host: &str, at: Instant) -> Vec<Outcome> {
    let mut out = Vec::new();
    for port in port..port + 2 {
        let f = flow(port, "203.0.113.5:80");
        policy.decide(&meta(f, 1, at), &http(host));
        out.extend(policy.on_signal(&f, Signal::HttpResponse { status: 451, location: None }, at));
    }
    out
}

/// TLS and plain HTTP learn separate levels: what plain HTTP runs into (a
/// long poll, an upload, a block of port 80 only) must never push the
/// host's TLS connections up their chain, towards fakes that break servers.
#[test]
fn http_and_tls_levels_are_learned_separately() {
    let mut p = base_profile();
    p.targets.all = true;
    p.http.fallback = vec!["hostcase split(2)".into(), "disorder(1)".into()];
    let policy = policy_with(p);
    let t = Instant::now();
    let decide = |port: u16, l7: &L7, at: Instant| {
        let remote = if matches!(l7, L7::Http(_)) { "203.0.113.5:80" } else { "203.0.113.5:443" };
        let d = policy.decide(&meta(flow(port, remote), 1, at), l7);
        (level_of(&d), strategy_of(&d))
    };
    assert_eq!(escalations(&two_http_blocks(&policy, 1, "news.example", t)), [(0, 1)]);
    assert_eq!(decide(10, &http("news.example"), t + SECOND), (Some(1), "hostcase split(2)".into()));
    assert_eq!(decide(11, &tls("news.example"), t + SECOND), (Some(0), "split(1)".into()));

    // And the other way round.
    assert_eq!(escalations(&two_failures(&policy, 20, "news.example", t + 10 * SECOND)), [(0, 1)]);
    let later = t + 20 * SECOND;
    assert_eq!(decide(30, &tls("news.example"), later), (Some(1), "disorder(1)".into()));
    assert_eq!(decide(31, &http("news.example"), later), (Some(1), "hostcase split(2)".into()));
    let keys: Vec<String> = policy.learned().into_iter().map(|e| e.host).collect();
    assert_eq!(keys, ["http:news.example", "news.example"]);

    // Forgetting the host forgets both.
    assert_eq!(policy.forget(Some("news.example")), 2);
}

/// A plain-HTTP request without a response head in time is what a long
/// poll or a slow upload looks like as much as a block (a dropped request
/// is retransmitted, a reset or a block page say so).
#[test]
fn an_unanswered_http_request_is_weak_evidence() {
    let mut p = base_profile();
    p.http.fallback = vec!["hostcase split(2)".into()];
    let policy = policy_with(p);
    let t = Instant::now();
    let unanswered = |port: u16, host: &str, at: Instant| {
        policy.decide(&meta(flow(port, "203.0.113.5:80"), 1, at), &http(host));
        policy.tick(at + policy.options.handshake_timeout)
    };
    // Only observed (sent unchanged): no verdict, and never listed.
    for i in 0..4u16 {
        assert!(unanswered(i, "longpoll.example", t + 10 * SECOND * u32::from(i)).is_empty());
    }
    assert!(policy.learned().is_empty());
    assert_eq!(policy.stats().failures, 0);

    // Desynced: a failure that counts towards the HTTP level only.
    let out = unanswered(10, "discord.com", t);
    assert!(failure_reason(&out).contains("no response"), "{out:?}");
    let out = unanswered(11, "discord.com", t + SECOND);
    assert_eq!(escalations(&out), [(0, 1)]);
    let d = policy.decide(&meta(flow(12, "203.0.113.5:443"), 1, t + 2 * SECOND), &tls("discord.com"));
    assert_eq!(level_of(&d), Some(0));
}

#[test]
fn escalating_records_the_strategy_of_the_level() {
    let policy = policy_with(base_profile());
    let t = Instant::now();
    two_failures(&policy, 1, "discord.com", t);
    assert_eq!(policy.learned()[0].strategy, Some(tls_strategy("disorder(1)")));
    two_failures(&policy, 3, "discord.com", t + 10 * SECOND);
    assert_eq!(policy.learned()[0].strategy, Some(tls_strategy("fake disorder(2)")));

    // HTTP levels name the HTTP chain.
    let mut p = base_profile();
    p.http.fallback = vec!["hostcase split(2)".into()];
    let policy = policy_with(p);
    for (i, port) in [1u16, 2].into_iter().enumerate() {
        let f = flow(port, "203.0.113.5:80");
        policy.decide(&meta(f, 1, t + SECOND * i as u32), &http("discord.com"));
        policy.on_signal(&f, Signal::HttpResponse { status: 451, location: None }, t + SECOND * i as u32);
    }
    let pin = LearnedStrategy { chain: RuleKind::Http, text: "hostcase split(2)".into() };
    assert_eq!(policy.learned()[0].strategy, Some(pin));
}

/// Records a SYN-ACK from 203.0.113.5, the server of `level_and_strategy`
/// and `failing_connection`, that says Unix: MD5-only fakes may go there
/// (see `server_os`).
fn see_unix_server(policy: &Policy) {
    policy.record_synack_ttl([203, 0, 113, 5].into(), 64 - 12);
}

fn level_and_strategy(policy: &Policy, port: u16, host: &str) -> (Option<usize>, String) {
    let d = policy.decide(&meta(flow(port, "203.0.113.5:443"), 1, Instant::now()), &tls(host));
    (level_of(&d), strategy_of(&d))
}

/// A learned entry with the strategy its level stands for.
fn pinned(host: &str, level: usize, strategy: LearnedStrategy) -> LearnedEntry {
    LearnedEntry { strategy: Some(strategy), ..learned(host, level) }
}

#[test]
fn learned_levels_follow_their_strategy_when_the_chain_changes() {
    let mut store = LearnedStore::in_memory("default");
    store.upsert(pinned("discord.com", 1, tls_strategy("disorder(1)")));
    store.upsert(pinned("blocked.test", 2, tls_strategy("fake disorder(2)")));
    // From before levels kept their strategy: a bare position.
    store.upsert(learned("old.blocked.test", 2));
    let compiled = CompiledProfile::compile(&base_profile(), &paths()).unwrap();
    let policy = Policy::new(compiled, store, PolicyOptions::default());
    assert_eq!(level_and_strategy(&policy, 1, "discord.com"), (Some(1), "disorder(1)".into()));

    // The chain is reordered: each level follows its strategy.
    let mut p = base_profile();
    p.tls.fallback = vec!["fake disorder(2)".into(), "disorder(1)".into()];
    policy.swap_profile(CompiledProfile::compile(&p, &paths()).unwrap());
    assert_eq!(level_and_strategy(&policy, 2, "discord.com"), (Some(2), "disorder(1)".into()));
    assert_eq!(level_and_strategy(&policy, 3, "blocked.test"), (Some(1), "fake disorder(2)".into()));
    assert_eq!(level_and_strategy(&policy, 4, "old.blocked.test"), (Some(2), "disorder(1)".into()), "as before");
    assert!(policy.save_learned().is_ok());

    // A strategy that left the chain: back to level 0.
    p.tls.fallback = vec!["disorder(1)".into(), "disorder(3)".into()];
    policy.swap_profile(CompiledProfile::compile(&p, &paths()).unwrap());
    assert_eq!(level_and_strategy(&policy, 5, "discord.com"), (Some(1), "disorder(1)".into()));
    assert_eq!(level_and_strategy(&policy, 6, "blocked.test"), (Some(0), "split(1)".into()));
    let entry = policy.learned().into_iter().find(|e| e.host == "blocked.test").unwrap();
    assert_eq!(entry.strategy, Some(tls_strategy("split(1)")));
    // Cosmetic edits do not move anything: strategies compare as fastdpi
    // writes them.
    p.tls.fallback = vec!["disorder( 1 )".into(), "disorder(3)".into()];
    policy.swap_profile(CompiledProfile::compile(&p, &paths()).unwrap());
    assert_eq!(level_and_strategy(&policy, 7, "discord.com"), (Some(1), "disorder(1)".into()));
}

#[test]
fn levels_follow_their_strategy_when_the_engine_starts() {
    // The turkey chains were reordered (December 2026): a host learned at
    // the low-TTL fake, then level 0, finds it at level 1 now.
    let turkey = fastdpi_config::ProfileStore::new(paths()).load("turkey").unwrap();
    let blocked = turkey.rules.iter().find(|r| r.name == "tr-blocked").unwrap().tls.clone().unwrap();
    let ttl = displayed(&blocked.fallback[0]);
    let md5 = displayed(&blocked.strategy);
    let mut store = LearnedStore::in_memory("turkey");
    store.upsert(pinned("www.wattpad.com#tr-blocked", 0, tls_strategy(&ttl)));
    // An auto-listed host learned on the MD5-only fake when it led the
    // profile-level chain keeps it, two levels up now.
    store.upsert(LearnedEntry { auto_listed: true, ..pinned("listed.example", 0, tls_strategy(&md5)) });
    let compiled = CompiledProfile::compile(&turkey, &paths()).unwrap();
    let policy = Policy::new(compiled, store, PolicyOptions::default());
    see_unix_server(&policy);
    assert_eq!(level_and_strategy(&policy, 1, "www.wattpad.com"), (Some(1), ttl));
    assert_eq!(level_and_strategy(&policy, 2, "listed.example"), (Some(2), md5));
}

/// Whether `strategy` sends a fake that only its MD5 signature keeps from
/// the server, which Windows servers accept.
fn md5_only(strategy: &str) -> bool {
    use fastdpi_desync::{Action, Fooling};
    let strategy: fastdpi_desync::Strategy = strategy.parse().unwrap();
    strategy.actions.iter().any(|a| match a {
        Action::Fake(o) | Action::FakedSplit { fake: o, .. } | Action::FakedDisorder { fake: o, .. } => {
            o.fooling == [Fooling::Md5Sig]
        }
        _ => false,
    })
}

#[test]
fn turkey_lists_a_slow_unlisted_server_on_a_ttl_limited_fake() {
    // e-Devlet is not blocked, but its server can be slow to answer (more
    // than 5 s in the field). Two timeouts within `auto.window` auto-list it, and its
    // next connections used to get the MD5-only fake, which breaks it (a
    // Windows server accepts MD5-signed segments).
    let turkey = fastdpi_config::ProfileStore::new(paths()).load("turkey").unwrap();
    let policy = policy_with(turkey.clone());
    see_unix_server(&policy);
    let host = "www.turkiye.gov.tr";
    let now = Instant::now();
    failing_connection(&policy, 1, host, now);
    let out = failing_connection(&policy, 2, host, now + SECOND);
    assert_eq!(out.last().unwrap().kind, OutcomeKind::AutoListed, "{out:?}");
    let (level, strategy) = level_and_strategy(&policy, 3, host);
    assert_eq!((level, strategy.clone()), (Some(0), displayed(&turkey.tls.strategy)));
    assert_eq!(strategy, displayed(&"fake(ttl=auto, fooling=md5sig) split(1)".into()));
    assert!(!md5_only(&strategy));
    // More timeouts move it on, still not onto the MD5-only fake: that
    // takes two levels failing.
    let t = now + 10 * SECOND;
    let mut out = failing_connection(&policy, 4, host, t);
    out.extend(failing_connection(&policy, 5, host, t + SECOND));
    assert_eq!(escalations(&out), [(0, 1)], "{out:?}");
    let (_, strategy) = level_and_strategy(&policy, 6, host);
    assert!(!md5_only(&strategy), "{strategy}");

    // The listed sites still start on what worked in the field tests.
    for (port, host, start) in [
        (10, "www.wattpad.com", "fake(fooling=md5sig) split(1)"),
        (11, "www.roblox.com", "fake(fooling=md5sig) split(1)"),
        (12, "discord.com", "fake disorder(2)"),
    ] {
        assert_eq!(level_and_strategy(&policy, port, host), (Some(0), start.to_string()), "{host}");
    }
}

#[test]
fn universal_moves_a_slow_server_off_level_0_onto_a_ttl_limited_fake() {
    // With every site targeted, the same two timeouts escalate e-Devlet
    // from level 0; level 1 used to be the MD5-only fake.
    let universal = fastdpi_config::ProfileStore::new(paths()).load("universal").unwrap();
    let policy = policy_with(universal);
    see_unix_server(&policy);
    let host = "www.turkiye.gov.tr";
    let now = Instant::now();
    assert!(!md5_only(&level_and_strategy(&policy, 1, host).1));
    failing_connection(&policy, 2, host, now);
    let out = failing_connection(&policy, 3, host, now + SECOND);
    assert_eq!(escalations(&out), [(0, 1)], "{out:?}");
    let (level, strategy) = level_and_strategy(&policy, 4, host);
    assert_eq!(level, Some(1));
    assert!(!md5_only(&strategy), "{strategy}");
    // Only a second level failing reaches it.
    let t = now + 10 * SECOND;
    let mut out = failing_connection(&policy, 5, host, t);
    out.extend(failing_connection(&policy, 6, host, t + SECOND));
    assert_eq!(escalations(&out), [(1, 2)], "{out:?}");
    assert!(md5_only(&level_and_strategy(&policy, 7, host).1));
}

fn displayed(spec: &StrategySpec) -> String {
    spec.parse().unwrap().to_string()
}

#[test]
fn http_levels_follow_the_http_chain() {
    let mut p = base_profile();
    p.http.strategy = "split(2)".into();
    p.http.fallback = vec!["hostcase split(2)".into(), "disorder(1)".into()];
    let mut store = LearnedStore::in_memory("default");
    let pin = LearnedStrategy { chain: RuleKind::Http, text: "hostcase split(2)".into() };
    store.upsert(pinned("http:discord.com", 1, pin));
    let policy = policy_with_store(p.clone(), store);
    // Only the HTTP chain has it; the TLS chain would have reset the level.
    p.http.fallback = vec!["disorder(1)".into(), "hostcase split(2)".into()];
    policy.swap_profile(CompiledProfile::compile(&p, &paths()).unwrap());
    assert_eq!(policy.learned()[0].level, 2);
    let d = policy.decide(&meta(flow(1, "203.0.113.5:80"), 1, Instant::now()), &http("discord.com"));
    assert_eq!(strategy_of(&d), "hostcase split(2)");
}

/// An entry of a rule the profile no longer has keeps its level and its
/// strategy through decay: its level indexes nothing here, and when the
/// rule comes back with another chain the level must still follow the
/// strategy the host learned.
#[test]
fn decay_leaves_the_entries_of_a_removed_rule_alone() {
    let with_rule = |fallback: &[&str]| {
        let mut p = base_profile();
        p.rules = vec![fastdpi_config::HostRule {
            name: "gone".into(),
            domains: vec!["ruled.test".into()],
            tls: Some(fastdpi_config::StrategyChain {
                strategy: "split(1)".into(),
                fallback: fallback.iter().map(|s| (*s).into()).collect(),
            }),
            ..Default::default()
        }];
        p
    };
    let now = unix_now();
    let mut store = LearnedStore::in_memory("default");
    let entry = LearnedEntry {
        last_success: Some(now),
        updated: now,
        ..pinned("ruled.test#gone", 2, tls_strategy("fake disorder(2)"))
    };
    store.upsert_with(entry, DecayState { since: Some(now), streak: 10, ..DecayState::default() });
    // The rule was removed from the profile.
    let policy = policy_with_store(base_profile(), store);
    let t = Instant::now();
    policy.advance_clock(DAY + MINUTES);
    policy.tick(t + MINUTES);
    assert!(policy.take_decay_events().is_empty());
    let entry = policy.learned().into_iter().find(|e| e.host == "ruled.test#gone").unwrap();
    assert_eq!((entry.level, entry.strategy), (2, Some(tls_strategy("fake disorder(2)"))));

    // The rule is back with the learned strategy elsewhere in its chain.
    let back = with_rule(&["disorder(3)", "disorder(1)", "fake disorder(2)"]);
    policy.swap_profile(CompiledProfile::compile(&back, &paths()).unwrap());
    assert_eq!(level_and_strategy(&policy, 1, "ruled.test"), (Some(3), "fake disorder(2)".into()));
}

#[test]
fn a_success_teaches_an_old_entry_its_strategy() {
    let mut store = LearnedStore::in_memory("default");
    store.upsert(learned("discord.com", 1));
    let policy = policy_with_store(base_profile(), store);
    let now = Instant::now();
    succeeding_connection(&policy, 1, "discord.com", now);
    assert_eq!(policy.learned()[0].strategy, Some(tls_strategy("disorder(1)")));
}

/// A proxy-style request (`GET http://a/` with `Host: b`) is targeted when
/// either name is: the server goes by the request line, DPI boxes mostly
/// by the Host header.
#[test]
fn absolute_form_http_targets_by_either_name() {
    let mut p = base_profile();
    p.targets.auto_hostlist = false;
    let policy = policy_with(p);
    let now = Instant::now();
    let request = |target: &str, host: &str| {
        let text = format!("GET http://{target}/ HTTP/1.1\r\nHost: {host}\r\n\r\n");
        fastdpi_proto::inspect(6, 80, text.as_bytes())
    };
    let decide = |port, l7: &L7| policy.decide(&meta(flow(port, "203.0.113.5:80"), 1, now), l7);
    let host = |d: &Decision| match d {
        Decision::Desync { host, .. } => host.as_deref().map(str::to_string),
        other => panic!("expected desync, got {other:?}"),
    };
    assert_eq!(host(&decide(1, &request("discord.com", "example.org"))).as_deref(), Some("discord.com"));
    assert_eq!(host(&decide(2, &request("example.org", "discord.com"))).as_deref(), Some("discord.com"));
    assert_eq!(pass_reason(&decide(3, &request("example.org", "example.net"))), PassReason::NotTargeted);
    // An excluded name is not used to reach a target.
    assert_eq!(pass_reason(&decide(4, &request("safe.blocked.test", "example.net"))), PassReason::NotTargeted);
}

/// The TLS chain of `profile`'s rule `rule` (the profile-level one with
/// None), as decisions display it.
fn tls_chain(profile: &Profile, rule: Option<&str>) -> Vec<String> {
    let (strategy, fallback) = match rule {
        Some(name) => {
            let rule = profile.rules.iter().find(|r| r.name == name).unwrap();
            let chain = rule.tls.as_ref().unwrap();
            (&chain.strategy, &chain.fallback)
        }
        None => (&profile.tls.strategy, &profile.tls.fallback),
    };
    std::iter::once(strategy).chain(fallback).map(displayed).collect()
}

/// Built-in profile `name`.
fn builtin_profile(name: &str) -> Profile {
    fastdpi_config::ProfileStore::new(paths()).load(name).unwrap()
}

const WINDOWS: &str = "203.0.113.5";
const LINUX: &str = "203.0.113.6";
/// No SYN-ACK seen.
const UNSEEN: &str = "203.0.113.7";
/// A SYN-ACK from a stack that starts at 255: no guess.
const GEAR: &str = "203.0.113.8";

/// Records the SYN-ACKs of the servers above.
fn see_servers(policy: &Policy) {
    let ip = |s: &str| s.parse::<IpAddr>().unwrap();
    policy.record_synack_ttl(ip(WINDOWS), 128 - 17);
    policy.record_synack_ttl(ip(LINUX), 64 - 12);
    policy.record_synack_ttl(ip(GEAR), 255 - 9);
    assert_eq!(policy.server_os(ip(WINDOWS)), Some(ServerOs::Windows));
    assert_eq!(policy.server_os(ip(LINUX)), Some(ServerOs::Unix));
    assert_eq!(policy.server_os(ip(UNSEEN)), None);
    assert_eq!(policy.server_os(ip(GEAR)), None, "above 128: no guess");
}

/// Level and strategy of a TLS connection to `remote` for `host`.
fn decided(policy: &Policy, port: u16, remote: &str, host: &str, now: Instant) -> (usize, String) {
    let d = policy.decide(&meta(flow(port, &format!("{remote}:443")), 1, now), &tls(host));
    (level_of(&d).unwrap_or_else(|| panic!("{host} at {remote}: {d:?}")), strategy_of(&d))
}

#[test]
fn server_os_from_the_synack_ttl() {
    assert_eq!(ServerOs::from_synack_ttl(0), None);
    assert_eq!(ServerOs::from_synack_ttl(1), Some(ServerOs::Unix));
    assert_eq!(ServerOs::from_synack_ttl(64), Some(ServerOs::Unix));
    assert_eq!(ServerOs::from_synack_ttl(65), Some(ServerOs::Windows));
    assert_eq!(ServerOs::from_synack_ttl(128), Some(ServerOs::Windows));
    assert_eq!(ServerOs::from_synack_ttl(129), None);
    assert_eq!(ServerOs::from_synack_ttl(255), None);
}

#[test]
fn md5_only_fakes_never_go_to_a_windows_server_in_universal() {
    // A Windows server accepts segments with an MD5 option, so the fake
    // hello of `fake(fooling=md5sig)` becomes stream data there (banks,
    // e-Devlet, Outlook in the Turkish field test).
    let universal = builtin_profile("universal");
    let known = tls_chain(&universal, Some("known"));
    let chain = tls_chain(&universal, None);
    let md5_only = |s: &str| s.parse::<fastdpi_desync::Strategy>().unwrap().md5_only_fakes();
    assert!(md5_only(&known[0]) && !md5_only(&known[1]));
    assert!(!md5_only(&chain[0]) && !md5_only(&chain[1]) && md5_only(&chain[2]) && md5_only(&chain[3]));
    assert!(!md5_only(&chain[4]));

    let mut store = LearnedStore::in_memory("universal");
    store.upsert(pinned("example.com", 2, tls_strategy(&chain[2])));
    store.upsert(pinned("example.net", 3, tls_strategy(&chain[3])));
    let policy = policy_with_store(universal, store);
    see_servers(&policy);
    let now = Instant::now();

    // `known` starts on the MD5-only fake: kept for Linux front ends,
    // skipped for Windows and for servers whose system is not known (no
    // confirmed SYN-ACK, or one from a stack that starts at 255), which
    // may be Windows behind a front end.
    assert_eq!(decided(&policy, 1, LINUX, "www.wattpad.com", now), (0, known[0].clone()));
    for remote in [WINDOWS, UNSEEN, GEAR] {
        assert_eq!(decided(&policy, 2, remote, "www.wattpad.com", now), (1, known[1].clone()), "{remote}");
    }
    // The profile-level chain starts TTL-limited: no change.
    assert_eq!(decided(&policy, 3, WINDOWS, "example.org", now), (0, chain[0].clone()));
    assert_eq!(decided(&policy, 3, UNSEEN, "example.org", now), (0, chain[0].clone()));
    // Hosts learned at the MD5-only levels move past them unless the
    // server is known to be Unix.
    assert_eq!(decided(&policy, 4, LINUX, "example.com", now), (2, chain[2].clone()));
    for remote in [WINDOWS, UNSEEN, GEAR] {
        assert_eq!(decided(&policy, 5, remote, "example.com", now), (4, chain[4].clone()), "{remote}");
        assert_eq!(decided(&policy, 6, remote, "example.net", now), (4, chain[4].clone()), "{remote}");
    }

    // Skipping is no failure, and the learned levels stay as they were.
    assert_eq!((policy.stats().failures, policy.stats().escalations), (0, 0));
    let level = |host: &str| policy.learned().into_iter().find(|e| e.host == host).map(|e| e.level);
    assert_eq!((level("example.com"), level("example.net")), (Some(2), Some(3)));
    assert_eq!(level("www.wattpad.com#known"), None);
}

#[test]
fn failures_on_the_level_skipped_to_move_on_from_there() {
    let universal = builtin_profile("universal");
    let chain = tls_chain(&universal, None);
    let mut store = LearnedStore::in_memory("universal");
    store.upsert(pinned("example.com", 2, tls_strategy(&chain[2])));
    let policy = policy_with_store(universal, store);
    see_servers(&policy);
    let now = Instant::now();
    let mut out = Vec::new();
    for port in [1u16, 2] {
        let t = now + SECOND * u32::from(port);
        assert_eq!(decided(&policy, port, WINDOWS, "example.com", t), (4, chain[4].clone()));
        out.extend(policy.tick(t + policy.options.handshake_timeout));
    }
    // Level 4 failed: on to 5, not to 3, which would be skipped to 4 again.
    assert_eq!(escalations(&out), [(4, 5)], "{out:?}");
    assert_eq!(decided(&policy, 3, WINDOWS, "example.com", now + 20 * SECOND), (5, chain[5].clone()));
}

#[test]
fn md5_only_fakes_never_go_to_a_windows_server_in_turkey() {
    let turkey = builtin_profile("turkey");
    let roblox = tls_chain(&turkey, Some("roblox"));
    let listed = tls_chain(&turkey, Some("tr-blocked"));
    let chain = tls_chain(&turkey, None);
    // A host auto mode listed on its own, learned at the MD5-only fake.
    let mut store = LearnedStore::in_memory("turkey");
    store.upsert(LearnedEntry { auto_listed: true, ..pinned("example.com", 2, tls_strategy(&chain[2])) });
    let policy = policy_with_store(turkey, store);
    see_servers(&policy);
    let now = Instant::now();

    assert_eq!(decided(&policy, 1, LINUX, "roblox.com", now), (0, roblox[0].clone()));
    assert_eq!(decided(&policy, 2, WINDOWS, "roblox.com", now), (1, roblox[1].clone()));
    assert_eq!(decided(&policy, 3, LINUX, "www.wattpad.com", now), (0, listed[0].clone()));
    assert_eq!(decided(&policy, 4, WINDOWS, "www.wattpad.com", now), (1, listed[1].clone()));
    // Levels 2, 3 and 4 all have MD5-only fakes.
    assert_eq!(decided(&policy, 5, LINUX, "example.com", now), (2, chain[2].clone()));
    assert_eq!(decided(&policy, 6, WINDOWS, "example.com", now), (5, chain[5].clone()));
    // A server whose system is not known is treated as Windows.
    assert_eq!(decided(&policy, 7, UNSEEN, "roblox.com", now), (1, roblox[1].clone()));
    assert_eq!(decided(&policy, 8, GEAR, "example.com", now), (5, chain[5].clone()));
    assert_eq!((policy.stats().failures, policy.stats().escalations), (0, 0));
}

#[test]
fn a_chain_of_md5_only_fakes_leaves_a_windows_server_alone() {
    let mut p = base_profile();
    p.targets.all = true;
    p.tls.strategy = "fake(fooling=md5sig) split(1)".into();
    p.tls.fallback = vec!["fake(fooling=md5sig) disorder(1)".into()];
    let policy = policy_with(p);
    see_servers(&policy);
    let now = Instant::now();
    let decide = |port, remote: &str, l7: &L7| policy.decide(&meta(flow(port, &format!("{remote}:443")), 1, now), l7);
    for remote in [WINDOWS, UNSEEN, GEAR] {
        assert_eq!(pass_reason(&decide(1, remote, &tls("discord.com"))), PassReason::NotUnixServer, "{remote}");
        assert_eq!(pass_reason(&decide(2, remote, &tls_without_sni())), PassReason::NotUnixServer, "{remote}");
    }
    assert_eq!(level_of(&decide(3, LINUX, &tls("discord.com"))), Some(0));
    assert_eq!(level_of(&decide(4, LINUX, &tls_without_sni())), Some(0));
    // The level below when none above is safe.
    let mut p = base_profile();
    p.tls.strategy = "fake disorder(1)".into();
    p.tls.fallback = vec!["fake(fooling=md5sig) disorder(1)".into()];
    let mut store = LearnedStore::in_memory("default");
    store.upsert(pinned("discord.com", 1, tls_strategy("fake(fooling=md5sig) disorder(1)")));
    let policy = policy_with_store(p, store);
    see_servers(&policy);
    assert_eq!(decided(&policy, 5, WINDOWS, "discord.com", now).0, 0);
    assert_eq!(decided(&policy, 6, LINUX, "discord.com", now).0, 1);
}

/// A success of a connection to a server not known to be Unix, sent at the
/// level the host's MD5-only level is skipped to, shows that the host's
/// level works there: it counts towards decay and ends the doubled dwell
/// like any success at the host's level (see `server_os`).
#[test]
fn successes_on_the_level_skipped_to_count_for_the_learned_level() {
    let mut universal = builtin_profile("universal");
    universal.auto.success_bytes = 0;
    let chain = tls_chain(&universal, None);
    let known = tls_chain(&universal, Some("known"));
    let mut store = LearnedStore::in_memory("universal");
    let now = unix_now();
    let seen = |host: &str, level: usize, strategy: &str| LearnedEntry {
        last_success: Some(now),
        updated: now,
        ..pinned(host, level, tls_strategy(strategy))
    };
    store.upsert_with(seen("example.com", 2, &chain[2]), DecayState::changed_at(now));
    // A host that started `known` over three times, now at its MD5-only
    // level 0.
    let restarted = DecayState { restarts: 3, ..DecayState::changed_at(now) };
    store.upsert_with(seen("www.wattpad.com#known", 0, &known[0]), restarted);
    let policy = policy_with_store(universal, store);
    see_servers(&policy);
    let state = |key: &str| policy.learned_detailed().into_iter().find(|(e, _)| e.host == key);
    let t = Instant::now();
    for port in 1..=3u16 {
        let at = t + SECOND * u32::from(port);
        let f = flow(port, &format!("{WINDOWS}:443"));
        let d = policy.decide(&meta(f, 1, at), &tls("example.com"));
        assert_eq!((level_of(&d), strategy_of(&d)), (Some(4), chain[4].clone()));
        policy.on_signal(&f, HELLO, at);
        let f = flow(100 + port, &format!("{WINDOWS}:443"));
        let d = policy.decide(&meta(f, 1, at), &tls("www.wattpad.com"));
        assert_eq!((level_of(&d), strategy_of(&d)), (Some(1), known[1].clone()));
        policy.on_signal(&f, HELLO, at);
    }
    assert_eq!(state("example.com").unwrap().1.streak, 3);
    let (_, decay) = state("www.wattpad.com#known").unwrap();
    assert_eq!((decay.streak, decay.restarts), (3, 0), "a success ends the doubling");

    // The quiet period lowers the level; the restarted host has nothing
    // left to remember.
    policy.advance_clock(DAY + MINUTES);
    policy.tick(t + MINUTES);
    let events = policy.take_decay_events();
    assert!(events.contains(&DecayEvent::Deescalated { host: "example.com".into(), from: 2, to: 1 }), "{events:?}");
    assert!(
        events.contains(&DecayEvent::Forgotten { host: "www.wattpad.com#known".into(), stale: false }),
        "{events:?}"
    );
    assert_eq!(state("example.com").unwrap().0.level, 1);
    assert!(state("www.wattpad.com#known").is_none());
}

/// Escalates discord.com to level 2 of `base_profile`, then lets a quiet
/// day lower it to 1: level 2 is proven.
fn decayed_from_level_2(policy: &Policy, t: Instant) {
    for port in 1..=4 {
        failing_connection(policy, port, "discord.com", t + 10 * SECOND * u32::from(port));
    }
    for port in 10..13 {
        succeeding_connection(policy, port, "discord.com", t + 50 * SECOND);
    }
    policy.advance_clock(DAY + MINUTES);
    policy.tick(t + MINUTES);
    let (entry, decay) = policy.learned_detailed().pop().unwrap();
    assert_eq!((entry.level, decay.proven), (1, Some(2)));
}

#[test]
fn the_proven_level_follows_its_strategy_when_the_chain_changes() {
    let policy = policy_with(base_profile());
    let t = Instant::now();
    decayed_from_level_2(&policy, t);

    // A strategy is inserted above the level the host is on: that level
    // stays, the proven one moves up with its strategy.
    let mut p = base_profile();
    p.tls.fallback = vec!["disorder(1)".into(), "split(2)".into(), "fake disorder(2)".into()];
    policy.swap_profile(CompiledProfile::compile(&p, &paths()).unwrap());
    assert_eq!(policy.learned_detailed()[0].1.proven, Some(3));
    let out = failing_connection(&policy, 20, "discord.com", t + 2 * MINUTES);
    assert_eq!(escalations(&out), [(1, 3)], "{out:?}");
    assert_eq!(level_and_strategy(&policy, 21, "discord.com"), (Some(3), "fake disorder(2)".into()));

    // A proven strategy that left the chain is no longer proven: one
    // failure is below the threshold again.
    let policy = policy_with(base_profile());
    decayed_from_level_2(&policy, t);
    p.tls.fallback = vec!["disorder(1)".into(), "split(2)".into()];
    policy.swap_profile(CompiledProfile::compile(&p, &paths()).unwrap());
    assert_eq!(policy.learned_detailed()[0].1.proven, None);
    let out = failing_connection(&policy, 20, "discord.com", t + 2 * MINUTES);
    assert!(escalations(&out).is_empty(), "{out:?}");

    // The same when the engine starts with the edited chain. A proven
    // level written before its strategy was kept stays where it was.
    let mut store = LearnedStore::in_memory("default");
    let proven = DecayState {
        proven: Some(2),
        proven_strategy: Some("fake disorder(2)".into()),
        ..DecayState::changed_at(unix_now())
    };
    store.upsert_with(pinned("discord.com", 1, tls_strategy("disorder(1)")), proven);
    let old = DecayState { proven: Some(2), ..DecayState::changed_at(unix_now()) };
    store.upsert_with(pinned("blocked.test", 1, tls_strategy("disorder(1)")), old);
    p.tls.fallback = vec!["disorder(1)".into(), "split(2)".into(), "fake disorder(2)".into()];
    let policy = policy_with_store(p, store);
    let proven = |host: &str| policy.learned_detailed().into_iter().find(|(e, _)| e.host == host).unwrap().1.proven;
    assert_eq!((proven("discord.com"), proven("blocked.test")), (Some(3), Some(2)));
}

fn failed_hosts(out: &[Outcome]) -> Vec<&str> {
    out.iter().filter(|o| matches!(o.kind, OutcomeKind::Failure { .. })).map(|o| o.host.as_str()).collect()
}

/// A connection still waiting for its answer when its 4-tuple carries a
/// new hello (the port reused for another connection to the same server):
/// the new hello starts a flow of its own, so its failures are charged to
/// its own host and timed from its own hello.
#[test]
fn a_new_hello_on_a_tracked_four_tuple_starts_a_new_flow() {
    let policy = policy_with(base_profile());
    let timeout = policy.options.handshake_timeout;
    let t = Instant::now();
    let f = flow(1, "203.0.113.5:443");
    policy.decide(&meta(f, 1, t), &tls("discord.com"));
    policy.decide(&meta(f, 5000, t + SECOND), &tls("blocked.test"));
    assert!(policy.tick(t + timeout).is_empty(), "timed from the new hello");
    assert_eq!(failed_hosts(&policy.tick(t + SECOND + timeout)), ["blocked.test"]);

    // Its retransmissions are its own too.
    let f = flow(2, "203.0.113.5:443");
    policy.decide(&meta(f, 1, t), &tls("discord.com"));
    for at in 1..=3 {
        policy.decide(&meta(f, 5000, t + SECOND * at), &tls("blocked.test"));
    }
    assert_eq!(failed_hosts(&policy.tick(t + 3 * SECOND)), ["blocked.test"]);
    assert!(policy.learned().iter().all(|e| e.host == "blocked.test"), "{:?}", policy.learned());
}

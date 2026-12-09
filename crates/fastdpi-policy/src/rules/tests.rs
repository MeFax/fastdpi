use super::*;
use crate::{Decision, LearnedEntry, LearnedStore, OutcomeKind, PacketMeta, PassReason, Policy, PolicyOptions, Signal};
use fastdpi_config::{AutoConfig, DnsMode, Profile, RuleQuic};
use fastdpi_packet::FlowKey;
use fastdpi_proto::L7;
use fastdpi_proto::http::HttpRequestInfo;
use fastdpi_proto::quic::QuicInitialInfo;
use fastdpi_proto::tls::{ClientHelloInfo, SniInfo};
use std::net::SocketAddr;
use std::time::{Duration, Instant};

fn paths() -> Paths {
    Paths::with_root(std::env::temp_dir().join("fastdpi-policy-rules-tests-unused"))
}

fn chain(strategy: &str, fallback: &[&str]) -> Option<StrategyChain> {
    Some(StrategyChain { strategy: strategy.into(), fallback: fallback.iter().map(|&s| s.into()).collect() })
}

/// Profile-level chain `split(1) → disorder(1) → fake disorder(2)` for
/// `blocked.test` and the discord list; a `discord` rule with its own
/// two-level TLS chain; an unnamed rule for an address range.
fn profile() -> Profile {
    let mut p = Profile { name: "rules-test".into(), ..Profile::default() };
    p.targets.lists = vec!["discord".into()];
    p.targets.domains = vec!["blocked.test".into()];
    p.targets.exclude = vec!["never.discord.com".into()];
    // success-bytes 0: a ServerHello alone is a success, as these tests
    // are about chain selection, not about the success signal.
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
    p.rules = vec![
        HostRule {
            name: "discord".into(),
            lists: vec!["discord".into()],
            exclude: vec!["status.discord.com".into()],
            tls: chain("split(2)", &["disorder(1, midsld)"]),
            ..HostRule::default()
        },
        HostRule {
            ips: vec!["198.51.100.0/24".into()],
            domains: vec!["game.test".into()],
            tls: chain("split(3)", &[]),
            http: chain("hostcase split(midsld)", &[]),
            quic: Some(RuleQuic { action: Some(QuicAction::Desync), strategy: Some("fake(repeat=2)".into()) }),
            ..HostRule::default()
        },
    ];
    p
}

fn policy_with(profile: Profile, learned: LearnedStore) -> Policy {
    let compiled = CompiledProfile::compile(&profile, &paths()).unwrap();
    Policy::new(compiled, learned, PolicyOptions::default())
}

fn policy() -> Policy {
    policy_with(profile(), LearnedStore::in_memory("rules-test"))
}

fn tls(host: &str) -> L7 {
    L7::Tls(ClientHelloInfo {
        sni: Some(SniInfo { host: host.into(), offset: 127, len: host.len(), ext_offset: 118 }),
        complete: true,
        ..ClientHelloInfo::default()
    })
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

fn meta<'a>(flow: FlowKey, now: Instant) -> PacketMeta<'a> {
    PacketMeta { flow, tcp_seq: Some(1), pid: Some(100), app: Some("chrome.exe"), now }
}

fn decide_tls(policy: &Policy, port: u16, remote: &str, host: &str, now: Instant) -> Decision {
    policy.decide(&meta(flow(port, remote), now), &tls(host))
}

/// (strategy, level) of a desync decision.
fn desync(d: &Decision) -> (String, usize) {
    match d {
        Decision::Desync { strategy, level, .. } => (strategy.to_string(), *level),
        other => panic!("expected desync, got {other:?}"),
    }
}

fn level_of(policy: &Policy, key: &str) -> Option<usize> {
    policy.learned().into_iter().find(|e| e.host == key).map(|e| e.level)
}

/// `count` connections to `host` that time out, from local ports `port..`.
fn fail(policy: &Policy, host: &str, port: u16, count: u16, now: Instant) -> Vec<crate::Outcome> {
    let mut outcomes = Vec::new();
    for i in 0..count {
        decide_tls(policy, port + i, "203.0.113.5:443", host, now);
        outcomes.extend(policy.tick(now + policy.options.handshake_timeout));
    }
    outcomes
}

#[test]
fn keys_carry_the_rule() {
    let profile = CompiledProfile::compile(&profile(), &paths()).unwrap();
    let discord = profile.rules.get("discord").unwrap();
    assert_eq!(&*learning_key(&Arc::from("discord.com"), Some(discord)), "discord.com#discord");
    assert_eq!(&*learning_key(&Arc::from("blocked.test"), None), "blocked.test");
    assert_eq!(&*profile.rules.iter().nth(1).unwrap().label, "rules[1]");
    assert_eq!(host_of("discord.com#discord"), "discord.com");
    assert_eq!(host_of("blocked.test"), "blocked.test");
    assert_eq!(rule_of("x.test#rules[1]"), Some("rules[1]"));
    assert_eq!(rule_of("x.test"), None);
    assert_eq!(profile.rules.len(), 2);
    assert!(!profile.rules.is_empty());
}

#[test]
fn first_matching_rule_chooses_the_chain() {
    let policy = policy();
    let now = Instant::now();
    let at = |host: &str, remote: &str| desync(&decide_tls(&policy, 1000, remote, host, now));

    assert_eq!(at("discord.com", "203.0.113.5:443"), ("split(2)".into(), 0));
    assert_eq!(at("cdn.discordapp.com", "203.0.113.5:443").0, "split(2)");
    // Hosts no rule matches use the profile-level chain.
    assert_eq!(at("blocked.test", "203.0.113.5:443").0, "split(1)");
    // The rule's exclude skips it: the profile-level lists still target the host.
    assert_eq!(at("status.discord.com", "203.0.113.5:443").0, "split(1)");
    // A rule targets its hosts even when the profile-level lists do not.
    assert_eq!(at("www.game.test", "203.0.113.5:443").0, "split(3)");
    // Names come before addresses: discord.com in the second rule's range
    // still falls under the first rule.
    assert_eq!(at("discord.com", "198.51.100.7:443").0, "split(2)");
    // An address match targets an unlisted name, and a connection without one.
    assert_eq!(at("unlisted.test", "198.51.100.7:443").0, "split(3)");
    let no_sni = L7::Tls(ClientHelloInfo { complete: true, ..ClientHelloInfo::default() });
    let d = policy.decide(&meta(flow(1001, "198.51.100.7:443"), now), &no_sni);
    assert_eq!(desync(&d), ("split(3)".into(), 0));
    let d = policy.decide(&meta(flow(1002, "203.0.113.5:443"), now), &no_sni);
    assert!(matches!(d, Decision::Pass(PassReason::NoHost)), "{d:?}");
    // The profile-level exclude wins over every rule.
    let d = decide_tls(&policy, 1003, "203.0.113.5:443", "never.discord.com", now);
    assert!(matches!(d, Decision::Pass(PassReason::Excluded)), "{d:?}");
}

#[test]
fn a_rule_without_a_protocol_uses_the_profile_level_one() {
    let policy = policy();
    let now = Instant::now();
    let m = meta(flow(1000, "203.0.113.5:80"), now);
    // The discord rule has no http chain; the second rule has one.
    assert_eq!(desync(&policy.decide(&m, &http("discord.com"))).0, "split(host+1)");
    assert_eq!(desync(&policy.decide(&m, &http("game.test"))).0, "hostcase split(midsld)");
    assert_eq!(desync(&policy.decide(&m, &http("blocked.test"))).0, "split(host+1)");
}

#[test]
fn levels_are_learned_per_rule() {
    let policy = policy();
    let now = Instant::now();
    let outcomes = fail(&policy, "discord.com", 2000, 2, now);
    // Outcomes report the host; the level is stored under the rule.
    assert!(outcomes.iter().all(|o| o.host == "discord.com"), "{outcomes:?}");
    assert!(outcomes.iter().any(|o| o.kind == OutcomeKind::Escalated { from: 0, to: 1 }), "{outcomes:?}");
    assert_eq!(level_of(&policy, "discord.com#discord"), Some(1));
    assert_eq!(level_of(&policy, "discord.com"), None);
    let d = decide_tls(&policy, 3000, "203.0.113.5:443", "discord.com", now);
    assert_eq!(desync(&d), ("disorder(1, midsld)".into(), 1));
    // Other hosts of the profile-level chain are unaffected.
    assert_eq!(desync(&decide_tls(&policy, 3001, "203.0.113.5:443", "blocked.test", now)).1, 0);

    // The rule's chain has two levels: when the last one fails too, the
    // host starts over at the rule's level 0 (it used to stay on the
    // failing level for good).
    let later = now + Duration::from_secs(600);
    let outcomes = fail(&policy, "discord.com", 2100, 2, later);
    assert!(outcomes.iter().any(|o| o.kind == OutcomeKind::Escalated { from: 1, to: 0 }), "{outcomes:?}");
    assert_eq!(level_of(&policy, "discord.com#discord"), Some(0));

    // A success at the rule's level lands on the rule's entry.
    let f = flow(4000, "203.0.113.5:443");
    policy.decide(&meta(f, later), &tls("discord.com"));
    let outcomes = policy.on_signal(&f, Signal::ServerHello { session_id: None, tls12: false }, later);
    assert_eq!(outcomes.len(), 1);
    assert_eq!(outcomes[0].host, "discord.com");
    let entry = policy.learned().into_iter().find(|e| e.host == "discord.com#discord").unwrap();
    assert_eq!((entry.successes, entry.failures), (1, 0));

    // The profile-level chain keeps its own levels.
    fail(&policy, "blocked.test", 2200, 2, later);
    assert_eq!(level_of(&policy, "blocked.test"), Some(1));
}

#[test]
fn old_learned_entries_keep_working() {
    // A state file from before rules: plain host keys.
    let mut learned = LearnedStore::in_memory("rules-test");
    let entry = |host: &str, level| LearnedEntry {
        host: host.into(),
        level,
        auto_listed: false,
        successes: 1,
        failures: 0,
        last_success: Some(1),
        last_failure: None,
        updated: 1,
        strategy: None,
    };
    learned.upsert(entry("blocked.test", 2));
    learned.upsert(entry("discord.com", 2));
    learned.upsert(LearnedEntry { auto_listed: true, ..entry("auto.test", 1) });
    let policy = policy_with(profile(), learned);
    let now = Instant::now();
    // Profile-level hosts: as before.
    assert_eq!(
        desync(&decide_tls(&policy, 1000, "203.0.113.5:443", "blocked.test", now)),
        ("fake disorder(2)".into(), 2)
    );
    assert_eq!(desync(&decide_tls(&policy, 1001, "203.0.113.5:443", "auto.test", now)), ("disorder(1)".into(), 1));
    // discord.com's old level indexed the profile-level chain: the rule
    // starts from its own level 0 instead.
    assert_eq!(desync(&decide_tls(&policy, 1002, "203.0.113.5:443", "discord.com", now)), ("split(2)".into(), 0));
}

#[test]
fn forget_removes_every_key_of_a_host() {
    let policy = policy();
    let now = Instant::now();
    fail(&policy, "discord.com", 2000, 2, now);
    // The same host on the profile-level chain (the rule's exclude does not
    // apply to it, but a profile without the rule would learn it here).
    let mut learned = policy.learning.lock();
    let plain =
        LearnedEntry { host: "discord.com".into(), ..learned.store.get("discord.com#discord").unwrap().clone() };
    learned.store.upsert(plain);
    drop(learned);
    assert_eq!(policy.learned().len(), 2);
    assert_eq!(policy.forget(Some("Discord.com.")), 2);
    assert!(policy.learned().is_empty());
    assert_eq!(policy.forget(Some("discord.com")), 0);
}

#[test]
fn forget_can_name_one_rule_entry() {
    let policy = policy();
    let now = Instant::now();
    fail(&policy, "discord.com", 2000, 2, now);
    let mut learned = policy.learning.lock();
    let plain =
        LearnedEntry { host: "discord.com".into(), ..learned.store.get("discord.com#discord").unwrap().clone() };
    learned.store.upsert(plain);
    drop(learned);
    assert_eq!(policy.forget(Some("discord.com#other")), 0);
    assert_eq!(policy.forget(Some("Discord.COM.#discord")), 1);
    let keys: Vec<String> = policy.learned().into_iter().map(|e| e.host).collect();
    assert_eq!(keys, ["discord.com"]);
}

#[test]
fn learning_keys_normalize_the_host_only() {
    assert_eq!(normalize_key(" Discord.COM. "), "discord.com");
    assert_eq!(normalize_key("Discord.com.#Rule_1"), "discord.com#Rule_1");
    assert!(forgets("a.com", "a.com#x") && forgets("a.com", "a.com") && !forgets("a.com", "b.a.com"));
    assert!(forgets("a.com#x", "a.com#x") && !forgets("a.com#x", "a.com") && !forgets("a.com#x", "a.com#y"));
}

#[test]
fn plain_http_learns_under_its_own_keys() {
    let tls = Arc::from("a.com#x");
    assert_eq!(&*protocol_key(Arc::clone(&tls), RuleKind::Tls), "a.com#x");
    let http = protocol_key(tls, RuleKind::Http);
    assert_eq!(&*http, "http:a.com#x");
    assert_eq!((protocol_of(&http), protocol_of("a.com#x")), (RuleKind::Http, RuleKind::Tls));
    assert_eq!((host_of(&http), rule_of(&http), without_protocol(&http)), ("a.com", Some("x"), "a.com#x"));
    assert_eq!((host_of("http:a.com"), rule_of("http:a.com")), ("a.com", None));
    // Forgetting a host or one rule's entry takes both protocols.
    assert!(forgets("a.com", "http:a.com") && forgets("a.com", "http:a.com#x") && forgets("a.com#x", "http:a.com#x"));
    assert!(!forgets("a.com#x", "http:a.com") && !forgets("b.a.com", "http:a.com"));
}

#[test]
fn quic_follows_the_rule() {
    let mut p = profile();
    p.rules[0].quic = Some(RuleQuic { action: Some(QuicAction::Pass), strategy: None });
    let policy = policy_with(p, LearnedStore::in_memory("rules-test"));
    let now = Instant::now();
    let m = meta(flow(1000, "203.0.113.5:443"), now);
    let d = policy.decide(&m, &quic(Some("discord.com")));
    assert!(matches!(d, Decision::Pass(PassReason::RuleDisabled)), "{d:?}");
    assert!(matches!(policy.decide(&m, &quic(Some("blocked.test"))), Decision::Drop { .. }));
    assert_eq!(desync(&policy.decide(&m, &quic(Some("game.test")))).0, "fake(repeat=2)");
    // By address, also without a name.
    let by_ip = meta(flow(1001, "198.51.100.7:443"), now);
    assert_eq!(desync(&policy.decide(&by_ip, &quic(None))).0, "fake(repeat=2)");
    let d = policy.decide(&m, &quic(Some("unlisted.test")));
    assert!(matches!(d, Decision::Pass(PassReason::NotTargeted)), "{d:?}");
}

#[test]
fn a_rule_can_block_quic_that_the_profile_passes() {
    let mut p = profile();
    p.quic.action = QuicAction::Pass;
    p.rules[0].quic = Some(RuleQuic { action: Some(QuicAction::Block), strategy: None });
    let policy = policy_with(p, LearnedStore::in_memory("rules-test"));
    assert!(policy.profile().filters().divert.contains("udp.PayloadLength >= 1200"));
    let m = meta(flow(1000, "203.0.113.5:443"), Instant::now());
    assert!(matches!(policy.decide(&m, &quic(Some("discord.com"))), Decision::Drop { .. }));
    let d = policy.decide(&m, &quic(Some("blocked.test")));
    assert!(matches!(d, Decision::Pass(PassReason::RuleDisabled)), "{d:?}");
}

#[test]
fn dns_redirect_counts_rule_hosts_as_targets() {
    let mut p = profile();
    p.targets.lists.clear();
    p.targets.domains.clear();
    p.dns.mode = DnsMode::Redirect;
    p.dns.only_targets = true;
    p.rules[0].exclude.clear();
    p.targets.exclude = vec!["status.discord.com".into()];
    let policy = policy_with(p, LearnedStore::in_memory("rules-test"));
    assert!(policy.dns_should_redirect("discord.com."));
    assert!(policy.dns_should_redirect("www.game.test"));
    assert!(!policy.dns_should_redirect("status.discord.com"), "the profile-level exclude wins");
    assert!(!policy.dns_should_redirect("blocked.test"));
}

#[test]
fn block_page_checks_compare_the_plain_host() {
    let policy = policy();
    let now = Instant::now();
    let f = flow(1000, "203.0.113.5:80");
    policy.decide(&meta(f, now), &http("discord.com"));
    // A redirect within the same site is the site's business.
    let response = Signal::HttpResponse { status: 301, location: Some("https://www.discord.com/app".into()) };
    let outcomes = policy.on_signal(&f, response, now);
    assert_eq!(outcomes.len(), 1);
    assert_eq!((outcomes[0].host.as_str(), &outcomes[0].kind), ("discord.com", &OutcomeKind::Success));
}

#[test]
fn compile_errors_name_the_rule_field() {
    let mut p = profile();
    p.rules[1].tls = chain("split(1)", &["disorder(1)", "split(nowhere)"]);
    let err = CompiledProfile::compile(&p, &paths()).unwrap_err();
    assert!(matches!(&err, PolicyError::Strategy { field, .. } if field == "rules[1].tls.fallback[1]"), "{err}");

    let mut p = profile();
    p.rules[0].quic = Some(RuleQuic { action: None, strategy: Some("bogus".into()) });
    let err = CompiledProfile::compile(&p, &paths()).unwrap_err();
    assert!(matches!(&err, PolicyError::Strategy { field, .. } if field == "rules[0].quic.strategy"), "{err}");

    let mut p = profile();
    p.rules[1].ips.push("not-an-address".into());
    let err = CompiledProfile::compile(&p, &paths()).unwrap_err();
    assert!(err.to_string().contains("rules[1].ips[1]"), "{err}");

    let mut p = profile();
    p.rules[0].lists.push("no-such-list-file".into());
    assert!(matches!(CompiledProfile::compile(&p, &paths()), Err(PolicyError::HostList { .. })));

    // A rule's patterns the engine cannot use are errors too.
    let mut p = profile();
    p.rules[1].exclude.push("https://x.example".into());
    let err = CompiledProfile::compile(&p, &paths()).unwrap_err();
    assert!(matches!(&err, PolicyError::Invalid(m) if m.starts_with("rules[1].exclude[0]: ")), "{err}");
    let mut p = profile();
    p.rules[0].domains.push("x.example:443".into());
    let err = CompiledProfile::compile(&p, &paths()).unwrap_err();
    assert!(matches!(&err, PolicyError::Invalid(m) if m.starts_with("rules[0].domains[0]: ")), "{err}");
}

#[test]
fn turkey_routes_its_listed_sites_to_their_rules() {
    let turkey = fastdpi_config::ProfileStore::new(paths()).load("turkey").unwrap();
    let policy = policy_with(turkey.clone(), LearnedStore::in_memory("turkey"));
    // A Unix server: the rules' MD5-only fakes may go there.
    policy.record_synack_ttl([203, 0, 113, 5].into(), 64 - 12);
    let now = Instant::now();
    let strategy = |host: &str| desync(&decide_tls(&policy, 1000, "203.0.113.5:443", host, now)).0;
    let primary = |i: usize| turkey.rules[i].tls.as_ref().unwrap().strategy.parse().unwrap().to_string();
    // Discord and Roblox are in tr-blocked too: their own rules come first.
    assert_eq!(strategy("gateway.discord.gg"), primary(0));
    assert_eq!(strategy("www.roblox.com"), primary(1));
    assert_eq!(strategy("www.wattpad.com"), primary(2));
    assert_ne!(primary(2), turkey.tls.strategy.parse().unwrap().to_string());
}

#[test]
fn rule_levels_follow_their_strategy_in_the_rule_chain() {
    let pin = |text: &str| Some(crate::LearnedStrategy { chain: RuleKind::Tls, text: text.into() });
    let entry = |key: &str, level, strategy| LearnedEntry {
        host: key.into(),
        level,
        auto_listed: false,
        successes: 1,
        failures: 0,
        last_success: Some(1),
        last_failure: None,
        updated: 1,
        strategy,
    };
    let mut learned = LearnedStore::in_memory("rules-test");
    learned.upsert(entry("discord.com#discord", 1, pin("disorder(1, midsld)")));
    // A rule this profile does not have: nothing to follow, left alone.
    learned.upsert(entry("x.test#gone", 1, pin("nowhere(1)")));
    let mut p = profile();
    p.rules[0].tls = chain("disorder(1, midsld)", &["split(2)"]);
    let policy = policy_with(p, learned);
    assert_eq!(level_of(&policy, "discord.com#discord"), Some(0));
    let d = decide_tls(&policy, 1000, "203.0.113.5:443", "discord.com", Instant::now());
    assert_eq!(desync(&d), ("disorder(1, midsld)".into(), 0));
    assert_eq!(level_of(&policy, "x.test#gone"), Some(1));
}

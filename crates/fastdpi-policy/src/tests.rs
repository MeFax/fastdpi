//! Behavioural tests of the policy.
//!
//! The real strategy parser lives in fastdpi-desync. These tests compile
//! profiles with [`test_parse`], a stand-in that maps every strategy text to
//! a distinct AST (`drop` and `pass` keep their meaning), so the decision
//! logic is tested independently of the strategy language. Tests that need
//! the real parser check [`real_desync_available`] and skip otherwise.

use super::*;
use fastdpi_config::{PortSet, ProfileStore, QuicAction, ScopeMode};
use fastdpi_desync::{Action, Pos};
use fastdpi_proto::dns::DnsQuestion;
use fastdpi_proto::http::HttpRequestInfo;
use fastdpi_proto::quic::QuicInitialInfo;
use fastdpi_proto::tls::{ClientHelloInfo, SniInfo};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::OnceLock;
use std::sync::atomic::AtomicUsize;

// ---------------------------------------------------------------- helpers

/// A unique temporary directory, removed on drop.
pub(crate) struct TempDir(PathBuf);

impl TempDir {
    pub(crate) fn new(tag: &str) -> Self {
        static COUNTER: AtomicUsize = AtomicUsize::new(0);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.subsec_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir()
            .join("fastdpi-policy-tests")
            .join(format!(
                "{tag}-{}-{}-{nanos}",
                std::process::id(),
                COUNTER.fetch_add(1, Ordering::Relaxed)
            ));
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    pub(crate) fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Stand-in strategy parser: `""`/`pass` → no-op, `drop` → drop, any text
/// containing `bogus` → error, anything else → a distinct split strategy.
pub(crate) fn test_parse(text: &str) -> Result<Strategy, StrategyError> {
    let t = text.trim();
    if let Some(col) = text.find("bogus") {
        return Err(StrategyError::new(col, "unknown action 'bogus'"));
    }
    Ok(match t {
        "" | "pass" => Strategy::default(),
        "drop" => Strategy {
            actions: vec![Action::Drop],
        },
        _ => {
            // FNV-1a: a distinct position per strategy text
            let id = t.bytes().fold(0x811c_9dc5_u32, |h, b| {
                (h ^ u32::from(b)).wrapping_mul(0x0100_0193)
            });
            Strategy {
                actions: vec![Action::Split(vec![Pos::abs((id >> 1) as i32)])],
            }
        }
    })
}

/// True once fastdpi-desync implements its parser (it may still be a stub).
fn real_desync_available() -> bool {
    static AVAILABLE: OnceLock<bool> = OnceLock::new();
    *AVAILABLE.get_or_init(|| {
        std::panic::catch_unwind(|| "split(1)".parse::<Strategy>().is_ok()).unwrap_or(false)
    })
}

fn no_root() -> Paths {
    Paths::with_root(std::env::temp_dir().join("fastdpi-policy-tests-no-such-root"))
}

fn compile(p: &Profile) -> CompiledProfile {
    CompiledProfile::compile_with(p, &no_root(), &test_parse).unwrap()
}

fn builtin(name: &str) -> Profile {
    ProfileStore::new(no_root()).load(name).unwrap()
}

/// Default profile, but only the `discord` list and a predictable name.
fn base() -> Profile {
    let mut p = Profile {
        name: "test".into(),
        ..Profile::default()
    };
    p.targets.lists = vec!["discord".into()];
    p
}

fn policy(p: &Profile) -> Policy {
    Policy::new(
        compile(p),
        LearnedStore::in_memory(&p.name),
        PolicyOptions::default(),
    )
}

fn fk(local_port: u16, remote_port: u16) -> FlowKey {
    FlowKey {
        protocol: 6,
        local: SocketAddr::from((Ipv4Addr::new(10, 0, 0, 2), local_port)),
        remote: SocketAddr::from((Ipv4Addr::new(203, 0, 113, 5), remote_port)),
    }
}

fn udp(local_port: u16, remote_port: u16) -> FlowKey {
    FlowKey {
        protocol: 17,
        ..fk(local_port, remote_port)
    }
}

fn meta(flow: FlowKey, seq: u32, now: Instant) -> PacketMeta<'static> {
    PacketMeta {
        flow,
        tcp_seq: Some(seq),
        pid: None,
        app: None,
        now,
    }
}

fn tls(host: &str) -> L7 {
    L7::Tls(ClientHelloInfo {
        record_version: 0x0301,
        complete: true,
        sni: Some(SniInfo {
            host: host.to_owned(),
            offset: 0,
            len: host.len(),
            ext_offset: 0,
        }),
        ..ClientHelloInfo::default()
    })
}

fn tls_no_sni() -> L7 {
    L7::Tls(ClientHelloInfo::default())
}

fn http(host: &str) -> L7 {
    L7::Http(HttpRequestInfo {
        method: "GET".into(),
        uri_offset: 4,
        host: Some(host.to_owned()),
        host_line_offset: Some(16),
        host_value_offset: Some(22),
        host_value_len: host.len(),
        headers_end: None,
    })
}

fn quic(sni: Option<&str>) -> L7 {
    L7::Quic(QuicInitialInfo {
        version: 1,
        dcid: vec![1; 8],
        scid: Vec::new(),
        sni: sni.map(str::to_owned),
        client_hello: None,
    })
}

#[track_caller]
fn expect_desync(d: Decision) -> (Arc<Strategy>, usize, Option<Arc<str>>) {
    match d {
        Decision::Desync {
            strategy,
            level,
            host,
        } => (strategy, level, host),
        other => panic!("expected Desync, got {other:?}"),
    }
}

#[track_caller]
fn expect_level(d: Decision) -> usize {
    expect_desync(d).1
}

#[track_caller]
fn expect_pass(d: Decision, reason: PassReason) {
    match d {
        Decision::Pass(r) => assert_eq!(r, reason),
        other => panic!("expected Pass({reason:?}), got {other:?}"),
    }
}

#[track_caller]
fn expect_drop(d: Decision) -> Option<Arc<str>> {
    match d {
        Decision::Drop { host } => host,
        other => panic!("expected Drop, got {other:?}"),
    }
}

fn kinds(outcomes: &[Outcome]) -> Vec<OutcomeKind> {
    outcomes.iter().map(|o| o.kind.clone()).collect()
}

fn failure(reason: &str) -> OutcomeKind {
    OutcomeKind::Failure {
        reason: reason.into(),
    }
}

const S: Duration = Duration::from_secs(1);

/// One failed TLS connection to `host` from a fresh local port (RST).
fn fail_once(p: &Policy, host: &str, port: u16, now: Instant) -> Vec<Outcome> {
    let f = fk(port, 443);
    p.decide(&meta(f, 1, now), &tls(host));
    p.on_signal(&f, Signal::Reset, now + Duration::from_millis(100))
}

// ---------------------------------------------------------------- compile

#[test]
fn scope_matrix() {
    // global, nothing excluded
    let p = base();
    let cp = compile(&p);
    assert!(!cp.needs_process_info());
    assert!(cp.app_in_scope(None));
    assert!(cp.app_in_scope(Some("chrome.exe")));

    // global with exclusions
    let mut p = base();
    p.scope.exclude_apps = vec!["steam.exe".into(), "Game*".into()];
    let cp = compile(&p);
    assert!(cp.needs_process_info());
    assert!(!cp.app_in_scope(Some("STEAM.EXE")));
    assert!(!cp.app_in_scope(Some("GameClient.exe")));
    assert!(!cp.app_in_scope(Some(r"C:\Games\gamelauncher.exe")));
    assert!(cp.app_in_scope(Some("chrome.exe")));
    assert!(cp.app_in_scope(None), "unknown sender is in scope globally");

    // apps mode: exclude wins, unknown sender is out of scope
    let mut p = base();
    p.scope.mode = ScopeMode::Apps;
    p.scope.apps = vec!["chrome.exe".into(), "Discord*".into()];
    p.scope.exclude_apps = vec!["DiscordCanary.exe".into()];
    let cp = compile(&p);
    assert!(cp.needs_process_info());
    assert!(cp.app_in_scope(Some("chrome.exe")));
    assert!(cp.app_in_scope(Some("Chrome.EXE")));
    assert!(cp.app_in_scope(Some("discord.exe")));
    assert!(cp.app_in_scope(Some("DiscordPTB.exe")));
    assert!(!cp.app_in_scope(Some("discordcanary.exe")));
    assert!(!cp.app_in_scope(Some("firefox.exe")));
    assert!(!cp.app_in_scope(None));

    // apps mode without exclusions still needs process info
    let mut p = base();
    p.scope.mode = ScopeMode::Apps;
    p.scope.apps = vec!["chrome.exe".into()];
    assert!(compile(&p).needs_process_info());

    // and decide() follows it
    let pol = policy(&p);
    let now = Instant::now();
    let m = PacketMeta {
        app: Some("firefox.exe"),
        ..meta(fk(1000, 443), 1, now)
    };
    expect_pass(pol.decide(&m, &tls("discord.com")), PassReason::OutOfScope);
    let m = PacketMeta {
        app: Some("chrome.exe"),
        ..meta(fk(1001, 443), 1, now)
    };
    expect_desync(pol.decide(&m, &tls("discord.com")));
}

#[test]
fn compile_loads_lists_domains_and_exclude() {
    let dir = TempDir::new("lists");
    let paths = Paths::with_root(dir.path());
    std::fs::create_dir_all(paths.lists_dir()).unwrap();
    std::fs::write(
        paths.lists_dir().join("mine.txt"),
        "# my sites\nexample.org\nbad host\n*.sub.test\n",
    )
    .unwrap();
    let abs = dir.path().join("abs-list.lst");
    std::fs::write(&abs, "absolute.test\n").unwrap();

    let mut p = base();
    p.targets.lists = vec!["discord".into(), "mine".into(), abs.display().to_string()];
    p.targets.domains = vec!["inline.test".into(), " =exact.test ".into()];
    p.targets.exclude = vec!["cdn.discordapp.com".into()];
    let cp = CompiledProfile::compile_with(&p, &paths, &test_parse).unwrap();
    let inc = &cp.hosts.include;
    assert!(inc.matches("gateway.discord.gg"));
    assert!(inc.matches("www.example.org"));
    assert!(inc.matches("a.sub.test"));
    assert!(!inc.matches("sub.test"));
    assert!(inc.matches("absolute.test"));
    assert!(inc.matches("inline.test"));
    assert!(inc.matches("exact.test"));
    assert!(!inc.matches("www.exact.test"));
    assert!(cp.hosts.exclude.matches("cdn.discordapp.com"));
    assert!(!cp.hosts.all);
    assert!(!cp.hosts.matches("cdn.discordapp.com"));
    assert_eq!(cp.name(), "test");
}

#[test]
fn compile_builtin_composite_list() {
    let mut p = base();
    p.targets.lists = vec!["common".into(), "youtube".into()];
    let cp = compile(&p);
    assert!(cp.hosts.include.matches("discord.com"));
    assert!(cp.hosts.include.matches("www.youtube.com"));
}

#[test]
fn compile_missing_list_names_the_list() {
    let dir = TempDir::new("missing-list");
    let mut p = base();
    p.targets.lists = vec!["discord".into(), "no-such-list".into()];
    let err =
        CompiledProfile::compile_with(&p, &Paths::with_root(dir.path()), &test_parse).unwrap_err();
    match &err {
        PolicyError::HostList { name, message } => {
            assert_eq!(name, "no-such-list");
            assert!(message.contains("no-such-list.txt"), "{message}");
            assert!(message.contains("built-in lists"), "{message}");
        }
        other => panic!("unexpected {other:?}"),
    }
    assert!(
        err.to_string().starts_with("host list 'no-such-list':"),
        "{err}"
    );

    p.targets.lists = vec!["  ".into()];
    assert!(matches!(
        CompiledProfile::compile_with(&p, &no_root(), &test_parse),
        Err(PolicyError::HostList { .. })
    ));
}

#[test]
fn compile_rejects_invalid_inline_patterns() {
    let mut p = base();
    p.targets.domains = vec!["ok.test".into(), "ok.test".into(), "bad host".into()];
    let err = CompiledProfile::compile_with(&p, &no_root(), &test_parse).unwrap_err();
    assert!(
        matches!(&err, PolicyError::Invalid(m) if m.contains("targets.domains[2]")),
        "{err}"
    );

    let mut p = base();
    p.targets.exclude = vec!["a..b".into()];
    let err = CompiledProfile::compile_with(&p, &no_root(), &test_parse).unwrap_err();
    assert!(
        matches!(&err, PolicyError::Invalid(m) if m.contains("targets.exclude[0]")),
        "{err}"
    );
}

#[test]
fn compile_strategy_errors_name_the_field() {
    type Mutate = fn(&mut Profile);
    let cases: [(&str, Mutate); 6] = [
        ("tls.strategy", |p| p.tls.strategy = "bogus".into()),
        ("tls.fallback[1]", |p| {
            p.tls.fallback[1] = "split(1) bogus".into()
        }),
        ("http.strategy", |p| p.http.strategy = "bogus".into()),
        ("http.fallback[0]", |p| p.http.fallback[0] = "bogus".into()),
        ("quic.strategy", |p| p.quic.strategy = "bogus".into()),
        ("voice.strategy", |p| p.voice.strategy = "bogus".into()),
    ];
    for (field, mutate) in cases {
        let mut p = base();
        mutate(&mut p);
        match CompiledProfile::compile_with(&p, &no_root(), &test_parse) {
            Err(PolicyError::Strategy { field: f, text, .. }) => {
                assert_eq!(f, field);
                assert!(text.contains("bogus"));
            }
            other => panic!("{field}: unexpected {other:?}"),
        }
    }
    // disabled rules are still checked
    let mut p = base();
    p.voice.enabled = false;
    p.voice.strategy = "bogus".into();
    let err = CompiledProfile::compile_with(&p, &no_root(), &test_parse).unwrap_err();
    assert!(
        err.to_string()
            .starts_with("voice.strategy: invalid strategy 'bogus'"),
        "{err}"
    );
}

#[test]
fn compile_chains_and_labels() {
    let p = base();
    let cp = compile(&p);
    assert_eq!(cp.tls.chain.len(), 1 + p.tls.fallback.len());
    assert_eq!(cp.http.chain.len(), 1 + p.http.fallback.len());
    assert!(cp.tls.enabled);
    assert!(cp.tls.ports.contains(443));
    assert_eq!(
        *cp.tls.chain[0],
        test_parse(p.tls.strategy.as_str()).unwrap()
    );
    assert_ne!(cp.tls.chain[0], cp.tls.chain[1]);
    assert_eq!(
        cp.strategy_label(Protocol::Tls, 0),
        Some(p.tls.strategy.as_str())
    );
    assert_eq!(
        cp.strategy_label(Protocol::Tls, 2),
        Some(p.tls.fallback[1].as_str())
    );
    assert_eq!(
        cp.strategy_label(Protocol::Tls, 99),
        p.tls.fallback.last().map(|s| s.as_str()),
        "clamped"
    );
    assert_eq!(
        cp.strategy_label(Protocol::Http, 0),
        Some(p.http.strategy.as_str())
    );
    assert_eq!(cp.strategy_label(Protocol::Quic, 0), None);
    assert_eq!(*cp.quic_strategy, test_parse("fake(repeat=6)").unwrap());
}

// ---------------------------------------------------------------- targeting

#[test]
fn targeting_lists_all_and_exclude() {
    let now = Instant::now();
    let mut p = base();
    p.targets.exclude = vec!["status.discord.com".into()];
    let pol = policy(&p);
    let cp = pol.profile();

    let (s, level, host) =
        expect_desync(pol.decide(&meta(fk(1, 443), 1, now), &tls("discord.com")));
    assert_eq!(level, 0);
    assert_eq!(host.as_deref(), Some("discord.com"));
    assert!(Arc::ptr_eq(&s, &cp.tls.chain[0]));

    // case / trailing dot are normalized
    let (_, _, host) =
        expect_desync(pol.decide(&meta(fk(2, 443), 1, now), &tls("Gateway.Discord.GG.")));
    assert_eq!(host.as_deref(), Some("gateway.discord.gg"));

    expect_pass(
        pol.decide(&meta(fk(3, 443), 1, now), &tls("status.discord.com")),
        PassReason::Excluded,
    );
    expect_pass(
        pol.decide(&meta(fk(4, 443), 1, now), &tls("example.com")),
        PassReason::Observing,
    );
    expect_pass(
        pol.decide(&meta(fk(5, 443), 1, now), &tls_no_sni()),
        PassReason::NoHost,
    );
    expect_pass(
        pol.decide(&meta(fk(6, 8443), 1, now), &tls("discord.com")),
        PassReason::RuleDisabled,
    );
    expect_pass(
        pol.decide(&meta(fk(7, 53), 1, now), &L7::Unknown),
        PassReason::RuleDisabled,
    );
    let dns = L7::Dns(DnsQuestion {
        id: 1,
        flags: 0x0100,
        qname: "discord.com".into(),
        qtype: 1,
        qclass: 1,
    });
    expect_pass(
        pol.decide(&meta(udp(8, 53), 1, now), &dns),
        PassReason::RuleDisabled,
    );

    // HTTP uses its own rule and chain
    let (s, level, _) = expect_desync(pol.decide(&meta(fk(9, 80), 1, now), &http("discord.com")));
    assert_eq!(level, 0);
    assert!(Arc::ptr_eq(&s, &cp.http.chain[0]));
    expect_pass(
        pol.decide(&meta(fk(10, 443), 1, now), &http("discord.com")),
        PassReason::RuleDisabled,
    );

    // without auto-hostlist non-targeted hosts are simply passed (untracked)
    let mut p = base();
    p.targets.auto_hostlist = false;
    let pol = policy(&p);
    expect_pass(
        pol.decide(&meta(fk(11, 443), 1, now), &tls("example.com")),
        PassReason::NotTargeted,
    );
    assert_eq!(pol.stats().tracked_flows, 0);

    // all = true
    let mut p = base();
    p.targets.all = true;
    p.targets.exclude = vec!["bank.test".into()];
    let pol = policy(&p);
    expect_desync(pol.decide(&meta(fk(12, 443), 1, now), &tls("example.com")));
    expect_pass(
        pol.decide(&meta(fk(13, 443), 1, now), &tls("www.bank.test")),
        PassReason::Excluded,
    );
    let (_, level, host) = expect_desync(pol.decide(&meta(fk(14, 443), 1, now), &tls_no_sni()));
    assert_eq!((level, host), (0, None));
}

#[test]
fn disabled_rule_and_noop_strategy() {
    let now = Instant::now();
    let mut p = base();
    p.tls.enabled = false;
    p.http.strategy = "pass".into();
    let pol = policy(&p);
    expect_pass(
        pol.decide(&meta(fk(1, 443), 1, now), &tls("discord.com")),
        PassReason::RuleDisabled,
    );
    expect_pass(
        pol.decide(&meta(fk(2, 80), 1, now), &http("discord.com")),
        PassReason::Noop,
    );
    // a no-op level is still tracked so it can escalate
    assert_eq!(pol.flow_protocol(&fk(2, 80)), Some(Protocol::Http));
}

#[test]
fn auto_disabled_uses_level_zero_and_tracks_nothing() {
    let now = Instant::now();
    let mut p = base();
    p.auto.enabled = false;
    p.targets.auto_hostlist = false;
    let mut learned = LearnedStore::in_memory("test");
    learned.upsert(LearnedEntry {
        level: 3,
        ..LearnedEntry::new("discord.com", 0)
    });
    let pol = Policy::new(compile(&p), learned, PolicyOptions::default());
    assert_eq!(
        expect_level(pol.decide(&meta(fk(1, 443), 1, now), &tls("discord.com"))),
        0
    );
    assert_eq!(
        expect_level(pol.decide(&meta(fk(1, 443), 1, now + S), &tls("discord.com"))),
        0
    );
    assert_eq!(pol.stats().tracked_flows, 0);
    assert!(pol.tick(now + 10 * S).is_empty());
}

#[test]
fn learned_level_is_used_and_clamped() {
    let now = Instant::now();
    let p = base();
    let mut learned = LearnedStore::in_memory("test");
    learned.upsert(LearnedEntry {
        level: 2,
        ..LearnedEntry::new("discord.com", 0)
    });
    learned.upsert(LearnedEntry {
        level: 99,
        ..LearnedEntry::new("discord.gg", 0)
    });
    let pol = Policy::new(compile(&p), learned, PolicyOptions::default());
    let cp = pol.profile();
    let (s, level, _) =
        expect_desync(pol.decide(&meta(fk(1, 443), 1, now), &tls("cdn.discord.com")));
    assert_eq!(level, 0, "levels are per host, not per pattern");
    assert!(Arc::ptr_eq(&s, &cp.tls.chain[0]));
    let (s, level, _) = expect_desync(pol.decide(&meta(fk(2, 443), 1, now), &tls("discord.com")));
    assert_eq!(level, 2);
    assert!(Arc::ptr_eq(&s, &cp.tls.chain[2]));
    let max = cp.tls.chain.len() - 1;
    assert_eq!(
        expect_level(pol.decide(&meta(fk(3, 443), 1, now), &tls("discord.gg"))),
        max
    );
}

#[test]
fn auto_listed_hosts_are_targeted() {
    let now = Instant::now();
    let mut learned = LearnedStore::in_memory("test");
    learned.upsert(LearnedEntry {
        auto_listed: true,
        ..LearnedEntry::new("blocked.test", 0)
    });
    let pol = Policy::new(compile(&base()), learned.clone(), PolicyOptions::default());
    let (_, level, host) =
        expect_desync(pol.decide(&meta(fk(1, 443), 1, now), &tls("blocked.test")));
    assert_eq!((level, host.as_deref()), (0, Some("blocked.test")));
    expect_pass(
        pol.decide(&meta(fk(2, 443), 1, now), &tls("www.blocked.test")),
        PassReason::Observing,
    );

    // auto-listed hosts only count while auto-hostlist is on
    let mut p = base();
    p.targets.auto_hostlist = false;
    let pol = Policy::new(compile(&p), learned, PolicyOptions::default());
    expect_pass(
        pol.decide(&meta(fk(3, 443), 1, now), &tls("blocked.test")),
        PassReason::NotTargeted,
    );
}

// ---------------------------------------------------------------- learning

#[test]
fn escalation_after_threshold() {
    let t0 = Instant::now();
    let pol = policy(&base());
    let cp = pol.profile();

    let out = fail_once(&pol, "discord.com", 1, t0);
    assert_eq!(kinds(&out), vec![failure(reason::RESET)]);
    assert_eq!(out[0].host, "discord.com");
    assert_eq!(out[0].level, Some(0));
    assert_eq!(
        out[0].strategy.as_deref(),
        cp.strategy_label(Protocol::Tls, 0)
    );
    assert_eq!(pol.learned()[0].failures, 1);

    let out = fail_once(&pol, "discord.com", 2, t0 + S);
    assert_eq!(
        kinds(&out),
        vec![
            failure(reason::RESET),
            OutcomeKind::Escalated { from: 0, to: 1 }
        ]
    );
    assert_eq!(out[1].level, Some(1));
    assert_eq!(
        out[1].strategy.as_deref(),
        cp.strategy_label(Protocol::Tls, 1)
    );

    let (s, level, _) =
        expect_desync(pol.decide(&meta(fk(3, 443), 1, t0 + 2 * S), &tls("discord.com")));
    assert_eq!(level, 1);
    assert!(Arc::ptr_eq(&s, &cp.tls.chain[1]));
    let entry = &pol.learned()[0];
    assert_eq!(
        (entry.level, entry.failures, entry.auto_listed),
        (1, 0, false)
    );
    assert!(entry.last_failure.is_some());

    let stats = pol.stats();
    assert_eq!(
        (stats.failures, stats.escalations, stats.learned_hosts),
        (2, 1, 1)
    );
    // other hosts are unaffected
    assert_eq!(
        expect_level(pol.decide(&meta(fk(4, 443), 1, t0), &tls("discord.gg"))),
        0
    );
}

#[test]
fn escalation_is_capped_at_the_last_level() {
    let t0 = Instant::now();
    let mut p = base();
    p.tls.fallback.truncate(1);
    p.auto.fail_threshold = 1;
    let pol = policy(&p);
    let out = fail_once(&pol, "discord.com", 1, t0);
    assert_eq!(kinds(&out)[1], OutcomeKind::Escalated { from: 0, to: 1 });
    for i in 0..5 {
        let out = fail_once(&pol, "discord.com", 10 + i, t0 + S * u32::from(i));
        assert_eq!(
            kinds(&out),
            vec![failure(reason::RESET)],
            "no escalation past the end"
        );
    }
    assert_eq!(pol.learned()[0].level, 1);
    assert_eq!(pol.stats().escalations, 1);
}

#[test]
fn zero_threshold_behaves_like_one() {
    let t0 = Instant::now();
    let mut p = base();
    p.auto.fail_threshold = 0;
    let pol = policy(&p);
    let out = fail_once(&pol, "discord.com", 1, t0);
    assert_eq!(kinds(&out).len(), 2);
}

#[test]
fn failure_window_resets_the_count() {
    let t0 = Instant::now();
    let pol = policy(&base()); // threshold 2, window 120 s
    fail_once(&pol, "discord.com", 1, t0);
    let out = fail_once(&pol, "discord.com", 2, t0 + 130 * S);
    assert_eq!(
        kinds(&out),
        vec![failure(reason::RESET)],
        "first failure is outside the window"
    );
    assert_eq!(pol.learned()[0].failures, 1);
    let out = fail_once(&pol, "discord.com", 3, t0 + 200 * S);
    assert_eq!(kinds(&out).len(), 2, "two failures 70 s apart escalate");
    assert_eq!(pol.learned()[0].level, 1);
}

#[test]
fn success_resets_failures() {
    let t0 = Instant::now();
    let pol = policy(&base());
    let cp = pol.profile();
    fail_once(&pol, "discord.com", 1, t0);

    let f = fk(2, 443);
    pol.decide(&meta(f, 1, t0 + S), &tls("discord.com"));
    let out = pol.on_signal(&f, Signal::ServerHello, t0 + S + Duration::from_millis(50));
    assert_eq!(
        out,
        vec![Outcome {
            host: "discord.com".into(),
            app: None,
            strategy: cp.strategy_label(Protocol::Tls, 0).map(str::to_owned),
            level: Some(0),
            kind: OutcomeKind::Success,
        }]
    );
    // a second ServerHello on the same flow is not counted twice
    assert!(
        pol.on_signal(&f, Signal::ServerHello, t0 + 2 * S)
            .is_empty()
    );
    let e = &pol.learned()[0];
    assert_eq!((e.failures, e.successes), (0, 1));
    assert!(e.last_success.is_some());

    let out = fail_once(&pol, "discord.com", 3, t0 + 3 * S);
    assert_eq!(kinds(&out), vec![failure(reason::RESET)]);
    assert_eq!(pol.learned()[0].level, 0);
    assert_eq!(pol.stats().successes, 1);
}

#[test]
fn success_without_history_creates_no_entry() {
    let t0 = Instant::now();
    let pol = policy(&base());
    let f = fk(1, 443);
    pol.decide(&meta(f, 1, t0), &tls("discord.com"));
    assert_eq!(
        kinds(&pol.on_signal(&f, Signal::ServerHello, t0 + S)),
        vec![OutcomeKind::Success]
    );
    assert!(pol.learned().is_empty());
}

#[test]
fn retransmission_escalates_within_the_same_flow() {
    let t0 = Instant::now();
    let pol = policy(&base());
    let cp = pol.profile();
    let f = fk(1, 443);
    let host = tls("discord.com");

    assert_eq!(expect_level(pol.decide(&meta(f, 777, t0), &host)), 0);
    // first retransmission: failure 1 of 2, same level
    assert_eq!(expect_level(pol.decide(&meta(f, 777, t0 + S), &host)), 0);
    // second retransmission escalates and is itself desynced with level 1
    let (s, level, _) = expect_desync(pol.decide(&meta(f, 777, t0 + 2 * S), &host));
    assert_eq!(level, 1);
    assert!(Arc::ptr_eq(&s, &cp.tls.chain[1]));
    // further retransmissions count against level 1
    assert_eq!(
        expect_level(pol.decide(&meta(f, 777, t0 + 3 * S), &host)),
        1
    );
    assert_eq!(
        expect_level(pol.decide(&meta(f, 777, t0 + 4 * S), &host)),
        2
    );

    let out = pol.tick(t0 + 4 * S);
    assert_eq!(
        kinds(&out),
        vec![
            failure(reason::RETRANSMIT),
            failure(reason::RETRANSMIT),
            OutcomeKind::Escalated { from: 0, to: 1 },
            failure(reason::RETRANSMIT),
            failure(reason::RETRANSMIT),
            OutcomeKind::Escalated { from: 1, to: 2 },
        ]
    );
    assert!(
        pol.tick(t0 + 4 * S).is_empty(),
        "queued outcomes are delivered once"
    );

    // a new sequence number on the same flow is a new attempt, not a retransmission
    assert_eq!(
        expect_level(pol.decide(&meta(f, 900, t0 + 5 * S), &host)),
        2
    );
    assert!(pol.tick(t0 + 5 * S).is_empty());
    assert_eq!(pol.learned()[0].level, 2);
}

#[test]
fn retransmission_is_ignored_when_disabled() {
    let t0 = Instant::now();
    let mut p = base();
    p.auto.retransmit_is_failure = false;
    let pol = policy(&p);
    let f = fk(1, 443);
    for i in 0..5 {
        assert_eq!(
            expect_level(pol.decide(&meta(f, 5, t0 + i * S), &tls("discord.com"))),
            0
        );
    }
    assert!(pol.tick(t0 + 4 * S).is_empty());
    assert_eq!(pol.stats().failures, 0);
}

#[test]
fn retransmission_without_seq_is_a_new_attempt() {
    let t0 = Instant::now();
    let pol = policy(&base());
    let f = fk(1, 443);
    let m = PacketMeta {
        tcp_seq: None,
        ..meta(f, 0, t0)
    };
    for _ in 0..4 {
        assert_eq!(expect_level(pol.decide(&m, &tls("discord.com"))), 0);
    }
    assert_eq!(pol.stats().failures, 0);
}

#[test]
fn retransmission_after_an_answer_is_harmless() {
    let t0 = Instant::now();
    let pol = policy(&base());
    let f = fk(1, 443);
    pol.decide(&meta(f, 3, t0), &tls("discord.com"));
    assert_eq!(
        kinds(&pol.on_signal(&f, Signal::ServerHello, t0 + S)),
        vec![OutcomeKind::Success]
    );
    assert_eq!(
        expect_level(pol.decide(&meta(f, 3, t0 + 2 * S), &tls("discord.com"))),
        0
    );
    assert!(
        pol.tick(t0 + 20 * S).is_empty(),
        "no timeout for an answered attempt"
    );
    assert_eq!(pol.stats().failures, 0);
}

#[test]
fn stale_feedback_does_not_escalate_twice() {
    let t0 = Instant::now();
    let mut p = base();
    p.auto.fail_threshold = 1;
    let pol = policy(&p);
    let (a, b) = (fk(1, 443), fk(2, 443));
    pol.decide(&meta(a, 1, t0), &tls("discord.com"));
    pol.decide(&meta(b, 1, t0), &tls("discord.com"));
    let out = pol.on_signal(&a, Signal::Reset, t0 + S);
    assert_eq!(kinds(&out)[1], OutcomeKind::Escalated { from: 0, to: 1 });
    // b was sent with level 0 too; its failure is reported but is stale
    let out = pol.on_signal(&b, Signal::Reset, t0 + S);
    assert_eq!(kinds(&out), vec![failure(reason::RESET)]);
    assert_eq!(out[0].level, Some(0));
    assert_eq!(pol.learned()[0].level, 1);
}

#[test]
fn observing_flow_gets_auto_listed() {
    let t0 = Instant::now();
    let pol = policy(&base()); // threshold 2
    let host = tls("blocked.test");

    // failure 1: RST on an observed flow
    let f1 = fk(1, 443);
    expect_pass(pol.decide(&meta(f1, 1, t0), &host), PassReason::Observing);
    let out = pol.on_signal(&f1, Signal::Reset, t0 + Duration::from_millis(200));
    assert_eq!(
        out,
        vec![Outcome {
            host: "blocked.test".into(),
            app: None,
            strategy: None,
            level: None,
            kind: failure(reason::RESET),
        }]
    );

    // failure 2: handshake timeout → auto-listed
    let f2 = fk(2, 443);
    let m2 = PacketMeta {
        app: Some("chrome.exe"),
        ..meta(f2, 42, t0 + S)
    };
    expect_pass(pol.decide(&m2, &host), PassReason::Observing);
    assert!(pol.tick(t0 + 5 * S).is_empty());
    let out = pol.tick(t0 + 6 * S);
    assert_eq!(
        kinds(&out),
        vec![failure(reason::TIMEOUT), OutcomeKind::AutoListed]
    );
    assert_eq!(out[1].app.as_deref(), Some("chrome.exe"));
    assert_eq!(out[1].level, Some(0));
    assert_eq!(out[1].strategy, None);

    let learned = pol.learned();
    assert_eq!(learned.len(), 1);
    assert!(learned[0].auto_listed);
    assert_eq!(learned[0].level, 0);
    assert_eq!(pol.stats().auto_listed, 1);

    // the retransmission on the same flow is now desynced at level 0, and
    // it is not a failure (level 0 was never tried on that attempt)
    let (_, level, h) = expect_desync(pol.decide(
        &PacketMeta {
            now: t0 + 7 * S,
            ..m2
        },
        &host,
    ));
    assert_eq!((level, h.as_deref()), (0, Some("blocked.test")));
    assert!(pol.tick(t0 + 7 * S).is_empty());
    // new flows too
    assert_eq!(
        expect_level(pol.decide(&meta(fk(3, 443), 1, t0 + 8 * S), &host)),
        0
    );
    // and it escalates like any targeted host
    let out = fail_once(&pol, "blocked.test", 4, t0 + 9 * S);
    assert_eq!(kinds(&out), vec![failure(reason::RESET)]);
    let out = fail_once(&pol, "blocked.test", 5, t0 + 10 * S);
    assert_eq!(kinds(&out)[1], OutcomeKind::Escalated { from: 0, to: 1 });
    assert!(pol.learned()[0].auto_listed);
}

#[test]
fn retransmission_auto_lists_and_desyncs_immediately() {
    let t0 = Instant::now();
    let pol = policy(&base());
    let f = fk(1, 443);
    let host = tls("blocked.test");
    expect_pass(pol.decide(&meta(f, 9, t0), &host), PassReason::Observing);
    expect_pass(
        pol.decide(&meta(f, 9, t0 + S), &host),
        PassReason::Observing,
    );
    assert_eq!(expect_level(pol.decide(&meta(f, 9, t0 + 2 * S), &host)), 0);
    assert_eq!(
        kinds(&pol.tick(t0 + 2 * S)),
        vec![
            failure(reason::RETRANSMIT),
            failure(reason::RETRANSMIT),
            OutcomeKind::AutoListed
        ]
    );
}

#[test]
fn observed_success_clears_failures() {
    let t0 = Instant::now();
    let pol = policy(&base());
    fail_once(&pol, "flaky.test", 1, t0);
    let f = fk(2, 443);
    pol.decide(&meta(f, 1, t0 + S), &tls("flaky.test"));
    assert!(
        pol.on_signal(&f, Signal::ServerHello, t0 + S).is_empty(),
        "no outcome for observed hosts"
    );
    let out = fail_once(&pol, "flaky.test", 3, t0 + 2 * S);
    assert_eq!(kinds(&out), vec![failure(reason::RESET)]);
    assert!(pol.learned().is_empty());
    assert_eq!(pol.stats().successes, 0);
}

#[test]
fn observed_failures_respect_the_window() {
    let t0 = Instant::now();
    let pol = policy(&base());
    fail_once(&pol, "slow.test", 1, t0);
    let out = fail_once(&pol, "slow.test", 2, t0 + 200 * S);
    assert_eq!(kinds(&out), vec![failure(reason::RESET)]);
    let out = fail_once(&pol, "slow.test", 3, t0 + 210 * S);
    assert_eq!(
        kinds(&out),
        vec![failure(reason::RESET), OutcomeKind::AutoListed]
    );
}

#[test]
fn auto_hostlist_works_without_auto_escalation() {
    let t0 = Instant::now();
    let mut p = base();
    p.auto.enabled = false;
    p.auto.fail_threshold = 1;
    let pol = policy(&p);
    let out = fail_once(&pol, "blocked.test", 1, t0);
    assert_eq!(
        kinds(&out),
        vec![failure(reason::RESET), OutcomeKind::AutoListed]
    );
    assert_eq!(
        expect_level(pol.decide(&meta(fk(2, 443), 1, t0 + S), &tls("blocked.test"))),
        0
    );
    // targeted flows are not tracked without auto mode
    assert!(pol.flow_protocol(&fk(2, 443)).is_none());
}

// ---------------------------------------------------------------- signals

#[test]
fn reset_rules() {
    let t0 = Instant::now();
    let pol = policy(&base());

    // unknown flow
    assert!(pol.on_signal(&fk(9, 443), Signal::Reset, t0).is_empty());

    // RST later than the handshake timeout is not a failure; flow is gone
    let f = fk(1, 443);
    pol.decide(&meta(f, 1, t0), &tls("discord.com"));
    assert!(pol.on_signal(&f, Signal::Reset, t0 + 6 * S).is_empty());
    assert!(pol.flow_protocol(&f).is_none());

    // RST after the ServerHello is a normal close
    let f = fk(2, 443);
    pol.decide(&meta(f, 1, t0), &tls("discord.com"));
    pol.on_signal(&f, Signal::ServerHello, t0 + S);
    assert!(pol.on_signal(&f, Signal::Reset, t0 + 2 * S).is_empty());

    // RST after a timeout was already counted
    let f = fk(3, 443);
    pol.decide(&meta(f, 1, t0), &tls("discord.com"));
    assert_eq!(kinds(&pol.tick(t0 + 5 * S)), vec![failure(reason::TIMEOUT)]);
    assert!(pol.on_signal(&f, Signal::Reset, t0 + 5 * S).is_empty());

    // reset-is-failure = false
    let mut p = base();
    p.auto.reset_is_failure = false;
    let pol = policy(&p);
    let f = fk(4, 443);
    pol.decide(&meta(f, 1, t0), &tls("discord.com"));
    assert!(pol.on_signal(&f, Signal::Reset, t0 + S).is_empty());
    assert!(pol.flow_protocol(&f).is_none());
}

#[test]
fn http_response_signals() {
    let t0 = Instant::now();
    let cases: &[(u16, Option<&str>, Option<OutcomeKind>)] = &[
        (200, None, Some(OutcomeKind::Success)),
        (204, None, Some(OutcomeKind::Success)),
        (
            301,
            Some("https://discord.com/"),
            Some(OutcomeKind::Success),
        ),
        (302, Some("/login?next=/"), Some(OutcomeKind::Success)),
        (
            302,
            Some("https://www.Discord.com/app"),
            Some(OutcomeKind::Success),
        ),
        (304, None, Some(OutcomeKind::Success)),
        (
            302,
            Some("http://warning.isp.test/blocked.html"),
            Some(failure(reason::REDIRECT)),
        ),
        (
            307,
            Some("//block.isp.test/x"),
            Some(failure(reason::REDIRECT)),
        ),
        (403, None, Some(failure(reason::HTTP_403))),
        (451, None, Some(failure(reason::HTTP_451))),
        (404, None, None),
        (500, None, None),
    ];
    for (i, (status, location, expected)) in cases.iter().enumerate() {
        let pol = policy(&base());
        let f = fk(100 + i as u16, 80);
        pol.decide(&meta(f, 1, t0), &http("discord.com"));
        let out = pol.on_signal(
            &f,
            Signal::HttpResponse {
                status: *status,
                location: location.map(str::to_owned),
            },
            t0 + S,
        );
        assert_eq!(
            kinds(&out),
            expected.iter().cloned().collect::<Vec<_>>(),
            "{status} {location:?}"
        );
        // an answered flow never times out afterwards
        if !matches!(expected, Some(OutcomeKind::Failure { .. })) {
            assert!(pol.tick(t0 + 10 * S).is_empty(), "{status}");
        }
    }

    // signals that do not fit the flow's protocol are ignored
    let pol = policy(&base());
    let h = fk(1, 80);
    pol.decide(&meta(h, 1, t0), &http("discord.com"));
    assert!(pol.on_signal(&h, Signal::ServerHello, t0 + S).is_empty());
    let t = fk(2, 443);
    pol.decide(&meta(t, 1, t0), &tls("discord.com"));
    let resp = Signal::HttpResponse {
        status: 403,
        location: None,
    };
    assert!(pol.on_signal(&t, resp, t0 + S).is_empty());
}

#[test]
fn http_helpers() {
    assert_eq!(classify_http(200, None, "a.test"), HttpVerdict::Success);
    assert_eq!(
        classify_http(302, Some("ftp://other.test/"), "a.test"),
        HttpVerdict::Failure(reason::REDIRECT)
    );
    assert_eq!(
        classify_http(302, Some("other.test/path"), "a.test"),
        HttpVerdict::Success,
        "relative"
    );
    assert_eq!(
        classify_http(302, Some("http://"), "a.test"),
        HttpVerdict::Success,
        "unparsable"
    );
    assert_eq!(classify_http(100, None, "a.test"), HttpVerdict::Neutral);
    assert_eq!(
        redirect_host("HTTPS://Block.Test:8080/x"),
        Some("block.test".into())
    );
    assert_eq!(redirect_host("/x"), None);
    assert_eq!(redirect_host("1http://x.test"), None);

    assert!(same_site("youtube.com", "m.youtube.com"));
    assert!(same_site("www.google.com", "consent.google.com"));
    assert!(same_site("A.Example.com.tr.", "b.example.com.tr"));
    assert!(same_site("www.bbc.co.uk", "bbc.co.uk"));
    assert!(!same_site("bbc.co.uk", "warning.isp.co.uk"));
    assert!(!same_site("twitter.com", "warning.rt.ru"));
    assert!(!same_site("example.com.tr", "other.com.tr"));
    assert!(same_site("10.0.0.1", "10.0.0.1"));
    assert!(!same_site("10.0.0.1", "10.0.0.2"));
    assert!(!same_site("localhost", "intranet"));
    assert_eq!(site_key("a.b.example.de"), Some("example.de"));
    assert_eq!(site_key("example"), None);
    assert_eq!(site_key("x.co.uk"), Some("x.co.uk"));
    assert_eq!(site_key("co.uk"), Some("co.uk"));
}

#[test]
fn timeouts_via_tick() {
    let t0 = Instant::now();
    let pol = policy(&base());
    let cp = pol.profile();
    let f = fk(1, 443);
    pol.decide(&meta(f, 1, t0), &tls("discord.com"));
    assert!(pol.tick(t0 + 4 * S).is_empty());
    let out = pol.tick(t0 + 5 * S);
    assert_eq!(
        out,
        vec![Outcome {
            host: "discord.com".into(),
            app: None,
            strategy: cp.strategy_label(Protocol::Tls, 0).map(str::to_owned),
            level: Some(0),
            kind: failure(reason::TIMEOUT),
        }]
    );
    assert!(
        pol.tick(t0 + 6 * S).is_empty(),
        "each attempt times out once"
    );

    // answered flows never time out
    let g = fk(2, 443);
    pol.decide(&meta(g, 1, t0), &tls("discord.com"));
    pol.on_signal(&g, Signal::ServerHello, t0 + S);
    assert!(pol.tick(t0 + 10 * S).is_empty());

    // a retransmission restarts the timer (and counts as a failure itself)
    let h = fk(3, 443);
    pol.decide(&meta(h, 1, t0), &tls("discord.gg"));
    pol.decide(&meta(h, 1, t0 + 3 * S), &tls("discord.gg"));
    assert_eq!(
        kinds(&pol.tick(t0 + 6 * S)),
        vec![failure(reason::RETRANSMIT)]
    );
    assert_eq!(
        kinds(&pol.tick(t0 + 8 * S)),
        vec![
            failure(reason::TIMEOUT),
            OutcomeKind::Escalated { from: 0, to: 1 }
        ]
    );

    // idle flows expire after flow_ttl
    assert_eq!(pol.stats().tracked_flows, 3);
    pol.tick(t0 + 59 * S);
    assert_eq!(pol.stats().tracked_flows, 3);
    pol.tick(t0 + 70 * S);
    assert_eq!(pol.stats().tracked_flows, 0);
}

#[test]
fn closed_forgets_the_flow() {
    let t0 = Instant::now();
    let pol = policy(&base());
    let f = fk(1, 443);
    pol.decide(&meta(f, 1, t0), &tls("discord.com"));
    assert_eq!(pol.flow_protocol(&f), Some(Protocol::Tls));
    assert!(pol.on_signal(&f, Signal::Closed, t0 + S).is_empty());
    assert_eq!(pol.flow_protocol(&f), None);
    assert!(pol.tick(t0 + 10 * S).is_empty());
    assert_eq!(pol.stats().tracked_flows, 0);
}

#[test]
fn eviction_bounds_tracked_flows() {
    let t0 = Instant::now();
    let options = PolicyOptions {
        max_flows: 8,
        ..PolicyOptions::default()
    };
    let p = base();
    let pol = Policy::new(compile(&p), LearnedStore::in_memory("test"), options);
    for i in 0..100u16 {
        pol.decide(
            &meta(fk(i + 1, 443), 1, t0 + Duration::from_millis(u64::from(i))),
            &tls("discord.com"),
        );
        assert!(pol.stats().tracked_flows <= 8);
    }
    assert_eq!(pol.flow_protocol(&fk(100, 443)), Some(Protocol::Tls));
    assert_eq!(pol.flow_protocol(&fk(1, 443)), None);
}

// ---------------------------------------------------------------- QUIC / voice

#[test]
fn quic_block_pass_desync() {
    let now = Instant::now();
    let m = |port| meta(udp(port, 443), 0, now);

    // block (default) for targeted hosts
    let mut p = base();
    p.targets.exclude = vec!["status.discord.com".into()];
    let pol = policy(&p);
    assert_eq!(
        expect_drop(pol.decide(&m(1), &quic(Some("discord.com")))).as_deref(),
        Some("discord.com")
    );
    expect_pass(
        pol.decide(&m(2), &quic(Some("example.com"))),
        PassReason::NotTargeted,
    );
    expect_pass(pol.decide(&m(3), &quic(None)), PassReason::NoHost);
    expect_pass(
        pol.decide(&m(4), &quic(Some("status.discord.com"))),
        PassReason::Excluded,
    );
    expect_pass(
        pol.decide(&meta(udp(5, 8443), 0, now), &quic(Some("discord.com"))),
        PassReason::RuleDisabled,
    );
    assert_eq!(pol.stats().tracked_flows, 0, "QUIC is never tracked");

    // all = true drops everything, also without SNI
    let mut p = base();
    p.targets.all = true;
    let pol = policy(&p);
    assert_eq!(expect_drop(pol.decide(&m(6), &quic(None))), None);
    assert!(expect_drop(pol.decide(&m(7), &quic(Some("example.com")))).is_some());

    // pass / disabled
    let mut p = base();
    p.quic.action = QuicAction::Pass;
    expect_pass(
        policy(&p).decide(&m(8), &quic(Some("discord.com"))),
        PassReason::RuleDisabled,
    );
    let mut p = base();
    p.quic.enabled = false;
    expect_pass(
        policy(&p).decide(&m(9), &quic(Some("discord.com"))),
        PassReason::RuleDisabled,
    );

    // desync
    let mut p = base();
    p.quic.action = QuicAction::Desync;
    let pol = policy(&p);
    let cp = pol.profile();
    let (s, level, host) = expect_desync(pol.decide(&m(10), &quic(Some("discord.com"))));
    assert!(Arc::ptr_eq(&s, &cp.quic_strategy));
    assert_eq!((level, host.as_deref()), (0, Some("discord.com")));
    expect_pass(pol.decide(&m(11), &quic(None)), PassReason::NoHost);
    p.targets.all = true;
    let (_, _, host) = expect_desync(policy(&p).decide(&m(12), &quic(None)));
    assert_eq!(host, None);
    p.quic.strategy = "pass".into();
    expect_pass(
        policy(&p).decide(&m(13), &quic(Some("discord.com"))),
        PassReason::Noop,
    );

    // auto-listed hosts are blocked too; scope applies
    let mut learned = LearnedStore::in_memory("test");
    learned.upsert(LearnedEntry {
        auto_listed: true,
        ..LearnedEntry::new("blocked.test", 0)
    });
    let mut p = base();
    p.scope.mode = ScopeMode::Apps;
    p.scope.apps = vec!["chrome.exe".into()];
    let pol = Policy::new(compile(&p), learned, PolicyOptions::default());
    let chrome = PacketMeta {
        app: Some("chrome.exe"),
        ..m(14)
    };
    expect_drop(pol.decide(&chrome, &quic(Some("blocked.test"))));
    expect_pass(
        pol.decide(&m(15), &quic(Some("blocked.test"))),
        PassReason::OutOfScope,
    );
}

#[test]
fn voice_rules() {
    let now = Instant::now();
    let m = |port| meta(udp(1, port), 0, now);

    let pol = policy(&base()); // voice disabled by default
    expect_pass(
        pol.decide(&m(50010), &L7::DiscordVoice),
        PassReason::RuleDisabled,
    );

    let mut p = base();
    p.voice.enabled = true;
    let pol = policy(&p);
    let cp = pol.profile();
    let (s, level, host) = expect_desync(pol.decide(&m(50010), &L7::DiscordVoice));
    assert!(Arc::ptr_eq(&s, &cp.voice_strategy));
    assert_eq!((level, host), (0, None));
    expect_desync(pol.decide(&m(19300), &L7::Stun));
    expect_pass(pol.decide(&m(3478), &L7::Stun), PassReason::RuleDisabled);
    expect_pass(
        pol.decide(&m(443), &L7::DiscordVoice),
        PassReason::RuleDisabled,
    );

    p.voice.discord = false;
    let pol = policy(&p);
    expect_pass(
        pol.decide(&m(50010), &L7::DiscordVoice),
        PassReason::RuleDisabled,
    );
    expect_desync(pol.decide(&m(50010), &L7::Stun));
    p.voice.discord = true;
    p.voice.stun = false;
    let pol = policy(&p);
    expect_pass(pol.decide(&m(50010), &L7::Stun), PassReason::RuleDisabled);

    // scope
    let mut p = base();
    p.voice.enabled = true;
    p.scope.exclude_apps = vec!["game.exe".into()];
    let pol = policy(&p);
    let game = PacketMeta {
        app: Some("Game.exe"),
        ..m(50010)
    };
    expect_pass(pol.decide(&game, &L7::DiscordVoice), PassReason::OutOfScope);
    p.voice.strategy = "".into();
    expect_pass(
        policy(&p).decide(&m(50010), &L7::DiscordVoice),
        PassReason::Noop,
    );
}

// ---------------------------------------------------------------- tuner

#[test]
fn override_and_pid_scope() {
    let now = Instant::now();
    let mut p = base();
    p.targets.exclude = vec!["bank.test".into()];
    p.scope.exclude_apps = vec!["tuner-target.exe".into()];
    let pol = policy(&p);
    let forced = test_parse("forced(1)").unwrap();
    pol.set_override(Some(forced.clone()));

    let (s, level, host) =
        expect_desync(pol.decide(&meta(fk(1, 443), 1, now), &tls("example.com")));
    assert_eq!(*s, forced);
    assert_eq!((level, host.as_deref()), (0, Some("example.com")));
    // regardless of targets, learning and ports
    assert_eq!(
        *expect_desync(pol.decide(&meta(fk(2, 443), 1, now), &tls("www.bank.test"))).0,
        forced
    );
    assert_eq!(
        *expect_desync(pol.decide(&meta(fk(3, 80), 1, now), &http("discord.com"))).0,
        forced
    );
    assert_eq!(
        *expect_desync(pol.decide(&meta(fk(4, 8443), 1, now), &tls_no_sni())).0,
        forced
    );
    // QUIC Initials are dropped
    assert_eq!(
        expect_drop(pol.decide(&meta(udp(5, 443), 0, now), &quic(Some("example.com")))).as_deref(),
        Some("example.com")
    );
    assert_eq!(pol.stats().tracked_flows, 0, "tuning does not learn");

    // PID scope replaces the profile scope (even an excluded app is in scope)
    pol.set_pid_scope(Some(4242));
    let target = PacketMeta {
        pid: Some(4242),
        app: Some("tuner-target.exe"),
        ..meta(fk(6, 443), 1, now)
    };
    expect_desync(pol.decide(&target, &tls("example.com")));
    let other = PacketMeta {
        pid: Some(7),
        ..meta(fk(7, 443), 1, now)
    };
    expect_pass(
        pol.decide(&other, &tls("example.com")),
        PassReason::OutOfScope,
    );
    expect_pass(
        pol.decide(&meta(fk(8, 443), 1, now), &tls("example.com")),
        PassReason::OutOfScope,
    );
    expect_pass(
        pol.decide(&other, &quic(Some("example.com"))),
        PassReason::OutOfScope,
    );

    // a no-op override passes
    pol.set_override(Some(Strategy::default()));
    expect_pass(pol.decide(&target, &tls("example.com")), PassReason::Noop);

    // back to normal
    pol.set_override(None);
    expect_pass(
        pol.decide(&target, &tls("example.com")),
        PassReason::Observing,
    );
    pol.set_pid_scope(None);
    expect_pass(
        pol.decide(&target, &tls("discord.com")),
        PassReason::OutOfScope,
    );
    expect_desync(pol.decide(&other, &tls("discord.com")));
    assert!(format!("{pol:?}").contains("Policy"));
}

// ---------------------------------------------------------------- misc API

#[test]
fn hop_estimation() {
    let pol = policy(&base());
    let v4 = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5));
    assert_eq!(pol.hops(v4), None);
    pol.record_synack_ttl(v4, 57);
    assert_eq!(pol.hops(v4), Some(7));
    pol.record_synack_ttl(v4, 116);
    assert_eq!(pol.hops(v4), Some(12));
    pol.record_synack_ttl(v4, 64);
    assert_eq!(pol.hops(v4), Some(1), "never zero");
    pol.record_synack_ttl(v4, 240);
    assert_eq!(pol.hops(v4), Some(15));
    // an IPv4-mapped IPv6 address is the same server
    let mapped = IpAddr::V6(Ipv4Addr::new(203, 0, 113, 5).to_ipv6_mapped());
    assert_eq!(pol.hops(mapped), Some(15));
    let v6 = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1));
    pol.record_synack_ttl(v6, 50);
    assert_eq!(pol.hops(v6), Some(14));
}

#[test]
fn dns_should_redirect_rules() {
    let mut p = base();
    p.targets.exclude = vec!["status.discord.com".into()];
    assert!(!policy(&p).dns_should_redirect("discord.com"), "mode off");

    p.dns.mode = DnsMode::Redirect;
    let mut learned = LearnedStore::in_memory("test");
    learned.upsert(LearnedEntry {
        auto_listed: true,
        ..LearnedEntry::new("blocked.test", 0)
    });
    learned.upsert(LearnedEntry::new("known.test", 0));
    let pol = Policy::new(compile(&p), learned.clone(), PolicyOptions::default());
    assert!(pol.dns_should_redirect("discord.com"));
    assert!(pol.dns_should_redirect("Gateway.Discord.GG."));
    assert!(pol.dns_should_redirect("blocked.test"), "auto-listed");
    assert!(
        !pol.dns_should_redirect("known.test"),
        "learned but not auto-listed"
    );
    assert!(!pol.dns_should_redirect("example.com"));
    assert!(!pol.dns_should_redirect("status.discord.com"), "excluded");
    assert!(!pol.dns_should_redirect(""));

    p.targets.all = true;
    let pol = Policy::new(compile(&p), learned.clone(), PolicyOptions::default());
    assert!(pol.dns_should_redirect("example.com"));
    assert!(!pol.dns_should_redirect("status.discord.com"));

    p.targets.all = false;
    p.dns.only_targets = false;
    let pol = Policy::new(compile(&p), learned, PolicyOptions::default());
    assert!(pol.dns_should_redirect("example.com"));
    assert!(pol.dns_should_redirect("status.discord.com"));
}

#[test]
fn forget_hosts() {
    let t0 = Instant::now();
    let mut p = base();
    p.auto.fail_threshold = 1;
    let pol = policy(&p);
    fail_once(&pol, "discord.com", 1, t0);
    fail_once(&pol, "discord.gg", 2, t0);
    fail_once(&pol, "blocked.test", 3, t0);
    assert_eq!(pol.stats().learned_hosts, 3);
    assert_eq!(pol.forget(Some("https://Discord.com/app")), 1);
    assert_eq!(pol.forget(Some("discord.com")), 0);
    assert_eq!(
        expect_level(pol.decide(&meta(fk(4, 443), 1, t0), &tls("discord.com"))),
        0
    );
    assert_eq!(pol.forget(None), 2);
    assert!(pol.learned().is_empty());
    expect_pass(
        pol.decide(&meta(fk(5, 443), 1, t0), &tls("blocked.test")),
        PassReason::Observing,
    );
}

#[test]
fn swap_profile_switches_learned_namespace() {
    let t0 = Instant::now();
    let mut alpha = base();
    alpha.name = "alpha".into();
    alpha.auto.fail_threshold = 1;
    let mut beta = alpha.clone();
    beta.name = "beta".into();
    beta.tls.fallback.truncate(1);

    let pol = Policy::new(
        compile(&alpha),
        LearnedStore::in_memory("alpha"),
        PolicyOptions::default(),
    );
    fail_once(&pol, "discord.com", 1, t0);
    fail_once(&pol, "discord.com", 2, t0);
    assert_eq!(pol.learned()[0].level, 2);

    // a flow decided under alpha is kept across the swap
    let f = fk(3, 443);
    pol.decide(&meta(f, 1, t0), &tls("discord.com"));
    pol.swap_profile(compile(&beta));
    assert_eq!(pol.profile().name(), "beta");
    assert!(pol.learned().is_empty());
    assert_eq!(pol.flow_protocol(&f), Some(Protocol::Tls));
    assert_eq!(
        expect_level(pol.decide(&meta(fk(4, 443), 1, t0), &tls("discord.com"))),
        0
    );
    // feedback for the old flow (level 2 > beta's chain) is handled safely
    let out = pol.on_signal(&f, Signal::Reset, t0 + S);
    assert_eq!(out[0].level, Some(2));
    assert_eq!(
        out[0].strategy.as_deref(),
        beta.tls.fallback.last().map(|s| s.as_str())
    );

    pol.swap_profile(compile(&alpha));
    assert_eq!(pol.learned()[0].level, 2);
    assert_eq!(
        expect_level(pol.decide(&meta(fk(5, 443), 1, t0), &tls("discord.com"))),
        2
    );
}

#[test]
fn late_feedback_for_untargeted_host_after_swap_learns_nothing() {
    let t0 = Instant::now();
    let pol = policy(&base());
    let f = fk(1, 443);
    pol.decide(&meta(f, 1, t0), &tls("discord.com"));
    let mut other = base();
    other.name = "other".into();
    other.targets.lists = vec!["youtube".into()];
    other.targets.auto_hostlist = false;
    pol.swap_profile(compile(&other));
    let out = pol.on_signal(&f, Signal::Reset, t0 + S);
    assert_eq!(kinds(&out), vec![failure(reason::RESET)]);
    assert!(pol.learned().is_empty());
}

#[test]
fn learned_state_persists_per_profile() {
    let t0 = Instant::now();
    let dir = TempDir::new("persist");
    let paths = Paths::with_root(dir.path());
    let file = paths.learned_file();

    let mut alpha = base();
    alpha.name = "alpha".into();
    alpha.auto.fail_threshold = 1;
    let mut beta = alpha.clone();
    beta.name = "beta".into();

    let pol = Policy::new(
        compile(&alpha),
        LearnedStore::load(&file, "alpha").unwrap(),
        PolicyOptions::default(),
    );
    assert!(!pol.save_learned().unwrap(), "nothing to save yet");
    fail_once(&pol, "discord.com", 1, t0);
    assert!(pol.save_learned().unwrap());
    assert!(!pol.save_learned().unwrap(), "clean after saving");
    assert!(file.is_file());

    pol.swap_profile(compile(&beta));
    fail_once(&pol, "discord.gg", 2, t0);
    fail_once(&pol, "discord.gg", 3, t0);
    assert!(pol.save_learned().unwrap());

    // a fresh policy (e.g. after a restart) uses the persisted levels
    let restarted = Policy::new(
        compile(&alpha),
        LearnedStore::load(&file, "alpha").unwrap(),
        PolicyOptions::default(),
    );
    assert_eq!(
        expect_level(restarted.decide(&meta(fk(9, 443), 1, t0), &tls("discord.com"))),
        1
    );
    assert_eq!(
        expect_level(restarted.decide(&meta(fk(10, 443), 1, t0), &tls("discord.gg"))),
        0
    );
    let beta_store = LearnedStore::load(&file, "beta").unwrap();
    assert_eq!(beta_store.get("discord.gg").map(|e| e.level), Some(2));
    assert!(beta_store.get("discord.com").is_none());

    // learn = false never writes
    let mut no_learn = alpha.clone();
    no_learn.auto.learn = false;
    let pol = Policy::new(
        compile(&no_learn),
        LearnedStore::load(&file, "alpha").unwrap(),
        PolicyOptions::default(),
    );
    fail_once(&pol, "discord.gg", 4, t0);
    assert!(!pol.save_learned().unwrap());

    // in-memory stores never write
    let pol = policy(&alpha);
    fail_once(&pol, "discord.gg", 5, t0);
    assert!(!pol.save_learned().unwrap());
}

#[test]
fn corrupt_learned_file_is_quarantined_by_policy_load() {
    let dir = TempDir::new("corrupt-policy");
    let paths = Paths::with_root(dir.path());
    std::fs::create_dir_all(paths.state_dir()).unwrap();
    std::fs::write(paths.learned_file(), "{\"version\": 1, \"profiles\": [").unwrap();
    let store = LearnedStore::load(&paths.learned_file(), "test").unwrap();
    assert!(store.is_empty());
    assert!(paths.state_dir().join("learned.json.corrupt").is_file());
    let pol = Policy::new(compile(&base()), store, PolicyOptions::default());
    fail_once(&pol, "discord.com", 1, Instant::now());
    assert!(pol.save_learned().unwrap());
    assert_eq!(
        LearnedStore::load(&paths.learned_file(), "test")
            .unwrap()
            .len(),
        1
    );
}

#[test]
fn outcome_serialization() {
    let o = Outcome {
        host: "discord.com".into(),
        app: Some("Discord.exe".into()),
        strategy: Some("split(1)".into()),
        level: Some(1),
        kind: OutcomeKind::Escalated { from: 0, to: 1 },
    };
    let v = serde_json::to_value(&o).unwrap();
    assert_eq!(v["kind"]["type"], "escalated");
    assert_eq!(v["kind"]["to"], 1);
    let back: Outcome = serde_json::from_value(v).unwrap();
    assert_eq!(back, o);
    assert_eq!(
        serde_json::to_string(&PassReason::NotTargeted).unwrap(),
        "\"not-targeted\""
    );
    assert_eq!(
        serde_json::to_value(failure("timeout")).unwrap(),
        serde_json::json!({"type": "failure", "reason": "timeout"})
    );
}

#[test]
fn unix_clock_follows_instants() {
    let clock = UnixClock::new();
    let base = clock.unix(clock.base);
    assert_eq!(clock.unix(clock.base + 10 * S), base + 10);
    if let Some(earlier) = clock.base.checked_sub(3 * S) {
        assert_eq!(clock.unix(earlier), base - 3);
    }
}

// ---------------------------------------------------------------- filters

fn compiled_builtin(name: &str) -> CompiledProfile {
    compile(&builtin(name))
}

/// Balanced parentheses and a test count well below WinDivert's limit.
#[track_caller]
fn assert_well_formed(filter: &str) {
    let mut depth = 0i32;
    for c in filter.chars() {
        match c {
            '(' => depth += 1,
            ')' => depth -= 1,
            _ => {}
        }
        assert!(depth >= 0, "unbalanced: {filter}");
    }
    assert_eq!(depth, 0, "unbalanced: {filter}");
    let tests = filter.matches(" and ").count() + filter.matches(" or ").count() + 1;
    assert!(tests < 200, "{tests} tests: {filter}");
    assert!(!filter.contains("((("), "redundant parentheses: {filter}");
    assert!(!filter.contains("  "), "double space: {filter}");
}

const TLS_PART: &str = "(outbound and tcp and tcp.DstPort == 443 and tcp.PayloadLength > 5 \
    and tcp.Payload[0] == 0x16 and tcp.Payload[1] == 0x03 and tcp.Payload[5] == 0x01)";
const HTTP_PART: &str = "(outbound and tcp and tcp.DstPort == 80 and tcp.PayloadLength > 4 \
    and (tcp.Payload[0] == 0x47 or tcp.Payload[0] == 0x50 or tcp.Payload[0] == 0x48 \
    or tcp.Payload[0] == 0x44 or tcp.Payload[0] == 0x4F or tcp.Payload[0] == 0x43))";
const QUIC_PART: &str = "(outbound and udp and udp.DstPort == 443 and udp.PayloadLength >= 1200 and udp.Payload[0] >= 0xC0)";
const VOICE_PORTS: &str = "((udp.DstPort >= 19294 and udp.DstPort <= 19344) \
    or (udp.DstPort >= 50000 and udp.DstPort <= 65535))";
const DEFAULT_SNIFF: &str = "inbound and !loopback and tcp and (tcp.SrcPort == 80 or tcp.SrcPort == 443) \
    and ((tcp.Syn and tcp.Ack) or tcp.Rst \
    or (tcp.PayloadLength > 5 and tcp.Payload[0] == 0x16 and tcp.Payload[5] == 0x02) \
    or (tcp.SrcPort == 80 and tcp.PayloadLength > 8 and tcp.Payload[0] == 0x48 and tcp.Payload[1] == 0x54))";

fn voice_parts() -> (String, String) {
    (
        format!(
            "(outbound and udp and {VOICE_PORTS} and udp.PayloadLength == 74 \
             and udp.Payload[0] == 0x00 and udp.Payload[1] == 0x01 \
             and udp.Payload[2] == 0x00 and udp.Payload[3] == 0x46)"
        ),
        format!(
            "(outbound and udp and {VOICE_PORTS} and udp.PayloadLength >= 20 \
             and udp.Payload[4] == 0x21 and udp.Payload[5] == 0x12 \
             and udp.Payload[6] == 0xA4 and udp.Payload[7] == 0x42)"
        ),
    )
}

#[test]
fn filters_default_profile_snapshot() {
    let f = compiled_builtin("default").filters();
    assert_eq!(
        f.divert,
        format!("!impostor and !loopback and ({TLS_PART} or {HTTP_PART} or {QUIC_PART})")
    );
    assert_eq!(f.sniff.as_deref(), Some(DEFAULT_SNIFF));
    assert_eq!(f.socket, None);
}

#[test]
fn filters_turkey_profile_snapshot() {
    let f = compiled_builtin("turkey").filters();
    let (discord, stun) = voice_parts();
    let dns = "(outbound and udp and udp.DstPort == 53) \
        or (inbound and udp and udp.SrcPort == 1253 and ip.SrcAddr == 77.88.8.8) \
        or (inbound and udp and udp.SrcPort == 1253 and ipv6.SrcAddr == 2a02:6b8::feed:ff)";
    assert_eq!(
        f.divert,
        format!(
            "!impostor and !loopback and ({TLS_PART} or {HTTP_PART} or {QUIC_PART} or {dns} or {discord} or {stun})"
        )
    );
    assert_eq!(f.sniff.as_deref(), Some(DEFAULT_SNIFF));
    assert_eq!(f.socket, None);
}

#[test]
fn filters_every_builtin_profile() {
    let (discord, stun) = voice_parts();
    for name in fastdpi_config::builtin::names() {
        let cp = compiled_builtin(name);
        let f = cp.filters();
        assert_eq!(f, cp.filters(), "{name}: deterministic");
        assert_eq!(f, filter::build(&cp));
        assert!(
            f.divert.starts_with("!impostor and !loopback and ("),
            "{name}: {}",
            f.divert
        );
        assert_well_formed(&f.divert);
        assert!(f.divert.contains(TLS_PART), "{name}");
        assert!(f.divert.contains(HTTP_PART), "{name}");
        let p = &cp.profile;
        assert_eq!(
            f.divert.contains(QUIC_PART),
            p.quic.action != QuicAction::Pass,
            "{name}"
        );
        assert_eq!(
            f.divert.contains("udp.DstPort == 53"),
            p.dns.mode == DnsMode::Redirect,
            "{name}"
        );
        assert_eq!(
            f.divert.contains(&discord),
            p.voice.enabled && p.voice.discord,
            "{name}"
        );
        assert_eq!(
            f.divert.contains(&stun),
            p.voice.enabled && p.voice.stun,
            "{name}"
        );
        assert_eq!(f.sniff.as_deref(), Some(DEFAULT_SNIFF), "{name}");
        assert_well_formed(f.sniff.as_deref().unwrap_or_default());
        assert_eq!(f.socket.is_some(), cp.needs_process_info(), "{name}");
        if let Some(socket) = &f.socket {
            assert_eq!(
                socket,
                "!loopback and (event == CONNECT or event == BIND or event == CLOSE) and (tcp or udp)"
            );
        }
        match name {
            "minimal" | "default" => assert!(!f.divert.contains("udp.PayloadLength == 74")),
            "browsers" | "discord" | "game-safe" => assert!(f.socket.is_some(), "{name}"),
            _ => {}
        }
    }
}

#[test]
fn filters_omit_disabled_parts() {
    // nothing enabled
    let mut p = base();
    p.tls.enabled = false;
    p.http.enabled = false;
    p.quic.enabled = false;
    let f = compile(&p).filters();
    assert_eq!(f.divert, "false");
    assert_eq!(f.sniff, None);
    assert_eq!(f.socket, None);

    // a single part drops the outer parentheses
    p.tls.enabled = true;
    let f = compile(&p).filters();
    assert_eq!(f.divert, format!("!impostor and !loopback and {TLS_PART}"));
    assert_eq!(
        f.sniff.as_deref(),
        Some(
            "inbound and !loopback and tcp and tcp.SrcPort == 443 and ((tcp.Syn and tcp.Ack) or tcp.Rst \
             or (tcp.PayloadLength > 5 and tcp.Payload[0] == 0x16 and tcp.Payload[5] == 0x02))"
        )
    );

    // HTTP only, several ports
    let mut p = base();
    p.tls.enabled = false;
    p.quic.action = QuicAction::Pass;
    p.http.ports = PortSet::from_ranges([(80, 80), (8080, 8080)]);
    let f = compile(&p).filters();
    assert_eq!(
        f.divert,
        "!impostor and !loopback and (outbound and tcp and (tcp.DstPort == 80 or tcp.DstPort == 8080) \
         and tcp.PayloadLength > 4 and (tcp.Payload[0] == 0x47 or tcp.Payload[0] == 0x50 \
         or tcp.Payload[0] == 0x48 or tcp.Payload[0] == 0x44 or tcp.Payload[0] == 0x4F \
         or tcp.Payload[0] == 0x43))"
    );
    assert_eq!(
        f.sniff.as_deref(),
        Some(
            "inbound and !loopback and tcp and (tcp.SrcPort == 80 or tcp.SrcPort == 8080) \
             and ((tcp.Syn and tcp.Ack) or tcp.Rst \
             or (tcp.PayloadLength > 8 and tcp.Payload[0] == 0x48 and tcp.Payload[1] == 0x54))"
        )
    );

    // overlapping TLS/HTTP ports are merged in the sniff filter
    let mut p = base();
    p.tls.ports = PortSet::from_ranges([(443, 443), (8443, 8443)]);
    p.http.ports = PortSet::from_ranges([(80, 80), (8443, 8443)]);
    let sniff = compile(&p).filters().sniff.unwrap();
    assert!(
        sniff.starts_with(
            "inbound and !loopback and tcp and (tcp.SrcPort == 80 or tcp.SrcPort == 443 or tcp.SrcPort == 8443) and"
        ),
        "{sniff}"
    );
    assert!(
        sniff.contains("((tcp.SrcPort == 80 or tcp.SrcPort == 8443) and tcp.PayloadLength > 8"),
        "{sniff}"
    );
    assert_well_formed(&sniff);

    // an empty port set disables the rule's part
    let mut p = base();
    p.http.ports = PortSet::default();
    let f = compile(&p).filters();
    assert!(!f.divert.contains("tcp.PayloadLength > 4"));
    assert!(!f.sniff.unwrap().contains("0x48 and"));

    // DNS redirect with an IPv6 upstream only for v6
    let mut p = base();
    p.dns.mode = DnsMode::Redirect;
    p.dns.upstream = "1.1.1.1:5353".parse().unwrap();
    p.dns.upstream_v6 = None;
    let f = compile(&p).filters();
    assert!(
        f.divert
            .contains("(inbound and udp and udp.SrcPort == 5353 and ip.SrcAddr == 1.1.1.1)")
    );
    assert!(!f.divert.contains("ipv6.SrcAddr"));
    assert_well_formed(&f.divert);

    // voice with only STUN
    let mut p = base();
    p.voice.enabled = true;
    p.voice.discord = false;
    p.voice.ports = PortSet::from_ranges([(3478, 3479)]);
    let f = compile(&p).filters();
    assert!(f.divert.contains(
        "(outbound and udp and udp.DstPort >= 3478 and udp.DstPort <= 3479 and udp.PayloadLength >= 20"
    ));
    assert!(!f.divert.contains("udp.PayloadLength == 74"));
}

/// Validates the filters of every built-in profile with the real
/// `WinDivertHelperCompileFilter` when a WinDivert.dll is available
/// (`$FASTDPI_WINDIVERT_DIR` or the directory the windivert crate's tests
/// download it to). Skips otherwise.
#[test]
fn windivert_accepts_builtin_filters() {
    use fastdpi_windivert::{Layer, WinDivert};
    let candidates: Vec<PathBuf> = std::env::var_os("FASTDPI_WINDIVERT_DIR")
        .map(PathBuf::from)
        .into_iter()
        .chain(std::iter::once(Path::new(env!("CARGO_MANIFEST_DIR")).join(
            "../../target-fastdpi-windivert/wd/WinDivert-2.2.2-A/x64",
        )))
        .collect();
    let Some(wd) = candidates
        .iter()
        .filter(|d| d.join("WinDivert.dll").is_file())
        .find_map(|d| WinDivert::load_from(d).ok())
    else {
        eprintln!("skipping: WinDivert.dll not found in {candidates:?}");
        return;
    };
    let mut profiles: Vec<Profile> = fastdpi_config::builtin::names().map(builtin).collect();
    let mut odd = base();
    odd.dns.mode = DnsMode::Redirect;
    odd.dns.upstream = "[2001:db8::53]:5353".parse().unwrap();
    odd.http.ports = PortSet::from_ranges([(80, 80), (8000, 8999)]);
    odd.voice.enabled = true;
    profiles.push(odd);
    for p in profiles {
        let f = compile(&p).filters();
        wd.check_filter(&f.divert, Layer::Network)
            .unwrap_or_else(|e| panic!("{}: divert rejected: {e}\n{}", p.name, f.divert));
        if let Some(sniff) = &f.sniff {
            wd.check_filter(sniff, Layer::Network)
                .unwrap_or_else(|e| panic!("{}: sniff rejected: {e}\n{sniff}", p.name));
        }
        if let Some(socket) = &f.socket {
            wd.check_filter(socket, Layer::Socket)
                .unwrap_or_else(|e| panic!("{}: socket rejected: {e}\n{socket}", p.name));
        }
    }
    wd.check_filter("false", Layer::Network).unwrap();
}

// ---------------------------------------------------------------- real parser

/// Every built-in profile compiles with the real strategy parser and yields
/// the same filters. Skips while fastdpi-desync is unimplemented.
#[test]
fn builtin_profiles_compile_with_real_parser() {
    if !real_desync_available() {
        eprintln!("skipping: fastdpi-desync parser not implemented yet");
        return;
    }
    for name in fastdpi_config::builtin::names() {
        let p = builtin(name);
        let cp = CompiledProfile::compile(&p, &no_root()).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(cp.tls.chain.len(), 1 + p.tls.fallback.len());
        assert_eq!(cp.filters(), compile(&p).filters());
    }
}

#[test]
fn load_policy_end_to_end() {
    if !real_desync_available() {
        eprintln!("skipping: fastdpi-desync parser not implemented yet");
        return;
    }
    let dir = TempDir::new("load-policy");
    let paths = Paths::with_root(dir.path());
    let p = builtin("default");
    let pol = load_policy(&p, &paths, PolicyOptions::default()).unwrap();
    expect_desync(pol.decide(&meta(fk(1, 443), 1, Instant::now()), &tls("discord.com")));
    let mut bad = p.clone();
    bad.tls.fallback[0] = "this is not a strategy(".into();
    assert!(matches!(
        load_policy(&bad, &paths, PolicyOptions::default()),
        Err(PolicyError::Strategy { field, .. }) if field == "tls.fallback[0]"
    ));
}

// ---------------------------------------------------------------- concurrency

#[test]
fn policy_is_send_and_sync() {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<Policy>();
    assert_send_sync::<CompiledProfile>();
    assert_send_sync::<LearnedStore>();
}

#[test]
fn concurrency_smoke() {
    let t0 = Instant::now();
    let mut p = base();
    p.targets.domains = vec!["concurrent.test".into()];
    let options = PolicyOptions {
        max_flows: 512,
        ..PolicyOptions::default()
    };
    let pol = Arc::new(Policy::new(
        compile(&p),
        LearnedStore::in_memory("test"),
        options,
    ));
    let hosts = [
        "discord.com",
        "concurrent.test",
        "observed.test",
        "other.test",
    ];
    let threads: Vec<_> = (0..8u16)
        .map(|t| {
            let pol = Arc::clone(&pol);
            std::thread::spawn(move || {
                let mut outcomes = 0usize;
                for i in 0..2000u16 {
                    let now = t0 + Duration::from_millis(u64::from(i) * 10);
                    let f = fk(t * 4000 + i % 3000 + 1, if i % 7 == 0 { 80 } else { 443 });
                    let host = hosts[usize::from(i) % hosts.len()];
                    let l7 = if f.remote.port() == 80 {
                        http(host)
                    } else {
                        tls(host)
                    };
                    let seq = u32::from(i / 3);
                    pol.decide(&meta(f, seq, now), &l7);
                    let signal = match i % 5 {
                        0 => Signal::ServerHello,
                        1 => Signal::Reset,
                        2 => Signal::HttpResponse {
                            status: 403,
                            location: None,
                        },
                        3 => Signal::Closed,
                        _ => continue,
                    };
                    outcomes += pol.on_signal(&f, signal, now + S).len();
                    if i % 97 == 0 {
                        outcomes += pol.tick(now + 6 * S).len();
                        let _ = pol.stats();
                        let _ = pol.learned();
                    }
                    if t == 0 && i % 500 == 0 {
                        pol.record_synack_ttl(IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4)), 60);
                        let _ = pol.hops(IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4)));
                        let _ = pol.dns_should_redirect(host);
                    }
                }
                outcomes
            })
        })
        .collect();
    let total: usize = threads.into_iter().map(|h| h.join().unwrap()).sum();
    assert!(total > 0);
    let stats = pol.stats();
    assert!(stats.tracked_flows <= 512, "{stats:?}");
    assert!(stats.failures > 0 && stats.successes > 0, "{stats:?}");
    assert!(stats.learned_hosts <= hosts.len(), "{stats:?}");
    pol.tick(t0 + 3600 * S);
    pol.tick(t0 + 3600 * S);
    assert_eq!(pol.stats().tracked_flows, 0);
}

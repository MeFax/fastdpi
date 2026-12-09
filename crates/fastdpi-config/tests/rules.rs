//! `[[rules]]`: host groups with strategy chains of their own.

use fastdpi_config::*;
use std::path::PathBuf;

struct TempRoot(PathBuf);

impl TempRoot {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("fastdpi-config-rules-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("profiles")).unwrap();
        Self(dir)
    }
    fn store(&self) -> ProfileStore {
        ProfileStore::new(Paths::with_root(&self.0))
    }
    fn write_profile(&self, name: &str, text: &str) {
        std::fs::write(self.0.join("profiles").join(format!("{name}.toml")), text).unwrap();
    }
}

impl Drop for TempRoot {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn parse(text: &str) -> Profile {
    parse_profile(text, "test.toml").unwrap_or_else(|e| panic!("{e}"))
}

/// The field an invalid profile is rejected for.
fn invalid_field(text: &str) -> (String, String) {
    match parse(text).validate() {
        Err(ConfigError::Invalid { field, message }) => (field, message),
        other => panic!("expected an invalid field, got {other:?}"),
    }
}

const TWO_RULES: &str = r#"
name = "mine"

[[rules]]
name = "discord"
lists = ["discord"]
domains = ["discord.example"]
exclude = ["status.discord.com"]
tls.strategy = "fake(fooling=badseq) disorder(1, midsld)"
tls.fallback = ["fakeddisorder(sni+1, fooling=badseq)"]
quic.action = "pass"

[[rules]]
ips = ["203.0.113.0/24"]
ip-lists = ["game-servers"]

[rules.http]
strategy = "hostcase split(midsld)"

[rules.quic]
action = "desync"
strategy = "fake(repeat=4)"
"#;

#[test]
fn rules_parse_in_both_table_styles() {
    let profile = parse(TWO_RULES);
    assert_eq!(profile.rules.len(), 2);
    let [discord, game] = &profile.rules[..] else { panic!() };
    assert_eq!(discord.label(0), "discord");
    assert_eq!(discord.lists, ["discord"]);
    assert_eq!(discord.exclude, ["status.discord.com"]);
    let tls = discord.tls.as_ref().unwrap();
    assert_eq!(tls.strategy.as_str(), "fake(fooling=badseq) disorder(1, midsld)");
    assert_eq!(tls.fallback.len(), 1);
    assert_eq!(discord.http, None, "unset: the profile-level chain applies");
    assert_eq!(discord.quic, Some(RuleQuic { action: Some(QuicAction::Pass), strategy: None }));

    assert_eq!(game.label(1), "rules[1]", "unnamed rules are known by position");
    assert_eq!(game.ips, ["203.0.113.0/24"]);
    assert_eq!(game.ip_lists, ["game-servers"]);
    assert_eq!(game.tls, None);
    assert_eq!(game.http.as_ref().unwrap().strategy.as_str(), "hostcase split(midsld)");
    assert_eq!(game.quic.as_ref().unwrap().strategy.as_ref().unwrap().as_str(), "fake(repeat=4)");

    assert_eq!(profile.validate().unwrap(), Vec::<String>::new());
    // Round trip, as `profile show` and `store.save` write it.
    assert_eq!(parse(&profile.to_toml()), profile);
}

#[test]
fn strategies_list_rule_fields() {
    let fields: Vec<String> = parse(TWO_RULES).strategies().into_iter().map(|(f, _)| f).collect();
    let rules: Vec<&str> = fields.iter().map(String::as_str).filter(|f| f.starts_with("rules")).collect();
    assert_eq!(
        rules,
        ["rules[0].tls.strategy", "rules[0].tls.fallback[0]", "rules[1].http.strategy", "rules[1].quic.strategy"]
    );
    assert!(fields.starts_with(&["tls.strategy".to_string()]), "profile-level fields come first");
}

#[test]
fn validation_names_the_exact_field() {
    let bad_fallback = r#"
        [[rules]]
        lists = ["discord"]
        tls.strategy = "split(1)"
        [[rules]]
        domains = ["roblox.com"]
        tls.strategy = "split(1)"
        tls.fallback = ["disorder(nowhere)"]
    "#;
    let (field, message) = invalid_field(bad_fallback);
    assert_eq!(field, "rules[1].tls.fallback[0]");
    assert!(message.contains("unknown position"), "{message}");

    let cases = [
        ("[[rules]]\nlists = [\"x\"]\nquic.action = \"desync\"\nquic.strategy = \"bogus\"", "rules[0].quic.strategy"),
        ("[[rules]]\nlists = [\"x\"]\nhttp.fallback = [\"split(1)\"]", "rules[0].http.strategy"),
        ("[[rules]]\nlists = [\"x\"]\ntls.strategy = \"  \"", "rules[0].tls.strategy"),
        ("[[rules]]\nname = \"a\"\ntls.strategy = \"split(1)\"", "rules[0]"),
        ("[[rules]]\nlists = [\"x\"]\n[[rules]]\nips = [\"300.1.1.1\"]", "rules[1].ips[0]"),
        ("[[rules]]\ndomains = [\"ok.test\", \"not ok\"]", "rules[0].domains[1]"),
        ("[[rules]]\nlists = [\"x\"]\nexclude = [\"\"]", "rules[0].exclude[0]"),
        ("[[rules]]\nlists = [\"\"]", "rules[0].lists[0]"),
        ("[[rules]]\nips = [\"192.0.2.1\"]\nip-lists = [\" \"]", "rules[0].ip-lists[0]"),
        ("[[rules]]\nname = \"has space\"\nlists = [\"x\"]", "rules[0].name"),
        ("[[rules]]\nname = \"a\"\nlists = [\"x\"]\n[[rules]]\nname = \"a\"\nlists = [\"y\"]", "rules[1].name"),
    ];
    for (text, expected) in cases {
        assert_eq!(invalid_field(text).0, expected, "{text}");
    }
    let (_, message) = invalid_field(cases[10].0);
    assert!(message.contains("already used by rules[0]"), "{message}");
}

#[test]
fn unknown_rule_keys_are_rejected() {
    for text in ["[[rules]]\nlist = [\"discord\"]", "[[rules]]\nlists = [\"x\"]\ntls.ports = \"443\""] {
        assert!(matches!(parse_profile(text, "t"), Err(ConfigError::Parse { .. })), "{text}");
    }
}

#[test]
fn questionable_rules_warn() {
    let warnings = |text: &str| parse(text).validate().unwrap();

    let w = warnings("[[rules]]\nname = \"bare\"\nlists = [\"discord\"]");
    assert!(w.iter().any(|w| w.contains("rules[0] (bare) sets no tls, http or quic")), "{w:?}");

    let w = warnings("[tls]\nenabled = false\n[[rules]]\nlists = [\"x\"]\ntls.strategy = \"split(1)\"");
    assert!(w.iter().any(|w| w.starts_with("rules[0].tls has no effect")), "{w:?}");

    // QUIC is intercepted for a rule's hosts even when the profile passes it.
    assert_eq!(
        warnings("[quic]\naction = \"pass\"\n[[rules]]\nlists = [\"x\"]\nquic.action = \"block\""),
        Vec::<String>::new()
    );
    let w = warnings("[quic]\nenabled = false\n[[rules]]\nlists = [\"x\"]\nquic.action = \"block\"");
    assert!(w.iter().any(|w| w.starts_with("rules[0].quic has no effect")), "{w:?}");

    // The profile-level action is "block": a rule can pass QUIC for its hosts.
    assert_eq!(warnings("[[rules]]\nlists = [\"x\"]\nquic.action = \"pass\""), Vec::<String>::new());

    let w = warnings("[[rules]]\nlists = [\"x\"]\nquic.strategy = \"fake\"");
    assert!(w.iter().any(|w| w.contains("rules[0].quic.strategy is only used with action \"desync\"")), "{w:?}");

    // Rules are targets, and their fallbacks give auto mode a chain.
    let lonely = r#"
        [targets]
        lists = []
        auto-hostlist = false
        [tls]
        fallback = []
        [http]
        fallback = []
        [[rules]]
        lists = ["discord"]
        tls.strategy = "split(1)"
        tls.fallback = ["disorder(1)"]
    "#;
    assert_eq!(warnings(lonely), Vec::<String>::new());
}

#[test]
fn rules_inherit_as_a_whole() {
    let root = TempRoot::new("inherit");
    root.write_profile("keeps", "extends = \"turkey\"\n[tls]\nstrategy = \"split(1)\"\n");
    root.write_profile("drops", "extends = \"turkey\"\nrules = []\n");
    root.write_profile(
        "replaces",
        "extends = \"turkey\"\n[[rules]]\nname = \"mine\"\ndomains = [\"x.test\"]\ntls.strategy = \"split(2)\"\n",
    );
    let store = root.store();
    let turkey = store.load("turkey").unwrap();
    assert_eq!(store.load("keeps").unwrap().rules, turkey.rules);
    assert!(store.load("drops").unwrap().rules.is_empty());
    let replaced = store.load("replaces").unwrap().rules;
    assert_eq!(replaced.iter().map(|r| r.name.as_str()).collect::<Vec<_>>(), ["mine"]);
}

#[test]
fn turkey_gives_its_listed_sites_their_own_chains() {
    let root = TempRoot::new("turkey");
    let turkey = root.store().load("turkey").unwrap();
    assert_eq!(turkey.validate().unwrap(), Vec::<String>::new());
    let names: Vec<&str> = turkey.rules.iter().map(|r| r.name.as_str()).collect();
    // tr-blocked also lists Discord and Roblox: it comes after their rules.
    assert_eq!(names, ["discord", "roblox", "tr-blocked"]);
    for rule in &turkey.rules {
        assert_eq!(rule.lists, std::slice::from_ref(&rule.name));
        let tls = rule.tls.as_ref().unwrap();
        // Field tests: the Turkish DPI ignores badseq-only fakes. Every chain
        // starts with the two kinds that worked, MD5-signed and low-TTL
        // fakes, and cuts inside the name early.
        let chain: Vec<&str> = std::iter::once(&tls.strategy).chain(&tls.fallback).map(|s| s.as_str()).collect();
        let mut first_two = chain[..2].to_vec();
        first_two.sort_unstable();
        assert_eq!(first_two[0], "fake(fooling=md5sig) split(1)", "{chain:?}");
        assert!(first_two[1].starts_with("fake(ttl=auto)"), "{chain:?}");
        assert!(chain[..5].iter().any(|s| s.contains("midsld")), "{chain:?}");
        assert!(tls.fallback.len() >= 3);
        assert_ne!(tls.fallback, turkey.tls.fallback);
        assert!(rule.http.is_none() && rule.quic.is_none(), "HTTP and QUIC come from the profile");
    }
    for rule in &turkey.rules[..2] {
        let tls = rule.tls.as_ref().unwrap();
        let chain: Vec<&str> = std::iter::once(&tls.strategy).chain(&tls.fallback).map(|s| s.as_str()).collect();
        assert!(chain[..3].iter().any(|s| s.contains("midsld")), "{chain:?}");
    }
    // The rest of tr-blocked (Wattpad) starts on the MD5-signed fake that
    // opened it. Hosts auto mode lists use [tls], which does not: an
    // MD5-only fake breaks the Windows servers a timeout or two can list.
    let blocked = turkey.rules[2].tls.as_ref().unwrap();
    assert_eq!(blocked.strategy.as_str(), "fake(fooling=md5sig) split(1)");
    assert_eq!(turkey.targets.lists, ["tr-blocked", "discord", "roblox"]);
    assert_eq!(turkey.tls.strategy.as_str(), "fake(ttl=auto, fooling=md5sig) split(1)");
    assert_eq!(turkey.tls.fallback[0].as_str(), "fake(ttl=auto) disorder(2)");
}
